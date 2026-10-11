from __future__ import annotations

import gzip
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from elftools.elf.elffile import ELFFile

from armport.errors import InputError
from armport.io import write_gzip_jsonl, write_json
from armport.sr_range_optimizer import optimize_template
from armport.sr_template_core import TemplateContext, TemplateInstance
from armport.sr_templates_int import integer_template_registry
from tools.sr_range_optimizer_plan import plan
from tools.sr_range_optimizer_profile import profile


class _Reporter:
    def report(self, **values):
        pass


class RangeOptimizerProfileTests(unittest.TestCase):
    def test_exact_shipped_bytes_and_shared_owner_deduplication(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            library = 'libfixture.so'
            record = {'library': library, 'instance_key': {'isa': 'A32',
                      'encoding': (0xE0800101).to_bytes(4, 'little').hex(), 'it_cond': None},
                      'form_key': {'base_mnemonic': 'add'}}
            instance = TemplateInstance.from_census_record(record)
            context = TemplateContext.create(0x10000000, guest_pc=0x10000000)
            result = integer_template_registry().emit(instance, context)
            baseline = optimize_template(result, instance, context, version='v1')
            source = root/'fixture.s'
            source.write_text('.text\n.global fixture\nfixture:\n'+'\n'.join(baseline.result.lines)+'\n')
            subprocess.run(['aarch64-linux-gnu-as', '-o', str(root/'fixture.o'), str(source)], check=True)
            image = root/library
            subprocess.run(['aarch64-linux-gnu-ld', '-shared', '-o', str(image), str(root/'fixture.o')], check=True)
            with image.open('rb') as handle:
                elf = ELFFile(handle)
                address = int(elf.get_section_by_name('.symtab').get_symbol_by_name('fixture')[0]['st_value'])
                section = elf.get_section_by_name('.text')
                file_offset = int(section['sh_offset'])
            row = {'guest_pc': context.guest_pc, 'isa': 'A32', 'encoding': instance.encoding.hex(),
                   'host_start': address, 'host_end': address+baseline.instructions_after*4}
            map_path = root/'map.json.gz'
            with gzip.open(map_path, 'wt') as stream:
                json.dump({'libraries': [{'library': library, 'address_basis': 'linked_elf_virtual_address',
                                         'instructions': [row, dict(row)]}]}, stream)
            census = root/'census.jsonl.gz'
            write_gzip_jsonl(census, [record])
            good = profile(map_path, root, [census], root/'good', _Reporter())
            self.assertEqual(good['decision'], 'PASS')
            self.assertEqual(good['libraries'][library]['affected_exact_pcs'], 1)
            self.assertEqual(good['holdouts']['shared_owner_copy'], 1)
            self.assertGreater(good['libraries'][library]['instructions_saved'], 0)
            data = bytearray(image.read_bytes())
            data[file_offset:file_offset+4] = bytes.fromhex('1f2003d5')  # valid A64 NOP, wrong baseline
            image.write_bytes(data)
            bad = profile(map_path, root, [census], root/'bad', _Reporter())
            self.assertEqual(bad['decision'], 'FAIL')
            self.assertEqual(bad['baseline_mismatched_exact_pcs'], 1)
            self.assertEqual(bad['promotion']['numerator'], 0)
            write_json(root/'unused-config.json', {})
            with self.assertRaisesRegex(InputError, 'byte gate must pass'):
                plan(root/'bad', root/'unused-config.json', root/'must-not-exist.json')
            self.assertFalse((root/'must-not-exist.json').exists())

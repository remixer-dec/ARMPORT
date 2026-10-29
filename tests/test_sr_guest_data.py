"""Imported Bionic data ownership through ARM relocation and real guest entry."""
import copy
import gzip
import json
import os
import platform
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

from elftools.elf.elffile import ELFFile

from armport.errors import InputError
from armport.io import stable_digest, write_json
from armport.sr_boundary import BoundaryImage, build_boundary_ledger, validate_boundary_ledger
from armport.sr_data_abi import NEW_DATA_SIZES, bionic_toupper_table
from armport.sr_image import SrGuestImageSpec, build_guest_images, load_boundary_ledger
from armport.sr_runtime import _RUNTIME_CORE_SOURCES
from armport.sr_thunkgen import ThunkDataInputs, build_thunk_plan, generate_thunk_kit, validate_thunk_plan

ROOT = Path(__file__).resolve().parents[1]
DATA = ('__dso_handle', '__page_size', '_toupper_tab_', '_ctype_', '__stack_chk_guard')


def _identity(value, key):
    value[key] = stable_digest({k: v for k, v in value.items() if k != key})


class SrGuestDataTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix='sr-guest-data-')
        cls.addClassCleanup(cls.temp.cleanup)
        cls.root = Path(os.environ.get('ARMPORT_DATA_TEST_OUTPUT', cls.temp.name))
        cls.root.mkdir(parents=True, exist_ok=True)
        source = cls.root/'imports.c'
        source.write_text('''typedef unsigned int u32;
extern void *__dso_handle;
extern unsigned int __page_size, __stack_chk_guard;
extern const short *_toupper_tab_;
extern const char *_ctype_;
char __sF[252] = {0x6d};
void *dso_address = &__dso_handle;
u32 read_data(void) {
 return (u32)&__dso_handle ^ __page_size ^ (u32)_toupper_tab_ ^ (u32)_ctype_ ^ __stack_chk_guard;
}
''')
        obj = cls.root/'imports.o'
        subprocess.run(['clang-19', '--target=armv7a-linux-androideabi24', '-fPIC',
                        '-fno-stack-protector', '-c', str(source), '-o', str(obj)], check=True, capture_output=True)
        cls.images = []
        for name in ('data_a.so', 'data_b.so'):
            library = cls.root/name
            subprocess.run(['arm-linux-gnueabihf-ld', '-shared', '-z', 'max-page-size=4096', str(obj), '-o', str(library)], check=True, capture_output=True)
            cls.images.append(BoundaryImage(name, library))
        cls.ledger = build_boundary_ledger(cls.images)
        cls.plan = build_thunk_plan(cls.ledger, stub_mode=False, data_mode='device_libc')
        write_json(cls.root/'boundary-ledger.json', cls.ledger)
        cls.specs = [SrGuestImageSpec(i.name, i.path, 0x14000000+n*0x20000) for n, i in enumerate(cls.images)]
        cls.prelink = build_guest_images(cls.specs, load_boundary_ledger(cls.root/'boundary-ledger.json'), cls.root/'prelinked')

    def test_01_actual_object_subset_and_relocation_ownership(self):
        imports = [e for e in self.ledger['entries'] if e['kind'] == 'import']
        self.assertEqual({e['symbol'] for e in imports}, set(DATA))
        self.assertTrue(all(e['boundary_class'] == 'DATA' for e in imports))
        self.assertEqual(self.plan['trampolines'], [])
        self.assertEqual({e['symbol'] for e in self.plan['data_objects']}, set(DATA))
        self.assertNotIn('__sF', {e['symbol'] for e in self.ledger['bindings']})
        self.assertEqual(self.prelink['decision'], 'PASS')
        addresses = {b['symbol']: b['guest_address'] for b in self.ledger['bindings']}
        counts = {}
        for image in self.images:
            with gzip.open(self.root/'prelinked'/(image.name+'.relocations.jsonl.gz'), 'rt') as stream:
                rows = [json.loads(line) for line in stream]
            for name in DATA:
                selected = [r for r in rows if r['symbol'] == name]
                self.assertTrue(selected)
                self.assertTrue(all(r['class'] == 'DATA' and r['result'] == addresses[name] for r in selected))
            counts[image.name] = len(rows)
        self.assertEqual(set(counts.values()), {6})
        print('GUEST_DATA_RELOCATIONS decision=PASS importers=2 slots=12 glob_dat=10 abs32=2')

    def test_02_data_provenance_width_range_and_coverage_near_misses(self):
        for field, value in [('size', 8), ('pointer_size', 8), ('backing_size', 1536),
                             ('mode', 'native_pointer'), ('provenance', 'guessed'),
                             ('backing_guest_address', 0x10000), ('guest_address', 0x10001)]:
            changed = copy.deepcopy(self.plan)
            target = next(e for e in changed['data_objects'] if e['symbol'] == '_toupper_tab_')
            target[field] = value; _identity(changed, 'thunk_plan_id')
            with self.subTest(field=field):
                with self.assertRaises(InputError): validate_thunk_plan(changed, ledger=self.ledger)
        for symbol in DATA:
            changed = copy.deepcopy(self.plan)
            changed['data_objects'] = [e for e in changed['data_objects'] if e['symbol'] != symbol]
            _identity(changed, 'thunk_plan_id')
            with self.assertRaises(InputError): validate_thunk_plan(changed, ledger=self.ledger)
        changed = copy.deepcopy(self.plan)
        next(e for e in changed['data_objects'] if e['symbol'] == '__page_size')['value'] = 16384
        _identity(changed, 'thunk_plan_id')
        with self.assertRaisesRegex(InputError, 'source-defined'): validate_thunk_plan(changed)
        for field, value in [('size', 8), ('guest_address', 0x900000),
                             ('class', 'G2G'), ('contents', '0000000000000000')]:
            changed = copy.deepcopy(self.ledger)
            next(e for e in changed['bindings'] if e['symbol'] == '__dso_handle')[field] = value
            _identity(changed, 'boundary_ledger_id')
            with self.assertRaisesRegex(InputError, 'LP32 binding'): validate_boundary_ledger(changed)
        with self.assertRaisesRegex(InputError, 'requires ARM32 device table'):
            generate_thunk_kit(self.ledger, self.root/'missing', stub_mode=False)
        with self.assertRaisesRegex(InputError, 'stub mode'):
            generate_thunk_kit(self.ledger, self.root/'invalid-stub', stub_mode=True, data_inputs=ThunkDataInputs(bytes(1536)))

    def test_03_actual_exporter_precedence_and_subset_generalization(self):
        owner_source = self.root/'owner.S'; owner_obj = self.root/'owner.o'; owner = self.root/'owner.so'
        owner_source.write_text('.data\n.global __page_size\n.type __page_size,%object\n.size __page_size,4\n__page_size: .word 4096\n')
        subprocess.run(['arm-linux-gnueabihf-as', str(owner_source), '-o', str(owner_obj)], check=True, capture_output=True)
        subprocess.run(['arm-linux-gnueabihf-ld', '-shared', '-z', 'max-page-size=4096', str(owner_obj), '-o', str(owner)], check=True, capture_output=True)
        linked = build_boundary_ledger([*self.images, BoundaryImage(owner.name, owner)])
        page = next(e for e in linked['entries'] if e.get('symbol') == '__page_size')
        self.assertEqual((page['boundary_class'], page['target_image']), ('G2G', owner.name))
        plan = build_thunk_plan(linked, stub_mode=False, data_mode='device_libc')
        self.assertNotIn('__page_size', {e['symbol'] for e in plan['data_objects']})
        for name in NEW_DATA_SIZES:
            source = self.root/(name+'.S'); obj = source.with_suffix('.o'); library = source.with_suffix('.so')
            source.write_text('.data\n.global reference\nreference: .word '+name+'\n')
            subprocess.run(['arm-linux-gnueabihf-as', str(source), '-o', str(obj)], check=True, capture_output=True)
            subprocess.run(['arm-linux-gnueabihf-ld', '-shared', '-z', 'max-page-size=4096', str(obj), '-o', str(library)], check=True, capture_output=True)
            ledger = build_boundary_ledger([BoundaryImage(library.name, library)])
            kit = self.root/('only-'+name)
            single = generate_thunk_kit(ledger, kit, stub_mode=False)
            self.assertEqual({e['symbol'] for e in single['data_objects']}, {name})
        # A same-named function is not admitted as a data object.
        bad = self.root/'bad-data.S'; bad_obj = bad.with_suffix('.o'); bad_library = bad.with_suffix('.so')
        bad.write_text('.text\n.global f\nf: bl __page_size\n.type __page_size,%function\n')
        subprocess.run(['arm-linux-gnueabihf-as', str(bad), '-o', str(bad_obj)], check=True, capture_output=True)
        subprocess.run(['arm-linux-gnueabihf-ld', '-shared', '-z', 'max-page-size=4096', str(bad_obj), '-o', str(bad_library)], check=True, capture_output=True)
        with self.assertRaisesRegex(InputError, 'incompatible LP32 object'):
            build_boundary_ledger([BoundaryImage(bad_library.name, bad_library)])

    @unittest.skipUnless(platform.machine() == 'aarch64', 'native production runtime')
    def test_04_generated_data_with_real_runtime_and_guest_loads(self):
        native = ROOT/'native/sr_thunk/tests'
        reference = native/'reference/bionic-data'
        kit = self.root/'kit'
        generate_thunk_kit(self.ledger, kit, stub_mode=False, data_inputs=ThunkDataInputs(bytes(range(256))*6))
        table_obj = self.root/'source-table.o'
        self._build('source-table', ['g++', '-U__LP64__', '-fPIC', '-c', str(reference/'ndk_cruft_data.cpp'), '-o', str(table_obj)])
        controls = self.root/'source-controls.c'
        controls.write_text('#include "'+str(reference/'sys-user.h')+'"\n#define CRT_LEGACY_WORKAROUND\n#define __dso_handle sr_source_dso\n#include "'+str(reference/'__dso_handle.h')+'"\nunsigned int sr_source_page_size = PAGE_SIZE;\n')
        provider = self.root/'source-data.so'
        self._build('source-provider', ['gcc', '-D_GNU_SOURCE', '-fPIC', '-shared', str(controls), str(table_obj), '-Wl,-Bsymbolic', '-o', str(provider)])
        # The production prelinker already proved every slot's value. Pass its
        # exact addresses to native translated loads; do not fabricate a GOT.
        header = self.root/'data-layout.h'
        records = {e['symbol']: e for e in self.plan['data_objects']}
        lines = []
        for symbol, record in records.items():
            lines.append('#define DATA_'+symbol+' '+str(record['guest_address'])+'U')
            if 'backing_guest_address' in record:
                lines.append('#define BACKING_'+symbol+' '+str(record['backing_guest_address'])+'U')
        spans = [(r['guest_address'], r['size']) for r in records.values()]
        spans += [(r['backing_guest_address'], r['backing_size']) for r in records.values() if 'backing_guest_address' in r]
        lines.append('static const uint32_t data_spans[][2] = {'+','.join('{%d,%d}' % p for p in spans)+'};')
        slots = []
        for spec in self.specs:
            with gzip.open(self.root/'prelinked'/(spec.name+'.relocations.jsonl.gz'), 'rt') as stream:
                rows = [json.loads(line) for line in stream]
            selected = {r['symbol']: spec.guest_base+r['offset'] for r in rows if r['type'] == 'R_ARM_GLOB_DAT'}
            slots.append([selected[s] for s in ('__page_size', '_toupper_tab_', '__dso_handle')])
        lines.append('static const uint32_t got_slots[2][3] = {'+','.join('{%d,%d,%d}' % tuple(p) for p in slots)+'};')
        header.write_text('\n'.join(lines)+'\n')
        runtime = ROOT/'native/sr_runtime'
        binary = self.root/'runtime-data'
        command = ['gcc', '-std=c11', '-D_GNU_SOURCE', '-O2', '-Wall', '-Wextra', '-Werror', '-pthread',
                   '-I', str(runtime), '-I', str(self.root), *[str(runtime/p) for p in (*_RUNTIME_CORE_SOURCES, 'sr_stubs.S')],
                   str(kit/'sr_boundary_data.c'), str(native/'guest_data_tests.c'), str(native/'guest_data_guest.S'), '-ldl', '-o', str(binary)]
        self._build('runtime-build', command)
        run = subprocess.run([str(binary), str(provider), *[str(self.root/'prelinked'/(i.name+'.srimg')) for i in self.images]], capture_output=True, text=True, timeout=45)
        (self.root/'contract-native.log').write_text(run.stdout+run.stderr)
        self.assertEqual(run.returncode, 0, run.stderr[-3000:])
        self.assertIn('GUEST_DATA decision=PASS', run.stdout)
        self.assertEqual(len(bionic_toupper_table()), 514)
        print(run.stdout.strip())

    def _build(self, label, command):
        result = subprocess.run(command, capture_output=True, text=True, timeout=60)
        (self.root/(label+'.log')).write_text(result.stdout+result.stderr)
        self.assertEqual(result.returncode, 0, result.stderr[-3000:])

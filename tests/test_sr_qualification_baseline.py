from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from armport.errors import InputError
from armport.io import write_jsonl
from armport.sr_qualify import qualification_census_records
from armport.sr_qualify_int import INTEGER_BINDINGS, build_integer_qualification_plan
from armport.sr_qualify_ctl import build_control_qualification_plan
from armport.sr_qualify_mem import build_memory_qualification_plan
from armport.sr_qualify_fp import build_fp_qualification_plan


class QualificationBaselineTests(unittest.TestCase):
    def record(self, library, word, pc, weight=1):
        return {'library': library, 'instance_key': {'isa': 'A32', 'encoding': word.to_bytes(4, 'little').hex(), 'it_cond': None},
                'form_key': {'base_mnemonic': 'mov'}, 'exemplar_pcs': [pc], 'pc_count': weight,
                'ownership_pc_counts': {'owned_packet': weight}}

    def test_extension_retains_old_ids_seeds_vectors_and_appends_new_instances(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            mb, fm = 'libMBExpMobile.so', 'libfmodex.so'
            a = self.record(mb, 0xe1a00001, 0x1000)
            b = self.record(fm, 0xe1a00002, 0x2000)
            added = self.record(mb, 0xe1a00003, 0x3000)
            old_mb, old_fm, new_mb = root/'old-mb', root/'old-fm', root/'new-mb'
            write_jsonl(old_mb, [a]); write_jsonl(old_fm, [b])
            weighted = {**a, 'pc_count': 9, 'ownership_pc_counts': {'owned_packet': 9}}
            write_jsonl(new_mb, [added, weighted])
            baseline = [old_mb, old_fm]
            old = build_integer_qualification_plan(baseline)
            current = build_integer_qualification_plan([old_fm, new_mb], baseline_censuses=baseline)
            self.assertEqual([c.instance_id for c in current.cases], [1, 2, 3])
            for before, after in zip(old.cases, current.cases):
                self.assertEqual(before.oracle_instance(), after.oracle_instance())
                self.assertEqual(before.host_landings, after.host_landings)
            self.assertEqual(current.cases[0].accepted_pc_count, 9)
            self.assertEqual(current.cases[-1].vector_count, 64)
            legacy = build_integer_qualification_plan([new_mb, old_fm])
            self.assertEqual(legacy.cases[0].template_instance.encoding, bytes.fromhex(added['instance_key']['encoding']))

    def test_missing_reclassified_duplicate_or_changed_admission_fails_closed(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            row = self.record('libMBExpMobile.so', 0xe1a00001, 0x1000)
            baseline, current = root/'baseline', root/'current'
            write_jsonl(baseline, [row])
            wrong_form = {**row, 'form_key': {'base_mnemonic': 'add'}}
            unadmitted = {**row, 'ownership_pc_counts': {'fallback_lookup_qualified': 1}}
            for records in ([wrong_form], [row, row], [unadmitted]):
                write_jsonl(current, records)
                with self.subTest(records=len(records)), self.assertRaises(InputError):
                    list(qualification_census_records([current], INTEGER_BINDINGS, reason_prefix='TEST', baseline_censuses=[baseline]))

    def test_control_extension_preserves_existing_requests_across_libraries(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            baseline, current = [], []
            for index, library in enumerate(('libMBExpMobile.so', 'libfmodex.so', 'libsr_guest_support.so')):
                row = self.record(library, 0xea000001, 0x2000)
                row['form_key'] = {'base_mnemonic': 'b'}
                added = self.record(library, 0xea000002, 0x3000)
                added['form_key'] = {'base_mnemonic': 'b'}
                old, new = root / f'old-{index}', root / f'new-{index}'
                write_jsonl(old, [row])
                write_jsonl(new, [added, row] if index == 1 else [row])
                baseline.append(old)
                current.append(new)
            before = build_control_qualification_plan(baseline)
            after = build_control_qualification_plan(current, baseline_censuses=baseline)
            self.assertEqual(after.cases[:len(before.cases)], before.cases)
            self.assertEqual(len(after.cases), len(before.cases) + 1)
            for case in before.cases:
                self.assertEqual(after.shapes[case.instance_id], before.shapes[case.instance_id])
                self.assertEqual(after.extra_pages.get(case.instance_id), before.extra_pages.get(case.instance_id))

    def test_memory_and_fp_extensions_preserve_old_cases_across_libraries(self):
        for builder, mnemonic, words in (
            (build_memory_qualification_plan, 'ldr', (0xe5910000, 0xe5912000)),
            (build_fp_qualification_plan, 'vadd', (0xee300a00, 0xee301a00)),
        ):
            with self.subTest(family=mnemonic), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                baseline, current = [], []
                for index, library in enumerate(('libMBExpMobile.so', 'libfmodex.so')):
                    row = self.record(library, words[0], 0x2000)
                    row['form_key'] = {'base_mnemonic': mnemonic}
                    added = self.record(library, words[1], 0x3000)
                    added['form_key'] = {'base_mnemonic': mnemonic}
                    old, new = root / f'old-{index}', root / f'new-{index}'
                    write_jsonl(old, [row])
                    write_jsonl(new, [added, row] if index == 0 else [row])
                    baseline.append(old)
                    current.append(new)
                before = builder(baseline)
                after = builder(current, baseline_censuses=baseline)
                self.assertEqual(after.cases[:len(before.cases)], before.cases)
                self.assertEqual(len(after.cases), len(before.cases) + 1)


if __name__ == '__main__':
    unittest.main()

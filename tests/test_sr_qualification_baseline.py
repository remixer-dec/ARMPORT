from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from armport.errors import InputError
from armport.io import write_jsonl
from armport.sr_qualify import qualification_census_records
from armport.sr_qualify_int import INTEGER_BINDINGS, build_integer_qualification_plan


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


if __name__ == '__main__':
    unittest.main()

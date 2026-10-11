from dataclasses import replace
from pathlib import Path
import tempfile
import unittest

from armport.errors import InputError
from armport.io import write_jsonl
from armport.sr_qualify_int import build_integer_qualification_plan
from armport.sr_qualification_rebase import extend_qualified_records


class QualificationRebaseTests(unittest.TestCase):
    def case(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)/'census'
            write_jsonl(path, [{'library': 'libMBExpMobile.so',
                'instance_key': {'isa': 'A32', 'encoding': '0100a0e1', 'it_cond': None},
                'form_key': {'base_mnemonic': 'mov'}, 'exemplar_pcs': [0x1000],
                'pc_count': 1, 'ownership_pc_counts': {'owned_packet': 1}}])
            return build_integer_qualification_plan([path]).cases[0]

    def record(self, case):
        return dict(instance_id=case.instance_id, status='qualified', vector_count=case.vector_count,
                    device_result_digest='a'*64, host_result_digest='a'*64,
                    accepted_pc_count=1, fallback_pc_count=0)

    def test_updates_only_weights_and_predeclares_new_cases(self):
        case = self.case(); record = self.record(case)
        weighted = replace(case, accepted_pc_count=9)
        added = replace(case, instance_id=case.instance_id+1, guest_pc=0x2000)
        result = extend_qualified_records([case], [weighted, added], {case.instance_id: record})
        self.assertEqual(result.fresh_cases, (added,))
        self.assertEqual(result.changed_weight_instances, 1)
        self.assertEqual(result.carried_records[0], dict(record, accepted_pc_count=9))
        self.assertEqual(record['accepted_pc_count'], 1)

    def test_changed_replay_or_incomplete_observations_fail_closed(self):
        case = self.case(); record = self.record(case)
        for current in (replace(case, vector_seed=case.vector_seed+1),
                        replace(case, guest_pc=case.guest_pc+4),
                        replace(case, vector_count=64)):
            with self.subTest(current=current.instance_id), self.assertRaises(InputError):
                extend_qualified_records([case], [current], {case.instance_id: record})
        for invalid in (dict(record, status='waived:alignment'),
                        dict(record, host_result_digest='b'*64),
                        dict(record, device_result_digest=None)):
            with self.assertRaises(InputError):
                extend_qualified_records([case], [case], {case.instance_id: invalid})
        with self.assertRaises(InputError):
            extend_qualified_records([case], [case, case], {case.instance_id: record})


if __name__ == '__main__':
    unittest.main()

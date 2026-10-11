from __future__ import annotations

import unittest
from dataclasses import replace

from armport.errors import InputError
from armport.sr_target_exec import SrObservation
from tools.sr_alignment_policy_probe import Form, classify, forms
from tools.sr_alignment_policy_publish import reconcile


class AlignmentPolicyProbeTests(unittest.TestCase):
    def observation(self):
        return SrObservation(tuple(range(16)), 0, 0, 0, 0, bytes(256), 1, 0, 0, 1,
                             0xFFFFFFFF, 0x14001004)

    def test_complete_and_sigbus_require_identical_fresh_observations(self):
        form = Form('arm-ldrd', 'arm', 'ldrd r0, r1, [r2]', 4)
        control = self.observation()
        fault = replace(control, outcome=3, signal_number=7, fault_guest_address=0x28002001)
        observations = [control, fault, fault, fault]
        record = classify(form, observations, observations)
        self.assertEqual([r['result'] for r in record['observations']], ['COMPLETE', 'SIGBUS', 'SIGBUS', 'SIGBUS'])
        changed = [control, replace(fault, core=(0,) * 16), fault, fault]
        with self.assertRaisesRegex(InputError, 'ORACLE_NONDETERMINISTIC'):
            classify(form, observations, changed)

    def test_incomplete_unexpected_and_faulting_control_fail_closed(self):
        form = Form('arm-ldrd', 'arm', 'ldrd r0, r1, [r2]', 4)
        control = self.observation()
        with self.assertRaisesRegex(InputError, 'INCOMPLETE'):
            classify(form, [control] * 3, [control] * 3)
        fault = replace(control, outcome=3, signal_number=7)
        with self.assertRaisesRegex(InputError, 'ALIGNED_CONTROL'):
            classify(form, [fault] * 4, [fault] * 4)
        illegal = replace(control, outcome=3, signal_number=4)
        with self.assertRaisesRegex(InputError, 'UNEXPECTED_OUTCOME'):
            classify(form, [control, illegal, control, control], [control, illegal, control, control])

    def test_declaration_covers_modes_stack_and_exclusive_widths(self):
        declared = forms()
        self.assertEqual(len({f.label for f in declared}), len(declared))
        labels = {f.label for f in declared}
        for operation in ('ldm', 'stm'):
            for mode in ('ia', 'ib', 'da', 'db'):
                for base in (2, 13):
                    self.assertIn(f'arm-{operation}{mode}-r{base}', labels)
        for isa in ('arm', 'thumb'):
            for operation in ('ldrex', 'strex'):
                for suffix in ('', 'b', 'h', 'd'):
                    self.assertIn(f'{isa}-{operation}{suffix}', labels)
            for operation in ('vldr', 'vstr'):
                for width in ('s', 'd'):
                    self.assertIn(f'{isa}-{operation}-{width}-r13', labels)

    def test_waiver_reconciliation_requires_same_instruction_and_qualified_evidence(self):
        instance = {'isa': 'A32', 'encoding': 'd08088e1', 'it_cond': None}
        key = {'base_mnemonic': 'ldrd'}
        old = {'forms': [{'form_key': key, 'instances': [{
            'instance_id': 1, 'instance': instance, 'status': 'waived:misaligned_multi_register',
            'reason': 'misaligned_multi_register'}]}]}
        current = {'forms': [{'form_key': key, 'instances': [{
            'instance_id': 2, 'instance': instance, 'status': 'qualified'}]}]}
        self.assertEqual(reconcile(old, current)[0]['current_instance_ids'], [2])
        current['forms'][0]['instances'][0]['instance'] = {**instance, 'encoding': 'd09088e1'}
        with self.assertRaisesRegex(InputError, 'qualification missing'):
            reconcile(old, current)
        current['forms'][0]['instances'][0]['instance'] = instance
        current['forms'][0]['instances'][0]['status'] = 'waived:misaligned_multi_register'
        with self.assertRaisesRegex(InputError, 'qualification missing'):
            reconcile(old, current)


if __name__ == '__main__':
    unittest.main()

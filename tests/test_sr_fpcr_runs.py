"""NEON standard-FPSCR runs (sr_engine_fpcr): exact ARM state, patches, stops.

docs/SR_EXTERNAL_IDEAS_PLAN_20261211.md §5.3a. Runs share one FPCR switch
pair on the hot path; cold PCs keep the per-operation switches.
"""
from dataclasses import replace
from pathlib import Path
import struct
import tempfile
import unittest

from armport.sr_engine_fpcr import RULE, lower_fpcr_runs
from armport.sr_engine_ir import Lowering
from armport.sr_engine_lowering import lower_regions
from armport.sr_target_exec import (NativeTargetExecutor, SrMappedPage,
    build_native_executor, deterministic_selftest_state)
from tests import test_sr_optimization_delivery as delivery
from tests.test_sr_optimization_delivery import executable_plan, source_sequence

# A scalar VFP operation after the run observes the restored ARM mode.
RUN = ['vcvt.f32.s32 q1,q1', 'add r0,r0,#1', 'vadd.f32 q2,q1,q3', 'vmla.f32 q4,q2,q5',
       'vmul.f32 q6,q4,d0[1]', 'vld1.32 {d0,d1},[r4]', 'vsub.f32 q7,q6,q1', 'vadd.f32 s0,s1,s2']


def _hot_fpcr_writes(plan):
    return sum(line.strip().startswith('msr fpcr') for body in plan.bodies for line in body)


class FpcrRuns(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.executor = NativeTargetExecutor(build_native_executor(Path(cls.temp.name)/'exec.so'))

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def plan(self, source, *, entries=(), owned=True):
        pcs, results, decoded, bindings = source_sequence(source)
        plan = lower_regions(pcs, [results[p.rva].lines for p in pcs],
            results if owned else {}, decoded=decoded if owned else {},
            status_bindings=bindings, entries=set(entries), version='region-v2',
            fp_status_liveness=True, outline_cold=True)
        eager = Lowering(tuple(results[p.rva].lines for p in pcs), tuple(() for _ in pcs), {})
        return pcs, plan, eager

    def states(self):
        # Denormal, NaN, infinity, signed zero and ordinary lanes, in every
        # rounding mode with FZ and DN on and off.
        lanes = (0x00000001, 0x807fffff, 0x7fc00001, 0x7f800000, 0x80000000,
                 0x3f800001, 0x7f7fffff, 0xbfc00000)
        vectors = struct.pack('<64I', *(lanes[(i * 3 + i // 8) % len(lanes)] for i in range(64)))
        states = []
        for rounding in range(4):
            for fz in range(2):
                for dn in range(2):
                    state = deterministic_selftest_state(len(states))
                    core = list(state.core)
                    core[4] = 0x28000000
                    states.append(replace(state, core=tuple(core), vectors=vectors,
                        fpscr=(rounding << 22) | (fz << 24) | (dn << 25) | 0x10))
        return states

    def check(self, pcs, plan, eager, states, pages):
        checker = delivery.AllocationDelivery()
        checker.executor = self.executor
        checker.check_arm(pcs, plan, states, pages)
        for index in range(len(pcs)):
            actual = self.executor.execute(executable_plan(pcs, plan, interrupt_after=index),
                states, guest_pc=0x10001000, guest_instruction_size=4, pages=pages)
            expected = self.executor.execute(executable_plan(pcs, eager, interrupt_after=index),
                states, guest_pc=0x10001000, guest_instruction_size=4, pages=pages)
            self.assertEqual(actual, expected, index)
        for index, pc in enumerate(pcs):
            if index not in plan.regions:
                continue
            actual = self.executor.execute(executable_plan(pcs, plan, cold_entry=pc.rva),
                states, guest_pc=0x10001000, guest_instruction_size=4, pages=pages)
            expected = self.executor.execute(executable_plan(pcs, eager,
                prefix=(f'b .Lg_{pc.rva:08x}',)), states, guest_pc=0x10001000,
                guest_instruction_size=4, pages=pages)
            self.assertEqual(actual, expected, index)

    def test_run_switches_once_and_keeps_exact_arm_state_cold_entries_and_stops(self):
        pcs, plan, eager = self.plan(RUN)
        members = [i for i, rules in enumerate(plan.rules) if RULE in rules]
        self.assertEqual(members, list(range(7)))
        self.assertEqual(plan.counts['fpcr_writes_removed'], 8)
        self.assertEqual(_hot_fpcr_writes(plan), 2)
        pages = [SrMappedPage(0x28000000, struct.pack('<4f', 0.5, -1.0, 1e-39, 3.0) + bytes(4080))]
        self.check(pcs, plan, eager, self.states(), pages)

    def test_runs_of_two_and_contiguous_operations_generalize(self):
        for source in (['vadd.f32 q2,q1,q3', 'vmul.f32 q4,q2,q5'],
                       ['vadd.f32 q2,q1,q3'] * 18):
            pcs, plan, eager = self.plan([*source, 'vadd.f32 s0,s1,s2'])
            self.assertEqual(plan.counts['fpcr_run_pcs'], len(source))
            self.assertEqual(_hot_fpcr_writes(plan), 2)
            self.check(pcs, plan, eager, self.states(), ())

    def test_single_operations_and_mode_observers_split_runs(self):
        for source in (['vadd.f32 q2,q1,q3', 'vadd.f32 s0,s1,s2', 'vmul.f32 q4,q2,q5'],
                       ['vadd.f32 q2,q1,q3', 'vmrs r2,fpscr', 'vmul.f32 q4,q2,q5'],
                       ['vadd.f32 q2,q1,q3', 'vcvt.s32.f32 s4,s5', 'vmul.f32 q4,q2,q5'],
                       ['vadd.f32 q2,q1,q3', 'bl 0x2000', 'vmul.f32 q4,q2,q5'],
                       ['vadd.f32 q2,q1,q3']):
            _, plan, _ = self.plan(source)
            self.assertFalse(plan.counts.get('fpcr_run_regions', 0), source)

    def test_branch_target_and_unowned_pcs_are_boundaries(self):
        source = ['vadd.f32 q2,q1,q3', 'vmul.f32 q4,q2,q5', 'vsub.f32 q6,q4,q1']
        _, plan, _ = self.plan(source, entries=(0x1004,))
        self.assertFalse(plan.regions.get(0))   # one operation before the target
        self.assertEqual(plan.counts.get('fpcr_run_pcs'), 2)
        _, plan, _ = self.plan(source, owned=False)
        self.assertFalse(plan.counts.get('fpcr_run_regions', 0))

    def test_members_never_name_x14(self):
        pcs, results, decoded, _ = source_sequence(['vadd.f32 q2,q1,q3', 'add r0,r0,#1',
                                                    'vmul.f32 q4,q2,q5'])
        bodies = [results[p.rva].lines for p in pcs]
        for changed in ((*bodies[1], 'mov w14, #3'), (*bodies[1], 'mrs x14, nzcv', 'msr nzcv, x14')):
            trial = list(bodies)
            trial[1] = changed
            _, _, regions, _ = lower_fpcr_runs(pcs, trial, results, decoded, (), {}, routing_cost=0)
            self.assertEqual(regions, {})
        _, _, regions, _ = lower_fpcr_runs(pcs, bodies, results, decoded, (), {}, routing_cost=0)
        self.assertEqual(sorted(regions), [0, 1, 2])


if __name__ == '__main__':
    unittest.main()

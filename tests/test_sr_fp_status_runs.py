"""Exact source-state and patch/fault delivery checks for sticky-status runs."""
from dataclasses import replace
from pathlib import Path
import signal
import struct
import tempfile
import unittest

from armport.sr_engine_ir import Lowering
from armport.sr_engine_lowering import lower_regions
from armport.sr_fp_liveness import lower_lazy_status
from armport.sr_target_exec import (NativeTargetExecutor, SrMappedPage,
    build_native_executor, deterministic_selftest_state)
from tests import test_sr_optimization_delivery as delivery
from tests.test_sr_optimization_delivery import executable_plan, source_sequence


class ExactStatusRuns(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory()
        cls.executor = NativeTargetExecutor(build_native_executor(Path(cls.temp.name)/'exec.so'))

    @classmethod
    def tearDownClass(cls):
        cls.temp.cleanup()

    def check_arm(self, pcs, plan, states, pages=()):
        checker = delivery.AllocationDelivery()
        checker.executor = self.executor
        checker.check_arm(pcs, plan, states, pages)

    def plan(self, source, *, entries=(), owned=True, outline=True):
        pcs, results, decoded, bindings = source_sequence(source)
        plan = lower_regions(pcs, [results[p.rva].lines for p in pcs],
            results if owned else {}, decoded=decoded if owned else {},
            status_bindings=bindings, entries=set(entries), version='region-v2',
            fp_status_liveness=True, outline_cold=outline)
        eager = Lowering(tuple(results[p.rva].lines for p in pcs), tuple(() for _ in pcs), {})
        return pcs, plan, eager

    def states(self, *, double=False):
        values = ((1, 0x7ff0000000000001, 0x7fefffffffffffff, 0x8000000000000000,
                   0x3ff0000000000001, 0x7ff0000000000000) if double else
                  (1, 0x7f800001, 0x7f7fffff, 0x80000000, 0x3f800001, 0x7f800000))
        values += tuple(int.from_bytes(struct.pack('<d' if double else '<f', value), 'little')
                        for value in (-1.5, 1.5, 2.5, 2147483648.0, 4294967295.5, 4294967296.0))
        states = []
        for rounding in range(4):
            for fz in range(2):
                for dn in range(2):
                    for bits, initial in ((b, f) for b in values for f in (0, 0x80, 0x0800009f)):
                        state = deterministic_selftest_state(len(states))
                        core = list(state.core)
                        core[4:6] = [0x28000000, 0x28001000]
                        states.append(replace(state, core=tuple(core),
                            fpscr=(rounding<<22)|(fz<<24)|(dn<<25)|0xa0000000|initial,
                            vectors=struct.pack('<Q' if double else '<I', bits)*(32 if double else 64)))
        return states

    def test_conversion_and_fused_commits_defer_with_exact_arm_fpscr_in_every_mode(self):
        for source, double in (([
                'vcvt.s32.f32 s5,s3', 'vcvtr.u32.f32 s6,s3',
                'vcvt.f64.f32 d7,s3', 'vfma.f32 s4,s3,s5', 'vfms.f32 s7,s3,s6'], False),
                (['vcvt.s32.f64 s5,d3', 'vcvtr.u32.f64 s6,d3',
                  'vcvt.f32.f64 s7,d3', 'vfma.f64 d4,d3,d5', 'vfms.f64 d7,d3,d6'], True)):
            pcs, plan, _ = self.plan([*source, 'vmrs APSR_nzcv,fpscr', 'vmrs r2,fpscr'], owned=False)
            for i in range(len(source)):
                self.assertIn('lazy-scalar-status', plan.rules[i])
                self.assertFalse(any('fpsr' in line for line in plan.bodies[i]))
            self.check_arm(pcs, plan, self.states(double=double))

    def test_predicated_conversion_and_fused_paths_match_taken_and_skipped_arm(self):
        pcs, plan, _ = self.plan(['vcvtne.s32.f32 s5,s3',
            'vfmaeq.f32 s4,s3,s5', 'vcvtreq.u32.f32 s6,s3', 'vmrs r2,fpscr'], owned=False)
        for i in range(3):
            self.assertIn('lazy-scalar-status', plan.rules[i])
        self.check_arm(pcs, plan, self.states())

    def test_environment_writes_and_unbound_transfers_remain_observers(self):
        pcs, results, decoded, _ = source_sequence(['vcvt.s32.f32 s5,s3'])
        result = results[pcs[0].rva]
        for prefix in (('msr fpsr, x11',), ('msr fpcr, x11',), ('bl native',)):
            body, rule = lower_lazy_status(pcs[0], (*prefix, *result.lines),
                replace(result, lines=(*prefix, *result.lines)), decoded[pcs[0].rva])
            self.assertEqual(rule, 'fp-status-observation')
            self.assertLess(body.index('mrs x11, fpsr'), body.index(prefix[0]))

    def test_marker_run_reduces_hot_instructions_and_keeps_exact_cold_and_signal_states(self):
        source = ['vcvt.f32.s32 s3,s3', 'cmp r0,#0', 'vcvt.s32.f32 s6,s3',
            'vldr s8,[r4]', 'vfma.f32 s4,s3,s6', 'vstr s4,[r5]',
            'vcvt.f32.s32 s5,s6', 'vfms.f32 s7,s3,s5', 'vcvt.s32.f32 s9,s7']
        pcs, plan, eager = self.plan(source)
        self.assertEqual(plan.counts['status_markers_removed'], 5)
        self.assertGreater(plan.counts['status_marker_common_path_saved'], 0)
        self.assertEqual(sum(s == 'str w11, [x15, #12]' for b in plan.bodies for s in b), 1)
        self.assertEqual(len(plan.cold_bodies), len(pcs))
        pages = [SrMappedPage(0x28000000, struct.pack('<f', 0.25)+bytes(4092)),
                 SrMappedPage(0x28001000, bytes(4096))]
        states = self.states()
        self.check_arm(pcs, plan, states, pages)
        # Interrupt after each source PC, before any final observation. The
        # independent eager bodies provide the exact architectural snapshot.
        for index in range(len(pcs)):
            actual = self.executor.execute(executable_plan(pcs, plan, interrupt_after=index),
                states[:6], guest_pc=0x10001000, guest_instruction_size=4, pages=pages)
            expected = self.executor.execute(executable_plan(pcs, eager, interrupt_after=index),
                states[:6], guest_pc=0x10001000, guest_instruction_size=4, pages=pages)
            self.assertEqual(actual, expected)
        # A patch can independently enter any retained cold PC with arbitrary
        # input state; no earlier hot marker or private scratch may be needed.
        for pc in pcs:
            actual = self.executor.execute(executable_plan(pcs, plan, cold_entry=pc.rva),
                states[:6], guest_pc=0x10001000, guest_instruction_size=4, pages=pages)
            expected = self.executor.execute(executable_plan(pcs, eager,
                prefix=(f'b .Lg_{pc.rva:08x}',)), states[:6], guest_pc=0x10001000,
                guest_instruction_size=4, pages=pages)
            self.assertEqual(actual, expected)

    def test_status_run_preserves_fault_pc_memory_order_and_all_status_bits(self):
        source = ['vcvt.f32.s32 s3,s3', 'vcvt.s32.f32 s6,s3',
            'vstr s6,[r5]', 'vldr s8,[r4]', 'vfma.f32 s4,s3,s6',
            'vcvt.f32.s32 s5,s6', 'vfms.f32 s7,s3,s5', 'vcvt.s32.f32 s9,s7']
        pcs, plan, eager = self.plan(source)
        self.assertGreater(plan.counts['status_markers_removed'], 0)
        for read_offset, mapped in ((1, True), (0, False)):
            states = []
            for state in self.states()[:6]:
                core = list(state.core)
                core[4] += read_offset
                states.append(replace(state, core=tuple(core)))
            pages = [SrMappedPage(0x28001000, bytes(4096))]
            if mapped:
                pages.append(SrMappedPage(0x28000000, bytes(4096)))
            actual = self.executor.execute(executable_plan(pcs, plan), states,
                guest_pc=0x10001000, guest_instruction_size=4, pages=pages)
            expected = self.executor.execute(executable_plan(pcs, eager), states,
                guest_pc=0x10001000, guest_instruction_size=4, pages=pages)
            self.assertEqual(actual, expected)
            for outcome in actual:
                # Alignment BRKs carry their exact source PC. The raw-body
                # executor has no ELF reverse map for an ordinary SIGSEGV;
                # that path reports the supplied execution PC in both plans.
                self.assertEqual(outcome.guest_pc, 0x1000100c if mapped else 0x10001000)
                self.assertEqual(outcome.signal_number, signal.SIGBUS if mapped else signal.SIGSEGV)
                self.assertEqual(outcome.fault_guest_address, states[0].core[4])
                self.assertTrue(outcome.memory_delta)

    def test_marker_runs_reject_interior_entries_unowned_pcs_and_unprofitable_layouts(self):
        source = ['vcvt.f32.s32 s3,s3']*6
        for options in ({'entries': range(0x1000, 0x1018, 4)}, {'owned': False}):
            _, plan, _ = self.plan(source, **options)
            self.assertFalse(plan.counts.get('status_marker_regions', 0))
        _, plan, _ = self.plan(source[:2], outline=False)
        self.assertFalse(plan.counts.get('status_marker_regions', 0))

    def test_marker_runs_reject_hidden_exits_and_context_word_changes(self):
        from armport.sr_engine_status import lower_status_runs
        pcs, results, decoded, _ = source_sequence(['vcvt.f32.s32 s3,s3']*6)
        bodies, status_rules = [], {}
        for i, pc in enumerate(pcs):
            body, rule = lower_lazy_status(pc, results[pc.rva].lines,
                                          results[pc.rva], decoded[pc.rva])
            bodies.append(body)
            status_rules[i] = (rule,)
        for opaque in ('b .Lexternal', 'br x16', 'str wzr, [x15, #12]'):
            changed = list(bodies)
            changed[2] = (*changed[2], opaque)
            plan, _, regions, counts = lower_status_runs(pcs, changed, results,
                decoded, (), (), status_rules, routing_cost=0)
            self.assertEqual(plan[2], changed[2])
            self.assertNotIn(2, regions)
            self.assertTrue(regions)
            self.assertGreater(counts.get('status_marker_regions', 0), 0)
            self.assertTrue(all(region['last_rva'] < pcs[2].rva or region['entry_rva'] > pcs[2].rva
                                for region in regions.values()))


if __name__ == '__main__':
    unittest.main()

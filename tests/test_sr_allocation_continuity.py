"""Allocation delivery checks, including descriptor-visible dead values."""
from collections import Counter
from dataclasses import replace
from pathlib import Path
import signal
import struct
import tempfile
import unittest

from armport.sr_engine_ir import Lowering
from armport.sr_engine_lanes import (
    optimize_scalar_fragments, rewrite_scalar_instruction, rewrite_scalar_region,
)
from armport.sr_engine_lowering import lower_regions
from armport.sr_target_exec import (NativeTargetExecutor, SrMappedPage,
    build_native_executor, deterministic_selftest_state)
from tests import test_sr_optimization_delivery as delivery


class AllocationContinuity(unittest.TestCase):
    def test_double_views_require_both_split_siblings_and_preserve_live_inputs(self):
        for vector in (0, 7, 15):
            for lane in (0, 1):
                lines = (f'mov d16, v{vector}.d[{lane}]', 'fadd d17, d16, d16',
                         f'mov v{(vector+1)%16}.d[0], v17.d[0]')
                split = {(vector, 's', 2*lane): 16, (vector, 's', 2*lane+1): 17}
                outcome = rewrite_scalar_region(lines, {}, (24, 25), fixed_homes=split)
                self.assertIsNotNone(outcome)
                self.assertIn('mov v24.s[1], v17.s[0]', outcome[0])
                self.assertFalse(any(line.startswith(('fmov s16,', 'fmov s17,')) for line in outcome[0]))
                for partial in ({(vector, 's', 2*lane): 16}, {(vector, 's', 2*lane+1): 17}):
                    self.assertIsNone(rewrite_scalar_region(lines, {}, (24, 25), fixed_homes=partial))
                # Two S writes expose a torn D to a signal at a host boundary.
                writing = (*lines[:-1], f'mov v{vector}.d[{lane}], v17.d[0]')
                self.assertIsNone(rewrite_scalar_region(writing, {}, (24, 25), fixed_homes=split))

    def test_low_lane_copies_survive_a_write_to_their_source(self):
        # A cached low lane names the guest vector itself (registers below 16).
        swap = ('mov d18, v0.d[1]', 'mov d19, v0.d[0]', 'mov v0.d[0], v18.d[0]', 'mov v0.d[1], v19.d[0]')
        rewritten, _ = rewrite_scalar_instruction(swap)
        self.assertEqual(rewritten[-1], 'mov v0.d[1], v17.d[0]')
        self.assertIn('mov d17, v0.d[0]', rewritten[:2])
        # The copy is read after its source changed: whole, by an S half, in place.
        copies = (['vmov.f32 s7,s0', 'vadd.f32 s0,s4,s5', 'vmul.f32 s9,s7,s7'],
                  ['vmov.f64 d3,d0', 'vadd.f32 s1,s4,s5', 'vadd.f64 d5,d3,d4'],
                  ['vmov.f64 d3,d0', 'vmov.f32 s0,s9', 'vadd.f64 d5,d3,d4'],
                  ['vswp d0,d1', 'vadd.f64 d5,d0,d1', 'vswp d1,d0'])
        inputs = [replace(deterministic_selftest_state(index), fpscr=0, vectors=struct.pack(
            '<64f', *((index + 1) * (lane - 31) / 7 for lane in range(64)))) for index in range(3)]
        with tempfile.TemporaryDirectory() as directory:
            checker = delivery.AllocationDelivery()
            checker.executor = NativeTargetExecutor(build_native_executor(Path(directory)/'exec.so'))
            for copy in copies:
                source = copy + ['vadd.f32 s20,s20,s21', 'vmul.f32 s21,s20,s20']*6
                pcs, results, decoded, bindings = delivery.source_sequence(source)
                for unobserved in (False, True):
                    plan = lower_regions(pcs, [results[p.rva].lines for p in pcs], results,
                        decoded=decoded, version='region-v2', fp_status_liveness=True,
                        fp_status_unobserved=unobserved, status_bindings=bindings, outline_cold=True)
                    with self.subTest(copy=copy, unobserved=unobserved):
                        checker.check_arm(pcs, plan, inputs, fpscr_mask=0 if unobserved else 0xffffffff)

    def test_cost_selected_split_aliases_replay_exact_state_faults_and_snapshots(self):
        from tests.test_sr_allocation_cfg import states
        source = (['vadd.f32 s2,s2,s3', 'vadd.f32 s3,s3,s2']*12
                  + ['vadd.f64 d2,d1,d1', 'vmov r0,r1,d1']
                  + ['vadd.f32 s2,s2,s3', 'vadd.f32 s3,s3,s2']*12
                  + ['vstr d1,[r5]'])
        pcs, results, decoded, bindings = delivery.source_sequence(source)
        plan = lower_regions(pcs, [results[p.rva].lines for p in pcs], results,
            decoded=decoded, version='region-v2', fp_status_liveness=True,
            status_bindings=bindings, outline_cold=True)
        self.assertGreater(plan.counts.get('promoted_split_double_homes', 0), 0)
        inputs = states(branches=(0,))
        eager = Lowering(tuple(results[p.rva].lines for p in pcs), tuple(() for _ in pcs), {})
        pages = [SrMappedPage(0x28001000, bytes(4096))]
        with tempfile.TemporaryDirectory() as directory:
            checker = delivery.AllocationDelivery()
            checker.executor = NativeTargetExecutor(build_native_executor(Path(directory)/'exec.so'))
            checker.check_arm(pcs, plan, inputs, pages)
            for stop in (0, 23, 24, 25, len(pcs)-2):
                observations = [checker.executor.execute(
                    delivery.executable_plan(pcs, candidate, interrupt_after=stop), inputs,
                    guest_pc=0x10001000, guest_instruction_size=4, pages=pages)
                    for candidate in (eager, plan)]
                self.assertEqual(*observations)
            for address, number in ((0x28001001, signal.SIGBUS), (0x28002000, signal.SIGSEGV)):
                core = list(inputs[0].core)
                core[5] = address
                state = replace(inputs[0], core=tuple(core))
                observations = [checker.executor.execute(delivery.executable_plan(pcs, candidate),
                    [state], guest_pc=0x10001000, guest_instruction_size=4, pages=pages)[0]
                    for candidate in (eager, plan)]
                self.assertEqual(*observations)
                self.assertEqual(observations[0].signal_number, number)

    def test_lane_indices_are_not_memory_writeback_and_true_writeback_stays_opaque(self):
        from armport.sr_a64 import instruction_facts
        for line, reads, writes in (
                ('mov v0.s[0], v24.s[0]', {32, 56}, {32}),
                ('ld1 {v1.s}[0], [x13]', {33, 13}, {33}),
                ('str s24, [x13]', {56, 13}, set())):
            self.assertEqual(instruction_facts(line), (reads, writes, False))
        for line in ('ldr s24, [x13], #4', 'ldr s24, [sp], #4',
                     'ld1 {v1.s}[0], [x13], #4', 'ldr s24, [x13, #4]!',
                     'str s24, [x13], #4', 'str s24, [sp, #4]!',
                     'st1 {v1.s}[0], [x13], #4'):
            self.assertEqual(instruction_facts(line), (set(range(64)), set(), False))

    def test_low_reads_use_shared_homes_only_without_stale_or_live_aliases(self):
        for kind in ('s', 'd'):
            for vector in (0, 3, 15):
                home = (vector, kind, 0)
                lines = (f'mov {kind}16, v{vector}.{kind}[0]',
                         f'fadd {kind}17, {kind}16, {kind}16')
                diagnostics = Counter()
                actual = rewrite_scalar_region(lines, {}, (24, 25),
                    direct_low_lanes=True, diagnostics=diagnostics)
                self.assertEqual(actual, ((f'fadd {kind}24, {kind}{vector}, {kind}{vector}',), 1))
                self.assertEqual(diagnostics['promoted_direct_low_reads'], 1)
                # Legacy callers retain the original opt-in boundary.
                legacy = rewrite_scalar_region(lines, {}, (24, 25))
                self.assertIn(f'mov {kind}24, v{vector}.{kind}[0]', legacy[0])
                # An overlapping promoted alias has a stale shared home.
                alias = (vector, 'd', 0) if kind == 's' else (vector, 's', 0)
                actual = rewrite_scalar_region(lines, {}, (24, 25),
                    direct_low_lanes=True, fixed_homes={alias: 16})
                if kind == 'd':
                    self.assertIsNone(actual)  # D spans a separately promoted S.
                else:
                    self.assertFalse(any(f'{kind}{vector},' in line for line in actual[0]))
        lines = ('mov s16, v0.s[0]', 'mov s17, v1.s[0]',
                 'mov v0.s[0], v17.s[0]', 'fadd s18, s16, s17')
        actual = rewrite_scalar_region(lines, {}, (24, 25, 26), direct_low_lanes=True)
        self.assertEqual(actual[0][0], 'mov s24, v0.s[0]')
        self.assertNotIn('fadd s25, s0, s1', actual[0])

    def test_fragment_liveness_folds_dead_loads_and_preserves_real_consumers(self):
        first = ('ldr s24, [x12]', 'mov v0.s[0], v24.s[0]')
        bodies = {0: first, 1: ('ldr s24, [x13]', 'mov v1.s[0], v24.s[0]')}
        actual, counts = optimize_scalar_fragments(bodies, ())
        self.assertEqual(counts['lane-load'], 2)
        self.assertEqual(actual[0], ('ld1 {v0.s}[0], [x12]',))
        self.assertEqual(actual[1], ('ld1 {v1.s}[0], [x13]',))
        # Fixed homes remain observable through descriptors even without
        # ordinary consumers. Later scalar/whole-vector/opaque uses also keep
        # scratch definitions; an intervening definition kills the old value.
        self.assertEqual(optimize_scalar_fragments({0: first}, (24,))[0][0], first)
        for tail in (('str s24, [x13]',), ('fcvt d25, s24',),
                     ('mov v1.16b, v24.16b',), ('movi v31.4s, #0',),
                     ('cbz w0, .Lskip', 'str s24, [x13]', '.Lskip:')):
            with self.subTest(tail=tail):
                self.assertEqual(optimize_scalar_fragments({0: first, 1: tail}, ())[0][0], first)

    def test_lane_memory_reuses_cached_bases_without_invalid_offset_forms(self):
        from armport.sr_engine_addresses import _fold_accesses
        for op in ('ld1', 'st1'):
            for kind, lanes in (('s', 4), ('d', 2)):
                for vector in (0, 15, 31):
                    for lane in range(lanes):
                        line = f'{op} {{v{vector}.{kind}}}[{lane}], [x12]'
                        self.assertEqual(_fold_accesses((line,), 'x4', 0),
                            (f'{op} {{v{vector}.{kind}}}[{lane}], [x4]',))
                        for offset in (-4, 4, 4096):
                            self.assertIsNone(_fold_accesses((line,), 'x4', offset))
                for near in (f'{op} {{v0.{kind}}}[{lanes}], [x12]',
                             f'{op} {{v32.{kind}}}[0], [x12]',
                             f'{op} {{v0.{kind}}}[0], [x12], #4'):
                    self.assertIsNone(_fold_accesses((near,), 'x4', 0))
        self.assertIsNone(_fold_accesses(('ld1 {v0.s}[0], [x12]', 'str x12, [x12]'), 'x4', 0))

    def test_real_regions_deliver_folds_with_exact_state_signals_and_faults(self):
        source = (['vldr s0,[r4]'] + ['vadd.f32 s7,s7,s7'] * 12
                  + ['vldr s0,[r4,#4]'] + ['vadd.f32 s7,s7,s7'] * 12
                  + ['vstr s1,[r5]'])
        pcs, results, decoded, _ = delivery.source_sequence(source)
        from armport.sr_engine_lowering import lower_regions
        plan = lower_regions(pcs, [results[p.rva].lines for p in pcs], results,
            decoded=decoded, version='region-v2', fp_status_liveness=True, outline_cold=True)
        self.assertGreater(plan.counts.get('promoted_dead_lane_loads_folded', 0), 0)
        self.assertGreater(plan.counts.get('promoted_dead_lane_stores_folded', 0), 0)
        self.assertEqual(plan.counts['promoted_regions'], 1)
        eager = Lowering(tuple(results[p.rva].lines for p in pcs), tuple(() for _ in pcs), {})
        states = []
        for i, (mode, bits) in enumerate((m, b) for m in
                ((r << 22) | (fz << 24) | (dn << 25)
                 for r in range(4) for fz in range(2) for dn in range(2))
                for b in (1, 0x7f812345, 0x7f7fffff, 0x80000000)):
            state = deterministic_selftest_state(i)
            core = list(state.core)
            core[4:6] = [0x28000080, 0x28001080]
            states.append(replace(state, core=tuple(core), fpscr=mode | 0x68000080,
                vectors=struct.pack('<I', bits) * 64))
        pages = [SrMappedPage(0x28000000, bytes(range(256)) * 16),
                 SrMappedPage(0x28001000, bytes(4096))]
        with tempfile.TemporaryDirectory() as directory:
            checker = delivery.AllocationDelivery()
            checker.executor = NativeTargetExecutor(build_native_executor(Path(directory) / 'exec.so'))
            checker.check_arm(pcs, plan, states, pages)
            for stop in (0, 1, 12, 13, len(pcs) - 1):
                observations = [checker.executor.execute(
                    delivery.executable_plan(pcs, candidate, interrupt_after=stop), states,
                    guest_pc=0x10001000, guest_instruction_size=4, pages=pages)
                    for candidate in (eager, plan)]
                self.assertEqual(*observations)
            for address, number, fault_address in ((0x28000ffc, signal.SIGSEGV, 0x28001000),
                                                   (0x28000081, signal.SIGBUS, 0x28000081)):
                state = states[0]
                core = list(state.core)
                core[4] = address
                state = replace(state, core=tuple(core))
                observations = [checker.executor.execute(delivery.executable_plan(pcs, candidate),
                    [state], guest_pc=0x10001000, guest_instruction_size=4, pages=pages[:1])[0]
                    for candidate in (eager, plan)]
                self.assertEqual(*observations)
                self.assertEqual((observations[0].signal_number, observations[0].fault_guest_address),
                                 (number, fault_address))
                # The raw sequence executor has one default PC for native
                # SIGSEGV. Alignment BRKs carry their exact source PC; full
                # per-PC native-fault map attribution belongs to qualification.
                if number == signal.SIGBUS:
                    self.assertEqual(observations[0].guest_pc, 0x10001000)


if __name__ == '__main__':
    unittest.main()

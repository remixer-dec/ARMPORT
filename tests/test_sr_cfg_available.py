"""Independent checks for must-available values in guarded regional CFGs."""
from dataclasses import replace
from pathlib import Path
import signal
import tempfile
import unittest
from unittest.mock import patch

from armport.sr_engine_available import _available, _reuse_lanes, reuse_cfg_values
from armport.sr_engine_cfg import AllocationCFG
from armport.sr_engine_lowering import lower_regions
from armport.sr_engine_ir import Lowering
from armport.sr_engine_outline import _relax_guarded_branches
from armport.sr_engine_values import reuse_region_constants, materialize_constant
from armport.sr_a64 import parse
from armport.sr_instruction_optimizer import _signed_accumulate, optimize_instruction
from armport.sr_range_optimizer import count_instructions
from armport.sr_target_exec import (NativeTargetExecutor, SrMappedPage,
    assemble_template, build_native_executor, deterministic_selftest_state)
from armport.sr_template_core import TemplateResult
from tests import test_sr_optimization_delivery as delivery


class AvailableContracts(unittest.TestCase):
    def test_lane_descriptor_compaction_requires_complete_publication(self):
        from armport.sr_engine_registers import compact_lane_layout, lane_layout

        for preserve_status in (False, True):
            _, body, _ = lane_layout([(0, 's', 1), (2, 'd', 1)], preserve_status=preserve_status)
            compact, saved = compact_lane_layout(body)
            self.assertGreater(saved, 0)
            self.assertEqual(len(body) - len(compact), saved)
            self.assertEqual(compact[-(3 if preserve_status else 2):],
                             body[-(3 if preserve_status else 2):])
            index = next(i for i, line in enumerate(body) if line.startswith('movz x17,'))
            with_entry = (*body[:index], '.Lsecond_descriptor_entry:', *body[index:])
            self.assertEqual(compact_lane_layout(with_entry), (with_entry, 0))
            different_marker = (*body[:-1], 'str w11, [x15, #8]')
            self.assertEqual(compact_lane_layout(different_marker), (different_marker, 0))

    def test_richer_memory_facts_do_not_broaden_region_admission(self):
        from armport.sr_engine_addresses import _linear_definitions
        from armport.sr_engine_available import _available_facts
        for line, definitions in (('ldur w0, [x1, #-4]', {0}),
                                  ('stur w0, [x1, #-4]', set()),
                                  ('bfc w0, #4, #8', {0})):
            with self.subTest(line=line):
                self.assertIsNone(_linear_definitions((line,)))
                self.assertEqual(_linear_definitions((line,), facts=_available_facts), definitions)
        for line in ('ldur w0, [x1], #4', 'stur w0, [x1, #-4]!',
                     'unknown_operation w0, w1', 'bl callback'):
            self.assertIsNone(_linear_definitions((line,), facts=_available_facts))

    def test_complete_layout_budget_charges_emitted_cold_branch_expansion(self):
        from armport.sr_engine_lowering import _select_region_layout
        reference = Lowering((('nop', 'nop', 'nop'),), ((),), {})
        candidate = replace(reference, bodies=((
            'cbnz w0, .Lsr_cold_00001000',
            'cbnz w1, .Lsr_cold_00001004', 'nop'),))
        selected = _select_region_layout(candidate, lambda: reference, lambda: reference)
        self.assertEqual(selected.bodies, reference.bodies)
        self.assertEqual(selected.counts['region_layout_budget_rejections'], 1)

    def test_intersection_and_loop_entry_cannot_invent_an_expression(self):
        edges = {0: (1, 2), 1: (3,), 2: (3,), 3: (3, 4), 4: ()}
        def transfer(i, before):
            return before | {'a'} if i in (1, 2) else before
        available = _available(tuple(edges), edges, {'a'}, transfer)
        self.assertEqual(available[0], set())
        self.assertEqual(available[3], {'a'})
        def one_arm(i, before):
            return before | {'a'} if i == 1 else before
        self.assertEqual(_available(tuple(edges), edges, {'a'}, one_arm)[3], set())
        self.assertEqual(_available((0, 1), {0: (1,), 1: (1,)}, {'a'}, lambda i, f: f)[1], set())

    def test_lane_facts_intersect_assignments_and_kill_partial_sdq_aliases(self):
        read = ('mov s24, v0.s[3]', 'str s24, [x12]')
        edges = {0: (1, 2), 1: (3,), 2: (3,), 3: ()}
        bodies = {0: ('nop',), 1: read, 2: read, 3: read}
        after, removed = _reuse_lanes(bodies, tuple(bodies), edges, set())
        self.assertEqual(removed, 1)
        self.assertEqual(after[3], read[1:])
        for write in ('mov v0.d[1], v25.d[0]', 'mov v0.16b, v1.16b',
                      'fmov d24, x0', 'bl callback', 'unknown_operation'):
            near = {**bodies, 2: (*read, write)}
            after, _ = _reuse_lanes(near, tuple(near), edges, set())
            self.assertEqual(after[3], read)
        sibling = {**bodies, 2: (*read, 'mov v0.s[0], v25.s[0]')}
        self.assertEqual(_reuse_lanes(sibling, tuple(sibling), edges, set())[0][3], read[1:])
        mismatch = {**bodies, 2: tuple(s.replace('s24', 's25') for s in read)}
        self.assertEqual(_reuse_lanes(mismatch, tuple(mismatch), edges, set())[0][3], read)

    def test_wide_accumulate_requires_dead_temporary_and_independent_product_home(self):
        source = ('smull x4, w5, w6', 'sxtw x5, w7', 'add x4, x4, x5')
        def fuse(lines, live):
            fused = _signed_accumulate([parse(line) for line in lines], 0, live)
            return fused and tuple(inst.text for inst in fused)
        self.assertEqual(fuse(source, set()), ('sxtw x4, w7', 'smaddl x4, w5, w6, x4'))
        self.assertIsNone(fuse(source, {5}))
        for near in (('smull x4, w4, w6', *source[1:]),
                     (source[0], 'sxtw x5, w4', source[2]),
                     (source[0], source[1], 'adds x4, x4, x5'),
                     (source[0], 'uxtw x5, w7', source[2])):
            self.assertIsNone(fuse(near, set()))

    def test_branch_relaxation_preserves_target_and_requires_private_skip(self):
        target = '.Lsr_promoted_00001004'
        original = ('b.ne .Lskip', 'b '+target, '.Lskip:', 'nop')
        after, removed = _relax_guarded_branches(original, {target})
        self.assertEqual(after, ('b.eq '+target, 'nop'))
        self.assertEqual(removed, 1)
        self.assertEqual(_relax_guarded_branches(original, set()), (original, 0))
        near = (*original, 'b .Lskip')
        self.assertEqual(_relax_guarded_branches(near, {target}), (near, 0))
        self.assertEqual(_relax_guarded_branches(original, {target}, {'.Lskip': 3}), (original, 0))

    def test_page_constants_require_unused_home_and_complete_setup_profit(self):
        bodies = {i: (f'movz w8, #{offset}', 'movk w8, #4660, lsl #16',
                      f'str w8, [x12, #{i*4}]') for i, offset in enumerate((256, 512, 768))}
        after, setup, saved = reuse_region_constants(bodies)
        self.assertGreater(saved, 0)
        self.assertTrue(any(line.startswith('add w8, w4, #') for body in after.values() for line in body))
        occupied = {**bodies, 3: ('add w4, w5, w6', 'add w7, w4, w5')}
        self.assertEqual(reuse_region_constants(occupied), (occupied, (), 0))
        # Two one-use constants cannot repay their setup and two ADDs.
        one_off = {0: ('movz w8, #256', 'movk w8, #4660, lsl #16', 'str w8, [x12]')}
        self.assertEqual(reuse_region_constants(one_off), (one_off, (), 0))

    def test_reentrant_constant_shrink_rebuilds_recipes_and_preserves_live_homes(self):
        from types import SimpleNamespace
        from armport.sr_engine_available import shrink_reentrant_constants
        from armport.sr_engine_remat import reentry_recipes

        pcs = tuple(SimpleNamespace(rva=4*i) for i in range(3))
        bodies = tuple(('add x12, x28, w0, uxtw', f'movz w8, #{offset}',
                        'movk w8, #4660, lsl #16', 'str w8, [x12]')
                       for offset in (256, 512, 768))

        def plan(code):
            recipes = reentry_recipes(code, '.Lge_00000008')
            return Lowering(code, ((),)*3, {}, reentry={
                i: dict(entry_rva=0, last_rva=8, recipes=row)
                for i, row in enumerate(recipes)})

        improved = shrink_reentrant_constants(pcs, plan(bodies))
        self.assertGreater(improved.counts['reentrant_constant_instructions_saved'], 0)
        self.assertEqual(improved.reentry[1]['recipes'], ((4, ('const', 0x12340000, 32)),))

        # w8 from PC 0 is used before it is overwritten in PC 1.
        live = (bodies[0], ('mov w1, w8', *bodies[1]), bodies[2])
        original = plan(live)
        self.assertEqual(original.reentry[1]['recipes'], ((8, ('const', 0x12340100, 32)),))
        self.assertEqual(shrink_reentrant_constants(pcs, original), original)

    def test_reuse_cannot_change_region_selection_or_grow_hot_plus_cold(self):
        source = ['vadd.f32 s3,s3,s3']*16+[
            'cmp r0,#0', 'beq 1f', 'vldr s4,[r4,#4]', 'b 2f',
            '1: vldr s6,[r4,#4]', '2: vldr s8,[r4,#4]']+['vadd.f32 s3,s3,s3']*16
        pcs, results, decoded, _ = delivery.source_sequence(source)
        bodies = [results[p.rva].lines for p in pcs]
        options = dict(decoded=decoded, version='region-v2', outline_cold=True)
        before = None
        with patch('armport.sr_engine_available.shrink_guarded_values',
                   side_effect=lambda pcs, plan, *args: plan):
            before = lower_regions(pcs, bodies, results, **options)
        after = lower_regions(pcs, bodies, results, **options)
        self.assertTrue(before.regions)
        self.assertEqual(before.regions, after.regions)
        self.assertEqual(before.cold_bodies, after.cold_bodies)
        self.assertLessEqual(sum(map(count_instructions, after.bodies))+
            sum(map(count_instructions, after.cold_bodies.values())),
            sum(map(count_instructions, before.bodies))+
            sum(map(count_instructions, before.cold_bodies.values())))


class AvailableExecution(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory()
        cls.executor = NativeTargetExecutor(build_native_executor(Path(cls.temporary.name)/'exec.so'))

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def test_diamond_addresses_preserve_wrap_store_aliases_fault_order_and_every_pc(self):
        source = ['mov r4,r5', 'vldr s4,[r4,#4]', 'cmp r0,#0', 'beq 1f',
                  'vldr s6,[r4,#4]', 'b 2f', '1: vldr s8,[r4,#4]',
                  '2: vldr s10,[r4,#4]', 'vstr s0,[r4,#4]', 'vldr s12,[r4,#4]']
        pcs, results, decoded, _ = delivery.source_sequence(source)
        bodies = {i: optimize_instruction(results[p.rva].lines, fold_memory=False)[0]
                  for i, p in enumerate(pcs)}
        cfg = AllocationCFG.build(pcs, list(bodies.values()), results, decoded, ())
        after, counts = reuse_cfg_values(bodies, results, pcs, decoded, cfg)
        self.assertGreater(counts.get('cfg_address_instructions_saved', 0), 0)
        self.assertGreater(counts.get('cfg_alignment_instructions_saved', 0), 0)
        self.assertLess(sum(map(count_instructions, after.values())), sum(map(count_instructions, bodies.values())))
        eager = Lowering(tuple(bodies.values()), tuple(() for _ in pcs), {})
        plan = replace(eager, bodies=tuple(after.values()))
        inputs = []
        for address in (0x28000080, 0xfffffffc, 0x28000081, 0x28000ffc):
            for branch in (0, 1):
                state = deterministic_selftest_state(len(inputs))
                core = list(state.core); core[0] = branch; core[5] = address
                inputs.append(replace(state, core=tuple(core)))
        pages = [SrMappedPage(0, bytes(range(256))*16),
                 SrMappedPage(0x28000000, bytes(range(256))*16)]
        checker = delivery.AllocationDelivery(); checker.executor = self.executor
        checker.check_arm(pcs, plan, inputs[:4], pages)
        for stop in (*range(len(pcs)), None):
            observed = [self.executor.execute(delivery.executable_plan(pcs, variant, interrupt_after=stop),
                inputs, guest_pc=0x10001000, guest_instruction_size=4, pages=pages)
                for variant in (eager, plan)]
            self.assertEqual(*observed, stop)
        self.assertEqual(observed[0][-4].signal_number, signal.SIGBUS)
        self.assertEqual(observed[0][-2].signal_number, signal.SIGSEGV)
        # A base update on one edge invalidates both exact and residue facts.
        changed = dict(results)
        changed[pcs[6].rva] = replace(results[pcs[6].rva], writes=frozenset({'r4'}))
        near, _ = reuse_cfg_values(bodies, changed, pcs, decoded, cfg)
        self.assertTrue(any('brk' in line for line in near[7]))
        hard = replace(cfg, entries=frozenset({pcs[7].rva}))
        self.assertEqual(reuse_cfg_values(bodies, results, pcs, decoded, hard), (bodies, {}))

    def test_signed_accumulate_matches_independent_arm_for_q_and_nzcv(self):
        import unicorn
        from unicorn import arm_const as arm
        values = (0, 1, 0x7fff, 0x8000, 0x7fffffff, 0x80000000, 0xffffffff,
                  0x7fff8000, 0x80007fff)
        inputs = []
        for value in values:
            for accumulator in (0, 0x7fffffff, 0x80000000, 0xffffffff):
                for sticky in (0, 1):
                    state = deterministic_selftest_state(len(inputs))
                    core = list(state.core); core[1] = core[2] = value; core[3] = accumulator
                    inputs.append(replace(state, core=tuple(core), q_flag=sticky, nzcv=len(inputs)&15))
        for suffix in ('bb', 'bt', 'tb', 'tt'):
            pcs, results, decoded, _ = delivery.source_sequence([f'smla{suffix} r0,r1,r2,r3'])
            original = results[pcs[0].rva]
            lines, counts = optimize_instruction(original.lines)
            self.assertEqual(counts.get('signed-wide-accumulate'), 1)
            plan = Lowering((lines,), ((),), {})
            observed = self.executor.execute(delivery.executable_plan(pcs, plan), inputs,
                guest_pc=0x10001000, guest_instruction_size=4)
            reference = unicorn.Uc(unicorn.UC_ARCH_ARM, unicorn.UC_MODE_ARM)
            reference.mem_map(0x10001000, 4096)
            reference.mem_write(0x10001000, pcs[0].encoding)
            registers = [getattr(arm, f'UC_ARM_REG_R{i}') for i in range(13)]+[
                arm.UC_ARM_REG_SP, arm.UC_ARM_REG_LR]
            for state, actual in zip(inputs, observed):
                reference.reg_write(arm.UC_ARM_REG_CPSR,
                    0x10 | state.nzcv << 28 | state.q_flag << 27 | state.ge_bits << 16)
                for reg, value in zip(registers, state.core):
                    reference.reg_write(reg, value)
                reference.emu_start(0x10001000, 0x10001004, count=1)
                cpsr = reference.reg_read(arm.UC_ARM_REG_CPSR)
                self.assertEqual(actual.outcome, 1)
                self.assertEqual(actual.core[:15], tuple(reference.reg_read(r) for r in registers))
                self.assertEqual(actual.q_flag, (cpsr >> 27) & 1)
                self.assertEqual(actual.nzcv, cpsr >> 28)
                self.assertEqual(actual.ge_bits, (cpsr >> 16) & 15)
                self.assertEqual(actual.fpscr, state.fpscr)
                self.assertEqual(actual.vectors, state.vectors)

    def test_exact_constant_encodings_preserve_all_bits_and_flags(self):
        for width in (32, 64):
            values = (0, 1, (1<<width)-1, (1<<width)-65536,
                      0x00ff00ff00ff00ff & ((1<<width)-1), 0x12345678abcdef01 & ((1<<width)-1))
            for value in values:
                register = 'w4' if width == 32 else 'x4'
                lines = materialize_constant(width, value, register)
                reference = (f'movz {register}, #{value&65535}', *tuple(
                    f'movk {register}, #{(value>>shift)&65535}, lsl #{shift}' for shift in range(16, width, 16)))
                tail = ('mov w0, w4', 'lsr x4, x4, #32', 'mov w1, w4')
                state = deterministic_selftest_state(5)
                observed = [self.executor.execute(assemble_template(TemplateResult(lines=(*body, *tail))),
                    [state], guest_pc=0x10000000, guest_instruction_size=4) for body in (reference, lines)]
                self.assertEqual(*observed, (width, value))
                self.assertLessEqual(len(lines), len(reference))

    def test_shared_constant_page_matches_unshared_for_32_and_64_bit_values(self):
        for width, page in ((32, 0x12345000), (64, 0x12345678fffff000)):
            register = 'w8' if width == 32 else 'x8'
            bodies = {}
            for index, offset in enumerate((256, 512, 768, 1024)):
                value = page+offset
                reference = (f'movz {register}, #{value&65535}', *tuple(
                    f'movk {register}, #{(value>>shift)&65535}, lsl #{shift}'
                    for shift in range(16, width, 16)))
                # Publish both halves into architectural core registers.
                bodies[index] = (*reference, f'mov w{index}, w8',
                                 'lsr x8, x8, #32', f'mov w{index+19}, w8')
            after, setup, saved = reuse_region_constants(bodies)
            self.assertGreater(saved, 0)
            state = deterministic_selftest_state(13)
            observed = [self.executor.execute(assemble_template(TemplateResult(lines=lines)),
                [state], guest_pc=0x10000000, guest_instruction_size=4) for lines in (
                    tuple(line for body in bodies.values() for line in body),
                    (*setup, *(line for body in after.values() for line in body)))]
            self.assertEqual(*observed, width)


if __name__ == '__main__':
    unittest.main()

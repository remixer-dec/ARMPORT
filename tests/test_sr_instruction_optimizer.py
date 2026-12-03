from dataclasses import replace
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest

from armport.sr_engine_lowering import lower_composed_instructions, lower_instructions
from armport.sr_instruction_optimizer import optimize_instruction
from armport.sr_range_optimizer import optimize_template
from armport.sr_target_exec import (NativeTargetExecutor, SrMappedPage,
    assemble_template, assemble_template_group, build_native_executor, deterministic_selftest_state)
from armport.sr_template_core import TemplateContext, TemplateInstance, TemplateResult
from armport.sr_templates_fp import emit_fp
from armport.sr_templates_int import emit_integer


class InstructionOptimizerTests(unittest.TestCase):
    def test_direct_fp_lane_moves_keep_live_scratch_and_independent_labels(self):
        copies = (
            ('mov s16, v1.s[1]', 'mov v2.s[2], v16.s[0]'),
            ('fmov d16, x5', 'mov v2.d[1], v16.d[0]'),
            ('mov d16, v1.d[1]', 'fmov x5, d16'),
        )
        self.assertEqual(optimize_instruction(copies[1])[0], ('mov v2.d[1], x5',))
        self.assertEqual(optimize_instruction(copies[2], live_out={5})[0], ('mov x5, v1.d[1]',))
        for first, second in copies:
            self.assertEqual(optimize_instruction((first, second), live_out={5, 48})[0], (first, second))
            separated = (first, '.Lindependent:', second)
            self.assertEqual(optimize_instruction(separated, live_out={5})[0], separated)

    def test_structured_template_lines_round_trip_memory_labels_and_directives(self):
        from armport.sr_host_ir import parse_line, print_op

        lines = (
            "  ld1 {v2.s, v3.s}[1], [x4], #8  // interleaved load",
            ".Llocal:",
            "\tcbz w4, .Llocal",
            '.section .sr_map,"a",%progbits',
            "  // diagnostic",
        )
        operations = TemplateResult(lines=lines).ops
        self.assertEqual(tuple(print_op(operation) for operation in operations), lines)
        self.assertEqual(operations[0].operands, ("{v2.s, v3.s}[1]", " [x4]", " #8"))
        self.assertEqual(operations[1].label, ".Llocal")
        with self.assertRaisesRegex(ValueError, "unbalanced"):
            parse_line("ldr w1, [x2")

    def test_logical_result_test_preserves_live_results_and_rejects_near_misses(self):
        for width in ('w', 'x'):
            for destination in (0, 4, 19):
                for op in ('and', 'bic'):
                    for operand in (f'{width}2', f'{width}2, lsr #7', f'{width}zr'):
                        first = f'{op} {width}{destination}, {width}1, {operand}'
                        before = (first, f'tst {width}{destination}, {width}{destination}',
                                  'b.eq .Lexit', f'str x{destination}, [x15]', '.Lexit:')
                        after, counts = optimize_instruction(before)
                        self.assertEqual(after, (op+'s'+first[len(op):], *before[2:]))
                        self.assertEqual(counts.get('logical-result-test'), 1)
        self.assertEqual(optimize_instruction(('and w0, w1, #255', 'tst w0, w0'))[0],
                         ('ands w0, w1, #255',))
        for second in ('cmp w0, #0', 'tst x0, x0', 'tst w0, w1', 'tst w0, w0, lsl #1'):
            before = ('and w0, w1, w2', second)
            self.assertEqual(optimize_instruction(before)[0], before)
        for middle in ('mrs x14, nzcv', 'str w0, [x15]', '.Lentry:'):
            before = ('and w0, w1, w2', middle, 'tst w0, w0', 'str x14, [x15]')
            self.assertNotIn('logical-result-test', optimize_instruction(before)[1])

    def test_tested_commit_produces_into_destination_and_rejects_near_misses(self):
        for producer in ('movz w4, #147', 'orr w4, w20, w19', 'lsl w4, w3, #3', 'add w4, w4, w3'):
            for destination in ('w3', 'w20'):
                before = (producer, 'tst w4, w4', f'mov {destination}, w4')
                after, counts = optimize_instruction(before)
                op, _, operands = producer.partition(' ')
                self.assertEqual(after, (f'{op} {destination}, {operands.split(", ", 1)[1]}',
                                         f'tst {destination}, {destination}'))
                self.assertEqual(counts.get('tested-destination'), 1)
        for before in (
                ('movk w4, #1, lsl #16', 'tst w4, w4', 'mov w3, w4'),   # reads its destination
                ('orr w4, w1, w2', 'tst w4, w4', 'mov w3, w4', 'str w4, [x15]'),  # still live
                ('orr w19, w1, w2', 'tst w19, w19', 'mov w3, w19'),     # not a scratch
                ('orr w4, w1, w2', 'tst w4, w1', 'mov w3, w4'),         # different test
                ('orr w4, w1, w2', '.Ljoin:', 'tst w4, w4', 'mov w3, w4')):
            self.assertNotIn('tested-destination', optimize_instruction(before)[1])

    def test_nzcv_forwarding_uses_value_identity_and_rejects_unknown_aliases_and_joins(self):
        for register in (4,12,14):
            original=(f'mrs x{register}, nzcv','add w0, w0, #1',f'msr nzcv, x{register}',
                      'adc w1, w1, w2')
            actual,counts=optimize_instruction(original)
            self.assertEqual(actual,('add w0, w0, #1','adc w1, w1, w2'))
            self.assertEqual(counts['forwarded-nzcv'],1)
        for middle in ('cmp w0, #1','mov w14, w0','ldr x14, [x0]',
                       'ldr w0, [x14], #8','unknown_operation','bl target','.Ljoin:'):
            original=('mrs x14, nzcv',middle,'msr nzcv, x14')
            actual,counts=optimize_instruction(original)
            self.assertNotIn('forwarded-nzcv',counts,middle)
            if middle != '.Ljoin:':
                self.assertIn('msr nzcv, x14',actual,middle)

    def test_combinations_generalize_across_registers_widths_and_aliases(self):
        for temporary in (4, 7, 12):
            for source in (1, 19, 26):
                for extension in ('uxtb', 'uxth', 'sxtb', 'sxth'):
                    before = (f'{extension} w{temporary}, w{source}',
                              f'add w{temporary}, w2, w{temporary}', f'mov w0, w{temporary}')
                    after, counts = optimize_instruction(before)
                    self.assertIn(f'add w0, w2, w{source}, {extension}', after)
                    self.assertIn('extended-add', counts)
        for signed in (False, True):
            before = (f'{"smull" if signed else "umull"} x6, w19, w0',
                      'add x4, x4, x6', 'mov w0, w4')
            after, counts = optimize_instruction(before)
            self.assertIn(f'{"smaddl" if signed else "umaddl"} x4, w19, w0, x4', after)
            self.assertIn('long-multiply-add', counts)
        for kind, lanes in (('b', 16), ('h', 8), ('s', 4), ('d', 2)):
            for lane in range(lanes):
                for vector in (0, 7, 15):
                    load = (f'ldr {kind}23, [x12, #0]', f'mov v{vector}.{kind}[{lane}], v23.{kind}[0]')
                    store = (f'mov {kind}23, v{vector}.{kind}[{lane}]', f'str {kind}23, [x12]')
                    self.assertEqual(optimize_instruction(load)[0],
                                     (f'ld1 {{v{vector}.{kind}}}[{lane}], [x12]',))
                    expected = (f'str {kind}{vector}, [x12]' if lane == 0 else
                                f'st1 {{v{vector}.{kind}}}[{lane}], [x12]')
                    self.assertEqual(optimize_instruction(store)[0], (expected,))

    def test_live_scratch_unknown_operations_and_unsafe_near_misses_are_retained(self):
        cases = (
            ('ldr s16, [x12]', 'mov v3.s[2], v16.s[0]', 'fadd s17, s16, s16'),
            ('sxtb w4, w1', 'add w0, w2, w4', 'str x4, [x15]'),
            ('sxtb w4, w1', 'add w0, w4, w4'),
            ('mov d16, v3.d[1]', 'str d16, [x12, #8]'),
            ('ror w4, w1, #7', 'add w0, w2, w4'),
            ('lsl w10, w1, #7', 'and w0, w2, w10'),
            ('mov w4, w0', 'unknown_operation'),
            ('ldr w4, [x12]',),
            ('adds w4, w0, w1',),
            ('mov w16, w0', 'mov w17, w1'),
        )
        for before in cases:
            with self.subTest(before=before):
                self.assertEqual(optimize_instruction(before)[0], before)

    def test_liveness_includes_branch_join_and_backedge_uses(self):
        before = ('sxtb w4, w1', 'add w0, w2, w4', 'cbz w0, .Lcold',
                  'b .Ldone', '.Lcold:', 'str x4, [x15]', '.Ldone:')
        self.assertEqual(optimize_instruction(before)[0], before)
        loop = ('.Lloop:', 'str w4, [x15]', 'sxtb w4, w1', 'add w0, w2, w4',
                'cbnz w0, .Lloop')
        self.assertEqual(optimize_instruction(loop)[0], loop)
        guarded = ('and x17, x12, #3', 'cbz x17, .Lok', 'brk #9', '.word 0x10000000',
                   '.Lok:', 'ldr s16, [x12]', 'mov v3.s[2], v16.s[0]')
        after, counts = optimize_instruction(guarded)
        self.assertEqual(after[:-1], guarded[:-2])
        self.assertEqual(after[-1], 'ld1 {v3.s}[2], [x12]')
        self.assertEqual(counts, {'lane-load': 1})

    def test_flags_constants_shifts_broadcasts_and_bit_tests(self):
        cases = (
            (('movz w13, #0xf000, lsl #16', 'bic w12, w12, w13', 'str w12, [x15]'),
             'and w12, w12, #0x0fffffff'),
            (('ror w4, w1, #7', 'eor w0, w2, w4'), 'eor w0, w2, w1, ror #7'),
            (('lsr w4, w1, #8', 'and w0, w4, #255'), 'ubfx w0, w1, #8, #8'),
            (('movz w4, #255', 'movk w4, #255, lsl #16', 'mov w0, w4'),
             'orr w0, wzr, #0x00ff00ff'),
            (('and x13, x12, #1', 'cbz x13, .Lok', '.Lok:'), 'tbz x12, #0, .Lok'),
            (('dup v17.4s, v0.s[1]', 'fmul v18.4s, v2.4s, v17.4s',
              'mov v3.16b, v18.16b'), 'fmul v18.4s, v2.4s, v0.s[1]'),
            (('ldr s16, [x12]', 'dup v17.4s, v16.s[0]', 'mov v3.16b, v17.16b'),
             'ld1r {v17.4s}, [x12]'),
        )
        for before, instruction in cases:
            with self.subTest(before=before):
                after, counts = optimize_instruction(before)
                self.assertIn(instruction, after)
                self.assertTrue(counts)

    def test_composition_keeps_every_pc_independent_for_patches(self):
        results = {}
        pcs = [SimpleNamespace(rva=0x1000+4*i, size=4) for i in range(3)]
        for pc in pcs:
            result = emit_fp(TemplateInstance('A32', bytes.fromhex('000a30ee'), None,
                                             {'base_mnemonic': 'vadd'}),
                             TemplateContext.create(pc.rva, guest_pc=0x10000000+pc.rva))
            self.assertIsNone(result.trap_code)
            results[pc.rva] = result
        bodies = [results[pc.rva].lines for pc in pcs]
        composed = lower_composed_instructions(pcs, bodies, results)
        self.assertEqual(composed.counts['legacy_status_commits_deferred'], 0)
        self.assertEqual(composed.counts['legacy_status_guarded_runs'], 0)
        self.assertFalse(any('retained-status-batch' in row for row in composed.rules))
        self.assertTrue(all('mrs x11, fpsr' in body for body in composed.bodies))
        self.assertFalse(any('fpcr' in line for body in composed.bodies for line in body))
        stopped = lower_composed_instructions(pcs, bodies, results, entries={pcs[1].rva})
        self.assertEqual(stopped.counts['legacy_status_commits_deferred'], 0)
        legacy = lower_instructions(pcs, bodies, results)
        self.assertNotIn('legacy_status_commits_deferred', legacy.counts)


class InstructionExecutionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temporary = tempfile.TemporaryDirectory()
        cls.executor = NativeTargetExecutor(build_native_executor(Path(cls.temporary.name)/'exec.so'))

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()

    def test_direct_fp_lane_moves_preserve_all_arm_registers(self):
        import unicorn
        from unicorn import arm_const as arm

        guest_pc = 0x10001000
        core_regs = [getattr(arm, f'UC_ARM_REG_R{i}') for i in range(13)]
        core_regs += [arm.UC_ARM_REG_SP, arm.UC_ARM_REG_LR]
        vector_regs = [getattr(arm, f'UC_ARM_REG_Q{i}') for i in range(16)]
        for encoding, expected in (
            ('625ab0ee', ('mov v2.s[2], v1.s[1]',)),
            ('102a05ee', ('mov v2.s[2], w2',)),
            ('902a12ee', ('mov w2, v1.s[1]',)),
            ('451bb0ee', ('mov v0.d[1], v2.d[1]',)),
        ):
            instance = TemplateInstance('A32', bytes.fromhex(encoding), None, {'base_mnemonic': 'vmov'})
            original = emit_fp(instance, TemplateContext.create(guest_pc, guest_pc=guest_pc))
            code, rules = optimize_instruction(original.lines)
            self.assertEqual(code, expected)
            self.assertEqual(rules['direct-lane-move'], 1)
            candidate = assemble_template(replace(original, lines=code))
            states = [deterministic_selftest_state(i) for i in range(4)]
            observations = self.executor.execute(candidate, states, guest_pc=guest_pc,
                                                 guest_instruction_size=4)
            reference = unicorn.Uc(unicorn.UC_ARCH_ARM, unicorn.UC_MODE_ARM)
            reference.mem_map(guest_pc, 4096)
            reference.mem_write(guest_pc, instance.encoding)
            for state, actual in zip(states, observations, strict=True):
                reference.reg_write(arm.UC_ARM_REG_CPSR, 0x10 | state.nzcv << 28)
                reference.reg_write(arm.UC_ARM_REG_FPEXC, 1 << 30)
                reference.reg_write(arm.UC_ARM_REG_FPSCR, state.fpscr)
                for reg, value in zip(core_regs, state.core):
                    reference.reg_write(reg, value)
                for i, reg in enumerate(vector_regs):
                    reference.reg_write(reg, int.from_bytes(state.vectors[16*i:16*(i+1)], 'little'))
                reference.emu_start(guest_pc, guest_pc + 4, count=1)
                self.assertEqual(actual.core[:15], tuple(reference.reg_read(r) for r in core_regs))
                self.assertEqual(actual.vectors, b''.join(reference.reg_read(r).to_bytes(16, 'little')
                                                          for r in vector_regs))
                self.assertEqual(actual.fpscr, reference.reg_read(arm.UC_ARM_REG_FPSCR))
                self.assertEqual(actual.nzcv, reference.reg_read(arm.UC_ARM_REG_CPSR) >> 28)

    def test_logical_test_fusion_matches_results_full_flags_and_branch_outcomes(self):
        states = [replace(deterministic_selftest_state(flags), nzcv=flags,
                  core=(0, left, right, *deterministic_selftest_state(flags).core[3:]))
                  for flags in range(16) for left, right in
                  ((0, 0), (0xffffffff, 0), (0x80000000, 0xffffffff),
                   (0x12345678, 0xff00ff00), (0x7fffffff, 0xffffffff))]
        for width in ('w', 'x'):
            for op in ('and', 'bic'):
                for shift in ('', ', lsl #3', ', ror #7'):
                    original = ('mov w5, w1', 'mov w6, w2',
                        f'{op} {width}4, {width}5, {width}6{shift}',
                        f'tst {width}4, {width}4', 'mov w0, w4', 'b.eq .Lzero', 'mov w3, #1',
                        'b .Ldone', '.Lzero:', 'mov w3, #0', '.Ldone:')
                    after, rules = optimize_instruction(original)
                    self.assertEqual(rules.get('logical-result-test'), 1)
                    observed = [self.executor.execute(assemble_template(TemplateResult(lines=body)),
                        states, guest_pc=0x10000000, guest_instruction_size=4)
                        for body in (original, after)]
                    self.assertEqual(*observed)
                    for result in observed[1]:
                        self.assertEqual(result.outcome, 1)
                        self.assertEqual(result.nzcv & 3, 0)
                        self.assertEqual(result.core[3], int(result.core[0] != 0))

    def test_nzcv_word_insert_matches_published_fpscr_and_rejects_near_misses(self):
        publish = ('ldr w12, [x15, #0]', 'and w12, w12, #0x0fffffff',
                   'orr w12, w12, w11', 'str w12, [x15, #0]')
        states = [replace(deterministic_selftest_state(i), fpscr=fpscr,
                  core=(0, left, right, *deterministic_selftest_state(i).core[3:]))
                  for i, (fpscr, (left, right)) in enumerate(
                      (f, pair) for f in (0, 0xffffffff, 0x03c00000, 0xa0000000)
                      for pair in ((0, 0), (1, 2), (0x80000000, 1), (0x7fffffff, 0xffffffff)))]
        for compare in ('cmp w1, w2', 'cmn w1, w2', 'tst w1, w2'):
            original = (compare, 'mrs x11, nzcv', *publish, 'mov w0, w1')
            after, rules = optimize_instruction(original)
            self.assertEqual(rules.get('nzcv-word-insert'), 1)
            self.assertIn('bfxil w11, w12, #0, #28', after)
            observed = [self.executor.execute(assemble_template(TemplateResult(lines=body)),
                states, guest_pc=0x10000000, guest_instruction_size=4) for body in (original, after)]
            self.assertEqual(*observed)
        # Near misses: a live word or flags register, a non-NZCV source, a
        # different mask, or a join between definition and merge.
        for lines in (('mrs x11, nzcv', *publish, 'mov w0, w12'),
                      ('mrs x11, nzcv', *publish, 'mov w0, w11'),
                      ('mov w11, w3', *publish),
                      ('mrs x11, nzcv', publish[0], 'and w12, w12, #0x0ffffff0', *publish[2:]),
                      ('mrs x11, nzcv', '.Ljoin:', *publish)):
            self.assertNotIn('nzcv-word-insert', optimize_instruction(lines)[1], lines)

    def test_carry_orr_preserves_set_destination_when_inserted_bit_is_zero(self):
        for bit in (0,1):
            original = ('mrs x13, nzcv',f'mov x12, #{bit}',
                        'ubfiz x12, x12, #29, #1','orr x13, x13, x12','msr nzcv, x13')
            lines,_ = optimize_instruction(original)
            states=[replace(deterministic_selftest_state(i),nzcv=i) for i in range(16)]
            actual=self.executor.execute(assemble_template(TemplateResult(lines=lines)),states,
                guest_pc=0x10000000,guest_instruction_size=4)
            for state,observed in zip(states,actual):
                self.assertEqual(observed.nzcv,state.nzcv|(bit<<1))

    def test_addressed_memory_keeps_32_bit_wrap_before_64_bit_effective_address(self):
        original=('add w8, w1, #4','add x12, x28, w8, uxtw','ldr w0, [x12]')
        lines,rules=optimize_instruction(original)
        self.assertEqual(lines,('add w8, w1, #4','ldr w0, [x28, w8, uxtw]'))
        self.assertIn('addressed-memory',rules)
        for address in (0xfffffffc,0x20000):
            base=deterministic_selftest_state(7)
            state=replace(base,core=(base.core[0],address,*base.core[2:]))
            page=SrMappedPage((address+4)&0xfffff000,bytes(range(256))*16)
            values=[self.executor.execute(assemble_template(TemplateResult(lines=body)),[state],
                guest_pc=0x10000000,guest_instruction_size=4,pages=[page])[0]
                for body in (original,lines)]
            self.assertEqual(values[0],values[1])

    def test_tested_commit_matches_arm_with_carry_and_overflow_dead(self):
        import unicorn
        from unicorn import arm_const
        # movs r3, #147 ; orrs r1, r1, r0 ; lsls r3, r2, #3 ; eors r2, r2, r1
        words = (0xE3B03093, 0xE1911000, 0xE1B03182, 0xE0322001)
        registers = [getattr(arm_const, f'UC_ARM_REG_R{i}') for i in range(13)]
        registers += [arm_const.UC_ARM_REG_SP, arm_const.UC_ARM_REG_LR]
        states = tuple(replace(deterministic_selftest_state(i), core=(value,)*15, nzcv=i)
                       for i in range(16) for value in (0, 1, 0x80000000, 0xffffffff))
        source = unicorn.Uc(unicorn.UC_ARCH_ARM, unicorn.UC_MODE_ARM)
        source.mem_map(0x10000000, 4096)
        fired = 0
        for index, word in enumerate(words):
            instance = TemplateInstance('A32', word.to_bytes(4, 'little'), None,
                                        {'base_mnemonic': ('mov', 'orr', 'lsl', 'eor')[index]})
            context = TemplateContext.create(index+1, guest_pc=0x10000000, guest_nzcv_live=0b1100)
            baseline = emit_integer(instance, context)
            lines, counts = optimize_instruction(baseline.lines)
            fired += 'tested-destination' in counts
            candidate = assemble_template(replace(baseline, lines=lines))
            observed = self.executor.execute(candidate, states, guest_pc=0x10000000,
                                             guest_instruction_size=4)
            source.mem_write(0x10000000, word.to_bytes(4, 'little'))
            source.ctl_remove_cache(0x10000000, 0x10000004)
            for state, result in zip(states, observed):
                source.reg_write(arm_const.UC_ARM_REG_CPSR, 0x10 | state.nzcv << 28)
                for register, value in zip(registers, state.core):
                    source.reg_write(register, value)
                source.emu_start(0x10000000, 0x10000004, count=1)
                self.assertEqual(result.core[:15], tuple(source.reg_read(r) for r in registers))
                self.assertEqual(result.nzcv >> 2, source.reg_read(arm_const.UC_ARM_REG_CPSR) >> 30)
        self.assertGreaterEqual(fired, 3)

    def test_integer_combinations_match_independent_arm_source(self):
        import unicorn
        from unicorn import arm_const
        cases = []
        for cond in (0xe, 0x1):
            for signed in (0, 1):
                for half in (0, 1):
                    for rotate in range(4):
                        word = (cond << 28) | 0x06000070 | ((0xa if signed else 0xe)+half) << 20
                        word |= (1 << 16) | (rotate << 10) | 2
                        cases.append((word, ('sxt' if signed else 'uxt')+('ah' if half else 'ab')))
            for signed in (0, 1):
                for flags in (0, 1):
                    # Accumulator r0:r1 overlaps one multiply source (r0).
                    cases.append(((cond << 28) | 0x00a00090 | signed << 22 | flags << 20
                                  | 1 << 16 | 2 << 8, 'smlal' if signed else 'umlal'))
            for op, name in ((0, 'and'), (1, 'eor'), (12, 'orr'), (14, 'bic')):
                for flags in (0, 1):
                    cases.append(((cond << 28) | op << 21 | flags << 20 | 1 << 16
                                  | 7 << 7 | 3 << 5 | 2, name))
        results, admitted = [], []
        for index, (word, name) in enumerate(cases):
            instance = TemplateInstance('A32', word.to_bytes(4, 'little'), None, {'base_mnemonic': name})
            context = TemplateContext.create(index+1, guest_pc=0x10000000)
            baseline = emit_integer(instance, context)
            self.assertIsNone(baseline.trap_code, (hex(word), name))
            baseline = optimize_template(baseline, instance, context, version='v2').result
            lines, counts = optimize_instruction(baseline.lines)
            results.append(replace(baseline, lines=lines))
            admitted.append(counts)
        self.assertTrue(any('extended-add' in counts for counts in admitted))
        self.assertTrue(any('long-multiply-add' in counts for counts in admitted))
        # ORR preserves an existing carry when the inserted bit is zero. BFI
        # requires a clear-destination proof absent from these expressions.
        self.assertFalse(any('carry-insert' in counts for counts in admitted))
        assembled = assemble_template_group(results)
        registers = [getattr(arm_const, f'UC_ARM_REG_R{i}') for i in range(13)]
        registers += [arm_const.UC_ARM_REG_SP, arm_const.UC_ARM_REG_LR]
        states = tuple(replace(deterministic_selftest_state(i), nzcv=i & 15) for i in range(32))
        states += tuple(replace(deterministic_selftest_state(i), core=(value,)*15, nzcv=i)
                        for i in range(16) for value in (0, 1, 0x7fffffff, 0x80000000, 0xffffffff))
        source = unicorn.Uc(unicorn.UC_ARCH_ARM, unicorn.UC_MODE_ARM)
        source.mem_map(0x10000000, 4096)
        for (word, name), candidate in zip(cases, assembled):
            observed = self.executor.execute(candidate, states, guest_pc=0x10000000, guest_instruction_size=4)
            source.mem_write(0x10000000, word.to_bytes(4, 'little'))
            source.ctl_remove_cache(0x10000000, 0x10000004)
            for state, result in zip(states, observed):
                source.reg_write(arm_const.UC_ARM_REG_CPSR, 0x10 | state.nzcv << 28)
                for register, value in zip(registers, state.core):
                    source.reg_write(register, value)
                source.emu_start(0x10000000, 0x10000004, count=1)
                self.assertEqual(result.outcome, 1)
                self.assertEqual(result.core, tuple(source.reg_read(r) for r in registers)+
                                 (source.reg_read(arm_const.UC_ARM_REG_PC),), (name, hex(word), state.nzcv))
                self.assertEqual(result.nzcv, source.reg_read(arm_const.UC_ARM_REG_CPSR) >> 28 & 15)

    def test_lane_memory_preserves_siblings_and_faults(self):
        # Exercise every scalar S/D lane, conditions, unaligned and page-crossing
        # addresses against the preexisting access behavior and independent bytes.
        for kind, lanes, width in (('s', 4, 4), ('d', 2, 8)):
            for lane in range(lanes):
                for load in (True, False):
                    access = ((f'ldr {kind}16, [x12]', f'mov v7.{kind}[{lane}], v16.{kind}[0]') if load else
                              (f'mov {kind}16, v7.{kind}[{lane}]', f'str {kind}16, [x12]'))
                    for offset in (0, 3, 4096-width, 4096-width+1, 4096):
                        prefix = ('add x12, x28, w0, uxtw',)
                        original = TemplateResult(lines=prefix+access,
                                                  memory_effects=frozenset({'read' if load else 'write'}))
                        lines, _ = optimize_instruction(original.lines)
                        candidate = replace(original, lines=lines)
                        state = replace(deterministic_selftest_state(3), core=(0x20000+offset,)+(0,)*14)
                        page = SrMappedPage(0x20000, bytes(range(256))*16)
                        observed = [self.executor.execute(assemble_template(result), (state,),
                            guest_pc=0x10000000, guest_instruction_size=4, pages=(page,))[0]
                            for result in (original, candidate)]
                        self.assertEqual(observed[0], observed[1], (kind, lane, load, offset))
                        if load and offset <= 4096-width:
                            expected = bytearray(state.vectors)
                            start = 7*16+lane*width
                            expected[start:start+width] = page.contents[offset:offset+width]
                            self.assertEqual(observed[1].vectors, bytes(expected))

    def test_thumb_and_it_forms_match_independent_source(self):
        import subprocess
        import capstone
        import unicorn
        from unicorn import arm_const
        from elftools.elf.elffile import ELFFile
        statements = ('uxtab r0, r1, r2', 'sxtah r0, r1, r2, ror #8',
                      'smlal r0, r1, r0, r2', 'umlal r0, r1, r2, r3',
                      'orrs.w r0, r1, r2, ror #7', 'and.w r0, r1, r2, lsl #7',
                      'it ne\nuxtabne r0, r1, r2')
        decoder = capstone.Cs(capstone.CS_ARCH_ARM, capstone.CS_MODE_THUMB)
        registers = [getattr(arm_const, f'UC_ARM_REG_R{i}') for i in range(13)]
        registers += [arm_const.UC_ARM_REG_SP, arm_const.UC_ARM_REG_LR]
        states = tuple(replace(deterministic_selftest_state(i), nzcv=i) for i in range(16))
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for statement in statements:
                assembly, obj = root/'source.s', root/'source.o'
                assembly.write_text('.syntax unified\n.arch armv7-a\n.thumb\n'+statement+'\n')
                subprocess.run(['arm-linux-gnueabihf-as', '-o', str(obj), str(assembly)],
                               check=True, capture_output=True)
                with obj.open('rb') as stream:
                    code = ELFFile(stream).get_section_by_name('.text').data()
                instructions = list(decoder.disasm(code, 0x10000000))
                instruction = instructions[-1]
                it = 'ne' if statement.startswith('it ') else None
                family = 'uxtab' if it else instruction.mnemonic.split('.')[0].removesuffix('s')
                # Logical S is part of the source mnemonic's family, while
                # flag behavior itself comes from the actual encoding.
                if instruction.mnemonic.startswith('orr'):
                    family = 'orr'
                instance = TemplateInstance('T32' if instruction.size == 4 else 'T16',
                    bytes(instruction.bytes), it, {'base_mnemonic': family})
                context = TemplateContext.create(1, guest_pc=instruction.address)
                original = emit_integer(instance, context)
                self.assertIsNone(original.trap_code, statement)
                baseline = optimize_template(original, instance, context, version='v2').result
                lines, _ = optimize_instruction(baseline.lines)
                observed = self.executor.execute(assemble_template(replace(baseline, lines=lines)), states,
                    guest_pc=instruction.address, guest_instruction_size=instruction.size)
                source = unicorn.Uc(unicorn.UC_ARCH_ARM, unicorn.UC_MODE_THUMB)
                source.mem_map(0x10000000, 4096)
                source.mem_write(0x10000000, code)
                for state, result in zip(states, observed):
                    source.reg_write(arm_const.UC_ARM_REG_CPSR, 0x30 | state.nzcv << 28)
                    for register, value in zip(registers, state.core):
                        source.reg_write(register, value)
                    source.emu_start(0x10000001, 0x10000000+len(code), count=len(instructions))
                    self.assertEqual(result.outcome, 1, statement)
                    self.assertEqual(result.core, tuple(source.reg_read(r) for r in registers)+
                                     (source.reg_read(arm_const.UC_ARM_REG_PC),), statement)
                    self.assertEqual(result.nzcv, source.reg_read(arm_const.UC_ARM_REG_CPSR) >> 28 & 15, statement)

from __future__ import annotations

import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from armport.sr_range_optimizer import (
    RangeOptimizerTemplateRegistry, _optimize_v2_lines, optimize_template,
)
from armport.sr_target_exec import (
    NativeTargetExecutor, assemble_template_group, build_native_executor,
    deterministic_selftest_state,
)
from armport.sr_template_core import TemplateContext, TemplateInstance, TemplateResult
from armport.sr_templates_int import integer_template_registry


class RangeOptimizerV2Tests(unittest.TestCase):
    def test_new_rules_generalize_and_leave_near_misses_unchanged(self):
        positive = (
            (("lsl w5, w1, #7", "ubfx w12, w1, #25, #1", "add w0, w2, w5"),
             ("add w0, w2, w1, lsl #7",)),
            (("asr w7, w20, #31", "subs wzr, w22, w7"),
             ("subs wzr, w22, w20, asr #31",)),
            (("movz w5, #4095", "lsr w12, w5, #31", "add w25, w25, w5"),
             ("add w25, w25, #4095",)),
            (("movz w0, #255", "movk w0, #255, lsl #16"),
             ("orr w0, wzr, #0x00ff00ff",)),
            (("mov w4, w23", "csel w24, w4, w24, gt"),
             ("csel w24, w23, w24, gt",)),
        )
        for before, after in positive:
            with self.subTest(before=before):
                result, rules = _optimize_v2_lines(list(before))
                self.assertEqual(tuple(result), after)
                self.assertTrue(rules)
        near_misses = (
            ("lsl w5, w1, #3", "add w0, w2, w5", "str x5, [x15]"),
            ("lsl w10, w1, #3", "add w0, w2, w10"),
            ("lsl w5, w1, #3", "add w0, w5, w5"),
            ("lsl w5, w1, #32", "add w0, w2, w5"),
            ("ubfx w12, w1, #25, #1", "bl unknown_helper"),
            ("ubfx w12, w1, #25, #1", "cbz w0, .Lskip", ".Lskip:"),
            ("ldr w12, [x15]",),  # A dead load still has a fault contract.
            ("adds w12, w0, w1",),  # A dead destination still writes flags.
            ("movz w5, #4", "add w0, w5, w5"),
            ("mov w4, w23", "csel w24, w4, w4, gt"),
            ("movz w0, #4660", "movk w0, #22136, lsl #16"),
            ("mov w16, w0",), ("mov w17, w1",),
        )
        for lines in near_misses:
            with self.subTest(lines=lines):
                result, rules = _optimize_v2_lines(list(lines))
                self.assertEqual(tuple(result), lines)
                self.assertFalse(rules)

    def test_unaffected_templates_keep_v1_identity(self):
        registry = integer_template_registry()
        for word, name in ((0xE1A00001, "mov"), (0xE2400001, "sub"),
                           (0xE1500001, "cmp"), (0xE12FFF1E, "bx")):
            instance = TemplateInstance("A32", word.to_bytes(4, "little"), None,
                                        {"base_mnemonic": name})
            context = TemplateContext.create(1, guest_pc=0x10000000)
            a = RangeOptimizerTemplateRegistry(registry, "v1").emit(instance, context)
            b = RangeOptimizerTemplateRegistry(registry, "v2").emit(instance, context)
            self.assertEqual(a, b)

    def test_pc_read_logical_move_retains_attribution_and_legacy_api(self):
        from armport.sr_peephole import PeepholeTemplateRegistry
        from armport.sr_range_optimizer import _legacy_optimizer_keywords
        from armport.errors import InputError

        registry = integer_template_registry()
        instance = TemplateInstance('A32', bytes.fromhex('0f00a0e1'), None,
                                    {'base_mnemonic': 'mov'})
        context = TemplateContext.create(1, guest_pc=0x00FC00F4)
        old = PeepholeTemplateRegistry(registry, 'v1').emit(instance, context)
        self.assertEqual(old, RangeOptimizerTemplateRegistry(registry, 'v1').emit(instance, context))
        outcome = RangeOptimizerTemplateRegistry(registry, 'v2').outcome(instance, context)
        self.assertIn('R9_logical_moves', outcome.rules)
        self.assertEqual(outcome.pc_derived_immediates, (0x00FC00FC,))

        @_legacy_optimizer_keywords
        def entry(*, range_optimizer_version):
            return range_optimizer_version
        self.assertEqual(entry(peephole_version='v1'), 'v1')
        with self.assertRaisesRegex(InputError, 'supplied twice'):
            entry(peephole_version='v1', range_optimizer_version='v2')

    def test_thumb_outside_predeclared_v2_cohort_keeps_v1_bytes(self):
        instance = TemplateInstance('T16', bytes.fromhex('0130'), None,
                                    {'base_mnemonic': 'add'})
        context = TemplateContext.create(1, guest_pc=0x10000000)
        result = TemplateResult(lines=('movz w5, #4', 'lsr w12, w5, #31', 'add w0, w0, w5'))
        self.assertEqual(optimize_template(result, instance, context, version='v2'),
                         optimize_template(result, instance, context, version='v1'))

    def test_directed_a32_source_against_native_v2(self):
        # Independent instruction execution checks registers and all sixteen
        # initial NZCV combinations, rather than treating old output as truth.
        import unicorn
        from unicorn import arm_const

        cases = []
        for destination, left, right in ((0, 1, 2), (2, 1, 2), (1, 1, 2), (9, 12, 9)):
            for kind in range(3):
                for amount in (1, 7, 31):
                    shift = (amount << 7) | (kind << 5) | right
                    for flags in (0, 1):
                        word = 0xE0800000 | (flags << 20) | (left << 16) | (destination << 12) | shift
                        cases.append((word, "add"))
                    cases.append((0xE1500000 | (left << 16) | shift, "cmp"))
        cases.extend((word, name) for word, name in (
            (0xE2800CFF, "add"), (0xE280001F, "add"),
            (0xE3A001FF, "mov"), (0x13A001FF, "mov"),
            (0x11A00001, "mov"), (0xC1A09009, "mov"),
        ))
        registry = integer_template_registry()
        results = []
        changed = 0
        for ordinal, (word, name) in enumerate(cases, 1):
            instance = TemplateInstance("A32", word.to_bytes(4, "little"), None,
                                        {"base_mnemonic": name})
            context = TemplateContext.create(ordinal, guest_pc=0x10000000)
            baseline = registry.emit(instance, context)
            outcome = optimize_template(baseline, instance, context, version="v2")
            self.assertIsNone(outcome.result.trap_code)
            changed += outcome.result != optimize_template(baseline, instance, context, version="v1").result
            results.append(outcome.result)
        self.assertGreater(changed, 0)
        assembled = assemble_template_group(results)
        registers = [getattr(arm_const, f"UC_ARM_REG_R{i}") for i in range(13)]
        registers += [arm_const.UC_ARM_REG_SP, arm_const.UC_ARM_REG_LR]
        states = tuple(deterministic_selftest_state(i) for i in range(64))
        edges = (0, 1, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF)
        states += tuple(replace(deterministic_selftest_state(i), core=(value,) * 15, nzcv=i & 15)
                        for i in range(16) for value in edges)
        source = unicorn.Uc(unicorn.UC_ARCH_ARM, unicorn.UC_MODE_ARM)
        source.mem_map(0x10000000, 4096)
        with tempfile.TemporaryDirectory(prefix="sr-v2-directed-") as temporary:
            native = NativeTargetExecutor(build_native_executor(Path(temporary) / "executor.so"))
            for (word, name), template in zip(cases, assembled):
                target = native.execute(template, states, guest_pc=0x10000000, guest_instruction_size=4)
                source.mem_write(0x10000000, word.to_bytes(4, "little"))
                source.ctl_remove_cache(0x10000000, 0x10000004)
                for state, observed in zip(states, target):
                    source.reg_write(arm_const.UC_ARM_REG_CPSR, 0x10 | (state.nzcv << 28))
                    for register, value in zip(registers, state.core):
                        source.reg_write(register, value)
                    source.emu_start(0x10000000, 0x10000004, count=1)
                    expected = tuple(source.reg_read(r) for r in registers)
                    flags = (source.reg_read(arm_const.UC_ARM_REG_CPSR) >> 28) & 15
                    self.assertEqual(observed.outcome, 1)
                    self.assertEqual(observed.core[:15], expected, (name, hex(word), state.nzcv))
                    self.assertEqual(observed.core[15], source.reg_read(arm_const.UC_ARM_REG_PC))
                    self.assertEqual(observed.nzcv, flags, (name, hex(word), state.nzcv))


if __name__ == "__main__":
    unittest.main()

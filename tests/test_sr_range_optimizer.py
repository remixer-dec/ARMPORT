from __future__ import annotations

import unittest
from types import SimpleNamespace

from armport.sr_range_optimizer import (
    RangeOptimizerTemplateRegistry,
    optimize_template,
    qualification_summary,
)
from armport.sr_function import _range_optimizer_summary
from armport.sr_template_core import (
    TemplateContext,
    TemplateInstance,
    TemplateRegistry,
    TemplateResult,
)
from armport.sr_template_lint import assemble_template_batch, lint_template_text
from armport.sr_templates_int import integer_template_registry
from armport.sr_templates_mem import memory_template_registry


PC = 0x1005_1EB0


def _instance(word: int, mnemonic: str) -> TemplateInstance:
    return TemplateInstance(
        "A32", word.to_bytes(4, "little"), None,
        {"base_mnemonic": mnemonic},
    )


def _optimize(lines: tuple[str, ...], word: int, mnemonic: str):
    return optimize_template(
        TemplateResult(lines=lines), _instance(word, mnemonic),
        TemplateContext.create(1, guest_pc=PC), version="v1",
    )


class RangeOptimizerRuleTests(unittest.TestCase):
    def test_registry_preserves_control_templates_byte_for_byte(self) -> None:
        class Registry:
            @staticmethod
            def emit(instance, context):
                return TemplateResult(lines=(
                    "mrs x14, nzcv", "mov w4, w1", "msr nzcv, x14", "mov w0, w4",
                ))

        instance = _instance(0xE12FFF1E, "bx")
        original = Registry.emit(instance, TemplateContext.create(1, guest_pc=PC))
        rewritten = RangeOptimizerTemplateRegistry(Registry(), "v1").emit(
            instance, TemplateContext.create(1, guest_pc=PC),
        )
        self.assertEqual(rewritten, original)

    def test_qualification_report_uses_accepted_exact_pc_weights(self) -> None:
        class Registry:
            @staticmethod
            def emit(instance, context):
                return TemplateResult(lines=(
                    "mrs x14, nzcv", "mov w4, w1", "msr nzcv, x14", "mov w0, w4",
                ))

        cases = (
            SimpleNamespace(
                instance_id=1, guest_pc=PC, accepted_pc_count=7,
                template_instance=_instance(0xE1A00001, "mov"),
                form_key={"base_mnemonic": "mov"},
            ),
            SimpleNamespace(
                instance_id=2, guest_pc=PC + 4, accepted_pc_count=3,
                template_instance=_instance(0xE12FFF1E, "bx"),
                form_key={"base_mnemonic": "bx"},
            ),
        )
        report = qualification_summary(cases, Registry(), version="v1")
        self.assertEqual(report["exact_pc_denominator"], 10)
        self.assertEqual(report["rewritten"], {"instances": 1, "exact_pcs": 7})
        self.assertTrue(report["unrewritten"]["identity_preserved"])
        self.assertEqual(report["rules_exact_pcs"]["R1_flags"], 7)

    def test_unconditional_load_immediate_is_two_instructions(self) -> None:
        outcome = _optimize((
            "movz w7, #4", "movk w7, #0, lsl #16",
            "add w8, w1, w7", "add x12, x28, w8, uxtw",
            "ldr w4, [x12]", "mov w0, w4",
        ), 0xE5910004, "ldr")
        self.assertEqual(outcome.shape, "ldr_rn_imm")
        self.assertEqual(outcome.result.lines[:-1], (
            "add w8, w1, #4", "ldr w0, [x28, w8, uxtw]",
        ))
        self.assertEqual(outcome.instructions_after, 2)
        self.assertEqual(outcome.rules, ("R3_addresses", "R4_results"))

    def test_zero_offset_load_uses_direct_guest_index(self) -> None:
        outcome = _optimize((
            "movz w7, #0", "movk w7, #0, lsl #16",
            "add w8, w1, w7", "add x12, x28, w8, uxtw",
            "ldr w4, [x12]", "mov w0, w4",
        ), 0xE5910000, "ldr")
        self.assertEqual(outcome.result.lines[:-1], (
            "ldr w0, [x28, w1, uxtw]",
        ))
        self.assertEqual(outcome.instructions_after, 1)

    def test_register_move_drops_dead_flag_round_trip_and_scratch(self) -> None:
        outcome = _optimize((
            "mrs x14, nzcv", "mov w4, w1", "msr nzcv, x14", "mov w0, w4",
        ), 0xE1A00001, "mov")
        self.assertEqual(outcome.shape, "mov_reg")
        self.assertEqual(outcome.result.lines[:-1], ("mov w0, w1",))
        self.assertEqual(outcome.instructions_after, 1)
        self.assertEqual(outcome.rules, ("R1_flags", "R4_results"))

    def test_add_immediate_folds_constant_and_direct_result(self) -> None:
        outcome = _optimize((
            "mrs x14, nzcv", "movz w5, #4", "movk w5, #0, lsl #16",
            "add w4, w1, w5", "msr nzcv, x14", "mov w0, w4",
        ), 0xE2810004, "add")
        self.assertEqual(outcome.shape, "add_imm")
        self.assertEqual(outcome.result.lines[:-1], ("add w0, w1, #4",))
        self.assertEqual(outcome.instructions_after, 1)
        self.assertEqual(
            outcome.rules, ("R1_flags", "R4_results", "R2_constants"),
        )

    def test_cmp_drops_unused_flag_save_and_folds_immediate(self) -> None:
        outcome = _optimize((
            "mrs x14, nzcv", "movz w5, #4", "movk w5, #0, lsl #16",
            "subs wzr, w0, w5",
        ), 0xE3500004, "cmp")
        self.assertEqual(outcome.shape, "cmp_imm")
        self.assertEqual(outcome.result.lines[:-1], ("cmp w0, #4",))
        self.assertEqual(outcome.instructions_after, 1)

    def test_literal_address_folds_at_32_bit_wrap(self) -> None:
        outcome = _optimize((
            "movz w6, #65532", "movk w6, #65535, lsl #16",
            "movz w7, #4", "movk w7, #0, lsl #16",
            "add w8, w6, w7", "add x12, x28, w8, uxtw",
            "ldr w4, [x12]", "mov w0, w4",
        ), 0xE59F0004, "ldr")
        self.assertEqual(outcome.shape, "ldr_literal_pc_imm")
        self.assertEqual(outcome.result.lines[:-1], (
            "movz w8, #0", "ldr w0, [x28, w8, uxtw]",
        ))
        self.assertIn("R5_pc_constants", outcome.rules)

    def test_preindex_writeback_updates_base_before_access(self) -> None:
        outcome = _optimize((
            "movz w7, #4", "movk w7, #0, lsl #16",
            "add w8, w1, w7", "add x12, x28, w8, uxtw",
            "str w0, [x12]", "mov w1, w8",
        ), 0xE5A10004, "str")
        self.assertEqual(outcome.result.lines[:-1], (
            "add w8, w1, #4", "str w0, [x28, w8, uxtw]", "mov w1, w8",
        ))

    def test_multi_access_address_temporary_is_preserved(self) -> None:
        outcome = _optimize((
            "movz w7, #16", "movk w7, #0, lsl #16",
            "sub w8, w27, w7", "add x12, x28, w8, uxtw",
            "str w19, [x12]", "str w20, [x12, #4]",
        ), 0xE92D4830, "push")
        self.assertFalse("R3_addresses" in outcome.rules)
        self.assertIn("str w20, [x12, #4]", outcome.result.lines)

    def test_postindex_writeback_occurs_after_faulting_access(self) -> None:
        outcome = _optimize((
            "movz w7, #4", "movk w7, #0, lsl #16",
            "mov w8, w1", "add w11, w1, w7",
            "add x12, x28, w8, uxtw", "ldr w4, [x12]",
            "mov w1, w11", "mov w0, w4",
        ), 0xE4910004, "ldr")
        self.assertEqual(outcome.result.lines[:-1], (
            "ldr w0, [x28, w1, uxtw]", "add w1, w1, #4",
        ))

    def test_direct_result_near_miss_preserves_live_postindex_offset(self) -> None:
        outcome = _optimize((
            "mov w7, w0", "mov w8, w2", "add w11, w2, w7",
            "add x12, x28, w8, uxtw", "ldr w4, [x12]",
            "mov w2, w11", "mov w0, w4",
        ), 0xE6920000, "ldr")
        self.assertNotIn("R4_results", outcome.rules)
        self.assertIn("ldr w4", "\n".join(outcome.result.lines))

    def test_flag_writer_near_miss_is_unchanged(self) -> None:
        outcome = _optimize((
            "mrs x14, nzcv", "adds w4, w0, w1", "msr nzcv, x14",
        ), 0xE0800001, "add")
        self.assertFalse(outcome.changed)
        self.assertEqual(outcome.result.lines, (
            "mrs x14, nzcv", "adds w4, w0, w1", "msr nzcv, x14",
        ))

    def test_noncanonical_address_near_miss_is_unchanged(self) -> None:
        outcome = _optimize((
            "add x12, x28, w8, sxtw", "ldr w4, [x12]",
        ), 0xE5910004, "ldr")
        self.assertFalse(outcome.changed)

    def test_rewritten_templates_lint_and_assemble_on_armv8_baseline(self) -> None:
        context = TemplateContext.create(1, guest_pc=PC)
        cases = (
            (_instance(0xE5910004, "ldr"), memory_template_registry()),
            (_instance(0xE5810004, "str"), memory_template_registry()),
            (_instance(0xE2810004, "add"), integer_template_registry()),
            (_instance(0xE1A00001, "mov"), integer_template_registry()),
            (_instance(0xE3500004, "cmp"), integer_template_registry()),
        )
        results = tuple(
            RangeOptimizerTemplateRegistry(registry, "v1").emit(instance, context)
            for instance, registry in cases
        )
        self.assertTrue(all(not lint_template_text(result) for result in results))
        assemble_template_batch(results)

    def test_report_is_exact_pc_weighted_and_deduplicates_shared_owners(self) -> None:
        disposition = {
            "version": "v1", "rewritten": True,
            "rules": ["R1_flags", "R4_results"], "shape": "mov_reg",
            "instructions_before": 4, "instructions_after": 1,
            "pc_derived_immediates": [],
        }
        records = [
            {"rva": 4, "function": "a", "instruction": "mov", "peephole": disposition},
            {"rva": 4, "function": "b", "instruction": "mov", "peephole": disposition},
            {"rva": 8, "function": "a", "instruction": "mov", "peephole": disposition},
        ]
        report = _range_optimizer_summary(records, "v1")
        self.assertEqual(report["promotion"]["exact_pcs"], 2)
        self.assertEqual(report["promotion"]["exact_pc_denominator"], 2)
        self.assertEqual(report["promotion"]["pc_copies"], 3)
        self.assertEqual(report["top_five_gate"]["average_after"], 1.0)
        self.assertEqual(report["rules_exact_pcs"]["R1_flags"], 2)

    def test_report_allows_unrewritten_shared_control_tail_lengths(self) -> None:
        first = {
            "version": "v1", "rewritten": False, "rules": [],
            "shape": "control", "instructions_before": 4,
            "instructions_after": 4, "pc_derived_immediates": [],
        }
        second = {**first, "instructions_before": 7, "instructions_after": 7}
        records = [
            {"rva": 4, "function": "a", "instruction": "bx", "peephole": first},
            {"rva": 4, "function": "b", "instruction": "bx", "peephole": second},
            {
                "rva": 8, "function": "a", "instruction": "mov",
                "peephole": {
                    "version": "v1", "rewritten": True,
                    "rules": ["R1_flags"], "shape": "mov_reg",
                    "instructions_before": 4, "instructions_after": 1,
                    "pc_derived_immediates": [],
                },
            },
        ]
        report = _range_optimizer_summary(records, "v1")
        self.assertEqual(report["instructions"]["before"], 11)
        self.assertEqual(report["instructions"]["after"], 8)


if __name__ == "__main__":
    unittest.main()

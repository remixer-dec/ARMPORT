from __future__ import annotations

import unittest

from armport.sr_template_core import TemplateContext, TemplateInstance
from armport.sr_template_lint import assemble_template_batch, lint_template_text
from armport.sr_templates_fp import emit_fp, fp_template_registry


def _instance(encoding: str, mnemonic: str) -> TemplateInstance:
    return TemplateInstance(
        isa="A32",
        encoding=bytes.fromhex(encoding),
        it_cond=None,
        form_key={"isa": "A32", "base_mnemonic": mnemonic},
        library="fixture.so",
    )


class SrFpTemplateTests(unittest.TestCase):
    def test_scalar_arithmetic_uses_scratch_and_lane_insert(self) -> None:
        result = emit_fp(_instance("000a300e", "vadd"), TemplateContext.create(1))
        self.assertIsNone(result.trap_code)
        self.assertIn("fadd s18, s16, s17", result.lines)
        self.assertIn("mov v0.s[0], v18.s[0]", result.lines)
        self.assertIn("mrs x11, fpsr", result.lines)
        self.assertEqual(lint_template_text(result), ())
        assemble_template_batch((result,))

    def test_nonfused_accumulate_has_separate_multiply_and_add(self) -> None:
        result = emit_fp(_instance("004a09ee", "vmla"), TemplateContext.create(2))
        self.assertIsNone(result.trap_code)
        multiply = result.lines.index("fmul s19, s17, s18")
        addition = result.lines.index("fadd s20, s16, s19")
        self.assertLess(multiply, addition)
        self.assertFalse(any("fmadd" in line for line in result.lines))

    def test_negative_nonfused_accumulate_sign_adjusts_before_add(self) -> None:
        result = emit_fp(_instance("087a1aee", "vnmls"), TemplateContext.create(11))
        self.assertIsNone(result.trap_code)
        self.assertIn("fneg s16, s16", result.lines)
        self.assertIn("fmul s19, s17, s18", result.lines)
        self.assertIn("fadd s20, s16, s19", result.lines)
        self.assertNotIn("fsub s20, s16, s19", result.lines)
        assemble_template_batch((result,))

    def test_compare_updates_fpscr_and_restores_guest_nzcv(self) -> None:
        result = emit_fp(_instance("476af4ee", "vcmp"), TemplateContext.create(3))
        self.assertIsNone(result.trap_code)
        self.assertIn("mrs x14, nzcv", result.lines)
        self.assertIn("fcmp s16, s17", result.lines)
        self.assertEqual(result.lines[-1], "msr nzcv, x14")

    def test_aligned_structure_load_preserves_sibling_d_lanes(self) -> None:
        result = emit_fp(_instance("ef0a60f4", "vld1"), TemplateContext.create(4))
        self.assertIsNone(result.trap_code)
        self.assertIn("ldr d16, [x12, #0]", result.lines)
        self.assertIn("mov v8.d[0], v16.d[0]", result.lines)
        self.assertIn("mov v8.d[1], v16.d[0]", result.lines)
        assemble_template_batch((result,))

    def test_structure_lane_is_decoded_from_encoding(self) -> None:
        result = emit_fp(_instance("3f38eef4", "vld1"), TemplateContext.create(5))
        self.assertIsNone(result.trap_code)
        self.assertIn("ldr s16, [x12, #0]", result.lines)
        self.assertIn("mov v9.s[2], v16.s[0]", result.lines)
        self.assertNotIn("ldr d16, [x12, #0]", result.lines)
        assemble_template_batch((result,))

    def test_two_structure_lanes_are_decoded_from_encoding(self) -> None:
        result = emit_fp(_instance("8f89a6f4", "vld2"), TemplateContext.create(6))
        self.assertIsNone(result.trap_code)
        self.assertIn("mov v4.s[1], v16.s[0]", result.lines)
        self.assertIn("mov v4.s[3], v16.s[0]", result.lines)
        assemble_template_batch((result,))

    def test_four_d_structure_store_keeps_full_transfer_width(self) -> None:
        result = emit_fp(_instance("ad2305f4", "vst2"), TemplateContext.create(12))
        self.assertIsNone(result.trap_code)
        self.assertIn("st2 {v16.4s, v17.4s}, [x12]", result.lines)
        self.assertNotIn("st2 {v16.2s, v17.2s}, [x12]", result.lines)
        assemble_template_batch((result,))

    def test_vmov_and_vdup_lanes_are_decoded_from_encoding(self) -> None:
        move = emit_fp(_instance("900b33ee", "vmov"), TemplateContext.create(7))
        duplicate = emit_fp(_instance("202cf6f3", "vdup"), TemplateContext.create(8))
        self.assertIn("mov w11, v9.s[3]", move.lines)
        self.assertIn("dup v16.4h, v8.h[1]", duplicate.lines)
        assemble_template_batch((move, duplicate))

    def test_neon_fp_lane_uses_encoding_and_fp_operation(self) -> None:
        result = emit_fp(_instance("6049a4f3", "vmul"), TemplateContext.create(9))
        self.assertIsNone(result.trap_code)
        self.assertIn("dup v17.4s, v0.s[1]", result.lines)
        self.assertIn("fmul v18.4s, v2.4s, v17.4s", result.lines)
        self.assertFalse(any(line.startswith("mul ") for line in result.lines))
        assemble_template_batch((result,))

    def test_neon_integer_conversion_uses_standard_fpcr_mode(self) -> None:
        result = emit_fp(_instance("4886bbf3", "vcvt"), TemplateContext.create(13))
        self.assertIsNone(result.trap_code)
        self.assertIn("scvtf v18.4s, v4.4s", result.lines)
        self.assertIn("msr fpcr, x12", result.lines)
        self.assertEqual(result.lines[-1], "msr fpcr, x14")
        assemble_template_batch((result,))

    def test_invalid_structure_lane_alignment_traps(self) -> None:
        result = emit_fp(_instance("1f38eef4", "vld1"), TemplateContext.create(10))
        self.assertEqual(result.trap_code, "SR_UNSUPPORTED_INSTANCE")

    def test_registry_traps_family_mismatch(self) -> None:
        instance = _instance("000a300e", "vmul")
        result = fp_template_registry().emit(instance, TemplateContext.create(5))
        self.assertEqual(result.trap_code, "SR_UNSUPPORTED_INSTANCE")


if __name__ == "__main__":
    unittest.main()

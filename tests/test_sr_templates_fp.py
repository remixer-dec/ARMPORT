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


class SrVectorImmediateExecutionTests(unittest.TestCase):
    """VMOV/VMVN immediates against ARM, including MOVI/MVNI/FMOV forms."""

    @classmethod
    def setUpClass(cls) -> None:
        import tempfile
        from pathlib import Path
        from armport.sr_target_exec import NativeTargetExecutor, build_native_executor
        cls._temporary = tempfile.TemporaryDirectory()
        cls.executor = NativeTargetExecutor(
            build_native_executor(Path(cls._temporary.name) / "sr_exec.so"))

    @classmethod
    def tearDownClass(cls) -> None:
        cls._temporary.cleanup()

    def _arm_word(self, text: str) -> bytes:
        import subprocess, tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "a.s"
            source.write_text(".syntax unified\n.arch armv7-a\n.fpu neon-vfpv4\n.arm\n.text\n"
                              + text + "\n")
            subprocess.run(["arm-linux-gnueabihf-as", "-o", str(source.with_suffix(".o")),
                            str(source)], check=True, capture_output=True)
            from elftools.elf.elffile import ELFFile
            with source.with_suffix(".o").open("rb") as handle:
                return ELFFile(handle).get_section_by_name(".text").data()[:4]

    def test_vector_immediates_match_arm_and_use_direct_forms(self) -> None:
        import unicorn
        from unicorn import arm_const as arm
        from armport.sr_target_exec import assemble_template, deterministic_selftest_state
        cases = (
            ("vmov.i32 q1, #0", "movi v1.2d, #0"), ("vmov.i32 d5, #0", "movi v16.2d, #0"),
            ("vmov.i32 d4, #0xff00", "movi v16.2d, #0xff000000ff00"),
            ("vmov.i32 d4, #0x5600", "movi v16.4s, #86, lsl #8"),
            ("vmov.i32 q2, #0x7f000000", "movi v2.4s, #127, lsl #24"),
            ("vmov.i16 d7, #0x1200", "movi v16.8h, #18, lsl #8"),
            ("vmov.i8 q3, #0x5a", "movi v3.16b, #90"),
            ("vmov.f32 q4, #1.0", "fmov v4.4s, #1.0"), ("vmov.f32 q6, #-0.5", "movi v6.4s, #191, lsl #24"),
            ("vmov.f32 q6, #31.0", "fmov v6.4s, #31.0"),
            ("vmvn.i32 d6, #0xff", "movi v16.2d, #0xffffff00ffffff00"),
            ("vmvn.i32 d6, #0x12", "mvni v16.4s, #18"), ("vmvn.i16 q5, #0x3400", "mvni v5.8h, #52, lsl #8"),
            # Scalar VFP immediates share FMOV's 8-bit float encoding.
            ("vmov.f32 s3, #-1.25", "fmov s16, #-1.25"), ("vmov.f64 d9, #31.0", "fmov d16, #31.0"),
            ("vmov.f64 d2, #0.125", "fmov d16, #0.125"), ("vmov.f32 s0, #1.9375", "fmov s16, #1.9375"),
            # Near miss: MSL forms keep the general-purpose register path.
            ("vmov.i32 d8, #0x12ffff", "dup v16.2s, w11"),
        )
        base = deterministic_selftest_state(3)
        for text, expected in cases:
            with self.subTest(text=text):
                encoding = self._arm_word(text)
                result = emit_fp(_instance(encoding.hex(), text.split(".")[0]),
                                 TemplateContext.create(5, guest_pc=0x10000000))
                self.assertIsNone(result.trap_code)
                self.assertIn(expected, result.lines)
                actual = self.executor.execute(assemble_template(result), (base,),
                                               guest_pc=0x10000000, guest_instruction_size=4)[0]
                reference = unicorn.Uc(unicorn.UC_ARCH_ARM, unicorn.UC_MODE_ARM)
                reference.mem_map(0x10000000, 4096)
                reference.mem_write(0x10000000, encoding)
                reference.reg_write(arm.UC_ARM_REG_C1_C0_2,
                                    reference.reg_read(arm.UC_ARM_REG_C1_C0_2) | (0xF << 20))
                reference.reg_write(arm.UC_ARM_REG_FPEXC, 0x40000000)
                for index in range(32):
                    reference.reg_write(getattr(arm, f"UC_ARM_REG_D{index}"),
                                        int.from_bytes(base.vectors[8*index:8*index+8], "little"))
                reference.emu_start(0x10000000, 0x10000004)
                expected_vectors = b"".join(
                    reference.reg_read(getattr(arm, f"UC_ARM_REG_D{index}")).to_bytes(8, "little")
                    for index in range(32))
                self.assertEqual(actual.vectors, expected_vectors)

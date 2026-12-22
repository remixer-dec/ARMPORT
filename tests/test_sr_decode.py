from __future__ import annotations

import shutil
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from armport.io import write_gzip_jsonl
from armport.sr_decode import Imm, Mem, Reg, RegList, Shifted, Target, UnsupportedEncoding, decode
from armport.sr_decode_types import ElementList, Scalar, VReg
from armport.sr_decode_consensus import consensus_for_instance, template_depends_on_disagreement
from armport.sr_decode_gate import run_decode_gate
from armport.sr_decode_gnu import compare_with_gnu
from armport.sr_template_core import (
    TemplateContext,
    TemplateInstance,
    TemplateRegistry,
    TemplateResult,
)
from armport.sr_templates_ctl import ControlUnsupported, bind_control, control_template


def a32(word: int, address: int = 0x1000_1000):
    return decode("A32", word.to_bytes(4, "little"), address)


def t16(half: int, address: int = 0x1000_1000):
    return decode("T16", half.to_bytes(2, "little"), address)


def t32(first: int, second: int, address: int = 0x1000_1000):
    encoding = first.to_bytes(2, "little") + second.to_bytes(2, "little")
    return decode("T32", encoding, address)


class A32DataProcessingTests(unittest.TestCase):
    def test_s_bit_is_exact_for_carry_consumers(self) -> None:
        self.assertFalse(a32(0xE0A00001).setflags)  # adc r0, r0, r1
        self.assertTrue(a32(0xE0B00001).setflags)  # adcs r0, r0, r1
        self.assertFalse(a32(0xE2C00000).setflags)  # sbc r0, r0, #0
        self.assertFalse(a32(0xE2E11000).setflags)  # rsc r1, r1, #0

    def test_rotated_immediate_value_and_carry_source(self) -> None:
        decoded = a32(0xE3A004FF)  # mov r0, #0xff000000
        self.assertEqual(decoded.operands[1], Imm(0xFF00_0000, carry_from_rotation=True))
        self.assertEqual(a32(0xE3A000FF).operands[1], Imm(0xFF))

    def test_shift_aliases_decode_architectural_amounts(self) -> None:
        self.assertEqual(a32(0xE1A00102).mnemonic, "lsl")
        lsr32 = a32(0xE1A00022)  # lsr r0, r2, #32 (imm5 == 0)
        self.assertEqual((lsr32.mnemonic, lsr32.operands[2]), ("lsr", Imm(32)))
        rrx = a32(0xE1A00062)
        self.assertEqual((rrx.mnemonic, rrx.operands), ("rrx", (Reg(0), Reg(2))))
        register_shift = a32(0xE0810312)  # add r0, r1, r2, lsl r3
        self.assertEqual(register_shift.operands[2], Shifted(2, "lsl", amount_reg=3))

    def test_pc_destination_is_alu_write(self) -> None:
        decoded = a32(0xE08FF100)  # add pc, pc, r0, lsl #2
        self.assertEqual(decoded.control.kind, "pc_alu")
        self.assertEqual(decoded.control.pc_write, "alu")
        self.assertEqual(a32(0xE1A0F00E).control.pc_write, "alu")  # mov pc, lr


class A32MemoryTests(unittest.TestCase):
    def test_addressing_modes(self) -> None:
        self.assertEqual(a32(0xE4903004).operands[1],
                         Mem(0, imm=4, add=True, index=False, wback=True))
        self.assertEqual(a32(0xE7110102).operands[1],
                         Mem(1, reg=2, shift_kind="lsl", shift_amount=2, add=False))
        self.assertEqual(a32(0xE5B10008).operands[1], Mem(1, imm=8, wback=True))

    def test_doubleword_pair_and_single_register_aliases(self) -> None:
        self.assertEqual(a32(0xE1C020D4).operands[:2], (Reg(2), Reg(3)))
        pop = a32(0xE49DF004)
        self.assertEqual((pop.mnemonic, pop.operands, pop.control.kind),
                         ("pop", (RegList((15,)),), "pc_load"))
        self.assertEqual(a32(0xE52D2004).mnemonic, "push")

    def test_block_transfer_modes(self) -> None:
        self.assertEqual(a32(0xE8BD8010).operands, (RegList((4, 15)),))
        self.assertEqual(a32(0xE8BD8010).control.pc_write, "load")
        self.assertEqual(a32(0xE9900003).mnemonic, "ldmib")
        self.assertTrue(a32(0xE8A70003).writeback)

    def test_near_misses_fail_closed(self) -> None:
        with self.assertRaises(UnsupportedEncoding):
            a32(0x000A50F0)  # strd with odd Rt
        with self.assertRaises(UnsupportedEncoding):
            a32(0x38FAC3F9)  # ldm with user-bank ^


class ControlTests(unittest.TestCase):
    def test_a32_branch_and_link_targets(self) -> None:
        branch = a32(0xEAFFFFFE, 0x1000_2000)  # b .
        self.assertEqual(branch.control.target, Target(0x1000_2000, "arm"))
        call = a32(0xEB000010, 0x1000_2000)
        self.assertEqual(call.control.target, Target(0x1000_2048, "arm"))
        self.assertEqual(call.control.return_address, 0x1000_2004)
        conditional = a32(0x0A000000, 0x1000_2000)
        self.assertEqual(conditional.cond, "eq")

    def test_a32_blx_immediate_switches_to_thumb_with_h_bit(self) -> None:
        decoded = a32(0xFB000010, 0x1000_2000)  # H = 1
        self.assertEqual(decoded.control.target, Target(0x1000_204A, "thumb"))
        self.assertEqual(decoded.control.pc_write, "bx")

    def test_register_branches(self) -> None:
        bx = a32(0xE12FFF1E)
        self.assertEqual((bx.control.kind, bx.control.target_register), ("indirect_branch", 14))
        blx = a32(0xE12FFF33, 0x1000_2000)
        self.assertEqual((blx.control.kind, blx.control.return_address),
                         ("indirect_call", 0x1000_2004))

    def test_thumb_calls_and_branches(self) -> None:
        call = t32(0xF000, 0xF810, 0x1000_2002)  # bl
        self.assertEqual(call.control.target, Target(0x1000_2026, "thumb"))
        self.assertEqual(call.control.return_address, 0x1000_2007)
        blx = t32(0xF000, 0xE810, 0x1000_2002)  # blx: Align(PC, 4)
        self.assertEqual(blx.control.target, Target(0x1000_2024, "arm"))
        conditional = t16(0xD0FE, 0x1000_2000)
        self.assertEqual((conditional.cond, conditional.control.target),
                         ("eq", Target(0x1000_2000, "thumb")))
        thumb_blx = t16(0x4798, 0x1000_2000)
        self.assertEqual(thumb_blx.control.return_address, 0x1000_2003)
        pop = t16(0xBD10)
        self.assertEqual((pop.operands, pop.control.pc_write), ((RegList((4, 15)),), "load"))
        self.assertEqual(t16(0x46F7).control.pc_write, "branch")  # mov pc, lr (Thumb)

    def test_wide_branch_targets_and_pc_loads(self) -> None:
        bne = t32(0xF47F, 0xAFF8, 0x1000_000C)
        self.assertEqual((bne.cond, bne.control.target), ("ne", Target(0x1000_0000, "thumb")))
        self.assertEqual(t32(0xF000, 0x9000).mnemonic, "b")
        self.assertEqual(t32(0xF000, 0xD000).mnemonic, "bl")
        self.assertEqual(t32(0xF000, 0xC000).mnemonic, "blx")
        literal = t32(0xF85F, 0xF008)
        self.assertEqual(literal.operands, (Reg(15), Mem(15, imm=8, add=False)))
        self.assertEqual(literal.control.pc_write, "load")
        self.assertEqual(t32(0xE8BD, 0x8010).operands, (RegList((4, 15)),))
        with self.assertRaises(UnsupportedEncoding):
            t32(0xE8BD, 0xC010)  # pop with both LR and PC

    def test_compare_branch_keeps_register_condition_and_flags(self) -> None:
        for half, inverse in ((0xB100, "cbnz"), (0xB900, "cbz")):
            instance = TemplateInstance("T16", half.to_bytes(2, "little"), None, {})
            context = TemplateContext.create(1, guest_pc=0x1000)
            template = control_template(instance, context)
            result = bind_control(template, ("b destination",), skip_label=".Lskip")
            self.assertEqual(result.lines, (f"{inverse} w0, .Lskip", "b destination", ".Lskip:"))
            self.assertEqual(result.reads, frozenset({"r0"}))
            with self.assertRaises(UnsupportedEncoding):
                decode("T16", instance.encoding, context.guest_pc, "eq")

    def test_table_branches_decode_and_lower_as_indirect_memory_reads(self) -> None:
        instruction = t32(0xE8D3, 0xF014)
        self.assertEqual(instruction.operands, (Mem(3, reg=4, shift_kind="lsl", shift_amount=1),))
        self.assertEqual(instruction.control.kind, "table_branch")
        template = control_template(
            TemplateInstance("T32", bytes.fromhex("d3e814f0"), None, {}),
            TemplateContext.create(1, guest_pc=0x1000),
        )
        self.assertTrue(template.memory_read)
        self.assertTrue(template.dynamic)
        self.assertEqual(template.value[-3:], (
            "ldrh w17, [x12]", "add w16, w16, w17, lsl #1", "orr w16, w16, #1"))

    def test_wide_moves_and_doubleword_transfers(self) -> None:
        self.assertEqual(t32(0xF248, 0x0301).operands, (Reg(3), Imm(32769)))
        self.assertEqual(t32(0xF04F, 0x30FF).operands, (Reg(0), Imm(0xFFFFFFFF)))
        self.assertEqual(t32(0xF44F, 0x71DB).operands, (Reg(1), Imm(438, True)))
        store = t32(0xE9CD, 0x8901)
        self.assertEqual((store.mnemonic, store.operands), ("strd", (Reg(8), Reg(9), Mem(13, imm=4))))
        with self.assertRaises(UnsupportedEncoding):
            t32(0xE9DD, 0x8801)  # LDRD cannot load both words into the same register.

    @unittest.skipUnless(shutil.which("arm-linux-gnueabihf-objdump"), "requires GNU ARM objdump")
    def test_wide_arithmetic_and_coprocessor_forms_agree_with_gnu(self) -> None:
        words = (
            (0xFB05, 0x7406),  # mla r4, r5, r6, r7
            (0xFB05, 0xF406),  # mul.w r4, r5, r6
            (0xFB05, 0x7416),  # mls r4, r5, r6, r7
            (0xFBA6, 0x4507),  # umull r4, r5, r6, r7
            (0xFBE6, 0x4567),  # umaal r4, r5, r6, r7
            (0xFA0F, 0xF192),  # sxth.w r1, r2, ror #8
            (0xFA15, 0xF488),  # uxtah r4, r5, r8
            (0xFA3F, 0xF1B2),  # uxtb16 r1, r2, ror #24
            (0xEE00, 0x5A10),  # vmov s0, r5
            (0xEEBC, 0x0BC0),  # vcvt.u32.f64 s0, d0
            (0xFF22, 0x0411),  # vqshl.u32 d0, d1, d2
            (0xEF02, 0x0401),  # vshl.s8 d0, d1, d2
            (0xF9CE, 0x383F),  # vst1.32 {d19[0]}, [lr :32]
            (0xF3BF, 0x8F5B),  # dmb ish
            (0xF3BF, 0x8F2F),  # clrex
            (0xF20F, 0x0004),  # addw r0, pc, #4
            (0xF2AF, 0x090B),  # subw r9, pc, #11
            (0xF2AD, 0x0D64),  # subw sp, sp, #100
            (0xEA71, 0x00F2),  # orns r0, r1, r2, ror #3
            (0xF361, 0x100B),  # bfi r0, r1, #4, #8
            (0xF36F, 0x100B),  # bfc r0, #4, #8
            (0xFA91, 0xF081),  # rev.w r0, r1
            (0xFA91, 0xF091),  # rev16.w r0, r1
            (0xFA91, 0xF0A1),  # rbit r0, r1
            (0xFA91, 0xF0B1),  # revsh.w r0, r1
            (0xFB11, 0x3012),  # smlabt r0, r1, r2, r3
            (0xFB11, 0xF022),  # smultb r0, r1, r2
            (0xFB51, 0xF002),  # smmul r0, r1, r2
            (0xFB51, 0x3002),  # smmla r0, r1, r2, r3
            (0xFB91, 0xF0F2),  # sdiv r0, r1, r2
            (0xFBB1, 0xF9F2),  # udiv r9, r1, r2
            (0xE851, 0x0FFF),  # ldrex r0, [r1, #1020]
            (0xE842, 0x1001),  # strex r0, r1, [r2, #4]
            (0xE8D1, 0x0F4F),  # ldrexb r0, [r1]
            (0xE8D1, 0x0F5F),  # ldrexh r0, [r1]
            (0xE8D2, 0x057F),  # ldrexd r0, r5, [r2]
            (0xE8C2, 0x1F40),  # strexb r0, r1, [r2]
            (0xE8C2, 0x1F50),  # strexh r0, r1, [r2]
            (0xE8C4, 0x2770),  # strexd r0, r2, r7, [r4]
        )
        instances = [
            ("T32", first.to_bytes(2, "little") + second.to_bytes(2, "little"), None)
            for first, second in words
        ]
        instances.append(("T32", bytes.fromhex("21ef0208"), "eq"))  # vaddeq.i32
        instances.append(("T16", bytes.fromhex("01a0"), None))  # adr r0
        failures = [row for row in compare_with_gnu(instances) if row.status != "match"]
        self.assertEqual([(row.gnu, row.sr, row.status) for row in failures], [])

    def test_wide_new_tables_preserve_context_and_reject_invalid_registers(self) -> None:
        shift = decode("T32", bytes.fromhex("22ff1104"), 0x102, "ne")
        self.assertEqual((shift.isa, shift.address, shift.raw, shift.cond), ("T32", 0x102, 0xFF220411, "ne"))
        self.assertEqual(shift.operands, (VReg("d", 0), VReg("d", 1), VReg("d", 2)))
        self.assertEqual(shift.datatypes, ("u32",))
        for first, second in (
            (0xFBA6, 0x4407),  # long multiply destinations overlap
            (0xFB05, 0xF416),  # MLS cannot use PC as the addend
            (0xFA1F, 0xFD82),  # extend cannot write SP on ARMv7
            (0xF361, 0x1002),  # bfi with its last bit below its first
            (0xF361, 0x0D07),  # bfi cannot write SP
            (0xFA91, 0xF082),  # rev.w needs the same source in both fields
            (0xFB91, 0x30F2),  # sdiv with a register in the fixed field
            (0xE842, 0x1101),  # strex r1, r1: the status overlaps the value
            (0xE842, 0x1200),  # strex r2, r1, [r2]: the status overlaps the base
            (0xE8D2, 0x007F),  # ldrexd needs two registers
            (0xE8D1, 0x0F6F),  # unallocated exclusive width
            (0xE85F, 0x0F00),  # ldrex has no literal form
        ):
            with self.subTest(first=first, second=second), self.assertRaises(UnsupportedEncoding):
                t32(first, second)

    def test_decode_reuse_keeps_address_and_it_context_distinct(self) -> None:
        encoding = bytes.fromhex("4018")
        ordinary = decode("T16", encoding, 0x1000)
        conditional = decode("T16", encoding, 0x1000, "eq")
        self.assertIs(conditional, decode("T16", bytearray(encoding), 0x1000, "eq"))
        self.assertTrue(ordinary.setflags)
        self.assertEqual((conditional.setflags, conditional.cond), (False, "eq"))
        self.assertEqual(decode("T16", encoding, 0x1002, "eq").address, 0x1002)


class SimdTests(unittest.TestCase):
    def test_lane_and_alignment_come_from_bits(self) -> None:
        decoded = a32(0xF4EE383F)  # vld1.32 {d19[0]}, [lr :32]
        self.assertEqual(decoded.operands[0], ElementList((19,), lane=0))
        self.assertEqual(decoded.operands[1], Mem(14, align=4, index=True, wback=False))
        multi = a32(0xF42462AD)  # vld1.32 {d6-d9}, [r4 :128]!
        self.assertEqual(multi.operands[0], ElementList((6, 7, 8, 9)))
        self.assertTrue(multi.operands[1].wback)

    def test_vfp_registers_and_conversions(self) -> None:
        self.assertEqual(a32(0xED9F0B02).operands, (VReg("d", 0), Mem(15, imm=8)))
        convert = a32(0xEEBD0AC0)  # vcvt.s32.f32 s0, s0 (round toward zero)
        self.assertEqual((convert.mnemonic, convert.datatypes), ("vcvt", ("s32", "f32")))
        self.assertEqual(a32(0xEEBD0A40).mnemonic, "vcvtr")
        scalar = a32(0xEE100B90)
        self.assertEqual(scalar.operands, (Reg(0), Scalar(16, 0)))

    def test_vext_immediate_is_in_bytes(self) -> None:
        decoded = a32(0xF2F014A0)
        self.assertEqual(decoded.operands[3], Imm(4))


class ConsensusTests(unittest.TestCase):
    def test_capstone_adc_flag_defect_is_reported(self) -> None:
        result = consensus_for_instance("A32", (0xE2A00000).to_bytes(4, "little"), 0x1000)
        self.assertEqual(result.status, "disagree")
        self.assertEqual([item.field for item in result.disagreements], ["setflags"])

    def test_counterfactual_detects_template_dependence(self) -> None:
        from armport import sr_templates_int

        def reads_capstone_flags(instance: TemplateInstance,
                                 context: TemplateContext) -> TemplateResult:
            decoded = sr_templates_int._decode(instance, context)
            return TemplateResult(lines=("adcs w4, w4, w4" if decoded.instruction.update_flags
                                         else "adc w4, w4, w4",))

        registry = TemplateRegistry()
        registry.register("adc", reads_capstone_flags)
        encoding = (0xE2A00000).to_bytes(4, "little")
        instance = TemplateInstance("A32", encoding, None, {"base_mnemonic": "adc"})
        context = TemplateContext.create(1, guest_pc=0x1000)
        result = consensus_for_instance("A32", encoding, 0x1000)
        self.assertTrue(template_depends_on_disagreement(
            registry, instance, context, result.disagreements))

    def test_current_integer_template_is_independent_of_the_defect(self) -> None:
        from armport.sr_templates_int import integer_template_registry

        encoding = (0xE2A00000).to_bytes(4, "little")
        instance = TemplateInstance("A32", encoding, None, {"base_mnemonic": "adc"})
        context = TemplateContext.create(1, guest_pc=0x1000)
        result = consensus_for_instance("A32", encoding, 0x1000)
        self.assertFalse(template_depends_on_disagreement(
            integer_template_registry(), instance, context, result.disagreements))


@unittest.skipIf(shutil.which("arm-linux-gnueabihf-objdump") is None, "objdump missing")
class GnuCrossCheckTests(unittest.TestCase):
    def test_census_gate_distinguishes_template_failure_from_unknown_encoding(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            census = root / "instances.jsonl.gz"
            write_gzip_jsonl(census, [{
                "library": "fixture.so", "instance_key": {"isa": "T16", "encoding": "4018"},
                "form_key": {"base_mnemonic": "add"}, "exemplar_pcs": [0x1000], "pc_count": 1,
            }])
            with patch("armport.sr_templates_int._emit_arithmetic",
                       side_effect=AttributeError("bad template")):
                summary = run_decode_gate([census], root / "gate")
        self.assertEqual(summary["decision"], "FAIL")
        self.assertEqual(summary["status_counts"], {"template_internal_error": 1})
        self.assertEqual(summary["form_coverage"][0]["unsupported_instances"], 0)

    def test_thumb_census_gate_isolates_it_slots_and_reports_form_coverage(self) -> None:
        fixture = (
            ("T16", "08bf", None, "it"), ("T16", "14bf", None, "it"),
            ("T16", "4018", None, "add"), ("T16", "4018", "eq", "add"),
            ("T16", "4118", None, "add"), ("T32", "7ff4f8af", None, "b"),
            ("T32", "dfe802f0", None, "tbb"), ("T32", "d3e814f0", None, "tbh"),
            ("T32", "5ff808f0", None, "ldr"), ("T32", "bde81080", None, "pop"),
            ("T32", "48f20103", None, "movw"), ("T32", "4ff4db71", None, "mov"),
            ("T32", "cde90189", None, "strd"), ("T32", "5fed037b", "ne", "vldr"),
            ("T16", "01a0", None, "adr"), ("T32", "01f2e830", "eq", "addw"),
            ("T32", "71eaf200", None, "orn"), ("T32", "91fbf2f0", None, "sdiv"),
            ("T32", "d2e87f05", None, "ldrexd"), ("T32", "42e80110", None, "strex"),
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            census = root / "instances.jsonl.gz"
            write_gzip_jsonl(census, (
                {"library": "fixture.so", "instance_key": {"isa": isa, "encoding": encoding,
                 "it_cond": condition}, "form_key": {"base_mnemonic": family},
                 "exemplar_pcs": [0x1000], "pc_count": 1}
                for isa, encoding, condition, family in fixture
            ))
            summary = run_decode_gate([census], root / "gate")
        self.assertEqual(summary["decision"], "PASS")
        self.assertEqual(summary["status_counts"], {"agree": len(fixture)})
        self.assertEqual(summary["template_routes"], {"control": 5, "family": 15})
        self.assertEqual(summary["distinct_encodings"], len(fixture))
        self.assertEqual(sum(form["exact_pcs"] for form in summary["form_coverage"]), len(fixture))

    def test_census_gate_reports_errors_in_control_and_residual_templates(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            census = root / "instances.jsonl.gz"
            write_gzip_jsonl(census, [
                {"library": "fixture.so", "instance_key": {"isa": isa, "encoding": encoding},
                 "form_key": {"base_mnemonic": family}, "exemplar_pcs": [0x1000], "pc_count": 1}
                for isa, encoding, family in (("T32", "dfe802f0", "tbb"), ("T16", "00bf", "nop"))
            ])
            with (
                patch("armport.sr_decode_gate.emit_control_harness", side_effect=AttributeError),
                patch("armport.sr_templates_ctl.emit_residual", side_effect=KeyError),
            ):
                summary = run_decode_gate([census], root / "gate")
        self.assertEqual(summary["decision"], "FAIL")
        self.assertEqual(summary["status_counts"], {"template_internal_error": 2})
        self.assertEqual(summary["template_routes"], {"control": 1, "family": 1})

    def test_neon_structures_and_wide_forms_match_gnu(self) -> None:
        from tests.test_sr_templates_neon import NeonExecution, data_forms, memory_forms
        forms = [*data_forms(), *memory_forms()]
        NeonExecution.setUpClass()
        self.addCleanup(NeonExecution.tearDownClass)
        for isa in ("A32", "T32"):
            rows = compare_with_gnu([(isa, word) for word in NeonExecution().assemble(forms, isa)])
            self.assertEqual([(row.gnu, row.sr) for row in rows if row.status != "match"], [], isa)

    def test_structure_lists_lanes_and_post_increment(self) -> None:
        def operands(word: int) -> tuple:
            return decode("A32", word.to_bytes(4, "little")).operands
        # vld4.16 {d1[2], d3[2], d5[2], d7[2]}, [r0:64], r1
        elements, memory = operands(0xF4A017B1)
        self.assertEqual((elements.regs, elements.lane), ((1, 3, 5, 7), 2))
        self.assertEqual((memory.base, memory.reg, memory.align, memory.wback), (0, 1, 8, True))
        # vld3.8 {d16[], d17[], d18[]}, [r2]!
        elements, memory = operands(0xF4E20E0D)
        self.assertEqual((elements.regs, elements.lane, memory.reg, memory.wback), ((16, 17, 18), -1, None, True))

    def test_undefined_neon_neighbours_are_rejected(self) -> None:
        for word in (
            0xF42004CF,  # vld3 of 64-bit elements
            0xF42000CF,  # vld4 of 64-bit elements
            0xF420042F,  # vld3 with a 128-bit alignment hint
            0xF4A00CCF,  # vld1 of 64-bit elements to all lanes
            0xF3BE0200,  # vmovn with a size field of 3
            0xF2900E00,  # vmull.p16
            0xF3BA0000,  # vswp with a 32-bit size field
        ):
            with self.subTest(word=hex(word)):
                with self.assertRaises(UnsupportedEncoding):
                    decode("A32", word.to_bytes(4, "little"))

    def test_representative_words_match_objdump(self) -> None:
        words = [
            0xE0A00001, 0xE0B00001, 0xEB000010, 0xFA000010, 0xE12FFF1E, 0xE8BD8010,
            0xE59FF004, 0xE79FF103, 0xE08FF100, 0xE1A0F00E, 0xED9F0B02, 0xEEF1FA10,
            0xE92D4010, 0xE4903004, 0xE7910102, 0xE1C020D4, 0xF2000D42, 0xEE100B10,
            0xE92D0080,
            0xF4EE383F, 0xF42462AD, 0xF2F014A0, 0xEEB00A00, 0xE3A004FF,
        ]
        items = [("A32", word.to_bytes(4, "little")) for word in words]
        items += [("T16", half.to_bytes(2, "little"))
                  for half in (0x4800, 0x9000, 0xA801, 0xB082, 0x4341, 0xD0FE, 0x4798,
                               0xBD10, 0x46F7, 0x4148, 0x1840, 0x3001)]
        results = compare_with_gnu(items)
        mismatches = [(item.gnu, item.sr) for item in results if item.status != "match"]
        self.assertEqual(mismatches, [])


if __name__ == "__main__":
    unittest.main()

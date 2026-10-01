from __future__ import annotations

import shutil
import unittest

from armport.sr_decode import (
    ElementList,
    Imm,
    Mem,
    Reg,
    RegList,
    Scalar,
    Shifted,
    Target,
    UnsupportedEncoding,
    VReg,
    decode,
)
from armport.sr_decode_consensus import consensus_for_instance, template_depends_on_disagreement
from armport.sr_decode_gnu import compare_with_gnu
from armport.sr_template_core import (
    TemplateContext,
    TemplateInstance,
    TemplateRegistry,
    TemplateResult,
)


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
    def test_representative_words_match_objdump(self) -> None:
        words = [
            0xE0A00001, 0xE0B00001, 0xEB000010, 0xFA000010, 0xE12FFF1E, 0xE8BD8010,
            0xE59FF004, 0xE79FF103, 0xE08FF100, 0xE1A0F00E, 0xED9F0B02, 0xEEF1FA10,
            0xE92D4010, 0xE4903004, 0xE7910102, 0xE1C020D4, 0xF2000D42, 0xEE100B10,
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

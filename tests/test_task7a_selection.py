from __future__ import annotations

import unittest

from tools.task7a_select_pilot import (
    ADMITTED,
    DECODE_EFFECT_MISMATCH,
    FPSCR_MODE_UNSUPPORTED,
    OPCODE_OUTSIDE_SLICE,
    OPERAND_FORM,
    SOURCE_MODE_OR_WIDTH,
    WRITEBACK_UNSUPPORTED,
    build_execution_plan,
    classify_instruction,
    classify_initial_fpscr,
    validate_dependency_closure,
    validate_execution_plan,
    verification_matrix,
)


def _instruction(
    mnemonic="vadd.f32",
    operands=("s0", "s2", "s4"),
    *,
    size=4,
    writeback=False,
    reads=None,
    writes=None,
):
    return {
        "mnemonic": mnemonic,
        "size": size,
        "operands": [{"type": "register", "name": item} for item in operands],
        "registers_read": list(operands[1:] if reads is None else reads),
        "registers_written": [operands[0]] if writes is None else list(writes),
        "writeback": writeback,
    }


class Task7ASelectionTests(unittest.TestCase):
    def test_positive_family_varies_operations_registers_and_aliases(self):
        cases = (
            _instruction("vadd.f32", ("s0", "s2", "s4")),
            _instruction("vsub.f32", ("s31", "s0", "s30")),
            _instruction("vmul.f32", ("s8", "s8", "s8")),
            _instruction("vadd.f32", ("s6", "s10", "s6")),
        )
        self.assertEqual(
            [classify_instruction(item, source_isa="arm") for item in cases],
            [ADMITTED] * len(cases),
        )

    def test_unsupported_near_misses_fail_static_admission(self):
        cases = (
            (_instruction("vadd.f32", ("q0", "q1", "q2")), "arm", OPERAND_FORM),
            (_instruction("vadd.f64"), "arm", OPCODE_OUTSIDE_SLICE),
            (_instruction("vaddeq.f32"), "arm", OPCODE_OUTSIDE_SLICE),
            (_instruction(), "thumb", SOURCE_MODE_OR_WIDTH),
            (_instruction(size=2), "arm", SOURCE_MODE_OR_WIDTH),
            (_instruction(writeback=True), "arm", WRITEBACK_UNSUPPORTED),
            (_instruction(reads=("s2",)), "arm", DECODE_EFFECT_MISMATCH),
        )
        for instruction, source_isa, expected in cases:
            with self.subTest(expected=expected):
                self.assertEqual(
                    classify_instruction(instruction, source_isa=source_isa), expected
                )

    def test_fpscr_capability_accepts_controls_and_rejects_trapping_or_vector_mode(self):
        for fpscr in (0, 1 << 22, 2 << 22, 3 << 22, 1 << 24, 1 << 25, 0x9F):
            with self.subTest(fpscr=fpscr):
                self.assertEqual(classify_initial_fpscr(fpscr), ADMITTED)
        for fpscr in (1 << 8, 1 << 15, 1 << 16, 1 << 20, -1, 1 << 32):
            with self.subTest(fpscr=fpscr):
                self.assertEqual(
                    classify_initial_fpscr(fpscr), FPSCR_MODE_UNSUPPORTED
                )

    def test_execution_plan_freezes_state_and_has_no_dependencies(self):
        key = ("source", 0x1000, "arm", 4)
        plan = build_execution_plan(
            key=key,
            instruction=_instruction("vmul.f32", ("s4", "s6", "s4")),
            code=b"\x02\x2a\x23\xee",
        )
        validate_execution_plan(plan)
        self.assertEqual(plan["source_order"], (key,))
        self.assertEqual(plan["state_writes"], ("s4", "fpscr"))
        self.assertEqual(plan["dependencies"], ())

    def test_dependency_validation_fails_closed(self):
        key = ("source", 0x1000, "arm", 4)
        plan = build_execution_plan(
            key=key, instruction=_instruction(), code=b"\x00\x00\x00\x00"
        )
        plan["dependencies"] = (("source", 0x1004, "arm", 4),)
        with self.assertRaisesRegex(ValueError, "TASK7A_PLAN_DEPENDENCY_MISSING"):
            validate_dependency_closure({key: plan})

    def test_verification_matrix_covers_operations_aliases_state_and_edges(self):
        matrix = verification_matrix()
        self.assertEqual(len(matrix), 384)
        self.assertEqual({row[0] for row in matrix}, {"vadd.f32", "vsub.f32", "vmul.f32"})
        self.assertTrue(any(row[1][0] == row[1][1] == row[1][2] for row in matrix))
        self.assertEqual(len({row[2] for row in matrix}), 4)
        self.assertEqual(len({row[3] for row in matrix}), 8)


if __name__ == "__main__":
    unittest.main()

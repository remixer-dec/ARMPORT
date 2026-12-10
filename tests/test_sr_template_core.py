from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from armport.errors import InputError, ToolchainError
from armport.io import write_jsonl
from armport.sr_contract import get_sr_contract
from armport.sr_template_core import (
    TemplateContext,
    TemplateInstance,
    TemplateRegistry,
    TemplateResult,
    emit_identity,
    emit_trap,
    emit_unsupported_trap,
    form_guest_address,
    form_guest_address_with_immediate,
    fp_lane_extract,
    fp_lane_insert,
    normalize_flag_lines,
    trap_immediate,
    wrap_condition_csel,
    wrap_condition_skip,
)
from armport.sr_template_lint import (
    assemble_template_batch,
    lint_template_text,
    require_template_lint,
    run_trap_template_gate,
)


def _instance(mnemonic: str = "nop") -> TemplateInstance:
    return TemplateInstance(
        isa="A32",
        encoding=bytes.fromhex("0000a0e1"),
        it_cond=None,
        form_key={"isa": "A32", "base_mnemonic": mnemonic},
        library="fixture.so",
    )


class SrTemplateCoreTests(unittest.TestCase):
    def test_census_instance_validation_is_fail_closed(self) -> None:
        record = {
            "instance_key": {"isa": "T16", "encoding": "00bf", "it_cond": "eq"},
            "form_key": {"isa": "T16", "base_mnemonic": "nop"},
            "library": "fixture.so",
        }
        instance = TemplateInstance.from_census_record(record)
        self.assertEqual(instance.encoding, b"\x00\xbf")
        record["instance_key"]["encoding"] = "00"
        with self.assertRaisesRegex(InputError, "must be 2 bytes"):
            TemplateInstance.from_census_record(record)

    def test_trap_uses_registry_ordinal_and_plain_instance_word(self) -> None:
        context = TemplateContext.create(0x12345678)
        result = emit_trap(_instance(), context, "SR_UNOWNED")
        self.assertEqual(result.lines, ("brk #2", ".word 0x12345678"))
        self.assertEqual(result.control_kind, "trap")
        self.assertEqual(result.trap_code, "SR_UNOWNED")
        self.assertEqual(trap_immediate("SR_UNSUPPORTED_INSTANCE", context.contract), 1)

    def test_unknown_trap_and_invalid_result_are_rejected(self) -> None:
        with self.assertRaisesRegex(InputError, "unknown trap code"):
            emit_trap(_instance(), TemplateContext.create(0), "SR_NOT_REAL")
        with self.assertRaisesRegex(InputError, "requires a trap code"):
            TemplateResult(lines=("nop",), control_kind="trap")

    def test_registry_is_deterministic_and_defaults_to_trap(self) -> None:
        registry = TemplateRegistry()
        registry.register("nop", emit_identity)
        context = TemplateContext.create(7)
        self.assertEqual(registry.emit(_instance("nop"), context), emit_identity(_instance(), context))
        trapped = registry.emit(_instance("unknown"), context)
        self.assertEqual(trapped, emit_unsupported_trap(_instance(), context))
        with self.assertRaisesRegex(InputError, "duplicate"):
            registry.register("nop", emit_identity)

    def test_condition_wrappers_cover_skip_and_csel_forms(self) -> None:
        context = TemplateContext.create(12)
        body = TemplateResult(
            lines=("add w4, w0, w1",),
            reads=frozenset({"w0", "w1"}),
            writes=frozenset({"w4"}),
        )
        skipped = wrap_condition_skip(body, "eq", context)
        self.assertEqual(skipped.lines[0], "b.ne .Lsr_cond_skip_0000000c")
        self.assertEqual(skipped.lines[-1], ".Lsr_cond_skip_0000000c:")
        selected = wrap_condition_csel(body, "hs", destination="w0", computed="w4")
        self.assertEqual(selected.lines[-1], "csel w0, w4, w0, cs")
        self.assertEqual(wrap_condition_skip(body, "al", context), body)

    def test_context_validates_nzcv_liveness_mask(self) -> None:
        self.assertEqual(TemplateContext.create(1, guest_nzcv_live=0).guest_nzcv_live, 0)
        with self.assertRaisesRegex(InputError, "four-bit mask"):
            TemplateContext.create(1, guest_nzcv_live=16)

    def test_template_effects_normalize_aliases_and_exclude_private_registers(self) -> None:
        result = TemplateResult(lines=("nop",), reads=frozenset({"ip", "w4", "w0", "apsr_nzcv"}),
                                writes=frozenset({"w9", "x16", "sp"}))
        self.assertEqual(result.reads, {"r12", "r0", "nzcv"})
        self.assertEqual(result.writes, {"r12", "r13"})
        with self.assertRaisesRegex(InputError, "unknown register effect"):
            TemplateResult(lines=("nop",), reads=frozenset({"w18"}))

    def test_lane_and_address_helpers_preserve_contract_roles(self) -> None:
        context = TemplateContext.create(2)
        self.assertEqual(fp_lane_extract("s7", "v16"), ("mov s16, v1.s[3]",))
        self.assertEqual(fp_lane_insert("d31", "v17"), ("mov v15.d[1], v17.d[0]",))
        self.assertEqual(form_guest_address("x4", "w0", context), ("add x4, x28, w0, uxtw",))
        self.assertEqual(
            form_guest_address_with_immediate("x5", "w19", -12, context),
            ("sub w5, w19, #12", "add x5, x28, w5, uxtw"),
        )
        with self.assertRaisesRegex(InputError, "contract scratch"):
            form_guest_address("x18", "w0", context)

    def test_lint_rejects_x18_host_frame_and_guest_width(self) -> None:
        cases = (
            ("mov x18, x0", "FORBIDDEN_REGISTER"),
            ("ldr x4, [sp]", "HOST_FRAME_REGISTER"),
            ("mov x0, x4", "GUEST_WIDTH"),
        )
        for line, reason in cases:
            with self.subTest(line=line):
                issues = lint_template_text(TemplateResult(lines=(line,)))
                self.assertEqual(issues[0].reason_code, f"SR_TEMPLATE_{reason}")

    def test_lint_accepts_contract_fp_scratch_registers(self) -> None:
        result = TemplateResult(lines=("fadd s16, s17, s18",))
        self.assertEqual(lint_template_text(result), ())

    def test_lint_rejects_call_clobbered_scratch_live_across_bl(self) -> None:
        result = TemplateResult(
            lines=("mov w16, w0", "bl sr_helper", "mov w1, w16"),
            control_kind="call",
        )
        issues = lint_template_text(result)
        self.assertEqual(issues[-1].reason_code, "SR_TEMPLATE_CALL_LIVE_SCRATCH")

    def test_assembler_enforces_armv8_baseline(self) -> None:
        require_template_lint(emit_identity(_instance(), TemplateContext.create(0)))
        with self.assertRaisesRegex(ToolchainError, "ARMV8_BASELINE"):
            assemble_template_batch((TemplateResult(lines=("ldadd w0, w1, [x4]",)),))
        with self.assertRaisesRegex(ToolchainError, "ARMV8_BASELINE"):
            assemble_template_batch((TemplateResult(lines=("cfinv",)),))

    def test_helpers_and_wrappers_assemble_together(self) -> None:
        context = TemplateContext.create(9)
        body = TemplateResult(
            lines=(
                *fp_lane_extract("s7", "v16"),
                *fp_lane_insert("s7", "v16"),
                *form_guest_address("x4", "w0", context),
            )
        )
        guarded = wrap_condition_skip(body, "ne", context)
        assemble_template_batch((guarded, emit_unsupported_trap(_instance(), context)))

    def test_gate_assembles_one_trap_per_form(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            forms = root / "fixture" / "forms.jsonl"
            write_jsonl(
                forms,
                [
                    {"form_key": {"isa": "A32", "base_mnemonic": "add"}},
                    {"form_key": {"isa": "T16", "base_mnemonic": "bx"}},
                ],
            )
            report = run_trap_template_gate((forms,))
        self.assertEqual(report["decision"], "READY_FOR_SR_A2")
        self.assertEqual(report["form_records"], 2)
        self.assertEqual(report["lint_failures"], 0)

    def test_flag_save_pairs_around_neutral_bodies_are_dropped(self) -> None:
        # Positive generalization: any saved register, any neutral body
        # (multiply, moves, memory, shifts), several pairs in one body, an
        # empty pair, and a conditional skip wrapper around the pair.
        cases = (
            (("mrs x14, nzcv", "umull x4, w2, w3", "msr nzcv, x14",
              "mov w0, w4", "lsr x5, x4, #32", "mov w1, w5"),
             ("umull x4, w2, w3", "mov w0, w4", "lsr x5, x4, #32", "mov w1, w5")),
            (("mrs x13, nzcv", "ldr w5, [x28, w1, uxtw]", "sxth w5, w5",
              "mul w4, w5, w6", "msr nzcv, x13", "str w4, [x28, w2, uxtw]"),
             ("ldr w5, [x28, w1, uxtw]", "sxth w5, w5", "mul w4, w5, w6",
              "str w4, [x28, w2, uxtw]")),
            (("mrs x14, nzcv", "msr nzcv, x14", "add w0, w0, #1"), ("add w0, w0, #1",)),
            (("b.ne .Lskip", "mrs x14, nzcv", "smull x4, w0, w1", "msr nzcv, x14",
              "mov w2, w4", ".Lskip:"),
             ("b.ne .Lskip", "smull x4, w0, w1", "mov w2, w4", ".Lskip:")),
        )
        for lines, expected in cases:
            with self.subTest(lines=lines):
                self.assertEqual(normalize_flag_lines(lines), expected)

    def test_flag_save_pairs_that_carry_or_change_state_are_kept(self) -> None:
        # Near misses: a flag write, a read or write of the saved register in
        # or after the window, a label, a branch, a different restore
        # register, an unknown operation, and a body that would become empty.
        kept = (
            ("mrs x14, nzcv", "adds w4, w0, w1", "msr nzcv, x14"),
            ("mrs x14, nzcv", "cmp w0, w1", "msr nzcv, x14"),
            ("mrs x14, nzcv", "umull x4, w2, w3", "msr nzcv, x14", "mov w0, w14"),
            ("mrs x14, nzcv", "mov w14, w0", "msr nzcv, x14"),
            ("mrs x14, nzcv", ".Lmid:", "mul w4, w0, w1", "msr nzcv, x14"),
            ("mrs x14, nzcv", "cbz w0, .Lout", "msr nzcv, x14", ".Lout:"),
            ("mrs x14, nzcv", "umull x4, w2, w3", "msr nzcv, x13"),
            ("mrs x14, nzcv", "fadd s16, s16, s17", "msr nzcv, x14"),
            ("mrs x14, nzcv", "bfxil x13, x14, #0, #30", "msr nzcv, x14"),
            ("mrs x14, nzcv", "msr nzcv, x14"),
        )
        for lines in kept:
            with self.subTest(lines=lines):
                self.assertEqual(normalize_flag_lines(lines), lines)

    def test_logical_result_test_becomes_one_flag_setting_operation(self) -> None:
        cases = (
            (("and w4, w0, w5", "tst w4, w4"), ("ands w4, w0, w5",)),
            (("and w4, w0, w5, lsl #3", "tst w4, w4", "mrs x13, nzcv"),
             ("ands w4, w0, w5, lsl #3", "mrs x13, nzcv")),
            (("and w4, w0, #0xff", "tst w4, w4"), ("ands w4, w0, #0xff",)),
            (("bic w4, w0, w5, ror #7", "tst w4, w4"), ("bics w4, w0, w5, ror #7",)),
        )
        for lines, expected in cases:
            with self.subTest(lines=lines):
                self.assertEqual(normalize_flag_lines(lines), expected)
        # Near misses: no S form (orr/eor), another register, not adjacent,
        # a 64-bit destination, and BIC with an immediate (an AND alias).
        for lines in (("orr w4, w0, w5", "tst w4, w4"), ("eor w4, w0, w5", "tst w4, w4"),
                      ("and w4, w0, w5", "tst w5, w5"),
                      ("and w4, w0, w5", "mov w6, w4", "tst w4, w4"),
                      ("and x4, x0, x5", "tst x4, x4"), ("bic w4, w0, #0xff", "tst w4, w4")):
            with self.subTest(lines=lines):
                self.assertEqual(normalize_flag_lines(lines), lines)

    def test_registry_applies_the_flag_cleanups_to_every_generator(self) -> None:
        registry = TemplateRegistry()
        registry.register("fixture", lambda instance, context: TemplateResult(
            lines=("mrs x14, nzcv", "mul w4, w0, w1", "msr nzcv, x14", "mov w2, w4")))
        result = registry.emit(_instance("fixture"), TemplateContext.create(1))
        self.assertEqual(result.lines, ("mul w4, w0, w1", "mov w2, w4"))

    def test_contract_copy_is_validated(self) -> None:
        contract = get_sr_contract()
        contract["sr_contract_id"] = "invalid"
        with self.assertRaisesRegex(InputError, "identity does not match"):
            TemplateContext.create(0, contract=contract)


if __name__ == "__main__":
    unittest.main()

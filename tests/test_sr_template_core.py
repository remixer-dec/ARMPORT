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

    def test_contract_copy_is_validated(self) -> None:
        contract = get_sr_contract()
        contract["sr_contract_id"] = "invalid"
        with self.assertRaisesRegex(InputError, "identity does not match"):
            TemplateContext.create(0, contract=contract)


if __name__ == "__main__":
    unittest.main()

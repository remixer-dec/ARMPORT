from __future__ import annotations

import subprocess
import unittest
import tempfile
from pathlib import Path
from typing import Any

from armport.provider import ModelProvider
from armport.object_verify import inspect_function_object
from armport.verify import (
    Assembler,
    lint_aapcs64,
    structural_checks,
    verify_translations,
)

from .helpers import packet


class _SpyAssembler:
    def __init__(self) -> None:
        self.called = False

    def assemble(self, source: Path, output: Path) -> list[Any]:
        self.called = True
        return []


class _RepairProvider(ModelProvider):
    def __init__(self) -> None:
        self.calls = 0

    def invoke(self, request: dict[str, Any]) -> dict[str, Any]:
        self.calls += 1
        self.asserted_task = request["task"]
        return {
            "status": "translated",
            "analysis": {
                "function_kind": "scalar",
                "argument_roles": {},
                "control_flow_changes": [],
                "layout_facts_used": [],
                "assumptions": [],
            },
            "assembly": (
                ".text\n.global foo\n.type foo, %function\nfoo:\n"
                "    mov w0, w0\n    ret\n.size foo, .-foo\n"
            ),
            "model_metadata": {},
        }


class VerifyTests(unittest.TestCase):
    def test_w22_wide_frame_binds_callee_save_width_and_rejects_spills(self) -> None:
        source = packet()
        source["instructions"] = [
            {"offset": 0, "mnemonic": "mov", "registers_written": ["r4"]},
            {"offset": 4, "mnemonic": "bx", "registers_written": []},
        ]
        contract = {
            "packet": source,
            "layouts": {"ledger_version": 3, "object_families": []},
            "site_maps": [
                {"source_offset": 0, "start_offset": 12, "end_offset": 16},
                {"source_offset": 4, "start_offset": 16, "end_offset": 20},
            ],
            "frame_contract": {
                "kind": "callee_save_only_v1",
                "saved_registers": ["x19"],
                "source_addressable_slots": [],
                "compiler_spills": [],
            },
        }
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            asm, obj = root / "foo.S", root / "foo.o"
            for label, save, body, expected in (
                ("valid", "str x19, [sp, #-16]!", "mov w19, w0", None),
                ("narrow_save", "str w19, [sp, #-16]!", "mov w19, w0",
                 "object_wide_stack_contract"),
                ("unbound_spill", "str x19, [sp, #-16]!", "str x0, [sp, #-16]!",
                 "object_wide_stack_contract"),
            ):
                with self.subTest(label=label):
                    asm.write_text(
                        ".text\n.global foo\n.type foo,%function\nfoo:\n"
                        "stp x29, x30, [sp, #-16]!\nmov x29, sp\n"
                        f"{save}\n{body}\nb .Lend\n.Lend:\n"
                        "ldr x19, [sp], #16\nldp x29, x30, [sp], #16\nret\n"
                        ".size foo,.-foo\n", encoding="utf-8",
                    )
                    subprocess.run(["aarch64-linux-gnu-as", "-o", str(obj), str(asm)],
                                   check=True, capture_output=True)
                    report, diagnostics = inspect_function_object(
                        obj, symbol="foo", source_calls=[], wide_contract=contract,
                    )
                    codes = {item.code for item in diagnostics}
                    if expected is None:
                        self.assertEqual(report["status"], "passed", diagnostics)
                    else:
                        self.assertIn(expected, codes)

    def test_w22_object_site_rejects_old_field_offset_and_pointer_width(self) -> None:
        layout = {"ledger_version": 3, "object_families": [{
            "object_family": "record", "outcome": "wide_data64",
            "armv7_size": 8, "aarch64_size": 16,
            "fields": [{"armv7_offset": 4, "aarch64_offset": 8,
                        "armv7_width": 4, "aarch64_width": 8, "role": "pointer"}],
        }]}
        source = packet()
        source["instructions"] = [
            {"offset": 0, "mnemonic": "ldr", "operands": [
                {"type": "register", "name": "r0"},
                {"type": "memory", "base": "r1", "index": None,
                 "displacement": 4},
            ]},
            {"offset": 4, "mnemonic": "bx", "operands": [
                {"type": "register", "name": "lr"},
            ]},
        ]
        contract = {"packet": source, "layouts": layout, "site_maps": [
            {"source_offset": 0, "start_offset": 0, "end_offset": 4,
             "object_families": ["record"], "memory_contract": {
                 "role": "pointer", "object_family": "record",
                 "target_offset": 8, "target_stride": None,
                 "source_layout_offset": 4, "source_base_bias": 0,
             }},
            {"source_offset": 4, "start_offset": 4, "end_offset": 8,
             "object_families": []},
        ]}
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            asm, obj = root / "foo.S", root / "foo.o"
            for label, body, expected in (
                ("valid", "ldr x0, [x1, #8]", None),
                ("old_offset", "ldr x0, [x1, #4]", "object_wide_field_offset"),
                ("truncated", "ldr w0, [x1, #8]", "object_wide_data_width"),
            ):
                with self.subTest(label=label):
                    asm.write_text(
                        ".text\n.global foo\n.type foo,%function\nfoo:\n"
                        f"    {body}\n    ret\n.size foo,.-foo\n",
                        encoding="utf-8",
                    )
                    subprocess.run(["aarch64-linux-gnu-as", "-o", str(obj), str(asm)],
                                   check=True, capture_output=True)
                    report, diagnostics = inspect_function_object(
                        obj, symbol="foo", source_calls=[], wide_contract=contract,
                    )
                    codes = {item.code for item in diagnostics}
                    if expected is None:
                        self.assertEqual(report["status"], "passed", diagnostics)
                    else:
                        self.assertIn(expected, codes)

    def test_object_inspector_verifies_real_cfg_and_call_relocation(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "foo.S"
            output = root / "foo.o"
            source.write_text(
                (
                    ".text\n.global foo\n.type foo, %function\nfoo:\n"
                    "    stp x29, x30, [sp, #-16]!\n"
                    "    mov x29, sp\n"
                    "    bl helper\n"
                    "    ldp x29, x30, [sp], #16\n"
                    "    ret\n.size foo, .-foo\n"
                ),
                encoding="utf-8",
            )
            subprocess.run(
                ["aarch64-linux-gnu-as", "-o", output, source],
                check=True,
                capture_output=True,
            )

            report, diagnostics = inspect_function_object(
                output, symbol="foo", source_calls=["helper"]
            )

        self.assertEqual(report["status"], "passed")
        self.assertEqual(report["calls"], ["helper"])
        self.assertEqual(diagnostics, [])

    def test_object_inspector_rejects_misaligned_aarch64_symbol(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "misaligned.S"
            output = root / "misaligned.o"
            source.write_text(
                (
                    ".text\n.byte 0, 0\n.global foo\n.type foo, %function\nfoo:\n"
                    "    ret\n.size foo, .-foo\n"
                ),
                encoding="utf-8",
            )
            subprocess.run(
                ["aarch64-linux-gnu-as", "-o", output, source],
                check=True,
                capture_output=True,
            )

            report, diagnostics = inspect_function_object(
                output, symbol="foo", source_calls=[]
            )

        self.assertEqual(report["status"], "failed")
        self.assertIn(
            "object_instruction_boundary_invalid",
            {item.code for item in diagnostics},
        )

    def test_object_inspector_rejects_path_dependent_stack_state(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "foo.S"
            output = root / "foo.o"
            source.write_text(
                (
                    ".text\n.global foo\n.type foo, %function\nfoo:\n"
                    "    cbz w0, .Lreturn\n"
                    "    sub sp, sp, #16\n"
                    ".Lreturn:\n"
                    "    ret\n.size foo, .-foo\n"
                ),
                encoding="utf-8",
            )
            subprocess.run(
                ["aarch64-linux-gnu-as", "-o", output, source],
                check=True,
                capture_output=True,
            )

            _, diagnostics = inspect_function_object(
                output, symbol="foo", source_calls=[]
            )

        self.assertIn(
            "object_abi_state_merge_mismatch",
            {item.code for item in diagnostics},
        )

    def test_object_inspector_rejects_android_platform_register(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "foo.S"
            output = root / "foo.o"
            source.write_text(
                (
                    ".text\n.global foo\n.type foo, %function\nfoo:\n"
                    "    mov x18, x0\n"
                    "    ret\n.size foo, .-foo\n"
                ),
                encoding="utf-8",
            )
            subprocess.run(
                ["aarch64-linux-gnu-as", "-o", output, source],
                check=True,
                capture_output=True,
            )

            _, diagnostics = inspect_function_object(
                output, symbol="foo", source_calls=[]
            )

        self.assertIn("object_reserved_x18", {item.code for item in diagnostics})

    def test_object_inspector_rejects_numeric_memory_address(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "foo.S"
            output = root / "foo.o"
            source.write_text(
                (
                    ".text\n.global foo\n.type foo, %function\nfoo:\n"
                    "    mov x9, #0x10000\n"
                    "    ldr w0, [x9]\n"
                    "    ret\n.size foo, .-foo\n"
                ),
                encoding="utf-8",
            )
            subprocess.run(
                ["aarch64-linux-gnu-as", "-o", output, source],
                check=True,
                capture_output=True,
            )

            _, diagnostics = inspect_function_object(
                output, symbol="foo", source_calls=[]
            )

        self.assertIn(
            "object_absolute_address_use",
            {item.code for item in diagnostics},
        )

    def test_object_inspector_rejects_extra_allocated_section(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "foo.S"
            output = root / "foo.o"
            source.write_text(
                (
                    ".text\n.global foo\n.type foo, %function\nfoo:\n"
                    "    ret\n.size foo, .-foo\n"
                    '.section .data,"aw",%progbits\n.word 1\n'
                ),
                encoding="utf-8",
            )
            subprocess.run(
                ["aarch64-linux-gnu-as", "-o", output, source],
                check=True,
                capture_output=True,
            )

            _, diagnostics = inspect_function_object(
                output, symbol="foo", source_calls=[]
            )

        self.assertIn(
            "object_unexpected_alloc_section",
            {item.code for item in diagnostics},
        )

    def test_object_inspector_requires_restored_tail_call_state(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "foo.S"
            output = root / "foo.o"
            source.write_text(
                (
                    ".text\n.global foo\n.type foo, %function\nfoo:\n"
                    "    sub sp, sp, #16\n"
                    "    b helper\n.size foo, .-foo\n"
                ),
                encoding="utf-8",
            )
            subprocess.run(
                ["aarch64-linux-gnu-as", "-o", output, source],
                check=True,
                capture_output=True,
            )

            _, diagnostics = inspect_function_object(
                output, symbol="foo", source_calls=["helper"]
            )

        self.assertIn(
            "object_tail_stack_unrestored",
            {item.code for item in diagnostics},
        )

    def test_object_inspector_detects_encoded_pointer_return_truncation(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "foo.S"
            output = root / "foo.o"
            source.write_text(
                (
                    ".text\n.global foo\n.type foo, %function\nfoo:\n"
                    "    mov w0, w1\n"
                    "    ret\n.size foo, .-foo\n"
                ),
                encoding="utf-8",
            )
            subprocess.run(
                ["aarch64-linux-gnu-as", "-o", output, source],
                check=True,
                capture_output=True,
            )

            _, diagnostics = inspect_function_object(
                output,
                symbol="foo",
                source_calls=[],
                prototype={"return_role": "pointer"},
            )

        self.assertIn(
            "object_pointer_return_truncated",
            {item.code for item in diagnostics},
        )

    def test_internal_function_requires_hidden_linkage(self) -> None:
        source = packet()
        source["exported"] = False
        missing = structural_checks(
            packet=source,
            assembly=".text\n.global foo\nfoo:\n    ret\n",
            layout_candidates={"object_candidates": []},
            frozen_layouts={"object_families": []},
        )
        hidden = structural_checks(
            packet=source,
            assembly=".text\n.global foo\n.hidden foo\nfoo:\n    ret\n",
            layout_candidates={"object_candidates": []},
            frozen_layouts={"object_families": []},
        )

        self.assertIn(
            "internal_symbol_not_hidden", {item.code for item in missing}
        )
        self.assertNotIn(
            "internal_symbol_not_hidden", {item.code for item in hidden}
        )

    def test_accepts_balanced_stack_and_saved_link_register(self) -> None:
        assembly = """
foo:
    stp x29, x30, [sp, #-16]!
    mov x29, sp
    bl helper
    ldp x29, x30, [sp], #16
    ret
"""
        errors = [
            item for item in lint_aapcs64(assembly) if item.severity == "error"
        ]
        self.assertEqual(errors, [])

    def test_rejects_misaligned_call_and_unrestored_stack(self) -> None:
        assembly = """
foo:
    sub sp, sp, #8
    bl helper
    ret
"""
        codes = {item.code for item in lint_aapcs64(assembly)}
        self.assertIn("misaligned_call_stack", codes)
        self.assertIn("unrestored_stack", codes)
        self.assertIn("callee_saved_not_saved", codes)

    def test_detects_pointer_return_truncation(self) -> None:
        assembly = """
foo:
    mov w0, w1
    ret
"""
        codes = {
            item.code
            for item in lint_aapcs64(
                assembly, prototype={"return_role": "pointer"}
            )
        }
        self.assertIn("truncated_pointer_return", codes)

    def test_forbidden_directive_never_reaches_assembler(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "foo.S"
            source.write_text(
                ".text\n.global foo\nfoo:\n.include \"/etc/passwd\"\nret\n",
                encoding="utf-8",
            )
            manifest_dir = root / "manifests"
            manifest_dir.mkdir()
            assembler = _SpyAssembler()
            source_packet = packet()
            source_packet["classification"] = {
                "lane": "direct",
                "reasons": [],
                "layout_sensitive": False,
            }
            manifests, failures = verify_translations(
                [source_packet],
                [
                    {
                        "function_id": source_packet["function_id"],
                        "source_digest": "digest",
                        "status": "translated",
                        "output_file": str(source),
                        "analysis": {},
                        "assumptions": [],
                        "attempt": 0,
                        "diagnostics": [],
                        "model_metadata": {},
                        "schema_version": 1,
                    }
                ],
                assembler=assembler,  # type: ignore[arg-type]
                object_dir=root / "objects",
                manifest_dir=manifest_dir,
                module_context={"known_prototypes": {}},
                layout_candidates={"object_candidates": []},
                frozen_layouts={"object_families": []},
                provider=None,
            )

        self.assertFalse(assembler.called)
        self.assertEqual(manifests[0]["status"], "translation_failed")
        self.assertEqual(len(failures), 1)

    def test_performs_exactly_one_successful_repair(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "foo.S"
            source.write_text(
                (
                    ".text\n.global foo\n.type foo, %function\nfoo:\n"
                    "    sub sp, sp, #8\n    ret\n.size foo, .-foo\n"
                ),
                encoding="utf-8",
            )
            manifest_dir = root / "manifests"
            manifest_dir.mkdir()
            source_packet = packet()
            source_packet["classification"] = {
                "lane": "direct",
                "reasons": [],
                "layout_sensitive": False,
            }
            provider = _RepairProvider()
            verified, failures = verify_translations(
                [source_packet],
                [
                    {
                        "function_id": source_packet["function_id"],
                        "source_digest": "digest",
                        "status": "translated",
                        "output_file": str(source),
                        "analysis": {},
                        "assumptions": [],
                        "attempt": 0,
                        "diagnostics": [],
                        "model_metadata": {},
                        "schema_version": 1,
                    }
                ],
                assembler=Assembler(
                    ["aarch64-linux-gnu-as"], "gas"
                ),
                object_dir=root / "objects",
                manifest_dir=manifest_dir,
                module_context={"known_prototypes": {}},
                layout_candidates={"object_candidates": []},
                frozen_layouts={"object_families": []},
                provider=provider,
            )

            self.assertEqual(provider.calls, 1)
            self.assertEqual(provider.asserted_task, "repair_translation")
            self.assertEqual(verified[0]["attempt"], 1)
            self.assertEqual(verified[0]["status"], "verified")
            self.assertEqual(failures, [])
            self.assertTrue(source.with_suffix(".attempt0.S").is_file())


if __name__ == "__main__":
    unittest.main()

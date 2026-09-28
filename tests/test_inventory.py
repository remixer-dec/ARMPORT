from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from armport.extract import scan_elf
from armport.inventory import _relocation_target, assess_module_eligibility, inventory_elf
from armport.io import stable_digest
from armport.ownership import build_executable_ownership, ownership_blockers
from armport.pipeline import RunOptions, run_pipeline

from .helpers import (
    write_arm_call_elf,
    write_arm_elf,
    write_arm_exidx_elf,
    write_arm_stateful_elf,
)


class InventoryTests(unittest.TestCase):
    def test_dynamic_relocation_uses_address_not_plt_section_hint(self) -> None:
        sections = [
            {"index": 0, "name": "", "address": 0, "size": 0, "flags": {"alloc": False, "writable": False, "executable": False, "tls": False}},
            {"index": 1, "name": ".plt", "address": 0x1000, "size": 0x100, "flags": {"alloc": True, "writable": False, "executable": True, "tls": False}},
            {"index": 2, "name": ".got", "address": 0x3000, "size": 0x100, "flags": {"alloc": True, "writable": True, "executable": False, "tls": False}},
        ]

        dynamic = _relocation_target(sections, 1, 0x3020, "ET_DYN")
        relocatable = _relocation_target(sections, 1, 0x20, "ET_REL")

        self.assertEqual(dynamic["section"], ".got")
        self.assertEqual(dynamic["section_offset"], 0x20)
        self.assertEqual(relocatable["section"], ".plt")
        self.assertEqual(relocatable["section_offset"], 0x20)

    def test_recovers_exact_relocation_backed_jni_registration_table(
        self,
    ) -> None:
        sample = (
            Path(__file__).parents[1]
            / "samples"
            / "armeabi-v7a"
            / "libandroidx.graphics.path.so"
        )
        if not sample.is_file():
            self.skipTest("JNI registration sample is not present")

        inventory = inventory_elf(sample)
        registrations = inventory["jni"]["registered_methods"]

        self.assertEqual(len(registrations), 15)
        first = registrations[0]
        self.assertEqual(first["name"], "createInternalPathIterator")
        self.assertEqual(
            first["signature"], "(Landroid/graphics/Path;IF)J"
        )
        self.assertEqual(
            first["provenance"], "three_exact_pointer_relocations"
        )
        self.assertEqual(first["target"]["section"], ".text")
        self.assertTrue(inventory["jni"]["has_registration_evidence"])

    def test_code_only_fixture_is_eligible_with_exact_coverage(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / "input.o"
            write_arm_elf(source)
            inventory = inventory_elf(source)
            repeated = inventory_elf(source)
            functions, rejected = scan_elf(source)
            eligibility = assess_module_eligibility(
                inventory, functions, rejected
            )

        self.assertEqual(eligibility["status"], "eligible_native")
        self.assertEqual(stable_digest(inventory), stable_digest(repeated))
        self.assertTrue(eligibility["can_translate"])
        self.assertFalse(eligibility["pre_release_candidate"])
        self.assertEqual(
            inventory["executable_coverage"][0]["unexplained_ranges"], []
        )
        self.assertEqual(
            inventory["executable_coverage"][0]["function_ranges"],
            [{"offset": 0, "size": 8, "symbols": ["add_one"]}],
        )

    def test_global_ownership_ledger_is_exact_and_deterministic(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / "input.o"
            write_arm_elf(source)
            inventory = inventory_elf(source)
            functions, rejected = scan_elf(source)
            first = build_executable_ownership(
                inventory, functions, rejected
            )
            second = build_executable_ownership(
                inventory, functions, rejected
            )
            eligibility = assess_module_eligibility(
                inventory,
                functions,
                rejected,
                executable_ownership=first,
            )

        self.assertEqual(first, second)
        self.assertEqual(first["schema_version"], 1)
        self.assertTrue(first["denominator"]["complete"])
        self.assertEqual(
            first["denominator"]["byte_counts"],
            {"proved_instruction_bytes": 8},
        )
        self.assertEqual(first["denominator"]["proved_instruction_count"], 2)
        self.assertEqual(
            first["sections"][0]["regions"][0]["classification"],
            "proved_instruction_bytes",
        )
        self.assertNotIn(
            "EXECUTABLE_COVERAGE_INCOMPLETE",
            {item["code"] for item in eligibility["blockers"]},
        )

    def test_ownership_ledger_counts_shared_tail_once_and_rejects_role_conflict(
        self,
    ) -> None:
        inventory = {
            "sections": [
                {
                    "index": 1,
                    "name": ".text",
                    "size": 12,
                    "role": "code",
                    "flags": {"executable": True},
                }
            ]
        }

        def owner(
            function_id: str,
            offset: int,
            size: int,
            kind: str = "code",
            source_isa: str = "arm",
        ) -> dict[str, object]:
            return {
                "module_id": "sample:0123456789ab",
                "function_id": function_id,
                "source_isa": source_isa,
                "instructions": [],
                "extraction_evidence": {
                    "boundary": {
                        "section_index": 1,
                        "section_offset": offset,
                        "size": size,
                    },
                    "ownership": {
                        "contract": "exclusive_function",
                        "group_id": f"group-{function_id}",
                        "entries": [],
                    },
                    "regions": [
                        {
                            "offset": 0,
                            "size": size,
                            "kind": kind,
                            "evidence": "fixture",
                        }
                    ],
                },
            }

        shared = build_executable_ownership(
            inventory,
            [owner("sample:a", 0, 12), owner("sample:b", 8, 4)],
            [],
        )
        conflict = build_executable_ownership(
            inventory,
            [
                owner("sample:a", 0, 12),
                owner("sample:b", 8, 4, "data"),
            ],
            [],
        )

        self.assertEqual(
            shared["denominator"]["byte_counts"],
            {"proved_instruction_bytes": 8, "proved_shared_tail": 4},
        )
        self.assertEqual(
            shared["sections"][0]["regions"][-1]["owners"],
            ["sample:a", "sample:b"],
        )
        self.assertEqual(
            [
                item["contract"]
                for item in shared["ownership_groups"]
                if item["contract"] == "shared_tail"
            ],
            ["shared_tail"],
        )
        self.assertEqual(
            conflict["denominator"]["byte_counts"],
            {"ambiguous_bytes": 4, "proved_instruction_bytes": 8},
        )
        self.assertFalse(conflict["denominator"]["complete"])

        reachable_over_deferred = build_executable_ownership(
            inventory,
            [
                owner("sample:coarse", 0, 12, "deferred_unreachable"),
                owner("sample:reachable", 8, 4, "code"),
            ],
            [],
        )
        self.assertEqual(
            reachable_over_deferred["denominator"]["byte_counts"],
            {"deferred_unreachable_bytes": 8, "proved_instruction_bytes": 4},
        )
        self.assertEqual(
            reachable_over_deferred["sections"][0]["regions"][-1]["owners"],
            ["sample:reachable"],
        )

        deferred = build_executable_ownership(
            inventory,
            [owner("sample:deferred", 0, 12, "deferred_unreachable")],
            [],
        )
        self.assertEqual(
            deferred["denominator"]["byte_counts"],
            {"deferred_unreachable_bytes": 12},
        )
        self.assertFalse(deferred["denominator"]["complete"])
        self.assertEqual(
            [item["code"] for item in ownership_blockers(deferred)],
            ["EXECUTABLE_OWNERSHIP_DEFERRED"],
        )

        inventory["sections"][0]["file_offset"] = 0
        bounded_gap = build_executable_ownership(
            inventory,
            [owner("sample:left", 0, 4), owner("sample:right", 8, 4)],
            [],
            image=bytes.fromhex("1eff2fe1010203041eff2fe1"),
        )
        self.assertEqual(
            bounded_gap["denominator"]["byte_counts"],
            {"proved_instruction_bytes": 8, "sr_unowned_a32_bytes": 4},
        )
        self.assertEqual(
            [item["code"] for item in ownership_blockers(bounded_gap)],
            ["EXECUTABLE_OWNERSHIP_SR_UNOWNED"],
        )

        mixed_state_gap = build_executable_ownership(
            inventory,
            [
                owner("sample:left", 0, 4),
                owner("sample:right", 8, 4, source_isa="thumb"),
            ],
            [],
            image=bytes.fromhex("1eff2fe10102030470470000"),
        )
        self.assertIn(
            "unowned_bytes",
            mixed_state_gap["denominator"]["byte_counts"],
        )

    def test_code_relocation_and_undefined_target_are_inventoried(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / "call.o"
            write_arm_call_elf(source)
            inventory = inventory_elf(source)
            functions, rejected = scan_elf(source)
            eligibility = assess_module_eligibility(
                inventory, functions, rejected
            )

        undefined = {
            item["name"] for item in inventory["symbols"]["undefined"]
        }
        relocation = inventory["relocations"][0]["entries"][0]
        self.assertEqual(undefined, {"helper"})
        self.assertEqual(relocation["type"], "R_ARM_CALL")
        self.assertEqual(relocation["target"]["section"], ".text")
        self.assertEqual(eligibility["status"], "eligible_native")

    def test_hidden_exidx_function_completes_executable_coverage(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / "hidden.o"
            write_arm_exidx_elf(source)
            inventory = inventory_elf(source)
            functions, rejected = scan_elf(source)
            eligibility = assess_module_eligibility(
                inventory, functions, rejected
            )

        self.assertEqual(rejected, [])
        self.assertEqual(len(functions), 2)
        self.assertNotIn(
            "EXECUTABLE_COVERAGE_INCOMPLETE",
            {item["code"] for item in eligibility["blockers"]},
        )
        self.assertEqual(eligibility["status"], "unsupported_module")

    def test_stateful_fixture_reports_exact_module_blockers(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / "stateful.o"
            write_arm_stateful_elf(source)
            inventory = inventory_elf(source)
            functions, rejected = scan_elf(source)
            eligibility = assess_module_eligibility(
                inventory, functions, rejected
            )

        codes = {item["code"] for item in eligibility["blockers"]}
        self.assertEqual(
            {item["name"] for item in inventory["symbols"]["imports"]},
            {"imported_fn"},
        )
        self.assertEqual(
            {item["name"] for item in inventory["symbols"]["exports"]},
            {"export_alias", "exported_fn"},
        )
        self.assertEqual(
            inventory["symbols"]["aliases"][0]["symbols"],
            ["export_alias", "exported_fn"],
        )
        self.assertEqual(
            inventory["initializers"]["entries"][0]["symbol"], "exported_fn"
        )
        self.assertEqual(
            [item["name"] for item in inventory["tls"]["sections"]], [".tdata"]
        )
        self.assertTrue(inventory["versions"]["present"])
        self.assertEqual(inventory["dynamic"]["needed"], ["libc.so"])
        self.assertEqual(inventory["dynamic"]["soname"], "libfixture.so")
        self.assertEqual(inventory["dynamic"]["flags"], [8])
        self.assertTrue(
            {
                "ALLOC_SECTION_NOT_RECONSTRUCTED",
                "DATA_RELOCATION_NOT_RECONSTRUCTED",
                "DEPENDENCIES_NOT_RECONSTRUCTED",
                "DYNAMIC_FLAGS_NOT_PRESERVED",
                "INITIALIZER_NOT_RECONSTRUCTED",
                "SONAME_NOT_PRESERVED",
                "SYMBOL_ALIAS_NOT_PRESERVED",
                "SYMBOL_VERSIONS_NOT_RECONSTRUCTED",
                "TLS_MODEL_UNSUPPORTED",
            }.issubset(codes)
        )
        self.assertEqual(eligibility["status"], "unsupported_module")

    def test_pipeline_translates_safe_functions_for_unsupported_module(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "stateful.o"
            output = root / "out"
            write_arm_stateful_elf(source)
            summary = run_pipeline(
                RunOptions(
                    input_elf=source,
                    output_dir=output,
                    provider=None,
                    translation_route=["rules"],
                    assembler_command="aarch64-linux-gnu-as",
                    allow_non_android_toolchain=True,
                )
            )

            self.assertEqual(summary["status"], "partial_translation")
            self.assertTrue((output / "module_inventory.json").is_file())
            self.assertTrue((output / "analyzed_functions.jsonl").is_file())
            self.assertTrue((output / "partial-translation-report.json").is_file())
            self.assertEqual(
                summary["translation"]["counts"][
                    "verified_source_instructions"
                ],
                2,
            )
            self.assertIsNone(summary["output_library"])
            self.assertFalse((output / "stateful_arm64.so").exists())
            self.assertGreater(summary["counts"]["module_blockers"], 0)
            self.assertFalse(summary["pre_release"])
            module_plan = json.loads(
                (output / "module_plan.json").read_text(encoding="utf-8")
            )
            self.assertNotIn(
                "MODULE_FUNCTION_ALIAS_UNSUPPORTED",
                {item["code"] for item in module_plan["diagnostics"]},
            )
            generated = "\n".join(
                path.read_text(encoding="utf-8")
                for path in (output / "generated").glob("*.S")
            )
            self.assertIn("export_alias:", generated)
            self.assertIn("exported_fn:", generated)


if __name__ == "__main__":
    unittest.main()

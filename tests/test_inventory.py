from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from typing import Any

from armport.extract import scan_elf
from armport.inventory import assess_module_eligibility, inventory_elf
from armport.io import stable_digest
from armport.pipeline import RunOptions, run_pipeline
from armport.provider import ModelProvider

from .helpers import (
    write_arm_call_elf,
    write_arm_elf,
    write_arm_exidx_elf,
    write_arm_stateful_elf,
)


class _NeverProvider(ModelProvider):
    def __init__(self) -> None:
        self.called = False

    def invoke(self, request: dict[str, Any]) -> dict[str, Any]:
        self.called = True
        raise AssertionError(f"provider received blocked task {request['task']}")


class InventoryTests(unittest.TestCase):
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

    def test_pipeline_stops_before_model_for_unsupported_module(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "stateful.o"
            output = root / "out"
            write_arm_stateful_elf(source)
            provider = _NeverProvider()

            summary = run_pipeline(
                RunOptions(
                    input_elf=source,
                    output_dir=output,
                    provider=provider,
                )
            )

            self.assertEqual(summary["status"], "unsupported_module")
            self.assertFalse(provider.called)
            self.assertTrue((output / "module_inventory.json").is_file())
            self.assertFalse((output / "analyzed_functions.jsonl").exists())
            self.assertGreater(summary["counts"]["module_blockers"], 0)
            self.assertFalse(summary["pre_release"])


if __name__ == "__main__":
    unittest.main()

from __future__ import annotations

import json
import platform
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any

from armport.object_verify import inspect_function_object
from armport.io import stable_digest
from armport.provider import ModelProvider
from armport.region_composer import CompositionError, RegionFragment, compose_function
from armport.rule_engine import RuleTranslationEngine
from armport.translate import translate_functions
from armport.translation_engine import (
    EngineRequest,
    EngineResult,
    TranslationEngine,
    build_function_plan,
    composition_regions_from_plan,
)
from armport.verify import resolve_assembler, verify_translations

from .helpers import packet


def _register(name: str) -> dict[str, Any]:
    return {"type": "register", "name": name}


def _immediate(value: int) -> dict[str, Any]:
    return {"type": "immediate", "value": value}


def _instruction(offset: int, mnemonic: str, *operands: dict[str, Any]) -> dict[str, Any]:
    return {
        "offset": offset,
        "size": 4,
        "mnemonic": mnemonic,
        "operands": list(operands),
        "registers_read": [],
        "registers_written": [],
        "writeback": False,
    }


def _fixture() -> tuple[dict[str, Any], dict[str, Any]]:
    instructions = [
        _instruction(0, "cmp", _register("r0"), _immediate(0)),
        _instruction(4, "beq", {"type": "target", "label": ".Lsrc_000c"}),
        _instruction(8, "mov", _register("r0"), _immediate(1)),
        _instruction(12, "bx", _register("lr")),
    ]
    source = packet(
        function_id="sample.so:mixed_fixture",
        symbol="mixed_fixture",
        instructions=instructions,
        basic_blocks=3,
    )
    source["code_size"] = 16
    source["classification"] = {
        "lane": "direct",
        "reasons": ["fixture"],
        "layout_sensitive": False,
    }
    plan = build_function_plan(
        packet=source,
        related_prototypes={},
        layout_facts=[],
        target_style="speed",
        target="aarch64-linux-android21",
        route=["rules", "fixture"],
    )
    return source, plan


class _RegionFixtureEngine(TranslationEngine):
    name = "fixture"
    version = "resumable-regions-v1"
    capabilities = ("full_function", "instruction_run")

    def __init__(self, mode: str) -> None:
        self.mode = mode
        self.calls: list[tuple[str, int | None]] = []
        self.rules = RuleTranslationEngine()

    def translate(self, request: EngineRequest) -> EngineResult:
        self.calls.append((request.region.kind, request.region.start_offset))
        if request.region.kind == "full_function":
            if self.mode != "partial_with_full_fallback":
                return EngineResult(
                    status="declined",
                    diagnostics=["fixture whole-function path is unavailable"],
                )
            symbol = str(request.packet["symbol"])
            return EngineResult(
                status="translated",
                assembly=(
                    ".text\n"
                    f".global {symbol}\n"
                    f".type {symbol}, %function\n"
                    f"{symbol}:\n"
                    "    cmp w0, #0\n"
                    "    b.eq .Lfixture_return\n"
                    "    mov w0, #1\n"
                    ".Lfixture_return:\n"
                    "    ret\n"
                    f".size {symbol}, .-{symbol}\n"
                ),
                analysis={"layout_facts_used": [], "assumptions": []},
            )
        if self.mode == "interrupt_after_first" and request.region.start_offset != 0:
            raise KeyboardInterrupt("simulated interrupted translation run")
        if self.mode == "fail_middle" and request.region.start_offset == 8:
            return EngineResult(
                status="failed", diagnostics=["fixture failed after admission"]
            )
        if self.mode == "middle_only" and request.region.start_offset != 8:
            return EngineResult(
                status="declined", diagnostics=["fixture only owns the middle block"]
            )
        if self.mode in {"first_only", "partial_with_full_fallback"} and (
            request.region.start_offset != 0
        ):
            return EngineResult(
                status="declined", diagnostics=["fixture region is not available yet"]
            )
        return self.rules.translate(request)


class _LlmRegionProvider(ModelProvider):
    def __init__(self) -> None:
        self.requests: list[dict[str, Any]] = []

    def invoke(self, request: dict[str, Any]) -> dict[str, Any]:
        self.requests.append(request)
        if request["task"] != "translate_region":
            raise AssertionError(f"unexpected task {request['task']}")
        if request["region"]["start_offset"] != 8:
            return {"status": "declined", "reason": "fixture only handles offset 8"}
        return {
            "status": "translated",
            "analysis": {"layout_facts_used": [], "assumptions": []},
            "assembly": "    mov w0, #1\n",
            "model_metadata": {"fixture": "llm-region"},
        }


class MilestoneITests(unittest.TestCase):
    def test_failed_region_stops_composition_and_whole_function_fallback(self) -> None:
        source, _ = _fixture()
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            fixture = _RegionFixtureEngine("fail_middle")
            manifests, failures = translate_functions(
                [source],
                provider=None,
                module_context={"known_prototypes": {}},
                layout_candidates={"object_candidates": []},
                frozen_layouts={"object_families": []},
                generated_dir=root / "generated",
                manifest_dir=root / "manifests",
                translation_route=["fixture", "rules"],
                engines={"fixture": fixture},
            )

            self.assertEqual(len(failures), 1)
            self.assertEqual(manifests[0]["status"], "translation_failed")
            self.assertEqual(
                [item["status"] for item in manifests[0]["engine_attempts"]],
                ["translated", "failed"],
            )
            self.assertNotIn(("full_function", 0), fixture.calls)

    def test_safe_regions_are_stable_and_two_engines_compose_to_one_object(self) -> None:
        source, plan = _fixture()
        regions = composition_regions_from_plan(plan)
        self.assertEqual(len(regions), 3)
        self.assertEqual(
            [len(region.instruction_ids) for region in regions], [2, 1, 1]
        )
        repeated = build_function_plan(
            packet=source,
            related_prototypes={},
            layout_facts=[],
            target_style="speed",
            target="aarch64-linux-android21",
            route=["rules", "fixture"],
        )
        self.assertEqual(
            [item.region_id for item in regions],
            [item.region_id for item in composition_regions_from_plan(repeated)],
        )

        engine = RuleTranslationEngine()
        fragments: list[RegionFragment] = []
        for index, region in enumerate(regions):
            result = engine.translate(
                EngineRequest(
                    packet=source,
                    function_plan=plan,
                    region=region,
                    module_context={"known_prototypes": {}},
                    layout_facts=[],
                    target_style="speed",
                    target="aarch64-linux-android21",
                )
            )
            self.assertEqual(result.status, "translated", result.diagnostics)
            self.assertEqual(result.metadata["assembly_kind"], "region_body")
            if index == 1:
                fragments.append(
                    RegionFragment(
                        region_id=region.region_id,
                        engine="fixture",
                        engine_result_id="fixture-result",
                        instruction_ids=region.instruction_ids,
                        entry_state=region.entry_state,
                        exit_state=region.exit_state,
                        assembly_body="    mov w0, #1\n",
                    )
                )
            else:
                fragments.append(
                    RegionFragment(
                        region_id=region.region_id,
                        engine="rules",
                        engine_result_id=f"rules-{index}",
                        instruction_ids=region.instruction_ids,
                        entry_state=region.entry_state,
                        exit_state=region.exit_state,
                        assembly_body=result.assembly or "",
                    )
                )

        assembly, manifest = compose_function(
            packet=source,
            function_plan=plan,
            fragments=fragments,
        )
        self.assertEqual(
            {item["engine"] for item in manifest["fragments"]},
            {"rules", "fixture"},
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            assembly_path = root / "mixed.S"
            object_path = root / "mixed.o"
            assembly_path.write_text(assembly, encoding="utf-8")
            assembled = subprocess.run(
                ["aarch64-linux-gnu-as", "-o", str(object_path), str(assembly_path)],
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(assembled.returncode, 0, assembled.stderr)
            report, diagnostics = inspect_function_object(
                object_path,
                symbol="mixed_fixture",
                source_calls=[],
                source_globals=[],
            )
            self.assertEqual(diagnostics, [])
            self.assertEqual(report["status"], "passed")
            if platform.machine() != "aarch64" or shutil.which("cc") is None:
                return
            harness = root / "mixed.c"
            harness.write_text(
                "extern int mixed_fixture(int);\n"
                "int main(void) { return mixed_fixture(0) == 0 "
                "&& mixed_fixture(9) == 1 ? 0 : 1; }\n",
                encoding="utf-8",
            )
            executable = root / "mixed-test"
            compiled = subprocess.run(
                ["cc", str(assembly_path), str(harness), "-o", str(executable)],
                text=True,
                capture_output=True,
                check=False,
            )
            self.assertEqual(compiled.returncode, 0, compiled.stderr)
            self.assertEqual(subprocess.run([str(executable)], check=False).returncode, 0)

    def test_composer_rejects_a_gap_or_changed_boundary_state(self) -> None:
        source, plan = _fixture()
        regions = composition_regions_from_plan(plan)
        fragments = [
            RegionFragment(
                region_id=region.region_id,
                engine="fixture",
                engine_result_id=str(index),
                instruction_ids=region.instruction_ids,
                entry_state=("changed" if index == 1 else region.entry_state),
                exit_state=region.exit_state,
                assembly_body="    nop\n",
            )
            for index, region in enumerate(regions)
        ]
        with self.assertRaises(CompositionError):
            compose_function(packet=source, function_plan=plan, fragments=fragments)
        with self.assertRaises(CompositionError):
            compose_function(packet=source, function_plan=plan, fragments=fragments[:-1])

    def test_production_route_mixes_engines_and_attributes_each_region(self) -> None:
        source, _ = _fixture()
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            fixture = _RegionFixtureEngine("middle_only")
            manifests, failures = translate_functions(
                [source],
                provider=None,
                module_context={"known_prototypes": {}},
                layout_candidates={"object_candidates": []},
                frozen_layouts={"object_families": []},
                generated_dir=root / "generated",
                manifest_dir=root / "manifests",
                translation_route=["fixture", "rules"],
                artifact_dir=root,
                engines={"fixture": fixture},
            )

            self.assertEqual(failures, [])
            manifest = manifests[0]
            self.assertEqual(manifest["engine"]["name"], "composed")
            self.assertEqual(len(manifest["region_ids"]), 3)
            selected = [
                item
                for item in manifest["engine_attempts"]
                if item.get("selected_for_composition")
            ]
            self.assertEqual(
                [item["engine"] for item in selected],
                ["rules", "fixture", "rules"],
            )
            coverage = [
                json.loads(line)
                for line in (root / "translation-coverage.jsonl")
                .read_text(encoding="utf-8")
                .splitlines()
            ]
            self.assertEqual(
                [item["engine"] for item in coverage],
                ["rules", "rules", "fixture", "rules"],
            )

    def test_normal_llm_route_can_fill_one_proven_region(self) -> None:
        source, _ = _fixture()
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            provider = _LlmRegionProvider()
            manifests, failures = translate_functions(
                [source],
                provider=provider,
                module_context={"known_prototypes": {}},
                layout_candidates={"object_candidates": []},
                frozen_layouts={"object_families": []},
                generated_dir=root / "generated",
                manifest_dir=root / "manifests",
                translation_route=["llm", "rules"],
                artifact_dir=root,
            )
            self.assertEqual(failures, [])
            selected = [
                item
                for item in manifests[0]["engine_attempts"]
                if item.get("selected_for_composition")
            ]
            self.assertEqual(
                [item["engine"] for item in selected],
                ["rules", "llm", "rules"],
            )
            middle = next(
                item
                for item in provider.requests
                if item["region"]["start_offset"] == 8
            )
            self.assertEqual(
                middle["region_source_instructions"][0]["mnemonic"], "mov"
            )

    def test_boundary_state_tracks_frame_call_pointer_and_layout_facts(self) -> None:
        frame_source = packet(
            function_id="sample.so:boundary_frame",
            symbol="boundary_frame",
            instructions=[
                _instruction(0, "push", _register("r4"), _register("lr")),
                _instruction(4, "mov", _register("r4"), _register("r0")),
                _instruction(8, "bl", {"type": "target", "label": "helper"}),
                _instruction(
                    12, "add", _register("r0"), _register("r0"), _register("r4")
                ),
                _instruction(16, "pop", _register("r4"), _register("pc")),
            ],
            calls=["helper"],
            basic_blocks=2,
        )
        frame_source["classification"] = {
            "lane": "direct",
            "reasons": [],
            "layout_sensitive": False,
        }
        frame_plan = build_function_plan(
            packet=frame_source,
            related_prototypes={
                "boundary_frame": {
                    "arguments": [{"role": "signed_integer"}],
                    "return_role": "signed_integer",
                    "arguments_complete": True,
                    "variadic": False,
                },
                "helper": {
                    "arguments": [],
                    "return_role": "signed_integer",
                    "arguments_complete": True,
                    "variadic": False,
                },
            },
            layout_facts=[],
            target_style="speed",
            target="aarch64-linux-android21",
            route=["rules", "llm", "edge"],
        )
        frame_regions = composition_regions_from_plan(frame_plan)
        self.assertEqual(len(frame_regions), 2)
        self.assertIn("sp=entry;calls=0", frame_regions[0].entry_state)
        self.assertIn("sp=frame:", frame_regions[0].exit_state)
        self.assertIn(";calls=1", frame_regions[0].exit_state)
        self.assertEqual(frame_regions[0].exit_state, frame_regions[1].entry_state)
        self.assertIn("sp=entry;calls=1", frame_regions[1].exit_state)

        pointer_source, _ = _fixture()
        layouts = [{"object_family": "node", "fields": []}]
        pointer_plan = build_function_plan(
            packet=pointer_source,
            related_prototypes={
                "mixed_fixture": {
                    "arguments": [{"role": "pointer"}],
                    "return_role": "signed_integer",
                    "arguments_complete": True,
                    "variadic": False,
                }
            },
            layout_facts=layouts,
            target_style="speed",
            target="aarch64-linux-android21",
            route=["llm", "edge"],
        )
        pointer_regions = composition_regions_from_plan(pointer_plan)
        layout_token = "layout=" + stable_digest(layouts)[:16]
        self.assertIn("ptr=r0:x0", pointer_regions[0].entry_state)
        self.assertIn("ptr=r0:x0", pointer_regions[1].entry_state)
        self.assertIn("ptr=none", pointer_regions[1].exit_state)
        self.assertTrue(
            all(layout_token in item.entry_state for item in pointer_regions)
        )

    def test_incomplete_composition_uses_whole_function_fallback(self) -> None:
        source, _ = _fixture()
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            fixture = _RegionFixtureEngine("partial_with_full_fallback")
            manifests, failures = translate_functions(
                [source],
                provider=None,
                module_context={"known_prototypes": {}},
                layout_candidates={"object_candidates": []},
                frozen_layouts={"object_families": []},
                generated_dir=root / "generated",
                manifest_dir=root / "manifests",
                translation_route=["fixture"],
                artifact_dir=root,
                engines={"fixture": fixture},
            )

            self.assertEqual(failures, [])
            self.assertEqual(manifests[0]["engine"]["name"], "fixture")
            self.assertEqual(len(manifests[0]["region_ids"]), 1)
            self.assertIn(("full_function", 0), fixture.calls)
            self.assertFalse(
                any(
                    item.get("selected_for_composition")
                    for item in manifests[0]["engine_attempts"]
                )
            )

    def test_region_cache_resumes_and_final_verification_marks_fragments(self) -> None:
        source, plan = _fixture()
        regions = composition_regions_from_plan(plan)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            arguments = {
                "packets": [source],
                "provider": None,
                "module_context": {"known_prototypes": {}},
                "layout_candidates": {"object_candidates": []},
                "frozen_layouts": {"object_families": []},
                "generated_dir": root / "generated",
                "manifest_dir": root / "manifests",
                "translation_route": ["fixture", "rules"],
                "artifact_dir": root,
            }
            first_engine = _RegionFixtureEngine("interrupt_after_first")
            with self.assertRaises(KeyboardInterrupt):
                translate_functions(
                    **arguments, engines={"fixture": first_engine}
                )

            resumed_engine = _RegionFixtureEngine("middle_only")
            resumed, resumed_failures = translate_functions(
                **arguments, engines={"fixture": resumed_engine}
            )
            self.assertEqual(resumed_failures, [])
            self.assertEqual(resumed[0]["engine"]["name"], "composed")
            self.assertNotIn(
                ("basic_block", regions[0].start_offset), resumed_engine.calls
            )
            self.assertEqual(
                [item.get("cached", False) for item in resumed[0]["engine_attempts"]],
                [True, False, False, False],
            )
            resumed_selected = [
                item
                for item in resumed[0]["engine_attempts"]
                if item.get("selected_for_composition")
            ]
            self.assertEqual(
                [item["engine"] for item in resumed_selected],
                ["fixture", "fixture", "rules"],
            )

            verified, verification_failures = verify_translations(
                [source],
                resumed,
                assembler=resolve_assembler(
                    "aarch64-linux-gnu-as",
                    target="aarch64-linux-android21",
                    sysroot=None,
                    allow_gnu_as=True,
                ),
                object_dir=root / "objects",
                manifest_dir=root / "manifests",
                module_context={"known_prototypes": {}},
                layout_candidates={"object_candidates": []},
                frozen_layouts={"object_families": []},
                provider=None,
            )
            self.assertEqual(verification_failures, [])
            self.assertEqual(verified[0]["status"], "verified")
            selected = [
                item
                for item in verified[0]["engine_attempts"]
                if item.get("selected_for_composition")
            ]
            self.assertEqual(
                {item.get("verification_status") for item in selected},
                {"passed"},
            )
            for item in selected:
                artifact = json.loads(
                    (root / "manifests" / item["fragment_artifact"])
                    .read_text(encoding="utf-8")
                )
                self.assertEqual(artifact["verification_status"], "passed")

            clean_root = root / "clean"
            clean, clean_failures = translate_functions(
                **{
                    **arguments,
                    "generated_dir": clean_root / "generated",
                    "manifest_dir": clean_root / "manifests",
                    "artifact_dir": clean_root,
                },
                engines={"fixture": _RegionFixtureEngine("middle_only")},
            )
            clean_verified, clean_verification_failures = verify_translations(
                [source],
                clean,
                assembler=resolve_assembler(
                    "aarch64-linux-gnu-as",
                    target="aarch64-linux-android21",
                    sysroot=None,
                    allow_gnu_as=True,
                ),
                object_dir=clean_root / "objects",
                manifest_dir=clean_root / "manifests",
                module_context={"known_prototypes": {}},
                layout_candidates={"object_candidates": []},
                frozen_layouts={"object_families": []},
                provider=None,
            )
            self.assertEqual(clean_failures, [])
            self.assertEqual(clean_verification_failures, [])
            self.assertEqual(clean_verified[0]["status"], "verified")
            self.assertEqual(
                Path(verified[0]["output_file"]).read_text(encoding="utf-8"),
                Path(clean_verified[0]["output_file"]).read_text(encoding="utf-8"),
            )
            resumed_object = next((root / "objects").glob("*.o"))
            clean_object = next((clean_root / "objects").glob("*.o"))
            resumed_library = root / "resumed.so"
            clean_library = root / "clean.so"
            for object_path, library_path in (
                (resumed_object, resumed_library),
                (clean_object, clean_library),
            ):
                linked = subprocess.run(
                    [
                        "aarch64-linux-gnu-ld",
                        "-shared",
                        "-o",
                        str(library_path),
                        str(object_path),
                    ],
                    text=True,
                    capture_output=True,
                    check=False,
                )
                self.assertEqual(linked.returncode, 0, linked.stderr)
            self.assertEqual(
                resumed_library.read_bytes(), clean_library.read_bytes()
            )


if __name__ == "__main__":
    unittest.main()

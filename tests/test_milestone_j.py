from __future__ import annotations

import tempfile
import unittest
from pathlib import Path
from typing import Any

from armport.edge_engine import EdgeTranslationEngine
from armport.provider import ModelProvider
from armport.translate import translate_functions
from armport.translation_engine import (
    EngineRequest,
    build_function_plan,
    composition_regions_from_plan,
)
from armport.verify import resolve_assembler, verify_translations

from .helpers import packet


def _register(name: str) -> dict[str, Any]:
    return {"type": "register", "name": name}


def _immediate(value: int) -> dict[str, Any]:
    return {"type": "immediate", "value": value}


def _instruction(
    offset: int, mnemonic: str, *operands: dict[str, Any]
) -> dict[str, Any]:
    return {
        "offset": offset,
        "size": 4,
        "mnemonic": mnemonic,
        "operands": list(operands),
        "registers_read": [],
        "registers_written": [],
        "writeback": False,
    }


def _edge_packet() -> dict[str, Any]:
    source = packet(
        function_id="sample.so:edge_fixture",
        symbol="edge_fixture",
        instructions=[
            _instruction(0, "cmp", _register("r0"), _immediate(0)),
            _instruction(4, "beq", {"type": "target", "label": ".Lsrc_000c"}),
            _instruction(8, "yield"),
            _instruction(12, "bx", _register("lr")),
        ],
        basic_blocks=3,
    )
    source["code_size"] = 16
    source["classification"] = {
        "lane": "direct",
        "reasons": ["edge fixture"],
        "layout_sensitive": False,
    }
    return source


class _FocusedProvider(ModelProvider):
    def __init__(self, *, invalid_first: bool = False) -> None:
        self.invalid_first = invalid_first
        self.requests: list[dict[str, Any]] = []

    def invoke(self, request: dict[str, Any]) -> dict[str, Any]:
        self.requests.append(request)
        if request["task"] == "solve_edge_case":
            assembly = ".text\n    nop\n" if self.invalid_first else "    nop\n"
            return {
                "status": "proposed",
                "proposal_kind": "region_replacement",
                "analysis": {
                    "function_kind": "focused_noop_system_hint",
                    "layout_facts_used": [],
                    "assumptions": [],
                    "evidence": ["yield has no observable state change here"],
                },
                "assembly": assembly,
                "model_metadata": {"fixture": "edge"},
            }
        if request["task"] == "repair_edge_case":
            return {
                "status": "proposed",
                "proposal_kind": "region_replacement",
                "analysis": {
                    "function_kind": "focused_noop_system_hint",
                    "layout_facts_used": [],
                    "assumptions": [],
                    "evidence": ["removed forbidden region directive"],
                },
                "assembly": "    nop\n",
                "model_metadata": {"fixture": "edge-repair"},
            }
        raise AssertionError(f"unexpected task {request['task']}")


class _UnsupportedProvider(ModelProvider):
    def __init__(self) -> None:
        self.calls = 0

    def invoke(self, request: dict[str, Any]) -> dict[str, Any]:
        self.calls += 1
        return {"status": "unsupported", "reason": "state proof is incomplete"}


class _InventedImportProvider(ModelProvider):
    def __init__(self) -> None:
        self.calls = 0

    def invoke(self, request: dict[str, Any]) -> dict[str, Any]:
        self.calls += 1
        return {
            "status": "proposed",
            "proposal_kind": "region_replacement",
            "analysis": {
                "function_kind": "invalid_invented_call",
                "layout_facts_used": [],
                "assumptions": [],
            },
            "assembly": "    bl surprise_runtime\n",
            "model_metadata": {},
        }


class MilestoneJTests(unittest.TestCase):
    def test_edge_region_receives_compact_case_and_passes_normal_gates(self) -> None:
        source = _edge_packet()
        provider = _FocusedProvider()
        context = {
            "known_prototypes": {
                "edge_fixture": {
                    "arguments": [{"role": "signed_integer"}],
                    "return_role": "signed_integer",
                    "arguments_complete": True,
                    "variadic": False,
                }
            },
            "behavior_differences": {
                source["function_id"]: [{"input": 7, "expected": 7, "actual": 0}]
            },
            "mproj_evidence": {
                source["function_id"]: {"cache_match": "reference-only"}
            },
        }
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            manifests, failures = translate_functions(
                [source],
                provider=provider,
                module_context=context,
                layout_candidates={"object_candidates": []},
                frozen_layouts={"object_families": []},
                generated_dir=root / "generated",
                manifest_dir=root / "manifests",
                translation_route=["rules", "edge"],
                artifact_dir=root,
            )
            self.assertEqual(failures, [])
            self.assertEqual(manifests[0]["engine"]["name"], "composed")
            selected = [
                item
                for item in manifests[0]["engine_attempts"]
                if item.get("selected_for_composition")
            ]
            self.assertEqual(
                [item["engine"] for item in selected],
                ["rules", "edge", "rules"],
            )
            edge_attempt = next(
                item for item in selected if item["engine"] == "edge"
            )
            self.assertTrue(edge_attempt["case_id"].startswith("edge-case-"))
            self.assertEqual(edge_attempt["proposal_kind"], "region_replacement")

            self.assertEqual(len(provider.requests), 1)
            request = provider.requests[0]
            self.assertEqual(request["task"], "solve_edge_case")
            case = request["case_file"]
            self.assertEqual(case["uncovered_region"]["start_offset"], 8)
            self.assertEqual(
                case["region_source_instructions"][0]["canonical"]["mnemonic"],
                "yield",
            )
            self.assertEqual(case["failed_attempts"][0]["engine"], "rules")
            self.assertIn(
                "RULE_INSTRUCTION_UNSUPPORTED",
                case["failed_attempts"][0]["reason_codes"],
            )
            self.assertEqual(case["behavior_differences"][0]["expected"], 7)
            self.assertEqual(
                case["mproj_evidence"]["cache_match"], "reference-only"
            )

            verified, verification_failures = verify_translations(
                [source],
                manifests,
                assembler=resolve_assembler(
                    "aarch64-linux-gnu-as",
                    target="aarch64-linux-android21",
                    sysroot=None,
                    allow_gnu_as=True,
                ),
                object_dir=root / "objects",
                manifest_dir=root / "manifests",
                module_context=context,
                layout_candidates={"object_candidates": []},
                frozen_layouts={"object_families": []},
                provider=None,
            )
            self.assertEqual(verification_failures, [])
            self.assertEqual(verified[0]["status"], "verified")
            verified_edge = next(
                item
                for item in verified[0]["engine_attempts"]
                if item.get("selected_for_composition")
                and item["engine"] == "edge"
            )
            self.assertEqual(verified_edge["verification_status"], "passed")

    def test_edge_solver_has_one_repair_round_and_clear_unsupported_result(self) -> None:
        source = _edge_packet()
        plan = build_function_plan(
            packet=source,
            related_prototypes={},
            layout_facts=[],
            target_style="speed",
            target="aarch64-linux-android21",
            route=["edge"],
        )
        region = composition_regions_from_plan(plan)[1]
        request = EngineRequest(
            packet=source,
            function_plan=plan,
            region=region,
            module_context={"known_prototypes": {}},
            layout_facts=[],
            target_style="speed",
            target="aarch64-linux-android21",
            prior_attempts=(
                {
                    "engine": "rules",
                    "status": "declined",
                    "diagnostics": ["no exact yield rule"],
                },
            ),
            verifier_diagnostics=(
                {
                    "checker": "object",
                    "code": "fixture_failure",
                    "message": "previous whole-function attempt failed",
                },
            ),
        )
        provider = _FocusedProvider(invalid_first=True)
        repaired = EdgeTranslationEngine(provider).translate(request)
        self.assertEqual(repaired.status, "translated", repaired.diagnostics)
        self.assertEqual(repaired.repair_attempts, 1)
        self.assertEqual(
            [item["task"] for item in provider.requests],
            ["solve_edge_case", "repair_edge_case"],
        )
        self.assertEqual(
            provider.requests[0]["case_file"],
            provider.requests[1]["case_file"],
        )
        self.assertEqual(
            provider.requests[0]["case_file"]["verifier_diagnostics"][0]["code"],
            "fixture_failure",
        )

        unsupported_provider = _UnsupportedProvider()
        unsupported = EdgeTranslationEngine(unsupported_provider).translate(request)
        self.assertEqual(unsupported.status, "declined")
        self.assertEqual(unsupported.metadata["reason_codes"], ["EDGE_UNSUPPORTED"])
        self.assertEqual(unsupported_provider.calls, 1)

        invented_provider = _InventedImportProvider()
        invented = EdgeTranslationEngine(invented_provider).translate(request)
        self.assertEqual(invented.status, "failed")
        self.assertEqual(invented.repair_attempts, 1)
        self.assertIn("invents external branch target", invented.diagnostics[0])
        self.assertEqual(invented_provider.calls, 2)


if __name__ == "__main__":
    unittest.main()

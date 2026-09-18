from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from typing import Any

from armport.config import load_run_config
from armport.errors import InputError
from armport.provider import ModelProvider
from armport.rule_engine import RuleTranslationEngine
from armport.translate import translate_functions
from armport.translation_engine import (
    EngineCapability,
    EngineRequest,
    EngineResult,
    TranslationEngine,
    build_function_plan,
    region_from_plan,
)
from armport.address_profile import plan_address_profile

from .helpers import packet


class _UnusedProvider(ModelProvider):
    def invoke(self, request: dict[str, Any]) -> dict[str, Any]:
        raise AssertionError(f"provider should not receive {request['task']}")


class _ForbiddenWideEngine(TranslationEngine):
    version = "fixture-compat32-only-v1"
    capabilities = ("full_function",)

    def __init__(self, name: str) -> None:
        self.name = name
        self.invoked = False

    def check_capability(self, request: EngineRequest) -> EngineCapability:
        self.invoked = True
        raise AssertionError("wide request reached a compatibility helper")

    def translate(self, request: EngineRequest) -> EngineResult:
        self.invoked = True
        raise AssertionError("wide request reached a compatibility helper")


class _DecliningProvider(ModelProvider):
    def __init__(self) -> None:
        self.calls = 0

    def invoke(self, request: dict[str, Any]) -> dict[str, Any]:
        self.calls += 1
        return {"status": "declined", "reason": "transient fixture decline"}


class _DecliningEngine(TranslationEngine):
    name = "rules"
    version = "fixture-rules-v1"
    capabilities = ("full_function",)

    def __init__(self) -> None:
        self.calls = 0

    def translate(self, request: EngineRequest) -> EngineResult:
        self.calls += 1
        self.last_request = request
        return EngineResult(
            status="declined",
            diagnostics=["fixture has no matching rule"],
        )


class _SuccessfulEngine(TranslationEngine):
    name = "fixture"
    version = "fixture-native-v1"
    capabilities = ("full_function",)

    def __init__(self) -> None:
        self.calls = 0

    def translate(self, request: EngineRequest) -> EngineResult:
        self.calls += 1
        self.last_request = request
        symbol = request.packet["symbol"]
        return EngineResult(
            status="translated",
            assembly=(
                ".text\n"
                f".global {symbol}\n"
                f".type {symbol}, %function\n"
                f"{symbol}:\n"
                "    add w0, w0, #1\n"
                "    ret\n"
                f".size {symbol}, .-{symbol}\n"
            ),
            analysis={"layout_facts_used": [], "assumptions": []},
            metadata={
                "usage": {"input_tokens": 12, "output_tokens": 5},
                "cost": 0.002,
            },
        )


class _DispositionEngine(TranslationEngine):
    name = "disposition"
    version = "fixture-disposition-v1"
    capabilities = ("full_function",)

    def __init__(self, disposition: str) -> None:
        self.disposition = disposition
        self.capability_calls = 0
        self.translation_calls = 0

    def check_capability(self, request: EngineRequest) -> EngineCapability:
        self.capability_calls += 1
        if self.disposition in {"declined", "unavailable"}:
            return EngineCapability(
                status=self.disposition,
                reason_code=(
                    "FIXTURE_OUTSIDE_CONTRACT"
                    if self.disposition == "declined"
                    else "FIXTURE_DEPENDENCY_UNAVAILABLE"
                ),
                label=(
                    "fixture is outside the static contract"
                    if self.disposition == "declined"
                    else "fixture dependency is unavailable"
                ),
            )
        return EngineCapability(status="supported")

    def translate(self, request: EngineRequest) -> EngineResult:
        self.translation_calls += 1
        if self.disposition == "malformed":
            return EngineResult(
                status="translated",
                analysis={"layout_facts_used": [], "assumptions": []},
            )
        return EngineResult(
            status="failed",
            diagnostics=["fixture failed after admission"],
        )


def _source_packet() -> dict[str, Any]:
    value = packet(
        function_id="sample.so:add_one",
        symbol="add_one",
        instructions=[
            {"offset": 0, "size": 4, "mnemonic": "add", "operands": []},
            {"offset": 4, "size": 4, "mnemonic": "bx", "operands": []},
        ],
    )
    value["classification"] = {
        "lane": "direct",
        "reasons": [],
        "layout_sensitive": False,
    }
    return value


class MilestoneGTests(unittest.TestCase):
    def test_address_profile_plan_version_and_static_engine_decline(self) -> None:
        source = _source_packet()
        arguments = {
            "packet": source,
            "related_prototypes": {},
            "layout_facts": [],
            "target_style": "speed",
            "target": "aarch64-linux-android21",
            "route": ["rules"],
        }
        legacy = build_function_plan(**arguments)
        self.assertEqual(legacy["schema_version"], 2)
        self.assertNotIn("address_profile", legacy)
        self.assertEqual(plan_address_profile(legacy), "compat32")
        self.assertEqual(build_function_plan(**arguments, address_profile=None), legacy)
        explicit = build_function_plan(**arguments, address_profile="compat32")
        wide = build_function_plan(**arguments, address_profile="wide_data64")
        self.assertEqual(explicit["schema_version"], 3)
        self.assertEqual(wide["schema_version"], 3)
        self.assertNotEqual(legacy["plan_id"], explicit["plan_id"])
        self.assertNotEqual(explicit["plan_id"], wide["plan_id"])
        self.assertEqual(wide["composition_regions"], [])
        for damaged in (
            {**legacy, "address_profile": "compat32"},
            {**wide, "address_profile": "invalid"},
            {**wide, "schema_version": 2},
        ):
            with self.assertRaises(InputError):
                plan_address_profile(damaged)
        request_args = {
            "packet": source,
            "function_plan": wide,
            "region": region_from_plan(wide),
            "module_context": {"known_prototypes": {}},
            "layout_facts": [],
            "target_style": "speed",
            "target": "aarch64-linux-android21",
        }
        with self.assertRaisesRegex(ValueError, "address profile disagrees"):
            EngineRequest(**request_args)
        direct_result = RuleTranslationEngine().translate(
            EngineRequest(**request_args, address_profile="wide_data64")
        )
        self.assertEqual(direct_result.status, "declined")
        self.assertEqual(
            direct_result.metadata["reason_codes"],
            ["ADDRESS_PROFILE_UNSUPPORTED"],
        )

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            mproj = _ForbiddenWideEngine("mproj")
            dynarmic = _ForbiddenWideEngine("dynarmic_a32")
            manifests, _ = translate_functions(
                [source],
                provider=_UnusedProvider(),
                module_context={"known_prototypes": {}},
                layout_candidates={"object_candidates": []},
                frozen_layouts={"object_families": []},
                generated_dir=root / "generated",
                manifest_dir=root / "manifests",
                artifact_dir=root,
                translation_route=["mproj", "dynarmic_a32", "rules", "llm"],
                address_profile="wide_data64",
                engines={"mproj": mproj, "dynarmic_a32": dynarmic},
            )
            self.assertFalse(mproj.invoked)
            self.assertFalse(dynarmic.invoked)
            self.assertEqual(
                [item["reason_codes"] for item in manifests[0]["engine_attempts"]],
                [["ADDRESS_PROFILE_UNSUPPORTED"]] * 4,
            )
            self.assertFalse(list((root / "generated").glob("*.S")))
            self.assertEqual(
                json.loads((root / "translation-plan.json").read_text())["address_profile"],
                "wide_data64",
            )

    def test_cached_success_after_failed_attempt_is_not_reused(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            fixture = _SuccessfulEngine()
            arguments = {
                "packets": [_source_packet()],
                "provider": None,
                "module_context": {"known_prototypes": {}},
                "layout_candidates": {"object_candidates": []},
                "frozen_layouts": {"object_families": []},
                "generated_dir": root / "generated",
                "manifest_dir": root / "manifests",
                "translation_route": ["fixture"],
                "engines": {"fixture": fixture},
            }
            translate_functions(**arguments)
            manifest_path = next((root / "manifests").glob("*.json"))
            cached = json.loads(manifest_path.read_text(encoding="utf-8"))
            cached["engine_attempts"].insert(
                0,
                {
                    "engine": "legacy",
                    "status": "failed",
                    "diagnostics": ["legacy route fell through after failure"],
                },
            )
            manifest_path.write_text(json.dumps(cached), encoding="utf-8")

            translate_functions(**arguments)

            self.assertEqual(fixture.calls, 2)

    def test_unavailable_falls_through_but_failed_stops_the_route(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            unavailable = _DispositionEngine("unavailable")
            fallback = _SuccessfulEngine()
            manifests, failures = translate_functions(
                [_source_packet()],
                provider=None,
                module_context={"known_prototypes": {}},
                layout_candidates={"object_candidates": []},
                frozen_layouts={"object_families": []},
                generated_dir=root / "unavailable-generated",
                manifest_dir=root / "unavailable-manifests",
                translation_route=["disposition", "fixture"],
                engines={"disposition": unavailable, "fixture": fallback},
            )
            self.assertEqual(failures, [])
            self.assertEqual(unavailable.capability_calls, 1)
            self.assertEqual(unavailable.translation_calls, 0)
            self.assertEqual(fallback.calls, 1)
            self.assertEqual(
                [item["status"] for item in manifests[0]["engine_attempts"]],
                ["unavailable", "translated"],
            )

            declined = _DispositionEngine("declined")
            declined_fallback = _SuccessfulEngine()
            declined_manifests, declined_failures = translate_functions(
                [_source_packet()],
                provider=None,
                module_context={"known_prototypes": {}},
                layout_candidates={"object_candidates": []},
                frozen_layouts={"object_families": []},
                generated_dir=root / "declined-generated",
                manifest_dir=root / "declined-manifests",
                translation_route=["disposition", "fixture"],
                engines={"disposition": declined, "fixture": declined_fallback},
            )
            self.assertEqual(declined_failures, [])
            self.assertEqual(declined.translation_calls, 0)
            self.assertEqual(
                [item["status"] for item in declined_manifests[0]["engine_attempts"]],
                ["declined", "translated"],
            )

            failed = _DispositionEngine("failed")
            forbidden_fallback = _SuccessfulEngine()
            failed_manifests, failed_records = translate_functions(
                [_source_packet()],
                provider=None,
                module_context={"known_prototypes": {}},
                layout_candidates={"object_candidates": []},
                frozen_layouts={"object_families": []},
                generated_dir=root / "failed-generated",
                manifest_dir=root / "failed-manifests",
                translation_route=["disposition", "fixture"],
                engines={"disposition": failed, "fixture": forbidden_fallback},
            )
            self.assertEqual(len(failed_records), 1)
            self.assertEqual(failed_manifests[0]["status"], "translation_failed")
            self.assertEqual(failed.translation_calls, 1)
            self.assertEqual(forbidden_fallback.calls, 0)
            self.assertEqual(
                [item["status"] for item in failed_manifests[0]["engine_attempts"]],
                ["failed"],
            )

            malformed = _DispositionEngine("malformed")
            malformed_fallback = _SuccessfulEngine()
            malformed_manifests, malformed_records = translate_functions(
                [_source_packet()],
                provider=None,
                module_context={"known_prototypes": {}},
                layout_candidates={"object_candidates": []},
                frozen_layouts={"object_families": []},
                generated_dir=root / "malformed-generated",
                manifest_dir=root / "malformed-manifests",
                translation_route=["disposition", "fixture"],
                engines={"disposition": malformed, "fixture": malformed_fallback},
            )
            self.assertEqual(len(malformed_records), 1)
            self.assertEqual(malformed_manifests[0]["status"], "translation_failed")
            self.assertEqual(malformed_fallback.calls, 0)

    def test_provider_terminal_failure_is_retried(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            provider = _DecliningProvider()
            arguments = {
                "packets": [_source_packet()],
                "provider": provider,
                "module_context": {"known_prototypes": {}},
                "layout_candidates": {"object_candidates": []},
                "frozen_layouts": {"object_families": []},
                "generated_dir": root / "generated",
                "manifest_dir": root / "manifests",
                "translation_route": ["llm"],
                "artifact_dir": root,
            }

            translate_functions(**arguments)
            calls_after_first = provider.calls
            translate_functions(**arguments)

            self.assertGreater(provider.calls, calls_after_first)

    def test_rules_only_terminal_failure_resumes_unless_forced(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            rules = _DecliningEngine()
            arguments = {
                "packets": [_source_packet()],
                "provider": None,
                "module_context": {"known_prototypes": {}},
                "layout_candidates": {"object_candidates": []},
                "frozen_layouts": {"object_families": []},
                "generated_dir": root / "generated",
                "manifest_dir": root / "manifests",
                "translation_route": ["rules"],
                "artifact_dir": root,
                "engines": {"rules": rules},
            }

            first, first_failures = translate_functions(**arguments)
            calls_after_first = rules.calls
            second, second_failures = translate_functions(**arguments)

            self.assertEqual(first[0], second[0])
            self.assertEqual(first_failures, second_failures)
            self.assertEqual(rules.calls, calls_after_first)
            summary = json.loads(
                (root / "engine-summary.json").read_text(encoding="utf-8")
            )
            self.assertEqual(
                summary["session"]["engines"]["rules"]["cache_hits"], 1
            )
            events = [
                json.loads(line)
                for line in (root / "translation-events.jsonl")
                .read_text(encoding="utf-8")
                .splitlines()
            ]
            self.assertIn(
                "function_terminal_cache_hit", {item["type"] for item in events}
            )

            translate_functions(**arguments, force=True)
            self.assertGreater(rules.calls, calls_after_first)

    def test_pre_engine_terminal_failures_resume_exactly(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            unsupported = _source_packet()
            unsupported["classification"] = {
                "lane": "unsupported",
                "reasons": ["fixture unsupported"],
                "layout_sensitive": False,
            }
            unresolved = _source_packet()
            unresolved["function_id"] = "sample.so:unresolved"
            unresolved["symbol"] = "unresolved"
            unresolved["classification"] = {
                "lane": "context_sensitive",
                "reasons": ["fixture layout"],
                "layout_sensitive": True,
            }
            arguments = {
                "packets": [unsupported, unresolved],
                "provider": None,
                "module_context": {"known_prototypes": {}},
                "layout_candidates": {
                    "object_candidates": [
                        {
                            "candidate_id": "layout-candidate",
                            "function_id": unresolved["function_id"],
                        }
                    ]
                },
                "frozen_layouts": {
                    "object_families": [],
                    "unresolved_candidates": ["layout-candidate"],
                },
                "generated_dir": root / "generated",
                "manifest_dir": root / "manifests",
                "translation_route": ["rules"],
                "artifact_dir": root,
            }

            first, first_failures = translate_functions(**arguments)
            second, second_failures = translate_functions(**arguments)

            self.assertEqual(first, second)
            self.assertEqual(first_failures, second_failures)
            self.assertEqual(
                {item["status"] for item in second},
                {"unsupported", "unsupported_layout"},
            )
            events = [
                json.loads(line)
                for line in (root / "translation-events.jsonl")
                .read_text(encoding="utf-8")
                .splitlines()
            ]
            terminal_hits = [
                item for item in events
                if item["type"] == "function_terminal_cache_hit"
            ]
            self.assertEqual(len(terminal_hits), 2)

    def test_decline_falls_through_and_attributes_every_instruction(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            rules = _DecliningEngine()
            fixture = _SuccessfulEngine()

            manifests, failures = translate_functions(
                [_source_packet()],
                provider=_UnusedProvider(),
                module_context={"known_prototypes": {}},
                layout_candidates={"object_candidates": []},
                frozen_layouts={"object_families": []},
                generated_dir=root / "generated",
                manifest_dir=root / "manifests",
                translation_route=["rules", "fixture"],
                artifact_dir=root,
                engines={"rules": rules, "fixture": fixture},
            )

            self.assertEqual(failures, [])
            self.assertEqual(rules.calls, 1)
            self.assertEqual(fixture.calls, 1)
            self.assertEqual(manifests[0]["engine"]["name"], "fixture")
            self.assertEqual(
                [item["status"] for item in manifests[0]["engine_attempts"]],
                ["declined", "translated"],
            )
            self.assertEqual(
                rules.last_request.region.region_id,
                fixture.last_request.region.region_id,
            )
            self.assertEqual(rules.last_request.region.kind, "full_function")

            plan = json.loads(
                (root / "translation-plan.json").read_text(encoding="utf-8")
            )
            self.assertEqual(plan["route"], ["rules", "fixture"])
            self.assertEqual(len(plan["functions"][0]["instructions"]), 2)
            self.assertNotIn("address", json.dumps(plan))

            coverage = [
                json.loads(line)
                for line in (root / "translation-coverage.jsonl")
                .read_text(encoding="utf-8")
                .splitlines()
            ]
            self.assertEqual(len(coverage), 2)
            self.assertEqual({item["status"] for item in coverage}, {"translated"})
            self.assertEqual({item["engine"] for item in coverage}, {"fixture"})
            self.assertTrue(all(item["engine_result_id"] for item in coverage))

            summary = json.loads(
                (root / "engine-summary.json").read_text(encoding="utf-8")
            )
            session = summary["session"]["engines"]
            self.assertEqual(session["rules"]["declined"], 1)
            self.assertEqual(session["fixture"]["translated"], 1)
            self.assertEqual(
                session["fixture"]["reported_usage"]["input_tokens"], 12
            )
            self.assertEqual(session["fixture"]["reported_cost_total"], 0.002)

            events = [
                json.loads(line)
                for line in (root / "translation-events.jsonl")
                .read_text(encoding="utf-8")
                .splitlines()
            ]
            self.assertEqual(
                [item["event_id"] for item in events],
                list(range(1, len(events) + 1)),
            )
            self.assertEqual(events[0]["type"], "translation_session_started")
            self.assertEqual(events[-1]["type"], "translation_session_completed")

    def test_verified_cache_resumes_without_repeating_an_engine(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            fixture = _SuccessfulEngine()
            arguments = {
                "packets": [_source_packet()],
                "provider": _UnusedProvider(),
                "module_context": {"known_prototypes": {}},
                "layout_candidates": {"object_candidates": []},
                "frozen_layouts": {"object_families": []},
                "generated_dir": root / "generated",
                "manifest_dir": root / "manifests",
                "translation_route": ["fixture"],
                "artifact_dir": root,
                "engines": {"fixture": fixture},
            }

            first, _ = translate_functions(**arguments)
            first_digest = first[0]["source_digest"]
            second, _ = translate_functions(**arguments)

            self.assertEqual(first_digest, second[0]["source_digest"])
            self.assertEqual(fixture.calls, 1)
            summary = json.loads(
                (root / "engine-summary.json").read_text(encoding="utf-8")
            )
            self.assertEqual(
                summary["session"]["engines"]["fixture"]["cache_hits"], 1
            )
            events = [
                json.loads(line)
                for line in (root / "translation-events.jsonl")
                .read_text(encoding="utf-8")
                .splitlines()
            ]
            self.assertEqual(
                [item["event_id"] for item in events],
                list(range(1, len(events) + 1)),
            )
            self.assertIn("function_cache_hit", {item["type"] for item in events})

            translate_functions(**arguments, target="aarch64-linux-android35")
            self.assertEqual(fixture.calls, 2)

    def test_route_profile_is_strict_and_unknown_engine_fails_at_runtime(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            profile = root / "release.json"
            profile.write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "translation": {"route": ["rules", "llm"]},
                    }
                ),
                encoding="utf-8",
            )
            loaded = load_run_config(profile)
            self.assertEqual(
                loaded.settings["translation_route"], ["rules", "llm"]
            )

            profile.write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "translation": {"route": ["llm", "llm"]},
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaisesRegex(InputError, "duplicate engines"):
                load_run_config(profile)

            with self.assertRaisesRegex(InputError, "not available: missing"):
                translate_functions(
                    [_source_packet()],
                    provider=_UnusedProvider(),
                    module_context={"known_prototypes": {}},
                    layout_candidates={"object_candidates": []},
                    frozen_layouts={"object_families": []},
                    generated_dir=root / "generated",
                    manifest_dir=root / "manifests",
                    translation_route=["missing"],
                )


if __name__ == "__main__":
    unittest.main()

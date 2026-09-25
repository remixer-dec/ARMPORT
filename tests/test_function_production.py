from __future__ import annotations

import json
import tempfile
import threading
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any
from unittest import mock

from armport.errors import ProviderError
from armport.cli import _run, build_parser
from armport.config import load_run_config
from armport.errors import InputError
from armport.function_production import (
    _route_exhausted_without_terminal_failure,
    build_function_production_jobs,
    run_function_production_jobs,
)
from armport.io import safe_name
from armport.provider import BoundedModelProvider, ModelProvider
from armport.translation_artifacts import publish_translation_artifacts
from armport.translation_engine import EngineRequest, EngineResult, TranslationEngine
from armport.verify import Assembler

from .helpers import packet


class _SuccessfulEngine(TranslationEngine):
    name = "fixture"
    version = "fixture-success-v1"
    capabilities = ("full_function",)

    def __init__(self) -> None:
        self.calls = 0

    def translate(self, request: EngineRequest) -> EngineResult:
        self.calls += 1
        symbol = str(request.packet["symbol"])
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
        )


class _FailingEngine(TranslationEngine):
    name = "failure"
    version = "fixture-failure-v1"
    capabilities = ("full_function",)

    def __init__(self) -> None:
        self.calls = 0

    def translate(self, request: EngineRequest) -> EngineResult:
        self.calls += 1
        return EngineResult(
            status="failed", diagnostics=["fixture failed after admission"]
        )


class _ConcurrentProvider(ModelProvider):
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.calls = 0
        self.active = 0
        self.peak = 0

    def invoke(self, request: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            self.calls += 1
            self.active += 1
            self.peak = max(self.peak, self.active)
        try:
            time.sleep(0.02)
            return {"status": "declined", "model_metadata": {}}
        finally:
            with self._lock:
                self.active -= 1


class _OneRepairProvider(ModelProvider):
    def __init__(self) -> None:
        self.tasks: list[str] = []

    def invoke(self, request: dict[str, Any]) -> dict[str, Any]:
        self.tasks.append(str(request.get("task")))
        return {
            "status": "translated",
            "assembly": "ret\n",
            "analysis": {"layout_facts_used": [], "assumptions": []},
            "model_metadata": {},
        }


def _packet(ordinal: int) -> dict[str, Any]:
    value = packet(
        function_id=f"sample.so:function_{ordinal}",
        symbol=f"function_{ordinal}",
    )
    value["classification"] = {
        "lane": "direct",
        "reasons": [],
        "layout_sensitive": False,
    }
    return value


class FunctionProductionTests(unittest.TestCase):
    def test_strict_function_production_configuration(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            profile = Path(temporary) / "profile.json"
            profile.write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "translation": {
                            "jobs": 4,
                            "model_jobs": 2,
                            "model_request_limit": 9,
                            "resource_budget": {
                                "estimated_worker_bytes": 1024,
                                "memory_reserve_bytes": 0,
                                "memory_headroom_percent": 15,
                                "memory_limit_bytes": 8192,
                            },
                        },
                    }
                ),
                encoding="utf-8",
            )
            settings = load_run_config(profile).settings
            self.assertEqual(settings["model_jobs"], 2)
            self.assertEqual(settings["model_request_limit"], 9)
            self.assertEqual(
                settings["translation_resource_budget"]["memory_limit_bytes"],
                8192,
            )
            profile.write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "translation": {
                            "resource_budget": {
                                "estimated_worker_bytes": 1024,
                                "memory_reserve_bytes": 0,
                                "memory_headroom_percent": 15,
                                "unexpected": 1,
                            }
                        },
                    }
                ),
                encoding="utf-8",
            )
            with self.assertRaises(InputError):
                load_run_config(profile)
        arguments = build_parser().parse_args(
            [
                "run",
                "input.so",
                "--model-jobs",
                "3",
                "--model-request-limit",
                "7",
            ]
        )
        self.assertEqual(arguments.model_jobs, 3)
        self.assertEqual(arguments.model_request_limit, 7)

    def test_serial_parallel_publish_equivalent_objects_and_manifests(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            packets = [_packet(index) for index in range(4)]

            def execute(name: str, jobs: int) -> tuple[Path, Any]:
                output = root / name
                engine = _SuccessfulEngine()
                batch = build_function_production_jobs(
                    packets,
                    provider=None,
                    module_context={"known_prototypes": {}},
                    layout_candidates={"object_candidates": []},
                    frozen_layouts={"object_families": []},
                    generated_dir=output / "generated",
                    manifest_dir=output / "manifests",
                    artifact_dir=output,
                    translation_route=["fixture"],
                    jobs=jobs,
                    force=True,
                    engines={"fixture": engine},
                )
                run = run_function_production_jobs(
                    batch,
                    assembler=Assembler(["aarch64-linux-gnu-as"], "gas"),
                    object_dir=output / "objects",
                    object_report_dir=output / "object-reports",
                    generated_dir=output / "generated",
                    manifest_dir=output / "manifests",
                )
                self.assertFalse(run.failures)
                self.assertEqual(
                    run.report["counts"]["object_validated"], len(packets)
                )
                publish_translation_artifacts(
                    output,
                    packets=packets,
                    manifests=run.manifests,
                    outcomes=run.outcomes,
                )
                return output, run

            serial, _ = execute("serial", 1)
            parallel, _ = execute("parallel", 4)
            self.assertEqual(
                (serial / "translation-plan.json").read_bytes(),
                (parallel / "translation-plan.json").read_bytes(),
            )
            self.assertEqual(
                (serial / "translation-coverage.jsonl").read_bytes(),
                (parallel / "translation-coverage.jsonl").read_bytes(),
            )
            self.assertEqual(
                (serial / "engine-summary.json").read_bytes(),
                (parallel / "engine-summary.json").read_bytes(),
            )
            for source_packet in packets:
                stem = safe_name(str(source_packet["function_id"]))
                self.assertEqual(
                    (serial / "generated" / f"{stem}.S").read_bytes(),
                    (parallel / "generated" / f"{stem}.S").read_bytes(),
                )
                self.assertEqual(
                    (serial / "objects" / f"{stem}.o").read_bytes(),
                    (parallel / "objects" / f"{stem}.o").read_bytes(),
                )
                first_report = json.loads(
                    (serial / "object-reports" / f"{stem}.json").read_text()
                )
                second_report = json.loads(
                    (parallel / "object-reports" / f"{stem}.json").read_text()
                )
                first_report["object"] = "<normalized>"
                second_report["object"] = "<normalized>"
                self.assertEqual(first_report, second_report)
                first = json.loads(
                    (serial / "manifests" / f"{stem}.json").read_text()
                )
                second = json.loads(
                    (parallel / "manifests" / f"{stem}.json").read_text()
                )
                first["output_file"] = "<normalized>"
                second["output_file"] = "<normalized>"
                self.assertEqual(first, second)

            for output in (serial, parallel):
                event_ids: list[str] = []
                for line in (output / "translation-events.jsonl").read_text().splitlines():
                    function_id = json.loads(line).get("function_id")
                    if function_id and function_id not in event_ids:
                        event_ids.append(str(function_id))
                self.assertEqual(event_ids, sorted(event_ids))

    def test_config_only_resource_budget_reaches_run_options(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            profile = root / "profile.json"
            profile.write_text(
                json.dumps(
                    {
                        "schema_version": 1,
                        "translation": {
                            "route": ["rules"],
                            "resource_budget": {
                                "estimated_worker_bytes": 1024,
                                "memory_reserve_bytes": 0,
                                "memory_headroom_percent": 10,
                            },
                        },
                    }
                ),
                encoding="utf-8",
            )
            arguments = build_parser().parse_args(
                ["run", str(root / "input.so"), "--config", str(profile)]
            )
            with mock.patch(
                "armport.cli.run_pipeline", return_value={"status": "fixture"}
            ) as runner:
                self.assertEqual(_run(arguments), {"status": "fixture"})
            options = runner.call_args.args[0]
            self.assertEqual(
                options.translation_resource_budget,
                {
                    "estimated_worker_bytes": 1024,
                    "memory_reserve_bytes": 0,
                    "memory_headroom_percent": 10.0,
                },
            )

    def test_resource_budget_and_model_provider_caps(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            batch = build_function_production_jobs(
                [_packet(index) for index in range(3)],
                provider=_ConcurrentProvider(),
                module_context={"known_prototypes": {}},
                layout_candidates={"object_candidates": []},
                frozen_layouts={"object_families": []},
                generated_dir=root / "generated",
                manifest_dir=root / "manifests",
                artifact_dir=root,
                translation_route=["fixture"],
                jobs=8,
                model_jobs=4,
                resource_policy={
                    "estimated_worker_bytes": 2 * 1024**3,
                    "memory_reserve_bytes": 1024**3,
                    "memory_headroom_percent": 0,
                    "memory_limit_bytes": 3 * 1024**3,
                },
                engines={"fixture": _SuccessfulEngine()},
            )
            self.assertEqual(batch.effective_workers, 1)
            self.assertEqual(batch.provider.snapshot()["configured_jobs"], 4)
            self.assertEqual(batch.provider.snapshot()["effective_jobs"], 1)

        provider = _ConcurrentProvider()
        bounded = BoundedModelProvider(provider, model_jobs=2, request_limit=3)
        with ThreadPoolExecutor(max_workers=4) as executor:
            futures = [executor.submit(bounded.invoke, {"task": "fixture"}) for _ in range(4)]
            failures = 0
            for future in futures:
                try:
                    future.result()
                except ProviderError:
                    failures += 1
        self.assertEqual(failures, 1)
        self.assertEqual(provider.calls, 3)
        self.assertLessEqual(provider.peak, 2)
        self.assertEqual(bounded.snapshot()["peak_active"], 2)

    def test_missing_static_input_is_unresolved_before_dispatch(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = _packet(0)
            source["classification"] = None
            engine = _SuccessfulEngine()
            batch = build_function_production_jobs(
                [source],
                provider=None,
                module_context={"known_prototypes": {}},
                layout_candidates={"object_candidates": []},
                frozen_layouts={"object_families": []},
                generated_dir=root / "generated",
                manifest_dir=root / "manifests",
                artifact_dir=root,
                translation_route=["fixture"],
                jobs=2,
                engines={"fixture": engine},
            )
            self.assertEqual(batch.jobs, [])
            self.assertEqual(batch.unresolved[0].phase_status, "unresolved")
            self.assertEqual(engine.calls, 0)

    def test_admitted_failure_stops_dispatch_and_forbids_fallthrough(self) -> None:
        self.assertTrue(
            _route_exhausted_without_terminal_failure(
                {
                    "engine_attempts": [
                        {"status": "translated"},
                        {"status": "declined"},
                        {"status": "unavailable"},
                    ]
                }
            )
        )
        self.assertFalse(
            _route_exhausted_without_terminal_failure(
                {"engine_attempts": [{"status": "failed"}]}
            )
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            failure = _FailingEngine()
            fallback = _SuccessfulEngine()
            batch = build_function_production_jobs(
                [_packet(index) for index in range(3)],
                provider=None,
                module_context={"known_prototypes": {}},
                layout_candidates={"object_candidates": []},
                frozen_layouts={"object_families": []},
                generated_dir=root / "generated",
                manifest_dir=root / "manifests",
                artifact_dir=root,
                translation_route=["failure", "fixture"],
                jobs=1,
                engines={"failure": failure, "fixture": fallback},
            )
            run = run_function_production_jobs(
                batch,
                assembler=Assembler(["aarch64-linux-gnu-as"], "gas"),
                object_dir=root / "objects",
                object_report_dir=root / "object-reports",
                generated_dir=root / "generated",
                manifest_dir=root / "manifests",
            )
            self.assertEqual(failure.calls, 1)
            self.assertEqual(fallback.calls, 0)
            self.assertEqual(run.report["counts"]["terminal_failed"], 1)
            self.assertEqual(run.report["counts"]["not_dispatched"], 2)

    def test_model_proposal_has_only_one_repair(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            provider = _OneRepairProvider()
            batch = build_function_production_jobs(
                [_packet(0)],
                provider=provider,
                module_context={"known_prototypes": {}},
                layout_candidates={"object_candidates": []},
                frozen_layouts={"object_families": []},
                generated_dir=root / "generated",
                manifest_dir=root / "manifests",
                artifact_dir=root,
                translation_route=["llm"],
                jobs=1,
                model_jobs=1,
                force=True,
            )
            run = run_function_production_jobs(
                batch,
                assembler=Assembler(["aarch64-linux-gnu-as"], "gas"),
                object_dir=root / "objects",
                object_report_dir=root / "object-reports",
                generated_dir=root / "generated",
                manifest_dir=root / "manifests",
            )
            self.assertEqual(
                provider.tasks,
                ["translate_function", "repair_translation"],
            )
            self.assertEqual(run.report["model"]["request_count"], 2)
            self.assertEqual(run.report["counts"]["terminal_failed"], 1)
            attempts = run.manifests[0]["engine_attempts"]
            self.assertEqual(len(attempts), 1)
            self.assertEqual(attempts[0]["repair_attempts"], 1)


if __name__ == "__main__":
    unittest.main()

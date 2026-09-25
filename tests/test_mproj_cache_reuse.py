"""Reuse must preserve fresh validation without requiring an empty cache."""

from __future__ import annotations

import io
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

from armport.io import read_json, read_jsonl, stable_digest, write_gzip_jsonl, write_json, write_jsonl
from armport.mproj_bridge import MprojCacheError
from armport.mproj_integration_artifacts import artifact_reference
from armport.mproj_integration_contracts import ArtifactCatalog, StageContext
from armport.mproj_integration_stages import IntegrationToolFailure, adapter_for
from armport.mproj_unit_integration import load_integration_config
from armport.mproj_verification_ir import MprojVerificationUnit
from tests.test_mproj_integration_orchestration import _fixture
from tests.test_mproj_regression_suite import _evidence
from tools.mproj_unit_campaign_run import _aggregate_unit_result_cache, _cache_replay_reason


class MprojCacheReuseTests(unittest.TestCase):
    def test_replay_uses_hit_provenance_and_preserves_legacy_fallback(self) -> None:
        base = {"hits": 3, "misses": 1, "writes": 1, "rejected_entries": 0}
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            path = root / "shard-00" / "unit-cache-summary.json"
            for fields, reason in (
                ({"compatibility_hits": 0, "artifact_rebind_hits": 0}, None),
                ({"compatibility_hits": 0, "artifact_rebind_hits": 0, "recovery_hits": 3}, None),
                ({"compatibility_hits": 1, "artifact_rebind_hits": 0}, "historical_compatibility"),
                ({"compatibility_hits": 0, "artifact_rebind_hits": 1}, "historical_artifact_rebind"),
                ({"compatibility_hits": 0}, "unclassified_legacy_hits"),
                ({"compatibility_hits": 0, "recovery_hits": 3}, "unclassified_legacy_hits"),
                ({}, "unclassified_legacy_hits"),
            ):
                with self.subTest(reason=reason):
                    write_json(path, {**base, **fields})
                    original = path.read_bytes()
                    summary = _aggregate_unit_result_cache(phase_root=root, shard_count=1)
                    self.assertEqual(_cache_replay_reason(summary), reason)
                    self.assertEqual(path.read_bytes(), original)
            self.assertEqual(_cache_replay_reason(base), "unclassified_legacy_hits")
            self.assertIsNone(_cache_replay_reason({}))
            for invalid in (True, -1, 4, "0"):
                with self.subTest(invalid=invalid):
                    write_json(path, {**base, "compatibility_hits": invalid, "artifact_rebind_hits": 0})
                    with self.assertRaises(MprojCacheError):
                        _aggregate_unit_result_cache(phase_root=root, shard_count=1)

    def _preflight(self, root: Path, *, warm: bool, fail_fresh: bool = False):
        config_path, runs = _fixture(root)
        config = load_integration_config(config_path)
        unit = MprojVerificationUnit.from_record(next(read_jsonl(config.artifact_path("baseline_units"))))
        run = runs / "preflight"
        attempt = run / "attempt"
        (attempt / "static").mkdir(parents=True)
        plans = [{
            "unit_id": unit.unit_id, "plan_id": "2" * 64,
            "source_guest_pcs": [hex(item.guest_pc) for item in unit.source_instructions],
        }]
        roles = {
            "cohort.units": run / "units.jsonl.gz",
            "cohort.anchors": run / "anchors.jsonl.gz",
            "static.execution_plans": run / "plans.jsonl",
            "static.cache_report": run / "cache-report.json",
            "audit.state_delta": run / "state-delta.json",
        }
        write_gzip_jsonl(roles["cohort.units"], [unit.as_record()])
        write_gzip_jsonl(roles["cohort.anchors"], [])
        write_jsonl(roles["static.execution_plans"], plans)
        write_json(roles["static.cache_report"], {})
        audit = {"status": "passed", "decision": "READY"}
        write_json(roles["audit.state_delta"], {**audit, "report_id": stable_digest(audit)})
        catalog = ArtifactCatalog("state-delta", tuple(
            artifact_reference(run_root=run, role=role, path=path)
            for role, path in sorted(roles.items())
        ))
        adapter = adapter_for(config, "semantic-preflight")
        calls = []

        def launch(argv, **_kwargs):
            output = Path(argv[argv.index("--output") + 1])
            cache_mode = (
                "write-only"
                if "--unit-result-cache-write-only" in argv
                else "disabled"
                if "--disable-unit-result-cache" in argv
                else "enabled"
            )
            fresh = cache_mode != "enabled"
            calls.append((output.name, cache_mode))
            if cache_mode == "disabled":
                self.assertNotIn("--unit-result-cache", argv)
            else:
                self.assertEqual(
                    Path(argv[argv.index("--unit-result-cache") + 1]),
                    config.artifact_path("unit_result_cache"),
                )
            merged = output / "forward" / "merged"
            evidence = [] if fresh and fail_fresh else [_evidence(unit, campaign_id="1" * 64).as_record()]
            write_jsonl(merged / "evidence.jsonl", evidence)
            write_jsonl(merged / "errors.jsonl", [])
            write_json(output / "campaign-state.json", {
                "status": "passed_forward_gate" if "--stop-after-forward" in argv else "passed",
                "campaign_version": config.group("campaign")["expected_campaign_version"],
                "backend_id": config.group("campaign")["expected_backend_id"],
                "reverse_artifacts_byte_identical": True,
                "merged_artifacts_byte_identical": True,
                "unit_result_cache": {
                    "hits": 0 if fresh else 1,
                    "write_failures": 0,
                },
            })

        # Mock only the external execution boundary. The adapter still checks
        # canonical, identity-valid evidence and the exact 2-PC denominator.
        with (
            patch("armport.mproj_integration_stage_preflight.parse_mproj_cache"),
            patch("armport.mproj_integration_stage_preflight.MprojUnicornBoundaryRunner"),
            patch("armport.mproj_integration_stage_preflight.MprojDifferentialHarness"),
            patch("armport.mproj_integration_stage_preflight.MprojRuntimeStateContract"),
            patch("armport.mproj_integration_stage_preflight._accept_cached_unit_result"),
            patch("armport.mproj_integration_stage_preflight.build_directed_path_recipes", return_value=((), ())),
            patch("armport.mproj_integration_stage_preflight.preflight_mproj_directed_source_recipes_parallel", return_value={
                "status": "passed", "generated": 0, "executed": 0, "reached": 0, "reason_counts": {},
            }),
            patch("armport.mproj_integration_stage_preflight.MprojUnitResultCache.load",
                  return_value={"errors": [], "mutation_proof": {}} if warm else None),
            patch.object(adapter.launcher, "run", side_effect=launch),
            redirect_stdout(io.StringIO()),
        ):
            if fail_fresh:
                with self.assertRaisesRegex(IntegrationToolFailure, "SEMANTIC_PREFLIGHT_RESULT_FAILED"):
                    adapter.execute(StageContext(run, attempt, catalog), SimpleNamespace(emit=lambda _: None))
                self.assertEqual(
                    calls,
                    [("production-shape", "disabled" if warm else "write-only")],
                )
                failure = read_json(attempt / "semantic-repair" / "failed-gate.json")
                self.assertEqual((failure["promoted_exact_pcs"], failure["exact_pcs"]), (0, 2))
                return
            candidate = adapter.execute(StageContext(run, attempt, catalog), SimpleNamespace(emit=lambda _: None))
        self.assertEqual(candidate.gate.status, "passed")
        report = read_json(attempt / "static" / "semantic-preflight.json")
        self.assertEqual(report["repair_exact_pcs"], 2)
        self.assertEqual(report["affected_fresh_units"], 1)
        self.assertEqual(report["affected_cache_misses"], 0 if warm else 1)
        admission = report["subresults"]["physical_cache_admission"]
        self.assertEqual(admission["affected_exact_hits"], int(warm))
        self.assertEqual(admission["fresh_execution_policy"], "cache-reads-disabled")
        self.assertEqual(calls, [
            ("production-shape", "disabled" if warm else "write-only"),
            ("cached-order", "enabled"),
        ])
        self.assertIs(
            report["subresults"]["order_invariance"]
            ["cache_population_reused_fresh_production"],
            not warm,
        )

    def test_cold_and_warm_affected_preflight_keep_same_fresh_gate(self) -> None:
        for warm in (False, True):
            with self.subTest(warm=warm), TemporaryDirectory() as temporary:
                self._preflight(Path(temporary), warm=warm)

    def test_warm_cache_cannot_mask_failed_fresh_exact_pc_gate(self) -> None:
        with TemporaryDirectory() as temporary:
            self._preflight(Path(temporary), warm=True, fail_fresh=True)

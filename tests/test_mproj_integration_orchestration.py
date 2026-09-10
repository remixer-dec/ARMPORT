from __future__ import annotations

import io
import subprocess
import unittest
from contextlib import redirect_stdout
from dataclasses import fields, replace
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

from armport.io import (
    read_json,
    read_jsonl,
    sha256_file,
    stable_digest,
    write_gzip_jsonl,
    write_json,
    write_jsonl,
)
from armport.mproj_verification_ir import MprojVerificationUnit
from armport.mproj_bridge import MprojCacheError
from armport.mproj_campaign_evidence import bind_campaign_replay
from armport.mproj_emulator import unicorn_backend_manifest
from armport.mproj_unit_campaign import MPROJ_UNIT_CAMPAIGN_VERSION
from armport.mproj_unit_campaign import (
    preflight_mproj_directed_source_recipes,
    preflight_mproj_directed_source_recipes_parallel,
)
from armport.mproj_unit_prioritization import prioritize_mproj_verification_units
from armport.mproj_integration_artifacts import artifact_reference
from armport.mproj_integration_contracts import (
    ArtifactCatalog,
    GateResult,
    StageContext,
    StageDescription,
)
from armport.mproj_integration_stages import (
    IntegrationToolFailure,
    ProcessLauncher,
    StageCandidate,
    _select_canary_units,
    _semantic_preflight_equivalence,
    _unit_strata,
    adapter_for,
    authoritative_campaign_evidence,
)
from armport.mproj_unit_integration import (
    IntegrationConfigurationError,
    StaleIntegrationCheckpoint,
    UnsafeIntegrationPath,
    input_boundary_record,
    execute_integration_run,
    load_integration_config,
    validate_input_boundary,
    validate_output_path,
)
from tests.test_mproj_regression_suite import _evidence, _unit
from tools.mproj_unit_integrate import main
from tools.mproj_state_delta_audit import (
    _recovered_accesses,
    _state_contexts,
    _state_field_sets,
)


def _fixture(root: Path) -> tuple[Path, Path]:
    runs = root / "runs"
    runs.mkdir()
    source = root / "source.so"
    cache = root / "cache.bin"
    runtime = root / "runtime.so"
    for path in (source, cache, runtime):
        path.write_bytes(b"fixture")
    baseline_units = root / "baseline-units.jsonl.gz"
    accepted_units = root / "accepted-units.jsonl.gz"
    accepted_evidence = root / "accepted-evidence.jsonl.gz"
    unit = _unit(source_pcs=(0x1000, 0x1004))
    unit = MprojVerificationUnit.create(
        cache_sha256=sha256_file(cache),
        source_sha256=sha256_file(source),
        runtime_sha256=sha256_file(runtime),
        binding_profile_id=unit.binding_profile_id,
        owner_record_id=unit.owner_record_id,
        owner_fragment_index=unit.owner_fragment_index,
        cache_start=unit.cache_start,
        cache_end=unit.cache_end,
        source_instructions=unit.source_instructions,
        entry_cutpoints=unit.entry_cutpoints,
        paired_exits=unit.paired_exits,
        live_in=unit.live_in,
        normalized_effects=unit.normalized_effects,
        memory_accesses=unit.memory_accesses,
        required_path_outcome_ids=unit.required_path_outcome_ids,
        required_fault_ids=unit.required_fault_ids,
        required_state_obligations=unit.required_state_obligations,
        entry_dependency_unit_ids=unit.entry_dependency_unit_ids,
        dominance_proof=unit.dominance_proof,
        pairing_proof=unit.pairing_proof,
        opaque_dependencies=unit.opaque_dependencies,
    )
    write_gzip_jsonl(baseline_units, [unit.as_record()])
    write_gzip_jsonl(accepted_units, [])
    write_gzip_jsonl(accepted_evidence, [])
    from armport.mproj_coverage_scope import create_mproj_coverage_scope
    coverage_scope = root / "coverage-scope.json"
    eligible = [item.as_record() for item in unit.source_instructions]
    eligible.extend(
        {"guest_pc": 0x100000 + index * 4, "isa_state": "arm", "size": 4}
        for index in range(100 - len(eligible))
    )
    write_json(coverage_scope, create_mproj_coverage_scope(
        source_sha256=unit.source_sha256, library="fixture.so",
        library_key="fixture", instructions=eligible,
    ))
    priority = root / "baseline-priority.json"
    priority_body = {
        "schema_version": 1,
        "selected_units": 0,
        "selected_unit_ids_digest": stable_digest([]),
        "selections": [],
    }
    write_json(
        priority,
        {
            **priority_body,
            "priority_plan_id": stable_digest(priority_body),
        },
    )
    baseline_plans = root / "baseline-plans.jsonl"
    write_jsonl(baseline_plans, [])
    result_cache = root / "result-cache"
    result_cache.mkdir()
    delta_paths = []
    for name in ("delta-baseline", "delta-candidate"):
        path = root / name
        (path / "inputs" / "shard-00").mkdir(parents=True)
        (path / "forward" / "merged").mkdir(parents=True)
        (path / "forward" / "shard-00").mkdir(parents=True)
        write_gzip_jsonl(path / "inputs" / "shard-00" / "units.jsonl.gz", [])
        write_gzip_jsonl(
            path / "forward" / "shard-00" / "executions.jsonl.gz", []
        )
        write_json(path / "forward" / "merged" / "report.json", {})
        delta_paths.append(path)
    config = root / "integration.json"
    write_json(
        config,
        {
            "schema_version": 1,
            "campaign": {
                "family": "fixture",
                "runs_root": str(runs),
                "expected_campaign_version": MPROJ_UNIT_CAMPAIGN_VERSION,
                "expected_backend_id": unicorn_backend_manifest()["backend_id"],
            },
            "artifacts": {
                "source": str(source),
                "cache": str(cache),
                "runtime": str(runtime),
                "baseline_units": str(baseline_units),
                "baseline_priority_plan": str(priority),
                "regenerated_units": [],
                "anchor_candidates": [],
                "unit_result_cache": str(result_cache),
                "unit_result_cache_baseline_plans": str(baseline_plans),
            },
            "accepted_baseline": {
                "units": str(accepted_units),
                "evidence": str(accepted_evidence),
                "coverage_scope": str(coverage_scope),
                "library": "fixture.so",
                "library_key": "fixture",
                "denominator": 100,
                "expected_prior_exact_pcs": 0,
                "other_libraries": [],
            },
            "replacement_selectors": [],
            "static_gate": {
                "expected_units": 1,
                "expected_marginal_exact_pcs": 2,
                "expected_raw_exact_pcs": 2,
            },
            "state_delta": {
                "baseline": str(delta_paths[0]),
                "candidate": str(delta_paths[1]),
                "gate": 2,
                "target": 2,
                "required_decision": "READY",
            },
            "canary": {
                "required_strata": [],
                "shard_count": 1,
                "minimum_forward_percent": 100.0,
                "execution_artifact_mode": "identity",
            },
            "campaign_run": {
                "shard_count": 1,
                "minimum_forward_percent": 100.0,
                "execution_artifact_mode": "identity",
                "result_cache_policy": "compatible",
            },
            "orchestration": {
                "adapters": {
                    "plan": "mproj-plan-v1",
                    "freeze": "mproj-freeze-v1",
                    "prioritize": "mproj-prioritize-v1",
                    "static-plan": "mproj-static-plan-v1",
                    "semantic-preflight": "mproj-semantic-preflight-v3-audited",
                    "state-delta": "mproj-state-delta-v2-before-execution",
                    "canary-freeze": "mproj-canary-freeze-v2",
                    "canary-campaign": "mproj-campaign-v1",
                    "full-campaign": "mproj-campaign-v1",
                    "accept": "mproj-accept-v1",
                    "coverage": "mproj-coverage-v1",
                },
                "checkpoint_seconds": 30,
                "max_resource_attempts": 3,
                "resume_incomplete_attempts": True,
            },
            "resources": {
                "workers": "auto",
                "minimum_workers": 1,
                "maximum_workers": 2,
                "memory_reserve_bytes": 0,
                "memory_headroom_percent": 0,
            },
            "reporting": {
                "progress_seconds": 60,
                "reason_limit": 5,
                "console_format": "model",
            },
        },
    )
    return config, runs


class MprojIntegrationOrchestrationTests(unittest.TestCase):
    def test_fp_canary_strata_cover_distinct_execution_shapes(self) -> None:
        unit = _unit(source_pcs=(0x1000, 0x1004))

        def effect(mnemonic: str) -> dict[str, object]:
            if mnemonic == "vmrs":
                return {
                    "side": "arm32_source",
                    "mnemonic": "vmrs",
                    "register_reads": ["fpscr_nzcv"],
                    "register_writes": ["cpsr"],
                    "operands": [
                        {"type": "register", "name": "apsr_nzcv"},
                        {"type": "register", "name": "fpscr"},
                    ],
                }
            return {"side": "arm32_source", "mnemonic": mnemonic}

        linear = replace(
            unit,
            normalized_effects=(effect("vadd.f32"),),
            memory_accesses=(),
        )
        self.assertIn("fp_linear_f32", _unit_strata(linear))

        shaped = replace(
            unit,
            normalized_effects=tuple(
                effect(mnemonic)
                for mnemonic in (
                    "vadd.f64", "vcmpe.f32", "vcmpe.f32", "vmrs",
                    "vaddne.f32", "vldr", "vld1.8", "vmla.f32",
                )
            ),
            memory_accesses=(
                {"access_size": 4},
                {"access_size": 8},
                {"access_size": 16},
            ),
            required_fault_ids=("fault",),
            required_path_outcome_ids=("path",),
        )
        self.assertTrue(
            {
                "fp_f64",
                "fp_compare_branch",
                "fp_multi_compare",
                "fp_predicated",
                "fp_scalar_memory",
                "fp_scalar_fault",
                "neon_structure_one_d",
                "neon_structure_two_d",
                "fp_expanded_accumulate",
            }.issubset(_unit_strata(shaped))
        )

    def test_unchanged_coverage_snapshot_passes_semantic_preflight(self) -> None:
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            config_path, runs = _fixture(root)
            config = load_integration_config(config_path)
            unit = next(read_jsonl(config.artifact_path("baseline_units")))
            plan = {
                "unit_id": unit["unit_id"],
                "plan_id": "2" * 64,
                "source_guest_pcs": [
                    item["guest_pc"] for item in unit["source_instructions"]
                ],
            }
            write_jsonl(
                config.artifact_path("unit_result_cache_baseline_plans"), [plan]
            )

            run_root = runs / "semantic-preflight"
            run_root.mkdir()
            units_path = run_root / "units.jsonl.gz"
            anchors_path = run_root / "anchors.jsonl.gz"
            plans_path = run_root / "plans.jsonl"
            cache_report_path = run_root / "cache-report.json"
            state_delta_path = run_root / "state-delta-report.json"
            write_gzip_jsonl(units_path, [unit])
            write_gzip_jsonl(anchors_path, [])
            write_jsonl(plans_path, [plan])
            write_json(cache_report_path, {})
            state_delta = {"status": "passed", "decision": "READY"}
            write_json(
                state_delta_path,
                {**state_delta, "report_id": stable_digest(state_delta)},
            )
            input_catalog = ArtifactCatalog(
                "static-plan",
                tuple(
                    sorted(
                        (
                            artifact_reference(
                                run_root=run_root,
                                role="audit.state_delta",
                                path=state_delta_path,
                            ),
                            artifact_reference(
                                run_root=run_root,
                                role="cohort.anchors",
                                path=anchors_path,
                            ),
                            artifact_reference(
                                run_root=run_root,
                                role="cohort.units",
                                path=units_path,
                            ),
                            artifact_reference(
                                run_root=run_root,
                                role="static.cache_report",
                                path=cache_report_path,
                            ),
                            artifact_reference(
                                run_root=run_root,
                                role="static.execution_plans",
                                path=plans_path,
                            ),
                        ),
                        key=lambda artifact: artifact.role,
                    )
                ),
            )
            attempt_root = run_root / "attempt"
            (attempt_root / "static").mkdir(parents=True)
            progress = []
            with (
                patch("armport.mproj_integration_stage_preflight.MprojUnitResultCache.load",
                      return_value={"errors": [], "mutation_proof": {}}),
                patch("armport.mproj_integration_stage_preflight.parse_mproj_cache"),
                patch("armport.mproj_integration_stage_preflight.MprojUnicornBoundaryRunner"),
                patch("armport.mproj_integration_stage_preflight.MprojDifferentialHarness"),
                patch("armport.mproj_integration_stage_preflight.MprojRuntimeStateContract"),
                patch("armport.mproj_integration_stage_preflight._accept_cached_unit_result"),
            ):
                candidate = adapter_for(config, "semantic-preflight").execute(
                    StageContext(run_root, attempt_root, input_catalog),
                    SimpleNamespace(emit=progress.append),
                )
            self.assertEqual(candidate.gate.status, "passed")
            cache_progress = [
                event for event in progress
                if event.get("stage") == "semantic-preflight.cache-scan"
            ]
            self.assertEqual(cache_progress[-1]["items_completed"], 1)
            self.assertEqual(cache_progress[-1]["items_total"], 1)
            self.assertEqual(cache_progress[-1]["active_workers"], 0)
            self.assertEqual(cache_progress[-1]["cache_hits"], 1)
            output_catalog = ArtifactCatalog(
                "semantic-preflight", candidate.artifacts
            )
            report = read_json(
                run_root
                / output_catalog.artifact("static.semantic_preflight").relative_path
            )
            self.assertEqual(report["affected_units"], 0)
            self.assertEqual(
                report["subresults"]["semantic_impact"]["status"], "passed"
            )
            self.assertIs(
                report["subresults"]["order_invariance"]["cache_warm_reused"],
                True,
            )

    def test_qualification_priority_retains_fully_covered_units(self) -> None:
        unit = _unit(source_pcs=(0x1000, 0x1004))
        default = prioritize_mproj_verification_units(
            units=(unit,),
            covered_source_instructions=unit.source_instructions,
        )
        qualification = prioritize_mproj_verification_units(
            units=(unit,),
            covered_source_instructions=unit.source_instructions,
            include_zero_marginal=True,
        )
        self.assertEqual(default["selected_units"], 0)
        self.assertEqual(qualification["selected_units"], 1)
        self.assertEqual(qualification["cumulative_marginal_unique_pcs"], 0)
        self.assertIs(qualification["include_zero_marginal_units"], True)

    def test_zero_marginal_requires_explicit_qualification_purpose(self) -> None:
        with TemporaryDirectory() as temporary:
            config_path, _runs = _fixture(Path(temporary))
            value = read_json(config_path)
            value["static_gate"]["expected_marginal_exact_pcs"] = 0
            write_json(config_path, value)
            with self.assertRaisesRegex(
                IntegrationConfigurationError,
                "must declare qualification purpose",
            ):
                load_integration_config(config_path)
            value["campaign"]["purpose"] = "qualification"
            write_json(config_path, value)
            load_integration_config(config_path)

    def test_state_delta_identity_records_are_no_delta_only(self) -> None:
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            shard = root / "forward" / "shard-00"
            shard.mkdir(parents=True)
            executions = shard / "executions.jsonl.gz"
            write_gzip_jsonl(executions, [{"execution_id": "opaque"}])
            self.assertEqual(_state_contexts(root), {})
            self.assertEqual(_state_field_sets(root), {})
            write_gzip_jsonl(executions, [{"case": {"initial_state": None}}])
            with self.assertRaisesRegex(
                MprojCacheError, "malformed concrete execution state"
            ):
                _state_contexts(root)

    def test_state_delta_audits_persisted_source_access_equations(self) -> None:
        equation = {
            "coefficients": {},
            "constant": 0,
            "load_coefficients": {"0": 1},
            "load_value_model": "per-load-ssa-v1",
        }
        access = {
            "source_effect_id": "a" * 64,
            "source_address": {"base": "r0", "displacement": 0},
            "source_entry_address_equation": equation,
        }
        unit = SimpleNamespace(memory_accesses=(access,), normalized_effects=())
        with patch(
            "tools.mproj_state_delta_audit.source_entry_address_equation",
            side_effect=AssertionError("persisted equation must not be recovered"),
        ):
            recovered = _recovered_accesses(unit)
        self.assertEqual(recovered, (access,))
        self.assertIsNot(recovered[0], access)

    def test_semantic_shape_and_order_equivalence_fail_closed(self) -> None:
        pc = (0x1000, "arm", 4)
        direct = {
            "complete": True,
            "promoted_ids": frozenset({"affected"}),
            "promoted_pcs": frozenset({pc}),
        }
        production = {
            **direct,
            "state": {"merged_artifacts_byte_identical": True},
            "evidence_bytes": b"fresh-evidence",
        }
        warm = {"complete": True, "evidence_bytes": b"fresh-evidence"}
        cached = {
            "complete": True,
            "gate": {"units": 1},
            "state": {
                "status": "passed_forward_gate",
                "unit_result_cache": {"hits": 1},
            },
            "evidence_bytes": b"fresh-evidence",
        }
        self.assertEqual(
            _semantic_preflight_equivalence(
                direct=direct,
                production=production,
                warm=warm,
                cached=cached,
                affected_ids={"affected"},
                affected_pcs={pc},
            ),
            (True, True, 1),
        )
        shape, order, _hits = _semantic_preflight_equivalence(
            direct=direct,
            production={**production, "promoted_pcs": frozenset()},
            warm=warm,
            cached={**cached, "evidence_bytes": b"stale-evidence"},
            affected_ids={"affected"},
            affected_pcs={pc},
        )
        self.assertFalse(shape)
        self.assertFalse(order)

    def test_whole_cohort_qualification_builds_bounded_canary_with_controls(self) -> None:
        strata = (
            "integer_flags",
            "memory",
            "pc_relative_data",
            "control_flow",
            "fault",
            "anchored_runtime",
        )
        units = tuple(
            _unit(source_pcs=(0x1000 + ordinal * 8, 0x1004 + ordinal * 8))
            for ordinal in range(30)
        )
        shapes = {unit.unit_id: set() for unit in units}
        for ordinal, stratum in enumerate(strata):
            shapes[units[ordinal * 2].unit_id].add(stratum)
            shapes[units[ordinal * 2 + 1].unit_id].add(stratum)
        repaired = {unit.unit_id for unit in units[20:23]}
        affected = tuple(
            {"unit_id": unit.unit_id, "features": sorted(shapes[unit.unit_id])}
            for unit in units
        )
        with patch(
            "armport.mproj_integration_stage_canary._unit_strata",
            side_effect=lambda unit: shapes[unit.unit_id],
        ):
            selection = _select_canary_units(
                units=units,
                affected_records=affected,
                canary={"required_strata": list(strata), "unit_ids": list(repaired)},
                replacement_ids=set(),
                accepted_promoted_ids={unit.unit_id for unit in units},
                qualification=True,
            )
        self.assertFalse(selection.missing_required_strata)
        self.assertFalse(selection.missing_control_strata)
        self.assertEqual(len(selection.affected_representative_ids), len(strata))
        self.assertEqual(len(selection.control_ids), len(strata))
        self.assertTrue(repaired.issubset(selection.unit_ids))
        self.assertLess(len(selection.unit_ids), len(units))

    def test_canary_construction_reports_missing_shape_and_control(self) -> None:
        unit = _unit(source_pcs=(0x1000, 0x1004))
        with patch(
            "armport.mproj_integration_stage_canary._unit_strata",
            return_value={"memory"},
        ):
            selection = _select_canary_units(
                units=(unit,),
                affected_records=(
                    {"unit_id": unit.unit_id, "features": ["memory"]},
                ),
                canary={"required_strata": ["fault"]},
                replacement_ids=set(),
                accepted_promoted_ids={unit.unit_id},
                qualification=True,
            )
        self.assertEqual(selection.missing_required_strata, ("fault",))
        self.assertEqual(selection.missing_control_strata, ("memory",))

    def test_canary_freeze_success_satisfies_gate_metric_contract(self) -> None:
        with TemporaryDirectory() as temporary:
            config_path, runs = _fixture(Path(temporary))
            config = load_integration_config(config_path)
            run_root = runs / "canary-freeze"
            run_root.mkdir()
            unit = next(read_jsonl(config.artifact_path("baseline_units")))

            units_path = run_root / "units.jsonl.gz"
            anchors_path = run_root / "anchors.jsonl.gz"
            affected_path = run_root / "affected.jsonl"
            audit_path = run_root / "audit.json"
            write_gzip_jsonl(units_path, [unit])
            write_gzip_jsonl(anchors_path, [])
            write_jsonl(
                affected_path,
                [{"unit_id": unit["unit_id"], "features": []}],
            )
            write_json(audit_path, {"decision": "READY"})
            artifacts = tuple(
                sorted(
                    (
                        artifact_reference(
                            run_root=run_root,
                            role="audit.state_delta",
                            path=audit_path,
                        ),
                        artifact_reference(
                            run_root=run_root,
                            role="cohort.anchors",
                            path=anchors_path,
                        ),
                        artifact_reference(
                            run_root=run_root,
                            role="cohort.units",
                            path=units_path,
                        ),
                        artifact_reference(
                            run_root=run_root,
                            role="static.affected_units",
                            path=affected_path,
                        ),
                    ),
                    key=lambda artifact: artifact.role,
                )
            )
            input_catalog = ArtifactCatalog("state-delta", artifacts)
            attempt_root = run_root / "attempt"
            attempt_root.mkdir()
            adapter = adapter_for(config, "canary-freeze")
            candidate = adapter.execute(
                StageContext(run_root, attempt_root, input_catalog),
                SimpleNamespace(emit=lambda _event: None),
            )
            output_catalog = ArtifactCatalog(
                "canary-freeze", candidate.artifacts
            )

            gate = adapter.validate_result(candidate, output_catalog)
            self.assertEqual(
                [metric.name for metric in gate.metrics],
                ["controls", "marginal_pcs", "raw_pcs", "strata", "units"],
            )
            self.assertEqual(gate.status, "passed")

    def test_source_directed_preflight_requires_named_edge(self) -> None:
        unit = _unit(source_pcs=(0x1000, 0x1004))
        outcome = "x" * 64

        class Dispatcher:
            fragment_keys = ()

            @staticmethod
            def require(_key):
                return object()

        class Runner:
            dispatcher = Dispatcher()
            directed_writable_elf_ranges = ()
            directed_immutable_elf_regions = ()

            def __init__(self, observed: bool) -> None:
                self.observed = observed

            def reset_unit_execution_state(self) -> None:
                pass

            def corrected_source_effects(self, _unit):
                return ()

            def run_arm(self, **_arguments):
                trace = [{"outcome_id": outcome}] if self.observed else []
                return SimpleNamespace(branch_trace=trace)

        directed = SimpleNamespace(
            target_outcome_id=outcome,
            branch_guest_pc=0x1000,
            desired_outcome="taken",
            derivation="fixture_exact_predicate",
            gpr_overrides=(),
        )
        patches = (
            patch(
                "armport.mproj_unit_preflight.generate_mproj_state_recipes",
                return_value=(SimpleNamespace(family="scalar:lane"),),
            ),
            patch(
                "armport.mproj_unit_preflight.build_directed_path_recipes",
                return_value=((directed,), ()),
            ),
            patch(
                "armport.mproj_unit_preflight._materialize_unit_campaign_state",
                return_value=object(),
            ),
            patch(
                "armport.mproj_unit_preflight._materialize_directed_path_state",
                return_value=object(),
            ),
        )
        with patches[0], patches[1], patches[2], patches[3]:
            progress = []
            passed = preflight_mproj_directed_source_recipes(
                runner=Runner(True), units=(unit,), anchors=(), master_seed=1,
                progress_callback=lambda *values: progress.append(values),
            )
            missed = preflight_mproj_directed_source_recipes(
                runner=Runner(False), units=(unit,), anchors=(), master_seed=1
            )
        self.assertEqual(passed["status"], "passed")
        self.assertEqual(passed["reached"], 1)
        self.assertEqual(progress[0], (0, 1, 0, 0))
        self.assertEqual(progress[-1], (1, 1, 1, 0))
        self.assertEqual(missed["status"], "blocked")
        self.assertEqual(
            missed["reason_counts"], {"DIRECTED_SOURCE_EDGE_NOT_REACHED": 1}
        )
        self.assertEqual(
            missed["failure_samples"],
            [{
                "owner_fragment_index": unit.owner_fragment_index,
                "guest_pc": "0x1000",
                "desired_outcome": "taken",
                "derivation": "fixture_exact_predicate",
                "reason_code": "DIRECTED_SOURCE_EDGE_NOT_REACHED",
                "observed": [],
            }],
        )

    def test_source_preflight_uses_owner_index_and_rejects_missing_owner(self) -> None:
        base_unit = _unit(source_pcs=(0x1000, 0x1004))
        anchor = SimpleNamespace(anchor_id="f" * 64)
        entries = tuple(
            type(entry).create(**{
                **{
                    field.name: getattr(entry, field.name)
                    for field in fields(entry) if field.name != "cutpoint_id"
                },
                "entry_anchor_id": anchor.anchor_id,
            })
            for entry in base_unit.entry_cutpoints
        )
        unit = MprojVerificationUnit.create(**{
            **{
                field.name: getattr(base_unit, field.name)
                for field in fields(base_unit) if field.name != "unit_id"
            },
            "entry_cutpoints": entries,
        })
        outcome = "x" * 64
        target = object()
        directed = SimpleNamespace(
            target_outcome_id=outcome, gpr_overrides=(),
        )

        class Dispatcher:
            @property
            def fragment_keys(self):
                raise AssertionError("preflight must not rescan owner targets")

        class Runner:
            dispatcher = Dispatcher()
            directed_writable_elf_ranges = ()
            directed_immutable_elf_regions = ()

            def __init__(self, targets):
                self._fragment_owner_targets = targets
                self.executions = []

            def reset_unit_execution_state(self):
                pass

            def corrected_source_effects(self, _unit):
                return ()

            def run_arm(self, **arguments):
                self.executions.append(arguments)
                return SimpleNamespace(branch_trace=[{"outcome_id": outcome}])

        with (
            patch("armport.mproj_unit_preflight.generate_mproj_state_recipes",
                  return_value=(SimpleNamespace(family="scalar:lane"),)),
            patch("armport.mproj_unit_preflight.build_directed_path_recipes",
                  return_value=((directed,), ())),
            patch("armport.mproj_unit_preflight._materialize_unit_campaign_state",
                  return_value=object()),
            patch("armport.mproj_unit_preflight._materialize_directed_path_state",
                  return_value=object()),
        ):
            for targets, expected in (
                ({unit.owner_fragment_index: target}, "passed"),
                ({unit.owner_fragment_index + 1: target}, "blocked"),
            ):
                with self.subTest(expected=expected):
                    runner = Runner(targets)
                    result = preflight_mproj_directed_source_recipes(
                        runner=runner, units=(unit,), anchors=(anchor,), master_seed=1,
                    )
                    self.assertEqual(result["status"], expected)
                    if expected == "passed":
                        self.assertEqual(result["reached"], 1)
                        self.assertIs(runner.executions[0]["target"], target)
                        self.assertIs(runner.executions[0]["entry_anchor"], anchor)
                    else:
                        self.assertEqual(result["reason_counts"], {"OWNER_TARGET_MISSING": 1})
                        self.assertEqual(runner.executions, [])

    def test_parallel_source_preflight_merges_in_stable_unit_order(self) -> None:
        units = (
            _unit(source_pcs=(0x1000, 0x1004)),
            _unit(source_pcs=(0x2000, 0x2004)),
        )

        class Runner:
            directed_writable_elf_ranges = ()
            directed_immutable_elf_regions = ()
            source_path = Path("/fixture/source.so")
            runtime_sha256 = "a" * 64

            @staticmethod
            def corrected_source_effects(_unit):
                return ()

        class Future:
            def __init__(self, value):
                self.value = value

            def result(self):
                return self.value

        submitted = []

        class Executor:
            def __init__(self, **_arguments):
                pass

            def __enter__(self):
                return self

            def __exit__(self, *_arguments):
                return False

            @staticmethod
            def submit(function, *arguments):
                submitted.append(arguments[0])
                return Future(function(*arguments))

        def build(*, source_instructions, **_arguments):
            count = 1 if source_instructions[0].guest_pc == 0x1000 else 2
            return tuple(object() for _ in range(count)), ()

        def execute(ordinal, _unit):
            if ordinal == 0:
                return ordinal, {
                    "generated": 1,
                    "executed": 1,
                    "reached": 1,
                    "reason_counts": {"MPROJ_EXIT_AUTOMATON": 1},
                    "failure_samples": [{"guest_pc": "0x1000"}],
                    "status": "blocked",
                }
            return ordinal, {
                "generated": 2,
                "executed": 1,
                "reached": 0,
                "reason_counts": {"DIRECTED_SOURCE_EDGE_NOT_REACHED": 1},
                "failure_samples": [{"guest_pc": "0x2000"}],
                "status": "blocked",
            }

        progress = []
        with (
            patch(
                "armport.mproj_unit_preflight.build_directed_path_recipes",
                side_effect=build,
            ),
            patch(
                "armport.mproj_unit_preflight.ProcessPoolExecutor",
                Executor,
            ),
            patch(
                "armport.mproj_unit_preflight.as_completed",
                side_effect=lambda futures: sorted(
                    futures, key=lambda future: future.value[0], reverse=True
                ),
            ),
            patch(
                "armport.mproj_unit_preflight._run_directed_preflight_worker",
                side_effect=execute,
            ),
        ):
            result = preflight_mproj_directed_source_recipes_parallel(
                runner=Runner(),
                cache_path=Path("/fixture/cache"),
                units=units,
                anchors=(),
                master_seed=1,
                workers=2,
                progress_callback=lambda *values: progress.append(values),
            )
        self.assertEqual(result["generated"], 3)
        self.assertEqual(submitted, [1, 0])
        self.assertEqual(result["executed"], 2)
        self.assertEqual(result["reached"], 1)
        self.assertEqual(
            result["reason_counts"],
            {
                "DIRECTED_SOURCE_EDGE_NOT_REACHED": 1,
                "MPROJ_EXIT_AUTOMATON": 1,
            },
        )
        self.assertEqual(
            [item["guest_pc"] for item in result["failure_samples"]],
            ["0x1000", "0x2000"],
        )
        self.assertEqual(progress[-1][:3], (3, 3, 1))

    def test_full_run_resumes_first_stage_infrastructure_interruption(self) -> None:
        with TemporaryDirectory() as temporary:
            config_path, runs = _fixture(Path(temporary))
            config = load_integration_config(config_path)
            output = runs / "resumable"
            interrupted = True

            class FakeAdapter:
                def __init__(self, stage: str) -> None:
                    self.stage = stage
                    self.adapter_id = str(
                        config.group("orchestration")["adapters"][stage]
                    )

                def describe(self, _values):
                    roles = ("cohort.input_manifest",) if self.stage == "freeze" else ()
                    return StageDescription(
                        name=self.stage,
                        adapter_id=self.adapter_id,
                        required_artifact_roles=(),
                        produced_artifact_roles=roles,
                        resource_class="small",
                        retry_class="infrastructure",
                    )

                def validate_inputs(self, _catalog):
                    return GateResult("passed", "CONTINUE", ())

                def execute(self, context, _event_sink):
                    nonlocal interrupted
                    if self.stage == "freeze" and interrupted:
                        interrupted = False
                        raise IntegrationToolFailure(
                            "INFRASTRUCTURE_INTERRUPTED", 75
                        )
                    if self.stage == "canary-campaign":
                        for phase in ("campaign.forward", "campaign.reverse"):
                            _event_sink.emit({
                                "kind": "progress", "stage": phase,
                                "items_completed": 0, "items_total": 2,
                                "work_completed": 0, "work_total": 4,
                                "active_workers": 1, "effective_cores": 2,
                                "retries": 0,
                            })
                            live = read_json(context.run_root / "integration-state.json")
                            self_outer.assertEqual(live["stage"], "canary-campaign")
                            self_outer.assertEqual(live["phase"], phase)
                    artifacts = ()
                    if self.stage == "freeze":
                        manifest = context.run_root / "input-manifest.json"
                        write_json(manifest, input_boundary_record(config))
                        artifacts = (
                            artifact_reference(
                                run_root=context.run_root,
                                role="cohort.input_manifest",
                                path=manifest,
                            ),
                        )
                    gate = GateResult(
                        "passed",
                        "CONTINUE",
                        (),
                        result_artifact_roles=tuple(
                            item.role for item in artifacts
                        ),
                    )
                    return StageCandidate(gate, artifacts)

                def validate_result(self, candidate, _catalog):
                    return candidate.gate

            def fake_adapter(_config, stage, **_kwargs):
                return FakeAdapter(stage)

            self_outer = self
            with patch(
                "armport.mproj_integration_stages.adapter_for",
                side_effect=fake_adapter,
            ):
                with self.assertRaises(IntegrationToolFailure):
                    execute_integration_run(
                        config, output=output, through="campaign"
                    )
                self.assertTrue(output.is_dir())
                interrupted_state = read_json(
                    output / "integration-state.json"
                )
                self.assertEqual(interrupted_state["status"], "running")
                self.assertEqual(interrupted_state["infrastructure_retries"], 1)
                result = execute_integration_run(
                    config, output=output, through="campaign"
                )
            self.assertEqual(result.stage, "full-campaign")
            final_state = read_json(output / "integration-state.json")
            self.assertEqual(final_state["status"], "passed")
            self.assertEqual(final_state["stage"], "full-campaign")

    def test_stage_exception_resumes_from_last_passed_boundary(self) -> None:
        with TemporaryDirectory() as temporary:
            config_path, runs = _fixture(Path(temporary))
            config = load_integration_config(config_path)
            output = runs / "stage-repair"
            broken = True
            executed: list[str] = []

            class FakeAdapter:
                def __init__(self, stage: str) -> None:
                    self.stage = stage
                    self.adapter_id = str(
                        config.group("orchestration")["adapters"][stage]
                    )

                def describe(self, _values):
                    roles = (
                        ("cohort.input_manifest",)
                        if self.stage == "freeze"
                        else ()
                    )
                    return StageDescription(
                        name=self.stage,
                        adapter_id=self.adapter_id,
                        required_artifact_roles=(),
                        produced_artifact_roles=roles,
                        resource_class="small",
                        retry_class="never",
                    )

                def validate_inputs(self, _catalog):
                    return GateResult("passed", "CONTINUE", ())

                def execute(self, context, _event_sink):
                    executed.append(self.stage)
                    if self.stage == "prioritize" and broken:
                        raise RuntimeError("repairable adapter defect")
                    artifacts = ()
                    if self.stage == "freeze":
                        manifest = context.run_root / "input-manifest.json"
                        write_json(manifest, input_boundary_record(config))
                        artifacts = (
                            artifact_reference(
                                run_root=context.run_root,
                                role="cohort.input_manifest",
                                path=manifest,
                            ),
                        )
                    return StageCandidate(
                        GateResult(
                            "passed",
                            "CONTINUE",
                            (),
                            result_artifact_roles=tuple(
                                item.role for item in artifacts
                            ),
                        ),
                        artifacts,
                    )

                def validate_result(self, candidate, _catalog):
                    return candidate.gate

            def fake_adapter(_config, stage, **_kwargs):
                return FakeAdapter(stage)

            with patch(
                "armport.mproj_integration_stages.adapter_for",
                side_effect=fake_adapter,
            ):
                with self.assertRaises(RuntimeError):
                    execute_integration_run(
                        config, output=output, through="canary"
                    )
                broken = False
                result = execute_integration_run(
                    config, output=output, through="canary"
                )

            self.assertEqual(result.stage, "canary-campaign")
            self.assertEqual(executed.count("freeze"), 1)
            self.assertEqual(executed.count("prioritize"), 2)

    def test_protected_acceptance_uses_fresh_replay_and_preserves_prior(self) -> None:
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            config_path, _runs = _fixture(root)
            config = load_integration_config(config_path)
            campaign = root / "campaign"
            replay = campaign / "forward-replay" / "merged"
            forward = campaign / "forward" / "merged"
            reverse = campaign / "reverse" / "merged"
            replay.mkdir(parents=True)
            forward.mkdir(parents=True)
            reverse.mkdir(parents=True)
            unit = tuple(
                MprojVerificationUnit.from_record(record)
                for record in read_jsonl(
                    config.artifact_path("baseline_units")
                )
            )[0]
            prior_evidence_item = _evidence(unit, campaign_id="6" * 64)
            plain_prior_evidence = root / "accepted-evidence.jsonl"
            write_gzip_jsonl(
                config.accepted_path("units"), [unit.as_record()]
            )
            write_jsonl(
                plain_prior_evidence,
                [prior_evidence_item.as_record()],
            )
            config_values = read_json(config_path)
            config_values["campaign"]["purpose"] = "qualification"
            config_values["accepted_baseline"]["evidence"] = str(
                plain_prior_evidence
            )
            config_values["accepted_baseline"]["expected_prior_exact_pcs"] = 2
            config_values["static_gate"]["expected_marginal_exact_pcs"] = 0
            write_json(config_path, config_values)
            config = load_integration_config(config_path)
            evidence = _evidence(unit, campaign_id="7" * 64)
            cohort = campaign / "cohort-units.jsonl.gz"
            write_gzip_jsonl(cohort, [unit.as_record()])
            write_jsonl(replay / "evidence.jsonl", [evidence.as_record()])
            write_jsonl(reverse / "evidence.jsonl", [evidence.as_record()])
            write_jsonl(forward / "evidence.jsonl", [])
            state_path = campaign / "campaign-state.json"
            state = bind_campaign_replay(
                {
                    "status": "passed",
                    "authoritative_forward_phase": "forward-replay",
                    "fresh_replay_required": True,
                    "fresh_replay_completed": True,
                    "reverse_artifacts_byte_identical": True,
                    "merged_artifacts_byte_identical": True,
                    "units": 1,
                    "promoted_units": 1,
                    "exact_pcs": 2,
                    "promoted_exact_pcs": 2,
                    "forward_percent": 100.0,
                    "minimum_forward_percent": 100.0,
                },
                source=config.artifact_path("source"),
                units=cohort,
                evidence=replay / "evidence.jsonl",
            )
            write_json(
                state_path,
                state,
            )
            catalog = ArtifactCatalog(
                stage="full-campaign",
                artifacts=tuple(
                    sorted(
                        (
                            artifact_reference(
                                run_root=campaign,
                                role="campaign.evidence",
                                path=replay / "evidence.jsonl",
                            ),
                            artifact_reference(
                                run_root=campaign,
                                role="campaign.state",
                                path=state_path,
                            ),
                            artifact_reference(
                                run_root=campaign,
                                role="cohort.units",
                                path=cohort,
                            ),
                        ),
                        key=lambda item: item.role,
                    )
                ),
            )
            prior_units = config.accepted_path("units")
            prior_evidence = config.accepted_path("evidence")
            prior_bytes = (prior_units.read_bytes(), prior_evidence.read_bytes())
            accepted_root = root / "accepted-output"
            accept = adapter_for(config, "accept")
            candidate = accept.execute(
                StageContext(
                    run_root=accepted_root,
                    attempt_root=root / "accept-operation",
                    input_catalog=catalog,
                    input_root=campaign,
                    invocation={
                        "campaign_state_id": "state-binding",
                        "campaign_receipt_id": "receipt-binding",
                    },
                ),
                None,
            )
            accepted_catalog = ArtifactCatalog(
                stage="accept", artifacts=candidate.artifacts
            )
            self.assertEqual(
                accept.validate_result(candidate, accepted_catalog).status,
                "passed",
            )
            self.assertEqual(
                (prior_units.read_bytes(), prior_evidence.read_bytes()),
                prior_bytes,
            )
            self.assertEqual(
                sum(
                    1
                    for _ in read_jsonl(
                        accepted_root / "accepted-evidence.jsonl.gz"
                    )
                ),
                1,
            )
            accepted_evidence = next(
                read_jsonl(accepted_root / "accepted-evidence.jsonl.gz")
            )
            self.assertEqual(
                accepted_evidence["evidence_id"],
                prior_evidence_item.evidence_id,
            )
            coverage = adapter_for(config, "coverage")
            coverage_candidate = coverage.execute(
                StageContext(
                    run_root=accepted_root,
                    attempt_root=root / "coverage-operation",
                    input_catalog=accepted_catalog,
                ),
                None,
            )
            self.assertEqual(coverage_candidate.gate.status, "passed")

    def test_infrastructure_retry_exhaustion_is_durable_and_terminal(self) -> None:
        with TemporaryDirectory() as temporary:
            config_path, runs = _fixture(Path(temporary))
            values = read_json(config_path)
            values["orchestration"]["max_resource_attempts"] = 2
            write_json(config_path, values)
            config = load_integration_config(config_path)
            output = runs / "exhausted"

            class InterruptedAdapter:
                adapter_id = "mproj-freeze-v1"

                @staticmethod
                def describe(_values):
                    return StageDescription(
                        name="freeze",
                        adapter_id="mproj-freeze-v1",
                        required_artifact_roles=(),
                        produced_artifact_roles=(),
                        resource_class="small",
                        retry_class="infrastructure",
                    )

                @staticmethod
                def validate_inputs(_catalog):
                    return GateResult("passed", "CONTINUE", ())

                @staticmethod
                def execute(_context, _event_sink):
                    raise IntegrationToolFailure(
                        "INFRASTRUCTURE_INTERRUPTED", 75
                    )

            with patch(
                "armport.mproj_integration_stages.adapter_for",
                return_value=InterruptedAdapter(),
            ):
                for _attempt in range(2):
                    with self.assertRaises(IntegrationToolFailure):
                        execute_integration_run(
                            config, output=output, through="campaign"
                        )
            state = read_json(output / "integration-state.json")
            self.assertEqual(state["status"], "failed")
            self.assertEqual(state["infrastructure_retries"], 2)
            self.assertEqual(
                state["reasons"], {"INFRASTRUCTURE_RETRY_EXHAUSTED": 1}
            )
            with self.assertRaises(StaleIntegrationCheckpoint):
                execute_integration_run(
                    config, output=output, through="campaign"
                )

    def test_plan_is_successful_and_performs_zero_writes(self) -> None:
        with TemporaryDirectory() as temporary:
            config, runs = _fixture(Path(temporary))
            before = tuple(runs.iterdir())
            output = io.StringIO()
            with redirect_stdout(output):
                code = main([str(config)])
            self.assertEqual(code, 0)
            self.assertEqual(tuple(runs.iterdir()), before)
            self.assertIn("decision=READY_TO_RUN", output.getvalue())
            self.assertNotIn("sha", output.getvalue().lower())

    def test_plan_accepts_absent_result_cache_without_creating_it(self) -> None:
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            config_path, _runs = _fixture(root)
            missing_cache = root / "fresh-result-cache"
            values = read_json(config_path)
            values["artifacts"]["unit_result_cache"] = str(missing_cache)
            write_json(config_path, values)

            output = io.StringIO()
            with redirect_stdout(output):
                code = main([str(config_path)])

            self.assertEqual(code, 0)
            self.assertFalse(missing_cache.exists())
            self.assertIn("decision=READY_TO_RUN", output.getvalue())

    def test_run_materializes_absent_result_cache_under_locks(self) -> None:
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            config_path, runs = _fixture(root)
            missing_cache = root / "fresh-result-cache"
            values = read_json(config_path)
            values["artifacts"]["unit_result_cache"] = str(missing_cache)
            write_json(config_path, values)
            config = load_integration_config(config_path)

            with patch(
                "armport.mproj_integration_stages.adapter_for",
                side_effect=RuntimeError("stop after cache setup"),
            ):
                with self.assertRaisesRegex(RuntimeError, "cache setup"):
                    execute_integration_run(
                        config, output=runs / "new-run", through="canary"
                    )

            self.assertTrue(missing_cache.is_dir())

    def test_absent_result_cache_rejects_symlinked_leaf(self) -> None:
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            config_path, _runs = _fixture(root)
            cache_link = root / "fresh-result-cache"
            cache_link.symlink_to(root / "missing-target", target_is_directory=True)
            values = read_json(config_path)
            values["artifacts"]["unit_result_cache"] = str(cache_link)
            write_json(config_path, values)

            with self.assertRaisesRegex(
                IntegrationConfigurationError, "may not be a symlink"
            ):
                load_integration_config(config_path)

    def test_unknown_configuration_field_fails_closed(self) -> None:
        with TemporaryDirectory() as temporary:
            config, _runs = _fixture(Path(temporary))
            value = read_json(config)
            value["resources"]["workerz"] = 2
            write_json(config, value)
            with self.assertRaises(IntegrationConfigurationError):
                load_integration_config(config)

    def test_output_must_be_new_direct_child_and_not_symlinked(self) -> None:
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            config_path, runs = _fixture(root)
            config = load_integration_config(config_path)
            self.assertEqual(validate_output_path(config, runs / "new-run"), runs / "new-run")
            existing = runs / "existing"
            existing.mkdir()
            with self.assertRaises(UnsafeIntegrationPath):
                validate_output_path(config, existing)
            with self.assertRaises(UnsafeIntegrationPath):
                validate_output_path(config, root / "outside")
            linked = root / "linked-runs"
            linked.symlink_to(runs, target_is_directory=True)
            with self.assertRaises(UnsafeIntegrationPath):
                validate_output_path(config, linked / "new-run")

    def test_process_launcher_never_uses_a_shell(self) -> None:
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            config_path, _runs = _fixture(root)
            launcher = ProcessLauncher(load_integration_config(config_path))
            attempt = root / "attempt"
            attempt.mkdir()
            completed = subprocess.CompletedProcess(["fixture"], 0)
            with patch("subprocess.run", return_value=completed) as run:
                launcher.run(["fixture", "literal value"], attempt_root=attempt)
            self.assertIs(run.call_args.kwargs["shell"], False)
            self.assertEqual(run.call_args.args[0], ["fixture", "literal value"])

    def test_plan_rejects_noncurrent_campaign_version(self) -> None:
        with TemporaryDirectory() as temporary:
            config, _runs = _fixture(Path(temporary))
            value = read_json(config)
            value["campaign"]["expected_campaign_version"] = "stale-version"
            write_json(config, value)
            with self.assertRaises(IntegrationConfigurationError):
                load_integration_config(config)

    def test_state_delta_boundary_binds_every_consumed_file(self) -> None:
        with TemporaryDirectory() as temporary:
            config_path, _runs = _fixture(Path(temporary))
            config = load_integration_config(config_path)
            boundary = input_boundary_record(config)
            candidate = Path(config.group("state_delta")["candidate"])
            write_gzip_jsonl(
                candidate / "forward" / "shard-00" / "executions.jsonl.gz",
                [{"changed": True}],
            )
            with self.assertRaises(StaleIntegrationCheckpoint):
                validate_input_boundary(config, boundary)

    def test_authoritative_campaign_evidence_requires_fresh_replay(self) -> None:
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            forward = root / "forward" / "merged"
            replay = root / "forward-replay" / "merged"
            forward.mkdir(parents=True)
            replay.mkdir(parents=True)
            write_jsonl(forward / "evidence.jsonl", [])
            write_jsonl(replay / "evidence.jsonl", [])
            state = {
                "authoritative_forward_phase": "forward-replay",
                "fresh_replay_required": True,
                "fresh_replay_completed": True,
            }
            self.assertEqual(
                authoritative_campaign_evidence(root, state),
                replay / "evidence.jsonl",
            )
            state["fresh_replay_completed"] = False
            with self.assertRaisesRegex(
                Exception, "fresh campaign replay is incomplete"
            ):
                authoritative_campaign_evidence(root, state)

    def test_protected_stages_use_the_public_adapter_contract(self) -> None:
        with TemporaryDirectory() as temporary:
            config_path, _runs = _fixture(Path(temporary))
            config = load_integration_config(config_path)
            accept = adapter_for(config, "accept")
            coverage = adapter_for(config, "coverage")
            semantic_preflight = adapter_for(config, "semantic-preflight")
            state_delta = adapter_for(config, "state-delta")
            self.assertEqual(accept.describe(config.values).name, "accept")
            self.assertEqual(
                coverage.describe(config.values).name, "coverage"
            )
            self.assertEqual(
                accept.describe(config.values).produced_artifact_roles,
                (
                    "accept.evidence",
                    "accept.input_binding",
                    "accept.ledger_report",
                    "accept.units",
                ),
            )
            self.assertEqual(
                semantic_preflight.describe(config.values).adapter_id,
                config.group("orchestration")["adapters"]["semantic-preflight"],
            )
            self.assertEqual(
                state_delta.describe(config.values).adapter_id,
                config.group("orchestration")["adapters"]["state-delta"],
            )


if __name__ == "__main__":
    unittest.main()

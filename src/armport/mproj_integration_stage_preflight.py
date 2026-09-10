"""Semantic preflight integration adapter and equivalence checks."""

from __future__ import annotations

import math
import sys
import time
from pathlib import Path
from typing import Any, Mapping

from armport.io import (
    read_json,
    read_jsonl,
    sha256_file,
    stable_digest,
    write_gzip_jsonl,
    write_json,
    write_jsonl,
)
from armport.mproj_block_anchors import MprojBlockAnchor
from armport.mproj_bridge import MprojCacheError, parse_mproj_cache
from armport.mproj_campaign_evidence import authoritative_campaign_evidence
from armport.mproj_cfg_solver import build_directed_path_recipes
from armport.mproj_differential import MprojDifferentialHarness
from armport.mproj_emulator import MprojUnicornBoundaryRunner
from armport.mproj_entry_contracts import source_access_entry_equation
from armport.mproj_integration_contracts import CountMetric, GateResult, StageContext
from armport.mproj_integration_stage_base import (
    BaseAdapter,
    IntegrationToolFailure,
    StageCandidate,
    TOOLS_ROOT,
)
from armport.mproj_integration_stage_canary import _unit_strata
from armport.mproj_integration_stage_plan import (
    _instruction_limit,
    _instruction_limit_argv,
)
from armport.mproj_runtime_state import MprojRuntimeStateContract
from armport.mproj_semantic_repair import mproj_semantic_repair_manifest
from armport.mproj_unit_campaign_evidence import _accept_cached_unit_result
from armport.mproj_unit_preflight import preflight_mproj_directed_source_recipes_parallel
from armport.mproj_unit_result_cache import (
    MprojUnitResultCache,
    MprojUnitResultCacheKey,
    compare_mproj_unit_result_plans,
)
from armport.mproj_verification_ir import (
    MprojVerificationUnit,
    MprojVerificationUnitEvidence,
    measure_mproj_verification_unit_exact_pc_gate,
    validate_mproj_accepted_verification_unit_evidence,
    validate_mproj_verification_unit_evidence,
)


def _semantic_preflight_equivalence(
    *,
    direct: Mapping[str, Any],
    production: Mapping[str, Any],
    warm: Mapping[str, Any],
    cached: Mapping[str, Any],
    affected_ids: set[str],
    affected_pcs: set[tuple[int, str, int]],
) -> tuple[bool, bool, int]:
    """Evaluate production-shape and fresh/cached order contracts exactly."""

    direct_ids = set(direct["promoted_ids"]) & affected_ids
    production_ids = set(production["promoted_ids"]) & affected_ids
    direct_pcs = set(direct["promoted_pcs"]) & affected_pcs
    production_pcs = set(production["promoted_pcs"]) & affected_pcs
    shape_passed = (
        bool(direct["complete"])
        and bool(production["complete"])
        and direct_ids == production_ids
        and direct_pcs == production_pcs
    )
    cached_state = cached["state"]
    production_state = production["state"]
    cache_summary = cached_state.get("unit_result_cache", {})
    cache_hits = (
        int(cache_summary.get("hits", 0))
        if isinstance(cache_summary, Mapping)
        else 0
    )
    cached_units = int(cached.get("gate", {}).get("units", 0))
    order_passed = (
        bool(warm["complete"])
        and bool(cached["complete"])
        and cached_state.get("status") == "passed_forward_gate"
        and cache_hits == cached_units
        and cached_units > 0
        and production["evidence_bytes"] == warm["evidence_bytes"]
        and production["evidence_bytes"] == cached["evidence_bytes"]
        and bool(production_state.get("merged_artifacts_byte_identical"))
    )
    return shape_passed, order_passed, cache_hits




class SemanticPreflightAdapter(BaseAdapter):
    name = "semantic-preflight"
    adapter_id = "mproj-semantic-preflight-v3-audited"
    required_roles = (
        "audit.state_delta", "cohort.anchors", "cohort.units",
        "static.cache_report", "static.execution_plans",
    )
    produced_roles = ("static.affected_units", "static.semantic_preflight")

    def execute(self, context: StageContext, event_sink: Any) -> StageCandidate:
        audit = dict(read_json(context.input_path("audit.state_delta")))
        audit_id = audit.pop("report_id", None)
        if (
            audit_id != stable_digest(audit)
            or audit.get("status") != "passed"
            or audit.get("decision") != "READY"
        ):
            raise IntegrationToolFailure("STATE_DELTA_BLOCKED", 1)
        qualification = (
            self.config.group("campaign").get("purpose", "coverage")
            == "qualification"
        )
        source_runner = None
        progress_budget = self.launcher.resource_budget()

        def emit_progress(
            stage: str,
            completed: int,
            total: int,
            *,
            active_workers: int = 1,
            eta_seconds: int | None = None,
            cache_hits: int = 0,
            cache_misses: int = 0,
            cache_rejected: int = 0,
        ) -> None:
            event_sink.emit({
                "kind": "progress",
                "stage": stage,
                "status": "running",
                "items_completed": completed,
                "items_total": total,
                "work_completed": completed,
                "work_total": total,
                "active_workers": active_workers,
                "effective_cores": progress_budget.worker_limit,
                "cpu_cores": None,
                "retries": 0,
                "cache_hits": cache_hits,
                "cache_misses": cache_misses,
                "cache_rejected": cache_rejected,
                "eta_seconds": eta_seconds,
            })

        emit_progress("semantic-preflight.setup", 0, 4)
        units_path = context.run_root / context.input_catalog.artifact("cohort.units").relative_path
        units = tuple(MprojVerificationUnit.from_record(record) for record in read_jsonl(units_path))
        prior_units = tuple(MprojVerificationUnit.from_record(record) for record in read_jsonl(self.config.accepted_path("units")))
        prior_evidence = tuple(MprojVerificationUnitEvidence.from_record(record) for record in read_jsonl(self.config.accepted_path("evidence")))
        validate_mproj_accepted_verification_unit_evidence(
            units=prior_units, evidence=prior_evidence
        )
        emit_progress("semantic-preflight.setup", 1, 4)
        replacement_ids = {
            str(selector["expected_new_unit_id"])
            for selector in self.config.values["replacement_selectors"]
        }
        baseline_plan_records = tuple(
            read_jsonl(self.config.artifact_path("unit_result_cache_baseline_plans"))
        )
        current_plan_records = tuple(
            read_jsonl(
                context.run_root
                / context.input_catalog.artifact("static.execution_plans").relative_path
            )
        )
        # The canonical comparator also rejects duplicate or malformed plan
        # records; dictionary construction must never silently overwrite one.
        plan_comparison = compare_mproj_unit_result_plans(
            current=current_plan_records,
            baseline=baseline_plan_records,
        )
        baseline_plans = {
            str(record["unit_id"]): str(record["plan_id"])
            for record in baseline_plan_records
        }
        current_plans = {
            str(record["unit_id"]): str(record["plan_id"])
            for record in current_plan_records
        }
        emit_progress("semantic-preflight.setup", 2, 4)
        affected_ids = {
            unit_id
            for unit_id, plan_id in current_plans.items()
            if baseline_plans.get(unit_id) != plan_id
        }
        by_id = {unit.unit_id: unit for unit in units}
        closure_ids = set(affected_ids)
        pending = list(affected_ids)
        while pending:
            unit = by_id.get(pending.pop())
            if unit is None:
                continue
            related = set(unit.entry_dependency_unit_ids)
            related.update(
                successor
                for paired in unit.paired_exits
                for successor in paired.successor_unit_ids
            )
            for unit_id in sorted(related - closure_ids):
                closure_ids.add(unit_id)
                pending.append(unit_id)
        affected = [unit for unit in units if unit.unit_id in affected_ids]
        repair_closure = [unit for unit in units if unit.unit_id in closure_ids]
        if affected and not qualification:
            source_runner = MprojUnicornBoundaryRunner(
                cache=parse_mproj_cache(self.config.artifact_path("cache")),
                source_path=self.config.artifact_path("source"),
                runtime_sha256=sha256_file(
                    self.config.artifact_path("runtime")
                ),
            )
        unchanged_coverage_snapshot = (
            not qualification
            and not replacement_ids
            and not affected
        )
        emit_progress("semantic-preflight.setup", 3, 4)
        reason_counts: dict[str, int] = {}
        if not affected and not unchanged_coverage_snapshot:
            reason_counts["NO_AFFECTED_UNITS"] = 1
        recipes = 0
        for unit_ordinal, unit in enumerate(affected, 1):
            if qualification:
                if unit_ordinal % 128 == 0 or unit_ordinal == len(affected):
                    emit_progress(
                        "semantic-preflight.static-scan",
                        unit_ordinal,
                        len(affected),
                    )
                continue
            generated, rejected = build_directed_path_recipes(
                source_instructions=unit.source_instructions,
                effects=unit.normalized_effects,
                writable_elf_ranges=(
                    source_runner.directed_writable_elf_ranges
                    if source_runner is not None
                    else ()
                ),
                immutable_elf_regions=(
                    source_runner.directed_immutable_elf_regions
                    if source_runner is not None
                    else ()
                ),
            )
            recipes += len(generated)
            for rejection in rejected:
                reason = str(rejection.get("reason", "DIRECTED_RECIPE_REJECTED"))
                reason_counts[reason] = reason_counts.get(reason, 0) + 1
            for fault_id in unit.required_fault_ids:
                accesses = tuple(
                    access
                    for access in unit.memory_accesses
                    if str(access.get("fault_id", "")) == fault_id
                )
                if not accesses:
                    reason_counts["FAULT_ACCESS_MISSING"] = (
                        reason_counts.get("FAULT_ACCESS_MISSING", 0) + 1
                    )
                    continue
                for access in accesses:
                    if int(access.get("access_event_ordinal", -1)) < 0:
                        reason_counts["FAULT_EVENT_ORDINAL_MISSING"] = (
                            reason_counts.get("FAULT_EVENT_ORDINAL_MISSING", 0) + 1
                        )
                    if not isinstance(
                        source_access_entry_equation(unit, access), Mapping
                    ):
                        reason_counts["FAULT_ENTRY_EQUATION_MISSING"] = (
                            reason_counts.get("FAULT_ENTRY_EQUATION_MISSING", 0) + 1
                        )
                    if access.get("cache_instruction_offset") is None:
                        reason_counts["FAULT_CACHE_LANE_MISSING"] = (
                            reason_counts.get("FAULT_CACHE_LANE_MISSING", 0) + 1
                        )
                    if not isinstance(access.get("source_address"), Mapping):
                        reason_counts["FAULT_SOURCE_ADDRESS_MISSING"] = (
                            reason_counts.get("FAULT_SOURCE_ADDRESS_MISSING", 0) + 1
                        )
                    if not isinstance(access.get("source_writeback"), bool) or not isinstance(
                        access.get("cache_writeback"), bool
                    ):
                        reason_counts["FAULT_WRITEBACK_MODE_MISSING"] = (
                            reason_counts.get("FAULT_WRITEBACK_MODE_MISSING", 0) + 1
                        )
                    if (
                        not isinstance(access.get("access_size"), int)
                        or int(access.get("access_size", 0)) <= 0
                        or not isinstance(access.get("source_event_subordinal"), int)
                        or not isinstance(access.get("cache_event_subordinal"), int)
                    ):
                        reason_counts["FAULT_LANE_PAIRING_INVALID"] = (
                            reason_counts.get("FAULT_LANE_PAIRING_INVALID", 0) + 1
                        )
                projected_bases = set()
                for access in accesses:
                    equation = source_access_entry_equation(unit, access)
                    if not isinstance(equation, Mapping):
                        continue
                    coefficients = equation.get("coefficients")
                    constant = equation.get("constant")
                    if not isinstance(coefficients, Mapping) or not isinstance(
                        constant, int
                    ):
                        reason_counts["FAULT_EFFECTIVE_BASE_INVALID"] = (
                            reason_counts.get("FAULT_EFFECTIVE_BASE_INVALID", 0) + 1
                        )
                        continue
                    if any(
                        isinstance(value, bool) or not isinstance(value, int)
                        for value in coefficients.values()
                    ):
                        reason_counts["FAULT_EFFECTIVE_BASE_INVALID"] = (
                            reason_counts.get("FAULT_EFFECTIVE_BASE_INVALID", 0) + 1
                        )
                        continue
                    projected_bases.add(
                        (
                            tuple(sorted((str(key), value) for key, value in coefficients.items())),
                            int(constant)
                            - int(access.get("source_event_subordinal", 0))
                            * int(access.get("access_size", 0)),
                        )
                    )
                if len(projected_bases) > 1:
                    reason_counts["FAULT_PROJECTED_BASE_DISAGREEMENT"] = (
                        reason_counts.get("FAULT_PROJECTED_BASE_DISAGREEMENT", 0) + 1
                    )
        missing_selectors = replacement_ids - affected_ids
        if missing_selectors:
            reason_counts["AFFECTED_SELECTOR_CACHE_COMPATIBLE"] = len(missing_selectors)
        unknown_plans = set(current_plans) - {unit.unit_id for unit in units}
        missing_plans = {unit.unit_id for unit in units} - set(current_plans)
        if unknown_plans:
            reason_counts["CURRENT_PLAN_UNKNOWN_UNIT"] = len(unknown_plans)
        if missing_plans:
            reason_counts["CURRENT_PLAN_MISSING_UNIT"] = len(missing_plans)
        unknown_closure = closure_ids - set(by_id)
        if unknown_closure:
            reason_counts["AFFECTED_DEPENDENCY_UNKNOWN"] = len(unknown_closure)

        cache_counts = {
            "exact_hits": 0,
            "compatible_hits": 0,
            "absent_entries": 0,
            "rejected_entries": 0,
            "negative_quarantined": 0,
            "affected_fresh": 0,
            "affected_exact_hits": 0,
            "affected_absent_entries": 0,
            "recovered_hits": 0,
        }
        exact_hit_ids: set[str] = set()
        cache_harness = None
        result_cache = MprojUnitResultCache(
            self.config.artifact_path("unit_result_cache"),
            compatible_plans=baseline_plan_records,
        )
        records_by_id = {
            str(record["unit_id"]): record for record in current_plan_records
        }
        for unit_ordinal, unit in enumerate(units, 1):
            if unit_ordinal == 1 or unit_ordinal % 64 == 0:
                emit_progress(
                    "semantic-preflight.cache-scan",
                    unit_ordinal - 1,
                    len(units),
                    cache_hits=(
                        cache_counts["exact_hits"]
                        + cache_counts["compatible_hits"]
                    ),
                    cache_misses=cache_counts["absent_entries"],
                    cache_rejected=cache_counts["rejected_entries"],
                )
            plan = records_by_id.get(unit.unit_id)
            if plan is None:
                continue
            # Freshness is an execution policy, independent of cache occupancy.
            # Both direct-selector and production-shape disable cache reads;
            # a prior attempt's current-plan result must not block that proof.
            if unit.unit_id in affected_ids:
                cache_counts["affected_fresh"] += 1
            key = MprojUnitResultCacheKey(
                unit_id=unit.unit_id,
                plan_id=str(plan["plan_id"]),
            )
            rejected_before = result_cache.rejected
            negative_before = cache_counts["negative_quarantined"]
            found = False
            for record, cache_kind in result_cache.candidates(
                key,
                source_guest_pcs=(
                    instruction.guest_pc for instruction in unit.source_instructions
                ),
                allow_compatible=unit.unit_id not in affected_ids,
            ):
                try:
                    if record.get("errors") or record.get("mutation_proof") is None:
                        raise MprojCacheError("incomplete cached result")
                    if cache_harness is None:
                        if source_runner is None:
                            source_runner = MprojUnicornBoundaryRunner(
                                cache=parse_mproj_cache(self.config.artifact_path("cache")),
                                source_path=self.config.artifact_path("source"),
                                runtime_sha256=sha256_file(self.config.artifact_path("runtime")),
                            )
                        cache_harness = MprojDifferentialHarness(
                            MprojRuntimeStateContract(source_runner.dispatcher)
                        )
                    # Use the execution consumer's full admission checks before
                    # calling a cohort warm. This creates no promotion evidence.
                    _accept_cached_unit_result(
                        record=record, unit=unit, runner=source_runner,
                        differential_contract_id=cache_harness.contract_id,
                        execution_sink=None, witnesses=[], proofs={}, execution_errors=[],
                        compatible_backend_rebind=cache_kind == "compatible",
                    )
                except (MprojCacheError, KeyError, TypeError, ValueError):
                    cache_counts["negative_quarantined"] += 1
                    result_cache.reject_loaded(
                        key=key, compatible=cache_kind == "compatible",
                        recovered=cache_kind == "recovered",
                    )
                    continue
                if cache_kind == "compatible":
                    cache_counts["compatible_hits"] += 1
                else:
                    cache_counts["exact_hits"] += 1
                    cache_counts["recovered_hits"] += int(cache_kind == "recovered")
                    exact_hit_ids.add(unit.unit_id)
                    if unit.unit_id in affected_ids:
                        cache_counts["affected_exact_hits"] += 1
                found = True
                break
            rejected = result_cache.rejected - rejected_before
            cache_counts["rejected_entries"] += (
                rejected - (cache_counts["negative_quarantined"] - negative_before)
            )
            if not found and not rejected:
                cache_counts["absent_entries"] += 1
                cache_counts["affected_absent_entries"] += int(unit.unit_id in affected_ids)
        # Exact hits, rejected entries, and affected misses continue above;
        # publish completion after every path has finished the scan.
        emit_progress(
            "semantic-preflight.cache-scan",
            len(units),
            len(units),
            active_workers=0,
            cache_hits=cache_counts["exact_hits"] + cache_counts["compatible_hits"],
            cache_misses=cache_counts["absent_entries"],
            cache_rejected=cache_counts["rejected_entries"],
        )
        cache_admitted_affected = cache_counts["affected_fresh"]
        if cache_admitted_affected != len(affected):
            reason_counts["AFFECTED_CACHE_FRESHNESS_FAILED"] = abs(
                len(affected) - cache_admitted_affected
            ) or 1
        affected_index = context.attempt_root / "static" / "affected-units.jsonl"
        write_jsonl(
            affected_index,
            (
                {
                    "ordinal": ordinal,
                    "unit_id": unit.unit_id,
                    "features": sorted(_unit_strata(unit)),
                }
                for ordinal, unit in enumerate(units)
                if unit.unit_id in affected_ids
            ),
        )
        repair_units_count = 0
        repair_exact_pcs = 0
        repair_errors = 0
        source_recipe_result: dict[str, Any] = {
            "status": "blocked", "generated": recipes, "executed": 0,
            "reached": 0, "reason_counts": {"PRECONDITION_BLOCKED": 1},
        }
        shape_result: dict[str, Any] = {
            "status": "blocked", "direct_units": 0, "production_units": 0,
            "production_shards": int(self.config.group("campaign_run")["shard_count"]),
        }
        order_result: dict[str, Any] = {
            "status": "blocked", "forward_reverse_equal": False,
            "cached_fresh_equal": False, "cache_hits": 0,
        }
        if unchanged_coverage_snapshot:
            source_recipe_result = {
                "status": "passed", "generated": 0, "executed": 0,
                "reached": 0, "reason_counts": {},
            }
            shape_result = {
                "status": "passed", "direct_units": 0,
                "production_units": 0, "companion_units": 0,
                "direct_selector_reused_production": True,
                "production_shards": int(
                    self.config.group("campaign_run")["shard_count"]
                ),
            }
            order_result = {
                "status": "passed", "forward_reverse_equal": True,
                "cached_fresh_equal": True, "cache_hits": 0,
                "cache_warm_reused": True,
                "transient_state_boundary": "not_applicable_no_plan_delta",
            }
        elif not reason_counts:
            repair_root = context.attempt_root / "semantic-repair"
            repair_root.mkdir(parents=True, exist_ok=False)
            repair_units_path = repair_root / "units.jsonl.gz"
            production_units_path = repair_root / "production-units.jsonl.gz"
            repair_anchors_path = repair_root / "anchors.jsonl.gz"
            affected_features = {
                feature for unit in affected for feature in _unit_strata(unit)
            }
            companion_ids: set[str] = set()
            for feature in sorted(affected_features):
                companion = next(
                    (
                        unit for unit in units
                        if unit.unit_id not in closure_ids
                        and feature in _unit_strata(unit)
                    ),
                    None,
                )
                if companion is not None:
                    companion_ids.add(companion.unit_id)
            production_closure = [
                unit for unit in units
                if unit.unit_id in closure_ids or unit.unit_id in companion_ids
            ]
            write_gzip_jsonl(
                repair_units_path, [unit.as_record() for unit in repair_closure]
            )
            write_gzip_jsonl(
                production_units_path,
                [unit.as_record() for unit in production_closure],
            )
            required_anchor_ids = {
                cutpoint.entry_anchor_id
                for unit in production_closure
                for cutpoint in unit.entry_cutpoints
                if cutpoint.entry_anchor_id is not None
            }
            anchor_records = [
                record
                for record in read_jsonl(
                    context.run_root
                    / context.input_catalog.artifact("cohort.anchors").relative_path
                )
                if str(record.get("anchor_id")) in required_anchor_ids
            ]
            if len(anchor_records) != len(required_anchor_ids):
                reason_counts["REPAIR_ANCHOR_CLOSURE_MISSING"] = (
                    len(required_anchor_ids) - len(anchor_records)
                )
            else:
                write_gzip_jsonl(repair_anchors_path, anchor_records)
                budget = self.launcher.resource_budget()
                requested = self.config.group("resources")["workers"]
                workers = (
                    budget.worker_limit
                    if requested == "auto"
                    else min(int(requested), budget.worker_limit)
                )
                anchor_values = tuple(
                    MprojBlockAnchor.from_record(record) for record in anchor_records
                )
                if qualification:
                    source_recipe_result = {
                        "status": "passed",
                        "generated": 0,
                        "executed": 0,
                        "reached": 0,
                        "reason_counts": {},
                    }
                else:
                    try:
                        assert source_runner is not None
                        source_recipe_started = time.monotonic()

                        def emit_source_recipe_progress(
                            completed: int,
                            total: int,
                            _reached: int,
                            _failures: int,
                        ) -> None:
                            elapsed = time.monotonic() - source_recipe_started
                            eta_seconds = (
                                math.ceil(
                                    (total - completed) * elapsed / completed
                                )
                                if 0 < completed < total
                                else None
                            )
                            emit_progress(
                                "semantic-preflight.source-recipes",
                                completed,
                                total,
                                active_workers=(
                                    min(workers, total)
                                    if completed < total
                                    else 0
                                ),
                                eta_seconds=eta_seconds,
                            )

                        source_recipe_result = (
                            preflight_mproj_directed_source_recipes_parallel(
                                runner=source_runner,
                                cache_path=self.config.artifact_path("cache"),
                                units=affected,
                                anchors=anchor_values,
                                master_seed=0x4E5334,
                                workers=workers,
                                instruction_limit=_instruction_limit(self.config),
                                progress_callback=emit_source_recipe_progress,
                            )
                        )
                    except Exception as error:
                        source_recipe_result = {
                            "status": "blocked", "generated": recipes,
                            "executed": 0, "reached": 0,
                            "reason_counts": {
                                str(error).split(":", 1)[0]
                                or "DIRECTED_SOURCE_PREFLIGHT_ERROR": 1
                            },
                        }
                for name, count in source_recipe_result["reason_counts"].items():
                    reason_counts[name] = reason_counts.get(name, 0) + int(count)

                def stop_preflight(reason: str, exact: Mapping[str, Any]) -> None:
                    promoted = int(exact["promoted_exact_pcs"])
                    total = int(exact["exact_pcs"])
                    write_json(repair_root / "failed-gate.json", {
                        "stage": self.name, "status": "blocked", "decision": "STOP",
                        "promoted_exact_pcs": promoted, "exact_pcs": total,
                        "reason_counts": {reason: 1},
                    })
                    print(
                        f"stage={self.name} status=blocked exact_pcs={promoted}/{total} "
                        f"reason={reason} decision=STOP", flush=True,
                    )
                    raise IntegrationToolFailure(reason, 1)

                def run_preflight_campaign(
                    *,
                    label: str,
                    run_ordinal: int,
                    run_count: int,
                    selected_path: Path,
                    selected_units: list[MprojVerificationUnit],
                    shard_count: int,
                    artifact_mode: str,
                    cache_mode: str,
                    stop_after_forward: bool = False,
                    materialized_inputs: Path | None = None,
                ) -> dict[str, Any]:
                    campaign_root = repair_root / label
                    argv = [
                        sys.executable,
                        str(TOOLS_ROOT / "mproj_unit_campaign_run.py"),
                        str(self.config.artifact_path("source")),
                        str(self.config.artifact_path("cache")),
                        str(selected_path),
                        str(repair_anchors_path),
                        "--runtime", str(self.config.artifact_path("runtime")),
                        "--output", str(campaign_root),
                        "--shard-count", str(shard_count),
                        "--workers", str(workers),
                        "--progress-seconds",
                        str(self.config.group("reporting")["progress_seconds"]),
                        "--max-resource-attempts",
                        str(self.config.group("orchestration")["max_resource_attempts"]),
                        "--minimum-forward-percent", "100.0",
                        "--execution-artifact-mode", artifact_mode,
                    ]
                    argv.extend(_instruction_limit_argv(self.config))
                    if materialized_inputs is not None:
                        argv.extend((
                            "--materialized-inputs", str(materialized_inputs)
                        ))
                    if cache_mode == "disabled":
                        argv.append("--disable-unit-result-cache")
                    elif cache_mode == "enabled":
                        argv.extend((
                            "--unit-result-cache",
                            str(self.config.artifact_path("unit_result_cache")),
                        ))
                    else:
                        raise AssertionError("invalid preflight cache mode")
                    if stop_after_forward:
                        argv.append("--stop-after-forward")

                    def emit_labeled_progress(event: Mapping[str, Any]) -> None:
                        value = dict(event)
                        phase = str(value.get("stage", "campaign")).removeprefix(
                            "campaign."
                        )
                        value["stage"] = (
                            f"semantic-preflight.run-{run_ordinal}-of-{run_count}."
                            f"{label}.{phase}"
                        )
                        event_sink.emit(value)

                    self.launcher.run(
                        argv,
                        attempt_root=context.attempt_root / "operations" / label,
                        workers_argument=workers,
                        progress_callback=emit_labeled_progress,
                        isolate_output_namespace=True,
                    )
                    state = read_json(campaign_root / "campaign-state.json")
                    evidence_path = authoritative_campaign_evidence(campaign_root, state)
                    errors_path = evidence_path.with_name("errors.jsonl")
                    evidence = tuple(
                        MprojVerificationUnitEvidence.from_record(record)
                        for record in read_jsonl(evidence_path)
                    )
                    gate = measure_mproj_verification_unit_exact_pc_gate(
                        units=selected_units, evidence=evidence,
                    )
                    errors = sum(1 for _ in read_jsonl(errors_path))
                    promoted = validate_mproj_verification_unit_evidence(
                        units=selected_units, evidence=evidence,
                    )
                    promoted_pcs = {
                        instruction.identity
                        for unit in promoted.values()
                        for instruction in unit.source_instructions
                    }
                    complete = (
                        state.get("status")
                        == ("passed_forward_gate" if stop_after_forward else "passed")
                        and state.get("campaign_version")
                        == self.config.group("campaign")["expected_campaign_version"]
                        and state.get("backend_id")
                        == self.config.group("campaign")["expected_backend_id"]
                        and int(gate["promoted_units"]) == int(gate["units"])
                        and int(gate["promoted_exact_pcs"]) == int(gate["exact_pcs"])
                        and errors == 0
                    )
                    if not complete:
                        stop_preflight("SEMANTIC_PREFLIGHT_RESULT_FAILED", gate)
                    if not stop_after_forward and not (
                        state.get("reverse_artifacts_byte_identical")
                        and state.get("merged_artifacts_byte_identical")
                    ):
                        stop_preflight("SEMANTIC_PREFLIGHT_REPLAY_FAILED", gate)
                    return {
                        "complete": complete,
                        "state": state,
                        "gate": gate,
                        "errors": errors,
                        "promoted_ids": frozenset(promoted),
                        "promoted_pcs": frozenset(promoted_pcs),
                        "evidence_bytes": evidence_path.read_bytes(),
                    }

                if source_recipe_result["status"] == "passed":
                    preflight_shards = int(
                        self.config.group("campaign_run")["shard_count"]
                    )
                    direct_is_production = tuple(
                        unit.unit_id for unit in repair_closure
                    ) == tuple(unit.unit_id for unit in production_closure)
                    cache_already_warm = all(
                        unit.unit_id in exact_hit_ids for unit in production_closure
                    )
                    run_count = 2 + int(not direct_is_production) + int(
                        not cache_already_warm
                    )
                    run_ordinal = 0
                    if not direct_is_production:
                        run_ordinal += 1
                        direct = run_preflight_campaign(
                            label="direct-selector",
                            run_ordinal=run_ordinal,
                            run_count=run_count,
                            selected_path=repair_units_path,
                            selected_units=repair_closure,
                            shard_count=preflight_shards,
                            artifact_mode=str(
                                self.config.group("campaign_run")[
                                    "execution_artifact_mode"
                                ]
                            ),
                            cache_mode="disabled",
                            stop_after_forward=True,
                        )
                    run_ordinal += 1
                    production = run_preflight_campaign(
                        label="production-shape",
                        run_ordinal=run_ordinal,
                        run_count=run_count,
                        selected_path=production_units_path,
                        selected_units=production_closure,
                        shard_count=preflight_shards,
                        artifact_mode=str(
                            self.config.group("campaign_run")["execution_artifact_mode"]
                        ),
                        cache_mode="disabled",
                    )
                    if direct_is_production:
                        direct = production
                    affected_pc_set = {
                        instruction.identity
                        for unit in repair_closure
                        for instruction in unit.source_instructions
                    }
                    if (
                        set(direct["promoted_ids"]) & closure_ids
                        != set(production["promoted_ids"]) & closure_ids
                        or set(direct["promoted_pcs"]) & affected_pc_set
                        != set(production["promoted_pcs"]) & affected_pc_set
                    ):
                        stop_preflight("PRODUCTION_SHAPE_MISMATCH", production["gate"])
                    if cache_already_warm:
                        warm = {
                            "complete": True,
                            "evidence_bytes": production["evidence_bytes"],
                        }
                    else:
                        run_ordinal += 1
                        warm = run_preflight_campaign(
                            label="cache-warm",
                            run_ordinal=run_ordinal,
                            run_count=run_count,
                            selected_path=production_units_path,
                            selected_units=production_closure,
                            shard_count=preflight_shards,
                            artifact_mode="identity",
                            cache_mode="enabled",
                            stop_after_forward=True,
                            materialized_inputs=(
                                repair_root / "production-shape" / "inputs"
                            ),
                        )
                    if production["evidence_bytes"] != warm["evidence_bytes"]:
                        stop_preflight("CACHE_WARM_EQUIVALENCE_FAILED", production["gate"])
                    if int(warm.get("state", {}).get("unit_result_cache", {}).get("write_failures", 0)):
                        stop_preflight("CACHE_STORAGE_UNAVAILABLE", production["gate"])
                    run_ordinal += 1
                    cached = run_preflight_campaign(
                        label="cached-order",
                        run_ordinal=run_ordinal,
                        run_count=run_count,
                        selected_path=production_units_path,
                        selected_units=production_closure,
                        shard_count=preflight_shards,
                        artifact_mode="identity",
                        cache_mode="enabled",
                        stop_after_forward=True,
                        materialized_inputs=(
                            repair_root / "production-shape" / "inputs"
                        ),
                    )
                    affected_pc_set = {
                        instruction.identity
                        for unit in repair_closure
                        for instruction in unit.source_instructions
                    }
                    shape_passed, order_passed, cache_hits = (
                        _semantic_preflight_equivalence(
                            direct=direct,
                            production=production,
                            warm=warm,
                            cached=cached,
                            affected_ids=set(closure_ids),
                            affected_pcs=affected_pc_set,
                        )
                    )
                    repair_units_count = int(direct["gate"]["promoted_units"])
                    repair_exact_pcs = int(direct["gate"]["promoted_exact_pcs"])
                    repair_errors = int(direct["errors"])
                    shape_result = {
                        "status": "passed" if shape_passed else "blocked",
                        "direct_units": len(repair_closure),
                        "production_units": len(production_closure),
                        "companion_units": len(companion_ids),
                        "direct_selector_reused_production": direct_is_production,
                        "production_shards": int(
                            self.config.group("campaign_run")["shard_count"]
                        ),
                    }
                    order_result = {
                        "status": "passed" if order_passed else "blocked",
                        "forward_reverse_equal": bool(
                            production["state"].get("merged_artifacts_byte_identical")
                        ),
                        "cached_fresh_equal": (
                            production["evidence_bytes"] == cached["evidence_bytes"]
                        ),
                        "cache_hits": cache_hits,
                        "cache_warm_reused": cache_already_warm,
                        "transient_state_boundary": "reset-before-every-unit",
                    }
                    if not shape_passed:
                        stop_preflight("PRODUCTION_SHAPE_MISMATCH", production["gate"])
                    if not order_passed:
                        stop_preflight("UNIT_ORDER_INVARIANCE_FAILED", cached["gate"])
        semantic_versions = sorted({
            str(mproj_semantic_repair_manifest(unit).get("version"))
            for unit in affected
            if mproj_semantic_repair_manifest(unit).get("version")
        })
        subresults = {
            "accepted_baseline": {
                "status": "passed",
                "validated_units": len(prior_units),
            },
            "semantic_impact": {
                "status": (
                    "passed"
                    if (affected or unchanged_coverage_snapshot)
                    and not missing_selectors
                    else "blocked"
                ),
                "affected_owners": len({unit.owner_fragment_index for unit in affected}),
                "affected_units": len(affected),
                "feature_families": sorted({feature for unit in affected for feature in _unit_strata(unit)}),
                "semantic_versions": semantic_versions,
            },
            "directed_recipes": {
                **source_recipe_result,
                "validation": (
                    "campaign-replay-for-performance-qualification"
                    if qualification
                    else "arm32-source-only-named-edge"
                ),
            },
            "fault_preflight": {
                "status": "passed" if repair_errors == 0 and not any(key.startswith("FAULT_") for key in reason_counts) else "blocked",
                "fault_obligations": sum(len(unit.required_fault_ids) for unit in affected),
                "validation": (
                    "complete-fresh-campaign-execution"
                    if qualification
                    else "complete-fresh-unit-execution"
                ),
            },
            "physical_cache_admission": {
                "status": (
                    "passed"
                    if cache_admitted_affected == len(affected)
                    else "blocked"
                ),
                **cache_counts,
                "fresh_execution_policy": "cache-reads-disabled",
                "plan_comparison": plan_comparison,
            },
            "combined_repair": {
                "status": "passed" if repair_units_count == len(repair_closure) and repair_errors == 0 else "blocked",
                "units": len(repair_closure),
                "promoted_units": repair_units_count,
                "exact_pcs": repair_exact_pcs,
                "errors": repair_errors,
            },
            "production_shape_equivalence": {
                **shape_result,
            },
            "order_invariance": {
                **order_result,
            },
            "vector_publication": {
                "status": "passed" if repair_errors == 0 else "blocked",
                "affected_units": sum("overlapping_vector_projection" in _unit_strata(unit) for unit in affected),
            },
        }
        missing_or_blocked = [
            name for name, result in subresults.items() if result.get("status") != "passed"
        ]
        for name in missing_or_blocked:
            reason_counts.setdefault(f"PREFLIGHT_{name.upper()}_BLOCKED", 1)
        passed = not reason_counts
        body = {
            "schema_version": 1,
            "status": "passed" if passed else "blocked",
            "accepted_baseline_validated": True,
            "affected_units": len(affected),
            "directed_recipes": recipes,
            "affected_cache_misses": cache_counts["affected_absent_entries"],
            "affected_fresh_units": cache_counts["affected_fresh"],
            "repair_closure_units": len(repair_closure),
            "repair_promoted_units": repair_units_count,
            "repair_exact_pcs": repair_exact_pcs,
            "repair_execution_errors": repair_errors,
            "reason_counts": dict(sorted(reason_counts.items())),
            "semantic_versions": semantic_versions,
            "affected_owners": len({unit.owner_fragment_index for unit in affected}),
            "subresults": subresults,
        }
        report = context.attempt_root / "static" / "semantic-preflight.json"
        write_json(report, {**body, "report_id": stable_digest(body)})
        gate = GateResult(
            status="passed" if passed else "blocked",
            decision="CONTINUE" if passed else "STOP",
            metrics=(CountMetric("affected_units", len(affected), len(affected)),),
            reasons=tuple(sorted(reason_counts.items())),
            result_artifact_roles=tuple(sorted(self.produced_roles)),
        )
        artifacts = tuple(sorted((
            self._artifact(context, "static.affected_units", affected_index),
            self._artifact(context, "static.semantic_preflight", report),
        ), key=lambda item: item.role))
        return StageCandidate(gate, artifacts)


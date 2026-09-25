"""Planning and static-plan adapters for Mproj integration stages."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

from armport.io import read_json, read_jsonl, stable_digest, write_gzip_jsonl, write_json, write_jsonl
from armport.mproj_block_anchors import MprojBlockAnchor
from armport.mproj_integration_contracts import (
    ArtifactCatalog,
    CountMetric,
    GateResult,
    MprojIntegrationContractError,
    StageContext,
)
from armport.mproj_integration_stage_base import BaseAdapter, StageCandidate, TOOLS_ROOT
from armport.mproj_unit_integration import IntegrationConfig, build_freeze_plan, input_boundary_record
from armport.mproj_unit_prioritization import validate_mproj_unit_priority_plan
from armport.mproj_verification_ir import MprojVerificationUnit


def _instruction_limit(config: IntegrationConfig) -> int:
    """Return the one instruction limit shared by planning and execution."""

    value = config.group("campaign_run").get("instruction_limit")
    return 10_000 if value is None else int(value)


def _instruction_limit_argv(config: IntegrationConfig) -> list[str]:
    return ["--instruction-limit", str(_instruction_limit(config))]


class FreezeAdapter(BaseAdapter):
    name = "freeze"
    adapter_id = "mproj-freeze-v1"
    produced_roles = (
        "cohort.anchors",
        "cohort.freeze_report",
        "cohort.input_manifest",
        "cohort.units",
        "cohort.units_uncompressed",
    )

    def execute(self, context: StageContext, event_sink: Any) -> StageCandidate:
        freeze = self.freeze_plan or build_freeze_plan(self.config)
        root = context.attempt_root / "freeze"
        root.mkdir(parents=True, exist_ok=False)
        ordered_units = tuple(
            sorted(
                freeze.frozen_units,
                key=lambda unit: (
                    unit.owner_fragment_index, unit.cache_start, unit.cache_end, unit.unit_id
                ),
            )
        )
        unit_records = [unit.as_record() for unit in ordered_units]
        units = root / "units.jsonl"
        units_gz = root / "units.jsonl.gz"
        anchors = root / "anchors.jsonl.gz"
        write_jsonl(units, unit_records)
        write_gzip_jsonl(units_gz, unit_records)
        write_gzip_jsonl(anchors, [anchor.as_record() for anchor in freeze.required_anchors])
        input_manifest = root / "input-manifest.json"
        write_json(input_manifest, input_boundary_record(self.config))
        report_body = {
            "schema_version": 1,
            "status": "passed",
            "units": len(ordered_units),
            "replaced_units": sum(count for _, count in freeze.replacement_reasons),
            "required_anchors": len(freeze.required_anchors),
            "raw_exact_pcs": freeze.raw_exact_pcs,
            "marginal_exact_pcs": freeze.marginal_exact_pcs,
            "prior_exact_pcs": freeze.prior_exact_pcs,
            "replacement_reasons": dict(freeze.replacement_reasons),
        }
        report = root / "freeze-report.json"
        write_json(report, {**report_body, "report_id": stable_digest(report_body)})
        # Boundary validation includes a full identity reparse after both encodings.
        parsed_plain = tuple(MprojVerificationUnit.from_record(record) for record in read_jsonl(units))
        parsed_gzip = tuple(MprojVerificationUnit.from_record(record) for record in read_jsonl(units_gz))
        if parsed_plain != ordered_units or parsed_gzip != ordered_units:
            raise MprojIntegrationContractError("frozen unit artifact reread differs")
        parsed_anchors = tuple(MprojBlockAnchor.from_record(record) for record in read_jsonl(anchors))
        if parsed_anchors != freeze.required_anchors:
            raise MprojIntegrationContractError("frozen anchor artifact reread differs")
        metrics = (
            CountMetric("marginal_pcs", freeze.marginal_exact_pcs, freeze.marginal_exact_pcs),
            CountMetric("raw_pcs", freeze.raw_exact_pcs, freeze.raw_exact_pcs),
            CountMetric("units", len(ordered_units), len(ordered_units)),
        )
        artifacts = tuple(
            sorted(
                (
                    self._artifact(context, "cohort.anchors", anchors),
                    self._artifact(context, "cohort.freeze_report", report),
                    self._artifact(context, "cohort.input_manifest", input_manifest),
                    self._artifact(context, "cohort.units", units_gz),
                    self._artifact(context, "cohort.units_uncompressed", units),
                ),
                key=lambda item: item.role,
            )
        )
        event_sink.emit({"stage": self.name, "status": "passed", "items": len(ordered_units)})
        return StageCandidate(
            gate=GateResult(
                status="passed", decision="CONTINUE", metrics=metrics,
                result_artifact_roles=tuple(sorted(self.produced_roles)),
            ),
            artifacts=artifacts,
        )


class PrioritizeAdapter(BaseAdapter):
    name = "prioritize"
    adapter_id = "mproj-prioritize-v1"
    required_roles = ("cohort.units",)
    produced_roles = ("static.priority_plan",)

    def execute(self, context: StageContext, event_sink: Any) -> StageCandidate:
        output = context.attempt_root / "static" / "priority-plan.json"
        output.parent.mkdir(parents=True, exist_ok=True)
        argv = [
            sys.executable, str(TOOLS_ROOT / "mproj_unit_prioritize.py"),
            str(context.run_root / context.input_catalog.artifact("cohort.units").relative_path),
            "--covered-units", str(self.config.accepted_path("units")),
            "--covered-evidence", str(self.config.accepted_path("evidence")),
            "--unit-limit", str(self.config.group("static_gate")["expected_units"]),
            "--output", str(output),
        ]
        if self.config.group("campaign").get("purpose", "coverage") == "qualification":
            argv.append("--include-zero-marginal")
        result = self.launcher.run(
            argv,
            attempt_root=context.attempt_root,
            progress_callback=event_sink.emit,
        )
        plan = read_json(output)
        validate_mproj_unit_priority_plan(plan)
        expected_units = int(self.config.group("static_gate")["expected_units"])
        expected_pcs = int(self.config.group("static_gate")["expected_marginal_exact_pcs"])
        passed = (
            int(plan.get("selected_units", -1)) == expected_units
            and int(plan.get("cumulative_marginal_unique_pcs", -1)) == expected_pcs
        )
        gate = GateResult(
            status="passed" if passed else "blocked",
            decision="CONTINUE" if passed else "STOP",
            metrics=(
                CountMetric("marginal_pcs", max(0, int(plan.get("cumulative_marginal_unique_pcs", 0))), expected_pcs),
                CountMetric("units", max(0, int(plan.get("selected_units", 0))), expected_units),
            ),
            reasons=() if passed else (("STATIC_MARGINAL_GATE", 1),),
            result_artifact_roles=("static.priority_plan",),
        )
        return StageCandidate(gate, (self._artifact(context, "static.priority_plan", output),), result.attempts - 1)


class StaticPlanAdapter(BaseAdapter):
    name = "static-plan"
    adapter_id = "mproj-static-plan-v1"
    required_roles = ("cohort.anchors", "cohort.units", "static.priority_plan")
    produced_roles = ("static.cache_report", "static.execution_plans")
    resource_class = "intense"
    retry_class = "resource"

    def execute(self, context: StageContext, event_sink: Any) -> StageCandidate:
        root = context.attempt_root / "static"
        plans = root / "execution-plans.jsonl.gz"
        report = root / "cache-plan-report.json"
        budget = self.launcher.resource_budget()
        requested = self.config.group("resources")["workers"]
        workers = (
            budget.worker_limit
            if requested == "auto"
            else min(int(requested), budget.worker_limit)
        )
        argv = [
            sys.executable, str(TOOLS_ROOT / "mproj_unit_cache_plan.py"),
            str(self.config.artifact_path("source")),
            str(self.config.artifact_path("cache")),
            str(context.run_root / context.input_catalog.artifact("cohort.units").relative_path),
            str(context.run_root / context.input_catalog.artifact("cohort.anchors").relative_path),
            "--runtime", str(self.config.artifact_path("runtime")),
            "--plans", str(plans), "--report", str(report),
            "--baseline-plans", str(self.config.artifact_path("unit_result_cache_baseline_plans")),
            "--workers", str(workers),
            "--progress-seconds", str(self.config.group("reporting")["progress_seconds"]),
        ]
        argv.extend(_instruction_limit_argv(self.config))
        result = self.launcher.run(
            argv,
            attempt_root=context.attempt_root,
            workers_argument=workers,
            progress_callback=event_sink.emit,
        )
        value = read_json(report)
        body = dict(value)
        report_id = body.pop("report_id", None)
        expected = int(self.config.group("static_gate")["expected_units"])
        complete = (
            report_id == stable_digest(body)
            and body.get("status") == "complete"
            and int(body.get("current_units", -1)) == expected
            and sum(1 for _ in read_jsonl(plans)) == expected
        )
        gate = GateResult(
            status="passed" if complete else "blocked",
            decision="CONTINUE" if complete else "STOP",
            metrics=(CountMetric("units", max(0, int(body.get("current_units", 0))), expected),),
            reasons=() if complete else (("STATIC_PLAN_INCOMPLETE", 1),),
            result_artifact_roles=tuple(sorted(self.produced_roles)),
        )
        artifacts = tuple(sorted((
            self._artifact(context, "static.cache_report", report),
            self._artifact(context, "static.execution_plans", plans),
        ), key=lambda item: item.role))
        return StageCandidate(gate, artifacts, result.attempts - 1)

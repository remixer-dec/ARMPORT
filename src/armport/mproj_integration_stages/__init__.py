"""Versioned adapters around official Mproj integration tools."""

from __future__ import annotations

import os
import math
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping

from armport.io import (
    read_json,
    read_jsonl,
    sha256_file,
    stable_digest,
    write_gzip_jsonl,
    write_json,
    write_jsonl,
)
from armport.mproj_campaign_evidence import authoritative_campaign_evidence
from armport.mproj_bridge import parse_mproj_cache
from armport.mproj_emulator import MprojUnicornBoundaryRunner
from armport.mproj_differential import MprojDifferentialHarness
from armport.mproj_runtime_state import MprojRuntimeStateContract
from armport.mproj_bridge import MprojCacheError
from armport.mproj_entry_contracts import source_access_entry_equation
from armport.mproj_block_anchors import MprojBlockAnchor
from armport.mproj_cfg import build_directed_path_recipes
from armport.mproj_fp_semantics import mproj_fp_unit_source_opcodes
from armport.mproj_integration_artifacts import artifact_reference
from armport.mproj_integration_contracts import (
    ArtifactCatalog,
    ArtifactReference,
    CountMetric,
    GateResult,
    MprojIntegrationContractError,
    StageContext,
    StageDescription,
)
from armport.mproj_integration_scheduler import (
    InsufficientIntegrationMemory,
    ResourceBudget,
    confirmed_worker_oom,
    integration_resource_budget,
    reduced_worker_limit,
)
from armport.mproj_semantic_repair import mproj_semantic_repair_manifest
from armport.mproj_unit_integration import (
    IntegrationConfig,
    FreezePlan,
    build_freeze_plan,
    input_boundary_record,
)
from armport.mproj_unit_prioritization import validate_mproj_unit_priority_plan
from armport.mproj_unit_campaign import (
    _accept_cached_unit_result,
    preflight_mproj_directed_source_recipes_parallel,
)
from armport.mproj_unit_result_cache import (
    MprojUnitResultCache,
    MprojUnitResultCacheKey,
    compare_mproj_unit_result_plans,
)
from armport.mproj_verification_ir import (
    MprojVerificationUnit,
    MprojVerificationUnitEvidence,
    require_mproj_source_boundary,
    measure_mproj_verification_unit_exact_pc_gate,
    validate_mproj_accepted_verification_unit_evidence,
    validate_mproj_verification_unit_evidence,
)


REPO_ROOT = Path(__file__).resolve().parents[3]
TOOLS_ROOT = REPO_ROOT / "tools"


def _instruction_limit(config: IntegrationConfig) -> int:
    """Return the one instruction limit shared by planning and execution."""

    value = config.group("campaign_run").get("instruction_limit")
    return 10_000 if value is None else int(value)


def _instruction_limit_argv(config: IntegrationConfig) -> list[str]:
    return ["--instruction-limit", str(_instruction_limit(config))]


class IntegrationToolFailure(RuntimeError):
    def __init__(self, reason: str, returncode: int) -> None:
        super().__init__(reason)
        self.reason = reason
        self.returncode = returncode


def _oom_kills() -> int | None:
    try:
        for line in Path("/sys/fs/cgroup/memory.events").read_text().splitlines():
            name, value = line.split()
            if name == "oom_kill":
                return int(value)
    except (OSError, ValueError):
        return None
    return None


@dataclass(frozen=True, slots=True)
class CommandResult:
    returncode: int
    attempts: int
    workers: int


class ProcessLauncher:
    """Argument-array launcher with strict, bounded resource-only retry."""

    def __init__(self, config: IntegrationConfig) -> None:
        self.config = config

    def environment(self) -> dict[str, str]:
        result = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "PYTHONPATH": str(REPO_ROOT / "src"),
            "PYTHONHASHSEED": "0",
            "LC_ALL": "C.UTF-8",
            "LANG": "C.UTF-8",
        }
        for name in ("TMPDIR", "LD_LIBRARY_PATH"):
            if name in os.environ:
                result[name] = os.environ[name]
        if os.environ.get("MPROJ_INFRASTRUCTURE_REASON") in {
            "PREEMPTED",
            "NODE_LOST",
            "EVICTED",
        }:
            result["MPROJ_INFRASTRUCTURE_REASON"] = os.environ[
                "MPROJ_INFRASTRUCTURE_REASON"
            ]
        return result

    def resource_budget(self) -> ResourceBudget:
        resources = self.config.group("resources")
        return integration_resource_budget(
            configured_maximum_workers=int(resources["maximum_workers"]),
            estimated_worker_bytes=(
                int(resources["estimated_worker_bytes"])
                if resources.get("estimated_worker_bytes") is not None
                else None
            ),
            memory_reserve_bytes=int(resources["memory_reserve_bytes"]),
            memory_headroom_percent=float(resources["memory_headroom_percent"]),
            configured_memory_limit_bytes=(
                int(resources["memory_limit_bytes"])
                if resources.get("memory_limit_bytes") is not None
                else None
            ),
        )

    def run(
        self,
        argv: list[str],
        *,
        attempt_root: Path,
        workers_argument: int | None = None,
        progress_callback: Callable[[Mapping[str, Any]], None] | None = None,
        isolate_output_namespace: bool = False,
    ) -> CommandResult:
        if not argv or not all(isinstance(value, str) and value for value in argv):
            raise ValueError("subprocess argv must contain nonempty strings")
        max_attempts = int(self.config.group("orchestration")["max_resource_attempts"])
        current_workers = workers_argument
        for attempt in range(1, max_attempts + 1):
            root = attempt_root / f"attempt-{attempt}"
            root.mkdir(parents=True, exist_ok=False)
            command = list(argv)
            desired_output: Path | None = None
            attempt_output: Path | None = None
            if isolate_output_namespace:
                if "--output" not in command:
                    raise ValueError("isolated command has no --output namespace")
                output_index = command.index("--output") + 1
                desired_output = Path(command[output_index])
                desired_output.parent.mkdir(parents=True, exist_ok=True)
                attempt_output = desired_output.parent / (
                    f".{desired_output.name}.resource-attempt-{attempt}"
                )
                if desired_output.exists() or attempt_output.exists():
                    raise MprojIntegrationContractError(
                        "campaign output namespace already exists"
                    )
                command[output_index] = str(attempt_output)
            if current_workers is not None:
                index = command.index("--workers") + 1
                command[index] = str(current_workers)
            before = _oom_kills()
            attempt_started = time.monotonic()
            with (root / "stdout.log").open("wb") as stdout, (root / "stderr.log").open("wb") as stderr:
                if progress_callback is None:
                    result = subprocess.run(
                        command,
                        stdin=subprocess.DEVNULL,
                        stdout=stdout,
                        stderr=stderr,
                        shell=False,
                        env=self.environment(),
                        cwd=REPO_ROOT,
                        start_new_session=True,
                        check=False,
                    )
                    returncode = result.returncode
                else:
                    process = subprocess.Popen(
                        command,
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.PIPE,
                        stderr=stderr,
                        shell=False,
                        env=self.environment(),
                        cwd=REPO_ROOT,
                        start_new_session=True,
                    )
                    assert process.stdout is not None
                    for line in process.stdout:
                        stdout.write(line)
                        event = _campaign_progress_event(
                            line.decode("utf-8", "replace")
                        )
                        if event is not None:
                            progress_callback(event)
                    returncode = process.wait()
                elapsed_seconds = time.monotonic() - attempt_started
                command_name = (
                    Path(command[1]).name
                    if len(command) > 1
                    else Path(command[0]).name
                )
                stdout.write(
                    (
                        "timing command="
                        + command_name
                        + f" attempt={attempt} elapsed_seconds={elapsed_seconds:.3f}"
                        + f" returncode={returncode}\n"
                    ).encode("utf-8")
                )
                stdout.flush()
            if returncode == 0:
                if isolate_output_namespace:
                    assert desired_output is not None and attempt_output is not None
                    if not attempt_output.is_dir() or desired_output.exists():
                        raise MprojIntegrationContractError(
                            "successful campaign did not produce an isolated namespace"
                        )
                    os.rename(attempt_output, desired_output)
                return CommandResult(returncode, attempt, current_workers or 1)
            if os.environ.get("MPROJ_INFRASTRUCTURE_REASON") in {
                "PREEMPTED",
                "NODE_LOST",
                "EVICTED",
            }:
                raise IntegrationToolFailure(
                    "INFRASTRUCTURE_INTERRUPTED", returncode
                )
            if returncode == 73:
                raise InsufficientIntegrationMemory(
                    "campaign reported insufficient memory for one worker"
                )
            after = _oom_kills()
            if not confirmed_worker_oom(
                returncode=returncode,
                oom_kills_before=before,
                oom_kills_after=after,
            ):
                reason = "PROCESS_KILLED" if returncode in {-9, 137} else "TOOL_FAILED"
                raise IntegrationToolFailure(reason, returncode)
            if current_workers is None or attempt == max_attempts:
                raise IntegrationToolFailure("CONFIRMED_OOM", returncode)
            reduced = reduced_worker_limit(current_workers)
            if reduced == current_workers:
                raise InsufficientIntegrationMemory(
                    "one integration worker was killed by confirmed OOM"
                )
            current_workers = reduced
        raise AssertionError("unreachable resource retry state")


def _campaign_progress_event(line: str) -> dict[str, Any] | None:
    if not line.startswith("stage=") or " status=running " not in line:
        return None
    fields = {}
    for value in line.strip().split():
        if "=" in value:
            name, content = value.split("=", 1)
            fields[name] = content
    try:
        items_completed, items_total = (
            int(value) for value in fields["items"].split("/")
        )
        work_completed, work_total = (
            int(value) for value in fields["work_items"].split("/")
        )
        active_workers, effective_cores = (
            int(value) for value in fields["cores"].split("/")
        )
        retries = int(fields.get("retries", "0"))
        cache_hits = int(fields.get("cache_hits", "0"))
        cache_misses = int(fields.get("cache_misses", "0"))
        cache_rejected = int(fields.get("cache_rejected", "0"))
        cpu_cores = (
            float(fields["cpu"]) if fields.get("cpu") is not None else None
        )
        eta_seconds = (
            int(fields["eta"][:-1])
            if fields.get("eta", "").endswith("s")
            else None
        )
    except (KeyError, TypeError, ValueError):
        return None
    return {
        "kind": "progress",
        "stage": fields["stage"],
        "status": "running",
        "items_completed": items_completed,
        "items_total": items_total,
        "work_completed": work_completed,
        "work_total": work_total,
        "active_workers": active_workers,
        "effective_cores": effective_cores,
        "cpu_cores": cpu_cores,
        "retries": retries,
        "cache_hits": cache_hits,
        "cache_misses": cache_misses,
        "cache_rejected": cache_rejected,
        "eta_seconds": eta_seconds,
    }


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


@dataclass(frozen=True, slots=True)
class StageCandidate:
    gate: GateResult
    artifacts: tuple[ArtifactReference, ...]
    retries: int = 0


class BaseAdapter:
    name = ""
    adapter_id = ""
    required_roles: tuple[str, ...] = ()
    produced_roles: tuple[str, ...] = ()
    resource_class = "small"
    retry_class = "never"

    def __init__(
        self,
        config: IntegrationConfig,
        *,
        launcher: ProcessLauncher | None = None,
        freeze_plan: FreezePlan | None = None,
    ) -> None:
        self.config = config
        self.launcher = launcher or ProcessLauncher(config)
        self.freeze_plan = freeze_plan

    def describe(self, _config: Mapping[str, Any]) -> StageDescription:
        return StageDescription(
            name=self.name,
            adapter_id=self.adapter_id,
            required_artifact_roles=tuple(sorted(self.required_roles)),
            produced_artifact_roles=tuple(sorted(self.produced_roles)),
            resource_class=self.resource_class,
            retry_class=self.retry_class,
        )

    def validate_inputs(self, catalog: ArtifactCatalog) -> GateResult:
        missing = [role for role in self.required_roles if role not in {item.role for item in catalog.artifacts}]
        return GateResult(
            status="passed" if not missing else "blocked",
            decision="CONTINUE" if not missing else "STOP",
            metrics=(),
            reasons=(("MISSING_ARTIFACT_ROLE", len(missing)),) if missing else (),
        )

    def validate_result(
        self,
        candidate: Mapping[str, Any] | StageCandidate,
        _output_catalog: ArtifactCatalog,
    ) -> GateResult:
        if not isinstance(candidate, StageCandidate):
            raise MprojIntegrationContractError("adapter candidate has wrong type")
        roles = tuple(sorted(artifact.role for artifact in candidate.artifacts))
        if roles != tuple(sorted(self.produced_roles)):
            raise MprojIntegrationContractError("adapter produced artifact roles differ")
        return candidate.gate

    def summarize(self, gate: GateResult) -> str:
        metrics = " ".join(
            f"{metric.name}={metric.completed}/{metric.total}" for metric in gate.metrics
        )
        reasons = ",".join(f"{name}:{count}" for name, count in gate.reasons)
        fields = [f"stage={self.name}", f"status={gate.status}"]
        if metrics:
            fields.append(metrics)
        if reasons:
            fields.append(f"reasons={reasons}")
        fields.append(f"decision={gate.decision}")
        return " ".join(fields)

    def _artifact(self, context: StageContext, role: str, path: Path) -> ArtifactReference:
        return artifact_reference(run_root=context.run_root, role=role, path=path)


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
        result = self.launcher.run(argv, attempt_root=context.attempt_root)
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


class StateDeltaAdapter(BaseAdapter):
    name = "state-delta"
    adapter_id = "mproj-state-delta-v2-before-execution"
    required_roles = ("cohort.units", "static.execution_plans")
    produced_roles = ("audit.state_delta",)

    def execute(self, context: StageContext, event_sink: Any) -> StageCandidate:
        report = context.attempt_root / "audit" / "state-delta-report.json"
        report.parent.mkdir(parents=True, exist_ok=False)
        config = self.config.group("state_delta")
        argv = [
            sys.executable, str(TOOLS_ROOT / "mproj_state_delta_audit.py"),
            "--baseline", str(_config_path(self.config, config["baseline"])),
            "--candidate", str(_config_path(self.config, config["candidate"])),
            "--gate", str(config["gate"]), "--target", str(config["target"]),
            "--report", str(report),
        ]
        result = self.launcher.run(argv, attempt_root=context.attempt_root)
        value = read_json(report)
        body = dict(value)
        report_id = body.pop("report_id", None)
        expected_decision = str(config["required_decision"])
        passed = (
            result.returncode == 0
            and report_id == stable_digest(body)
            and body.get("decision") == expected_decision == "READY"
            and body.get("status") == "passed"
        )
        projected = max(0, int(body.get("projected_exact_pcs", 0)))
        target = int(config["target"])
        gate = GateResult(
            status="passed" if passed else "blocked", decision="CONTINUE" if passed else "STOP",
            metrics=(CountMetric("projected_pcs", min(projected, target), target),),
            reasons=() if passed else (("STATE_DELTA_BLOCKED", 1),),
            result_artifact_roles=("audit.state_delta",),
        )
        return StageCandidate(gate, (self._artifact(context, "audit.state_delta", report),), result.attempts - 1)


def _config_path(config: IntegrationConfig, value: Any) -> Path:
    path = Path(str(value))
    return (config.path.parent / path).resolve(strict=True) if not path.is_absolute() else path.resolve(strict=True)


def _unit_strata(unit: MprojVerificationUnit) -> set[str]:
    strata: set[str] = set()
    manifest = mproj_semantic_repair_manifest(unit)
    strata.update(str(value) for value in manifest.get("semantic_features", ()))
    if manifest.get("integer_flag_steps"):
        strata.add("integer_flags")
    if unit.memory_accesses:
        strata.add("memory")
    if unit.required_fault_ids:
        strata.add("fault")
    if unit.required_path_outcome_ids:
        strata.add("control_flow")
    if any(cutpoint.entry_anchor_id is not None for cutpoint in unit.entry_cutpoints):
        strata.add("anchored_runtime")
    if any(
        str(operand.get("name", "")).lower() == "pc"
        for effect in unit.normalized_effects
        for operand in effect.get("operands", ())
        if isinstance(operand, Mapping)
    ):
        strata.add("pc_relative_data")
    source_mnemonics = [
        str(effect.get("mnemonic", "")).lower()
        for effect in unit.normalized_effects
        if effect.get("side") == "arm32_source"
    ]
    cache_mnemonics = [
        str(effect.get("mnemonic", "")).lower()
        for effect in unit.normalized_effects
        if effect.get("side") != "arm32_source"
    ]
    if any(name.startswith(("push", "pop", "ldm", "stm")) for name in source_mnemonics):
        strata.add("reordered_block_transfer")
    if unit.required_fault_ids and any(
        bool(access.get("writeback"))
        or str(access.get("writeback_mode", "")).lower() not in {"", "none"}
        for access in unit.memory_accesses
    ):
        strata.add("writeback_fault")
    if unit.required_path_outcome_ids and any(
        name.startswith(("push", "sub")) for name in source_mnemonics
    ):
        strata.add("stack_prefix_cfg")
    source_kinds = [
        str(effect.get("kind", "")).lower()
        for effect in unit.normalized_effects
        if effect.get("side") == "arm32_source"
    ]
    if any("store" in value for value in source_kinds) and any(
        "load" in value for value in source_kinds
    ):
        strata.add("prior_store_forwarded_load")
    if unit.memory_accesses:
        strata.add("ordinary_memory")
    if unit.paired_exits or any(
        cutpoint.entry_anchor_id is not None for cutpoint in unit.entry_cutpoints
    ):
        strata.add("runtime_exit")
    if any(name.startswith("vmrs") for name in source_mnemonics):
        strata.add("source_vmrs")
    if any(name.startswith(("vcmp", "vcmpe")) for name in source_mnemonics) and any(
        name.startswith("vmrs") for name in source_mnemonics
    ):
        strata.add("adjacent_vcmp_vmrs")
    if any(name.startswith(("ccmp", "ccmn")) for name in cache_mnemonics):
        strata.add("conditional_compare")
    if manifest.get("composite_vector_live_ins"):
        strata.add("composite_vector_live_ins")
    vector_names = {
        name
        for effect in unit.normalized_effects
        for operand in effect.get("operands", ())
        if isinstance(operand, Mapping)
        for name in (str(operand.get("name", "")).lower(),)
        if len(name) > 1 and name[0] in "sdqv" and name[1:].isdigit()
    }
    if len(vector_names) > 1:
        strata.add("overlapping_vector_projection")
    fp_opcodes = mproj_fp_unit_source_opcodes(unit.normalized_effects)
    if fp_opcodes:
        bases = tuple(opcode.base for opcode in fp_opcodes)
        compare_count = sum(
            base in {"vcmp", "vcmpe"} for base in bases
        )
        if not unit.memory_accesses and any(
            opcode.base
            in {"vabs", "vadd", "vdiv", "vmul", "vneg", "vnmul", "vsub"}
            and opcode.type_suffix == "f32"
            for opcode in fp_opcodes
        ):
            strata.add("fp_linear_f32")
        if any(
            opcode.type_suffix is not None
            and "f64" in opcode.type_suffix
            for opcode in fp_opcodes
        ):
            strata.add("fp_f64")
        if (
            compare_count
            and "vmrs" in bases
            and unit.required_path_outcome_ids
        ):
            strata.add("fp_compare_branch")
        if compare_count > 1 and "vmrs" in bases:
            strata.add("fp_multi_compare")
        if any(opcode.condition is not None for opcode in fp_opcodes):
            strata.add("fp_predicated")
        if any(base in {"vldr", "vstr"} for base in bases):
            strata.add("fp_scalar_memory")
            if unit.required_fault_ids:
                strata.add("fp_scalar_fault")
        structure_sizes = {
            int(access.get("access_size", 0))
            for access in unit.memory_accesses
            if isinstance(access.get("access_size"), int)
        }
        if any(base in {"vld1", "vst1"} for base in bases):
            if 8 in structure_sizes:
                strata.add("neon_structure_one_d")
            if 16 in structure_sizes:
                strata.add("neon_structure_two_d")
        if any(
            base in {"vmla", "vmls", "vnmla", "vnmls"}
            for base in bases
        ):
            strata.add("fp_expanded_accumulate")
    return strata


@dataclass(frozen=True, slots=True)
class CanarySelection:
    unit_ids: tuple[str, ...]
    affected_representative_ids: tuple[str, ...]
    control_ids: tuple[str, ...]
    missing_required_strata: tuple[str, ...]
    missing_control_strata: tuple[str, ...]


def _select_canary_units(
    *,
    units: tuple[MprojVerificationUnit, ...],
    affected_records: tuple[Mapping[str, Any], ...],
    canary: Mapping[str, Any],
    replacement_ids: set[str],
    accepted_promoted_ids: set[str],
    qualification: bool,
    progress_callback: Callable[[str, int, int], None] | None = None,
) -> CanarySelection:
    """Construct one deterministic canary before any artifact is written.

    A coverage repair includes its complete changed-plan set. A whole-cohort
    qualification instead selects one representative of every changed-plan
    feature; otherwise a backend-wide plan-version change would turn the
    canary into a duplicate full campaign. Its controls are current units
    whose verification-unit identities were already promoted by the accepted
    baseline. This keeps the control boundary at the immutable unit artifact
    even when every execution-plan identity changed.
    """

    by_id = {unit.unit_id: unit for unit in units}
    if len(by_id) != len(units):
        raise MprojIntegrationContractError("frozen canary cohort has duplicate units")
    all_unit_ids = set(by_id)

    strata_by_id: dict[str, set[str]] = {}
    if progress_callback is not None:
        progress_callback("classify-strata", 0, len(units))
    for completed, unit in enumerate(units, 1):
        strata_by_id[unit.unit_id] = _unit_strata(unit)
        if progress_callback is not None:
            progress_callback("classify-strata", completed, len(units))
    if progress_callback is not None:
        progress_callback("select-representatives-controls", 0, 1)
    affected_features_by_id: dict[str, set[str]] = {}
    for record in affected_records:
        unit_id = str(record.get("unit_id", ""))
        if unit_id not in by_id:
            raise MprojIntegrationContractError(
                "affected canary record names an unknown frozen unit"
            )
        raw_features = record.get("features", ())
        if not isinstance(raw_features, (list, tuple)) or not all(
            isinstance(value, str) and value for value in raw_features
        ):
            raise MprojIntegrationContractError(
                "affected canary record has invalid feature names"
            )
        features = set(raw_features)
        if not features.issubset(strata_by_id[unit_id]):
            raise MprojIntegrationContractError(
                "affected canary feature index differs from the frozen unit"
            )
        affected_features_by_id[unit_id] = features

    affected_ids = set(affected_features_by_id)
    affected_features = {
        feature
        for features in affected_features_by_id.values()
        for feature in features
    }
    selected = set(replacement_ids)
    selected.update(str(value) for value in canary.get("unit_ids", ()))
    unknown = selected - all_unit_ids
    if unknown:
        raise MprojIntegrationContractError(
            "canary selector names an unknown frozen unit"
        )

    representative_by_feature: dict[str, str] = {}
    first_by_stratum: dict[str, str] = {}
    # Index in frozen cohort order so ties retain the original first match.
    for unit in units:
        for feature in affected_features_by_id.get(unit.unit_id, ()):
            representative_by_feature.setdefault(feature, unit.unit_id)
        for stratum in strata_by_id[unit.unit_id]:
            first_by_stratum.setdefault(stratum, unit.unit_id)
    if qualification:
        selected.update(representative_by_feature.values())
    else:
        selected.update(affected_ids)

    explicit_strata = canary.get("strata", {})
    if not isinstance(explicit_strata, Mapping):
        raise MprojIntegrationContractError("canary.strata must be an object")
    missing_required: list[str] = []
    for raw_stratum in canary["required_strata"]:
        stratum = str(raw_stratum)
        explicit = explicit_strata.get(stratum)
        if explicit is not None:
            if not isinstance(explicit, str):
                raise MprojIntegrationContractError(
                    "canary stratum selector must be a unit ID"
                )
            if explicit not in by_id or stratum not in strata_by_id[explicit]:
                raise MprojIntegrationContractError(
                    "canary stratum selector does not have the named shape"
                )
            selected.add(explicit)
            continue
        match = first_by_stratum.get(stratum)
        if match is None:
            missing_required.append(stratum)
        else:
            selected.add(match)

    control_pool = (
        all_unit_ids & accepted_promoted_ids
        if qualification
        else all_unit_ids - affected_ids
    )
    control_by_feature: dict[str, str] = {}
    for unit in units:
        if unit.unit_id in control_pool:
            for feature in strata_by_id[unit.unit_id]:
                if (
                    feature in affected_features
                    and unit.unit_id != representative_by_feature.get(feature)
                ):
                    control_by_feature.setdefault(feature, unit.unit_id)
    control_ids: set[str] = set()
    missing_controls: list[str] = []
    for feature in sorted(affected_features):
        control = control_by_feature.get(feature)
        if control is None:
            missing_controls.append(feature)
        else:
            selected.add(control)
            control_ids.add(control)

    # Dependencies and declared successors are part of static membership.
    pending = list(selected)
    if progress_callback is not None:
        progress_callback("dependency-closure", 0, len(selected))
    completed = 0
    while pending:
        unit = by_id[pending.pop()]
        related = set(unit.entry_dependency_unit_ids)
        related.update(
            successor
            for paired in unit.paired_exits
            for successor in paired.successor_unit_ids
        )
        unknown_related = related - all_unit_ids
        if unknown_related:
            raise MprojIntegrationContractError(
                "canary dependency is outside frozen cohort"
            )
        for unit_id in sorted(related - selected):
            selected.add(unit_id)
            pending.append(unit_id)
        completed += 1
        if progress_callback is not None:
            progress_callback("dependency-closure", completed, completed + len(pending))

    return CanarySelection(
        unit_ids=tuple(unit.unit_id for unit in units if unit.unit_id in selected),
        affected_representative_ids=tuple(
            sorted(set(representative_by_feature.values()))
        ),
        control_ids=tuple(sorted(control_ids)),
        missing_required_strata=tuple(sorted(missing_required)),
        missing_control_strata=tuple(sorted(missing_controls)),
    )


class CanaryFreezeAdapter(BaseAdapter):
    name = "canary-freeze"
    adapter_id = "mproj-canary-freeze-v2"
    required_roles = (
        "audit.state_delta", "cohort.anchors", "cohort.units",
        "static.affected_units",
    )
    produced_roles = ("canary.anchors", "canary.manifest", "canary.units")

    def validate_result(
        self,
        candidate: Mapping[str, Any] | StageCandidate,
        output_catalog: ArtifactCatalog,
    ) -> GateResult:
        if (
            isinstance(candidate, StageCandidate)
            and candidate.gate.status == "blocked"
            and not candidate.artifacts
        ):
            return candidate.gate
        return super().validate_result(candidate, output_catalog)

    def execute(self, context: StageContext, event_sink: Any) -> StageCandidate:
        budget = self.launcher.resource_budget()
        interval = min(5.0, max(0.1, float(self.config.group("reporting")["progress_seconds"])))
        last_phase: str | None = None
        phase_started = time.monotonic()
        last_emitted = phase_started
        last_completed: int | None = None

        def progress(phase: str, completed: int, total: int) -> None:
            nonlocal last_phase, phase_started, last_emitted, last_completed
            now = time.monotonic()
            changed = phase != last_phase
            if changed:
                phase_started = now
            if (
                not changed
                and now - last_emitted < interval
                and (completed != total or completed == last_completed)
            ):
                return
            event_sink.emit({
                "kind": "progress",
                "stage": f"canary-freeze.{phase}",
                "status": "running",
                "items_completed": completed,
                "items_total": total,
                "work_completed": completed,
                "work_total": total,
                "active_workers": 1,
                "effective_cores": budget.worker_limit,
                "retries": 0,
                "eta_seconds": (
                    math.ceil((now - phase_started) * (total - completed) / completed)
                    if completed and total > completed and now > phase_started
                    else None
                ),
            })
            last_phase = phase
            last_emitted = now
            last_completed = completed

        def records(path: Path, phase: str):
            # Bytes provide a real denominator even for unindexed accepted
            # ledgers, without a preliminary scan. Conversion happens before
            # read_jsonl reports the consumed input; labels make the unit clear.
            return read_jsonl(
                path,
                progress_callback=lambda done, total: progress(f"{phase}-bytes", done, total),
            )

        units = tuple(
            MprojVerificationUnit.from_record(record)
            for record in records(context.input_path("cohort.units"), "load-cohort")
        )
        by_id = {unit.unit_id: unit for unit in units}
        canary = self.config.group("canary")
        replacement_ids = {
            str(selector["expected_new_unit_id"])
            for selector in self.config.values["replacement_selectors"]
        }
        affected_records = tuple(
            records(
                context.run_root
                / context.input_catalog.artifact("static.affected_units").relative_path,
                "load-affected",
            )
        )
        prior_units = tuple(
            MprojVerificationUnit.from_record(record)
            for record in records(self.config.accepted_path("units"), "load-prior-units")
        )
        prior_evidence = tuple(
            MprojVerificationUnitEvidence.from_record(record)
            for record in records(self.config.accepted_path("evidence"), "load-prior-evidence")
        )
        progress("source-boundary", 0, 1)
        require_mproj_source_boundary(
            (*prior_units, *units),
            source_sha256=sha256_file(self.config.artifact_path("source")),
        )
        prior_promoted = validate_mproj_accepted_verification_unit_evidence(
            units=prior_units, evidence=prior_evidence, progress_callback=progress
        )
        qualification = (
            self.config.group("campaign").get("purpose", "coverage")
            == "qualification"
        )
        selection = _select_canary_units(
            units=units,
            affected_records=affected_records,
            canary=canary,
            replacement_ids=replacement_ids,
            accepted_promoted_ids=set(prior_promoted),
            qualification=qualification,
            progress_callback=progress,
        )
        failure_reasons: list[tuple[str, int]] = []
        if selection.missing_required_strata:
            failure_reasons.append(
                ("CANARY_STRATUM_MISSING", len(selection.missing_required_strata))
            )
        if selection.missing_control_strata:
            failure_reasons.append(
                ("CANARY_CONTROL_MISSING", len(selection.missing_control_strata))
            )
        if not selection.unit_ids:
            failure_reasons.append(("CANARY_EMPTY", 1))
        if failure_reasons:
            gate = GateResult(
                status="blocked",
                decision="STOP",
                metrics=tuple(sorted((
                    CountMetric(
                        "strata",
                        len(canary["required_strata"])
                        - len(selection.missing_required_strata),
                        len(canary["required_strata"]),
                    ),
                    CountMetric(
                        "controls",
                        len(selection.control_ids),
                        len(selection.control_ids)
                        + len(selection.missing_control_strata),
                    ),
                ), key=lambda metric: metric.name)),
                reasons=tuple(sorted(failure_reasons)),
                result_artifact_roles=(),
            )
            return StageCandidate(gate, ())

        selected = set(selection.unit_ids)
        selected_units = tuple(by_id[unit_id] for unit_id in selection.unit_ids)
        required_anchor_ids = {
            cutpoint.entry_anchor_id
            for unit in selected_units for cutpoint in unit.entry_cutpoints
            if cutpoint.entry_anchor_id is not None
        }
        all_anchors = tuple(records(context.input_path("cohort.anchors"), "load-anchors"))
        selected_anchors = [record for record in all_anchors if str(record.get("anchor_id")) in required_anchor_ids]
        root = context.attempt_root / "canary"
        root.mkdir(parents=True, exist_ok=False)
        units_path = root / "units.jsonl.gz"
        anchors_path = root / "anchors.jsonl.gz"
        manifest = root / "manifest.json"
        def unit_records():
            progress("write-units", 0, len(selected_units))
            for completed, unit in enumerate(selected_units, 1):
                yield unit.as_record()
                progress("write-units", completed, len(selected_units))

        write_gzip_jsonl(units_path, unit_records())
        progress("write-anchors", 0, 1)
        write_gzip_jsonl(anchors_path, selected_anchors)
        progress("measure-exact-pcs", 0, 1)
        canary_pcs = {
            instruction.identity
            for unit in selected_units
            for instruction in unit.source_instructions
        }
        prior_pcs = {
            instruction.identity
            for unit in prior_promoted.values()
            for instruction in unit.source_instructions
        }
        pc_count = len(canary_pcs)
        marginal_pc_count = len(canary_pcs - prior_pcs)
        body = {
            "schema_version": 1, "status": "passed",
            "units": len(selected_units), "raw_exact_pcs": pc_count,
            "marginal_exact_pcs": marginal_pc_count,
            "required_strata": sorted(str(value) for value in canary["required_strata"]),
            "missing_strata": [],
            "affected_units": len(affected_records),
            "affected_representatives": len(selection.affected_representative_ids),
            "unchanged_controls": len(selection.control_ids),
            "control_basis": (
                "accepted_promoted_unit_identity"
                if qualification
                else "current_plan_unaffected"
            ),
            "repaired_units": len(selected & replacement_ids),
        }
        write_json(manifest, {**body, "manifest_id": stable_digest(body)})
        gate = GateResult(
            status="passed", decision="CONTINUE",
            metrics=(
                CountMetric("controls", len(selection.control_ids), len(selection.control_ids)),
                CountMetric("marginal_pcs", marginal_pc_count, marginal_pc_count),
                CountMetric("raw_pcs", pc_count, pc_count),
                CountMetric("strata", len(canary["required_strata"]), len(canary["required_strata"])),
                CountMetric("units", len(selected_units), len(selected_units)),
            ),
            reasons=(),
            result_artifact_roles=tuple(sorted(self.produced_roles)),
        )
        artifact_values = []
        progress("publish-artifacts", 0, 3)
        for role, path in (
            ("canary.anchors", anchors_path),
            ("canary.manifest", manifest),
            ("canary.units", units_path),
        ):
            artifact_values.append(self._artifact(context, role, path))
            progress("publish-artifacts", len(artifact_values), 3)
        return StageCandidate(gate, tuple(sorted(artifact_values, key=lambda item: item.role)))


class CampaignAdapter(BaseAdapter):
    resource_class = "intense"
    retry_class = "resource"
    produced_roles = ("campaign.evidence", "campaign.state")

    def __init__(self, *args: Any, canary: bool, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.canary = canary
        if canary:
            self.name = "canary-campaign"
            self.adapter_id = "mproj-campaign-v1"
            self.required_roles = ("canary.anchors", "canary.units")
            self.produced_roles = ("canary.evidence", "canary.state")
        else:
            self.name = "full-campaign"
            self.adapter_id = "mproj-campaign-v1"
            self.required_roles = ("canary.state", "cohort.anchors", "cohort.units")

    def execute(self, context: StageContext, event_sink: Any) -> StageCandidate:
        group = self.config.group("canary" if self.canary else "campaign_run")
        prefix = "canary" if self.canary else "cohort"
        root = context.attempt_root / ("canary-campaign" if self.canary else "campaign")
        budget = self.launcher.resource_budget()
        requested = self.config.group("resources")["workers"]
        configured_workers = budget.worker_limit if requested == "auto" else min(int(requested), budget.worker_limit)
        minimum = int(self.config.group("resources")["minimum_workers"])
        if configured_workers < minimum:
            raise InsufficientIntegrationMemory("effective resources are below minimum workers")
        argv = [
            sys.executable, str(TOOLS_ROOT / "mproj_unit_campaign_run.py"),
            str(self.config.artifact_path("source")), str(self.config.artifact_path("cache")),
            str(context.run_root / context.input_catalog.artifact(f"{prefix}.units").relative_path),
            str(context.run_root / context.input_catalog.artifact(f"{prefix}.anchors").relative_path),
            "--runtime", str(self.config.artifact_path("runtime")),
            "--output", str(root), "--shard-count", str(group["shard_count"]),
            "--workers", str(configured_workers),
            "--progress-seconds", str(self.config.group("reporting")["progress_seconds"]),
            "--max-resource-attempts", str(self.config.group("orchestration")["max_resource_attempts"]),
            "--minimum-forward-percent", str(group["minimum_forward_percent"]),
            "--execution-artifact-mode", str(group["execution_artifact_mode"]),
        ]
        if self.canary:
            argv.append("--disable-unit-result-cache")
        else:
            argv.extend((
                "--unit-result-cache", str(self.config.artifact_path("unit_result_cache")),
                "--unit-result-cache-baseline-plans", str(self.config.artifact_path("unit_result_cache_baseline_plans")),
            ))
        if self.config.group("campaign_run").get("max_units_per_shard") is not None:
            argv.extend(("--max-units-per-shard", str(self.config.group("campaign_run")["max_units_per_shard"])))
        argv.extend(_instruction_limit_argv(self.config))
        result = self.launcher.run(
            argv,
            attempt_root=context.attempt_root,
            workers_argument=configured_workers,
            progress_callback=event_sink.emit,
            isolate_output_namespace=True,
        )
        state_path = root / "campaign-state.json"
        state = read_json(state_path)
        evidence_path = authoritative_campaign_evidence(root, state)
        units = tuple(MprojVerificationUnit.from_record(record) for record in read_jsonl(context.run_root / context.input_catalog.artifact(f"{prefix}.units").relative_path))
        evidence = tuple(MprojVerificationUnitEvidence.from_record(record) for record in read_jsonl(evidence_path))
        exact = measure_mproj_verification_unit_exact_pc_gate(units=units, evidence=evidence)
        promoted_units = validate_mproj_verification_unit_evidence(
            units=units, evidence=evidence
        )
        prior_units = tuple(
            MprojVerificationUnit.from_record(record)
            for record in read_jsonl(self.config.accepted_path("units"))
        )
        prior_evidence = tuple(
            MprojVerificationUnitEvidence.from_record(record)
            for record in read_jsonl(self.config.accepted_path("evidence"))
        )
        prior_promoted = validate_mproj_accepted_verification_unit_evidence(
            units=prior_units, evidence=prior_evidence
        )
        prior_pcs = {
            instruction.identity
            for unit in prior_promoted.values()
            for instruction in unit.source_instructions
        }
        cohort_pcs = {
            instruction.identity
            for unit in units
            for instruction in unit.source_instructions
        }
        promoted_pcs = {
            instruction.identity
            for unit in promoted_units.values()
            for instruction in unit.source_instructions
        }
        marginal_total = len(cohort_pcs - prior_pcs)
        marginal_promoted = len((promoted_pcs - prior_pcs) & (cohort_pcs - prior_pcs))
        expected_version = str(self.config.group("campaign")["expected_campaign_version"])
        expected_backend = str(self.config.group("campaign")["expected_backend_id"])
        passed = (
            state.get("status") == "passed"
            and state.get("campaign_version") == expected_version
            and state.get("backend_id") == expected_backend
            and bool(state.get("reverse_artifacts_byte_identical"))
            and bool(state.get("merged_artifacts_byte_identical"))
            and exact == {key: state[key] for key in ("units", "promoted_units", "exact_pcs", "promoted_exact_pcs", "forward_percent")}
            and int(exact["promoted_exact_pcs"]) == int(exact["exact_pcs"])
            and marginal_promoted == marginal_total
        )
        roles = tuple(sorted(self.produced_roles))
        gate = GateResult(
            status="passed" if passed else "blocked", decision="CONTINUE" if passed else "STOP",
            metrics=(
                CountMetric("marginal_pcs", marginal_promoted, marginal_total),
                CountMetric("raw_pcs", int(exact["promoted_exact_pcs"]), int(exact["exact_pcs"])),
                CountMetric("units", int(exact["promoted_units"]), int(exact["units"])),
            ),
            reasons=() if passed else (("CAMPAIGN_GATE_FAILED", 1),),
            result_artifact_roles=roles,
        )
        role_prefix = "canary" if self.canary else "campaign"
        artifacts = tuple(sorted((self._artifact(context, f"{role_prefix}.evidence", evidence_path), self._artifact(context, f"{role_prefix}.state", state_path)), key=lambda item: item.role))
        resource_summary_path = root / "campaign-resource-summary.json"
        resource_summaries = (
            read_json(resource_summary_path)
            if resource_summary_path.is_file()
            else {}
        )
        authoritative_summary = (
            resource_summaries.get(
                state.get("authoritative_forward_phase", "forward").replace("-", "_"),
                {},
            )
            if isinstance(resource_summaries, Mapping)
            else {}
        )
        cache_summary = state.get("unit_result_cache", {})
        event_sink.emit(
            {
                "kind": "progress",
                "stage": self.name,
                "status": "running",
                "items_completed": int(authoritative_summary.get("items_completed", state.get("shard_count", 1))),
                "items_total": int(authoritative_summary.get("items_total", state.get("shard_count", 1))),
                "work_completed": int(authoritative_summary.get("work_completed", 1)),
                "work_total": int(authoritative_summary.get("work_total", 1)),
                "active_workers": 0,
                "effective_cores": budget.effective_cores,
                "cpu_cores": authoritative_summary.get("average_cpu_cores"),
                "rss_bytes": authoritative_summary.get("peak_process_group_rss_bytes"),
                "retries": sum(
                    int(item.get("resource_retries", 0))
                    for item in resource_summaries.values()
                    if isinstance(item, Mapping)
                ) if isinstance(resource_summaries, Mapping) else 0,
                "cache_hits": int(cache_summary.get("hits", 0)) if isinstance(cache_summary, Mapping) else 0,
                "cache_misses": int(cache_summary.get("misses", 0)) if isinstance(cache_summary, Mapping) else 0,
                "cache_rejected": int(cache_summary.get("rejected_entries", 0)) if isinstance(cache_summary, Mapping) else 0,
                "eta_seconds": None,
            }
        )
        return StageCandidate(gate, artifacts, result.attempts - 1)


class AcceptAdapter(BaseAdapter):
    """Protected acceptance artifact/gate contract."""

    name = "accept"
    adapter_id = "mproj-accept-v1"
    required_roles = ("campaign.evidence", "campaign.state", "cohort.units")
    produced_roles = (
        "accept.evidence",
        "accept.input_binding",
        "accept.ledger_report",
        "accept.units",
    )

    def execute(self, context: StageContext, event_sink: Any) -> StageCandidate:
        campaign_state_path = context.input_path("campaign.state")
        campaign_evidence_path = context.input_path("campaign.evidence")
        cohort_units_path = context.input_path("cohort.units")
        campaign_state = read_json(campaign_state_path)
        authoritative_evidence = authoritative_campaign_evidence(
            campaign_state_path.parent, campaign_state
        )
        if authoritative_evidence.resolve() != campaign_evidence_path.resolve():
            raise MprojIntegrationContractError(
                "protected acceptance received non-authoritative campaign evidence"
            )
        if (
            campaign_state.get("status") != "passed"
            or not campaign_state.get("reverse_artifacts_byte_identical")
            or not campaign_state.get("merged_artifacts_byte_identical")
        ):
            raise MprojIntegrationContractError("campaign gate is incomplete")
        cohort = tuple(
            MprojVerificationUnit.from_record(record)
            for record in read_jsonl(cohort_units_path)
        )
        evidence = tuple(
            MprojVerificationUnitEvidence.from_record(record)
            for record in read_jsonl(campaign_evidence_path)
        )
        promoted = validate_mproj_verification_unit_evidence(
            units=cohort, evidence=evidence
        )
        if len(promoted) != len(cohort):
            raise MprojIntegrationContractError(
                "protected campaign cohort is not fully promoted"
            )

        prior_units_path = self.config.accepted_path("units")
        prior_evidence_path = self.config.accepted_path("evidence")
        prior_units = tuple(
            MprojVerificationUnit.from_record(record)
            for record in read_jsonl(prior_units_path)
        )
        prior_evidence = tuple(
            MprojVerificationUnitEvidence.from_record(record)
            for record in read_jsonl(prior_evidence_path)
        )
        require_mproj_source_boundary(
            (*prior_units, *cohort),
            source_sha256=sha256_file(self.config.artifact_path("source")),
        )
        prior_promoted = validate_mproj_accepted_verification_unit_evidence(
            units=prior_units, evidence=prior_evidence
        )
        prior_pcs = {
            instruction.identity
            for unit in prior_promoted.values()
            for instruction in unit.source_instructions
        }
        campaign_pcs = {
            instruction.identity
            for unit in promoted.values()
            for instruction in unit.source_instructions
        }
        expected_prior = int(
            self.config.group("accepted_baseline")["expected_prior_exact_pcs"]
        )
        expected_marginal = int(
            self.config.group("static_gate")["expected_marginal_exact_pcs"]
        )
        measured_marginal = len(campaign_pcs - prior_pcs)
        if len(prior_pcs) != expected_prior or measured_marginal != expected_marginal:
            raise MprojIntegrationContractError(
                "protected exact-PC baseline or marginal gate differs"
            )
        expected_exact = expected_prior + expected_marginal
        accepted = self.config.group("accepted_baseline")
        denominator = int(accepted["denominator"])
        if expected_exact > denominator:
            raise MprojIntegrationContractError("accepted exact-PC count exceeds denominator")

        prior_boundaries = (
            sha256_file(prior_units_path), sha256_file(prior_evidence_path)
        )
        argv = [
            sys.executable,
            str(TOOLS_ROOT / "mproj_unit_campaign_accept.py"),
            str(prior_units_path),
            str(prior_evidence_path),
            str(cohort_units_path),
            str(campaign_evidence_path),
            "--campaign-state", str(campaign_state_path),
            "--coverage-scope", str(self.config.accepted_path("coverage_scope")),
            "--library", str(accepted["library"]),
            "--library-key", str(accepted["library_key"]),
            "--denominator", str(denominator),
            "--output", str(context.run_root),
        ]
        for library in accepted["other_libraries"]:
            argv.extend((
                "--other-library", str(library["key"]),
                str(library["exact"]), str(library["denominator"]),
            ))
        result = self.launcher.run(argv, attempt_root=context.attempt_root)
        if prior_boundaries != (
            sha256_file(prior_units_path), sha256_file(prior_evidence_path)
        ):
            raise MprojIntegrationContractError(
                "prior accepted ledger changed during protected acceptance"
            )

        accepted_units_path = context.run_root / "accepted-units.jsonl.gz"
        accepted_evidence_path = context.run_root / "accepted-evidence.jsonl.gz"
        ledger_report_path = context.run_root / "coverage-ledger-report.json"
        if expected_marginal == 0:
            if not set(promoted) <= set(prior_promoted):
                raise MprojIntegrationContractError(
                    "zero-marginal qualification contains noncanonical units"
                )
            write_gzip_jsonl(
                accepted_units_path, read_jsonl(prior_units_path)
            )
            write_gzip_jsonl(
                accepted_evidence_path, read_jsonl(prior_evidence_path)
            )
        accepted_units = tuple(
            MprojVerificationUnit.from_record(record)
            for record in read_jsonl(accepted_units_path)
        )
        accepted_evidence = tuple(
            MprojVerificationUnitEvidence.from_record(record)
            for record in read_jsonl(accepted_evidence_path)
        )
        accepted_promoted = validate_mproj_accepted_verification_unit_evidence(
            units=accepted_units, evidence=accepted_evidence
        )
        accepted_pcs = {
            instruction.identity
            for unit in accepted_promoted.values()
            for instruction in unit.source_instructions
        }
        ledger = read_json(ledger_report_path)
        ledger_body = dict(ledger)
        ledger_identity = ledger_body.pop("report_id", None)
        passed = (
            ledger_identity == stable_digest(ledger_body)
            and int(ledger.get("previous_accepted_exact_pcs", -1)) == expected_prior
            and int(ledger.get("marginal_added_exact_pcs", -1)) == expected_marginal
            and int(ledger.get("accepted_exact_pcs", -1)) == expected_exact
            and len(accepted_pcs) == expected_exact
        )
        if not passed:
            raise MprojIntegrationContractError("accepted ledger revalidation failed")
        binding_body = {
            "schema_version": 1,
            "campaign_state_id": str(context.invocation["campaign_state_id"]),
            "campaign_receipt_id": str(context.invocation["campaign_receipt_id"]),
            "prior_accepted_exact_pcs": expected_prior,
        }
        binding_path = context.run_root / "acceptance-input-binding.json"
        write_json(
            binding_path,
            {**binding_body, "binding_id": stable_digest(binding_body)},
        )
        artifacts = tuple(sorted((
            self._artifact(context, "accept.evidence", accepted_evidence_path),
            self._artifact(context, "accept.input_binding", binding_path),
            self._artifact(context, "accept.ledger_report", ledger_report_path),
            self._artifact(context, "accept.units", accepted_units_path),
        ), key=lambda item: item.role))
        gate = GateResult(
            status="passed", decision="CONTINUE",
            metrics=(CountMetric("accepted_pcs", expected_exact, denominator),),
            result_artifact_roles=tuple(item.role for item in artifacts),
        )
        return StageCandidate(gate, artifacts, result.attempts - 1)


class CoverageAdapter(BaseAdapter):
    """Protected exact-coverage artifact/gate contract."""

    name = "coverage"
    adapter_id = "mproj-coverage-v1"
    required_roles = ("accept.evidence", "accept.ledger_report", "accept.units")
    produced_roles = ("coverage.exact_e3",)

    def execute(self, context: StageContext, event_sink: Any) -> StageCandidate:
        ledger = read_json(context.input_path("accept.ledger_report"))
        expected_exact = int(ledger.get("accepted_exact_pcs", -1))
        coverage_path = context.run_root / "exact-e3-coverage-summary.json"
        coverage = read_json(coverage_path)
        accepted = self.config.group("accepted_baseline")
        library_key = str(accepted["library_key"])
        primary = coverage.get(library_key)
        combined = coverage.get("combined")
        expected_combined_exact = expected_exact + sum(
            int(item["exact"]) for item in accepted["other_libraries"]
        )
        expected_combined_denominator = int(accepted["denominator"]) + sum(
            int(item["denominator"]) for item in accepted["other_libraries"]
        )
        passed = (
            isinstance(primary, Mapping)
            and int(primary.get("exact", -1)) == expected_exact
            and int(primary.get("denominator", -1)) == int(accepted["denominator"])
            and isinstance(combined, Mapping)
            and int(combined.get("exact", -1)) == expected_combined_exact
            and int(combined.get("denominator", -1)) == expected_combined_denominator
        )
        if not passed:
            raise MprojIntegrationContractError("exact coverage revalidation failed")
        artifact = self._artifact(context, "coverage.exact_e3", coverage_path)
        gate = GateResult(
            status="passed", decision="CONTINUE",
            metrics=(CountMetric(
                "combined_pcs", expected_combined_exact,
                expected_combined_denominator,
            ),),
            result_artifact_roles=("coverage.exact_e3",),
        )
        return StageCandidate(gate, (artifact,))


ADAPTER_FACTORIES: Mapping[str, Callable[..., BaseAdapter]] = {
    "mproj-freeze-v1": FreezeAdapter,
    "mproj-prioritize-v1": PrioritizeAdapter,
    "mproj-static-plan-v1": StaticPlanAdapter,
    "mproj-semantic-preflight-v3-audited": SemanticPreflightAdapter,
    "mproj-state-delta-v2-before-execution": StateDeltaAdapter,
    "mproj-canary-freeze-v2": CanaryFreezeAdapter,
    "mproj-accept-v1": AcceptAdapter,
    "mproj-coverage-v1": CoverageAdapter,
}


def adapter_for(
    config: IntegrationConfig,
    stage: str,
    *,
    launcher: ProcessLauncher | None = None,
    freeze_plan: FreezePlan | None = None,
) -> BaseAdapter:
    adapter_id = str(config.group("orchestration")["adapters"][stage])
    if stage in {"canary-campaign", "full-campaign"}:
        if adapter_id != "mproj-campaign-v1":
            raise MprojIntegrationContractError(f"unknown adapter {adapter_id!r}")
        return CampaignAdapter(
            config, launcher=launcher, freeze_plan=freeze_plan,
            canary=stage == "canary-campaign",
        )
    factory = ADAPTER_FACTORIES.get(adapter_id)
    if factory is None:
        raise MprojIntegrationContractError(f"unknown adapter {adapter_id!r}")
    adapter = factory(config, launcher=launcher, freeze_plan=freeze_plan)
    if adapter.name != stage:
        raise MprojIntegrationContractError("configured adapter stage mismatch")
    return adapter

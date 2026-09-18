"""Canonical campaign and acceptance adapter for the Dynarmic pilot.

This module extends the existing verification lifecycle at the Dynarmic
backend boundary.  It does not turn Dynarmic records into Mproj units and it
does not add a second source-coverage ledger.  A campaign is executable only
when its complete statically admitted source cohort is bound to target
boundaries before execution.
"""

from __future__ import annotations

import time
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from .mproj_integration_artifacts import artifact_reference
from .mproj_integration_contracts import (
    ArtifactCatalog,
    CountMetric,
    GateResult,
    MprojIntegrationContractError,
    StageContext,
    StageDescription,
)
from .mproj_integration_stage_base import StageCandidate
from .dynarmic_verification_adapter import (
    DYNARMIC_BACKEND,
    DYNARMIC_PROFILE,
    DynarmicQualificationEvidence,
    DynarmicQualificationSpecification,
    DynarmicVerificationBoundary,
    dynarmic_evidence_execution_bytes,
    execute_dynarmic_evidence_shard,
    merge_dynarmic_evidence,
    replay_dynarmic_evidence,
    serialize_dynarmic_evidence,
    validate_dynarmic_evidence,
)
from .io import read_json, stable_digest, write_json
from .progress_reporting import ProgressReporter
from .verification_boundary import VerificationBoundaryError
from .verification_evidence import measure_exact_source_gate


DYNARMIC_CAMPAIGN_SCHEMA_VERSION = 1
DYNARMIC_CAMPAIGN_VERSION = "dynarmic-a32-qualification-campaign-v1"
DYNARMIC_PROGRESS_SCHEMA_VERSION = 1
_DYNARMIC_PROGRESS_STAGE_TOTAL = 4


def _progress_label(name: str, completed: int, total: int) -> str:
    return f"{name}({completed}/{total})"


def _print_progress(value: str) -> None:
    print(value, flush=True)


class DynarmicCampaignProgress:
    """Persist and publish bounded live progress for one Dynarmic campaign.

    The progress file is operational state only: it contains no campaign,
    artifact, or digest identities.  Remote reporting is best effort and the
    shared reporter performs the required ``GET /health`` probe before its
    first ``POST /progress``.  A failed probe or request only disables remote
    reporting; local output and campaign execution continue.
    """

    def __init__(
        self,
        progress_path: Path | None = None,
        *,
        remote_enabled: bool = True,
        remote: ProgressReporter | None = None,
        started_at: float | None = None,
        interval_seconds: float = 10.0,
        workers: int = 1,
        output: Callable[[str], None] | None = _print_progress,
    ) -> None:
        if interval_seconds < 0:
            raise ValueError("interval_seconds must be nonnegative")
        if workers < 1:
            raise ValueError("workers must be positive")
        self.progress_path = progress_path
        self.started_at = time.monotonic() if started_at is None else started_at
        self.interval_seconds = float(interval_seconds)
        self.workers = int(workers)
        self.output = output
        if remote is not None:
            self.remote = remote
        elif remote_enabled:
            try:
                self.remote = ProgressReporter(
                    script_name="dynarmic-campaign",
                    started_at=self.started_at,
                )
            except Exception:
                self.remote = None
        else:
            self.remote = None
        self._last_output: float | None = None
        self._last_remote: float | None = None
        self._last_stage: str | None = None
        self._last_phase: str | None = None

    @staticmethod
    def _base_label(value: object) -> str:
        return str(value).split("(", 1)[0]

    @staticmethod
    def _percent(completed: int, total: int) -> float:
        if total <= 0:
            return 100.0
        return min(100.0, max(0.0, completed * 100.0 / total))

    def __call__(self, event: Mapping[str, Any]) -> None:
        record = dict(event)
        now = time.monotonic()
        if self.progress_path is not None:
            try:
                write_json(self.progress_path, record)
            except OSError:
                # Progress is ancillary and must not turn a valid campaign
                # into a failed execution because its status file is unwritable.
                pass

        stage = str(record.get("stage", "dynarmic-campaign(0/0)"))
        phase = str(record.get("phase", "unknown(0/0)"))
        stage_key = self._base_label(stage)
        phase_key = self._base_label(phase)
        status = str(record.get("status", "running"))
        transitioned = stage_key != self._last_stage or phase_key != self._last_phase
        terminal = status in {"passed", "blocked", "failed"}
        due = (
            self._last_output is None
            or now - self._last_output >= self.interval_seconds
        )
        if self.output is not None and (transitioned or due or terminal):
            items_completed = int(record.get("items_completed", 0))
            items_total = int(record.get("items_total", 0))
            work_completed = int(record.get("work_completed", 0))
            work_total = int(record.get("work_total", 0))
            line = (
                f"stage={stage} phase={phase} status={status} "
                f"items={items_completed}/{items_total} "
                f"progress={self._percent(items_completed, items_total):.1f}% "
                f"work={self._percent(work_completed, work_total):.1f}% "
                f"work_items={work_completed}/{work_total} "
                f"cores={self.workers}/{self.workers} "
                f"elapsed_seconds={now - self.started_at:.3f}"
            )
            eta = record.get("eta_seconds")
            if eta is not None:
                line += f" eta={int(eta)}s"
            self.output(line)
            self._last_output = now

        remote_due = (
            self._last_remote is None
            or now - self._last_remote >= self.interval_seconds
        )
        if self.remote is not None and (transitioned or remote_due or terminal):
            try:
                sent = self.remote.report(
                    stage=stage,
                    phase=phase,
                    progress=self._percent(
                        int(record.get("items_completed", 0)),
                        int(record.get("items_total", 0)),
                    ),
                    uptime=now - self.started_at,
                    eta=record.get("eta_seconds"),
                    cpus_active=self.workers,
                    cpus_total=self.workers,
                    total_progress_all_tasks=record.get("overall_percent", 0.0),
                )
            except Exception:
                sent = False
            self._last_remote = now
            if not sent:
                # ProgressReporter itself also disables failed senders.  Drop
                # the reference so injected reporters get the same contract.
                self.remote = None
        self._last_stage = stage_key
        self._last_phase = phase_key


def _source_key(value: object) -> tuple[str, int, str, int]:
    if not isinstance(value, (tuple, list)) or len(value) != 4:
        raise VerificationBoundaryError(
            "DYNARMIC_CAMPAIGN_SOURCE_KEY", "source key is malformed"
        )
    artifact, pc, mode, width = value
    if (
        not isinstance(artifact, str)
        or not artifact
        or type(pc) is not int
        or not 0 <= pc <= 0xFFFFFFFF
        or mode != "arm"
        or width != 4
    ):
        raise VerificationBoundaryError(
            "DYNARMIC_CAMPAIGN_SOURCE_KEY", "source key is outside the pilot"
        )
    return artifact, pc, mode, width


@dataclass(frozen=True, slots=True)
class DynarmicCampaignPlan:
    """Predeclared executable cohort and its exact-PC gate."""

    backend: str
    campaign_version: str
    profile: str
    source_artifact_identity: str
    specifications: tuple[DynarmicQualificationSpecification, ...]
    predeclared_source_keys: tuple[tuple[str, int, str, int], ...]
    accepted_source_keys: tuple[tuple[str, int, str, int], ...]
    remaining_exact_pcs: int
    marginal_threshold: int

    def __post_init__(self) -> None:
        if (
            self.backend != DYNARMIC_BACKEND
            or self.campaign_version != DYNARMIC_CAMPAIGN_VERSION
            or self.profile != DYNARMIC_PROFILE
            or not self.source_artifact_identity
            or not self.specifications
            or tuple(sorted(self.specifications, key=lambda item: item.target_identity))
            != self.specifications
            or len({item.target_identity for item in self.specifications})
            != len(self.specifications)
            or type(self.remaining_exact_pcs) is not int
            or self.remaining_exact_pcs <= 0
            or type(self.marginal_threshold) is not int
            or self.marginal_threshold <= 0
        ):
            raise VerificationBoundaryError(
                "DYNARMIC_CAMPAIGN_PLAN", "campaign plan is malformed"
            )
        selected = tuple(sorted(_source_key(item) for item in self.predeclared_source_keys))
        accepted = tuple(sorted(_source_key(item) for item in self.accepted_source_keys))
        if (
            len(set(selected)) != len(selected)
            or len(set(accepted)) != len(accepted)
            or not set(accepted) <= set(selected)
            or any(item[0] != self.source_artifact_identity for item in (*selected, *accepted))
        ):
            raise VerificationBoundaryError(
                "DYNARMIC_CAMPAIGN_PLAN", "source cohort is not identity-bound"
            )
        specification_keys = {
            _source_key(key)
            for item in self.specifications
            for key in item.source_instruction_keys
        }
        if any(item[0] != self.source_artifact_identity for item in specification_keys):
            raise VerificationBoundaryError(
                "DYNARMIC_CAMPAIGN_PLAN", "specification source identity differs"
            )
        if specification_keys != set(selected):
            raise VerificationBoundaryError(
                "DYNARMIC_CAMPAIGN_PLAN", "target specifications do not cover the cohort"
            )
        object.__setattr__(self, "predeclared_source_keys", selected)
        object.__setattr__(self, "accepted_source_keys", accepted)

    @classmethod
    def create(
        cls,
        *,
        source_artifact_identity: str,
        specifications: Iterable[DynarmicQualificationSpecification],
        predeclared_source_keys: Iterable[tuple[str, int, str, int]],
        accepted_source_keys: Iterable[tuple[str, int, str, int]],
        remaining_exact_pcs: int,
        marginal_threshold: int = 10_000,
    ) -> "DynarmicCampaignPlan":
        return cls(
            DYNARMIC_BACKEND,
            DYNARMIC_CAMPAIGN_VERSION,
            DYNARMIC_PROFILE,
            source_artifact_identity,
            tuple(sorted(specifications, key=lambda item: item.target_identity)),
            tuple(predeclared_source_keys),
            tuple(accepted_source_keys),
            remaining_exact_pcs,
            marginal_threshold,
        )

    def as_record(self) -> dict[str, Any]:
        return {
            "schema_version": DYNARMIC_CAMPAIGN_SCHEMA_VERSION,
            "backend": self.backend,
            "campaign_version": self.campaign_version,
            "profile": self.profile,
            "source_artifact_identity": self.source_artifact_identity,
            "specifications": [item.as_record() for item in self.specifications],
            "predeclared_source_keys": [list(item) for item in self.predeclared_source_keys],
            "accepted_source_keys": [list(item) for item in self.accepted_source_keys],
            "remaining_exact_pcs": self.remaining_exact_pcs,
            "marginal_threshold": self.marginal_threshold,
        }

    @classmethod
    def from_record(cls, record: object) -> "DynarmicCampaignPlan":
        required = {
            "schema_version", "backend", "campaign_version", "profile",
            "source_artifact_identity", "specifications", "predeclared_source_keys",
            "accepted_source_keys", "remaining_exact_pcs", "marginal_threshold",
        }
        if not isinstance(record, dict) or set(record) != required:
            raise VerificationBoundaryError(
                "DYNARMIC_CAMPAIGN_PLAN", "campaign plan record is malformed"
            )
        if record["schema_version"] != DYNARMIC_CAMPAIGN_SCHEMA_VERSION:
            raise VerificationBoundaryError(
                "DYNARMIC_CAMPAIGN_PLAN", "campaign plan schema is unsupported"
            )
        try:
            return cls(
                str(record["backend"]),
                str(record["campaign_version"]),
                str(record["profile"]),
                str(record["source_artifact_identity"]),
                tuple(
                    DynarmicQualificationSpecification.from_record(item)
                    for item in record["specifications"]
                ),
                tuple(tuple(item) for item in record["predeclared_source_keys"]),
                tuple(tuple(item) for item in record["accepted_source_keys"]),
                record["remaining_exact_pcs"],
                record["marginal_threshold"],
            )
        except (KeyError, TypeError, ValueError) as error:
            raise VerificationBoundaryError(
                "DYNARMIC_CAMPAIGN_PLAN", "campaign plan values are malformed"
            ) from error


@dataclass(frozen=True, slots=True)
class DynarmicCampaignResult:
    plan: DynarmicCampaignPlan
    evidence: tuple[DynarmicQualificationEvidence, ...]
    gate: dict[str, Any]
    report: dict[str, Any]

    @property
    def state_identity(self) -> str:
        return str(self.report["state_identity"])

    def as_record(self) -> dict[str, Any]:
        return {
            "schema_version": DYNARMIC_CAMPAIGN_SCHEMA_VERSION,
            "kind": "dynarmic_a32_campaign",
            "plan": self.plan.as_record(),
            "gate": self.gate,
            "report": self.report,
            "evidence": [item.as_record() for item in self.evidence],
        }

    @classmethod
    def from_record(cls, record: object) -> "DynarmicCampaignResult":
        required = {"schema_version", "kind", "plan", "gate", "report", "evidence"}
        if not isinstance(record, dict) or set(record) != required:
            raise VerificationBoundaryError(
                "DYNARMIC_CAMPAIGN_RECORD", "campaign result record is malformed"
            )
        if (
            record["schema_version"] != DYNARMIC_CAMPAIGN_SCHEMA_VERSION
            or record["kind"] != "dynarmic_a32_campaign"
            or not isinstance(record["gate"], dict)
            or not isinstance(record["report"], dict)
            or not isinstance(record["evidence"], list)
        ):
            raise VerificationBoundaryError(
                "DYNARMIC_CAMPAIGN_RECORD", "campaign result record is unsupported"
            )
        report = dict(record["report"])
        report_id = report.pop("report_id", None)
        state_identity = report.pop("state_identity", None)
        if (
            report.get("campaign_version") != DYNARMIC_CAMPAIGN_VERSION
            or report.get("backend") != DYNARMIC_BACKEND
            or report.get("profile") != DYNARMIC_PROFILE
            or report.get("status") not in {"passed", "blocked"}
            or report.get("decision") != (
                "CONTINUE" if report["status"] == "passed" else "STOP"
            )
            or not isinstance(report_id, str)
            or not isinstance(state_identity, str)
            or stable_digest(report) != state_identity
            or stable_digest({**report, "state_identity": state_identity}) != report_id
        ):
            raise VerificationBoundaryError(
                "DYNARMIC_CAMPAIGN_RECORD", "campaign report identity is invalid"
            )
        plan = DynarmicCampaignPlan.from_record(record["plan"])
        specifications = {
            item.target_identity: item for item in plan.specifications
        }
        try:
            evidence = tuple(
                DynarmicQualificationEvidence.from_record(
                    item,
                    expected=specifications[str(item["target_identity"])],
                )
                for item in record["evidence"]
            )
        except (KeyError, TypeError, ValueError) as error:
            raise VerificationBoundaryError(
                "DYNARMIC_CAMPAIGN_RECORD", "campaign evidence is malformed"
            ) from error
        if record["report"].get("status") == "blocked":
            if evidence:
                raise VerificationBoundaryError(
                    "DYNARMIC_CAMPAIGN_RECORD", "blocked campaign contains evidence"
                )
        else:
            validate_dynarmic_evidence(
                specifications=plan.specifications,
                evidence=evidence,
            )
        gate = dict(record["gate"])
        try:
            exact_denominator = int(
                gate.get("exact_pc_denominator", len(plan.predeclared_source_keys))
            )
            promoted_exact = int(gate.get("promoted_exact_pcs", 0))
            report_gate_values = {
                "raw_exact_pcs": int(gate["raw_exact_pcs"]),
                "accepted_overlap_exact_pcs": int(gate["accepted_overlap_exact_pcs"]),
                "marginal_exact_pcs": int(gate["marginal_exact_pcs"]),
                "remaining_exact_pcs": int(gate["remaining_exact_pcs"]),
                "marginal_threshold": int(gate["marginal_threshold"]),
                "marginal_percent": float(gate["percent"]),
                "promoted_exact_pcs": promoted_exact,
                "exact_pc_denominator": exact_denominator,
                "exact_pc_percent": round(promoted_exact * 100 / exact_denominator, 6),
                "targets": len(plan.specifications),
                "evidence_records": len(evidence),
                "cases": sum(len(item.cases) for item in evidence),
            }
        except (KeyError, TypeError, ValueError, ZeroDivisionError) as error:
            raise VerificationBoundaryError(
                "DYNARMIC_CAMPAIGN_RECORD", "campaign gate is malformed"
            ) from error
        if any(record["report"].get(key) != value for key, value in report_gate_values.items()):
            raise VerificationBoundaryError(
                "DYNARMIC_CAMPAIGN_RECORD", "campaign report and gate differ"
            )
        expected_campaign_id = stable_digest(
            {
                "plan": plan.as_record(),
                "gate": gate,
                "evidence_execution": [
                    dynarmic_evidence_execution_bytes(item).decode("utf-8")
                    for item in evidence
                ],
            }
        )
        if record["report"].get("campaign_id") != expected_campaign_id:
            raise VerificationBoundaryError(
                "DYNARMIC_CAMPAIGN_RECORD", "campaign identity is invalid"
            )
        return cls(plan, evidence, gate, dict(record["report"]))


@dataclass(frozen=True, slots=True)
class DynarmicAcceptedCampaign:
    """A separate Dynarmic acceptance record; it never mutates Mproj ledgers."""

    campaign_id: str
    state_identity: str
    source_artifact_identity: str
    source_instruction_keys: tuple[tuple[str, int, str, int], ...]
    evidence: tuple[DynarmicQualificationEvidence, ...]
    gate: dict[str, Any]

    def as_record(self) -> dict[str, Any]:
        body = {
            "schema_version": DYNARMIC_CAMPAIGN_SCHEMA_VERSION,
            "kind": "dynarmic_a32_accepted_campaign",
            "campaign_version": DYNARMIC_CAMPAIGN_VERSION,
            "backend": DYNARMIC_BACKEND,
            "profile": DYNARMIC_PROFILE,
            "campaign_id": self.campaign_id,
            "state_identity": self.state_identity,
            "source_artifact_identity": self.source_artifact_identity,
            "source_instruction_keys": [list(item) for item in self.source_instruction_keys],
            "exact_pc_coverage": {
                "numerator": len(self.source_instruction_keys),
                "denominator": len(self.source_instruction_keys),
                "percent": 100.0,
            },
            "gate": self.gate,
            "evidence": [item.as_record() for item in self.evidence],
        }
        return {**body, "record_id": stable_digest(body)}


def _static_gate(plan: DynarmicCampaignPlan) -> dict[str, Any]:
    selected = set(plan.predeclared_source_keys)
    accepted = set(plan.accepted_source_keys)
    marginal = selected - accepted
    result = {
        "raw_exact_pcs": len(selected),
        "accepted_overlap_exact_pcs": len(accepted),
        "marginal_exact_pcs": len(marginal),
        "remaining_exact_pcs": plan.remaining_exact_pcs,
        "marginal_threshold": plan.marginal_threshold,
        "percent": round(len(marginal) * 100 / plan.remaining_exact_pcs, 6),
        "decision": "CONTINUE" if len(marginal) >= plan.marginal_threshold else "STOP",
    }
    return result


def _validate_boundaries(
    plan: DynarmicCampaignPlan,
    boundaries: Mapping[str, DynarmicVerificationBoundary],
) -> None:
    expected_targets = {item.target_identity for item in plan.specifications}
    if set(boundaries) != expected_targets:
        raise VerificationBoundaryError(
            "DYNARMIC_CAMPAIGN_COHORT", "campaign boundaries do not cover the plan"
        )
    actual_keys: set[tuple[str, int, str, int]] = set()
    for specification in plan.specifications:
        boundary = boundaries[specification.target_identity]
        if (
            boundary.target.target_identity != specification.target_identity
            or boundary.target.backend_label != DYNARMIC_BACKEND
            or boundary.source_instruction_key not in specification.source_instruction_keys
        ):
            raise VerificationBoundaryError(
                "DYNARMIC_CAMPAIGN_BOUNDARY", "campaign target binding differs"
            )
        actual_keys.update(_source_key(item) for item in specification.source_instruction_keys)
    if actual_keys != set(plan.predeclared_source_keys):
        raise VerificationBoundaryError(
            "DYNARMIC_CAMPAIGN_COHORT", "campaign target bindings narrow the predeclared cohort"
        )


def _phase_report(
    *,
    plan: DynarmicCampaignPlan,
    gate: Mapping[str, Any],
    phase_times: Mapping[str, float],
    evidence: Iterable[DynarmicQualificationEvidence] = (),
    status: str,
    reason_counts: Mapping[str, int] = (),
) -> dict[str, Any]:
    evidence_values = tuple(evidence)
    body: dict[str, Any] = {
        "schema_version": DYNARMIC_CAMPAIGN_SCHEMA_VERSION,
        "campaign_version": DYNARMIC_CAMPAIGN_VERSION,
        "backend": DYNARMIC_BACKEND,
        "profile": DYNARMIC_PROFILE,
        "status": status,
        "decision": "CONTINUE" if status == "passed" else "STOP",
        "raw_exact_pcs": int(gate["raw_exact_pcs"]),
        "accepted_overlap_exact_pcs": int(gate["accepted_overlap_exact_pcs"]),
        "marginal_exact_pcs": int(gate["marginal_exact_pcs"]),
        "remaining_exact_pcs": int(gate["remaining_exact_pcs"]),
        "marginal_threshold": int(gate["marginal_threshold"]),
        "marginal_percent": float(gate["percent"]),
        "promoted_exact_pcs": int(gate.get("promoted_exact_pcs", 0)),
        "exact_pc_denominator": int(
            gate.get("exact_pc_denominator", len(plan.predeclared_source_keys))
        ),
        "exact_pc_percent": round(
            int(gate.get("promoted_exact_pcs", 0)) * 100 /
            int(gate.get("exact_pc_denominator", len(plan.predeclared_source_keys))),
            6,
        ),
        "targets": len(plan.specifications),
        "evidence_records": len(evidence_values),
        "cases": sum(len(item.cases) for item in evidence_values),
        "phase_times": {
            name: round(float(value), 6)
            for name, value in sorted(phase_times.items())
        },
        "cache": {
            "plan_matches": 0,
            "hits": 0,
            "misses": 0,
            "rejected_reads": 0,
        },
        "reason_counts": dict(sorted(dict(reason_counts).items())),
    }
    body["campaign_id"] = stable_digest(
        {
            "plan": plan.as_record(),
            "gate": dict(gate),
            "evidence_execution": [
                dynarmic_evidence_execution_bytes(item).decode("utf-8")
                for item in evidence_values
            ],
        }
    )
    body["state_identity"] = stable_digest(body)
    return {**body, "report_id": stable_digest(body)}


def dynarmic_campaign_state_record(result: DynarmicCampaignResult) -> dict[str, Any]:
    """Return the small machine-bound state record used by acceptance."""

    body = {
        "schema_version": DYNARMIC_CAMPAIGN_SCHEMA_VERSION,
        "kind": "dynarmic_a32_campaign_state",
        "campaign_id": result.report["campaign_id"],
        "report_id": result.report["report_id"],
        "state_identity": result.state_identity,
        "status": result.report["status"],
        "decision": result.report["decision"],
    }
    return {**body, "state_id": stable_digest(body)}


def validate_dynarmic_campaign_state(
    record: object,
    result: DynarmicCampaignResult,
) -> None:
    """Bind a persisted state file to the exact campaign result."""

    required = {
        "schema_version", "kind", "campaign_id", "report_id", "state_identity",
        "status", "decision", "state_id",
    }
    if not isinstance(record, dict) or set(record) != required:
        raise VerificationBoundaryError(
            "DYNARMIC_CAMPAIGN_STATE", "campaign state record is malformed"
        )
    if record != dynarmic_campaign_state_record(result):
        raise VerificationBoundaryError(
            "DYNARMIC_CAMPAIGN_STATE", "campaign state is not bound to the result"
        )


def _campaign_gate(result: DynarmicCampaignResult) -> GateResult:
    gate = result.gate
    report = result.report
    status = "passed" if report.get("status") == "passed" else "blocked"
    exact_denominator = int(
        gate.get("exact_pc_denominator", len(result.plan.predeclared_source_keys))
    )
    return GateResult(
        status=status,
        decision="CONTINUE" if status == "passed" else "STOP",
        metrics=(
            CountMetric(
                "exact_pcs",
                int(gate.get("promoted_exact_pcs", 0)),
                exact_denominator,
            ),
            CountMetric(
                "marginal_pcs",
                int(gate["marginal_exact_pcs"]),
                int(gate["marginal_threshold"]),
            ),
            CountMetric(
                "raw_pcs",
                int(gate["raw_exact_pcs"]),
                int(gate["raw_exact_pcs"]),
            ),
            CountMetric(
                "targets",
                int(report.get("evidence_records", 0)),
                len(result.plan.specifications),
            ),
        ),
        reasons=tuple(
            sorted((str(name), int(count)) for name, count in report.get("reason_counts", {}).items())
        ),
        result_artifact_roles=("dynarmic.campaign", "dynarmic.state"),
    )


class DynarmicCampaignIntegrationAdapter:
    """Explicit StageAdapter seam for one predeclared Dynarmic campaign.

    This adapter is intentionally constructed with a plan and materialized
    boundaries.  It is not registered in the Mproj default factory, so a
    normal Mproj integration cannot silently select this backend.
    """

    name = "dynarmic-campaign"
    adapter_id = DYNARMIC_CAMPAIGN_VERSION
    required_roles: tuple[str, ...] = ()
    produced_roles = ("dynarmic.campaign", "dynarmic.state")
    resource_class = "intense"
    retry_class = "never"

    def __init__(
        self,
        plan: DynarmicCampaignPlan,
        boundaries: Mapping[str, DynarmicVerificationBoundary],
    ) -> None:
        _validate_boundaries(plan, boundaries)
        self.plan = plan
        self.boundaries = dict(boundaries)

    def describe(self, _config: Mapping[str, Any]) -> StageDescription:
        return StageDescription(
            name=self.name,
            adapter_id=self.adapter_id,
            required_artifact_roles=(),
            produced_artifact_roles=tuple(sorted(self.produced_roles)),
            resource_class=self.resource_class,
            retry_class=self.retry_class,
        )

    def validate_inputs(self, _catalog: ArtifactCatalog) -> GateResult:
        return GateResult(
            status="passed",
            decision="CONTINUE",
            metrics=(
                CountMetric(
                    "predeclared_pcs",
                    len(self.plan.predeclared_source_keys),
                    len(self.plan.predeclared_source_keys),
                ),
            ),
        )

    def execute(self, context: StageContext, event_sink: Any) -> StageCandidate:
        root = context.attempt_root / "dynarmic-campaign"
        root.mkdir(parents=True, exist_ok=False)

        def emit_progress(event: Mapping[str, Any]) -> None:
            event_sink.emit({
                **dict(event),
                "kind": "progress",
                "active_workers": 1,
                "effective_cores": 1,
                "cpu_cores": None,
                "rss_bytes": None,
                "retries": 0,
                "cache_hits": 0,
                "cache_misses": 0,
                "cache_rejected": 0,
                "eta_seconds": event.get("eta_seconds"),
            })

        result = run_dynarmic_campaign(
            plan=self.plan,
            boundaries=self.boundaries,
            progress_callback=emit_progress,
        )
        campaign_path = root / "campaign-result.json"
        state_path = root / "campaign-state.json"
        write_dynarmic_campaign(campaign_path, result)
        write_json(state_path, dynarmic_campaign_state_record(result))
        reread = DynarmicCampaignResult.from_record(read_json(campaign_path))
        validate_dynarmic_campaign_state(
            read_json(state_path), reread
        )
        if reread.as_record() != result.as_record():
            raise MprojIntegrationContractError("Dynarmic campaign artifact reread differs")
        gate = _campaign_gate(result)
        artifacts = tuple(
            sorted(
                (
                    artifact_reference(
                        run_root=context.run_root,
                        role="dynarmic.campaign",
                        path=campaign_path,
                    ),
                    artifact_reference(
                        run_root=context.run_root,
                        role="dynarmic.state",
                        path=state_path,
                    ),
                ),
                key=lambda item: item.role,
            )
        )
        return StageCandidate(gate=gate, artifacts=artifacts)

    def validate_result(
        self,
        candidate: Mapping[str, Any] | StageCandidate,
        _output_catalog: ArtifactCatalog,
    ) -> GateResult:
        if not isinstance(candidate, StageCandidate):
            raise MprojIntegrationContractError("Dynarmic candidate has wrong type")
        roles = tuple(sorted(item.role for item in candidate.artifacts))
        if roles != tuple(sorted(self.produced_roles)):
            raise MprojIntegrationContractError("Dynarmic artifact roles differ")
        if candidate.gate.result_artifact_roles != tuple(sorted(self.produced_roles)):
            raise MprojIntegrationContractError("Dynarmic gate artifact roles differ")
        return candidate.gate

    def summarize(self, gate: GateResult) -> str:
        metrics = " ".join(
            f"{metric.name}={metric.completed}/{metric.total}" for metric in gate.metrics
        )
        reasons = ",".join(f"{name}:{count}" for name, count in gate.reasons)
        suffix = f" reasons={reasons}" if reasons else ""
        return f"stage={self.name} status={gate.status} {metrics}{suffix} decision={gate.decision}"


def create_dynarmic_campaign_adapter(
    *,
    plan: DynarmicCampaignPlan,
    boundaries: Mapping[str, DynarmicVerificationBoundary],
) -> DynarmicCampaignIntegrationAdapter:
    """Construct the opt-in Dynarmic stage without changing Mproj defaults."""

    return DynarmicCampaignIntegrationAdapter(plan, boundaries)


def run_dynarmic_campaign(
    *,
    plan: DynarmicCampaignPlan,
    boundaries: Mapping[str, DynarmicVerificationBoundary],
    progress_callback: Callable[[Mapping[str, Any]], None] | None = None,
) -> DynarmicCampaignResult:
    """Run one complete predeclared Dynarmic campaign.

    The static exact-PC gate is evaluated before the first case.  Every target
    then receives disjoint case/mutation shards, a canonical merge, forward
    and reverse replay, and a reverse-then-forward determinism check.
    """

    _validate_boundaries(plan, boundaries)

    def emit_progress(
        *,
        stage_number: int,
        phase_name: str,
        phase_completed: int,
        phase_total: int,
        work_completed: int,
        work_total: int,
        status: str = "running",
    ) -> None:
        if progress_callback is None:
            return
        phase_percent = (
            100.0
            if phase_total <= 0
            else min(100.0, max(0.0, phase_completed * 100.0 / phase_total))
        )
        overall_percent = min(
            100.0,
            max(
                0.0,
                ((stage_number - 1) + phase_percent / 100.0)
                * 100.0
                / _DYNARMIC_PROGRESS_STAGE_TOTAL,
            ),
        )
        progress_callback({
            "schema_version": DYNARMIC_PROGRESS_SCHEMA_VERSION,
            "kind": "progress",
            "stage": _progress_label(
                "dynarmic-campaign", stage_number, _DYNARMIC_PROGRESS_STAGE_TOTAL
            ),
            "phase": _progress_label(phase_name, phase_completed, phase_total),
            "status": status,
            "items_completed": max(0, min(phase_completed, phase_total)),
            "items_total": max(0, phase_total),
            "work_completed": max(0, min(work_completed, work_total)),
            "work_total": max(0, work_total),
            "actual_percent": round(phase_percent, 6),
            "overall_percent": round(overall_percent, 6),
            "eta_seconds": None,
        })

    target_total = len(plan.specifications)
    shard_work_total = sum(
        len(item.cases) + len(item.mutations) for item in plan.specifications
    )
    replay_work_total = sum(4 * len(item.cases) for item in plan.specifications)
    emit_progress(
        stage_number=1,
        phase_name="static-gate",
        phase_completed=0,
        phase_total=1,
        work_completed=0,
        work_total=1,
    )
    static_started = time.monotonic()
    gate = _static_gate(plan)
    static_time = time.monotonic() - static_started
    emit_progress(
        stage_number=1,
        phase_name="static-gate",
        phase_completed=1,
        phase_total=1,
        work_completed=1,
        work_total=1,
        status="blocked" if gate["decision"] != "CONTINUE" else "running",
    )
    if gate["decision"] != "CONTINUE":
        report = _phase_report(
            plan=plan,
            gate=gate,
            phase_times={"static_gate": static_time},
            status="blocked",
            reason_counts={"DYNARMIC_MARGINAL_PC_GATE": 1},
        )
        return DynarmicCampaignResult(plan, (), gate, report)

    phase_times: dict[str, float] = {"static_gate": static_time}
    merged_values: list[DynarmicQualificationEvidence] = []
    emit_progress(
        stage_number=2,
        phase_name="shard-and-merge",
        phase_completed=0,
        phase_total=target_total,
        work_completed=0,
        work_total=shard_work_total,
    )
    shard_work_completed = 0
    for target_index, specification in enumerate(plan.specifications, 1):
        boundary = boundaries[specification.target_identity]
        case_names = [item.case_name for item in specification.cases]
        mutation_names = [item.mutation_name for item in specification.mutations]
        shard_started = time.monotonic()
        first = execute_dynarmic_evidence_shard(
            boundary=boundary,
            specification=specification,
            case_names=case_names[::2],
            mutation_names=(),
            stop_on_failure=True,
        )
        second = execute_dynarmic_evidence_shard(
            boundary=boundary,
            specification=specification,
            case_names=case_names[1::2],
            mutation_names=mutation_names,
            stop_on_failure=True,
        )
        merged = merge_dynarmic_evidence(
            specification=specification,
            shards=(second, first),
        )
        merged_values.append(merged)
        shard_work_completed += len(specification.cases) + len(specification.mutations)
        emit_progress(
            stage_number=2,
            phase_name="shard-and-merge",
            phase_completed=target_index,
            phase_total=target_total,
            work_completed=shard_work_completed,
            work_total=shard_work_total,
        )
        phase_times["shard_and_merge"] = phase_times.get("shard_and_merge", 0.0) + (
            time.monotonic() - shard_started
        )

    final_values: list[DynarmicQualificationEvidence] = []
    emit_progress(
        stage_number=3,
        phase_name="replay-and-determinism",
        phase_completed=0,
        phase_total=target_total,
        work_completed=0,
        work_total=replay_work_total,
    )
    replay_work_completed = 0
    for target_index, (specification, merged) in enumerate(
        zip(plan.specifications, merged_values), 1
    ):
        boundary = boundaries[specification.target_identity]
        replay_started = time.monotonic()
        forward = replay_dynarmic_evidence(
            boundary=boundary,
            specification=specification,
            evidence=merged,
            reverse=False,
        )
        final = replay_dynarmic_evidence(
            boundary=boundary,
            specification=specification,
            evidence=forward,
            reverse=True,
        )
        final_values.append(final)
        phase_times["forward_reverse_replay"] = phase_times.get("forward_reverse_replay", 0.0) + (
            time.monotonic() - replay_started
        )

        reverse_first = replay_dynarmic_evidence(
            boundary=boundary,
            specification=specification,
            evidence=merged,
            reverse=True,
        )
        reverse_then_forward = replay_dynarmic_evidence(
            boundary=boundary,
            specification=specification,
            evidence=reverse_first,
            reverse=False,
        )
        if serialize_dynarmic_evidence(final) != serialize_dynarmic_evidence(reverse_then_forward):
            raise VerificationBoundaryError(
                "DYNARMIC_DETERMINISM_MISMATCH", "replay order changed canonical evidence"
            )
        replay_work_completed += 4 * len(specification.cases)
        emit_progress(
            stage_number=3,
            phase_name="replay-and-determinism",
            phase_completed=target_index,
            phase_total=target_total,
            work_completed=replay_work_completed,
            work_total=replay_work_total,
        )

    evidence_values = tuple(final_values)
    validate_dynarmic_evidence(
        specifications=plan.specifications,
        evidence=evidence_values,
    )
    emit_progress(
        stage_number=4,
        phase_name="exact-pc-gate",
        phase_completed=0,
        phase_total=1,
        work_completed=0,
        work_total=1,
    )
    exact_started = time.monotonic()
    promoted, denominator = measure_exact_source_gate(
        predeclared_source_sets=(item.source_instruction_keys for item in plan.specifications),
        promoted_source_sets=(item.source_instruction_keys for item in evidence_values),
    )
    if (promoted, denominator) != (len(plan.predeclared_source_keys), len(plan.predeclared_source_keys)):
        raise VerificationBoundaryError(
            "DYNARMIC_COVERAGE_GATE", "promoted exact-PC set differs from the plan"
        )
    phase_times["exact_pc_gate"] = time.monotonic() - exact_started
    gate = {
        **gate,
        "promoted_exact_pcs": promoted,
        "exact_pc_denominator": denominator,
    }
    report = _phase_report(
        plan=plan,
        gate=gate,
        phase_times=phase_times,
        evidence=evidence_values,
        status="passed",
    )
    emit_progress(
        stage_number=4,
        phase_name="exact-pc-gate",
        phase_completed=1,
        phase_total=1,
        work_completed=1,
        work_total=1,
        status="passed",
    )
    return DynarmicCampaignResult(plan, evidence_values, gate, report)


def accept_dynarmic_campaign(
    result: DynarmicCampaignResult,
    *,
    expected_state_identity: str,
) -> DynarmicAcceptedCampaign:
    """Create a separate accepted Dynarmic record after all campaign gates."""

    if result.report.get("status") != "passed" or result.state_identity != expected_state_identity:
        raise VerificationBoundaryError(
            "DYNARMIC_ACCEPTANCE_GATE", "campaign state is not passed or is not machine-bound"
        )
    validate_dynarmic_evidence(
        specifications=result.plan.specifications,
        evidence=result.evidence,
    )
    static_gate = _static_gate(result.plan)
    if any(result.gate.get(key) != value for key, value in static_gate.items()):
        raise VerificationBoundaryError(
            "DYNARMIC_ACCEPTANCE_GATE", "recomputed static gate differs"
        )
    promoted, denominator = measure_exact_source_gate(
        predeclared_source_sets=(item.source_instruction_keys for item in result.plan.specifications),
        promoted_source_sets=(item.source_instruction_keys for item in result.evidence),
    )
    if (
        promoted != denominator
        or denominator != len(result.plan.predeclared_source_keys)
        or result.gate.get("promoted_exact_pcs") != promoted
        or result.gate.get("exact_pc_denominator") != denominator
    ):
        raise VerificationBoundaryError(
            "DYNARMIC_ACCEPTANCE_COVERAGE", "accepted evidence is not complete"
        )
    return DynarmicAcceptedCampaign(
        result.report["campaign_id"],
        result.state_identity,
        result.plan.source_artifact_identity,
        result.plan.predeclared_source_keys,
        result.evidence,
        {
            **static_gate,
            "promoted_exact_pcs": promoted,
            "exact_pc_denominator": denominator,
        },
    )


def write_dynarmic_acceptance(
    path: Path,
    result: DynarmicCampaignResult,
    *,
    expected_state_identity: str,
) -> DynarmicAcceptedCampaign:
    """Write one new Dynarmic acceptance namespace after explicit validation."""

    accepted = accept_dynarmic_campaign(
        result,
        expected_state_identity=expected_state_identity,
    )
    if path.exists():
        raise VerificationBoundaryError(
            "DYNARMIC_ACCEPTANCE_OUTPUT", "acceptance output namespace already exists"
        )
    path.parent.mkdir(parents=True, exist_ok=True)
    write_json(path, accepted.as_record())
    return accepted


def write_dynarmic_campaign(path: Path, result: DynarmicCampaignResult) -> None:
    """Publish one canonical campaign result for a later separate accept step."""

    if path.exists():
        raise VerificationBoundaryError(
            "DYNARMIC_CAMPAIGN_OUTPUT", "campaign output namespace already exists"
        )
    path.parent.mkdir(parents=True, exist_ok=True)
    write_json(path, result.as_record())


__all__ = [
    "DYNARMIC_CAMPAIGN_SCHEMA_VERSION",
    "DYNARMIC_CAMPAIGN_VERSION",
    "DYNARMIC_PROGRESS_SCHEMA_VERSION",
    "DynarmicAcceptedCampaign",
    "DynarmicCampaignPlan",
    "DynarmicCampaignResult",
    "DynarmicCampaignProgress",
    "DynarmicCampaignIntegrationAdapter",
    "accept_dynarmic_campaign",
    "create_dynarmic_campaign_adapter",
    "dynarmic_campaign_state_record",
    "run_dynarmic_campaign",
    "validate_dynarmic_campaign_state",
    "write_dynarmic_campaign",
    "write_dynarmic_acceptance",
]

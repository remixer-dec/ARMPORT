"""Public, implementation-neutral contracts for Mproj integration stages."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from types import MappingProxyType
from typing import Any, Protocol

from armport.io import stable_digest


INTEGRATION_CONTRACT_VERSION = 1
STAGE_STATUSES = frozenset({"pending", "running", "passed", "blocked", "failed"})
TERMINAL_STAGE_STATUSES = frozenset({"passed", "blocked", "failed"})
GATE_DECISIONS = frozenset({"CONTINUE", "STOP"})
RETRY_CLASSES = frozenset({"never", "resource", "infrastructure"})


class MprojIntegrationContractError(ValueError):
    """An integration record does not satisfy its public contract."""


def _nonempty_string(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise MprojIntegrationContractError(f"{field} must be a nonempty string")
    return value


def _nonnegative_integer(value: Any, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise MprojIntegrationContractError(
            f"{field} must be a nonnegative integer"
        )
    return value


def _exact_fields(record: Mapping[str, Any], expected: set[str], label: str) -> None:
    actual = set(record)
    if actual != expected:
        missing = sorted(expected - actual)
        unknown = sorted(actual - expected)
        raise MprojIntegrationContractError(
            f"{label} fields mismatch: missing={missing}, unknown={unknown}"
        )


def _relative_artifact_path(value: Any) -> str:
    text = _nonempty_string(value, "relative_path")
    path = PurePosixPath(text)
    if path.is_absolute() or ".." in path.parts or path == PurePosixPath("."):
        raise MprojIntegrationContractError(
            "relative_path must be a contained relative POSIX path"
        )
    return path.as_posix()


@dataclass(frozen=True, slots=True)
class ArtifactReference:
    """One immutable artifact at a stage boundary."""

    role: str
    relative_path: str
    schema_version: int
    record_count: int
    byte_count: int
    artifact_id: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "role", _nonempty_string(self.role, "role"))
        object.__setattr__(
            self, "relative_path", _relative_artifact_path(self.relative_path)
        )
        _nonnegative_integer(self.schema_version, "schema_version")
        _nonnegative_integer(self.record_count, "record_count")
        _nonnegative_integer(self.byte_count, "byte_count")
        _nonempty_string(self.artifact_id, "artifact_id")

    def to_record(self) -> dict[str, Any]:
        return {
            "role": self.role,
            "relative_path": self.relative_path,
            "schema_version": self.schema_version,
            "record_count": self.record_count,
            "byte_count": self.byte_count,
            "artifact_id": self.artifact_id,
        }

    @classmethod
    def from_record(cls, record: Mapping[str, Any]) -> ArtifactReference:
        _exact_fields(
            record,
            {
                "role",
                "relative_path",
                "schema_version",
                "record_count",
                "byte_count",
                "artifact_id",
            },
            "artifact reference",
        )
        return cls(
            role=record["role"],
            relative_path=record["relative_path"],
            schema_version=record["schema_version"],
            record_count=record["record_count"],
            byte_count=record["byte_count"],
            artifact_id=record["artifact_id"],
        )


@dataclass(frozen=True, slots=True)
class ArtifactCatalog:
    """Bounded role lookup for immutable stage artifacts."""

    stage: str
    artifacts: tuple[ArtifactReference, ...]
    _by_role: Mapping[str, ArtifactReference] = field(
        init=False,
        repr=False,
        compare=False,
    )

    def __post_init__(self) -> None:
        object.__setattr__(self, "stage", _nonempty_string(self.stage, "stage"))
        roles = [artifact.role for artifact in self.artifacts]
        if len(roles) != len(set(roles)):
            raise MprojIntegrationContractError("artifact roles must be unique")
        if roles != sorted(roles):
            raise MprojIntegrationContractError(
                "artifact references must be sorted by role"
            )
        object.__setattr__(
            self,
            "_by_role",
            MappingProxyType(
                {artifact.role: artifact for artifact in self.artifacts}
            ),
        )

    def artifact(self, role: str) -> ArtifactReference:
        try:
            return self._by_role[role]
        except KeyError as error:
            raise MprojIntegrationContractError(
                f"artifact catalog has no role {role!r}"
            ) from error

    def body(self) -> dict[str, Any]:
        return {
            "schema_version": INTEGRATION_CONTRACT_VERSION,
            "stage": self.stage,
            "artifacts": [artifact.to_record() for artifact in self.artifacts],
        }

    def to_record(self) -> dict[str, Any]:
        body = self.body()
        return {**body, "catalog_id": stable_digest(body)}

    @classmethod
    def from_record(cls, record: Mapping[str, Any]) -> ArtifactCatalog:
        _exact_fields(
            record,
            {"schema_version", "stage", "artifacts", "catalog_id"},
            "artifact catalog",
        )
        if record["schema_version"] != INTEGRATION_CONTRACT_VERSION:
            raise MprojIntegrationContractError("unsupported artifact catalog schema")
        raw_artifacts = record["artifacts"]
        if not isinstance(raw_artifacts, list):
            raise MprojIntegrationContractError("artifacts must be a list")
        catalog = cls(
            stage=record["stage"],
            artifacts=tuple(
                ArtifactReference.from_record(artifact)
                for artifact in raw_artifacts
                if isinstance(artifact, Mapping)
            ),
        )
        if len(catalog.artifacts) != len(raw_artifacts):
            raise MprojIntegrationContractError("artifact entry must be an object")
        if record["catalog_id"] != stable_digest(catalog.body()):
            raise MprojIntegrationContractError("artifact catalog identity mismatch")
        return catalog


@dataclass(frozen=True, slots=True)
class CountMetric:
    """An exact observed and expected count reported by a stage gate.

    Failed assertion gates may truthfully report an observed count above the
    expected count.  ProgressSnapshot remains the bounded progress-fraction
    type and still rejects completed values above its denominator.
    """

    name: str
    completed: int
    total: int

    def __post_init__(self) -> None:
        object.__setattr__(self, "name", _nonempty_string(self.name, "metric name"))
        _nonnegative_integer(self.completed, "metric completed")
        _nonnegative_integer(self.total, "metric total")

    def to_record(self) -> dict[str, Any]:
        return {"name": self.name, "completed": self.completed, "total": self.total}

    @classmethod
    def from_record(cls, record: Mapping[str, Any]) -> CountMetric:
        _exact_fields(record, {"name", "completed", "total"}, "count metric")
        return cls(
            name=record["name"],
            completed=record["completed"],
            total=record["total"],
        )


@dataclass(frozen=True, slots=True)
class GateResult:
    """Authoritative stage outcome, independent of process logs."""

    status: str
    decision: str
    metrics: tuple[CountMetric, ...]
    reasons: tuple[tuple[str, int], ...] = ()
    result_artifact_roles: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.status not in {"passed", "blocked", "failed"}:
            raise MprojIntegrationContractError("gate status is invalid")
        if self.decision not in GATE_DECISIONS:
            raise MprojIntegrationContractError("gate decision is invalid")
        if (self.status == "passed") != (self.decision == "CONTINUE"):
            raise MprojIntegrationContractError(
                "only a passed gate may continue"
            )
        metric_names = [metric.name for metric in self.metrics]
        if metric_names != sorted(set(metric_names)):
            raise MprojIntegrationContractError(
                "gate metrics must have unique sorted names"
            )
        reason_names = []
        for name, count in self.reasons:
            reason_names.append(_nonempty_string(name, "reason name"))
            _nonnegative_integer(count, "reason count")
        if reason_names != sorted(set(reason_names)):
            raise MprojIntegrationContractError(
                "gate reasons must have unique sorted names"
            )
        roles = list(self.result_artifact_roles)
        if roles != sorted(set(roles)):
            raise MprojIntegrationContractError(
                "result artifact roles must be unique and sorted"
            )

    def to_record(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "decision": self.decision,
            "metrics": [metric.to_record() for metric in self.metrics],
            "reasons": {name: count for name, count in self.reasons},
            "result_artifact_roles": list(self.result_artifact_roles),
        }

    @classmethod
    def from_record(cls, record: Mapping[str, Any]) -> GateResult:
        _exact_fields(
            record,
            {"status", "decision", "metrics", "reasons", "result_artifact_roles"},
            "gate result",
        )
        raw_metrics = record["metrics"]
        raw_reasons = record["reasons"]
        raw_roles = record["result_artifact_roles"]
        if not isinstance(raw_metrics, list) or not all(
            isinstance(metric, Mapping) for metric in raw_metrics
        ):
            raise MprojIntegrationContractError("gate metrics must be objects")
        if not isinstance(raw_reasons, Mapping):
            raise MprojIntegrationContractError("gate reasons must be an object")
        if not all(isinstance(name, str) for name in raw_reasons):
            raise MprojIntegrationContractError("gate reason names must be strings")
        if not isinstance(raw_roles, list) or not all(
            isinstance(role, str) for role in raw_roles
        ):
            raise MprojIntegrationContractError(
                "result artifact roles must be strings"
            )
        return cls(
            status=record["status"],
            decision=record["decision"],
            metrics=tuple(CountMetric.from_record(metric) for metric in raw_metrics),
            reasons=tuple(sorted(raw_reasons.items())),
            result_artifact_roles=tuple(raw_roles),
        )


@dataclass(frozen=True, slots=True)
class StageDescription:
    """Capabilities and dependencies of one replaceable stage adapter."""

    name: str
    adapter_id: str
    required_artifact_roles: tuple[str, ...]
    produced_artifact_roles: tuple[str, ...]
    resource_class: str
    retry_class: str

    def __post_init__(self) -> None:
        for field, value in (
            ("name", self.name),
            ("adapter_id", self.adapter_id),
            ("resource_class", self.resource_class),
        ):
            _nonempty_string(value, field)
        if self.retry_class not in RETRY_CLASSES:
            raise MprojIntegrationContractError("retry class is invalid")
        for label, roles in (
            ("required artifact roles", self.required_artifact_roles),
            ("produced artifact roles", self.produced_artifact_roles),
        ):
            if list(roles) != sorted(set(roles)):
                raise MprojIntegrationContractError(
                    f"{label} must be unique and sorted"
                )


@dataclass(frozen=True, slots=True)
class StageReceipt:
    """Immutable proof that one adapter's result passed its public validator."""

    stage: str
    adapter_id: str
    input_catalog_id: str
    output_catalog_id: str
    gate: GateResult

    def body(self) -> dict[str, Any]:
        return {
            "schema_version": INTEGRATION_CONTRACT_VERSION,
            "stage": _nonempty_string(self.stage, "stage"),
            "adapter_id": _nonempty_string(self.adapter_id, "adapter_id"),
            "input_catalog_id": _nonempty_string(
                self.input_catalog_id, "input_catalog_id"
            ),
            "output_catalog_id": _nonempty_string(
                self.output_catalog_id, "output_catalog_id"
            ),
            "gate": self.gate.to_record(),
        }

    def to_record(self) -> dict[str, Any]:
        body = self.body()
        return {**body, "receipt_id": stable_digest(body)}

    @classmethod
    def from_record(cls, record: Mapping[str, Any]) -> StageReceipt:
        _exact_fields(
            record,
            {
                "schema_version",
                "stage",
                "adapter_id",
                "input_catalog_id",
                "output_catalog_id",
                "gate",
                "receipt_id",
            },
            "stage receipt",
        )
        if record["schema_version"] != INTEGRATION_CONTRACT_VERSION:
            raise MprojIntegrationContractError("unsupported stage receipt schema")
        raw_gate = record["gate"]
        if not isinstance(raw_gate, Mapping):
            raise MprojIntegrationContractError("stage receipt gate must be an object")
        receipt = cls(
            stage=record["stage"],
            adapter_id=record["adapter_id"],
            input_catalog_id=record["input_catalog_id"],
            output_catalog_id=record["output_catalog_id"],
            gate=GateResult.from_record(raw_gate),
        )
        if record["receipt_id"] != stable_digest(receipt.body()):
            raise MprojIntegrationContractError("stage receipt identity mismatch")
        return receipt


@dataclass(frozen=True, slots=True)
class ProgressSnapshot:
    """Frozen-denominator progress for one active stage."""

    items_completed: int
    items_total: int
    work_completed: int
    work_total: int

    def __post_init__(self) -> None:
        for field_name, value in (
            ("items_completed", self.items_completed),
            ("items_total", self.items_total),
            ("work_completed", self.work_completed),
            ("work_total", self.work_total),
        ):
            _nonnegative_integer(value, field_name)
        if self.items_completed > self.items_total:
            raise MprojIntegrationContractError("completed items exceed total items")
        if self.work_completed > self.work_total:
            raise MprojIntegrationContractError("completed work exceeds total work")

    def to_record(self) -> dict[str, int]:
        return {
            "items_completed": self.items_completed,
            "items_total": self.items_total,
            "work_completed": self.work_completed,
            "work_total": self.work_total,
        }

    @classmethod
    def from_record(cls, record: Mapping[str, Any]) -> ProgressSnapshot:
        _exact_fields(
            record,
            {"items_completed", "items_total", "work_completed", "work_total"},
            "progress snapshot",
        )
        return cls(**record)


@dataclass(frozen=True, slots=True)
class ResourceSnapshot:
    """Bounded operational resource counters; never accepted evidence."""

    active_workers: int
    effective_cores: int
    cpu_cores: float | None
    rss_bytes: int | None
    memory_limit_bytes: int | None

    def __post_init__(self) -> None:
        _nonnegative_integer(self.active_workers, "active_workers")
        _nonnegative_integer(self.effective_cores, "effective_cores")
        if self.active_workers > self.effective_cores:
            raise MprojIntegrationContractError(
                "active workers exceed effective core allowance"
            )
        if self.cpu_cores is not None and (
            isinstance(self.cpu_cores, bool)
            or not isinstance(self.cpu_cores, (int, float))
            or self.cpu_cores < 0
        ):
            raise MprojIntegrationContractError("cpu_cores must be nonnegative")
        for field_name, value in (
            ("rss_bytes", self.rss_bytes),
            ("memory_limit_bytes", self.memory_limit_bytes),
        ):
            if value is not None:
                _nonnegative_integer(value, field_name)

    def to_record(self) -> dict[str, Any]:
        return {
            "active_workers": self.active_workers,
            "effective_cores": self.effective_cores,
            "cpu_cores": self.cpu_cores,
            "rss_bytes": self.rss_bytes,
            "memory_limit_bytes": self.memory_limit_bytes,
        }

    @classmethod
    def from_record(cls, record: Mapping[str, Any]) -> ResourceSnapshot:
        _exact_fields(
            record,
            {
                "active_workers",
                "effective_cores",
                "cpu_cores",
                "rss_bytes",
                "memory_limit_bytes",
            },
            "resource snapshot",
        )
        return cls(**record)


@dataclass(frozen=True, slots=True)
class CacheSnapshot:
    """Aggregate cache counters suitable for compact progress output."""

    hits: int
    misses: int
    rejected_entries: int

    def __post_init__(self) -> None:
        _nonnegative_integer(self.hits, "cache hits")
        _nonnegative_integer(self.misses, "cache misses")
        _nonnegative_integer(self.rejected_entries, "rejected cache entries")

    def to_record(self) -> dict[str, int]:
        return {
            "hits": self.hits,
            "misses": self.misses,
            "rejected_entries": self.rejected_entries,
        }

    @classmethod
    def from_record(cls, record: Mapping[str, Any]) -> CacheSnapshot:
        _exact_fields(
            record,
            {"hits", "misses", "rejected_entries"},
            "cache snapshot",
        )
        return cls(**record)


@dataclass(frozen=True, slots=True)
class CheckpointPointer:
    """Pointers to the latest immutable validated stage boundary."""

    stage: str
    receipt_id: str
    receipt_path: str
    catalog_path: str

    def __post_init__(self) -> None:
        object.__setattr__(self, "stage", _nonempty_string(self.stage, "stage"))
        object.__setattr__(
            self, "receipt_id", _nonempty_string(self.receipt_id, "receipt_id")
        )
        object.__setattr__(
            self, "receipt_path", _relative_artifact_path(self.receipt_path)
        )
        object.__setattr__(
            self, "catalog_path", _relative_artifact_path(self.catalog_path)
        )

    def to_record(self) -> dict[str, str]:
        return {
            "stage": self.stage,
            "receipt_id": self.receipt_id,
            "receipt_path": self.receipt_path,
            "catalog_path": self.catalog_path,
        }

    @classmethod
    def from_record(cls, record: Mapping[str, Any]) -> CheckpointPointer:
        _exact_fields(
            record,
            {"stage", "receipt_id", "receipt_path", "catalog_path"},
            "checkpoint pointer",
        )
        return cls(**record)


@dataclass(frozen=True, slots=True)
class IntegrationState:
    """Bounded live state used only for status and resume-stage selection."""

    stage: str
    status: str
    progress: ProgressSnapshot
    resources: ResourceSnapshot
    cache: CacheSnapshot
    retries: int
    last_event_sequence: int
    eta_seconds: int | None
    infrastructure_retries: int = 0
    reasons: tuple[tuple[str, int], ...] = ()
    checkpoint: CheckpointPointer | None = None
    uptime_seconds: int | None = None
    phase: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "stage", _nonempty_string(self.stage, "stage"))
        if self.status not in STAGE_STATUSES:
            raise MprojIntegrationContractError("integration status is invalid")
        _nonnegative_integer(self.retries, "retries")
        _nonnegative_integer(self.last_event_sequence, "last_event_sequence")
        _nonnegative_integer(self.infrastructure_retries, "infrastructure_retries")
        if self.eta_seconds is not None:
            _nonnegative_integer(self.eta_seconds, "eta_seconds")
        if self.uptime_seconds is not None:
            _nonnegative_integer(self.uptime_seconds, "uptime_seconds")
        if self.phase is not None:
            phase = _nonempty_string(self.phase, "phase")
            if len(phase) > 160 or any(
                character not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-"
                for character in phase
            ):
                raise MprojIntegrationContractError("phase must be a bounded status label")
        reason_names = []
        for name, count in self.reasons:
            reason_names.append(_nonempty_string(name, "reason name"))
            _nonnegative_integer(count, "reason count")
        if reason_names != sorted(set(reason_names)):
            raise MprojIntegrationContractError(
                "state reasons must have unique sorted names"
            )
        if self.status == "passed" and (
            self.progress.items_completed != self.progress.items_total
            or self.progress.work_completed != self.progress.work_total
        ):
            raise MprojIntegrationContractError(
                "a passed stage must have complete progress"
            )

    def to_record(self) -> dict[str, Any]:
        return {
            "schema_version": INTEGRATION_CONTRACT_VERSION,
            "stage": self.stage,
            "status": self.status,
            "progress": self.progress.to_record(),
            "resources": self.resources.to_record(),
            "cache": self.cache.to_record(),
            "retries": self.retries,
            "last_event_sequence": self.last_event_sequence,
            "eta_seconds": self.eta_seconds,
            **({"uptime_seconds": self.uptime_seconds}
               if self.uptime_seconds is not None else {}),
            **({"phase": self.phase} if self.phase is not None else {}),
            "infrastructure_retries": self.infrastructure_retries,
            "reasons": {name: count for name, count in self.reasons},
            "checkpoint": (
                self.checkpoint.to_record() if self.checkpoint is not None else None
            ),
        }

    @classmethod
    def from_record(cls, record: Mapping[str, Any]) -> IntegrationState:
        expected = {
                "schema_version",
                "stage",
                "status",
                "progress",
                "resources",
                "cache",
                "retries",
                "last_event_sequence",
                "eta_seconds",
                "infrastructure_retries",
                "reasons",
                "checkpoint",
            }
        required = expected - {"infrastructure_retries"}
        allowed = expected | {"uptime_seconds", "phase"}
        if not required <= record.keys() or not record.keys() <= allowed:
            _exact_fields(record, expected, "integration state")
        if record["schema_version"] != INTEGRATION_CONTRACT_VERSION:
            raise MprojIntegrationContractError("unsupported integration state schema")
        for field_name in ("progress", "resources", "cache"):
            if not isinstance(record[field_name], Mapping):
                raise MprojIntegrationContractError(f"{field_name} must be an object")
        raw_reasons = record["reasons"]
        if not isinstance(raw_reasons, Mapping) or not all(
            isinstance(name, str) for name in raw_reasons
        ):
            raise MprojIntegrationContractError("state reasons must be an object")
        raw_checkpoint = record["checkpoint"]
        if raw_checkpoint is not None and not isinstance(raw_checkpoint, Mapping):
            raise MprojIntegrationContractError("checkpoint must be an object or null")
        return cls(
            stage=record["stage"],
            status=record["status"],
            progress=ProgressSnapshot.from_record(record["progress"]),
            resources=ResourceSnapshot.from_record(record["resources"]),
            cache=CacheSnapshot.from_record(record["cache"]),
            retries=record["retries"],
            last_event_sequence=record["last_event_sequence"],
            eta_seconds=record["eta_seconds"],
            uptime_seconds=record.get("uptime_seconds"),
            phase=record.get("phase"),
            infrastructure_retries=record.get("infrastructure_retries", 0),
            reasons=tuple(sorted(raw_reasons.items())),
            checkpoint=(
                CheckpointPointer.from_record(raw_checkpoint)
                if raw_checkpoint is not None
                else None
            ),
        )


@dataclass(frozen=True, slots=True)
class StageContext:
    """Minimal context supplied to an adapter execution."""

    run_root: Path
    attempt_root: Path
    input_catalog: ArtifactCatalog
    input_root: Path | None = None
    invocation: Mapping[str, Any] = field(default_factory=dict)

    def input_path(self, role: str) -> Path:
        """Resolve an input role without assuming input/output share a root."""

        root = self.input_root if self.input_root is not None else self.run_root
        return root / self.input_catalog.artifact(role).relative_path


class EventSink(Protocol):
    def emit(self, event: Mapping[str, Any]) -> None: ...


class StageAdapter(Protocol):
    """Public protocol that keeps the orchestrator stage-implementation neutral."""

    def describe(self, config: Mapping[str, Any]) -> StageDescription: ...

    def validate_inputs(self, catalog: ArtifactCatalog) -> GateResult: ...

    def execute(
        self,
        context: StageContext,
        event_sink: EventSink,
    ) -> Mapping[str, Any]: ...

    def validate_result(
        self,
        candidate: Mapping[str, Any],
        output_catalog: ArtifactCatalog,
    ) -> GateResult: ...

    def summarize(self, gate: GateResult) -> str: ...

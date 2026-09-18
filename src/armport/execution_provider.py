"""Frozen optional execution-provider and job-contract records.

This module is deliberately transport-neutral.  It contains the records which
must be frozen before a provider is contacted and the small amount of pure
validation needed by both an in-process worker and a future wire transport.
It does not discover binaries, devices, sockets, or environment endpoints.
"""

from __future__ import annotations

import json
import math
import re
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from enum import Enum
from typing import Any, Literal, Protocol, TypeAlias

from .io import stable_digest
from .verification_boundary import (
    AbiDeclaration,
    ByteRange,
    BoundaryObservation,
    ExecutionRequest,
    FrozenTarget,
    MappedImageRegion,
    LogicalMemoryRequirement,
    MemoryRequirement,
    ProjectedState,
    ProjectedStateComponent,
    RegionMapping,
    RelocationRequirement,
    RuntimeBinding,
    RuntimeRequirement,
    SourceImage,
    SourceInstructionRange,
    SourceRegion,
    StateComponentClass,
    StateComponentDeclaration,
    StateProjectionDeclaration,
    TargetEntry,
    TranslationRegion,
    TypedExit,
    VerificationCaseResult,
    VerificationBoundaryError,
)


EXECUTION_PROVIDER_PROTOCOL_VERSION = 1
EXECUTION_JOB_SCHEMA_VERSION = 1
EXECUTION_CASE_SCHEMA_VERSION = 1
EXECUTION_RESULT_SCHEMA_VERSION = 1
EXECUTION_LIFECYCLE_SCHEMA_VERSION = 1

EXECUTION_REASON_LAYERS = {
    "selection": ("DISABLED", "UNAVAILABLE", "UNSUPPORTED_CAPABILITY"),
    "transport": (
        "TRANSPORT_UNAVAILABLE", "TRANSPORT_AUTHENTICATION_FAILED",
        "TRANSPORT_PROTOCOL", "TRANSPORT_RESPONSE_OVERSIZE",
    ),
    "lifecycle": (
        "CANCELLED", "PROVIDER_FAILED", "RESOURCE_LIMIT", "EXECUTION_TIMEOUT",
    ),
    "guest": ("GUEST_RETURNED", "GUEST_FAULT"),
    "observation": (
        "OBSERVATION_MALFORMED", "OBSERVATION_INCOMPLETE",
        "OBSERVATION_WRONG_BINDING", "OBSERVATION_UNDECLARED_EFFECT",
    ),
    "comparison": ("VERIFICATION_MATCH", "VERIFICATION_MISMATCH"),
}

ExecutionSide = Literal["source", "target"]
ArtifactKind = Literal["source_image", "frozen_target", "runtime_artifact"]


class ExecutionProviderError(ValueError):
    """Bounded, machine-readable provider/transport failure."""

    def __init__(
        self,
        reason_code: str,
        short_label: str,
        *,
        detail: str | None = None,
    ) -> None:
        if not re.fullmatch(r"[A-Z][A-Z0-9_]{2,63}", reason_code):
            raise ValueError("reason_code must be a stable uppercase code")
        if not short_label or len(short_label) > 160:
            raise ValueError("short_label must be bounded and nonempty")
        self.reason_code = reason_code
        self.code = reason_code
        self.short_label = short_label
        self.label = short_label
        self.detail = detail[:240] if detail else None
        suffix = f": {self.detail}" if self.detail else ""
        super().__init__(f"{reason_code}: {short_label}{suffix}")


class ExecutionProviderPolicy(str, Enum):
    DISABLED = "disabled"
    OPTIONAL = "optional"
    REQUIRED = "required"


def _exact_keys(value: object, expected: set[str], *, label: str) -> dict[str, Any]:
    if not isinstance(value, dict) or set(value) != expected:
        raise ExecutionProviderError(
            "PROTOCOL_UNKNOWN_OR_MISSING_FIELD",
            f"{label} fields are not exact",
        )
    return value


def _strict_int(value: object, *, label: str, minimum: int = 0) -> int:
    if type(value) is not int or value < minimum:
        raise ExecutionProviderError("PROTOCOL_COERCED_SCALAR", f"{label} is not an integer")
    return value


def _strict_bool(value: object, *, label: str) -> bool:
    if type(value) is not bool:
        raise ExecutionProviderError("PROTOCOL_COERCED_SCALAR", f"{label} is not boolean")
    return value


def _strict_text(value: object, *, label: str, max_length: int = 512) -> str:
    if not isinstance(value, str) or not value or len(value) > max_length:
        raise ExecutionProviderError("PROTOCOL_FIELD_INVALID", f"{label} is invalid")
    return value


def _strict_string_tuple(value: object, *, label: str, allow_empty: bool = True) -> tuple[str, ...]:
    if not isinstance(value, list) or not all(isinstance(item, str) and item for item in value):
        raise ExecutionProviderError("PROTOCOL_FIELD_INVALID", f"{label} is invalid")
    result = tuple(value)
    if not allow_empty and not result:
        raise ExecutionProviderError("PROTOCOL_FIELD_INVALID", f"{label} is empty")
    if len(result) != len(set(result)):
        raise ExecutionProviderError("PROTOCOL_DUPLICATE_NAME", f"{label} contains duplicates")
    return result


def _canonical_json(value: object) -> bytes:
    try:
        return json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            allow_nan=False,
        ).encode("ascii")
    except (TypeError, ValueError, UnicodeEncodeError) as error:
        raise ExecutionProviderError("PROTOCOL_NONCANONICAL", "value is not canonical JSON") from error


def _canonical_record(value: object) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ExecutionProviderError("PROTOCOL_RECORD_INVALID", "record must be an object")
    encoded = _canonical_json(value)
    try:
        decoded = json.loads(
            encoded.decode("ascii"),
            parse_constant=lambda _value: (_ for _ in ()).throw(ValueError()),
        )
    except (TypeError, ValueError, json.JSONDecodeError) as error:
        raise ExecutionProviderError("PROTOCOL_NONCANONICAL", "record is not canonical") from error
    if decoded != value:
        raise ExecutionProviderError("PROTOCOL_NONCANONICAL", "record changed during canonical encoding")
    return decoded


def _decode_canonical_record(payload: bytes, *, label: str, limit: int) -> dict[str, Any]:
    if type(payload) is not bytes:
        raise ExecutionProviderError("PROTOCOL_FIELD_INVALID", f"{label} payload is not bytes")
    if len(payload) > limit:
        raise ExecutionProviderError("TRANSPORT_RESPONSE_OVERSIZE", f"{label} exceeds its byte limit")
    try:
        value = json.loads(
            payload.decode("ascii"),
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=lambda _value: (_ for _ in ()).throw(ValueError()),
        )
    except (UnicodeDecodeError, json.JSONDecodeError, TypeError, ValueError) as error:
        raise ExecutionProviderError("PROTOCOL_MALFORMED_JSON", f"{label} is not valid JSON") from error
    if not isinstance(value, dict) or _canonical_json(value) != payload:
        raise ExecutionProviderError("PROTOCOL_NONCANONICAL", f"{label} is not canonical JSON")
    return value


def _reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate object field")
        result[key] = value
    return result


@dataclass(frozen=True, slots=True)
class ExecutionResourceLimits:
    max_artifact_bytes: int
    max_request_bytes: int
    max_response_bytes: int
    max_memory_bytes: int
    max_instructions: int
    max_wall_time_ms: int
    max_concurrency: int
    retained_job_lifetime_s: int

    def __post_init__(self) -> None:
        values = (
            self.max_artifact_bytes,
            self.max_request_bytes,
            self.max_response_bytes,
            self.max_memory_bytes,
            self.max_instructions,
            self.max_wall_time_ms,
            self.max_concurrency,
            self.retained_job_lifetime_s,
        )
        if any(type(value) is not int or value <= 0 for value in values):
            raise ExecutionProviderError("CAPABILITY_LIMIT_INVALID", "resource limits must be positive integers")

    def as_record(self) -> dict[str, int]:
        return {
            "max_artifact_bytes": self.max_artifact_bytes,
            "max_request_bytes": self.max_request_bytes,
            "max_response_bytes": self.max_response_bytes,
            "max_memory_bytes": self.max_memory_bytes,
            "max_instructions": self.max_instructions,
            "max_wall_time_ms": self.max_wall_time_ms,
            "max_concurrency": self.max_concurrency,
            "retained_job_lifetime_s": self.retained_job_lifetime_s,
        }

    @classmethod
    def from_record(cls, value: object) -> "ExecutionResourceLimits":
        record = _exact_keys(
            value,
            {
                "max_artifact_bytes", "max_request_bytes", "max_response_bytes",
                "max_memory_bytes", "max_instructions", "max_wall_time_ms",
                "max_concurrency", "retained_job_lifetime_s",
            },
            label="resource limits",
        )
        return cls(*( _strict_int(record[name], label=name, minimum=1) for name in (
            "max_artifact_bytes", "max_request_bytes", "max_response_bytes",
            "max_memory_bytes", "max_instructions", "max_wall_time_ms",
            "max_concurrency", "retained_job_lifetime_s",
        )))


@dataclass(frozen=True, slots=True)
class ExecutionObservationCapability:
    """Declared normalized observations, not provider-specific traces."""

    projected_components: tuple[tuple[str, str], ...] = ()
    registers: bool = False
    integer_flags: bool = False
    fp_flags: bool = False
    fp_state: bool = False
    vector_state: bool = False
    memory_before_after: bool = False
    ordered_completed_effects: bool = False
    typed_exits: bool = False
    fault_kind_address_pc: bool = False
    partial_fault_state: bool = False
    restart_metadata: bool = False
    runtime_effects: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.projected_components, tuple):
            raise ExecutionProviderError("CAPABILITY_OBSERVATION_INVALID", "projected components must be a tuple")
        if any(
            not isinstance(item, tuple) or len(item) != 2
            or not isinstance(item[0], str) or not item[0]
            or not isinstance(item[1], str) or not item[1]
            for item in self.projected_components
        ):
            raise ExecutionProviderError("CAPABILITY_OBSERVATION_INVALID", "projected components are invalid")
        names = tuple(item[0] for item in self.projected_components)
        if len(names) != len(set(names)):
            raise ExecutionProviderError("CAPABILITY_OBSERVATION_INVALID", "projected components are duplicated")
        for value in (
            self.registers, self.integer_flags, self.fp_flags, self.fp_state,
            self.vector_state, self.memory_before_after, self.ordered_completed_effects,
            self.typed_exits, self.fault_kind_address_pc, self.partial_fault_state,
            self.restart_metadata, self.runtime_effects,
        ):
            if type(value) is not bool:
                raise ExecutionProviderError("CAPABILITY_OBSERVATION_INVALID", "observation flags must be boolean")

    def as_record(self) -> dict[str, Any]:
        return {
            "projected_components": [
                {"name": name, "classification": classification}
                for name, classification in self.projected_components
            ],
            "registers": self.registers,
            "integer_flags": self.integer_flags,
            "fp_flags": self.fp_flags,
            "fp_state": self.fp_state,
            "vector_state": self.vector_state,
            "memory_before_after": self.memory_before_after,
            "ordered_completed_effects": self.ordered_completed_effects,
            "typed_exits": self.typed_exits,
            "fault_kind_address_pc": self.fault_kind_address_pc,
            "partial_fault_state": self.partial_fault_state,
            "restart_metadata": self.restart_metadata,
            "runtime_effects": self.runtime_effects,
        }

    @classmethod
    def from_record(cls, value: object) -> "ExecutionObservationCapability":
        record = _exact_keys(
            value,
            {
                "projected_components", "registers", "integer_flags", "fp_flags",
                "fp_state", "vector_state", "memory_before_after",
                "ordered_completed_effects", "typed_exits", "fault_kind_address_pc",
                "partial_fault_state", "restart_metadata", "runtime_effects",
            },
            label="observation capability",
        )
        components = record["projected_components"]
        if not isinstance(components, list):
            raise ExecutionProviderError("CAPABILITY_OBSERVATION_INVALID", "projected components are invalid")
        parsed: list[tuple[str, str]] = []
        for item in components:
            item_record = _exact_keys(item, {"name", "classification"}, label="projected component")
            parsed.append((
                _strict_text(item_record["name"], label="component name"),
                _strict_text(item_record["classification"], label="component classification"),
            ))
        flags = {
            name: _strict_bool(record[name], label=name)
            for name in (
                "registers", "integer_flags", "fp_flags", "fp_state", "vector_state",
                "memory_before_after", "ordered_completed_effects", "typed_exits",
                "fault_kind_address_pc", "partial_fault_state", "restart_metadata",
                "runtime_effects",
            )
        }
        return cls(tuple(parsed), **flags)

    def missing_from(self, offered: "ExecutionObservationCapability") -> tuple[str, ...]:
        missing = [
            name for name in (
                "registers", "integer_flags", "fp_flags", "fp_state", "vector_state",
                "memory_before_after", "ordered_completed_effects", "typed_exits",
                "fault_kind_address_pc", "partial_fault_state", "restart_metadata",
                "runtime_effects",
            )
            if getattr(self, name) and not getattr(offered, name)
        ]
        offered_components = dict(offered.projected_components)
        missing.extend(
            f"component:{name}"
            for name, classification in self.projected_components
            if offered_components.get(name) != classification
        )
        return tuple(missing)


@dataclass(frozen=True, slots=True)
class ExecutionSideCapability:
    side: ExecutionSide
    isa: str
    byte_order: str
    modes: tuple[str, ...]
    abi_profile: str
    executable_memory: bool
    page_size: int
    address_min: int
    address_max: int
    observations: ExecutionObservationCapability
    executor_identity: str
    runtime_services: tuple[str, ...] = ()
    allowed_side_effects: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.side not in {"source", "target"} or not self.isa or self.byte_order not in {"little", "big"}:
            raise ExecutionProviderError("CAPABILITY_SIDE_INVALID", "execution side capability is invalid")
        if not isinstance(self.modes, tuple) or not self.modes or any(not isinstance(item, str) or not item for item in self.modes) or len(self.modes) != len(set(self.modes)):
            raise ExecutionProviderError("CAPABILITY_SIDE_INVALID", "execution modes are invalid")
        if (
            not self.abi_profile
            or type(self.executable_memory) is not bool
            or not isinstance(self.executor_identity, str)
            or not self.executor_identity
        ):
            raise ExecutionProviderError("CAPABILITY_SIDE_INVALID", "side ABI or executable mapping is invalid")
        if type(self.page_size) is not int or self.page_size <= 0 or self.page_size & (self.page_size - 1):
            raise ExecutionProviderError("CAPABILITY_SIDE_INVALID", "page size is invalid")
        if type(self.address_min) is not int or type(self.address_max) is not int or self.address_min < 0 or self.address_max < self.address_min:
            raise ExecutionProviderError("CAPABILITY_SIDE_INVALID", "address bounds are invalid")
        for label, values in (("runtime services", self.runtime_services), ("side effects", self.allowed_side_effects)):
            if not isinstance(values, tuple) or any(not isinstance(item, str) or not item for item in values) or len(values) != len(set(values)):
                raise ExecutionProviderError("CAPABILITY_SIDE_INVALID", f"{label} are invalid")

    def as_record(self) -> dict[str, Any]:
        return {
            "side": self.side,
            "isa": self.isa,
            "byte_order": self.byte_order,
            "modes": list(self.modes),
            "abi_profile": self.abi_profile,
            "executable_memory": self.executable_memory,
            "page_size": self.page_size,
            "address_min": self.address_min,
            "address_max": self.address_max,
            "observations": self.observations.as_record(),
            "executor_identity": self.executor_identity,
            "runtime_services": list(self.runtime_services),
            "allowed_side_effects": list(self.allowed_side_effects),
        }

    @classmethod
    def from_record(cls, value: object) -> "ExecutionSideCapability":
        record = _exact_keys(
            value,
            {
                "side", "isa", "byte_order", "modes", "abi_profile", "executable_memory",
                "page_size", "address_min", "address_max", "observations",
                "executor_identity", "runtime_services", "allowed_side_effects",
            },
            label="side capability",
        )
        side = record["side"]
        if side not in {"source", "target"}:
            raise ExecutionProviderError("CAPABILITY_SIDE_INVALID", "side is invalid")
        return cls(
            side=side,
            isa=_strict_text(record["isa"], label="ISA"),
            byte_order=_strict_text(record["byte_order"], label="byte order"),
            modes=_strict_string_tuple(record["modes"], label="modes", allow_empty=False),
            abi_profile=_strict_text(record["abi_profile"], label="ABI profile"),
            executable_memory=_strict_bool(record["executable_memory"], label="executable memory"),
            page_size=_strict_int(record["page_size"], label="page size", minimum=1),
            address_min=_strict_int(record["address_min"], label="address minimum"),
            address_max=_strict_int(record["address_max"], label="address maximum"),
            observations=ExecutionObservationCapability.from_record(record["observations"]),
            executor_identity=_strict_text(record["executor_identity"], label="executor identity"),
            runtime_services=_strict_string_tuple(record["runtime_services"], label="runtime services"),
            allowed_side_effects=_strict_string_tuple(record["allowed_side_effects"], label="allowed side effects"),
        )


@dataclass(frozen=True, slots=True)
class ExecutionProviderCapabilities:
    protocol_version: int
    provider_profile: str
    provider_identity: str
    engine_name: str
    engine_version: str
    engine_build: str
    runner_version: str
    operating_system: str
    host_architecture: str
    sides: tuple[ExecutionSideCapability, ...]
    limits: ExecutionResourceLimits
    capability_identity: str

    @classmethod
    def create(
        cls,
        *,
        provider_profile: str,
        provider_identity: str,
        engine_name: str,
        engine_version: str,
        engine_build: str,
        runner_version: str,
        operating_system: str,
        host_architecture: str,
        sides: tuple[ExecutionSideCapability, ...],
        limits: ExecutionResourceLimits,
    ) -> "ExecutionProviderCapabilities":
        body = {
            "protocol_version": EXECUTION_PROVIDER_PROTOCOL_VERSION,
            "provider_profile": provider_profile,
            "provider_identity": provider_identity,
            "engine_name": engine_name,
            "engine_version": engine_version,
            "engine_build": engine_build,
            "runner_version": runner_version,
            "operating_system": operating_system,
            "host_architecture": host_architecture,
            "sides": [item.as_record() for item in sides],
            "limits": limits.as_record(),
        }
        return cls(
            protocol_version=EXECUTION_PROVIDER_PROTOCOL_VERSION,
            provider_profile=provider_profile,
            provider_identity=provider_identity,
            engine_name=engine_name,
            engine_version=engine_version,
            engine_build=engine_build,
            runner_version=runner_version,
            operating_system=operating_system,
            host_architecture=host_architecture,
            sides=sides,
            limits=limits,
            capability_identity=stable_digest(body),
        )

    def __post_init__(self) -> None:
        if type(self.protocol_version) is not int or self.protocol_version != EXECUTION_PROVIDER_PROTOCOL_VERSION:
            raise ExecutionProviderError("CAPABILITY_PROTOCOL_UNSUPPORTED", "capability protocol version is unsupported")
        for value in (
            self.provider_profile, self.provider_identity, self.engine_name, self.engine_version,
            self.engine_build, self.runner_version, self.operating_system, self.host_architecture,
            self.capability_identity,
        ):
            if not isinstance(value, str) or not value:
                raise ExecutionProviderError("CAPABILITY_RECORD_INVALID", "capability identity fields are incomplete")
        if not isinstance(self.sides, tuple) or len(self.sides) != len({item.side for item in self.sides}):
            raise ExecutionProviderError("CAPABILITY_SIDE_INVALID", "capability sides must be unique")
        expected = stable_digest({
            "protocol_version": self.protocol_version,
            "provider_profile": self.provider_profile,
            "provider_identity": self.provider_identity,
            "engine_name": self.engine_name,
            "engine_version": self.engine_version,
            "engine_build": self.engine_build,
            "runner_version": self.runner_version,
            "operating_system": self.operating_system,
            "host_architecture": self.host_architecture,
            "sides": [item.as_record() for item in self.sides],
            "limits": self.limits.as_record(),
        })
        if self.capability_identity != expected:
            raise ExecutionProviderError("CAPABILITY_IDENTITY_MISMATCH", "capability identity does not match its snapshot")

    def as_record(self) -> dict[str, Any]:
        return {
            "protocol_version": self.protocol_version,
            "provider_profile": self.provider_profile,
            "provider_identity": self.provider_identity,
            "engine_name": self.engine_name,
            "engine_version": self.engine_version,
            "engine_build": self.engine_build,
            "runner_version": self.runner_version,
            "operating_system": self.operating_system,
            "host_architecture": self.host_architecture,
            "sides": [item.as_record() for item in self.sides],
            "limits": self.limits.as_record(),
            "capability_identity": self.capability_identity,
        }

    @classmethod
    def from_record(cls, value: object) -> "ExecutionProviderCapabilities":
        record = _exact_keys(
            value,
            {
                "protocol_version", "provider_profile", "provider_identity", "engine_name",
                "engine_version", "engine_build", "runner_version", "operating_system",
                "host_architecture", "sides", "limits", "capability_identity",
            },
            label="capability snapshot",
        )
        sides = record["sides"]
        if not isinstance(sides, list):
            raise ExecutionProviderError("CAPABILITY_SIDE_INVALID", "capability sides are invalid")
        return cls(
            protocol_version=_strict_int(record["protocol_version"], label="protocol version"),
            provider_profile=_strict_text(record["provider_profile"], label="provider profile"),
            provider_identity=_strict_text(record["provider_identity"], label="provider identity"),
            engine_name=_strict_text(record["engine_name"], label="engine name"),
            engine_version=_strict_text(record["engine_version"], label="engine version"),
            engine_build=_strict_text(record["engine_build"], label="engine build"),
            runner_version=_strict_text(record["runner_version"], label="runner version"),
            operating_system=_strict_text(record["operating_system"], label="operating system"),
            host_architecture=_strict_text(record["host_architecture"], label="host architecture"),
            sides=tuple(ExecutionSideCapability.from_record(item) for item in sides),
            limits=ExecutionResourceLimits.from_record(record["limits"]),
            capability_identity=_strict_text(record["capability_identity"], label="capability identity"),
        )


@dataclass(frozen=True, slots=True)
class ExecutionCapabilityRequirement:
    """One side's complete, pre-freeze capability requirement."""

    side: ExecutionSide
    isa: str
    mode: str
    address_range: ByteRange
    executable_memory: bool
    observations: ExecutionObservationCapability
    limits: ExecutionResourceLimits
    page_size: int | None = None
    runtime_services: tuple[str, ...] = ()
    side_effect_classes: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.side not in {"source", "target"} or not self.isa or not self.mode:
            raise ExecutionProviderError("CAPABILITY_REQUIREMENT_INVALID", "capability requirement is incomplete")
        if type(self.executable_memory) is not bool:
            raise ExecutionProviderError("CAPABILITY_REQUIREMENT_INVALID", "executable-memory requirement is invalid")
        if self.page_size is not None and (
            type(self.page_size) is not int
            or self.page_size <= 0
            or self.page_size & (self.page_size - 1)
        ):
            raise ExecutionProviderError("CAPABILITY_REQUIREMENT_INVALID", "required page size is invalid")
        for label, values in (
            ("runtime services", self.runtime_services),
            ("side effects", self.side_effect_classes),
        ):
            if (
                not isinstance(values, tuple)
                or any(not isinstance(item, str) or not item for item in values)
                or len(values) != len(set(values))
            ):
                raise ExecutionProviderError("CAPABILITY_REQUIREMENT_INVALID", f"{label} are invalid")


ExecutionProviderAttemptDisposition = Literal["selected", "unavailable", "unsupported"]


@dataclass(frozen=True, slots=True)
class ExecutionProviderAttempt:
    """One bounded attempt in the explicitly configured pre-freeze order."""

    provider_profile: str
    disposition: ExecutionProviderAttemptDisposition
    reason_code: str | None = None
    short_label: str | None = None

    def __post_init__(self) -> None:
        if not self.provider_profile or self.disposition not in {"selected", "unavailable", "unsupported"}:
            raise ExecutionProviderError("SELECTION_ATTEMPT_INVALID", "provider attempt is incomplete")
        if self.disposition == "selected":
            if self.reason_code is not None or self.short_label is not None:
                raise ExecutionProviderError("SELECTION_ATTEMPT_INVALID", "selected attempt has a rejection reason")
        elif (
            not isinstance(self.reason_code, str)
            or not self.reason_code
            or not isinstance(self.short_label, str)
            or not self.short_label
        ):
            raise ExecutionProviderError("SELECTION_ATTEMPT_INVALID", "rejected attempt has no bounded reason")

    def as_record(self) -> dict[str, Any]:
        return {
            "provider_profile": self.provider_profile,
            "disposition": self.disposition,
            "reason_code": self.reason_code,
            "short_label": self.short_label,
        }

    @classmethod
    def from_record(cls, value: object) -> "ExecutionProviderAttempt":
        record = _exact_keys(
            value,
            {"provider_profile", "disposition", "reason_code", "short_label"},
            label="provider attempt",
        )
        disposition = record["disposition"]
        if disposition not in {"selected", "unavailable", "unsupported"}:
            raise ExecutionProviderError("SELECTION_ATTEMPT_INVALID", "provider attempt disposition is invalid")
        reason = record["reason_code"]
        label = record["short_label"]
        if reason is not None and not isinstance(reason, str):
            raise ExecutionProviderError("SELECTION_ATTEMPT_INVALID", "provider attempt reason is invalid")
        if label is not None and not isinstance(label, str):
            raise ExecutionProviderError("SELECTION_ATTEMPT_INVALID", "provider attempt label is invalid")
        return cls(
            _strict_text(record["provider_profile"], label="provider profile"),
            disposition,
            reason,
            label,
        )


@dataclass(frozen=True, slots=True)
class ExecutionProviderSelection:
    """One side's provider choice frozen into a run plan before execution."""

    policy: ExecutionProviderPolicy
    side: ExecutionSide
    provider_profile: str
    provider_identity: str | None
    capability_identity: str | None
    source_executor_identity: str
    target_executor_identity: str
    attempts: tuple[ExecutionProviderAttempt, ...] = ()

    def __post_init__(self) -> None:
        if (
            not isinstance(self.policy, ExecutionProviderPolicy)
            or self.side not in {"source", "target"}
            or not isinstance(self.provider_profile, str)
            or not self.provider_profile
            or not isinstance(self.source_executor_identity, str)
            or not self.source_executor_identity
            or not isinstance(self.target_executor_identity, str)
            or not self.target_executor_identity
        ):
            raise ExecutionProviderError("SELECTION_RECORD_INVALID", "provider selection is incomplete")
        if any(
            item is not None and (not isinstance(item, str) or not item)
            for item in (self.provider_identity, self.capability_identity)
        ):
            raise ExecutionProviderError("SELECTION_RECORD_INVALID", "provider selection identity is invalid")
        if (self.provider_identity is None) != (self.capability_identity is None):
            raise ExecutionProviderError("SELECTION_RECORD_INVALID", "provider and capability identity must be paired")
        if not isinstance(self.attempts, tuple) or any(
            not isinstance(item, ExecutionProviderAttempt) for item in self.attempts
        ):
            raise ExecutionProviderError("SELECTION_RECORD_INVALID", "provider attempts are not frozen")
        profiles = tuple(item.provider_profile for item in self.attempts)
        if len(profiles) != len(set(profiles)):
            raise ExecutionProviderError("SELECTION_RECORD_INVALID", "provider profiles were attempted more than once")
        selected = tuple(item for item in self.attempts if item.disposition == "selected")
        if len(selected) > 1 or (selected and selected[-1] is not self.attempts[-1]):
            raise ExecutionProviderError("SELECTION_RECORD_INVALID", "selected provider attempt is not terminal")
        if self.provider_identity is None:
            if selected or self.policy is ExecutionProviderPolicy.REQUIRED:
                raise ExecutionProviderError("SELECTION_RECORD_INVALID", "provider selection decision is inconsistent")
        elif not selected or selected[0].provider_profile != self.provider_profile:
            raise ExecutionProviderError("SELECTION_RECORD_INVALID", "selected provider is absent from attempts")
        if self.policy is ExecutionProviderPolicy.DISABLED and self.attempts:
            raise ExecutionProviderError("SELECTION_RECORD_INVALID", "disabled policy cannot attempt discovery")

    @property
    def selected(self) -> bool:
        return self.provider_identity is not None

    def as_record(self) -> dict[str, Any]:
        return {
            "policy": self.policy.value,
            "side": self.side,
            "provider_profile": self.provider_profile,
            "provider_identity": self.provider_identity,
            "capability_identity": self.capability_identity,
            "source_executor_identity": self.source_executor_identity,
            "target_executor_identity": self.target_executor_identity,
            "attempts": [item.as_record() for item in self.attempts],
        }

    @classmethod
    def from_record(cls, value: object) -> "ExecutionProviderSelection":
        record = _exact_keys(
            value,
            {
                "policy", "side", "provider_profile", "provider_identity",
                "capability_identity", "source_executor_identity",
                "target_executor_identity", "attempts",
            },
            label="provider selection",
        )
        try:
            policy = ExecutionProviderPolicy(record["policy"])
        except (TypeError, ValueError) as error:
            raise ExecutionProviderError("SELECTION_RECORD_INVALID", "provider policy is invalid") from error
        side = record["side"]
        if side not in {"source", "target"}:
            raise ExecutionProviderError("SELECTION_RECORD_INVALID", "provider selection side is invalid")
        identities: list[str | None] = []
        for name in ("provider_identity", "capability_identity"):
            item = record[name]
            if item is not None and (not isinstance(item, str) or not item):
                raise ExecutionProviderError("SELECTION_RECORD_INVALID", "provider selection identity is invalid")
            identities.append(item)
        attempts = record["attempts"]
        if not isinstance(attempts, list):
            raise ExecutionProviderError("SELECTION_RECORD_INVALID", "provider attempts are malformed")
        return cls(
            policy,
            side,
            _strict_text(record["provider_profile"], label="provider profile"),
            *identities,
            _strict_text(record["source_executor_identity"], label="source executor identity"),
            _strict_text(record["target_executor_identity"], label="target executor identity"),
            tuple(ExecutionProviderAttempt.from_record(item) for item in attempts),
        )


@dataclass(frozen=True, slots=True)
class ExecutionObservationRequirements:
    """Observation obligations copied from the existing frozen target."""

    capability: ExecutionObservationCapability
    memory_requirements: tuple[str, ...] = ()
    runtime_requirements: tuple[str, ...] = ()
    fault_detail: bool = False

    def __post_init__(self) -> None:
        for label, values in (("memory requirements", self.memory_requirements), ("runtime requirements", self.runtime_requirements)):
            if not isinstance(values, tuple) or any(not isinstance(item, str) or not item for item in values) or len(values) != len(set(values)):
                raise ExecutionProviderError("PROTOCOL_OBSERVATION_INVALID", f"{label} are invalid")
        if type(self.fault_detail) is not bool:
            raise ExecutionProviderError("PROTOCOL_OBSERVATION_INVALID", "fault detail is not boolean")

    def as_record(self) -> dict[str, Any]:
        return {
            "capability": self.capability.as_record(),
            "memory_requirements": list(self.memory_requirements),
            "runtime_requirements": list(self.runtime_requirements),
            "fault_detail": self.fault_detail,
        }

    @classmethod
    def from_record(cls, value: object) -> "ExecutionObservationRequirements":
        record = _exact_keys(value, {"capability", "memory_requirements", "runtime_requirements", "fault_detail"}, label="observation requirements")
        return cls(
            ExecutionObservationCapability.from_record(record["capability"]),
            _strict_string_tuple(record["memory_requirements"], label="memory requirements"),
            _strict_string_tuple(record["runtime_requirements"], label="runtime requirements"),
            _strict_bool(record["fault_detail"], label="fault detail"),
        )


@dataclass(frozen=True, slots=True)
class ExecutionArtifactReference:
    kind: ArtifactKind
    identity: str
    size_bytes: int
    content: bytes | None = None

    def __post_init__(self) -> None:
        if self.kind not in {"source_image", "frozen_target", "runtime_artifact"} or not self.identity or "/" in self.identity or "\\" in self.identity or "://" in self.identity:
            raise ExecutionProviderError("ARTIFACT_REFERENCE_INVALID", "artifact reference is incomplete")
        if type(self.size_bytes) is not int or self.size_bytes < 0:
            raise ExecutionProviderError("ARTIFACT_REFERENCE_INVALID", "artifact size is invalid")
        if self.content is not None and (
            not isinstance(self.content, bytes) or len(self.content) != self.size_bytes
        ):
            raise ExecutionProviderError("ARTIFACT_REFERENCE_INVALID", "artifact bytes do not match the declared size")

    def as_record(self, *, include_content: bool = True) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "identity": self.identity,
            "size_bytes": self.size_bytes,
            "content_hex": self.content.hex() if include_content and self.content is not None else None,
        }

    @classmethod
    def from_record(cls, value: object) -> "ExecutionArtifactReference":
        record = _exact_keys(value, {"kind", "identity", "size_bytes", "content_hex"}, label="artifact reference")
        kind = record["kind"]
        if kind not in {"source_image", "frozen_target", "runtime_artifact"}:
            raise ExecutionProviderError("ARTIFACT_REFERENCE_INVALID", "artifact kind is invalid")
        content_hex = record["content_hex"]
        if content_hex is not None and (not isinstance(content_hex, str) or len(content_hex) % 2):
            raise ExecutionProviderError("ARTIFACT_REFERENCE_INVALID", "artifact bytes are malformed")
        try:
            content = bytes.fromhex(content_hex) if content_hex is not None else None
        except ValueError as error:
            raise ExecutionProviderError("ARTIFACT_REFERENCE_INVALID", "artifact bytes are malformed") from error
        return cls(
            kind,
            _strict_text(record["identity"], label="artifact identity"),
            _strict_int(record["size_bytes"], label="artifact size"),
            content,
        )


def _hex_record(value: bytes, *, label: str) -> str:
    if not isinstance(value, bytes):
        raise ExecutionProviderError("PROTOCOL_FIELD_INVALID", f"{label} is not bytes")
    return value.hex()


def _bytes_from_hex(value: object, *, label: str) -> bytes:
    if not isinstance(value, str) or len(value) % 2:
        raise ExecutionProviderError("PROTOCOL_FIELD_INVALID", f"{label} is not hex")
    try:
        return bytes.fromhex(value)
    except ValueError as error:
        raise ExecutionProviderError("PROTOCOL_FIELD_INVALID", f"{label} is not hex") from error


@dataclass(frozen=True, slots=True)
class ExecutionCaseEnvelope:
    """Explicit serializable projection of one existing ExecutionRequest."""

    codec_label: str
    codec_version: str
    source_artifact: ExecutionArtifactReference
    source_region_record: bytes
    frozen_target_identity: str
    target_artifact: ExecutionArtifactReference
    target_validation_identity: str
    entry_id: str
    initial_state_record: bytes
    initial_projection_record: bytes
    runtime_bindings_record: bytes
    required_observations: ExecutionObservationRequirements
    producer_side_input: bytes | None = None
    case_payload: bytes = b""

    def __post_init__(self) -> None:
        for label, value in (
            ("codec label", self.codec_label), ("codec version", self.codec_version),
            ("frozen target identity", self.frozen_target_identity),
            ("target validation identity", self.target_validation_identity), ("entry", self.entry_id),
        ):
            if not isinstance(value, str) or not value:
                raise ExecutionProviderError("PROTOCOL_CASE_INVALID", f"{label} is incomplete")
        for label, value in (
            ("source region", self.source_region_record),
            ("initial state", self.initial_state_record),
            ("initial projection", self.initial_projection_record),
            ("runtime bindings", self.runtime_bindings_record),
        ):
            if not isinstance(value, bytes):
                raise ExecutionProviderError("PROTOCOL_CASE_INVALID", f"{label} record is not bytes")
        if self.producer_side_input is not None and not isinstance(self.producer_side_input, bytes):
            raise ExecutionProviderError("PROTOCOL_CASE_INVALID", "producer side input is not bytes")
        if not isinstance(self.case_payload, bytes) or not self.case_payload:
            raise ExecutionProviderError("PROTOCOL_CASE_INVALID", "case payload is not bytes")

    def as_record(self) -> dict[str, Any]:
        return {
            "schema_version": EXECUTION_CASE_SCHEMA_VERSION,
            "codec_label": self.codec_label,
            "codec_version": self.codec_version,
            "source_artifact": self.source_artifact.as_record(),
            "source_region_record": _hex_record(self.source_region_record, label="source region"),
            "frozen_target_identity": self.frozen_target_identity,
            "target_artifact": self.target_artifact.as_record(),
            "target_validation_identity": self.target_validation_identity,
            "entry_id": self.entry_id,
            "initial_state_record": _hex_record(self.initial_state_record, label="initial state"),
            "initial_projection_record": _hex_record(self.initial_projection_record, label="initial projection"),
            "runtime_bindings_record": _hex_record(self.runtime_bindings_record, label="runtime bindings"),
            "required_observations": self.required_observations.as_record(),
            "producer_side_input": (
                _hex_record(self.producer_side_input, label="producer side input")
                if self.producer_side_input is not None else None
            ),
            "case_payload": _hex_record(self.case_payload, label="case payload"),
        }

    @classmethod
    def from_record(cls, value: object) -> "ExecutionCaseEnvelope":
        record = _exact_keys(
            value,
            {
                "schema_version", "codec_label", "codec_version", "source_artifact",
                "source_region_record", "frozen_target_identity", "target_artifact",
                "target_validation_identity", "entry_id", "initial_state_record",
                "initial_projection_record", "runtime_bindings_record",
                "required_observations", "producer_side_input", "case_payload",
            },
            label="case envelope",
        )
        if type(record["schema_version"]) is not int or record["schema_version"] != EXECUTION_CASE_SCHEMA_VERSION:
            raise ExecutionProviderError("PROTOCOL_VERSION_UNSUPPORTED", "case schema version is unsupported")
        return cls(
            _strict_text(record["codec_label"], label="codec label"),
            _strict_text(record["codec_version"], label="codec version"),
            ExecutionArtifactReference.from_record(record["source_artifact"]),
            _bytes_from_hex(record["source_region_record"], label="source region"),
            _strict_text(record["frozen_target_identity"], label="frozen target identity"),
            ExecutionArtifactReference.from_record(record["target_artifact"]),
            _strict_text(record["target_validation_identity"], label="target validation identity"),
            _strict_text(record["entry_id"], label="entry"),
            _bytes_from_hex(record["initial_state_record"], label="initial state"),
            _bytes_from_hex(record["initial_projection_record"], label="initial projection"),
            _bytes_from_hex(record["runtime_bindings_record"], label="runtime bindings"),
            ExecutionObservationRequirements.from_record(record["required_observations"]),
            None if record["producer_side_input"] is None else _bytes_from_hex(record["producer_side_input"], label="producer side input"),
            _bytes_from_hex(record["case_payload"], label="case payload"),
        )


@dataclass(frozen=True, slots=True)
class ExecutionJobRequest:
    """One complete, idempotently submitted execution-side request."""

    provider_profile: str
    provider_identity: str
    capability_identity: str
    side: ExecutionSide
    case_envelope: ExecutionCaseEnvelope
    limits: ExecutionResourceLimits
    network_access: bool
    side_effect_classes: tuple[str, ...]
    request_identity: str
    schema_version: int = EXECUTION_JOB_SCHEMA_VERSION

    @classmethod
    def create(
        cls,
        *,
        provider_profile: str,
        provider_identity: str,
        capability_identity: str,
        side: ExecutionSide,
        case_envelope: ExecutionCaseEnvelope,
        limits: ExecutionResourceLimits,
        network_access: bool = False,
        side_effect_classes: tuple[str, ...] = (),
    ) -> "ExecutionJobRequest":
        body = cls._body_record(
            schema_version=EXECUTION_JOB_SCHEMA_VERSION,
            provider_profile=provider_profile,
            provider_identity=provider_identity,
            capability_identity=capability_identity,
            side=side,
            case_envelope=case_envelope,
            limits=limits,
            network_access=network_access,
            side_effect_classes=side_effect_classes,
        )
        return cls(
            provider_profile, provider_identity, capability_identity, side,
            case_envelope, limits, network_access, side_effect_classes,
            stable_digest(body),
        )

    @staticmethod
    def _body_record(**values: Any) -> dict[str, Any]:
        envelope = values["case_envelope"]
        return {
            "schema_version": values["schema_version"],
            "provider_profile": values["provider_profile"],
            "provider_identity": values["provider_identity"],
            "capability_identity": values["capability_identity"],
            "side": values["side"],
            "case_envelope": envelope.as_record(),
            "limits": values["limits"].as_record(),
            "network_access": values["network_access"],
            "side_effect_classes": list(values["side_effect_classes"]),
        }

    def __post_init__(self) -> None:
        if self.schema_version != EXECUTION_JOB_SCHEMA_VERSION or self.side not in {"source", "target"}:
            raise ExecutionProviderError("PROTOCOL_VERSION_UNSUPPORTED", "job schema or side is unsupported")
        for label, value in (("provider profile", self.provider_profile), ("provider identity", self.provider_identity), ("capability identity", self.capability_identity), ("request identity", self.request_identity)):
            if not isinstance(value, str) or not value:
                raise ExecutionProviderError("PROTOCOL_REQUEST_INVALID", f"{label} is incomplete")
        if self.case_envelope.codec_label == "" or self.case_envelope.codec_version == "":
            raise ExecutionProviderError("PROTOCOL_CASE_INVALID", "case codec is incomplete")
        if type(self.network_access) is not bool:
            raise ExecutionProviderError("PROTOCOL_COERCED_SCALAR", "network access is not boolean")
        if not isinstance(self.side_effect_classes, tuple) or any(not isinstance(item, str) or not item for item in self.side_effect_classes) or len(self.side_effect_classes) != len(set(self.side_effect_classes)):
            raise ExecutionProviderError("PROTOCOL_SIDE_EFFECT_INVALID", "side-effect classes are invalid")
        expected = stable_digest(self.body_record())
        if self.request_identity != expected:
            raise ExecutionProviderError("REQUEST_IDENTITY_MISMATCH", "request identity does not match canonical content")

    def body_record(self) -> dict[str, Any]:
        return self._body_record(
            schema_version=self.schema_version,
            provider_profile=self.provider_profile,
            provider_identity=self.provider_identity,
            capability_identity=self.capability_identity,
            side=self.side,
            case_envelope=self.case_envelope,
            limits=self.limits,
            network_access=self.network_access,
            side_effect_classes=self.side_effect_classes,
        )

    def as_record(self) -> dict[str, Any]:
        return {**self.body_record(), "request_identity": self.request_identity}

    def canonical_bytes(self) -> bytes:
        return _canonical_json(self.as_record())

    @classmethod
    def from_record(cls, value: object, *, max_bytes: int) -> "ExecutionJobRequest":
        if isinstance(value, bytes):
            record = _decode_canonical_record(value, label="job request", limit=max_bytes)
        else:
            record = _canonical_record(value)
            if len(_canonical_json(record)) > max_bytes:
                raise ExecutionProviderError("TRANSPORT_REQUEST_OVERSIZE", "job request exceeds its byte limit")
        record = _exact_keys(
            record,
            {
                "schema_version", "provider_profile", "provider_identity", "capability_identity",
                "side", "case_envelope", "limits", "network_access", "side_effect_classes",
                "request_identity",
            },
            label="job request",
        )
        side = record["side"]
        if side not in {"source", "target"}:
            raise ExecutionProviderError("PROTOCOL_WRONG_SIDE", "job side is invalid")
        side_effects = _strict_string_tuple(record["side_effect_classes"], label="side effects")
        return cls(
            _strict_text(record["provider_profile"], label="provider profile"),
            _strict_text(record["provider_identity"], label="provider identity"),
            _strict_text(record["capability_identity"], label="capability identity"),
            side,
            ExecutionCaseEnvelope.from_record(record["case_envelope"]),
            ExecutionResourceLimits.from_record(record["limits"]),
            _strict_bool(record["network_access"], label="network access"),
            side_effects,
            _strict_text(record["request_identity"], label="request identity"),
            _strict_int(record["schema_version"], label="schema version"),
        )


@dataclass(frozen=True, slots=True)
class ExecutionJobResult:
    """A completed envelope; never a pass, promotion, cache, or evidence claim."""

    request_identity: str
    job_id: str
    provider_identity: str
    capability_identity: str
    side: ExecutionSide
    case_codec: str
    case_codec_version: str
    source_artifact_identity: str
    frozen_target_identity: str
    target_artifact_identity: str
    target_validation_identity: str
    terminal_outcome: str
    actual_engine_manifest: bytes
    raw_observation: bytes
    instruction_count: int
    wall_time_ms: int
    peak_memory_bytes: int
    response_bytes: int
    reason_code: str | None = None
    short_label: str | None = None
    schema_version: int = EXECUTION_RESULT_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.schema_version != EXECUTION_RESULT_SCHEMA_VERSION or self.side not in {"source", "target"}:
            raise ExecutionProviderError("PROTOCOL_VERSION_UNSUPPORTED", "result schema or side is unsupported")
        for label, value in (
            ("request identity", self.request_identity), ("job ID", self.job_id),
            ("provider identity", self.provider_identity), ("capability identity", self.capability_identity),
            ("case codec", self.case_codec), ("case codec version", self.case_codec_version),
            ("source artifact identity", self.source_artifact_identity),
            ("frozen target identity", self.frozen_target_identity),
            ("target artifact identity", self.target_artifact_identity),
            ("target validation identity", self.target_validation_identity),
            ("terminal outcome", self.terminal_outcome),
        ):
            if not isinstance(value, str) or not value:
                raise ExecutionProviderError("PROTOCOL_RESULT_INVALID", f"{label} is incomplete")
        if not isinstance(self.actual_engine_manifest, bytes) or not isinstance(self.raw_observation, bytes):
            raise ExecutionProviderError("PROTOCOL_RESULT_INVALID", "result payload is not bytes")
        if any(type(value) is not int or value < 0 for value in (self.instruction_count, self.wall_time_ms, self.peak_memory_bytes, self.response_bytes)):
            raise ExecutionProviderError("PROTOCOL_RESULT_INVALID", "result metrics are invalid")
        if self.reason_code is None:
            if self.short_label is not None:
                raise ExecutionProviderError("PROTOCOL_RESULT_INVALID", "result label has no reason code")
        elif not re.fullmatch(r"[A-Z][A-Z0-9_]{2,63}", self.reason_code) or not isinstance(self.short_label, str) or not self.short_label:
            raise ExecutionProviderError("PROTOCOL_RESULT_INVALID", "result reason is invalid")

    def as_record(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "request_identity": self.request_identity,
            "job_id": self.job_id,
            "provider_identity": self.provider_identity,
            "capability_identity": self.capability_identity,
            "side": self.side,
            "case_codec": self.case_codec,
            "case_codec_version": self.case_codec_version,
            "source_artifact_identity": self.source_artifact_identity,
            "frozen_target_identity": self.frozen_target_identity,
            "target_artifact_identity": self.target_artifact_identity,
            "target_validation_identity": self.target_validation_identity,
            "terminal_outcome": self.terminal_outcome,
            "actual_engine_manifest_hex": self.actual_engine_manifest.hex(),
            "raw_observation_hex": self.raw_observation.hex(),
            "instruction_count": self.instruction_count,
            "wall_time_ms": self.wall_time_ms,
            "peak_memory_bytes": self.peak_memory_bytes,
            "response_bytes": self.response_bytes,
            "reason_code": self.reason_code,
            "short_label": self.short_label,
        }

    @classmethod
    def from_record(cls, value: object, *, max_bytes: int) -> "ExecutionJobResult":
        if isinstance(value, bytes):
            record = _decode_canonical_record(value, label="job result", limit=max_bytes)
        else:
            record = _canonical_record(value)
            if len(_canonical_json(record)) > max_bytes:
                raise ExecutionProviderError("TRANSPORT_RESPONSE_OVERSIZE", "job result exceeds its byte limit")
        record = _exact_keys(
            record,
            {
                "schema_version", "request_identity", "job_id", "provider_identity",
                "capability_identity", "side", "case_codec", "case_codec_version",
                "source_artifact_identity", "frozen_target_identity", "target_artifact_identity",
                "target_validation_identity", "terminal_outcome", "actual_engine_manifest_hex",
                "raw_observation_hex", "instruction_count", "wall_time_ms", "peak_memory_bytes",
                "response_bytes", "reason_code", "short_label",
            },
            label="job result",
        )
        side = record["side"]
        if side not in {"source", "target"}:
            raise ExecutionProviderError("PROTOCOL_WRONG_SIDE", "result side is invalid")
        actual = _bytes_from_hex(record["actual_engine_manifest_hex"], label="engine manifest")
        raw = _bytes_from_hex(record["raw_observation_hex"], label="raw observation")
        reason = record["reason_code"]
        label = record["short_label"]
        if reason is not None and not isinstance(reason, str):
            raise ExecutionProviderError("PROTOCOL_RESULT_INVALID", "result reason is invalid")
        if label is not None and not isinstance(label, str):
            raise ExecutionProviderError("PROTOCOL_RESULT_INVALID", "result label is invalid")
        return cls(
            _strict_text(record["request_identity"], label="request identity"),
            _strict_text(record["job_id"], label="job ID"),
            _strict_text(record["provider_identity"], label="provider identity"),
            _strict_text(record["capability_identity"], label="capability identity"),
            side,
            _strict_text(record["case_codec"], label="case codec"),
            _strict_text(record["case_codec_version"], label="case codec version"),
            _strict_text(record["source_artifact_identity"], label="source artifact identity"),
            _strict_text(record["frozen_target_identity"], label="frozen target identity"),
            _strict_text(record["target_artifact_identity"], label="target artifact identity"),
            _strict_text(record["target_validation_identity"], label="target validation identity"),
            _strict_text(record["terminal_outcome"], label="terminal outcome"),
            actual,
            raw,
            _strict_int(record["instruction_count"], label="instruction count"),
            _strict_int(record["wall_time_ms"], label="wall time"),
            _strict_int(record["peak_memory_bytes"], label="peak memory"),
            _strict_int(record["response_bytes"], label="response bytes"),
            reason,
            label,
            _strict_int(record["schema_version"], label="schema version"),
        )


def execution_engine_manifest_bytes(
    capabilities: ExecutionProviderCapabilities,
) -> bytes:
    """Return the canonical actual-engine manifest bound by a result."""

    return _canonical_json({
        "schema_version": EXECUTION_RESULT_SCHEMA_VERSION,
        "provider_identity": capabilities.provider_identity,
        "engine_name": capabilities.engine_name,
        "engine_version": capabilities.engine_version,
        "engine_build": capabilities.engine_build,
        "runner_version": capabilities.runner_version,
        "operating_system": capabilities.operating_system,
        "host_architecture": capabilities.host_architecture,
    })


def validate_execution_engine_manifest(
    capabilities: ExecutionProviderCapabilities,
    payload: bytes,
) -> None:
    """Reproduce the selected provider/build fields from returned manifest bytes."""

    record = _decode_canonical_record(
        payload,
        label="actual engine manifest",
        limit=64 * 1024,
    )
    expected = _decode_canonical_record(
        execution_engine_manifest_bytes(capabilities),
        label="expected engine manifest",
        limit=64 * 1024,
    )
    if record != expected:
        raise ExecutionProviderError(
            "OBSERVATION_WRONG_BINDING",
            "actual engine manifest does not reproduce the selected provider",
        )


class ExecutionLifecycleState(str, Enum):
    QUEUED = "queued"
    RUNNING = "running"
    CANCEL_REQUESTED = "cancel_requested"
    COMPLETED = "completed"
    CANCELLED = "cancelled"
    FAILED = "failed"

    @property
    def terminal(self) -> bool:
        return self in {self.COMPLETED, self.CANCELLED, self.FAILED}


class ExecutionLifecycleEvent(str, Enum):
    START = "start"
    COMPLETE = "complete"
    CANCEL = "cancel"
    FAIL = "fail"


def transition_execution_lifecycle(
    state: ExecutionLifecycleState,
    event: ExecutionLifecycleEvent,
) -> ExecutionLifecycleState:
    """Apply only one of the frozen lifecycle transitions."""

    transitions = {
        (ExecutionLifecycleState.QUEUED, ExecutionLifecycleEvent.START): ExecutionLifecycleState.RUNNING,
        (ExecutionLifecycleState.QUEUED, ExecutionLifecycleEvent.CANCEL): ExecutionLifecycleState.CANCELLED,
        (ExecutionLifecycleState.QUEUED, ExecutionLifecycleEvent.FAIL): ExecutionLifecycleState.FAILED,
        (ExecutionLifecycleState.RUNNING, ExecutionLifecycleEvent.COMPLETE): ExecutionLifecycleState.COMPLETED,
        (ExecutionLifecycleState.RUNNING, ExecutionLifecycleEvent.CANCEL): ExecutionLifecycleState.CANCEL_REQUESTED,
        (ExecutionLifecycleState.RUNNING, ExecutionLifecycleEvent.FAIL): ExecutionLifecycleState.FAILED,
        (ExecutionLifecycleState.CANCEL_REQUESTED, ExecutionLifecycleEvent.CANCEL): ExecutionLifecycleState.CANCELLED,
        (ExecutionLifecycleState.CANCEL_REQUESTED, ExecutionLifecycleEvent.FAIL): ExecutionLifecycleState.FAILED,
        # Cancellation is idempotent after the worker has already reached a
        # terminal state; no other terminal event is accepted.
        (ExecutionLifecycleState.CANCELLED, ExecutionLifecycleEvent.CANCEL): ExecutionLifecycleState.CANCELLED,
        (ExecutionLifecycleState.COMPLETED, ExecutionLifecycleEvent.CANCEL): ExecutionLifecycleState.COMPLETED,
        (ExecutionLifecycleState.FAILED, ExecutionLifecycleEvent.CANCEL): ExecutionLifecycleState.FAILED,
    }
    next_state = transitions.get((state, event))
    if next_state is None:
        raise ExecutionProviderError(
            "ILLEGAL_LIFECYCLE_TRANSITION",
            f"cannot apply {event.value} to {state.value}",
        )
    return next_state


@dataclass(frozen=True, slots=True)
class ExecutionLifecycleRecord:
    request_identity: str
    job_id: str
    state: ExecutionLifecycleState
    reason_code: str | None = None
    short_label: str | None = None
    restart_generation: int = 0
    schema_version: int = EXECUTION_LIFECYCLE_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if type(self.schema_version) is not int or self.schema_version != EXECUTION_LIFECYCLE_SCHEMA_VERSION or not isinstance(self.state, ExecutionLifecycleState) or not self.request_identity or not self.job_id:
            raise ExecutionProviderError("PROTOCOL_LIFECYCLE_INVALID", "lifecycle identity is incomplete")
        if type(self.restart_generation) is not int or self.restart_generation < 0:
            raise ExecutionProviderError("PROTOCOL_LIFECYCLE_INVALID", "restart generation is invalid")
        if (self.reason_code is None) != (self.short_label is None):
            raise ExecutionProviderError("PROTOCOL_LIFECYCLE_INVALID", "lifecycle reason is incomplete")

    def as_record(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "request_identity": self.request_identity,
            "job_id": self.job_id,
            "state": self.state.value,
            "reason_code": self.reason_code,
            "short_label": self.short_label,
            "restart_generation": self.restart_generation,
        }

    @classmethod
    def from_record(cls, value: object) -> "ExecutionLifecycleRecord":
        record = _exact_keys(
            value,
            {
                "schema_version", "request_identity", "job_id", "state",
                "reason_code", "short_label", "restart_generation",
            },
            label="lifecycle",
        )
        reason = record["reason_code"]
        label = record["short_label"]
        if reason is not None and not isinstance(reason, str):
            raise ExecutionProviderError("PROTOCOL_LIFECYCLE_INVALID", "lifecycle reason is invalid")
        if label is not None and not isinstance(label, str):
            raise ExecutionProviderError("PROTOCOL_LIFECYCLE_INVALID", "lifecycle label is invalid")
        try:
            state = ExecutionLifecycleState(
                _strict_text(record["state"], label="lifecycle state")
            )
            return cls(
                _strict_text(record["request_identity"], label="request identity"),
                _strict_text(record["job_id"], label="job ID"),
                state,
                reason,
                label,
                _strict_int(record["restart_generation"], label="restart generation"),
                _strict_int(record["schema_version"], label="schema version"),
            )
        except (TypeError, ValueError) as error:
            if isinstance(error, ExecutionProviderError):
                raise
            raise ExecutionProviderError("PROTOCOL_LIFECYCLE_INVALID", "lifecycle record is malformed") from error


@dataclass(frozen=True, slots=True)
class ExecutionSubmission:
    job_id: str
    lifecycle: ExecutionLifecycleRecord


class ExecutionCaseCodec(Protocol):
    label: str
    version: str

    def encode(self, request: ExecutionRequest) -> bytes:
        """Return one canonical explicit case record."""

    def decode(self, payload: bytes) -> ExecutionRequest:
        """Decode and reconstruct the existing ExecutionRequest."""

    def envelope(self, request: ExecutionRequest, *, producer_side_input: bytes | None = None) -> ExecutionCaseEnvelope:
        """Project a request into the fixed job envelope."""


def _immutable_record(value: object) -> object:
    if value is None or isinstance(value, (str, bool, int)):
        return value
    if isinstance(value, bytes):
        return {"kind": "bytes", "hex": value.hex()}
    if isinstance(value, tuple):
        return {"kind": "tuple", "items": [_immutable_record(item) for item in value]}
    if isinstance(value, list):
        return {"kind": "tuple", "items": [_immutable_record(item) for item in value]}
    if isinstance(value, float) and math.isfinite(value):
        return value
    raise ExecutionProviderError("PROTOCOL_STATE_INVALID", "state contains an unsupported value")


def _immutable_from_record(value: object) -> object:
    if value is None or isinstance(value, (str, bool, int, float)):
        if isinstance(value, float) and not math.isfinite(value):
            raise ExecutionProviderError("PROTOCOL_STATE_INVALID", "state contains a nonfinite value")
        return value
    if not isinstance(value, dict):
        raise ExecutionProviderError("PROTOCOL_STATE_INVALID", "state value is malformed")
    kind = value.get("kind")
    if kind == "bytes":
        _exact_keys(value, {"kind", "hex"}, label="state bytes")
        return _bytes_from_hex(value["hex"], label="state bytes")
    if kind == "tuple":
        _exact_keys(value, {"kind", "items"}, label="state tuple")
        if not isinstance(value["items"], list):
            raise ExecutionProviderError("PROTOCOL_STATE_INVALID", "state tuple items are malformed")
        return tuple(_immutable_from_record(item) for item in value["items"])
    raise ExecutionProviderError("PROTOCOL_STATE_INVALID", "state value has an unknown kind")


def _range_record(value: ByteRange) -> dict[str, int]:
    return {"start": value.start, "end": value.end}


def _range_from_record(value: object) -> ByteRange:
    record = _exact_keys(value, {"start", "end"}, label="byte range")
    return ByteRange(_strict_int(record["start"], label="range start"), _strict_int(record["end"], label="range end", minimum=1))


def _source_image_record(value: SourceImage) -> dict[str, Any]:
    return {
        "artifact_identity": value.artifact_identity,
        "architecture": value.architecture,
        "regions": [
            {
                "name": item.name,
                "start": item.start,
                "data_hex": item.data.hex(),
                "permissions": list(item.permissions),
                "memory_size": item.memory_size,
            }
            for item in value.regions
        ],
    }


def _source_image_from_record(value: object) -> SourceImage:
    record = _exact_keys(value, {"artifact_identity", "architecture", "regions"}, label="source image")
    regions = record["regions"]
    if not isinstance(regions, list):
        raise ExecutionProviderError("PROTOCOL_ARTIFACT_INVALID", "source regions are malformed")
    parsed = []
    for item in regions:
        item_record = _exact_keys(item, {"name", "start", "data_hex", "permissions", "memory_size"}, label="source region")
        permissions = _strict_string_tuple(item_record["permissions"], label="permissions", allow_empty=False)
        parsed.append(MappedImageRegion(
            _strict_text(item_record["name"], label="region name"),
            _strict_int(item_record["start"], label="region start"),
            _bytes_from_hex(item_record["data_hex"], label="region data"),
            permissions, _strict_int(item_record["memory_size"], label="region memory size", minimum=1),
        ))
    try:
        return SourceImage(
            _strict_text(record["artifact_identity"], label="source artifact identity"),
            _strict_text(record["architecture"], label="source architecture"),
            tuple(parsed),
        )
    except VerificationBoundaryError as error:
        raise ExecutionProviderError("PROTOCOL_ARTIFACT_INVALID", "source image failed boundary validation") from error


def _source_region_record(value: SourceRegion) -> dict[str, Any]:
    region = value.translation_region
    return {
        "translation_region": {
            "region_id": region.region_id,
            "kind": region.kind,
            "instruction_ids": list(region.instruction_ids),
            "start_offset": region.start_offset,
            "end_offset": region.end_offset,
            "entry_state": region.entry_state,
            "exit_state": region.exit_state,
            "safe_boundary_evidence": list(region.safe_boundary_evidence),
        },
        "instructions": [
            {
                "instruction_id": item.instruction_id,
                "start": item.byte_range.start,
                "end": item.byte_range.end,
                "alignment": item.alignment,
                "isa_mode": item.isa_mode,
            }
            for item in value.instructions
        ],
    }


def _source_region_from_record(value: object) -> SourceRegion:
    record = _exact_keys(value, {"translation_region", "instructions"}, label="source region")
    region_record = _exact_keys(record["translation_region"], {"region_id", "kind", "instruction_ids", "start_offset", "end_offset", "entry_state", "exit_state", "safe_boundary_evidence"}, label="translation region")
    try:
        translation_region = TranslationRegion(
            _strict_text(region_record["region_id"], label="region ID"),
            _strict_text(region_record["kind"], label="region kind"),
            _strict_string_tuple(region_record["instruction_ids"], label="instruction IDs", allow_empty=False),
            None if region_record["start_offset"] is None else _strict_int(region_record["start_offset"], label="region start offset"),
            None if region_record["end_offset"] is None else _strict_int(region_record["end_offset"], label="region end offset"),
            _strict_text(region_record["entry_state"], label="entry state"),
            _strict_text(region_record["exit_state"], label="exit state"),
            _strict_string_tuple(region_record["safe_boundary_evidence"], label="boundary evidence", allow_empty=False),
        )
        instructions = record["instructions"]
        if not isinstance(instructions, list):
            raise ValueError("instructions are not a list")
        parsed = tuple(
            SourceInstructionRange(
                _strict_text(item["instruction_id"], label="instruction ID"),
                _range_from_record({"start": item["start"], "end": item["end"]}),
                _strict_int(item["alignment"], label="instruction alignment", minimum=1),
                _strict_text(item["isa_mode"], label="instruction mode"),
            )
            for item in (
                _exact_keys(item, {"instruction_id", "start", "end", "alignment", "isa_mode"}, label="instruction range")
                for item in instructions
            )
        )
        return SourceRegion(translation_region, parsed)
    except (KeyError, TypeError, ValueError, VerificationBoundaryError) as error:
        raise ExecutionProviderError("PROTOCOL_CASE_INVALID", "source region failed boundary validation") from error


def _target_record(value: FrozenTarget) -> dict[str, Any]:
    return {
        "source_artifact_identity": value.source_artifact_identity,
        "source_region_id": value.source_region_id,
        "source_instruction_ids": list(value.source_instruction_ids),
        "backend_label": value.backend_label,
        "compatibility_labels": list(value.compatibility_labels),
        "target_bytes_hex": value.target_bytes.hex(),
        "executable_ranges": [_range_record(item) for item in value.executable_ranges],
        "region_mappings": [
            {"mapping_id": item.mapping_id, "source_instruction_ids": list(item.source_instruction_ids), "target_range": _range_record(item.target_range)}
            for item in value.region_mappings
        ],
        "entries": [{"entry_id": item.entry_id, "offset": item.offset} for item in value.entries],
        "exits": [{"exit_id": item.exit_id, "kind": item.kind, "offset": item.offset} for item in value.exits],
        "abi": {"name": value.abi.name, "stack_alignment": value.abi.stack_alignment, "entry_state": value.abi.entry_state, "exit_state": value.abi.exit_state},
        "state_projection": [{"name": item.name, "classification": item.classification.value} for item in value.state_projection.components],
        "memory_requirements": [
            {"requirement_id": item.requirement_id, "permissions": list(item.permissions), "byte_range": _range_record(item.byte_range) if item.byte_range else None, "contract_label": item.contract_label,
             **({"logical_family": item.logical_family,
                 "logical_range": _range_record(item.logical_range)}
                if isinstance(item, LogicalMemoryRequirement) else {})}
            for item in value.memory_requirements
        ],
        "relocation_requirements": [{"offset": item.offset, "kind": item.kind, "symbol": item.symbol} for item in value.relocation_requirements],
        "runtime_requirements": [{"name": item.name, "contract_label": item.contract_label} for item in value.runtime_requirements],
        "executor_identity": value.executor_identity,
        "artifact_identity": value.artifact_identity,
        "validation_identity": value.validation_identity,
        "target_identity": value.target_identity,
    }


def _target_from_record(value: object) -> FrozenTarget:
    record = _exact_keys(value, {"source_artifact_identity", "source_region_id", "source_instruction_ids", "backend_label", "compatibility_labels", "target_bytes_hex", "executable_ranges", "region_mappings", "entries", "exits", "abi", "state_projection", "memory_requirements", "relocation_requirements", "runtime_requirements", "executor_identity", "artifact_identity", "validation_identity", "target_identity"}, label="frozen target")
    try:
        mappings = []
        for item in record["region_mappings"]:
            item_record = _exact_keys(item, {"mapping_id", "source_instruction_ids", "target_range"}, label="target mapping")
            mappings.append(RegionMapping(_strict_text(item_record["mapping_id"], label="mapping ID"), _strict_string_tuple(item_record["source_instruction_ids"], label="mapping sources", allow_empty=False), _range_from_record(item_record["target_range"])))
        projection = []
        for item in record["state_projection"]:
            item_record = _exact_keys(item, {"name", "classification"}, label="state declaration")
            projection.append(StateComponentDeclaration(_strict_text(item_record["name"], label="state name"), StateComponentClass(item_record["classification"])))
        memories = []
        for item in record["memory_requirements"]:
            logical = isinstance(item, dict) and "logical_family" in item
            item_record = _exact_keys(
                item,
                ({"requirement_id", "permissions", "byte_range", "contract_label",
                  "logical_family", "logical_range"} if logical else
                 {"requirement_id", "permissions", "byte_range", "contract_label"}),
                label="memory requirement",
            )
            common = {
                "requirement_id": _strict_text(item_record["requirement_id"], label="memory requirement ID"),
                "permissions": _strict_string_tuple(item_record["permissions"], label="memory permissions", allow_empty=False),
                "byte_range": None if item_record["byte_range"] is None else _range_from_record(item_record["byte_range"]),
                "contract_label": _strict_text(item_record["contract_label"], label="memory contract"),
            }
            memories.append(
                LogicalMemoryRequirement(
                    **common,
                    logical_family=_strict_text(item_record["logical_family"], label="logical family"),
                    logical_range=_range_from_record(item_record["logical_range"]),
                ) if logical else MemoryRequirement(**common)
            )
        relocations = []
        for item in record["relocation_requirements"]:
            item_record = _exact_keys(item, {"offset", "kind", "symbol"}, label="relocation requirement")
            symbol = item_record["symbol"]
            if symbol is not None and not isinstance(symbol, str):
                raise ValueError("relocation symbol is invalid")
            relocations.append(RelocationRequirement(_strict_int(item_record["offset"], label="relocation offset"), _strict_text(item_record["kind"], label="relocation kind"), symbol))
        runtimes = []
        for item in record["runtime_requirements"]:
            item_record = _exact_keys(item, {"name", "contract_label"}, label="runtime requirement")
            runtimes.append(RuntimeRequirement(_strict_text(item_record["name"], label="runtime name"), _strict_text(item_record["contract_label"], label="runtime contract")))
        entries = []
        for item in record["entries"]:
            item_record = _exact_keys(item, {"entry_id", "offset"}, label="target entry")
            entries.append(TargetEntry(
                _strict_text(item_record["entry_id"], label="entry ID"),
                _strict_int(item_record["offset"], label="entry offset"),
            ))
        exits = []
        for item in record["exits"]:
            item_record = _exact_keys(item, {"exit_id", "kind", "offset"}, label="target exit")
            exits.append(TypedExit(
                _strict_text(item_record["exit_id"], label="exit ID"),
                _strict_text(item_record["kind"], label="exit kind"),
                _strict_int(item_record["offset"], label="exit offset"),
            ))
        abi_record = _exact_keys(record["abi"], {"name", "stack_alignment", "entry_state", "exit_state"}, label="ABI declaration")
        abi = AbiDeclaration(
            _strict_text(abi_record["name"], label="ABI name"),
            _strict_int(abi_record["stack_alignment"], label="stack alignment", minimum=1),
            _strict_text(abi_record["entry_state"], label="ABI entry state"),
            _strict_text(abi_record["exit_state"], label="ABI exit state"),
        )
        return FrozenTarget(
            _strict_text(record["source_artifact_identity"], label="target source identity"),
            _strict_text(record["source_region_id"], label="target source region"),
            _strict_string_tuple(record["source_instruction_ids"], label="target source instructions", allow_empty=False),
            _strict_text(record["backend_label"], label="backend label"),
            _strict_string_tuple(record["compatibility_labels"], label="compatibility labels", allow_empty=False),
            _bytes_from_hex(record["target_bytes_hex"], label="target bytes"),
            tuple(_range_from_record(item) for item in record["executable_ranges"]),
            tuple(mappings),
            tuple(entries),
            tuple(exits),
            abi,
            StateProjectionDeclaration(tuple(projection)),
            tuple(memories), tuple(relocations), tuple(runtimes),
            _strict_text(record["executor_identity"], label="target executor"),
            _strict_text(record["artifact_identity"], label="target artifact"),
            _strict_text(record["validation_identity"], label="target validation"),
            _strict_text(record["target_identity"], label="target identity"),
        )
    except (KeyError, TypeError, ValueError, VerificationBoundaryError) as error:
        if isinstance(error, ExecutionProviderError):
            raise
        raise ExecutionProviderError("PROTOCOL_TARGET_INVALID", "frozen target failed boundary validation") from error


def _projected_state_record(value: ProjectedState) -> dict[str, Any]:
    return {
        "components": [
            {"name": item.name, "classification": item.classification.value, "value": _immutable_record(item.value)}
            for item in value.components
        ]
    }


def _projected_state_from_record(value: object) -> ProjectedState:
    record = _exact_keys(value, {"components"}, label="projected state")
    components = record["components"]
    if not isinstance(components, list):
        raise ExecutionProviderError("PROTOCOL_STATE_INVALID", "projected state components are malformed")
    try:
        return ProjectedState(tuple(
            ProjectedStateComponent(
                _strict_text(item["name"], label="component name"),
                StateComponentClass(item["classification"]),
                _immutable_from_record(item["value"]),
            )
            for item in (
                _exact_keys(item, {"name", "classification", "value"}, label="projected component")
                for item in components
            )
        ))
    except (KeyError, TypeError, ValueError, VerificationBoundaryError) as error:
        raise ExecutionProviderError("PROTOCOL_STATE_INVALID", "projected state failed boundary validation") from error


class DirectRuleExecutionCaseCodec:
    """Strict codec for the existing direct-rule boundary and state recipe."""

    label = "direct-rule"
    version = "direct-rule-execution-case-v1"

    def encode(self, request: ExecutionRequest) -> bytes:
        from .rule_verification_adapter import DirectRuleInitialState, direct_rule_initial_state_record

        if not isinstance(request.initial_state, DirectRuleInitialState):
            raise ExecutionProviderError("PROTOCOL_STATE_INVALID", "direct codec requires DirectRuleInitialState")
        record = {
            "schema_version": EXECUTION_CASE_SCHEMA_VERSION,
            "kind": "direct_rule_execution_case",
            "source_image": _source_image_record(request.source_image),
            "source_region": _source_region_record(request.source_region),
            "target": _target_record(request.target),
            "entry_id": request.entry_id,
            "initial_state": direct_rule_initial_state_record(request.initial_state),
            "initial_projection": _projected_state_record(request.initial_projection),
            "runtime_bindings": [
                {"name": item.name, "value": _immutable_record(item.value)}
                for item in request.runtime_bindings
            ],
            "source_executor_identity": request.source_executor_identity,
        }
        return _canonical_json(record)

    def decode(self, payload: bytes) -> ExecutionRequest:
        from .rule_verification_adapter import DirectRuleInitialState, direct_rule_initial_state_from_record, direct_rule_initial_projection

        record = _decode_canonical_record(payload, label="direct case", limit=64 * 1024 * 1024)
        record = _exact_keys(record, {"schema_version", "kind", "source_image", "source_region", "target", "entry_id", "initial_state", "initial_projection", "runtime_bindings", "source_executor_identity"}, label="direct case")
        if type(record["schema_version"]) is not int or record["schema_version"] != EXECUTION_CASE_SCHEMA_VERSION or record["kind"] != "direct_rule_execution_case":
            raise ExecutionProviderError("PROTOCOL_VERSION_UNSUPPORTED", "direct case version or kind is unsupported")
        try:
            state = direct_rule_initial_state_from_record(record["initial_state"])
            state_ranges = [
                (
                    item.start,
                    item.start + int(item.memory_size or 0),
                    item,
                )
                for item in state.memory_regions
            ]
            state_ranges.sort(key=lambda value: (value[0], value[1]))
            if any(
                "execute" in item.permissions
                or start < 0
                or end <= start
                or end > 0x1_0000_0000
                for start, end, item in state_ranges
            ) or any(left[1] > right[0] for left, right in zip(state_ranges, state_ranges[1:])):
                raise ExecutionProviderError(
                    "PROTOCOL_STATE_INVALID",
                    "direct memory recipe is executable, out of range, or overlapping",
                )
            runtime = record["runtime_bindings"]
            if not isinstance(runtime, list):
                raise ValueError("runtime bindings are not a list")
            bindings = tuple(
                RuntimeBinding(
                    _strict_text(item["name"], label="runtime binding name"),
                    _immutable_from_record(item["value"]),
                )
                for item in (
                    _exact_keys(item, {"name", "value"}, label="runtime binding")
                    for item in runtime
                )
            )
            request = ExecutionRequest(
                source_image=_source_image_from_record(record["source_image"]),
                source_region=_source_region_from_record(record["source_region"]),
                target=_target_from_record(record["target"]),
                entry_id=_strict_text(record["entry_id"], label="entry"),
                initial_state=state,
                initial_projection=_projected_state_from_record(record["initial_projection"]),
                runtime_bindings=bindings,
                source_executor_identity=_strict_text(record["source_executor_identity"], label="source executor"),
            )
            if not isinstance(state, DirectRuleInitialState):  # pragma: no cover - codec decoder guard
                raise ValueError("direct state is not direct state")
            return request
        except (KeyError, TypeError, ValueError, VerificationBoundaryError) as error:
            if isinstance(error, ExecutionProviderError):
                raise
            raise ExecutionProviderError("PROTOCOL_CASE_INVALID", "direct case failed boundary reconstruction") from error

    def envelope(self, request: ExecutionRequest, *, producer_side_input: bytes | None = None) -> ExecutionCaseEnvelope:
        from .rule_verification_adapter import DirectRuleInitialState, direct_rule_initial_state_record

        if not isinstance(request.initial_state, DirectRuleInitialState):
            raise ExecutionProviderError("PROTOCOL_STATE_INVALID", "direct codec requires DirectRuleInitialState")
        initial = _canonical_json(direct_rule_initial_state_record(request.initial_state))
        projection = _canonical_json(_projected_state_record(request.initial_projection))
        runtime = _canonical_json([
            {"name": item.name, "value": _immutable_record(item.value)}
            for item in request.runtime_bindings
        ])
        source_content = _canonical_json(_source_image_record(request.source_image))
        return ExecutionCaseEnvelope(
            self.label,
            self.version,
            ExecutionArtifactReference(
                "source_image", request.source_image.artifact_identity,
                len(source_content), source_content,
            ),
            _canonical_json(_source_region_record(request.source_region)),
            request.target.target_identity,
            ExecutionArtifactReference(
                "frozen_target", request.target.artifact_identity,
                len(request.target.target_bytes), request.target.target_bytes,
            ),
            request.target.validation_identity,
            request.entry_id,
            initial,
            projection,
            runtime,
            _requirements_from_request(request),
            producer_side_input,
            self.encode(request),
        )


class DirectRuleRawObservationCodec:
    """Strict wire codec for the existing direct-rule raw side result."""

    label = "direct-rule-observation"
    version = "direct-rule-observation-v1"

    def encode(self, observation: object) -> bytes:
        from .rule_verification_execution import DirectRuleRawObservation

        if not isinstance(observation, DirectRuleRawObservation):
            raise ExecutionProviderError("OBSERVATION_MALFORMED", "direct raw observation has the wrong type")
        fault = observation.fault
        if fault is not None and len(fault) != 6:
            raise ExecutionProviderError("OBSERVATION_MALFORMED", "fault record is incomplete")
        record = {
            "schema_version": EXECUTION_RESULT_SCHEMA_VERSION,
            "kind": self.label,
            "side": observation.side,
            "executor_identity": observation.executor_identity,
            "entry_address": observation.entry_address,
            "exit_address": observation.exit_address,
            "registers": list(observation.registers),
            "nzcv": observation.nzcv,
            "initial_stack_pointer": observation.initial_stack_pointer,
            "final_stack_pointer": observation.final_stack_pointer,
            "stack_bytes_hex": observation.stack_bytes.hex(),
            "callee_saved": list(observation.callee_saved),
            "initial_callee_saved": list(observation.initial_callee_saved),
            "memory": [
                {"name": name, "address": address, "data_hex": data.hex()}
                for name, address, data in observation.memory
            ],
            "completed_effects": [list(item) for item in observation.completed_effects],
            "fault": None if fault is None else list(fault),
            "instruction_count": observation.instruction_count,
        }
        return _canonical_json(record)

    def decode(self, payload: bytes) -> object:
        from .rule_verification_execution import DirectRuleRawObservation

        record = _decode_canonical_record(payload, label="direct raw observation", limit=64 * 1024 * 1024)
        record = _exact_keys(
            record,
            {
                "schema_version", "kind", "side", "executor_identity", "entry_address",
                "exit_address", "registers", "nzcv", "initial_stack_pointer",
                "final_stack_pointer", "stack_bytes_hex", "callee_saved",
                "initial_callee_saved", "memory", "completed_effects", "fault",
                "instruction_count",
            },
            label="direct raw observation",
        )
        if type(record["schema_version"]) is not int or record["schema_version"] != EXECUTION_RESULT_SCHEMA_VERSION or record["kind"] != self.label:
            raise ExecutionProviderError("OBSERVATION_MALFORMED", "raw observation schema or kind is unsupported")
        side = record["side"]
        if side not in {"source", "target"}:
            raise ExecutionProviderError("PROTOCOL_WRONG_SIDE", "raw observation side is invalid")

        def int_list(value: object, *, label: str) -> tuple[int, ...]:
            if not isinstance(value, list) or not all(type(item) is int and item >= 0 for item in value):
                raise ExecutionProviderError("OBSERVATION_MALFORMED", f"{label} is invalid")
            return tuple(value)

        memory_value = record["memory"]
        if not isinstance(memory_value, list):
            raise ExecutionProviderError("OBSERVATION_MALFORMED", "memory observation is invalid")
        memory: list[tuple[str, int, bytes]] = []
        for item in memory_value:
            item_record = _exact_keys(item, {"name", "address", "data_hex"}, label="memory observation")
            memory.append((
                _strict_text(item_record["name"], label="memory name"),
                _strict_int(item_record["address"], label="memory address"),
                _bytes_from_hex(item_record["data_hex"], label="memory bytes"),
            ))
        effects_value = record["completed_effects"]
        if not isinstance(effects_value, list):
            raise ExecutionProviderError("OBSERVATION_MALFORMED", "completed effects are invalid")
        effects: list[tuple[str, str, int, int, int]] = []
        for item in effects_value:
            if not isinstance(item, list) or len(item) != 5 or not isinstance(item[0], str) or not item[0] or not isinstance(item[1], str) or not item[1] or not all(type(value) is int and value >= 0 for value in item[2:]):
                raise ExecutionProviderError("OBSERVATION_MALFORMED", "completed effect is invalid")
            effects.append((item[0], item[1], item[2], item[3], item[4]))
        fault_value = record["fault"]
        fault = None
        if fault_value is not None:
            if not isinstance(fault_value, list) or len(fault_value) != 6 or not isinstance(fault_value[0], str) or not isinstance(fault_value[1], str) or not isinstance(fault_value[4], str) or not all(type(value) is int and value >= 0 for value in (fault_value[2], fault_value[3], fault_value[5])):
                raise ExecutionProviderError("OBSERVATION_MALFORMED", "fault observation is invalid")
            fault = (fault_value[0], fault_value[1], fault_value[2], fault_value[3], fault_value[4], fault_value[5])
        try:
            return DirectRuleRawObservation(
                side=side,
                executor_identity=_strict_text(record["executor_identity"], label="observation executor"),
                entry_address=_strict_int(record["entry_address"], label="entry address"),
                exit_address=_strict_int(record["exit_address"], label="exit address"),
                registers=int_list(record["registers"], label="registers"),
                nzcv=_strict_int(record["nzcv"], label="NZCV"),
                initial_stack_pointer=_strict_int(record["initial_stack_pointer"], label="initial stack pointer"),
                final_stack_pointer=_strict_int(record["final_stack_pointer"], label="final stack pointer"),
                stack_bytes=_bytes_from_hex(record["stack_bytes_hex"], label="stack bytes"),
                callee_saved=int_list(record["callee_saved"], label="callee-saved registers"),
                initial_callee_saved=int_list(record["initial_callee_saved"], label="initial callee-saved registers"),
                memory=tuple(memory),
                completed_effects=tuple(effects),
                fault=fault,
                instruction_count=_strict_int(record["instruction_count"], label="instruction count"),
            )
        except (TypeError, ValueError) as error:
            if isinstance(error, ExecutionProviderError):
                raise
            raise ExecutionProviderError("OBSERVATION_MALFORMED", "raw observation values are invalid") from error


def _requirements_from_request(request: ExecutionRequest) -> ExecutionObservationRequirements:
    names = tuple((item.name, item.classification.value) for item in request.target.state_projection.components)
    component_names = {item.name for item in request.target.state_projection.components}
    # ``outcome`` is the common typed-exit projection.  A return-only direct
    # case still declares it, but does not thereby promise fault details.  A
    # fault obligation is present only when the frozen target contains an
    # explicitly typed fault exit.
    fault_exits = tuple(
        item for item in request.target.exits
        if item.kind != "function_return" and "fault" in item.kind
    )
    fault_obligation = bool(fault_exits)
    return ExecutionObservationRequirements(
        ExecutionObservationCapability(
            projected_components=names,
            registers=any(name.startswith("guest_r") for name in component_names),
            integer_flags="nzcv" in component_names,
            memory_before_after=bool(request.target.memory_requirements),
            ordered_completed_effects="completed_memory_effects" in component_names,
            typed_exits=bool(request.target.exits),
            fault_kind_address_pc=fault_obligation,
            partial_fault_state=fault_obligation,
        ),
        tuple(item.requirement_id for item in request.target.memory_requirements),
        tuple(item.name for item in request.target.runtime_requirements),
        fault_obligation,
    )


def validate_capability_match(
    capabilities: ExecutionProviderCapabilities,
    *,
    side: ExecutionSide,
    isa: str,
    mode: str,
    address_range: ByteRange,
    executable_memory: bool,
    observations: ExecutionObservationCapability,
    limits: ExecutionResourceLimits,
    page_size: int | None = None,
    runtime_services: tuple[str, ...] = (),
    side_effect_classes: tuple[str, ...] = (),
) -> None:
    """Exact, fail-closed capability matching with bounded reason codes."""

    matching = next((item for item in capabilities.sides if item.side == side), None)
    if matching is None:
        raise ExecutionProviderError("UNSUPPORTED_SIDE", "provider does not advertise this execution side")
    if matching.isa != isa:
        raise ExecutionProviderError("UNSUPPORTED_ISA", "provider ISA does not match the frozen case")
    if mode not in matching.modes:
        raise ExecutionProviderError("UNSUPPORTED_MODE", "provider execution mode is not advertised")
    if matching.byte_order != "little":
        raise ExecutionProviderError("UNSUPPORTED_BYTE_ORDER", "provider byte order is not supported")
    if executable_memory and not matching.executable_memory:
        raise ExecutionProviderError("UNSUPPORTED_EXECUTABLE_MEMORY", "provider cannot map executable memory")
    if page_size is not None and matching.page_size != page_size:
        raise ExecutionProviderError("UNSUPPORTED_PAGE_SIZE", "provider page size does not match the frozen case")
    if address_range.start < matching.address_min or address_range.end - 1 > matching.address_max:
        raise ExecutionProviderError("UNSUPPORTED_ADDRESS_RANGE", "case address range exceeds provider bounds")
    missing = observations.missing_from(matching.observations)
    if missing:
        raise ExecutionProviderError("MISSING_OBSERVATION", "provider lacks a declared observation")
    if any(getattr(limits, field) > getattr(capabilities.limits, field) for field in (
        "max_artifact_bytes", "max_request_bytes", "max_response_bytes", "max_memory_bytes",
        "max_instructions", "max_wall_time_ms", "max_concurrency", "retained_job_lifetime_s",
    )):
        raise ExecutionProviderError("INSUFFICIENT_LIMIT", "provider limits are smaller than the frozen case")
    if not set(runtime_services).issubset(matching.runtime_services):
        raise ExecutionProviderError("UNSUPPORTED_RUNTIME_SERVICE", "provider lacks a declared runtime service")
    if not set(side_effect_classes).issubset(matching.allowed_side_effects):
        raise ExecutionProviderError("UNSUPPORTED_SIDE_EFFECT", "provider rejects a declared side effect")


_UNAVAILABLE_SELECTION_REASONS = {
    "UNAVAILABLE",
    "TRANSPORT_UNAVAILABLE",
    "PROVIDER_UNAVAILABLE",
}
_UNSUPPORTED_SELECTION_REASONS = {
    "MISSING_OBSERVATION",
    "INSUFFICIENT_LIMIT",
    "UNSUPPORTED_CAPABILITY",
}


def resolve_execution_provider(
    policy: ExecutionProviderPolicy,
    *,
    requirement: ExecutionCapabilityRequirement,
    provider_profiles: tuple[str, ...],
    discover: Callable[[str], ExecutionProviderCapabilities] | None,
    baseline_profile: str,
    baseline_source_executor_identity: str,
    baseline_target_executor_identity: str,
) -> ExecutionProviderSelection:
    """Resolve one side from only the explicitly configured profile order.

    Disabled policy never calls ``discover``. Optional policy records bounded
    availability/capability misses and retains the unchanged baseline.
    Required policy accepts exactly one named qualification profile and stops
    on its first failure.
    """

    if not isinstance(policy, ExecutionProviderPolicy):
        raise ExecutionProviderError("SELECTION_POLICY_INVALID", "provider policy is invalid")
    for label, value in (
        ("baseline profile", baseline_profile),
        ("baseline source executor", baseline_source_executor_identity),
        ("baseline target executor", baseline_target_executor_identity),
    ):
        if not isinstance(value, str) or not value:
            raise ExecutionProviderError("SELECTION_RECORD_INVALID", f"{label} is incomplete")
    if not isinstance(provider_profiles, tuple) or any(
        not isinstance(item, str) or not item for item in provider_profiles
    ) or len(provider_profiles) != len(set(provider_profiles)):
        raise ExecutionProviderError("SELECTION_PROFILE_INVALID", "configured provider profiles are invalid")

    if policy is ExecutionProviderPolicy.DISABLED:
        return ExecutionProviderSelection(
            policy,
            requirement.side,
            baseline_profile,
            None,
            None,
            baseline_source_executor_identity,
            baseline_target_executor_identity,
        )
    if policy is ExecutionProviderPolicy.REQUIRED and len(provider_profiles) != 1:
        raise ExecutionProviderError(
            "SELECTION_PROFILE_REQUIRED",
            "required policy needs exactly one named qualification profile",
        )
    if discover is None:
        raise ExecutionProviderError("SELECTION_DISCOVERY_MISSING", "provider discovery was not injected")

    attempts: list[ExecutionProviderAttempt] = []
    for profile in provider_profiles:
        try:
            capabilities = discover(profile)
            if not isinstance(capabilities, ExecutionProviderCapabilities):
                raise ExecutionProviderError(
                    "CAPABILITY_RECORD_INVALID",
                    "provider discovery returned no capability snapshot",
                )
            if capabilities.provider_profile != profile:
                raise ExecutionProviderError(
                    "PROVIDER_PROFILE_MISMATCH",
                    "discovered capability snapshot has another profile",
                )
            validate_capability_match(
                capabilities,
                side=requirement.side,
                isa=requirement.isa,
                mode=requirement.mode,
                address_range=requirement.address_range,
                executable_memory=requirement.executable_memory,
                observations=requirement.observations,
                limits=requirement.limits,
                page_size=requirement.page_size,
                runtime_services=requirement.runtime_services,
                side_effect_classes=requirement.side_effect_classes,
            )
        except OSError as error:
            failure = ExecutionProviderError(
                "UNAVAILABLE",
                "configured provider is unavailable",
                detail=type(error).__name__,
            )
        except ExecutionProviderError as error:
            failure = error
        else:
            side_capability = next(
                item for item in capabilities.sides if item.side == requirement.side
            )
            attempts.append(ExecutionProviderAttempt(profile, "selected"))
            source_identity = baseline_source_executor_identity
            target_identity = baseline_target_executor_identity
            if requirement.side == "source":
                source_identity = side_capability.executor_identity
            else:
                target_identity = side_capability.executor_identity
            return ExecutionProviderSelection(
                policy,
                requirement.side,
                profile,
                capabilities.provider_identity,
                capabilities.capability_identity,
                source_identity,
                target_identity,
                tuple(attempts),
            )

        if failure.reason_code in _UNAVAILABLE_SELECTION_REASONS:
            disposition: ExecutionProviderAttemptDisposition = "unavailable"
        elif (
            failure.reason_code in _UNSUPPORTED_SELECTION_REASONS
            or failure.reason_code.startswith("UNSUPPORTED_")
        ):
            disposition = "unsupported"
        else:
            raise failure
        attempts.append(
            ExecutionProviderAttempt(
                profile,
                disposition,
                failure.reason_code,
                failure.short_label,
            )
        )
        if policy is ExecutionProviderPolicy.REQUIRED:
            raise failure

    return ExecutionProviderSelection(
        policy,
        requirement.side,
        baseline_profile,
        None,
        None,
        baseline_source_executor_identity,
        baseline_target_executor_identity,
        tuple(attempts),
    )


def validate_provider_selection_snapshot(
    selection: ExecutionProviderSelection,
    capabilities: ExecutionProviderCapabilities,
) -> None:
    """Reject disappearance, substitution, or capability drift after freeze."""

    if not selection.selected:
        raise ExecutionProviderError(
            "SELECTION_PROVIDER_NOT_SELECTED",
            "baseline selection has no optional provider snapshot",
        )
    if (
        capabilities.provider_profile != selection.provider_profile
        or capabilities.provider_identity != selection.provider_identity
        or capabilities.capability_identity != selection.capability_identity
    ):
        raise ExecutionProviderError(
            "CAPABILITY_CHANGED",
            "provider capability snapshot changed after selection freeze",
        )
    side = next((item for item in capabilities.sides if item.side == selection.side), None)
    expected_executor = (
        selection.source_executor_identity
        if selection.side == "source"
        else selection.target_executor_identity
    )
    if side is None or side.executor_identity != expected_executor:
        raise ExecutionProviderError(
            "CAPABILITY_CHANGED",
            "selected executor identity changed after selection freeze",
        )


def freeze_execution_request_provider_bindings(
    request: ExecutionRequest,
    *,
    source_selection: ExecutionProviderSelection | None = None,
    target_selection: ExecutionProviderSelection | None = None,
) -> ExecutionRequest:
    """Create a newly frozen request carrying selected executor identities."""

    if source_selection is not None and source_selection.side != "source":
        raise ExecutionProviderError("SELECTION_WRONG_SIDE", "source selection is bound to another side")
    if target_selection is not None and target_selection.side != "target":
        raise ExecutionProviderError("SELECTION_WRONG_SIDE", "target selection is bound to another side")
    source_identity = (
        request.source_executor_identity
        if source_selection is None
        else source_selection.source_executor_identity
    )
    target_identity = (
        request.target.executor_identity
        if target_selection is None
        else target_selection.target_executor_identity
    )
    target = request.target
    if target_identity != target.executor_identity:
        target = FrozenTarget.create(
            source_artifact_identity=target.source_artifact_identity,
            source_region_id=target.source_region_id,
            source_instruction_ids=target.source_instruction_ids,
            backend_label=target.backend_label,
            compatibility_labels=target.compatibility_labels,
            target_bytes=target.target_bytes,
            executable_ranges=target.executable_ranges,
            region_mappings=target.region_mappings,
            entries=target.entries,
            exits=target.exits,
            abi=target.abi,
            state_projection=target.state_projection,
            memory_requirements=target.memory_requirements,
            relocation_requirements=target.relocation_requirements,
            runtime_requirements=target.runtime_requirements,
            executor_identity=target_identity,
            artifact_identity=target.artifact_identity,
            validation_identity=target.validation_identity,
        )
    if source_identity == request.source_executor_identity and target is request.target:
        return request
    return ExecutionRequest(
        source_image=request.source_image,
        source_region=request.source_region,
        target=target,
        entry_id=request.entry_id,
        initial_state=request.initial_state,
        initial_projection=request.initial_projection,
        runtime_bindings=request.runtime_bindings,
        source_executor_identity=source_identity,
    )


@dataclass(frozen=True, slots=True)
class ExecutionDisagreementReport:
    """Compact deterministic reduction of already validated case results."""

    matched: bool
    total_case_count: int
    disagreement_case_count: int
    reproducer_case_label: str | None
    reason_code: str | None
    state_component: str | None
    affected_case_count: int
    reason_counts: tuple[tuple[str, int], ...]

    def __post_init__(self) -> None:
        if (
            type(self.matched) is not bool
            or type(self.total_case_count) is not int
            or self.total_case_count <= 0
            or type(self.disagreement_case_count) is not int
            or not 0 <= self.disagreement_case_count <= self.total_case_count
            or type(self.affected_case_count) is not int
            or not 0 <= self.affected_case_count <= self.disagreement_case_count
        ):
            raise ExecutionProviderError("DISAGREEMENT_REPORT_INVALID", "disagreement counts are invalid")
        details = (self.reproducer_case_label, self.reason_code, self.state_component)
        if self.matched:
            if self.disagreement_case_count or self.affected_case_count or any(item is not None for item in details):
                raise ExecutionProviderError("DISAGREEMENT_REPORT_INVALID", "matched report contains disagreement details")
        elif (
            self.disagreement_case_count == 0
            or self.affected_case_count == 0
            or any(not isinstance(item, str) or not item for item in details)
        ):
            raise ExecutionProviderError("DISAGREEMENT_REPORT_INVALID", "mismatch report lacks a bounded reproducer")
        valid_reason_shape = (
            isinstance(self.reason_counts, tuple)
            and all(
                isinstance(item, tuple)
                and len(item) == 2
                and isinstance(item[0], str)
                and bool(item[0])
                and type(item[1]) is int
                and 0 < item[1] <= self.total_case_count
                for item in self.reason_counts
            )
        )
        if not valid_reason_shape:
            raise ExecutionProviderError("DISAGREEMENT_REPORT_INVALID", "reason counts are invalid")
        reason_codes = tuple(item[0] for item in self.reason_counts)
        if (
            tuple(sorted(self.reason_counts)) != self.reason_counts
            or len(set(reason_codes)) != len(reason_codes)
        ):
            raise ExecutionProviderError("DISAGREEMENT_REPORT_INVALID", "reason counts are not canonical")
        if self.matched != (not self.reason_counts):
            raise ExecutionProviderError("DISAGREEMENT_REPORT_INVALID", "reason counts disagree with report status")

    def as_record(self) -> dict[str, Any]:
        return {
            "matched": self.matched,
            "total_case_count": self.total_case_count,
            "disagreement_case_count": self.disagreement_case_count,
            "reproducer_case_label": self.reproducer_case_label,
            "reason_code": self.reason_code,
            "state_component": self.state_component,
            "affected_case_count": self.affected_case_count,
            "reason_counts": [
                {"reason_code": code, "case_count": count}
                for code, count in self.reason_counts
            ],
        }

    @classmethod
    def from_record(cls, value: object) -> "ExecutionDisagreementReport":
        """Strictly reconstruct a persisted report record."""

        record = _exact_keys(
            value,
            {
                "matched", "total_case_count", "disagreement_case_count",
                "reproducer_case_label", "reason_code", "state_component",
                "affected_case_count", "reason_counts",
            },
            label="disagreement report",
        )
        details: list[str | None] = []
        for name in ("reproducer_case_label", "reason_code", "state_component"):
            item = record[name]
            if item is not None and (not isinstance(item, str) or not item):
                raise ExecutionProviderError(
                    "DISAGREEMENT_REPORT_INVALID",
                    "disagreement report detail is invalid",
                )
            details.append(item)
        reason_records = record["reason_counts"]
        if not isinstance(reason_records, list):
            raise ExecutionProviderError(
                "DISAGREEMENT_REPORT_INVALID",
                "disagreement reason counts are malformed",
            )
        reason_counts: list[tuple[str, int]] = []
        for item in reason_records:
            reason = _exact_keys(
                item,
                {"reason_code", "case_count"},
                label="disagreement reason count",
            )
            reason_counts.append(
                (
                    _strict_text(reason["reason_code"], label="disagreement reason"),
                    _strict_int(reason["case_count"], label="disagreement case count", minimum=1),
                )
            )
        return cls(
            _strict_bool(record["matched"], label="disagreement matched"),
            _strict_int(record["total_case_count"], label="total case count", minimum=1),
            _strict_int(record["disagreement_case_count"], label="disagreement case count"),
            details[0],
            details[1],
            details[2],
            _strict_int(record["affected_case_count"], label="affected case count"),
            tuple(reason_counts),
        )

    @classmethod
    def from_bytes(
        cls,
        payload: bytes,
        *,
        max_bytes: int = 1 << 20,
    ) -> "ExecutionDisagreementReport":
        """Decode one canonical persisted report payload."""

        if type(max_bytes) is not int or max_bytes <= 0:
            raise ExecutionProviderError(
                "DISAGREEMENT_LIMIT_INVALID",
                "disagreement report byte limit is invalid",
            )
        return cls.from_record(
            _decode_canonical_record(payload, label="disagreement report", limit=max_bytes)
        )

    def as_bytes(self) -> bytes:
        """Return the canonical wire form used by strict persistence paths."""

        return _canonical_json(self.as_record())


def format_execution_provider_selection(selection: ExecutionProviderSelection) -> str:
    """Render a compact operator summary without identities or digests."""

    attempts = ",".join(
        f"{item.provider_profile}:{item.disposition}"
        + (f"({item.reason_code})" if item.reason_code else "")
        for item in selection.attempts
    ) or "none"
    chosen = selection.provider_profile if selection.selected else "baseline"
    return (
        f"policy={selection.policy.value} side={selection.side} "
        f"selected={chosen} attempts={attempts}"
    )


def format_execution_disagreement(report: ExecutionDisagreementReport) -> str:
    """Render a compact disagreement aggregate for human-facing CLI output."""

    reasons = ",".join(f"{code}:{count}" for code, count in report.reason_counts) or "none"
    dominant = report.reason_code or "none"
    component = report.state_component or "none"
    return (
        f"matched={str(report.matched).lower()} cases={report.total_case_count} "
        f"disagreements={report.disagreement_case_count} dominant={dominant} "
        f"component={component} affected={report.affected_case_count} reasons={reasons}"
    )


def analyze_execution_disagreements(
    cases: Iterable[tuple[str, VerificationCaseResult]],
    *,
    max_cases: int = 10_000,
) -> ExecutionDisagreementReport:
    """Select one deterministic reproducer and aggregate bounded mismatch counts."""

    if type(max_cases) is not int or max_cases <= 0:
        raise ExecutionProviderError("DISAGREEMENT_LIMIT_INVALID", "disagreement case limit is invalid")
    ordered: list[tuple[str, VerificationCaseResult]] = []
    for item in cases:
        if not isinstance(item, tuple) or len(item) != 2:
            raise ExecutionProviderError("DISAGREEMENT_CASE_INVALID", "qualification cases are invalid")
        label, result = item
        if (
            not isinstance(label, str)
            or not label
            or len(label) > 160
            or not isinstance(result, VerificationCaseResult)
        ):
            raise ExecutionProviderError("DISAGREEMENT_CASE_INVALID", "qualification cases are invalid")
        if len(ordered) >= max_cases:
            raise ExecutionProviderError("DISAGREEMENT_CASE_LIMIT", "qualification case set exceeds its bound")
        ordered.append((label, result))
    ordered.sort(key=lambda item: item[0])
    if not ordered:
        raise ExecutionProviderError("DISAGREEMENT_CASES_EMPTY", "qualification has no cases")
    labels = tuple(item[0] for item in ordered)
    if (
        len(labels) != len(set(labels))
    ):
        raise ExecutionProviderError("DISAGREEMENT_CASE_INVALID", "qualification cases are invalid")

    signature_cases: dict[tuple[str, str], set[str]] = {}
    reason_cases: dict[str, set[str]] = {}
    disagreement_labels: set[str] = set()
    for label, result in ordered:
        if not result.mismatches:
            continue
        disagreement_labels.add(label)
        for mismatch in result.mismatches:
            signature = (mismatch.code, mismatch.path)
            signature_cases.setdefault(signature, set()).add(label)
            reason_cases.setdefault(mismatch.code, set()).add(label)

    if not signature_cases:
        return ExecutionDisagreementReport(
            True,
            len(ordered),
            0,
            None,
            None,
            None,
            0,
            (),
        )
    dominant = min(
        signature_cases,
        key=lambda item: (-len(signature_cases[item]), item[0], item[1]),
    )
    affected = signature_cases[dominant]
    return ExecutionDisagreementReport(
        False,
        len(ordered),
        len(disagreement_labels),
        min(affected),
        dominant[0],
        dominant[1],
        len(affected),
        tuple(sorted((code, len(case_labels)) for code, case_labels in reason_cases.items())),
    )


def validate_job_result_binding(
    request: ExecutionJobRequest,
    result: ExecutionJobResult,
    *,
    job_id: str,
    max_response_bytes: int,
    capabilities: ExecutionProviderCapabilities,
) -> None:
    """Bind a returned envelope before any converter/evidence logic runs."""

    encoded = _canonical_json(result.as_record())
    if len(encoded) > max_response_bytes:
        raise ExecutionProviderError("TRANSPORT_RESPONSE_OVERSIZE", "result exceeds the frozen response limit")
    if result.job_id != job_id or result.request_identity != request.request_identity:
        raise ExecutionProviderError("OBSERVATION_WRONG_BINDING", "result is bound to another request or job")
    if (
        result.provider_identity != request.provider_identity
        or result.capability_identity != request.capability_identity
        or result.side != request.side
        or result.case_codec != request.case_envelope.codec_label
        or result.case_codec_version != request.case_envelope.codec_version
        or result.source_artifact_identity != request.case_envelope.source_artifact.identity
        or result.frozen_target_identity != request.case_envelope.frozen_target_identity
        or result.target_artifact_identity != request.case_envelope.target_artifact.identity
        or result.target_validation_identity != request.case_envelope.target_validation_identity
    ):
        raise ExecutionProviderError("OBSERVATION_WRONG_BINDING", "result does not match the frozen job envelope")
    if result.response_bytes > max_response_bytes:
        raise ExecutionProviderError("TRANSPORT_RESPONSE_OVERSIZE", "provider reported an oversized response")
    if (
        capabilities.provider_profile != request.provider_profile
        or capabilities.provider_identity != request.provider_identity
        or capabilities.capability_identity != request.capability_identity
    ):
        raise ExecutionProviderError(
            "CAPABILITY_CHANGED",
            "result validation capability differs from the frozen request",
        )
    validate_execution_engine_manifest(capabilities, result.actual_engine_manifest)
    if result.terminal_outcome not in {"returned", "guest_fault", "provider_failed", "resource_limited", "timeout", "cancelled"}:
        raise ExecutionProviderError("PROTOCOL_RESULT_INVALID", "result outcome is not in the fixed taxonomy")
    if result.terminal_outcome in {"provider_failed", "resource_limited", "timeout", "cancelled"} and result.reason_code is None:
        raise ExecutionProviderError("PROTOCOL_RESULT_INVALID", "failed result has no reason code")


def execution_job_request_from_case(
    request: ExecutionRequest,
    *,
    provider_profile: str,
    capabilities: ExecutionProviderCapabilities,
    side: ExecutionSide,
    codec: ExecutionCaseCodec,
    limits: ExecutionResourceLimits,
    producer_side_input: bytes | None = None,
    network_access: bool = False,
    side_effect_classes: tuple[str, ...] = (),
) -> ExecutionJobRequest:
    """Freeze provider bindings around the existing request and codec."""

    envelope = codec.envelope(request, producer_side_input=producer_side_input)
    if envelope.codec_label != codec.label or envelope.codec_version != codec.version:
        raise ExecutionProviderError("PROTOCOL_CASE_INVALID", "codec envelope identity is inconsistent")
    return ExecutionJobRequest.create(
        provider_profile=provider_profile,
        provider_identity=capabilities.provider_identity,
        capability_identity=capabilities.capability_identity,
        side=side,
        case_envelope=envelope,
        limits=limits,
        network_access=network_access,
        side_effect_classes=side_effect_classes,
    )


__all__ = [
    "ArtifactKind", "DirectRuleExecutionCaseCodec", "DirectRuleRawObservationCodec", "ExecutionArtifactReference",
    "ExecutionCapabilityRequirement", "ExecutionDisagreementReport",
    "ExecutionCaseCodec", "ExecutionCaseEnvelope", "ExecutionJobRequest",
    "ExecutionJobResult", "ExecutionLifecycleRecord", "ExecutionLifecycleState",
    "ExecutionLifecycleEvent", "transition_execution_lifecycle",
    "ExecutionObservationCapability", "ExecutionObservationRequirements",
    "ExecutionProviderAttempt", "ExecutionProviderCapabilities", "ExecutionProviderError",
    "ExecutionProviderPolicy", "ExecutionProviderSelection", "ExecutionResourceLimits",
    "ExecutionSideCapability", "ExecutionSubmission", "analyze_execution_disagreements",
    "execution_engine_manifest_bytes", "execution_job_request_from_case",
    "format_execution_disagreement", "format_execution_provider_selection",
    "freeze_execution_request_provider_bindings",
    "resolve_execution_provider", "validate_capability_match", "validate_job_result_binding",
    "validate_execution_engine_manifest", "validate_provider_selection_snapshot",
    "EXECUTION_REASON_LAYERS",
]

"""Bounded local protocol bridge for the optional Dynarmic helper.

This module deliberately contains no Dynarmic imports and no production route
registration.  It owns only the process/protocol boundary used by the later
execution and translation cards.  The helper is an ordinary child process
speaking length-prefixed JSON frames on stdout; human diagnostics belong on
stderr and are never interpreted as protocol data.
"""

from __future__ import annotations

import json
import os
import selectors
import shlex
import signal
import struct
import subprocess
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Sequence


PROTOCOL_SCHEMA_VERSION = 1
BRIDGE_CONTRACT_VERSION = "dynarmic-bridge-v1"
FRAME_HEADER_BYTES = 4
MAX_FRAME_BYTES = 8 * 1024 * 1024
MAX_REQUEST_LABEL_BYTES = 128
MAX_REASON_LABEL_BYTES = 256

REQUIRED_HANDSHAKE_FIELDS = frozenset(
    {
        "protocol_schema_version",
        "contract_version",
        "helper_build",
        "upstream_revision",
        "host_architecture",
        "supported_operations",
        "guest_modes",
        "architecture_versions",
        "observations",
        "limits",
        "translation_profiles",
        "features",
    }
)
REQUIRED_LIMIT_FIELDS = frozenset(
    {
        "source_bytes",
        "mapped_bytes",
        "operation_count",
        "output_bytes",
        "guest_steps",
        "wall_time_ms",
    }
)
REQUIRED_FEATURE_FIELDS = frozenset(
    {
        "flags",
        "fpscr",
        "vector_state",
        "memory_effects",
        "faults",
        "callbacks",
        "origin_instrumentation",
    }
)
REQUEST_FIELDS = frozenset(
    {
        "protocol_schema_version",
        "contract_version",
        "operation",
        "request_label",
        "source_artifact",
        "source_bytes",
        "source_locations",
        "pilot_profile",
        "limits",
        "payload",
    }
)
RESPONSE_STATUSES = frozenset(
    {"ok", "unsupported", "invalid_request", "execution_fault", "internal_error"}
)
SUPPORTED_OPERATIONS = frozenset({"execute_a32", "translate_a32"})


class DynarmicBridgeError(RuntimeError):
    """A bounded, machine-readable bridge failure."""

    def __init__(self, reason_code: str, label: str):
        self.reason_code = reason_code
        self.code = reason_code
        self.label = label[:MAX_REASON_LABEL_BYTES]
        super().__init__(f"{reason_code}: {self.label}")


class DynarmicBridgeUnavailable(DynarmicBridgeError):
    """The optional helper cannot be used for the current request."""


@dataclass(frozen=True, slots=True)
class BridgeLimits:
    """Caller and helper resource limits for one bounded request."""

    source_bytes: int = 4096
    mapped_bytes: int = 65536
    operation_count: int = 4096
    output_bytes: int = 1 << 20
    guest_steps: int = 100000
    wall_time_ms: int = 30000

    def __post_init__(self) -> None:
        for name in REQUIRED_LIMIT_FIELDS:
            value = getattr(self, name)
            if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
                raise ValueError(f"bridge limit {name} must be a positive integer")

    def to_dict(self) -> dict[str, int]:
        return {
            name: int(getattr(self, name))
            for name in sorted(REQUIRED_LIMIT_FIELDS)
        }

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any], *, location: str = "limits") -> "BridgeLimits":
        if set(value) != REQUIRED_LIMIT_FIELDS:
            missing = sorted(REQUIRED_LIMIT_FIELDS - set(value))
            unknown = sorted(set(value) - REQUIRED_LIMIT_FIELDS)
            detail = f"missing {missing[0]}" if missing else f"unknown {unknown[0]}"
            raise DynarmicBridgeError("BRIDGE_LIMITS_INVALID", f"{location}: {detail}")
        try:
            return cls(**{name: value[name] for name in REQUIRED_LIMIT_FIELDS})
        except (TypeError, ValueError) as error:
            raise DynarmicBridgeError("BRIDGE_LIMITS_INVALID", f"{location}: invalid value") from error

    def bounded_by(self, maximum: "BridgeLimits") -> bool:
        return all(getattr(self, name) <= getattr(maximum, name) for name in REQUIRED_LIMIT_FIELDS)


@dataclass(frozen=True, slots=True)
class SourceLocation:
    """One ordered ARMport-owned source location."""

    instruction_id: str
    pc: int
    mode: str
    width: int

    def __post_init__(self) -> None:
        if (
            not isinstance(self.instruction_id, str)
            or not self.instruction_id
            or len(self.instruction_id.encode()) > 256
        ):
            raise ValueError("source instruction_id must be bounded and non-empty")
        if isinstance(self.pc, bool) or not isinstance(self.pc, int) or not 0 <= self.pc <= 0xFFFFFFFF:
            raise ValueError("source pc must be an unsigned 32-bit integer")
        if not isinstance(self.mode, str) or self.mode not in {"arm", "thumb"}:
            raise ValueError("source mode must be arm or thumb")
        if isinstance(self.width, bool) or not isinstance(self.width, int) or self.width not in {16, 32}:
            raise ValueError("source width must be 16 or 32 bits")
        if self.mode == "arm" and self.width != 32:
            raise ValueError("ARM source locations must be 32 bits")

    def to_dict(self) -> dict[str, Any]:
        return {
            "instruction_id": self.instruction_id,
            "pc": self.pc,
            "mode": self.mode,
            "width": self.width,
        }


@dataclass(frozen=True, slots=True)
class DynarmicRequest:
    """Canonical common request envelope; payload is operation-specific."""

    operation: str
    request_label: str
    source_artifact: Mapping[str, Any]
    source_bytes: bytes
    source_locations: tuple[SourceLocation, ...]
    pilot_profile: str
    limits: BridgeLimits = field(default_factory=BridgeLimits)
    payload: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not isinstance(self.operation, str) or self.operation not in SUPPORTED_OPERATIONS:
            raise ValueError(f"unsupported bridge operation: {self.operation}")
        if (
            not isinstance(self.request_label, str)
            or not self.request_label
            or len(self.request_label.encode()) > MAX_REQUEST_LABEL_BYTES
        ):
            raise ValueError("request label is empty or too long")
        if not isinstance(self.pilot_profile, str) or not self.pilot_profile:
            raise ValueError("pilot profile is required")
        if not isinstance(self.source_artifact, Mapping) or not self.source_artifact:
            raise ValueError("source artifact reference is required")
        identity = self.source_artifact.get(
            "artifact_identity", self.source_artifact.get("identity")
        )
        if not isinstance(identity, str) or not identity:
            raise ValueError("source artifact identity is required")
        if not isinstance(self.limits, BridgeLimits):
            raise ValueError("request limits must be typed")
        if not isinstance(self.source_bytes, bytes) or not self.source_bytes:
            raise ValueError("bounded source bytes are required")
        if len(self.source_bytes) > self.limits.source_bytes:
            raise ValueError("source bytes exceed request limit")
        if not isinstance(self.source_locations, tuple) or not self.source_locations:
            raise ValueError("at least one source location is required")
        if any(not isinstance(item, SourceLocation) for item in self.source_locations):
            raise ValueError("source locations must be typed")
        if len({item.instruction_id for item in self.source_locations}) != len(self.source_locations):
            raise ValueError("source instruction IDs must be unique")
        pcs = tuple(item.pc for item in self.source_locations)
        if len(set(pcs)) != len(pcs) or pcs != tuple(sorted(pcs)):
            raise ValueError("source locations must have unique ordered PCs")
        for previous, current in zip(self.source_locations, self.source_locations[1:]):
            if current.pc != previous.pc + previous.width // 8:
                raise ValueError("source locations must be contiguous")
        if sum(item.width // 8 for item in self.source_locations) != len(self.source_bytes):
            raise ValueError("source locations must exactly cover source bytes")
        if not isinstance(self.payload, Mapping):
            raise ValueError("request payload must be an object")

    def to_dict(self) -> dict[str, Any]:
        return {
            "protocol_schema_version": PROTOCOL_SCHEMA_VERSION,
            "contract_version": BRIDGE_CONTRACT_VERSION,
            "operation": self.operation,
            "request_label": self.request_label,
            "source_artifact": dict(self.source_artifact),
            "source_bytes": self.source_bytes.hex(),
            "source_locations": [item.to_dict() for item in self.source_locations],
            "pilot_profile": self.pilot_profile,
            "limits": self.limits.to_dict(),
            "payload": dict(self.payload),
        }

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> "DynarmicRequest":
        """Decode and strictly validate a wire request (useful for fixtures)."""

        validate_request(value)
        try:
            locations = tuple(
                SourceLocation(
                    instruction_id=item["instruction_id"],
                    pc=item["pc"],
                    mode=item["mode"],
                    width=item["width"],
                )
                for item in value["source_locations"]
            )
            source_bytes = bytes.fromhex(value["source_bytes"])
            return cls(
                operation=value["operation"],
                request_label=value["request_label"],
                source_artifact=value["source_artifact"],
                source_bytes=source_bytes,
                source_locations=locations,
                pilot_profile=value["pilot_profile"],
                limits=BridgeLimits.from_mapping(value["limits"]),
                payload=value["payload"],
            )
        except (KeyError, TypeError, ValueError) as error:
            raise DynarmicBridgeError("BRIDGE_REQUEST_MALFORMED", "request fields are invalid") from error


@dataclass(frozen=True, slots=True)
class DynarmicHandshake:
    """Validated helper capability record."""

    helper_build: str
    upstream_revision: str
    host_architecture: str
    supported_operations: tuple[str, ...]
    guest_modes: tuple[str, ...]
    architecture_versions: tuple[str, ...]
    observations: tuple[str, ...]
    limits: BridgeLimits
    translation_profiles: tuple[str, ...]
    features: Mapping[str, bool]

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> "DynarmicHandshake":
        validate_handshake(value)
        return cls(
            helper_build=value["helper_build"],
            upstream_revision=value["upstream_revision"],
            host_architecture=value["host_architecture"],
            supported_operations=tuple(value["supported_operations"]),
            guest_modes=tuple(value["guest_modes"]),
            architecture_versions=tuple(value["architecture_versions"]),
            observations=tuple(value["observations"]),
            limits=BridgeLimits.from_mapping(value["limits"], location="handshake.limits"),
            translation_profiles=tuple(value["translation_profiles"]),
            features=dict(value["features"]),
        )


def validate_handshake(value: Mapping[str, Any]) -> None:
    """Validate a complete capability handshake before any engine attempt."""

    if not isinstance(value, Mapping):
        raise DynarmicBridgeError("BRIDGE_HANDSHAKE_INVALID", "handshake must be an object")
    keys = set(value)
    missing = sorted(REQUIRED_HANDSHAKE_FIELDS - keys)
    unknown = sorted(keys - REQUIRED_HANDSHAKE_FIELDS)
    if missing:
        raise DynarmicBridgeError("BRIDGE_HANDSHAKE_MISSING_FIELD", f"missing {missing[0]}")
    if unknown:
        raise DynarmicBridgeError("BRIDGE_HANDSHAKE_UNKNOWN_FIELD", f"unknown {unknown[0]}")
    if value["protocol_schema_version"] != PROTOCOL_SCHEMA_VERSION:
        raise DynarmicBridgeError("BRIDGE_PROTOCOL_VERSION_MISMATCH", "protocol schema version mismatch")
    if value["contract_version"] != BRIDGE_CONTRACT_VERSION:
        raise DynarmicBridgeError("BRIDGE_CONTRACT_VERSION_MISMATCH", "bridge contract version mismatch")
    for field_name in ("helper_build", "upstream_revision", "host_architecture"):
        if not isinstance(value[field_name], str) or not value[field_name]:
            raise DynarmicBridgeError("BRIDGE_HANDSHAKE_INVALID", f"{field_name} is required")
    for field_name in ("supported_operations", "guest_modes", "architecture_versions", "observations", "translation_profiles"):
        items = value[field_name]
        if not isinstance(items, list) or not items or any(not isinstance(item, str) or not item for item in items):
            raise DynarmicBridgeError("BRIDGE_HANDSHAKE_INVALID", f"{field_name} must be a non-empty string array")
        if len(set(items)) != len(items):
            raise DynarmicBridgeError("BRIDGE_HANDSHAKE_INVALID", f"{field_name} contains duplicates")
    if not set(value["supported_operations"]).issubset(SUPPORTED_OPERATIONS):
        raise DynarmicBridgeError("BRIDGE_HANDSHAKE_INVALID", "unsupported operation advertised")
    if not set(value["guest_modes"]).issubset({"arm", "thumb"}):
        raise DynarmicBridgeError("BRIDGE_HANDSHAKE_INVALID", "unsupported guest mode advertised")
    limits = value["limits"]
    if not isinstance(limits, Mapping):
        raise DynarmicBridgeError("BRIDGE_LIMITS_INVALID", "handshake limits must be an object")
    BridgeLimits.from_mapping(limits, location="handshake.limits")
    features = value["features"]
    if not isinstance(features, Mapping) or set(features) != REQUIRED_FEATURE_FIELDS:
        raise DynarmicBridgeError("BRIDGE_FEATURES_INVALID", "feature flags are incomplete")
    if any(not isinstance(item, bool) for item in features.values()):
        raise DynarmicBridgeError("BRIDGE_FEATURES_INVALID", "feature flags must be boolean")
    observations = set(value["observations"])
    if "execute_a32" in value["supported_operations"] and not {
        "registers", "cpsr", "exit", "fault"
    }.issubset(observations):
        raise DynarmicBridgeError("BRIDGE_HANDSHAKE_INVALID", "execution observations are incomplete")
    required_feature_observations = {
        "fpscr": "fpscr",
        "vector_state": "extension_registers",
        "memory_effects": "memory_effects",
        "callbacks": "callbacks",
    }
    if any(features[name] and observation not in observations for name, observation in required_feature_observations.items()):
        raise DynarmicBridgeError("BRIDGE_FEATURES_INVALID", "advertised feature has no observation")
    if "translate_a32" in value["supported_operations"] and not features["origin_instrumentation"]:
        raise DynarmicBridgeError("BRIDGE_FEATURES_INVALID", "translation requires origin instrumentation")


def validate_request(value: Mapping[str, Any]) -> None:
    """Validate the common request envelope without invoking a helper."""

    if not isinstance(value, Mapping):
        raise DynarmicBridgeError("BRIDGE_REQUEST_MALFORMED", "request must be an object")
    keys = set(value)
    missing = sorted(REQUEST_FIELDS - keys)
    unknown = sorted(keys - REQUEST_FIELDS)
    if missing:
        raise DynarmicBridgeError("BRIDGE_REQUEST_MISSING_FIELD", f"missing {missing[0]}")
    if unknown:
        raise DynarmicBridgeError("BRIDGE_REQUEST_UNKNOWN_FIELD", f"unknown {unknown[0]}")
    if value["protocol_schema_version"] != PROTOCOL_SCHEMA_VERSION or value["contract_version"] != BRIDGE_CONTRACT_VERSION:
        raise DynarmicBridgeError("BRIDGE_REQUEST_VERSION_MISMATCH", "request version mismatch")
    if value["operation"] not in SUPPORTED_OPERATIONS:
        raise DynarmicBridgeError("BRIDGE_OPERATION_UNSUPPORTED", "operation is not supported by this protocol")
    if not isinstance(value["request_label"], str) or not value["request_label"]:
        raise DynarmicBridgeError("BRIDGE_REQUEST_MALFORMED", "request label is required")
    if len(value["request_label"].encode()) > MAX_REQUEST_LABEL_BYTES:
        raise DynarmicBridgeError("BRIDGE_REQUEST_MALFORMED", "request label is too long")
    artifact = value["source_artifact"]
    if not isinstance(artifact, Mapping) or not artifact:
        raise DynarmicBridgeError("BRIDGE_REQUEST_MALFORMED", "source artifact reference is required")
    identity = artifact.get("artifact_identity", artifact.get("identity"))
    if not isinstance(identity, str) or not identity:
        raise DynarmicBridgeError("BRIDGE_REQUEST_MALFORMED", "source artifact identity is required")
    encoded_source = value["source_bytes"]
    if not isinstance(encoded_source, str) or not encoded_source or len(encoded_source) % 2:
        raise DynarmicBridgeError("BRIDGE_REQUEST_MALFORMED", "source bytes must be an even-length hex string")
    try:
        source_bytes = bytes.fromhex(encoded_source)
    except ValueError as error:
        raise DynarmicBridgeError("BRIDGE_REQUEST_MALFORMED", "source bytes are not hexadecimal") from error
    limits = value["limits"]
    if not isinstance(limits, Mapping):
        raise DynarmicBridgeError("BRIDGE_LIMITS_INVALID", "request limits must be an object")
    parsed_limits = BridgeLimits.from_mapping(limits)
    if len(source_bytes) == 0 or len(source_bytes) > parsed_limits.source_bytes:
        raise DynarmicBridgeError("BRIDGE_SOURCE_BYTES_INVALID", "source bytes exceed request limit")
    if not isinstance(value["pilot_profile"], str) or not value["pilot_profile"]:
        raise DynarmicBridgeError("BRIDGE_REQUEST_MALFORMED", "pilot profile is required")
    locations = value["source_locations"]
    if not isinstance(locations, list) or not locations:
        raise DynarmicBridgeError("BRIDGE_SOURCE_LOCATIONS_INVALID", "source locations must be non-empty")
    try:
        decoded = []
        expected_location_fields = {"instruction_id", "pc", "mode", "width"}
        for item in locations:
            if not isinstance(item, Mapping) or set(item) != expected_location_fields:
                raise ValueError("source location fields are invalid")
            decoded.append(
                SourceLocation(item["instruction_id"], item["pc"], item["mode"], item["width"])
            )
    except (KeyError, TypeError, ValueError) as error:
        raise DynarmicBridgeError("BRIDGE_SOURCE_LOCATIONS_INVALID", "source location is malformed") from error
    if len(decoded) != len(locations) or len({item.instruction_id for item in decoded}) != len(decoded):
        raise DynarmicBridgeError("BRIDGE_SOURCE_LOCATIONS_INVALID", "source locations are malformed or duplicated")
    pcs = tuple(item.pc for item in decoded)
    if len(set(pcs)) != len(pcs) or pcs != tuple(sorted(pcs)):
        raise DynarmicBridgeError("BRIDGE_SOURCE_LOCATIONS_INVALID", "source PCs are duplicated or unordered")
    if any(current.pc != previous.pc + previous.width // 8 for previous, current in zip(decoded, decoded[1:])):
        raise DynarmicBridgeError("BRIDGE_SOURCE_LOCATIONS_INVALID", "source locations are not contiguous")
    if sum(item.width // 8 for item in decoded) != len(source_bytes):
        raise DynarmicBridgeError("BRIDGE_SOURCE_LOCATIONS_INVALID", "source locations do not cover source bytes")
    if not isinstance(value["payload"], Mapping):
        raise DynarmicBridgeError("BRIDGE_REQUEST_MALFORMED", "request payload must be an object")


def validate_response(value: Mapping[str, Any], *, request: DynarmicRequest) -> None:
    """Validate response envelope and operation/status agreement."""

    if not isinstance(value, Mapping):
        raise DynarmicBridgeError("BRIDGE_RESPONSE_MALFORMED", "response must be an object")
    required = {"protocol_schema_version", "contract_version", "operation", "request_label", "status", "payload"}
    missing = sorted(required - set(value))
    unknown = sorted(set(value) - required)
    if missing:
        raise DynarmicBridgeError("BRIDGE_RESPONSE_MALFORMED", f"missing {missing[0]}")
    if unknown:
        raise DynarmicBridgeError("BRIDGE_RESPONSE_MALFORMED", f"unknown {unknown[0]}")
    if value["protocol_schema_version"] != PROTOCOL_SCHEMA_VERSION or value["contract_version"] != BRIDGE_CONTRACT_VERSION:
        raise DynarmicBridgeError("BRIDGE_RESPONSE_VERSION_MISMATCH", "response version mismatch")
    if value["operation"] != request.operation or value["request_label"] != request.request_label:
        raise DynarmicBridgeError("BRIDGE_RESPONSE_MISMATCH", "response does not match request")
    if value["status"] not in RESPONSE_STATUSES:
        raise DynarmicBridgeError("BRIDGE_RESPONSE_STATUS_INVALID", "unknown response status")
    if not isinstance(value["payload"], Mapping):
        raise DynarmicBridgeError("BRIDGE_RESPONSE_MALFORMED", "response payload must be an object")
    if value["status"] in {"unsupported", "invalid_request", "internal_error"}:
        reason = value["payload"].get("reason_code")
        label = value["payload"].get("label")
        if not isinstance(reason, str) or not reason or not isinstance(label, str) or not label:
            raise DynarmicBridgeError("BRIDGE_RESPONSE_MALFORMED", "response failure reason is incomplete")
        if len(label.encode()) > MAX_REASON_LABEL_BYTES:
            raise DynarmicBridgeError("BRIDGE_RESPONSE_MALFORMED", "response failure label is too long")
    if value["status"] == "execution_fault":
        fault = value["payload"].get("fault")
        if not isinstance(fault, Mapping) or not isinstance(fault.get("kind"), str) or not fault["kind"]:
            raise DynarmicBridgeError("BRIDGE_RESPONSE_MALFORMED", "typed execution fault is incomplete")


def response_disposition(value: Mapping[str, Any]) -> str:
    """Map a validated helper response to a protocol disposition.

    ``ok`` stays operation-neutral.  A later translation producer may map an
    ``ok`` translate response to ``EngineResult(status='translated')``; the
    bridge itself must not make that semantic claim for execution responses.
    """

    status = value["status"]
    if status == "ok":
        return "ok"
    if status == "unsupported":
        return "declined"
    if status == "execution_fault":
        return "execution_fault"
    return "failed"


class DynarmicBridge:
    """Single-child, serialized, fail-closed helper client."""

    def __init__(
        self,
        command: str | Sequence[str] | Path,
        *,
        startup_timeout_seconds: float = 5.0,
        max_frame_bytes: int = MAX_FRAME_BYTES,
    ) -> None:
        if isinstance(command, Path):
            arguments = [str(command)]
        elif isinstance(command, str):
            arguments = shlex.split(command)
        else:
            arguments = [str(item) for item in command]
        if not arguments:
            raise ValueError("Dynarmic helper command is empty")
        if startup_timeout_seconds <= 0 or max_frame_bytes <= FRAME_HEADER_BYTES:
            raise ValueError("invalid bridge process/frame limits")
        self.arguments = tuple(arguments)
        self.startup_timeout_seconds = float(startup_timeout_seconds)
        self.max_frame_bytes = min(int(max_frame_bytes), MAX_FRAME_BYTES)
        self._process: subprocess.Popen[bytes] | None = None
        self._handshake: DynarmicHandshake | None = None
        self._lock = threading.Lock()

    @property
    def handshake(self) -> DynarmicHandshake | None:
        return self._handshake

    def capability(self, *, operation: str, pilot_profile: str) -> tuple[str, str, str]:
        """Return supported/declined/unavailable without invoking a request."""

        try:
            handshake = self._ensure_started()
        except DynarmicBridgeError as error:
            return "unavailable", error.reason_code, error.label
        if operation not in handshake.supported_operations:
            return "declined", "DYNARMIC_OPERATION_UNSUPPORTED", "helper does not advertise this operation"
        if pilot_profile not in handshake.translation_profiles:
            return "declined", "DYNARMIC_PROFILE_UNSUPPORTED", "helper does not advertise the pilot profile"
        return "supported", "", ""

    def request(self, request: DynarmicRequest | Mapping[str, Any]) -> dict[str, Any]:
        """Send one bounded request and return its validated response."""

        with self._lock:
            try:
                if isinstance(request, Mapping):
                    request = DynarmicRequest.from_mapping(request)
                handshake = self._ensure_started(
                    timeout_seconds=min(
                        self.startup_timeout_seconds,
                        request.limits.wall_time_ms / 1000.0,
                    )
                )
                if request.operation not in handshake.supported_operations:
                    raise DynarmicBridgeUnavailable("DYNARMIC_OPERATION_UNSUPPORTED", "helper does not advertise this operation")
                if request.limits and not request.limits.bounded_by(handshake.limits):
                    raise DynarmicBridgeError("BRIDGE_LIMIT_EXCEEDS_HELPER", "request limits exceed helper limits")
                wire_request = request.to_dict()
                validate_request(wire_request)
                encoded = _encode_frame(wire_request)
                deadline = time.monotonic() + request.limits.wall_time_ms / 1000.0
                self._write_frame(encoded, deadline=deadline)
                response = self._read_frame_until(
                    deadline,
                    max_frame_bytes=min(self.max_frame_bytes, request.limits.output_bytes),
                )
                validate_response(response, request=request)
                self._reject_trailing_output()
                return dict(response)
            except DynarmicBridgeError as error:
                if error.reason_code in {
                    "BRIDGE_HELPER_TIMEOUT",
                    "BRIDGE_HELPER_CRASHED",
                    "BRIDGE_FRAME_TRUNCATED",
                    "BRIDGE_FRAME_INVALID",
                    "BRIDGE_FRAME_MALFORMED",
                    "BRIDGE_HELPER_IO",
                    "BRIDGE_RESPONSE_MALFORMED",
                    "BRIDGE_RESPONSE_VERSION_MISMATCH",
                    "BRIDGE_RESPONSE_MISMATCH",
                    "BRIDGE_RESPONSE_STATUS_INVALID",
                }:
                    self._stop_process()
                raise
            except BrokenPipeError as error:
                self._stop_process()
                raise DynarmicBridgeUnavailable("BRIDGE_HELPER_CRASHED", "helper stopped while handling request") from error
            except OSError as error:
                self._stop_process()
                raise DynarmicBridgeUnavailable("BRIDGE_HELPER_IO", "helper I/O failed") from error

    def close(self) -> None:
        with self._lock:
            self._stop_process()

    def __enter__(self) -> "DynarmicBridge":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _ensure_started(self, *, timeout_seconds: float | None = None) -> DynarmicHandshake:
        if self._handshake is not None and self._process is not None and self._process.poll() is None:
            return self._handshake
        self._stop_process()
        try:
            process = subprocess.Popen(
                self.arguments,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                close_fds=True,
                start_new_session=True,
            )
        except OSError as error:
            raise DynarmicBridgeUnavailable("BRIDGE_HELPER_UNAVAILABLE", "helper executable is unavailable") from error
        self._process = process
        if process.stderr is not None:
            threading.Thread(
                target=_drain_stream,
                args=(process.stderr,),
                daemon=True,
            ).start()
        try:
            handshake_value = self._read_frame(
                self.startup_timeout_seconds
                if timeout_seconds is None
                else timeout_seconds
            )
            self._handshake = DynarmicHandshake.from_mapping(handshake_value)
            if self._handshake.host_architecture != _host_architecture():
                raise DynarmicBridgeError("BRIDGE_HOST_ARCHITECTURE_MISMATCH", "helper host architecture does not match caller")
            return self._handshake
        except DynarmicBridgeError:
            self._stop_process()
            raise

    def _write_frame(self, frame: bytes, *, deadline: float) -> None:
        if len(frame) > self.max_frame_bytes:
            raise DynarmicBridgeError("BRIDGE_REQUEST_TOO_LARGE", "request frame exceeds configured limit")
        if self._process is None or self._process.stdin is None:
            raise DynarmicBridgeUnavailable("BRIDGE_HELPER_UNAVAILABLE", "helper process is not running")
        written = 0
        selector = selectors.DefaultSelector()
        try:
            selector.register(self._process.stdin, selectors.EVENT_WRITE)
            while written < len(frame):
                timeout = deadline - time.monotonic()
                if timeout <= 0 or not selector.select(timeout):
                    raise DynarmicBridgeUnavailable(
                        "BRIDGE_HELPER_TIMEOUT", "helper request exceeded wall-time limit"
                    )
                count = os.write(self._process.stdin.fileno(), frame[written:])
                if count <= 0:
                    raise DynarmicBridgeUnavailable(
                        "BRIDGE_HELPER_IO", "helper request could not be written"
                    )
                written += count
        finally:
            selector.close()

    def _read_frame(
        self, timeout_seconds: float, *, max_frame_bytes: int | None = None
    ) -> dict[str, Any]:
        return self._read_frame_bounded(
            timeout_seconds,
            max_frame_bytes=self.max_frame_bytes if max_frame_bytes is None else max_frame_bytes,
        )

    def _read_frame_bounded(self, timeout_seconds: float, *, max_frame_bytes: int) -> dict[str, Any]:
        return self._read_frame_until(
            time.monotonic() + timeout_seconds,
            max_frame_bytes=max_frame_bytes,
        )

    def _read_frame_until(self, deadline: float, *, max_frame_bytes: int) -> dict[str, Any]:
        if self._process is None or self._process.stdout is None:
            raise DynarmicBridgeUnavailable("BRIDGE_HELPER_UNAVAILABLE", "helper process is not running")
        stream = self._process.stdout
        header = _read_exact(stream, FRAME_HEADER_BYTES, deadline, self._process)
        (size,) = struct.unpack(">I", header)
        if size <= 0 or size > max_frame_bytes:
            self._stop_process()
            raise DynarmicBridgeError("BRIDGE_FRAME_INVALID", "frame length is outside the configured bound")
        payload = _read_exact(stream, size, deadline, self._process)
        try:
            value = json.loads(payload.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as error:
            raise DynarmicBridgeError("BRIDGE_FRAME_MALFORMED", "frame is not valid UTF-8 JSON") from error
        if not isinstance(value, dict):
            raise DynarmicBridgeError("BRIDGE_FRAME_MALFORMED", "frame payload must be an object")
        return value

    def _reject_trailing_output(self) -> None:
        """Reject bytes emitted outside the one-response-per-request contract."""

        if self._process is None or self._process.stdout is None:
            return
        selector = selectors.DefaultSelector()
        try:
            selector.register(self._process.stdout, selectors.EVENT_READ)
            if selector.select(0):
                extra = os.read(self._process.stdout.fileno(), 1)
                if extra:
                    self._stop_process()
                    raise DynarmicBridgeError("BRIDGE_TRAILING_OUTPUT", "helper emitted bytes outside a response frame")
        finally:
            selector.close()

    def _stop_process(self) -> None:
        process, self._process = self._process, None
        self._handshake = None
        if process is None:
            return
        try:
            if process.poll() is None:
                try:
                    os.killpg(process.pid, signal.SIGTERM)
                    process.wait(timeout=1)
                except (OSError, subprocess.TimeoutExpired):
                    try:
                        os.killpg(process.pid, signal.SIGKILL)
                    except OSError:
                        process.kill()
                    process.wait(timeout=1)
        finally:
            for stream in (process.stdin, process.stdout, process.stderr):
                if stream is not None:
                    stream.close()


def _encode_frame(value: Mapping[str, Any]) -> bytes:
    try:
        payload = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    except (TypeError, ValueError) as error:
        raise DynarmicBridgeError("BRIDGE_REQUEST_MALFORMED", "request is not canonical JSON") from error
    if len(payload) > MAX_FRAME_BYTES:
        raise DynarmicBridgeError("BRIDGE_REQUEST_TOO_LARGE", "request frame exceeds maximum size")
    return struct.pack(">I", len(payload)) + payload


def _drain_stream(stream: Any) -> None:
    """Discard helper logs after they have been kept off the protocol stream."""

    try:
        while stream.read(4096):
            pass
    except (OSError, ValueError):
        pass


def _read_exact(stream: Any, size: int, deadline: float, process: subprocess.Popen[bytes]) -> bytes:
    chunks: list[bytes] = []
    remaining = size
    selector = selectors.DefaultSelector()
    try:
        selector.register(stream, selectors.EVENT_READ)
        while remaining:
            timeout = deadline - time.monotonic()
            if timeout <= 0:
                raise DynarmicBridgeUnavailable("BRIDGE_HELPER_TIMEOUT", "helper response exceeded wall-time limit")
            ready = selector.select(timeout)
            if not ready:
                raise DynarmicBridgeUnavailable("BRIDGE_HELPER_TIMEOUT", "helper response exceeded wall-time limit")
            try:
                data = os.read(stream.fileno(), remaining)
            except OSError as error:
                raise DynarmicBridgeUnavailable(
                    "BRIDGE_HELPER_IO", "helper output could not be read"
                ) from error
            if not data:
                code = process.poll()
                raise DynarmicBridgeUnavailable(
                    "BRIDGE_HELPER_CRASHED" if code is not None else "BRIDGE_FRAME_TRUNCATED",
                    "helper stopped before completing the frame" if code is not None else "helper returned a truncated frame",
                )
            chunks.append(data)
            remaining -= len(data)
    finally:
        selector.close()
    return b"".join(chunks)


def _host_architecture() -> str:
    machine = os.uname().machine.lower()
    if machine in {"aarch64", "arm64"}:
        return "aarch64"
    if machine in {"x86_64", "amd64"}:
        return "x86_64"
    return machine

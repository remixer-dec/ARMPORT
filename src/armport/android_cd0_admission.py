"""Construct the bounded Android ARM32 CD0 negative-admission matrix.

The matrix starts from one valid, endpoint-bound fixture request.  Every probe
is canonically rebuilt after changing one semantic dimension.  Most probes
remain valid ``ExecutionRequest`` values; the small raw-boundary subset covers
states that the typed host boundary intentionally refuses to construct.
"""

from __future__ import annotations

import json
from copy import deepcopy
from dataclasses import dataclass
from typing import Any, Callable, Literal

from .execution_provider import (
    DirectRuleExecutionCaseCodec,
    ExecutionArtifactReference,
    ExecutionCaseEnvelope,
    ExecutionJobRequest,
    ExecutionProviderAttempt,
    ExecutionProviderCapabilities,
    ExecutionProviderError,
    ExecutionProviderPolicy,
    ExecutionProviderSelection,
    ExecutionResourceLimits,
    execution_job_request_from_case,
    freeze_execution_request_provider_bindings,
)
from .io import stable_digest


ANDROID_CD0_PROFILE = "android-arm32-source"
ANDROID_CD0_SOURCE_EXECUTOR = "android-arm32-source-v1"
_BOUNDARY_SCHEMA_VERSION = 1
_BOUNDARY_CONTRACT_VERSION = "frozen-executable-boundary-v1"
_TARGET_BODY_FIELDS = (
    "source_artifact_identity",
    "source_region_id",
    "source_instruction_ids",
    "backend_label",
    "compatibility_labels",
    "target_bytes",
    "executable_ranges",
    "region_mappings",
    "entries",
    "exits",
    "abi",
    "state_projection",
    "memory_requirements",
    "relocation_requirements",
    "runtime_requirements",
    "executor_identity",
    "artifact_identity",
    "validation_identity",
)


@dataclass(frozen=True, slots=True)
class AndroidCd0AdmissionProbe:
    label: str
    category: str
    construction: Literal["typed", "raw_boundary"]
    expected_reason_codes: tuple[str, ...]
    request: ExecutionJobRequest


def endpoint_bound_android_cd0_baseline(
    frozen_request: ExecutionJobRequest,
    capabilities: ExecutionProviderCapabilities,
) -> ExecutionJobRequest:
    """Rebind one frozen source qualification case to the live endpoint."""

    if capabilities.provider_profile != ANDROID_CD0_PROFILE:
        raise ExecutionProviderError(
            "STALE_PROVIDER_PROFILE",
            "CD0 admission requires the Android ARM32 source profile",
        )
    source = next(
        (item for item in capabilities.sides if item.side == "source"),
        None,
    )
    if source is None or source.executor_identity != ANDROID_CD0_SOURCE_EXECUTOR:
        raise ExecutionProviderError(
            "STALE_EXECUTOR_BINDING",
            "CD0 admission requires the frozen Android source executor",
        )
    codec = DirectRuleExecutionCaseCodec()
    case = codec.decode(frozen_request.case_envelope.case_payload)
    selection = ExecutionProviderSelection(
        policy=ExecutionProviderPolicy.REQUIRED,
        side="source",
        provider_profile=capabilities.provider_profile,
        provider_identity=capabilities.provider_identity,
        capability_identity=capabilities.capability_identity,
        source_executor_identity=source.executor_identity,
        target_executor_identity=case.target.executor_identity,
        attempts=(ExecutionProviderAttempt(capabilities.provider_profile, "selected"),),
    )
    rebound = freeze_execution_request_provider_bindings(
        case,
        source_selection=selection,
    )
    return execution_job_request_from_case(
        rebound,
        provider_profile=capabilities.provider_profile,
        capabilities=capabilities,
        side="source",
        codec=codec,
        limits=capabilities.limits,
    )


def build_android_cd0_admission_probes(
    baseline: ExecutionJobRequest,
    capabilities: ExecutionProviderCapabilities,
) -> tuple[AndroidCd0AdmissionProbe, ...]:
    """Build all remaining CD0 source/permission/state/ABI near-misses."""

    if (
        baseline.provider_profile != capabilities.provider_profile
        or baseline.provider_identity != capabilities.provider_identity
        or baseline.capability_identity != capabilities.capability_identity
        or baseline.side != "source"
    ):
        raise ExecutionProviderError(
            "CAPABILITY_CHANGED",
            "CD0 baseline is not bound to the supplied source capability",
        )
    codec = DirectRuleExecutionCaseCodec()
    codec.decode(baseline.case_envelope.case_payload)
    base_case = _decode_case(baseline.case_envelope.case_payload)
    base_limits = baseline.limits.as_record()
    probes: list[AndroidCd0AdmissionProbe] = []

    def add(
        label: str,
        category: str,
        mutate: Callable[[dict[str, Any], dict[str, int]], None],
        reasons: tuple[str, ...],
        *,
        construction: Literal["typed", "raw_boundary"] = "typed",
    ) -> None:
        case = deepcopy(base_case)
        limits = dict(base_limits)
        mutate(case, limits)
        request = _rebound_request(case, limits, baseline, capabilities)
        if construction == "typed":
            try:
                codec.decode(request.case_envelope.case_payload)
            except ExecutionProviderError as error:
                raise ExecutionProviderError(
                    "QUALIFICATION_CASE_INVALID",
                    f"CD0 typed probe {label} is not independently constructible",
                    detail=error.reason_code,
                ) from error
        else:
            try:
                codec.decode(request.case_envelope.case_payload)
            except ExecutionProviderError:
                pass
            else:
                raise ExecutionProviderError(
                    "QUALIFICATION_CASE_INVALID",
                    f"CD0 raw-boundary probe {label} unexpectedly passed typed construction",
                )
        ExecutionJobRequest.from_record(
            request.as_record(),
            max_bytes=capabilities.limits.max_request_bytes,
        )
        probes.append(AndroidCd0AdmissionProbe(
            label, category, construction, reasons, request,
        ))

    def source_image_change(
        label: str,
        change: Callable[[dict[str, Any]], None],
    ) -> Callable[[dict[str, Any], dict[str, int]], None]:
        def mutate(case: dict[str, Any], _limits: dict[str, int]) -> None:
            change(case)
            source_identity = f"android-arm32-cd0-{label}-source-v1"
            case["source_image"]["artifact_identity"] = source_identity
            case["target"]["source_artifact_identity"] = source_identity
        return mutate

    add(
        "source-artifact-identity", "source",
        source_image_change("source-artifact-identity", lambda _case: None),
        ("UNSUPPORTED_CASE",),
    )
    add(
        "source-bytes", "source",
        source_image_change(
            "source-bytes",
            lambda case: case["source_image"]["regions"][0].__setitem__(
                "data_hex", "000080e21eff2fe1",
            ),
        ),
        ("UNSUPPORTED_CASE",),
    )
    add(
        "source-architecture", "source",
        source_image_change(
            "source-architecture",
            lambda case: case["source_image"].__setitem__(
                "architecture", "elf32-arm-generic-little",
            ),
        ),
        ("STALE_ARTIFACT_BINDING", "UNSUPPORTED_CASE"),
    )
    add(
        "source-region-name", "source",
        source_image_change(
            "source-region-name",
            lambda case: case["source_image"]["regions"][0].__setitem__(
                "name", "other-source-function",
            ),
        ),
        ("UNSUPPORTED_CASE",),
    )
    add(
        "source-memory-size", "source",
        source_image_change(
            "source-memory-size",
            lambda case: case["source_image"]["regions"][0].__setitem__(
                "memory_size", 12,
            ),
        ),
        ("UNSUPPORTED_CASE",),
    )
    add(
        "source-permissions-write", "permissions",
        source_image_change(
            "source-permissions-write",
            lambda case: case["source_image"]["regions"][0].__setitem__(
                "permissions", ["read", "write", "execute"],
            ),
        ),
        ("UNSUPPORTED_CASE",),
    )
    add(
        "source-permissions-no-read", "permissions",
        source_image_change(
            "source-permissions-no-read",
            lambda case: case["source_image"]["regions"][0].__setitem__(
                "permissions", ["execute"],
            ),
        ),
        ("UNSUPPORTED_CASE",),
    )

    def shift_source(case: dict[str, Any]) -> None:
        case["source_image"]["regions"][0]["start"] = 4
        translation = case["source_region"]["translation_region"]
        translation["start_offset"] = 4
        translation["end_offset"] = 12
        for instruction in case["source_region"]["instructions"]:
            instruction["start"] += 4
            instruction["end"] += 4

    add(
        "source-region-offset", "source",
        source_image_change("source-region-offset", shift_source),
        ("UNSUPPORTED_MODE", "UNSUPPORTED_CASE"),
    )

    def change_region_id(case: dict[str, Any], _limits: dict[str, int]) -> None:
        value = "android-arm32-cd0-other-region-v1"
        case["source_region"]["translation_region"]["region_id"] = value
        case["target"]["source_region_id"] = value

    add("source-region-id", "source", change_region_id, ("UNSUPPORTED_CASE",))
    add(
        "source-region-kind", "source",
        lambda case, _limits: case["source_region"]["translation_region"].__setitem__(
            "kind", "instruction_run",
        ),
        ("UNSUPPORTED_MODE", "UNSUPPORTED_CASE"),
    )

    def change_instruction_ids(case: dict[str, Any], _limits: dict[str, int]) -> None:
        values = ["cd0-instruction-0", "cd0-instruction-1"]
        translation = case["source_region"]["translation_region"]
        translation["instruction_ids"] = values
        for instruction, value in zip(
            case["source_region"]["instructions"], values, strict=True,
        ):
            instruction["instruction_id"] = value
        case["target"]["source_instruction_ids"] = values
        case["target"]["region_mappings"][0]["source_instruction_ids"] = values

    add("source-instruction-ids", "source", change_instruction_ids, ("UNSUPPORTED_CASE",))
    add(
        "source-boundary-evidence", "source",
        lambda case, _limits: case["source_region"]["translation_region"].__setitem__(
            "safe_boundary_evidence", ["other-exact-span-proof-v1"],
        ),
        ("UNSUPPORTED_MODE", "UNSUPPORTED_CASE"),
    )

    add(
        "stack-size", "stack_state",
        lambda case, _limits: case["initial_state"].__setitem__(
            "stack_bytes", "00" * 2048,
        ),
        ("UNSUPPORTED_CASE",),
    )
    add(
        "stack-alignment", "stack_state",
        lambda case, _limits: case["initial_state"].__setitem__(
            "stack_pointer", 0x401004,
        ),
        ("PROTOCOL_STATE_INVALID",),
    )
    add(
        "stack-fixed-map-overlap", "stack_state",
        lambda case, _limits: case["initial_state"].__setitem__(
            "stack_pointer", 0x101000,
        ),
        ("UNSUPPORTED_CASE",),
    )
    add(
        "stack-range-underflow", "stack_state",
        lambda case, _limits: case["initial_state"].__setitem__(
            "stack_pointer", 0x800,
        ),
        ("PROTOCOL_STATE_INVALID",),
    )
    add(
        "stack-address-width", "stack_state",
        lambda case, _limits: case["initial_state"].__setitem__(
            "stack_pointer", 0x100001000,
        ),
        ("RESOURCE_LIMIT", "PROTOCOL_STATE_INVALID"),
    )

    def add_named_memory(case: dict[str, Any], _limits: dict[str, int]) -> None:
        case["initial_state"]["memory_regions"] = [{
            "name": "cd0-data",
            "start": 0x500000,
            "data": "00" * 16,
            "permissions": ["read", "write"],
            "memory_size": 4096,
        }]

    add("named-memory", "stack_state", add_named_memory, ("UNSUPPORTED_CASE",))
    add(
        "state-instruction-limit-low", "stack_state",
        lambda case, _limits: case["initial_state"].__setitem__(
            "instruction_limit", 1,
        ),
        ("RESOURCE_LIMIT", "PROTOCOL_STATE_INVALID"),
    )
    add(
        "state-instruction-limit-high", "stack_state",
        lambda case, _limits: case["initial_state"].__setitem__(
            "instruction_limit", capabilities.limits.max_instructions + 1,
        ),
        ("RESOURCE_LIMIT", "PROTOCOL_STATE_INVALID"),
    )
    add(
        "request-memory-below-stack", "stack_state",
        lambda _case, limits: limits.__setitem__("max_memory_bytes", 2048),
        ("RESOURCE_LIMIT", "PROTOCOL_STATE_INVALID"),
    )
    add(
        "request-instructions-below-state", "stack_state",
        lambda _case, limits: limits.__setitem__("max_instructions", 1),
        ("RESOURCE_LIMIT", "PROTOCOL_STATE_INVALID"),
    )

    def projection_mismatch(case: dict[str, Any], _limits: dict[str, int]) -> None:
        component = case["initial_projection"]["components"][0]
        component["value"] = (component["value"] + 1) & 0xFFFFFFFF

    add(
        "initial-projection", "stack_state", projection_mismatch,
        ("PROTOCOL_STATE_INVALID",),
    )
    add(
        "register-count", "stack_state",
        lambda case, _limits: case["initial_state"]["registers"].pop(),
        ("PROTOCOL_STATE_INVALID",), construction="raw_boundary",
    )
    add(
        "register-width", "stack_state",
        lambda case, _limits: case["initial_state"]["registers"].__setitem__(
            0, 0x100000000,
        ),
        ("PROTOCOL_STATE_INVALID",), construction="raw_boundary",
    )
    add(
        "nzcv-range", "stack_state",
        lambda case, _limits: case["initial_state"].__setitem__("nzcv", 16),
        ("PROTOCOL_STATE_INVALID",), construction="raw_boundary",
    )

    add(
        "target-abi-name", "abi_state",
        lambda case, _limits: case["target"]["abi"].__setitem__("name", "AAPCS32"),
        ("UNSUPPORTED_CASE",),
    )
    add(
        "target-abi-alignment", "abi_state",
        lambda case, _limits: case["target"]["abi"].__setitem__("stack_alignment", 8),
        ("UNSUPPORTED_CASE",),
    )

    def synchronized_state(field: str, value: str) -> Callable[[dict[str, Any], dict[str, int]], None]:
        def mutate(case: dict[str, Any], _limits: dict[str, int]) -> None:
            case["source_region"]["translation_region"][field] = value
            case["target"]["abi"][field] = value
        return mutate

    add(
        "synchronized-entry-state", "abi_state",
        synchronized_state("entry_state", "cd0-other-entry-state"),
        ("UNSUPPORTED_CASE",),
    )
    add(
        "synchronized-exit-state", "abi_state",
        synchronized_state("exit_state", "cd0-other-exit-state"),
        ("UNSUPPORTED_CASE",),
    )
    add(
        "standalone-target-entry-state", "abi_state",
        lambda case, _limits: case["target"]["abi"].__setitem__(
            "entry_state", "cd0-other-entry-state",
        ),
        ("UNSUPPORTED_CASE",), construction="raw_boundary",
    )
    add(
        "standalone-target-exit-state", "abi_state",
        lambda case, _limits: case["target"]["abi"].__setitem__(
            "exit_state", "cd0-other-exit-state",
        ),
        ("UNSUPPORTED_CASE",), construction="raw_boundary",
    )

    identities = [item.request.request_identity for item in probes]
    if len(identities) != len(set(identities)):
        raise ExecutionProviderError(
            "QUALIFICATION_CASE_INVALID",
            "CD0 admission probes do not have unique request identities",
        )
    return tuple(probes)


def _decode_case(payload: bytes) -> dict[str, Any]:
    try:
        value = json.loads(payload.decode("ascii"))
    except (UnicodeDecodeError, ValueError) as error:
        raise ExecutionProviderError(
            "QUALIFICATION_CASE_INVALID", "CD0 baseline payload is malformed",
        ) from error
    if not isinstance(value, dict) or _canonical_json(value) != payload:
        raise ExecutionProviderError(
            "QUALIFICATION_CASE_INVALID", "CD0 baseline payload is not canonical",
        )
    return value


def _target_identity(target: dict[str, Any]) -> str:
    body: dict[str, Any] = {
        "schema_version": _BOUNDARY_SCHEMA_VERSION,
        "contract_version": _BOUNDARY_CONTRACT_VERSION,
    }
    for field in _TARGET_BODY_FIELDS:
        if field == "target_bytes":
            body[field] = target["target_bytes_hex"]
        elif field == "state_projection":
            body[field] = {"components": target["state_projection"]}
        else:
            body[field] = target[field]
    return stable_digest(body)


def _rebound_request(
    case: dict[str, Any],
    limits_record: dict[str, int],
    baseline: ExecutionJobRequest,
    capabilities: ExecutionProviderCapabilities,
) -> ExecutionJobRequest:
    target = case["target"]
    target["target_identity"] = _target_identity(target)
    source_bytes = _canonical_json(case["source_image"])
    target_bytes = bytes.fromhex(target["target_bytes_hex"])
    envelope = ExecutionCaseEnvelope(
        baseline.case_envelope.codec_label,
        baseline.case_envelope.codec_version,
        ExecutionArtifactReference(
            "source_image",
            case["source_image"]["artifact_identity"],
            len(source_bytes),
            source_bytes,
        ),
        _canonical_json(case["source_region"]),
        target["target_identity"],
        ExecutionArtifactReference(
            "frozen_target",
            target["artifact_identity"],
            len(target_bytes),
            target_bytes,
        ),
        target["validation_identity"],
        case["entry_id"],
        _canonical_json(case["initial_state"]),
        _canonical_json(case["initial_projection"]),
        _canonical_json(case["runtime_bindings"]),
        baseline.case_envelope.required_observations,
        baseline.case_envelope.producer_side_input,
        _canonical_json(case),
    )
    return ExecutionJobRequest.create(
        provider_profile=capabilities.provider_profile,
        provider_identity=capabilities.provider_identity,
        capability_identity=capabilities.capability_identity,
        side="source",
        case_envelope=envelope,
        limits=ExecutionResourceLimits.from_record(limits_record),
        network_access=baseline.network_access,
        side_effect_classes=baseline.side_effect_classes,
    )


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
        raise ExecutionProviderError(
            "PROTOCOL_NONCANONICAL", "CD0 probe value is not canonical JSON",
        ) from error


__all__ = [
    "ANDROID_CD0_PROFILE",
    "AndroidCd0AdmissionProbe",
    "build_android_cd0_admission_probes",
    "endpoint_bound_android_cd0_baseline",
]

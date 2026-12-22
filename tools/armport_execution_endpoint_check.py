"""Check one explicitly configured ARMport execution endpoint.

With no request file this checks only the capability snapshot.  With a frozen
job request it checks artifact transfer when requested, duplicate submission,
bounded lifecycle polling, and result binding.  Repeated
``--qualification-request`` paths run explicit direct-rule source or target
qualification against the local source reference and can write one report.
It never discovers or contacts an endpoint unless ``--endpoint`` is supplied.
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from armport.execution_provider import (
    DirectRuleExecutionCaseCodec,
    ExecutionArtifactReference,
    ExecutionJobRequest,
    ExecutionLifecycleState,
    ExecutionProviderCapabilities,
    ExecutionProviderError,
    ExecutionDisagreementReport,
    ExecutionProviderAttempt,
    ExecutionProviderPolicy,
    ExecutionProviderSelection,
    analyze_execution_disagreements,
    execution_job_request_from_case,
    freeze_execution_request_provider_bindings,
    format_execution_disagreement,
    validate_job_result_binding,
)
from armport.io import read_json, stable_digest, write_json
from armport.remote_executor import (
    ConfiguredExecutionTransport,
    RemoteExecutionExecutor,
)
from armport.rule_verification_adapter import (
    DIRECT_RULE_SOURCE_EXECUTOR_VERSION,
    RuleAssemblerConfiguration,
    RuleVerificationBoundary,
)
from armport.rule_verification_execution import (
    DirectRuleExecutors,
    DirectRuleObservationConverter,
)
from armport.verification_boundary import VerificationBoundaryError
from armport.verification_execution import (
    BoundaryObservationValidator, ExecutionRequest, BoundaryMismatch, VerificationCaseResult,
    compare_projected_states, execute_verification_case,
)


@dataclass(frozen=True, slots=True)
class _QualificationCase:
    label: str
    request: ExecutionJobRequest
    case: ExecutionRequest


@dataclass(frozen=True, slots=True)
class _QualificationManifest:
    case_paths: tuple[Path, ...]
    recovery_path: Path | None


@dataclass(frozen=True, slots=True)
class _ProtocolProbe:
    label: str
    method: str
    path: str
    body: bytes | None
    auth_token: str | None
    expected_status: int
    expected_reason: str
    declared_length: int | None = None


def _decode_protocol_failure(payload: bytes, *, limit: int) -> str:
    if len(payload) > limit:
        raise ExecutionProviderError(
            "TRANSPORT_RESPONSE_OVERSIZE", "protocol probe response exceeds the endpoint limit",
        )

    def pairs(items: list[tuple[str, object]]) -> dict[str, object]:
        result: dict[str, object] = {}
        for key, value in items:
            if key in result:
                raise ValueError("duplicate key")
            result[key] = value
        return result

    try:
        record = json.loads(payload.decode("ascii"), object_pairs_hook=pairs)
        canonical = json.dumps(
            record, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
            allow_nan=False,
        ).encode("ascii")
    except (UnicodeDecodeError, ValueError, TypeError) as error:
        raise ExecutionProviderError(
            "TRANSPORT_PROTOCOL", "protocol probe returned malformed JSON",
        ) from error
    if canonical != payload or not isinstance(record, dict) or set(record) != {"reason_code", "short_label"}:
        raise ExecutionProviderError(
            "TRANSPORT_PROTOCOL", "protocol probe returned a noncanonical failure envelope",
        )
    reason = record["reason_code"]
    label = record["short_label"]
    if not isinstance(reason, str) or not reason or not isinstance(label, str) or not label:
        raise ExecutionProviderError(
            "TRANSPORT_PROTOCOL", "protocol probe returned an invalid failure envelope",
        )
    return reason


def _send_protocol_probe(
    endpoint: str,
    probe: _ProtocolProbe,
    *,
    timeout: float,
    response_limit: int,
) -> tuple[int, str]:
    parsed = urlsplit(endpoint)
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.hostname
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
    ):
        raise ExecutionProviderError(
            "TRANSPORT_CONFIGURATION_INVALID",
            "qualification endpoint must be an explicit HTTP(S) URL without credentials or query",
        )
    connection_type = (
        http.client.HTTPSConnection if parsed.scheme == "https" else http.client.HTTPConnection
    )
    connection = connection_type(parsed.hostname, parsed.port, timeout=timeout)
    base_path = parsed.path.rstrip("/")
    path = f"{base_path}{probe.path}"
    headers = {"Accept": "application/json"}
    if probe.auth_token is not None:
        headers["Authorization"] = f"Bearer {probe.auth_token}"
    try:
        if probe.declared_length is None:
            if probe.body is not None:
                headers["Content-Type"] = "application/json"
            connection.request(probe.method, path, body=probe.body, headers=headers)
        else:
            connection.putrequest(probe.method, path)
            for name, value in headers.items():
                connection.putheader(name, value)
            connection.putheader("Content-Type", "application/json")
            connection.putheader("Content-Length", str(probe.declared_length))
            connection.endheaders()
        response = connection.getresponse()
        payload = response.read(response_limit + 1)
        status = response.status
    except (OSError, http.client.HTTPException) as error:
        raise ExecutionProviderError(
            "TRANSPORT_UNAVAILABLE", "protocol probe could not reach the endpoint",
        ) from error
    finally:
        connection.close()
    return status, _decode_protocol_failure(payload, limit=response_limit)


def _run_protocol_contract_probes(
    endpoint: str,
    auth_token: str | None,
    capabilities: ExecutionProviderCapabilities,
    *,
    timeout: float,
) -> dict[str, Any]:
    if not auth_token:
        raise ExecutionProviderError(
            "QUALIFICATION_AUTH_REQUIRED",
            "Android endpoint qualification requires an explicit authentication token",
        )
    request_limit = capabilities.limits.max_request_bytes
    if request_limit >= 16 * 1024 * 1024:
        raise ExecutionProviderError(
            "QUALIFICATION_LIMIT_UNSUPPORTED",
            "endpoint request limit is too large for the bounded oversize probe",
        )
    invalid_token = "armport-invalid-qualification-token"
    if invalid_token == auth_token:
        invalid_token += "-2"
    probes = (
        _ProtocolProbe(
            "authentication-missing", "GET", "/v1/capabilities", None, None,
            401, "TRANSPORT_AUTHENTICATION_FAILED",
        ),
        _ProtocolProbe(
            "authentication-invalid", "GET", "/v1/capabilities", None, invalid_token,
            401, "TRANSPORT_AUTHENTICATION_FAILED",
        ),
        _ProtocolProbe(
            "fixed-route-unknown", "GET", "/v1/qualification-probe", None, auth_token,
            404, "REQUEST_NOT_FOUND",
        ),
        _ProtocolProbe(
            "fixed-route-method", "POST", "/v1/capabilities", b"{}", auth_token,
            404, "REQUEST_NOT_FOUND",
        ),
        _ProtocolProbe(
            "fixed-job-route", "GET", "/v1/jobs/not-a-job", None, auth_token,
            404, "REQUEST_NOT_FOUND",
        ),
        _ProtocolProbe(
            "malformed-json", "POST", "/v1/jobs", b"{", auth_token,
            400, "PROTOCOL_MALFORMED_JSON",
        ),
        _ProtocolProbe(
            "noncanonical-json", "POST", "/v1/jobs", b"{ }", auth_token,
            400, "PROTOCOL_NONCANONICAL",
        ),
        _ProtocolProbe(
            "oversized-request", "POST", "/v1/jobs", None, auth_token,
            413, "TRANSPORT_REQUEST_OVERSIZE", declared_length=request_limit + 1,
        ),
    )
    results: list[dict[str, str]] = []
    for probe in probes:
        status, reason = _send_protocol_probe(
            endpoint,
            probe,
            timeout=timeout,
            response_limit=capabilities.limits.max_response_bytes,
        )
        if status != probe.expected_status or reason != probe.expected_reason:
            raise ExecutionProviderError(
                "QUALIFICATION_PROTOCOL_GATE",
                f"protocol probe {probe.label} returned HTTP {status} reason {reason}",
            )
        results.append({"label": probe.label, "reason_code": reason, "status": "passed"})
    return {"status": "passed", "probe_count": len(results), "probes": results}


class _TimedQualificationTransport:
    """Record bounded transport timings and enforce duplicate submission."""

    def __init__(self, inner: ConfiguredExecutionTransport) -> None:
        self.inner = inner
        self.transfer_seconds = 0.0
        self.execution_seconds = 0.0
        self.duplicate_checked = False
        self.job_id: str | None = None
        self.submitted_request: ExecutionJobRequest | None = None
        self.initial_state: str | None = None

    def capabilities(self) -> ExecutionProviderCapabilities:
        return self.inner.capabilities()

    def ensure_artifact(self, reference: ExecutionArtifactReference, content: bytes | None = None) -> dict[str, Any]:
        started = time.perf_counter()
        try:
            return self.inner.ensure_artifact(reference, content)
        finally:
            self.transfer_seconds += time.perf_counter() - started

    def submit(self, request: ExecutionJobRequest):
        started = time.perf_counter()
        first = self.inner.submit(request)
        duplicate = self.inner.submit(request)
        self.execution_seconds += time.perf_counter() - started
        self.duplicate_checked = self.duplicate_checked or duplicate.job_id == first.job_id
        if duplicate.job_id != first.job_id:
            raise ExecutionProviderError(
                "REQUEST_IDENTITY_CONFLICT",
                "duplicate submit created another job",
            )
        self.job_id = first.job_id
        self.submitted_request = request
        self.initial_state = first.lifecycle.state.value
        return first

    def status(self, job_or_request: str):
        started = time.perf_counter()
        try:
            return self.inner.status(job_or_request)
        finally:
            self.execution_seconds += time.perf_counter() - started

    def result(self, job_or_request: str):
        started = time.perf_counter()
        try:
            return self.inner.result(job_or_request)
        finally:
            self.execution_seconds += time.perf_counter() - started

    def cancel(self, job_or_request: str):
        started = time.perf_counter()
        try:
            return self.inner.cancel(job_or_request)
        finally:
            self.execution_seconds += time.perf_counter() - started

    def validate_terminal_contract(self) -> dict[str, Any]:
        if self.job_id is None or self.submitted_request is None:
            raise ExecutionProviderError(
                "QUALIFICATION_LIFECYCLE_GATE", "qualification job binding was not captured",
            )
        before = self.status(self.job_id)
        result_before = self.result(self.job_id)
        started = time.perf_counter()
        duplicate = self.inner.submit(self.submitted_request)
        self.execution_seconds += time.perf_counter() - started
        first_cancel = self.cancel(self.job_id)
        second_cancel = self.cancel(self.job_id)
        after = self.status(self.job_id)
        result_after = self.result(self.job_id)
        lifecycle_records = (before, duplicate.lifecycle, first_cancel, second_cancel, after)
        if duplicate.job_id != self.job_id or any(
            item.state is not ExecutionLifecycleState.COMPLETED
            or item.job_id != self.job_id
            or item.request_identity != self.submitted_request.request_identity
            for item in lifecycle_records
        ):
            raise ExecutionProviderError(
                "QUALIFICATION_LIFECYCLE_GATE",
                "completed job changed under duplicate submit, polling, or cancellation",
            )
        generations = {item.restart_generation for item in lifecycle_records}
        if len(generations) != 1 or result_before is None or result_after is None:
            raise ExecutionProviderError(
                "QUALIFICATION_LIFECYCLE_GATE",
                "completed lifecycle metadata or retained result is unstable",
            )
        if result_before.as_record() != result_after.as_record():
            raise ExecutionProviderError(
                "QUALIFICATION_LIFECYCLE_GATE", "completed result changed after terminal operations",
            )
        return {
            "status": "passed",
            "initial_state": self.initial_state,
            "restart_generation": before.restart_generation,
            "result_identity": stable_digest(result_before.as_record()),
            "duplicate_after_completion": True,
            "read_only_polling": True,
            "terminal_cancel_idempotent": True,
            "result_immutable": True,
        }


def _local_reference_boundary(request: ExecutionRequest) -> RuleVerificationBoundary:
    """Build a validation-only direct-rule reference around the frozen case."""

    return RuleVerificationBoundary(
        source_image=request.source_image,
        source_region=request.source_region,
        target=request.target,
        assembler_configuration=RuleAssemblerConfiguration(
            arguments=("armport-qualification-reference",),
            kind="qualification-reference",
            resolved_executable="armport-qualification-reference",
            target="qualification-reference",
            sysroot=None,
            version_label="qualification-reference-v1",
        ),
        packet_record=b"{}",
        plan_record=b"{}",
        result_record=b"{}",
        manifest_record=b"{}",
        object_report_record=b"{}",
    )


def _load_qualification_cases(
    paths: tuple[Path, ...],
    *,
    capabilities: ExecutionProviderCapabilities,
    side: str = "target",
) -> tuple[_QualificationCase, ...]:
    if not paths:
        raise ExecutionProviderError(
            "QUALIFICATION_CASES_EMPTY",
            "endpoint qualification needs at least one frozen case",
        )
    codec = DirectRuleExecutionCaseCodec()
    cases: list[_QualificationCase] = []
    for path in paths:
        request = ExecutionJobRequest.from_record(
            read_json(path),
            max_bytes=capabilities.limits.max_request_bytes,
        )
        if request.provider_profile != capabilities.provider_profile:
            raise ExecutionProviderError(
                "STALE_PROVIDER_PROFILE",
                "qualification case profile does not match the endpoint",
            )
        if request.side != side:
            raise ExecutionProviderError(
                "UNSUPPORTED_SIDE",
                f"the qualification case is not bound to the requested {side} endpoint",
            )
        case = codec.decode(request.case_envelope.case_payload)
        if case.source_executor_identity != DIRECT_RULE_SOURCE_EXECUTOR_VERSION:
            raise ExecutionProviderError(
                "STALE_EXECUTOR_BINDING",
                "qualification case is not bound to the independent local source reference",
            )
        side_capability = next(
            (item for item in capabilities.sides if item.side == side),
            None,
        )
        expected_identity = (
            case.source_executor_identity if side == "source"
            else case.target.executor_identity
        )
        if side == "target":
            capability_identity = None if side_capability is None else side_capability.executor_identity
        else:
            # Source cases are frozen against the independent local reference.
            # The endpoint identity is rebound after the capability snapshot is
            # loaded, immediately before submission.
            capability_identity = expected_identity
        if (
            side_capability is None
            or (side == "target" and capability_identity != expected_identity)
            or (side == "source" and expected_identity != DIRECT_RULE_SOURCE_EXECUTOR_VERSION)
        ):
            raise ExecutionProviderError(
                "STALE_EXECUTOR_BINDING",
                "qualification case is not bound to the required executor",
            )
        cases.append(_QualificationCase(path.stem, request, case))
    labels = [item.label for item in cases]
    if len(labels) != len(set(labels)):
        raise ExecutionProviderError(
            "QUALIFICATION_CASE_INVALID",
            "qualification case labels must be unique",
        )
    identities = [item.request.request_identity for item in cases]
    if len(identities) != len(set(identities)):
        raise ExecutionProviderError(
            "QUALIFICATION_CASE_INVALID",
            "qualification requests must have unique identities",
        )
    return tuple(cases)


def _qualification_manifest_paths(
    path: Path,
    *,
    capabilities: ExecutionProviderCapabilities,
    side: str,
) -> _QualificationManifest:
    record = read_json(path)
    common = {
        "schema", "schema_version", "provider_profile", "provider_identity",
        "capability_identity", "qualification_side", "cases",
    }
    if not isinstance(record, dict) or record.get("schema_version") not in {1, 2}:
        raise ExecutionProviderError(
            "QUALIFICATION_CASE_INVALID", "qualification manifest fields are invalid",
        )
    expected = common if record["schema_version"] == 1 else common | {"recovery_case"}
    if set(record) != expected:
        raise ExecutionProviderError(
            "QUALIFICATION_CASE_INVALID", "qualification manifest fields are invalid",
        )
    if (
        record["schema"] != "armport_android_fixture_qualification_cases"
        or record["provider_profile"] != capabilities.provider_profile
        or record["provider_identity"] != capabilities.provider_identity
        or record["capability_identity"] != capabilities.capability_identity
        or record["qualification_side"] != side
    ):
        raise ExecutionProviderError(
            "CAPABILITY_CHANGED", "qualification manifest is stale or bound to another side",
        )
    names = record["cases"]
    if (
        not isinstance(names, list)
        or not names
        or len(names) > 64
        or any(not isinstance(name, str) or not name or len(name) > 128 for name in names)
        or len(names) != len(set(names))
    ):
        raise ExecutionProviderError(
            "QUALIFICATION_CASE_INVALID", "qualification manifest case list is invalid",
        )
    root = path.parent.resolve()
    def direct_file(name: object) -> Path:
        if not isinstance(name, str) or not name or len(name) > 128:
            raise ExecutionProviderError(
                "QUALIFICATION_CASE_INVALID", "qualification case name is invalid",
            )
        candidate = (root / name).resolve()
        if candidate.parent != root or not candidate.is_file():
            raise ExecutionProviderError(
                "QUALIFICATION_CASE_INVALID", "qualification case path escapes its manifest directory",
            )
        return candidate

    paths = tuple(direct_file(name) for name in names)
    recovery_path = None
    if record["schema_version"] == 2:
        recovery_path = direct_file(record["recovery_case"])
        if recovery_path in paths:
            raise ExecutionProviderError(
                "QUALIFICATION_CASE_INVALID", "recovery case must have a distinct request file",
            )
    return _QualificationManifest(paths, recovery_path)


def _preflight_local_source_cases(
    cases: tuple[_QualificationCase, ...],
) -> dict[str, object]:
    """Validate the entire independent cohort before any endpoint job runs."""

    validator = BoundaryObservationValidator()
    for item in cases:
        boundary = _local_reference_boundary(item.case)
        observation = DirectRuleObservationConverter(
            boundary,
            source_executor_identity=DIRECT_RULE_SOURCE_EXECUTOR_VERSION,
            target_executor_identity=item.case.target.executor_identity,
        ).convert_observation(
            DirectRuleExecutors(boundary).execute_source(item.case),
            request=item.case,
            side="source",
        )
        validator.validate_observation(observation, request=item.case, side="source")
    return {
        "status": "READY",
        "label": "direct-rule-unicorn-arm-source-v1",
        "engine": "direct-rule-unicorn-pair-v1",
        "case_count": len(cases),
    }


def _corrupted_artifact_check(
    client: ConfiguredExecutionTransport,
    cases: tuple[_QualificationCase, ...],
    *,
    side: str,
) -> str:
    reference = (
        cases[0].request.case_envelope.source_artifact
        if side == "source"
        else cases[0].request.case_envelope.target_artifact
    )
    if reference.content is None or not reference.content:
        raise ExecutionProviderError(
            "QUALIFICATION_ARTIFACT_UNAVAILABLE",
            "qualification artifact has no bounded bytes",
        )
    corrupted = bytearray(reference.content)
    corrupted[0] ^= 0x01
    client.ensure_artifact(reference, reference.content)
    try:
        client.ensure_artifact(reference, bytes(corrupted))
    except ExecutionProviderError as error:
        if error.reason_code != "ARTIFACT_IDENTITY_CONFLICT":
            raise
        return "passed"
    raise ExecutionProviderError(
        "QUALIFICATION_BINDING_GATE",
        "endpoint accepted a corrupted artifact binding",
    )


def _run_qualification_case(
    client: ConfiguredExecutionTransport,
    capabilities: ExecutionProviderCapabilities,
    item: _QualificationCase,
    *,
    side: str,
    timeout: float,
    poll: float,
) -> tuple[dict[str, Any], VerificationCaseResult]:
    timed = _TimedQualificationTransport(client)
    remote = RemoteExecutionExecutor(
        transport=timed,
        capabilities=capabilities,
        profile=capabilities.provider_profile,
        timeout_seconds=timeout,
        poll_seconds=poll,
    )
    boundary = _local_reference_boundary(item.case)
    local = DirectRuleExecutors(boundary)
    side_capability = next(item for item in capabilities.sides if item.side == side)
    if side == "target":
        converter = DirectRuleObservationConverter(
            boundary,
            source_executor_identity=DIRECT_RULE_SOURCE_EXECUTOR_VERSION,
            target_executor_identity=side_capability.executor_identity,
        )
        result = execute_verification_case(
            item.case,
            source_executor=local,
            target_executor=remote,
            observation_converter=converter,
            observation_validator=BoundaryObservationValidator(),
        )
    else:
        selection = ExecutionProviderSelection(
            policy=ExecutionProviderPolicy.REQUIRED,
            side="source",
            provider_profile=capabilities.provider_profile,
            provider_identity=capabilities.provider_identity,
            capability_identity=capabilities.capability_identity,
            source_executor_identity=side_capability.executor_identity,
            target_executor_identity=item.case.target.executor_identity,
            attempts=(ExecutionProviderAttempt(
                capabilities.provider_profile,
                "selected",
            ),),
        )
        endpoint_case = freeze_execution_request_provider_bindings(
            item.case,
            source_selection=selection,
        )
        local_converter = DirectRuleObservationConverter(
            boundary,
            source_executor_identity=DIRECT_RULE_SOURCE_EXECUTOR_VERSION,
            target_executor_identity=item.case.target.executor_identity,
        )
        remote_converter = DirectRuleObservationConverter(
            boundary,
            source_executor_identity=side_capability.executor_identity,
            target_executor_identity=item.case.target.executor_identity,
        )
        validator = BoundaryObservationValidator()
        local_observation = local_converter.convert_observation(
            local.execute_source(item.case), request=item.case, side="source"
        )
        validator.validate_observation(local_observation, request=item.case, side="source")
        remote_observation = remote_converter.convert_observation(
            remote.execute_source(endpoint_case), request=endpoint_case, side="source"
        )
        validator.validate_observation(remote_observation, request=endpoint_case, side="source")
        mismatches: list[BoundaryMismatch] = []
        if local_observation.exit_id != remote_observation.exit_id:
            mismatches.append(BoundaryMismatch(
                "BOUNDARY_EXIT_MISMATCH", "exit_id",
                local_observation.exit_id, remote_observation.exit_id,
            ))
        if local_observation.memory_effects != remote_observation.memory_effects:
            mismatches.append(BoundaryMismatch(
                "BOUNDARY_MEMORY_EFFECT_MISMATCH", "memory_effects",
                local_observation.memory_effects, remote_observation.memory_effects,
            ))
        if local_observation.runtime_effects != remote_observation.runtime_effects:
            mismatches.append(BoundaryMismatch(
                "BOUNDARY_RUNTIME_EFFECT_MISMATCH", "runtime_effects",
                local_observation.runtime_effects, remote_observation.runtime_effects,
            ))
        mismatches.extend(compare_projected_states(
            local_observation.projected_state,
            remote_observation.projected_state,
            declaration=item.case.target.state_projection,
        ))
        result = VerificationCaseResult(
            local_observation,
            remote_observation,
            tuple(mismatches),
        )
    terminal_contract = timed.validate_terminal_contract()
    report = {
        "label": item.label,
        "side": side,
        "status": "matched" if result.passed else "disagreement",
        "terminal_outcome": "completed",
        "job_id": timed.job_id,
        "transfer_time_ms": round(timed.transfer_seconds * 1000, 3),
        "execution_time_ms": round(timed.execution_seconds * 1000, 3),
        "duplicate_submission": timed.duplicate_checked,
        "terminal_contract": terminal_contract,
    }
    return report, result


def _endpoint_bound_request(
    item: _QualificationCase,
    capabilities: ExecutionProviderCapabilities,
    *,
    side: str,
) -> ExecutionJobRequest:
    case = item.case
    if side == "source":
        source_capability = next(capability for capability in capabilities.sides if capability.side == side)
        selection = ExecutionProviderSelection(
            policy=ExecutionProviderPolicy.REQUIRED,
            side="source",
            provider_profile=capabilities.provider_profile,
            provider_identity=capabilities.provider_identity,
            capability_identity=capabilities.capability_identity,
            source_executor_identity=source_capability.executor_identity,
            target_executor_identity=case.target.executor_identity,
            attempts=(ExecutionProviderAttempt(capabilities.provider_profile, "selected"),),
        )
        case = freeze_execution_request_provider_bindings(case, source_selection=selection)
    return execution_job_request_from_case(
        case,
        provider_profile=capabilities.provider_profile,
        capabilities=capabilities,
        side=side,
        codec=DirectRuleExecutionCaseCodec(),
        limits=capabilities.limits,
    )


def _qualification_report(
    capabilities: ExecutionProviderCapabilities,
    case_reports: tuple[dict[str, Any], ...],
    disagreement: ExecutionDisagreementReport,
    *,
    side: str,
    artifact_binding: str,
    local_reference: dict[str, object],
    protocol_contract: dict[str, Any],
) -> dict[str, Any]:
    lifecycle_passed = all(
        item.get("terminal_contract", {}).get("status") == "passed"
        for item in case_reports
    )
    status = "QUALIFIED" if (
        disagreement.matched
        and artifact_binding == "passed"
        and lifecycle_passed
        and protocol_contract.get("status") in {"passed", "not_requested"}
    ) else "UNVERIFIED"
    tested_capability = next(item for item in capabilities.sides if item.side == side)
    return {
        "schema": "armport_execution_endpoint_qualification",
        "schema_version": 2,
        "status": status,
        "provider_profile": capabilities.provider_profile,
        "provider_identity": capabilities.provider_identity,
        "capability_identity": capabilities.capability_identity,
        "actual_engine": {
            "name": capabilities.engine_name,
            "version": capabilities.engine_version,
            "build": capabilities.engine_build,
            "runner_version": capabilities.runner_version,
            "operating_system": capabilities.operating_system,
            "host_architecture": capabilities.host_architecture,
        },
        "tested_sides": [side],
        "tested_side_capability": tested_capability.as_record(),
        "tested_observations": next(
            capability.observations.as_record()
            for capability in capabilities.sides
            if capability.side == side
        ),
        "limits": capabilities.limits.as_record(),
        "local_reference": local_reference,
        "qualification_side": side,
        "artifact_binding_check": artifact_binding,
        "protocol_contract": protocol_contract,
        "lifecycle_contract": {
            "status": "passed" if lifecycle_passed else "failed",
            "completed_jobs_checked": len(case_reports),
        },
        "job_sequence": {
            "status": "passed",
            "unique_job_count": len(case_reports),
        },
        "case_count": len(case_reports),
        "cases": list(case_reports),
        "disagreement": disagreement.as_record(),
    }


def _run_restart_recovery_check(
    client: ConfiguredExecutionTransport,
    capabilities: ExecutionProviderCapabilities,
    cases: tuple[_QualificationCase, ...],
    recovery: _QualificationCase,
    prior_report_path: Path,
    *,
    side: str,
    timeout: float,
    poll: float,
) -> dict[str, Any]:
    prior = read_json(prior_report_path)
    if (
        not isinstance(prior, dict)
        or prior.get("schema") != "armport_execution_endpoint_qualification"
        or prior.get("schema_version") != 2
        or prior.get("status") != "QUALIFIED"
        or prior.get("provider_profile") != capabilities.provider_profile
        or prior.get("provider_identity") != capabilities.provider_identity
        or prior.get("capability_identity") != capabilities.capability_identity
        or prior.get("qualification_side") != side
    ):
        raise ExecutionProviderError(
            "QUALIFICATION_RECOVERY_GATE",
            "prior qualification report is not bound to the current endpoint",
        )
    prior_cases = prior.get("cases")
    if not isinstance(prior_cases, list) or len(prior_cases) != len(cases):
        raise ExecutionProviderError(
            "QUALIFICATION_RECOVERY_GATE", "prior qualification case set is incomplete",
        )
    by_label = {
        item.get("label"): item for item in prior_cases
        if isinstance(item, dict) and isinstance(item.get("label"), str)
    }
    if set(by_label) != {item.label for item in cases}:
        raise ExecutionProviderError(
            "QUALIFICATION_RECOVERY_GATE", "prior qualification labels do not match the manifest",
        )

    recovered: list[dict[str, Any]] = []
    prior_generations: list[int] = []
    prior_job_ids: set[str] = set()
    for item in cases:
        previous = by_label[item.label]
        job_id = previous.get("job_id")
        terminal = previous.get("terminal_contract")
        generation = terminal.get("restart_generation") if isinstance(terminal, dict) else None
        result_identity = terminal.get("result_identity") if isinstance(terminal, dict) else None
        if (
            not isinstance(job_id, str)
            or type(generation) is not int or generation < 0
            or not isinstance(result_identity, str) or len(result_identity) != 64
        ):
            raise ExecutionProviderError(
                "QUALIFICATION_RECOVERY_GATE", "prior job or result binding is incomplete",
            )
        endpoint_request = _endpoint_bound_request(item, capabilities, side=side)
        lifecycle = client.status(job_id)
        result = client.result(job_id)
        duplicate = client.submit(endpoint_request)
        if (
            lifecycle.state is not ExecutionLifecycleState.COMPLETED
            or lifecycle.job_id != job_id
            or lifecycle.request_identity != endpoint_request.request_identity
            or duplicate.job_id != job_id
            or duplicate.lifecycle.state is not ExecutionLifecycleState.COMPLETED
            or duplicate.lifecycle.request_identity != endpoint_request.request_identity
            or result is None
        ):
            raise ExecutionProviderError(
                "QUALIFICATION_RECOVERY_GATE",
                f"completed job {item.label} did not recover unchanged",
            )
        validate_job_result_binding(
            endpoint_request,
            result,
            job_id=job_id,
            max_response_bytes=capabilities.limits.max_response_bytes,
            capabilities=capabilities,
        )
        if stable_digest(result.as_record()) != result_identity:
            raise ExecutionProviderError(
                "QUALIFICATION_RECOVERY_GATE",
                f"completed result {item.label} changed after restart",
            )
        prior_generations.append(generation)
        prior_job_ids.add(job_id)
        recovered.append({
            "label": item.label,
            "job_id": job_id,
            "status": "recovered",
            "restart_generation": lifecycle.restart_generation,
        })

    recovery_report, recovery_result = _run_qualification_case(
        client,
        capabilities,
        recovery,
        side=side,
        timeout=timeout,
        poll=poll,
    )
    recovery_generation = recovery_report["terminal_contract"]["restart_generation"]
    if (
        not recovery_result.passed
        or recovery_report["terminal_contract"]["initial_state"] != ExecutionLifecycleState.QUEUED.value
        or recovery_report["job_id"] in prior_job_ids
        or type(recovery_generation) is not int
        or recovery_generation <= max(prior_generations)
    ):
        raise ExecutionProviderError(
            "QUALIFICATION_RECOVERY_GATE",
            "post-restart sentinel did not prove a newer durable worker generation",
        )
    return {
        "schema": "armport_execution_endpoint_recovery",
        "schema_version": 1,
        "status": "PASSED",
        "provider_profile": capabilities.provider_profile,
        "provider_identity": capabilities.provider_identity,
        "capability_identity": capabilities.capability_identity,
        "qualification_side": side,
        "recovered_case_count": len(recovered),
        "recovered_cases": recovered,
        "post_restart_sentinel": recovery_report,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--endpoint", required=True, help="explicit HTTP(S) worker endpoint")
    parser.add_argument("--profile", required=True)
    parser.add_argument("--auth-token-env", default=None)
    parser.add_argument("--request", type=Path)
    parser.add_argument(
        "--qualification-request",
        action="append",
        type=Path,
        dest="qualification_requests",
        help="repeat for a frozen direct-rule case to qualify the selected endpoint side",
    )
    parser.add_argument(
        "--qualification-manifest",
        type=Path,
        help="endpoint-bound manifest produced by armport_android_fixture_cases.py",
    )
    parser.add_argument(
        "--recovery-report",
        type=Path,
        help="after a real worker restart, verify durable jobs and run the reserved sentinel",
    )
    parser.add_argument(
        "--qualification-side", "--side", "--source-mode",
        dest="qualification_side", nargs="?", const="source",
        choices=("source", "target"), default="target",
        help="endpoint side to qualify; --source-mode selects source",
    )
    parser.add_argument("--output", type=Path, help="write the bounded qualification report")
    parser.add_argument("--timeout", type=float, default=15.0)
    parser.add_argument("--poll", type=float, default=0.05)
    args = parser.parse_args(argv)
    if args.timeout <= 0 or args.poll <= 0:
        parser.error("timeout and poll must be positive")
    if args.recovery_report is not None and args.qualification_manifest is None:
        parser.error("--recovery-report requires --qualification-manifest")

    token = os.environ.get(args.auth_token_env) if args.auth_token_env else None
    client = ConfiguredExecutionTransport(
        args.endpoint,
        profile=args.profile,
        auth_token=token,
    )
    try:
        capabilities = client.capabilities()
        print(
            "capabilities=OK "
            f"provider={capabilities.provider_identity} "
            f"engine={capabilities.engine_name} "
            f"sides={','.join(sorted(item.side for item in capabilities.sides))}"
        )
        qualification_paths = tuple(args.qualification_requests or ())
        selected_inputs = sum((args.request is not None, bool(qualification_paths), args.qualification_manifest is not None))
        if selected_inputs > 1:
            parser.error("--request, --qualification-request, and --qualification-manifest cannot be combined")
        manifest: _QualificationManifest | None = None
        if args.qualification_manifest is not None:
            manifest = _qualification_manifest_paths(
                args.qualification_manifest,
                capabilities=capabilities,
                side=args.qualification_side,
            )
            qualification_paths = manifest.case_paths
        if qualification_paths:
            frozen_cases = _load_qualification_cases(
                qualification_paths,
                capabilities=capabilities,
                side=args.qualification_side,
            )
            if args.recovery_report is not None:
                if manifest is None or manifest.recovery_path is None:
                    raise ExecutionProviderError(
                        "QUALIFICATION_RECOVERY_GATE",
                        "qualification manifest has no reserved post-restart case",
                    )
                recovery_case = _load_qualification_cases(
                    (manifest.recovery_path,),
                    capabilities=capabilities,
                    side=args.qualification_side,
                )[0]
                _preflight_local_source_cases((*frozen_cases, recovery_case))
                recovery_report = _run_restart_recovery_check(
                    client,
                    capabilities,
                    frozen_cases,
                    recovery_case,
                    args.recovery_report,
                    side=args.qualification_side,
                    timeout=args.timeout,
                    poll=args.poll,
                )
                if args.output is not None:
                    write_json(args.output, recovery_report)
                print(
                    "recovery=PASSED "
                    f"recovered={recovery_report['recovered_case_count']} sentinel=matched"
                )
                return 0
            local_reference = _preflight_local_source_cases(frozen_cases)
            protocol_contract: dict[str, Any] = {
                "status": "not_requested", "probe_count": 0, "probes": [],
            }
            if args.qualification_manifest is not None:
                protocol_contract = _run_protocol_contract_probes(
                    args.endpoint,
                    token,
                    capabilities,
                    timeout=min(args.timeout, 10.0),
                )
            artifact_binding = _corrupted_artifact_check(
                client, frozen_cases, side=args.qualification_side
            )
            case_reports: list[dict[str, Any]] = []
            case_results: list[tuple[str, VerificationCaseResult]] = []
            for item in frozen_cases:
                case_report, case_result = _run_qualification_case(
                    client,
                    capabilities,
                    item,
                    side=args.qualification_side,
                    timeout=args.timeout,
                    poll=args.poll,
                )
                case_reports.append(case_report)
                case_results.append((item.label, case_result))
            job_ids = [item["job_id"] for item in case_reports]
            if any(not isinstance(job_id, str) or not job_id for job_id in job_ids) or len(job_ids) != len(set(job_ids)):
                raise ExecutionProviderError(
                    "QUALIFICATION_BINDING_GATE", "qualification cases did not receive unique endpoint jobs",
                )
            disagreement = analyze_execution_disagreements(case_results)
            report = _qualification_report(
                capabilities,
                tuple(case_reports),
                disagreement,
                side=args.qualification_side,
                artifact_binding=artifact_binding,
                local_reference=local_reference,
                protocol_contract=protocol_contract,
            )
            if args.output is not None:
                write_json(args.output, report)
            print(
                f"qualification={report['status']} "
                f"cases={report['case_count']} "
                f"disagreements={disagreement.disagreement_case_count}"
            )
            print(f"disagreement={format_execution_disagreement(disagreement)}")
            return 0 if report["status"] == "QUALIFIED" else 3
        if args.request is None:
            return 0
        request = ExecutionJobRequest.from_record(
            read_json(args.request),
            max_bytes=capabilities.limits.max_request_bytes,
        )
        if request.provider_profile != args.profile:
            raise ExecutionProviderError("STALE_PROVIDER_PROFILE", "request profile does not match the check profile")
        for reference in (
            request.case_envelope.source_artifact,
            request.case_envelope.target_artifact,
        ):
            if reference.content is not None:
                client.ensure_artifact(reference, reference.content)
        submission = client.submit(request)
        duplicate = client.submit(request)
        if duplicate.job_id != submission.job_id:
            raise ExecutionProviderError("REQUEST_IDENTITY_CONFLICT", "duplicate submit created another job")
        deadline = time.monotonic() + args.timeout
        lifecycle = submission.lifecycle
        while lifecycle.state not in {ExecutionLifecycleState.COMPLETED, ExecutionLifecycleState.FAILED, ExecutionLifecycleState.CANCELLED}:
            if time.monotonic() >= deadline:
                client.cancel(submission.job_id)
                raise ExecutionProviderError("EXECUTION_TIMEOUT", "endpoint check timed out")
            time.sleep(args.poll)
            lifecycle = client.status(submission.job_id)
        if lifecycle.state is not ExecutionLifecycleState.COMPLETED:
            print(f"job=FAILED state={lifecycle.state.value} reason={lifecycle.reason_code or 'none'}")
            return 2
        result = client.result(submission.job_id)
        if result is None:
            raise ExecutionProviderError("PROTOCOL_RESULT_INCOMPLETE", "completed endpoint job has no result")
        validate_job_result_binding(
            request,
            result,
            job_id=submission.job_id,
            max_response_bytes=capabilities.limits.max_response_bytes,
            capabilities=capabilities,
        )
        print(f"job=OK state={lifecycle.state.value} outcome={result.terminal_outcome}")
        return 0
    except ExecutionProviderError as error:
        print(f"check=FAILED reason={error.reason_code} label={error.short_label}")
        return 2
    except OSError:
        print("check=FAILED reason=TRANSPORT_UNAVAILABLE label=endpoint connection failed")
        return 2
    except VerificationBoundaryError as error:
        print(f"check=FAILED reason={error.code} label={error.label}")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

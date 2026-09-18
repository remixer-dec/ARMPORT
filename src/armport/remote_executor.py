"""Bounded transport and in-process worker for optional execution jobs.

The worker and HTTP adapter share the records in :mod:`execution_provider`.
The transport only moves canonical bytes; it never interprets observations or
turns a completed response into evidence.
"""

from __future__ import annotations

import threading
import time
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass, replace
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Protocol
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit
from urllib.request import Request, urlopen

from .execution_provider import (
    DirectRuleExecutionCaseCodec,
    DirectRuleRawObservationCodec,
    ExecutionArtifactReference,
    ExecutionCaseCodec,
    ExecutionJobRequest,
    ExecutionJobResult,
    ExecutionLifecycleRecord,
    ExecutionLifecycleEvent,
    ExecutionLifecycleState,
    ExecutionProviderCapabilities,
    ExecutionProviderError,
    ExecutionResourceLimits,
    ExecutionSubmission,
    execution_job_request_from_case,
    _canonical_json,
    _decode_canonical_record,
    validate_job_result_binding,
    transition_execution_lifecycle,
)


class ExecutionTransport(Protocol):
    """The fixed six-operation transport-neutral interface."""

    def capabilities(self) -> ExecutionProviderCapabilities: ...

    def ensure_artifact(
        self, reference: ExecutionArtifactReference, content: bytes | None = None
    ) -> dict[str, Any]: ...

    def submit(self, request: ExecutionJobRequest) -> ExecutionSubmission: ...

    def status(self, job_or_request: str) -> ExecutionLifecycleRecord: ...

    def result(self, job_or_request: str) -> ExecutionJobResult | None: ...

    def cancel(self, job_or_request: str) -> ExecutionLifecycleRecord: ...


def wait_for_execution_result(
    transport: ExecutionTransport,
    job_or_request: str,
    *,
    timeout_seconds: float,
    poll_seconds: float = 0.05,
) -> ExecutionJobResult:
    """Poll one frozen job and cancel once on deadline.

    The caller receives a terminal result only after the worker reports a
    completed envelope.  A client-side timeout never relabels a nonterminal
    job as cancelled without a worker lifecycle response.
    """

    if timeout_seconds <= 0 or poll_seconds <= 0:
        raise ValueError("execution timeout and poll interval must be positive")
    deadline = time.monotonic() + timeout_seconds
    cancel_attempted = False
    while True:
        lifecycle = transport.status(job_or_request)
        if lifecycle.state is ExecutionLifecycleState.COMPLETED:
            result = transport.result(job_or_request)
            if result is None:
                raise ExecutionProviderError("PROTOCOL_RESULT_INCOMPLETE", "completed job has no result")
            return result
        if lifecycle.state in {ExecutionLifecycleState.FAILED, ExecutionLifecycleState.CANCELLED}:
            raise ExecutionProviderError(
                lifecycle.reason_code or "PROVIDER_FAILED",
                lifecycle.short_label or "provider did not complete the job",
            )
        if time.monotonic() >= deadline:
            if not cancel_attempted:
                cancel_attempted = True
                terminal = transport.cancel(job_or_request)
                if terminal.state in {ExecutionLifecycleState.CANCELLED, ExecutionLifecycleState.FAILED}:
                    raise ExecutionProviderError("EXECUTION_TIMEOUT", "execution deadline expired")
            raise ExecutionProviderError("EXECUTION_TIMEOUT", "execution deadline expired before terminal cancellation")
        time.sleep(min(poll_seconds, max(0.001, deadline - time.monotonic())))


class RemoteExecutionExecutor:
    """Thin SourceExecutor/TargetExecutor adapter over the fixed transport.

    The returned value is the provider's decoded raw observation.  The caller
    must still use the existing provider converter and boundary validator.
    """

    def __init__(
        self,
        *,
        transport: ExecutionTransport,
        capabilities: ExecutionProviderCapabilities,
        profile: str,
        codec: ExecutionCaseCodec | None = None,
        limits: ExecutionResourceLimits | None = None,
        observation_codec: DirectRuleRawObservationCodec | None = None,
        timeout_seconds: float = 30.0,
        poll_seconds: float = 0.05,
    ) -> None:
        if profile != capabilities.provider_profile:
            raise ExecutionProviderError(
                "STALE_PROVIDER_PROFILE",
                "executor profile does not match the frozen capability snapshot",
            )
        self.transport = transport
        self.capabilities_snapshot = capabilities
        self.profile = profile
        self.codec = codec or DirectRuleExecutionCaseCodec()
        self.limits = limits or capabilities.limits
        self.observation_codec = observation_codec or DirectRuleRawObservationCodec()
        self.timeout_seconds = timeout_seconds
        self.poll_seconds = poll_seconds

    def execute_source(self, request: Any) -> object:
        return self._execute(request, "source")

    def execute_target(self, request: Any) -> object:
        return self._execute(request, "target")

    def _execute(self, request: Any, side: str) -> object:
        side_capability = next(
            (item for item in self.capabilities_snapshot.sides if item.side == side),
            None,
        )
        expected_executor = (
            request.source_executor_identity
            if side == "source"
            else request.target.executor_identity
        )
        if side_capability is None or side_capability.executor_identity != expected_executor:
            raise ExecutionProviderError(
                "OBSERVATION_WRONG_BINDING",
                "request executor does not match the frozen provider selection",
            )
        job = execution_job_request_from_case(
            request,
            provider_profile=self.profile,
            capabilities=self.capabilities_snapshot,
            side=side,  # type: ignore[arg-type]
            codec=self.codec,
            limits=self.limits,
        )
        for reference in (
            job.case_envelope.source_artifact,
            job.case_envelope.target_artifact,
        ):
            self.transport.ensure_artifact(reference, reference.content)
        submission = self.transport.submit(job)
        result = wait_for_execution_result(
            self.transport,
            submission.job_id,
            timeout_seconds=self.timeout_seconds,
            poll_seconds=self.poll_seconds,
        )
        validate_job_result_binding(
            job,
            result,
            job_id=submission.job_id,
            max_response_bytes=min(self.limits.max_response_bytes, self.capabilities_snapshot.limits.max_response_bytes),
            capabilities=self.capabilities_snapshot,
        )
        if result.terminal_outcome not in {"returned", "guest_fault"}:
            raise ExecutionProviderError("PROVIDER_FAILED", "provider returned a non-execution outcome")
        return self.observation_codec.decode(result.raw_observation)


class ExecutionWorkerHandler(Protocol):
    def __call__(self, request: ExecutionJobRequest, case: object) -> ExecutionJobResult: ...


@dataclass(frozen=True, slots=True)
class FakeExecutionBehavior:
    """Bounded worker test hook; it cannot manufacture a successful result."""

    running_polls: int = 0
    failure_reason: tuple[str, str] | None = None
    restart_generation: int = 0

    def __post_init__(self) -> None:
        if type(self.running_polls) is not int or self.running_polls < 0:
            raise ExecutionProviderError("WORKER_BEHAVIOR_INVALID", "running poll count is invalid")
        if self.failure_reason is not None:
            code, label = self.failure_reason
            if not isinstance(code, str) or not isinstance(label, str) or not code or not label:
                raise ExecutionProviderError("WORKER_BEHAVIOR_INVALID", "failure reason is invalid")


@dataclass(slots=True)
class _StoredJob:
    request: ExecutionJobRequest
    canonical_request: bytes
    job_id: str
    state: ExecutionLifecycleState
    behavior: FakeExecutionBehavior
    remaining_running_polls: int
    result_value: ExecutionJobResult | None = None
    reason_code: str | None = None
    short_label: str | None = None
    rejected_result_bytes: bytes | None = None
    restart_generation: int = 0
    retained_until_monotonic: float = 0.0


class FakeExecutionWorker:
    """A bounded request-indexed worker used before any real transport.

    It reconstructs the case through the selected codec supplied by the
    handler, enforces duplicate semantics and lifecycle transitions, and
    retains rejected response bytes only as bounded diagnostics.
    """

    def __init__(
        self,
        *,
        capabilities: ExecutionProviderCapabilities,
        codec: ExecutionCaseCodec | None = None,
        handler: ExecutionWorkerHandler,
        behavior_factory: Callable[[ExecutionJobRequest], FakeExecutionBehavior] | None = None,
        max_retained_jobs: int = 128,
        max_retained_artifacts: int | None = None,
        allow_network_access: bool = False,
        clock: Callable[[], float] | None = None,
    ) -> None:
        if type(max_retained_jobs) is not int or max_retained_jobs <= 0:
            raise ValueError("max_retained_jobs must be positive")
        if max_retained_artifacts is None:
            max_retained_artifacts = max_retained_jobs * 2
        if type(max_retained_artifacts) is not int or max_retained_artifacts <= 0:
            raise ValueError("max_retained_artifacts must be positive")
        if type(allow_network_access) is not bool:
            raise ValueError("allow_network_access must be boolean")
        if clock is not None and not callable(clock):
            raise ValueError("clock must be callable")
        self._capabilities = capabilities
        self._codec = codec or DirectRuleExecutionCaseCodec()
        self._handler = handler
        self._behavior_factory = behavior_factory or (lambda _request: FakeExecutionBehavior())
        self._max_retained_jobs = max_retained_jobs
        self._max_retained_artifacts = max_retained_artifacts
        self._allow_network_access = allow_network_access
        self._clock = clock or time.monotonic
        self._jobs: OrderedDict[str, _StoredJob] = OrderedDict()
        self._job_by_request: dict[str, str] = {}
        self._expired_requests: set[str] = set()
        self._artifacts: dict[tuple[str, str], bytes] = {}
        self._next_job_number = 1
        self._restart_generation = 0
        self._lock = threading.RLock()

    def capabilities(self) -> ExecutionProviderCapabilities:
        return self._capabilities

    def ensure_artifact(
        self, reference: ExecutionArtifactReference, content: bytes | None = None
    ) -> dict[str, Any]:
        with self._lock:
            if reference.size_bytes > self._capabilities.limits.max_artifact_bytes:
                raise ExecutionProviderError("TRANSPORT_ARTIFACT_OVERSIZE", "artifact exceeds the provider limit")
            supplied = reference.content if content is None else content
            if supplied is not None:
                if not isinstance(supplied, bytes) or len(supplied) != reference.size_bytes:
                    raise ExecutionProviderError("ARTIFACT_OVERSIZE", "artifact bytes do not match the frozen size")
            key = (reference.kind, reference.identity)
            present = self._artifacts.get(key)
            if present is None and supplied is None:
                raise ExecutionProviderError("ARTIFACT_BYTES_REQUIRED", "immutable artifact is not present")
            if present is not None and supplied is not None and present != supplied:
                raise ExecutionProviderError("ARTIFACT_IDENTITY_CONFLICT", "artifact identity has different bytes")
            if present is None and supplied is not None:
                if len(self._artifacts) >= self._max_retained_artifacts:
                    raise ExecutionProviderError(
                        "ARTIFACT_RETENTION_LIMIT",
                        "worker artifact retention capacity is full",
                    )
                self._artifacts[key] = supplied
            return {"status": "present", "kind": reference.kind, "identity": reference.identity}

    def submit(self, request: ExecutionJobRequest) -> ExecutionSubmission:
        with self._lock:
            return self._submit_locked(request, request.canonical_bytes())

    def submit_record(self, value: dict[str, Any] | bytes) -> ExecutionSubmission:
        """Accept a wire record so identity conflicts can be tested before decoding."""

        if isinstance(value, bytes):
            record = _decode_canonical_record(
                value,
                label="job request",
                limit=self._capabilities.limits.max_request_bytes,
            )
            canonical = value
        else:
            try:
                canonical = _canonical_json(value)
            except ExecutionProviderError:
                raise
            record = value
        if len(canonical) > self._capabilities.limits.max_request_bytes:
            raise ExecutionProviderError("TRANSPORT_REQUEST_OVERSIZE", "request exceeds the provider limit")
        request_identity = record.get("request_identity") if isinstance(record, dict) else None
        if not isinstance(request_identity, str) or not request_identity:
            raise ExecutionProviderError("PROTOCOL_REQUEST_INVALID", "request identity is missing")
        with self._lock:
            self._expire_due_jobs_locked()
            existing_id = self._job_by_request.get(request_identity)
            if existing_id is not None:
                existing = self._jobs.get(existing_id)
                if existing is not None and existing.canonical_request != canonical:
                    raise ExecutionProviderError("REQUEST_IDENTITY_CONFLICT", "request identity has different content")
                if existing is not None:
                    return self._submission(existing)
                raise ExecutionProviderError("REQUEST_RETENTION_EXPIRED", "request retention has expired")
            request = ExecutionJobRequest.from_record(
                record,
                max_bytes=self._capabilities.limits.max_request_bytes,
            )
            return self._submit_locked(request, canonical)

    def _submit_locked(self, request: ExecutionJobRequest, canonical: bytes) -> ExecutionSubmission:
        self._expire_due_jobs_locked()
        if len(canonical) > self._capabilities.limits.max_request_bytes:
            raise ExecutionProviderError("TRANSPORT_REQUEST_OVERSIZE", "request exceeds the provider limit")
        if len(canonical) > request.limits.max_request_bytes:
            raise ExecutionProviderError("TRANSPORT_REQUEST_OVERSIZE", "request exceeds its frozen limit")
        if request.provider_profile != self._capabilities.provider_profile or request.provider_identity != self._capabilities.provider_identity:
            raise ExecutionProviderError("STALE_PROVIDER_PROFILE", "request is bound to another provider profile")
        if request.capability_identity != self._capabilities.capability_identity:
            raise ExecutionProviderError("CAPABILITY_CHANGED", "provider capability snapshot changed")
        side = next((item for item in self._capabilities.sides if item.side == request.side), None)
        if side is None:
            raise ExecutionProviderError("UNSUPPORTED_SIDE", "provider does not advertise the requested side")
        if request.network_access and not self._allow_network_access:
            raise ExecutionProviderError("UNSUPPORTED_NETWORK_ACCESS", "provider profile forbids job network access")
        if not set(request.side_effect_classes).issubset(side.allowed_side_effects):
            raise ExecutionProviderError("UNSUPPORTED_SIDE_EFFECT", "provider rejects a declared side effect")
        if any(getattr(request.limits, field) > getattr(self._capabilities.limits, field) for field in (
            "max_artifact_bytes", "max_request_bytes", "max_response_bytes", "max_memory_bytes",
            "max_instructions", "max_wall_time_ms", "max_concurrency", "retained_job_lifetime_s",
        )):
            raise ExecutionProviderError("INSUFFICIENT_LIMIT", "request limits exceed the capability snapshot")
        for reference in (request.case_envelope.source_artifact, request.case_envelope.target_artifact):
            if reference.size_bytes > min(request.limits.max_artifact_bytes, self._capabilities.limits.max_artifact_bytes):
                raise ExecutionProviderError("TRANSPORT_ARTIFACT_OVERSIZE", "artifact exceeds the provider limit")
        if request.request_identity in self._expired_requests:
            raise ExecutionProviderError("REQUEST_RETENTION_EXPIRED", "request retention has expired")
        self._validate_case_admission(request)
        existing_id = self._job_by_request.get(request.request_identity)
        if existing_id is not None:
            existing = self._jobs.get(existing_id)
            if existing is None:
                raise ExecutionProviderError("REQUEST_RETENTION_EXPIRED", "request retention has expired")
            if existing.canonical_request != canonical:
                raise ExecutionProviderError("REQUEST_IDENTITY_CONFLICT", "request identity has different content")
            return self._submission(existing)
        behavior = self._behavior_factory(request)
        job_id = f"job-{self._next_job_number:08d}"
        self._next_job_number += 1
        stored = _StoredJob(
            request=request,
            canonical_request=canonical,
            job_id=job_id,
            state=ExecutionLifecycleState.QUEUED,
            behavior=behavior,
            remaining_running_polls=behavior.running_polls,
            restart_generation=max(self._restart_generation, behavior.restart_generation),
            retained_until_monotonic=self._clock() + min(
                request.limits.retained_job_lifetime_s,
                self._capabilities.limits.retained_job_lifetime_s,
            ),
        )
        self._jobs[job_id] = stored
        self._job_by_request[request.request_identity] = job_id
        self._trim_jobs_locked()
        return self._submission(stored)

    def _validate_case_admission(self, request: ExecutionJobRequest) -> None:
        """Reconstruct the frozen request before placing it in the queue."""

        try:
            case = self._codec.decode(_case_payload_from_envelope(request.case_envelope))
            expected_envelope = self._codec.envelope(
                case,
                producer_side_input=request.case_envelope.producer_side_input,
            )
        except ExecutionProviderError:
            raise
        except Exception as error:
            raise ExecutionProviderError("PROTOCOL_CASE_INVALID", "case failed admission reconstruction") from error
        if expected_envelope.as_record() != request.case_envelope.as_record():
            raise ExecutionProviderError(
                "STALE_ARTIFACT_BINDING",
                "case records do not reproduce the frozen artifact envelope",
            )
        expected_executor = (
            case.source_executor_identity
            if request.side == "source"
            else case.target.executor_identity
        )
        side = next(
            (item for item in self._capabilities.sides if item.side == request.side),
            None,
        )
        if side is None or side.executor_identity != expected_executor:
            raise ExecutionProviderError(
                "STALE_EXECUTOR_BINDING",
                "case executor does not match the provider capability",
            )
        for reference in (
            expected_envelope.source_artifact,
            expected_envelope.target_artifact,
        ):
            self.ensure_artifact(reference, reference.content)

    def status(self, job_or_request: str) -> ExecutionLifecycleRecord:
        with self._lock:
            job = self._find_locked(job_or_request)
            if job.state is ExecutionLifecycleState.QUEUED:
                job.state = transition_execution_lifecycle(job.state, ExecutionLifecycleEvent.START)
            elif job.state is ExecutionLifecycleState.RUNNING:
                if job.remaining_running_polls:
                    job.remaining_running_polls -= 1
                else:
                    self._finish_locked(job)
            elif job.state is ExecutionLifecycleState.CANCEL_REQUESTED:
                job.state = transition_execution_lifecycle(job.state, ExecutionLifecycleEvent.CANCEL)
            return self._lifecycle(job)

    def result(self, job_or_request: str) -> ExecutionJobResult | None:
        with self._lock:
            job = self._find_locked(job_or_request)
            if job.state is not ExecutionLifecycleState.COMPLETED:
                return None
            return job.result_value

    def cancel(self, job_or_request: str) -> ExecutionLifecycleRecord:
        with self._lock:
            job = self._find_locked(job_or_request)
            if job.state is ExecutionLifecycleState.QUEUED:
                job.state = transition_execution_lifecycle(job.state, ExecutionLifecycleEvent.CANCEL)
            elif job.state is ExecutionLifecycleState.RUNNING:
                job.state = transition_execution_lifecycle(job.state, ExecutionLifecycleEvent.CANCEL)
            return self._lifecycle(job)

    def restart(self) -> None:
        with self._lock:
            self._restart_generation += 1

    def expire(self, job_or_request: str) -> None:
        with self._lock:
            job = self._find_locked(job_or_request)
            self._jobs.pop(job.job_id, None)
            self._expired_requests.add(job.request.request_identity)
            self._job_by_request.pop(job.request.request_identity, None)

    def rejected_result_bytes(self, job_or_request: str) -> bytes | None:
        with self._lock:
            return self._find_locked(job_or_request).rejected_result_bytes

    def _finish_locked(self, job: _StoredJob) -> None:
        if job.behavior.failure_reason is not None:
            job.state = transition_execution_lifecycle(job.state, ExecutionLifecycleEvent.FAIL)
            job.reason_code, job.short_label = job.behavior.failure_reason
            return
        encoded: bytes | None = None
        try:
            case = self._codec.decode(_case_payload_from_envelope(job.request.case_envelope))
            expected_envelope = self._codec.envelope(
                case,
                producer_side_input=job.request.case_envelope.producer_side_input,
            )
            if expected_envelope.as_record() != job.request.case_envelope.as_record():
                raise ExecutionProviderError(
                    "STALE_ARTIFACT_BINDING",
                    "case records do not reproduce the frozen artifact envelope",
                )
            result = self._handler(job.request, case)
            if not isinstance(result, ExecutionJobResult):
                raise ExecutionProviderError("WORKER_RESULT_INVALID", "handler did not return a job result")
            if result.job_id == "worker-assigned-at-submit":
                result = replace(result, job_id=job.job_id)
            encoded = _canonical_json(result.as_record())
            validate_job_result_binding(
                job.request,
                result,
                job_id=job.job_id,
                max_response_bytes=min(
                    job.request.limits.max_response_bytes,
                    self._capabilities.limits.max_response_bytes,
                ),
                capabilities=self._capabilities,
            )
            if len(encoded) > self._capabilities.limits.max_response_bytes:
                raise ExecutionProviderError("TRANSPORT_RESPONSE_OVERSIZE", "worker result exceeds its limit")
            if result.instruction_count > min(job.request.limits.max_instructions, self._capabilities.limits.max_instructions):
                raise ExecutionProviderError("RESOURCE_LIMIT", "instruction limit was exceeded")
            if result.peak_memory_bytes > min(job.request.limits.max_memory_bytes, self._capabilities.limits.max_memory_bytes):
                raise ExecutionProviderError("RESOURCE_LIMIT", "memory limit was exceeded")
            if result.wall_time_ms > min(job.request.limits.max_wall_time_ms, self._capabilities.limits.max_wall_time_ms):
                raise ExecutionProviderError("RESOURCE_LIMIT", "wall-time limit was exceeded")
            if result.terminal_outcome in {"provider_failed", "resource_limited", "timeout", "cancelled"}:
                job.rejected_result_bytes = encoded[: self._capabilities.limits.max_response_bytes]
                job.state = transition_execution_lifecycle(job.state, ExecutionLifecycleEvent.FAIL)
                job.reason_code = result.reason_code or "PROVIDER_FAILED"
                job.short_label = result.short_label or "provider did not complete the job"
                return
            job.result_value = result
            job.rejected_result_bytes = None
            job.state = transition_execution_lifecycle(job.state, ExecutionLifecycleEvent.COMPLETE)
        except ExecutionProviderError as error:
            if encoded is not None:
                job.rejected_result_bytes = encoded[: self._capabilities.limits.max_response_bytes]
            job.state = transition_execution_lifecycle(job.state, ExecutionLifecycleEvent.FAIL)
            job.reason_code = error.reason_code
            job.short_label = error.short_label
            # Bounded diagnostics preserve the rejected response only when a
            # handler actually returned one; failed cases never become results.
        except Exception:
            job.state = transition_execution_lifecycle(job.state, ExecutionLifecycleEvent.FAIL)
            job.reason_code = "WORKER_EXECUTION_FAILURE"
            job.short_label = "worker execution failed"

    def _find_locked(self, job_or_request: str) -> _StoredJob:
        self._expire_due_jobs_locked()
        if not isinstance(job_or_request, str) or not job_or_request:
            raise ExecutionProviderError("PROTOCOL_IDENTIFIER_INVALID", "job identifier is invalid")
        job_id = job_or_request if job_or_request.startswith("job-") else self._job_by_request.get(job_or_request)
        if job_id is None:
            if job_or_request in self._expired_requests:
                raise ExecutionProviderError("REQUEST_RETENTION_EXPIRED", "request retention has expired")
            raise ExecutionProviderError("REQUEST_NOT_FOUND", "job is not retained")
        job = self._jobs.get(job_id)
        if job is None:
            raise ExecutionProviderError("REQUEST_RETENTION_EXPIRED", "request retention has expired")
        return job

    def _lifecycle(self, job: _StoredJob) -> ExecutionLifecycleRecord:
        return ExecutionLifecycleRecord(
            job.request.request_identity,
            job.job_id,
            job.state,
            job.reason_code,
            job.short_label,
            max(self._restart_generation, job.restart_generation),
        )

    @staticmethod
    def _submission(job: _StoredJob) -> ExecutionSubmission:
        lifecycle = ExecutionLifecycleRecord(
            job.request.request_identity,
            job.job_id,
            job.state,
            job.reason_code,
            job.short_label,
            job.restart_generation,
        )
        return ExecutionSubmission(job.job_id, lifecycle)

    def _trim_jobs_locked(self) -> None:
        while len(self._jobs) > self._max_retained_jobs:
            job_id, job = self._jobs.popitem(last=False)
            self._job_by_request.pop(job.request.request_identity, None)
            self._expired_requests.add(job.request.request_identity)

    def _expire_due_jobs_locked(self) -> None:
        now = self._clock()
        for job_id, job in tuple(self._jobs.items()):
            if job.retained_until_monotonic > now:
                continue
            self._jobs.pop(job_id, None)
            self._job_by_request.pop(job.request.request_identity, None)
            self._expired_requests.add(job.request.request_identity)


def _case_payload_from_envelope(envelope: Any) -> bytes:
    """Recombine explicit envelope fields into the codec-owned case record."""
    payload = envelope.case_payload
    if not isinstance(payload, bytes) or not payload:
        raise ExecutionProviderError("PROTOCOL_CASE_INVALID", "worker envelope lacks a complete codec case")
    return payload


class FakeExecutionTransport:
    """Offline transport facade over :class:`FakeExecutionWorker`."""

    def __init__(
        self,
        worker: FakeExecutionWorker,
        *,
        profile: str,
        auth_token: str | None = None,
        expected_auth_token: str | None = None,
    ) -> None:
        self.worker = worker
        self.profile = profile
        self.auth_token = auth_token
        self.expected_auth_token = expected_auth_token
        self.online = True
        self._lose_next_submit_reply = False

    def _guard(self) -> None:
        if not self.online:
            raise ExecutionProviderError("TRANSPORT_UNAVAILABLE", "configured endpoint is unavailable")
        if self.expected_auth_token is not None and self.auth_token != self.expected_auth_token:
            raise ExecutionProviderError("TRANSPORT_AUTHENTICATION_FAILED", "configured credentials were rejected")

    def capabilities(self) -> ExecutionProviderCapabilities:
        self._guard()
        capabilities = self.worker.capabilities()
        if capabilities.provider_profile != self.profile:
            raise ExecutionProviderError("STALE_PROVIDER_PROFILE", "configured profile does not match the worker")
        return capabilities

    def ensure_artifact(self, reference: ExecutionArtifactReference, content: bytes | None = None) -> dict[str, Any]:
        self._guard()
        return self.worker.ensure_artifact(reference, content)

    def submit(self, request: ExecutionJobRequest) -> ExecutionSubmission:
        self._guard()
        if request.provider_profile != self.profile:
            raise ExecutionProviderError("STALE_PROVIDER_PROFILE", "request profile does not match the transport")
        submission = self.worker.submit(request)
        if self._lose_next_submit_reply:
            self._lose_next_submit_reply = False
            raise ExecutionProviderError("TRANSPORT_SUBMIT_REPLY_LOST", "submit reply was lost after admission")
        return submission

    def submit_record(self, record: dict[str, Any] | bytes) -> ExecutionSubmission:
        self._guard()
        return self.worker.submit_record(record)

    def lose_next_submit_reply(self) -> None:
        self._lose_next_submit_reply = True

    def status(self, job_or_request: str) -> ExecutionLifecycleRecord:
        self._guard()
        return self.worker.status(job_or_request)

    def result(self, job_or_request: str) -> ExecutionJobResult | None:
        self._guard()
        return self.worker.result(job_or_request)

    def cancel(self, job_or_request: str) -> ExecutionLifecycleRecord:
        self._guard()
        return self.worker.cancel(job_or_request)


class ConfiguredExecutionTransport:
    """Authenticated, explicitly configured HTTP transport.

    The URL and credential are constructor configuration, never fields of a
    job payload.  No discovery or network operation occurs on module import.
    """

    def __init__(
        self,
        endpoint: str,
        *,
        profile: str,
        auth_token: str | None = None,
        connect_timeout: float = 2.0,
        upload_timeout: float = 10.0,
        queue_timeout: float = 2.0,
        execution_timeout: float = 30.0,
        download_timeout: float = 10.0,
        max_request_bytes: int = 8 * 1024 * 1024,
        max_response_bytes: int = 8 * 1024 * 1024,
    ) -> None:
        parsed = urlsplit(endpoint)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc or parsed.username or parsed.password:
            raise ValueError("endpoint must be an explicit HTTP(S) URL without embedded credentials")
        if not profile or max_request_bytes <= 0 or max_response_bytes <= 0:
            raise ValueError("profile and request/response limits are required")
        self.endpoint = endpoint.rstrip("/")
        self.profile = profile
        self.auth_token = auth_token
        self.connect_timeout = max(0.01, float(connect_timeout))
        self.upload_timeout = max(0.01, float(upload_timeout))
        self.queue_timeout = max(0.01, float(queue_timeout))
        self.execution_timeout = max(0.01, float(execution_timeout))
        self.download_timeout = max(0.01, float(download_timeout))
        self.max_request_bytes = max_request_bytes
        self.max_response_bytes = max_response_bytes

    def capabilities(self) -> ExecutionProviderCapabilities:
        record = self._request("GET", "/v1/capabilities", None, timeout=self.connect_timeout)
        capabilities = ExecutionProviderCapabilities.from_record(record)
        if capabilities.provider_profile != self.profile:
            raise ExecutionProviderError("STALE_PROVIDER_PROFILE", "configured profile does not match the endpoint")
        return capabilities

    def ensure_artifact(self, reference: ExecutionArtifactReference, content: bytes | None = None) -> dict[str, Any]:
        if content is None:
            content = reference.content
        if content is not None and len(content) != reference.size_bytes:
            raise ExecutionProviderError("ARTIFACT_OVERSIZE", "artifact bytes do not match the frozen size")
        payload = {
            "reference": reference.as_record(include_content=False),
            "content_hex": content.hex() if content is not None else None,
        }
        record = self._request("POST", "/v1/artifacts", payload, timeout=self.upload_timeout)
        if record.get("status") != "present":
            raise ExecutionProviderError("PROTOCOL_ARTIFACT_INVALID", "artifact endpoint returned an invalid status")
        return record

    def submit(self, request: ExecutionJobRequest) -> ExecutionSubmission:
        if request.provider_profile != self.profile:
            raise ExecutionProviderError("STALE_PROVIDER_PROFILE", "request profile does not match the transport")
        record = self._request("POST", "/v1/jobs", request.as_record(), timeout=self.upload_timeout)
        if set(record) != {"job_id", "lifecycle"}:
            raise ExecutionProviderError("PROTOCOL_SUBMISSION_INVALID", "submission response fields are invalid")
        lifecycle = _lifecycle_from_record(record["lifecycle"])
        job_id = record["job_id"]
        if not isinstance(job_id, str) or lifecycle.job_id != job_id or lifecycle.request_identity != request.request_identity:
            raise ExecutionProviderError("OBSERVATION_WRONG_BINDING", "submission is bound to another request")
        return ExecutionSubmission(job_id, lifecycle)

    def status(self, job_or_request: str) -> ExecutionLifecycleRecord:
        return _lifecycle_from_record(self._request("GET", self._job_path(job_or_request), None, timeout=self.queue_timeout))

    def result(self, job_or_request: str) -> ExecutionJobResult | None:
        record = self._request("GET", self._result_path(job_or_request), None, timeout=self.download_timeout, allow_not_ready=True)
        if record.get("status") == "not_ready":
            if set(record) != {"status"}:
                raise ExecutionProviderError("PROTOCOL_RESULT_INVALID", "not-ready response has extra fields")
            return None
        return ExecutionJobResult.from_record(
            record,
            max_bytes=self.max_response_bytes,
        )

    def cancel(self, job_or_request: str) -> ExecutionLifecycleRecord:
        return _lifecycle_from_record(self._request("POST", self._cancel_path(job_or_request), {}, timeout=self.queue_timeout))

    def wait_for_result(
        self,
        job_or_request: str,
        *,
        timeout_seconds: float | None = None,
        poll_seconds: float = 0.05,
    ) -> ExecutionJobResult:
        deadline = time.monotonic() + (self.execution_timeout if timeout_seconds is None else max(0.0, timeout_seconds))
        cancel_attempted = False
        while True:
            lifecycle = self.status(job_or_request)
            if lifecycle.state is ExecutionLifecycleState.COMPLETED:
                result = self.result(job_or_request)
                if result is None:
                    raise ExecutionProviderError("PROTOCOL_RESULT_INCOMPLETE", "completed job has no result")
                return result
            if lifecycle.state in {ExecutionLifecycleState.FAILED, ExecutionLifecycleState.CANCELLED}:
                raise ExecutionProviderError(
                    lifecycle.reason_code or "PROVIDER_FAILED",
                    lifecycle.short_label or "provider did not complete the job",
                )
            if time.monotonic() >= deadline:
                if not cancel_attempted:
                    cancel_attempted = True
                    terminal = self.cancel(job_or_request)
                    if terminal.state in {ExecutionLifecycleState.CANCELLED, ExecutionLifecycleState.FAILED}:
                        raise ExecutionProviderError("EXECUTION_TIMEOUT", "execution deadline expired")
                raise ExecutionProviderError("EXECUTION_TIMEOUT", "execution deadline expired before terminal cancellation")
            time.sleep(min(max(0.001, poll_seconds), max(0.001, deadline - time.monotonic())))

    def _job_path(self, value: str) -> str:
        return f"/v1/jobs/{quote(value, safe='') }"

    def _result_path(self, value: str) -> str:
        return f"/v1/jobs/{quote(value, safe='')}/result"

    def _cancel_path(self, value: str) -> str:
        return f"/v1/jobs/{quote(value, safe='')}/cancel"

    def _request(
        self,
        method: str,
        path: str,
        payload: dict[str, Any] | None,
        *,
        timeout: float,
        allow_not_ready: bool = False,
    ) -> dict[str, Any]:
        body = None if payload is None else _canonical_json(payload)
        if body is not None and len(body) > self.max_request_bytes:
            raise ExecutionProviderError("TRANSPORT_REQUEST_OVERSIZE", "request exceeds the client upload limit")
        headers = {"Accept": "application/json"}
        if body is not None:
            headers["Content-Type"] = "application/json"
        if self.auth_token is not None:
            headers["Authorization"] = f"Bearer {self.auth_token}"
        request = Request(self.endpoint + path, data=body, headers=headers, method=method)
        try:
            with urlopen(request, timeout=timeout) as response:
                content_length = response.headers.get("Content-Length")
                if content_length is not None:
                    try:
                        declared = int(content_length)
                    except ValueError as error:
                        raise ExecutionProviderError("TRANSPORT_PROTOCOL", "endpoint returned an invalid content length") from error
                    if declared > self.max_response_bytes:
                        raise ExecutionProviderError("TRANSPORT_RESPONSE_OVERSIZE", "endpoint response exceeds the client limit")
                data = response.read(self.max_response_bytes + 1)
                if len(data) > self.max_response_bytes:
                    raise ExecutionProviderError("TRANSPORT_RESPONSE_OVERSIZE", "endpoint response exceeds the client limit")
        except ExecutionProviderError:
            raise
        except HTTPError as error:
            try:
                data = error.read(self.max_response_bytes + 1)
            finally:
                error.close()
            try:
                failure = _decode_canonical_record(data, label="endpoint error", limit=self.max_response_bytes)
            except ExecutionProviderError:
                failure = {}
            code = failure.get("reason_code") if isinstance(failure.get("reason_code"), str) else "TRANSPORT_HTTP_ERROR"
            label = failure.get("short_label") if isinstance(failure.get("short_label"), str) else f"endpoint returned HTTP {error.code}"
            raise ExecutionProviderError(code, label) from error
        except (URLError, TimeoutError, OSError) as error:
            raise ExecutionProviderError("TRANSPORT_UNAVAILABLE", "endpoint connection failed") from error
        try:
            return _decode_canonical_record(data, label="endpoint response", limit=self.max_response_bytes)
        except ExecutionProviderError:
            raise


def _lifecycle_from_record(value: object) -> ExecutionLifecycleRecord:
    try:
        return ExecutionLifecycleRecord.from_record(value)
    except ExecutionProviderError:
        raise
    except (KeyError, TypeError, ValueError) as error:
        raise ExecutionProviderError("PROTOCOL_LIFECYCLE_INVALID", "lifecycle response is malformed") from error


def create_execution_worker_server(
    worker: FakeExecutionWorker,
    *,
    host: str = "127.0.0.1",
    port: int = 0,
    auth_token: str | None = None,
    max_request_bytes: int | None = None,
    max_response_bytes: int | None = None,
) -> ThreadingHTTPServer:
    """Create, but do not start, a fixed local worker HTTP endpoint."""

    request_limit = max_request_bytes or worker.capabilities().limits.max_request_bytes
    response_limit = max_response_bytes or worker.capabilities().limits.max_response_bytes
    if request_limit <= 0 or response_limit <= 0:
        raise ValueError("worker limits must be positive")

    class Handler(BaseHTTPRequestHandler):
        server_version = "armport-execution-worker/1"

        def log_message(self, _format: str, *_args: object) -> None:
            return

        def _authorized(self) -> bool:
            expected = getattr(self.server, "execution_auth_token", None)
            if expected is None:
                return True
            return self.headers.get("Authorization") == f"Bearer {expected}"

        def _send(self, status: int, value: dict[str, Any]) -> None:
            body = _canonical_json(value)
            if len(body) > response_limit:
                body = _canonical_json({"reason_code": "TRANSPORT_RESPONSE_OVERSIZE", "short_label": "worker response exceeds its limit"})
                status = 413
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _error(self, error: ExecutionProviderError) -> None:
            status = 409 if error.reason_code in {"REQUEST_IDENTITY_CONFLICT", "CAPABILITY_CHANGED", "STALE_PROVIDER_PROFILE", "ARTIFACT_IDENTITY_CONFLICT"} else 400
            if "OVERSIZE" in error.reason_code:
                status = 413
            if error.reason_code in {"REQUEST_NOT_FOUND", "REQUEST_RETENTION_EXPIRED"}:
                status = 404
            self._send(status, {"reason_code": error.reason_code, "short_label": error.short_label})

        def _read(self) -> bytes:
            header = self.headers.get("Content-Length")
            if header is None:
                raise ExecutionProviderError("PROTOCOL_REQUEST_INVALID", "request content length is required")
            try:
                length = int(header)
            except ValueError as error:
                raise ExecutionProviderError("PROTOCOL_REQUEST_INVALID", "request content length is invalid") from error
            if length < 0 or length > request_limit:
                raise ExecutionProviderError("TRANSPORT_REQUEST_OVERSIZE", "request exceeds the worker limit")
            data = self.rfile.read(length)
            if len(data) != length:
                raise ExecutionProviderError("TRANSPORT_TRUNCATED", "request body is truncated")
            return data

        def _json(self) -> dict[str, Any]:
            return _decode_canonical_record(self._read(), label="worker request", limit=request_limit)

        def do_GET(self) -> None:
            if not self._authorized():
                self._send(401, {"reason_code": "TRANSPORT_AUTHENTICATION_FAILED", "short_label": "authentication failed"})
                return
            try:
                if self.path == "/v1/capabilities":
                    self._send(200, worker.capabilities().as_record())
                    return
                prefix = "/v1/jobs/"
                if self.path.startswith(prefix) and self.path.endswith("/result"):
                    key = self.path[len(prefix):-len("/result")]
                    result = worker.result(key)
                    self._send(200, {"status": "not_ready"} if result is None else result.as_record())
                    return
                if self.path.startswith(prefix):
                    key = self.path[len(prefix):]
                    self._send(200, worker.status(key).as_record())
                    return
                self._send(404, {"reason_code": "REQUEST_NOT_FOUND", "short_label": "endpoint path is not supported"})
            except ExecutionProviderError as error:
                self._error(error)

        def do_POST(self) -> None:
            if not self._authorized():
                self._send(401, {"reason_code": "TRANSPORT_AUTHENTICATION_FAILED", "short_label": "authentication failed"})
                return
            try:
                if self.path == "/v1/artifacts":
                    record = self._json()
                    if set(record) != {"reference", "content_hex"}:
                        raise ExecutionProviderError("PROTOCOL_UNKNOWN_OR_MISSING_FIELD", "artifact request fields are invalid")
                    reference = ExecutionArtifactReference.from_record(record["reference"])
                    content_hex = record["content_hex"]
                    if content_hex is not None and not isinstance(content_hex, str):
                        raise ExecutionProviderError("PROTOCOL_FIELD_INVALID", "artifact content is invalid")
                    content = None if content_hex is None else bytes.fromhex(content_hex)
                    self._send(200, worker.ensure_artifact(reference, content))
                    return
                if self.path == "/v1/jobs":
                    raw = self._read()
                    submission = worker.submit_record(raw)
                    self._send(200, {"job_id": submission.job_id, "lifecycle": submission.lifecycle.as_record()})
                    return
                prefix = "/v1/jobs/"
                if self.path.startswith(prefix) and self.path.endswith("/cancel"):
                    key = self.path[len(prefix):-len("/cancel")]
                    if self._json() != {}:
                        raise ExecutionProviderError("PROTOCOL_UNKNOWN_OR_MISSING_FIELD", "cancel body must be empty")
                    self._send(200, worker.cancel(key).as_record())
                    return
                self._send(404, {"reason_code": "REQUEST_NOT_FOUND", "short_label": "endpoint path is not supported"})
            except (ExecutionProviderError, ValueError) as error:
                if isinstance(error, ExecutionProviderError):
                    self._error(error)
                else:
                    self._error(ExecutionProviderError("PROTOCOL_FIELD_INVALID", "request field is malformed"))

    server = ThreadingHTTPServer((host, port), Handler)
    server.execution_auth_token = auth_token  # type: ignore[attr-defined]
    server.execution_worker = worker  # type: ignore[attr-defined]
    return server


__all__ = [
    "ConfiguredExecutionTransport", "ExecutionTransport", "ExecutionWorkerHandler",
    "FakeExecutionBehavior", "FakeExecutionTransport", "FakeExecutionWorker",
    "RemoteExecutionExecutor", "create_execution_worker_server",
    "wait_for_execution_result",
]

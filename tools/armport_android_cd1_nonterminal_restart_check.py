"""Advance the Android CD1 nonterminal restart-recovery campaign.

The command is run three times against the same state path. The first run
prepares real RUNNING and QUEUED jobs, the second verifies their recovery and
prepares a real CANCEL_REQUESTED job, and the third verifies that recovery and
writes the final bounded report. Device restarts happen manually between runs.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import time
from pathlib import Path
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

from armport.android_cd0_admission import endpoint_bound_android_cd0_baseline
from armport.execution_provider import (
    ExecutionJobRequest,
    ExecutionLifecycleState,
    ExecutionProviderCapabilities,
    ExecutionProviderError,
    validate_job_result_binding,
)
from armport.io import read_json, write_json
from armport.remote_executor import ConfiguredExecutionTransport
from armport_android_cd1_cancellation_check import (
    ChildLifecycle,
    _ensure_fixture_artifacts,
    _readiness,
)
from armport_android_fixture_cases import (
    freeze_fixture_requests,
    freeze_worker_failure_request,
)


PROFILE = "android-arm32-source"
STATE_SCHEMA = "armport_android_cd1_nonterminal_restart_state"
REPORT_SCHEMA = "armport_android_cd1_nonterminal_restart_gate"
AWAITING_RUNNING_QUEUED = "AWAITING_RUNNING_QUEUED_RESTART"
RUNNING_QUEUED_VERIFIED = "RUNNING_QUEUED_VERIFIED"
AWAITING_CANCEL_REQUESTED = "AWAITING_CANCEL_REQUESTED_RESTART"
COMPLETE = "COMPLETE"


def _canonical(value: object) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")


def _client(args: argparse.Namespace, token: str) -> ConfiguredExecutionTransport:
    return ConfiguredExecutionTransport(
        args.endpoint,
        profile=args.profile,
        auth_token=token,
        connect_timeout=min(args.timeout, 5.0),
        upload_timeout=min(args.timeout, 5.0),
        queue_timeout=min(args.timeout, 5.0),
        execution_timeout=args.timeout,
    )


def _read_worker(
    args: argparse.Namespace,
    token: str,
    capabilities: ExecutionProviderCapabilities,
) -> ChildLifecycle:
    return _readiness(
        args.endpoint,
        token,
        timeout=min(args.timeout, 5.0),
        response_limit=capabilities.limits.max_response_bytes,
    )


def _wait_for_state(
    client: ConfiguredExecutionTransport,
    job_id: str,
    expected: ExecutionLifecycleState,
    *,
    timeout: float,
    poll: float,
) -> Any:
    deadline = time.monotonic() + timeout
    while True:
        lifecycle = client.status(job_id)
        if lifecycle.state is expected:
            return lifecycle
        if lifecycle.state in {
            ExecutionLifecycleState.COMPLETED,
            ExecutionLifecycleState.FAILED,
            ExecutionLifecycleState.CANCELLED,
        }:
            raise ExecutionProviderError(
                "QUALIFICATION_RESTART_RECOVERY_GATE",
                f"job became {lifecycle.state.value} before reaching {expected.value}",
            )
        if time.monotonic() >= deadline:
            raise ExecutionProviderError(
                "QUALIFICATION_RESTART_RECOVERY_GATE",
                f"job did not reach {expected.value} in time",
            )
        time.sleep(poll)


def _wait_completed(
    client: ConfiguredExecutionTransport,
    capabilities: ExecutionProviderCapabilities,
    request: ExecutionJobRequest,
    job_id: str,
    *,
    timeout: float,
    poll: float,
) -> tuple[str, ...]:
    deadline = time.monotonic() + timeout
    states: list[str] = []
    while True:
        lifecycle = client.status(job_id)
        if not states or states[-1] != lifecycle.state.value:
            states.append(lifecycle.state.value)
        if lifecycle.state is ExecutionLifecycleState.COMPLETED:
            result = client.result(job_id)
            if result is None:
                raise ExecutionProviderError(
                    "QUALIFICATION_RESULT_PUBLICATION_GATE",
                    "completed post-restart sentinel has no result",
                )
            validate_job_result_binding(
                request,
                result,
                job_id=job_id,
                max_response_bytes=capabilities.limits.max_response_bytes,
                capabilities=capabilities,
            )
            return tuple(states)
        if client.result(job_id) is not None:
            confirmed = client.status(job_id)
            if confirmed.state is not ExecutionLifecycleState.COMPLETED:
                raise ExecutionProviderError(
                    "QUALIFICATION_RESULT_PUBLICATION_GATE",
                    "non-completed post-restart sentinel published a result",
                )
        if lifecycle.state in {
            ExecutionLifecycleState.FAILED,
            ExecutionLifecycleState.CANCELLED,
        }:
            raise ExecutionProviderError(
                "QUALIFICATION_RESTART_RECOVERY_GATE",
                "post-restart sentinel did not complete",
            )
        if time.monotonic() >= deadline:
            raise ExecutionProviderError(
                "QUALIFICATION_RESTART_RECOVERY_GATE",
                "post-restart sentinel did not become terminal in time",
            )
        time.sleep(poll)


def _conflicting_submit(
    endpoint: str,
    token: str,
    request: ExecutionJobRequest,
    *,
    timeout: float,
    response_limit: int,
) -> None:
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
            "restart gate endpoint must be an explicit HTTP(S) URL",
        )
    record = request.as_record()
    record["network_access"] = not record["network_access"]
    body = _canonical(record)
    url = endpoint.rstrip("/") + "/v1/jobs"
    raw = Request(
        url,
        data=body,
        method="POST",
        headers={
            "Accept": "application/json",
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        },
    )
    try:
        with urlopen(raw, timeout=timeout) as response:
            payload = response.read(response_limit + 1)
            status = response.status
    except HTTPError as error:
        status = error.code
        payload = error.read(response_limit + 1)
    except (OSError, URLError) as error:
        raise ExecutionProviderError(
            "TRANSPORT_UNAVAILABLE", "conflicting submit could not reach the endpoint",
        ) from error
    if len(payload) > response_limit:
        raise ExecutionProviderError(
            "TRANSPORT_RESPONSE_OVERSIZE", "conflicting submit response exceeds its limit",
        )
    try:
        result = json.loads(payload.decode("ascii"))
    except (UnicodeDecodeError, ValueError) as error:
        raise ExecutionProviderError(
            "TRANSPORT_PROTOCOL", "conflicting submit returned malformed JSON",
        ) from error
    if (
        status != 409
        or not isinstance(result, dict)
        or result.get("reason_code") != "REQUEST_IDENTITY_CONFLICT"
    ):
        raise ExecutionProviderError(
            "QUALIFICATION_RESTART_RECOVERY_GATE",
            "conflicting submit did not preserve the recovered request binding",
        )


def _load_requests(
    state: dict[str, Any],
    capabilities: ExecutionProviderCapabilities,
) -> dict[str, ExecutionJobRequest]:
    records = state.get("requests")
    if not isinstance(records, dict) or set(records) != {
        "running", "queued", "cancel_requested", "sentinel",
    }:
        raise ExecutionProviderError(
            "QUALIFICATION_RESTART_RECOVERY_GATE", "restart state request cohort is invalid",
        )
    requests = {
        name: ExecutionJobRequest.from_record(
            record,
            max_bytes=capabilities.limits.max_request_bytes,
        )
        for name, record in records.items()
    }
    if any(
        request.capability_identity != capabilities.capability_identity
        or request.provider_profile != capabilities.provider_profile
        for request in requests.values()
    ):
        raise ExecutionProviderError(
            "QUALIFICATION_RESTART_RECOVERY_GATE",
            "restart state is not bound to the current endpoint capability",
        )
    return requests


def _job_record(lifecycle: Any) -> dict[str, object]:
    return {
        "job_id": lifecycle.job_id,
        "restart_generation": lifecycle.restart_generation,
    }


def _verify_recovered(
    client: ConfiguredExecutionTransport,
    capabilities: ExecutionProviderCapabilities,
    token: str,
    endpoint: str,
    request: ExecutionJobRequest,
    job: dict[str, Any],
    *,
    expected_prior_state: str,
    readiness_before: ChildLifecycle,
    timeout: float,
) -> tuple[dict[str, object], ChildLifecycle]:
    job_id = job.get("job_id")
    prior_generation = job.get("restart_generation")
    if not isinstance(job_id, str) or type(prior_generation) is not int:
        raise ExecutionProviderError(
            "QUALIFICATION_RESTART_RECOVERY_GATE", "prepared job binding is invalid",
        )
    lifecycle = client.status(job_id)
    if (
        lifecycle.state is not ExecutionLifecycleState.FAILED
        or lifecycle.reason_code != "CONTROL_PROCESS_RESTARTED"
        or lifecycle.job_id != job_id
        or lifecycle.request_identity != request.request_identity
        or lifecycle.restart_generation <= prior_generation
        or client.result(job_id) is not None
    ):
        raise ExecutionProviderError(
            "QUALIFICATION_RESTART_RECOVERY_GATE",
            f"{expected_prior_state} job did not recover fail-closed",
        )
    duplicate = client.submit(request)
    if (
        duplicate.job_id != job_id
        or duplicate.lifecycle.state is not ExecutionLifecycleState.FAILED
        or duplicate.lifecycle.reason_code != "CONTROL_PROCESS_RESTARTED"
        or duplicate.lifecycle.restart_generation != lifecycle.restart_generation
    ):
        raise ExecutionProviderError(
            "QUALIFICATION_RESTART_RECOVERY_GATE",
            f"{expected_prior_state} request lookup was not preserved",
        )
    _conflicting_submit(
        endpoint,
        token,
        request,
        timeout=min(timeout, 5.0),
        response_limit=capabilities.limits.max_response_bytes,
    )
    readiness_after = _readiness(
        endpoint,
        token,
        timeout=min(timeout, 5.0),
        response_limit=capabilities.limits.max_response_bytes,
    )
    if readiness_after != readiness_before:
        raise ExecutionProviderError(
            "QUALIFICATION_RESTART_RECOVERY_GATE",
            f"{expected_prior_state} duplicate or conflict started a child",
        )
    return {
        "prior_state": expected_prior_state,
        "recovered_state": "failed",
        "reason_code": "CONTROL_PROCESS_RESTARTED",
        "generation_advanced": True,
        "request_lookup_preserved": True,
        "conflict_rejected": True,
        "duplicate_child_start_delta": 0,
        "result_published": False,
    }, readiness_after


def _new_state(
    args: argparse.Namespace,
    capabilities: ExecutionProviderCapabilities,
    client: ConfiguredExecutionTransport,
) -> dict[str, Any]:
    hold_deadline = capabilities.limits.max_wall_time_ms
    running = freeze_worker_failure_request(
        capabilities,
        "restart-hold",
        cohort_tag=f"{args.cohort_tag}-running",
        max_wall_time_ms=hold_deadline,
    )
    cancel_requested = freeze_worker_failure_request(
        capabilities,
        "restart-hold",
        cohort_tag=f"{args.cohort_tag}-cancel",
        max_wall_time_ms=hold_deadline,
    )
    normal = freeze_fixture_requests(
        capabilities,
        cohort_tag=f"{args.cohort_tag}-normal",
    )[:2]
    frozen = (
        ("running", running[1]),
        ("queued", normal[0][1]),
        ("cancel_requested", cancel_requested[1]),
        ("sentinel", normal[1][1]),
    )
    requests = tuple(
        (name, endpoint_bound_android_cd0_baseline(request, capabilities))
        for name, request in frozen
    )
    _ensure_fixture_artifacts(client, requests)
    return {
        "schema": STATE_SCHEMA,
        "schema_version": 1,
        "stage": "PREPARED",
        "cohort_tag": args.cohort_tag,
        "provider_profile": capabilities.provider_profile,
        "capability_identity": capabilities.capability_identity,
        "requests": {name: request.as_record() for name, request in requests},
        "jobs": {},
        "verified": {},
    }


def _prepare_running_queued(
    args: argparse.Namespace,
    token: str,
    client: ConfiguredExecutionTransport,
    capabilities: ExecutionProviderCapabilities,
    state: dict[str, Any],
) -> dict[str, Any]:
    requests = _load_requests(state, capabilities)
    baseline = _read_worker(args, token, capabilities)
    if baseline.active != 0:
        raise ExecutionProviderError(
            "QUALIFICATION_RESTART_RECOVERY_GATE", "worker already has an active child",
        )
    running_submission = client.submit(requests["running"])
    running = _wait_for_state(
        client, running_submission.job_id, ExecutionLifecycleState.RUNNING,
        timeout=args.timeout, poll=args.poll,
    )
    if client.result(running.job_id) is not None:
        raise ExecutionProviderError(
            "QUALIFICATION_RESULT_PUBLICATION_GATE", "running job published a result",
        )
    held = _read_worker(args, token, capabilities)
    if (
        held.started != baseline.started + 1
        or held.active != 1
        or held.reaped != baseline.reaped
    ):
        raise ExecutionProviderError(
            "QUALIFICATION_RESTART_RECOVERY_GATE", "running child evidence is invalid",
        )
    queued_submission = client.submit(requests["queued"])
    queued = client.status(queued_submission.job_id)
    if queued.state is not ExecutionLifecycleState.QUEUED or client.result(queued.job_id) is not None:
        raise ExecutionProviderError(
            "QUALIFICATION_RESTART_RECOVERY_GATE", "queued job was not durably staged",
        )
    if _read_worker(args, token, capabilities) != held:
        raise ExecutionProviderError(
            "QUALIFICATION_RESTART_RECOVERY_GATE", "queued job changed child lifecycle counts",
        )
    updated = dict(state)
    updated["stage"] = AWAITING_RUNNING_QUEUED
    updated["jobs"] = {
        **state.get("jobs", {}),
        "running": _job_record(running),
        "queued": _job_record(queued),
    }
    return updated


def _verify_running_queued_and_prepare_cancel(
    args: argparse.Namespace,
    token: str,
    client: ConfiguredExecutionTransport,
    capabilities: ExecutionProviderCapabilities,
    state: dict[str, Any],
) -> dict[str, Any]:
    requests = _load_requests(state, capabilities)
    jobs = state.get("jobs")
    if not isinstance(jobs, dict):
        raise ExecutionProviderError(
            "QUALIFICATION_RESTART_RECOVERY_GATE", "restart state job bindings are invalid",
        )
    readiness = _read_worker(args, token, capabilities)
    if readiness.active != 0:
        raise ExecutionProviderError(
            "QUALIFICATION_RESTART_RECOVERY_GATE", "restarted worker has an active child",
        )
    running_report, readiness = _verify_recovered(
        client, capabilities, token, args.endpoint, requests["running"], jobs.get("running", {}),
        expected_prior_state="running", readiness_before=readiness, timeout=args.timeout,
    )
    queued_report, readiness = _verify_recovered(
        client, capabilities, token, args.endpoint, requests["queued"], jobs.get("queued", {}),
        expected_prior_state="queued", readiness_before=readiness, timeout=args.timeout,
    )
    checkpoint = dict(state)
    checkpoint["stage"] = RUNNING_QUEUED_VERIFIED
    checkpoint["verified"] = {
        **state.get("verified", {}),
        "running": running_report,
        "queued": queued_report,
    }
    write_json(args.state, checkpoint)

    submission = client.submit(requests["cancel_requested"])
    running = _wait_for_state(
        client, submission.job_id, ExecutionLifecycleState.RUNNING,
        timeout=args.timeout, poll=args.poll,
    )
    before_cancel = _read_worker(args, token, capabilities)
    if before_cancel.active != 1:
        raise ExecutionProviderError(
            "QUALIFICATION_RESTART_RECOVERY_GATE", "cancel-requested child did not start",
        )
    cancelled = client.cancel(running.job_id)
    if cancelled.state is not ExecutionLifecycleState.CANCEL_REQUESTED:
        raise ExecutionProviderError(
            "QUALIFICATION_RESTART_RECOVERY_GATE", "running job did not enter cancel_requested",
        )
    for _ in range(3):
        time.sleep(max(args.poll, 0.02))
        observed = client.status(running.job_id)
        if (
            observed.state is not ExecutionLifecycleState.CANCEL_REQUESTED
            or client.result(running.job_id) is not None
        ):
            raise ExecutionProviderError(
                "QUALIFICATION_RESTART_RECOVERY_GATE",
                "cancel_requested state was not held for restart",
            )
    if _read_worker(args, token, capabilities) != before_cancel:
        raise ExecutionProviderError(
            "QUALIFICATION_RESTART_RECOVERY_GATE",
            "cancel_requested child terminated before restart",
        )
    checkpoint["stage"] = AWAITING_CANCEL_REQUESTED
    checkpoint["jobs"] = {
        **jobs,
        "cancel_requested": _job_record(cancelled),
    }
    return checkpoint


def _verify_cancel_and_complete(
    args: argparse.Namespace,
    token: str,
    client: ConfiguredExecutionTransport,
    capabilities: ExecutionProviderCapabilities,
    state: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, object]]:
    requests = _load_requests(state, capabilities)
    jobs = state.get("jobs")
    if not isinstance(jobs, dict):
        raise ExecutionProviderError(
            "QUALIFICATION_RESTART_RECOVERY_GATE", "restart state job bindings are invalid",
        )
    readiness = _read_worker(args, token, capabilities)
    if readiness.active != 0:
        raise ExecutionProviderError(
            "QUALIFICATION_RESTART_RECOVERY_GATE", "restarted worker has an active child",
        )
    cancel_report, before_sentinel = _verify_recovered(
        client, capabilities, token, args.endpoint,
        requests["cancel_requested"], jobs.get("cancel_requested", {}),
        expected_prior_state="cancel_requested", readiness_before=readiness,
        timeout=args.timeout,
    )
    sentinel = client.submit(requests["sentinel"])
    sentinel_states = _wait_completed(
        client, capabilities, requests["sentinel"], sentinel.job_id,
        timeout=args.timeout, poll=args.poll,
    )
    final = _read_worker(args, token, capabilities)
    if (
        final.active != 0
        or final.started != before_sentinel.started + 1
        or final.reaped != before_sentinel.reaped + 1
    ):
        raise ExecutionProviderError(
            "QUALIFICATION_RESTART_RECOVERY_GATE",
            "post-restart sentinel child lifecycle counts are invalid",
        )
    verified = {
        **state.get("verified", {}),
        "cancel_requested": cancel_report,
    }
    report = {
        "schema": REPORT_SCHEMA,
        "schema_version": 1,
        "status": "PASSED",
        "cohort_tag": args.cohort_tag,
        "restart_count": 2,
        "states": verified,
        "request_lookup": {
            "preserved_count": 3,
            "conflict_rejected_count": 3,
        },
        "duplicate_execution": {
            "recovered_job_child_starts": 0,
        },
        "result_publication": {
            "failed_results": 0,
            "partial_results": 0,
            "completed_results": 1,
        },
        "post_restart_sentinel": {
            "terminal_state": "completed",
            "observed_states": list(sentinel_states),
            "result_validated": True,
            "child_start_delta": 1,
            "child_reap_delta": 1,
        },
    }
    updated = dict(state)
    updated["stage"] = COMPLETE
    updated["verified"] = verified
    return updated, report


def advance(args: argparse.Namespace) -> str:
    token = os.environ.get(args.auth_token_env)
    if not token:
        raise ExecutionProviderError(
            "QUALIFICATION_AUTH_REQUIRED", "authentication token environment variable is empty",
        )
    client = _client(args, token)
    capabilities = client.capabilities()
    if args.state.exists():
        state = read_json(args.state)
        if (
            state.get("schema") != STATE_SCHEMA
            or state.get("schema_version") != 1
            or state.get("cohort_tag") != args.cohort_tag
            or state.get("provider_profile") != capabilities.provider_profile
            or state.get("capability_identity") != capabilities.capability_identity
        ):
            raise ExecutionProviderError(
                "QUALIFICATION_RESTART_RECOVERY_GATE",
                "restart state is not bound to this campaign and endpoint",
            )
    else:
        if args.output.exists():
            raise ExecutionProviderError(
                "QUALIFICATION_OUTPUT_EXISTS", "final report already exists",
            )
        state = _new_state(args, capabilities, client)
        write_json(args.state, state)

    stage = state.get("stage")
    if stage == "PREPARED":
        state = _prepare_running_queued(args, token, client, capabilities, state)
        write_json(args.state, state)
        return "nonterminal_restart=RESTART_REQUIRED phase=running-queued running=1 queued=1"
    if stage == AWAITING_RUNNING_QUEUED:
        state = _verify_running_queued_and_prepare_cancel(
            args, token, client, capabilities, state,
        )
        write_json(args.state, state)
        return "nonterminal_restart=RESTART_REQUIRED phase=cancel-requested verified=2"
    if stage == RUNNING_QUEUED_VERIFIED:
        state = _verify_running_queued_and_prepare_cancel(
            args, token, client, capabilities, state,
        )
        write_json(args.state, state)
        return "nonterminal_restart=RESTART_REQUIRED phase=cancel-requested verified=2"
    if stage == AWAITING_CANCEL_REQUESTED:
        if args.output.exists():
            raise ExecutionProviderError(
                "QUALIFICATION_OUTPUT_EXISTS", "final report already exists",
            )
        state, report = _verify_cancel_and_complete(
            args, token, client, capabilities, state,
        )
        write_json(args.state, state)
        write_json(args.output, report)
        return (
            "nonterminal_restart=PASSED recovered=3 lookup_preserved=3 "
            "conflicts_rejected=3 duplicate_child_starts=0 partial_results=0"
        )
    if stage == COMPLETE:
        raise ExecutionProviderError(
            "QUALIFICATION_OUTPUT_EXISTS", "restart campaign is already complete",
        )
    raise ExecutionProviderError(
        "QUALIFICATION_RESTART_RECOVERY_GATE", "restart campaign stage is invalid",
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--endpoint", required=True)
    parser.add_argument("--profile", default=PROFILE)
    parser.add_argument("--auth-token-env", required=True)
    parser.add_argument("--cohort-tag", required=True)
    parser.add_argument("--state", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--timeout", type=float, default=10.0)
    parser.add_argument("--poll", type=float, default=0.01)
    args = parser.parse_args(argv)
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,30}", args.cohort_tag):
        parser.error("--cohort-tag must be 1-31 ASCII letters, digits, dots, underscores, or hyphens")
    if args.timeout <= 0.0 or args.poll <= 0.0 or args.poll > args.timeout:
        parser.error("--timeout and --poll must define a positive bounded polling interval")
    try:
        print(advance(args))
        return 0
    except (ExecutionProviderError, OSError, ValueError) as error:
        if isinstance(error, ExecutionProviderError):
            reason, label = error.reason_code, error.short_label
        else:
            reason, label = "QUALIFICATION_RESTART_RECOVERY_GATE", str(error)
        print(f"nonterminal_restart=FAILED reason={reason} label={label}")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

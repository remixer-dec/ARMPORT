"""Prove the remaining Android CD1 lifecycle guarantees.

Run once to stage a short-retention completion plus a held/queued pair. Run the
same command again before manually restarting the app; that invocation observes
endpoint loss and recovery, then writes the final bounded report.
"""

from __future__ import annotations

import argparse
from dataclasses import replace
import os
from pathlib import Path
import re
import time
from typing import Any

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
from armport_android_cd1_nonterminal_restart_check import _conflicting_submit
from armport_android_fixture_cases import (
    PROFILE,
    freeze_fixture_requests,
    freeze_worker_failure_request,
)


STATE_SCHEMA = "armport_android_cd1_lifecycle_remaining_state"
REPORT_SCHEMA = "armport_android_cd1_lifecycle_remaining_gate"
PREPARED = "PREPARED"
AWAITING_ENDPOINT_LOSS = "AWAITING_ENDPOINT_LOSS"
ENDPOINT_LOSS_OBSERVED = "ENDPOINT_LOSS_OBSERVED"
COMPLETE = "COMPLETE"


def _client(args: argparse.Namespace, token: str) -> ConfiguredExecutionTransport:
    return ConfiguredExecutionTransport(
        args.endpoint,
        profile=args.profile,
        auth_token=token,
        connect_timeout=min(args.timeout, 0.5),
        upload_timeout=min(args.timeout, 5.0),
        queue_timeout=min(args.timeout, 2.0),
        execution_timeout=args.timeout,
        download_timeout=min(args.timeout, 5.0),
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
        if lifecycle.state.terminal:
            raise ExecutionProviderError(
                "QUALIFICATION_LIFECYCLE_GATE",
                f"job became {lifecycle.state.value} before {expected.value}",
            )
        if time.monotonic() >= deadline:
            raise ExecutionProviderError(
                "QUALIFICATION_LIFECYCLE_GATE",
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
) -> Any:
    lifecycle = _wait_for_state(
        client, job_id, ExecutionLifecycleState.COMPLETED,
        timeout=timeout, poll=poll,
    )
    result = client.result(job_id)
    if result is None:
        raise ExecutionProviderError(
            "QUALIFICATION_RESULT_PUBLICATION_GATE", "completed job has no result",
        )
    validate_job_result_binding(
        request,
        result,
        job_id=job_id,
        max_response_bytes=capabilities.limits.max_response_bytes,
        capabilities=capabilities,
    )
    return lifecycle, result


def _job_number(job_id: str) -> int:
    match = re.fullmatch(r"job-([0-9]{8,19})", job_id)
    if match is None:
        raise ExecutionProviderError(
            "QUALIFICATION_JOB_ID_GATE", "worker returned an invalid job ID",
        )
    return int(match.group(1))


def _with_limits(request: ExecutionJobRequest, limits: Any) -> ExecutionJobRequest:
    """Reidentify one endpoint-bound request after narrowing its limits."""

    return ExecutionJobRequest.create(
        provider_profile=request.provider_profile,
        provider_identity=request.provider_identity,
        capability_identity=request.capability_identity,
        side=request.side,
        case_envelope=request.case_envelope,
        limits=limits,
        network_access=request.network_access,
        side_effect_classes=request.side_effect_classes,
    )


def _load_requests(
    state: dict[str, Any],
    capabilities: ExecutionProviderCapabilities,
) -> dict[str, ExecutionJobRequest]:
    records = state.get("requests")
    expected = {"retention", "blocker", "poll_target", "sentinel"}
    if not isinstance(records, dict) or set(records) != expected:
        raise ExecutionProviderError(
            "QUALIFICATION_LIFECYCLE_GATE", "lifecycle request cohort is invalid",
        )
    requests = {
        name: ExecutionJobRequest.from_record(
            record, max_bytes=capabilities.limits.max_request_bytes,
        )
        for name, record in records.items()
    }
    if any(
        request.provider_profile != capabilities.provider_profile
        or request.capability_identity != capabilities.capability_identity
        for request in requests.values()
    ):
        raise ExecutionProviderError(
            "QUALIFICATION_LIFECYCLE_GATE",
            "lifecycle cohort is not bound to the current endpoint",
        )
    return requests


def _new_state(
    args: argparse.Namespace,
    client: ConfiguredExecutionTransport,
    capabilities: ExecutionProviderCapabilities,
) -> dict[str, Any]:
    retention_limits = replace(
        capabilities.limits,
        retained_job_lifetime_s=args.retention_seconds,
    )
    retention = freeze_fixture_requests(
        capabilities,
        cohort_tag=f"{args.cohort_tag}-retain",
    )[0][1]
    blocker = freeze_worker_failure_request(
        capabilities,
        "restart-hold",
        cohort_tag=f"{args.cohort_tag}-block",
        max_wall_time_ms=capabilities.limits.max_wall_time_ms,
    )[1]
    normal = freeze_fixture_requests(
        capabilities,
        cohort_tag=f"{args.cohort_tag}-normal",
    )[:2]
    frozen = {
        "retention": retention,
        "blocker": blocker,
        "poll_target": normal[0][1],
        "sentinel": normal[1][1],
    }
    requests = {
        name: endpoint_bound_android_cd0_baseline(request, capabilities)
        for name, request in frozen.items()
    }
    requests["retention"] = _with_limits(requests["retention"], retention_limits)
    if requests["retention"].limits.retained_job_lifetime_s != args.retention_seconds:
        raise ExecutionProviderError(
            "QUALIFICATION_RETENTION_GATE", "short retention limit was not frozen",
        )
    _ensure_fixture_artifacts(client, tuple(requests.items()))
    return {
        "schema": STATE_SCHEMA,
        "schema_version": 1,
        "stage": PREPARED,
        "cohort_tag": args.cohort_tag,
        "provider_profile": capabilities.provider_profile,
        "capability_identity": capabilities.capability_identity,
        "requests": {name: request.as_record() for name, request in requests.items()},
        "jobs": {},
    }


def _prepare(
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
            "QUALIFICATION_LIFECYCLE_GATE", "worker already has an active child",
        )

    retention_submission = client.submit(requests["retention"])
    retention_lifecycle, _ = _wait_completed(
        client, capabilities, requests["retention"], retention_submission.job_id,
        timeout=args.timeout, poll=args.poll,
    )
    after_retention = _read_worker(args, token, capabilities)
    if (
        after_retention.started != baseline.started + 1
        or after_retention.reaped != baseline.reaped + 1
        or after_retention.active != 0
    ):
        raise ExecutionProviderError(
            "QUALIFICATION_LIFECYCLE_GATE", "retention job child evidence is invalid",
        )

    blocker_submission = client.submit(requests["blocker"])
    blocker = _wait_for_state(
        client, blocker_submission.job_id, ExecutionLifecycleState.RUNNING,
        timeout=args.timeout, poll=args.poll,
    )
    held = _read_worker(args, token, capabilities)
    if (
        held.started != after_retention.started + 1
        or held.reaped != after_retention.reaped
        or held.active != 1
    ):
        raise ExecutionProviderError(
            "QUALIFICATION_LIFECYCLE_GATE", "polling blocker child evidence is invalid",
        )

    poll_submission = client.submit(requests["poll_target"])
    for _ in range(args.poll_samples):
        lifecycle = client.status(poll_submission.job_id)
        if (
            lifecycle.state is not ExecutionLifecycleState.QUEUED
            or client.result(poll_submission.job_id) is not None
        ):
            raise ExecutionProviderError(
                "QUALIFICATION_READ_ONLY_POLL_GATE",
                "polling changed the queued job or published a result",
            )
    if _read_worker(args, token, capabilities) != held:
        raise ExecutionProviderError(
            "QUALIFICATION_READ_ONLY_POLL_GATE", "polling changed child lifecycle counts",
        )
    cancelled = client.cancel(poll_submission.job_id)
    if (
        cancelled.state is not ExecutionLifecycleState.CANCELLED
        or client.result(poll_submission.job_id) is not None
    ):
        raise ExecutionProviderError(
            "QUALIFICATION_LIFECYCLE_GATE", "queued poll target did not cancel cleanly",
        )

    updated = dict(state)
    updated["stage"] = AWAITING_ENDPOINT_LOSS
    updated["jobs"] = {
        "retention": {
            "job_id": retention_lifecycle.job_id,
            "restart_generation": retention_lifecycle.restart_generation,
        },
        "blocker": {
            "job_id": blocker.job_id,
            "restart_generation": blocker.restart_generation,
        },
        "poll_target": {
            "job_id": cancelled.job_id,
            "restart_generation": cancelled.restart_generation,
        },
    }
    return updated


def _require_transport_loss(error: ExecutionProviderError) -> bool:
    return error.reason_code == "TRANSPORT_UNAVAILABLE"


def _observe_endpoint_restart(
    args: argparse.Namespace,
    token: str,
    client: ConfiguredExecutionTransport,
    capabilities: ExecutionProviderCapabilities,
    state: dict[str, Any],
) -> tuple[ExecutionProviderCapabilities, dict[str, Any]]:
    stage = state.get("stage")
    if stage == AWAITING_ENDPOINT_LOSS:
        print("lifecycle_remaining=WAITING_FOR_ENDPOINT_LOSS restart_app_now=1", flush=True)
        deadline = time.monotonic() + args.restart_timeout
        while True:
            try:
                client.capabilities()
            except ExecutionProviderError as error:
                if not _require_transport_loss(error):
                    raise
                updated = dict(state)
                updated["stage"] = ENDPOINT_LOSS_OBSERVED
                write_json(args.state, updated)
                state = updated
                print("lifecycle_remaining=ENDPOINT_LOSS_OBSERVED", flush=True)
                break
            if time.monotonic() >= deadline:
                raise ExecutionProviderError(
                    "QUALIFICATION_ENDPOINT_LOSS_GATE", "endpoint loss was not observed in time",
                )
            time.sleep(args.monitor_poll)

    deadline = time.monotonic() + args.restart_timeout
    stable_probes = 0
    recovered: ExecutionProviderCapabilities | None = None
    while True:
        try:
            recovered = client.capabilities()
            _read_worker(args, token, recovered)
        except ExecutionProviderError as error:
            if not _require_transport_loss(error):
                raise
            stable_probes = 0
        else:
            if (
                recovered.provider_profile != capabilities.provider_profile
                or recovered.capability_identity != capabilities.capability_identity
            ):
                raise ExecutionProviderError(
                    "QUALIFICATION_ENDPOINT_LOSS_GATE",
                    "recovered endpoint capability binding changed",
                )
            stable_probes += 1
            if stable_probes >= args.recovery_stable_probes:
                return recovered, state
        if time.monotonic() >= deadline:
            raise ExecutionProviderError(
                "QUALIFICATION_ENDPOINT_LOSS_GATE", "endpoint did not recover in time",
            )
        time.sleep(args.monitor_poll)


def _jobs(state: dict[str, Any]) -> dict[str, dict[str, Any]]:
    jobs = state.get("jobs")
    if not isinstance(jobs, dict) or set(jobs) != {"retention", "blocker", "poll_target"}:
        raise ExecutionProviderError(
            "QUALIFICATION_LIFECYCLE_GATE", "prepared job bindings are invalid",
        )
    for record in jobs.values():
        if (
            not isinstance(record, dict)
            or not isinstance(record.get("job_id"), str)
            or type(record.get("restart_generation")) is not int
        ):
            raise ExecutionProviderError(
                "QUALIFICATION_LIFECYCLE_GATE", "prepared job binding is invalid",
            )
    return jobs


def _wait_for_retention_expiry(
    args: argparse.Namespace,
    client: ConfiguredExecutionTransport,
    request: ExecutionJobRequest,
    expected_job_id: str,
) -> None:
    deadline = time.monotonic() + args.retention_wait
    while True:
        try:
            duplicate = client.submit(request)
        except ExecutionProviderError as error:
            if error.reason_code == "REQUEST_RETENTION_EXPIRED":
                return
            raise
        if duplicate.job_id != expected_job_id:
            raise ExecutionProviderError(
                "QUALIFICATION_RETENTION_GATE",
                "expired request was implicitly rerun under a new job ID",
            )
        if time.monotonic() >= deadline:
            raise ExecutionProviderError(
                "QUALIFICATION_RETENTION_GATE", "request retention did not expire in time",
            )
        time.sleep(args.monitor_poll)


def _verify_after_restart(
    args: argparse.Namespace,
    token: str,
    client: ConfiguredExecutionTransport,
    capabilities: ExecutionProviderCapabilities,
    state: dict[str, Any],
) -> tuple[dict[str, Any], dict[str, Any]]:
    requests = _load_requests(state, capabilities)
    jobs = _jobs(state)
    baseline = _read_worker(args, token, capabilities)
    if baseline.active != 0:
        raise ExecutionProviderError(
            "QUALIFICATION_LIFECYCLE_GATE", "restarted worker has an active child",
        )

    blocker = client.status(jobs["blocker"]["job_id"])
    if (
        blocker.state is not ExecutionLifecycleState.FAILED
        or blocker.reason_code != "CONTROL_PROCESS_RESTARTED"
        or blocker.restart_generation <= jobs["blocker"]["restart_generation"]
    ):
        raise ExecutionProviderError(
            "QUALIFICATION_ENDPOINT_LOSS_GATE", "running blocker did not recover fail-closed",
        )
    poll_target = client.status(jobs["poll_target"]["job_id"])
    if poll_target.state is not ExecutionLifecycleState.CANCELLED:
        raise ExecutionProviderError(
            "QUALIFICATION_ENDPOINT_LOSS_GATE", "cancelled poll target changed after restart",
        )

    for name, lifecycle in (("blocker", blocker), ("poll_target", poll_target)):
        duplicate = client.submit(requests[name])
        if duplicate.job_id != lifecycle.job_id or duplicate.lifecycle.state is not lifecycle.state:
            raise ExecutionProviderError(
                "QUALIFICATION_RESTART_LOOKUP_GATE",
                f"{name} duplicate did not preserve the recovered job",
            )
        _conflicting_submit(
            args.endpoint,
            token,
            requests[name],
            timeout=min(args.timeout, 5.0),
            response_limit=capabilities.limits.max_response_bytes,
        )
    after_lookup = _read_worker(args, token, capabilities)
    if after_lookup != baseline:
        raise ExecutionProviderError(
            "QUALIFICATION_RESTART_LOOKUP_GATE",
            "post-restart duplicate or conflict started a child",
        )

    _wait_for_retention_expiry(
        args,
        client,
        requests["retention"],
        jobs["retention"]["job_id"],
    )
    after_expiry = _read_worker(args, token, capabilities)
    if after_expiry != baseline:
        raise ExecutionProviderError(
            "QUALIFICATION_RETENTION_GATE", "retention lookup started a child",
        )

    prior_numbers = [
        _job_number(jobs[name]["job_id"])
        for name in ("retention", "blocker", "poll_target")
    ]
    if prior_numbers != sorted(prior_numbers) or len(set(prior_numbers)) != 3:
        raise ExecutionProviderError(
            "QUALIFICATION_JOB_ID_GATE", "prepared job IDs were not strictly monotonic",
        )
    sentinel_submission = client.submit(requests["sentinel"])
    sentinel_number = _job_number(sentinel_submission.job_id)
    if sentinel_number <= max(prior_numbers):
        raise ExecutionProviderError(
            "QUALIFICATION_JOB_ID_GATE", "post-restart job ID was reused or regressed",
        )
    _, sentinel_result = _wait_completed(
        client,
        capabilities,
        requests["sentinel"],
        sentinel_submission.job_id,
        timeout=args.timeout,
        poll=args.poll,
    )
    after_sentinel = _read_worker(args, token, capabilities)
    if (
        after_sentinel.started != baseline.started + 1
        or after_sentinel.reaped != baseline.reaped + 1
        or after_sentinel.active != 0
    ):
        raise ExecutionProviderError(
            "QUALIFICATION_JOB_ID_GATE", "post-restart sentinel child evidence is invalid",
        )

    expected_result = sentinel_result.as_record()
    for _ in range(args.poll_samples):
        lifecycle = client.status(sentinel_submission.job_id)
        result = client.result(sentinel_submission.job_id)
        if (
            lifecycle.state is not ExecutionLifecycleState.COMPLETED
            or result is None
            or result.as_record() != expected_result
        ):
            raise ExecutionProviderError(
                "QUALIFICATION_READ_ONLY_POLL_GATE",
                "terminal polling changed lifecycle or result bytes",
            )
    if _read_worker(args, token, capabilities) != after_sentinel:
        raise ExecutionProviderError(
            "QUALIFICATION_READ_ONLY_POLL_GATE",
            "terminal polling changed child lifecycle counts",
        )

    report = {
        "schema": REPORT_SCHEMA,
        "schema_version": 1,
        "status": "PASSED",
        "cohort_tag": args.cohort_tag,
        "endpoint_loss": {
            "observed": True,
            "recovered": True,
            "capability_binding_preserved": True,
        },
        "retention": {
            "expired_request_count": 1,
            "expired_submit_reason": "REQUEST_RETENTION_EXPIRED",
            "implicit_reruns": 0,
            "child_start_delta": 0,
        },
        "job_ids": {
            "observed_count": 4,
            "strictly_monotonic": True,
            "reused_count": 0,
        },
        "read_only_polling": {
            "queued_poll_count": args.poll_samples,
            "terminal_poll_count": args.poll_samples,
            "state_mutations": 0,
            "child_start_delta": 0,
        },
        "post_restart_lookup": {
            "preserved_count": 2,
            "conflict_rejected_count": 2,
            "duplicate_child_start_delta": 0,
        },
        "post_restart_sentinel": {
            "terminal_state": "completed",
            "result_validated": True,
            "child_start_delta": 1,
            "child_reap_delta": 1,
        },
    }
    updated = dict(state)
    updated["stage"] = COMPLETE
    return updated, report


def advance(args: argparse.Namespace) -> str:
    token = os.environ.get(args.auth_token_env)
    if not token:
        raise ExecutionProviderError(
            "QUALIFICATION_AUTH_REQUIRED", "authentication token environment variable is empty",
        )
    client = _client(args, token)
    capabilities = client.capabilities()
    if args.retention_seconds > capabilities.limits.retained_job_lifetime_s:
        raise ExecutionProviderError(
            "QUALIFICATION_RETENTION_GATE",
            "requested retention duration exceeds the endpoint capability",
        )

    if args.state.exists():
        state = read_json(args.state)
        if (
            not isinstance(state, dict)
            or state.get("schema") != STATE_SCHEMA
            or state.get("schema_version") != 1
            or state.get("cohort_tag") != args.cohort_tag
            or state.get("provider_profile") != capabilities.provider_profile
            or state.get("capability_identity") != capabilities.capability_identity
        ):
            raise ExecutionProviderError(
                "QUALIFICATION_LIFECYCLE_GATE",
                "lifecycle state is not bound to this campaign and endpoint",
            )
    else:
        if args.output.exists():
            raise ExecutionProviderError(
                "QUALIFICATION_OUTPUT_EXISTS", "final report already exists",
            )
        state = _new_state(args, client, capabilities)
        write_json(args.state, state)

    stage = state.get("stage")
    if stage == PREPARED:
        state = _prepare(args, token, client, capabilities, state)
        write_json(args.state, state)
        return (
            "lifecycle_remaining=RESTART_MONITOR_REQUIRED "
            f"queued_polls={args.poll_samples} retention_seconds={args.retention_seconds}"
        )
    if stage in {AWAITING_ENDPOINT_LOSS, ENDPOINT_LOSS_OBSERVED}:
        capabilities, state = _observe_endpoint_restart(
            args, token, client, capabilities, state,
        )
        if args.output.exists():
            raise ExecutionProviderError(
                "QUALIFICATION_OUTPUT_EXISTS", "final report already exists",
            )
        state, report = _verify_after_restart(
            args, token, client, capabilities, state,
        )
        write_json(args.state, state)
        write_json(args.output, report)
        return (
            "lifecycle_remaining=PASSED endpoint_loss=1 expired=1 "
            "job_ids_monotonic=1 polling_mutations=0 lookup_preserved=2"
        )
    if stage == COMPLETE:
        raise ExecutionProviderError(
            "QUALIFICATION_OUTPUT_EXISTS", "lifecycle campaign is already complete",
        )
    raise ExecutionProviderError(
        "QUALIFICATION_LIFECYCLE_GATE", "lifecycle campaign stage is invalid",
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
    parser.add_argument("--poll-samples", type=int, default=20)
    parser.add_argument("--retention-seconds", type=int, default=8)
    parser.add_argument("--retention-wait", type=float, default=30.0)
    parser.add_argument("--restart-timeout", type=float, default=180.0)
    parser.add_argument("--monitor-poll", type=float, default=0.1)
    parser.add_argument("--recovery-stable-probes", type=int, default=20)
    args = parser.parse_args(argv)
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,23}", args.cohort_tag):
        parser.error("--cohort-tag must be 1-24 ASCII letters, digits, dots, underscores, or hyphens")
    if (
        args.timeout <= 0.0
        or args.poll <= 0.0
        or args.poll > args.timeout
        or args.poll_samples <= 0
        or args.retention_seconds <= 0
        or args.retention_wait <= 0.0
        or args.restart_timeout <= 0.0
        or args.monitor_poll <= 0.0
        or args.recovery_stable_probes <= 0
    ):
        parser.error("lifecycle timing and sample arguments must be positive and bounded")
    try:
        print(advance(args))
        return 0
    except (ExecutionProviderError, OSError, ValueError) as error:
        if isinstance(error, ExecutionProviderError):
            reason, label = error.reason_code, error.short_label
        else:
            reason, label = "QUALIFICATION_LIFECYCLE_GATE", str(error)
        print(f"lifecycle_remaining=FAILED reason={reason} label={label}")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

"""Run the Android CD1 timeout/crash recovery gate over the authenticated endpoint.

The complete cohort is frozen before submission. Each controlled failed helper
must be reaped before FAILED is observable, must publish no result, and must be
followed by a distinct ordinary fixture job that completes with a bound result.
"""

from __future__ import annotations

import argparse
import os
import re
import time
from pathlib import Path
from typing import Any

from armport.android_cd0_admission import endpoint_bound_android_cd0_baseline
from armport.execution_provider import (
    ExecutionLifecycleState,
    ExecutionProviderCapabilities,
    ExecutionProviderError,
    validate_job_result_binding,
)
from armport.io import write_json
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
TERMINAL = {
    ExecutionLifecycleState.COMPLETED,
    ExecutionLifecycleState.FAILED,
    ExecutionLifecycleState.CANCELLED,
}


def _wait_failed(
    client: ConfiguredExecutionTransport,
    job_id: str,
    *,
    expected_reason: str,
    timeout: float,
    poll: float,
) -> tuple[tuple[str, ...], int]:
    deadline = time.monotonic() + timeout
    states: list[str] = []
    result_checks = 0
    while True:
        lifecycle = client.status(job_id)
        if not states or states[-1] != lifecycle.state.value:
            states.append(lifecycle.state.value)
        if client.result(job_id) is not None:
            raise ExecutionProviderError(
                "QUALIFICATION_RESULT_PUBLICATION_GATE",
                "timeout or crash job published result bytes",
            )
        result_checks += 1
        if lifecycle.state in TERMINAL:
            if (
                lifecycle.state is not ExecutionLifecycleState.FAILED
                or lifecycle.reason_code != expected_reason
            ):
                raise ExecutionProviderError(
                    "QUALIFICATION_FAILURE_RECOVERY_GATE",
                    f"controlled failure reached {lifecycle.state.value} with an unexpected reason",
                )
            return tuple(states), result_checks
        if time.monotonic() >= deadline:
            raise ExecutionProviderError(
                "QUALIFICATION_FAILURE_RECOVERY_GATE",
                "controlled failure did not become terminal in time",
            )
        time.sleep(poll)


def _wait_completed(
    client: ConfiguredExecutionTransport,
    capabilities: ExecutionProviderCapabilities,
    request: Any,
    job_id: str,
    *,
    timeout: float,
    poll: float,
) -> tuple[tuple[str, ...], int]:
    deadline = time.monotonic() + timeout
    states: list[str] = []
    unpublished_checks = 0
    while True:
        lifecycle = client.status(job_id)
        if not states or states[-1] != lifecycle.state.value:
            states.append(lifecycle.state.value)
        if lifecycle.state is ExecutionLifecycleState.COMPLETED:
            result = client.result(job_id)
            if result is None:
                raise ExecutionProviderError(
                    "QUALIFICATION_RESULT_PUBLICATION_GATE",
                    "completed recovery job has no result",
                )
            validate_job_result_binding(
                request,
                result,
                job_id=job_id,
                max_response_bytes=capabilities.limits.max_response_bytes,
                capabilities=capabilities,
            )
            return tuple(states), unpublished_checks
        observed = client.result(job_id)
        if observed is not None:
            confirmed = client.status(job_id)
            if confirmed.state is not ExecutionLifecycleState.COMPLETED:
                raise ExecutionProviderError(
                    "QUALIFICATION_RESULT_PUBLICATION_GATE",
                    "non-completed recovery job published result bytes",
                )
            validate_job_result_binding(
                request,
                observed,
                job_id=job_id,
                max_response_bytes=capabilities.limits.max_response_bytes,
                capabilities=capabilities,
            )
            if not states or states[-1] != confirmed.state.value:
                states.append(confirmed.state.value)
            return tuple(states), unpublished_checks
        unpublished_checks += 1
        if lifecycle.state in TERMINAL:
            raise ExecutionProviderError(
                "QUALIFICATION_FAILURE_RECOVERY_GATE",
                "ordinary recovery job did not complete",
            )
        if time.monotonic() >= deadline:
            raise ExecutionProviderError(
                "QUALIFICATION_FAILURE_RECOVERY_GATE",
                "ordinary recovery job did not become terminal in time",
            )
        time.sleep(poll)


def _expect_counts(
    current: ChildLifecycle,
    baseline: ChildLifecycle,
    *,
    started: int,
    timed_out: int,
    crashed: int,
    label: str,
) -> None:
    if (
        current.active != 0
        or current.started != baseline.started + started
        or current.reaped != baseline.reaped + started
        or current.cancelled_reaped != baseline.cancelled_reaped
        or current.timed_out_reaped != baseline.timed_out_reaped + timed_out
        or current.crashed_reaped != baseline.crashed_reaped + crashed
    ):
        raise ExecutionProviderError(
            "QUALIFICATION_FAILURE_RECOVERY_GATE",
            f"child lifecycle counts disagree after {label}",
        )


def run_gate(args: argparse.Namespace) -> dict[str, object]:
    token = os.environ.get(args.auth_token_env)
    if not token:
        raise ExecutionProviderError(
            "QUALIFICATION_AUTH_REQUIRED",
            "authentication token environment variable is empty",
        )
    client = ConfiguredExecutionTransport(
        args.endpoint,
        profile=args.profile,
        auth_token=token,
        connect_timeout=min(args.timeout, 5.0),
        upload_timeout=min(args.timeout, 5.0),
        queue_timeout=min(args.timeout, 5.0),
        execution_timeout=args.timeout,
    )
    capabilities = client.capabilities()
    crash_wall_time = min(2000, capabilities.limits.max_wall_time_ms)
    timeout_item = freeze_worker_failure_request(
        capabilities,
        "timeout",
        cohort_tag=args.cohort_tag,
        max_wall_time_ms=args.timeout_job_ms,
    )
    crash_item = freeze_worker_failure_request(
        capabilities,
        "crash",
        cohort_tag=args.cohort_tag,
        max_wall_time_ms=crash_wall_time,
    )
    successes = freeze_fixture_requests(
        capabilities,
        cohort_tag=f"{args.cohort_tag}-recovery",
    )[:2]
    frozen = (timeout_item, successes[0], crash_item, successes[1])
    requests = tuple(
        (label, endpoint_bound_android_cd0_baseline(request, capabilities))
        for label, request in frozen
    )
    _ensure_fixture_artifacts(client, requests)

    baseline = _readiness(
        args.endpoint,
        token,
        timeout=min(args.timeout, 5.0),
        response_limit=capabilities.limits.max_response_bytes,
    )
    if baseline.active != 0:
        raise ExecutionProviderError(
            "QUALIFICATION_FAILURE_RECOVERY_GATE",
            "worker already has an active child",
        )

    timeout_submission = client.submit(requests[0][1])
    timeout_states, failed_checks_1 = _wait_failed(
        client,
        timeout_submission.job_id,
        expected_reason="EXECUTION_TIMEOUT",
        timeout=args.timeout,
        poll=args.poll,
    )
    after_timeout = _readiness(
        args.endpoint, token, timeout=min(args.timeout, 5.0),
        response_limit=capabilities.limits.max_response_bytes,
    )
    _expect_counts(
        after_timeout, baseline, started=1, timed_out=1, crashed=0, label="timeout",
    )

    first_success = client.submit(requests[1][1])
    first_success_states, success_checks_1 = _wait_completed(
        client, capabilities, requests[1][1], first_success.job_id,
        timeout=args.timeout, poll=args.poll,
    )
    after_first_success = _readiness(
        args.endpoint, token, timeout=min(args.timeout, 5.0),
        response_limit=capabilities.limits.max_response_bytes,
    )
    _expect_counts(
        after_first_success, baseline, started=2, timed_out=1, crashed=0,
        label="post-timeout recovery",
    )

    crash_submission = client.submit(requests[2][1])
    crash_states, failed_checks_2 = _wait_failed(
        client,
        crash_submission.job_id,
        expected_reason="WORKER_EXECUTION_FAILURE",
        timeout=args.timeout,
        poll=args.poll,
    )
    after_crash = _readiness(
        args.endpoint, token, timeout=min(args.timeout, 5.0),
        response_limit=capabilities.limits.max_response_bytes,
    )
    _expect_counts(
        after_crash, baseline, started=3, timed_out=1, crashed=1, label="crash",
    )

    second_success = client.submit(requests[3][1])
    second_success_states, success_checks_2 = _wait_completed(
        client, capabilities, requests[3][1], second_success.job_id,
        timeout=args.timeout, poll=args.poll,
    )
    final = _readiness(
        args.endpoint, token, timeout=min(args.timeout, 5.0),
        response_limit=capabilities.limits.max_response_bytes,
    )
    _expect_counts(
        final, baseline, started=4, timed_out=1, crashed=1,
        label="post-crash recovery",
    )

    return {
        "schema": "armport_android_cd1_failure_recovery_gate",
        "schema_version": 1,
        "status": "PASSED",
        "cohort_tag": args.cohort_tag,
        "timeout": {
            "terminal_state": "failed",
            "reason_code": "EXECUTION_TIMEOUT",
            "observed_states": list(timeout_states),
            "child_start_delta": 1,
            "child_reap_delta": 1,
            "timeout_reap_delta": 1,
            "result_published": False,
        },
        "post_timeout": {
            "terminal_state": "completed",
            "observed_states": list(first_success_states),
            "result_validated": True,
        },
        "crash": {
            "terminal_state": "failed",
            "reason_code": "WORKER_EXECUTION_FAILURE",
            "observed_states": list(crash_states),
            "child_start_delta": 1,
            "child_reap_delta": 1,
            "crash_reap_delta": 1,
            "result_published": False,
        },
        "post_crash": {
            "terminal_state": "completed",
            "observed_states": list(second_success_states),
            "result_validated": True,
        },
        "result_publication": {
            "failed_job_checks": failed_checks_1 + failed_checks_2,
            "successful_nonterminal_checks": success_checks_1 + success_checks_2,
            "partial_results": 0,
            "completed_results": 2,
        },
        "child_totals": {
            "started_delta": final.started - baseline.started,
            "reaped_delta": final.reaped - baseline.reaped,
            "active_at_terminal": final.active,
            "timeout_reaped_delta": final.timed_out_reaped - baseline.timed_out_reaped,
            "crashed_reaped_delta": final.crashed_reaped - baseline.crashed_reaped,
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--endpoint", required=True)
    parser.add_argument("--profile", default=PROFILE)
    parser.add_argument("--auth-token-env", required=True)
    parser.add_argument("--cohort-tag", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--timeout-job-ms", type=int, default=250)
    parser.add_argument("--timeout", type=float, default=10.0)
    parser.add_argument("--poll", type=float, default=0.01)
    args = parser.parse_args(argv)
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,30}", args.cohort_tag):
        parser.error("--cohort-tag must be 1-31 ASCII letters, digits, dots, underscores, or hyphens")
    if args.timeout <= 0.0 or args.poll <= 0.0 or args.poll > args.timeout:
        parser.error("--timeout and --poll must define a positive bounded polling interval")
    if args.timeout_job_ms not in range(50, 1001):
        parser.error("--timeout-job-ms must be between 50 and 1000")
    if args.output.exists():
        parser.error("--output already exists; use a fresh evidence path")
    try:
        report = run_gate(args)
        write_json(args.output, report)
        print(
            "cd1_failure_recovery=PASSED timeout_reaped=1 crash_reaped=1 "
            "follow_up_completed=2 partial_results=0"
        )
        return 0
    except (ExecutionProviderError, ValueError) as error:
        if isinstance(error, ExecutionProviderError):
            reason, label = error.reason_code, error.short_label
        else:
            reason, label = "QUALIFICATION_CASE_INVALID", str(error)
        print(f"cd1_failure_recovery=FAILED reason={reason} label={label}")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

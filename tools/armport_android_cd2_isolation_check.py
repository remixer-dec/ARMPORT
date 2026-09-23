"""Run the Android CD2 forward/reverse B-after-A isolation gate.

The entire cohort is frozen before submission. Each B result is compared byte
for byte with its direction's fresh-child baseline, while native audit counters
prove that B began with clean helper globals, TLS, constructors, private memory,
and descriptors. A covers success, controlled failure, cancellation, and crash.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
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
FORWARD_OUTCOMES = ("success", "failure", "cancelled", "crash")
REVERSE_OUTCOMES = tuple(reversed(FORWARD_OUTCOMES))


@dataclass(frozen=True, slots=True)
class IsolationCase:
    direction: str
    outcome: str
    a_request: Any
    b_request: Any


def _bound(request: Any, capabilities: ExecutionProviderCapabilities) -> Any:
    return endpoint_bound_android_cd0_baseline(request, capabilities)


def _fixture_request(
    capabilities: ExecutionProviderCapabilities,
    *,
    cohort_tag: str,
    label: str,
) -> Any:
    by_label = dict(freeze_fixture_requests(capabilities, cohort_tag=cohort_tag))
    return by_label[label]


def _a_request(
    capabilities: ExecutionProviderCapabilities,
    *,
    cohort_tag: str,
    outcome: str,
) -> Any:
    mode = {
        "success": "isolation-success",
        "failure": "failure",
        "cancelled": "timeout",
        "crash": "crash",
    }[outcome]
    _, request = freeze_worker_failure_request(
        capabilities,
        mode,
        cohort_tag=cohort_tag,
        max_wall_time_ms=min(5000, capabilities.limits.max_wall_time_ms),
    )
    return request


def _freeze_cohort(
    capabilities: ExecutionProviderCapabilities,
    cohort_tag: str,
) -> tuple[dict[str, Any], tuple[IsolationCase, ...]]:
    baselines = {
        "forward": _bound(_fixture_request(
            capabilities,
            cohort_tag=f"{cohort_tag}-f-base",
            label="baseline-forward",
        ), capabilities),
        "reverse": _bound(_fixture_request(
            capabilities,
            cohort_tag=f"{cohort_tag}-r-base",
            label="varied-reverse",
        ), capabilities),
    }
    cases: list[IsolationCase] = []
    for direction, outcomes, b_label in (
        ("forward", FORWARD_OUTCOMES, "baseline-forward"),
        ("reverse", REVERSE_OUTCOMES, "varied-reverse"),
    ):
        short_direction = direction[0]
        for index, outcome in enumerate(outcomes):
            short_outcome = {"success": "s", "failure": "f", "cancelled": "x", "crash": "c"}[outcome]
            a_request = _bound(_a_request(
                capabilities,
                cohort_tag=f"{cohort_tag}-{short_direction}-{short_outcome}",
                outcome=outcome,
            ), capabilities)
            b_request = _bound(_fixture_request(
                capabilities,
                cohort_tag=f"{cohort_tag}-{short_direction}-b{index}",
                label=b_label,
            ), capabilities)
            cases.append(IsolationCase(direction, outcome, a_request, b_request))
    requests = tuple(baselines.items()) + tuple(
        (f"{item.direction}-{item.outcome}-a", item.a_request) for item in cases
    ) + tuple(
        (f"{item.direction}-{item.outcome}-b", item.b_request) for item in cases
    )
    identities = [request.request_identity for _, request in requests]
    if len(identities) != len(set(identities)):
        raise ExecutionProviderError(
            "QUALIFICATION_ISOLATION_GATE", "CD2 isolation requests are not unique",
        )
    return baselines, tuple(cases)


def _snapshot(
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


def _expect_single_reap(
    before: ChildLifecycle,
    after: ChildLifecycle,
    *,
    category: str,
) -> None:
    expected = {
        "cancelled": (1, 0, 0, 0, 0),
        "crash": (0, 1, 0, 0, 0),
        "failure": (0, 0, 1, 0, 0),
        "success": (0, 0, 0, 1, 0),
        "b": (0, 0, 0, 1, 0),
    }[category]
    observed = (
        after.cancelled_reaped - before.cancelled_reaped,
        after.crashed_reaped - before.crashed_reaped,
        after.controlled_failed_reaped - before.controlled_failed_reaped,
        after.isolation_audited - before.isolation_audited,
        after.isolation_rejected - before.isolation_rejected,
    )
    if (
        after.started != before.started + 1
        or after.reaped != before.reaped + 1
        or after.active != 0
        or observed != expected
    ):
        raise ExecutionProviderError(
            "QUALIFICATION_ISOLATION_GATE",
            f"native child evidence disagrees after {category}",
        )


def _wait_completed_result(
    client: ConfiguredExecutionTransport,
    capabilities: ExecutionProviderCapabilities,
    request: Any,
    job_id: str,
    *,
    timeout: float,
    poll: float,
) -> tuple[bytes, tuple[str, ...], int]:
    deadline = time.monotonic() + timeout
    states: list[str] = []
    unpublished = 0
    while True:
        lifecycle = client.status(job_id)
        if not states or states[-1] != lifecycle.state.value:
            states.append(lifecycle.state.value)
        result = client.result(job_id)
        if result is not None:
            confirmed = client.status(job_id)
            if confirmed.state is not ExecutionLifecycleState.COMPLETED:
                raise ExecutionProviderError(
                    "QUALIFICATION_RESULT_PUBLICATION_GATE",
                    "B published bytes without a committed completion",
                )
            validate_job_result_binding(
                request,
                result,
                job_id=job_id,
                max_response_bytes=capabilities.limits.max_response_bytes,
                capabilities=capabilities,
            )
            if not states or states[-1] != confirmed.state.value:
                states.append(confirmed.state.value)
            return result.raw_observation, tuple(states), unpublished
        unpublished += 1
        if lifecycle.state in TERMINAL:
            raise ExecutionProviderError(
                "QUALIFICATION_ISOLATION_GATE", "expected completed job ended without a result",
            )
        if time.monotonic() >= deadline:
            raise ExecutionProviderError(
                "QUALIFICATION_ISOLATION_GATE", "completed job exceeded the host deadline",
            )
        time.sleep(poll)


def _wait_failed(
    client: ConfiguredExecutionTransport,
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
        if client.result(job_id) is not None:
            raise ExecutionProviderError(
                "QUALIFICATION_RESULT_PUBLICATION_GATE", "failed A published result bytes",
            )
        if lifecycle.state in TERMINAL:
            if (
                lifecycle.state is not ExecutionLifecycleState.FAILED
                or lifecycle.reason_code != "WORKER_EXECUTION_FAILURE"
            ):
                raise ExecutionProviderError(
                    "QUALIFICATION_ISOLATION_GATE", "abnormal A reached an unexpected terminal state",
                )
            return tuple(states)
        if time.monotonic() >= deadline:
            raise ExecutionProviderError(
                "QUALIFICATION_ISOLATION_GATE", "abnormal A exceeded the host deadline",
            )
        time.sleep(poll)


def _cancel_running(
    args: argparse.Namespace,
    token: str,
    client: ConfiguredExecutionTransport,
    capabilities: ExecutionProviderCapabilities,
    job_id: str,
) -> tuple[str, ...]:
    deadline = time.monotonic() + args.timeout
    states: list[str] = []
    while True:
        lifecycle = client.status(job_id)
        if not states or states[-1] != lifecycle.state.value:
            states.append(lifecycle.state.value)
        child = _snapshot(args, token, capabilities)
        if lifecycle.state is ExecutionLifecycleState.RUNNING and child.active == 1:
            break
        if lifecycle.state in TERMINAL or time.monotonic() >= deadline:
            raise ExecutionProviderError(
                "QUALIFICATION_ISOLATION_GATE", "cancellation A did not establish a running child",
            )
        time.sleep(args.poll)
    cancellation = client.cancel(job_id)
    if cancellation.state is not ExecutionLifecycleState.CANCEL_REQUESTED:
        raise ExecutionProviderError(
            "QUALIFICATION_ISOLATION_GATE", "running A did not enter cancel_requested",
        )
    states.append(cancellation.state.value)
    while True:
        lifecycle = client.status(job_id)
        if not states or states[-1] != lifecycle.state.value:
            states.append(lifecycle.state.value)
        if client.result(job_id) is not None:
            raise ExecutionProviderError(
                "QUALIFICATION_RESULT_PUBLICATION_GATE", "cancelled A published result bytes",
            )
        if lifecycle.state in TERMINAL:
            if (
                lifecycle.state is not ExecutionLifecycleState.CANCELLED
                or lifecycle.reason_code != "CANCELLED"
            ):
                raise ExecutionProviderError(
                    "QUALIFICATION_ISOLATION_GATE", "cancelled A reached an unexpected terminal state",
                )
            return tuple(states)
        if time.monotonic() >= deadline:
            raise ExecutionProviderError(
                "QUALIFICATION_ISOLATION_GATE", "cancelled A did not become terminal",
            )
        time.sleep(args.poll)


def _run_a(
    args: argparse.Namespace,
    token: str,
    client: ConfiguredExecutionTransport,
    capabilities: ExecutionProviderCapabilities,
    item: IsolationCase,
) -> dict[str, object]:
    before = _snapshot(args, token, capabilities)
    submission = client.submit(item.a_request)
    if item.outcome == "success":
        _, states, unpublished = _wait_completed_result(
            client, capabilities, item.a_request, submission.job_id,
            timeout=args.timeout, poll=args.poll,
        )
    elif item.outcome == "cancelled":
        states = _cancel_running(
            args, token, client, capabilities, submission.job_id,
        )
        unpublished = len(states)
    else:
        states = _wait_failed(
            client, submission.job_id, timeout=args.timeout, poll=args.poll,
        )
        unpublished = len(states)
    after = _snapshot(args, token, capabilities)
    _expect_single_reap(before, after, category=item.outcome)
    return {
        "terminal_state": {
            "success": "completed",
            "failure": "failed",
            "cancelled": "cancelled",
            "crash": "failed",
        }[item.outcome],
        "observed_states": list(states),
        "partial_results": 0,
        "nonterminal_result_checks": unpublished,
    }


def _run_b(
    args: argparse.Namespace,
    token: str,
    client: ConfiguredExecutionTransport,
    capabilities: ExecutionProviderCapabilities,
    request: Any,
    baseline: bytes | None,
) -> tuple[bytes, dict[str, object]]:
    before = _snapshot(args, token, capabilities)
    submission = client.submit(request)
    raw, states, unpublished = _wait_completed_result(
        client, capabilities, request, submission.job_id,
        timeout=args.timeout, poll=args.poll,
    )
    after = _snapshot(args, token, capabilities)
    _expect_single_reap(before, after, category="b")
    if baseline is not None and raw != baseline:
        raise ExecutionProviderError(
            "QUALIFICATION_ISOLATION_GATE", "B differs from its fresh-process baseline",
        )
    return raw, {
        "terminal_state": "completed",
        "observed_states": list(states),
        "native_isolation_audit_delta": 1,
        "native_isolation_rejections": 0,
        "matches_fresh_baseline": baseline is not None,
        "partial_results": 0,
        "nonterminal_result_checks": unpublished,
    }


def run_gate(args: argparse.Namespace) -> dict[str, object]:
    token = os.environ.get(args.auth_token_env)
    if not token:
        raise ExecutionProviderError(
            "QUALIFICATION_AUTH_REQUIRED", "authentication token environment variable is empty",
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
    source = next((side for side in capabilities.sides if side.side == "source"), None)
    if source is None or source.observations.memory_before_after:
        raise ExecutionProviderError(
            "QUALIFICATION_SCOPE_GATE", "CD2 checker requires the frozen return-only source profile",
        )
    baselines, cases = _freeze_cohort(capabilities, args.cohort_tag)
    all_requests = tuple(baselines.items()) + tuple(
        (f"{item.direction}-{item.outcome}-a", item.a_request) for item in cases
    ) + tuple(
        (f"{item.direction}-{item.outcome}-b", item.b_request) for item in cases
    )
    _ensure_fixture_artifacts(client, all_requests)

    initial = _snapshot(args, token, capabilities)
    if initial.active != 0 or initial.isolation_rejected != 0:
        raise ExecutionProviderError(
            "QUALIFICATION_ISOLATION_GATE", "worker did not begin at a clean isolation checkpoint",
        )

    baseline_raw: dict[str, bytes] = {}
    baseline_reports: dict[str, object] = {}
    for direction in ("forward", "reverse"):
        raw, report = _run_b(
            args, token, client, capabilities, baselines[direction], None,
        )
        baseline_raw[direction] = raw
        baseline_reports[direction] = report

    direction_reports: dict[str, list[dict[str, object]]] = {
        "forward": [], "reverse": [],
    }
    for item in cases:
        a_report = _run_a(args, token, client, capabilities, item)
        _, b_report = _run_b(
            args, token, client, capabilities, item.b_request,
            baseline_raw[item.direction],
        )
        direction_reports[item.direction].append({
            "a_outcome": item.outcome,
            "a": a_report,
            "b": b_report,
        })

    final = _snapshot(args, token, capabilities)
    if final.active != 0 or final.isolation_rejected != initial.isolation_rejected:
        raise ExecutionProviderError(
            "QUALIFICATION_ISOLATION_GATE", "worker ended with active or rejected native isolation state",
        )
    return {
        "schema": "armport_android_cd2_isolation_gate",
        "schema_version": 1,
        "status": "PASSED",
        "cohort_tag": args.cohort_tag,
        "profile_scope": {
            "name": "arm32-scalar-return-only",
            "memory_before_after": False,
            "named_memory_regions": False,
            "stack_capture": True,
            "ordered_completed_effects": True,
        },
        "native_audit_categories": [
            "helper_globals", "helper_tls", "helper_constructors",
            "helper_private_memory", "fixture_globals_tls_constructors_memory",
            "descriptors_before_and_after_fixture_load",
        ],
        "baselines": baseline_reports,
        "forward": direction_reports["forward"],
        "reverse": direction_reports["reverse"],
        "summary": {
            "a_cases": len(cases),
            "b_baselines": len(baselines),
            "b_after_a_matches": len(cases),
            "native_audits": final.isolation_audited - initial.isolation_audited,
            "native_audit_rejections": final.isolation_rejected - initial.isolation_rejected,
            "child_starts": final.started - initial.started,
            "child_reaps": final.reaped - initial.reaped,
            "active_children": final.active,
            "partial_results": 0,
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--endpoint", required=True)
    parser.add_argument("--profile", default=PROFILE)
    parser.add_argument("--auth-token-env", required=True)
    parser.add_argument("--cohort-tag", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--timeout", type=float, default=15.0)
    parser.add_argument("--poll", type=float, default=0.01)
    args = parser.parse_args(argv)
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,19}", args.cohort_tag):
        parser.error("--cohort-tag must be 1-20 ASCII letters, digits, dots, underscores, or hyphens")
    if args.timeout <= 0.0 or args.poll <= 0.0 or args.poll > args.timeout:
        parser.error("--timeout and --poll must define a positive bounded polling interval")
    if args.output.exists():
        parser.error("--output already exists; use a fresh evidence path")
    try:
        report = run_gate(args)
        write_json(args.output, report)
        summary = report["summary"]
        print(
            "cd2_isolation=PASSED "
            f"a_cases={summary['a_cases']} b_matches={summary['b_after_a_matches']} "
            f"native_audits={summary['native_audits']} audit_rejections=0 "
            "partial_results=0"
        )
        return 0
    except (ExecutionProviderError, ValueError) as error:
        if isinstance(error, ExecutionProviderError):
            reason, label = error.reason_code, error.short_label
        else:
            reason, label = "QUALIFICATION_CASE_INVALID", str(error)
        print(f"cd2_isolation=FAILED reason={reason} label={label}")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

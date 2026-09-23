"""Run the CD1 queued/running cancellation race gate on an Android worker.

The default gate freezes a fresh predeclared fixture cohort and uses a bounded
concurrent remote burst plus native aggregate lifecycle counters to prove queue
suppression, termination/reaping order, completion precedence, and
all-or-nothing result publication. An explicit ADB control mode is retained for
deterministically pausing one real ``--execute`` helper when device shell access
is available.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit
from urllib.request import Request, urlopen

from armport.android_cd0_admission import endpoint_bound_android_cd0_baseline
from armport.execution_provider import (
    ExecutionLifecycleState,
    ExecutionProviderCapabilities,
    ExecutionProviderError,
    validate_job_result_binding,
)
from armport.io import write_json
from armport.remote_executor import ConfiguredExecutionTransport
from armport_android_fixture_cases import freeze_fixture_requests


PROFILE = "android-arm32-source"
PACKAGE = "com.armport.remote.worker"
TERMINAL = {
    ExecutionLifecycleState.COMPLETED,
    ExecutionLifecycleState.FAILED,
    ExecutionLifecycleState.CANCELLED,
}


@dataclass(frozen=True, slots=True)
class ChildLifecycle:
    started: int
    active: int
    reaped: int
    cancelled_reaped: int
    timed_out_reaped: int
    crashed_reaped: int
    controlled_failed_reaped: int
    isolation_audited: int
    isolation_rejected: int

    @classmethod
    def from_record(cls, value: object) -> "ChildLifecycle":
        if not isinstance(value, dict) or set(value) != {
            "started", "active", "reaped", "cancelled_reaped",
            "timed_out_reaped", "crashed_reaped", "controlled_failed_reaped",
            "isolation_audited", "isolation_rejected",
        }:
            raise ExecutionProviderError(
                "QUALIFICATION_LIFECYCLE_GATE",
                "readiness child lifecycle fields are invalid",
            )
        fields = tuple(value[name] for name in (
            "started", "active", "reaped", "cancelled_reaped",
            "timed_out_reaped", "crashed_reaped", "controlled_failed_reaped",
            "isolation_audited", "isolation_rejected",
        ))
        if any(type(item) is not int or item < 0 for item in fields):
            raise ExecutionProviderError(
                "QUALIFICATION_LIFECYCLE_GATE",
                "readiness child lifecycle values are invalid",
            )
        result = cls(*fields)
        if (
            result.started < result.reaped
            or result.started - result.reaped != result.active
            or result.cancelled_reaped > result.reaped
            or result.timed_out_reaped > result.reaped
            or result.crashed_reaped > result.reaped
            or result.controlled_failed_reaped > result.reaped
            or result.cancelled_reaped + result.timed_out_reaped + result.crashed_reaped
                + result.controlled_failed_reaped > result.reaped
            or result.isolation_audited + result.isolation_rejected > result.reaped
        ):
            raise ExecutionProviderError(
                "QUALIFICATION_LIFECYCLE_GATE",
                "readiness child lifecycle values are inconsistent",
            )
        return result


def _canonical(value: object) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
        allow_nan=False,
    ).encode("ascii")


def _readiness(
    endpoint: str,
    auth_token: str,
    *,
    timeout: float,
    response_limit: int,
) -> ChildLifecycle:
    parsed = urlsplit(endpoint)
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.netloc
        or parsed.username
        or parsed.password
        or parsed.query
        or parsed.fragment
    ):
        raise ExecutionProviderError(
            "TRANSPORT_CONFIGURATION_INVALID",
            "cancellation gate endpoint must be an explicit HTTP(S) URL",
        )
    request = Request(
        endpoint.rstrip("/") + "/v1/readiness",
        headers={"Accept": "application/json", "Authorization": f"Bearer {auth_token}"},
        method="GET",
    )
    try:
        with urlopen(request, timeout=timeout) as response:
            payload = response.read(response_limit + 1)
    except OSError as error:
        raise ExecutionProviderError(
            "TRANSPORT_UNAVAILABLE", "readiness endpoint is unavailable",
        ) from error
    if len(payload) > response_limit:
        raise ExecutionProviderError(
            "TRANSPORT_RESPONSE_OVERSIZE", "readiness response exceeds its limit",
        )
    try:
        record = json.loads(payload.decode("ascii"))
    except (UnicodeDecodeError, ValueError) as error:
        raise ExecutionProviderError(
            "TRANSPORT_PROTOCOL", "readiness response is malformed",
        ) from error
    if _canonical(record) != payload or not isinstance(record, dict) or set(record) != {
        "execution_available", "readiness_code", "probe_reason_code", "short_label",
        "child_lifecycle",
    }:
        raise ExecutionProviderError(
            "TRANSPORT_PROTOCOL", "readiness response fields are invalid",
        )
    if record["execution_available"] is not True or record["readiness_code"] != "READY":
        raise ExecutionProviderError(
            "UNSUPPORTED_CAPABILITY", "Android worker is not execution-ready",
        )
    return ChildLifecycle.from_record(record["child_lifecycle"])


def _adb_command(executable: str, serial: str | None, *arguments: str) -> list[str]:
    command = [executable]
    if serial is not None:
        command.extend(("-s", serial))
    command.extend(arguments)
    return command


def _adb_run(
    executable: str,
    serial: str | None,
    *arguments: str,
    timeout: float = 5.0,
) -> str:
    try:
        result = subprocess.run(
            _adb_command(executable, serial, *arguments),
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise ExecutionProviderError(
            "QUALIFICATION_DEVICE_CONTROL_FAILED", "ADB command did not complete",
        ) from error
    if result.returncode != 0:
        raise ExecutionProviderError(
            "QUALIFICATION_DEVICE_CONTROL_FAILED", "ADB command was rejected",
        )
    return result.stdout.strip()


def _worker_pid(executable: str, serial: str | None, package: str) -> int:
    output = _adb_run(executable, serial, "shell", "pidof", package)
    values = output.split()
    if len(values) != 1 or not values[0].isdigit():
        raise ExecutionProviderError(
            "QUALIFICATION_DEVICE_CONTROL_FAILED", "worker process is not uniquely running",
        )
    return int(values[0])


def _start_child_stopper(
    executable: str,
    serial: str | None,
    package: str,
    worker_pid: int,
) -> subprocess.Popen[str]:
    # This watcher executes on the device, under the app UID. It observes only
    # direct children of the exact worker process and stops only an --execute
    # helper. The bounded loop exits without mutating any unrelated process.
    script = f"""
i=0
while [ "$i" -lt 200000 ]; do
  for file in /proc/{worker_pid}/task/*/children; do
    [ -r "$file" ] || continue
    for child in $(cat "$file"); do
      [ -r "/proc/$child/cmdline" ] || continue
      command_line=$(tr '\\000' ' ' < "/proc/$child/cmdline")
      case "$command_line" in
        *libarmport_worker_child.so*--execute*)
          kill -STOP "$child" || exit 5
          echo "$child"
          exit 0
          ;;
      esac
    done
  done
  i=$((i + 1))
done
exit 4
""".strip()
    try:
        return subprocess.Popen(
            _adb_command(
                executable, serial, "shell", "run-as", package, "sh", "-c", script,
            ),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
    except OSError as error:
        raise ExecutionProviderError(
            "QUALIFICATION_DEVICE_CONTROL_FAILED", "ADB watcher could not start",
        ) from error


def _stopped_child(watcher: subprocess.Popen[str]) -> int:
    try:
        stdout, _ = watcher.communicate(timeout=10.0)
    except subprocess.TimeoutExpired as error:
        watcher.terminate()
        try:
            watcher.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            watcher.kill()
        raise ExecutionProviderError(
            "QUALIFICATION_CANCELLATION_GATE", "execute child was not paused in time",
        ) from error
    values = stdout.split()
    if watcher.returncode != 0 or len(values) != 1 or not values[0].isdigit():
        raise ExecutionProviderError(
            "QUALIFICATION_CANCELLATION_GATE", "execute child pause was not observed",
        )
    return int(values[0])


def _continue_child(
    executable: str,
    serial: str | None,
    package: str,
    child_pid: int,
) -> None:
    if child_pid <= 0:
        return
    # A missing process is expected once cancellation has reaped it.
    try:
        subprocess.run(
            _adb_command(
                executable, serial, "shell", "run-as", package,
                "kill", "-CONT", str(child_pid),
            ),
            check=False,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=3.0,
        )
    except (OSError, subprocess.TimeoutExpired):
        pass


def _wait_terminal(
    client: ConfiguredExecutionTransport,
    job_id: str,
    *,
    timeout: float,
    poll: float,
) -> tuple[ExecutionLifecycleState, tuple[str, ...], int]:
    deadline = time.monotonic() + timeout
    seen: list[str] = []
    unpublished_checks = 0
    while True:
        lifecycle = client.status(job_id)
        if not seen or seen[-1] != lifecycle.state.value:
            seen.append(lifecycle.state.value)
        if lifecycle.state is not ExecutionLifecycleState.COMPLETED:
            observed_result = client.result(job_id)
            if observed_result is not None:
                # Status and result are separate read-only snapshots. A
                # completion may commit between them; accept bytes only when a
                # second lifecycle snapshot confirms that complete commit.
                confirmed = client.status(job_id)
                if confirmed.state is not ExecutionLifecycleState.COMPLETED:
                    raise ExecutionProviderError(
                        "QUALIFICATION_RESULT_PUBLICATION_GATE",
                        "non-completed job published a result",
                    )
                if not seen or seen[-1] != confirmed.state.value:
                    seen.append(confirmed.state.value)
                return confirmed.state, tuple(seen), unpublished_checks
            unpublished_checks += 1
        if lifecycle.state in TERMINAL:
            return lifecycle.state, tuple(seen), unpublished_checks
        if time.monotonic() >= deadline:
            raise ExecutionProviderError(
                "QUALIFICATION_CANCELLATION_GATE", "job did not become terminal in time",
            )
        time.sleep(poll)


def _ensure_fixture_artifacts(
    client: ConfiguredExecutionTransport,
    requests: tuple[tuple[str, Any], ...],
) -> None:
    seen: set[tuple[str, str]] = set()
    for _, request in requests:
        for reference in (
            request.case_envelope.source_artifact,
            request.case_envelope.target_artifact,
        ):
            key = (reference.kind, reference.identity)
            if key in seen:
                continue
            if reference.content is None:
                raise ExecutionProviderError(
                    "QUALIFICATION_ARTIFACT_UNAVAILABLE",
                    "frozen cancellation cohort has no inline artifact bytes",
                )
            client.ensure_artifact(reference, reference.content)
            seen.add(key)


def _endpoint_bound_requests(
    requests: tuple[tuple[str, Any], ...],
    capabilities: ExecutionProviderCapabilities,
) -> tuple[tuple[str, Any], ...]:
    return tuple(
        (label, endpoint_bound_android_cd0_baseline(request, capabilities))
        for label, request in requests
    )


def run_adb_gate(args: argparse.Namespace) -> dict[str, object]:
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
        queue_timeout=min(args.timeout, 5.0),
        execution_timeout=args.timeout,
    )
    capabilities: ExecutionProviderCapabilities = client.capabilities()
    requests = _endpoint_bound_requests(
        freeze_fixture_requests(capabilities, cohort_tag=args.cohort_tag),
        capabilities,
    )
    if len(requests) < 3:
        raise ExecutionProviderError(
            "QUALIFICATION_CANCELLATION_GATE", "cancellation cohort is incomplete",
        )
    _ensure_fixture_artifacts(client, requests)

    baseline = _readiness(
        args.endpoint, token, timeout=min(args.timeout, 5.0),
        response_limit=capabilities.limits.max_response_bytes,
    )
    if baseline.active != 0:
        raise ExecutionProviderError(
            "QUALIFICATION_CANCELLATION_GATE", "worker already has an active child",
        )

    worker_pid = _worker_pid(args.adb, args.serial, args.package)
    watcher = _start_child_stopper(args.adb, args.serial, args.package, worker_pid)
    blocker_id: str | None = None
    stopped_pid = 0
    unpublished_checks = 0
    try:
        time.sleep(0.05)
        blocker = client.submit(requests[0][1])
        blocker_id = blocker.job_id
        stopped_pid = _stopped_child(watcher)
        blocker_state = client.status(blocker_id)
        if blocker_state.state is not ExecutionLifecycleState.RUNNING:
            raise ExecutionProviderError(
                "QUALIFICATION_CANCELLATION_GATE", "paused helper job is not running",
            )
        if client.result(blocker_id) is not None:
            raise ExecutionProviderError(
                "QUALIFICATION_RESULT_PUBLICATION_GATE", "running job published a result",
            )
        unpublished_checks += 1
        held = _readiness(
            args.endpoint, token, timeout=min(args.timeout, 5.0),
            response_limit=capabilities.limits.max_response_bytes,
        )
        if (
            held.started != baseline.started + 1
            or held.active != 1
            or held.reaped != baseline.reaped
        ):
            raise ExecutionProviderError(
                "QUALIFICATION_CANCELLATION_GATE", "paused child lifecycle evidence is invalid",
            )

        queued = client.submit(requests[1][1])
        if queued.lifecycle.state is not ExecutionLifecycleState.QUEUED:
            raise ExecutionProviderError(
                "QUALIFICATION_CANCELLATION_GATE", "predeclared queued job did not remain queued",
            )
        if client.result(queued.job_id) is not None:
            raise ExecutionProviderError(
                "QUALIFICATION_RESULT_PUBLICATION_GATE", "queued job published a result",
            )
        unpublished_checks += 1
        queued_cancel = client.cancel(queued.job_id)
        if (
            queued_cancel.state is not ExecutionLifecycleState.CANCELLED
            or queued_cancel.reason_code != "CANCELLED"
        ):
            raise ExecutionProviderError(
                "QUALIFICATION_CANCELLATION_GATE", "queued cancellation was not terminal",
            )
        if client.result(queued.job_id) is not None:
            raise ExecutionProviderError(
                "QUALIFICATION_RESULT_PUBLICATION_GATE", "queued cancellation published a result",
            )
        unpublished_checks += 1
        after_queued = _readiness(
            args.endpoint, token, timeout=min(args.timeout, 5.0),
            response_limit=capabilities.limits.max_response_bytes,
        )
        if after_queued != held:
            raise ExecutionProviderError(
                "QUALIFICATION_CANCELLATION_GATE", "queued cancellation started or reaped a child",
            )

        running_cancel = client.cancel(blocker_id)
        if running_cancel.state is not ExecutionLifecycleState.CANCEL_REQUESTED:
            raise ExecutionProviderError(
                "QUALIFICATION_CANCELLATION_GATE",
                "running cancellation skipped the cancel-requested state",
            )
        if client.result(blocker_id) is not None:
            raise ExecutionProviderError(
                "QUALIFICATION_RESULT_PUBLICATION_GATE",
                "cancel-requested job published a result",
            )
        unpublished_checks += 1
        running_terminal, running_states, checks = _wait_terminal(
            client, blocker_id, timeout=args.timeout, poll=args.poll,
        )
        unpublished_checks += checks
        running_record = client.status(blocker_id)
        if (
            running_terminal is not ExecutionLifecycleState.CANCELLED
            or running_record.state is not ExecutionLifecycleState.CANCELLED
            or running_record.reason_code != "CANCELLED"
        ):
            raise ExecutionProviderError(
                "QUALIFICATION_CANCELLATION_GATE", "running cancellation did not end cancelled",
            )
        after_running = _readiness(
            args.endpoint, token, timeout=min(args.timeout, 5.0),
            response_limit=capabilities.limits.max_response_bytes,
        )
        if (
            after_running.started != baseline.started + 1
            or after_running.active != 0
            or after_running.reaped != baseline.reaped + 1
            or after_running.cancelled_reaped != baseline.cancelled_reaped + 1
        ):
            raise ExecutionProviderError(
                "QUALIFICATION_CANCELLATION_GATE",
                "CANCELLED was reported without matching termination and reap evidence",
            )

        completion = client.submit(requests[2][1])
        completed_state, completion_states, checks = _wait_terminal(
            client, completion.job_id, timeout=args.timeout, poll=args.poll,
        )
        unpublished_checks += checks
        if completed_state is not ExecutionLifecycleState.COMPLETED:
            raise ExecutionProviderError(
                "QUALIFICATION_CANCELLATION_GATE", "completion branch did not complete",
            )
        result_before = client.result(completion.job_id)
        if result_before is None:
            raise ExecutionProviderError(
                "QUALIFICATION_RESULT_PUBLICATION_GATE", "completed job has no complete result",
            )
        validate_job_result_binding(
            requests[2][1], result_before, job_id=completion.job_id,
            max_response_bytes=capabilities.limits.max_response_bytes,
            capabilities=capabilities,
        )
        completion_cancel = client.cancel(completion.job_id)
        result_after = client.result(completion.job_id)
        if (
            completion_cancel.state is not ExecutionLifecycleState.COMPLETED
            or completion_cancel.reason_code is not None
            or result_after is None
            or result_before.as_record() != result_after.as_record()
        ):
            raise ExecutionProviderError(
                "QUALIFICATION_CANCELLATION_GATE",
                "committed completion did not win terminal cancellation",
            )

        final = _readiness(
            args.endpoint, token, timeout=min(args.timeout, 5.0),
            response_limit=capabilities.limits.max_response_bytes,
        )
        if (
            final.started != baseline.started + 2
            or final.active != 0
            or final.reaped != baseline.reaped + 2
            or final.cancelled_reaped != baseline.cancelled_reaped + 1
        ):
            raise ExecutionProviderError(
                "QUALIFICATION_CANCELLATION_GATE",
                "final child lifecycle counts do not match the predeclared jobs",
            )
        return {
            "schema": "armport_android_cd1_cancellation_gate",
            "schema_version": 1,
            "status": "PASSED",
            "cohort_tag": args.cohort_tag,
            "queued_cancellation": {
                "terminal_state": "cancelled",
                "child_start_delta": 0,
                "result_published": False,
            },
            "running_cancellation": {
                "request_state": "cancel_requested",
                "terminal_state": "cancelled",
                "observed_states": list(running_states),
                "child_start_delta": 1,
                "child_reap_delta": 1,
                "cancelled_reap_delta": 1,
                "active_children_at_terminal": 0,
                "result_published": False,
            },
            "completion_precedence": {
                "terminal_state": "completed",
                "observed_states": list(completion_states),
                "cancel_after_commit_state": "completed",
                "result_preserved": True,
            },
            "result_publication": {
                "nonterminal_or_cancelled_checks": unpublished_checks,
                "partial_results": 0,
                "completed_results": 1,
            },
            "child_totals": {
                "started_delta": final.started - baseline.started,
                "reaped_delta": final.reaped - baseline.reaped,
                "cancelled_reaped_delta": final.cancelled_reaped - baseline.cancelled_reaped,
            },
        }
    finally:
        if watcher.poll() is None:
            watcher.terminate()
            try:
                watcher.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                watcher.kill()
        if blocker_id is not None:
            try:
                client.cancel(blocker_id)
            except (ExecutionProviderError, OSError):
                pass
        if stopped_pid > 0:
            _continue_child(args.adb, args.serial, args.package, stopped_pid)


def run_remote_gate(args: argparse.Namespace) -> dict[str, object]:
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
    needed = args.burst_jobs + 1
    cohort_count = (needed + 5) // 6
    executable: list[tuple[str, Any]] = []
    for index in range(cohort_count):
        tag = f"{args.cohort_tag}-{index:02d}"
        executable.extend(_endpoint_bound_requests(
            freeze_fixture_requests(capabilities, cohort_tag=tag), capabilities,
        ))
    requests = tuple(executable[:needed])
    if len(requests) != needed:
        raise ExecutionProviderError(
            "QUALIFICATION_CANCELLATION_GATE", "remote cancellation cohort is incomplete",
        )
    burst = requests[:args.burst_jobs]
    completion_request = requests[-1][1]
    _ensure_fixture_artifacts(client, requests)

    baseline = _readiness(
        args.endpoint, token, timeout=min(args.timeout, 5.0),
        response_limit=capabilities.limits.max_response_bytes,
    )
    if baseline.active != 0:
        raise ExecutionProviderError(
            "QUALIFICATION_CANCELLATION_GATE", "worker already has an active child",
        )

    # Every request is frozen before this first endpoint mutation. Concurrent
    # submission fills the single execution lane and its durable queue; no
    # cohort is selected or narrowed based on execution outcomes.
    with ThreadPoolExecutor(max_workers=args.remote_parallelism) as executor:
        submit_futures = [executor.submit(client.submit, request) for _, request in burst]
        submissions = [future.result() for future in submit_futures]

    cancel_order = sorted(
        range(len(submissions)),
        key=lambda index: (
            submissions[index].lifecycle.state is not ExecutionLifecycleState.RUNNING,
            submissions[index].job_id,
        ),
    )
    with ThreadPoolExecutor(max_workers=args.remote_parallelism) as executor:
        cancel_futures = {
            index: executor.submit(client.cancel, submissions[index].job_id)
            for index in cancel_order
        }
        cancellations = [cancel_futures[index].result() for index in range(len(submissions))]

    queued_count = 0
    running_count = 0
    burst_completed_count = 0
    unpublished_checks = 0
    for index, cancellation in enumerate(cancellations):
        job_id = submissions[index].job_id
        request = burst[index][1]
        if cancellation.state is ExecutionLifecycleState.CANCELLED:
            if cancellation.reason_code != "CANCELLED" or client.result(job_id) is not None:
                raise ExecutionProviderError(
                    "QUALIFICATION_RESULT_PUBLICATION_GATE",
                    "queued cancellation result contract is invalid",
                )
            queued_count += 1
            unpublished_checks += 1
            continue
        if cancellation.state is ExecutionLifecycleState.CANCEL_REQUESTED:
            if client.result(job_id) is not None:
                raise ExecutionProviderError(
                    "QUALIFICATION_RESULT_PUBLICATION_GATE",
                    "cancel-requested job published a result",
                )
            unpublished_checks += 1
            terminal, _, checks = _wait_terminal(
                client, job_id, timeout=args.timeout, poll=args.poll,
            )
            unpublished_checks += checks
            record = client.status(job_id)
            if (
                terminal is not ExecutionLifecycleState.CANCELLED
                or record.reason_code != "CANCELLED"
            ):
                raise ExecutionProviderError(
                    "QUALIFICATION_CANCELLATION_GATE",
                    "running cancellation did not become CANCELLED",
                )
            running_count += 1
            continue
        if cancellation.state is ExecutionLifecycleState.COMPLETED:
            result = client.result(job_id)
            if result is None:
                raise ExecutionProviderError(
                    "QUALIFICATION_RESULT_PUBLICATION_GATE", "completed burst job has no result",
                )
            validate_job_result_binding(
                request, result, job_id=job_id,
                max_response_bytes=capabilities.limits.max_response_bytes,
                capabilities=capabilities,
            )
            burst_completed_count += 1
            continue
        raise ExecutionProviderError(
            "QUALIFICATION_CANCELLATION_GATE",
            "burst cancellation produced an unsupported terminal state",
        )

    if queued_count == 0 or running_count == 0:
        raise ExecutionProviderError(
            "QUALIFICATION_CANCELLATION_GATE",
            "remote burst did not cover both queued and running cancellation",
        )
    after_burst = _readiness(
        args.endpoint, token, timeout=min(args.timeout, 5.0),
        response_limit=capabilities.limits.max_response_bytes,
    )
    expected_started = running_count + burst_completed_count
    cancellation_reap_delta = after_burst.cancelled_reaped - baseline.cancelled_reaped
    if (
        after_burst.started != baseline.started + expected_started
        or after_burst.active != 0
        or after_burst.reaped != baseline.reaped + expected_started
        or cancellation_reap_delta < 0
        or cancellation_reap_delta > running_count
    ):
        raise ExecutionProviderError(
            "QUALIFICATION_CANCELLATION_GATE",
            "remote burst child counts do not match cancellation outcomes",
        )

    completion = client.submit(completion_request)
    completed_state, completion_states, checks = _wait_terminal(
        client, completion.job_id, timeout=args.timeout, poll=args.poll,
    )
    unpublished_checks += checks
    if completed_state is not ExecutionLifecycleState.COMPLETED:
        raise ExecutionProviderError(
            "QUALIFICATION_CANCELLATION_GATE", "completion branch did not complete",
        )
    result_before = client.result(completion.job_id)
    if result_before is None:
        raise ExecutionProviderError(
            "QUALIFICATION_RESULT_PUBLICATION_GATE", "completed job has no complete result",
        )
    validate_job_result_binding(
        completion_request, result_before, job_id=completion.job_id,
        max_response_bytes=capabilities.limits.max_response_bytes,
        capabilities=capabilities,
    )
    completion_cancel = client.cancel(completion.job_id)
    result_after = client.result(completion.job_id)
    if (
        completion_cancel.state is not ExecutionLifecycleState.COMPLETED
        or completion_cancel.reason_code is not None
        or result_after is None
        or result_before.as_record() != result_after.as_record()
    ):
        raise ExecutionProviderError(
            "QUALIFICATION_CANCELLATION_GATE",
            "committed completion did not win terminal cancellation",
        )

    final = _readiness(
        args.endpoint, token, timeout=min(args.timeout, 5.0),
        response_limit=capabilities.limits.max_response_bytes,
    )
    if (
        final.started != after_burst.started + 1
        or final.active != 0
        or final.reaped != after_burst.reaped + 1
        or final.cancelled_reaped != after_burst.cancelled_reaped
    ):
        raise ExecutionProviderError(
            "QUALIFICATION_CANCELLATION_GATE",
            "completion child lifecycle evidence is invalid",
        )
    return {
        "schema": "armport_android_cd1_cancellation_gate",
        "schema_version": 1,
        "status": "PASSED",
        "control": "authenticated-remote",
        "cohort_tag": args.cohort_tag,
        "queued_cancellation": {
            "job_count": queued_count,
            "terminal_state": "cancelled",
            "child_start_delta": 0,
            "result_published": False,
        },
        "running_cancellation": {
            "job_count": running_count,
            "request_state": "cancel_requested",
            "terminal_state": "cancelled",
            "child_start_delta": running_count,
            "child_reap_delta": running_count,
            "cancellation_observed_reap_delta": cancellation_reap_delta,
            "naturally_terminated_before_cancel_poll": running_count - cancellation_reap_delta,
            "active_children_at_terminal": 0,
            "result_published": False,
        },
        "completion_precedence": {
            "burst_completion_count": burst_completed_count,
            "terminal_state": "completed",
            "observed_states": list(completion_states),
            "cancel_after_commit_state": "completed",
            "result_preserved": True,
        },
        "result_publication": {
            "nonterminal_or_cancelled_checks": unpublished_checks,
            "partial_results": 0,
            "completed_results": burst_completed_count + 1,
        },
        "child_totals": {
            "started_delta": final.started - baseline.started,
            "reaped_delta": final.reaped - baseline.reaped,
            "cancelled_reaped_delta": final.cancelled_reaped - baseline.cancelled_reaped,
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--endpoint", required=True)
    parser.add_argument("--profile", default=PROFILE)
    parser.add_argument("--auth-token-env", required=True)
    parser.add_argument("--cohort-tag", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--control", choices=("remote", "adb"), default="remote")
    parser.add_argument("--burst-jobs", type=int, default=18)
    parser.add_argument("--remote-parallelism", type=int, default=4)
    parser.add_argument("--adb", default="adb")
    parser.add_argument("--serial")
    parser.add_argument("--package", default=PACKAGE)
    parser.add_argument("--timeout", type=float, default=10.0)
    parser.add_argument("--poll", type=float, default=0.01)
    args = parser.parse_args(argv)
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,39}", args.cohort_tag):
        parser.error("--cohort-tag must be 1-40 ASCII letters, digits, dots, underscores, or hyphens")
    if args.timeout <= 0.0 or args.poll <= 0.0 or args.poll > args.timeout:
        parser.error("--timeout and --poll must define a positive bounded polling interval")
    if args.burst_jobs not in range(6, 49):
        parser.error("--burst-jobs must be between 6 and 48")
    if args.remote_parallelism not in range(2, 5):
        parser.error("--remote-parallelism must be between 2 and 4")
    if len(args.cohort_tag) > 37:
        parser.error("--cohort-tag must leave room for the predeclared cohort suffix")
    if args.output.exists():
        parser.error("--output already exists; use a fresh evidence path")
    try:
        report = run_remote_gate(args) if args.control == "remote" else run_adb_gate(args)
        write_json(args.output, report)
        queued = report["queued_cancellation"]
        running = report["running_cancellation"]
        print(
            "cd1_cancellation=PASSED "
            f"queued={queued.get('job_count', 1)} queued_child_starts=0 "
            f"running_reaped={running.get('child_reap_delta', 1)} "
            "completion_wins=1 partial_results=0"
        )
        return 0
    except ExecutionProviderError as error:
        print(f"cd1_cancellation=FAILED reason={error.reason_code} label={error.short_label}")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

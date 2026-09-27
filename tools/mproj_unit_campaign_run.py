#!/usr/bin/env python3
"""Run, gate, replay, merge, and verify one admitted unit cohort."""

from __future__ import annotations

import argparse
import math
import os
import signal
import subprocess
import sys
import time
from collections import deque
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from pathlib import Path
from typing import Any

from armport.io import read_json, read_jsonl, sha256_file, stable_digest, write_json
from armport.mproj_bridge import MprojCacheError
from armport.mproj_campaign_evidence import bind_campaign_replay
from armport.mproj_emulator import unicorn_backend_manifest
from armport.mproj_integration_scheduler import (
    confirmed_worker_oom,
    effective_cpu_limit,
    reduced_worker_limit,
)
from armport.mproj_regression_corpus import (
    MprojRegressionSuite,
    validate_mproj_regression_corpus,
    validate_mproj_regression_suite,
)
from armport.mproj_unit_campaign import MPROJ_UNIT_CAMPAIGN_VERSION
from armport.mproj_unit_result_cache import DEFAULT_MPROJ_UNIT_RESULT_CACHE
from armport.mproj_verification_ir import (
    MprojVerificationUnit,
    MprojVerificationUnitEvidence,
    mproj_verification_unit_manifest,
    measure_mproj_verification_unit_exact_pc_gate,
)
from armport.progress_reporting import ProgressReporter


ARTIFACTS = (
    "executions.jsonl.gz",
    "errors.jsonl",
    "witnesses.jsonl",
    "mutation-proofs.jsonl",
    "evidence.jsonl",
    "report.json",
)
MERGED_ARTIFACTS = tuple(name for name in ARTIFACTS if name != "executions.jsonl.gz")
RESOURCE_SAMPLE_SECONDS = 0.5
EXIT_INSUFFICIENT_MEMORY = 73


class MprojWorkerProcessError(MprojCacheError):
    """A shard worker failed, with enough context for safe resource retry."""

    def __init__(self, *, returncode: int, resource_exhausted: bool) -> None:
        super().__init__(
            "MPROJ_UNIT_CAMPAIGN_RUN: worker exited with status "
            f"{returncode}"
        )
        self.returncode = returncode
        self.resource_exhausted = resource_exhausted


class MprojInsufficientCampaignMemory(MprojCacheError):
    """A logical shard still OOMed at serialized execution."""


def _read_nonnegative_integer(path: Path) -> int | None:
    try:
        value = path.read_text().strip()
    except OSError:
        return None
    if not value.isdigit():
        return None
    return int(value)


def _cgroup_memory_value(name: str) -> int | None:
    return _read_nonnegative_integer(Path("/sys/fs/cgroup") / name)


def _cgroup_oom_kills() -> int | None:
    try:
        lines = Path("/sys/fs/cgroup/memory.events").read_text().splitlines()
    except OSError:
        return None
    values = {}
    for line in lines:
        fields = line.split()
        if len(fields) == 2 and fields[1].isdigit():
            values[fields[0]] = int(fields[1])
    return values.get("oom_kill")


def _process_group_rss_bytes(process_group: int) -> int:
    """Return aggregate RSS for one worker process group from procfs."""

    page_size = os.sysconf("SC_PAGE_SIZE")
    total_pages = 0
    try:
        entries = os.scandir("/proc")
    except OSError:
        return 0
    with entries:
        for entry in entries:
            if not entry.name.isdigit():
                continue
            try:
                stat = Path(entry.path, "stat").read_text()
                fields = stat[stat.rfind(")") + 2 :].split()
                if len(fields) > 21 and int(fields[2]) == process_group:
                    total_pages += max(0, int(fields[21]))
            except (OSError, ValueError):
                continue
    return total_pages * page_size


def _process_group_cpu_seconds(process_group: int) -> float:
    """Return aggregate user+system CPU time for one process group."""

    ticks = os.sysconf("SC_CLK_TCK")
    total_ticks = 0
    try:
        entries = os.scandir("/proc")
    except OSError:
        return 0.0
    with entries:
        for entry in entries:
            if not entry.name.isdigit():
                continue
            try:
                stat = Path(entry.path, "stat").read_text()
                fields = stat[stat.rfind(")") + 2 :].split()
                if len(fields) > 12 and int(fields[2]) == process_group:
                    total_ticks += max(0, int(fields[11]))
                    total_ticks += max(0, int(fields[12]))
            except (OSError, ValueError):
                continue
    return total_ticks / ticks


def _resource_summary(phase_root: Path, *, workers: int) -> dict[str, Any]:
    measurements = []
    for path in phase_root.glob("shard-*/resource-usage.json"):
        try:
            record = read_json(path)
            peak = int(record.get("peak_process_group_rss_bytes", 0))
        except (OSError, TypeError, ValueError):
            continue
        measurements.append((peak, record))
    peak_rss = max((peak for peak, _ in measurements), default=0)
    peak_cgroup = max(
        (
            int(record.get("peak_cgroup_memory_bytes", 0))
            for _, record in measurements
        ),
        default=0,
    )
    memory_limit = _cgroup_memory_value("memory.max") or 0
    cpu_limit = effective_cpu_limit()
    total_cpu_seconds = sum(
        max(0.0, float(record.get("process_group_cpu_seconds", 0.0)))
        for _, record in measurements
    )
    observed_wall_seconds = max(
        (
            max(0.0, float(record.get("elapsed_seconds", 0.0)))
            for _, record in measurements
        ),
        default=0.0,
    )
    average_cpu_cores = (
        min(float(cpu_limit), total_cpu_seconds / observed_wall_seconds)
        if observed_wall_seconds > 0
        else 0.0
    )
    suggested_workers = 1
    if peak_rss and memory_limit:
        suggested_workers = max(
            1,
            min(cpu_limit, math.floor(memory_limit * 0.85 / peak_rss)),
        )
    summary = {
        "schema_version": 1,
        "measured_shards": len(measurements),
        "configured_workers": workers,
        "effective_core_limit": cpu_limit,
        "average_cpu_cores": round(average_cpu_cores, 3),
        "peak_sampled_cpu_cores": round(max(
            (
                float(record.get("peak_sampled_cpu_cores", 0.0))
                for _, record in measurements
            ),
            default=0.0,
        ), 3),
        "process_group_cpu_seconds": round(total_cpu_seconds, 3),
        "peak_process_group_rss_bytes": peak_rss,
        "peak_cgroup_memory_bytes": peak_cgroup,
        "cgroup_memory_limit_bytes": memory_limit,
        "suggested_worker_limit": suggested_workers,
        "resource_killed_attempts": sum(
            sum(
                1
                for attempt in record.get("attempts", [record])
                if isinstance(attempt, dict)
                and attempt.get("resource_exhausted") is True
            )
            for _, record in measurements
        ),
    }
    write_json(phase_root / "resource-summary.json", summary)
    return summary


def _valid_report(
    path: Path,
    *,
    units: Path | None = None,
    backend_id: str | None = None,
    execution_artifact_mode: str | None = None,
) -> bool:
    if not path.is_file():
        return False
    report = read_json(path)
    report_id = report.get("report_id")
    if report_id is None:
        return False
    body = {key: value for key, value in report.items() if key != "report_id"}
    if (
        report_id != stable_digest(body)
        or report.get("campaign_version") != MPROJ_UNIT_CAMPAIGN_VERSION
        or (backend_id is not None and report.get("backend_id") != backend_id)
        or (
            execution_artifact_mode is not None
            and report.get("execution_artifact_mode", "full")
            != execution_artifact_mode
        )
    ):
        return False
    if units is not None:
        manifest = mproj_verification_unit_manifest(
            MprojVerificationUnit.from_record(record)
            for record in read_jsonl(units)
        )
        if report.get("unit_manifest_id") != manifest["manifest_id"]:
            return False
    return True


def _complete_shard(
    path: Path,
    *,
    units: Path,
    backend_id: str,
    execution_artifact_mode: str,
    require_unit_cache: bool = False,
) -> bool:
    return (
        all((path / name).is_file() for name in ARTIFACTS)
        and (not require_unit_cache or (path / "unit-cache-summary.json").is_file())
        and _valid_report(
            path / "report.json",
            units=units,
            backend_id=backend_id,
            execution_artifact_mode=execution_artifact_mode,
        )
    )


def _files_equal(first: Path, second: Path) -> bool:
    if first.stat().st_size != second.stat().st_size:
        return False
    with first.open("rb") as left, second.open("rb") as right:
        while True:
            left_chunk = left.read(1024 * 1024)
            right_chunk = right.read(1024 * 1024)
            if left_chunk != right_chunk:
                return False
            if not left_chunk:
                return True


def _exact_pc_gate(
    *,
    units: Path,
    evidence: Path,
) -> dict[str, int | float]:
    return measure_mproj_verification_unit_exact_pc_gate(
        units=(
            MprojVerificationUnit.from_record(record)
            for record in read_jsonl(units)
        ),
        evidence=(
            MprojVerificationUnitEvidence.from_record(record)
            for record in read_jsonl(evidence)
        ),
    )


def _run_command(
    command: list[str],
    *,
    log: Path,
    stderr: Path,
    resource_report: Path | None = None,
) -> None:
    environment = dict(os.environ)
    environment["PYTHONDONTWRITEBYTECODE"] = "1"
    started = time.monotonic()
    peak_process_group_rss = 0
    process_group_cpu_seconds = 0.0
    peak_sampled_cpu_cores = 0.0
    peak_cgroup_memory = _cgroup_memory_value("memory.current") or 0
    samples = 0
    oom_kills_before = _cgroup_oom_kills()
    with log.open("wb") as stdout_handle, stderr.open("wb") as stderr_handle:
        process = subprocess.Popen(
            command,
            env=environment,
            stdout=stdout_handle,
            stderr=stderr_handle,
            start_new_session=True,
        )
        previous_sample_time = time.monotonic()
        previous_cpu_seconds = _process_group_cpu_seconds(process.pid)
        try:
            while True:
                peak_process_group_rss = max(
                    peak_process_group_rss,
                    _process_group_rss_bytes(process.pid),
                )
                peak_cgroup_memory = max(
                    peak_cgroup_memory,
                    _cgroup_memory_value("memory.current") or 0,
                )
                sample_time = time.monotonic()
                sample_cpu_seconds = _process_group_cpu_seconds(process.pid)
                if sample_cpu_seconds >= previous_cpu_seconds:
                    process_group_cpu_seconds = max(
                        process_group_cpu_seconds, sample_cpu_seconds
                    )
                    elapsed_sample = sample_time - previous_sample_time
                    if elapsed_sample > 0:
                        peak_sampled_cpu_cores = max(
                            peak_sampled_cpu_cores,
                            (sample_cpu_seconds - previous_cpu_seconds)
                            / elapsed_sample,
                        )
                    previous_cpu_seconds = sample_cpu_seconds
                    previous_sample_time = sample_time
                samples += 1
                try:
                    returncode = process.wait(timeout=RESOURCE_SAMPLE_SECONDS)
                    break
                except subprocess.TimeoutExpired:
                    continue
        except BaseException:
            os.killpg(process.pid, signal.SIGTERM)
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                os.killpg(process.pid, signal.SIGKILL)
                process.wait()
            raise
    oom_kills_after = _cgroup_oom_kills()
    elapsed_seconds = time.monotonic() - started
    command_name = (
        Path(command[1]).name if len(command) > 1 else Path(command[0]).name
    )
    with log.open("ab") as timing_handle:
        timing_handle.write(
            (
                "timing command="
                + command_name
                + f" elapsed_seconds={elapsed_seconds:.3f}"
                + f" returncode={returncode}\n"
            ).encode("utf-8")
        )
        timing_handle.flush()
        os.fsync(timing_handle.fileno())
    resource_exhausted = confirmed_worker_oom(
        returncode=returncode,
        oom_kills_before=oom_kills_before,
        oom_kills_after=oom_kills_after,
    )
    if resource_report is not None:
        attempt = {
            "elapsed_seconds": round(elapsed_seconds, 3),
            "samples": samples,
            "process_group_cpu_seconds": round(process_group_cpu_seconds, 3),
            "average_cpu_cores": round(
                process_group_cpu_seconds
                / max(time.monotonic() - started, 0.001),
                3,
            ),
            "peak_sampled_cpu_cores": round(peak_sampled_cpu_cores, 3),
            "peak_process_group_rss_bytes": peak_process_group_rss,
            "peak_cgroup_memory_bytes": peak_cgroup_memory,
            "returncode": returncode,
            "resource_exhausted": resource_exhausted,
        }
        attempts = []
        if resource_report.is_file():
            try:
                previous = read_json(resource_report).get("attempts", [])
                if isinstance(previous, list):
                    attempts.extend(
                        item for item in previous if isinstance(item, dict)
                    )
            except (OSError, TypeError, ValueError):
                pass
        attempts.append(attempt)
        write_json(
            resource_report,
            {
                "schema_version": 1,
                "attempts": attempts,
                "elapsed_seconds": round(
                    sum(float(item["elapsed_seconds"]) for item in attempts),
                    3,
                ),
                "samples": sum(int(item["samples"]) for item in attempts),
                "process_group_cpu_seconds": round(sum(
                    float(item.get("process_group_cpu_seconds", 0.0))
                    for item in attempts
                ), 3),
                "average_cpu_cores": round(
                    sum(float(item.get("process_group_cpu_seconds", 0.0)) for item in attempts)
                    / max(sum(float(item["elapsed_seconds"]) for item in attempts), 0.001),
                    3,
                ),
                "peak_sampled_cpu_cores": round(max(
                    float(item.get("peak_sampled_cpu_cores", 0.0))
                    for item in attempts
                ), 3),
                "peak_process_group_rss_bytes": max(
                    int(item["peak_process_group_rss_bytes"])
                    for item in attempts
                ),
                "peak_cgroup_memory_bytes": max(
                    int(item["peak_cgroup_memory_bytes"])
                    for item in attempts
                ),
                "cgroup_memory_limit_bytes": (
                    _cgroup_memory_value("memory.max") or 0
                ),
                "returncode": returncode,
                "resource_exhausted": any(
                    item["resource_exhausted"] is True for item in attempts
                ),
            },
        )
    if returncode:
        raise MprojWorkerProcessError(
            returncode=returncode,
            resource_exhausted=resource_exhausted,
        )


def _execute_shard(
    *,
    tools_root: Path,
    source: Path,
    cache: Path,
    runtime: Path,
    materialized: Path,
    phase_root: Path,
    shard_index: int,
    reverse: bool,
    force_fresh: bool,
    backend_id: str,
    execution_artifact_mode: str,
    unit_result_cache: Path | None,
    unit_result_cache_baseline_plans: Path | None,
    unit_result_cache_write_only: bool,
    disable_unit_result_cache: bool,
    progress_seconds: float,
    instruction_limit: int,
) -> tuple[int, bool]:
    shard_name = f"shard-{shard_index:02d}"
    output = phase_root / shard_name
    shard_input = materialized / shard_name
    shard_units = shard_input / "units.jsonl.gz"
    if _complete_shard(
        output,
        units=shard_units,
        backend_id=backend_id,
        execution_artifact_mode=execution_artifact_mode,
        require_unit_cache=(
            unit_result_cache is not None and not reverse and not force_fresh
        ),
    ):
        return shard_index, True
    output.mkdir(parents=True, exist_ok=True)
    resource_report = output / "resource-usage.json"
    attempt_number = 1
    if resource_report.is_file():
        try:
            attempts = read_json(resource_report).get("attempts", ())
            if isinstance(attempts, list):
                attempt_number = len(attempts) + 1
        except (OSError, TypeError, ValueError):
            pass
    attempt_output = output / "attempts" / f"attempt-{attempt_number}"
    attempt_output.mkdir(parents=True, exist_ok=False)
    command = [
        sys.executable,
        str(tools_root / "mproj_unit_execute.py"),
        str(source),
        str(cache),
        str(shard_units),
        str(shard_input / "anchors.jsonl.gz"),
        "--runtime",
        str(runtime),
        "--executions",
        str(attempt_output / "executions.jsonl.gz"),
        "--errors",
        str(attempt_output / "errors.jsonl"),
        "--witnesses",
        str(attempt_output / "witnesses.jsonl"),
        "--mutation-proofs",
        str(attempt_output / "mutation-proofs.jsonl"),
        "--evidence",
        str(attempt_output / "evidence.jsonl"),
        "--report",
        str(attempt_output / "report.json"),
        "--execution-artifact-mode",
        execution_artifact_mode,
        "--progress-file",
        str(attempt_output / "progress.json"),
        "--progress-seconds",
        str(progress_seconds),
        "--instruction-limit",
        str(instruction_limit),
    ]
    if reverse:
        command.append("--reverse")
    elif force_fresh or disable_unit_result_cache:
        command.append("--disable-unit-result-cache")
    elif unit_result_cache is not None:
        command.extend(("--unit-result-cache", str(unit_result_cache)))
        if unit_result_cache_write_only:
            command.append("--unit-result-cache-write-only")
        if unit_result_cache_baseline_plans is not None:
            command.extend(
                (
                    "--unit-result-cache-baseline-plans",
                    str(unit_result_cache_baseline_plans),
                )
            )
    _run_command(
        command,
        log=attempt_output / "runner.log",
        stderr=attempt_output / "runner.stderr",
        resource_report=resource_report,
    )
    if not _complete_shard(
        attempt_output,
        units=shard_units,
        backend_id=backend_id,
        execution_artifact_mode=execution_artifact_mode,
        require_unit_cache=(
            unit_result_cache is not None and not reverse and not force_fresh
        ),
    ):
        raise MprojCacheError(
            f"MPROJ_UNIT_CAMPAIGN_RUN: {shard_name} did not publish complete artifacts"
        )
    for name in ARTIFACTS:
        os.replace(attempt_output / name, output / name)
    cache_summary = attempt_output / "unit-cache-summary.json"
    if cache_summary.is_file():
        os.replace(cache_summary, output / cache_summary.name)
    if not _complete_shard(
        output,
        units=shard_units,
        backend_id=backend_id,
        execution_artifact_mode=execution_artifact_mode,
        require_unit_cache=(
            unit_result_cache is not None and not reverse and not force_fresh
        ),
    ):
        raise MprojCacheError(
            f"MPROJ_UNIT_CAMPAIGN_RUN: {shard_name} atomic publication failed"
        )
    return shard_index, False


def _run_phase(
    *,
    phase: str,
    shard_indices: list[int],
    workers: int,
    arguments: dict[str, Any],
) -> dict[str, Any]:
    phase_started = time.monotonic()
    # During orchestration the parent integration reporter owns the one
    # remote stream.  The coordinator still prints aggregate stdout events
    # for ProcessLauncher to consume; standalone runs keep remote reporting.
    remote_progress = None if os.environ.get("MPROJ_INTEGRATION_CHILD") == "1" else ProgressReporter(
        script_name="mproj-unit-campaign-run",
        started_at=phase_started,
    )
    phase_root = arguments["output"] / phase
    worker_arguments = {
        key: value
        for key, value in arguments.items()
        if key not in {
            "output", "shard_work", "shard_units", "max_resource_attempts"
        }
    }
    force_fresh = phase == "forward-replay"
    if force_fresh:
        worker_arguments["unit_result_cache"] = None
        worker_arguments["unit_result_cache_baseline_plans"] = None
        worker_arguments["unit_result_cache_write_only"] = False
    resource_failures: list[int] = []
    other_failures: list[tuple[int, Exception]] = []
    shard_work = {
        index: max(1, int(arguments.get("shard_work", {}).get(index, 1)))
        for index in shard_indices
    }
    configured_shard_units = arguments.get("shard_units", {})
    shard_units = {
        index: max(
            0,
            int(
                configured_shard_units.get(index, 1)
                if isinstance(configured_shard_units, dict)
                else 1
            ),
        )
        for index in shard_indices
    }
    total_units = sum(shard_units.values())
    total_work = sum(shard_work.values())
    completed_work = 0
    completed_items = 0
    progress_seconds = max(1.0, float(arguments.get("progress_seconds", 60.0)))
    last_progress = 0.0
    resource_retries = 0
    effective_cores = effective_cpu_limit()
    active_workers = 0
    throughput_samples: deque[tuple[float, int]] = deque(maxlen=8)
    throughput_samples.append((phase_started, 0))
    cache_counts = {"hits": 0, "misses": 0, "rejected_entries": 0}
    completed_indices: set[int] = set()
    running_indices: set[int] = set()

    def live_shard_progress(index: int) -> tuple[int, int, float | None]:
        attempts_root = phase_root / f"shard-{index:02d}" / "attempts"
        try:
            attempts = sorted(attempts_root.glob("attempt-*"))
        except OSError:
            return 0, shard_units[index], None
        if not attempts:
            return 0, shard_units[index], None
        path = attempts[-1] / "progress.json"
        try:
            value = read_json(path)
            completed = max(0, int(value.get("units_completed", 0)))
            total = max(0, int(value.get("units_total", shard_units[index])))
            age = max(0.0, time.time() - path.stat().st_mtime)
        except (OSError, TypeError, ValueError):
            return 0, shard_units[index], None
        if shard_units[index] and total != shard_units[index]:
            return 0, shard_units[index], None
        return min(completed, total), total, age

    def account_cache(index: int) -> None:
        path = phase_root / f"shard-{index:02d}" / "unit-cache-summary.json"
        if not path.is_file():
            return
        try:
            value = read_json(path)
            for name in cache_counts:
                cache_counts[name] += max(0, int(value.get(name, 0)))
        except (OSError, TypeError, ValueError):
            return

    def progress(*, force: bool = False) -> None:
        nonlocal last_progress
        now = time.monotonic()
        if not force and now - last_progress < progress_seconds:
            return
        live_units = sum(shard_units[index] for index in completed_indices)
        live_work = completed_work
        active_ages = []
        for index in running_indices - completed_indices:
            unit_count, unit_total, age = live_shard_progress(index)
            live_units += unit_count
            if unit_total:
                live_work += math.floor(shard_work[index] * unit_count / unit_total)
            if age is not None:
                active_ages.append(age)
        item_percent = live_units * 100 / total_units if total_units else 100.0
        work_percent = live_work * 100 / total_work if total_work else 100.0
        eta = None
        if live_work < throughput_samples[-1][1]:
            # A resource retry can reset a shard's live progress. Do not reuse
            # throughput from the abandoned attempt.
            throughput_samples.clear()
            throughput_samples.append((now, live_work))
        if live_work < total_work:
            first_time, first_work = throughput_samples[0]
            elapsed = now - first_time
            observed = live_work - first_work
            if elapsed > 0 and observed > 0:
                eta = math.ceil((total_work - live_work) * elapsed / observed)
        if live_work > throughput_samples[-1][1]:
            throughput_samples.append((now, live_work))
        cache_fields = (
            f" cache_hits={cache_counts['hits']} cache_misses={cache_counts['misses']} "
            f"cache_rejected={cache_counts['rejected_entries']}"
            if any(cache_counts.values())
            else ""
        )
        eta_field = f" eta={eta}s" if eta is not None else ""
        age_field = (
            f" oldest_progress={math.floor(max(active_ages))}s"
            if active_ages
            else ""
        )
        print(
            f"stage=campaign.{phase} status=running "
            f"items={live_units}/{total_units} progress={item_percent:.1f}% "
            f"shards={completed_items}/{len(shard_indices)} "
            f"work={work_percent:.1f}% work_items={live_work}/{total_work} "
            f"cores={active_workers}/{workers} cpu_limit={effective_cores} "
            f"retries={resource_retries}{cache_fields}{eta_field}{age_field} "
            f"elapsed_seconds={now - phase_started:.3f}",
            flush=True,
        )
        if remote_progress is not None:
            remote_progress.report(
                stage="campaign",
                phase=phase,
                progress=item_percent,
                uptime=now - phase_started,
                eta=eta,
                cpus_active=active_workers,
                cpus_total=effective_cores,
                cache_hits=cache_counts["hits"],
                cache_misses=cache_counts["misses"],
                total_progress_all_tasks=work_percent,
            )
        last_progress = now

    def execute(index: int) -> tuple[int, bool]:
        return _execute_shard(
            **worker_arguments,
            phase_root=phase_root,
            shard_index=index,
            reverse=phase == "reverse",
            force_fresh=force_fresh,
        )

    ordered = deque(sorted(shard_indices, key=lambda index: (-shard_work[index], index)))
    # Keep no more than the active allowance submitted.  This is within the
    # 2*w ready-queue bound and lets a confirmed OOM lower pressure before
    # untouched logical shards are dispatched.
    submission_workers = max(1, workers)
    with ThreadPoolExecutor(max_workers=workers) as executor:
        futures = {}

        def fill_ready() -> None:
            if other_failures:
                return
            while ordered and len(futures) < submission_workers:
                index = ordered.popleft()
                futures[executor.submit(execute, index)] = index
                running_indices.add(index)

        fill_ready()
        active_workers = min(workers, len(futures))
        progress(force=True)
        while futures:
            done, _pending = wait(
                tuple(futures), timeout=progress_seconds, return_when=FIRST_COMPLETED
            )
            if not done:
                progress(force=True)
                continue
            for future in done:
                index = futures.pop(future)
                running_indices.discard(index)
                try:
                    result_index, _resumed = future.result()
                except MprojWorkerProcessError as error:
                    if error.resource_exhausted:
                        resource_failures.append(index)
                        submission_workers = reduced_worker_limit(
                            submission_workers
                        )
                    else:
                        other_failures.append((index, error))
                    continue
                except Exception as error:
                    other_failures.append((index, error))
                    continue
                completed_items += 1
                completed_work += shard_work[result_index]
                completed_indices.add(result_index)
                account_cache(result_index)
            fill_ready()
            active_workers = min(submission_workers, len(futures))
            progress()

    retry_failures = []
    max_resource_attempts = max(1, int(arguments.get("max_resource_attempts", 3)))
    for index in sorted(resource_failures, key=lambda value: (-shard_work[value], value)):
        if other_failures or retry_failures:
            break
        # One affected logical shard is retried; cache behavior and membership
        # remain unchanged. Retrying serially is the lower-pressure form for a
        # single work item even when the phase cap remains above one.
        result_index = None
        last_error: Exception | None = None
        active_workers = 1
        running_indices.add(index)
        for _attempt in range(2, max_resource_attempts + 1):
            resource_retries += 1
            try:
                result_index, _resumed = execute(index)
                last_error = None
                break
            except MprojWorkerProcessError as error:
                last_error = error
                if not error.resource_exhausted:
                    break
            except Exception as error:
                last_error = error
                break
        if last_error is not None or result_index is None:
            running_indices.discard(index)
            retry_failures.append((index, last_error or RuntimeError("resource retry missing")))
            break
        running_indices.discard(index)
        completed_items += 1
        completed_work += shard_work[result_index]
        completed_indices.add(result_index)
        account_cache(result_index)
        progress()

    active_workers = 0
    progress(force=True)

    summary = _resource_summary(phase_root, workers=workers)
    wall_elapsed_seconds = time.monotonic() - phase_started
    if summary["measured_shards"]:
        peak_gib = summary["peak_process_group_rss_bytes"] / (1024**3)
        print(
            f"{phase} resource peak: {peak_gib:.2f} GiB per shard; "
            f"suggested worker limit {summary['suggested_worker_limit']}",
            flush=True,
        )
    failures = other_failures + retry_failures
    if failures:
        index, error = failures[0]
        if (
            isinstance(error, MprojWorkerProcessError)
            and error.resource_exhausted
        ):
            raise MprojInsufficientCampaignMemory(
                "MPROJ_UNIT_CAMPAIGN_RUN: one serialized shard exhausted memory"
            ) from error
        raise MprojCacheError(
            f"MPROJ_UNIT_CAMPAIGN_RUN: {phase} shard {index} failed after "
            f"the phase drained: {error}"
        ) from error
    print(
        f"timing stage=campaign.{phase} "
        f"elapsed_seconds={wall_elapsed_seconds:.3f} "
        f"shards={completed_items} workers={workers} retries={resource_retries}",
        flush=True,
    )
    return {
        **summary,
        "wall_elapsed_seconds": round(wall_elapsed_seconds, 3),
        "items_completed": completed_items,
        "items_total": len(shard_indices),
        "work_completed": completed_work,
        "work_total": total_work,
        "resource_retries": resource_retries,
        "cache": dict(cache_counts),
    }


def _merge_phase(
    *,
    tools_root: Path,
    source: Path,
    cache: Path,
    runtime: Path,
    units: Path,
    phase_root: Path,
    shard_count: int,
) -> Path:
    merged = phase_root / "merged"
    merged.mkdir(parents=True, exist_ok=True)
    command = [
        sys.executable,
        str(tools_root / "mproj_unit_campaign_merge.py"),
        str(source),
        str(cache),
        str(units),
        "--runtime",
        str(runtime),
    ]
    for index in range(shard_count):
        shard = phase_root / f"shard-{index:02d}"
        command.extend(("--witnesses", str(shard / "witnesses.jsonl")))
        command.extend(
            ("--mutation-proofs", str(shard / "mutation-proofs.jsonl"))
        )
        command.extend(("--execution-errors", str(shard / "errors.jsonl")))
    command.extend(
        (
            "--evidence",
            str(merged / "evidence.jsonl"),
            "--merged-witnesses",
            str(merged / "witnesses.jsonl"),
            "--merged-mutation-proofs",
            str(merged / "mutation-proofs.jsonl"),
            "--merged-execution-errors",
            str(merged / "errors.jsonl"),
            "--report",
            str(merged / "report.json"),
        )
    )
    _run_command(command, log=merged / "runner.log", stderr=merged / "runner.stderr")
    return merged


def _aggregate_unit_result_cache(
    *, phase_root: Path, shard_count: int
) -> dict[str, int]:
    totals = {
        "hits": 0, "misses": 0, "rejected_entries": 0, "writes": 0,
        "compatibility_hits": 0, "unclassified_hits": 0,
        "recovery_hits": 0, "write_failures": 0,
        "artifact_rebind_hits": 0,
    }
    for index in range(shard_count):
        path = phase_root / f"shard-{index:02d}" / "unit-cache-summary.json"
        if not path.is_file():
            raise MprojCacheError(
                "MPROJ_UNIT_CAMPAIGN_RUN: unit cache summary is missing"
            )
        summary = read_json(path)
        # Old summaries did not always retain hit provenance. Keep their
        # conservative replay requirement without modifying old artifacts.
        summary = dict(summary)
        if "compatibility_hits" not in summary:
            summary["unclassified_hits"] = summary.get("hits")
            summary["compatibility_hits"] = 0
        else:
            summary.setdefault("unclassified_hits", 0)
            if "artifact_rebind_hits" not in summary:
                # Earlier writers distinguished legacy plan keys but did not
                # record normalization of old artifacts under an exact key.
                hits, compatible = summary.get("hits"), summary["compatibility_hits"]
                if type(hits) is int and type(compatible) is int:
                    summary["unclassified_hits"] = hits - compatible
        summary.setdefault("artifact_rebind_hits", 0)
        summary.setdefault("recovery_hits", 0)
        summary.setdefault("write_failures", 0)
        for name in totals:
            value = summary.get(name)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise MprojCacheError(
                    "MPROJ_UNIT_CAMPAIGN_RUN: unit cache summary is invalid"
                )
            totals[name] += value
        if (
            summary["compatibility_hits"] + summary["unclassified_hits"]
            > summary["hits"]
            or summary["compatibility_hits"] + summary["recovery_hits"] > summary["hits"]
            or summary["compatibility_hits"] + summary["unclassified_hits"]
            + summary["artifact_rebind_hits"] > summary["hits"]
        ):
            raise MprojCacheError(
                "MPROJ_UNIT_CAMPAIGN_RUN: unit cache hit categories overlap"
            )
    return totals


def _cache_replay_reason(summary: dict[str, Any]) -> str | None:
    """Exact current-plan results compare directly with fresh reverse output.

    Historical compatibility reads retain old execution identities and still
    require a fresh forward reference. Unknown legacy provenance does too.
    Canonical forward/reverse byte comparison remains mandatory in every case.
    """

    if int(summary.get("hits", 0)) == 0:
        return None
    if (
        "compatibility_hits" not in summary or "artifact_rebind_hits" not in summary
        or int(summary.get("unclassified_hits", 0))
    ):
        return "unclassified_legacy_hits"
    if int(summary["compatibility_hits"]):
        return "historical_compatibility"
    if int(summary["artifact_rebind_hits"]):
        return "historical_artifact_rebind"
    return None


def _run_regression_suite(
    *,
    args: argparse.Namespace,
    suite: MprojRegressionSuite,
) -> int:
    """Run each accepted historical cohort under one current backend gate."""

    args.output.mkdir(parents=True, exist_ok=True)
    logs = args.output / "logs"
    logs.mkdir(exist_ok=True)
    backend_id = str(unicorn_backend_manifest()["backend_id"])
    max_units_per_shard = int(
        getattr(args, "max_units_per_shard", 1_000)
    )
    stop_after_forward = bool(
        getattr(args, "stop_after_forward", False)
    )
    unit_result_cache = getattr(args, "unit_result_cache", None)
    cohort_states = []
    for cohort in suite.cohorts:
        cohort_output = (
            args.output / "cohorts" / f"cohort-{cohort.ordinal:05d}"
        )
        command = [
            sys.executable,
            str(Path(__file__).resolve()),
            str(args.source),
            str(args.cache),
            str(cohort.units_path),
            str(cohort.anchors_path),
            "--runtime",
            str(args.runtime),
            "--output",
            str(cohort_output),
            "--shard-count",
            str(args.shard_count),
            "--workers",
            str(args.workers),
            "--max-units-per-shard",
            str(max_units_per_shard),
            "--execution-artifact-mode",
            "identity",
            "--minimum-forward-percent",
            "100",
            "--instruction-limit",
            str(args.instruction_limit),
        ]
        if stop_after_forward:
            command.append("--stop-after-forward")
        if unit_result_cache is not None:
            command.extend(("--unit-result-cache", str(unit_result_cache)))
        try:
            _run_command(
                command,
                log=logs / f"cohort-{cohort.ordinal:05d}.log",
                stderr=logs / f"cohort-{cohort.ordinal:05d}.stderr",
            )
        except MprojCacheError:
            failed_state = cohort_output / "campaign-state.json"
            if failed_state.is_file():
                failure = read_json(failed_state)
                merged_report_path = (
                    cohort_output / "forward" / "merged" / "report.json"
                )
                merged_report = (
                    read_json(merged_report_path)
                    if merged_report_path.is_file()
                    else {}
                )
                promotion_reasons = merged_report.get(
                    "promotion_reason_counts",
                    {},
                )
                execution_errors = merged_report.get(
                    "execution_error_counts",
                    {},
                )
                failure_report = {
                    "schema_version": 1,
                    "status": "failed_forward_gate",
                    "suite_id": suite.suite_id,
                    "backend_id": backend_id,
                    "campaign_version": MPROJ_UNIT_CAMPAIGN_VERSION,
                    "completed_cohorts": len(cohort_states),
                    "failed_cohort_ordinal": cohort.ordinal,
                    "unexecuted_cohorts": (
                        len(suite.cohorts) - len(cohort_states) - 1
                    ),
                    "promoted_exact_pcs": int(
                        failure.get("promoted_exact_pcs", 0)
                    ),
                    "cohort_exact_pcs": int(
                        failure.get("exact_pcs", cohort.exact_pcs)
                    ),
                    "missing_exact_pcs": int(
                        failure.get("missing_exact_pcs", cohort.exact_pcs)
                    ),
                    "promotion_reason_counts": (
                        dict(promotion_reasons)
                        if isinstance(promotion_reasons, dict)
                        else {}
                    ),
                    "execution_error_counts": (
                        dict(execution_errors)
                        if isinstance(execution_errors, dict)
                        else {}
                    ),
                    "passing_units_were_not_filtered": True,
                }
                write_json(
                    args.output / "suite-failure-report.json",
                    failure_report,
                )
                print(
                    f"regression cohort {cohort.ordinal + 1}/"
                    f"{len(suite.cohorts)} failed: "
                    f"{int(failure.get('promoted_exact_pcs', 0))}/"
                    f"{int(failure.get('exact_pcs', cohort.exact_pcs))} "
                    "exact PCs",
                    flush=True,
                )
            raise
        state = read_json(cohort_output / "campaign-state.json")
        expected_status = (
            "passed_forward_gate" if stop_after_forward else "passed"
        )
        if (
            state.get("status") != expected_status
            or int(state.get("units", -1)) != cohort.units
            or int(state.get("promoted_units", -1)) != cohort.units
            or int(state.get("exact_pcs", -1)) != cohort.exact_pcs
            or int(state.get("promoted_exact_pcs", -1)) != cohort.exact_pcs
            or float(state.get("forward_percent", 0)) != 100.0
            or state.get("backend_id") != backend_id
            or state.get("execution_artifact_mode", "identity") != "identity"
            or bool(state.get("reverse_artifacts_byte_identical"))
            != (not stop_after_forward)
            or bool(state.get("merged_artifacts_byte_identical"))
            != (not stop_after_forward)
        ):
            raise MprojCacheError(
                "MPROJ_UNIT_CAMPAIGN_RUN: regression suite cohort failed"
            )
        cohort_states.append(
            {
                "ordinal": cohort.ordinal,
                "units": cohort.units,
                "exact_pcs": cohort.exact_pcs,
                "shard_count": int(
                    state.get("shard_count", args.shard_count)
                ),
                "execution_artifact_mode": "identity",
                "forward_percent": 100.0,
                "reverse_artifacts_byte_identical": not stop_after_forward,
                "merged_artifacts_byte_identical": not stop_after_forward,
                **(
                    {"unit_result_cache": state["unit_result_cache"]}
                    if "unit_result_cache" in state
                    else {}
                ),
            }
        )
        print(
            f"regression cohort {cohort.ordinal + 1}/{len(suite.cohorts)}: "
            f"{cohort.units}/{cohort.units} units, "
            f"{cohort.exact_pcs}/{cohort.exact_pcs} exact PCs",
            flush=True,
        )

    final_suite = validate_mproj_regression_suite(suite.manifest_path)
    if final_suite.suite_id != suite.suite_id:
        raise MprojCacheError(
            "MPROJ_UNIT_CAMPAIGN_RUN: regression suite changed during execution"
        )
    (args.output / "suite-failure-report.json").unlink(missing_ok=True)
    summary = {
        "schema_version": 1,
        "suite_id": suite.suite_id,
        "backend_id": backend_id,
        "campaign_version": MPROJ_UNIT_CAMPAIGN_VERSION,
        "cohort_count": len(suite.cohorts),
        "units": suite.units,
        "promoted_units": suite.units,
        "exact_pcs": suite.exact_pcs,
        "promoted_exact_pcs": suite.exact_pcs,
        "forward_percent": 100.0,
        "cohorts": cohort_states,
    }
    cache_summaries = [
        state["unit_result_cache"]
        for state in cohort_states
        if "unit_result_cache" in state
    ]
    if cache_summaries:
        summary["unit_result_cache"] = {
            name: sum(int(value.get(name, 0)) for value in cache_summaries)
            for name in (
                "hits", "misses", "rejected_entries", "writes", "compatibility_hits",
                "recovery_hits", "write_failures",
                "artifact_rebind_hits",
            )
        }
        summary["unit_result_cache"]["unclassified_hits"] = sum(
            int(value.get("unclassified_hits", 0))
            if "compatibility_hits" in value and "artifact_rebind_hits" in value
            else int(value["hits"]) - int(value.get("compatibility_hits", 0))
            for value in cache_summaries
        )
    write_json(args.output / "forward-suite-summary.json", summary)
    if stop_after_forward:
        state = {
            **summary,
            "status": "passed_forward_gate",
            "maximum_units_per_shard": max_units_per_shard,
            "execution_artifact_mode": "identity",
            "workers": args.workers,
            "minimum_forward_percent": 100.0,
            "reverse_artifacts_byte_identical": False,
            "merged_artifacts_byte_identical": False,
            "suite_summaries_byte_identical": False,
            "regression_suite_verified": True,
        }
        write_json(args.output / "campaign-state.json", state)
        print(
            "regression suite forward gate passed: "
            f"{suite.units}/{suite.units} units, "
            f"{suite.exact_pcs}/{suite.exact_pcs} exact PCs; "
            "reverse pending",
            flush=True,
        )
        return 0
    write_json(args.output / "reverse-suite-summary.json", summary)
    if not _files_equal(
        args.output / "forward-suite-summary.json",
        args.output / "reverse-suite-summary.json",
    ):
        raise MprojCacheError(
            "MPROJ_UNIT_CAMPAIGN_RUN: suite summaries differ"
        )
    state = {
        **summary,
        "status": "passed",
        "maximum_units_per_shard": max_units_per_shard,
        "execution_artifact_mode": "identity",
        "workers": args.workers,
        "minimum_forward_percent": 100.0,
        "reverse_artifacts_byte_identical": True,
        "merged_artifacts_byte_identical": True,
        "suite_summaries_byte_identical": True,
        "regression_suite_verified": True,
    }
    write_json(args.output / "campaign-state.json", state)
    print(
        "regression suite passed: "
        f"{suite.units}/{suite.units} units, "
        f"{suite.exact_pcs}/{suite.exact_pcs} exact PCs; "
        "reverse byte-identical",
        flush=True,
    )
    return 0


def main() -> int:
    campaign_started = time.monotonic()
    parser = argparse.ArgumentParser()
    parser.add_argument("source", type=Path)
    parser.add_argument("cache", type=Path)
    parser.add_argument(
        "units",
        type=Path,
        nargs="?",
        help="statically admitted cohort",
    )
    parser.add_argument("anchors", type=Path, nargs="?")
    parser.add_argument("--runtime", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--shard-count", type=int, required=True)
    parser.add_argument("--workers", type=int, default=1)
    parser.add_argument("--instruction-limit", type=int, default=10_000)
    parser.add_argument(
        "--materialized-inputs",
        type=Path,
        help="validated read-only shard inputs prepared by an equivalent run",
    )
    parser.add_argument(
        "--progress-seconds",
        type=float,
        default=60.0,
        help="minimum interval for compact aggregate progress",
    )
    parser.add_argument("--max-resource-attempts", type=int, default=3)
    parser.add_argument("--max-units-per-shard", type=int, default=1_000)
    parser.add_argument(
        "--execution-artifact-mode",
        choices=("full", "identity"),
        default="full",
    )
    parser.add_argument("--minimum-forward-percent", type=float, default=97.0)
    parser.add_argument("--stop-after-forward", action="store_true")
    parser.add_argument(
        "--unit-result-cache",
        type=Path,
        help="opt-in compact cache for complete forward unit plans",
    )
    parser.add_argument(
        "--unit-result-cache-baseline-plans",
        type=Path,
        help="frozen compact plans allowed for validated compatibility reads",
    )
    parser.add_argument(
        "--disable-unit-result-cache",
        action="store_true",
        help="execute every forward unit fresh without reading or writing the result cache",
    )
    parser.add_argument(
        "--unit-result-cache-write-only",
        action="store_true",
        help="execute every forward unit fresh and append only complete cache records",
    )
    parser.add_argument("--regression-corpus-manifest", type=Path)
    parser.add_argument("--regression-suite-manifest", type=Path)
    parser.add_argument("--prior-accepted-units", type=Path)
    parser.add_argument("--prior-accepted-evidence", type=Path)
    parser.add_argument("--accept-output", type=Path)
    parser.add_argument("--library")
    parser.add_argument("--library-key")
    parser.add_argument("--denominator", type=int)
    parser.add_argument("--coverage-scope", type=Path)
    parser.add_argument(
        "--other-library",
        nargs=3,
        action="append",
        default=[],
        metavar=("KEY", "EXACT", "DENOMINATOR"),
    )
    args = parser.parse_args()
    cache_config = args.output / "unit-cache-config.json"
    if (
        not args.disable_unit_result_cache
        and args.unit_result_cache is None
        and cache_config.is_file()
    ):
        configured = read_json(cache_config)
        if configured.get("enabled") is True:
            args.unit_result_cache = Path(str(configured["path"]))
            args.unit_result_cache_write_only = (
                configured.get("read_policy") == "write_only"
            )
            if configured.get("baseline_plans") is not None:
                args.unit_result_cache_baseline_plans = Path(
                    str(configured["baseline_plans"])
                )
    if (
        args.unit_result_cache is None
        and not args.disable_unit_result_cache
        and (
            args.regression_suite_manifest is not None
            or args.execution_artifact_mode == "identity"
        )
        and not args.output.exists()
    ):
        args.unit_result_cache = DEFAULT_MPROJ_UNIT_RESULT_CACHE
    if args.unit_result_cache is not None:
        args.output.mkdir(parents=True, exist_ok=True)
        write_json(
            cache_config,
            {
                "schema_version": 1,
                "enabled": True,
                "read_policy": (
                    "write_only" if args.unit_result_cache_write_only else "read_write"
                ),
                "path": str(args.unit_result_cache),
                "baseline_plans": (
                    str(args.unit_result_cache_baseline_plans)
                    if args.unit_result_cache_baseline_plans is not None
                    else None
                ),
            },
        )
    if args.disable_unit_result_cache and (
        args.unit_result_cache is not None
        or args.unit_result_cache_baseline_plans is not None
    ):
        parser.error(
            "--disable-unit-result-cache conflicts with unit-result cache options"
        )
    if args.unit_result_cache_write_only and args.unit_result_cache is None:
        parser.error("write-only unit-result cache requires --unit-result-cache")
    if (
        args.unit_result_cache_write_only
        and args.unit_result_cache_baseline_plans is not None
    ):
        parser.error("write-only unit-result cache cannot use baseline plans")
    if (
        args.unit_result_cache_baseline_plans is not None
        and args.unit_result_cache is None
    ):
        parser.error("baseline plans require --unit-result-cache")
    if (
        args.shard_count <= 0
        or args.workers <= 0
        or args.max_units_per_shard <= 0
        or args.progress_seconds <= 0
        or args.max_resource_attempts <= 0
        or args.instruction_limit <= 0
    ):
        parser.error("shard count, workers, and shard size must be positive")
    if not 0 < args.minimum_forward_percent <= 100:
        parser.error("minimum forward percent must be in (0, 100]")
    if (
        args.unit_result_cache is not None
        and args.regression_suite_manifest is None
        and args.execution_artifact_mode != "identity"
    ):
        parser.error("--unit-result-cache requires identity artifacts")
    if (
        args.regression_corpus_manifest is not None
        and args.regression_suite_manifest is not None
    ):
        parser.error("choose one regression manifest")
    if args.materialized_inputs is not None and args.regression_suite_manifest is not None:
        parser.error("a regression suite cannot reuse one cohort's materialized inputs")
    acceptance_values = (
        args.prior_accepted_units,
        args.prior_accepted_evidence,
        args.accept_output,
        args.library,
        args.library_key,
        args.denominator,
        args.coverage_scope,
    )
    if any(value is not None for value in acceptance_values) and not all(
        value is not None for value in acceptance_values
    ):
        parser.error("acceptance options must be supplied together")
    if args.stop_after_forward and any(
        value is not None for value in acceptance_values
    ):
        parser.error("forward-only execution cannot accept coverage")
    requested_workers = args.workers
    effective_cores = effective_cpu_limit()
    args.workers = min(requested_workers, effective_cores)
    print(
        f"resources: cores {args.workers}/{effective_cores}; "
        f"requested workers {requested_workers}",
        flush=True,
    )
    if args.regression_suite_manifest is not None:
        if args.units is not None or args.anchors is not None:
            parser.error("a regression suite supplies its own cohort inputs")
        if args.minimum_forward_percent != 100.0:
            parser.error("a regression suite requires a 100% forward gate")
        if any(value is not None for value in acceptance_values):
            parser.error("a compatibility suite cannot add accepted coverage")
        suite = validate_mproj_regression_suite(
            args.regression_suite_manifest
        )
        print(
            "regression suite verified: "
            f"{len(suite.cohorts)} cohorts, {suite.units} units, "
            f"{suite.exact_pcs} exact PCs; gate 100%",
            flush=True,
        )
        return _run_regression_suite(args=args, suite=suite)
    if args.units is None or args.anchors is None:
        parser.error("units and anchors are required without a regression suite")
    unit_count = sum(1 for _ in read_jsonl(args.units))
    args.shard_count = max(
        args.shard_count,
        math.ceil(unit_count / args.max_units_per_shard),
    )
    regression_summary = None
    if args.regression_corpus_manifest is not None:
        if args.minimum_forward_percent != 100.0:
            parser.error("a regression corpus requires a 100% forward gate")
        regression_summary = validate_mproj_regression_corpus(
            args.regression_corpus_manifest,
            units_path=args.units,
            anchors_path=args.anchors,
        )
        print(
            "regression corpus verified: "
            f"{regression_summary['units']} units, "
            f"{regression_summary['exact_pcs']} exact PCs; gate 100%",
            flush=True,
        )
    tools_root = Path(__file__).resolve().parent
    args.output.mkdir(parents=True, exist_ok=True)
    materialized = (
        args.materialized_inputs
        if args.materialized_inputs is not None
        else args.output / "inputs"
    )
    materialized_manifest = materialized / "manifest.json"
    materialize_started = time.monotonic()
    reused_materialized_inputs = args.materialized_inputs is not None
    if reused_materialized_inputs and not materialized_manifest.is_file():
        raise MprojCacheError(
            "MPROJ_UNIT_CAMPAIGN_RUN: reusable materialized inputs are missing"
        )
    if not materialized_manifest.is_file():
        _run_command(
            [
                sys.executable,
                str(tools_root / "mproj_unit_shard_materialize.py"),
                str(args.units),
                str(args.anchors),
                "--shard-count",
                str(args.shard_count),
                "--output",
                str(materialized),
            ],
            log=args.output / "materialize.log",
            stderr=args.output / "materialize.stderr",
        )
    materialize_seconds = time.monotonic() - materialize_started
    manifest = read_json(materialized_manifest)
    manifest_body = {
        key: value for key, value in manifest.items() if key != "manifest_id"
    }
    if (
        manifest.get("manifest_id") != stable_digest(manifest_body)
        or manifest.get("source_units_sha256") != sha256_file(args.units)
        or manifest.get("source_anchors_sha256") != sha256_file(args.anchors)
        or int(manifest.get("shard_count", 0)) != args.shard_count
    ):
        raise MprojCacheError(
            "MPROJ_UNIT_CAMPAIGN_RUN: materialized inputs are stale"
        )
    if reused_materialized_inputs:
        raw_shards = manifest.get("shards")
        if not isinstance(raw_shards, list) or len(raw_shards) != args.shard_count:
            raise MprojCacheError(
                "MPROJ_UNIT_CAMPAIGN_RUN: reusable shard manifest is incomplete"
            )
        for expected_index, shard in enumerate(raw_shards):
            if (
                not isinstance(shard, dict)
                or int(shard.get("shard_index", -1)) != expected_index
            ):
                raise MprojCacheError(
                    "MPROJ_UNIT_CAMPAIGN_RUN: reusable shard order is invalid"
                )
            shard_root = materialized / f"shard-{expected_index:02d}"
            for name, field in (
                ("units.jsonl.gz", "units_sha256"),
                ("anchors.jsonl.gz", "anchors_sha256"),
            ):
                path = shard_root / name
                if not path.is_file() or sha256_file(path) != shard.get(field):
                    raise MprojCacheError(
                        "MPROJ_UNIT_CAMPAIGN_RUN: reusable shard input is corrupt"
                    )
    print(
        "timing stage=campaign.materialize "
        f"elapsed_seconds={materialize_seconds:.3f} "
        f"reused={int(reused_materialized_inputs)} shards={args.shard_count}",
        flush=True,
    )

    common = {
        "tools_root": tools_root,
        "source": args.source,
        "cache": args.cache,
        "runtime": args.runtime,
        "materialized": materialized,
        "output": args.output,
        "backend_id": str(unicorn_backend_manifest()["backend_id"]),
        "execution_artifact_mode": args.execution_artifact_mode,
        "unit_result_cache": args.unit_result_cache,
        "unit_result_cache_baseline_plans": (
            args.unit_result_cache_baseline_plans
        ),
        "unit_result_cache_write_only": args.unit_result_cache_write_only,
        "disable_unit_result_cache": args.disable_unit_result_cache,
        "shard_work": {
            int(item["shard_index"]): max(
                1, int(item.get("estimated_work", item.get("units", 1)))
            )
            for item in manifest.get("shards", ())
        },
        "shard_units": {
            int(item["shard_index"]): max(0, int(item.get("units", 0)))
            for item in manifest.get("shards", ())
        },
        "progress_seconds": args.progress_seconds,
        "instruction_limit": args.instruction_limit,
        "max_resource_attempts": args.max_resource_attempts,
    }
    campaign_timings: dict[str, float] = {
        "materialize": round(materialize_seconds, 3),
    }
    cache_diagnostics: dict[str, Any] = {}

    def publish_campaign_diagnostics(
        status: str,
        phase_summaries: dict[str, dict[str, Any]],
    ) -> None:
        write_json(
            args.output / "campaign-resource-summary.json",
            {
                "schema_version": 1,
                "status": status,
                "timing_seconds": dict(sorted(campaign_timings.items())),
                "cache_reuse": dict(cache_diagnostics),
                "total_elapsed_seconds": round(
                    time.monotonic() - campaign_started, 3
                ),
                **phase_summaries,
            },
        )

    forward_resource_summary = _run_phase(
        phase="forward",
        shard_indices=list(range(args.shard_count)),
        workers=args.workers,
        arguments=common,
    )
    forward_root = args.output / "forward"
    cache_state = (
        {
            "unit_result_cache": _aggregate_unit_result_cache(
                phase_root=forward_root,
                shard_count=args.shard_count,
            )
        }
        if args.unit_result_cache is not None
        else {}
    )
    cache_summary = cache_state.get("unit_result_cache", {})
    cache_replay_reason = _cache_replay_reason(cache_summary)
    if cache_summary:
        exact_hits = (
            cache_summary["hits"] - cache_summary["compatibility_hits"]
            - cache_summary["unclassified_hits"]
        )
        cache_diagnostics.update({
            **cache_summary,
            "exact_hits": exact_hits,
            "forward_hit_percent": round(100.0 * cache_summary["hits"] / max(1, unit_count), 6),
            "fresh_replay_reason": cache_replay_reason,
        })
        print(
            f"cache exact_hits={exact_hits} "
            f"compatible_hits={cache_summary['compatibility_hits']} "
            f"unclassified_hits={cache_summary['unclassified_hits']} "
            f"recovered_hits={cache_summary['recovery_hits']} "
            f"artifact_rebind_hits={cache_summary['artifact_rebind_hits']} "
            f"misses={cache_summary['misses']} "
            f"rejected={cache_summary['rejected_entries']} "
            f"write_failures={cache_summary['write_failures']} "
            f"forward_hit_percent={cache_diagnostics['forward_hit_percent']:.6f} "
            f"fresh_replay={cache_replay_reason or 'not_required'}",
            flush=True,
        )
    forward_post_started = time.monotonic()
    forward_merged = _merge_phase(
        tools_root=tools_root,
        source=args.source,
        cache=args.cache,
        runtime=args.runtime,
        units=args.units,
        phase_root=forward_root,
        shard_count=args.shard_count,
    )
    gate = _exact_pc_gate(
        units=args.units,
        evidence=forward_merged / "evidence.jsonl",
    )
    campaign_timings["forward_merge_and_gate"] = round(
        time.monotonic() - forward_post_started, 3
    )
    campaign_timings["forward_execution"] = float(
        forward_resource_summary.get("wall_elapsed_seconds", 0.0)
    )
    phase_summaries = {"forward": forward_resource_summary}
    publish_campaign_diagnostics("forward_gate_complete", phase_summaries)
    if (
        regression_summary is not None
        and int(gate["exact_pcs"]) != int(regression_summary["exact_pcs"])
    ):
        raise MprojCacheError(
            "MPROJ_UNIT_CAMPAIGN_RUN: regression exact-PC manifest differs"
        )
    print(
        "forward exact-PC gate: "
        f"{gate['promoted_exact_pcs']}/{gate['exact_pcs']} "
        f"({gate['forward_percent']:.6f}%)",
        flush=True,
    )
    if float(gate["forward_percent"]) < args.minimum_forward_percent:
        write_json(
            args.output / "campaign-state.json",
            {
                "schema_version": 1,
                "status": "failed_forward_gate",
                "backend_id": common["backend_id"],
                "campaign_version": MPROJ_UNIT_CAMPAIGN_VERSION,
                "shard_count": args.shard_count,
                "workers": args.workers,
                "minimum_forward_percent": args.minimum_forward_percent,
                **gate,
                "missing_exact_pcs": (
                    int(gate["exact_pcs"])
                    - int(gate["promoted_exact_pcs"])
                ),
                "reverse_artifacts_byte_identical": False,
                "merged_artifacts_byte_identical": False,
                "regression_corpus_verified": regression_summary is not None,
                "execution_artifact_mode": args.execution_artifact_mode,
                **cache_state,
            },
        )
        raise MprojCacheError("MPROJ_UNIT_CAMPAIGN_RUN: forward gate failed")

    if args.stop_after_forward:
        write_json(
            args.output / "campaign-state.json",
            {
                "schema_version": 1,
                "status": "passed_forward_gate",
                "backend_id": common["backend_id"],
                "campaign_version": MPROJ_UNIT_CAMPAIGN_VERSION,
                "shard_count": args.shard_count,
                "workers": args.workers,
                "minimum_forward_percent": args.minimum_forward_percent,
                **gate,
                "reverse_artifacts_byte_identical": False,
                "merged_artifacts_byte_identical": False,
                "regression_corpus_verified": regression_summary is not None,
                "execution_artifact_mode": args.execution_artifact_mode,
                **cache_state,
            },
        )
        publish_campaign_diagnostics("passed_forward_gate", phase_summaries)
        print("forward gate passed; reverse pending", flush=True)
        return 0

    reverse_resource_summary = _run_phase(
        phase="reverse",
        shard_indices=list(reversed(range(args.shard_count))),
        workers=args.workers,
        arguments=common,
    )
    campaign_timings["reverse_execution"] = float(
        reverse_resource_summary.get("wall_elapsed_seconds", 0.0)
    )
    phase_summaries["reverse"] = reverse_resource_summary
    publish_campaign_diagnostics("reverse_complete", phase_summaries)
    reverse_root = args.output / "reverse"
    deterministic_forward_root = forward_root
    authoritative_gate = gate
    fresh_replay_required = False
    fresh_replay_completed = False
    replay_resource_summary = None
    if cache_replay_reason is not None:
        fresh_replay_required = True
        replay_resource_summary = _run_phase(
            phase="forward-replay",
            shard_indices=list(range(args.shard_count)),
            workers=args.workers,
            arguments=common,
        )
        campaign_timings["forward_replay_execution"] = float(
            replay_resource_summary.get("wall_elapsed_seconds", 0.0)
        )
        phase_summaries["forward_replay"] = replay_resource_summary
        publish_campaign_diagnostics("forward_replay_complete", phase_summaries)
        deterministic_forward_root = args.output / "forward-replay"
        replay_merged = _merge_phase(
            tools_root=tools_root,
            source=args.source,
            cache=args.cache,
            runtime=args.runtime,
            units=args.units,
            phase_root=deterministic_forward_root,
            shard_count=args.shard_count,
        )
        replay_gate = _exact_pc_gate(
            units=args.units,
            evidence=replay_merged / "evidence.jsonl",
        )
        if (
            replay_gate["promoted_exact_pcs"] != replay_gate["exact_pcs"]
            or replay_gate["exact_pcs"] != gate["exact_pcs"]
        ):
            raise MprojCacheError(
                "MPROJ_UNIT_CAMPAIGN_RUN: fresh forward replay gate failed"
            )
        print(
            "fresh forward replay exact-PC gate: "
            f"{replay_gate['promoted_exact_pcs']}/{replay_gate['exact_pcs']} "
            f"({replay_gate['forward_percent']:.6f}%)",
            flush=True,
        )
        forward_merged = replay_merged
        authoritative_gate = replay_gate
        fresh_replay_completed = True
    for index in range(args.shard_count):
        forward = deterministic_forward_root / f"shard-{index:02d}"
        reverse = reverse_root / f"shard-{index:02d}"
        for name in ARTIFACTS:
            if not _files_equal(forward / name, reverse / name):
                raise MprojCacheError(
                    f"MPROJ_UNIT_CAMPAIGN_RUN: reverse differs at shard {index} {name}"
                )

    determinism_started = time.monotonic()
    reverse_merged = _merge_phase(
        tools_root=tools_root,
        source=args.source,
        cache=args.cache,
        runtime=args.runtime,
        units=args.units,
        phase_root=reverse_root,
        shard_count=args.shard_count,
    )
    for name in MERGED_ARTIFACTS:
        if not _files_equal(forward_merged / name, reverse_merged / name):
            raise MprojCacheError(
                f"MPROJ_UNIT_CAMPAIGN_RUN: merged reverse differs at {name}"
            )
    campaign_timings["reverse_merge_and_determinism"] = round(
        time.monotonic() - determinism_started, 3
    )

    state = {
        "schema_version": 1,
        "status": "passed",
        "backend_id": common["backend_id"],
        "campaign_version": MPROJ_UNIT_CAMPAIGN_VERSION,
        "shard_count": args.shard_count,
        "workers": args.workers,
        "minimum_forward_percent": args.minimum_forward_percent,
        **authoritative_gate,
        "cache_backed_forward_gate": gate,
        "authoritative_forward_phase": (
            "forward-replay" if fresh_replay_required else "forward"
        ),
        "fresh_replay_required": fresh_replay_required,
        "fresh_replay_completed": fresh_replay_completed,
        "fresh_replay_reason": cache_replay_reason,
        "reverse_artifacts_byte_identical": True,
        "merged_artifacts_byte_identical": True,
        "regression_corpus_verified": regression_summary is not None,
        "execution_artifact_mode": args.execution_artifact_mode,
        **cache_state,
    }
    publish_campaign_diagnostics("passed", phase_summaries)
    state = bind_campaign_replay(
        state, source=args.source, units=args.units,
        evidence=forward_merged / "evidence.jsonl",
    )
    write_json(args.output / "campaign-state.json", state)
    print("reverse and merged artifacts: byte-identical", flush=True)
    if args.accept_output is not None:
        acceptance_command = [
            sys.executable,
            str(tools_root / "mproj_unit_campaign_accept.py"),
            str(args.prior_accepted_units),
            str(args.prior_accepted_evidence),
            str(args.units),
            str(forward_merged / "evidence.jsonl"),
            "--campaign-state",
            str(args.output / "campaign-state.json"),
            "--coverage-scope",
            str(args.coverage_scope),
            "--library",
            str(args.library),
            "--library-key",
            str(args.library_key),
            "--denominator",
            str(args.denominator),
            "--output",
            str(args.accept_output),
        ]
        for key, exact, denominator in args.other_library:
            acceptance_command.extend(
                ("--other-library", key, exact, denominator)
            )
        _run_command(
            acceptance_command,
            log=args.output / "accept.log",
            stderr=args.output / "accept.stderr",
        )
        print(f"accepted ledger: {args.accept_output}", flush=True)
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except MprojInsufficientCampaignMemory:
        print(
            "stage=campaign status=failed reason=INSUFFICIENT_MEMORY decision=STOP",
            file=sys.stderr,
        )
        raise SystemExit(EXIT_INSUFFICIENT_MEMORY)

#!/usr/bin/env python3
"""Build and compare complete unit plans without executing a campaign."""

from __future__ import annotations

import argparse
import os
import time
from concurrent.futures import FIRST_COMPLETED, ProcessPoolExecutor, wait
from concurrent.futures.process import BrokenProcessPool
from pathlib import Path
from typing import Any

from armport.io import (
    read_jsonl,
    sha256_file,
    stable_digest,
    write_gzip_jsonl,
    write_json,
    write_jsonl,
)
from armport.mproj_block_anchors import MprojBlockAnchor
from armport.mproj_bridge import parse_mproj_cache
from armport.mproj_differential import MprojDifferentialHarness
from armport.mproj_emulator import MprojUnicornBoundaryRunner
from armport.mproj_runtime_state import MprojRuntimeStateContract
from armport.mproj_unit_campaign import build_mproj_verification_unit_execution_plan
from armport.mproj_unit_result_cache import compare_mproj_unit_result_plans
from armport.mproj_integration_scheduler import effective_cpu_limit
from armport.mproj_verification_ir import MprojVerificationUnit
from armport.progress_reporting import ProgressReporter


_PLAN_WORKER_CONTEXT: tuple[
    MprojUnicornBoundaryRunner,
    str,
    dict[str, MprojBlockAnchor],
    int,
    int,
] | None = None
_PLAN_WORKER_INITIALIZATION_SECONDS = 0.0
_PLAN_WORKER_INITIALIZATION_UNREPORTED = False


def _cgroup_oom_kills() -> int | None:
    try:
        for line in Path("/sys/fs/cgroup/memory.events").read_text().splitlines():
            name, value = line.split()
            if name == "oom_kill":
                return int(value)
    except (OSError, TypeError, ValueError):
        return None
    return None


def _initialize_plan_worker(
    cache_path: Path,
    source_path: Path,
    runtime_sha256: str,
    anchors_path: Path,
    master_seed: int,
    instruction_limit: int,
) -> None:
    """Load immutable planning inputs once in each worker process."""

    global _PLAN_WORKER_CONTEXT
    global _PLAN_WORKER_INITIALIZATION_SECONDS
    global _PLAN_WORKER_INITIALIZATION_UNREPORTED
    started = time.monotonic()
    runner = MprojUnicornBoundaryRunner(
        cache=parse_mproj_cache(cache_path),
        source_path=source_path,
        runtime_sha256=runtime_sha256,
    )
    contract_id = MprojDifferentialHarness(
        MprojRuntimeStateContract(runner.dispatcher)
    ).contract_id
    anchors = {
        anchor.anchor_id: anchor
        for anchor in (
            MprojBlockAnchor.from_record(record) for record in read_jsonl(anchors_path)
        )
    }
    _PLAN_WORKER_CONTEXT = (
        runner,
        contract_id,
        anchors,
        master_seed,
        instruction_limit,
    )
    _PLAN_WORKER_INITIALIZATION_SECONDS = time.monotonic() - started
    _PLAN_WORKER_INITIALIZATION_UNREPORTED = True


def _build_plan_record(
    unit: MprojVerificationUnit,
) -> tuple[dict[str, Any], dict[str, float]]:
    global _PLAN_WORKER_INITIALIZATION_UNREPORTED
    context = _PLAN_WORKER_CONTEXT
    if context is None:
        raise RuntimeError("MPROJ_UNIT_CACHE_PLAN: worker is not initialized")
    runner, contract_id, anchors, master_seed, instruction_limit = context
    anchor_ids = {
        cutpoint.entry_anchor_id
        for cutpoint in unit.entry_cutpoints
        if cutpoint.entry_anchor_id is not None
    }
    if len(anchor_ids) > 1 or anchor_ids - set(anchors):
        raise ValueError("MPROJ_UNIT_CACHE_PLAN: entry anchor differs")
    anchor = anchors[next(iter(anchor_ids))] if anchor_ids else None
    task_started = time.monotonic()
    analysis_before = sum(
        runner.measurements.seconds[name]
        for name in (
            "directed_recipe_solving",
            "directed_recipe_retargeting",
            "predicated_recipe_construction",
        )
    )
    plan = build_mproj_verification_unit_execution_plan(
        runner=runner,
        unit=unit,
        anchor=anchor,
        differential_contract_id=contract_id,
        master_seed=master_seed,
        instruction_limit=instruction_limit,
        artifact_mode="identity",
    )
    analysis_after = sum(
        runner.measurements.seconds[name]
        for name in (
            "directed_recipe_solving",
            "directed_recipe_retargeting",
            "predicated_recipe_construction",
        )
    )
    task_seconds = time.monotonic() - task_started
    record = {
        "unit_id": unit.unit_id,
        "plan_id": plan["plan_id"],
        "semantic_features": list(
            plan.get("repair", {}).get("semantic_features", ())
        ),
        "semantic_version": plan.get("repair", {}).get("version"),
        "source_guest_pcs": [
            hex(instruction.guest_pc) for instruction in unit.source_instructions
        ],
    }
    initialization_seconds = (
        _PLAN_WORKER_INITIALIZATION_SECONDS
        if _PLAN_WORKER_INITIALIZATION_UNREPORTED
        else 0.0
    )
    _PLAN_WORKER_INITIALIZATION_UNREPORTED = False
    analysis_seconds = analysis_after - analysis_before
    return record, {
        "worker_initialization_seconds": initialization_seconds,
        "recipe_analysis_seconds": analysis_seconds,
        "other_plan_seconds": max(0.0, task_seconds - analysis_seconds),
        "task_seconds": task_seconds,
    }


def main() -> int:
    total_started = time.monotonic()
    parser = argparse.ArgumentParser()
    parser.add_argument("source", type=Path)
    parser.add_argument("cache", type=Path)
    parser.add_argument("units", type=Path)
    parser.add_argument("anchors", type=Path)
    parser.add_argument("--runtime", type=Path, required=True)
    parser.add_argument("--plans", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--baseline-plans", type=Path)
    parser.add_argument("--master-seed", type=lambda value: int(value, 0), default=0x4E5334)
    parser.add_argument("--instruction-limit", type=int, default=10_000)
    parser.add_argument("--workers", type=int, default=1)
    parser.add_argument("--progress-seconds", type=float, default=30.0)
    args = parser.parse_args()
    if args.instruction_limit <= 0 or args.workers <= 0:
        parser.error("--instruction-limit and --workers must be positive")
    if args.progress_seconds <= 0:
        parser.error("--progress-seconds must be positive")

    setup_started = time.monotonic()
    units = tuple(
        MprojVerificationUnit.from_record(record) for record in read_jsonl(args.units)
    )
    workers = min(args.workers, effective_cpu_limit(), max(1, len(units)))
    runtime_sha256 = sha256_file(args.runtime)
    setup_seconds = time.monotonic() - setup_started
    build_started = time.monotonic()
    remote_progress = None if os.environ.get("MPROJ_INTEGRATION_CHILD") == "1" else ProgressReporter(
        script_name="mproj-unit-cache-plan",
        started_at=build_started,
    )

    def progress(completed: int, total: int) -> None:
        elapsed = time.monotonic() - build_started
        active = min(workers, max(0, total - completed))
        print(
            "stage=static-plan.build status=running "
            f"items={completed}/{total} work_items={completed}/{total} "
            f"cores={active}/{workers} retries=0 cache_hits=0 cache_misses=0 "
            f"cache_rejected=0 elapsed_seconds={elapsed:.3f}",
            flush=True,
        )
        if remote_progress is not None:
            remote_progress.report(
            stage="static-plan",
            phase="build",
            progress=(0.0 if total <= 0 else completed * 100.0 / total),
            uptime=elapsed,
            cpus_active=active,
            cpus_total=workers,
            cache_hits=0,
            cache_misses=0,
            total_progress_all_tasks=(
                0.0 if total <= 0 else completed * 100.0 / total
            ),
            )

    records_by_ordinal: dict[int, dict[str, Any]] = {}
    plan_diagnostics = {
        "worker_initialization_seconds": 0.0,
        "recipe_analysis_seconds": 0.0,
        "other_plan_seconds": 0.0,
        "task_seconds": 0.0,
    }
    progress(0, len(units))
    last_progress = time.monotonic()
    oom_kills_before = _cgroup_oom_kills()
    initializer_args = (
        args.cache,
        args.source,
        runtime_sha256,
        args.anchors,
        args.master_seed,
        args.instruction_limit,
    )
    executor = None
    completed = 0

    def accept_result(
        ordinal: int,
        result: tuple[dict[str, Any], dict[str, float]],
    ) -> None:
        nonlocal completed, last_progress
        record, diagnostics = result
        records_by_ordinal[ordinal] = record
        for name in plan_diagnostics:
            plan_diagnostics[name] += diagnostics[name]
        completed += 1
        now = time.monotonic()
        if completed == len(units) or now - last_progress >= args.progress_seconds:
            progress(completed, len(units))
            last_progress = now

    try:
        if workers == 1:
            _initialize_plan_worker(*initializer_args)
            for ordinal, unit in enumerate(units):
                accept_result(ordinal, _build_plan_record(unit))
        else:
            executor = ProcessPoolExecutor(
                max_workers=workers,
                initializer=_initialize_plan_worker,
                initargs=initializer_args,
            )
            pending = {}
            next_ordinal = 0
            submission_limit = workers * 4
            while next_ordinal < len(units) and len(pending) < submission_limit:
                future = executor.submit(_build_plan_record, units[next_ordinal])
                pending[future] = next_ordinal
                next_ordinal += 1
            while pending:
                finished, _ = wait(pending, return_when=FIRST_COMPLETED)
                for future in sorted(finished, key=pending.__getitem__):
                    ordinal = pending.pop(future)
                    accept_result(ordinal, future.result())
                while (
                    next_ordinal < len(units)
                    and len(pending) < submission_limit
                ):
                    future = executor.submit(
                        _build_plan_record, units[next_ordinal]
                    )
                    pending[future] = next_ordinal
                    next_ordinal += 1
    except BrokenProcessPool:
        oom_kills_after = _cgroup_oom_kills()
        if (
            oom_kills_before is not None
            and oom_kills_after is not None
            and oom_kills_after > oom_kills_before
        ):
            print(
                "stage=static-plan.build status=failed "
                "reason=CONFIRMED_OOM decision=RETRY_WITH_FEWER_WORKERS",
                flush=True,
            )
            return 137
        print(
            "stage=static-plan.build status=failed "
            "reason=UNCONFIRMED_WORKER_DEATH decision=STOP",
            flush=True,
        )
        return 1
    finally:
        if executor is not None:
            executor.shutdown(wait=True, cancel_futures=True)
    records = [records_by_ordinal[index] for index in range(len(units))]
    build_seconds = time.monotonic() - build_started
    expected_unit_ids = [unit.unit_id for unit in units]
    planned_unit_ids = [str(record.get("unit_id", "")) for record in records]
    if planned_unit_ids != expected_unit_ids or len(set(planned_unit_ids)) != len(
        planned_unit_ids
    ):
        raise RuntimeError(
            "MPROJ_UNIT_CACHE_PLAN: parallel result set is incomplete or reordered"
        )
    write_started = time.monotonic()
    if args.plans.suffix == ".gz":
        write_gzip_jsonl(args.plans, records)
    else:
        write_jsonl(args.plans, records)
    write_seconds = time.monotonic() - write_started
    compare_started = time.monotonic()
    comparison = (
        compare_mproj_unit_result_plans(
            current=records,
            baseline=read_jsonl(args.baseline_plans),
        )
        if args.baseline_plans is not None
        else {
            "current_units": len(records),
            "baseline_units": 0,
            "unchanged_units": 0,
            "changed_units": 0,
            "added_units": len(records),
            "removed_units": 0,
            "prospective_hit_exact_pcs": 0,
            "prospective_miss_exact_pcs": len(
                {
                    instruction.guest_pc
                    for unit in units
                    for instruction in unit.source_instructions
                }
            ),
            "removed_exact_pcs": 0,
        }
    )
    body = {
        "schema_version": 1,
        "status": "complete",
        "plans_file_identity": sha256_file(args.plans),
        **comparison,
    }
    write_json(args.report, {**body, "report_id": stable_digest(body)})
    compare_seconds = time.monotonic() - compare_started
    print(
        "unit plans: "
        f"{comparison['unchanged_units']} unchanged, "
        f"{comparison['changed_units']} changed, "
        f"{comparison['added_units']} added, "
        f"{comparison['removed_units']} removed; "
        f"{comparison['prospective_miss_exact_pcs']} prospective miss PCs"
    )
    print(
        "timing stage=static-plan "
        f"elapsed_seconds={time.monotonic() - total_started:.3f} "
        f"setup_seconds={setup_seconds:.3f} build_seconds={build_seconds:.3f} "
        f"write_seconds={write_seconds:.3f} compare_seconds={compare_seconds:.3f} "
        f"worker_initialization_seconds="
        f"{plan_diagnostics['worker_initialization_seconds']:.3f} "
        f"recipe_analysis_worker_seconds="
        f"{plan_diagnostics['recipe_analysis_seconds']:.3f} "
        f"other_plan_worker_seconds="
        f"{plan_diagnostics['other_plan_seconds']:.3f} "
        f"total_task_worker_seconds={plan_diagnostics['task_seconds']:.3f} "
        f"workers={workers} units={len(units)}",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

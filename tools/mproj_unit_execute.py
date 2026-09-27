#!/usr/bin/env python3
"""Execute complete relevance-basis campaigns for Mproj verification units."""

from __future__ import annotations

import argparse
import json
import os
import time
from pathlib import Path

from armport.io import (
    CanonicalJsonlSpool,
    read_json,
    read_jsonl,
    sha256_file,
    stable_digest,
    write_json,
    write_jsonl,
)
from armport.mproj_block_anchors import MprojBlockAnchor
from armport.mproj_bridge import parse_mproj_cache
from armport.mproj_emulator import MprojUnicornBoundaryRunner
from armport.mproj_execution_cache import MprojExecutionCache
from armport.mproj_unit_campaign import (
    mproj_verification_unit_execution_record,
)
from armport.mproj_unit_campaign_stream import execute_mproj_verification_unit_campaign_streaming
from armport.mproj_unit_result_cache import (
    DEFAULT_MPROJ_UNIT_RESULT_CACHE,
    MprojUnitResultCache,
)
from armport.mproj_unit_prioritization import validate_mproj_unit_priority_plan
from armport.mproj_verification_ir import MprojVerificationUnit
from armport.progress_reporting import ProgressReporter


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("source", type=Path)
    parser.add_argument("cache", type=Path)
    parser.add_argument("units", type=Path)
    parser.add_argument("anchors", type=Path)
    parser.add_argument("--runtime", type=Path, required=True)
    parser.add_argument("--master-seed", type=lambda value: int(value, 0), default=0x4E5334)
    parser.add_argument("--instruction-limit", type=int, default=10_000)
    parser.add_argument("--gc-engine-budget", type=int, default=16)
    parser.add_argument("--result-chunk-records", type=int, default=256)
    parser.add_argument("--metrics", type=Path, help="noncanonical aggregate timing and byte counts")
    parser.add_argument(
        "--progress-file",
        type=Path,
        help="noncanonical aggregate live unit progress",
    )
    parser.add_argument("--progress-seconds", type=float, default=30.0)
    parser.add_argument("--shard-count", type=int)
    parser.add_argument("--shard-index", type=int)
    parser.add_argument("--memory-only", action="store_true")
    parser.add_argument("--unit-limit", type=int)
    parser.add_argument(
        "--unit-id-file",
        type=Path,
        help="newline-delimited exact unit IDs to execute",
    )
    parser.add_argument(
        "--priority-plan",
        type=Path,
        help="exact marginal-PC plan emitted by mproj_unit_prioritize.py",
    )
    parser.add_argument("--reverse", action="store_true")
    parser.add_argument(
        "--execution-cache",
        type=Path,
        help="content-addressed unit-obligation result directory",
    )
    parser.add_argument(
        "--unit-result-cache",
        type=Path,
        help="compact forward-only cache keyed by the complete unit plan",
    )
    parser.add_argument(
        "--unit-result-cache-baseline-plans",
        type=Path,
        help="frozen compact plans allowed for validated in-place compatibility reads",
    )
    parser.add_argument(
        "--disable-unit-result-cache",
        action="store_true",
        help="force fresh forward execution even in identity artifact mode",
    )
    parser.add_argument(
        "--unit-result-cache-write-only",
        action="store_true",
        help="execute fresh and append complete results without cache reads",
    )
    parser.add_argument(
        "--execution-artifact-mode",
        choices=("full", "identity"),
        default="full",
    )
    parser.add_argument("--executions", type=Path, required=True)
    parser.add_argument("--errors", type=Path, required=True)
    parser.add_argument("--witnesses", type=Path, required=True)
    parser.add_argument("--mutation-proofs", type=Path, required=True)
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
    if (
        args.gc_engine_budget <= 0
        or args.result_chunk_records <= 0
        or args.progress_seconds <= 0
    ):
        parser.error("engine budget and result chunk size must be positive")
    if (
        args.unit_result_cache is None
        and not args.reverse
        and args.execution_artifact_mode == "identity"
        and not args.disable_unit_result_cache
    ):
        args.unit_result_cache = DEFAULT_MPROJ_UNIT_RESULT_CACHE
    if args.disable_unit_result_cache and (
        args.unit_result_cache is not None
        or args.unit_result_cache_baseline_plans is not None
    ):
        parser.error("disabled unit-result cache cannot have cache inputs")
    if args.unit_result_cache_write_only and args.unit_result_cache is None:
        parser.error("write-only unit-result cache requires --unit-result-cache")
    if (
        args.unit_result_cache_write_only
        and args.unit_result_cache_baseline_plans is not None
    ):
        parser.error("write-only unit-result cache cannot use baseline plans")
    if (args.shard_count is None) != (args.shard_index is None):
        parser.error("--shard-count and --shard-index must be supplied together")
    if args.shard_count is not None and (
        args.shard_count <= 0
        or args.shard_index < 0
        or args.shard_index >= args.shard_count
    ):
        parser.error("invalid shard index/count")
    if args.unit_limit is not None and args.unit_limit <= 0:
        parser.error("--unit-limit must be positive")
    if args.unit_result_cache is not None and args.reverse:
        parser.error("reverse execution cannot read the unit-result cache")
    if (
        args.unit_result_cache_baseline_plans is not None
        and args.unit_result_cache is None
    ):
        parser.error("baseline plans require --unit-result-cache")
    if (
        args.unit_result_cache is not None
        and args.execution_artifact_mode != "identity"
    ):
        parser.error("--unit-result-cache requires forward identity mode")

    runner = MprojUnicornBoundaryRunner(
        cache=parse_mproj_cache(args.cache),
        source_path=args.source,
        runtime_sha256=sha256_file(args.runtime),
    )
    priority_plan = (
        read_json(args.priority_plan) if args.priority_plan is not None else None
    )
    if priority_plan is not None:
        validate_mproj_unit_priority_plan(priority_plan)
    units = _select_units(
        read_jsonl(args.units),
        shard_count=args.shard_count,
        shard_index=args.shard_index,
        memory_only=args.memory_only,
        unit_limit=args.unit_limit,
        unit_ids=(
            _read_unit_ids(args.unit_id_file)
            if args.unit_id_file is not None
            else None
        ),
        priority_unit_ids=(
            tuple(
                str(item["unit_id"])
                for item in priority_plan.get("selections", ())
            )
            if priority_plan is not None
            else None
        ),
        reverse=args.reverse,
    )
    required_anchor_ids = {
        cutpoint.entry_anchor_id
        for unit in units
        for cutpoint in unit.entry_cutpoints
        if cutpoint.entry_anchor_id is not None
    }
    anchors = tuple(
        MprojBlockAnchor.from_record(item)
        for item in read_jsonl(args.anchors)
        if item.get("anchor_id") in required_anchor_ids
    )
    progress_started = time.monotonic()
    remote_progress = None if os.environ.get("MPROJ_INTEGRATION_CHILD") == "1" else ProgressReporter(
        script_name="mproj-unit-execute",
        started_at=progress_started,
    )
    last_progress = 0.0

    def publish_progress(completed: int, total: int) -> None:
        nonlocal last_progress
        if args.progress_file is None:
            return
        now = time.monotonic()
        if (
            completed not in {0, total}
            and now - last_progress < args.progress_seconds
        ):
            return
        write_json(
            args.progress_file,
            {
                "schema_version": 1,
                "status": "complete" if completed == total else "running",
                "units_completed": completed,
                "units_total": total,
                "current_unit_ordinal": (
                    completed + 1 if completed < total else None
                ),
                "elapsed_seconds": round(now - progress_started, 3),
            },
        )
        if remote_progress is not None:
            remote_progress.report(
            stage="unit-execute",
            phase="reverse" if args.reverse else "forward",
            progress=(0.0 if total <= 0 else completed * 100.0 / total),
            uptime=now - progress_started,
            cpus_active=1,
            cpus_total=1,
            total_progress_all_tasks=(
                0.0 if total <= 0 else completed * 100.0 / total
            ),
            )
        last_progress = now

    with CanonicalJsonlSpool(
        directory=args.executions.parent,
        record_key="execution_id",
    ) as execution_spool:
        execution_cache = (
            MprojExecutionCache(args.execution_cache)
            if args.execution_cache is not None
            else None
        )
        unit_result_cache = (
            MprojUnitResultCache(
                args.unit_result_cache,
                compatible_plans=(
                    read_jsonl(args.unit_result_cache_baseline_plans)
                    if args.unit_result_cache_baseline_plans is not None
                    else ()
                ),
            )
            if args.unit_result_cache is not None
            else None
        )
        campaign = execute_mproj_verification_unit_campaign_streaming(
            runner=runner,
            units=units,
            anchors=anchors,
            master_seed=args.master_seed,
            instruction_limit=args.instruction_limit,
            execution_sink=lambda item: execution_spool.add(
                _execution_artifact_record(
                    item,
                    mode=args.execution_artifact_mode,
                )
            ),
            witnesses_path=args.witnesses,
            mutation_proofs_path=args.mutation_proofs,
            errors_path=args.errors,
            evidence_path=args.evidence,
            chunk_records=args.result_chunk_records,
            gc_engine_budget=args.gc_engine_budget,
            execution_cache=execution_cache,
            unit_result_cache=unit_result_cache,
            unit_result_cache_read=not args.unit_result_cache_write_only,
            execution_artifact_mode=args.execution_artifact_mode,
            _progress_sink=publish_progress,
        )
        execution_summary = execution_spool.write(args.executions)
    report_body = {
        key: value
        for key, value in campaign.report.items()
        if key != "report_id"
    }
    report_body["execution_artifact_mode"] = args.execution_artifact_mode
    write_json(
        args.report,
        {**report_body, "report_id": stable_digest(report_body)},
    )
    if unit_result_cache is not None:
        write_json(
            args.report.parent / "unit-cache-summary.json",
            unit_result_cache.summary(),
        )
    write_json(
        args.metrics or args.report.with_suffix(".metrics.json"),
        runner.measurements.as_record(),
    )
    print(
        json.dumps(
            {
                "status": campaign.report["status"],
                "units": campaign.report["units"],
                "executions": execution_summary["records"],
                "promoted_units": campaign.report["promoted_units"],
                "promotion_reason_counts": campaign.report[
                    "promotion_reason_counts"
                ],
                "execution_cache": (
                    execution_cache.summary() if execution_cache is not None else None
                ),
                "unit_result_cache": (
                    unit_result_cache.summary()
                    if unit_result_cache is not None
                    else None
                ),
            }
        )
    )
    return 0


def _execution_artifact_record(item, *, mode: str) -> dict[str, object]:
    if mode == "full":
        return (
            dict(item)
            if isinstance(item, dict)
            else mproj_verification_unit_execution_record(item)
        )
    record = dict(item) if isinstance(item, dict) else item.as_record()
    return {"execution_id": str(record["execution_id"])}


def _select_units(
    records,
    *,
    shard_count: int | None,
    shard_index: int | None,
    memory_only: bool,
    unit_limit: int | None,
    unit_ids: frozenset[str] | None,
    priority_unit_ids: tuple[str, ...] | None,
    reverse: bool,
):
    """Select a stable, identity-derived unit subset for one runner process."""

    selected: list[MprojVerificationUnit] = []
    for record in records:
        unit_id = str(record.get("unit_id", ""))
        if unit_ids is not None and unit_id not in unit_ids:
            continue
        if memory_only and not record.get("memory_accesses"):
            continue
        if (
            shard_count is not None
            and int(unit_id, 16) % shard_count != shard_index
        ):
            continue
        selected.append(MprojVerificationUnit.from_record(record))
    priority = (
        {unit_id: ordinal for ordinal, unit_id in enumerate(priority_unit_ids)}
        if priority_unit_ids is not None
        else None
    )
    if priority is not None:
        if len(priority) != len(priority_unit_ids):
            raise ValueError("priority plan contains duplicate unit IDs")
        selected = [item for item in selected if item.unit_id in priority]
        selected.sort(key=lambda item: priority[item.unit_id])
    else:
        selected.sort(key=lambda item: item.unit_id)
    if unit_limit is not None:
        selected = selected[:unit_limit]
    if reverse:
        selected.reverse()
    return tuple(selected)


def _read_unit_ids(path: Path) -> frozenset[str]:
    """Accept compact plain IDs or canonical {"unit_id": ...} JSONL."""

    values: set[str] = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        unit_id = (
            str(json.loads(line)["unit_id"])
            if line.startswith("{")
            else line
        )
        if len(unit_id) != 64:
            raise ValueError("unit ID file contains an invalid identity")
        values.add(unit_id)
    return frozenset(values)


if __name__ == "__main__":
    raise SystemExit(main())

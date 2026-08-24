#!/usr/bin/env python3
"""Execute complete relevance-basis campaigns for Mproj verification units."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from armport.io import (
    CanonicalJsonlSpool,
    read_json,
    read_jsonl,
    sha256_file,
    write_json,
    write_jsonl,
)
from armport.mproj_block_anchors import MprojBlockAnchor
from armport.mproj_bridge import parse_mproj_cache
from armport.mproj_emulator import MprojUnicornBoundaryRunner
from armport.mproj_execution_cache import MprojExecutionCache
from armport.mproj_unit_campaign import (
    execute_mproj_verification_unit_campaign,
    mproj_verification_unit_execution_record,
)
from armport.mproj_unit_prioritization import validate_mproj_unit_priority_plan
from armport.mproj_verification_ir import MprojVerificationUnit


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("source", type=Path)
    parser.add_argument("cache", type=Path)
    parser.add_argument("units", type=Path)
    parser.add_argument("anchors", type=Path)
    parser.add_argument("--runtime", type=Path, required=True)
    parser.add_argument("--master-seed", type=lambda value: int(value, 0), default=0x4E5334)
    parser.add_argument("--instruction-limit", type=int, default=10_000)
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
    parser.add_argument("--executions", type=Path, required=True)
    parser.add_argument("--errors", type=Path, required=True)
    parser.add_argument("--witnesses", type=Path, required=True)
    parser.add_argument("--mutation-proofs", type=Path, required=True)
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()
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
    with CanonicalJsonlSpool(
        directory=args.executions.parent,
        record_key="execution_id",
    ) as execution_spool:
        execution_cache = (
            MprojExecutionCache(args.execution_cache)
            if args.execution_cache is not None
            else None
        )
        campaign = execute_mproj_verification_unit_campaign(
            runner=runner,
            units=units,
            anchors=anchors,
            master_seed=args.master_seed,
            instruction_limit=args.instruction_limit,
            execution_sink=lambda item: execution_spool.add(
                dict(item)
                if isinstance(item, dict)
                else mproj_verification_unit_execution_record(item)
            ),
            retain_executions=False,
            execution_cache=execution_cache,
        )
        execution_summary = execution_spool.write(args.executions)
    write_jsonl(args.errors, campaign.execution_errors)
    write_jsonl(args.witnesses, (item.as_record() for item in campaign.witnesses))
    write_jsonl(
        args.mutation_proofs,
        (item.as_record() for item in campaign.mutation_proofs),
    )
    write_jsonl(args.evidence, (item.as_record() for item in campaign.evidence))
    write_json(args.report, campaign.report)
    print(
        json.dumps(
            {
                "campaign_id": campaign.report["campaign_id"],
                "status": campaign.report["status"],
                "units": campaign.report["units"],
                "executions": execution_summary["records"],
                "execution_records_digest": execution_summary["stable_digest"],
                "promoted_units": campaign.report["promoted_units"],
                "promotion_reason_counts": campaign.report[
                    "promotion_reason_counts"
                ],
                "execution_cache": (
                    execution_cache.summary() if execution_cache is not None else None
                ),
            }
        )
    )
    return 0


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

    selected = []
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
        selected.append(record)
    priority = (
        {unit_id: ordinal for ordinal, unit_id in enumerate(priority_unit_ids)}
        if priority_unit_ids is not None
        else None
    )
    if priority is not None:
        if len(priority) != len(priority_unit_ids):
            raise ValueError("priority plan contains duplicate unit IDs")
        selected = [item for item in selected if str(item.get("unit_id")) in priority]
        selected.sort(key=lambda item: priority[str(item.get("unit_id"))])
    else:
        selected.sort(key=lambda item: str(item.get("unit_id", "")))
    if unit_limit is not None:
        selected = selected[:unit_limit]
    values = [MprojVerificationUnit.from_record(item) for item in selected]
    if reverse:
        values.reverse()
    return tuple(values)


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

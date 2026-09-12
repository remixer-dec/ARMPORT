#!/usr/bin/env python3
"""Construct identity-bound Mproj verification units from paired static IR."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import time

from armport.io import (
    read_json,
    read_jsonl,
    sha256_file,
    write_gzip_jsonl,
    write_json,
    write_jsonl,
)
from armport.mproj_bridge import parse_mproj_cache
from armport.mproj_selection import (
    _decision_stratum_components,
    _normalize_selection_stratum,
)
from armport.mproj_verification_builder import build_mproj_verification_units
from armport.progress_reporting import ProgressReporter


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("source", type=Path)
    parser.add_argument("cache", type=Path)
    parser.add_argument("graph_report", type=Path)
    parser.add_argument("graph_records", type=Path)
    parser.add_argument("static_closure_report", type=Path)
    parser.add_argument("static_closure_records", type=Path)
    parser.add_argument("packets", type=Path)
    parser.add_argument("--runtime", type=Path, required=True)
    parser.add_argument("--units", type=Path, required=True)
    parser.add_argument("--anchors", type=Path, required=True)
    parser.add_argument("--rejections", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--ownership-cache", type=Path)
    parser.add_argument(
        "--packet-ownership-only",
        action="store_true",
        help=(
            "omit raw-ELF-only graph spans which cannot contribute to the "
            "packet-corpus coverage denominator"
        ),
    )
    parser.add_argument(
        "--pre-helper-only",
        action="store_true",
        help=(
            "validate every input identity but retain/build only fragments "
            "with at least one declared cache-runtime-helper exit"
        ),
    )
    parser.add_argument(
        "--runtime-stratum",
        help=(
            "validate every input identity but retain/build only fragments in "
            "this exact runtime-component stratum"
        ),
    )
    parser.add_argument(
        "--return-bearing-only",
        action="store_true",
        help=(
            "validate every input identity but retain/build only fragments "
            "with a declared native-return boundary"
        ),
    )
    parser.add_argument(
        "--resolver-bearing-only",
        action="store_true",
        help=(
            "validate every input identity but retain/build only fragments "
            "with declared cached-resolver hit and runtime-prefix miss exits"
        ),
    )
    parser.add_argument(
        "--owner-shard-count",
        type=int,
        default=1,
        help="split the selected owner set into this many contiguous shards",
    )
    parser.add_argument(
        "--owner-shard-index",
        type=int,
        default=0,
        help="zero-based contiguous owner shard to construct",
    )
    parser.add_argument(
        "--owner-fragment-index",
        type=int,
        action="append",
        help=(
            "validate every input identity but retain/build only this fragment "
            "owner; repeat to select more than one owner"
        ),
    )
    parser.add_argument(
        "--progress-seconds",
        type=float,
        default=10.0,
        help="emit compact construction progress at this interval",
    )
    args = parser.parse_args()
    if (
        args.owner_shard_count < 1
        or not 0 <= args.owner_shard_index < args.owner_shard_count
        or args.progress_seconds <= 0
    ):
        parser.error("owner shard index/count is invalid")

    process_started = time.monotonic()
    remote_progress = ProgressReporter(
        script_name="mproj-verification-units",
        started_at=process_started,
    )
    current_stage = None
    stage_started = process_started
    last_progress = 0.0

    def progress(stage: str, completed: int, total: int) -> None:
        nonlocal current_stage, stage_started, last_progress
        now = time.monotonic()
        if stage != current_stage:
            current_stage = stage
            stage_started = now
            last_progress = 0.0
        if (
            completed == 0
            or completed >= total
            or now - last_progress >= args.progress_seconds
        ):
            state = "COMPLETE" if completed >= total else "WORKING"
            print(
                f"stage=unit-construction.{stage} state={state}"
                f" shard={args.owner_shard_index}/{args.owner_shard_count}"
                f" work={completed}/{total}"
                f" elapsed_seconds={now - stage_started:.3f}"
                f" uptime_seconds={now - process_started:.3f}",
                flush=True,
            )
            phase_progress = (
                0.0 if total <= 0 else min(100.0, completed * 100.0 / total)
            )
            remote_progress.report(
                stage="unit-construction",
                phase=stage,
                progress=phase_progress,
                uptime=now - process_started,
                cpus_active=0,
                cpus_total=1,
                total_progress_all_tasks=phase_progress,
            )
            last_progress = now
    explicit_scopes = sum(
        (
            bool(args.pre_helper_only),
            bool(args.runtime_stratum),
            bool(args.return_bearing_only),
            bool(args.resolver_bearing_only),
            bool(args.owner_fragment_index),
        )
    )
    if explicit_scopes > 1:
        parser.error(
            "pre-helper, runtime-stratum, return-bearing, resolver-bearing, and "
            "owner-fragment-index scopes are mutually exclusive"
        )
    if args.owner_shard_count > 1 and not (
        args.pre_helper_only
        or args.runtime_stratum
        or args.return_bearing_only
        or args.resolver_bearing_only
        or args.owner_fragment_index
    ):
        parser.error("owner sharding requires an explicit owner scope")

    progress("select_scope", 0, 1)
    owner_fragment_indices = None
    if args.pre_helper_only:
        owner_fragment_indices = frozenset(
            int(record["record_index"])
            for record in read_jsonl(args.static_closure_records)
            if record.get("record_kind") == "fragment"
            and any(
                item.get("target_kind") == "declared_cache_runtime_helper"
                for item in (
                    ((record.get("dependencies") or {}).get("cfg") or {}).get(
                        "required_exits", ()
                    )
                )
            )
        )
    elif args.runtime_stratum:
        try:
            selected_components = _normalize_selection_stratum(
                args.runtime_stratum
            )
        except Exception as error:
            parser.error(str(error))
        owner_fragment_indices = frozenset(
            int(record["record_index"])
            for record in read_jsonl(args.static_closure_records)
            if record.get("record_kind") == "fragment"
            and _decision_stratum_components(record) == selected_components
        )
    elif args.return_bearing_only:
        owner_fragment_indices = frozenset(
            int(record["record_index"])
            for record in read_jsonl(args.static_closure_records)
            if record.get("record_kind") == "fragment"
            and any(
                item.get("target_kind") == "runtime_native_return_boundary"
                for item in (
                    ((record.get("dependencies") or {}).get("cfg") or {}).get(
                        "required_exits", ()
                    )
                )
            )
        )
    elif args.resolver_bearing_only:
        owner_fragment_indices = frozenset(
            int(record["record_index"])
            for record in read_jsonl(args.static_closure_records)
            if record.get("record_kind") == "fragment"
            and {
                "declared_indirect_resolver",
                "validated_runtime_prefix_boundary",
            }
            <= {
                item.get("target_kind")
                for item in (
                    ((record.get("dependencies") or {}).get("cfg") or {}).get(
                        "required_exits", ()
                    )
                )
            }
        )
    elif args.owner_fragment_index:
        if any(value < 0 for value in args.owner_fragment_index):
            parser.error("owner fragment indices must be nonnegative")
        owner_fragment_indices = frozenset(args.owner_fragment_index)
    selected_owner_count = (
        len(owner_fragment_indices) if owner_fragment_indices is not None else None
    )
    if owner_fragment_indices is not None and args.owner_shard_count > 1:
        ordered_owners = sorted(owner_fragment_indices)
        start = len(ordered_owners) * args.owner_shard_index // args.owner_shard_count
        end = (
            len(ordered_owners)
            * (args.owner_shard_index + 1)
            // args.owner_shard_count
        )
        owner_fragment_indices = frozenset(ordered_owners[start:end])
    progress("select_scope", 1, 1)

    construction = build_mproj_verification_units(
        cache=parse_mproj_cache(args.cache),
        source_path=args.source,
        runtime_sha256=sha256_file(args.runtime),
        graph_report=read_json(args.graph_report),
        graph_records=read_jsonl(args.graph_records),
        static_closure_report=read_json(args.static_closure_report),
        static_closure_records=read_jsonl(args.static_closure_records),
        packets=read_jsonl(args.packets),
        packet_corpus_sha256=sha256_file(args.packets),
        ownership_cache_path=args.ownership_cache,
        include_raw_elf_ownership_fallback=not args.packet_ownership_only,
        owner_fragment_indices=owner_fragment_indices,
        progress_callback=progress,
    )
    writer = write_gzip_jsonl if args.units.suffix == ".gz" else write_jsonl
    writer(args.units, (item.as_record() for item in construction.units))
    writer = write_gzip_jsonl if args.anchors.suffix == ".gz" else write_jsonl
    writer(args.anchors, (item.as_record() for item in construction.anchors))
    writer = write_gzip_jsonl if args.rejections.suffix == ".gz" else write_jsonl
    writer(
        args.rejections,
        (item.as_record() for item in construction.rejections),
    )
    write_json(args.report, construction.report)
    print(
        json.dumps(
            {
                "active_fragments": construction.report["active_fragments"],
                "constructed_units": construction.report["constructed_units"],
                "constructed_metadata_units": construction.report[
                    "constructed_metadata_units"
                ],
                "metadata_anchors_materialized": construction.report[
                    "metadata_anchors_materialized"
                ],
                "rejected_fragments": construction.report["rejected_fragments"],
                "reason_counts": construction.report["reason_counts"],
                "owner_shard": {
                    "index": args.owner_shard_index,
                    "count": args.owner_shard_count,
                    "selected_owners": selected_owner_count,
                    "shard_owners": (
                        len(owner_fragment_indices)
                        if owner_fragment_indices is not None
                        else None
                    ),
                },
            }
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Run and retain an indexed, deterministic Mproj E3 campaign."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from armport.io import (
    read_json,
    read_jsonl,
    sha256_file,
    stable_digest,
    write_indexed_jsonl,
    write_json,
)
from armport.mproj_bridge import parse_mproj_cache
from armport.mproj_campaign import run_mproj_differential_campaign
from armport.mproj_campaign import _campaign_eligibility
from armport.mproj_emulator import MprojUnicornBoundaryRunner


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("source", type=Path)
    parser.add_argument("cache", type=Path)
    parser.add_argument("closure_report", type=Path)
    parser.add_argument("closure_records", type=Path)
    parser.add_argument("--runtime", type=Path, required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument("--seed", type=int, default=0x4D414E474F)
    parser.add_argument("--instruction-limit", type=int, default=1_000)
    parser.add_argument("--fragment-index", type=int, action="append")
    parser.add_argument("--max-fragments", type=int)
    parser.add_argument("--eligible-only", action="store_true")
    parser.add_argument("--frequency-records", type=Path)
    parser.add_argument("--shard-count", type=int)
    parser.add_argument("--shard-index", type=int)
    args = parser.parse_args()
    if args.max_fragments is not None and args.max_fragments <= 0:
        parser.error("--max-fragments must be positive")
    if args.fragment_index and args.max_fragments is not None:
        parser.error("--fragment-index and --max-fragments are mutually exclusive")
    if (args.shard_count is None) != (args.shard_index is None):
        parser.error("--shard-count and --shard-index must be supplied together")
    if args.shard_count is not None and (
        args.shard_count <= 0
        or args.shard_index < 0
        or args.shard_index >= args.shard_count
    ):
        parser.error("invalid shard index/count")
    if args.fragment_index and args.shard_count is not None:
        parser.error("explicit fragments cannot be combined with automatic sharding")

    closure_records = tuple(read_jsonl(args.closure_records))
    fragment_indices = args.fragment_index
    if fragment_indices is None and (
        args.max_fragments is not None
        or args.eligible_only
        or args.shard_count is not None
        or args.frequency_records is not None
    ):
        candidates = [
            item
            for item in closure_records
            if item.get("record_kind") == "fragment"
            and item.get("promoted")
            and (not args.eligible_only or _campaign_eligibility(item)[0])
        ]
        mass = {}
        if args.frequency_records is not None:
            mass = {
                int(item["record_index"]): int(
                    item.get("static_source_instruction_mass", 0)
                )
                for item in read_jsonl(args.frequency_records)
                if item.get("record_kind") == "fragment"
            }
            candidates.sort(
                key=lambda item: (
                    -mass.get(int(item["record_index"]), 0),
                    int(item["record_index"]),
                )
            )
        else:
            candidates.sort(key=lambda item: int(item["record_index"]))
        if args.shard_count is not None:
            candidates = [
                item
                for ordinal, item in enumerate(candidates)
                if ordinal % args.shard_count == args.shard_index
            ]
        if args.max_fragments is not None:
            candidates = candidates[: args.max_fragments]
        fragment_indices = [int(item["record_index"]) for item in candidates]
    cache = parse_mproj_cache(args.cache)
    runner = MprojUnicornBoundaryRunner(
        cache=cache,
        source_path=args.source,
        runtime_sha256=sha256_file(args.runtime),
    )
    campaign = run_mproj_differential_campaign(
        runner=runner,
        static_closure_report=read_json(args.closure_report),
        static_closure_records=closure_records,
        master_seed=args.seed,
        fragment_indices=fragment_indices,
        instruction_limit=args.instruction_limit,
    )

    output = args.output_dir
    output.mkdir(parents=True, exist_ok=True)
    indexes = {}
    for name, records, key in (
        ("cases", campaign.cases, "campaign_case_id"),
        ("observations", campaign.observations, "evidence_id"),
        ("results", campaign.results, "campaign_result_id"),
        ("promotions", campaign.promotions, "promotion_id"),
    ):
        indexes[name] = write_indexed_jsonl(
            output / f"{name}.jsonl",
            records,
            index_path=output / f"{name}.index.json",
            record_key=key,
        )
    write_json(output / "campaign-report.json", campaign.report)
    artifact_body = {
        "schema_version": 1,
        "campaign_id": campaign.report["campaign_id"],
        "campaign_report_id": campaign.report["report_id"],
        "source_sha256": runner.source_sha256,
        "cache_sha256": cache.sha256,
        "runtime_sha256": runner.runtime_sha256,
        "backend_id": runner.backend_id,
        "selection": {
            "eligible_only": args.eligible_only,
            "frequency_records_sha256": (
                sha256_file(args.frequency_records)
                if args.frequency_records is not None
                else None
            ),
            "shard_count": args.shard_count,
            "shard_index": args.shard_index,
            "max_fragments": args.max_fragments,
        },
        "artifacts": {
            name: {
                "jsonl": f"{name}.jsonl",
                "index": f"{name}.index.json",
                "index_id": index["index_id"],
                "sha256": index["source"]["sha256"],
                "records": len(index["records"]),
            }
            for name, index in sorted(indexes.items())
        },
    }
    artifact_manifest = {
        **artifact_body,
        "artifact_manifest_id": stable_digest(artifact_body),
    }
    write_json(output / "artifact-manifest.json", artifact_manifest)
    completed_body = {
        "schema_version": 1,
        "campaign_id": campaign.report["campaign_id"],
        "artifact_manifest_id": artifact_manifest["artifact_manifest_id"],
        "artifact_manifest_sha256": sha256_file(output / "artifact-manifest.json"),
        "report_sha256": sha256_file(output / "campaign-report.json"),
        "selected_fragment_records": campaign.report[
            "selected_fragment_records"
        ],
        "shard_count": args.shard_count,
        "shard_index": args.shard_index,
    }
    write_json(
        output / "completed-shard.json",
        {**completed_body, "completed_shard_id": stable_digest(completed_body)},
    )
    print(
        json.dumps(
            {
                "campaign_id": campaign.report["campaign_id"],
                "report_id": campaign.report["report_id"],
                "selected_fragment_records": campaign.report[
                    "selected_fragment_records"
                ],
                "e3_fragment_records": campaign.report["e3_fragment_records"],
                "case_status_counts": campaign.report["case_status_counts"],
                "promotion_reason_counts": campaign.report[
                    "promotion_reason_counts"
                ],
            }
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

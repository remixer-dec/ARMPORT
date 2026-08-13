#!/usr/bin/env python3
"""Measure executable Mproj IR coverage over planned source instructions."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from armport.io import read_json, read_jsonl, sha256_file, write_json, write_jsonl
from armport.mproj_bridge import parse_mproj_cache
from armport.mproj_fragment_ir import measure_mproj_source_coverage


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("source", type=Path)
    parser.add_argument("cache", type=Path)
    parser.add_argument("graph_report", type=Path)
    parser.add_argument("graph_records", type=Path)
    parser.add_argument("packets", type=Path)
    parser.add_argument("--frequency-records", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--static-closure-report", type=Path)
    parser.add_argument("--static-closure-records", type=Path)
    parser.add_argument("--e3-campaign-report", type=Path)
    parser.add_argument("--e3-promotion-records", type=Path)
    parser.add_argument("--verification-units", type=Path)
    parser.add_argument("--verification-unit-evidence", type=Path)
    parser.add_argument(
        "--ownership-cache",
        type=Path,
        help="content-addressed gzip cache for the immutable source-PC join",
    )
    args = parser.parse_args()

    report, frequencies = measure_mproj_source_coverage(
        cache=parse_mproj_cache(args.cache),
        source_path=args.source,
        graph_report=read_json(args.graph_report),
        graph_records=read_jsonl(args.graph_records),
        packets=read_jsonl(args.packets),
        packet_corpus_sha256=sha256_file(args.packets),
        static_closure_report=(
            read_json(args.static_closure_report)
            if args.static_closure_report is not None
            else None
        ),
        static_closure_records=(
            read_jsonl(args.static_closure_records)
            if args.static_closure_records is not None
            else ()
        ),
        e3_campaign_report=(
            read_json(args.e3_campaign_report)
            if args.e3_campaign_report is not None
            else None
        ),
        e3_promotion_records=(
            read_jsonl(args.e3_promotion_records)
            if args.e3_promotion_records is not None
            else ()
        ),
        verification_units=(
            read_jsonl(args.verification_units)
            if args.verification_units is not None
            else ()
        ),
        verification_unit_evidence=(
            read_jsonl(args.verification_unit_evidence)
            if args.verification_unit_evidence is not None
            else ()
        ),
        ownership_cache_path=args.ownership_cache,
    )
    write_jsonl(args.frequency_records, frequencies)
    write_json(args.report, report)
    print(
        json.dumps(
            {
                "coverage_id": report["coverage_id"],
                "instructions": report["denominator"]["instructions"],
                "executable": report["executable"],
                "target": report["target"],
                "gap_counts": report["gap_counts"],
                "verification_units": report["verification_units"],
            }
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

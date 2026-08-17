#!/usr/bin/env python3
"""Construct identity-bound Mproj verification units from paired static IR."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from armport.io import (
    read_json,
    read_jsonl,
    sha256_file,
    write_gzip_jsonl,
    write_json,
    write_jsonl,
)
from armport.mproj_bridge import parse_mproj_cache
from armport.mproj_verification_builder import build_mproj_verification_units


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
    args = parser.parse_args()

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
                "construction_id": construction.report["construction_id"],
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
            }
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

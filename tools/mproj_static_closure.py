#!/usr/bin/env python3
"""Analyze normalized Mproj records for fail-closed E2 static closure."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from armport.io import read_json, read_jsonl, sha256_file, write_json, write_jsonl
from armport.mproj_bridge import parse_mproj_cache
from armport.mproj_static_closure import analyze_mproj_static_closure


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("source", type=Path)
    parser.add_argument("cache", type=Path)
    parser.add_argument("graph_report", type=Path)
    parser.add_argument("graph_records", type=Path)
    parser.add_argument("--runtime", type=Path, required=True)
    parser.add_argument("--future-resolver-manifest", type=Path)
    parser.add_argument("--fault-metadata-records", type=Path)
    parser.add_argument("--decisions", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()

    closure = analyze_mproj_static_closure(
        cache=parse_mproj_cache(args.cache),
        source_path=args.source,
        runtime_sha256=sha256_file(args.runtime),
        graph_report=read_json(args.graph_report),
        graph_records=read_jsonl(args.graph_records),
        future_resolver_manifest=(
            read_json(args.future_resolver_manifest)
            if args.future_resolver_manifest is not None
            else None
        ),
        fault_metadata_records=(
            read_jsonl(args.fault_metadata_records)
            if args.fault_metadata_records is not None
            else ()
        ),
    )
    write_jsonl(args.decisions, (item.as_record() for item in closure.decisions))
    write_json(args.report, closure.report)
    print(
        json.dumps(
            {
                "closure_id": closure.report["closure_id"],
                "records": closure.report["records"],
                "e2_records": closure.report["e2_records"],
                "blocker_counts": closure.report["blocker_counts"],
            }
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

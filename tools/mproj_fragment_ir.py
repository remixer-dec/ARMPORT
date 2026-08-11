#!/usr/bin/env python3
"""Normalize a Mproj cache into versioned fragment IR records."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from armport.io import read_json, sha256_file, write_json, write_jsonl
from armport.mproj_bridge import MprojCacheError, parse_mproj_cache
from armport.mproj_fragment_ir import build_mproj_fragment_graph


def main() -> int:
    project = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser()
    parser.add_argument("source", type=Path)
    parser.add_argument("cache", type=Path)
    parser.add_argument("--runtime", type=Path, default=(
        project / "mproj/integration-package/linux/files/mproj_translator"
    ))
    parser.add_argument("--baseline-report", type=Path)
    parser.add_argument("--records", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()

    runtime_sha256 = sha256_file(args.runtime.resolve())
    baseline_id = None
    if args.baseline_report is not None:
        baseline = read_json(args.baseline_report)
        if (
            baseline.get("status") != "passed"
            or not (baseline.get("claims") or {}).get("functional_cache_baseline")
            or (baseline.get("runtime") or {}).get("sha256") != runtime_sha256
        ):
            raise MprojCacheError(
                "MPROJ_FRAGMENT_IR_BASELINE: baseline is absent, failed, or stale"
            )
        baseline_id = str(baseline["baseline_id"])
    graph = build_mproj_fragment_graph(
        cache=parse_mproj_cache(args.cache),
        source_path=args.source,
        runtime_sha256=runtime_sha256,
        baseline_id=baseline_id,
    )
    write_jsonl(args.records, (item.as_record() for item in graph.records))
    write_json(args.report, graph.report)
    print(json.dumps({
        "graph_id": graph.report["graph_id"],
        "records": graph.report["normalized_records"],
        "tier_counts": graph.report["tier_counts"],
        "backend_defect_counts": graph.report["backend_defect_counts"],
    }))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Plan logical Mproj unit shards and safe runner concurrency from host RSS."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path

from armport.io import read_jsonl, write_json
from armport.mproj_unit_sharding import plan_mproj_unit_shards


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("units", type=Path)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--available-memory-mib", type=int)
    parser.add_argument("--cpu-count", type=int, default=os.cpu_count() or 1)
    parser.add_argument("--runner-rss-mib", type=int, default=1100)
    parser.add_argument("--reserve-percent", type=int, default=30)
    parser.add_argument("--target-obligations-per-shard", type=int, default=2000)
    args = parser.parse_args()
    available = args.available_memory_mib or _available_memory_mib()
    weights = (
        (
            str(record["unit_id"]),
            len(record.get("required_state_obligations", ()))
            + len(record.get("required_path_outcome_ids", ()))
            + len(record.get("required_fault_ids", ())),
        )
        for record in read_jsonl(args.units)
    )
    report = plan_mproj_unit_shards(
        weights,
        available_memory_mib=available,
        cpu_count=args.cpu_count,
        runner_rss_mib=args.runner_rss_mib,
        reserve_percent=args.reserve_percent,
        target_obligations_per_shard=args.target_obligations_per_shard,
    )
    write_json(args.report, report)
    print(json.dumps({
        key: report[key]
        for key in (
            "plan_id",
            "recommended_workers",
            "logical_shard_count",
            "units",
            "obligations",
            "memory_headroom_mib",
        )
    }))
    return 0


def _available_memory_mib() -> int:
    for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
        if line.startswith("MemAvailable:"):
            return int(line.split()[1]) // 1024
    raise RuntimeError("MemAvailable is unavailable")


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Plan logical Mproj unit shards and safe runner concurrency from host RSS."""

from __future__ import annotations

import argparse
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
    parser.add_argument("--runner-rss-mib", type=int, default=6500)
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
    print(
        f"workers {report['recommended_workers']}; "
        f"shards {report['logical_shard_count']}; "
        f"units {report['units']}; "
        f"obligations {report['obligations']}; "
        f"memory headroom {report['memory_headroom_mib']} MiB"
    )
    return 0


def _available_memory_mib() -> int:
    limits = []
    for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
        if line.startswith("MemAvailable:"):
            limits.append(int(line.split()[1]) // 1024)
            break
    cgroup_limit = Path("/sys/fs/cgroup/memory.max")
    cgroup_current = Path("/sys/fs/cgroup/memory.current")
    if cgroup_limit.is_file() and cgroup_current.is_file():
        limit = cgroup_limit.read_text(encoding="utf-8").strip()
        if limit != "max":
            available = max(
                0,
                int(limit)
                - int(cgroup_current.read_text(encoding="utf-8").strip()),
            )
            limits.append(available // (1024 * 1024))
    if not limits:
        raise RuntimeError("available memory is unavailable")
    return min(limits)


if __name__ == "__main__":
    raise SystemExit(main())

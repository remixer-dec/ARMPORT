#!/usr/bin/env python3
"""Measure doubled-corpus analysis growth in isolated processes.

The benchmark samples packet shapes from a real indexed scan, gives every
clone a stable synthetic identity, and compares N with 2N functions.  Running
each size in a fresh process keeps peak-RSS high-watermarks comparable.
"""

from __future__ import annotations

import argparse
import json
import resource
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SOURCE_ROOT = PROJECT_ROOT / "src"
if str(SOURCE_ROOT) not in sys.path:
    sys.path.insert(0, str(SOURCE_ROOT))

from armport.analyze import analyze_functions
from armport.io import IndexedJsonl, stable_digest, write_json


def _peak_rss_bytes() -> int:
    value = int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
    # Linux reports KiB; macOS and the BSDs report bytes.
    return value if sys.platform == "darwin" else value * 1024


def _sample_templates(packet_store: Path, *, count: int) -> list[str]:
    store = IndexedJsonl.open(
        packet_store,
        index_path=packet_store.with_name("functions.index.json"),
        verify_content=True,
    )
    if not store:
        raise ValueError("packet store is empty")
    sample_count = min(count, len(store))
    ordinals = [
        min((index * len(store)) // sample_count, len(store) - 1)
        for index in range(sample_count)
    ]
    templates: list[str] = []
    for ordinal in ordinals:
        packet = store[ordinal]
        packet["classification"] = None
        templates.append(
            json.dumps(packet, sort_keys=True, separators=(",", ":"))
        )
    return templates


def _worker(packet_store: Path, *, count: int, prefix_count: int) -> dict[str, Any]:
    started_cpu = time.process_time_ns()
    started_wall = time.perf_counter_ns()
    templates = _sample_templates(packet_store, count=64)
    packets: list[dict[str, Any]] = []
    for ordinal in range(count):
        packet = json.loads(templates[ordinal % len(templates)])
        packet["function_id"] = f"synthetic.so:function_{ordinal:06d}"
        # Preserve the source module hash because it is part of the packet's
        # independent decoder contract.  Only the synthetic function identity
        # changes between clones.
        original_symbol = str(packet.get("symbol", "function"))
        packet["symbol"] = f"{original_symbol}__scale_{ordinal:06d}"
        packet["exported"] = False
        packets.append(packet)

    analyzed, context, candidates = analyze_functions(
        packets,
        max_instructions=1500,
        build_layout_graph=True,
    )
    prefix = min(prefix_count, len(analyzed))
    semantic_prefix = [
        {
            "function_id": item["function_id"],
            "classification": item["classification"],
        }
        for item in analyzed[:prefix]
    ]
    result = {
        "functions": count,
        "templates": len(templates),
        "analyzed_functions": len(analyzed),
        "layout_candidates": len(candidates.get("object_candidates", [])),
        "layout_clusters": len(context.get("layout_clusters", [])),
        "lane_counts": context.get("lane_counts", {}),
        "semantic_prefix_functions": prefix,
        "semantic_prefix_digest": stable_digest(semantic_prefix),
        "cpu_duration_ms": round(
            (time.process_time_ns() - started_cpu) / 1_000_000, 3
        ),
        "wall_duration_ms": round(
            (time.perf_counter_ns() - started_wall) / 1_000_000, 3
        ),
        "peak_rss_bytes": _peak_rss_bytes(),
    }
    return result


def _run_isolated(
    packet_store: Path, *, count: int, prefix_count: int
) -> dict[str, Any]:
    command = [
        sys.executable,
        str(Path(__file__).resolve()),
        "--worker",
        "--packet-store",
        str(packet_store),
        "--base-count",
        str(count),
        "--prefix-count",
        str(prefix_count),
    ]
    completed = subprocess.run(
        command,
        check=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    return json.loads(completed.stdout)


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Check CPU and peak-RSS growth for a doubled packet corpus"
    )
    parser.add_argument("--packet-store", required=True, type=Path)
    parser.add_argument("--base-count", type=int, default=2048)
    parser.add_argument("--prefix-count", type=int)
    parser.add_argument("--cpu-limit", type=float, default=2.3)
    parser.add_argument("--rss-limit", type=float, default=2.3)
    parser.add_argument("--output", type=Path)
    parser.add_argument("--worker", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args(arguments)
    if args.base_count <= 0:
        parser.error("--base-count must be positive")
    prefix_count = args.prefix_count or args.base_count

    if args.worker:
        print(
            json.dumps(
                _worker(
                    args.packet_store,
                    count=args.base_count,
                    prefix_count=prefix_count,
                ),
                sort_keys=True,
            )
        )
        return 0

    base = _run_isolated(
        args.packet_store,
        count=args.base_count,
        prefix_count=args.base_count,
    )
    doubled = _run_isolated(
        args.packet_store,
        count=args.base_count * 2,
        prefix_count=args.base_count,
    )
    cpu_ratio = doubled["cpu_duration_ms"] / base["cpu_duration_ms"]
    rss_ratio = doubled["peak_rss_bytes"] / base["peak_rss_bytes"]
    semantic_prefix_match = (
        base["semantic_prefix_digest"] == doubled["semantic_prefix_digest"]
    )
    body = {
        "schema_version": 1,
        "benchmark": "doubled_synthetic_function_packet_analysis",
        "packet_store": str(args.packet_store.resolve()),
        "measurement": {
            "process_isolation": True,
            "cpu_clock": "process_time_ns",
            "peak_rss": "RUSAGE_SELF.ru_maxrss",
            "corpus_construction_included": True,
            "analysis_layout_graph_enabled": True,
        },
        "limits": {
            "cpu_growth_ratio": args.cpu_limit,
            "peak_rss_growth_ratio": args.rss_limit,
        },
        "base": base,
        "doubled": doubled,
        "result": {
            "cpu_growth_ratio": round(cpu_ratio, 6),
            "peak_rss_growth_ratio": round(rss_ratio, 6),
            "semantic_prefix_match": semantic_prefix_match,
            "cpu_within_limit": cpu_ratio <= args.cpu_limit,
            "memory_growth_is_linear": rss_ratio <= args.rss_limit,
        },
    }
    body["status"] = (
        "passed"
        if all(
            (
                body["result"]["cpu_within_limit"],
                body["result"]["memory_growth_is_linear"],
                semantic_prefix_match,
            )
        )
        else "failed"
    )
    body["report_id"] = stable_digest(body)
    if args.output is not None:
        write_json(args.output, body)
    print(json.dumps(body, indent=2, sort_keys=True))
    return 0 if body["status"] == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())

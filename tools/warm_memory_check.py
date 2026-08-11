#!/usr/bin/env python3
"""Run multiple pipeline outputs warm in one process and verify semantics."""

from __future__ import annotations

import argparse
import gc
import json
import resource
import sys
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SOURCE_ROOT = PROJECT_ROOT / "src"
if str(SOURCE_ROOT) not in sys.path:
    sys.path.insert(0, str(SOURCE_ROOT))

from armport.io import sha256_file, stable_digest, write_json
from armport.pipeline import RunOptions, run_pipeline


SEMANTIC_FILES = (
    "functions.jsonl",
    "functions.index.json",
    "rejected_decode.jsonl",
    "entry-evidence.jsonl",
    "executable-ownership.json",
    "module_inventory.json",
    "module_plan.json",
    "analyzed_functions.jsonl",
    "analyzed_functions.index.json",
    "module_context.json",
    "layout_candidates.json",
    "approved_layouts.json",
    "translation-plan.json",
    "translation-coverage.jsonl",
    "failures.jsonl",
    "function-shards.json",
)
SEMANTIC_TREES = ("function-shards", "generated", "manifests", "objects")


def _peak_rss_bytes() -> int:
    value = int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
    return value if sys.platform == "darwin" else value * 1024


def _tree_identity(path: Path) -> dict[str, Any]:
    records = []
    total_bytes = 0
    if path.is_dir():
        for child in sorted(item for item in path.rglob("*") if item.is_file()):
            size = child.stat().st_size
            total_bytes += size
            records.append(
                {
                    "path": child.relative_to(path).as_posix(),
                    "bytes": size,
                    "sha256": sha256_file(child),
                }
            )
    return {
        "files": len(records),
        "bytes": total_bytes,
        "digest": stable_digest(records),
    }


def _semantic_identity(root: Path) -> dict[str, Any]:
    files = {
        name: {
            "bytes": (root / name).stat().st_size,
            "sha256": sha256_file(root / name),
        }
        for name in SEMANTIC_FILES
        if (root / name).is_file()
    }
    trees = {
        name: _tree_identity(root / name)
        for name in SEMANTIC_TREES
    }
    return {
        "files": files,
        "trees": trees,
        "identity": stable_digest({"files": files, "trees": trees}),
    }


def _cold_resources(root: Path) -> dict[str, Any]:
    report = json.loads((root / "pipeline-scalability.json").read_text())
    return {
        "cpu_duration_ms": report["resources"]["cpu_duration_ms"],
        "wall_duration_ms": report["resources"]["wall_duration_ms"],
        "process_peak_rss_bytes": report["resources"][
            "process_peak_rss_bytes"
        ],
        "cache_reuse": report["cache_reuse"],
    }


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Measure an in-process warm multi-library resume"
    )
    parser.add_argument(
        "--library",
        action="append",
        nargs=3,
        metavar=("SOURCE_ELF", "OUTPUT_DIR", "MPROJ_CACHE"),
        required=True,
    )
    parser.add_argument("--jobs", type=int, default=4)
    parser.add_argument("--assembler", default="aarch64-linux-gnu-as")
    parser.add_argument(
        "--peak-rss-limit-bytes", type=int, default=1536 * 1024 * 1024
    )
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args(arguments)
    if args.jobs <= 0:
        parser.error("--jobs must be positive")

    libraries = [
        {
            "source": Path(source).resolve(),
            "output": Path(output).resolve(),
            "mproj_cache": Path(cache).resolve(),
        }
        for source, output, cache in args.library
    ]
    before = {
        item["output"].name: _semantic_identity(item["output"])
        for item in libraries
    }
    cold = {
        item["output"].name: _cold_resources(item["output"])
        for item in libraries
    }

    runs = []
    for item in libraries:
        name = item["output"].name

        def progress(stage: str, detail: dict[str, Any], *, label: str = name) -> None:
            if stage == "complete":
                detail = {
                    "status": detail.get("status"),
                    "counts": detail.get("counts"),
                }
            print(
                f"{label}: {stage} {json.dumps(detail, sort_keys=True)}",
                file=sys.stderr,
            )

        summary = run_pipeline(
            RunOptions(
                input_elf=item["source"],
                output_dir=item["output"],
                provider=None,
                translation_route=["rules"],
                mproj_cache=item["mproj_cache"],
                jobs=args.jobs,
                assembler_command=args.assembler,
                allow_non_android_toolchain=True,
                allow_partial=True,
            ),
            progress=progress,
        )
        scalability = json.loads(
            (item["output"] / "pipeline-scalability.json").read_text()
        )
        runs.append(
            {
                "library": name,
                "status": summary["status"],
                "counts": summary["counts"],
                "warm_resources": scalability["resources"],
                "cache_reuse": scalability["cache_reuse"],
                "process_peak_rss_after_library_bytes": _peak_rss_bytes(),
            }
        )
        del summary
        gc.collect()

    after = {
        item["output"].name: _semantic_identity(item["output"])
        for item in libraries
    }
    comparisons = {
        name: {
            "before_identity": before[name]["identity"],
            "after_identity": after[name]["identity"],
            "match": before[name]["identity"] == after[name]["identity"],
        }
        for name in before
    }
    peak_rss = _peak_rss_bytes()
    body = {
        "schema_version": 1,
        "benchmark": "warm_real_multi_library_pipeline_resume",
        "execution": {
            "single_process": True,
            "workers": args.jobs,
            "library_order": [item["output"].name for item in libraries],
            "in_place_resume": True,
            "measurement_scope": "host_process_lifetime_high_watermark",
        },
        "cold_runs": cold,
        "warm_runs": runs,
        "semantic_comparisons": comparisons,
        "result": {
            "process_peak_rss_bytes": peak_rss,
            "peak_rss_limit_bytes": args.peak_rss_limit_bytes,
            "peak_rss_within_limit": peak_rss <= args.peak_rss_limit_bytes,
            "all_semantic_artifacts_match": all(
                item["match"] for item in comparisons.values()
            ),
        },
    }
    body["status"] = (
        "passed"
        if body["result"]["peak_rss_within_limit"]
        and body["result"]["all_semantic_artifacts_match"]
        else "failed"
    )
    body["report_id"] = stable_digest(body)
    write_json(args.output, body)
    print(json.dumps(body, indent=2, sort_keys=True))
    return 0 if body["status"] == "passed" else 1


if __name__ == "__main__":
    raise SystemExit(main())

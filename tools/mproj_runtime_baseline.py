#!/usr/bin/env python3
"""Run the pinned cache-backed Mproj functional oracle."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from armport.mproj_bridge import run_mproj_pretranslator
from armport.mproj_runtime import (
    ORACLE_STDOUT,
    establish_mproj_runtime_baseline,
    read_cache_name,
    write_mproj_runtime_oracle,
)


def main() -> int:
    project = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--runtime",
        type=Path,
        default=project / "mproj/integration-package/linux/files/mproj_translator",
    )
    parser.add_argument(
        "--pretranslator",
        type=Path,
        default=project / "mproj/integration-package/linux/files/mproj_pretranslator",
    )
    parser.add_argument(
        "--work-dir",
        type=Path,
        default=(
            project
            / "armport-workspace/runs/milestone-r-runtime-baseline-20260809"
        ),
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=project / "reports/milestone-r-runtime-baseline-20260809.json",
    )
    args = parser.parse_args()
    cache_name_path = project / "cachename.txt"

    args.work_dir.mkdir(parents=True, exist_ok=True)
    oracle = args.work_dir / "armport-mproj-oracle"
    write_mproj_runtime_oracle(oracle)
    cache = Path(f"{oracle}{read_cache_name(cache_name_path)}")
    producer = run_mproj_pretranslator(
        binary=args.pretranslator,
        source_path=oracle,
        output_path=cache,
    )
    report = establish_mproj_runtime_baseline(
        runtime_binary=args.runtime,
        source_path=oracle,
        cache_path=cache,
        cache_name_path=cache_name_path,
        expected_stdout=ORACLE_STDOUT,
        producer_execution=producer,
        kernel_device=Path("/dev/mproj32"),
        kernel_sources=(
            project / "mproj/integration-package/kernel-module/mproj32.c",
            project / "mproj/integration-package/kernel-module/mproj32.h",
            project / "mproj/integration-package/kernel-module/Kconfig",
        ),
        output_path=args.output,
    )
    print(json.dumps({"status": report["status"], "baseline_id": report["baseline_id"]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

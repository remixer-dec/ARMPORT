#!/usr/bin/env python3
"""Run the SR-B4 byte-determinism and object-text size gate."""

from __future__ import annotations

import argparse
import os
from pathlib import Path

from armport.progress_reporting import ProgressReporter
from armport.sr_range_optimizer_gate import run_range_optimizer_emission_gate


DEFAULT_PROGRESS_SERVER = "http://192.168.64.1:8765"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--first", type=Path, required=True)
    parser.add_argument("--second", type=Path, required=True)
    parser.add_argument("--library", action="append", help="predeclared library set (default: both game libraries)")
    parser.add_argument("-o", "--output-dir", type=Path, required=True)
    parser.add_argument(
        "--progress-server",
        default=os.environ.get("LOG_SERVER", DEFAULT_PROGRESS_SERVER),
    )
    parser.add_argument(
        "--remote-progress", action=argparse.BooleanOptionalAction, default=True,
    )
    args = parser.parse_args()
    reporter = ProgressReporter(
        script_name="sr-range-optimizer-gate", server=args.progress_server,
    ) if args.remote_progress else None
    report = run_range_optimizer_emission_gate(
        args.first,
        args.second,
        args.output_dir,
        expected_libraries=tuple(args.library) if args.library is not None else
                           ("libMBExpMobile.so", "libfmodex.so"),
        progress_callback=None if reporter is None else reporter.report,
    )
    mbexp = report["libraries"].get("libMBExpMobile.so", {})
    text = mbexp.get("object_text", {}).get("text_bytes", 0)
    average = mbexp.get("range_instructions", {}).get("average_after", 0.0)
    print(
        f"sr-b4-emission={report['decision']} "
        f"determinism={report['determinism']['decision']} "
        f"mbexp_text_bytes={text} mbexp_average={average:.3f}"
    )
    return 0 if report["decision"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())

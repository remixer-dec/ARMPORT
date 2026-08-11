#!/usr/bin/env python3
"""Aggregate normal ARMport runs into a Milestone-N compatibility report."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SOURCE_ROOT = PROJECT_ROOT / "src"
if str(SOURCE_ROOT) not in sys.path:
    sys.path.insert(0, str(SOURCE_ROOT))

from armport.corpus import build_corpus_report, discover_run_directories  # noqa: E402
from armport.io import write_json  # noqa: E402


def main(arguments: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            "Aggregate run directories by instruction family, engine, failure "
            "reason, ABI, target profile, validation level, and routing order."
        )
    )
    parser.add_argument("inputs", nargs="+", type=Path)
    parser.add_argument("-o", "--output", type=Path)
    args = parser.parse_args(arguments)
    try:
        report = build_corpus_report(discover_run_directories(args.inputs))
    except (OSError, ValueError) as error:
        parser.error(str(error))
    if args.output:
        write_json(args.output, report)
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

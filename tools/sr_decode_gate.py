#!/usr/bin/env python3
"""Run the census-wide SR decode consensus gate (decoder vs objdump vs Capstone)."""

from __future__ import annotations

import argparse
from pathlib import Path

from armport.sr_decode_gate import run_decode_gate


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--census", type=Path, action="append", required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    args = parser.parse_args()
    summary = run_decode_gate(args.census, args.output_dir)
    counts = summary["status_counts"]
    print(
        f"sr-decode-gate={summary['decision']} instances={summary['instances']} "
        f"distinct={summary['distinct_encodings']} "
        + " ".join(f"{key}={value}" for key, value in counts.items())
    )
    return 0 if summary["decision"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Build or audit the SR-C5R product link-layout proof."""

from __future__ import annotations

import argparse
from pathlib import Path

from armport.sr_link_layout import build_sr_c5r_layout_proof, write_android_audit


def main() -> int:
    parser = argparse.ArgumentParser()
    commands = parser.add_subparsers(dest="command", required=True)
    build = commands.add_parser("build")
    build.add_argument("--output", type=Path, required=True)
    audit = commands.add_parser("audit-android")
    audit.add_argument("--input", type=Path, required=True)
    audit.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.command == "build":
        result = build_sr_c5r_layout_proof(args.output)
    else:
        result = write_android_audit(args.input, args.output)
    print(
        "SR-C5R "
        f"decision={result['decision']} configurations={result['configurations']} "
        f"linked_libraries={result['linked_libraries']} "
        f"translated_symbols_identical={result['translated_symbols_identical']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

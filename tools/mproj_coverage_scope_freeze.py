#!/usr/bin/env python3
"""Freeze an existing eligible-PC inventory for source-scoped acceptance."""

import argparse
from pathlib import Path

from armport.io import read_jsonl, sha256_file, write_json
from armport.mproj_coverage_scope import create_mproj_coverage_scope


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("source", type=Path)
    parser.add_argument("eligible_instructions", type=Path)
    parser.add_argument("--library", required=True)
    parser.add_argument("--library-key", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    scope = create_mproj_coverage_scope(
        source_sha256=sha256_file(args.source), library=args.library,
        library_key=args.library_key, instructions=read_jsonl(args.eligible_instructions),
    )
    if args.output.exists():
        parser.error("output already exists")
    write_json(args.output, scope)
    print(f"eligible_exact_pcs={len(scope['eligible_source_instructions'])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

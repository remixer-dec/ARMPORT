#!/usr/bin/env python3
"""Decode and validate Mproj v15 persistent fault metadata."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from armport.io import write_json, write_jsonl
from armport.mproj_bridge import parse_mproj_cache
from armport.mproj_fault_metadata import analyze_mproj_fault_metadata


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("source", type=Path)
    parser.add_argument("cache", type=Path)
    parser.add_argument("--records", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()

    evidence = analyze_mproj_fault_metadata(
        cache=parse_mproj_cache(args.cache), source_path=args.source
    )
    write_jsonl(args.records, evidence.records)
    write_json(args.report, evidence.report)
    print(json.dumps(evidence.report, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

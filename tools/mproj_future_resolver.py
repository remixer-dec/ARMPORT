#!/usr/bin/env python3
"""Publish an identity-bound Unicorn source fallback for Mproj Futures."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from armport.io import sha256_file, write_json
from armport.mproj_bridge import parse_mproj_cache
from armport.mproj_emulator import MprojUnicornBoundaryRunner


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("source", type=Path)
    parser.add_argument("cache", type=Path)
    parser.add_argument("--runtime", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    runner = MprojUnicornBoundaryRunner(
        cache=parse_mproj_cache(args.cache),
        source_path=args.source,
        runtime_sha256=sha256_file(args.runtime),
    )
    manifest = runner.future_resolver_manifest()
    write_json(args.output, manifest)
    print(
        json.dumps(
            {
                "resolver_id": manifest["resolver_id"],
                "future_records": manifest["future_records"],
                "resolved_futures": len(manifest["resolved_future_indices"]),
                "rejected_futures": len(manifest["rejected_futures"]),
            }
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

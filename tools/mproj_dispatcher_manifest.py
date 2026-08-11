#!/usr/bin/env python3
"""Publish a hash-bound Mproj dispatcher manifest."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from armport.io import write_json
from armport.mproj_bridge import parse_mproj_cache
from armport.mproj_differential import MprojDifferentialHarness
from armport.mproj_dispatcher import build_mproj_dispatcher
from armport.mproj_runtime_state import MprojRuntimeStateContract


def main() -> int:
    project = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser()
    parser.add_argument("source", type=Path)
    parser.add_argument("cache", type=Path)
    parser.add_argument("--runtime", type=Path, default=(
        project / "mproj/integration-package/linux/files/mproj_translator"
    ))
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--state-output", type=Path)
    parser.add_argument("--differential-output", type=Path)
    args = parser.parse_args()

    dispatcher = build_mproj_dispatcher(
        cache=parse_mproj_cache(args.cache),
        source_path=args.source,
        runtime_binary=args.runtime,
    )
    manifest = dispatcher.manifest()
    write_json(args.output, manifest)
    state_contract = MprojRuntimeStateContract(dispatcher)
    if args.state_output is not None:
        write_json(
            args.state_output,
            state_contract.manifest(),
        )
    if args.differential_output is not None:
        write_json(
            args.differential_output,
            MprojDifferentialHarness(state_contract).manifest(),
        )
    print(json.dumps({
        "contract_id": manifest["contract_id"],
        "static_fragment_targets": manifest["static_fragment_targets"],
        "future_records": manifest["future_records"],
    }))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

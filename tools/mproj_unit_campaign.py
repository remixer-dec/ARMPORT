#!/usr/bin/env python3
"""Assemble persisted Mproj verification-unit campaign evidence."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from armport.io import read_jsonl, sha256_file, write_json, write_jsonl
from armport.mproj_bridge import parse_mproj_cache
from armport.mproj_differential import MprojDifferentialHarness
from armport.mproj_emulator import MprojUnicornBoundaryRunner
from armport.mproj_runtime_state import MprojRuntimeStateContract
from armport.mproj_unit_campaign import (
    assemble_mproj_verification_unit_campaign,
)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("source", type=Path)
    parser.add_argument("cache", type=Path)
    parser.add_argument("units", type=Path)
    parser.add_argument("witnesses", type=Path)
    parser.add_argument("mutation_proofs", type=Path)
    parser.add_argument("--runtime", type=Path, required=True)
    parser.add_argument("--execution-errors", type=Path)
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()

    runner = MprojUnicornBoundaryRunner(
        cache=parse_mproj_cache(args.cache),
        source_path=args.source,
        runtime_sha256=sha256_file(args.runtime),
    )
    harness = MprojDifferentialHarness(MprojRuntimeStateContract(runner.dispatcher))
    campaign = assemble_mproj_verification_unit_campaign(
        units=read_jsonl(args.units),
        witnesses=read_jsonl(args.witnesses),
        mutation_proofs=read_jsonl(args.mutation_proofs),
        cache_sha256=runner.cache.sha256,
        source_sha256=runner.source_sha256,
        runtime_sha256=runner.runtime_sha256,
        backend_id=runner.backend_id,
        differential_contract_id=harness.contract_id,
        execution_errors=(
            read_jsonl(args.execution_errors)
            if args.execution_errors is not None
            else ()
        ),
    )
    write_jsonl(args.evidence, (item.as_record() for item in campaign.evidence))
    write_json(args.report, campaign.report)
    print(
        json.dumps(
            {
                "campaign_id": campaign.report["campaign_id"],
                "status": campaign.report["status"],
                "units": campaign.report["units"],
                "promoted_units": campaign.report["promoted_units"],
                "promotion_reason_counts": campaign.report[
                    "promotion_reason_counts"
                ],
            }
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

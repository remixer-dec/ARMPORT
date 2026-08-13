#!/usr/bin/env python3
"""Merge disjoint verification-unit witness shards into one campaign."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from armport.io import read_jsonl, sha256_file, write_json, write_jsonl
from armport.mproj_bridge import parse_mproj_cache
from armport.mproj_differential import MprojDifferentialHarness
from armport.mproj_emulator import MprojUnicornBoundaryRunner
from armport.mproj_runtime_state import MprojRuntimeStateContract
from armport.mproj_unit_campaign import assemble_mproj_verification_unit_campaign


def _deduplicate_identity_records(records, identity_field):
    """Collapse byte-equivalent cache replays while rejecting ID conflicts."""

    values = {}
    for record in records:
        identity = str(record.get(identity_field, ""))
        previous = values.setdefault(identity, record)
        if previous != record:
            raise ValueError(
                f"conflicting {identity_field} record: {identity}"
            )
    return tuple(values[key] for key in sorted(values))


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("source", type=Path)
    parser.add_argument("cache", type=Path)
    parser.add_argument("units", type=Path)
    parser.add_argument("--runtime", type=Path, required=True)
    parser.add_argument("--witnesses", type=Path, action="append", required=True)
    parser.add_argument("--mutation-proofs", type=Path, action="append", required=True)
    parser.add_argument("--execution-errors", type=Path, action="append", default=[])
    parser.add_argument(
        "--ignore-stale-unit-records",
        action="store_true",
        help=(
            "discard input witnesses, proofs, and errors for unit IDs absent "
            "from the current manifest; surviving records remain fully validated"
        ),
    )
    parser.add_argument("--evidence", type=Path, required=True)
    parser.add_argument("--merged-witnesses", type=Path, required=True)
    parser.add_argument("--merged-mutation-proofs", type=Path, required=True)
    parser.add_argument("--merged-execution-errors", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    args = parser.parse_args()

    runner = MprojUnicornBoundaryRunner(
        cache=parse_mproj_cache(args.cache),
        source_path=args.source,
        runtime_sha256=sha256_file(args.runtime),
    )
    harness = MprojDifferentialHarness(MprojRuntimeStateContract(runner.dispatcher))
    current_unit_ids = (
        {
            str(item.get("unit_id", ""))
            for item in read_jsonl(args.units)
        }
        if args.ignore_stale_unit_records
        else None
    )

    def current(records):
        for item in records:
            if (
                current_unit_ids is None
                or str(item.get("unit_id", "")) in current_unit_ids
            ):
                yield item

    witnesses = _deduplicate_identity_records(
        current(item for path in args.witnesses for item in read_jsonl(path)),
        "witness_id",
    )
    mutation_proofs = _deduplicate_identity_records(
        current(
            item for path in args.mutation_proofs for item in read_jsonl(path)
        ),
        "proof_id",
    )
    errors = _deduplicate_identity_records(
        current(
            item for path in args.execution_errors for item in read_jsonl(path)
        ),
        "error_id",
    )
    campaign = assemble_mproj_verification_unit_campaign(
        units=read_jsonl(args.units),
        witnesses=witnesses,
        mutation_proofs=mutation_proofs,
        execution_errors=errors,
        cache_sha256=runner.cache.sha256,
        source_sha256=runner.source_sha256,
        runtime_sha256=runner.runtime_sha256,
        backend_id=runner.backend_id,
        differential_contract_id=harness.contract_id,
    )
    write_jsonl(args.merged_witnesses, (item.as_record() for item in campaign.witnesses))
    write_jsonl(
        args.merged_mutation_proofs,
        (item.as_record() for item in campaign.mutation_proofs),
    )
    write_jsonl(args.merged_execution_errors, campaign.execution_errors)
    write_jsonl(args.evidence, (item.as_record() for item in campaign.evidence))
    write_json(args.report, campaign.report)
    print(
        json.dumps(
            {
                "campaign_id": campaign.report["campaign_id"],
                "status": campaign.report["status"],
                "units": campaign.report["units"],
                "promoted_units": campaign.report["promoted_units"],
                "execution_errors": campaign.report["execution_errors"],
                "execution_error_counts": campaign.report[
                    "execution_error_counts"
                ],
                "promotion_reason_counts": campaign.report[
                    "promotion_reason_counts"
                ],
            }
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Merge disjoint verification-unit witness shards into one campaign."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from armport.io import (
    CanonicalJsonlSpool,
    read_jsonl,
    sha256_file,
    write_json,
)
from armport.mproj_bridge import parse_mproj_cache
from armport.mproj_differential import MprojDifferentialHarness
from armport.mproj_emulator import MprojUnicornBoundaryRunner
from armport.mproj_runtime_state import MprojRuntimeStateContract
from armport.mproj_unit_campaign_stream import (
    assemble_mproj_verification_unit_campaign_streaming,
)


def _merge_records(
    *,
    paths: list[Path],
    output: Path,
    identity_field: str,
    current_unit_ids: set[str] | None,
) -> dict[str, object]:
    """Externally sort and deduplicate shard records with bounded memory."""

    with CanonicalJsonlSpool(
        directory=output.parent,
        record_key=identity_field,
        chunk_records=4096,
    ) as spool:
        for path in paths:
            for item in read_jsonl(path):
                if (
                    current_unit_ids is None
                    or str(item.get("unit_id", "")) in current_unit_ids
                ):
                    spool.add(item)
        return spool.write(output, deduplicate_identical=True)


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

    _merge_records(
        paths=args.witnesses,
        output=args.merged_witnesses,
        identity_field="witness_id",
        current_unit_ids=current_unit_ids,
    )
    # A valid campaign has at most one mutation proof per unit.  Sorting on the
    # unit key therefore also preserves the legacy (unit_id, proof_id) order.
    _merge_records(
        paths=args.mutation_proofs,
        output=args.merged_mutation_proofs,
        identity_field="unit_id",
        current_unit_ids=current_unit_ids,
    )
    _merge_records(
        paths=args.execution_errors,
        output=args.merged_execution_errors,
        identity_field="error_id",
        current_unit_ids=current_unit_ids,
    )
    report = assemble_mproj_verification_unit_campaign_streaming(
        units=read_jsonl(args.units),
        witnesses=read_jsonl(args.merged_witnesses),
        mutation_proofs=read_jsonl(args.merged_mutation_proofs),
        execution_errors=read_jsonl(args.merged_execution_errors),
        evidence_path=args.evidence,
        cache_sha256=runner.cache.sha256,
        source_sha256=runner.source_sha256,
        runtime_sha256=runner.runtime_sha256,
        backend_id=runner.backend_id,
        differential_contract_id=harness.contract_id,
    )
    write_json(args.report, report)
    print(
        json.dumps(
            {
                "campaign_id": report["campaign_id"],
                "status": report["status"],
                "units": report["units"],
                "promoted_units": report["promoted_units"],
                "execution_errors": report["execution_errors"],
                "execution_error_counts": report[
                    "execution_error_counts"
                ],
                "promotion_reason_counts": report[
                    "promotion_reason_counts"
                ],
            }
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Append one deterministic unit campaign to an accepted exact-PC ledger."""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

from armport.io import CanonicalJsonlSpool, read_json, read_jsonl, stable_digest, write_json
from armport.mproj_bridge import MprojCacheError
from armport.mproj_verification_ir import (
    MprojVerificationUnit,
    MprojVerificationUnitEvidence,
    measure_mproj_verification_unit_exact_pc_gate,
    validate_mproj_verification_unit_evidence,
)


def _source_pcs(unit: MprojVerificationUnit) -> set[tuple[int, str, int]]:
    return {instruction.identity for instruction in unit.source_instructions}


def _validated_campaign_state(path: Path) -> dict[str, Any]:
    state = read_json(path)
    if (
        state.get("status") != "passed"
        or not state.get("reverse_artifacts_byte_identical")
        or not state.get("merged_artifacts_byte_identical")
        or float(state.get("forward_percent", 0))
        < float(state.get("minimum_forward_percent", 100))
    ):
        raise MprojCacheError(
            "MPROJ_UNIT_CAMPAIGN_ACCEPT: campaign gates are incomplete"
        )
    return state


def _coverage(exact: int, denominator: int) -> dict[str, int | float]:
    if denominator <= 0 or not 0 <= exact <= denominator:
        raise MprojCacheError("MPROJ_UNIT_CAMPAIGN_ACCEPT: invalid coverage count")
    return {
        "denominator": denominator,
        "exact": exact,
        "percent": round(exact * 100 / denominator, 6),
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("prior_units", type=Path)
    parser.add_argument("prior_evidence", type=Path)
    parser.add_argument("cohort_units", type=Path)
    parser.add_argument("campaign_evidence", type=Path)
    parser.add_argument("--campaign-state", type=Path, required=True)
    parser.add_argument("--library", required=True)
    parser.add_argument("--library-key", required=True)
    parser.add_argument("--denominator", type=int, required=True)
    parser.add_argument(
        "--other-library",
        nargs=3,
        action="append",
        default=[],
        metavar=("KEY", "EXACT", "DENOMINATOR"),
    )
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    state = _validated_campaign_state(args.campaign_state)

    cohort = tuple(
        MprojVerificationUnit.from_record(record)
        for record in read_jsonl(args.cohort_units)
    )
    campaign_evidence = tuple(
        MprojVerificationUnitEvidence.from_record(record)
        for record in read_jsonl(args.campaign_evidence)
    )
    promoted = validate_mproj_verification_unit_evidence(
        units=cohort,
        evidence=campaign_evidence,
    )
    gate = measure_mproj_verification_unit_exact_pc_gate(
        units=cohort,
        evidence=campaign_evidence,
    )
    expected_gate = {
        "units": int(state["units"]),
        "promoted_units": int(state["promoted_units"]),
        "exact_pcs": int(state["exact_pcs"]),
        "promoted_exact_pcs": int(state["promoted_exact_pcs"]),
        "forward_percent": round(float(state["forward_percent"]), 6),
    }
    if gate != expected_gate:
        raise MprojCacheError(
            "MPROJ_UNIT_CAMPAIGN_ACCEPT: recomputed exact-PC gate differs from campaign state"
        )
    if float(gate["forward_percent"]) < float(state["minimum_forward_percent"]):
        raise MprojCacheError(
            "MPROJ_UNIT_CAMPAIGN_ACCEPT: recomputed exact-PC gate failed"
        )

    args.output.mkdir(parents=True, exist_ok=False)
    prior_pcs: set[tuple[int, str, int]] = set()
    with CanonicalJsonlSpool(
        directory=args.output,
        record_key="unit_id",
        chunk_records=4096,
    ) as unit_spool:
        for record in read_jsonl(args.prior_units):
            unit = MprojVerificationUnit.from_record(record)
            prior_pcs.update(_source_pcs(unit))
            unit_spool.add(record)
        new_pcs: set[tuple[int, str, int]] = set()
        for unit in promoted.values():
            new_pcs.update(_source_pcs(unit))
            unit_spool.add(unit.as_record())
        unit_summary = unit_spool.write(
            args.output / "accepted-units.jsonl.gz",
            deduplicate_identical=True,
        )

    with CanonicalJsonlSpool(
        directory=args.output,
        record_key="unit_id",
        chunk_records=4096,
    ) as evidence_spool:
        for record in read_jsonl(args.prior_evidence):
            prior_item = MprojVerificationUnitEvidence.from_record(record)
            if prior_item.unit_id in promoted:
                continue
            evidence_spool.add(record)
        for item in campaign_evidence:
            if item.unit_id in promoted:
                evidence_spool.add(item.as_record())
        evidence_summary = evidence_spool.write(
            args.output / "accepted-evidence.jsonl.gz",
            deduplicate_identical=True,
        )

    accepted_pcs = prior_pcs | new_pcs
    marginal = new_pcs - prior_pcs
    report_body = {
        "schema_version": 1,
        "library": args.library,
        "denominator_exact_pcs": args.denominator,
        "previous_accepted_exact_pcs": len(prior_pcs),
        "new_promoted_exact_pcs": len(new_pcs),
        "marginal_added_exact_pcs": len(marginal),
        "accepted_exact_pcs": len(accepted_pcs),
        "accepted_exact_percent": round(
            len(accepted_pcs) * 100 / args.denominator, 6
        ),
        "accepted_unit_records": int(unit_summary["records"]),
        "accepted_evidence_records": int(evidence_summary["records"]),
        "forward_percent": float(gate["forward_percent"]),
        "reverse_byte_identical": True,
    }
    write_json(
        args.output / "coverage-ledger-report.json",
        {**report_body, "report_id": stable_digest(report_body)},
    )

    libraries = {
        args.library_key: _coverage(len(accepted_pcs), args.denominator)
    }
    for key, exact, denominator in args.other_library:
        if key in libraries:
            raise MprojCacheError(
                "MPROJ_UNIT_CAMPAIGN_ACCEPT: duplicate library key"
            )
        libraries[key] = _coverage(int(exact), int(denominator))
    combined_denominator = sum(
        int(value["denominator"]) for value in libraries.values()
    )
    combined_exact = sum(int(value["exact"]) for value in libraries.values())
    summary = {
        "schema_version": 1,
        **libraries,
        "combined": {
            **_coverage(combined_exact, combined_denominator),
            "gap_to_40_percent": max(
                0,
                (2 * combined_denominator + 4) // 5 - combined_exact,
            ),
            "gap_to_50_percent": max(
                0,
                (combined_denominator + 1) // 2 - combined_exact,
            ),
        },
    }
    write_json(args.output / "exact-e3-coverage-summary.json", summary)
    print(
        f"accepted {len(accepted_pcs)}/{args.denominator} PCs; "
        f"marginal gain {len(marginal)}; "
        f"combined {combined_exact}/{combined_denominator} "
        f"({summary['combined']['percent']:.6f}%)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

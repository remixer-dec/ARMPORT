#!/usr/bin/env python3
"""Append one deterministic unit campaign to an accepted exact-PC ledger."""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

from armport.io import CanonicalJsonlSpool, read_json, read_jsonl, stable_digest, write_json
from armport.mproj_bridge import MprojCacheError
from armport.mproj_campaign_evidence import validate_campaign_replay_binding
from armport.mproj_coverage_scope import validate_mproj_coverage_scope
from armport.mproj_verification_ir import (
    MprojVerificationUnit,
    MprojVerificationUnitEvidence,
    measure_mproj_verification_unit_exact_pc_gate,
    require_mproj_source_boundary,
    validate_mproj_accepted_verification_unit_evidence,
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
    parser.add_argument(
        "--backend", choices=("mproj", "dynarmic_a32"), default="mproj"
    )
    parser.add_argument("prior_units", type=Path, nargs="?")
    parser.add_argument("prior_evidence", type=Path, nargs="?")
    parser.add_argument("cohort_units", type=Path, nargs="?")
    parser.add_argument("campaign_evidence", type=Path, nargs="?")
    parser.add_argument("--campaign-state", type=Path)
    parser.add_argument("--campaign-result", type=Path)
    parser.add_argument("--expect-state-identity")
    parser.add_argument("--coverage-scope", type=Path)
    parser.add_argument("--library")
    parser.add_argument("--library-key")
    parser.add_argument("--denominator", type=int)
    parser.add_argument(
        "--other-library",
        nargs=3,
        action="append",
        default=[],
        metavar=("KEY", "EXACT", "DENOMINATOR"),
    )
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.backend == "dynarmic_a32":
        from armport.dynarmic_campaign import (
            DynarmicCampaignResult,
            accept_dynarmic_campaign,
            validate_dynarmic_campaign_state,
        )

        if (
            args.campaign_result is None
            or args.campaign_state is None
            or args.expect_state_identity is None
            or args.prior_units is not None
            or args.prior_evidence is not None
            or args.cohort_units is not None
            or args.campaign_evidence is not None
        ):
            parser.error(
                "Dynarmic acceptance requires --campaign-result, --campaign-state, "
                "--expect-state-identity and no Mproj positional inputs"
            )
        result = DynarmicCampaignResult.from_record(read_json(args.campaign_result))
        state = read_json(args.campaign_state)
        validate_dynarmic_campaign_state(state, result)
        if state["state_identity"] != args.expect_state_identity:
            raise MprojCacheError(
                "DYNARMIC_CAMPAIGN_ACCEPT: expected state identity differs"
            )
        accepted = accept_dynarmic_campaign(
            result,
            expected_state_identity=args.expect_state_identity,
        )
        if args.output.exists():
            raise MprojCacheError(
                "DYNARMIC_CAMPAIGN_ACCEPT: output namespace already exists"
            )
        args.output.parent.mkdir(parents=True, exist_ok=True)
        write_json(args.output, accepted.as_record())
        print(
            f"accepted {len(accepted.source_instruction_keys)} exact source keys; "
            "backend=dynarmic_a32"
        )
        return 0
    if any(
        value is None
        for value in (
            args.prior_units,
            args.prior_evidence,
            args.cohort_units,
            args.campaign_evidence,
        )
    ):
        parser.error("Mproj acceptance requires all four positional inputs")
    if args.campaign_state is None:
        parser.error("Mproj acceptance requires --campaign-state")
    if any(
        value is None
        for value in (
            args.coverage_scope,
            args.library,
            args.library_key,
            args.denominator,
        )
    ):
        parser.error(
            "Mproj acceptance requires --coverage-scope, --library, "
            "--library-key and --denominator"
        )
    state = _validated_campaign_state(args.campaign_state)
    source_identity = validate_campaign_replay_binding(
        state, campaign_root=args.campaign_state.parent,
        units=args.cohort_units, evidence=args.campaign_evidence,
    )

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

    prior_units = tuple(
        MprojVerificationUnit.from_record(record)
        for record in read_jsonl(args.prior_units)
    )
    prior_evidence = tuple(
        MprojVerificationUnitEvidence.from_record(record)
        for record in read_jsonl(args.prior_evidence)
    )
    require_mproj_source_boundary(
        (*prior_units, *cohort), source_sha256=source_identity
    )
    scope = read_json(args.coverage_scope)
    validate_mproj_coverage_scope(
        scope, units=(*prior_units, *cohort), source_sha256=source_identity,
        library=args.library, library_key=args.library_key, denominator=args.denominator,
    )
    prior_promoted = validate_mproj_accepted_verification_unit_evidence(
        units=prior_units,
        evidence=prior_evidence,
    )

    args.output.mkdir(parents=True, exist_ok=False)
    prior_pcs = {
        instruction.identity
        for unit in prior_promoted.values()
        for instruction in unit.source_instructions
    }
    with CanonicalJsonlSpool(
        directory=args.output,
        record_key="unit_id",
        chunk_records=4096,
    ) as unit_spool:
        for unit in prior_units:
            unit_spool.add(unit.as_record())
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
        for prior_item in prior_evidence:
            if prior_item.unit_id in promoted:
                continue
            evidence_spool.add(prior_item.as_record())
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
        "coverage_scope_id": scope["scope_id"],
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

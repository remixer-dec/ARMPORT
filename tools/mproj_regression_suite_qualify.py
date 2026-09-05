#!/usr/bin/env python3
"""Qualify a passed regression-suite replay as a cumulative accepted baseline."""

from __future__ import annotations

import argparse
import os
import shutil
import tempfile
from pathlib import Path

from armport.io import (
    CanonicalJsonlSpool,
    read_json,
    read_jsonl,
    sha256_file,
    stable_digest,
    write_json,
)
from armport.mproj_bridge import MprojCacheError
from armport.mproj_campaign_evidence import authoritative_campaign_evidence
from armport.mproj_regression_corpus import validate_mproj_regression_suite
from armport.mproj_verification_ir import (
    MprojVerificationUnit,
    MprojVerificationUnitEvidence,
    validate_mproj_verification_unit_evidence,
)


def _require_passed_state(
    state: dict[str, object], *, units: int, exact_pcs: int
) -> None:
    if (
        state.get("status") != "passed"
        or int(state.get("units", -1)) != units
        or int(state.get("promoted_units", -1)) != units
        or int(state.get("exact_pcs", -1)) != exact_pcs
        or int(state.get("promoted_exact_pcs", -1)) != exact_pcs
        or float(state.get("forward_percent", 0.0)) != 100.0
        or not state.get("reverse_artifacts_byte_identical")
        or not state.get("merged_artifacts_byte_identical")
        or (state.get("fresh_replay_required") and not state.get("fresh_replay_completed"))
    ):
        raise MprojCacheError(
            "MPROJ_REGRESSION_QUALIFY: replay campaign gate is incomplete"
        )


def qualify_regression_suite(
    *,
    suite_manifest: Path,
    replay_root: Path,
    output: Path,
    expected_units: int,
    expected_exact_pcs: int,
) -> dict[str, object]:
    """Validate every replay group and publish one cumulative ledger boundary."""

    if output.exists():
        raise MprojCacheError("MPROJ_REGRESSION_QUALIFY: output already exists")
    suite = validate_mproj_regression_suite(suite_manifest)
    replay = replay_root.resolve(strict=True)
    if not replay.is_dir() or replay_root.is_symlink():
        raise MprojCacheError("MPROJ_REGRESSION_QUALIFY: replay root is unsafe")
    if suite.units != expected_units or suite.exact_pcs != expected_exact_pcs:
        raise MprojCacheError(
            "MPROJ_REGRESSION_QUALIFY: suite static gate differs"
        )
    suite_state_path = replay / "campaign-state.json"
    suite_state = read_json(suite_state_path)
    _require_passed_state(
        suite_state,
        units=expected_units,
        exact_pcs=expected_exact_pcs,
    )
    if (
        int(suite_state.get("cohort_count", -1)) != len(suite.cohorts)
        or suite_state.get("suite_id") != suite.suite_id
        or not suite_state.get("suite_summaries_byte_identical")
    ):
        raise MprojCacheError(
            "MPROJ_REGRESSION_QUALIFY: replay suite boundary differs"
        )

    output.parent.mkdir(parents=True, exist_ok=True)
    temporary = Path(
        tempfile.mkdtemp(prefix=f".{output.name}.", dir=output.parent)
    )
    exact_pcs: set[tuple[int, str, int]] = set()
    campaign_contracts: set[tuple[str, str, str]] = set()
    try:
        with (
            CanonicalJsonlSpool(
                directory=temporary,
                record_key="unit_id",
                chunk_records=4096,
            ) as unit_spool,
            CanonicalJsonlSpool(
                directory=temporary,
                record_key="unit_id",
                chunk_records=4096,
            ) as evidence_spool,
        ):
            for cohort in suite.cohorts:
                cohort_root = replay / "cohorts" / f"cohort-{cohort.ordinal:05d}"
                state = read_json(cohort_root / "campaign-state.json")
                _require_passed_state(
                    state,
                    units=cohort.units,
                    exact_pcs=cohort.exact_pcs,
                )
                forward = authoritative_campaign_evidence(cohort_root, state)
                reverse = cohort_root / "reverse" / "merged" / "evidence.jsonl"
                if sha256_file(forward) != sha256_file(reverse):
                    raise MprojCacheError(
                        "MPROJ_REGRESSION_QUALIFY: replay evidence differs"
                    )
                units = tuple(
                    MprojVerificationUnit.from_record(record)
                    for record in read_jsonl(cohort.units_path)
                )
                evidence = tuple(
                    MprojVerificationUnitEvidence.from_record(record)
                    for record in read_jsonl(forward)
                )
                promoted = validate_mproj_verification_unit_evidence(
                    units=units,
                    evidence=evidence,
                )
                cohort_pcs = {
                    instruction.identity
                    for unit in promoted.values()
                    for instruction in unit.source_instructions
                }
                if len(promoted) != cohort.units or len(cohort_pcs) != cohort.exact_pcs:
                    raise MprojCacheError(
                        "MPROJ_REGRESSION_QUALIFY: replay exact-PC gate differs"
                    )
                exact_pcs.update(cohort_pcs)
                campaign_contracts.update(
                    (
                        item.campaign_id,
                        item.backend_id,
                        item.differential_contract_id,
                    )
                    for item in evidence
                )
                for unit in units:
                    unit_spool.add(unit.as_record())
                for item in evidence:
                    evidence_spool.add(item.as_record())
            unit_summary = unit_spool.write(
                temporary / "accepted-units.jsonl.gz",
                deduplicate_identical=False,
            )
            evidence_summary = evidence_spool.write(
                temporary / "accepted-evidence.jsonl.gz",
                deduplicate_identical=False,
            )

        if (
            int(unit_summary["records"]) != expected_units
            or int(evidence_summary["records"]) != expected_units
            or len(exact_pcs) != expected_exact_pcs
        ):
            raise MprojCacheError(
                "MPROJ_REGRESSION_QUALIFY: cumulative exact-PC gate differs"
            )
        body = {
            "schema_version": 1,
            "status": "passed",
            "source_suite_id": suite.suite_id,
            "source_replay_state_sha256": sha256_file(suite_state_path),
            "accepted_units_sha256": sha256_file(
                temporary / "accepted-units.jsonl.gz"
            ),
            "accepted_evidence_sha256": sha256_file(
                temporary / "accepted-evidence.jsonl.gz"
            ),
            "cohorts": len(suite.cohorts),
            "campaign_contracts": len(campaign_contracts),
            "units": expected_units,
            "exact_pcs": expected_exact_pcs,
        }
        report = {**body, "qualification_id": stable_digest(body)}
        write_json(temporary / "qualification-report.json", report)
        os.replace(temporary, output)
        return report
    except BaseException:
        shutil.rmtree(temporary, ignore_errors=True)
        raise


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("suite_manifest", type=Path)
    parser.add_argument("replay_root", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--expected-units", type=int, required=True)
    parser.add_argument("--expected-exact-pcs", type=int, required=True)
    args = parser.parse_args()
    report = qualify_regression_suite(
        suite_manifest=args.suite_manifest,
        replay_root=args.replay_root,
        output=args.output,
        expected_units=args.expected_units,
        expected_exact_pcs=args.expected_exact_pcs,
    )
    print(
        f"status={report['status']} cohorts={report['cohorts']} "
        f"campaign_contracts={report['campaign_contracts']} "
        f"units={report['units']} exact_pcs={report['exact_pcs']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

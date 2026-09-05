#!/usr/bin/env python3
"""Freeze one identity-bound no-Futures VFP/NEON exact-PC cohort."""

from __future__ import annotations

import argparse
import os
import shutil
import tempfile
from collections import Counter
from pathlib import Path

from armport.io import (
    read_jsonl,
    sha256_file,
    stable_digest,
    write_gzip_jsonl,
    write_json,
)
from armport.mproj_block_anchors import MprojBlockAnchor
from armport.mproj_bridge import MprojCacheError, parse_mproj_cache
from armport.mproj_fp_semantics import (
    MPROJ_FP_SEMANTICS_VERSION,
    mproj_fp_unit_source_opcodes,
    mproj_unit_has_future_exit,
)
from armport.mproj_unit_prioritization import (
    admit_mproj_fp_semantics_units,
    prioritize_mproj_verification_units,
)
from armport.mproj_verification_ir import (
    MprojVerificationUnit,
    MprojVerificationUnitEvidence,
    require_mproj_source_boundary,
    validate_mproj_accepted_verification_unit_evidence,
)


InstructionKey = tuple[int, str, int]


def _source_keys(unit: MprojVerificationUnit) -> set[InstructionKey]:
    return {instruction.identity for instruction in unit.source_instructions}


def _accepted_coverage(
    units_path: Path,
    evidence_path: Path,
    *, source_sha256: str,
) -> tuple[set[InstructionKey], int]:
    units = tuple(
        MprojVerificationUnit.from_record(record)
        for record in read_jsonl(units_path)
    )
    evidence = tuple(
        MprojVerificationUnitEvidence.from_record(record)
        for record in read_jsonl(evidence_path)
    )
    require_mproj_source_boundary(units, source_sha256=source_sha256)
    promoted = validate_mproj_accepted_verification_unit_evidence(
        units=units,
        evidence=evidence,
    )
    covered = {
        instruction.identity
        for unit in promoted.values()
        for instruction in unit.source_instructions
    }
    return covered, len(promoted)


def freeze_fp_semantics_cohort(
    *,
    units_path: Path,
    cache_path: Path,
    anchors_path: Path,
    accepted_units_path: Path,
    accepted_evidence_path: Path,
    output: Path,
    expected_prior_exact_pcs: int,
    expected_candidate_units: int,
    expected_marginal_exact_pcs: int,
    expected_selected_marginal_exact_pcs: int | None = None,
    expected_future_residual_pcs: int,
) -> dict[str, object]:
    """Select, prioritize, and materialize the complete supported FP frontier."""

    if output.exists():
        raise MprojCacheError("MPROJ_FP_FREEZE: output already exists")
    first_record = next(iter(read_jsonl(units_path)), None)
    if first_record is None:
        raise MprojCacheError("MPROJ_FP_FREEZE: empty source manifest")
    source_sha256 = MprojVerificationUnit.from_record(first_record).source_sha256
    covered, accepted_units = _accepted_coverage(
        accepted_units_path,
        accepted_evidence_path,
        source_sha256=source_sha256,
    )
    if len(covered) != expected_prior_exact_pcs:
        raise MprojCacheError("MPROJ_FP_FREEZE: accepted exact-PC baseline differs")

    executable_candidates: list[MprojVerificationUnit] = []
    candidate_units = 0
    future_units = 0
    all_unit_ids: list[str] = []
    seen_unit_ids: set[str] = set()
    future_pcs: set[InstructionKey] = set()
    unsupported_pcs: set[InstructionKey] = set()
    rejection_counts: Counter[str] = Counter()
    family_counts: Counter[str] = Counter()
    for record in read_jsonl(units_path):
        unit = MprojVerificationUnit.from_record(record)
        unit.validate_identity()
        require_mproj_source_boundary((unit,), source_sha256=source_sha256)
        if unit.unit_id in seen_unit_ids:
            raise MprojCacheError("MPROJ_FP_FREEZE: source manifest has a duplicate")
        seen_unit_ids.add(unit.unit_id)
        all_unit_ids.append(unit.unit_id)
        source_effects = tuple(
            effect
            for effect in unit.normalized_effects
            if effect.get("side") == "arm32_source"
        )
        has_v_opcode = any(
            str(effect.get("mnemonic", "")).lower().startswith("v")
            for effect in source_effects
        )
        opcodes = mproj_fp_unit_source_opcodes(unit.normalized_effects)
        marginal = _source_keys(unit) - covered
        if opcodes is None:
            if has_v_opcode and marginal:
                rejection_counts["unsupported_vfp_neon_opcode"] += 1
                unsupported_pcs.update(marginal)
            continue
        if not opcodes:
            rejection_counts["no_vfp_neon_opcode"] += 1
            continue
        if not marginal:
            rejection_counts["already_covered"] += 1
            continue
        candidate_units += 1
        if mproj_unit_has_future_exit(unit):
            rejection_counts["future_exit"] += 1
            future_units += 1
            future_pcs.update(marginal)
            continue
        executable_candidates.append(unit)
        family_counts.update({opcode.family for opcode in opcodes})

    if candidate_units != expected_candidate_units:
        raise MprojCacheError("MPROJ_FP_FREEZE: candidate-unit gate differs")
    frontier_pcs = set().union(
        *(_source_keys(unit) - covered for unit in executable_candidates)
    )
    if len(frontier_pcs) != expected_marginal_exact_pcs:
        raise MprojCacheError("MPROJ_FP_FREEZE: exact marginal-PC gate differs")
    if len(future_pcs) != expected_future_residual_pcs:
        raise MprojCacheError("MPROJ_FP_FREEZE: Future residual gate differs")
    if unsupported_pcs:
        raise MprojCacheError("MPROJ_FP_FREEZE: unsupported V opcode has marginal PCs")

    candidate_plan = prioritize_mproj_verification_units(
        units=executable_candidates,
        covered_source_instructions=covered,
    )
    if int(candidate_plan["cumulative_marginal_unique_pcs"]) != len(frontier_pcs):
        raise MprojCacheError("MPROJ_FP_FREEZE: prioritization lost marginal PCs")
    admission = admit_mproj_fp_semantics_units(
        units=executable_candidates,
        candidate_priority_plan=candidate_plan,
        cache=parse_mproj_cache(cache_path),
    )
    selected_ids = tuple(
        str(item["unit_id"]) for item in admission["selections"]
    )
    by_id = {unit.unit_id: unit for unit in executable_candidates}
    selected = tuple(by_id[unit_id] for unit_id in selected_ids)
    selected_plan = prioritize_mproj_verification_units(
        units=selected,
        covered_source_instructions=covered,
    )
    selected_frontier_pcs = set().union(
        *(_source_keys(unit) - covered for unit in selected)
    ) if selected else set()
    selected_gate = (
        expected_marginal_exact_pcs
        if expected_selected_marginal_exact_pcs is None
        else expected_selected_marginal_exact_pcs
    )
    if (
        int(selected_plan["selected_units"]) != len(selected)
        or int(selected_plan["cumulative_marginal_unique_pcs"])
        != len(selected_frontier_pcs)
        or len(selected_frontier_pcs) != selected_gate
    ):
        raise MprojCacheError("MPROJ_FP_FREEZE: selected priority plan differs")

    required_contracts: dict[str, tuple[str, str, str]] = {}
    for unit in selected:
        contract = (unit.cache_sha256, unit.source_sha256, unit.runtime_sha256)
        for cutpoint in unit.entry_cutpoints:
            if cutpoint.entry_anchor_id is None:
                continue
            prior = required_contracts.setdefault(cutpoint.entry_anchor_id, contract)
            if prior != contract:
                raise MprojCacheError("MPROJ_FP_FREEZE: anchor contracts conflict")
    anchors: dict[str, MprojBlockAnchor] = {}
    for record in read_jsonl(anchors_path):
        anchor = MprojBlockAnchor.from_record(record)
        if anchor.anchor_id not in required_contracts:
            continue
        if anchor.anchor_id in anchors:
            raise MprojCacheError("MPROJ_FP_FREEZE: duplicate required anchor")
        anchors[anchor.anchor_id] = anchor
    if set(anchors) != set(required_contracts):
        raise MprojCacheError("MPROJ_FP_FREEZE: required anchor closure is incomplete")
    for anchor_id, contract in required_contracts.items():
        anchor = anchors[anchor_id]
        if (
            anchor.cache_sha256,
            anchor.source_sha256,
            anchor.runtime_sha256,
        ) != contract:
            raise MprojCacheError("MPROJ_FP_FREEZE: anchor boundary differs")

    ordered_units = tuple(
        sorted(
            selected,
            key=lambda unit: (
                unit.owner_fragment_index,
                unit.cache_start,
                unit.cache_end,
                unit.unit_id,
            ),
        )
    )
    ordered_anchors = tuple(anchors[key] for key in sorted(anchors))
    raw_pcs = set().union(*(_source_keys(unit) for unit in ordered_units))
    output.parent.mkdir(parents=True, exist_ok=True)
    temporary = Path(
        tempfile.mkdtemp(prefix=f".{output.name}.", dir=output.parent)
    )
    try:
        units_output = temporary / "units.jsonl.gz"
        anchors_output = temporary / "anchors.jsonl.gz"
        write_gzip_jsonl(
            units_output,
            (unit.as_record() for unit in ordered_units),
        )
        write_gzip_jsonl(
            anchors_output,
            (anchor.as_record() for anchor in ordered_anchors),
        )
        write_json(temporary / "candidate-priority-plan.json", candidate_plan)
        write_json(temporary / "admission-plan.json", admission)
        write_json(temporary / "priority-plan.json", selected_plan)
        body = {
            "schema_version": 1,
            "status": "passed",
            "fp_semantics_version": MPROJ_FP_SEMANTICS_VERSION,
            "source_manifest_units": len(all_unit_ids),
            "source_manifest_unit_ids_digest": stable_digest(sorted(all_unit_ids)),
            "accepted_units": accepted_units,
            "prior_exact_pcs": len(covered),
            "candidate_units": candidate_units,
            "future_candidate_units": future_units,
            "executable_candidate_units": len(executable_candidates),
            "selected_units": len(ordered_units),
            "raw_exact_pcs": len(raw_pcs),
            "candidate_marginal_exact_pcs": len(frontier_pcs),
            "marginal_exact_pcs": len(selected_frontier_pcs),
            "future_residual_exact_pcs": len(future_pcs),
            "unsupported_residual_exact_pcs": len(unsupported_pcs),
            "required_anchors": len(ordered_anchors),
            "fp_family_unit_counts": dict(sorted(family_counts.items())),
            "rejection_counts": dict(sorted(rejection_counts.items())),
            "units_sha256": sha256_file(units_output),
            "anchors_sha256": sha256_file(anchors_output),
            "priority_plan_sha256": sha256_file(
                temporary / "priority-plan.json"
            ),
            "admission_plan_sha256": sha256_file(
                temporary / "admission-plan.json"
            ),
        }
        report = {**body, "cohort_id": stable_digest(body)}
        write_json(temporary / "freeze-report.json", report)
        os.replace(temporary, output)
        return report
    except BaseException:
        shutil.rmtree(temporary, ignore_errors=True)
        raise


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("units", type=Path)
    parser.add_argument("anchors", type=Path)
    parser.add_argument("accepted_units", type=Path)
    parser.add_argument("accepted_evidence", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--expected-prior-exact-pcs", type=int, required=True)
    parser.add_argument("--expected-candidate-units", type=int, required=True)
    parser.add_argument("--expected-marginal-exact-pcs", type=int, required=True)
    parser.add_argument("--expected-selected-marginal-exact-pcs", type=int)
    parser.add_argument("--expected-future-residual-pcs", type=int, required=True)
    args = parser.parse_args()
    report = freeze_fp_semantics_cohort(
        units_path=args.units,
        cache_path=args.cache,
        anchors_path=args.anchors,
        accepted_units_path=args.accepted_units,
        accepted_evidence_path=args.accepted_evidence,
        output=args.output,
        expected_prior_exact_pcs=args.expected_prior_exact_pcs,
        expected_candidate_units=args.expected_candidate_units,
        expected_marginal_exact_pcs=args.expected_marginal_exact_pcs,
        expected_selected_marginal_exact_pcs=(
            args.expected_selected_marginal_exact_pcs
        ),
        expected_future_residual_pcs=args.expected_future_residual_pcs,
    )
    print(
        f"status={report['status']} candidates={report['candidate_units']} "
        f"selected={report['selected_units']} "
        f"marginal_pcs={report['marginal_exact_pcs']} "
        f"future_residual_pcs={report['future_residual_exact_pcs']} "
        f"unsupported_residual_pcs={report['unsupported_residual_exact_pcs']} "
        f"anchors={report['required_anchors']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

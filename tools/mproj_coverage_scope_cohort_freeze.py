#!/usr/bin/env python3
"""Freeze complete verification units inside one canonical coverage scope."""

from __future__ import annotations

import argparse
import shutil
import tempfile
from collections.abc import Iterable
from pathlib import Path

from armport.io import read_json, read_jsonl, sha256_file, write_gzip_jsonl, write_json
from armport.mproj_block_anchors import MprojBlockAnchor
from armport.mproj_bridge import MprojCacheError
from armport.mproj_coverage_scope import validate_mproj_coverage_scope
from armport.mproj_unit_prioritization import prioritize_mproj_verification_units
from armport.mproj_verification_ir import MprojVerificationUnit, require_mproj_source_boundary


def _related_ids(unit: MprojVerificationUnit) -> set[str]:
    related = set(unit.entry_dependency_unit_ids)
    related.update(
        successor
        for paired in unit.paired_exits
        for successor in paired.successor_unit_ids
    )
    return related


def freeze_scope_cohort(
    *,
    source: Path,
    coverage_scope: Path,
    units_path: Path,
    anchor_paths: Iterable[Path],
    output: Path,
    library: str,
    library_key: str,
    denominator: int,
    expected_input_units: int,
    expected_selected_units: int,
    expected_selected_exact_pcs: int,
    expected_outside_units: int,
    expected_mixed_units: int,
    expected_dependency_rejects: int,
    regenerated_unit_paths: Iterable[Path] = (),
    replacement_owner_fragment_indices: Iterable[int] = (),
    expected_replaced_units: int = 0,
    expected_regenerated_units: int = 0,
) -> dict[str, object]:
    if output.exists() or output.is_symlink():
        raise MprojCacheError("MPROJ_SCOPE_COHORT: output already exists")
    scope = read_json(coverage_scope)
    try:
        eligible = {
            (int(pc), str(isa), int(size))
            for pc, isa, size in scope["eligible_source_instructions"]
        }
    except (KeyError, TypeError, ValueError) as error:
        raise MprojCacheError("MPROJ_SCOPE_COHORT: malformed coverage scope") from error
    baseline_units = tuple(
        MprojVerificationUnit.from_record(record)
        for record in read_jsonl(units_path)
    )
    if len(baseline_units) != expected_input_units:
        raise MprojCacheError("MPROJ_SCOPE_COHORT: input-unit gate differs")
    replacement_owners = frozenset(replacement_owner_fragment_indices)
    if any(owner < 0 for owner in replacement_owners):
        raise MprojCacheError("MPROJ_SCOPE_COHORT: replacement owner is invalid")
    regenerated = tuple(
        MprojVerificationUnit.from_record(record)
        for path in regenerated_unit_paths
        for record in read_jsonl(path)
    )
    regenerated_owners = {unit.owner_fragment_index for unit in regenerated}
    baseline_owners = {unit.owner_fragment_index for unit in baseline_units}
    if bool(regenerated) != bool(replacement_owners):
        raise MprojCacheError("MPROJ_SCOPE_COHORT: replacement inputs are incomplete")
    if regenerated_owners != replacement_owners:
        raise MprojCacheError("MPROJ_SCOPE_COHORT: regenerated owner set differs")
    if replacement_owners - baseline_owners:
        raise MprojCacheError("MPROJ_SCOPE_COHORT: replacement owner is absent")
    replaced_units = tuple(
        unit for unit in baseline_units
        if unit.owner_fragment_index in replacement_owners
    )
    if (
        len(replaced_units) != expected_replaced_units
        or len(regenerated) != expected_regenerated_units
    ):
        raise MprojCacheError("MPROJ_SCOPE_COHORT: replacement unit gate differs")
    units = tuple(
        unit for unit in baseline_units
        if unit.owner_fragment_index not in replacement_owners
    ) + regenerated
    by_id = {unit.unit_id: unit for unit in units}
    if len(by_id) != len(units):
        raise MprojCacheError("MPROJ_SCOPE_COHORT: duplicate unit identity")
    source_sha256 = sha256_file(source)
    require_mproj_source_boundary(units, source_sha256=source_sha256)
    for unit in units:
        unit.validate_identity()
        unknown = _related_ids(unit) - set(by_id)
        if unknown:
            raise MprojCacheError("MPROJ_SCOPE_COHORT: source graph is incomplete")

    inside_ids: set[str] = set()
    outside_units = 0
    mixed_units = 0
    for unit in units:
        keys = {instruction.identity for instruction in unit.source_instructions}
        inside = keys & eligible
        outside = keys - eligible
        if inside and outside:
            mixed_units += 1
        elif outside:
            outside_units += 1
        else:
            inside_ids.add(unit.unit_id)

    selected_ids = set(inside_ids)
    while True:
        rejected = {
            unit_id
            for unit_id in selected_ids
            if _related_ids(by_id[unit_id]) - selected_ids
        }
        if not rejected:
            break
        selected_ids.difference_update(rejected)
    dependency_rejects = len(inside_ids - selected_ids)
    selected = tuple(unit for unit in units if unit.unit_id in selected_ids)
    selected_pcs = {
        instruction.identity
        for unit in selected
        for instruction in unit.source_instructions
    }
    observed = (
        len(selected), len(selected_pcs), outside_units, mixed_units,
        dependency_rejects,
    )
    expected = (
        expected_selected_units, expected_selected_exact_pcs,
        expected_outside_units, expected_mixed_units,
        expected_dependency_rejects,
    )
    if observed != expected:
        raise MprojCacheError("MPROJ_SCOPE_COHORT: declared gates differ")
    validate_mproj_coverage_scope(
        scope,
        units=selected,
        source_sha256=source_sha256,
        library=library,
        library_key=library_key,
        denominator=denominator,
    )

    required_contracts: dict[str, tuple[str, str, str]] = {}
    for unit in selected:
        contract = (unit.cache_sha256, unit.source_sha256, unit.runtime_sha256)
        for cutpoint in unit.entry_cutpoints:
            if cutpoint.entry_anchor_id is None:
                continue
            previous = required_contracts.setdefault(cutpoint.entry_anchor_id, contract)
            if previous != contract:
                raise MprojCacheError("MPROJ_SCOPE_COHORT: anchor contracts conflict")
    anchors: dict[str, MprojBlockAnchor] = {}
    for path in anchor_paths:
        for record in read_jsonl(path):
            anchor = MprojBlockAnchor.from_record(record)
            if anchor.anchor_id not in required_contracts:
                continue
            previous = anchors.setdefault(anchor.anchor_id, anchor)
            if previous != anchor:
                raise MprojCacheError("MPROJ_SCOPE_COHORT: conflicting duplicate anchor")
    if set(anchors) != set(required_contracts):
        raise MprojCacheError("MPROJ_SCOPE_COHORT: required anchor closure is incomplete")
    for anchor_id, contract in required_contracts.items():
        anchor = anchors[anchor_id]
        if (anchor.cache_sha256, anchor.source_sha256, anchor.runtime_sha256) != contract:
            raise MprojCacheError("MPROJ_SCOPE_COHORT: anchor boundary differs")

    priority = prioritize_mproj_verification_units(
        units=selected,
        include_zero_marginal=True,
    )
    if (
        int(priority["selected_units"]) != len(selected)
        or int(priority["cumulative_marginal_unique_pcs"]) != len(selected_pcs)
    ):
        raise MprojCacheError("MPROJ_SCOPE_COHORT: priority plan differs")

    output.parent.mkdir(parents=True, exist_ok=True)
    temporary = Path(tempfile.mkdtemp(prefix=f".{output.name}.", dir=output.parent))
    try:
        write_gzip_jsonl(temporary / "units.jsonl.gz", (unit.as_record() for unit in selected))
        write_gzip_jsonl(
            temporary / "anchors.jsonl.gz",
            (anchors[anchor_id].as_record() for anchor_id in sorted(anchors)),
        )
        write_json(temporary / "priority-plan.json", priority)
        report = {
            "schema_version": 1,
            "status": "passed",
            "input_units": len(baseline_units),
            "replacement_owners": len(replacement_owners),
            "replaced_units": len(replaced_units),
            "regenerated_units": len(regenerated),
            "post_replacement_units": len(units),
            "selected_units": len(selected),
            "selected_exact_pcs": len(selected_pcs),
            "outside_scope_units": outside_units,
            "mixed_scope_units": mixed_units,
            "dependency_rejected_units": dependency_rejects,
            "required_anchors": len(anchors),
        }
        write_json(temporary / "report.json", report)
        temporary.rename(output)
        return report
    except BaseException:
        shutil.rmtree(temporary, ignore_errors=True)
        raise


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("source", type=Path)
    parser.add_argument("coverage_scope", type=Path)
    parser.add_argument("units", type=Path)
    parser.add_argument("--anchors", type=Path, action="append", default=[])
    parser.add_argument("--library", required=True)
    parser.add_argument("--library-key", required=True)
    parser.add_argument("--denominator", type=int, required=True)
    parser.add_argument("--expected-input-units", type=int, required=True)
    parser.add_argument("--expected-selected-units", type=int, required=True)
    parser.add_argument("--expected-selected-exact-pcs", type=int, required=True)
    parser.add_argument("--expected-outside-units", type=int, required=True)
    parser.add_argument("--expected-mixed-units", type=int, required=True)
    parser.add_argument("--expected-dependency-rejects", type=int, required=True)
    parser.add_argument("--regenerated-units", type=Path, action="append", default=[])
    parser.add_argument(
        "--replace-owner", type=int, action="append", default=[],
        help="replace every baseline unit owned by this fragment",
    )
    parser.add_argument("--expected-replaced-units", type=int, default=0)
    parser.add_argument("--expected-regenerated-units", type=int, default=0)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    report = freeze_scope_cohort(
        source=args.source,
        coverage_scope=args.coverage_scope,
        units_path=args.units,
        anchor_paths=args.anchors,
        output=args.output,
        library=args.library,
        library_key=args.library_key,
        denominator=args.denominator,
        expected_input_units=args.expected_input_units,
        expected_selected_units=args.expected_selected_units,
        expected_selected_exact_pcs=args.expected_selected_exact_pcs,
        expected_outside_units=args.expected_outside_units,
        expected_mixed_units=args.expected_mixed_units,
        expected_dependency_rejects=args.expected_dependency_rejects,
        regenerated_unit_paths=args.regenerated_units,
        replacement_owner_fragment_indices=args.replace_owner,
        expected_replaced_units=args.expected_replaced_units,
        expected_regenerated_units=args.expected_regenerated_units,
    )
    print(
        f"selected_units={report['selected_units']} "
        f"selected_exact_pcs={report['selected_exact_pcs']} "
        f"outside_units={report['outside_scope_units']} "
        f"mixed_units={report['mixed_scope_units']} "
        f"dependency_rejects={report['dependency_rejected_units']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

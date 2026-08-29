#!/usr/bin/env python3
"""Build and compare complete unit plans without executing a campaign."""

from __future__ import annotations

import argparse
from pathlib import Path

from armport.io import (
    read_jsonl,
    sha256_file,
    stable_digest,
    write_gzip_jsonl,
    write_json,
    write_jsonl,
)
from armport.mproj_block_anchors import MprojBlockAnchor
from armport.mproj_bridge import parse_mproj_cache
from armport.mproj_differential import MprojDifferentialHarness
from armport.mproj_emulator import MprojUnicornBoundaryRunner
from armport.mproj_runtime_state import MprojRuntimeStateContract
from armport.mproj_unit_campaign import build_mproj_verification_unit_execution_plan
from armport.mproj_unit_result_cache import compare_mproj_unit_result_plans
from armport.mproj_verification_ir import MprojVerificationUnit


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("source", type=Path)
    parser.add_argument("cache", type=Path)
    parser.add_argument("units", type=Path)
    parser.add_argument("anchors", type=Path)
    parser.add_argument("--runtime", type=Path, required=True)
    parser.add_argument("--plans", type=Path, required=True)
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--baseline-plans", type=Path)
    parser.add_argument("--master-seed", type=lambda value: int(value, 0), default=0x4E5334)
    parser.add_argument("--instruction-limit", type=int, default=10_000)
    args = parser.parse_args()
    if args.instruction_limit <= 0:
        parser.error("--instruction-limit must be positive")

    runner = MprojUnicornBoundaryRunner(
        cache=parse_mproj_cache(args.cache),
        source_path=args.source,
        runtime_sha256=sha256_file(args.runtime),
    )
    contract_id = MprojDifferentialHarness(
        MprojRuntimeStateContract(runner.dispatcher)
    ).contract_id
    units = tuple(
        MprojVerificationUnit.from_record(record) for record in read_jsonl(args.units)
    )
    required_anchor_ids = {
        cutpoint.entry_anchor_id
        for unit in units
        for cutpoint in unit.entry_cutpoints
        if cutpoint.entry_anchor_id is not None
    }
    anchors = {
        anchor.anchor_id: anchor
        for anchor in (
            MprojBlockAnchor.from_record(record) for record in read_jsonl(args.anchors)
        )
        if anchor.anchor_id in required_anchor_ids
    }
    records = []
    for unit in units:
        anchor_ids = {
            cutpoint.entry_anchor_id
            for cutpoint in unit.entry_cutpoints
            if cutpoint.entry_anchor_id is not None
        }
        if len(anchor_ids) > 1 or anchor_ids - set(anchors):
            raise ValueError("MPROJ_UNIT_CACHE_PLAN: entry anchor differs")
        anchor = anchors[next(iter(anchor_ids))] if anchor_ids else None
        plan = build_mproj_verification_unit_execution_plan(
            runner=runner,
            unit=unit,
            anchor=anchor,
            differential_contract_id=contract_id,
            master_seed=args.master_seed,
            instruction_limit=args.instruction_limit,
            artifact_mode="identity",
        )
        records.append(
            {
                "unit_id": unit.unit_id,
                "plan_id": plan["plan_id"],
                "source_guest_pcs": [
                    hex(instruction.guest_pc) for instruction in unit.source_instructions
                ],
            }
        )
    if args.plans.suffix == ".gz":
        write_gzip_jsonl(args.plans, records)
    else:
        write_jsonl(args.plans, records)
    comparison = (
        compare_mproj_unit_result_plans(
            current=records,
            baseline=read_jsonl(args.baseline_plans),
        )
        if args.baseline_plans is not None
        else {
            "current_units": len(records),
            "baseline_units": 0,
            "unchanged_units": 0,
            "changed_units": 0,
            "added_units": len(records),
            "removed_units": 0,
            "prospective_hit_exact_pcs": 0,
            "prospective_miss_exact_pcs": len(
                {
                    instruction.guest_pc
                    for unit in units
                    for instruction in unit.source_instructions
                }
            ),
            "removed_exact_pcs": 0,
        }
    )
    body = {
        "schema_version": 1,
        "status": "complete",
        "plans_file_identity": sha256_file(args.plans),
        **comparison,
    }
    write_json(args.report, {**body, "report_id": stable_digest(body)})
    print(
        "unit plans: "
        f"{comparison['unchanged_units']} unchanged, "
        f"{comparison['changed_units']} changed, "
        f"{comparison['added_units']} added, "
        f"{comparison['removed_units']} removed; "
        f"{comparison['prospective_miss_exact_pcs']} prospective miss PCs"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

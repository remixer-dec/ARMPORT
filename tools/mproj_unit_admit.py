#!/usr/bin/env python3
"""Build an identity-bound predeclared Mproj quality-admission cohort."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from armport.io import read_json, read_jsonl, write_json
from armport.mproj_unit_prioritization import (
    admit_mproj_gpr_load_branch_units,
    admit_mproj_pathwise_fp_transfer_units,
    admit_mproj_pre_helper_units,
    admit_mproj_prefix_load_branch_units,
    admit_mproj_single_fp_transfer_units,
)
from armport.mproj_verification_ir import MprojVerificationUnit


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("units", type=Path)
    parser.add_argument("candidate_priority_plan", type=Path)
    parser.add_argument(
        "--family",
        choices=(
            "single",
            "pathwise",
            "gpr-load-branch",
            "prefix-load-branch",
            "pre-helper",
            "pre-helper-level1",
        ),
        default="single",
    )
    parser.add_argument("--max-source-effects", type=int)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    planner = {
        "single": admit_mproj_single_fp_transfer_units,
        "pathwise": admit_mproj_pathwise_fp_transfer_units,
        "gpr-load-branch": admit_mproj_gpr_load_branch_units,
        "prefix-load-branch": admit_mproj_prefix_load_branch_units,
        "pre-helper": admit_mproj_pre_helper_units,
        "pre-helper-level1": admit_mproj_pre_helper_units,
    }[args.family]
    plan = planner(
        units=(
            MprojVerificationUnit.from_record(record)
            for record in read_jsonl(args.units)
        ),
        candidate_priority_plan=read_json(args.candidate_priority_plan),
        **({"level1": True} if args.family == "pre-helper-level1" else {}),
        **(
            {"max_source_effects": args.max_source_effects}
            if args.max_source_effects is not None
            and args.family
            not in {
                "gpr-load-branch", "prefix-load-branch", "pre-helper",
                "pre-helper-level1",
            }
            else {}
        ),
    )
    write_json(args.output, plan)
    print(json.dumps({key: plan[key] for key in (
        "priority_plan_id", "candidate_units", "selected_units",
        "selected_unit_ids_digest",
    )}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

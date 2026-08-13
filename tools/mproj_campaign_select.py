#!/usr/bin/env python3
"""Emit an identity-bound marginal unique-source-mass selection manifest."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from armport.io import read_json, read_jsonl, sha256_file, write_json
from armport.mproj_bridge import parse_mproj_cache
from armport.mproj_selection import select_mproj_campaign_records


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("source", type=Path)
    parser.add_argument("cache", type=Path)
    parser.add_argument("graph_report", type=Path)
    parser.add_argument("graph_records", type=Path)
    parser.add_argument("closure_report", type=Path)
    parser.add_argument("closure_records", type=Path)
    parser.add_argument("packets", type=Path)
    parser.add_argument("--runtime-sha256", required=True)
    parser.add_argument("--projection-manifest-id", required=True)
    parser.add_argument("--fault-scenario-suite-id", required=True)
    parser.add_argument("--prior-promotions", type=Path)
    parser.add_argument("--exclude-record-index", type=int, action="append")
    parser.add_argument("--fault-free-only", action="store_true")
    parser.add_argument(
        "--stratum",
        default="ordinary_eligible",
        help=(
            "exact runtime-boundary stratum; join compatible components with '+', "
            "for example runtime_ras+validated_future_entry"
        ),
    )
    limits = parser.add_mutually_exclusive_group(required=True)
    limits.add_argument("--fragment-count", type=int)
    limits.add_argument("--unique-instruction-budget", type=int)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    manifest = select_mproj_campaign_records(
        cache=parse_mproj_cache(args.cache),
        source_path=args.source,
        graph_report=read_json(args.graph_report),
        graph_records=read_jsonl(args.graph_records),
        closure_report=read_json(args.closure_report),
        closure_records=read_jsonl(args.closure_records),
        packets=read_jsonl(args.packets),
        packet_corpus_sha256=sha256_file(args.packets),
        runtime_sha256=args.runtime_sha256,
        projection_manifest_id=args.projection_manifest_id,
        fault_scenario_suite_id=args.fault_scenario_suite_id,
        prior_promotions=(
            read_jsonl(args.prior_promotions) if args.prior_promotions else ()
        ),
        excluded_record_indices=args.exclude_record_index or (),
        fault_free_only=args.fault_free_only,
        requested_fragment_count=args.fragment_count,
        requested_unique_instruction_budget=args.unique_instruction_budget,
        selection_stratum=args.stratum,
    )
    write_json(args.output, manifest)
    print(
        json.dumps(
            {
                "selection_manifest_id": manifest["selection_manifest_id"],
                "selected_fragment_records": manifest["selected_fragment_records"],
                "cumulative_marginal_instructions": manifest[
                    "cumulative_marginal_instructions"
                ],
                "selection_stratum": manifest["selection_stratum"],
                "strata_report_id": manifest["stratum_report"][
                    "strata_report_id"
                ],
            },
            sort_keys=True,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

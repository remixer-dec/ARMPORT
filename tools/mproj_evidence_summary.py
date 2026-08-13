#!/usr/bin/env python3
"""Publish cumulative paired-library Mproj E2/E3 evidence and exact gaps."""

from __future__ import annotations

import argparse
from collections import Counter
from pathlib import Path
from typing import Any

from armport.io import read_json, read_jsonl, stable_digest, write_json
from armport.mproj_bridge import MprojCacheError
from armport.mproj_campaign import _campaign_eligibility


def _validate_identity(record: dict[str, Any], field: str) -> None:
    body = {key: value for key, value in record.items() if key != field}
    if record.get(field) != stable_digest(body):
        raise MprojCacheError(f"MPROJ_EVIDENCE_SUMMARY: invalid {field}")


def _library_summary(values: list[str]) -> dict[str, Any]:
    (
        name,
        coverage_path,
        closure_report_path,
        closure_records_path,
        campaign_report_path,
        promotion_records_path,
        frequency_records_path,
    ) = values
    coverage = read_json(Path(coverage_path))
    closure = read_json(Path(closure_report_path))
    campaign = read_json(Path(campaign_report_path))
    _validate_identity(coverage, "coverage_id")
    _validate_identity(closure, "closure_id")
    _validate_identity(campaign, "report_id")
    decisions = tuple(read_jsonl(Path(closure_records_path)))
    promotions = tuple(read_jsonl(Path(promotion_records_path)))
    frequencies = tuple(read_jsonl(Path(frequency_records_path)))
    for item in decisions:
        _validate_identity(item, "decision_id")
    for item in promotions:
        _validate_identity(item, "promotion_id")
    mass = {
        (str(item["record_kind"]), int(item["record_index"])): int(
            item.get("static_source_instruction_mass", 0)
        )
        for item in frequencies
    }
    promotion_by_record = {
        (str(item["record_kind"]), int(item["record_index"])): item
        for item in promotions
    }
    if len(promotion_by_record) != len(promotions):
        raise MprojCacheError("MPROJ_EVIDENCE_SUMMARY: duplicate promotion")
    reason_counts: Counter[str] = Counter()
    reason_static_candidate_mass: Counter[str] = Counter()
    binding_records: Counter[int] = Counter()
    e3_binding_records: Counter[int] = Counter()
    unresolved = []
    for decision in decisions:
        if decision["record_kind"] != "fragment":
            continue
        index = int(decision["record_index"])
        binding = int(decision["key"]["bindings_index"])
        binding_records[binding] += 1
        promotion = promotion_by_record.get(("fragment", index))
        if promotion is not None:
            reason = str(promotion["reason_code"])
            if promotion["promoted"]:
                e3_binding_records[binding] += 1
        else:
            eligible, eligibility_reason = _campaign_eligibility(decision)
            reason = (
                "MPROJ_E3_CAMPAIGN_NOT_RUN"
                if eligible
                else eligibility_reason
            )
        reason_counts[reason] += 1
        reason_static_candidate_mass[reason] += mass.get(("fragment", index), 0)
        if promotion is None or not promotion["promoted"]:
            unresolved.append(
                {
                    "record_index": index,
                    "record_id": decision["record_id"],
                    "key": decision["key"],
                    "static_candidate_instruction_mass": mass.get(
                        ("fragment", index), 0
                    ),
                    "reason_code": reason,
                }
            )
    unresolved.sort(
        key=lambda item: (
            -item["static_candidate_instruction_mass"],
            item["record_index"],
        )
    )
    cumulative = coverage["certainty_cumulative"]
    denominator = int(coverage["denominator"]["instructions"])
    e2 = int(cumulative["E2_or_stronger_instructions"])
    e3 = int(cumulative["E3_or_stronger_instructions"])
    required_95 = (95 * denominator + 99) // 100
    required_faults = sum(
        len(item.get("required_fault_ids") or []) for item in promotions
    )
    visited_faults = sum(
        len(item.get("visited_fault_ids") or []) for item in promotions
    )
    body = {
        "name": name,
        "source_sha256": coverage["source_sha256"],
        "cache_sha256": coverage["cache_sha256"],
        "runtime_sha256": closure["runtime_sha256"],
        "backend_id": campaign["backend_id"],
        "graph_id": coverage["graph_id"],
        "closure_id": closure["closure_id"],
        "campaign_id": campaign["campaign_id"],
        "coverage_id": coverage["coverage_id"],
        "unique_planned_source_instructions": denominator,
        "e2_or_stronger_instructions": e2,
        "e2_or_stronger_percent": round(e2 * 100 / denominator, 6),
        "e3_or_stronger_instructions": e3,
        "e3_or_stronger_percent": round(e3 * 100 / denominator, 6),
        "e3_gap_to_95_instructions": max(0, required_95 - e3),
        "e3_gap_to_100_instructions": denominator - e3,
        "normalized_records": int(closure["records"]),
        "e2_records": int(closure["e2_records"]),
        "lower_tier_e2_records": int(closure["lower_tier_records"]),
        "selected_e3_fragment_records": int(
            campaign["selected_fragment_records"]
        ),
        "promoted_e3_fragment_records": int(campaign["e3_fragment_records"]),
        "fault_outcomes": {
            "required_in_selected_records": required_faults,
            "visited_by_passing_cases": visited_faults,
            "unvisited": required_faults - visited_faults,
        },
        "e3_record_reason_counts": dict(sorted(reason_counts.items())),
        # These are exact sums of per-record candidate mass.  Source spans may
        # overlap between records, so they are deliberately not described as
        # unique instruction coverage; the unique remaining mass is the
        # coverage denominator minus E3 above.
        "e3_record_reason_static_candidate_instruction_mass": dict(
            sorted(reason_static_candidate_mass.items())
        ),
        "binding_prevalence": {
            "fragment_records_by_binding": {
                str(key): value for key, value in sorted(binding_records.items())
            },
            "e3_fragment_records_by_binding": {
                str(key): value for key, value in sorted(e3_binding_records.items())
            },
        },
        "highest_mass_unresolved_records": unresolved[:25],
    }
    return {**body, "library_summary_id": stable_digest(body)}


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--library",
        nargs=7,
        action="append",
        required=True,
        metavar=(
            "NAME",
            "COVERAGE",
            "CLOSURE_REPORT",
            "CLOSURE_RECORDS",
            "CAMPAIGN_REPORT",
            "PROMOTIONS",
            "FREQUENCIES",
        ),
    )
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    libraries = [_library_summary(value) for value in args.library]
    denominator = sum(item["unique_planned_source_instructions"] for item in libraries)
    e2 = sum(item["e2_or_stronger_instructions"] for item in libraries)
    e3 = sum(item["e3_or_stronger_instructions"] for item in libraries)
    body = {
        "schema_version": 1,
        "measurement": "mproj_cumulative_unique_source_instruction_evidence",
        "libraries": libraries,
        "combined": {
            "unique_planned_source_instructions": denominator,
            "e2_or_stronger_instructions": e2,
            "e2_or_stronger_percent": round(e2 * 100 / denominator, 6),
            "e3_or_stronger_instructions": e3,
            "e3_or_stronger_percent": round(e3 * 100 / denominator, 6),
            "e3_gap_to_95_instructions": max(
                0, (95 * denominator + 99) // 100 - e3
            ),
            "e3_gap_to_100_instructions": denominator - e3,
        },
        "policy": {
            "unique_source_instruction_denominator": True,
            "overlapping_candidates_count_once_at_strongest_tier": True,
            "all_required_generated_recipes_must_pass": True,
            "all_static_path_and_exit_ids_must_be_visited": True,
            "all_decoded_fault_outcome_ids_must_be_visited": True,
            "negative_mutations_required_per_promoted_stratum": True,
            "parsed_or_attributed_only_evidence_promoted": False,
            "unvisited_or_runtime_private_paths_promoted": False,
            "android_or_device_evidence_claimed": False,
        },
    }
    write_json(args.output, {**body, "measurement_id": stable_digest(body)})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

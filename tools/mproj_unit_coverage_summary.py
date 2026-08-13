#!/usr/bin/env python3
"""Publish exact same-identity E3 coverage for verification-unit campaigns."""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any

from armport.io import read_json, stable_digest, write_json
from armport.mproj_bridge import MprojCacheError


def _validated(path: Path, identity_field: str) -> dict[str, Any]:
    record = read_json(path)
    body = {key: value for key, value in record.items() if key != identity_field}
    if record.get(identity_field) != stable_digest(body):
        raise MprojCacheError(
            f"MPROJ_UNIT_COVERAGE_SUMMARY: invalid {identity_field} in {path}"
        )
    return record


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--library",
        nargs=3,
        action="append",
        required=True,
        metavar=("NAME", "COVERAGE", "CAMPAIGN"),
    )
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    libraries = []
    for name, coverage_path, campaign_path in args.library:
        coverage = _validated(Path(coverage_path), "coverage_id")
        campaign = _validated(Path(campaign_path), "report_id")
        units = coverage["verification_units"]
        if (
            coverage.get("source_sha256") != campaign.get("source_sha256")
            or coverage.get("cache_sha256") != campaign.get("cache_sha256")
            or coverage.get("verification_unit_manifest_id")
            != campaign.get("unit_manifest_id")
            or units.get("defined") != campaign.get("units")
            or units.get("promoted") != campaign.get("promoted_units")
        ):
            raise MprojCacheError(
                f"MPROJ_UNIT_COVERAGE_SUMMARY: {name} campaign and coverage differ"
            )
        denominator = int(coverage["denominator"]["instructions"])
        exact = int(
            coverage["certainty_cumulative"]["E3_or_stronger_instructions"]
        )
        body = {
            "name": name,
            "source_sha256": coverage["source_sha256"],
            "cache_sha256": coverage["cache_sha256"],
            "runtime_sha256": campaign["runtime_sha256"],
            "backend_id": campaign["backend_id"],
            "differential_contract_id": campaign["differential_contract_id"],
            "campaign_id": campaign["campaign_id"],
            "coverage_id": coverage["coverage_id"],
            "unit_manifest_id": campaign["unit_manifest_id"],
            "units": int(campaign["units"]),
            "promoted_units": int(campaign["promoted_units"]),
            "execution_errors": int(campaign["execution_errors"]),
            "promotion_reason_counts": campaign["promotion_reason_counts"],
            "unique_source_instructions": denominator,
            "exact_e3_source_instructions": exact,
            "exact_e3_percent": round(exact * 100 / denominator, 6),
        }
        libraries.append({**body, "library_summary_id": stable_digest(body)})

    denominator = sum(item["unique_source_instructions"] for item in libraries)
    exact = sum(item["exact_e3_source_instructions"] for item in libraries)
    backend_components = sorted({item["backend_id"] for item in libraries})
    body = {
        "schema_version": 1,
        "measurement": "same_identity_exact_verification_unit_e3_source_pc_union",
        "libraries": libraries,
        "combined": {
            "unique_source_instructions": denominator,
            "exact_e3_source_instructions": exact,
            "exact_e3_percent": round(exact * 100 / denominator, 6),
            "gap_to_50_percent": max(0, (denominator + 1) // 2 - exact),
            "gap_to_95_percent": max(0, (95 * denominator + 99) // 100 - exact),
        },
        "backend_ids_digest": stable_digest(backend_components),
        "policy": {
            "all_libraries_fully_rerun_under_current_components": True,
            "old_backend_evidence_mixed": False,
            "exact_source_instruction_union": True,
            "overlapping_units_count_once": True,
            "complete_obligations_and_negative_mutations_required": True,
            "e4_or_device_coverage_claimed": False,
        },
    }
    write_json(args.output, {**body, "summary_id": stable_digest(body)})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

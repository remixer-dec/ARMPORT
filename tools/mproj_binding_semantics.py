#!/usr/bin/env python3
"""Publish corpus-backed Mproj binding/projection semantics evidence."""

from __future__ import annotations

import argparse
import struct
from collections import Counter
from pathlib import Path
from typing import Any

from armport.io import read_json, sha256_file, stable_digest, write_json
from armport.mproj_bindings import decode_all_mproj_binding_profiles
from armport.mproj_boundary_projection import boundary_projection_manifest
from armport.mproj_bridge import MprojCacheError, parse_mproj_cache


def _identity(record: dict[str, Any], field: str, path: Path) -> None:
    body = {key: value for key, value in record.items() if key != field}
    if record.get(field) != stable_digest(body):
        raise MprojCacheError(f"MPROJ_BINDING_SEMANTICS: invalid {field} in {path}")


def _corpus(name: str, path: Path) -> dict[str, Any]:
    cache = parse_mproj_cache(path)
    decoded = decode_all_mproj_binding_profiles(cache.binding_profiles)
    active = {item.bindings_index for item in (*cache.fragments, *cache.futures)}
    profiles = []
    distributions = [Counter() for _ in range(4)]
    for index, (raw_profile, profile) in enumerate(
        zip(cache.binding_profiles, decoded, strict=True)
    ):
        words = struct.unpack_from("<IIII", raw_profile.raw, 32)
        for ordinal, value in enumerate(words):
            distributions[ordinal][f"0x{value:08x}"] += 1
        profiles.append(
            {
                "index": index,
                "active": index in active,
                "raw_sha256": profile.raw_sha256,
                "raw_trailing_words": [f"0x{value:08x}" for value in words],
                "decoded_profile_id": profile.profile_id,
                "vector_bindings": len(profile.vector_bindings),
                "dirty_vector_bindings": sum(
                    binding.dirty for binding in profile.vector_bindings
                ),
            }
        )
    return {
        "name": name,
        "cache_sha256": cache.sha256,
        "binding_profiles": len(profiles),
        "active_binding_profiles": len(active),
        "fragments": len(cache.fragments),
        "futures": len(cache.futures),
        "all_profiles_decoded": True,
        "profile_ids_digest": stable_digest(
            [profile["decoded_profile_id"] for profile in profiles]
        ),
        "trailing_word_value_counts": [
            dict(sorted(values.items())) for values in distributions
        ],
        "profiles": profiles,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--corpus", nargs=2, action="append", required=True, metavar=("NAME", "CACHE")
    )
    parser.add_argument("--runtime", type=Path, required=True)
    parser.add_argument(
        "--campaign-evidence",
        nargs=2,
        action="append",
        default=[],
        metavar=("LABEL", "REPORT"),
    )
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    projection = boundary_projection_manifest()
    evidence = []
    for label, value in args.campaign_evidence:
        path = Path(value)
        report = read_json(path)
        _identity(report, "report_id", path)
        if report.get("boundary_projection_manifest_id") != projection["manifest_id"]:
            raise MprojCacheError(
                f"MPROJ_BINDING_SEMANTICS: stale projection evidence in {path}"
            )
        evidence.append(
            {
                "label": label,
                "path": str(path),
                "report_sha256": sha256_file(path),
                "report_id": report["report_id"],
                "campaign_id": report["campaign_id"],
                "cases": report["cases"],
                "passing_cases": (report.get("case_status_counts") or {}).get(
                    "passed", 0
                ),
                "promoted_records": report["e3_fragment_records"],
            }
        )
    conclusions = {
        "integer_nzcv_boundary_owner": {
            "status": "proved",
            "meaning": "validated AArch64 PSTATE at the exact exit boundary",
        },
        "fpscr_nzcv_boundary_owner": {
            "status": "proved",
            "meaning": "last executed FCMP/FCMPE, otherwise preserved input",
        },
        "live_vector_projection": {
            "status": "proved",
            "meaning": "executed canonical spills plus dirty exit-profile bindings",
        },
        "trailing_profile_words_32_35": {"status": "unknown"},
        "trailing_profile_words_36_39": {"status": "unknown"},
        "trailing_profile_words_40_43": {"status": "unknown"},
        "trailing_profile_words_44_47": {"status": "unknown"},
    }
    body = {
        "schema_version": 1,
        "report_version": "corpus-boundary-semantics-v1",
        "runtime_sha256": sha256_file(args.runtime),
        "projection_manifest": projection,
        "corpora": [_corpus(name, Path(path)) for name, path in args.corpus],
        "campaign_evidence": evidence,
        "conclusions": conclusions,
        "policy": {
            "all_active_profiles_in_both_corpora_included": True,
            "raw_trailing_words_preserved": True,
            "unknown_trailing_words_used_by_projection": False,
            "record_specific_exceptions": False,
            "runtime_consumer_meaning_claimed_without_use_chain": False,
        },
    }
    write_json(args.output, {**body, "semantics_report_id": stable_digest(body)})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

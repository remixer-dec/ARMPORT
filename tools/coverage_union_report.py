#!/usr/bin/env python3
"""Publish the cross-backend exact-PC coverage scoreboard."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
SOURCE_ROOT = PROJECT_ROOT / "src"
if str(SOURCE_ROOT) not in sys.path:
    sys.path.insert(0, str(SOURCE_ROOT))

from armport.coverage_union import (  # noqa: E402
    coverage_percentage,
    ensure_within_structural_set,
    executable_sections,
    input_identity,
    load_dynarmic_accepted,
    load_mproj_accepted_units,
    load_packets,
    load_structural_exact_pcs,
    load_verified_rules,
    packet_index,
    pairwise_overlaps,
    union_of,
)
from armport.io import read_json, write_json  # noqa: E402
from armport.sr_ledger import load_sr_ledger  # noqa: E402


def _library_report(backends, structural, *, denominator=None):
    union = union_of(backends)
    for name, keys in backends.items():
        ensure_within_structural_set(name, keys, structural)
    return {
        "backends": {
            name: {
                "exact_pcs": len(keys),
                "outside_structural_set": len(keys - structural),
            }
            for name, keys in sorted(backends.items())
        },
        "pairwise_overlaps": pairwise_overlaps(backends),
        "union_exact_pcs": len(union),
        "denominator_exact_pcs": denominator or len(structural),
        "union_percent": coverage_percentage(len(union), denominator or len(structural)),
        "outside_structural_set": len(union - structural),
    }


def main(arguments=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--mbexp-source", type=Path, required=True)
    parser.add_argument("--mbexp-packets", type=Path, required=True)
    parser.add_argument("--mbexp-structural", type=Path, required=True)
    parser.add_argument("--mproj-units", type=Path, required=True)
    parser.add_argument("--dynarmic", type=Path, required=True)
    parser.add_argument("--verified-rules", type=Path, required=True)
    parser.add_argument("--fmod-scope", type=Path, required=True)
    parser.add_argument("--fmod-mproj-units", type=Path, required=True)
    parser.add_argument("--sr-ledger", type=Path, help="optional SR-F1 manifest; acceptance is F AND S")
    parser.add_argument("--sr-mbexp-library", default="libMBExpMobile.so")
    parser.add_argument("--sr-fmod-library", help="include this SR library using an explicit full FMOD structural set")
    parser.add_argument("--fmod-structural", type=Path)
    parser.add_argument("--fmod-source", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(arguments)
    if args.sr_ledger and args.output.exists():
        parser.error("SR scoreboard publication requires a new output path")
    if args.sr_fmod_library and not (args.sr_ledger and args.fmod_structural and args.fmod_source):
        parser.error("SR FMOD requires --sr-ledger, --fmod-structural and --fmod-source")
    if (args.fmod_structural or args.fmod_source) and not args.sr_fmod_library:
        parser.error("explicit FMOD structural/source inputs require --sr-fmod-library")

    mbexp_packets = load_packets(args.mbexp_packets)
    mbexp_sections = executable_sections(args.mbexp_source)
    mbexp_packet_index, _ = packet_index(mbexp_packets, mbexp_sections)
    mbexp_structural = load_structural_exact_pcs(args.mbexp_structural)
    mbexp_backends = {
        "mproj": load_mproj_accepted_units(args.mproj_units),
        "dynarmic_a32": load_dynarmic_accepted(args.dynarmic, mbexp_structural),
        "rules_verified": load_verified_rules(args.verified_rules, mbexp_packet_index),
    }
    sr_columns = {}
    if args.sr_ledger:
        tiers = load_sr_ledger(
            args.sr_ledger, library=args.sr_mbexp_library, structural=mbexp_structural,
            source_sha256=input_identity(args.mbexp_source)["sha256"],
        )
        mbexp_backends["sr_a32"] = tiers["accepted"]
        sr_columns["mbexp"] = {tier: len(tiers[tier]) for tier in ("F", "S", "D", "A")}

    fmod_scope = read_json(args.fmod_scope)
    fmod_denominator = len(fmod_scope.get("eligible_source_instructions", []))
    fmod_mproj = load_mproj_accepted_units(args.fmod_mproj_units)
    # FMOD predates the exact-size structural stream. Its authoritative scope
    # binds the denominator and source identity; accepted exact keys provide
    # the only backend membership set available for this scoreboard.
    fmod_structural = set(fmod_mproj)
    fmod_backends = {"mproj": fmod_mproj}
    if args.sr_fmod_library:
        # The historical FMOD denominator has no instruction sizes. Never
        # silently enlarge it or infer sizes from another backend's evidence.
        fmod_structural = load_structural_exact_pcs(args.fmod_structural)
        fmod_denominator = len(fmod_structural)
        tiers = load_sr_ledger(
            args.sr_ledger, library=args.sr_fmod_library, structural=fmod_structural,
            source_sha256=input_identity(args.fmod_source)["sha256"],
        )
        fmod_backends["sr_a32"] = tiers["accepted"]
        sr_columns["fmod"] = {tier: len(tiers[tier]) for tier in ("F", "S", "D", "A")}

    libraries = {
        "mbexp": _library_report(mbexp_backends, mbexp_structural),
        "fmod": _library_report(
            fmod_backends, fmod_structural, denominator=fmod_denominator
        ),
    }
    for name, tiers in sr_columns.items():
        libraries[name]["sr_a32_tiers"] = tiers
        libraries[name]["sr_acceptance_rule"] = "F_AND_S"
    if args.sr_fmod_library:
        libraries["fmod"]["structural_scope"] = "explicit_exact_pc_stream"
    combined_exact = sum(item["union_exact_pcs"] for item in libraries.values())
    combined_denominator = sum(
        item["denominator_exact_pcs"] for item in libraries.values()
    )
    inputs = {
        key: input_identity(value)
        for key, value in sorted(vars(args).items())
        if key != "output" and isinstance(value, Path)
    }
    report = {
        "schema_version": 1,
        "scope": "cross_backend_union",
        "inputs": inputs,
        "libraries": libraries,
        "combined": {
            "exact_pcs": combined_exact,
            "denominator_exact_pcs": combined_denominator,
            "percent": coverage_percentage(combined_exact, combined_denominator),
            "gap_to_40_percent": max(
                0, (2 * combined_denominator + 4) // 5 - combined_exact
            ),
            "gap_to_50_percent": max(
                0, (combined_denominator + 1) // 2 - combined_exact
            ),
        },
    }
    write_json(args.output, report)
    print(
        f"scope=cross_backend_union mbexp={libraries['mbexp']['union_exact_pcs']}/"
        f"{libraries['mbexp']['denominator_exact_pcs']} combined={combined_exact}/"
        f"{combined_denominator} ({report['combined']['percent']:.6f}%)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

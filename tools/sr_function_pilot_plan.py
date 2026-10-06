#!/usr/bin/env python3
"""Freeze the exact-PC-weighted SR-B3 S-tier pilot before execution."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from armport.io import read_jsonl, stable_digest, write_json, write_jsonl
from armport.sr_curl_deferral import defer_curl_candidates, private_curl_helpers
from armport.sr_verify_fn import (
    admit_s_tier_candidates,
    load_function_candidates,
    pilot_promotion_report,
    select_stratified_pilot,
)


def parser() -> argparse.ArgumentParser:
    value = argparse.ArgumentParser(description=__doc__)
    value.add_argument(
        "--library", action="append", required=True,
        metavar="NAME:PACKETS:EMIT_LIBRARY:S_TIER",
    )
    value.add_argument("--count", type=int, default=300)
    value.add_argument('--defer-curl', action='store_true',
                       help='predeclare named curl owners as deferred, never verified stub successes')
    value.add_argument('--defer-curl-private', action='store_true',
                       help='also defer statically exclusive private curl components; bind packet ownership proof')
    value.add_argument('--min-exact-pc-ratio',type=float,default=0.4,
                       help='minimum statically predeclared exact-PC fraction after admission (default 0.4)')
    value.add_argument("--all-s-tier", action="store_true",
                       help="freeze every statically admitted S-tier function, not a successful execution subset")
    value.add_argument("-o", "--output-dir", type=Path, required=True)
    return value


def library_spec(value: str) -> tuple[str, Path, Path, Path]:
    fields = value.split(":", 3)
    if len(fields) != 4 or not fields[0]:
        raise argparse.ArgumentTypeError("library spec needs NAME:PACKETS:EMIT_LIBRARY:S_TIER")
    return fields[0], *(Path(field) for field in fields[1:])


def main() -> int:
    args = parser().parse_args()
    if args.output_dir.exists() and any(args.output_dir.iterdir()):
        raise SystemExit(f"output namespace is not empty: {args.output_dir}")
    candidates = []
    s_tier_records = []
    packets_by_library = {}
    for raw in args.library:
        name, packets, emit, s_tier = library_spec(raw)
        records = tuple(read_jsonl(packets))
        packets_by_library[name] = records
        candidates.extend(load_function_candidates(
            library=name, packets=packets, emit_library_dir=emit, packet_records=records,
        ))
        s_tier_records.extend(read_jsonl(s_tier))
    cohort = admit_s_tier_candidates(candidates, s_tier_records)
    deferral = None
    if args.defer_curl or args.defer_curl_private:
        helpers = private_curl_helpers(packets_by_library) if args.defer_curl_private else None
        cohort, deferred, deferral = defer_curl_candidates(cohort, private_helpers=helpers)
    pilot = cohort if args.all_s_tier else select_stratified_pilot(cohort, count=args.count)
    promotion = pilot_promotion_report(pilot, cohort)
    if deferral is not None:
        promotion['cohort_policy'] = deferral
    if not 0 < args.min_exact_pc_ratio <= 1 or promotion['exact_pc']['ratio'] < args.min_exact_pc_ratio:
        raise SystemExit('SR_FUNCTION_PLAN: exact-PC admission threshold failed')
    records = [{
        "schema_version": 1,
        "library": item.library,
        "function_id": item.function_id,
        "entry": item.entry,
        "exact_pcs": len(item.exact_pc_values),
        "mapped_pc_copies": item.exact_pcs,
        "basic_blocks": item.basic_blocks,
        "code_size": item.code_size,
        "strata": list(item.strata),
    } for item in pilot]
    summary = {
        "schema_version": 1,
        "decision": "READY",
        "scope": ("all_non_curl" if deferral is not None else "all_s_tier") if args.all_s_tier else "frozen_pilot",
        "cohort": {
            "functions": len(cohort),
            "exact_pcs": len({
                (item.library, pc) for item in cohort for pc in item.exact_pc_values
            }),
            "mapped_pc_copies": sum(item.exact_pcs for item in cohort),
        },
        "pilot": promotion,
        "artifact_identity": stable_digest({"pilot": records, "cohort": promotion}),
    }
    args.output_dir.mkdir(parents=True, exist_ok=True)
    write_jsonl(args.output_dir / "pilot-functions.jsonl", records)
    write_json(args.output_dir / "pilot-summary.json", summary)
    if deferral is not None:
        write_jsonl(args.output_dir/'deferred-functions.jsonl', [dict(
            library=c.library, function_id=c.function_id, entry=c.entry,
            exact_pcs=len(c.exact_pc_values), status='DEFERRED_CURL', promoted=False) for c in deferred])
        print('curl-deferral functions=%d exact_PC=%d original_scope_PC=%d promotion=NONE' % (
            deferral['deferred_functions'],deferral['deferred_exact_pcs'],deferral['original_exact_pcs']))
    exact = promotion["exact_pc"]
    print(
        f"sr-b3-pilot-plan=READY functions={len(pilot)}/{len(cohort)} "
        f"exact_pc={exact['numerator']}/{exact['denominator']} "
        f"ratio={exact['ratio']:.6f}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Validate a complete frozen SR-B3 campaign and optionally publish D-tier."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from armport.errors import InputError
from armport.io import read_jsonl, write_json
from armport.sr_verify_fn import (
    load_function_candidates,
    measure_function_campaign_exact_pc_gate,
    publish_d_tier,
)


def check_run(plan, summary, run: Path, candidates, scope, packet_records=None):
    evidence = list(read_jsonl(run / "pilot-evidence.jsonl"))
    run_summary = json.loads((run / "pilot-summary.json").read_text())
    gate = measure_function_campaign_exact_pc_gate(plan, summary, evidence, run_summary,
                                                   candidates, scope=scope, packet_records=packet_records)
    return evidence, gate


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--plan", type=Path, required=True)
    parser.add_argument("--run", type=Path, required=True)
    parser.add_argument("--replay-run", type=Path,
                        help="independent fresh full-cohort replay; required for publication")
    parser.add_argument("--scope", choices=("frozen_pilot", "all_s_tier", "all_non_curl"), default="frozen_pilot")
    parser.add_argument("--library", action="append", required=True, metavar="NAME:PACKETS:EMIT")
    parser.add_argument("--publish", type=Path,
                        help="new D-tier namespace; never publish a pilot or successful prefix")
    args = parser.parse_args()
    try:
        candidates = {}
        packets_by_library = {}
        for raw in args.library:
            fields = raw.split(":", 2)
            if len(fields) != 3:
                raise InputError("library spec needs NAME:PACKETS:EMIT")
            name, packets, emit = fields
            packet_rows = tuple(read_jsonl(Path(packets)))
            packets_by_library[name] = packet_rows
            for candidate in load_function_candidates(library=name, packets=Path(packets), emit_library_dir=Path(emit), packet_records=packet_rows):
                key = (candidate.library, candidate.function_id)
                if key in candidates:
                    raise InputError("duplicate candidate library")
                candidates[key] = candidate
        plan = list(read_jsonl(args.plan / "pilot-functions.jsonl"))
        summary = json.loads((args.plan / "pilot-summary.json").read_text())
        evidence, gate = check_run(plan, summary, args.run, candidates, args.scope, packets_by_library)
        if args.replay_run:
            if args.replay_run.resolve() == args.run.resolve():
                raise InputError("independent replay namespace is required")
            _, replay_gate = check_run(plan, summary, args.replay_run, candidates, args.scope, packets_by_library)
            if gate != replay_gate:
                raise InputError("fresh replay canonical merge differs")
        if args.publish:
            if args.scope != "all_s_tier" or not args.replay_run:
                raise InputError("D-tier requires complete S-tier execution and independent fresh replay")
            publish_d_tier(evidence, args.publish, exact_pc_gate=gate)
            write_json(args.publish / "campaign-exact-pc-gate.json", gate)
        exact = gate["exact_pc"]
        print(f"sr-b3-campaign-gate=PASS scope={args.scope} functions={gate['functions']} "
              f"exact_pc={exact['numerator']}/{exact['denominator']} vectors={gate['vectors']} "
              f"fresh_replay={'PASS' if args.replay_run else 'NOT_RUN'} publication={'DONE' if args.publish else 'NONE'}")
        return 0
    except (InputError, OSError, ValueError) as failure:
        print(f"sr-b3-campaign-gate=FAIL reason={failure}")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())

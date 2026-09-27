#!/usr/bin/env python3
"""Rank verification units by exact marginal uncovered PCs per minute."""

from __future__ import annotations

import argparse
from pathlib import Path

from armport.io import read_jsonl, write_json
from armport.mproj_bridge import _packet_ranges
from armport.mproj_dispatcher import MprojIsaState
from armport.mproj_unit_prioritization import prioritize_mproj_verification_units
from armport.mproj_verification_ir import (
    MprojSourceInstruction,
    MprojVerificationUnit,
    MprojVerificationUnitEvidence,
    validate_mproj_accepted_verification_unit_evidence,
)


def _progress(phase: str, completed: int, total: int) -> None:
    """Emit one coordinator-readable aggregate event; no remote side effect."""

    percent = 100.0 if total <= 0 else min(100.0, completed * 100.0 / total)
    print(
        f"stage=prioritize.{phase} status=running "
        f"items={completed}/{total} progress={percent:.1f}% "
        f"work={percent:.1f}% work_items={completed}/{total} "
        "cores=1/1 retries=0 cache_hits=0 cache_misses=0 "
        "cache_rejected=0",
        flush=True,
    )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("units", type=Path)
    parser.add_argument("--covered-units", type=Path)
    parser.add_argument("--covered-evidence", type=Path)
    parser.add_argument("--eligible-source", type=Path)
    parser.add_argument("--eligible-packets", type=Path)
    parser.add_argument("--unit-limit", type=int)
    parser.add_argument("--include-zero-marginal", action="store_true")
    parser.add_argument("--state-ms", type=int, default=1000)
    parser.add_argument("--fault-ms", type=int, default=1500)
    parser.add_argument("--nzcv-ms", type=int, default=250)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if (args.covered_units is None) != (args.covered_evidence is None):
        parser.error("--covered-units and --covered-evidence must be paired")
    if (args.eligible_source is None) != (args.eligible_packets is None):
        parser.error("--eligible-source and --eligible-packets must be paired")
    covered: list[MprojSourceInstruction] = []
    if args.covered_units is not None:
        prior = tuple(
            MprojVerificationUnit.from_record(record)
            for record in read_jsonl(args.covered_units)
        )
        evidence = tuple(
            MprojVerificationUnitEvidence.from_record(record)
            for record in read_jsonl(args.covered_evidence)
        )
        promoted = validate_mproj_accepted_verification_unit_evidence(
            units=prior,
            evidence=evidence,
            progress_callback=lambda phase, completed, total: _progress(
                f"covered-{phase}", completed, total
            ),
        )
        for unit in promoted.values():
            covered.extend(unit.source_instructions)
    eligible: list[MprojSourceInstruction] | None = None
    if args.eligible_source is not None:
        packets = tuple(read_jsonl(args.eligible_packets))
        ranges = _packet_ranges(args.eligible_source, list(packets))
        eligible = []
        for packet in packets:
            start, _, _ = ranges[str(packet["function_id"])]
            isa_state = (
                MprojIsaState.THUMB
                if str(packet.get("source_isa", "")).startswith("thumb")
                else MprojIsaState.ARM
            )
            eligible.extend(
                MprojSourceInstruction(
                    start + int(instruction["offset"]),
                    isa_state,
                    int(instruction["size"]),
                )
                for instruction in packet.get("instructions", ())
            )
    plan = prioritize_mproj_verification_units(
        units=(
            MprojVerificationUnit.from_record(record)
            for record in read_jsonl(args.units)
        ),
        covered_source_instructions=covered,
        eligible_source_instructions=eligible,
        estimated_milliseconds_per_obligation={
            "state": args.state_ms,
            "fault": args.fault_ms,
            "nzcv": args.nzcv_ms,
        },
        unit_limit=args.unit_limit,
        include_zero_marginal=args.include_zero_marginal,
        progress_callback=_progress,
    )
    write_json(args.output, plan)
    print(
        f"candidates={plan['candidate_units']} "
        f"selected={plan['selected_units']} "
        f"marginal_pcs={plan['cumulative_marginal_unique_pcs']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

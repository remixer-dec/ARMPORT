#!/usr/bin/env python3
"""Freeze an existing eligible-PC inventory for source-scoped acceptance."""

import argparse
from pathlib import Path

from armport.io import read_jsonl, sha256_file, write_json
from armport.mproj_bridge import _packet_ranges
from armport.mproj_coverage_scope import create_mproj_coverage_scope
from armport.mproj_dispatcher import MprojIsaState
from armport.mproj_verification_ir import MprojSourceInstruction


def _packet_instructions(source: Path, packet_path: Path):
    packets = tuple(read_jsonl(packet_path))
    ranges = _packet_ranges(source, list(packets))
    for packet in packets:
        start, _, _ = ranges[str(packet["function_id"])]
        isa_state = (
            MprojIsaState.THUMB
            if str(packet.get("source_isa", "")).startswith("thumb")
            else MprojIsaState.ARM
        )
        for instruction in packet.get("instructions", ()):
            yield MprojSourceInstruction(
                start + int(instruction["offset"]),
                isa_state,
                int(instruction["size"]),
            ).as_record()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("source", type=Path)
    parser.add_argument("eligible_instructions", type=Path)
    parser.add_argument("--library", required=True)
    parser.add_argument("--library-key", required=True)
    parser.add_argument(
        "--packet-corpus",
        action="store_true",
        help="interpret eligible_instructions as function packets",
    )
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    instructions = (
        _packet_instructions(args.source, args.eligible_instructions)
        if args.packet_corpus
        else read_jsonl(args.eligible_instructions)
    )
    scope = create_mproj_coverage_scope(
        source_sha256=sha256_file(args.source), library=args.library,
        library_key=args.library_key, instructions=instructions,
    )
    if args.output.exists():
        parser.error("output already exists")
    write_json(args.output, scope)
    print(f"eligible_exact_pcs={len(scope['eligible_source_instructions'])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

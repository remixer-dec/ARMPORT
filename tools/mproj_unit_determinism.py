#!/usr/bin/env python3
"""Verify byte-identical replay of verification-unit campaign shards."""

from __future__ import annotations

import argparse
from pathlib import Path

from armport.io import sha256_file, stable_digest, write_json
from armport.mproj_bridge import MprojCacheError


ARTIFACTS = (
    "executions.jsonl.gz",
    "errors.jsonl",
    "witnesses.jsonl",
    "mutation-proofs.jsonl",
    "evidence.jsonl",
    "report.json",
)

MERGED_ARTIFACTS = tuple(
    name for name in ARTIFACTS if name != "executions.jsonl.gz"
)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--pair",
        nargs=3,
        action="append",
        metavar=("LABEL", "FIRST", "REPLAY"),
    )
    parser.add_argument(
        "--merged-pair",
        nargs=3,
        action="append",
        metavar=("LABEL", "FIRST", "REPLAY"),
        help="compare canonical merged campaigns, which omit raw executions",
    )
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    requested_pairs = [
        *((values, ARTIFACTS) for values in (args.pair or ())),
        *((values, MERGED_ARTIFACTS) for values in (args.merged_pair or ())),
    ]
    if not requested_pairs:
        parser.error("at least one --pair or --merged-pair is required")

    pairs = []
    for values, artifact_names in requested_pairs:
        label, first_value, replay_value = values
        first = Path(first_value)
        replay = Path(replay_value)
        artifacts = []
        for name in artifact_names:
            first_path = first / name
            replay_path = replay / name
            if not first_path.is_file() or not replay_path.is_file():
                raise MprojCacheError(
                    f"MPROJ_UNIT_DETERMINISM: {label} lacks {name}"
                )
            first_hash = sha256_file(first_path)
            replay_hash = sha256_file(replay_path)
            if first_hash != replay_hash:
                raise MprojCacheError(
                    f"MPROJ_UNIT_DETERMINISM: {label} differs at {name}"
                )
            artifacts.append({"name": name, "sha256": first_hash})
        body = {
            "label": label,
            "artifacts": artifacts,
            "byte_identical": True,
        }
        pairs.append({**body, "pair_id": stable_digest(body)})

    body = {
        "schema_version": 1,
        "status": "passed",
        "pairs": pairs,
        "all_artifacts_byte_identical": True,
    }
    write_json(args.output, {**body, "determinism_id": stable_digest(body)})
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

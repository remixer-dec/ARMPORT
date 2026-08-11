#!/usr/bin/env python3
"""Verify byte-identical replay of retained Mproj campaign shards."""

from __future__ import annotations

import argparse
from pathlib import Path

from armport.io import sha256_file, stable_digest, write_json
from armport.mproj_bridge import MprojCacheError


ARTIFACTS = (
    "campaign-report.json",
    "cases.jsonl",
    "cases.index.json",
    "observations.jsonl",
    "observations.index.json",
    "results.jsonl",
    "results.index.json",
    "promotions.jsonl",
    "promotions.index.json",
    "artifact-manifest.json",
    "completed-shard.json",
)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--pair",
        nargs=3,
        action="append",
        required=True,
        metavar=("LABEL", "FIRST", "REPLAY"),
    )
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    pairs = []
    for label, first_value, replay_value in args.pair:
        first = Path(first_value)
        replay = Path(replay_value)
        artifacts = []
        for name in ARTIFACTS:
            first_path = first / name
            replay_path = replay / name
            if not first_path.is_file() or not replay_path.is_file():
                raise MprojCacheError(
                    f"MPROJ_CAMPAIGN_DETERMINISM: {label} lacks {name}"
                )
            first_hash = sha256_file(first_path)
            replay_hash = sha256_file(replay_path)
            if first_hash != replay_hash:
                raise MprojCacheError(
                    f"MPROJ_CAMPAIGN_DETERMINISM: {label} differs at {name}"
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

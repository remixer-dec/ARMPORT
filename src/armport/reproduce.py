"""Deterministic final-output replay evidence."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .io import sha256_file


def compare_relinked_outputs(
    *,
    reference: Path,
    replays: list[Path],
    configuration_digest: str,
) -> dict[str, Any]:
    reference_digest = sha256_file(reference)
    replay_digests = [sha256_file(path) for path in replays]
    identical = bool(replay_digests) and all(
        digest == reference_digest for digest in replay_digests
    )
    return {
        "schema_version": 1,
        "status": "passed" if identical else "failed",
        "configuration_digest": configuration_digest,
        "runs": 1 + len(replays),
        "reference_sha256": reference_digest,
        "replay_sha256": replay_digests,
        "identical_output_sha256": identical,
    }


def reproducibility_failure(report: dict[str, Any]) -> dict[str, Any]:
    return {
        "function_id": None,
        "status": "reproducibility_failed",
        "reason": (
            "relinked output differs despite identical input and configuration"
            if report.get("status") == "failed"
            else "reproducibility was not demonstrated"
        ),
    }

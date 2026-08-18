"""Explicit external-runner contract for a real AArch64 loader check."""

from __future__ import annotations

import json
import shlex
import subprocess
from pathlib import Path
from typing import Any

from .contracts import LOADER_RUNNER_CONTRACT_VERSION
from .errors import InputError
from .io import sha256_file


def run_loader_validation(
    *,
    library: Path,
    expected_exports: list[str],
    runner_command: str | None,
    timeout_seconds: int = 120,
    target_profile: dict[str, Any] | None = None,
    runtime_dependencies: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    if not runner_command:
        return {"schema_version": 1, "status": "not_configured"}
    arguments = shlex.split(runner_command)
    if not arguments:
        raise InputError("loader runner command is empty")
    library_digest = sha256_file(library)
    request = {
        "contract_version": LOADER_RUNNER_CONTRACT_VERSION,
        "task": "load_library",
        "library": str(library),
        "library_sha256": library_digest,
        "architecture": "aarch64",
        "expected_exports": sorted(set(expected_exports)),
        "target_profile": (
            {
                "name": target_profile.get("name"),
                "id": target_profile.get("profile_id"),
                "android_api_level": target_profile.get("android_api_level"),
                "validation_identity": target_profile.get(
                    "device_runtime_validation_identity"
                ),
            }
            if target_profile
            else None
        ),
        "runtime_dependencies": [
            {
                "soname": item.get("soname") or Path(item["path"]).name,
                "path": item["path"],
                "sha256": item["sha256"],
            }
            for item in (runtime_dependencies or [])
        ],
        "response_schema": {
            "status": "ok",
            "loaded": True,
            "resolved_exports": ["every requested export"],
            "constructors": "completed",
        },
    }
    try:
        completed = subprocess.run(
            arguments,
            input=json.dumps(request, separators=(",", ":")),
            text=True,
            capture_output=True,
            check=False,
            timeout=timeout_seconds,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        return _failed(f"loader runner failed: {error}")
    if completed.returncode:
        detail = completed.stderr.strip()[-4000:]
        return _failed(
            f"loader runner exited with {completed.returncode}: {detail}"
        )
    try:
        response = json.loads(completed.stdout)
    except json.JSONDecodeError:
        return _failed("loader runner returned invalid JSON")
    if not isinstance(response, dict) or response.get("status") != "ok":
        return _failed("loader runner did not return status=ok")
    if response.get("loaded") is not True:
        return _failed("loader runner did not confirm loaded=true")
    if response.get("constructors") != "completed":
        return _failed("loader runner did not confirm constructor completion")
    resolved = response.get("resolved_exports")
    if not isinstance(resolved, list) or not all(
        isinstance(item, str) for item in resolved
    ):
        return _failed("loader runner resolved_exports must be a string array")
    expected = set(expected_exports)
    missing = expected - set(resolved)
    if missing:
        return _failed(
            "loader runner did not resolve exports: " + ", ".join(sorted(missing))
        )
    result = {
        "schema_version": 1,
        "status": "passed",
        "loaded": True,
        "constructors": "completed",
        "resolved_exports": sorted(set(resolved)),
    }
    evidence = response.get("evidence")
    evidence_complete = bool(
        isinstance(evidence, dict)
        and evidence.get("executed") is True
        and evidence.get("architecture") == "aarch64"
        and evidence.get("library_sha256") == library_digest
        and isinstance(evidence.get("runtime"), str)
        and evidence["runtime"]
    )
    if target_profile:
        expected_dependencies = {
            str(item.get("soname") or Path(item["path"]).name): str(item["sha256"])
            for item in (runtime_dependencies or [])
        }
        evidence_complete = bool(
            evidence_complete
            and evidence.get("target_profile_id") == target_profile.get("profile_id")
            and evidence.get("dependency_sha256") == expected_dependencies
        )
    result["execution_evidence_complete"] = evidence_complete
    if isinstance(evidence, dict):
        result["evidence"] = evidence
    return result


def loader_failure(report: dict[str, Any]) -> dict[str, Any]:
    return {
        "function_id": None,
        "status": "loader_validation_failed",
        "reason": str(report.get("reason", "loader validation failed")),
    }


def _failed(reason: str) -> dict[str, Any]:
    return {"schema_version": 1, "status": "failed", "reason": reason}

"""Controlled application-integration runner contract."""

from __future__ import annotations

import json
import shlex
import subprocess
from pathlib import Path
from typing import Any

from .contracts import APPLICATION_RUNNER_CONTRACT_VERSION
from .errors import InputError
from .io import read_json, sha256_file


def run_application_integration(
    *,
    library: Path,
    suite_path: Path,
    runner_command: str,
    expected_exports: list[str],
    timeout_seconds: int = 120,
) -> dict[str, Any]:
    application = read_json(suite_path)
    paths = application.get("paths")
    if not isinstance(paths, list) or not paths:
        raise InputError(
            "application suite must contain a non-empty paths array"
        )
    path_ids: set[str] = set()
    exports = set(expected_exports)
    requested_symbols: set[str] = set()
    for ordinal, path in enumerate(paths, 1):
        if not isinstance(path, dict):
            raise InputError(f"application path {ordinal} is not an object")
        path_id = path.get("path_id")
        if not isinstance(path_id, str) or not path_id or path_id in path_ids:
            raise InputError(
                f"application path_id is empty or duplicated: {path_id!r}"
            )
        path_ids.add(path_id)
        steps = path.get("steps")
        if not isinstance(steps, list) or not steps:
            raise InputError(
                f"application path {path_id} must contain non-empty steps"
            )
        for step_ordinal, step in enumerate(steps, 1):
            symbol = step.get("entry_symbol") if isinstance(step, dict) else None
            if not isinstance(symbol, str) or not symbol:
                raise InputError(
                    f"application path {path_id} step {step_ordinal} "
                    "has no entry_symbol"
                )
            if symbol not in exports:
                raise InputError(
                    f"application path {path_id} uses non-exported symbol "
                    f"{symbol}"
                )
            requested_symbols.add(symbol)

    arguments = shlex.split(runner_command)
    if not arguments:
        raise InputError("application runner command is empty")
    library_digest = sha256_file(library)
    request = {
        "contract_version": APPLICATION_RUNNER_CONTRACT_VERSION,
        "task": "run_application",
        "library": str(library),
        "library_sha256": library_digest,
        "architecture": "aarch64",
        "application": application,
        "response_schema": {
            "status": "ok",
            "loaded": True,
            "constructors": "completed",
            "resolved_dependencies": [],
            "executed_paths": [
                {"path_id": "every requested path", "status": "passed"}
            ],
            "first_failing_export": None,
            "logs": [],
            "evidence": {
                "executed": True,
                "architecture": "aarch64",
                "library_sha256": library_digest,
                "runtime": "application runtime identity",
            },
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
        return _failed(f"application runner failed: {error}")
    if completed.returncode:
        detail = completed.stderr.strip()[-4000:]
        return _failed(
            f"application runner exited with {completed.returncode}: {detail}"
        )
    try:
        response = json.loads(completed.stdout)
    except json.JSONDecodeError:
        return _failed("application runner returned invalid JSON")
    if not isinstance(response, dict) or response.get("status") != "ok":
        reason = (
            response.get("reason")
            if isinstance(response, dict)
            and isinstance(response.get("reason"), str)
            else "application runner did not return status=ok"
        )
        return _failed(str(reason))
    if response.get("loaded") is not True:
        return _failed("application runner did not confirm loaded=true")
    if response.get("constructors") != "completed":
        return _failed(
            "application runner did not confirm constructor completion"
        )
    executed = response.get("executed_paths")
    if not isinstance(executed, list) or not all(
        isinstance(item, dict) for item in executed
    ):
        return _failed("application runner executed_paths must be an object array")
    returned_ids = [
        item.get("path_id")
        for item in executed
        if isinstance(item.get("path_id"), str)
    ]
    if len(returned_ids) != len(executed) or set(returned_ids) != path_ids:
        return _failed(
            "application runner did not return every requested path exactly once"
        )
    failed_paths = [
        str(item["path_id"])
        for item in executed
        if item.get("status") != "passed"
    ]
    first_failing = response.get("first_failing_export")
    if failed_paths:
        return _failed(
            "application paths failed: " + ", ".join(failed_paths),
            first_failing_export=first_failing,
            executed_paths=executed,
        )
    if first_failing is not None:
        return _failed(
            "application runner reported a failing export despite passed paths",
            first_failing_export=first_failing,
            executed_paths=executed,
        )
    dependencies = response.get("resolved_dependencies")
    logs = response.get("logs")
    if not isinstance(dependencies, list) or not all(
        isinstance(item, str) for item in dependencies
    ):
        return _failed("resolved_dependencies must be a string array")
    if not isinstance(logs, list) or not all(
        isinstance(item, str) for item in logs
    ):
        return _failed("application logs must be a string array")
    evidence = response.get("evidence")
    evidence_complete = bool(
        isinstance(evidence, dict)
        and evidence.get("executed") is True
        and evidence.get("architecture") == "aarch64"
        and evidence.get("library_sha256") == library_digest
        and isinstance(evidence.get("runtime"), str)
        and evidence["runtime"]
    )
    return {
        "schema_version": 1,
        "status": "passed",
        "application_id": str(
            application.get("application_id", suite_path.stem)
        ),
        "suite": str(suite_path),
        "loaded": True,
        "constructors": "completed",
        "requested_exports": sorted(requested_symbols),
        "resolved_dependencies": sorted(set(dependencies)),
        "executed_paths": executed,
        "first_failing_export": None,
        "logs": logs,
        "execution_evidence_complete": evidence_complete,
        "evidence": evidence if isinstance(evidence, dict) else None,
    }


def application_failure(report: dict[str, Any]) -> dict[str, Any]:
    return {
        "function_id": None,
        "status": "application_integration_failed",
        "reason": str(report.get("reason", "application integration failed")),
    }


def _failed(
    reason: str,
    *,
    first_failing_export: Any = None,
    executed_paths: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "status": "failed",
        "reason": reason,
        "first_failing_export": first_failing_export,
        "executed_paths": executed_paths or [],
        "execution_evidence_complete": False,
    }

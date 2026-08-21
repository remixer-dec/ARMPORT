"""External-runner differential validation for exported-path suites."""

from __future__ import annotations

import json
import shlex
import subprocess
from pathlib import Path
from typing import Any

from .contracts import VALIDATION_RUNNER_CONTRACT_VERSION
from .errors import InputError, ToolchainError
from .io import read_json, sha256_file

MAX_CASE_REPEATS = 10


def run_validation_suite(
    *,
    original_library: Path,
    translated_library: Path,
    suite_path: Path,
    runner_command: str,
    expected_exports: list[str] | None = None,
    timeout_seconds: int = 120,
) -> dict[str, Any]:
    suite = read_json(suite_path)
    cases = suite.get("cases")
    if not isinstance(cases, list) or not cases:
        raise InputError("validation suite must contain a non-empty cases array")
    arguments = shlex.split(runner_command)
    if not arguments:
        raise InputError("validation runner command is empty")

    exports = set(expected_exports or [])
    case_ids: set[str] = set()
    source_digest = sha256_file(original_library)
    target_digest = sha256_file(translated_library)
    results: list[dict[str, Any]] = []
    all_evidence_complete = True
    try:
        for ordinal, case in enumerate(cases):
            if not isinstance(case, dict):
                raise InputError(
                    f"validation case {ordinal + 1} is not an object"
                )
            case_id = str(case.get("case_id", f"case_{ordinal + 1}"))
            if not case_id or case_id in case_ids:
                raise InputError(
                    f"validation case_id is empty or duplicated: {case_id!r}"
                )
            case_ids.add(case_id)
            symbols = _case_symbols(case, case_id=case_id)
            if exports:
                private = sorted(set(symbols) - exports)
                if private:
                    raise InputError(
                        f"validation case {case_id} uses non-exported symbols: "
                        + ", ".join(private)
                    )
            repeat = case.get("repeat", 1)
            if (
                isinstance(repeat, bool)
                or not isinstance(repeat, int)
                or not 1 <= repeat <= MAX_CASE_REPEATS
            ):
                raise InputError(
                    f"validation case {case_id} repeat must be between 1 and "
                    f"{MAX_CASE_REPEATS}"
                )

            source_runs = [
                _invoke_runner(
                    arguments,
                    library=original_library,
                    architecture="armv7",
                    case=case,
                    library_digest=source_digest,
                    timeout_seconds=timeout_seconds,
                )
                for _ in range(repeat)
            ]
            target_runs = [
                _invoke_runner(
                    arguments,
                    library=translated_library,
                    architecture="aarch64",
                    case=case,
                    library_digest=target_digest,
                    timeout_seconds=timeout_seconds,
                )
                for _ in range(repeat)
            ]
            ignored = {
                str(item) for item in case.get("ignored_observations", [])
            }
            source_observations = [
                _filtered_observations(item, ignored) for item in source_runs
            ]
            target_observations = [
                _filtered_observations(item, ignored) for item in target_runs
            ]
            differences: list[str] = []
            for index, observations in enumerate(source_observations[1:], 2):
                differences.extend(
                    _compare_values(
                        source_observations[0],
                        observations,
                        path=f"source_repeat[{index}]",
                    )
                )
            for index, observations in enumerate(target_observations[1:], 2):
                differences.extend(
                    _compare_values(
                        target_observations[0],
                        observations,
                        path=f"target_repeat[{index}]",
                    )
                )
            differences.extend(
                _compare_values(
                    source_observations[0],
                    target_observations[0],
                    path="observations",
                )
            )
            source_evidence = [
                item.get("evidence") for item in source_runs
            ]
            target_evidence = [
                item.get("evidence") for item in target_runs
            ]
            evidence_complete = all(
                _valid_execution_evidence(
                    evidence,
                    architecture="armv7",
                    library_digest=source_digest,
                )
                for evidence in source_evidence
            ) and all(
                _valid_execution_evidence(
                    evidence,
                    architecture="aarch64",
                    library_digest=target_digest,
                )
                for evidence in target_evidence
            )
            all_evidence_complete &= evidence_complete
            results.append(
                {
                    "case_id": case_id,
                    "symbols": symbols,
                    "repeat": repeat,
                    "status": "passed" if not differences else "failed",
                    "differences": differences,
                    "source_observations": source_observations[0],
                    "target_observations": target_observations[0],
                    "repeatable": not any(
                        item.startswith(("source_repeat", "target_repeat"))
                        for item in differences
                    ),
                    "execution_evidence_complete": evidence_complete,
                    "source_evidence": source_evidence,
                    "target_evidence": target_evidence,
                }
            )
    except ToolchainError as error:
        return _failed(str(error), suite_path=suite_path, results=results)

    failed = sum(item["status"] == "failed" for item in results)
    return {
        "schema_version": VALIDATION_RUNNER_CONTRACT_VERSION,
        "status": "passed" if failed == 0 else "failed",
        "suite": str(suite_path),
        "suite_id": str(suite.get("suite_id", suite_path.stem)),
        "cases": len(results),
        "passed": len(results) - failed,
        "failed": failed,
        "execution_evidence_complete": all_evidence_complete,
        "results": results,
    }


def validation_failure(report: dict[str, Any]) -> dict[str, Any]:
    return {
        "function_id": None,
        "status": "behavioral_validation_failed",
        "reason": str(report.get("reason", "behavioral validation failed")),
    }


def _case_symbols(case: dict[str, Any], *, case_id: str) -> list[str]:
    direct = case.get("entry_symbol")
    steps = case.get("steps")
    if direct is not None and steps is not None:
        raise InputError(
            f"validation case {case_id} cannot contain entry_symbol and steps"
        )
    if direct is not None:
        if not isinstance(direct, str) or not direct:
            raise InputError(
                f"validation case {case_id} entry_symbol must be non-empty"
            )
        return [direct]
    if not isinstance(steps, list) or not steps:
        raise InputError(
            f"validation case {case_id} must contain entry_symbol or steps"
        )
    symbols: list[str] = []
    for ordinal, step in enumerate(steps, 1):
        symbol = step.get("entry_symbol") if isinstance(step, dict) else None
        if not isinstance(symbol, str) or not symbol:
            raise InputError(
                f"validation case {case_id} step {ordinal} has no entry_symbol"
            )
        symbols.append(symbol)
    return symbols


def _invoke_runner(
    arguments: list[str],
    *,
    library: Path,
    architecture: str,
    case: dict[str, Any],
    library_digest: str,
    timeout_seconds: int,
) -> dict[str, Any]:
    request = {
        "contract_version": VALIDATION_RUNNER_CONTRACT_VERSION,
        "task": "run_exported_path",
        "library": str(library),
        "library_sha256": library_digest,
        "architecture": architecture,
        "case": case,
        "response_schema": {
            "status": "ok",
            "observations": {
                "return_value": {},
                "buffers": {},
                "global_writes": {},
                "external_calls": [],
            },
            "evidence": {
                "executed": True,
                "architecture": architecture,
                "library_sha256": "requested library hash",
                "runtime": "runner runtime identity",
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
        raise ToolchainError(f"validation runner failed: {error}") from error
    if completed.returncode != 0:
        detail = completed.stderr.strip()[-4000:]
        raise ToolchainError(
            f"validation runner exited with {completed.returncode}: {detail}"
        )
    try:
        response = json.loads(completed.stdout)
    except json.JSONDecodeError as error:
        raise ToolchainError("validation runner returned invalid JSON") from error
    if not isinstance(response, dict) or response.get("status") != "ok":
        reason = (
            response.get("reason")
            if isinstance(response, dict)
            and isinstance(response.get("reason"), str)
            else "validation runner did not return status=ok"
        )
        raise ToolchainError(str(reason))
    if not isinstance(response.get("observations"), dict):
        raise ToolchainError("validation runner observations must be an object")
    return response


def _valid_execution_evidence(
    value: Any, *, architecture: str, library_digest: str
) -> bool:
    return bool(
        isinstance(value, dict)
        and value.get("executed") is True
        and value.get("architecture") == architecture
        and value.get("library_sha256") == library_digest
        and isinstance(value.get("runtime"), str)
        and value["runtime"]
    )


def _filtered_observations(
    response: dict[str, Any], ignored: set[str]
) -> dict[str, Any]:
    observations = dict(response["observations"])
    for key in ignored:
        observations.pop(key, None)
    return observations


def _compare_values(source: Any, target: Any, *, path: str) -> list[str]:
    if type(source) is not type(target):
        return [
            f"{path}: type differs ({type(source).__name__} != "
            f"{type(target).__name__})"
        ]
    if isinstance(source, dict):
        differences: list[str] = []
        source_keys, target_keys = set(source), set(target)
        for key in sorted(source_keys - target_keys):
            differences.append(f"{path}.{key}: missing from target")
        for key in sorted(target_keys - source_keys):
            differences.append(f"{path}.{key}: extra in target")
        for key in sorted(source_keys & target_keys):
            differences.extend(
                _compare_values(source[key], target[key], path=f"{path}.{key}")
            )
        return differences
    if isinstance(source, list):
        if len(source) != len(target):
            return [f"{path}: length differs ({len(source)} != {len(target)})"]
        differences = []
        for index, (source_item, target_item) in enumerate(zip(source, target)):
            differences.extend(
                _compare_values(
                    source_item, target_item, path=f"{path}[{index}]"
                )
            )
        return differences
    return [] if source == target else [f"{path}: {source!r} != {target!r}"]


def _failed(
    reason: str, *, suite_path: Path, results: list[dict[str, Any]]
) -> dict[str, Any]:
    return {
        "schema_version": VALIDATION_RUNNER_CONTRACT_VERSION,
        "status": "failed",
        "suite": str(suite_path),
        "cases": len(results),
        "passed": sum(item["status"] == "passed" for item in results),
        "failed": 1,
        "execution_evidence_complete": False,
        "reason": reason,
        "results": results,
    }

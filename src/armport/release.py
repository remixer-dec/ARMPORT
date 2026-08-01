"""Release provenance and stage timing artifacts."""

from __future__ import annotations

import importlib.metadata
import os
import platform
import shlex
import shutil
import subprocess
import time
from pathlib import Path
from typing import Any, Callable

from . import __version__
from .io import sha256_file, stable_digest

Progress = Callable[[str, dict[str, Any]], None]

CONTRACT_VERSIONS = {
    "application_runner": 1,
    "function_packet": 1,
    "layout_planner": 2,
    "loader_runner": 1,
    "translation": 2,
    "translation_cache": 4,
    "validation_runner": 2,
}


class StageRecorder:
    """Record intervals between the pipeline's ordered stage events."""

    def __init__(self, progress: Progress | None = None):
        self._progress = progress or (lambda _stage, _detail: None)
        self._origin = time.perf_counter_ns()
        self._current: tuple[str, int] | None = None
        self._records: list[dict[str, Any]] = []

    def emit(self, stage: str, detail: dict[str, Any]) -> None:
        now = time.perf_counter_ns()
        self._close(now)
        self._current = (stage, now)
        self._progress(stage, detail)

    def finish(self) -> list[dict[str, Any]]:
        self._close(time.perf_counter_ns())
        return [dict(item) for item in self._records]

    def _close(self, now: int) -> None:
        if self._current is None:
            return
        name, started = self._current
        self._records.append(
            {
                "stage": name,
                "started_ms": _milliseconds(started - self._origin),
                "duration_ms": _milliseconds(now - started),
            }
        )
        self._current = None


def build_run_manifest(
    *,
    input_path: Path,
    input_sha256: str,
    output_path: Path | None,
    configuration_digest: str | None,
    config_path: Path | None,
    config_sha256: str | None,
    config_overrides: list[str],
    provider_identity: dict[str, Any],
    target: str,
    assembler_command: str | None,
    linker_command: str | None,
    runner_commands: dict[str, str | None],
    stage_timings: list[dict[str, Any]],
    status: str,
    release_gates: dict[str, bool],
    artifact_paths: dict[str, Path],
) -> dict[str, Any]:
    """Build a secret-safe, hash-bound record of one pipeline run."""

    artifacts: dict[str, Any] = {}
    for name, path in sorted(artifact_paths.items()):
        if name in {"run_manifest", "state", "summary"} or not path.exists():
            continue
        artifacts[name] = _artifact_identity(path)

    return {
        "schema_version": 1,
        "armport": {
            "version": __version__,
            "contract_versions": CONTRACT_VERSIONS,
        },
        "status": status,
        "input": {
            "path": str(input_path.resolve()),
            "sha256": input_sha256,
        },
        "output": (
            {
                "path": str(output_path.resolve()),
                "sha256": sha256_file(output_path),
            }
            if output_path
            else None
        ),
        "configuration": {
            "profile_path": str(config_path) if config_path else None,
            "profile_sha256": config_sha256,
            "material_cli_overrides": sorted(config_overrides),
            "effective_digest": configuration_digest,
            "provider": dict(provider_identity),
            "target": target,
        },
        "runtime": {
            "python": platform.python_version(),
            "implementation": platform.python_implementation(),
            "platform": platform.platform(),
            "dependencies": {
                name: _distribution_version(name)
                for name in ("capstone", "pyelftools")
            },
        },
        "tools": {
            "assembler": command_identity(assembler_command, fallback_clang=True),
            "linker": command_identity(linker_command, fallback_clang=True),
            "runners": {
                name: command_identity(command, fallback_clang=False)
                if command
                else None
                for name, command in sorted(runner_commands.items())
            },
        },
        "stage_timings": stage_timings,
        "total_duration_ms": (
            round(
                max(
                    (
                        item["started_ms"] + item["duration_ms"]
                        for item in stage_timings
                    ),
                    default=0.0,
                ),
                3,
            )
        ),
        "release_gates": dict(sorted(release_gates.items())),
        "artifacts": artifacts,
    }


def command_identity(
    command: str | None, *, fallback_clang: bool
) -> dict[str, Any] | None:
    arguments: list[str]
    if command:
        try:
            arguments = shlex.split(command)
        except ValueError:
            return {"command_digest": stable_digest(command), "resolved": False}
    elif fallback_clang:
        configured = os.environ.get("ARMPORT_CLANG")
        discovered = configured or shutil.which("clang")
        arguments = [discovered] if discovered else []
    else:
        arguments = []
    if not arguments:
        return None

    executable = _resolve_executable(arguments[0])
    identity: dict[str, Any] = {
        "command_digest": stable_digest(command or arguments[0]),
        "resolved": executable is not None,
    }
    if executable is not None:
        identity["executable"] = str(executable)
        identity["sha256"] = sha256_file(executable)
        version = _command_version([str(executable)])
        if version:
            identity["version"] = version
        companions = _companion_tools(executable)
        if companions:
            identity["companions"] = companions

    referenced_files: dict[Path, dict[str, Any]] = {}
    referenced_directories: dict[Path, dict[str, Any]] = {}
    for argument in arguments[1:]:
        nested = [argument]
        if any(character.isspace() for character in argument):
            try:
                nested.extend(shlex.split(argument))
            except ValueError:
                pass
        for value in nested:
            candidate = Path(value).expanduser()
            if candidate.is_file():
                resolved = candidate.resolve()
                referenced_files[resolved] = {
                    "name": candidate.name,
                    "sha256": sha256_file(resolved),
                }
            elif candidate.is_dir():
                resolved = candidate.resolve()
                referenced_directories[resolved] = {
                    "name": candidate.name,
                    **_artifact_identity(resolved),
                }
    if referenced_files:
        identity["referenced_files"] = [
            referenced_files[path] for path in sorted(referenced_files)
        ]
    if referenced_directories:
        identity["referenced_directories"] = [
            referenced_directories[path]
            for path in sorted(referenced_directories)
        ]
    return identity


def _resolve_executable(value: str) -> Path | None:
    candidate = Path(value).expanduser()
    if candidate.is_file():
        return candidate.resolve()
    discovered = shutil.which(value)
    return Path(discovered).resolve() if discovered else None


def _command_version(arguments: list[str]) -> str | None:
    try:
        completed = subprocess.run(
            [*arguments, "--version"],
            text=True,
            capture_output=True,
            check=False,
            timeout=10,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    output = completed.stdout.strip() or completed.stderr.strip()
    return output.splitlines()[0][:500] if output else None


def _companion_tools(executable: Path) -> list[dict[str, Any]]:
    if "clang" not in executable.name:
        return []
    companions: list[dict[str, Any]] = []
    for name in ("ld.lld", "lld"):
        candidate = executable.parent / name
        if candidate.is_file():
            resolved = candidate.resolve()
            companions.append(
                {
                    "name": name,
                    "path": str(resolved),
                    "sha256": sha256_file(resolved),
                }
            )
    return companions


def _distribution_version(name: str) -> str | None:
    try:
        return importlib.metadata.version(name)
    except importlib.metadata.PackageNotFoundError:
        return None


def _artifact_identity(path: Path) -> dict[str, Any]:
    if path.is_file():
        return {
            "kind": "file",
            "sha256": sha256_file(path),
            "size": path.stat().st_size,
        }
    files = [
        {
            "path": str(item.relative_to(path)),
            "sha256": sha256_file(item),
            "size": item.stat().st_size,
        }
        for item in sorted(path.rglob("*"))
        if item.is_file()
    ]
    return {
        "kind": "directory",
        "files": len(files),
        "sha256": stable_digest(files),
    }


def _milliseconds(nanoseconds: int) -> float:
    return round(nanoseconds / 1_000_000, 3)

"""Release provenance and stage timing artifacts."""

from __future__ import annotations

import hashlib
import importlib.metadata
import os
import platform
import shlex
import shutil
import subprocess
import time
from functools import lru_cache
from pathlib import Path
from typing import Any, Callable

from . import __version__
from .contracts import artifact_contract_versions
from .io import sha256_file, stable_digest

try:
    import resource
except ImportError:  # pragma: no cover - resource is present on supported hosts
    resource = None  # type: ignore[assignment]

Progress = Callable[[str, dict[str, Any]], None]

CONTRACT_VERSIONS = artifact_contract_versions()


def build_runtime_identity() -> dict[str, Any]:
    """Identify the code and decoder environment that creates cached artifacts."""

    source = _package_source_identity()
    body = {
        "schema_version": 1,
        "armport_version": __version__,
        "contract_versions": CONTRACT_VERSIONS,
        "python": {
            "version": platform.python_version(),
            "implementation": platform.python_implementation(),
        },
        "dependencies": {
            name: _distribution_version(name)
            for name in ("capstone", "pyelftools", "unicorn")
        },
        "source": source,
    }
    return {**body, "identity_id": stable_digest(body)}


@lru_cache(maxsize=1)
def _package_source_identity() -> dict[str, Any]:
    root = Path(__file__).resolve().parent
    digest = hashlib.sha256()
    count = 0
    total = 0
    for path in sorted(
        root.rglob("*.py"),
        key=lambda item: item.relative_to(root).as_posix(),
    ):
        relative = path.relative_to(root).as_posix().encode("utf-8")
        content = path.read_bytes()
        digest.update(len(relative).to_bytes(4, "big"))
        digest.update(relative)
        digest.update(len(content).to_bytes(8, "big"))
        digest.update(content)
        count += 1
        total += len(content)
    return {"files": count, "bytes": total, "sha256": digest.hexdigest()}


class StageRecorder:
    """Record intervals between the pipeline's ordered stage events."""

    def __init__(self, progress: Progress | None = None):
        self._progress = progress or (lambda _stage, _detail: None)
        self._origin = time.perf_counter_ns()
        self._current: tuple[str, int, int] | None = None
        self._records: list[dict[str, Any]] = []

    def emit(self, stage: str, detail: dict[str, Any]) -> None:
        now = time.perf_counter_ns()
        self._close(now)
        self._current = (stage, now, _process_cpu_ns())
        self._progress(stage, detail)

    def update(self, stage: str, detail: dict[str, Any]) -> None:
        """Publish progress without restarting the timed stage."""

        self._progress(stage, detail)

    def finish(self) -> list[dict[str, Any]]:
        self._close(time.perf_counter_ns())
        return [dict(item) for item in self._records]

    def _close(self, now: int) -> None:
        if self._current is None:
            return
        name, started, cpu_started = self._current
        self._records.append(
            {
                "stage": name,
                "started_ms": _milliseconds(started - self._origin),
                "duration_ms": _milliseconds(now - started),
                "cpu_duration_ms": _milliseconds(
                    max(_process_cpu_ns() - cpu_started, 0)
                ),
                "process_peak_rss_bytes": _process_peak_rss_bytes(),
            }
        )
        self._current = None


def _process_cpu_ns() -> int:
    if resource is None:
        return time.process_time_ns()
    own = resource.getrusage(resource.RUSAGE_SELF)
    children = resource.getrusage(resource.RUSAGE_CHILDREN)
    return int(
        (
            own.ru_utime
            + own.ru_stime
            + children.ru_utime
            + children.ru_stime
        )
        * 1_000_000_000
    )


def _process_peak_rss_bytes() -> int | None:
    if resource is None:
        return None
    value = int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
    # Linux and the BSDs report KiB; macOS reports bytes.
    return value if platform.system() == "Darwin" else value * 1024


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
    translation_route: list[str],
    target: str,
    assembler_command: str | None,
    linker_command: str | None,
    runner_commands: dict[str, str | None],
    stage_timings: list[dict[str, Any]],
    status: str,
    release_gates: dict[str, bool],
    artifact_paths: dict[str, Path],
    runtime_identity: dict[str, Any],
    target_profile: dict[str, Any] | None = None,
    dependency_resolution: dict[str, Any] | None = None,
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
            "translation_route": list(translation_route),
            "target": target,
            "target_profile": (
                {
                    "name": target_profile.get("name"),
                    "id": target_profile.get("profile_id"),
                    "sha256": target_profile.get("profile_sha256"),
                }
                if target_profile
                else None
            ),
            "dependency_resolution_id": (
                dependency_resolution.get("resolution_id")
                if dependency_resolution
                else None
            ),
        },
        "runtime": {
            "identity": runtime_identity,
            "python": platform.python_version(),
            "implementation": platform.python_implementation(),
            "platform": platform.platform(),
            "dependencies": runtime_identity["dependencies"],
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

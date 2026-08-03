#!/usr/bin/env python3
"""Controlled AArch64 Bionic application runner for lifecycle paths."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

from android_runtime import require_elf, run_steps, sha256


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--linker", type=Path, required=True)
    parser.add_argument("--probe", type=Path, required=True)
    parser.add_argument("--library-path", type=Path, required=True)
    parser.add_argument("--runtime-build", required=True)
    parser.add_argument("--timeout", type=int, default=30)
    arguments = parser.parse_args()

    try:
        request = json.load(sys.stdin)
        if request.get("task") != "run_application":
            raise ValueError("unsupported application task")
        if request.get("architecture") != "aarch64":
            raise ValueError("application request is not AArch64")
        library = Path(str(request.get("library", ""))).resolve()
        linker = arguments.linker.resolve()
        probe = arguments.probe.resolve()
        library_path = arguments.library_path.resolve()
        if sha256(library) != request.get("library_sha256"):
            raise ValueError("application library hash does not match request")
        require_elf(linker, architecture="aarch64", shared=True)
        require_elf(probe, architecture="aarch64", shared=True)
        require_elf(library, architecture="aarch64", shared=True)
        application = request.get("application")
        paths = application.get("paths") if isinstance(application, dict) else None
        if not isinstance(paths, list) or not paths:
            raise ValueError("application has no paths")

        executed: list[dict[str, Any]] = []
        logs: list[str] = []
        first_failing_export: str | None = None
        for path in paths:
            path_id = str(path.get("path_id"))
            steps = path.get("steps")
            observations, native_log = run_steps(
                linker=linker,
                probe=probe,
                library_path=library_path,
                library=library,
                architecture="aarch64",
                steps=steps,
                executor_command=None,
                timeout_seconds=arguments.timeout,
            )
            differences = _expected_differences(steps, observations)
            if differences and first_failing_export is None:
                first_failing_export = differences[0]["entry_symbol"]
            executed.append(
                {
                    "path_id": path_id,
                    "status": "failed" if differences else "passed",
                    "observations": observations,
                    "differences": differences,
                }
            )
            logs.append(
                f"{path_id}: {'failed' if differences else 'passed'}"
                + (f"; {native_log}" if native_log else "")
            )
        dependencies = _needed_libraries(library)
    except (
        OSError,
        ValueError,
        RuntimeError,
        subprocess.TimeoutExpired,
    ) as error:
        print(json.dumps({"status": "error", "reason": str(error)}))
        return 0

    print(
        json.dumps(
            {
                "status": "ok",
                "loaded": True,
                "constructors": "completed",
                "resolved_dependencies": dependencies,
                "executed_paths": executed,
                "first_failing_export": first_failing_export,
                "logs": logs,
                "evidence": {
                    "executed": True,
                    "architecture": "aarch64",
                    "library_sha256": sha256(library),
                    "runtime": "controlled native Android/Bionic application",
                    "runtime_build": arguments.runtime_build,
                    "linker_sha256": sha256(linker),
                    "application_sha256": sha256(probe),
                },
            }
        )
    )
    return 0


def _expected_differences(
    steps: list[dict[str, Any]], observations: dict[str, Any]
) -> list[dict[str, Any]]:
    actual_steps = observations.get("steps")
    if not isinstance(actual_steps, list) or len(actual_steps) != len(steps):
        return [{"entry_symbol": "<sequence>", "reason": "step count differs"}]
    differences: list[dict[str, Any]] = []
    for expected_step, actual_step in zip(steps, actual_steps):
        expected = expected_step.get("expected")
        if expected is None:
            continue
        if not isinstance(expected, dict):
            differences.append(
                {
                    "entry_symbol": str(expected_step.get("entry_symbol")),
                    "reason": "expected observation is not an object",
                }
            )
            continue
        for key, value in expected.items():
            if actual_step.get(key) != value:
                differences.append(
                    {
                        "entry_symbol": str(expected_step.get("entry_symbol")),
                        "field": key,
                        "expected": value,
                        "actual": actual_step.get(key),
                    }
                )
    return differences


def _needed_libraries(library: Path) -> list[str]:
    from elftools.elf.elffile import ELFFile

    with library.open("rb") as handle:
        dynamic = ELFFile(handle).get_section_by_name(".dynamic")
        if dynamic is None:
            return []
        return sorted(
            {
                str(tag.needed)
                for tag in dynamic.iter_tags("DT_NEEDED")
            }
        )


if __name__ == "__main__":
    raise SystemExit(main())

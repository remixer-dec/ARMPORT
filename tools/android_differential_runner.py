#!/usr/bin/env python3
"""Run exported paths in real ARMv7 and AArch64 Bionic processes."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

from android_runtime import case_steps, require_elf, run_steps, sha256


def main() -> int:
    parser = argparse.ArgumentParser()
    for architecture in ("armv7", "aarch64"):
        parser.add_argument(f"--{architecture}-linker", type=Path, required=True)
        parser.add_argument(f"--{architecture}-probe", type=Path, required=True)
        parser.add_argument(
            f"--{architecture}-library-path", type=Path, required=True
        )
        parser.add_argument(f"--{architecture}-executor")
    parser.add_argument("--runtime-build", required=True)
    parser.add_argument("--timeout", type=int, default=30)
    arguments = parser.parse_args()

    try:
        request = json.load(sys.stdin)
        if request.get("task") != "run_exported_path":
            raise ValueError("unsupported validation task")
        architecture = request.get("architecture")
        if architecture not in {"armv7", "aarch64"}:
            raise ValueError("unsupported validation architecture")
        library = Path(str(request.get("library", ""))).resolve()
        if sha256(library) != request.get("library_sha256"):
            raise ValueError("validation library hash does not match request")
        linker = getattr(arguments, f"{architecture}_linker").resolve()
        probe = getattr(arguments, f"{architecture}_probe").resolve()
        library_path = getattr(
            arguments, f"{architecture}_library_path"
        ).resolve()
        require_elf(linker, architecture=architecture, shared=True)
        require_elf(probe, architecture=architecture, shared=True)
        require_elf(library, architecture=architecture, shared=True)
        observations, native_log = run_steps(
            linker=linker,
            probe=probe,
            library_path=library_path,
            library=library,
            architecture=architecture,
            steps=case_steps(request.get("case", {})),
            executor_command=getattr(arguments, f"{architecture}_executor"),
            timeout_seconds=arguments.timeout,
        )
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as error:
        print(json.dumps({"status": "error", "reason": str(error)}))
        return 0

    print(
        json.dumps(
            {
                "status": "ok",
                "observations": observations,
                "evidence": {
                    "executed": True,
                    "architecture": architecture,
                    "library_sha256": sha256(library),
                    "runtime": f"Android Bionic {architecture}",
                    "runtime_build": arguments.runtime_build,
                    "linker_sha256": sha256(linker),
                    "probe_sha256": sha256(probe),
                    "native_log": native_log,
                },
            }
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

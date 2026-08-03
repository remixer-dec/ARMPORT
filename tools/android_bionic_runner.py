#!/usr/bin/env python3
"""Loader-runner adapter backed by a real AArch64 Android Bionic linker."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import struct
import subprocess
import sys
from pathlib import Path
from typing import Any


def _elf_aarch64(path: Path, *, shared: bool) -> None:
    with path.open("rb") as handle:
        header = handle.read(64)
    if (
        len(header) < 20
        or header[:4] != b"\x7fELF"
        or header[4:6] != b"\x02\x01"
        or struct.unpack_from("<H", header, 18)[0] != 183
    ):
        raise ValueError(f"{path} is not an ELF64 AArch64 file")
    elf_type = struct.unpack_from("<H", header, 16)[0]
    if shared and elf_type != 3:
        raise ValueError(f"{path} is not an AArch64 ET_DYN")


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _error(reason: str, **evidence: Any) -> int:
    print(json.dumps({"status": "error", "reason": reason, **evidence}))
    return 0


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
    except json.JSONDecodeError:
        return _error("invalid loader request")
    if request.get("task") != "load_library":
        return _error("unsupported loader task")
    if request.get("architecture") != "aarch64":
        return _error("loader request is not AArch64")
    if platform.machine().lower() not in {"aarch64", "arm64"}:
        return _error("the local Bionic runner requires an AArch64 host")

    library = Path(str(request.get("library", ""))).resolve()
    linker = arguments.linker.resolve()
    probe = arguments.probe.resolve()
    library_path = arguments.library_path.resolve()
    exports = request.get("expected_exports")
    if not isinstance(exports, list) or not all(
        isinstance(item, str) and item for item in exports
    ):
        return _error("expected_exports must be a string array")
    try:
        _elf_aarch64(linker, shared=True)
        _elf_aarch64(probe, shared=True)
        _elf_aarch64(library, shared=True)
    except (OSError, ValueError) as error:
        return _error(str(error))

    environment = dict(os.environ)
    environment["LD_LIBRARY_PATH"] = str(library_path)
    try:
        completed = subprocess.run(
            [str(linker), str(probe), str(library), *exports],
            text=True,
            capture_output=True,
            check=False,
            timeout=arguments.timeout,
            env=environment,
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        return _error(f"native Bionic probe failed: {error}")
    if completed.returncode:
        return _error(
            f"native Bionic probe exited with {completed.returncode}",
            native_stderr=completed.stderr.strip()[-2000:],
        )

    print(
        json.dumps(
            {
                "status": "ok",
                "loaded": True,
                "constructors": "completed",
                "resolved_exports": sorted(set(exports)),
                "evidence": {
                    "executed": True,
                    "architecture": "aarch64",
                    "runtime": "Android Bionic linker64",
                    "runtime_build": arguments.runtime_build,
                    "native_aarch64_probe": True,
                    "linker_sha256": _sha256(linker),
                    "library_sha256": _sha256(library),
                },
            }
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

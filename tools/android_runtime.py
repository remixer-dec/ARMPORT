"""Shared bounded helpers for the Android validation runner scripts."""

from __future__ import annotations

import hashlib
import json
import os
import shlex
import struct
import subprocess
from pathlib import Path
from typing import Any


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def require_elf(path: Path, *, architecture: str, shared: bool) -> None:
    with path.open("rb") as handle:
        header = handle.read(64)
    elf_class = 1 if architecture == "armv7" else 2
    machine = 40 if architecture == "armv7" else 183
    if (
        len(header) < 20
        or header[:4] != b"\x7fELF"
        or header[4] != elf_class
        or header[5] != 1
        or struct.unpack_from("<H", header, 18)[0] != machine
    ):
        raise ValueError(f"{path} is not a {architecture} ELF")
    if shared and struct.unpack_from("<H", header, 16)[0] != 3:
        raise ValueError(f"{path} is not ET_DYN")


def case_steps(case: dict[str, Any]) -> list[dict[str, Any]]:
    if "entry_symbol" in case:
        return [case]
    steps = case.get("steps")
    if not isinstance(steps, list) or not steps:
        raise ValueError("case must contain entry_symbol or steps")
    if not all(isinstance(item, dict) for item in steps):
        raise ValueError("every case step must be an object")
    return steps


def run_steps(
    *,
    linker: Path,
    probe: Path,
    library_path: Path,
    library: Path,
    architecture: str,
    steps: list[dict[str, Any]],
    executor_command: str | None,
    timeout_seconds: int,
) -> tuple[dict[str, Any], str]:
    probe_arguments: list[str] = [
        str(library),
        str(len(steps)),
    ]
    for step in steps:
        symbol = step.get("entry_symbol")
        signature = step.get("signature")
        arguments = step.get("arguments", [])
        if not isinstance(symbol, str) or not symbol or any(
            character in symbol for character in {'"', "\\"}
        ):
            raise ValueError("entry_symbol is not safe for the native probe")
        if signature not in {"i32_i32", "i32_void", "void_i32", "void_void"}:
            raise ValueError(f"unsupported probe signature for {symbol}")
        if not isinstance(arguments, list):
            raise ValueError(f"arguments for {symbol} must be an array")
        scalar_arguments = [_scalar_argument(item) for item in arguments]
        probe_arguments.extend(
            [symbol, signature, str(len(scalar_arguments)), *scalar_arguments]
        )
    executor = shlex.split(executor_command or "")
    command = (
        [*executor, str(probe), *probe_arguments]
        if executor
        else [str(linker), str(probe), *probe_arguments]
    )
    environment = dict(os.environ)
    environment["LD_LIBRARY_PATH"] = str(library_path)
    completed = subprocess.run(
        command,
        text=True,
        capture_output=True,
        check=False,
        timeout=timeout_seconds,
        env=environment,
    )
    if completed.returncode:
        raise RuntimeError(
            f"{architecture} native application exited with "
            f"{completed.returncode}: {completed.stderr.strip()[-2000:]}"
        )
    try:
        observations = json.loads(completed.stdout)
    except json.JSONDecodeError as error:
        raise RuntimeError(
            f"{architecture} native application returned invalid JSON"
        ) from error
    if not isinstance(observations, dict):
        raise RuntimeError("native application observations are not an object")
    return observations, completed.stderr.strip()[-2000:]


def _scalar_argument(value: Any) -> str:
    if isinstance(value, dict):
        if value.get("type") not in {"int32", "uint32"}:
            raise ValueError("only int32 and uint32 probe arguments are supported")
        value = value.get("value")
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("native scalar argument must be an integer")
    if not -(1 << 31) <= value < (1 << 32):
        raise ValueError("native scalar argument is outside 32-bit range")
    return str(value)

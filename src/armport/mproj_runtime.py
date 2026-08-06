"""Pinned Mproj runtime baseline and identity evidence."""

from __future__ import annotations

import hashlib
import os
import platform
import re
import struct
import subprocess
from pathlib import Path
from typing import Any

from .io import sha256_file, stable_digest, write_json
from .mproj_bridge import (
    MprojCacheError,
    _elf_build_id,
    _elf_machine,
    _validate_cache_source_identity,
    _validate_native_binary,
    parse_mproj_cache,
)

MPROJ_RUNTIME_BASELINE_SCHEMA_VERSION = 1
MPROJ_RUNTIME_CONTRACT_VERSION = "pinned-runtime-v1"
DEFAULT_LOG_CONFIG = "dbt::dispatcher=trace,dbt::persist=trace"
ORACLE_STDOUT = b"armport-mproj-baseline\n"


def read_cache_name(path: Path) -> str:
    """Read and validate the single cache filename component."""

    try:
        value = path.read_text(encoding="utf-8").strip()
    except OSError as error:
        raise MprojCacheError(f"MPROJ_CACHE_NAME: {error}") from error
    if (
        not value
        or value in {".", ".."}
        or "/" in value
        or "\\" in value
        or "\0" in value
    ):
        raise MprojCacheError("MPROJ_CACHE_NAME: expected one safe filename component")
    return value


def write_mproj_runtime_oracle(
    path: Path,
    *,
    stdout: bytes = ORACLE_STDOUT,
    exit_code: int = 0,
) -> None:
    """Write a static A32 ELF oracle using only write and exit syscalls."""

    if not stdout or len(stdout) > 255:
        raise ValueError("stdout must contain between 1 and 255 bytes")
    if not 0 <= exit_code <= 255:
        raise ValueError("exit_code must fit an A32 immediate")

    code = b"".join(
        [
            bytes.fromhex("0100a0e3"),
            bytes.fromhex("14108fe2"),
            struct.pack("<I", 0xE3A02000 | len(stdout)),
            bytes.fromhex("0470a0e3"),
            bytes.fromhex("000000ef"),
            struct.pack("<I", 0xE3A00000 | exit_code),
            bytes.fromhex("0170a0e3"),
            bytes.fromhex("000000ef"),
            stdout,
        ]
    )
    header_size = 52
    program_header_size = 32
    code_offset = 0x1000
    image_address = 0x10000
    code_address = image_address + code_offset
    section_names = b"\x00.text\x00.shstrtab\x00"
    section_names_offset = code_offset + len(code)
    section_header_offset = _align(section_names_offset + len(section_names), 4)
    ident = b"\x7fELF" + bytes([1, 1, 1, 0, 0]) + b"\x00" * 7
    header = struct.pack(
        "<16sHHIIIIIHHHHHH",
        ident,
        2,
        40,
        1,
        code_address,
        header_size,
        section_header_offset,
        0x05000200,
        header_size,
        program_header_size,
        1,
        40,
        3,
        2,
    )
    program_header = struct.pack(
        "<IIIIIIII",
        1,
        0,
        image_address,
        image_address,
        code_offset + len(code),
        code_offset + len(code),
        5,
        0x1000,
    )
    section_headers = b"".join(
        [
            b"\x00" * 40,
            struct.pack(
                "<IIIIIIIIII",
                section_names.index(b".text"),
                1,
                0x6,
                code_address,
                code_offset,
                len(code),
                0,
                0,
                4,
                0,
            ),
            struct.pack(
                "<IIIIIIIIII",
                section_names.index(b".shstrtab"),
                3,
                0,
                0,
                section_names_offset,
                len(section_names),
                0,
                0,
                1,
                0,
            ),
        ]
    )
    image = bytearray(section_header_offset + len(section_headers))
    image[:header_size] = header
    image[header_size : header_size + program_header_size] = program_header
    image[code_offset : code_offset + len(code)] = code
    image[section_names_offset : section_names_offset + len(section_names)] = section_names
    image[section_header_offset:] = section_headers
    path.parent.mkdir(parents=True, exist_ok=True)
    if not path.is_file() or path.read_bytes() != image:
        path.write_bytes(image)
    path.chmod(0o755)


def establish_mproj_runtime_baseline(
    *,
    runtime_binary: Path,
    source_path: Path,
    cache_path: Path,
    cache_name_path: Path,
    expected_stdout: bytes,
    expected_exit_code: int = 0,
    producer_execution: dict[str, Any] | None = None,
    kernel_device: Path | None = None,
    kernel_sources: tuple[Path, ...] = (),
    output_path: Path | None = None,
    timeout_seconds: int = 30,
) -> dict[str, Any]:
    """Execute one hash-bound cache scenario and publish functional evidence."""

    runtime = runtime_binary.resolve()
    source = source_path.resolve()
    cache_file = cache_path.resolve()
    cache_name_file = cache_name_path.resolve()
    _validate_native_binary(runtime)
    if platform.machine().lower() not in {"aarch64", "arm64"}:
        raise MprojCacheError("MPROJ_RUNTIME_TARGET: functional runtime requires ARM64")
    cache_name = read_cache_name(cache_name_file)
    expected_cache = Path(f"{source}{cache_name}").resolve()
    if cache_file != expected_cache:
        raise MprojCacheError("MPROJ_RUNTIME_CACHE_LOCATION: cache is not adjacent to source")
    cache = parse_mproj_cache(cache_file)
    _validate_cache_source_identity(cache, source)

    version = _run(
        [str(runtime), "--version"], timeout_seconds=min(timeout_seconds, 10)
    )
    if version.returncode:
        raise MprojCacheError("MPROJ_RUNTIME_VERSION: --version failed")
    command = [
        str(runtime),
        "-l",
        "-",
        "-d",
        DEFAULT_LOG_CONFIG,
        str(source),
    ]
    execution = _run(command, timeout_seconds=timeout_seconds)
    cache_load_marker = f"Loaded image {cache_file} for file {source}"
    cache_loaded = cache_load_marker in execution.stderr
    behavior_matched = (
        execution.returncode == expected_exit_code
        and execution.stdout.encode("utf-8") == expected_stdout
    )
    status = "passed" if cache_loaded and behavior_matched else "failed"
    source_stat = source.stat()
    runtime_machine, runtime_machine_name = _elf_machine(runtime)
    version_text = version.stdout + "\n" + version.stderr
    kernel = {
        "device": (
            _device_identity(kernel_device.resolve())
            if kernel_device is not None and kernel_device.exists()
            else {
                "path": str(kernel_device.resolve()) if kernel_device else None,
                "status": "absent",
            }
        ),
        "sources": [
            _path_identity(item.resolve()) for item in kernel_sources if item.is_file()
        ],
        "limited_scenario_does_not_validate_compat_ioctls": True,
    }
    body: dict[str, Any] = {
        "schema_version": MPROJ_RUNTIME_BASELINE_SCHEMA_VERSION,
        "runtime_contract_version": MPROJ_RUNTIME_CONTRACT_VERSION,
        "status": status,
        "runtime": {
            "path": str(runtime),
            "sha256": sha256_file(runtime),
            "size": runtime.stat().st_size,
            "elf_machine": runtime_machine_name,
            "elf_machine_id": runtime_machine,
            "build_id": _elf_build_id(runtime),
            "reported_version": _first_match(r"\bv\d+(?:\.\d+)+\b", version_text),
            "reported_build_id": _first_match(
                r"\b[0-9a-f]{40}\b", version_text.lower()
            ),
        },
        "producer": producer_execution,
        "source": {
            "path": str(source),
            "sha256": sha256_file(source),
            "size": source_stat.st_size,
            "inode": source_stat.st_ino,
            "device": source_stat.st_dev,
            "mtime_ns": source_stat.st_mtime_ns,
            "build_id": _elf_build_id(source),
        },
        "cache": {
            "path": str(cache_file),
            "sha256": cache.sha256,
            "size": cache.size,
            "format_version": 15,
            "producer_build_id": cache.producer_build_id,
            "fragment_records": len(cache.fragments),
            "future_records": len(cache.futures),
            "binding_profiles": len(cache.binding_profiles),
            "recorded_source_path": cache.recorded_source_path,
            "loaded_by_runtime": cache_loaded,
        },
        "configuration": {
            "log_config": DEFAULT_LOG_CONFIG,
            "command": command,
            "timeout_seconds": timeout_seconds,
        },
        "kernel_integration": kernel,
        "target": _target_identity(),
        "scenario": {
            "kind": "static_arm32_write_exit_oracle",
            "expected_exit_code": expected_exit_code,
            "actual_exit_code": execution.returncode,
            "expected_stdout_sha256": hashlib.sha256(expected_stdout).hexdigest(),
            "actual_stdout_sha256": hashlib.sha256(
                execution.stdout.encode("utf-8")
            ).hexdigest(),
            "stdout": _bounded(execution.stdout),
            "runtime_trace": _normalized_runtime_trace(execution.stderr),
            "cache_loaded": cache_loaded,
            "behavior_matched": behavior_matched,
        },
        "claims": {
            "functional_cache_baseline": cache_loaded and behavior_matched,
            "full_kernel_runtime_contract_validated": False,
            "android_device_scenarios_validated": False,
        },
    }
    report = {**body, "baseline_id": stable_digest(body)}
    if output_path is not None:
        write_json(output_path, report)
    if status != "passed":
        reasons = []
        if not cache_loaded:
            reasons.append("cache was not loaded")
        if not behavior_matched:
            reasons.append("oracle behavior differed")
        raise MprojCacheError("MPROJ_RUNTIME_BASELINE_FAILED: " + "; ".join(reasons))
    return report


def _run(command: list[str], *, timeout_seconds: int) -> subprocess.CompletedProcess[str]:
    try:
        return subprocess.run(
            command,
            check=False,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            env={**os.environ, "LC_ALL": "C"},
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise MprojCacheError(f"MPROJ_RUNTIME_EXECUTION: {error}") from error


def _path_identity(path: Path) -> dict[str, Any]:
    return {
        "path": str(path),
        "status": "present",
        "sha256": sha256_file(path),
        "size": path.stat().st_size,
    }


def _device_identity(path: Path) -> dict[str, Any]:
    value = path.stat()
    return {
        "path": str(path),
        "status": "present",
        "mode": value.st_mode,
        "device_major": os.major(value.st_rdev),
        "device_minor": os.minor(value.st_rdev),
    }


def _target_identity() -> dict[str, Any]:
    machine_id = Path("/etc/machine-id")
    return {
        "machine": platform.machine(),
        "node": platform.node(),
        "kernel_release": platform.release(),
        "kernel_version": platform.version(),
        "system": platform.system(),
        "machine_id_sha256": (
            sha256_file(machine_id) if machine_id.is_file() else None
        ),
    }


def _bounded(value: str, limit: int = 16_384) -> str:
    return value if len(value) <= limit else value[:limit] + "\n[truncated]"


def _first_match(pattern: str, value: str) -> str | None:
    match = re.search(pattern, value)
    return match.group(0) if match else None


def _normalized_runtime_trace(value: str) -> list[str]:
    result: list[str] = []
    for raw_line in value.splitlines():
        line = re.sub(r"^\d+\|\s*", "", raw_line.strip())
        line = re.sub(
            r"\[0x[0-9A-Fa-f]+:0x[0-9A-Fa-f]+\]",
            "[mapped-address-range]",
            line,
        )
        if line:
            result.append(line)
    return result


def _align(value: int, alignment: int) -> int:
    return (value + alignment - 1) & -alignment

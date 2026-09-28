"""Fail-closed environment probing for the SR FASTPATH contract."""

from __future__ import annotations

import ctypes
import importlib.metadata
import json
import mmap
import os
import platform
import re
import shutil
import subprocess
import tempfile
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

from .errors import InputError


SR_ENV_SCHEMA = "armport_sr_environment_v1"
GENYMOTION_SCHEMA = "armport_sr_genymotion_probe_v1"
ARM32_SCHEMA = "armport_sr_arm32_probe_v1"
REMOTE_SCHEMA = "armport_sr_remote_build_probe_v1"
WINDOW_RESERVATION_BYTES = (1 << 32) + 0x1_0000
DEVICE_RANGE_GRANULE = 0x1_0000
DEVICE_RANGE_SEGMENTS = (
    (0x0001_0000, 0x0100_0000),
    (0x1000_0000, 0x2C00_0000),
)

CommandRunner = Callable[..., subprocess.CompletedProcess[bytes]]


def build_sr_environment_report(
    *,
    genymotion_evidence: dict[str, Any] | None = None,
    arm32_evidence: dict[str, Any] | None = None,
    remote_evidence: dict[str, Any] | None = None,
    command_runner: CommandRunner = subprocess.run,
) -> dict[str, Any]:
    """Probe local prerequisites and combine explicitly supplied external evidence."""

    container = probe_container(command_runner=command_runner)
    remote = _external_or_gap(
        remote_evidence,
        schema=REMOTE_SCHEMA,
        label="remote build container",
        validator=_validate_remote,
    )
    genymotion = _external_or_gap(
        genymotion_evidence,
        schema=GENYMOTION_SCHEMA,
        label="Genymotion arm64 runtime",
        validator=_validate_genymotion,
    )
    arm32 = _external_or_gap(
        arm32_evidence,
        schema=ARM32_SCHEMA,
        label="ARM32 device",
        validator=_validate_arm32,
    )

    range_status = arm32["device_reproducible_range"]["status"]
    initial_fpscr = arm32["initial_fpscr"]
    failed = [
        name
        for name, item in (
            ("container", container),
            ("remote_build", remote),
            ("genymotion", genymotion),
            ("arm32_device", arm32),
        )
        if item["status"] == "failed"
    ]
    gaps = [
        name
        for name, item in (
            ("container", container),
            ("remote_build", remote),
            ("genymotion", genymotion),
            ("arm32_device", arm32),
        )
        if item["status"] == "gap"
    ]

    if range_status == "not_mappable":
        decision = "FAILED_DEVICE_RANGE_NOT_MAPPABLE"
    elif failed:
        decision = "FAILED_ENVIRONMENT_PROBE"
    elif range_status != "fully_mappable" or initial_fpscr is None:
        decision = "BLOCKED_CONTRACT_INPUTS_UNVERIFIED"
    else:
        decision = "READY_FOR_SR_0_2"

    overall = (
        "failed"
        if decision.startswith("FAILED_")
        else "environment_gaps"
        if gaps
        else "ready"
    )
    return {
        "schema": SR_ENV_SCHEMA,
        "schema_version": 1,
        "status": overall,
        "gate": {
            "decision": decision,
            "failed_environments": failed,
            "environment_gaps": gaps,
        },
        "contract_inputs": {
            "initial_fpscr": initial_fpscr,
            "device_reproducible_range": arm32["device_reproducible_range"],
        },
        "environments": {
            "container": container,
            "remote_build": remote,
            "genymotion": genymotion,
            "arm32_device": arm32,
            "game_data": {
                "status": "not_applicable",
                "obb_required": False,
                "data_contract": "preexisting_unpacked_project_inputs",
                "arm32_device_obb_present": arm32["obb_present"],
                "genymotion_obb_present": genymotion["obb_present"],
            },
        },
    }


def probe_container(
    *, command_runner: CommandRunner = subprocess.run
) -> dict[str, Any]:
    """Probe E-1 without executing translated or guest code."""

    tools = {
        name: _tool_identity(name, extra, command_runner)
        for name, extra in (
            ("gcc", ("-dumpfullversion", "-dumpversion")),
            ("aarch64-linux-gnu-as", ("--version",)),
            ("aarch64-linux-gnu-ld", ("--version",)),
            ("aarch64-linux-gnu-objdump", ("--version",)),
            ("arm-linux-gnueabihf-as", ("--version",)),
            ("arm-linux-gnueabihf-ld", ("--version",)),
            ("arm-linux-gnueabihf-objdump", ("--version",)),
        )
    }
    assembler = probe_aarch64_baseline(command_runner=command_runner)
    reservation = probe_virtual_reservation()
    package_versions = {
        name: _package_version(name) for name in ("capstone", "pyelftools")
    }
    missing = sorted(name for name, item in tools.items() if not item["available"])
    reasons: list[str] = []
    if platform.machine() != "aarch64":
        reasons.append("CONTAINER_NOT_AARCH64")
    if missing:
        reasons.append("LOCAL_TOOLCHAIN_MISSING")
    if assembler["status"] != "passed":
        reasons.append("ARMV8_BASELINE_NOT_ENFORCED")
    if reservation["status"] != "passed":
        reasons.append("WINDOW_RESERVATION_FAILED")
    if any(value is None for value in package_versions.values()):
        reasons.append("PYTHON_PACKAGE_MISSING")
    return {
        "status": "ready" if not reasons else "failed",
        "reason_codes": reasons,
        "architecture": platform.machine(),
        "operating_system": platform.system(),
        "page_size": int(os.sysconf("SC_PAGE_SIZE")),
        "window_reservation": reservation,
        "assembler_baseline": assembler,
        "tools": tools,
        "python_packages": package_versions,
    }


def probe_aarch64_baseline(
    *, command_runner: CommandRunner = subprocess.run
) -> dict[str, Any]:
    assembler = shutil.which("aarch64-linux-gnu-as")
    cases = {
        "armv8_baseline": ("add w0, w0, w1", True),
        "lse_ldadd": ("ldadd w0, w1, [x2]", False),
        "flagm_cfinv": ("cfinv", False),
    }
    results: dict[str, str] = {}
    if assembler is None:
        return {
            "status": "failed",
            "product_flags": ["-march=armv8-a"],
            "cases": {name: "tool_missing" for name in cases},
        }
    with tempfile.TemporaryDirectory(prefix="armport-sr-env-") as temporary:
        root = Path(temporary)
        for name, (instruction, expected_acceptance) in cases.items():
            source = root / f"{name}.s"
            output = root / f"{name}.o"
            source.write_text(f".text\n{instruction}\n", encoding="utf-8")
            completed = command_runner(
                [assembler, "-march=armv8-a", "-o", str(output), str(source)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=False,
            )
            accepted = completed.returncode == 0
            results[name] = (
                "accepted" if accepted else "rejected"
            )
            if accepted != expected_acceptance:
                results[name] += "_unexpected"
    passed = results == {
        "armv8_baseline": "accepted",
        "lse_ldadd": "rejected",
        "flagm_cfinv": "rejected",
    }
    return {
        "status": "passed" if passed else "failed",
        "product_flags": ["-march=armv8-a"],
        "cases": results,
    }


def probe_virtual_reservation() -> dict[str, Any]:
    """Reserve and immediately release the complete SR window plus high guard."""

    libc = ctypes.CDLL(None, use_errno=True)
    libc.mmap.restype = ctypes.c_void_p
    libc.mmap.argtypes = [
        ctypes.c_void_p,
        ctypes.c_size_t,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_long,
    ]
    libc.munmap.restype = ctypes.c_int
    libc.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
    flags = mmap.MAP_PRIVATE | getattr(mmap, "MAP_ANONYMOUS", 0x20)
    address = libc.mmap(None, WINDOW_RESERVATION_BYTES, 0, flags, -1, 0)
    failed_value = ctypes.c_void_p(-1).value
    if address is None or address == failed_value:
        return {
            "status": "failed",
            "size_bytes": WINDOW_RESERVATION_BYTES,
            "reason_code": "MMAP_RESERVATION_FAILED",
            "errno": ctypes.get_errno(),
        }
    release_status = libc.munmap(address, WINDOW_RESERVATION_BYTES)
    if release_status != 0:
        return {
            "status": "failed",
            "size_bytes": WINDOW_RESERVATION_BYTES,
            "reason_code": "MUNMAP_RESERVATION_FAILED",
            "errno": ctypes.get_errno(),
        }
    return {
        "status": "passed",
        "size_bytes": WINDOW_RESERVATION_BYTES,
        "reason_code": None,
        "errno": None,
    }


def probe_remote_build_over_ssh(
    *,
    host: str,
    port: int,
    identity_file: Path | None,
    ndk_root: str = "/workspace/android-ndk-r23",
    command_runner: CommandRunner = subprocess.run,
) -> dict[str, Any]:
    """Read the pinned remote toolchain inventory without changing remote state."""

    if not host or port <= 0 or port > 65535 or not ndk_root.startswith("/"):
        raise InputError("remote host, port, and absolute NDK root are required")
    command = [
        "ssh",
        "-o",
        "BatchMode=yes",
        "-o",
        "ConnectTimeout=5",
        "-p",
        str(port),
    ]
    if identity_file is not None:
        command.extend(["-i", str(identity_file)])
    command.extend([host, "sh", "-s", "--", ndk_root])
    try:
        completed = command_runner(
            command,
            input=_REMOTE_PROBE.encode("utf-8"),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
            timeout=20,
        )
    except (OSError, subprocess.TimeoutExpired):
        return _remote_gap("REMOTE_BUILD_UNREACHABLE")
    if completed.returncode != 0:
        return _remote_gap("REMOTE_BUILD_UNREACHABLE")
    try:
        records = {}
        for line in completed.stdout.decode("utf-8").splitlines():
            key, separator, value = line.partition("\t")
            if not separator or key in records:
                raise ValueError
            records[key] = value or None
    except (UnicodeDecodeError, ValueError):
        return _remote_gap("REMOTE_BUILD_RESPONSE_INVALID")
    expected = {
        "architecture", "ndk_root", "ndk_revision", "ndk_major",
        "armv7a_clang_path", "armv7a_clang_version",
        "aarch64_clang_path", "aarch64_clang_version",
        "lld_path", "lld_version", "apksigner_path", "apksigner_version",
        "zipalign_path", "zipalign_version",
    }
    if set(records) != expected:
        return _remote_gap("REMOTE_BUILD_RESPONSE_INVALID")
    try:
        major = int(records["ndk_major"]) if records["ndk_major"] else None
    except ValueError:
        return _remote_gap("REMOTE_BUILD_RESPONSE_INVALID")
    tools = {}
    for name in ("armv7a_clang", "aarch64_clang", "lld", "apksigner", "zipalign"):
        path = records[f"{name}_path"]
        tools[name] = {
            "available": path is not None,
            "path": path,
            "version": (
                f"Android build-tools {path.rstrip('/').split('/')[-2]}"
                if path is not None and name in {"apksigner", "zipalign"}
                else _bounded_version(records[f"{name}_version"])
            ),
        }
    reasons = []
    if records["architecture"] != "aarch64":
        reasons.append("REMOTE_NOT_AARCH64")
    if major != 23:
        reasons.append("NDK_NOT_R23")
    if not all(item["available"] for item in tools.values()):
        reasons.append("REMOTE_TOOL_MISSING")
    value = {
        "schema": REMOTE_SCHEMA,
        "status": "ready" if not reasons else "gap",
        "reason_codes": reasons,
        "architecture": records["architecture"],
        "ndk": {
            "root": records["ndk_root"],
            "revision": records["ndk_revision"],
            "major": major,
        },
        "tools": tools,
    }
    return _validate_remote(value)


def load_external_evidence(path: Path) -> dict[str, Any]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
        raise InputError(f"cannot read SR environment evidence: {path}") from error
    if not isinstance(value, dict):
        raise InputError(f"SR environment evidence must be an object: {path}")
    return value


def validate_arm32_evidence(value: dict[str, Any]) -> dict[str, Any]:
    if value.get("schema") != ARM32_SCHEMA:
        raise InputError("ARM32 device evidence has an unexpected schema")
    return _validate_arm32(value)


def validate_genymotion_evidence(value: dict[str, Any]) -> dict[str, Any]:
    if value.get("schema") != GENYMOTION_SCHEMA:
        raise InputError("Genymotion evidence has an unexpected schema")
    return _validate_genymotion(value)


def _tool_identity(
    name: str, version_args: Sequence[str], command_runner: CommandRunner
) -> dict[str, Any]:
    path = shutil.which(name)
    if path is None:
        return {"available": False, "path": None, "version": None}
    completed = command_runner(
        [path, *version_args],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        check=False,
    )
    text = completed.stdout.decode("utf-8", errors="replace").strip().splitlines()
    return {
        "available": completed.returncode == 0,
        "path": path,
        "version": _bounded_version(text[0] if text else None),
    }


def _package_version(name: str) -> str | None:
    try:
        return importlib.metadata.version(name)
    except importlib.metadata.PackageNotFoundError:
        return None


def _bounded_version(value: str | None) -> str | None:
    if value is None:
        return None
    return re.sub(r"(?i)\b[0-9a-f]{32,64}\b", "<source-revision>", value)[:512]


def _external_or_gap(
    value: dict[str, Any] | None,
    *,
    schema: str,
    label: str,
    validator: Callable[[dict[str, Any]], dict[str, Any]],
) -> dict[str, Any]:
    if value is None:
        if schema == REMOTE_SCHEMA:
            return _remote_gap("REMOTE_BUILD_NOT_CONFIGURED")
        if schema == GENYMOTION_SCHEMA:
            return _genymotion_gap("GENYMOTION_NOT_CONFIGURED")
        return _arm32_gap("ARM32_DEVICE_NOT_CONFIGURED")
    if value.get("schema") != schema:
        raise InputError(f"{label} evidence has an unexpected schema")
    return validator(value)


def _validate_remote(value: dict[str, Any]) -> dict[str, Any]:
    expected = {"schema", "status", "reason_codes", "architecture", "ndk", "tools"}
    if set(value) != expected:
        raise InputError("remote build evidence fields are invalid")
    if value["status"] not in {"ready", "gap", "failed"}:
        raise InputError("remote build evidence status is invalid")
    required = {"armv7a_clang", "aarch64_clang", "lld", "apksigner", "zipalign"}
    if (
        not isinstance(value["reason_codes"], list)
        or not isinstance(value["tools"], dict)
        or set(value["tools"]) != required
        or not isinstance(value["ndk"], dict)
        or set(value["ndk"]) != {"root", "revision", "major"}
    ):
        raise InputError("remote build evidence collections are invalid")
    for item in value["tools"].values():
        if (
            not isinstance(item, dict)
            or set(item) != {"available", "path", "version"}
            or type(item["available"]) is not bool
        ):
            raise InputError("remote build tool evidence is invalid")
        item["version"] = _bounded_version(item["version"])
    if value["status"] == "ready":
        if not all(
            isinstance(item, dict) and item.get("available") is True
            for item in value["tools"].values()
        ):
            raise InputError("ready remote evidence does not contain every required tool")
        ndk = value["ndk"]
        if not isinstance(ndk, dict) or ndk.get("major") != 23:
            raise InputError("remote build evidence is not pinned to NDK r23")
    return value


def _validate_genymotion(value: dict[str, Any]) -> dict[str, Any]:
    expected = {
        "schema", "status", "reason_codes", "api_level", "page_size",
        "abi_list", "uname_machine", "native_probe", "obb_present",
    }
    if set(value) != expected:
        raise InputError("Genymotion evidence fields are invalid")
    if value["status"] not in {"ready", "gap", "failed"}:
        raise InputError("Genymotion evidence status is invalid")
    if not isinstance(value["reason_codes"], list) or not isinstance(value["abi_list"], list):
        raise InputError("Genymotion evidence collections are invalid")
    native = value["native_probe"]
    native_fields = {
        "abi", "window_reservation_succeeded", "x18_in_use",
        "integer_loop_iterations_per_second",
    }
    if not isinstance(native, dict) or set(native) != native_fields:
        raise InputError("Genymotion native probe fields are invalid")
    if value["status"] == "ready":
        if (
            value["uname_machine"] not in {"aarch64", "arm64"}
            or "arm64-v8a" not in value["abi_list"]
            or native["abi"] not in {"aarch64", "arm64"}
            or native["window_reservation_succeeded"] is not True
            or type(native["integer_loop_iterations_per_second"]) is not int
            or native["integer_loop_iterations_per_second"] <= 0
        ):
            raise InputError("ready Genymotion evidence fails the arm64 native gate")
    return value


def _validate_arm32(value: dict[str, Any]) -> dict[str, Any]:
    expected = {
        "schema", "status", "reason_codes", "cpu_part", "cpu_features",
        "initial_fpscr", "fresh_process", "device_reproducible_range",
        "obb_present",
    }
    if set(value) != expected:
        raise InputError("ARM32 device evidence fields are invalid")
    if value["status"] not in {"ready", "gap", "failed"}:
        raise InputError("ARM32 device evidence status is invalid")
    if not isinstance(value["reason_codes"], list) or not isinstance(value["cpu_features"], list):
        raise InputError("ARM32 device evidence collections are invalid")
    range_record = value["device_reproducible_range"]
    range_fields = {
        "segments", "granule", "mapping_mode", "status", "regions_checked",
        "reservation_errno",
        "unmappable_region_count", "unmappable_region_samples",
    }
    if not isinstance(range_record, dict) or set(range_record) != range_fields:
        raise InputError("ARM32 device range evidence fields are invalid")
    if (
        range_record["segments"]
        != [{"start": start, "end": end} for start, end in DEVICE_RANGE_SEGMENTS]
        or range_record["granule"] != DEVICE_RANGE_GRANULE
        or range_record["mapping_mode"] not in {None, "fixed_noreplace", "verified_hint"}
        or type(range_record["regions_checked"]) is not int
        or range_record["regions_checked"] < 0
        or (
            range_record["reservation_errno"] is not None
            and (
                type(range_record["reservation_errno"]) is not int
                or not 0 <= range_record["reservation_errno"] <= 4095
            )
        )
        or (
            range_record["unmappable_region_count"] is not None
            and (
                type(range_record["unmappable_region_count"]) is not int
                or range_record["unmappable_region_count"] < 0
            )
        )
    ):
        raise InputError("ARM32 device range evidence does not match SR contract v1")
    samples = range_record["unmappable_region_samples"]
    if (
        not isinstance(samples, list)
        or len(samples) > 8
        or any(
            not isinstance(sample, dict)
            or set(sample) != {"start", "errno"}
            or type(sample["start"]) is not int
            or not any(start <= sample["start"] < end for start, end in DEVICE_RANGE_SEGMENTS)
            or sample["start"] % DEVICE_RANGE_GRANULE != 0
            or type(sample["errno"]) is not int
            or not 0 <= sample["errno"] <= 4095
            for sample in samples
        )
        or (
            range_record["unmappable_region_count"] is not None
            and len(samples) > range_record["unmappable_region_count"]
        )
    ):
        raise InputError("ARM32 device range failure samples are invalid")
    if range_record["status"] not in {"unverified", "fully_mappable", "not_mappable"}:
        raise InputError("ARM32 device range status is invalid")
    expected_regions = sum(
        (end - start) // DEVICE_RANGE_GRANULE
        for start, end in DEVICE_RANGE_SEGMENTS
    )
    if range_record["status"] != "unverified":
        if (
            value["fresh_process"] is not True
            or range_record["mapping_mode"] not in {"fixed_noreplace", "verified_hint"}
            or range_record["regions_checked"] != expected_regions
        ):
            raise InputError("ARM32 device range was not checked in a complete fresh process")
    if value["status"] == "ready":
        if (
            type(value["initial_fpscr"]) is not int
            or not 0 <= value["initial_fpscr"] <= 0xFFFF_FFFF
            or not isinstance(value["cpu_part"], str)
            or not value["cpu_part"]
            or not isinstance(value["cpu_features"], list)
            or not value["cpu_features"]
            or range_record["status"] != "fully_mappable"
            or range_record["unmappable_region_count"] != 0
            or range_record["unmappable_region_samples"]
            or range_record["reservation_errno"] != 0
        ):
            raise InputError("ready ARM32 evidence does not close the contract inputs")
    return value


def _remote_gap(reason: str) -> dict[str, Any]:
    return {
        "schema": REMOTE_SCHEMA,
        "status": "gap",
        "reason_codes": [reason],
        "architecture": None,
        "ndk": {"root": None, "revision": None, "major": None},
        "tools": {
            name: {"available": False, "path": None, "version": None}
            for name in ("armv7a_clang", "aarch64_clang", "lld", "apksigner", "zipalign")
        },
    }


def _genymotion_gap(reason: str) -> dict[str, Any]:
    return {
        "schema": GENYMOTION_SCHEMA,
        "status": "gap",
        "reason_codes": [reason],
        "api_level": None,
        "page_size": None,
        "abi_list": [],
        "uname_machine": None,
        "native_probe": {
            "abi": None,
            "window_reservation_succeeded": None,
            "x18_in_use": None,
            "integer_loop_iterations_per_second": None,
        },
        "obb_present": None,
    }


def _arm32_gap(reason: str) -> dict[str, Any]:
    return {
        "schema": ARM32_SCHEMA,
        "status": "gap",
        "reason_codes": [reason],
        "cpu_part": None,
        "cpu_features": [],
        "initial_fpscr": None,
        "fresh_process": None,
        "device_reproducible_range": {
            "segments": [
                {"start": start, "end": end}
                for start, end in DEVICE_RANGE_SEGMENTS
            ],
            "granule": DEVICE_RANGE_GRANULE,
            "mapping_mode": None,
            "status": "unverified",
            "regions_checked": 0,
            "reservation_errno": None,
            "unmappable_region_count": None,
            "unmappable_region_samples": [],
        },
        "obb_present": None,
    }


_REMOTE_PROBE = r'''set -eu
probe_ndk=$1
probe_tc=$probe_ndk/toolchains/llvm/prebuilt/linux-aarch64/bin

first_line() {
  if [ -n "$1" ] && [ -x "$1" ]; then
    "$1" --version 2>&1 | sed -n '1{s/\t/ /g;p;}' || true
  fi
}

latest_tool() {
  probe_name=$1
  for probe_root in /opt/android-sdk /workspace/android-sdk /root/Android/Sdk; do
    if [ -d "$probe_root/build-tools" ]; then
      find "$probe_root/build-tools" -mindepth 2 -maxdepth 2 -type f -name "$probe_name" 2>/dev/null
    fi
  done | sort -V | tail -n 1
}

probe_revision=$(sed -n 's/^Pkg\.Revision[[:space:]]*=[[:space:]]*//p' "$probe_ndk/source.properties" 2>/dev/null | head -n 1)
probe_major=$(printf '%s' "$probe_revision" | sed 's/[^0-9].*$//')
probe_armv7a=$probe_tc/armv7a-linux-androideabi24-clang
probe_aarch64=$probe_tc/aarch64-linux-android24-clang
probe_lld=$probe_tc/ld.lld
probe_apksigner=$(latest_tool apksigner)
probe_zipalign=$(latest_tool zipalign)

printf 'architecture\t%s\n' "$(uname -m)"
printf 'ndk_root\t%s\n' "$probe_ndk"
printf 'ndk_revision\t%s\n' "$probe_revision"
printf 'ndk_major\t%s\n' "$probe_major"
for probe_pair in \
  "armv7a_clang:$probe_armv7a" \
  "aarch64_clang:$probe_aarch64" \
  "lld:$probe_lld" \
  "apksigner:$probe_apksigner" \
  "zipalign:$probe_zipalign"
do
  probe_label=${probe_pair%%:*}
  probe_path=${probe_pair#*:}
  if [ ! -x "$probe_path" ]; then probe_path=; fi
  printf '%s_path\t%s\n' "$probe_label" "$probe_path"
  printf '%s_version\t%s\n' "$probe_label" "$(first_line "$probe_path")"
done
'''

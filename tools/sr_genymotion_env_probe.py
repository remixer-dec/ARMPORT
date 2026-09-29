#!/usr/bin/env python3
"""Collect the SR-0.1 Genymotion evidence through an explicit adb client."""

from __future__ import annotations

import argparse
import json
import subprocess
from pathlib import Path
from typing import Any

from armport.io import write_json
from armport.sr_env import GENYMOTION_SCHEMA


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--adb", default="adb")
    parser.add_argument("--serial")
    parser.add_argument("--native-probe", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if not args.native_probe.is_file():
        parser.error("--native-probe must name the built AArch64 probe")
    adb = [args.adb]
    if args.serial:
        adb.extend(["-s", args.serial])

    api_level = int(_adb_text(adb, "shell", "getprop", "ro.build.version.sdk"))
    page_size = int(_adb_text(adb, "shell", "getconf", "PAGESIZE"))
    abi_list = [
        item for item in _adb_text(adb, "shell", "getprop", "ro.product.cpu.abilist").split(",")
        if item
    ]
    uname_machine = _adb_text(adb, "shell", "uname", "-m")
    remote_probe = "/data/local/tmp/armport-sr-genymotion-probe"
    _adb(adb, "push", str(args.native_probe), remote_probe)
    _adb(adb, "shell", "chmod", "700", remote_probe)
    native = json.loads(_adb_text(adb, "shell", remote_probe))
    expected_native = {
        "abi", "integer_loop_iterations_per_second",
        "window_reservation_succeeded", "x18_in_use",
    }
    if not isinstance(native, dict) or set(native) != expected_native:
        raise RuntimeError("Genymotion native probe returned an invalid record")
    reasons = []
    if uname_machine not in {"aarch64", "arm64"} or "arm64-v8a" not in abi_list:
        reasons.append("GENYMOTION_NOT_ARM64")
    if native["abi"] != "aarch64":
        reasons.append("NATIVE_PROBE_NOT_ARM64")
    if native["window_reservation_succeeded"] is not True:
        reasons.append("WINDOW_RESERVATION_FAILED")
    if type(native["integer_loop_iterations_per_second"]) is not int or native["integer_loop_iterations_per_second"] <= 0:
        reasons.append("INTEGER_LOOP_INVALID")
    report: dict[str, Any] = {
        "schema": GENYMOTION_SCHEMA,
        "status": "ready" if not reasons else "failed",
        "reason_codes": reasons,
        "api_level": api_level,
        "page_size": page_size,
        "abi_list": abi_list,
        "uname_machine": uname_machine,
        "native_probe": native,
        "obb_present": None,
    }
    write_json(args.output, report)
    print(
        f"sr-genymotion status={report['status']} api={api_level} page={page_size} "
        f"abi={uname_machine} reservation={native['window_reservation_succeeded']} "
        f"loop_rate={native['integer_loop_iterations_per_second']}"
    )
    return 0 if report["status"] == "ready" else 1


def _adb_text(adb: list[str], *arguments: str) -> str:
    return _adb(adb, *arguments).stdout.decode("utf-8", errors="strict").strip()


def _adb(
    adb: list[str], *arguments: str, check: bool = True
) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        [*adb, *arguments],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=check,
        timeout=30,
    )


if __name__ == "__main__":
    raise SystemExit(main())

#!/usr/bin/env python3
"""Check every runtime-declared guest/host layout against Bionic's own headers.

native/sr_hle/tests/bionic_abi_probe.c is compiled by the remote NDK for
armeabi-v7a and arm64-v8a. The ARM32 compile itself refuses any mismatch in
native/sr_hle/sr_guest_abi32.h; this tool additionally compares each layout
family of native/sr_marshal/sr_marshal_wide.c field by field: source offsets and
widths against ARM32 Bionic, target offsets and widths against AArch64 Bionic.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HLE = ROOT / "native/sr_hle"
PROBE_FILES = ("sr_guest_abi32.h", "tests/bionic_abi_probe.c",
               "tests/bionic_abi_rows.inc", "tests/bionic_abi_guest32.inc")
TARGETS = {"arm32": "armv7a-linux-androideabi16", "arm64": "aarch64-linux-android21"}
NDK = "/workspace/android-ndk-r23"


def row_names(root: Path = ROOT) -> list[str]:
    text = (root / "native/sr_hle/tests/bionic_abi_rows.inc").read_text()
    return re.findall(r"^R\(([^,]+),", text, re.M)


def parse_values(assembly: str, names: list[str]) -> dict[str, int]:
    body = assembly.split("sr_abi_values:", 1)
    if len(body) != 2:
        raise ValueError("probe assembly has no sr_abi_values")
    values = [int(v, 0) for v in re.findall(r"^\s*\.(?:long|word)\s+(-?\w+)", body[1], re.M)]
    if len(values) < len(names):
        raise ValueError(f"probe emitted {len(values)} values for {len(names)} rows")
    return dict(zip(names, values[:len(names)]))


def compile_probe(host: str, target: str, root: Path = ROOT) -> str:
    """Compile on the NDK builder; any ARM32 guest constant mismatch fails here."""
    tar = subprocess.run(["tar", "-C", str(root / "native/sr_hle"), "-cf", "-", *PROBE_FILES],
                         check=True, capture_output=True).stdout
    remote = (f"D=$(mktemp -d /workspace/sr-abi-probe.XXXXXX) && tar -C $D -xf - && "
              f"{NDK}/toolchains/llvm/prebuilt/linux-*/bin/clang --target={target} -std=c11 "
              f"-O0 -S -o - $D/tests/bionic_abi_probe.c; s=$?; rm -rf $D; exit $s")
    result = subprocess.run(
        ["ssh", "-p", "2222", "-i", str(Path.home() / ".ssh/id_dropbear"),
         "-o", "StrictHostKeyChecking=no", "-o", "LogLevel=ERROR", "-o", "ConnectTimeout=15",
         host, remote], input=tar, capture_output=True, timeout=300)
    if result.returncode != 0:
        errors = "\n".join(line for line in result.stderr.decode(errors="replace").splitlines()
                           if "input unused" not in line)
        raise RuntimeError(f"Bionic ABI probe failed for {target}:\n{errors}")
    return result.stdout.decode()


def wide_families(root: Path = ROOT) -> dict[str, dict]:
    """Parse the declared field tables and families of sr_marshal_wide.c."""
    text = (root / "native/sr_marshal/sr_marshal_wide.c").read_text()
    tables = {}
    for name, body in re.findall(
            r"static const struct sr_marshal_field (\w+)\[\] = \{(.*?)\n\};", text, re.S):
        tables[name] = [tuple(int(x) for x in f[:4]) + (f[4],) for f in re.findall(
            r"FIELD\((\d+),\s*(\d+),\s*(\d+),\s*(\d+),\s*(\w+)\)", body)]
    families = {}
    for name, source, target, count, flags, fields in re.findall(
            r'\{"(\w+)",\s*(\d+),\s*(\d+),\s*(\d+),\s*([\w|]+),\s*(\w+)\}', text):
        families[name] = {"source_size": int(source), "target_size": int(target),
                          "count": int(count), "flags": flags,
                          "fields": tables.get(fields, []) if fields != "NULL" else []}
    return families


# Families whose objects are runtime keys (side tables), not copied layouts:
# the guest object only has to hold the declared key.
KEY_FAMILIES = {"pthread32": ("pthread_t", "mutex", "cond", "attr", "mutexattr", "condattr",
                              "key", "once"),
                "sem32": ("",)}
OPAQUE_SAME = ("fd_set32", "pollfd32", "timezone32")


def check(arm32: dict[str, int], arm64: dict[str, int], root: Path = ROOT) -> list[str]:
    # Flag, option and request numbers cross the boundary untranslated.
    problems = [f"{name}: ARM32 {arm32[name]:#x} != AArch64 {arm64[name]:#x}"
                for name in arm32 if name.startswith("const.") and arm32[name] != arm64[name]]
    families = wide_families(root)
    for name, family in sorted(families.items()):
        if name in KEY_FAMILIES:
            for member in KEY_FAMILIES[name]:
                row = f"{name}.{member}.size" if member else f"{name}.size"
                if arm32[row] < family["source_size"]:
                    problems.append(f"{row}: ARM32 object {arm32[row]} < key {family['source_size']}")
            continue
        if name in OPAQUE_SAME:
            if not (family["source_size"] == arm32[f"{name}.size"] and
                    family["target_size"] == arm64[f"{name}.size"] and
                    arm32[f"{name}.size"] == arm64[f"{name}.size"]):
                problems.append(f"{name}: opaque copy sizes {family['source_size']}/"
                                f"{family['target_size']} vs Bionic {arm32[f'{name}.size']}/"
                                f"{arm64[f'{name}.size']}")
            continue
        if name == "sockaddr32":
            continue  # bounded byte copy; sockaddr layouts are ABI-identical
        if f"{name}.size" not in arm32:
            problems.append(f"{name}: no Bionic probe rows")
            continue
        if family["source_size"] != arm32[f"{name}.size"]:
            problems.append(f"{name}: source size {family['source_size']} != ARM32 "
                            f"{arm32[f'{name}.size']}")
        if family["target_size"] != arm64[f"{name}.size"]:
            problems.append(f"{name}: target size {family['target_size']} != AArch64 "
                            f"{arm64[f'{name}.size']}")
        expected = sum(1 for key in arm32 if re.fullmatch(rf"{re.escape(name)}\.\d+\.off", key))
        fields = family["fields"]
        if family["count"] != len(fields) or len(fields) != expected:
            problems.append(f"{name}: {len(fields)} fields (count {family['count']}), "
                            f"Bionic has {expected}")
        for index, (so, to, sw, tw, _kind) in enumerate(fields[:expected]):
            truth = (arm32[f"{name}.{index}.off"], arm64[f"{name}.{index}.off"],
                     arm32[f"{name}.{index}.width"], arm64[f"{name}.{index}.width"])
            if (so, to, sw, tw) != truth:
                problems.append(f"{name} field {index}: declared {so}->{to} width "
                                f"{sw}->{tw}, Bionic {truth[0]}->{truth[1]} width "
                                f"{truth[2]}->{truth[3]}")
    return problems


def run(host: str, root: Path = ROOT, asm_dir: Path | None = None) -> dict:
    names = row_names(root)
    values = {}
    for abi, target in TARGETS.items():
        cached = asm_dir / f"{abi}.s" if asm_dir else None
        assembly = cached.read_text() if cached and cached.exists() else compile_probe(host, target, root)
        values[abi] = parse_values(assembly, names)
    problems = check(values["arm32"], values["arm64"], root)
    return {"decision": "PASS" if not problems else "FAIL", "rows": len(names),
            "problems": problems, "arm32": values["arm32"], "arm64": values["arm64"]}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default=os.environ.get("ARMPORT_WORKER_HOST"))
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if not args.host:
        parser.error("--host or ARMPORT_WORKER_HOST is required (NDK builder)")
    result = run(args.host)
    if args.output:
        args.output.write_text(json.dumps(result, indent=1, sort_keys=True) + "\n")
    for problem in result["problems"]:
        print("BIONIC_ABI_MISMATCH", problem)
    print(f"BIONIC_ABI decision={result['decision']} rows={result['rows']} "
          f"mismatches={len(result['problems'])}")
    return 0 if result["decision"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())

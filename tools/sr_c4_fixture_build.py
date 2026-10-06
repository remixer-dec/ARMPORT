#!/usr/bin/env python3
"""Build and audit the SR-C4 synthetic fixture on the offline NDK r23 builder.

The fixture is built twice in fresh remote directories, fetched, compared
byte-for-byte, and audited here:

* its imports are exactly the expected set, every one of which already has a
  class in the product boundary ledger (no new boundary work for a test);
* the `_Unwind_*` imports are left for libfmodex.so (no libunwind member is
  linked), so the fixture unwinds through fmodex's EHABI unwinder as MBExp
  does;
* `sr_c4_eh_run` is the only export.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shlex
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path

from elftools.elf.elffile import ELFFile
from elftools.elf.sections import SymbolTableSection

from armport.errors import InputError
from armport.io import read_json


ROOT = Path(__file__).resolve().parents[1]
SOURCES = ROOT / "native" / "sr_c4_eh_fixture"
SOURCE_FILES = ("fixture.cpp", "aeabi_clear.S", "link_stubs.S", "build.sh")
FIXTURE = "libsr_c4_eh_fixture.so"
EXPECTED_IMPORTS = frozenset({
    "_Unwind_DeleteException", "_Unwind_GetLanguageSpecificData",
    "_Unwind_GetRegionStart", "_Unwind_RaiseException", "_Unwind_Resume",
    "_Unwind_VRS_Get", "_Unwind_VRS_Set", "__gnu_unwind_frame",
    "abort", "free", "malloc",
    "memcpy", "memset", "pthread_getspecific", "pthread_key_create",
    "pthread_mutex_lock", "pthread_mutex_unlock", "pthread_once",
    "pthread_setspecific", "realloc", "siglongjmp", "sigsetjmp", "strcmp",
    "write",
})
EXPECTED_EXPORTS = frozenset({"sr_c4_eh_run"})
EXPECTED_NEEDED = ("libfmodex.so", "libc.so")
_MEMBER = re.compile(r"(libunwind|libclang_rt[^:( ]*|libc\+\+abi-arm)\.a\(([^)]*)\)")


class Remote:
    def __init__(self, host: str, port: int, key: Path):
        if not key.is_file():
            raise InputError(f"SR_C4_FIXTURE_REMOTE: SSH key is unavailable: {key}")
        self.command = ["ssh", "-i", str(key), "-p", str(port), "-o", "BatchMode=yes", host]

    def run(self, script: str, *, stdin: bytes | None = None) -> bytes:
        completed = subprocess.run(
            [*self.command, script], input=stdin, capture_output=True, check=False,
        )
        if completed.returncode:
            detail = next(
                (line for line in completed.stderr.decode("utf-8", "replace").splitlines()
                 if line.strip() and "dropbear" not in line and "Welcome" not in line
                 and "BUILD_" not in line),
                "remote command failed",
            )
            raise InputError(f"SR_C4_FIXTURE_REMOTE: {detail.strip()[:240]}")
        return completed.stdout


def _source_tar(fmodex: Path) -> bytes:
    with tempfile.TemporaryFile() as buffer:
        with tarfile.open(fileobj=buffer, mode="w", format=tarfile.PAX_FORMAT) as archive:
            for name in SOURCE_FILES:
                archive.add(SOURCES / name, arcname=name)
            archive.add(fmodex, arcname="libfmodex.so")
        buffer.seek(0)
        return buffer.read()


def _remote_build(remote: Remote, remote_dir: str, fmodex: Path, destination: Path) -> None:
    quoted = shlex.quote(remote_dir)
    remote.run(f"test ! -e {quoted} && mkdir -p {quoted} && tar -C {quoted} -xf -",
               stdin=_source_tar(fmodex))
    remote.run(f"cd {quoted} && bash ./build.sh . ./libfmodex.so ./out")
    payload = remote.run(f"tar -C {quoted}/out -cf - .")
    destination.mkdir(parents=True)
    with tempfile.TemporaryFile() as buffer:
        buffer.write(payload)
        buffer.seek(0)
        with tarfile.open(fileobj=buffer, mode="r") as archive:
            archive.extractall(destination, filter="data")
    if not (destination / FIXTURE).is_file():
        raise InputError("SR_C4_FIXTURE_REMOTE: build did not return the fixture")


def _thunk_targets(image: Path, thunks: list[tuple[str, int]]) -> list[dict]:
    """Resolve lld's movw/movt/add-pc/bx-ip interworking thunks.

    The emitter lowers ``bx ip`` to a dispatched jump, which reaches a local
    function entry but not a PLT entry; a thunk into the PLT is rejected.
    """

    import capstone

    with image.open("rb") as handle:
        elf = ELFFile(handle)
        text = elf.get_section_by_name(".text")
        plt = elf.get_section_by_name(".plt")
        functions = {
            symbol["st_value"] & ~1
            for symbol in elf.get_section_by_name(".symtab").iter_symbols()
            if symbol["st_info"]["type"] == "STT_FUNC" and "Thunk_" not in symbol.name
            and symbol["st_shndx"] != "SHN_UNDEF"
        }
        data, base = text.data(), text["sh_addr"]
        plt_range = (plt["sh_addr"], plt["sh_addr"] + plt["sh_size"])
    result = []
    for name, value in thunks:
        thumb = bool(value & 1)
        address = value & ~1
        decoder = capstone.Cs(capstone.CS_ARCH_ARM,
                              capstone.CS_MODE_THUMB if thumb else capstone.CS_MODE_ARM)
        code = list(decoder.disasm(data[address - base:address - base + 16], address))
        spelled = [(item.mnemonic, item.op_str) for item in code]
        target = None
        if (len(code) == 4 and [item[0] for item in spelled] == ["movw", "movt", "add", "bx"]
                and spelled[3][1] == "ip"):
            low = int(spelled[0][1].split("#")[1], 0) & 0xFFFF
            high = int(spelled[1][1].split("#")[1], 0) & 0xFFFF
            target = (code[2].address + (4 if thumb else 8) + ((high << 16) | low)) & 0xFFFF_FFFF
        kind = (
            "undecoded" if target is None
            else "plt" if plt_range[0] <= (target & ~1) < plt_range[1]
            else "local_function" if (target & ~1) in functions
            else "unknown"
        )
        result.append({"name": name, "address": address, "thumb": thumb,
                       "target": target, "target_kind": kind})
    return result


def audit_fixture(build: Path, ledger: dict | None) -> dict:
    image = build / FIXTURE
    failed: list[str] = []
    with image.open("rb") as handle:
        elf = ELFFile(handle)
        dynamic = elf.get_section_by_name(".dynamic")
        needed = tuple(tag.needed for tag in dynamic.iter_tags() if tag.entry.d_tag == "DT_NEEDED")
        dynsym = elf.get_section_by_name(".dynsym")
        imports = set()
        exports = set()
        versioned = elf.get_section_by_name(".gnu.version_r") is not None
        for symbol in dynsym.iter_symbols():
            if not symbol.name:
                continue
            if symbol["st_shndx"] == "SHN_UNDEF":
                imports.add(symbol.name)
            elif symbol["st_info"]["bind"] != "STB_LOCAL" and symbol.name not in {
                "__bss_start", "_end", "_edata",
            }:
                exports.add(symbol.name)
        thumb_functions = arm_functions = 0
        linker_thunks = []
        symtab = elf.get_section_by_name(".symtab")
        if isinstance(symtab, SymbolTableSection):
            for symbol in symtab.iter_symbols():
                if "Thunk_" in symbol.name:
                    linker_thunks.append((symbol.name, symbol["st_value"]))
                if symbol["st_info"]["type"] == "STT_FUNC" and symbol["st_shndx"] != "SHN_UNDEF":
                    if symbol["st_value"] & 1:
                        thumb_functions += 1
                    else:
                        arm_functions += 1
        exidx = elf.get_section_by_name(".ARM.exidx")
    if needed != EXPECTED_NEEDED:
        failed.append("needed")
    if imports != EXPECTED_IMPORTS:
        failed.append("imports")
    if exports != EXPECTED_EXPORTS:
        failed.append("exports")
    if versioned:
        failed.append("symbol_versions")
    thunk_targets = _thunk_targets(image, linker_thunks)
    if any(item["target_kind"] != "local_function" for item in thunk_targets):
        failed.append("linker_thunk_target")
    members = sorted({f"{lib}.a({member})" for lib, member in
                      _MEMBER.findall((build / "link.map").read_text(encoding="utf-8"))})
    if any(item.startswith("libunwind.a") for item in members):
        failed.append("libunwind_member_linked")
    if thumb_functions:
        # The product images are ~95% A32 with almost no T32; keep the
        # fixture's instruction mix inside what they exercise.
        failed.append("thumb_functions")
    ledger_classes = {}
    if ledger is not None:
        entries = {item["symbol"]: item for item in ledger["entries"] if item["kind"] == "import"}
        for name in sorted(imports):
            entry = entries.get(name)
            ledger_classes[name] = None if entry is None else entry["boundary_class"]
        if any(value is None for value in ledger_classes.values()):
            failed.append("ledger_unclassified_import")
    return {
        "decision": "PASS" if not failed else "FAIL",
        "failed_checks": failed,
        "sha256": hashlib.sha256(image.read_bytes()).hexdigest(),
        "size": image.stat().st_size,
        "needed": list(needed),
        "imports": sorted(imports),
        "exports": sorted(exports),
        "ledger_classes": ledger_classes,
        "archive_members": members,
        "functions": {"arm": arm_functions, "thumb": thumb_functions},
        "exidx_bytes": 0 if exidx is None else exidx["sh_size"],
        "linker_thunks": thunk_targets,
    }


def _normalized_map(build: Path, index: int) -> str:
    # The link map names each fresh remote build directory; nothing else differs.
    return re.sub(r"/[^ ]*-build%d/" % index, "BUILD/",
                  (build / "link.map").read_text(encoding="utf-8"))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--libfmodex", type=Path, required=True)
    parser.add_argument("--boundary-ledger", type=Path, required=True)
    parser.add_argument("-o", "--output-dir", type=Path, required=True)
    parser.add_argument("--remote-host", default=os.environ.get("ARMPORT_WORKER_HOST", "root@172.17.0.4"))
    parser.add_argument("--remote-port", type=int, default=int(os.environ.get("ARMPORT_WORKER_PORT", "2222")))
    parser.add_argument("--ssh-key", type=Path, default=Path(os.environ.get(
        "ARMPORT_WORKER_SSH_KEY", str(Path.home() / ".ssh" / "id_dropbear"))))
    parser.add_argument("--remote-root", default="/workspace/port-engine-sr-c4-fixture")
    args = parser.parse_args()

    output = args.output_dir.resolve()
    if output.exists() and any(output.iterdir()):
        raise SystemExit(f"output namespace is not empty: {output}")
    try:
        ledger = read_json(args.boundary_ledger)
        remote = Remote(args.remote_host, args.remote_port, args.ssh_key)
        builds = []
        for index in (1, 2):
            destination = output / f"build-{index}"
            _remote_build(remote, f"{args.remote_root}/{output.name}-build{index}",
                          args.libfmodex, destination)
            builds.append(destination)
        audit = audit_fixture(builds[0], ledger)
        identical = all(
            (builds[0] / name).read_bytes() == (builds[1] / name).read_bytes()
            for name in (FIXTURE, "toolchain.txt", "dynsyms.txt")
        ) and _normalized_map(builds[0], 1) == _normalized_map(builds[1], 2)
    except InputError as failure:
        print(f"sr-c4-fixture-build=FAIL reason={failure}", file=sys.stderr)
        return 2
    report = {
        "schema": "armport_sr_c4_fixture_build_v1",
        "decision": "PASS" if audit["decision"] == "PASS" and identical else "FAIL",
        "determinism": "PASS" if identical else "FAIL",
        "libfmodex_sha256": hashlib.sha256(args.libfmodex.read_bytes()).hexdigest(),
        "boundary_ledger_id": ledger["boundary_ledger_id"],
        "audit": audit,
    }
    (output / "sr-c4-fixture-build.json").write_text(
        json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8",
    )
    print(
        f"sr-c4-fixture-build={report['decision']} sha256={audit['sha256'][:16]} "
        f"size={audit['size']} imports={len(audit['imports'])} "
        f"functions={audit['functions']} determinism={report['determinism']} "
        f"failed={','.join(audit['failed_checks']) or 'none'}"
    )
    return 0 if report["decision"] == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())

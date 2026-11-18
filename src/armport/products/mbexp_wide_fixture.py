"""First-product Linux GL execution fixture; not the universal audit policy."""

from __future__ import annotations

import ctypes
import hashlib
import json
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any, Final

from elftools.elf.dynamic import DynamicSection
from elftools.elf.elffile import ELFFile

from ..errors import InputError, ToolchainError
from ..io import read_json, write_json
from ..sr_marshal import _MARSHAL_NATIVE_SOURCES
from ..sr_runtime import _RUNTIME_CORE_SOURCES
from ..sr_product import load_product_profile
from ..sr_wide import check_w0_boundary

_PROFILE = load_product_profile()
W0_IMPORTER = next(name for name, entries in _PROFILE["gl_uploads"].items() if entries)
W0_ENTRIES = tuple(_PROFILE["gl_uploads"][W0_IMPORTER])
_RUNTIME_OWNER = _PROFILE["runtime_owner"]
SR_W0_GATE_SCHEMA = "armport_sr_w0_linux_gate_v1"
_HLE_SOURCES = ("sr_hle_core.c", "sr_hle_format.c", "sr_hle_syscall.c",
                "sr_hle_thread.c", "sr_hle_width.c", "sr_opensl.c", "sr_opensl.S")
_PLATFORM_LIBRARIES = (("gl", "libGLESv2.so"), ("egl", "libEGL.so"), ("A", "libandroid.so"))
_BIONIC_DELTA = "libsr_w0_bionic.so"
_PASS_MARKER = "SR-W0 wide GL gate PASS "

def _safe_name(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9_]", "_", value)

def _run(command: list[str], code: str) -> None:
    completed = subprocess.run(command, capture_output=True, text=True, check=False)
    if completed.returncode:
        detail = next((line.strip() for line in completed.stderr.splitlines()
                       if "error" in line or "undefined" in line),
                      next((line.strip() for line in completed.stderr.splitlines()
                            if line.strip()), "build failed"))
        raise ToolchainError(f"{code}: {detail}")


def _undefined(path: Path) -> set[str]:
    with path.open("rb") as stream:
        dynsym = ELFFile(stream).get_section_by_name(".dynsym")
        if dynsym is None:
            return set()
        return {symbol.name for symbol in dynsym.iter_symbols()
                if symbol.name and symbol["st_shndx"] == "SHN_UNDEF"
                and symbol["st_info"]["bind"] != "STB_WEAK"}


def _host_provides(name: str) -> bool:
    return any(hasattr(library, name) for library in
               (ctypes.CDLL(None), ctypes.CDLL("libm.so.6")))


def _platform_owner(name: str) -> str:
    for prefix, library in _PLATFORM_LIBRARIES:
        if name.startswith(prefix) and (prefix != "A" or name[1:2].isupper()):
            return library
    return _BIONIC_DELTA


def _proof_commands(kit: Path, output: Path, compiler: str,
                    platform: list[str]) -> list[list[str]]:
    root = Path(__file__).resolve().parents[3]
    runtime, hle, marshal = (root / "native" / name for name in
                             ("sr_runtime", "sr_hle", "sr_marshal"))
    fixture = root / "native" / "sr_wide" / "tests"
    flags = [compiler, "-std=c11", "-D_GNU_SOURCE", "-march=armv8-a", "-O2",
             "-fno-builtin", "-fPIC", "-fvisibility=hidden", "-Wall", "-Wextra",
             "-Werror", "-pthread", "-I", str(kit / "include"), "-I", str(hle),
             "-I", str(marshal), "-I", str(runtime)]
    eager = ["-Wl,-z,now", "-Wl,-z,relro", "-Wl,-z,max-page-size=16384",
             "-L", str(output), "-Wl,-rpath,$ORIGIN", "-Wl,--no-as-needed"]
    fmod = kit / _safe_name(_RUNTIME_OWNER)
    mbexp = kit / _safe_name(W0_IMPORTER)
    table = fixture / "w0_table.c"
    return [
        [*flags, "-shared", f"-DSR_W0_LIBRARY=\"{_RUNTIME_OWNER}\"", "-DSR_W0_RANGE_INDEX=0",
         str(fmod / "sr_thunks.c"), str(fmod / "sr_thunks.S"),
         str(fmod / "sr_trampolines.c"), str(fmod / "sr_marshal_calls.c"),
         *(str(hle / name) for name in _HLE_SOURCES),
         *(str(marshal / name) for name in _MARSHAL_NATIVE_SOURCES),
         *(str(runtime / name) for name in _RUNTIME_CORE_SOURCES),
         str(runtime / "sr_library_ctor.c"), str(table), *eager, *platform, "-lm", "-ldl",
         f"-Wl,-soname,{_RUNTIME_OWNER}", "-o", str(output / _RUNTIME_OWNER)],
        [*flags, "-shared", f"-DSR_W0_LIBRARY=\"{W0_IMPORTER}\"", "-DSR_W0_RANGE_INDEX=1",
         str(mbexp / "sr_thunks.c"), str(mbexp / "sr_thunks.S"),
         str(mbexp / "sr_trampolines.c"), str(mbexp / "sr_marshal_calls.c"),
         str(runtime / "sr_library_ctor.c"), str(table), str(fixture / "w0_guest_caller.S"),
         *eager, f"-l:{_RUNTIME_OWNER}", *platform, "-lm",
         f"-Wl,-soname,{W0_IMPORTER}",
         "-o", str(output / W0_IMPORTER)],
    ]


def _write_platform(output: Path, compiler: str, missing: set[str]) -> list[str]:
    root = Path(__file__).resolve().parents[3]
    fixture = root / "native" / "sr_wide" / "tests"
    owners: dict[str, list[str]] = {library: [] for _, library in _PLATFORM_LIBRARIES}
    owners[_BIONIC_DELTA] = []
    provided = {*W0_ENTRIES, "glGetString", "glGetIntegerv"}
    for name in sorted(missing - provided):
        owners[_platform_owner(name)].append(name)
    stubs = output / "platform-stubs"
    stubs.mkdir()
    linked: list[str] = []
    for library, names in owners.items():
        if not names and library != "libGLESv2.so":
            continue
        stub = stubs / f"{_safe_name(library)}.c"
        stub.write_text(
            "/* Generated SR-W0 platform stubs: present for eager binding, never called. */\n" +
            "".join(f"void {name}(void) {{ __builtin_trap(); }}\n" for name in names),
            encoding="utf-8")
        sources = [str(stub)]
        if library == "libGLESv2.so":
            sources.insert(0, str(fixture / "w0_fake_gl.c"))
        _run([compiler, "-std=c11", "-O2", "-fPIC", "-shared", "-Wall", "-Wextra",
              "-Werror", "-Wno-builtin-declaration-mismatch", "-I", str(fixture), *sources,
              "-Wl,-z,max-page-size=16384", f"-Wl,-soname,{library}",
              "-o", str(output / library)], "SR_W0_PLATFORM_BUILD_FAILED")
        linked.append(f"-l:{library}")
    write_json(output / "platform-stubs.json",
               {library: names for library, names in owners.items() if names})
    return linked


def _audit_elf(output: Path) -> dict[str, Any]:
    def dynamic(path: Path) -> tuple[set[str], int, int, set[str], bool]:
        with path.open("rb") as stream:
            elf = ELFFile(stream)
            needed: set[str] = set()
            flags = flags_1 = 0
            for section in elf.iter_sections():
                if isinstance(section, DynamicSection):
                    for tag in section.iter_tags():
                        if tag.entry.d_tag == "DT_NEEDED":
                            needed.add(tag.needed)
                        elif tag.entry.d_tag == "DT_FLAGS":
                            flags = int(tag.entry.d_val)
                        elif tag.entry.d_tag == "DT_FLAGS_1":
                            flags_1 = int(tag.entry.d_val)
            slots: set[str] = set()
            for section in elf.iter_sections():
                if section.name in {".rela.plt", ".rela.dyn"}:
                    table = elf.get_section(section["sh_link"])
                    for relocation in section.iter_relocations():
                        if relocation["r_info_sym"]:
                            slots.add(table.get_symbol(relocation["r_info_sym"]).name)
            relro = any(segment["p_type"] == "PT_GNU_RELRO" for segment in elf.iter_segments())
            return needed, flags, flags_1, slots, relro

    mb_needed, mb_flags, mb_flags_1, mb_slots, mb_relro = dynamic(output / W0_IMPORTER)
    _, _, _, fmod_slots, _ = dynamic(output / _RUNTIME_OWNER)
    bind_now = bool(mb_flags & 0x8) or bool(mb_flags_1 & 0x1)
    if not bind_now or not mb_relro:
        raise InputError("SR_W0_ELF: libMBExpMobile.so is not eagerly bound with RELRO")
    if "libGLESv2.so" not in mb_needed or not set(W0_ENTRIES) <= mb_slots:
        raise InputError("SR_W0_ELF: libMBExpMobile.so does not own its GL GOT slots")
    if set(W0_ENTRIES) & fmod_slots:
        raise InputError("SR_W0_ELF: libfmodex.so unexpectedly imports GL upload entries")
    return {"mbexp_bind_now": True, "mbexp_relro": True, "mbexp_gl_slots": len(W0_ENTRIES),
            "fmodex_gl_slots": 0}


def run_sr_w0_linux_gate(kit: Path, output: Path, *,
                         compiler: Path | None = None) -> dict[str, Any]:
    """Build the proof libraries, fake GL and GOT-hook mod, and run the gate."""

    boundary = check_w0_boundary(kit)
    expected_scope = {name: entries for name, entries in _PROFILE["gl_uploads"].items()}
    if boundary["importers"] != expected_scope:
        raise InputError("SR_W0_FIXTURE_SCOPE: use a product-specific execution fixture for this census")
    # Preserve this existing fixture evidence field and its identity contract;
    # do not impose a first-product source identity on the universal checker.
    source = (kit / _safe_name(W0_IMPORTER) / "sr_thunks.c").read_text(encoding="utf-8")
    boundary["mbexp_thunks_sha256"] = hashlib.sha256(source.encode("utf-8")).hexdigest()
    selected = str(compiler) if compiler is not None else shutil.which("gcc")
    if not selected:
        raise ToolchainError("SR_W0_COMPILER_MISSING")
    if output.exists():
        raise InputError(f"SR_W0_OUTPUT: gate namespace exists: {output}")
    output.mkdir(parents=True)
    root = Path(__file__).resolve().parents[3]
    fixture = root / "native" / "sr_wide" / "tests"

    probe = output / "probe"
    probe.mkdir()
    for command in _proof_commands(kit, probe, selected, []):
        _run(command, "SR_W0_PROBE_LINK_FAILED")
    missing: set[str] = set()
    for library in (_RUNTIME_OWNER, W0_IMPORTER):
        missing |= {name for name in _undefined(probe / library)
                    if not name.startswith("sr_rt_") and not _host_provides(name)}
    shutil.rmtree(probe)
    platform = _write_platform(output, selected, missing)
    for command in _proof_commands(kit, output, selected, platform):
        _run([*command[:-2], "-Wl,-z,defs", *command[-2:]], "SR_W0_LINK_FAILED")
    elf = _audit_elf(output)
    _run([selected, "-std=c11", "-D_GNU_SOURCE", "-O2", "-fPIC", "-shared", "-Wall",
          "-Wextra", "-Werror", "-I", str(fixture), str(fixture / "w0_got_hook.c"),
          "-pthread", "-Wl,-soname,libsr_w0_mod.so", "-o", str(output / "libsr_w0_mod.so")],
         "SR_W0_MOD_BUILD_FAILED")
    _run([selected, "-std=c11", "-D_GNU_SOURCE", "-O2", "-Wall", "-Wextra", "-Werror",
          "-I", str(fixture), "-I", str(root / "native" / "sr_runtime"),
          str(fixture / "w0_runner.c"), "-L", str(output), "-Wl,-rpath,$ORIGIN",
          "-Wl,--no-as-needed", "-l:libGLESv2.so", "-ldl",
          "-o", str(output / "sr-w0-linux-gate")], "SR_W0_RUNNER_BUILD_FAILED")
    executed = subprocess.run([str(output / "sr-w0-linux-gate"), str(output)],
                              capture_output=True, text=True, check=False)
    line = next((item for item in executed.stdout.splitlines()
                 if item.startswith(_PASS_MARKER)), None)
    if executed.returncode or line is None:
        reasons = [item.strip() for item in executed.stderr.splitlines()
                   if item.startswith(("SR-W0", "SR-REPORT fatal"))]
        detail = reasons[0] if reasons else f"runner exit status {executed.returncode}"
        raise ToolchainError(f"SR_W0_GATE_FAILED: {detail}")
    observed = json.loads(line[len(_PASS_MARKER):])
    if (observed["entries"], observed["patched_slots"], observed["relro_slots"],
            observed["substituted"]) != (3, 3, 3, 3):
        raise InputError("SR_W0_GATE: hook coverage differs from the census upload set")
    report = {
        "schema": SR_W0_GATE_SCHEMA, "decision": "PASS", "importer": W0_IMPORTER,
        **boundary, **elf, **observed,
        "platform_stub_libraries": sorted(read_json(output / "platform-stubs.json")),
        "android_check": "audit_w0_android",
    }
    write_json(output / "w0-gate.json", report)
    return report

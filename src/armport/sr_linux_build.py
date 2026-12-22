"""Linux aarch64/glibc product link (LX-02) and its ELF platform gate (D-LX-1).

A native-integration link kit is staged together with the Linux platform
backend and ``build-linux.sh``; the same staging runs locally or on the
TrimUI builder (``tools/sr_module_linux_build.py``). The kit is read only.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from elftools.elf.dynamic import DynamicSection
from elftools.elf.elffile import ELFFile
from elftools.elf.gnuversions import GNUVerNeedSection

from .errors import InputError, ToolchainError
from .io import read_json
from .sr_product import profile_from_manifest, render_linux_product_config

ROOT = Path(__file__).resolve().parents[2]
PLATFORM_SOURCES = ROOT / "native" / "sr_platform" / "linux"
BUILD_SCRIPT = ROOT / "native" / "sr_module" / "build-linux.sh"
GNU_LAYOUT = ROOT / "native" / "sr_module" / "sr_translation_layout_gnu.ld"
# D-LX-1: the PortMaster floor (ArkOS); the TrimUI Smart Pro runs 2.33.
GLIBC_FLOOR = (2, 30)
# Libraries every PortMaster aarch64 firmware provides.
SYSTEM_LIBRARIES = frozenset({
    "libc.so.6", "libm.so.6", "libdl.so.2", "libpthread.so.0", "librt.so.1",
    "ld-linux-aarch64.so.1", "libEGL.so.1", "libEGL.so", "libGLESv2.so.2", "libGLESv2.so",
    "libSDL2-2.0.so.0", "libz.so.1",
})
_GLIBC = re.compile(r"^GLIBC_(\d+)\.(\d+)(?:\.(\d+))?$")


def stage_linux_build(link_kit: Path, staging: Path) -> dict[str, Any]:
    """Copy the build inputs (kit, platform, script, product config) to a new tree."""

    link_kit = link_kit.resolve()
    if staging.exists():
        raise InputError(f"SR_LINUX_STAGING: output exists: {staging}")
    if not (link_kit / "native-integration.json").is_file():
        raise InputError("SR_LINUX_KIT: a native-integration link kit is required")
    product = profile_from_manifest(read_json(link_kit / "manifest.json"))
    shutil.copytree(link_kit, staging / "kit", symlinks=False)
    platform = staging / "platform"
    platform.mkdir()
    for path in sorted(PLATFORM_SOURCES.iterdir()):
        if path.is_file():
            shutil.copyfile(path, platform / path.name)
    shutil.copytree(PLATFORM_SOURCES / "launcher", platform / "launcher")
    shutil.copyfile(GNU_LAYOUT, platform / GNU_LAYOUT.name)
    shutil.copyfile(BUILD_SCRIPT, staging / "build-linux.sh")
    (staging / "build-linux.sh").chmod(0o755)
    (staging / "product-build.conf").write_text(render_linux_product_config(product),
                                               encoding="utf-8")
    return product


def build_linux_product(link_kit: Path, output: Path, *,
                        library_path: Path | None = None,
                        environment: Mapping[str, str] | None = None) -> dict[str, Any]:
    """Stage and link locally into ``output``; returns the product profile."""

    output = output.resolve()
    product = stage_linux_build(link_kit, output / "staging")
    env = dict(os.environ if environment is None else environment)
    if library_path is not None:
        env["SR_LINUX_LIBRARY_PATH"] = str(library_path)
    staging = output / "staging"
    result = subprocess.run(
        ["sh", str(staging / "build-linux.sh"), str(staging / "kit"), str(staging / "platform"),
         str(output / "out"), str(staging / "product-build.conf")],
        check=False, capture_output=True, text=True, env=env,
    )
    (output / "build.stdout.log").write_text(result.stdout, encoding="utf-8")
    (output / "build.stderr.log").write_text(result.stderr, encoding="utf-8")
    if result.returncode:
        lines = [line for line in result.stderr.splitlines() if line.strip()]
        reason = next((line for line in lines if line.startswith("SR_LINUX_") or "error" in line),
                      lines[-1] if lines else f"exit {result.returncode}")
        raise ToolchainError(f"SR_LINUX_BUILD: {reason[:300]}")
    # The staged kit copy is only a link input; a failed link keeps it for reproduction.
    shutil.rmtree(staging)
    return product


def _glibc_versions(elf: ELFFile) -> list[tuple[int, ...]]:
    versions = []
    for section in elf.iter_sections():
        if not isinstance(section, GNUVerNeedSection):
            continue
        for _, auxiliaries in section.iter_versions():
            for auxiliary in auxiliaries:
                match = _GLIBC.match(auxiliary.name)
                if match:
                    versions.append(tuple(int(v) for v in match.groups() if v is not None))
    return versions


def audit_linux_elf(path: Path, *, shipped: Sequence[str] = (),
                    glibc_floor: tuple[int, int] = GLIBC_FLOOR) -> dict[str, Any]:
    """D-LX-1 gate for one shipped ELF. Returns counts and reason codes."""

    reasons: dict[str, int] = {}

    def reject(code: str) -> None:
        reasons[code] = reasons.get(code, 0) + 1

    with path.open("rb") as stream:
        elf = ELFFile(stream)
        if elf["e_machine"] != "EM_AARCH64" or elf["e_type"] not in {"ET_DYN", "ET_EXEC"}:
            reject("ARCHITECTURE")
        dynamic = next((s for s in elf.iter_sections() if isinstance(s, DynamicSection)), None)
        needed = sorted(t.needed for t in dynamic.iter_tags() if t.entry.d_tag == "DT_NEEDED") \
            if dynamic else []
        if dynamic and any(t.entry.d_tag == "DT_TEXTREL" for t in dynamic.iter_tags()):
            reject("TEXTREL")
        for name in needed:
            if name not in SYSTEM_LIBRARIES and name not in shipped:
                reject("NEEDED_NOT_ON_DEVICE")
            if name.startswith("libstdc++") or name.startswith("libgcc_s"):
                reject("DYNAMIC_CXX_RUNTIME")
        for segment in elf.iter_segments():
            if segment["p_type"] == "PT_LOAD" and segment["p_flags"] & 0x3 == 0x3:
                reject("WRITABLE_EXECUTABLE_SEGMENT")
            if segment["p_type"] == "PT_INTERP" and \
                    segment.get_interp_name() != "/lib/ld-linux-aarch64.so.1":
                reject("INTERPRETER")
        versions = _glibc_versions(elf)
        if any(v[:2] > glibc_floor for v in versions):
            reject("GLIBC_ABOVE_FLOOR")
        symbols = elf.get_section_by_name(".dynsym")
        if symbols is not None and any(
                s["st_shndx"] == "SHN_UNDEF" and s.name.startswith(("_ZN", "_ZS", "_ZT"))
                for s in symbols.iter_symbols()):
            # C++ ABI imports mean a libstdc++ dependency slipped through.
            reject("CXX_ABI_IMPORT")
        for section in elf.iter_sections():
            if isinstance(section, GNUVerNeedSection):
                for file, auxiliaries in section.iter_versions():
                    if any(a.name.startswith(("GLIBCXX_", "CXXABI_")) for a in auxiliaries):
                        reject("GLIBCXX_VERSION")
    highest = max(versions, default=())
    return {
        "file": path.name,
        "needed": needed,
        "glibc_max": ".".join(map(str, highest)) if highest else "",
        "reason_counts": reasons,
        "decision": "FAIL" if reasons else "PASS",
    }


def audit_linux_product(libraries: Path, product: Mapping[str, Any], *,
                        glibc_floor: tuple[int, int] | None = GLIBC_FLOOR) -> dict[str, Any]:
    """Gate the linked product: library set, owner graph and D-LX-1 per ELF.

    ``glibc_floor=None`` skips only the version floor (local development links
    against the host glibc); every other check still applies."""

    expected = {item["name"] for item in product["libraries"]}
    present = {path.name for path in libraries.glob("*.so")}
    reasons: dict[str, int] = {}
    if present != expected:
        reasons["LIBRARY_SET"] = 1
    rows = []
    for name in sorted(present & expected):
        row = audit_linux_elf(libraries / name, shipped=sorted(expected),
                              glibc_floor=glibc_floor or (99, 99))
        rows.append(row)
        for code, count in row["reason_counts"].items():
            reasons[code] = reasons.get(code, 0) + count
        record = next(item for item in product["libraries"] if item["name"] == name)
        if not set(record["dependencies"]) <= set(row["needed"]):
            reasons["OWNER_GRAPH"] = reasons.get("OWNER_GRAPH", 0) + 1
        with (libraries / name).open("rb") as stream:
            symbols = ELFFile(stream).get_section_by_name(".dynsym")
            names = {s.name for s in symbols.iter_symbols() if s["st_shndx"] != "SHN_UNDEF"}
        if any(v.startswith("sr_c5_m0_stub") for v in names):
            reasons["M0_STUB"] = reasons.get("M0_STUB", 0) + 1
        if name == product["runtime_owner"] and not {
                "sr_platform_activity", "ALooper_pollAll", "__wrap_eglSwapBuffers"} <= names:
            reasons["PLATFORM_EXPORTS"] = reasons.get("PLATFORM_EXPORTS", 0) + 1
    return {
        "schema": "armport_sr_linux_audit_v1",
        "decision": "FAIL" if reasons else "PASS",
        "libraries": len(rows),
        "glibc_floor": ".".join(map(str, glibc_floor)) if glibc_floor else "host",
        "glibc_max": max((r["glibc_max"] for r in rows), default="",
                         key=lambda v: tuple(int(x) for x in v.split(".")) if v else ()),
        "reason_counts": reasons,
        "rows": rows,
    }


_GL_NAME = re.compile(rb"\b(?:egl|gl)[A-Z][A-Za-z0-9_]*\b")
_STUB_PRELUDE = """/* Generated headless EGL/GLES stub: the first call ends the boot gate. */
#include <stdio.h>
#include <unistd.h>
extern unsigned sr_platform_miss_count(void) __attribute__((weak));
static void reached(const char *name) {
    unsigned misses = sr_platform_miss_count ? sr_platform_miss_count() : 0;
    printf("SR_LINUX_HEADLESS first_platform_call=%s misses=%u\\n", name, misses);
    fflush(stdout);
    _exit(misses ? 4 : 0);
}
"""


def write_headless_gl_stubs(link_kit: Path, directory: Path, compiler: str = "gcc") -> dict[str, int]:
    """Build libEGL.so/libGLESv2.so stubs covering every EGL/GL name in the kit
    and the platform backend.

    The scan is a superset (comments included); extra stub entries are inert.
    These libraries are test fixtures for headless runs and are never shipped."""

    names: set[str] = set()
    for path in sorted((*link_kit.rglob("*"), *PLATFORM_SOURCES.glob("*"))):
        if path.is_file() and path.suffix in {".c", ".S", ".h", ".inc"}:
            names.update(v.decode() for v in _GL_NAME.findall(path.read_bytes()))
    directory.mkdir(parents=True)
    counts = {}
    for library, prefix in (("libEGL.so", "egl"), ("libGLESv2.so", "gl")):
        selected = sorted(n for n in names if n.startswith(prefix) and
                          (prefix != "gl" or not n.startswith("egl")))
        source = directory / f"{library}.c"
        source.write_text(_STUB_PRELUDE + "".join(
            f'void {name}(void) {{ reached("{name}"); }}\n' for name in selected),
            encoding="utf-8")
        subprocess.run([compiler, "-shared", "-fPIC", "-O1", "-w", str(source), "-o",
                        str(directory / library)], check=True)
        counts[library] = len(selected)
    return counts


def run_headless_boot(libraries: Path, product: Mapping[str, Any], output: Path, *,
                      game_files: Path, gl_stubs: Path, timeout: int = 120,
                      compiler: str = "gcc") -> dict[str, Any]:
    """Build the headless harness and boot the product to its first EGL call."""

    from .sr_product import product_link_order

    output.mkdir(parents=True)
    harness = output / "headless_boot"
    subprocess.run([compiler, "-std=c11", "-O1", "-Wall", "-Wextra", "-Werror",
                    f"-I{PLATFORM_SOURCES}", str(PLATFORM_SOURCES / "tests" / "headless_boot.c"),
                    "-ldl", "-o", str(harness)], check=True)
    data = output / "data"
    data.mkdir()
    order = [product["runtime_owner"], *(n for n in product_link_order(product)
                                         if n != product["runtime_owner"])]
    env = dict(os.environ, LD_LIBRARY_PATH=f"{libraries}:{gl_stubs}")
    try:
        result = subprocess.run([str(harness), str(libraries), str(game_files), str(data),
                                 str(timeout), *order], cwd=str(output), env=env,
                                check=False, capture_output=True, text=True, timeout=timeout + 30)
    except subprocess.TimeoutExpired:
        result = subprocess.CompletedProcess([], -14, "", "harness timeout")
    (output / "stdout.log").write_text(result.stdout, encoding="utf-8")
    (output / "stderr.log").write_text(result.stderr, encoding="utf-8")
    reached = re.search(r"first_platform_call=(\S+) misses=(\d+)", result.stdout)
    failure = re.search(r"armport-platform: FAIL reason=(\S+) name=(.*)", result.stderr)
    misses = sorted(set(re.findall(r"armport-platform: miss (\S+ .*)", result.stderr)))
    return {
        "schema": "armport_sr_linux_headless_v1",
        "decision": "PASS" if result.returncode == 0 and reached else "FAIL",
        "exit": result.returncode,
        "first_platform_call": reached.group(1) if reached else "",
        "platform_misses": int(reached.group(2)) if reached else len(misses),
        "miss_names": misses[:20],
        "platform_failure": f"{failure.group(1)} {failure.group(2)}" if failure else "",
    }

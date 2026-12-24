"""SR-D3 HLE_NATIVE construction and Linux semantic gate."""

from __future__ import annotations

import shutil
import subprocess
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, Final

from elftools.elf.elffile import ELFFile

from .errors import InputError, ToolchainError
from .io import read_json, write_json
from .sr_product import load_product_profile, product_link_order, safe_library_name, validate_product_profile


HLE_SOURCES: Final = (
    "sr_hle_core.c", "sr_hle_format.c", "sr_hle_syscall.c", "sr_hle_thread.c",
    "sr_hle_width.c", "sr_unity_drag.c", "sr_unity_text.c", "sr_unity_words.c", "sr_unity_words.h", "sr_opensl.c", "sr_opensl.S",
)


def build_sr_hle_linux_gate(output: Path, *, defines: tuple[str, ...] = ()) -> Path:
    compiler = shutil.which("gcc")
    if compiler is None:
        raise ToolchainError("SR_D3_COMPILER_MISSING: gcc")
    root = Path(__file__).resolve().parents[2]
    native = root / "native" / "sr_hle"
    runtime = root / "native" / "sr_runtime"
    output = output.resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    command = [
        compiler, "-std=c11", "-D_GNU_SOURCE", "-march=armv8-a", "-O2",
        "-fno-builtin", "-fvisibility=hidden", "-Wall", "-Wextra", "-Werror",
        "-pthread", *(f"-D{value}" for value in defines), "-I", str(runtime), "-I", str(native),
        *(str(native / source) for source in HLE_SOURCES),
        str(native / "tests" / "hle_linux_tests.c"), "-Wl,--wrap=dlopen", "-rdynamic", "-ldl", "-o", str(output),
    ]
    completed = subprocess.run(command, check=False, capture_output=True, text=True)
    if completed.returncode:
        detail = next((line.strip() for line in completed.stderr.splitlines() if line.strip()),
                      "native HLE build failed")
        raise ToolchainError(f"SR_D3_BUILD_FAILED: {detail}")
    return output


def run_sr_hle_linux_gate(output_dir: Path) -> dict[str, object]:
    output_dir.mkdir(parents=True, exist_ok=True)
    binary = build_sr_hle_linux_gate(output_dir / "sr-d3-linux-gate")
    completed = subprocess.run([str(binary)], check=False, capture_output=True,
                               text=True, timeout=60)
    if completed.returncode or "SR-D3 Linux HLE gate PASS" not in completed.stdout:
        detail = (completed.stderr or completed.stdout).strip()[:1000]
        raise ToolchainError(f"SR_D3_GATE_FAILED: {detail}")
    report: dict[str, object] = {
        "schema": "armport_sr_d3_linux_gate_v1", "decision": "PASS", "cases": 21,
        "families": ["allocator_errno", "format_register_stack", "format_reject_n", "format_stray_percent",
                     "guest_va_list", "scanf", "width_overflow", "mutex_side_table",
                     "pthread_tls", "pthread_create", "syscall_svc", "time_layouts",
                     "width_functions", "attr_cond_side_tables", "dispatch_near_miss",
                     "signal_handle_near_miss", "sigaction_bionic_layout", "ioctl_payloads",
                     "guest_cpuinfo", "dlopen_arguments", "opensl_guest_host_abi"],
    }
    write_json(output_dir / "linux-gate.json", report)
    return report


def link_linux_thunk_fixture(
    kit: Path, output: Path, product: Mapping[str, Any], flags: Sequence[str],
    runtime_sources: Sequence[Path], *, error_code: str, overlay_sources: Sequence[str] = (),
) -> None:
    """Link the generated thunks against one runtime in profile dependency order."""
    validate_product_profile(product)
    libraries = {item["name"]: item for item in product["libraries"]}
    owner = product["runtime_owner"]
    output.mkdir(parents=True)
    generated = ("sr_thunks.c", "sr_thunks.S", "sr_trampolines.c", *overlay_sources)
    for name in product_link_order(product):
        directory = kit / safe_library_name(name)
        command = [*flags, "-shared", *(str(directory / source) for source in generated)]
        if name == owner:
            command.extend([*map(str, runtime_sources), "-ldl"])
        dependencies = libraries[name]["dependencies"]
        if dependencies:
            command.extend(["-L", str(output), "-Wl,--no-as-needed", "-Wl,-rpath,$ORIGIN",
                            *(f"-l:{dependency}" for dependency in dependencies)])
        command.extend([f"-Wl,-soname,{name}", "-Wl,-z,max-page-size=16384", "-o", str(output / name)])
        completed = subprocess.run(command, check=False, capture_output=True, text=True)
        if completed.returncode:
            detail = next((line.strip() for line in completed.stderr.splitlines() if line.strip()),
                          "thunk fixture link failed")
            raise ToolchainError(f"{error_code}: {name}: {detail}")


def audit_sr_hle_linkage(kit: Path, libraries: Path, report_path: Path, *,
                         target: str, product: Mapping[str, Any] | None = None) -> dict[str, object]:
    plan = read_json(kit / "thunk-plan.json")
    legacy_fixture = product is None
    if product is None:
        product = load_product_profile()
    validate_product_profile(product)
    owner = product["runtime_owner"]
    names = {item["name"] for item in product["libraries"]}
    native_slots = [item for item in plan["trampolines"] if item["implementation"] == "native_runtime"]
    native_symbols = {
        str(item["symbol"]) for item in native_slots
    }
    importers = {item["image"] for item in native_slots} - {owner}
    if (legacy_fixture and len(native_symbols) != 23) or not importers <= names:
        raise InputError("SR_D3_AUDIT: HLE_NATIVE symbol coverage differs")
    providers = []
    dispatch_importers = set()
    importer_native_plt = 0
    runtime_host_plt = 0
    helper_exports = 0
    alignment_violations = 0
    for name in sorted(names):
        path = libraries / name
        if not path.is_file():
            raise InputError(f"SR_D3_AUDIT: missing {name}")
        with path.open("rb") as handle:
            elf = ELFFile(handle)
            if elf["e_machine"] != "EM_AARCH64" or elf["e_type"] != "ET_DYN":
                raise InputError(f"SR_D3_AUDIT: invalid ELF {name}")
            alignment_violations += sum(
                segment["p_type"] == "PT_LOAD" and int(segment["p_align"]) < 16384
                for segment in elf.iter_segments()
            )
            dynsym = elf.get_section_by_name(".dynsym")
            if dynsym is None:
                raise InputError(f"SR_D3_AUDIT: no dynamic symbols in {name}")
            symbols = list(dynsym.iter_symbols())
            providers.extend(name for symbol in symbols if symbol.name == "sr_rt_hle_dispatch" and
                             symbol["st_shndx"] != "SHN_UNDEF")
            helper_exports += sum(symbol.name.startswith("sr_hle_") for symbol in symbols)
            plt: set[str] = set()
            for section in elf.iter_sections():
                if section.name not in {".rela.plt", ".rel.plt"}:
                    continue
                symbol_table = elf.get_section(section["sh_link"])
                plt.update(symbol_table.get_symbol(reloc["r_info_sym"]).name
                           for reloc in section.iter_relocations())
            if name != owner:
                if "sr_rt_hle_dispatch" in plt:
                    dispatch_importers.add(name)
                importer_native_plt += len(native_symbols & plt)
            else:
                runtime_host_plt += len(native_symbols & plt)
    if (providers != [owner] or not importers <= dispatch_importers
            or (legacy_fixture and len(dispatch_importers) != 1)
            or importer_native_plt or helper_exports or alignment_violations):
        raise InputError("SR_D3_AUDIT: HLE ownership or linkage differs")
    report: dict[str, object] = {
        "schema": "armport_sr_d3_link_audit_v1", "decision": "PASS", "target": target,
        "native_symbols": len(native_symbols), "native_slots": len(native_slots),
        "dispatch_providers": len(providers), "importer_dispatch_plt": len(dispatch_importers),
        "importer_native_plt": importer_native_plt,
        "runtime_host_plt": runtime_host_plt,
        "hidden_helper_exports": helper_exports,
        "load_alignment_violations": alignment_violations,
    }
    if legacy_fixture:
        report["mbexp_dispatch_plt"] = len(dispatch_importers)
    write_json(report_path, report)
    return report


def run_sr_hle_linux_link_gate(kit: Path, output: Path, *,
                              product: Mapping[str, Any] | None = None) -> dict[str, object]:
    compiler = shutil.which("gcc")
    if compiler is None:
        raise ToolchainError("SR_D3_COMPILER_MISSING: gcc")
    root = Path(__file__).resolve().parents[2]
    native, runtime = root / "native/sr_hle", root / "native/sr_runtime"
    flags = [compiler, "-std=c11", "-D_GNU_SOURCE", "-march=armv8-a", "-O2",
             "-fno-builtin", "-fPIC", "-fvisibility=hidden", "-Wall", "-Wextra",
             "-Werror", "-pthread", "-I", str(runtime), "-I", str(native)]
    profile = load_product_profile() if product is None else product
    link_linux_thunk_fixture(kit, output, profile, flags, [native / name for name in HLE_SOURCES],
                             error_code="SR_D3_LINK_FAILED")
    return audit_sr_hle_linkage(kit, output, output / "link-audit.json",
                                target="linux-aarch64", product=product)

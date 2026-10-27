"""SR-D3 HLE_NATIVE construction and Linux semantic gate."""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path
from typing import Final

from elftools.elf.elffile import ELFFile

from .errors import InputError, ToolchainError
from .io import read_json, write_json


HLE_SOURCES: Final = (
    "sr_hle_core.c", "sr_hle_format.c", "sr_hle_syscall.c", "sr_hle_thread.c",
    "sr_hle_width.c", "sr_opensl.c", "sr_opensl.S",
)


def build_sr_hle_linux_gate(output: Path) -> Path:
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
        "-pthread", "-I", str(runtime), "-I", str(native),
        *(str(native / source) for source in HLE_SOURCES),
        str(native / "tests" / "hle_linux_tests.c"), "-ldl", "-o", str(output),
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
        "schema": "armport_sr_d3_linux_gate_v1", "decision": "PASS", "cases": 20,
        "families": ["allocator_errno", "format_register_stack", "format_reject_n", "format_stray_percent",
                     "guest_va_list", "scanf", "width_overflow", "mutex_side_table",
                     "pthread_tls", "pthread_create", "syscall_svc", "time_layouts",
                     "width_functions", "attr_cond_side_tables", "dispatch_near_miss",
                     "signal_handle_near_miss", "sigaction_bionic_layout", "ioctl_payloads",
                     "guest_cpuinfo", "opensl_guest_host_abi"],
    }
    write_json(output_dir / "linux-gate.json", report)
    return report


def _link_linux_product_fixture(kit: Path, output: Path) -> None:
    compiler = shutil.which("gcc")
    if compiler is None:
        raise ToolchainError("SR_D3_COMPILER_MISSING: gcc")
    root = Path(__file__).resolve().parents[2]
    native = root / "native" / "sr_hle"
    runtime = root / "native" / "sr_runtime"
    output.mkdir(parents=True)
    flags = [compiler, "-std=c11", "-D_GNU_SOURCE", "-march=armv8-a", "-O2",
             "-fno-builtin", "-fPIC", "-fvisibility=hidden", "-Wall", "-Wextra",
             "-Werror", "-pthread", "-I", str(runtime), "-I", str(native)]
    fmod = kit / "libfmodex_so"
    mbexp = kit / "libMBExpMobile_so"
    commands = [
        [*flags, "-shared", str(fmod / "sr_thunks.c"), str(fmod / "sr_thunks.S"),
         str(fmod / "sr_trampolines.c"), *(str(native / source) for source in HLE_SOURCES),
         "-ldl", "-Wl,-soname,libfmodex.so", "-Wl,-z,max-page-size=16384",
         "-o", str(output / "libfmodex.so")],
        [*flags, "-shared", str(mbexp / "sr_thunks.c"), str(mbexp / "sr_thunks.S"),
         str(mbexp / "sr_trampolines.c"), "-L", str(output), "-Wl,--no-as-needed",
         "-Wl,-rpath,$ORIGIN", "-l:libfmodex.so", "-Wl,-soname,libMBExpMobile.so",
         "-Wl,-z,max-page-size=16384", "-o", str(output / "libMBExpMobile.so")],
    ]
    for command in commands:
        completed = subprocess.run(command, check=False, capture_output=True, text=True)
        if completed.returncode:
            detail = next((line.strip() for line in completed.stderr.splitlines() if line.strip()),
                          "HLE product fixture link failed")
            raise ToolchainError(f"SR_D3_LINK_FAILED: {detail}")


def audit_sr_hle_linkage(kit: Path, libraries: Path, report_path: Path, *,
                         target: str) -> dict[str, object]:
    plan = read_json(kit / "thunk-plan.json")
    native_symbols = {
        str(item["symbol"]) for item in plan["trampolines"]
        if item["implementation"] == "native_runtime"
    }
    if len(native_symbols) != 23:
        raise InputError("SR_D3_AUDIT: HLE_NATIVE symbol coverage differs")
    providers = 0
    mb_dispatch_plt = 0
    importer_native_plt = 0
    runtime_host_plt = 0
    helper_exports = 0
    alignment_violations = 0
    for name in ("libfmodex.so", "libMBExpMobile.so"):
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
            providers += sum(symbol.name == "sr_rt_hle_dispatch" and
                             symbol["st_shndx"] != "SHN_UNDEF" for symbol in symbols)
            helper_exports += sum(symbol.name.startswith("sr_hle_") for symbol in symbols)
            plt: set[str] = set()
            for section in elf.iter_sections():
                if section.name not in {".rela.plt", ".rel.plt"}:
                    continue
                symbol_table = elf.get_section(section["sh_link"])
                plt.update(symbol_table.get_symbol(reloc["r_info_sym"]).name
                           for reloc in section.iter_relocations())
            if name == "libMBExpMobile.so":
                mb_dispatch_plt = int("sr_rt_hle_dispatch" in plt)
                importer_native_plt += len(native_symbols & plt)
            else:
                runtime_host_plt += len(native_symbols & plt)
    if (providers, mb_dispatch_plt, importer_native_plt,
            helper_exports, alignment_violations) != (1, 1, 0, 0, 0):
        raise InputError("SR_D3_AUDIT: HLE ownership or linkage differs")
    report: dict[str, object] = {
        "schema": "armport_sr_d3_link_audit_v1", "decision": "PASS", "target": target,
        "native_symbols": len(native_symbols), "native_slots": sum(
            item["implementation"] == "native_runtime" for item in plan["trampolines"]),
        "dispatch_providers": providers, "mbexp_dispatch_plt": mb_dispatch_plt,
        "importer_native_plt": importer_native_plt,
        "runtime_host_plt": runtime_host_plt,
        "hidden_helper_exports": helper_exports,
        "load_alignment_violations": alignment_violations,
    }
    write_json(report_path, report)
    return report


def run_sr_hle_linux_link_gate(kit: Path, output: Path) -> dict[str, object]:
    _link_linux_product_fixture(kit, output)
    return audit_sr_hle_linkage(kit, output, output / "link-audit.json",
                                target="linux-aarch64")

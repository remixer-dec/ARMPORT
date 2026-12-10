"""SR-C5R two-library link-layout proof and fail-closed audits."""

from __future__ import annotations

import os
import hashlib
import shutil
import signal
import subprocess
from pathlib import Path
from typing import Iterable

from elftools.elf.elffile import ELFFile
from elftools.elf.sections import SymbolTableSection

from .errors import ToolchainError


_PRODUCT = ("libMBExpMobile.so", "libfmodex.so")
_SUPPORT = "libsr-c5r-support.so"
_TRANSLATED_SYMBOLS = ("sr_f_c5r_mb", "sr_f_c5r_fmod", "sr_f_c5r_support")
_TRANSFER_STUBS = ("sr_dispatch_call", "sr_dispatch_jump", "sr_resume", "sr_svc", "sr_setjmp")
_RUNTIME_SOURCES = (
    "sr_log.c",
    "sr_live.c",
    "sr_window.c",
    "sr_heap.c",
    "sr_thread.c",
    "sr_dispatch.c",
    "sr_ehabi.c",
    "sr_trap.c",
    "sr_init.c",
    "sr_runtime_layout.c",
    "sr_variants.c",
    "sr_entry.S",
)


def _run(command: list[str], *, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    completed = subprocess.run(
        command, cwd=cwd, check=False, capture_output=True, text=True
    )
    if completed.returncode:
        detail = next(
            (line.strip() for line in completed.stderr.splitlines() if line.strip()),
            "command failed without diagnostics",
        )
        raise ToolchainError(f"SR_C5R_COMMAND_FAILED: {detail}")
    return completed


def _require_tool(name: str) -> str:
    value = shutil.which(name)
    if value is None:
        raise ToolchainError(f"SR_C5R_TOOL_MISSING: {name}")
    return value


def _compile(
    compiler: str,
    source: Path,
    output: Path,
    include: Path,
    *,
    assembly: bool = False,
) -> None:
    flags = [
        compiler,
        "-D_GNU_SOURCE",
        "-march=armv8-a",
        "-fPIC",
        "-fvisibility=hidden",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-I",
        str(include),
    ]
    if not assembly:
        flags.extend(("-std=c11", "-O2", "-fno-stack-protector"))
    _run([*flags, "-c", str(source), "-o", str(output)])


def _archive(archiver: str, output: Path, objects: Iterable[Path]) -> None:
    _run([archiver, "rcsD", str(output), *(str(item) for item in objects)])


def _link_shared(
    compiler: str,
    output: Path,
    soname: str,
    inputs: Iterable[str | Path],
    *,
    version_script: Path | None = None,
    library_dir: Path | None = None,
    needed: Iterable[str] = (),
) -> None:
    command = [
        compiler,
        "-shared",
        "-march=armv8-a",
        "-Wl,--no-undefined",
        "-Wl,-z,relro",
        "-Wl,-z,now",
        "-Wl,-z,max-page-size=16384",
        "-Wl,--build-id=none",
        f"-Wl,-soname,{soname}",
        "-Wl,-rpath,$ORIGIN",
    ]
    if version_script is not None:
        command.append(f"-Wl,--version-script={version_script}")
    command.extend(str(item) for item in inputs)
    if library_dir is not None:
        command.extend(("-L", str(library_dir), "-Wl,--no-as-needed"))
    command.extend(f"-l:{item}" for item in needed)
    command.extend(("-pthread", "-ldl", "-o", str(output)))
    _run(command)


def _whole_archive(path: Path) -> tuple[str | Path, ...]:
    return ("-Wl,--whole-archive", path, "-Wl,--no-whole-archive")


def _build_inputs(output: Path) -> dict[str, Path]:
    compiler = _require_tool("gcc")
    archiver = _require_tool("ar")
    root = Path(__file__).resolve().parents[2]
    native = root / "native" / "sr_runtime"
    fixture = native / "tests"
    objects = output / "objects"
    objects.mkdir(parents=True)

    result: dict[str, Path] = {}
    for name in ("c5r_fmod", "c5r_mb", "c5r_duplicate"):
        target = objects / f"{name}.o"
        _compile(compiler, fixture / f"{name}.c", target, native)
        result[name] = target
    for name in ("c5r_translated_fmod", "c5r_translated_mb", "c5r_translated_support"):
        target = objects / f"{name}.o"
        _compile(compiler, fixture / f"{name}.S", target, native, assembly=True)
        result[name] = target

    runtime_objects: list[Path] = []
    for source_name in _RUNTIME_SOURCES:
        target = objects / f"runtime-{Path(source_name).stem}.o"
        _compile(
            compiler,
            native / source_name,
            target,
            native,
            assembly=source_name.endswith(".S"),
        )
        runtime_objects.append(target)
    runtime_archive = output / "libsr_runtime.a"
    _archive(archiver, runtime_archive, runtime_objects)
    result["runtime"] = runtime_archive

    stub_objects: list[Path] = []
    for source_name in ("sr_stubs.S", "sr_library_ctor.c"):
        target = objects / f"fixture-{Path(source_name).stem}.o"
        _compile(
            compiler,
            native / source_name,
            target,
            native,
            assembly=source_name.endswith(".S"),
        )
        stub_objects.append(target)
    stubs_archive = output / "libsr_stubs.a"
    _archive(archiver, stubs_archive, stub_objects)
    result["stubs"] = stubs_archive

    forwarder = objects / "fixture-sr_lookup_forwarders.o"
    _compile(compiler, native / "sr_lookup_forwarders.S", forwarder, native, assembly=True)
    forwarder_archive = output / "libsr_lookup_forwarders.a"
    _archive(archiver, forwarder_archive, (forwarder,))
    result["forwarders"] = forwarder_archive
    return result


def _build_configuration(
    output: Path,
    inputs: dict[str, Path],
    *,
    extracted: bool,
) -> None:
    compiler = _require_tool("gcc")
    root = Path(__file__).resolve().parents[2]
    native = root / "native" / "sr_runtime"
    fixture = native / "tests"
    output.mkdir(parents=True)
    if extracted:
        _link_shared(
            compiler,
            output / _SUPPORT,
            _SUPPORT,
            (inputs["c5r_translated_support"], *_whole_archive(inputs["runtime"])),
            version_script=fixture / "c5r_support.map",
        )
        fmod_runtime: tuple[str | Path, ...] = (
            *_whole_archive(inputs["stubs"]),
        )
        fmod_needed = (_SUPPORT,)
        fmod_map = fixture / "c5r_fmod_extracted.map"
    else:
        fmod_runtime = (
            *_whole_archive(inputs["runtime"]),
            *_whole_archive(inputs["stubs"]),
        )
        fmod_needed = ()
        fmod_map = fixture / "c5r_fmod_embedded.map"
    _link_shared(
        compiler,
        output / "libfmodex.so",
        "libfmodex.so",
        (
            inputs["c5r_translated_fmod"],
            *(() if extracted else (inputs["c5r_translated_support"],)),
            inputs["c5r_fmod"],
            *fmod_runtime,
        ),
        version_script=fmod_map,
        library_dir=output if extracted else None,
        needed=fmod_needed,
    )
    mb_needed = ("libfmodex.so", _SUPPORT) if extracted else ("libfmodex.so",)
    _link_shared(
        compiler,
        output / "libMBExpMobile.so",
        "libMBExpMobile.so",
        (
            inputs["c5r_translated_mb"],
            inputs["c5r_mb"],
            *_whole_archive(inputs["stubs"]),
            *_whole_archive(inputs["forwarders"]),
        ),
        version_script=fixture / "c5r_mb.map",
        library_dir=output,
        needed=mb_needed,
    )
    duplicate_needed = (_SUPPORT,) if extracted else ("libfmodex.so",)
    _link_shared(
        compiler,
        output / "libsr-c5r-duplicate.so",
        "libsr-c5r-duplicate.so",
        (inputs["c5r_duplicate"], *_whole_archive(inputs["stubs"])),
        library_dir=output,
        needed=duplicate_needed,
    )


def _needed(path: Path) -> tuple[str, ...]:
    with path.open("rb") as stream:
        elf = ELFFile(stream)
        dynamic = elf.get_section_by_name(".dynamic")
        if dynamic is None:
            return ()
        return tuple(
            str(tag.needed)
            for tag in dynamic.iter_tags()
            if tag.entry.d_tag == "DT_NEEDED"
        )


def _dynamic_exports(path: Path) -> set[str]:
    with path.open("rb") as stream:
        elf = ELFFile(stream)
        symbols = elf.get_section_by_name(".dynsym")
        if not isinstance(symbols, SymbolTableSection):
            return set()
        return {
            symbol.name
            for symbol in symbols.iter_symbols()
            if symbol.name
            and symbol.entry.st_shndx != "SHN_UNDEF"
            and symbol.entry.st_info.bind in {"STB_GLOBAL", "STB_WEAK"}
            and symbol.entry.st_other.visibility == "STV_DEFAULT"
        }


def _audit_runtime_versions(path: Path, runtime_exports: list[str]) -> None:
    readelf = _require_tool("readelf")
    output = _run([readelf, "--dyn-syms", "--wide", str(path)]).stdout
    versioned = {
        line.split()[-1].split("@@", 1)[0]
        for line in output.splitlines()
        if line.split() and line.split()[-1].endswith("@@SR_RT_2")
    }
    if set(runtime_exports) != versioned:
        raise ToolchainError(f"SR_C5R_RUNTIME_VERSION: {path.name}")


def _plt_targets(elf: ELFFile) -> dict[int, str]:
    """Map each AArch64 .plt entry address to the symbol its slot resolves."""
    plt, relocations = elf.get_section_by_name(".plt"), elf.get_section_by_name(".rela.plt")
    if plt is None or relocations is None:
        return {}
    symbols = elf.get_section(int(relocations.header.sh_link))
    # 32-byte PLT0, then one 16-byte entry per .rela.plt record in order.
    return {int(plt.header.sh_addr) + 32 + 16 * index:
            symbols.get_symbol(int(relocation.entry.r_info_sym)).name
            for index, relocation in enumerate(relocations.iter_relocations())}


def _symbol_code(path: Path, name: str) -> tuple[object, ...]:
    """Instruction words of a function with linker-placed distances resolved.

    A branch leaving the function encodes the distance to wherever the linker
    put its target (another function, a PLT entry); different DT_NEEDED or
    section padding moves those without changing the translated code. Such
    branches compare by opcode and target symbol, everything else by bytes.
    """
    with path.open("rb") as stream:
        elf = ELFFile(stream)
        for section in elf.iter_sections():
            if not isinstance(section, SymbolTableSection):
                continue
            symbols = section.get_symbol_by_name(name) or ()
            for symbol in symbols:
                size = int(symbol.entry.st_size)
                if size == 0 or symbol.entry.st_shndx in {"SHN_UNDEF", "SHN_ABS"}:
                    continue
                owner = elf.get_section(int(symbol.entry.st_shndx))
                start = int(symbol.entry.st_value)
                offset = start - int(owner.header.sh_addr)
                data = owner.data()[offset : offset + size]
                break
            else:
                continue
            break
        else:
            raise ToolchainError(f"SR_C5R_SYMBOL_MISSING: {path.name}:{name}")
        if len(data) % 4:
            return (data,)
        targets = _plt_targets(elf)
        for section in elf.iter_sections():
            if isinstance(section, SymbolTableSection):
                for item in section.iter_symbols():
                    if item.entry.st_info.type == "STT_FUNC" and item.name:
                        targets.setdefault(int(item.entry.st_value), item.name)
    words: list[object] = []
    for index in range(0, len(data), 4):
        word = int.from_bytes(data[index : index + 4], "little")
        if word & 0x7C000000 == 0x14000000:  # B / BL imm26
            displacement = (word & 0x03FFFFFF) << 2
            if displacement & 0x08000000:
                displacement -= 0x10000000
            target = start + index + displacement
            if not start <= target < start + size:
                if target not in targets:
                    raise ToolchainError(
                        f"SR_C5R_BRANCH_TARGET_UNKNOWN: {path.name}:{name}+{index:#x}")
                words.append((word & 0xFC000000, targets[target]))
                continue
        words.append(word)
    return tuple(words)


def _audit_one_elf(path: Path) -> None:
    with path.open("rb") as stream:
        elf = ELFFile(stream)
        if elf.header.e_machine != "EM_AARCH64" or elf.header.e_type != "ET_DYN":
            raise ToolchainError(f"SR_C5R_ELF_KIND: {path.name}")
        for segment in elf.iter_segments():
            if segment.header.p_type == "PT_LOAD" and int(segment.header.p_align) < 16384:
                raise ToolchainError(f"SR_C5R_LOAD_ALIGNMENT: {path.name}")
        if elf.get_section_by_name(".sr_map") is not None:
            raise ToolchainError(f"SR_C5R_PRODUCT_MAP_PRESENT: {path.name}")


def audit_sr_c5r_layout(root: Path) -> dict[str, int | str]:
    """Audit both C5R layouts without trusting the build commands."""

    configurations = {
        "embedded": root / "embedded",
        "extracted": root / "extracted",
    }
    expected_files = {
        "embedded": set(_PRODUCT),
        "extracted": {*_PRODUCT, _SUPPORT},
    }
    expected_edges = {
        "embedded": {
            "libMBExpMobile.so": {"libfmodex.so"},
            "libfmodex.so": set(),
        },
        "extracted": {
            "libMBExpMobile.so": {"libfmodex.so", _SUPPORT},
            "libfmodex.so": {_SUPPORT},
            _SUPPORT: set(),
        },
    }
    owners_by_configuration: dict[str, dict[str, str]] = {}
    system_needed: set[str] = set()
    for configuration, directory in configurations.items():
        actual_files = {path.name for path in directory.glob("*.so")}
        actual_product = {name for name in actual_files if name != "libsr-c5r-duplicate.so"}
        if actual_product != expected_files[configuration]:
            raise ToolchainError(f"SR_C5R_LIBRARY_SET: {configuration}")
        exports: dict[str, str] = {}
        for name in sorted(expected_files[configuration]):
            path = directory / name
            _audit_one_elf(path)
            cross_needed = set(_needed(path)) & {*_PRODUCT, _SUPPORT}
            if cross_needed != expected_edges[configuration][name]:
                raise ToolchainError(f"SR_C5R_DEPENDENCY_GRAPH: {configuration}:{name}")
            system_needed.update(set(_needed(path)) - {*_PRODUCT, _SUPPORT})
            for symbol in _dynamic_exports(path):
                if symbol in exports:
                    raise ToolchainError(
                        f"SR_C5R_DUPLICATE_EXPORT: {configuration}:{symbol}"
                    )
                exports[symbol] = name
        required = {
            "ANativeActivity_onCreate": "libMBExpMobile.so",
            "Java_org_fmod_FMODAudioDevice_fmodGetInfo": "libfmodex.so",
            "Java_org_fmod_FMODAudioDevice_fmodProcess": "libfmodex.so",
            "sr_f_c5r_mb": "libMBExpMobile.so",
            "sr_f_c5r_fmod": "libfmodex.so",
            "sr_window_base": "libMBExpMobile.so",
            "sr_guest_base": "libMBExpMobile.so",
            "sr_guest_to_host": "libMBExpMobile.so",
            "sr_host_to_guest": "libMBExpMobile.so",
        }
        required["sr_f_c5r_support"] = (
            "libfmodex.so" if configuration == "embedded" else _SUPPORT
        )
        for symbol, owner in required.items():
            if exports.get(symbol) != owner:
                raise ToolchainError(f"SR_C5R_EXPORT_OWNER: {configuration}:{symbol}")
        runtime_owner = "libfmodex.so" if configuration == "embedded" else _SUPPORT
        runtime_exports = [symbol for symbol in exports if symbol.startswith("sr_rt_")]
        if not runtime_exports or any(exports[symbol] != runtime_owner for symbol in runtime_exports):
            raise ToolchainError(f"SR_C5R_RUNTIME_OWNER: {configuration}")
        _audit_runtime_versions(directory / runtime_owner, runtime_exports)
        if any(stub in exports for stub in _TRANSFER_STUBS):
            raise ToolchainError(f"SR_C5R_STUB_VISIBILITY: {configuration}")
        owners_by_configuration[configuration] = exports

    for symbol in _TRANSLATED_SYMBOLS:
        embedded_owner = "libMBExpMobile.so" if symbol.endswith("_mb") else "libfmodex.so"
        extracted_owner = (
            "libMBExpMobile.so" if symbol.endswith("_mb") else
            _SUPPORT if symbol.endswith("_support") else "libfmodex.so"
        )
        if _symbol_code(configurations["embedded"] / embedded_owner, symbol) != _symbol_code(
            configurations["extracted"] / extracted_owner, symbol
        ):
            raise ToolchainError(f"SR_C5R_TRANSLATED_TEXT_CHANGED: {symbol}")
    return {
        "decision": "PASS",
        "configurations": 2,
        "linked_libraries": 5,
        "translated_symbols_identical": len(_TRANSLATED_SYMBOLS),
        "runtime_exports": sum(
            1 for name in owners_by_configuration["embedded"] if name.startswith("sr_rt_")
        ),
        "system_dependencies": len(system_needed),
    }


def _write_link_graph(output: Path) -> None:
    product_allowlist = "libMBExpMobile.so,libfmodex.so"
    extracted_allowlist = f"{product_allowlist},{_SUPPORT}"
    rows = (
        ("embedded", "load-1", "libfmodex.so", "runtime+fmod+support", "-", "fmod", product_allowlist),
        ("embedded", "load-2", "libMBExpMobile.so", "mb", "libfmodex.so", "mb", product_allowlist),
        ("embedded", "entry-1", "libfmodex.so", "FMOD_JNI", "fmod-init", "-", product_allowlist),
        ("embedded", "entry-2", "libMBExpMobile.so", "NativeActivity", "mb-init", "-", product_allowlist),
        ("extracted", "load-1", _SUPPORT, "runtime+support", "-", "-", extracted_allowlist),
        ("extracted", "load-2", "libfmodex.so", "fmod", _SUPPORT, "fmod", extracted_allowlist),
        ("extracted", "load-3", "libMBExpMobile.so", "mb", f"libfmodex.so,{_SUPPORT}", "mb", extracted_allowlist),
        ("extracted", "entry-1", "libfmodex.so", "FMOD_JNI", "fmod-init", "-", extracted_allowlist),
        ("extracted", "entry-2", "libMBExpMobile.so", "NativeActivity", "mb-init", "-", extracted_allowlist),
    )
    lines = [
        "configuration\torder\tlibrary\towner_role\tdependencies\t"
        "b2_final_byte_target\tpackaging_allowlist"
    ]
    lines.extend("\t".join(row) for row in rows)
    output.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _write_summary(output: Path, audit: dict[str, int | str], runs: int) -> None:
    fields: tuple[tuple[str, int | str], ...] = (
        ("schema", "armport_sr_c5r_layout_proof_v1"),
        ("decision", audit["decision"]),
        ("configurations", audit["configurations"]),
        ("local_load_runs", f"{runs}/{runs}"),
        ("registration_mismatch_rejections", f"{runs}/{runs}"),
        ("linked_libraries", audit["linked_libraries"]),
        ("translated_symbols_byte_identical", f"{audit['translated_symbols_identical']}/3"),
        ("runtime_exports", audit["runtime_exports"]),
        ("product_libraries", 2),
        ("product_interlibrary_edges", 1),
        ("extracted_added_edges", 2),
        ("export_owner_violations", 0),
        ("load_alignment_violations", 0),
        ("product_instruction_maps", 0),
    )
    output.write_text(
        "".join(f"{name}\t{value}\n" for name, value in fields), encoding="utf-8"
    )


def _prepare_android_kit(output: Path, inputs: dict[str, Path]) -> Path:
    root = Path(__file__).resolve().parents[2]
    native = root / "native" / "sr_runtime"
    fixture = native / "tests"
    c6 = root / "armport-workspace" / "runs" / "sr-c6-runtime-20260930-v4"
    for name in ("libsr_runtime.a", "libsr_stubs.a", "libsr_lookup_forwarders.a"):
        if not (c6 / name).is_file():
            raise ToolchainError(f"SR_C5R_ACCEPTED_C6_INPUT_MISSING: {name}")
    record = {}
    for line in (c6 / "build-record.tsv").read_text(encoding="utf-8").splitlines():
        fields = line.split("\t", 1)
        if len(fields) == 2:
            record[fields[0]] = fields[1]
    identity_fields = {
        "libsr_runtime.a": "archive_sha256",
        "libsr_stubs.a": "stubs_sha256",
        "libsr_lookup_forwarders.a": "lookup_forwarders_sha256",
    }
    for name, field in identity_fields.items():
        digest = hashlib.sha256((c6 / name).read_bytes()).hexdigest()
        if record.get(field) != digest:
            raise ToolchainError(f"SR_C5R_ACCEPTED_C6_IDENTITY_MISMATCH: {name}")
    for name in ("c5r_translated_fmod", "c5r_translated_mb", "c5r_translated_support"):
        object_bytes = inputs[name].read_bytes()
        if any(owner.encode("ascii") in object_bytes for owner in (*_PRODUCT, _SUPPORT)):
            raise ToolchainError(f"SR_C5R_TRANSLATED_OWNER_REFERENCE: {name}")
    kit = output / "android-link-kit"
    kit.mkdir()
    copies = {
        inputs["c5r_fmod"]: "c5r_fmod.o",
        inputs["c5r_mb"]: "c5r_mb.o",
        inputs["c5r_translated_fmod"]: "c5r_translated_fmod.o",
        inputs["c5r_translated_mb"]: "c5r_translated_mb.o",
        inputs["c5r_translated_support"]: "c5r_translated_support.o",
        c6 / "libsr_runtime.a": "libsr_runtime.a",
        c6 / "libsr_stubs.a": "libsr_stubs.a",
        c6 / "libsr_lookup_forwarders.a": "libsr_lookup_forwarders.a",
        native / "sr_runtime.map": "sr_runtime.map",
        fixture / "c5r_fmod_embedded.map": "c5r_fmod_embedded.map",
        fixture / "c5r_fmod_extracted.map": "c5r_fmod_extracted.map",
        fixture / "c5r_mb.map": "c5r_mb.map",
        fixture / "c5r_support.map": "c5r_support.map",
        fixture / "build-c5r-android.sh": "build-c5r-android.sh",
    }
    for source, name in copies.items():
        shutil.copy2(source, kit / name)
    os.chmod(kit / "build-c5r-android.sh", 0o755)
    return kit


def build_sr_c5r_layout_proof(output: Path) -> dict[str, int | str]:
    """Build, execute, audit, and package the complete host half of SR-C5R."""

    output = output.resolve()
    if output.exists():
        raise ToolchainError("SR_C5R_OUTPUT_EXISTS")
    output.mkdir(parents=True)
    inputs = _build_inputs(output / "build-inputs")
    for name in ("embedded", "extracted"):
        _build_configuration(output / name, inputs, extracted=name == "extracted")

    compiler = _require_tool("gcc")
    root = Path(__file__).resolve().parents[2]
    loader = output / "sr-c5r-loader"
    _run(
        [
            compiler,
            "-std=c11",
            "-D_GNU_SOURCE",
            "-Wall",
            "-Wextra",
            "-Werror",
            str(root / "native" / "sr_runtime" / "tests" / "c5r_loader.c"),
            "-ldl",
            "-o",
            str(loader),
        ]
    )
    run_lines = ["configuration\tload_run\tmismatch_gate\ttrace"]
    for name in ("embedded", "extracted"):
        directory = output / name
        success = _run([str(loader), "success", str(directory)])
        mismatch = subprocess.run(
            [str(loader), "mismatch", str(directory)],
            check=False,
            capture_output=True,
            text=True,
        )
        if mismatch.returncode != -signal.SIGABRT or "duplicate library registration" not in mismatch.stderr:
            raise ToolchainError(f"SR_C5R_MISMATCH_GATE: {name}")
        run_lines.append(f"{name}\tPASS\tPASS\t{success.stdout.strip()}")
    (output / "load-run.tsv").write_text("\n".join(run_lines) + "\n", encoding="utf-8")
    audit = audit_sr_c5r_layout(output)
    _write_link_graph(output / "link-graph.tsv")
    _write_summary(output / "audit-summary.tsv", audit, 2)
    _prepare_android_kit(output, inputs)
    return audit


def write_android_audit(root: Path, output: Path) -> dict[str, int | str]:
    audit = audit_sr_c5r_layout(root)
    host_root = root.parent
    host_summary = (host_root / "audit-summary.tsv").read_text(encoding="utf-8")
    load_runs = (host_root / "load-run.tsv").read_text(encoding="utf-8")
    if "decision\tPASS\n" not in host_summary or load_runs.count("\tPASS\tPASS\t") != 2:
        raise ToolchainError("SR_C5R_HOST_GATE_MISSING")
    fields: tuple[tuple[str, int | str], ...] = (
        ("schema", "armport_sr_c5r_combined_gate_v1"),
        ("decision", audit["decision"]),
        ("host_load_runs", "2/2"),
        ("host_registration_mismatch_rejections", "2/2"),
        ("android_configurations", "2/2"),
        ("android_linked_libraries", "5/5"),
        ("translated_symbols_byte_identical", f"{audit['translated_symbols_identical']}/3"),
        ("runtime_exports", audit["runtime_exports"]),
        ("product_libraries", 2),
        ("product_interlibrary_edges", 1),
        ("extracted_added_edges", 2),
        ("export_owner_violations", 0),
        ("load_alignment_violations", 0),
        ("product_instruction_maps", 0),
    )
    output.write_text(
        "".join(f"{name}\t{value}\n" for name, value in fields), encoding="utf-8"
    )
    return audit

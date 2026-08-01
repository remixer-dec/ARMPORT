"""Post-link structural and dynamic-policy audit for AArch64 shared objects."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .errors import DependencyError

_SUPPORTED_DYNAMIC_RELOCATIONS = {
    "R_AARCH64_NONE",
    "R_AARCH64_ABS64",
    "R_AARCH64_GLOB_DAT",
    "R_AARCH64_JUMP_SLOT",
    "R_AARCH64_RELATIVE",
}


def audit_linked_elf(
    path: Path,
    *,
    module_plan: dict[str, Any],
    translated_symbols: set[str],
    strict_module: bool,
) -> dict[str, Any]:
    """Audit linked identity, symbols, dynamic state, relocations, and segments."""

    (
        ELFFile,
        SymbolTableSection,
        RelocationSection,
        DynamicSection,
        describe_reloc_type,
    ) = _load_dependencies()
    diagnostics: list[dict[str, Any]] = []
    report: dict[str, Any] = {
        "schema_version": 1,
        "status": "failed",
        "library": str(path),
        "strict_module": strict_module,
    }
    try:
        with path.open("rb") as handle:
            elf = ELFFile(handle)
            if (
                elf.elfclass != 64
                or not elf.little_endian
                or str(elf.header["e_machine"]) != "EM_AARCH64"
                or str(elf.header["e_type"]) != "ET_DYN"
            ):
                diagnostics.append(
                    _diagnostic(
                        "ELF_IDENTITY_INVALID",
                        "output must be a little-endian ELF64 AArch64 ET_DYN",
                    )
                )

            symbols = _symbols(elf, SymbolTableSection)
            report["exports"] = sorted(symbols["exports"])
            report["imports"] = sorted(symbols["imports"])
            report["defined_symbols"] = sorted(symbols["defined"])
            missing_internal = translated_symbols - symbols["defined"]
            for name in sorted(missing_internal):
                diagnostics.append(
                    _diagnostic(
                        "ELF_TRANSLATED_SYMBOL_MISSING",
                        f"translated symbol {name!r} is absent after linking",
                        symbol=name,
                    )
                )

            if strict_module:
                expected_exports = set(module_plan.get("exports", []))
                for name in sorted(expected_exports - symbols["exports"]):
                    diagnostics.append(
                        _diagnostic(
                            "ELF_EXPORT_MISSING",
                            f"required export {name!r} is absent",
                            symbol=name,
                        )
                    )
                for name in sorted(symbols["exports"] - expected_exports):
                    diagnostics.append(
                        _diagnostic(
                            "ELF_EXPORT_UNEXPECTED",
                            f"unexpected public symbol {name!r} was emitted",
                            symbol=name,
                        )
                    )

            arm_only_imports = {
                name
                for name in symbols["imports"]
                if name.startswith("__aeabi_")
                or name
                in {
                    "_Znwj",
                    "_Znaj",
                    "_ZnwjRKSt9nothrow_t",
                    "_ZnajRKSt9nothrow_t",
                }
            }
            for name in sorted(arm_only_imports):
                diagnostics.append(
                    _diagnostic(
                        "ELF_ARM_ONLY_IMPORT_REMAINS",
                        f"ARM-only import {name!r} survived AArch64 lowering",
                        symbol=name,
                    )
                )
            if strict_module:
                allowed_imports = set(module_plan.get("allowed_imports", []))
                for name in sorted(symbols["imports"] - allowed_imports):
                    diagnostics.append(
                        _diagnostic(
                            "ELF_IMPORT_UNEXPECTED",
                            f"unexpected import {name!r} was emitted",
                            symbol=name,
                        )
                    )

            dynamic = _dynamic_state(elf, DynamicSection)
            report["dynamic"] = dynamic
            if strict_module:
                expected_dynamic = module_plan.get("dynamic", {})
                _compare_dynamic(expected_dynamic, dynamic, diagnostics)

            relocations = _relocations(
                elf, RelocationSection, describe_reloc_type
            )
            report["relocations"] = relocations
            for relocation in relocations:
                if relocation["type"] not in _SUPPORTED_DYNAMIC_RELOCATIONS:
                    diagnostics.append(
                        _diagnostic(
                            "ELF_RELOCATION_UNSUPPORTED",
                            f"dynamic relocation {relocation['type']} is unsupported",
                            section=relocation["section"],
                            offset=relocation["offset"],
                            symbol=relocation.get("symbol"),
                        )
                    )
                if relocation["target_executable"]:
                    diagnostics.append(
                        _diagnostic(
                            "ELF_TEXT_RELOCATION",
                            "dynamic relocation targets executable memory",
                            section=relocation["section"],
                            offset=relocation["offset"],
                        )
                    )

            segments = _segments(elf)
            report["segments"] = segments
            load_segments = [item for item in segments if item["type"] == "PT_LOAD"]
            if not load_segments:
                diagnostics.append(
                    _diagnostic("ELF_LOAD_SEGMENTS_MISSING", "output has no PT_LOAD")
                )
            if not any(item["executable"] for item in load_segments):
                diagnostics.append(
                    _diagnostic(
                        "ELF_EXECUTABLE_SEGMENT_MISSING",
                        "output has no executable PT_LOAD",
                    )
                )
            for segment in load_segments:
                if segment["writable"] and segment["executable"]:
                    diagnostics.append(
                        _diagnostic(
                            "ELF_WRITABLE_EXECUTABLE_SEGMENT",
                            "output contains a writable/executable PT_LOAD",
                            virtual_address=segment["virtual_address"],
                        )
                    )
                if segment["file_size"] > segment["memory_size"]:
                    diagnostics.append(
                        _diagnostic(
                            "ELF_LOAD_SIZE_INVALID",
                            "PT_LOAD file size exceeds memory size",
                            virtual_address=segment["virtual_address"],
                        )
                    )
                alignment = int(segment["alignment"])
                if alignment and (
                    int(segment["file_offset"]) - int(segment["virtual_address"])
                ) % alignment:
                    diagnostics.append(
                        _diagnostic(
                            "ELF_LOAD_ALIGNMENT_INVALID",
                            "PT_LOAD offset and virtual address are incongruent",
                            virtual_address=segment["virtual_address"],
                        )
                    )
            stack = next(
                (item for item in segments if item["type"] == "PT_GNU_STACK"),
                None,
            )
            if stack and stack["executable"]:
                diagnostics.append(
                    _diagnostic(
                        "ELF_EXECUTABLE_STACK",
                        "output requests an executable process stack",
                    )
                )

            for section in elf.iter_sections():
                flags = int(section["sh_flags"])
                if str(section["sh_type"]) == "SHT_RELR":
                    diagnostics.append(
                        _diagnostic(
                            "ELF_RELR_UNINSPECTED",
                            "packed RELR relocations are not yet inspected",
                            section=section.name,
                        )
                    )
                if flags & 0x1 and flags & 0x4:
                    diagnostics.append(
                        _diagnostic(
                            "ELF_WRITABLE_EXECUTABLE_SECTION",
                            f"section {section.name} is writable and executable",
                            section=section.name,
                        )
                    )
                if flags & 0x400:
                    diagnostics.append(
                        _diagnostic(
                            "ELF_TLS_UNEXPECTED",
                            f"unexpected TLS section {section.name} was emitted",
                            section=section.name,
                        )
                    )
            if strict_module:
                _check_reconstructed_sections(elf, module_plan, diagnostics)
                actual_initializers = _initializer_symbols(
                    elf, symbols["address_to_name"], relocations
                )
                expected_initializers = [
                    (str(item["section"]), str(item["symbol"]))
                    for item in module_plan.get("initializers", [])
                ]
                if actual_initializers != expected_initializers:
                    diagnostics.append(
                        _diagnostic(
                            "ELF_INITIALIZERS_MISMATCH",
                            "linked initializer set differs from the module plan",
                            expected=sorted(expected_initializers),
                            actual=sorted(actual_initializers),
                        )
                    )
    except (OSError, ValueError, TypeError, KeyError) as error:
        diagnostics.append(
            _diagnostic("ELF_AUDIT_FAILED", f"cannot audit linked ELF: {error}")
        )

    report["diagnostics"] = diagnostics
    report["status"] = "passed" if not diagnostics else "failed"
    return report


def elf_audit_failure(report: dict[str, Any]) -> dict[str, Any]:
    return {
        "function_id": None,
        "status": "elf_audit_failed",
        "reason": "post-link ELF audit failed",
        "diagnostics": report.get("diagnostics", []),
    }


def _symbols(elf: Any, symbol_table_type: Any) -> dict[str, Any]:
    exports: set[str] = set()
    imports: set[str] = set()
    defined: set[str] = set()
    address_to_name: dict[int, tuple[int, str]] = {}
    for section in elf.iter_sections():
        if not isinstance(section, symbol_table_type):
            continue
        dynamic = section.name == ".dynsym"
        for symbol in section.iter_symbols():
            if not symbol.name:
                continue
            name = symbol.name.split("@", 1)[0]
            undefined = symbol["st_shndx"] == "SHN_UNDEF"
            binding = str(symbol["st_info"]["bind"])
            visibility = str(symbol["st_other"]["visibility"])
            public = (
                binding in {"STB_GLOBAL", "STB_WEAK"}
                and visibility in {"STV_DEFAULT", "STV_PROTECTED"}
            )
            if undefined:
                if dynamic and public:
                    imports.add(name)
                continue
            defined.add(name)
            if int(symbol["st_value"]):
                symbol_type = str(symbol["st_info"]["type"])
                priority = 2 if symbol_type == "STT_FUNC" else 1
                address = int(symbol["st_value"])
                if priority > address_to_name.get(address, (0, ""))[0]:
                    address_to_name[address] = (priority, name)
            if dynamic and public:
                exports.add(name)
    return {
        "exports": exports,
        "imports": imports,
        "defined": defined,
        "address_to_name": {
            address: value[1] for address, value in address_to_name.items()
        },
    }


def _dynamic_state(elf: Any, dynamic_type: Any) -> dict[str, Any]:
    result: dict[str, Any] = {
        "present": False,
        "needed": [],
        "soname": None,
        "rpath": [],
        "runpath": [],
        "bind_now": False,
        "text_relocations": False,
        "flags": [],
        "flags_1": [],
    }
    for section in elf.iter_sections():
        if not isinstance(section, dynamic_type):
            continue
        result["present"] = True
        for tag in section.iter_tags():
            name = str(tag.entry["d_tag"])
            value = int(tag.entry["d_val"])
            if name == "DT_NEEDED":
                result["needed"].append(tag.needed)
            elif name == "DT_SONAME":
                result["soname"] = tag.soname
            elif name == "DT_RPATH":
                result["rpath"].append(tag.rpath)
            elif name == "DT_RUNPATH":
                result["runpath"].append(tag.runpath)
            elif name == "DT_BIND_NOW":
                result["bind_now"] = True
            elif name == "DT_FLAGS":
                result["flags"].append(value)
                result["bind_now"] |= bool(value & 0x8)
                result["text_relocations"] |= bool(value & 0x4)
            elif name == "DT_FLAGS_1":
                result["flags_1"].append(value)
                result["bind_now"] |= bool(value & 0x1)
            elif name in {"DT_RELR", "DT_RELRSZ", "DT_RELRENT"}:
                result["relr"] = True
            elif name == "DT_TEXTREL":
                result["text_relocations"] = True
    for key in ("needed", "rpath", "runpath"):
        result[key] = _ordered_unique(result[key])
    result["flags"] = sorted(set(result["flags"]))
    result["flags_1"] = sorted(set(result["flags_1"]))
    return result


def _compare_dynamic(
    expected: dict[str, Any],
    actual: dict[str, Any],
    diagnostics: list[dict[str, Any]],
) -> None:
    fields = ("needed", "soname", "rpath", "runpath", "bind_now")
    for field in fields:
        expected_value = expected.get(field)
        if field in {"needed", "rpath", "runpath"}:
            expected_value = _ordered_unique(expected_value or [])
        if actual.get(field) != expected_value:
            diagnostics.append(
                _diagnostic(
                    f"ELF_DYNAMIC_{field.upper()}_MISMATCH",
                    f"linked {field} differs from the module plan",
                    expected=expected_value,
                    actual=actual.get(field),
                )
            )
    if actual.get("text_relocations"):
        diagnostics.append(
            _diagnostic(
                "ELF_DYNAMIC_TEXTREL",
                "linked output declares text relocations",
            )
        )
    if set(actual.get("flags", [])) - {0, 8} or set(
        actual.get("flags_1", [])
    ) - {0, 1}:
        diagnostics.append(
            _diagnostic(
                "ELF_DYNAMIC_FLAGS_UNSUPPORTED",
                "linked output contains unsupported DT_FLAGS/DT_FLAGS_1 bits",
                flags=actual.get("flags", []),
                flags_1=actual.get("flags_1", []),
            )
        )
    if actual.get("relr"):
        diagnostics.append(
            _diagnostic(
                "ELF_DYNAMIC_RELR_UNINSPECTED",
                "linked output uses packed RELR relocations",
            )
        )


def _relocations(
    elf: Any, relocation_type: Any, describe_reloc_type: Any
) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for section in elf.iter_sections():
        if not isinstance(section, relocation_type):
            continue
        symbols = elf.get_section(int(section["sh_link"]))
        for relocation in section.iter_relocations():
            type_number = int(relocation["r_info_type"])
            try:
                name = str(describe_reloc_type(type_number, elf))
            except (KeyError, TypeError, ValueError):
                name = f"R_AARCH64_{type_number}"
            symbol_index = int(relocation["r_info_sym"])
            symbol = (
                symbols.get_symbol(symbol_index).name
                if symbol_index and hasattr(symbols, "get_symbol")
                else None
            )
            offset = int(relocation["r_offset"])
            target = _section_at_address(elf, offset)
            records.append(
                {
                    "section": section.name,
                    "offset": offset,
                    "type": name,
                    "symbol": symbol or None,
                    "addend": (
                        int(relocation["r_addend"])
                        if "r_addend" in relocation.entry
                        else None
                    ),
                    "target_section": target.name if target else None,
                    "target_executable": bool(
                        target is not None and int(target["sh_flags"]) & 0x4
                    ),
                }
            )
    return records


def _segments(elf: Any) -> list[dict[str, Any]]:
    result = []
    for segment in elf.iter_segments():
        flags = int(segment["p_flags"])
        result.append(
            {
                "type": str(segment["p_type"]),
                "file_offset": int(segment["p_offset"]),
                "virtual_address": int(segment["p_vaddr"]),
                "file_size": int(segment["p_filesz"]),
                "memory_size": int(segment["p_memsz"]),
                "alignment": int(segment["p_align"]),
                "readable": bool(flags & 4),
                "writable": bool(flags & 2),
                "executable": bool(flags & 1),
            }
        )
    return result


def _section_at_address(elf: Any, address: int) -> Any | None:
    for section in elf.iter_sections():
        start = int(section["sh_addr"])
        if start <= address < start + int(section["sh_size"]):
            return section
    return None


def _check_reconstructed_sections(
    elf: Any,
    plan: dict[str, Any],
    diagnostics: list[dict[str, Any]],
) -> None:
    for expected in plan.get("sections", []):
        section = elf.get_section_by_name(str(expected["name"]))
        if section is None:
            diagnostics.append(
                _diagnostic(
                    "ELF_RECONSTRUCTED_SECTION_MISSING",
                    f"reconstructed section {expected['name']} is absent",
                    section=expected["name"],
                )
            )
            continue
        if int(section["sh_size"]) < int(expected["size"]):
            diagnostics.append(
                _diagnostic(
                    "ELF_RECONSTRUCTED_SECTION_TRUNCATED",
                    f"reconstructed section {expected['name']} is too small",
                    section=expected["name"],
                    expected_size=expected["size"],
                    actual_size=int(section["sh_size"]),
                )
            )
        if int(section["sh_addralign"]) < int(expected["alignment"]):
            diagnostics.append(
                _diagnostic(
                    "ELF_RECONSTRUCTED_ALIGNMENT_LOST",
                    f"reconstructed section {expected['name']} lost alignment",
                    section=expected["name"],
                )
            )


def _initializer_symbols(
    elf: Any,
    address_to_name: dict[int, str],
    relocations: list[dict[str, Any]],
) -> list[tuple[str, str]]:
    result: list[tuple[str, str]] = []
    relocation_by_address = {
        int(item["offset"]): item
        for item in relocations
        if item.get("target_section")
        in {".preinit_array", ".init_array", ".fini_array"}
    }
    for name in (".preinit_array", ".init_array", ".fini_array"):
        section = elf.get_section_by_name(name)
        if section is None:
            continue
        data = section.data()
        for offset in range(0, len(data), 8):
            chunk = data[offset : offset + 8]
            if len(chunk) != 8:
                continue
            relocation = relocation_by_address.get(
                int(section["sh_addr"]) + offset
            )
            if relocation and relocation.get("symbol"):
                symbol = str(relocation["symbol"])
            elif relocation and relocation.get("addend") is not None:
                symbol = address_to_name.get(int(relocation["addend"]))
            else:
                symbol = address_to_name.get(int.from_bytes(chunk, "little"))
            if symbol:
                result.append((name, symbol))
    return result


def _load_dependencies() -> tuple[Any, ...]:
    try:
        from elftools.elf.descriptions import describe_reloc_type
        from elftools.elf.dynamic import DynamicSection
        from elftools.elf.elffile import ELFFile
        from elftools.elf.relocation import RelocationSection
        from elftools.elf.sections import SymbolTableSection
    except ImportError as error:
        raise DependencyError("post-link ELF audit requires pyelftools") from error
    return (
        ELFFile,
        SymbolTableSection,
        RelocationSection,
        DynamicSection,
        describe_reloc_type,
    )


def _diagnostic(code: str, message: str, **evidence: Any) -> dict[str, Any]:
    return {
        "code": code,
        "message": message,
        **{key: value for key, value in evidence.items() if value is not None},
    }


def _ordered_unique(values: list[Any]) -> list[Any]:
    result: list[Any] = []
    seen: set[Any] = set()
    for value in values:
        if value not in seen:
            seen.add(value)
            result.append(value)
    return result

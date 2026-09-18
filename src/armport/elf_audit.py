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
    runtime_contract: dict[str, Any] | None = None,
    required_elf_load_alignment: int = 4096,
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
        "required_elf_load_alignment": required_elf_load_alignment,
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
            if runtime_contract is not None:
                expected_runtime_symbols = set(runtime_contract.get("symbols", []))
                expected_runtime_imports = set(runtime_contract.get("imports", []))
                missing_runtime = expected_runtime_symbols - symbols["defined"]
                exported_runtime = expected_runtime_symbols & symbols["exports"]
                missing_runtime_imports = expected_runtime_imports - symbols["imports"]
                for name in sorted(missing_runtime):
                    diagnostics.append(_diagnostic(
                        "ELF_WIDE_RUNTIME_SYMBOL_MISSING",
                        f"wide runtime symbol {name!r} is absent after linking",
                        symbol=name,
                    ))
                for name in sorted(exported_runtime):
                    diagnostics.append(_diagnostic(
                        "ELF_WIDE_RUNTIME_SYMBOL_EXPORTED",
                        f"wide runtime symbol {name!r} must remain hidden",
                        symbol=name,
                    ))
                for name in sorted(missing_runtime_imports):
                    diagnostics.append(_diagnostic(
                        "ELF_WIDE_RUNTIME_IMPORT_MISSING",
                        f"wide runtime import {name!r} did not remain an external boundary",
                        symbol=name,
                    ))
                report["runtime_contract"] = {
                    "status": (
                        "passed"
                        if not missing_runtime and not exported_runtime
                        and not missing_runtime_imports
                        else "failed"
                    ),
                    "defined_symbols": len(expected_runtime_symbols - missing_runtime),
                    "expected_symbols": len(expected_runtime_symbols),
                    "declared_imports": len(expected_runtime_imports),
                    "bound_imports": len(expected_runtime_imports - missing_runtime_imports),
                }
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
                if runtime_contract is not None:
                    allowed_imports.update(runtime_contract.get("imports", []))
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
            else:
                diagnostics.extend(_dynamic_policy_diagnostics(dynamic))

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
            diagnostics.extend(
                _load_alignment_diagnostics(
                    load_segments,
                    required_alignment=required_elf_load_alignment,
                )
            )
            report["load_alignment"] = {
                "required": required_elf_load_alignment,
                "checked_segments": len(load_segments),
                "status": (
                    "passed"
                    if not any(
                        item.get("code", "") in {
                            "ELF_LOAD_SEGMENTS_MISSING",
                            "ELF_LOAD_ALIGNMENT_MISSING",
                            "ELF_LOAD_ALIGNMENT_NOT_POWER_OF_TWO",
                            "ELF_LOAD_ALIGNMENT_BELOW_PROFILE",
                            "ELF_LOAD_ALIGNMENT_INVALID",
                        }
                        for item in diagnostics
                    )
                    else "failed"
                ),
            }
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
                _check_reconstructed_sections(
                    elf, module_plan, diagnostics,
                    symbol_addresses=symbols["name_to_address"],
                    relocations=relocations,
                )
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
    except Exception as error:
        diagnostics.append(
            _diagnostic("ELF_AUDIT_FAILED", f"cannot audit linked ELF: {error}")
        )

    report["diagnostics"] = diagnostics
    report["status"] = "passed" if not diagnostics else "failed"
    return report


def audit_elf_load_alignment(
    path: Path, *, required_alignment: int = 4096
) -> dict[str, Any]:
    """Audit native ELF PT_LOAD geometry without applying module policy."""

    ELFFile, *_ = _load_dependencies()
    diagnostics: list[dict[str, Any]] = []
    segments: list[dict[str, Any]] = []
    try:
        with path.open("rb") as handle:
            elf = ELFFile(handle)
            segments = _segments(elf)
            load_segments = [item for item in segments if item["type"] == "PT_LOAD"]
            if not load_segments:
                diagnostics.append(
                    _diagnostic("ELF_LOAD_SEGMENTS_MISSING", "output has no PT_LOAD")
                )
            diagnostics.extend(
                _load_alignment_diagnostics(
                    load_segments, required_alignment=required_alignment
                )
            )
            return {
                "status": "passed" if not diagnostics else "failed",
                "required": required_alignment,
                "checked_segments": len(load_segments),
                "diagnostics": diagnostics,
            }
    except Exception as error:
        return {
            "status": "failed",
            "required": required_alignment,
            "checked_segments": 0,
            "diagnostics": [
                _diagnostic("ELF_AUDIT_FAILED", f"cannot audit ELF: {error}")
            ],
        }


def audit_native_elf(
    path: Path, *, required_elf_load_alignment: int = 4096
) -> dict[str, Any]:
    """Audit a shipped AArch64 ELF with the ordinary security gates.

    APK verification and standalone qualification do not have a translated
    module plan, but they must not get a weaker ELF policy than the primary
    link path.  Apply the same identity, load-segment, W+X, executable-stack,
    relocation, and text-relocation policy without constructing the primary
    audit's full symbol report.
    """

    (
        ELFFile,
        _SymbolTableSection,
        RelocationSection,
        DynamicSection,
        describe_reloc_type,
    ) = _load_dependencies()
    diagnostics: list[dict[str, Any]] = []
    checked_segments = 0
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
            dynamic = _dynamic_state(elf, DynamicSection)
            diagnostics.extend(_dynamic_policy_diagnostics(dynamic))
            diagnostics.extend(
                _relocation_policy_diagnostics(
                    elf, RelocationSection, describe_reloc_type
                )
            )
            segments = _segments(elf)
            load_segments = [item for item in segments if item["type"] == "PT_LOAD"]
            checked_segments = len(load_segments)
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
            diagnostics.extend(
                _load_alignment_diagnostics(
                    load_segments, required_alignment=required_elf_load_alignment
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
    except Exception as error:
        diagnostics.append(
            _diagnostic("ELF_AUDIT_FAILED", f"cannot audit native ELF: {error}")
        )
    return {
        "status": "passed" if not diagnostics else "failed",
        "required": required_elf_load_alignment,
        "checked_segments": checked_segments,
        "diagnostics": diagnostics,
    }


def _load_alignment_diagnostics(
    load_segments: list[dict[str, Any]], *, required_alignment: int
) -> list[dict[str, Any]]:
    if (
        type(required_alignment) is not int
        or required_alignment <= 0
        or required_alignment & (required_alignment - 1)
    ):
        raise ValueError("required ELF load alignment must be a positive power of two")
    diagnostics: list[dict[str, Any]] = []
    for ordinal, segment in enumerate(load_segments):
        alignment = int(segment["alignment"])
        evidence = {
            "segment_ordinal": ordinal,
            "virtual_address": segment["virtual_address"],
        }
        if alignment <= 0:
            diagnostics.append(
                _diagnostic(
                    "ELF_LOAD_ALIGNMENT_MISSING",
                    "PT_LOAD alignment must be positive",
                    **evidence,
                )
            )
            continue
        if alignment & (alignment - 1):
            diagnostics.append(
                _diagnostic(
                    "ELF_LOAD_ALIGNMENT_NOT_POWER_OF_TWO",
                    "PT_LOAD alignment must be a power of two",
                    alignment=alignment,
                    **evidence,
                )
            )
        elif alignment < required_alignment:
            diagnostics.append(
                _diagnostic(
                    "ELF_LOAD_ALIGNMENT_BELOW_PROFILE",
                    "PT_LOAD alignment is below the declared profile requirement",
                    alignment=alignment,
                    required_alignment=required_alignment,
                    **evidence,
                )
            )
        if (
            int(segment["file_offset"]) - int(segment["virtual_address"])
        ) % alignment:
            diagnostics.append(
                _diagnostic(
                    "ELF_LOAD_ALIGNMENT_INVALID",
                    "PT_LOAD offset and virtual address are incongruent",
                    alignment=alignment,
                    **evidence,
                )
            )
    return diagnostics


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
    name_to_address: dict[str, int] = {}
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
            name_to_address[name] = int(symbol["st_value"])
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
        "name_to_address": name_to_address,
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
    diagnostics.extend(_dynamic_policy_diagnostics(actual))


def _dynamic_policy_diagnostics(actual: dict[str, Any]) -> list[dict[str, Any]]:
    diagnostics: list[dict[str, Any]] = []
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
    return diagnostics


def _relocation_policy_diagnostics(
    elf: Any, relocation_type: Any, describe_reloc_type: Any
) -> list[dict[str, Any]]:
    diagnostics: list[dict[str, Any]] = []
    sections = tuple(elf.iter_sections())
    for section in sections:
        if not isinstance(section, relocation_type):
            continue
        for relocation in section.iter_relocations():
            type_number = int(relocation["r_info_type"])
            try:
                name = str(describe_reloc_type(type_number, elf))
            except (KeyError, TypeError, ValueError):
                name = f"R_AARCH64_{type_number}"
            offset = int(relocation["r_offset"])
            target = _section_at_address(elf, offset, sections=sections)
            if name not in _SUPPORTED_DYNAMIC_RELOCATIONS:
                diagnostics.append(
                    _diagnostic(
                        "ELF_RELOCATION_UNSUPPORTED",
                        f"dynamic relocation {name} is unsupported",
                        section=section.name,
                        offset=offset,
                    )
                )
            if target is not None and int(target["sh_flags"]) & 0x4:
                diagnostics.append(
                    _diagnostic(
                        "ELF_TEXT_RELOCATION",
                        "dynamic relocation targets executable memory",
                        section=section.name,
                        offset=offset,
                    )
                )
    return diagnostics


def _relocations(
    elf: Any, relocation_type: Any, describe_reloc_type: Any
) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    sections = tuple(elf.iter_sections())
    for section in sections:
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
            target = _section_at_address(elf, offset, sections=sections)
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


def _section_at_address(
    elf: Any, address: int, *, sections: tuple[Any, ...] | None = None
) -> Any | None:
    for section in sections if sections is not None else elf.iter_sections():
        start = int(section["sh_addr"])
        if start <= address < start + int(section["sh_size"]):
            return section
    return None


def _check_reconstructed_sections(
    elf: Any,
    plan: dict[str, Any],
    diagnostics: list[dict[str, Any]],
    *,
    symbol_addresses: dict[str, int],
    relocations: list[dict[str, Any]],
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
        if plan.get("address_profile") == "wide_data64" and expected.get("encoding") == "pointer_table":
            raw = section.data()
            by_offset = {int(item["offset"]): item for item in relocations
                         if item.get("target_section") == expected["name"]}
            for ordinal, entry in enumerate(expected.get("pointer_entries", [])):
                offset = ordinal * 8
                if offset + 8 > len(raw):
                    diagnostics.append(_diagnostic(
                        "ELF_WIDE_POINTER_SLOT_TRUNCATED",
                        "linked pointer table is missing a complete eight-byte slot",
                        section=expected["name"], offset=offset,
                    ))
                    continue
                value = int.from_bytes(raw[offset:offset + 8], "little")
                relocation = by_offset.get(int(section["sh_addr"]) + offset)
                if entry.get("role") != "data_pointer":
                    diagnostics.append(_diagnostic(
                        "ELF_WIDE_POINTER_ROLE_UNRESOLVED",
                        "linked pointer slot lacks a data role",
                        section=expected["name"], offset=offset,
                    ))
                    continue
                if entry.get("kind") == "null":
                    valid = value == 0 and relocation is None
                else:
                    expression = entry.get("expression")
                    address = symbol_addresses.get(expression)
                    valid = address is not None and (
                        relocation is None and value == address
                        or relocation is not None and (
                            relocation["type"] == "R_AARCH64_RELATIVE"
                            and relocation.get("addend") == address
                            or relocation["type"] == "R_AARCH64_ABS64"
                            and relocation.get("symbol") == expression
                            and relocation.get("addend") in {0, None}
                        )
                    )
                if not valid:
                    diagnostics.append(_diagnostic(
                        "ELF_WIDE_POINTER_SLOT_MISMATCH",
                        "linked pointer slot does not resolve to its frozen data target",
                        section=expected["name"], offset=offset,
                    ))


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

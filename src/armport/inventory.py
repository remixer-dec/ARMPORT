"""Source-free ELF module inventory and conservative eligibility checks."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

from .errors import DependencyError, InputError
from .io import sha256_file, stable_digest
from .ownership import ownership_blockers

SHF_WRITE = 0x1
SHF_ALLOC = 0x2
SHF_EXECINSTR = 0x4
SHF_TLS = 0x400

_LINKER_INFRASTRUCTURE = {
    "SHT_DYNAMIC",
    "SHT_DYNSYM",
    "SHT_HASH",
    "SHT_GNU_HASH",
    "SHT_REL",
    "SHT_RELA",
}
_LINKER_INFRASTRUCTURE_NAMES = {
    ".dynstr",
    ".got",
    ".got.plt",
    ".gnu.hash",
    ".hash",
    ".rel.dyn",
    ".rela.dyn",
    ".rel.plt",
    ".rela.plt",
}
_INITIALIZER_SECTIONS = {
    ".init",
    ".fini",
    ".preinit_array",
    ".init_array",
    ".fini_array",
}
_UNWIND_SECTIONS = {
    ".ARM.exidx",
    ".ARM.extab",
    ".eh_frame",
    ".eh_frame_hdr",
    ".gcc_except_table",
}
_PLT_SECTIONS = {".plt", ".plt.got", ".plt.sec"}
_SUPPORTED_CODE_RELOCATIONS = {
    "R_ARM_CALL",
    "R_ARM_JUMP24",
    "R_ARM_PC24",
    "R_ARM_PLT32",
    "R_ARM_THM_CALL",
    "R_ARM_THM_JUMP24",
}
_JNI_ABSOLUTE_POINTER_RELOCATIONS = {2, 38}  # R_ARM_ABS32, R_ARM_TARGET1
_JNI_RELATIVE_POINTER_RELOCATION = 23  # R_ARM_RELATIVE
_REGENERATED_DATA_RELOCATIONS = {
    "R_ARM_GLOB_DAT",
    "R_ARM_JUMP_SLOT",
}
_EXCEPTION_SYMBOLS = {
    "__cxa_allocate_exception",
    "__cxa_begin_catch",
    "__cxa_end_catch",
    "__cxa_rethrow",
    "__cxa_throw",
    "__gxx_personality_v0",
    "__aeabi_unwind_cpp_pr0",
    "__aeabi_unwind_cpp_pr1",
}


def inventory_elf(path: Path) -> dict[str, Any]:
    """Record the ARM ELF state that a complete AArch64 module must preserve."""

    (
        ELFFile,
        SymbolTableSection,
        RelocationSection,
        DynamicSection,
        NoteSection,
        GNUVerSymSection,
        GNUVerDefSection,
        GNUVerNeedSection,
        describe_reloc_type,
    ) = _load_dependencies()

    if not path.is_file():
        raise InputError(f"input ELF does not exist: {path}")

    input_digest = sha256_file(path)
    with path.open("rb") as handle:
        elf = ELFFile(handle)
        if elf.elfclass != 32 or elf.header["e_machine"] != "EM_ARM":
            raise InputError(f"{path} is not a 32-bit ARM ELF")
        if not elf.little_endian:
            raise InputError("big-endian ARM ELF files are not supported")

        sections = [
            _section_record(index, section)
            for index, section in enumerate(elf.iter_sections())
        ]
        versions, symbol_versions = _collect_versions(
            elf,
            GNUVerSymSection,
            GNUVerDefSection,
            GNUVerNeedSection,
        )
        symbols = _collect_symbol_inventory(
            elf, SymbolTableSection, symbol_versions
        )
        relocations = _collect_relocation_inventory(
            elf,
            RelocationSection,
            SymbolTableSection,
            describe_reloc_type,
            sections,
        )
        dynamic = _collect_dynamic_inventory(elf, DynamicSection)
        initializers = _collect_initializers(
            elf, sections, relocations, symbols["defined"]
        )
        jni_registrations = _collect_jni_registrations(
            elf,
            RelocationSection,
            SymbolTableSection,
            sections,
            symbols["defined"],
        )
        notes = _collect_notes(elf, NoteSection)
        arm_attributes = _collect_arm_attributes(elf)
        executable_coverage = _collect_executable_coverage(
            sections, symbols["defined_functions"]
        )

        import_names = {
            item["name"] for item in symbols["imports"] + symbols["undefined"]
        }
        export_names = {item["name"] for item in symbols["exports"]}
        unwind_sections = [
            section["name"]
            for section in sections
            if section["name"] in _UNWIND_SECTIONS and section["size"]
        ]
        exception_symbols = sorted(
            name
            for name in import_names | export_names
            if name in _EXCEPTION_SYMBOLS
        )
        tls_relocations = [
            item
            for group in relocations
            for item in group["entries"]
            if "TLS" in item["type"]
        ]
        writable_pointer_relocations = [
            item
            for group in relocations
            for item in group["entries"]
            if item["target"]["writable"]
            and item["target"]["section"] not in {".got", ".got.plt", ".dynamic"}
            and item["type"] not in _SUPPORTED_CODE_RELOCATIONS
        ]
        data_relocations = [
            item
            for group in relocations
            for item in group["entries"]
            if not item["target"]["executable"]
        ]
        jni_exports = sorted(
            name
            for name in export_names
            if name.startswith("Java_") or name in {"JNI_OnLoad", "JNI_OnUnload"}
        )
        register_natives = sorted(
            name
            for name in import_names
            if "RegisterNatives" in name or name == "JNIEnv::RegisterNatives"
        )

        flags = int(elf.header["e_flags"])
        inventory = {
            "schema_version": 2,
            "module_id": f"{path.name}:{input_digest[:12]}",
            "input": str(path),
            "input_sha256": input_digest,
            "elf": {
                "type": str(elf.header["e_type"]),
                "class": elf.elfclass,
                "little_endian": elf.little_endian,
                "machine": str(elf.header["e_machine"]),
                "os_abi": str(elf.header["e_ident"]["EI_OSABI"]),
                "abi_version": int(elf.header["e_ident"]["EI_ABIVERSION"]),
                "entry": int(elf.header["e_entry"]),
                "flags": flags,
                "arm_eabi_version": (flags >> 24) & 0xFF,
                "hard_float_abi": bool(flags & 0x400),
                "soft_float_abi": bool(flags & 0x200),
            },
            "program_headers": [
                _program_header_record(segment)
                for segment in elf.iter_segments()
            ],
            "arm_attributes": arm_attributes,
            "sections": sections,
            "symbols": {
                key: value
                for key, value in symbols.items()
                if key != "defined"
            },
            "versions": versions,
            "dynamic": dynamic,
            "relocations": relocations,
            "plt_got": {
                "sections": [
                    section
                    for section in sections
                    if section["name"] in _PLT_SECTIONS
                    or section["name"] in {".got", ".got.plt"}
                ],
                "relocation_sections": [
                    group["section"]
                    for group in relocations
                    if "plt" in group["section"]
                ],
            },
            "initializers": initializers,
            "jni": {
                "exports": jni_exports,
                "register_natives_imports": register_natives,
                "registered_methods": jni_registrations,
                "has_registration_evidence": bool(
                    register_natives or jni_registrations
                ),
            },
            "unwind_and_exceptions": {
                "sections": unwind_sections,
                "symbols": exception_symbols,
            },
            "data": {
                "architecture_specific_relocations": data_relocations,
                "writable_pointer_relocations": writable_pointer_relocations,
            },
            "tls": {
                "sections": [
                    section
                    for section in sections
                    if section["flags"]["tls"]
                ],
                "relocations": tls_relocations,
                "dynamic_tags": [
                    item
                    for item in dynamic["tags"]
                    if "TLS" in item["tag"]
                ],
            },
            "notes": notes,
            "executable_coverage": executable_coverage,
            "eligibility": {
                "status": "pending_decode_coverage",
                "can_translate": False,
                "blockers": [],
                "warnings": [],
            },
        }
    return inventory


def assess_module_eligibility(
    inventory: dict[str, Any],
    functions: list[dict[str, Any]],
    rejected_decode: list[dict[str, Any]],
    module_plan: dict[str, Any] | None = None,
    executable_ownership: dict[str, Any] | None = None,
    native_ownership_plan: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Return a fail-closed module gate using inventory and decode evidence."""

    blockers: list[dict[str, Any]] = []
    warnings: list[dict[str, Any]] = []

    def block(code: str, message: str, **evidence: Any) -> None:
        blockers.append(
            {"code": code, "message": message, **{
                key: value for key, value in evidence.items() if value is not None
            }}
        )

    elf = inventory["elf"]
    if elf["type"] not in {"ET_DYN", "ET_REL"}:
        block(
            "MODULE_ELF_TYPE_UNSUPPORTED",
            "only shared objects and relocatable harness fixtures are supported",
            elf_type=elf["type"],
        )
    if elf["type"] == "ET_DYN":
        load_segments = [
            item
            for item in inventory["program_headers"]
            if item["type"] == "PT_LOAD"
        ]
        if not load_segments:
            block(
                "LOAD_SEGMENTS_MISSING",
                "a shared object must define at least one loadable segment",
            )
        for segment in load_segments:
            if segment["flags"]["writable"] and segment["flags"]["executable"]:
                block(
                    "WRITABLE_EXECUTABLE_SEGMENT",
                    "writable and executable input segments are not accepted",
                    virtual_address=segment["virtual_address"],
                    memory_size=segment["memory_size"],
                )
        if inventory["dynamic"]["present"] and not any(
            item["type"] == "PT_DYNAMIC"
            for item in inventory["program_headers"]
        ):
            block(
                "DYNAMIC_SEGMENT_MISSING",
                "dynamic sections are present without a PT_DYNAMIC segment",
            )
        for segment in inventory["program_headers"]:
            if (
                segment["type"] == "PT_GNU_STACK"
                and segment["flags"]["executable"]
            ):
                block(
                    "EXECUTABLE_STACK_INPUT",
                    "an executable input stack is outside the supported module class",
                )
    if elf["hard_float_abi"]:
        block(
            "ARM_HARD_FLOAT_ABI_UNSUPPORTED",
            "hard-float argument ABI requires signatures not recoverable safely yet",
        )
    if elf["type"] == "ET_REL":
        warnings.append(
            {
                "code": "RELOCATABLE_TEST_INPUT",
                "message": "ET_REL is accepted for harness testing, not pre-release output",
            }
        )
    if not functions:
        block(
            "NO_TRANSLATABLE_FUNCTIONS",
            "the code-only pipeline requires at least one exact function packet",
        )

    if executable_ownership is None:
        decoded_coverage = _collect_decoded_coverage(
            inventory["executable_coverage"], functions
        )
        for coverage in decoded_coverage:
            if coverage["role"] == "linker_plt":
                continue
            if coverage["overlaps"]:
                block(
                    "OVERLAPPING_FUNCTION_RANGES",
                    "executable bytes have overlapping function interpretations",
                    section=coverage["section"],
                    ranges=coverage["overlaps"],
                )
            for gap in coverage["unexplained_ranges"]:
                block(
                    "EXECUTABLE_COVERAGE_INCOMPLETE",
                    "executable bytes are not covered by an exact function range",
                    section=coverage["section"],
                    offset=gap["offset"],
                    size=gap["size"],
                )
    else:
        for item in ownership_blockers(
            executable_ownership, native_ownership_plan
        ):
            block(
                str(item["code"]),
                str(item["message"]),
                **{
                    key: value
                    for key, value in item.items()
                    if key not in {"code", "message"}
                },
            )

    for rejection in rejected_decode:
        block(
            "REQUIRED_FUNCTION_DECODE_FAILED",
            str(rejection.get("reason", "required function was not decoded")),
            symbol=rejection.get("symbol"),
            function_id=rejection.get("function_id"),
        )

    native_plan_body = {
        key: value
        for key, value in (native_ownership_plan or {}).items()
        if key != "plan_id"
    }
    native_plan_valid = bool(
        isinstance(native_ownership_plan, dict)
        and native_ownership_plan.get("schema_version") == 2
        and native_ownership_plan.get("plan_id") == stable_digest(native_plan_body)
    )
    extracted_symbols = {
        str(name)
        for item in functions
        for name in [
            item["symbol"],
            *(
                entry.get("name")
                for entry in item.get("extraction_evidence", {})
                .get("ownership", {})
                .get("entries", [])
                if isinstance(entry, dict) and entry.get("exported")
            ),
        ]
    }
    if native_plan_valid:
        extracted_symbols.update(
            str(alias["name"])
            for function in native_ownership_plan.get("functions", {}).values()
            if isinstance(function, dict)
            for alias in function.get("same_address_aliases", [])
            if isinstance(alias, dict) and isinstance(alias.get("name"), str)
        )
    function_name_counts: dict[str, int] = {}
    for function in functions:
        name = str(function["symbol"])
        function_name_counts[name] = function_name_counts.get(name, 0) + 1
    for name, count in sorted(function_name_counts.items()):
        if count > 1:
            block(
                "DUPLICATE_INTERNAL_SYMBOL_NAME",
                "multiple decoded functions share one assembly symbol name",
                symbol=name,
                definitions=count,
            )
    imported_symbols = {
        _base_symbol(item["name"])
        for item in (
            inventory["symbols"]["imports"]
            + inventory["symbols"]["undefined"]
        )
    }
    defined_functions = {
        _base_symbol(item["name"]): item
        for item in inventory["symbols"]["defined_functions"]
    }
    for exported in inventory["symbols"]["exports"]:
        if exported["type"] == "STT_FUNC" and exported["name"] not in extracted_symbols:
            block(
                "EXPORTED_FUNCTION_NOT_EXTRACTED",
                "an exported entry point has no exact decoded function",
                symbol=exported["name"],
                section=exported["section"],
            )
        elif exported["type"] != "STT_FUNC":
            block(
                "EXPORTED_DATA_NOT_RECONSTRUCTED",
                "an exported non-function symbol cannot be emitted by the code-only builder",
                symbol=exported["name"],
                symbol_type=exported["type"],
                section=exported["section"],
            )
        if exported["visibility"] != "STV_DEFAULT":
            block(
                "EXPORT_VISIBILITY_NOT_PRESERVED",
                "non-default export visibility is not emitted by the current linker path",
                symbol=exported["name"],
                visibility=exported["visibility"],
            )
        if exported["binding"] != "STB_GLOBAL":
            block(
                "EXPORT_BINDING_NOT_PRESERVED",
                "weak export binding is not emitted by the current linker path",
                symbol=exported["name"],
                binding=exported["binding"],
            )

    for alias in inventory["symbols"]["aliases"]:
        block(
            "SYMBOL_ALIAS_NOT_PRESERVED",
            "multiple public names share one definition and require an explicit alias",
            symbols=alias["symbols"],
            section=alias["section"],
            value=alias["value"],
        )
    for symbol in inventory["symbols"]["uncertain_definitions"]:
        block(
            "REQUIRED_SYMBOL_DEFINITION_UNCERTAIN",
            "a public definition has an unsupported symbol kind",
            symbol=symbol["name"],
            symbol_type=symbol["type"],
            section=symbol["section"],
        )

    for function in functions:
        for raw_call in function.get("calls", []):
            call = _base_symbol(str(raw_call))
            if call in extracted_symbols or call in imported_symbols:
                continue
            definition = defined_functions.get(call)
            if definition:
                block(
                    "REQUIRED_INTERNAL_FUNCTION_NOT_TRANSLATED",
                    "a direct call reaches a defined function without an accepted packet",
                    symbol=call,
                    caller=function["function_id"],
                    section=definition["section"],
                )
            else:
                block(
                    "UNRESOLVED_INTERNAL_CALL",
                    "a direct control-flow target is neither extracted nor imported",
                    symbol=call,
                    caller=function["function_id"],
                )

    dynamic = inventory["dynamic"]
    if dynamic["needed"]:
        block(
            "DEPENDENCIES_NOT_RECONSTRUCTED",
            "DT_NEEDED entries are inventoried but not emitted automatically yet",
            dependencies=dynamic["needed"],
        )
    if dynamic["soname"]:
        block(
            "SONAME_NOT_PRESERVED",
            "the current linker path does not preserve the input SONAME",
            soname=dynamic["soname"],
        )
    if dynamic["rpath"] or dynamic["runpath"]:
        block(
            "DYNAMIC_SEARCH_PATH_NOT_PRESERVED",
            "RPATH or RUNPATH is not emitted by the current linker path",
            rpath=dynamic["rpath"],
            runpath=dynamic["runpath"],
        )
    if dynamic["flags"] or dynamic["flags_1"]:
        block(
            "DYNAMIC_FLAGS_NOT_PRESERVED",
            "DT_FLAGS or DT_FLAGS_1 policy is not emitted by the current linker path",
            flags=dynamic["flags"],
            flags_1=dynamic["flags_1"],
        )
    if dynamic["has_text_relocations"]:
        block(
            "TEXT_RELOCATIONS_UNSUPPORTED",
            "input text relocations are not accepted for AArch64 reconstruction",
        )
    if inventory["versions"]["present"]:
        block(
            "SYMBOL_VERSIONS_NOT_RECONSTRUCTED",
            "GNU symbol-version metadata requires an explicit output policy",
            sections=inventory["versions"]["sections"],
        )

    if inventory["initializers"]["entries"]:
        for item in inventory["initializers"]["entries"]:
            block(
                "INITIALIZER_NOT_RECONSTRUCTED",
                "constructor or destructor state cannot be silently omitted",
                section=item.get("section"),
                symbol=item.get("symbol"),
                tag=item.get("tag"),
                value=item.get("value"),
            )
    if (
        inventory["tls"]["sections"]
        or inventory["tls"]["relocations"]
        or inventory["tls"]["dynamic_tags"]
    ):
        block(
            "TLS_MODEL_UNSUPPORTED",
            "TLS objects or relocations require AArch64 TLS reconstruction",
            sections=[item["name"] for item in inventory["tls"]["sections"]],
            relocation_types=sorted(
                {item["type"] for item in inventory["tls"]["relocations"]}
            ),
        )
    unwind = inventory["unwind_and_exceptions"]
    if unwind["sections"]:
        block(
            "UNWIND_METADATA_NOT_REGENERATED",
            "ARM unwind tables cannot be copied into an AArch64 module",
            sections=unwind["sections"],
        )
    if unwind["symbols"]:
        block(
            "EXCEPTION_RUNTIME_UNSUPPORTED",
            "exception or architecture-specific unwind runtime dependencies are present",
            symbols=unwind["symbols"],
        )

    for section in inventory["sections"]:
        if not _is_unreconstructed_alloc_section(section):
            continue
        block(
            "ALLOC_SECTION_NOT_RECONSTRUCTED",
            "required allocated data is not emitted by the code-only linker path",
            section=section["name"],
            section_type=section["type"],
            size=section["size"],
            writable=section["flags"]["writable"],
        )

    for group in inventory["relocations"]:
        for relocation in group["entries"]:
            target = relocation["target"]
            if target["executable"]:
                if relocation["type"] not in _SUPPORTED_CODE_RELOCATIONS:
                    block(
                        "CODE_RELOCATION_UNSUPPORTED",
                        "code relocation cannot be represented by the current canonicalizer",
                        section=target["section"],
                        relocation=relocation["type"],
                        offset=relocation["offset"],
                        symbol=relocation["symbol"],
                    )
                continue
            if (
                target["section"] in {".got", ".got.plt"}
                and relocation["type"] in _REGENERATED_DATA_RELOCATIONS
            ):
                continue
            block(
                "DATA_RELOCATION_NOT_RECONSTRUCTED",
                "a non-code relocation requires deterministic data rebuilding",
                section=target["section"],
                relocation=relocation["type"],
                offset=relocation["offset"],
                symbol=relocation["symbol"],
            )

    if module_plan is not None:
        resolved = set(module_plan.get("resolved_eligibility_blockers", []))
        blockers = [
            item for item in blockers if item.get("code") not in resolved
        ]
        blockers.extend(
            dict(item) for item in module_plan.get("diagnostics", [])
        )
    blockers = _deduplicate_diagnostics(blockers)
    status = "eligible_native" if not blockers else "unsupported_module"
    return {
        "status": status,
        "can_translate": not blockers,
        "pre_release_candidate": not blockers and elf["type"] == "ET_DYN",
        "blockers": blockers,
        "warnings": _deduplicate_diagnostics(warnings),
        "counts": {
            "blockers": len(blockers),
            "warnings": len(warnings),
        },
    }


def module_failure(inventory: dict[str, Any]) -> dict[str, Any]:
    eligibility = inventory["eligibility"]
    return {
        "function_id": None,
        "status": "unsupported_module",
        "reason": "module eligibility failed",
        "diagnostics": eligibility["blockers"],
    }


def _load_dependencies() -> tuple[Any, ...]:
    try:
        from elftools.elf.descriptions import describe_reloc_type
        from elftools.elf.dynamic import DynamicSection
        from .elf_index import IndexedELFFile as ELFFile
        from elftools.elf.gnuversions import (
            GNUVerDefSection,
            GNUVerNeedSection,
            GNUVerSymSection,
        )
        from elftools.elf.relocation import RelocationSection
        from elftools.elf.sections import NoteSection, SymbolTableSection
    except ImportError as error:
        raise DependencyError(
            "module inventory requires pyelftools; install the armport package"
        ) from error
    return (
        ELFFile,
        SymbolTableSection,
        RelocationSection,
        DynamicSection,
        NoteSection,
        GNUVerSymSection,
        GNUVerDefSection,
        GNUVerNeedSection,
        describe_reloc_type,
    )


def _section_record(index: int, section: Any) -> dict[str, Any]:
    flags = int(section["sh_flags"])
    return {
        "index": index,
        "name": section.name,
        "type": str(section["sh_type"]),
        "address": int(section["sh_addr"]),
        "file_offset": int(section["sh_offset"]),
        "size": int(section["sh_size"]),
        "entry_size": int(section["sh_entsize"]),
        "alignment": int(section["sh_addralign"]),
        "flags": {
            "raw": flags,
            "alloc": bool(flags & SHF_ALLOC),
            "writable": bool(flags & SHF_WRITE),
            "executable": bool(flags & SHF_EXECINSTR),
            "tls": bool(flags & SHF_TLS),
        },
        "role": _section_role(section.name, str(section["sh_type"]), flags),
    }


def _section_role(name: str, section_type: str, flags: int) -> str:
    if name in _PLT_SECTIONS:
        return "linker_plt"
    if name in _INITIALIZER_SECTIONS:
        return "initializer"
    if name in _UNWIND_SECTIONS:
        return "unwind"
    if flags & SHF_TLS:
        return "tls"
    if flags & SHF_EXECINSTR:
        return "code"
    if section_type == "SHT_NOBITS" and flags & SHF_ALLOC:
        return "bss"
    if flags & SHF_ALLOC and flags & SHF_WRITE:
        return "writable_data"
    if flags & SHF_ALLOC:
        return "read_only_data"
    return "metadata"


def _program_header_record(segment: Any) -> dict[str, Any]:
    flags = int(segment["p_flags"])
    return {
        "type": str(segment["p_type"]),
        "file_offset": int(segment["p_offset"]),
        "virtual_address": int(segment["p_vaddr"]),
        "file_size": int(segment["p_filesz"]),
        "memory_size": int(segment["p_memsz"]),
        "alignment": int(segment["p_align"]),
        "flags": {
            "readable": bool(flags & 4),
            "writable": bool(flags & 2),
            "executable": bool(flags & 1),
        },
    }


def _collect_versions(
    elf: Any,
    version_symbol_type: Any,
    version_definition_type: Any,
    version_need_type: Any,
) -> tuple[dict[str, Any], dict[int, dict[str, Any]]]:
    definitions: list[dict[str, Any]] = []
    requirements: list[dict[str, Any]] = []
    indices: dict[int, dict[str, Any]] = {}
    raw_symbol_indices: list[Any] = []
    sections: list[str] = []

    for section in elf.iter_sections():
        if isinstance(section, version_definition_type):
            sections.append(section.name)
            for version, auxiliaries in section.iter_versions():
                names = [item.name for item in auxiliaries]
                index = int(version.entry["vd_ndx"])
                record = {
                    "index": index,
                    "names": names,
                    "flags": int(version.entry["vd_flags"]),
                }
                definitions.append(record)
                indices[index] = {
                    "name": names[0] if names else None,
                    "source": "definition",
                }
        elif isinstance(section, version_need_type):
            sections.append(section.name)
            for version, auxiliaries in section.iter_versions():
                library = version.name
                for item in auxiliaries:
                    index = int(item.entry["vna_other"]) & 0x7FFF
                    record = {
                        "index": index,
                        "name": item.name,
                        "library": library,
                        "flags": int(item.entry["vna_flags"]),
                    }
                    requirements.append(record)
                    indices[index] = {
                        "name": item.name,
                        "library": library,
                        "source": "requirement",
                    }
        elif isinstance(section, version_symbol_type):
            sections.append(section.name)
            raw_symbol_indices = [
                item.entry["ndx"] for item in section.iter_symbols()
            ]

    symbol_versions: dict[int, dict[str, Any]] = {}
    for ordinal, raw in enumerate(raw_symbol_indices):
        if isinstance(raw, int):
            hidden = bool(raw & 0x8000)
            index = raw & 0x7FFF
            detail = dict(indices.get(index, {}))
            detail.update({"index": index, "hidden": hidden})
            symbol_versions[ordinal] = detail
        else:
            symbol_versions[ordinal] = {"index": str(raw), "hidden": False}
    return (
        {
            "present": bool(sections),
            "sections": sorted(set(sections)),
            "definitions": definitions,
            "requirements": requirements,
            "symbol_indices": [
                {"symbol_index": index, **detail}
                for index, detail in sorted(symbol_versions.items())
            ],
        },
        symbol_versions,
    )


def _collect_symbol_inventory(
    elf: Any,
    symbol_table_type: Any,
    symbol_versions: dict[int, dict[str, Any]],
) -> dict[str, list[dict[str, Any]]]:
    imports: list[dict[str, Any]] = []
    exports: list[dict[str, Any]] = []
    undefined: list[dict[str, Any]] = []
    defined: list[dict[str, Any]] = []
    uncertain: list[dict[str, Any]] = []

    for section in elf.iter_sections():
        if not isinstance(section, symbol_table_type):
            continue
        dynamic = section.name == ".dynsym"
        for index, symbol in enumerate(section.iter_symbols()):
            if not symbol.name:
                continue
            section_index = symbol["st_shndx"]
            section_name = (
                elf.get_section(section_index).name
                if isinstance(section_index, int)
                else str(section_index)
            )
            record = {
                "name": symbol.name,
                "type": str(symbol["st_info"]["type"]),
                "binding": str(symbol["st_info"]["bind"]),
                "visibility": str(symbol["st_other"]["visibility"]),
                "section": section_name,
                "section_index": section_index,
                "value": int(symbol["st_value"]),
                "size": int(symbol["st_size"]),
                "table": section.name,
            }
            if dynamic and index in symbol_versions:
                record["version"] = symbol_versions[index]

            is_undefined = section_index == "SHN_UNDEF"
            is_public = (
                record["binding"] in {"STB_GLOBAL", "STB_WEAK"}
                and record["visibility"] in {"STV_DEFAULT", "STV_PROTECTED"}
            )
            if is_undefined:
                undefined.append(record)
                if dynamic and is_public:
                    imports.append(record)
                continue

            defined.append(record)
            if dynamic and is_public:
                exports.append(record)
                if record["type"] not in {"STT_FUNC", "STT_OBJECT", "STT_TLS"}:
                    uncertain.append(record)

    aliases: list[dict[str, Any]] = []
    alias_groups: dict[tuple[Any, ...], set[str]] = {}
    for item in exports:
        if not isinstance(item["section_index"], int):
            # Absolute/special symbols are still inventoried and rejected by
            # the normal uncertain-definition gate, but they cannot name an
            # ELF section or participate in section-address alias grouping.
            continue
        key = (
            item["section_index"],
            int(item["value"]) & (~1 if item["type"] == "STT_FUNC" else -1),
            item["type"],
        )
        alias_groups.setdefault(key, set()).add(item["name"])
    for key, names in alias_groups.items():
        if len(names) < 2:
            continue
        section_index, value, symbol_type = key
        aliases.append(
            {
                "section": elf.get_section(section_index).name,
                "value": value,
                "type": symbol_type,
                "symbols": sorted(names),
            }
        )

    def unique(values: list[dict[str, Any]]) -> list[dict[str, Any]]:
        result: dict[tuple[str, str, Any], dict[str, Any]] = {}
        for item in values:
            key = (item["name"], item["table"], item["section_index"])
            result[key] = item
        return sorted(
            result.values(),
            key=lambda item: (
                item["name"],
                item["table"],
                str(item["section_index"]),
            ),
        )

    return {
        "imports": unique(imports),
        "exports": unique(exports),
        "undefined": unique(undefined),
        "defined": unique(defined),
        "defined_functions": unique(
            [item for item in defined if item["type"] == "STT_FUNC"]
        ),
        "aliases": sorted(aliases, key=lambda item: item["symbols"]),
        "uncertain_definitions": unique(uncertain),
    }


def _collect_relocation_inventory(
    elf: Any,
    relocation_type: Any,
    symbol_table_type: Any,
    describe_reloc_type: Any,
    sections: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    elf_type = str(elf.header["e_type"])
    for section in elf.iter_sections():
        if not isinstance(section, relocation_type):
            continue
        target_index = int(section["sh_info"])
        symbol_table = elf.get_section(int(section["sh_link"]))
        entries: list[dict[str, Any]] = []
        for relocation in section.iter_relocations():
            raw_offset = int(relocation["r_offset"])
            target = _relocation_target(
                sections, target_index, raw_offset, elf_type
            )
            symbol_index = int(relocation["r_info_sym"])
            symbol = None
            if symbol_index and isinstance(symbol_table, symbol_table_type):
                symbol = symbol_table.get_symbol(symbol_index).name or None
            type_number = int(relocation["r_info_type"])
            try:
                type_name = str(describe_reloc_type(type_number, elf))
            except (KeyError, TypeError, ValueError):
                type_name = f"R_ARM_{type_number}"
            record = {
                "offset": raw_offset,
                "section_offset": target["section_offset"],
                "type": type_name,
                "type_number": type_number,
                "symbol": symbol,
                "target": {
                    key: target[key]
                    for key in ("section", "section_index", "writable",
                                "executable", "tls")
                },
            }
            if relocation.is_RELA():
                record["addend"] = int(relocation["r_addend"])
            entries.append(record)
        result.append(
            {
                "section": section.name,
                "target_section": (
                    sections[target_index]["name"]
                    if 0 < target_index < len(sections)
                    else None
                ),
                "entries": entries,
            }
        )
    return result


def _collect_jni_registrations(
    elf: Any,
    relocation_type: Any,
    symbol_table_type: Any,
    sections: list[dict[str, Any]],
    defined_symbols: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Recover only relocation-backed JNINativeMethod triples."""

    elf_type = str(elf.header["e_type"])
    byteorder = "little" if elf.little_endian else "big"
    word_size = elf.elfclass // 8
    if word_size != 4:
        return []

    by_index = {int(item["index"]): item for item in sections}
    symbol_by_location = {
        (int(item["section_index"]), _symbol_section_offset(item, by_index)):
            item["name"]
        for item in defined_symbols
        if isinstance(item.get("section_index"), int)
    }
    resolved: dict[tuple[int, int], dict[str, Any]] = {}

    for relocation_section in elf.iter_sections():
        if not isinstance(relocation_section, relocation_type):
            continue
        linked_symbols = elf.get_section(int(relocation_section["sh_link"]))
        target_hint = int(relocation_section["sh_info"])
        for relocation in relocation_section.iter_relocations():
            relocation_type_number = int(relocation["r_info_type"])
            symbol_index = int(relocation["r_info_sym"])
            if relocation_type_number == _JNI_RELATIVE_POINTER_RELOCATION:
                if symbol_index:
                    continue
            elif relocation_type_number in _JNI_ABSOLUTE_POINTER_RELOCATIONS:
                if not symbol_index:
                    continue
            else:
                continue
            target = _relocation_target(
                sections,
                target_hint,
                int(relocation["r_offset"]),
                elf_type,
            )
            target_index = target["section_index"]
            target_offset = target["section_offset"]
            if target_index is None or target_offset is None:
                continue
            target_section = elf.get_section(int(target_index))
            data = target_section.data()
            if target_offset < 0 or target_offset + word_size > len(data):
                continue
            addend = (
                int(relocation["r_addend"])
                if relocation.is_RELA()
                else int.from_bytes(
                    data[target_offset : target_offset + word_size], byteorder
                )
            )
            symbol = None
            if symbol_index and isinstance(linked_symbols, symbol_table_type):
                symbol = linked_symbols.get_symbol(symbol_index)
            pointer = _resolve_relocated_pointer(
                elf,
                sections,
                symbol,
                addend,
                elf_type,
            )
            if pointer is not None:
                resolved[(int(target_index), int(target_offset))] = pointer

    records: list[dict[str, Any]] = []
    for (table_section, table_offset), name_pointer in sorted(resolved.items()):
        signature_pointer = resolved.get((table_section, table_offset + 4))
        function_pointer = resolved.get((table_section, table_offset + 8))
        if signature_pointer is None or function_pointer is None:
            continue
        name = _read_pointer_string(elf, name_pointer)
        signature = _read_pointer_string(elf, signature_pointer)
        if (
            not name
            or not signature
            or not _valid_jni_method_name(name)
            or not _valid_jni_signature(signature)
            or not function_pointer.get("executable")
        ):
            continue
        function_location = (
            int(function_pointer["section_index"]),
            int(function_pointer["section_offset"]),
        )
        records.append(
            {
                "name": name,
                "signature": signature,
                "table": {
                    "section_index": table_section,
                    "section": by_index[table_section]["name"],
                    "section_offset": table_offset,
                },
                "target": {
                    "section_index": function_location[0],
                    "section": by_index[function_location[0]]["name"],
                    "section_offset": function_location[1],
                    "symbol": symbol_by_location.get(function_location),
                },
                "provenance": "three_exact_pointer_relocations",
                "confidence": 1.0,
            }
        )
    return records


def _resolve_relocated_pointer(
    elf: Any,
    sections: list[dict[str, Any]],
    symbol: Any,
    addend: int,
    elf_type: str,
) -> dict[str, Any] | None:
    if symbol is not None and isinstance(symbol["st_shndx"], int):
        section_index = int(symbol["st_shndx"])
        section = sections[section_index]
        section_offset = int(symbol["st_value"]) + addend
        if elf_type != "ET_REL":
            section_offset -= int(section["address"])
        return _pointer_location(section, section_offset)
    if elf_type == "ET_REL":
        return None
    for section in sections:
        start = int(section["address"])
        if section["flags"]["alloc"] and start <= addend < start + int(section["size"]):
            return _pointer_location(section, addend - start)
    return None


def _pointer_location(
    section: dict[str, Any], section_offset: int
) -> dict[str, Any] | None:
    if section["flags"]["executable"]:
        section_offset &= ~1
    if not 0 <= section_offset < int(section["size"]):
        return None
    return {
        "section_index": int(section["index"]),
        "section_offset": section_offset,
        "executable": bool(section["flags"]["executable"]),
    }


def _read_pointer_string(elf: Any, pointer: dict[str, Any]) -> str | None:
    if pointer.get("executable"):
        return None
    section = elf.get_section(int(pointer["section_index"]))
    offset = int(pointer["section_offset"])
    raw = section.data()[offset : offset + 1024]
    terminator = raw.find(b"\x00")
    if terminator <= 0:
        return None
    try:
        return raw[:terminator].decode("utf-8")
    except UnicodeDecodeError:
        return None


def _valid_jni_method_name(value: str) -> bool:
    return len(value) <= 512 and all(
        character.isalnum() or character in "_$<>"
        for character in value
    )


def _valid_jni_signature(value: str) -> bool:
    if value.startswith("!"):
        value = value[1:]
    if not value.startswith("(") or ")" not in value:
        return False
    arguments, _, result = value[1:].partition(")")
    if not result:
        return False
    cursor = 0
    while cursor < len(arguments):
        cursor = _consume_jni_descriptor(arguments, cursor, allow_void=False)
        if cursor < 0:
            return False
    return _consume_jni_descriptor(result, 0, allow_void=True) == len(result)


def _consume_jni_descriptor(value: str, index: int, *, allow_void: bool) -> int:
    if index >= len(value):
        return -1
    marker = value[index]
    if marker in "ZBCSIJFD" or (allow_void and marker == "V"):
        return index + 1
    if marker == "L":
        end = value.find(";", index + 1)
        return end + 1 if end > index + 1 else -1
    if marker == "[":
        cursor = index
        while cursor < len(value) and value[cursor] == "[":
            cursor += 1
        return _consume_jni_descriptor(value, cursor, allow_void=False)
    return -1


def _symbol_section_offset(
    symbol: dict[str, Any], sections: dict[int, dict[str, Any]]
) -> int:
    section = sections[int(symbol["section_index"])]
    value = int(symbol["value"]) & (~1 if symbol["type"] == "STT_FUNC" else -1)
    return value - int(section["address"])


def _relocation_target(
    sections: list[dict[str, Any]],
    target_index: int,
    offset: int,
    elf_type: str,
) -> dict[str, Any]:
    # ET_REL offsets are section-relative and sh_info is authoritative. Dynamic
    # relocation sections in ET_DYN/ET_EXEC files may use sh_info as a PLT
    # association even though r_offset names the actual GOT slot, so resolve
    # those offsets by allocated virtual-address containment first.
    if elf_type == "ET_REL" and 0 < target_index < len(sections):
        section = sections[target_index]
        return {
            "section": section["name"],
            "section_index": target_index,
            "section_offset": offset,
            "writable": section["flags"]["writable"],
            "executable": section["flags"]["executable"],
            "tls": section["flags"]["tls"],
        }
    for section in sections:
        start = int(section["address"])
        size = int(section["size"])
        if section["flags"]["alloc"] and start <= offset < start + size:
            return {
                "section": section["name"],
                "section_index": section["index"],
                "section_offset": offset - start,
                "writable": section["flags"]["writable"],
                "executable": section["flags"]["executable"],
                "tls": section["flags"]["tls"],
            }
    return {
        "section": None,
        "section_index": None,
        "section_offset": None,
        "writable": False,
        "executable": False,
        "tls": False,
    }


def _collect_dynamic_inventory(elf: Any, dynamic_type: Any) -> dict[str, Any]:
    result: dict[str, Any] = {
        "present": False,
        "needed": [],
        "soname": None,
        "rpath": [],
        "runpath": [],
        "flags": [],
        "flags_1": [],
        "has_text_relocations": False,
        "tags": [],
    }
    for section in elf.iter_sections():
        if not isinstance(section, dynamic_type):
            continue
        result["present"] = True
        for tag in section.iter_tags():
            name = str(tag.entry["d_tag"])
            value = int(tag.entry["d_val"])
            record: dict[str, Any] = {"tag": name, "value": value}
            if name == "DT_NEEDED":
                record["string"] = tag.needed
                result["needed"].append(tag.needed)
            elif name == "DT_SONAME":
                record["string"] = tag.soname
                result["soname"] = tag.soname
            elif name == "DT_RPATH":
                record["string"] = tag.rpath
                result["rpath"].append(tag.rpath)
            elif name == "DT_RUNPATH":
                record["string"] = tag.runpath
                result["runpath"].append(tag.runpath)
            elif name == "DT_FLAGS":
                result["flags"].append(value)
                result["has_text_relocations"] |= bool(value & 0x4)
            elif name == "DT_FLAGS_1":
                result["flags_1"].append(value)
            elif name == "DT_TEXTREL":
                result["has_text_relocations"] = True
            result["tags"].append(record)
    result["needed"] = _ordered_unique(result["needed"])
    result["rpath"] = _ordered_unique(result["rpath"])
    result["runpath"] = _ordered_unique(result["runpath"])
    result["flags"] = sorted(set(result["flags"]))
    result["flags_1"] = sorted(set(result["flags_1"]))
    return result


def _collect_initializers(
    elf: Any,
    sections: list[dict[str, Any]],
    relocations: list[dict[str, Any]],
    defined_symbols: list[dict[str, Any]],
) -> dict[str, Any]:
    relocation_by_target: dict[tuple[int, int], dict[str, Any]] = {}
    for group in relocations:
        for item in group["entries"]:
            section_index = item["target"]["section_index"]
            section_offset = item["section_offset"]
            if section_index is not None and section_offset is not None:
                relocation_by_target[(section_index, section_offset)] = item
    symbols_by_address = {
        int(item["value"]) & (~1 if item["type"] == "STT_FUNC" else -1): item["name"]
        for item in defined_symbols
    }
    entries: list[dict[str, Any]] = []
    word_size = elf.elfclass // 8
    byteorder = "little" if elf.little_endian else "big"
    for section in elf.iter_sections():
        if section.name not in {".init", ".fini"} or not int(section["sh_size"]):
            continue
        entries.append(
            {
                "section": section.name,
                "value": int(section["sh_addr"]),
                "symbol": symbols_by_address.get(int(section["sh_addr"]) & ~1),
            }
        )
    for section in elf.iter_sections():
        if section.name not in {
            ".preinit_array", ".init_array", ".fini_array"
        }:
            continue
        section_index = next(
            item["index"] for item in sections if item["name"] == section.name
        )
        data = section.data()
        for offset in range(0, len(data), word_size):
            chunk = data[offset : offset + word_size]
            if len(chunk) != word_size:
                entries.append(
                    {
                        "section": section.name,
                        "offset": offset,
                        "value": None,
                        "symbol": None,
                        "malformed": True,
                    }
                )
                continue
            value = int.from_bytes(chunk, byteorder)
            relocation = relocation_by_target.get((section_index, offset))
            relocation_symbol = relocation.get("symbol") if relocation else None
            if relocation_symbol:
                symbol = relocation_symbol
            elif not relocation or relocation.get("type") == "R_ARM_RELATIVE":
                symbol = symbols_by_address.get(value & ~1)
            else:
                symbol = None
            entries.append(
                {
                    "section": section.name,
                    "offset": offset,
                    "value": value,
                    "symbol": symbol,
                    "relocation": relocation["type"] if relocation else None,
                }
            )
    dynamic_tags = {
        "DT_PREINIT_ARRAY",
        "DT_INIT",
        "DT_INIT_ARRAY",
        "DT_FINI",
        "DT_FINI_ARRAY",
    }
    for section in elf.iter_sections():
        if str(section["sh_type"]) != "SHT_DYNAMIC":
            continue
        for tag in section.iter_tags():
            name = str(tag.entry["d_tag"])
            if name in dynamic_tags:
                value = int(tag.entry["d_val"])
                entries.append(
                    {
                        "tag": name,
                        "value": value,
                        "symbol": symbols_by_address.get(value & ~1),
                    }
                )
    return {"entries": entries}


def _collect_notes(elf: Any, note_type: Any) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    for section in elf.iter_sections():
        if not isinstance(section, note_type):
            continue
        for note in section.iter_notes():
            descriptor = note["n_desc"]
            raw = note.get("n_descdata")
            if not isinstance(raw, bytes):
                raw = (
                    descriptor
                    if isinstance(descriptor, bytes)
                    else str(descriptor).encode("utf-8")
                )
            record: dict[str, Any] = {
                "section": section.name,
                "name": str(note["n_name"]),
                "type": str(note["n_type"]),
                "size": int(note["n_descsz"]),
                "sha256": hashlib.sha256(raw).hexdigest(),
            }
            if str(note["n_name"]) == "Android" and len(raw) >= 4:
                record["android"] = {
                    "api_level": int.from_bytes(raw[:4], "little"),
                    "ndk_version": _nul_text(raw[4:68]),
                    "ndk_build": _nul_text(raw[68:132]),
                }
            elif isinstance(descriptor, str):
                record["description"] = descriptor
            result.append(record)
    return result


def _collect_arm_attributes(elf: Any) -> list[dict[str, Any]]:
    section = elf.get_section_by_name(".ARM.attributes")
    if section is None or not hasattr(section, "iter_subsections"):
        return []
    result: list[dict[str, Any]] = []
    try:
        for subsection in section.iter_subsections():
            vendor = str(subsection.header["vendor_name"])
            for scope in subsection.iter_subsubsections():
                for attribute in scope.iter_attributes():
                    result.append(
                        {
                            "vendor": vendor,
                            "scope": str(scope.header.tag),
                            "tag": str(attribute.tag),
                            "value": _json_value(attribute.value),
                        }
                    )
    except (KeyError, TypeError, ValueError):
        return [
            {
                "vendor": None,
                "scope": None,
                "tag": "unparsed",
                "value": hashlib.sha256(section.data()).hexdigest(),
            }
        ]
    return result


def _collect_decoded_coverage(
    declared: list[dict[str, Any]],
    functions: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Overlay strict extraction ranges without exposing virtual addresses."""

    result: list[dict[str, Any]] = []
    for section in declared:
        ranges: dict[tuple[int, int], set[str]] = {}
        for function in functions:
            evidence = function.get("extraction_evidence") or {}
            boundary = evidence.get("boundary") or {}
            coverage = evidence.get("coverage") or {}
            if "section_index" in boundary:
                if int(boundary["section_index"]) != int(
                    section["section_index"]
                ):
                    continue
            elif function.get("section") != section["section"]:
                continue
            if evidence and not coverage.get("complete", False):
                continue
            if "section_offset" not in boundary or "size" not in boundary:
                continue
            start = int(boundary["section_offset"])
            end = start + int(boundary["size"])
            if 0 <= start < end <= int(section["size"]):
                ranges.setdefault((start, end), set()).add(
                    str(function["symbol"])
                )
        if not ranges:
            # Schema-1 packets predate extraction evidence. Keep their declared
            # symbol coverage so checkpoint readers fail no less safely.
            packet_symbols = {str(item["symbol"]) for item in functions}
            for item in section["function_ranges"]:
                symbols = set(item["symbols"]) & packet_symbols
                if symbols:
                    start = int(item["offset"])
                    ranges.setdefault(
                        (start, start + int(item["size"])), set()
                    ).update(symbols)
        result.append(
            _coverage_record(
                section=section["section"],
                section_index=section["section_index"],
                role=section["role"],
                size=int(section["size"]),
                ranges=ranges,
            )
        )
    return result


def _coverage_record(
    *,
    section: str,
    section_index: int,
    role: str,
    size: int,
    ranges: dict[tuple[int, int], set[str]],
) -> dict[str, Any]:
    intervals = [
        (start, end, sorted(names))
        for (start, end), names in ranges.items()
    ]
    intervals.sort()
    overlaps: list[dict[str, Any]] = []
    merged: list[tuple[int, int]] = []
    for start, end, names in intervals:
        if merged and start < merged[-1][1]:
            overlaps.append(
                {
                    "offset": start,
                    "size": min(end, merged[-1][1]) - start,
                    "symbols": names,
                }
            )
        if not merged or start > merged[-1][1]:
            merged.append((start, end))
        else:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
    gaps: list[dict[str, int]] = []
    cursor = 0
    for start, end in merged:
        if cursor < start:
            gaps.append({"offset": cursor, "size": start - cursor})
        cursor = max(cursor, end)
    if cursor < size:
        gaps.append({"offset": cursor, "size": size - cursor})
    return {
        "section": section,
        "section_index": section_index,
        "role": role,
        "size": size,
        "function_ranges": [
            {"offset": start, "size": end - start, "symbols": names}
            for start, end, names in intervals
        ],
        "unexplained_ranges": gaps,
        "overlaps": overlaps,
    }


def _collect_executable_coverage(
    sections: list[dict[str, Any]],
    functions: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    for section in sections:
        if not section["flags"]["executable"] or not section["size"]:
            continue
        ranges: dict[tuple[int, int], set[str]] = {}
        for symbol in functions:
            if symbol["section_index"] != section["index"] or not symbol["size"]:
                continue
            start = (int(symbol["value"]) & ~1) - int(section["address"])
            end = start + int(symbol["size"])
            if 0 <= start < end <= int(section["size"]):
                ranges.setdefault((start, end), set()).add(symbol["name"])
        result.append(
            _coverage_record(
                section=section["name"],
                section_index=section["index"],
                role=section["role"],
                size=int(section["size"]),
                ranges=ranges,
            )
        )
    return result


def _is_unreconstructed_alloc_section(section: dict[str, Any]) -> bool:
    if not section["size"] or not section["flags"]["alloc"]:
        return False
    if section["flags"]["executable"]:
        return False
    if section["name"] in _UNWIND_SECTIONS:
        return False
    if section["name"] in _LINKER_INFRASTRUCTURE_NAMES:
        return False
    if section["type"] in _LINKER_INFRASTRUCTURE:
        return False
    if section["type"] == "SHT_NOTE":
        return False
    if section["name"].startswith(".gnu.version"):
        return False
    return True


def _deduplicate_diagnostics(
    diagnostics: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    seen: set[str] = set()
    result: list[dict[str, Any]] = []
    for item in diagnostics:
        key = repr(sorted(item.items()))
        if key not in seen:
            seen.add(key)
            result.append(item)
    return sorted(
        result,
        key=lambda item: (
            str(item.get("code")),
            str(item.get("section")),
            str(item.get("symbol")),
            int(item.get("offset", -1)),
        ),
    )


def _base_symbol(value: str) -> str:
    return value.split("@", 1)[0]


def _nul_text(value: bytes) -> str:
    return value.split(b"\0", 1)[0].decode("utf-8", errors="replace")


def _json_value(value: Any) -> Any:
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    if isinstance(value, bytes):
        return value.hex()
    return str(value)


def _ordered_unique(values: list[Any]) -> list[Any]:
    result: list[Any] = []
    seen: set[Any] = set()
    for value in values:
        if value not in seen:
            seen.add(value)
            result.append(value)
    return result

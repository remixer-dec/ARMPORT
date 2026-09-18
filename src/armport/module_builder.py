"""Deterministic reconstruction of the initially supported ELF module state."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

from .abi import import_lowerings_for, lowering_records
from .errors import DependencyError, ProviderError, ToolchainError
from .layout import map_wide_source_offset

_SECTION_NAME = re.compile(r"^\.[A-Za-z0-9_.+-]+$")
_SYMBOL_NAME = re.compile(r"^[A-Za-z_.$][A-Za-z0-9_.$]*$")
_DYNAMIC_NAME = re.compile(r"^[A-Za-z0-9_.+-]+$")
_LINKER_SECTIONS = {
    ".dynamic",
    ".dynstr",
    ".dynsym",
    ".got",
    ".got.plt",
    ".gnu.hash",
    ".hash",
    ".rel.dyn",
    ".rela.dyn",
    ".rel.plt",
    ".rela.plt",
}
_INITIALIZER_SECTIONS = {".preinit_array", ".init_array", ".fini_array"}
_UNWIND_SECTIONS = {
    ".ARM.exidx",
    ".ARM.extab",
    ".eh_frame",
    ".eh_frame_hdr",
    ".gcc_except_table",
}
_RECONSTRUCTED_GENERIC_BLOCKERS = {
    "ALLOC_SECTION_NOT_RECONSTRUCTED",
    "DATA_RELOCATION_NOT_RECONSTRUCTED",
    "DEPENDENCIES_NOT_RECONSTRUCTED",
    "DYNAMIC_FLAGS_NOT_PRESERVED",
    "DYNAMIC_SEARCH_PATH_NOT_PRESERVED",
    "EXPORT_BINDING_NOT_PRESERVED",
    "EXPORT_VISIBILITY_NOT_PRESERVED",
    "EXPORTED_DATA_NOT_RECONSTRUCTED",
    "INITIALIZER_NOT_RECONSTRUCTED",
    "SONAME_NOT_PRESERVED",
    "SYMBOL_ALIAS_NOT_PRESERVED",
    "UNWIND_METADATA_NOT_REGENERATED",
}


def plan_module_reconstruction(
    path: Path,
    inventory: dict[str, Any],
    functions: list[dict[str, Any]],
    *,
    native_ownership_plan: dict[str, Any] | None = None,
    address_profile: str | None = None,
    frozen_layouts: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Plan only state that can be migrated without inferring source types."""

    ELFFile, SymbolTableSection = _load_dependencies()
    wide = address_profile == "wide_data64"
    if wide and (not isinstance(frozen_layouts, dict)
                 or frozen_layouts.get("ledger_version") != 3):
        raise ValueError("wide module reconstruction needs the frozen version-3 ledger")
    diagnostics: list[dict[str, Any]] = []
    section_plans: list[dict[str, Any]] = []
    function_symbols = {
        str(name)
        for item in functions
        for name in [
            item["symbol"],
            *(
                entry.get("name")
                for entry in item.get("extraction_evidence", {})
                .get("ownership", {})
                .get("entries", [])
                if isinstance(entry, dict) and entry.get("name")
            ),
        ]
    }
    alias_groups = [
        dict(item)
        for item in (native_ownership_plan or {}).get("alias_groups", [])
        if isinstance(item, dict)
    ]
    for function in (native_ownership_plan or {}).get("functions", {}).values():
        if not isinstance(function, dict):
            continue
        function_symbols.update(
            str(item["name"])
            for item in function.get("same_address_aliases", [])
            if isinstance(item, dict) and isinstance(item.get("name"), str)
        )
    relocations_by_target: dict[int, list[dict[str, Any]]] = {}
    for group in inventory.get("relocations", []):
        for relocation in group.get("entries", []):
            target_index = relocation.get("target", {}).get("section_index")
            if isinstance(target_index, int):
                relocations_by_target.setdefault(target_index, []).append(relocation)

    with path.open("rb") as handle:
        elf = ELFFile(handle)
        symbols_by_section = _data_symbols(elf, SymbolTableSection, diagnostics)
        for record in inventory.get("sections", []):
            if not _requires_data_reconstruction(record):
                continue
            if record.get("flags", {}).get("tls"):
                diagnostics.append(
                    _diagnostic(
                        "MODULE_TLS_SECTION_UNSUPPORTED",
                        "TLS data needs an explicit AArch64 TLS model",
                        section=record["name"],
                    )
                )
                continue
            index = int(record["index"])
            relocations = relocations_by_target.get(index, [])
            if record["type"] not in {"SHT_PROGBITS", "SHT_NOBITS"}:
                diagnostics.append(
                    _diagnostic(
                        "MODULE_DATA_SECTION_TYPE_UNSUPPORTED",
                        f"{record['name']} has unsupported type {record['type']}",
                        section=record["name"],
                    )
                )
                continue
            if not _SECTION_NAME.fullmatch(str(record["name"])):
                diagnostics.append(
                    _diagnostic(
                        "MODULE_DATA_SECTION_NAME_UNSUPPORTED",
                        "allocated section name cannot be represented safely",
                        section=record["name"],
                    )
                )
                continue
            section = elf.get_section(index)
            raw = b"" if record["type"] == "SHT_NOBITS" else section.data()
            if len(raw) != (0 if record["type"] == "SHT_NOBITS" else int(record["size"])):
                diagnostics.append(
                    _diagnostic(
                        "MODULE_DATA_SECTION_TRUNCATED",
                        f"{record['name']} does not contain its declared bytes",
                        section=record["name"],
                    )
                )
                continue
            encoding = (
                "zero"
                if record["type"] == "SHT_NOBITS"
                else "bytes"
            )
            pointer_entries: list[dict[str, Any]] = []
            if relocations:
                pointer_entries = _plan_pointer_entries(raw, relocations)
                if not pointer_entries:
                    diagnostics.append(
                        _diagnostic(
                            "MODULE_DATA_RELOCATION_UNSUPPORTED",
                            (
                                f"{record['name']} is not an exact array of "
                                "relocated ARM pointer slots"
                            ),
                            section=record["name"],
                            relocation_types=sorted(
                                {str(item["type"]) for item in relocations}
                            ),
                        )
                    )
                    continue
                encoding = "pointer_table"
            section_symbols = [
                _remap_data_symbol(item, encoding)
                for item in symbols_by_section.get(index, [])
            ]
            target_size = (
                int(record["size"]) * 2
                if encoding == "pointer_table"
                else int(record["size"])
            )
            invalid_symbol = next(
                (
                    item
                    for item in section_symbols
                    if item.get("mapping_invalid")
                    or not 0 <= int(item["offset"]) <= target_size
                    or int(item["offset"]) + int(item["size"]) > target_size
                ),
                None,
            )
            if invalid_symbol:
                diagnostics.append(
                    _diagnostic(
                        "MODULE_DATA_SYMBOL_RANGE_INVALID",
                        f"data symbol {invalid_symbol['name']!r} is out of range",
                        section=record["name"],
                        symbol=invalid_symbol["name"],
                    )
                )
                continue
            section_plans.append(
                {
                    "index": index,
                    "name": record["name"],
                    "type": record["type"],
                    "encoding": encoding,
                    "source_size": int(record["size"]),
                    "size": target_size,
                    "alignment": max(
                        8 if encoding == "pointer_table" else 1,
                        int(record["alignment"]),
                    ),
                    "writable": bool(record["flags"]["writable"]),
                    "sha256": hashlib.sha256(raw).hexdigest(),
                    "symbols": section_symbols,
                    "pointer_entries": pointer_entries,
                }
            )

    if wide:
        for plan in section_plans:
            if plan["encoding"] != "pointer_table":
                continue
            matches = [family for family in frozen_layouts["object_families"]
                       if family.get("outcome") == "wide_data64"
                       and family.get("armv7_size") == plan["source_size"]
                       and family.get("aarch64_size") == plan["size"]
                       and family.get("stride_facts")
                       and all(item.get("role") == "pointer_array"
                               for item in family["stride_facts"])]
            if len(matches) != 1:
                diagnostics.append(_diagnostic(
                    "GLOBAL_POINTER_RELOCATION_UNRESOLVED",
                    "pointer table has no unique frozen wide family",
                    section=plan["name"],
                ))
            else:
                plan["wide_family"] = matches[0]["object_family"]
                plan["wide_layout"] = matches[0]

    _resolve_pointer_entries(
        section_plans,
        inventory=inventory,
        functions=functions,
        diagnostics=diagnostics,
    )
    if wide:
        data_symbols = {
            str(symbol["name"])
            for plan in section_plans
            for symbol in plan.get("symbols", [])
        }
        for plan in section_plans:
            if plan["encoding"] != "pointer_table":
                continue
            for entry in plan["pointer_entries"]:
                if entry["kind"] == "null":
                    entry["role"] = "data_pointer"
                    continue
                expression = entry.get("expression")
                if not isinstance(expression, str) or expression not in data_symbols:
                    diagnostics.append(_diagnostic(
                        "GLOBAL_POINTER_RELOCATION_UNRESOLVED",
                        "wide pointer slot does not resolve to reconstructed data",
                        section=plan["name"], offset=entry["source_offset"],
                    ))
                else:
                    entry["role"] = "data_pointer"
            plan.pop("wide_layout", None)

    dynamic = inventory.get("dynamic", {})
    dynamic_plan = {
        "needed": [str(item) for item in dynamic.get("needed", [])],
        "soname": dynamic.get("soname"),
        "rpath": [str(item) for item in dynamic.get("rpath", [])],
        "runpath": [str(item) for item in dynamic.get("runpath", [])],
        "bind_now": False,
    }
    if dynamic_plan["rpath"] and dynamic_plan["runpath"]:
        diagnostics.append(
            _diagnostic(
                "MODULE_DYNAMIC_SEARCH_PATH_UNSUPPORTED",
                "simultaneous DT_RPATH and DT_RUNPATH cannot be reproduced exactly",
                rpath=dynamic_plan["rpath"],
                runpath=dynamic_plan["runpath"],
            )
        )
    for name in [
        *dynamic_plan["needed"],
        *([dynamic_plan["soname"]] if dynamic_plan["soname"] else []),
    ]:
        if not _DYNAMIC_NAME.fullmatch(str(name)):
            diagnostics.append(
                _diagnostic(
                    "MODULE_DYNAMIC_NAME_UNSUPPORTED",
                    f"dynamic name {name!r} cannot be emitted safely",
                )
            )
    flags = {int(item) for item in dynamic.get("flags", [])}
    flags_1 = {int(item) for item in dynamic.get("flags_1", [])}
    if flags - {0, 8} or flags_1 - {0, 1}:
        diagnostics.append(
            _diagnostic(
                "MODULE_DYNAMIC_FLAGS_UNSUPPORTED",
                "only DF_BIND_NOW/DF_1_NOW can be regenerated initially",
                flags=sorted(flags),
                flags_1=sorted(flags_1),
            )
        )
    dynamic_plan["bind_now"] = bool(8 in flags or 1 in flags_1)
    if dynamic.get("has_text_relocations"):
        diagnostics.append(
            _diagnostic(
                "MODULE_TEXT_RELOCATION_UNSUPPORTED",
                "text relocations cannot be migrated to AArch64",
            )
        )

    initializer_plan = _plan_initializers(
        inventory.get("initializers", {}).get("entries", []),
        function_symbols,
        diagnostics,
    )
    unwind_sections = set(
        inventory.get("unwind_and_exceptions", {}).get("sections", [])
    )
    exception_symbols = inventory.get("unwind_and_exceptions", {}).get(
        "symbols", []
    )
    drop_arm_unwind = bool(unwind_sections) and unwind_sections <= {
        ".ARM.exidx"
    } and not exception_symbols
    if unwind_sections and not drop_arm_unwind:
        diagnostics.append(
            _diagnostic(
                "MODULE_UNWIND_REGENERATION_UNSUPPORTED",
                "only non-exception ARM.exidx metadata may be deliberately omitted",
                sections=sorted(unwind_sections),
                symbols=exception_symbols,
            )
        )

    imports = {
        str(item["name"]).split("@", 1)[0]
        for item in (
            inventory.get("symbols", {}).get("imports", [])
            + inventory.get("symbols", {}).get("undefined", [])
        )
    }
    lowerings = import_lowerings_for(imports)
    allowed_imports = sorted(
        {
            (
                lowerings[name]["target"]
                if name in lowerings and lowerings[name]["target"]
                else name
            )
            for name in imports
        }
    )
    exported_names = sorted(
        {
            str(item["name"]).split("@", 1)[0]
            for item in inventory.get("symbols", {}).get("exports", [])
        }
    )
    _check_export_and_alias_support(
        inventory,
        section_plans=section_plans,
        function_symbols=function_symbols,
        alias_groups=alias_groups,
        diagnostics=diagnostics,
    )

    return {
        "schema_version": 1,
        "status": "supported" if not diagnostics else "unsupported",
        "sections": section_plans,
        "initializers": initializer_plan,
        "dynamic": dynamic_plan,
        "exports": exported_names,
        "function_aliases": alias_groups,
        "import_lowerings": lowerings,
        "import_lowering_records": lowering_records(lowerings),
        "allowed_imports": allowed_imports,
        "drop_arm_unwind": drop_arm_unwind,
        "diagnostics": diagnostics,
        "resolved_eligibility_blockers": sorted(_RECONSTRUCTED_GENERIC_BLOCKERS),
        **({"address_profile": "wide_data64",
            "wide_layout_contract": sorted(
                {plan["wide_family"] for plan in section_plans
                 if "wide_family" in plan})} if wide else {}),
    }


def write_module_support(
    input_elf: Path,
    plan: dict[str, Any],
    *,
    source_path: Path,
    object_path: Path,
    version_script_path: Path,
    assembler: Any,
) -> list[Path]:
    """Emit trusted data/shims and assemble them as one extra link object."""

    if plan.get("status") != "supported":
        raise ToolchainError("cannot build an unsupported module plan")
    source = _render_module_assembly(input_elf, plan)
    source_path.parent.mkdir(parents=True, exist_ok=True)
    source_path.write_text(source, encoding="utf-8")
    _write_version_script(version_script_path, plan.get("exports", []))
    if not _plan_needs_object(plan):
        object_path.unlink(missing_ok=True)
        return []
    diagnostics = assembler.assemble(source_path, object_path)
    errors = [item.message for item in diagnostics if item.severity == "error"]
    if errors:
        raise ToolchainError(f"module support assembly failed: {errors[0]}")
    return [object_path]


def module_link_metadata(plan: dict[str, Any]) -> dict[str, Any]:
    return {
        "needed": list(plan.get("dynamic", {}).get("needed", [])),
        "soname": plan.get("dynamic", {}).get("soname"),
        "rpath": list(plan.get("dynamic", {}).get("rpath", [])),
        "runpath": list(plan.get("dynamic", {}).get("runpath", [])),
        "bind_now": bool(plan.get("dynamic", {}).get("bind_now")),
    }


def module_plan_failure(plan: dict[str, Any]) -> dict[str, Any]:
    return {
        "function_id": None,
        "status": "unsupported_module",
        "reason": "module reconstruction planning failed",
        "diagnostics": plan.get("diagnostics", []),
    }


def _render_module_assembly(input_elf: Path, plan: dict[str, Any]) -> str:
    ELFFile, _ = _load_dependencies()
    lines = [".arch armv8-a"]
    with input_elf.open("rb") as handle:
        elf = ELFFile(handle)
        for section_plan in plan.get("sections", []):
            section = elf.get_section(int(section_plan["index"]))
            raw = (
                b""
                if section_plan["type"] == "SHT_NOBITS"
                else section.data()
            )
            if hashlib.sha256(raw).hexdigest() != section_plan["sha256"]:
                raise ToolchainError(
                    f"input section changed after planning: {section_plan['name']}"
                )
            section_type = (
                "%nobits"
                if section_plan["type"] == "SHT_NOBITS"
                else "%progbits"
            )
            flags = "aw" if section_plan["writable"] else "a"
            lines.extend(
                [
                    f'.section {section_plan["name"]},"{flags}",{section_type}',
                    f'.balign {section_plan["alignment"]}',
                ]
            )
            if section_plan.get("encoding") == "pointer_table":
                lines.extend(
                    _render_pointer_contents(
                        section_plan.get("pointer_entries", []),
                        symbols=section_plan.get("symbols", []),
                        size=int(section_plan["size"]),
                    )
                )
            else:
                lines.extend(
                    _render_section_contents(
                        raw,
                        size=int(section_plan["size"]),
                        symbols=section_plan.get("symbols", []),
                        nobits=section_plan["type"] == "SHT_NOBITS",
                    )
                )
    for initializer in plan.get("initializers", []):
        section_kind = {
            ".preinit_array": "%preinit_array",
            ".init_array": "%init_array",
            ".fini_array": "%fini_array",
        }[initializer["section"]]
        lines.extend(
            [
                f'.section {initializer["section"]},"aw",{section_kind}',
                ".balign 8",
                f'.xword {initializer["symbol"]}',
            ]
        )
    for lowering in plan.get("import_lowering_records", []):
        lines.extend(_render_import_shim(lowering))
    lines.append('.section .note.GNU-stack,"",%progbits')
    return "\n".join(lines) + "\n"


def _render_section_contents(
    raw: bytes,
    *,
    size: int,
    symbols: list[dict[str, Any]],
    nobits: bool,
) -> list[str]:
    labels: dict[int, list[dict[str, Any]]] = {}
    for symbol in symbols:
        labels.setdefault(int(symbol["offset"]), []).append(symbol)
    boundaries = sorted({0, size, *labels})
    lines: list[str] = []
    for ordinal, offset in enumerate(boundaries[:-1]):
        for symbol in labels.get(offset, []):
            lines.extend(_symbol_prefix(symbol))
            lines.append(f'{symbol["name"]}:')
            if int(symbol["size"]):
                lines.append(f'.size {symbol["name"]}, {int(symbol["size"])}')
        end = boundaries[ordinal + 1]
        length = end - offset
        if not length:
            continue
        if nobits:
            lines.append(f".zero {length}")
        else:
            for cursor in range(offset, end, 16):
                chunk = raw[cursor : min(cursor + 16, end)]
                lines.append(".byte " + ", ".join(f"0x{byte:02x}" for byte in chunk))
    for symbol in labels.get(size, []):
        lines.extend(_symbol_prefix(symbol))
        lines.append(f'{symbol["name"]}:')
        lines.append(f'.size {symbol["name"]}, 0')
    return lines


def _render_pointer_contents(
    entries: list[dict[str, Any]],
    *,
    symbols: list[dict[str, Any]],
    size: int,
) -> list[str]:
    labels: dict[int, list[dict[str, Any]]] = {}
    for symbol in symbols:
        labels.setdefault(int(symbol["offset"]), []).append(symbol)
    lines: list[str] = []
    for ordinal, entry in enumerate(entries):
        offset = ordinal * 8
        for symbol in labels.get(offset, []):
            lines.extend(_symbol_prefix(symbol))
            lines.append(f'{symbol["name"]}:')
            if int(symbol["size"]):
                lines.append(f'.size {symbol["name"]}, {int(symbol["size"])}')
        lines.append(f'.xword {entry["expression"]}')
    for symbol in labels.get(size, []):
        lines.extend(_symbol_prefix(symbol))
        lines.append(f'{symbol["name"]}:')
        lines.append(f'.size {symbol["name"]}, 0')
    return lines


def _symbol_prefix(symbol: dict[str, Any]) -> list[str]:
    name = symbol["name"]
    lines: list[str] = []
    if symbol["binding"] == "STB_GLOBAL":
        lines.append(f".global {name}")
    elif symbol["binding"] == "STB_WEAK":
        lines.append(f".weak {name}")
    if symbol["visibility"] in {"STV_HIDDEN", "STV_INTERNAL"}:
        lines.append(f".hidden {name}")
    elif symbol["visibility"] == "STV_PROTECTED":
        lines.append(f".protected {name}")
    lines.append(f".type {name}, %object")
    return lines


def _render_import_shim(record: dict[str, str]) -> list[str]:
    source, kind, target = record["source"], record["kind"], record["target"]
    lines = [
        ".text",
        ".balign 4",
        f".global {source}",
        f".hidden {source}",
        f".type {source}, %function",
        f"{source}:",
    ]
    if kind == "tail_call":
        lines.append(f"b {target}")
    elif kind == "aeabi_memset":
        lines.extend(["mov x3, x1", "mov w1, w2", "mov x2, x3", f"b {target}"])
    elif kind == "aeabi_memclr":
        lines.extend(["mov x2, x1", "mov w1, wzr", f"b {target}"])
    elif kind == "aeabi_atexit":
        lines.extend(["mov x3, x0", "mov x0, x1", "mov x1, x3", f"b {target}"])
    else:
        raise ToolchainError(f"unknown import lowering kind {kind!r}")
    lines.append(f".size {source}, .-{source}")
    return lines


def _write_version_script(path: Path, exports: list[str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = ["{"]
    if exports:
        lines.append("  global:")
        lines.extend(f"    {name};" for name in sorted(set(exports)))
    lines.extend(["  local:", "    *;", "};", ""])
    path.write_text("\n".join(lines), encoding="utf-8")


def _plan_needs_object(plan: dict[str, Any]) -> bool:
    return bool(
        plan.get("sections")
        or plan.get("initializers")
        or plan.get("import_lowering_records")
    )


def _requires_data_reconstruction(section: dict[str, Any]) -> bool:
    if not section.get("size") or not section.get("flags", {}).get("alloc"):
        return False
    if section.get("flags", {}).get("executable"):
        return False
    name = str(section.get("name"))
    if (
        name in _LINKER_SECTIONS
        or name in _INITIALIZER_SECTIONS
        or name in _UNWIND_SECTIONS
        or name.startswith(".gnu.version")
        or section.get("type") in {
            "SHT_DYNAMIC",
            "SHT_DYNSYM",
            "SHT_HASH",
            "SHT_GNU_HASH",
            "SHT_NOTE",
            "SHT_REL",
            "SHT_RELA",
        }
    ):
        return False
    return True


def _plan_pointer_entries(
    raw: bytes, relocations: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    if not raw or len(raw) % 4:
        return []
    by_offset: dict[int, dict[str, Any]] = {}
    for relocation in relocations:
        offset = relocation.get("section_offset")
        if (
            not isinstance(offset, int)
            or offset % 4
            or offset in by_offset
            or offset < 0
            or offset + 4 > len(raw)
        ):
            return []
        by_offset[offset] = relocation
    entries: list[dict[str, Any]] = []
    for offset in range(0, len(raw), 4):
        word = int.from_bytes(raw[offset : offset + 4], "little")
        relocation = by_offset.get(offset)
        if relocation is None:
            if word:
                return []
            entries.append({"kind": "null", "source_offset": offset})
            continue
        relocation_type = str(relocation.get("type"))
        symbol = relocation.get("symbol")
        if relocation_type in {"R_ARM_ABS32", "R_ARM_TARGET1"} and symbol:
            entries.append(
                {
                    "kind": "symbol",
                    "source_offset": offset,
                    "symbol": str(symbol).split("@", 1)[0],
                    "addend": word,
                }
            )
        elif relocation_type == "R_ARM_RELATIVE" and not symbol:
            entries.append(
                {
                    "kind": "relative",
                    "source_offset": offset,
                    "source_address": word,
                }
            )
        else:
            return []
    return entries


def _remap_data_symbol(
    symbol: dict[str, Any], encoding: str
) -> dict[str, Any]:
    result = dict(symbol)
    if encoding != "pointer_table":
        return result
    offset = int(result["offset"])
    size = int(result["size"])
    result["mapping_invalid"] = bool(offset % 4 or size % 4)
    result["offset"] = offset * 2
    result["size"] = size * 2
    return result


def _resolve_pointer_entries(
    plans: list[dict[str, Any]],
    *,
    inventory: dict[str, Any],
    functions: list[dict[str, Any]],
    diagnostics: list[dict[str, Any]],
) -> None:
    by_index = {int(item["index"]): item for item in plans}
    sections = [
        item
        for item in inventory.get("sections", [])
        if item.get("flags", {}).get("alloc") and int(item.get("size", 0))
    ]
    function_locations: dict[tuple[int, int], str] = {}
    for function in functions:
        boundary = (
            function.get("extraction_evidence", {}).get("boundary", {})
        )
        if "section_index" in boundary and "section_offset" in boundary:
            function_locations[
                (
                    int(boundary["section_index"]),
                    int(boundary["section_offset"]),
                )
            ] = str(function["symbol"])
    for function in functions:
        evidence = function.get("extraction_evidence", {})
        boundary = evidence.get("boundary", {})
        section_index = boundary.get("section_index")
        section_offset = boundary.get("section_offset")
        if not isinstance(section_index, int) or not isinstance(section_offset, int):
            continue
        for entry in evidence.get("ownership", {}).get("entries", []):
            if (
                not isinstance(entry, dict)
                or not isinstance(entry.get("offset"), int)
                or not isinstance(entry.get("name"), str)
            ):
                continue
            function_locations.setdefault(
                (section_index, section_offset + int(entry["offset"])),
                str(entry["name"]),
            )

    for plan in plans:
        if plan.get("encoding") != "pointer_table":
            continue
        for entry in plan.get("pointer_entries", []):
            if entry["kind"] == "null":
                entry["expression"] = "0"
                continue
            if entry["kind"] == "symbol":
                addend = int(entry.get("addend", 0))
                if addend:
                    diagnostics.append(
                        _diagnostic(
                            "MODULE_POINTER_SYMBOL_ADDEND_UNSUPPORTED",
                            "symbol-relative pointer slots initially require zero addends",
                            section=plan["name"],
                            offset=entry["source_offset"],
                            symbol=entry["symbol"],
                            addend=addend,
                        )
                    )
                    entry["expression"] = "0"
                else:
                    entry["expression"] = entry["symbol"]
                continue

            source_address = int(entry["source_address"])
            location = _locate_alloc_address(sections, source_address)
            if location is None:
                diagnostics.append(
                    _diagnostic(
                        "MODULE_RELATIVE_POINTER_TARGET_UNRESOLVED",
                        "relative pointer slot does not resolve into an allocated section",
                        section=plan["name"],
                        offset=entry["source_offset"],
                        source_address=source_address,
                    )
                )
                entry["expression"] = "0"
                continue
            target_section, source_offset = location
            target_index = int(target_section["index"])
            if target_section.get("flags", {}).get("executable"):
                source_offset &= ~1
                symbol = function_locations.get((target_index, source_offset))
                if not symbol:
                    diagnostics.append(
                        _diagnostic(
                            "MODULE_CODE_POINTER_TARGET_UNRESOLVED",
                            "code pointer does not name an exact translated function entry",
                            section=plan["name"],
                            offset=entry["source_offset"],
                            target_section=target_section["name"],
                            target_offset=source_offset,
                        )
                    )
                    entry["expression"] = "0"
                else:
                    entry["expression"] = symbol
                continue

            target_plan = by_index.get(target_index)
            if target_plan is None:
                diagnostics.append(
                    _diagnostic(
                        "MODULE_DATA_POINTER_TARGET_UNSUPPORTED",
                        "pointer target section is not itself reconstructable",
                        section=plan["name"],
                        offset=entry["source_offset"],
                        target_section=target_section["name"],
                    )
                )
                entry["expression"] = "0"
                continue
            target_offset = _map_data_offset(target_plan, source_offset)
            if target_offset is None:
                diagnostics.append(
                    _diagnostic(
                        "MODULE_DATA_POINTER_TARGET_MISALIGNED",
                        "pointer target cannot be mapped after pointer-width migration",
                        section=plan["name"],
                        offset=entry["source_offset"],
                        target_section=target_section["name"],
                        target_offset=source_offset,
                    )
                )
                entry["expression"] = "0"
                continue
            existing = next(
                (
                    item["name"]
                    for item in target_plan.get("symbols", [])
                    if int(item["offset"]) == target_offset
                ),
                None,
            )
            if existing is None:
                existing = (
                    f".Larmport_data_{target_index}_{source_offset:x}"
                )
                target_plan.setdefault("symbols", []).append(
                    {
                        "name": existing,
                        "offset": target_offset,
                        "size": 0,
                        "binding": "STB_LOCAL",
                        "visibility": "STV_DEFAULT",
                    }
                )
                target_plan["symbols"].sort(
                    key=lambda item: (int(item["offset"]), str(item["name"]))
                )
            entry["expression"] = existing


def _locate_alloc_address(
    sections: list[dict[str, Any]], address: int
) -> tuple[dict[str, Any], int] | None:
    for section in sections:
        start = int(section["address"])
        candidate = address
        if section.get("flags", {}).get("executable"):
            candidate &= ~1
        if start <= candidate < start + int(section["size"]):
            return section, candidate - start
    return None


def _map_data_offset(plan: dict[str, Any], source_offset: int) -> int | None:
    if "wide_layout" in plan:
        try:
            return map_wide_source_offset(plan["wide_layout"], source_offset)
        except (ProviderError, KeyError, TypeError):
            return None
    if plan.get("encoding") != "pointer_table":
        return source_offset
    if source_offset % 4:
        return None
    return source_offset * 2


def _data_symbols(
    elf: Any,
    symbol_table_type: Any,
    diagnostics: list[dict[str, Any]],
) -> dict[int, list[dict[str, Any]]]:
    by_section: dict[int, dict[tuple[Any, ...], dict[str, Any]]] = {}
    locations_by_name: dict[str, set[tuple[int, int]]] = {}
    elf_type = str(elf.header["e_type"])
    for table in elf.iter_sections():
        if not isinstance(table, symbol_table_type):
            continue
        for symbol in table.iter_symbols():
            section_index = symbol["st_shndx"]
            if (
                not symbol.name
                or symbol.name in {"$a", "$d", "$t", "$x"}
                or not isinstance(section_index, int)
                or str(symbol["st_info"]["type"]) not in {"STT_OBJECT", "STT_NOTYPE"}
            ):
                continue
            if not _SYMBOL_NAME.fullmatch(symbol.name):
                diagnostics.append(
                    _diagnostic(
                        "MODULE_DATA_SYMBOL_NAME_UNSUPPORTED",
                        f"symbol {symbol.name!r} cannot be emitted safely",
                        symbol=symbol.name,
                    )
                )
                continue
            section = elf.get_section(section_index)
            if int(section["sh_flags"]) & 0x4:
                continue
            value = int(symbol["st_value"])
            offset = value if elf_type == "ET_REL" else value - int(section["sh_addr"])
            record = {
                "name": symbol.name,
                "offset": offset,
                "size": int(symbol["st_size"]),
                "binding": str(symbol["st_info"]["bind"]),
                "visibility": str(symbol["st_other"]["visibility"]),
            }
            key = (
                record["name"],
                record["offset"],
                record["size"],
                record["binding"],
                record["visibility"],
            )
            by_section.setdefault(section_index, {})[key] = record
            locations_by_name.setdefault(symbol.name, set()).add(
                (section_index, offset)
            )
    for name, locations in sorted(locations_by_name.items()):
        if len(locations) > 1:
            diagnostics.append(
                _diagnostic(
                    "MODULE_DATA_SYMBOL_AMBIGUOUS",
                    f"symbol {name!r} has multiple data definitions",
                    symbol=name,
                    locations=sorted(locations),
                )
            )
    return {
        index: sorted(records.values(), key=lambda item: (item["offset"], item["name"]))
        for index, records in by_section.items()
    }


def _plan_initializers(
    entries: list[dict[str, Any]],
    function_symbols: set[str],
    diagnostics: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    planned: list[dict[str, Any]] = []
    section_entries = [
        entry
        for entry in entries
        if entry.get("section") in _INITIALIZER_SECTIONS
    ]
    for entry in entries:
        section = entry.get("section")
        if section not in _INITIALIZER_SECTIONS:
            tag = entry.get("tag")
            if tag in {"DT_INIT", "DT_FINI"}:
                diagnostics.append(
                    _diagnostic(
                        "MODULE_INITIALIZER_FORM_UNSUPPORTED",
                        f"{tag} raw code cannot be copied between ISAs",
                        tag=tag,
                        symbol=entry.get("symbol"),
                    )
                )
                continue
            if tag:
                expected_section = {
                    "DT_PREINIT_ARRAY": ".preinit_array",
                    "DT_INIT_ARRAY": ".init_array",
                    "DT_FINI_ARRAY": ".fini_array",
                }.get(str(tag))
                if expected_section and not any(
                    item.get("section") == expected_section
                    for item in section_entries
                ):
                    diagnostics.append(
                        _diagnostic(
                            "MODULE_INITIALIZER_DYNAMIC_TAG_UNRESOLVED",
                            f"{tag} has no exact source array entries",
                            tag=tag,
                        )
                    )
                continue
            diagnostics.append(
                _diagnostic(
                    "MODULE_INITIALIZER_FORM_UNSUPPORTED",
                    "raw .init/.fini code cannot be copied between ISAs",
                    section=section,
                    symbol=entry.get("symbol"),
                )
            )
            continue
        symbol = entry.get("symbol")
        if not symbol or symbol not in function_symbols or entry.get("malformed"):
            diagnostics.append(
                _diagnostic(
                    "MODULE_INITIALIZER_TARGET_UNRESOLVED",
                    "initializer must name one exactly translated function",
                    section=section,
                    symbol=symbol,
                )
            )
            continue
        planned.append(
            {
                "section": str(section),
                "symbol": str(symbol),
                "source_offset": int(entry.get("offset", 0)),
            }
        )
    section_order = {
        ".preinit_array": 0,
        ".init_array": 1,
        ".fini_array": 2,
    }
    return sorted(
        planned,
        key=lambda item: (
            section_order[item["section"]],
            item["source_offset"],
        ),
    )


def _check_export_and_alias_support(
    inventory: dict[str, Any],
    *,
    section_plans: list[dict[str, Any]],
    function_symbols: set[str],
    alias_groups: list[dict[str, Any]],
    diagnostics: list[dict[str, Any]],
) -> None:
    data_names = {
        str(symbol["name"])
        for section in section_plans
        for symbol in section.get("symbols", [])
    }
    for exported in inventory.get("symbols", {}).get("exports", []):
        name = str(exported["name"]).split("@", 1)[0]
        symbol_type = exported.get("type")
        if symbol_type == "STT_FUNC" and name in function_symbols:
            if (
                exported.get("binding") == "STB_GLOBAL"
                and exported.get("visibility") == "STV_DEFAULT"
            ):
                continue
            diagnostics.append(
                _diagnostic(
                    "MODULE_FUNCTION_EXPORT_POLICY_UNSUPPORTED",
                    "translated function exports initially require global/default policy",
                    symbol=name,
                    binding=exported.get("binding"),
                    visibility=exported.get("visibility"),
                )
            )
            continue
        if symbol_type in {"STT_OBJECT", "STT_NOTYPE"} and name in data_names:
            continue
        diagnostics.append(
            _diagnostic(
                "MODULE_EXPORT_NOT_RECONSTRUCTED",
                f"public symbol {name!r} has no supported output definition",
                symbol=name,
                symbol_type=symbol_type,
            )
        )
    for alias in inventory.get("symbols", {}).get("aliases", []):
        names = {str(item).split("@", 1)[0] for item in alias.get("symbols", [])}
        if names <= data_names:
            continue
        matching_contract = next(
            (
                item
                for item in alias_groups
                if item.get("status") == "planned_exact"
                and item.get("kind") == "same_address_function_aliases"
                and set(item.get("symbols", [])) == names
                and item.get("section") == alias.get("section")
                and item.get("value") == alias.get("value")
            ),
            None,
        )
        if matching_contract is not None and names <= function_symbols:
            continue
        diagnostics.append(
            _diagnostic(
                "MODULE_FUNCTION_ALIAS_UNSUPPORTED",
                "function aliases require an explicit translated alias contract",
                symbols=sorted(names),
            )
        )


def _load_dependencies() -> tuple[Any, Any]:
    try:
        from elftools.elf.elffile import ELFFile
        from elftools.elf.sections import SymbolTableSection
    except ImportError as error:
        raise DependencyError("module building requires pyelftools") from error
    return ELFFile, SymbolTableSection


def _diagnostic(code: str, message: str, **evidence: Any) -> dict[str, Any]:
    return {
        "code": code,
        "message": message,
        **{key: value for key, value in evidence.items() if value is not None},
    }

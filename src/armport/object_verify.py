"""Verification of assembled AArch64 function objects."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any
import re

from .abi import equivalent_target
from .errors import DependencyError
from .errors import ProviderError
from .layout import map_wide_source_offset
from .models import CheckDiagnostic

_CALL_RELOCATIONS = {"R_AARCH64_CALL26", "R_AARCH64_JUMP26"}
_SUPPORTED_CODE_RELOCATIONS = {
    *_CALL_RELOCATIONS,
    "R_AARCH64_ABS64",
    "R_AARCH64_PREL32",
    "R_AARCH64_ADR_PREL_LO21",
    "R_AARCH64_ADR_PREL_PG_HI21",
    "R_AARCH64_ADR_PREL_PG_HI21_NC",
    "R_AARCH64_ADD_ABS_LO12_NC",
    "R_AARCH64_LDST8_ABS_LO12_NC",
    "R_AARCH64_LDST16_ABS_LO12_NC",
    "R_AARCH64_LDST32_ABS_LO12_NC",
    "R_AARCH64_LDST64_ABS_LO12_NC",
    "R_AARCH64_LDST128_ABS_LO12_NC",
    "R_AARCH64_ADR_GOT_PAGE",
    "R_AARCH64_LD64_GOT_LO12_NC",
    "R_AARCH64_GOT_LD_PREL19",
}
_CALLEE_SAVED = {f"x{number}" for number in range(19, 31)}


@dataclass(frozen=True, slots=True)
class _PathState:
    stack_depth: int
    saved: tuple[tuple[str, int], ...]
    dirty: frozenset[str]


def inspect_function_object(
    path: Path,
    *,
    symbol: str,
    source_calls: list[str],
    source_globals: list[str] | None = None,
    prototype: dict[str, Any] | None = None,
    known_prototypes: dict[str, Any] | None = None,
    approved_indirect_mnemonics: set[str] | None = None,
    allow_native_unwind: bool = False,
    entry_symbols: list[str] | None = None,
    stateful_entries: list[dict[str, Any]] | None = None,
    alias_symbols: list[str] | None = None,
    wide_contract: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], list[CheckDiagnostic]]:
    """Disassemble one ET_REL function and check its real CFG and relocations."""

    diagnostics: list[CheckDiagnostic] = []
    report: dict[str, Any] = {
        "schema_version": 1,
        "object": str(path),
        "symbol": symbol,
        "status": "failed",
        "instructions": [],
        "relocations": [],
        "calls": [],
        "global_references": [],
        "approved_indirect_mnemonics": sorted(approved_indirect_mnemonics or set()),
        "native_unwind_allowed": allow_native_unwind,
        "entry_symbols": sorted(entry_symbols or []),
        "stateful_entries": sorted(
            stateful_entries or [], key=lambda item: str(item.get("name", ""))
        ),
        "alias_symbols": sorted(alias_symbols or []),
    }
    try:
        (
            ELFFile,
            SymbolTableSection,
            RelocationSection,
            describe_reloc_type,
            Cs,
            constants,
        ) = _load_dependencies()
        with path.open("rb") as handle:
            elf = ELFFile(handle)
            if (
                elf.elfclass != 64
                or str(elf.header["e_machine"]) != "EM_AARCH64"
                or str(elf.header["e_type"]) != "ET_REL"
                or not elf.little_endian
            ):
                diagnostics.append(
                    _error(
                        "object_identity_invalid",
                        "assembled output must be little-endian AArch64 ET_REL",
                    )
                )
                return report, diagnostics

            definitions = []
            definitions_by_name: dict[str, list[Any]] = {}
            for section in elf.iter_sections():
                if not isinstance(section, SymbolTableSection):
                    continue
                for candidate in section.iter_symbols():
                    if candidate.name in {
                        *(entry_symbols or []),
                        *(
                            str(item.get("name", ""))
                            for item in (stateful_entries or [])
                        ),
                        *(alias_symbols or []),
                    }:
                        definitions_by_name.setdefault(candidate.name, []).append(
                            candidate
                        )
                    if (
                        candidate.name == symbol
                        and candidate["st_shndx"] != "SHN_UNDEF"
                        and str(candidate["st_info"]["type"]) == "STT_FUNC"
                    ):
                        definitions.append(candidate)
            unique = {
                (
                    int(item["st_shndx"]),
                    int(item["st_value"]),
                    int(item["st_size"]),
                )
                for item in definitions
                if isinstance(item["st_shndx"], int)
            }
            if len(unique) != 1:
                diagnostics.append(
                    _error(
                        "object_function_definition_invalid",
                        f"expected one exact object definition for {symbol!r}",
                    )
                )
                return report, diagnostics
            section_index, start, size = next(iter(unique))
            section = elf.get_section(section_index)
            if size <= 0 or start < 0 or start + size > int(section["sh_size"]):
                diagnostics.append(
                    _error(
                        "object_function_range_invalid",
                        "function symbol has an empty or out-of-range extent",
                    )
                )
                return report, diagnostics
            if start % 4 or size % 4 or int(section["sh_addralign"]) < 4:
                diagnostics.append(
                    _error(
                        "object_instruction_boundary_invalid",
                        (
                            "AArch64 function start, size, and section alignment "
                            "must preserve four-byte instruction boundaries"
                        ),
                    )
                )
                return report, diagnostics
            entry_addresses: set[int] = {start}
            for entry_symbol in sorted(set(entry_symbols or [])):
                entry_definitions = definitions_by_name.get(entry_symbol, [])
                entry_unique = {
                    (
                        int(item["st_shndx"]),
                        int(item["st_value"]),
                        int(item["st_size"]),
                    )
                    for item in entry_definitions
                    if isinstance(item["st_shndx"], int)
                    and str(item["st_info"]["type"]) == "STT_FUNC"
                }
                if len(entry_unique) != 1:
                    diagnostics.append(
                        _error(
                            "object_entry_definition_invalid",
                            f"expected one exact object entry for {entry_symbol!r}",
                        )
                    )
                    continue
                entry_section, entry_start, entry_size = next(iter(entry_unique))
                if (
                    entry_section != section_index
                    or entry_start <= start
                    or entry_start >= start + size
                    or entry_size <= 0
                    or entry_start + entry_size > start + size
                    or entry_start % 4
                    or entry_size % 4
                ):
                    diagnostics.append(
                        _error(
                            "object_entry_range_invalid",
                            f"native entry {entry_symbol!r} is outside its ownership body",
                        )
                    )
                    continue
                entry_addresses.add(entry_start)
            for stateful_entry in sorted(
                stateful_entries or [], key=lambda item: str(item.get("name", ""))
            ):
                stateful_name = str(stateful_entry.get("name", ""))
                stateful_definitions = definitions_by_name.get(stateful_name, [])
                stateful_unique = {
                    (
                        int(item["st_shndx"]),
                        int(item["st_value"]),
                        int(item["st_size"]),
                        str(item["st_info"]["type"]),
                    )
                    for item in stateful_definitions
                    if isinstance(item["st_shndx"], int)
                }
                if len(stateful_unique) != 1:
                    diagnostics.append(
                        _error(
                            "object_stateful_entry_definition_invalid",
                            f"expected one exact stateful join {stateful_name!r}",
                        )
                    )
                    continue
                join_section, join_start, join_size, join_type = next(
                    iter(stateful_unique)
                )
                if (
                    join_section != section_index
                    or not start < join_start < start + size
                    or join_start % 4
                    or join_size != 0
                    or join_type != "STT_NOTYPE"
                    or stateful_entry.get("flags_live") is not False
                    or len(stateful_entry.get("live_in_registers", []))
                    != len(stateful_entry.get("native_registers", []))
                ):
                    diagnostics.append(
                        _error(
                            "object_stateful_entry_contract_invalid",
                            f"stateful join {stateful_name!r} is not one hidden interior code label",
                        )
                    )
            for alias_symbol in sorted(set(alias_symbols or [])):
                alias_definitions = definitions_by_name.get(alias_symbol, [])
                alias_unique = {
                    (
                        int(item["st_shndx"]),
                        int(item["st_value"]),
                        int(item["st_size"]),
                        str(item["st_info"]["type"]),
                    )
                    for item in alias_definitions
                    if isinstance(item["st_shndx"], int)
                }
                if alias_unique != {(section_index, start, size, "STT_FUNC")}:
                    diagnostics.append(
                        _error(
                            "object_function_alias_invalid",
                            f"alias {alias_symbol!r} does not share the primary function extent",
                        )
                    )
            flags = int(section["sh_flags"])
            if not flags & 0x4 or flags & 0x1:
                diagnostics.append(
                    _error(
                        "object_function_section_invalid",
                        "function must be in a non-writable executable section",
                    )
                )
            for other_index, other in enumerate(elf.iter_sections()):
                other_flags = int(other["sh_flags"])
                if (
                    other_index != section_index
                    and int(other["sh_size"])
                    and other_flags & 0x2
                    and not (allow_native_unwind and other.name == ".eh_frame")
                ):
                    diagnostics.append(
                        _error(
                            "object_unexpected_alloc_section",
                            (
                                f"function object contains unexpected allocated "
                                f"section {other.name!r}"
                            ),
                        )
                    )
            code = section.data()[start : start + size]
            report["decoder_contract"] = {
                "schema_version": 1,
                "backend": "capstone",
                "architecture": "aarch64",
                "isa_state": "a64",
                "endianness": "little",
                "starting_address": start,
                "required_entry_alignment": 4,
                "entry_addresses": sorted(entry_addresses),
                "code_evidence": {
                    "elf_type": "ET_REL",
                    "section_index": section_index,
                    "executable": bool(flags & 0x4),
                    "writable": bool(flags & 0x1),
                },
                "skipdata": False,
            }
            disassembler = Cs(
                constants["CS_ARCH_ARM64"], constants["CS_MODE_LITTLE_ENDIAN"]
            )
            disassembler.detail = True
            disassembler.skipdata = False
            instructions = list(disassembler.disasm(code, start))
            cursor = start
            contiguous = True
            for item in instructions:
                if (
                    int(item.address) != cursor
                    or int(item.address) % 4
                    or int(item.size) != 4
                ):
                    contiguous = False
                    break
                cursor += int(item.size)
            consumed = cursor - start
            if consumed != size or not instructions or not contiguous:
                diagnostics.append(
                    _error(
                        "object_decode_incomplete",
                        f"Capstone decoded {consumed} of {size} function bytes",
                    )
                )
                return report, diagnostics

            relocations = _function_relocations(
                elf,
                RelocationSection,
                SymbolTableSection,
                describe_reloc_type,
                section_index=section_index,
                start=start,
                end=start + size,
            )
            report["relocations"] = relocations
            report["instructions"] = [
                {
                    "offset": int(item.address - start),
                    "mnemonic": item.mnemonic,
                    "operands": item.op_str,
                }
                for item in instructions
            ]
            relocation_by_offset = {
                int(item["section_offset"]): item for item in relocations
            }
            for relocation in relocations:
                if relocation["type"] not in _SUPPORTED_CODE_RELOCATIONS:
                    diagnostics.append(
                        _error(
                            "object_relocation_unsupported",
                            (
                                f"{relocation['type']} at function offset "
                                f"{relocation['function_offset']} is unsupported"
                            ),
                        )
                    )

            diagnostics.extend(
                _check_control_flow(
                    instructions,
                    start=start,
                    size=size,
                    relocation_by_offset=relocation_by_offset,
                    constants=constants,
                    approved_indirect_mnemonics=approved_indirect_mnemonics or set(),
                )
            )
            diagnostics.extend(
                _check_abi_paths(
                    instructions,
                    start=start,
                    relocation_by_offset=relocation_by_offset,
                    constants=constants,
                    entry_addresses=entry_addresses,
                )
            )
            diagnostics.extend(
                _check_absolute_address_use(
                    instructions,
                    relocation_by_offset=relocation_by_offset,
                    constants=constants,
                )
            )
            diagnostics.extend(
                _check_return_paths(
                    instructions,
                    relocation_by_offset=relocation_by_offset,
                    prototype=prototype or {},
                    known_prototypes=_wide_runtime_prototypes(
                        known_prototypes or {}, wide_contract
                    ),
                    constants=constants,
                )
            )
            calls = sorted(
                {
                    str(item["symbol"])
                    for item in relocations
                    if item["type"] in _CALL_RELOCATIONS and item.get("symbol")
                }
            )
            report["calls"] = calls
            diagnostics.extend(_check_call_set(
                _wide_expected_calls(source_calls, wide_contract), calls
            ))
            globals_used = sorted(
                {
                    str(item["symbol"])
                    for item in relocations
                    if item["type"] not in _CALL_RELOCATIONS
                    and item.get("symbol")
                    and not str(item["symbol"]).startswith(".L")
                }
            )
            report["global_references"] = globals_used
            diagnostics.extend(
                _check_global_set(source_globals or [], globals_used)
            )
            if wide_contract is not None:
                diagnostics.extend(_check_wide_object_sites(
                    report["instructions"], relocations, wide_contract,
                    function_size=size,
                ))
    except (OSError, ValueError, TypeError, KeyError) as error:
        diagnostics.append(
            _error("object_inspection_failed", f"cannot inspect object: {error}")
        )

    report["status"] = (
        "passed"
        if not any(item.severity == "error" for item in diagnostics)
        else "failed"
    )
    report["diagnostics"] = [item.to_dict() for item in diagnostics]
    return report, _deduplicate(diagnostics)


def _check_wide_object_sites(
    instructions: list[dict[str, Any]], relocations: list[dict[str, Any]],
    contract: dict[str, Any], *, function_size: int,
) -> list[CheckDiagnostic]:
    """Check encoded site widths and size rewrites against the frozen v3 map."""
    errors: list[CheckDiagnostic] = []
    maps = contract.get("site_maps")
    packet = contract.get("packet")
    layouts = contract.get("layouts")
    if not isinstance(maps, list) or not isinstance(packet, dict) or not isinstance(layouts, dict) or layouts.get("ledger_version") != 3:
        return [_error("object_wide_contract_missing", "wide object lacks a version-3 site contract")]
    source = {int(item["offset"]): item for item in packet.get("instructions", [])}
    expected_edges = {
        (item.get("function_id"), item.get("source_offset")): item
        for item in contract.get("call_edges", [])
        if isinstance(item, dict)
    }
    families = {item["object_family"]: item for item in layouts.get("object_families", [])}
    decoded_by_offset = {int(item["offset"]): item for item in instructions}
    allocation_by_id: dict[str, list[tuple[dict[str, Any], dict[str, Any]]]] = {}
    copy_by_id: dict[str, list[dict[str, Any]]] = {}
    for family in families.values():
        for fact in family.get("allocation_facts", []):
            allocation_by_id.setdefault(fact["site_id"], []).append((family, fact))
        for fact in family.get("copy_facts", []):
            copy_by_id.setdefault(fact["site_id"], []).append(fact)
    if len(maps) != len(source) or len(source) != len(packet.get("instructions", [])):
        return [_error("object_wide_site_cover", "wide site map does not cover every source instruction")]
    ordered = sorted(maps, key=lambda item: item.get("start_offset", -1))
    if "frame_contract" in contract:
        errors.extend(_check_wide_frame(
            instructions, ordered, packet, contract["frame_contract"]
        ))
    preceding_end: int | None = None
    for site in ordered:
        offset = site.get("source_offset")
        start, end = site.get("start_offset"), site.get("end_offset")
        if (type(offset) is not int or offset not in source
                or type(start) is not int or type(end) is not int
                or start < 0 or end <= start or end > function_size
                or start % 4 or end % 4
                or preceding_end is not None and start != preceding_end):
            errors.append(_error("object_wide_site_cover", "wide site range is missing or overlapping"))
            break
        preceding_end = end
        segment = [decoded_by_offset.get(position)
                   for position in range(start, end, 4)]
        if any(item is None for item in segment):
            errors.append(_error("object_wide_site_cover", "encoded site length disagrees with the map"))
            continue
        instruction = source[offset]
        mnemonic = str(instruction.get("mnemonic", "")).lower().removesuffix(".w")
        if mnemonic == "mov":
            source_operands = instruction.get("operands", [])
            if (len(source_operands) == 2
                    and source_operands[0].get("type") == "register"
                    and source_operands[1].get("type") == "register"):
                move = site.get("move_contract")
                if (not isinstance(move, dict)
                        or move.get("destination_register") != source_operands[0].get("name")
                        or move.get("source_register") != source_operands[1].get("name")
                        or move.get("width") not in {"x", "w"}):
                    errors.append(_error("object_wide_move_contract", "register move lacks its frozen width"))
                else:
                    width = move["width"]
                    destination = _wide_target_register(move["destination_register"], width)
                    origin = _wide_target_register(move["source_register"], width)
                    if (destination is None or origin is None or len(segment) != 1
                            or segment[0]["mnemonic"] != "mov"
                            or segment[0]["operands"].lower() != f"{destination}, {origin}"):
                        errors.append(_error("object_wide_move_width", "encoded register move differs from its frozen width"))
            elif (len(source_operands) == 2
                    and source_operands[0].get("type") == "register"
                    and source_operands[1].get("type") == "immediate"
                    and site.get("rule_id") == "wide.scalar.constant"):
                register = source_operands[0].get("name")
                value = source_operands[1].get("value")
                if (not isinstance(register, str)
                        or not re.fullmatch(r"r(?:[0-9]|1[01])", register)
                        or type(value) is not int):
                    errors.append(_error("object_wide_scalar_constant", "source scalar constant is invalid"))
                else:
                    number = int(register[1:])
                    mapped_register = f"w{number if number < 4 else number + 15}"
                    if _wide_site_constant(segment, mapped_register) != value:
                        errors.append(_error("object_wide_scalar_constant", "encoded scalar constant differs from the source site"))
        if site.get("rule_id") == "wide.pointer_bias":
            operands = instruction.get("operands", [])
            bias = site.get("pointer_bias_contract")
            if (mnemonic not in {"add", "sub"} or len(operands) != 3
                    or not isinstance(bias, dict)
                    or bias.get("destination_register") != operands[0].get("name")
                    or bias.get("source_register") != operands[1].get("name")
                    or type(bias.get("target_delta")) is not int
                    or not 0 <= bias["target_delta"] <= 4095):
                errors.append(_error("object_wide_pointer_bias", "pointer bias lacks its frozen register and displacement"))
            else:
                destination = _wide_target_register(bias["destination_register"], "x")
                origin = _wide_target_register(bias["source_register"], "x")
                if (destination is None or origin is None or len(segment) != 1
                        or segment[0]["mnemonic"] != mnemonic
                        or not re.fullmatch(
                            rf"{destination},\s*{origin},\s*#(?:0x[0-9a-f]+|\d+)",
                            segment[0]["operands"].lower(),
                        )
                        or int(segment[0]["operands"].rsplit("#", 1)[1], 0)
                        != bias["target_delta"]):
                    errors.append(_error("object_wide_pointer_bias", "encoded pointer bias changes its X-width path"))
        if mnemonic in {"ldr", "str"}:
            memory = site.get("memory_contract")
            if (not isinstance(memory, dict)
                    or memory.get("object_family") not in site.get("object_families", [])):
                errors.append(_error("object_wide_memory_contract", "memory site has no unique family"))
                continue
            family = families.get(memory["object_family"])
            if family is None:
                errors.append(_error("object_wide_memory_contract", "memory family is absent from ledger"))
                continue
            # AArch64 assemblers encode an unaligned scaled access as LDUR/STUR.
            # It is still the same memory operation and must be checked against
            # the frozen field offset and register width.
            access_mnemonics = {mnemonic, "ldur" if mnemonic == "ldr" else "stur"}
            accesses = [item for item in segment
                        if item["mnemonic"] in access_mnemonics]
            role = memory.get("role")
            operands = instruction.get("operands", [])
            source_memory = operands[1] if len(operands) > 1 else {}
            source_offset = memory.get("source_layout_offset")
            base_bias = memory.get("source_base_bias")
            if (not isinstance(source_memory, dict)
                    or type(source_offset) is not int or type(base_bias) is not int
                    or type(source_memory.get("displacement")) is not int
                    or source_offset != base_bias + source_memory["displacement"]):
                errors.append(_error("object_wide_memory_contract", "source memory site disagrees with the map"))
                continue
            expected_width = "x" if role == "pointer" else "w"
            if len(accesses) != 1 or not accesses[0]["operands"].startswith(expected_width):
                errors.append(_error("object_wide_data_width", "encoded memory value has the wrong X/W width"))
            stride = memory.get("target_stride")
            if stride is None:
                target_offset = memory.get("target_offset")
                field = next((field for field in family.get("fields", [])
                              if field.get("armv7_offset") == source_offset
                              and field.get("role") == role), None)
                try:
                    expected_offset = field["aarch64_offset"] - map_wide_source_offset(family, base_bias) if field else None
                except ProviderError:
                    expected_offset = None
                if type(target_offset) is not int or target_offset != expected_offset:
                    errors.append(_error("object_wide_memory_contract", "target field offset is unbound"))
                if accesses:
                    match = re.search(r"\[[^\]]*,\s*#(0x[0-9a-f]+|\d+)\]", accesses[0]["operands"], re.I)
                    actual_offset = int(match.group(1), 0) if match else 0
                    if actual_offset != target_offset:
                        errors.append(_error("object_wide_field_offset", "encoded field offset differs from the frozen map"))
            elif stride not in {fact.get("aarch64_stride") for fact in family.get("stride_facts", [])}:
                errors.append(_error("object_wide_array_stride", "array stride differs from the frozen map"))
            elif stride == 8 and not any("uxtw #3" in item["operands"] for item in segment):
                errors.append(_error("object_wide_array_stride", "eight-byte pointer stride is absent"))
        if mnemonic == "bl":
            target = (instruction.get("operands") or [{}])[0].get("label")
            runtime_call = site.get("call_contract")
            boundary = site.get("boundary_contract")
            if (not isinstance(boundary, dict)
                    or boundary.get("source_symbol") != target
                    or boundary.get("source_offset") != offset
                    or boundary.get("boundary_class") not in {
                        "translated_wide_internal", "native_pointer_only", "native_layout_adapter",
                    }
                    or not isinstance(boundary.get("target_symbol"), str)):
                errors.append(_error("object_wide_call_boundary", "call has no exact frozen boundary"))
                boundary = None
            elif expected_edges and expected_edges.get((packet.get("function_id"), offset)) != boundary:
                errors.append(_error("object_wide_call_boundary", "call conversion differs from the frozen edge"))
            runtime_targets = {"malloc", "calloc", "realloc", "free"}
            if target in runtime_targets:
                if (
                    not isinstance(runtime_call, dict)
                    or runtime_call.get("original_symbol") != target
                    or not isinstance(runtime_call.get("runtime_symbol"), str)
                    or not isinstance(runtime_call.get("runtime_contract_id"), str)
                    or not isinstance(runtime_call.get("object_family"), str)
                    or type(runtime_call.get("family_tag")) is not int
                    or type(runtime_call.get("flags")) is not int
                ):
                    errors.append(_error(
                        "object_wide_runtime_contract",
                        "allocator call has no frozen runtime binding",
                    ))
                    expected_target = target
                else:
                    expected_target = runtime_call["runtime_symbol"]
            else:
                if runtime_call is not None:
                    errors.append(_error(
                        "object_wide_runtime_contract",
                        "non-runtime call carries an allocator binding",
                    ))
                expected_target = boundary["target_symbol"] if boundary else target
                if boundary and boundary.get("adapter_id") is not None:
                    signature = boundary.get("target_signature")
                    rules = boundary.get("argument_rules")
                    if (not isinstance(signature, dict) or not isinstance(rules, list)
                            or len(rules) != len(signature.get("arguments", []))):
                        errors.append(_error("object_wide_call_boundary", "adapter signature is incomplete"))
                    else:
                        for index, (role, rule) in enumerate(zip(signature["arguments"], rules)):
                            if role == "native_size" and boundary.get("size_argument") == index:
                                count = boundary.get("source_byte_count")
                                maximum = boundary.get("max_bytes")
                                if (type(count) is not int or type(maximum) is not int
                                        or not 0 <= count <= maximum <= 0xffffffff
                                        or _wide_site_constant(segment, f"w{index}") != count):
                                    errors.append(_error(
                                        "object_wide_byte_count", "encoded call count differs from the frozen bound"
                                    ))
                            if role == "native_size" and not any(
                                (item["mnemonic"] in {"uxtw", "ubfm"}
                                 and re.fullmatch(
                                     rf"x{index},\s*w{index}(?:,.*)?", item["operands"]
                                 ))
                                or (item["mnemonic"] == "mov"
                                    and re.fullmatch(
                                        rf"w{index},\s*w{index}", item["operands"]
                                    ))
                                for item in segment
                            ):
                                errors.append(_error(
                                    "object_wide_size_extension", "native size lacks the declared zero extension"
                                ))
                            if role == "data_pointer64" and any(
                                re.search(rf"\bw{index}\b", item["operands"])
                                and item["mnemonic"] not in {"cmp", "tst"}
                                for item in segment
                            ):
                                errors.append(_error(
                                    "object_wide_call_argument_width", "wide call argument is written through W"
                                ))
            calls = [item for item in relocations
                     if item.get("type") == "R_AARCH64_CALL26"
                     and start <= item.get("function_offset", -1) < end]
            if len(calls) != 1 or calls[0].get("symbol") != expected_target:
                errors.append(_error("object_wide_call_relocation", "wide call has no exact relocation"))
            site_id = f"{packet['function_id']}:allocation:{offset}"
            allocation = allocation_by_id.get(site_id, [])
            if len(allocation) == 1:
                family, fact = allocation[0]
                if target == "calloc":
                    count = _wide_site_constant(segment, "x0")
                    element_size = _wide_site_constant(segment, "x1")
                    encoded_size = (
                        count * element_size
                        if isinstance(count, int) and isinstance(element_size, int)
                        else None
                    )
                else:
                    register = "x1" if target == "realloc" else "x0"
                    encoded_size = _wide_site_constant(segment, register)
                if encoded_size != fact.get("aarch64_size"):
                    errors.append(_error("object_wide_allocation_size", "encoded allocation size retains an old count"))
                if isinstance(runtime_call, dict):
                    family_register = "x2" if target in {"calloc", "realloc"} else "x1"
                    flags_register = "x3" if target in {"calloc", "realloc"} else "x2"
                    if (
                        runtime_call.get("object_family") != family.get("object_family")
                        or _wide_site_constant(segment, family_register)
                        != runtime_call.get("family_tag")
                        or _wide_site_constant(segment, flags_register)
                        != runtime_call.get("flags")
                    ):
                        errors.append(_error(
                            "object_wide_runtime_arguments",
                            "allocator runtime family or flags differ from the frozen call plan",
                        ))
                errors.extend(_check_wide_padding_site(segment, site, family, fact))
            elif target in {"malloc", "calloc", "realloc"}:
                errors.append(_error("object_wide_allocation_size", "allocator has no frozen size fact"))
            elif target == "free" and isinstance(runtime_call, dict):
                if _wide_site_constant(segment, "x1") != runtime_call.get("family_tag"):
                    errors.append(_error(
                        "object_wide_runtime_arguments",
                        "free runtime family differs from the frozen call plan",
                    ))
            copy_id = f"{packet['function_id']}:copy:{offset}"
            copies = copy_by_id.get(copy_id, [])
            if len(copies) == 1:
                copy = copies[0]
                if _wide_site_constant(segment, "x2") != copy.get("aarch64_size"):
                    errors.append(_error("object_wide_copy_size", "encoded copy size retains an old count"))
            elif target in {"memcpy", "memmove", "bcopy"}:
                errors.append(_error("object_wide_copy_size", "copy has no frozen size fact"))
    if {item.get("source_offset") for item in maps} != set(source):
        errors.append(_error("object_wide_site_cover", "wide source sites are duplicated or omitted"))
    return errors


def _check_wide_padding_site(
    segment: list[dict[str, Any]], site: dict[str, Any],
    family: dict[str, Any], fact: dict[str, Any],
) -> list[CheckDiagnostic]:
    padding = family.get("target_padding", [])
    contract = site.get("padding_contract")
    if not padding:
        return ([] if contract is None else [_error(
            "object_wide_padding_contract", "unexpected padding program"
        )])
    expected = {
        "object_family": family["object_family"],
        "element_count": fact.get("target_size_expression", {}).get("element_count"),
        "target_stride": family.get("aarch64_size"),
        "ranges": padding,
    }
    if (not isinstance(contract, dict)
            or {key: contract.get(key) for key in expected} != expected
            or not isinstance(contract.get("program"), list)):
        return [_error("object_wide_padding_contract", "allocation padding disagrees with ledger")]
    calls = [index for index, item in enumerate(segment)
             if item["mnemonic"] == "bl"]
    if len(calls) != 1:
        return [_error("object_wide_padding_program", "padding has no unique allocator call")]
    after = segment[calls[0] + 1:]
    lines = contract["program"]
    labels: dict[str, int] = {}
    pc = segment[calls[0]]["offset"] + 4
    for line in lines:
        if not isinstance(line, str):
            return [_error("object_wide_padding_program", "padding program is malformed")]
        if line.endswith(":"):
            labels[line[:-1]] = pc
        else:
            pc += 4
    expected_instructions: list[tuple[str, str]] = []
    for line in lines:
        if line.endswith(":"):
            continue
        mnemonic, _, operands = line.partition(" ")
        for label, target in labels.items():
            operands = operands.replace(label, f"#{target}")
        expected_instructions.append((
            "mov" if mnemonic == "movz" else mnemonic,
            _normal_wide_operands(operands),
        ))
    actual = [
        ("mov" if item["mnemonic"] == "movz" else item["mnemonic"],
         _normal_wide_operands(item["operands"]))
        for item in after
    ]
    if actual != expected_instructions:
        return [_error("object_wide_padding_program", "encoded padding initialization differs")]
    return []


def _normal_wide_operands(operands: str) -> str:
    return re.sub(
        r"#(-?)0x([0-9a-f]+)",
        lambda match: f"#{match.group(1)}{int(match.group(2), 16)}",
        operands.lower(),
    ).replace(" ", "")


def _check_wide_frame(
    instructions: list[dict[str, Any]], maps: list[dict[str, Any]],
    packet: dict[str, Any], frame: object,
) -> list[CheckDiagnostic]:
    """Admit only the generated ABI frame; source stack slots have no map."""
    expected_saved = sorted({
        f"x{int(str(register).lower()[1:]) + 15}"
        for item in packet.get("instructions", [])
        for register in item.get("registers_written", [])
        if str(register).lower() in {f"r{index}" for index in range(4, 12)}
    }, key=lambda register: int(register[1:]))
    if frame != {
        "kind": "callee_save_only_v1",
        "saved_registers": expected_saved,
        "source_addressable_slots": [],
        "compiler_spills": [],
    }:
        return [_error("object_wide_stack_contract", "wide frame has unbound stack slots")]
    prologue = [
        ("stp", "x29, x30, [sp, #-16]!"),
        ("mov", "x29, sp"),
        *(("str", f"{register}, [sp, #-16]!") for register in expected_saved),
    ]
    epilogue = [
        *(("ldr", f"{register}, [sp], #16") for register in reversed(expected_saved)),
        ("ldp", "x29, x30, [sp], #16"),
        ("ret", ""),
    ]
    if (not maps or len(instructions) < len(prologue) + len(epilogue)
            or maps[0].get("start_offset") != len(prologue) * 4
            or maps[-1].get("end_offset") != (len(instructions) - len(epilogue)) * 4):
        return [_error("object_wide_stack_contract", "wide frame does not bound source sites")]

    def encoded(item: dict[str, Any]) -> tuple[str, str]:
        operands = re.sub(
            r"#(-?)0x([0-9a-f]+)",
            lambda match: f"#{match.group(1)}{int(match.group(2), 16)}",
            item["operands"].lower(),
        )
        return item["mnemonic"], operands.strip()

    if ([encoded(item) for item in instructions[:len(prologue)]] != prologue
            or [encoded(item) for item in instructions[-len(epilogue):]] != epilogue
            or any(re.search(r"\bsp\b", item["operands"], re.I)
                   for item in instructions[len(prologue):-len(epilogue)])):
        return [_error("object_wide_stack_contract", "wide frame or spill width differs from contract")]
    return []


def _wide_target_register(register: object, width: str) -> str | None:
    if not isinstance(register, str):
        return None
    if register in {"ip", "r12"}:
        return f"{width}16"
    if not re.fullmatch(r"r(?:[0-9]|1[01])", register):
        return None
    number = int(register[1:])
    return f"{width}{number if number < 4 else number + 15}"


def _wide_site_constant(segment: list[dict[str, Any]], register: str) -> int | None:
    """Recover a call-site MOVZ/MOVK constant without trusting assembly text."""
    value: int | None = None
    for item in segment:
        mnemonic = item["mnemonic"]
        parts = [part.strip() for part in item["operands"].split(",")]
        if not parts or parts[0] != register:
            continue
        if mnemonic == "mov" and len(parts) == 2 and parts[1] == register:
            continue
        if mnemonic not in {"mov", "movz", "movk"} or len(parts) < 2:
            value = None
            continue
        try:
            immediate = int(parts[1].lstrip("#"), 0)
            shift = int(parts[2].removeprefix("lsl").strip().lstrip("#"), 0) if len(parts) > 2 else 0
        except ValueError:
            value = None
            continue
        if mnemonic == "movk":
            if value is None:
                continue
            mask = 0xffff << shift
            value = (value & ~mask) | (immediate << shift)
        else:
            value = immediate << shift
    return value


def _function_relocations(
    elf: Any,
    relocation_type: Any,
    symbol_table_type: Any,
    describe_reloc_type: Any,
    *,
    section_index: int,
    start: int,
    end: int,
) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for section in elf.iter_sections():
        if not isinstance(section, relocation_type):
            continue
        if int(section["sh_info"]) != section_index:
            continue
        symbols = elf.get_section(int(section["sh_link"]))
        for relocation in section.iter_relocations():
            offset = int(relocation["r_offset"])
            if not start <= offset < end:
                continue
            symbol_index = int(relocation["r_info_sym"])
            target = None
            if symbol_index and isinstance(symbols, symbol_table_type):
                target = symbols.get_symbol(symbol_index).name or None
            type_number = int(relocation["r_info_type"])
            try:
                type_name = str(describe_reloc_type(type_number, elf))
            except (KeyError, TypeError, ValueError):
                type_name = f"R_AARCH64_{type_number}"
            record = {
                "section_offset": offset,
                "function_offset": offset - start,
                "type": type_name,
                "type_number": type_number,
                "symbol": target,
            }
            if relocation.is_RELA():
                record["addend"] = int(relocation["r_addend"])
            records.append(record)
    return sorted(records, key=lambda item: (item["section_offset"], item["type"]))


def _check_control_flow(
    instructions: list[Any],
    *,
    start: int,
    size: int,
    relocation_by_offset: dict[int, dict[str, Any]],
    constants: dict[str, int],
    approved_indirect_mnemonics: set[str],
) -> list[CheckDiagnostic]:
    diagnostics: list[CheckDiagnostic] = []
    addresses = {int(item.address) for item in instructions}
    end = start + size
    for index, instruction in enumerate(instructions):
        offset = int(instruction.address)
        groups = set(instruction.groups)
        is_call = constants["ARM64_GRP_CALL"] in groups
        is_jump = constants["ARM64_GRP_JUMP"] in groups
        is_return = constants["ARM64_GRP_RET"] in groups
        if "x18" in _registers_used(instruction):
            diagnostics.append(
                _error(
                    "object_reserved_x18",
                    f"function offset {offset - start}: x18 is Android-reserved",
                )
            )
        if is_return and instruction.mnemonic == "ret" and instruction.op_str:
            if instruction.op_str.strip() not in {"x30", "lr"}:
                diagnostics.append(
                    _error(
                        "object_return_register_invalid",
                        f"function offset {offset - start}: ret must use x30",
                    )
                )
        if not (is_jump or is_call) or offset in relocation_by_offset:
            continue
        immediate = _direct_target(instruction, constants)
        if immediate is None:
            if instruction.mnemonic in {"br", "blr"}:
                if instruction.mnemonic in approved_indirect_mnemonics:
                    continue
                diagnostics.append(
                    _error(
                        "object_indirect_control_flow",
                        (
                            f"function offset {offset - start}: unresolved "
                            f"{instruction.mnemonic} is outside the supported lane"
                        ),
                    )
                )
            continue
        if is_call:
            # A local helper call is valid only when the target is another
            # instruction in this exact function.
            if immediate not in addresses:
                diagnostics.append(
                    _error(
                        "object_call_without_relocation",
                        (
                            f"function offset {offset - start}: external call has "
                            "no symbolic relocation"
                        ),
                    )
                )
        elif immediate not in addresses:
            diagnostics.append(
                _error(
                    "object_branch_target_invalid",
                    (
                        f"function offset {offset - start}: branch target "
                        f"{immediate - start} is outside the function"
                    ),
                )
            )
    last = instructions[-1]
    last_groups = set(last.groups)
    if (
        constants["ARM64_GRP_RET"] not in last_groups
        and not (
            constants["ARM64_GRP_JUMP"] in last_groups
            and not _is_conditional(last)
        )
        and int(last.address + last.size) >= end
    ):
        diagnostics.append(
            _error(
                "object_fallthrough_past_function",
                "final instruction can fall through beyond the function extent",
            )
        )
    return diagnostics


def _check_abi_paths(
    instructions: list[Any],
    *,
    start: int,
    relocation_by_offset: dict[int, dict[str, Any]],
    constants: dict[str, int],
    entry_addresses: set[int] | None = None,
) -> list[CheckDiagnostic]:
    diagnostics: list[CheckDiagnostic] = []
    index_by_address = {
        int(instruction.address): index
        for index, instruction in enumerate(instructions)
    }
    initial = _PathState(0, (), frozenset())
    entry_indices = {
        index_by_address[address]
        for address in (entry_addresses or {start})
        if address in index_by_address
    }
    if not entry_indices:
        entry_indices = {0}
    states: dict[int, _PathState] = {
        index: initial for index in sorted(entry_indices)
    }
    queue: deque[int] = deque(sorted(entry_indices))
    merge_reported: set[int] = set()
    while queue:
        index = queue.popleft()
        instruction = instructions[index]
        incoming = states[index]
        outgoing, path_diagnostics = _apply_instruction(
            instruction,
            incoming,
            function_offset=int(instruction.address - start),
            constants=constants,
        )
        diagnostics.extend(path_diagnostics)
        if constants["ARM64_GRP_CALL"] in set(instruction.groups):
            if outgoing.stack_depth % 16:
                diagnostics.append(
                    _error(
                        "object_call_stack_misaligned",
                        (
                            f"function offset {instruction.address - start}: "
                            f"stack depth {outgoing.stack_depth} is not 16-byte aligned"
                        ),
                    )
                )
        if constants["ARM64_GRP_RET"] in set(instruction.groups):
            if outgoing.stack_depth:
                diagnostics.append(
                    _error(
                        "object_return_stack_unrestored",
                        (
                            f"function offset {instruction.address - start}: return "
                            f"leaves stack depth {outgoing.stack_depth}"
                        ),
                    )
                )
        relocation = relocation_by_offset.get(int(instruction.address))
        if relocation and relocation.get("type") == "R_AARCH64_JUMP26":
            if outgoing.stack_depth:
                diagnostics.append(
                    _error(
                        "object_tail_stack_unrestored",
                        (
                            f"function offset {instruction.address - start}: tail "
                            f"call leaves stack depth {outgoing.stack_depth}"
                        ),
                    )
                )
            if outgoing.dirty:
                diagnostics.append(
                    _error(
                        "object_tail_callee_saved_not_restored",
                        (
                            f"function offset {instruction.address - start}: tail "
                            f"call leaves {', '.join(sorted(outgoing.dirty))} dirty"
                        ),
                    )
                )
            if outgoing.dirty:
                diagnostics.append(
                    _error(
                        "object_callee_saved_not_restored",
                        (
                            f"function offset {instruction.address - start}: "
                            f"{', '.join(sorted(outgoing.dirty))} not restored"
                        ),
                    )
                )
        for successor in _successors(
            index,
            instructions,
            index_by_address=index_by_address,
            relocation_by_offset=relocation_by_offset,
            constants=constants,
        ):
            previous = states.get(successor)
            if previous is None:
                states[successor] = outgoing
                queue.append(successor)
            elif previous != outgoing and successor not in merge_reported:
                merge_reported.add(successor)
                diagnostics.append(
                    _error(
                        "object_abi_state_merge_mismatch",
                        (
                            f"function offset "
                            f"{instructions[successor].address - start}: control "
                            "paths disagree on stack or saved-register state"
                        ),
                    )
                )
    return diagnostics


def _check_absolute_address_use(
    instructions: list[Any],
    *,
    relocation_by_offset: dict[int, dict[str, Any]],
    constants: dict[str, int],
) -> list[CheckDiagnostic]:
    """Reject synthesized numeric pointers that later become memory bases."""

    diagnostics: list[CheckDiagnostic] = []
    values: dict[str, int] = {}
    block_starts = {int(instructions[0].address)}
    for instruction in instructions:
        groups = set(instruction.groups)
        target = _direct_target(instruction, constants)
        if target is not None and constants["ARM64_GRP_JUMP"] in groups:
            block_starts.add(target)
        if groups & {
            constants["ARM64_GRP_JUMP"],
            constants["ARM64_GRP_CALL"],
        }:
            block_starts.add(int(instruction.address + instruction.size))

    for instruction in instructions:
        if int(instruction.address) in block_starts and instruction is not instructions[0]:
            values.clear()
        for operand in instruction.operands:
            if operand.type != constants["CS_OP_MEM"]:
                continue
            base = _canonical_register(instruction.reg_name(operand.mem.base))
            value = values.get(base)
            if value is not None and value >= 0x1000:
                diagnostics.append(
                    _error(
                        "object_absolute_address_use",
                        (
                            f"function offset {instruction.address - instructions[0].address}: "
                            f"memory base {base} is synthesized as numeric address "
                            f"0x{value:x} without an ELF relocation"
                        ),
                    )
                )

        register_operands = [
            item
            for item in instruction.operands
            if item.type == constants["CS_OP_REG"]
        ]
        destination = (
            _canonical_register(instruction.reg_name(register_operands[0].reg))
            if register_operands
            else None
        )
        _, writes = instruction.regs_access()
        written = {
            _canonical_register(instruction.reg_name(register))
            for register in writes
        }
        updated = False
        if (
            destination
            and instruction.operands
            and instruction.operands[-1].type == constants["CS_OP_IMM"]
            and instruction.mnemonic in {"mov", "movz", "movn"}
            and int(instruction.address) not in relocation_by_offset
        ):
            immediate = int(instruction.operands[-1].imm)
            shift = int(getattr(instruction.operands[-1].shift, "value", 0))
            value = immediate << shift
            if instruction.mnemonic == "movn":
                value = (~value) & ((1 << 64) - 1)
            values[destination] = value
            updated = True
        elif (
            destination
            and instruction.mnemonic == "movk"
            and len(instruction.operands) >= 2
            and instruction.operands[1].type == constants["CS_OP_IMM"]
            and destination in values
        ):
            immediate = int(instruction.operands[1].imm)
            shift = int(getattr(instruction.operands[1].shift, "value", 0))
            mask = 0xFFFF << shift
            values[destination] = (
                values[destination] & ~mask
            ) | ((immediate & 0xFFFF) << shift)
            updated = True
        elif (
            destination
            and instruction.mnemonic in {"add", "sub"}
            and len(instruction.operands) >= 3
            and instruction.operands[1].type == constants["CS_OP_REG"]
            and instruction.operands[2].type == constants["CS_OP_IMM"]
        ):
            source = _canonical_register(
                instruction.reg_name(instruction.operands[1].reg)
            )
            if source in values:
                immediate = int(instruction.operands[2].imm)
                values[destination] = values[source] + (
                    immediate if instruction.mnemonic == "add" else -immediate
                )
                updated = True
        for register in written:
            if register != destination or not updated:
                values.pop(register, None)
        if constants["ARM64_GRP_CALL"] in set(instruction.groups):
            values.clear()
    return diagnostics


def _check_return_paths(
    instructions: list[Any],
    *,
    relocation_by_offset: dict[int, dict[str, Any]],
    prototype: dict[str, Any],
    known_prototypes: dict[str, Any],
    constants: dict[str, int],
) -> list[CheckDiagnostic]:
    role = prototype.get("return_role")
    if role is None and isinstance(prototype.get("returns"), dict):
        role = prototype["returns"].get("role")
    if role not in {"pointer", "code_pointer"}:
        return []
    arguments = prototype.get("arguments", [])
    initial_width = (
        "x"
        if arguments
        and isinstance(arguments[0], dict)
        and arguments[0].get("role") in {"pointer", "code_pointer"}
        else "unknown"
    )
    index_by_address = {
        int(instruction.address): index
        for index, instruction in enumerate(instructions)
    }
    states: dict[int, str] = {0: initial_width}
    queue: deque[int] = deque([0])
    diagnostics: list[CheckDiagnostic] = []
    while queue:
        index = queue.popleft()
        instruction = instructions[index]
        width = states[index]
        _, writes = instruction.regs_access()
        written_names = {instruction.reg_name(register) for register in writes}
        if "w0" in written_names:
            width = "w"
        elif "x0" in written_names:
            width = "x"
        relocation = relocation_by_offset.get(int(instruction.address))
        if relocation and relocation.get("type") == "R_AARCH64_CALL26":
            target = str(relocation.get("symbol") or "").split("@", 1)[0]
            target_role = known_prototypes.get(target, {}).get("return_role")
            width = (
                "x"
                if target_role in {"pointer", "code_pointer"}
                else "unknown"
            )
        if constants["ARM64_GRP_RET"] in set(instruction.groups):
            if width == "w":
                diagnostics.append(
                    _error(
                        "object_pointer_return_truncated",
                        (
                            f"function offset "
                            f"{instruction.address - instructions[0].address}: "
                            "pointer return reaches ret through w0"
                        ),
                    )
                )
            elif width == "conflict":
                diagnostics.append(
                    _error(
                        "object_pointer_return_width_ambiguous",
                        (
                            f"function offset "
                            f"{instruction.address - instructions[0].address}: "
                            "return paths disagree on x0/w0 width"
                        ),
                    )
                )
        for successor in _successors(
            index,
            instructions,
            index_by_address=index_by_address,
            relocation_by_offset=relocation_by_offset,
            constants=constants,
        ):
            previous = states.get(successor)
            merged = width if previous is None or previous == width else "conflict"
            if previous != merged:
                states[successor] = merged
                queue.append(successor)
    return diagnostics


def _apply_instruction(
    instruction: Any,
    state: _PathState,
    *,
    function_offset: int,
    constants: dict[str, int],
) -> tuple[_PathState, list[CheckDiagnostic]]:
    diagnostics: list[CheckDiagnostic] = []
    effect, understood = _stack_effect(instruction, constants)
    depth = state.stack_depth + effect
    if not understood:
        diagnostics.append(
            _error(
                "object_stack_write_unknown",
                f"function offset {function_offset}: unsupported write to sp",
            )
        )
    if depth < 0:
        diagnostics.append(
            _error(
                "object_stack_depth_invalid",
                f"function offset {function_offset}: stack moves above entry sp",
            )
        )

    saved = dict(state.saved)
    dirty = set(state.dirty)
    memory = _stack_memory(instruction, state.stack_depth, constants)
    mnemonic = instruction.mnemonic
    register_operands = [
        _canonical_register(instruction.reg_name(item.reg))
        for item in instruction.operands
        if item.type == constants["CS_OP_REG"]
    ]
    if memory is not None and mnemonic.startswith(("stp", "str")):
        for ordinal, register in enumerate(register_operands[:2]):
            if register in _CALLEE_SAVED:
                if not _is_x_register_operand(instruction, ordinal, constants):
                    diagnostics.append(
                        _error(
                            "object_partial_callee_save",
                            (
                                f"function offset {function_offset}: {register} "
                                "is saved through its 32-bit view"
                            ),
                        )
                    )
                saved[register] = memory + ordinal * 8
    restored: set[str] = set()
    if memory is not None and mnemonic.startswith(("ldp", "ldr")):
        for ordinal, register in enumerate(register_operands[:2]):
            if register not in _CALLEE_SAVED:
                continue
            expected = saved.get(register)
            actual = memory + ordinal * 8
            if register in dirty and expected != actual:
                diagnostics.append(
                    _error(
                        "object_callee_restore_slot_mismatch",
                        (
                            f"function offset {function_offset}: {register} restore "
                            "does not match its save slot"
                        ),
                    )
                )
            if expected == actual:
                dirty.discard(register)
                saved.pop(register, None)
                restored.add(register)

    _, writes = instruction.regs_access()
    written = {
        _canonical_register(instruction.reg_name(register))
        for register in writes
    } & _CALLEE_SAVED
    for register in sorted(written - restored):
        if register not in saved:
            diagnostics.append(
                _error(
                    "object_callee_saved_write_before_save",
                    (
                        f"function offset {function_offset}: {register} is written "
                        "before its incoming value is saved"
                    ),
                )
            )
        dirty.add(register)
    return (
        _PathState(depth, tuple(sorted(saved.items())), frozenset(dirty)),
        diagnostics,
    )


def _stack_effect(instruction: Any, constants: dict[str, int]) -> tuple[int, bool]:
    operands = instruction.operands
    if (
        len(operands) >= 3
        and operands[0].type == constants["CS_OP_REG"]
        and operands[1].type == constants["CS_OP_REG"]
        and instruction.reg_name(operands[0].reg) == "sp"
        and instruction.reg_name(operands[1].reg) == "sp"
        and operands[2].type == constants["CS_OP_IMM"]
    ):
        immediate = int(operands[2].imm)
        if instruction.mnemonic == "sub":
            return immediate, True
        if instruction.mnemonic == "add":
            return -immediate, True
    memory_operand = next(
        (
            item
            for item in operands
            if item.type == constants["CS_OP_MEM"]
            and instruction.reg_name(item.mem.base) == "sp"
        ),
        None,
    )
    if instruction.writeback and memory_operand is not None:
        displacement = int(memory_operand.mem.disp)
        if displacement:
            return -displacement, True
        if operands and operands[-1].type == constants["CS_OP_IMM"]:
            return -int(operands[-1].imm), True
    _, writes = instruction.regs_access()
    writes_sp = any(instruction.reg_name(register) == "sp" for register in writes)
    return 0, not writes_sp


def _stack_memory(
    instruction: Any, incoming_depth: int, constants: dict[str, int]
) -> int | None:
    for operand in instruction.operands:
        if (
            operand.type == constants["CS_OP_MEM"]
            and instruction.reg_name(operand.mem.base) == "sp"
        ):
            return -incoming_depth + int(operand.mem.disp)
    return None


def _successors(
    index: int,
    instructions: list[Any],
    *,
    index_by_address: dict[int, int],
    relocation_by_offset: dict[int, dict[str, Any]],
    constants: dict[str, int],
) -> list[int]:
    instruction = instructions[index]
    groups = set(instruction.groups)
    next_index = index + 1
    fallthrough = [next_index] if next_index < len(instructions) else []
    if constants["ARM64_GRP_RET"] in groups:
        return []
    if constants["ARM64_GRP_CALL"] in groups:
        return fallthrough
    if constants["ARM64_GRP_JUMP"] not in groups:
        return fallthrough
    if int(instruction.address) in relocation_by_offset:
        return fallthrough if _is_conditional(instruction) else []
    target = _direct_target(instruction, constants)
    target_index = index_by_address.get(target) if target is not None else None
    result = fallthrough if _is_conditional(instruction) else []
    if target_index is not None:
        result.append(target_index)
    return result


def _direct_target(instruction: Any, constants: dict[str, int]) -> int | None:
    if not instruction.operands:
        return None
    target = instruction.operands[-1]
    return int(target.imm) if target.type == constants["CS_OP_IMM"] else None


def _is_conditional(instruction: Any) -> bool:
    mnemonic = instruction.mnemonic
    return mnemonic.startswith("b.") or mnemonic in {
        "cbz",
        "cbnz",
        "tbz",
        "tbnz",
    }


def _registers_used(instruction: Any) -> set[str]:
    reads, writes = instruction.regs_access()
    return {
        _canonical_register(instruction.reg_name(register))
        for register in (*reads, *writes)
    }


def _canonical_register(name: str) -> str:
    aliases = {"fp": "x29", "lr": "x30"}
    if name in aliases:
        return aliases[name]
    if name.startswith("w") and name[1:].isdigit():
        return f"x{name[1:]}"
    return name


def _is_x_register_operand(
    instruction: Any, ordinal: int, constants: dict[str, int]
) -> bool:
    registers = [
        instruction.reg_name(item.reg)
        for item in instruction.operands
        if item.type == constants["CS_OP_REG"]
    ]
    return ordinal < len(registers) and registers[ordinal] in {
        "fp",
        "lr",
        *(f"x{number}" for number in range(31)),
    }


def _wide_expected_calls(
    source_calls: list[str], contract: dict[str, Any] | None
) -> list[str]:
    if not isinstance(contract, dict):
        return source_calls
    replacements = {}
    for site in contract.get("site_maps", []):
        if not isinstance(site, dict):
            continue
        call = site.get("call_contract")
        boundary = site.get("boundary_contract")
        if isinstance(call, dict) and isinstance(call.get("original_symbol"), str) and isinstance(call.get("runtime_symbol"), str):
            replacements[call["original_symbol"]] = call["runtime_symbol"]
        elif isinstance(boundary, dict) and isinstance(boundary.get("source_symbol"), str) and isinstance(boundary.get("target_symbol"), str):
            replacements[boundary["source_symbol"]] = boundary["target_symbol"]
    return [
        replacements.get(str(item).split("@", 1)[0], str(item))
        for item in source_calls
    ]


def _wide_runtime_prototypes(
    known: dict[str, Any], contract: dict[str, Any] | None
) -> dict[str, Any]:
    if not isinstance(contract, dict):
        return known
    result = dict(known)
    for site in contract.get("site_maps", []):
        call = site.get("call_contract") if isinstance(site, dict) else None
        if not isinstance(call, dict):
            continue
        original = call.get("original_symbol")
        runtime = call.get("runtime_symbol")
        if not isinstance(original, str) or not isinstance(runtime, str):
            continue
        result[runtime] = {
            "return_role": "pointer" if original in {"malloc", "calloc", "realloc"} else None
        }
    for site in contract.get("site_maps", []):
        boundary = site.get("boundary_contract") if isinstance(site, dict) else None
        if not isinstance(boundary, dict) or not isinstance(boundary.get("target_symbol"), str):
            continue
        signature = boundary.get("target_signature")
        if isinstance(signature, dict):
            result[boundary["target_symbol"]] = {
                "return_role": "pointer" if signature.get("return_role") == "data_pointer64" else signature.get("return_role")
            }
    return result


def _check_call_set(
    source_calls: list[str], object_calls: list[str]
) -> list[CheckDiagnostic]:
    source = {str(item).split("@", 1)[0] for item in source_calls}
    generated = {str(item).split("@", 1)[0] for item in object_calls}
    diagnostics: list[CheckDiagnostic] = []
    accepted = {
        item: {item, equivalent_target(item)}
        for item in source
    }
    for missing in sorted(
        item for item, choices in accepted.items() if not choices & generated
    ):
        diagnostics.append(
            _error(
                "object_source_call_missing",
                f"source direct call {missing!r} is absent from object relocations",
            )
        )
    allowed_generated = set().union(*accepted.values()) if accepted else set()
    for extra in sorted(generated - allowed_generated):
        diagnostics.append(
            _error(
                "object_call_introduced",
                f"object introduces direct call {extra!r}",
            )
        )
    return diagnostics


def _check_global_set(
    source_globals: list[str], object_globals: list[str]
) -> list[CheckDiagnostic]:
    source = {
        str(item).split("@", 1)[0]
        for item in source_globals
        if not str(item).startswith(".Ldata_")
    }
    generated = {str(item).split("@", 1)[0] for item in object_globals}
    diagnostics: list[CheckDiagnostic] = []
    for missing in sorted(source - generated):
        diagnostics.append(
            _error(
                "object_source_global_missing",
                f"source global reference {missing!r} is absent from relocations",
            )
        )
    for extra in sorted(generated - source):
        diagnostics.append(
            _error(
                "object_global_introduced",
                f"object introduces global reference {extra!r}",
            )
        )
    return diagnostics


def _load_dependencies() -> tuple[Any, ...]:
    try:
        from capstone import (
            CS_ARCH_ARM64,
            CS_MODE_LITTLE_ENDIAN,
            CS_OP_IMM,
            CS_OP_MEM,
            CS_OP_REG,
            Cs,
        )
        from capstone.arm64 import (
            ARM64_GRP_CALL,
            ARM64_GRP_JUMP,
            ARM64_GRP_RET,
        )
        from elftools.elf.descriptions import describe_reloc_type
        from elftools.elf.elffile import ELFFile
        from elftools.elf.relocation import RelocationSection
        from elftools.elf.sections import SymbolTableSection
    except ImportError as error:
        raise DependencyError(
            "object verification requires Capstone and pyelftools"
        ) from error
    constants = {
        "CS_ARCH_ARM64": CS_ARCH_ARM64,
        "CS_MODE_LITTLE_ENDIAN": CS_MODE_LITTLE_ENDIAN,
        "CS_OP_IMM": CS_OP_IMM,
        "CS_OP_MEM": CS_OP_MEM,
        "CS_OP_REG": CS_OP_REG,
        "ARM64_GRP_CALL": ARM64_GRP_CALL,
        "ARM64_GRP_JUMP": ARM64_GRP_JUMP,
        "ARM64_GRP_RET": ARM64_GRP_RET,
    }
    return (
        ELFFile,
        SymbolTableSection,
        RelocationSection,
        describe_reloc_type,
        Cs,
        constants,
    )


def _error(code: str, message: str) -> CheckDiagnostic:
    return CheckDiagnostic(checker="object", code=code, message=message)


def _deduplicate(
    diagnostics: list[CheckDiagnostic],
) -> list[CheckDiagnostic]:
    result: list[CheckDiagnostic] = []
    seen: set[tuple[str, str]] = set()
    for item in diagnostics:
        key = (item.code, item.message)
        if key not in seen:
            seen.add(key)
            result.append(item)
    return result

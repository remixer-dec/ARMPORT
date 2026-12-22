"""Reachable ARM/Thumb discovery and bounded decode helpers."""

from __future__ import annotations

from dataclasses import replace
from typing import Any

from .extract_control_facts import a32_control_facts
from .extract_elf import _mapping_kind_at
from .extract_got_calls import global_offset_table, got_indexed_noreturn_calls
from .extract_idioms import _prove_local_frame_exit_entries
from .extract_instructions import _single_architecture_attribute, known_noreturn_call
from .extract_isa import _candidate_entry_evidence, _decoder_contract, _entry_mode_proof
from .extract_models import _DecodedFunction, _Mapping, _RelocationEvidence, _Symbol
from .extract_walk import _decode_reachable_known_mode


def _decode_preflight_error(
    *,
    elf: Any,
    symbol: _Symbol,
    mappings: list[_Mapping],
    architecture: dict[str, Any] | None,
) -> str | None:
    """Reject unproved decoder assumptions before Capstone receives bytes."""

    section = elf.get_section(symbol.section_index)
    if section is None:
        return "candidate does not name an ELF section"
    section_start = int(section["sh_addr"])
    section_size = int(section["sh_size"])
    section_offset = symbol.address - section_start
    if not int(section["sh_flags"]) & 0x4:
        return "candidate section is not marked executable"
    if (
        symbol.size <= 0
        or section_offset < 0
        or section_offset + symbol.size > section_size
    ):
        return "candidate range is outside its executable section"
    conflicts = (architecture or {}).get("attribute_conflicts", [])
    if conflicts:
        return "ARM architecture attributes conflict: " + ", ".join(
            str(item) for item in conflicts
        )
    parse_errors = (architecture or {}).get("attribute_parse_errors", [])
    if parse_errors:
        return "ARM architecture attributes are malformed: " + ", ".join(
            str(item) for item in parse_errors
        )
    if symbol.thumb is None:
        return (
            "entry ISA state is unknown; a successful ARM/Thumb decode is not "
            "independent state evidence"
        )
    expected_mode = "thumb" if symbol.thumb else "arm"
    if _entry_mode_proof(symbol, mappings)["selected_mode"] != expected_mode:
        return "entry ISA state lacks one consistent independent evidence source"

    profile = _single_architecture_attribute(
        architecture, "TAG_CPU_ARCH_PROFILE"
    )
    arm_use = _single_architecture_attribute(architecture, "TAG_ARM_ISA_USE")
    thumb_use = _single_architecture_attribute(
        architecture, "TAG_THUMB_ISA_USE"
    )
    if profile == 77 and not symbol.thumb:
        return "M-profile architecture attributes do not permit ARM-state entry"
    if not symbol.thumb and arm_use == 0:
        return "architecture attributes declare ARM-state instructions unavailable"
    if symbol.thumb and thumb_use == 0:
        return "architecture attributes declare Thumb instructions unavailable"

    entries = [
        (symbol.address, symbol.thumb, symbol.name),
        *[
            (entry.address, entry.thumb, entry.name)
            for entry in symbol.alternate_entries
        ],
    ]
    for address, thumb, name in entries:
        if not symbol.address <= address < symbol.address + symbol.size:
            return f"entry {name!r} is outside the candidate range"
        if thumb is None:
            return f"entry {name!r} has no independent ARM/Thumb state evidence"
        alignment = 2 if thumb else 4
        if address % alignment:
            return (
                f"entry {name!r} at 0x{address:x} is not {alignment}-byte "
                f"aligned for {'Thumb' if thumb else 'ARM'} state"
            )
        mapping_kind = _mapping_kind_at(mappings, address)
        if mapping_kind == "d":
            return f"entry {name!r} is inside mapping-symbol data"
        if mapping_kind in {"a", "t"} and (mapping_kind == "t") != thumb:
            return f"entry {name!r} conflicts with its mapping-symbol ISA state"

    mapping_kinds: dict[int, set[str]] = {}
    for marker in mappings:
        if symbol.address <= marker.address < symbol.address + symbol.size:
            mapping_kinds.setdefault(marker.address, set()).add(marker.kind)
            if marker.kind == "a" and marker.address % 4:
                return f"ARM mapping symbol at 0x{marker.address:x} is misaligned"
            if marker.kind == "t" and marker.address % 2:
                return f"Thumb mapping symbol at 0x{marker.address:x} is misaligned"
    for address, kinds in sorted(mapping_kinds.items()):
        if len(kinds) > 1:
            return (
                f"conflicting mapping symbols at 0x{address:x}: "
                + ", ".join(sorted(kinds))
            )
    return None


def _decode_reachable(
    *,
    elf: Any,
    symbol: _Symbol,
    mappings: list[_Mapping],
    relocations: dict[int, str],
    address_relocations: dict[int, _RelocationEvidence],
    address_names: dict[int, str],
    capstone: Any,
    arm_const: Any,
    executable_sections: list[tuple[int, int, int, str]],
    symbol_by_address: dict[int, str],
    architecture: dict[str, Any] | None = None,
    known_noreturn_addresses: set[int] | frozenset[int] | None = None,
) -> _DecodedFunction:
    """Decode a candidate after proving its entry ISA state.

    Explicit state evidence is mandatory and authoritative. A genuinely
    unknown entry is rejected before Capstone sees its bytes; decoder success
    never selects ARM versus Thumb state or contributes discovered targets.
    """

    arguments = {
        "elf": elf,
        "mappings": mappings,
        "relocations": relocations,
        "address_relocations": address_relocations,
        "address_names": address_names,
        "capstone": capstone,
        "arm_const": arm_const,
        "executable_sections": executable_sections,
        "symbol_by_address": symbol_by_address,
        "architecture": architecture,
        "known_noreturn_addresses": known_noreturn_addresses,
    }
    if symbol.state_conflicts:
        evidence = _candidate_entry_evidence(symbol)
        evidence["entry_mode_proof"] = _entry_mode_proof(symbol, mappings)
        evidence["decoder_contract"] = _decoder_contract(
            symbol=symbol,
            mappings=mappings,
            architecture=architecture,
            selected_mode=None,
            capstone_features=[],
            admitted=False,
        )
        evidence["coverage"] = {
            "range_size": symbol.size,
            "explained_size": 0,
            "complete": False,
        }
        return _DecodedFunction(
            entries=[],
            targets=set(),
            evidence=evidence,
            error=(
                "entry ISA state evidence conflicts: "
                + ", ".join(symbol.state_conflicts)
            ),
        )
    preflight_error = _decode_preflight_error(
        elf=elf,
        symbol=symbol,
        mappings=mappings,
        architecture=architecture,
    )
    if preflight_error is not None:
        evidence = _candidate_entry_evidence(symbol)
        evidence["entry_mode_proof"] = _entry_mode_proof(symbol, mappings)
        evidence["decoder_contract"] = _decoder_contract(
            symbol=symbol,
            mappings=mappings,
            architecture=architecture,
            selected_mode=(
                "thumb" if symbol.thumb else "arm"
            ) if symbol.thumb is not None else None,
            capstone_features=[],
            admitted=False,
        )
        evidence["coverage"] = {
            "range_size": symbol.size,
            "explained_size": 0,
            "complete": False,
        }
        return _DecodedFunction(
            entries=[], targets=set(), evidence=evidence, error=preflight_error
        )
    decoded = _decode_reachable_known_mode(symbol=symbol, **arguments)
    if decoded.error is not None and symbol.thumb is False and address_relocations:
        section = elf.get_section(symbol.section_index)
        offset = symbol.address - int(section['sh_addr'])
        facts = a32_control_facts(section.data()[offset:offset + symbol.size], symbol.address,
            address_relocations, roots=[*(e.address for e in symbol.alternate_entries),
                *(symbol.unwind or {}).get('landing_pads', ())],
            jump_tables=decoded.evidence.get('jump_tables', ()), names=symbol_by_address)
        imports = {} if facts is None else {address: proof for address, proof in facts.imports.items()
            if known_noreturn_call(proof['symbol'])}
        if imports:
            arguments['indirect_import_calls'] = imports
            decoded = _decode_reachable_known_mode(symbol=symbol, **arguments)
        if decoded.error is not None:
            anchored = got_indexed_noreturn_calls(
                entries=decoded.entries,
                roots={symbol.address, *(e.address for e in symbol.alternate_entries),
                    *(symbol.unwind or {}).get('landing_pads', ()),
                    *(int(t) for table in decoded.evidence.get('jump_tables', ())
                        for t in table['targets'])},
                body=section.data()[offset:offset + symbol.size], start=symbol.address,
                relocations=address_relocations, got=global_offset_table(elf),
                capstone=capstone, arm_const=arm_const)
            if anchored.keys() - imports.keys():
                arguments['indirect_import_calls'] = {**anchored, **imports}
                decoded = _decode_reachable_known_mode(symbol=symbol, **arguments)
    frame_exits: set[int] = set()
    while decoded.error is not None:
        discovered = _prove_local_frame_exit_entries(
            entries=decoded.entries,
            function_start=symbol.address,
            function_end=symbol.address + symbol.size,
            relocations=relocations,
            symbol_by_address=symbol_by_address,
            known_noreturn_addresses=known_noreturn_addresses or set(),
            capstone=capstone,
            arm_const=arm_const,
        )
        if not discovered - frame_exits:
            break
        frame_exits.update(discovered)
        decoded = _decode_reachable_known_mode(
            symbol=symbol,
            local_frame_exit_addresses=frame_exits,
            **arguments,
        )
    if frame_exits:
        decoded.evidence.setdefault("control_exit_summary", {})[
            "local_frame_exit_entry_offsets"
        ] = sorted(address - symbol.address for address in frame_exits)
    if decoded.error and decoded.error.startswith('decoder consumed') and symbol.interior_entries:
        # Only previously rejected owners gain roots; existing packet identities
        # are unaffected. Every added root comes from a contained ELF STT_FUNC.
        existing = {entry.address for entry in symbol.alternate_entries}
        added = tuple(entry for entry in symbol.interior_entries if entry.address not in existing)
        if added:
            retry = replace(symbol, interior_entries=(), alternate_entries=tuple(sorted(
                (*symbol.alternate_entries, *added), key=lambda entry: (entry.address, entry.name))))
            recovered = _decode_reachable(symbol=retry, **{key: value for key, value in arguments.items()
                if key != 'indirect_import_calls'})
            if recovered.error is None:
                return recovered
    return decoded

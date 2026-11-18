"""ELF symbol, unwind, relocation, and mapping collection for extraction."""

from __future__ import annotations

import struct
from bisect import bisect_right, bisect_left
from typing import Any

from .extract_models import _Mapping, _Seed, _Symbol, _EntryPoint


def sized_interior_entry_index(symbols, owners):
    """Index independently sized, same-ISA symbols fully contained by an owner.

    Per-section sorted addresses bound each query to overlapping symbols;
    no source decoding or successful-unit filtering supplies entry evidence.
    """
    sections, states, conflicts = {}, {}, set()
    for symbol in symbols:
        if symbol.size > 0:
            key = (symbol.section_index, symbol.address)
            states.setdefault(key, set()).add(symbol.thumb)
            if symbol.thumb is None or symbol.state_conflicts:
                conflicts.add(key)
        if symbol.size > 0 and symbol.thumb is not None and not symbol.state_conflicts:
            sections.setdefault(symbol.section_index, []).append(symbol)
    conflicts.update(key for key, modes in states.items() if len(modes) != 1)
    for si, entries in sections.items():
        entries.sort(key=lambda s: (s.address, s.name, s.size))
        sections[si] = ([s.address for s in entries], entries)
    result = {}
    for owner in owners:
        if (owner.size <= 0 or owner.thumb is None or owner.state_conflicts
                or (owner.section_index, owner.address) in conflicts):
            continue
        starts, entries = sections.get(owner.section_index, ([], []))
        end, found = owner.address + owner.size, {}
        for entry in entries[bisect_right(starts, owner.address):bisect_left(starts, end)]:
            if (entry.thumb == owner.thumb and entry.address + entry.size <= end
                    and (entry.section_index, entry.address) not in conflicts):
                found.setdefault(entry.address, _EntryPoint(entry.address, entry.thumb,
                    entry.name, entry.exported, ('sized_symbol_entry',), 'symbol_alias_entry',
                    entry.isa_state_proofs))
        if found:
            existing = {entry.address: entry.thumb for entry in owner.alternate_entries}
            if any(address in existing and existing[address] is not None and existing[address] != entry.thumb
                    for address, entry in found.items()):
                continue
            result[(owner.section_index, owner.address)] = tuple(found[a] for a in sorted(found))
    return result


def _collect_symbols(
    elf: Any, symbol_table_type: Any
) -> tuple[
    list[_Symbol],
    list[_Symbol],
    dict[int, list[_Mapping]],
    dict[int, str],
]:
    collected: dict[tuple[int, int, int], _Symbol] = {}
    zero_sized: dict[tuple[int, int, str], _Symbol] = {}
    mappings: dict[int, list[_Mapping]] = {}
    address_names: dict[int, str] = {}

    dynamic_exports: set[tuple[int, int, str]] = set()
    for section in elf.iter_sections():
        if not isinstance(section, symbol_table_type):
            continue
        is_dynamic = section.name == ".dynsym"
        for raw in section.iter_symbols():
            section_index = raw["st_shndx"]
            if not isinstance(section_index, int):
                continue
            name = raw.name or ""
            raw_address = int(raw["st_value"])
            address = raw_address & ~1
            symbol_type = raw["st_info"]["type"]

            if name.startswith("$") and symbol_type == "STT_NOTYPE":
                kind = name[1:2]
                if kind in {"a", "t", "d"}:
                    mappings.setdefault(section_index, []).append(
                        _Mapping(address=address, kind=kind)
                    )
                continue

            if name:
                address_names.setdefault(address, name)

            if symbol_type != "STT_FUNC":
                continue
            exported = (
                is_dynamic
                and raw["st_info"]["bind"] in {"STB_GLOBAL", "STB_WEAK"}
                and raw["st_other"]["visibility"]
                in {"STV_DEFAULT", "STV_PROTECTED"}
            )
            export_key = (section_index, address, name)
            if exported:
                dynamic_exports.add(export_key)
            size = int(raw["st_size"])
            fallback_name = name or f"sub_{section_index}_{address:x}"
            value = _Symbol(
                name=fallback_name,
                section_index=section_index,
                address=address,
                size=size,
                thumb=bool(raw_address & 1),
                exported=exported,
                section_offset=address
                - int(elf.get_section(section_index)["sh_addr"]),
            )
            if size == 0:
                zero_sized[(section_index, address, fallback_name)] = value
                continue
            key = (section_index, address, size)
            previous = collected.get(key)
            if previous is None or (previous.name.startswith("sub_") and name):
                collected[key] = value
            elif exported:
                previous.exported = True

    for item in collected.values():
        if (item.section_index, item.address, item.name) in dynamic_exports:
            item.exported = True
    for items in mappings.values():
        items.sort(key=lambda item: item.address)
    symbols = sorted(
        collected.values(),
        key=lambda item: (item.section_index, item.address, item.name),
    )
    defined_ranges = {(item.section_index, item.address) for item in symbols}
    zeros = sorted(
        (
            item
            for item in zero_sized.values()
            if (item.section_index, item.address) not in defined_ranges
        ),
        key=lambda item: (item.section_index, item.address, item.name),
    )
    return symbols, zeros, mappings, address_names


def _collect_exidx_seeds(
    elf: Any,
    relocation_type: Any,
    symbol_table_type: Any,
    mappings: dict[int, list[_Mapping]],
) -> tuple[list[_Seed], list[str]]:
    """Parse exact EHABI function starts without treating unwind data as code."""

    seeds: list[_Seed] = []
    issues: list[str] = []
    sections = list(elf.iter_sections())
    executable = [
        (
            index,
            int(section["sh_addr"]),
            int(section["sh_addr"]) + int(section["sh_size"]),
            section.name,
        )
        for index, section in enumerate(sections)
        if int(section["sh_flags"]) & 0x4 and int(section["sh_size"])
    ]
    extab_sections = [
        (
            index,
            int(section["sh_addr"]),
            int(section["sh_addr"]) + int(section["sh_size"]),
            section.name,
        )
        for index, section in enumerate(sections)
        if section.name == ".ARM.extab" and int(section["sh_size"])
    ]
    relocation_maps: dict[int, dict[int, tuple[int, int, bool | None]]] = {}
    if elf.header["e_type"] == "ET_REL":
        for relocation_section in sections:
            if not isinstance(relocation_section, relocation_type):
                continue
            target_index = int(relocation_section["sh_info"])
            target = elf.get_section(target_index)
            if target.name != ".ARM.exidx":
                continue
            symbols = elf.get_section(int(relocation_section["sh_link"]))
            if not isinstance(symbols, symbol_table_type):
                continue
            bucket = relocation_maps.setdefault(target_index, {})
            for relocation in relocation_section.iter_relocations():
                if int(relocation["r_info_type"]) != 42:  # R_ARM_PREL31
                    continue
                raw_offset = int(relocation["r_offset"])
                offset = raw_offset - int(target["sh_addr"])
                if offset < 0:
                    offset = raw_offset
                symbol_index = int(relocation["r_info_sym"])
                if not symbol_index:
                    continue
                symbol = symbols.get_symbol(symbol_index)
                section_index = symbol["st_shndx"]
                if not isinstance(section_index, int):
                    continue
                raw_value = int(symbol["st_value"])
                bucket[offset] = (
                    section_index,
                    raw_value & ~1,
                    bool(raw_value & 1),
                )

    for section_index, section in enumerate(sections):
        if section.name != ".ARM.exidx":
            continue
        data = section.data()
        if len(data) % 8:
            issues.append(
                f".ARM.exidx size {len(data)} is not a multiple of eight bytes"
            )
            continue
        linked_index = int(section["sh_link"])
        if linked_index <= 0 or linked_index >= len(sections):
            issues.append(".ARM.exidx has no valid linked code section")
            continue
        previous = -1
        for ordinal in range(len(data) // 8):
            offset = ordinal * 8
            function_word, unwind_word = struct.unpack_from("<II", data, offset)
            relocated = relocation_maps.get(section_index, {}).get(offset)
            if relocated:
                target_section, relative_address, thumb = relocated
                target = (
                    int(sections[target_section]["sh_addr"]) + relative_address
                )
                addend = _signed_prel31(function_word)
                target += addend
            else:
                target = int(section["sh_addr"]) + offset + _signed_prel31(
                    function_word
                )
                thumb = None
            target &= ~1
            containing = _section_containing(executable, target)
            if containing is None:
                if unwind_word == 1 and any(
                    target == item[2] for item in executable
                ):
                    continue
                issues.append(
                    f".ARM.exidx entry {ordinal} target is outside executable sections"
                )
                continue
            target_section = containing[0]
            if "plt" in containing[3].lower():
                if unwind_word != 1:
                    issues.append(
                        f".ARM.exidx entry {ordinal} unexpectedly describes PLT code"
                    )
                continue
            if target <= previous:
                issues.append(".ARM.exidx function starts are not strictly ordered")
                continue
            previous = target
            mapping_kind = _mapping_kind_at(
                mappings.get(target_section, []), target
            )
            if mapping_kind in {"a", "t"}:
                mapping_thumb = mapping_kind == "t"
                if thumb is not None and thumb != mapping_thumb:
                    issues.append(
                        f".ARM.exidx entry {ordinal} conflicts with mapping state"
                    )
                    continue
                thumb = mapping_thumb
            unwind = _unwind_evidence(unwind_word, ordinal)
            if unwind["kind"] == "extab":
                relocated_unwind = relocation_maps.get(
                    section_index, {}
                ).get(offset + 4)
                if relocated_unwind:
                    extab_section, relative_address, _ = relocated_unwind
                    extab_target = (
                        int(sections[extab_section]["sh_addr"])
                        + relative_address
                        + _signed_prel31(unwind_word)
                    )
                else:
                    extab_target = (
                        int(section["sh_addr"])
                        + offset
                        + 4
                        + _signed_prel31(unwind_word)
                    )
                containing_extab = _section_containing(
                    extab_sections, extab_target & ~3
                )
                if containing_extab is None:
                    issues.append(
                        f".ARM.exidx entry {ordinal} has an invalid extab reference"
                    )
                else:
                    unwind["validated"] = True
                    unwind["section"] = containing_extab[3]
                    unwind["section_offset"] = (
                        (extab_target & ~3) - containing_extab[1]
                    )
            seeds.append(
                _Seed(
                    section_index=target_section,
                    address=target,
                    thumb=thumb,
                    source=(
                        "arm_exidx_relocated_symbol"
                        if relocated
                        else "arm_exidx"
                    ),
                    unwind=unwind,
                )
            )
    return seeds, issues


def _signed_prel31(word: int) -> int:
    value = word & 0x7FFFFFFF
    return value - 0x80000000 if value & 0x40000000 else value


def _unwind_evidence(word: int, ordinal: int) -> dict[str, Any]:
    if word == 1:
        kind = "cantunwind"
    elif word & 0x80000000:
        kind = "compact"
    else:
        kind = "extab"
    return {"source": "arm_exidx", "entry": ordinal, "kind": kind}


def _mapping_kind_at(mappings: list[_Mapping], address: int) -> str | None:
    result: str | None = None
    for marker in mappings:
        if marker.address > address:
            break
        result = marker.kind
    return result


def _collect_relocations(
    elf: Any, relocation_type: Any, symbol_table_type: Any
) -> dict[int, dict[int, str]]:
    result: dict[int, dict[int, str]] = {}
    for section in elf.iter_sections():
        if not isinstance(section, relocation_type):
            continue
        target_index = int(section["sh_info"])
        symbol_table = elf.get_section(int(section["sh_link"]))
        if not isinstance(symbol_table, symbol_table_type):
            continue
        target = elf.get_section(target_index)
        target_address = int(target["sh_addr"])
        bucket = result.setdefault(target_index, {})
        for relocation in section.iter_relocations():
            symbol_index = int(relocation["r_info_sym"])
            if symbol_index == 0:
                continue
            name = symbol_table.get_symbol(symbol_index).name
            if not name:
                continue
            raw_offset = int(relocation["r_offset"])
            # ET_REL offsets are section-relative; dynamic ELF offsets are virtual.
            offset = (
                target_address + raw_offset
                if elf.header["e_type"] == "ET_REL"
                else raw_offset
            )
            bucket[offset] = name
    return result


def _section_containing(
    sections: list[tuple[int, int, int, str]], address: int
) -> tuple[int, int, int, str] | None:
    for section in sections:
        if section[1] <= address < section[2]:
            return section
    return None


def collect_plt_symbols(
    elf: Any, relocation_type: Any, symbol_table_type: Any
) -> dict[int, str]:
    """Map ARM PLT entry addresses to their dynamic relocation symbols."""

    names: list[str] = []
    for section in elf.iter_sections():
        if not isinstance(section, relocation_type) or "plt" not in section.name:
            continue
        symbol_table = elf.get_section(int(section["sh_link"]))
        if not isinstance(symbol_table, symbol_table_type):
            continue
        for relocation in section.iter_relocations():
            symbol_index = int(relocation["r_info_sym"])
            if symbol_index:
                name = symbol_table.get_symbol(symbol_index).name
                if name:
                    names.append(name)
    if not names:
        return {}
    plt = elf.get_section_by_name(".plt.sec") or elf.get_section_by_name(".plt")
    if plt is None:
        return {}
    layout = _proven_plt_layout(plt.name, int(plt["sh_size"]), len(names))
    if layout is None:
        return {}
    header_size, entry_size = layout
    start = int(plt["sh_addr"]) + header_size
    return {
        start + ordinal * entry_size: name
        for ordinal, name in enumerate(names)
    }


def _proven_plt_layout(
    section_name: str, section_size: int, entry_count: int
) -> tuple[int, int] | None:
    if entry_count <= 0:
        return None
    if section_name == ".plt.sec":
        return (0, 16) if section_size == entry_count * 16 else None
    candidates = [
        (32, 16),  # LLVM lld ARM PLT
        (20, 12),  # GNU ld ARM PLT
    ]
    matches = [
        (header, entry)
        for header, entry in candidates
        if section_size == header + entry_count * entry
    ]
    return matches[0] if len(matches) == 1 else None

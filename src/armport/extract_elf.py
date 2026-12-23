"""ELF symbol, unwind, relocation, and mapping collection for extraction."""

from __future__ import annotations

import hashlib
import struct
from bisect import bisect_left, bisect_right
from operator import attrgetter
from typing import Any

from .errors import DependencyError
from .extract_models import _EntryPoint, _Mapping, _RelocationEvidence, _Seed, _Symbol


_ARM_RELOCATION_NAMES = {
    2: "R_ARM_ABS32",
    21: "R_ARM_GLOB_DAT",
    22: "R_ARM_JUMP_SLOT",
    23: "R_ARM_RELATIVE",
    38: "R_ARM_TARGET1",
}


_ARM_ATTRIBUTE_TAGS = {
    "TAG_CPU_NAME",
    "TAG_CPU_ARCH",
    "TAG_CPU_ARCH_PROFILE",
    "TAG_ARM_ISA_USE",
    "TAG_THUMB_ISA_USE",
    "TAG_FP_ARCH",
    "TAG_ADVANCED_SIMD_ARCH",
    "TAG_DIV_USE",
    "TAG_MP_EXTENSION_USE",
    "TAG_VIRTUALIZATION_USE",
}


_ARM_PROFILE_NAMES = {65: "application", 77: "microcontroller", 82: "realtime"}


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


def _mapping_index(mappings: list[_Mapping], address: int) -> int:
    """How many of the address-ordered markers are at or before ``address``."""

    return bisect_right(mappings, address, key=attrgetter("address"))


def _mapping_kind_at(mappings: list[_Mapping], address: int) -> str | None:
    index = _mapping_index(mappings, address)
    return mappings[index - 1].kind if index else None


def marked_data_ranges(elf: Any) -> dict[int, list[tuple[int, int]]]:
    """Address ranges, by section, that the library's own ``$d`` symbols call data."""

    markers: dict[int, list[tuple[int, bool]]] = {}
    table = elf.get_section_by_name(".symtab")
    for symbol in table.iter_symbols() if table is not None else ():
        name, index = symbol.name, symbol["st_shndx"]
        if name[:1] == "$" and name[1:2] in {"a", "t", "d"} and name[2:3] in {"", "."} and isinstance(index, int):
            markers.setdefault(index, []).append((int(symbol["st_value"]), name[1] == "d"))
    result: dict[int, list[tuple[int, int]]] = {}
    for index, found in markers.items():
        section = elf.get_section(index)
        found = sorted(found) + [(int(section["sh_addr"]) + int(section["sh_size"]), False)]
        ranges = [(start, end) for (start, data), (end, _) in zip(found, found[1:]) if data and start < end]
        if ranges:
            result[index] = ranges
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


def _load_dependencies() -> tuple[Any, Any, tuple[Any, Any, Any]]:
    try:
        import capstone
        from capstone import arm_const
        from .elf_index import IndexedELFFile as ELFFile
        from elftools.elf.relocation import RelocationSection
        from elftools.elf.sections import SymbolTableSection
    except ImportError as error:
        raise DependencyError(
            "scan requires capstone and pyelftools; install the armport package"
        ) from error
    return capstone, arm_const, (ELFFile, SymbolTableSection, RelocationSection)


def _arm_architecture_contract(elf: Any) -> dict[str, Any]:
    """Capture the ELF assumptions that constrain ARM instruction decoding."""

    collected: dict[str, set[int | str]] = {}
    attribute_sections = 0
    parse_errors: list[str] = []
    for section in elf.iter_sections():
        if section.name != ".ARM.attributes" or not hasattr(
            section, "iter_subsections"
        ):
            continue
        attribute_sections += 1
        try:
            for subsection in section.iter_subsections():
                header = getattr(subsection, "header", {})
                vendor = (
                    header.get("vendor_name") if hasattr(header, "get") else None
                )
                if vendor not in {"aeabi", None}:
                    continue
                for scope in subsection.iter_subsubsections():
                    for attribute in scope.iter_attributes():
                        tag = str(attribute.tag)
                        if tag in _ARM_ATTRIBUTE_TAGS:
                            collected.setdefault(tag, set()).add(attribute.value)
        except Exception as error:  # pyelftools exposes several parser errors
            parse_errors.append(type(error).__name__)

    attributes: dict[str, int | str | list[int | str]] = {}
    conflicts: list[str] = []
    for tag, raw_values in sorted(collected.items()):
        values = sorted(raw_values, key=lambda item: (str(type(item)), str(item)))
        attributes[tag] = values[0] if len(values) == 1 else values
        if len(values) > 1:
            conflicts.append(tag)
    profile = attributes.get("TAG_CPU_ARCH_PROFILE")
    profile_name = (
        _ARM_PROFILE_NAMES.get(profile, f"unknown:{profile}")
        if isinstance(profile, int) and profile
        else "unspecified"
    )
    return {
        "schema_version": 1,
        "machine": "EM_ARM",
        "elf_class": 32,
        "endianness": "little",
        "e_flags": int(elf.header["e_flags"]),
        "attribute_source": (
            "aeabi_file_attributes" if attributes else "elf_header_only"
        ),
        "attribute_section_count": attribute_sections,
        "attributes": attributes,
        "attribute_conflicts": conflicts,
        "attribute_parse_errors": sorted(set(parse_errors)),
        "profile": profile_name,
    }


def _executable_sections(elf: Any) -> list[tuple[int, int, int, str]]:
    result: list[tuple[int, int, int, str]] = []
    for index, section in enumerate(elf.iter_sections()):
        flags = int(section["sh_flags"])
        if not flags & 0x4 or not int(section["sh_size"]):
            continue
        start = int(section["sh_addr"])
        result.append((index, start, start + int(section["sh_size"]), section.name))
    return result


def _collect_address_relocations(
    elf: Any, relocation_type: Any, symbol_table_type: Any
) -> dict[int, _RelocationEvidence]:
    """Collect address-space relocations without discarding symbol-less RELATIVE.

    The older instruction map intentionally contains only named relocations in
    one target section.  PIC/GOT proof also needs dynamic relocations whose
    ``sh_info`` is zero and R_ARM_RELATIVE entries whose target is carried by
    the in-place addend, so retain those facts in a separate exact catalog.
    """

    sections = list(elf.iter_sections())
    allocated = [
        (
            index,
            int(section["sh_addr"]),
            int(section["sh_addr"]) + int(section["sh_size"]),
            section,
        )
        for index, section in enumerate(sections)
        if int(section["sh_flags"]) & 0x2 and int(section["sh_size"])
    ]
    result: dict[int, _RelocationEvidence] = {}
    for relocation_section in sections:
        if not isinstance(relocation_section, relocation_type):
            continue
        linked_symbols = elf.get_section(int(relocation_section["sh_link"]))
        target_index = int(relocation_section["sh_info"])
        fixed_target = (
            elf.get_section(target_index)
            if 0 < target_index < len(sections)
            else None
        )
        for relocation in relocation_section.iter_relocations():
            raw_offset = int(relocation["r_offset"])
            if elf.header["e_type"] == "ET_REL":
                if fixed_target is None:
                    continue
                address = int(fixed_target["sh_addr"]) + raw_offset
                target = (
                    target_index,
                    int(fixed_target["sh_addr"]),
                    fixed_target,
                )
            else:
                address = raw_offset
                containing = next(
                    (item for item in allocated if item[1] <= address < item[2]),
                    None,
                )
                if containing is None:
                    continue
                target = (containing[0], containing[1], containing[3])

            symbol: str | None = None
            symbol_value: int | None = None
            symbol_type: str | None = None
            symbol_index = int(relocation["r_info_sym"])
            if symbol_index and isinstance(linked_symbols, symbol_table_type):
                linked_symbol = linked_symbols.get_symbol(symbol_index)
                candidate = linked_symbol.name
                symbol = candidate or None
                raw_value = int(linked_symbol["st_value"])
                symbol_section = linked_symbol["st_shndx"]
                symbol_value = raw_value
                if elf.header["e_type"] == "ET_REL" and isinstance(
                    symbol_section, int
                ):
                    symbol_value += int(
                        elf.get_section(symbol_section)["sh_addr"]
                    )
                symbol_type = str(linked_symbol["st_info"]["type"])

            addend: int | None
            if relocation.is_RELA():
                addend = int(relocation["r_addend"])
            else:
                section_offset = address - target[1]
                target_data = target[2].data()
                addend = (
                    int.from_bytes(
                        target_data[section_offset : section_offset + 4],
                        "little",
                        signed=False,
                    )
                    if 0 <= section_offset <= len(target_data) - 4
                    else None
                )

            type_number = int(relocation["r_info_type"])
            result[address] = _RelocationEvidence(
                address=address,
                type_number=type_number,
                type_name=_ARM_RELOCATION_NAMES.get(
                    type_number, f"R_ARM_{type_number}"
                ),
                symbol=symbol,
                symbol_value=symbol_value,
                symbol_type=symbol_type,
                addend=addend,
                target_section_index=target[0],
                target_section=target[2].name,
                target_section_offset=address - target[1],
            )
    return result


def _collect_relocated_code_pointer_seeds(
    elf: Any,
    relocations: dict[int, _RelocationEvidence],
    mappings: dict[int, list[_Mapping]],
) -> list[_Seed]:
    """Recover exact internal code entries named by relocated pointer slots.

    A pointer to what the library itself marks as data (``$d``) names a table
    kept beside the code, not a function.
    """

    executable = _executable_sections(elf)
    seeds: set[tuple[int, int, bool, str]] = set()
    for relocation in relocations.values():
        if relocation.target_section.startswith(".rel"):
            continue
        raw_target: int | None = None
        if relocation.type_name == "R_ARM_RELATIVE":
            raw_target = relocation.addend
        elif relocation.type_name in {"R_ARM_ABS32", "R_ARM_TARGET1"}:
            if relocation.symbol_value is not None and relocation.symbol_type in {
                "STT_FUNC",
                "STT_NOTYPE",
            }:
                raw_target = relocation.symbol_value + (relocation.addend or 0)
        elif relocation.type_name in {"R_ARM_GLOB_DAT", "R_ARM_JUMP_SLOT"}:
            if relocation.symbol_value and relocation.symbol_type == "STT_FUNC":
                raw_target = relocation.symbol_value
        if raw_target is None or raw_target == 0:
            continue
        address = raw_target & ~1
        containing = _section_containing(executable, address)
        if containing is None or "plt" in containing[3].lower():
            continue
        if relocation.target_section in {
            ".preinit_array",
            ".init_array",
            ".fini_array",
        }:
            source = f"initializer_relocation:{relocation.target_section}"
        else:
            if _mapping_kind_at(mappings.get(containing[0], ()), address) == "d":
                continue
            source = f"relocated_code_pointer:{relocation.target_section}"
        seeds.add((containing[0], address, bool(raw_target & 1), source))
    return [
        _Seed(
            section_index=section_index,
            address=address,
            thumb=thumb,
            source=source,
        )
        for section_index, address, thumb, source in sorted(seeds)
    ]


def _allocated_nonexecutable_ranges(elf: Any) -> list[tuple[int, int]]:
    return sorted(
        (
            int(section["sh_addr"]),
            int(section["sh_addr"])+int(section["sh_size"]),
        )
        for section in elf.iter_sections()
        if int(section["sh_flags"]) & 0x2
        and not int(section["sh_flags"]) & 0x4
        and int(section["sh_size"])
    )


def _hidden_name(section: str, section_offset: int) -> str:
    digest = hashlib.sha256(
        f"{section}:{section_offset}".encode("utf-8")
    ).hexdigest()[:12]
    return f"hidden_{digest}"


def _base_symbol_name(name: str) -> str:
    return name.split("@", 1)[0]

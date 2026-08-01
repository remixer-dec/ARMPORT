"""Strict ARM ELF extraction and canonicalization."""

from __future__ import annotations

import hashlib
import struct
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .errors import DependencyError, InputError
from .io import sha256_file
from .models import FunctionPacket

_KNOWN_NORETURN_CALLS = {
    "__assert2",
    "__stack_chk_fail",
    "_exit",
    "abort",
    "exit",
}


@dataclass(slots=True)
class _Symbol:
    name: str
    section_index: int
    address: int
    size: int
    thumb: bool | None
    exported: bool
    identity_source: str = "symbol"
    boundary_source: str = "sized_symbol"
    seed_sources: tuple[str, ...] = ("symbol",)
    unwind: dict[str, Any] | None = None


@dataclass(slots=True)
class _Mapping:
    address: int
    kind: str


@dataclass(slots=True)
class _Entry:
    address: int
    size: int
    kind: str
    mode: str | None = None
    instruction: Any | None = None
    data: bytes | None = None
    target_label: str | None = None
    relocation: str | None = None
    literal_label: str | None = None
    data_relocations: dict[int, str] | None = None
    evidence: str | None = None


@dataclass(slots=True)
class _Seed:
    section_index: int
    address: int
    thumb: bool | None
    source: str
    unwind: dict[str, Any] | None = None


@dataclass(slots=True, frozen=True)
class _DiscoveredTarget:
    section_index: int
    address: int
    thumb: bool
    source: str


@dataclass(slots=True)
class _DecodedFunction:
    entries: list[_Entry]
    targets: set[_DiscoveredTarget]
    evidence: dict[str, Any]
    error: str | None


def scan_elf(path: Path) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Extract every strictly bounded function from an ELF32 ARM file."""

    capstone, arm_const, elf_types = _load_dependencies()
    ELFFile, SymbolTableSection, RelocationSection = elf_types

    if not path.is_file():
        raise InputError(f"input ELF does not exist: {path}")

    module_hash = sha256_file(path)
    module_id = f"{path.name}:{module_hash[:12]}"
    functions: list[dict[str, Any]] = []
    rejected: list[dict[str, Any]] = []

    with path.open("rb") as handle:
        elf = ELFFile(handle)
        if elf.elfclass != 32 or elf.header["e_machine"] != "EM_ARM":
            raise InputError(f"{path} is not a 32-bit ARM ELF")
        if not elf.little_endian:
            raise InputError("big-endian ARM ELF files are not supported in the MVP")

        symbols, zero_sized, mappings, address_names = _collect_symbols(
            elf, SymbolTableSection
        )
        relocations = _collect_relocations(
            elf, RelocationSection, SymbolTableSection
        )
        known_control_names = dict(address_names)
        known_control_names.update(
            _collect_plt_symbols(elf, RelocationSection, SymbolTableSection)
        )
        exidx_seeds, exidx_issues = _collect_exidx_seeds(
            elf, RelocationSection, SymbolTableSection, mappings
        )
        for issue in exidx_issues:
            rejected.append(
                _rejection(module_id, None, "unsupported_decode", issue)
            )

        candidates, candidate_issues = _initial_candidates(
            elf=elf,
            symbols=symbols,
            zero_sized=zero_sized,
            exidx_seeds=exidx_seeds,
            mappings=mappings,
        )
        for symbol, reason in candidate_issues:
            rejected.append(
                _rejection(
                    module_id,
                    symbol,
                    "unsupported_decode",
                    reason,
                )
            )

        capstone_sections = _executable_sections(elf)
        for _round in range(32):
            ranged = _assign_candidate_ranges(elf, candidates)
            discovered: set[_DiscoveredTarget] = set()
            for symbol in ranged:
                decoded = _decode_reachable(
                    elf=elf,
                    symbol=symbol,
                    mappings=mappings.get(symbol.section_index, []),
                    relocations=relocations.get(symbol.section_index, {}),
                    capstone=capstone,
                    arm_const=arm_const,
                    executable_sections=capstone_sections,
                    symbol_by_address=known_control_names,
                )
                discovered.update(decoded.targets)
            added, issues = _merge_discovered_targets(
                elf=elf,
                candidates=candidates,
                targets=discovered,
            )
            for symbol, reason in issues:
                rejected.append(
                    _rejection(
                        module_id,
                        symbol,
                        "unsupported_decode",
                        reason,
                    )
                )
            if not added:
                break
        else:
            rejected.append(
                _rejection(
                    module_id,
                    None,
                    "unsupported_decode",
                    "direct-call discovery did not converge",
                )
            )

        ranged = _assign_candidate_ranges(elf, candidates)
        if not ranged:
            rejected.append(
                _rejection(
                    module_id,
                    None,
                    "unsupported_decode",
                    "no exact function entry points were found",
                )
            )
            return functions, _deduplicate_rejections(rejected)

        symbol_by_address = dict(known_control_names)
        symbol_by_address.update(
            {item.address: item.name for item in ranged}
        )
        duplicate_symbol_names = {
            name
            for name, count in Counter(item.name for item in ranged).items()
            if count > 1
        }

        for symbol in ranged:
            try:
                packet = _extract_function(
                    elf=elf,
                    module_id=module_id,
                    symbol=symbol,
                    mappings=mappings.get(symbol.section_index, []),
                    relocations=relocations.get(symbol.section_index, {}),
                    symbol_by_address=symbol_by_address,
                    capstone=capstone,
                    arm_const=arm_const,
                    duplicate_symbol_names=duplicate_symbol_names,
                )
            except _DecodeRejected as error:
                rejected.append(
                    _rejection(
                        module_id,
                        symbol.name,
                        "unsupported_decode",
                        str(error),
                    )
                )
                continue
            functions.append(packet.to_dict())

    return functions, _deduplicate_rejections(rejected)


class _DecodeRejected(Exception):
    pass


def _load_dependencies() -> tuple[Any, Any, tuple[Any, Any, Any]]:
    try:
        import capstone
        from capstone import arm_const
        from elftools.elf.elffile import ELFFile
        from elftools.elf.relocation import RelocationSection
        from elftools.elf.sections import SymbolTableSection
    except ImportError as error:
        raise DependencyError(
            "scan requires capstone and pyelftools; install the armport package"
        ) from error
    return capstone, arm_const, (ELFFile, SymbolTableSection, RelocationSection)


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
                and raw["st_other"]["visibility"] in {"STV_DEFAULT", "STV_PROTECTED"}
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
        collected.values(), key=lambda item: (item.section_index, item.address, item.name)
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
                    source="arm_exidx",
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


def _initial_candidates(
    *,
    elf: Any,
    symbols: list[_Symbol],
    zero_sized: list[_Symbol],
    exidx_seeds: list[_Seed],
    mappings: dict[int, list[_Mapping]],
) -> tuple[dict[tuple[int, int], _Symbol], list[tuple[str | None, str]]]:
    candidates = {
        (item.section_index, item.address): item
        for item in symbols
    }
    issues: list[tuple[str | None, str]] = []
    sized_ranges = [
        (
            item.section_index,
            item.address,
            item.address + item.size,
            item.name,
        )
        for item in symbols
    ]

    for item in zero_sized:
        conflict = _containing_sized_range(
            sized_ranges, item.section_index, item.address
        )
        if conflict and item.address != conflict[0]:
            issues.append(
                (
                    item.name,
                    f"zero-sized function entry overlaps sized function {conflict[1]}",
                )
            )
            continue
        item.identity_source = "symbol"
        item.boundary_source = "next_entry_point"
        item.seed_sources = ("zero_sized_symbol",)
        _merge_candidate(candidates, item, issues)

    for seed in exidx_seeds:
        conflict = _containing_sized_range(
            sized_ranges, seed.section_index, seed.address
        )
        if conflict and seed.address != conflict[0]:
            issues.append(
                (
                    None,
                    f".ARM.exidx entry overlaps sized function {conflict[1]}",
                )
            )
            continue
        key = (seed.section_index, seed.address)
        current = candidates.get(key)
        if current:
            if (
                current.thumb is not None
                and seed.thumb is not None
                and current.thumb != seed.thumb
            ):
                issues.append(
                    (current.name, "function entry has conflicting ARM/Thumb state")
                )
                continue
            if current.thumb is None:
                current.thumb = seed.thumb
            current.seed_sources = tuple(
                sorted(set(current.seed_sources) | {seed.source})
            )
            current.unwind = seed.unwind
            continue
        section = elf.get_section(seed.section_index)
        offset = seed.address - int(section["sh_addr"])
        candidate = _Symbol(
            name=_hidden_name(section.name, offset),
            section_index=seed.section_index,
            address=seed.address,
            size=0,
            thumb=seed.thumb,
            exported=False,
            identity_source="hidden",
            boundary_source="next_entry_point",
            seed_sources=(seed.source,),
            unwind=seed.unwind,
        )
        _merge_candidate(candidates, candidate, issues)

    for candidate in candidates.values():
        mapping_kind = _mapping_kind_at(
            mappings.get(candidate.section_index, []), candidate.address
        )
        if mapping_kind not in {"a", "t"}:
            continue
        mapping_thumb = mapping_kind == "t"
        if candidate.thumb is not None and candidate.thumb != mapping_thumb:
            issues.append(
                (candidate.name, "symbol state conflicts with an ARM mapping symbol")
            )
        else:
            candidate.thumb = mapping_thumb
    return candidates, issues


def _containing_sized_range(
    ranges: list[tuple[int, int, int, str]],
    section_index: int,
    address: int,
) -> tuple[int, str] | None:
    for candidate_section, start, end, name in ranges:
        if candidate_section == section_index and start <= address < end:
            return start, name
    return None


def _merge_candidate(
    candidates: dict[tuple[int, int], _Symbol],
    candidate: _Symbol,
    issues: list[tuple[str | None, str]],
) -> None:
    key = (candidate.section_index, candidate.address)
    current = candidates.get(key)
    if current is None:
        candidates[key] = candidate
        return
    if (
        current.thumb is not None
        and candidate.thumb is not None
        and current.thumb != candidate.thumb
    ):
        issues.append((current.name, "function entry has conflicting ARM/Thumb state"))
        return
    if current.thumb is None:
        current.thumb = candidate.thumb
    current.seed_sources = tuple(
        sorted(set(current.seed_sources) | set(candidate.seed_sources))
    )
    current.unwind = current.unwind or candidate.unwind


def _assign_candidate_ranges(
    elf: Any,
    candidates: dict[tuple[int, int], _Symbol],
) -> list[_Symbol]:
    by_section: dict[int, list[_Symbol]] = {}
    for candidate in candidates.values():
        by_section.setdefault(candidate.section_index, []).append(candidate)
    result: list[_Symbol] = []
    for section_index, items in by_section.items():
        items.sort(key=lambda item: (item.address, item.name))
        section = elf.get_section(section_index)
        section_end = int(section["sh_addr"]) + int(section["sh_size"])
        for ordinal, item in enumerate(items):
            if item.size:
                result.append(item)
                continue
            end = (
                items[ordinal + 1].address
                if ordinal + 1 < len(items)
                else section_end
            )
            if end <= item.address:
                continue
            result.append(
                _Symbol(
                    name=item.name,
                    section_index=item.section_index,
                    address=item.address,
                    size=end - item.address,
                    thumb=item.thumb,
                    exported=item.exported,
                    identity_source=item.identity_source,
                    boundary_source="next_entry_point",
                    seed_sources=item.seed_sources,
                    unwind=item.unwind,
                )
            )
    return sorted(
        result, key=lambda item: (item.section_index, item.address, item.name)
    )


def _executable_sections(elf: Any) -> list[tuple[int, int, int, str]]:
    result: list[tuple[int, int, int, str]] = []
    for index, section in enumerate(elf.iter_sections()):
        flags = int(section["sh_flags"])
        if not flags & 0x4 or not int(section["sh_size"]):
            continue
        start = int(section["sh_addr"])
        result.append((index, start, start + int(section["sh_size"]), section.name))
    return result


def _merge_discovered_targets(
    *,
    elf: Any,
    candidates: dict[tuple[int, int], _Symbol],
    targets: set[_DiscoveredTarget],
) -> tuple[bool, list[tuple[str | None, str]]]:
    added = False
    issues: list[tuple[str | None, str]] = []
    sized_ranges = [
        (
            item.section_index,
            item.address,
            item.address + item.size,
            item.name,
        )
        for item in candidates.values()
        if item.boundary_source == "sized_symbol" and item.size
    ]
    for target in sorted(
        targets, key=lambda item: (item.section_index, item.address, item.source)
    ):
        conflict = _containing_sized_range(
            sized_ranges, target.section_index, target.address
        )
        if conflict:
            continue
        key = (target.section_index, target.address)
        current = candidates.get(key)
        if current:
            if current.thumb is not None and current.thumb != target.thumb:
                issues.append(
                    (current.name, "direct call conflicts with entry-point ISA state")
                )
            else:
                sources = tuple(
                    sorted(set(current.seed_sources) | {target.source})
                )
                if current.thumb is None:
                    current.thumb = target.thumb
                    added = True
                current.seed_sources = sources
            continue
        section = elf.get_section(target.section_index)
        offset = target.address - int(section["sh_addr"])
        candidates[key] = _Symbol(
            name=_hidden_name(section.name, offset),
            section_index=target.section_index,
            address=target.address,
            size=0,
            thumb=target.thumb,
            exported=False,
            identity_source="hidden",
            boundary_source="next_entry_point",
            seed_sources=(target.source,),
        )
        added = True
    return added, issues


def _hidden_name(section: str, section_offset: int) -> str:
    digest = hashlib.sha256(
        f"{section}:{section_offset}".encode("utf-8")
    ).hexdigest()[:12]
    return f"hidden_{digest}"


def _function_identity(
    symbol: str,
    section_index: int,
    section_offset: int,
    duplicate_symbol_names: set[str],
) -> str:
    if symbol not in duplicate_symbol_names:
        return symbol
    return f"{symbol}#section_{section_index}_{section_offset:x}"


def _base_symbol_name(name: str) -> str:
    return name.split("@", 1)[0]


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


def _collect_plt_symbols(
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


def _extract_function(
    *,
    elf: Any,
    module_id: str,
    symbol: _Symbol,
    mappings: list[_Mapping],
    relocations: dict[int, str],
    symbol_by_address: dict[int, str],
    capstone: Any,
    arm_const: Any,
    duplicate_symbol_names: set[str],
) -> FunctionPacket:
    section = elf.get_section(symbol.section_index)
    section_start = int(section["sh_addr"])
    start_offset = symbol.address - section_start
    if start_offset < 0 or start_offset + symbol.size > int(section["sh_size"]):
        raise _DecodeRejected("symbol range is outside its section")
    body = section.data()[start_offset : start_offset + symbol.size]
    if not body:
        raise _DecodeRejected("empty function body")

    decoded = _decode_reachable(
        elf=elf,
        symbol=symbol,
        mappings=mappings,
        relocations=relocations,
        capstone=capstone,
        arm_const=arm_const,
        executable_sections=_executable_sections(elf),
        symbol_by_address=symbol_by_address,
    )
    if decoded.error:
        raise _DecodeRejected(decoded.error)
    entries = decoded.entries

    instruction_addresses = {
        entry.address for entry in entries if entry.kind == "instruction"
    }
    data_addresses = _covered_data_addresses(entries)
    local_labels: set[int] = set()
    calls: set[str] = set()
    globals_seen: set[str] = set()
    for entry in entries:
        globals_seen.update((entry.data_relocations or {}).values())
    instruction_records: list[dict[str, Any]] = []
    memory_accesses: list[dict[str, Any]] = []
    branch_fallthroughs: set[int] = set()
    has_switch = False
    has_indirect = False
    has_simd = False

    for entry in entries:
        if entry.kind != "instruction":
            continue
        instruction = entry.instruction
        relocation = _relocation_for_instruction(
            relocations, entry.address, entry.size
        )
        if relocation:
            entry.relocation = relocation

        direct_target = _direct_control_target(instruction, capstone, arm_const)
        is_call = instruction.group(capstone.CS_GRP_CALL)
        is_jump = instruction.group(capstone.CS_GRP_JUMP)
        if is_call or is_jump:
            if relocation:
                entry.target_label = relocation
                if is_call or _is_unconditional_branch(instruction.mnemonic):
                    calls.add(relocation)
            elif direct_target is None:
                if not _is_return_instruction(instruction):
                    has_indirect = True
            else:
                direct_target &= ~1
                if direct_target in data_addresses:
                    raise _DecodeRejected("direct control flow targets embedded data")
                if symbol.address <= direct_target < symbol.address + symbol.size:
                    if direct_target not in instruction_addresses:
                        raise _DecodeRejected(
                            "direct branch target is not an instruction boundary"
                        )
                    local_labels.add(direct_target)
                    entry.target_label = _local_label(direct_target - symbol.address)
                else:
                    target_name = relocation or symbol_by_address.get(direct_target)
                    if not target_name:
                        target_name = _anonymous_target(
                            section.name, direct_target - section_start
                        )
                    entry.target_label = target_name
                    if is_call or _is_unconditional_branch(instruction.mnemonic):
                        calls.add(target_name)
            if is_jump and _is_conditional_branch(instruction.mnemonic):
                branch_fallthroughs.add(entry.address + entry.size)

        mnemonic = instruction.mnemonic.lower()
        if mnemonic in {"tbb", "tbh"}:
            has_switch = True
            has_indirect = True
        if _writes_pc_indirectly(instruction, arm_const):
            has_indirect = True

        record, accesses, simd = _instruction_details(
            instruction=instruction,
            function_start=symbol.address,
            relocation=relocation,
            direct_label=entry.target_label,
            arm_const=arm_const,
        )
        instruction_records.append(record)
        memory_accesses.extend(accesses)
        has_simd = has_simd or simd

        if relocation and not (is_call or is_jump):
            globals_seen.add(relocation)
        literal_address = _pc_literal_address(instruction, entry.mode, arm_const)
        if literal_address is not None:
            literal_address &= ~3
            if literal_address in data_addresses:
                entry.literal_label = _data_label(literal_address - symbol.address)
                globals_seen.add(entry.literal_label)

    blocks = 1 + len(local_labels | branch_fallthroughs)
    source_isa = _source_isa(entries)
    canonical = _render_canonical(
        symbol=symbol,
        entries=entries,
        local_labels=local_labels,
        function_start=symbol.address,
    )
    embedded_data = [
        {
            "offset": entry.address - symbol.address,
            "size": entry.size,
            "bytes": (entry.data or b"").hex(),
            "relocations": {
                str(address - symbol.address): name
                for address, name in sorted((entry.data_relocations or {}).items())
            },
        }
        for entry in entries
        if entry.kind == "data"
    ]

    identity = _function_identity(
        symbol.name,
        symbol.section_index,
        start_offset,
        duplicate_symbol_names,
    )
    function_id = f"{module_id}:{identity}"
    return FunctionPacket(
        function_id=function_id,
        module_id=module_id,
        source_isa=source_isa,
        symbol=symbol.name,
        exported=symbol.exported,
        assembly=canonical,
        calls=sorted(calls),
        global_references=sorted(globals_seen),
        basic_blocks=max(blocks, 1),
        has_simd=has_simd,
        has_switch=has_switch,
        has_indirect_control_flow=has_indirect,
        has_variadic_call=False,
        decode_confidence=1.0,
        section=section.name,
        code_size=symbol.size,
        instructions=instruction_records,
        memory_accesses=memory_accesses,
        embedded_data=embedded_data,
        extraction_evidence=decoded.evidence,
    )


def _decode_reachable(
    *,
    elf: Any,
    symbol: _Symbol,
    mappings: list[_Mapping],
    relocations: dict[int, str],
    capstone: Any,
    arm_const: Any,
    executable_sections: list[tuple[int, int, int, str]],
    symbol_by_address: dict[int, str],
) -> _DecodedFunction:
    section = elf.get_section(symbol.section_index)
    section_start = int(section["sh_addr"])
    section_offset = symbol.address - section_start
    body = section.data()[section_offset : section_offset + symbol.size]
    end = symbol.address + symbol.size
    targets: set[_DiscoveredTarget] = set()
    entries: list[_Entry] = []
    roles: list[str | None] = [None] * len(body)
    role_evidence: list[str | None] = [None] * len(body)
    instruction_starts: dict[int, str] = {}
    control_targets: set[int] = set()
    it_followers: set[int] = set()
    error: str | None = None

    def fail(message: str) -> None:
        nonlocal error
        if error is None:
            error = message

    def claim(
        address: int, size: int, role: str, evidence: str
    ) -> bool:
        relative = address - symbol.address
        if relative < 0 or relative + size > len(body):
            fail(f"{role} ownership falls outside the candidate range")
            return False
        for index in range(relative, relative + size):
            if roles[index] is not None and roles[index] != role:
                fail("the same bytes have overlapping code and data interpretations")
                return False
        for index in range(relative, relative + size):
            roles[index] = role
            if role_evidence[index] is None:
                role_evidence[index] = evidence
        return True

    if symbol.thumb is None:
        fail("ARM/Thumb state cannot be established for this entry point")
    mode = "thumb" if symbol.thumb else "arm"
    if error is None:
        spans = _mapping_spans(
            start=symbol.address,
            end=end,
            mappings=mappings,
            fallback="t" if symbol.thumb else "a",
        )
        for span_start, span_end, kind in spans:
            if kind != "d":
                continue
            if not claim(
                span_start,
                span_end - span_start,
                "data",
                "mapping_symbol",
            ):
                break

    worklist: list[tuple[int, str, str]] = [
        (symbol.address, mode, "function_entry")
    ]
    while worklist and error is None:
        path_start, path_mode, path_source = worklist.pop()
        if not (symbol.address <= path_start < end):
            fail("local control-flow target is outside the candidate range")
            break
        relative_start = path_start - symbol.address
        existing = roles[relative_start]
        if existing == "data":
            fail(
                "control flow enters embedded data at offset "
                f"{relative_start}"
            )
            break
        if existing == "code":
            if instruction_starts.get(path_start) != path_mode:
                fail("control flow enters the middle of an instruction")
            continue

        expected_mapping = _mapping_kind_at(mappings, path_start)
        if expected_mapping in {"a", "t"}:
            expected_mode = "thumb" if expected_mapping == "t" else "arm"
            if expected_mode != path_mode:
                fail("control-flow state conflicts with an ARM mapping symbol")
                break

        cs_mode = (
            capstone.CS_MODE_THUMB
            if path_mode == "thumb"
            else capstone.CS_MODE_ARM
        ) | capstone.CS_MODE_LITTLE_ENDIAN
        decoder = capstone.Cs(capstone.CS_ARCH_ARM, cs_mode)
        decoder.detail = True
        cursor = path_start
        pending_it = 0
        decoded_any = False
        stopped = False
        for instruction in decoder.disasm(
            body[relative_start:], path_start
        ):
            address = int(instruction.address)
            size = int(instruction.size)
            if address != cursor or size <= 0 or address + size > end:
                break
            relative = address - symbol.address
            occupied = roles[relative : relative + size]
            if any(item == "data" for item in occupied):
                fail(
                    "reachable control flow enters embedded data at offset "
                    f"{relative}"
                )
                break
            if any(item == "code" for item in occupied):
                if instruction_starts.get(address) != path_mode:
                    fail("control flow enters the middle of an instruction")
                stopped = True
                break
            mapping_kind = _mapping_kind_at(mappings, address)
            if mapping_kind in {"a", "t"}:
                mapped_mode = "thumb" if mapping_kind == "t" else "arm"
                if mapped_mode != path_mode:
                    fail("reachable code crosses an unexplained ISA-state boundary")
                    break
            if not claim(address, size, "code", "reachable_control_flow"):
                break
            decoded_any = True
            instruction_starts[address] = path_mode
            entries.append(
                _Entry(
                    address=address,
                    size=size,
                    kind="instruction",
                    mode=path_mode,
                    instruction=instruction,
                    evidence=path_source,
                )
            )

            mnemonic = instruction.mnemonic.lower()
            if pending_it:
                it_followers.add(address)
                pending_it -= 1
            if _is_it_instruction(mnemonic):
                if pending_it:
                    fail("nested Thumb IT sequences are invalid")
                    break
                pending_it = len(mnemonic.replace(".w", "")) - 1

            literal_address = _pc_literal_address(
                instruction, path_mode, arm_const
            )
            if literal_address is not None:
                literal_width = _memory_width(instruction)
                if symbol.address <= literal_address < end:
                    if literal_address + literal_width > end:
                        fail("PC-relative literal crosses the function boundary")
                        break
                    literal_relative = literal_address - symbol.address
                    existing_literal = roles[
                        literal_relative : literal_relative + literal_width
                    ]
                    if any(item == "code" for item in existing_literal):
                        fail("PC-relative literal overlaps reachable code")
                        break
                    if not claim(
                        literal_address,
                        literal_width,
                        "data",
                        "pc_relative_literal",
                    ):
                        break

            is_call = instruction.group(capstone.CS_GRP_CALL)
            is_jump = instruction.group(capstone.CS_GRP_JUMP)
            relocation = _relocation_for_instruction(
                relocations, address, size
            )
            direct_target = _direct_control_target(
                instruction, capstone, arm_const
            )
            normalized_target = (
                (direct_target & ~1)
                if direct_target is not None and relocation is None
                else None
            )
            target_mode = (
                _control_target_mode(path_mode, mnemonic, direct_target)
                if direct_target is not None
                else None
            )
            if normalized_target is not None and (
                is_call or is_jump
            ):
                if symbol.address <= normalized_target < end:
                    control_targets.add(normalized_target)
                    worklist.append(
                        (
                            normalized_target,
                            target_mode or path_mode,
                            "direct_control_flow",
                        )
                    )
                elif is_call:
                    target_section = _section_containing(
                        executable_sections, normalized_target
                    )
                    if (
                        target_section is not None
                        and "plt" not in target_section[3].lower()
                    ):
                        targets.add(
                            _DiscoveredTarget(
                                section_index=target_section[0],
                                address=normalized_target,
                                thumb=(target_mode == "thumb"),
                                source="direct_call",
                            )
                        )

            if mnemonic in {"tbb", "tbh"}:
                fail("unresolved jump table is not supported")
                break
            if _is_return_instruction(instruction):
                if _instruction_is_conditional(instruction, arm_const):
                    cursor = address + size
                    continue
                if pending_it:
                    fail("return terminates inside a Thumb IT sequence")
                    break
                stopped = True
                break
            if is_call:
                target_name = relocation or (
                    symbol_by_address.get(normalized_target)
                    if normalized_target is not None
                    else None
                )
                if target_name and _base_symbol_name(
                    target_name
                ) in _KNOWN_NORETURN_CALLS:
                    if not _instruction_is_conditional(
                        instruction, arm_const
                    ):
                        if pending_it:
                            fail(
                                "noreturn call terminates inside a Thumb IT sequence"
                            )
                            break
                        stopped = True
                        break
                cursor = address + size
                continue
            if is_jump or _writes_pc_indirectly(instruction, arm_const):
                if direct_target is None and relocation is None:
                    if _is_return_instruction(instruction):
                        if _instruction_is_conditional(instruction, arm_const):
                            cursor = address + size
                            continue
                        stopped = True
                        break
                    fail("unresolved indirect control flow is not supported")
                    break
                if _instruction_is_conditional(instruction, arm_const):
                    cursor = address + size
                    continue
                if pending_it:
                    fail("control flow terminates inside a Thumb IT sequence")
                    break
                stopped = True
                break

            cursor = address + size
            if cursor == end:
                break

        if error is not None:
            break
        if pending_it:
            fail("truncated Thumb IT sequence")
            break
        if not decoded_any:
            if path_source != "function_entry":
                fail("direct control-flow target does not decode to an instruction")
            continue
        if not stopped:
            if cursor >= end:
                fail("reachable control flow falls through the function boundary")
            else:
                fail(
                    "decoder stopped at reachable offset "
                    f"{cursor - symbol.address}"
                )

    if error is None and control_targets & it_followers:
        fail("direct control flow enters the middle of a Thumb IT sequence")

    if error is None:
        for gap_start, gap_end in _unowned_ranges(roles):
            raw = body[gap_start:gap_end]
            padding = _padding_evidence(raw, mode)
            if padding:
                claim(
                    symbol.address + gap_start,
                    gap_end - gap_start,
                    "padding",
                    padding,
                )
                entries.append(
                    _Entry(
                        address=symbol.address + gap_start,
                        size=gap_end - gap_start,
                        kind="padding",
                        mode=mode,
                        data=raw,
                        evidence=padding,
                    )
                )
            else:
                consumed = sum(item == "code" for item in roles)
                fail(
                    f"decoder consumed {consumed} of {len(body)} code bytes; "
                    f"unexplained range at offset {gap_start} has "
                    f"{gap_end - gap_start} bytes"
                )
                break

    if error is None and not instruction_starts:
        fail("function entry does not decode to an instruction")

    entries.extend(
        _data_entries_from_roles(
            symbol=symbol,
            body=body,
            roles=roles,
            evidence=role_evidence,
            relocations=relocations,
        )
    )
    entries.sort(key=lambda item: (item.address, item.kind))
    regions = _evidence_regions(roles, role_evidence)
    evidence = {
        "identity": {
            "kind": symbol.identity_source,
            "seed_sources": list(symbol.seed_sources),
        },
        "boundary": {
            "source": symbol.boundary_source,
            "section_index": symbol.section_index,
            "section_offset": section_offset,
            "size": symbol.size,
        },
        "entry_mode": mode if symbol.thumb is not None else "unknown",
        "unwind": symbol.unwind,
        "regions": regions,
        "coverage": {
            "range_size": len(body),
            "explained_size": sum(item is not None for item in roles),
            "complete": error is None and all(item is not None for item in roles),
        },
    }
    return _DecodedFunction(
        entries=entries,
        targets=targets,
        evidence=evidence,
        error=error,
    )


def _section_containing(
    sections: list[tuple[int, int, int, str]], address: int
) -> tuple[int, int, int, str] | None:
    for section in sections:
        if section[1] <= address < section[2]:
            return section
    return None


def _control_target_mode(
    current_mode: str, mnemonic: str, raw_target: int | None
) -> str:
    if raw_target is not None and raw_target & 1:
        return "thumb"
    base = mnemonic.lower().replace(".w", "")
    if base.startswith("blx"):
        return "arm" if current_mode == "thumb" else "thumb"
    return current_mode


def _instruction_is_conditional(instruction: Any, arm_const: Any) -> bool:
    condition = int(getattr(instruction, "cc", 0))
    invalid = int(getattr(arm_const, "ARM_CC_INVALID", 0))
    always = int(getattr(arm_const, "ARM_CC_AL", 15))
    if condition not in {invalid, always}:
        return True
    return _is_conditional_branch(instruction.mnemonic)


def _is_it_instruction(mnemonic: str) -> bool:
    base = mnemonic.lower().replace(".w", "")
    return (
        2 <= len(base) <= 5
        and base.startswith("it")
        and all(character in {"t", "e"} for character in base[1:])
    )


def _unowned_ranges(roles: list[str | None]) -> list[tuple[int, int]]:
    result: list[tuple[int, int]] = []
    cursor = 0
    while cursor < len(roles):
        if roles[cursor] is not None:
            cursor += 1
            continue
        start = cursor
        while cursor < len(roles) and roles[cursor] is None:
            cursor += 1
        result.append((start, cursor))
    return result


def _padding_evidence(raw: bytes, mode: str) -> str | None:
    if not raw:
        return None
    alignment = 2 if mode == "thumb" else 4
    if len(raw) % alignment:
        return None
    if all(value == 0xD4 for value in raw):
        return "llvm_lld_trap_fill"
    patterns = (
        (bytes.fromhex("00bf"),)
        if mode == "thumb"
        else (
            bytes.fromhex("00f020e3"),
            bytes.fromhex("0000a0e1"),
        )
    )
    for pattern in patterns:
        if len(raw) % len(pattern) == 0 and raw == pattern * (
            len(raw) // len(pattern)
        ):
            return "architectural_nop_padding"
    return None


def _data_entries_from_roles(
    *,
    symbol: _Symbol,
    body: bytes,
    roles: list[str | None],
    evidence: list[str | None],
    relocations: dict[int, str],
) -> list[_Entry]:
    result: list[_Entry] = []
    cursor = 0
    while cursor < len(roles):
        if roles[cursor] != "data":
            cursor += 1
            continue
        start = cursor
        source = evidence[cursor]
        while (
            cursor < len(roles)
            and roles[cursor] == "data"
            and evidence[cursor] == source
        ):
            cursor += 1
        address = symbol.address + start
        end = symbol.address + cursor
        result.append(
            _Entry(
                address=address,
                size=cursor - start,
                kind="data",
                data=body[start:cursor],
                data_relocations={
                    relocation_address: name
                    for relocation_address, name in relocations.items()
                    if address <= relocation_address < end
                },
                evidence=source,
            )
        )
    return result


def _evidence_regions(
    roles: list[str | None], evidence: list[str | None]
) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    cursor = 0
    while cursor < len(roles):
        start = cursor
        role = roles[cursor] or "unexplained"
        source = evidence[cursor]
        while (
            cursor < len(roles)
            and (roles[cursor] or "unexplained") == role
            and evidence[cursor] == source
        ):
            cursor += 1
        result.append(
            {
                "offset": start,
                "size": cursor - start,
                "kind": role,
                "evidence": source,
            }
        )
    return result


def _mapping_spans(
    *, start: int, end: int, mappings: list[_Mapping], fallback: str
) -> list[tuple[int, int, str]]:
    current = fallback
    for marker in mappings:
        if marker.address <= start:
            current = marker.kind
        else:
            break
    transitions = [item for item in mappings if start < item.address < end]
    result: list[tuple[int, int, str]] = []
    cursor = start
    for marker in transitions:
        if marker.address > cursor:
            result.append((cursor, marker.address, current))
        current = marker.kind
        cursor = marker.address
    if cursor < end:
        result.append((cursor, end, current))
    return result


def _require_complete_decode(decoded: list[Any], start: int, end: int) -> None:
    cursor = start
    for instruction in decoded:
        if int(instruction.address) != cursor or int(instruction.size) <= 0:
            raise _DecodeRejected("disassembly is not contiguous")
        cursor += int(instruction.size)
    if cursor != end:
        raise _DecodeRejected(
            f"decoder consumed {cursor - start} of {end - start} code bytes"
        )


def _covered_data_addresses(entries: list[_Entry]) -> set[int]:
    result: set[int] = set()
    for entry in entries:
        if entry.kind == "data":
            result.update(range(entry.address, entry.address + entry.size))
    return result


def _relocation_for_instruction(
    relocations: dict[int, str], address: int, size: int
) -> str | None:
    for offset in range(address, address + size):
        if offset in relocations:
            return relocations[offset]
    return None


def _direct_control_target(
    instruction: Any, capstone: Any, arm_const: Any
) -> int | None:
    if not (
        instruction.group(capstone.CS_GRP_CALL)
        or instruction.group(capstone.CS_GRP_JUMP)
    ):
        return None
    for operand in reversed(instruction.operands):
        if operand.type == arm_const.ARM_OP_IMM:
            return int(operand.imm)
    return None


def _instruction_details(
    *,
    instruction: Any,
    function_start: int,
    relocation: str | None,
    direct_label: str | None,
    arm_const: Any,
) -> tuple[dict[str, Any], list[dict[str, Any]], bool]:
    try:
        raw_reads, raw_writes = instruction.regs_access()
    except Exception:
        raw_reads, raw_writes = (), ()
    reads = [instruction.reg_name(item) for item in raw_reads]
    writes = [instruction.reg_name(item) for item in raw_writes]
    operands: list[dict[str, Any]] = []
    accesses: list[dict[str, Any]] = []
    simd = bool(
        instruction.group(getattr(arm_const, "ARM_GRP_NEON", -1))
        or instruction.group(getattr(arm_const, "ARM_GRP_CRYPTO", -1))
    )

    for operand_index, operand in enumerate(instruction.operands):
        if operand.type == arm_const.ARM_OP_REG:
            name = instruction.reg_name(operand.reg)
            register = {"type": "register", "name": name}
            shift_type = int(getattr(operand.shift, "type", 0))
            shift_value = int(getattr(operand.shift, "value", 0))
            if shift_type or shift_value:
                register["shift_type"] = shift_type
                register["shift_value"] = shift_value
            operands.append(register)
        elif operand.type == arm_const.ARM_OP_IMM:
            if direct_label and operand_index == len(instruction.operands) - 1:
                operands.append({"type": "target", "label": direct_label})
            else:
                operands.append({"type": "immediate", "value": int(operand.imm)})
        elif operand.type == arm_const.ARM_OP_MEM:
            base = instruction.reg_name(operand.mem.base) if operand.mem.base else None
            index = (
                instruction.reg_name(operand.mem.index) if operand.mem.index else None
            )
            shift_type = int(getattr(operand.shift, "type", 0))
            shift_value = int(getattr(operand.shift, "value", 0))
            memory = {
                "type": "memory",
                "base": base,
                "index": index,
                "displacement": int(operand.mem.disp),
                "scale": int(getattr(operand.mem, "scale", 1)),
                "shift_type": shift_type,
                "shift_value": shift_value,
            }
            operands.append(memory)
            accesses.append(
                {
                    "instruction_offset": int(instruction.address) - function_start,
                    "mnemonic": instruction.mnemonic.lower(),
                    "base": base,
                    "index": index,
                    "offset": int(operand.mem.disp),
                    "width": _memory_width(instruction),
                    "direction": (
                        "read"
                        if instruction.mnemonic.lower().startswith(("ldr", "ldm", "vldr"))
                        else "write"
                    ),
                    "writeback": bool(instruction.writeback),
                    "index_shift": shift_value if index else 0,
                }
            )
        elif operand.type == getattr(arm_const, "ARM_OP_FP", -1):
            operands.append({"type": "floating_point", "value": float(operand.fp)})
        else:
            operands.append({"type": "other", "value": str(operand)})

    record = {
        "offset": int(instruction.address) - function_start,
        "size": int(instruction.size),
        "mnemonic": instruction.mnemonic.lower(),
        "operands": operands,
        "registers_read": reads,
        "registers_written": writes,
        "writeback": bool(instruction.writeback),
    }
    if relocation:
        record["relocation"] = relocation
    return record, accesses, simd


def _pc_literal_address(
    instruction: Any, mode: str | None, arm_const: Any
) -> int | None:
    for operand in instruction.operands:
        if operand.type != arm_const.ARM_OP_MEM or not operand.mem.base:
            continue
        if instruction.reg_name(operand.mem.base) != "pc":
            continue
        pipeline_pc = (
            (int(instruction.address) + 4) & ~3
            if mode == "thumb"
            else int(instruction.address) + 8
        )
        return pipeline_pc + int(operand.mem.disp)
    return None


def _source_isa(entries: list[_Entry]) -> str:
    thumb_entries = [
        item for item in entries if item.kind == "instruction" and item.mode == "thumb"
    ]
    arm_entries = [
        item for item in entries if item.kind == "instruction" and item.mode == "arm"
    ]
    if thumb_entries and arm_entries:
        raise _DecodeRejected("mixed ARM/Thumb function bodies are not supported")
    if arm_entries:
        return "arm"
    return "thumb2" if any(item.size == 4 for item in thumb_entries) else "thumb1"


def _render_canonical(
    *,
    symbol: _Symbol,
    entries: list[_Entry],
    local_labels: set[int],
    function_start: int,
) -> str:
    lines = [".syntax unified", f"{symbol.name}:"]
    previous_mode: str | None = None
    for entry in entries:
        relative = entry.address - function_start
        if entry.address in local_labels:
            lines.append(f"{_local_label(relative)}:")
        if entry.kind == "data":
            lines.append(f"{_data_label(relative)}:")
            raw = entry.data or b""
            cursor = 0
            while cursor < len(raw):
                absolute = entry.address + cursor
                relocation = (entry.data_relocations or {}).get(absolute)
                if cursor % 4 == 0 and len(raw) - cursor >= 4:
                    value = (
                        relocation
                        if relocation
                        else f"0x{int.from_bytes(raw[cursor:cursor + 4], 'little'):08x}"
                    )
                    lines.append(f"    .word {value}")
                    cursor += 4
                else:
                    lines.append(f"    .byte 0x{raw[cursor]:02x}")
                    cursor += 1
            continue
        if entry.kind == "padding":
            lines.append(
                f"    @ {entry.evidence or 'padding'}: {entry.size} bytes omitted"
            )
            continue
        if entry.mode != previous_mode:
            lines.append(f"    .{entry.mode}")
            previous_mode = entry.mode
        instruction = entry.instruction
        operands = instruction.op_str
        if entry.target_label:
            operands = _replace_structured_target(
                operands, instruction, entry.target_label
            )
        comments: list[str] = []
        if entry.relocation and entry.relocation != entry.target_label:
            comments.append(f"relocation={entry.relocation}")
        if entry.literal_label:
            comments.append(f"literal={entry.literal_label}")
        line = f"    {instruction.mnemonic}"
        if operands:
            line += f" {operands}"
        if comments:
            line += "  @ " + ", ".join(comments)
        lines.append(line)
    return "\n".join(lines) + "\n"


def _replace_structured_target(operands: str, instruction: Any, label: str) -> str:
    immediate: int | None = None
    for operand in reversed(instruction.operands):
        if hasattr(operand, "imm"):
            try:
                immediate = int(operand.imm)
            except (TypeError, ValueError):
                pass
            if immediate is not None:
                break
    if immediate is None:
        return operands
    candidates = [
        f"#0x{immediate:x}",
        f"0x{immediate:x}",
        f"#{immediate}",
        str(immediate),
    ]
    if immediate < 0:
        candidates.insert(0, f"#-0x{-immediate:x}")
    for candidate in candidates:
        if candidate in operands:
            return operands.replace(candidate, label, 1)
    # Branch instructions place the target last. Preserving earlier operands
    # keeps CBZ-style forms canonical even if Capstone changes number formatting.
    prefix, separator, _ = operands.rpartition(",")
    return f"{prefix}{separator} {label}".strip() if separator else label


def _is_return_instruction(instruction: Any) -> bool:
    mnemonic = instruction.mnemonic.lower().replace(".w", "")
    operands = instruction.op_str.lower().replace(" ", "")
    return (
        (mnemonic.startswith("bx") and operands == "lr")
        or (mnemonic.startswith("mov") and operands.startswith("pc,lr"))
        or (mnemonic.startswith("pop") and "pc" in operands)
        or (
            mnemonic.startswith("ldm")
            and operands.startswith(("sp,", "sp!,"))
            and "pc" in operands
        )
    )


def _writes_pc_indirectly(instruction: Any, arm_const: Any) -> bool:
    mnemonic = instruction.mnemonic.lower()
    if _is_return_instruction(instruction):
        return False
    if mnemonic in {"tbb", "tbh"}:
        return True
    try:
        _, written = instruction.regs_access()
        if getattr(arm_const, "ARM_REG_PC", -1) in written:
            return mnemonic not in {"b", "bl", "blx"}
    except Exception:
        pass
    if not instruction.operands:
        return False
    first = instruction.operands[0]
    return (
        first.type == arm_const.ARM_OP_REG
        and instruction.reg_name(first.reg) == "pc"
        and mnemonic not in {"b", "bl", "blx"}
    )


def _is_unconditional_branch(mnemonic: str) -> bool:
    return mnemonic.lower().replace(".w", "") in {"b", "bal"}


def _is_conditional_branch(mnemonic: str) -> bool:
    lowered = mnemonic.lower().replace(".w", "")
    if lowered in {"cbz", "cbnz"}:
        return True
    return lowered.startswith("b") and lowered not in {"b", "bal", "bl", "blx", "bx"}


def _memory_width(instruction: Any) -> int:
    lowered = instruction.mnemonic.lower()
    if lowered.startswith(("ldrb", "strb")):
        return 1
    if lowered.startswith(("ldrh", "strh")):
        return 2
    if lowered.startswith(("ldrd", "strd")):
        return 8
    if lowered.startswith(("vldr", "vstr")) and instruction.operands:
        first = instruction.operands[0]
        try:
            name = instruction.reg_name(first.reg)
        except (AttributeError, TypeError):
            name = ""
        if name.startswith("s"):
            return 4
        if name.startswith("q"):
            return 16
        return 8
    return 4


def _local_label(offset: int) -> str:
    return f".Lsrc_{offset:04x}"


def _data_label(offset: int) -> str:
    return f".Ldata_{offset:04x}"


def _anonymous_target(section: str, relative: int) -> str:
    if relative >= 0:
        cleaned = section.strip(".").replace(".", "_") or "section"
        return f"sub_{cleaned}_{relative:x}"
    digest = hashlib.sha256(f"{section}:{relative}".encode()).hexdigest()[:10]
    return f"external_{digest}"


def _rejection(
    module_id: str, symbol: str | None, status: str, reason: str
) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "module_id": module_id,
        "function_id": f"{module_id}:{symbol}" if symbol else None,
        "symbol": symbol,
        "status": status,
        "reason": reason,
    }


def _deduplicate_rejections(
    rejected: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    seen: set[tuple[Any, ...]] = set()
    result: list[dict[str, Any]] = []
    for item in rejected:
        key = (
            item.get("function_id"),
            item.get("symbol"),
            item.get("status"),
            item.get("reason"),
        )
        if key in seen:
            continue
        seen.add(key)
        result.append(item)
    return result

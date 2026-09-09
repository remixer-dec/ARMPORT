"""Strict ARM ELF extraction and canonicalization."""

from __future__ import annotations

import hashlib
from collections import Counter
from dataclasses import replace
from pathlib import Path
from typing import Any, Callable

from .errors import DependencyError, InputError
from . import extract_decode as _extract_decode
from .extract_decode import (
    _ARM_V8_ARCH_VALUES,
    _GOT_ADDRESS_RELOCATIONS,
    _KNOWN_NORETURN_CALLS,
    _a32_mov_lr_pc_call_predecessor,
    _arm_condition_name,
    _base_symbol_name,
    _balanced_tail_epilogue_proof,
    _bounded_a32_add_jump_table,
    _bounded_thumb_jump_table,
    _candidate_entry_evidence,
    _candidate_ownership_contract,
    _capstone_arm_mode,
    _control_target_mode,
    _data_entries_from_roles,
    _decode_preflight_error,
    _decode_reachable,
    _decode_reachable_known_mode,
    _direct_control_target,
    _evidence_regions,
    _hidden_name,
    _instruction_is_conditional,
    _instruction_register_access,
    _is_conditional_branch,
    _is_it_instruction,
    _is_return_instruction,
    _is_unconditional_branch,
    _mapping_spans,
    _memory_width,
    _multi_stack_registers,
    _padding_evidence,
    _pc_literal_address,
    _prove_direct_tail_entries,
    _prove_indexed_pc_got_references,
    _relocation_for_instruction,
    _seed_confidence,
    _single_architecture_attribute,
    _stack_adjustment,
    _stack_return_details,
    _unowned_ranges,
    _writes_pc_indirectly,
)
from .extract_isa import (
    _decoder_contract,
    _entry_mode_proof,
    _mode_evidence_sources,
    _validate_external_isa_state_evidence,
)
from .extract_render import (
    _data_label,
    _deduplicate_rejections,
    _instruction_details,
    _local_label,
    _rejection,
    _render_canonical,
    _replace_structured_target,
    _stable_arm_operand,
)
from .extract_elf import (
    _collect_exidx_seeds,
    _collect_relocations,
    _collect_symbols,
    _mapping_kind_at,
    _section_containing,
    _signed_prel31,
    _unwind_evidence,
)
from .extract_models import (
    _DecodeRejected,
    _DecodedFunction,
    _DiscoveredTarget,
    _Entry,
    _EntryPoint,
    _IsaStateProof,
    _Mapping,
    _RelocationEvidence,
    _Seed,
    _Symbol,
)
from .io import sha256_file
from .models import FunctionPacket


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


def scan_elf(
    path: Path,
    *,
    packet_sink: Callable[[dict[str, Any]], None] | None = None,
    isa_state_evidence: dict[str, Any] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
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

        architecture = _arm_architecture_contract(elf)
        external_isa_states = _validate_external_isa_state_evidence(
            elf=elf,
            module_hash=module_hash,
            evidence=isa_state_evidence,
        )

        symbols, zero_sized, mappings, address_names = _collect_symbols(
            elf, SymbolTableSection
        )
        relocations = _collect_relocations(
            elf, RelocationSection, SymbolTableSection
        )
        address_relocations = _collect_address_relocations(
            elf, RelocationSection, SymbolTableSection
        )
        known_control_names = dict(address_names)
        known_control_names.update(
            _collect_plt_symbols(elf, RelocationSection, SymbolTableSection)
        )
        exidx_seeds, exidx_issues = _collect_exidx_seeds(
            elf, RelocationSection, SymbolTableSection, mappings
        )
        pointer_seeds = _collect_relocated_code_pointer_seeds(
            elf, address_relocations
        )
        for issue in exidx_issues:
            rejected.append(
                _rejection(module_id, None, "unsupported_decode", issue)
            )

        candidates, candidate_issues = _initial_candidates(
            elf=elf,
            symbols=symbols,
            zero_sized=zero_sized,
            entry_seeds=[*exidx_seeds, *pointer_seeds],
            mappings=mappings,
        )
        _apply_external_isa_state_evidence(candidates, external_isa_states)
        for symbol, reason, entry_evidence in candidate_issues:
            rejected.append(
                _rejection(
                    module_id,
                    symbol,
                    "unsupported_decode",
                    reason,
                    entry_evidence=entry_evidence,
                )
            )

        capstone_sections = _executable_sections(elf)
        discovery_cache: dict[
            tuple[
                int,
                int,
                int,
                bool | None,
                str,
                str,
                tuple[str, ...],
                tuple[str, ...],
                tuple[_EntryPoint, ...],
                tuple[_IsaStateProof, ...],
            ],
            _DecodedFunction,
        ] = {}
        for _round in range(32):
            ranged = _assign_candidate_ranges(elf, candidates)
            discovered: set[_DiscoveredTarget] = set()
            for symbol in ranged:
                cache_key = _decode_cache_key(symbol)
                decoded = discovery_cache.get(cache_key)
                if decoded is None:
                    decoded = _extract_decode._decode_reachable(
                        elf=elf,
                        symbol=symbol,
                        mappings=mappings.get(symbol.section_index, []),
                        relocations=relocations.get(symbol.section_index, {}),
                        address_relocations=address_relocations,
                        address_names=address_names,
                        capstone=capstone,
                        arm_const=arm_const,
                        executable_sections=capstone_sections,
                        symbol_by_address=known_control_names,
                        architecture=architecture,
                    )
                    discovery_cache[cache_key] = decoded
                discovered.update(decoded.targets)
            added, issues = _merge_discovered_targets(
                elf=elf,
                candidates=candidates,
                targets=discovered,
            )
            _apply_external_isa_state_evidence(candidates, external_isa_states)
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
        symbol_by_address.update(
            {
                entry.address: entry.name
                for item in ranged
                for entry in item.alternate_entries
            }
        )
        duplicate_symbol_names = {
            name
            for name, count in Counter(item.name for item in ranged).items()
            if count > 1
        }

        for symbol in ranged:
            cached_decode = discovery_cache.get(_decode_cache_key(symbol))
            try:
                packet = _extract_function(
                    elf=elf,
                    module_id=module_id,
                    symbol=symbol,
                    mappings=mappings.get(symbol.section_index, []),
                    relocations=relocations.get(symbol.section_index, {}),
                    address_relocations=address_relocations,
                    address_names=address_names,
                    symbol_by_address=symbol_by_address,
                    capstone=capstone,
                    arm_const=arm_const,
                    duplicate_symbol_names=duplicate_symbol_names,
                    decoded=cached_decode,
                    architecture=architecture,
                )
            except _DecodeRejected as error:
                rejected.append(
                    _rejection(
                        module_id,
                        symbol.name,
                        "unsupported_decode",
                        str(error),
                        entry_evidence=(
                            cached_decode.evidence
                            if cached_decode is not None
                            else _candidate_entry_evidence(symbol)
                        ),
                    )
                )
                continue
            packet_document = packet.to_dict()
            if packet_sink is None:
                functions.append(packet_document)
            else:
                packet_sink(packet_document)

    return functions, _deduplicate_rejections(rejected)


def _decode_cache_key(
    symbol: _Symbol,
) -> tuple[
    int,
    int,
    int,
    bool | None,
    str,
    str,
    tuple[str, ...],
    tuple[str, ...],
    tuple[_EntryPoint, ...],
    tuple[_IsaStateProof, ...],
]:
    """Identify one exact candidate range and its established ISA state."""

    return (
        symbol.section_index,
        symbol.address,
        symbol.size,
        symbol.thumb,
        symbol.identity_source,
        symbol.boundary_source,
        symbol.seed_sources,
        symbol.state_conflicts,
        symbol.alternate_entries,
        symbol.isa_state_proofs,
    )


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






def _apply_external_isa_state_evidence(
    candidates: dict[tuple[int, int], _Symbol],
    proofs: dict[tuple[int, int], _IsaStateProof],
) -> None:
    """Attach state only to independently recovered exact entry boundaries."""

    if not proofs:
        return
    for candidate in candidates.values():
        section_offset = candidate.section_offset
        if section_offset is not None:
            proof = proofs.get((candidate.section_index, section_offset))
            if proof is not None:
                expected_thumb = proof.mode == "thumb"
                candidate.isa_state_proofs = tuple(
                    sorted(
                        {*candidate.isa_state_proofs, proof},
                        key=lambda item: (item.method, item.entry_digest),
                    )
                )
                if candidate.thumb is None:
                    candidate.thumb = expected_thumb
                elif candidate.thumb != expected_thumb:
                    candidate.state_conflicts = tuple(
                        sorted(
                            {
                                *candidate.state_conflicts,
                                "mproj_guest_pc_isa_state",
                            }
                        )
                    )

        updated_entries: list[_EntryPoint] = []
        for entry in candidate.alternate_entries:
            entry_offset = (
                section_offset + entry.address - candidate.address
                if section_offset is not None
                else None
            )
            proof = (
                proofs.get((candidate.section_index, entry_offset))
                if entry_offset is not None
                else None
            )
            if proof is None:
                updated_entries.append(entry)
                continue
            expected_thumb = proof.mode == "thumb"
            if entry.thumb is not None and entry.thumb != expected_thumb:
                candidate.state_conflicts = tuple(
                    sorted(
                        {
                            *candidate.state_conflicts,
                            f"mproj_guest_pc_isa_state:{entry.name}",
                        }
                    )
                )
            updated_entries.append(
                replace(
                    entry,
                    thumb=expected_thumb if entry.thumb is None else entry.thumb,
                    isa_state_proofs=tuple(
                        sorted(
                            {*entry.isa_state_proofs, proof},
                            key=lambda item: (item.method, item.entry_digest),
                        )
                    ),
                )
            )
        candidate.alternate_entries = tuple(updated_entries)


def _initial_candidates(
    *,
    elf: Any,
    symbols: list[_Symbol],
    zero_sized: list[_Symbol],
    entry_seeds: list[_Seed],
    mappings: dict[int, list[_Mapping]],
) -> tuple[
    dict[tuple[int, int], _Symbol],
    list[tuple[str | None, str, dict[str, Any] | None]],
]:
    candidates = {
        (item.section_index, item.address): item
        for item in symbols
    }
    issues: list[tuple[str | None, str, dict[str, Any] | None]] = []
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
            owner = candidates[(item.section_index, conflict[0])]
            _merge_entry_point(
                owner,
                _EntryPoint(
                    address=item.address,
                    thumb=item.thumb,
                    name=item.name,
                    exported=item.exported,
                    seed_sources=("zero_sized_symbol",),
                    kind="symbol_alias_entry",
                ),
                issues,
            )
            continue
        item.identity_source = "symbol"
        item.boundary_source = "next_entry_point"
        item.seed_sources = ("zero_sized_symbol",)
        _merge_candidate(candidates, item, issues)

    for seed in entry_seeds:
        conflict = _containing_sized_range(
            sized_ranges, seed.section_index, seed.address
        )
        if conflict and seed.address != conflict[0]:
            section = elf.get_section(seed.section_index)
            offset = seed.address - int(section["sh_addr"])
            owner = candidates[(seed.section_index, conflict[0])]
            _merge_entry_point(
                owner,
                _EntryPoint(
                    address=seed.address,
                    thumb=seed.thumb,
                    name=_hidden_name(section.name, offset),
                    exported=False,
                    seed_sources=(seed.source,),
                    kind="relocated_multi_entry",
                ),
                issues,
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
                current.state_conflicts = tuple(
                    sorted(
                        {
                            *current.state_conflicts,
                            f"seed:{seed.source}",
                        }
                    )
                )
                issues.append(
                    (
                        current.name,
                        "function entry has conflicting ARM/Thumb state",
                        _candidate_entry_evidence(current),
                    )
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
            section_offset=offset,
        )
        _merge_candidate(candidates, candidate, issues)

    for candidate in candidates.values():
        mapping_kind = _mapping_kind_at(
            mappings.get(candidate.section_index, []), candidate.address
        )
        if mapping_kind in {"a", "t"}:
            mapping_thumb = mapping_kind == "t"
            if candidate.thumb is not None and candidate.thumb != mapping_thumb:
                candidate.state_conflicts = tuple(
                    sorted({*candidate.state_conflicts, "mapping_symbol"})
                )
                issues.append(
                    (
                        candidate.name,
                        "symbol state conflicts with an ARM mapping symbol",
                        _candidate_entry_evidence(candidate),
                    )
                )
            else:
                candidate.thumb = mapping_thumb
        mapped_entries: list[_EntryPoint] = []
        for entry in candidate.alternate_entries:
            entry_mapping = _mapping_kind_at(
                mappings.get(candidate.section_index, []), entry.address
            )
            if entry_mapping not in {"a", "t"}:
                mapped_entries.append(entry)
                continue
            entry_thumb = entry_mapping == "t"
            if entry.thumb is not None and entry.thumb != entry_thumb:
                candidate.state_conflicts = tuple(
                    sorted(
                        {
                            *candidate.state_conflicts,
                            f"alternate_entry_mapping:{entry.name}",
                        }
                    )
                )
                mapped_entries.append(entry)
            else:
                mapped_entries.append(replace(entry, thumb=entry_thumb))
        candidate.alternate_entries = tuple(mapped_entries)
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
    issues: list[tuple[str | None, str, dict[str, Any] | None]],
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
        current.state_conflicts = tuple(
            sorted(
                {
                    *current.state_conflicts,
                    *(f"candidate:{source}" for source in candidate.seed_sources),
                }
            )
        )
        issues.append(
            (
                current.name,
                "function entry has conflicting ARM/Thumb state",
                _candidate_entry_evidence(current),
            )
        )
        return
    if current.thumb is None:
        current.thumb = candidate.thumb
    current.seed_sources = tuple(
        sorted(set(current.seed_sources) | set(candidate.seed_sources))
    )
    current.unwind = current.unwind or candidate.unwind
    current.isa_state_proofs = tuple(
        sorted(
            set(current.isa_state_proofs) | set(candidate.isa_state_proofs),
            key=lambda item: (item.method, item.entry_digest),
        )
    )


def _merge_entry_point(
    owner: _Symbol,
    entry: _EntryPoint,
    issues: list[tuple[str | None, str, dict[str, Any] | None]],
) -> None:
    """Attach a proved interior entry without inventing another byte owner."""

    by_address = {item.address: item for item in owner.alternate_entries}
    current = by_address.get(entry.address)
    if current is None:
        owner.alternate_entries = tuple(
            sorted(
                (*owner.alternate_entries, entry),
                key=lambda item: (item.address, item.name),
            )
        )
        return
    if (
        current.thumb is not None
        and entry.thumb is not None
        and current.thumb != entry.thumb
    ):
        owner.state_conflicts = tuple(
            sorted(
                {
                    *owner.state_conflicts,
                    f"alternate_entry:{current.name}",
                    f"alternate_entry:{entry.name}",
                }
            )
        )
        issues.append(
            (
                owner.name,
                "multi-entry group has conflicting ARM/Thumb state",
                _candidate_entry_evidence(owner),
            )
        )
        return
    merged = _EntryPoint(
        address=current.address,
        thumb=current.thumb if current.thumb is not None else entry.thumb,
        name=min(current.name, entry.name),
        exported=current.exported or entry.exported,
        seed_sources=tuple(
            sorted(set(current.seed_sources) | set(entry.seed_sources))
        ),
        kind=(
            current.kind if current.kind == entry.kind else "multi_source_entry"
        ),
        isa_state_proofs=tuple(
            sorted(
                set(current.isa_state_proofs) | set(entry.isa_state_proofs),
                key=lambda item: (item.method, item.entry_digest),
            )
        ),
    )
    owner.alternate_entries = tuple(
        sorted(
            (
                merged if item.address == entry.address else item
                for item in owner.alternate_entries
            ),
            key=lambda item: (item.address, item.name),
        )
    )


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
                    state_conflicts=item.state_conflicts,
                    section_offset=item.section_offset,
                    alternate_entries=item.alternate_entries,
                    isa_state_proofs=item.isa_state_proofs,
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
    sized_by_start = {
        (item.section_index, item.address): item
        for item in candidates.values()
        if item.boundary_source == "sized_symbol" and item.size
    }
    for target in sorted(
        targets, key=lambda item: (item.section_index, item.address, item.source)
    ):
        conflict = _containing_sized_range(
            sized_ranges, target.section_index, target.address
        )
        if conflict:
            if target.address != conflict[0]:
                section = elf.get_section(target.section_index)
                offset = target.address - int(section["sh_addr"])
                merge_issues: list[
                    tuple[str | None, str, dict[str, Any] | None]
                ] = []
                owner = sized_by_start[(target.section_index, conflict[0])]
                before = owner.alternate_entries
                _merge_entry_point(
                    owner,
                    _EntryPoint(
                        address=target.address,
                        thumb=target.thumb,
                        name=_hidden_name(section.name, offset),
                        exported=False,
                        seed_sources=(target.source,),
                        kind=(
                            "legacy_direct_call_entry"
                            if target.target_kind == "legacy_call_candidate"
                            else (
                                "direct_tail_entry"
                                if target.target_kind == "tail_function_entry"
                                else "direct_edge_multi_entry"
                            )
                        ),
                    ),
                    merge_issues,
                )
                if owner.alternate_entries != before:
                    added = True
                issues.extend((name, reason) for name, reason, _ in merge_issues)
            continue
        key = (target.section_index, target.address)
        current = candidates.get(key)
        if current:
            if current.thumb is not None and current.thumb != target.thumb:
                current.state_conflicts = tuple(
                    sorted(
                        {
                            *current.state_conflicts,
                            f"incoming_edge:{target.source}",
                        }
                    )
                )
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
            section_offset=offset,
        )
        added = True
    return added, issues




def _function_identity(
    symbol: str,
    section_index: int,
    section_offset: int,
    duplicate_symbol_names: set[str],
) -> str:
    if symbol not in duplicate_symbol_names:
        return symbol
    return f"{symbol}#section_{section_index}_{section_offset:x}"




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
) -> list[_Seed]:
    """Recover exact internal code entries named by relocated pointer slots."""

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
    address_relocations: dict[int, _RelocationEvidence],
    address_names: dict[int, str],
    symbol_by_address: dict[int, str],
    capstone: Any,
    arm_const: Any,
    duplicate_symbol_names: set[str],
    decoded: _DecodedFunction | None = None,
    architecture: dict[str, Any] | None = None,
) -> FunctionPacket:
    section = elf.get_section(symbol.section_index)
    section_start = int(section["sh_addr"])
    executable_sections = _executable_sections(elf)
    start_offset = symbol.address - section_start
    if start_offset < 0 or start_offset + symbol.size > int(section["sh_size"]):
        raise _DecodeRejected("symbol range is outside its section")
    body = section.data()[start_offset : start_offset + symbol.size]
    if not body:
        raise _DecodeRejected("empty function body")

    if decoded is None:
        decoded = _extract_decode._decode_reachable(
            elf=elf,
            symbol=symbol,
            mappings=mappings,
            relocations=relocations,
            address_relocations=address_relocations,
            address_names=address_names,
            capstone=capstone,
            arm_const=arm_const,
            executable_sections=_executable_sections(elf),
            symbol_by_address=symbol_by_address,
            architecture=architecture,
        )
    if decoded.error:
        raise _DecodeRejected(decoded.error)
    entries = decoded.entries

    instruction_addresses = {
        entry.address for entry in entries if entry.kind == "instruction"
    }
    data_addresses = _covered_data_addresses(entries)
    local_labels: set[int] = {
        entry.address for entry in symbol.alternate_entries
    }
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
    pic_references = decoded.evidence.get("pic_global_references", [])
    bounded_dispatch_offsets = {
        int(item["instruction_offset"])
        for item in decoded.evidence.get("jump_tables", [])
        if isinstance(item, dict) and "instruction_offset" in item
    }
    tail_target_symbols = {
        (
            int(item["target_section_index"]),
            int(item["target_section_offset"]),
        ): str(item["target_symbol"])
        for item in decoded.evidence.get("direct_tail_edges", [])
        if isinstance(item, dict)
        and isinstance(item.get("target_section_index"), int)
        and isinstance(item.get("target_section_offset"), int)
        and isinstance(item.get("target_symbol"), str)
    }
    pic_by_consumer = {
        int(item["consumer_instruction_offset"]): item
        for item in pic_references
        if isinstance(item, dict)
    }
    pic_literal_offsets = {
        int(item["literal_offset"])
        for item in pic_references
        if isinstance(item, dict)
    }
    globals_seen.update(
        str(item["symbol"])
        for item in pic_references
        if isinstance(item, dict) and item.get("symbol")
    )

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
                if not _is_return_instruction(instruction, arm_const):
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
                        containing = _section_containing(
                            executable_sections, direct_target
                        )
                        target_name = (
                            tail_target_symbols.get(
                                (
                                    int(containing[0]),
                                    direct_target - int(containing[1]),
                                )
                            )
                            if containing is not None
                            else None
                        ) or _anonymous_target(
                            (
                                str(containing[3])
                                if containing is not None
                                else section.name
                            ),
                            (
                                direct_target - int(containing[1])
                                if containing is not None
                                else direct_target - section_start
                            ),
                        )
                    entry.target_label = target_name
                    if is_call or _is_unconditional_branch(instruction.mnemonic):
                        calls.add(target_name)
            if is_jump and _is_conditional_branch(instruction.mnemonic):
                branch_fallthroughs.add(entry.address + entry.size)

        mnemonic = instruction.mnemonic.lower()
        instruction_offset = entry.address - symbol.address
        if instruction_offset in bounded_dispatch_offsets:
            has_switch = True
        elif mnemonic in {"tbb", "tbh"}:
            has_switch = True
            has_indirect = True
        if (
            _writes_pc_indirectly(instruction, arm_const)
            and instruction_offset not in bounded_dispatch_offsets
        ):
            has_indirect = True

        record, accesses, simd = _instruction_details(
            instruction=instruction,
            function_start=symbol.address,
            relocation=relocation,
            direct_label=entry.target_label,
            arm_const=arm_const,
        )
        instruction_records.append(record)
        pic_reference = pic_by_consumer.get(int(record["offset"]))
        if pic_reference is not None:
            record["symbolic_reference"] = str(pic_reference["symbol"])
            record["symbolic_reference_kind"] = str(pic_reference["kind"])
        memory_accesses.extend(accesses)
        has_simd = has_simd or simd

        if relocation and not (is_call or is_jump):
            globals_seen.add(relocation)
        literal_address = _pc_literal_address(instruction, entry.mode, arm_const)
        if literal_address is not None:
            literal_address &= ~3
            if literal_address in data_addresses:
                entry.literal_label = _data_label(literal_address - symbol.address)
                if literal_address - symbol.address not in pic_literal_offsets:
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
























def _anonymous_target(section: str, relative: int) -> str:
    if relative >= 0:
        cleaned = section.strip(".").replace(".", "_") or "section"
        return f"sub_{cleaned}_{relative:x}"
    digest = hashlib.sha256(f"{section}:{relative}".encode()).hexdigest()[:10]
    return f"external_{digest}"

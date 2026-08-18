"""Strict ARM ELF extraction and canonicalization."""

from __future__ import annotations

import hashlib
import struct
from collections import Counter
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Callable

from .errors import DependencyError, InputError
from .io import sha256_file, stable_digest
from .models import FunctionPacket

_KNOWN_NORETURN_CALLS = {
    "__assert2",
    "__stack_chk_fail",
    "_exit",
    "abort",
    "exit",
}

_ARM_RELOCATION_NAMES = {
    2: "R_ARM_ABS32",
    21: "R_ARM_GLOB_DAT",
    22: "R_ARM_JUMP_SLOT",
    23: "R_ARM_RELATIVE",
    38: "R_ARM_TARGET1",
}
_GOT_ADDRESS_RELOCATIONS = {
    "R_ARM_ABS32",
    "R_ARM_GLOB_DAT",
    "R_ARM_JUMP_SLOT",
    "R_ARM_RELATIVE",
    "R_ARM_TARGET1",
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
_ARM_V8_ARCH_VALUES = {14, 15, 16, 17, 18, 19, 20, 21, 22}
_ARM_PROFILE_NAMES = {65: "application", 77: "microcontroller", 82: "realtime"}


@dataclass(slots=True, frozen=True)
class _IsaStateProof:
    method: str
    mode: str
    section_index: int
    section_offset: int
    source_sha256: str
    cache_sha256: str
    evidence_id: str
    entry_digest: str
    guest_ids: tuple[str, ...]
    fragment_indices: tuple[int, ...]
    bindings_indices: tuple[int, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "method": self.method,
            "mode": self.mode,
            "section_index": self.section_index,
            "section_offset": self.section_offset,
            "source_sha256": self.source_sha256,
            "cache_sha256": self.cache_sha256,
            "evidence_id": self.evidence_id,
            "entry_digest": self.entry_digest,
            "guest_ids": list(self.guest_ids),
            "fragment_indices": list(self.fragment_indices),
            "bindings_indices": list(self.bindings_indices),
        }


@dataclass(slots=True, frozen=True)
class _EntryPoint:
    """One exact additional entry into an executable ownership group."""

    address: int
    thumb: bool | None
    name: str
    exported: bool
    seed_sources: tuple[str, ...]
    kind: str
    isa_state_proofs: tuple[_IsaStateProof, ...] = ()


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
    state_conflicts: tuple[str, ...] = ()
    section_offset: int | None = None
    alternate_entries: tuple[_EntryPoint, ...] = ()
    isa_state_proofs: tuple[_IsaStateProof, ...] = ()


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
    target_kind: str = "function_entry"


@dataclass(slots=True)
class _DecodedFunction:
    entries: list[_Entry]
    targets: set[_DiscoveredTarget]
    evidence: dict[str, Any]
    error: str | None


@dataclass(slots=True, frozen=True)
class _RelocationEvidence:
    address: int
    type_number: int
    type_name: str
    symbol: str | None
    symbol_value: int | None
    symbol_type: str | None
    addend: int | None
    target_section_index: int
    target_section: str
    target_section_offset: int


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
                    decoded = _decode_reachable(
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


class _DecodeRejected(Exception):
    pass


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


def _single_architecture_attribute(
    architecture: dict[str, Any] | None, tag: str
) -> int | str | None:
    value = (architecture or {}).get("attributes", {}).get(tag)
    return None if isinstance(value, list) else value


def _capstone_arm_mode(
    capstone: Any,
    *,
    path_mode: str,
    architecture: dict[str, Any] | None,
) -> tuple[int, list[str]]:
    """Select Capstone flags only from explicit ELF architecture evidence."""

    mode = (
        capstone.CS_MODE_THUMB if path_mode == "thumb" else capstone.CS_MODE_ARM
    ) | capstone.CS_MODE_LITTLE_ENDIAN
    features: list[str] = []
    profile = _single_architecture_attribute(
        architecture, "TAG_CPU_ARCH_PROFILE"
    )
    cpu_arch = _single_architecture_attribute(architecture, "TAG_CPU_ARCH")
    if profile == 77:
        mode |= capstone.CS_MODE_MCLASS
        features.append("mclass")
    if isinstance(cpu_arch, int) and cpu_arch in _ARM_V8_ARCH_VALUES:
        mode |= capstone.CS_MODE_V8
        features.append("armv8")
    return mode, features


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
                section_offset=address - int(elf.get_section(section_index)["sh_addr"]),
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


def _validate_external_isa_state_evidence(
    *,
    elf: Any,
    module_hash: str,
    evidence: dict[str, Any] | None,
) -> dict[tuple[int, int], _IsaStateProof]:
    """Validate an optional external state contract before it reaches decoding."""

    if evidence is None:
        return {}
    if not isinstance(evidence, dict):
        raise InputError("MPROJ_ISA_STATE_CONTRACT: evidence is not an object")
    body = {key: value for key, value in evidence.items() if key != "evidence_id"}
    if (
        evidence.get("schema_version") != 1
        or evidence.get("method") != "hash_bound_mproj_guest_pc_isa_state_v1"
        or evidence.get("status") != "validated"
        or evidence.get("evidence_id") != stable_digest(body)
    ):
        raise InputError("MPROJ_ISA_STATE_CONTRACT: identity or schema mismatch")
    source = evidence.get("source")
    cache = evidence.get("cache")
    coverage = evidence.get("coverage")
    policy = evidence.get("policy")
    if (
        not isinstance(source, dict)
        or source.get("sha256") != module_hash
        or not isinstance(cache, dict)
        or not isinstance(cache.get("sha256"), str)
        or len(str(cache["sha256"])) != 64
        or not isinstance(coverage, dict)
        or coverage.get("all_active_fragments_accounted") is not True
        or not isinstance(policy, dict)
        or policy.get("seeds_function_boundaries") is not False
        or policy.get("requires_existing_exact_entry") is not True
        or policy.get("successful_source_decode_is_not_state_evidence") is not True
        or policy.get("cache_aarch64_code_is_not_state_evidence") is not True
        or policy.get("futures_are_not_state_evidence") is not True
    ):
        raise InputError("MPROJ_ISA_STATE_CONTRACT: source or policy mismatch")
    try:
        mapping_bias = int(source["mapping_bias"])
    except (KeyError, TypeError, ValueError) as error:
        raise InputError("MPROJ_ISA_STATE_CONTRACT: invalid mapping bias") from error

    entries = evidence.get("entries")
    rejected_entries = evidence.get("rejected_entries")
    if not isinstance(entries, list) or not isinstance(rejected_entries, list):
        raise InputError("MPROJ_ISA_STATE_CONTRACT: entries are not a list")
    result: dict[tuple[int, int], _IsaStateProof] = {}
    admitted_fragment_indices: list[int] = []
    for raw in entries:
        if not isinstance(raw, dict):
            raise InputError("MPROJ_ISA_STATE_ENTRY: entry is not an object")
        entry_body = {key: value for key, value in raw.items() if key != "entry_digest"}
        try:
            section_index = int(raw["section_index"])
            section_offset = int(raw["section_offset"])
            mode = str(raw["mode"])
            guest_ids = tuple(str(item) for item in raw["guest_ids"])
            fragment_indices = tuple(int(item) for item in raw["fragment_indices"])
            bindings_indices = tuple(int(item) for item in raw["bindings_indices"])
        except (KeyError, TypeError, ValueError) as error:
            raise InputError("MPROJ_ISA_STATE_ENTRY: malformed exact entry") from error
        if (
            raw.get("method") != "hash_bound_mproj_guest_pc_v1"
            or raw.get("entry_digest") != stable_digest(entry_body)
            or raw.get("source_sha256") != module_hash
            or raw.get("cache_sha256") != cache.get("sha256")
            or raw.get("boundary_contract")
            != "existing_exact_extraction_entry_required"
            or raw.get("futures_are_not_state_evidence") is not True
            or mode not in {"arm", "thumb"}
            or not guest_ids
            or not fragment_indices
            or not bindings_indices
            or list(guest_ids) != sorted(guest_ids)
            or list(fragment_indices) != sorted(set(fragment_indices))
            or list(bindings_indices) != sorted(set(bindings_indices))
        ):
            raise InputError("MPROJ_ISA_STATE_ENTRY: proof identity mismatch")
        section = elf.get_section(section_index)
        if (
            section is None
            or section.name != raw.get("section")
            or not int(section["sh_flags"]) & 0x4
            or section_offset < 0
            or section_offset >= int(section["sh_size"])
        ):
            raise InputError("MPROJ_ISA_STATE_ENTRY: executable section mismatch")
        alignment = 2 if mode == "thumb" else 4
        source_address = int(section["sh_addr"]) + section_offset
        if source_address % alignment:
            raise InputError("MPROJ_ISA_STATE_ENTRY: source alignment mismatch")
        expected_guest_address = mapping_bias + source_address
        try:
            decoded_guest_ids = [int(item, 0) for item in guest_ids]
        except ValueError as error:
            raise InputError("MPROJ_ISA_STATE_ENTRY: invalid guest ID") from error
        if any(
            (guest_id & ~1) != expected_guest_address
            or ("thumb" if guest_id & 1 else "arm") != mode
            for guest_id in decoded_guest_ids
        ):
            raise InputError("MPROJ_ISA_STATE_ENTRY: guest PC disagrees with section state")
        key = (section_index, section_offset)
        if key in result:
            raise InputError("MPROJ_ISA_STATE_ENTRY: duplicate section/offset proof")
        result[key] = _IsaStateProof(
            method="hash_bound_mproj_guest_pc_v1",
            mode=mode,
            section_index=section_index,
            section_offset=section_offset,
            source_sha256=module_hash,
            cache_sha256=str(cache["sha256"]),
            evidence_id=str(evidence["evidence_id"]),
            entry_digest=str(raw["entry_digest"]),
            guest_ids=guest_ids,
            fragment_indices=fragment_indices,
            bindings_indices=bindings_indices,
        )
        admitted_fragment_indices.extend(fragment_indices)

    rejected_fragment_indices: list[int] = []
    for raw in rejected_entries:
        if not isinstance(raw, dict) or not isinstance(raw.get("reason_code"), str):
            raise InputError("MPROJ_ISA_STATE_CONTRACT: malformed rejected entry")
        raw_indices = raw.get("fragment_indices")
        if raw_indices is None:
            raw_indices = [raw.get("fragment_index")]
        if not isinstance(raw_indices, list):
            raise InputError("MPROJ_ISA_STATE_CONTRACT: malformed rejected indices")
        try:
            parsed_indices = [int(item) for item in raw_indices]
        except (TypeError, ValueError) as error:
            raise InputError(
                "MPROJ_ISA_STATE_CONTRACT: malformed rejected indices"
            ) from error
        if not parsed_indices or parsed_indices != sorted(set(parsed_indices)):
            raise InputError("MPROJ_ISA_STATE_CONTRACT: malformed rejected indices")
        rejected_fragment_indices.extend(parsed_indices)

    accounted_fragment_indices = sorted(
        [*admitted_fragment_indices, *rejected_fragment_indices]
    )
    try:
        active_count = int(coverage["active_fragment_records"])
        admitted_count = int(coverage["admitted_state_fragment_records"])
        rejected_count = int(coverage["rejected_state_fragment_records"])
        accounted_count = int(coverage["accounted_fragment_records"])
        state_entries = int(coverage["state_entries"])
        rejected_state_entries = int(coverage["rejected_state_entries"])
        futures_excluded = int(coverage["futures_excluded_by_policy"])
    except (KeyError, TypeError, ValueError) as error:
        raise InputError("MPROJ_ISA_STATE_CONTRACT: malformed coverage") from error
    if (
        len(accounted_fragment_indices) != len(set(accounted_fragment_indices))
        or active_count != len(accounted_fragment_indices)
        or admitted_count != len(admitted_fragment_indices)
        or rejected_count != len(rejected_fragment_indices)
        or accounted_count != len(accounted_fragment_indices)
        or state_entries != len(entries)
        or rejected_state_entries != len(rejected_entries)
        or futures_excluded != int(cache.get("futures_excluded", -1))
        or coverage.get("active_fragment_indices_digest")
        != stable_digest(accounted_fragment_indices)
        or coverage.get("accounted_fragment_indices_digest")
        != stable_digest(accounted_fragment_indices)
    ):
        raise InputError("MPROJ_ISA_STATE_CONTRACT: coverage does not reconcile")
    return result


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
        decoded = _decode_reachable(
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


def _mode_evidence_sources(
    *,
    address: int,
    identity_source: str,
    seed_sources: tuple[str, ...],
    mappings: list[_Mapping],
    isa_state_proofs: tuple[_IsaStateProof, ...] = (),
) -> list[str]:
    sources: set[str] = set()
    if identity_source == "symbol" or "zero_sized_symbol" in seed_sources:
        sources.add("elf_stt_func_low_bit")
    mapping_kind = _mapping_kind_at(mappings, address)
    if mapping_kind in {"a", "t"}:
        sources.add("elf_mapping_symbol_span")
    for source in seed_sources:
        if source.startswith(("initializer_relocation:", "relocated_code_pointer:")):
            sources.add("relocated_pointer_low_bit")
        elif source in {
            "direct_call",
            "a32_mov_lr_pc_direct_call",
            "abi_transparent_direct_tail",
            "balanced_aapcs_direct_tail",
        }:
            sources.add("direct_interworking_edge")
        elif source == "arm_exidx_relocated_symbol":
            sources.add("ehabi_relocation_symbol_low_bit")
        elif source == "arm_exidx":
            # Linked PREL31 entries establish a boundary, but do not carry
            # ARM/Thumb state.  A known state here came from another source.
            sources.add("ehabi_boundary_only")
    if any(
        proof.method == "hash_bound_mproj_guest_pc_v1"
        for proof in isa_state_proofs
    ):
        sources.add("hash_bound_mproj_guest_pc")
    return sorted(sources)


def _entry_mode_proof(
    symbol: _Symbol, mappings: list[_Mapping]
) -> dict[str, Any]:
    entries = [
        {
            "name": symbol.name,
            "offset": 0,
            "mode": (
                "thumb" if symbol.thumb else "arm"
            ) if symbol.thumb is not None else "unknown",
            "sources": _mode_evidence_sources(
                address=symbol.address,
                identity_source=symbol.identity_source,
                seed_sources=symbol.seed_sources,
                mappings=mappings,
                isa_state_proofs=symbol.isa_state_proofs,
            ),
            "state_proofs": [
                proof.to_dict() for proof in symbol.isa_state_proofs
            ],
        },
        *[
            {
                "name": entry.name,
                "offset": entry.address - symbol.address,
                "mode": (
                    "thumb" if entry.thumb else "arm"
                ) if entry.thumb is not None else "unknown",
                "sources": _mode_evidence_sources(
                    address=entry.address,
                    identity_source=(
                        "symbol" if "zero_sized_symbol" in entry.seed_sources else "hidden"
                    ),
                    seed_sources=entry.seed_sources,
                    mappings=mappings,
                    isa_state_proofs=entry.isa_state_proofs,
                ),
                "state_proofs": [
                    proof.to_dict() for proof in entry.isa_state_proofs
                ],
            }
            for entry in symbol.alternate_entries
        ],
    ]
    independent_sources = {
        "elf_stt_func_low_bit",
        "elf_mapping_symbol_span",
        "relocated_pointer_low_bit",
        "direct_interworking_edge",
        "ehabi_relocation_symbol_low_bit",
        "hash_bound_mproj_guest_pc",
    }
    selected = (
        entries[0]["mode"]
        if all(item["mode"] == entries[0]["mode"] for item in entries)
        and entries[0]["mode"] in {"arm", "thumb"}
        and all(independent_sources & set(item["sources"]) for item in entries)
        else None
    )
    return {
        "method": "independent_isa_state_evidence_v3",
        "selected_mode": selected,
        "decoder_used_to_choose_mode": False,
        "entries": entries,
    }


def _decoder_contract(
    *,
    symbol: _Symbol,
    mappings: list[_Mapping],
    architecture: dict[str, Any] | None,
    selected_mode: str | None,
    capstone_features: list[str],
    admitted: bool,
) -> dict[str, Any]:
    entry_proof = _entry_mode_proof(symbol, mappings)
    return {
        "schema_version": 3,
        "backend": "capstone",
        "operand_serialization": "stable_structural_v1",
        "architecture": architecture or {
            "machine": "EM_ARM",
            "elf_class": 32,
            "endianness": "little",
            "attribute_source": "not_supplied",
            "attributes": {},
        },
        "isa_state": selected_mode or "unknown",
        "capstone_mode_features": sorted(capstone_features),
        "endianness": "little",
        "decode_start_section_offset": symbol.section_offset,
        "required_entry_alignment": (
            2 if selected_mode == "thumb" else 4 if selected_mode == "arm" else None
        ),
        "entry_mode_proof": entry_proof,
        "code_evidence": {
            "section_index": symbol.section_index,
            "executable_section_required": True,
            "boundary_source": symbol.boundary_source,
            "seed_sources": list(symbol.seed_sources),
            "mapping_symbols_partition_data": True,
        },
        "control_flow_policy": "recursive_descent_from_proven_entries_v3",
        "linear_sweep": False,
        "skipdata": False,
        "successful_decode_is_not_state_evidence": True,
        "admitted": admitted,
    }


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
    return _decode_reachable_known_mode(symbol=symbol, **arguments)


def _decode_reachable_known_mode(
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
) -> _DecodedFunction:
    if symbol.thumb is None:
        raise ValueError("known-mode decoding requires an explicit ARM/Thumb state")
    section = elf.get_section(symbol.section_index)
    section_start = int(section["sh_addr"])
    section_offset = symbol.address - section_start
    body = section.data()[section_offset : section_offset + symbol.size]
    end = symbol.address + symbol.size
    targets: set[_DiscoveredTarget] = set()
    pending_tail_targets: list[dict[str, Any]] = []
    direct_call_idioms: list[dict[str, Any]] = []
    entries: list[_Entry] = []
    roles: list[str | None] = [None] * len(body)
    role_evidence: list[str | None] = [None] * len(body)
    instruction_starts: dict[int, str] = {}
    control_targets: set[int] = set()
    it_followers: set[int] = set()
    jump_tables: list[dict[str, Any]] = []
    terminal_indirect_branches: list[dict[str, Any]] = []
    stack_returns: list[dict[str, Any]] = []
    pic_global_references: list[dict[str, Any]] = []
    capstone_features: set[str] = set()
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

    mode = "thumb" if symbol.thumb else "arm"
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
        (
            entry.address,
            (
                "thumb"
                if entry.thumb
                else "arm"
            )
            if entry.thumb is not None
            else mode,
            f"alternate_entry:{entry.name}",
        )
        for entry in reversed(symbol.alternate_entries)
    ]
    worklist.append((symbol.address, mode, "function_entry"))
    while worklist and error is None:
        path_start, path_mode, path_source = worklist.pop()
        if not (symbol.address <= path_start < end):
            fail("local control-flow target is outside the candidate range")
            break
        required_alignment = 2 if path_mode == "thumb" else 4
        if path_start % required_alignment:
            fail(
                f"{path_mode} control-flow entry at 0x{path_start:x} is not "
                f"{required_alignment}-byte aligned"
            )
            break
        profile = _single_architecture_attribute(
            architecture, "TAG_CPU_ARCH_PROFILE"
        )
        if profile == 77 and path_mode != "thumb":
            fail("M-profile control flow cannot enter ARM state")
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

        cs_mode, selected_features = _capstone_arm_mode(
            capstone,
            path_mode=path_mode,
            architecture=architecture,
        )
        capstone_features.update(selected_features)
        decoder = capstone.Cs(capstone.CS_ARCH_ARM, cs_mode)
        decoder.detail = True
        decoder.skipdata = False
        cursor = path_start
        pending_it = 0
        decoded_any = False
        stopped = False
        for instruction in decoder.disasm(
            body[relative_start:], path_start
        ):
            address = int(instruction.address)
            size = int(instruction.size)
            valid_sizes = {2, 4} if path_mode == "thumb" else {4}
            if (
                address != cursor
                or address % required_alignment
                or size not in valid_sizes
                or address + size > end
            ):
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
            # TBB/TBH use PC as the table base but are handled below with a
            # separately proven entry width and count; they are not ordinary
            # single PC-relative loads.
            if literal_address is not None and mnemonic not in {"tbb", "tbh"}:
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
            legacy_call_offset = (
                _a32_mov_lr_pc_call_predecessor(
                    entries=entries,
                    branch_address=address,
                    arm_const=arm_const,
                )
                if path_mode == "arm"
                and is_jump
                and normalized_target is not None
                and relocation is None
                and address + size < end
                and _is_unconditional_branch(mnemonic)
                and not _instruction_is_conditional(instruction, arm_const)
                else None
            )
            if legacy_call_offset is not None:
                return_address = address + size
                return_relative = return_address - symbol.address
                return_mapping = _mapping_kind_at(mappings, return_address)
                independently_reachable = False
                if 0 <= return_relative < len(roles):
                    independently_reachable = bool(
                        roles[return_relative] == "code"
                        or return_address in control_targets
                    )
                canonical_restore = False
                if (
                    0 <= return_relative < len(body)
                    and roles[return_relative] != "data"
                    and entries
                ):
                    probe_mode, probe_features = _capstone_arm_mode(
                        capstone,
                        path_mode="arm",
                        architecture=architecture,
                    )
                    capstone_features.update(probe_features)
                    probe = capstone.Cs(capstone.CS_ARCH_ARM, probe_mode)
                    probe.detail = True
                    probe.skipdata = False
                    continuation = next(
                        probe.disasm(body[return_relative:], return_address),
                        None,
                    )
                    if (
                        continuation is not None
                        and int(continuation.address) == return_address
                    ):
                        saved = _multi_stack_registers(entries[0], store=True)
                        restored = _multi_stack_registers(
                            _Entry(
                                address=return_address,
                                size=int(continuation.size),
                                kind="instruction",
                                mode="arm",
                                instruction=continuation,
                            ),
                            store=False,
                        )
                        canonical_restore = bool(
                            saved
                            and restored
                            and "lr" in saved
                            and [
                                "lr" if register == "pc" else register
                                for register in restored
                            ]
                            == saved
                        )
                if (
                    return_mapping == "d"
                    or not 0 <= return_relative < len(roles)
                    or roles[return_relative] == "data"
                    or not (independently_reachable or canonical_restore)
                ):
                    # Old toolchains also use MOV LR,PC / B to enter helpers
                    # that consume inline words through LR and never return.
                    # Only an independently reached instruction or a canonical
                    # entry-push/immediate-pop envelope proves fallthrough.
                    legacy_call_offset = None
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
                elif is_call or legacy_call_offset is not None:
                    target_section = _section_containing(
                        executable_sections, normalized_target
                    )
                    if (
                        target_section is not None
                        and "plt" not in target_section[3].lower()
                    ):
                        discovered_target = _DiscoveredTarget(
                            section_index=target_section[0],
                            address=normalized_target,
                            thumb=(target_mode == "thumb"),
                            source=(
                                "a32_mov_lr_pc_direct_call"
                                if legacy_call_offset is not None
                                else "direct_call"
                            ),
                            target_kind=(
                                "legacy_call_candidate"
                                if legacy_call_offset is not None
                                else "function_entry"
                            ),
                        )
                        if legacy_call_offset is not None:
                            direct_call_idioms.append(
                                {
                                    "_target": discovered_target,
                                    "kind": "a32_mov_lr_pc_branch_call",
                                    "producer_instruction_offset": (
                                        legacy_call_offset - symbol.address
                                    ),
                                    "branch_instruction_offset": (
                                        address - symbol.address
                                    ),
                                    "return_instruction_offset": (
                                        address + size - symbol.address
                                    ),
                                    "target_section": target_section[3],
                                    "target_section_offset": (
                                        normalized_target - target_section[1]
                                    ),
                                    "target_mode": target_mode,
                                    "proof": (
                                        "adjacent_unconditional_a32_mov_lr_pc_and_branch"
                                    ),
                                }
                            )
                        else:
                            targets.add(discovered_target)
                elif (
                    is_jump
                    and _is_unconditional_branch(mnemonic)
                    and not _instruction_is_conditional(instruction, arm_const)
                ):
                    target_section = _section_containing(
                        executable_sections, normalized_target
                    )
                    if (
                        target_section is not None
                        and "plt" not in target_section[3].lower()
                        and target_mode in {"arm", "thumb"}
                    ):
                        pending_tail_targets.append(
                            {
                                "target": _DiscoveredTarget(
                                    section_index=target_section[0],
                                    address=normalized_target,
                                    thumb=(target_mode == "thumb"),
                                    source="abi_transparent_direct_tail",
                                    target_kind="tail_function_entry",
                                ),
                                "_branch_address": address,
                                "instruction_offset": address - symbol.address,
                                "target_section": target_section[3],
                                "target_section_offset": (
                                    normalized_target - target_section[1]
                                ),
                                "mode": target_mode,
                            }
                        )

            if mnemonic in {"tbb", "tbh"}:
                instruction_entries = [
                    item for item in entries if item.kind == "instruction"
                ]
                table = _bounded_thumb_jump_table(
                    instruction=instruction,
                    preceding=instruction_entries[-3:-1],
                    body=body,
                    function_start=symbol.address,
                    function_end=end,
                    capstone=capstone,
                    arm_const=arm_const,
                )
                if table is None:
                    fail("unresolved jump table is not supported")
                    break
                if not claim(
                    table["table_address"],
                    table["table_size"],
                    "data",
                    "bounded_thumb_jump_table",
                ):
                    break
                for target in table["targets"]:
                    target_address = int(target)
                    control_targets.add(target_address)
                    worklist.append(
                        (target_address, path_mode, "bounded_thumb_jump_table")
                    )
                jump_tables.append(table)
                stopped = True
                break
            if path_mode == "arm" and mnemonic == "addls":
                instruction_entries = [
                    item for item in entries if item.kind == "instruction"
                ]
                table = _bounded_a32_add_jump_table(
                    instruction=instruction,
                    preceding=instruction_entries[-2:-1],
                    body=body,
                    function_start=symbol.address,
                    function_end=end,
                    capstone=capstone,
                    arm_const=arm_const,
                )
                if table is not None:
                    worklist.append(
                        (
                            int(table["default_target"]),
                            path_mode,
                            "bounded_a32_jump_table_default",
                        )
                    )
                    for target in table["targets"]:
                        worklist.append(
                            (
                                int(target),
                                path_mode,
                                "bounded_a32_jump_table_veneer",
                            )
                        )
                    jump_tables.append(table)
                    stopped = True
                    break
            if _is_return_instruction(instruction, arm_const):
                stack_return = _stack_return_details(instruction, arm_const)
                if stack_return is not None:
                    stack_returns.append(
                        {
                            "instruction_offset": address - symbol.address,
                            **stack_return,
                        }
                    )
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
            if legacy_call_offset is not None:
                cursor = address + size
                continue
            if is_jump or _writes_pc_indirectly(instruction, arm_const):
                if direct_target is None and relocation is None:
                    if _is_return_instruction(instruction, arm_const):
                        if _instruction_is_conditional(instruction, arm_const):
                            cursor = address + size
                            continue
                        stopped = True
                        break
                    if (
                        mnemonic == "bx"
                        and len(instruction.operands) == 1
                        and instruction.operands[0].type == arm_const.ARM_OP_REG
                    ):
                        target_register = instruction.reg_name(
                            instruction.operands[0].reg
                        )
                        if target_register in {f"r{index}" for index in range(8)}:
                            terminal_indirect_branches.append(
                                {
                                    "instruction_offset": address - symbol.address,
                                    "target_register": target_register,
                                    "proof": "terminal_aapcs_argument_register",
                                }
                            )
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
        alternate_addresses = {item.address for item in symbol.alternate_entries}
        for idiom in direct_call_idioms:
            branch_address = symbol.address + int(
                idiom["branch_instruction_offset"]
            )
            if branch_address in control_targets or branch_address in alternate_addresses:
                fail(
                    "A32 MOV-lr-PC direct-call branch has an alternate entry"
                )
                break
            targets.add(idiom.pop("_target"))

    tail_edges: list[dict[str, Any]] = []
    if error is None and pending_tail_targets:
        tail_edges, admitted_tail_targets = _prove_direct_tail_entries(
            entries=entries,
            pending=pending_tail_targets,
            alternate_entry_addresses={
                item.address for item in symbol.alternate_entries
            },
        )
        targets.update(admitted_tail_targets)

    if error is None:
        for table in jump_tables:
            if table.get("kind") != "a32_add_pc_branch_veneers":
                continue
            protected = {
                int(table["bound_instruction_offset"]),
                int(table["instruction_offset"]),
                int(table["default_target"]) - symbol.address,
                *(int(item) for item in table["target_offsets"]),
            }
            incoming = sorted(
                offset
                for offset in protected
                if symbol.address + offset in control_targets
            )
            if incoming:
                fail(
                    "A32 jump-table compare/dispatch/veneer has an alternate "
                    f"control-flow entry at offset {incoming[0]}"
                )
                break

    if error is None:
        pic_global_references = _prove_indexed_pc_got_references(
            entries=entries,
            roles=roles,
            role_evidence=role_evidence,
            body=body,
            function_start=symbol.address,
            control_targets=control_targets,
            address_relocations=address_relocations,
            address_names=address_names,
            capstone=capstone,
            arm_const=arm_const,
        )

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

    if error is None:
        for marker in mappings:
            if (
                marker.kind not in {"a", "t"}
                or not symbol.address <= marker.address < end
            ):
                continue
            expected_mode = "thumb" if marker.kind == "t" else "arm"
            if instruction_starts.get(marker.address) != expected_mode:
                fail(
                    f"{expected_mode} mapping symbol at 0x{marker.address:x} "
                    "is not a reachable instruction boundary"
                )
                break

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
        "identity": _candidate_entry_evidence(symbol)["identity"],
        "boundary": {
            "source": symbol.boundary_source,
            "section_index": symbol.section_index,
            "section_offset": section_offset,
            "size": symbol.size,
        },
        "entry_mode": mode if symbol.thumb is not None else "unknown",
        "entry_mode_proof": _entry_mode_proof(symbol, mappings),
        "decoder_contract": _decoder_contract(
            symbol=symbol,
            mappings=mappings,
            architecture=architecture,
            selected_mode=mode,
            capstone_features=sorted(capstone_features),
            admitted=error is None,
        ),
        "ownership": _candidate_ownership_contract(symbol),
        "unwind": symbol.unwind,
        "jump_tables": jump_tables,
        "direct_call_idioms": sorted(
            (
                {key: value for key, value in item.items() if key != "_target"}
                for item in direct_call_idioms
            ),
            key=lambda item: int(item["producer_instruction_offset"]),
        ),
        "direct_tail_edges": tail_edges,
        "terminal_indirect_branches": terminal_indirect_branches,
        "stack_returns": stack_returns,
        "pic_global_references": pic_global_references,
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


def _prove_indexed_pc_got_references(
    *,
    entries: list[_Entry],
    roles: list[str | None],
    role_evidence: list[str | None],
    body: bytes,
    function_start: int,
    control_targets: set[int],
    address_relocations: dict[int, _RelocationEvidence],
    address_names: dict[int, str],
    capstone: Any,
    arm_const: Any,
) -> list[dict[str, Any]]:
    """Prove literal-offset plus indexed-PC GOT address materialization.

    This recognizes the common ARM PIC pair without treating arbitrary indexed
    PC memory as a global.  The offset-producing load and consumer must be in
    one uninterrupted fall-through run, the literal must be owned data, and the
    computed slot must carry an exact supported ELF relocation.
    """

    instructions = sorted(
        (item for item in entries if item.kind == "instruction"),
        key=lambda item: item.address,
    )
    result: list[dict[str, Any]] = []
    for consumer_index, consumer in enumerate(instructions):
        instruction = consumer.instruction
        if instruction is None or instruction.mnemonic.lower() != "ldr":
            continue
        if instruction.writeback or _instruction_is_conditional(instruction, arm_const):
            continue
        if len(instruction.operands) != 2:
            continue
        destination, memory = instruction.operands
        if (
            destination.type != arm_const.ARM_OP_REG
            or memory.type != arm_const.ARM_OP_MEM
            or memory.mem.base != arm_const.ARM_REG_PC
            or not memory.mem.index
            or int(getattr(memory.shift, "type", 0))
            or int(getattr(memory.shift, "value", 0))
            or _memory_width(instruction) != 4
        ):
            continue
        index_register = instruction.reg_name(memory.mem.index)

        producer_index: int | None = None
        for candidate_index in range(consumer_index - 1, -1, -1):
            candidate = instructions[candidate_index]
            candidate_instruction = candidate.instruction
            if candidate_instruction is None:
                continue
            _, written = _instruction_register_access(candidate_instruction)
            if index_register not in written:
                continue
            producer_index = candidate_index
            break
        if producer_index is None:
            continue
        producer = instructions[producer_index]
        producer_instruction = producer.instruction
        if (
            producer_instruction is None
            or producer_instruction.mnemonic.lower() != "ldr"
            or producer.mode != consumer.mode
            or producer_instruction.writeback
            or _instruction_is_conditional(producer_instruction, arm_const)
            or len(producer_instruction.operands) != 2
        ):
            continue
        producer_destination, producer_memory = producer_instruction.operands
        if (
            producer_destination.type != arm_const.ARM_OP_REG
            or producer_instruction.reg_name(producer_destination.reg) != index_register
            or producer_memory.type != arm_const.ARM_OP_MEM
            or producer_memory.mem.base != arm_const.ARM_REG_PC
            or producer_memory.mem.index
            or _memory_width(producer_instruction) != 4
        ):
            continue

        between = instructions[producer_index + 1 : consumer_index]
        if any(
            item.instruction is None
            or item.instruction.group(capstone.CS_GRP_CALL)
            or item.instruction.group(capstone.CS_GRP_JUMP)
            for item in between
        ):
            continue
        if any(
            index_register in _instruction_register_access(item.instruction)[0]
            for item in between
            if item.instruction is not None
        ):
            continue
        if any(
            producer.address < target <= consumer.address
            for target in control_targets
        ):
            continue

        destination_register = instruction.reg_name(destination.reg)
        if destination_register != index_register:
            offset_live = False
            for later in instructions[consumer_index + 1 :]:
                if later.instruction is None:
                    continue
                read, written = _instruction_register_access(later.instruction)
                if index_register in read:
                    offset_live = True
                    break
                if index_register in written:
                    break
            if offset_live:
                continue

        literal_address = _pc_literal_address(
            producer_instruction, producer.mode, arm_const
        )
        if literal_address is None:
            continue
        literal_offset = literal_address - function_start
        if (
            literal_offset < 0
            or literal_offset + 4 > len(body)
            or any(role != "data" for role in roles[literal_offset : literal_offset + 4])
        ):
            continue
        offset_value = int.from_bytes(
            body[literal_offset : literal_offset + 4], "little", signed=False
        )
        pipeline_pc = (
            (consumer.address + 4) & ~3
            if consumer.mode == "thumb"
            else consumer.address + 8
        )
        slot_address = (
            pipeline_pc + offset_value + int(memory.mem.disp)
        ) & 0xFFFFFFFF
        relocation = address_relocations.get(slot_address)
        if (
            relocation is None
            or relocation.type_name not in _GOT_ADDRESS_RELOCATIONS
            or relocation.target_section not in {".got", ".got.plt"}
            or relocation.address % 4
        ):
            continue
        symbol = relocation.symbol
        resolution = "relocation_symbol"
        if relocation.type_name == "R_ARM_RELATIVE":
            if relocation.symbol is not None or relocation.addend is None:
                continue
            symbol = address_names.get(relocation.addend & ~1)
            resolution = "relative_addend_exact_symbol"
        if not symbol:
            continue

        for offset in range(literal_offset, literal_offset + 4):
            role_evidence[offset] = "relocation_backed_got_offset"
        result.append(
            {
                "kind": "pc_indexed_got_address",
                "producer_instruction_offset": producer.address - function_start,
                "consumer_instruction_offset": consumer.address - function_start,
                "literal_offset": literal_offset,
                "literal_size": 4,
                "destination_register": destination_register,
                "index_register": index_register,
                "pipeline_pc_rule": (
                    "thumb_align_pc_plus_4"
                    if consumer.mode == "thumb"
                    else "a32_pc_plus_8"
                ),
                "slot_section": relocation.target_section,
                "slot_section_offset": relocation.target_section_offset,
                "relocation_type": relocation.type_name,
                "symbol": symbol,
                "symbol_resolution": resolution,
                "proof": "fallthrough_literal_offset_and_exact_elf_relocation",
            }
        )
    return sorted(
        result,
        key=lambda item: (
            int(item["consumer_instruction_offset"]),
            str(item["symbol"]),
        ),
    )


def _seed_confidence(source: str) -> str:
    if source.startswith(("initializer_relocation:", "relocated_code_pointer:")):
        return "exact_elf_relocation"
    if source.startswith("arm_exidx"):
        return "exact_ehabi_entry"
    if source == "direct_call":
        return "exact_direct_control_edge"
    if source == "abi_transparent_direct_tail":
        return "exact_aapcs_tail_edge"
    if source == "balanced_aapcs_direct_tail":
        return "exact_aapcs_tail_edge"
    if source == "a32_mov_lr_pc_direct_call":
        return "exact_legacy_direct_call_edge"
    if source in {"symbol", "zero_sized_symbol"}:
        return "exact_symbol_table_entry"
    return "exact_structural_evidence"


def _instruction_register_access(instruction: Any) -> tuple[set[str], set[str]]:
    try:
        raw_read, raw_written = instruction.regs_access()
    except Exception:
        return set(), set()
    return (
        {instruction.reg_name(register) for register in raw_read},
        {instruction.reg_name(register) for register in raw_written},
    )


def _a32_mov_lr_pc_call_predecessor(
    *,
    entries: list[_Entry],
    branch_address: int,
    arm_const: Any,
) -> int | None:
    """Recognize the old A32 two-instruction spelling of a direct call."""

    instructions = [item for item in entries if item.kind == "instruction"]
    if len(instructions) < 2:
        return None
    producer = instructions[-2]
    branch = instructions[-1]
    if (
        producer.instruction is None
        or branch.instruction is None
        or producer.mode != "arm"
        or branch.mode != "arm"
        or producer.address + producer.size != branch_address
        or branch.address != branch_address
        or producer.size != 4
        or branch.size != 4
        or producer.instruction.mnemonic.lower() != "mov"
        or _instruction_is_conditional(producer.instruction, arm_const)
        or len(producer.instruction.operands) != 2
    ):
        return None
    destination, source = producer.instruction.operands
    if (
        destination.type != arm_const.ARM_OP_REG
        or source.type != arm_const.ARM_OP_REG
        or producer.instruction.reg_name(destination.reg) != "lr"
        or producer.instruction.reg_name(source.reg) != "pc"
        or bool(producer.instruction.writeback)
    ):
        return None
    return producer.address


def _prove_direct_tail_entries(
    *,
    entries: list[_Entry],
    pending: list[dict[str, Any]],
    alternate_entry_addresses: set[int],
) -> tuple[list[dict[str, Any]], set[_DiscoveredTarget]]:
    """Admit only direct tail edges that preserve complete AAPCS entry state.

    This deliberately recognizes leaf tail thunks, not general epilogues. A
    write anywhere in the candidate to SP, LR, or an AAPCS32 callee-saved
    register leaves the target as cold/shared-fragment evidence until a
    path-sensitive frame proof exists.
    """

    protected = {"sp", "lr", *(f"r{number}" for number in range(4, 12))}
    written: set[str] = set()
    for entry in entries:
        if entry.kind != "instruction" or entry.instruction is None:
            continue
        instruction = entry.instruction
        _, instruction_writes = _instruction_register_access(instruction)
        written.update(str(item).lower() for item in instruction_writes)
        # Capstone does not consistently include writeback bases or register
        # list destinations in regs_access() for ARM multi-access aliases.
        for operand in getattr(instruction, "operands", []):
            if not int(getattr(operand, "access", 0)) & 2:
                continue
            try:
                written.add(str(instruction.reg_name(operand.reg)).lower())
            except (AttributeError, TypeError):
                continue
        if getattr(instruction, "writeback", False) and instruction.operands:
            try:
                written.add(
                    str(instruction.reg_name(instruction.operands[0].reg)).lower()
                )
            except (AttributeError, TypeError):
                pass
    clobbered = sorted(written & protected)
    instructions = sorted(
        (
            item
            for item in entries
            if item.kind == "instruction" and item.instruction is not None
        ),
        key=lambda item: item.address,
    )
    admitted: set[_DiscoveredTarget] = set()
    records: list[dict[str, Any]] = []
    for item in sorted(
        pending,
        key=lambda value: (
            int(value["instruction_offset"]),
            str(value["target_section"]),
            int(value["target_section_offset"]),
        ),
    ):
        target = item["target"]
        frame_proof = _balanced_tail_epilogue_proof(
            instructions,
            branch_address=int(item["_branch_address"]),
            alternate_entry_addresses=alternate_entry_addresses,
        )
        accepted = not clobbered or frame_proof is not None
        if accepted:
            admitted.add(
                replace(
                    target,
                    source=(
                        "balanced_aapcs_direct_tail"
                        if frame_proof is not None
                        else target.source
                    ),
                )
            )
        records.append(
            {
                "instruction_offset": int(item["instruction_offset"]),
                "target_section_index": int(target.section_index),
                "target_section": str(item["target_section"]),
                "target_section_offset": int(item["target_section_offset"]),
                "target_symbol": _hidden_name(
                    str(item["target_section"]),
                    int(item["target_section_offset"]),
                ),
                "target_identity_kind": (
                    "function_entry" if accepted else "stateful_code_fragment"
                ),
                "target_mode": str(item["mode"]),
                "status": (
                    "function_entry" if accepted else "cold_or_shared_fragment"
                ),
                "proof": (
                    (
                        "whole_candidate_aapcs_tail_state_transparent_v1"
                        if not clobbered
                        else "canonical_balanced_aapcs_tail_epilogue_v1"
                    )
                    if accepted
                    else "aapcs_tail_state_not_transparent"
                ),
                "protected_registers": sorted(protected),
                "clobbered_protected_registers": (
                    [] if accepted else clobbered
                ),
                "observed_protected_register_writes": clobbered,
                "frame_proof": frame_proof,
            }
        )
    return records, admitted


def _balanced_tail_epilogue_proof(
    instructions: list[_Entry],
    *,
    branch_address: int,
    alternate_entry_addresses: set[int],
) -> dict[str, Any] | None:
    """Prove one canonical saved-register frame is restored before a tail B."""

    if alternate_entry_addresses:
        return None
    by_address = {item.address: index for index, item in enumerate(instructions)}
    branch_index = by_address.get(branch_address)
    if branch_index is None or branch_index < 2 or not instructions:
        return None
    first = instructions[0]
    branch = instructions[branch_index]
    if first.address >= branch_address or branch.instruction is None:
        return None
    push_registers = _multi_stack_registers(first, store=True)
    pop = instructions[branch_index - 1]
    pop_registers = _multi_stack_registers(pop, store=False)
    if (
        push_registers is None
        or pop_registers is None
        or push_registers != pop_registers
        or "lr" not in push_registers
        or "pc" in pop_registers
    ):
        return None

    allocation = 0
    release = 0
    if len(instructions) > 1:
        allocation = _stack_adjustment(instructions[1], subtract=True) or 0
    before_pop = instructions[branch_index - 2]
    release = _stack_adjustment(before_pop, subtract=False) or 0
    if allocation != release:
        return None
    return {
        "entry_instruction_offset": 0,
        "saved_registers": push_registers,
        "local_stack_bytes": allocation,
        "restore_instruction_offset": pop.address - first.address,
        "proof": "matching_entry_push_local_delta_and_prebranch_pop",
    }


def _multi_stack_registers(
    entry: _Entry,
    *,
    store: bool,
) -> list[str] | None:
    instruction = entry.instruction
    if instruction is None or _instruction_is_conditional(instruction, None):
        return None
    mnemonic = instruction.mnemonic.lower().replace(".w", "")
    expected = {"push", "stmdb"} if store else {"pop", "ldm", "ldmia"}
    if mnemonic not in expected:
        return None
    names: list[str] = []
    for operand in instruction.operands:
        try:
            name = str(instruction.reg_name(operand.reg)).lower()
        except (AttributeError, TypeError):
            continue
        if name == "sp":
            continue
        names.append({"sb": "r9", "sl": "r10", "fp": "r11"}.get(name, name))
    return names or None


def _stack_adjustment(entry: _Entry, *, subtract: bool) -> int | None:
    instruction = entry.instruction
    if instruction is None or _instruction_is_conditional(instruction, None):
        return None
    mnemonic = instruction.mnemonic.lower().replace(".w", "")
    if mnemonic != ("sub" if subtract else "add") or len(instruction.operands) != 3:
        return None
    destination, source, amount = instruction.operands
    try:
        if (
            instruction.reg_name(destination.reg) != "sp"
            or instruction.reg_name(source.reg) != "sp"
        ):
            return None
        value = int(amount.imm)
    except (AttributeError, TypeError):
        return None
    return value if value > 0 and value % 4 == 0 else None


def _candidate_entry_evidence(symbol: _Symbol) -> dict[str, Any]:
    boundary = {
        "source": symbol.boundary_source,
        "section_index": symbol.section_index,
        "size": symbol.size,
    }
    if symbol.section_offset is not None:
        boundary["section_offset"] = symbol.section_offset
    return {
        "identity": {
            "kind": symbol.identity_source,
            "seed_sources": list(symbol.seed_sources),
            "seeds": [
                {
                    "source": source,
                    "confidence": _seed_confidence(source),
                }
                for source in symbol.seed_sources
            ],
        },
        "boundary": boundary,
        "entry_mode": (
            "thumb" if symbol.thumb else "arm"
        ) if symbol.thumb is not None else "unknown",
        "ownership": _candidate_ownership_contract(symbol),
        "state_conflicts": list(symbol.state_conflicts),
    }


def _candidate_ownership_contract(symbol: _Symbol) -> dict[str, Any]:
    section_offset = symbol.section_offset
    if section_offset is None:
        section_offset = 0
    entries = [
        {
            "name": symbol.name,
            "offset": 0,
            "mode": (
                "thumb" if symbol.thumb else "arm"
            ) if symbol.thumb is not None else "unknown",
            "kind": "primary_function_entry",
            "exported": symbol.exported,
            "seed_sources": list(symbol.seed_sources),
            "isa_state_proofs": [
                proof.to_dict() for proof in symbol.isa_state_proofs
            ],
        },
        *[
            {
                "name": entry.name,
                "offset": entry.address - symbol.address,
                "mode": (
                    "thumb" if entry.thumb else "arm"
                ) if entry.thumb is not None else "unknown",
                "kind": entry.kind,
                "exported": entry.exported,
                "seed_sources": list(entry.seed_sources),
                "isa_state_proofs": [
                    proof.to_dict() for proof in entry.isa_state_proofs
                ],
            }
            for entry in symbol.alternate_entries
        ],
    ]
    identity = (
        f"{symbol.section_index}:{section_offset}:{symbol.size}:"
        + ",".join(
            (
                f"{item['offset']}:{item['mode']}:{item['name']}:"
                + "+".join(
                    str(proof.get("entry_digest", ""))
                    for proof in item["isa_state_proofs"]
                )
            )
            for item in entries
        )
    )
    return {
        "contract": (
            "multi_entry_group" if symbol.alternate_entries else "exclusive_function"
        ),
        "group_id": "exec-group-" + hashlib.sha256(
            identity.encode("utf-8")
        ).hexdigest()[:20],
        "translated_once": True,
        "entry_count": len(entries),
        "entries": entries,
    }


def _bounded_thumb_jump_table(
    *,
    instruction: Any,
    preceding: list[_Entry],
    body: bytes,
    function_start: int,
    function_end: int,
    capstone: Any,
    arm_const: Any,
) -> dict[str, Any] | None:
    """Recover the common CMP/BHI + TBB/TBH shape with exact bounds.

    The two immediately preceding reachable instructions must compare the same
    index register against an immediate maximum and branch unsigned-higher to
    a direct default target.  That makes the number of table entries explicit;
    bytes outside the proven table are never interpreted as destinations.
    """

    if len(preceding) != 2 or any(item.instruction is None for item in preceding):
        return None
    compare = preceding[0].instruction
    guard = preceding[1].instruction
    if compare.mnemonic.lower().replace(".w", "") != "cmp":
        return None
    guard_mnemonic = guard.mnemonic.lower().replace(".w", "")
    if guard_mnemonic not in {"bhi", "bhs", "bcs"}:
        return None
    if len(compare.operands) != 2:
        return None
    index_operand, bound_operand = compare.operands
    if (
        index_operand.type != arm_const.ARM_OP_REG
        or bound_operand.type != arm_const.ARM_OP_IMM
    ):
        return None
    if len(instruction.operands) != 1:
        return None
    memory = instruction.operands[0]
    if (
        memory.type != arm_const.ARM_OP_MEM
        or memory.mem.base != arm_const.ARM_REG_PC
        or memory.mem.index != index_operand.reg
        or memory.mem.disp != 0
    ):
        return None
    guard_target = _direct_control_target(guard, capstone, arm_const)
    if guard_target is None:
        return None
    guard_target &= ~1
    if not function_start <= guard_target < function_end:
        return None
    maximum = int(bound_operand.imm)
    entry_count = maximum + 1 if guard_mnemonic == "bhi" else maximum
    if not 1 <= entry_count <= 4096:
        return None
    width = 1 if instruction.mnemonic.lower() == "tbb" else 2
    table_address = int(instruction.address) + 4
    table_size = entry_count * width
    table_offset = table_address - function_start
    if table_offset < 0 or table_offset + table_size > len(body):
        return None
    raw = body[table_offset:table_offset + table_size]
    targets = [
        table_address
        + 2
        * int.from_bytes(raw[offset:offset + width], "little", signed=False)
        for offset in range(0, len(raw), width)
    ]
    if any(
        target & 1
        or not function_start <= target < function_end
        or table_address <= target < table_address + table_size
        for target in targets
    ):
        return None
    index_register = instruction.reg_name(index_operand.reg)
    return {
        "kind": instruction.mnemonic.lower(),
        "instruction_offset": int(instruction.address) - function_start,
        "index_register": index_register,
        "guard": guard_mnemonic,
        "maximum_index": maximum,
        "entry_count": entry_count,
        "entry_width": width,
        "table_address": table_address,
        "table_offset": table_offset,
        "table_size": table_size,
        "default_target": guard_target,
        "targets": targets,
        "target_offsets": [target - function_start for target in targets],
        "bounds_proof": "immediate_unsigned_guard_on_same_index_register",
    }


def _bounded_a32_add_jump_table(
    *,
    instruction: Any,
    preceding: list[_Entry],
    body: bytes,
    function_start: int,
    function_end: int,
    capstone: Any,
    arm_const: Any,
) -> dict[str, Any] | None:
    """Recover exact CMP/ADDls-PC A32 direct-branch veneer tables.

    A32 reads PC as the dispatch address plus eight, so index zero enters the
    first four-byte veneer after the default instruction.  Every veneer must
    be one unconditional direct branch to an in-range, non-table target.  The
    caller separately rejects any alternate entry into the compare,
    dispatcher, default veneer, or case veneers.
    """

    if len(preceding) != 1 or preceding[0].instruction is None:
        return None
    compare = preceding[0].instruction
    if (
        int(compare.address) + int(compare.size) != int(instruction.address)
        or compare.mnemonic.lower() != "cmp"
        or _instruction_is_conditional(compare, arm_const)
        or len(compare.operands) != 2
    ):
        return None
    index_operand, bound_operand = compare.operands
    operands = instruction.operands
    if (
        len(operands) != 3
        or operands[0].type != arm_const.ARM_OP_REG
        or operands[0].reg != arm_const.ARM_REG_PC
        or operands[1].type != arm_const.ARM_OP_REG
        or operands[1].reg != arm_const.ARM_REG_PC
        or operands[2].type != arm_const.ARM_OP_REG
        or operands[2].reg != index_operand.reg
        or operands[2].shift.type != arm_const.ARM_SFT_LSL
        or int(operands[2].shift.value) != 2
        or index_operand.type != arm_const.ARM_OP_REG
        or bound_operand.type != arm_const.ARM_OP_IMM
    ):
        return None
    maximum = int(bound_operand.imm)
    entry_count = maximum + 1
    if not 1 <= entry_count <= 4096:
        return None
    dispatch_address = int(instruction.address)
    default_target = dispatch_address + 4
    table_address = dispatch_address + 8
    table_size = entry_count * 4
    if table_address + table_size > function_end:
        return None

    decoder = capstone.Cs(
        capstone.CS_ARCH_ARM,
        capstone.CS_MODE_ARM | capstone.CS_MODE_LITTLE_ENDIAN,
    )
    decoder.detail = True
    resolved_targets: list[int] = []
    veneer_addresses: list[int] = []
    for ordinal in range(entry_count):
        veneer = table_address + ordinal * 4
        offset = veneer - function_start
        decoded = list(decoder.disasm(body[offset : offset + 4], veneer, count=1))
        if len(decoded) != 1:
            return None
        branch = decoded[0]
        target = _direct_control_target(branch, capstone, arm_const)
        if (
            int(branch.address) != veneer
            or int(branch.size) != 4
            or branch.mnemonic.lower() != "b"
            or _instruction_is_conditional(branch, arm_const)
            or target is None
        ):
            return None
        target &= ~1
        if (
            not function_start <= target < function_end
            or table_address <= target < table_address + table_size
        ):
            return None
        veneer_addresses.append(veneer)
        resolved_targets.append(target)

    return {
        "kind": "a32_add_pc_branch_veneers",
        "instruction_offset": dispatch_address - function_start,
        "bound_instruction_offset": int(compare.address) - function_start,
        "index_register": instruction.reg_name(index_operand.reg),
        "guard": "addls_condition",
        "maximum_index": maximum,
        "entry_count": entry_count,
        "entry_width": 4,
        "table_address": table_address,
        "table_offset": table_address - function_start,
        "table_size": table_size,
        "default_target": default_target,
        "targets": veneer_addresses,
        "target_offsets": [item - function_start for item in veneer_addresses],
        "resolved_targets": resolved_targets,
        "resolved_target_offsets": [
            item - function_start for item in resolved_targets
        ],
        "bounds_proof": "adjacent_cmp_and_addls_same_index_register",
        "target_proof": "complete_in_range_unconditional_a32_branch_veneers",
    }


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
                register_shift_types = {
                    int(getattr(arm_const, name, -1))
                    for name in (
                        "ARM_SFT_ASR_REG",
                        "ARM_SFT_LSL_REG",
                        "ARM_SFT_LSR_REG",
                        "ARM_SFT_ROR_REG",
                        "ARM_SFT_RRX_REG",
                    )
                }
                if shift_type in register_shift_types:
                    shift_register = instruction.reg_name(shift_value)
                    if not shift_register:
                        raise ValueError(
                            "Capstone returned an invalid ARM shift register"
                        )
                    register["shift_register"] = shift_register
                else:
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
                "scale": (
                    -1 if bool(getattr(operand, "subtracted", False)) else 1
                ) * int(getattr(operand.mem, "scale", 1) or 1),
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
            operands.append(_stable_arm_operand(operand, arm_const))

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


def _stable_arm_operand(operand: Any, arm_const: Any) -> dict[str, Any]:
    """Serialize uncommon Capstone ARM operands without object identities.

    Capstone's default ``str(ArmOp)`` is inherited from ``object`` and embeds a
    process address.  Coprocessor instructions such as the WMMX unwind helpers
    therefore made otherwise identical scan packets differ between workers.
    Preserve the bounded architectural value for known uncommon operand kinds
    and retain only the numeric Capstone kind for a future unknown kind.
    """

    operand_type = int(operand.type)
    typed_values = (
        ("ARM_OP_CIMM", "coprocessor_register", "imm"),
        ("ARM_OP_PIMM", "coprocessor", "imm"),
        ("ARM_OP_SETEND", "setend", "setend"),
        ("ARM_OP_SYSREG", "system_register", "reg"),
    )
    for constant_name, type_name, value_name in typed_values:
        if operand_type == int(getattr(arm_const, constant_name, -1)):
            return {
                "type": type_name,
                "value": int(getattr(operand, value_name)),
            }
    return {
        "type": "other",
        "capstone_operand_type": operand_type,
    }


def _pc_literal_address(
    instruction: Any, mode: str | None, arm_const: Any
) -> int | None:
    for operand in instruction.operands:
        if operand.type != arm_const.ARM_OP_MEM or not operand.mem.base:
            continue
        if instruction.reg_name(operand.mem.base) != "pc":
            continue
        # A literal load has PC plus a constant displacement.  Register-indexed
        # PC addressing is a PIC/GOT or dispatch idiom whose effective address
        # depends on runtime state; treating pipeline-PC alone as its address
        # falsely claims reachable instructions as embedded data.
        if operand.mem.index:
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


def _stack_return_details(
    instruction: Any, arm_const: Any
) -> dict[str, Any] | None:
    """Prove bounded A32 loads that restore the PC from the active stack."""

    result: dict[str, Any] | None = None
    if (
        instruction.id == getattr(arm_const, "ARM_INS_LDR", -1)
        and instruction.writeback
        and len(instruction.operands) == 3
    ):
        destination, memory, update = instruction.operands
        if (
            destination.type == arm_const.ARM_OP_REG
            and instruction.reg_name(destination.reg) == "pc"
            and memory.type == arm_const.ARM_OP_MEM
            and instruction.reg_name(memory.mem.base) == "sp"
            and not memory.mem.index
            and int(memory.mem.disp) == 0
            and update.type == arm_const.ARM_OP_IMM
        ):
            stack_delta = int(update.imm)
            if stack_delta > 0 and stack_delta % 4 == 0:
                result = {
                    "kind": "post_indexed_stack_return",
                    "stack_delta": stack_delta,
                    "source_load_width": 4,
                    "return_address_source": "stack_pointer",
                }
    elif (
        instruction.id == getattr(arm_const, "ARM_INS_LDM", -1)
        and instruction.writeback
        and len(instruction.operands) == 2
    ):
        base, destination = instruction.operands
        if (
            base.type == arm_const.ARM_OP_REG
            and instruction.reg_name(base.reg) == "sp"
            and destination.type == arm_const.ARM_OP_REG
            and instruction.reg_name(destination.reg) == "pc"
        ):
            # LDMIA sp!, {pc} is exactly one ascending word load followed by a
            # four-byte SP update.  Multi-register/context restores remain
            # indirect control flow until their full runtime contract is known.
            result = {
                "kind": "load_multiple_stack_return",
                "stack_delta": 4,
                "source_load_width": 4,
                "return_address_source": "stack_pointer",
                "registers_restored": ["pc"],
                "addressing_mode": "increment_after",
            }
    if result is None:
        return None
    condition = _arm_condition_name(instruction, arm_const)
    if condition not in {None, "al"}:
        result["condition"] = condition
        result["fallthrough_preserves_stack"] = True
    return result


def _arm_condition_name(instruction: Any, arm_const: Any) -> str | None:
    condition = int(getattr(instruction, "cc", 0))
    invalid = int(getattr(arm_const, "ARM_CC_INVALID", 0))
    if condition == invalid:
        return None
    for name in (
        "EQ", "NE", "HS", "LO", "MI", "PL", "VS", "VC",
        "HI", "LS", "GE", "LT", "GT", "LE", "AL",
    ):
        if condition == int(getattr(arm_const, f"ARM_CC_{name}", -1)):
            return name.lower()
    return None


def _is_return_instruction(instruction: Any, arm_const: Any) -> bool:
    mnemonic = instruction.mnemonic.lower().replace(".w", "")
    operands = instruction.op_str.lower().replace(" ", "")
    return (
        (mnemonic.startswith("bx") and operands == "lr")
        or (mnemonic.startswith("mov") and operands.startswith("pc,lr"))
        or (mnemonic.startswith("pop") and "pc" in operands)
        or _stack_return_details(instruction, arm_const) is not None
    )


def _writes_pc_indirectly(instruction: Any, arm_const: Any) -> bool:
    mnemonic = instruction.mnemonic.lower()
    if _is_return_instruction(instruction, arm_const):
        return False
    if mnemonic in {"tbb", "tbh"}:
        return True
    # Capstone reports the architectural PC as written by every direct
    # conditional branch.  That is a control-flow write, but it is not an
    # indirect edge: the immediate target was already recovered above.  Keep
    # this predicate for register/memory-to-PC forms only so an ordinary BNE
    # loop does not poison the function's target-set proof.
    base = mnemonic.replace(".w", "")
    if base in {"b", "bl", "cbz", "cbnz"} or _is_conditional_branch(base):
        return False
    if base == "blx" and any(
        operand.type == getattr(arm_const, "ARM_OP_IMM", -1)
        for operand in instruction.operands
    ):
        return False
    try:
        _, written = instruction.regs_access()
        if getattr(arm_const, "ARM_REG_PC", -1) in written:
            return True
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
    module_id: str,
    symbol: str | None,
    status: str,
    reason: str,
    *,
    entry_evidence: dict[str, Any] | None = None,
) -> dict[str, Any]:
    result = {
        "schema_version": 1,
        "module_id": module_id,
        "function_id": f"{module_id}:{symbol}" if symbol else None,
        "symbol": symbol,
        "status": status,
        "reason": reason,
    }
    if entry_evidence is not None:
        result["entry_evidence"] = entry_evidence
    return result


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

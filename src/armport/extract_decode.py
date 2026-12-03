"""Reachable ARM/Thumb discovery and bounded decode helpers."""

from __future__ import annotations

import hashlib
from dataclasses import replace
from typing import Any

from .extract_elf import _mapping_kind_at, _section_containing
from .extract_isa import _decoder_contract, _entry_mode_proof
from .extract_models import (
    _DecodedFunction,
    _DiscoveredTarget,
    _Entry,
    _IsaStateProof,
    _Mapping,
    _RelocationEvidence,
    _Symbol,
)
from .extract_switch import relative_switch, thumb_relative_switch
from .extract_constants import PathConstants

_KNOWN_NORETURN_CALLS = {
    "__assert",
    "__assert2",
    "__cxa_call_unexpected",
    "__cxa_rethrow",
    "__cxa_throw",
    "_Exit",
    "_ZSt9terminatev",
    "_ZSt10unexpectedv",
    "_ZN10__cxxabiv111__terminateEPFvvE",
    "_ZN10__cxxabiv112__unexpectedEPFvvE",
    "__stack_chk_fail",
    "_exit",
    "abort",
    "exit",
    "longjmp",
    "quick_exit",
    "siglongjmp",
    "_Unwind_Resume",
    "_Unwind_Resume_or_Rethrow",
}


_GOT_ADDRESS_RELOCATIONS = {
    "R_ARM_ABS32",
    "R_ARM_GLOB_DAT",
    "R_ARM_JUMP_SLOT",
    "R_ARM_RELATIVE",
    "R_ARM_TARGET1",
}


_ARM_V8_ARCH_VALUES = {14, 15, 16, 17, 18, 19, 20, 21, 22}


def _known_noreturn_call(target_name: str | None) -> bool:
    return known_noreturn_call(target_name)


def known_noreturn_call(target_name: str | None) -> bool:
    """Return whether an exact ABI/runtime call contract does not return."""

    return bool(
        target_name
        and _base_symbol_name(str(target_name)) in _KNOWN_NORETURN_CALLS
    )


def proved_noreturn_function(exits: dict[str, Any]) -> bool:
    """Recognize the extraction proof used for opaque terminal boundaries."""
    return (
        exits.get('proved_noreturn') is True
        and exits.get('proof') == 'all_reachable_exits_are_exact_noreturn_calls_or_tails'
        and exits.get('return_instruction_offsets') == []
        and exits.get('other_exit_instruction_offsets') == []
        and bool(exits.get('noreturn_instruction_offsets'))
    )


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


def _hidden_name(section: str, section_offset: int) -> str:
    digest = hashlib.sha256(
        f"{section}:{section_offset}".encode("utf-8")
    ).hexdigest()[:12]
    return f"hidden_{digest}"


def _base_symbol_name(name: str) -> str:
    return name.split("@", 1)[0]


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
        from .extract_control_facts import a32_control_facts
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
    known_noreturn_addresses: set[int] | frozenset[int] | None = None,
    local_frame_exit_addresses: set[int] | frozenset[int] | None = None,
    indirect_import_calls: dict[int, dict[str, Any]] | None = None,
) -> _DecodedFunction:
    if symbol.thumb is None:
        raise ValueError("known-mode decoding requires an explicit ARM/Thumb state")
    section = elf.get_section(symbol.section_index)
    section_start = int(section["sh_addr"])
    section_offset = symbol.address - section_start
    body = section.data()[section_offset : section_offset + symbol.size]
    end = symbol.address + symbol.size
    structural_noreturn_targets = known_noreturn_addresses or set()
    local_frame_exit_targets = local_frame_exit_addresses or set()
    loaded_sections = getattr(elf, "_armport_loaded_sections_v1", None)
    if loaded_sections is None:
        loaded_sections = []
        for loaded_section in elf.iter_sections():
            loaded_start = int(loaded_section["sh_addr"])
            loaded_size = int(loaded_section["sh_size"])
            if not loaded_size or not int(loaded_section["sh_flags"]) & 0x2:
                continue
            try:
                loaded_data = loaded_section.data()
            except Exception:
                continue
            if len(loaded_data) != loaded_size:
                continue
            loaded_sections.append(
                (loaded_start, loaded_start + loaded_size, loaded_data)
            )
        setattr(elf, "_armport_loaded_sections_v1", loaded_sections)

    def read_loaded_u32(address: int) -> int | None:
        for loaded_start, loaded_end, loaded_data in loaded_sections:
            if loaded_start <= address and address + 4 <= loaded_end:
                offset = address - loaded_start
                return int.from_bytes(
                    loaded_data[offset:offset + 4], "little"
                )
        return None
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
    literal_proof_chains: list[tuple[int, int, int, int]] = []
    unreachable_after_terminal_call: list[tuple[int, str, str]] = []
    return_exits: set[int] = set()
    noreturn_exits: set[int] = set()
    other_exits: set[int] = set()
    capstone_features: set[str] = set()
    error: str | None = None
    path_failed = False
    failure_reasons: set[str] = set()

    def fail(message: str) -> None:
        nonlocal error, path_failed
        path_failed = True
        failure_reasons.add(message)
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

    def exact_shared_tail_fallthrough(
        instruction: Any | None,
        path_mode: str,
        cursor: int,
    ) -> bool:
        """Prove a bounded fallthrough into the next exact candidate entry."""

        if cursor != end or instruction is None:
            return False
        if (
            not instruction.group(capstone.CS_GRP_CALL)
            or _instruction_is_conditional(instruction, arm_const)
            or end not in symbol_by_address
        ):
            return False
        called_target = _direct_control_target(
            instruction, capstone, arm_const
        )
        if (
            called_target is None
            or symbol_by_address.get(called_target & ~1) is None
        ):
            return False
        mapping_kind = _mapping_kind_at(mappings, end)
        if mapping_kind in {"a", "t"}:
            expected_mode = "thumb" if mapping_kind == "t" else "arm"
            if expected_mode != path_mode:
                return False
        if end >= section_start + int(section["sh_size"]):
            return False
        mode_flags, selected_features = _capstone_arm_mode(
            capstone,
            path_mode=path_mode,
            architecture=architecture,
        )
        capstone_features.update(selected_features)
        probe = capstone.Cs(capstone.CS_ARCH_ARM, mode_flags)
        probe.detail = True
        probe.skipdata = False
        next_instruction = next(
            probe.disasm(section.data()[end - section_start :], end), None
        )
        valid_sizes = {2, 4} if path_mode == "thumb" else {4}
        return bool(
            next_instruction is not None
            and int(next_instruction.address) == end
            and int(next_instruction.size) in valid_sizes
        )

    def exact_noop_entry_fallthrough(
        instructions: list[Any],
        path_mode: str,
        cursor: int,
    ) -> bool:
        """Prove a side-effect-free entry veneer into the next exact entry."""

        if cursor != end or not instructions or end not in symbol_by_address:
            return False
        for item in instructions:
            if item.mnemonic == "nop":
                continue
            operands = list(getattr(item, "operands", ()))
            if (
                item.mnemonic != "mov"
                or bool(getattr(item, "update_flags", False))
                or len(operands) != 2
                or operands[0].type != arm_const.ARM_OP_REG
                or operands[1].type != arm_const.ARM_OP_REG
                or operands[0].reg != operands[1].reg
                or operands[0].reg == arm_const.ARM_REG_PC
                or getattr(operands[1].shift, "type", 0)
            ):
                return False
        mapping_kind = _mapping_kind_at(mappings, end)
        if mapping_kind in {"a", "t"}:
            expected_mode = "thumb" if mapping_kind == "t" else "arm"
            if expected_mode != path_mode:
                return False
        if end >= section_start + int(section["sh_size"]):
            return False
        mode_flags, selected_features = _capstone_arm_mode(
            capstone,
            path_mode=path_mode,
            architecture=architecture,
        )
        capstone_features.update(selected_features)
        probe = capstone.Cs(capstone.CS_ARCH_ARM, mode_flags)
        probe.detail = True
        probe.skipdata = False
        next_instruction = next(
            probe.disasm(section.data()[end - section_start :], end), None
        )
        valid_sizes = {2, 4} if path_mode == "thumb" else {4}
        return bool(
            next_instruction is not None
            and int(next_instruction.address) == end
            and int(next_instruction.size) in valid_sizes
        )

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
    # LSDA landing pads are entered by the personality routine with the frame's
    # interworking bit, so they are control-flow roots in the function's state.
    landing_pads = tuple((symbol.unwind or {}).get("landing_pads", ()))
    for pad in landing_pads:
        if not (symbol.address < pad < end):
            fail(f"landing pad 0x{pad:x} is outside the candidate range")
    control_targets.update(pad for pad in landing_pads if symbol.address < pad < end)
    worklist.extend(
        (pad, mode, "lsda_landing_pad")
        for pad in reversed(landing_pads) if symbol.address < pad < end
    )
    worklist.append((symbol.address, mode, "function_entry"))
    # A failed path blocks admission, but other independently reached paths
    # still carry useful exact entry/state evidence. Never sweep past the
    # failed instruction or invent a destination for an unresolved edge.
    while worklist:
        path_failed = False
        path_start, path_mode, path_source = worklist.pop()
        if not (symbol.address <= path_start < end):
            fail("local control-flow target is outside the candidate range")
            continue
        required_alignment = 2 if path_mode == "thumb" else 4
        if path_start % required_alignment:
            fail(
                f"{path_mode} control-flow entry at 0x{path_start:x} is not "
                f"{required_alignment}-byte aligned"
            )
            continue
        profile = _single_architecture_attribute(
            architecture, "TAG_CPU_ARCH_PROFILE"
        )
        if profile == 77 and path_mode != "thumb":
            fail("M-profile control flow cannot enter ARM state")
            continue
        relative_start = path_start - symbol.address
        existing = roles[relative_start]
        if existing == "data":
            fail(
                "control flow enters embedded data at offset "
                f"{relative_start}"
            )
            continue
        if existing == "code":
            if instruction_starts.get(path_start) != path_mode:
                fail("control flow enters the middle of an instruction")
            continue

        expected_mapping = _mapping_kind_at(mappings, path_start)
        if expected_mapping in {"a", "t"}:
            expected_mode = "thumb" if expected_mapping == "t" else "arm"
            if expected_mode != path_mode:
                fail("control-flow state conflicts with an ARM mapping symbol")
                continue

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
        last_decoded_instruction: Any | None = None
        path_instructions: list[Any] = []
        constants = PathConstants(capstone, arm_const, body, symbol.address)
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
            if not claim(
                address, size, "code",
                "lsda_landing_pad" if path_source == "lsda_landing_pad"
                else "reachable_control_flow",
            ):
                break
            decoded_any = True
            last_decoded_instruction = instruction
            path_instructions.append(instruction)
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
            if address in control_targets:
                constants.regs.clear()
            constant_reads = constants.step(instruction, path_mode)
            for read_address, read_size, producer_address in constant_reads:
                if any(role is None for role in roles[read_address-symbol.address:read_address-symbol.address+read_size]):
                    literal_proof_chains.append(
                        (producer_address, address, read_address, read_size)
                    )
                if not claim(read_address, read_size, "data", "proved_register_relative_literal"):
                    break
            if path_failed:
                break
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
            materialized_code_pointer = _pc_relative_thumb_code_pointer_target(
                entries=entries,
                body=body,
                function_start=symbol.address,
                function_end=end,
                executable_sections=executable_sections,
                control_targets=control_targets,
                capstone=capstone,
                arm_const=arm_const,
            )
            if materialized_code_pointer is not None:
                targets.add(materialized_code_pointer)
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
                _a32_pc_to_lr_call_predecessor(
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
            legacy_indirect_call = (
                _a32_indirect_load_call_target(
                    instruction=instruction,
                    entries=entries,
                    function_start=symbol.address,
                    arm_const=arm_const,
                )
                if path_mode == "arm"
                and direct_target is None
                and relocation is None
                and (address + size < end or address in (indirect_import_calls or {}))
                else None
            )
            legacy_indirect_call_offset = (
                _a32_mov_lr_pc_call_predecessor(
                    entries=entries,
                    branch_address=address,
                    arm_const=arm_const,
                )
                if legacy_indirect_call is not None
                else None
            )
            if legacy_indirect_call_offset is not None:
                direct_call_idioms.append(
                    {
                        "kind": "a32_mov_lr_pc_indirect_load_call",
                        "producer_instruction_offset": (
                            legacy_indirect_call_offset - symbol.address
                        ),
                        "branch_instruction_offset": address - symbol.address,
                        "return_instruction_offset": address + size - symbol.address,
                        **legacy_indirect_call,
                        "proof": (
                            "adjacent_unconditional_a32_mov_lr_pc_and_ldr_pc"
                        ),
                    }
                )
                import_proof = (indirect_import_calls or {}).get(address)
                if import_proof and known_noreturn_call(import_proof['symbol']):
                    direct_call_idioms[-1]['resolved_import'] = dict(import_proof)
                    direct_call_idioms[-1]['noreturn'] = True
                    noreturn_exits.add(address)
                    unreachable_after_terminal_call.append((address + size, path_mode,
                        'unreachable_after_noreturn'))
                    stopped = True
                    break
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
                if is_jump and not is_call and not symbol.address <= normalized_target < end:
                    target_section = _section_containing(executable_sections, normalized_target)
                    if target_section is not None and "plt" not in target_section[3].lower():
                        # An edge into an independently known entry proves
                        # state even when no whole-function tail ABI is known.
                        # The merge boundary must never turn this into a new
                        # function start.
                        targets.add(_DiscoveredTarget(
                            section_index=target_section[0],
                            address=normalized_target,
                            thumb=(target_mode == "thumb"),
                            source="direct_branch_state",
                            target_kind="existing_entry_state",
                        ))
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
                                ("a32_mov_lr_pc_direct_call" if entries[-2].instruction.mnemonic.lower() == "mov"
                                 else "a32_pc_to_lr_direct_call")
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
                                    "kind": ("a32_mov_lr_pc_branch_call" if entries[-2].instruction.mnemonic.lower() == "mov"
                                             else "a32_pc_to_lr_branch_call"),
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
                                        if entries[-2].instruction.mnemonic.lower() == "mov"
                                        else "adjacent_unconditional_a32_pc_to_lr_and_branch"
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
            if path_mode == "arm" and instruction.id == arm_const.ARM_INS_ADD:
                table = relative_switch(
                    entries, body, symbol.address, end, capstone, arm_const
                )
                if table is not None:
                    if not claim(table["table_address"], table["table_size"],
                                 "data", "bounded_a32_relative_jump_table"):
                        break
                    for target in sorted(set(table["targets"]), reverse=True):
                        control_targets.add(target)
                        worklist.append((target, path_mode, "bounded_a32_relative_jump_table"))
                    jump_tables.append(table)
                    stopped = True
                    break
            if (
                path_mode == "thumb"
                and instruction.id == arm_const.ARM_INS_MOV
                and len(instruction.operands) == 2
                and instruction.operands[0].type == arm_const.ARM_OP_REG
                and instruction.operands[0].reg == arm_const.ARM_REG_PC
                and instruction.operands[1].type == arm_const.ARM_OP_REG
            ):
                table = thumb_relative_switch(
                    entries, body, symbol.address, end, capstone, arm_const,
                    read_loaded_u32,
                    {
                        symbol.address,
                        *(item.address for item in symbol.alternate_entries),
                    },
                )
                if table is not None:
                    for target in sorted(set(table["targets"]), reverse=True):
                        control_targets.add(target)
                        worklist.append(
                            (
                                target,
                                path_mode,
                                "bounded_thumb_relative_jump_table",
                            )
                        )
                    jump_tables.append(table)
                    stopped = True
                    break
            if _is_return_instruction(instruction, arm_const):
                return_exits.add(address)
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
                import_proof = (indirect_import_calls or {}).get(address)
                if import_proof:
                    target_name = import_proof['symbol']
                target_is_noreturn = bool(
                    _known_noreturn_call(target_name)
                    or (
                        normalized_target is not None
                        and normalized_target in structural_noreturn_targets
                    )
                )
                target_is_frame_exit = bool(
                    normalized_target is not None
                    and normalized_target in local_frame_exit_targets
                )
                if target_is_noreturn or target_is_frame_exit:
                    if target_is_frame_exit:
                        other_exits.add(address)
                    else:
                        noreturn_exits.add(address)
                    if not _instruction_is_conditional(
                        instruction, arm_const
                    ):
                        unreachable_after_terminal_call.append(
                            (
                                address + size,
                                path_mode,
                                (
                                    "unreachable_after_local_frame_exit"
                                    if target_is_frame_exit
                                    else "unreachable_after_noreturn"
                                ),
                            )
                        )
                        if pending_it:
                            fail(
                                "noreturn call terminates inside a Thumb IT sequence"
                            )
                            break
                        stopped = True
                        break
                cursor = address + size
                continue
            if (
                legacy_call_offset is not None
                or legacy_indirect_call_offset is not None
            ):
                cursor = address + size
                continue
            unwinder_restore = (
                _a32_unwinder_register_restore(
                    entries=entries,
                    function_start=symbol.address,
                    function_end=end,
                    arm_const=arm_const,
                )
                if path_mode == "arm"
                else None
            )
            if unwinder_restore is not None:
                other_exits.add(address)
                terminal_indirect_branches.append(unwinder_restore)
                stopped = True
                break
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
                            other_exits.add(address)
                            terminal_indirect_branches.append(
                                {
                                    "instruction_offset": address - symbol.address,
                                    "target_register": target_register,
                                    "proof": "terminal_aapcs_argument_register",
                                }
                            )
                            stopped = True
                            break
                        if target_register in {"r12", "ip"}:
                            # AAPCS reserves ip for exactly this: clang's
                            # indirect (virtual) tail call loads the target
                            # into ip after the epilogue and leaves with bx ip.
                            other_exits.add(address)
                            terminal_indirect_branches.append(
                                {
                                    "instruction_offset": address - symbol.address,
                                    "target_register": "r12",
                                    "proof": "terminal_aapcs_ip_register",
                                }
                            )
                            stopped = True
                            break
                    # A source-proved external call may enter a shared
                    # virtual-dispatch load directly. The load preserves LR,
                    # registers and SP; it is a tail transfer, not a return.
                    call_sources = {"a32_mov_lr_pc_direct_call", "a32_pc_to_lr_direct_call"}
                    call_entry = (address == symbol.address
                        and symbol.boundary_source == "source_direct_dispatch_entry"
                        and bool(call_sources.intersection(symbol.seed_sources)))
                    if (path_mode == "arm" and (call_entry or any(
                            entry.address == address and call_sources.intersection(entry.seed_sources)
                            for entry in symbol.alternate_entries))):
                        load_tail = _a32_indirect_load_call_target(instruction=instruction,
                            entries=entries, function_start=symbol.address, arm_const=arm_const)
                        if load_tail is not None:
                            other_exits.add(address)
                            terminal_indirect_branches.append(dict(load_tail,
                                instruction_offset=address-symbol.address,
                                proof="terminal_a32_source_call_entry_load"))
                            stopped = True
                            break
                    fail("unresolved indirect control flow is not supported")
                    break
                if _instruction_is_conditional(instruction, arm_const):
                    cursor = address + size
                    continue
                target_name = relocation or (
                    symbol_by_address.get(normalized_target)
                    if normalized_target is not None
                    else None
                )
                if (
                    _known_noreturn_call(target_name)
                    or (
                        normalized_target is not None
                        and normalized_target in structural_noreturn_targets
                    )
                ):
                    noreturn_exits.add(address)
                elif (
                    normalized_target is None
                    or not symbol.address <= normalized_target < end
                ):
                    other_exits.add(address)
                if pending_it:
                    fail("control flow terminates inside a Thumb IT sequence")
                    break
                stopped = True
                break

            cursor = address + size
            if cursor == end:
                break

        if path_failed:
            continue
        if pending_it:
            fail("truncated Thumb IT sequence")
            continue
        if not decoded_any:
            if path_source != "function_entry":
                fail("direct control-flow target does not decode to an instruction")
            continue
        if not stopped:
            if cursor >= end:
                if exact_shared_tail_fallthrough(
                    last_decoded_instruction, path_mode, cursor
                ) or exact_noop_entry_fallthrough(
                    path_instructions, path_mode, cursor
                ):
                    other_exits.add(int(last_decoded_instruction.address))
                    stopped = True
                    continue
                fail("reachable control flow falls through the function boundary")
            else:
                fail(
                    "decoder stopped at reachable offset "
                    f"{cursor - symbol.address}"
                )

    if control_targets & it_followers:
        fail("direct control flow enters the middle of a Thumb IT sequence")

    for producer, consumer, _read_address, _read_size in literal_proof_chains:
        for target in control_targets | {
            entry.address for entry in symbol.alternate_entries
        }:
            if not producer < target <= consumer:
                continue
            alternate_data = None
            if target < consumer:
                alternate_data = _pc_literal_entry_has_exact_definition(
                    entries=entries,
                    target=target,
                    consumer=consumer,
                    read_size=_read_size,
                    roles=roles,
                    function_start=symbol.address,
                    body_size=len(body),
                    capstone=capstone,
                    arm_const=arm_const,
                )
            if alternate_data is not None:
                for literal_address in alternate_data:
                    if not claim(
                        literal_address,
                        _read_size,
                        "data",
                        "alternate_entry_pc_relative_literal",
                    ):
                        break
                continue
            fail("register-relative literal proof has an alternate control-flow entry")
            break
        if error is not None:
            break

    if error is None:
        # A return site can be reached by a later worklist path. Recheck links
        # after reachability converges so call classification does not depend
        # on traversal order. No undecoded continuation or inline data qualifies.
        ordered = sorted((item for item in entries if item.kind == "instruction"),
                         key=lambda item: item.address)
        by_address = {item.address: item for item in ordered}
        proved = {symbol.address + item["branch_instruction_offset"] for item in direct_call_idioms}
        alternate_addresses = {item.address for item in symbol.alternate_entries}
        for index, branch in enumerate(ordered):
            if (index == 0 or branch.address in proved or branch.mode != "arm"
                    or branch.instruction is None or branch.instruction.mnemonic.lower() != "b"
                    or _instruction_is_conditional(branch.instruction, arm_const)
                    or branch.address in control_targets or branch.address in alternate_addresses
                    or branch.address + 4 not in by_address
                    or by_address[branch.address+4].mode != "arm"
                    or _relocation_for_instruction(relocations,branch.address,branch.size) is not None):
                continue
            producer = _a32_pc_to_lr_call_predecessor(entries=ordered[index-1:index+1],
                branch_address=branch.address,arm_const=arm_const)
            target = _direct_control_target(branch.instruction,capstone,arm_const)
            if producer is None or target is None or symbol.address <= target < end:
                continue
            section = _section_containing(executable_sections,target)
            if section is None or "plt" in section[3].lower():
                continue
            is_mov = ordered[index-1].instruction.mnemonic.lower() == "mov"
            source = "a32_mov_lr_pc_direct_call" if is_mov else "a32_pc_to_lr_direct_call"
            direct_call_idioms.append(dict(
                _target=_DiscoveredTarget(section[0],target,False,source,"legacy_call_candidate"),
                kind="a32_mov_lr_pc_branch_call" if is_mov else "a32_pc_to_lr_branch_call",
                producer_instruction_offset=producer-symbol.address,
                branch_instruction_offset=branch.address-symbol.address,
                return_instruction_offset=branch.address+4-symbol.address,
                target_section=section[3],target_section_offset=target-section[1],target_mode="arm",
                proof="adjacent_unconditional_a32_mov_lr_pc_and_branch" if is_mov
                    else "adjacent_unconditional_a32_pc_to_lr_and_branch"))
        for idiom in direct_call_idioms:
            branch_address = symbol.address + int(
                idiom["branch_instruction_offset"]
            )
            if branch_address in control_targets or branch_address in alternate_addresses:
                fail(
                    "A32 MOV-lr-PC call transfer has an alternate entry"
                )
                break
            target = idiom.pop("_target", None)
            if target is not None:
                targets.add(target)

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

    if jump_tables:
        for table in jump_tables:
            if table.get("kind") == "thumb_relative_offset_table":
                alternate_addresses = {
                    item.address for item in symbol.alternate_entries
                }
                guard_branch = (
                    symbol.address + int(table["guard_branch_offset"])
                    if "guard_branch_offset" in table
                    else None
                )
                guard_target = (
                    symbol.address + int(table["guard_target_offset"])
                    if "guard_target_offset" in table
                    else None
                )
                protected_ranges = table["protected_ranges"]
                equivalent_edges = {
                    (
                        symbol.address + int(item["guard_branch_offset"]),
                        symbol.address + int(item["guard_target_offset"]),
                    )
                    for item in table.get("equivalent_guard_edges", [])
                    if isinstance(item, dict)
                    and "guard_branch_offset" in item
                    and "guard_target_offset" in item
                }
                for target in sorted(
                    control_targets
                    | alternate_addresses
                ):
                    if not any(
                        int(item["start"]) <= target < int(item["end"])
                        for item in protected_ranges
                    ):
                        continue
                    if target in alternate_addresses:
                        fail(
                            "Thumb relative jump-table proof has an alternate "
                            "entry inside its protected chain"
                        )
                        targets.clear()
                        break
                    if target == guard_target and guard_branch is not None:
                        incoming = []
                        for candidate in entries:
                            ins = candidate.instruction
                            if candidate.kind != "instruction" or ins is None:
                                continue
                            direct = _direct_control_target(
                                ins, capstone, arm_const
                            )
                            if direct is not None and (direct & ~1) == target:
                                incoming.append(candidate.address)
                        if incoming == [guard_branch]:
                            continue
                    equivalent = [
                        (branch, edge_target)
                        for branch, edge_target in equivalent_edges
                        if edge_target == target
                    ]
                    if equivalent:
                        incoming = []
                        for candidate in entries:
                            ins = candidate.instruction
                            if candidate.kind != "instruction" or ins is None:
                                continue
                            direct = _direct_control_target(
                                ins, capstone, arm_const
                            )
                            if direct is not None and (direct & ~1) == target:
                                incoming.append(candidate.address)
                        if any(incoming == [branch] for branch, _ in equivalent):
                            continue
                    if _thumb_equivalent_guard_reentry(
                        entries=entries,
                        target=target,
                        dispatch=symbol.address + int(
                            table["instruction_offset"]
                        ),
                        table=table,
                        capstone=capstone,
                        arm_const=arm_const,
                    ):
                        continue
                    fail(
                        "Thumb relative jump-table proof has an alternate "
                        "control-flow entry"
                    )
                    targets.clear()
                    break
                if path_failed:
                    break
                continue
            if table.get("kind") == "a32_relative_offset_table":
                valid = True
                positions = {entry.address: index for index, entry in enumerate(entries)}
                dispatch_position = positions[symbol.address + table["instruction_offset"]]
                guard_branch = (
                    symbol.address + int(table["guard_branch_offset"])
                    if "guard_branch_offset" in table
                    else None
                )
                guard_target = (
                    symbol.address + int(table["guard_target_offset"])
                    if "guard_target_offset" in table
                    else None
                )
                protected_ranges = table.get("protected_ranges") or [
                    {
                        "start": int(table["protected_start"]),
                        "end": int(table["protected_end"]) + 1,
                    }
                ]
                for target in sorted(control_targets | {item.address for item in symbol.alternate_entries}):
                    if not any(
                        int(item["start"]) <= target < int(item["end"])
                        for item in protected_ranges
                    ):
                        continue
                    if target == guard_target and guard_branch is not None:
                        incoming = []
                        for candidate in entries:
                            ins = candidate.instruction
                            if candidate.kind != "instruction" or ins is None:
                                continue
                            direct = _direct_control_target(
                                ins, capstone, arm_const
                            )
                            if direct is not None and (direct & ~1) == target:
                                incoming.append(candidate.address)
                        if incoming == [guard_branch]:
                            continue
                    position = positions.get(target)
                    suffix = relative_switch(
                        entries[position:dispatch_position+1] if position is not None else [],
                        body, symbol.address, end, capstone, arm_const,
                        _linear_fallback=False,
                    )
                    if suffix is None or any(suffix[key] != table[key] for key in ("table_address", "table_size", "targets")):
                        fail("relative jump-table proof has an alternate control-flow entry")
                        # No descendant of this invalid dispatch may supply
                        # new function starts or ISA-state constraints.
                        targets.clear()
                        valid = False
                        break
                if not valid:
                    break
                continue
            if table.get("kind") != "a32_add_pc_branch_veneers":
                continue
            # Re-entering CMP establishes the guard again; a direct entry
            # into a fixed branch veneer does not use the index. Only the
            # computed dispatcher depends on the preceding comparison.
            protected = {int(table["instruction_offset"])}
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

    # Some old ARM runtimes retain a linearized cold tail after a call whose
    # ABI contract is non-returning.  It is not reachable from the function's
    # entry, but it is still an exact ISA-state-owned range.  Sweep only from
    # those proven no-return continuations, preserving already proved literal
    # data and linker padding.  This keeps the no-return rule structural while
    # preventing the dead tail from becoming an unexplained ownership hole.
    for tail_start, tail_mode, tail_evidence in sorted(
        set(unreachable_after_terminal_call)
    ):
        cursor = tail_start
        decoder_mode, selected_features = _capstone_arm_mode(
            capstone,
            path_mode=tail_mode,
            architecture=architecture,
        )
        capstone_features.update(selected_features)
        decoder = capstone.Cs(capstone.CS_ARCH_ARM, decoder_mode)
        decoder.detail = True
        decoder.skipdata = False
        data_seen = False
        while cursor < end:
            relative = cursor - symbol.address
            if relative < 0 or relative >= len(roles):
                break
            if roles[relative] == "data":
                data_seen = True
                cursor += 1
                continue
            if roles[relative] == "code":
                cursor += 1
                continue
            if data_seen and not any(
                symbol.address + offset in control_targets
                for offset in range(relative, len(roles))
            ):
                claim(
                    cursor,
                    end - cursor,
                    "data",
                    (
                        "unreachable_literal_pool_after_local_frame_exit"
                        if tail_evidence
                        == "unreachable_after_local_frame_exit"
                        else "unreachable_literal_pool_after_noreturn"
                    ),
                )
                break
            instruction = next(
                decoder.disasm(body[relative:], cursor), None
            )
            if instruction is None:
                raw = body[relative:]
                padding = _padding_evidence(raw, tail_mode)
                if padding:
                    claim(cursor, end - cursor, "padding", padding)
                break
            size = int(instruction.size)
            valid_sizes = {2, 4} if tail_mode == "thumb" else {4}
            if (
                int(instruction.address) != cursor
                or size not in valid_sizes
                or cursor + size > end
                or any(
                    item == "data"
                    for item in roles[relative:relative + size]
                )
            ):
                break
            if not claim(
                cursor,
                size,
                "code",
                tail_evidence,
            ):
                break
            entries.append(
                _Entry(
                    address=cursor,
                    size=size,
                    kind="instruction",
                    mode=tail_mode,
                    instruction=instruction,
                    evidence=tail_evidence,
                )
            )
            instruction_starts.setdefault(cursor, tail_mode)
            cursor += size

    # A validated runtime-object correspondence may carry the compiler's
    # mapping-symbol partition for the exact function-sized range.  This is
    # independent instruction/data evidence for bytes that recursive descent
    # cannot reach; it is never inferred from successful disassembly.
    if error is None and symbol.runtime_layout:
        layout_cursor = 0
        for region in symbol.runtime_layout:
            region_start = int(region.offset)
            region_end = region_start + int(region.size)
            if (
                region_start != layout_cursor
                or region.size <= 0
                or region_end > len(body)
                or region.kind not in {"arm", "thumb", "data"}
            ):
                fail("runtime object mapping layout is malformed")
                break
            layout_cursor = region_end
            existing = roles[region_start:region_end]
            if (
                region.kind == "data"
                and any(role == "code" for role in existing)
            ) or (
                region.kind in {"arm", "thumb"}
                and any(role == "data" for role in existing)
            ):
                fail("runtime object mapping layout contradicts decoded roles")
                break
            cursor = region_start
            while cursor < region_end:
                if roles[cursor] is not None:
                    cursor += 1
                    continue
                gap_end = cursor + 1
                while gap_end < region_end and roles[gap_end] is None:
                    gap_end += 1
                address = symbol.address + cursor
                if region.kind == "data":
                    claim(
                        address,
                        gap_end - cursor,
                        "data",
                        "runtime_object_mapping_data",
                    )
                    cursor = gap_end
                    continue
                decoder_mode, selected_features = _capstone_arm_mode(
                    capstone,
                    path_mode=region.kind,
                    architecture=architecture,
                )
                capstone_features.update(selected_features)
                decoder = capstone.Cs(capstone.CS_ARCH_ARM, decoder_mode)
                decoder.detail = True
                decoder.skipdata = False
                decoded = list(
                    decoder.disasm(body[cursor:gap_end], address)
                )
                if (
                    not decoded
                    or sum(int(item.size) for item in decoded) != gap_end - cursor
                    or any(
                        int(item.size) not in (
                            {2, 4} if region.kind == "thumb" else {4}
                        )
                        for item in decoded
                    )
                ):
                    fail("runtime object mapped code does not decode exactly")
                    break
                for instruction in decoded:
                    claim(
                        int(instruction.address),
                        int(instruction.size),
                        "code",
                        "runtime_object_mapping_code",
                    )
                    entries.append(
                        _Entry(
                            address=int(instruction.address),
                            size=int(instruction.size),
                            kind="instruction",
                            mode=region.kind,
                            instruction=instruction,
                            evidence="runtime_object_mapping_code",
                        )
                    )
                    instruction_starts.setdefault(
                        int(instruction.address), region.kind
                    )
                cursor = gap_end
            if error is not None:
                break
        # A validated object function may be a strict prefix of a coalesced
        # linked candidate. Its mapping spans still classify that exact prefix;
        # the suffix remains unowned until separate boundary/state evidence is
        # established.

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
            elif (
                gap_start > 0
                and gap_end < len(roles)
                and roles[gap_start - 1] == "data"
                and roles[gap_end] == "data"
                and role_evidence[gap_start - 1] == "pc_relative_literal"
                and role_evidence[gap_end] == "pc_relative_literal"
                and gap_start % 4 == 0
                and (gap_end - gap_start) % 4 == 0
            ):
                claim(
                    symbol.address + gap_start,
                    gap_end - gap_start,
                    "data",
                    "bounded_pc_relative_literal_island",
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
    if error is None:
        jump_tables.extend(recover_owned_a32_branch_veneer_tables(
            entries=entries, body=body, function_start=symbol.address,
            function_end=end, capstone=capstone, arm_const=arm_const,
            entry_addresses=[symbol.address, *(e.address for e in symbol.alternate_entries)],
            existing=jump_tables))
        jump_tables.sort(key=lambda t: t['instruction_offset'])
    regions = _evidence_regions(roles, role_evidence)
    local_noreturn_entries = _prove_local_noreturn_entries(
        entries=entries,
        function_start=symbol.address,
        function_end=end,
        relocations=relocations,
        symbol_by_address=symbol_by_address,
        known_noreturn_addresses=structural_noreturn_targets,
        capstone=capstone,
        arm_const=arm_const,
    )
    proved_noreturn = bool(
        error is None
        and symbol.address in local_noreturn_entries
    )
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
        "control_exit_summary": {
            "proved_noreturn": proved_noreturn,
            "local_noreturn_entry_offsets": sorted(
                address - symbol.address
                for address in local_noreturn_entries
                if address != symbol.address
            ),
            "return_instruction_offsets": sorted(
                address - symbol.address for address in return_exits
            ),
            "noreturn_instruction_offsets": sorted(
                address - symbol.address for address in noreturn_exits
            ),
            "other_exit_instruction_offsets": sorted(
                address - symbol.address for address in other_exits
            ),
            "proof": (
                "all_reachable_exits_are_exact_noreturn_calls_or_tails"
                if proved_noreturn
                else "not_proved"
            ),
        },
        "pic_global_references": pic_global_references,
        **({'resolved_indirect_import_calls': [dict(instruction_offset=a-symbol.address, **proof)
            for a, proof in sorted((indirect_import_calls or {}).items()) if a in instruction_starts]}
            if indirect_import_calls else {}),
        "regions": regions,
        **({"decode_failures": sorted(failure_reasons)} if failure_reasons else {}),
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
    if source in {"a32_mov_lr_pc_direct_call", "a32_pc_to_lr_direct_call"}:
        return "exact_legacy_direct_call_edge"
    if source == "pc_relative_thumb_code_pointer":
        return "exact_pc_relative_thumb_code_pointer"
    if source in {"symbol", "zero_sized_symbol", "sized_symbol_entry"}:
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


def _a32_pc_to_lr_call_predecessor(*, entries, branch_address, arm_const):
    """Adjacent, unconditional LR := architectural PC with no other effects.

    ADD/SUB immediate zero are the old compiler's equivalent MOV spelling.
    Keep the existing MOV proof and artifact identities intact.
    """
    old = _a32_mov_lr_pc_call_predecessor(entries=entries,
        branch_address=branch_address, arm_const=arm_const)
    if old is not None:
        return old
    instructions = [item for item in entries if item.kind == "instruction"]
    if len(instructions) < 2:
        return None
    producer, branch = instructions[-2:]
    if (producer.mode != "arm" or branch.mode != "arm" or producer.size != 4
            or branch.size != 4 or producer.address + 4 != branch_address
            or branch.address != branch_address or producer.instruction is None):
        return None
    raw = bytes(producer.instruction.bytes)
    if len(raw) != 4:
        return None
    # AL, immediate ADD/SUB, S=0, Rn=PC, Rd=LR, imm8=0 (any rotate).
    if int.from_bytes(raw, "little") & 0xFFFFF0FF in (0xE28FE000, 0xE24FE000):
        return producer.address
    return None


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


def _a32_indirect_load_call_target(
    *,
    instruction: Any,
    entries: list[_Entry],
    function_start: int,
    arm_const: Any,
) -> dict[str, Any] | None:
    """Recognize the target load in an old A32 indirect-call pair.

    GCC's ARMv4T spelling sets LR with ``MOV LR,PC`` and immediately loads PC
    from a register-relative function-pointer slot.  The predecessor proof is
    kept separate so a non-adjacent, predicated, PC-relative-base or
    writeback load remains ordinary unresolved indirect control flow. An
    core-register index (optionally LSL by an immediate) need not be constant: it changes the loaded
    target, not the adjacent pair's source-proved return continuation.
    """

    if (
        instruction.mnemonic.lower() != "ldr"
        or int(instruction.size) != 4
        or _instruction_is_conditional(instruction, arm_const)
        or bool(instruction.writeback)
        or len(instruction.operands) != 2
    ):
        return None
    destination, memory = instruction.operands
    if (
        destination.type != arm_const.ARM_OP_REG
        or destination.reg != arm_const.ARM_REG_PC
        or memory.type != arm_const.ARM_OP_MEM
        or not memory.mem.base
        or memory.mem.base == arm_const.ARM_REG_PC
        or memory.mem.base not in {
            *(getattr(arm_const, f"ARM_REG_R{index}") for index in range(13)),
            arm_const.ARM_REG_SP,
            arm_const.ARM_REG_LR,
        }
        or int(getattr(memory.shift, "type", 0)) not in (0, arm_const.ARM_SFT_LSL)
        or not 0 <= int(getattr(memory.shift, "value", 0)) <= 31
    ):
        return None
    base_register = instruction.reg_name(memory.mem.base).lower()
    if memory.mem.index:
        if (
            memory.mem.index
            not in {
                *(getattr(arm_const, f"ARM_REG_R{index}") for index in range(13)),
            }
            or int(memory.mem.disp) != 0
        ):
            return None
        dynamic_target = {
            "target_addressing": "register_index_load",
            "target_base_register": base_register,
            "target_index_register": instruction.reg_name(memory.mem.index).lower(),
            "target_index_subtracted": bool(getattr(memory, "subtracted", False)),
            "target_pc_write": "load_write_pc_interworking",
        }
        if memory.shift.type:
            dynamic_target.update(target_index_shift_type='lsl',
                target_index_shift_value=int(memory.shift.value))
            return dynamic_target
        instructions = [
            item
            for item in entries
            if item.kind == "instruction" and item.instruction is not None
        ]
        if len(instructions) < 3:
            return dynamic_target
        producer, link, transfer = instructions[-3:]
        producer_instruction = producer.instruction
        if (
            producer_instruction is None
            or link.address != producer.address + producer.size
            or transfer.address != link.address + link.size
            or int(transfer.address) != int(instruction.address)
            or producer.mode != "arm"
            or producer.size != 4
            or producer_instruction.mnemonic.lower() != "movw"
            or _instruction_is_conditional(producer_instruction, arm_const)
            or bool(producer_instruction.writeback)
            or len(producer_instruction.operands) != 2
            or producer_instruction.operands[0].type != arm_const.ARM_OP_REG
            or producer_instruction.operands[0].reg != memory.mem.index
            or producer_instruction.operands[1].type != arm_const.ARM_OP_IMM
            or memory.mem.index == memory.mem.base
        ):
            return dynamic_target
        return {
            "target_addressing": "register_constant_index_load",
            "target_base_register": base_register,
            "target_index_register": instruction.reg_name(
                memory.mem.index
            ).lower(),
            "target_index_value": int(producer_instruction.operands[1].imm),
            "target_index_producer_instruction_offset": (
                producer.address - function_start
            ),
            "target_pc_write": "load_write_pc_interworking",
        }
    return {
        "target_addressing": "register_immediate_load",
        "target_base_register": base_register,
        "target_displacement": int(memory.mem.disp),
        "target_pc_write": "load_write_pc_interworking",
    }


def _a32_unwinder_register_restore(
    *,
    entries: list[_Entry],
    function_start: int,
    function_end: int,
    arm_const: Any,
) -> dict[str, Any] | None:
    """Classify the exact libgcc A32 context-restore transfer for SR-C4.

    This is deliberately a whole-function proof.  It accepts only the five
    contiguous, unconditional instructions that stage SP/LR/PC on the stack,
    restore r0-r11 from the supplied context, and transfer through the staged
    PC.  Any changed offset, register set, ordering, predication, writeback, or
    extra instruction remains unresolved indirect control flow.
    """

    if function_end - function_start != 5 * 4:
        return None

    instructions = sorted(
        (
            item
            for item in entries
            if item.kind == "instruction" and item.instruction is not None
        ),
        key=lambda item: item.address,
    )
    if (
        len(instructions) != 5
        or [item.address for item in instructions]
        != [function_start + offset for offset in range(0, 20, 4)]
        or any(item.mode != "arm" or item.size != 4 for item in instructions)
        or any(
            _instruction_is_conditional(item.instruction, arm_const)
            or bool(item.instruction.writeback)
            for item in instructions
        )
    ):
        return None
    first, stage, push, restore, transfer = (
        item.instruction for item in instructions
    )

    def registers(instruction: Any) -> list[int] | None:
        result = []
        for operand in instruction.operands:
            if operand.type != arm_const.ARM_OP_REG:
                return None
            result.append(int(operand.reg))
        return result

    if (
        first.id != arm_const.ARM_INS_ADD
        or len(first.operands) != 3
        or first.operands[0].type != arm_const.ARM_OP_REG
        or first.operands[0].reg != arm_const.ARM_REG_R1
        or first.operands[1].type != arm_const.ARM_OP_REG
        or first.operands[1].reg != arm_const.ARM_REG_R0
        or first.operands[2].type != arm_const.ARM_OP_IMM
        or int(first.operands[2].imm) != 0x34
        or stage.id != arm_const.ARM_INS_LDM
        or registers(stage)
        != [
            arm_const.ARM_REG_R1,
            arm_const.ARM_REG_R3,
            arm_const.ARM_REG_R4,
            arm_const.ARM_REG_R5,
        ]
        or push.id != arm_const.ARM_INS_PUSH
        or registers(push)
        != [
            arm_const.ARM_REG_R3,
            arm_const.ARM_REG_R4,
            arm_const.ARM_REG_R5,
        ]
        or restore.id != arm_const.ARM_INS_LDM
        or registers(restore)
        != [
            arm_const.ARM_REG_R0,
            *(getattr(arm_const, f"ARM_REG_R{index}") for index in range(12)),
        ]
        or transfer.id != arm_const.ARM_INS_LDM
        or registers(transfer)
        != [
            arm_const.ARM_REG_SP,
            arm_const.ARM_REG_SP,
            arm_const.ARM_REG_LR,
            arm_const.ARM_REG_PC,
        ]
    ):
        return None
    return {
        "kind": "unwinder_register_restore",
        "instruction_offset": 16,
        "context_register": "r0",
        "restored_registers": [*(f"r{index}" for index in range(12)), "sp", "lr", "pc"],
        "lowering_class": "sr_resume",
        "proof": "exact_libgcc_a32_restore_core_regs_v1",
    }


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
                    str(proof.get("entry_digest") or proof.get("archive_sha256", ""))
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
    caller separately rejects alternate entries into the dispatcher that
    bypass its adjacent compare. Fixed veneers do not consume the guard.
    """

    if (
        instruction.id != arm_const.ARM_INS_ADD
        or instruction.cc != arm_const.ARM_CC_LS
        or instruction.update_flags
        or len(preceding) != 1 or preceding[0].instruction is None
    ):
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


def recover_owned_a32_branch_veneer_tables(
    *, entries, body, function_start, function_end, capstone, arm_const,
    entry_addresses=(), incoming_addresses=(), existing=(),
):
    """Refresh bounded control facts after owned code has been materialized.

    Residual/runtime mapping passes can add instructions after reachable-CFG
    analysis. Ownership alone supplies no control proof. Reuse the strict
    CMP/ADDLS rule, require every veneer and resolved target to be owned A32
    code, and reject joins at the flag-consuming dispatcher. Reentry at CMP
    or a fixed veneer is safe; it does not bypass a flag producer.
    """
    owned = {e.address: e for e in entries
             if e.kind == 'instruction' and e.mode == 'arm' and e.size == 4}
    incoming = set(entry_addresses) | set(incoming_addresses)
    for e in entries:
        if e.kind == 'instruction' and e.instruction is not None:
            target = _direct_control_target(e.instruction, capstone, arm_const)
            if target is not None:
                incoming.add(target & ~1)
    known = {function_start + t['instruction_offset'] for t in existing}
    recovered = []
    for address, e in sorted(owned.items()):
        ins = e.instruction
        if (address in known or address in incoming or ins is None
                or ins.id != arm_const.ARM_INS_ADD or ins.cc != arm_const.ARM_CC_LS):
            continue
        compare = owned.get(address-4)
        if compare is None:
            continue
        table = _bounded_a32_add_jump_table(instruction=ins, preceding=[compare],
            body=body, function_start=function_start, function_end=function_end,
            capstone=capstone, arm_const=arm_const)
        if table is None:
            continue
        required = [table['default_target'], *table['targets'], *table['resolved_targets']]
        if all(target in owned for target in required):
            recovered.append(table)
    return recovered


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
        (
            bytes.fromhex("00bf"),
            bytes.fromhex("c046"),
        )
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


def _pc_relative_thumb_code_pointer_target(
    *,
    entries: list[_Entry],
    body: bytes,
    function_start: int,
    function_end: int,
    executable_sections: list[tuple[int, int, int, str]],
    control_targets: set[int],
    capstone: Any,
    arm_const: Any,
) -> _DiscoveredTarget | None:
    """Recover an exact out-of-function Thumb pointer from LDR/add-PC.

    Old Thumb PIC code commonly loads a literal offset and later adds the
    architectural PC, leaving bit zero set to carry Thumb state.  Requiring
    one uninterrupted basic-block chain with no intervening destination write,
    an in-function literal, an odd executable result, and an out-of-function
    target avoids using decoder preference as ISA evidence.
    """

    if len(entries) < 2:
        return None
    consumer = entries[-1]
    second = consumer.instruction
    if (
        second is None
        or consumer.mode != "thumb"
        or second.mnemonic.lower() != "add"
        or _instruction_is_conditional(second, arm_const)
        or len(second.operands) != 2
    ):
        return None
    add_destination, add_pc = second.operands
    if (
        add_destination.type != arm_const.ARM_OP_REG
        or add_pc.type != arm_const.ARM_OP_REG
        or add_pc.reg != arm_const.ARM_REG_PC
    ):
        return None
    destination_register = second.reg_name(add_destination.reg)

    producer: _Entry | None = None
    next_address = consumer.address
    for index in range(len(entries) - 2, -1, -1):
        candidate = entries[index]
        first = candidate.instruction
        if (
            first is None
            or candidate.mode != "thumb"
            or candidate.address + candidate.size != next_address
            or first.group(capstone.CS_GRP_CALL)
            or first.group(capstone.CS_GRP_JUMP)
        ):
            break
        try:
            _, raw_written = first.regs_access()
        except Exception:
            return None
        written = {
            first.reg_name(register) for register in raw_written
        }
        if destination_register in written:
            producer = candidate
            break
        next_address = candidate.address
    if producer is None or producer.instruction is None:
        return None
    first = producer.instruction
    if (
        first.mnemonic.lower() != "ldr"
        or first.writeback
        or _instruction_is_conditional(first, arm_const)
        or len(first.operands) != 2
    ):
        return None
    destination, memory = first.operands
    if (
        destination.type != arm_const.ARM_OP_REG
        or first.reg_name(destination.reg) != destination_register
        or memory.type != arm_const.ARM_OP_MEM
        or memory.mem.base != arm_const.ARM_REG_PC
        or memory.mem.index
        or _memory_width(first) != 4
        or any(
            producer.address < target <= consumer.address
            for target in control_targets
        )
    ):
        return None
    literal_address = _pc_literal_address(first, "thumb", arm_const)
    if literal_address is None:
        return None
    literal_offset = literal_address - function_start
    if literal_offset < 0 or literal_offset + 4 > len(body):
        return None
    offset = int.from_bytes(
        body[literal_offset : literal_offset + 4], "little", signed=False
    )
    raw_target = (consumer.address + 4 + offset) & 0xFFFFFFFF
    if not raw_target & 1:
        return None
    target = raw_target & ~1
    if function_start <= target < function_end:
        return None
    section = _section_containing(executable_sections, target)
    if section is None or "plt" in section[3].lower():
        return None
    return _DiscoveredTarget(
        section_index=section[0],
        address=target,
        thumb=True,
        source="pc_relative_thumb_code_pointer",
        target_kind="function_pointer_entry",
    )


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


def _thumb_equivalent_guard_reentry(
    *,
    entries: list[_Entry],
    target: int,
    dispatch: int,
    table: dict[str, Any],
    capstone: Any,
    arm_const: Any,
) -> bool:
    """Reprove a loop guard that enters the exact proved Thumb chain start."""

    protected_ranges = table.get("protected_ranges") or []
    protected_starts = {
        int(item["start"])
        for item in protected_ranges
        if isinstance(item, dict)
        and "start" in item
        and "end" in item
    }
    if target not in protected_starts:
        return False
    instructions = {
        entry.address: entry
        for entry in entries
        if entry.kind == "instruction" and entry.instruction is not None
    }
    protected = {
        address
        for address, entry in instructions.items()
        if any(
            int(item["start"]) <= address < int(item["end"])
            for item in protected_ranges
            if isinstance(item, dict)
        )
    }
    index_register = table.get("index_register")
    maximum_index = table.get("maximum_index")
    if not all(
        isinstance(item, int)
        for item in (
            index_register,
            maximum_index,
            table.get("base_register"),
        )
    ):
        return False

    def direct_target(instruction: Any) -> int | None:
        values = [
            int(operand.imm) & ~1
            for operand in instruction.operands
            if operand.type == arm_const.ARM_OP_IMM
        ]
        return values[0] if len(values) == 1 else None

    incoming = []
    for entry in instructions.values():
        instruction = entry.instruction
        if (
            instruction is not None
            and instruction.group(capstone.CS_GRP_JUMP)
            and direct_target(instruction) == target
        ):
            incoming.append(entry)
    if not incoming:
        return False

    # Re-entry is valid only if every direct incoming edge re-establishes the
    # same bound.  Finding one good guard must not hide a second bypass edge.
    for branch_entry in incoming:
        branch = branch_entry.instruction
        if (
            branch is None
            or branch.id != arm_const.ARM_INS_B
            or branch.cc not in {arm_const.ARM_CC_LS, arm_const.ARM_CC_LO}
            or direct_target(branch) != target
        ):
            return False
        compare_entry = next(
            (
                entry for entry in instructions.values()
                if entry.address + entry.size == branch_entry.address
            ),
            None,
        )
        compare = compare_entry.instruction if compare_entry else None
        if (
            compare is None
            or compare.id != arm_const.ARM_INS_CMP
            or compare.cc not in {
                arm_const.ARM_CC_AL,
                arm_const.ARM_CC_INVALID,
            }
            or len(compare.operands) != 2
            or compare.operands[0].type != arm_const.ARM_OP_REG
            or int(compare.operands[0].reg) != index_register
            or compare.operands[1].type != arm_const.ARM_OP_IMM
            or int(compare.operands[1].imm) != maximum_index
        ):
            return False

    cursor = target
    seen: set[int] = set()
    while cursor != dispatch:
        if cursor in seen or cursor not in instructions:
            return False
        seen.add(cursor)
        entry = instructions[cursor]
        instruction = entry.instruction
        if instruction is None or cursor not in protected:
            return False
        if (
            instruction.group(capstone.CS_GRP_CALL)
            or instruction.group(capstone.CS_GRP_JUMP)
        ):
            return False
        cursor += entry.size
    return True


def _pc_literal_entry_has_exact_definition(
    *,
    entries: list[_Entry],
    target: int,
    consumer: int,
    read_size: int,
    roles: list[str | None],
    function_start: int,
    body_size: int,
    capstone: Any,
    arm_const: Any,
) -> set[int] | None:
    """Prove an alternate entry rebuilt the literal base before its use."""

    instructions = {
        entry.address: entry
        for entry in entries
        if entry.kind == "instruction" and entry.instruction is not None
    }
    consumer_entry = instructions.get(consumer)
    if (
        consumer_entry is None
        or consumer_entry.instruction is None
        or consumer_entry.mode != "arm"
        or read_size <= 0
    ):
        return None
    memory_operands = [
        operand
        for operand in consumer_entry.instruction.operands
        if operand.type == arm_const.ARM_OP_MEM
        and operand.mem.base != arm_const.ARM_REG_PC
    ]
    if (
        len(memory_operands) != 1
        or memory_operands[0].mem.index
        or consumer_entry.instruction.writeback
    ):
        return None
    memory = memory_operands[0]
    base = memory.mem.base
    incoming = []
    for entry in instructions.values():
        instruction = entry.instruction
        if instruction is None or not instruction.group(capstone.CS_GRP_JUMP):
            continue
        target_values = [
            int(operand.imm) & ~1
            for operand in instruction.operands
            if operand.type == arm_const.ARM_OP_IMM
        ]
        if len(target_values) == 1 and target_values[0] == target:
            incoming.append(entry)
    if not incoming:
        return None

    predecessors = {
        entry.address + entry.size: entry for entry in instructions.values()
    }
    direct_entries = {
        int(operand.imm) & ~1
        for entry in instructions.values()
        if entry.instruction is not None
        and entry.instruction.group(capstone.CS_GRP_JUMP)
        for operand in entry.instruction.operands
        if operand.type == arm_const.ARM_OP_IMM
    }
    alternate_addresses: set[int] = set()
    for source in incoming:
        base_values: set[int] | None = None
        adjustments = {0}
        cursor = source.address
        for _ in range(64):
            if cursor != source.address and cursor in direct_entries:
                return None
            predecessor = predecessors.get(cursor)
            if (
                predecessor is None
                or predecessor.instruction is None
                or predecessor.mode != "arm"
            ):
                break
            instruction = predecessor.instruction
            try:
                _, written = instruction.regs_access()
            except Exception:
                return None
            if base in set(written):
                exact_pc_definition = (
                    instruction.id
                    in {arm_const.ARM_INS_ADD, arm_const.ARM_INS_SUB}
                    and not _instruction_is_conditional(
                        instruction, arm_const
                    )
                    and len(instruction.operands) == 3
                    and instruction.operands[0].type
                    == arm_const.ARM_OP_REG
                    and instruction.operands[0].reg == base
                    and instruction.operands[1].type
                    == arm_const.ARM_OP_REG
                    and instruction.operands[1].reg
                    == arm_const.ARM_REG_PC
                    and instruction.operands[2].type
                    == arm_const.ARM_OP_IMM
                )
                conditional_adjustment = (
                    instruction.id
                    in {arm_const.ARM_INS_ADD, arm_const.ARM_INS_SUB}
                    and _instruction_is_conditional(instruction, arm_const)
                    and len(instruction.operands) == 3
                    and instruction.operands[0].type
                    == arm_const.ARM_OP_REG
                    and instruction.operands[0].reg == base
                    and instruction.operands[1].type
                    == arm_const.ARM_OP_REG
                    and instruction.operands[1].reg == base
                    and instruction.operands[2].type
                    == arm_const.ARM_OP_IMM
                )
                if conditional_adjustment:
                    immediate = int(instruction.operands[2].imm)
                    delta = (
                        -immediate
                        if instruction.id == arm_const.ARM_INS_SUB
                        else immediate
                    )
                    expanded = adjustments | {
                        value + delta for value in adjustments
                    }
                    if len(expanded) > 64:
                        return None
                    adjustments = expanded
                    cursor = predecessor.address
                    continue
                if not exact_pc_definition:
                    return None
                immediate = int(instruction.operands[2].imm)
                base_value = instruction.address + 8
                if instruction.id == arm_const.ARM_INS_SUB:
                    base_value -= immediate
                else:
                    base_value += immediate
                base_values = {
                    (
                        base_value
                        + adjustment
                    )
                    & 0xFFFFFFFF
                    for adjustment in adjustments
                }
                break
            if (
                instruction.group(capstone.CS_GRP_CALL)
                or instruction.group(capstone.CS_GRP_JUMP)
            ):
                break
            cursor = predecessor.address
        if base_values is None:
            return None

        # Revalidate the short alternate suffix as an exact transfer of the
        # recovered base. Conditional self-adjustments preserve both values;
        # any other write, control transfer, or undecodable byte poisons the
        # proof rather than guessing which value reaches the consumer.
        cursor = target
        while cursor < consumer:
            if cursor != target and cursor in direct_entries:
                return None
            entry = instructions.get(cursor)
            if (
                entry is None
                or entry.instruction is None
                or entry.mode != "arm"
            ):
                return None
            instruction = entry.instruction
            try:
                _, written = instruction.regs_access()
            except Exception:
                return None
            if base in set(written):
                if not (
                    instruction.id
                    in {arm_const.ARM_INS_ADD, arm_const.ARM_INS_SUB}
                    and len(instruction.operands) == 3
                    and instruction.operands[0].type
                    == arm_const.ARM_OP_REG
                    and instruction.operands[0].reg == base
                    and instruction.operands[1].type
                    == arm_const.ARM_OP_REG
                    and instruction.operands[1].reg == base
                    and instruction.operands[2].type
                    == arm_const.ARM_OP_IMM
                ):
                    return None
                immediate = int(instruction.operands[2].imm)
                delta = (
                    -immediate
                    if instruction.id == arm_const.ARM_INS_SUB
                    else immediate
                )
                adjusted = {
                    (value + delta) & 0xFFFFFFFF
                    for value in base_values
                }
                if _instruction_is_conditional(instruction, arm_const):
                    adjusted |= base_values
                if len(adjusted) > 64:
                    return None
                base_values = adjusted
            if (
                instruction.group(capstone.CS_GRP_CALL)
                or instruction.group(capstone.CS_GRP_JUMP)
            ):
                return None
            cursor += entry.size
        if cursor != consumer:
            return None

        effective_addresses = {
            (value + int(memory.mem.disp)) & 0xFFFFFFFF
            for value in base_values
        }
        for found in effective_addresses:
            relative = found - function_start
            if not 0 <= relative <= body_size - read_size:
                return None
            if any(
                item == "code"
                for item in roles[relative : relative + read_size]
            ):
                return None
            alternate_addresses.add(found)
    return alternate_addresses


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


def _prove_local_frame_exit_entries(
    *,
    entries: list[_Entry],
    function_start: int,
    function_end: int,
    relocations: dict[int, str],
    symbol_by_address: dict[int, str],
    known_noreturn_addresses: set[int] | frozenset[int],
    capstone: Any,
    arm_const: Any,
) -> set[int]:
    """Prove internal call targets that exit through the owner's saved PC.

    GCC sometimes emits ``BL`` to a shared block that consumes the current
    function frame and returns with its entry-saved PC.  Such a call cannot
    reach its link-register continuation.  Require a canonical owner LR save,
    reject any reachable nested LR save, and require every reachable return
    to load PC from the existing stack frame.
    """

    instructions = {
        entry.address: entry
        for entry in entries
        if entry.kind == "instruction" and entry.instruction is not None
    }
    first = instructions.get(function_start)
    saved = _multi_stack_registers(first, store=True) if first else None
    if not saved or "lr" not in saved:
        return set()
    candidates: set[int] = set()
    for entry in instructions.values():
        instruction = entry.instruction
        if instruction is None or not instruction.group(capstone.CS_GRP_CALL):
            continue
        target = _direct_control_target(instruction, capstone, arm_const)
        normalized = int(target) & ~1 if target is not None else None
        if normalized is not None and function_start < normalized < function_end:
            candidates.add(normalized)

    proved: set[int] = set()

    def saves_link_register(entry: _Entry) -> bool:
        registers = _multi_stack_registers(entry, store=True)
        if registers and "lr" in registers:
            return True
        instruction = entry.instruction
        if instruction is None or not instruction.mnemonic.lower().startswith("str"):
            return False
        operands = list(getattr(instruction, "operands", ()))
        return bool(
            operands
            and operands[0].type == arm_const.ARM_OP_REG
            and instruction.reg_name(operands[0].reg).lower() == "lr"
        )

    def evaluate(start: int) -> bool:
        worklist = [start]
        visited: set[int] = set()
        saw_terminal = False
        while worklist:
            address = worklist.pop()
            if address in visited:
                continue
            visited.add(address)
            entry = instructions.get(address)
            if entry is None or entry.instruction is None:
                return False
            instruction = entry.instruction
            next_address = address + entry.size
            conditional = _instruction_is_conditional(instruction, arm_const)
            if saves_link_register(entry):
                return False
            if _is_return_instruction(instruction, arm_const):
                restored = _multi_stack_registers(entry, store=False)
                stack_exit = bool(
                    (restored and "pc" in restored)
                    or _stack_return_details(instruction, arm_const) is not None
                )
                if not stack_exit:
                    return False
                saw_terminal = True
                if conditional:
                    worklist.append(next_address)
                continue

            is_call = instruction.group(capstone.CS_GRP_CALL)
            is_jump = instruction.group(capstone.CS_GRP_JUMP)
            relocation = _relocation_for_instruction(
                relocations, address, entry.size
            )
            direct = _direct_control_target(instruction, capstone, arm_const)
            normalized = int(direct) & ~1 if direct is not None else None
            target_name = relocation or (
                symbol_by_address.get(normalized)
                if normalized is not None
                else None
            )
            target_is_terminal = bool(
                _known_noreturn_call(target_name)
                or normalized in known_noreturn_addresses
                or normalized in proved
            )
            if is_call:
                if target_is_terminal:
                    saw_terminal = True
                    if conditional:
                        worklist.append(next_address)
                else:
                    worklist.append(next_address)
                continue
            if is_jump:
                if normalized is None:
                    return False
                if function_start <= normalized < function_end:
                    worklist.append(normalized)
                elif target_is_terminal:
                    saw_terminal = True
                else:
                    return False
                if conditional:
                    worklist.append(next_address)
                continue
            if _writes_pc_indirectly(instruction, arm_const):
                return False
            if next_address >= function_end:
                return False
            worklist.append(next_address)
        return saw_terminal

    changed = True
    while changed:
        changed = False
        for candidate in sorted(candidates - proved):
            if evaluate(candidate):
                proved.add(candidate)
                changed = True
    return proved


def _prove_local_noreturn_entries(
    *,
    entries: list[_Entry],
    function_start: int,
    function_end: int,
    relocations: dict[int, str],
    symbol_by_address: dict[int, str],
    known_noreturn_addresses: set[int] | frozenset[int],
    capstone: Any,
    arm_const: Any,
) -> set[int]:
    """Prove function/local-call entries whose reachable exits cannot return.

    This is a bounded CFG fixed point over already decoded instruction
    boundaries. Missing successors, ordinary returns, unresolved indirect
    control flow, and external tails all fail closed. Calls are assumed to
    return until their exact target has independently joined the fixed point.
    """

    instructions = {
        entry.address: entry
        for entry in entries
        if entry.kind == "instruction" and entry.instruction is not None
    }
    candidates = {function_start}
    for entry in instructions.values():
        instruction = entry.instruction
        if instruction is None or not instruction.group(capstone.CS_GRP_CALL):
            continue
        target = _direct_control_target(instruction, capstone, arm_const)
        if target is None:
            continue
        normalized = int(target) & ~1
        if function_start <= normalized < function_end:
            candidates.add(normalized)

    proved: set[int] = set()

    def evaluate(start: int) -> bool:
        worklist = [start]
        visited: set[int] = set()
        saw_noreturn = False
        while worklist:
            address = worklist.pop()
            if address in visited:
                continue
            visited.add(address)
            entry = instructions.get(address)
            if entry is None or entry.instruction is None:
                return False
            instruction = entry.instruction
            next_address = address + entry.size
            conditional = _instruction_is_conditional(
                instruction, arm_const
            )
            if _is_return_instruction(instruction, arm_const):
                return False

            is_call = instruction.group(capstone.CS_GRP_CALL)
            is_jump = instruction.group(capstone.CS_GRP_JUMP)
            relocation = _relocation_for_instruction(
                relocations, address, entry.size
            )
            direct = _direct_control_target(
                instruction, capstone, arm_const
            )
            normalized = int(direct) & ~1 if direct is not None else None
            target_name = relocation or (
                symbol_by_address.get(normalized)
                if normalized is not None
                else None
            )
            target_is_noreturn = bool(
                _known_noreturn_call(target_name)
                or (
                    normalized is not None
                    and (
                        normalized in known_noreturn_addresses
                        or normalized in proved
                    )
                )
            )

            if is_call:
                if target_is_noreturn:
                    saw_noreturn = True
                    if conditional:
                        worklist.append(next_address)
                else:
                    worklist.append(next_address)
                continue

            if is_jump:
                if normalized is None:
                    return False
                if function_start <= normalized < function_end:
                    worklist.append(normalized)
                elif target_is_noreturn:
                    saw_noreturn = True
                else:
                    return False
                if conditional:
                    worklist.append(next_address)
                continue

            if _writes_pc_indirectly(instruction, arm_const):
                return False
            if next_address >= function_end:
                return False
            worklist.append(next_address)
        return saw_noreturn

    changed = True
    while changed:
        changed = False
        for candidate in sorted(candidates - proved):
            if evaluate(candidate):
                proved.add(candidate)
                changed = True
    return proved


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

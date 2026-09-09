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

_KNOWN_NORETURN_CALLS = {
    "__assert2",
    "__stack_chk_fail",
    "_exit",
    "abort",
    "exit",
}


_GOT_ADDRESS_RELOCATIONS = {
    "R_ARM_ABS32",
    "R_ARM_GLOB_DAT",
    "R_ARM_JUMP_SLOT",
    "R_ARM_RELATIVE",
    "R_ARM_TARGET1",
}


_ARM_V8_ARCH_VALUES = {14, 15, 16, 17, 18, 19, 20, 21, 22}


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

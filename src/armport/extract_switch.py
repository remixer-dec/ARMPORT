"""Bounded A32 and Thumb relative-offset dispatch proofs."""
from __future__ import annotations

from typing import Any, Callable, Iterable

from .extract_models import _Entry


def stack_slot_stores(entries: Iterable[_Entry], slot: int, arm: Any) -> list[_Entry]:
    """Instructions that may store to the word at ``[sp, #slot]`` by its name."""

    found = []
    for entry in entries:
        ins = entry.instruction
        if entry.kind != "instruction" or ins is None or not ins.mnemonic.lower().startswith(("str", "stm", "vst")):
            continue
        for operand in ins.operands:
            if operand.type == arm.ARM_OP_MEM and operand.mem.base == arm.ARM_REG_SP and (
                    operand.mem.index or -64 < operand.mem.disp - slot < 4):
                width = {"strb": 1, "strh": 2, "str": 4, "strd": 8}.get(ins.mnemonic.lower().replace(".w", ""), 64)
                if operand.mem.index or operand.mem.disp + width > slot:
                    found.append(entry)
            elif ins.mnemonic.lower().startswith(("stm", "vstm")) and ins.operands[0].type == arm.ARM_OP_REG and (
                    ins.operands[0].reg == arm.ARM_REG_SP):
                found.append(entry)
                break
    return found


def thumb_relative_switch(
    entries: list[_Entry], body: bytes, start: int, end: int,
    capstone: Any, arm: Any,
    read_u32: Callable[[int], int | None],
    roots: set[int] | None = None,
    _linear_fallback: bool = True,
) -> dict[str, Any] | None:
    """Prove a guarded Thumb relative-word jump table.

    GCC's Thumb-1 PIC sequence keeps a table base in either a local or a
    callee-saved register, or spilled to a stack slot with one store, loads a signed relative word, adds the same base,
    and writes the result to PC.  The table commonly lives in ``.rodata``, so
    this proof separates executable ownership from exact loaded-data reads.
    Unknown definitions, caller-saved values across calls, guard bypasses,
    and disagreeing predecessor values all fail closed.
    """

    instructions = {
        entry.address: entry
        for entry in entries
        if entry.kind == "instruction"
        and entry.mode == "thumb"
        and entry.instruction is not None
    }
    dispatch_entry = next(
        (
            entry
            for entry in reversed(entries)
            if entry.kind == "instruction"
            and entry.mode == "thumb"
            and entry.instruction is not None
        ),
        None,
    )
    if dispatch_entry is None:
        return None
    dispatch = dispatch_entry.instruction
    if (
        dispatch is None
        or dispatch.id != arm.ARM_INS_MOV
        or not _unconditional(dispatch, arm)
        or len(dispatch.operands) != 2
        or dispatch.operands[0].type != arm.ARM_OP_REG
        or dispatch.operands[0].reg != arm.ARM_REG_PC
        or dispatch.operands[1].type != arm.ARM_OP_REG
    ):
        return None

    register_access_failed = False

    def register_access(
        ins: Any,
    ) -> tuple[set[int], set[int]] | None:
        nonlocal register_access_failed
        try:
            read, written = ins.regs_access()
        except Exception:
            register_access_failed = True
            return None
        return set(read), set(written)

    def direct_target(ins: Any) -> int | None:
        if not ins.group(capstone.CS_GRP_JUMP):
            return None
        targets = [
            int(op.imm) & ~1
            for op in ins.operands
            if op.type == arm.ARM_OP_IMM
        ]
        return targets[0] if len(targets) == 1 else None

    def is_conditional_jump(ins: Any) -> bool:
        name = ins.mnemonic.lower().replace(".w", "")
        return (
            name in {"cbz", "cbnz"}
            or (
                ins.group(capstone.CS_GRP_JUMP)
                and ins.cc not in {arm.ARM_CC_AL, arm.ARM_CC_INVALID}
            )
        )

    def successors(entry: _Entry) -> tuple[int, ...]:
        ins = entry.instruction
        if ins is None:
            return ()
        following = entry.address + entry.size
        fallthrough = (following,) if following in instructions else ()
        if ins.group(capstone.CS_GRP_CALL):
            return fallthrough
        if ins.group(capstone.CS_GRP_JUMP):
            target = direct_target(ins)
            if target is None:
                return ()
            if is_conditional_jump(ins):
                return tuple(dict.fromkeys((target, *fallthrough)))
            return (target,) if target in instructions else ()
        access = register_access(ins)
        if access is None:
            return ()
        _, written = access
        if arm.ARM_REG_PC in written:
            return ()
        return fallthrough

    edges = {
        address: tuple(
            target for target in successors(entry) if target in instructions
        )
        for address, entry in instructions.items()
    }
    predecessors: dict[int, set[int]] = {
        address: set() for address in instructions
    }
    for source, destinations in edges.items():
        for destination in destinations:
            predecessors[destination].add(source)

    # Recover the unique fallthrough block that computes the indirect target.
    block = [dispatch_entry]
    cursor = dispatch_entry.address
    while True:
        candidates = [
            instructions[source]
            for source in predecessors.get(cursor, set())
            if source + instructions[source].size == cursor
        ]
        if len(candidates) != 1:
            break
        block.append(candidates[0])
        cursor = candidates[0].address
    block.reverse()
    positions = {entry.address: index for index, entry in enumerate(block)}

    def writes(entry: _Entry, register: int) -> bool:
        access = register_access(entry.instruction)
        # Unknown register effects must invalidate every proof that depends
        # on the register remaining unchanged.
        return access is None or register in access[1]

    def prior_writer(register: int, before: int) -> _Entry | None:
        return next(
            (
                entry for entry in reversed(block[:before])
                if writes(entry, register)
            ),
            None,
        )

    target_register = dispatch.operands[1].reg
    target_writer = prior_writer(target_register, len(block) - 1)
    if target_writer is None or target_writer.instruction is None:
        return None
    target_add = target_writer.instruction
    if (
        target_add.id != arm.ARM_INS_ADD
        or not _unconditional(target_add, arm)
        or not target_add.operands
        or target_add.operands[0].type != arm.ARM_OP_REG
        or target_add.operands[0].reg != target_register
    ):
        return None
    if len(target_add.operands) == 2:
        source_operands = (target_add.operands[0], target_add.operands[1])
    elif len(target_add.operands) == 3:
        source_operands = tuple(target_add.operands[1:])
    else:
        return None
    if any(op.type != arm.ARM_OP_REG for op in source_operands):
        return None

    roots = set(roots or {start})
    roots.add(start)
    unknown = object()
    cycle = object()
    memo: dict[tuple[int, int], object | int] = {}
    active: set[tuple[int, int]] = set()
    caller_saved = {
        arm.ARM_REG_R0, arm.ARM_REG_R1, arm.ARM_REG_R2,
        arm.ARM_REG_R3, arm.ARM_REG_R12, arm.ARM_REG_LR,
    }

    def before(address: int, register: int) -> object | int:
        key = (address, register)
        if key in memo:
            return memo[key]
        if key in active:
            return cycle
        if address in roots:
            return unknown
        incoming = predecessors.get(address, set())
        if not incoming:
            return unknown
        active.add(key)
        values = [after(source, register) for source in sorted(incoming)]
        active.remove(key)
        concrete = {value for value in values if isinstance(value, int)}
        result: object | int
        if any(value is unknown for value in values) or len(concrete) > 1:
            result = unknown
        elif concrete:
            result = next(iter(concrete))
        else:
            result = cycle
        memo[key] = result
        return result

    def operand_value(entry: _Entry, operand: Any) -> object | int:
        if operand.type == arm.ARM_OP_IMM:
            return int(operand.imm) & 0xFFFFFFFF
        if operand.type != arm.ARM_OP_REG:
            return unknown
        if operand.reg == arm.ARM_REG_PC:
            # Thumb high-register ADD observes address + 4 without the
            # word-alignment applied by literal LDR.
            return entry.address + 4
        return before(entry.address, operand.reg)

    base_stack_slots: set[int] = set()

    def reload(address: int, slot: int) -> object | int:
        """The value in ``[sp, #slot]`` if one store that no path avoids put it there."""

        stores = stack_slot_stores(instructions.values(), slot, arm)
        if len(stores) != 1:
            return unknown
        store, = stores
        ins = store.instruction
        if (ins.id != arm.ARM_INS_STR or not _unconditional(ins, arm) or ins.writeback
                or ins.operands[0].type != arm.ARM_OP_REG or ins.operands[1].mem.disp != slot):
            return unknown
        pending, seen = [address], set()
        while pending:
            current = pending.pop()
            for source in predecessors.get(current, ()):
                if source == store.address or source in seen:
                    continue
                access = register_access(instructions[source].instruction)
                if access is None or arm.ARM_REG_SP in access[1]:
                    return unknown
                seen.add(source)
                pending.append(source)
            if current in roots or not predecessors.get(current):
                return unknown
        base_stack_slots.add(slot)
        return before(store.address, ins.operands[0].reg)

    def after(address: int, register: int) -> object | int:
        entry = instructions[address]
        ins = entry.instruction
        if ins is None:
            return unknown
        if ins.group(capstone.CS_GRP_CALL) and register in caller_saved:
            return unknown
        access = register_access(ins)
        if access is None:
            return unknown
        _, written = access
        if register not in written:
            return before(address, register)
        if not _unconditional(ins, arm) or not ins.operands:
            return unknown
        destination = ins.operands[0]
        if destination.type != arm.ARM_OP_REG or destination.reg != register:
            return unknown
        if ins.id == arm.ARM_INS_LDR and len(ins.operands) == 2:
            memory = ins.operands[1]
            if (memory.type == arm.ARM_OP_MEM and memory.mem.base == arm.ARM_REG_SP
                    and not memory.mem.index and not ins.writeback):
                return reload(address, int(memory.mem.disp))
            if (
                memory.type != arm.ARM_OP_MEM
                or memory.mem.base != arm.ARM_REG_PC
                or memory.mem.index
                or ins.writeback
            ):
                return unknown
            literal = (
                ((entry.address + 4) & ~3)
                + int(memory.mem.disp)
            ) & 0xFFFFFFFF
            value = read_u32(literal)
            return unknown if value is None else value & 0xFFFFFFFF
        if ins.id == arm.ARM_INS_MOV and len(ins.operands) == 2:
            return operand_value(entry, ins.operands[1])
        if ins.id == arm.ARM_INS_ADD:
            if len(ins.operands) == 2:
                operands = (ins.operands[0], ins.operands[1])
            elif len(ins.operands) == 3:
                operands = tuple(ins.operands[1:])
            else:
                return unknown
            values = [operand_value(entry, operand) for operand in operands]
            if not all(isinstance(value, int) for value in values):
                return unknown
            return sum(values) & 0xFFFFFFFF
        return unknown

    proofs: list[dict[str, Any]] = []
    target_position = positions[target_writer.address]
    for offset_operand, base_operand in (
        source_operands, tuple(reversed(source_operands))
    ):
        offset_register = offset_operand.reg
        base_register = base_operand.reg
        load_entry = prior_writer(offset_register, target_position)
        if load_entry is None or load_entry.instruction is None:
            continue
        load = load_entry.instruction
        if (
            load.id != arm.ARM_INS_LDR
            or not _unconditional(load, arm)
            or len(load.operands) != 2
            or load.operands[0].type != arm.ARM_OP_REG
            or load.operands[0].reg != offset_register
            or load.operands[1].type != arm.ARM_OP_MEM
            or load.writeback
        ):
            continue
        memory = load.operands[1]
        if memory.mem.disp or memory.mem.index == 0 or memory.subtracted:
            continue
        table_address = before(load_entry.address, base_register)
        if not isinstance(table_address, int) or table_address % 4:
            continue
        memory_registers = (memory.mem.base, memory.mem.index)
        base_aliases = [
            register
            for register in memory_registers
            if before(load_entry.address, register) == table_address
        ]
        if len(base_aliases) != 1:
            continue
        scaled_register = next(
            register
            for register in memory_registers
            if register != base_aliases[0]
        )
        if memory.shift.type:
            continue
        load_position = positions[load_entry.address]
        scale_entry = prior_writer(scaled_register, load_position)
        if scale_entry is None or scale_entry.instruction is None:
            continue
        scale = scale_entry.instruction
        if (
            scale.id != arm.ARM_INS_LSL
            or not _unconditional(scale, arm)
            or len(scale.operands) not in {2, 3}
            or scale.operands[0].type != arm.ARM_OP_REG
            or scale.operands[0].reg != scaled_register
        ):
            continue
        if len(scale.operands) == 2:
            index_register = scaled_register
            shift_operand = scale.operands[1]
        else:
            if scale.operands[1].type != arm.ARM_OP_REG:
                continue
            index_register = scale.operands[1].reg
            shift_operand = scale.operands[2]
        if (
            shift_operand.type != arm.ARM_OP_IMM
            or int(shift_operand.imm) != 2
        ):
            continue
        if any(
            writes(entry, base_register)
            for entry in block[load_position + 1:target_position]
        ):
            continue
        scale_address = scale_entry.address
        for compare_entry in sorted(
            instructions.values(), key=lambda item: item.address
        ):
            compare = compare_entry.instruction
            if (
                compare is None
                or compare.id != arm.ARM_INS_CMP
                or not _unconditional(compare, arm)
                or len(compare.operands) != 2
                or compare.operands[0].type != arm.ARM_OP_REG
                or compare.operands[0].reg != index_register
                or compare.operands[1].type != arm.ARM_OP_IMM
            ):
                continue
            branch_address = compare_entry.address + compare_entry.size
            branch_entry = instructions.get(branch_address)
            if branch_entry is None or branch_entry.instruction is None:
                continue
            branch = branch_entry.instruction
            if (
                branch.id != arm.ARM_INS_B
                or branch.cc not in {
                    arm.ARM_CC_HI, arm.ARM_CC_HS,
                    arm.ARM_CC_LS, arm.ARM_CC_LO,
                }
            ):
                continue
            branch_target = direct_target(branch)
            if branch_target is None:
                continue
            if branch.cc in {arm.ARM_CC_LS, arm.ARM_CC_LO}:
                accepted = branch_target
            else:
                accepted = branch_entry.address + branch_entry.size
            maximum = int(compare.operands[1].imm)
            if branch.cc in {arm.ARM_CC_HS, arm.ARM_CC_LO}:
                maximum -= 1
            if maximum < 0:
                continue

            protected: list[int] = []
            cursor = accepted
            seen: set[int] = set()
            while cursor != scale_address:
                if cursor in seen or cursor not in instructions:
                    break
                seen.add(cursor)
                protected.append(cursor)
                entry = instructions[cursor]
                if writes(entry, index_register):
                    break
                destinations = edges.get(cursor, ())
                if len(destinations) != 1:
                    break
                cursor = destinations[0]
            if cursor != scale_address:
                continue
            scale_position = positions.get(scale_address)
            if scale_position is None:
                continue
            protected.extend(
                entry.address for entry in block[scale_position:]
            )
            protected_set = set(protected)
            if roots & protected_set:
                continue

            # Every entry into the value-dependent chain must be the proved
            # accepted edge or another instruction already in that chain.
            accepted_edge = branch_entry.address
            guard_target = None
            if accepted == branch_target:
                guard_target = accepted
            else:
                accepted_entry = instructions.get(accepted)
                if (
                    accepted_entry is not None
                    and accepted_entry.instruction is not None
                    and accepted_entry.instruction.id == arm.ARM_INS_B
                    and not is_conditional_jump(accepted_entry.instruction)
                    and len(edges.get(accepted, ())) == 1
                ):
                    accepted_edge = accepted
                    guard_target = edges[accepted][0]
            targets: list[int] = []
            for index in range(maximum + 1):
                relative = read_u32(table_address + index * 4)
                if relative is None:
                    targets = []
                    break
                targets.append((table_address + relative) & 0xFFFFFFFF)
            if (
                not targets
                or any(
                    target % 2
                    or not start <= target < end
                    or table_address <= target < table_address + len(targets) * 4
                    for target in targets
                )
            ):
                continue
            ranges = _address_ranges(
                protected_set, instructions
            )
            proofs.append(
                {
                    "kind": "thumb_relative_offset_table",
                    "instruction_offset": dispatch_entry.address - start,
                    "table_address": table_address,
                    "table_size": len(targets) * 4,
                    "entry_count": len(targets),
                    "entry_width": 4,
                    "targets": targets,
                    "target_offsets": [target - start for target in targets],
                    "protected_ranges": ranges,
                    "bound_instruction_offset": compare_entry.address - start,
                    **(
                        {
                            "guard_branch_offset": accepted_edge - start,
                            "guard_target_offset": guard_target - start,
                        }
                        if guard_target is not None
                        else {}
                    ),
                    "bounds_proof": "unsigned_guard_and_unclobbered_thumb_index",
                    "base_proof": "cfg_exact_pc_literal_callee_saved_dataflow",
                    "target_proof": "relative_word_table_plus_exact_base",
                    "index_register": int(index_register),
                    "base_register": int(base_register),
                    "maximum_index": maximum,
                    **({"base_stack_slots": sorted(base_stack_slots)} if base_stack_slots else {}),
                }
            )

    identities = {
        (
            int(proof["table_address"]),
            int(proof["table_size"]),
            tuple(int(target) for target in proof["targets"]),
        )
        for proof in proofs
    }
    if len(identities) != 1:
        if _linear_fallback and not proofs and not register_access_failed:
            decoder = capstone.Cs(
                capstone.CS_ARCH_ARM,
                capstone.CS_MODE_THUMB | capstone.CS_MODE_LITTLE_ENDIAN,
            )
            decoder.detail = True
            linear = [
                _Entry(
                    address=ins.address,
                    size=ins.size,
                    kind="instruction",
                    mode="thumb",
                    instruction=ins,
                )
                for ins in decoder.disasm(
                    body[:dispatch_entry.address - start + dispatch_entry.size],
                    start,
                )
            ]
            return thumb_relative_switch(
                linear,
                body,
                start,
                end,
                capstone,
                arm,
                read_u32,
                roots,
                _linear_fallback=False,
            )
        return None
    selected = min(
        proofs,
        key=lambda proof: int(proof["bound_instruction_offset"]),
    )
    # A loop may re-establish the same unsigned guard after the first
    # dispatch.  Preserve every independently proved compare/branch edge so
    # the caller can validate re-entry against the exact same table identity;
    # retaining only the first edge incorrectly rejects a legitimate loop
    # back-edge as an alternate entry.
    equivalent_edges = sorted(
        {
            (
                int(proof["guard_branch_offset"]),
                int(proof["guard_target_offset"]),
            )
            for proof in proofs
            if "guard_branch_offset" in proof
            and "guard_target_offset" in proof
            and (
                int(proof["table_address"]),
                int(proof["table_size"]),
                tuple(int(target) for target in proof["targets"]),
            )
            == next(iter(identities))
        }
    )
    if equivalent_edges:
        selected["equivalent_guard_edges"] = [
            {
                "guard_branch_offset": branch,
                "guard_target_offset": target,
                "proof": "same_index_bound_and_dispatch_identity_v1",
            }
            for branch, target in equivalent_edges
        ]
    # The second compare in a loop can be disconnected from the first
    # dispatch in the extracted worklist.  Revalidate such an edge directly
    # against the already-proved protected chain: same index register and
    # bound, entry at the chain start, no intervening control transfer, and
    # exact fallthrough to the same PC write.  This is a proof of equivalence,
    # not a waiver for arbitrary entries into the dispatcher.
    protected_set = {
        address
        for item in selected.get("protected_ranges", [])
        for address in range(int(item["start"]), int(item["end"]), 2)
    }
    protected_starts = {
        int(item["start"]) for item in selected.get("protected_ranges", [])
    }
    index_register = int(selected["index_register"])
    maximum_index = int(selected["maximum_index"])
    dispatch_address = start + int(selected["instruction_offset"])
    revalidated = {
        (
            int(item["guard_branch_offset"]),
            int(item["guard_target_offset"]),
        )
        for item in selected.get("equivalent_guard_edges", [])
    }
    for compare_entry in instructions.values():
        compare = compare_entry.instruction
        if (
            compare is None
            or compare.id != arm.ARM_INS_CMP
            or not _unconditional(compare, arm)
            or len(compare.operands) != 2
            or compare.operands[0].type != arm.ARM_OP_REG
            or int(compare.operands[0].reg) != index_register
            or compare.operands[1].type != arm.ARM_OP_IMM
            or int(compare.operands[1].imm) != maximum_index
        ):
            continue
        branch_address = compare_entry.address + compare_entry.size
        branch_entry = instructions.get(branch_address)
        if branch_entry is None or branch_entry.instruction is None:
            continue
        branch = branch_entry.instruction
        if branch.id != arm.ARM_INS_B or branch.cc not in {
            arm.ARM_CC_LS, arm.ARM_CC_LO,
        }:
            continue
        target = direct_target(branch)
        if target is None or target not in protected_starts:
            continue
        cursor = target
        valid = True
        seen: set[int] = set()
        while cursor != dispatch_address:
            if cursor in seen or cursor not in instructions:
                valid = False
                break
            seen.add(cursor)
            entry = instructions[cursor]
            ins = entry.instruction
            if ins is None or cursor not in protected_set:
                valid = False
                break
            if ins.group(capstone.CS_GRP_CALL):
                valid = False
                break
            if ins.group(capstone.CS_GRP_JUMP):
                valid = False
                break
            cursor += entry.size
        if valid:
            revalidated.add((branch_address - start, target - start))
    if revalidated:
        selected["equivalent_guard_edges"] = [
            {
                "guard_branch_offset": branch,
                "guard_target_offset": target,
                "proof": "same_index_bound_and_dispatch_identity_v1",
            }
            for branch, target in sorted(revalidated)
        ]
    return selected


def _unconditional(instruction: Any, arm: Any) -> bool:
    return instruction.cc in {arm.ARM_CC_AL, arm.ARM_CC_INVALID}


def _address_ranges(
    addresses: set[int], instructions: dict[int, _Entry]
) -> list[dict[str, int]]:
    ranges: list[dict[str, int]] = []
    for address in sorted(addresses):
        end = address + instructions[address].size
        if ranges and ranges[-1]["end"] == address:
            ranges[-1]["end"] = end
        else:
            ranges.append({"start": address, "end": end})
    return ranges


def relative_switch(
    entries: list[_Entry], body: bytes, start: int, end: int,
    capstone: Any, arm: Any,
    _linear_fallback: bool = True,
) -> dict[str, Any] | None:
    """Prove LSL/LDR/ADD-PC dispatch using register definitions and a guard.

    The proof is restricted to a contiguous fallthrough chain. Unknown writes,
    calls, predication, and flag writes kill the corresponding facts. The
    caller must reject alternate entries into the recorded protected chain.
    """
    dispatch_entry = next(
        (
            entry
            for entry in reversed(entries)
            if entry.kind == "instruction"
            and entry.mode == "arm"
            and entry.instruction is not None
        ),
        None,
    )
    if dispatch_entry is None:
        return None
    dispatch = dispatch_entry.instruction
    if (dispatch is None or dispatch.id != arm.ARM_INS_ADD
            or dispatch.cc != arm.ARM_CC_AL or len(dispatch.operands) != 3
            or dispatch.operands[0].reg != arm.ARM_REG_PC):
        return None
    instructions = {
        entry.address: entry
        for entry in entries
        if entry.kind == "instruction"
        and entry.mode == "arm"
        and entry.instruction is not None
    }
    ending_at: dict[int, list[_Entry]] = {}
    for entry in instructions.values():
        ending_at.setdefault(entry.address + entry.size, []).append(entry)

    def preceding_chain(last: _Entry) -> list[_Entry]:
        chain = [last]
        cursor = last.address
        while True:
            candidates = ending_at.get(cursor, ())
            if len(candidates) != 1:
                break
            entry = candidates[0]
            ins = entry.instruction
            if (ins is None or ins.group(capstone.CS_GRP_CALL)
                    or ins.group(capstone.CS_GRP_RET)
                    or (ins.group(capstone.CS_GRP_JUMP)
                        and ins.cc == arm.ARM_CC_AL)):
                break
            chain.append(entry)
            cursor = entry.address
        chain.reverse()
        return chain

    dispatch_chain = preceding_chain(dispatch_entry)
    chains: list[tuple[list[_Entry], int | None, int | None]] = [
        (dispatch_chain, None, None)
    ]
    dispatch_start = dispatch_chain[0].address
    for entry in sorted(instructions.values(), key=lambda item: item.address):
        ins = entry.instruction
        if (ins is None or ins.id != arm.ARM_INS_B
                or ins.cc not in {arm.ARM_CC_LS, arm.ARM_CC_LO}
                or not ins.operands
                or ins.operands[0].type != arm.ARM_OP_IMM
                or (int(ins.operands[0].imm) & ~1) != dispatch_start):
            continue
        predecessor = preceding_chain(entry)
        chains.append(
            (
                [*predecessor, *dispatch_chain],
                entry.address,
                dispatch_start,
            )
        )

    proofs = []
    for chain, guard_branch, guard_target in chains:
        # Earlier instructions in the same physical run can belong to a
        # predecessor selected by a different branch and needlessly poison
        # the dispatch facts.  A CMP is a self-contained start for the exact
        # unsigned bound; alternate-entry validation below still rejects any
        # path that can bypass it.
        starts = sorted({0, *[
            index
            for index, entry in enumerate(chain[:-1])
            if entry.instruction is not None
            and entry.instruction.id == arm.ARM_INS_CMP
        ]})
        for index in starts:
            proof = _relative_switch_chain(
                chain=chain[index:],
                body=body,
                start=start,
                end=end,
                capstone=capstone,
                arm=arm,
                guard_branch=guard_branch,
                guard_target=guard_target,
            )
            if proof is not None:
                proofs.append(proof)
    preliminary_identities = {
        (
            int(proof["table_address"]),
            int(proof["table_size"]),
            tuple(int(target) for target in proof["targets"]),
        )
        for proof in proofs
    }
    if len(preliminary_identities) != 1:
        if _linear_fallback:
            decoder = capstone.Cs(
                capstone.CS_ARCH_ARM,
                capstone.CS_MODE_ARM | capstone.CS_MODE_LITTLE_ENDIAN,
            )
            decoder.detail = True
            linear_entries = []
            for offset in range(
                0, dispatch_entry.address - start + dispatch_entry.size, 4
            ):
                decoded = list(
                    decoder.disasm(body[offset:offset + 4], start + offset, 1)
                )
                if decoded:
                    ins = decoded[0]
                    linear_entries.append(
                        _Entry(
                            address=ins.address,
                            size=ins.size,
                            kind="instruction",
                            mode="arm",
                            instruction=ins,
                        )
                    )
            linear_map = {entry.address: entry for entry in linear_entries}

            def raw_chain(last: _Entry) -> list[_Entry]:
                result = [last]
                cursor = last.address
                while cursor - 4 in linear_map:
                    candidate = linear_map[cursor - 4]
                    ins = candidate.instruction
                    try:
                        _, raw_written = ins.regs_access()
                    except Exception:
                        raw_written = ()
                    if (
                        ins is None
                        or ins.group(capstone.CS_GRP_CALL)
                        or ins.group(capstone.CS_GRP_RET)
                        or (
                            arm.ARM_REG_PC in raw_written
                            and ins.cc == arm.ARM_CC_AL
                        )
                        or (
                            ins.group(capstone.CS_GRP_JUMP)
                            and ins.cc == arm.ARM_CC_AL
                        )
                    ):
                        break
                    result.append(candidate)
                    cursor -= 4
                result.reverse()
                return result

            raw_dispatch = linear_map.get(dispatch_entry.address)
            if raw_dispatch is not None:
                dispatch_slice = raw_chain(raw_dispatch)
                dispatch_start = dispatch_slice[0].address
                selected = [dispatch_slice]
                for candidate in linear_entries:
                    ins = candidate.instruction
                    if (
                        ins is None
                        or ins.id != arm.ARM_INS_B
                        or ins.cc not in {arm.ARM_CC_LS, arm.ARM_CC_LO}
                        or not ins.operands
                        or ins.operands[0].type != arm.ARM_OP_IMM
                        or (int(ins.operands[0].imm) & ~1) != dispatch_start
                    ):
                        continue
                    selected.append([*raw_chain(candidate), *dispatch_slice])
                recovered = [
                    proof
                    for subset in selected
                    if (
                        proof := relative_switch(
                            subset,
                            body,
                            start,
                            end,
                            capstone,
                            arm,
                            _linear_fallback=False,
                        )
                    ) is not None
                ]
                identities = {
                    (
                        int(proof["table_address"]),
                        int(proof["table_size"]),
                        tuple(int(target) for target in proof["targets"]),
                    )
                    for proof in recovered
                }
                if len(identities) == 1:
                    return recovered[0]
        return None
    return min(
        proofs,
        key=lambda proof: (
            proof.get("guard_branch_offset") is None,
            int(proof.get("protected_start", start)),
        ),
    )


def _relative_switch_chain(
    *,
    chain: list[_Entry],
    body: bytes,
    start: int,
    end: int,
    capstone: Any,
    arm: Any,
    guard_branch: int | None,
    guard_target: int | None,
) -> dict[str, Any] | None:
    """Prove one contiguous or single guarded-edge A32 dispatch chain."""

    dispatch = chain[-1].instruction
    if dispatch is None:
        return None
    # Values are (constant, symbolic-input, multiplier) or a proved table load.
    regs: dict[int, tuple] = {}
    bounds: dict[tuple, int] = {}
    compare: tuple[tuple, int] | None = None
    memory_epoch = 0

    def reg_imm(ins: Any, register: int, immediate: int) -> bool:
        return (
            len(ins.operands) == 2
            and ins.operands[0].type == arm.ARM_OP_REG
            and ins.operands[0].reg == register
            and ins.operands[1].type == arm.ARM_OP_IMM
            and int(ins.operands[1].imm) == immediate
        )

    def nearest_zero(before_index: int, register: int) -> bool:
        for candidate in reversed(chain[:before_index]):
            ins = candidate.instruction
            try:
                _, written = ins.regs_access()
            except Exception:
                return False
            if register not in written:
                continue
            return (
                ins.id == arm.ARM_INS_MOV
                and ins.cc == arm.ARM_CC_AL
                and reg_imm(ins, register, 0)
            )
        return False

    composite_bounds: dict[int, tuple[int, int]] = {}
    for index in range(8, len(chain)):
        window = [item.instruction for item in chain[index - 8:index + 1]]
        if any(ins is None for ins in window):
            continue
        sub, sbc, low_cmp, high_flag, high_cmp, high_nonzero, high_zero, final_cmp, reject = window
        if (
            sub.id != arm.ARM_INS_SUB
            or not sub.update_flags
            or sub.cc != arm.ARM_CC_AL
            or len(sub.operands) != 3
            or sub.operands[0].type != arm.ARM_OP_REG
            or sub.operands[1].type != arm.ARM_OP_REG
            or sub.operands[2].type != arm.ARM_OP_IMM
        ):
            continue
        low = sub.operands[0].reg
        if (
            sbc.id != arm.ARM_INS_SBC
            or sbc.cc != arm.ARM_CC_AL
            or len(sbc.operands) != 3
            or sbc.operands[0].type != arm.ARM_OP_REG
            or sbc.operands[1].type != arm.ARM_OP_REG
            or sbc.operands[0].reg != sbc.operands[1].reg
            or sbc.operands[2].type != arm.ARM_OP_IMM
            or int(sbc.operands[2].imm) != 0
        ):
            continue
        high = sbc.operands[0].reg
        if (
            low_cmp.id != arm.ARM_INS_CMP
            or low_cmp.cc != arm.ARM_CC_AL
            or not reg_imm(low_cmp, low, int(low_cmp.operands[1].imm))
            or low_cmp.operands[1].type != arm.ARM_OP_IMM
        ):
            continue
        maximum = int(low_cmp.operands[1].imm)
        if (
            high_flag.id != arm.ARM_INS_MOV
            or high_flag.cc != arm.ARM_CC_HI
            or len(high_flag.operands) != 2
            or high_flag.operands[0].type != arm.ARM_OP_REG
            or high_flag.operands[1].type != arm.ARM_OP_IMM
            or int(high_flag.operands[1].imm) != 1
        ):
            continue
        flag = high_flag.operands[0].reg
        if (
            high_cmp.id != arm.ARM_INS_CMP
            or high_cmp.cc != arm.ARM_CC_AL
            or not reg_imm(high_cmp, high, 0)
            or high_nonzero.id != arm.ARM_INS_MOV
            or high_nonzero.cc != arm.ARM_CC_NE
            or not reg_imm(high_nonzero, high, 1)
            or high_zero.id != arm.ARM_INS_MOV
            or high_zero.cc != arm.ARM_CC_EQ
            or len(high_zero.operands) != 2
            or high_zero.operands[0].type != arm.ARM_OP_REG
            or high_zero.operands[0].reg != high
            or high_zero.operands[1].type != arm.ARM_OP_REG
            or high_zero.operands[1].reg != flag
            or final_cmp.id != arm.ARM_INS_CMP
            or final_cmp.cc != arm.ARM_CC_AL
            or not reg_imm(final_cmp, high, 0)
            or reject.id != arm.ARM_INS_B
            or reject.cc != arm.ARM_CC_NE
            or not nearest_zero(index - 5, flag)
        ):
            continue
        composite_bounds[chain[index].address] = (low, maximum)

    def reg_value(reg: int, address: int) -> tuple:
        if reg == arm.ARM_REG_PC:
            return (address + 8, None, 0)
        return regs.setdefault(reg, (0, (reg, chain[0].address), 1))

    def operand(op: Any, address: int) -> tuple | None:
        if op.type == arm.ARM_OP_IMM:
            return (int(op.imm) & 0xFFFFFFFF, None, 0)
        if op.type != arm.ARM_OP_REG:
            return None
        value = reg_value(op.reg, address)
        if op.shift.type:
            if op.shift.type != arm.ARM_SFT_LSL or len(value) != 3:
                return None
            shift = int(op.shift.value)
            return (value[0] << shift, value[1], value[2] << shift)
        return value

    def add(lhs: tuple | None, rhs: tuple | None, sign: int = 1) -> tuple | None:
        if lhs is None or rhs is None or len(lhs) != 3 or len(rhs) != 3:
            return None
        if lhs[1] is not None and rhs[1] is not None and lhs[1] != rhs[1]:
            return None
        return (lhs[0]+sign*rhs[0], lhs[1] or rhs[1], lhs[2]+sign*rhs[2])

    for entry in chain:
        ins = entry.instruction
        ops = ins.operands
        if entry.address in composite_bounds:
            low, maximum = composite_bounds[entry.address]
            value = reg_value(low, entry.address)
            if len(value) == 3 and value[1] is not None:
                variable = ("composite_guard", entry.address)
                bounds[variable] = maximum
                for reg, current in list(regs.items()):
                    if current == value:
                        regs[reg] = (0, variable, 1)
            continue
        if ins.id == arm.ARM_INS_CMP and len(ops) == 2:
            left, right = (operand(op, entry.address) for op in ops)
            candidate = (
                (left, right[0])
                if left is not None
                and right is not None
                and right[1] is None
                else None
            )
            if ins.cc == arm.ARM_CC_AL:
                compare = candidate
            elif candidate != compare:
                compare = None
            continue
        try:
            _, early_writes = ins.regs_access()
        except Exception:
            return None
        rejecting_terminal = (
            ins.cc in {arm.ARM_CC_HI, arm.ARM_CC_HS}
            and arm.ARM_REG_PC in early_writes
        )
        if ins.id == arm.ARM_INS_B or rejecting_terminal:
            taken_guard = (
                guard_branch == entry.address
                and guard_target is not None
                and ins.id == arm.ARM_INS_B
                and ins.cc in {arm.ARM_CC_LS, arm.ARM_CC_LO}
            )
            fallthrough_guard = (
                guard_branch is None
                and ins.cc in {arm.ARM_CC_HI, arm.ARM_CC_HS}
            )
            if (taken_guard or fallthrough_guard) and compare is not None:
                value, maximum = compare
                maximum -= int(ins.cc in {arm.ARM_CC_HS, arm.ARM_CC_LO})
                if len(value) == 3 and value[1] is not None and maximum >= 0:
                    # The unsigned comparison bounds the complete 32-bit
                    # value, including wrapping SUB used to normalize cases.
                    # Rebase its still-live aliases to that bounded value.
                    variable = ("guard", entry.address)
                    bounds[variable] = maximum
                    if value[0] == 0 and value[2] == 1:
                        # Preserve the bound for an exact reload of the same
                        # unchanged stack word, not only registers live at
                        # the comparison.
                        bounds[value[1]] = maximum
                    for reg, current in list(regs.items()):
                        if current == value:
                            regs[reg] = (0, variable, 1)
            continue
        if ins.update_flags:
            compare = None
        result = None
        if ins.cc == arm.ARM_CC_AL and ops and ops[0].type == arm.ARM_OP_REG:
            if ins.id in {arm.ARM_INS_MOV, arm.ARM_INS_MOVW, arm.ARM_INS_LSL} and len(ops) == 2:
                result = operand(ops[1], entry.address)
            elif ins.id == arm.ARM_INS_LSL and len(ops) == 3 and ops[2].type == arm.ARM_OP_IMM:
                value = operand(ops[1], entry.address)
                if value is not None and len(value) == 3:
                    shift = int(ops[2].imm)
                    result = (value[0] << shift, value[1], value[2] << shift)
            elif ins.id in {arm.ARM_INS_ADD, arm.ARM_INS_SUB} and len(ops) == 3:
                lhs, rhs = (operand(op, entry.address) for op in ops[1:])
                if ins is dispatch:
                    for loaded, base in ((lhs, rhs), (rhs, lhs)):
                        if loaded is None or base is None or len(loaded) != 4 or len(base) != 3:
                            continue
                        _, table_address, variable, maximum = loaded
                        if base != (table_address, None, 0):
                            continue
                        size = (maximum + 1) * 4
                        offset = table_address - start
                        if offset < 0 or offset + size > len(body) or table_address % 4:
                            continue
                        targets = [
                            (table_address + int.from_bytes(body[i:i+4], "little")) & 0xFFFFFFFF
                            for i in range(offset, offset + size, 4)
                        ]
                        if any(t % 4 or not start <= t < end or table_address <= t < table_address+size for t in targets):
                            continue
                        return {
                            "kind": "a32_relative_offset_table",
                            "instruction_offset": entry.address-start,
                            "table_address": table_address, "table_offset": offset,
                            "table_size": size, "entry_count": maximum+1,
                            "entry_width": 4, "targets": targets,
                            "target_offsets": [t-start for t in targets],
                            "protected_start": chain[0].address+chain[0].size,
                            "protected_end": entry.address,
                            "protected_ranges": _chain_protected_ranges(
                                chain, guard_branch
                            ),
                            **(
                                {
                                    "guard_branch_offset": guard_branch-start,
                                    "guard_target_offset": guard_target-start,
                                }
                                if guard_branch is not None
                                and guard_target is not None
                                else {}
                            ),
                            "bounds_proof": "unsigned_guard_and_unclobbered_index",
                            "target_proof": "relative_word_table_plus_exact_base",
                        }
                    return None
                result = add(lhs, rhs, -1 if ins.id == arm.ARM_INS_SUB else 1)
            elif ins.id == arm.ARM_INS_LDR and len(ops) == 2 and not ins.writeback and ops[1].type == arm.ARM_OP_MEM:
                mem = ops[1].mem
                address = reg_value(mem.base, entry.address)
                if mem.index:
                    indexed = reg_value(mem.index, entry.address)
                    if ops[1].shift.type:
                        if ops[1].shift.type != arm.ARM_SFT_LSL or len(indexed) != 3:
                            indexed = None
                        else:
                            shift = int(ops[1].shift.value)
                            indexed = (indexed[0] << shift, indexed[1], indexed[2] << shift)
                    address = add(address, indexed, -1 if ops[1].subtracted else 1)
                address = add(address, (int(mem.disp), None, 0))
                if address is not None and address[2] == 4 and address[1] in bounds:
                    result = ("table", address[0], address[1], bounds[address[1]])
                elif address is not None:
                    result = (
                        0,
                        ("word_load", memory_epoch, address),
                        1,
                    )
        try:
            _, writes = ins.regs_access()
        except Exception:
            return None
        for reg in writes:
            regs[reg] = (0, (reg, entry.address), 1)
        if any(reg in writes for reg in (arm.ARM_REG_CPSR, arm.ARM_REG_APSR, arm.ARM_REG_APSR_NZCV)):
            compare = None
        if result is not None:
            regs[ops[0].reg] = result
        if ins.mnemonic.lower().startswith(("str", "stm")):
            memory_epoch += 1
    return None


def _chain_protected_ranges(
    chain: list[_Entry], guard_branch: int | None
) -> list[dict[str, int]]:
    """Return exact contiguous instruction ranges whose entry needs re-proof."""

    protected = [
        entry
        for entry in chain
        if guard_branch is None or entry.address > guard_branch
    ]
    ranges: list[dict[str, int]] = []
    for entry in protected:
        if ranges and ranges[-1]["end"] == entry.address:
            ranges[-1]["end"] = entry.address + entry.size
        else:
            ranges.append(
                {"start": entry.address, "end": entry.address + entry.size}
            )
    return ranges

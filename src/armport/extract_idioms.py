"""Multi-instruction idioms and proofs over decoded entries."""

from __future__ import annotations

from collections.abc import Iterable, Iterator
from dataclasses import replace
from itertools import islice
from typing import Any

from .extract_elf import _hidden_name, _section_containing
from .extract_instructions import (
    _a32_immediate_control_target,
    _direct_control_target, _instruction_is_conditional, _instruction_register_access,
    _is_return_instruction, known_noreturn_call, _memory_width, _multi_stack_registers,
    _pc_literal_address, _relocation_for_instruction, _stack_adjustment, _stack_return_details,
    _writes_pc_indirectly,
)
from .extract_models import _DiscoveredTarget, _Entry, _RelocationEvidence


_GOT_ADDRESS_RELOCATIONS = {
    "R_ARM_ABS32",
    "R_ARM_GLOB_DAT",
    "R_ARM_JUMP_SLOT",
    "R_ARM_RELATIVE",
    "R_ARM_TARGET1",
}


def proved_noreturn_function(exits: dict[str, Any]) -> bool:
    """Recognize the extraction proof used for opaque terminal boundaries."""
    return (
        exits.get('proved_noreturn') is True
        and exits.get('proof') == 'all_reachable_exits_are_exact_noreturn_calls_or_tails'
        and exits.get('return_instruction_offsets') == []
        and exits.get('other_exit_instruction_offsets') == []
        and bool(exits.get('noreturn_instruction_offsets'))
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


def _last_instructions(entries: list[_Entry], count: int, *, decoded: bool = False) -> list[_Entry]:
    """The last instructions decoded so far.

    The walk asks this at every exit, so it must not depend on how much of the
    function is already decoded: a static initializer can have 100,000 instructions.
    """

    found = (item for item in reversed(entries)
             if item.kind == "instruction" and (not decoded or item.instruction is not None))
    return list(islice(found, count))[::-1]


def _a32_pc_to_lr_call_predecessor(*, entries, branch_address, arm_const):
    """Adjacent, unconditional LR := architectural PC with no other effects.

    ADD/SUB immediate zero are the old compiler's equivalent MOV spelling.
    Keep the existing MOV proof and artifact identities intact.
    """
    old = _a32_mov_lr_pc_call_predecessor(entries=entries,
        branch_address=branch_address, arm_const=arm_const)
    if old is not None:
        return old
    instructions = _last_instructions(entries, 2)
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


def _a32_equal_link_call(*, entries, branch, target, body, start):
    """Find the "set LR, branch" pair that an ADD LR,PC,#n / B equals.

    Hand-written code gives several branches one return address: LR := L, then
    a branch to X. When the words just before L are the ordinary call spelling
    of the same transfer (LR := PC, B X), both pairs set the same LR and reach
    the same X, so the first branch may enter the second pair instead. Returns
    the address of that pair, whose return address is the next instruction.
    """
    instructions = _last_instructions(entries, 2)
    if (len(instructions) != 2 or instructions[1].address != branch
            or any(item.mode != "arm" or item.size != 4 for item in instructions)
            or instructions[0].address + 4 != branch or instructions[0].instruction is None):
        return None
    word = int.from_bytes(bytes(instructions[0].instruction.bytes), "little")
    if word & 0xFFFFF000 not in (0xE28FE000, 0xE24FE000):
        return None
    rotate = (word >> 8 & 15) * 2
    value = (word & 255) >> rotate | (word & 255) << (32 - rotate) & 0xFFFFFFFF
    link = branch + 4 + (value if word & 0x00800000 else -value) & 0xFFFFFFFF
    pair = link - 8
    if not value or link % 4 or not start <= pair <= start + len(body) - 12:
        return None
    producer, twin = (int.from_bytes(body[pair-start+n:pair-start+n+4], "little") for n in (0, 4))
    if producer != 0xE1A0E00F and producer & 0xFFFFF0FF not in (0xE28FE000, 0xE24FE000):
        return None
    reached = _a32_immediate_control_target(twin.to_bytes(4, "little"), pair + 4)
    if twin >> 24 != 0xEA or reached is None or reached[0] != target:
        return None
    return pair


def _a32_mov_lr_pc_call_predecessor(
    *,
    entries: list[_Entry],
    branch_address: int,
    arm_const: Any,
) -> int | None:
    """Recognize the old A32 two-instruction spelling of a direct call."""

    instructions = _last_instructions(entries, 2)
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


def _a32_inline_word_call_predecessor(*, entries, branch_address, body, start):
    """Find the ``ADD LR,PC,#4`` of a call that returns after one inline word.

    Mono leaves a zero word behind an interface call for the runtime to look
    at. That word is also a complete A32 instruction without effect (``ANDEQ
    r0,r0,r0``), so returning to it instead of past it changes nothing, while
    LR keeps the value the runtime expects.
    """
    instructions = _last_instructions(entries, 2)
    following = body[branch_address + 4 - start:branch_address + 8 - start]
    if (
        len(instructions) == 2
        and all(item.mode == "arm" and item.size == 4 for item in instructions)
        and [item.address for item in instructions] == [branch_address - 4, branch_address]
        and instructions[0].instruction is not None
        and bytes(instructions[0].instruction.bytes) == (0xE28FE004).to_bytes(4, "little")
        and following == bytes(4)
        and branch_address + 8 < start + len(body)
    ):
        return instructions[0].address
    return None


def _a32_frame_slot_return(*, instruction, entries, arm_const):
    """Recognize the end of a handler that kept its return address in the frame.

    Mono calls ``finally`` and ``filter`` blocks without a frame of their own:
    the block starts with ``STR lr,[rB,#n]`` and ends with ``LDR rT,[rB,#n];
    MOV pc,rT``. The emitter compares the target with the activation's return
    address, so this only says which form the exit has.
    """

    def slot(item, name):
        found = item.instruction
        if (
            found.mnemonic.lower() != name or int(found.size) != 4 or bool(found.writeback)
            or _instruction_is_conditional(found, arm_const) or len(found.operands) != 2
            or found.operands[1].type != arm_const.ARM_OP_MEM or found.operands[1].mem.index
        ):
            return None
        memory = found.operands[1].mem
        return found.operands[0].reg, memory.base, int(memory.disp)

    code = _last_instructions(entries, 3, decoded=True)
    if (
        len(code) < 3 or code[-1].address != int(instruction.address)
        or code[-2].address + 4 != code[-1].address
        or instruction.mnemonic.lower() != "mov" or int(instruction.size) != 4
        or _instruction_is_conditional(instruction, arm_const) or len(instruction.operands) != 2
        or any(item.type != arm_const.ARM_OP_REG for item in instruction.operands)
        or instruction.operands[0].reg != arm_const.ARM_REG_PC
    ):
        return None
    loaded = slot(code[-2], "ldr")
    if (
        loaded is None or loaded[0] != instruction.operands[1].reg or loaded[1] == arm_const.ARM_REG_PC
        or not any(slot(item, "str") == (arm_const.ARM_REG_LR, *loaded[1:]) for item in entries
                   if item.kind == "instruction" and item.instruction is not None
                   and item is not code[-1] and item is not code[-2])
    ):
        return None
    return {
        "target_addressing": "frame_slot_load",
        "target_register": instruction.reg_name(loaded[0]),
        "frame_register": instruction.reg_name(loaded[1]),
        "frame_offset": loaded[2],
    }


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
        instructions = _last_instructions(entries, 3, decoded=True)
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


def _a32_indirect_register_call_target(instruction: Any) -> dict[str, Any] | None:
    """Recognize ``BX rN`` or ``MOV pc,rN`` as the transfer of an old A32 indirect-call pair.

    From ARMv7 on both take the instruction set from bit 0 of the register.
    The ``MOV LR,PC`` in front, which makes it a call, is proved separately.
    """

    word = int.from_bytes(bytes(instruction.bytes), "little") if int(instruction.size) == 4 else 0
    register = word & 15
    if word & 0xFFFFFFF0 not in (0xE12FFF10, 0xE1A0F000) or register > 12:
        return None
    return {
        "target_addressing": "register",
        "target_register": f"r{register}",
        "target_pc_write": "bx_interworking" if word >> 20 == 0xE12 else "alu_write_pc_interworking",
    }


def _a32_pc_relative_slot_jump(
    *,
    instruction: Any,
    entries: list[_Entry],
    control_targets: Any,
    arm_const: Any,
) -> dict[str, Any] | None:
    """Recognize a linkage stub that jumps through its own table slot.

    ``LDR rX,[pc,#n]`` followed directly by ``LDR pc,[pc,rX]`` reads a constant
    offset and then one fixed pointer slot. LR and SP are the caller's, so this
    is a tail transfer. Mono emits it for every call between compiled methods,
    and in its helpers with the constant between the two loads and a branch
    over it.
    """

    instructions = _last_instructions(entries, 3, decoded=True)
    if len(instructions) < 2 or instructions[-1].address != int(instruction.address):
        return None
    address = int(instruction.address)
    producer = instructions[-2]
    skip = bytes(producer.instruction.bytes) == (0xEA000000).to_bytes(4, "little")
    if skip and len(instructions) > 2 and producer.address + 8 == address:
        producer = instructions[-3]
        adjacent = producer.address + 12 == address
    else:
        adjacent = producer.address + 4 == address and address not in control_targets
    offset = producer.instruction
    if not adjacent:
        return None
    for item in (offset, instruction):
        if (
            item.mnemonic.lower() != "ldr" or int(item.size) != 4 or bool(item.writeback)
            or _instruction_is_conditional(item, arm_const) or len(item.operands) != 2
            or item.operands[1].type != arm_const.ARM_OP_MEM
            or item.operands[1].mem.base != arm_const.ARM_REG_PC
        ):
            return None
    literal, slot = offset.operands[1], instruction.operands[1]
    if (
        offset.operands[0].type != arm_const.ARM_OP_REG or literal.mem.index
        or offset.operands[0].reg == arm_const.ARM_REG_PC
        or (skip and int(literal.mem.disp))
        or instruction.operands[0].type != arm_const.ARM_OP_REG
        or instruction.operands[0].reg != arm_const.ARM_REG_PC
        or slot.mem.index != offset.operands[0].reg or int(slot.mem.disp)
        or int(getattr(slot.shift, "type", 0)) or bool(getattr(slot, "subtracted", False))
    ):
        return None
    return {
        "target_addressing": "pc_relative_slot_load",
        "target_index_register": instruction.reg_name(offset.operands[0].reg),
        "target_pc_write": "load_write_pc_interworking",
    }


def _code_words(entries: Iterable[_Entry]) -> Iterator[tuple[int, int]]:
    """Address and encoding of each decoded A32 instruction, in the order of ``entries``."""

    return ((item.address, int.from_bytes(bytes(item.instruction.bytes), "little")) for item in entries
            if item.kind == "instruction" and item.instruction is not None and item.mode == "arm")


def _last_code_words(entries: list[_Entry], count: int) -> list[tuple[int, int]]:
    return list(islice(_code_words(reversed(entries)), count))[::-1]


# STMDB sp!,{r0-r12,lr} and LDM sp,{r0-r12,lr}: every register a caller can observe.
_SAVE_ALL, _LOAD_ALL = 0xE92D5FFF, 0xE89D5FFF
_RESULT_FROM_IP = 0xE1A0000C  # MOV r0, ip


def _a32_context_trampoline_exit(*, entries: list[_Entry], start: int, data_follows: bool) -> dict[str, Any] | None:
    """Classify the exits of trampolines that carry a caller's whole register state.

    A small trampoline saves every register and links to a shared one with
    ``BLX rN``; the word behind that call is an argument, so nothing returns to
    it and the call is a jump that sets LR. The shared one reloads all of the
    registers, LR included, which it never saved itself. Its ``BX lr`` then
    returns for the function whose registers those are. A helper that computes
    a value moves it from its reloaded slot to r0 on the way.
    """

    ending = _last_code_words(entries, 4)
    address, word = ending[-1]
    first = next(_code_words(entries))
    if word & 0xFFFFFFF0 == 0xE12FFF30 and data_follows and first == (start, _SAVE_ALL):
        return {"proof": "terminal_a32_linked_jump_with_inline_argument"}
    if word == 0xE12FFF1E and first[1] != _SAVE_ALL and len(ending) > 2:
        adjust = ending[-2]
        reload = ending[-3]
        if len(ending) > 3 and reload == (address - 8, _RESULT_FROM_IP):
            reload = (ending[0][0] + 4, ending[0][1])
        if (
            reload == (address - 8, _LOAD_ALL) and adjust[0] == address - 4
            and adjust[1] & 0xFFFFF000 == 0xE28DD000
            # STMDB sp!,{..lr}, STR lr,[..]
            and not any(value & 0xFFFF4000 == 0xE92D4000 or value & 0xFC10F000 == 0xE400E000 for _, value in _code_words(entries))
        ):
            return {"proof": "terminal_a32_caller_context_return"}
    return None


def _a32_stored_slot_jump(entries: list[_Entry]) -> dict[str, Any] | None:
    """Recognize ``STR rX,[sp,#n]; LDM sp!,{..,pc}`` that pops the stored word into PC."""

    words = _last_code_words(entries, 2)
    if len(words) < 2 or words[-2][0] + 4 != words[-1][0]:
        return None
    store, load = words[-2][1], words[-1][1]
    count = (load & 0xFFFF).bit_count()
    if load & 0xFFFF8000 != 0xE8BD8000 or store & 0xFFFF0FFF != 0xE58D0000 | 4 * (count - 1):
        return None
    return {"target_register": f"r{store >> 12 & 15}", "proof": "terminal_a32_stored_stack_slot_jump"}


def _a32_argument_slot_jump(entries: list[_Entry], start: int) -> dict[str, Any] | None:
    """Recognize a stub that forwards to a pointer in one of its argument objects.

    ``LDR ip,[r0-r3,#n]``, then only register moves and loads into arguments,
    then ``MOV pc,ip``. SP and LR stay the caller's.
    """

    if _last_code_words(entries, 1)[-1][1] != 0xE1A0F00C:
        return None
    words = list(_code_words(entries))
    if (
        len(words) < 2 or [address for address, _ in words] != [start + 4 * index for index in range(len(words))]
        or words[0][1] & 0xFFFCF000 != 0xE590C000
        or any(word & 0xFFFFCFFC != 0xE1A00000 and word & 0xFFFCC000 != 0xE5900000 for _, word in words[1:-1])
    ):
        return None
    return {"target_register": "r12", "proof": "terminal_a32_argument_slot_jump"}


# LDR/STR pairs that move pc, sp and fp into the register image, then
# ADD ip,r0,#12; LDM ip,{r0-r12,sp,lr,pc}.
_MONO_RESTORE_CONTEXT = (
    0xE590C000, 0xE580C048, 0xE590C008, 0xE580C040, 0xE590C004, 0xE580C038, 0xE280C00C, 0xE89CFFFF,
)


def _a32_mono_context_restore(entries: list[_Entry], start: int) -> dict[str, Any] | None:
    """Classify Mono's exact context restore, which resumes a ``catch`` handler."""

    expected = [(start + 4 * index, word) for index, word in enumerate(_MONO_RESTORE_CONTEXT)]
    if list(islice(_code_words(entries), len(expected) + 1)) != expected:
        return None
    return {
        "kind": "unwinder_register_restore",
        "context_register": "r0",
        "restored_registers": [*(f"r{index}" for index in range(13)), "sp", "lr", "pc"],
        "lowering_class": "sr_resume",
        "proof": "exact_mono_a32_restore_context_v1",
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


def _deliberate_crash(entries: list[_Entry], start: int, arm_const: Any) -> bool:
    """Whether the function, decoded in a line from its entry, just stored to address 0.

    ``*(int *)0 = n`` is how programs abort on purpose. No process has memory
    in its first page, so the store never completes. Only the plain form
    counts: constants, then the store, with nothing that could change its base.
    """

    last = _last_instructions(entries, 1)
    zero: set[int] = set()
    expected = start
    for entry in entries:
        if entry.kind != "instruction":
            continue
        instruction = entry.instruction
        if instruction is None or entry.address != expected or _instruction_is_conditional(instruction, arm_const):
            return False
        expected += entry.size
        operands = instruction.operands
        if entry is last[0]:
            return (
                instruction.id == arm_const.ARM_INS_STR and len(operands) == 2 and not instruction.writeback
                and operands[1].type == arm_const.ARM_OP_MEM and operands[1].mem.base in zero
                and not operands[1].mem.index and 0 <= operands[1].mem.disp < 4096
            )
        if (instruction.id not in {arm_const.ARM_INS_MOV, arm_const.ARM_INS_MOVS} or len(operands) != 2
                or operands[0].type != arm_const.ARM_OP_REG or operands[0].reg == arm_const.ARM_REG_PC
                or operands[1].type != arm_const.ARM_OP_IMM):
            return False
        (zero.add if operands[1].imm == 0 else zero.discard)(operands[0].reg)
    return False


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


def _a32_wide_bound(load: Any, compare: Any, index: Any, bound: Any, arm_const: Any) -> Any | None:
    """The MOVW directly before ``compare`` that supplies its register bound."""

    if (
        load is None
        or load.mnemonic.lower() != "movw"
        or _instruction_is_conditional(load, arm_const)
        or int(load.address) + int(load.size) != int(compare.address)
        or load.operands[0].reg != bound.reg
        or bound.reg == index.reg
        or int(getattr(bound.shift, "type", 0))
    ):
        return None
    return load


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
    A bound too wide for an immediate comes from the MOVW before the compare.
    """

    if (
        instruction.id != arm_const.ARM_INS_ADD
        or instruction.cc != arm_const.ARM_CC_LS
        or instruction.update_flags
        or not preceding or preceding[-1].instruction is None
    ):
        return None
    compare = preceding[-1].instruction
    if (
        int(compare.address) + int(compare.size) != int(instruction.address)
        or compare.mnemonic.lower() != "cmp"
        or _instruction_is_conditional(compare, arm_const)
        or len(compare.operands) != 2
    ):
        return None
    index_operand, bound_operand = compare.operands
    bound_load = None
    if bound_operand.type == arm_const.ARM_OP_REG and len(preceding) > 1:
        bound_load = _a32_wide_bound(
            preceding[-2].instruction, compare, index_operand, bound_operand, arm_const)
        if bound_load is not None:
            bound_operand = bound_load.operands[1]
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
        **({} if bound_load is None else {
            "bound_load_instruction_offset": int(bound_load.address) - function_start}),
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
                known_noreturn_call(target_name)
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
    crash_store: int | None = None,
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
            if address == crash_store:
                saw_noreturn = True
                continue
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
                known_noreturn_call(target_name)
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

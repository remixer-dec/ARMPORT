"""No-return imports called through a literal GOT offset.

GCC's PIC code calls an import as ``ldr rI, [pc, #n]; mov lr, pc; ldr pc,
[rG, rI]``. ``rG`` holds the GOT address, which a long function spills, reloads
and moves until a data-flow proof loses it. The module has one GOT and the
offset is a constant beside the call, so the slot is known without ``rG``.
"""

from __future__ import annotations

from typing import Any

from .extract_instructions import known_noreturn_call

_MOV_LR_PC = bytes.fromhex("0fe0a0e1")
_SLOT_RELOCATIONS = ("R_ARM_JUMP_SLOT", "R_ARM_GLOB_DAT", "R_ARM_ABS32")


def global_offset_table(elf: Any) -> int | None:
    """The GOT address that PIC code adds its offsets to (DT_PLTGOT)."""

    cached = getattr(elf, "_armport_got_v1", None)
    if cached is None:
        dynamic = elf.get_section_by_name(".dynamic")
        found = {
            int(tag.entry.d_val)
            for tag in (dynamic.iter_tags() if hasattr(dynamic, "iter_tags") else ())
            if tag.entry.d_tag == "DT_PLTGOT"
        }
        cached = (found.pop() if len(found) == 1 else None,)
        setattr(elf, "_armport_got_v1", cached)
    return cached[0]


def got_indexed_noreturn_calls(
    *,
    entries: list[Any],
    roots: set[int],
    body: bytes,
    start: int,
    relocations: dict[int, Any],
    got: int | None,
    capstone: Any,
    arm_const: Any,
) -> dict[int, dict[str, Any]]:
    """Find the calls in a rejected A32 decode whose slot is a no-return import.

    The offset must be loaded from a literal of this function in the same
    straight line, with no known entry between the load and the call. Emitted
    code traps after such a call, so a wrong answer stops instead of running on.
    """

    if got is None:
        return {}
    arm = arm_const
    code = {
        entry.address: entry.instruction
        for entry in entries
        if entry.kind == "instruction" and entry.mode == "arm" and entry.instruction is not None
    }
    joins = set(roots)
    for instruction in code.values():
        if instruction.group(capstone.CS_GRP_JUMP) or instruction.group(capstone.CS_GRP_CALL):
            joins.update(
                int(item.imm) for item in instruction.operands if item.type == arm.ARM_OP_IMM
            )

    def literal_offset(register: int, call: int) -> int | None:
        address = call
        while address not in joins and address - 4 in code:
            address -= 4
            instruction = code[address]
            if instruction.group(capstone.CS_GRP_JUMP) or instruction.group(capstone.CS_GRP_CALL):
                return None
            _, writes = instruction.regs_access()
            if register not in writes:
                continue
            operands = instruction.operands
            if (
                instruction.id != arm.ARM_INS_LDR
                or instruction.cc not in (arm.ARM_CC_AL, arm.ARM_CC_INVALID)
                or instruction.writeback
                or len(operands) != 2
                or operands[1].type != arm.ARM_OP_MEM
                or operands[1].mem.base != arm.ARM_REG_PC
                or operands[1].mem.index
            ):
                return None
            literal = address + 8 + operands[1].mem.disp - start
            if literal % 4 or not 0 <= literal <= len(body) - 4:
                return None
            return int.from_bytes(body[literal : literal + 4], "little")
        return None

    found: dict[int, dict[str, Any]] = {}
    for address, instruction in sorted(code.items()):
        offset = address - start
        operands = instruction.operands
        if (
            instruction.id != arm.ARM_INS_LDR
            or offset < 4
            or body[offset - 4 : offset] != _MOV_LR_PC
            or instruction.cc not in (arm.ARM_CC_AL, arm.ARM_CC_INVALID)
            or instruction.writeback
            or len(operands) != 2
            or operands[0].type != arm.ARM_OP_REG
            or operands[0].reg != arm.ARM_REG_PC
            or operands[1].type != arm.ARM_OP_MEM
            or operands[1].shift.type
            or operands[1].subtracted
            or operands[1].mem.disp
            or not operands[1].mem.index
        ):
            continue
        memory = operands[1].mem
        for index in (memory.index, memory.base):
            value = literal_offset(index, address)
            slot = None if value is None else (got + value) & 0xFFFFFFFF
            relocation = relocations.get(slot)
            if (
                relocation is not None
                and relocation.type_name in _SLOT_RELOCATIONS
                and relocation.symbol_type in ("STT_FUNC", "STT_NOTYPE")
                and known_noreturn_call(relocation.symbol)
            ):
                found[address] = dict(
                    symbol=relocation.symbol, slot_address=slot,
                    proof="a32_literal_offset_from_module_got",
                )
                break
    return found

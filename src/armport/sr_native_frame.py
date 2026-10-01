"""Fail-closed return-address provenance for the SR AArch64 native boundary.

This is not a general emulator: unknown writes lose provenance and unknown
stores invalidate saved stack values. Only the native ABI's guest context
and window pointers are initially known to be disjoint from the host stack.
"""

from __future__ import annotations

from typing import Any

from capstone import arm64_const as ac

Value = tuple[str, int] | None
Frame = tuple[tuple[Value, ...], tuple[tuple[int, int, Value], ...]]
ENTRY_LR: Value = ("entry_lr", 0)


def initial_native_frame() -> Frame:
    regs: list[Value] = [None] * 32
    regs[15], regs[28], regs[30], regs[31] = ("nonstack", 0), ("nonstack", 1), ENTRY_LR, ("stack", 0)
    return tuple(regs), ()


def _index(instruction: Any, register: int) -> int | None:
    name = instruction.reg_name(register)
    if name in {"sp", "wsp"}:
        return 31
    if name == "lr":
        return 30
    if name == "fp":
        return 29
    if len(name) >= 2 and name[0] in {"x", "w"} and name[1:].isdigit():
        return int(name[1:])
    return None


def safe_native_return(frame: Frame) -> bool:
    return frame[0][30] == ENTRY_LR and frame[0][31] == ("stack", 0)


def native_call_frame(frame: Frame) -> Frame:
    regs = list(frame[0])
    # The trusted C ABI may clobber every caller-saved GPR, including x30.
    for index in (*range(19), 30):
        regs[index] = None
    return tuple(regs), frame[1]


def step_native_frame(instruction: Any, frame: Frame) -> Frame:
    previous, saved = frame
    regs = list(previous)
    slots = {offset: (width, value) for offset, width, value in saved}
    operands, name = instruction.operands, instruction.mnemonic

    def value(op: Any) -> Value:
        index = _index(instruction, op.reg) if op.type == ac.ARM64_OP_REG else None
        if index is None or instruction.reg_name(op.reg).startswith("w"):
            return None
        return previous[index]

    def assign(op: Any, token: Value) -> None:
        index = _index(instruction, op.reg) if op.type == ac.ARM64_OP_REG else None
        if index is not None:
            regs[index] = token

    _, writes = instruction.regs_access()
    for register in writes:
        index = _index(instruction, register)
        if index is not None:
            regs[index] = None

    if name == "mov" and len(operands) == 2 and operands[1].type == ac.ARM64_OP_REG:
        assign(operands[0], value(operands[1]))
    elif (name in {"add", "sub"} and len(operands) == 3
          and operands[1].type == ac.ARM64_OP_REG and operands[2].type == ac.ARM64_OP_IMM):
        source = value(operands[1])
        if source is not None and source[0] == "stack":
            delta = operands[2].imm << operands[2].shift.value
            assign(operands[0], ("stack", source[1] + (delta if name == "add" else -delta)))

    memory = [op for op in operands if op.type == ac.ARM64_OP_MEM]
    if memory:
        supported_loads = {"ldr", "ldur", "ldp", "ldrb", "ldrh", "ldurb", "ldurh"}
        supported_stores = {"str", "stur", "stp", "strb", "strh", "sturb", "sturh"}
        if name not in supported_loads | supported_stores or len(memory) != 1:
            # Unknown memory operations could overwrite a saved return address.
            slots.clear()
            return tuple(regs), ()
        mem = memory[0].mem
        base_index = _index(instruction, mem.base)
        base = previous[base_index] if base_index is not None else None
        location = base[1] + mem.disp if base is not None and base[0] == "stack" and not mem.index else None
        register_ops = operands[:2] if name in {"ldp", "stp"} else operands[:1]
        widths = []
        for op in register_ops:
            reg_name = instruction.reg_name(op.reg)
            width = {"q": 16, "d": 8, "s": 4, "h": 2, "b": 1, "x": 8, "w": 4}.get(reg_name[:1], 8)
            if name in {"strb", "sturb", "ldrb", "ldurb"}:
                width = 1
            elif name in {"strh", "sturh", "ldrh", "ldurh"}:
                width = 2
            widths.append(width)
        if name in supported_stores:
            if location is None:
                if base is None or base[0] != "nonstack":
                    slots.clear()
            else:
                low, high = location, location + sum(widths)
                slots = {off: entry for off, entry in slots.items()
                         if off + entry[0] <= low or off >= high}
                for op, width in zip(register_ops, widths):
                    slots[location] = width, value(op)
                    location += width
        elif location is not None:
            for op, width in zip(register_ops, widths):
                entry = slots.get(location)
                assign(op, entry[1] if entry is not None and entry[0] == width else None)
                location += width
        if instruction.writeback and base_index is not None:
            # Post-index immediate follows the memory operand; pre-index is
            # encoded in its displacement. Register-index writeback is unknown.
            post = operands[-1] if operands[-1].type == ac.ARM64_OP_IMM else None
            delta = post.imm if post is not None else mem.disp
            regs[base_index] = (("stack", base[1] + delta)
                                if base is not None and base[0] == "stack" and not mem.index else None)
    return tuple(regs), tuple((off, width, token) for off, (width, token) in sorted(slots.items()))

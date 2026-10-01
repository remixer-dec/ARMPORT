"""Independent architectural expectations for SR-A8 control instances.

This is a test oracle written from the ARMv7 pseudocode (ConditionPassed,
BranchWritePC/BXWritePC/LoadWritePC, LDM/LDR addressing), independent of the
template generator.  It predicts the observation fields a control instance
must produce, so host templates can be checked before any device time.
"""

from __future__ import annotations

from collections.abc import Mapping

from armport.sr_decode import Mem, Reg, RegList, Shifted
from armport.sr_templates_ctl import decode_instance

_CONDITIONS = ("eq", "ne", "cs", "cc", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le")


def condition_passed(condition: str | None, nzcv: int) -> bool:
    if condition in (None, "al"):
        return True
    n, z, c, v = (nzcv >> 3) & 1, (nzcv >> 2) & 1, (nzcv >> 1) & 1, nzcv & 1
    base = _CONDITIONS.index(condition) // 2
    result = (
        z == 1, c == 1, n == 1, v == 1, c == 1 and z == 0, n == v, n == v and z == 0,
    )[base]
    return result if _CONDITIONS.index(condition) % 2 == 0 else not result


def expected(case, state, memory: Mapping[int, int]) -> dict:
    """Return {outcome, control_target, core, fault_guest_address}."""

    decoded = decode_instance(case.template_instance, case.guest_pc)
    core = list(state.core) + [0]
    pc = case.guest_pc
    fallthrough = pc + decoded.size
    thumb = decoded.isa != "A32"
    pc_read = pc + (4 if thumb else 8)
    result = {"core": None, "outcome": 1, "control_target": 0, "fault": None}
    condition = decoded.cond if decoded.cond != "al" else None
    if not condition_passed(condition, state.nzcv):
        core[15] = fallthrough
        result["core"] = tuple(core)
        return result
    control = decoded.control
    target: int | None = None
    if control is None:
        raise ValueError("not a control instance")
    if control.kind in {"branch", "call"}:
        target = control.target.address | int(control.target.isa == "thumb")
        if control.link:
            core[14] = control.return_address
    elif control.kind in {"indirect_branch", "indirect_call"}:
        target = core[control.target_register]
        if control.link:
            core[14] = control.return_address
    elif control.kind == "pc_alu":
        operands = decoded.operands
        value = lambda operand: pc_read if operand == Reg(15) else core[operand.n]
        if decoded.mnemonic == "mov":
            target = value(operands[1])
        else:
            second = operands[2]
            if isinstance(second, Shifted):
                amount = second.amount
                operand2 = {
                    "lsl": (core[second.reg] << amount) & 0xFFFFFFFF,
                    "lsr": core[second.reg] >> amount,
                }[second.kind]
            else:
                operand2 = value(second)
            target = (value(operands[1]) + operand2) & 0xFFFFFFFF
        if control.pc_write == "branch":
            target |= 1
    elif control.kind == "pc_load":
        operands = decoded.operands
        if decoded.mnemonic == "pop":
            base, registers, start, writeback, mode = 13, operands[0].regs, 0, True, "ia"
        elif decoded.mnemonic.startswith("ldm"):
            base, registers = operands[0].n, operands[1].regs
            mode = "ia" if decoded.mnemonic == "ldm" else decoded.mnemonic[-2:]
            count = len(registers)
            start = {"ia": 0, "ib": 4, "da": -4 * (count - 1), "db": -4 * count}[mode]
            writeback = decoded.writeback
        else:
            memory_operand: Mem = operands[1]
            base = memory_operand.base
            offset = memory_operand.imm or 0
            if memory_operand.reg is not None:
                offset = (core[memory_operand.reg] << memory_operand.shift_amount) & 0xFFFFFFFF
            signed = offset if memory_operand.add else -offset
            address = (core[base] + (signed if memory_operand.index else 0)) & 0xFFFFFFFF
            word = _load(memory, address)
            if word is None:
                result.update(outcome=3, fault=address)
                core[15] = pc
                result["core"] = tuple(core)
                return result
            if memory_operand.wback or not memory_operand.index:
                core[base] = (core[base] + signed) & 0xFFFFFFFF
            target = word
            registers = ()
        if registers:
            address = (core[base] + start) & 0xFFFFFFFF
            values = []
            for index in range(len(registers)):
                word = _load(memory, address + 4 * index)
                if word is None:
                    result.update(outcome=3, fault=address + 4 * index)
                    core[15] = pc
                    result["core"] = tuple(core)
                    return result
                values.append(word)
            original_base = core[base]
            for register, word in zip(registers, values):
                if register == 15:
                    target = word
                else:
                    core[register] = word
            if writeback:
                delta = 4 * len(registers)
                core[base] = (original_base + (delta if mode in {"ia", "ib"} else -delta)) & 0xFFFFFFFF
    assert target is not None
    if target == ((fallthrough) | int(thumb)) and control.kind in {"branch", "call"}:
        core[15] = fallthrough
        result["core"] = tuple(core)
        return result
    core[15] = target & ~1
    result.update(outcome=4, control_target=target, core=tuple(core))
    return result


def _load(memory: Mapping[int, int], address: int) -> int | None:
    value = 0
    for index in range(4):
        byte = memory.get(address + index)
        if byte is None:
            return None
        value |= byte << (8 * index)
    return value

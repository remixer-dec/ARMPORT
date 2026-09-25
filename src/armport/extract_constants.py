"""Finite, fail-closed address facts within one proved fallthrough path."""
from __future__ import annotations

from typing import Any


class PathConstants:
    def __init__(self, capstone: Any, arm: Any, body: bytes, start: int):
        self.cs, self.arm, self.body, self.start = capstone, arm, body, start
        self.regs: dict[int, frozenset[int]] = {}
        self.chain_start: int | None = None

    def step(self, instruction: Any, mode: str) -> list[tuple[int, int, int]]:
        """Return only exact in-function reads proved by constant addresses.

        Unknown definitions poison facts; predicated writes retain both old
        and new values. A bounded set is a precision limit, never a guess.
        """
        from .extract_decode import _memory_width

        ins, arm = instruction, self.arm
        if not self.regs:
            self.chain_start = int(ins.address)
        if mode != "arm":
            self.regs.clear()
            return []
        ops = ins.operands
        pc = (ins.address+4) & ~3 if mode == "thumb" else ins.address+8

        def register(reg):
            return frozenset({pc}) if reg == arm.ARM_REG_PC else self.regs.get(reg)

        def combine(left, right, operation):
            if left is None or right is None or len(left)*len(right) > 64:
                return None
            return frozenset(operation(a, b) & 0xFFFFFFFF for a in left for b in right)

        def operand(op):
            if op.type == arm.ARM_OP_IMM:
                return frozenset({int(op.imm) & 0xFFFFFFFF})
            if op.type != arm.ARM_OP_REG:
                return None
            value = register(op.reg)
            if op.shift.type:
                if op.shift.type != arm.ARM_SFT_LSL:
                    return None
                return combine(value, {int(op.shift.value)}, lambda a, b: a << b)
            return value

        result = None
        reads = []
        if ins.id in {arm.ARM_INS_MOV, arm.ARM_INS_MOVW, arm.ARM_INS_LSL} and len(ops) == 2:
            result = operand(ops[1])
        elif ins.id in {arm.ARM_INS_ADD, arm.ARM_INS_SUB}:
            if len(ops) == 3:
                lhs, rhs = operand(ops[1]), operand(ops[2])
            elif len(ops) == 2:
                lhs, rhs = operand(ops[0]), operand(ops[1])
            else:
                lhs = rhs = None
            result = combine(lhs, rhs, (lambda a, b: a-b) if ins.id == arm.ARM_INS_SUB else (lambda a, b: a+b))
        elif ins.id in {arm.ARM_INS_LDR, arm.ARM_INS_LDRB, arm.ARM_INS_LDRH, arm.ARM_INS_LDRD, arm.ARM_INS_VLDR} and len(ops) >= 2 and not ins.writeback:
            memory = next((op for op in ops if op.type == arm.ARM_OP_MEM), None)
            if memory is not None and memory.mem.base != arm.ARM_REG_PC:
                addresses = register(memory.mem.base)
                if memory.mem.index:
                    index = register(memory.mem.index)
                    if memory.shift.type:
                        if memory.shift.type != arm.ARM_SFT_LSL:
                            index = None
                        else:
                            index = combine(index, {int(memory.shift.value)}, lambda a, b: a << b)
                    addresses = combine(addresses, index, (lambda a, b: a-b) if memory.subtracted else (lambda a, b: a+b))
                addresses = combine(addresses, {int(memory.mem.disp)}, lambda a, b: a+b)
                width = _memory_width(ins)
                if addresses and all(self.start <= a <= self.start+len(self.body)-width for a in addresses):
                    reads = [(a, width, self.chain_start) for a in sorted(addresses)]
                    if ins.id == arm.ARM_INS_LDR:
                        result = frozenset(int.from_bytes(self.body[a-self.start:a-self.start+4], "little") for a in addresses)
        try:
            _, writes = ins.regs_access()
        except Exception:
            self.regs.clear()
            return []
        old = self.regs.copy()
        for reg in writes:
            self.regs.pop(reg, None)
        if result is not None and ops and ops[0].type == arm.ARM_OP_REG:
            destination = ops[0].reg
            if ins.cc not in {arm.ARM_CC_AL, arm.ARM_CC_INVALID}:
                previous = old.get(destination)
                result = result | previous if previous is not None and len(result | previous) <= 64 else None
            if result is not None:
                self.regs[destination] = result
        if ins.group(self.cs.CS_GRP_CALL) or ins.group(self.cs.CS_GRP_JUMP):
            self.regs.clear()
        return reads

"""Exact A32 stack forwarding between independently modeled memory effects.

Opaque calls and unclassified stores discard all memory facts. Only exact
relocated libc contracts retain words outside their bounded writes. No object
bounds or nonalias properties are inferred for escaped stack pointers.
"""
from dataclasses import dataclass

from .extract_instructions import _memory_width


@dataclass(frozen=True)
class StackAddress:
    offset: int


def stack_key(offset):
    return ('stack_word', offset)


def drop_stack(values):
    return {key: value for key, value in values.items()
        if not isinstance(key, tuple) or key[0] != 'stack_word'}


def stack_transfer(ins, incoming, outgoing, arm, cs, *, is_call, call_symbol=None):
    """Update stack addresses and exact words in the outgoing facts.

    Only full aligned words are forwarded. Partial and multiple stores
    invalidate every overlapping word. Conditional paths are joined by the
    caller, so conditional stores cannot create an unconditional fact.
    """

    ops, loaded = ins.operands, None
    outgoing = dict(outgoing)

    def offset(register):
        value = incoming.get(register)
        return value.offset if isinstance(value, StackAddress) else None

    def invalidate(low, width):
        nonlocal outgoing
        if low is None:
            outgoing = drop_stack(outgoing)
        else:
            for key in list(outgoing):
                if isinstance(key, tuple) and key[0] == 'stack_word' and low < key[1] + 4 and key[1] < low + width:
                    del outgoing[key]

    sp = offset(arm.ARM_REG_SP)
    if ins.id in (arm.ARM_INS_PUSH, arm.ARM_INS_POP, arm.ARM_INS_VPUSH, arm.ARM_INS_VPOP):
        push = ins.id in (arm.ARM_INS_PUSH, arm.ARM_INS_VPUSH)
        core = ins.id in (arm.ARM_INS_PUSH, arm.ARM_INS_POP)
        if any(op.type != arm.ARM_OP_REG or core and op.reg == arm.ARM_REG_SP
                or not core and not ins.reg_name(op.reg).startswith(('s', 'd')) for op in ops):
            outgoing.pop(arm.ARM_REG_SP, None)
            return drop_stack(outgoing)
        widths = [4 if core else (8 if ins.reg_name(op.reg).startswith('d') else 4) for op in ops]
        size = sum(widths)
        if sp is not None:
            position = sp - size if push else sp
            for op, width in zip(ops, widths):
                if push:
                    invalidate(position, width)
                    value = incoming.get(op.reg)
                    if core and value is not None and position % 4 == 0:
                        outgoing[stack_key(position)] = value
                elif core and op.reg != arm.ARM_REG_PC:
                    value = incoming.get(stack_key(position))
                    if value is not None:
                        outgoing[op.reg] = value
                position += width
            outgoing[arm.ARM_REG_SP] = StackAddress(sp - size if push else sp + size)
        else:
            outgoing = drop_stack(outgoing)
    elif (ins.id == arm.ARM_INS_MOV and len(ops) == 2 and ops[1].type == arm.ARM_OP_REG
            and not ops[1].shift.type and isinstance(incoming.get(ops[1].reg), StackAddress)):
        outgoing[ops[0].reg] = incoming[ops[1].reg]
    elif (ins.id in (arm.ARM_INS_ADD, arm.ARM_INS_SUB) and len(ops) == 3
            and ops[1].type == arm.ARM_OP_REG and ops[2].type == arm.ARM_OP_IMM
            and offset(ops[1].reg) is not None):
        value = offset(ops[1].reg) + (1 if ins.id == arm.ARM_INS_ADD else -1) * int(ops[2].imm)
        if abs(value) <= 0x100000:
            outgoing[ops[0].reg] = StackAddress(value)
    else:
        memories = [op for op in ops if op.type == arm.ARM_OP_MEM]
        classified_store = ins.id in (arm.ARM_INS_STR, arm.ARM_INS_STRB,
            arm.ARM_INS_STRH, arm.ARM_INS_STRD, arm.ARM_INS_VSTR)
        if (ins.mnemonic.startswith(('str', 'stm', 'stc', 'vst', 'swp', 'srs'))
                and not classified_store):
            outgoing = drop_stack(outgoing)
        for memory in memories:
            base = offset(memory.mem.base)
            low = base + memory.mem.disp if base is not None and not memory.mem.index and not ins.writeback else None
            width = _memory_width(ins)
            if classified_store or memory.access & cs.CS_AC_WRITE:
                if not classified_store:
                    low = None
                invalidate(low, width)
                if (ins.id == arm.ARM_INS_STR and low is not None and low % 4 == 0
                        and ops[0].type == arm.ARM_OP_REG):
                    value = incoming.get(ops[0].reg)
                    if value is not None:
                        outgoing[stack_key(low)] = value
            if ins.id == arm.ARM_INS_LDR and low is not None and low % 4 == 0:
                loaded = incoming.get(stack_key(low))
        # LDM/STM, exclusives and other implicit memory writes have no MEM
        # operand in some Capstone versions. Never silently preserve words.
        if not memories and ins.mnemonic.startswith(('stm', 'stc', 'vstm', 'swp', 'strex')):
            outgoing = drop_stack(outgoing)

    if loaded is not None and ops[0].type == arm.ARM_OP_REG and ops[0].reg != arm.ARM_REG_PC:
        outgoing[ops[0].reg] = loaded
    if is_call:
        # Exact relocated libc contracts describe both writes and noncapture.
        # Unknown lengths/destinations keep no memory facts. No object bounds
        # are inferred for arbitrary callees or for printf/string writes.
        bounded = call_symbol in ('memcpy', 'memmove', 'memset')
        readonly = call_symbol in ('memcmp', 'bcmp', 'strcmp', 'strncmp', 'strlen', 'strnlen')
        if bounded:
            destination, size = incoming.get(arm.ARM_REG_R0), incoming.get(arm.ARM_REG_R2)
            if isinstance(size, int) and 0 <= size <= 0x100000:
                if size:
                    invalidate(destination.offset if isinstance(destination, StackAddress) else None, size)
            else:
                invalidate(None, 0)
            if destination is not None:
                outgoing[arm.ARM_REG_R0] = destination
        if not (bounded or readonly):
            outgoing = drop_stack(outgoing)
    # Storage below the active SP can be reused by a callee or a later
    # allocation. An unsupported SP definition also ends memory forwarding.
    top = outgoing.get(arm.ARM_REG_SP)
    if not isinstance(top, StackAddress):
        outgoing = drop_stack(outgoing)
    else:
        outgoing = {key: value for key, value in outgoing.items()
            if not isinstance(key, tuple) or key[0] != 'stack_word' or key[1] >= top.offset}
    return outgoing

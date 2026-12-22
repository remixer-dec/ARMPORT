"""Recover escaped PIC code addresses, including private stack spills.

An address must come from source PC arithmetic and escape through a store,
call argument or return. Binding to an entry additionally requires a unique
owned instruction and its source ISA. Plain integers never establish entries.
The evaluator deliberately loses facts at control joins and unknown effects.
"""
from __future__ import annotations

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_GRP_CALL, CS_GRP_JUMP
from capstone import arm


def decode_a32(pcs):
    """Decode the A32 instructions of one owner, keyed by address."""
    decoder = Cs(CS_ARCH_ARM, CS_MODE_ARM)
    decoder.detail = True
    instructions = {}
    for pc in pcs:
        if pc.isa == 'A32':
            ins = next(decoder.disasm(pc.encoding, pc.rva), None)
            if ins is not None:
                instructions[pc.rva] = ins
    return instructions


def pic_pointer_escapes(pcs, read_word, indirect_calls=(), *, instructions=None):
    if instructions is None:
        instructions = decode_a32(pcs)
    leaders = {ins.operands[0].imm & ~1 for ins in instructions.values()
               if (ins.group(CS_GRP_CALL) or ins.group(CS_GRP_JUMP))
               and ins.operands and ins.operands[0].type == arm.ARM_OP_IMM}
    values, slots, previous, rows = {}, {}, None, []
    core = (arm.ARM_REG_R0, arm.ARM_REG_R1, arm.ARM_REG_R2, arm.ARM_REG_R3)

    def escape(value, address, kind):
        if value is not None and value[0] == 'integer' and value[2]:
            rows.append(dict(pointer=value[1], escape_pc=address, escape_kind=kind))

    for address, ins in sorted(instructions.items()):
        if address != previous or address in leaders:
            values, slots = {arm.ARM_REG_SP: ('stack', 0, False)}, {}
        previous = address + ins.size
        before = dict(values)
        ops = ins.operands
        unconditional = ins.cc in (arm.ARM_CC_AL, arm.ARM_CC_INVALID)

        def operand(op):
            if op.type == arm.ARM_OP_IMM:
                return ('integer', op.imm & 0xffffffff, False)
            if op.type == arm.ARM_OP_REG and not op.shift.type:
                return ('integer', address+8, True) if op.reg == arm.ARM_REG_PC else before.get(op.reg)
            return None

        def memory(op):
            if op.type != arm.ARM_OP_MEM or op.mem.index or op.shift.type:
                return None
            base = (('integer', address+8, True) if op.mem.base == arm.ARM_REG_PC
                    else before.get(op.mem.base))
            if base is None:
                return None
            return (base[0], base[1]+op.mem.disp, base[2])

        if ins.group(CS_GRP_CALL) or address in indirect_calls:
            for register in core:
                escape(before.get(register), address, 'call_argument')
            # AAPCS passes the fifth and later words in the outgoing area at SP.
            top = before.get(arm.ARM_REG_SP)
            if top is not None and top[0] == 'stack':
                for slot, stored in slots.items():
                    if slot >= top[1]:
                        escape(stored, address, 'stack_call_argument')
            # A callee can change escaped stack memory; never retain spills
            # across calls without an independently modeled memory contract.
            slots.clear()
            for register in (*core, arm.ARM_REG_R12, arm.ARM_REG_LR):
                values.pop(register, None)
            continue
        if ins.group(CS_GRP_JUMP):
            if ins.mnemonic == 'bx' and ops and ops[0].reg == arm.ARM_REG_LR:
                escape(before.get(arm.ARM_REG_R0), address, 'return')
            values, slots = {}, {}
            continue
        _, writes = ins.regs_access()
        for register in writes:
            values.pop(register, None)
        if not unconditional:
            # A conditional write to PC creates two control-flow outcomes.
            # No path/flags proof establishes that the following instruction
            # executes with the pre-transfer values (POP/MOV/LDR PC need not
            # belong to Capstone's jump group).
            if arm.ARM_REG_PC in writes:
                values, slots = {}, {}
                continue
            # Conditional memory effects cannot establish a definite spill.
            if (ins.mnemonic.startswith(('str', 'stm', 'push'))
                    or any(op.type == arm.ARM_OP_MEM for op in ops)):
                slots.clear()
            if arm.ARM_REG_SP in writes:
                slots.clear()
                values = {r: v for r, v in values.items() if v[0] != 'stack'}
            continue
        result = None
        name = ins.mnemonic
        if name in ('mov', 'movw') and len(ops) == 2:
            result = operand(ops[1])
        elif name == 'adr' and len(ops) == 2 and ops[1].type == arm.ARM_OP_IMM:
            result = ('integer', ops[1].imm & 0xffffffff, True)
        elif name == 'movt' and len(ops) == 2:
            old, upper = before.get(ops[0].reg), operand(ops[1])
            if old and upper and old[0] == upper[0] == 'integer':
                result = ('integer', (old[1] & 0xffff) | ((upper[1] & 0xffff) << 16), False)
        elif name in ('add', 'sub') and len(ops) == 3:
            left, right = operand(ops[1]), operand(ops[2])
            if left and right and right[0] == 'integer':
                number = left[1]+right[1] if name == 'add' else left[1]-right[1]
                result = (left[0], number if left[0] == 'stack' else number & 0xffffffff,
                          left[2] or right[2])
        elif name == 'ldr' and len(ops) == 2 and not ins.writeback:
            location = memory(ops[1])
            if location and location[0] == 'stack' and location[1] % 4 == 0:
                result = slots.get(location[1])
            elif (location and ops[1].mem.base == arm.ARM_REG_PC
                  and location[1] % 4 == 0):
                constant = read_word(location[1])
                if constant is not None:
                    result = ('integer', constant, False)
        elif name == 'str' and len(ops) == 2 and not ins.writeback:
            location, stored = memory(ops[1]), operand(ops[0])
            if location and location[0] == 'stack' and location[1] % 4 == 0:
                slots.pop(location[1], None)
                if stored is not None:
                    slots[location[1]] = stored
            else:
                escape(stored, address, 'store')
                if location is None:
                    slots.clear()
        elif name in ('str', 'strt', 'strd'):
            # Read the stored words before any writeback invalidates the
            # base register. These addressing modes do not establish spills.
            for op in ops[:2 if name == 'strd' else 1]:
                escape(operand(op), address, 'store')
            slots.clear()
        elif name[:3] in ('ldm', 'stm') and ops and ops[0].type == arm.ARM_OP_REG:
            load = name.startswith('ldm')
            base = before.get(ops[0].reg)
            registers = [op.reg for op in ops[1:] if op.type == arm.ARM_OP_REG]
            count = len(registers)
            mode = name[3:5] if name[3:5] in ('ia', 'ib', 'da', 'db') else 'ia'
            if (count != len(ops)-1 or base is None or base[1] % 4
                    or ins.writeback and ops[0].reg in registers):
                # Loads write only registers; stores to unknown memory escape
                # like STR does.
                if not load:
                    for register in registers:
                        escape(before.get(register), address, 'store_multiple')
                    slots.clear()
            else:
                first = base[1] + {'ia': 0, 'ib': 4, 'da': 4-4*count, 'db': -4*count}[mode]
                for index, register in enumerate(registers):
                    slot = first + index*4
                    if load:
                        if base[0] == 'stack' and slot in slots:
                            values[register] = slots[slot]
                    elif base[0] == 'stack':
                        slots.pop(slot, None)
                        if register in before:
                            slots[slot] = before[register]
                    else:
                        escape(before.get(register), address, 'store_multiple')
                if ins.writeback:
                    step = 4*count if mode in ('ia', 'ib') else -4*count
                    values[ops[0].reg] = (base[0], base[1]+step, base[2])
        elif name in ('push', 'pop'):
            if name == 'push':
                for op in ops:
                    escape(operand(op), address, 'store')
            slots.clear()
            old = before.get(arm.ARM_REG_SP)
            if old and old[0] == 'stack':
                change = 4*len(ops) * (-1 if name == 'push' else 1)
                values[arm.ARM_REG_SP] = ('stack', old[1]+change, False)
        elif name.startswith(('str', 'stm', 'vstr', 'vst')):
            # Partial, shifted and otherwise unmodeled writes may alias slots.
            slots.clear()
        elif any(op.type == arm.ARM_OP_MEM for op in ops):
            # Unknown memory effects include SWP and coprocessor stores.
            slots.clear()
        if result is not None and ops and ops[0].type == arm.ARM_OP_REG:
            values[ops[0].reg] = result
        if arm.ARM_REG_SP in writes and arm.ARM_REG_SP not in values:
            slots.clear()
            values = {r: v for r, v in values.items() if v[0] != 'stack'}
        if arm.ARM_REG_PC in writes:
            escape(before.get(arm.ARM_REG_R0), address, 'return')
            values, slots = {}, {}
    return rows

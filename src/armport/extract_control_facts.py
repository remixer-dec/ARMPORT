"""Exact A32 register/relocation facts across a bounded source CFG."""
from collections import deque
from dataclasses import dataclass, field

from .extract_idioms import _bounded_a32_add_jump_table
from .extract_instructions import _is_return_instruction, known_noreturn_call
from .extract_models import _Entry
from .extract_stack_facts import StackAddress, stack_transfer


@dataclass
class ControlFacts:
    imports: dict
    legacy_calls: frozenset
    noreturn_calls: frozenset
    jump_tables: dict = field(default_factory=dict)


def a32_control_facts(body, start, relocations, *, roots=(), jump_tables=(), names=None):
    """Resolve indirect calls only when every incoming path agrees on a slot.

    Literal loads read source bytes; external slots require named function
    relocations. At joins constants intersect, conditional definitions include
    their untaken path, and calls discard volatile registers. Unknown control
    destinations, metadata failures and instruction overlap discard the proof.
    Proven nonreturning imports end a path. Facts only lose precision at joins;
    a newly unknown call reinstates its continuation. No facts are assumed at
    entry and an unsupported control edge invalidates the entire proof.
    """
    import capstone as cs
    from capstone import arm_const as arm

    if start % 4 or len(body) % 4:
        return None
    decoder = cs.Cs(cs.CS_ARCH_ARM, cs.CS_MODE_ARM)
    decoder.detail = True
    names = names or {}
    table_edges = {int(t['instruction_offset']) + start: tuple(t['targets']) for t in jump_tables}
    entries = {start, *roots}
    instructions, edges, predecessors, calls = {}, {}, {}, set()
    volatile = {getattr(arm, f'ARM_REG_R{i}') for i in (0, 1, 2, 3, 12)} | {arm.ARM_REG_LR}
    facts = {entry: ({arm.ARM_REG_SP: StackAddress(0)}
        if entry == start and len(entries) == 1 else {}) for entry in entries}
    queue = deque(sorted(entries))

    def intersect(left, right):
        return {r: v for r, v in left.items() if right.get(r) == v}

    def imported_slot(slot):
        relocation = relocations.get(slot)
        if (relocation is not None and relocation.type_name in (
                'R_ARM_JUMP_SLOT', 'R_ARM_GLOB_DAT', 'R_ARM_ABS32')
                and relocation.symbol and relocation.symbol_type in ('STT_FUNC', 'STT_NOTYPE')):
            return relocation.symbol
        return None

    def call_import(ins, incoming, slot):
        if ins.id == arm.ARM_INS_LDR:
            return slot, imported_slot(slot)
        if len(ins.operands) == 1 and ins.operands[0].type == arm.ARM_OP_REG:
            value = incoming.get(ins.operands[0].reg)
            if isinstance(value, tuple) and value[0] == 'import':
                return value[1], value[2]
        return None, None

    def transfer(ins, incoming):
        before = dict(incoming)
        before[arm.ARM_REG_PC] = ins.address + 8
        result, slot = None, None
        ops = ins.operands

        def operand(op):
            if op.type == arm.ARM_OP_IMM:
                return int(op.imm) & 0xFFFFFFFF
            if op.type != arm.ARM_OP_REG:
                return None
            value = before.get(op.reg)
            if op.shift.type:
                if op.shift.type != arm.ARM_SFT_LSL or not isinstance(value, int):
                    return None
                value = (value << op.shift.value) & 0xFFFFFFFF
            return value

        if ins.id in (arm.ARM_INS_MOV, arm.ARM_INS_MOVW) and len(ops) == 2:
            result = operand(ops[1])
        elif ins.id == arm.ARM_INS_MOVT and len(ops) == 2 and isinstance(before.get(ops[0].reg), int):
            result = (before[ops[0].reg] & 0xFFFF) | ((int(ops[1].imm) & 0xFFFF) << 16)
        elif ins.id in (arm.ARM_INS_ADD, arm.ARM_INS_SUB) and len(ops) == 3:
            a, b = operand(ops[1]), operand(ops[2])
            if isinstance(a, int) and isinstance(b, int):
                result = (a - b if ins.id == arm.ARM_INS_SUB else a + b) & 0xFFFFFFFF
        elif ins.id == arm.ARM_INS_LDR and len(ops) == 2 and not ins.writeback:
            memory = ops[1]
            if memory.type == arm.ARM_OP_MEM and isinstance(before.get(memory.mem.base), int):
                base, index = before[memory.mem.base], 0
                if memory.mem.index:
                    index = before.get(memory.mem.index)
                    if isinstance(index, int) and memory.shift.type:
                        if memory.shift.type != arm.ARM_SFT_LSL:
                            index = None
                        else:
                            index = (index << memory.shift.value) & 0xFFFFFFFF
                if isinstance(index, int):
                    slot = (base + (-index if memory.subtracted else index) + memory.mem.disp) & 0xFFFFFFFF
                    if slot % 4 == 0 and imported_slot(slot):
                        result = ('import', slot, imported_slot(slot))
                    elif slot not in relocations and slot % 4 == 0 and start <= slot <= start + len(body) - 4:
                        result = int.from_bytes(body[slot - start:slot - start + 4], 'little')
        outgoing = dict(incoming)
        _, writes = ins.regs_access()
        for register in writes:
            outgoing.pop(register, None)
        if result is not None and ops and ops[0].type == arm.ARM_OP_REG and ops[0].reg != arm.ARM_REG_PC:
            outgoing[ops[0].reg] = result
        if ins.address in calls:
            # Unknown local helpers are not assumed to preserve ABI registers.
            direct = next((int(op.imm) for op in ops if op.type == arm.ARM_OP_IMM), None)
            if direct is not None and direct & ~1 not in names:
                outgoing.clear()
            else:
                outgoing = {r: v for r, v in outgoing.items() if r not in volatile}
        _, call_symbol = call_import(ins, incoming, slot) if ins.address in calls else (None, None)
        outgoing = stack_transfer(ins, incoming, outgoing, arm, cs,
            is_call=ins.address in calls, call_symbol=call_symbol)
        if ins.cc not in (arm.ARM_CC_AL, arm.ARM_CC_INVALID):
            outgoing = intersect(outgoing, incoming)
        return outgoing, slot

    while queue:
        address = queue.popleft()
        offset = address - start
        if offset % 4 or not 0 <= offset <= len(body) - 4:
            return None
        if address not in instructions:
            instructions[address] = next(decoder.disasm(body[offset:offset + 4], address, count=1), None)
        ins = instructions[address]
        if ins is None:
            return None
        if ins.id == arm.ARM_INS_ADD and address not in table_edges and offset >= 4:
            compare = next(decoder.disasm(body[offset - 4:offset], address - 4, count=1), None)
            table = _bounded_a32_add_jump_table(instruction=ins,
                preceding=[_Entry(address - 4, 4, 'instruction', 'arm', compare)],
                body=body, function_start=start, function_end=start + len(body), capstone=cs, arm_const=arm)
            if table is not None:
                table_edges[address] = tuple(table['targets'])
        conditional = ins.cc not in (arm.ARM_CC_AL, arm.ARM_CC_INVALID)
        try:
            _, writes = ins.regs_access()
        except Exception:
            return None
        legacy = bool(offset >= 4 and body[offset - 4:offset] == bytes.fromhex('0fe0a0e1')
            and ins.id == arm.ARM_INS_LDR and not conditional and not ins.writeback
            and len(ins.operands) == 2 and ins.operands[0].type == arm.ARM_OP_REG
            and ins.operands[0].reg == arm.ARM_REG_PC and ins.operands[1].type == arm.ARM_OP_MEM
            and ins.operands[1].mem.base != arm.ARM_REG_PC)
        if legacy or ins.group(cs.CS_GRP_CALL):
            calls.add(address)
        outgoing, slot = transfer(ins, facts[address])
        successors, fallthrough = [], address + 4
        if address in calls:
            _, symbol = call_import(ins, facts[address], slot)
            if not legacy and symbol is None:
                direct = next((int(op.imm) for op in ins.operands if op.type == arm.ARM_OP_IMM), None)
                symbol = names.get(direct & ~1) if direct is not None else None
            if conditional or not known_noreturn_call(symbol):
                successors.append(fallthrough)
        elif _is_return_instruction(ins, arm):
            if conditional:
                successors.append(fallthrough)
        elif ins.id == arm.ARM_INS_B and ins.operands and ins.operands[0].type == arm.ARM_OP_IMM:
            successors.append(int(ins.operands[0].imm))
            if conditional:
                successors.append(fallthrough)
        elif address in table_edges:
            successors.extend(table_edges[address])
            if conditional:
                successors.append(fallthrough)
        elif ins.group(cs.CS_GRP_JUMP) or arm.ARM_REG_PC in writes:
            return None
        elif not ins.group(cs.CS_GRP_INT) and ins.id != arm.ARM_INS_UDF:
            successors.append(fallthrough)
        local = tuple(t for t in successors if start <= t < start + len(body))
        # Edges can only be added when a join loses a constant.
        edges[address] = tuple(sorted(set(edges.get(address, ())) | set(local)))
        for target in edges[address]:
            predecessors.setdefault(target, set()).add(address)
            merged = intersect(facts[target], outgoing) if target in facts else dict(outgoing)
            if target not in facts or merged != facts[target]:
                facts[target] = merged
                queue.append(target)
    legacy_calls = frozenset(address for address in calls
        if instructions[address].id == arm.ARM_INS_LDR
        and address not in entries and predecessors.get(address) == {address - 4})
    if any(instructions[a].id == arm.ARM_INS_LDR and a not in legacy_calls for a in calls):
        return None
    if any(a in entries or predecessors.get(a) != {a - 4} for a in table_edges if a in instructions):
        return None
    imports = {}
    for address in sorted(calls):
        _, slot = transfer(instructions[address], facts[address])
        slot, symbol = call_import(instructions[address], facts[address], slot)
        if symbol:
            imports[address] = dict(symbol=symbol, slot_address=slot,
                proof='a32_all_incoming_paths_exact_relocated_call_slot')
    noreturn = {address for address, proof in imports.items() if known_noreturn_call(proof['symbol'])}
    for address in calls - set(legacy_calls):
        ins = instructions[address]
        direct = next((int(op.imm) for op in ins.operands if op.type == arm.ARM_OP_IMM), None)
        if direct is not None and known_noreturn_call(names.get(direct & ~1)):
            noreturn.add(address)
    return ControlFacts(imports, legacy_calls, frozenset(noreturn), table_edges)

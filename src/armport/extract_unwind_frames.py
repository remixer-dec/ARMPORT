"""Raw A32 stack layouts checked against independent compact EHABI programs."""
from bisect import bisect_right
from dataclasses import dataclass


@dataclass(frozen=True)
class UnwindLayout:
    slots: tuple  # (offset from caller SP, 'r' or 'd', register)
    stack_pointer: int | None
    frame_register: int | None = None
    frame_offset: int = 0


@dataclass(frozen=True)
class _StackBelow:
    """A dynamic allocation below an exact saved-frame anchor.

    Like constant frame offsets, this uses EHABI's live-stack arithmetic:
    wrapping/overflowing the platform stack is outside a valid unwind frame.
    The upper bound permits checks of local writes without guessing a size.
    """
    upper: int


def _stack_upper(sp):
    return sp.upper if isinstance(sp, _StackBelow) else sp


def compact_unwind_layout(operations):
    """Normalize bounded core/VFP pops and constant or register-selected VSP.

    FSTMFDD VFP pops use eight bytes per register. FSTMFDX,
    SP/PC restoration, refused unwinds and repeated registers fail closed.
    The only register-selected VSP accepted is the first operation.
    """
    if not operations:
        return None
    cursor, position, selector, slots, restored = 0, 0, None, [], set()
    while cursor < len(operations):
        op = operations[cursor]
        cursor += 1
        registers = []
        if op == 0xB0:
            if any(x != 0xB0 for x in operations[cursor:]):
                return None
            break
        if op <= 0x7F:
            position += (1 if op <= 0x3F else -1) * 4 * ((op & 63) + 1)
            continue
        if op == 0xB2:
            value, shift = 0, 0
            while True:
                if cursor == len(operations) or shift >= 35:
                    return None
                byte = operations[cursor]
                cursor += 1
                value |= (byte & 127) << shift
                if not byte & 128:
                    break
                shift += 7
            amount = 0x204 + (value << 2)
            if amount > 0xFFFFFFFF:
                return None
            position += amount
            continue
        if 0x90 <= op <= 0x9F:
            if cursor != 1 or op in (0x9D, 0x9F):
                return None
            selector = op & 15
            continue
        if 0x80 <= op <= 0x8F:
            if cursor == len(operations):
                return None
            mask = ((op & 15) << 8) | operations[cursor]
            cursor += 1
            if not mask or mask & ((1 << 9) | (1 << 11)):
                return None
            registers = [('r', r) for r in range(4, 16) if mask & (1 << (r - 4))]
        elif 0xA0 <= op <= 0xAF:
            registers = [('r', r) for r in range(4, 5 + (op & 7))]
            if op & 8:
                registers.append(('r', 14))
        elif op == 0xB1 and cursor < len(operations):
            mask = operations[cursor]
            cursor += 1
            if not mask or mask & 0xF0:
                return None
            registers = [('r', r) for r in range(4) if mask & (1 << r)]
        elif op in (0xC8, 0xC9) and cursor < len(operations):
            operand = operations[cursor]
            cursor += 1
            first = (16 if op == 0xC8 else 0) + (operand >> 4)
            count = (operand & 15) + 1
            if first + count > 32:
                return None
            registers = [('d', r) for r in range(first, first + count)]
        elif 0xD0 <= op <= 0xD7:
            registers = [('d', r) for r in range(8, 9 + (op & 7))]
        else:
            return None
        for kind, register in registers:
            if (kind, register) in restored:
                return None
            restored.add((kind, register))
            slots.append((position, kind, register))
            position += 8 if kind == 'd' else 4
    slots = tuple((offset - position, kind, r) for offset, kind, r in slots)
    if (not slots and selector is not None) or any(offset >= 0 for offset, _, _ in slots):
        return None
    occupied = set()
    for offset, kind, _ in slots:
        cells = set(range(offset, offset + (8 if kind == 'd' else 4)))
        if occupied & cells:
            return None
        occupied |= cells
    if selector is None and (position < 0 or any(offset < -position for offset, _, _ in slots)):
        return None
    return UnwindLayout(tuple(sorted(slots)), -position if selector is None else None,
        selector, -position if selector is not None else 0)


def linked_compact_unwind_programs(elf, executable_sections):
    """Index exact linked exidx entries, including bounded compact extab data."""
    if elf.header['e_type'] not in ('ET_DYN', 'ET_EXEC'):
        return {}
    from .extract_elf import _signed_prel31
    sections = sorted(((int(s['sh_addr']), int(s['sh_size']), s) for s in elf.iter_sections()
        if int(s['sh_flags']) & 2 and not int(s['sh_flags']) & 4 and s['sh_type'] != 'SHT_NOBITS'),
        key=lambda item: (item[0], item[1]))
    starts = [s[0] for s in sections]
    executable = {i: (low, high) for i, low, high, _ in executable_sections}

    def read_words(address, count):
        index = bisect_right(starts, address) - 1
        if index < 0 or address % 4:
            return None
        base, size, section = sections[index]
        offset = address - base
        if offset < 0 or offset + count * 4 > size:
            return None
        raw = section.data()[offset:offset + count * 4]
        return [int.from_bytes(raw[i:i + 4], 'little') for i in range(0, len(raw), 4)]

    result, conflicts = {}, set()
    for section in elf.iter_sections():
        if section.name != '.ARM.exidx' or int(section['sh_link']) not in executable:
            continue
        si, base, raw = int(section['sh_link']), int(section['sh_addr']), section.data()
        low, high = executable[si]
        for offset in range(0, len(raw) - 7, 8):
            first, word = (int.from_bytes(raw[offset + i:offset + i + 4], 'little') for i in (0, 4))
            address = (base + offset + _signed_prel31(first)) & 0xFFFFFFFE
            if first & 0x80000000 or not low <= address < high:
                continue
            operations = None
            if word >> 24 == 0x80:
                operations = tuple((word >> shift) & 255 for shift in (16, 8, 0))
            elif word != 1 and not word & 0x80000000:
                table = (base + offset + 4 + _signed_prel31(word)) & 0xFFFFFFFF
                header = read_words(table, 1)
                if header and header[0] >> 24 in (0x80, 0x81, 0x82):
                    header = header[0]
                    count = 0 if header >> 24 == 0x80 else (header >> 16) & 255
                    words = read_words(table, count + 1)
                    if words:
                        shifts = (16, 8, 0) if header >> 24 == 0x80 else (8, 0)
                        operations = tuple((header >> shift) & 255 for shift in shifts) + tuple(
                            (word >> shift) & 255 for word in words[1:] for shift in (24, 16, 8, 0))
            key = (si, address)
            if key in result and result[key] != operations:
                conflicts.add(key)
            result[key] = operations
    return {key: value for key, value in result.items() if value is not None and key not in conflicts}


def a32_unwind_layout_matches(body, address, layout, known_states, control_facts=None):
    """Prove every reachable frame path using raw A32 stack encodings.

    Unknown SP/PC writes, conditional stack changes, inconsistent joins,
    wrong saves/restores and unbalanced exits reject the proof. A dynamic
    subtraction is supported only after the complete frame is established,
    with a stable EHABI-selected frame pointer and an exact anchored restore.
    Decode is
    used for boundaries, write sets and control flow, never to select ISA.
    """
    import capstone as cs
    from capstone import arm_const as arm
    if address % 4 or not body or len(body) % 4:
        return False
    # Calls may replace volatile registers, including LR. This proof tracks
    # only an AAPCS-preserved core frame pointer across returning calls.
    if layout.frame_register is not None and not 4 <= layout.frame_register <= 11:
        return False
    decoder = cs.Cs(cs.CS_ARCH_ARM, cs.CS_MODE_ARM)
    decoder.detail = True
    expected = {offset: (kind, r) for offset, kind, r in layout.slots}
    expected_regs = set(expected.values())
    pending, visited, exits = [(0, (0, (), None, False))], {}, 0

    def immediate(word):
        value, rotate = word & 255, ((word >> 8) & 15) * 2
        return ((value >> rotate) | (value << ((32 - rotate) % 32))) & 0xFFFFFFFF

    def frame_matches(sp, slots, fp):
        return slots == expected and (sp == layout.stack_pointer if layout.frame_register is None
            else fp == layout.frame_offset and _stack_upper(sp) <= min(expected))

    while pending:
        offset, state = pending.pop()
        if offset in visited:
            if visited[offset] != state:
                old = visited[offset]
                if (old[1:] != state[1:] or not any(isinstance(s, _StackBelow) for s in (old[0], state[0]))):
                    return False
                widened = _StackBelow(max(_stack_upper(old[0]), _stack_upper(state[0])))
                state = (widened, *state[1:])
                if old == state:
                    continue
            else:
                continue
        if offset % 4 or not 0 <= offset <= len(body) - 4:
            return False
        visited[offset] = state
        sp, saved, fp, matched = state
        slots = dict(saved)
        word = int.from_bytes(body[offset:offset + 4], 'little')
        ins = next(decoder.disasm(body[offset:offset + 4], address + offset, count=1), None)
        if ins is None:
            return False
        conditional = ins.cc not in (arm.ARM_CC_AL, arm.ARM_CC_INVALID)
        registers, save, restore, returns = [], False, False, False
        if word & 0xFFFF0000 in (0xE92D0000, 0xE8BD0000):
            mask = word & 0xFFFF
            if not mask or mask & (1 << 13) or mask & (1 << 15) and word >> 16 == 0xE92D:
                return False
            save = word >> 16 == 0xE92D
            restore = not save
            returns = bool(mask & (1 << 15))
            registers = [('r', 14 if r == 15 else r) for r in range(16) if mask & (1 << r)]
        elif word & 0xFFFF0FFF in (0xE52D0004, 0xE49D0004):
            save, restore = word & 0xFFFF0FFF == 0xE52D0004, word & 0xFFFF0FFF == 0xE49D0004
            r = (word >> 12) & 15
            if r == 13 or save and r == 15:
                return False
            returns, registers = r == 15, [('r', 14 if r == 15 else r)]
        elif word & 0xFFBF0F00 in (0xED2D0B00, 0xECBD0B00):
            save = word & 0xFFBF0F00 == 0xED2D0B00
            restore = not save
            first, count = ((word >> 12) & 15) | ((word >> 18) & 16), (word & 255) // 2
            if word & 1 or not count or first + count > 32:
                return False
            registers = [('d', r) for r in range(first, first + count)]
        if save or restore:
            if isinstance(sp, _StackBelow):
                return False
            if save:
                sp -= sum(8 if k == 'd' else 4 for k, _ in registers)
            position = sp
            for kind, r in registers:
                if save:
                    if expected.get(position) != (kind, r) or position in slots:
                        return False
                    slots[position] = (kind, r)
                elif slots.pop(position, None) != (kind, r):
                    return False
                position += 8 if kind == 'd' else 4
            if restore:
                sp = position
        elif word & 0xFFFFF000 in (0xE24DD000, 0xE28DD000):
            amount = -immediate(word) if word & 0xFFFFF000 == 0xE24DD000 else immediate(word)
            sp = _StackBelow(sp.upper + amount) if isinstance(sp, _StackBelow) else sp + amount
            if _stack_upper(sp) > 0 or _stack_upper(sp) < -0x100000:
                return False
        elif (word & 0xFFFFFFF0 == 0xE04DD000 and (word & 15) < 13
                and layout.frame_register is not None and fp == layout.frame_offset
                and frame_matches(sp, slots, fp)):
            # AL SUB sp,sp,Rm with no shifts, flags, or writeback side effect.
            # The amount is an unsigned machine word. Dynamic ADD, signed
            # stack changes and allocation before the complete frame reject.
            sp = _StackBelow(_stack_upper(sp))
        elif (layout.frame_register is not None and word & 0xFFFFF000 ==
                (0xE28D0000 | (layout.frame_register << 12))):
            if ('r', layout.frame_register) not in slots.values():
                return False
            if isinstance(sp, _StackBelow):
                return False
            fp = sp + immediate(word)
            if fp != layout.frame_offset:
                return False
        elif (layout.frame_register is not None and word & 0xFFFFF000 ==
                (0xE240D000 | (layout.frame_register << 16))):
            if fp is None:
                return False
            sp = fp - immediate(word)
        else:
            is_call = ins.group(cs.CS_GRP_CALL) or control_facts is not None and ins.address in control_facts.legacy_calls
            if is_call:
                if not frame_matches(sp, slots, fp) or ('r', 14) not in slots.values():
                    return False
                if control_facts is not None and ins.address in control_facts.noreturn_calls and not conditional:
                    exits += 1
                    continue
            elif word & 0x0FFFFFFF == 0x012FFF1E and word >> 28 != 15:
                returns = True
            elif control_facts is not None and ins.address in control_facts.jump_tables:
                current = (sp, tuple(sorted(slots.items())), fp, matched or frame_matches(sp, slots, fp))
                for target in control_facts.jump_tables[ins.address]:
                    pending.append((target - address, current))
                if not conditional:
                    continue
            elif ins.id == arm.ARM_INS_B and ins.operands[0].type == arm.ARM_OP_IMM:
                target = int(ins.operands[0].imm)
                current = (sp, tuple(sorted(slots.items())), fp, matched or frame_matches(sp, slots, fp))
                if address <= target < address + len(body):
                    pending.append((target - address, current))
                elif sp == 0 and not slots and current[3] and known_states.get(target) is False:
                    exits += 1
                else:
                    return False
                if not conditional:
                    continue
            else:
                if ins.group(cs.CS_GRP_JUMP) or ins.group(cs.CS_GRP_INT) or ins.id == arm.ARM_INS_UDF:
                    return False
                try:
                    _, writes = ins.regs_access()
                except Exception:
                    return False
                if arm.ARM_REG_SP in writes or arm.ARM_REG_PC in writes:
                    return False
                # Explicit stack writes may target locals, never saved values.
                from .extract_decode import _memory_width
                for operand in ins.operands:
                    if operand.type != arm.ARM_OP_MEM or not operand.access & cs.CS_AC_WRITE:
                        continue
                    base = _stack_upper(sp) if operand.mem.base == arm.ARM_REG_SP else (
                        fp if layout.frame_register is not None and operand.mem.base ==
                        getattr(arm, f'ARM_REG_R{layout.frame_register}') else None)
                    if base is not None and not operand.mem.index:
                        low, width = base + operand.mem.disp, _memory_width(ins)
                        if (isinstance(sp, _StackBelow) and operand.mem.base == arm.ARM_REG_SP
                                and low + width > min(slots, default=0)) or any(
                                low < slot + (8 if kind == 'd' else 4) and slot < low + width
                                for slot, (kind, _) in slots.items()):
                            return False
                preserved = {getattr(arm, f'ARM_REG_R{r}'): ('r', r) for r in range(4, 12)}
                preserved[arm.ARM_REG_LR] = ('r', 14)
                for register in writes:
                    name = ins.reg_name(register)
                    token = preserved.get(register)
                    if name.startswith('d') and name[1:].isdigit():
                        token = ('d', int(name[1:]))
                    elif name.startswith('s') and name[1:].isdigit():
                        token = ('d', int(name[1:]) // 2)
                    if token is not None and (token in expected_regs or token[0] == 'r' or 8 <= token[1] <= 15):
                        if token not in slots.values():
                            return False
                    if layout.frame_register is not None and register == getattr(arm, f'ARM_REG_R{layout.frame_register}'):
                        fp = None
        matched = matched or frame_matches(sp, slots, fp)
        if returns:
            if sp or slots or not matched:
                return False
            exits += 1
            if not conditional:
                continue
        pending.append((offset + 4, (sp, tuple(sorted(slots.items())), fp, matched)))
    return exits > 0

"""Bounded EHABI/A32 frame correspondence, independent of decode success."""
from dataclasses import dataclass


@dataclass(frozen=True)
class CompactCoreFrame:
    local_bytes: int
    registers: tuple[int, ...]


def compact_core_frame(word):
    """Read personality zero: skip locals, restore ordered core registers, finish.

    Register-selected VSP, negative adjustments, VFP, SP/PC restoration and
    unknown personalities remain unsupported. Consuming all three operation
    bytes has the implicit finish specified by EHABI.
    """
    if word >> 24 != 0x80:
        return None
    operations = [(word >> shift) & 255 for shift in (16, 8, 0)]
    cursor, local_bytes, registers = 0, 0, []
    while cursor < len(operations):
        operation = operations[cursor]
        cursor += 1
        if operation == 0xB0:
            if any(item != 0xB0 for item in operations[cursor:]):
                return None
            break
        if operation <= 0x3F:
            if registers:
                return None
            local_bytes += 4 * (operation + 1)
            continue
        if 0x80 <= operation <= 0x8F:
            if cursor == len(operations):
                return None
            mask = ((operation & 15) << 8) | operations[cursor]
            cursor += 1
            if not mask or mask & ((1 << 9) | (1 << 11)):
                return None
            restored = [r for r in range(4, 16) if mask & (1 << (r - 4))]
        elif 0xA0 <= operation <= 0xAF:
            restored = list(range(4, 5 + (operation & 7)))
            if operation & 8:
                restored.append(14)
        elif operation == 0xB1 and cursor < len(operations):
            mask = operations[cursor]
            cursor += 1
            if not mask or mask & 0xF0:
                return None
            restored = [r for r in range(4) if mask & (1 << r)]
        else:
            return None
        if registers and restored[0] <= registers[-1]:
            return None
        registers.extend(restored)
    if not registers:
        return None
    return CompactCoreFrame(local_bytes, tuple(registers))


def a32_stack_frame_matches(body, address, frame, known_states, control_facts=None):
    """Prove raw saves, local allocation and reachable balanced frame exits.

    Capstone supplies instruction boundaries, control flow and write sets. ISA
    evidence comes from the exact A32 masks and stack offsets agreeing with
    independent unwind bytes. Every reachable path must preserve that frame;
    unknown SP/PC writes, inconsistent joins and unsupported exits fail closed.
    No target or ordinary instruction decode can select the entry state alone.
    """
    import capstone as cs
    from capstone import arm_const as arm

    if address % 4 or len(body) < 8 or len(body) % 4:
        return False
    decoder = cs.Cs(cs.CS_ARCH_ARM, cs.CS_MODE_ARM)
    decoder.detail = True
    mask = sum(1 << r for r in frame.registers)
    save_words = {0xE92D0000 | mask}
    restore_words = {0xE8BD0000 | mask}
    return_words = set()
    if 14 in frame.registers:
        return_words.add(0xE8BD0000 | (mask ^ (1 << 14)) | (1 << 15))
    if len(frame.registers) == 1:
        register = frame.registers[0]
        save_words.add(0xE52D0004 | (register << 12))
        restore_words.add(0xE49D0004 | (register << 12))
        if register == 14:
            return_words.add(0xE49DF004)
    # saved, current local allocation, restored, complete allocation observed
    initial = (False, 0, False, frame.local_bytes == 0)
    pending, visited, exits = [(0, initial)], {}, 0
    while pending:
        offset, state = pending.pop()
        if offset in visited:
            if visited[offset] != state:
                return False
            continue
        if offset % 4 or not 0 <= offset <= len(body) - 4:
            return False
        visited[offset] = state
        saved, local, restored, allocated = state
        word = int.from_bytes(body[offset:offset + 4], 'little')
        instruction = next(decoder.disasm(body[offset:offset + 4], address + offset, count=1), None)
        if instruction is None or instruction.size != 4:
            return False
        conditional = instruction.cc not in (arm.ARM_CC_AL, arm.ARM_CC_INVALID)
        if word in save_words:
            if saved or restored:
                return False
            state = (True, 0, False, allocated)
        elif word in restore_words or word in return_words:
            if not saved or local or not allocated:
                return False
            state = (False, 0, True, True)
            if word in return_words:
                exits += 1
                continue
        elif word & 0xFFFFF000 in (0xE24DD000, 0xE28DD000):
            # AL SUB/ADD sp,sp,#ARMExpandImm(imm12), without flag writes.
            value, rotate = word & 255, ((word >> 8) & 15) * 2
            amount = ((value >> rotate) | (value << ((32 - rotate) % 32))) & 0xFFFFFFFF
            if not saved:
                return False
            local += amount if word & 0xFFFFF000 == 0xE24DD000 else -amount
            if not 0 <= local <= frame.local_bytes:
                return False
            state = (True, local, False, allocated or local == frame.local_bytes)
        elif instruction.group(cs.CS_GRP_CALL) or (
                control_facts is not None and address + offset in control_facts.legacy_calls):
            if not saved or not allocated or local != frame.local_bytes:
                return False
            if (control_facts is not None and address + offset in control_facts.noreturn_calls
                    and not conditional):
                exits += 1
                continue
        else:
            if instruction.group(cs.CS_GRP_INT) or instruction.id in (arm.ARM_INS_UDF, arm.ARM_INS_IT):
                return False
            if word & 0x0FFFFFFF == 0x012FFF1E and word >> 28 != 15:
                if not restored:
                    return False
                exits += 1
                if not conditional:
                    continue
            elif control_facts is not None and address + offset in control_facts.jump_tables:
                for target in control_facts.jump_tables[address + offset]:
                    pending.append((target - address, state))
                if not conditional:
                    continue
            elif instruction.group(cs.CS_GRP_JUMP):
                # B only; indirect tails and state changes need another proof.
                if word & 0x0F000000 != 0x0A000000 or word >> 28 == 15:
                    return False
                displacement = word & 0xFFFFFF
                if displacement & 0x800000:
                    displacement -= 0x1000000
                target = address + offset + 8 + displacement * 4
                if address <= target < address + len(body):
                    pending.append((target - address, state))
                elif restored and known_states.get(target) is False:
                    exits += 1
                else:
                    return False
                if not conditional:
                    continue
            else:
                try:
                    _, writes = instruction.regs_access()
                except Exception:
                    return False
                if arm.ARM_REG_SP in writes or arm.ARM_REG_PC in writes:
                    return False
                if not saved and not restored and arm.ARM_REG_LR in writes:
                    return False
        pending.append((offset + 4, state))
    return exits > 0

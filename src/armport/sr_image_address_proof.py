"""Address-use proof for sparse guest images (``guest_code: omit``).

A sparse image zeroes the bytes of translated instructions and loader tables
(sr_image_sparse). That is exact only if no guest instruction reads them as
data. Direct PC-relative literal loads are kept word by word; this module
covers every other address the code can form from the PC:

- ``adr``/``add``/``sub`` with the PC and an immediate,
- the position-independent forms ``add rd, pc, rm`` and ``ldr rd, [pc, rm]``
  whose register holds a literal-pool offset, also through SP spill slots,
- any value derived from those, and memory operands based on it,
- relocated pointers (``R_ARM_RELATIVE``, ``R_ARM_ABS32``, ``R_ARM_GLOB_DAT``,
  ``R_ARM_JUMP_SLOT`` to a defined symbol).

A formed address is accepted when it is outside the dropped bytes, is a
translated entry (a code pointer), or is the instruction a call returns to
(``lr``). Any other address keeps the bytes from it to the next entry, so a
data object the instruction map misclassified as code stays readable. A
PC-derived address whose value the dataflow cannot bound is unresolved; the
image then keeps its code (``embed``).

The dataflow is a forward may-analysis per function over A32 code: register
and SP-slot values from literal loads, ``movw``/``movt``/``mov`` immediates,
copies and immediate ``add``/``sub``. It relies on

- indirect control flow entering only translated entries (dispatch has no
  other targets), so entries start with nothing known;
- AAPCS callees preserving r4-r11, SP and the caller's frame;
- spill slots being written only through SP-based stores.

T32 code gets no dataflow: a T32 PC read other than a literal load is
unresolved.
"""
from __future__ import annotations

import bisect
import gzip
import json
import struct
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from capstone import CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB, Cs, arm
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection

from .errors import InputError

# More possible values than this at one point means "unknown".
_MAX_VALUES = 16
_R_ARM_ABS32, _R_ARM_GLOB_DAT, _R_ARM_JUMP_SLOT, _R_ARM_RELATIVE = 2, 21, 22, 23
_CALL_CLOBBERED = frozenset({arm.ARM_REG_R0, arm.ARM_REG_R1, arm.ARM_REG_R2, arm.ARM_REG_R3,
                             arm.ARM_REG_R12, arm.ARM_REG_LR})
_FLAGS = frozenset({arm.ARM_REG_CPSR, arm.ARM_REG_APSR, arm.ARM_REG_APSR_NZCV})
_SP_STORES = frozenset({arm.ARM_INS_STR, arm.ARM_INS_STRB, arm.ARM_INS_STRH, arm.ARM_INS_STRD,
                        arm.ARM_INS_VSTR})
_SP_STORE_BYTES = {arm.ARM_INS_STR: 4, arm.ARM_INS_STRB: 1, arm.ARM_INS_STRH: 2,
                   arm.ARM_INS_STRD: 8}
# Every one-register literal load (the sparse image keeps the word it reads).
_LITERAL_LOADS = frozenset({arm.ARM_INS_LDR, arm.ARM_INS_LDRB, arm.ARM_INS_LDRH, arm.ARM_INS_LDRSB,
                            arm.ARM_INS_LDRSH, arm.ARM_INS_LDRD, arm.ARM_INS_VLDR})


@dataclass
class AddressProof:
    """``keep``: extra (rva, size) ranges to retain; ``unresolved``: rvas whose
    PC-derived address has no bound (the image must keep its code)."""
    keep: list[tuple[int, int]] = field(default_factory=list)
    unresolved: list[int] = field(default_factory=list)
    counts: Counter = field(default_factory=Counter)


# A value is a frozenset of possible 32-bit words plus a flag saying it was
# derived from the PC; absence from a state means "unknown".
class _State:
    __slots__ = ('regs', 'slots', 'sp')

    def __init__(self, regs=None, slots=None, sp=0):
        self.regs = regs if regs is not None else {}
        self.slots = slots if slots is not None else {}
        self.sp = sp

    def copy(self):
        return _State(dict(self.regs), dict(self.slots), self.sp)

    def join(self, other):
        """In-place may-join; returns whether self changed."""
        changed = False
        for table, theirs in ((self.regs, other.regs), (self.slots, other.slots)):
            for key in list(table):
                mine = table[key]
                value = theirs.get(key)
                merged = None
                if value is not None:
                    values = mine[0] | value[0]
                    if len(values) <= _MAX_VALUES:
                        merged = (values, mine[1] or value[1])
                if merged != mine:
                    changed = True
                    if merged is None:
                        del table[key]
                    else:
                        table[key] = merged
        if self.sp != other.sp and self.sp is not None:
            self.sp, self.slots, changed = None, {}, True
        return changed

    def key(self):
        return self.sp, tuple(sorted(self.regs.items())), tuple(sorted(self.slots.items()))


def _decoder(thumb):
    decoder = Cs(CS_ARCH_ARM, CS_MODE_THUMB if thumb else CS_MODE_ARM)
    decoder.detail = True
    return decoder


_A32, _T32 = _decoder(False), _decoder(True)


def _instruction(rva, encoding, isa):
    decoder = _T32 if isa == 'T32' else _A32
    return next(decoder.disasm(encoding, rva), None)


def _register(operand):
    return operand.reg if operand.type == arm.ARM_OP_REG else None


def _reads_pc(instruction):
    """An explicit PC source operand (branch targets and PC writes do not count)."""
    if instruction.id in (arm.ARM_INS_B, arm.ARM_INS_BL, arm.ARM_INS_BLX, arm.ARM_INS_BX):
        return False
    return arm.ARM_REG_PC in instruction.regs_access()[0]


def _literal_load(instruction):
    memory = [op for op in instruction.operands if op.type == arm.ARM_OP_MEM]
    return (instruction.id in _LITERAL_LOADS and len(memory) == 1 and memory[0].mem.base == arm.ARM_REG_PC
            and memory[0].mem.index == 0 and not instruction.writeback)


class _Image:
    """Source words in RVA space plus the classification of dropped bytes."""

    def __init__(self, data, dropped, entries):
        self.data, self.dropped, self.entries = data, dropped, sorted(entries)
        self.entry_set = frozenset(entries)

    def word(self, address):
        if 0 <= address and address + 4 <= len(self.data):
            return struct.unpack_from('<I', self.data, address)[0]
        return None

    def next_entry(self, address):
        position = bisect.bisect_right(self.entries, address)
        return self.entries[position] if position < len(self.entries) else len(self.data)


def _image_bytes(source):
    raw = source.read_bytes()
    with source.open('rb') as stream:
        elf = ELFFile(stream)
        loads = [s for s in elf.iter_segments() if s['p_type'] == 'PT_LOAD']
        image = bytearray(max((s['p_vaddr'] + s['p_memsz'] for s in loads), default=0))
        for segment in loads:
            image[segment['p_vaddr']:segment['p_vaddr'] + segment['p_filesz']] = \
                raw[segment['p_offset']:segment['p_offset'] + segment['p_filesz']]
        pointers = []
        for section in elf.iter_sections():
            if not isinstance(section, RelocationSection):
                continue
            symbols = elf.get_section(section['sh_link'])
            for relocation in section.iter_relocations():
                kind, offset = relocation['r_info_type'], relocation['r_offset']
                addend = relocation['r_addend'] if relocation.is_RELA() else None
                if kind == _R_ARM_RELATIVE:
                    value = addend if addend is not None else struct.unpack_from('<I', image, offset)[0]
                elif kind in (_R_ARM_ABS32, _R_ARM_GLOB_DAT, _R_ARM_JUMP_SLOT):
                    symbol = symbols.get_symbol(relocation['r_info_sym'])
                    if symbol['st_shndx'] == 'SHN_UNDEF':
                        continue
                    implicit = struct.unpack_from('<I', image, offset)[0] if kind == _R_ARM_ABS32 else 0
                    value = symbol['st_value'] + (addend if addend is not None else implicit)
                else:
                    continue
                pointers.append((offset, value & 0xFFFFFFFF))
    return bytes(image), pointers


class _Proof:
    def __init__(self, image, result):
        self.image, self.result = image, result

    def accept(self, kind, at, value, *, link=False, size=None):
        """Classify one formed address ``value`` (RVA) produced at ``at``."""
        counts, image = self.result.counts, self.image
        address = value & 0xFFFFFFFE
        if not 0 <= address < len(image.dropped) or not image.dropped[address]:
            counts[f'{kind}:outside'] += 1
            return
        if image.dropped[address] == 2:
            counts[f'{kind}:loader_table'] += 1
            self.result.keep.append((address, size or 4))
            return
        if address in image.entry_set:
            counts[f'{kind}:entry'] += 1
            return
        if link and image.dropped[address] == 3:
            counts[f'{kind}:return_address'] += 1
            return
        counts[f'{kind}:kept'] += 1
        end = size and address + size or image.next_entry(address)
        self.result.keep.append((address, max(4, end - address)))

    def unresolved(self, kind, at):
        self.result.counts[f'{kind}:unresolved'] += 1
        self.result.unresolved.append(at)


def _value(state, register):
    return state.regs.get(register)


def _set(state, register, value):
    if value is None or len(value[0]) > _MAX_VALUES:
        state.regs.pop(register, None)
    else:
        state.regs[register] = value


def _add(value, delta, pc_derived=False):
    if value is None:
        return None
    return frozenset((v + delta) & 0xFFFFFFFF for v in value[0]), value[1] or pc_derived


def _shift_free(operand):
    return operand.shift.type == arm.ARM_SFT_INVALID or operand.shift.value == 0


def _analyse_a32(proof, rows):
    """Forward may-dataflow over one function's A32 rows (sorted by rva)."""
    image = proof.image
    index = {row[0]: i for i, row in enumerate(rows)}
    decoded = [_instruction(rva, encoding, 'A32') for rva, _, encoding, _ in rows]
    successors = [[] for _ in rows]
    calls = [False] * len(rows)
    for i, instruction in enumerate(decoded):
        rva = rows[i][0]
        following = index.get(rva + 4)
        if instruction is None:
            continue
        conditional = instruction.cc not in (arm.ARM_CC_AL, arm.ARM_CC_INVALID)
        written = set(instruction.regs_access()[1])
        previous = decoded[i - 1] if i and rows[i - 1][0] + 4 == rva else None
        linked = previous is not None and arm.ARM_REG_LR in previous.regs_access()[1] and _reads_pc(previous)
        if instruction.id in (arm.ARM_INS_BL, arm.ARM_INS_BLX) or (
                linked and (arm.ARM_REG_PC in written or instruction.id in (arm.ARM_INS_B, arm.ARM_INS_BX))):
            calls[i] = True
            # mov lr, pc / add lr, pc, #k before a branch names the return point.
            target = rva + 4
            if linked and previous.id != arm.ARM_INS_MOV:
                immediate = [op.imm for op in previous.operands if op.type == arm.ARM_OP_IMM]
                target = rva + 4 + immediate[0] if immediate else None
            if target is not None and target in index:
                successors[i].append(index[target])
            elif target is None:
                proof.unresolved('return_point', rva)
            if conditional and following is not None:
                successors[i].append(following)
            continue
        if instruction.id == arm.ARM_INS_B:
            target = instruction.operands[0].imm
            if target in index:
                successors[i].append(index[target])
            if conditional and following is not None:
                successors[i].append(following)
            continue
        if arm.ARM_REG_PC in written or instruction.id == arm.ARM_INS_BX:
            # add pc, pc, rX: a branch table of B instructions follows.
            if instruction.id == arm.ARM_INS_ADD and _reads_pc(instruction):
                at = rva + 4
                while at in index and decoded[index[at]] is not None and decoded[index[at]].id == arm.ARM_INS_B:
                    successors[i].append(index[at])
                    at += 4
            if conditional and following is not None:
                successors[i].append(following)
            continue
        if following is not None:
            successors[i].append(following)
    states = [None] * len(rows)
    work = []
    for i, (rva, _, _, _) in enumerate(rows):
        if i == 0 or rva in image.entry_set:
            states[i] = _State()
            work.append(i)
    predecessors = Counter(s for targets in successors for s in targets)
    for i in range(len(rows)):
        if states[i] is None and not predecessors[i]:
            states[i] = _State()
            work.append(i)
    visits = Counter()
    while work:
        i = work.pop()
        visits[i] += 1
        if visits[i] > 4096:   # The join is monotone; this only guards against a bug.
            raise InputError('SR_IMAGE_ADDRESS_PROOF: dataflow does not converge')
        out = _transfer(proof, decoded[i], rows[i][0], states[i], calls[i], check=False)
        for successor in successors[i]:
            if states[successor] is None:
                states[successor] = out.copy()
                work.append(successor)
            elif states[successor].join(out):
                work.append(successor)
    for i, instruction in enumerate(decoded):
        if instruction is not None and states[i] is not None:
            _transfer(proof, instruction, rows[i][0], states[i], calls[i], check=True)


def _transfer(proof, instruction, rva, state, call, *, check):
    """Return the state after ``instruction``; with ``check`` also classify
    every address it forms (run once per instruction on its final in-state)."""
    out = state.copy()
    if instruction is None:
        out.regs.clear()
        return out
    pc = rva + 8
    operands = instruction.operands
    written = set(instruction.regs_access()[1])
    ident = instruction.id
    conditional = instruction.cc not in (arm.ARM_CC_AL, arm.ARM_CC_INVALID)
    destination = _register(operands[0]) if operands else None
    memory = [op for op in operands if op.type == arm.ARM_OP_MEM]

    def operand_value(operand):
        if operand.type == arm.ARM_OP_IMM:
            return frozenset({operand.imm & 0xFFFFFFFF}), False
        if operand.type == arm.ARM_OP_REG and _shift_free(operand):
            if operand.reg == arm.ARM_REG_PC:
                return frozenset({pc}), True
            return _value(state, operand.reg)
        return None

    result = None
    handled = False
    if memory:
        mem = memory[0].mem
        base = mem.base
        if base == arm.ARM_REG_PC and not mem.index and not instruction.writeback:
            if _literal_load(instruction) and ident == arm.ARM_INS_LDR and destination is not None:
                word = proof.image.word(pc + mem.disp)
                result = (frozenset({word}), False) if word is not None else None
            handled = True
        elif destination == arm.ARM_REG_PC and base == arm.ARM_REG_PC:
            # ldr pc, [pc, rX, lsl #2]: a branch table of words starts at PC.
            if check and proof.image.dropped[pc]:
                proof.unresolved('pc_table', rva)
            handled = True
        elif base == arm.ARM_REG_PC or mem.index == arm.ARM_REG_PC:
            index = mem.index if base == arm.ARM_REG_PC else base
            offset = _value(state, index) if index and _shift_free(memory[0]) else None
            if check:
                if offset is None:
                    proof.unresolved('pc_indexed', rva)
                else:
                    for value in offset[0]:
                        proof.accept('pc_indexed', rva, pc + value + mem.disp, size=4)
            handled = True
        elif base != arm.ARM_REG_SP:
            pointer = _value(state, base)
            if check and pointer is not None and pointer[1]:
                extra = _value(state, mem.index) if mem.index else (frozenset({0}), False)
                if extra is None or not _shift_free(memory[0]):
                    proof.unresolved('pc_based', rva)
                else:
                    for value in pointer[0]:
                        for other in extra[0]:
                            proof.accept('pc_based', rva, value + other + mem.disp, size=4)
    elif _reads_pc(instruction):
        sources = operands[1:] if destination is not None and ident not in (
            arm.ARM_INS_CMP, arm.ARM_INS_CMN, arm.ARM_INS_TST, arm.ARM_INS_TEQ) else operands
        if ident in (arm.ARM_INS_ADD, arm.ARM_INS_SUB, arm.ARM_INS_ADR, arm.ARM_INS_MOV) and \
                destination not in (None, arm.ARM_REG_PC):
            if ident == arm.ARM_INS_ADR:
                result = frozenset({(pc + operands[1].imm) & 0xFFFFFFFF}), True
            elif ident == arm.ARM_INS_MOV:
                result = frozenset({pc}), True
            elif len(sources) == 2:
                left, right = operand_value(sources[0]), operand_value(sources[1])
                if left is not None and right is not None:
                    sign = -1 if ident == arm.ARM_INS_SUB else 1
                    values = frozenset((a + sign * b) & 0xFFFFFFFF for a in left[0] for b in right[0])
                    result = (values, True) if len(values) <= _MAX_VALUES else None
            if check:
                if result is None:
                    proof.unresolved('pc_add', rva)
                else:
                    for value in result[0]:
                        proof.accept('pc_add', rva, value, link=destination == arm.ARM_REG_LR)
            handled = True
        elif destination == arm.ARM_REG_PC or ident in (arm.ARM_INS_CMP, arm.ARM_INS_CMN):
            handled = True   # branch tables and PC compares form no data address
        elif check:
            proof.unresolved('pc_read', rva)
    elif ident in (arm.ARM_INS_MOV, arm.ARM_INS_MOVW, arm.ARM_INS_MVN) and len(operands) == 2 \
            and destination not in (None, arm.ARM_REG_SP, arm.ARM_REG_PC) and not instruction.update_flags:
        value = operand_value(operands[1])
        if value is not None and ident == arm.ARM_INS_MVN:
            value = frozenset(~v & 0xFFFFFFFF for v in value[0]), value[1]
        result = value
    elif ident == arm.ARM_INS_MOVT and destination is not None:
        low = _value(state, destination)
        if low is not None:
            result = frozenset((v & 0xFFFF) | (operands[1].imm << 16) for v in low[0]), low[1]
    elif ident in (arm.ARM_INS_ADD, arm.ARM_INS_SUB) and len(operands) == 3 and \
            destination not in (None, arm.ARM_REG_SP, arm.ARM_REG_PC) and not instruction.update_flags:
        left = _value(state, operands[1].reg) if operands[1].type == arm.ARM_OP_REG else None
        right = operand_value(operands[2])
        if left is not None and right is not None and operands[1].reg != arm.ARM_REG_SP:
            sign = -1 if ident == arm.ARM_INS_SUB else 1
            values = frozenset((a + sign * b) & 0xFFFFFFFF for a in left[0] for b in right[0])
            if len(values) <= _MAX_VALUES:
                result = values, left[1] or right[1]
                if check and result[1]:
                    for value in values:
                        proof.accept('pc_derived', rva, value)

    # Stack pointer and spill slots.
    if memory and memory[0].mem.base == arm.ARM_REG_SP and not memory[0].mem.index:
        mem = memory[0].mem
        displacement = mem.disp if (not instruction.writeback or len(operands) == 2) else 0
        slot = None if out.sp is None else out.sp + displacement
        if ident in _SP_STORES:
            if slot is not None:
                width = _SP_STORE_BYTES.get(ident, 8 if ident == arm.ARM_INS_VSTR else 4)
                for offset in list(out.slots):
                    if offset < slot + width and slot < offset + 4:
                        del out.slots[offset]
                if ident == arm.ARM_INS_STR and not conditional:
                    value = _value(state, destination)
                    if value is not None:
                        out.slots[slot] = value
        elif ident == arm.ARM_INS_LDR and destination is not None and slot is not None:
            result = state.slots.get(slot)
            handled = True
    elif instruction.mnemonic.startswith(('stm', 'vstm')) and arm.ARM_REG_SP in instruction.regs_access()[0]:
        out.slots.clear()   # push/vpush write below SP; other block stores may hit a slot

    if arm.ARM_REG_SP in written:
        out.sp = _sp_after(instruction, state.sp, operands, memory)
        if out.sp is None:
            out.slots.clear()

    if call:
        for register in _CALL_CLOBBERED:
            out.regs.pop(register, None)
    for register in written:
        if register in (arm.ARM_REG_PC, arm.ARM_REG_SP) or register in _FLAGS:
            continue
        if register == destination and result is not None:
            continue
        out.regs.pop(register, None)
    if destination is not None and destination not in (arm.ARM_REG_PC, arm.ARM_REG_SP) \
            and destination in written:
        if result is None:
            out.regs.pop(destination, None)
        elif conditional:
            previous = _value(state, destination)
            merged = None if previous is None else (result[0] | previous[0], result[1] or previous[1])
            _set(out, destination, merged)
        else:
            _set(out, destination, result)
    return out


def _sp_after(instruction, sp, operands, memory):
    if sp is None:
        return None
    ident = instruction.id
    if instruction.cc not in (arm.ARM_CC_AL, arm.ARM_CC_INVALID):
        return None
    registers = [op for op in operands if op.type == arm.ARM_OP_REG]
    if ident in (arm.ARM_INS_PUSH, arm.ARM_INS_POP):
        size = 4 * len(registers)
        return sp - size if ident == arm.ARM_INS_PUSH else sp + size
    if ident in (arm.ARM_INS_VPUSH, arm.ARM_INS_VPOP):
        width = 8 if instruction.op_str.lstrip('{').startswith('d') else 4
        size = width * len(registers)
        return sp - size if ident == arm.ARM_INS_VPUSH else sp + size
    if ident in (arm.ARM_INS_ADD, arm.ARM_INS_SUB) and len(operands) == 3 and \
            _register(operands[0]) == arm.ARM_REG_SP and _register(operands[1]) == arm.ARM_REG_SP and \
            operands[2].type == arm.ARM_OP_IMM:
        return sp + operands[2].imm if ident == arm.ARM_INS_ADD else sp - operands[2].imm
    if memory and memory[0].mem.base == arm.ARM_REG_SP and instruction.writeback:
        if len(operands) == 3 and operands[2].type == arm.ARM_OP_IMM:     # post-indexed
            return sp + operands[2].imm
        return sp + memory[0].mem.disp                                       # pre-indexed
    return None


def prove_code_omission(source: Path, emit_dir: Path, image_base: int,
                        dropped: bytearray) -> AddressProof:
    """Classify every address the image's code forms into ``dropped`` (one
    byte per image byte: 0 kept, 1 instruction, 2 loader table)."""
    data, pointers = _image_bytes(source)
    if len(data) > len(dropped):
        raise InputError('SR_IMAGE_ADDRESS_PROOF: image is larger than its classification')
    data = data.ljust(len(dropped), b'\0')
    entries = set()
    for name in ('entries.jsonl', 'landing-pads.jsonl'):
        path = emit_dir / name
        if path.is_file():
            for line in path.read_text(encoding='utf-8').splitlines():
                if line.strip():
                    row = json.loads(line)
                    if 'rva' in row:
                        entries.add(int(row['rva']))
    functions = defaultdict(list)
    with gzip.open(emit_dir / 'sr-map.jsonl.gz', 'rt', encoding='utf-8') as handle:
        for line in handle:
            row = json.loads(line)
            if int(row['guest_pc']) != image_base + int(row['rva']):
                raise InputError('SR_IMAGE_ADDRESS_PROOF: map row differs from the image base')
            functions[row['function']].append(
                (int(row['rva']), int(row['size']), bytes.fromhex(row['encoding']), row.get('isa', 'A32')))
    result = AddressProof()
    image = _Image(data, dropped, entries)
    proof = _Proof(image, result)
    for offset, value in pointers:
        proof.accept('pointer', offset, value)
    # Return points: the instruction after each call is a code address too.
    marked = bytearray(dropped)
    for rows in functions.values():
        for rva, size, encoding, isa in rows:
            if marked[rva] == 1:
                marked[rva] = 3
    image.dropped = marked
    for name in sorted(functions):
        rows = sorted(functions[name])
        a32 = [row for row in rows if row[3] == 'A32']
        for rva, size, encoding, isa in rows:
            if isa != 'A32':
                instruction = _instruction(rva, encoding, isa)
                if instruction is None or (_reads_pc(instruction) and not _literal_load(instruction)
                                           and instruction.id not in (arm.ARM_INS_B, arm.ARM_INS_BL,
                                                                      arm.ARM_INS_BLX)):
                    proof.unresolved('t32', rva)
        if a32:
            _analyse_a32(proof, a32)
    result.keep.sort()
    return result

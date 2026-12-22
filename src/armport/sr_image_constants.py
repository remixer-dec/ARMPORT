"""Image constants at the fixed guest base (OPTIMIZATION_REPORT T6).

A guest library is mapped at its contract base, so position-independent code
computes known addresses: literal-pool words in the RX segment and
R_ARM_RELATIVE slots in RELRO never change after loading. ARMv7 itself must
load them; translation folds them into immediates.

Only literal pools (words inside code sections) and GOT slots fold. Other
immutable data (.rodata, vtables and typeinfo in .data.rel.ro, init arrays)
stays a load, so mods can still patch it as data; on the game library this
gives up 12 of 94,451 folds. A library importing a protection-changing call
gets no image constants at all: its image words could become writable.

Facts propagate forward over decoded edges. Only unconditional, flag-free
forms fold, every folded PC still writes its exact guest value, and calls
and unknown instructions forget everything. Records name the registers and
image words a fold relies on, so the mod patch layer can reject byte patches
and writable data views that would change them.
"""
from __future__ import annotations

from bisect import bisect_right
from collections import deque
from dataclasses import dataclass, replace

from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection

from .sr_contract import GUEST_INDEX_TO_HOST_W
from .sr_decode import Imm, Mem, Reg, RegList
from .sr_decode_types import VReg
from .sr_guest_flags import _decode, is_call_site
from .sr_image import reject_packed_relocations

R_ARM_RELATIVE = 23
_SHF_ALLOC, _SHF_EXECINSTR = 0x2, 0x4
_GOT_SECTIONS = frozenset({'.got', '.got.plt'})
# Imports that can make loaded image pages writable again.
PROTECTION_IMPORTS = frozenset({'mprotect', 'pkey_mprotect'})
_PC = 15


class ImageWords:
    """Bytes that are fixed for the whole process lifetime.

    ``writable_got`` (option ``writable-got-words``) also admits the
    R_ARM_RELATIVE slots of a ``.got`` in a writable segment outside
    PT_GNU_RELRO. Only relocated words fold there: the loader writes them
    once, before any guest code runs, and the program never rewrites them.
    """

    def __init__(self, source, image_base, *, writable_got=False):
        self.image_base = image_base
        with open(source, 'rb') as handle:
            data = handle.read()
            elf = ELFFile(handle)
            reject_packed_relocations(elf)
            loads = [s for s in elf.iter_segments() if s['p_type'] == 'PT_LOAD']
            relro = [s for s in elf.iter_segments() if s['p_type'] == 'PT_GNU_RELRO']
            relative, other = {}, set()
            # Without section headers no word is known to be a literal or a
            # GOT slot, so nothing is read from memory.
            foldable = sorted(
                (section['sh_addr'], section['sh_addr'] + section['sh_size'])
                for section in elf.iter_sections()
                if section['sh_type'] != 'SHT_NOBITS' and section['sh_flags'] & _SHF_ALLOC
                and (section['sh_flags'] & _SHF_EXECINSTR or section.name in _GOT_SECTIONS))
            got = [(section['sh_addr'], section['sh_addr'] + section['sh_size'], section['sh_offset'])
                   for section in elf.iter_sections()
                   if section.name == '.got' and section['sh_type'] != 'SHT_NOBITS'
                   and section['sh_flags'] & _SHF_ALLOC]
            symbols = elf.get_section_by_name('.dynsym')
            self.protection_imports = tuple(sorted({
                symbol.name for symbol in (symbols.iter_symbols() if symbols else ())
                if symbol['st_shndx'] == 'SHN_UNDEF' and symbol.name in PROTECTION_IMPORTS}))
            for section in elf.iter_sections():
                if isinstance(section, RelocationSection) and not section.is_RELA():
                    for relocation in section.iter_relocations():
                        offset = relocation['r_offset']
                        if relocation['r_info_type'] == R_ARM_RELATIVE:
                            relative[offset] = True
                        else:
                            other.add(offset)
                elif isinstance(section, RelocationSection):
                    for relocation in section.iter_relocations():
                        other.add(relocation['r_offset'])
        self.ranges = []  # (start, end, file offset, relocated, writable)
        for segment in loads:
            start, size = segment['p_vaddr'], segment['p_filesz']
            if segment['p_flags'] & 1 and not segment['p_flags'] & 2:
                self.ranges.append((start, start + size, segment['p_offset'], False, False))
        for segment in relro:
            start, size = segment['p_vaddr'], segment['p_memsz']
            owner = next((s for s in loads if s['p_vaddr'] <= start
                          and start + size <= s['p_vaddr'] + s['p_filesz']), None)
            if owner is not None:
                self.ranges.append((start, start + size,
                                    owner['p_offset'] + start - owner['p_vaddr'], True, False))
        if writable_got:
            for start, end, offset in got:
                covered = any(low <= start and end <= high for low, high, *_ in self.ranges)
                writable = any(s['p_flags'] & 2 and s['p_vaddr'] <= start
                               and end <= s['p_vaddr'] + s['p_filesz'] for s in loads)
                if writable and not covered:
                    self.ranges.append((start, end, offset, True, True))
        self.ranges.sort()
        self.starts = [row[0] for row in self.ranges]
        self.foldable = foldable
        self.foldable_starts = [row[0] for row in foldable]
        self.data = data
        self.relative = relative
        self.other = other

    def read(self, guest, size, signed=False):
        """Return the loaded value of an immutable span, else None."""
        rva = (guest - self.image_base) & 0xFFFF_FFFF
        at = bisect_right(self.starts, rva) - 1
        if at < 0 or size not in (1, 2, 4, 8) or rva % min(size, 4):
            return None
        start, end, offset, relocated, writable = self.ranges[at]
        if not start <= rva or rva + size > end:
            return None
        if writable and (rva % 4 or size % 4 or any(
                word not in self.relative for word in range(rva, rva + size, 4))):
            return None
        section = bisect_right(self.foldable_starts, rva) - 1
        if section < 0 or rva + size > self.foldable[section][1]:
            return None
        words = range(rva & ~3, rva + size, 4)
        if any(word in self.other for word in words):
            return None
        raw = bytearray(self.data[offset + rva - start:offset + rva - start + size])
        if any(word in self.relative for word in words):
            # Only whole relocated words: the loader adds the base to each.
            if rva % 4 or size % 4:
                return None
            for index in range(0, size, 4):
                value = int.from_bytes(raw[index:index+4], 'little') + self.image_base
                raw[index:index+4] = (value & 0xFFFF_FFFF).to_bytes(4, 'little')
        value = int.from_bytes(raw, 'little')
        if signed and value >> (8 * size - 1):
            value -= 1 << (8 * size)
        return value & ((1 << (8 * size)) - 1 if size == 8 else 0xFFFF_FFFF)


@dataclass(frozen=True)
class Fold:
    kind: str           # 'core', 's' or 'd'
    register: int
    value: int
    words: tuple        # immutable guest word addresses read
    uses: int           # guest registers whose facts the fold relies on


_LOADS = {'ldr': (4, False), 'ldrb': (1, False), 'ldrh': (2, False),
          'ldrsb': (1, True), 'ldrsh': (2, True)}


def _pc_value(pc, instruction):
    return (instruction.address + (8 if pc.isa == 'A32' else 4)) & 0xFFFF_FFFF


_SINGLE_DESTINATION = frozenset({
    'add', 'adc', 'sub', 'sbc', 'rsb', 'rsc', 'neg', 'and', 'eor', 'orr', 'orn', 'bic',
    'mov', 'mvn', 'lsl', 'lsr', 'asr', 'ror', 'rrx', 'mul', 'mla', 'mls', 'sdiv', 'udiv',
    'clz', 'rev', 'rev16', 'revsh', 'rbit', 'sxtb', 'sxth', 'uxtb', 'uxth', 'uxtb16',
    'sxtb16', 'sxtab', 'sxtah', 'uxtab', 'uxtah', 'bfc', 'bfi', 'ubfx', 'sbfx', 'movw',
    'movt', 'ldr', 'ldrb', 'ldrh', 'ldrsb', 'ldrsh', 'ldrt', 'ldrbt', 'ldrex', 'ldrexb',
    'ldrexh', 'mrs', 'smlabb', 'smlabt', 'smlatb', 'smlatt', 'smulbb', 'smulbt',
    'smultb', 'smultt', 'smmla', 'smmls', 'smmul', 'strex', 'strexb', 'strexh', 'strexd',
})
_PAIR_DESTINATION = frozenset({'umull', 'smull', 'umlal', 'smlal', 'ldrd', 'ldrexd'})
_NO_CORE_DESTINATION = frozenset({
    'str', 'strb', 'strh', 'strd', 'strt', 'strbt', 'stm', 'stmda', 'stmdb', 'stmib',
    'cmp', 'cmn', 'tst', 'teq', 'nop', 'dmb', 'dsb', 'isb', 'pld', 'pli', 'b', 'bx',
    'cbz', 'cbnz', 'it', 'clrex', 'push',
})
_LOAD_MULTIPLE = frozenset({'pop', 'ldm', 'ldmda', 'ldmdb', 'ldmib'})


def _register_writes(instruction):
    """Core registers an instruction may write; None means any of them.

    Kills only need to be complete, not exact: an unlisted form forgets
    every fact.
    """
    if instruction is None or instruction.unpredictable is not None:
        return None
    mnemonic, operands = instruction.mnemonic, instruction.operands
    control = instruction.control
    if control is not None and (control.link or control.kind in {'call', 'indirect_call'}):
        return None
    if mnemonic == 'svc':
        return None
    written = set()
    if mnemonic in _SINGLE_DESTINATION:
        if not operands or not isinstance(operands[0], Reg):
            return None
        written.add(operands[0].n)
    elif mnemonic in _PAIR_DESTINATION:
        if len(operands) < 2 or not all(isinstance(op, Reg) for op in operands[:2]):
            return None
        written.update((operands[0].n, operands[1].n))
    elif mnemonic in _LOAD_MULTIPLE:
        lists = [op for op in operands if isinstance(op, RegList)]
        if len(lists) != 1:
            return None
        written.update(lists[0].regs)
    elif mnemonic in _NO_CORE_DESTINATION:
        pass
    elif mnemonic.startswith('v'):
        if mnemonic in {'vmov', 'vmrs'}:
            for operand in operands:
                if not isinstance(operand, Reg):
                    break
                written.add(operand.n)
            if mnemonic == 'vmov' and len(written) == len(operands):
                return None
        elif any(isinstance(op, Reg) for op in operands[:1]) and not mnemonic.startswith(
                ('vldm', 'vstm')):
            return None
    else:
        return None
    for operand in operands:
        if isinstance(operand, Mem) and (operand.wback or not operand.index):
            written.add(operand.base)
    if instruction.writeback and operands and isinstance(operands[0], Reg):
        written.add(operands[0].n)
    if mnemonic in {'push', 'pop', 'vpush', 'vpop'}:
        written.add(13)
    return written


def _evaluate(pc, instruction, known, words):
    """Fold one instruction against known register values, or None."""
    if instruction is None or instruction.conditional or instruction.control is not None:
        return None
    mnemonic, operands = instruction.mnemonic, instruction.operands
    # Thumb ADR reads the PC rounded down to a word; ADD (register) does not.
    aligned = pc.isa != 'A32' and instruction.variant in {'adr', 'plain-imm'}

    def value(operand):
        if isinstance(operand, Reg):
            if operand.n == _PC:
                return _pc_value(pc, instruction) & (~3 if aligned else ~0), 0
            return (known[operand.n], 1 << operand.n) if operand.n in known else (None, 0)
        if isinstance(operand, Imm):
            return operand.value & 0xFFFF_FFFF, 0
        return None, 0

    if mnemonic in {'add', 'sub'} and not instruction.setflags and len(operands) == 3 \
            and isinstance(operands[0], Reg) and operands[0].n not in (13, _PC):
        (left, a), (right, b) = value(operands[1]), value(operands[2])
        reads_pc = any(isinstance(op, Reg) and op.n == _PC for op in operands[1:])
        if left is None or right is None or not (reads_pc or a or b):
            return None
        result = (left + right if mnemonic == 'add' else left - right) & 0xFFFF_FFFF
        return Fold('core', operands[0].n, result, (), a | b)
    if mnemonic in _LOADS and len(operands) == 2 and isinstance(operands[0], Reg) \
            and isinstance(operands[1], Mem) and operands[0].n not in (13, _PC):
        memory = operands[1]
        if memory.wback or not memory.index or memory.shift_amount:
            return None
        base, uses = value(Reg(memory.base))
        if memory.base == _PC:
            base = (base & ~3) & 0xFFFF_FFFF
        if base is None:
            return None
        if memory.reg is not None:
            offset, more = value(Reg(memory.reg))
            if offset is None:
                return None
            uses |= more
        else:
            offset = memory.imm or 0
        address = (base + offset if memory.add else base - offset) & 0xFFFF_FFFF
        size, signed = _LOADS[mnemonic]
        loaded = words.read(address, size, signed)
        if loaded is None:
            return None
        return Fold('core', operands[0].n, loaded & 0xFFFF_FFFF,
                    tuple(range(address & ~3, address + size, 4)), uses)
    if mnemonic == 'vldr' and len(operands) == 2 and isinstance(operands[0], VReg) \
            and isinstance(operands[1], Mem) and operands[1].base == _PC:
        memory = operands[1]
        base = _pc_value(pc, instruction) & ~3
        address = (base + (memory.imm or 0) if memory.add else base - (memory.imm or 0)) & 0xFFFF_FFFF
        size = 4 if operands[0].kind == 's' else 8
        loaded = words.read(address, size)
        if loaded is None or address % 4:
            return None
        return Fold(operands[0].kind, operands[0].n, loaded,
                    tuple(range(address, address + size, 4)), 0)
    return None


def _copy(instruction, known):
    """Plain register copies and immediates keep facts flowing."""
    if instruction is None or instruction.conditional or instruction.setflags:
        return None
    operands = instruction.operands
    if instruction.mnemonic in {'mov', 'movw'} and len(operands) == 2 and isinstance(operands[0], Reg):
        source = operands[1]
        if isinstance(source, Imm):
            return operands[0].n, source.value & 0xFFFF_FFFF
        if isinstance(source, Reg) and source.n in known and source.n != _PC:
            return operands[0].n, known[source.n]
    if instruction.mnemonic == 'movt' and len(operands) == 2 and isinstance(operands[0], Reg) \
            and operands[0].n in known and isinstance(operands[1], Imm):
        return operands[0].n, (known[operands[0].n] & 0xFFFF) | ((operands[1].value & 0xFFFF) << 16)
    return None


# AAPCS: a call may change r0-r3, r12 and lr; r4-r11 and sp survive it.
AAPCS_CALL_WRITES = frozenset((0, 1, 2, 3, 12, 14))


@dataclass(frozen=True)
class CallTarget:
    target: int         # guest interworking address (bit 0: Thumb)
    words: tuple        # immutable guest words the target was read from
    uses: int           # guest registers the proof relies on


def fold_function(function, resolver, words, *, entries, decoded=None, aapcs_calls=False):
    """Forward must-constants; return {pc index: Fold} and relied-register masks.

    ``aapcs_calls`` (option ``image-words``) keeps facts about r4-r11 across
    calls and proves the targets of indirect calls; the targets come back as
    a fourth value, {pc index: CallTarget}.
    """
    if not aapcs_calls:
        return _fold_function(function, resolver, words, entries=entries, decoded=decoded)
    targets = {}
    folds, relied_in, relied_out = _fold_function(
        function, resolver, words, entries=entries, decoded=decoded,
        call_writes=AAPCS_CALL_WRITES, call_targets=targets)
    return folds, relied_in, relied_out, targets


def call_target(pc, instruction, known, words):
    """The proved target of one unconditional indirect call, or None.

    ``ldr pc, [...]`` must read an immutable image word; ``blx rN`` needs a
    known rN. The caller has already proved that this PC is a call site.
    """
    if (instruction is None or instruction.conditional or instruction.unpredictable is not None
            or instruction.control is None):
        return None
    operands = instruction.operands
    if (instruction.mnemonic == 'ldr' and len(operands) == 2 and isinstance(operands[0], Reg)
            and operands[0].n == _PC and isinstance(operands[1], Mem)):
        fold = _evaluate(pc, replace(instruction, control=None, operands=(Reg(0), operands[1])),
                         known, words)
        if fold is None or not fold.words:
            return None
        return CallTarget(fold.value, fold.words, fold.uses)
    register = instruction.control.target_register
    if (instruction.mnemonic == 'blx' and len(operands) == 1 and isinstance(operands[0], Reg)
            and register == operands[0].n and register in known):
        return CallTarget(known[register], (), 1 << register)
    return None


def lower_patch_safe_constant(result, pc, instruction, context):
    """Fold only PC-derived values and addresses that need no guest snapshot."""
    if instruction is None or instruction.unpredictable is not None or instruction.control is not None:
        return None
    mnemonic, operands = instruction.mnemonic, instruction.operands
    if mnemonic in {'add', 'sub'}:
        fold = _evaluate(pc, instruction, {}, None)
        return replace(result, lines=fold_lines(fold)) if fold is not None else None
    if mnemonic == 'vldr':
        return _patch_safe_literal(result, pc, instruction, context)
    if (mnemonic not in _LOADS or len(operands) != 2 or not isinstance(operands[0], Reg)
            or operands[0].n == _PC or not isinstance(operands[1], Mem)):
        return None
    memory = operands[1]
    if memory.base != _PC or memory.wback or not memory.index or memory.reg is not None:
        return None
    # The address is fixed by this instruction. The loaded bytes stay in
    # guest memory so mod data access and later code patches take effect.
    base = _pc_value(pc, instruction) & ~3
    offset = (memory.imm or 0) * (1 if memory.add else -1)
    address = (base + offset) & 0xffff_ffff
    from .sr_engine_values import materialize_constant
    from .sr_template_core import wrap_condition_skip
    destination = GUEST_INDEX_TO_HOST_W[operands[0].n]
    lines = (*materialize_constant(32, address, 'w8'),
             f'{mnemonic} {destination}, [x28, w8, uxtw]')
    return wrap_condition_skip(replace(result, lines=lines), instruction.cond, context)


def _patch_safe_literal(result, pc, instruction, context):
    """VLDR from a PC-relative literal: the address folds, the word still loads.

    The address is Align(PC, 4) plus a multiple of four, so it is always
    word-aligned. Bodies that keep their alignment check (``vfp-alignment
    strict``) are left alone.
    """
    operands = instruction.operands
    if (len(operands) != 2 or not isinstance(operands[0], VReg)
            or operands[0].kind not in {'s', 'd'} or not isinstance(operands[1], Mem)):
        return None
    memory = operands[1]
    if (memory.base != _PC or memory.wback or not memory.index or memory.reg is not None
            or (memory.imm or 0) % 4 or any(line.startswith('brk ') for line in result.lines)):
        return None
    base = _pc_value(pc, instruction) & ~3
    offset = (memory.imm or 0) * (1 if memory.add else -1)
    address = (base + offset) & 0xffff_ffff
    from .sr_engine_values import materialize_constant
    from .sr_template_core import fp_lane_insert, wrap_condition_skip
    kind, number = operands[0].kind, operands[0].n
    lines = (*materialize_constant(32, address, 'w8'), f'ldr {kind}16, [x28, w8, uxtw]',
             *fp_lane_insert(f'{kind}{number}', 'v16'))
    return wrap_condition_skip(replace(result, lines=lines), instruction.cond, context)


def baseline_call_targets(function, resolver, words, *, entries, call_sites):
    """Find snapshot call targets for native composition, never rewrites.

    ABI-preserved register values can carry image addresses through loops with
    calls. This analysis only proposes possible helpers from the original image;
    actual source and target dispatch still read memory and execute the callee.
    Unlike translation folding, it can therefore retain these address candidates
    across calls and inspect loads into PC. No returned value is a constant proof.
    """
    values = set()

    def observe(pc, instruction, known):
        if (pc.rva not in call_sites or instruction is None
                or instruction.conditional or instruction.unpredictable is not None):
            return
        control = instruction.control
        if control is not None and control.target_register is not None:
            target = known.get(control.target_register)
            if target is not None:
                values.add(target)
        if (instruction.mnemonic == 'ldr'
                and len(instruction.operands) == 2
                and isinstance(instruction.operands[0], Reg)
                and instruction.operands[0].n == _PC):
            instruction = replace(instruction, control=None,
                                  operands=(Reg(0), instruction.operands[1]))
            fold = _evaluate(pc, instruction, known, words)
            if fold is not None and fold.words:
                values.add(fold.value)

    _fold_function(function, resolver, words, entries=entries,
                   call_writes=frozenset((0, 1, 2, 3, 12, 14)), observe=observe)
    return frozenset(values)


def _fold_function(function, resolver, words, *, entries, decoded=None,
                   call_writes=None, observe=None, call_targets=None):
    pcs = function.pcs
    index = {pc.rva: i for i, pc in enumerate(pcs)}
    if decoded is None:
        decoded = [_decode(pc, resolver.library.image_base) for pc in pcs]
    # Source-proved calls also include non-linking branches and MOV LR,PC /
    # LDR PC pairs. Their decoded transfer alone looks terminal, but execution
    # returns to the following instruction with unknown register values.
    calls = [is_call_site(function, pc, instruction)
             for pc, instruction in zip(pcs, decoded)]
    successors = []
    for i, (pc, instruction) in enumerate(zip(pcs, decoded)):
        following = index.get(pc.rva + pc.size)
        control = instruction.control if instruction is not None else None
        if control is None or calls[i]:
            row = [following] if following is not None else []
        else:
            row = []
            if control.target is not None:
                target = (control.target.address - resolver.library.image_base) & 0xFFFF_FFFF
                if target in index:
                    row.append(index[target])
            if pc.rva in function.jump_tables:
                row += [index[t] for t in function.jump_tables[pc.rva] if t in index]
            if instruction.conditional and following is not None:
                row.append(following)
        successors.append(row)
    roots = {index[rva] for rva in entries if rva in index}
    roots.add(0)
    incoming = [0] * len(pcs)
    for row in successors:
        for j in row:
            incoming[j] += 1
    state_in = [None] * len(pcs)   # None = not reached yet
    for root in roots:
        state_in[root] = {}
    work = deque(sorted(roots))
    queued = set(work)
    folds = {}
    while work:
        i = work.popleft()
        queued.discard(i)
        known = dict(state_in[i]) if i not in roots else {}
        instruction = decoded[i]
        fold = _evaluate(pcs[i], instruction, known, words)
        written = call_writes if calls[i] else _register_writes(instruction)
        if fold is not None:
            folds[i] = fold
        if written is None:
            known = {}
        else:
            for register in written:
                known.pop(register, None)
            copied = _copy(instruction, state_in[i] or {})
            if fold is not None and fold.kind == 'core':
                known[fold.register] = fold.value
            elif copied is not None:
                known[copied[0]] = copied[1]
        known.pop(13, None)
        known.pop(_PC, None)
        for j in successors[i]:
            if j in roots:
                continue
            previous = state_in[j]
            merged = known if previous is None else {
                key: value for key, value in previous.items() if known.get(key) == value}
            if previous is None or merged != previous:
                state_in[j] = merged
                if j not in queued:
                    queued.add(j)
                    work.append(j)
    # A fold may have been recorded with facts that a later join removed.
    folds = {i: fold for i, fold in folds.items()
             if _evaluate(pcs[i], decoded[i], dict(state_in[i] or {}) if i not in roots else {},
                          words) == fold}
    if observe is not None:
        for i, known in enumerate(state_in):
            if known is not None:
                observe(pcs[i], decoded[i], dict(known) if i not in roots else {})
    if call_targets is not None:
        for i, known in enumerate(state_in):
            if known is not None and calls[i]:
                target = call_target(pcs[i], decoded[i], dict(known) if i not in roots else {}, words)
                if target is not None:
                    call_targets[i] = target
    # Registers a later fold relies on, live backwards to their definers.
    relied_in = [0] * len(pcs)
    relied_out = [0] * len(pcs)
    predecessors = [[] for _ in pcs]
    for i, row in enumerate(successors):
        for j in row:
            predecessors[j].append(i)
    work = deque(range(len(pcs) - 1, -1, -1))
    queued = set(work)
    while work:
        i = work.popleft()
        queued.discard(i)
        out = 0
        for j in successors[i]:
            out |= relied_in[j]
        written = call_writes if calls[i] else _register_writes(decoded[i])
        kills = 0x7FFF if written is None else sum(1 << r for r in written if r < 15)
        uses = folds[i].uses if i in folds else 0
        if call_targets is not None and i in call_targets:
            # The call reads its proved registers before it clobbers any.
            uses |= call_targets[i].uses
        value = uses | (out & ~kills)
        relied_out[i] = out
        if value != relied_in[i]:
            relied_in[i] = value
            for p in predecessors[i]:
                if p not in queued:
                    queued.add(p)
                    work.append(p)
    return folds, relied_in, relied_out


def fold_lines(fold, *, shorten=False):
    """Render a folded write, with the canonical encoding used for identity."""
    from .sr_engine_values import materialize_constant

    def constant(register, value, width):
        if shorten:
            return materialize_constant(width, value, register)
        lines = [f'movz {register}, #{value & 0xFFFF}']
        for shift in range(16, width, 16):
            part = (value >> shift) & 0xFFFF
            if part:
                lines.append(f'movk {register}, #{part}, lsl #{shift}')
        return lines
    if fold.kind == 'core':
        return tuple(constant(GUEST_INDEX_TO_HOST_W[fold.register], fold.value, 32))
    kind, width, general = ('s', 32, 'w') if fold.kind == 's' else ('d', 64, 'x')
    vector, lane = divmod(fold.register, 4 if kind == 's' else 2)
    insert = f'mov v{vector}.{kind}[{lane}], v16.{kind}[0]'
    if shorten:
        # One SIMD word without a GPR transfer: MOVI zero, or FMOV's 8-bit
        # float immediate.
        from .sr_templates_fp import _fmov_literal
        if fold.value == 0:
            return ('movi d16, #0', insert)
        if (literal := _fmov_literal(fold.value, width)) is not None:
            return (f'fmov {kind}16, #{literal}', insert)
    return (*constant(f'{general}11', fold.value, width), f'fmov {kind}16, {general}11', insert)

"""Code-size rewrites of one lowered PC body (docs/SR_SIZE_WASTE_OPTIMIZERS.md).

Each rewrite is a pure function of the body lines and the PC's guest
address, so B2 applies the same functions to the regenerated control lines.
The emitter records one rule per rewrite that changed the body; B2 reapplies
exactly the recorded rules and nothing else.

- ``ldar-alignment-checks`` turns a word-alignment check followed by a plain
  word, single-precision or S-lane access at the checked address into
  LDAR/STLR, whose own alignment fault (SIGBUS at the access) replaces the
  check before FEAT_LSE2. It is a size rule for cold region copies only.
- ``paired-word-transfers`` merges two adjacent same-base word (or
  doubleword) transfers at consecutive offsets into one LDP/STP.
- ``mapped-alignment-traps`` drops the guest-PC word after an inline
  alignment BRK whose word names this PC; the trap handler takes the guest
  PC from the host map instead (``SR_MAPPED_ALIGNMENT_BRK``).
- ``shared-return-tails`` (emitter-level, not a body rule) points return PCs
  with the same return code at one tail per function.
- ``cross-pc-pairs`` (emitter-level) merges a region member's trailing word
  or single-precision transfer with the next member's leading one into one
  LDP/STP when only fallthrough reaches the second PC.
- ``scratch-temporaries`` folds a dead scratch temporary into its single
  consumer: constant select arms, loads copied to their destination, MOVZ+MVN,
  add/sub immediate chains, register-offset addresses, and FP scratch moves
  between a GPR and a vector lane.
"""
from __future__ import annotations

import re

from .sr_a64 import (ALL_HOST_REGISTERS, INVERSE, Imm, Lane, ListLane, Mem, Name, PairRules, Reg, Shift,
                     has_immediate, instruction_code as _code, instruction_facts, is_core,
                     is_dead_scratch, is_dead_vector, is_gpr, is_wide, local_labels,
                     make, parse, register_bits, rename_labels, same_width)
from .sr_memory_alignment import (SR_MAPPED_ALIGNMENT_BRK, SR_MEMORY_ALIGNMENT_BRK, is_code_word,
                                  word_alignment_check)
from .sr_vfp_layout import OPTION as VFP_LAYOUT_OPTION, RULE as VFP_LAYOUT_RULE

LDAR_RULE = 'ldar-alignment-check'
PAIRED_WORD_RULE = 'paired-word-transfer'
MAPPED_TRAP_RULE = 'mapped-alignment-trap'
TRUSTED_RETURN_RULE = 'trusted-return'
IMAGE_CALL_RULE = 'image-call'
SCRATCH_TEMPORARY_RULE = 'scratch-temporary'
SHARED_RETURN_RULE = 'shared-return-tail'
CROSS_PC_PAIR_RULE = 'cross-pc-pair'
IMAGE_WORDS_CONTRACT = 'image-words-aapcs-calls-v1'
# Application order; B2 reapplies recorded rules in the same order.
BODY_RULES = (LDAR_RULE, PAIRED_WORD_RULE, MAPPED_TRAP_RULE, SCRATCH_TEMPORARY_RULE)
RULE_OPTIONS = {LDAR_RULE: 'ldar-alignment-checks', PAIRED_WORD_RULE: 'paired-word-transfers',
                MAPPED_TRAP_RULE: 'mapped-alignment-traps', TRUSTED_RETURN_RULE: 'trusted-returns',
                IMAGE_CALL_RULE: 'image-words', SCRATCH_TEMPORARY_RULE: 'scratch-temporaries',
                SHARED_RETURN_RULE: 'shared-return-tails', VFP_LAYOUT_RULE: VFP_LAYOUT_OPTION,
                CROSS_PC_PAIR_RULE: 'cross-pc-pairs'}
SIZE_RULES = frozenset(RULE_OPTIONS)

_BRK = f'brk #{SR_MEMORY_ALIGNMENT_BRK}'
_MAPPED_BRK = f'brk #{SR_MAPPED_ALIGNMENT_BRK}'
_X12 = Mem(Reg('x', 12), None, None, False, '[x12]')


def _instruction(line):
    """Whether ``line`` emits host bytes (not a label or comment)."""
    code = _code(line)
    return bool(code) and not code.endswith(':')


def _references(insts, label):
    """Uses of ``label`` other than its definition."""
    return sum(1 for inst in insts if inst.label != label and label in local_labels(inst.text))


def _single_access(insts, at, transfer):
    """(lines consumed, replacement) for a 4-byte FP access at ``insts[at]``, or None.

    The word moves through ``transfer``, the check register. A store may
    first extract its lane into the stored S register, or into lane zero of
    that vector; the extract stays.
    """
    if at >= len(insts):
        return None
    first = insts[at]
    if first.op in {'ld1', 'st1'}:
        lane, memory = first.args if len(first.args) == 2 else (None, None)
        if type(lane) is not ListLane or lane.kind != 's' or lane.index > 3 or memory != _X12:
            return None
        lane = Lane(lane.number, 's', lane.index)
        if first.op == 'ld1':
            return 1, (make('ldar', transfer, '[x12]'), make('mov', lane, transfer))
        return 1, (make('mov', transfer, lane), make('stlr', transfer, '[x12]'))
    extracted = None
    if first.op == 'mov' and len(first.args) == 2:
        target, lane = first.args
        if (type(lane) is Lane and lane.kind == 's' and lane.valid
                and (type(target) is Reg and target.kind == 's'
                     or type(target) is Lane and target.kind == 's' and target.index == 0)):
            extracted = target.number
    access = insts[at + 1] if extracted is not None and at + 1 < len(insts) else first
    if access.op not in {'ldr', 'str'} or len(access.args) != 2:
        return None
    data, memory = access.args
    if (type(data) is not Reg or data.kind != 's' or type(memory) is not Mem or not memory.plain
            or memory.base != _X12.base
            or extracted is not None and (access.op != 'str' or data.number != extracted)):
        return None
    if access.op == 'ldr':
        return 1, (make('ldar', transfer, '[x12]'), make('fmov', data, transfer))
    prefix = () if extracted is None else (first,)
    return len(prefix) + 1, (*prefix, make('fmov', transfer, data), make('stlr', transfer, '[x12]'))


def _check_register_dead(insts, start, number):
    """No path from ``insts[start]`` reads x``number`` (16 or 17) before writing it.

    Templates keep no x16/x17 value across guest PCs (re-entry recipes treat
    both as runtime scratch), so the fall-through end, RET and a direct
    branch to a guest PC leave it dead. Calls and other non-local branches
    leave through AAPCS IP0/IP1: helpers take their input in x16, and x17 is
    veneer scratch. Unknown instructions read everything.
    """
    rest = insts[start:]
    labels = {inst.label: i for i, inst in enumerate(rest) if inst.kind == 'label'}
    earlier = {inst.label for inst in insts[:start] if inst.kind == 'label'}
    live_in = [False] * (len(rest) + 1)
    for _ in range(len(rest) + 1):
        changed = False
        for i in reversed(range(len(rest))):
            inst = rest[i]
            op = inst.op
            if inst.kind in {'empty', 'label', 'directive'}:
                live = live_in[i + 1]
            elif op == 'ret':
                live = False
            elif op in {'bl', 'blr', 'br'}:
                live = number == 16 or number in inst.registers
            else:
                uses, definitions, _ = instruction_facts(inst.text, ordered=True)
                if number in uses:
                    live = True
                elif op in {'b', 'cbz', 'cbnz', 'tbz', 'tbnz'} or op.startswith('b.'):
                    target = inst.code.rsplit(' ', 1)[-1]
                    if target in labels:
                        taken = live_in[labels[target]]
                    elif target in earlier:
                        taken = True
                    else:
                        taken = number == 16 and not target.startswith('.Lg_')
                    live = taken or (op != 'b' and live_in[i + 1])
                elif op == 'brk':
                    live = False
                else:
                    live = live_in[i + 1] and number not in definitions
            if live != live_in[i]:
                live_in[i], changed = live, True
        if not changed:
            break
    return not live_in[0]


def _checked_register(insts, at):
    """The register of an alignment check only its own branch passes, or None."""
    check = word_alignment_check(insts, at) if at + 5 < len(insts) else None
    return check[0] if check is not None and _references(insts, check[1]) == 1 else None


def ldar_alignment_checks(lines):
    """A word-alignment check of x12 followed by a 4-byte access of [x12] -> LDAR/STLR.

    ``and xT, x12, #3; cbz xT, L; brk; .word; L:`` (xT is x17, or x16 in
    promoted region members) then ``ldr/str wN, [x12]`` becomes
    ``ldar/stlr wN, [x12]``. Single-precision and S-lane accesses move the
    word through wT: ``ldar wT; fmov sN, wT`` / ``ldar wT; mov vN.s[k], wT``
    and ``fmov wT, sN; stlr wT`` / ``mov wT, vN.s[k]; stlr wT``, so wT must
    be dead afterwards. The label must have no other use, so no path reaches
    the access without passing the check. The access address is the checked
    address exactly; D accesses keep their check (LDAR X needs 8 bytes).
    """
    lines = list(lines)
    insts = [parse(line) for line in lines]
    output, at, changed = [], 0, False
    while at < len(lines):
        register = _checked_register(insts, at)
        if register is not None:
            transfer, access = Reg('w', register), insts[at + 5]
            if (access.op in {'ldr', 'str'} and len(access.args) == 2 and is_core(access.args[0])
                    and access.args[0].kind == 'w' and access.args[1] == _X12
                    and (access.args[0] == transfer and access.op == 'ldr'
                         or _check_register_dead(insts, at + 6, register))):
                output.append(make('ldar' if access.op == 'ldr' else 'stlr', *access.args).text)
                at += 6
                changed = True
                continue
            found = _single_access(insts, at + 5, transfer)
            if found is not None and _check_register_dead(insts, at + 5 + found[0], register):
                output.extend(inst.text for inst in found[1])
                at += 5 + found[0]
                changed = True
                continue
        output.append(lines[at])
        at += 1
    return tuple(output), changed


def paired_word_transfers(lines):
    """Merge adjacent ``op rA, [xB, #k]; op rC, [xB, #k+size]`` into LDP/STP.

    Loads keep their sequential meaning: distinct destinations, and the first
    destination is not the base. Frame (x29) and SP transfers stay.
    """
    lines = list(lines)
    output, at, changed = [], 0, False
    while at < len(lines):
        first = _transfer(lines[at], 'wx')
        second = _transfer(lines[at + 1], 'wx') if first and at + 1 < len(lines) else None
        paired = _pair(first, second) if second else None
        if paired is not None:
            output.append(paired)
            at += 2
            changed = True
            continue
        output.append(lines[at])
        at += 1
    return tuple(output), changed


def _transfer(line, kinds):
    """(op, data register, base, offset) of an immediate-offset LDR/STR, or None.

    ``kinds`` names the data register kinds. Frame (x29), link and SP bases
    do not qualify.
    """
    inst = parse(line)
    if inst.op not in {'ldr', 'str'} or len(inst.args) != 2:
        return None
    data, memory = inst.args
    if (type(data) is not Reg or data.kind not in kinds or type(memory) is not Mem
            or memory.writeback or memory.extend is not None
            or not is_wide(memory.base) or memory.base.number > 28
            or not (memory.offset is None or type(memory.offset) is Imm)):
        return None
    return inst.op, data, memory.base, memory.offset.value if memory.offset else 0


def _pair(first, second):
    """The LDP/STP of two _transfer results that run back to back, or None.

    The pair touches the same bytes with the same base value. Each element
    stays single-copy atomic; a load pair needs distinct destinations, and
    the first must not be the base the second address reads.
    """
    (op, data, base, low), (other_op, other, other_base, high) = first, second
    if op != other_op or base != other_base or data.kind != other.kind:
        return None
    size = 8 if data.kind == 'x' else 4
    if high != low + size or low % size or not -64 * size <= low <= 63 * size:
        return None
    if op == 'ldr' and (data.zero or other.zero or data == other
                        or data.gpr and data.number == base.number):
        return None
    address = f'[{base.text}, #{low}]' if low else f'[{base.text}]'
    return make('ldp' if op == 'ldr' else 'stp', data, other, address).text


def _cross_pair_members(records, pcs, index, entries):
    """Whether hot member ``index + 1`` is reached only by falling out of ``index``."""
    regions = []
    for record in records[index:index + 2]:
        region = record.get('engine_region') or {}
        if (not region or record.get('transfer') != 'template' or 'engine_reentry' in record
                or 'observation_offset' in region):
            return False
        regions.append(region)
    (rva, size), (following, _size) = pcs[index], pcs[index + 1]
    return (rva + size == following and following not in entries
            and regions[0].get('entry_rva') == regions[1].get('entry_rva')
            and bool({'cold_symbol', 'cold_offset'} & set(regions[1])))


_CONTROL_OPS = frozenset('b bl blr br ret eret cbz cbnz tbz tbnz brk svc hvc smc udf hlt msr mrs'
                         .split())


def _barrier(code):
    """Memory, control, trap and system-register instructions."""
    op = code.partition(' ')[0]
    return bool(op) and not code.endswith(':') and (
        op in _CONTROL_OPS or op.startswith(('b.', 'ld', 'st', 'prfm')))


def _movable_window(lines, referenced, fixed):
    """Whether a transfer may move across ``lines``.

    The window holds no memory access, control transfer, trap, system
    register access, directive or referenced label, and neither reads nor
    writes a register in ``fixed`` (instruction_facts numbering).
    """
    for line in lines:
        code = _code(line)
        if not code:
            continue
        if code.endswith(':'):
            if code[:-1] in referenced:
                return False
            continue
        if code.startswith('.') or _barrier(code):
            return False
        uses, definitions, _ = instruction_facts(code, ordered=True)
        if uses >= ALL_HOST_REGISTERS or fixed & (uses | definitions):
            return False
    return True


def pair_cross_pc_transfers(bodies, records, pcs, *, entries, outside):
    """(bodies, first indexes): one LDP/STP for transfers that straddle two members.

    ``bodies`` are a function's final hot PC bodies in text order with their
    map ``records``; ``pcs`` holds (rva, size) pairs. The second PC is a
    region member with a cold copy and no dispatch entry, and neither its
    ``.Lg_`` label nor the first PC's ``.Lge_`` label is named by the hot text
    or ``outside``, so only the first PC runs into it. The first PC's last
    transfer and the second PC's first transfer use one base at consecutive
    offsets. The pair takes the first transfer's place, so a fault on the
    first word reports the first PC with the crossed lines not yet run, as
    the source faults. (A store pair at the second store's place reported
    the second PC.) The lines the second transfer crosses touch no memory,
    no control flow, and neither the base nor its data register. The second
    PC keeps another instruction: every mapped PC owns a non-empty host
    range. Patches disable the whole region, so they never see the merged
    pair. Only a fault on the second word alone, a pair at 4 mod 8 next to
    an unmapped page, still reports the first PC where the source reports
    the second.
    """
    final = [list(body) for body in bodies]
    referenced = referenced_labels((*(line for body in final for line in body), *outside))
    pairs = []
    for index in range(len(final) - 1):
        if not _cross_pair_members(records, pcs, index, entries):
            continue
        (rva, _size), (following, _size) = pcs[index], pcs[index + 1]
        if {f'.Lge_{rva:08x}', f'.Lg_{following:08x}'} & referenced:
            continue
        first, second = final[index], final[index + 1]
        # The nearest memory or control instruction on each side.
        at = next((i for i in reversed(range(len(first))) if _barrier(_code(first[i]))), None)
        to = next((i for i, line in enumerate(second) if _barrier(_code(line))), None)
        if at is None or to is None:
            continue
        earlier, later = _transfer(first[at], 'wxs'), _transfer(second[to], 'wxs')
        paired = _pair(earlier, later) if earlier and later else None
        if paired is None:
            continue
        # The moved transfer's data register and the base must keep their values.
        fixed = {earlier[2].number} | parse(later[1].text).registers
        if not _movable_window((*first[at + 1:], *second[:to]), referenced, fixed):
            continue
        if not any(_instruction(line) for i, line in enumerate(second) if i != to):
            continue
        first[at] = paired
        del second[to]
        pairs.append(index)
    return final, pairs


_GUEST_START = re.compile(r'\.Lg_[0-9a-f]{8}:')


def cross_pc_store_pairs_may_change(text, counters):
    """Whether moving store pairs to the first store (56c2d95) can change an emission.

    ``text`` and ``counters`` are a function emitted before that change. It
    changes only functions that merged a cross-PC pair, or whose hot text
    still has two consecutive member bodies (``.Lg_`` .. ``.Lge_``) where the
    first's last memory or control instruction and the second's first one
    are stores ``_pair`` merges. Every other condition of
    ``pair_cross_pc_transfers`` only refuses more, so this is a superset.
    """
    if counters.get('cross_pc_pairs', 0):
        return True
    bodies, body = [], None
    for line in text.splitlines():
        code = _code(line)
        if _GUEST_START.fullmatch(code):
            body = []
            bodies.append(body)
        elif code.startswith('.Lge_'):
            body = None
        elif body is not None and _barrier(code):
            body.append(code)
    for first, second in zip(bodies, bodies[1:]):
        if not first or not second:
            continue
        earlier, later = _transfer(first[-1], 'wxs'), _transfer(second[0], 'wxs')
        if earlier and later and earlier[0] == 'str' and _pair(earlier, later) is not None:
            return True
    return False


def mapped_alignment_traps(lines, guest_pc):
    """Drop the guest-PC word of alignment BRKs that name this PC."""
    word = f'.word 0x{guest_pc:08x}'
    output, at, changed = [], 0, False
    lines = list(lines)
    while at < len(lines):
        if _code(lines[at]) == _BRK and at + 1 < len(lines) and _code(lines[at + 1]) == word:
            output.append(_MAPPED_BRK)
            at += 2
            changed = True
            continue
        output.append(lines[at])
        at += 1
    return tuple(output), changed


def _constant(inst):
    """(register, value) of MOVZ/MOVN/MOV #imm or ORR zr, #imm; None otherwise."""
    register = inst.args[0]
    if not is_gpr(register):
        return None
    ones = (1 << register_bits(register)) - 1
    if inst.op == 'orr':
        if not has_immediate(inst, 2) or not is_core(inst.args[1]) or not inst.args[1].zero:
            return None
        return register, inst.args[2].value & ones
    if type(inst.args[1]) is not Imm:
        return None
    value = inst.args[1].value
    if len(inst.args) == 3 and (inst.op == 'mov' or inst.args[2] != Shift('lsl', 16, 'lsl #16')):
        return None
    if inst.op != 'mov':
        if not 0 <= value <= 0xffff:
            return None
        value <<= 16 if len(inst.args) == 3 else 0
        if inst.op == 'movn':
            value = ~value
    return register, value & ones


def _addsub_encodable(value):
    return 0 <= value <= 0xfff or (value & 0xfff == 0 and value >> 12 <= 0xfff)


# Dead-temporary folds. Each receives the producer, its consumer and the
# registers live after both, and returns (replacement, kind) or None.
_FOLDS = PairRules()


@_FOLDS.rule('movz movn mov orr', {2, 3}, 'csel', {4})
def _fold_constant_select(first, second, live):
    if (constant := _constant(first)) is None:
        return None
    temporary, value = constant
    destination, true, false, condition = second.args
    if (not is_gpr(destination) or not is_core(true, false) or condition.text not in INVERSE
            or not same_width(temporary, true, false, destination)
            or (true == temporary) == (false == temporary) or not is_dead_scratch(temporary, live)):
        return None
    zero = Reg(destination.kind, 31)
    # csel d, K, o, c == c ? K : o; csinc/csinv give zr+1 / ~zr on the false arm.
    other, when = (false, INVERSE[condition.text]) if true == temporary else (true, condition.text)
    if value == 0:
        arms = (zero, false) if true == temporary else (true, zero)
        return (make('csel', destination, *arms, condition),), 'constant-select'
    if value in {1, (1 << register_bits(destination)) - 1}:
        return (make('csinc' if value == 1 else 'csinv', destination, other, zero, when),), 'constant-select'
    return None


@_FOLDS.rule('ldr ldrb ldrh ldrsb ldrsh ldrsw', {2}, 'mov', {2})
def _fold_load_destination(first, second, live):
    # A faulting load writes nothing in either form.
    (data, memory), (destination, source) = first.args, second.args
    if (not is_gpr(data, destination, source) or type(memory) is not Mem or memory.writeback
            or source != data or destination == source or not same_width(destination, data)
            or not is_dead_scratch(data, live)):
        return None
    return (make(first.op, destination, memory),), 'load-destination'


@_FOLDS.rule('movz movn mov orr', {2, 3}, 'mvn', {2})
def _fold_inverted_constant(first, second, live):
    if (constant := _constant(first)) is None:
        return None
    temporary, value = constant
    destination, source = second.args
    if (not is_gpr(destination) or source != temporary or not same_width(destination, temporary)
            or not is_dead_scratch(temporary, live)):
        return None
    for shift in (0, 16):
        if value & ~(0xffff << shift) == 0:
            suffix = (f'lsl #{shift}',) if shift else ()
            return (make('movn', destination, f'#{value >> shift}', *suffix),), 'inverted-constant'
    return None


_CORE_KIND = {'s': 'w', 'd': 'x'}


@_FOLDS.rule('fmov', {2}, 'mov', {2})
def _fold_lane_from_register(first, second, live):
    (scratch, source), (lane, moved) = first.args, second.args
    if (type(scratch) is not Reg or scratch.kind not in 'sd' or not is_core(source)
            or source.kind != _CORE_KIND[scratch.kind]
            or type(lane) is not Lane or lane.kind != scratch.kind or not lane.valid
            or moved != Lane(scratch.number, scratch.kind, 0) or lane.number == scratch.number
            or not is_dead_vector(scratch.number, live)):
        return None
    return (make('mov', lane, source),), 'lane-from-register'


@_FOLDS.rule('mov', {2}, 'fmov', {2})
def _fold_lane_to_register(first, second, live):
    # The consumer reads lane zero only; a lane-zero insert writes exactly that.
    (scratch, lane), (destination, moved) = first.args, second.args
    if (type(lane) is not Lane or lane.kind not in 'sd' or not lane.valid or not is_gpr(destination)
            or type(scratch) not in {Reg, Lane}
            or destination.kind != _CORE_KIND[lane.kind]
            or scratch not in (Reg(lane.kind, scratch.number), Lane(scratch.number, lane.kind, 0))
            or moved != Reg(lane.kind, scratch.number) or not is_dead_vector(scratch.number, live)):
        return None
    return (make('mov', destination, lane),), 'lane-to-register'


_ACCESSES = 'ldr str ldrb strb ldrh strh ldrsb ldrsh ldrsw'


def _stores(inst, register):
    data = inst.args[0]
    return inst.op.startswith('str') and is_gpr(data) and data.number == register.number


def _is_extend(shift):
    return type(shift) is Shift and shift.op in {'uxtw', 'sxtw'} and shift.amount is None


@_FOLDS.rule('mov add sub', {2, 3}, _ACCESSES, {2})
def _fold_copied_index(first, second, live):
    temporary, source = first.args[:2]
    memory = second.args[1]
    if (not is_gpr(temporary, source) or not (len(first.args) == 2 if first.op == 'mov'
                                              else has_immediate(first, 2, 0))
            or type(memory) is not Mem or memory.writeback or not is_wide(memory.base)
            or memory.offset != temporary or not (memory.extend is None or _is_extend(memory.extend))
            or not same_width(source, temporary) or memory.base.number == temporary.number
            or _stores(second, temporary) or not is_dead_scratch(temporary, live)):
        return None
    extend = f', {memory.extend.op}' if memory.extend else ''
    return (make(second.op, second.args[0], f'[{memory.base.text}, {source.text}{extend}]'),), 'copied-index'


def _signed_amount(inst):
    """The signed addend of ``add/sub r, r, #imm{, lsl #12}``, or None."""
    if (not is_gpr(*inst.args[:2]) or type(inst.args[2]) is not Imm
            or len(inst.args) == 4 and inst.args[3] != Shift('lsl', 12, 'lsl #12')):
        return None
    amount = inst.args[2].value << (12 if len(inst.args) == 4 else 0)
    return amount if inst.op == 'add' else -amount


@_FOLDS.rule('add sub', {3, 4}, 'add sub', {3, 4})
def _fold_immediate_chain(first, second, live):
    inner, outer = _signed_amount(first), _signed_amount(second)
    if inner is None or outer is None:
        return None
    (temporary, source), (destination, middle) = first.args[:2], second.args[:2]
    if (middle != temporary or not same_width(temporary, source, destination)
            or not is_dead_scratch(temporary, live)):
        return None
    mask = (1 << register_bits(temporary)) - 1
    total = (inner + outer) & mask
    if total == 0:
        return (make('mov', destination, source),), 'immediate-chain'
    for op, amount in (('add', total), ('sub', (-total) & mask)):
        if _addsub_encodable(amount):
            return (make(op, destination, source, f'#{amount}'),), 'immediate-chain'
    return None


@_FOLDS.rule('add', {3, 4}, _ACCESSES, {2})
def _fold_register_address(first, second, live):
    temporary, base, index, *extend = first.args
    data, memory = second.args
    if (not is_wide(temporary, base) or not is_gpr(index) or type(data) is not Reg or data.kind == 'sp'
            or extend and not _is_extend(extend[0]) or bool(extend) != (index.kind == 'w')
            or type(memory) is not Mem or memory != Mem(temporary, None, None, False, f'[{temporary.text}]')
            or _stores(second, temporary) or not is_dead_scratch(temporary, live)):
        return None
    suffix = f', {extend[0].op}' if extend else ''
    return (make(second.op, data, f'[{base.text}, {index.text}{suffix}]'),), 'register-address'


def _temporary_fold(first, second, live):
    """(replacement, kind) for one dead-temporary fold, or None."""
    for fold in _FOLDS.select(first, second):
        folded = fold(first, second, live)
        if folded is not None:
            return folded
    return None


def scratch_temporaries(lines, *, independent=True):
    """Fold dead scratch temporaries into their single consumer (one PC body).

    ``independent`` bodies keep no scratch value at their exits (PC-local
    templates). Region members may carry scratch into the next PC, so every
    scratch register stays live at their exits.
    """
    from .sr_instruction_optimizer import instruction_liveness
    live_out = frozenset() if independent else ALL_HOST_REGISTERS
    output, changed = tuple(lines), False
    while True:
        live, facts = instruction_liveness(output, live_out=live_out, ordered=True)
        # Vectors partially written at or after each line.
        # Liveness counts a write of some lanes only as a whole definition.
        insts = [parse(line) for line in output]
        partial = [frozenset()] * (len(output) + 1)
        for index in reversed(range(len(output))):
            target = insts[index].args[0] if insts[index].args else None
            partial[index] = partial[index + 1] | (
                {32 + target.number} if type(target) in {Lane, ListLane} else frozenset())
        rewritten, at, swept = [], 0, False
        while at < len(output):
            if at + 1 < len(output):
                # The consumer's own result never keeps the old temporary alive.
                after = (live[at + 1] - facts[at + 1][1]) | partial[at + 2]
                folded = _temporary_fold(insts[at], insts[at + 1], after)
                if folded is not None:
                    rewritten.extend(inst.text for inst in folded[0])
                    at += 2
                    swept = True
                    continue
            rewritten.append(output[at])
            at += 1
        if not swept:
            return output, changed
        output, changed = tuple(rewritten), True


def apply_body_rules(lines, guest_pc, rules, *, independent=True, cold=False):
    """Apply the named body rewrites in their fixed order; (lines, applied rules).

    LDAR/STLR rewrites apply to ``cold`` region copies only: acquire/release
    ordering and the GPR<->FP transfer cost more than the check they replace
    on every measured core, and cold copies run only after a failed guard or
    a patch.
    """
    applied = []
    for rule in BODY_RULES:
        if rule not in rules or rule == LDAR_RULE and not cold:
            continue
        if rule == LDAR_RULE:
            lines, changed = ldar_alignment_checks(lines)
        elif rule == PAIRED_WORD_RULE:
            lines, changed = paired_word_transfers(lines)
        elif rule == MAPPED_TRAP_RULE:
            lines, changed = mapped_alignment_traps(lines, guest_pc)
        else:
            lines, changed = scratch_temporaries(lines, independent=independent)
        if changed:
            applied.append(rule)
    return tuple(lines), tuple(applied)


def enabled_body_rules(options):
    return frozenset(rule for rule in BODY_RULES if RULE_OPTIONS[rule] in options)


def ends_without_fallthrough(lines):
    """True when control cannot run past the last line of this body."""
    insts = [inst for inst in map(parse, lines) if inst.kind != 'empty']
    if not insts:
        return False
    last = insts[-1]
    if is_code_word(last):
        return len(insts) > 1 and insts[-2].op == 'brk'
    return (last.op in {'b', 'br', 'brk'} and len(last.args) == 1
            or last.op == 'ret' and not last.args)


def referenced_labels(lines):
    """Every ``.L`` label named as an operand anywhere in ``lines``."""
    return {label for line in lines if parse(line).kind not in {'empty', 'label', 'directive'}
            for label in local_labels(line)}


_MISMATCH = '.Lsr_ret_mismatch_'
_MISMATCH_SLOT = '.Lsr_ret_mismatch_@'
_RETURN_TAIL = re.compile(r'sr_ret_tail_([0-9a-f]{8})')


def return_tail_label(rva):
    # A local ELF symbol: B2 reads the tail's object offset from the symbol table.
    return f'sr_ret_tail_{rva:08x}'


def _return_core(lines, rva, guest):
    """(skip condition or None, core with its mismatch label abstracted), or None.

    The core is a complete return: no labels, data words or traps, it ends
    in RET, and its only label use is this PC's own mismatch trap. A
    conditional return is exactly ``b.X skip; core; skip:``.
    """
    lines = tuple(lines)
    skip = f'.Lsr_cond_skip_{guest:08x}'
    condition = None
    first = parse(lines[0]) if lines else None
    if first is not None and first.op.startswith('b.') and first.args == (Name(skip),):
        if _code(lines[-1]) != skip + ':':
            return None
        condition, lines = first.op[2:], lines[1:-1]
    insts = [inst for inst in map(parse, lines) if inst.kind != 'empty']
    own = f'{_MISMATCH}{rva:08x}'
    if (not insts or insts[-1].code != 'ret'
            or any(inst.kind in {'label', 'directive'} or inst.op == 'brk' for inst in insts)
            or not referenced_labels(lines) <= {own}):
        return None
    return condition, tuple(rename_labels(line, {own: _MISMATCH_SLOT}) for line in lines)


def share_return_tails(bodies):
    """Point return PCs with identical return code at one tail.

    ``bodies`` maps an index to ``(lines, rva, guest)`` of a final return
    body. Returns ``(replaced bodies by index, tail lines, mismatch traps
    no longer referenced)``. Each member keeps a one-instruction body of its
    own, so patching a return replaces only its branch. The tail's
    SR_RET_MISMATCH trap names the group's first return PC.
    """
    groups = {}
    for index in sorted(bodies):
        lines, rva, guest = bodies[index]
        found = _return_core(lines, rva, guest)
        if found is not None:
            groups.setdefault(found[1], []).append((index, rva, found[0]))
    replaced, tails, unused = {}, [], []
    for core, members in groups.items():
        if len(members) < 2:
            continue
        first = members[0][1]
        label = return_tail_label(first)
        tails += [f'{label}:', *(line.replace(_MISMATCH_SLOT, f'{_MISMATCH}{first:08x}')
                                 for line in core)]
        for index, rva, condition in members:
            replaced[index] = ((f'b {label}',) if condition is None
                               else (f'b.{INVERSE[condition]} {label}',))
            if rva != first and any(_MISMATCH_SLOT in line for line in core):
                unused.append(rva)
    return replaced, tuple(tails), tuple(unused)


def expand_shared_return(lines, rva, guest, source_lines):
    """The complete return body a shared-tail branch stands for, or None.

    ``source_lines`` is the whole function text; the tail runs from its
    label through the first RET. The tail's mismatch label becomes this PC's.
    """
    code = [line for line in map(_code, lines) if line]
    if len(code) != 1:
        return None
    branch = parse(code[0])
    condition = branch.op[2:] or None
    tail_label = _RETURN_TAIL.fullmatch(branch.args[-1].text) if branch.args else None
    if tail_label is None or len(branch.args) != 1 or branch.op != 'b' and condition not in INVERSE:
        return None
    label = tail_label[0] + ':'
    starts = [i for i, line in enumerate(source_lines) if _code(line) == label]
    if len(starts) != 1:
        return None
    tail = []
    for line in source_lines[starts[0] + 1:]:
        tail.append(line)
        if _code(line) == 'ret':
            break
    else:
        return None
    own = tuple(rename_labels(line, {_MISMATCH + tail_label[1]: f'{_MISMATCH}{rva:08x}'}) for line in tail)
    if condition is None:
        body = own
    else:
        skip = f'.Lsr_cond_skip_{guest:08x}'
        body = (f'b.{INVERSE[condition]} {skip}', *own, skip + ':')
    # The expansion must itself be a shareable return of this PC.
    return body if _return_core(body, rva, guest) is not None else None


def shared_return_tail_sizes(records, source_lines):
    """Byte size of every tail that a recorded shared return branches to."""
    sizes = {}
    for record in records:
        if SHARED_RETURN_RULE not in record.get('engine_lowering', {}).get('rules', ()):
            continue
        for line in source_lines:
            for arg in parse(line).args:
                if _RETURN_TAIL.fullmatch(arg.text):
                    sizes.setdefault(arg.text, None)
    for name in sizes:
        label = name + ':'
        starts = [i for i, line in enumerate(source_lines) if _code(line) == label]
        if len(starts) != 1:
            continue
        count = 0
        for line in source_lines[starts[0] + 1:]:
            code = _code(line)
            if not code:
                continue
            if code.endswith(':') or code.startswith('.'):
                break
            count += 1
            if code == 'ret':
                sizes[name] = 4 * count
                break
    return {name: size for name, size in sizes.items() if size is not None}

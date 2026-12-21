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

from .sr_memory_alignment import SR_MAPPED_ALIGNMENT_BRK, SR_MEMORY_ALIGNMENT_BRK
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
_WORD = re.compile(r'\.word 0x([0-9a-f]{8})')
_LABEL = re.compile(r'(\.L[A-Za-z0-9_.$]+):')
_PLAIN = re.compile(r'(ldr|str) (w(?:[0-9]|[12][0-9]|30)|wzr), \[x12\]')
_TRANSFER = re.compile(
    r'(ldr|str) ([wx](?:[0-9]|[12][0-9]|30)|[wx]zr), \[(x(?:[0-9]|1[0-9]|2[0-8]))(?:, #(-?[0-9]+))?\]')


def _code(line):
    return line.partition('//')[0].strip()


def _instruction(line):
    """Whether ``line`` emits host bytes (not a label or comment)."""
    code = _code(line)
    return bool(code) and not code.endswith(':')


def _references(lines, label):
    """Uses of ``label`` other than its definition."""
    pattern = re.compile(rf'(?<![\w.$]){re.escape(label)}(?![\w.$])')
    return sum(1 for line in lines if _code(line) != label + ':' and pattern.search(_code(line)))


_CHECK = re.compile(r'and (x1[67]), x12, #3')
_SINGLE = r's(?:[0-9]|[12][0-9]|3[01])'
_VECTOR = r'v(?:[0-9]|[12][0-9]|3[01])'
_SINGLE_ACCESS = re.compile(rf'(ldr|str) s((?:[0-9]|[12][0-9]|3[01])), \[x12(?:, #0)?\]')
# ``mov sN, vM.s[k]`` or the lane-zero insert ``mov vN.s[0], vM.s[k]``.
_SINGLE_EXTRACT = re.compile(
    rf'mov (?:s|v)((?:[0-9]|[12][0-9]|3[01]))(?:\.s\[0\])?, ({_VECTOR})\.s\[([0-3])\]')
_LANE_ACCESS = re.compile(rf'(ld1|st1) \{{({_VECTOR})\.s\}}\[([0-3])\], \[x12\]')


def _single_access(code, at, transfer):
    """(lines consumed, replacement) for a 4-byte FP access at ``code[at]``, or None.

    The word moves through ``transfer``, the check register. A store may
    first extract its lane into the stored S register; the extract stays.
    """
    if (access := _LANE_ACCESS.fullmatch(code[at])) is not None:
        lane = f'{access[2]}.s[{access[3]}]'
        if access[1] == 'ld1':
            return 1, (f'ldar {transfer}, [x12]', f'mov {lane}, {transfer}')
        return 1, (f'mov {transfer}, {lane}', f'stlr {transfer}, [x12]')
    extract = _SINGLE_EXTRACT.fullmatch(code[at])
    first = at + (extract is not None)
    access = _SINGLE_ACCESS.fullmatch(code[first]) if first < len(code) else None
    if access is None or extract is not None and (access[1] != 'str' or access[2] != extract[1]):
        return None
    if access[1] == 'ldr':
        return 1, (f'ldar {transfer}, [x12]', f'fmov s{access[2]}, {transfer}')
    return first - at + 1, (*code[at:first], f'fmov {transfer}, s{access[2]}',
                            f'stlr {transfer}, [x12]')


def _check_register_dead(code, start, number):
    """No path from ``code[start]`` reads x``number`` (16 or 17) before writing it.

    Templates keep no x16/x17 value across guest PCs (re-entry recipes treat
    both as runtime scratch), so the fall-through end, RET and a direct
    branch to a guest PC leave it dead. Calls and other non-local branches
    leave through AAPCS IP0/IP1: helpers take their input in x16, and x17 is
    veneer scratch. Unknown instructions read everything.
    """
    from .sr_instruction_optimizer import instruction_facts
    rest = code[start:]
    labels = {line[:-1]: i for i, line in enumerate(rest) if line.endswith(':')}
    earlier = {line[:-1] for line in code[:start] if line.endswith(':')}
    live_in = [False] * (len(rest) + 1)
    for _ in range(len(rest) + 1):
        changed = False
        for i in reversed(range(len(rest))):
            line = rest[i]
            op, _, operands = line.partition(' ')
            if not line or line.endswith(':') or line.startswith('.'):
                live = live_in[i + 1]
            elif op == 'ret':
                live = False
            elif op in {'bl', 'blr', 'br'}:
                live = number == 16 or f'x{number}' in operands
            else:
                uses, definitions, _ = instruction_facts(line, ordered=True)
                if number in uses:
                    live = True
                elif op in {'b', 'cbz', 'cbnz', 'tbz', 'tbnz'} or op.startswith('b.'):
                    target = operands.rsplit(' ', 1)[-1]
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
    code = [_code(line) for line in lines]
    output, at, changed = [], 0, False
    while at < len(lines):
        window = code[at:at + 6]
        check = _CHECK.fullmatch(window[0]) if window else None
        if (check is not None and len(window) == 6
                and window[1] == f'cbz {check[1]}, {window[4][:-1]}' and window[2] == _BRK
                and _WORD.fullmatch(window[3]) and window[4].endswith(':')
                and _references(code, window[4][:-1]) == 1):
            number = int(check[1][1:])
            if ((access := _PLAIN.fullmatch(window[5])) is not None
                    and (access[2] == f'w{number}' and access[1] == 'ldr'
                         or _check_register_dead(code, at + 6, number))):
                output.append(f"{'ldar' if access[1] == 'ldr' else 'stlr'} {access[2]}, [x12]")
                at += 6
                changed = True
                continue
            found = _single_access(code, at + 5, f'w{number}')
            if found is not None and _check_register_dead(code, at + 5 + found[0], number):
                output.extend(found[1])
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
        first = _TRANSFER.fullmatch(_code(lines[at]))
        second = _TRANSFER.fullmatch(_code(lines[at + 1])) if at + 1 < len(lines) else None
        if first is not None and second is not None and _pairable(first, second):
            offset = int(first[4] or 0)
            address = f'[{first[3]}, #{offset}]' if offset else f'[{first[3]}]'
            output.append(f"{'ldp' if first[1] == 'ldr' else 'stp'} {first[2]}, {second[2]}, {address}")
            at += 2
            changed = True
            continue
        output.append(lines[at])
        at += 1
    return tuple(output), changed


def _pairable(first, second):
    if first[1] != second[1] or first[3] != second[3] or first[2][0] != second[2][0]:
        return False
    size = 4 if first[2][0] == 'w' else 8
    low, high = int(first[4] or 0), int(second[4] or 0)
    if high != low + size or low % size or not -64 * size <= low <= 63 * size:
        return False
    if first[1] == 'ldr':
        base = int(first[3][1:])
        numbers = [None if name[1:] == 'zr' else int(name[1:]) for name in (first[2], second[2])]
        if None in numbers or numbers[0] == numbers[1] or numbers[0] == base:
            return False
    return True


_PAIR_TRANSFER = re.compile(
    r'(ldr|str) ([wx](?:[0-9]|[12][0-9]|30)|[wx]zr|s(?:[0-9]|[12][0-9]|3[01])), '
    r'\[(x(?:[0-9]|1[0-9]|2[0-8]))(?:, #(-?[0-9]+))?\]')


def _cross_pair(first, second):
    """The LDP/STP of two transfers that run back to back, or None.

    ``first`` and ``second`` are _PAIR_TRANSFER matches. The pair touches
    the same bytes with the same base value. Each element stays single-copy
    atomic; a load pair needs distinct destinations, and the first must not
    be the base the second address reads.
    """
    if first[1] != second[1] or first[3] != second[3] or first[2][0] != second[2][0]:
        return None
    size = 8 if first[2][0] == 'x' else 4
    low, high = int(first[4] or 0), int(second[4] or 0)
    if high != low + size or low % size or not -64 * size <= low <= 63 * size:
        return None
    if first[1] == 'ldr':
        if 'zr' in first[2] or 'zr' in second[2] or first[2] == second[2]:
            return None
        if first[2][0] != 's' and int(first[2][1:]) == int(first[3][1:]):
            return None
    address = f'[{first[3]}, #{low}]' if low else f'[{first[3]}]'
    return f"{'ldp' if first[1] == 'ldr' else 'stp'} {first[2]}, {second[2]}, {address}"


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


def _register_number(name):
    """Host register number in instruction_facts numbering, or None for zr."""
    if name.endswith('zr'):
        return None
    return int(name[1:]) + (32 if name[0] == 's' else 0)


def _movable_window(lines, referenced, fixed):
    """Whether a transfer may move across ``lines``.

    The window holds no memory access, control transfer, trap, system
    register access, directive or referenced label, and neither reads nor
    writes a register in ``fixed`` (instruction_facts numbering).
    """
    from .sr_instruction_optimizer import ALL_HOST_REGISTERS, instruction_facts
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
        if set(uses) >= set(ALL_HOST_REGISTERS) or fixed & (set(uses) | set(definitions)):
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
        earlier = _PAIR_TRANSFER.fullmatch(_code(first[at]))
        later = _PAIR_TRANSFER.fullmatch(_code(second[to]))
        paired = None if earlier is None or later is None else _cross_pair(earlier, later)
        if paired is None:
            continue
        # The moved transfer's data register and the base must keep their values.
        moved = _register_number(later[2])
        fixed = {int(earlier[3][1:])} | ({moved} if moved is not None else set())
        if not _movable_window((*first[at + 1:], *second[:to]), referenced, fixed):
            continue
        if not any(_instruction(line) for i, line in enumerate(second) if i != to):
            continue
        first[at] = paired
        del second[to]
        pairs.append(index)
    return final, pairs


_GUEST_START = re.compile(r'\.Lg_([0-9a-f]{8}):')


def cross_pc_store_pairs_may_change(text, counters):
    """Whether moving store pairs to the first store (56c2d95) can change an emission.

    ``text`` and ``counters`` are a function emitted before that change. It
    changes only functions that merged a cross-PC pair, or whose hot text
    still has two consecutive member bodies (``.Lg_`` .. ``.Lge_``) where the
    first's last memory or control instruction and the second's first one
    are stores ``_cross_pair`` merges. Every other condition of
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
        earlier = _PAIR_TRANSFER.fullmatch(first[-1])
        later = _PAIR_TRANSFER.fullmatch(second[0])
        if (earlier is not None and later is not None and earlier[1] == 'str'
                and _cross_pair(earlier, later) is not None):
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


_GPR = r'[wx](?:[0-9]|[12][0-9]|30)'
_CONDITION = r'eq|ne|cs|cc|hs|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le'
_INVERSE = dict(zip(('eq', 'ne', 'cs', 'cc', 'hs', 'lo', 'mi', 'pl',
                     'vs', 'vc', 'hi', 'ls', 'ge', 'lt', 'gt', 'le'),
                    ('ne', 'eq', 'cc', 'cs', 'lo', 'hs', 'pl', 'mi',
                     'vc', 'vs', 'ls', 'hi', 'lt', 'ge', 'le', 'gt')))
_IMMEDIATE = r'#(-?0x[0-9a-f]+|-?[0-9]+)'
_CONSTANT = re.compile(rf'(movz|movn|mov) ({_GPR}), {_IMMEDIATE}(?:, lsl #(16))?'
                       rf'|(orr) ({_GPR}), [wx]zr, {_IMMEDIATE}')
_SELECT = re.compile(rf'csel ({_GPR}), ({_GPR}|[wx]zr), ({_GPR}|[wx]zr), ({_CONDITION})')
_LOAD = re.compile(rf'(ldr|ldrb|ldrh|ldrsb|ldrsh|ldrsw) ({_GPR}), (\[[^]!]*\])')
_COPY = re.compile(rf'mov ({_GPR}), ({_GPR})')
_INVERT = re.compile(rf'mvn ({_GPR}), ({_GPR})')
_ADD_IMMEDIATE = re.compile(rf'(add|sub) ({_GPR}), ({_GPR}), {_IMMEDIATE}(?:, lsl #(12))?')
_REGISTER_ADDRESS = re.compile(
    rf'add (x(?:[0-9]|[12][0-9]|30)), (x(?:[0-9]|[12][0-9]|30)), ({_GPR})(?:, (uxtw|sxtw))?')
_BASE_ACCESS = re.compile(
    r'(ldr|str|ldrb|strb|ldrh|strh|ldrsb|ldrsh|ldrsw) '
    r'([wx](?:[0-9]|[12][0-9]|30)|[wx]zr|[bhsdq](?:[0-9]|[12][0-9]|3[01])), \[(x\d+)\]')
_COPY_INDEX = re.compile(rf'(?:mov ({_GPR}), ({_GPR})|(?:add|sub) ({_GPR}), ({_GPR}), #0)')
_INDEXED_ACCESS = re.compile(
    r'(ldr|str|ldrb|strb|ldrh|strh|ldrsb|ldrsh|ldrsw) ([^,]+), '
    rf'\[(x(?:[0-9]|[12][0-9]|30)), ({_GPR})(, (?:uxtw|sxtw))?\]')
_SCRATCH = frozenset({4, 5, 6, 7, 8, 11, 12, 13, 14})
_FP_SCRATCH = r'(?:1[6-9]|2[0-9]|3[01])'
_FROM_GPR = re.compile(rf'fmov ([sd])({_FP_SCRATCH}), ({_GPR}|[wx]zr)')
_TO_GPR = re.compile(rf'fmov ({_GPR}), ([sd])({_FP_SCRATCH})')
_INSERT_LANE = re.compile(rf'mov ({_VECTOR})\.([sd])\[([0-3])\], v({_FP_SCRATCH})\.([sd])\[0\]')
_EXTRACT_LANE = re.compile(
    rf'mov (?:([sd])({_FP_SCRATCH})|v({_FP_SCRATCH})\.([sd])\[0\]), ({_VECTOR})\.([sd])\[([0-3])\]')
# A write of some lanes only, which liveness counts as a whole definition.
_PARTIAL_VECTOR = re.compile(r'[a-z0-9]+ \{?v(\d+)\.[0-9]*[bhsd]\}?\[')


def _number(register):
    return int(register[1:])


def _dead_after(register, live):
    return _number(register) in _SCRATCH and _number(register) not in live


def _constant(text):
    """(register, value) of MOVZ/MOVN/MOV #imm or ORR zr, #imm; None otherwise."""
    match = _CONSTANT.fullmatch(text)
    if match is None:
        return None
    if match[5]:
        bits = 32 if match[6][0] == 'w' else 64
        return match[6], int(match[7], 0) & ((1 << bits) - 1)
    value = _constant_value(match)
    return None if value is None else (match[2], value)


def _constant_value(match):
    bits = 32 if match[2][0] == 'w' else 64
    value = int(match[3], 0)
    if match[1] in {'movz', 'movn'}:
        if not 0 <= value <= 0xffff:
            return None
        value <<= int(match[4] or 0)
        if match[1] == 'movn':
            value = ~value
    elif match[4]:
        return None
    return value & ((1 << bits) - 1)


def _addsub_encodable(value):
    return 0 <= value <= 0xfff or (value & 0xfff == 0 and value >> 12 <= 0xfff)


def _temporary_fold(first, second, live):
    """(replacement, kind) for one dead-temporary fold, or None."""
    if (constant := _constant(first)) and (select := _SELECT.fullmatch(second)):
        temporary, value = constant
        destination, true, false, condition = select.groups()
        width = destination[0]
        if (not temporary[0] == true[0] == false[0] == width
                or (true == temporary) == (false == temporary) or not _dead_after(temporary, live)):
            return None
        ones = (1 << (32 if width == 'w' else 64)) - 1
        zero = width + 'zr'
        # csel d, K, o, c == c ? K : o; csinc/csinv give zr+1 / ~zr on the false arm.
        other, when = (false, _INVERSE[condition]) if true == temporary else (true, condition)
        if value == 0:
            arms = (zero, false) if true == temporary else (true, zero)
            return (f'csel {destination}, {arms[0]}, {arms[1]}, {condition}',), 'constant-select'
        if value in {1, ones}:
            op = 'csinc' if value == 1 else 'csinv'
            return (f'{op} {destination}, {other}, {zero}, {when}',), 'constant-select'
        return None
    if (load := _LOAD.fullmatch(first)) and (copy := _COPY.fullmatch(second)):
        # A faulting load writes nothing in either form.
        if (copy[2] == load[2] and copy[1] != copy[2] and copy[1][0] == load[2][0]
                and _dead_after(load[2], live)):
            return (f'{load[1]} {copy[1]}, {load[3]}',), 'load-destination'
        return None
    if (constant := _constant(first)) and (invert := _INVERT.fullmatch(second)):
        temporary, value = constant
        if invert[2] != temporary or invert[1][0] != temporary[0] or not _dead_after(temporary, live):
            return None
        for shift in (0, 16):
            if value & ~(0xffff << shift) == 0:
                suffix = f', lsl #{shift}' if shift else ''
                return (f'movn {invert[1]}, #{value >> shift}{suffix}',), 'inverted-constant'
        return None
    if (move := _FROM_GPR.fullmatch(first)) and (insert := _INSERT_LANE.fullmatch(second)):
        kind, scratch, source = move.groups()
        if (insert[4] != scratch or not kind == insert[2] == insert[5]
                or source[0] != ('w' if kind == 's' else 'x') or insert[1] == f'v{scratch}'
                or kind == 'd' and int(insert[3]) > 1 or 32 + int(scratch) in live):
            return None
        return (f'mov {insert[1]}.{kind}[{insert[3]}], {source}',), 'lane-from-register'
    if (extract := _EXTRACT_LANE.fullmatch(first)) and (move := _TO_GPR.fullmatch(second)):
        # The consumer reads lane zero only; a lane-zero insert writes exactly that.
        kind, scratch = extract[1] or extract[4], extract[2] or extract[3]
        if (move[2] != kind or move[3] != scratch or extract[6] != kind
                or move[1][0] != ('w' if kind == 's' else 'x')
                or kind == 'd' and int(extract[7]) > 1 or 32 + int(scratch) in live):
            return None
        return (f'mov {move[1]}, {extract[5]}.{kind}[{extract[7]}]',), 'lane-to-register'
    if (copy := _COPY_INDEX.fullmatch(first)) and (access := _INDEXED_ACCESS.fullmatch(second)):
        temporary, source = (copy[1], copy[2]) if copy[1] else (copy[3], copy[4])
        data = access[2]
        if (access[4] != temporary or source[0] != temporary[0] or access[3][1:] == temporary[1:]
                or (access[1].startswith('str') and data[0] in 'wx' and data[1:] == temporary[1:])
                or not _dead_after(temporary, live)):
            return None
        return (f'{access[1]} {data}, [{access[3]}, {source}{access[5] or ""}]',), 'copied-index'

    if (inner := _ADD_IMMEDIATE.fullmatch(first)) and (outer := _ADD_IMMEDIATE.fullmatch(second)):
        if (outer[3] != inner[2] or not inner[2][0] == inner[3][0] == outer[2][0]
                or not _dead_after(inner[2], live)):
            return None
        bits = 32 if inner[2][0] == 'w' else 64
        mask = (1 << bits) - 1

        def signed(match):
            amount = int(match[4], 0) << int(match[5] or 0)
            return amount if match[1] == 'add' else -amount
        total = (signed(inner) + signed(outer)) & mask
        if total == 0:
            return (f'mov {outer[2]}, {inner[3]}',), 'immediate-chain'
        for op, amount in (('add', total), ('sub', (-total) & mask)):
            if _addsub_encodable(amount):
                return (f'{op} {outer[2]}, {inner[3]}, #{amount}',), 'immediate-chain'
        return None
    if (address := _REGISTER_ADDRESS.fullmatch(first)) and (access := _BASE_ACCESS.fullmatch(second)):
        temporary, base, index, extend = address.groups()
        if (access[3] != temporary or (extend is None) != (index[0] == 'x')
                or (access[1].startswith('str') and _number(access[2]) == _number(temporary)
                    and access[2][0] in 'wx')
                or not _dead_after(temporary, live)):
            return None
        suffix = f', {extend}' if extend else ''
        return (f'{access[1]} {access[2]}, [{base}, {index}{suffix}]',), 'register-address'
    return None


def scratch_temporaries(lines, *, independent=True):
    """Fold dead scratch temporaries into their single consumer (one PC body).

    ``independent`` bodies keep no scratch value at their exits (PC-local
    templates). Region members may carry scratch into the next PC, so every
    scratch register stays live at their exits.
    """
    from .sr_instruction_optimizer import ALL_HOST_REGISTERS, instruction_liveness
    live_out = frozenset() if independent else ALL_HOST_REGISTERS
    output, changed = tuple(lines), False
    while True:
        live, facts = instruction_liveness(output, live_out=live_out, ordered=True)
        # Vectors partially written at or after each line.
        partial = [frozenset()] * (len(output) + 1)
        for index in reversed(range(len(output))):
            match = _PARTIAL_VECTOR.match(_code(output[index]))
            partial[index] = partial[index + 1] | ({32 + int(match[1])} if match else set())
        rewritten, at, swept = [], 0, False
        while at < len(output):
            if at + 1 < len(output):
                # The consumer's own result never keeps the old temporary alive.
                after = (live[at + 1] - facts[at + 1][1]) | partial[at + 2]
                folded = _temporary_fold(_code(output[at]), _code(output[at + 1]), after)
                if folded is not None:
                    rewritten.extend(folded[0])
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


_TERMINAL = re.compile(r'(b [^\s,]+|br x\d+|ret|brk #\d+)')


def ends_without_fallthrough(lines):
    """True when control cannot run past the last line of this body."""
    code = [line for line in map(_code, lines) if line]
    if not code:
        return False
    last = code[-1]
    if _WORD.fullmatch(last):
        return len(code) > 1 and code[-2].startswith('brk #')
    return _TERMINAL.fullmatch(last) is not None


def referenced_labels(lines):
    """Every ``.L`` label named as an operand anywhere in ``lines``."""
    found = set()
    for line in lines:
        code = _code(line)
        if not code or code.endswith(':') or code.startswith('.'):
            continue
        found.update(re.findall(r'(?<![\w.$])(\.L[A-Za-z0-9_.$]+)', code))
    return found


_MISMATCH = '.Lsr_ret_mismatch_'
_MISMATCH_SLOT = '.Lsr_ret_mismatch_@'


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
    first = re.fullmatch(rf'b\.({_CONDITION}) {re.escape(skip)}', _code(lines[0])) if lines else None
    if first is not None:
        if _code(lines[-1]) != skip + ':':
            return None
        condition, lines = first[1], lines[1:-1]
    code = [_code(line) for line in lines]
    instructions = [line for line in code if line]
    own = f'{_MISMATCH}{rva:08x}'
    if (not instructions or instructions[-1] != 'ret'
            or any(line.endswith(':') or line.startswith('.') or line.startswith('brk ')
                   for line in instructions)
            or not referenced_labels(lines) <= {own}):
        return None
    core = tuple(re.sub(rf'(?<![\w.$]){re.escape(own)}(?![\w.$])', _MISMATCH_SLOT, line)
                 for line in lines)
    return condition, core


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
                               else (f'b.{_INVERSE[condition]} {label}',))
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
    branch = re.fullmatch(rf'(?:b|b\.({_CONDITION})) (sr_ret_tail_([0-9a-f]{{8}}))', code[0])
    if branch is None:
        return None
    label = branch[2] + ':'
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
    first = int(branch[3], 16)
    own = tuple(re.sub(rf'(?<![\w.$]){re.escape(f"{_MISMATCH}{first:08x}")}(?![\w.$])',
                       f'{_MISMATCH}{rva:08x}', line) for line in tail)
    if branch[1] is None:
        body = own
    else:
        skip = f'.Lsr_cond_skip_{guest:08x}'
        body = (f'b.{_INVERSE[branch[1]]} {skip}', *own, skip + ':')
    # The expansion must itself be a shareable return of this PC.
    return body if _return_core(body, rva, guest) is not None else None


def shared_return_tail_sizes(records, source_lines):
    """Byte size of every tail that a recorded shared return branches to."""
    sizes = {}
    for record in records:
        if SHARED_RETURN_RULE not in record.get('engine_lowering', {}).get('rules', ()):
            continue
        for line in source_lines:
            match = re.search(r'(?<![\w.$])(sr_ret_tail_[0-9a-f]{8})(?![\w.$])', _code(line))
            if match and not _code(line).endswith(':'):
                sizes.setdefault(match[1], None)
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

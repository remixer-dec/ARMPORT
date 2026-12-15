"""Code-size rewrites of one lowered PC body (docs/SR_SIZE_WASTE_OPTIMIZERS.md).

Each rewrite is a pure function of the body lines and the PC's guest
address, so B2 applies the same functions to the regenerated control lines.
The emitter records one rule per rewrite that changed the body; B2 reapplies
exactly the recorded rules and nothing else.

- ``ldar-alignment-checks`` turns a word-alignment check followed by a plain
  word access at the checked address into LDAR/STLR, whose own alignment
  fault (SIGBUS at the access) replaces the check before FEAT_LSE2.
- ``paired-word-transfers`` merges two adjacent same-base word (or
  doubleword) transfers at consecutive offsets into one LDP/STP.
- ``mapped-alignment-traps`` drops the guest-PC word after an inline
  alignment BRK whose word names this PC; the trap handler takes the guest
  PC from the host map instead (``SR_MAPPED_ALIGNMENT_BRK``).
"""
from __future__ import annotations

import re

from .sr_memory_alignment import SR_MAPPED_ALIGNMENT_BRK, SR_MEMORY_ALIGNMENT_BRK

LDAR_RULE = 'ldar-alignment-check'
PAIRED_WORD_RULE = 'paired-word-transfer'
MAPPED_TRAP_RULE = 'mapped-alignment-trap'
TRUSTED_RETURN_RULE = 'trusted-return'
IMAGE_CALL_RULE = 'image-call'
IMAGE_WORDS_CONTRACT = 'image-words-aapcs-calls-v1'
# Application order; B2 reapplies recorded rules in the same order.
BODY_RULES = (LDAR_RULE, PAIRED_WORD_RULE, MAPPED_TRAP_RULE)
RULE_OPTIONS = {LDAR_RULE: 'ldar-alignment-checks', PAIRED_WORD_RULE: 'paired-word-transfers',
                MAPPED_TRAP_RULE: 'mapped-alignment-traps', TRUSTED_RETURN_RULE: 'trusted-returns',
                IMAGE_CALL_RULE: 'image-words'}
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


def _references(lines, label):
    """Uses of ``label`` other than its definition."""
    pattern = re.compile(rf'(?<![\w.$]){re.escape(label)}(?![\w.$])')
    return sum(1 for line in lines if _code(line) != label + ':' and pattern.search(_code(line)))


def ldar_alignment_checks(lines):
    """``and x17, x12, #3; cbz x17, L; brk; .word; L: ldr/str wN, [x12]`` -> LDAR/STLR.

    The label must have no other use, so no path reaches the access without
    passing the check. The access address is the checked address exactly.
    """
    lines = list(lines)
    code = [_code(line) for line in lines]
    output, at, changed = [], 0, False
    while at < len(lines):
        window = code[at:at + 6]
        if (len(window) == 6 and window[0] == 'and x17, x12, #3'
                and window[1].startswith('cbz x17, ') and window[2] == _BRK
                and _WORD.fullmatch(window[3]) and window[4] == window[1][9:] + ':'
                and (access := _PLAIN.fullmatch(window[5])) is not None
                and _references(code, window[1][9:]) == 1):
            output.append(f"{'ldar' if access[1] == 'ldr' else 'stlr'} {access[2]}, [x12]")
            at += 6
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


def apply_body_rules(lines, guest_pc, rules):
    """Apply the named body rewrites in their fixed order; (lines, applied rules)."""
    applied = []
    for rule in BODY_RULES:
        if rule not in rules:
            continue
        if rule == LDAR_RULE:
            lines, changed = ldar_alignment_checks(lines)
        elif rule == PAIRED_WORD_RULE:
            lines, changed = paired_word_transfers(lines)
        else:
            lines, changed = mapped_alignment_traps(lines, guest_pc)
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

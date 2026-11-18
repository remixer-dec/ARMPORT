"""Opt-in source-fact rewrites of single PC bodies (OPTIMIZATION_REPORT T2-T6).

Every rewrite keeps one complete body per guest PC and the exact guest values
that PC writes. Facts come from the source library: the FP-status reader proof
(T2), AAPCS NZCV liveness (T3) and immutable image words (T6). Records carry
the facts the mod patch layer needs to reject byte patches that would break
them (``nzcv_live``, ``folded_words``).
"""
from __future__ import annotations

from .errors import InputError
from .sr_fp_status_asm import fp_status_lines
from .sr_host_ir import numbered_registers, parse_line

VERSION = 'guest-opt-v1'
# One vocabulary for producers, B2 and the code map.
FP_UNOBSERVED_RULE = 'unobserved-status'
FLAG_RULE = 'guest-flag-liveness'
CONSTANT_RULE = 'image-constant'
BASE_RULE = 'cached-guest-base'
STACK_RULE = 'aapcs-stack-alignment'
RULES = frozenset({FLAG_RULE, CONSTANT_RULE, BASE_RULE, STACK_RULE})
FP_STATUS_CONTRACT = 'cumulative-status-unobserved-v1'
OPTIMIZATIONS = frozenset({'fp-status-unobserved', 'flag-liveness', 'image-constants',
                           'guest-base-registers', 'stack-alignment'})
# AAPCS: SP is word-aligned at all times, not only at public interfaces.
STACK_ALIGNMENT_CONTRACT = 'aapcs-sp-word-aligned-v1'

_STATUS = fp_status_lines()


def fp_status_product(summaries):
    """Check the T2 contract over every translated library of one product.

    FPSCR is per thread, not per library. An unobserved-status library leaves
    sticky bits only in host FPSR, while FPSCR readers and the runtime
    boundaries (sr_enter_guest, hook trampolines, setjmp, signal frames) use
    the context image. So the contract holds only when no translated library
    in the process can observe the image: every one must be PROVED.

    ``summaries`` maps library name to its emit summary. Returns None when no
    library uses the contract, else the per-library decisions.
    """
    proofs = {name: summary.get('fp_status_liveness') or {}
              for name, summary in sorted(summaries.items())}
    if not any(proof.get('contract') == FP_STATUS_CONTRACT for proof in proofs.values()):
        return None
    unproved = [f"{name}: {proof.get('decision', 'no reader proof')}"
                + (f" {proof['reasons']}" if proof.get('reasons') else '')
                for name, proof in proofs.items() if proof.get('decision') != 'PROVED']
    if unproved:
        raise InputError('SR_GUEST_OPT_FP_PRODUCT: unobserved FP status needs every library '
                         'PROVED; ' + '; '.join(unproved))
    return {'contract': FP_STATUS_CONTRACT, 'scope': 'product',
            'libraries': {name: proof['decision'] for name, proof in proofs.items()}}


def strip_fp_status(lines):
    """Remove every cumulative-status fold; other FPSR uses stay.

    Templates only read FPSR to publish sticky bits into the context image.
    Under the unobserved contract nothing reads that image, so the fold is
    dead. Rounding, exception traps and FPSCR.NZCV are untouched. A fold whose
    scratch results (x11-x13) are read afterwards is kept.
    """
    lines = tuple(lines)
    output, index, changed = [], 0, False
    width = len(_STATUS)
    while index < len(lines):
        if lines[index:index+width] == _STATUS and not _scratch_read(lines[index+width:]):
            index += width
            changed = True
            continue
        output.append(lines[index])
        index += 1
    return tuple(output), changed


def _scratch_read(rest):
    """True when x11, x12 or x13 is read before being redefined."""
    pending = {11, 12, 13}
    ops = tuple(map(parse_line, rest))
    labels = {op.label for op in ops if op.kind == 'label'}
    for op in ops:
        if op.kind in {'empty', 'label'}:
            continue
        mnemonic = op.op
        names = [number for operand in op.operands
                 for kind, number in numbered_registers(operand)
                 if kind in 'wx' and number in {11, 12, 13}]
        if mnemonic in {'b', 'bl', 'blr', 'br', 'ret'} or mnemonic.startswith(('b.', 'cb', 'tb')):
            if set(names) & pending:
                return True
            # Scratch values never cross a source PC. Only a branch to a
            # private label later in this body could still read them.
            target = op.operands[-1].strip() if op.operands else ''
            if target.startswith('.L') and target in labels:
                return bool(pending)
            if mnemonic in {'b', 'br', 'ret'}:
                return False
            if mnemonic.startswith(('bl', 'blr')):
                return False
            continue
        if not names:
            continue
        first = op.operands[0].strip()
        writes = (int(first[1:]) if first[:1] in {'w', 'x'} and first[1:].isdigit()
                  and not mnemonic.startswith(('st', 'cmp', 'cmn', 'tst', 'msr'))
                  else None)
        reads = set(names) - ({writes} if writes and names.count(writes) == 1 else set())
        if reads & pending:
            return True
        pending.discard(writes)
        if not pending:
            return False
    return False


def drop_dead_flag_save(lines):
    """Remove one NZCV save/restore pair when no flag is live or used.

    Only valid for an unconditional instruction that neither reads nor
    writes guest flags, with nothing live after it.
    """
    lines = list(lines)
    code = [line.partition('//')[0].strip() for line in lines]
    saves = [i for i, line in enumerate(code) if line == 'mrs x14, nzcv']
    restores = [i for i, line in enumerate(code) if line == 'msr nzcv, x14']
    if len(saves) != 1 or len(restores) != 1 or saves[0] > restores[0]:
        return tuple(lines), False
    if any(kind in 'wx' and number == 14
           for i, line in enumerate(code) if i not in (saves[0], restores[0])
           for kind, number in numbered_registers(line)):
        return tuple(lines), False
    return tuple(line for i, line in enumerate(lines) if i not in (saves[0], restores[0])), True


def flag_rewrite_candidate(instruction):
    """Instructions whose templates merge preserved C/V into host flags."""
    from .sr_guest_flags import _LOGICAL, _MULTIPLY, _SHIFTS
    return (instruction is not None and instruction.control is None
            and (instruction.setflags or instruction.mnemonic in {'tst', 'teq'})
            and (instruction.mnemonic in _LOGICAL | _SHIFTS | _MULTIPLY
                 or instruction.mnemonic == 'rrx'))


_MULTIPLE = frozenset({'ldm', 'ldmia', 'ldmib', 'ldmda', 'ldmdb', 'ldmfd',
                       'stm', 'stmia', 'stmib', 'stmda', 'stmdb',
                       'vldm', 'vldmia', 'vldmdb', 'vstm', 'vstmia', 'vstmdb',
                       'fldm', 'fldmiax', 'fldmdbx', 'fldmx', 'fstm', 'fstmiax', 'fstmdbx'})


def stack_word_aligned(instruction):
    """True when every address this instruction forms is SP plus a multiple of 4.

    T7 (opt-in): under AAPCS SP is always word-aligned, so the word-alignment
    check of such an access never fires. Register-indexed or non-SP bases stay
    checked, as do stricter (8-byte and larger) requirements.
    """
    from .sr_decode import Mem, Reg
    if instruction is None:
        return False
    name = instruction.mnemonic
    if name in {'push', 'pop', 'vpush', 'vpop'}:
        return True
    operands = instruction.operands
    if name in _MULTIPLE:
        return bool(operands) and isinstance(operands[0], Reg) and operands[0].n == 13
    memory = [operand for operand in operands if isinstance(operand, Mem)]
    if len(memory) != 1:
        return False
    item = memory[0]
    return (item.base == 13 and item.reg is None and item.align is None
            and (item.imm or 0) % 4 == 0)


def drop_stack_alignment(lines, guard):
    """Remove the exact word-alignment guard sequence; (lines, changed)."""
    output, at, changed = [], 0, False
    while at < len(lines):
        if tuple(lines[at:at + len(guard)]) == guard:
            at += len(guard)
            changed = True
        else:
            output.append(lines[at])
            at += 1
    return output, changed

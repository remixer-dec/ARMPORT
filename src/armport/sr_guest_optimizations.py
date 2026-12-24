"""Opt-in source-fact rewrites of single PC bodies (OPTIMIZATION_REPORT T2-T6).

Every rewrite keeps one complete body per guest PC and the exact guest values
that PC writes. Facts come from the source library: the FP-status reader proof
(T2), AAPCS NZCV liveness (T3) and immutable image words (T6). Records carry
the facts the mod patch layer needs to reject byte patches that would break
them (``nzcv_live``, ``fact_regs``, ``folded_words``). Unconditional VFP
compares forward their flags to an adjacent VMRS APSR_nzcv in host NZCV, and
drop the FPSCR.NZCV store when AAPCS FPSCR liveness proves it dead.
"""
from __future__ import annotations

from dataclasses import dataclass

from .errors import InputError
from .sr_fp_status_asm import fp_status_lines
from .sr_contract import GUEST_TO_HOST_W, get_sr_contract
from .sr_host_ir import numbered_registers, parse_line

VERSION = 'guest-opt-v1'
# One vocabulary for producers, B2 and the code map.
FP_UNOBSERVED_RULE = 'unobserved-status'
FLAG_RULE = 'guest-flag-liveness'
CONSTANT_RULE = 'image-constant'
BASE_RULE = 'cached-guest-base'
STACK_RULE = 'aapcs-stack-alignment'
COMPARE_FORWARD_RULE = 'fpscr-compare-forwarding'
FPSCR_FLAG_RULE = 'fpscr-flag-liveness'
DEAD_WRITE_RULE = 'dead-guest-write'
DEAD_WRITE_WINDOW = 'dead-write-window'
RULES = frozenset({FLAG_RULE, CONSTANT_RULE, BASE_RULE, STACK_RULE, COMPARE_FORWARD_RULE,
                   FPSCR_FLAG_RULE, DEAD_WRITE_RULE, DEAD_WRITE_WINDOW})
FP_STATUS_CONTRACT = 'cumulative-status-unobserved-v1'


@dataclass(frozen=True)
class OptionProperties:
    """What enabling one option costs, beyond executing correct programs exactly.

    ``mods``: ``safe`` (every patch keeps working), ``limits`` (the patch
    layer refuses some patches and names the reason; nothing is lost
    silently) or ``breaking`` (a mod edit or a safety check is lost
    silently). ``arch``: ``armv8.0`` (exact on every ARMv8.0 CPU) or
    ``pre-lse2`` (exact only on CPUs without FEAT_LSE2, i.e. before ARMv8.4).
    ``hold`` keeps an otherwise default option off and says why.
    """
    goal: str
    mods: str = 'safe'
    arch: str = 'armv8.0'
    disclaimer: str | None = None
    hold: str | None = None
    requires: frozenset = frozenset()

    @property
    def default(self):
        return self.mods != 'breaking' and self.arch == 'armv8.0' and self.hold is None


OPTION_PROPERTIES = {
    'fp-status-unobserved': OptionProperties('size+speed'),
    'flag-liveness': OptionProperties(
        'size+speed', mods='limits',
        disclaimer='Patches that rely on dead guest NZCV are refused (nzcv_live).'),
    'image-constants': OptionProperties('size+speed'),
    'guest-base-registers': OptionProperties('speed'),
    'stack-alignment': OptionProperties('size+speed'),
    'fpscr-flag-liveness': OptionProperties(
        'size+speed', mods='limits',
        disclaimer='Patches that enter a forwarded VFP compare or read a dropped '
                   'FPSCR.NZCV are refused (fact_regs).'),
    'register-liveness': OptionProperties(
        'speed', mods='limits',
        disclaimer='Patches that rely on AAPCS-dead caller-saved registers are refused.'),
    'dead-guest-writes': OptionProperties(
        'size', mods='limits',
        disclaimer='Patches inside a dead-write window are refused (rewrite-definer).',
        hold='patches cannot yet extend back to the dropped write'),
    'reentrant-regions': OptionProperties('size'),
    'pair-block-transfers': OptionProperties('speed'),
    # Size options (docs/SR_SIZE_WASTE_OPTIMIZERS.md).
    'unreachable-fall-off-traps': OptionProperties('size'),
    'paired-word-transfers': OptionProperties('size+speed'),
    'mapped-alignment-traps': OptionProperties('size'),
    'scratch-temporaries': OptionProperties('size+speed'),
    'shared-return-tails': OptionProperties('size'),
    'cross-pc-pairs': OptionProperties('size+speed'),
    'trusted-returns': OptionProperties(
        'size+speed', mods='breaking',
        disclaimer='Return PCs no longer compare the guest return address with the '
                   'host frame: a patched or corrupted return address continues at the '
                   'host caller instead of stopping with SR_RET_MISMATCH.'),
    'ldar-alignment-checks': OptionProperties(
        'size', arch='pre-lse2',
        disclaimer='Word-alignment checks become LDAR/STLR. On CPUs with FEAT_LSE2 '
                   '(ARMv8.4+) a misaligned access inside a 16-byte block no longer '
                   'stops with a guest alignment fault; it reads or writes the '
                   'unaligned word. Qualification hosts with FEAT_LSE2 cannot observe '
                   'the fault path.'),
    'image-words': OptionProperties(
        'size+speed', mods='breaking',
        disclaimer='Literal-pool words and RELRO GOT slots fold into code, and AAPCS '
                   'callee-saved registers are assumed to survive calls. Data patches '
                   'over folded words are refused, and a callee that breaks AAPCS '
                   'leaves later folded values stale.'),
    'vfp-scalar-lanes': OptionProperties(
        'size+speed', mods='limits',
        disclaimer='Guest s9-s11 and s13-s15 live in lane 0 of v8-v13 and guest d16-d31 '
                   'have no storage (sr_vfp_layout). Patch islands follow the layout and '
                   'refuse VLDR/VSTR of d16-d31. Libraries that pass FP values in VFP '
                   'registers stay packed.',
        hold='size effect on hot region code is unmeasured; DMTest opts in first'),
    'writable-got-words': OptionProperties(
        'size+speed', mods='breaking', requires=frozenset({'image-words'}),
        disclaimer='R_ARM_RELATIVE slots of a .got outside PT_GNU_RELRO also fold: '
                   'the program or a mod must never rewrite its own GOT.'),
    'noreturn-local-calls': OptionProperties(
        'size+speed', mods='breaking',
        disclaimer='A call into a fragment of the same function whose every path ends '
                   'in a call followed by data (Mono\'s exception throw blocks) '
                   'becomes a branch with the guest return address set, without a '
                   'return frame. A patch that makes such a fragment return continues '
                   'at an undefined host address.'),
}
OPTIMIZATIONS = frozenset(OPTION_PROPERTIES)
DEFAULT_OPTIMIZATIONS = frozenset(name for name, item in OPTION_PROPERTIES.items() if item.default)


def option_disclaimers(names):
    """Disclaimers of every enabled option that is not exact and mod-safe."""
    return {name: {'mods': OPTION_PROPERTIES[name].mods, 'arch': OPTION_PROPERTIES[name].arch,
                   'disclaimer': OPTION_PROPERTIES[name].disclaimer}
            for name in sorted(names) if OPTION_PROPERTIES[name].disclaimer}
# SRCF relied bits (sr_mod_patch.cpp): the patch planner neither rewrites a
# PC whose body defines a host-state cache nor enters one that relies on it.
HOST_STATE_DEFINER = 0x8000
HOST_STATE_RELIED_IN = 0x8000 << 16
# VMRS APSR_nzcv, FPSCR body, and the compare publications of FPSCR.NZCV it
# reloads: the template form and the range-optimized form.
FPSCR_OBSERVER = ('ldr w11, [x15, #0]', 'msr nzcv, x11')
_FPSCR_PUBLICATIONS = (
    ('mrs x11, nzcv', 'ldr w12, [x15, #0]', 'movz w13, #0', 'movk w13, #0xf000, lsl #16',
     'bic w12, w12, w13', 'orr w12, w12, w11', 'str w12, [x15, #0]'),
    ('mrs x11, nzcv', 'ldr w12, [x15, #0]', 'movz w13, #61440, lsl #16',
     'bic w12, w12, w13', 'orr w12, w12, w11', 'str w12, [x15, #0]'),
    ('mrs x11, nzcv', 'ldr w12, [x15, #0]', 'and w12, w12, #0x0fffffff',
     'orr w12, w12, w11', 'str w12, [x15, #0]'),
    ('mrs x11, nzcv', 'ldr w12, [x15, #0]', 'bfxil w11, w12, #0, #28', 'str w11, [x15, #0]'),
)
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


def forward_compare(instruction, lines, publication_dead):
    """Compare body whose flags the next VMRS APSR_nzcv takes from host NZCV.

    The caller proves APSR dead across the compare, so its save is dropped.
    The single FCMP must be followed only by its FPSCR.NZCV store and the
    cumulative-status fold; neither writes NZCV, and the fold redefines its
    scratch registers first. The store is dropped when FPSCR.NZCV is dead
    after the VMRS. Returns (lines, flag_save_dropped, store_dropped), or
    None for any other body.
    """
    if (instruction is None or instruction.mnemonic not in {'vcmp', 'vcmpe'}
            or instruction.conditional):
        return None
    lines, saved = drop_dead_flag_save(lines)
    code = [(i, line.partition('//')[0].strip()) for i, line in enumerate(lines)]
    code = [(i, line) for i, line in code if line]
    compares = [n for n, (_i, line) in enumerate(code) if line.startswith(('fcmp ', 'fcmpe '))]
    if len(compares) != 1 or any('nzcv' in line for _i, line in code[:compares[0]]):
        return None
    tail = tuple(line for _i, line in code[compares[0]+1:])
    for publication in _FPSCR_PUBLICATIONS:
        if tail[:len(publication)] == publication and tail[len(publication):] in {(), _STATUS}:
            if not publication_dead:
                return tuple(lines), saved, False
            removed = {i for i, _line in code[compares[0]+1:compares[0]+1+len(publication)]}
            return tuple(line for i, line in enumerate(lines) if i not in removed), saved, True
    return None


def forwarded_observer(lines):
    """The fused VMRS body, or None when it is not the plain context reload."""
    code = (line.partition('//')[0].strip() for line in lines)
    # Source-PC maps need a nonempty host interval at the observer.
    return ('nop',) if tuple(line for line in code if line) == FPSCR_OBSERVER else None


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


# A dropped write keeps one hot word: the G2 patch anchor of its PC.
DEAD_WRITE_BODY = ('nop',)
# Operand 0 is the only register written, completely; others are read.
_FULL_WRITE_OPS = frozenset({
    'mov', 'movz', 'movn', 'orr', 'orn', 'and', 'eor', 'eon', 'bic', 'add', 'sub', 'adds',
    'subs', 'ands', 'neg', 'mvn', 'lsl', 'lsr', 'asr', 'ror', 'lslv', 'lsrv', 'asrv', 'rorv',
    'mul', 'madd', 'msub', 'smaddl', 'umaddl', 'smsubl', 'umsubl', 'umulh', 'smulh',
    'sdiv', 'udiv', 'ubfx', 'sbfx', 'ubfiz', 'sbfiz',
    'sxtb', 'sxth', 'sxtw', 'uxtb', 'uxth', 'clz', 'rbit', 'rev', 'rev16', 'extr', 'csel',
    'csinc', 'csinv', 'csneg', 'cset', 'csetm', 'fmov', 'umov', 'fcvtzs', 'fcvtzu', 'mrs',
    'ldr', 'ldrb', 'ldrh', 'ldrsb', 'ldrsh', 'ldur'})
# A dropped body may compute in private scratch: templates never carry it
# across PCs before region lowering, which runs after this pass.
_PURE_WRITE_OPS = (_FULL_WRITE_OPS - {'adds', 'subs', 'ands'}) | {'movk', 'bfi', 'bfxil'}
_SCRATCH = frozenset(int(name[1:]) for name in get_sr_contract()['register_map']['integer_scratch'])
_CONTROL_OPS = frozenset({'b', 'bl', 'blr', 'br', 'ret', 'cbz', 'cbnz', 'tbz', 'tbnz', 'brk',
                          'svc', 'hvc', 'udf'})
_DEAD_WRITE_REGISTERS = frozenset(f'r{index}' for index in (*range(13), 14))


def _code(lines):
    """Instruction ops of a body, or None if it has labels or control."""
    ops = []
    for line in lines:
        op = parse_line(line)
        if op.kind == 'empty':
            continue
        if op.kind == 'label' or op.op in _CONTROL_OPS or op.op.startswith('b.'):
            return None
        ops.append(op)
    return ops


def _mentions(text, number):
    return any(kind in 'wx' and value == number for kind, value in numbered_registers(text))


def _plain(result, decoded):
    """No fault, trap, call or transfer can observe registers at this PC."""
    return (result is not None and decoded is not None and decoded.control is None
            and result.control_kind == 'fallthrough' and result.trap_code is None
            and result.memory_effects == frozenset({'none'}))


def _pure_write(result, decoded, lines):
    """The one guest core register an unconditional PC writes and nothing else."""
    if (not _plain(result, decoded) or decoded.conditional or len(result.writes) != 1
            or not result.writes <= _DEAD_WRITE_REGISTERS):
        return None
    register = next(iter(result.writes))
    number = int(GUEST_TO_HOST_W[register][1:])
    ops = _code(lines)
    if not ops:
        return None
    for op in ops:
        destination = numbered_registers(op.operands[0]) if op.operands else ()
        if (op.op not in _PURE_WRITE_OPS or len(destination) != 1
                or destination[0][0] not in 'wx'
                or destination[0][1] != number and destination[0][1] not in _SCRATCH):
            return None
    return register


def _host_effect(ops, number):
    """'kill' when the body fully writes host register `number` before any
    mention of it; 'read' on any other mention; None when untouched."""
    for op in ops:
        if not op.operands:
            continue
        sources = ', '.join(op.operands[1:])
        if (op.op in _FULL_WRITE_OPS and numbered_registers(op.operands[0]) in
                ((('w', number),), (('x', number),)) and not _mentions(sources, number)):
            return 'kill'
        if _mentions(', '.join(op.operands), number):
            return 'read'
    return None


def dead_guest_writes(rows, *, window=16, entries=()):
    """Index -> last window index for PCs whose only effect is dead in host code.

    rows[i] is (rva, size, result, decoded, lines) of an owned PC, else None.
    A PC that only writes one guest core register is dead when the following
    straight-line PCs fully overwrite that register before any host body
    mentions it. Folded image constants read no register, so earlier steps
    of a folded chain die. Nothing in the window can fault, call or transfer,
    so no fault, event or return observes the stale register, and a path
    entering mid-window reaches the overwrite unread as well. Async guest
    handlers receive no ucontext. Each window has a single entry so patching
    can redirect it to complete cold bodies. Later windows are decided first;
    their dropped bodies are transparent.
    """
    rows = list(rows)
    drops = {}
    for start in range(len(rows) - 1, -1, -1):
        row = rows[start]
        register = row and _pure_write(row[2], row[3], row[4])
        if register is None:
            continue
        number = int(GUEST_TO_HOST_W[register][1:])
        end = row[0] + row[1]
        for at in range(start + 1, min(len(rows), start + 1 + window)):
            item = rows[at]
            if item is None or item[0] in entries or item[0] != end or not _plain(item[2], item[3]):
                break
            ops = _code(item[4])
            effect = 'read' if ops is None else _host_effect(ops, number)
            if effect == 'kill' and not item[3].conditional:
                drops[start] = at
                rows[start] = (*row[:4], DEAD_WRITE_BODY)
                break
            if effect is not None:
                break
            end = item[0] + item[1]
    return drops


def lower_dead_write_windows(pcs, lowering, results, decoded, entries, *, routing_cost):
    """Retire elided guest definitions through the existing patch guard.

    Cold code keeps the original execution order. A thread already in a hot
    window can finish it when the guard changes, and new arrivals execute the
    cold code. Each cold PC can be patched without rewriting a definer's word
    or taking ownership of another mod's patched instruction.
    """
    from collections import Counter
    from dataclasses import replace
    from .sr_engine_ir import patchable_region_guard, patchable_region_metadata
    from .sr_range_optimizer import count_instructions

    body = list(lowering.bodies)
    rules = list(lowering.rules)
    regions = dict(lowering.regions)
    counts = Counter(lowering.counts)
    rows = []
    for i, pc in enumerate(pcs):
        instruction = decoded.get(pc.rva)
        # FP can trap even when its template reports no explicit memory
        # access. A folded image load is already an immediate in this layout.
        eligible = (pc.isa == 'A32' and i not in regions and i not in lowering.reentry
                    and instruction is not None and not instruction.mnemonic.startswith('v')
                    and _code(body[i]) is not None)
        rows.append((pc.rva, pc.size, results.get(pc.rva), instruction, body[i]) if eligible else None)
    drops = dead_guest_writes(rows, entries=entries)
    windows = []
    for first, last in sorted(drops.items()):
        if windows and first <= windows[-1][1]:
            windows[-1] = windows[-1][0], max(last, windows[-1][1])
        else:
            windows.append((first, last))
    for first, last in windows:
        members = range(first, last + 1)
        removed = sum(count_instructions(body[i]) - 1 for i in members if i in drops)
        saved = removed - 1 - routing_cost * len(members)
        if saved <= 0:
            continue
        for i in members:
            pc = pcs[i]
            region = patchable_region_metadata(pc, pcs[first], pcs[last])
            guard = patchable_region_guard(pc.rva) if i == first else ()
            hot = DEAD_WRITE_BODY if i in drops else body[i]
            if i == last:
                onward = f'b .Lge_{pc.rva:08x}'
                continuation = ()
            else:
                next_rva = pcs[i+1].rva
                onward = f'b .Lsr_dead_write_fast_{next_rva:08x}'
                continuation = (f'b sr_region_cold_{next_rva:08x}',)
            body[i] = (*guard, f'.Lsr_dead_write_fast_{pc.rva:08x}:', *hot, onward,
                       region['cold_symbol'] + ':', *body[i], *continuation)
            regions[i] = region
            rules[i] = (*rules[i], DEAD_WRITE_WINDOW, *((DEAD_WRITE_RULE,) if i in drops else ()))
        counts['dead_guest_writes'] += sum(i in drops for i in members)
        counts['dead_write_common_path_saved'] += saved
        counts['dead_write_windows'] += 1
    return replace(lowering, bodies=tuple(body), rules=tuple(rules), regions=regions, counts=dict(counts))

"""Shared standard-FPSCR mode across a linear run of NEON float operations.

ARM NEON float arithmetic uses the standard FPSCR (flush-to-zero, default
NaN, round to nearest); each templated operation switches FPCR into that
mode and back (sr_templates_fp._neon_fpcr_enter/_leave). Inside a run of
such operations, separated only by PCs that never read the FP mode, the
switch back and the next switch in are redundant.

A run is a patch-deoptimizable region (docs/SR_EXTERNAL_IDEAS_PLAN_20261211.md
§5.3a). Its hot path enters the mode once in the first operation and
restores FPCR from the value that operation saved in x14, exactly as the
baseline's last restore; no member may name x14, so the saved value reaches
that restore. Every cold PC keeps its original body, so the FP mode is the
ARM one at every cold PC boundary, and a mod patch enters cold code through
the region guard. Translated-code faults are fatal and report FPSCR from the
guest image, so the live mode inside a run is never observed.
"""
from __future__ import annotations

import re

from .sr_engine_ir import (
    PATCHABLE_REGION_GUARD_WORDS, patchable_region_guard, patchable_region_metadata,
    region_cold_label,
)
from .sr_range_optimizer import count_instructions

RULE = 'coalesced-fpcr-run'
# The exact template lines (sr_templates_fp._neon_fpcr_enter/_leave).
ENTER = ('mrs x14, fpcr', 'movz w11, #0', 'movk w11, #0x03c0, lsl #16', 'bic w12, w14, w11',
         'movz w13, #0', 'movk w13, #0x0300, lsl #16', 'orr w12, w12, w13', 'msr fpcr, x12')
LEAVE = ('msr fpcr, x14',)
_X14 = re.compile(r'\b[wx]14\b')
_BRANCHES = {'b', 'cbz', 'cbnz', 'tbz', 'tbnz'}


def _code(lines):
    return [line.partition('//')[0].strip() for line in lines]


def _closed(lines) -> bool:
    """No call, system write, trap other than alignment, or branch out of the body."""
    code = _code(lines)
    labels = {line[:-1] for line in code if line.endswith(':')}
    for line in code:
        opcode = line.partition(' ')[0]
        if opcode in {'bl', 'blr', 'br', 'ret', 'svc', 'hvc', 'smc'}:
            return False
        if opcode == 'msr' and not line.startswith('msr nzcv, '):
            return False
        if opcode == 'brk' and line != 'brk #32800':
            return False
        if (opcode in _BRANCHES or opcode.startswith('b.')) and line.rsplit(' ', 1)[-1] not in labels:
            return False
        if 'fpcr' in line or _X14.search(line):
            return False
    return True


def _mode_free(lines) -> bool:
    """No operation that depends on the FP mode (fail-closed by opcode)."""
    for line in _code(lines):
        opcode = line.partition(' ')[0]
        if (opcode.startswith('f') and opcode != 'fmov') or opcode in {'scvtf', 'ucvtf'}:
            return False
    return True


def run_member(pc, body, result, instruction):
    """'standard' for a templated NEON float operation, 'free' for a PC that
    does not depend on the FP mode, None for a run boundary."""
    if (result is None or instruction is None or instruction.conditional
            or instruction.control is not None or result.control_kind != 'fallthrough'
            or result.trap_code is not None
            or not result.memory_effects <= {'none', 'read', 'write'}):
        return None
    body = tuple(body)
    if (len(body) > len(ENTER) + len(LEAVE) and body[:len(ENTER)] == ENTER
            and body[-len(LEAVE):] == LEAVE and _closed(body[len(ENTER):-len(LEAVE)])):
        return 'standard'
    if 'fpscr' not in result.reads | result.writes and _closed(body) and _mode_free(body):
        return 'free'
    return None


def lower_fpcr_runs(pcs, bodies, results, decoded, entries, protected, *, routing_cost=1):
    """Coalesce standard-mode switches across runs of at least two operations."""
    from .sr_engine_labels import clone_private_labels
    from .sr_instruction_optimizer import optimize_instruction

    output, rules, regions, counts = list(bodies), {}, {}, {}
    run, kinds = [], {}
    previous = None

    def finish():
        standard = [i for i in run if kinds[i] == 'standard']
        if len(standard) < 2:
            run.clear()
            return
        members = run[run.index(standard[0]):run.index(standard[-1]) + 1]
        first, last = members[0], members[-1]
        fast = {}
        for i in members:
            body = tuple(bodies[i])
            if kinds[i] == 'standard':
                body = (*(ENTER if i == first else ()), *body[len(ENTER):-len(LEAVE)],
                        *(LEAVE if i == last else ()))
            # x14 carries the saved FPCR to the last member's restore.
            lines = optimize_instruction(body, live_out=frozenset() if i == last
                                         else frozenset({14}))[0]
            code = _code(lines)
            if ((i == first and code.count('mrs x14, fpcr') != 1)
                    or (i == last and tuple(code[-len(LEAVE):]) != LEAVE)):
                run.clear()
                return
            fast[i] = lines
        before = sum(count_instructions(optimize_instruction(bodies[i])[0]) for i in members)
        after = (PATCHABLE_REGION_GUARD_WORDS + routing_cost * len(members)
                 + sum(count_instructions(fast[i]) for i in members))
        if after >= before:
            run.clear()
            return
        cloned = {i: clone_private_labels(fast[i], '_fpcr_fast') for i in members}
        if any(lines is None for lines in cloned.values()):
            run.clear()
            return
        hot = lambda i: f'.Lsr_fpcr_fast_{pcs[i].rva:08x}'
        cold = lambda i: region_cold_label(pcs[i].rva, 'fpcr')
        guard = patchable_region_guard(pcs[first].rva)
        for pos, i in enumerate(members):
            following = members[pos + 1] if i != last else None
            target = hot(following) if following is not None else f'.Lge_{pcs[i].rva:08x}'
            tail = (f'b {cold(following)}',) if following is not None else ()
            metadata = patchable_region_metadata(pcs[i], pcs[first], pcs[last])
            output[i] = (*(guard if i == first else ()), hot(i) + ':', *cloned[i],
                         f'b {target}', metadata['cold_symbol'] + ':', cold(i) + ':', *bodies[i], *tail)
            rules[i] = (RULE,)
            regions[i] = metadata
        for key, value in dict(fpcr_run_regions=1, fpcr_run_pcs=len(members),
                               fpcr_writes_removed=2 * (len(standard) - 1),
                               fpcr_run_common_path_saved=before - after).items():
            counts[key] = counts.get(key, 0) + value
        run.clear()

    for i, pc in enumerate(pcs):
        kind = None if i in protected else run_member(
            pc, bodies[i], results.get(pc.rva), decoded.get(pc.rva))
        if kind is None or pc.rva != previous or pc.rva in entries or len(run) >= 4096:
            finish()
        if kind is not None:
            run.append(i)
            kinds[i] = kind
        previous = pc.rva + pc.size
    finish()
    return tuple(output), rules, regions, counts

"""Lazy scalar status regions with signal-frame materialization at faults.

Hardware FPSR is cumulative. The context marker
lets signal observations reconstruct its current value between commits.
"""
from .sr_a64 import Imm, Mem, Reg, parse

from .sr_engine_ir import (
    PATCHABLE_REGION_GUARD_WORDS, patchable_region_guard, patchable_region_metadata,
    region_cold_label,
)
from .sr_range_optimizer import count_instructions

def _names_status_word(line):
    """Whether a line addresses the lazy-status word at ``[x15, #12]``."""
    return any(type(arg) is Mem and arg.base == Reg('x', 15) and type(arg.offset) is Imm
               and arg.offset.value == 12 for arg in parse(line).args)


def lower_status_runs(pcs, bodies, results, decoded, entries, protected, status_rules,
                      *, routing_cost=1):
    """Publish lazy status once across a patch-deoptimizable linear run.

    Each retained cold PC is independently executable. A mod patch disables
    these runs through the entry guard and enters those cold PCs,
    so it cannot clear the marker between two hot operations. No arithmetic,
    memory access, fault PC, FP control or observation boundary is changed.
    """
    from .sr_engine_labels import clone_private_labels
    from .sr_fp_liveness import _transparent_body
    from .sr_instruction_optimizer import optimize_instruction

    output, rules, regions, counts = list(bodies), {}, {}, {}
    marker = ('mov w11, #1', 'str w11, [x15, #12]')
    run = []
    previous = None

    def closed_body(lines):
        insts = [parse(line) for line in lines]
        labels = {inst.label for inst in insts if inst.kind == 'label'}
        for inst in insts:
            if inst.op in {'br', 'ret'}:
                return False
            if (inst.op in {'b', 'cbz', 'cbnz', 'tbz', 'tbnz'} or inst.op.startswith('b.')):
                if not inst.args or inst.args[-1].text not in labels:
                    return False
        return True

    def finish():
        marked = [i for i in run if tuple(bodies[i][:2]) == marker]
        if len(marked) < 2:
            run.clear()
            return
        # Keep unrelated leading/trailing PCs independently patchable, and
        # charge every intervening PC's routing cost before admitting a run.
        members = run[run.index(marked[0]):run.index(marked[-1])+1]
        first, last = members[0], members[-1]
        fast = {i: optimize_instruction(bodies[i] if i == first
            or tuple(bodies[i][:2]) != marker else bodies[i][2:])[0] for i in members}
        before = sum(count_instructions(optimize_instruction(bodies[i])[0]) for i in members)
        after = PATCHABLE_REGION_GUARD_WORDS + routing_cost*len(members) + sum(count_instructions(fast[i]) for i in members)
        if after >= before:
            run.clear()
            return
        cloned = {i: clone_private_labels(fast[i], '_status_fast') for i in members}
        if any(lines is None for lines in cloned.values()):
            run.clear()
            return
        hot = lambda i: f'.Lsr_status_fast_{pcs[i].rva:08x}'
        cold = lambda i: region_cold_label(pcs[i].rva, 'status')
        guard = patchable_region_guard(pcs[first].rva)
        for pos, i in enumerate(members):
            following = members[pos+1] if i != last else None
            target = hot(following) if following is not None else f'.Lge_{pcs[i].rva:08x}'
            tail = (f'b {cold(following)}',) if following is not None else ()
            metadata = patchable_region_metadata(pcs[i], pcs[first], pcs[last])
            output[i] = (*(guard if i == first else ()), hot(i)+':', *cloned[i],
                f'b {target}', metadata['cold_symbol']+':', cold(i)+':', *bodies[i], *tail)
            rules[i] = ('coalesced-status-marker',)
            regions[i] = metadata
        for key, value in dict(status_marker_regions=1, status_marker_pcs=len(members),
                status_markers_removed=len(marked)-1, status_marker_common_path_saved=before-after).items():
            counts[key] = counts.get(key, 0) + value
        run.clear()

    for i, pc in enumerate(pcs):
        result, instruction = results.get(pc.rva), decoded.get(pc.rva)
        marked = (tuple(bodies[i][:2]) == marker and bool(
            {'lazy-scalar-status', 'lazy-compare-status'} & set(status_rules.get(i, ()))))
        lines = bodies[i][2:] if marked else bodies[i]
        eligible = (i not in protected and result is not None and instruction is not None
            and not instruction.conditional and instruction.control is None
            and result.control_kind == 'fallthrough' and result.trap_code is None
            and result.memory_effects <= {'none', 'read', 'write'}
            and (marked or (not result.fp_status_commit
                           and not {'fpscr'} & (result.reads | result.writes)))
            and _transparent_body(lines)
            and closed_body(lines)
            and not any(_names_status_word(line) for line in lines))
        if not eligible or pc.rva != previous or pc.rva in entries or len(run) >= 4096:
            finish()
        if eligible:
            run.append(i)
        previous = pc.rva + pc.size
    finish()
    return tuple(output), rules, regions, counts

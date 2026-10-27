"""Patchable source-ordered compare/VMRS forwarding, with exact FPSCR state."""
from collections import Counter
import re

from .sr_decode import SysReg
from .sr_engine_labels import clone_private_labels
from .sr_range_optimizer import _NZCV_PRESERVING_OPS, count_instructions

_OBSERVER = ('ldr w11, [x15, #0]', 'msr nzcv, x11')
_PUBLISH = re.compile(r'mrs (x(?:1[1-3])), nzcv$')


def apsr_observer(instruction):
    """VMRS APSR_nzcv, FPSCR: its only effect is FPSCR.NZCV -> APSR."""
    return (instruction is not None and instruction.mnemonic == 'vmrs'
            and not instruction.conditional and instruction.control is None
            and instruction.operands[:1] == (SysReg('apsr_nzcv'),))


def flag_compare(instruction, lines):
    """Unconditional VFP compare whose stripped body leaves FP flags in NZCV.

    Dead-APSR compares (T3) drop the integer flag save/restore. After the
    single FCMP only flag-preserving operations may run, and the body must
    publish exactly those flags to FPSCR.NZCV before the source boundary.
    """
    if (instruction is None or instruction.mnemonic not in {'vcmp', 'vcmpe'}
            or instruction.conditional):
        return False
    code = [line.partition('//')[0].strip() for line in lines]
    code = [line for line in code if line]
    compares = [i for i, line in enumerate(code) if line.startswith(('fcmp ', 'fcmpe '))]
    if len(compares) != 1 or any('fpsr' in line or (line.startswith('msr') and 'nzcv' in line)
                                 for line in code):
        return False
    tail = tuple(code[compares[0]+1:])
    published = _PUBLISH.fullmatch(tail[0]) if tail else None
    if published is None:
        return False
    flags = published[1][1:]
    merged = ((f'orr w12, w12, w{flags}', 'str w12, [x15, #0]'),
              (f'bfxil w{flags}, w12, #0, #28', f'str w{flags}, [x15, #0]'))
    return (any(tail[at:at+2] in merged for at in range(len(tail)-1))
            and all(line.split(' ', 1)[0] in _NZCV_PRESERVING_OPS | {'mrs', 'fmov', 'bfxil'}
                    and not line.endswith(':') for line in tail))


def forward_compare_flags(order, fast, pcs, decoded, barriers=frozenset()):
    """Erase a fused VMRS APSR_nzcv reload inside one guarded region.

    A dead-APSR compare already leaves its FP flags in NZCV, so the adjacent
    observer's context reload is redundant on the fast path. Joins, entries
    and other barriers keep the reload; cold paths always keep it. Returns
    the rewritten fast bodies and the number of fused observers.
    """
    fast, fused = dict(fast), 0
    for first, second in zip(order, order[1:]):
        if (second != first+1 or second in barriers
                or pcs[second].rva != pcs[first].rva+pcs[first].size
                or not apsr_observer(decoded.get(pcs[second].rva))
                or tuple(line.partition('//')[0].strip() for line in fast[second]
                         if line.partition('//')[0].strip()) != _OBSERVER
                or not flag_compare(decoded.get(pcs[first].rva), fast[first])):
            continue
        # Source-PC maps need a nonempty hot interval at the observer.
        fast[second] = ('nop',)
        fused += 1
    return fast, fused


def lower_compare_regions(pcs,bodies,results,entries,protected=(),*,lazy_status=False):
    from .sr_engine_lowering import _compare_pair
    output,rules,regions,counts=list(bodies),{},{},Counter()
    taken=set(protected)
    for i in range(len(pcs)-1):
        j=i+1
        if (i in taken or j in taken or pcs[j].rva in entries
                or pcs[j].rva!=pcs[i].rva+pcs[i].size):
            continue
        pair=_compare_pair(results.get(pcs[i].rva),results.get(pcs[j].rva),
                           tuple(bodies[i]),tuple(bodies[j]),lazy_status=lazy_status)
        if pair is None:continue
        first = clone_private_labels(pair[0], '_compare_fast')
        second = clone_private_labels(pair[1], '_compare_fast')
        if first is None or second is None:
            continue
        pair = first, second
        cold=lambda n:f'.Lsr_compare_cold_{pcs[n].rva:08x}'
        fast=f'.Lsr_compare_fast_{pcs[j].rva:08x}'
        guard=('adrp x11, :got:sr_rt_region_cache_enabled',
               'ldr x11, [x11, :got_lo12:sr_rt_region_cache_enabled]',
               'ldr w11, [x11]',f'cbz w11, {cold(i)}')
        for n in (i,j):
            prefix=(*guard,*pair[0],f'b {fast}') if n==i else (fast+':',*pair[1],f'b .Lge_{pcs[j].rva:08x}')
            original=(*bodies[n],*((f'b {cold(j)}',) if n==i else ()))
            alias=f'sr_region_cold_{pcs[n].rva:08x}'
            output[n]=(*prefix,alias+':',cold(n)+':',*original)
            regions[n]=dict(entry_rva=pcs[i].rva,last_rva=pcs[j].rva,cold_symbol=alias)
            rules[n]=('compare-context-forwarding',)
            taken.add(n)
        before=sum(count_instructions(bodies[n]) for n in (i,j))
        after=count_instructions((*guard,*pair[0],*pair[1]))+2
        counts.update(compare_pairs=1,compare_instructions_saved=before-after)
    return tuple(output),rules,regions,dict(counts)

"""Patchable source-ordered compare/VMRS forwarding, with exact FPSCR state."""
from collections import Counter
import re

from .sr_engine_ir import patchable_region_guard, patchable_region_metadata, region_cold_label
from .sr_decode import SysReg
from .sr_engine_labels import clone_private_labels
from .sr_fp_status_asm import fp_status_lines
from .sr_instruction_optimizer import optimize_instruction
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


_STATUS_CAPTURE = ('mrs x11, fpcr', 'movz w12, #0x9f00', 'and w11, w11, w12',
          'clz w11, w11', 'lsr w11, w11, #5', 'str w11, [x15, #12]')


def _compare_pair(compare, observer, compare_lines, observer_lines, *, lazy_status=False):
    # Range-v2 can simplify the context mask before regional selection.
    # Comments are emission annotations, not semantic instructions.
    compare_lines = tuple(s for s in compare_lines if s.strip() and not s.lstrip().startswith('//'))
    observer_lines = tuple(s for s in observer_lines if s.strip() and not s.lstrip().startswith('//'))
    compare_lines = optimize_instruction(compare_lines,fold_memory=False)[0]
    if compare is None or observer is None or observer_lines != (
            'ldr w11, [x15, #0]', 'msr nzcv, x11'):
        return None
    begin = _STATUS_CAPTURE if compare_lines[:len(_STATUS_CAPTURE)] == _STATUS_CAPTURE else ()
    clear = ('str wzr, [x15, #12]',) if compare_lines[-1:] == ('str wzr, [x15, #12]',) else ()
    lines = compare_lines[len(begin):len(compare_lines)-len(clear) if clear else None]
    status = fp_status_lines()
    marker = ('mrs x11, nzcv', 'ldr w12, [x15, #0]', 'movz w13, #0',
              'movk w13, #0xf000, lsl #16', 'bic w12, w12, w13',
              'orr w12, w12, w11', 'str w12, [x15, #0]')
    if lines[:1] != ('mrs x14, nzcv',) or lines[-1:] != ('msr nzcv, x14',):
        return None
    optimized_marker = ('mrs x11, nzcv', 'ldr w12, [x15, #0]',
        'and w12, w12, #0x0fffffff', 'orr w12, w12, w11', 'str w12, [x15, #0]')
    inserted_marker = ('mrs x11, nzcv', 'ldr w12, [x15, #0]',
        'bfxil w11, w12, #0, #28', 'str w11, [x15, #0]')
    positions = [(at,len(candidate)) for candidate in (marker,optimized_marker,inserted_marker)
                 for at in range(len(lines)-len(candidate)+1) if lines[at:at+len(candidate)] == candidate]
    if len(positions) != 1:
        return None
    at,width = positions[0]
    prefix, commit = lines[:at], lines[at+width:-1]
    if not prefix or not prefix[-1].startswith(('fcmp ', 'fcmpe ')):
        return None
    # Forward the compare flags in x17 while preserving old guest APSR until
    # VMRS. Context NZCV and cumulative status are committed with one store.
    merged = ('mrs x17, nzcv', 'mrs x11, fpsr', 'movz w13, #0x009f',
              'movk w13, #0x0800, lsl #16', 'and w11, w11, w13',
              'orr w11, w11, w17', 'ldr w12, [x15, #0]',
              'movk w13, #0xf800, lsl #16', 'bic w12, w12, w13',
              'orr w12, w12, w11', 'str w12, [x15, #0]', 'msr nzcv, x14')
    if commit != status:
        if (len(commit) != len(status)+3 or commit[0] != 'ldr w11, [x15, #12]'
                or commit[2:-1] != status
                or not re.fullmatch(r'cbnz w11, \.Lsr_lazy_skip_[0-9a-f]{8}', commit[1])
                or commit[-1] != commit[1].split(', ')[1]+':'):
            return None
        # NZCV is observable at VMRS even while cumulative flags remain lazy.
        # Preserve low context bits and publish only the comparison's NZCV.
        merged = ('mrs x17, nzcv', 'ldr w12, [x15, #0]',
            'and w12, w12, #0x0fffffff', 'orr w12, w12, w17', 'str w12, [x15, #0]',
            *commit, 'msr nzcv, x14')
    elif lazy_status:
        # The compare publishes NZCV at its own PC; only VMRS changes integer
        # flags. Sticky FPSR remains live until an actual observer or boundary.
        # Put the marker before FCMP so interrupted-state reconstruction still
        # sees exceptions raised by that operation.
        begin = (*begin, 'mov w11, #1', 'str w11, [x15, #12]')
        merged = ('mrs x17, nzcv', 'ldr w12, [x15, #0]',
            'and w12, w12, #0x0fffffff', 'orr w12, w12, w17',
            'str w12, [x15, #0]', 'msr nzcv, x14')
        clear = ()
    return (*begin, *prefix, *merged, *clear), ('msr nzcv, x17',)


def lower_compare_regions(pcs,bodies,results,entries,protected=(),*,lazy_status=False):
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
        cold=lambda n:region_cold_label(pcs[n].rva, 'compare')
        fast=f'.Lsr_compare_fast_{pcs[j].rva:08x}'
        guard=patchable_region_guard(pcs[i].rva)
        for n in (i,j):
            prefix=(*guard,*pair[0],f'b {fast}') if n==i else (fast+':',*pair[1],f'b .Lge_{pcs[j].rva:08x}')
            original=(*bodies[n],*((f'b {cold(j)}',) if n==i else ()))
            metadata = patchable_region_metadata(pcs[n], pcs[i], pcs[j])
            output[n]=(*prefix,metadata['cold_symbol']+':',cold(n)+':',*original)
            regions[n]=metadata
            rules[n]=('compare-context-forwarding',)
            taken.add(n)
        before=sum(count_instructions(bodies[n]) for n in (i,j))
        after=count_instructions((*guard,*pair[0],*pair[1]))+2
        counts.update(compare_pairs=1,compare_instructions_saved=before-after)
    return tuple(output),rules,regions,dict(counts)

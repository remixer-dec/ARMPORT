"""Patchable source-ordered compare/VMRS forwarding, with exact FPSCR state."""
from collections import Counter
from .sr_engine_labels import clone_private_labels
from .sr_range_optimizer import count_instructions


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

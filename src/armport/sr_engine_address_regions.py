"""Patch-deoptimizable address/value reuse, independent of FP arithmetic."""
from collections import Counter

from .sr_engine_addresses import cache_region_addresses
from .sr_engine_values import hoist_region_constants
from .sr_engine_labels import clone_private_labels
from .sr_range_optimizer import count_instructions
from .sr_instruction_optimizer import optimize_instruction


def lower_address_regions(pcs,bodies,results,decoded,entries,protected=(),*,routing_cost=1):
    output,rules,regions,counts=list(bodies),{},{},Counter()
    run=[]
    previous=None

    def finish():
        if not run: return
        first,last=run[0],run[-1]
        cold=lambda i:f'.Lsr_address_cold_{pcs[i].rva:08x}'
        rewritten={i:optimize_instruction(bodies[i],fold_memory=False)[0] for i in run}
        rewritten,address_setup,address_saved=cache_region_addresses(rewritten,results,pcs,cold(first))
        # Reserve cached bases before assigning constant homes. Both must be
        # dead in every original PC and disjoint from all regional setup.
        with_setup={**rewritten,-1:address_setup}
        folded,constant_setup,constant_saved=hoist_region_constants(with_setup)
        folded.pop(-1)
        before=sum(count_instructions(optimize_instruction(bodies[i])[0]) for i in run)
        after=4+len(address_setup)+len(constant_setup)+routing_cost*len(run)+sum(
            count_instructions(body) for body in folded.values())
        if after>=before:
            run.clear(); return
        cloned={i:clone_private_labels(folded[i],'_address_fast') for i in run}
        if any(body is None for body in cloned.values()):
            run.clear(); return
        guard=('adrp x11, :got:sr_rt_region_cache_enabled',
            'ldr x11, [x11, :got_lo12:sr_rt_region_cache_enabled]',
            'ldr w11, [x11]',f'cbz w11, {cold(first)}')
        for pos,i in enumerate(run):
            following=run[pos+1] if i!=last else None
            fast_label=f'.Lsr_address_fast_{pcs[i].rva:08x}'
            next_label=(f'.Lsr_address_fast_{pcs[following].rva:08x}' if following is not None
                        else f'.Lge_{pcs[i].rva:08x}')
            setup=(*guard,*address_setup,*constant_setup) if i==first else ()
            original=(*bodies[i],*((f'b {cold(following)}',) if following is not None else ()))
            alias=f'sr_region_cold_{pcs[i].rva:08x}'
            output[i]=(*setup,fast_label+':',*cloned[i],f'b {next_label}',alias+':',cold(i)+':',*original)
            rules[i]=('cached-guest-values',)
            regions[i]=dict(entry_rva=pcs[first].rva,last_rva=pcs[last].rva,cold_symbol=alias)
        counts.update(address_value_regions=1,address_value_pcs=len(run),
            address_value_common_path_saved=before-after,
            cached_address_instructions_saved=address_saved,
            hoisted_constant_instructions_saved=constant_saved)
        run.clear()

    for i,pc in enumerate(pcs):
        result,instruction=results.get(pc.rva),decoded.get(pc.rva)
        eligible=(i not in protected and result is not None and instruction is not None
            and not instruction.conditional and instruction.control is None
            and result.control_kind=='fallthrough' and result.trap_code is None
            and not {'fpscr'} & (result.reads | result.writes)
            and not result.fp_status_commit
            and not any(s.startswith(('bl ','blr ','msr fpcr','msr fpsr')) for s in bodies[i]))
        if pc.rva!=previous or pc.rva in entries or not eligible or len(run)>=4096: finish()
        if eligible: run.append(i)
        previous=pc.rva+pc.size
    finish()
    return tuple(output),rules,regions,dict(counts)

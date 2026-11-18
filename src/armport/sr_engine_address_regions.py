"""Patch-deoptimizable address/value reuse, independent of FP arithmetic."""
from collections import Counter

from .sr_engine_ir import (
    PATCHABLE_REGION_GUARD_WORDS, patchable_region_guard, patchable_region_metadata,
    region_cold_label,
)
from .sr_engine_addresses import (cache_region_addresses, _address_location,
                                  _GUEST, _linear_definitions, expose_guest_addresses)
from .sr_engine_values import hoist_region_constants
from .sr_engine_local import local_instruction_cost
from .sr_engine_labels import clone_private_labels
from .sr_range_optimizer import count_instructions
from .sr_instruction_optimizer import optimize_instruction


def lower_address_regions(pcs,bodies,results,decoded,entries,protected=(),*,routing_cost=1,
                          local_cost=local_instruction_cost):
    output,rules,regions,counts=list(bodies),{},{},Counter()
    run=[]
    previous=None

    def candidate(indices, optimized):
        first = indices[0]
        rewritten = {i: optimized[i] for i in indices}
        rewritten,address_setup,address_saved=cache_region_addresses(
            rewritten,results,pcs,region_cold_label(pcs[first].rva, 'address'))
        folded,constant_setup,constant_saved=hoist_region_constants({**rewritten,-1:address_setup})
        folded.pop(-1)
        before=sum(local_cost(pcs[i],bodies[i],results.get(pcs[i].rva)) for i in indices)
        after=PATCHABLE_REGION_GUARD_WORDS+len(address_setup)+len(constant_setup)+routing_cost*len(indices)+sum(
            count_instructions(body) for body in folded.values())
        if after>=before:
            return None
        cloned={i:clone_private_labels(folded[i],'_address_fast') for i in indices}
        if any(body is None for body in cloned.values()):
            return None
        return (before-after, indices, cloned, address_setup, address_saved,
                constant_setup, constant_saved)

    def emit(plan):
        saving, indices, cloned, address_setup, address_saved, constant_setup, constant_saved=plan
        first,last=indices[0],indices[-1]
        cold=lambda i:region_cold_label(pcs[i].rva, 'address')
        guard=patchable_region_guard(pcs[first].rva)
        for pos,i in enumerate(indices):
            following=indices[pos+1] if i!=last else None
            fast_label=f'.Lsr_address_fast_{pcs[i].rva:08x}'
            next_label=(f'.Lsr_address_fast_{pcs[following].rva:08x}' if following is not None
                        else f'.Lge_{pcs[i].rva:08x}')
            setup=(*guard,*address_setup,*constant_setup) if i==first else ()
            original=(*bodies[i],*((f'b {cold(following)}',) if following is not None else ()))
            metadata = patchable_region_metadata(pcs[i], pcs[first], pcs[last])
            output[i]=(*setup,fast_label+':',*cloned[i],f'b {next_label}',metadata['cold_symbol']+':',cold(i)+':',*original)
            rules[i]=('cached-guest-values',)
            regions[i]=metadata
        counts.update(address_value_regions=1,address_value_pcs=len(indices),
            address_value_common_path_saved=saving,
            cached_address_instructions_saved=address_saved,
            hoisted_constant_instructions_saved=constant_saved)

    def finish():
        if not run: return
        optimized={i:optimize_instruction(bodies[i],fold_memory=False)[0] for i in run}
        whole=candidate(tuple(run),optimized)
        best=[whole] if whole else []
        best_saved=whole[0] if whole else 0
        uses=Counter()
        for lines in optimized.values():
            location=_address_location(expose_guest_addresses(lines))
            if location is not None: uses[location[1]]+=1
        definitions={i:_linear_definitions(lines) for i,lines in optimized.items()}
        # A loaded/updated pointer should start a new cacheable lifetime. Try
        # the four most-used bases, retaining the whole-region alternative.
        # Every chosen part has its own existing patch guard and cold entries;
        # no mid-region deoptimization or deferred-state ABI is introduced.
        for base in sorted(uses,key=lambda base:(-uses[base],base))[:4]:
            if uses[base]<2: continue
            cuts={0,len(run)}
            for pos,i in enumerate(run):
                written=results[pcs[i].rva].writes
                if (definitions[i] is None or int(base[1:]) in definitions[i]
                        or _GUEST[base] in written):
                    cuts.update((pos,pos+1))
            if len(cuts)==2: continue
            edges=sorted(cuts)
            plans=[plan for lo,hi in zip(edges,edges[1:])
                   if hi-lo>=2 and (plan:=candidate(tuple(run[lo:hi]),optimized)) is not None]
            saved=sum(plan[0] for plan in plans)
            if saved>best_saved:
                best,best_saved=plans,saved
        for plan in best: emit(plan)
        if len(best)>1: counts['address_lifetime_partitions']+=len(best)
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

"""Address/value reuse, independent of FP arithmetic.

Regions are re-entrant when their hot code keeps guest parity and every
cross-PC scratch value has a recipe (sr_engine_remat): patches then enter the
hot code directly and no cold copy is emitted. Other regions keep a patch
guard and independent cold PCs.
"""
from collections import Counter

from .sr_engine_ir import (
    PATCHABLE_REGION_GUARD_WORDS, patchable_region_guard, patchable_region_metadata,
    region_cold_label,
)
from .sr_engine_addresses import (cache_region_addresses, _address_location,
                                  _GUEST, _linear_definitions, expose_guest_addresses,
                                  cache_loop_addresses)
from .sr_engine_values import hoist_region_constants
from .sr_engine_local import local_instruction_cost
from .sr_engine_labels import clone_private_labels
from .sr_range_optimizer import count_instructions
from .sr_instruction_optimizer import instruction_code, optimize_instruction
from .sr_engine_remat import reentry_recipes
from .sr_engine_cfg import AllocationCFG, guarded_fragment


def lower_address_regions(pcs,bodies,results,decoded,entries,protected=(),*,routing_cost=1,
                          local_cost=local_instruction_cost,reentrant=False,allocation_entries=None):
    output,rules,regions,reentry,counts=list(bodies),{},{},{},Counter()
    plans, claimed = {}, {}
    partitioned, cfg_plans, loop_plans = set(), set(), set()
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

    def reentrant_plan(indices, optimized, *, labels=None):
        if any(pcs[index].isa != 'A32' for index in indices):
            return None
        first = indices[0]
        rewritten = {i: optimized[i] for i in indices}
        rewritten,address_setup,address_saved=cache_region_addresses(
            rewritten,results,pcs,None,labels=labels)
        folded,constant_setup,constant_saved=hoist_region_constants({**rewritten,-1:address_setup})
        folded.pop(-1)
        before=sum(local_cost(pcs[i],bodies[i],results.get(pcs[i].rva)) for i in indices)
        after=len(address_setup)+len(constant_setup)+sum(count_instructions(folded[i]) for i in indices)
        if after>=before:
            return None
        hot=[(*address_setup,*constant_setup,*folded[first]),*(folded[i] for i in indices[1:])]
        recipes=reentry_recipes(hot,f'.Lge_{pcs[indices[-1]].rva:08x}')
        if recipes is None:
            counts['address_reentry_rejections']+=1
            return None
        return before-after, indices, hot, recipes, address_saved, constant_saved

    def emit_reentrant(plan):
        saving, indices, hot, recipes, address_saved, constant_saved = plan
        first, last = indices[0], indices[-1]
        for i, body, row in zip(indices, hot, recipes):
            output[i] = tuple(body)
            rules[i] = ('reentrant-guest-values',)
            reentry[i] = dict(entry_rva=pcs[first].rva, last_rva=pcs[last].rva, recipes=row)
        counts.update(address_reentrant_regions=1,address_value_pcs=len(indices),
            address_value_common_path_saved=saving,
            cached_address_instructions_saved=address_saved,
            hoisted_constant_instructions_saved=constant_saved)

    def emit(plan):
        if len(plan) == 6:
            return emit_reentrant(plan)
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

    def select(plan):
        first = plan[1][0]
        plans[first] = plan
        claimed.update((i, first) for i in plan[1])

    def finish():
        if not run: return
        optimized={i:optimize_instruction(bodies[i],fold_memory=False)[0] for i in run}
        plan_of=lambda indices:(reentrant and reentrant_plan(indices,optimized)) or candidate(indices,optimized)
        whole=plan_of(tuple(run))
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
                   if hi-lo>=2 and (plan:=plan_of(tuple(run[lo:hi]))) is not None]
            saved=sum(plan[0] for plan in plans)
            if saved>best_saved:
                best,best_saved=plans,saved
        for plan in best: select(plan)
        if len(best)>1: partitioned.update(plan[1][0] for plan in best)
        run.clear()

    def plain(i):
        pc = pcs[i]
        result = results.get(pc.rva)
        return (i not in protected and decoded.get(pc.rva) is not None and result is not None
            and result.control_kind == 'fallthrough' and result.trap_code is None
            and not {'fpscr'} & (result.reads | result.writes)
            and not result.fp_status_commit
            and not any(s.startswith(('bl ','blr ','msr fpcr','msr fpsr')) for s in bodies[i]))

    for i,pc in enumerate(pcs):
        eligible = plain(i) and decoded[pc.rva].control is None and not decoded[pc.rva].conditional
        if pc.rva!=previous or pc.rva in entries or not eligible or len(run)>=4096: finish()
        if eligible: run.append(i)
        previous=pc.rva+pc.size
    finish()

    if reentrant and allocation_entries is not None:
        cfg = AllocationCFG.build(pcs, bodies, results, decoded, allocation_entries)

        def finish_cfg():
            if len(run) > 1 and any(i in cfg.branches or i in cfg.predicates for i, _, _ in run):
                for part in cfg.partition(run, pcs):
                    indices = tuple(i for i, _, _ in part)
                    if (len(indices) < 2 or indices[0] in cfg.branches
                            or not any(i in cfg.branches or i in cfg.predicates for i in indices)):
                        continue
                    optimized = {i: optimize_instruction(bodies[i], fold_memory=False)[0]
                                 for i in indices}
                    labels = {i: f'.Lg_{pcs[i].rva:08x}' for i in indices}
                    plan = reentrant_plan(indices, optimized, labels=labels)
                    if plan is not None:
                        select(plan)
                        cfg_plans.add(indices[0])
            run.clear()

        previous = None
        for i, pc in enumerate(pcs):
            instruction = decoded.get(pc.rva)
            target = cfg.branches.get(i)
            eligible = (pc.isa == 'A32' and i not in protected and i not in claimed
                        and (target is not None and target > pc.rva
                             or plain(i) and instruction.control is None
                             and (not instruction.conditional or i in cfg.predicates)))
            if pc.rva != previous or pc.rva in cfg.entries or not eligible or len(run) >= 4096:
                finish_cfg()
            if eligible:
                run.append((i, (), ()))
            previous = pc.rva + pc.size
        finish_cfg()

        def try_loop(part, header, latch):
            indices = tuple(i for i, _, _ in part)
            first, last = indices[0], indices[-1]
            replaced = {claimed[i] for i in indices if i in claimed}
            if any(start < first or plans[start][1][-1] > last or len(plans[start]) != 6
                   for start in replaced):
                return False
            optimized = {i: tuple(code for line in optimize_instruction(bodies[i], fold_memory=False)[0]
                                  if (code := instruction_code(line))) for i in indices}
            predicates = cfg.predicates.intersection(indices)
            if any(not guarded_fragment(optimized[i], decoded[pcs[i].rva]) for i in predicates):
                return False
            cached, setup, address_saved = cache_loop_addresses(
                optimized, results, pcs, branches=cfg.branches, predicates=predicates)
            if not setup:
                return False
            hot = [(*setup, *cached[first]), *(cached[i] for i in indices[1:])]
            local = {i: local_cost(pcs[i], bodies[i], results.get(pcs[i].rva)) for i in indices}
            baseline = dict(local)
            for start in replaced:
                old = plans[start]
                baseline.update((i, count_instructions(body))
                                for i, body in zip(old[1], old[2], strict=True))
            cost = dict(zip(indices, map(count_instructions, hot), strict=True))
            # Reuse on the cycle itself must improve. A tie across the entire
            # span can still pay if the work moved before the loop header.
            if (sum(cost.values()) > sum(baseline.values())
                    or sum(cost[i] for i in range(header, latch+1))
                    >= sum(baseline[i] for i in range(header, latch+1))):
                return False
            recipes = reentry_recipes(hot, f'.Lge_{pcs[last].rva:08x}')
            if recipes is None:
                counts['address_reentry_rejections'] += 1
                return False
            for start in replaced:
                del plans[start]
            select((sum(local.values())-sum(cost.values()), indices, hot, recipes, address_saved, 0))
            loop_plans.add(first)
            return True

        def finish_loops():
            if any(cfg.branches.get(i, pcs[i].rva+4) <= pcs[i].rva for i, _, _ in run):
                for part in cfg.partition(run, pcs):
                    positions = {pcs[i].rva: i for i, _, _ in part}
                    backedges = [(positions[target], i) for i, _, _ in part
                                 if (target := cfg.branches.get(i, pcs[i].rva+4)) <= pcs[i].rva]
                    if backedges:
                        header = min(start for start, _ in backedges)
                        latch = max(end for _, end in backedges)
                        try_loop(part, header, latch)
            run.clear()

        previous = None
        for i, pc in enumerate(pcs):
            instruction = decoded.get(pc.rva)
            eligible = (pc.isa == 'A32' and i not in protected
                        and (i in cfg.branches or plain(i) and instruction.control is None
                             and (not instruction.conditional or i in cfg.predicates)))
            if pc.rva != previous or pc.rva in cfg.entries or not eligible or len(run) >= 4096:
                finish_loops()
            if eligible:
                run.append((i, (), ()))
            previous = pc.rva+pc.size
        finish_loops()

    for first, plan in sorted(plans.items()):
        emit(plan)
        if first in loop_plans:
            counts.update(address_loop_reentrant_regions=1, address_loop_reentrant_pcs=len(plan[1]))
        if first in cfg_plans or first in loop_plans:
            counts.update(address_cfg_reentrant_regions=1, address_cfg_reentrant_pcs=len(plan[1]))
        if first in partitioned and first not in loop_plans:
            counts['address_lifetime_partitions'] += 1
    return tuple(output),rules,regions,reentry,dict(counts)

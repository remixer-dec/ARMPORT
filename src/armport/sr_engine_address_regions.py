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
                                  cache_loop_addresses, cache_literal_addresses, literal_load_address)
from .sr_engine_values import hoist_region_constants
from .sr_engine_local import local_instruction_cost
from .sr_engine_labels import clone_private_labels, cold_branch, line_size
from .sr_range_optimizer import count_instructions
from .sr_instruction_optimizer import instruction_code, optimize_instruction
from .sr_engine_remat import reentry_recipes
from .sr_engine_cfg import AllocationCFG, guarded_fragment


def lower_address_regions(pcs,bodies,results,decoded,entries,protected=(),*,routing_cost=1,
                          local_cost=local_instruction_cost,reentrant=False,allocation_entries=None,
                          patchable_pcs=frozenset(),loop_addresses=True):
    output,rules,regions,reentry,counts=list(bodies),{},{},{},Counter()
    plans, claimed = {}, {}
    partitioned, cfg_plans, loop_plans = set(), set(), set()
    guarded_loops = {}
    run=[]
    previous=None

    def candidate(indices, optimized, literals):
        first = indices[0]
        rewritten = {i: optimized[i] for i in indices}
        rewritten, literal_setup, literal_saved = cache_literal_addresses(rewritten, literals)
        rewritten,address_setup,address_saved=cache_region_addresses(
            rewritten,results,pcs,region_cold_label(pcs[first].rva, 'address'))
        address_setup = (*literal_setup, *address_setup)
        address_saved += literal_saved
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

    def fast(i):
        return f'.Lsr_address_fast_{pcs[i].rva:08x}'

    def cold(i):
        return region_cold_label(pcs[i].rva, 'address')

    def reentrant_plan(indices, optimized, literals=None, *, labels=None):
        if any(pcs[index].isa != 'A32' for index in indices):
            return None
        first = indices[0]
        rewritten = {i: optimized[i] for i in indices}
        rewritten, literal_setup, literal_saved = cache_literal_addresses(rewritten, literals or {})
        rewritten,address_setup,address_saved=cache_region_addresses(
            rewritten,results,pcs,None,labels=labels)
        address_setup = (*literal_setup, *address_setup)
        address_saved += literal_saved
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

    def emit(plan, targets):
        if len(plan) == 6:
            return emit_reentrant(plan)
        saving, indices, cloned, address_setup, address_saved, constant_setup, constant_saved=plan
        first,last=indices[0],indices[-1]
        guard=patchable_region_guard(pcs[first].rva)
        destinations = {pcs[i].rva: i for i in indices} if targets else {}
        for pos,i in enumerate(indices):
            following=indices[pos+1] if i!=last else None
            next_label=(fast(following) if following is not None
                        else f'.Lge_{pcs[i].rva:08x}')
            setup=(*guard,*address_setup,*constant_setup) if i==first else ()
            hot_body, original = cloned[i], tuple(bodies[i])
            if targets and i in targets:
                target = targets[i]
                label = f'.Lg_{target:08x}'
                hot_body = tuple(line.replace(label, fast(destinations[target])) for line in hot_body)
                original = tuple(line.replace(label, cold(destinations[target])) for line in original)
            if following is not None:
                original = (*original, f'b {cold(following)}')
            metadata = patchable_region_metadata(pcs[i], pcs[first], pcs[last])
            output[i]=(*setup,fast(i)+':',*hot_body,f'b {next_label}',metadata['cold_symbol']+':',cold(i)+':',*original)
            if targets:
                rules[i] = ('cached-loop-addresses',)
                metadata['control_flow'] = True
            else:
                rules[i] = ('cached-guest-values',)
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
        literals = {i: literal for i, body in optimized.items()
                    if (literal := literal_load_address(body, decoded[pcs[i].rva])) is not None}
        plan_of=lambda indices: ((reentrant and reentrant_plan(indices, optimized, literals))
                                 or candidate(indices, optimized, literals))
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

        if loop_addresses:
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
                    optimized, results, pcs, branches=cfg.branches, predicates=predicates, reentrant=True)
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

    def try_guarded_loop(part):
        indices = tuple(i for i, _, _ in part)
        first, last = indices[0], indices[-1]
        replaced = {claimed[i] for i in indices if i in claimed}
        if any(start < first or plans[start][1][-1] > last for start in replaced):
            return
        optimized = {i: tuple(code for line in optimize_instruction(bodies[i], fold_memory=False)[0]
                              if (code := instruction_code(line))) for i in indices}
        predicates = cfg.predicates.intersection(indices)
        if any(not guarded_fragment(optimized[i], decoded[pcs[i].rva]) for i in predicates):
            return
        rewritten, setup, address_saved = cache_loop_addresses(
            optimized, results, pcs, branches=cfg.branches, predicates=predicates)
        if not setup:
            return
        before = sum(local_cost(pcs[i], bodies[i], results[pcs[i].rva]) for i in indices)
        after = (PATCHABLE_REGION_GUARD_WORDS + len(setup) + routing_cost*len(indices)
                 + sum(count_instructions(body) for body in rewritten.values()))
        # Compare the first linear traversal with the selected straight-line
        # layout. Backedges skip the guard and one-time setup.
        saving = before - after
        prior_saving = sum(plans[start][0] for start in replaced)
        if saving <= prior_saving:
            return
        cloned = {i: clone_private_labels(body, '_address_fast') for i, body in rewritten.items()}
        if any(body is None for body in cloned.values()):
            return
        # A short conditional backedge may cross the interleaved cold copy
        # if the whole owner cannot be outlined. Allow both routes, a cold
        # conditional expansion, and two coverage probes (up to 80 bytes
        # each in sr_coverage_fn) at every member PC.
        size = 4*(len(setup) + 1) + (12 + 2*80)*len(indices)
        for i in indices:
            for line in (*cloned[i], *bodies[i]):
                width = line_size(line)
                if width is None:
                    return
                size += width + (4 if cold_branch(line) else 0)
        if size >= 1 << 20:
            return
        for start in replaced:
            del plans[start]
        select((saving, indices, cloned, setup, address_saved, (), 0))
        guarded_loops[first] = saving - prior_saving + PATCHABLE_REGION_GUARD_WORDS + len(setup)

    def finish_guarded_loops():
        if any(cfg.branches.get(i, pcs[i].rva+4) <= pcs[i].rva for i, _, _ in run):
            for part in cfg.partition(run, pcs):
                positions = {pcs[i].rva: at for at, (i, _, _) in enumerate(part)}
                backedges = [(positions[target], at) for at, (i, _, _) in enumerate(part)
                             if (target := cfg.branches.get(i, pcs[i].rva+4)) <= pcs[i].rva]
                if backedges:
                    first = min(start for start, _ in backedges)
                    last = max(end for _, end in backedges)
                    cycle = part[first:last+1]
                    if cfg.closed(cycle, pcs):
                        try_guarded_loop(cycle)
        run.clear()

    if not reentrant and loop_addresses and any(pc.isa == 'A32' and (insn := decoded.get(pc.rva)) is not None
           and insn.control is not None and insn.control.kind == 'branch'
           and insn.control.target is not None and insn.control.target.address <= insn.address
           for pc in pcs):
        cfg = AllocationCFG.build(pcs, bodies, results, decoded,
                                  entries if allocation_entries is None else allocation_entries)
        previous = None
        for i, pc in enumerate(pcs):
            instruction = decoded.get(pc.rva)
            eligible = (pc.isa == 'A32' and i not in protected and i not in patchable_pcs
                        and (i in cfg.branches or (plain(i) and instruction.control is None
                             and (not instruction.conditional or i in cfg.predicates)
                             and results[pc.rva].memory_effects <= {'none', 'read', 'write'})))
            if pc.rva != previous or pc.rva in cfg.entries or not eligible or len(run) >= 4096:
                finish_guarded_loops()
            if eligible:
                run.append((i, (), ()))
            previous = pc.rva + pc.size
        finish_guarded_loops()

    for first, plan in sorted(plans.items()):
        emit(plan, cfg.branches if first in guarded_loops else None)
        if first in guarded_loops:
            counts.update(address_loop_regions=1, address_loop_pcs=len(plan[1]),
                          address_loop_cycle_instructions_saved=guarded_loops[first])
        if first in loop_plans:
            counts.update(address_loop_reentrant_regions=1, address_loop_reentrant_pcs=len(plan[1]))
        if first in cfg_plans or first in loop_plans:
            counts.update(address_cfg_reentrant_regions=1, address_cfg_reentrant_pcs=len(plan[1]))
        if first in partitioned and first not in loop_plans and first not in guarded_loops:
            counts['address_lifetime_partitions'] += 1
    return tuple(output),rules,regions,reentry,dict(counts)

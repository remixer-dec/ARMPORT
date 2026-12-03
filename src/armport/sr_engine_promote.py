"""Source-ordered low-lane allocation through scalar code and closed local CFGs.

Fast and cold fragments have independent source-PC map intervals. A single
entry guard selects the path; cold fragments can be outlined after allocation
to let the hot fragments fall through. Loads, stores and alignment traps keep
their original order and source-PC attribution. This is a construction pass;
independent observation and structural admission remain mandatory.
"""
from collections import Counter
import re

from .sr_engine_ir import (
    PATCHABLE_REGION_GUARD_WORDS, _overlap, _EXTRACT, _INSERT, patchable_region_guard, patchable_region_metadata,
    region_cold_label,
)
from .sr_engine_lanes import (_shape, rewrite_scalar_region, future_home_uses,
                              optimize_scalar_fragments)
from .sr_engine_registers import lane_layout
from .sr_range_optimizer import count_instructions
from .sr_fp_status_asm import fp_status_lines
from .sr_fp_liveness import _EXACT_SCALAR
from .sr_instruction_optimizer import optimize_instruction
from .sr_engine_cfg import AllocationCFG
from .sr_engine_compare import apsr_observer, forward_compare_flags
from .sr_engine_local import local_instruction_cost
from .sr_engine_remat import reentry_recipes

_GPR = re.compile(r'\b([wx])(14|16|17)\b')
_LOCAL = re.compile(r'\.L[A-Za-z0-9_]+')


def _reserve_maps(lines):
    """Keep x14/x17 stable; scratch x16 has no guest architectural home."""
    used = {int(match[2]) for line in lines for match in _GPR.finditer(line.partition('//')[0])}
    if 16 in used or {14, 17} <= used:
        return None
    output = []
    for line in lines:
        code, marker, comment = line.partition('//')
        output.append(_GPR.sub(lambda m: m[1]+'16', code)+marker+comment)
    return tuple(output)


def lower_promoted(pcs, bodies, results, decoded, entries, protected=(), *,
                   patch_safe=False, region_metadata=None, lazy_status=False, routing_cost=1,
                   allocation_entries=None, compare_members=True, local_cost=local_instruction_cost,
                   reentrant=False):
    """Compare straight-line and closed-CFG layouts at their complete cost."""
    options = dict(patch_safe=patch_safe, lazy_status=lazy_status, routing_cost=routing_cost,
                   compare_members=compare_members, local_cost=local_cost, reentrant=reentrant)
    straight_regions = {}
    straight = _lower_promoted(pcs,bodies,results,decoded,entries,protected,
                              region_metadata=straight_regions,**options)
    chosen, metadata = straight, straight_regions
    cfg = (AllocationCFG.build(pcs, bodies, results, decoded,
           entries if allocation_entries is None else allocation_entries) if patch_safe else None)
    if cfg is not None and (cfg.branches or cfg.predicates):
        cfg_regions = {}
        cfg_plan = _lower_promoted(pcs,bodies,results,decoded,
            cfg.entries,protected,region_metadata=cfg_regions,cfg=cfg,**options)
        def score(plan):
            counts = plan[2]
            return (counts.get('promoted_common_path_saved', 0),
                    counts.get('promoted_reentrant_pcs', 0))
        if score(cfg_plan) > score(straight):
            chosen, metadata = cfg_plan, cfg_regions
    if patch_safe:
        from .sr_engine_addresses import address_lifetime_entries
        lifetime_entries = address_lifetime_entries(pcs, bodies, results, decoded) - set(entries)
        if lifetime_entries:
            lifetime_regions = {}
            lifetime_plan = _lower_promoted(pcs, bodies, results, decoded,
                set(entries) | lifetime_entries, protected,
                region_metadata=lifetime_regions, **options)
            if lifetime_plan[2].get('promoted_common_path_saved', 0) > chosen[2].get('promoted_common_path_saved', 0):
                lifetime_plan[2]['address_lifetime_allocation_boundaries'] = len(lifetime_entries)
                chosen, metadata = lifetime_plan, lifetime_regions
    if region_metadata is not None:
        region_metadata.update(metadata)
    return chosen


def _lower_promoted(pcs, bodies, results, decoded, entries, protected=(), *,
                    patch_safe=False, region_metadata=None, lazy_status=False, routing_cost=1,
                    cfg=None, compare_members=True, local_cost=local_instruction_cost,
                    reentrant=False):
    output, rules, taken = list(bodies), {}, set(protected)
    counts = Counter()
    run = []
    run_homes = set()
    previous = None
    status = fp_status_lines()
    branches = cfg.branches if cfg is not None else {}
    predicates = cfg.predicates if cfg is not None else frozenset()
    leaders = cfg.leaders if cfg is not None else frozenset()

    def finish():
        if not run:
            return
        counts['promotion_candidate_runs'] += 1
        if cfg is not None and not cfg.closed(run, pcs):
            counts['promotion_candidate_open_cfg'] += 1
            parts = cfg.partition(run,pcs)
            for part in parts:
                run[:] = part
                finish()
            run.clear();run_homes.clear();return
        uses = Counter(home for _index, _lines, steps in run
                       for kind, _dest, _reads, home in steps if kind in {'extract', 'insert'})
        future_uses = future_home_uses(run)
        # Mixed S/D values use one canonical D home. Low S reads address its
        # low lane directly; high S reads extract a lane, and S writes insert
        # one lane without destroying its sibling. Descriptors stay disjoint.
        canonical = {home: ((home[0],'d',home[2]//2)
            if home[1]=='s' and (home[0],'d',home[2]//2) in uses else home) for home in uses}
        weights = Counter()
        for home, number in uses.items():
            weights[canonical[home]] += number
        # Repeated textual reads can already hit the disposable cache. Rank
        # homes by the moves that actually survive a write-through allocation
        # as well as raw uses, so frequently written values are not crowded
        # out by cheap cached reads. Keep the cheaper complete layout.
        traffic, probe_cache = Counter(), {}
        for _index, lines, _steps in run:
            if pcs[_index].rva in leaders or _index in predicates:probe_cache.clear()
            probe = rewrite_scalar_region(lines, probe_cache, tuple(range(16,32)),
                                          future_uses=future_uses[_index])
            if probe is None:
                traffic.clear()
                break
            for line in probe[0]:
                extract, insert = _EXTRACT.fullmatch(line), _INSERT.fullmatch(line)
                home = ((int(extract[3]),extract[1],int(extract[4])) if extract else
                        (int(insert[1]),insert[2],int(insert[3])) if insert else None)
                if home is not None:
                    traffic[canonical.get(home,home)] += 1
            if _index in predicates:probe_cache.clear()
        rankings = [sorted((home for home in weights if weights[home]>2),
                           key=lambda home: (-weights[home], home))]
        if traffic:
            rankings.append(sorted((home for home in weights if weights[home]>2),
                                   key=lambda home: (-traffic[home], -weights[home], home)))
        # Compare mixed aliases in both representations. Canonical D homes
        # avoid double assembly; split S homes avoid a lane insertion on every
        # scalar write and extraction on every high-lane read. The complete
        # emitted cost below, including descriptors and retirement, decides.
        mixed = {home for home in uses if home[1] == 'd'
                 and any(alias in uses for alias in
                         ((home[0], 's', 2*home[2]), (home[0], 's', 2*home[2]+1)))}
        if patch_safe and mixed:
            split_weights = Counter()
            for home, number in uses.items():
                if home in mixed:
                    for lane in (2*home[2], 2*home[2]+1):
                        split_weights[home[0], 's', lane] += number
                else:
                    split_weights[home] += number
            rankings.append(sorted((home for home in split_weights if split_weights[home]>2),
                                   key=lambda home: (-split_weights[home], home)))
        status_count = sum(sum(lines[at:at+len(status)] == status
            for at in range(len(lines)-len(status)+1)) for _index, lines, _steps in run)
        if not uses:
            counts['promotion_candidate_no_homes_or_status'] += 1
            run.clear(); run_homes.clear()
            return
        if status_count:
            commit = (('mov w11, #1', 'str w11, [x15, #12]')
                      if lazy_status else (*status, 'str wzr, [x15, #12]'))
        else:
            # Do not invent pending FP arithmetic in a memory-only region.
            commit = ('ldr w11, [x15, #12]', 'and w11, w11, #1', 'str w11, [x15, #12]')
        writes = {home for _, _, steps in run
                  for kind, _, _, home in steps if kind == 'insert'}
        first, last = run[0][0], run[-1][0]
        best = reentry_plan = None
        cfg_reentry = cfg is not None and first not in branches
        loop = cfg_reentry and any(branches[i] <= pcs[i].rva for i, _, _ in run if i in branches)
        labels = {i: f'.Lg_{pcs[i].rva:08x}' for i, _, _ in run} if cfg is not None else None
        # Register pressure is a property of the complete data flow. Evaluate
        # every bounded prefix, including all sixteen homes when no local
        # temporaries are needed; never reserve half the file unconditionally.
        layouts = sorted({tuple(sorted(order[:size])) for order in rankings
                          for size in range(1,min(16,len(order))+1)},key=lambda homes:(len(homes),homes))
        if patch_safe and (cfg is None or reentrant and cfg_reentry):
            # A disposable write-through cache needs no signal descriptors or
            # entry/exit lane copies. Consider it even when no individual home
            # has enough traffic to justify a fixed register assignment.
            layouts.insert(0, ())
        for selected in layouts:
            size = len(selected)
            written = {home for home in selected if any(_overlap(home, write) for write in writes)}
            assignment, setup, stores = (lane_layout(selected, written_homes=written,
                preserve_status=status_count==0) if selected else ({}, (), ()))
            pool = tuple(range(16+size, 32))
            rewritten, cache, removed, diagnostics = {}, {}, 0, Counter()
            for index, lines, _steps in run:
                if pcs[index].rva in leaders or index in predicates:cache.clear()
                outcome = rewrite_scalar_region(lines, cache, pool,
                    fixed_homes=assignment, future_uses=future_uses[index],
                    direct_low_lanes=patch_safe, diagnostics=diagnostics)
                if outcome is None:
                    counts['promotion_layout_pressure_rejections'] += 1
                    break
                body, saved = outcome
                removed += saved
                fast, at = [], 0
                while at < len(body):
                    if selected and body[at:at+len(status)] == status:
                        at += len(status)
                    else:
                        fast.append(body[at])
                        at += 1
                from .sr_engine_labels import clone_private_labels
                rewritten[index] = clone_private_labels(fast,'_promoted')
                if rewritten[index] is None:break
                if index in predicates:cache.clear()
            else:
                if patch_safe:
                    rewritten, combinations = optimize_scalar_fragments(
                        rewritten, assignment.values(), labels=labels)
                    diagnostics['promoted_dead_lane_loads_folded'] += combinations.get('lane-load', 0)
                    diagnostics['promoted_dead_lane_stores_folded'] += combinations.get('lane-store', 0)
                    rewritten, fused = forward_compare_flags([i for i, _, _ in run], rewritten,
                        pcs, decoded, barriers=frozenset(i for i, _, _ in run if i in branches
                            or i in predicates or pcs[i].rva in leaders))
                    diagnostics['promoted_compare_observers_fused'] += fused
                address_setup, address_saved, constant_setup, constant_saved = (), 0, (), 0
                if patch_safe:
                    from .sr_engine_addresses import cache_region_addresses
                    from .sr_engine_values import hoist_region_constants
                    if (reentrant and not written and (not selected or not status_count)
                            and (cfg is None or cfg_reentry)
                            and region_metadata is not None
                            and all(pcs[index].isa == 'A32' for index, _, _ in run)
                            and not diagnostics['promoted_compare_observers_fused']):
                        # Read-only fixed lanes and write-through both keep
                        # guest homes exact. Neither may carry fused NZCV.
                        cached, cached_setup, cached_saved = cache_region_addresses(
                            dict(rewritten), results, pcs, None, labels=labels)
                        folded, folded_setup, folded_saved = hoist_region_constants(
                            {**cached, -1: cached_setup})
                        folded.pop(-1)
                        indices = [index for index, _, _ in run]
                        hot = [(*setup, *cached_setup, *folded_setup, *folded[indices[0]]),
                               *(folded[index] for index in indices[1:])]
                        recipes = reentry_recipes(hot,
                                                  f'.Lge_{pcs[indices[-1]].rva:08x}')
                        if recipes is None:
                            counts['promotion_reentry_rejections'] += 1
                        else:
                            cost = sum(count_instructions(body) for body in hot)
                            if reentry_plan is None or cost < reentry_plan[0]:
                                reentry_plan = (cost, hot, recipes, removed, Counter(diagnostics),
                                             cached_saved, folded_saved, len(selected))
                    if cfg is not None and not selected:
                        continue  # The guarded CFG path keeps its existing layout contract.
                    # Address reuse depends on this layout's live temporaries.
                    # Price it before choosing: a cheaper lane-only candidate
                    # can otherwise hide a more profitable complete region.
                    rewritten, address_setup, address_saved = cache_region_addresses(
                        rewritten, results, pcs, region_cold_label(pcs[first].rva, 'promoted'))
                    rewritten, constant_setup, constant_saved = hoist_region_constants(
                        {**rewritten, -1: address_setup})
                    rewritten.pop(-1)
                counts['promotion_layouts_constructed'] += 1
                candidate_cost = (len(setup)+len(stores)+len(address_setup)+len(constant_setup)
                                  +(count_instructions(commit) if selected and (written or status_count) else 0)
                                  +sum(count_instructions(body) for body in rewritten.values()))
                if best is None or candidate_cost < best[0]:
                    best = (candidate_cost, selected, setup, stores, rewritten, removed, diagnostics,
                            address_setup, address_saved, constant_setup, constant_saved)
        if reentry_plan is not None:
            before = sum(local_cost(pcs[index], bodies[index], results.get(pcs[index].rva))
                         for index, _, _ in run)
            cost, hot, recipes, removed, diagnostics, address_saved, constant_saved, readonly = reentry_plan
            if cost < before:
                for (index, _lines, _steps), body, row in zip(run, hot, recipes):
                    output[index] = tuple(body)
                    rules[index] = ('reentrant-low-lanes',)
                    # Not a cold-copy region: the caller moves this to
                    # Lowering.reentry once a complete plan is selected.
                    region_metadata[index] = {'reentry': dict(
                        entry_rva=pcs[first].rva, last_rva=pcs[last].rva, recipes=row)}
                    taken.add(index)
                counts.update(promoted_reentrant_regions=1, promoted_pcs=len(run),
                    promoted_reentrant_pcs=len(run),
                    promoted_lane_moves_removed=removed, promoted_common_path_saved=before-cost,
                    cached_address_instructions_saved=address_saved,
                    hoisted_constant_instructions_saved=constant_saved)
                if cfg_reentry and any(i in branches or i in predicates for i, _, _ in run):
                    counts.update(promoted_cfg_reentrant_regions=1, promoted_cfg_reentrant_pcs=len(run))
                if loop:
                    counts.update(promoted_loop_reentrant_regions=1, promoted_loop_reentrant_pcs=len(run))
                if readonly:
                    counts.update(promoted_reentrant_readonly_homes=readonly,
                                  promoted_reentrant_readonly_pcs=len(run))
                counts.update(diagnostics)
                run.clear(); run_homes.clear()
                return
        if best is None:
            counts['promotion_candidate_no_register_layout'] += 1
            run.clear(); run_homes.clear()
            return
        (_, homes, prologue, epilogue, rewritten, removed, diagnostics,
         address_setup, address_saved, constant_setup, constant_saved) = best
        written = {home for home in homes if any(_overlap(home, write) for write in writes)}
        before = sum(local_cost(pcs[index], bodies[index], results.get(pcs[index].rva))
                     if patch_safe else count_instructions(bodies[index]) for index, _, _ in run)
        if not homes or not (written or status_count):
            # Write-through and status-free read-only caches leave the
            # context unchanged, so there is no private state to retire.
            commit = ()
        guard_cost = PATCHABLE_REGION_GUARD_WORDS if patch_safe else 4
        after = (guard_cost+len(address_setup)+len(constant_setup)+len(prologue)+len(epilogue)+count_instructions(commit)+routing_cost*len(run)
                 +sum(count_instructions(body) for body in rewritten.values()))
        if after >= before:
            counts['promotion_candidate_unprofitable'] += 1
            run.clear(); run_homes.clear()
            return
        def fast_label(index):
            return f'.Lsr_promoted_{pcs[index].rva:08x}'
        def cold_label(index):
            return region_cold_label(pcs[index].rva, 'promoted')
        branch_count = sum(i in branches for i,_,_ in run)
        predicate_count = sum(i in predicates for i,_,_ in run)
        targets = {f'.Lg_{pcs[j].rva:08x}':(fast_label(j),cold_label(j)) for j,_,_ in run}
        def retarget(lines, path):
            return tuple(_LOCAL.sub(lambda m:targets[m[0]][path] if m[0] in targets else m[0],line)
                         for line in lines)
        for offset, (index, _lines, _steps) in enumerate(run):
            fast, cold = list(rewritten[index]), tuple(bodies[index])
            if cfg is not None:
                fast=list(retarget(fast,0));cold=retarget(cold,1)
            if index == first:
                guard = (patchable_region_guard(pcs[first].rva)
                         if patch_safe else
                         ('mrs x11, fpcr', 'movz w12, #0x9f00', 'and w11, w11, w12',
                          f'cbnz w11, {cold_label(first)}'))
                setup = (*guard, *address_setup, *constant_setup, *prologue)
            else:
                setup = ()
            if index == last:
                fast.extend((*epilogue, *commit, f'b .Lge_{pcs[last].rva:08x}'))
            else:
                following = run[offset+1][0]
                fast.append(f'b {fast_label(following)}')
                cold = (*cold, f'b {cold_label(following)}')
            metadata = patchable_region_metadata(pcs[index], pcs[first], pcs[last]) if patch_safe else None
            cold_alias = (metadata['cold_symbol']+':',) if metadata is not None else ()
            output[index] = (*setup, fast_label(index)+':', *fast,
                             *cold_alias, cold_label(index)+':', *cold)
            if metadata is not None and region_metadata is not None:
                region_metadata[index] = metadata
                if branch_count or predicate_count:
                    region_metadata[index]['control_flow'] = True
            rules[index] = ('source-ordered-low-lanes',) + (
                ('write-through-fp-registers',) if not homes else ())
            taken.add(index)
        counts.update(promoted_regions=1, promoted_pcs=len(run), promoted_homes=len(homes),
            promoted_readonly_writebacks_removed=sum(home not in written for home in homes),
            promoted_signal_lane_descriptors=len(written),
            promoted_lane_moves_removed=removed,
            promoted_status_commits_removed=max(0,status_count-(0 if lazy_status else 1)) if homes else 0,
            promoted_common_path_saved=before-after)
        if not homes:
            counts['write_through_regions'] += 1
            counts['write_through_pcs'] += len(run)
        counts.update(diagnostics)
        counts['promoted_split_double_homes'] += sum(
            (home[0], 's', 2*home[2]) in homes and (home[0], 's', 2*home[2]+1) in homes
            for home in mixed)
        if branch_count or predicate_count:
            counts['promoted_cfg_regions'] += 1
            counts['promoted_cfg_branches'] += branch_count
            counts['promoted_cfg_predicates'] += predicate_count
        if not status_count:
            counts['promoted_memory_only_regions'] += 1
        counts['cached_address_instructions_saved'] += address_saved
        counts['hoisted_constant_instructions_saved'] += constant_saved
        run.clear(); run_homes.clear()

    def compare_observer(index):
        # VMRS APSR_nzcv joins only directly after a member compare, where
        # the fast path can reuse that compare's flags (see sr_engine_compare).
        return (compare_members and apsr_observer(decoded.get(pcs[index].rva)) and bool(run)
                and run[-1][0] == index-1 and pcs[index].rva not in entries
                and decoded[pcs[index-1].rva].mnemonic in {'vcmp', 'vcmpe'})

    def status_free_compare(index):
        # A compare publishes only FPSCR.NZCV once proved-dead cumulative
        # status is stripped; its operands can then use cached scalars.
        instruction = decoded[pcs[index].rva]
        return (compare_members and instruction.mnemonic in {'vcmp', 'vcmpe'} and not instruction.conditional
                and not any('fpsr' in line for line in bodies[index]))

    for index, pc in enumerate(pcs):
        result, instruction = results.get(pc.rva), decoded.get(pc.rva)
        branch = index in branches
        eligible = (index not in taken and result is not None and instruction is not None
            and (branch or ((not instruction.conditional or index in predicates) and instruction.control is None))
            and (branch or result.control_kind == 'fallthrough') and result.trap_code is None
            and result.memory_effects <= {'none', 'read', 'write'}
            and (instruction.mnemonic not in {'vpush', 'vpop', 'vmrs', 'vmsr'}
                 or compare_observer(index))
            and (not instruction.mnemonic.startswith('v')
                 or instruction.mnemonic in _EXACT_SCALAR
                 or instruction.mnemonic in {'vmov', 'vldr', 'vstr', 'vldmia', 'vldmdb', 'vstmia', 'vstmdb'}
                 or compare_observer(index) or status_free_compare(index))
            and not any(line.startswith(('msr fpcr', 'msr fpsr', 'bl ', 'blr ')) for line in bodies[index]))
        lines = _reserve_maps(bodies[index]) if eligible else None
        steps = _shape(lines) if lines is not None else None
        new_homes = {step[3] for step in steps or () if step[3] is not None}
        if pc.rva != previous or pc.rva in entries or steps is None or len(run) >= 4096:
            finish()
        if steps is not None:
            run.append((index, lines, steps))
            run_homes.update(new_homes)
        previous = pc.rva+pc.size
    finish()
    return tuple(output), rules, dict(counts)

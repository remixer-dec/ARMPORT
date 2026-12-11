"""Opt-in cross-instruction lowering; ordinary emission remains unchanged.

Faulting paths retain guest writes in architectural homes. Closed arithmetic
regions can publish a register layout for observation-time reconstruction.
SIMD groups retain a scalar path for enabled FP traps and reject dependencies.
Memory widening stays inside one host page, with the original transfer on the
cross-page path, so partial faults keep their original execution order.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import replace
from itertools import chain

from .sr_emission_options import EmissionOptions
from .sr_engine_ir import Lowering, common_path_savings, scalar_graph_lookup, simd_schedule_score
from .sr_engine_labels import cold_branch, line_size
from .sr_engine_local import local_instruction_cost, lower_instructions
from .sr_range_optimizer import count_instructions

PATCHABLE_REGION_VERSION = 'region-v2'


def lowering_contract(version, *, legacy_region_guard=False):
    if version == PATCHABLE_REGION_VERSION:
        return dict(schema=('armport_patchable_regions_v1' if legacy_region_guard
                            else 'armport_patchable_regions_v2'), pc_bodies_independent=False,
                    cold_pc_bodies_independent=True, source_pc_boundaries=True,
                    shared_state='signal-described-fp-lanes',
                    patch_policy=('deoptimize-all-regions' if legacy_region_guard
                                  else 'deoptimize-touched-regions'))
    return dict(schema='armport_instruction_v2_pc_local_v1', pc_bodies_independent=True,
                source_pc_boundaries=True, shared_state='none')


def valid_lowering_contract(version, contract):
    return version in {'instruction-v2', PATCHABLE_REGION_VERSION} and (
        contract == lowering_contract(version)
        or contract == lowering_contract(version, legacy_region_guard=True))


def lower_composed_instructions(pcs, bodies, results, *, entries=frozenset()):
    """Reduce individual bodies while retaining complete architectural status.

    Interior patches can enter any PC and clobber scratch registers. A shared
    FP guard or deferred status therefore cannot use the independent-PC patch
    contract. Keep every ordinary commit in this local lowering version.
    """
    from .sr_instruction_optimizer import optimize_instruction
    local = lower_instructions(pcs, bodies, results)
    output, rows, counts = [], [], Counter(local.counts)
    for pc, body, rules in zip(pcs, local.bodies, local.rules, strict=True):
        rules = list(rules)
        if pc.rva in results:
            rewritten, applied = optimize_instruction(body)
            counts['local_static_instructions_saved'] += count_instructions(body)-count_instructions(rewritten)
            counts.update({'local_'+name: number for name, number in applied.items()})
            rules.extend(applied)
            body = rewritten
        output.append(tuple(body))
        rows.append(tuple(rules))
    counts.update(legacy_status_commits_deferred=0,
        legacy_status_guarded_runs=0, legacy_common_path_saved=0)
    return Lowering(tuple(output), tuple(rows), dict(sorted(counts.items())))


def _unallocated_instruction_cost(pc, body, result):
    """Retain the prior selection alternative; never treat its cost as size."""
    from .sr_instruction_optimizer import optimize_instruction
    return count_instructions(optimize_instruction(body)[0])


def _region_layout_cost(value, *, fixed_width=False):
    """Bound emitted bytes, including literal data and both paths."""
    def size(bodies):
        total = 0
        for line in chain.from_iterable(bodies):
            width = line_size(line)
            if width is None or (fixed_width and line.lstrip().startswith('.p2align ')):
                return None
            # Budget the long form before the final text layout is known.
            total += width + (4 if width == 4 and cold_branch(line) else 0)
        return total

    hot = size(value.bodies)
    cold = size(value.cold_bodies.values())
    return None if hot is None or cold is None else (hot+cold, hot)


def _select_region_layout(plan, reference, strict):
    """Budget a new layout against a current-source prior-selection plan.

    Unknown directives retain the reference. Factories are lazy so historical
    diagnostic snapshots can bypass selection.
    """
    fallback=reference()
    compact_fallback = _compact_region_descriptors(fallback)
    budget = _region_layout_cost(fallback)
    compact_budget = budget if compact_fallback is fallback else _region_layout_cost(compact_fallback)

    def admit(candidate):
        size = budget if candidate is fallback else _region_layout_cost(candidate)
        if budget is None or size is None or any(a > b for a, b in zip(size, budget)):
            return None
        if candidate is fallback:
            return compact_fallback
        compact = _compact_region_descriptors(candidate)
        if compact is not candidate:
            size = _region_layout_cost(compact)
        if compact_budget is not None and size is not None and all(a <= b for a, b in zip(size, compact_budget)):
            return compact
        return None

    if selected := admit(plan):
        return selected
    fallback = admit(strict()) or compact_fallback
    return replace(fallback, counts={**fallback.counts,'region_layout_budget_rejections':1})


def _compact_region_descriptors(plan):
    """Keep region construction costs stable and shorten selected prologues."""
    if not plan.regions:
        return plan
    from .sr_engine_registers import compact_lane_layout
    output = list(plan.bodies)
    total_saved = 0
    for index, region in plan.regions.items():
        if 'guard_symbol' not in region:
            continue
        output[index], saved = compact_lane_layout(output[index])
        total_saved += saved
    if not total_saved:
        return plan
    return replace(plan, bodies=tuple(output), counts={**plan.counts,
                   'lane_descriptor_instructions_saved': total_saved})


def lower_regions(pcs, bodies, results, *, version=PATCHABLE_REGION_VERSION, outline_cold=False,
                  fp_status_unobserved=False, **kwargs):
    """Select and budget complete layouts, including cold code and routing."""
    EmissionOptions(engine_lowering_version=version or "").validate()
    stripped=set()
    if fp_status_unobserved:
        from .sr_guest_optimizations import strip_fp_status
        prepared=[]
        results=dict(results)
        for index,(pc,body) in enumerate(zip(pcs,bodies,strict=True)):
            body,changed=strip_fp_status(body)
            prepared.append(body)
            if changed:
                stripped.add(index)
                if pc.rva in results:
                    results[pc.rva]=replace(results[pc.rva],lines=body,fp_status_commit=())
        bodies=prepared

    constructions = 0
    cost_queries = {}

    def cost_key(pc, body, result):
        effects = None if result is None else (
            result.control_kind, result.trap_code, result.memory_effects)
        return pc.rva, tuple(body), effects

    def memoize_cost(cost):
        cost_cache = {}

        def measure(pc, body, result):
            key = cost_key(pc, body, result)
            if key not in cost_cache:
                cost_cache[key] = cost(pc, body, result)
            return cost_cache[key]
        return measure

    local_cost = kwargs.pop('local_cost', memoize_cost(local_instruction_cost))
    reference_cost = memoize_cost(_unallocated_instruction_cost)

    def observe_cost(pc, body, result):
        body = tuple(body)
        value = local_cost(pc, body, result)
        cost_queries[cost_key(pc, body, result)] = pc, body, result, value
        return value

    vector_candidates = None
    compacted_cold = {}

    def construct(options):
        def lower(routing_cost):
            nonlocal constructions, vector_candidates
            if vector_candidates is None:
                vector_candidates = _prepare_vector_candidates(
                    pcs, bodies, results, options.get('decoded') or {},
                    options.get('entries', frozenset()), options.get('fp_status_liveness', False))
            constructions += 1
            value = _lower_regions(pcs, bodies, results, vector_candidates=vector_candidates,
                                   **{**options, 'routing_cost': routing_cost})
            from .sr_engine_outline import compact_cold_bodies
            return compact_cold_bodies(pcs, value, bodies, results, compacted_cold)
        if not outline_cold:
            return lower(options.get('routing_cost',1))
        from .sr_engine_outline import outline_cold_fragments
        from .sr_engine_available import shrink_guarded_values, shrink_reentrant_constants
        value=lower(0)
        value=shrink_guarded_values(pcs,value,bodies,results,options.get('decoded') or {},
            options.get('allocation_entries') if options.get('allocation_entries') is not None
            else options.get('entries',()))
        value=outline_cold_fragments(pcs,shrink_reentrant_constants(pcs,value))
        if value.counts.get('outline_distance_rejections'):
            value=outline_cold_fragments(pcs,shrink_reentrant_constants(
                pcs, lower(options.get('routing_cost',1))))
        return value

    def choose(options):
        cost_queries.clear()
        plan = construct({**options, 'local_cost': observe_cost})
        # Without compare producers, equivalent local costs give the same
        # selection and outline decisions.
        compare_members = options.get('compare_members', True) and any(
            instruction.mnemonic in {'vcmp', 'vcmpe'}
            for instruction in (options.get('decoded') or {}).values()
        )
        if not compare_members and all(value == reference_cost(pc, body, result)
                                       for pc, body, result, value in cost_queries.values()):
            return _select_region_layout(plan, lambda: plan, lambda: plan)
        return _select_region_layout(plan,
            lambda: construct({**options, 'compare_members': False, 'local_cost': reference_cost}),
            lambda: (construct({**options, 'compare_members': False, 'local_cost': local_cost})
                     if compare_members else plan))

    plan = choose(kwargs)
    if plan.counts.get('address_loop_regions'):
        # Without a runtime profile, moving work off the backedge must fit
        # within the selected layout without loop reuse, including patch copies.
        reference = choose({**kwargs, 'loop_addresses': False})
        cost = _region_layout_cost(plan, fixed_width=True)
        budget = _region_layout_cost(reference, fixed_width=True)
        if cost is None or budget is None or cost[0] > budget[0]:
            plan = replace(reference, counts={**reference.counts,
                           'address_loop_size_rejections': plan.counts['address_loop_regions']})
    if stripped:
        from .sr_guest_optimizations import FP_UNOBSERVED_RULE
        plan=replace(plan,rules=tuple((*rules,FP_UNOBSERVED_RULE) if i in stripped else rules
                                     for i,rules in enumerate(plan.rules)))
    return replace(plan, counts={**plan.counts, "region_constructions": constructions})


def _prepare_vector_candidates(pcs, bodies, results, decoded, entries, fp_status_liveness):
    from .sr_engine_simd import lower_simd_regions
    from .sr_engine_dag import lower_dag_regions
    graph_at = scalar_graph_lookup(results)
    dag_candidates={}
    vectorized, simd_rules, regions, simd_counts = lower_dag_regions(
        pcs,bodies,results,decoded,entries,lazy=fp_status_liveness,
        candidate_reports=dag_candidates, graph_at=graph_at)
    # The short adjacent form remains useful outside longer DAGs.
    protected_rvas = {pcs[i].rva for i in regions}
    def remaining_graph(rva):
        return None if rva in protected_rvas else graph_at(rva)

    vectorized, short_rules, short_regions, short_counts = lower_simd_regions(
        pcs,vectorized,results,decoded,entries,lazy=fp_status_liveness,graph_at=remaining_graph)
    simd_rules.update(short_rules)
    regions.update(short_regions)
    simd_counts = dict(Counter(simd_counts)+Counter(short_counts))
    return vectorized, simd_rules, regions, simd_counts, dag_candidates


def _lower_regions(pcs, bodies, results, *, entries=frozenset(),
                  decoded=None, intrinsic_contracts=None, call_dead=None,
                  fp_status_liveness=False, fp_status_call_boundaries=False,
                  status_bindings=None, routing_cost=1, allocation_entries=None,
                  patchable_pcs=frozenset(), loop_addresses=True,
                  compare_members=True, local_cost=local_instruction_cost, vector_candidates,
                  reentrant=False, dead_writes=False):
    from .sr_engine_promote import lower_promoted
    vectorized, simd_rules, regions, simd_counts, dag_candidates = vector_candidates
    # Promotion writes scalar region metadata into its selected layout.
    regions = dict(regions)
    # Scalar operations retain source order and the original nonfused
    # expression. Faults reconstruct the interrupted layout, so no FPCR
    # read or trap-disabled fast-path guard is necessary.
    changed, region_rules, counts = lower_promoted(pcs, vectorized, results,
        decoded or {}, entries, protected=frozenset(regions),
        patch_safe=True, region_metadata=regions,lazy_status=fp_status_liveness,
        routing_cost=routing_cost,allocation_entries=allocation_entries,compare_members=compare_members,
        local_cost=local_cost,reentrant=reentrant)
    region_rules.update(simd_rules)
    counts.update(simd_counts)
    if simd_rules:
        # A small vector pack can split a more profitable scalar register
        # interval. Compare complete plans, including routing/writeback.
        scalar_regions = {}
        scalar, scalar_rules, scalar_counts = lower_promoted(
            pcs, bodies, results, decoded or {}, entries,
            patch_safe=True, region_metadata=scalar_regions,
            lazy_status=fp_status_liveness,routing_cost=routing_cost,
            allocation_entries=allocation_entries,compare_members=compare_members,local_cost=local_cost,reentrant=reentrant)
        # Compare complete Android-target plans, including arithmetic
        # packing and the additional FPSR observation dependencies.
        vector_score = simd_schedule_score(counts)
        if common_path_savings(scalar_counts) >= vector_score:
            scalar_counts.update(simd_candidate_schedule_score=vector_score,
                simd_candidate_common_path_saved=common_path_savings(counts),
                simd_candidate_arithmetic_removed=counts.get('native_simd_arithmetic_removed',0))
            all_regions=regions
            best_score=common_path_savings(scalar_counts)
            changed, region_rules, counts, regions = scalar, scalar_rules, scalar_counts, scalar_regions
            # Candidate index is built once. Evaluate a bounded worklist
            # of independent DAG substitutions: selecting every pack can
            # split a valuable scalar interval unnecessarily. No source
            # or artifact rescans, and at most eight allocation trials.
            trials=sorted(dag_candidates,key=lambda i:(
                -dag_candidates[i][1]['native_simd_common_path_saved'],i))[:8]
            selected=set()
            for first in trials:
                trial=selected|{first}
                members={i for start in trial for i in dag_candidates[start][0]}
                trial_regions={i:all_regions[i] for i in members}
                trial_rules={i:simd_rules[i] for i in members}
                trial_bodies=[vectorized[i] if i in members else body for i,body in enumerate(bodies)]
                candidate,candidate_rules,candidate_counts=lower_promoted(
                    pcs,trial_bodies,results,decoded or {},entries,protected=members,
                    patch_safe=True,region_metadata=trial_regions,lazy_status=fp_status_liveness,
                    routing_cost=routing_cost,allocation_entries=allocation_entries,compare_members=compare_members,
                    local_cost=local_cost,reentrant=reentrant)
                candidate_rules.update(trial_rules)
                total=Counter(candidate_counts)
                for start in trial:total.update(dag_candidates[start][1])
                score=simd_schedule_score(total)
                if score>best_score:
                    best_score=score;selected=trial
                    changed,region_rules,counts,regions=candidate,candidate_rules,dict(total),trial_regions
    # Re-entrant promotions carry recipes instead of cold copies.
    reentry = {i: regions.pop(i)['reentry'] for i in [i for i, m in regions.items() if 'reentry' in m]}
    from .sr_engine_memory import lower_memory_regions
    changed, memory_rules, memory_regions, memory_counts = lower_memory_regions(
        pcs, changed, results, decoded or {}, entries, protected=frozenset((*regions, *reentry)))
    region_rules.update(memory_rules)
    regions.update(memory_regions)
    counts.update(memory_counts)
    from .sr_engine_compare import lower_compare_regions
    changed, compare_rules, compare_regions, compare_counts = lower_compare_regions(
        pcs, changed, results, entries, protected={**regions, **reentry},lazy_status=fp_status_liveness)
    region_rules.update(compare_rules)
    regions.update(compare_regions)
    counts.update(compare_counts)
    from .sr_engine_address_regions import lower_address_regions
    changed, address_rules, address_regions, address_reentry, address_counts = lower_address_regions(
        pcs,changed,results,decoded or {},entries,protected={**regions, **reentry},routing_cost=routing_cost,
        local_cost=local_cost,reentrant=reentrant,allocation_entries=allocation_entries,
        patchable_pcs=patchable_pcs,loop_addresses=loop_addresses)
    region_rules.update(address_rules)
    regions.update(address_regions)
    reentry.update(address_reentry)
    for name,value in address_counts.items():
        counts[name]=counts.get(name,0)+value
    from .sr_engine_fpcr import lower_fpcr_runs
    changed, fpcr_rules, fpcr_regions, fpcr_counts = lower_fpcr_runs(
        pcs, changed, results, decoded or {}, entries, {**regions, **reentry}, routing_cost=routing_cost)
    region_rules.update(fpcr_rules)
    regions.update(fpcr_regions)
    counts.update(fpcr_counts)
    if fp_status_liveness:
        from .sr_fp_liveness import lower_lazy_status
        changed = list(changed)
        for i, pc in enumerate(pcs):
            if i not in regions and i not in reentry:
                result, instruction, transfer = (status_bindings or {}).get(pc.rva,
                    (results.get(pc.rva), (decoded or {}).get(pc.rva), None))
                changed[i], rule = lower_lazy_status(pc, changed[i],
                    result, instruction, transfer=transfer,
                    guest_transfers=fp_status_call_boundaries)
                if rule:
                    region_rules[i] = (*region_rules.get(i, ()), rule)
                    if rule == 'lazy-guest-transfer':
                        counts['lazy_guest_transfers'] = counts.get('lazy_guest_transfers', 0)+1
        from .sr_engine_status import lower_status_runs
        changed, marker_rules, marker_regions, marker_counts = lower_status_runs(
            pcs, changed, results, decoded or {}, entries, {**regions, **reentry}, region_rules,
            routing_cost=routing_cost)
        for i, row in marker_rules.items():
            region_rules[i] = (*region_rules.get(i, ()), *row)
        regions.update(marker_regions)
        counts.update(marker_counts)
    if intrinsic_contracts:
        from .sr_engine_intrinsics import lower_calls
        changed,calls=lower_calls(pcs,changed,results,decoded or {},intrinsic_contracts,
                                  entries,region_metadata=regions,counts=counts,
                                  call_dead=call_dead)
        for i,pc in enumerate(pcs):
            if pc.rva in calls:
                region_rules[i]=(*region_rules.get(i,()),'native-intrinsic:'+calls[pc.rva])
                counts['native_intrinsic_calls']=counts.get('native_intrinsic_calls',0)+1
    region_pcs = {pcs[i].rva for i in (*regions, *reentry)}
    local = lower_composed_instructions(pcs, changed,
        {rva: value for rva, value in results.items()
         if rva not in region_pcs}, entries=entries)
    rows = tuple((*local.rules[i], *region_rules.get(i, ())) for i in range(len(pcs)))
    totals = Counter(local.counts)
    totals.update(counts)
    lowering = Lowering(local.bodies, rows, dict(totals), regions, reentry=reentry)
    if dead_writes:
        from .sr_guest_optimizations import lower_dead_write_windows
        lowering = lower_dead_write_windows(
            pcs, lowering, results, decoded or {}, entries, routing_cost=routing_cost)
    return lowering

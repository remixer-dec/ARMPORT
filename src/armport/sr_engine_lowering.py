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
import re

from .errors import InputError
from .sr_engine_ir import (Lowering, _EXTRACT, _INSERT, _scalar_graph, _simd,
                           common_path_savings, simd_schedule_score)
from .sr_templates_fp import _fp_status_lines
from .sr_range_optimizer import count_instructions

VERSION = 'v1'
INSTRUCTION_VERSION = 'instruction-v1'
COMPOSED_INSTRUCTION_VERSION = 'instruction-v2'
PATCHABLE_REGION_VERSION = 'region-v2'


def lowering_contract(version):
    if version == PATCHABLE_REGION_VERSION:
        return dict(schema='armport_patchable_regions_v1', pc_bodies_independent=False,
                    cold_pc_bodies_independent=True, source_pc_boundaries=True,
                    shared_state='signal-described-fp-lanes', patch_policy='deoptimize-all-regions')
    return dict(schema='armport_instruction_v2_pc_local_v1', pc_bodies_independent=True,
                source_pc_boundaries=True, shared_state='none')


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


def lower_instructions(pcs, bodies, results, *, version=INSTRUCTION_VERSION):
    """Optimize each existing PC body without private state between PCs.

    This path uses the current runtime context and SRCM layout. Whole-owner
    copies, delayed callbacks and helper substitution are unnecessary here.
    Qualification remains separate from source construction.
    """
    if version != INSTRUCTION_VERSION:
        raise InputError('SR_ENGINE_LOWERING: unsupported instruction version')
    output, rules, counts = [], [], Counter()
    for pc, original in zip(pcs, bodies, strict=True):
        body, row = _local_instruction(pc, original, results.get(pc.rva), counts)
        output.append(body)
        rules.append(row)
    return Lowering(tuple(output), tuple(rules), dict(sorted(counts.items())))


def _local_instruction(pc, original, result, counts):
    from .sr_engine_lanes import rewrite_scalar_instruction
    body, row = tuple(original), []
    if (result is not None and result.control_kind == 'fallthrough'
            and result.trap_code is None):
        if result.memory_effects in (frozenset({'read'}), frozenset({'write'})):
            copies, groups = _coalesce_vector_copies(body)
            if groups:
                counts['wide_vector_copy_groups'] += groups
                counts['wide_instructions_saved'] += count_instructions(body)-count_instructions(copies)
                body = copies
                row.append('whole-register-copy')
            widened = _widen_memory(result, f'.Lsr_wide_{pc.rva:08x}', body=body)
            if widened is not None:
                body, saved = widened
                counts['wide_memory_pcs'] += 1
                counts['wide_instructions_saved'] += saved
                row.append('whole-register-memory')
        scalar = rewrite_scalar_instruction(body)
        if scalar is not None and scalar[1] > 0:
            body, removed = scalar
            counts['lane_moves_removed'] += removed
            counts['lane_allocated_pcs'] += 1
            row.append('instruction-local-fp-registers')
    return body, tuple(row)


def local_instruction_cost(pc, body, result):
    """Static cost of the body a non-region PC actually receives.

    Region selection compares against this, not a less optimized local
    estimate; otherwise a region can win on paper and grow the owner.
    """
    from .sr_instruction_optimizer import optimize_instruction
    local, _ = _local_instruction(pc, body, result, Counter())
    if result is not None:
        local = optimize_instruction(local)[0]
    return count_instructions(local)


def _unallocated_instruction_cost(pc, body, result):
    """Retain the prior selection alternative; never treat its cost as size."""
    from .sr_instruction_optimizer import optimize_instruction
    return count_instructions(optimize_instruction(body)[0])


def _coalesce_vector_copies(lines):
    """Copy complete Q values once, including interleaved load/store shuffles.

    Only adjacent, naturally ordered copies with identical source/destination
    registers qualify. No access, flag update or partial guest value moves
    across another operation. Unaligned D lists and partial lane lists retain
    their exact copies.
    """
    pattern = re.compile(r'mov v(\d+)\.([sd])\[(\d+)\], v(\d+)\.\2\[(\d+)\]$')
    output, index, groups = [], 0, 0
    while index < len(lines):
        first = pattern.fullmatch(lines[index])
        width = (4 if first[2] == 's' else 2) if first else 0
        group = [pattern.fullmatch(line) for line in lines[index:index+width]] if width else []
        if (first is not None and len(group) == width
                and 0 <= int(first[1]) < 32 and 0 <= int(first[4]) < 32
                and all(item is not None and item[1] == first[1]
                        and item[2] == first[2] and item[4] == first[4]
                        and int(item[3]) == lane and int(item[5]) == lane
                        for lane, item in enumerate(group))):
            if first[1] != first[4]:
                output.append(f'mov v{first[1]}.16b, v{first[4]}.16b')
            index += width
            groups += 1
        else:
            output.append(lines[index])
            index += 1
    return tuple(output), groups


def _pair_transfers(lines, *, aligned32=False):
    output, index = [], 0
    pattern = re.compile(r'(ldr|str) q(\d+), \[x12, #(\d+)\]')
    while index < len(lines):
        first = pattern.fullmatch(lines[index])
        second = pattern.fullmatch(lines[index+1]) if index+1 < len(lines) else None
        if (first is not None and second is not None and first[1] == second[1]
                and first[2] != second[2] and int(second[3]) == int(first[3])+16
                and int(first[3]) % 16 == 0 and int(first[3]) <= 1008
                and (not aligned32 or int(first[3]) % 32 == 0)):
            output.append(f'{"ldp" if first[1] == "ldr" else "stp"} q{first[2]}, q{second[2]}, [x12, #{first[3]}]')
            index += 2
        else:
            output.append(lines[index])
            index += 1
    return tuple(output)


def _compare_pair(compare, observer, compare_lines, observer_lines, *, lazy_status=False):
    # Range-v2 can simplify the context mask before regional selection.
    # Comments are emission annotations, not semantic instructions.
    compare_lines = tuple(s for s in compare_lines if s.strip() and not s.lstrip().startswith('//'))
    observer_lines = tuple(s for s in observer_lines if s.strip() and not s.lstrip().startswith('//'))
    from .sr_instruction_optimizer import optimize_instruction
    compare_lines = optimize_instruction(compare_lines,fold_memory=False)[0]
    if compare is None or observer is None or observer_lines != (
            'ldr w11, [x15, #0]', 'msr nzcv, x11'):
        return None
    from .sr_engine_status import _BEGIN
    begin = _BEGIN if compare_lines[:len(_BEGIN)] == _BEGIN else ()
    clear = ('str wzr, [x15, #12]',) if compare_lines[-1:] == ('str wzr, [x15, #12]',) else ()
    lines = compare_lines[len(begin):len(compare_lines)-len(clear) if clear else None]
    status = _fp_status_lines()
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


def _widen_memory(result, label, *, body=None):
    if result is None or result.memory_effects not in (frozenset({'read'}), frozenset({'write'})):
        return None
    lines = result.lines if body is None else tuple(body)
    load = result.memory_effects == frozenset({'read'})
    chunks = []
    index = 0
    # Scalar S/D pairs are widened only when together they cover an entire
    # guest Q register. No sibling lane or output padding is overwritten.
    while index+1 < len(lines):
        first, second = lines[index:index+2]
        transfer, move = (first, second) if load else (second, first)
        lane = _INSERT.fullmatch(move) if load else _EXTRACT.fullmatch(move)
        if lane is None:
            index += 1
            continue
        if load:
            vector, kind, element, scratch = int(lane[1]), lane[2], int(lane[3]), int(lane[4])
        else:
            kind, scratch, vector, element = lane[1], int(lane[2]), int(lane[3]), int(lane[4])
        match = re.fullmatch(r'(ldr|str) '+kind+str(scratch)+r', \[x12, #(\d+)\]', transfer)
        if match is None or match[1] != ('ldr' if load else 'str'):
            index += 1
            continue
        chunks.append((index, vector, kind, element, int(match[2])))
        index += 2
    replacements = {}
    for at, item in enumerate(chunks):
        start, vector, kind, element, offset = item
        count, width = (4, 4) if kind == 's' else (2, 8)
        candidates = chunks[at:at+count]
        if element != 0 or len(candidates) != count:
            continue
        if candidates != [(start+2*i, vector, kind, i, offset+width*i) for i in range(count)]:
            continue
        replacements[start] = (2*count, f'{"ldr" if load else "str"} q{vector}, [x12, #{offset}]')
    if not replacements:
        return None
    low = min(chunks, key=lambda item: item[4])[4]
    high = max(offset+(4 if kind == 's' else 8) for _, _, kind, _, offset in chunks)
    if low != 0 or high > 256:
        return None
    start = min(replacements)
    # A conditional or branch label inside the widened suffix would be copied
    # into both fast and scalar paths, creating duplicate symbols. Keep such
    # bodies on their original path until a label-aware clone is available.
    if any(line.strip().endswith(':') for line in lines[start:]):
        return None
    # A page proof is tied to one host address. An unfamiliar template that
    # rebases x12 later cannot share it, even if its lane transfers match.
    if any(re.match(r'[a-z][a-z0-9.]* [wx]12(?:,|$)', line)
           for line in lines[start:]):
        return None
    # x12 is already the host address here. Window and host page boundaries
    # coincide; all supported hosts use pages at least 4096 bytes wide.
    aligned32 = 'and x17, x12, #31' in lines[:start]
    aligned = aligned32 or 'and x17, x12, #15' in lines[:start]
    aligned = aligned and all(item[4] % 16 == 0 for item in chunks if item[0] in replacements)
    guard = () if aligned else ('and x11, x12, #0xfff',
        f'add x11, x11, #{high-1}', f'tbnz x11, #12, {label}_scalar')
    fast, index = [], start
    while index < len(lines):
        if index in replacements:
            count, instruction = replacements[index]
            fast.append(instruction)
            index += count
        else:
            fast.append(lines[index])
            index += 1
    if not aligned or aligned32:
        # A pair is safe only when the full span is guarded, or its 32-byte
        # alignment proves that both Q transfers occupy the same host page.
        # 16-byte alignment alone does not establish this for a Q pair.
        fast = _pair_transfers(fast, aligned32=aligned32 and aligned)
    original_cost = count_instructions(lines[start:])
    fast_cost = count_instructions(fast)
    if aligned:
        return (*lines[:start], *fast), original_cost-fast_cost
    if len(guard)+fast_cost+1 >= original_cost:
        return None
    return ((*lines[:start], *guard, *fast, f'b {label}_done',
             f'{label}_scalar:', *lines[start:], f'{label}_done:'),
            original_cost-len(guard)-fast_cost-1)


def _select_region_layout(plan, reference, strict):
    """Budget a new layout against a current-source prior-selection plan.

    All costs include literal words and cold fragments. Unknown directives
    retain the reference; hot instruction savings cannot pay for cold growth.
    Factories are lazy so historical diagnostic snapshots can bypass selection.
    """
    from .sr_engine_outline import _size_bound
    from .sr_function import _relax_cold_conditional_branches
    def costs(value):
        # The final emitter expands conditional cold transfers to an inverse
        # test plus B, even for a small owner. Charge those emitted words on
        # both sides; different region counts otherwise hide guard growth.
        hot_lines=[line for body in value.bodies for line in body]
        cold_lines=[line for body in value.cold_bodies.values() for line in body]
        hot=_size_bound(_relax_cold_conditional_branches(hot_lines,0)[0])
        cold=_size_bound(_relax_cold_conditional_branches(cold_lines,0)[0])
        return None if hot is None or cold is None else (hot+cold, hot)
    fallback=reference()
    budget, size=costs(fallback), costs(plan)
    if budget is not None and size is not None and all(a<=b for a,b in zip(size,budget)):
        return plan
    alternative=strict()
    size=costs(alternative)
    if budget is not None and size is not None and all(a<=b for a,b in zip(size,budget)):
        fallback=alternative
    return replace(fallback, counts={**fallback.counts,'region_layout_budget_rejections':1})


def lower_regions(pcs, bodies, results, *, outline_cold=False,
                  fp_status_unobserved=False, **kwargs):
    """Select and budget complete layouts, including cold code and routing."""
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

    def construct(options):
        def lower(routing_cost):
            value=_lower_regions(pcs,bodies,results,
                **{**options,'routing_cost':routing_cost})
            return value
        if not outline_cold:
            return lower(options.get('routing_cost',1))
        from .sr_engine_outline import outline_cold_fragments
        from .sr_engine_available import shrink_guarded_values
        value=lower(0)
        value=shrink_guarded_values(pcs,value,bodies,results,options.get('decoded') or {},
            options.get('allocation_entries') if options.get('allocation_entries') is not None
            else options.get('entries',()))
        value=outline_cold_fragments(pcs,value)
        if value.counts.get('outline_distance_rejections'):
            value=outline_cold_fragments(pcs,lower(options.get('routing_cost',1)))
        return value

    plan=construct(kwargs)
    if kwargs.get('version',VERSION)==PATCHABLE_REGION_VERSION:
        plan=_select_region_layout(plan,
            lambda:construct({**kwargs,'compare_members':False,
                              'local_cost':_unallocated_instruction_cost}),
            lambda:construct({**kwargs,'compare_members':False}))
    if stripped:
        from .sr_guest_optimizations import FP_UNOBSERVED_RULE
        plan=replace(plan,rules=tuple((*rules,FP_UNOBSERVED_RULE) if i in stripped else rules
                                     for i,rules in enumerate(plan.rules)))
    return plan


def _lower_regions(pcs, bodies, results, *, entries=frozenset(), version=VERSION,
                  decoded=None, intrinsic_contracts=None, fp_status_liveness=False,
                  fp_status_call_boundaries=False,
                  status_bindings=None, routing_cost=1, allocation_entries=None,
                  compare_members=True, local_cost=local_instruction_cost):
    if version == PATCHABLE_REGION_VERSION:
        from .sr_engine_promote import lower_promoted
        from .sr_engine_simd import lower_simd_regions
        from .sr_engine_dag import lower_dag_regions
        dag_candidates={}
        vectorized, simd_rules, regions, simd_counts = lower_dag_regions(
            pcs,bodies,results,decoded or {},entries,lazy=fp_status_liveness,
            candidate_reports=dag_candidates)
        # The short adjacent form remains useful outside longer DAGs.
        protected_rvas = {pcs[i].rva for i in regions}
        remaining = {rva:result for rva,result in results.items() if rva not in protected_rvas}
        vectorized, short_rules, short_regions, short_counts = lower_simd_regions(
            pcs,vectorized,remaining,decoded or {},entries,lazy=fp_status_liveness)
        simd_rules.update(short_rules)
        regions.update(short_regions)
        simd_counts = dict(Counter(simd_counts)+Counter(short_counts))
        # Scalar operations retain source order and the original nonfused
        # expression. Faults reconstruct the interrupted layout, so no FPCR
        # read or trap-disabled fast-path guard is necessary.
        changed, region_rules, counts = lower_promoted(pcs, vectorized, results,
            decoded or {}, entries, protected=frozenset(regions),
            patch_safe=True, region_metadata=regions,lazy_status=fp_status_liveness,
            routing_cost=routing_cost,allocation_entries=allocation_entries,compare_members=compare_members,
            local_cost=local_cost)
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
                allocation_entries=allocation_entries,compare_members=compare_members,local_cost=local_cost)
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
                        local_cost=local_cost)
                    candidate_rules.update(trial_rules)
                    total=Counter(candidate_counts)
                    for start in trial:total.update(dag_candidates[start][1])
                    score=simd_schedule_score(total)
                    if score>best_score:
                        best_score=score;selected=trial
                        changed,region_rules,counts,regions=candidate,candidate_rules,dict(total),trial_regions
        from .sr_engine_memory import lower_memory_regions
        changed, memory_rules, memory_regions, memory_counts = lower_memory_regions(
            pcs, changed, results, decoded or {}, entries, protected=frozenset(regions))
        region_rules.update(memory_rules)
        regions.update(memory_regions)
        counts.update(memory_counts)
        from .sr_engine_compare import lower_compare_regions
        changed, compare_rules, compare_regions, compare_counts = lower_compare_regions(
            pcs, changed, results, entries, protected=regions,lazy_status=fp_status_liveness)
        region_rules.update(compare_rules)
        regions.update(compare_regions)
        counts.update(compare_counts)
        from .sr_engine_address_regions import lower_address_regions
        changed, address_rules, address_regions, address_counts = lower_address_regions(
            pcs,changed,results,decoded or {},entries,protected=regions,routing_cost=routing_cost,
            local_cost=local_cost)
        region_rules.update(address_rules)
        regions.update(address_regions)
        for name,value in address_counts.items():
            counts[name]=counts.get(name,0)+value
        if fp_status_liveness:
            from .sr_fp_liveness import lower_lazy_status
            changed = list(changed)
            for i, pc in enumerate(pcs):
                if i not in regions:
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
                pcs, changed, results, decoded or {}, entries, regions, region_rules,
                routing_cost=routing_cost)
            for i, row in marker_rules.items():
                region_rules[i] = (*region_rules.get(i, ()), *row)
            regions.update(marker_regions)
            counts.update(marker_counts)
        if intrinsic_contracts:
            from .sr_engine_intrinsics import lower_calls
            changed,calls=lower_calls(pcs,changed,results,decoded or {},intrinsic_contracts,
                                      entries,region_metadata=regions)
            for i,pc in enumerate(pcs):
                if pc.rva in calls:
                    region_rules[i]=(*region_rules.get(i,()),'native-intrinsic:'+calls[pc.rva])
                    counts['native_intrinsic_calls']=counts.get('native_intrinsic_calls',0)+1
        region_pcs = {pcs[i].rva for i in regions}
        local = lower_composed_instructions(pcs, changed,
            {rva: value for rva, value in results.items()
             if rva not in region_pcs}, entries=entries)
        rows = tuple((*local.rules[i], *region_rules.get(i, ())) for i in range(len(pcs)))
        totals = Counter(local.counts)
        totals.update(counts)
        return Lowering(local.bodies, rows, dict(totals), regions)
    if version in {INSTRUCTION_VERSION, COMPOSED_INSTRUCTION_VERSION}:
        if intrinsic_contracts:
            raise InputError('SR_ENGINE_INTRINSIC: instruction lowering retains original helper calls')
        if version == COMPOSED_INSTRUCTION_VERSION:
            return lower_composed_instructions(pcs, bodies, results, entries=entries)
        return lower_instructions(pcs, bodies, results, version=version)
    if version != VERSION:
        raise InputError('SR_ENGINE_LOWERING: unsupported version')
    output = [tuple(body) for body in bodies]
    rules = [[] for _ in pcs]
    counts = Counter()
    protected = set()
    if intrinsic_contracts:
        from .sr_engine_intrinsics import lower_calls
        changed, calls = lower_calls(pcs, output, results, decoded or {}, intrinsic_contracts, entries)
        output = list(changed)
        for index, pc in enumerate(pcs):
            if pc.rva in calls:
                protected.add(index)
                rules[index].append('native-intrinsic:'+calls[pc.rva])
                counts['native_intrinsic_calls'] += 1
    from .sr_fp_status_batching import plan_status_batches, guarded_status_body
    batching = plan_status_batches(((pc.rva, pc.size, results.get(pc.rva)) for pc in pcs),
                                  entries=frozenset(entries))
    legacy_bodies, legacy_rules = list(output), [list(row) for row in rules]
    for index, pc in enumerate(pcs):
        if pc.rva in batching.deferred:
            legacy_bodies[index] = guarded_status_body(results[pc.rva], pc.rva, first=pc.rva in batching.starts)
            legacy_rules[index].append('retained-status-batch')
    legacy_counts = Counter(counts)
    legacy_counts.update(legacy_status_commits_deferred=len(batching.deferred),
        legacy_status_guarded_runs=len(batching.starts),
        legacy_common_path_saved=7*len(batching.deferred)-3*len(batching.starts))
    legacy = Lowering(tuple(legacy_bodies), tuple(tuple(row) for row in legacy_rules), dict(legacy_counts))
    standard = _lower_standard(pcs, output, results, decoded, entries,
        set(protected), [list(row) for row in rules], Counter(counts))
    best = max((legacy, standard), key=lambda value: common_path_savings(value.counts))
    if decoded is None:
        return best
    from .sr_engine_promote import lower_promoted
    promoted, promotion_rules, promotion_counts = lower_promoted(
        pcs, output, results, decoded, entries, protected)
    diagnostics = {key: value for key, value in promotion_counts.items() if key.startswith('promotion_candidate_')}
    best.counts.update(diagnostics)
    if not promotion_rules:
        return best
    for index, row in promotion_rules.items():
        protected.add(index)
        rules[index].extend(row)
    counts.update(promotion_counts)
    alternative = _lower_standard(pcs, list(promoted), results, decoded, entries,
        protected, rules, counts)
    # Compare complete alternatives, including setup, status, writeback and
    # per-PC routing. A backend's presence alone never selects its slower path.
    return alternative if common_path_savings(alternative.counts) > common_path_savings(best.counts) else best


def _lower_standard(pcs, output, results, decoded, entries, protected, rules, counts):
    from .sr_engine_bulk import lower_bulk
    changed, bulk_rules, bulk_counts, bulk_regions = lower_bulk(pcs, output, results, entries,
        protected, _scalar_graph, _simd)
    output = list(changed)
    for index, row in bulk_rules.items():
        protected.add(index)
        rules[index].extend(row)
    counts.update(bulk_counts)
    wide_indices = set()
    for index, pc in enumerate(pcs):
        if index in protected:
            continue
        result = results.get(pc.rva)
        if result is not None and result.memory_effects in (frozenset({'read'}), frozenset({'write'})):
            copies, groups = _coalesce_vector_copies(output[index])
            if groups:
                counts['wide_vector_copy_groups'] += groups
                counts['wide_instructions_saved'] += count_instructions(output[index])-count_instructions(copies)
                output[index] = copies
                rules[index].append('whole-register-copy')
        widened = _widen_memory(result, f'.Lsr_wide_{pc.rva:08x}', body=output[index])
        if widened is not None:
            output[index], saved = widened
            protected.add(index)
            wide_indices.add(index)
            rules[index].append('whole-register-memory')
            counts['wide_memory_pcs'] += 1
            counts['wide_instructions_saved'] += saved
    from .sr_engine_lanes import allocate_lanes
    allocate_lanes(pcs, output, results, decoded or {}, entries, protected, rules, counts)
    if decoded is not None:
        # Environment sharing composes with memory widening. Keeping already
        # optimized transfers here avoids trading their savings for a smaller
        # local environment win. Other protected regions retain their state ABI.
        from .sr_engine_neon import lower_neon
        changed, neon_rules, neon_counts = lower_neon(
            pcs, output, results, decoded, entries, protected-wide_indices)
        output = list(changed)
        for index, row in neon_rules.items():
            protected.add(index)
            rules[index].extend(row)
        counts.update(neon_counts)
        from .sr_engine_status import lower_status
        changed, status_rules, status_counts = lower_status(pcs, output, results, decoded,
            entries, protected, bulk_regions=bulk_regions)
        output = list(changed)
        for index, rule in status_rules.items():
            rules[index].append(rule)
        counts.update(status_counts)
    for index in range(len(pcs)-1):
        if index in protected or index+1 in protected:
            continue
        if pcs[index+1].rva in entries or pcs[index+1].rva != pcs[index].rva+pcs[index].size:
            continue
        pair = _compare_pair(results.get(pcs[index].rva), results.get(pcs[index+1].rva),
                             output[index], output[index+1])
        if pair is not None:
            counts['compare_pairs'] += 1
            counts['compare_instructions_saved'] += (count_instructions(output[index])
                +count_instructions(output[index+1])-count_instructions(pair[0])-count_instructions(pair[1]))
            output[index], output[index+1] = pair
            for at in (index, index+1):
                protected.add(at)
                rules[at].append('compare-context-forwarding')
    return Lowering(tuple(output), tuple(tuple(row) for row in rules), dict(sorted(counts.items())))

"""Must-available address/alignment and lane facts in already guarded CFGs.

Address expressions use one private home on every producing edge. Joins retain
only facts established by every predecessor; no speculative load or edge move
is introduced. Memory results are never cached. Architectural lane writes and
the original cold fragments remain authoritative for signals and mod entries.
"""
from collections import Counter, deque
from dataclasses import replace
from functools import partial
import re

from .sr_engine_addresses import (_address_location, _fold_accesses,
    _GUEST, _linear_definitions, _word_alignment_guard, expose_guest_addresses)
from .sr_engine_ir import _EXTRACT, _INSERT, _overlap
from .sr_instruction_optimizer import ALL_HOST_REGISTERS, instruction_code, instruction_facts
from .sr_range_optimizer import count_instructions

_available_facts = partial(instruction_facts, available=True)


def _edges(indices, pcs, decoded, cfg):
    by_rva = {pcs[i].rva: i for i in indices}
    successors = {}
    for at, i in enumerate(indices):
        following = indices[at+1:at+2]
        if i in cfg.branches:
            target = by_rva.get(cfg.branches[i])
            if target is None:
                return None
            successors[i] = tuple(dict.fromkeys((target, *following)
                if decoded[pcs[i].rva].conditional else (target,)))
        else:
            successors[i] = tuple(following)
    return successors


def _available(indices, successors, universe, transfer):
    """Greatest must fixed point, with a real empty external entry edge.

    One indexed dependency worklist handles diamonds and loop backedges. Only
    reachable nodes participate; an unreachable cycle cannot invent a proof.
    """
    reachable, pending = set(), [indices[0]]
    while pending:
        i = pending.pop()
        if i not in reachable:
            reachable.add(i)
            pending.extend(successors[i])
    predecessors = {i: [] for i in reachable}
    for i in reachable:
        for following in successors[i]:
            predecessors[following].append(i)
    incoming = {i: set(universe) for i in reachable}
    outgoing = {i: set(universe) for i in reachable}
    work, queued = deque(i for i in indices if i in reachable), set(reachable)
    while work:
        i = work.popleft()
        queued.remove(i)
        before = (set() if i == indices[0] else
                  set.intersection(*(outgoing[p] for p in predecessors[i])))
        after = transfer(i, before)
        incoming[i] = before
        if after != outgoing[i]:
            outgoing[i] = after
            for following in successors[i]:
                if following not in queued:
                    queued.add(following)
                    work.append(following)
    return incoming


def reuse_cfg_values(bodies, results, pcs, decoded, cfg, *, reserved=()):
    """Shrink a closed, single-entry candidate without changing its guard ABI."""
    indices = tuple(bodies)
    if (not indices or any(pcs[i].rva in cfg.entries for i in indices[1:])
            or not cfg.closed([(i, (), ()) for i in indices], pcs)):
        return dict(bodies), {}
    successors = _edges(indices, pcs, decoded, cfg)
    if successors is None:
        return dict(bodies), {}
    canonical = {i: expose_guest_addresses(lines) for i, lines in bodies.items()}
    locations, killed, barriers = {}, {}, set()
    for i, lines in canonical.items():
        instruction = decoded.get(pcs[i].rva)
        result = results.get(pcs[i].rva)
        definitions = set() if i in cfg.branches else _linear_definitions(lines, facts=_available_facts)
        if (result is None or instruction is None or definitions is None or 28 in definitions
                or (instruction.control is not None and i not in cfg.branches)
                or (instruction.conditional and i not in cfg.branches)):
            barriers.add(i)
            killed[i] = set(_GUEST)
            continue
        killed[i] = {base for base in _GUEST if int(base[1:]) in definitions
                     or _GUEST[base] in result.writes}
        location = _address_location(lines)
        if location is not None and location[1] not in killed[i]:
            locations[i] = location
    uses = Counter((base, offset) for at, base, offset, consumed in locations.values())
    # At most four private GPR homes can be allocated. Bound the fact lattice
    # before the worklist instead of building a quadratic per-PC expression set.
    expressions = set(sorted((key for key in uses if uses[key] > 1),
                             key=lambda key: (-uses[key], key))[:4])
    aligned = {(base, (-offset) & 3) for i, (at, base, offset, consumed) in locations.items()
               if _word_alignment_guard(canonical[i][at+consumed:])}
    universe = {('address', *key) for key in expressions} | {('aligned', *key) for key in aligned}

    def transfer(i, before):
        facts = {fact for fact in before if fact[1] not in killed[i]}
        if i in locations:
            at, base, offset, consumed = locations[i]
            if (base, offset) in expressions:
                facts.add(('address', base, offset))
            if _word_alignment_guard(canonical[i][at+consumed:]):
                facts.add(('aligned', base, (-offset) & 3))
        return facts

    available = _available(indices, successors, universe, transfer)
    output = dict(bodies)
    alignment_removed = 0
    for i, (at, base, offset, consumed) in locations.items():
        tail = canonical[i][at+consumed:]
        if (('aligned', base, (-offset) & 3) in available.get(i, ())
                and _word_alignment_guard(tail)):
            output[i] = (*canonical[i][:at+consumed], *tail[5:])
            alignment_removed += 3
    # Each address has the same home on all edges. This reconciles producers
    # without adding shuffles at source-PC boundaries or changing NZCV.
    free = [f'x{r}' for r in range(4, 8) if not any(
        re.search(rf'\b[wx]{r}\b', line)
        for lines in (*bodies.values(), reserved) for line in lines)]
    seed_register = free[0] if free else None
    candidates = []
    members = {}
    for i, location in locations.items():
        members.setdefault((location[1], location[2]), []).append((i, location))
    for base, offset in sorted(expressions):
        replacements = {}
        register = seed_register
        if register is None:
            break
        for i, (at, other, delta, consumed) in members[base, offset]:
            if i not in available:
                continue
            lines = expose_guest_addresses(output[i])
            # Alignment removal does not move or change the address producer.
            tail = lines[at+consumed:]
            producer = (() if ('address', base, offset) in available[i] else
                (*lines[at:at+consumed-1],
                 lines[at+consumed-1].replace('add x12,', f'add {register},', 1)))
            folded = _fold_accesses(tail, register, 0)
            access = folded if folded is not None else (f'mov x12, {register}', *tail)
            replacements[i] = (*lines[:at], *producer, *access)
        saved = sum(count_instructions(output[i])-count_instructions(lines)
                    for i, lines in replacements.items())
        if saved > 0:
            candidates.append((saved, (base, offset), replacements))
    address_removed = 0
    for saved, key, replacements in sorted(candidates, key=lambda item: (-item[0], item[1]))[:len(free)]:
        register = free.pop(0)
        output.update({i: tuple(re.sub(rf'\b{seed_register}\b', register, line) for line in lines)
                       for i, lines in replacements.items()})
        address_removed += saved
    # Lane facts use the existing physical assignment. Different assignments
    # at a join are a miss; no speculative S/D/Q alias reconciliation occurs.
    output, lane_removed = _reuse_lanes(output, indices, successors, barriers)
    output = {i: lines if count_instructions(lines) else (*lines, 'nop')
              for i, lines in output.items()}
    # Never retain canonicalization overhead or an unprofitable candidate.
    if sum(map(count_instructions, output.values())) > sum(map(count_instructions, bodies.values())):
        return dict(bodies), {}
    return output, dict(cfg_alignment_instructions_saved=alignment_removed,
                        cfg_address_instructions_saved=address_removed,
                        cfg_lane_extracts_removed=lane_removed)


def _reuse_lanes(bodies, indices, successors, barriers):
    extracts = {}
    for i, lines in bodies.items():
        for at, line in enumerate(lines):
            match = _EXTRACT.fullmatch(instruction_code(line))
            if (match and 16 <= int(match[2]) < 32 and int(match[3]) < 16
                    and int(match[4]) < (4 if match[1] == 's' else 2)):
                extracts[i, at] = ((int(match[3]), match[1], int(match[4])), int(match[2]))
    uses = Counter(extracts.values())
    universe = set(sorted((fact for fact in uses if uses[fact] > 1),
                          key=lambda fact: (-uses[fact], fact))[:64])

    def fragment(i, before, emit=False):
        facts, output, removed = set(before), [], 0
        for at, line in enumerate(bodies[i]):
            fact = extracts.get((i, at))
            insert = _INSERT.fullmatch(instruction_code(line))
            reads, writes, _ = _available_facts(line)
            if fact is not None and fact in facts:
                removed += 1
                continue
            if reads == set(ALL_HOST_REGISTERS):
                facts.clear()
            else:
                guest_write = ((int(insert[1]), insert[2], int(insert[3])) if insert else None)
                facts = {(home, register) for home, register in facts
                         if 32+register not in writes and
                         (not _overlap(home, guest_write) if guest_write else 32+home[0] not in writes)}
            if fact is not None and fact in universe:
                facts.add(fact)
            output.append(line)
        return (tuple(output), removed) if emit else facts

    def transfer(i, before):
        return set() if i in barriers else fragment(i, before)

    available = _available(indices, successors, universe, transfer)
    output, removed = dict(bodies), 0
    for i, before in available.items():
        if i not in barriers:
            output[i], count = fragment(i, before, True)
            removed += count
    return output, removed


def shrink_guarded_values(pcs, lowering, source_bodies, results, decoded, entries):
    """Shrink selected hot fragments, never alter region admission or layout.

    All prefix/guard, cold, routing and descriptor instructions participate in
    costing. Prefixes reserve their temporaries; new constant seeds execute
    after the unchanged prefix. Independent cold entries never use these facts.
    """
    from .sr_engine_cfg import AllocationCFG
    from .sr_engine_values import reuse_region_constants
    groups = {}
    for i, metadata in lowering.regions.items():
        groups.setdefault((metadata['entry_rva'], metadata['last_rva']), []).append(i)
    bodies, counts = list(lowering.bodies), Counter()
    cfg = None
    for indices in groups.values():
        parts, hot = {}, {}
        for i in sorted(indices):
            body, metadata = bodies[i], lowering.regions[i]
            cold = metadata['cold_symbol']+':'
            labels = [at for at, line in enumerate(body) if re.fullmatch(
                rf'\.Lsr_(?:promoted|address_fast)_{pcs[i].rva:08x}:', line)]
            if len(labels) != 1 or body.count(cold) != 1:
                break
            start, end = labels[0]+1, body.index(cold)
            if start >= end or not body[end-1].startswith('b '):
                break
            parts[i] = body[:start], body[end-1:]
            hot[i] = body[start:end-1]
        else:
            reserved = tuple(line for prefix, suffix in parts.values() for line in (*prefix, suffix[0]))
            diagnostics = {}
            if any(lowering.regions[i].get('control_flow') for i in indices):
                if cfg is None:
                    cfg = AllocationCFG.build(pcs, source_bodies, results, decoded, entries)
                hot, diagnostics = reuse_cfg_values(hot, results, pcs, decoded, cfg, reserved=reserved)
            improved, setup, saved = reuse_region_constants({**hot, -1: reserved})
            improved.pop(-1)
            first = min(indices)
            candidate = {i: (*( (*parts[i][0][:-1], *setup, parts[i][0][-1])
                                if i == first else parts[i][0]),
                             *improved[i], *parts[i][1]) for i in indices}
            before = sum(count_instructions(bodies[i]) for i in indices)
            after = sum(count_instructions(candidate[i]) for i in indices)
            if after < before:
                for i in indices:
                    bodies[i] = candidate[i]
                counts.update(diagnostics)
                counts['guarded_constant_instructions_saved'] += saved
                counts['guarded_values_instructions_saved'] += before-after
    return replace(lowering, bodies=tuple(bodies), counts=dict(Counter(lowering.counts)+counts))


def shrink_reentrant_constants(pcs, lowering):
    """Keep scratch definitions that cross a PC and rederive all exit recipes."""
    if not lowering.reentry:
        return lowering
    from .sr_engine_remat import reentry_recipes
    from .sr_engine_values import reuse_region_constants

    groups = {}
    for index, row in lowering.reentry.items():
        groups.setdefault((row['entry_rva'], row['last_rva']), []).append(index)
    bodies, rows, counts = list(lowering.bodies), dict(lowering.reentry), Counter(lowering.counts)
    for indices in groups.values():
        indices.sort()
        original = {index: bodies[index] for index in indices}
        live = {register for index in indices for register, _ in rows[index]['recipes']}
        candidate, setup, saved = reuse_region_constants(original, live_across_pcs=live)
        if not saved:
            continue
        first, last = indices[0], indices[-1]
        candidate[first] = (*setup, *candidate[first])
        before = sum(map(count_instructions, original.values()))
        after = sum(map(count_instructions, candidate.values()))
        if after >= before:
            continue
        recipes = reentry_recipes(list(candidate.values()), f'.Lge_{pcs[last].rva:08x}')
        if recipes is None:
            continue
        for index, recipe in zip(indices, recipes, strict=True):
            bodies[index] = candidate[index]
            rows[index] = {**rows[index], 'recipes': recipe}
        counts['reentrant_constant_instructions_saved'] += before - after
    return replace(lowering, bodies=tuple(bodies), reentry=rows, counts=dict(counts))

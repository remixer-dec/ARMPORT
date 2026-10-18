"""Write-through scalar register allocation across closed straight-line regions.

Guest homes are updated at each original write, including before a later memory
fault. The cache is disposable: entries, calls, predicates and unfamiliar vector
instructions end it. A scratch definition invalidates every cached alias of that
scratch value. Allocation failure keeps the complete original PC body.
"""
from collections import Counter
import re
from .sr_engine_ir import _EXTRACT, _INSERT, _overlap

_REG = re.compile(r'\b([vsdq])(\d+)(?=\b|\.)')
_SCALAR = frozenset({'fadd', 'fsub', 'fmul', 'fnmul', 'fdiv', 'fabs', 'fneg',
    'fsqrt', 'fmadd', 'fmsub', 'fnmadd', 'fnmsub', 'fcvt', 'fcvtzs', 'fcvtzu',
    'fcvtas', 'fcvtau', 'scvtf', 'ucvtf', 'fmov', 'fcmp', 'fcmpe', 'ldr', 'str'})


def _shape(lines):
    """Describe every FP use/definition before modifying a template."""
    steps = []
    for text in lines:
        line = text.partition('//')[0].strip()
        extract, insert = _EXTRACT.fullmatch(line), _INSERT.fullmatch(line)
        if extract:
            steps.append(('extract', int(extract[2]), (),
                          (int(extract[3]), extract[1], int(extract[4]))))
        elif insert:
            steps.append(('insert', None, (int(insert[4]),),
                          (int(insert[1]), insert[2], int(insert[3]))))
        else:
            registers = list(_REG.finditer(line))
            if not registers:
                steps.append(('plain', None, (), None))
                continue
            opcode, _, operands = line.partition(' ')
            # Guest vector reads/writes require lane-aware handling. Unknown
            # shapes keep their original code and terminate the cache.
            if (opcode not in _SCALAR or any(m[1] not in {'s', 'd'}
                    or not 16 <= int(m[2]) <= 23 for m in registers)):
                return None
            destination = re.match(r'[sd](\d+)(?:,|$)', operands)
            writes = int(destination[1]) if destination and opcode not in {'str', 'fcmp', 'fcmpe'} else None
            reads = tuple(int(m[2]) for m in registers[(1 if writes is not None else 0):])
            steps.append(('scalar', writes, reads, None))
    return steps


def allocate_lanes(pcs, bodies, results, decoded, entries, protected, rules, counts):
    # Every FP use/definition in an admitted fragment is renamed. Original
    # scratch numbers are virtual names here, so they need not reserve physical
    # registers. Unknown shapes clear the cache before retaining their bytes.
    pool = tuple(range(16, 32))
    cache, previous = {}, None
    for index, pc in enumerate(pcs):
        result, instruction = results.get(pc.rva), decoded.get(pc.rva)
        eligible = (index not in protected and result is not None and instruction is not None
            and not instruction.conditional and instruction.control is None
            and result.control_kind == 'fallthrough' and result.trap_code is None
            and result.memory_effects <= {'none', 'read', 'write'})
        steps = _shape(bodies[index]) if eligible else None
        if pc.rva != previous or pc.rva in entries or steps is None:
            cache.clear()
        previous = pc.rva+pc.size
        if steps is None or not pool:
            continue
        outcome = rewrite_scalar_region(bodies[index], cache, pool)
        if outcome is None:
            continue
        rewritten, removed = outcome
        if removed:
            counts['lane_moves_removed'] += removed
            counts['lane_allocated_pcs'] += 1
            rules[index].append('write-through-fp-registers')
        # A definition that saves no move can seed subsequent PCs. Its changed
        # scratch assignment must still be emitted and declared in the map.
        if tuple(rewritten) != tuple(bodies[index]):
            if not removed:
                rules[index].append('write-through-fp-registers')
            bodies[index] = tuple(rewritten)


def rewrite_scalar_instruction(lines):
    """Use native low-lane reads and reuse values inside one guest instruction.

    Guest vectors are read directly only at lane zero. All scalar destinations
    stay in the scratch pool: writing s0/d0 would otherwise zero sibling lanes.
    The cache is created here and discarded on return, so patches and control
    transfers at the next source PC cannot leave a stale cached value.
    """
    steps = _shape(lines)
    # The local allocator is linear. Branch joins need path-sensitive value
    # facts; keeping their original body is cheaper than adding such machinery.
    control = {'b', 'bl', 'br', 'blr', 'ret', 'cbz', 'cbnz', 'tbz', 'tbnz'}
    if steps is None or any((opcode := line.strip().partition(' ')[0]) in control
                           or opcode.startswith('b.') for line in lines):
        return None
    cache = {home: home[0] for kind, _destination, _reads, home in steps
             if kind == 'extract' and 0 <= home[0] < 16 and home[2] == 0}
    return rewrite_scalar_region(lines, cache, tuple(range(16, 32)))


def future_home_uses(fragments):
    """Next reads of the current values, stopping at overlapping writes.

    Fragments belong to one already admitted linear region. This is an
    eviction preference only; write-through homes remain authoritative.
    """
    future, output = {}, {}
    for ordinal in range(len(fragments)-1, -1, -1):
        index, _lines, steps = fragments[ordinal]
        output[index] = dict(future)
        for kind, _destination, _reads, home in reversed(steps):
            if kind == 'insert':
                for alias in list(future):
                    if _overlap(alias, home):
                        del future[alias]
            elif kind == 'extract':
                future[home] = ordinal
    return output


def rewrite_scalar_region(lines, cache, pool, *, fixed_homes=None, diagnostics=None,
                          future_uses=None, direct_low_lanes=False):
    """Allocate one complete scalar fragment; return None on an unknown shape."""
    steps = _shape(lines)
    if steps is None:
        cache.clear()
        return None
    temporaries, rewritten, removed = {}, [], 0
    fixed = fixed_homes or {}
    def fixed_view(home):
        if home in fixed:
            return fixed[home], 0, True
        if home is not None and home[1] == 's':
            container = (home[0], 'd', home[2]//2)
            if container in fixed:
                return fixed[container], home[2]%2, False
        return None

    def split_double(home):
        # A mixed S/D region may be cheaper with two independent S homes.
        # Partial pairs remain unsupported: neither shared storage nor an
        # unselected sibling is authoritative after a promoted write.
        if home is not None and home[1] == 'd':
            low = (home[0], 's', 2*home[2])
            high = (home[0], 's', 2*home[2]+1)
            if low in fixed and high in fixed:
                return fixed[low], fixed[high]
        return None
    # Last uses let a temporary die without evicting a reusable guest value.
    last_use = {}
    for position, (_, _, reads, _) in enumerate(steps):
        for register in reads:
            last_use[register] = position

    def assign(active):
        free = next((r for r in pool if r not in cache.values() and r not in active), None)
        if free is not None:
            return free
        available = [r for r in pool if r not in active]
        if not available:
            raise ValueError('scratch pressure')
        def next_read(home):
            for distance, step in enumerate(steps[position+1:], 1):
                if step[0] == 'extract' and step[3] == home:
                    return distance
                if step[0] == 'insert' and _overlap(step[3], home):
                    return float('inf')
            return len(steps) + (future_uses or {}).get(home, float('inf'))
        # Evict a dead value first, otherwise the one whose next read is
        # farthest away. Aliases sharing a register use their earliest read.
        victim = max(available, key=lambda r: min(
            (next_read(home) for home in cache if cache[home] == r), default=float('inf')))
        for home in list(cache):
            if cache[home] == victim:
                del cache[home]
        return victim

    try:
        for position, (line, step) in enumerate(zip(lines, steps, strict=True)):
            kind, destination, reads, home = step
            if kind == 'extract':
                view = fixed_view(home)
                split = split_double(home)
                if view is None and split is None and any(_overlap(home, other) for other in fixed):
                    raise ValueError('unsupported fixed alias')
                if view is not None and view[1] == 0:
                    temporaries[destination] = view[0]
                    removed += 1
                    continue
                if home in cache:
                    temporaries[destination] = cache[home]
                    removed += 1
                    continue
                if (direct_low_lanes and 0 <= home[0] < 16 and home[2] == 0
                        and not any(_overlap(home, other) for other in fixed)
                        and not any(step[0] == 'insert' and _overlap(home, step[3])
                            for step in steps[position+1:last_use.get(destination, position)+1])):
                    # Unpromoted architectural homes are written through.
                    # Reading their low lane needs no temporary, including
                    # after an overlapping S/D write invalidates the cache.
                    # A promoted alias makes the shared home stale and must
                    # instead use its descriptor-backed fixed view above.
                    temporaries[destination] = home[0]
                    removed += 1
                    if diagnostics is not None:
                        diagnostics['promoted_direct_low_reads'] += 1
                    continue
                active = {r for t, r in temporaries.items() if last_use.get(t, -1) >= position}
                assigned = assign(active)
                temporaries[destination] = assigned
                cache[home] = assigned
                if split is not None:
                    rewritten.extend((f'fmov s{assigned}, s{split[0]}',
                                      f'mov v{assigned}.s[1], v{split[1]}.s[0]'))
                    removed -= 1
                else:
                    vector, lane = (view[0],view[1]) if view is not None else (home[0],home[2])
                    rewritten.append(f'mov {home[1]}{assigned}, v{vector}.{home[1]}[{lane}]')
                continue
            if any(register not in temporaries for register in reads):
                raise ValueError('unbound scratch')
            # Sources use the old value even for an in-place instruction.
            mapping = dict(temporaries)
            if destination is not None:
                # AArch64 scalar destinations may alias an input consumed by
                # this instruction. Only values read again afterwards reserve
                # a register; treating dying inputs as live needlessly evicts
                # cached guest values and restricts the fixed layout.
                active = {r for t, r in temporaries.items() if last_use.get(t, -1) > position}
                following = steps[position+1] if position+1 < len(steps) else None
                following_view = fixed_view(following[3]) if following is not None else None
                if (following is not None and following[0] == 'insert'
                        and following[2] == (destination,) and following_view is not None
                        and following_view[2]
                        and not any(t != destination and r == fixed[following[3]]
                                    and last_use.get(t, -1) > position
                                    for t, r in temporaries.items())):
                    assigned = fixed[following[3]]
                    for alias in list(cache):
                        if cache[alias] == assigned:
                            del cache[alias]
                else:
                    assigned = assign(active)
                temporaries[destination] = assigned
                # Replacement is positional: an in-place source may refer
                # to the old register, while its destination gets a new one.
                first = True
                def rename(match):
                    nonlocal first
                    number = int(match[2])
                    out = assigned if first else mapping.get(number, number)
                    first = False
                    return match[1]+str(out)
            else:
                def rename(match):
                    number = int(match[2])
                    # The first operand of an insert is a guest home.
                    return match[0] if number < 16 else match[1]+str(mapping.get(number, number))
            view = fixed_view(home) if kind == 'insert' else None
            split = split_double(home) if kind == 'insert' else None
            if (kind == 'insert' and view is None and split is None
                    and any(_overlap(home, other) for other in fixed)):
                raise ValueError('unsupported fixed alias')
            if split is not None:
                # Two scalar writes would expose a torn D value to an
                # asynchronous signal between them. Keep the canonical D
                # layout for every region that writes through this D view.
                raise ValueError('split double write needs atomic mapping')
            elif view is not None:
                source = temporaries[reads[0]]
                target, lane, complete = view
                if any(t != reads[0] and r == target and last_use.get(t, -1) > position
                       for t, r in temporaries.items()):
                    raise ValueError('old fixed value remains live')
                for alias in list(cache):
                    if cache[alias] == target:
                        del cache[alias]
                if not complete:
                    # A scalar S write zeros the rest of its native vector.
                    # Insert one lane instead: the D descriptor must retain
                    # the sibling S value for subsequent reads and signals.
                    rewritten.append(f'mov v{target}.s[{lane}], v{source}.s[0]')
                elif source != target:
                    rewritten.append(f'fmov {home[1]}{target}, {home[1]}{source}')
                else:
                    removed += 1
            else:
                code, comment_marker, comment = line.partition('//')
                rewritten.append(_REG.sub(rename, code)+comment_marker+comment)
            if kind == 'insert':
                for alias in list(cache):
                    if _overlap(alias, home):
                        del cache[alias]
                cache[home] = (view[0] if view is not None and view[1] == 0
                               else temporaries[reads[0]])
    except ValueError as error:
        # No partially rewritten PC or speculative cache state escapes.
        cache.clear()
        if diagnostics is not None:
            key = 'promotion_candidate_'+str(error).replace(' ', '_')
            diagnostics[key] += 1
        return None
    return tuple(rewritten), removed


def optimize_scalar_fragments(fragments, fixed_registers, *, labels=None):
    """Fold local transfers with the actual cross-PC scratch live set.

    Fixed registers remain observable through the signal descriptors even
    after their last textual use. Other scratch values need survive only to
    their next consumer. Unknown operations and external edges use the local
    optimizer's conservative CFG facts; no memory access crosses a guest PC.
    """
    from .sr_instruction_optimizer import _live_after, optimize_instruction

    pinned = frozenset(32 + register for register in fixed_registers)
    if labels is not None:
        # Resolve branch targets over the complete region before optimizing a
        # fragment. The instruction worklist includes backedges, so a scratch
        # read on a loop or a non-fallthrough arm retains its real producer.
        # Fixed homes stay observable even when no ordinary read remains.
        flat, ends = [], {}
        for index, lines in fragments.items():
            flat.extend((labels[index]+':', *lines))
            ends[index] = len(flat)-1
        after, _facts = _live_after(flat, live_out=pinned)
        output, counts = {}, Counter()
        for index, lines in fragments.items():
            body, changes = optimize_instruction(lines, fold_memory=False,
                live_out=pinned | after[ends[index]])
            output[index] = body
            counts.update(changes)
        return output, counts
    live, output, counts = pinned, {}, Counter()
    for index, lines in reversed(tuple(fragments.items())):
        live_out = pinned | live
        body, changes = optimize_instruction(lines, fold_memory=False, live_out=live_out)
        output[index] = body
        counts.update(changes)
        if body:
            after, facts = _live_after(body, live_out=live_out)
            reads, writes, _ = facts[0]
            live = reads | (after[0] - writes)
    return {index: output[index] for index in fragments}, counts

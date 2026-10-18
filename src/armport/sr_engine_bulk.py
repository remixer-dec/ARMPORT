"""Schedule closed scalar expression DAGs into SIMD packs.

Dependencies include register read-after-write, write-after-read and
write-after-write edges, including mixed S/D aliases. Only arithmetic moves:
memory and external entries close a region. Fused source operations keep their
scalar form; this pass never contracts or reassociates floating point math.
"""
from collections import defaultdict
import heapq

from .sr_templates_fp import _fp_status_lines
from .sr_engine_lanes import rewrite_scalar_region
from .sr_engine_ir import BulkRegion, PackedValues


def _cells(home):
    vector, kind, lane = home
    width = 1 if kind == 's' else 2
    return tuple(vector*4+lane*width+i for i in range(width))


def _schedule(shapes, results, pack, *, cache=None):
    writers, readers = {}, defaultdict(set)
    successors = [set() for _ in shapes]
    indegree = []
    for index, shape in enumerate(shapes):
        reads = {cell for home in shape.sources for cell in _cells(home)}
        writes = set(_cells(shape.destination))
        dependencies = {writers[cell] for cell in reads | writes if cell in writers}
        dependencies.update(parent for cell in writes for parent in readers[cell])
        for parent in dependencies:
            successors[parent].add(index)
        indegree.append(len(dependencies))
        for cell in writes:
            readers[cell].clear()
            writers[cell] = index
        for cell in reads-writes:
            readers[cell].add(index)
    ready = [index for index, count in enumerate(indegree) if count == 0]
    heapq.heapify(ready)
    by_shape = defaultdict(set)
    for index in ready:
        by_shape[shapes[index].signature].add(index)
    active, lines, packs, packed_pcs = set(ready), [], 0, 0
    scalar, lane_moves_removed = [], 0
    def flush_scalar():
        nonlocal lane_moves_removed
        if not scalar:
            return
        allocation = rewrite_scalar_region(tuple(scalar), {}, tuple(range(16, 32)))
        if allocation is None:
            lines.extend(scalar)
        else:
            rewritten, removed = allocation
            lines.extend(rewritten)
            lane_moves_removed += removed
        scalar.clear()
    status = _fp_status_lines()
    while ready:
        first = heapq.heappop(ready)
        if first not in active:
            continue
        shape = shapes[first]
        maximum = 4 if shape.kind == 's' else 2
        # Ready nodes have no dependency on each other. A shape-indexed set
        # avoids rescanning all remaining expressions for each pack.
        group = heapq.nsmallest(maximum, by_shape[shape.signature])
        vector = pack([results[i] for i in group], cache=cache) if len(group) > 1 else None
        if vector is None:
            if cache is not None:
                cache.clear()
            group = [first]
            scalar.extend(results[first].lines[:-len(status)])
        else:
            flush_scalar()
            lines.extend(vector[:-len(status)])
            packs += 1
            packed_pcs += len(group)
        for index in group:
            active.remove(index)
            by_shape[shapes[index].signature].remove(index)
        # Publish ready children only after every member of the current SIMD
        # pack has completed, preserving simultaneous lane writes.
        for index in group:
            for child in sorted(successors[index]):
                indegree[child] -= 1
                if indegree[child] == 0:
                    active.add(child)
                    by_shape[shapes[child].signature].add(child)
                    heapq.heappush(ready, child)
    flush_scalar()
    return tuple(lines), packs, packed_pcs, lane_moves_removed


def lower_bulk(pcs, bodies, results, entries, protected, graph, pack):
    output, rules, regions = list(bodies), {}, []
    counts = dict(bulk_regions=0, simd_groups=0, simd_source_pcs=0,
                  bulk_scalar_pcs=0, bulk_status_commits_removed=0,
                  bulk_lane_moves_removed=0, fixed_register_regions=0,
                  fixed_register_homes=0, static_common_path_before=0,
                  static_common_path_after=0, packed_value_cache_regions=0,
                  packed_value_cache_hits=0, packed_value_cache_instructions_saved=0)
    index = 0
    while index < len(pcs):
        shape = None if index in protected else graph(results.get(pcs[index].rva))
        if shape is None:
            index += 1
            continue
        end, shapes = index+1, [shape]
        while end < len(pcs) and end-index < 4096:
            if (end in protected or pcs[end].rva in entries
                    or pcs[end].rva != pcs[end-1].rva+pcs[end-1].size):
                break
            following = graph(results.get(pcs[end].rva))
            if following is None:
                break
            shapes.append(following)
            end += 1
        if end-index < 2:
            index = end
            continue
        scalar_results = [results[pc.rva] for pc in pcs[index:end]]
        fast, packs, packed_pcs, lane_moves = _schedule(shapes, scalar_results, pack)
        cache = PackedValues()
        cached, cached_packs, cached_pcs, cached_moves = _schedule(shapes, scalar_results, pack, cache=cache)
        cache_saving = len(fast)-len(cached)
        cache_hits = cache.hits if cache_saving > 0 else 0
        if cache_saving > 0:
            fast, packs, packed_pcs, lane_moves = cached, cached_packs, cached_pcs, cached_moves
        prologue, epilogue = ('mov w11, #1', 'str w11, [x15, #12]'), ()
        from .sr_engine_registers import fixed_register_body
        fixed = fixed_register_body(shapes)
        fixed_homes = 0
        if fixed is not None:
            setup, arithmetic, stores, homes = fixed
            if len(setup)+len(arithmetic)+len(stores) < len(prologue)+len(fast):
                prologue, fast, epilogue = setup, arithmetic, stores
                fixed_homes, packs, packed_pcs = homes, 0, 0
                cache_saving, cache_hits = 0, 0
                lane_moves = sum(len(shape.sources)+1 for shape in shapes)-homes*2
        # Four trap-guard instructions, marker publication, one terminal
        # commit, marker clear and one branch must save actual instructions.
        overhead = 4+len(prologue)+len(epilogue)+len(_fp_status_lines())+1+1
        if len(fast)+overhead >= sum(len(result.lines) for result in scalar_results):
            index = end
            continue
        label = f'.Lsr_bulk_{pcs[index].rva:08x}'
        output[index] = ('mrs x17, fpcr', 'movz w12, #0x9f00', 'and w17, w17, w12',
            f'cbnz w17, {label}_scalar', *prologue,
            *fast, *epilogue, *_fp_status_lines(), 'str wzr, [x15, #12]',
            f'b .Lge_{pcs[end-1].rva:08x}', f'{label}_scalar:', *output[index])
        for at in range(index, end):
            rules[at] = ('fixed-fp-register-layout',) if fixed_homes else ('ordered-expression-dag',)
        regions.append(BulkRegion(index, end-1, bool(fixed_homes), label+'_scalar'))
        counts['bulk_regions'] += 1
        counts['simd_groups'] += packs
        counts['simd_source_pcs'] += packed_pcs
        counts['bulk_scalar_pcs'] += end-index-packed_pcs
        counts['bulk_status_commits_removed'] += end-index-1
        counts['bulk_lane_moves_removed'] += lane_moves
        counts['fixed_register_regions'] += bool(fixed_homes)
        counts['fixed_register_homes'] += fixed_homes
        counts['packed_value_cache_regions'] += cache_saving > 0
        counts['packed_value_cache_hits'] += cache_hits
        counts['packed_value_cache_instructions_saved'] += max(0, cache_saving)
        counts['static_common_path_before'] += sum(len(result.lines) for result in scalar_results)
        counts['static_common_path_after'] += len(fast)+overhead
        index = end
    return tuple(output), rules, counts, tuple(regions)

"""Atomic, register-only SIMD DAGs with a single observation retirement.

SSA values keep architectural lanes untouched until every operation completes.
Only nonfaulting scalar expressions enter a DAG. Memory, predicates, alternate
entries, mixed-width aliases and register pressure close or reject it. FP traps
use the original source-ordered cold bodies. No expression is reassociated.
"""
from collections import Counter, defaultdict
import heapq
import re
from itertools import combinations

from .sr_engine_ir import _ARITH, _scalar_graph, _gather, _overlap
from .sr_fp_liveness import materialize_status
from .sr_templates_fp import _fp_status_lines
from .sr_range_optimizer import count_instructions


def _addressed_literal_load(register, label):
    """Load a nearby function literal without depending on LDR's +/-1 MiB reach.

    Coverage instrumentation can make a formerly short literal reference
    exceed AArch64's literal range. ADRP plus the low-12 relocation remains
    valid throughout the shared object's addressable range. x16 is reserved
    as the translator's IP0 scratch and is not allocated to guest state.
    """
    return (f'adrp x16, {label}', f'ldr {register}, [x16, :lo12:{label}]')


def _table_gathers(lines, kind):
    """Share immutable byte-permutation indexes across scattered gathers.

    TBL copies bits, without floating-point exceptions or arithmetic changes.
    Index vectors occupy the four retirement banks only until computation
    finishes. They are dead before those banks receive their final values.
    """
    width, cell = (4,4) if kind=='s' else (2,8)
    pattern=re.compile(r'dup v(\d+)\.'+str(width)+kind+r', v(\d+)\.'+kind+r'\[(\d+)\]$')
    insert=re.compile(r'mov v(\d+)\.'+kind+r'\[(\d+)\], v(\d+)\.'+kind+r'\[(\d+)\]$')
    gathers, at = {}, 0
    frequency=Counter()
    while at<len(lines):
        match=pattern.fullmatch(lines[at])
        if match is None:
            at+=1;continue
        target=int(match[1]);values=[(int(match[2]),int(match[3]))]*width
        end=at+1
        while end<len(lines):
            part=insert.fullmatch(lines[end])
            if part is None or int(part[1])!=target: break
            values[int(part[2])]=(int(part[3]),int(part[4]));end+=1
        low=min(v for v,_ in values); high=max(v for v,_ in values)
        if end-at>=3 and high-low<4 and high<28:
            key=tuple((v-low)*16+lane*cell+b for v,lane in values for b in range(cell))
            gathers[at]=(end,target,low,high,key)
            frequency[key]+=end-at-1
        at=end
    indexes={key:28+i for i,key in enumerate(sorted(frequency,key=lambda k:(-frequency[k],k))[:4])}
    output,literals,loaded=[],[],set()
    at=0
    while at<len(lines):
        item=gathers.get(at)
        if item is None or item[4] not in indexes:
            output.append(lines[at]);at+=1;continue
        end,target,low,high,key=item
        index=indexes[key]
        if key not in loaded:
            label=f'.Lsr_dag_gather_index_{index}'
            output.extend(_addressed_literal_load(f'q{index}', label))
            literals.extend((label+':','.byte '+', '.join(map(str,key))))
            loaded.add(key)
        registers=', '.join(f'v{n}.16b' for n in range(low,high+1))
        output.append(f'tbl v{target}.16b, {{{registers}}}, v{index}.16b')
        at=end
    return output,tuple(literals)


def schedule(shapes):
    """Choose a complete plan, including gather retention's register pressure."""
    plans = [plan for enabled in (False, True) for lookahead in (False, True)
             if (plan := _schedule(shapes, cache_gathers=enabled, lookahead=lookahead)) is not None]
    def cost(plan):
        return (count_instructions((*plan[0], *plan[1]))
                +3*sum(line.startswith(('fadd ','fsub ','fmul ','fdiv ','fabs ','fneg ','fsqrt '))
                       for line in plan[0]))
    return min(plans, key=cost) if plans else None


def _schedule(shapes, *, cache_gathers, lookahead=True):
    """Return disposable SIMD computation and final packed values, or reject."""
    homes = sorted({h for s in shapes for h in (*s.sources, s.destination)})
    if (len({s.kind for s in shapes}) != 1 or any(_overlap(a,b)
            for i,a in enumerate(homes) for b in homes[i+1:])):
        return None
    kind = shapes[0].kind
    width = 4 if kind == 's' else 2
    versions, inputs, children = {}, [], [set() for _ in shapes]
    degree = []
    for index, shape in enumerate(shapes):
        if any(_ARITH.fullmatch(op) is None for op in shape.operations):
            return None
        refs = tuple(versions.get(home, home) for home in shape.sources)
        inputs.append(refs)
        parents = {ref for ref in refs if isinstance(ref,int)}
        degree.append(len(parents))
        for parent in parents:
            children[parent].add(index)
        versions[shape.destination] = index
    if len(versions) > (16 if kind == 's' else 8):
        return None
    uses = Counter(ref for refs in inputs for ref in refs)
    uses.update(versions.values())
    locations = {home:home for home in homes}
    occupants, free = {}, set(range(16,28))
    active = {i for i,n in enumerate(degree) if not n}
    ready = list(active)
    heapq.heapify(ready)
    buckets = defaultdict(set)
    for i in ready:
        buckets[shapes[i].signature].add(i)
    lines, packs = [], 0
    packed = {}
    while ready:
        first = heapq.heappop(ready)
        if first not in active:
            continue
        shape = shapes[first]
        candidates = sorted(buckets[shape.signature])[:32]
        possibilities = set()
        orderings = [candidates]
        for argument in range(len(shape.sources)):
            by_value, by_vector = defaultdict(list), defaultdict(list)
            for i in candidates:
                ref=inputs[i][argument]
                by_value[ref].append(i)
                by_vector[locations[ref][0]].append(i)
            orderings.extend(by_value.values())
            orderings.extend(sorted(values,key=lambda i:(locations[inputs[i][argument]],i))
                             for values in by_vector.values())
        for ordering in orderings:
            for size in range(1,min(width,len(ordering))+1):
                possibilities.add(tuple(sorted(ordering[:size],key=lambda i:shapes[i].destination)))
        def gather_cost(values):
            reg=values[0][0]
            if (len(values)>1 and reg in occupants and len(occupants[reg])==len(values)
                    and all(value==(reg,kind,i) for i,value in enumerate(values))):
                return 0
            return len(_gather(16,values,kind)[0])
        def cost(group):
            moves=sum(0 if cache_gathers and tuple(inputs[i][arg] for i in group) in packed
                      else gather_cost(tuple(locations[inputs[i][arg]] for i in group))
                      for arg in range(len(shape.sources)))
            # Prefer reusable broadcasts and intact producer vectors over
            # arbitrary destination order. A real padded lane duplicates lane
            # zero; it cannot introduce an exception absent in the source.
            return ((moves+4*len(shape.operations))/len(group),-len(group),group)
        group=(min(possibilities,key=cost) if lookahead else
               tuple(sorted(candidates[:width],key=lambda i:shapes[i].destination)))
        if first not in group:
            heapq.heappush(ready,first)
        temporary, pinned = set(), set()
        def allocate():
            if not free and cache_gathers:
                # Gather copies are disposable. Evict the oldest unused copy,
                # never a current operand or an SSA result awaiting a consumer.
                victim = next((key for key,reg in packed.items() if reg not in pinned), None)
                if victim is not None:
                    free.add(packed.pop(victim))
            if not free:
                raise OverflowError
            reg = min(free)
            free.remove(reg)
            temporary.add(reg)
            return reg
        try:
            mapping = {}
            for argument, original in enumerate(shape.input_registers):
                key = tuple(inputs[i][argument] for i in group)
                if cache_gathers and key in packed:
                    reg = packed[key]
                    pinned.add(reg)
                    mapping[original] = f'v{reg}.{width}{kind}'
                    continue
                values = tuple(locations[inputs[i][argument]] for i in group)
                source=values[0][0]
                if (source in occupants and len(occupants[source])==len(values)
                        and all(value==(source,kind,i) for i,value in enumerate(values))):
                    mapping[original]=f'v{source}.{width}{kind}'
                    continue
                # _gather may return an existing complete vector directly.
                reg = allocate()
                gather, operand = _gather(reg,values,kind)
                lines.extend(gather)
                mapping[original] = operand
                if not gather:
                    temporary.remove(reg)
                    free.add(reg)
                elif cache_gathers:
                    packed[key] = reg
                    pinned.add(reg)
            for operation in shape.operations:
                op = _ARITH.fullmatch(operation)
                dest = allocate()
                args = [mapping[int(op[5])]]
                if op[7] is not None:
                    args.append(mapping[int(op[7])])
                lines.append(f'{op[1]} v{dest}.{width}{kind}, '+', '.join(args))
                mapping[int(op[3])] = f'v{dest}.{width}{kind}'
            result = int(mapping[shape.output_register].split('.')[0][1:])
        except OverflowError:
            return None
        for lane,i in enumerate(group):
            locations[i] = (result,kind,lane)
        occupants[result] = set(group)
        temporary.remove(result)
        for i in group:
            for ref in inputs[i]:
                uses[ref] -= 1
        for key,reg in list(packed.items()):
            if any(uses[ref] == 0 for ref in key):
                del packed[key]
                free.add(reg)
        free.update(temporary-set(packed.values()))
        for reg, values in list(occupants.items()):
            if all(uses[value] == 0 for value in values):
                free.add(reg)
                del occupants[reg]
        for i in group:
            active.remove(i)
            buckets[shape.signature].remove(i)
            for child in sorted(children[i]):
                degree[child] -= 1
                if degree[child] == 0:
                    active.add(child)
                    buckets[shapes[child].signature].add(child)
                    heapq.heappush(ready,child)
        packs += len(group)>1
    if packs < 2:
        return None
    lines,literals=_table_gathers(lines,kind)
    final = sorted(versions.items())
    by_register=defaultdict(list)
    for item in final:
        by_register[locations[item[1]][0]].append(item)
    choices=[]
    registers=sorted(by_register)
    for count in range(min(4,len(registers))+1):
        for retained in combinations(registers,count):
            remaining=[item for item in final if locations[item[1]][0] not in retained]
            if len(remaining)>(4-count)*width:
                continue
            bins=[[(locations[version][2],home,version) for home,version in by_register[reg]] for reg in retained]
            remaining.sort(key=lambda item:(locations[item[1]],item[0]))
            bins.extend([[(i,home,version) for i,(home,version) in enumerate(remaining[start:start+width])]
                         for start in range(0,len(remaining),width)])
            choices.append((retained,bins))
    from .sr_engine_lowering import _coalesce_vector_copies
    best=None
    for retained,bins in choices:
        banks=list(range(28,32))
        descriptors,stores,copies=[127]*16,[],[]
        for b,items in enumerate(bins):
            if b<len(retained): banks[b]=retained[b]
            else:
                for element,home,version in items:
                    vector,_,part=locations[version]
                    copies.append(f'mov v{banks[b]}.{kind}[{element}], v{vector}.{kind}[{part}]')
            for element,home,version in items:
                target,k,part=home
                slot=b*4+element*(1 if kind=='s' else 2)
                descriptors[slot]=target*width+part+(64 if kind=='d' else 0)
                stores.append(f'mov v{target}.{k}[{part}], v{banks[b]}.{k}[{element}]')
        stores,_=_coalesce_vector_copies(stores)
        cost=count_instructions((*copies,*stores))
        if best is None or cost<best[0]: best=(cost,copies,stores,banks,descriptors)
    _,copies,stores,banks,descriptors=best
    lines.extend(copies)
    lo = (sum(code<<(7*i) for i,code in enumerate(descriptors[:8]))
          | (banks[0]-16)<<56 | (banks[1]-16)<<60)
    hi = (sum(code<<(7*i) for i,code in enumerate(descriptors[8:]))
          | (banks[2]-16)<<56 | (banks[3]-16)<<60)
    return tuple(lines), tuple(stores), lo, hi, packs, literals


def lower_dag_regions(pcs,bodies,results,decoded,entries,*,lazy=False,candidate_reports=None):
    output, rules, regions, counts = list(bodies), {}, {}, Counter()
    run = []
    written = set()
    def finish():
        if len(run)<3 or run[-1]+1>=len(pcs):
            run.clear();written.clear();return
        built = schedule([_scalar_graph(results[pcs[i].rva]) for i in run])
        if built is None:
            run.clear();written.clear();return
        arithmetic,scatter,lo,hi,packs,literals = built
        first,last = run[0],run[-1]
        literal_prefix=f'.Lsr_dag_{pcs[first].rva:08x}_gather_index_'
        arithmetic=tuple(line.replace('.Lsr_dag_gather_index_',literal_prefix) for line in arithmetic)
        literals=tuple(line.replace('.Lsr_dag_gather_index_',literal_prefix) for line in literals)
        cold = lambda i:f'.Lsr_dag_cold_{pcs[i].rva:08x}'
        guard = ('adrp x11, :got:sr_rt_region_cache_enabled',
            'ldr x11, [x11, :got_lo12:sr_rt_region_cache_enabled]',
            'ldr w11, [x11]',f'cbz w11, {cold(first)}',
            'ldr w11, [x15]', 'mov w12, #0x9f00', 'and w11, w11, w12',
            f'cbnz w11, {cold(first)}',
            *materialize_status(f'.Lsr_dag_status_{pcs[first].rva:08x}'))
        descriptor = f'.Lsr_dag_descriptor_{pcs[first].rva:08x}'
        retire = (*_addressed_literal_load('x14', descriptor),
                  'ldr x17, [x16, :lo12:'+descriptor+'+8]',
                  'mov w11, #9','str w11, [x15, #12]')
        commit = (('mov w11, #1','str w11, [x15, #12]') if lazy else
                  (*_fp_status_lines(),'str wzr, [x15, #12]'))
        fast = (*guard,*arithmetic,*retire,*scatter,*commit,f'b .Lge_{pcs[last].rva:08x}')
        saved = sum(count_instructions(bodies[i]) for i in run)-count_instructions(fast)
        if saved<=0:
            run.clear();written.clear();return
        for i in run:
            observed = f'sr_region_observed_{pcs[first].rva:08x}'
            prefix = ((*guard,*arithmetic,*retire,observed+':',*scatter,*commit,
                       f'b .Lge_{pcs[last].rva:08x}') if i==first else (f'b {cold(i)}',))
            original = (*bodies[i], *((f'b {cold(i+1)}',) if i!=last else ()))
            # Both paths jump over this pool. Keep it inside the owning PC
            # span, so copied function objects retain the literal references
            # and the assembler's data mapping symbols exclude it from code.
            pool = (('.p2align 4', descriptor+':', f'.quad {lo}, {hi}', *literals)
                    if i == first else ())
            metadata = dict(entry_rva=pcs[first].rva,last_rva=pcs[last].rva,
                            cold_symbol=f'sr_region_cold_{pcs[i].rva:08x}')
            if i==first:
                following=pcs[last+1]
                metadata.update(observation_symbol=observed,observation_rva=following.rva,
                    observation_isa=following.isa,observation_size=following.size)
            output[i] = (*prefix,metadata['cold_symbol']+':',cold(i)+':',*original,*pool)
            rules[i] = ('atomic-simd-dag',)
            regions[i] = metadata
        region_counts=dict(native_simd_regions=1,native_simd_groups=packs,
            native_simd_entry_status_observers=1,
            native_simd_dag_regions=1,native_simd_source_pcs=len(run),
            native_simd_arithmetic_removed=(sum(len(_scalar_graph(results[pcs[i].rva]).operations)
                for i in run)-sum(line.startswith(('fadd ','fsub ','fmul ','fdiv ','fabs ','fneg ','fsqrt '))
                                   for line in arithmetic)),
            native_simd_common_path_saved=saved)
        counts.update(region_counts)
        if candidate_reports is not None:
            candidate_reports[first]=(tuple(run),region_counts)
        run.clear();written.clear()
    previous = None
    for i,pc in enumerate(pcs):
        instruction=decoded.get(pc.rva)
        shape = _scalar_graph(results.get(pc.rva))
        if (pc.isa!='A32' or instruction is None or instruction.conditional):
            shape=None
        if (shape is None or pc.rva!=previous or pc.rva in entries or len(run)>=4096
                or (run and (shape.kind!=_scalar_graph(results[pcs[run[0]].rva]).kind
                             or len(written|{shape.destination})>(16 if shape.kind=='s' else 8)))):
            finish()
        if shape is not None:
            run.append(i);written.add(shape.destination)
        previous=pc.rva+pc.size
    finish()
    return tuple(output),rules,regions,dict(counts)

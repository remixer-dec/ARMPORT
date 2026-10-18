"""Atomic SIMD packs of independent adjacent scalar VFP instructions.

Independent f32/f64 operations can target arbitrary nonoverlapping lanes. Before
the host arithmetic, observers see the first source PC; after it, observers
see the following source PC. Enabled FP traps and patched code retain the
complete independent scalar bodies.
"""
from collections import Counter

from .sr_engine_ir import _scalar_graph, _simd
from .sr_engine_registers import _constant
from .sr_fp_liveness import materialize_status
from .sr_range_optimizer import count_instructions
from .sr_templates_fp import _fp_status_lines


def lower_simd_regions(pcs, bodies, results, decoded, entries, *, lazy=False):
    output, rules, regions, counts = list(bodies), {}, {}, Counter()
    status = _fp_status_lines()
    at = 0
    while at < len(pcs):
        shape = _scalar_graph(results.get(pcs[at].rva))
        width = (4 if shape.kind == 's' else 2) if shape else 0
        end = at+width
        if not width or end >= len(pcs):
            at += 1
            continue
        group = [results.get(pc.rva) for pc in pcs[at:end]]
        shapes = [_scalar_graph(result) for result in group]
        if (any(value is None or len(value.operations) != 1 for value in shapes)
                or any(pcs[i+1].rva != pcs[i].rva+pcs[i].size for i in range(at,end))
                or any(pcs[i].rva in entries for i in range(at+1,end))
                or any((instruction := decoded.get(pc.rva)) is None or instruction.conditional
                       for pc in pcs[at:end])):
            at += 1
            continue
        destination = shapes[0].destination[0]
        complete = {value.destination for value in shapes} == {
            (destination,shape.kind,lane) for lane in range(width)}
        # Naturally order a complete destination, keeping its input operands
        # together. Independence is checked again by the expression packer.
        if complete:
            group = [result for _,result in sorted(zip(
                (value.destination[2] for value in shapes),group))]
        packed = _simd(group)
        if packed is None:
            at += 1
            continue
        first, last = pcs[at], pcs[end-1]
        def cold(i):
            return f'.Lsr_simd_cold_{pcs[i].rva:08x}'
        # Guest control bits are already in the context image: no FPCR read.
        # Guards preserve guest NZCV, as do gathers and vector arithmetic.
        guard = ('adrp x11, :got:sr_rt_region_cache_enabled',
                 'ldr x11, [x11, :got_lo12:sr_rt_region_cache_enabled]',
                 'ldr w11, [x11]', f'cbz w11, {cold(at)}',
                 'ldr w11, [x15]', 'mov w12, #0x9f00', 'and w11, w11, w12',
                 f'cbnz w11, {cold(at)}')
        commit = () if lazy else (*status, 'str wzr, [x15, #12]')
        if complete:
            # The host arithmetic writes a complete architectural Q atomically.
            arithmetic = packed[:-len(status)-1]
            opcode, _, operands = arithmetic[-1].partition(' ')
            _, separator, sources = operands.partition(', ')
            if not separator:
                at += 1
                continue
            arrangement = '4s' if shape.kind == 's' else '2d'
            arithmetic = (*arithmetic[:-1], f'{opcode} v{destination}.{arrangement}, {sources}')
            guard = (*guard, 'mov w11, #1', 'str w11, [x15, #12]')
            retirement, scatter = (), ()
        else:
            # Arbitrary destinations retire through one context-word store.
            # Until that store, flags and architectural lanes remain old. A
            # signal afterward reconstructs every destination from the result
            # vector, including interruptions during the subsequent scatter.
            arithmetic = packed[:-len(status)-width]
            scatter = packed[-len(status)-width:-len(status)]
            result = shapes[0].output_register
            codes = [v*(4 if k == 's' else 2)+lane+(64 if k == 'd' else 0)
                     for v,k,lane in (value.destination for value in shapes)]
            codes += [127]*(4-width)
            descriptor = (sum(code<<(7*i) for i,code in enumerate(codes))
                          | result<<28 | int(shape.kind == 'd')<<33)
            guard = (*guard, *materialize_status(f'.Lsr_simd_status_{first.rva:08x}'),
                     *_constant('x14',descriptor), 'mov x17, #0')
            retirement = ('mov w11, #5', 'str w11, [x15, #12]')
            if lazy:
                commit = ('mov w11, #1', 'str w11, [x15, #12]')
        after = (*guard,*arithmetic,*retirement,*scatter,*commit,f'b .Lge_{last.rva:08x}')
        before_count = sum(count_instructions(body) for body in bodies[at:end])
        saved = before_count-count_instructions(after)
        if saved <= 0:
            at += 1
            continue
        for i in range(at,end):
            prefix = (f'b {cold(i)}',)
            metadata = dict(entry_rva=first.rva,last_rva=last.rva,
                            cold_symbol=f'sr_region_cold_{pcs[i].rva:08x}')
            if i == at:
                observed = f'sr_region_observed_{first.rva:08x}'
                prefix = (*guard,*arithmetic,*retirement,observed+':',*scatter,*commit,
                          f'b .Lge_{last.rva:08x}')
                metadata.update(observation_symbol=observed,observation_rva=pcs[end].rva,
                                observation_isa=pcs[end].isa,observation_size=pcs[end].size)
            original = tuple(bodies[i])
            if i+1 < end:
                original = (*original,f'b {cold(i+1)}')
            output[i] = (*prefix,metadata['cold_symbol']+':',cold(i)+':',*original)
            regions[i] = metadata
            rules[i] = ('native-simd-expression',)
        counts.update(native_simd_regions=1,native_simd_groups=1,native_simd_source_pcs=width,
                      native_simd_common_path_saved=saved)
        if not complete:
            counts.update(native_simd_pending_groups=1,native_simd_entry_status_observers=1)
        at = end
    return tuple(output),rules,regions,dict(counts)

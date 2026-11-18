"""Atomic SIMD packs of independent adjacent scalar VFP instructions.

Independent f32/f64 operations can target arbitrary nonoverlapping lanes. Before
the host arithmetic, observers see the first source PC; after it, observers
see the following source PC. Enabled FP traps and patched code retain the
complete independent scalar bodies.
"""
from collections import Counter

from .sr_engine_ir import (
    pack_scalar_graphs, patchable_region_guard, patchable_region_metadata,
    region_cold_label, scalar_graph_lookup,
)
from .sr_engine_registers import _constant
from .sr_fp_liveness import materialize_status
from .sr_range_optimizer import count_instructions
from .sr_fp_status_asm import fp_status_lines


def lower_simd_regions(pcs, bodies, results, decoded, entries, *, lazy=False, graph_at=None):
    if graph_at is None:
        graph_at = scalar_graph_lookup(results)
    output, rules, regions, counts = list(bodies), {}, {}, Counter()
    status = fp_status_lines()
    at = 0
    while at < len(pcs):
        shape = graph_at(pcs[at].rva)
        width = (4 if shape.kind == 's' else 2) if shape else 0
        end = at+width
        if not width or end >= len(pcs):
            at += 1
            continue
        shapes = [shape, *(graph_at(pc.rva) for pc in pcs[at+1:end])]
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
        group = sorted(shapes, key=lambda value: value.destination[2]) if complete else shapes
        packed = pack_scalar_graphs(group)
        if packed is None:
            at += 1
            continue
        first, last = pcs[at], pcs[end-1]
        def cold(i):
            return region_cold_label(pcs[i].rva, 'simd')
        # Guest control bits are already in the context image: no FPCR read.
        # Guards preserve guest NZCV, as do gathers and vector arithmetic.
        guard = (*patchable_region_guard(first.rva),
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
            metadata = patchable_region_metadata(pcs[i], first, last, following=pcs[end])
            if i == at:
                observed = metadata['observation_symbol']
                prefix = (*guard,*arithmetic,*retirement,observed+':',*scatter,*commit,
                          f'b .Lge_{last.rva:08x}')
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

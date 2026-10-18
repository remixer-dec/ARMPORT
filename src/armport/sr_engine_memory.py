"""Adjacent VFP transfers with an atomic architectural commit.

Only naturally ordered, complete D/Q destinations qualify. A page guard
retains original scalar fault order when a later access could fault on a
different page. Interior entries and patches always retain independent cold
bodies. This pass never moves a transfer across another source instruction.
"""
from collections import Counter

from .sr_decode import Mem, VReg
from .sr_engine_labels import clone_private_labels
from .sr_range_optimizer import count_instructions


def _shape(pc, result, instruction):
    if (result is None or instruction is None or pc.isa != 'A32'
            or instruction.mnemonic not in {'vldr', 'vstr'} or instruction.conditional
            or result.control_kind != 'fallthrough' or result.trap_code is not None
            or len(instruction.operands) != 2):
        return None
    register, memory = instruction.operands
    if (not isinstance(register, VReg) or register.kind not in {'s', 'd'}
            or not isinstance(memory, Mem) or memory.base == 15
            or memory.reg is not None or not memory.index or memory.wback):
        return None
    return register, memory, instruction.mnemonic == 'vldr'


def lower_memory_regions(pcs, bodies, results, decoded, entries, protected=()):
    output, rules, regions, counts = list(bodies), {}, {}, Counter()
    taken = set(protected)
    at = 0
    while at < len(pcs):
        shape = _shape(pcs[at], results.get(pcs[at].rva), decoded.get(pcs[at].rva))
        if at in taken or shape is None:
            at += 1
            continue
        register, memory, load = shape
        width = 4 if register.kind == 's' else 8
        chosen = None
        for length in ((8, 4, 2) if width == 4 else (4, 2)):
            end = at+length
            total = length*width
            if end >= len(pcs) or register.n % length:
                continue
            shapes = [_shape(pc, results.get(pc.rva), decoded.get(pc.rva)) for pc in pcs[at:end]]
            if any(value is None for value in shapes):
                continue
            if any(i in taken or (i > at and pcs[i].rva in entries)
                   or pcs[i+1].rva != pcs[i].rva+4 for i in range(at, end)):
                continue
            offset = memory.imm if memory.add else -memory.imm
            if any(other.kind != register.kind or other.n != register.n+lane
                   or access != load or mem.base != memory.base
                   or (mem.imm if mem.add else -mem.imm) != offset+lane*width
                   for lane, (other, mem, access) in enumerate(shapes)):
                continue
            # Retain the first exact address and optional alignment check.
            first = tuple(line for line in bodies[at] if not line.lstrip().startswith('//'))
            vector = register.n*width//16
            lane = register.n*width%16//width
            move = f'mov v{vector}.{register.kind}[{lane}], v16.{register.kind}[0]'
            extract = f'mov {register.kind}16, v{vector}.{register.kind}[{lane}]'
            tail = ((f'ldr {register.kind}16, [x12]', move) if load else
                    (extract, f'str {register.kind}16, [x12]'))
            if first[-2:] != tail:
                continue
            cold = f'.Lsr_memory_cold_{pcs[at].rva:08x}'
            guard = ('adrp x11, :got:sr_rt_region_cache_enabled',
                     'ldr x11, [x11, :got_lo12:sr_rt_region_cache_enabled]',
                     'ldr w11, [x11]', f'cbz w11, {cold}')
            page = ('and x11, x12, #4095', f'add x11, x11, #{total-1}',
                    f'tbnz x11, #12, {cold}')
            if total == 8:
                # One MOV commits both S values while preserving sibling D.
                half = register.n//2 % 2
                access = (('ldr d16, [x12]', f'mov v{vector}.d[{half}], v16.d[0]') if load
                          else (f'mov d16, v{vector}.d[{half}]', 'str d16, [x12]'))
            elif total == 16:
                access = (f'{"ldr" if load else "str"} q{vector}, [x12]',)
            else:
                access = (f'{"ldp" if load else "stp"} q{vector}, q{vector+1}, [x12]',)
            address = clone_private_labels(first[:-2], '_memory_fast')
            if address is None:
                continue
            fast = (*guard, *address, *page, *access)
            saved = sum(count_instructions(body) for body in bodies[at:end])-count_instructions(fast)-1
            if saved > 0:
                chosen = end, fast, saved
                break
        if chosen is None:
            at += 1
            continue
        end, fast, saved = chosen
        last = pcs[end-1]
        for i in range(at, end):
            cold = f'.Lsr_memory_cold_{pcs[i].rva:08x}'
            metadata = dict(entry_rva=pcs[at].rva, last_rva=last.rva,
                            cold_symbol=f'sr_region_cold_{pcs[i].rva:08x}')
            prefix = (f'b {cold}',)
            if i == at:
                observed = f'sr_region_observed_{pcs[at].rva:08x}'
                prefix = (*fast, observed+':', f'b .Lge_{last.rva:08x}')
                metadata.update(observation_symbol=observed, observation_rva=pcs[end].rva,
                                observation_isa=pcs[end].isa, observation_size=pcs[end].size)
            original = tuple(bodies[i])
            if i+1 < end:
                original = (*original, f'b .Lsr_memory_cold_{pcs[i+1].rva:08x}')
            output[i] = (*prefix, metadata['cold_symbol']+':', cold+':', *original)
            regions[i] = metadata
            rules[i] = ('adjacent-memory',)
        counts.update(adjacent_memory_regions=1, adjacent_memory_source_pcs=end-at,
                      adjacent_memory_common_path_saved=saved)
        at = end
    return tuple(output), rules, regions, dict(counts)

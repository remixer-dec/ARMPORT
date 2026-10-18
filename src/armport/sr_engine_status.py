"""Lazy scalar status regions with signal-frame materialization at faults.

This is a new opt-in runtime contract. Legacy v1 batching and its source/cache
identities remain untouched. Hardware FPSR is cumulative; the context marker
lets signal observations reconstruct its current value between commits.
"""
import re

from .sr_decode import SysReg, VReg
from .sr_templates_fp import _fp_status_lines
from .sr_range_optimizer import count_instructions
from .errors import InputError

_SCALAR = frozenset({'vabs', 'vadd', 'vsub', 'vmul', 'vdiv', 'vneg', 'vnmul',
                     'vsqrt', 'vmla', 'vmls', 'vnmla', 'vnmls', 'vfma', 'vfms',
                     'vcmp', 'vcmpe', 'vcvt', 'vcvtr'})
_BEGIN = ('mrs x11, fpcr', 'movz w12, #0x9f00', 'and w11, w11, w12',
          'clz w11, w11', 'lsr w11, w11, #5', 'str w11, [x15, #12]')


def lower_status_runs(pcs, bodies, results, decoded, entries, protected, status_rules,
                      *, routing_cost=1):
    """Publish lazy status once across a patch-deoptimizable linear run.

    Each retained cold PC is independently executable. A mod patch disables
    these runs through the existing four-word guard and enters those cold PCs,
    so it cannot clear the marker between two hot operations. No arithmetic,
    memory access, fault PC, FP control or observation boundary is changed.
    """
    from .sr_engine_labels import clone_private_labels
    from .sr_fp_liveness import _transparent_body
    from .sr_instruction_optimizer import optimize_instruction

    output, rules, regions, counts = list(bodies), {}, {}, {}
    marker = ('mov w11, #1', 'str w11, [x15, #12]')
    run = []
    previous = None

    def closed_body(lines):
        code = [line.partition('//')[0].strip() for line in lines]
        labels = {line[:-1] for line in code if line.endswith(':')}
        for line in code:
            opcode = line.partition(' ')[0]
            if opcode in {'br', 'ret'}:
                return False
            if (opcode in {'b', 'cbz', 'cbnz', 'tbz', 'tbnz'} or opcode.startswith('b.')):
                if line.rsplit(' ', 1)[-1] not in labels:
                    return False
        return True

    def finish():
        marked = [i for i in run if tuple(bodies[i][:2]) == marker]
        if len(marked) < 2:
            run.clear()
            return
        # Keep unrelated leading/trailing PCs independently patchable, and
        # charge every intervening PC's routing cost before admitting a run.
        members = run[run.index(marked[0]):run.index(marked[-1])+1]
        first, last = members[0], members[-1]
        fast = {i: optimize_instruction(bodies[i] if i == first
            or tuple(bodies[i][:2]) != marker else bodies[i][2:])[0] for i in members}
        before = sum(count_instructions(optimize_instruction(bodies[i])[0]) for i in members)
        after = 4 + routing_cost*len(members) + sum(count_instructions(fast[i]) for i in members)
        if after >= before:
            run.clear()
            return
        cloned = {i: clone_private_labels(fast[i], '_status_fast') for i in members}
        if any(lines is None for lines in cloned.values()):
            run.clear()
            return
        hot = lambda i: f'.Lsr_status_fast_{pcs[i].rva:08x}'
        cold = lambda i: f'.Lsr_status_cold_{pcs[i].rva:08x}'
        guard = ('adrp x11, :got:sr_rt_region_cache_enabled',
            'ldr x11, [x11, :got_lo12:sr_rt_region_cache_enabled]',
            'ldr w11, [x11]', f'cbz w11, {cold(first)}')
        for pos, i in enumerate(members):
            following = members[pos+1] if i != last else None
            target = hot(following) if following is not None else f'.Lge_{pcs[i].rva:08x}'
            tail = (f'b {cold(following)}',) if following is not None else ()
            alias = f'sr_region_cold_{pcs[i].rva:08x}'
            output[i] = (*(guard if i == first else ()), hot(i)+':', *cloned[i],
                f'b {target}', alias+':', cold(i)+':', *bodies[i], *tail)
            rules[i] = ('coalesced-status-marker',)
            regions[i] = dict(entry_rva=pcs[first].rva, last_rva=pcs[last].rva, cold_symbol=alias)
        for key, value in dict(status_marker_regions=1, status_marker_pcs=len(members),
                status_markers_removed=len(marked)-1, status_marker_common_path_saved=before-after).items():
            counts[key] = counts.get(key, 0) + value
        run.clear()

    for i, pc in enumerate(pcs):
        result, instruction = results.get(pc.rva), decoded.get(pc.rva)
        marked = (tuple(bodies[i][:2]) == marker and bool(
            {'lazy-scalar-status', 'lazy-compare-status'} & set(status_rules.get(i, ()))))
        lines = bodies[i][2:] if marked else bodies[i]
        eligible = (i not in protected and result is not None and instruction is not None
            and not instruction.conditional and instruction.control is None
            and result.control_kind == 'fallthrough' and result.trap_code is None
            and result.memory_effects <= {'none', 'read', 'write'}
            and (marked or (not result.fp_status_commit
                           and not {'fpscr'} & (result.reads | result.writes)))
            and _transparent_body(lines)
            and closed_body(lines)
            and not any(re.search(r'\[x15,\s*#12\]', line) for line in lines))
        if not eligible or pc.rva != previous or pc.rva in entries or len(run) >= 4096:
            finish()
        if eligible:
            run.append(i)
        previous = pc.rva + pc.size
    finish()
    return tuple(output), rules, regions, counts


def lower_status(pcs, bodies, results, decoded, entries, protected, *, bulk_regions=()):
    output = list(bodies)
    status = _fp_status_lines()
    candidates = []
    rules, counts = {}, dict(lazy_status_regions=0, lazy_status_commits_deferred=0,
                             lazy_bulk_regions_bridged=0, lazy_common_path_saved=0)
    bulk_first = {region.first: region for region in bulk_regions}
    bulk_at = {index: region for region in bulk_regions
               for index in range(region.first, region.last+1)}
    previous = None

    def finish():
        arithmetic = [(i, at) for i, at in candidates if at is not None]
        # Six guard instructions, one terminal clear and two instructions per
        # skipped commit must save work even before FPSR serialization costs.
        if len(arithmetic) >= 3:
            first, last = arithmetic[0][0], arithmetic[-1][0]
            # Plan a complete region before publishing any edits. Its cost is
            # the trap-disabled path, including every guard and shared tail.
            planned = {index: tuple(output[index]) for index in range(first, last+1)}
            terminal = f'.Lsr_lazy_end_{pcs[last].rva:08x}'
            def cost(values):
                total = 0
                for index in range(first, last+1):
                    if index in bulk_first:
                        region = bulk_first[index]
                        body = values[index]
                        total += count_instructions(body[:body.index(region.scalar_label+':')])
                    elif index not in bulk_at:
                        total += count_instructions(values[index])
                return total
            before = cost(planned)
            for index, _at in arithmetic:
                body = planned[index]
                if index in bulk_first:
                    region = bulk_first[index]
                    expected_guard = ('mrs x17, fpcr', 'movz w12, #0x9f00',
                        'and w17, w17, w12', f'cbnz w17, {region.scalar_label}')
                    if body[:4] != expected_guard:
                        raise InputError('SR_ENGINE_STATUS: bulk guard contract differs')
                    body = ('ldr w11, [x15, #12]', f'cbz w11, {region.scalar_label}', *body[4:])
                    if not region.fixed_registers:
                        if body[2:4] != ('mov w11, #1', 'str w11, [x15, #12]'):
                            raise InputError('SR_ENGINE_STATUS: bulk marker contract differs')
                        body = (*body[:2], *body[4:])
                    scalar = body.index(region.scalar_label+':')
                    end_branch = f'b .Lge_{pcs[region.last].rva:08x}'
                    tail = (*status, 'str wzr, [x15, #12]', end_branch)
                    if body[scalar-len(tail):scalar] != tail:
                        raise InputError('SR_ENGINE_STATUS: bulk tail contract differs')
                    # Cached layouts are fully written back by this point.
                    # Clear their lane bit before later code clobbers x14/x17.
                    materialized = (('mov w11, #1', 'str w11, [x15, #12]')
                        if region.fixed_registers and region.last != last else ())
                    branch = f'b {terminal}' if region.last == last else end_branch
                    body = (*body[:scalar-len(tail)], *materialized, branch, *body[scalar:])
                # Each remaining occurrence belongs to the original scalar
                # path (including a bulk's cold fallback). It still commits
                # after each operation when the FPCR trap guard is false.
                positions = [at for at in range(len(body)-len(status)+1)
                             if body[at:at+len(status)] == status]
                if len(positions) != 1:
                    raise InputError('SR_ENGINE_STATUS: scalar commit contract differs')
                at = positions[0]
                if index == last and index not in bulk_at:
                    replacement = status
                elif index == last:
                    replacement = ()  # Both paths reach the shared terminal.
                else:
                    label = f'.Lsr_lazy_skip_{pcs[index].rva:08x}'
                    replacement = ('ldr w11, [x15, #12]', f'cbnz w11, {label}',
                                   *status, f'{label}:')
                planned[index] = (*body[:at], *replacement, *body[at+len(status):])
            planned[first] = (*_BEGIN, *planned[first])
            if last in bulk_at:
                planned[last] = (*planned[last], terminal+':', *status, 'str wzr, [x15, #12]')
                # The shared tail lives after the scalar fallback; the fast
                # path jumps to it and therefore also pays these instructions.
                after = cost(planned)+len(status)+1
            else:
                planned[last] = (*planned[last], 'str wzr, [x15, #12]')
                after = cost(planned)
            if after >= before:
                candidates.clear()
                return
            for index, body in planned.items():
                output[index] = body
            for index, _at in arithmetic:
                rules[index] = 'lazy-cumulative-status'
            rules[last] = 'lazy-status-terminal'
            counts['lazy_status_regions'] += 1
            counts['lazy_status_commits_deferred'] += len(arithmetic)-1
            counts['lazy_bulk_regions_bridged'] += sum(first <= i <= last for i in bulk_first)
            counts['lazy_common_path_saved'] += before-after
        candidates.clear()

    for index, pc in enumerate(pcs):
        result, instruction = results.get(pc.rva), decoded.get(pc.rva)
        eligible = ((index not in protected or index in bulk_at)
                    and result is not None and instruction is not None
                    and not instruction.conditional and instruction.control is None
                    and result.control_kind == 'fallthrough' and result.trap_code is None
                    and result.memory_effects <= {'none', 'read', 'write'}
                    and not any(line.startswith(('msr fpcr', 'msr fpsr', 'bl ', 'blr '))
                                for line in result.lines))
        at = None
        if eligible:
            positions = [i for i in range(len(result.lines)-len(status)+1)
                         if tuple(result.lines[i:i+len(status)]) == status]
            scalar = (instruction.mnemonic in _SCALAR
                      and any(isinstance(op, VReg) for op in instruction.operands)
                      and all(not isinstance(op, VReg) or op.kind in {'s', 'd'}
                              for op in instruction.operands))
            if positions:
                eligible = scalar and len(positions) == 1
                at = positions[0]
            elif 'fpscr' in result.reads or 'fpscr' in result.writes:
                eligible = (instruction.mnemonic == 'vmrs'
                            and instruction.operands == (SysReg('apsr_nzcv'), SysReg('fpscr')))
        if not eligible or pc.rva != previous or pc.rva in entries:
            finish()
        if eligible:
            candidates.append((index, at))
        previous = pc.rva+pc.size
    finish()
    return tuple(output), rules, counts

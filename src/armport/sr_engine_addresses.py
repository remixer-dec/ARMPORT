"""Window-base caching in patch-deoptimizable straight-line regions.

Only unchanged guest bases and unused host temporaries participate. Guards
prove immediate-offset folds stay in the guest's unsigned 32-bit domain;
otherwise the original region runs with original fault PCs. Exact expression
reuse retains the wrapping calculation at its first use and every access.
"""
from collections import Counter

from .sr_contract import GUEST_INDEX_TO_HOST_W, HOST_W_TO_GUEST as _GUEST
from .sr_engine_values import materialize_constant
from .sr_memory_alignment import word_alignment_check
from .sr_range_optimizer import count_instructions
from .sr_a64 import (ALL_HOST_REGISTERS, Imm, ListLane, Mem, Reg, Shift, has_immediate, instruction_facts,
                     is_gpr, make, parse, rename_registers, unused_registers, with_destination)
from .sr_instruction_optimizer import optimize_instruction
from .sr_templates_mem import _load_u32, immediate_literal_load_address

_X12 = Reg('x', 12)
_WINDOW_ADDRESS = 'add x12, x28, w8, uxtw'
_TRANSFERS = frozenset('ldr str ldrb strb ldrh strh ldrsb ldrsh ldrsw'.split())


def _fold_accesses(tail, cached, offset):
    """Fold every use only when x12 is solely an unchanged memory base."""
    output = list(tail)
    found = False
    for index, line in enumerate(tail):
        inst = parse(line)
        if 12 not in inst.registers:
            continue
        if len(inst.args) != 2 or type(inst.args[1]) is not Mem or inst.args[1].base != _X12:
            return None
        op, (data, memory) = inst.op, inst.args
        if op in {'ld1', 'st1'}:
            # Lane transfers have a base-only encoding. Zero-offset cached
            # bases can be used directly; nonzero offsets keep their complete
            # address producer rather than inventing an invalid immediate.
            if (offset or type(data) is not ListLane or data.kind not in 'sd'
                    or data.index >= (4 if data.kind == 's' else 2)
                    or memory.offset is not None or memory.writeback):
                return None
            output[index] = make(op, data, f'[{cached}]').text
            found = True
            continue
        if (op not in _TRANSFERS or type(data) is not Reg or data.kind not in 'sdqwx'
                or data.kind in 'wx' and data.number in {12, 31} or memory.writeback or memory.extend
                or not (memory.offset is None or type(memory.offset) is Imm)):
            return None
        size = (1 if op.endswith('b') else 2 if op.endswith('h')
                else 4 if op == 'ldrsw' else {'s':4,'w':4,'d':8,'x':8,'q':16}[data.kind])
        value = offset+(memory.offset.value if memory.offset else 0)
        if value >= 0 and value % size == 0 and value//size <= 4095:
            output[index] = make(op, data, f'[{cached}, #{value}]').text
        elif -256 <= value <= 255:
            unscaled = ('ldur'+op[3:]) if op.startswith('ldr') else ('stur'+op[3:])
            output[index] = make(unscaled, data, f'[{cached}, #{value}]').text
        else:
            return None
        found = True
    return tuple(output) if found else None


def literal_load_address(lines, instruction):
    """Recognize a complete, live integer literal-load body."""
    address = immediate_literal_load_address(instruction)
    if address is None or instruction.conditional:
        return None
    target, memory = instruction.operands
    if target.n not in GUEST_INDEX_TO_HOST_W:
        return None
    displacement = memory.imm or 0
    destination = GUEST_INDEX_TO_HOST_W[target.n]
    load = f'{instruction.mnemonic} {destination}, [x12]'
    compact = (*materialize_constant(32, address, 'w8'), 'add x12, x28, w8, uxtw', load)
    if expose_guest_addresses(lines) != compact:
        op = 'sub' if displacement and not memory.add else 'add'
        pc = address + (displacement if not memory.add else -displacement)
        template = (*_load_u32('w6', pc), *_load_u32('w7', displacement),
                    f'{op} w8, w6, w7', 'add x12, x28, w8, uxtw',
                    f'{instruction.mnemonic} w4, [x12]', f'mov {destination}, w4')
        if lines != optimize_instruction(template, fold_memory=False)[0]:
            return None
    return address, load


def cache_literal_addresses(bodies, literals):
    """Share host address setup within a 4 KiB guest address range.

    Guest address arithmetic wraps before grouping. Every load remains a
    separate access at its own PC, including loads that cross a page.
    """
    groups = {}
    for index in bodies:
        if index in literals:
            address, load = literals[index]
            groups.setdefault(address & ~0xFFF, []).append((index, address, load))
    if not any(len(group) > 1 for group in groups.values()):
        return bodies, (), 0
    definitions = [_linear_definitions(lines) for lines in bodies.values()]
    if any(writes is None or 28 in writes for writes in definitions):
        return bodies, (), 0
    registers = unused_registers(range(4, 8), *bodies.values())
    candidates = []
    for page, group in groups.items():
        if len(group) < 2:
            continue
        best = None
        for base in dict.fromkeys((page, min(address for _, address, _ in group))):
            replacements = {index: _fold_accesses((load,), 'x12', address - base)
                            for index, address, load in group}
            if any(lines is None for lines in replacements.values()):
                continue
            seed_size = len(materialize_constant(32, base, 'w12')) + 1
            saved = sum(count_instructions(bodies[i]) - 1 for i in replacements) - seed_size
            if saved > 0 and (best is None or saved > best[0]):
                best = saved, base, replacements
        if best is not None:
            candidates.append(best)
    output, setup, saved = dict(bodies), [], 0
    for reg, (delta, base, replacements) in zip(
            registers, sorted(candidates, key=lambda row: (-row[0], row[1]))):
        setup.extend(materialize_constant(32, base, f'w{reg}'))
        setup.append(f'add x{reg}, x28, w{reg}, uxtw')
        output.update((index, (rename_registers(lines[0], {'x12': f'x{reg}'}),))
                      for index, lines in replacements.items())
        saved += delta
    return output, tuple(setup), saved


def _word_alignment_guard(lines):
    """Recognize the complete exact check, including its private label."""
    if len(lines) < 5 or parse(lines[0]).op != 'and':
        return False
    check = word_alignment_check([parse(line) for line in lines[:5]])
    return (check is not None and check[1].startswith('.Lsr_alignment_ok_')
            and not any(check[1] in line for line in lines[5:]))


def _address_location(lines):
    """One complete wrapping address producer with no later W8 observer."""
    for at, line in enumerate(lines):
        inst = parse(line)
        if inst.op not in {'add', 'sub', 'mov'} or len(inst.args) < 2 or not is_gpr(inst.args[0]):
            continue
        target, base = inst.args[:2]
        followed = at+1 < len(lines) and lines[at+1] == _WINDOW_ADDRESS
        if (target == Reg('w', 8) and followed and type(base) is Reg and base.text in _GUEST
                and (has_immediate(inst, 2) if inst.op != 'mov' else len(inst.args) == 2)):
            consumed, offset = 2, 0
            if inst.op != 'mov':
                offset = inst.args[2].value * (-1 if inst.op == 'sub' else 1)
        elif (inst.op == 'add' and target == _X12 and base == Reg('x', 28) and len(inst.args) == 4
                and type(inst.args[2]) is Reg and inst.args[2].text in _GUEST
                and inst.args[3] == Shift('uxtw', None, 'uxtw')):
            base, consumed, offset = inst.args[2], 1, 0
        else:
            continue
        if consumed == 2 and any(8 in parse(rest).registers for rest in lines[at+2:]):
            continue
        if -4095 <= offset <= 4095:
            return at, base.text, offset, consumed
    return None


def _linear_definitions(lines, *, facts=instruction_facts):
    """Reject joins/callbacks; only complete private alignment guards branch."""
    definitions, at = set(), 0
    while at < len(lines):
        if _word_alignment_guard(lines[at:]):
            # Its scratch write is not a guest-base definition. The trap
            # remains in place and still sees x12 as its exact fault address.
            at += 5
            continue
        inst = parse(lines[at])
        op = inst.op
        at += 1
        if inst.kind == 'empty':
            continue
        if (inst.kind in {'label', 'directive'} or op in
                {'b', 'bl', 'br', 'blr', 'ret', 'brk', 'cbz', 'cbnz', 'tbz', 'tbnz'}
                or op.startswith('b.')):
            return None
        reads, writes, _ = facts(inst.text)
        if reads == ALL_HOST_REGISTERS:
            return None
        definitions.update(writes)
    return definitions


def _reuse_alignment_checks(rewritten, results, pcs):
    """A successful check proves a base residue until that base is redefined.

    Only linear regions participate. Keep the first check at its original PC;
    modulo-four facts survive 32-bit wrapping, but never a callback or join.
    No faulting memory access moves and no memory contents are cached.
    """
    definitions = {i: _linear_definitions(lines) for i, lines in rewritten.items()}
    if any(d is None or 28 in d for d in definitions.values()):
        return dict(rewritten), 0
    aligned, output, saved = {}, dict(rewritten), 0
    for index, lines in rewritten.items():
        location = _address_location(lines)
        writes = results[pcs[index].rva].writes
        changed = {base for base in _GUEST if int(base[1:]) in definitions[index]
                   or _GUEST[base] in writes}
        if location is not None:
            at, base, offset, consumed = location
            tail = lines[at+consumed:]
            # Reject even a later base write within this fragment: source
            # templates may also define it before forming the address.
            if base not in changed and _word_alignment_guard(tail):
                residue = (-offset) & 3
                if aligned.get(base) == residue:
                    output[index] = (*lines[:at+consumed], *tail[5:])
                    saved += 3  # mask + branch + retained trap in static code
                else:
                    aligned[base] = residue
        for base in changed:
            aligned.pop(base, None)
    return output, saved


def _reuse_exact_addresses(rewritten, results, pcs, setup):
    """Cache wrapped expressions with reusable homes for disjoint lifetimes.

    Seed at the first original calculation. A cache interval ends at its last
    consumer, so later base definitions/expressions can reuse the same unused
    scratch register. All memory accesses and remaining fault checks stay put.
    """
    epochs, groups = Counter(), {}
    positions = {index: pos for pos, index in enumerate(rewritten)}
    for index, lines in rewritten.items():
        definitions = _linear_definitions(lines)
        if definitions is None or 28 in definitions:
            return dict(rewritten), 0
        writes = results[pcs[index].rva].writes
        changed = {base for base in _GUEST if int(base[1:]) in definitions
                   or _GUEST[base] in writes}
        location = _address_location(lines)
        if location is not None:
            at, base, offset, consumed = location
            if base not in changed:
                groups.setdefault((base, offset, epochs[base]), []).append((index, at, consumed))
        for base in changed:
            epochs[base] += 1
    free = [f'x{i}' for i in unused_registers(range(4, 8), *rewritten.values(), setup)]
    if not free:
        return dict(rewritten), 0
    candidate_register = free[0]
    candidates = []
    for key, members in groups.items():
        if len(members) < 2:
            continue
        replacements = {}
        for ordinal, (index, at, consumed) in enumerate(members):
            lines = rewritten[index]
            producer = () if ordinal else (*lines[at:at+consumed-1],
                with_destination(lines[at+consumed-1], candidate_register))
            tail = lines[at+consumed:]
            folded = _fold_accesses(tail, candidate_register, 0)
            access = folded if folded is not None else (f'mov x12, {candidate_register}', *tail)
            replacements[index] = (*lines[:at], *producer, *access)
        saved = sum(count_instructions(rewritten[i])-count_instructions(body)
                    for i, body in replacements.items())
        if saved > 0:
            candidates.append((saved, key, replacements,
                positions[members[0][0]], positions[members[-1][0]]))
    output, saved = dict(rewritten), 0
    intervals = {register: [] for register in free}
    for delta, _key, replacements, begin, end in sorted(candidates, key=lambda item: (-item[0], item[1])):
        cached = next((reg for reg in free if all(end < lo or begin > hi
                       for lo, hi in intervals[reg])), None)
        if cached is None:
            continue
        intervals[cached].append((begin, end))
        output.update({i: tuple(rename_registers(line, {candidate_register: cached}) for line in body)
                       for i, body in replacements.items()})
        saved += delta
    return output, saved


def expose_guest_addresses(lines):
    """Recover the canonical address from an already folded scalar transfer.

    Local folding commonly runs before region selection. x12 must be entirely
    unused in this fragment so exposing a temporary cannot clobber a value.
    The final local pass can fold it back when regional reuse does not pay.
    """
    insts = [parse(line) for line in lines]
    if any(12 in inst.registers for inst in insts):
        return lines
    found = [at for at, inst in enumerate(insts) if _windowed_access(inst)]
    if len(found) != 1:
        return lines
    at, = found
    data, memory = insts[at].args
    if memory.offset.text not in _GUEST and memory.offset.text != 'w8':
        return lines
    return (*lines[:at], make('add', _X12, Reg('x', 28), memory.offset, 'uxtw').text,
            make(insts[at].op, data, '[x12]').text, *lines[at+1:])


def _windowed_access(inst):
    """Whether ``inst`` is a scalar transfer at ``[x28, wN, uxtw]``."""
    if inst.op not in _TRANSFERS or len(inst.args) != 2:
        return False
    data, memory = inst.args
    return (type(data) is Reg and data.kind in 'sdqwx' and not data.zero and type(memory) is Mem
            and not memory.writeback and memory.base == Reg('x', 28) and is_gpr(memory.offset)
            and memory.offset.kind == 'w' and memory.extend == Shift('uxtw', None, 'uxtw'))


def cache_loop_addresses(bodies, results, pcs, *, branches, predicates, reentrant=False):
    """Hoist exact wrapped addresses whose inputs are invariant on every edge.

    Only address arithmetic moves. Keep predicates, memory accesses, their
    order, and the exact x12 value at any alignment trap in the original PC.
    """
    scratch = (4, 5, 6, 7, 13, 14) if reentrant else (4, 5, 6, 7)
    free = [f'x{reg}' for reg in unused_registers(scratch, *bodies.values())]
    if not free:
        return bodies, (), 0
    groups, writes = {}, set()
    for index, original in bodies.items():
        if index in branches:
            continue  # AllocationCFG already checked the whole binding.
        predicated = index in predicates
        lines = expose_guest_addresses(original[1:-1] if predicated else original)
        defined = _linear_definitions(lines)
        if defined is None or 28 in defined:
            return bodies, (), 0
        result = results[pcs[index].rva]
        writes.update(base for base, guest in _GUEST.items()
                      if int(base[1:]) in defined or guest in result.writes)
        if result.memory_effects & {'read', 'write'} and (location := _address_location(lines)):
            at, base, offset, consumed = location
            prefix, tail = lines[:at], lines[at+consumed:]
            if predicated:
                prefix = (original[0], *prefix)
            groups.setdefault((base, offset), []).append(
                (index, prefix, tail, original[-1:] if predicated else ()))

    plans = []
    for (base, offset), members in groups.items():
        if base in writes:
            continue
        # Use x12 as a placeholder in the costs, replacing only the new base.
        # If the tail needs x12 for more than addressing (e.g. a trap), keep
        # the original tail and restore that exact value immediately before it.
        direct = {index: _fold_accesses(tail, 'x12', 0)
                  for index, _, tail, _ in members}
        cost = 1 + bool(offset)
        saved = sum(count_instructions(bodies[index]) - count_instructions(prefix)
                    - count_instructions(direct[index] or tail) - (direct[index] is None)
                    for index, prefix, tail, _ in members) - cost
        if saved > 0:
            plans.append((saved, base, offset, members))

    output, setup, saved = dict(bodies), [], 0
    for cached, (gain, base, offset, members) in zip(
            free, sorted(plans, key=lambda plan: (-plan[0], plan[1], plan[2]))):
        word = f'w{cached[1:]}'
        if offset:
            op = 'add' if offset > 0 else 'sub'
            setup.append(f'{op} {word}, {base}, #{abs(offset)}')
        setup.append(f'add {cached}, x28, {word if offset else base}, uxtw')
        for index, prefix, tail, suffix in members:
            access = _fold_accesses(tail, cached, 0)
            if access is None:
                access = (f'mov x12, {cached}', *tail)
            output[index] = (*prefix, *access, *suffix)
        saved += gain
    return output, tuple(setup), saved


def address_lifetime_entries(pcs, bodies, results, decoded):
    """Candidate region boundaries around definitions with repeated field uses.

    This only proposes a competing allocation plan. The caller still compares
    its full guard/setup/retirement cost with the unpartitioned plan.
    """
    lifetimes, entries = {}, set()
    def finish(base):
        definition, uses = lifetimes.pop(base, (None, 0))
        if definition is not None and uses >= 6 and definition+1 < len(pcs):
            entries.update((pcs[definition].rva, pcs[definition+1].rva))
    for index, (pc, lines) in enumerate(zip(pcs, bodies, strict=True)):
        result, instruction = results.get(pc.rva), decoded.get(pc.rva)
        if (result is None or instruction is None or instruction.control is not None
                or instruction.conditional or result.control_kind != 'fallthrough'):
            for base in tuple(lifetimes): finish(base)
            continue
        canonical = optimize_instruction(lines, fold_memory=False)[0]
        location = _address_location(expose_guest_addresses(canonical))
        if location is not None and location[1] in lifetimes:
            base = location[1]
            definition, uses = lifetimes[base]
            lifetimes[base] = definition, uses+1
        for base in _GUEST:
            if _GUEST[base] in result.writes:
                finish(base)
                lifetimes[base] = index, 0
    for base in tuple(lifetimes): finish(base)
    return frozenset(entries)


def cache_region_addresses(rewritten, results, pcs, cold_label, *, labels=None):
    """Cache unchanged guest bases for a region's members.

    Without a cold label, patches can enter any member. Keep alignment
    checks local to their original PCs and keep checked addresses exact.
    Unchecked positive folds follow the existing high-guard contract.
    """
    original = rewritten
    reentrant = cold_label is None
    rewritten = {i: expose_guest_addresses(lines) for i, lines in rewritten.items()}
    uses, locations = Counter(), {}
    for index, lines in rewritten.items():
        location = _address_location(lines)
        if location is not None:
            at, base, offset, consumed = location
            locations[index] = at, base, offset, consumed
            uses[base] += 1
    writes = set().union(*(results[pcs[index].rva].writes for index in rewritten))
    cache_registers = (4, 5, 6, 7, 13, 14) if reentrant else (4, 5, 6, 7)
    free = [f'x{i}' for i in unused_registers(cache_registers, *rewritten.values())]
    output, setup, saved = dict(rewritten), [], 0
    for base in sorted(uses, key=lambda key: (-uses[key], key)):
        if not free or _GUEST[base] in writes:
            continue
        members = [(index, at, offset, consumed) for index, (at, reg, offset, consumed)
                   in locations.items() if reg == base and not (reentrant and (offset < 0 or
                       _word_alignment_guard(output[index][at+consumed:])))]
        if not members:
            continue
        checked = [(index, offset) for index, at, offset, consumed in members
                   if _word_alignment_guard(output[index][at+consumed:])]
        residues = {(-offset) & 3 for _, offset in checked}
        alignment_guard = []
        if len(residues) == 1:
            residue = next(iter(residues))
            alignment_guard = [f'and w11, {base}, #3']
            if residue:
                alignment_guard.append(f'eor w11, w11, #{residue}')
            alignment_guard.append(f'cbnz w11, {cold_label}')
        # The entry check does not raise a signal or move a fault ahead of a
        # guest effect. A misaligned base runs the entire exact cold region.
        hoist_alignment = bool(checked and alignment_guard
                               and 3*len(checked) > len(alignment_guard))
        low, high = min(off for _, _, off, _ in members), max(off for _, _, off, _ in members)
        guard = []
        if reentrant:
            low = high = 0
        if low < 0:
            guard += [f'uxtw x11, {base}', f'sub x11, x11, #{-low}',
                      f'tbnz x11, #63, {cold_label}']
        if high > 0:
            # A zero-extended base plus at most 4095 cannot reach bit 33.
            guard += [f'uxtw x11, {base}', f'add x11, x11, #{high}',
                      f'tbnz x11, #32, {cold_label}']
        # A zero-extended guest host register is part of the SR ABI. No guard
        # modifies NZCV. The cached base is never an architectural guest home.
        cached = free[0]
        candidate_setup = [*guard, f'add {cached}, x28, {base}, uxtw']
        if hoist_alignment:
            candidate_setup.extend(alignment_guard)
        checked_indices = {index for index, _ in checked} if hoist_alignment else set()
        replacements = {}
        for index, at, offset, consumed in members:
            lines = output[index]
            address = (f'add x12, {cached}, #{offset}' if offset >= 0
                       else f'sub x12, {cached}, #{-offset}')
            tail = list(lines[at+consumed:])
            if index in checked_indices:
                tail = tail[5:]
            folded = _fold_accesses(tail, cached, offset)
            replacements[index] = (*lines[:at],*folded) if folded is not None else (*lines[:at],address,*tail)
        # Charge the complete setup and every retained address instruction.
        # Small groups can still pay for themselves by hoisting alignment or
        # folding several transfers; a minimum-use heuristic misses those.
        delta = sum(count_instructions(output[i])-count_instructions(lines)
                    for i,lines in replacements.items())-len(candidate_setup)
        if delta > 0:
            free.pop(0)
            setup.extend(candidate_setup)
            output.update(replacements)
            saved += delta
    alignment_saved = 0
    if not reentrant:
        output, alignment_saved = _reuse_alignment_checks(output, results, pcs)
    output, exact_saved = _reuse_exact_addresses(output, results, pcs, tuple(setup))
    # Keep every regional GPR/vector home live while re-folding local memory
    # expressions; ordinary per-PC liveness cannot see the next consumer.
    if reentrant:
        # The cross-PC scratch live set lets a load fold into its guest home
        # once its temporary dies, including at a local control-flow join.
        from .sr_engine_lanes import optimize_scalar_fragments
        output = {i: tuple(lines) for i, lines in output.items()}
        output, _ = optimize_scalar_fragments(output, (), labels=labels)
    else:
        from .sr_instruction_optimizer import optimize_instruction
        live = frozenset({4, 5, 6, 7, 14, 17, *range(48, 64)})
        output = {i: optimize_instruction(lines, live_out=live)[0] if lines != original[i] else lines
                  for i, lines in output.items()}
    delta = (sum(count_instructions(lines) for lines in original.values())
             - sum(count_instructions(lines) for lines in output.values()) - len(setup))
    return output, tuple(setup), delta

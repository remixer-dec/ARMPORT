"""Hoist repeated immutable constants into unused regional GPR temporaries."""
from collections import Counter

from .sr_a64 import (Imm, PURE_GPR_OPS, Shift, has_immediate, instruction_facts, is_core, is_gpr,
                     parse, register_bits, rename_registers, unused_registers)
from .sr_instruction_optimizer import instruction_liveness

_CONSTANT_SCRATCH = frozenset({4,5,6,7,8,11,12,13,16})


def _move_wide(inst):
    """(register, immediate, shift) of a MOVZ/MOVN/MOVK/MOV immediate, or None."""
    if inst.op not in {'movz', 'movn', 'movk', 'mov'} or len(inst.args) not in {2, 3}:
        return None
    register, immediate = inst.args[:2]
    shift = 0
    if len(inst.args) == 3:
        if type(inst.args[2]) is not Shift or inst.args[2].op != 'lsl':
            return None
        shift = inst.args[2].amount or 0
        if shift not in {16, 32, 48}:
            return None
    if not is_gpr(register) or type(immediate) is not Imm:
        return None
    return register, immediate.value, shift


def _constant_at(insts, at):
    """(register, value, end) of the constant materialized from ``at``, or None."""
    first = insts[at]
    if first.op == 'orr':
        if (not has_immediate(first, 2) or not is_gpr(first.args[0])
                or not is_core(first.args[1]) or not first.args[1].zero):
            return None
        register, raw, shift = first.args[0], first.args[2].value, 0
        if raw < 0:
            return None
    elif first.op == 'movk' or (parts := _move_wide(first)) is None:
        return None
    else:
        register, raw, shift = parts
    width = register_bits(register)
    immediate = first.op in {'mov', 'orr'}
    if (shift >= width or (not immediate and not 0 <= raw <= 65535)
            or (immediate and (shift or not -(1 << (width-1)) <= raw < (1 << width)))):
        return None
    value = raw << shift
    if first.op == 'movn':
        value = ~value
    value &= (1 << width)-1
    end = at+1
    while first.op != 'orr' and end < len(insts):
        other = _move_wide(insts[end]) if insts[end].op == 'movk' else None
        if (other is None or other[0] != register or other[2] >= width
                or not 0 <= other[1] <= 65535):
            break
        value = (value & ~(65535 << other[2])) | (other[1] << other[2])
        end += 1
    return register, value, end


def _constant_sites(bodies, excluded=()):
    """{(index, at): (end, (width, value), register name, consumer)} of regional constants.

    ``consumer`` is the next instruction when it can read an immutable home
    directly because the old temporary dies there. This also makes
    single-word constants worth hoisting; replacing them with one MOV would
    save nothing.
    """
    sites = {}
    for index, lines in bodies.items():
        live, _ = instruction_liveness(lines)
        insts = [parse(line) for line in lines]
        at = 0
        while at < len(lines):
            found = _constant_at(insts, at)
            if found is None or found[0].number not in _CONSTANT_SCRATCH or found[0].number in excluded:
                at += 1
                continue
            register, value, end = found
            forward = None
            if end < len(lines):
                consumer = insts[end]
                read, defined, _ = instruction_facts(consumer.text)
                other_width = f'{"x" if register.kind == "w" else "w"}{register.number}'
                if (consumer.op in PURE_GPR_OPS and register.number in read
                        and register.number not in defined
                        and max(read | defined) < 32 and register.number not in live[end]
                        and rename_registers(consumer.code, {other_width: ''}) == consumer.code):
                    forward = lines[end]
            if end-at > 1 or forward is not None:
                sites[index, at] = end, (register_bits(register), value), register.text, forward
            at = end
    return sites


def hoist_region_constants(bodies):
    occurrences, uses = _constant_sites(bodies), Counter()
    for (index, at), (end, key, _, forward) in occurrences.items():
        uses[key] += end-at-(forward is None)
    free = unused_registers(range(4, 8), *bodies.values())
    assignments, setup, saved = {}, [], 0
    for key in sorted(uses,key=lambda k:(-uses[k],k)):
        width,value = key
        parts = [shift for shift in range(0,width,16) if (value>>shift)&65535]
        cost = max(1,len(parts))
        if not free or uses[key]<=cost: continue
        register = ('w' if width==32 else 'x')+str(free.pop(0))
        assignments[key]=register
        if not parts: parts=[0]
        setup.extend(f'{"movz" if i==0 else "movk"} {register}, #{(value>>shift)&65535}'
            +(f', lsl #{shift}' if shift else '') for i,shift in enumerate(parts))
        saved+=uses[key]-cost
    output = {}
    for index,lines in bodies.items():
        body=[]; at=0
        while at<len(lines):
            occurrence=occurrences.get((index,at))
            if occurrence and occurrence[1] in assignments:
                end,key,destination,forward=occurrence
                body.append(rename_registers(forward, {destination: assignments[key]})
                    if forward is not None else f'mov {destination}, {assignments[key]}')
                at=end+(forward is not None)
            else:
                body.append(lines[at]); at+=1
        output[index]=tuple(body)
    return output,tuple(setup),saved


def materialize_constant(width, value, register):
    """Choose an exact MOVZ/MOVN sequence or an A64 logical immediate."""
    mask = (1 << width)-1
    value &= mask
    options = []
    for inverted in (False, True):
        word = value ^ (mask if inverted else 0)
        parts = [shift for shift in range(0, width, 16) if (word >> shift) & 65535] or [0]
        first = parts[0]
        lines = [f'{"movn" if inverted else "movz"} {register}, #{(word >> first) & 65535}'
                 + (f', lsl #{first}' if first else '')]
        lines.extend(f'movk {register}, #{(value >> shift) & 65535}'
                     + (f', lsl #{shift}' if shift else '') for shift in parts[1:])
        options.append(tuple(lines))
    for bits in (2, 4, 8, 16, 32, 64):
        if bits > width:
            break
        element_mask = (1 << bits)-1
        element = value & element_mask
        repeated = sum(element << shift for shift in range(0, width, bits))
        rotated = ((element << 1) | (element >> (bits-1))) & element_mask
        if repeated == value and (element ^ rotated).bit_count() == 2:
            options.append((f'orr {register}, {"w" if width == 32 else "x"}zr, #{value}',))
            break
    return min(options, key=len)



def reuse_region_constants(bodies, *, live_across_pcs=()):
    occurrences = _constant_sites({index: lines for index, lines in bodies.items() if index >= 0},
                                  live_across_pcs)
    uses = Counter()
    for (index, at), (end, key, destination, forward) in occurrences.items():
        uses[key] += min(end-at, len(materialize_constant(*key, destination)))-(forward is None)
    free = unused_registers(range(4, 8), *bodies.values())
    assignments, setup, saved = {}, [], 0
    for key in sorted(uses,key=lambda k:(-uses[k],k)):
        width,value = key
        materialized = materialize_constant(width, value, ('w' if width == 32 else 'x')+'4')
        cost = len(materialized)
        if not free or uses[key]<=cost: continue
        register = ('w' if width==32 else 'x')+str(free.pop(0))
        assignments[key]=(register, value)
        setup.extend(materialize_constant(width, value, register))
        saved+=uses[key]-cost
    # Distinct immutable addresses on one 4-KiB page can share a constant
    # page value. This is integer arithmetic only, with no memory/image read
    # or address-range speculation. Never create a region just for this rule.
    pages = {}
    for (index, at), (end, key, destination, forward) in occurrences.items():
        if key not in assignments:
            width, value = key
            pages.setdefault((width, value & ~4095), []).append((index, at, end, key, destination, forward))
    plans = []
    for (width, page), members in pages.items():
        if len({member[3] for member in members}) < 2:
            continue
        benefit = sum(min(end-at, len(materialize_constant(width, key[1], destination)))
                      -(0 if key[1] == page and forward is not None else 1)
                      for index, at, end, key, destination, forward in members)
        gain = benefit-len(materialize_constant(width, page, ('w' if width == 32 else 'x')+'4'))
        if gain > 0:
            plans.append((gain, width, page, members))
    for gain, width, page, members in sorted(plans, key=lambda plan: (-plan[0], plan[1], plan[2])):
        if not free:
            break
        register = ('w' if width == 32 else 'x')+str(free.pop(0))
        setup.extend(materialize_constant(width, page, register))
        for index, at, end, key, destination, forward in members:
            assignments[key] = register, page
    output = {}
    for index,lines in bodies.items():
        body=[]; at=0
        while at<len(lines):
            occurrence=occurrences.get((index,at))
            if occurrence and occurrence[1] in assignments:
                end,key,destination,forward=occurrence
                register, seed = assignments[key]
                exact = key[1] == seed
                body.append(rename_registers(forward, {destination: register})
                    if forward is not None and exact else f'mov {destination}, {register}'
                    if exact else f'add {destination}, {register}, #{key[1]-seed}')
                at=end+(forward is not None and exact)
            elif occurrence:
                end,key,destination,forward=occurrence
                shortest=materialize_constant(*key, destination)
                body.extend(shortest if len(shortest)<end-at else lines[at:end])
                at=end
            else:
                body.append(lines[at]); at+=1
        output[index]=tuple(body)
    saved = sum(len(lines) for lines in bodies.values())-sum(len(lines) for lines in output.values())-len(setup)
    return output,tuple(setup),saved

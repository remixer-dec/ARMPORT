"""Hoist repeated immutable constants into unused regional GPR temporaries."""
from collections import Counter
import re

from .sr_instruction_optimizer import instruction_code, instruction_facts, instruction_liveness, PURE_GPR_OPS

_MOV = re.compile(r'(movz|movn|movk|mov) ([wx])([0-9]+), #(-?0x[0-9a-f]+|-?[0-9]+)(?:, lsl #(16|32|48))?$')
_LOGICAL = re.compile(r'orr ([wx])([0-9]+), [wx]zr, #(0x[0-9a-f]+|[0-9]+)$')
_CONSTANT_SCRATCH = frozenset({4,5,6,7,8,11,12,13,16})


def hoist_region_constants(bodies):
    occurrences, uses = {}, Counter()
    for index, lines in bodies.items():
        live,_ = instruction_liveness(lines)
        at = 0
        while at<len(lines):
            first = _MOV.fullmatch(lines[at])
            logical = _LOGICAL.fullmatch(lines[at])
            if logical is not None:
                first = ('mov','mov',logical[1],logical[2],logical[3],None)
            if first is None or first[1]=='movk' or int(first[3]) not in _CONSTANT_SCRATCH:
                at+=1; continue
            width = 32 if first[2]=='w' else 64
            shift = int(first[5] or 0)
            raw = int(first[4],0)
            if (shift>=width or (first[1]!='mov' and not 0<=raw<=65535)
                    or (first[1]=='mov' and (shift or not -(1<<(width-1))<=raw<(1<<width)))):
                at+=1; continue
            value = raw<<shift
            if first[1]=='movn': value=~value
            value &= (1<<width)-1
            end = at+1
            while logical is None and end<len(lines):
                other = _MOV.fullmatch(lines[end])
                if (other is None or other[1]!='movk' or (other[2],other[3])!=(first[2],first[3])
                        or int(other[5] or 0)>=width or not 0<=int(other[4],0)<=65535):
                    break
                shift = int(other[5] or 0)
                value = (value & ~(65535<<shift)) | (int(other[4],0)<<shift)
                end+=1
            # Forward an immutable home into a known GPR consumer when the old
            # temporary dies there. This also makes single-word constants worth
            # hoisting; replacing them with one MOV would save nothing.
            forward = None
            if end<len(lines):
                code=instruction_code(lines[end])
                op,_,operands=code.partition(' ')
                read,defined,_=instruction_facts(code)
                register=int(first[3])
                if (op in PURE_GPR_OPS and register in read and register not in defined
                        and read|defined<=set(range(32)) and register not in live[end]
                        and not re.search(rf'\b{"x" if first[2]=="w" else "w"}{register}\b',code)):
                    forward=lines[end]
            if end-at>1 or forward is not None:
                key = width,value
                occurrences[index,at] = end,key,first[2]+first[3],forward
                uses[key]+=end-at-(forward is None)
            at=end
    free = [i for i in range(4,8) if not any(re.search(rf'\b[wx]{i}\b',s)
            for body in bodies.values() for s in body)]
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
                body.append(re.sub(rf'\b{destination}\b',assignments[key],forward)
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
    occurrences, uses = {}, Counter()
    for index, lines in bodies.items():
        if index < 0:
            continue
        live,_ = instruction_liveness(lines)
        at = 0
        while at<len(lines):
            first = _MOV.fullmatch(lines[at])
            logical = _LOGICAL.fullmatch(lines[at])
            if logical is not None:
                first = ('mov','mov',logical[1],logical[2],logical[3],None)
            if (first is None or first[1]=='movk' or int(first[3]) not in _CONSTANT_SCRATCH
                    or int(first[3]) in live_across_pcs):
                at+=1; continue
            width = 32 if first[2]=='w' else 64
            shift = int(first[5] or 0)
            raw = int(first[4],0)
            if (shift>=width or (first[1]!='mov' and not 0<=raw<=65535)
                    or (first[1]=='mov' and (shift or not -(1<<(width-1))<=raw<(1<<width)))):
                at+=1; continue
            value = raw<<shift
            if first[1]=='movn': value=~value
            value &= (1<<width)-1
            end = at+1
            while logical is None and end<len(lines):
                other = _MOV.fullmatch(lines[end])
                if (other is None or other[1]!='movk' or (other[2],other[3])!=(first[2],first[3])
                        or int(other[5] or 0)>=width or not 0<=int(other[4],0)<=65535):
                    break
                shift = int(other[5] or 0)
                value = (value & ~(65535<<shift)) | (int(other[4],0)<<shift)
                end+=1
            # Forward an immutable home into a known GPR consumer when the old
            # temporary dies there. This also makes single-word constants worth
            # hoisting; replacing them with one MOV would save nothing.
            forward = None
            if end<len(lines):
                code=instruction_code(lines[end])
                op,_,operands=code.partition(' ')
                read,defined,_=instruction_facts(code)
                register=int(first[3])
                if (op in PURE_GPR_OPS and register in read and register not in defined
                        and read|defined<=set(range(32)) and register not in live[end]
                        and not re.search(rf'\b{"x" if first[2]=="w" else "w"}{register}\b',code)):
                    forward=lines[end]
            if end-at>1 or forward is not None:
                key = width,value
                occurrences[index,at] = end,key,first[2]+first[3],forward
                uses[key]+=min(end-at, len(materialize_constant(width, value,
                    first[2]+first[3])))-(forward is None)
            at=end
    free = [i for i in range(4,8) if not any(re.search(rf'\b[wx]{i}\b',s)
            for body in bodies.values() for s in body)]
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
                body.append(re.sub(rf'\b{destination}\b',register,forward)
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

"""Hoist repeated immutable constants into unused regional GPR temporaries."""
from collections import Counter
import re

from .sr_instruction_optimizer import _code, _facts, _live_after, _PURE

_MOV = re.compile(r'(movz|movn|movk|mov) ([wx])([0-9]+), #(-?0x[0-9a-f]+|-?[0-9]+)(?:, lsl #(16|32|48))?$')
_LOGICAL = re.compile(r'orr ([wx])([0-9]+), [wx]zr, #(0x[0-9a-f]+|[0-9]+)$')
_CONSTANT_SCRATCH = frozenset({4,5,6,7,8,11,12,13,16})


def hoist_region_constants(bodies):
    occurrences, uses = {}, Counter()
    for index, lines in bodies.items():
        live,_ = _live_after(lines)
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
                code=_code(lines[end])
                op,_,operands=code.partition(' ')
                read,defined,_=_facts(code)
                register=int(first[3])
                if (op in _PURE and register in read and register not in defined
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

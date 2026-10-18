"""Decoded local edges for single-entry, single-fallthrough allocation regions.

All decoded incoming edges participate, including calls and unowned PCs whose
bindings cannot be optimized. Only complete, effect-free local branch bindings
may remain inside a region. Unknown transfers and independently callable entries
are boundaries, rather than assumed extensions of the register allocation.
"""
from collections import defaultdict
from dataclasses import dataclass
import re

from .sr_templates_ctl import _INVERSE
from .sr_decode import Decoded

_PRIVATE = re.compile(r'\.L[A-Za-z0-9_.$]+')
_GUEST_LABEL = re.compile(r'(?<![A-Za-z0-9_.$])\.Lg_([0-9a-f]{8})(?![A-Za-z0-9_.$])')


class _EdgeBounds:
    """Indexed range extrema; partition work does not repeatedly scan a run."""
    def __init__(self, values):
        self.values = values
        self.size = 1 << (max(1,len(values))-1).bit_length()
        self.low = [-1]*(2*self.size)
        self.high = [-1]*(2*self.size)
        for i in range(len(values)):
            self.low[self.size+i] = self.high[self.size+i] = i
        for node in range(self.size-1,0,-1):
            self.low[node] = self.choose(self.low[node*2],self.low[node*2+1],min)
            self.high[node] = self.choose(self.high[node*2],self.high[node*2+1],max)

    def choose(self, a, b, extremum):
        if a<0:return b
        if b<0:return a
        return extremum((a,b),key=lambda i:(self.values[i],i))

    def outside(self, left, right, lower, upper):
        low = high = -1
        left += self.size; right += self.size
        while left<right:
            if left&1:
                low = self.choose(low,self.low[left],min)
                high = self.choose(high,self.high[left],max)
                left += 1
            if right&1:
                right -= 1
                low = self.choose(low,self.low[right],min)
                high = self.choose(high,self.high[right],max)
            left //= 2; right //= 2
        if low>=0 and self.values[low]<lower:return low
        if high>=0 and self.values[high]>=upper:return high
        return None


def local_branch(pc, body, instruction):
    """Recognize the complete binding, including its decoded condition/ISA."""
    if (not isinstance(instruction, Decoded) or instruction.unpredictable is not None
            or instruction.control is None or instruction.control.kind != 'branch'
            or instruction.control.link or instruction.control.pc_write != 'branch'
            or instruction.control.target is None
            or instruction.control.target.isa != ('arm' if pc.isa == 'A32' else 'thumb')):
        return None
    target = (instruction.control.target.address - (instruction.address-pc.rva)) & 0xffffffff
    label = f'.Lg_{target:08x}'
    lines = tuple(code for text in body if (code := text.partition('//')[0].strip()))
    condition = {'hs': 'cs', 'lo': 'cc'}.get(instruction.cond, instruction.cond)
    if lines == ('nop',) and target == pc.rva + pc.size:
        return target
    if condition in (None, 'al'):
        return target if lines == (f'b {label}',) else None
    if condition not in _INVERSE:
        return None
    if lines == (f'b.{condition} {label}',):
        return target
    # The long conditional form has exactly one private skip and one decoded
    # transfer. Merely finding a target somewhere in a branch-only body is
    # insufficient: a wrong condition or another incoming label changes it.
    if len(lines) == 3 and lines[2].endswith(':'):
        skip = lines[2][:-1]
        if (_PRIVATE.fullmatch(skip) and skip != label
                and lines[:2] == (f'b.{_INVERSE[condition]} {skip}', f'b {label}')):
            return target
    return None


def guarded_fragment(body, instruction):
    """A complete decoded predicate around one otherwise eligible fragment."""
    if not isinstance(instruction, Decoded) or not instruction.conditional or instruction.control is not None:
        return False
    lines = tuple(code for text in body if (code := text.partition('//')[0].strip()))
    if len(lines)<3 or not lines[-1].endswith(':'):
        return False
    condition = {'hs':'cs','lo':'cc'}.get(instruction.cond,instruction.cond)
    skip = lines[-1][:-1]
    return (condition in _INVERSE and _PRIVATE.fullmatch(skip) is not None
            and lines[0] == f'b.{_INVERSE[condition]} {skip}'
            and not any(skip in line for line in lines[1:-1]))


@dataclass(frozen=True)
class AllocationCFG:
    branches: dict
    incoming: dict
    leaders: frozenset
    entries: frozenset
    predicates: frozenset

    @classmethod
    def build(cls, pcs, bodies, results, decoded, entries):
        branches, incoming, hard, predicates = {}, defaultdict(set), set(entries), set()
        by_rva = {pc.rva: pc for pc in pcs}
        for index, pc in enumerate(pcs):
            instruction, result = decoded.get(pc.rva), results.get(pc.rva)
            if guarded_fragment(bodies[index],instruction):
                predicates.add(index)
            target = local_branch(pc, bodies[index], instruction)
            if (target is not None and target in by_rva
                    and (by_rva[target].isa == 'A32') == (pc.isa == 'A32')
                    and result is not None and result.trap_code is None
                    and result.control_kind in {'branch', 'fallthrough'}
                    and not result.writes and result.reads <= {'nzcv'}
                    and result.memory_effects <= {'none'} and not result.fp_status_commit
                    and not result.clobbers_nzcv):
                branches[index] = target
            targets = {int(match[1], 16) for line in bodies[index]
                       for match in _GUEST_LABEL.finditer(line.partition('//')[0])}
            if instruction is not None and instruction.control is not None:
                control = instruction.control
                if control.target is not None:
                    targets.add((control.target.address - (instruction.address-pc.rva)) & 0xffffffff)
            for destination in targets:
                incoming[destination].add(index)
                if index not in branches:
                    hard.add(destination)
        leaders = set(branches.values()) | {pcs[i].rva+pcs[i].size for i in branches}
        return cls(branches, dict(incoming), frozenset(leaders), frozenset(hard),frozenset(predicates))

    def closed(self, run, pcs):
        """All exits use the final fallthrough; other entries use its guard."""
        indices = {index for index, _lines, _steps in run}
        members = {pcs[index].rva for index in indices}
        first = pcs[run[0][0]].rva
        return (all(self.branches[i] in members for i in indices if i in self.branches)
                and all(self.incoming.get(rva, set()) <= indices for rva in members if rva != first))

    def partition(self, run, pcs):
        """Split open spans into closed subregions in O((PCs+edges) log PCs).

        An outgoing branch becomes an ordinary materialized boundary; an
        incoming edge starts a new guard. This retains closed diamonds/loops
        next to calls, predicates or exits instead of rejecting a whole owner.
        """
        positions = {index:at for at,(index,_,_) in enumerate(run)}
        by_rva = {pcs[index].rva:at for index,at in positions.items()}
        outgoing, incoming_low, incoming_high = [], [], []
        for at,(index,_,_) in enumerate(run):
            outgoing.append(by_rva.get(self.branches[index],-1) if index in self.branches else at)
            predecessors = [positions.get(source,-1) for source in self.incoming.get(pcs[index].rva,())]
            incoming_low.append(min(predecessors,default=at))
            incoming_high.append(max(predecessors,default=at))
        exits = _EdgeBounds(outgoing)
        entries_low, entries_high = _EdgeBounds(incoming_low), _EdgeBounds(incoming_high)
        pending, output = [(0,len(run))], []
        while pending:
            left,right = pending.pop()
            if left>=right:continue
            branch = exits.outside(left,right,left,right)
            if branch is not None:
                pending.extend(((branch+1,right),(left,branch)))
                continue
            entry = entries_low.outside(left+1,right,left,right)
            if entry is None:
                entry = entries_high.outside(left+1,right,left,right)
            if entry is not None:
                pending.extend(((entry,right),(left,entry)))
                continue
            output.append(run[left:right])
        return output

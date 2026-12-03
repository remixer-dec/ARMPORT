"""Outline independent cold PCs while retaining source and mod coordinates."""
from dataclasses import replace
from collections import Counter
import re

from .errors import InputError
from .sr_templates_ctl import _INVERSE


def _relax_guarded_branches(hot, targets, references=None):
    """Shorten only the complete long form to an existing regional PC.

    The caller proves the entire owner is inside B.cond reach. No source-PC
    target is bypassed, no predicate is changed, and cold/patch gateways retain
    their original form. A private skip with another reader is ineligible.
    """
    output, at, removed = [], 0, 0
    if references is None:
        references = Counter(token for line in hot for token in re.findall(r'\.L[A-Za-z0-9_.$]+', line))
    while at < len(hot):
        first = re.fullmatch(r'b\.([a-z]+) (\.L[A-Za-z0-9_.$]+)', hot[at])
        if first and first[1] in _INVERSE and at+2 < len(hot):
            skip = first[2]
            target = hot[at+1].removeprefix('b ')
            if (hot[at+1] == 'b '+target and target in targets and hot[at+2] == skip+':'
                    and references[skip] == 2):
                output.append(f'b.{_INVERSE[first[1]]} {target}')
                at += 3
                removed += 1
                continue
        output.append(hot[at])
        at += 1
    return tuple(output), removed


def line_size(line):
    code = line.partition('//')[0].strip()
    if not code or code.endswith(':'):
        return 0
    if not code.startswith('.'):
        return 4
    directive, _, value = code.partition(' ')
    if directive in {'.arch', '.text', '.globl', '.type', '.size'}:
        return 0
    widths = {'.word': 4, '.quad': 8, '.xword': 8, '.hword': 2, '.byte': 1}
    if directive in widths:
        return widths[directive] * (value.count(',') + 1)
    if directive == '.p2align' and value.isdigit() and int(value) <= 4:
        return (1 << int(value)) - 1
    return None


def size_bound(lines):
    """Upper bound on emitted bytes, or None for an unmeasurable line."""
    size = 0
    for line in lines:
        width = line_size(line)
        if width is None:
            return None
        size += width
    return size


def outline_cold_fragments(pcs, lowering):
    """Place cold bodies after the function, remove only proved routing edges.

    Keep the owner inside the range of the conditional branches shortened
    below. Larger or unmeasurable owners retain their interleaved cold PCs.
    """
    if not lowering.regions:
        return lowering
    bound = size_bound(line for body in lowering.bodies for line in body)
    if bound is None or bound+8*len(lowering.regions)>=(1<<20)-4096:
        return replace(lowering,counts={**lowering.counts,'outline_distance_rejections':1})
    bodies, cold_bodies, regions = list(lowering.bodies), {}, {}
    removed, placeholders, relaxed = 0, 0, 0
    references = Counter(token for body in lowering.bodies for line in body
                         for token in re.findall(r'\.L[A-Za-z0-9_.$]+', line))
    targets = {}
    for i, metadata in lowering.regions.items():
        key = metadata['entry_rva'], metadata['last_rva']
        targets.setdefault(key, set()).update(
            code[:-1] for line in lowering.bodies[i]
            if re.fullmatch(r'\.Lsr_(?:promoted|address_fast)_[0-9a-f]{8}:', (code := line.strip())))
    for i, metadata in lowering.regions.items():
        region = dict(metadata)
        label = region['cold_symbol']+':'
        body = bodies[i]
        if body.count(label)!=1:
            raise InputError('SR_ENGINE_OUTLINE: cold boundary missing or ambiguous')
        split = body.index(label)
        hot, cold = body[:split], body[split:]
        hot, shortened = _relax_guarded_branches(hot, targets[region['entry_rva'], region['last_rva']], references)
        relaxed += shortened
        # Last cold PCs used to fall through to their hot end label. After
        # outlining they need one explicit return to the source continuation.
        if pcs[i].rva==region['last_rva']:
            cold = (*cold,f'b .Lge_{pcs[i].rva:08x}')
        if hot and hot[-1]==f'b .Lge_{pcs[i].rva:08x}':
            hot=hot[:-1]; removed+=1
        elif i+1<len(pcs) and pcs[i+1].rva==pcs[i].rva+pcs[i].size and i+1 in lowering.regions:
            next_body=lowering.bodies[i+1]
            # Only jump-to-next-label edges qualify. Never remove a branch
            # that skips atomic SIMD interior-entry stubs or another region.
            if (hot and re.fullmatch(r'b \.Lsr_[A-Za-z0-9_]+',hot[-1])
                    and hot[-1][2:]+':' in next_body):
                label_at=next_body.index(hot[-1][2:]+':')
                if all(not s.strip() or s.strip().endswith(':') for s in next_body[:label_at]):
                    hot=hot[:-1]; removed+=1
        if not any(s.strip() and not s.strip().endswith(':') for s in hot):
            # SRCM and independent-PC qualification require a nonempty hot
            # interval even when register forwarding erases the guest move.
            hot=(*hot,'nop'); placeholders+=1
        end=f'sr_region_cold_end_{pcs[i].rva:08x}'
        cold_bodies[i]=(*cold,end+':')
        region.update(outlined=True,cold_end_symbol=end)
        bodies[i]=tuple(hot)
        regions[i]=region
    return replace(lowering,bodies=tuple(bodies),cold_bodies=cold_bodies,regions=regions,
        counts={**lowering.counts,'outlined_cold_pcs':len(cold_bodies),
                'hot_routing_branches_removed':removed,'hot_placeholder_nops':placeholders,
                'hot_long_branches_relaxed':relaxed})

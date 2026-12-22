"""Combine contiguous lane copies using their complete symbolic lane mapping.

Only one vector destination is written. Reads of that same vector observe all
earlier copies, so an overlapping source never masquerades as a parallel copy.
The replacement must reproduce every lane, including lanes left untouched by
the input. No arithmetic, memory access or source-PC boundary is crossed.
"""
from itertools import product

from .sr_a64 import LANE_BYTES, Lane, lane_copy, make, parse


def _replacement(destination, kind, mapping):
    lanes = len(mapping)
    sources = sorted({source for source, _ in mapping})
    arrangement = f'{lanes}{kind}'
    for source in sources:
        identity = tuple((source, lane) for lane in range(lanes))
        if mapping == identity:
            return f'mov v{destination}.16b, v{source}.16b', 'vector-copy'
    if len(set(mapping)) == 1:
        source, lane = mapping[0]
        return f'dup v{destination}.{arrangement}, v{source}.{kind}[{lane}]', 'vector-broadcast'
    # A single ZIP/UZP/TRN/EXT has at most two initial vector inputs.
    if len(sources) > 2:
        return None
    for left, right in product(sources, repeat=2):
        a = tuple((left, lane) for lane in range(lanes))
        b = tuple((right, lane) for lane in range(lanes))
        interleaved = tuple(value for pair in zip(a, b) for value in pair)
        candidates = (
            ('zip1', interleaved[:lanes]),
            ('zip2', interleaved[lanes:]),
            ('uzp1', a[::2]+b[::2]),
            ('uzp2', a[1::2]+b[1::2]),
            ('trn1', tuple(value for pair in zip(a[::2], b[::2]) for value in pair)),
            ('trn2', tuple(value for pair in zip(a[1::2], b[1::2]) for value in pair)),
        )
        for op, expected in candidates:
            if mapping == expected:
                return (f'{op} v{destination}.{arrangement}, '
                        f'v{left}.{arrangement}, v{right}.{arrangement}'), 'vector-permute'
        joined = a+b
        for offset in range(1, lanes):
            if mapping == joined[offset:offset+lanes]:
                return (f'ext v{destination}.16b, v{left}.16b, v{right}.16b, '
                        f'#{offset*LANE_BYTES[kind]}'), 'vector-extract'
    return None


def combine_lane_copies(insts, start):
    """Return (consumed, replacement, rule), or None outside a lane-copy run.

    Consider the complete contiguous run once. An unproved run is returned
    intact with rule=None, so the caller skips it without rescanning suffixes.
    """
    first = lane_copy(insts[start])
    if first is None:
        return None
    destination, kind = first[0].number, first[0].kind
    lanes = 16//LANE_BYTES[kind]
    mapping = [(destination, lane) for lane in range(lanes)]
    end = start
    while end < len(insts):
        copy = lane_copy(insts[end])
        if copy is None or (copy[0].number, copy[0].kind) != (destination, kind):
            break
        target, source = copy
        if not (target.valid and source.valid):
            break
        mapping[target.index] = (mapping[source.index] if source.number == destination
                                 else (source.number, source.index))
        end += 1
    if end-start > 1:
        replacement = _replacement(destination, kind, tuple(mapping))
        if replacement is not None:
            instruction, rule = replacement
            return end-start, (parse(instruction),), rule
        return end-start, insts[start:end], None
    return None


def coalesce_vector_copies(lines):
    """Copy complete Q values once, including interleaved load/store shuffles.

    Only adjacent, naturally ordered copies with identical source/destination
    registers qualify. No access, flag update or partial guest value moves
    across another operation. Unaligned D lists and partial lane lists retain
    their exact copies.
    """
    copies = [lane_copy(parse(line)) if line.startswith('mov ') else None for line in lines]
    output, index, groups = [], 0, 0
    while index < len(lines):
        first = copies[index]
        width = 16//LANE_BYTES[first[0].kind] if first and first[0].kind in 'sd' else 0
        if width and copies[index:index+width] == [
                (Lane(first[0].number, first[0].kind, lane), Lane(first[1].number, first[0].kind, lane))
                for lane in range(width)]:
            if first[0].number != first[1].number:
                output.append(make('mov', f'v{first[0].number}.16b', f'v{first[1].number}.16b').text)
            index += width
            groups += 1
        else:
            output.append(lines[index])
            index += 1
    return tuple(output), groups

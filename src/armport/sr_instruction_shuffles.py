"""Combine contiguous lane copies using their complete symbolic lane mapping.

Only one vector destination is written. Reads of that same vector observe all
earlier copies, so an overlapping source never masquerades as a parallel copy.
The replacement must reproduce every lane, including lanes left untouched by
the input. No arithmetic, memory access or source-PC boundary is crossed.
"""
from itertools import product
import re


_LANE = re.compile(r'(?:mov|ins) v(\d+)\.([bhsd])\[(\d+)\], v(\d+)\.\2\[(\d+)\]$')
_BYTES = {'b': 1, 'h': 2, 's': 4, 'd': 8}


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
                        f'#{offset*_BYTES[kind]}'), 'vector-extract'
    return None


def combine_lane_copies(lines, start):
    """Return (consumed, replacement, rule), or None outside a lane-copy run.

    Consider the complete contiguous run once. An unproved run is returned
    intact with rule=None, so the caller skips it without rescanning suffixes.
    """
    first = _LANE.fullmatch(lines[start].partition('//')[0].strip())
    if first is None:
        return None
    destination, kind = int(first[1]), first[2]
    if not 0 <= destination < 32:
        return None
    lanes = 16//_BYTES[kind]
    mapping = [(destination, lane) for lane in range(lanes)]
    end = start
    while end < len(lines):
        move = _LANE.fullmatch(lines[end].partition('//')[0].strip())
        if move is None or (int(move[1]), move[2]) != (destination, kind):
            break
        out_lane, source, in_lane = int(move[3]), int(move[4]), int(move[5])
        if not (0 <= source < 32 and 0 <= out_lane < lanes and 0 <= in_lane < lanes):
            break
        mapping[out_lane] = mapping[in_lane] if source == destination else (source, in_lane)
        end += 1
    if end-start > 1:
        replacement = _replacement(destination, kind, tuple(mapping))
        if replacement is not None:
            instruction, rule = replacement
            return end-start, (instruction,), rule
        return end-start, lines[start:end], None
    return None


def coalesce_vector_copies(lines):
    """Copy complete Q values once, including interleaved load/store shuffles.

    Only adjacent, naturally ordered copies with identical source/destination
    registers qualify. No access, flag update or partial guest value moves
    across another operation. Unaligned D lists and partial lane lists retain
    their exact copies.
    """
    pattern = re.compile(r'mov v(\d+)\.([sd])\[(\d+)\], v(\d+)\.\2\[(\d+)\]$')
    output, index, groups = [], 0, 0
    while index < len(lines):
        first = pattern.fullmatch(lines[index])
        width = (4 if first[2] == 's' else 2) if first else 0
        group = [pattern.fullmatch(line) for line in lines[index:index+width]] if width else []
        if (first is not None and len(group) == width
                and 0 <= int(first[1]) < 32 and 0 <= int(first[4]) < 32
                and all(item is not None and item[1] == first[1]
                        and item[2] == first[2] and item[4] == first[4]
                        and int(item[3]) == lane and int(item[5]) == lane
                        for lane, item in enumerate(group))):
            if first[1] != first[4]:
                output.append(f'mov v{first[1]}.16b, v{first[4]}.16b')
            index += width
            groups += 1
        else:
            output.append(lines[index])
            index += 1
    return tuple(output), groups

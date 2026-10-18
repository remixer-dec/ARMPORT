"""Bound local ADRP/load references without interpreting arbitrary data as code."""
from bisect import bisect_right
from collections import Counter
import re

from .errors import InputError


def mapping_data_ranges(symbols, text_section, text_size):
    """Read only this section's ABI mapping symbols, including suffixed names."""
    markers = {}
    for symbol in symbols:
        match = re.fullmatch(r'\$([xd])(?:\..+)?', symbol.name)
        if match is None or symbol['st_shndx'] != text_section:
            continue
        offset = int(symbol['st_value'])
        kind = match[1]
        if not 0 <= offset <= text_size or markers.get(offset, kind) != kind:
            raise InputError('SR_LITERAL_MAPPING: invalid or conflicting mapping symbol')
        markers[offset] = kind
    ordered = sorted(markers.items())
    return tuple((start, ordered[i+1][0] if i+1 < len(ordered) else text_size)
                 for i, (start, kind) in enumerate(ordered) if kind == 'd')


def local_literal_references(text, relocations, text_section, data_ranges, *, register=None):
    """Return proven (offset, kind) pairs in O(R log D), with bounded lookback.

    A page register may feed up to three adjacent literal loads. Between ADRP
    and a load, accept only NOPs or proven same-page loads that preserve that
    general register. Branches, calls and unknown instructions end the proof.
    Every load must be naturally aligned and wholly inside mapped data.
    ``relocations`` contains (offset, kind, name, section, symbol_type, addend).
    """
    starts = [start for start, _ in data_ranges]

    def contains(offset, width):
        index = bisect_right(starts, offset)-1
        return index >= 0 and offset+width <= data_ranges[index][1]

    counts = Counter(row[0] for row in relocations)
    pages, loads = {}, {}
    for offset, kind, _name, section, symbol_type, addend in relocations:
        if (counts[offset] != 1 or section != text_section or symbol_type != 'STT_SECTION'
                or offset < 0 or offset % 4 or offset+4 > len(text)
                or contains(offset, 1) or not contains(addend, 1)):
            continue
        word = int.from_bytes(text[offset:offset+4], 'little')
        if kind == 275:
            rd = word & 31
            if word & 0x9f000000 == 0x90000000 and rd != 31 and register in (None, rd):
                pages[offset] = (rd, addend & ~0xfff)
        elif kind in (286, 299):
            width, opcode = (8, 0xf9400000) if kind == 286 else (16, 0x3dc00000)
            base = (word >> 5) & 31
            if (word & 0xffc00000 == opcode and base != 31 and register in (None, base)
                    and addend % width == 0 and contains(addend, width)):
                loads[offset] = (base, addend & ~0xfff, kind, word & 31)
    accepted = set()
    for offset, (base, page, kind, _rd) in loads.items():
        for previous in range(offset-4, max(-1, offset-16), -4):
            if pages.get(previous) == (base, page):
                accepted.update(((previous, 275), (offset, kind)))
                break
            other = loads.get(previous)
            if (other is not None and other[:2] == (base, page)
                    and (other[2] == 299 or other[3] != base)):
                continue
            if (previous >= 0 and not contains(previous, 1) and counts[previous] == 0
                    and int.from_bytes(text[previous:previous+4], 'little') == 0xd503201f):
                continue
            break
    return frozenset(accepted)

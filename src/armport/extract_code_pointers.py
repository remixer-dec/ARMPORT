"""ISA state of private functions that are only used through their address.

A callback without a symbol, a direct caller or a stored pointer has one trace:
the code that takes its address. PIC code loads a literal and adds the PC or
the GOT address to it. The sum is an interworking pointer, so when it names an
exact unwind-table entry its low bit is that entry's ISA state.
"""

from __future__ import annotations

from bisect import bisect_right
from typing import Any

from .extract_got_calls import global_offset_table
from .extract_models import _Symbol

_REACH = 128  # instructions scheduled between the literal load and the ADD
PC_RELATIVE = "pc_relative_a32_code_pointer"
GOT_RELATIVE = "got_relative_a32_code_pointer"


def _literal_loads(elf: Any, section_index: int) -> list[tuple[int, int, int]]:
    """(address, register, literal) of every A32 LDR literal in a section."""

    cache = getattr(elf, "_armport_literal_loads_v1", None)
    if cache is None:
        cache = {}
        setattr(elf, "_armport_literal_loads_v1", cache)
    if section_index not in cache:
        section = elf.get_section(section_index)
        base, data = int(section["sh_addr"]), section.data()
        words = memoryview(data[: len(data) & ~3]).cast("I")
        loads = []
        for index, word in enumerate(words):
            if word & 0xFF7F0000 != 0xE51F0000 or word >> 12 & 15 == 15:
                continue
            offset = index * 4 + 8 + (word & 0xFFF if word & 0x00800000 else -(word & 0xFFF))
            if offset % 4 == 0 and 0 <= offset < len(words) * 4:
                loads.append((base + index * 4, word >> 12 & 15, words[offset // 4]))
        cache[section_index] = loads
    return cache[section_index]


def _adds(data: bytes, start: int, end: int, register: int) -> list[tuple[int, bool]]:
    """ADDs that consume a loaded register, before anything can replace it.

    Yields (offset, adds the PC). A branch, or a word that may write the
    register, ends the straight line; so does a call unless the ABI preserves
    the register across it.
    """

    found = []
    kept = 4 <= register <= 11
    links = False  # the previous word is MOV LR,PC
    for offset in range(start, min(end, start + _REACH * 4), 4):
        word = int.from_bytes(data[offset : offset + 4], "little")
        call = word >> 24 & 15 == 11 or word & 0x0FFFFFF0 == 0x012FFF30
        branch = (
            word >> 25 & 7 == 5
            or word & 0x0FFFFFF0 in (0x012FFF10, 0x012FFF30)
            or word >> 26 & 3 == 1 and word >> 12 & 15 == 15 and bool(word & 0x00100000)
        )
        if branch and not (kept and (call or links)):
            break
        links = word == 0xE1A0E00F
        if branch:
            continue
        if word & 0xFFF00FF0 == 0xE0800000:
            left, right = word >> 16 & 15, word & 15
            if register in (left, right) and left != right:
                found.append((offset, 15 in (left, right)))
        if word >> 12 & 15 == register or word >> 25 & 7 == 4 and word >> register & 1:
            break
    return found


def recover_code_pointer_states(
    *,
    elf: Any,
    candidates: dict[tuple[int, int], _Symbol],
    ranged: list[_Symbol],
) -> int:
    """Give unwind entries of unknown state the low bit of a pointer to them."""

    unknown = {
        item.address: item
        for item in ranged
        if item.thumb is None and not item.state_conflicts and "arm_exidx" in item.seed_sources
    }
    if not unknown:
        return 0
    got = global_offset_table(elf)
    owners = [item for item in ranged if item.thumb is False]
    starts: dict[int, tuple[list[int], list[_Symbol]]] = {}
    for item in sorted(owners, key=lambda item: item.address):
        addresses, items = starts.setdefault(item.section_index, ([], []))
        addresses.append(item.address)
        items.append(item)
    lowest, highest = min(unknown), max(unknown)
    evidence: dict[int, set[tuple[bool, str]]] = {}
    for section_index, (addresses, items) in starts.items():
        section = elf.get_section(section_index)
        base, data = int(section["sh_addr"]), section.data()
        for address, register, literal in _literal_loads(elf, section_index):
            by_got = None if got is None else (got + literal) & 0xFFFFFFFF
            near = (address + literal) & 0xFFFFFFFF
            if by_got is not None and by_got & ~1 not in unknown:
                by_got = None
            if by_got is None and not lowest - _REACH * 4 - 16 <= near <= highest + 1:
                continue
            position = bisect_right(addresses, address) - 1
            if position < 0 or address >= items[position].address + items[position].size:
                continue
            end = items[position].address + items[position].size - base
            for offset, adds_pc in _adds(data, address - base + 4, end, register):
                value = (base + offset + 8 + literal) & 0xFFFFFFFF if adds_pc else by_got
                if value is not None and value & ~1 in unknown:
                    source = PC_RELATIVE if adds_pc else GOT_RELATIVE
                    evidence.setdefault(value & ~1, set()).add((bool(value & 1), source))
    recovered = 0
    for address, facts in evidence.items():
        states = {thumb for thumb, _ in facts}
        if len(states) != 1 or address % 4 and False in states:
            continue
        item = unknown[address]
        for symbol in (item, candidates[(item.section_index, address)]):
            symbol.thumb = next(iter(states))
            symbol.seed_sources = tuple(
                sorted({*symbol.seed_sources, *(source for _, source in facts)})
            )
        recovered += 1
    return recovered

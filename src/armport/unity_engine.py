"""Where libunity.so keeps the engine functions that C# calls by name.

Unity registers them with Mono from two parallel arrays, one of names and one of
addresses, in small functions that contain nothing else (ARM32, position-independent):

    ldr r5, [pc, #a]; ldr r4, [pc, #b]; add r5, pc, r5; add r4, pc, r4; loop
"""

from __future__ import annotations

import io
import struct

from elftools.elf.elffile import ELFFile

_CLASS_PREFIX = b"UnityEngine."
_SET_FRAME_LIMIT = b"UnityEngine.Application::set_targetFrameRate"
_GET_FRAME_LIMIT = b"UnityEngine.Application::get_targetFrameRate"
_REGISTRATION_WORDS = 24


class _Image:
    def __init__(self, data: bytes) -> None:
        elf = ELFFile(io.BytesIO(data))
        self.segments = [(item["p_vaddr"], item.data(), bool(item["p_flags"] & 1))
                         for item in elf.iter_segments() if item["p_type"] == "PT_LOAD"]

    def word(self, address: int) -> int:
        for start, data, _ in self.segments:
            if start <= address <= start + len(data) - 4:
                return int(struct.unpack_from("<I", data, address - start)[0])
        return 0

    def text(self, address: int) -> bytes:
        for start, data, _ in self.segments:
            if start <= address < start + len(data):
                return data[address - start:data.index(b"\0", address - start)]
        return b""

    def find(self, value: bytes) -> list[int]:
        found = []
        for start, data, _ in self.segments:
            at = data.find(value)
            while at >= 0:
                found.append(start + at)
                at = data.find(value, at + 1)
        return found

    def is_code(self, address: int) -> bool:
        return any(code and start <= address < start + len(data) for start, data, code in self.segments)


def _computed_addresses(image: _Image) -> dict[int, int]:
    """{instruction address: result} of every ``add rX, pc, rX`` whose rX was just loaded from a literal."""
    results = {}
    for start, data, code in image.segments:
        if not code:
            continue
        words = struct.unpack(f"<{len(data) // 4}I", data[:len(data) // 4 * 4])
        loaded: dict[int, tuple[int, int]] = {}
        for index, word in enumerate(words):
            if word & 0xFF7F0000 == 0xE51F0000:
                literal = index + 2 + (word & 0xFFF) // 4 * (1 if word & 0x800000 else -1)
                if 0 <= literal < len(words):
                    loaded[word >> 12 & 15] = index, words[literal]
            elif word & 0xFFFF0FF0 == 0xE08F0000:
                at, value = loaded.get(word & 15, (-_REGISTRATION_WORDS, 0))
                if index - at < _REGISTRATION_WORDS:
                    results[start + 4 * index] = (start + 4 * index + 8 + value) & 0xFFFFFFFF
    return results


def frame_limit_slot(data: bytes) -> tuple[int, int, int] | None:
    """(slot, setter, getter) for ``Application.targetFrameRate``, or None if this engine differs.

    ``slot`` holds the setter's address. With the getter there instead, a game's
    request changes nothing, and the engine keeps its default of no limit of its own.
    """
    if not data:
        return None
    image = _Image(data)
    entry = next((slot for name in image.find(_SET_FRAME_LIMIT + b"\0")
                  for slot in image.find(struct.pack("<I", name)) if slot % 4 == 0), None)
    if entry is None:
        return None
    first = entry
    while image.text(image.word(first - 4)).startswith(_CLASS_PREFIX):
        first -= 4
    names = []
    while (name := image.text(image.word(first + 4 * len(names)))).startswith(_CLASS_PREFIX):
        names.append(name)
    if _GET_FRAME_LIMIT not in names:
        return None
    computed = _computed_addresses(image)
    tables = set()
    for at, value in computed.items():
        if value != first:
            continue
        for near in range(at - 4 * _REGISTRATION_WORDS, at + 4 * _REGISTRATION_WORDS, 4):
            table = computed.get(near, first)
            if table != first and all(image.is_code(image.word(table + 4 * index)) for index in range(len(names))):
                tables.add((abs(near - at), table))
    if not tables:
        return None
    table = min(tables)[1]
    slot = table + 4 * names.index(_SET_FRAME_LIMIT)
    return slot, image.word(slot), image.word(table + 4 * names.index(_GET_FRAME_LIMIT))

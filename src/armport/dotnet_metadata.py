"""The metadata tables of a .NET assembly (ECMA-335 partition II).

Imports nothing of ARMport, like the other modules of the text feature.
"""

from __future__ import annotations

import struct
from collections.abc import Collection, Iterator

# What reading a file that is not an assembly raises.
INVALID = struct.error, ValueError, KeyError, IndexError, StopIteration, UnicodeDecodeError
_LOAD_STRING, _SWITCH, _WIDE = 0x72, 0x45, 0xFE
_OPERANDS = {**dict.fromkeys((*range(0x0E, 0x14), 0x1F, *range(0x2B, 0x38), 0xDE), 1),
             **dict.fromkeys((0x20, 0x22, 0x27, 0x28, 0x29, *range(0x38, 0x45), *range(0x6F, 0x76), 0x79,
                              *range(0x7B, 0x82), 0x8C, 0x8D, 0x8F, 0xA3, 0xA4, 0xA5, 0xC2, 0xC6, 0xD0, 0xDD), 4),
             0x21: 8, 0x23: 8}
_WIDE_OPERANDS = {**dict.fromkeys((0x06, 0x07, 0x15, 0x16, 0x1C), 4), **dict.fromkeys(range(0x09, 0x0F), 2), 0x12: 1, 0x19: 1}


class Metadata:
    """The tables of one assembly up to MethodSpec (43)."""

    def __init__(self, data: bytes) -> None:
        def word(at: int) -> int:
            return int(struct.unpack_from("<I", data, at)[0])

        def half(at: int) -> int:
            return int(struct.unpack_from("<H", data, at)[0])

        header = word(60)
        optional, sections = half(header + 20), half(header + 6)
        spans = [struct.unpack_from("<IIII", data, header + 24 + optional + 40 * i + 8) for i in range(sections)]

        def offset(address: int) -> int:
            return next(address - start + raw for size, start, stored, raw in spans
                        if start <= address < start + max(size, stored))

        directories = header + 24 + (112 if half(header + 24) == 0x20B else 96)
        metadata = offset(word(offset(word(directories + 14 * 8)) + 8))
        cursor = metadata + 16 + word(metadata + 12)
        count, cursor, streams = half(cursor + 2), cursor + 4, {}
        for _ in range(count):
            end = data.index(b"\0", cursor + 8)
            streams[data[cursor + 8:end].decode()] = metadata + word(cursor)
            cursor = end + 4 - (end - cursor) % 4
        tables, strings = streams["#~"], streams["#Strings"]
        wide, valid = data[tables + 6], struct.unpack_from("<Q", data, tables + 8)[0]
        cursor, rows = tables + 24, [0] * 64
        for table in range(64):
            if valid >> table & 1:
                rows[table], cursor = word(cursor), cursor + 4
        s, g, b = (4 if wide & flag else 2 for flag in (1, 2, 4))

        def index(table: int) -> int:
            return 4 if rows[table] > 0xFFFF else 2

        def coded(bits: int, *choices: int) -> int:
            return 4 if max(rows[table] for table in choices) >= 1 << 16 - bits else 2

        type_ref, has_constant, attribute_owner = coded(2, 2, 1, 27), coded(2, 4, 8, 23), coded(
            5, 6, 4, 1, 2, 8, 9, 10, 0, 14, 23, 20, 17, 26, 27, 32, 35, 38, 39, 40, 42, 44, 43)
        member = coded(1, 4, 6)
        sizes = [2 + s + 3 * g, coded(2, 0, 26, 35, 1) + 2 * s, 4 + 2 * s + type_ref + index(4) + index(6),
                 index(4), 2 + s + b, index(6), 8 + s + b + index(8), index(8), 4 + s, index(2) + type_ref,
                 coded(3, 2, 1, 26, 6, 27) + s + b, 2 + has_constant + b, attribute_owner + coded(3, 6, 10) + b,
                 coded(1, 4, 8) + b, 2 + coded(2, 2, 6, 32) + b, 6 + index(2), 4 + index(4), b,
                 index(2) + index(20), index(20), 2 + s + type_ref, index(2) + index(23), index(23), 2 + s + b,
                 2 + index(6) + coded(1, 20, 23), index(2) + 2 * coded(1, 6, 10), s, b,
                 2 + member + s + index(26), 4 + index(4), 0, 0, 16 + b + 2 * s, 4, 12, 12 + 2 * b + 2 * s,
                 4 + index(35), 12 + index(35), 4 + s + b, 8 + 2 * s + coded(2, 38, 35, 39),
                 8 + s + coded(2, 38, 35, 39), 2 * index(2), 4 + member + s, coded(1, 6, 10) + b]
        self.data, self.strings, self.sizes, self.rows = data, strings, sizes, rows
        self.blobs, self.blob = streams.get("#Blob", 0), b
        self.string, self.guid, self.member, self.type_reference = s, g, member, type_ref
        self.offset = offset
        self.at = [cursor + sum(sizes[i] * rows[i] for i in range(table)) for table in range(44)]
        self.scope = coded(2, 0, 26, 35, 1)

    def index(self, table: int) -> int:
        return 4 if self.rows[table] > 0xFFFF else 2

    def row(self, table: int, number: int) -> int:
        return self.at[table] + self.sizes[table] * number

    def value(self, place: int, size: int) -> int:
        return int(struct.unpack_from("<I" if size == 4 else "<H", self.data, place)[0])

    def text(self, place: int) -> str:
        start = self.strings + self.value(place, self.string)
        return self.data[start:self.data.index(b"\0", start)].decode()

    def type_name(self, place: int) -> tuple[int, str]:
        """The next place and the name of a TypeDefOrRef in a signature."""
        size = 1 if self.data[place] < 0x80 else 2 if self.data[place] < 0xC0 else 4
        value = int.from_bytes(self.data[place:place + size], "big") & (1 << 8 * size - (0, 1, 2, 0, 3)[size]) - 1
        table, number = value & 3, (value >> 2) - 1
        if table == 0:
            return place + size, self.text(self.row(2, number) + 4)
        return place + size, self.text(self.row(1, number) + self.scope) if table == 1 else ""

    def is_enum(self, name: str) -> bool:
        for number in range(self.rows[2]):
            at = self.row(2, number) + 4
            if self.text(at) == name:
                base = self.value(at + 2 * self.string, self.type_reference)
                return base & 3 == 1 and self.text(self.row(1, (base >> 2) - 1) + self.scope) == "Enum"
        return False

    def engine_methods(self, kinds: Collection[str]) -> Iterator[tuple[str, bool, list[str]]]:
        """(Type::Method, whether it is static, parameters) of what the engine implements for those types.

        A parameter is "string", the name of its class, "word" for other values of four bytes, or "" if its size differs.
        """
        lists = [self.row(2, i) + 4 + 2 * self.string + self.type_reference + self.index(4) for i in range(self.rows[2])]
        firsts = [self.value(at, self.index(6)) - 1 for at in lists] + [self.rows[6]]
        for kind in range(self.rows[2]):
            if (owner := self.text(self.row(2, kind) + 4)) not in kinds:
                continue
            for number in range(firsts[kind], firsts[kind + 1]):
                at = self.row(6, number)
                if self.value(at + 4, 2) & 0x1000:
                    blob = self.blobs + self.value(at + 8 + self.string, self.blob)
                    yield f"{owner}::{self.text(at + 8)}", bool(self.value(at + 6, 2) & 0x10), self._parameters(blob)

    def _parameters(self, blob: int) -> list[str]:
        at, result = blob + (1 if self.data[blob] < 0x80 else 2), []
        count, at = self.data[at + 1], at + 2
        for _ in range(count + 1):  # The first is the return value.
            what, inner = "word", False
            while True:
                element, at = self.data[at], at + 1
                if element in (0x0F, 0x10, 0x1D):  # Pointer, reference and array.
                    inner = True
                    continue
                if element in (0x1F, 0x20):  # Modifiers.
                    at = self.type_name(at)[0]
                    continue
                break
            if element in (0x11, 0x12):
                at, what = self.type_name(at)
                if element == 0x11:
                    what = "word" if self.is_enum(what) else ""
            elif element in (0x0A, 0x0B, 0x0D, 0x15):
                what = ""
                if element == 0x15:
                    raise ValueError("generic parameter")
            elif element == 0x0E:
                what = "string"
            result.append("word" if inner else what)
        return result[1:]

    def methods(self) -> Iterator[tuple[str, int, int]]:
        """(Type.Method, start and end of its code in the file) for every method with a body."""
        lists = [self.row(2, i) + 4 + 2 * self.string + self.type_reference + self.index(4) for i in range(self.rows[2])]
        firsts = [self.value(at, self.index(6)) - 1 for at in lists] + [self.rows[6]]
        for kind in range(self.rows[2]):
            owner = self.text(self.row(2, kind) + 4)
            if owner == "$" and kind:  # UnityScript puts a coroutine's code in such a type of its own.
                owner = self.text(self.row(2, kind - 1) + 4)
            for number in range(firsts[kind], firsts[kind + 1]):
                at = self.row(6, number)
                if not (address := self.value(at, 4)):
                    continue
                body = self.offset(address)
                if self.data[body] & 3 == 2:
                    start, size = body + 1, self.data[body] >> 2
                else:
                    start, size = body + 4 * (self.data[body + 1] >> 4), self.value(body + 4, 4)
                yield f"{owner}.{self.text(at + 8)}", start, start + size

    def loaded_strings(self, start: int, end: int) -> Iterator[int]:
        """Where the code from ``start`` to ``end`` holds the position of a literal (three bytes)."""
        data, at = self.data, start
        while at < end:
            code = data[at]
            if code == _LOAD_STRING:
                yield at + 1
            if code == _SWITCH:
                at += 5 + 4 * self.value(at + 1, 4)
            elif code == _WIDE:
                at += 2 + _WIDE_OPERANDS.get(data[at + 1], 0)
            else:
                at += 1 + _OPERANDS.get(code, 0)
        if at != end:
            raise ValueError("code does not end with its method")

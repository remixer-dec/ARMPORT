"""The string literals of a .NET assembly (its #US heap), read and replaced in place.

Compiled C# names a literal by its position in the heap, so a new text has to
fit the space of the old one. Like unity_assets.py this imports nothing of ARMport.
"""

from __future__ import annotations

import struct
from collections.abc import Iterator


def _heap(data: bytes) -> tuple[int, int]:
    """Offset and size of the #US heap, or (0, 0)."""

    try:
        if data[:2] != b"MZ":
            return 0, 0
        pe, = struct.unpack_from("<I", data, 60)
        sections, = struct.unpack_from("<H", data, pe + 6)
        optional, = struct.unpack_from("<H", data, pe + 20)
        table = pe + 24 + optional
        directories = pe + 24 + (96 if struct.unpack_from("<H", data, pe + 24)[0] == 0x10b else 112)

        def position(address: int) -> int:
            for i in range(sections):
                size, start, raw_size, raw = struct.unpack_from("<4I", data, table + 40 * i + 8)
                if start <= address < start + max(size, raw_size):
                    return address - start + raw
            raise ValueError

        runtime = position(struct.unpack_from("<I", data, directories + 14 * 8)[0])
        root = position(struct.unpack_from("<I", data, runtime + 8)[0])
        at = root + 16 + struct.unpack_from("<I", data, root + 12)[0]
        streams, = struct.unpack_from("<H", data, at + 2)
        at += 4
        for _ in range(streams):
            offset, size = struct.unpack_from("<2I", data, at)
            end = data.index(b"\0", at + 8)
            if data[at + 8:end] == b"#US":
                return root + offset, size
            at = at + 8 + (end - at - 8 + 4 & -4)
    except (struct.error, ValueError):
        pass
    return 0, 0


def _length(data: bytes, at: int) -> tuple[int, int]:
    """A blob's size and the bytes its size takes."""

    first = data[at]
    if first < 0x80:
        return first, 1
    if first < 0xc0:
        return (first & 0x3f) << 8 | data[at + 1], 2
    return int.from_bytes(data[at:at + 4], "big") & 0x1fffffff, 4


def literals(data: bytes) -> Iterator[tuple[int, str]]:
    """Every literal with its position in the heap, which is also its token."""

    start, size = _heap(data)
    at = start + 1
    while size and at < start + size:
        length, prefix = _length(data, at)
        if length % 2 and at + prefix + length <= start + size:
            yield at - start, data[at + prefix:at + prefix + length - 1].decode("utf-16-le", "replace")
        at += prefix + length


def replaced(data: bytes, changes: dict[int, str]) -> tuple[bytes, list[int]]:
    """``data`` with new literals by position, and the positions whose text did not fit."""

    start, _ = _heap(data)
    result, refused = bytearray(data), []
    for position, text in changes.items():
        at = start + position
        length, prefix = _length(data, at)
        value = text.encode("utf-16-le")
        # The last byte tells whether any character needs more than simple handling.
        value += bytes([any(ord(c) > 0x7e or ord(c) < 0x20 or c in "'-" for c in text)])
        if len(value) > length:
            refused.append(position)
            continue
        # The size keeps its width; the rest of the old text becomes empty entries.
        if prefix == 1:
            head = bytes([len(value)])
        elif prefix == 2:
            head = (0x8000 | len(value)).to_bytes(2, "big")
        else:
            head = (0xc0000000 | len(value)).to_bytes(4, "big")
        result[at:at + prefix + length] = head + value + bytes(length - len(value))
    return bytes(result), refused

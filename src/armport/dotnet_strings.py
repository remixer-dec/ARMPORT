"""The string literals of a .NET assembly (its #US heap) and the methods that use them.

Like unity_assets.py this imports nothing of ARMport.
"""

from __future__ import annotations

import struct
from collections.abc import Iterator

from .dotnet_metadata import INVALID, Metadata

def _heap(data: bytes) -> tuple[int, int]:
    """Offset and size of the #US heap, or zeros."""

    try:
        if data[:2] != b"MZ":
            return 0, 0
        root = _root(data)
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


def _root(data: bytes) -> int:
    """Offset of the metadata, which its streams count from."""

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
    return position(struct.unpack_from("<I", data, runtime + 8)[0])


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


def literal_users(data: bytes) -> dict[int, list[str]]:
    """The methods that load each literal, by position, both in code order."""

    users: dict[int, list[str]] = {}
    try:
        tables = Metadata(data)
        for name, first, end in tables.methods():
            for at in tables.loaded_strings(first, end):
                methods = users.setdefault(int.from_bytes(data[at:at + 3], "little"), [])
                if name not in methods:
                    methods.append(name)
    except INVALID:
        return {}
    return users

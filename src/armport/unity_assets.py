"""Read and rebuild Unity's serialized data files.

Kept apart from the pipeline: nothing here imports the rest of ARMport, so the
text extraction built on it can be replaced or dropped as one piece. Covers the
uncompressed files of Unity 3 to 2020 (format 6 to 21), not UnityFS archives.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass


class UnityAssetError(ValueError):
    """The data is not a serialized file this module understands."""


@dataclass(frozen=True)
class AssetObject:
    path_id: int
    class_id: int
    data: bytes
    # Where the metadata records the object's offset; its size follows.
    record: int


class _Reader:
    def __init__(self, data: bytes, at: int, order: str = "<") -> None:
        self.data, self.at, self.order = data, at, order

    def take(self, code: str) -> int:
        try:
            value, = struct.unpack_from(self.order + code, self.data, self.at)
        except struct.error as error:
            raise UnityAssetError("truncated metadata") from error
        self.at += struct.calcsize(self.order + code)
        return value

    def text(self) -> str:
        end = self.data.find(b"\0", self.at)
        if end < 0:
            raise UnityAssetError("truncated metadata")
        value, self.at = self.data[self.at:end], end + 1
        return value.decode("utf-8", "replace")

    def align(self, base: int) -> None:
        self.at = base + (self.at - base + 3 & -4)


class SerializedFile:
    """One data file: its Unity version and its objects in file order."""

    def __init__(self, data: bytes) -> None:
        if len(data) < 20:
            raise UnityAssetError("not a serialized file")
        self.raw = data
        self._metadata_size, size, self.format, self._data_offset = struct.unpack_from(">4I", data)
        if not 6 <= self.format <= 21 or size != len(data) or self._data_offset > size or self._metadata_size > size:
            raise UnityAssetError("not a serialized file of a known format")
        header = _Reader(data, 16)
        if self.format >= 9:
            big = header.take("B")
            start = 20
        else:
            start = size - self._metadata_size
            big, start = data[start], start + 1
        reader = _Reader(data, start, ">" if big else "<")
        self.order = reader.order
        self.unity_version = reader.text() if self.format >= 7 else ""
        if self.format >= 8:
            reader.take("i")  # Target platform.
        self.types: list[int] = []
        self._types(reader)
        wide = reader.take("i") if 7 <= self.format < 14 else 0
        self.objects = [self._object(reader, wide, 0 if self.format >= 9 else start - 1)
                        for _ in range(self._count(reader))]

    def _count(self, reader: _Reader) -> int:
        count = reader.take("i")
        if not 0 <= count <= len(self.raw):
            raise UnityAssetError("implausible count")
        return count

    def _types(self, reader: _Reader) -> None:
        trees = reader.take("?") if self.format >= 13 else True
        for _ in range(self._count(reader)):
            class_id = reader.take("i")
            self.types.append(class_id)
            if self.format >= 13:
                if self.format >= 16:
                    reader.take("B")
                if self.format >= 17:
                    reader.take("h")
                reader.at += 32 if (class_id < 0 if self.format < 16 else class_id == 114) else 16
            if not trees:
                continue
            if self.format >= 12 or self.format == 10:
                nodes, strings = self._count(reader), self._count(reader)
                reader.at += nodes * (32 if self.format >= 19 else 24) + strings
                if self.format >= 21:
                    reader.at += 4 * self._count(reader)
            else:
                pending = 1
                while pending:
                    reader.text(), reader.text()
                    reader.at += 20 if self.format >= 7 else 16  # Size, index, array flag, version, flags.
                    if self.format < 7:
                        reader.at += 4
                    pending += self._count(reader) - 1

    def _object(self, reader: _Reader, wide: int, base: int) -> AssetObject:
        if self.format >= 14:
            reader.align(base)
        path_id = reader.take("q" if wide or self.format >= 14 else "i")
        record = reader.at
        offset, size, kind = reader.take("I"), reader.take("I"), reader.take("i")
        if self.format < 16:
            class_id = reader.take("H")
            reader.take("H")
        else:
            if not 0 <= kind < len(self.types):
                raise UnityAssetError("unknown object type")
            class_id = self.types[kind]
            if self.format == 16:
                reader.take("h")
        if self.format in (15, 16):
            reader.take("B")
        start = self._data_offset + offset
        if start + size > len(self.raw):
            raise UnityAssetError("object outside the file")
        return AssetObject(path_id, class_id, self.raw[start:start + size], record)

    def rebuilt(self, changed: dict[int, bytes]) -> bytes:
        """The file with the data of the objects named by path id replaced."""

        head = bytearray(self.raw[:self._data_offset])
        tail = bytearray() if self.format >= 9 else bytearray(self.raw[len(self.raw) - self._metadata_size:])
        body = bytearray()
        for item in self.objects:
            body += bytes(-len(body) % 8)
            data = changed.get(item.path_id, item.data)
            target, at = (head, item.record) if self.format >= 9 else (tail, item.record - len(self.raw) + len(tail))
            struct.pack_into(self.order + "2I", target, at, len(body), len(data))
            body += data
        if tail:
            body += bytes(-len(body) % 4)
        result = head + body + tail
        struct.pack_into(">I", result, 4, len(result))
        return bytes(result)

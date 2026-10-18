"""Immutable typed preparation indexes, shared by forked SR function workers.

These are in-memory representations only. Source, cache and evidence formats
stay unchanged; callers decode at most the packet or PC range they consume.
"""
from __future__ import annotations

from array import array
from collections.abc import Mapping, Sequence
from io import BytesIO
import json
import operator
import struct
import sys
import zlib

from .errors import InputError
from .io import read_jsonl


class _TypedSequence(Sequence):
    __slots__ = ('_wire',)
    record = None

    def __len__(self):
        return len(self._wire) // self.record.size

    @property
    def storage_bytes(self):
        return len(self._wire)

    def __getitem__(self, index):
        if isinstance(index, slice):
            return tuple(self[i] for i in range(*index.indices(len(self))))
        index = operator.index(index)
        if index < 0:
            index += len(self)
        if not 0 <= index < len(self):
            raise IndexError(index)
        return self.record.unpack_from(self._wire, index*self.record.size)

    def __iter__(self):
        return self.record.iter_unpack(self._wire)

    def __eq__(self, other):
        if type(other) is type(self):
            return self._wire == other._wire
        if not isinstance(other, tuple):
            return NotImplemented
        return len(self) == len(other) and all(a == b for a, b in zip(self, other))

    def __hash__(self):
        return hash(tuple(self))


class UInt32Index(_TypedSequence):
    """Four bytes per PC, without a retained Python integer per entry."""
    __slots__ = ()
    record = struct.Struct('<I')

    def __init__(self, values):
        data = array('I')
        for value in values:
            if type(value) is not int or not 0 <= value <= 0xffffffff:
                raise InputError('SR_COMPACT_INDEX: invalid unsigned PC')
            data.append(value)
        if sys.byteorder != 'little':
            data.byteswap()
        self._wire = data.tobytes()

    def __getitem__(self, index):
        value = super().__getitem__(index)
        return value if isinstance(index, slice) else value[0]

    def __iter__(self):
        return (value for value, in self.record.iter_unpack(self._wire))


class PcRangeIndex(_TypedSequence):
    """Typed host offsets and guest PCs; only accessed rows become tuples."""
    __slots__ = ()
    record = struct.Struct('<QQI')

    def __init__(self, rows):
        data = bytearray()
        previous = 0
        for row in rows:
            if len(row) != 3 or any(type(value) is not int for value in row):
                raise InputError('SR_COMPACT_INDEX: invalid PC range shape')
            start, end, guest = row
            if (start < previous or end <= start or end > 0xffffffffffffffff
                    or start % 4 or end % 4 or not 0 <= guest <= 0xffffffff):
                raise InputError('SR_COMPACT_INDEX: invalid PC range extent/order')
            data.extend(self.record.pack(start, end, guest))
            previous = end
        self._wire = bytes(data)


class _PacketRecords(Sequence):
    __slots__ = ('_index', '_keys')

    def __init__(self, index, keys):
        self._index, self._keys = index, tuple(keys)

    def __len__(self):
        return len(self._keys)

    def __getitem__(self, index):
        if isinstance(index, slice):
            return tuple(self._index[key] for key in self._keys[index])
        return self._index[self._keys[index]]


class PackedPacketIndex(Mapping):
    """One immutable compressed blob plus typed offsets, no decoded corpus."""
    __slots__ = ('_wire', '_offsets', '_owners', 'by_path', 'decoded_bytes')

    def __init__(self, paths):
        self._owners, groups = {}, {}
        offsets = array('Q', [0])
        decoded_bytes = 0
        with BytesIO() as storage:
            for path in paths:
                owners = []
                for packet in read_jsonl(path):
                    owner = str(packet.get('function_id', ''))
                    if not owner or owner in self._owners:
                        raise InputError('SR_FUNCTION_PACKETS: function is absent or duplicated')
                    self._owners[owner] = len(self._owners)
                    owners.append(owner)
                    raw = json.dumps(packet, ensure_ascii=True, separators=(',', ':')).encode('utf-8')
                    decoded_bytes += len(raw)
                    storage.write(zlib.compress(raw, level=1))
                    offsets.append(storage.tell())
                groups[path] = owners
            self._wire = storage.getvalue()
        if sys.byteorder != 'little':
            offsets.byteswap()
        self._offsets = offsets.tobytes()
        self.decoded_bytes = decoded_bytes
        self.by_path = {path: _PacketRecords(self, owners) for path, owners in groups.items()}

    @property
    def storage_bytes(self):
        return len(self._wire) + len(self._offsets)

    def __len__(self):
        return len(self._owners)

    def __iter__(self):
        return iter(self._owners)

    def __getitem__(self, owner):
        ordinal = self._owners[owner]
        start, end = struct.unpack_from('<QQ', self._offsets, ordinal*8)
        return json.loads(zlib.decompress(self._wire[start:end]))

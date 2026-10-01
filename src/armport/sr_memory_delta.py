"""Immutable, validated views of the existing eight-byte memory-change ABI.

No wire/cache format changes. Slicing shares immutable bytes; equality retains
tuple semantics and ignores reserved padding, just like struct unpacking.
"""

from collections.abc import Sequence
from dataclasses import dataclass
import operator
import struct

from .errors import InputError

_CHANGE = struct.Struct('<IB3x')


@dataclass(frozen=True, slots=True, eq=False)
class PackedMemoryDelta(Sequence):
    _wire: memoryview

    def __post_init__(self):
        wire = memoryview(self._wire)
        if (type(wire.obj) is not bytes or not wire.readonly or wire.ndim != 1
                or wire.format != 'B' or not wire.c_contiguous or len(wire) % _CHANGE.size):
            raise InputError('SR_MEMORY_DELTA: immutable complete byte records required')
        previous = -1
        for address, _ in _CHANGE.iter_unpack(wire):
            if address <= previous:
                raise InputError('SR_MEMORY_DELTA: addresses must be strictly ordered')
            previous = address
        object.__setattr__(self, '_wire', wire)

    def __len__(self):
        return len(self._wire) // _CHANGE.size

    def __iter__(self):
        return _CHANGE.iter_unpack(self._wire)

    def __getitem__(self, index):
        if isinstance(index, slice):
            start, stop, step = index.indices(len(self))
            if step != 1:
                return tuple(self[i] for i in range(start, stop, step))
            # A contiguous subrange of an immutable validated sequence remains
            # valid. No rescan, copy or public unchecked constructor.
            result = object.__new__(type(self))
            object.__setattr__(result, '_wire', self._wire[start*8:max(start, stop)*8])
            return result
        index = operator.index(index)
        if index < 0:
            index += len(self)
        if not 0 <= index < len(self):
            raise IndexError(index)
        return _CHANGE.unpack_from(self._wire, index * _CHANGE.size)

    def __eq__(self, other):
        if type(other) is PackedMemoryDelta:
            if len(self) != len(other):
                return False
            if self._wire == other._wire:
                return True
            # ABI padding is not architectural state. Different padding must
            # not create a differential difference or rejected cache record.
        elif not isinstance(other, tuple):
            return NotImplemented
        return len(self) == len(other) and all(a == b for a, b in zip(self, other))

    def __hash__(self):
        return hash(tuple(self))

    def __repr__(self):
        return f'PackedMemoryDelta(records={len(self)})'

    def __reduce__(self):
        return type(self), (bytes(self._wire),)

    def to_bytes(self):
        # Reproduce canonical observation bytes, including zeroed padding.
        wire = bytearray(self._wire)
        zeros = bytes(len(self))
        for offset in (5, 6, 7):
            wire[offset::8] = zeros
        return bytes(wire)


def validate_memory_delta(delta, label):
    if type(delta) is PackedMemoryDelta:
        return  # Validation already occurred over immutable backing bytes.
    if not isinstance(delta, tuple):
        raise InputError(f'{label}: memory delta must be immutable')
    previous = -1
    for address, value in delta:
        if not 0 <= address <= 0xFFFFFFFF or not 0 <= value <= 255:
            raise InputError(f'{label}: memory delta is invalid')
        if address <= previous:
            raise InputError(f'{label}: memory delta is not strictly ordered')
        previous = address

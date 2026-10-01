"""Byte-preserving diagnostic reduction of a retained instance-oracle batch.

This is not a qualification or cache producer. Instances keep their original
IDs, seeds and vector counts; pages, landings and launch code stay frozen.
Only container offsets change when instance records are removed.
"""
import struct

from .errors import InputError
from .sr_device_oracle import SR_ORACLE_INPUT_MAGIC, SR_ORACLE_ABI_VERSION

_HEADER = struct.Struct('<16I')
_PAGE = struct.Struct('<4I')
_INSTANCE_BYTES = 40


def subset_oracle_batch(raw: bytes, start: int, stop: int) -> bytes:
    """Select a nonempty zero-based interval without regenerating any state."""
    if len(raw) < _HEADER.size:
        raise InputError('SR_ORACLE_REDUCE: truncated header')
    h = list(_HEADER.unpack_from(raw))
    if (h[:3] != [SR_ORACLE_INPUT_MAGIC, SR_ORACLE_ABI_VERSION, _HEADER.size]
        or h[3] != len(raw) or h[8] != _HEADER.size
        or not 1 <= h[5] <= 4096 or h[6] > 4096 or h[7] > 4096
        or h[9] != h[8] + h[5]*_INSTANCE_BYTES
        or h[10] != h[9] + h[6]*_PAGE.size
        or h[13] != h[10] + h[7]*16
        or h[11] != h[13] + h[14] + h[15] or h[11] > len(raw)):
        raise InputError('SR_ORACLE_REDUCE: noncanonical batch layout')
    cursor = h[11]
    pages = []
    for index in range(h[6]):
        page = list(_PAGE.unpack_from(raw, h[9] + index*_PAGE.size))
        if page[3] != cursor or page[1] > len(raw)-cursor:
            raise InputError('SR_ORACLE_REDUCE: invalid page content extent')
        cursor += page[1]
        pages.append(page)
    if cursor != len(raw):
        raise InputError('SR_ORACLE_REDUCE: unbound trailing bytes')
    if type(start) is not int or type(stop) is not int or not 0 <= start < stop <= h[5]:
        raise InputError('SR_ORACLE_REDUCE: invalid instance interval')
    if start == 0 and stop == h[5]:
        return raw
    removed = (h[5] - (stop-start))*_INSTANCE_BYTES
    instances = raw[h[8]+start*_INSTANCE_BYTES:h[8]+stop*_INSTANCE_BYTES]
    tail = raw[h[10]:]
    h[3] -= removed
    h[5] = stop-start
    for field in (9, 10, 11, 13):
        h[field] -= removed
    for page in pages:
        page[3] -= removed
    return b''.join((_HEADER.pack(*h), instances,
                     *(_PAGE.pack(*page) for page in pages), tail))

"""Compact in-memory SR instruction-map records.

Emission produces one record dict per mapped PC; for a large library millions
of 15-key dicts (~464 bytes each before their values) dominate memory. A
finished owner keeps its records as shared key schemas plus one flat value
tuple. Rows materialize as fresh dicts with the original keys, order and value
objects, so serialization is unchanged and in-place edits of nested values
persist; edits of a row itself do not.
"""
from __future__ import annotations

from array import array
from collections.abc import Iterator, Mapping, Sequence
from itertools import islice
from typing import Any


class OwnerRecords(Sequence):
    """One owner's records; its symbol and host ranges bind after emission."""

    __slots__ = ('_schemas', '_values', 'symbol', 'host')

    def __init__(self, records: Sequence[Mapping[str, Any]], schemas: dict[tuple, tuple]):
        self._schemas = tuple(schemas.setdefault(keys, keys)
                              for keys in (tuple(record) for record in records))
        self._values = tuple(value for record in records for value in record.values())
        self.symbol: str | None = None
        self.host: array | None = None  # host_start, host_end per record

    def bind_host(self, rows: Sequence[Mapping[str, Any]]) -> None:
        if len(rows) != len(self):
            raise ValueError('host ranges must cover every record')
        self.host = array('I', (value for row in rows
                                for value in (row['host_start'], row['host_end'])))

    def __len__(self) -> int:
        return len(self._schemas)

    def __iter__(self) -> Iterator[dict[str, Any]]:
        values, offset, symbol, host = self._values, 0, self.symbol, self.host
        for index, keys in enumerate(self._schemas):
            end = offset + len(keys)
            row = dict(zip(keys, values[offset:end]))
            offset = end
            # The emitter assigned these after building each record.
            if symbol is not None:
                row['symbol'] = symbol
            if host is not None:
                row['host_start'], row['host_end'] = host[2 * index], host[2 * index + 1]
            yield row

    def __getitem__(self, index):
        if type(index) is int and 0 <= index < len(self):
            return next(islice(self, index, None))
        return list(self)[index]


class MapRecords:
    """Every owner's rows in emission order, never all materialized at once."""

    __slots__ = ('owners', '_count')

    def __init__(self, owners: Sequence[OwnerRecords]):
        self.owners = owners
        self._count = sum(len(owner) for owner in owners)

    def __len__(self) -> int:
        return self._count

    def __iter__(self) -> Iterator[dict[str, Any]]:
        for owner in self.owners:
            yield from owner


def _value_key(value):
    """Type-exact identity of a JSON-like value (True, 1 and 1.0 stay distinct)."""
    kind = type(value)
    if kind is dict:
        return kind, tuple((key, _value_key(item)) for key, item in value.items())
    if kind is list or kind is tuple:
        return kind, tuple(_value_key(item) for item in value)
    return kind, value


def _share_record_values(records, shared):
    """Make equal record values one object across all chunks, in place.

    Unpickled chunks carry their own copy of every string and nested value
    (template hashes, peephole/lowering summaries); millions of map records
    repeat a few thousand of them. Records stay plain dicts with the same
    content, so every consumer and the serialized map are unchanged. Nested
    values are only read after emission, never mutated.
    """
    for record in records:
        for key, value in record.items():
            kind = type(value)
            if kind is str:
                record[key] = shared.setdefault(value, value)
            elif kind is dict or kind is list:
                record[key] = shared.setdefault(_value_key(value), value)

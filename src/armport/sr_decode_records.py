"""Lossless JSON records for the frozen semantic decoder types."""
from dataclasses import fields
from operator import attrgetter
from typing import get_args

from .sr_decode import Control, Decoded, Operand


_READERS = {cls.__name__: (cls, len(fields(cls)))
            for cls in (*get_args(Operand), Control, Decoded)}
_WRITERS = {cls: (name, tuple(attrgetter(field.name) for field in fields(cls)))
            for name, (cls, _) in _READERS.items()}
_SCALARS = {str, int, bool, type(None)}


def encode_record(value):
    cls = type(value)
    if cls in _SCALARS:
        return value
    if cls is tuple:
        return [encode_record(item) for item in value]
    name, attributes = _WRITERS[cls]
    return {name: [encode_record(get(value)) for get in attributes]}


def share_decoded(value, shared):
    """Return ``value`` with equal operands, tuples and strings as one object.

    A library holds millions of decodes that repeat a few thousand operand
    values; each restored or decoded PC otherwise owns its own copies. The
    objects are frozen, and the type-exact keys keep ``Imm(1)`` and
    ``Imm(True)`` apart. Each Decoded stays its own object.
    """
    return _share(value, shared)[0]


def _share(value, shared):
    cls = type(value)
    if cls in _SCALARS:
        if cls is str:
            value = shared.setdefault((str, value), value)
        return value, (cls, value)
    if cls is tuple:
        items = [_share(item, shared) for item in value]
        key = (tuple, tuple(key for _, key in items))
        return shared.setdefault(key, tuple(item for item, _ in items)), key
    items = [_share(get(value), shared) for get in _WRITERS[cls][1]]
    key = (cls, tuple(key for _, key in items))
    built = cls(*(item for item, _ in items))
    return (built if cls is Decoded else shared.setdefault(key, built)), key


def decode_record(value):
    cls = type(value)
    if cls in _SCALARS:
        return value
    if cls is list:
        return tuple(decode_record(item) for item in value)
    if cls is dict and len(value) == 1:
        name, arguments = next(iter(value.items()))
        factory, arity = _READERS[name]
        if isinstance(arguments, list) and len(arguments) == arity:
            return factory(*(decode_record(item) for item in arguments))
    raise ValueError("invalid semantic decode record")

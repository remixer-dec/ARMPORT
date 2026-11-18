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

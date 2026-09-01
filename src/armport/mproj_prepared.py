"""Privately owned immutable snapshots for repeated in-process execution."""
from __future__ import annotations

import copy
from dataclasses import fields, is_dataclass
from enum import Enum


def _immutable(*args, **kwargs):
    raise TypeError('prepared metadata is immutable')


class _FrozenDict(dict):
    __setitem__ = __delitem__ = clear = pop = popitem = setdefault = update = __ior__ = _immutable

    def __deepcopy__(self, memo):
        return {copy.deepcopy(k, memo): copy.deepcopy(v, memo) for k, v in self.items()}


class _FrozenList(list):
    __setitem__ = __delitem__ = append = clear = extend = insert = pop = remove = reverse = sort = __iadd__ = __imul__ = _immutable

    def __deepcopy__(self, memo):
        return [copy.deepcopy(v, memo) for v in self]


def _snapshot(value):
    if isinstance(value, dict):
        return _FrozenDict((k, _snapshot(v)) for k, v in value.items())
    if isinstance(value, list):
        return _FrozenList(_snapshot(v) for v in value)
    if isinstance(value, tuple):
        return tuple(_snapshot(v) for v in value)
    if is_dataclass(value) and not isinstance(value, type):
        if not value.__dataclass_params__.frozen:
            raise TypeError('prepared metadata requires frozen dataclasses')
        result = copy.copy(value)
        for field in fields(value):
            object.__setattr__(result, field.name, _snapshot(getattr(value, field.name)))
        return result
    if isinstance(value, (str, int, float, bool, bytes, Enum, type(None))):
        return value
    raise TypeError('unsupported prepared metadata type: ' + type(value).__name__)

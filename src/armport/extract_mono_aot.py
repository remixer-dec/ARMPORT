"""Read the switch targets and exception handlers Mono stores beside compiled C#.

A compiled ``switch`` loads its table through a slot that is empty in the file.
The runtime allocates the table when the method is first used, from a record
that says how far each case is from the start of the method. The same record
gives the complete set of targets here.

Handlers have no other reference in the file either. The runtime resumes a
method at its ``catch`` handlers and calls its ``finally``, ``fault`` and
``filter`` blocks as functions that use the method's frame.
"""

from __future__ import annotations

import re
import struct
from typing import Any, NamedTuple

from .errors import InputError

# MONO_PATCH_INFO_SWITCH and the file format it was read from (Mono 2.6).
_SWITCH = 8
_AOT_VERSION = b"66\0"
_NAMES = ("ex_info", "ex_info_offsets", "got_info", "got_info_offsets", "method_offsets", "methods",
          "mono_aot_file_info", "mono_aot_version")
_NO_CODE = 0xFFFFFFFF
_HAS_CLAUSES = 4
_CATCH, _FILTER, _FINALLY, _FAULT = 0, 1, 2, 4
_TYPE_DEFINITION = 0x02
_SLOT_TABLE = re.compile(r"mono_aot_(.+)_got\Z")
_THROW_HELPER = re.compile(
    r"plt__jit_icall_(?:native_)?mono_(?:arch|arm)_(?:re)?throw_(?:corlib_)?exception(?:_by_(?:name|token))?\Z"
)


def is_throw_helper(name: str) -> bool:
    """Whether a compiled call goes to a runtime helper that raises and never returns."""

    return _THROW_HELPER.match(name) is not None


def encoded_value(data: bytes, offset: int) -> tuple[int, int]:
    """Decode one of Mono's variable-length integers and the offset after it."""

    first = data[offset]
    if first < 0x80:
        return first, offset + 1
    if first < 0xC0:
        return (first & 0x3F) << 8 | data[offset + 1], offset + 2
    if first != 0xFF:
        return (first & 0x1F) << 24 | int.from_bytes(data[offset + 1:offset + 4], "big"), offset + 4
    return int.from_bytes(data[offset + 1:offset + 5], "big"), offset + 5


class Handlers(NamedTuple):
    """Handler addresses of one method."""

    catches: tuple[int, ...]
    callable: tuple[int, ...]


class _Tables(NamedTuple):
    switches: dict[int, tuple[int, ...]]
    handlers: dict[int, Handlers]


class _Assembly:
    """The labelled tables of one compiled assembly."""

    def __init__(self, elf: Any, at: dict[str, int]) -> None:
        self.elf, self.at = elf, at

    def tail(self, name: str) -> bytes:
        address = self.at[name]
        for section in self.elf.iter_sections():
            start = int(section["sh_addr"])
            if section["sh_type"] == "SHT_PROGBITS" and start and start <= address < start + int(section["sh_size"]):
                return section.data()[address - start:]
        return b""

    def switches(self) -> dict[int, tuple[int, ...]]:
        info, offsets, header = (self.tail(name) for name in ("got_info", "got_info_offsets", "mono_aot_file_info"))
        result: dict[int, tuple[int, ...]] = {}
        linkage_slots, *_, trampoline_slots = struct.unpack_from("<8I", header)
        # Slots after these belong to calls and trampolines and have no record.
        count = min(linkage_slots, trampoline_slots or linkage_slots)
        for slot, position in enumerate(struct.unpack_from(f"<{count}I", offsets)):
            kind, position = encoded_value(info, position)
            if kind != _SWITCH:
                continue
            size, position = encoded_value(info, position)
            cases = []
            for _ in range(size):
                case, position = encoded_value(info, position)
                cases.append(case)
            result[self.at["slots"] + 4 * slot] = tuple(cases)
        return result

    def handlers(self) -> dict[int, Handlers]:
        count = struct.unpack_from("<4I", self.tail("mono_aot_file_info"))[3]
        info = self.tail("ex_info")
        methods, records = (struct.unpack_from(f"<{count}I", self.tail(name))
                            for name in ("method_offsets", "ex_info_offsets"))
        result: dict[int, Handlers] = {}
        for method, position in zip(methods, records, strict=True):
            if method == _NO_CODE:
                continue
            start = self.at["methods"] + method
            catches, entries = _clauses(info, position, start)
            if catches or entries:
                result[start] = Handlers(tuple(sorted(catches)), tuple(sorted(entries)))
        return result


def _clauses(info: bytes, position: int, start: int) -> tuple[set[int], set[int]]:
    """Decode one method's exception record into catch and callable handlers."""

    def value() -> int:
        nonlocal position
        result, position = encoded_value(info, position)
        return result

    size, flags, _unwind = value(), value(), value()
    catches: set[int] = set()
    entries: set[int] = set()
    for _ in range(value() if flags & _HAS_CLAUSES else 0):
        kind, _variable = value(), value()
        extra = value()  # the filter's code, or whether a class follows
        if kind == _CATCH and extra:
            token, _image = value(), value()
            if extra != 1 or token >> 24 not in (0, _TYPE_DEFINITION):
                raise InputError(f"SR_MONO_AOT_CLAUSE: method 0x{start:x} catches an unsupported class reference")
        elif kind not in (_CATCH, _FILTER, _FINALLY, _FAULT) or (extra and kind != _FILTER):
            raise InputError(f"SR_MONO_AOT_CLAUSE: method 0x{start:x} has an unknown clause")
        first, last, handler = value(), value(), value()
        found = [handler, *([extra] if kind == _FILTER else [])]
        if not first <= last <= size or any(not 0 < item < size or item % 4 for item in found):
            raise InputError(f"SR_MONO_AOT_CLAUSE: method 0x{start:x} has a clause outside its code")
        # A filter decides, then the method resumes at the handler as for a catch.
        (catches if kind in (_CATCH, _FILTER) else entries).add(start + handler)
        if kind == _FILTER:
            entries.add(start + extra)
    return catches, entries


def _read_tables(elf: Any) -> _Tables:
    result = _Tables({}, {})
    table = elf.get_section_by_name(".symtab")
    if table is None:
        return result
    # A library holds several assemblies; each one's labels end in its name.
    assemblies: dict[str, dict[str, set[int]]] = {}
    for symbol in table.iter_symbols():
        name, _, assembly = symbol.name.partition(".")
        slots = _SLOT_TABLE.match(name)
        if slots or (assembly and name in _NAMES):
            found = assemblies.setdefault(slots[1] if slots else assembly, {})
            found.setdefault("slots" if slots else name, set()).add(int(symbol["st_value"]))
    for name, found in assemblies.items():
        if set(found) != {*_NAMES, "slots"} or any(len(values) != 1 for values in found.values()):
            continue
        assembly = _Assembly(elf, {label: next(iter(values)) for label, values in found.items()})
        if not assembly.tail("mono_aot_version").startswith(_AOT_VERSION):
            continue
        try:
            result.switches.update(assembly.switches())
            result.handlers.update(assembly.handlers())
        except (IndexError, struct.error) as failure:
            raise InputError(f"SR_MONO_AOT_TABLE: the tables of {name} are truncated") from failure
    return result


def _tables(elf: Any) -> _Tables:
    tables = getattr(elf, "_armport_mono_tables_v1", None)
    if tables is None:
        tables = _read_tables(elf)
        setattr(elf, "_armport_mono_tables_v1", tables)
    return tables


def switch_tables(elf: Any) -> dict[int, tuple[int, ...]]:
    """Map each switch slot's address to its case offsets from the method start."""

    return _tables(elf).switches


def exception_handlers(elf: Any) -> dict[int, Handlers]:
    """Map each method that handles exceptions to its handler addresses."""

    return _tables(elf).handlers


def mono_switch(
    *, address: int, body: bytes, start: int, tables: dict[int, tuple[int, ...]],
) -> dict[str, Any] | None:
    """Prove the dispatch that ends at ``MOV pc, rT`` and return its targets.

    The compiler always emits ``LDR rB,[pc]; B; .word; LDR rB,[pc,rB];
    ADD rA,rB,rX; LDR rT,[rA]; MOV pc,rT``.
    """

    offset = address - start
    if offset < 24 or not tables:
        return None
    literal, skip, constant, slot, add, load, jump = struct.unpack_from("<7I", body, offset - 24)
    base = literal >> 12 & 15
    if (
        jump & 0xFFFFFFF0 != 0xE1A0F000
        or load & 0xFFF0FFFF != 0xE5900000 | (jump & 15) << 12
        or add & 0xFFFF0FF0 != 0xE0800000 | base << 16
        or add >> 12 & 15 != load >> 16 & 15
        or slot != 0xE79F0000 | base << 12 | base
        or skip != 0xEA000000
        or literal != 0xE59F0000 | base << 12
    ):
        return None
    slot_address = (address - 12 + 8 + constant) & 0xFFFFFFFF
    cases = tables.get(slot_address)
    if not cases or any(case % 4 or case >= len(body) for case in cases):
        return None
    return {
        "kind": "mono_aot_switch",
        "instruction_offset": offset,
        "dispatch_offset": offset - 12,
        "index_register": f"r{add & 15}",
        "slot_address": slot_address,
        "entry_count": len(cases),
        "entry_width": 4,
        "targets": [start + case for case in cases],
        "target_offsets": list(cases),
        "bounds_proof": "dispatch_checks_target_membership",
        "target_proof": "complete_mono_aot_switch_record",
    }

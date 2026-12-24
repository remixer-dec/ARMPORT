"""System functions that C# assemblies declare with DllImport (ECMA-335 ImplMap).

Mono opens the named library and asks dlsym for each function when a method
first needs it, so no native library contains the names. Many of them belong to
other systems (advapi32.dll, iOS frameworks) and fail with an exception.
"""

from __future__ import annotations

import re
import struct
import zipfile
from collections.abc import Collection
from pathlib import Path
from typing import Final

from .errors import InputError

# "c", "libc", "libc.so.6", "libm", "libdl": Mono maps all of these to Android's system libraries.
SYSTEM_MODULE: Final = re.compile(r"(lib)?(c|m|dl|log|z)(\.so[.\d]*|\.dll)?", re.IGNORECASE)


def platform_imports(assembly: bytes) -> set[tuple[str, str]]:
    """Return {(library, function)} for every P/Invoke method of one assembly."""
    try:
        return _implementation_map(assembly)
    except (struct.error, ValueError, KeyError, IndexError, StopIteration, UnicodeDecodeError) as exc:
        raise InputError("CIL_IMPORTS: invalid assembly metadata") from exc


def _implementation_map(data: bytes) -> set[tuple[str, str]]:
    def word(at: int) -> int:
        return int(struct.unpack_from("<I", data, at)[0])

    def half(at: int) -> int:
        return int(struct.unpack_from("<H", data, at)[0])

    header = word(60)
    optional, sections = half(header + 20), half(header + 6)
    spans = [struct.unpack_from("<IIII", data, header + 24 + optional + 40 * i + 8) for i in range(sections)]

    def offset(address: int) -> int:
        return next(address - start + raw for size, start, stored, raw in spans
                    if start <= address < start + max(size, stored))

    directories = header + 24 + (112 if half(header + 24) == 0x20B else 96)
    metadata = offset(word(offset(word(directories + 14 * 8)) + 8))
    cursor = metadata + 16 + word(metadata + 12)
    count, cursor, streams = half(cursor + 2), cursor + 4, {}
    for _ in range(count):
        end = data.index(b"\0", cursor + 8)
        streams[data[cursor + 8:end].decode()] = metadata + word(cursor)
        cursor = end + 4 - (end - cursor) % 4
    tables, strings = streams["#~"], streams["#Strings"]
    wide, valid = data[tables + 6], struct.unpack_from("<Q", data, tables + 8)[0]
    cursor, rows = tables + 24, [0] * 64
    for table in range(64):
        if valid >> table & 1:
            rows[table], cursor = word(cursor), cursor + 4
    s, g, b = (4 if wide & flag else 2 for flag in (1, 2, 4))

    def index(table: int) -> int:
        return 4 if rows[table] > 0xFFFF else 2

    def coded(bits: int, *choices: int) -> int:
        return 4 if max(rows[table] for table in choices) >= 1 << 16 - bits else 2

    type_ref, has_constant, attribute_owner = coded(2, 2, 1, 27), coded(2, 4, 8, 23), coded(
        5, 6, 4, 1, 2, 8, 9, 10, 0, 14, 23, 20, 17, 26, 27, 32, 35, 38, 39, 40, 42, 44, 43)
    member = coded(1, 4, 6)
    sizes = [2 + s + 3 * g, coded(2, 0, 26, 35, 1) + 2 * s, 4 + 2 * s + type_ref + index(4) + index(6),
             index(4), 2 + s + b, index(6), 8 + s + b + index(8), index(8), 4 + s, index(2) + type_ref,
             coded(3, 2, 1, 26, 6, 27) + s + b, 2 + has_constant + b, attribute_owner + coded(3, 6, 10) + b,
             coded(1, 4, 8) + b, 2 + coded(2, 2, 6, 32) + b, 6 + index(2), 4 + index(4), b,
             index(2) + index(20), index(20), 2 + s + type_ref, index(2) + index(23), index(23), 2 + s + b,
             2 + index(6) + coded(1, 20, 23), index(2) + 2 * coded(1, 6, 10), s, b]
    at = [cursor + sum(sizes[i] * rows[i] for i in range(table)) for table in range(29)]

    def value(place: int, size: int) -> int:
        return word(place) if size == 4 else half(place)

    def text(place: int) -> str:
        start = strings + value(place, s)
        return data[start:data.index(b"\0", start)].decode()

    row = 2 + member + s + index(26)
    return {(text(at[26] + s * (value(at[28] + row * i + 2 + member + s, index(26)) - 1)),
             text(at[28] + row * i + 2 + member)) for i in range(rows[28])}


def game_imports(apk: Path) -> set[tuple[str, str]]:
    """Return {(library, function)} for every P/Invoke method of a Unity game."""
    if not zipfile.is_zipfile(apk):
        return set()
    with zipfile.ZipFile(apk) as archive:
        assemblies = [archive.read(name) for name in archive.namelist()
                      if name.startswith("assets/bin/Data/Managed/") and name.endswith(".dll")]
    return {declared for assembly in assemblies for declared in platform_imports(assembly)}


def system_functions(imports: Collection[tuple[str, str]]) -> set[str]:
    """Return the functions that are declared in one of Android's own libraries."""
    return {function for library, function in imports if SYSTEM_MODULE.fullmatch(library)}


def dlopen_name(library: str) -> str:
    """The part of a library's name that Mono keeps in every spelling it tries."""
    return library.rsplit("/", 1)[-1].removeprefix("lib").split(".so", 1)[0]

"""System functions that C# assemblies declare with DllImport (ECMA-335 ImplMap).

Mono opens the named library and asks dlsym for each function when a method
first needs it, so no native library contains the names. Many of them belong to
other systems (advapi32.dll, iOS frameworks) and fail with an exception.
"""

from __future__ import annotations

import re
import zipfile
from collections.abc import Collection
from pathlib import Path
from typing import Final

from .dotnet_metadata import INVALID, Metadata
from .errors import InputError

# "c", "libc", "libc.so.6", "libm", "libdl": Mono maps all of these to Android's system libraries.
SYSTEM_MODULE: Final = re.compile(r"(lib)?(c|m|dl|log|z)(\.so[.\d]*|\.dll)?", re.IGNORECASE)


def platform_imports(assembly: bytes) -> set[tuple[str, str]]:
    """Return {(library, function)} for every P/Invoke method of one assembly."""
    try:
        tables = Metadata(assembly)
        text, value, index = tables.text, tables.value, tables.index
        places = [tables.row(28, i) + 2 + tables.member for i in range(tables.rows[28])]
        return {(text(tables.row(26, value(at + tables.string, index(26)) - 1)), text(at)) for at in places}
    except INVALID as exc:
        raise InputError("CIL_IMPORTS: invalid assembly metadata") from exc


def type_fields(assembly: bytes, namespace: str, name: str) -> list[str]:
    """Return the field names of one type in their order; empty if it is not there."""
    try:
        tables = Metadata(assembly)
        for i in range(tables.rows[2]):
            at = tables.row(2, i) + 4
            if (tables.text(at), tables.text(at + tables.string)) != (name, namespace):
                continue
            first = at + 2 * tables.string + tables.type_reference
            size = tables.index(4)
            end = tables.value(first + tables.sizes[2], size) if i + 1 < tables.rows[2] else tables.rows[4] + 1
            return [tables.text(tables.row(4, field - 1) + 2) for field in range(tables.value(first, size), end)]
        return []
    except INVALID as exc:
        raise InputError("CIL_IMPORTS: invalid assembly metadata") from exc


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

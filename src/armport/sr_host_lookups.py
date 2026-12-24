"""Bridges for Android functions a game finds by name instead of importing.

Engines that also support older Android versions open system libraries with
dlopen and ask dlsym for each function, and OpenGL extensions come from
eglGetProcAddress. No relocation names those functions,
so the import ledger cannot know them. The names are in the library's data;
every one with an import contract gets the bridge an import would get, and
the runtime's dlsym returns it. Prelinked images and translated code do not
depend on these bridges.
"""

from __future__ import annotations

import io
import re
from collections.abc import Collection, Mapping
from pathlib import Path
from typing import Any, Final

from elftools.elf.elffile import ELFFile

from .sr_boundary import _boundary_class, _import_entry
from .sr_exports import _original_libraries
from .sr_import_contracts import PROTOTYPES
from .sr_marshal import _is_d4_entry, _marshal_calls_c
from .sr_thunkgen import _direct_c, marshal_overlay_assembly

LOOKUP_SOURCES: Final = ("sr_host_lookups.S", "sr_host_lookups.c", "sr_host_lookup_calls.c",
                         "sr_host_lookup_direct.c")
LOOKUPS: Final = ("dlsym", "eglGetProcAddress")
SYSTEM_HEADERS: Final = ("android/", "EGL/", "GLES2/")


def looked_up_symbols(raw: bytes) -> set[str]:
    """Contract functions of system libraries that this library may look up by name."""
    elf = ELFFile(io.BytesIO(raw))
    dynamic = elf.get_section_by_name(".dynsym")
    if dynamic is None:
        return set()
    symbols = list(dynamic.iter_symbols())
    if not any(symbol.name in LOOKUPS and symbol["st_shndx"] == "SHN_UNDEF" for symbol in symbols):
        return set()
    found: set[str] = set()
    for section in elf.iter_sections():
        if section["sh_type"] == "SHT_PROGBITS" and section["sh_flags"] & 2:
            found.update(item.decode() for item in re.findall(rb"(?<![^\0])[A-Za-z_][A-Za-z0-9_]+(?=\0)",
                                                              section.data()))
    own = {symbol.name for symbol in symbols}
    return {name for name in found - own if name in PROTOTYPES and PROTOTYPES[name].header.startswith(SYSTEM_HEADERS)}


def game_lookups(apk: Path, images: Collection[str]) -> set[str]:
    return {name for _, image, raw in _original_libraries(apk) if image in images
            for name in looked_up_symbols(raw)}


def render_lookup_sources(names: Collection[str], owner: str, imported: Collection[str],
                          **options: bool) -> dict[str, str]:
    """Return the runtime owner's sources; ``imported`` names already have a bridge there."""
    if not names:
        return {}
    entries = [_import_entry(name, [owner], _boundary_class(name, PROTOTYPES[name]), PROTOTYPES[name])
               for name in sorted(set(names) - set(imported))]
    marshal = [entry for entry in entries if _is_d4_entry(entry, pointer_slots=True, host_results=True)]
    marshalled = {str(entry["symbol"]) for entry in marshal}
    direct = [entry for entry in entries
              if entry["boundary_class"] == "HLE_DIRECT" and entry["symbol"] not in marshalled]
    table = ["/* Generated: bridges that dlsym returns. */", '#include "sr_runtime.h"', '#include "sr_hle.h"', ""]
    table += [f'extern void sr_thunk_{name}(void) __attribute__((visibility("hidden")));' for name in sorted(names)]
    table += ["", "const struct sr_hle_host_lookup sr_hle_host_lookups[] = {"]
    table += [f'  {{"{name}", sr_thunk_{name}}},' for name in sorted(names)]
    table += ["  {0, 0},", "};", ""]
    calls = _marshal_calls_c(owner, marshal, **options).replace("sr_marshal_importer_name", "sr_lookup_importer_name")
    plain = "/* Generated: no bridge without conversions. */\n"
    if direct:
        plain = _direct_c(owner, direct).replace("sr_thunk_importer_name", "sr_lookup_direct_name")
    return dict(zip(LOOKUP_SOURCES, (marshal_overlay_assembly(entries, sorted(marshalled)),
                                     "\n".join(table), calls, plain), strict=True))


def imported_by(plan: Mapping[str, Any], owner: str) -> set[str]:
    return {str(item["symbol"]) for item in plan["trampolines"] if item["image"] == owner}

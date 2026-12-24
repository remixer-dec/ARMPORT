"""Bridges for Android functions a game finds by name instead of importing.

Engines that also support older Android versions open system libraries with
dlopen and ask dlsym for each function, and OpenGL extensions come from
eglGetProcAddress. No relocation names those functions,
so the import ledger cannot know them. The names are in the library's data;
every one with an import contract gets the bridge an import would get, and
the runtime's dlsym returns it. Prelinked images and translated code do not
depend on these bridges.

C# declares its system functions by name too, also ones Android does not have.
Those get a function that raises the exception Mono would raise.
"""

from __future__ import annotations

import io
import json
import re
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from elftools.elf.elffile import ELFFile

from .cil_imports import dlopen_name
from .sr_boundary import _boundary_class, _import_entry
from .sr_exports import _original_libraries
from .sr_import_contracts import PROTOTYPES
from .sr_marshal import _is_d4_entry, _marshal_calls_c
from .sr_thunkgen import _direct_c, marshal_overlay_assembly
from .unity_engine import TextFunction, TouchDrag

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


MANAGED_ERRORS: Final = ("mono_get_corlib", "mono_exception_from_name_msg", "mono_raise_exception")
# Enters sr_rt_hle_missing_import like an import, then continues at Mono's raise
# function as if C# had called that one; Mono unwinds from there.
_MISSING_IMPORT: Final = """
    .text
    .macro SR_MISSING_IMPORT name, library
    .global \\name
    .hidden \\name
    .type \\name, %function
\\name:
    sub sp, sp, #160
    stp x29, x30, [sp, #64]
    stp x15, x10, [sp, #80]
    stp q4, q5, [sp, #96]
    stp q6, q7, [sp, #128]
    mov x29, sp
    stp xzr, xzr, [sp]
    str w27, [sp, #16]
    stp wzr, wzr, [sp, #20]
    str wzr, [sp, #28]
    stp x15, x28, [sp, #32]
    str w27, [x15, #SR_CTX_GUEST_SP]
    mov x0, sp
    mov w1, #\\library
    bl sr_rt_hle_missing_import
    ldp w0, w16, [sp, #20]
    ldr w17, [sp, #28]
    ldp q4, q5, [sp, #96]
    ldp q6, q7, [sp, #128]
    ldp x15, x10, [sp, #80]
    ldp x29, x30, [sp, #64]
    add sp, sp, #160
    cbz w17, 1f
    brk #SR_TRAP_IMPORT_UNIMPLEMENTED
1:  b sr_rt_dispatch_jump
    .size \\name, .-\\name
    .endm

    SR_MISSING_IMPORT sr_missing_library, 1
    SR_MISSING_IMPORT sr_missing_function, 0
"""


@dataclass(frozen=True)
class ManagedImports:
    """What C# declares, and the addresses of MANAGED_ERRORS in the game's Mono."""
    declared: frozenset[tuple[str, str]]
    errors: tuple[int, ...]


# An ordinary import whose helper is sr_unity_drag.c.
_TOUCH_BRIDGE: Final = "    .text\n    SR_DIRECT_THUNK sr_touch_bridge, sr_rt_hle_unity_touch\n"


def render_touch_drag(drag: TouchDrag, base: int, speed: float) -> str:
    """The table that sr_unity_drag.c works from; ``base`` is libunity.so's address."""
    addresses = drag.slot, drag.get_touch, drag.delta_time, drag.fixed_delta_time, drag.time
    return "\n".join((
        'extern void sr_touch_bridge(void) __attribute__((visibility("hidden")));',
        "const struct sr_hle_touch_drag sr_hle_touch_drag = {" + ", ".join(f"0x{base + value:08x}U" for value in addresses)
        + f", {drag.position}U, {drag.delta}U, {int(drag.result_first)}U, {float(speed)}F, sr_touch_bridge}};", ""))


# Those of Mono that sr_unity_text.c makes strings with.
STRING_MAKERS: Final = ("mono_domain_get", "mono_string_new_size", "mono_gchandle_new", "mono_gchandle_free")


def render_game_text(functions: Sequence[TextFunction], base: int, makers: Sequence[int]) -> tuple[str, str]:
    """The table that sr_unity_text.c works from and its bridges; ``base`` is libunity.so's address."""
    lines, assembly = [], ["    .text"]
    for number, item in enumerate(functions):
        lines += [f'__attribute__((visibility("hidden"))) void sr_text_helper_{number}(struct sr_hle_frame *frame) '
                  f"{{ sr_rt_hle_unity_text(frame, {number}U); }}  /* {item.name} */",
                  f'extern void sr_text_bridge_{number}(void) __attribute__((visibility("hidden")));']
        assembly.append(f"    SR_DIRECT_THUNK sr_text_bridge_{number}, sr_text_helper_{number}")
    lines += ["static const struct sr_hle_text_function sr_text_functions[] = {",
              *(f"  {{0x{base + item.slot:08x}U, 0x{base + item.function:08x}U, {item.argument}U, {item.words}U, "
                f"SR_HLE_TEXT_{item.kind}, sr_text_bridge_{number}}}," for number, item in enumerate(functions)), "};",
              f"const struct sr_hle_game_text sr_hle_game_text = {{sr_text_functions, {len(functions)}U, "
              + ", ".join(f"0x{address:08x}U" for address in makers) + "};", ""]
    return "\n".join(lines), "\n".join([*assembly, ""])


def _managed_c(managed: ManagedImports) -> list[str]:
    def names(label: str, values: set[str]) -> str:
        return f"static const char *const {label}[] = {{{', '.join(json.dumps(v) for v in sorted(values))}, 0}};"
    return [names("sr_libraries", {dlopen_name(library) for library, _ in managed.declared}),
            names("sr_functions", {function for _, function in managed.declared}),
            'extern void sr_missing_library(void) __attribute__((visibility("hidden")));',
            'extern void sr_missing_function(void) __attribute__((visibility("hidden")));',
            "const struct sr_hle_managed_code sr_hle_managed_code = {sr_libraries, sr_functions, "
            + ", ".join(f"0x{address:08x}U" for address in managed.errors)
            + ", sr_missing_library, sr_missing_function};", ""]


def render_lookup_sources(names: Collection[str], owner: str, imported: Collection[str],
                          managed: ManagedImports | None = None, drag: str | None = None,
                          text: tuple[str, str] | None = None, **options: bool) -> dict[str, str]:
    """Return the runtime owner's sources; ``imported`` names already have a bridge there."""
    if not names and managed is None and drag is None and text is None:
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
    if managed is not None:
        table += _managed_c(managed)
    if drag is not None:
        table.append(drag)
    if text is not None:
        table.append(text[0])
    calls = _marshal_calls_c(owner, marshal, **options).replace("sr_marshal_importer_name", "sr_lookup_importer_name")
    plain = "/* Generated: no bridge without conversions. */\n"
    if direct:
        plain = _direct_c(owner, direct).replace("sr_thunk_importer_name", "sr_lookup_direct_name")
    assembly = marshal_overlay_assembly(entries, sorted(marshalled)) \
        + (_MISSING_IMPORT if managed is not None else "") + (_TOUCH_BRIDGE if drag is not None else "") \
        + (text[1] if text is not None else "")
    return dict(zip(LOOKUP_SOURCES, (assembly,
                                     "\n".join(table), calls, plain), strict=True))


def imported_by(plan: Mapping[str, Any], owner: str) -> set[str]:
    return {str(item["symbol"]) for item in plan["trampolines"] if item["image"] == owner}

"""SR-D2 per-importer thunk, reverse-entry, trampoline, and data generation.

The D1 ledger deliberately describes symbols.  D2 refines callable imports to
``(importing image, symbol)`` because the same symbol imported by two DSOs must
have two thunks and two trampoline addresses for per-caller GOT interposition.
The complete generated kit has one identity at its plan boundary; individual
thunks do not acquire content identities.
"""

from __future__ import annotations

import copy
import re
import shutil
import subprocess
from collections import deque
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from elftools.elf.elffile import ELFFile

from .errors import InputError, ToolchainError
from .io import read_json, stable_digest, write_json
from .sr_boundary import load_boundary_ledger
from .sr_import_contracts import HLE_NATIVE_IDS as _HLE_NATIVE_IDS, PROTOTYPES
from .sr_libc_abi import WIDE_PREDICATES
from .sr_data_abi import (DATA_SIZES, LEGACY_DATA_SIZES, NEW_DATA_SIZES, POINTER_DATA_SIZES,
                          GUEST_PAGE_SIZE, bionic_toupper_table)
from .sr_gl_abi import GL_SCALAR_CLASSES, GL_UNIFORM_ARRAYS, GL_PIXEL_READBACKS, UniformArray
from .sr_gl_pixels import pixel_transfer_helpers
from .sr_native_frame import initial_native_frame, native_call_frame, safe_native_return, step_native_frame
from .sr_libm_intrinsics import math_binding_source, math_signature, math_thunk
from .sr_thunk_validation import FAST_CHECKS, STRING_SCAN, checked_source


SR_THUNK_PLAN_SCHEMA: Final = "armport_sr_thunk_plan_v1"
SR_THUNK_PLAN_VERSION: Final = 1
_CALLABLE_EXCLUSIONS = frozenset({"G2G", "DATA", "WEAK_ABSENT"})
_DATA_SIZES = DATA_SIZES
_SLOT_BASE = 0x0080_0000
_SLOT_SIZE = 8
_DATA_ALIGNMENT = 16
_C_IDENTIFIER = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_BYTE_SPAN_RULE = re.compile(r"bytes_arg(\d+)(?:_optional)?")
# Older ledgers describe these as prototype objects. Retain their serialized
# identities while giving the generated call the same extent contract.
_LEGACY_BYTE_SPANS = {
    "memcpy": {0: 2, 1: 2}, "memmove": {0: 2, 1: 2},
    "memcmp": {0: 2, 1: 2}, "memset": {0: 2},
    "memchr": {0: 2}, "memrchr": {0: 2},
    "read": {1: 2}, "write": {1: 2},
    "recv": {1: 2}, "send": {1: 2},
    "memmem": {0: 1, 2: 3}, "gethostbyaddr": {0: 1},
    "setsockopt": {3: 4},
    "glBufferData": {2: 1}, "glBufferSubData": {3: 2},
    "glCompressedTexImage2D": {7: 6},
    "glCompressedTexSubImage2D": {8: 7},
    "glGetProgramInfoLog": {3: 1}, "glGetShaderInfoLog": {3: 1},
    "readlink": {1: 2}, "glGetShaderSource": {3: 1},
    "glGetActiveAttrib": {6: 2}, "glGetActiveUniform": {6: 2},
}
_GL_NAME_ARRAYS = frozenset(
    f"gl{operation}{objects}" for operation in ("Gen", "Delete")
    for objects in ("Buffers", "Framebuffers", "Renderbuffers", "Textures",
                    "FramebuffersOES", "RenderbuffersOES")
)
_FIXED_BYTE_SPANS = {
    ("pipe", 0): 8, ("frexp", 1): 4, ("inet_aton", 1): 4,
    ("glGetProgramiv", 2): 4, ("glGetShaderiv", 2): 4,
    ("glGetProgramInfoLog", 2): 4, ("glGetShaderInfoLog", 2): 4,
    ("glGetShaderSource", 2): 4, ("modff", 1): 4, ("glLoadMatrixf", 0): 64,
    ("glGetFramebufferAttachmentParameterivOES", 3): 4,
    **{(f"glGetActive{name}", index): 4 for name in ("Attrib", "Uniform") for index in (3, 4, 5)},
}
# One-word guest scalars whose AArch64 host type is 64 bits wide.  Signed
# values are sign-extended from the guest word; unsigned ones zero-extended.
_LP64_SIGNED_TYPES: Final = frozenset({
    "long", "ssize_t", "off_t", "time_t", "clock_t", "intptr_t", "ptrdiff_t",
    "GLsizeiptr", "GLintptr", "khronos_ssize_t", "khronos_intptr_t",
})
# API parameters whose meaning the C type cannot express.  A guest array of
# pointers is rebuilt as a host array (value: index of the count parameter);
# a GL "pointer" that is a byte offset while the named buffer binding is
# non-zero is passed through unconverted in that case.
_POINTER_ARRAYS: Final = {("glShaderSource", 2): 1}
_GL_BUFFER_OFFSETS: Final = {
    ("glVertexAttribPointer", 5): 0x8894,  # GL_ARRAY_BUFFER_BINDING
    ("glDrawElements", 3): 0x8895,         # GL_ELEMENT_ARRAY_BUFFER_BINDING
    ("glColorPointer", 3): 0x8894, ("glNormalPointer", 2): 0x8894,
    ("glTexCoordPointer", 3): 0x8894, ("glVertexPointer", 3): 0x8894,
}
_LP64_UNSIGNED_TYPES: Final = frozenset({"size_t", "uintptr_t", "khronos_usize_t",
                                         "khronos_uintptr_t"})


@dataclass(frozen=True, slots=True)
class ThunkDataInputs:
    ctype: bytes | None = None
    tolower: bytes | None = None

    @property
    def complete(self) -> bool:
        return self.ctype is not None and self.tolower is not None

    def validate(self, *, stub_mode: bool, required_symbols: set[str] | None = None) -> None:
        if stub_mode and (self.ctype is not None or self.tolower is not None):
            raise InputError("SR_D2_DATA: stub mode does not accept device libc tables")
        required = set(LEGACY_DATA_SIZES) if required_symbols is None else required_symbols
        if not stub_mode:
            if {"_ctype_", "_tolower_tab_"} <= required and not self.complete:
                raise InputError("SR_D2_DATA: full mode requires both ARM32 device libc tables")
            for name, value in (("_ctype_", self.ctype), ("_tolower_tab_", self.tolower)):
                if name in required and value is None:
                    raise InputError("SR_D2_DATA: full mode requires ARM32 device table " + name)
        for name, value in (("_ctype_", self.ctype), ("_tolower_tab_", self.tolower)):
            if value is not None and len(value) != _DATA_SIZES[name]:
                raise InputError(f"SR_D2_DATA: {name} must contain {_DATA_SIZES[name]} bytes")


def _safe_name(value: str) -> str:
    result = re.sub(r"[^A-Za-z0-9_]", "_", value)
    if not result or result[0].isdigit():
        result = f"_{result}"
    return result


def _callable_entries(ledger: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    return [
        item for item in ledger["entries"]
        if item["kind"] == "import" and item["boundary_class"] not in _CALLABLE_EXCLUSIONS
    ]


def build_thunk_plan(ledger: Mapping[str, Any], *, stub_mode: bool,
                     data_mode: str, owners: Mapping[str, str] | None = None) -> dict[str, Any]:
    """Refine D1 entries into deterministic per-importer link records.

    ``owners`` maps product images to the library that links them. An owned
    image's imports then bind through its owner's slot: one importer per
    output DSO, so each thunk is defined once per library.
    """

    # Reuse D1's complete fail-closed validator without changing that artifact.
    from .sr_boundary import validate_boundary_ledger

    validate_boundary_ledger(ledger)
    if data_mode not in {"device_libc", "stub_zero"}:
        raise InputError("SR_D2_DATA: invalid data mode")
    if stub_mode != (data_mode == "stub_zero"):
        raise InputError("SR_D2_DATA: mode and data provenance differ")
    sources = sorted(str(item["name"]) for item in ledger["sources"])
    importer = _importer_map(sources, owners)
    sources = sorted(set(importer.values()))
    records: list[dict[str, Any]] = []
    address = _SLOT_BASE
    by_key = {(item["kind"], item["symbol"]): item for item in ledger["entries"]}
    for entry in sorted(_callable_entries(ledger), key=lambda item: item["symbol"]):
        symbol = str(entry["symbol"])
        if not _C_IDENTIFIER.match(symbol):
            raise InputError(f"SR_D2_SYMBOL: unsupported assembler symbol spelling: {symbol}")
        for image in sorted({importer[str(image)] for image in entry["images"]}):
            records.append({
                "image": image,
                "symbol": symbol,
                "boundary_class": entry["boundary_class"],
                "guest_address": address,
                "size": _SLOT_SIZE,
                "thunk_symbol": f"sr_thunk_{symbol}",
                "implementation": (
                    "stub_trap" if stub_mode else
                    "direct_plt" if entry["boundary_class"] == "HLE_DIRECT" else
                    "native_runtime" if entry["boundary_class"] == "HLE_NATIVE" else
                    "deferred_trap"
                ),
            })
            address += _SLOT_SIZE
    reverse = [
        {"kind": item["kind"], "symbol": item["symbol"],
         "boundary_class": item["boundary_class"]}
        for item in ledger["entries"] if item["kind"] in {"export", "callback"}
    ]
    backing_address = (address + _DATA_ALIGNMENT - 1) & ~(_DATA_ALIGNMENT - 1)
    data = []
    data_symbols = {e['symbol'] for e in ledger['entries']
                    if e['kind'] == 'import' and e['boundary_class'] == 'DATA'}
    if not data_symbols <= DATA_SIZES.keys():
        raise InputError('SR_D2_DATA: unknown data object')
    bindings = {item['symbol']: item for item in ledger['bindings']}
    for symbol in sorted(data_symbols):
        entry = by_key[("import", symbol)]
        binding = bindings[symbol]
        record = {"symbol": symbol, "guest_address": binding["guest_address"],
                  "size": _DATA_SIZES[symbol], "mode": data_mode,
                  "representation": (
                      "guest_pointer_object" if symbol in POINTER_DATA_SIZES
                      else "random_guard" if symbol == "__stack_chk_guard"
                      else "guest_u32" if symbol == "__page_size" else "zero_object"
                  )}
        if record["representation"] == "guest_pointer_object":
            record["pointer_size"] = 4
            record["backing_guest_address"] = backing_address
            record["backing_size"] = POINTER_DATA_SIZES[symbol]
            backing_address += POINTER_DATA_SIZES[symbol]
        if symbol in NEW_DATA_SIZES:
            record['provenance'] = 'stub_zero' if stub_mode else 'bionic_definition'
            if symbol == '__page_size':
                record['value'] = 0 if stub_mode else GUEST_PAGE_SIZE
        data.append(record)
    body: dict[str, Any] = {
        "schema": SR_THUNK_PLAN_SCHEMA,
        "schema_version": SR_THUNK_PLAN_VERSION,
        "boundary_ledger_id": ledger["boundary_ledger_id"],
        "stub_mode": stub_mode,
        "slot_base": _SLOT_BASE,
        "slot_end": address,
        "slot_size": _SLOT_SIZE,
        "data_backing_end": backing_address,
        "libraries": sources,
        **({} if owners is None else {"image_owners": dict(sorted(importer.items()))}),
        "trampolines": records,
        "reverse_entries": reverse,
        "data_objects": data,
        "summary": {
            "libraries": len(sources),
            "per_importer_trampolines": len(records),
            "shared_symbol_splits": sum(len(item["images"]) > 1
                                         for item in _callable_entries(ledger)),
            "direct_plt_thunks": sum(item["implementation"] == "direct_plt"
                                     for item in records),
            "stub_or_deferred_thunks": sum(item["implementation"] in
                                            {"stub_trap", "deferred_trap"}
                                            for item in records),
            "native_runtime_thunks": sum(item["implementation"] == "native_runtime"
                                         for item in records),
            "reverse_templates": len(reverse),
            "data_objects": len(data),
        },
    }
    body["thunk_plan_id"] = stable_digest(body)
    validate_thunk_plan(body, ledger=ledger, owners=owners)
    return body


def _importer_map(sources: Sequence[str], owners: Mapping[str, str] | None) -> dict[str, str]:
    if owners is None:
        return {name: name for name in sources}
    missing = sorted(set(sources) - set(owners))
    if missing:
        raise InputError(f"SR_D2_OWNERS: ledger image has no product owner: {missing[0]}")
    return {name: str(owners[name]) for name in sources}


def validate_thunk_plan(plan: Mapping[str, Any], *,
                        ledger: Mapping[str, Any] | None = None,
                        owners: Mapping[str, str] | None = None) -> None:
    if plan.get("schema") != SR_THUNK_PLAN_SCHEMA or plan.get("schema_version") != 1:
        raise InputError("SR_D2_PLAN: invalid schema")
    records = plan.get("trampolines")
    if not isinstance(records, list):
        raise InputError("SR_D2_PLAN: trampoline records are missing")
    keys: set[tuple[str, str]] = set()
    addresses: set[int] = set()
    for item in records:
        key = (str(item.get("image")), str(item.get("symbol")))
        address = item.get("guest_address")
        if key in keys or not isinstance(address, int) or address in addresses:
            raise InputError("SR_D2_PLAN: duplicate importer slot")
        if address % _SLOT_SIZE or item.get("size") != _SLOT_SIZE:
            raise InputError("SR_D2_PLAN: malformed trampoline slot")
        keys.add(key)
        addresses.add(address)
    if [item["guest_address"] for item in records] != sorted(addresses):
        raise InputError("SR_D2_PLAN: trampoline slots are not deterministic")
    data_objects = plan.get("data_objects")
    if not isinstance(data_objects, list):
        raise InputError("SR_D2_PLAN: DATA records are incomplete")
    data_by_symbol = {str(item.get("symbol")): item for item in data_objects}
    if len(data_by_symbol) != len(data_objects) or not set(data_by_symbol) <= DATA_SIZES.keys():
        raise InputError("SR_D2_PLAN: DATA coverage differs")
    expected_backing = (
        int(plan.get("slot_end", 0)) + _DATA_ALIGNMENT - 1
    ) & ~(_DATA_ALIGNMENT - 1)
    for symbol in sorted(data_by_symbol):
        item = data_by_symbol[symbol]
        expected_representation = (
            "guest_pointer_object" if symbol in POINTER_DATA_SIZES
            else "random_guard" if symbol == "__stack_chk_guard"
            else "guest_u32" if symbol == "__page_size" else "zero_object"
        )
        if (item.get("size") != _DATA_SIZES[symbol] or
                item.get("representation") != expected_representation or
                item.get("mode") not in {"device_libc", "stub_zero"}):
            raise InputError("SR_D2_PLAN: DATA size differs")
        if symbol in POINTER_DATA_SIZES:
            if (item.get("representation") != "guest_pointer_object" or
                    item.get("pointer_size") != 4 or
                    item.get("backing_size") != POINTER_DATA_SIZES[symbol] or
                    item.get("backing_guest_address") != expected_backing):
                raise InputError("SR_D2_PLAN: pointer DATA layout differs")
            expected_backing += POINTER_DATA_SIZES[symbol]
        if symbol in NEW_DATA_SIZES:
            expected_mode = 'stub_zero' if plan.get('stub_mode') else 'device_libc'
            if (item['mode'] != expected_mode or item.get('provenance') !=
                    ('stub_zero' if plan.get('stub_mode') else 'bionic_definition')
                    or (symbol == '__page_size' and item.get('value') !=
                        (0 if plan.get('stub_mode') else GUEST_PAGE_SIZE))):
                raise InputError('SR_D2_DATA: source-defined value/provenance differs')
    if plan.get("data_backing_end") != expected_backing:
        raise InputError("SR_D2_PLAN: DATA backing range differs")
    spans = [(a, a + _SLOT_SIZE) for a in addresses]
    for symbol, item in data_by_symbol.items():
        address = item.get('guest_address')
        if type(address) is not int or address % _DATA_ALIGNMENT:
            raise InputError('SR_D2_DATA: unaligned object address')
        spans.append((address, address + item['size']))
        if symbol in POINTER_DATA_SIZES:
            spans.append((item['backing_guest_address'], item['backing_guest_address'] + item['backing_size']))
    spans.sort()
    if any(low < 0x10000 or high > 0x1000000 or low >= high for low, high in spans):
        raise InputError('SR_D2_DATA: object outside boundary window')
    if any(left[1] > right[0] for left, right in zip(spans, spans[1:])):
        raise InputError('SR_D2_DATA: object ranges overlap')
    identity = plan.get("thunk_plan_id")
    body = {key: copy.deepcopy(value) for key, value in plan.items()
            if key != "thunk_plan_id"}
    if identity != stable_digest(body):
        raise InputError("SR_D2_PLAN: artifact identity differs")
    if ledger is not None:
        if owners is None:
            owners = plan.get("image_owners")
        elif plan.get("image_owners") != dict(sorted(_importer_map(
                [str(item["name"]) for item in ledger["sources"]], owners).items())):
            raise InputError("SR_D2_PLAN: image owners differ")
        importer = _importer_map([str(item["name"]) for item in ledger["sources"]], owners)
        expected = {
            (importer[str(image)], str(item["symbol"]))
            for item in _callable_entries(ledger) for image in item["images"]
        }
        if keys != expected or plan.get("boundary_ledger_id") != ledger["boundary_ledger_id"]:
            raise InputError("SR_D2_PLAN: D1 coverage or binding differs")
        bindings = {str(item["symbol"]): item for item in ledger["bindings"]}
        expected_data = {e['symbol'] for e in ledger['entries']
                         if e['kind'] == 'import' and e['boundary_class'] == 'DATA'}
        if set(data_by_symbol) != expected_data or any(
            data_by_symbol[symbol]["guest_address"] != bindings[symbol]["guest_address"]
            for symbol in data_by_symbol
        ):
            raise InputError("SR_D2_PLAN: D1 DATA binding differs")


def _host_type(c_type: str, parameter_class: str, *, result: bool = False) -> str:
    normalized = " ".join(c_type.replace("*", " * ").split())
    if normalized == "GLboolean":
        return "uint8_t"
    if parameter_class.startswith("gptr(") or parameter_class.startswith("handle("):
        return "void *"
    if parameter_class == "f32_softfp":
        return "float"
    if parameter_class == "f64_softfp":
        return "double"
    if parameter_class == "int64_pair":
        return "uint64_t"
    if parameter_class == "void":
        return "void"
    tokens = set(normalized.split())
    if tokens & _LP64_UNSIGNED_TYPES or ("unsigned" in tokens and "long" in tokens):
        return "uint64_t"
    if tokens & _LP64_SIGNED_TYPES:
        return "int64_t"
    return "uint32_t"


def _guest_slot(symbol: str, c_type: str, parameter_class: str) -> str | None:
    """Classify a pointer whose pointee has a different LP32 and LP64 layout."""

    normalized = " ".join(c_type.replace("*", " * ").split())
    stars = normalized.count("*")
    if stars >= 2:
        if not parameter_class.startswith(("gptr(inout,", "gptr(out,")) or stars != 2:
            raise InputError(f"SR_D2_SLOT: {symbol} passes a pointer array directly: {c_type}")
        return "pointer"
    tokens = set(normalized.replace("const", "").split()) - {"*"}
    if stars == 1 and (tokens & _LP64_UNSIGNED_TYPES or {"unsigned", "long"} <= tokens):
        return "unsigned"
    if stars == 1 and tokens & _LP64_SIGNED_TYPES:
        return "signed"
    return None


def _argument_locations(classes: Sequence[str]) -> list[tuple[str, int, int]]:
    """AAPCS32 base/softfp scalar allocation: (core|stack, word, words)."""

    core = 0
    stack = 0
    result = []
    for value in classes:
        words = 2 if value in {"int64_pair", "f64_softfp"} else 1
        if words == 2:
            core = (core + 1) & ~1
        if core + words <= 4:
            result.append(("core", core, words))
            core += words
        else:
            core = 4
            if words == 2:
                stack = (stack + 1) & ~1
            result.append(("stack", stack, words))
            stack += words
    return result


def _gl_preserves_errno(entry: Mapping[str, Any]) -> bool:
    prototype = PROTOTYPES.get(str(entry["symbol"]))
    return bool(prototype and prototype.header in {"GLES2/gl2.h", "GLES/gl.h", "GLES/glext.h"}
                and entry.get("prototype_header") == prototype.header
                and entry.get("errno") == "preserve")


def _register_gl_arguments(entry: Mapping[str, Any]) -> tuple[str, ...] | None:
    """Prove a pointer-free, register-only GLES base-PCS to host-PCS bridge.

    Catalog types and ledger classes must agree. Wider scalars, pointers,
    variadic calls, stack arguments and marshal overlays retain their checked
    frame. The native symbol is still called through the importer's own PLT.
    """
    if entry.get("boundary_class") != "HLE_DIRECT" or not _gl_preserves_errno(entry):
        return None
    prototype = PROTOTYPES[str(entry["symbol"])]
    types = tuple(c_type for c_type, _ in prototype.parameters)
    parameters = entry["parameters"]
    if prototype.variadic or len(types) > 4 or len(types) != len(parameters):
        return None
    for c_type, parameter in zip(types, parameters, strict=True):
        expected = GL_SCALAR_CLASSES.get(c_type)
        if expected is None or parameter["class"] != expected:
            return None
    result = prototype.return_type
    # Floating results need a reverse FP move, which this bridge does not emit.
    expected_result = "void" if result == "void" else (
        "int32" if GL_SCALAR_CLASSES.get(result) == "int32" else None)
    if expected_result is None or entry["return_class"] != expected_result:
        return None
    return types


def _register_gl_thunk(entry: Mapping[str, Any], types: tuple[str, ...]) -> list[str]:
    symbol = str(entry["symbol"])
    lines = [f"    .global sr_thunk_{symbol}", f"    .hidden sr_thunk_{symbol}",
             f"    .type sr_thunk_{symbol}, %function", f"sr_thunk_{symbol}:",
             "    stp x29, x30, [sp, #-96]!", "    mov x29, sp",
             "    stp x15, x10, [sp, #16]", "    stp q4, q5, [sp, #32]",
             "    stp q6, q7, [sp, #64]", "    str w27, [x15, #SR_CTX_GUEST_SP]"]
    # Move all FP inputs first: compacting the integer arguments can overwrite
    # their original guest words. Both destination sequences are monotonic.
    fp = 0
    for word, c_type in enumerate(types):
        if GL_SCALAR_CLASSES[c_type] == "f32_softfp":
            lines.append(f"    fmov s{fp}, w{word}")
            fp += 1
    core = 0
    for word, c_type in enumerate(types):
        if GL_SCALAR_CLASSES[c_type] == "f32_softfp":
            continue
        if c_type == "GLboolean":
            lines.append(f"    uxtb w{core}, w{word}")
        elif core != word:
            lines.append(f"    mov w{core}, w{word}")
        core += 1
    lines.append(f"    bl {symbol}")
    if entry["return_class"] == "void":
        lines.append("    mov w0, wzr")
    elif PROTOTYPES[symbol].return_type == "GLboolean":
        lines.append("    uxtb w0, w0")
    lines += ["    mov w1, wzr", "    ldp q4, q5, [sp, #32]",
              "    ldp q6, q7, [sp, #64]", "    ldp x15, x10, [sp, #16]",
              "    ldp x29, x30, [sp], #96", "    ret",
              f"    .size sr_thunk_{symbol}, .-sr_thunk_{symbol}", ""]
    return lines


def _uniform_array_contract(entry: Mapping[str, Any]) -> UniformArray | None:
    """Require the complete known signature before emitting a counted read."""
    symbol = str(entry["symbol"])
    array = GL_UNIFORM_ARRAYS.get(symbol)
    if array is None:
        return None
    prototype = PROTOTYPES.get(symbol)
    expected_classes = ["int32"] * array.pointer_index + ["gptr(in,prototype_object)"]
    if (prototype is None or prototype.header != "GLES2/gl2.h"
            or prototype.variadic or prototype.return_type != "void"
            or tuple(kind for kind, _ in prototype.parameters) != array.parameter_types
            or entry.get("prototype_header") != prototype.header
            or entry.get("prototype", prototype.declaration(symbol)) != prototype.declaration(symbol)
            or entry.get("boundary_class") != "HLE_DIRECT"
            or entry.get("return_class") != "void" or entry.get("errno") != "preserve"
            or [p.get("class") for p in entry.get("parameters", ())] != expected_classes):
        raise InputError(f"SR_D2_UNIFORM_CONTRACT: inconsistent counted-array signature: {symbol}")
    return array


def _pixel_readback_contract(entry: Mapping[str, Any]):
    symbol = str(entry["symbol"])
    pixels = GL_PIXEL_READBACKS.get(symbol)
    if pixels is None:
        return None
    prototype = PROTOTYPES.get(symbol)
    if (prototype is None or prototype.header != "GLES2/gl2.h"
            or prototype.variadic or prototype.return_type != "void"
            or tuple(kind for kind, _ in prototype.parameters) != pixels.parameter_types
            or entry.get("prototype_header") != prototype.header
            or entry.get("prototype", prototype.declaration(symbol)) != prototype.declaration(symbol)
            or entry.get("boundary_class") != "HLE_DIRECT"
            or entry.get("return_class") != "void" or entry.get("errno") != "preserve"
            or [p.get("class") for p in entry.get("parameters", ())] !=
               ["int32"] * pixels.pointer_index + ["gptr(inout,prototype_object)"]):
        raise InputError(f"SR_D2_PIXEL_CONTRACT: inconsistent pixel readback signature: {symbol}")
    return pixels


_PIXEL_UPLOAD_DIMENSIONS = {"glTexImage2D": (3, 4), "glTexSubImage2D": (4, 5)}


def _pixel_upload_dimensions(entry: Mapping[str, Any]) -> tuple[int, int] | None:
    dimensions = _PIXEL_UPLOAD_DIMENSIONS.get(str(entry["symbol"]))
    parameters = entry["parameters"]
    if dimensions is not None and len(parameters) == 9 and parameters[8]["class"].startswith("gptr("):
        return dimensions
    return None


def _direct_c(image: str, entries: Sequence[Mapping[str, Any]], *,
              math_intrinsics: bool = False, fast_validation: bool = False) -> str:
    if not entries:
        return (
            "/* Generated by armport SR-D2; this mode has no direct host calls. */\n"
            f"const char sr_thunk_importer_name[] __attribute__((visibility(\"hidden\"))) = \"{image}\";\n"
        )
    lines = [
        "/* Generated by armport SR-D2; per-importer host calls stay direct. */",
        *( ["#ifndef _GNU_SOURCE", "#define _GNU_SOURCE", "#endif"] if math_intrinsics else []),
        "#include \"sr_runtime.h\"", "#include <stdint.h>",
        "#include <string.h>", "",
        "struct sr_thunk_frame {", "  uint32_t core[4];", "  uint32_t guest_sp;",
        "  uint32_t result[2];", "  uint32_t status;",
        "  struct sr_thread_context *context;", "  uint8_t *window;", "};",
        "_Static_assert(sizeof(struct sr_thunk_frame) == 48, \"thunk frame ABI\");",
        "extern int sr_rt_capture_host_errno(void);",
        "static __attribute__((unused)) uint32_t sr_stack_word(struct sr_thunk_frame *f, uint32_t word) {",
        "  uint32_t value = 0; uint64_t address = (uint64_t)f->guest_sp + 4u * word;",
        "  if (address > UINT32_MAX || !sr_rt_window_readable((uint32_t)address, 4))",
        "    { f->status = SR_TRAP_WINDOW_RANGE; return 0; }",
        "  memcpy(&value, f->window + (uint32_t)address, 4); return value;", "}",
        "static __attribute__((unused)) void *sr_guest_pointer_checked(struct sr_thunk_frame *f, uint32_t guest,",
        "                                      int write, int string) {",
        "  if (guest == 0) return 0;",
        "  if (!sr_rt_window_readable(guest, 1) || (write && !sr_rt_window_writable(guest, 1)))",
        "    { f->status = SR_TRAP_WINDOW_RANGE; return 0; }",
        *([] if fast_validation else ["  if (string) { uint32_t at = guest; for (;;) {",
        "    if (!sr_rt_window_readable(at, 1)) { f->status = SR_TRAP_WINDOW_RANGE; return 0; }",
        "    if (f->window[at] == 0) break;",
        "    if (at == UINT32_MAX) {",
        "      f->status = SR_TRAP_WINDOW_RANGE; return 0; } ++at; } }"]),
        *(STRING_SCAN.splitlines() if fast_validation else []),
        "  return f->window + guest;", "}",
        "static __attribute__((unused)) void *sr_guest_span_checked(struct sr_thunk_frame *f, uint32_t guest,",
        "                                   uint64_t size, int write) {",
        "  if (f->status || guest == 0) return 0;",
        "  if (size > UINT32_MAX || (size != 0 &&",
        "      (!sr_rt_window_readable(guest, (uint32_t)size) ||",
        "       (write && !sr_rt_window_writable(guest, (uint32_t)size))))) {",
        "    f->status = SR_TRAP_WINDOW_RANGE; return 0;",
        "  }",
        "  return f->window + guest;", "}",
        "static __attribute__((unused)) void sr_sync_errno(struct sr_thunk_frame *f, int value) {",
        "  uint64_t raw = f->context->errno_slot_address;",
        "  if (raw > UINT32_MAX || !sr_rt_window_writable((uint32_t)raw, 4))",
        "    { f->status = SR_TRAP_WINDOW_RANGE; return; }",
        "  int32_t guest_errno = value; memcpy(f->window + (uint32_t)raw, &guest_errno, 4);",
        "}",
        "/* Guest slots holding a 32-bit pointer or LP32 scalar are staged in host",
        "   locals and stored back as one checked guest word after the call. */",
        "static __attribute__((unused)) void *sr_slot_pointer_load(struct sr_thunk_frame *f, uint32_t guest) {",
        "  uint32_t value = 0; if (guest == 0) return 0;",
        "  if (!sr_rt_window_writable(guest, 4)) { f->status = SR_TRAP_WINDOW_RANGE; return 0; }",
        "  memcpy(&value, f->window + guest, 4); return value == 0 ? 0 : f->window + value;", "}",
        "static __attribute__((unused)) void sr_slot_pointer_store(struct sr_thunk_frame *f, uint32_t guest,",
        "                                                          const void *host) {",
        "  uintptr_t base = (uintptr_t)f->window, value = (uintptr_t)host; uint32_t word = 0;",
        "  if (guest == 0 || f->status) return;",
        "  if (host != 0) { if (value < base || value - base > UINT32_MAX)",
        "    { f->status = SR_TRAP_WINDOW_RANGE; return; } word = (uint32_t)(value - base); }",
        "  memcpy(f->window + guest, &word, 4);", "}",
        "static __attribute__((unused)) int64_t sr_slot_scalar_load(struct sr_thunk_frame *f, uint32_t guest,",
        "                                                           int is_signed) {",
        "  uint32_t value = 0; if (guest == 0) return 0;",
        "  if (!sr_rt_window_writable(guest, 4)) { f->status = SR_TRAP_WINDOW_RANGE; return 0; }",
        "  memcpy(&value, f->window + guest, 4);",
        "  return is_signed ? (int64_t)(int32_t)value : (int64_t)value;", "}",
        "static __attribute__((unused)) void sr_slot_scalar_store(struct sr_thunk_frame *f, uint32_t guest,",
        "                                                         int64_t value, int is_signed) {",
        "  if (guest == 0 || f->status) return;",
        "  if (is_signed ? (value < INT32_MIN || value > INT32_MAX) : (value < 0 || value > (int64_t)UINT32_MAX))",
        "    { f->status = SR_TRAP_WINDOW_RANGE; return; }",
        "  uint32_t word = (uint32_t)value; memcpy(f->window + guest, &word, 4);", "}",
        "/* Host calls stay heap-free (malloc/free are runtime-owned imports). */",
        "#define SR_POINTER_ARRAY_MAX 256u",
        "static __attribute__((unused)) void **sr_pointer_array_load(struct sr_thunk_frame *f,",
        "    uint32_t guest, uint32_t count, void **array) {",
        "  if (guest == 0 || f->status || (int32_t)count < 0) return 0;",
        "  if (count > SR_POINTER_ARRAY_MAX || (count != 0 && !sr_rt_window_readable(guest, 4u * count)))",
        "    { f->status = SR_TRAP_WINDOW_RANGE; return 0; }",
        "  for (uint32_t index = 0; index < count; ++index) {",
        "    uint32_t word; memcpy(&word, f->window + guest + 4u * index, 4);",
        "    if (word != 0 && !sr_rt_window_readable(word, 1)) { f->status = SR_TRAP_WINDOW_RANGE; return 0; }",
        "    array[index] = word == 0 ? 0 : f->window + word; }",
        "  return array;", "}", "",
    ]
    if any(str(entry["symbol"]) in GL_UNIFORM_ARRAYS for entry in entries):
        lines.extend([
            "/* GLES2 uniform arrays read count complete scalar/vector/matrix elements.",
            "   Invalid count and location -1 leave pointer data unused;",
            "   still call the driver so it owns GL errors and state. */",
            "static void *sr_uniform_array_read(struct sr_thunk_frame *f, uint32_t guest,",
            "                                   uint32_t count, uint32_t stride, int ignored) {",
            "  if (f->status || ignored || (int32_t)count <= 0) return 0;",
            "  uint64_t bytes = (uint64_t)count * stride;",
            "  if (!guest || !f->window || bytes > UINT32_MAX ||",
            "      (uint64_t)guest + bytes > UINT64_C(0x100000000) ||",
            "      !sr_rt_window_readable(guest, (uint32_t)bytes))",
            "    { f->status = SR_TRAP_WINDOW_RANGE; return 0; }",
            "  return f->window + guest;", "}", "",
        ])
    pixel_readback = any(str(entry["symbol"]) in GL_PIXEL_READBACKS for entry in entries)
    pixel_upload = any(_pixel_upload_dimensions(entry) for entry in entries)
    has_pixels = pixel_readback or pixel_upload
    if has_pixels or any((str(entry["symbol"]), index) in _GL_BUFFER_OFFSETS
           for entry in entries for index in range(len(entry["parameters"]))):
        lines.extend([
            "extern void sr_gl_get_integerv(uint32_t, int32_t *) __asm__(\"glGetIntegerv\");",
            "static int sr_gl_buffer_bound(uint32_t binding) {",
            "  int32_t value = 0; sr_gl_get_integerv(binding, &value); return value != 0;", "}", "",
        ])
        # Pixel-only importers need the query alias, but not the VBO helper.
        if has_pixels:
            lines = [line.replace("static int sr_gl_buffer_bound", "static __attribute__((unused)) int sr_gl_buffer_bound") for line in lines]
    if has_pixels:
        lines.extend(pixel_transfer_helpers(upload=pixel_upload, readback=pixel_readback))
    for index, entry in enumerate(entries):
        symbol = str(entry["symbol"])
        uniform = _uniform_array_contract(entry)
        pixels = _pixel_readback_contract(entry)
        upload_dimensions = _pixel_upload_dimensions(entry)
        prototype = PROTOTYPES.get(symbol)
        if prototype is None:
            raise InputError(f"SR_D2_PROTOTYPE: direct entry has no catalog prototype: {symbol}")
        classes = [str(item["class"]) for item in entry["parameters"]]
        locations = _argument_locations(classes)
        host_types = [_host_type(c_type, cls)
                      for (c_type, _), cls in zip(prototype.parameters, classes, strict=True)]
        return_type = _host_type(prototype.return_type, str(entry["return_class"]), result=True)
        alias = f"sr_host_import_{index}"
        signature = ", ".join(host_types) or "void"
        lines.append(f"extern {return_type} {alias}({signature}) __asm__(\"{symbol}\");")
        lines.append(f"__attribute__((visibility(\"hidden\"))) void sr_hostcall_{_safe_name(symbol)}(struct sr_thunk_frame *f) {{")
        stack_words = max((word+words for place,word,words in locations if place=='stack'), default=0)
        # Preload only across conversion helpers without external GL queries;
        # a native query may invoke a mod that changes the stack or permissions.
        block_stack = fast_validation and stack_words and not any(
            (symbol, argument) in _GL_BUFFER_OFFSETS for argument in range(len(classes)))
        if block_stack:
            lines.extend([f"  uint32_t sr_stack_values[{stack_words}];",
                f"  if (!sr_rt_window_readable(f->guest_sp, {4*stack_words})) {{ f->status = SR_TRAP_WINDOW_RANGE; return; }}",
                f"  memcpy(sr_stack_values, f->window + f->guest_sp, {4*stack_words});"])
        stores: list[str] = []
        spans: list[str] = []
        for arg_index, ((c_type, _), cls, host_type, location) in enumerate(
                zip(prototype.parameters, classes, host_types, locations, strict=True)):
            place, word, words = location
            fetch = (f"f->core[{word}]" if place == "core" else
                     f"sr_stack_values[{word}]" if block_stack else f"sr_stack_word(f, {word})")
            if words == 2:
                fetch_hi = (f"f->core[{word + 1}]" if place == "core"
                            else f"sr_stack_values[{word+1}]" if block_stack
                            else f"sr_stack_word(f, {word + 1})")
                lines.append(f"  uint64_t bits_{arg_index} = (uint64_t)({fetch}) | ((uint64_t)({fetch_hi}) << 32);")
            if cls == "f32_softfp":
                lines.append(f"  uint32_t bits_{arg_index} = {fetch}; float arg_{arg_index}; memcpy(&arg_{arg_index}, &bits_{arg_index}, 4);")
            elif cls == "f64_softfp":
                lines.append(f"  double arg_{arg_index}; memcpy(&arg_{arg_index}, &bits_{arg_index}, 8);")
            elif cls == "int64_pair":
                lines.append(f"  uint64_t arg_{arg_index} = bits_{arg_index};")
            elif upload_dimensions is not None and arg_index == 8:
                width, height = upload_dimensions
                lines.append(f"  uint32_t guest_{arg_index} = {fetch};")
                spans.append(f"  void *arg_{arg_index};")
                spans.append(f"  if (f->status || !sr_pixel_upload(f, guest_{arg_index}, "
                             f"(int32_t)arg_{width}, (int32_t)arg_{height}, arg_6, arg_7, &arg_{arg_index})) return;")
            elif pixels is not None and arg_index == pixels.pointer_index:
                lines.append(f"  uint32_t guest_{arg_index} = {fetch};")
                lines.append(f"  void *arg_{arg_index} = sr_pixel_readback_write(f, guest_{arg_index}, (int32_t)arg_2, (int32_t)arg_3, arg_4, arg_5);")
            elif uniform is not None and arg_index == uniform.pointer_index:
                # GLES3-compatible contexts accept transpose and read the data,
                # so only location -1 may skip the read.
                ignored = "(int32_t)arg_0 == -1"
                lines.append(f"  uint32_t guest_{arg_index} = {fetch};")
                lines.append(f"  void *arg_{arg_index} = sr_uniform_array_read(f, guest_{arg_index}, (uint32_t)arg_1, {uniform.element_bytes}u, {ignored});")
            elif (symbol, arg_index) in _POINTER_ARRAYS:
                count = _POINTER_ARRAYS[(symbol, arg_index)]
                lines.append(f"  uint32_t guest_{arg_index} = {fetch};")
                lines.append(f"  void *array_{arg_index}[SR_POINTER_ARRAY_MAX];")
                lines.append(f"  void **arg_{arg_index} = sr_pointer_array_load(f, guest_{arg_index}, (uint32_t)arg_{count}, array_{arg_index});")
            elif (symbol, arg_index) in _GL_BUFFER_OFFSETS:
                binding = _GL_BUFFER_OFFSETS[(symbol, arg_index)]
                lines.append(f"  uint32_t guest_{arg_index} = {fetch};")
                lines.append(f"  void *arg_{arg_index} = guest_{arg_index} == 0 ? 0 : sr_gl_buffer_bound(0x{binding:04x}u) ?")
                lines.append(f"      (void *)(uintptr_t)guest_{arg_index} : sr_guest_pointer_checked(f, guest_{arg_index}, 0, 0);")
            elif cls.startswith("gptr(") and (slot := _guest_slot(symbol, c_type, cls)):
                lines.append(f"  uint32_t guest_{arg_index} = {fetch};")
                if slot == "pointer":
                    lines.append(f"  void *slot_{arg_index} = sr_slot_pointer_load(f, guest_{arg_index});")
                    stores.append(f"  sr_slot_pointer_store(f, guest_{arg_index}, slot_{arg_index});")
                else:
                    signed = 1 if slot == "signed" else 0
                    lines.append(f"  int64_t slot_{arg_index} = sr_slot_scalar_load(f, guest_{arg_index}, {signed});")
                    stores.append(f"  sr_slot_scalar_store(f, guest_{arg_index}, slot_{arg_index}, {signed});")
                lines.append(f"  void *arg_{arg_index} = guest_{arg_index} == 0 ? 0 : (void *)&slot_{arg_index};")
            elif cls.startswith("gptr("):
                write = 1 if cls.startswith("gptr(inout,") or cls.startswith("gptr(out,") else 0
                string = 1 if "nul_terminated" in cls else 0
                lines.append(f"  uint32_t guest_{arg_index} = {fetch};")
                rule = cls.partition(",")[2].removesuffix(")")
                match = _BYTE_SPAN_RULE.fullmatch(rule)
                size_index = int(match[1]) if match else _LEGACY_BYTE_SPANS.get(symbol, {}).get(arg_index)
                scale = 1
                if arg_index == 1 and symbol in _GL_NAME_ARRAYS:
                    size_index, scale = 0, 4
                fixed_size = _FIXED_BYTE_SPANS.get((symbol, arg_index))
                if size_index is None:
                    if fixed_size is not None:
                        lines.append(f"  void *arg_{arg_index} = sr_guest_span_checked(f, guest_{arg_index}, {fixed_size}, {write});")
                    else:
                        lines.append(f"  void *arg_{arg_index} = sr_guest_pointer_checked(f, guest_{arg_index}, {write}, {string});")
                else:
                    if not 0 <= size_index < len(classes) or host_types[size_index] not in {
                        "int32_t", "uint32_t", "int64_t", "uint64_t",
                    }:
                        raise InputError(f"SR_D2_POINTER_SPAN: invalid size argument: {symbol}")
                    length = f"arg_{size_index}"
                    if symbol.startswith("gl") and host_types[size_index] == "uint32_t":
                        length = f"(int32_t){length}"
                    size = f"(uint64_t)({length})"
                    if scale != 1:
                        size += f" * {scale}u"
                    if symbol.startswith("gl"):
                        size = f"({length} > 0 ? {size} : 0)"
                    spans.append(f"  void *arg_{arg_index} = sr_guest_span_checked(f, guest_{arg_index}, {size}, {write});")
            else:
                cast = "(int64_t)(int32_t)" if host_type == "int64_t" else f"({host_type})"
                lines.append(f"  {host_type} arg_{arg_index} = {cast}({fetch});")
        lines.extend(spans)
        lines.append("  if (f->status) return;")
        args = ", ".join(f"arg_{item}" for item in range(len(classes)))
        if return_type == "void":
            lines.append(f"  {alias}({args});")
        else:
            lines.append(f"  {return_type} host_result = {alias}({args});")
        wide_predicate = (symbol in WIDE_PREDICATES and entry.get('prototype_header') == 'wctype.h'
                          and entry.get('errno') == 'preserve' and entry.get('return_class') == 'int32'
                          and [p['class'] for p in entry['parameters']] == ['int32'])
        preserves_errno = (_gl_preserves_errno(entry) or wide_predicate or
                           (math_intrinsics and math_signature(entry) is not None))
        if not preserves_errno:
            lines.append("  int host_errno = sr_rt_capture_host_errno();")
        lines.extend(stores)
        result_class = str(entry["return_class"])
        if result_class == "void":
            pass
        elif result_class == "f32_softfp":
            lines.append("  memcpy(&f->result[0], &host_result, 4); f->result[1] = 0;")
        elif result_class in {"f64_softfp", "int64_pair"}:
            lines.append("  uint64_t result_bits; memcpy(&result_bits, &host_result, 8);")
            lines.append("  f->result[0] = (uint32_t)result_bits; f->result[1] = (uint32_t)(result_bits >> 32);")
        elif result_class.startswith("gptr("):
            lines.extend([
                "  if (host_result == 0) f->result[0] = 0; else {",
                "    uintptr_t base = (uintptr_t)f->window, value = (uintptr_t)host_result;",
                "    if (value < base || value - base > UINT32_MAX) f->status = SR_TRAP_WINDOW_RANGE;",
                "    else f->result[0] = (uint32_t)(value - base);", "  }",
            ])
        elif result_class.startswith("handle("):
            lines.append("  if (host_result != 0) f->status = SR_TRAP_HANDLE_INVALID; else f->result[0] = 0;")
        else:
            lines.append("  f->result[0] = (uint32_t)host_result; f->result[1] = 0;")
        if not preserves_errno:
            lines.append("  if (!f->status) sr_sync_errno(f, host_errno);")
        lines.append("}")
        lines.append("")
    if fast_validation:
        lines = checked_source(lines)
        # Insert after the frame definition, before every generated helper.
        anchor = lines.index('extern int sr_rt_capture_host_errno(void);')+1
        lines[anchor:anchor] = FAST_CHECKS.splitlines()
    if math_intrinsics:
        lines.extend(math_binding_source(entries))
    lines.append(f"const char sr_thunk_importer_name[] __attribute__((visibility(\"hidden\"))) = \"{image}\";")
    return "\n".join(lines) + "\n"


def _assembly(entries: Sequence[Mapping[str, Any]], *, stub_mode: bool,
              marshal_symbols: frozenset[str] = frozenset(),
              math_intrinsics: bool = False) -> str:
    lines = [
        "#include \"sr_runtime.h\"", "", "    .arch armv8-a", "    .text", "    .p2align 2", "",
        "    .macro SR_DIRECT_THUNK name, helper", "    .global \\name", "    .hidden \\name",
        "    .type \\name, %function", "\\name:", "    sub sp, sp, #160",
        "    stp x29, x30, [sp, #64]", "    stp x15, x10, [sp, #80]",
        "    stp q4, q5, [sp, #96]", "    stp q6, q7, [sp, #128]", "    mov x29, sp",
        "    stp w0, w1, [sp, #0]", "    stp w2, w3, [sp, #8]", "    str w27, [sp, #16]",
        "    str wzr, [sp, #20]", "    str wzr, [sp, #24]", "    str wzr, [sp, #28]",
        "    str x15, [sp, #32]", "    str x28, [sp, #40]", "    str w27, [x15, #SR_CTX_GUEST_SP]",
        "    mov x0, sp", "    bl \\helper", "    ldr w17, [sp, #28]", "    ldp w0, w1, [sp, #20]",
        "    ldp q4, q5, [sp, #96]", "    ldp q6, q7, [sp, #128]", "    ldp x15, x10, [sp, #80]",
        "    ldp x29, x30, [sp, #64]", "    add sp, sp, #160", "    cbz w17, 9f",
        "    cmp w17, #SR_TRAP_IMPORT_UNIMPLEMENTED", "    b.eq 7f",
        "    cmp w17, #SR_TRAP_HANDLE_INVALID", "    b.eq 8f", "    brk #SR_TRAP_WINDOW_RANGE", "7:",
        "    brk #SR_TRAP_IMPORT_UNIMPLEMENTED", "8:",
        "    brk #SR_TRAP_HANDLE_INVALID", "9:", "    ret", "    .size \\name, .-\\name", "    .endm", "",
        "    .macro SR_NATIVE_THUNK name, operation", "    .global \\name", "    .hidden \\name",
        "    .type \\name, %function", "\\name:", "    sub sp, sp, #160",
        "    stp x29, x30, [sp, #64]", "    stp x15, x10, [sp, #80]",
        "    stp q4, q5, [sp, #96]", "    stp q6, q7, [sp, #128]", "    mov x29, sp",
        "    stp w0, w1, [sp, #0]", "    stp w2, w3, [sp, #8]", "    str w27, [sp, #16]",
        "    str wzr, [sp, #20]", "    str wzr, [sp, #24]", "    str wzr, [sp, #28]",
        "    str x15, [sp, #32]", "    str x28, [sp, #40]", "    str w27, [x15, #SR_CTX_GUEST_SP]",
        "    mov x0, sp", "    mov w1, #\\operation", "    bl sr_rt_hle_dispatch",
        "    ldr w17, [sp, #28]", "    ldp w0, w1, [sp, #20]",
        "    ldp q4, q5, [sp, #96]", "    ldp q6, q7, [sp, #128]", "    ldp x15, x10, [sp, #80]",
        "    ldp x29, x30, [sp, #64]", "    add sp, sp, #160", "    cbz w17, 19f",
        "    cmp w17, #SR_TRAP_IMPORT_UNIMPLEMENTED", "    b.eq 18f",
        "    cmp w17, #SR_TRAP_HANDLE_INVALID", "    b.eq 17f",
        "    cmp w17, #SR_TRAP_SIGNAL_UNSUPPORTED", "    b.eq 16f",
        "    cmp w17, #SR_TRAP_SYSCALL_UNSUPPORTED", "    b.eq 15f",
        "    brk #SR_TRAP_WINDOW_RANGE", "15:", "    brk #SR_TRAP_SYSCALL_UNSUPPORTED",
        "16:", "    brk #SR_TRAP_SIGNAL_UNSUPPORTED", "17:", "    brk #SR_TRAP_HANDLE_INVALID",
        "18:", "    brk #SR_TRAP_IMPORT_UNIMPLEMENTED", "19:", "    ret",
        "    .size \\name, .-\\name", "    .endm", "",
        "    .macro SR_TRAP_THUNK name", "    .global \\name", "    .hidden \\name",
        "    .type \\name, %function", "\\name:", "    brk #SR_TRAP_IMPORT_UNIMPLEMENTED", "    ret",
        "    .size \\name, .-\\name", "    .endm", "",
    ]
    for entry in entries:
        symbol = str(entry["symbol"])
        if not stub_mode and symbol in marshal_symbols:
            lines.append(f"    SR_DIRECT_THUNK sr_thunk_{symbol}, sr_marshal_hostcall_{_safe_name(symbol)}")
        elif not stub_mode and entry["boundary_class"] == "HLE_DIRECT":
            registers = _register_gl_arguments(entry)
            math = math_signature(entry) if math_intrinsics else None
            if math is not None:
                lines.extend(math_thunk(entry, math))
            elif registers is not None:
                lines.extend(_register_gl_thunk(entry, registers))
            else:
                lines.append(f"    SR_DIRECT_THUNK sr_thunk_{symbol}, sr_hostcall_{_safe_name(symbol)}")
        elif not stub_mode and entry["boundary_class"] == "HLE_NATIVE":
            operation = _HLE_NATIVE_IDS.get(symbol)
            if operation is None:
                raise InputError(f"SR_D3_NATIVE: no operation number for {symbol}")
            lines.append(f"    SR_NATIVE_THUNK sr_thunk_{symbol}, {operation}")
        else:
            lines.append(f"    SR_TRAP_THUNK sr_thunk_{symbol}")
    lines.extend(("", "    .section .note.GNU-stack,\"\",%progbits", ""))
    return "\n".join(lines)


def marshal_overlay_assembly(entries: Sequence[Mapping[str, Any]],
                             symbols: Sequence[str], *, math_intrinsics: bool = False) -> str:
    """Render D4's immutable overlay without changing ordinary D2 output."""

    selected = frozenset(str(item) for item in symbols)
    available = {str(item["symbol"]) for item in entries}
    # A product owner may have no marshal imports (or no imports at all).
    # An empty overlay preserves its ordinary thunks; unknown symbols still fail.
    if not selected <= available:
        raise InputError("SR_D4_ASSEMBLY: marshal symbols differ from importer entries")
    return _assembly(entries, stub_mode=False, marshal_symbols=selected,
                     math_intrinsics=math_intrinsics)


def _trampoline_c(image: str, records: Sequence[Mapping[str, Any]]) -> str:
    lines = [
        "/* Generated SR-D2 per-importer trampoline table. */", "#include <stdint.h>",
        "struct sr_generated_trampoline { uint32_t guest; uint32_t size; void (*host)(void); };",
    ]
    for item in records:
        lines.append(f"extern void {item['thunk_symbol']}(void) __attribute__((visibility(\"hidden\")));")
    name = _safe_name(image)
    lines.append(f"const struct sr_generated_trampoline sr_trampolines_{name}[] __attribute__((visibility(\"hidden\"))) = {{")
    for item in records:
        lines.append(f"  {{ UINT32_C(0x{item['guest_address']:08x}), 8, {item['thunk_symbol']} }},")
    lines.append("};")
    lines.append(f"const uint32_t sr_trampoline_count_{name} __attribute__((visibility(\"hidden\"))) = {len(records)};")
    return "\n".join(lines) + "\n"


def _reverse_templates() -> str:
    return """#include "sr_runtime.h"

    .arch armv8-a
    .text

/* D4/D5 instantiate this around a typed C bridge.  Saving every x19-x28 here
   is intentional and independently auditable even though AAPCS64 also makes
   them callee-saved.  sr_rt_call_guest installs x28=W, x15=context, and
   w27=context->guest_sp before entering translated code. */
    .macro SR_REVERSE_THUNK name, bridge
    .global \\name
    .type \\name, %function
\\name:
    sub sp, sp, #112
    stp x29, x30, [sp, #0]
    stp x19, x20, [sp, #16]
    stp x21, x22, [sp, #32]
    stp x23, x24, [sp, #48]
    stp x25, x26, [sp, #64]
    stp x27, x28, [sp, #80]
    mov x29, sp
    bl \\bridge
    ldp x27, x28, [sp, #80]
    ldp x25, x26, [sp, #64]
    ldp x23, x24, [sp, #48]
    ldp x21, x22, [sp, #32]
    ldp x19, x20, [sp, #16]
    ldp x29, x30, [sp, #0]
    add sp, sp, #112
    ret
    .size \\name, .-\\name
    .endm

    .section .note.GNU-stack,"",%progbits
"""


def _random_guard_c() -> str:
    return """static int sr_random_guard(uint32_t *guard) {
  int descriptor = open("/dev/urandom", O_RDONLY | O_CLOEXEC);
  if (descriptor < 0) return errno != 0 ? errno : EIO;
  uint8_t *bytes = (uint8_t *)guard; size_t done = 0;
  while (done < sizeof(*guard)) {
    ssize_t count = read(descriptor, bytes + done, sizeof(*guard) - done);
    if (count <= 0) { int saved = errno != 0 ? errno : EIO; close(descriptor); return saved; }
    done += (size_t)count;
  }
  if (close(descriptor) != 0) return errno != 0 ? errno : EIO;
  return *guard != 0 ? 0 : EIO;
}"""


def _support_c() -> str:
    return """/* Generated SR-D2 common reverse-entry bridge and DATA initializer. */
#include "sr_runtime.h"
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>

__attribute__((visibility("hidden")))
int sr_reverse_call_u32(const struct sr_runtime_tables *tables, uint32_t target,
                        const uint32_t arguments[4], const uint32_t *stack,
                        uint32_t stack_count, uint32_t result[2]) {
  int status = sr_rt_enter(tables);
  if (status != 0) return status;
  struct sr_guest_call call = { .target = target, .stack_argument_count = stack_count,
                                .stack_arguments = stack };
  memcpy(call.arguments, arguments, sizeof(call.arguments));
  status = sr_rt_call_guest(&call);
  if (status == SR_CALL_OK && result != 0) memcpy(result, call.result, sizeof(call.result));
  return status;
}

/* SR_RANDOM_GUARD_HELPER */

__attribute__((visibility("hidden")))
int sr_boundary_data_initialize_at(uint8_t *window, uint32_t sf,
                                   uint32_t stack_guard,
                                   uint32_t ctype_object, uint32_t ctype_backing,
                                   const uint8_t ctype_data[1536],
                                   uint32_t tolower_object, uint32_t tolower_backing,
                                   const uint8_t tolower_data[1536]) {
  uint32_t guard;
  if (window == 0 || ctype_data == 0 || tolower_data == 0) return EINVAL;
  if (!sr_rt_window_writable(sf, 1024) || !sr_rt_window_writable(stack_guard, 4) ||
      !sr_rt_window_writable(ctype_object, 4) ||
      !sr_rt_window_writable(ctype_backing, 1536) ||
      !sr_rt_window_writable(tolower_object, 4) ||
      !sr_rt_window_writable(tolower_backing, 1536)) return ERANGE;
  int status = sr_random_guard(&guard); if (status != 0) return status;
  memset(window + sf, 0, 1024);
  memcpy(window + stack_guard, &guard, 4);
  memcpy(window + ctype_object, &ctype_backing, 4);
  memcpy(window + ctype_backing, ctype_data, 1536);
  memcpy(window + tolower_object, &tolower_backing, 4);
  memcpy(window + tolower_backing, tolower_data, 1536);
  return 0;
}
""".replace("/* SR_RANDOM_GUARD_HELPER */", _random_guard_c())


def _subset_data_c(inputs: ThunkDataInputs, plan: Mapping[str, Any]) -> str:
    """Initialize only imported objects; legacy full-kit rendering stays exact."""
    records = {item['symbol']: item for item in plan['data_objects']}
    lines = ['/* Generated guest-owned LP32 DATA. No native pointer escapes. */',
             '#include "sr_runtime.h"', '#include <stdint.h>', '#include <string.h>',
             '#include <errno.h>', '#include <fcntl.h>', '#include <unistd.h>']
    stores = []
    checks = []
    for symbol, item in sorted(records.items()):
        address = item['guest_address']
        checks.append(f'!sr_rt_window_writable(UINT32_C({address}), {item["size"]})')
        if symbol in POINTER_DATA_SIZES:
            backing, size = item['backing_guest_address'], item['backing_size']
            checks.append(f'!sr_rt_window_writable(UINT32_C({backing}), {size})')
            value = (bionic_toupper_table() if symbol == '_toupper_tab_' else
                     inputs.ctype if symbol == '_ctype_' else inputs.tolower)
            if plan['stub_mode']:
                value = bytes(size)
            if value is None or len(value) != size:
                raise InputError('SR_D2_DATA: missing exact table bytes for ' + symbol)
            name = 'sr_data_bytes_' + _safe_name(symbol)
            lines.append(f'static const uint8_t {name}[{size}] = {{')
            for at in range(0, size, 16):
                lines.append('  ' + ','.join(str(b) for b in value[at:at+16]) + ',')
            lines.append('};')
            stores += [f'  uint32_t pointer_{name} = UINT32_C({backing});',
                       f'  memcpy(window + {address}, &pointer_{name}, 4);',
                       f'  memcpy(window + {backing}, {name}, {size});']
        elif symbol == '__stack_chk_guard':
            stores.append(f'  memcpy(window + {address}, &guard, 4);')
        elif symbol == '__page_size':
            stores += [f'  uint32_t page_size = UINT32_C({item["value"]});',
                       f'  memcpy(window + {address}, &page_size, 4);']
        else:
            stores.append(f'  memset(window + {address}, 0, {item["size"]});')
    guard_needed = '__stack_chk_guard' in records
    if guard_needed:
        lines.append(_random_guard_c())
    lines += ['__attribute__((visibility("hidden")))',
              'int sr_boundary_data_initialize(uint8_t *window) {',
              '  if (window == 0 || window != sr_rt_window_base()) return EINVAL;']
    if checks:
        lines.append('  if (' + ' ||\n      '.join(checks) + ') return ERANGE;')
    if guard_needed:
        lines += ['  uint32_t guard; int saved = errno;',
                  '  int status = sr_random_guard(&guard); errno = saved;',
                  '  if (status != 0) return status;']
    lines += stores + ['  return 0;', '}', '']
    return '\n'.join(lines)


def _data_c(inputs: ThunkDataInputs, plan: Mapping[str, Any]) -> str:
    if {item['symbol'] for item in plan['data_objects']} != set(LEGACY_DATA_SIZES):
        return _subset_data_c(inputs, plan)
    def array(name: str, value: bytes | None) -> list[str]:
        if value is None:
            return [f"const uint8_t {name}[1536] __attribute__((visibility(\"hidden\"))) = {{0}};"]
        lines = [f"const uint8_t {name}[1536] __attribute__((visibility(\"hidden\"))) = {{"]
        for at in range(0, len(value), 16):
            lines.append("  " + ", ".join(f"0x{byte:02x}" for byte in value[at:at + 16]) + ",")
        lines.append("};")
        return lines

    records = {item["symbol"]: item for item in plan["data_objects"]}
    lines = ["/* Generated SR-D2 DATA bytes; provenance is bound by thunk-plan mode. */",
             "#include <stdint.h>", *array("sr_device_ctype", inputs.ctype), "",
             *array("sr_device_tolower", inputs.tolower), "",
             "extern int sr_boundary_data_initialize_at(uint8_t *, uint32_t, uint32_t,",
             "    uint32_t, uint32_t, const uint8_t[1536],",
             "    uint32_t, uint32_t, const uint8_t[1536]);", "",
             f"const uint32_t sr_data_sf __attribute__((visibility(\"hidden\"))) = UINT32_C(0x{records['__sF']['guest_address']:08x});",
             f"const uint32_t sr_data_stack_guard __attribute__((visibility(\"hidden\"))) = UINT32_C(0x{records['__stack_chk_guard']['guest_address']:08x});",
             f"const uint32_t sr_data_ctype_object __attribute__((visibility(\"hidden\"))) = UINT32_C(0x{records['_ctype_']['guest_address']:08x});",
             f"const uint32_t sr_data_ctype_backing __attribute__((visibility(\"hidden\"))) = UINT32_C(0x{records['_ctype_']['backing_guest_address']:08x});",
             f"const uint32_t sr_data_tolower_object __attribute__((visibility(\"hidden\"))) = UINT32_C(0x{records['_tolower_tab_']['guest_address']:08x});",
             f"const uint32_t sr_data_tolower_backing __attribute__((visibility(\"hidden\"))) = UINT32_C(0x{records['_tolower_tab_']['backing_guest_address']:08x});", "",
             "__attribute__((visibility(\"hidden\")))",
             "int sr_boundary_data_initialize(uint8_t *window) {",
             "  return sr_boundary_data_initialize_at(window,",
             "      sr_data_sf, sr_data_stack_guard,",
             "      sr_data_ctype_object, sr_data_ctype_backing, sr_device_ctype,",
             "      sr_data_tolower_object, sr_data_tolower_backing, sr_device_tolower);",
             "}", ""]
    return "\n".join(lines)


def generate_thunk_kit(ledger: Mapping[str, Any], output: Path, *, stub_mode: bool,
                       data_inputs: ThunkDataInputs | None = None,
                       owners: Mapping[str, str] | None = None) -> dict[str, Any]:
    inputs = data_inputs or ThunkDataInputs()
    if output.exists() and (not output.is_dir() or any(output.iterdir())):
        raise InputError(f"SR_D2_OUTPUT: output namespace is not empty: {output}")
    plan = build_thunk_plan(ledger, stub_mode=stub_mode,
                            data_mode="stub_zero" if stub_mode else "device_libc", owners=owners)
    inputs.validate(stub_mode=stub_mode, required_symbols={item['symbol'] for item in plan['data_objects']})
    output.mkdir(parents=True, exist_ok=True)
    entries = {str(item["symbol"]): item for item in ledger["entries"]
               if item["kind"] == "import"}
    for image in plan["libraries"]:
        directory = output / _safe_name(image)
        directory.mkdir()
        records = [item for item in plan["trampolines"] if item["image"] == image]
        selected = [entries[item["symbol"]] for item in records]
        direct = [item for item in selected
                  if not stub_mode and item["boundary_class"] == "HLE_DIRECT"]
        (directory / "sr_thunks.c").write_text(_direct_c(image, direct), encoding="utf-8")
        (directory / "sr_thunks.S").write_text(
            _assembly(selected, stub_mode=stub_mode), encoding="utf-8")
        (directory / "sr_trampolines.c").write_text(
            _trampoline_c(image, records), encoding="utf-8")
    (output / "sr_reverse_templates.S").write_text(_reverse_templates(), encoding="utf-8")
    (output / "sr_thunk_support.c").write_text(_support_c(), encoding="utf-8")
    (output / "sr_boundary_data.c").write_text(_data_c(inputs, plan), encoding="utf-8")
    include = output / "include"
    include.mkdir()
    root = Path(__file__).resolve().parents[2]
    shutil.copyfile(root / "native" / "sr_runtime" / "sr_runtime.h",
                    include / "sr_runtime.h")
    shutil.copyfile(root / "native" / "sr_runtime" / "sr_tls29.h",
                    include / "sr_tls29.h")
    shutil.copyfile(root / "native" / "sr_thunk" / "build-android.sh",
                    output / "build-android.sh")
    (output / "build-android.sh").chmod(0o755)
    write_json(output / "thunk-plan.json", plan)
    summary = plan["summary"]
    (output / "summary.tsv").write_text(
        "schema\tarmport_sr_d2_gate_v1\n"
        "decision\tGENERATED\n" +
        "".join(f"{key}\t{value}\n" for key, value in summary.items()), encoding="utf-8")
    return plan


def compile_thunk_kit(output: Path, *, compiler: Path | None = None,
                      target: str = "linux-aarch64") -> dict[str, Any]:
    """Compile every generated source without linking unresolved host imports."""

    plan = read_json(output / "thunk-plan.json")
    validate_thunk_plan(plan)
    selected = str(compiler) if compiler is not None else shutil.which("gcc")
    if not selected:
        raise ToolchainError("SR_D2_COMPILER_MISSING")
    executable = Path(selected)
    if not executable.is_file() or not executable.stat().st_mode & 0o111:
        raise ToolchainError("SR_D2_COMPILER_MISSING")
    root = Path(__file__).resolve().parents[2]
    include = root / "native" / "sr_runtime"
    objects = output / f"objects-{_safe_name(target)}"
    if objects.exists():
        raise InputError(f"SR_D2_OUTPUT: compile namespace exists: {objects}")
    objects.mkdir()
    sources = sorted(output.glob("*/*.c")) + sorted(output.glob("*/*.S"))
    sources += [output / "sr_reverse_templates.S", output / "sr_thunk_support.c",
                output / "sr_boundary_data.c"]
    commands = []
    for index, source in enumerate(sources):
        object_path = objects / f"{index:03d}-{source.parent.name}-{source.stem}.o"
        command = [str(executable), "-D_GNU_SOURCE", "-march=armv8-a", "-fPIC",
                   "-fvisibility=hidden", "-Wall", "-Wextra", "-Werror", "-I", str(include),
                   "-c", str(source), "-o", str(object_path)]
        if source.suffix == ".c":
            command[1:1] = ["-std=c11", "-O2", "-fno-builtin"]
        completed = subprocess.run(command, capture_output=True, text=True, check=False)
        commands.append({"source": str(source.relative_to(output)),
                         "returncode": completed.returncode})
        if completed.returncode:
            detail = next((line.strip() for line in completed.stderr.splitlines() if line.strip()),
                          "generated source compile failed")
            raise ToolchainError(f"SR_D2_COMPILE_FAILED: {source.name}: {detail}")
    report = {"schema": "armport_sr_d2_compile_v1", "decision": "PASS",
              "target": target, "sources": len(sources), "objects": len(commands),
              "commands": commands}
    write_json(output / f"compile-{_safe_name(target)}.json", report)
    return report


def run_linux_thunk_gate(output: Path, *, compiler: Path | None = None) -> dict[str, Any]:
    """Compatibility entry for the isolated first-product semantic fixture."""
    from .products.mbexp_thunk_fixture import run_linux_thunk_gate as run_fixture
    return run_fixture(output, compiler=compiler)



def audit_linux_linkage(output: Path, *, compiler: Path | None = None) -> dict[str, Any]:
    """Link proof DSOs and prove per-caller PLT ownership and hidden thunks."""

    plan = read_json(output / "thunk-plan.json")
    validate_thunk_plan(plan)
    if plan.get("stub_mode"):
        raise InputError("SR_D2_LINK: linkage audit requires a full-mode kit")
    selected = str(compiler) if compiler is not None else shutil.which("gcc")
    if not selected:
        raise ToolchainError("SR_D2_COMPILER_MISSING")
    root = Path(__file__).resolve().parents[2]
    include = root / "native" / "sr_runtime"
    link_root = output / "linux-link"
    if link_root.exists():
        raise InputError(f"SR_D2_OUTPUT: link namespace exists: {link_root}")
    link_root.mkdir()
    expected_calls = 0
    observed_calls = 0
    for image in plan["libraries"]:
        source = output / _safe_name(image)
        linked = link_root / image
        command = [
            selected, "-std=c11", "-D_GNU_SOURCE", "-march=armv8-a", "-O2",
            "-fno-builtin", "-fPIC", "-fvisibility=hidden", "-I", str(include),
            "-shared", str(source / "sr_thunks.c"), str(source / "sr_thunks.S"),
            str(source / "sr_trampolines.c"), "-Wl,-z,max-page-size=16384",
            "-o", str(linked),
        ]
        completed = subprocess.run(command, capture_output=True, text=True, check=False)
        if completed.returncode:
            detail = next((line.strip() for line in completed.stderr.splitlines() if line.strip()),
                          "link proof failed")
            raise ToolchainError(f"SR_D2_LINK_FAILED: {image}: {detail}")
        expected = {
            item["symbol"] for item in plan["trampolines"]
            if item["image"] == image and item["implementation"] == "direct_plt"
        }
        forbidden = {
            item["symbol"] for item in plan["trampolines"]
            if item["image"] == image and item["implementation"] == "native_runtime"
        }
        with linked.open("rb") as handle:
            elf = ELFFile(handle)
            if elf["e_machine"] != "EM_AARCH64" or elf["e_type"] != "ET_DYN":
                raise ToolchainError(f"SR_D2_LINK_AUDIT: {image} is not an AArch64 DSO")
            for segment in elf.iter_segments():
                if segment["p_type"] == "PT_LOAD" and int(segment["p_align"]) < 16384:
                    raise ToolchainError(f"SR_D2_LINK_AUDIT: {image} load alignment differs")
            dynsym = elf.get_section_by_name(".dynsym")
            if dynsym is None:
                raise ToolchainError(f"SR_D2_LINK_AUDIT: {image} has no dynamic symbols")
            dyn_names = {symbol.name for symbol in dynsym.iter_symbols()}
            if any(name.startswith("sr_thunk_") for name in dyn_names):
                raise ToolchainError(f"SR_D2_LINK_AUDIT: {image} exports hidden thunks")
            plt_names: set[str] = set()
            for section in elf.iter_sections():
                if section.name not in {".rela.plt", ".rel.plt"}:
                    continue
                symbols = elf.get_section(section["sh_link"])
                for relocation in section.iter_relocations():
                    plt_names.add(symbols.get_symbol(relocation["r_info_sym"]).name)
        missing = expected - plt_names
        if missing:
            sample = ", ".join(sorted(missing)[:5])
            raise ToolchainError(f"SR_D2_LINK_AUDIT: {image} missing own PLT calls: {sample}")
        unexpected_native = forbidden & plt_names
        if unexpected_native:
            sample = ", ".join(sorted(unexpected_native)[:5])
            raise ToolchainError(f"SR_D2_LINK_AUDIT: {image} native imports gained GOT entries: {sample}")
        expected_calls += len(expected)
        observed_calls += len(expected & plt_names)
    report = {
        "schema": "armport_sr_d2_link_audit_v1", "decision": "PASS",
        "libraries": len(plan["libraries"]), "expected_direct_plt": expected_calls,
        "observed_direct_plt": observed_calls, "hidden_thunk_export_violations": 0,
        "native_runtime_plt_violations": 0, "load_alignment_violations": 0,
    }
    write_json(output / "linux-link-audit.json", report)
    return report


def _runtime_dispatch_targets(elf: ELFFile, symbols: Mapping[str, Sequence[Any]]) -> set[int]:
    """Resolve the sole native ABI entry, including an ordinary AArch64 PLT."""

    from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN, arm64_const

    targets = {
        int(symbol["st_value"]) for symbol in symbols.get("sr_rt_hle_dispatch", ())
        if symbol["st_info"]["type"] == "STT_FUNC"
        and isinstance(symbol["st_shndx"], int)
    }
    slots: set[int] = set()
    for section in elf.iter_sections():
        if section.name not in {".rela.plt", ".rel.plt"}:
            continue
        table = elf.get_section(section["sh_link"])
        for relocation in section.iter_relocations():
            if (relocation["r_info_type"] == 1026
                    and table.get_symbol(relocation["r_info_sym"]).name == "sr_rt_hle_dispatch"):
                slots.add(int(relocation["r_offset"]))
    plt = elf.get_section_by_name(".plt")
    if not slots or plt is None:
        return targets
    decoder = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
    decoder.detail = True
    code = list(decoder.disasm(plt.data(), int(plt["sh_addr"])))
    # Decode the address/data flow instead of assuming PLT header or slot sizes.
    for index in range(len(code) - 3):
        page, load, add, jump = code[index:index + 4]
        if (page.mnemonic, load.mnemonic, add.mnemonic, jump.mnemonic) != (
            "adrp", "ldr", "add", "br",
        ):
            continue
        p, l, a, j = page.operands, load.operands, add.operands, jump.operands
        if (len(p), len(l), len(a), len(j)) != (2, 2, 3, 1):
            continue
        if (p[0].type != arm64_const.ARM64_OP_REG
                or p[1].type != arm64_const.ARM64_OP_IMM
                or l[0].type != arm64_const.ARM64_OP_REG
                or l[1].type != arm64_const.ARM64_OP_MEM
                or a[0].type != arm64_const.ARM64_OP_REG
                or a[1].type != arm64_const.ARM64_OP_REG
                or a[2].type != arm64_const.ARM64_OP_IMM
                or j[0].type != arm64_const.ARM64_OP_REG):
            continue
        if (l[1].mem.base != p[0].reg or l[1].mem.index
                or l[0].reg == p[0].reg
                or a[0].reg != p[0].reg or a[1].reg != p[0].reg
                or j[0].reg != l[0].reg or a[2].imm != l[1].mem.disp):
            continue
        if p[1].imm + l[1].mem.disp in slots:
            targets.add(page.address)
    return targets


def _prove_native_thunk_boundaries(
    elf: ELFFile, records: Sequence[Mapping[str, Any]],
) -> dict[str, int]:
    """Prove every reachable native entry exits by trap or the native runtime ABI.

    A bundled host runtime can import the same libc name as a guest-native
    operation. Slot presence alone cannot establish a guest import route.
    Missing code, indirect transfers, external branches, loops, wrong operation
    IDs, and returns without dispatch all fail closed. The runtime ABI is the
    existing trusted boundary, not an inferred whitelist of host symbols.
    """

    from capstone import Cs, CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN, CS_GRP_CALL, CS_GRP_JUMP
    from capstone import CS_GRP_INT, CS_GRP_IRET, CS_GRP_RET, arm64_const

    table = elf.get_section_by_name(".symtab")
    if table is None:
        raise InputError("SR_D2_NATIVE_BOUNDARY: native ownership requires a symbol table")
    symbols: dict[str, list[Any]] = {}
    for symbol in table.iter_symbols():
        symbols.setdefault(symbol.name, []).append(symbol)
    dispatch_targets = _runtime_dispatch_targets(elf, symbols)
    decoder = Cs(CS_ARCH_ARM64, CS_MODE_LITTLE_ENDIAN)
    decoder.detail = True
    section_bytes: dict[int, bytes] = {}
    counts = {"native_thunks_proved": 0, "native_trap_thunks": 0,
              "native_dispatch_thunks": 0}
    for record in records:
        label = str(record["thunk_symbol"])

        def fail(reason: str) -> None:
            raise InputError(f"SR_D2_NATIVE_BOUNDARY: {label}: {reason}")

        definitions = [symbol for symbol in symbols.get(label, ())
                       if isinstance(symbol["st_shndx"], int)]
        if len(definitions) != 1:
            fail("missing or ambiguous native definition")
        symbol = definitions[0]
        section_index = int(symbol["st_shndx"])
        section = elf.get_section(section_index)
        start, size = int(symbol["st_value"]), int(symbol["st_size"])
        offset = start - int(section["sh_addr"])
        if (symbol["st_info"]["type"] != "STT_FUNC" or not int(section["sh_flags"]) & 4
                or size <= 0 or size % 4 or start % 4 or offset < 0
                or offset + size > int(section["sh_size"])):
            fail("invalid executable function extent")
        if section_index not in section_bytes:
            section_bytes[section_index] = section.data()
        body = section_bytes[section_index][offset:offset + size]
        code = list(decoder.disasm(body, start))
        if (len(code) * 4 != size
                or any(item.size != 4 or item.address != start + index * 4
                       for index, item in enumerate(code))):
            fail("incomplete native decode")
        instructions = {item.address: item for item in code}
        # State includes dispatch history and the known w1 native operation.
        # Reject cycles in the reachable address graph before propagating
        # provenance: a loop that changes SP must not grow an unbounded state set.
        control_edges: dict[int, list[int]] = {}
        addresses = deque([start])
        while addresses:
            address = addresses.popleft()
            if address in control_edges:
                continue
            insn = instructions.get(address)
            if insn is None:
                fail("control flow leaves the native function")
            name, ops = insn.mnemonic, insn.operands
            successors = []
            if name == "b":
                if len(ops) == 1 and ops[0].type == arm64_const.ARM64_OP_IMM and ops[0].imm not in dispatch_targets:
                    successors.append(int(ops[0].imm))
            elif name.startswith("b.") or name in {"cbz", "cbnz", "tbz", "tbnz"}:
                successors = [address + 4, int(ops[-1].imm)]
            elif name not in {"brk", "ret"}:
                successors = [address + 4]
            control_edges[address] = successors
            addresses.extend(successors)
        degrees = dict.fromkeys(control_edges, 0)
        for values in control_edges.values():
            for address in values:
                degrees[address] += 1
        ready_addresses = deque(address for address, degree in degrees.items() if degree == 0)
        remaining = len(degrees)
        while ready_addresses:
            remaining -= 1
            for address in control_edges[ready_addresses.popleft()]:
                degrees[address] -= 1
                if degrees[address] == 0:
                    ready_addresses.append(address)
        if remaining:
            fail("cyclic native control flow")
        initial = (start, False, None, initial_native_frame())
        pending = deque([initial])
        edges = {}
        dispatched = False
        while pending:
            state = pending.popleft()
            if state in edges:
                continue
            address, called, operation, frame = state
            instruction = instructions.get(address)
            if instruction is None:
                fail("control flow leaves the native function")
            name, operands = instruction.mnemonic, instruction.operands
            successors = []
            if name == "brk":
                if (len(operands) != 1 or operands[0].type != arm64_const.ARM64_OP_IMM
                        or operands[0].imm not in {8, 9, 10, 11, 12}):
                    fail("unrecognized native trap")
            elif name == "ret":
                if not called or (operands and instruction.reg_name(operands[0].reg) != "lr"):
                    fail("return without native runtime dispatch")
                if not safe_native_return(frame):
                    fail("unproved native return address or stack restoration")
            elif name in {"bl", "b"}:
                target = (operands[0].imm if len(operands) == 1
                          and operands[0].type == arm64_const.ARM64_OP_IMM else None)
                if target in dispatch_targets:
                    expected_operation = _HLE_NATIVE_IDS.get(str(record["symbol"]))
                    if called or expected_operation is None or operation != expected_operation:
                        fail("invalid native runtime operation")
                    dispatched = True
                    if name == "bl":
                        if frame[0][31] is None or frame[0][31][0] != "stack" or frame[0][31][1] % 16:
                            fail("unproved native call stack alignment")
                        successors.append((address + 4, True, None, native_call_frame(frame)))
                    elif not safe_native_return(frame):
                        fail("unproved native tail-call return address or stack restoration")
                elif name == "b" and target in instructions:
                    successors.append((int(target), called, operation, frame))
                else:
                    fail("call or branch outside the native runtime ABI")
            elif name.startswith("b.") or name in {"cbz", "cbnz", "tbz", "tbnz"}:
                target = operands[-1]
                if target.type != arm64_const.ARM64_OP_IMM or target.imm not in instructions:
                    fail("conditional branch leaves the native function")
                successors.extend(((int(target.imm), called, operation, frame),
                                   (address + 4, called, operation, frame)))
            else:
                if any(instruction.group(group) for group in
                       (CS_GRP_CALL, CS_GRP_JUMP, CS_GRP_RET, CS_GRP_INT, CS_GRP_IRET)):
                    fail("unsupported native control transfer")
                _, writes = instruction.regs_access()
                if any(instruction.reg_name(register) in {"w1", "x1"} for register in writes):
                    operation = None
                if (name == "mov" and len(operands) == 2
                        and operands[0].type == arm64_const.ARM64_OP_REG
                        and instruction.reg_name(operands[0].reg) == "w1"
                        and operands[1].type == arm64_const.ARM64_OP_IMM):
                    operation = int(operands[1].imm)
                successors.append((address + 4, called, operation, step_native_frame(instruction, frame)))
            edges[state] = successors
            pending.extend(successors)
        # Cycles cannot be accepted merely because a visited-state set terminates.
        indegrees = dict.fromkeys(edges, 0)
        for successors in edges.values():
            for successor in successors:
                indegrees[successor] += 1
        ready = deque(state for state, degree in indegrees.items() if degree == 0)
        completed = 0
        while ready:
            state = ready.popleft()
            completed += 1
            for successor in edges[state]:
                indegrees[successor] -= 1
                if indegrees[successor] == 0:
                    ready.append(successor)
        if completed != len(edges):
            fail("cyclic native control flow")
        counts["native_thunks_proved"] += 1
        counts["native_dispatch_thunks" if dispatched else "native_trap_thunks"] += 1
    return counts


def audit_prebuilt_linkage(plan_path: Path, libraries: Path, report_path: Path, *,
                           target: str, prove_native_boundary: bool = False) -> dict[str, Any]:
    """Audit AArch64 proof or original-name product DSOs without renaming bytes."""

    plan = read_json(plan_path)
    validate_thunk_plan(plan)
    expected_calls = 0
    observed_calls = 0
    native_counts = {"native_thunks_proved": 0, "native_trap_thunks": 0,
                     "native_dispatch_thunks": 0, "bundled_host_plt_overlaps": 0}
    for image in plan["libraries"]:
        if Path(image).name != image:
            raise InputError("SR_D2_LINK_AUDIT: library name is not a basename")
        candidates = {libraries / image, libraries / f"{_safe_name(image)}.so"}
        present = sorted(path for path in candidates if path.is_file())
        if not present:
            raise InputError(f"SR_D2_LINK_AUDIT: linked library is missing: {image}")
        if len(present) != 1:
            raise InputError(f"SR_D2_LINK_AUDIT: ambiguous linked library: {image}")
        linked = present[0]
        expected = {
            item["symbol"] for item in plan["trampolines"]
            if item["image"] == image and item["implementation"] == "direct_plt"
        }
        forbidden = {
            item["symbol"] for item in plan["trampolines"]
            if item["image"] == image and item["implementation"] == "native_runtime"
        }
        with linked.open("rb") as handle:
            elf = ELFFile(handle)
            if elf["e_machine"] != "EM_AARCH64" or elf["e_type"] != "ET_DYN":
                raise InputError(f"SR_D2_LINK_AUDIT: {linked.name} is not an AArch64 DSO")
            if any(segment["p_type"] == "PT_LOAD" and int(segment["p_align"]) < 16384
                   for segment in elf.iter_segments()):
                raise InputError(f"SR_D2_LINK_AUDIT: {linked.name} load alignment differs")
            dynsym = elf.get_section_by_name(".dynsym")
            if dynsym is None:
                raise InputError(f"SR_D2_LINK_AUDIT: {linked.name} has no dynamic symbols")
            if any(symbol.name.startswith("sr_thunk_") for symbol in dynsym.iter_symbols()):
                raise InputError(f"SR_D2_LINK_AUDIT: {linked.name} exports hidden thunks")
            plt_names: set[str] = set()
            for section in elf.iter_sections():
                if section.name not in {".rela.plt", ".rel.plt"}:
                    continue
                symbols = elf.get_section(section["sh_link"])
                plt_names.update(
                    symbols.get_symbol(relocation["r_info_sym"]).name
                    for relocation in section.iter_relocations()
                )
            if prove_native_boundary:
                proved = _prove_native_thunk_boundaries(elf, [
                    item for item in plan["trampolines"]
                    if item["image"] == image and item["implementation"] == "native_runtime"
                ])
                for key, count in proved.items():
                    native_counts[key] += count
        missing = expected - plt_names
        if missing:
            raise InputError(
                f"SR_D2_LINK_AUDIT: {linked.name} misses {len(missing)} own PLT calls"
            )
        if forbidden & plt_names and not prove_native_boundary:
            raise InputError(f"SR_D2_LINK_AUDIT: {linked.name} native imports gained GOT entries")
        native_counts["bundled_host_plt_overlaps"] += len(forbidden & plt_names)
        expected_calls += len(expected)
        observed_calls += len(expected & plt_names)
    report = {
        "schema": ("armport_sr_d2_prebuilt_link_audit_v2" if prove_native_boundary
                   else "armport_sr_d2_prebuilt_link_audit_v1"), "decision": "PASS",
        "target": target, "libraries": len(plan["libraries"]),
        "expected_direct_plt": expected_calls, "observed_direct_plt": observed_calls,
        "hidden_thunk_export_violations": 0, "native_runtime_plt_violations": 0,
        "load_alignment_violations": 0,
    }
    if prove_native_boundary:
        report.update(native_counts)
        report["native_boundary_policy"] = "linked_native_control_flow"
    write_json(report_path, report)
    return report


def load_thunk_plan(path: Path) -> dict[str, Any]:
    plan = read_json(path)
    validate_thunk_plan(plan)
    return plan


def generate_thunk_kit_from_paths(ledger_path: Path, output: Path, *, stub_mode: bool,
                                  ctype_path: Path | None = None,
                                  tolower_path: Path | None = None,
                                  owners: Mapping[str, str] | None = None) -> dict[str, Any]:
    inputs = ThunkDataInputs(
        None if ctype_path is None else ctype_path.read_bytes(),
        None if tolower_path is None else tolower_path.read_bytes(),
    )
    return generate_thunk_kit(load_boundary_ledger(ledger_path), output,
                              stub_mode=stub_mode, data_inputs=inputs, owners=owners)

"""SR-E1 ARM32 reference-trace generation, parsing, and gate logic.

The device shim is deliberately generated from the accepted SR-D1 boundary
ledger.  Assembly veneers preserve the ARM32 soft-float ABI without needing to
restate hundreds of C prototypes; generated metadata gives the logger the
parameter word layout and the small set of buffers whose extent is knowable at
the call boundary.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import struct
import subprocess
import time
from collections import Counter, defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Iterator, Mapping, Sequence

from elftools.elf.elffile import ELFFile

from .errors import InputError
from .io import stable_digest, write_json


TRACE_SCHEMA = "armport-sr-e1-reference-trace"
TRACE_SCHEMA_VERSION = 1
PLAN_SCHEMA = "armport-sr-e1-trace-plan"
PLAN_SCHEMA_VERSION = 1
HEADER = struct.Struct("<8sHHI32sQII")
RECORD = struct.Struct("<IHBBIQIBBHIIIQ")
BUFFER = struct.Struct("<BBHI32s")
RECORD_MAGIC = 0x31524553
RECORD_END = 0x444E4531
HEADER_MAGIC = b"SRE1TRC\0"
TRACE_CLASSES = frozenset({"HLE_DIRECT", "HLE_MARSHAL", "HLE_NATIVE", "INLINE"})
IMAGE_BITS = {"libMBExpMobile.so": 1, "libfmodex.so": 2}
EVENT_NAMES = {
    0xFFFFFFFF: "onCreate.enter",
    0xFFFFFFFE: "onCreate.exit",
    0xFFFFFFFD: "capture.error",
    0xFFFFFFFC: "capture.mark",
}
SCENARIO_NAMES = ("M1", "M2", "M3", "M4")
SCENARIO_ACTIONS = frozenset({"wait", "tap", "swipe", "keyevent"})
TRACE_POLICY_ALWAYS = "always"
TRACE_POLICY_SAMPLE = "sample"
TRACE_POLICY_PASSTHROUGH = "passthrough"
TRACE_SAMPLE_LIMIT = 8
_TRACE_ALWAYS_SYMBOLS = frozenset({
    "eglCreateContext", "eglCreateWindowSurface", "eglDestroyContext", "eglDestroySurface",
    "eglGetConfigAttrib", "eglGetConfigs", "eglGetDisplay", "eglInitialize", "eglMakeCurrent",
    "eglQuerySurface", "eglSwapBuffers", "eglTerminate",
})
_TRACE_NONLOCAL_SYMBOLS = frozenset({
    "__assert2", "abort", "exit", "siglongjmp", "sigsetjmp",
})


def _trace_policy(symbol: str) -> str:
    if symbol.startswith("gl") or symbol in _TRACE_NONLOCAL_SYMBOLS:
        return TRACE_POLICY_PASSTHROUGH
    if symbol in _TRACE_ALWAYS_SYMBOLS or symbol.startswith(("AInputQueue_", "AMotionEvent_", "AKeyEvent_")):
        return TRACE_POLICY_ALWAYS
    return TRACE_POLICY_SAMPLE


class TraceError(InputError):
    """A fail-closed SR-E1 trace or plan error."""


def validate_scenarios(config_or_path: Mapping[str, Any] | Path) -> dict[str, Any]:
    """Validate a scripted M1-M4 route before any device state is changed.

    Coordinates and timings are deliberately checked here rather than in the
    ADB loop.  This keeps a malformed route from force-stopping the game or
    leaving a partially populated capture directory.
    """
    if isinstance(config_or_path, Path):
        try:
            config = json.loads(config_or_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise TraceError(f"SR_E1_SCENARIOS_READ: {config_or_path}: {exc}") from exc
    else:
        config = dict(config_or_path)
    if config.get("schema") != "armport-sr-e1-scenarios" or config.get("schema_version") != 1:
        raise TraceError("SR_E1_SCENARIOS_SCHEMA: unsupported scenario file")
    package = config.get("package")
    component = config.get("component")
    remote_trace = config.get("remote_trace")
    if not isinstance(package, str) or not package or "." not in package:
        raise TraceError("SR_E1_SCENARIOS_PACKAGE: invalid package name")
    if not isinstance(component, str) or "/" not in component:
        raise TraceError("SR_E1_SCENARIOS_COMPONENT: invalid component")
    if not isinstance(remote_trace, str) or not remote_trace.startswith("/"):
        raise TraceError("SR_E1_SCENARIOS_TRACE: remote trace must be an absolute path")
    space = config.get("coordinate_space")
    if not isinstance(space, Mapping):
        raise TraceError("SR_E1_SCENARIOS_COORDINATES: coordinate_space is required")
    width, height = space.get("width"), space.get("height")
    if (isinstance(width, bool) or not isinstance(width, int) or width <= 0 or width > 10000 or
            isinstance(height, bool) or not isinstance(height, int) or height <= 0 or height > 10000):
        raise TraceError("SR_E1_SCENARIOS_COORDINATES: width/height must be bounded positive integers")
    scenarios = config.get("scenarios")
    if not isinstance(scenarios, Mapping):
        raise TraceError("SR_E1_SCENARIOS_ENTRIES: scenarios must be an object")
    if set(scenarios) != set(SCENARIO_NAMES):
        missing = sorted(set(SCENARIO_NAMES) - set(scenarios))
        extra = sorted(set(scenarios) - set(SCENARIO_NAMES))
        detail = f" missing={','.join(missing)}" if missing else ""
        detail += f" extra={','.join(extra)}" if extra else ""
        raise TraceError(f"SR_E1_SCENARIOS_ENTRIES: expected exactly M1-M4{detail}")

    counts: dict[str, int] = {}
    wait_seconds: dict[str, float] = {}
    for name in SCENARIO_NAMES:
        actions = scenarios[name]
        if not isinstance(actions, list) or not actions:
            raise TraceError(f"SR_E1_SCENARIO_ACTIONS: {name} must be a non-empty list")
        if len(actions) > 128:
            raise TraceError(f"SR_E1_SCENARIO_ACTIONS: {name} has too many actions")
        total_wait = 0.0
        for index, action in enumerate(actions):
            if not isinstance(action, Mapping):
                raise TraceError(f"SR_E1_SCENARIO_ACTION: {name}[{index}] is not an object")
            kind = action.get("action")
            if kind not in SCENARIO_ACTIONS:
                raise TraceError(f"SR_E1_SCENARIO_ACTION: {name}[{index}]: {kind}")
            if kind == "wait":
                seconds = action.get("seconds")
                if isinstance(seconds, bool) or not isinstance(seconds, (int, float)) or not math.isfinite(seconds) or seconds < 0 or seconds > 3600:
                    raise TraceError(f"SR_E1_SCENARIO_WAIT: {name}[{index}] has invalid seconds")
                total_wait += float(seconds)
            elif kind == "tap":
                _validate_coordinate(action, "x", width, name, index)
                _validate_coordinate(action, "y", height, name, index)
            elif kind == "swipe":
                for key, limit in (("x1", width), ("x2", width), ("y1", height), ("y2", height)):
                    _validate_coordinate(action, key, limit, name, index)
                duration = action.get("ms")
                if isinstance(duration, bool) or not isinstance(duration, int) or duration < 1 or duration > 120000:
                    raise TraceError(f"SR_E1_SCENARIO_SWIPE: {name}[{index}] has invalid ms")
            else:
                keycode = action.get("keycode")
                if isinstance(keycode, bool) or not isinstance(keycode, int) or keycode < 0 or keycode > _keyevent_max():
                    raise TraceError(f"SR_E1_SCENARIO_KEYEVENT: {name}[{index}] has invalid keycode")
        counts[name] = len(actions)
        wait_seconds[name] = total_wait
    if wait_seconds["M4"] < 60.0:
        raise TraceError("SR_E1_SCENARIO_M4: scripted wait time must be at least 60 seconds")
    return {
        "package": package,
        "component": component,
        "remote_trace": remote_trace,
        "coordinate_space": {"width": width, "height": height, "orientation": space.get("orientation", "")},
        "action_counts": counts,
        "wait_seconds": wait_seconds,
    }


def _keyevent_max() -> int:
    # Android keycodes are currently below 256; allow the complete documented
    # input range without baking a device/API-specific maximum into routes.
    return 0xFFFF


def _validate_coordinate(action: Mapping[str, Any], key: str, limit: int, scenario: str, index: int) -> None:
    value = action.get(key)
    if isinstance(value, bool) or not isinstance(value, int) or value < 0 or value >= limit:
        raise TraceError(f"SR_E1_SCENARIO_COORDINATE: {scenario}[{index}] has invalid {key}")


@dataclass(frozen=True)
class BufferRule:
    argument: int
    phase: str
    length_kind: str
    a: int = 0
    b: int = 0
    unit: int = 1
    wide: bool = False

    def as_record(self) -> dict[str, Any]:
        return {
            "argument": self.argument,
            "phase": self.phase,
            "length_kind": self.length_kind,
            "a": self.a,
            "b": self.b,
            "unit": self.unit,
            "wide": self.wide,
        }


def _load_ledger(path: Path) -> dict[str, Any]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise TraceError(f"SR_E1_LEDGER_READ: {path}: {exc}") from exc
    if data.get("schema") != "armport_sr_boundary_ledger_v1" or data.get("schema_version") != 1:
        raise TraceError("SR_E1_LEDGER_SCHEMA: unsupported boundary ledger")
    entries = data.get("entries")
    if not isinstance(entries, list) or not entries:
        raise TraceError("SR_E1_LEDGER_ENTRIES: boundary ledger has no entries")
    ledger_id = data.get("boundary_ledger_id")
    if not isinstance(ledger_id, str) or len(ledger_id) != 64:
        raise TraceError("SR_E1_LEDGER_ID: boundary ledger identity is missing")
    return data


def _parameter_words(classes: Sequence[str]) -> tuple[tuple[int, int], ...]:
    """Return (unified word offset, width) under AAPCS32 base PCS.

    Offsets 0..3 name r0..r3 and offsets >=4 name words at the incoming sp.
    The trace shim is softfp, as are the product ELFs.
    """

    register = 0
    stack = 4
    result: list[tuple[int, int]] = []
    for cls in classes:
        width = 2 if cls in {"f64_softfp", "int64", "uint64", "int64_pair"} else 1
        alignment = 2 if width == 2 else 1
        if register < 4:
            register = (register + alignment - 1) & -alignment
            if register + width <= 4:
                result.append((register, width))
                register += width
                continue
            register = 4
        stack = (stack + alignment - 1) & -alignment
        result.append((stack, width))
        stack += width
    return tuple(result)


def _result_words(return_class: str) -> int:
    return 2 if return_class in {"f64_softfp", "int64", "uint64", "int64_pair"} else 1


def _string_rule(entry: Mapping[str, Any], index: int, cls: str) -> BufferRule | None:
    if "nul_terminated" not in cls:
        return None
    prototype = str(entry.get("prototype", ""))
    wide = "wchar_t" in prototype
    if cls.startswith("gptr(in,"):
        phase = "pre"
    elif cls.startswith("gptr(out,"):
        phase = "post"
    else:
        # In/out strings are generally output arrays in this ledger.  Known
        # C string mutators get explicit pre-input rules below.
        phase = "post"
    return BufferRule(index, phase, "wstring" if wide else "cstring", wide=wide)


def _bytes(argument: int, phase: str, kind: str, a: int = 0, b: int = 0, unit: int = 1) -> BufferRule:
    return BufferRule(argument, phase, kind, a, b, unit)


# Extents below are API contracts, never guesses from pointed-to storage.  A
# pointer without a declared extent remains a scalar address in the trace.
_BUFFER_RULES: dict[str, tuple[BufferRule, ...]] = {
    "memchr": (_bytes(0, "pre", "arg", 2),),
    "memrchr": (_bytes(0, "pre", "arg", 2),),
    "memcmp": (_bytes(0, "pre", "arg", 2), _bytes(1, "pre", "arg", 2)),
    "memcpy": (_bytes(1, "pre", "arg", 2), _bytes(0, "post", "arg", 2)),
    "memmove": (_bytes(1, "pre", "arg", 2), _bytes(0, "post", "arg", 2)),
    "memset": (_bytes(0, "post", "arg", 2),),
    "memmem": (_bytes(0, "pre", "arg", 1), _bytes(2, "pre", "arg", 3)),
    "read": (_bytes(1, "post", "result_min_arg", 2),),
    "recv": (_bytes(1, "post", "result_min_arg", 2),),
    "write": (_bytes(1, "pre", "arg", 2),),
    "send": (_bytes(1, "pre", "arg", 2),),
    "fread": (_bytes(0, "post", "result_mul_arg", 1),),
    "fwrite": (_bytes(0, "pre", "arg_mul_arg", 1, 2),),
    "glBufferData": (_bytes(2, "pre", "arg", 1),),
    "glCompressedTexImage2D": (_bytes(7, "pre", "arg", 6),),
    "glDeleteBuffers": (_bytes(1, "pre", "arg", 0, unit=4),),
    "glDeleteFramebuffers": (_bytes(1, "pre", "arg", 0, unit=4),),
    "glDeleteRenderbuffers": (_bytes(1, "pre", "arg", 0, unit=4),),
    "glDeleteTextures": (_bytes(1, "pre", "arg", 0, unit=4),),
    "glGenBuffers": (_bytes(1, "post", "arg", 0, unit=4),),
    "glGenFramebuffers": (_bytes(1, "post", "arg", 0, unit=4),),
    "glGenRenderbuffers": (_bytes(1, "post", "arg", 0, unit=4),),
    "glGenTextures": (_bytes(1, "post", "arg", 0, unit=4),),
    "glUniform1iv": (_bytes(2, "pre", "arg", 1, unit=4),),
    "glUniform4fv": (_bytes(2, "pre", "arg", 1, unit=16),),
    "glUniformMatrix4fv": (_bytes(3, "pre", "arg", 1, unit=64),),
    "glGetProgramInfoLog": (_bytes(3, "post", "cstring"),),
    "glGetShaderInfoLog": (_bytes(3, "post", "cstring"),),
    "strerror_r": (_bytes(1, "post", "cstring"),),
}


_MUTATING_STRING_INPUTS: dict[str, tuple[int, ...]] = {
    "strcat": (0,), "strncat": (0,), "strlcat": (0,), "strtok": (0,), "strtok_r": (0,),
}


def _buffer_rules(entry: Mapping[str, Any]) -> tuple[BufferRule, ...]:
    symbol = str(entry["symbol"])
    rules: list[BufferRule] = list(_BUFFER_RULES.get(symbol, ()))
    explicit_args = {item.argument for item in rules}
    for index, parameter in enumerate(entry.get("parameters", [])):
        cls = str(parameter.get("class", ""))
        rule = _string_rule(entry, index, cls)
        if rule is not None and index not in explicit_args:
            rules.append(rule)
    for index in _MUTATING_STRING_INPUTS.get(symbol, ()):
        rules.append(BufferRule(index, "pre", "cstring"))
    # Deduplicate while retaining stable order.
    unique: dict[tuple[Any, ...], BufferRule] = {}
    for rule in rules:
        key = (rule.argument, rule.phase, rule.length_kind, rule.a, rule.b, rule.unit, rule.wide)
        unique[key] = rule
    return tuple(unique.values())


def _patchable_relocations(path: Path) -> tuple[set[str], int]:
    try:
        stream = path.open("rb")
    except OSError as exc:
        raise TraceError(f"SR_E1_IMAGE_READ: {path}: {exc}") from exc
    with stream:
        elf = ELFFile(stream)
        if elf.elfclass != 32 or elf.header.e_machine != "EM_ARM":
            raise TraceError(f"SR_E1_IMAGE_ABI: expected ELF32 ARM: {path}")
        symbols = elf.get_section_by_name(".dynsym")
        if symbols is None:
            raise TraceError(f"SR_E1_IMAGE_DYNSYM: missing .dynsym: {path}")
        names: set[str] = set()
        slots = 0
        for section in elf.iter_sections():
            if section.header.sh_type not in {"SHT_REL", "SHT_RELA"}:
                continue
            for relocation in section.iter_relocations():
                if relocation.entry.r_info_type not in {21, 22}:  # R_ARM_GLOB_DAT/JUMP_SLOT
                    continue
                name = symbols.get_symbol(relocation.entry.r_info_sym).name
                if name:
                    names.add(name)
                    slots += 1
        return names, slots


def build_trace_plan(ledger_path: Path, image_paths: Mapping[str, Path]) -> dict[str, Any]:
    ledger = _load_ledger(ledger_path)
    if set(image_paths) != set(IMAGE_BITS):
        raise TraceError("SR_E1_IMAGES: both exact product image paths are required")
    patchable: dict[str, set[str]] = {}
    relocation_slots: dict[str, int] = {}
    for image in IMAGE_BITS:
        patchable[image], relocation_slots[image] = _patchable_relocations(image_paths[image])
    selected = [
        entry for entry in ledger["entries"]
        if entry.get("kind") == "import" and entry.get("boundary_class") in TRACE_CLASSES
    ]
    selected.sort(key=lambda item: str(item["symbol"]))
    imports: list[dict[str, Any]] = []
    memberships = 0
    unreferenced: list[dict[str, str]] = []
    for entry in selected:
        ledger_images = sorted(entry.get("images", []))
        for image in ledger_images:
            if entry["symbol"] not in patchable[image]:
                unreferenced.append({"symbol": entry["symbol"], "image": image})
        images = [image for image in ledger_images if entry["symbol"] in patchable[image]]
        if not images:
            continue
        if not images or any(image not in IMAGE_BITS for image in images):
            raise TraceError(f"SR_E1_IMAGE: invalid importer set for {entry.get('symbol')}")
        classes = [str(item["class"]) for item in entry.get("parameters", [])]
        words = _parameter_words(classes)
        if len(classes) > 9 or any(offset + width > 32 for offset, width in words):
            raise TraceError(f"SR_E1_ABI_LIMIT: unsupported argument layout for {entry['symbol']}")
        memberships += len(images)
        imports.append({
            "index": len(imports),
            "symbol": entry["symbol"],
            "boundary_class": entry["boundary_class"],
            "images": images,
            "image_mask": sum(IMAGE_BITS[image] for image in images),
            "parameters": [
                {"class": cls, "word": words[arg][0], "width": words[arg][1]}
                for arg, cls in enumerate(classes)
            ],
            "return_class": entry["return_class"],
            "errno": entry["errno"],
            "buffers": [rule.as_record() for rule in _buffer_rules(entry)],
            "timestamp": entry["symbol"] == "eglSwapBuffers",
            "trace_policy": _trace_policy(str(entry["symbol"])),
            "sample_limit": 0 if _trace_policy(str(entry["symbol"])) == TRACE_POLICY_PASSTHROUGH else TRACE_SAMPLE_LIMIT,
        })
    traceable_symbols = {entry["symbol"] for entry in selected}
    expected_slots = sum(
        1
        for image in IMAGE_BITS
        for symbol in _iter_patchable_relocation_names(image_paths[image])
        if symbol in traceable_symbols
    )
    expected_interposed_slots = sum(
        1
        for image in IMAGE_BITS
        for symbol in _iter_patchable_relocation_names(image_paths[image])
        if symbol in traceable_symbols and _trace_policy(symbol) != TRACE_POLICY_PASSTHROUGH
    )
    if memberships + len(unreferenced) != 399:
        raise TraceError(
            f"SR_E1_LEDGER_MEMBERSHIP_COUNT: expected 399, found {memberships + len(unreferenced)}"
        )
    body = {
        "schema": PLAN_SCHEMA,
        "schema_version": PLAN_SCHEMA_VERSION,
        "trace_schema": TRACE_SCHEMA,
        "trace_schema_version": TRACE_SCHEMA_VERSION,
        "boundary_ledger_id": ledger["boundary_ledger_id"],
        "imports": imports,
        "summary": {
            "imports": len(imports),
            "image_memberships": memberships,
            "ledger_image_memberships": memberships + len(unreferenced),
            "unreferenced_image_memberships": len(unreferenced),
            "relocation_slots": expected_slots,
            "interposed_relocation_slots": expected_interposed_slots,
            "buffer_rules": sum(len(item["buffers"]) for item in imports),
            "timestamp_imports": sum(bool(item["timestamp"]) for item in imports),
            "always_imports": sum(item["trace_policy"] == TRACE_POLICY_ALWAYS for item in imports),
            "sampled_imports": sum(item["trace_policy"] == TRACE_POLICY_SAMPLE for item in imports),
            "passthrough_imports": sum(item["trace_policy"] == TRACE_POLICY_PASSTHROUGH for item in imports),
            "sample_limit": TRACE_SAMPLE_LIMIT,
        },
        "unreferenced_memberships": unreferenced,
    }
    body["trace_plan_id"] = stable_digest(body)
    return body


def _iter_patchable_relocation_names(path: Path) -> Iterator[str]:
    with path.open("rb") as stream:
        elf = ELFFile(stream)
        symbols = elf.get_section_by_name(".dynsym")
        assert symbols is not None
        for section in elf.iter_sections():
            if section.header.sh_type not in {"SHT_REL", "SHT_RELA"}:
                continue
            for relocation in section.iter_relocations():
                if relocation.entry.r_info_type in {21, 22}:
                    yield symbols.get_symbol(relocation.entry.r_info_sym).name


_LENGTH_KIND = {
    "cstring": 1, "wstring": 2, "arg": 3, "arg_mul_arg": 4,
    "result_min_arg": 5, "result_mul_arg": 6, "fixed": 7, "cstring_arg": 8,
    "result_nul": 9, "result_nul_min_arg": 10, "i32_pairs": 11,
}

# New capture artifacts only. Accepted E1 plans and their identities stay intact.
# API semantics, not product names or observed successful calls, select extents.
_REPLAY_CAPTURE_BUFFER_RULES = {
    "AConfiguration_getLanguage": (BufferRule(1, "post", "fixed", a=2),),
    "AConfiguration_getCountry": (BufferRule(1, "post", "fixed", a=2),),
    "strncpy": (BufferRule(1, "pre", "cstring_arg", a=2), BufferRule(0, "post", "arg", a=2)),
    # fread may modify a partial final element without returning that element.
    # Capture the whole caller-owned extent, including its unchanged tail.
    "fread": (BufferRule(0, "pre", "arg_mul_arg", a=1, b=2),
              BufferRule(0, "post", "arg_mul_arg", a=1, b=2)),
    "qsort": (BufferRule(0, "pre", "arg_mul_arg", a=1, b=2),
              BufferRule(0, "post", "arg_mul_arg", a=1, b=2)),
    # EGLint is a 32-bit guest value. Both snapshots preserve failure paths
    # where the query leaves the supplied output unchanged.
    "eglGetConfigAttrib": (BufferRule(3, "pre", "fixed", a=4), BufferRule(3, "post", "fixed", a=4)),
    "eglQuerySurface": (BufferRule(3, "pre", "fixed", a=4), BufferRule(3, "post", "fixed", a=4)),
    "pthread_cond_timedwait": (BufferRule(2, "pre", "fixed", a=8),),
    # Output-only token: comparing uninitialized caller storage as an input
    # would reject valid creation. A live semantic hook must qualify failure
    # paths and the token's typed lifetime; the bytes alone are not admission.
    "pthread_create": (BufferRule(0, "post", "fixed", a=4),),
    # Capture the written extent, including embedded NULs and the terminating
    # byte. snprintf(count=0) does not dereference its destination.
    "snprintf": (BufferRule(2, "pre", "cstring"), BufferRule(0, "post", "result_nul_min_arg", a=1)),
    "sprintf": (BufferRule(1, "pre", "cstring"), BufferRule(0, "post", "result_nul")),
    # EGL_NONE is a key sentinel; the same value in a value slot is not an end.
    "eglCreateWindowSurface": (BufferRule(3, "pre", "i32_pairs", a=0x38, b=0x30, unit=4),),
}
_REPLAY_CAPTURE_V3_SYMBOLS = frozenset({"pthread_create", "snprintf", "sprintf", "eglCreateWindowSurface"})
_REPLAY_CAPTURE_VARIADICS = {
    "__android_log_print": ("printf", 2), "snprintf": ("printf", 2),
    "sprintf": ("printf", 1), "sscanf": ("scanf", 1),
}


def replay_capture_parameters(entry: Mapping[str, Any], profile: Mapping[str, Any] | None) -> tuple[list[dict], dict | None]:
    """Exact versioned ABI projection. Expanded slots are NOT scalar admission."""
    classes = [p["class"] for p in entry["parameters"]]
    locations = _parameter_words(classes)
    parameters = [{"class": cls, "word": word, "width": width}
                  for cls, (word, width) in zip(classes, locations, strict=True)]
    if (not profile or profile.get("buffer_semantics") != "complete-region-api-v4" or
            entry["symbol"] not in profile.get("complete_symbols", ()) or
            entry["symbol"] not in _REPLAY_CAPTURE_VARIADICS):
        return parameters, None
    mode, format_argument = _REPLAY_CAPTURE_VARIADICS[entry["symbol"]]
    if (not parameters or parameters[-1]["class"] != f"varargs(c_format_arg_{format_argument})" or
            format_argument >= len(parameters) - 1):
        raise TraceError("SR_E2_CAPTURE_VARIADIC: declared C format ABI differs")
    first = parameters[-1]["word"]
    parameters = parameters[:-1] + [
        {"class": f"varargs(c_format_arg_{format_argument})", "word": word, "width": 1}
        for word in range(first, 24)]
    return parameters, {"mode": mode, "format_argument": format_argument, "first_word": first, "word_limit": 24}


def replay_capture_buffer_rules(entry: Mapping[str, Any], profile: Mapping[str, Any] | None) -> tuple[BufferRule, ...]:
    """Validate fresh policy against API semantics, not whatever buffers a plan claims.

    Earlier immutable v2 profiles retain their original rules for v3 additions.
    This projection does not admit providers or assert complete scenario capture.
    """
    rules = _buffer_rules(entry)
    if profile is None: return rules
    semantics = profile.get("buffer_semantics")
    if (profile.get("extent_semantics") != "typed-checked-v1" or profile.get("post_payloads") is not True or
            semantics not in {"complete-region-api-v2", "complete-region-api-v3", "complete-region-api-v4"}):
        raise TraceError("SR_E2_OVERLAY_BINDING: unsupported replay capture semantics")
    symbol = str(entry["symbol"])
    if symbol not in profile.get("complete_symbols", ()):
        return rules
    if semantics == "complete-region-api-v2" and symbol in _REPLAY_CAPTURE_V3_SYMBOLS:
        return rules
    return _REPLAY_CAPTURE_BUFFER_RULES.get(symbol, rules)


def _c_string(value: str) -> str:
    return json.dumps(value)


def write_trace_kit(ledger_path: Path, image_paths: Mapping[str, Path], output_dir: Path) -> dict[str, Any]:
    plan = build_trace_plan(ledger_path, image_paths)
    return _write_trace_plan_kit(plan, output_dir)


def write_replay_capture_kit(base_plan: Path, symbols: Sequence[str], output_dir: Path) -> dict[str, Any]:
    """Predeclare complete-call capture, never derive a cohort from successes.

    Policy and explicit API extents change; the guest ABI/digest schema does not.
    Complete byte payloads are recorded for every declared post-call buffer.
    This does not invent missing struct extents or claim object replay support.
    """
    import copy

    plan = copy.deepcopy(load_trace_plan(base_plan))
    names = sorted(set(symbols))
    imports = {m["symbol"]: m for m in plan["imports"]}
    if (not names or len(names) != len(symbols) or plan.get("replay_capture") or
            any(name not in imports or imports[name]["trace_policy"] == TRACE_POLICY_PASSTHROUGH for name in names)):
        raise TraceError("SR_E2_CAPTURE_PROFILE: unknown/duplicate/passthrough symbol or nested profile")
    if output_dir.exists():
        raise TraceError("SR_E2_CAPTURE_OUTPUT: fresh kit namespace required")
    plan["replay_capture"] = {"base_trace_plan_id": plan["trace_plan_id"],
                              "complete_symbols": names, "post_payloads": True,
                              "extent_semantics": "typed-checked-v1",
                              "buffer_semantics": "complete-region-api-v2"}
    if set(names) & _REPLAY_CAPTURE_V3_SYMBOLS:
        plan["replay_capture"]["buffer_semantics"] = "complete-region-api-v3"
    if set(names) & _REPLAY_CAPTURE_VARIADICS.keys():
        plan["replay_capture"]["buffer_semantics"] = "complete-region-api-v4"
    for name in names:
        imports[name]["trace_policy"] = TRACE_POLICY_ALWAYS
        imports[name]["sample_limit"] = 0
        if name in _REPLAY_CAPTURE_BUFFER_RULES:
            imports[name]["buffers"] = [r.as_record() for r in _REPLAY_CAPTURE_BUFFER_RULES[name]]
        parameters, variadic = replay_capture_parameters(imports[name], plan["replay_capture"])
        if variadic:
            imports[name]["parameters"] = parameters
            imports[name]["variadic"] = variadic
    plan["summary"]["buffer_rules"] = sum(len(m["buffers"]) for m in plan["imports"])
    for label, policy in (("always_imports", TRACE_POLICY_ALWAYS), ("sampled_imports", TRACE_POLICY_SAMPLE)):
        plan["summary"][label] = sum(m["trace_policy"] == policy for m in plan["imports"])
    plan["trace_plan_id"] = stable_digest({k: v for k, v in plan.items() if k != "trace_plan_id"})
    return _write_trace_plan_kit(plan, output_dir)


def write_format_capture_extension(base_plan: Path, output_dir: Path, *, entry_errno_seed: int) -> dict[str, Any]:
    """Fresh, complete format-call contract with an explicit shared entry input.

    Retain sampling and every unrelated contract from the immutable baseline.
    Legacy traces are never relabelled as complete format captures.
    """
    import copy
    if type(entry_errno_seed) is not int or not 0 <= entry_errno_seed <= 4095 or output_dir.exists():
        raise TraceError('SR_E2_FORMAT_EXTENSION: fresh output and valid explicit errno seed required')
    plan = copy.deepcopy(load_trace_plan(base_plan))
    old = plan.get('replay_capture', {})
    names = sorted(set(old.get('complete_symbols', ())) | {
        m['symbol'] for m in plan['imports'] if m['symbol'] in _REPLAY_CAPTURE_VARIADICS})
    plan['replay_capture'] = dict(base_trace_plan_id=plan['trace_plan_id'], complete_symbols=names,
        post_payloads=True, pre_format_payloads=True, entry_errno_seed=entry_errno_seed,
        extent_semantics='typed-checked-v1', buffer_semantics='complete-region-api-v4',
        sampling_semantics='baseline-v1',
        always_symbols=sorted(m['symbol'] for m in plan['imports'] if m['trace_policy'] == TRACE_POLICY_ALWAYS))
    for meta in plan['imports']:
        if meta['symbol'] not in names:
            continue
        if meta['symbol'] in _REPLAY_CAPTURE_BUFFER_RULES:
            meta['buffers'] = [rule.as_record() for rule in _REPLAY_CAPTURE_BUFFER_RULES[meta['symbol']]]
        original = meta
        if meta.get('variadic'):
            original = dict(meta, parameters=[p for p in meta['parameters'] if p['word'] < meta['variadic']['first_word']] +
                [dict(meta['parameters'][-1], word=meta['variadic']['first_word'])])
        parameters, variadic = replay_capture_parameters(original, plan['replay_capture'])
        if variadic:
            meta['parameters'], meta['variadic'] = parameters, variadic
    plan['summary']['buffer_rules'] = sum(len(m['buffers']) for m in plan['imports'])
    plan['trace_plan_id'] = stable_digest({k: v for k, v in plan.items() if k != 'trace_plan_id'})
    return _write_trace_plan_kit(plan, output_dir)


def _write_trace_plan_kit(plan: dict[str, Any], output_dir: Path) -> dict[str, Any]:
    output_dir.mkdir(parents=True, exist_ok=True)
    write_json(output_dir / "trace-plan.json", plan)
    imports = plan["imports"]
    assembly = [
        ".syntax unified", ".arch armv7-a", ".arm", ".text", ".align 2",
        ".extern sr_e1_before", ".extern sr_e1_after", "",
    ]
    for item in imports:
        name = f"sr_e1_wrap_{item['index']}"
        assembly.extend([
            f".global {name}", f".hidden {name}", f".type {name}, %function", f"{name}:",
            "    push {r0-r3, r12, lr}",
            f"    movw r0, #{item['index'] & 0xffff}",
            f"    movt r0, #{item['index'] >> 16}",
            "    mov r1, sp", "    add r2, sp, #24", "    bl sr_e1_before",
            "    str r0, [sp, #16]", "    ldmia sp, {r0-r3}", "    ldr r12, [sp, #16]",
            "    add sp, sp, #24", "    blx r12", "    push {r0-r3, r12, lr}",
            f"    movw r0, #{item['index'] & 0xffff}",
            f"    movt r0, #{item['index'] >> 16}",
            "    mov r1, sp", "    bl sr_e1_after", "    str r0, [sp, #20]", "    ldmia sp, {r0-r1}",
            "    ldr lr, [sp, #20]", "    add sp, sp, #24", "    bx lr",
            f".size {name}, .-{name}", "",
        ])
    (output_dir / "sr_e1_generated.S").write_text("\n".join(assembly), encoding="utf-8")

    c = [
        '#include "sr_e1_trace_internal.h"', "",
        f"const uint32_t sr_e1_meta_count = {len(imports)}u;",
        f"const uint32_t sr_e1_expected_memberships = {plan['summary']['image_memberships']}u;",
        f"const uint32_t sr_e1_expected_relocations = {plan['summary']['relocation_slots']}u;",
        f"const uint32_t sr_e1_expected_interposed_relocations = {plan['summary']['interposed_relocation_slots']}u;",
        "const uint8_t sr_e1_ledger_id[32] = {" + ",".join(
            f"0x{byte:02x}" for byte in bytes.fromhex(plan["boundary_ledger_id"])
        ) + "};", "",
    ]
    for item in imports:
        c.append(f"extern void sr_e1_wrap_{item['index']}(void); CHECK_WRAPPER(sr_e1_wrap_{item['index']});")
    c.extend(["", "const struct sr_e1_meta sr_e1_metas[] = {"])
    for item in imports:
        params = item["parameters"]
        offsets = ",".join(str(p["word"]) for p in params) or "0"
        widths = ",".join(str(p["width"]) for p in params) or "0"
        buffers = item["buffers"]
        rules = []
        for rule in buffers:
            phase = 1 if rule["phase"] == "pre" else 2
            rules.append("{%du,%du,%du,%du,%du,%du}" % (
                rule["argument"], phase, _LENGTH_KIND[rule["length_kind"]],
                rule["a"], rule["b"], rule["unit"],
            ))
        rules_text = ",".join(rules) or "{0}"
        policy = {
            TRACE_POLICY_ALWAYS: 1,
            TRACE_POLICY_SAMPLE: 2,
            TRACE_POLICY_PASSTHROUGH: 3,
        }[item["trace_policy"]]
        c.append(
            "  {%s,%su,%su,%su,%su,%su,%su,%su,{%s},{%s},{%s},(void *)&sr_e1_wrap_%s}," % (
                _c_string(item["symbol"]), item["image_mask"], len(params), len(buffers),
                1 if item["timestamp"] else 0, policy, item["sample_limit"],
                _result_words(item["return_class"]),
                offsets, widths, rules_text, item["index"],
            )
        )
        variadic = item.get("variadic")
        mode = {"printf": 1, "scanf": 2}[variadic["mode"]] if variadic else 0
        c[-1] = c[-1][:-2] + f',{mode}u,{variadic["format_argument"] if variadic else 0}u,' + \
            f'{variadic["first_word"] if variadic else 0}u' + "},"
    c.extend(["};", ""])
    c.append("const uint8_t sr_e1_result_types[] = {" + ",".join(
        str(1 if m["return_class"] in {"int32", "int64"} else
            2 if m["return_class"] in {"uint32", "uint64"} else 0)
        for m in imports) + "};\n")
    if plan.get("replay_capture"):
        c.append("const uint32_t sr_e1_payload_capture = 1u;\n")
        profile = plan['replay_capture']
        if profile.get('pre_format_payloads') is True:
            c.append('const uint32_t sr_e1_format_payload_capture = 1u;\n')
        if 'entry_errno_seed' in profile:
            seed = profile['entry_errno_seed']
            if type(seed) is not int or not 0 <= seed <= 4095:
                raise TraceError('SR_E2_FORMAT_EXTENSION: invalid entry errno seed')
            c.extend(['const uint32_t sr_e1_entry_errno_seed_enabled = 1u;',
                      f'const int32_t sr_e1_entry_errno_seed = {seed};'])
    (output_dir / "sr_e1_generated.c").write_text("\n".join(c), encoding="utf-8")
    return plan


def load_trace_plan(path: Path) -> dict[str, Any]:
    try:
        plan = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise TraceError(f"SR_E1_PLAN_READ: {path}: {exc}") from exc
    if plan.get("schema") != PLAN_SCHEMA or plan.get("schema_version") != PLAN_SCHEMA_VERSION:
        raise TraceError("SR_E1_PLAN_SCHEMA: unsupported trace plan")
    claimed = plan.get("trace_plan_id")
    body = {key: value for key, value in plan.items() if key != "trace_plan_id"}
    if claimed != stable_digest(body):
        raise TraceError("SR_E1_PLAN_ID: trace plan identity mismatch")
    return plan


def iter_trace(path: Path, plan: Mapping[str, Any]) -> Iterator[dict[str, Any]]:
    imports = plan["imports"]
    with path.open("rb") as stream:
        raw = stream.read(HEADER.size)
        if len(raw) != HEADER.size:
            raise TraceError(f"SR_E1_TRACE_HEADER: short header in {path}")
        magic, version, header_size, flags, ledger_id, start_ns, meta_count, reserved = HEADER.unpack(raw)
        if magic != HEADER_MAGIC or version != TRACE_SCHEMA_VERSION or header_size != HEADER.size:
            raise TraceError(f"SR_E1_TRACE_SCHEMA: unsupported trace in {path}")
        if flags or reserved or ledger_id.hex() != plan["boundary_ledger_id"] or meta_count != len(imports):
            raise TraceError(f"SR_E1_TRACE_BINDING: trace does not match its plan: {path}")
        while True:
            prefix = stream.read(RECORD.size)
            if not prefix:
                break
            if len(prefix) != RECORD.size:
                raise TraceError(f"SR_E1_TRACE_TRUNCATED: partial record prefix in {path}")
            (rec_magic, size, kind, rec_flags, thread, sequence, import_index, word_count,
             buffer_count, rec_reserved, result_lo, result_hi, err, timestamp) = RECORD.unpack(prefix)
            expected_size = RECORD.size + word_count * 4 + buffer_count * BUFFER.size + 4
            if rec_magic != RECORD_MAGIC or size != expected_size or rec_reserved or word_count > 24 or buffer_count > 16:
                raise TraceError(f"SR_E1_TRACE_RECORD: malformed record in {path}")
            body = stream.read(size - RECORD.size)
            if len(body) != size - RECORD.size or struct.unpack_from("<I", body, len(body) - 4)[0] != RECORD_END:
                raise TraceError(f"SR_E1_TRACE_TRUNCATED: incomplete record in {path}")
            words = list(struct.unpack_from(f"<{word_count}I", body, 0)) if word_count else []
            buffers = []
            offset = word_count * 4
            for _ in range(buffer_count):
                arg, phase, buf_flags, length, digest = BUFFER.unpack_from(body, offset)
                if phase not in (1, 2):
                    raise TraceError(f"SR_E1_TRACE_BUFFER: unknown buffer phase in {path}")
                buffers.append({
                    "argument": arg, "phase": "pre" if phase == 1 else "post",
                    "flags": buf_flags, "length": length, "sha256": digest.hex(),
                })
                offset += BUFFER.size
            if kind == 0:
                if import_index >= len(imports):
                    raise TraceError(f"SR_E1_TRACE_IMPORT: out-of-range import in {path}")
                meta = imports[import_index]
                expected_words = max((p["word"] + p["width"] for p in meta["parameters"]), default=0)
                if word_count != expected_words:
                    raise TraceError(f"SR_E1_TRACE_ARGUMENTS: argument word extent differs in {path}")
                if any(buffer["argument"] >= len(meta["parameters"]) for buffer in buffers):
                    raise TraceError(f"SR_E1_TRACE_BUFFER: out-of-range buffer argument in {path}")
                if len({(b["argument"], b["phase"]) for b in buffers}) != len(buffers):
                    raise TraceError(f"SR_E1_TRACE_BUFFER: duplicate buffer coordinate in {path}")
                arguments = []
                for parameter in meta["parameters"]:
                    pos = parameter["word"]
                    width = parameter["width"]
                    if pos + width > len(words):
                        raise TraceError(f"SR_E1_TRACE_ARGUMENTS: missing argument words in {path}")
                    arguments.append({"class": parameter["class"], "words": words[pos:pos + width]})
                name = meta["symbol"]
                return_class = meta["return_class"]
                if return_class == "void":
                    result = [0, 0]
                elif return_class in {"f64_softfp", "int64", "uint64", "int64_pair"}:
                    result = [result_lo, result_hi]
                else:
                    result = [result_lo, 0]
            elif kind == 1 and import_index in EVENT_NAMES:
                if word_count or buffer_count:
                    raise TraceError(f"SR_E1_TRACE_EVENT: event has call payload in {path}")
                name = EVENT_NAMES[import_index]
                arguments = []
                return_class = "event"
                result = [result_lo, result_hi]
            else:
                raise TraceError(f"SR_E1_TRACE_KIND: unknown record kind in {path}")
            yield {
                "kind": "call" if kind == 0 else "event", "name": name, "thread": thread,
                "sequence": sequence, "flags": rec_flags, "arguments": arguments,
                "buffers": buffers, "result": result, "return_class": return_class, "errno": err,
                "timestamp_ns": timestamp, "trace_start_ns": start_ns,
            }


def _pointer_class(cls: str) -> bool:
    return cls.startswith(("gptr(", "gfnptr(", "handle(", "struct("))


def _normalised_records(records: Iterable[dict[str, Any]]) -> dict[tuple[int, int], tuple[Any, ...]]:
    ordered = sorted(records, key=lambda item: (item["thread"], item["sequence"]))
    ordinals: dict[str, dict[int, int]] = defaultdict(dict)
    normalised: dict[tuple[int, int], tuple[Any, ...]] = {}
    for record in ordered:
        arguments = []
        buffered = {item["argument"] for item in record["buffers"]}
        for index, argument in enumerate(record["arguments"]):
            cls = argument["class"]
            words = argument["words"]
            value = words[0] if words else 0
            if _pointer_class(cls):
                if value == 0:
                    arguments.append((cls, "null"))
                elif index in buffered:
                    arguments.append((cls, "buffer"))
                else:
                    domain = ordinals[cls]
                    arguments.append((cls, domain.setdefault(value, len(domain) + 1)))
            else:
                arguments.append((cls, tuple(words)))
        result: Any = tuple(record["result"])
        return_class = record["return_class"]
        if record["kind"] == "call" and _pointer_class(return_class):
            value = record["result"][0]
            if value == 0:
                result = (return_class, "null")
            else:
                domain = ordinals["return:" + return_class]
                result = (return_class, domain.setdefault(value, len(domain) + 1))
        normalised[(record["thread"], record["sequence"])] = _record_semantics(
            record, arguments=arguments, result=result
        )
    return normalised


def _record_semantics(
    record: Mapping[str, Any], *, arguments: Any | None = None, result: Any | None = None,
) -> tuple[Any, ...]:
    return (
        record["name"], record["arguments"] if arguments is None else arguments,
        record["buffers"], record["result"] if result is None else result, record["errno"],
        # A swap timestamp is intentionally never a deterministic value.
        0 if record["name"] == "eglSwapBuffers" else record["timestamp_ns"],
    )


def inspect_trace(path: Path, plan: Mapping[str, Any]) -> dict[str, Any]:
    records = list(iter_trace(path, plan))
    calls = [record for record in records if record["kind"] == "call"]
    events = Counter(record["name"] for record in records if record["kind"] == "event")
    swaps = [record["timestamp_ns"] for record in calls if record["name"] == "eglSwapBuffers" and record["timestamp_ns"]]
    span = (max(swaps) - min(swaps)) / 1e9 if len(swaps) >= 2 else 0.0
    fps = (len(swaps) - 1) / span if span > 0 else 0.0
    return {
        "records": len(records), "calls": len(calls), "threads": len({record["thread"] for record in records}),
        "imports_observed": len({record["name"] for record in calls}), "swap_count": len(swaps),
        "swap_span_seconds": span, "reference_fps": fps, "events": dict(sorted(events.items())),
        "capture_errors": events.get("capture.error", 0) + sum(bool(record["flags"]) for record in records),
    }


def _compare_runs(first: Path, second: Path, plan: Mapping[str, Any]) -> dict[str, Any]:
    left_records = list(iter_trace(first, plan))
    right_records = list(iter_trace(second, plan))
    left = {(item["thread"], item["sequence"]): item for item in left_records}
    right = {(item["thread"], item["sequence"]): item for item in right_records}
    left_semantics = _normalised_records(left_records)
    right_semantics = _normalised_records(right_records)
    reasons: Counter[str] = Counter()
    names: set[str] = set()
    keys = set(left) | set(right)
    for thread, sequence in sorted(keys):
        a = left.get((thread, sequence))
        b = right.get((thread, sequence))
        if a is None or b is None:
            reasons["alignment"] += 1
            names.add((a or b)["name"])
        elif left_semantics[(thread, sequence)] != right_semantics[(thread, sequence)]:
            reasons["value"] += 1
            names.update((a["name"], b["name"]))
    return {
        "differing_records": sum(reasons.values()), "reason_counts": dict(sorted(reasons.items())),
        "imports": sorted(names),
    }


def reference_gate(plan_path: Path, run_roots: Sequence[Path], *,
                   required_scenarios: Sequence[str] = SCENARIO_NAMES) -> dict[str, Any]:
    """Gate two independently captured, predeclared reference scenario sets.

    Legacy callers keep the M1-M4 contract. V1 explicitly declares M1/M3/M4/M5;
    selecting a subset never closes the complete V1 card.
    """
    if len(run_roots) != 2:
        raise TraceError("SR_E1_GATE_RUNS: exactly two run roots are required")
    required_scenarios = tuple(required_scenarios)
    if (not required_scenarios or len(set(required_scenarios)) != len(required_scenarios) or
            any(name not in (*SCENARIO_NAMES, "M5") for name in required_scenarios)):
        raise TraceError("SR_E1_GATE_SCENARIOS: invalid predeclared scenario set")
    plan = load_trace_plan(plan_path)
    scenarios: dict[str, Any] = {}
    reasons: Counter[str] = Counter()
    nondeterminism: dict[str, Any] = {}
    for scenario in required_scenarios:
        paths = [root / f"{scenario}.trace" for root in run_roots]
        if any(not path.is_file() for path in paths):
            reasons[f"{scenario.lower()}_missing"] += 1
            continue
        inspections = [inspect_trace(path, plan) for path in paths]
        compare = _compare_runs(paths[0], paths[1], plan)
        scenarios[scenario] = {"runs": inspections, "nondeterminism": compare}
        nondeterminism[scenario] = compare
        for run_index, report in enumerate(inspections):
            if report["capture_errors"]:
                reasons[f"{scenario.lower()}_capture_error"] += report["capture_errors"]
            events = report["events"]
            if events.get("onCreate.enter") != 1 or events.get("onCreate.exit") != 1:
                reasons[f"{scenario.lower()}_lifecycle"] += 1
            if scenario == "M1" and report["threads"] < 2:
                reasons["m1_no_app_thread"] += 1
            if scenario in {"M2", "M3", "M4", "M5"} and report["swap_count"] < 1:
                reasons[f"{scenario.lower()}_no_swap"] += 1
            if scenario in {"M3", "M5"}:
                observed = _observed_names(paths[run_index], plan)
                if not observed.intersection({"AInputQueue_getEvent", "AInputQueue_finishEvent", "AMotionEvent_getAction"}):
                    reasons[f"{scenario.lower()}_no_input"] += 1
            if scenario == "M4" and report["swap_span_seconds"] < 60.0:
                reasons["m4_short"] += 1
            if scenario == "M5" and report["swap_span_seconds"] < 900.0:
                reasons["m5_short"] += 1
    decision = "PASS" if not reasons else "FAIL"
    return {
        "schema": "armport-sr-e1-reference-gate", "schema_version": 1, "decision": decision,
        "reason_counts": dict(sorted(reasons.items())), "scenarios": scenarios,
        "nondeterminism_set": nondeterminism,
    }


def _observed_names(path: Path, plan: Mapping[str, Any]) -> set[str]:
    return {record["name"] for record in iter_trace(path, plan) if record["kind"] == "call"}


def run_adb_capture(
    *, adb: str, apk: Path, scenarios_path: Path, output_dir: Path, install: bool = True,
    serial: str | None = None,
) -> dict[str, Any]:
    """Run one scripted M1-M4 capture set with an explicitly supplied adb."""
    config = json.loads(scenarios_path.read_text(encoding="utf-8"))
    validated = validate_scenarios(config)
    package = validated["package"]
    component = validated["component"]
    remote_trace = validated["remote_trace"]
    output_dir.mkdir(parents=True, exist_ok=False)

    def call(args: Sequence[str], *, stdout: Any = subprocess.PIPE) -> subprocess.CompletedProcess[Any]:
        command = [adb]
        if serial:
            command.extend(["-s", serial])
        command.extend(args)
        result = subprocess.run(command, stdout=stdout, stderr=subprocess.PIPE, check=False)
        if result.returncode:
            detail = result.stderr.decode("utf-8", "replace")[-400:] if isinstance(result.stderr, bytes) else str(result.stderr)[-400:]
            raise TraceError(f"SR_E1_ADB: {' '.join(args[:3])}: {detail.strip()}")
        return result

    if install:
        call(["install", "-r", str(apk)])
    summaries = {}
    for name in SCENARIO_NAMES:
        actions = config.get("scenarios", {}).get(name)
        call(["shell", "am", "force-stop", package])
        call(["shell", "rm", "-f", remote_trace])
        call(["shell", "am", "start", "-W", "-n", component])
        for action in actions:
            kind = action.get("action")
            if kind == "wait":
                time.sleep(float(action["seconds"]))
            elif kind == "tap":
                call(["shell", "input", "tap", str(action["x"]), str(action["y"])])
            elif kind == "swipe":
                call(["shell", "input", "swipe", *(str(action[key]) for key in ("x1", "y1", "x2", "y2", "ms"))])
            elif kind == "keyevent":
                call(["shell", "input", "keyevent", str(action["keycode"])])
            else:
                raise TraceError(f"SR_E1_SCENARIO_ACTION: {name}: {kind}")
        call(["shell", "am", "force-stop", package])
        destination = output_dir / f"{name}.trace"
        with destination.open("wb") as stream:
            call(["exec-out", "cat", remote_trace], stdout=stream)
        size = destination.stat().st_size
        with destination.open("rb") as stream:
            magic = stream.read(len(HEADER_MAGIC))
        if size < HEADER.size or magic != HEADER_MAGIC:
            raise TraceError(f"SR_E1_TRACE_CAPTURE: {name} returned an empty or invalid trace")
        summaries[name] = {"bytes": size, "actions": len(actions), "wait_seconds": validated["wait_seconds"][name]}
    write_json(output_dir / "capture-summary.json", {
        "schema": "armport-sr-e1-capture", "schema_version": 1,
        "package": package, "component": component, "serial": serial,
        "scenarios": summaries,
    })
    return summaries

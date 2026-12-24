"""Where libunity.so keeps the engine functions that C# calls by name.

Unity registers them with Mono from two parallel arrays, one of names and one of
addresses, in small functions that contain nothing else (ARM32, position-independent):

    ldr r5, [pc, #a]; ldr r4, [pc, #b]; add r5, pc, r5; add r4, pc, r4; loop
"""

from __future__ import annotations

import io
import re
import struct
from collections.abc import Collection
from dataclasses import dataclass

from elftools.elf.elffile import ELFFile

from .cil_imports import type_fields
from .dotnet_metadata import INVALID, Metadata

_CLASS_PREFIX = b"UnityEngine."
_SET_FRAME_LIMIT = "Application::set_targetFrameRate"
_GET_FRAME_LIMIT = "Application::get_targetFrameRate"
# The first returns the touch, so the address for it comes before the index; Unity 5's takes that address last.
_GET_TOUCH = "Input::GetTouch", "Input::INTERNAL_CALL_GetTouch"
_TOUCH_VECTORS = {"m_Position", "m_RawPosition", "m_PositionDelta"}
_REGISTRATION_WORDS = 24


class _Image:
    def __init__(self, data: bytes) -> None:
        elf = ELFFile(io.BytesIO(data))
        self.segments = [(item["p_vaddr"], item.data(), bool(item["p_flags"] & 1))
                         for item in elf.iter_segments() if item["p_type"] == "PT_LOAD"]

    def word(self, address: int) -> int:
        for start, data, _ in self.segments:
            if start <= address <= start + len(data) - 4:
                return int(struct.unpack_from("<I", data, address - start)[0])
        return 0

    def text(self, address: int) -> bytes:
        for start, data, _ in self.segments:
            if start <= address < start + len(data):
                return data[address - start:data.index(b"\0", address - start)]
        return b""

    def find(self, value: bytes) -> list[int]:
        found = []
        for start, data, _ in self.segments:
            at = data.find(value)
            while at >= 0:
                found.append(start + at)
                at = data.find(value, at + 1)
        return found

    def is_code(self, address: int) -> bool:
        return any(code and start <= address < start + len(data) for start, data, code in self.segments)


def _computed_addresses(image: _Image) -> dict[int, int]:
    """{instruction address: result} of every ``add rX, pc, rX`` whose rX was just loaded from a literal."""
    results = {}
    for start, data, code in image.segments:
        if not code:
            continue
        words = struct.unpack(f"<{len(data) // 4}I", data[:len(data) // 4 * 4])
        loaded: dict[int, tuple[int, int]] = {}
        for index, word in enumerate(words):
            if word & 0xFF7F0000 == 0xE51F0000:
                literal = index + 2 + (word & 0xFFF) // 4 * (1 if word & 0x800000 else -1)
                if 0 <= literal < len(words):
                    loaded[word >> 12 & 15] = index, words[literal]
            elif word & 0xFFFF0FF0 == 0xE08F0000:
                at, value = loaded.get(word & 15, (-_REGISTRATION_WORDS, 0))
                if index - at < _REGISTRATION_WORDS:
                    results[start + 4 * index] = (start + 4 * index + 8 + value) & 0xFFFFFFFF
    return results


def _registered(image: _Image, computed: dict[int, int], wanted: bytes) -> tuple[int, int] | None:
    entry = next((slot for name in image.find(wanted + b"\0")
                  for slot in image.find(struct.pack("<I", name)) if slot % 4 == 0), None)
    if entry is None:
        return None
    first = entry
    while image.text(image.word(first - 4)).startswith(_CLASS_PREFIX):
        first -= 4
    count = 0
    while image.text(image.word(first + 4 * count)).startswith(_CLASS_PREFIX):
        count += 1
    tables = set()
    for at, value in computed.items():
        if value != first:
            continue
        for near in range(at - 4 * _REGISTRATION_WORDS, at + 4 * _REGISTRATION_WORDS, 4):
            table = computed.get(near, first)
            if table != first and all(image.is_code(image.word(table + 4 * index)) for index in range(count)):
                tables.add((abs(near - at), table))
    if not tables:
        return None
    slot = min(tables)[1] + entry - first
    return slot, image.word(slot)


def engine_functions(data: bytes, names: Collection[str]) -> dict[str, tuple[int, int]]:
    """{name: (slot, function)} of those names, such as ``Input::GetTouch``, that this engine registers.

    ``slot`` holds the address of ``function``.
    """
    if not data:
        return {}
    image = _Image(data)
    computed = _computed_addresses(image)
    found = {name: _registered(image, computed, _CLASS_PREFIX + name.encode()) for name in names}
    return {name: place for name, place in found.items() if place is not None}


def frame_limit_slot(data: bytes) -> tuple[int, int, int] | None:
    """(slot, setter, getter) for ``Application.targetFrameRate``, or None if this engine differs.

    With the getter in the setter's slot, a game's request changes nothing, and
    the engine keeps its default of no limit of its own.
    """
    found = engine_functions(data, (_SET_FRAME_LIMIT, _GET_FRAME_LIMIT))
    if len(found) < 2:
        return None
    return *found[_SET_FRAME_LIMIT], found[_GET_FRAME_LIMIT][1]


@dataclass(frozen=True)
class TouchDrag:
    """What sr_unity_drag.c needs to know about one game's engine."""
    slot: int
    get_touch: int
    delta_time: int
    fixed_delta_time: int
    time: int
    position: int
    delta: int
    result_first: bool


def touch_drag(engine: bytes, assembly: bytes) -> TouchDrag | None:
    """Where this engine reports touches, from libunity.so and UnityEngine.dll."""
    clocks = ("Time::get_deltaTime", "Time::get_fixedDeltaTime", "Time::get_time")
    found = engine_functions(engine, (*_GET_TOUCH, *clocks))
    getter = next((name for name in _GET_TOUCH if name in found), None)
    fields = type_fields(assembly, "UnityEngine", "Touch")
    if getter is None or not all(name in found for name in clocks) or not {"m_Position", "m_PositionDelta"} <= set(fields):
        return None
    offsets, end = {}, 0
    for name in fields:  # Vector2 fields and four-byte numbers.
        offsets[name], end = end, end + (8 if name in _TOUCH_VECTORS else 4)
    return TouchDrag(*found[getter], *(found[name][1] for name in clocks), offsets["m_Position"],
                     offsets["m_PositionDelta"], getter == _GET_TOUCH[0])


ENGINE_ASSEMBLY = "assets/bin/Data/Managed/UnityEngine.dll"
_TEXT_TYPES = "GUI", "GUIStyle", "GUIText", "TextMesh", "TextGenerator"
# What draws or measures a text. Those for a cursor or a selection belong to texts that the player writes.
_TEXT_FUNCTION = re.compile(
    r"(?:GUI|GUIStyle)::(?:INTERNAL_CALL_)?(?:Internal_)?(?:Do(?:Label|Button|Toggle|Window|ModalWindow)|Draw2?|DrawPrefixLabel"
    r"|Calc(?:Size|SizeWithConstraints|Height|MinMaxWidth))|(?:GUIText|TextMesh)::[gs]et_text"
    r"|TextGenerator::(?:INTERNAL_CALL_)?Populate_Internal(?:_cpp)?")


@dataclass(frozen=True)
class TextFunction:
    """An engine function that sr_unity_text.c gives another text."""
    name: str
    slot: int
    function: int
    argument: int
    words: int
    kind: str  # "STRING", "CONTENT" (a GUIContent) or "RESULT" (the function returns the text)


def text_functions(engine: bytes, assembly: bytes) -> list[TextFunction]:
    """The functions of this engine that C# gives a text to draw, from libunity.so and UnityEngine.dll."""
    calls: dict[str, tuple[int, int, str]] = {}
    try:
        for name, static, parameters in Metadata(assembly).engine_methods(_TEXT_TYPES):
            if not _TEXT_FUNCTION.fullmatch(name) or "" in parameters:
                continue
            values = parameters if static else ["this", *parameters]
            text = next((value for value in values if value in ("string", "GUIContent")), None)
            if text is not None:
                calls[name] = values.index(text), len(values), "STRING" if text == "string" else "CONTENT"
            elif name.endswith("::get_text"):
                calls[name] = 0, len(values), "RESULT"
    except INVALID:
        return []
    found = engine_functions(engine, calls)
    return [TextFunction(name, *found[name], *call) for name, call in calls.items() if name in found]

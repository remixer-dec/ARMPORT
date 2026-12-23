"""Which engine or graphics API an APK's game uses, from its libraries."""

from __future__ import annotations

import re
from typing import Any

_UNREAL = re.compile(r"lib(?:UE[45]|Unreal(?:Engine3)?)\.so")
_OPENGL = frozenset({"libGLESv1_CM.so", "libGLESv2.so", "libGLESv3.so"})
ENGINE_NAMES = {"unity": "Unity", "unreal": "Unreal Engine", "opengl": "OpenGL ES"}


def detect_engine(libraries: list[dict[str, Any]], unity: dict[str, Any] | None) -> str | None:
    """A key of ``ENGINE_NAMES`` for the described libraries, or None."""

    if unity:
        return "unity"
    if any(_UNREAL.fullmatch(item["name"]) for item in libraries):
        return "unreal"
    if any(_OPENGL.intersection(item.get("needed", ())) for item in libraries):
        return "opengl"
    return None

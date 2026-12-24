"""What a Unity game's version and scripting runtime mean for porting it."""

from __future__ import annotations

import re
import zipfile
from typing import Any

from .apk_libraries import armv7_library_entries
from .mono_aot import LIBRARY as CSHARP_LIBRARY

_DATA = "assets/bin/Data/"
# The player's own data, newest layout first. Other data files, and libunity.so
# itself, also contain versions, but not necessarily the game's.
_VERSION_FILES = ("data.unity3d", "globalgamemanagers", "mainData")
_VERSION = re.compile(rb"(\d+\.\d+\.\d+[abfpx]\d+(?:c\d+)?)\0")
# Unity 3 and 4 for Android: what its Java code asks EGL for (see SrApkPackage.java).
_SETTINGS = _DATA + "settings.xml"
_SHALLOW_DEPTH = b'<bool name="24bit_depth">False</bool>'
_HEADER_BYTES = 128
_IL2CPP = "libil2cpp.so"
_MONO_VERSION = re.compile(rb"(\d+\.\d+(?:\.\d+)+)\0")
_MONO_AOT = b"Mono Ahead of Time compiler"
# Google Play has required 64-bit code in new games since August 2019.
_ARM64_EXPECTED = 2020
# Address space to keep for compiled C#: about twice the assemblies' size was measured.
_COMPILED_GROWTH, _COMPILED_FIXED = 3, 1024 * 1024


def csharp_assemblies(archive: zipfile.ZipFile) -> list[str]:
    """The archive entries of the game's C# assemblies, in name order."""

    return sorted(name for name in archive.namelist()
                  if name.startswith(_DATA + "Managed/") and name.endswith(".dll"))


def compiled_csharp(archive: zipfile.ZipFile, unity: dict[str, Any] | None) -> dict[str, Any] | None:
    """The library the pipeline will compile the game's C# into, described like one from the APK."""

    if not unity or not unity["ahead_of_time"]:
        return None
    size = sum(archive.getinfo(name).file_size for name in csharp_assemblies(archive))
    if not size:
        return None
    return {"name": CSHARP_LIBRARY, "size": size, "soname": CSHARP_LIBRARY, "needed": [unity["mono_library"]],
            "span": _COMPILED_GROWTH * size + _COMPILED_FIXED, "gl_uploads": [], "entry": None, "loader": False,
            "build": {"build": "mono-aot", "mono": unity["mono_library"]}}


def _version(archive: zipfile.ZipFile) -> str | None:
    present = set(archive.namelist())
    for name in _VERSION_FILES:
        for entry in (_DATA + name, _DATA + name + ".split0"):
            if entry in present:
                with archive.open(entry) as stream:
                    if found := _VERSION.search(stream.read(_HEADER_BYTES)):
                        return found[1].decode()
    return None


def _release(version: str | None) -> int:
    """The release year. Unity 6 numbers itself 6000 and so sorts after every year."""

    return int(version.split(".")[0]) if version else 0


def _mono(data: bytes) -> dict[str, Any]:
    # Mono's version string is stored next to its build description.
    marker = data.find(b" (tarball)")
    build = re.search(rb"\d+(?:\.\d+)+$", data[max(0, marker - 16):marker]) if marker >= 0 else None
    versions = [build[0]] if build else []
    if not versions:
        versions = [item for item in _MONO_VERSION.findall(data) if item.split(b".")[0] in (b"2", b"5", b"6")]
    return {"version": versions[0].decode() if versions else None, "ahead_of_time": _MONO_AOT in data}


def inspect_unity(archive: zipfile.ZipFile) -> dict[str, Any] | None:
    """Unity version, scripting runtime and porting route, or None for other games."""

    names = archive.namelist()
    libraries = armv7_library_entries(archive)
    if "libunity.so" not in libraries and not any(name.startswith(_DATA) for name in names):
        return None
    version = _version(archive)
    result: dict[str, Any] = {"version": version, "scripting": None, "mono_library": None,
                              "mono_version": None, "ahead_of_time": False,
                              "shallow_depth": _SETTINGS in names and _SHALLOW_DEPTH in archive.read(_SETTINGS)}
    # libmono.so, or libmonobdwgc-2.0.so and libmonosgen-2.0.so for newer runtimes.
    mono = next((name for name in libraries if re.fullmatch(r"libmono(?:bdwgc|sgen)?(?:-2\.0)?\.so", name)), None)
    if _IL2CPP in libraries:
        result["scripting"] = "il2cpp"
    elif mono:
        facts = _mono(archive.read(libraries[mono]))
        result.update(scripting="mono", mono_library=mono, mono_version=facts["version"],
                      ahead_of_time=facts["ahead_of_time"])
    return {**result, "notes": _notes(result)}


def _notes(facts: dict[str, Any]) -> list[str]:
    notes = []
    if _release(facts["version"]) >= _ARM64_EXPECTED:
        notes.append(
            f"Games made with Unity {facts['version']} are nearly always published with 64-bit libraries. "
            "This APK may be only the 32-bit part of the game; look for its arm64-v8a APK before translating."
        )
    if facts["scripting"] == "mono":
        reason = (
            f"The pipeline compiles it in advance as {CSHARP_LIBRARY}, on the phone and with the game's own Mono, "
            "and then translates it. One game of this kind runs translated so far."
            if facts["ahead_of_time"] else
            f"This game will not run: its {facts['mono_library']} has no ahead-of-time compiler, so that code cannot "
            "be translated in advance."
        )
        notes.append(f"This game's C# is normally compiled while the game runs. {reason}")
    elif facts["scripting"] == "il2cpp":
        notes.append(
            "This game's C# is already ARM code in libil2cpp.so, so it is translated like any other library. "
            "No game of this kind has been tried yet."
        )
    return notes

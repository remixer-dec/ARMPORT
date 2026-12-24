"""Fixes for faults of single games, by Android package name.

In ``game_fixes.json``, ``profile`` holds product profile settings. They are
always applied when a pipeline for that game is created, because the game is
hard to play without them; choices belong in the game options instead.
``languages`` are the ones the game offers, if its files have leftovers of more.
``translation_prefs`` are PlayerPrefs that select the language a translation
replaces, for saved games that already chose one.
"""

from __future__ import annotations

import json
import struct
import zipfile
from pathlib import Path
from typing import Any

from .errors import InputError


def package_name(manifest: bytes) -> str:
    """The ``package`` attribute of a compiled AndroidManifest.xml."""
    strings: list[str] = []
    at = struct.unpack_from("<H", manifest, 2)[0]
    while at < len(manifest):
        kind, header, size = struct.unpack_from("<HHI", manifest, at)
        if kind == 0x0001:  # The string pool.
            count, _, flags, start = struct.unpack_from("<IIII", manifest, at + 8)
            for offset in struct.unpack_from(f"<{count}I", manifest, at + header):
                strings.append(_string(manifest, at + start + offset, bool(flags & 0x100)))
        elif kind == 0x0102:  # The first element is <manifest>.
            first, width, count = struct.unpack_from("<HHH", manifest, at + header + 8)
            for index in range(count):
                _, name, text = struct.unpack_from("<III", manifest, at + header + first + width * index)
                if strings[name] == "package":
                    return strings[text]
            break
        at += size
    raise ValueError("no package name")


def _string(data: bytes, at: int, utf8: bool) -> str:
    if utf8:
        for _ in range(2):  # Length in characters, then in bytes.
            length, at = data[at], at + 1
            if length & 0x80:
                length, at = (length & 0x7F) << 8 | data[at], at + 1
        return data[at:at + length].decode(errors="replace")
    length, at = struct.unpack_from("<H", data, at)[0], at + 2
    if length & 0x8000:
        length, at = (length & 0x7FFF) << 16 | struct.unpack_from("<H", data, at)[0], at + 2
    return data[at:at + 2 * length].decode("utf-16-le", errors="replace")


def game_fixes(apk: Path) -> dict[str, Any]:
    """What is known about this game; empty for most."""
    known = json.loads(Path(__file__).with_name("game_fixes.json").read_text())
    try:
        with zipfile.ZipFile(apk) as archive:
            return dict(known.get(package_name(archive.read("AndroidManifest.xml")), {}))
    except KeyError:
        return {}
    except (ValueError, IndexError, struct.error, zipfile.BadZipFile) as error:
        raise InputError(f"SR_NEW_PIPELINE: the APK's manifest is unreadable: {error}") from error

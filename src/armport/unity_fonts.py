"""Give a Unity game's fonts the letters of another language.

Unity 4.0 and later draws letters while the game runs. It takes a letter that
the font lacks from the fonts the font names, and finds those among Android's
own, so naming the right ones is enough. If the font has only some letters of
a script, or has them as wide as Japanese ones, all of that script is hidden
in it, so that no word mixes two fonts. Older engines, and fonts made for
fixed letters, are pictures and cannot get new ones this way.
Imports nothing of ARMport, like the other modules of the text feature.
"""

from __future__ import annotations

import struct
import unicodedata
from collections.abc import Collection, Iterator

# Android's font family for the scripts of unicodedata.name().
SYSTEM_FONTS = {"LATIN": "Roboto", "CYRILLIC": "Roboto", "GREEK": "Roboto", "GEORGIAN": "Noto Sans Georgian",
                "ARMENIAN": "Noto Sans Armenian", "HEBREW": "Noto Sans Hebrew", "ARABIC": "Noto Naskh Arabic",
                "THAI": "Noto Sans Thai", "LAO": "Noto Sans Lao", "DEVANAGARI": "Noto Sans Devanagari",
                "BENGALI": "Noto Sans Bengali", "TAMIL": "Noto Sans Tamil", "KHMER": "Noto Sans Khmer",
                "HANGUL": "Noto Sans CJK JP", "HIRAGANA": "Noto Sans CJK JP", "KATAKANA": "Noto Sans CJK JP",
                "CJK": "Noto Sans CJK JP"}
_WIDE_SCRIPTS = ("HANGUL", "HIRAGANA", "KATAKANA", "CJK")
_DYNAMIC = -2  # m_ConvertCase of a font that is not a picture.
_SFNT = (b"\0\1\0\0", b"OTTO", b"true", b"ttcf")


def _script(char: str) -> str:
    return unicodedata.name(char, "").split(" ")[0]


def _padded(size: int) -> int:
    return size + (-size & 3)


def _font_data(data: bytes, at: int) -> tuple[int, int] | None:
    """Start and end of the font file inside a Font object."""
    for place in range(at, len(data) - 12, 4):
        if data[place + 4:place + 8] in _SFNT:
            size, = struct.unpack_from("<I", data, place)
            if 12 < size <= len(data) - place - 4:
                return place + 4, place + 4 + size
    return None


class _FontFile:
    def __init__(self, data: bytes) -> None:
        self.data = data
        count, = struct.unpack_from(">H", data, 4)
        self.tables = {data[12 + 16 * i:16 + 16 * i]: (12 + 16 * i, *struct.unpack_from(">II", data, 20 + 16 * i))
                       for i in range(count)}
        self.glyphs = dict(self._glyphs())

    def _glyphs(self) -> Iterator[tuple[int, int]]:
        """Character and glyph pairs of the Unicode table."""
        data, base = self.data, self.tables[b"cmap"][1]
        count, = struct.unpack_from(">H", data, base + 2)
        best, table = 0, 0
        for i in range(count):
            platform, encoding, offset = struct.unpack_from(">HHI", data, base + 4 + 8 * i)
            kind, = struct.unpack_from(">H", data, base + offset)
            rank = {4: 1, 12: 2}.get(kind, 0) * (platform == 0 or platform == 3 and encoding in (1, 10))
            if rank > best:
                best, table = rank, base + offset
        if best == 2:
            for i in range(struct.unpack_from(">I", data, table + 12)[0]):
                first, last, glyph = struct.unpack_from(">3I", data, table + 16 + 12 * i)
                yield from zip(range(first, last + 1), range(glyph, glyph + last - first + 1))
        elif best:
            double, = struct.unpack_from(">H", data, table + 6)
            for i in range(0, double, 2):
                last, = struct.unpack_from(">H", data, table + 14 + i)
                first, delta, offset = (struct.unpack_from(">H", data, table + 16 + double * n + i)[0] for n in (1, 2, 3))
                for char in range(first, min(last, 0xFFFE) + 1):
                    glyph = char
                    if offset:
                        at = table + 16 + 3 * double + i + offset + 2 * (char - first)
                        glyph, = struct.unpack_from(">H", data, at)
                    if glyph or not offset:
                        glyph = glyph + delta & 0xFFFF
                    if glyph:
                        yield char, glyph

    def is_wide(self, char: str) -> bool:
        """Whether ``char`` takes a full square, as in Japanese fonts."""
        units, = struct.unpack_from(">H", self.data, self.tables[b"head"][1] + 18)
        count, = struct.unpack_from(">H", self.data, self.tables[b"hhea"][1] + 34)
        at = self.tables[b"hmtx"][1] + 4 * min(self.glyphs[ord(char)], count - 1)
        return bool(struct.unpack_from(">H", self.data, at)[0] >= units * 0.95)

    def without(self, scripts: Collection[str]) -> bytes:
        """The font file with a new character table that lacks ``scripts``."""
        groups: list[list[int]] = []
        for char, glyph in sorted(self.glyphs.items()):
            if char > 0x7F and _script(chr(char)) in scripts:
                continue
            if groups and char == groups[-1][1] + 1 and glyph == groups[-1][2] + char - groups[-1][0]:
                groups[-1][1] = char
            else:
                groups.append([char, char, glyph])
        table = struct.pack(">HHHHIHHIII", 0, 1, 3, 10, 12, 12, 0, 16 + 12 * len(groups), 0, len(groups))
        table += b"".join(struct.pack(">3I", *group) for group in groups)
        result = bytearray(self.data) + bytes(-len(self.data) & 3)
        struct.pack_into(">II", result, self.tables[b"cmap"][0] + 8, len(result), len(table))
        return bytes(result + table)


def name(data: bytes) -> str:
    """The name of a Font object."""
    return data[4:4 + struct.unpack_from("<I", data, 0)[0]].decode("utf-8", "replace")


def with_letters(data: bytes, letters: Collection[str], *, wide: bool = False) -> tuple[bytes, set[str]]:
    """A Font object that shows ``letters``, and the ones it cannot show. ``wide``: Unity 5's object layout."""

    length, = struct.unpack_from("<I", data, 0)
    at = 4 + _padded(length)
    wanted = {char for char in letters if char.isalpha()}
    if struct.unpack_from("<i", data, at + (48 if wide else 20))[0] != _DYNAMIC:
        return data, {char for char in wanted if ord(char) > 0x7F}
    if not (place := _font_data(data, at)) or data[place[0]:place[0] + 4] == b"ttcf":
        return data, set()
    start, end = place
    font = _FontFile(data[start:end])
    if not font.glyphs:
        return data, set()
    scripts: dict[str, set[str]] = {}
    for char in wanted:
        scripts.setdefault(_script(char), set()).add(char)
    hidden, names, lost = set(), [], set()
    for script, chars in sorted(scripts.items()):
        known = {char for char in chars if ord(char) in font.glyphs}
        if known == chars and (script in _WIDE_SCRIPTS or not any(map(font.is_wide, known))):
            continue
        if script not in SYSTEM_FONTS:
            lost |= chars - known
            continue
        if SYSTEM_FONTS[script] not in names:
            names.append(SYSTEM_FONTS[script])
        if script not in (*_WIDE_SCRIPTS, "LATIN"):
            hidden.add(script)
    if not names:
        return data, lost
    file = font.without(hidden) if hidden else data[start:end]
    # Size, ascent and style, then the names.
    tail = _padded(end) + 12
    count, = struct.unpack_from("<I", data, tail)
    after = tail + 4
    for _ in range(count):
        after += 4 + _padded(struct.unpack_from("<I", data, after)[0])
    added = b"".join(struct.pack("<I", len(name)) + name.encode() + bytes(-len(name) & 3) for name in names)
    return (data[:start - 4] + struct.pack("<I", len(file)) + file + bytes(-len(file) & 3) + data[_padded(end):tail]
            + struct.pack("<I", count + len(names)) + data[tail + 4:after] + added + data[after:]), lost

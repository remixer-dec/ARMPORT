"""Fonts and right-to-left text of translated Unity games."""

from __future__ import annotations

import struct
import unicodedata
import unittest

from armport.unity_fonts import _FontFile, _font_data, name, with_letters
from armport.visual_text import displayed


def font_file(letters: str, *, wide: str = "") -> bytes:
    """The tables that decide which letters a font has and how wide they are."""
    codes = sorted(map(ord, letters))
    segments = [(code, code, i + 1 - code & 0xFFFF) for i, code in enumerate(codes)] + [(0xFFFF, 0xFFFF, 1)]
    count = len(segments)
    ends, starts, deltas = (b"".join(struct.pack(">H", item[i]) for item in segments) for i in (1, 0, 2))
    table = struct.pack(">7H", 4, 16 + 8 * count, 0, 2 * count, 0, 0, 0) + ends + bytes(2) + starts + deltas + bytes(2 * count)
    widths = struct.pack(">Hh", 500, 0) + b"".join(struct.pack(">Hh", 1000 if chr(code) in wide else 500, 0) for code in codes)
    tables = {b"cmap": struct.pack(">HHHHI", 0, 1, 3, 1, 12) + table, b"head": bytes(18) + struct.pack(">H", 1000) + bytes(34),
              b"hhea": bytes(34) + struct.pack(">H", len(codes) + 1), b"hmtx": widths}
    result, body = b"\0\1\0\0" + struct.pack(">4H", len(tables), 0, 0, 0), b""
    for tag, content in tables.items():
        result += tag + struct.pack(">3I", 0, 12 + 16 * len(tables) + len(body), len(content))
        body += content + bytes(-len(content) & 3)
    return result + body


def font(file: bytes, *names: str, case: int = -2, wide: bool = False) -> bytes:
    header = [0] * 13 if wide else [0] * 6
    header[-1] = case
    result = struct.pack("<I", 5) + b"title\0\0\0" + struct.pack(f"<{len(header)}i", *header) + bytes(8)
    result += struct.pack("<I", len(file)) + file + bytes(-len(file) & 3) + struct.pack("<ffiI", 16, 13, 0, len(names))
    for text in names:
        result += struct.pack("<I", len(text)) + text.encode() + bytes(-len(text) & 3)
    return result + bytes(8)


def letters_of(data: bytes) -> set[str]:
    start, end = _font_data(data, 12) or (0, 0)
    return set(map(chr, _FontFile(data[start:end]).glyphs))


class UnityFontTests(unittest.TestCase):
    def test_android_fonts_supply_missing_scripts(self) -> None:
        for wide in (False, True):
            original = font(font_file("ABПрив"), "Title", wide=wide)
            self.assertEqual(with_letters(original, "BA При", wide=wide), (original, set()))
            changed, lost = with_letters(original, "AПривіт", wide=wide)
            self.assertEqual((letters_of(changed), lost, name(changed)), (set("AB"), set(), "title"))
            self.assertTrue(changed.endswith(struct.pack("<ffiI", 16, 13, 0, 2) + struct.pack("<I", 5) + b"Title\0\0\0"
                                             + struct.pack("<I", 6) + b"Roboto\0\0" + bytes(8)))
            changed, _ = with_letters(original, "გამარჯობა", wide=wide)
            self.assertIn(b"Noto Sans Georgian", changed)
            self.assertEqual(letters_of(changed), set("ABПрив"))

    def test_letters_as_wide_as_japanese_ones_are_replaced(self) -> None:
        changed, _ = with_letters(font(font_file("Aдаあ", wide="даあ"), "Title"), "даあ")
        self.assertEqual(letters_of(changed), set("Aあ"))

    def test_a_picture_font_names_what_it_lacks(self) -> None:
        original = font(b"", case=0)
        self.assertEqual(with_letters(original, "Aдa!"), (original, {"д"}))


class VisualTextTests(unittest.TestCase):
    def test_other_scripts_stay_as_they_are(self) -> None:
        self.assertEqual(displayed("Привіт {0} (1)"), "Привіт {0} (1)")

    def test_hebrew_runs_from_right_to_left_around_other_text(self) -> None:
        self.assertEqual(displayed("שלום, {0} Unity 4 (כן)\\nאב"), "(ןכ) Unity 4 {0} ,םולש\\nבא")

    def test_tags_still_enclose_their_text(self) -> None:
        self.assertEqual(displayed("אב <b>גד</b>"), "<b>דג</b> בא")

    def test_arabic_letters_join(self) -> None:
        shown = displayed("سلام")
        self.assertEqual([unicodedata.name(char).removeprefix("ARABIC ") for char in shown],
                         ["LETTER MEEM ISOLATED FORM", "LIGATURE LAM WITH ALEF FINAL FORM", "LETTER SEEN INITIAL FORM"])


if __name__ == "__main__":
    unittest.main()

"""Arabic and Hebrew text for engines that draw letters one by one from left to right.

Imports nothing of ARMport, like the other modules of the text feature.
"""

from __future__ import annotations

import re
import unicodedata
from functools import cache

# Line breaks as games write them; placeholders and tags, which stay in one piece.
_BREAK = re.compile(r"(\r?\n|\\n|<br\s*/?>)")
_PIECE = re.compile(r"\{[^{}]*\}|%[-+0-9.]*[a-zA-Z]|</?\w[^<>]*>")
_JOINER = "‍"


@cache
def _forms() -> tuple[dict[tuple[str, str], str], dict[str, str]]:
    """The presentation form for (letter or ligature, position), and Arabic's lam-alef ligatures."""
    forms: dict[tuple[str, str], str] = {}
    for code in (*range(0xFE70, 0xFEFD), *range(0xFB50, 0xFBFF)):
        position, *letters = unicodedata.decomposition(chr(code)).split() or [""]
        text = "".join(chr(int(letter, 16)) for letter in letters)
        if position in ("<isolated>", "<final>", "<initial>", "<medial>") and (len(text) == 1 or text[0] == "ل"):
            forms.setdefault((text, position[1:-1]), chr(code))
    return forms, {text: text for text, _ in forms if len(text) == 2 and text[1] in "آأإا"}


def _joined(text: str) -> str:
    """``text`` with each Arabic letter in the form that its neighbours ask for."""
    forms, ligatures = _forms()
    units: list[str] = []
    for char in text:
        if units and units[-1] + char in ligatures:
            units[-1] += char
        else:
            units.append(char)
    letters = [i for i, unit in enumerate(units) if not unicodedata.combining(unit[0])]
    result = list(units)
    for place, i in enumerate(letters):
        before = units[letters[place - 1]] if place else ""
        after = units[letters[place + 1]] if place + 1 < len(letters) else ""
        joins_before = ((before, "initial") in forms or before in (_JOINER, "ـ")) and (units[i], "final") in forms
        joins_after = (units[i], "initial") in forms and ((after, "final") in forms or after in (_JOINER, "ـ"))
        position = {(True, True): "medial", (True, False): "final", (False, True): "initial"}.get(
            (joins_before, joins_after), "isolated")
        result[i] = forms.get((units[i], position), units[i])
    return "".join(result).replace(_JOINER, "")


def _rtl(char: str) -> bool:
    return unicodedata.bidirectional(char) in ("R", "AL")


def _line(text: str) -> str:
    units: list[tuple[str, bool]] = []  # Text and whether it reads from left to right.
    opened: list[int] = []
    at = 0
    while at < len(text):
        if piece := _PIECE.match(text, at):
            units.append((piece[0], False))
            if piece[0].startswith("</") and opened:  # The tags change places, so that they still enclose their text.
                first = opened.pop()
                units[first], units[-1] = units[-1], units[first]
            elif piece[0].startswith("<"):
                opened.append(len(units) - 1)
            at = piece.end()
            continue
        char = text[at]
        if unicodedata.combining(char) and units:
            units[-1] = units[-1][0] + char, units[-1][1]
        else:
            units.append((char, unicodedata.bidirectional(char) in ("L", "EN", "AN")))
        at += 1
    order: list[str] = []
    i = 0
    while i < len(units):
        end = i + 1
        if units[i][1]:  # Up to the last left-to-right unit before the next right-to-left letter.
            ahead = end
            while ahead < len(units) and not _rtl(units[ahead][0][0]):
                ahead += 1
                if units[ahead - 1][1]:
                    end = ahead
            order.append("".join(unit for unit, _ in units[i:end]))
        else:
            unit = units[i][0]
            order.append(_MIRRORED.get(unit, unit))
        i = end
    return "".join(reversed(order))


_MIRRORED = dict(zip("()[]{}<>«»（）［］｛｝＜＞【】「」『』《》〈〉", ")(][}{><»«）（］［｝｛＞＜】【」「』『》《〉〈"))


def displayed(text: str) -> str:
    """``text`` as such an engine must get it; unchanged without right-to-left letters."""
    if not any(map(_rtl, text)):
        return text
    return "".join(part if i % 2 else _line(_joined(part)) for i, part in enumerate(_BREAK.split(text)))

"""Which language a game's text is in, from its script and the names the game uses.

A guess for people who translate, never something the game depends on. Imports
nothing of ARMport, like the other modules of the text feature.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Collection, Sequence

NAMES = {"english": "en", "french": "fr", "german": "de", "italian": "it", "spanish": "es", "portuguese": "pt",
         "brazilian": "pt", "dutch": "nl", "polish": "pl", "russian": "ru", "ukrainian": "uk", "turkish": "tr",
         "czech": "cs", "swedish": "sv", "norwegian": "no", "danish": "da", "finnish": "fi", "hungarian": "hu",
         "greek": "el", "arabic": "ar", "hebrew": "he", "thai": "th", "vietnamese": "vi", "indonesian": "id",
         "hindi": "hi", "georgian": "ka", "armenian": "hy", "korean": "ko", "japanese": "ja", "chinese": "zh",
         "simplifiedchinese": "zh-Hans", "chinesesimplified": "zh-Hans", "traditionalchinese": "zh-Hant",
         "chinesetraditional": "zh-Hant"}
_SCRIPTS = (("ja", "\\u3040-\\u30ff"), ("ko", "\\u1100-\\u11ff\\uac00-\\ud7af"), ("uk", "іїєґІЇЄҐ"), ("ru", "\\u0400-\\u04ff"),
            ("el", "\\u0370-\\u03ff"), ("ar", "\\u0600-\\u06ff"), ("he", "\\u0590-\\u05ff"), ("th", "\\u0e00-\\u0e7f"),
            ("hi", "\\u0900-\\u097f"), ("ka", "\\u10a0-\\u10ff"), ("hy", "\\u0530-\\u058f"))
_PATTERNS = [(code, re.compile(f"[{letters}]")) for code, letters in _SCRIPTS]
_HAN = re.compile("[\\u3400-\\u9fff]+")
# Characters that one national encoding has and another lacks tell the Han users apart.
_ENCODINGS = (("ja", "shift_jis"), ("zh-Hans", "gb2312"), ("zh-Hant", "big5"))
# A game has whole translations: a language with a smaller share of its texts is a name in a list, or a loan.
_SHARE = 0.02


def named(name: str) -> str | None:
    """The language that a file or column is named after."""
    return NAMES.get(re.sub(r"[^a-z]", "", name.lower()))


def candidates(text: str) -> tuple[str, ...]:
    """The languages ``text`` may be in, likeliest first; empty for Latin letters, which do not tell."""
    for code, pattern in _PATTERNS:
        if pattern.search(text):
            return (code,)
    if han := "".join(_HAN.findall(text)):
        found = []
        for code, encoding in _ENCODINGS:
            try:
                han.encode(encoding)
                found.append(code)
            except UnicodeEncodeError:
                pass
        return tuple(found) or ("zh-Hans", "zh-Hant")
    return ()


def assign(texts: Sequence[tuple[str, object]], allowed: Collection[str] | None = None) -> list[str]:
    """A language for each (text, slot); unnamed Latin text counts as English. A slot is where games keep one language, such as
    the third text of a kind of object; its clear texts decide the ambiguous ones.

    ``allowed`` are the game's real languages: a text of another one gets "".
    """
    options = []
    for text, _ in texts:
        found = candidates(text)
        kept = tuple(code for code in found if allowed is None or code in allowed)
        options.append(("",) if found and not kept else kept)
    votes: dict[object, Counter[str]] = {}
    for (_, slot), found in zip(texts, options):
        if len(found) == 1 and found[0]:
            votes.setdefault(slot, Counter())[found[0]] += 1
    result, previous = [], ""
    for (_, slot), found in zip(texts, options):
        counts = votes.get(slot, Counter())
        code = max(found, key=lambda one: (counts[one], one == previous)) if found else "en"
        result.append(code)
        previous = code or previous
    total = Counter(result)
    return [code if not code or total[code] >= _SHARE * len(result) else "en" for code in result]

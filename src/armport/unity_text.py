"""Extract a Unity game's text into a CSV file and put translations back.

One row per distinct text of a place: a text asset, the scenes, or the string
literals of a C# assembly. The CSV has ``id``, ``place``, ``group`` (texts that
belong together: a key, an object or a C# method), ``language`` (a guess),
``source`` and ``likely`` (``no`` for single words that may be internal names);
every further column is a translation, and its empty cells keep the original.
The game keeps its texts: a language is a table that sr_unity_text.c uses when the
engine draws one, and changed data files with fonts that have its letters and the
texts of components that draw them without being told by C#. Uses only unity_assets.py,
unity_fonts.py, visual_text.py, text_languages.py and the dotnet modules, so
the feature stands on its own.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import re
import struct
import unicodedata
import zipfile
import zlib
from collections.abc import Callable, Collection, Iterable, Iterator
from pathlib import Path

from . import text_languages, unity_fonts
from .dotnet_strings import literal_users, literals
from .unity_assets import AssetObject, SerializedFile, UnityAssetError
from .visual_text import displayed

DATA = "assets/bin/Data/"
FIELDS = ("id", "place", "group", "language", "source", "likely")
_TEXT_ASSET, _TEXT_MESH, _SCRIPT, _FONT, _GUI_TEXT = 49, 102, 114, 128, 132
INDONESIAN = "id-ID"
_DRAWN_BY_ENGINE = bytes([_TEXT_MESH]), bytes([_GUI_TEXT])
_BLOCK = 64
_TABLE_MAGIC = 0x58545241  # "ARTX"
# Assemblies of the engine and of .NET itself.
_LIBRARIES = re.compile(r"(?:mscorlib|System|Mono|UnityEngine|UnityEditor|Boo|UnityScript|I18N|Unity)(?:\..*)?\.dll$")
_SPLIT = re.compile(r"(.*)\.split(\d+)$")
_NAME = re.compile(r"[A-Z0-9]+(?:_[A-Z0-9]+)+|[a-z0-9]+(?:[A-Z_][A-Za-z0-9]*)+|(?:[A-Z][a-z0-9]+){2,}|_\w+|\w+_\w+|[0-9a-fA-F]{16,}")
_CODE = re.compile(r"[{}\\<>|]|://|^[(\[]|^[\w.$-]*[/=;][\w./$=;-]*$|^\w+(?:\.\w+)+$|^%|^\w+\(")
_FIELD = re.compile(r'\s*"?([\w .-]{1,80}?)"?\s*(?:=|\t|;)\s*"?(.*?)"?;?\s*$')
_KEY = re.compile(r"[A-Za-z][\w.-]*")

# Start, end, key, value, encoder, group and language.
Segment = tuple[int, int, str, str, Callable[[str], str], str, str]
# Takes place, key, text, group, language and slot (see text_languages); returns the new text or None.
Translate = Callable[[str, str, str, str, str, object], str | None]


def _plain(text: str) -> str:
    return text


def _likely(text: str) -> bool | None:
    """Whether players see the text; None if it is certainly internal."""

    letters = [c for c in text if c.isalpha()]
    if not letters or _NAME.fullmatch(text.strip()):
        return None
    if any(ord(c) > 0x24f for c in letters):
        return True
    if _CODE.search(text):
        return None
    words = re.findall(r"[^\W\d_]{2,}", text)
    if len(words) > 1:
        return True
    return False if words and text.strip()[:1].isupper() else None


def _segments(text: str) -> Iterator[Segment]:
    """The replaceable parts of a text asset: (start, end, key, value, encoder)."""

    head = text.lstrip("﻿ \r\n\t")[:64]
    if head.startswith("info face=") or "\0" in text:
        return  # A bitmap font description, or binary data.
    if head.startswith("<"):
        for i, match in enumerate(re.finditer(r">([^<>]*[^<>\s][^<>]*)<", text)):
            yield match.start(1), match.end(1), str(i), match[1], _plain, "", ""
        return
    if head[:1] in ("{", "["):
        for i, match in enumerate(re.finditer(r'"(?:[^"\\]|\\.)*"(?!\s*:)', text)):
            try:
                value = json.loads(match[0])
            except ValueError:
                continue
            yield match.start(), match.end(), str(i), value, lambda new: json.dumps(new, ensure_ascii=False), "", ""
        return
    if columns := _table(head.split("\n")[0], text):
        yield from _cells(text, *columns)
        return
    at, previous = 0, ""
    for number, line in enumerate(text.splitlines(keepends=True), 1):
        body = line.rstrip("\r\n")
        match = _FIELD.match(body)
        if match and match[2] and _KEY.fullmatch(match[1]):
            yield at + match.start(2), at + match.end(2), match[1], match[2], _plain, match[1], ""
        elif body.strip() and not body.startswith("//"):
            key = previous if _NAME.fullmatch(previous) else str(number)
            yield at, at + len(body), key, body, _plain, key, ""
        previous = body.strip()
        at += len(line)


def _table(first: str, text: str) -> tuple[str, dict[int, str]] | None:
    """Separator and language columns if the first line of ``text`` names languages."""

    if first not in text.split("\n", 1)[0]:
        return None
    for separator in "\t|;,":
        cells = text.split("\n", 1)[0].rstrip("\r").split(separator)
        languages = {i: code for i, cell in enumerate(cells) if (code := text_languages.named(cell.strip('" ')))}
        if len(languages) > 1:
            return separator, languages
    return None


def _cells(text: str, separator: str, languages: dict[int, str]) -> Iterator[Segment]:
    key_column = next(i for i in range(len(languages) + 1) if i not in languages)
    at = 0
    for number, line in enumerate(text.splitlines(keepends=True)):
        body = line.rstrip("\r\n")
        cells = next(csv.reader([body], delimiter=separator)) if separator in ",;" and '"' in body else body.split(separator)
        plain = cells == body.split(separator)
        key, start = "", at
        if number and plain:  # A quoted cell may hold separators; its row stays as it is.
            key = next((cell for cell in cells[key_column:] if cell.strip()), str(number))
        for i, cell in enumerate(cells if key else ()):
            if i in languages and cell.strip():
                yield start, start + len(cell), f"{key}.{languages[i]}", cell, _plain, key, languages[i]
            start += len(cell) + 1
        at += len(line)


def _string(data: bytes, at: int) -> tuple[bytes, int] | None:
    """The length-prefixed, padded string at ``at`` and its end."""

    if at + 4 > len(data):
        return None
    length, = struct.unpack_from("<I", data, at)
    end = at + 4 + length
    if end > len(data):
        return None
    return data[at + 4:end], end + (-length & 3)


def _packed(value: bytes) -> bytes:
    return struct.pack("<I", len(value)) + value + bytes(-len(value) & 3)


def _component_strings(data: bytes) -> Iterator[tuple[int, int, str]]:
    """Texts among a component's fields, whose types the build left out."""

    at = 0
    while at + 4 <= len(data):
        found = _string(data, at)
        if found and len(found[0]) > 1 and not any(data[at + 4 + len(found[0]):found[1]]):
            try:
                text = found[0].decode()
            except UnicodeDecodeError:
                text = "\0"
            if all(c.isprintable() or c in "\r\n\t" for c in text):
                yield at, found[1], text
                at = found[1]
                continue
        at += 4


def _component_text(data: bytes, class_id: int, wide: bool) -> Iterator[tuple[int, int, str]]:
    """The text of a TextMesh or GUIText, which starts after its fixed fields."""

    at = (12 if wide else 8) + (4 if class_id == _GUI_TEXT else 0)
    if (found := _string(data, at)) and found[0]:
        try:
            yield at, found[1], found[0].decode()
        except UnicodeDecodeError:
            pass


class GameText:
    """The texts of one game's APK."""

    def __init__(self, archive: zipfile.ZipFile) -> None:
        self.archive = archive
        self.unshown: dict[str, str] = {}
        self._letters: set[str] = set()
        self.files: dict[str, list[str]] = {}
        self.assemblies: list[str] = []
        parts: dict[str, list[tuple[int, str]]] = {}
        for name in archive.namelist():
            if not name.startswith(DATA):
                continue
            if name.endswith(".dll"):
                if not _LIBRARIES.match(name.rpartition("/")[2]):
                    self.assemblies.append(name)
                continue
            split = _SPLIT.fullmatch(name)
            parts.setdefault(split[1] if split else name, []).append((int(split[2]) if split else 0, name))
        self.files = {name: [entry for _, entry in sorted(values)] for name, values in sorted(parts.items())}
        self.compressed = f"{DATA}data.unity3d" in self.files

    def _objects(self) -> Iterator[tuple[str, SerializedFile, list[AssetObject]]]:
        for name, entries in self.files.items():
            if name.endswith((".resS", ".resource", ".xml", ".png")):
                continue
            try:
                parsed = SerializedFile(b"".join(self.archive.read(entry) for entry in entries))
            except UnityAssetError:
                continue
            objects = [item for item in parsed.objects if item.class_id in (_TEXT_ASSET, _TEXT_MESH, _SCRIPT, _FONT, _GUI_TEXT)]
            if objects and parsed.order == "<":
                yield name, parsed, objects

    def _changes(self, translate: Translate) -> Iterator[tuple[list[str], bytes]]:
        """Archive entries with new content."""

        number = 0
        for name, parsed, objects in self._objects():
            changed: dict[int, bytes] = {}
            for item in objects:
                if item.class_id == _TEXT_ASSET:
                    result = self._text_asset(item.data, translate)
                elif item.class_id == _FONT:
                    result, lost = unity_fonts.with_letters(item.data, self._letters, wide=parsed.format >= 14)
                    if lost:
                        self.unshown[unity_fonts.name(item.data)] = "".join(sorted(lost))
                else:
                    number += 1
                    wide = parsed.format >= 14
                    if item.class_id == _SCRIPT:
                        # The object it belongs to, whether it is on, and its script.
                        found, kind = _component_strings(item.data), item.data[16:28] if wide else item.data[12:20]
                    else:
                        found, kind = _component_text(item.data, item.class_id, wide), bytes([item.class_id])
                    result, last = bytearray(), 0
                    for index, (start, end, text) in enumerate(found):
                        slot = name if item.class_id == _SCRIPT else "", kind, index
                        if (new := translate("scenes", "", text, f"object {number}", "", slot)) is not None:
                            result += item.data[last:start] + _packed(new.encode())
                            last = end
                    result += item.data[last:]
                if bytes(result) != item.data:
                    changed[item.path_id] = bytes(result)
            if changed:
                yield self.files[name], parsed.rebuilt(changed)
        for name in self.assemblies:
            data = self.archive.read(name)
            place = "code/" + name.rpartition("/")[2].removesuffix(".dll")
            users, texts = literal_users(data), dict(literals(data))
            for position in [*users, *(texts.keys() - users.keys())]:
                if position in texts:
                    method = users.get(position, [""])[0]
                    translate(place, "", texts[position], method, "", (place, method))

    def _text_asset(self, data: bytes, translate: Translate) -> bytes:
        name = _string(data, 0)
        script = _string(data, name[1]) if name else None
        if not name or not script:
            return data
        try:
            text = script[0].decode("utf-8")
        except UnicodeDecodeError:
            return data
        title, result, last = name[0].decode("utf-8", "replace"), [], 0
        place, own = f"text/{title}", text_languages.named(title) or ""
        for start, end, key, value, encode, group, language in _segments(text):
            if (new := translate(place, key, value, group, language or own, place)) is not None:
                result += [text[last:start], encode(new)]
                last = end
        if not result:
            return data
        return data[:name[1]] + _packed("".join(result + [text[last:]]).encode()) + data[script[1]:]

    def rows(self, languages: Collection[str] | None = None) -> list[dict[str, str]]:
        """The texts, one row per id, with the languages of a group next to each other.

        ``languages`` are the ones the game really has; texts of others are left out.
        """

        found: dict[str, dict[str, str]] = {}
        slots: dict[str, object] = {}

        def note(place: str, key: str, text: str, group: str, language: str, slot: object) -> None:
            likely, name = _likely(text), _id(place, key, text)
            if likely is not None and name not in found:
                found[name] = {"id": name, "place": place, "group": group, "language": language, "source": text,
                               "likely": "yes" if likely else "no"}
                slots[name] = slot

        for _ in self._changes(note):
            pass
        open_rows = [row for row in found.values() if not row["language"]]
        for row, language in zip(open_rows, text_languages.assign(
                [(row["source"], slots[row["id"]]) for row in open_rows], languages)):
            row["language"] = language
        rows = [row for row in found.values() if row["language"] and (languages is None or row["language"] in languages)]
        order: dict[tuple[str, str], int] = {}
        return sorted(rows, key=lambda row: order.setdefault((_family(row["place"]), row["group"]), len(order)))

    def translated(self, texts: dict[str, str]) -> tuple[dict[str, bytes], dict[str, str]]:
        """What ``texts`` by id change: new content by archive entry, and the texts to draw by the game's own.

        ``unshown`` then has the letters that some fonts lack.
        """

        texts = {name: displayed(text) for name, text in texts.items()}
        self.unshown, self._letters = {}, set().union(*texts.values())
        used: set[str] = set()
        drawn: dict[str, str] = {}

        def translate(place: str, key: str, text: str, group: str, language: str, slot: object) -> str | None:
            name = _id(place, key, text)
            if name not in texts:
                return None
            used.add(name)
            # The engine draws these components by itself, so only their data can change.
            if isinstance(slot, tuple) and slot[1] in _DRAWN_BY_ENGINE:
                return texts[name]
            drawn.setdefault(text, texts[name])
            if "\\n" in text:  # Games turn this into a line break.
                drawn.setdefault(text.replace("\\n", "\n"), texts[name].replace("\\n", "\n"))
            return None

        result: dict[str, bytes] = {}
        for entries, data in self._changes(translate):
            split = _SPLIT.fullmatch(entries[0])
            if not split:
                result[entries[0]] = data
                continue
            size = self.archive.getinfo(entries[0]).file_size
            # The language is mounted over the game, which must not find an old last part.
            data = data.ljust((len(entries) - 1) * size + 1, b"\0")
            result.update({f"{split[1]}.split{i}": data[at:at + size] for i, at in enumerate(range(0, len(data), size))})
        if unknown := sorted(set(texts) - used):
            raise UnityAssetError(f"the translations belong to another version of the game: {', '.join(unknown[:3])}")
        return result, drawn


def text_table(drawn: dict[str, str]) -> bytes:
    """The file that sr_unity_words.c reads."""

    entries = [(source.encode("utf-16-le"), text.encode("utf-16-le")) for source, text in drawn.items() if source]
    entries = [entry for entry in entries if max(map(len, entry)) < 1 << 17]
    leftwards = any(unicodedata.bidirectional(char) in ("R", "AL") for text in drawn.values() for char in text)
    return struct.pack("<3I", _TABLE_MAGIC, leftwards, len(entries)) + b"".join(
        struct.pack("<2H", len(source) // 2, len(text) // 2) + source + text for source, text in entries)


def _id(place: str, key: str, text: str) -> str:
    return f"{place}#{key + '-' if key else ''}{hashlib.sha1(text.encode()).hexdigest()[:10]}"


def _family(place: str) -> str:
    """The same for assets that hold one language each."""
    return "text/*" if place.startswith("text/") and text_languages.named(place[5:]) else place


def extract_csv(apk: Path, languages: Collection[str] | None = None) -> bytes:
    """The game's texts as a UTF-8 CSV file, with one empty translation column."""

    with zipfile.ZipFile(apk) as archive:
        game = GameText(archive)
        rows = game.rows(languages)
        if not rows:
            raise UnityAssetError("this game keeps its data in a compressed archive, which is not supported yet"
                                  if game.compressed else "no text was found in this game")
    stream = io.StringIO()
    writer = csv.DictWriter(stream, [*FIELDS, "translation"], restval="")
    writer.writeheader()
    writer.writerows(rows)
    return stream.getvalue().encode("utf-8-sig")


def read_translations(data: bytes) -> dict[str, dict[str, str]]:
    """The filled translations of each language column of a CSV file, by id."""

    try:
        header, *values = csv.reader(io.StringIO(data.decode("utf-8-sig"), newline=""))
        # Indonesian's code is also the name of the first column.
        header = [INDONESIAN if name == "id" and number else name for number, name in enumerate(header)]
        rows = [dict(zip(header, value)) for value in values if value]
    except (ValueError, csv.Error) as error:
        raise UnityAssetError("the translations are not a UTF-8 CSV file") from error
    if not rows or "id" not in rows[0]:
        raise UnityAssetError("the translations have no id column")
    languages = [name for name in rows[0] if name and name not in (*FIELDS, "max_length")]
    result = {name: {row["id"]: row[name] for row in rows if row.get("id") and row.get(name)} for name in languages}
    return {name: texts for name, texts in result.items() if texts}


def _changed_file(name: str, old: bytes, new: bytes) -> bytes:
    """``new`` as StartSettings.java reads it: name, size, CRC-32, then parts of ``old`` (length, offset) or new
    bytes (length, -1, bytes)."""

    places: dict[bytes, int] = {}
    for at in range(0, len(old) - _BLOCK + 1, _BLOCK):
        places.setdefault(old[at:at + _BLOCK], at)
    parts, at, fresh, near = [], 0, 0, 0

    def note(end: int) -> None:
        if end > fresh:
            parts.append(struct.pack(">ii", end - fresh, -1) + new[fresh:end])

    while at < len(new):
        block = new[at:at + _BLOCK]
        # Going on behind the last part comes first, because many blocks repeat.
        source = near if len(block) == _BLOCK and old[near:near + _BLOCK] == block else places.get(block)
        if source is None:
            at, near = at + 1, near + 1
            continue
        length = _BLOCK
        while old[source + length:source + length + _BLOCK] == new[at + length:at + length + _BLOCK] != b"":
            length = min(length + _BLOCK, len(new) - at, len(old) - source)
        note(at)
        parts.append(struct.pack(">ii", length, source))
        at, near = at + length, source + length
        fresh = at
    note(len(new))
    encoded = name.encode()
    return struct.pack(">H", len(encoded)) + encoded + struct.pack(">iI", len(new), zlib.crc32(new)) + b"".join(parts)


def language_files(apk: Path, translations: Path, languages: Iterable[str], folder: Path) -> list[dict[str, object]]:
    """Write ``folder``/N.texts for the Nth language column, and N.changes if data files change.

    Those are for mounting over the APK. StartSettings.java makes them from the changes and the game's files.
    """

    filled, results = read_translations(translations.read_bytes()), []
    with zipfile.ZipFile(apk) as archive:
        game = GameText(archive)
        for number, language in enumerate(languages):
            if language not in filled:
                raise UnityAssetError(f"{translations.name} has no translations in a column named {language}")
            changes, drawn = game.translated(filled[language])
            table, own = text_table(drawn), set(archive.namelist())
            differences = struct.pack(">i", len(changes)) + b"".join(
                _changed_file(name, archive.read(name) if name in own else b"", data) for name, data in sorted(changes.items()))
            if changes:
                (folder / f"{number}.changes").write_bytes(differences)
            (folder / f"{number}.texts").write_bytes(table)
            results.append({"language": language, "translations": len(filled[language]), "drawn_texts": len(drawn),
                            "files": len(changes), "fonts_without_letters": dict(game.unshown),
                            "bytes": len(differences) + len(table)})
    return results

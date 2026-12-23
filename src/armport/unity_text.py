"""Extract a Unity game's text into a CSV file and put translations back.

One row per distinct text of a place: a text asset, the scenes, or the string
literals of a C# assembly. The CSV has ``id``, ``place``, ``source``, ``likely``
(``no`` for single words that may be internal names) and ``max_length`` (of a
C# literal, whose space is fixed); every further column is a translation, and
its empty cells keep the original. Uses only
unity_assets.py and dotnet_strings.py, so the feature stands on its own.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import re
import struct
import zipfile
from collections.abc import Callable, Iterator
from pathlib import Path

from .dotnet_strings import literals, replaced
from .unity_assets import AssetObject, SerializedFile, UnityAssetError

DATA = "assets/bin/Data/"
FIELDS = ("id", "place", "source", "likely", "max_length")
_TEXT_ASSET, _SCRIPT = 49, 114
# Assemblies of the engine and of .NET itself.
_LIBRARIES = re.compile(r"(?:mscorlib|System|Mono|UnityEngine|UnityEditor|Boo|UnityScript|I18N|Unity)(?:\..*)?\.dll$")
_SPLIT = re.compile(r"(.*)\.split(\d+)$")
_NAME = re.compile(r"[A-Z0-9]+(?:_[A-Z0-9]+)+|[a-z0-9]+(?:[A-Z_][A-Za-z0-9]*)+|(?:[A-Z][a-z0-9]+){2,}|_\w+|\w+_\w+|[0-9a-fA-F]{16,}")
_CODE = re.compile(r"[{}\\<>|]|://|^[(\[]|^[\w.$-]*[/=;][\w./$=;-]*$|^\w+(?:\.\w+)+$|^%|^\w+\(")
_FIELD = re.compile(r'\s*"?([\w .-]{1,80}?)"?\s*(?:=|\t|;)\s*"?(.*?)"?;?\s*$')
_KEY = re.compile(r"[A-Za-z][\w.-]*")

Segment = tuple[int, int, str, str, Callable[[str], str]]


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
            yield match.start(1), match.end(1), str(i), match[1], _plain
        return
    if head[:1] in ("{", "["):
        for i, match in enumerate(re.finditer(r'"(?:[^"\\]|\\.)*"(?!\s*:)', text)):
            try:
                value = json.loads(match[0])
            except ValueError:
                continue
            yield match.start(), match.end(), str(i), value, lambda new: json.dumps(new, ensure_ascii=False)
        return
    at, previous = 0, ""
    for number, line in enumerate(text.splitlines(keepends=True), 1):
        body = line.rstrip("\r\n")
        match = _FIELD.match(body)
        if match and match[2] and _KEY.fullmatch(match[1]):
            yield at + match.start(2), at + match.end(2), match[1], match[2], _plain
        elif body.strip() and not body.startswith("//"):
            key = previous if _NAME.fullmatch(previous) else str(number)
            yield at, at + len(body), key, body, _plain
        previous = body.strip()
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


class GameText:
    """The texts of one game's APK."""

    def __init__(self, archive: zipfile.ZipFile) -> None:
        self.archive = archive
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
            objects = [item for item in parsed.objects if item.class_id in (_TEXT_ASSET, _SCRIPT)]
            if objects and parsed.order == "<":
                yield name, parsed, objects

    def _changes(self, translate: Callable[[str, str, str], str | None]) -> Iterator[tuple[list[str], bytes]]:
        """Archive entries with new content; ``translate(place, key, text)`` returns the new text or None."""

        for name, parsed, objects in self._objects():
            changed: dict[int, bytes] = {}
            for item in objects:
                if item.class_id == _TEXT_ASSET:
                    result = self._text_asset(item.data, translate)
                else:
                    result, last = bytearray(), 0
                    for start, end, text in _component_strings(item.data):
                        if (new := translate("scenes", "", text)) is not None:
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
            wanted = {position: new for position, text in literals(data)
                      if (new := translate(place, "", text)) is not None}
            if wanted:
                result, refused = replaced(data, wanted)
                self.too_long += [wanted[position] for position in refused]
                if result != data:
                    yield [name], result

    def _text_asset(self, data: bytes, translate: Callable[[str, str, str], str | None]) -> bytes:
        name = _string(data, 0)
        script = _string(data, name[1]) if name else None
        if not name or not script:
            return data
        try:
            text = script[0].decode("utf-8")
        except UnicodeDecodeError:
            return data
        place, result, last = "text/" + name[0].decode("utf-8", "replace"), [], 0
        for start, end, key, value, encode in _segments(text):
            if (new := translate(place, key, value)) is not None:
                result += [text[last:start], encode(new)]
                last = end
        if not result:
            return data
        return data[:name[1]] + _packed("".join(result + [text[last:]]).encode()) + data[script[1]:]

    def rows(self) -> list[dict[str, str]]:
        """The texts, one row per id."""

        found: dict[str, dict[str, str]] = {}

        def note(place: str, key: str, text: str) -> None:
            likely = _likely(text)
            if likely is not None:
                found.setdefault(_id(place, key, text),
                                 {"id": _id(place, key, text), "place": place, "source": text,
                                  "likely": "yes" if likely else "no",
                                  "max_length": str(len(text.encode("utf-16-le")) // 2) if place.startswith("code/") else ""})

        self.too_long: list[str] = []
        for _ in self._changes(note):
            pass
        return list(found.values())

    def translated(self, texts: dict[str, str]) -> dict[str, bytes | None]:
        """New content by archive entry (None removes it) for ``texts`` by id; see ``too_long``."""

        self.too_long = []
        used: set[str] = set()

        def translate(place: str, key: str, text: str) -> str | None:
            name = _id(place, key, text)
            used.add(name)
            return texts.get(name)

        result: dict[str, bytes | None] = {}
        for entries, data in self._changes(translate):
            split = _SPLIT.fullmatch(entries[0])
            if not split:
                result[entries[0]] = data
                continue
            size = self.archive.getinfo(entries[0]).file_size
            result.update(dict.fromkeys(entries))
            result.update({f"{split[1]}.split{i}": data[at:at + size] for i, at in enumerate(range(0, len(data), size))})
        if unknown := sorted(set(texts) - used):
            raise UnityAssetError(f"the translations belong to another version of the game: {', '.join(unknown[:3])}")
        return result


def _id(place: str, key: str, text: str) -> str:
    return f"{place}#{key + '-' if key else ''}{hashlib.sha1(text.encode()).hexdigest()[:10]}"


def extract_csv(apk: Path) -> bytes:
    """The game's texts as a UTF-8 CSV file, with one empty translation column."""

    with zipfile.ZipFile(apk) as archive:
        game = GameText(archive)
        rows = game.rows()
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
        rows = list(csv.DictReader(io.StringIO(data.decode("utf-8-sig"), newline="")))
    except (UnicodeDecodeError, csv.Error) as error:
        raise UnityAssetError("the translations are not a UTF-8 CSV file") from error
    if not rows or "id" not in rows[0]:
        raise UnityAssetError("the translations have no id column")
    languages = [name for name in rows[0] if name and name not in FIELDS]
    result = {name: {row["id"]: row[name] for row in rows if row["id"] and row.get(name)} for name in languages}
    return {name: texts for name, texts in result.items() if texts}


def translate_apk(apk: Path, translations: Path, language: str, output: Path) -> dict[str, int]:
    """Write ``output``: the APK with the texts of one language column, unsigned."""

    languages = read_translations(translations.read_bytes())
    if language not in languages:
        raise UnityAssetError(f"{translations.name} has no translations in a column named {language}")
    with zipfile.ZipFile(apk) as archive:
        game = GameText(archive)
        changes = game.translated(languages[language])
        with zipfile.ZipFile(output, "w") as target:
            for item in archive.infolist():
                data = changes.pop(item.filename, b"") if item.filename in changes else archive.read(item)
                if data is not None:
                    target.writestr(item, data, item.compress_type)
            for name, data in changes.items():  # Another part of a grown split file.
                if data is not None:
                    target.writestr(name, data, zipfile.ZIP_STORED)
    return {"translations": len(languages[language]), "too_long": len(game.too_long)}

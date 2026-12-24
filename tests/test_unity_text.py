from __future__ import annotations

import csv
import io
import shutil
import struct
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path

from armport.dotnet_strings import literal_users, literals
from armport.unity_assets import SerializedFile, UnityAssetError
from armport.text_languages import assign, candidates, named
from armport.unity_text import _segments, extract_csv, language_files, read_translations


def text(value: bytes) -> bytes:
    return struct.pack("<I", len(value)) + value + bytes(-len(value) & 3)


def serialized(objects: list[tuple[int, int, bytes]], version: int = 9) -> bytes:
    """A stripped data file of format 8 (metadata last) or 9 (metadata first)."""

    body, entries = b"", b""
    for path_id, class_id, data in objects:
        body += bytes(-len(body) % 8)
        entries += struct.pack("<iIIiHH", path_id, len(body), len(data), class_id, class_id, 0)
        body += data
    metadata = b"4.0.0f7\0" + struct.pack("<iiii", 13, 0, 0, len(objects)) + entries
    if version == 9:
        offset = 4096
        return (struct.pack(">4I4x", len(metadata), offset + len(body), 9, offset) + metadata).ljust(offset, b"\0") + body
    body += bytes(-len(body) % 4)
    metadata = b"\0" + metadata
    return struct.pack(">4I", len(metadata), 16 + len(body) + len(metadata), 8, 16) + body + metadata


def assembly(*values: str) -> bytes:
    """A .NET image with one method, Game.Talk, that loads each literal and drops it."""

    heap, code = b"\0", b""
    for value in values:
        code += b"\x72" + len(heap).to_bytes(3, "little") + b"\x70\x26"
        blob = value.encode("utf-16-le") + b"\0"
        heap += (bytes([len(blob)]) if len(blob) < 128 else (0x8000 | len(blob)).to_bytes(2, "big")) + blob
    code = struct.pack("<HHII", 0x3003, 8, len(code) + 1, 0) + code + b"\x2a"
    names = b"\0Game\0Talk\0"
    tables = struct.pack("<IBBBBQQ", 0, 2, 0, 0, 1, 1 << 0 | 1 << 2 | 1 << 6, 0) + struct.pack("<3I", 1, 1, 1) + bytes(10)
    tables += struct.pack("<IHHHHH", 0, 1, 0, 0, 1, 1) + struct.pack("<IHHHHH", 0x1000 + 72, 0, 0, 6, 0, 1)
    streams = ((b"#~\0\0", tables), (b"#Strings\0\0\0\0", names), (b"#US\0", heap))
    root = b"BSJB" + bytes(8) + struct.pack("<I", 4) + b"v2.0" + struct.pack("<HH", 0, len(streams))
    at = len(root) + sum(8 + len(name) for name, _ in streams)
    for name, content in streams:
        root += struct.pack("<II", at, len(content)) + name
        at += len(content)
    root += b"".join(content for _, content in streams)
    code += bytes(-len(code) & 3)
    image = bytearray(0x200 + 72)
    image[:2] = b"MZ"
    struct.pack_into("<I", image, 60, 0x80)
    struct.pack_into("<H", image, 0x80 + 6, 1)
    struct.pack_into("<H", image, 0x80 + 20, 0xe0)
    struct.pack_into("<H", image, 0x98, 0x10b)
    struct.pack_into("<I", image, 0x98 + 96 + 14 * 8, 0x1000)
    size = 72 + len(code) + len(root)
    struct.pack_into("<4I", image, 0x98 + 0xe0 + 8, size, 0x1000, size, 0x200)
    struct.pack_into("<I", image, 0x200 + 8, 0x1000 + 72 + len(code))
    return bytes(image) + code + root


def assembled(apk: Path, changes: Path) -> Path:
    """The archive that the phone makes of a language's changes."""

    source = Path(__file__).resolve().parents[1] / "native/sr_module/start/org/armport/start/LanguageArchive.java"
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        (root / "Check.java").write_text("""package org.armport.start;

import java.io.*;
import java.util.zip.ZipFile;

public final class Check {
    public static void main(String[] files) throws IOException {
        ZipFile apk = new ZipFile(files[0]);
        try (DataInputStream input = new DataInputStream(new FileInputStream(files[1])); OutputStream output = new FileOutputStream(files[2])) {
            LanguageArchive.write(input, output, name -> apk.getInputStream(apk.getEntry("assets/" + name)), new File(files[2] + ".game"));
        }
    }
}
""")
        subprocess.run(["javac", "-Xlint:-options", "--release", "8", "-d", temporary, str(source), str(root / "Check.java")], check=True)
        subprocess.run(["java", "-cp", temporary, "org.armport.start.Check", str(apk), str(changes), f"{changes}.zip"], check=True)
    return Path(f"{changes}.zip")


@unittest.skipUnless(shutil.which("javac") and shutil.which("java"), "JDK required")
class UnityTextTests(unittest.TestCase):
    def test_data_files_survive_a_rebuild(self) -> None:
        for version in (8, 9):
            parsed = SerializedFile(serialized([(1, 1, b"abc"), (2, 49, b"defgh"), (5, 114, b"")], version))
            self.assertEqual(parsed.unity_version, "4.0.0f7")
            again = SerializedFile(parsed.rebuilt({2: b"a longer object"}))
            self.assertEqual([(v.path_id, v.class_id, v.data) for v in again.objects],
                             [(1, 1, b"abc"), (2, 49, b"a longer object"), (5, 114, b"")])
        for broken in (b"", b"PNG" * 20, serialized([(1, 1, b"abc")])[:-1]):
            with self.assertRaises(UnityAssetError):
                SerializedFile(broken)

    def test_literals_and_their_methods(self) -> None:
        data = assembly("Hello there", "x" * 100, "Bye")
        found = list(literals(data))
        self.assertEqual([value for _, value in found], ["Hello there", "x" * 100, "Bye"])
        self.assertEqual(literal_users(data), {position: ["Game.Talk"] for position, _ in found})

    def test_texts_of_every_place_round_trip(self) -> None:
        english = b"BUTTON_BACK\nGo back\nBUTTON_NEXT\nNext\ntitle=The big game\r\n"
        script = struct.pack("<3i", 0, 7, 1) + text(b"") + text(b"walk_01") + text(b"Who goes there?") + struct.pack("<f", 1.5)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            mesh = struct.pack("<2i", 0, 7) + text(b"Tap to start") + struct.pack("<f", 1.5)
            scene = serialized([(1, 114, script), (2, 28, b"texture"), (3, 102, mesh)])
            with zipfile.ZipFile(root / "game.apk", "w") as archive:
                archive.writestr("assets/bin/Data/language", serialized([(1, 49, text(b"English") + text(english) + text(b""))]))
                archive.writestr("assets/bin/Data/level0.split0", scene[:4128])
                archive.writestr("assets/bin/Data/level0.split1", scene[4128:])
                archive.writestr("assets/bin/Data/Managed/Assembly-CSharp.dll", assembly("isValid", "You have won!"))
                archive.writestr("assets/bin/Data/Managed/System.dll", assembly("Not a game text"))
                archive.writestr("classes.dex", b"code")
            rows = list(csv.DictReader(io.StringIO(extract_csv(root / "game.apk").decode("utf-8-sig"), newline="")))
            self.assertEqual([(v["place"], v["language"], v["source"], v["likely"]) for v in rows], [
                ("text/English", "en", "Go back", "yes"), ("text/English", "en", "Next", "no"),
                ("text/English", "en", "The big game", "yes"), ("scenes", "en", "Who goes there?", "yes"), ("scenes", "en", "Tap to start", "yes"),
                ("code/Assembly-CSharp", "en", "You have won!", "yes")])
            new = {"Go back": "Zurück", "The big game": "Das große Spiel", "Who goes there?": "Wer ist da? " * 9,
                   "You have won!": "Gewonnen!", "Tap to start": "Zum Starten tippen"}
            output = io.StringIO()
            writer = csv.writer(output)
            writer.writerow(["id", "de"])
            writer.writerows([v["id"], new.get(v["source"], "")] for v in rows)
            (root / "de.csv").write_text(output.getvalue(), encoding="utf-8")
            result, = language_files(root / "game.apk", root / "de.csv", ["de"], root)
            self.assertEqual((result["language"], result["translations"]), ("de", 5))
            with zipfile.ZipFile(assembled(root / "game.apk", root / "0.changes")) as archive:
                self.assertNotIn("classes.dex", archive.namelist())
                parts = sorted(name for name in archive.namelist() if ".split" in name)
                self.assertEqual(parts, ["assets/bin/Data/level0.split0", "assets/bin/Data/level0.split1"])
                scene = SerializedFile(b"".join(archive.read(name) for name in parts))
                # Only the component that the engine draws by itself changes; the rest is replaced when it is drawn.
                self.assertEqual([item.data for item in scene.objects], [
                    script, b"texture", struct.pack("<2i", 0, 7) + text(b"Zum Starten tippen") + struct.pack("<f", 1.5)])
                self.assertEqual(archive.namelist(), parts)
            table, drawn = (root / "0.texts").read_bytes(), {}
            magic, leftwards, count = struct.unpack_from("<3I", table)
            at = 12
            for _ in range(count):
                sizes = struct.unpack_from("<2H", table, at)
                texts = table[at + 4:at + 4 + 2 * sum(sizes)].decode("utf-16-le")
                drawn[texts[:sizes[0]]], at = texts[sizes[0]:], at + 4 + 2 * sum(sizes)
            self.assertEqual((magic, leftwards, at), (0x58545241, 0, len(table)))
            self.assertEqual(drawn, {source: value for source, value in new.items() if source != "Tap to start"})
            with self.assertRaisesRegex(UnityAssetError, "no translations in a column named fr"):
                language_files(root / "game.apk", root / "de.csv", ["fr"], root)
            (root / "de.csv").write_text("id,de\nscenes#0000000000,x\n")
            with self.assertRaisesRegex(UnityAssetError, "another version of the game"):
                language_files(root / "game.apk", root / "de.csv", ["de"], root)

    def test_indonesian_has_the_same_code_as_the_id_column(self) -> None:
        self.assertEqual(read_translations(b"id,source,id,ru\na#1,Yes,Ya,\n\n"), {"id-ID": {"a#1": "Ya"}})
        for broken in (b"", b"source,de\nYes,Ja\n"):
            with self.assertRaises(UnityAssetError):
                read_translations(broken)

    def test_a_table_has_one_text_per_language(self) -> None:
        table = "key\tEnglish\tGerman\nstart\tStart now\tJetzt starten\nend\tThe end\t\n"
        self.assertEqual([(table[start:end], key, language) for start, end, key, _, _, _, language in _segments(table)], [
            ("Start now", "start.en", "en"), ("Jetzt starten", "start.de", "de"), ("The end", "end.en", "en")])

    def test_languages_are_told_apart(self) -> None:
        self.assertEqual((named("English"), named("Simplified Chinese"), named("level1")), ("en", "zh-Hans", None))
        self.assertEqual([candidates(v)[:1] for v in ("ゲーム開始", "Привіт, світе", "Гра", "You are the winner")],
                         [("ja",), ("uk",), ("ru",), ()])
        self.assertEqual(assign([("Привіт", 0), *[("Start", 1)] * 99]), ["en"] * 100)
        self.assertEqual(assign([("ゲーム開始", 0), ("开始游戏", 1), ("Go", 2)], ["en", "ja"])[0], "ja")
        self.assertNotIn("zh-Hans", assign([("ゲーム開始", 0), ("开始游戏", 1), ("Go", 2)], ["en", "ja"]))


if __name__ == "__main__":
    unittest.main()

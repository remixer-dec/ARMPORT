from __future__ import annotations

import csv
import io
import struct
import tempfile
import unittest
import zipfile
from pathlib import Path

from armport.dotnet_strings import literals, replaced
from armport.unity_assets import SerializedFile, UnityAssetError
from armport.unity_text import extract_csv, translate_apk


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
    """The least a .NET image needs for its literals to be found."""

    heap = b"\0"
    for value in values:
        blob = value.encode("utf-16-le") + b"\0"
        heap += (bytes([len(blob)]) if len(blob) < 128 else (0x8000 | len(blob)).to_bytes(2, "big")) + blob
    root = b"BSJB" + bytes(8) + struct.pack("<I", 4) + b"v2.0" + struct.pack("<HH", 0, 1)
    root += struct.pack("<II", len(root) + 12, len(heap)) + b"#US\0" + heap
    image = bytearray(0x200 + 72)
    image[:2] = b"MZ"
    struct.pack_into("<I", image, 60, 0x80)
    struct.pack_into("<H", image, 0x80 + 6, 1)
    struct.pack_into("<H", image, 0x80 + 20, 0xe0)
    struct.pack_into("<H", image, 0x98, 0x10b)
    struct.pack_into("<I", image, 0x98 + 96 + 14 * 8, 0x1000)
    struct.pack_into("<4I", image, 0x98 + 0xe0 + 8, 0x1000, 0x1000, 72 + len(root), 0x200)
    struct.pack_into("<I", image, 0x200 + 8, 0x1000 + 72)
    return bytes(image) + root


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

    def test_literals_keep_their_positions(self) -> None:
        data = assembly("Hello there", "x" * 100, "Bye")
        before = list(literals(data))
        self.assertEqual([value for _, value in before], ["Hello there", "x" * 100, "Bye"])
        result, refused = replaced(data, {before[0][0]: "Hei", before[1][0]: "é", before[2][0]: "Too long"})
        self.assertEqual(refused, [before[2][0]])
        self.assertEqual(len(result), len(data))
        self.assertEqual([item for item in literals(result)], [(before[0][0], "Hei"), (before[1][0], "é"), before[2]])

    def test_texts_of_every_place_round_trip(self) -> None:
        english = b"BUTTON_BACK\nGo back\nBUTTON_NEXT\nNext\ntitle=The big game\r\n"
        script = struct.pack("<3i", 0, 7, 1) + text(b"") + text(b"walk_01") + text(b"Who goes there?") + struct.pack("<f", 1.5)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            scene = serialized([(1, 114, script), (2, 28, b"texture")])
            with zipfile.ZipFile(root / "game.apk", "w") as archive:
                archive.writestr("assets/bin/Data/language", serialized([(1, 49, text(b"English") + text(english) + text(b""))]))
                archive.writestr("assets/bin/Data/level0.split0", scene[:4128])
                archive.writestr("assets/bin/Data/level0.split1", scene[4128:])
                archive.writestr("assets/bin/Data/Managed/Assembly-CSharp.dll", assembly("isValid", "You have won!"))
                archive.writestr("assets/bin/Data/Managed/System.dll", assembly("Not a game text"))
                archive.writestr("classes.dex", b"code")
            rows = list(csv.DictReader(io.StringIO(extract_csv(root / "game.apk").decode("utf-8-sig"), newline="")))
            self.assertEqual([(v["place"], v["source"], v["likely"], v["max_length"]) for v in rows], [
                ("text/English", "Go back", "yes", ""), ("text/English", "Next", "no", ""),
                ("text/English", "The big game", "yes", ""), ("scenes", "Who goes there?", "yes", ""),
                ("code/Assembly-CSharp", "You have won!", "yes", "13")])
            new = {"Go back": "Zurück", "The big game": "Das große Spiel", "Who goes there?": "Wer ist da? " * 9,
                   "You have won!": "Gewonnen!"}
            output = io.StringIO()
            writer = csv.writer(output)
            writer.writerow(["id", "de"])
            writer.writerows([v["id"], new.get(v["source"], "")] for v in rows)
            (root / "de.csv").write_text(output.getvalue(), encoding="utf-8")
            self.assertEqual(translate_apk(root / "game.apk", root / "de.csv", "de", root / "new.apk"),
                             {"translations": 4, "too_long": 0})
            with zipfile.ZipFile(root / "new.apk") as archive:
                asset, = SerializedFile(archive.read("assets/bin/Data/language")).objects
                self.assertIn("BUTTON_BACK\nZurück\nBUTTON_NEXT\nNext\ntitle=Das große Spiel\r\n".encode(), asset.data)
                self.assertEqual(archive.read("classes.dex"), b"code")
                parts = sorted(name for name in archive.namelist() if ".split" in name)
                scene = SerializedFile(b"".join(archive.read(name) for name in parts))
                self.assertIn(new["Who goes there?"].encode(), scene.objects[0].data)
                self.assertTrue(scene.objects[0].data.endswith(struct.pack("<f", 1.5)))
            with self.assertRaisesRegex(UnityAssetError, "no translations in a column named fr"):
                translate_apk(root / "game.apk", root / "de.csv", "fr", root / "other.apk")
            (root / "de.csv").write_text("id,de\nscenes#0000000000,x\n")
            with self.assertRaisesRegex(UnityAssetError, "another version of the game"):
                translate_apk(root / "game.apk", root / "de.csv", "de", root / "third.apk")


if __name__ == "__main__":
    unittest.main()

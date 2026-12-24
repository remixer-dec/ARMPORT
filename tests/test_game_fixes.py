import struct
import tempfile
import unittest
import zipfile
from pathlib import Path

from armport.game_fixes import game_fixes, package_name


def manifest(package: str, *, utf8: bool = False) -> bytes:
    names = ["manifest", "package", package]
    if utf8:
        texts = [bytes((len(name), len(name))) + name.encode() + b"\0" for name in names]
    else:
        texts = [struct.pack("<H", len(name)) + name.encode("utf-16-le") + b"\0\0" for name in names]
    offsets = [sum(map(len, texts[:i])) for i in range(3)]
    start = 28 + 12
    pool = struct.pack("<HHIIIIII", 1, 28, start + sum(map(len, texts)), 3, 0, 0x100 * utf8, start, 0)
    pool += struct.pack("<III", *offsets) + b"".join(texts)
    element = struct.pack("<HHIII", 0x102, 16, 56, 1, 0xFFFFFFFF) + struct.pack("<IIHHHHHH", 0xFFFFFFFF, 0, 20, 20, 1, 0, 0, 0)
    element += struct.pack("<IIIII", 0xFFFFFFFF, 1, 2, 0x03000008, 2)
    return struct.pack("<HHI", 3, 8, 8 + len(pool) + len(element)) + pool + element


class GameFixTests(unittest.TestCase):
    def test_package_name(self) -> None:
        for utf8 in (False, True):
            self.assertEqual(package_name(manifest("com.example.game", utf8=utf8)), "com.example.game")

    def test_only_the_listed_game_is_changed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            apk = Path(temporary) / "game.apk"
            for package, fixes in (("com.gryn.LordMaster", {"unity_touch_drag": 2}), ("com.example.game", None)):
                with zipfile.ZipFile(apk, "w") as archive:
                    archive.writestr("AndroidManifest.xml", manifest(package))
                self.assertEqual(game_fixes(apk).get("profile"), fixes)


if __name__ == "__main__":
    unittest.main()

import hashlib
import json
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile
import unittest
import zipfile
import zlib

SOURCE = Path(__file__).parents[1] / "native/sr_module/SrApkPackage.java"


def int_array(*values):
    return struct.pack("<HHI", 0x300, 4, len(values)) + struct.pack(f"<{len(values)}i", *values)


def manifest(launcher="Game", application=()):
    """A small binary manifest: application (label), one launcher activity (name)."""
    strings = ["label", "name", "package", "android", "manifest", "application", "activity", "intent-filter", "action",
               "category", "com.game", launcher, "android.intent.action.MAIN", "android.intent.category.LAUNCHER",
               *(value for _, value in application)]
    data, offsets = b"", []
    for text in strings:
        offsets.append(len(data))
        data += struct.pack("<H", len(text)) + text.encode("utf-16-le") + b"\0\0"
    data += bytes(-len(data) % 4)
    start = 28 + 4 * len(strings)
    body = struct.pack("<HHIIIIII", 1, 28, start + len(data), len(strings), 0, 0, start, 0)
    body += struct.pack(f"<{len(strings)}I", *offsets) + data
    body += struct.pack("<HHIII", 0x180, 8, 16, 0x01010001, 0x01010003)

    def begin(tag, *attributes):
        rows = b"".join(struct.pack("<iiiHBBi", 3 if name != "package" else -1, strings.index(name),
                                    strings.index(value), 8, 0, 3, strings.index(value)) for name, value in attributes)
        return struct.pack("<HHIiiiiHHHHHH", 0x102, 16, 36 + len(rows), 1, -1, -1, strings.index(tag),
                           20, 20, len(attributes), 0, 0, 0) + rows

    def end(tag):
        return struct.pack("<HHIiiii", 0x103, 16, 24, 1, -1, -1, strings.index(tag))

    body += (begin("manifest", ("package", "com.game")) + begin("application", ("label", "label"), *application) +
             begin("activity", ("name", launcher)) + begin("intent-filter") +
             begin("action", ("name", strings[12])) + end("action") + begin("category", ("name", strings[13])) +
             end("category") + end("intent-filter") + end("activity") + end("application") + end("manifest"))
    return struct.pack("<HHI", 3, 8, 8 + len(body)) + body


def outline(xml):
    """Element nesting with attribute values, e.g. ``activity Game``."""
    count, _, _, start = struct.unpack_from("<4I", xml, 16)
    strings = []
    for i in range(count):
        at = 8 + start + struct.unpack_from("<I", xml, 36 + 4 * i)[0]
        strings.append(xml[at + 2:at + 2 + 2 * struct.unpack_from("<H", xml, at)[0]].decode("utf-16-le"))
    at, depth, lines = 8, 0, []
    while at < len(xml):
        kind, _, size = struct.unpack_from("<HHI", xml, at)
        if kind == 0x102:
            values = [strings[struct.unpack_from("<i", xml, at + 36 + 20 * i + 8)[0]]
                      for i in range(struct.unpack_from("<H", xml, at + 28)[0])]
            lines.append("  " * depth + " ".join([strings[struct.unpack_from("<i", xml, at + 20)[0]], *values]))
            depth += 1
        depth -= kind == 0x103
        at += size
    assert at == len(xml) == struct.unpack_from("<I", xml, 4)[0] and depth == 0
    return lines


@unittest.skipUnless(shutil.which("java"), "Java required")
class ApkPackageTests(unittest.TestCase):
    def package(self, root, dex, bits, files={}):
        with zipfile.ZipFile(root / "in.apk", "w") as archive:
            archive.writestr("classes.dex", dex)
            archive.writestr("assets/data", int_array(0x3024, 5, 0x3025, 16, 0x3038))
            for name, data in files.items():
                archive.writestr(name, data)
        (root / "libs").mkdir()
        (root / "libs/libone.so").write_bytes(b"library")
        (root / "out.apk").unlink(missing_ok=True)
        return subprocess.run(["java", f"-Dsr.egl.depth.bits={bits}", str(SOURCE), "pack", str(root / "in.apk"),
                               str(root / "out.apk"), str(root / "libs"), "compressed", "drop-arm32", "libone.so"],
                              capture_output=True, text=True)

    def test_depth_request_is_raised_only_in_egl_lists(self) -> None:
        unrelated = int_array(0x3025, 16, 7) + int_array(0x3025, 16, 0x3038)  # Not pairs; no color size.
        enough = int_array(0x3024, 8, 0x3025, 24, 0x3038)
        dex = b"dex\n035\0" + bytes(104) + unrelated + enough + int_array(0x3024, 5, 0x3025, 16, 0x3038, 0x3040, 4, 0x3038)
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            result = self.package(root, dex, 24)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("raised_depth_lists=1", result.stdout)
            with zipfile.ZipFile(root / "out.apk") as archive:
                changed, data = archive.read("classes.dex"), archive.read("assets/data")
            self.assertEqual(data, int_array(0x3024, 5, 0x3025, 16, 0x3038))
            self.assertEqual(changed[32:], dex[32:-20] + struct.pack("<5i", 24, 0x3038, 0x3040, 4, 0x3038))
            self.assertEqual(changed[12:32], hashlib.sha1(changed[32:]).digest())
            self.assertEqual(struct.unpack_from("<I", changed, 8)[0], zlib.adler32(changed[12:]))

    def test_unity_depth_setting_is_raised(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            setting = b'<settings><bool name="24bit_depth">%s</bool></settings>'
            result = self.package(root, b"dex\n035\0" + bytes(104), 24, {"assets/bin/Data/settings.xml": setting % b"False"})
            self.assertEqual(result.returncode, 0, result.stderr)
            with zipfile.ZipFile(root / "out.apk") as archive:
                self.assertEqual(archive.read("assets/bin/Data/settings.xml"), setting % b"True")

    def test_cpu_checks_for_arm32_features_pass(self) -> None:
        strings = [b"/proc/cpuinfo", b"Ljava/lang/String;", b"contains", b"other", b"vfp"]
        data = 112 + 4 * len(strings) + 4 + 8
        offsets, blob = [], b""
        for text in strings:
            offsets.append(data + len(blob))
            blob += bytes([len(text)]) + text + b"\0"
        blob += bytes(-len(blob) % 4)

        def test(string, method=0, register=0):
            return struct.pack("<BBHHHHBB", 0x1a, register, string, 0x206e, method, 0x0001, 0x0a, 2)

        kept = test(3) + test(4, method=7) + test(4, register=5)
        head = bytearray(b"dex\n035\0" + bytes(104))
        for at, value in ((56, len(strings)), (60, 112), (68, 112 + 4 * len(strings)), (88, 1),
                          (92, 116 + 4 * len(strings)), (108, data)):
            struct.pack_into("<I", head, at, value)
        dex = bytes(head) + struct.pack("<5I", *offsets) + struct.pack("<I", 1) + struct.pack("<HHI", 0, 0, 2) + blob
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            result = self.package(root, dex + test(4) + kept, 0)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("cpu_feature_checks=1 ", result.stdout)
            with zipfile.ZipFile(root / "out.apk") as archive:
                changed = archive.read("classes.dex")
        self.assertEqual(changed[32:], dex[32:] + struct.pack("<BBHBBHI", 0x1a, 0, 4, 0x13, 2, 1, 0) + kept)
        self.assertEqual(changed[12:32], hashlib.sha1(changed[32:]).digest())

    def test_replaced_libraries_leave_the_assets(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "libs").mkdir()
            (root / "libs/libone.so").write_bytes(b"library")
            names = ["assets/libs/armeabi-v7a/libone.so", "assets/libs/armeabi-v7a/libtwo.so", "assets/libone.so"]
            with zipfile.ZipFile(root / "in.apk", "w") as archive:
                for name in names:
                    archive.writestr(name, b"old")
            subprocess.run(["java", str(SOURCE), "pack", str(root / "in.apk"), str(root / "out.apk"),
                            str(root / "libs"), "compressed", "drop-arm32", "libone.so"], check=True, capture_output=True)
            with zipfile.ZipFile(root / "out.apk") as archive:
                self.assertEqual(set(archive.namelist()), {*names[1:], "lib/arm64-v8a/libone.so"})

    def test_start_screen_takes_over_the_launcher(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for name in ("libs", "start"):
                (root / name).mkdir()
            (root / "libs/libone.so").write_bytes(b"library")
            (root / "start/classes.dex").write_bytes(b"start")
            (root / "start/start-screen.json").write_text('{"choices": []}')
            (root / "fixed").mkdir()
            (root / "start/languages").mkdir()
            (root / "start/languages/0.zip").write_bytes(b"translation")
            with zipfile.ZipFile(root / "in.apk", "w") as archive:
                archive.writestr("AndroidManifest.xml", manifest())
                archive.writestr("classes.dex", b"game")
            result = subprocess.run(["java", f"-Dsr.start.dir={root}/start", str(SOURCE), "pack", str(root / "in.apk"),
                                     str(root / "out.apk"), str(root / "libs"), "compressed", "drop-arm32", "libone.so"],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            with zipfile.ZipFile(root / "out.apk") as archive:
                self.assertEqual((archive.read("classes.dex"), archive.read("classes2.dex")), (b"game", b"start"))
                self.assertEqual(archive.read("assets/armport-language/0.zip"), b"translation")
                self.assertEqual(json.loads(archive.read("assets/armport-start.json")),
                                 {"activity": "com.game.Game", "choices": []})
                self.assertEqual(outline(archive.read("AndroidManifest.xml")), [
                    "manifest com.game", "  application label org.armport.start.StartSettings", "    activity Game",
                    "    activity org.armport.start.StartScreen", "      intent-filter",
                    "        action android.intent.action.MAIN", "        category android.intent.category.LAUNCHER"])
            result = subprocess.run(["java", f"-Dsr.start.dir={root}/start", "-Dsr.start.popup=0", str(SOURCE), "pack",
                                     str(root / "in.apk"), str(root / "fixed/out.apk"), str(root / "libs"), "compressed",
                                     "drop-arm32", "libone.so"], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            with zipfile.ZipFile(root / "fixed/out.apk") as archive:
                self.assertEqual(outline(archive.read("AndroidManifest.xml")), [
                    "manifest com.game", "  application label org.armport.start.StartSettings", "    activity Game",
                    "      intent-filter", "        action android.intent.action.MAIN",
                    "        category android.intent.category.LAUNCHER"])

    def test_own_application_class_and_full_aspect(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for name in ("libs", "start"):
                (root / name).mkdir()
            (root / "libs/libone.so").write_bytes(b"library")
            (root / "start/classes.dex").write_bytes(b"start")
            (root / "start/start-screen.json").write_text('{"choices": []}')
            strings = [b"Lcom/game/App;"]
            for final in (False, True):
                header = bytearray(112)
                struct.pack_into("<I", header, 60, 112)  # One string, its type, and the class that uses it.
                struct.pack_into("<I", header, 68, 116)
                struct.pack_into("<II", header, 96, 1, 120)
                dex = bytes(header) + struct.pack("<III7I", 152, 0, 0, 0x10 * final | 1, *[0] * 6)[:40]
                dex += bytes([len(strings[0])]) + strings[0] + b"\0"
                with zipfile.ZipFile(root / "in.apk", "w") as archive:
                    archive.writestr("AndroidManifest.xml", manifest(application=[("name", ".App")]))
                    archive.writestr("classes.dex", dex)
                result = subprocess.run(["java", str(SOURCE), "application", str(root / "in.apk")],
                                        capture_output=True, text=True)
                if final:
                    self.assertIn("application class is final: com.game.App", result.stderr)
                else:
                    self.assertEqual(result.stdout, "com.game.App\n", result.stderr)
            result = subprocess.run(["java", f"-Dsr.start.dir={root}/start", "-Dsr.start.popup=0", "-Dsr.full.aspect=true",
                                     str(SOURCE), "pack", str(root / "in.apk"), str(root / "out.apk"), str(root / "libs"),
                                     "compressed", "drop-arm32", "libone.so"], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            with zipfile.ZipFile(root / "out.apk") as archive:
                xml = archive.read("AndroidManifest.xml")
            lines = outline(xml)
            self.assertEqual(lines[1], "  application label org.armport.start.StartSettings")
            self.assertTrue(lines[-1].startswith("    meta-data android.max_aspect"))
            self.assertIn(struct.pack("<If", 0x04000008, 100.0), xml)

    def test_setting_without_a_matching_request_fails(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            result = self.package(Path(temporary), b"dex\n035\0" + bytes(104), 24)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("no EGL attribute list", result.stderr)


if __name__ == "__main__":
    unittest.main()

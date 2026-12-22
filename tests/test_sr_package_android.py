"""APK payload rules of package-android.sh, with stand-ins for the SDK tools."""
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ARM64, ARM32 = "lib/arm64-v8a/libgame.so", "lib/armeabi-v7a/libgame.so"
_TOOLS = {
    "35.0.2/aapt2": 'cat "$FIXTURE_MANIFEST"\n',
    # zipalign -f -P 16 4 IN OUT, or -c ... APK
    "35.0.2/zipalign": '[ "$1" = -c ] || cp "$5" "$6"\n',
    # apksigner sign ... --out OUT IN, or verify
    "35.0.0/apksigner": '[ "$1" = verify ] || cp "${@: -1}" "${@: -2:1}"\n',
}


@unittest.skipUnless(shutil.which("java") and shutil.which("bash"), "Java required")
class PackageAndroidTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory(prefix="sr-package-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        for name, body in _TOOLS.items():
            path = self.root / "sdk/build-tools" / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("#!/usr/bin/env bash\n" + body)
            path.chmod(0o755)
        (self.root / "libraries").mkdir()
        self.library = b"translated " * 4096
        (self.root / "libraries/libgame.so").write_bytes(self.library)
        with zipfile.ZipFile(self.root / "original.apk", "w") as archive:
            archive.writestr("AndroidManifest.xml", b"manifest")
            archive.writestr("assets/music.ogg", b"stored asset")
            archive.writestr("classes.dex", b"code " * 100, zipfile.ZIP_DEFLATED)
            archive.writestr("META-INF/MANIFEST.MF", b"old signature")
            archive.writestr(ARM32, b"original 32-bit library")
            archive.writestr("lib/x86/libgame.so", b"original x86 library")

    def package(self, manifest: str = "", **environment: str):
        (self.root / "manifest.txt").write_text(manifest)
        shutil.rmtree(self.root / "work", ignore_errors=True)
        (self.root / "out.apk").unlink(missing_ok=True)
        done = subprocess.run(
            ["bash", str(ROOT / "native/sr_module/package-android.sh"), "original.apk", "libraries",
             "work", "out.apk", "libgame.so"], cwd=self.root, capture_output=True, text=True, timeout=120,
            env={**os.environ, "ANDROID_SDK_ROOT": str(self.root / "sdk"),
                 "FIXTURE_MANIFEST": str(self.root / "manifest.txt"), **environment})
        self.assertEqual(done.returncode, 0, done.stderr)
        with zipfile.ZipFile(self.root / "out.apk") as archive:
            return done.stdout, {item.filename: (item.compress_type, archive.read(item))
                                 for item in archive.infolist()}

    def test_libraries_are_compressed_and_replace_the_32_bit_ones(self) -> None:
        output, entries = self.package()
        self.assertEqual(entries[ARM64], (zipfile.ZIP_DEFLATED, self.library))
        self.assertEqual(set(entries), {"AndroidManifest.xml", "assets/music.ogg", "classes.dex",
                                        "lib/x86/libgame.so", ARM64})
        self.assertEqual(entries["assets/music.ogg"], (zipfile.ZIP_STORED, b"stored asset"))
        self.assertEqual(entries["classes.dex"], (zipfile.ZIP_DEFLATED, b"code " * 100))
        self.assertIn("dropped_arm32_entries=1", output)

    def test_the_manifest_decides_whether_libraries_may_be_compressed(self) -> None:
        attribute = "    A: http://schemas.android.com/apk/res/android:extractNativeLibs(0x010104ea)="
        for value, method in (("false", zipfile.ZIP_STORED), ("@0x7f050001", zipfile.ZIP_STORED),
                              ("true", zipfile.ZIP_DEFLATED)):
            with self.subTest(value=value):
                self.assertEqual(self.package(attribute + value + "\n")[1][ARM64], (method, self.library))

    def test_the_32_bit_libraries_can_be_kept(self) -> None:
        entries = self.package(SR_KEEP_ARM32="1")[1]
        self.assertEqual(entries[ARM32][1], b"original 32-bit library")
        self.assertEqual(entries[ARM64][1], self.library)


if __name__ == "__main__":
    unittest.main()

from __future__ import annotations

import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

SOURCE = Path(__file__).resolve().parents[1] / "native/sr_module/start/org/armport/start/Languages.java"
CHECK = """package org.armport.start;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

public final class Check {
    static List<Locale> locales(String tags) {
        List<Locale> result = new ArrayList<>();
        for (String tag : tags.split(",")) result.add(Locale.forLanguageTag(tag));
        return result;
    }

    public static void main(String[] cases) {
        for (int i = 0; i < cases.length; i += 2) {
            int found = Languages.closest(locales(cases[i]), locales(cases[i + 1]));
            System.out.println(found < 0 ? "original" : cases[i + 1].split(",")[found]);
        }
    }
}
"""
GAME = "es,pt-BR,ru,id,tr,ar,th,zh-CN"
CASES = [
    ("es-MX", GAME, "es"), ("pt-PT", GAME, "pt-BR"), ("ru-RU", GAME, "ru"), ("in-ID", GAME, "id"), ("id", GAME, "id"),
    ("zh-Hans-CN", GAME, "zh-CN"), ("zh-Hant-TW", "zh-CN,zh-TW", "zh-TW"), ("zh-HK", "zh-Hans,zh-Hant", "zh-Hant"),
    ("ar-EG-u-nu-latn", GAME, "ar"), ("uk-UA", GAME, "ru"), ("be-BY", GAME, "ru"), ("kk-KZ,en-US", GAME, "ru"),
    ("uz-Latn-UZ", GAME, "ru"), ("az-Latn-AZ", GAME, "ru"), ("az-AZ", "tr", "tr"), ("uk-UA,en-US,ru-RU", GAME, "ru"),
    ("ca-ES", GAME, "es"), ("ms-MY", GAME, "id"), ("de-DE,tr-TR", GAME, "tr"), ("ro-MD", GAME, "ru"), ("ro-RO", GAME, "original"),
    ("en-US", GAME, "original"), ("en-US,ru-RU", GAME, "original"), ("de-DE,en-US,es-ES", GAME, "original"),
    ("ja-JP", GAME, "original"), ("en-GB", "es,en", "en"), ("fr-FR", "und", "original"),
]


@unittest.skipUnless(shutil.which("javac") and shutil.which("java"), "JDK required")
class StartLanguagesTests(unittest.TestCase):
    def test_the_popup_starts_with_a_language_the_player_reads(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "Check.java").write_text(CHECK)
            subprocess.run(["javac", "-Xlint:-options", "--release", "8", "-d", temporary, str(SOURCE), str(root / "Check.java")],
                           check=True)
            arguments = [value for phone, game, _ in CASES for value in (phone, game)]
            result = subprocess.run(["java", "-cp", temporary, "org.armport.start.Check", *arguments],
                                    check=True, capture_output=True, text=True).stdout.split()
        self.assertEqual([(phone, found) for (phone, _, _), found in zip(CASES, result, strict=True)],
                         [(phone, wanted) for phone, _, wanted in CASES])


if __name__ == "__main__":
    unittest.main()

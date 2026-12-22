"""System objects split between a game's own code and the platform."""
import platform
import subprocess
import tempfile
import unittest
from pathlib import Path

from armport.errors import InputError
from armport.sr_guest_objects import OBJECT_FAMILIES, guest_definitions, resolve_guest_objects, unsupported_syscalls

ROOT = Path(__file__).resolve().parents[1]


def ledger(*symbols, boundary="HLE_DIRECT"):
    return {"entries": [{"kind": "import", "symbol": s, "boundary_class": boundary} for s in symbols]}


def image(*symbols, table=252):
    names = {s: (0x1000, 4) for s in symbols}
    if table:
        names["__sF"] = (0x2000, table)
    return names


class GuestObjectTests(unittest.TestCase):
    def test_unsplit_objects_need_no_adoption(self):
        self.assertIsNone(resolve_guest_objects(ledger("fopen", "fread", "opendir"), {"a.so": {"main": (1, 1)}}))
        self.assertIsNone(resolve_guest_objects(ledger("malloc"), {"a.so": image("fopen", "fread")}))
        # A call another game library satisfies never reaches the system.
        self.assertIsNone(resolve_guest_objects(ledger("fopen", boundary="G2G"), {"a.so": image("fread")}))

    def test_own_stdio_selects_the_complete_stream_table(self):
        self.assertEqual(resolve_guest_objects(ledger("fopen", "setvbuf", "vfprintf", "vfscanf", "__svfscanf",
            "_fgetwln", "_fparseln", "_fileno"), {"a.so": image("fread", "fclose"), "b.so": {"main": (1, 1)}}), 0x2000)

    def test_unsupported_stdio_splits_stop_the_build(self):
        cases = ((("fopen", "fseek"), {"a.so": image("fread")}, "fseek"),
                 (("fdopen",), {"a.so": image("fread")}, "fdopen"),
                 (("fopen",), {"a.so": image("fread", table=0)}, "252-byte"),
                 (("fopen",), {"a.so": image("fread", table=248)}, "252-byte"),
                 (("fopen",), {"a.so": image("fread"), "b.so": image("fclose")}, "single library"))
        for symbols, images, reason in cases:
            with self.subTest(reason=reason), self.assertRaisesRegex(InputError, "SR_NATIVE_OBJECTS.*" + reason):
                resolve_guest_objects(ledger(*symbols), images)

    def test_every_other_split_object_stops_the_build(self):
        for family, symbols in OBJECT_FAMILIES.items():
            if family == "FILE":
                continue
            own, system = sorted(symbols)[:2]
            with self.subTest(family=family), self.assertRaisesRegex(InputError, "not supported"):
                resolve_guest_objects(ledger(system), {"a.so": {own: (1, 1)}})

    def test_definitions_come_from_the_games_own_images(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "a.S").write_text(".global fread, __sF\n.type fread,%function\nfread: bx lr\n.data\n"
                                      ".type __sF,%object\n.size __sF,252\n__sF: .space 252\n")
            for tool in (["as", str(root / "a.S"), "-o", str(root / "a.o")],
                         ["ld", "-shared", str(root / "a.o"), "-o", str(root / "liba.so")]):
                try:
                    subprocess.run(["arm-linux-gnueabihf-" + tool[0], *tool[1:]], check=True, capture_output=True)
                except FileNotFoundError:
                    self.skipTest("ARM binutils required")
            found = guest_definitions(root, {"liba.so": 0x10000000, "support": 0x20000000})
            self.assertEqual(set(found), {"liba.so"})
            self.assertEqual(found["liba.so"]["__sF"][1], 252)
            self.assertGreater(found["liba.so"]["fread"][0], 0x10000000)

    def test_reports_system_calls_the_runtime_stops_on(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "a.S").write_text(
                ".syntax unified\n.arch armv7-a\n.text\n"
                ".global setup\n.type setup,%function\nsetup: mov r7,#186\nsvc #0\nbx lr\n.size setup,.-setup\n"
                ".global dump\n.type dump,%function\ndump: mov r7,#120\nsvc #0\nmov r7,#288\nsvc #0\n"
                "mov r7,#120\nsvc #0\nbx lr\n.size dump,.-dump\n"
                ".thumb\n.global quit\n.type quit,%function\nquit: movs r7,#1\nsvc #0\nbx lr\n.size quit,.-quit\n")
            for tool in (["as", str(root / "a.S"), "-o", str(root / "a.o")],
                         ["ld", "-shared", str(root / "a.o"), "-o", str(root / "liba.so")]):
                try:
                    subprocess.run(["arm-linux-gnueabihf-" + tool[0], *tool[1:]], check=True, capture_output=True)
                except FileNotFoundError:
                    self.skipTest("ARM binutils required")
            self.assertEqual(unsupported_syscalls(root, {"liba.so": 0x10000000}),
                             {"liba.so": {120: ["dump"], 288: ["dump"], 1: ["quit"]}})
            self.assertEqual(unsupported_syscalls(root, {}), {})

    @unittest.skipUnless(platform.system() == "Linux", "native stream model")
    def test_complete_streams(self):
        with tempfile.TemporaryDirectory() as temporary:
            binary = Path(temporary) / "guest-stdio"
            built = subprocess.run(["gcc", "-std=c11", "-D_GNU_SOURCE", "-O1", "-g", "-Wall", "-Wextra", "-Werror",
                "-fsanitize=address,undefined", *(f"-I{ROOT / 'native' / d}" for d in ("sr_runtime", "sr_hle", "sr_marshal")),
                str(ROOT / "native/sr_marshal/sr_marshal_file.c"), str(ROOT / "native/sr_marshal/tests/guest_stdio_tests.c"),
                "-o", str(binary)], capture_output=True, text=True)
            self.assertEqual(built.returncode, 0, built.stderr[-3000:])
            result = subprocess.run([str(binary)], capture_output=True, text=True, timeout=60)
            self.assertEqual((result.returncode, result.stdout), (0, "GUEST_STDIO decision=PASS\n"), result.stderr[-3000:])


if __name__ == "__main__":
    unittest.main()

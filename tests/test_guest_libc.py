"""32-bit system functions: their behavior, and which of them a game gets."""
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from armport.guest_libc import FAMILIES, PROVIDED, required_functions
from armport.sr_boundary import BoundaryImage, build_boundary_ledger

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "native/sr_guest_libc"
COMPILER = shutil.which("gcc") or shutil.which("clang")
ARM = all(shutil.which(f"arm-linux-gnueabihf-{tool}") for tool in ("as", "ld"))


class GuestLibcTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def library(self, name: str, imports: str = "", exports: str = "", *, weak: str = "",
                unreferenced: str = "") -> BoundaryImage:
        def run(*command: str) -> None:
            subprocess.run(command, check=True, capture_output=True)
        source, target = self.root / f"{name}.s", self.root / name
        source.write_text(".arm\n.text\n" + "".join(f".global {item}\n.type {item},%function\n{item}: bx lr\n"
                                                   for item in exports.split())
                          + ".data\n" + "".join(f".weak {item}\n" for item in weak.split())
                          + "".join(f".word {item}\n" for item in (imports + " " + weak).split()))
        run("arm-linux-gnueabihf-as", "-march=armv7-a", str(source), "-o", f"{source}.o")
        run("arm-linux-gnueabihf-ld", "-shared", f"{source}.o", "-o", str(target),
            *(f"--undefined={item}" for item in unreferenced.split()))
        return BoundaryImage(name, target)

    @unittest.skipUnless(COMPILER, "a C compiler is required")
    def test_functions_behave_and_the_list_matches_the_source(self) -> None:
        objects = []
        for source in sorted(SOURCE.glob("*.c")):
            if source.name == "tests.c":
                continue
            target = self.root / f"{source.stem}.o"
            # -O0 keeps the C library from replacing calls with inline versions of its own.
            command = [COMPILER, "-std=c11", "-D_GNU_SOURCE", "-O0", "-fno-builtin", "-Wall", "-Wextra", "-Werror",
                       "-c", str(source), "-o", str(target)]
            result = subprocess.run(command, capture_output=True, text=True, timeout=60)
            self.assertEqual(result.returncode, 0, result.stderr)
            for old, new in (("__isoc23_", ""), ("", "a32_")):  # Some C libraries rename a few functions first.
                subprocess.run(["objcopy", *(f"--redefine-sym={old}{name}={new}{name}" for name in sorted(PROVIDED)),
                                str(target)], check=True)
            objects.append(str(target))
        table = subprocess.run(["nm", "-g", "--defined-only", *objects], capture_output=True, text=True, check=True).stdout
        defined = {line.split()[2].removeprefix("a32_") for line in table.splitlines() if len(line.split()) == 3}
        self.assertEqual(sorted((defined | {"tkill"}) ^ PROVIDED), [])  # tkill() needs Android's system call numbers.
        program = self.root / "tests"
        result = subprocess.run([COMPILER, "-std=c11", "-D_GNU_SOURCE", "-O1", "-Wall", "-Wextra", "-Werror", "-pthread",
                                 str(SOURCE / "tests.c"), *objects, "-lz", "-o", str(program)],
                                capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr)
        result = subprocess.run([str(program)], capture_output=True, text=True, timeout=60,
                                env={**os.environ, "ARMPORT_TEST": "from the process"})
        self.assertEqual((result.returncode, result.stdout), (0, "GUEST_LIBC decision=PASS\n"), result.stderr)

    @unittest.skipUnless(ARM, "ARM binutils are required")
    def test_a_game_gets_only_what_it_lacks_and_whole_families(self) -> None:
        game = self.library("libgame.so", "strlen sleep setenv getenv mmap mystery helper_call")
        helper = self.library("libhelper.so", "strlen", "helper_call")
        self.assertEqual(required_functions([game, helper]), (["getenv", "mmap", "setenv", "sleep"], ["mystery"]))
        # Without setenv() Android's own getenv() stays in use.
        self.assertEqual(required_functions([self.library("libplain.so", "getenv strlen")]), ([], []))
        # A game's own copy wins.
        self.assertEqual(required_functions([self.library("libuser.so", "sleep"), self.library("libown.so", "", "sleep")]),
                         ([], []))
        self.assertTrue(all(family <= PROVIDED for family in FAMILIES))

    @unittest.skipUnless(ARM, "ARM binutils are required")
    def test_symbol_of_desktop_start_files_stays_null(self) -> None:
        image = self.library("libgame.so", "strlen", weak="data_start")
        entry, = [item for item in build_boundary_ledger([image])["entries"] if item["symbol"] == "data_start"]
        self.assertEqual(entry["boundary_class"], "WEAK_ABSENT")


if __name__ == "__main__":
    unittest.main()

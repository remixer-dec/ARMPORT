from __future__ import annotations

import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "native/sr_guest_stdcpp"
COMPILER = shutil.which("clang++-19") or shutil.which("clang++")


@unittest.skipUnless(COMPILER, "Clang C++ is required for retained Bionic C11 atomics")
class GuestStdCppTests(unittest.TestCase):
    def test_arm_guard_width_lifecycle_contention_retry_errno_and_fatal_entry(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            objects = []
            names = {"__cxa_guard_acquire": "sr_guest_guard_acquire",
                     "__cxa_guard_release": "sr_guest_guard_release",
                     "__cxa_guard_abort": "sr_guest_guard_abort",
                     "__cxa_pure_virtual": "sr_guest_pure_virtual"}
            for name in ("__cxa_guard", "__cxa_pure_virtual"):
                output = root / (name + ".o")
                command = [COMPILER, "-std=c++11", "-O2", "-Wall", "-Wextra", "-Werror",
                           "-D__arm__", "-DSR_STDCXX_HOST_TEST", "-include", "stdint.h",
                           "-I", str(SOURCE), *[f"-D{k}={v}" for k, v in names.items()],
                           "-c", str(SOURCE / (name + ".cpp")), "-o", str(output)]
                result = subprocess.run(command, capture_output=True, text=True, timeout=60)
                self.assertEqual(result.returncode, 0, result.stderr)
                objects.append(output)
            executable = root / "guard-tests"
            result = subprocess.run([COMPILER, "-std=c++11", "-O2", "-pthread", "-Wall",
                                     "-Wextra", "-Werror", str(SOURCE / "tests.cpp"),
                                     *map(str, objects), "-o", str(executable)],
                                    capture_output=True, text=True, timeout=60)
            self.assertEqual(result.returncode, 0, result.stderr)
            result = subprocess.run([str(executable)], capture_output=True, text=True, timeout=60)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn("contention=80 threads=960 pure_virtual=SIGABRT", result.stdout)

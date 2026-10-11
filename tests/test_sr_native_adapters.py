"""Native non-scalar ABI and independent memory API providers."""
import platform
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(platform.machine() == "aarch64" and shutil.which("gcc"), "native AArch64")
class SrNativeAdapterTests(unittest.TestCase):
    def test_native_real_file_effect_os_results_errno_and_resource_bounds(self):
        with tempfile.TemporaryDirectory(prefix="sr-native-file-") as temporary:
            binary = Path(temporary) / "file"
            native = ROOT / "native/sr_trace"
            result = subprocess.run(["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                                     "-I", str(native), "-I", str(ROOT / "native/sr_runtime"),
                                     str(native / "sr_e2_file_effects.c"), str(native / "tests/e2_file_tests.c"),
                                     "-o", str(binary)], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            run = subprocess.run([str(binary), str(Path(temporary) / "sandbox")], capture_output=True, text=True, timeout=10)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)

    def test_native_bounded_string_effect_against_libc_and_unreadable_near_misses(self):
        with tempfile.TemporaryDirectory(prefix="sr-native-string-") as temporary:
            binary = Path(temporary) / "string"
            native = ROOT / "native/sr_trace"
            result = subprocess.run(["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                                     "-Wno-stringop-truncation", "-I", str(native), "-I", str(ROOT / "native/sr_runtime"),
                                     str(native / "sr_e2_memory_effects.c"), str(native / "tests/e2_string_tests.c"),
                                     "-o", str(binary)], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            run = subprocess.run([str(binary)], capture_output=True, text=True, timeout=10)
            self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            self.assertIn("vectors=192", run.stdout)

    def test_native_cursor_mapping_sampling_mark_parity_and_whole_admission(self):
        with tempfile.TemporaryDirectory(prefix="sr-native-cursor-") as temporary:
            binary = Path(temporary) / "cursor"
            native = ROOT / "native/sr_trace"
            result = subprocess.run(["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-pthread",
                                     "-DSR_E2_TRACE_REQUIRED", "-I", str(native), "-I", str(ROOT / "native/sr_runtime"),
                                     str(native / "sr_e2_trace.c"), str(native / "sr_e2_memory_effects.c"),
                                     str(native / "sr_e2_cursor.c"), str(native / "tests/e2_cursor_tests.c"),
                                     "-o", str(binary)], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            for mode in ("replay", "record", "unadmitted", "duplicate-map", "bad-sequence", "partial-map",
                         "metadata", "unbound", "arguments", "reentry", "phase", "input", "missing",
                         "freeze-record", "freeze-replay", "activity-scope", "activity-wrong-event",
                         "activity-replay", "runtime-metadata"):
                with self.subTest(mode=mode):
                    run = subprocess.run([str(binary), mode], capture_output=True, text=True, timeout=10)
                    self.assertEqual(run.returncode, 0, run.stdout + run.stderr)

    def test_checked_batch_semantics_and_terminal_controls(self):
        with tempfile.TemporaryDirectory(prefix="sr-native-adapters-") as temporary:
            binary = Path(temporary) / "adapters"
            native = ROOT / "native/sr_trace"
            result = subprocess.run(["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror",
                                     "-I", str(native), "-I", str(ROOT / "native/sr_runtime"),
                                     str(native / "sr_e2_trace.c"), str(native / "sr_e2_memory_effects.c"),
                                     str(native / "tests/e2_adapter_tests.c"), "-o", str(binary)],
                                    capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            for mode in ("success", "alias", "conflict", "bounds", "errno-alias", "source-alias",
                         "unadmitted", "scalar-bypass", "reentry"):
                with self.subTest(mode=mode):
                    run = subprocess.run([str(binary), mode], capture_output=True, text=True)
                    self.assertEqual(run.returncode, 0, run.stdout + run.stderr)

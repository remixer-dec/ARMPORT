from __future__ import annotations

import platform
import shutil
import signal
import subprocess
import tempfile
import unittest
from pathlib import Path

from armport.sr_hook import build_sr_hook_tests


@unittest.skipUnless(platform.machine() == "aarch64" and shutil.which("gcc"),
                     "the SR-M1 trampoline gate runs on native AArch64 with gcc")
class SrHookTrampolineTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.temporary = tempfile.TemporaryDirectory(prefix="sr-m1-")
        cls.binary = build_sr_hook_tests(Path(cls.temporary.name) / "hook_tests")

    @classmethod
    def tearDownClass(cls) -> None:
        cls.temporary.cleanup()

    def run_case(self, case: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run([str(self.binary), case], check=False, capture_output=True,
                              text=True, timeout=120)

    def test_replace_chain_nested_and_uninstall_preserve_caller_state(self) -> None:
        completed = self.run_case("hooks")
        self.assertEqual(completed.returncode, 0, completed.stderr)

    def test_nested_chain_on_four_threads(self) -> None:
        completed = self.run_case("threads")
        self.assertEqual(completed.returncode, 0, completed.stderr)

    def test_external_backend_preserves_arm32_contract_and_restores_entry(self) -> None:
        completed = self.run_case("external_backend")
        self.assertEqual(completed.returncode, 0, completed.stderr)

    def test_external_backend_works_when_entire_near_branch_range_is_occupied(self) -> None:
        completed = self.run_case("external_backend_far")
        self.assertEqual(completed.returncode, 0, completed.stderr)

    def test_unhooked_exception_reaches_its_catch_pad(self) -> None:
        completed = self.run_case("eh_unhooked")
        self.assertEqual(completed.returncode, 0, completed.stderr)

    def test_exception_through_hooked_frame_traps(self) -> None:
        completed = self.run_case("trap_eh_hooked")
        self.assertEqual(completed.returncode, -signal.SIGABRT, completed.stderr)
        self.assertIn("name=SR_EH_ACROSS_HOST", completed.stderr)
        self.assertIn("SR-REPORT end", completed.stderr)


if __name__ == "__main__":
    unittest.main()

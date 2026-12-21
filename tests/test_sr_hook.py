from __future__ import annotations

import platform
import shutil
import signal
import subprocess
import tempfile
import unittest
from pathlib import Path

from armport.io import env_setting
from armport.sr_hook import build_sr_hook_tests


@unittest.skipUnless(platform.machine() == "aarch64" and shutil.which("gcc")
                     and env_setting("ARMPORT_MOD_CPP_DIR"),
                     "the SR-M1 trampoline gate runs on native AArch64 with gcc and "
                     "ARMPORT_MOD_CPP_DIR")
class SrHookTrampolineTests(unittest.TestCase):
    def test_pending_status_crosses_guest_edges_and_observes_at_every_hook_backend(self):
        completed = self.run_case('status_boundaries')
        self.assertEqual(completed.returncode, 0, completed.stderr)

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

    def test_stack_spans_validate_full_ranges_and_nearest_shadow(self) -> None:
        completed = self.run_case("stack_spans")
        self.assertEqual(completed.returncode, 0, completed.stderr)

    def test_by_value_guest_call_matches_call_guest_and_reports_misses(self) -> None:
        completed = self.run_case("call_guest4")
        self.assertEqual(completed.returncode, 0, completed.stderr)

    def test_typed_stack_restores_words_across_real_nested_guest_calls(self) -> None:
        completed = self.run_case("typed_stack")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn('typed_stack=PASS', completed.stdout)

    def test_typed_stack_restore_rechecks_permissions_after_native_call(self) -> None:
        completed = self.run_case("stack_restore_denied")
        self.assertEqual(completed.returncode, -signal.SIGABRT, completed.stderr)
        self.assertIn("cannot restore the caller's ARM32 stack arguments", completed.stderr)

    def test_originals_replayed_outside_their_call_get_their_stack_arguments(self) -> None:
        completed = self.run_case("detached_original")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn("detached_original=PASS", completed.stdout)

    def test_nested_chain_on_four_threads(self) -> None:
        completed = self.run_case("threads")
        self.assertEqual(completed.returncode, 0, completed.stderr)

    def test_direct_hook_handles_declines_chains_and_uses_far_island(self) -> None:
        completed = self.run_case("direct")
        self.assertEqual(completed.returncode, 0, completed.stderr)

    def test_leaf_hook_keeps_caller_state_and_reads_stack_arguments(self) -> None:
        completed = self.run_case("leaf")
        self.assertEqual(completed.returncode, 0, completed.stderr)

    def test_hook_cost_benchmark_runs(self) -> None:
        completed = self.run_case("bench")
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn("direct, handled", completed.stdout)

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

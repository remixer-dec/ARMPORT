from __future__ import annotations

import signal
import subprocess
import tempfile
import unittest
from pathlib import Path

from armport.sr_runtime import build_sr_duplicate_runtime_test, build_sr_runtime_tests


class SrRuntimeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._temporary = tempfile.TemporaryDirectory(prefix="armport-sr-runtime-")
        cls.binary = build_sr_runtime_tests(Path(cls._temporary.name) / "sr_runtime_tests")
        cls.duplicate_loader, cls.duplicate_a, cls.duplicate_b = build_sr_duplicate_runtime_test(
            Path(cls._temporary.name) / "duplicate-runtime"
        )

    @classmethod
    def tearDownClass(cls) -> None:
        cls._temporary.cleanup()

    def run_case(self, case: str, *, timeout: int = 60) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [str(self.binary), case],
            check=False,
            capture_output=True,
            text=True,
            timeout=timeout,
        )

    def test_window(self) -> None:
        completed = self.run_case("window")
        self.assertEqual(completed.returncode, 0, completed.stderr)

    def test_heap_basic(self) -> None:
        completed = self.run_case("heap_basic")
        self.assertEqual(completed.returncode, 0, completed.stderr)

    def test_heap_randomized_registry_stress(self) -> None:
        completed = self.run_case("heap_stress", timeout=180)
        self.assertEqual(completed.returncode, 0, completed.stderr)

    def test_heap_eight_threads(self) -> None:
        completed = self.run_case("heap_threads", timeout=180)
        self.assertEqual(completed.returncode, 0, completed.stderr)

    def test_contexts_eight_threads(self) -> None:
        completed = self.run_case("contexts")
        self.assertEqual(completed.returncode, 0, completed.stderr)

    def test_dispatch_and_lookup_exports(self) -> None:
        completed = self.run_case("dispatch")
        self.assertEqual(completed.returncode, 0, completed.stderr)

    def test_ehabi_backtrace(self) -> None:
        completed = self.run_case("ehabi")
        self.assertEqual(completed.returncode, 0, completed.stderr)

    def test_resume(self) -> None:
        completed = self.run_case("resume")
        self.assertEqual(completed.returncode, 0, completed.stderr)

    def test_svc_handler(self) -> None:
        completed = self.run_case("svc_handler")
        self.assertEqual(completed.returncode, 0, completed.stderr)

    def test_initializers_once_in_image_order(self) -> None:
        completed = self.run_case("init")
        self.assertEqual(completed.returncode, 0, completed.stderr)

    def test_two_library_registration_fmod_then_mbexp(self) -> None:
        completed = self.run_case("two_libraries_ab")
        self.assertEqual(completed.returncode, 0, completed.stderr)

    def test_two_library_registration_mbexp_then_fmod(self) -> None:
        completed = self.run_case("two_libraries_ba")
        self.assertEqual(completed.returncode, 0, completed.stderr)

    def test_duplicate_library_registration_fails_closed(self) -> None:
        completed = self.run_case("duplicate_registration")
        self.assertEqual(completed.returncode, -signal.SIGABRT, completed.stderr)
        self.assertIn("reason=duplicate library registration", completed.stderr)

    def test_build_id_mismatch_fails_closed(self) -> None:
        completed = self.run_case("build_mismatch")
        self.assertEqual(completed.returncode, -signal.SIGABRT, completed.stderr)
        self.assertIn("reason=link-kit build or library-set mismatch", completed.stderr)

    def test_second_runtime_instance_fails_closed(self) -> None:
        completed = subprocess.run(
            [str(self.duplicate_loader), str(self.duplicate_a), str(self.duplicate_b)],
            check=False,
            capture_output=True,
            text=True,
            timeout=60,
        )
        self.assertEqual(completed.returncode, -signal.SIGABRT, completed.stderr)
        self.assertIn("reason=second runtime instance", completed.stderr)

    def test_trap_attributed_to_fmod_library(self) -> None:
        completed = self.run_case("trap_library_a")
        self.assertEqual(completed.returncode, -signal.SIGABRT, completed.stderr)
        self.assertIn("library=libfmodex.so", completed.stderr)

    def test_trap_attributed_to_mbexp_library(self) -> None:
        completed = self.run_case("trap_library_b")
        self.assertEqual(completed.returncode, -signal.SIGABRT, completed.stderr)
        self.assertIn("library=libMBExpMobile.so", completed.stderr)

    def assert_trap(self, case: str, name: str, extra: str | None = None) -> None:
        completed = self.run_case(case)
        self.assertEqual(completed.returncode, -signal.SIGABRT, completed.stderr)
        self.assertIn(f"name={name}", completed.stderr)
        self.assertIn("SR-REPORT end", completed.stderr)
        if extra is not None:
            self.assertIn(extra, completed.stderr)

    def test_dispatch_miss_report(self) -> None:
        self.assert_trap("trap_dispatch_miss", "SR_INDIRECT_MISS")

    def test_dispatch_isa_report(self) -> None:
        self.assert_trap("trap_dispatch_isa", "SR_ISA_MISMATCH")

    def test_return_mismatch_report(self) -> None:
        self.assert_trap("trap_return", "SR_RET_MISMATCH", "source=brk-word")

    def test_guest_fault_report(self) -> None:
        self.assert_trap("trap_guest_fault", "SR_FATAL_GUEST_FAULT", "guest=0x00000010")

    def test_architectural_alignment_marker_is_a_guest_fault_not_unsupported_trap(self) -> None:
        completed = self.run_case("trap_alignment_fault")
        self.assertEqual(completed.returncode, -signal.SIGABRT, completed.stderr)
        self.assertIn("name=SR_FATAL_GUEST_FAULT", completed.stderr)
        self.assertIn("reason=guest alignment fault", completed.stderr)
        self.assertIn("guest=0x00020001", completed.stderr)
        self.assertIn("source=brk-word", completed.stderr)
        self.assertIn("SR-REPORT end", completed.stderr)

    def test_unhandled_svc_report(self) -> None:
        self.assert_trap("trap_svc", "SR_SYSCALL_UNSUPPORTED")

    def test_exception_across_host_report(self) -> None:
        self.assert_trap("trap_eh_cross", "SR_EH_ACROSS_HOST")

    def test_setjmp_longjmp_restores_guest_state_and_mask(self) -> None:
        completed = self.run_case("setjmp_longjmp")
        self.assertEqual(completed.returncode, 0, completed.stderr)

    def test_siglongjmp_leaves_a_guest_signal_handler(self) -> None:
        completed = self.run_case("setjmp_signal_boundary")
        self.assertEqual(completed.returncode, 0, completed.stderr)

    def test_longjmp_across_host_boundary_report(self) -> None:
        self.assert_trap("trap_longjmp_cross", "SR_EH_ACROSS_HOST",
                         "reason=longjmp crossed a host boundary")

    def test_eh_boundary_entry_ends_forced_unwind(self) -> None:
        completed = self.run_case("eh_boundary")
        self.assertEqual(completed.returncode, 0, completed.stderr)

    def test_exception_search_reaching_host_boundary_report(self) -> None:
        self.assert_trap("trap_eh_boundary", "SR_EH_ACROSS_HOST",
                         "reason=exception reached a host-to-guest boundary")

    def test_host_crash_chains_without_sr_report(self) -> None:
        completed = self.run_case("host_crash")
        self.assertEqual(completed.returncode, -signal.SIGSEGV, completed.stderr)
        self.assertNotIn("SR-REPORT", completed.stderr)


if __name__ == "__main__":
    unittest.main()

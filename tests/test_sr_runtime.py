from __future__ import annotations

import re
import signal
import gzip
import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from armport.sr_runtime import build_sr_duplicate_runtime_test, build_sr_runtime_tests
from armport.sr_symbolizer import write_symbolizer_artifact, load_symbolizer_artifact
from tools.sr_live_capture import LogStream


class SrRuntimeTests(unittest.TestCase):
    def test_lazy_status_is_exact_at_reverse_return_and_native_fpsr_is_restored(self):
        completed = self.run_case('lazy_status_return')
        self.assertEqual(completed.returncode, 0, completed.stderr)

    def test_compact_pc_map_preserves_dispatch_and_signal_fault_attribution(self):
        dispatch=self.run_case('compact_dispatch')
        self.assertEqual(dispatch.returncode,0,dispatch.stderr)
        fault=self.run_case('compact_fault')
        self.assertEqual(fault.returncode,-signal.SIGABRT,fault.stderr)
        self.assertIn('name=SR_FATAL_GUEST_FAULT',fault.stderr)
        self.assertIn('source=host-map',fault.stderr)
        self.assertIn('guest=0x10006000',fault.stderr)

    def test_real_native_thunk_trap_reports_image_offset_and_preserves_guest_lr(self):
        completed=self.run_case('trap_native_thunk')
        self.assertEqual(completed.returncode,-signal.SIGABRT,completed.stderr)
        self.assertIn('name=SR_HANDLE_INVALID',completed.stderr)
        self.assertRegex(completed.stderr,r'SR-REPORT pc guest=unknown isa=unknown source=unknown library=runtime-test.so host-offset=-?[0-9a-f]+')
        self.assertIn('r14=0x10004004',completed.stderr)
        self.assertNotIn('source=brk-word',completed.stderr)
        # Feed the actual runtime report through the automatic collector path.
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary); library=root/'runtime-test.so'; library.mkdir()
            row=dict(function='diagnostic:caller',symbol='runtime_guest_dispatch_caller',
                     host_start=0,host_end=4,guest_pc=0x10004000,isa='A32',size=4,
                     encoding='000000eb',instruction='bl')
            with gzip.open(library/'sr-map.jsonl.gz','wt') as stream:
                stream.write(json.dumps(row)+'\n')
            (library/'entries.jsonl').write_text(json.dumps(dict(function=row['function'],guest=row['guest_pc'],kind='primary_function_entry'))+'\n')
            report=write_symbolizer_artifact({'runtime-test.so':library},root/'map',
                build_id='L1-trap-test',linked_images={'runtime-test.so':self.binary})
            capture=LogStream(root/'capture',42,load_symbolizer_artifact(Path(report['artifact'])))
            for line in completed.stderr.splitlines():
                if line.startswith('SR-REPORT '):
                    capture.feed(f'{capture.sequence+1}\t10-07 12:00:00.000 42 43 E armport-sr: {line}\n'.encode())
            capture.finish(1)
            results=json.loads((root/'capture'/'symbolized-fatals.json').read_text())
            self.assertEqual(len(results),1)
            self.assertEqual(results[0]['native_symbol'],'runtime_test_native_thunk')
            self.assertEqual(results[0]['guest_pc'],0x10004000)
            self.assertEqual(results[0]['guest_call_site_status'],'MAPPED_RETURN_SITE')

    def test_fatal_trap_aborts_through_the_crash_handler_present_at_install(self):
        reported=self.run_case('trap_crash_reporter')
        self.assertEqual(reported.returncode,42,reported.stderr)
        self.assertIn('name=SR_FATAL_GUEST_FAULT',reported.stderr)
        self.assertIn('crash-reporter SIGABRT',reported.stderr)
        # Near miss: a SIGABRT handler set after install (guest code) is not run.
        late=self.run_case('trap_late_abort_handler')
        self.assertEqual(late.returncode,-signal.SIGABRT,late.stderr)
        self.assertIn('name=SR_FATAL_GUEST_FAULT',late.stderr)
        self.assertNotIn('crash-reporter SIGABRT',late.stderr)

    def test_native_image_ambiguity_and_non_elf_anchor_fail_closed(self):
        completed=self.run_case('trap_native_thunk_ambiguous')
        self.assertEqual(completed.returncode,-signal.SIGABRT,completed.stderr)
        self.assertIn('library=runtime host-offset=unknown',completed.stderr)
        self.assertIn('guest=unknown',completed.stderr)
        self.assertEqual(self.run_case('native_image_bad_anchor').returncode,0)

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

    def test_start_text(self) -> None:
        completed = self.run_case("start_text")
        self.assertEqual(completed.returncode, 0, completed.stderr)

    def test_engine_function(self) -> None:
        completed = self.run_case("engine_function")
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

    def test_initializers_before_mod_call_preserve_later_data(self) -> None:
        completed = self.run_case("init_from_call")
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

    def test_kernel_user_helpers(self) -> None:
        completed = self.run_case("kuser_helpers")
        self.assertEqual(completed.returncode, 0, completed.stderr)

    def test_kernel_helper_page_rejects_other_addresses(self) -> None:
        self.assert_trap("trap_kuser_unknown", "SR_INDIRECT_MISS", "detail=0xffff0f00")

    def test_fault_in_a_kernel_helper_names_the_address_and_caller(self) -> None:
        completed = self.run_case("trap_kuser_fault")
        self.assertEqual(completed.returncode, -signal.SIGABRT, completed.stderr)
        self.assertIn("name=SR_FATAL_GUEST_FAULT", completed.stderr)
        self.assertIn("fault guest=0x00000000", completed.stderr)
        self.assertIn("r14=0x10015020", completed.stderr)

    def test_dispatch_isa_report(self) -> None:
        self.assert_trap("trap_dispatch_isa", "SR_ISA_MISMATCH")

    def test_dispatch_profile_build_counts_hits_misses_and_sites(self) -> None:
        binary = build_sr_runtime_tests(Path(self._temporary.name) / "sr_runtime_profile",
                                        defines=("SR_DISPATCH_PROFILE",))
        completed = subprocess.run([str(binary), "dispatch"], check=False, capture_output=True,
                                   text=True, timeout=60)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        summary = re.search(r"sr-dispatch-profile dump=1 calls=(\d+) hits=(\d+) cold=(\d+) "
                            r"conflict=(\d+) sites=(\d+) dropped=0", completed.stderr)
        self.assertIsNotNone(summary, completed.stderr)
        calls, hits, cold, conflict, sites = map(int, summary.groups())
        self.assertEqual(calls, hits + cold + conflict)
        # The hostcall caller's site alternates ARM and Thumb forms of one
        # target: both are recorded, and each switch is a conflict miss.
        site = "site=0x10015000"
        self.assertIn(f"{site} target=0x10003001 count=3", completed.stderr)
        self.assertIn(f"{site} target=0x10003000 count=3", completed.stderr)
        self.assertGreaterEqual(conflict, 5)
        self.assertGreater(hits, 0)
        self.assertGreaterEqual(sites, 3)
        from tools.sr_dispatch_profile_report import report
        lines = report(completed.stderr)
        self.assertTrue(lines[0].startswith(f"dispatch_profile calls={calls} "), lines)
        self.assertIn("site=0x10015000 calls=8 targets=3", "\n".join(lines))

    def test_feature_variant_tables_bind_reject_and_apply(self) -> None:
        binary = build_sr_runtime_tests(Path(self._temporary.name) / "sr_runtime_variants",
                                        defines=("SR_VARIANTS_TEST",))
        completed = subprocess.run([str(binary), "feature_variants"], check=False,
                                   capture_output=True, text=True, timeout=60)
        self.assertEqual(completed.returncode, 0, completed.stderr)

    def test_feature_variant_helper_binding_and_setting(self) -> None:
        root = Path(__file__).resolve().parents[1] / "native" / "sr_runtime"
        cases = (("current", "SR_FV_ABI", {}, True), ("off", "SR_FV_ABI",
                 {"ARMPORT_SR_FEATURE_VARIANTS": "off"}, False), ("other-abi", "99U", {}, False))
        for name, abi, environment, looked_up in cases:
            with self.subTest(case=name):
                directory = Path(self._temporary.name) / f"variants-{name}"
                directory.mkdir()
                subprocess.run(["gcc", "-shared", "-fPIC", "-O2", f"-DFIXTURE_ABI={abi}",
                                "-I", str(root), str(root / "tests" / "variants_fixture.c"),
                                "-o", str(directory / "libflagbooster.so")], check=True)
                completed = subprocess.run(
                    [str(self.binary), "dispatch"], check=False, capture_output=True, text=True,
                    timeout=60, env={"LD_LIBRARY_PATH": str(directory), **environment})
                self.assertEqual(completed.returncode, 0, completed.stderr)
                self.assertEqual("fixture lookup " in completed.stderr, looked_up, completed.stderr)

    def test_dispatch_to_zero_reports_a_miss(self) -> None:
        self.assert_trap("trap_dispatch_zero", "SR_INDIRECT_MISS")

    def test_return_mismatch_report(self) -> None:
        self.assert_trap("trap_return", "SR_RET_MISMATCH", "source=brk-word")

    def test_guest_fault_report(self) -> None:
        completed = self.run_case("trap_guest_fault")
        self.assertEqual(completed.returncode, -signal.SIGABRT, completed.stderr)
        self.assertIn("name=SR_FATAL_GUEST_FAULT", completed.stderr)
        self.assertIn("guest=0x00000010", completed.stderr)
        self.assertIn("SR-REPORT memory r0 base=0x00000000 offset=0 unreadable", completed.stderr)
        memory = [line for line in completed.stderr.splitlines()
                  if line.startswith("SR-REPORT memory ")]
        self.assertLessEqual(len(memory), 12)
        self.assertIn("SR-REPORT end", completed.stderr)

    def test_unmapped_guest_fault_keeps_memory_and_host_caller_evidence(self):
        completed=self.run_case('trap_guest_fault_nomap')
        self.assertEqual(completed.returncode,-signal.SIGABRT,completed.stderr)
        self.assertIn('pc guest=unknown',completed.stderr)
        self.assertIn('fault guest=0x00000010',completed.stderr)
        self.assertIn('SR-REPORT memory sp ',completed.stderr)
        chain=next(line for line in completed.stderr.splitlines() if 'SR-REPORT frame-chain' in line)
        self.assertRegex(chain,r'\[library=runtime-test.so host-offset=-?[0-9a-f]+\]')

    def test_architectural_alignment_marker_is_a_guest_fault_not_unsupported_trap(self) -> None:
        completed = self.run_case("trap_alignment_fault")
        self.assertEqual(completed.returncode, -signal.SIGABRT, completed.stderr)
        self.assertIn("name=SR_FATAL_GUEST_FAULT", completed.stderr)
        self.assertIn("reason=guest alignment fault", completed.stderr)
        self.assertIn("guest=0x00020001", completed.stderr)
        self.assertIn("source=brk-word", completed.stderr)
        self.assertIn("SR-REPORT end", completed.stderr)

    def test_mapped_alignment_marker_takes_its_pc_from_the_host_map(self) -> None:
        completed = self.run_case("trap_mapped_alignment_fault")
        self.assertEqual(completed.returncode, -signal.SIGABRT, completed.stderr)
        self.assertIn("name=SR_FATAL_GUEST_FAULT", completed.stderr)
        self.assertIn("reason=guest alignment fault", completed.stderr)
        self.assertIn("guest=0x00020001", completed.stderr)
        self.assertIn("guest=0x100060c0", completed.stderr)
        self.assertIn("source=host-map", completed.stderr)
        self.assertNotIn("source=brk-word", completed.stderr)
        self.assertIn("SR-REPORT end", completed.stderr)

    def test_architectural_undefined_marker_reports_guest_sigill(self) -> None:
        completed = self.run_case("trap_undefined_fault")
        self.assertEqual(completed.returncode, -signal.SIGABRT, completed.stderr)
        self.assertIn("name=SR_FATAL_GUEST_FAULT", completed.stderr)
        self.assertIn("reason=guest undefined instruction", completed.stderr)
        self.assertIn("detail=0x00000004", completed.stderr)
        self.assertIn("guest=0x10006084", completed.stderr)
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

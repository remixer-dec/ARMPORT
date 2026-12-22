from __future__ import annotations

import copy
import io
import platform
import shutil
import subprocess
import tempfile
import tarfile
import unittest
from pathlib import Path

from armport.io import stable_digest, write_json
from armport.sr_e2_native import (compile_native_fixture, native_fixture_status,
                                  ingest_device_capture, prepare_native_fixture,
                                  prepare_scalar_contract, render_device_runner)
from armport.sr_replay_trace import read_trace, write_trace
from armport.sr_trace import TraceError, load_trace_plan


class SrE2NativeContractTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="sr-e2-native-contract-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.kit = self.root / "kit"
        prepare_native_fixture(self.kit)

    def changed_plan(self, change) -> Path:
        plan = load_trace_plan(self.kit / "trace-plan.json")
        change(plan)
        plan["trace_plan_id"] = stable_digest({k: v for k, v in plan.items() if k != "trace_plan_id"})
        path = self.root / "changed.json"
        write_json(path, plan)
        return path

    def test_complete_native_contract_preserves_abi_padding_threads_and_wide_results(self) -> None:
        header, result = prepare_scalar_contract(self.kit / "trace-plan.json", self.kit / "reference.trace", ["getpid"])
        self.assertEqual((result["imports"], result["records"], result["threads"]), (4, 14, 2))
        self.assertIn('"diagnostic_wide",6,2,0},61,0}', header)
        self.assertEqual(result["replay_imports"], ["getpid"])

    def test_whole_plan_rejects_pointer_output_buffer_and_sampled_near_misses(self) -> None:
        changes = [lambda p: p["imports"][1]["parameters"][0].update({"class": "handle(Object)"}),
                   lambda p: p["imports"][1].update({"return_class": "gptr(inout,object)"}),
                   lambda p: p["imports"][1].update({"trace_policy": "sample"}),
                   lambda p: p["imports"][1].update({"buffers": [{"argument": 0, "phase": "post"}]})]
        for change in changes:
            path = self.changed_plan(change)
            with self.assertRaisesRegex(TraceError, "NATIVE_CONTRACT"):
                prepare_scalar_contract(path, self.kit / "reference.trace", ["getpid"])

    def test_scalar_effectful_symbol_and_wrong_observer_signature_are_not_replayed(self) -> None:
        for symbols in (["diagnostic_observe"], ["missing"], ["getpid", "getpid"]):
            with self.assertRaisesRegex(TraceError, "NATIVE_REPLAY|NATIVE_SELECTION"):
                prepare_scalar_contract(self.kit / "trace-plan.json", self.kit / "reference.trace", symbols)
        path = self.changed_plan(lambda p: p["imports"][0].update({"parameters": [{"class": "int32", "word": 0, "width": 1}]}))
        with self.assertRaisesRegex(TraceError, "observer_abi_contract_differs"):
            prepare_scalar_contract(path, self.kit / "reference.trace", ["getpid"])

    def test_reference_errors_events_and_unobserved_selection_fail_closed(self) -> None:
        plan = load_trace_plan(self.kit / "trace-plan.json")
        rows = read_trace(self.kit / "reference.trace", plan)
        failed = copy.deepcopy(rows)
        failed[0]["flags"] = 1
        path = self.root / "failed.trace"
        write_trace(path, plan, failed)
        with self.assertRaisesRegex(TraceError, "SR_E2_CAPTURE"):
            prepare_scalar_contract(self.kit / "trace-plan.json", path, ["getpid"])
        event = {"kind": "event", "name": "capture.mark", "thread": 91, "sequence": 0, "arguments": [],
                 "buffers": [], "result": [0, 0], "return_class": "event", "errno": 0, "timestamp_ns": 0}
        path = self.root / "events.trace"
        write_trace(path, plan, rows + [event])
        with self.assertRaisesRegex(TraceError, "structural events"):
            prepare_scalar_contract(self.kit / "trace-plan.json", path, ["getpid"])
        path = self.root / "unobserved.trace"
        row = next(r for r in rows if r["name"] == "diagnostic_observe")
        row["sequence"] = 0
        write_trace(path, plan, [row])
        with self.assertRaisesRegex(TraceError, "unobserved"):
            prepare_scalar_contract(self.kit / "trace-plan.json", path, ["getpid"])

    def test_original_fixture_artifacts_cannot_be_overwritten(self) -> None:
        original = (self.kit / "reference.trace").read_bytes()
        with self.assertRaisesRegex(TraceError, "fresh output"):
            prepare_native_fixture(self.kit)
        self.assertEqual((self.kit / "reference.trace").read_bytes(), original)

    def archive(self, entries: list[tuple[str, bytes]], *, link: bool = False) -> bytes:
        output = io.BytesIO()
        with tarfile.open(fileobj=output, mode="w:gz") as archive:
            for name, data in entries:
                info = tarfile.TarInfo(name)
                info.size = len(data)
                if link:
                    info.type = tarfile.SYMTYPE
                    info.linkname = "/tmp/unsafe"
                    info.size = 0
                archive.addfile(info, None if link else io.BytesIO(data))
        return output.getvalue()

    def test_device_runner_uses_same_cohort_and_stops_on_unexpected_exit(self) -> None:
        from armport.sr_e2_native import CASES
        script = render_device_runner()
        for name, binary, mode in CASES:
            expected = 0 if name in {"record", "replay", "fault-record"} else 2
            self.assertIn(f"run_case {name} {binary} {mode} {expected} || exit 2", script)
        self.assertIn("test ! -e capture", script)
        self.assertEqual(subprocess.run(["sh", "-n"], input=script, text=True, capture_output=True).returncode, 0)

    def test_device_archive_preserves_process_failure_and_exclusive_capture(self) -> None:
        entries = [("capture/record.rc", b"133\n"), ("capture/record.stdout", b""),
                   ("capture/record.stderr", b"trap"), ("capture/record.trace", b"partial")]
        payload = self.archive(entries)
        capture = self.root / "device"
        report = ingest_device_capture(payload, capture)
        self.assertEqual((report["decision"], report["stage"], report["returncode"]), ("STOP", "record", 133))
        self.assertEqual((capture / "device-capture.tar.gz").read_bytes(), payload)
        with self.assertRaisesRegex(TraceError, "fresh capture"):
            ingest_device_capture(payload, capture)
        self.assertEqual((capture / "record.trace").read_bytes(), b"partial")

    def test_device_archive_rejects_traversal_duplicates_and_links_before_extracting(self) -> None:
        for payload in (self.archive([("capture/../escape", b"x")]),
                        self.archive([("capture/record.rc", b"0"), ("capture/record.rc", b"0")]),
                        self.archive([("capture/record.rc", b"")], link=True)):
            capture = self.root / "bad"
            with self.assertRaisesRegex(TraceError, "unsafe/unexpected/duplicate"):
                ingest_device_capture(payload, capture)
            self.assertFalse(capture.exists())

    def test_device_archive_rejects_incomplete_status_and_invalid_exit_codes(self) -> None:
        for n, data in enumerate((b"0\n", b"not-a-code", b"999")):
            with self.assertRaisesRegex(TraceError, "incomplete process|invalid process"):
                ingest_device_capture(self.archive([("capture/record.rc", data)]), self.root / f"bad-status-{n}")

    def test_android_recipe_requires_provisioned_lld_and_never_uses_system_linker(self) -> None:
        root = Path(__file__).resolve().parents[1]
        script = root / "native/sr_trace/tests/build-e2-android.sh"
        content = script.read_text()
        self.assertIn("-fuse-ld=lld", content)
        self.assertIn('test -x "$ndk/toolchains/llvm/prebuilt/linux-aarch64/bin/ld.lld"', content)
        self.assertEqual(subprocess.run(["sh", "-n", str(script)], capture_output=True).returncode, 0)

    def test_wrong_scalar_width_alignment_and_control_symbol_are_rejected(self) -> None:
        changes = [lambda p: p["imports"][1]["parameters"][0].update({"width": 2}),
                   lambda p: p["imports"][2]["parameters"][1].update({"word": 1}),
                   lambda p: p["imports"][1].update({"symbol": "bad\nname"})]
        for change in changes:
            with self.assertRaisesRegex(TraceError, "NATIVE_CONTRACT"):
                prepare_scalar_contract(self.changed_plan(change), self.kit / "reference.trace", ["getpid"])

    def test_status_stops_at_signal_negative_control_without_using_later_successes(self) -> None:
        capture = self.root / "capture"
        capture.mkdir()
        for name in ("record", "replay", "fault-record", "fault", "live-fault", "missing"):
            code = -5 if name == "live-fault" else 2 if name in {"fault", "missing"} else 0
            write_json(capture / f"{name}-status.json", {"returncode": code})
        result = native_fixture_status(capture)
        self.assertEqual((result["decision"], result["stage"], result["completed"]), ("STOP", "live-fault", 4))
        self.assertEqual(result["device_execution"], "NOT_RUN")

    @unittest.skipUnless(platform.machine() == "aarch64" and shutil.which("gcc"), "AArch64 compiler")
    def test_compile_rejects_changed_prepared_table_before_creating_binaries(self) -> None:
        header = self.kit / "e2_fixture_contract.h"
        header.write_text(header.read_text().replace('"getpid"', '"wrong"'))
        with self.assertRaisesRegex(TraceError, "NATIVE_BINDING"):
            compile_native_fixture(self.kit)
        self.assertFalse((self.kit / "native-e2-correct").exists())

    @unittest.skipUnless(platform.machine() == "aarch64" and shutil.which("gcc"), "AArch64 compiler")
    def test_scalar_backend_and_fixture_compile_with_strict_warnings(self) -> None:
        compile_native_fixture(self.kit)
        # Exclusive-create is checked without rerunning the stopped campaign.
        existing = self.root / "existing.trace"
        existing.write_bytes(b"preserved")
        result = subprocess.run([str(self.kit / "native-e2-correct"), "record", str(existing)], capture_output=True)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(existing.read_bytes(), b"preserved")
        with self.assertRaisesRegex(TraceError, "executable exists"):
            compile_native_fixture(self.kit)

    @unittest.skipUnless(platform.machine() == "aarch64" and shutil.which("gcc"), "AArch64 compiler")
    def test_corrected_result_fault_returns_error_and_finalizes_rejected_trace(self) -> None:
        compile_native_fixture(self.kit)
        path = self.root / "live-fault.trace"
        result = subprocess.run([str(self.kit / "native-e2-correct"), "live-fault", str(path)],
                                capture_output=True, text=True)
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        self.assertIn("backend=result_or_errno", result.stdout)
        with self.assertRaisesRegex(TraceError, "SR_E2_CAPTURE"):
            read_trace(path, load_trace_plan(self.kit / "trace-plan.json"))


if __name__ == "__main__":
    unittest.main()

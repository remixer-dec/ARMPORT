"""One contract-driven native binding, independently checked real effects."""
import json
import platform
import runpy
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from armport.sr_replay_trace import read_trace
from armport.sr_replay_payloads import materialize_payloads
from armport.sr_trace import BufferRule
from tests.fixtures.sr_replay_fixture import meta, plan

ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(platform.machine() == "aarch64" and shutil.which("gcc"), "native AArch64")
class SrApiBindingTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix="sr-shared-api-")
        cls.addClassCleanup(cls.temp.cleanup)
        cls.root = Path(cls.temp.name)
        cls.binary = cls.root / "check"
        native = ROOT / "native/sr_trace"
        command = ["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-pthread", "-DSR_E2_TRACE_REQUIRED",
                   "-I", str(native), "-I", str(ROOT / "native/sr_runtime")]
        command += [str(native / name) for name in ("sr_e2_trace.c", "sr_e2_cursor.c", "sr_e2_recorder.c",
            "sr_e1_observe.c", "sr_e2_payload_capture.c", "sr_e2_api_bytes.c", "sr_e2_memory_effects.c",
            "sr_e2_file_effects.c", "sr_e2_api.c", "sr_e2_api_effects.c", "tests/api_binding_tests.c")]
        build = subprocess.run(command + ["-lm", "-o", str(cls.binary)], capture_output=True, text=True)
        if build.returncode: raise AssertionError(build.stderr)
        cls.live_binary = cls.root / "live-check"
        live_command = command[:-1] + [str(native / "tests/api_live_tests.c")]
        build = subprocess.run(live_command + ["-o", str(cls.live_binary)], capture_output=True, text=True)
        if build.returncode: raise AssertionError(build.stderr)

    def test_real_stream_effects_and_partial_payload_decode(self):
        source = self.root / "stream"
        run = subprocess.run([str(self.binary), "file", str(source)], capture_output=True, text=True, timeout=30)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("file_vectors=350", run.stdout)
        m = meta(0, "controller_chosen_label", ["gptr(inout,prototype_object)", "int32", "int32", "handle(FILE)"])
        m["buffers"] = [BufferRule(0, "pre", "arg_mul_arg", a=1, b=2).as_record(),
                        BufferRule(0, "post", "arg_mul_arg", a=1, b=2).as_record()]
        p = plan([m])
        trace = Path(str(source) + ".trace")
        rows = read_trace(trace, p)
        self.assertEqual(len(rows), 3)
        self.assertEqual(rows[1]["result"], [1, 0])
        self.assertEqual([b["length"] for b in rows[1]["buffers"]], [4, 4])
        output = self.root / "payload.json"
        report = materialize_payloads(Path(str(source) + ".payload"), p, trace, output)
        self.assertEqual(report["bytes"], 4)
        data = json.loads(output.read_text())
        self.assertEqual(len(data["buffers"]), 1)

    def test_independent_device_checker_shapes_decode_real_native_recordings(self):
        checker = runpy.run_path(str(ROOT / "tools/sr_e2_backend_check.py"))
        for mode, kind, calls, length in (("file", "file", 1, 4), ("0", "callback", 2, 2), ("blocking", "blocking", 2, 0)):
            with self.subTest(kind=kind):
                prefix = self.root / ("checker-" + kind)
                binary = self.binary if mode == "file" else self.live_binary
                run = subprocess.run([str(binary), mode, str(prefix)], capture_output=True, text=True, timeout=10)
                self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
                p = checker["api_fixture_plan"](kind)
                trace = Path(str(prefix) + ".trace")
                self.assertEqual(sum(r["kind"] == "call" for r in read_trace(trace, p)), calls)
                report = materialize_payloads(Path(str(prefix) + ".payload"), p, trace, Path(str(prefix) + ".json"))
                self.assertEqual(report["bytes"], length)

    def test_same_binding_handles_queries_and_preserves_failed_output(self):
        run = subprocess.run([str(self.binary), "query"], capture_output=True, text=True, timeout=10)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("query_vectors=10", run.stdout)
        self.assertIn("actual_egl=no", run.stdout)  # Real EGL is a separate Android gate.

    def test_same_binding_handles_bounded_resource_bytes_and_requires_live_ownership(self):
        run = subprocess.run([str(self.binary), "bytes-query"], capture_output=True, text=True, timeout=10)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("bytes_query_vectors=8 actual_configuration=no", run.stdout)

    def test_shared_contract_wide_alignment_pointer_result_and_resource_lifetime(self):
        run = subprocess.run([str(self.binary), "contracts"], capture_output=True, text=True, timeout=10)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("wide_padding,address_result,typed_resource_result", run.stdout)

    def test_shared_resource_correspondence_uses_actual_current_lifetimes(self):
        for mode in ("resources", "logical"):
            with self.subTest(mode=mode):
                run = subprocess.run([str(self.binary), mode], capture_output=True, text=True, timeout=10)
                self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
                self.assertIn("shared-api PASS", run.stdout)

    def test_shared_softfp_effect_preserves_exact_bits_errors_and_alignment(self):
        run = subprocess.run([str(self.binary), "math"], capture_output=True, text=True, timeout=10)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("softfp_math_functions=7 vectors=70", run.stdout)

    def test_live_binding_real_nested_callbacks_and_concurrent_blocking(self):
        for mode in ("0", "1", "2", "3", "blocking"):
            with self.subTest(mode=mode):
                prefix = self.root / ("live-" + mode)
                run = subprocess.run([str(self.live_binary), mode, str(prefix)],
                                     capture_output=True, text=True, timeout=10)
                self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
                self.assertIn("live-api PASS", run.stdout)
                m = meta(0, "wait_contract", ["gptr(in,object)"])
                if mode == "blocking":
                    p = plan([m, meta(1, "post_contract", ["gptr(in,object)"])])
                    report = materialize_payloads(Path(str(prefix) + ".payload"), p,
                                                  Path(str(prefix) + ".trace"), Path(str(prefix) + ".json"))
                    self.assertEqual(report["buffers"], 0)
                elif mode == "0":
                    m = meta(0, "sort_contract", ["gptr(inout,object)", "uint32", "uint32", "gfnptr(callback)"], "void")
                    m["buffers"] = [BufferRule(0, "pre", "arg_mul_arg", a=1, b=2).as_record(),
                                    BufferRule(0, "post", "arg_mul_arg", a=1, b=2).as_record()]
                    p = plan([m, meta(1, "callback_observer", ["uint32"])])
                    report = materialize_payloads(Path(str(prefix) + ".payload"), p,
                                                  Path(str(prefix) + ".trace"), Path(str(prefix) + ".json"))
                    self.assertEqual(report["bytes"], 2)

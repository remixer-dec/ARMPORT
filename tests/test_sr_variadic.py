"""Shared AAPCS variadic capture; independent wire and payload verification."""
import json
import platform
import shutil
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

from armport.sr_replay import buffer_record, read_trace, trace_imports
from armport.sr_replay_payloads import materialize_payloads, load_payloads
from armport.sr_trace import BufferRule, TraceError, iter_trace, replay_capture_parameters, write_replay_capture_kit
from armport.io import sha256_file
from tests.fixtures.sr_replay_fixture import meta, plan

ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(platform.machine() == "aarch64" and shutil.which("gcc"), "native AArch64")
class SrVariadicTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.temp = tempfile.TemporaryDirectory(prefix="sr-variadic-")
        cls.addClassCleanup(cls.temp.cleanup)
        cls.root = Path(cls.temp.name)
        native = ROOT / "native/sr_trace"
        flags = ["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-pthread", "-DSR_E2_TRACE_REQUIRED",
                 "-I", str(native), "-I", str(ROOT / "native/sr_runtime")]
        cls.layout_binary = cls.root / "layout"
        cls.record_binary = cls.root / "record"
        for output, sources in ((cls.layout_binary, ("sr_e1_observe.c", "tests/e1_variadic_tests.c")),
                (cls.record_binary, ("sr_e1_observe.c", "sr_e2_trace.c", "sr_e2_variadic.c", "sr_e2_cursor.c",
                                     "sr_e2_recorder.c", "sr_e2_payload_capture.c", "sr_e2_api.c", "sr_e2_api_bytes.c",
                                     "sr_e2_memory_effects.c", "sr_e2_file_effects.c", "tests/e2_variadic_tests.c"))):
            r = subprocess.run(flags + [str(native / s) for s in sources] + ["-o", str(output)], capture_output=True, text=True)
            if r.returncode: raise AssertionError(r.stderr)

    def setUp(self):
        self.temp_case = tempfile.TemporaryDirectory(dir=self.root)
        self.addCleanup(self.temp_case.cleanup)
        self.case = Path(self.temp_case.name)

    @staticmethod
    def fixture_plan():
        imports = []
        for i, (name, first, format_arg) in enumerate((("format_contract", 3, 2), ("scan_contract", 2, 1))):
            m = meta(i, name, ["uint32"] * first + ["varargs(aapcs_word)"] * (24 - first))
            m["variadic"] = {"mode": "scanf" if i else "printf", "format_argument": format_arg,
                             "first_word": first, "word_limit": 24}
            m["buffers"] = ([BufferRule(0, "pre", "cstring"), BufferRule(1, "pre", "cstring")] if i else
                            [BufferRule(2, "pre", "cstring"), BufferRule(0, "post", "result_nul_min_arg", a=1)])
            m["buffers"] = [b.as_record() for b in m["buffers"]]
            imports.append(m)
        return plan(imports)

    def test_shared_layout_aligned_scalars_pointees_assignment_and_guarded_stack(self):
        r = subprocess.run([str(self.layout_binary)], capture_output=True, text=True, timeout=10)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("variadic-layout PASS", r.stdout)

    def test_actual_native_calls_record_all_words_and_post_pointees(self):
        trace, raw, output = [self.case / s for s in ("actual.trace", "actual.bin", "payloads.json")]
        r = subprocess.run([str(self.record_binary), "record", str(trace), str(raw)], capture_output=True, text=True, timeout=10)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        p = self.fixture_plan(); rows = read_trace(trace, p)
        self.assertEqual(len(rows), 3)
        self.assertEqual(rows[0]["arguments"][5]["words"], [0])  # ABI padding is never caller garbage.
        self.assertEqual([rows[0]["arguments"][i]["words"][0] for i in (6, 7, 9, 10)], [9, 1, 0x3ff40000, 7])
        self.assertTrue(all(a["words"] == [0] for a in rows[0]["arguments"][11:]))
        self.assertEqual([(b["argument"], b["phase"], b["length"]) for b in rows[1]["buffers"] if b["phase"] == "post"],
                         [(2, "post", 4), (3, "post", 4), (4, "post", 8), (5, "post", 0)])
        report = materialize_payloads(raw, p, trace, output)
        self.assertEqual(report["buffers"], 16)
        data = load_payloads(output, p, sha256_file(trace), rows)
        self.assertEqual(data[(7, 0, 0, "post")], b"abc|4294967305|1.25|7\0")
        self.assertEqual(data[(7, 1, 2, "post")], struct.pack("<I", 41))
        self.assertEqual(data[(7, 1, 3, "post")], b"xyz\0")
        self.assertEqual(data[(7, 1, 4, "post")], struct.pack("<d", 1.25))
        self.assertEqual(data[(7, 1, 5, "post")], b"")
        for arg in range(2, 13): self.assertEqual(data[(7, 2, arg, "post")], struct.pack("<I", arg - 1))

    def test_unsupported_format_is_terminal_before_effect_not_a_successful_empty_trace(self):
        trace, raw = self.case / "rejected.trace", self.case / "rejected.bin"
        r = subprocess.run([str(self.record_binary), "reject", str(trace), str(raw)], capture_output=True, text=True, timeout=10)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("rejected_before_effect", r.stdout)
        p = self.fixture_plan()
        self.assertEqual(list(iter_trace(trace, p))[-1]["name"], "capture.error")
        with self.assertRaises(TraceError): materialize_payloads(raw, p, trace, self.case / "rejected.json")
        self.assertFalse((self.case / "rejected.json").exists())

    def test_shared_live_binding_verifies_dynamic_words_and_real_outputs(self):
        trace, raw = self.case / "live.trace", self.case / "live.bin"
        r = subprocess.run([str(self.record_binary), "live", str(trace), str(raw)], capture_output=True, text=True, timeout=10)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("variadic-live PASS", r.stdout)
        p = self.fixture_plan()
        report = materialize_payloads(raw, p, trace, self.case / "live.json")
        self.assertEqual(report["buffers"], 5)
        self.assertEqual(len(read_trace(trace, p)), 2)

    def test_shared_live_binding_rejects_bad_tail_payload_and_actual_effect(self):
        for mode in ("scalar", "padding", "digest", "missing", "corrupt"):
            with self.subTest(mode=mode):
                trace, raw = self.case / f"{mode}.trace", self.case / f"{mode}.bin"
                r = subprocess.run([str(self.record_binary), f"live-{mode}", str(trace), str(raw)],
                                   capture_output=True, text=True, timeout=10)
                self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
                self.assertIn(f"actual_effects={int(mode == 'corrupt')}", r.stdout)
                with self.assertRaises(TraceError):
                    materialize_payloads(raw, self.fixture_plan(), trace, self.case / f"{mode}.json")

    def test_partial_character_assignment_cannot_finalize_incomplete_output(self):
        trace, raw = self.case / "partial.trace", self.case / "partial.bin"
        r = subprocess.run([str(self.record_binary), "partial", str(trace), str(raw)], capture_output=True, text=True, timeout=10)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("partial_character_rejected", r.stdout)
        with self.assertRaises(TraceError): materialize_payloads(raw, self.fixture_plan(), trace, self.case / "partial.json")

    def test_variadic_layout_metadata_malformed_shapes_reject(self):
        for field, value in (("mode", "guess"), ("word_limit", 32), ("first_word", 24), ("format_argument", 23)):
            p = self.fixture_plan(); p["imports"][0]["variadic"][field] = value
            with self.subTest(field=field), self.assertRaises(TraceError): trace_imports(p)

    def test_fresh_profile_expands_four_api_contracts_without_rewriting_old_capture(self):
        source = ROOT / "armport-workspace/runs/sr-e1-reference-20261001-v12/kit/trace-plan.json"
        if not source.exists(): self.skipTest("accepted reference fixture unavailable")
        before = source.read_bytes()
        names = ["__android_log_print", "snprintf", "sprintf", "sscanf"]
        p = write_replay_capture_kit(source, names, self.case / "fresh")
        self.assertEqual(p["replay_capture"]["buffer_semantics"], "complete-region-api-v4")
        for m in p["imports"]:
            if m["symbol"] in names:
                self.assertEqual(max(a["word"] + a["width"] for a in m["parameters"]), 24)
                self.assertEqual(m["variadic"]["word_limit"], 24)
        self.assertEqual(source.read_bytes(), before)
        old = json.loads(before)
        for semantics in ("complete-region-api-v2", "complete-region-api-v3"):
            profile = {"buffer_semantics": semantics, "complete_symbols": names}
            for m in old["imports"]:
                if m["symbol"] in names:
                    params, v = replay_capture_parameters(m, profile)
                    self.assertEqual(params, m["parameters"])
                    self.assertIsNone(v)

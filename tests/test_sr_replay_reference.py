"""Native reference preparation is transport, never implicit API admission."""
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from armport.io import write_json
from armport.sr_replay_trace import buffer_record, write_trace
from armport.sr_replay_payloads import write_payloads
from armport.sr_replay_reference import prepare_native_reference
from armport.sr_trace import BufferRule, TraceError
from tests.fixtures.sr_replay_fixture import meta, plan, record

ROOT = Path(__file__).resolve().parents[1]


class SrReplayReferenceTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="sr-prepared-reference-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.plan_path = self.root / "plan.json"
        self.trace = self.root / "reference.trace"
        self.payloads = self.root / "payloads.json"
        self.output = self.root / "prepared"

    def fixture(self, *, policy="always", missing=False, unobserved=False):
        m = meta(0, "output_alias", ["gptr(out,bytes)", "uint32"])
        m["buffers"] = [BufferRule(0, "post", "arg", a=1).as_record()]
        m["trace_policy"] = policy
        if policy == "sample":
            m["sample_limit"] = 3
        imports = [m, meta(1, "scalar_alias", ["int32", "f64_softfp"])]
        if unobserved:
            imports.append(meta(2, "not_yet_observed", []))
        p = plan(imports)
        a = record("output_alias", 1, classes=["gptr(out,bytes)", "uint32"], words=[[100], [3]], result=[3, 0])
        a["buffers"] = [buffer_record(0, "post", b"abc")]
        event = record("capture.mark", 0)
        event["kind"] = "event"
        b = record("scalar_alias", 0, thread=7, classes=["int32", "f64_softfp"], words=[[8], [9, 10]], result=[11, 0])
        write_json(self.plan_path, p)
        # Physical completion order is distinct from per-thread cursor order.
        write_trace(self.trace, p, [b, a, event])
        write_payloads(self.payloads, p, self.trace, {} if missing else {(1, 1, 0, "post"): b"abc"})
        return p

    def prepare(self, symbols=None):
        return prepare_native_reference(self.plan_path, self.trace, self.payloads,
                                         symbols or ["output_alias"], self.output)

    def test_reference_sorted_bound_and_compiles_with_native_cursor_abi(self):
        self.fixture(unobserved=True)
        report = self.prepare(["output_alias", "not_yet_observed"])
        self.assertEqual(report["decision"], "PREPARED_NOT_ADMITTED")
        self.assertEqual(report["unobserved_imports"], ["not_yet_observed"])
        self.assertEqual((report["rows"], report["threads"], report["post_buffers"], report["post_bytes"]), (3, 2, 1, 3))
        self.assertEqual(report["replay_admission"], "NOT_RUN")
        if not shutil.which("gcc"):
            self.skipTest("native C compiler unavailable")
        # Compile plus independently inspect generated immutable C objects.
        check = '''
#include "sr_e2_reference.h"
#include <string.h>
int main(void) {
  if (sr_e2_reference_import_count != 3 || sr_e2_reference_row_count != 3 || sr_e2_reference_thread_count != 2) return 1;
  if (!sr_e2_reference_imports[0].replay || !sr_e2_reference_imports[2].replay || sr_e2_reference_imports[1].replay) return 2;
  if (sr_e2_reference_threads[0] != 1 || sr_e2_reference_threads[1] != 7) return 3;
  if (sr_e2_reference_rows[0].call || sr_e2_reference_rows[0].event != 0xfffffffcU) return 4;
  const struct sr_e2_call *c = sr_e2_reference_rows[2].call;
  if (c->words[0] != 8 || c->words[1] != 0 || c->words[2] != 9 || c->words[3] != 10 || c->result[0] != 11) return 5;
  const struct sr_e2_reference_payload *p = sr_e2_reference_rows[1].payload;
  if (p->buffer_count != 1 || p->buffers[0].length != 3 || p->buffers[0].phase != 2 || memcmp(p->buffers[0].bytes, "abc", 3)) return 6;
  if (sr_e2_capture_metas[0].argument_count != 2 || sr_e2_capture_metas[0].argument_word[1] != 1 ||
      sr_e2_capture_metas[0].buffer_count != 1 || sr_e2_capture_metas[0].buffers[0].phase != 2 ||
      sr_e2_capture_result_types[0] != 1 || sr_e2_capture_metas[2].trace_policy != 1) return 7;
  return 0;
}
'''
        binary = self.root / "check"
        compile = subprocess.run(["gcc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-I", str(ROOT / "native/sr_trace"),
                                  "-I", str(ROOT / "native/sr_runtime"), str(self.output / "sr_e2_reference.c"),
                                  "-x", "c", "-", "-o", str(binary)], input=check, capture_output=True, text=True)
        self.assertEqual(compile.returncode, 0, compile.stderr)
        self.assertEqual(subprocess.run([str(binary)], timeout=10).returncode, 0)

    def test_missing_bytes_sampled_or_unknown_cohort_rejects_before_output(self):
        for index, (policy, missing, symbols) in enumerate((("always", True, ["output_alias"]),
                                                          ("sample", False, ["output_alias"]),
                                                          ("always", False, ["unknown"]),
                                                          ("always", False, ["output_alias", "output_alias"]))):
            with self.subTest(policy=policy, missing=missing, symbols=symbols):
                self.trace = self.root / f"reference-{index}.trace"
                self.payloads = self.root / f"payloads-{index}.json"
                self.fixture(policy=policy, missing=missing)
                with self.assertRaises(TraceError):
                    self.prepare(symbols)
                self.assertFalse(self.output.exists())

    def test_exclusive_output_and_wrong_whole_artifact_binding_preserve_bytes(self):
        self.fixture()
        self.prepare()
        before = (self.output / "sr_e2_reference.c").read_bytes()
        with self.assertRaises(FileExistsError):
            self.prepare()
        self.assertEqual((self.output / "sr_e2_reference.c").read_bytes(), before)
        self.output = self.root / "wrong"
        body = json.loads(self.payloads.read_text())
        body["trace_sha256"] = "11" * 32
        self.payloads = self.root / "wrong-payloads.json"
        write_json(self.payloads, body)
        with self.assertRaisesRegex(TraceError, "PAYLOAD_BINDING"):
            self.prepare()
        self.assertFalse(self.output.exists())

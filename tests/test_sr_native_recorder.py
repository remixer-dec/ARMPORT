"""Production E1/payload cursor bridge, independently decoded by Python."""
import hashlib
import importlib.util
import io
import json
import platform
import shutil
import subprocess
import tempfile
import tarfile
import unittest
from pathlib import Path

from armport.io import stable_digest, write_json
from armport.sr_trace import BufferRule, TraceError, iter_trace
from armport.sr_replay_trace import read_trace
from armport.sr_replay_payloads import materialize_payloads
from armport.sr_replay_context import materialize_context, ROW, HEADER

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("sr_e2_backend_check", ROOT / "tools/sr_e2_backend_check.py")
backend_check = importlib.util.module_from_spec(spec)
spec.loader.exec_module(backend_check)


@unittest.skipUnless(platform.machine() == "aarch64" and shutil.which("gcc"), "native AArch64")
class SrNativeRecorderTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="sr-production-recorder-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.binary = self.root / "recorder"
        native = ROOT / "native/sr_trace"
        command = ["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-pthread", "-DSR_E2_TRACE_REQUIRED",
                   "-I", str(native), "-I", str(ROOT / "native/sr_runtime")]
        command += [str(native / name) for name in ("sr_e2_trace.c", "sr_e2_cursor.c", "sr_e2_recorder.c",
                                                   "sr_e1_observe.c", "sr_e2_payload_capture.c", "sr_e2_report.c",
                                                   "sr_e2_api_bytes.c", "sr_e2_memory_effects.c", "sr_e2_file_effects.c",
                                                   "tests/e2_recorder_tests.c")]
        result = subprocess.run(command + ["-o", str(self.binary)], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        from tests.fixtures.sr_replay_fixture import plan
        self.plan = plan()
        self.plan["boundary_ledger_id"] = "00" * 32
        copy = self.plan["imports"][0]
        copy.update(symbol="supplied_copy", index=0, parameters=[{"class": c, "word": i, "width": 1}
                    for i, c in enumerate(["gptr(inout,bytes)", "gptr(in,bytes)", "int32"])],
                    return_class="gptr(out,returned_object)", trace_policy="always", sample_limit=0,
                    buffers=[BufferRule(1, "pre", "arg", a=2).as_record(), BufferRule(0, "post", "arg", a=2).as_record()])
        sample = dict(copy, symbol="supplied_sample", index=1, parameters=[{"class": "int32", "word": 0, "width": 1}],
                      return_class="int32", trace_policy="sample", sample_limit=1, buffers=[])
        self.plan["imports"] = [copy, sample]
        self.plan["trace_plan_id"] = stable_digest({k: v for k, v in self.plan.items() if k != "trace_plan_id"})
        self.plan_path = self.root / "plan.json"
        write_json(self.plan_path, self.plan)

    def run_mode(self, mode):
        trace, payload, report = [self.root / (mode + suffix) for suffix in (".trace", ".bin", ".json")]
        result = subprocess.run([str(self.binary), mode, str(trace), str(payload), str(report),
                                 str(self.root / (mode + ".context.bin"))],
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return trace, payload, report

    def test_real_shared_byte_api_bindings_generalize_and_reject_near_misses(self):
        native = ROOT / "native/sr_trace"
        binary = self.root / "bytes"
        command = ["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-Wno-stringop-truncation",
                   "-I", str(native), "-I", str(ROOT / "native/sr_runtime")]
        command += [str(native / name) for name in ("sr_e2_api_bytes.c", "sr_e2_memory_effects.c", "sr_e2_file_effects.c",
                                                   "sr_e1_observe.c", "tests/e2_byte_tests.c")]
        result = subprocess.run(command + ["-o", str(binary)], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        run = subprocess.run([str(binary), str(self.root / "sandbox")], capture_output=True, text=True, timeout=10)
        self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
        self.assertIn("vectors=102", run.stdout)

    def test_generated_record_only_backend_records_live_outputs_and_rejects_bad_contract(self):
        from armport.sr_diagnostic_product import render_record_contracts
        from tests.fixtures.sr_replay_fixture import meta
        contracts = self.root / 'contracts.c'
        void = meta(2, 'supplied_effect', ['int32'], 'void')
        void.update(sample_limit=0)
        self.plan['imports'].append(void)
        self.plan['trace_plan_id'] = stable_digest({k: v for k, v in self.plan.items() if k != 'trace_plan_id'})
        for item in self.plan['imports']:
            item.update(image_mask=1, timestamp=False)
        contracts.write_text(render_record_contracts(self.plan))
        driver = self.root / 'record-only.c'
        driver.write_text(r'''
#include "sr_e2_recorder.h"
#include <errno.h>
#include <string.h>
extern const struct sr_e2_record_contract sr_e2_record_contracts[];
extern const struct sr_e2_cursor_import sr_e2_record_imports[];
extern const uint8_t sr_e2_record_ledger[32];
extern const size_t sr_e2_record_count;
static uint8_t window[2048];
static unsigned effects;
static const struct sr_e2_meta void_meta={2,"supplied_effect",1,0,0};
int sr_rt_window_readable(uint32_t a,uint32_t n) { return a>=4 && a<=sizeof(window) && n<=sizeof(window)-a; }
int sr_rt_window_writable(uint32_t a,uint32_t n) { return sr_rt_window_readable(a,n); }
uint32_t sr_rt_host_to_guest(const void *p) { return (uintptr_t)p==0x100 ? 0x1010 : 0; }
static void live(struct sr_e2_frame *f) {
 memcpy(window+f->core[0],window+f->core[1],f->core[2]);
 f->result[0]=f->core[0]; int32_t e=37;memcpy(window+64,&e,4);
}
static void live_void(struct sr_e2_frame *f) { effects+=f->core[0]; f->result[0]=0xabcdef; }
int main(int argc,char **argv) {
 if(argc!=5)return 1;
 struct sr_e2_cursor_import imports[3];memcpy(imports,sr_e2_record_imports,sizeof(imports));
 int reject=!strcmp(argv[4],"bad");if(reject)++imports[1].meta.word_count;
 const struct sr_e2_thread_map thread={7,7};
 struct sr_e2_cursor *s=sr_rt_trace_recorder_bind(argv[1],argv[2],argv[3],sr_e2_record_ledger,
   sr_e2_record_contracts,imports,sr_e2_record_count,NULL,0,&thread,1);
 if(reject)return s ? 2 : 0;
 if(!s)return 3;
 struct sr_thread_context ctx={.thread_ordinal=7,.errno_slot_address=64};
 struct sr_e2_frame f={.core={512,256,3},.context=&ctx,.window=window};
 memcpy(window+256,"xyz",3);errno=19;
 sr_rt_trace_invoke(&f,&imports[0].meta,0x104,0xbad00001,0,live);
 if(f.status || f.result[0]!=512 || memcmp(window+512,"xyz",3) || errno!=19)return 4;
 f.core[0]=7;
 sr_rt_trace_invoke(&f,&void_meta,0x104,0xbad00002,0,live_void);
 if(f.status || effects!=7 || f.result[0]!=0xabcdef || errno!=19)return 6;
 return sr_rt_trace_cursor_finish(s) ? 5 : 0;
}
''')
        native = ROOT / 'native/sr_trace'
        sources = ['sr_e2_trace.c', 'sr_e2_cursor.c', 'sr_e2_recorder.c', 'sr_e1_observe.c',
                   'sr_e2_payload_capture.c', 'sr_e2_report.c']
        binary = self.root / 'record-only'
        command = ['gcc', '-std=c11', '-O2', '-Wall', '-Wextra', '-Werror', '-pthread',
                   '-DSR_E2_TRACE_REQUIRED', '-DSR_E2_RECORD_FILE_LIMIT=1024',
                   '-I', str(native), '-I', str(ROOT/'native/sr_runtime')]
        result = subprocess.run(command + [str(native/name) for name in sources] +
                                [str(contracts), str(driver), '-o', str(binary)], capture_output=True, text=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        for mode in ('record', 'bad'):
            paths = [self.root/(mode+suffix) for suffix in ('.trace', '.payload', '.context')]
            result = subprocess.run([str(binary), *map(str, paths), mode], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            if mode == 'bad':
                self.assertFalse(any(p.exists() for p in paths))
                continue
            rows = list(iter_trace(paths[0], self.plan))
            self.assertEqual(len(rows), 2)
            self.assertEqual(rows[0]['sequence'], 0)
            self.assertEqual(rows[1]['name'], 'supplied_effect')
            self.assertEqual(rows[1]['result'], [0,0])
            self.assertEqual([a['words'][0] for a in rows[0]['arguments']], [512, 256, 3])
            self.assertEqual(rows[0]['errno'], 37)
            with paths[1].open('rb') as raw:
                data = raw.read()
            # Independently check the binary payload wire format. No encoded
            # text copy of the output bytes is needed for this test.
            import struct
            header = struct.Struct('<8s32sII')
            payload_row = struct.Struct('<IQBBHII')
            self.assertEqual(header.unpack_from(data)[0], b'SRE2PAY1')
            row = payload_row.unpack_from(data, header.size)
            self.assertEqual(row, (7, 0, 0, 2, 0, 3, 0x31594150))
            offset = header.size + payload_row.size
            self.assertEqual(data[offset:offset+row[5]], b'xyz')
            self.assertEqual(payload_row.unpack_from(data, offset+row[5])[-1], 0x444e4550)
            self.assertEqual(len(data), offset+row[5]+payload_row.size)
            self.assertLessEqual(paths[0].stat().st_size, 1024)
            self.assertLessEqual(paths[2].stat().st_size, 1024)

    def test_real_recording_payloads_sampling_and_phase_share_e1_sequence(self):
        trace, payload, _ = self.run_mode("record")
        rows = read_trace(trace, self.plan)
        self.assertEqual([r["sequence"] for r in rows], list(range(6)))
        self.assertEqual([r["name"] for r in rows], ["onCreate.enter", "supplied_copy", "supplied_sample",
                                                     "capture.mark", "supplied_sample", "onCreate.exit"])
        self.assertEqual(rows[1]["arguments"][0]["words"], [512])
        self.assertEqual([b["length"] for b in rows[1]["buffers"]], [3, 3])
        self.assertTrue(all(b["sha256"] == hashlib.sha256(b"abc").hexdigest() for b in rows[1]["buffers"]))
        report = materialize_payloads(payload, self.plan, trace, self.root / "payloads.json")
        self.assertEqual((report["buffers"], report["bytes"]), (1, 3))
        ctx = materialize_context(self.root / "record.context.bin", self.plan, trace, self.root / "context.json")
        self.assertEqual((ctx["calls"], ctx["truncated_backtraces"]), (3, 0))
        original = trace.read_bytes()
        rerun = subprocess.run([str(self.binary), "record", str(trace), str(payload), str(self.root / "unused"),
                                str(self.root / "unused.context")], capture_output=True)
        self.assertNotEqual(rerun.returncode, 0)
        self.assertEqual(trace.read_bytes(), original)

    def test_real_live_effect_and_replacement_both_record_actual_completion(self):
        for mode in ("live", "replay", "byte-binding", "unknown-context"):
            with self.subTest(mode=mode):
                trace, payload, _ = self.run_mode(mode)
                rows = read_trace(trace, self.plan)
                self.assertEqual(len(rows), 3)
                self.assertEqual(rows[1]["result"], [512, 0])
                materialize_payloads(payload, self.plan, trace, self.root / (mode + ".payloads.json"))
                raw = self.root / (mode + ".context.bin")
                output = self.root / (mode + ".context.json")
                if mode == "unknown-context":
                    with self.assertRaisesRegex(TraceError, "CONTEXT_REQUIRED"):
                        materialize_context(raw, self.plan, trace, output)
                    self.assertFalse(output.exists())
                else:
                    self.assertEqual(materialize_context(raw, self.plan, trace, output)["calls"], 1)

    def test_context_binding_prefix_duplicate_orphan_depth_and_padding_reject(self):
        trace, _, _ = self.run_mode("live")
        data = (self.root / "live.context.bin").read_bytes()
        row = data[HEADER.size:HEADER.size + ROW.size]
        mutations = {"prefix": data[:-1], "wrong-binding": data[:-32] + bytes(32),
                     "duplicate": data[:HEADER.size + ROW.size] + row + data[HEADER.size + ROW.size:],
                     "orphan": data[:HEADER.size] + ROW.pack(9, 99, 0x1010, 1, 0, 0x31585443, 0x1010, *([0] * 31)) + data[HEADER.size + ROW.size:],
                     "padding": data[:HEADER.size] + ROW.pack(7, 1, 0x1010, 1, 0, 0x31585443, 0x1010, 0x2020, *([0] * 30)) + data[HEADER.size + ROW.size:],
                     "trailing": data + b"x"}
        for name, value in mutations.items():
            with self.subTest(name=name):
                raw, output = self.root / (name + ".bin"), self.root / (name + ".json")
                raw.write_bytes(value)
                with self.assertRaises(TraceError): materialize_context(raw, self.plan, trace, output)
                self.assertFalse(output.exists())

    def test_first_native_divergence_contains_both_records_exact_map_and_backtrace(self):
        for mode, reason in (("arguments", "scalar_arguments"), ("prepare-mismatch", "semantic_prepare"),
                             ("complete-mismatch", "semantic_complete_or_record")):
            with self.subTest(mode=mode):
                trace, payload, report = self.run_mode(mode)
                d = json.loads(report.read_text())
                self.assertEqual(d["reason"], reason)
                self.assertEqual(d["decision"], "DIVERGENCE")
                self.assertEqual(d["candidate"]["guest_pc"], 0x1010)
                self.assertEqual(d["candidate"]["guest_backtrace"], [0x1010, 0x2020])
                self.assertEqual(d["candidate"]["words"][0], 512)
                self.assertEqual(d["reference"]["words"][0], 128)
                self.assertEqual(list(iter_trace(trace, self.plan))[-1]["name"], "capture.error")
                with self.assertRaises(TraceError):
                    materialize_payloads(payload, self.plan, trace, self.root / (mode + ".invalid.json"))

    def test_invalid_contract_whole_table_rejection_and_unreadable_input_fail_closed(self):
        trace, payload, _ = self.run_mode("invalid-contract")
        self.assertFalse(trace.exists())
        self.assertFalse(payload.exists())
        for mode in ("unadmitted", "null-source"):
            trace, payload, _ = self.run_mode(mode)
            self.assertEqual(list(iter_trace(trace, self.plan))[-1]["name"], "capture.error")
            with self.assertRaises(TraceError):
                materialize_payloads(payload, self.plan, trace, self.root / (mode + ".invalid.json"))

    def test_backend_archive_unsafe_duplicate_links_and_limits_preserve_output(self):
        for mode in ("traversal", "duplicate", "link", "oversize", "garbage"):
            buffer = io.BytesIO()
            with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
                info = tarfile.TarInfo("../unsafe" if mode == "traversal" else "capture/record.log")
                if mode == "link": info.type = tarfile.SYMTYPE; info.linkname = "/tmp/outside"
                elif mode == "oversize": info.size = backend_check.LIMIT + 1
                if mode != "oversize": archive.addfile(info, io.BytesIO())
                if mode == "duplicate": archive.addfile(info, io.BytesIO())
            payload = b"bad" if mode == "garbage" else buffer.getvalue()
            if mode == "oversize": payload = bytes(backend_check.LIMIT + 1)
            for shared_api in (False, True):
                output = self.root / (mode + ("-api" if shared_api else ""))
                with self.subTest(mode=mode, shared_api=shared_api), self.assertRaises(TraceError):
                    backend_check.ingest(payload, output, shared_api=shared_api)
                self.assertFalse(output.exists())
        with self.assertRaises(TraceError): backend_check.ingest(b"bad", self.root)

    def test_backend_archive_missing_control_stops_and_retains_prefix(self):
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
            info = tarfile.TarInfo("capture/record.log"); info.size = 4
            archive.addfile(info, io.BytesIO(b"FAIL"))
        output = self.root / "failed-transport"
        result = backend_check.ingest(buffer.getvalue(), output)
        self.assertEqual((result["decision"], result["stage"]), ("STOP", "record"))
        self.assertEqual((output / "device-capture.tar.gz").read_bytes(), buffer.getvalue())
        buffer = io.BytesIO()
        with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
            info = tarfile.TarInfo("capture/contracts.log"); info.size = 4
            archive.addfile(info, io.BytesIO(b"FAIL"))
        output = self.root / "failed-api-transport"
        result = backend_check.ingest(buffer.getvalue(), output, shared_api=True)
        self.assertEqual((result["decision"], result["stage"]), ("STOP", "contracts"))
        self.assertEqual((output / "device-capture.tar.gz").read_bytes(), buffer.getvalue())

from __future__ import annotations

import contextlib
import copy
import io
import platform
import shutil
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

from armport.cli import main
from armport.io import sha256_file, stable_digest, write_json
from armport.sr_boundary import load_boundary_ledger
from armport.sr_e2_gate import run_synthetic_gate
from armport.sr_replay import ReplaySession, build_replay_plan, compare_traces
from armport.sr_replay_trace import buffer_record, read_trace, write_trace
from armport.sr_thunkgen import ThunkDataInputs, generate_thunk_kit
from armport.sr_trace import HEADER, PLAN_SCHEMA, RECORD, TraceError, load_trace_plan, write_replay_capture_kit
from armport.sr_trace_overlay import (TRACE_MACRO, audit_product_replay_cohort, compile_trace_overlay,
                                    generate_trace_overlay)
from tests.fixtures.sr_replay_fixture import meta, plan, record

ROOT = Path(__file__).resolve().parents[1]


class SrReplayTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory(prefix="sr-e2-test-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)

    def save(self, p: dict, left: list[dict], right: list[dict]) -> tuple[Path, Path, Path]:
        paths = self.root / "plan.json", self.root / "reference.trace", self.root / "candidate.trace"
        write_json(paths[0], p)
        write_trace(paths[1], p, left)
        write_trace(paths[2], p, right)
        return paths

    def test_binary_roundtrip_preserves_wide_args_results_and_buffers(self) -> None:
        p = plan([meta(0, "wide", ["int32", "int64_pair", "gptr(in,bytes)"], "int64_pair")])
        r = record("wide", 0, words=[[1], [2, 3], [4096]], classes=["int32", "int64_pair", "gptr(in,bytes)"],
                   result=[0xfffffffe, 0x7fffffff], returned="int64_pair")
        r["buffers"] = [buffer_record(2, "pre", b"abcd")]
        paths = self.save(p, [r], [r])
        parsed = read_trace(paths[1], p)[0]
        for key in ("arguments", "buffers", "result"):
            self.assertEqual(parsed[key], r[key])
        self.assertEqual(compare_traces(*paths)["decision"], "PASS")

    def test_aliasing_is_preserved_across_pointer_arguments_and_results(self) -> None:
        p = plan([meta(0, "allocate", [], "gptr(inout,object)"), meta(1, "use", ["gptr(in,object)"] )])
        left = [record("allocate", 0, result=[100, 0], returned="gptr(inout,object)"),
                record("use", 1, words=[[100]], classes=["gptr(in,object)"])]
        right = copy.deepcopy(left)
        right[0]["result"][0] = 800
        right[1]["arguments"][0]["words"][0] = 800
        paths = self.save(p, left, right)
        self.assertEqual(compare_traces(*paths)["decision"], "PASS")
        right[1]["arguments"][0]["words"][0] = 900
        write_trace(self.root / "changed.trace", p, right)
        result = compare_traces(paths[0], paths[1], self.root / "changed.trace")
        self.assertEqual(result["first_divergence"]["reason"], "pointer_alias")

    def test_many_to_one_pointer_alias_and_null_change_fail(self) -> None:
        p = plan([meta(0, "pair", ["handle(Object)", "handle(Object)"])])
        left = record("pair", 0, classes=["handle(Object)"] * 2, words=[[100], [200]])
        right = copy.deepcopy(left)
        right["arguments"][0]["words"] = [500]
        right["arguments"][1]["words"] = [500]
        paths = self.save(p, [left], [right])
        self.assertEqual(compare_traces(*paths)["first_divergence"]["reason"], "pointer_alias")

    def test_buffer_fault_diagnostic_omits_digest(self) -> None:
        p = plan([meta(0, "consume", ["gptr(in,bytes)"])])
        left = record("consume", 0, words=[[100]], classes=["gptr(in,bytes)"])
        right = copy.deepcopy(left)
        left["buffers"] = [buffer_record(0, "pre", b"original")]
        right["buffers"] = [buffer_record(0, "pre", b"modified")]
        result = compare_traces(*self.save(p, [left], [right]))
        self.assertEqual(result["first_divergence"]["reason"], "buffers")
        self.assertNotIn("sha256", repr(result))
        self.assertFalse(result["first_divergence"]["buffer_content_equal"])

    def test_interthread_schedule_is_ignored_but_thread_mapping_is_explicit(self) -> None:
        p = plan()
        left = [record("getpid", 0, thread=1), record("getpid", 0, thread=2)]
        right = [record("getpid", 0, thread=20), record("getpid", 0, thread=10)]
        paths = self.save(p, left, right)
        with self.assertRaisesRegex(TraceError, "SR_E2_THREADS"):
            compare_traces(*paths)
        self.assertEqual(compare_traces(*paths, thread_map={1: 10, 2: 20})["decision"], "PASS")
        with self.assertRaises(TraceError):
            compare_traces(*paths, thread_map={1: 10, 2: 10})

    def test_missing_record_and_call_order_are_not_resynchronized(self) -> None:
        p = plan()
        left = [record("getpid", 0), record("observe", 1, words=[[7]], classes=["int32"])]
        paths = self.save(p, left, left[:1])
        result = compare_traces(*paths)
        self.assertEqual(result["first_divergence"]["sequence"], 1)
        self.assertEqual(result["first_divergence"]["reason"], "missing_record")
        right = [record("observe", 0, words=[[7]], classes=["int32"]), record("getpid", 1)]
        write_trace(self.root / "reordered.trace", p, right)
        self.assertEqual(compare_traces(paths[0], paths[1], self.root / "reordered.trace")["first_divergence"]["reason"], "call_order")

    def test_writer_rejects_duplicate_gap_wrong_type_and_preserves_existing_bytes(self) -> None:
        p = plan()
        path = self.root / "trace"
        for rows in ([record("getpid", 0), record("getpid", 0)], [record("getpid", 1)],
                     [record("observe", 0, words=[[1]], classes=["f32_softfp"])]):
            with self.assertRaises(TraceError):
                write_trace(path, p, rows)
            self.assertFalse(path.exists())
        write_trace(path, p, [record("getpid", 0)])
        original = path.read_bytes()
        with self.assertRaises(FileExistsError):
            write_trace(path, p, [record("getpid", 0, result=[99, 0])])
        self.assertEqual(path.read_bytes(), original)

    def test_reader_rejects_truncation_duplicate_gap_and_capture_flags(self) -> None:
        p = plan()
        path = self.root / "trace"
        write_trace(path, p, [record("getpid", 0), record("getpid", 1)])
        original = path.read_bytes()
        for data in (original[:-1], original + original[HEADER.size:HEADER.size + RECORD.size + 4]):
            changed = self.root / f"bad-{len(data)}"
            changed.write_bytes(data)
            with self.assertRaises(TraceError):
                read_trace(changed, p)
        r = record("getpid", 0)
        r["flags"] = 1
        write_trace(self.root / "flags", p, [r])
        with self.assertRaisesRegex(TraceError, "SR_E2_CAPTURE"):
            read_trace(self.root / "flags", p)

    def test_guest_context_requires_matching_complete_trace(self) -> None:
        p = plan()
        paths = self.save(p, [record("getpid", 0, result=[1, 0])], [record("getpid", 0, result=[2, 0])])
        context = self.root / "context.json"
        value = {"schema": "armport_sr_e2_context_v1", "trace_sha256": sha256_file(paths[2]),
                 "records": [{"thread": 1, "sequence": 0, "guest_pc": 0x12000010, "guest_backtrace": [0x12000010, 0x12000020]}]}
        write_json(context, value)
        report = compare_traces(*paths, context_path=context)
        self.assertEqual(report["first_divergence"]["guest_pc"], 0x12000010)
        self.assertEqual(len(report["first_divergence"]["guest_backtrace"]), 2)
        value["trace_sha256"] = "00" * 32
        write_json(context, value)
        with self.assertRaisesRegex(TraceError, "CONTEXT_BINDING"):
            compare_traces(*paths, context_path=context)

    def test_production_comparison_requires_all_guest_locations_not_just_first_mismatch(self) -> None:
        p = plan([meta(0, "getpid", [])])
        left = [record("getpid", 0, result=[1, 0]), record("getpid", 1, result=[1, 0])]
        right = copy.deepcopy(left); right[0]["result"] = [2, 0]
        paths = self.save(p, left, right)
        context = self.root / "production-context.json"
        rows = [{"thread": 1, "sequence": i, "guest_pc": 0x12000010 + i * 4,
                 "guest_backtrace": [0x12000010 + i * 4, 0x12000020]} for i in range(2)]
        value = {"schema": "armport_sr_e2_context_v1", "trace_sha256": sha256_file(paths[2]), "records": rows}
        with self.assertRaisesRegex(TraceError, "CONTEXT_REQUIRED"):
            compare_traces(*paths, require_context=True)
        for invalid in (rows[:1], [dict(rows[0], guest_pc=None), rows[1]],
                        [rows[0], dict(rows[1], guest_backtrace=[])]):
            write_json(context, dict(value, records=invalid))
            with self.assertRaisesRegex(TraceError, "CONTEXT_REQUIRED"):
                compare_traces(*paths, context_path=context, require_context=True)
        write_json(context, value)
        report = compare_traces(*paths, context_path=context, require_context=True)
        mismatch = report["first_divergence"]
        self.assertEqual(mismatch["guest_pc"], rows[0]["guest_pc"])
        self.assertEqual(mismatch["guest_backtrace"], rows[0]["guest_backtrace"])
        self.assertEqual(mismatch["reference"]["result"], [1, 0])
        self.assertEqual(mismatch["candidate"]["result"], [2, 0])
        output = self.root / "strict-compare.json"
        with contextlib.redirect_stdout(io.StringIO()):
            result = main(["sr", "trace-compare", "--plan", str(paths[0]), "--reference", str(paths[1]),
                           "--candidate", str(paths[2]), "--context", str(context), "--require-context",
                           "--report", str(output)])
        self.assertNotEqual(result, 0)
        self.assertTrue(output.exists())
        shorter = self.root / "missing-candidate.trace"
        write_trace(shorter, p, right[:1])
        write_json(context, dict(value, trace_sha256=sha256_file(shorter), records=rows[:1]))
        # Let the first existing call match so the first divergence is the
        # missing call, which cannot acquire a fabricated last-known PC.
        matching_reference = self.root / "matching-reference.trace"
        write_trace(matching_reference, p, right)
        with self.assertRaisesRegex(TraceError, "CONTEXT_REQUIRED"):
            compare_traces(paths[0], matching_reference, shorter, context_path=context, require_context=True)

    def test_scalar_replay_replaces_return_errno_and_verifies_live_calls(self) -> None:
        p = plan()
        left = [record("getpid", 0, result=[51, 0]), record("observe", 1, words=[[4]], classes=["int32"])]
        left[0]["errno"] = 7
        paths = self.save(p, left, left)
        session = ReplaySession(paths[0], paths[1], ["getpid"])
        changed = copy.deepcopy(left[0])
        changed["result"] = [999, 0]
        self.assertEqual(session.enter(changed), {"result": [51, 0], "errno": 7})
        self.assertIsNone(session.enter(left[1]))
        with self.assertRaisesRegex(TraceError, "INCOMPLETE"):
            session.finish()
        session.leave(left[1])
        session.finish()
        with self.assertRaises(TraceError):
            session.enter(left[1])

    def test_replay_never_skips_a_deterministic_fault(self) -> None:
        p = plan()
        left = [record("getpid", 0), record("observe", 1, words=[[4]], classes=["int32"])]
        paths = self.save(p, left, left)
        session = ReplaySession(paths[0], paths[1], ["getpid"])
        session.enter(left[0])
        changed = copy.deepcopy(left[1])
        changed["arguments"][0]["words"] = [5]
        with self.assertRaisesRegex(TraceError, "DIVERGENCE: arguments"):
            session.enter(changed)
        with self.assertRaisesRegex(TraceError, "REPLAY_FAILED"):
            session.enter(left[1])
        with self.assertRaisesRegex(TraceError, "REPLAY_FAILED"):
            session.finish()

    def test_replay_nested_live_calls_use_one_lifo_and_no_sequence_resync(self) -> None:
        p = plan()
        rows = [record("observe", 0, words=[[11]], classes=["int32"]),
                record("getpid", 1, result=[5, 0]), record("observe", 2, words=[[22]], classes=["int32"])]
        paths = self.save(p, rows, rows)
        session = ReplaySession(paths[0], paths[1], ["getpid"])
        self.assertIsNone(session.enter(rows[0]))
        self.assertEqual(session.enter(rows[1])["result"], [5, 0])
        self.assertIsNone(session.enter(rows[2]))
        session.leave(rows[2])
        session.leave(rows[0])
        session.finish()

    def test_scalar_observer_wrong_signature_is_not_admitted(self) -> None:
        p = plan([meta(0, "getpid", ["int32"])])
        r = record("getpid", 0, words=[[1]], classes=["int32"])
        paths = self.save(p, [r], [r])
        result = build_replay_plan(paths[0], paths[1], ["getpid"])
        self.assertEqual(result["unsupported"]["getpid"], "observer_abi_contract_differs")

    def test_sampled_clock_output_looper_object_and_side_effect_replay_fail_closed(self) -> None:
        entries = [meta(0, "getpid", [], policy="sample"), meta(1, "clock_gettime", ["int32", "struct(timespec32)"]),
                   meta(2, "ALooper_pollAll", ["int32", "gptr(inout,slot)"]),
                   meta(3, "create", [], "handle(Object)"), meta(4, "close", ["int32"])]
        p = plan(entries)
        rows = [record(e["symbol"], i, classes=[a["class"] for a in e["parameters"]],
                       words=[[0] for _ in e["parameters"]], returned=e["return_class"]) for i, e in enumerate(entries)]
        paths = self.save(p, rows, rows)
        admission = build_replay_plan(paths[0], paths[1], [e["symbol"] for e in entries])
        self.assertEqual(admission["decision"], "BLOCKED")
        self.assertEqual(len(admission["unsupported"]), 5)
        self.assertEqual(admission["unsupported"]["getpid"], "sampled_or_passthrough_reference")
        with self.assertRaisesRegex(TraceError, "REPLAY_UNSUPPORTED"):
            ReplaySession(paths[0], paths[1], ["clock_gettime"])

    def test_compare_cli_exit_codes_and_compact_diagnostics(self) -> None:
        p = plan()
        paths = self.save(p, [record("getpid", 0)], [record("getpid", 0, result=[12, 0])])
        args = ["sr", "trace-compare", "--plan", str(paths[0]), "--reference", str(paths[1]),
                "--candidate", str(paths[2]), "--report", str(self.root / "report.json")]
        stdout = io.StringIO()
        with contextlib.redirect_stdout(stdout):
            code = main(args)
        self.assertEqual(code, 2)
        self.assertIn("guest_pc=unknown", stdout.getvalue())
        self.assertNotIn("sha256", stdout.getvalue())


@unittest.skipUnless(platform.machine() == "aarch64" and shutil.which("gcc"), "native AArch64 gate")
class SrE2NativeTests(unittest.TestCase):
    def test_whole_product_route_gate_keeps_unobserved_traps_and_original_kit(self):
        base=ROOT / "armport-workspace/runs/sr-c5-module-20261003-v15/link-kit"
        source=ROOT / "armport-workspace/runs/sr-e2-live-api-20261004-v1/capture-kit/trace-plan.json"
        if not base.is_dir() or not source.is_file(): self.skipTest("accepted product fixture unavailable")
        original=(base / "manifest.json").read_bytes()
        p=load_trace_plan(source)
        result=audit_product_replay_cohort(base,source)
        self.assertEqual(result["decision"],"STOP")
        self.assertEqual(result["selected_imports"],len(p["replay_capture"]["complete_symbols"]))
        self.assertEqual(result["implemented_importer_slots"]+sum(result["reason_counts"].values()),result["required_importer_slots"])
        self.assertIn("pthread_create",result["blocked_imports"])
        self.assertFalse(result["successful_subset_filtering"])
        self.assertEqual((result["guest_execution"],result["provider_admission"]),("NOT_RUN","NOT_RUN"))
        self.assertEqual((base / "manifest.json").read_bytes(),original)

    def test_static_route_readiness_is_not_semantic_admission_or_execution(self):
        base=ROOT / "armport-workspace/runs/sr-c5-module-20261003-v15/link-kit"
        source=ROOT / "armport-workspace/runs/sr-e2-live-api-20261004-v1/capture-kit/trace-plan.json"
        if not base.is_dir() or not source.is_file(): self.skipTest("accepted product fixture unavailable")
        with tempfile.TemporaryDirectory(prefix="sr-e2-static-cohort-") as temporary:
            p=load_trace_plan(source);p["replay_capture"]["complete_symbols"]=["memcpy"]
            p["trace_plan_id"]=stable_digest({k:v for k,v in p.items() if k!="trace_plan_id"})
            path=Path(temporary)/"static.json";write_json(path,p)
            result=audit_product_replay_cohort(base,path)
            self.assertEqual(result["decision"],"ROUTES_READY")
            self.assertEqual((result["guest_execution"],result["provider_admission"]),("NOT_RUN","NOT_RUN"))
            self.assertEqual(result["required_importer_slots"],result["implemented_importer_slots"])

    def test_distinct_immutable_ledgers_require_exact_trace_projection(self) -> None:
        trace_plan = ROOT / "armport-workspace/runs/sr-e1-reference-20261001-v12/kit/trace-plan.json"
        trace_ledger = ROOT / "armport-workspace/configs/sr-boundary-ledger-v2.json"
        thunk_ledger = ROOT / "armport-workspace/configs/sr-boundary-ledger-v1.json"
        with tempfile.TemporaryDirectory(prefix="sr-e2-ledger-bridge-") as temporary:
            root = Path(temporary)
            original = root / "d2"
            generate_thunk_kit(load_boundary_ledger(thunk_ledger), original, stub_mode=False,
                               data_inputs=ThunkDataInputs(bytes(1536), bytes(1536)))
            with self.assertRaisesRegex(TraceError, "distinct ledgers"):
                generate_trace_overlay(trace_plan, original, root / "missing")
            self.assertFalse((root / "missing").exists())
            result = generate_trace_overlay(trace_plan, original, root / "valid",
                                             trace_ledger=trace_ledger, thunk_ledger=thunk_ledger)
            self.assertEqual(result["ledger_binding"], "validated_trace_projection")
            changed = load_trace_plan(trace_plan)
            changed["imports"][0]["parameters"][0]["class"] = "int32"
            changed["trace_plan_id"] = stable_digest({k: v for k, v in changed.items() if k != "trace_plan_id"})
            write_json(root / "changed.json", changed)
            with self.assertRaisesRegex(TraceError, "trace metadata differs"):
                generate_trace_overlay(root / "changed.json", original, root / "rejected",
                                        trace_ledger=trace_ledger, thunk_ledger=thunk_ledger)
            self.assertFalse((root / "rejected").exists())

            # Fresh extent policies must project exactly too: retaining a
            # ledger identity is not permission to invent buffer contracts.
            names = ["sprintf", "snprintf", "pthread_create", "eglCreateWindowSurface", "fread"]
            fresh = write_replay_capture_kit(trace_plan, names, root / "fresh-capture")
            result = generate_trace_overlay(root / "fresh-capture/trace-plan.json", original, root / "fresh-valid",
                                            trace_ledger=trace_ledger, thunk_ledger=thunk_ledger)
            self.assertEqual(result["ledger_binding"], "validated_trace_projection")
            victim = next(m for m in fresh["imports"] if m["symbol"] == "snprintf")
            victim["buffers"][-1]["length_kind"] = "arg"
            fresh["trace_plan_id"] = stable_digest({k: v for k, v in fresh.items() if k != "trace_plan_id"})
            write_json(root / "tampered-capture.json", fresh)
            with self.assertRaisesRegex(TraceError, "trace metadata differs"):
                generate_trace_overlay(root / "tampered-capture.json", original, root / "tampered-rejected",
                                        trace_ledger=trace_ledger, thunk_ledger=thunk_ledger)
            self.assertFalse((root / "tampered-rejected").exists())
            legacy = ROOT / "armport-workspace/runs/sr-e2-shared-api-20261004-v1/capture-kit/trace-plan.json"
            if legacy.exists():
                before = legacy.read_bytes()
                result = generate_trace_overlay(legacy, original, root / "legacy-valid",
                                                trace_ledger=trace_ledger, thunk_ledger=thunk_ledger)
                self.assertEqual(result["ledger_binding"], "validated_trace_projection")
                self.assertEqual(legacy.read_bytes(), before)

    def test_native_hook_replays_scalars_and_preserves_guest_frame_and_errno(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sr-e2-native-hooks-") as temporary:
            root = Path(temporary)
            thunk = root / "fixture.S"
            thunk.write_text('#include "sr_runtime.h"\n.arch armv8-a\n.text\n' + TRACE_MACRO +
                             '\n SR_E2_THUNK sr_e2_fixture_thunk, sr_e2_fixture_observe\n.section .note.GNU-stack,"",%progbits\n')
            executable = root / "native-e2"
            result = subprocess.run(["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-fno-builtin",
                 "-I", str(ROOT / "native/sr_trace"), "-I", str(ROOT / "native/sr_runtime"),
                 str(ROOT / "native/sr_trace/sr_e2_trace.c"), str(ROOT / "native/sr_trace/tests/e2_linux_tests.c"),
                 str(ROOT / "native/sr_trace/tests/e2_linux_enter.S"), str(thunk), "-o", str(executable)], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr[:1500])
            captured = []
            for mode in ("record", "replay"):
                run = subprocess.run([str(executable), mode], capture_output=True, text=True)
                self.assertEqual(run.returncode, 0, run.stderr + run.stdout)
                self.assertIn("native-e2 PASS", run.stdout)
                rows = []
                for line in run.stdout.splitlines():
                    if not line.startswith("call "):
                        continue
                    _, name, thread, sequence, lo, hi, err, word = line.split()
                    r = record(name, int(sequence), thread=int(thread), result=[int(lo), int(hi)],
                               words=[[int(word)]] if name == "observe" else [], classes=["int32"] if name == "observe" else [])
                    r["errno"] = int(err)
                    rows.append(r)
                captured.append(rows)
            p = plan()
            write_json(root / "plan.json", p)
            write_trace(root / "reference.trace", p, captured[0])
            write_trace(root / "replay.trace", p, captured[1])
            self.assertEqual(compare_traces(root / "plan.json", root / "reference.trace", root / "replay.trace")["decision"], "PASS")

    def test_actual_template_fault_and_scalar_replay_synthetic_gate(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sr-e2-native-gate-") as temporary:
            result = run_synthetic_gate(Path(temporary) / "gate")
            self.assertEqual(result["decision"], "PASS")
            self.assertEqual((result["injected_instruction_sites"], result["detected_instruction_sites"]), (1, 1))
            self.assertEqual(result["baseline_records"], result["replay_records"])
            self.assertEqual(result["m1_replay"], "PENDING_DEVICE")

    def test_full_accepted_census_overlay_compiles_without_rewriting_original_kit(self) -> None:
        trace_plan = ROOT / "armport-workspace/runs/sr-e1-reference-20261001-v12/kit/trace-plan.json"
        ledger_path = ROOT / "armport-workspace/configs/sr-boundary-ledger-v2.json"
        with tempfile.TemporaryDirectory(prefix="sr-e2-overlay-") as temporary:
            root = Path(temporary)
            original, overlay = root / "d2", root / "e2"
            ledger = load_boundary_ledger(ledger_path)
            generate_thunk_kit(ledger, original, stub_mode=False, data_inputs=ThunkDataInputs(bytes(1536), bytes(1536)))
            before = {p.relative_to(original): p.read_bytes() for p in original.rglob("*") if p.is_file()}
            result = generate_trace_overlay(trace_plan, original, overlay)
            self.assertGreater(result["summary"]["instrumented"], 0)
            self.assertGreater(result["summary"]["unsupported_stubs"], 0)
            compiled = compile_trace_overlay(overlay, root / "compile")
            self.assertEqual(compiled["decision"], "PASS")
            self.assertEqual(compiled["sources"], 14)
            sources = list(overlay.glob("*/sr_e2_calls.c")) + list(overlay.glob("*/sr_thunks.S")) + [
                overlay / name for name in ("sr_e2_trace.c", "sr_e2_variadic.c", "sr_e1_observe.c")]
            for index, source in enumerate(sources):
                compile_result = subprocess.run(["gcc", "-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", "-fPIC",
                      "-I", str(overlay / "include"), "-c", str(source), "-o", str(root / f"{index}.o")], capture_output=True, text=True)
                self.assertEqual(compile_result.returncode, 0, compile_result.stderr[:1500])
            self.assertEqual(before, {p.relative_to(original): p.read_bytes() for p in original.rglob("*") if p.is_file()})
            changed = load_trace_plan(trace_plan)
            changed["boundary_ledger_id"] = "11" * 32
            changed["trace_plan_id"] = stable_digest({k: v for k, v in changed.items() if k != "trace_plan_id"})
            write_json(root / "changed.json", changed)
            with self.assertRaisesRegex(TraceError, "OVERLAY_BINDING"):
                generate_trace_overlay(root / "changed.json", original, root / "rejected")
            self.assertFalse((root / "rejected").exists())

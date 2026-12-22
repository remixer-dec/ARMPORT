"""Fresh capture policy, native post-byte stream, and authenticated retrieval."""
import copy
import importlib.util
import random
import shutil
import struct
import subprocess
import tempfile
import unittest
import xml.etree.ElementTree as ET
from unittest.mock import patch
from pathlib import Path

from armport.io import sha256_file, write_json
from armport.sr_replay_trace import buffer_record, read_trace, write_trace
from armport.sr_replay_payloads import (RAW_END_MAGIC, RAW_HEADER, RAW_ROW, RAW_ROW_MAGIC,
                                       load_payloads, materialize_payloads)
from armport.sr_trace import BufferRule, TraceError, load_trace_plan, write_replay_capture_kit
from tests.fixtures.sr_replay_fixture import meta, plan, record

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("sr_reference_control", ROOT / "tools/sr_reference_control.py")
control = importlib.util.module_from_spec(spec)
spec.loader.exec_module(control)


class SrCapturePayloadTests(unittest.TestCase):
    def test_plain_reference_coexists_and_is_visible_to_the_worker(self):
        worker = ET.parse(ROOT / "android-remote-worker/src/app/src/main/AndroidManifest.xml").getroot()
        reference = ET.parse(ROOT / "native/sr_trace/AndroidManifest.plain-reference.xml").getroot()
        android = "{http://schemas.android.com/apk/res/android}"
        package = reference.attrib["package"]
        self.assertNotEqual(package, "com.taleworlds.mbwarband")
        self.assertNotIn(android + "sharedUserId", reference.attrib)
        visible = {item.attrib[android + "name"] for item in worker.findall("queries/package")}
        self.assertIn(package, visible)
        self.assertIn("com.taleworlds.mbwarband", visible)
        activity = reference.find("application/activity")
        self.assertEqual(activity.attrib[android + "name"], "com.taleworlds.mbwarband.MBNativeActivity")
        self.assertEqual(activity.find("meta-data").attrib[android + "value"], "sr_e1_trace")

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        m = meta(0, "sample", ["gptr(out,bytes)", "uint32"])
        m["buffers"] = [BufferRule(0, "post", "arg", a=1).as_record()]
        self.plan = plan([m])
        self.row = record("sample", 0, classes=["gptr(out,bytes)", "uint32"], words=[[100], [4]])
        self.row["buffers"] = [buffer_record(0, "post", b"test")]
        self.trace = self.root / "reference.trace"
        write_trace(self.trace, self.plan, [self.row])

    def raw(self, *, payload=b"test", final=True):
        content = RAW_HEADER.pack(b"SRE2PAY1", bytes(32), 1, 0)
        content += RAW_ROW.pack(1, 0, 0, 2, 0, len(payload), RAW_ROW_MAGIC) + payload
        if final: content += RAW_ROW.pack(0, 0, 0, 0, 0, 0, RAW_END_MAGIC)
        path = self.root / "native.bin"; path.write_bytes(content)
        return path

    def observation_client(self):
        class Client:
            calls = None
            now = 0.0
            accessible = True
            start_error = False
            stop_error = False
            stop_identity = "one"
            session_id = "one"
            starting_polls = 0
            stopping_polls = 0
            lost_start_reply = False
            lost_stop_reply = False
            game_ended = True
            start_full = False
            stop_full = False
            stop_errors = 0
            exit_verification = "authenticated_pid_absence"
            def __init__(client): client.calls = []
            def request(client, method, path, body=None):
                client.calls.append((path, body, client.now))
                if path.endswith("capabilities"):
                    return {"accessibility_ready": client.accessible, "post_payload_collection": True,
                            "async_session_control": True, "stop_preserves_capture_and_exits_game": True,
                            "game_exit_verification": client.exit_verification}
                if path.endswith("sessions") and client.start_error: raise control.ControlError("start failed")
                if path.endswith("sessions"):
                    client.session_id = body["session_id"]
                    if client.stop_identity == "one": client.stop_identity = client.session_id
                    if client.lost_start_reply: raise control.TransportError("lost START acknowledgement")
                stopping = path.endswith("stop")
                if stopping and client.stop_error: raise control.ControlError("stop failed")
                if stopping:
                    client.stop_pending = True
                    if client.lost_stop_reply: raise control.TransportError("lost STOP acknowledgement")
                stopping = getattr(client, "stop_pending", False)
                transient = client.stopping_polls if stopping else client.starting_polls
                if path.endswith("status") and transient:
                    if stopping: client.stopping_polls -= 1
                    else: client.starting_polls -= 1
                return {"session_id": client.stop_identity if stopping else client.session_id, "scenario": "M1",
                        "state": ("stopping" if stopping else "starting") if transient else ("stopped" if stopping else "running"),
                        "accessibility_ready": True, "game_process_ended": stopping and not transient and client.game_ended,
                        "trace": {"bytes": 64, "paused": stopping,
                                  "full": client.stop_full if stopping else client.start_full,
                                  "capture_errors": client.stop_errors if stopping else 0}}
            def clock(client): return client.now
            def sleep(client, seconds): client.now += seconds / 2  # Early wakeups must not shorten the window.
        return Client()

    def test_observe_monotonic_window_and_matching_stop_without_model_roundtrips(self):
        for duration in (0.125, 5, 60):
            client = self.observation_client()
            report = control.observe_reference(client, "M1", duration, monotonic=client.clock, sleep=client.sleep)
            self.assertEqual(report["decision"], "PASS")
            self.assertEqual(report["host_observation_seconds"], duration)
            self.assertEqual(report["stop_request_lateness_seconds"], 0)
            self.assertEqual([c[0].rsplit("/", 1)[-1] for c in client.calls], ["capabilities", "sessions", "stop"])
            self.assertEqual(client.calls[-1][1], {"session_id": client.session_id})

    def test_async_start_waits_for_completion_without_shortening_observation(self):
        client = self.observation_client(); client.starting_polls = 160
        report = control.observe_reference(client, "M1", 5, monotonic=client.clock, sleep=client.sleep)
        self.assertEqual(report["decision"], "PASS")
        self.assertEqual(report["host_observation_seconds"], 5)
        start_calls = [c for c in client.calls if c[0].endswith("sessions")]
        self.assertEqual(len(start_calls), 1)
        self.assertGreater(client.calls[-1][2], 20)  # START took longer than the old 15-second HTTP deadline.

    def test_lost_start_and_stop_acknowledgements_reconcile_only_the_owned_session(self):
        for operation in ("start", "stop"):
            client = self.observation_client()
            setattr(client, f"lost_{operation}_reply", True)
            report = control.observe_reference(client, "M1", 1, monotonic=client.clock, sleep=client.sleep)
            self.assertEqual(report["decision"], "PASS")
            self.assertEqual(sum(c[0].endswith("sessions") for c in client.calls), 1)
            self.assertEqual(sum(c[0].endswith("stop") for c in client.calls), 1)
        client = self.observation_client(); client.lost_start_reply = True
        request = client.request
        def foreign(method, path, body=None):
            value = request(method, path, body)
            if path.endswith("status"): value["session_id"] = "reference-other-owner"
            return value
        client.request = foreign
        with self.assertRaisesRegex(control.ControlError, "requested identity"):
            control.observe_reference(client, "M1", 1, monotonic=client.clock, sleep=client.sleep)
        self.assertFalse(any(c[0].endswith("stop") for c in client.calls))

    def test_async_stop_waits_for_retention_and_game_exit_and_rejects_missing_exit(self):
        client = self.observation_client(); client.stopping_polls = 160
        report = control.observe_reference(client, "M1", 1, monotonic=client.clock, sleep=client.sleep)
        self.assertEqual(report["decision"], "PASS")
        self.assertTrue(report["game_process_ended"])
        self.assertGreater(report["stop_transport_seconds"], 15)
        client = self.observation_client(); client.game_ended = False
        report = control.observe_reference(client, "M1", 1, monotonic=client.clock, sleep=client.sleep)
        self.assertEqual(report["decision"], "STOP")

    def test_async_pending_operation_is_bounded_without_duplicate_submission(self):
        client = self.observation_client(); client.starting_polls = 100000
        with self.assertRaisesRegex(control.ControlError, "still pending for session"):
            control.start_reference(client, "M1", monotonic=client.clock, sleep=client.sleep)
        self.assertEqual(sum(c[0].endswith("sessions") for c in client.calls), 1)
        self.assertEqual(sum(c[0].endswith("stop") for c in client.calls), 1)
        self.assertEqual(client.calls[-1][1], {"session_id": client.session_id})

    def test_interrupted_async_start_queues_cleanup_of_only_its_predeclared_session(self):
        for interruption in (KeyboardInterrupt(), SystemExit(2)):
            client = self.observation_client(); client.starting_polls = 100
            def interrupt(seconds): raise interruption
            with self.assertRaises(type(interruption)):
                control.start_reference(client, "M1", monotonic=client.clock, sleep=interrupt)
            self.assertEqual(client.calls[-1][1], {"session_id": client.session_id})
            self.assertTrue(client.calls[-1][0].endswith("stop"))

    def test_transport_socket_timeout_can_be_reconciled_but_http_rejection_is_terminal(self):
        client = control.Client("http://example.invalid", "test-not-a-secret")
        with patch.object(control, "urlopen", side_effect=TimeoutError("slow response")):
            with self.assertRaises(control.TransportError): client.request("GET", "/status")
        with patch.object(control, "urlopen", side_effect=control.HTTPError("test", 403, "denied", {}, None)):
            with self.assertRaises(control.ControlError) as failure: client.request("GET", "/status")
            self.assertNotIsInstance(failure.exception, control.TransportError)

    def test_worker_retains_frozen_streams_before_exiting_only_the_game(self):
        worker = (ROOT / "android-remote-worker/src/app/src/main/kotlin/com/armport/remote/worker/SrReferenceController.kt").read_text()
        storage = (ROOT / "android-remote-worker/src/app/src/main/kotlin/com/armport/remote/worker/SrReferenceCaptureStorage.kt").read_text()
        runtime = (ROOT / "native/sr_trace/sr_e1_trace.c").read_text()
        self.assertIn("executor.submit { launchReference(current) }", worker)
        self.assertIn("executor.submit { freezeAndExit(current) }", worker)
        self.assertLess(worker.index('retainReferenceStream(trace'), worker.index('targetCommand(current, "EXIT")'))
        self.assertLess(worker.index('retainReferenceStream(payloads'), worker.index('targetCommand(current, "EXIT")'))
        self.assertIn("output.fd.sync()", storage)
        self.assertIn('RandomAccessFile(file, "r")', worker)
        self.assertNotIn("System.exit(", worker)
        self.assertIn('if(!strcmp(command,"EXIT")', runtime)
        exit_branch = runtime[runtime.index('if(!strcmp(command,"EXIT")'):runtime.index('if(!strcmp(command,"MARK")')]
        self.assertIn("sr_e1_trace_paused", exit_branch)
        self.assertIn("_exit(EXIT_SUCCESS)", exit_branch)
        self.assertIn("sr_e1_finish_activity_task()", exit_branch)
        self.assertLess(exit_branch.index("sr_e1_finish_activity_task()"), exit_branch.index("_exit(EXIT_SUCCESS)"))
        self.assertIn('"finishAndRemoveTask", "()V"', runtime)
        self.assertLess(worker.index("awaitReferenceProcessExit(process"), worker.index("current.gameProcessEnded = true"))
        self.assertIn("OsConstants.ESRCH -> false", worker)
        self.assertIn("OsConstants.EPERM -> true", worker)
        self.assertIn('parseReferenceProcess(targetCommand(current, "PROCESS"), gameUid, Process.myPid())', worker)

    def test_observe_interruption_and_failed_start_gate_still_freeze_known_session(self):
        for failure in (RuntimeError("wait failed"), KeyboardInterrupt(), SystemExit(2)):
            client = self.observation_client()
            def interrupt(seconds): raise failure
            with self.assertRaises(type(failure)):
                control.observe_reference(client, "M1", 5, monotonic=client.clock, sleep=interrupt)
            self.assertTrue(client.calls[-1][0].endswith("/stop"))
        client = self.observation_client(); client.start_full = True
        with self.assertRaises(control.ControlError):
            control.observe_reference(client, "M1", 5, monotonic=client.clock, sleep=client.sleep)
        self.assertTrue(client.calls[-1][0].endswith("/stop"))

    def test_observe_invalid_duration_and_unready_worker_never_launch(self):
        for seconds in (False, 0, -1, 61, float("nan"), float("inf"), "5"):
            client = self.observation_client()
            with self.assertRaises(control.ControlError): control.observe_reference(client, "M1", seconds)
            self.assertEqual(client.calls, [])
        client = self.observation_client(); client.accessible = False
        with self.assertRaises(control.ControlError): control.observe_reference(client, "M1", 5)
        self.assertEqual(len(client.calls), 1)
        client = self.observation_client(); client.start_error = True
        with self.assertRaises(control.ControlError): control.observe_reference(client, "M1", 5)
        self.assertFalse(any(c[0].endswith("/stop") for c in client.calls))

    def test_observe_rejects_acknowledgement_only_worker_before_game_launch(self):
        for verification in (None, "acknowledgement", "socket_disconnected"):
            client = self.observation_client(); client.exit_verification = verification
            with self.assertRaisesRegex(control.ControlError, "verified game-process exit"):
                control.observe_reference(client, "M1", 10, monotonic=client.clock, sleep=client.sleep)
            self.assertEqual([call[0] for call in client.calls], ["/v1/sr-reference/capabilities"])

    def test_observe_rejects_failed_finalization_and_mismatched_or_unavailable_stop(self):
        for name, value in (("stop_full", True), ("stop_errors", 1), ("stop_errors", None)):
            client = self.observation_client(); setattr(client, name, value)
            report = control.observe_reference(client, "M1", 1, monotonic=client.clock, sleep=client.sleep)
            self.assertEqual(report["decision"], "STOP")
        for name, value in (("stop_identity", "wrong"), ("stop_error", True)):
            client = self.observation_client(); setattr(client, name, value)
            with self.assertRaises(control.ControlError):
                control.observe_reference(client, "M1", 1, monotonic=client.clock, sleep=client.sleep)

    def test_observe_reports_and_rejects_excessive_scheduler_lateness(self):
        client = self.observation_client()
        def oversleep(seconds): client.now += seconds + 2
        report = control.observe_reference(client, "M1", 1, monotonic=client.clock, sleep=oversleep)
        self.assertEqual(report["decision"], "STOP")
        self.assertEqual(report["gate"], "reference_observation_window")
        self.assertEqual(report["stop_request_lateness_seconds"], 2)
        self.assertTrue(client.calls[-1][0].endswith("/stop"))
        for tolerance in (-1, 2, False, float("inf"), float("nan")):
            client = self.observation_client()
            with self.assertRaises(control.ControlError):
                control.observe_reference(client, "M1", 1, max_stop_lateness=tolerance)
            self.assertEqual(client.calls, [])

    def test_worker_apk_build_rejects_local_and_per_run_roots_before_building(self):
        script = ROOT / "android-remote-worker/build.sh"
        for path in (script, self.root / "per-run-worker/build.sh"):
            if path != script:
                path.parent.mkdir()
                shutil.copyfile(script, path)
            outputs = [path.parent / "src/app/build", path.parent / "out"]
            before = [p.stat() if p.exists() else None for p in outputs]
            for mode in ("--debug", "--release"):
                with self.subTest(root=str(path.parent), mode=mode):
                    run = subprocess.run(["bash", str(path), mode], capture_output=True, text=True)
                    self.assertEqual(run.returncode, 1, run.stdout + run.stderr)
                    self.assertIn("reason=NON_CANONICAL_BUILD_ROOT", run.stderr)
                    self.assertNotIn("missing ARM32 compiler", run.stderr)
                    self.assertEqual([p.stat() if p.exists() else None for p in outputs], before)
            help_run = subprocess.run(["bash", str(path), "--help"], capture_output=True, text=True)
            self.assertEqual(help_run.returncode, 0, help_run.stderr)

    def test_worker_rebuild_preserves_reference_apk_in_the_canonical_handoff_directory(self):
        script = (ROOT / "android-remote-worker/build.sh").read_text()
        self.assertLess(script.index("NON_CANONICAL_BUILD_ROOT"), script.index("REFERENCE_BACKUP="))
        self.assertLess(script.index('trap restore_reference_handoff EXIT'), script.index(':app:assembleDebug'))
        block = script[script.index('HANDOFF_DIR='):script.index('export ANDROID_HOME=')]
        for status in (0, 7):
            root = self.root / f"build-{status}"
            handoff = root / "src/app/build/outputs/apk/debug"
            handoff.mkdir(parents=True)
            expected = {"sr-e2-reference.apk": b"legacy", "sr-v1-plain-reference-payload.apk": b"plain", "sr-x0-v3.apk": b"X0"}
            for name, data in expected.items(): (handoff / name).write_bytes(data)
            (handoff / "app-debug.apk").write_bytes(b"old worker")
            # Simulate AGP cleaning the directory during either a successful
            # or failed build. Immutable handoffs must survive both outcomes.
            run = subprocess.run(["bash", "-c", 'set -euo pipefail\nSCRIPT_DIR=$1\nANDROID_SRC=$1/src\nBUILD_TYPE=debug\n' + block +
                '\nrm -rf "$HANDOFF_DIR"\nexit "$2"\n', "test", str(root), str(status)], capture_output=True, text=True)
            self.assertEqual(run.returncode, status, run.stdout + run.stderr)
            for name, data in expected.items(): self.assertEqual((handoff / name).read_bytes(), data)
            self.assertFalse((handoff / "app-debug.apk").exists())
            self.assertEqual(list(root.glob('.handoff-backup.*')), [])

    def test_native_stream_materializes_exact_existing_digest_contract(self):
        result = materialize_payloads(self.raw(), self.plan, self.trace, self.root / "bytes.json")
        self.assertEqual(result, {"decision": "PASS", "buffers": 1, "bytes": 4})
        self.assertEqual(load_payloads(self.root / "bytes.json", self.plan, sha256_file(self.trace),
                                      read_trace(self.trace, self.plan))[1, 0, 0, "post"], b"test")

    def test_partial_digest_mismatch_orphan_duplicate_and_trailing_data_rejected(self):
        valid = self.raw().read_bytes()
        row = valid[RAW_HEADER.size:-RAW_ROW.size]
        variants = [valid[:-RAW_ROW.size], valid + b"x", valid[:-RAW_ROW.size] + row + valid[-RAW_ROW.size:],
                    valid[:RAW_HEADER.size] + valid[-RAW_ROW.size:],
                    valid[:RAW_HEADER.size + RAW_ROW.size] + b"fake" + valid[-RAW_ROW.size:]]
        for i, content in enumerate(variants):
            with self.subTest(index=i):
                path = self.root / f"invalid-{i}.bin"; path.write_bytes(content)
                with self.assertRaises(TraceError):
                    materialize_payloads(path, self.plan, self.trace, self.root / f"output-{i}.json")
                self.assertFalse((self.root / f"output-{i}.json").exists())

    @unittest.skipUnless(shutil.which("gcc"), "native compiler")
    def test_numeric_capture_extents_typed_negative_unsigned_and_overflow(self):
        native = ROOT / "native/sr_trace"
        binary = self.root / "extents"
        build = subprocess.run(["gcc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-I", str(native),
                                str(native / "tests/e1_extent_tests.c"), "-o", str(binary)],
                               capture_output=True, text=True)
        self.assertEqual(build.returncode, 0, build.stderr)
        limit = 64 * 1024 * 1024
        vectors = [
            (5, 32, 0, 1, 0xffffffff, 1, 1),  # signed -1, read/recv
            (6, 4, 0, 1, 0x80000000, 1, 1),
            (5, 32, 0, 1, 0xffffffff, 1, 2),  # same bits, unsigned count
            (5, 32, 0, 1, 0x8000000000000000, 2, 1),
            (5, 32, 0, 1, 0xffffffffffffffff, 2, 2),
            (4, 0xffffffff, 0xffffffff, 16, 0, 1, 0),
            (6, 2, 0, 1, 0x8000000000000001, 2, 2),  # old product wraps to 2
            (6, 0xffffffff, 0, 255, 0xffffffffffffffff, 2, 2),
            (3, limit, 0, 1, 0, 0, 0), (3, limit + 1, 0, 1, 0, 0, 0),
            (4, 0, 0xffffffff, 255, 0, 0, 0), (6, 0, 0, 255, 0xffffffffffffffff, 2, 2),
            (5, 32, 0, 1, 4, 1, 0), (6, 4, 0, 1, 4, 0, 1),
            (3, 0, 0, 0, 0, 0, 0), (255, 1, 1, 1, 1, 1, 1),
            (7, 2, 0, 1, 0, 0, 0),
            (9, 0, 0, 1, 0, 1, 1), (9, 0, 0, 1, limit - 1, 1, 1),
            (9, 0, 0, 1, limit, 1, 1), (9, 0, 0, 1, 0xffffffff, 1, 1),
            (9, 0, 0, 1, 0xffffffffffffffff, 2, 2), (9, 0, 0, 4, 2, 1, 1),
            (10, 0, 0, 1, 5, 1, 1), (10, 1, 0, 1, 5, 1, 1),
            (10, 4, 0, 1, 5, 1, 1), (10, 8, 0, 1, 5, 1, 1),
            (10, 8, 0, 1, 0xffffffff, 1, 1), (10, 8, 0, 1, 0xffffffffffffffff, 2, 2),
        ]
        rng = random.Random(20261003)
        for _ in range(2048):
            vectors.append((rng.choice([3, 4, 5, 6, 9, 10]), rng.choice([0, 1, 4, limit, 0xffffffff]),
                            rng.choice([0, 1, 4, 0xffffffff]), rng.choice([0, 1, 4, 255]),
                            rng.getrandbits(64), rng.choice([0, 1, 2, 3]), rng.choice([0, 1, 2, 3])))
        def expected(v):
            kind, a, b, unit, result, words, typed = v
            if not unit: return None
            if kind in (3, 7): count = a * unit
            elif kind == 4: count = a * b * unit
            elif kind in (5, 6, 9, 10):
                if words not in (1, 2) or typed not in (1, 2): return None
                result %= 1 << (words * 32)
                if typed == 1 and result >= 1 << (words * 32 - 1):
                    if kind in (9, 10): return None
                    result = 0
                if kind in (9, 10):
                    if unit != 1: return None
                    count = result + 1 if kind == 9 else min(result + 1, a)
                else: count = (min(result, a) if kind == 5 else result * a) * unit
            else: return None
            return count if count <= limit else None
        run = subprocess.run([str(binary)], input="".join(" ".join(map(str, v)) + "\n" for v in vectors),
                             capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        outputs = run.stdout.splitlines()
        self.assertEqual(len(outputs), len(vectors))
        for v, output in zip(vectors, outputs, strict=True):
            value = expected(v)
            self.assertEqual(output, f"{int(value is not None)} {0xffffffff if value is None else value}", v)

    @unittest.skipUnless(shutil.which("gcc"), "native compiler")
    def test_unreadable_and_nonterminated_observations_do_not_crash(self):
        native = ROOT / "native/sr_trace"
        binary = self.root / "observe"
        build = subprocess.run(["gcc", "-std=c11", "-Wall", "-Wextra", "-Werror",
                                "-I", str(native), str(native / "sr_e1_observe.c"),
                                str(native / "tests/e1_observe_tests.c"), "-o", str(binary)],
                               capture_output=True, text=True)
        self.assertEqual(build.returncode, 0, build.stderr)
        run = subprocess.run([str(binary)], capture_output=True, text=True)
        self.assertEqual(run.returncode, 0, run.stderr)
        self.assertIn("native-observation=PASS", run.stdout)

    def test_fresh_api_extents_are_fixed_or_bounded_without_changing_old_plans(self):
        source = ROOT / "armport-workspace/runs/sr-e1-reference-20261001-v12/kit/trace-plan.json"
        if not source.exists(): self.skipTest("accepted reference fixture unavailable")
        old = source.read_bytes()
        symbols = ["AConfiguration_getLanguage", "AConfiguration_getCountry", "strncpy"]
        p = write_replay_capture_kit(source, symbols, self.root / "bounded-kit")
        by_name = {m["symbol"]: m for m in p["imports"]}
        for name in symbols[:2]:
            self.assertEqual(by_name[name]["buffers"], [BufferRule(1, "post", "fixed", a=2).as_record()])
        self.assertEqual(by_name["strncpy"]["buffers"], [BufferRule(1, "pre", "cstring_arg", a=2).as_record(),
                                                         BufferRule(0, "post", "arg", a=2).as_record()])
        self.assertEqual(p["replay_capture"]["buffer_semantics"], "complete-region-api-v2")
        self.assertEqual(source.read_bytes(), old)

    def test_complete_region_capture_preserves_partial_elements_and_query_failures(self):
        source = ROOT / "armport-workspace/runs/sr-e1-reference-20261001-v12/kit/trace-plan.json"
        if not source.exists(): self.skipTest("accepted reference fixture unavailable")
        old = source.read_bytes()
        names = ["fread", "qsort", "eglGetConfigAttrib", "eglQuerySurface", "pthread_cond_timedwait"]
        p = write_replay_capture_kit(source, names, self.root / "complete-region-kit")
        by_name = {m["symbol"]: m for m in p["imports"]}
        for name in names[:2]:
            self.assertEqual(by_name[name]["buffers"], [BufferRule(0, "pre", "arg_mul_arg", a=1, b=2).as_record(),
                BufferRule(0, "post", "arg_mul_arg", a=1, b=2).as_record()])
        for name in names[2:4]:
            self.assertEqual(by_name[name]["buffers"], [BufferRule(3, "pre", "fixed", a=4).as_record(),
                BufferRule(3, "post", "fixed", a=4).as_record()])
        self.assertEqual(by_name[names[4]]["buffers"], [BufferRule(2, "pre", "fixed", a=8).as_record()])
        self.assertEqual(source.read_bytes(), old)
        self.assertEqual(load_trace_plan(self.root / "complete-region-kit/trace-plan.json"), p)

    def test_fresh_capture_includes_formatted_nul_thread_token_and_egl_pairs(self):
        source = ROOT / "armport-workspace/runs/sr-e1-reference-20261001-v12/kit/trace-plan.json"
        if not source.exists(): self.skipTest("accepted reference fixture unavailable")
        old = source.read_bytes()
        names = ["snprintf", "sprintf", "pthread_create", "eglCreateWindowSurface"]
        p = write_replay_capture_kit(source, names, self.root / "logical-capture-kit")
        by_name = {m["symbol"]: m for m in p["imports"]}
        self.assertEqual(by_name["snprintf"]["buffers"], [BufferRule(2, "pre", "cstring").as_record(),
            BufferRule(0, "post", "result_nul_min_arg", a=1).as_record()])
        self.assertEqual(by_name["sprintf"]["buffers"], [BufferRule(1, "pre", "cstring").as_record(),
            BufferRule(0, "post", "result_nul").as_record()])
        self.assertEqual(by_name["pthread_create"]["buffers"], [BufferRule(0, "post", "fixed", a=4).as_record()])
        self.assertEqual(by_name["eglCreateWindowSurface"]["buffers"], [
            BufferRule(3, "pre", "i32_pairs", a=0x38, b=0x30, unit=4).as_record()])
        self.assertEqual(p["replay_capture"]["buffer_semantics"], "complete-region-api-v4")
        self.assertEqual(load_trace_plan(self.root / "logical-capture-kit/trace-plan.json"), p)
        self.assertEqual(source.read_bytes(), old)

    def test_startup_diagnostics_are_compact_and_do_not_expose_tokens_or_digests(self):
        installation = {"installed": True, "activity_available": True, "native_library": "sr_e1_trace",
                        "read_external_storage_granted": False, "token": "private", "sha256": "machine"}
        empty = control.compact_status({"session": None, "accessibility_ready": True,
                                        "reference_installation": installation})
        self.assertIn("read_external_storage_granted=False", empty)
        failed = control.compact_status({"session_id": "one", "state": "failed", "token": "private",
            "startup_stage": "target_handshake", "failure": "SR_REFERENCE_START_HANDSHAKE_FAILED",
            "failure_reason": "TARGET_CONNECTION_REFUSED", "reference_installation": installation})
        self.assertIn("failure_reason=TARGET_CONNECTION_REFUSED", failed)
        self.assertIn("startup_stage=target_handshake", failed)
        for text in (empty, failed):
            self.assertNotIn("private", text); self.assertNotIn("machine", text); self.assertNotIn("sha256", text)

    @unittest.skipUnless(shutil.which("gcc"), "native compiler")
    def test_portable_native_writer_roundtrip_exclusive_limit_and_incomplete(self):
        native = ROOT / "native/sr_trace"
        binary = self.root / "writer"
        build = subprocess.run(["gcc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-I", str(native),
                                str(native / "sr_e2_payload_capture.c"), str(native / "tests/e2_payload_tests.c"),
                                "-o", str(binary)], capture_output=True, text=True)
        self.assertEqual(build.returncode, 0, build.stderr)
        for mode in ("complete", "prefix", "limit"):
            path = self.root / f"{mode}.bin"
            run = subprocess.run([str(binary), str(path), mode], capture_output=True, text=True)
            self.assertEqual(run.returncode, 0, run.stderr)
            old = path.read_bytes()
            again = subprocess.run([str(binary), str(path), mode], capture_output=True, text=True)
            self.assertNotEqual(again.returncode, 0); self.assertEqual(path.read_bytes(), old)
            if mode == "complete":
                materialize_payloads(path, self.plan, self.trace, self.root / "native.json")
            else:
                with self.assertRaises(TraceError):
                    materialize_payloads(path, self.plan, self.trace, self.root / f"{mode}.json")

    def test_capture_policy_is_predeclared_and_baseline_unchanged(self):
        source = ROOT / "armport-workspace/runs/sr-e1-reference-20261001-v12/kit/trace-plan.json"
        if not source.exists(): self.skipTest("accepted reference fixture unavailable")
        old = source.read_bytes()
        p = write_replay_capture_kit(source, ["memcpy", "read"], self.root / "kit")
        selected = {m["symbol"]: m for m in p["imports"] if m["symbol"] in {"memcpy", "read"}}
        self.assertTrue(all(m["trace_policy"] == "always" and not m["sample_limit"] for m in selected.values()))
        self.assertEqual(load_trace_plan(self.root / "kit/trace-plan.json"), p)
        self.assertEqual(source.read_bytes(), old)
        self.assertIn("sr_e1_payload_capture = 1u", (self.root / "kit/sr_e1_generated.c").read_text())
        self.assertIn("sr_e1_result_types[]", (self.root / "kit/sr_e1_generated.c").read_text())
        self.assertEqual(p["replay_capture"]["extent_semantics"], "typed-checked-v1")
        for symbols in (["missing"], ["memcpy", "memcpy"], ["exit"]):
            with self.assertRaises(TraceError):
                write_replay_capture_kit(source, symbols, self.root / "invalid")
            self.assertFalse((self.root / "invalid").exists())

    def test_pull_payloads_requires_finalized_status_and_preserves_failed_prefix(self):
        content = self.raw().read_bytes()
        class Client:
            def __init__(self): self.complete = True
            def request(client, method, path, body=None):
                if method == "GET":
                    return {"session_id": "one", "state": "stopped", "trace": {"paused": True, "bytes": 64}}
                self.assertEqual(body["stream"], "payloads")
                start = body["offset"]; data = content[start:start + body["length"]]
                return {"data_hex": data.hex(), "length": len(data), "offset": start, "session_id": "one",
                        "total_bytes": len(content), "complete": client.complete, "capture_errors": 0}
        client = Client()
        output = self.root / "pulled.bin"
        self.assertEqual(control.pull_trace(client, "one", output, payloads=True), len(content))
        self.assertEqual(output.read_bytes(), content)
        with self.assertRaises(control.ControlError): control.pull_trace(client, "one", output, payloads=True)
        client.complete = False
        failed = self.root / "failed.bin"
        with self.assertRaises(control.ControlError): control.pull_trace(client, "one", failed, payloads=True)
        self.assertFalse(failed.exists()); self.assertTrue((self.root / "failed.bin.partial").exists())

    def test_rejected_diagnostics_cannot_publish_reusable_capture(self):
        plan_path = self.root / "plan.json"
        write_json(plan_path, self.plan)
        content = self.trace.read_bytes()
        class Client:
            failed = True
            malformed = False
            def request(client, method, path, body=None):
                if method == "GET":
                    return {"session_id": "one", "state": "stopped", "trace": {
                        "paused": True, "bytes": len(content), "full": client.failed,
                        "capture_errors": int(client.failed)}}
                data = content[body["offset"]:body["offset"] + body["length"]]
                return {"data_hex": data.hex(), "length": len(data), "offset": body["offset"],
                        "session_id": "wrong" if client.malformed else "one"}
        client = Client()
        with self.assertRaises(control.ControlError): control.pull_trace(client, "one", self.root / "accepted.trace")
        with self.assertRaises(control.ControlError):
            control.diagnose_rejected_trace(client, "one", self.root / "accepted.trace", plan_path)
        output = self.root / "M1.rejected.trace"
        report = control.diagnose_rejected_trace(client, "one", output, plan_path)
        self.assertEqual(output.read_bytes(), content)
        self.assertIn("diagnostic=REJECTED", report)
        self.assertIn("reusable=0", report)
        self.assertNotIn("sha256", report)
        with self.assertRaises(FileExistsError): control.diagnose_rejected_trace(client, "one", output, plan_path)
        client.failed = False
        with self.assertRaises(control.ControlError):
            control.diagnose_rejected_trace(client, "one", self.root / "healthy.rejected.trace", plan_path)
        client.failed = True; client.malformed = True
        partial = self.root / "invalid.rejected.trace"
        with self.assertRaises(control.ControlError):
            control.diagnose_rejected_trace(client, "one", partial, plan_path)
        self.assertTrue(partial.exists())

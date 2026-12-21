from __future__ import annotations

import json
import os
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

from armport.io import stable_digest, write_json
from tests.configured_paths import GAME_LIB_DIR, available
from armport.sr_trace import (
    BUFFER,
    HEADER,
    HEADER_MAGIC,
    PLAN_SCHEMA,
    PLAN_SCHEMA_VERSION,
    RECORD,
    RECORD_END,
    RECORD_MAGIC,
    TraceError,
    _parameter_words,
    _normalised_records,
    build_trace_plan,
    inspect_trace,
    load_trace_plan,
    reference_gate,
    validate_scenarios,
    write_trace_kit,
)


ROOT = Path(__file__).resolve().parents[1]
LEDGER = ROOT / "armport-workspace/configs/sr-boundary-ledger-v2.json"
IMAGES = ({name: GAME_LIB_DIR / name for name in ("libMBExpMobile.so", "libfmodex.so")}
          if GAME_LIB_DIR else {})
requires_images = unittest.skipUnless(IMAGES and available(*IMAGES.values()),
                                      "requires the original libraries in ARMPORT_GAME_LIB_DIR")


def _plan() -> dict:
    imports = []
    for index, symbol in enumerate(("AInputQueue_getEvent", "eglSwapBuffers")):
        imports.append({
            "index": index, "symbol": symbol, "boundary_class": "HLE_MARSHAL",
            "images": ["libMBExpMobile.so"], "image_mask": 1, "parameters": [],
            "return_class": "int32", "errno": "capture", "buffers": [],
            "timestamp": symbol == "eglSwapBuffers",
        })
    body = {
        "schema": PLAN_SCHEMA, "schema_version": PLAN_SCHEMA_VERSION,
        "trace_schema": "armport-sr-e1-reference-trace", "trace_schema_version": 1,
        "boundary_ledger_id": "00" * 32, "imports": imports,
        "summary": {"imports": 2, "image_memberships": 2, "buffer_rules": 0, "timestamp_imports": 1},
    }
    return {**body, "trace_plan_id": stable_digest(body)}


def _record(kind: int, thread: int, sequence: int, index: int, timestamp: int = 0,
            result: int = 0, flags: int = 0) -> bytes:
    size = RECORD.size + 4
    return RECORD.pack(RECORD_MAGIC, size, kind, flags, thread, sequence, index, 0, 0, 0,
                       result, 0, 0, timestamp) + struct.pack("<I", RECORD_END)


def _trace(path: Path, *, span: int = 61_000_000_000, input_call: bool = True) -> None:
    records = [
        _record(1, 1, 0, 0xFFFFFFFF, 1),
        _record(0, 2, 0, 1, 1_000_000_000),
        _record(0, 2, 1, 1, 1_000_000_000 + span),
    ]
    if input_call:
        records.append(_record(0, 2, 2, 0))
    records.append(_record(1, 1, 1, 0xFFFFFFFE, 2))
    path.write_bytes(HEADER.pack(HEADER_MAGIC, 1, HEADER.size, 0, bytes(32), 1, 2, 0) + b"".join(records))


class SrTracePlanTests(unittest.TestCase):
    @requires_images
    def test_real_ledger_closes_over_all_traceable_memberships(self) -> None:
        plan = build_trace_plan(LEDGER, IMAGES)
        self.assertEqual(plan["summary"]["imports"], 326)
        self.assertEqual(plan["summary"]["image_memberships"], 379)
        self.assertEqual(plan["summary"]["ledger_image_memberships"], 399)
        self.assertEqual(plan["summary"]["unreferenced_image_memberships"], 20)
        self.assertEqual(plan["summary"]["relocation_slots"], 385)
        self.assertEqual(plan["summary"]["timestamp_imports"], 1)
        self.assertGreater(plan["summary"]["always_imports"], 1)
        self.assertGreater(plan["summary"]["sampled_imports"], 1)
        self.assertEqual(plan["summary"]["passthrough_imports"], 65)
        self.assertEqual(
            plan["summary"]["always_imports"] + plan["summary"]["sampled_imports"] +
            plan["summary"]["passthrough_imports"],
            plan["summary"]["imports"],
        )
        self.assertLess(plan["summary"]["interposed_relocation_slots"], plan["summary"]["relocation_slots"])
        self.assertEqual(plan["summary"]["sample_limit"], 8)
        self.assertEqual([item["symbol"] for item in plan["imports"]],
                         sorted(item["symbol"] for item in plan["imports"]))

    def test_aapcs_word_layout_aligns_wide_values(self) -> None:
        self.assertEqual(_parameter_words(["int32", "f64_softfp", "int32"]),
                         ((0, 1), (2, 2), (4, 1)))
        self.assertEqual(_parameter_words(["f64_softfp", "f64_softfp"]), ((0, 2), (2, 2)))

    @requires_images
    def test_generated_runtime_metadata_declares_return_width(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary)
            write_trace_kit(LEDGER, IMAGES, output)
            generated = (output / "sr_e1_generated.c").read_text()
            fread = next(line for line in generated.splitlines() if '"fread"' in line)
            self.assertIn('"fread",3u,4u,1u,0u,2u,8u,1u,', fread)
            self.assertIn("result_words", (ROOT / "native/sr_trace/sr_e1_trace_internal.h").read_text())
            self.assertIn("if (meta->result_words == 2u)", (ROOT / "native/sr_trace/sr_e1_trace.c").read_text())

    @requires_images
    def test_generated_kit_is_deterministic_and_has_every_wrapper(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            first, second = Path(temporary) / "a", Path(temporary) / "b"
            one, two = write_trace_kit(LEDGER, IMAGES, first), write_trace_kit(LEDGER, IMAGES, second)
            self.assertEqual(one, two)
            self.assertEqual((first / "sr_e1_generated.S").read_bytes(),
                             (second / "sr_e1_generated.S").read_bytes())
            self.assertEqual((first / "sr_e1_generated.c").read_bytes(),
                             (second / "sr_e1_generated.c").read_bytes())
            self.assertEqual((first / "sr_e1_generated.S").read_text().count(".type sr_e1_wrap_"), 326)
            self.assertEqual((first / "sr_e1_generated.S").read_text().count(".global sr_e1_wrap_"), 326)
            assembly = (first / "sr_e1_generated.S").read_text()
            self.assertEqual(assembly.count("    blx r12\n    push {r0-r3, r12, lr}"), 326)
            self.assertNotIn("    blx r12\n    sub sp, sp, #24", assembly)
            runtime = (ROOT / "native/sr_trace/sr_e1_trace.c").read_text()
            self.assertIn("target=*(void **)slot", runtime)
            self.assertNotIn("dlsym(RTLD_DEFAULT", runtime)

    def test_runtime_has_a_bounded_trace_budget(self) -> None:
        runtime = (ROOT / "native/sr_trace/sr_e1_trace.c").read_text()
        header = (ROOT / "native/sr_trace/sr_e1_trace_internal.h").read_text()
        self.assertIn("SR_E1_MAX_TRACE_BYTES (512u * 1024u * 1024u)", header)
        self.assertIn("sr_e1_mark_trace_full_locked", runtime)
        self.assertIn("SR_E1_TRACE_LIMIT_CODE", runtime)

    def test_runtime_uses_one_lifo_stack_for_traced_and_skipped_calls(self) -> None:
        runtime = (ROOT / "native/sr_trace/sr_e1_trace.c").read_text()
        self.assertIn("uint8_t traced;", runtime)
        self.assertIn("pending->traced=trace?1u:2u", runtime)
        self.assertIn("if(!pending->traced)", runtime)
        self.assertNotIn("skip_depth", runtime)
        self.assertNotIn("skip_lr", runtime)

    @requires_images
    def test_gles_driver_entries_are_validated_passthroughs(self) -> None:
        plan = build_trace_plan(LEDGER, IMAGES)
        gles = [item for item in plan["imports"] if item["symbol"].startswith("gl")]
        self.assertTrue(gles)
        self.assertTrue(all(item["trace_policy"] == "passthrough" for item in gles))
        self.assertTrue(all(item["sample_limit"] == 0 for item in gles))
        runtime = (ROOT / "native/sr_trace/sr_e1_trace.c").read_text()
        self.assertIn("trace_policy==SR_E1_TRACE_PASSTHROUGH)", runtime)
        self.assertIn("if(!sr_e1_gl_active() || !sr_e1_gl_symbol(name))continue", runtime)

    @requires_images
    def test_nonlocal_control_entries_are_validated_passthroughs(self) -> None:
        plan = build_trace_plan(LEDGER, IMAGES)
        by_name = {item["symbol"]: item for item in plan["imports"]}
        symbols = {"__assert2", "abort", "exit", "siglongjmp", "sigsetjmp"}
        self.assertTrue(symbols.issubset(by_name))
        self.assertTrue(all(by_name[name]["trace_policy"] == "passthrough" for name in symbols))
        self.assertTrue(all(by_name[name]["sample_limit"] == 0 for name in symbols))

    def test_runtime_keeps_bounded_failure_breadcrumbs_after_sampling(self) -> None:
        runtime = (ROOT / "native/sr_trace/sr_e1_trace.c").read_text()
        self.assertIn("sr_e1_should_monitor", runtime)
        self.assertIn("SR_E1_ANOMALY symbol=%s errno=%d size=%llu", runtime)
        self.assertIn("SR_E1_ANOMALY symbol=%s errno=%d path=%.192s", runtime)
        self.assertIn("pending->traced==2u", runtime)

    def test_manual_launch_is_an_uninstrumented_baseline(self) -> None:
        runtime = (ROOT / "native/sr_trace/sr_e1_trace.c").read_text()
        token = "bool capture=sr_e1_start_control_server(activity);"
        direct = "if(!capture){errno=incoming_errno;original(activity,saved_state,saved_state_size);return;}"
        patch = "if(!sr_e1_patch_image(&find.mb))"
        self.assertIn(token, runtime)
        self.assertIn(direct, runtime)
        self.assertLess(runtime.index(direct), runtime.index(patch))

    def test_capture_start_has_a_bounded_loopback_handshake(self) -> None:
        runtime = (ROOT / "native/sr_trace/sr_e1_trace.c").read_text()
        controller = (ROOT / "android-remote-worker/src/app/src/main/kotlin/com/armport/remote/worker/SrReferenceController.kt").read_text()
        self.assertIn("SR_E1_CONTROL_START_SECONDS 3", runtime)
        self.assertIn('!strcmp(command,"START")', runtime)
        self.assertIn("sr_e1_control_capture_window=false", runtime)
        self.assertIn('output.write("${current.token} START\\n"', controller)
        self.assertIn("targetStart(current)", controller)
        self.assertIn("InetAddress.getByAddress(byteArrayOf(127, 0, 0, 1))", controller)
        self.assertNotIn("InetAddress.getLoopbackAddress()", controller)
        self.assertLess(controller.index("targetStart(current)"), controller.index('val target = targetCommand(current, "STATUS")'))
        self.assertLess(controller.index('val target = targetCommand(current, "STATUS")'), controller.index('current.startupStage = "ready"'))

    def test_reference_host_does_not_duplicate_the_game_soname(self) -> None:
        runtime = (ROOT / "native/sr_trace/sr_e1_trace.c").read_text()
        build = (ROOT / "native/sr_trace/build-android.sh").read_text()
        packager = (ROOT / "native/sr_trace/package-reference-android.sh").read_text()
        manifest = (ROOT / "native/sr_trace/AndroidManifest.reference.xml").read_text()
        self.assertNotIn("libMBExpMobile_ref.so", runtime + build + packager)
        self.assertIn("-soname,libsr_e1_trace.so", build)
        self.assertIn('android:value="sr_e1_trace"', manifest)
        self.assertIn('lib/armeabi-v7a/libsr_e1_trace.so', packager)
        self.assertIn('strcpy(path+directory,"libMBExpMobile.so")', runtime)

    def test_reference_manifest_uses_canonical_android_values(self) -> None:
        manifest = (ROOT / "native/sr_trace/AndroidManifest.reference.xml").read_text()
        self.assertIn('android:installLocation="auto"', manifest)
        self.assertIn('android:screenOrientation="landscape"', manifest)
        self.assertIn(
            'android:configChanges="orientation|keyboardHidden|screenSize|screenLayout|uiMode|density|navigation|keyboard"',
            manifest,
        )
        self.assertIn('android:targetSdkVersion="29"', manifest)
        self.assertIn('android:hardwareAccelerated="true"', manifest)
        self.assertNotIn("sharedUserId", manifest)
        activity = manifest.split('android:name=".MBNativeActivity"', 1)[0].rsplit("<activity", 1)[1]
        self.assertIn('android:icon="@drawable/ic_launcher"', activity)
        packager = (ROOT / "native/sr_trace/package-reference-android.sh").read_text()
        self.assertIn('"$AAPT2" compile', packager)
        self.assertIn('"$AAPT2" link', packager)

    def test_reference_version_matches_game_without_legacy_floor(self) -> None:
        packager = (ROOT / "native/sr_trace/package-reference-android.sh").read_text()
        block = packager.split('game_badging=', 1)[1].split('\nWORK=', 1)[0]
        script = ('paired_aapt() { printf "%s\\n" "$GAME_BADGING"; }; '
                  'AAPT2=paired_aapt; MOD_SIGNED_APK=paired.apk; game_badging=' + block +
                  '\nprintf "%s|%s" "$reference_version_code" "$reference_version_name"')
        base = {key: value for key, value in os.environ.items()
                if key not in {"ARMPORT_REFERENCE_VERSION_CODE", "ARMPORT_REFERENCE_VERSION_NAME"}}
        for code in (2, 37, 137, 2100000000):
            result = subprocess.run(["bash", "-c", script], capture_output=True, text=True,
                env={**base, "GAME_BADGING": f"package: name='org.example.game' versionCode='{code}' versionName='2.0 beta'"})
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, f"{code}|2.0 beta")
        # A stale built APK must not override an explicitly selected declared release.
        result = subprocess.run(["bash", "-c", script], capture_output=True, text=True,
            env={**base, "GAME_BADGING": "package: name='org.example.game' versionCode='71' versionName='old'",
                 "ARMPORT_REFERENCE_VERSION_CODE": "2", "ARMPORT_REFERENCE_VERSION_NAME": "2.0"})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, "2|2.0")
        for invalid in ("", "0", "-1", "2100000001", "2;false"):
            result = subprocess.run(["bash", "-c", script], capture_output=True, text=True,
                env={**base, "GAME_BADGING": f"package: name='org.example.game' versionCode='{invalid}' versionName='2.0'"})
            self.assertNotEqual(result.returncode, 0)

    def test_scenario_validation_accepts_checked_in_route(self) -> None:
        config_path = ROOT / "armport-workspace/configs/sr-e1-scenarios-v1.json"
        report = validate_scenarios(config_path)
        self.assertEqual(report["action_counts"], {"M1": 1, "M2": 1, "M3": 3, "M4": 1})
        self.assertGreaterEqual(report["wait_seconds"]["M4"], 60.0)

    def test_scenario_validation_rejects_unsafe_route(self) -> None:
        config = json.loads((ROOT / "armport-workspace/configs/sr-e1-scenarios-v1.json").read_text())
        config["scenarios"]["M4"] = [{"action": "wait", "seconds": 1}]
        with self.assertRaises(TraceError):
            validate_scenarios(config)
        config["scenarios"]["M4"] = [{"action": "wait", "seconds": 90}]
        config["scenarios"]["M3"][1]["x"] = 1280
        with self.assertRaises(TraceError):
            validate_scenarios(config)


class SrTraceGateTests(unittest.TestCase):
    def test_plain_v1_gate_requires_fifteen_minute_m5_and_all_declared_scenarios(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); plan_path = root / "plan.json"; write_json(plan_path, _plan())
            runs = [root / "run1", root / "run2"]
            required = ("M1", "M3", "M4", "M5")
            for run in runs:
                run.mkdir()
                for scenario in required:
                    _trace(run / f"{scenario}.trace", span=901_000_000_000 if scenario == "M5" else 61_000_000_000)
            self.assertEqual(reference_gate(plan_path, runs, required_scenarios=required)["decision"], "PASS")
            _trace(runs[1] / "M5.trace", span=899_000_000_000)
            self.assertEqual(reference_gate(plan_path, runs, required_scenarios=required)["reason_counts"], {"m5_short": 1})
            (runs[1] / "M5.trace").unlink()
            self.assertEqual(reference_gate(plan_path, runs, required_scenarios=required)["reason_counts"], {"m5_missing": 1})

    def test_plain_v1_gate_rejects_missing_m5_input_and_invalid_scenario_contract(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); plan_path = root / "plan.json"; write_json(plan_path, _plan())
            runs = [root / "run1", root / "run2"]
            for run in runs:
                run.mkdir(); _trace(run / "M5.trace", span=901_000_000_000, input_call=False)
            self.assertEqual(reference_gate(plan_path, runs, required_scenarios=("M5",))["reason_counts"], {"m5_no_input": 2})
            for required in ((), ("M1", "M1"), ("M6",)):
                with self.assertRaises(TraceError):
                    reference_gate(plan_path, runs, required_scenarios=required)

    def test_pointer_normalisation_removes_aslr_without_hiding_scalars(self) -> None:
        def record(pointer: int, scalar: int) -> dict:
            return {
                "kind": "call", "name": "example", "thread": 1, "sequence": 0,
                "flags": 0, "arguments": [
                    {"class": "gptr(in,prototype_object)", "words": [pointer]},
                    {"class": "int32", "words": [scalar]},
                ], "buffers": [], "result": [0, 0], "return_class": "void",
                "errno": 0, "timestamp_ns": 0,
            }
        self.assertEqual(_normalised_records([record(0x1000, 7)]),
                         _normalised_records([record(0x9000, 7)]))
        self.assertNotEqual(_normalised_records([record(0x1000, 7)]),
                            _normalised_records([record(0x9000, 8)]))

    def test_two_complete_runs_pass_and_report_fps(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); plan_path = root / "plan.json"; write_json(plan_path, _plan())
            runs = [root / "run1", root / "run2"]
            for run in runs:
                run.mkdir()
                for scenario in ("M1", "M2", "M3", "M4"):
                    _trace(run / f"{scenario}.trace")
            report = reference_gate(plan_path, runs)
            self.assertEqual(report["decision"], "PASS")
            self.assertGreater(report["scenarios"]["M4"]["runs"][0]["reference_fps"], 0)
            self.assertEqual(report["nondeterminism_set"]["M1"]["differing_records"], 0)

    def test_gate_fails_closed_on_short_m4_and_capture_flag(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); plan_path = root / "plan.json"; write_json(plan_path, _plan())
            runs = [root / "run1", root / "run2"]
            for run in runs:
                run.mkdir()
                for scenario in ("M1", "M2", "M3"):
                    _trace(run / f"{scenario}.trace")
                _trace(run / "M4.trace", span=59_000_000_000)
            report = reference_gate(plan_path, runs)
            self.assertEqual(report["decision"], "FAIL")
            self.assertEqual(report["reason_counts"]["m4_short"], 2)

    def test_parser_rejects_a_truncated_record(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); plan_path = root / "plan.json"; write_json(plan_path, _plan())
            trace = root / "bad.trace"; _trace(trace); trace.write_bytes(trace.read_bytes()[:-1])
            with self.assertRaises(TraceError):
                inspect_trace(trace, load_trace_plan(plan_path))


if __name__ == "__main__":
    unittest.main()

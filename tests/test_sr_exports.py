from __future__ import annotations

import copy
import os
import platform
import shutil
import struct
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path

from armport.errors import InputError
from armport.io import stable_digest
from armport.sr_boundary import load_boundary_ledger
from armport.sr_exports import (
    _scan_code_loads,
    build_export_plan,
    compile_export_kit,
    generate_export_kit,
    run_export_linux_gate,
    scan_apk_dex,
    validate_export_plan,
    _descriptor_types,
    _natives_c,
)
from armport.sr_marshal import load_marshal_plan
from armport.sr_thunkgen import load_thunk_plan


APK = Path("armport-workspace/inputs/mnb_noobb_3.1-5ec62d1760c8.apk")
LEDGER = Path("armport-workspace/configs/sr-boundary-ledger-v1.json")
D4 = Path("armport-workspace/runs/sr-d4-marshal-20261001-v1/full-v1")


class SrExportRuntimeTests(unittest.TestCase):
    @unittest.skipUnless(platform.machine() == "aarch64" and shutil.which("gcc"),
                         "native ARM64 compiler required")
    def test_jni_thread_handoff_and_reference_lifetimes(self) -> None:
        # Runtime ABI checks do not require proprietary APK/translation inputs.
        root = Path(__file__).resolve().parents[1]
        native = root / "native"
        with tempfile.TemporaryDirectory(prefix="sr-jni-runtime-") as temporary:
            binary = Path(temporary) / "jni-runtime"
            command = ["gcc", "-std=c11", "-D_GNU_SOURCE", "-march=armv8-a", "-O2",
                       "-Wall", "-Wextra", "-Werror", "-pthread"]
            for component in ("sr_runtime", "sr_marshal", "sr_export"):
                command += ["-I", str(native / component)]
            command += [str(native / source) for source in (
                "sr_export/sr_export_bridge.c", "sr_marshal/sr_marshal_handle.c",
                "sr_marshal/sr_marshal_activity.c", "sr_marshal/sr_marshal_jni.c",
                "sr_export/tests/export_bridge_linux_tests.c")]
            compiled = subprocess.run([*command, "-o", str(binary)], capture_output=True, text=True)
            self.assertEqual(compiled.returncode, 0, compiled.stderr)
            checked = subprocess.run([str(binary)], capture_output=True, text=True, timeout=30)
            self.assertEqual(checked.returncode, 0, checked.stderr)
            self.assertIn("SR-D5 runtime bridge gate PASS", checked.stdout)

    @unittest.skipUnless(platform.machine() == "aarch64" and shutil.which("gcc"),
                         "native ARM64 compiler required")
    def test_universal_surface_onload_register_natives_and_softfp_packing(self) -> None:
        root = Path(__file__).resolve().parents[1]
        native = root / "native"
        with tempfile.TemporaryDirectory(prefix="sr-jni-surface-") as temporary:
            binary = Path(temporary) / "jni-surface"
            command = ["gcc", "-std=c11", "-D_GNU_SOURCE", "-march=armv8-a", "-O2",
                       "-Wall", "-Wextra", "-Werror", "-pthread"]
            for component in ("sr_runtime", "sr_marshal", "sr_export"):
                command += ["-I", str(native / component)]
            command += [str(native / source) for source in (
                "sr_export/sr_export_bridge.c", "sr_marshal/sr_marshal_handle.c",
                "sr_marshal/sr_marshal_activity.c", "sr_marshal/sr_marshal_jni.c",
                "sr_export/tests/jni_surface_linux_tests.c")]
            compiled = subprocess.run([*command, "-o", str(binary)], capture_output=True, text=True)
            self.assertEqual(compiled.returncode, 0, compiled.stderr)
            checked = subprocess.run([str(binary)], capture_output=True, text=True, timeout=30)
            self.assertEqual(checked.returncode, 0, checked.stderr)
            self.assertIn("SR-D5 JNI surface gate PASS", checked.stdout)

    def test_dex_scan_keeps_a_load_whose_name_is_a_parameter(self) -> None:
        # const-string v0, "mono"; loadLibrary(v0); loadLibrary(v1), v1 being the method's parameter.
        insns = [0x001a, 0, 0x1071, 0, 0x0000, 0x1071, 0, 0x0001, 0x000e]
        code = bytes(12) + struct.pack("<I", len(insns)) + struct.pack(f"<{len(insns)}H", *insns)
        loads = _scan_code_loads(code, 0, ["mono"], [], frozenset({0}), "LPlayer;->loadLibrary")
        self.assertEqual([(item["code_unit"], item["name"]) for item in loads], [(2, "mono"), (5, None)])

    def test_surface_descriptors_and_generated_typed_entries(self) -> None:
        self.assertEqual(_descriptor_types("(IJ[[Ljava/lang/String;FZ)[B"),
                         (["I", "J", "L", "F", "Z"], "L"))
        for bad in ("(V)V", "(I", "()", "(Lbroken)V", "()VV", "([)V"):
            with self.assertRaises(InputError):
                _descriptor_types(bad)
        owner = "libgame.so"
        plan = {"runtime_owner": owner,
                "jni_trampolines": [{"slot": 4, "guest_address": 0x10000}],
                "reverse_entries": [{"owner": owner, "entry_kind": "jni_onload", "value": 0x1235}],
                "natives": [
                    {"owner": owner, "class": "Lx/App;", "name": "add", "descriptor": "(IJFD)J",
                     "static": False, "binding": "register", "value": 0, "symbol": None},
                    {"owner": owner, "class": "Lx/App;", "name": "name",
                     "descriptor": "(Ljava/lang/String;)Ljava/lang/String;", "static": True,
                     "binding": "export", "value": 0x2001, "symbol": "Java_x_App_name"}]}
        source = _natives_c(owner, plan)
        self.assertIn("static int64_t sr_d5_native_0(void *env, void *self, int32_t a0, "
                      "int64_t a1, float a2, double a3)", source)
        self.assertIn('__attribute__((visibility("default"))) void * Java_x_App_name(', source)
        self.assertIn("SR_D5_NATIVE_EXPORTED | SR_D5_NATIVE_STATIC", source)
        self.assertIn("sr_rt_export_jni_onload(&sr_d5_surface, UINT32_C(0x00001235)", source)
        if platform.machine() == "aarch64" and shutil.which("gcc"):
            native = Path(__file__).resolve().parents[1] / "native"
            with tempfile.TemporaryDirectory(prefix="sr-jni-natives-") as temporary:
                path = Path(temporary) / "sr_jni_natives.c"
                path.write_text(source)
                compiled = subprocess.run(
                    ["gcc", "-std=c11", "-O2", "-fPIC", "-fvisibility=hidden", "-Wall", "-Wextra",
                     "-Werror", "-I", str(native / "sr_runtime"), "-I", str(native / "sr_marshal"),
                     "-I", str(native / "sr_export"), "-c", str(path), "-o", str(path.with_suffix(".o"))],
                    capture_output=True, text=True)
                self.assertEqual(compiled.returncode, 0, compiled.stderr)


class SrExportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        required = [APK, LEDGER, D4 / "marshal-plan.json", D4 / "thunk-plan.json"]
        if not all(item.is_file() for item in required):
            raise unittest.SkipTest("accepted SR-D1/D4 inputs are unavailable")
        cls.ledger = load_boundary_ledger(LEDGER)
        cls.marshal = load_marshal_plan(D4 / "marshal-plan.json")
        cls.thunk = load_thunk_plan(D4 / "thunk-plan.json")

    def test_dex_scan_finds_exact_load_contract(self) -> None:
        census = scan_apk_dex(APK)
        self.assertEqual(census["dex_files"], ["classes.dex"])
        self.assertEqual([item["name"] for item in census["load_library_calls"]],
                         ["fmodex", "MBExpMobile"])
        self.assertEqual(census["native_methods"], [])
        self.assertTrue(all(item["caller"].endswith("-><clinit>()V")
                            for item in census["load_library_calls"]))

    def test_live_capture_checks_java_apk_before_launch_with_identical_dsos(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            sdk = root / "sdk"
            (sdk / "platform-tools").mkdir(parents=True)
            libraries = root / "libraries"
            libraries.mkdir()
            for name in ("libMBExpMobile.so", "libfmodex.so"):
                (libraries / name).write_bytes(b"qualified same DSO")
            expected = root / "expected.apk"
            expected.write_bytes(b"new Java app")
            installed = root / "installed.apk"
            installed.write_bytes(b"old Java app")
            marker = root / "launch"
            adb = sdk / "platform-tools/adb"
            adb.write_text('''#!/usr/bin/env bash
shift 4
if [[ "$1 $2 $3" == "shell dumpsys package" ]]; then
  echo 'primaryCpuAbi=arm64-v8a'
  echo 'legacyNativeLibraryDir=/data/app/a=b=/lib'
elif [[ "$1 $2 $3" == "shell pm path" ]]; then
  echo 'package:/data/app/a=b=/base.apk'
elif [[ "$1" == "pull" ]]; then
  if [[ "$2" == */base.apk ]]; then cp "$MOCK_INSTALLED" "$3"
  else cp "$MOCK_LIBRARIES/${2##*/}" "$3"; fi
elif [[ "$1 $2 $3" == "shell am start" ]]; then
  touch "$MOCK_LAUNCH"
elif [[ "$1 $2 $3" == "shell date +%m-%d %H:%M:%S.000" ]]; then
  echo '10-06 00:00:00.000'
fi
''')
            adb.chmod(0o755)
            binaries = root / "bin"
            binaries.mkdir()
            (binaries / "sleep").write_text("#!/bin/sh\nexit 0\n")
            (binaries / "sleep").chmod(0o755)
            env = dict(os.environ, ANDROID_SDK_ROOT=str(sdk), MOCK_INSTALLED=str(installed),
                       MOCK_LIBRARIES=str(libraries), MOCK_LAUNCH=str(marker),
                       PATH=str(binaries) + os.pathsep + os.environ["PATH"])
            script = Path("native/sr_export/capture-m1-android.sh")
            def run(name):
                return subprocess.run(["bash", str(script), "host", "serial", str(libraries),
                                       str(root / name), str(expected)], env=env,
                                      capture_output=True, text=True, timeout=15)
            wrong = run("wrong")
            self.assertNotEqual(wrong.returncode, 0)
            self.assertIn("SR_E4_INSTALLED_APK_DIFFERS", wrong.stderr)
            self.assertFalse(marker.exists())
            installed.write_bytes(expected.read_bytes())
            same = run("same")
            self.assertEqual(same.returncode, 0, same.stderr)
            self.assertIn("installed_apk=PASS", same.stdout)
            self.assertIn("installed_libraries=PASS", same.stdout)
            self.assertTrue(marker.exists())

    def test_plan_binds_exact_owner_rva_and_nonoverlapping_jni_slots(self) -> None:
        plan = build_export_plan(APK, self.ledger, self.marshal, self.thunk)
        self.assertEqual(plan["summary"], {
            "dex_files": 1,
            "load_library_calls": 2,
            "loaded_libraries": 2,
            "dex_native_methods": 0,
            "exported_entries": 3,
            "reverse_thunks": 3,
            "jni_trampolines": 5,
        })
        owners = {item["symbol"]: item["owner"] for item in plan["reverse_entries"]}
        self.assertEqual(owners, {
            "ANativeActivity_onCreate": "libMBExpMobile.so",
            "Java_org_fmod_FMODAudioDevice_fmodGetInfo": "libfmodex.so",
            "Java_org_fmod_FMODAudioDevice_fmodProcess": "libfmodex.so",
        })
        self.assertEqual([item["slot"] for item in plan["jni_trampolines"]],
                         [21, 22, 23, 25, 230])
        self.assertGreaterEqual(plan["jni_trampolines"][0]["guest_address"],
                                self.thunk["data_backing_end"])

    def test_plan_rejects_export_loss_overlap_and_identity_change(self) -> None:
        plan = build_export_plan(APK, self.ledger, self.marshal, self.thunk)
        changed = copy.deepcopy(plan)
        changed["reverse_entries"].pop()
        changed["summary"]["exported_entries"] -= 1
        changed["summary"]["reverse_thunks"] -= 1
        changed["export_plan_id"] = stable_digest({
            key: value for key, value in changed.items() if key != "export_plan_id"
        })
        with self.assertRaisesRegex(InputError, "D1 export coverage differs"):
            validate_export_plan(changed, ledger=self.ledger,
                                 marshal_plan=self.marshal, thunk_plan=self.thunk)
        changed = copy.deepcopy(plan)
        changed["jni_trampolines"][0]["guest_address"] = self.thunk["data_backing_end"] - 8
        changed["export_plan_id"] = stable_digest({
            key: value for key, value in changed.items() if key != "export_plan_id"
        })
        with self.assertRaisesRegex(InputError, "overlap"):
            validate_export_plan(changed, thunk_plan=self.thunk)
        changed = copy.deepcopy(plan)
        changed["summary"]["reverse_thunks"] += 1
        with self.assertRaisesRegex(InputError, "summary differs|identity differs"):
            validate_export_plan(changed)

    def test_activity_contract_adds_declared_env_and_vm_slots_without_rewriting_legacy(self) -> None:
        legacy = build_export_plan(APK, self.ledger, self.marshal, self.thunk)
        plan = build_export_plan(APK, self.ledger, self.marshal, self.thunk, activity_jni=True)
        self.assertEqual(len(legacy["jni_trampolines"]), 5)
        self.assertNotIn("activity_jni", legacy)
        self.assertEqual(len(plan["jni_trampolines"]), 25)
        slots = {item["slot"] for item in plan["jni_trampolines"]}
        self.assertLessEqual({6, 21, 33, 34, 144, 145, 169, 170, 260, 261, 262, 263}, slots)
        self.assertNotIn(146, slots)
        self.assertNotIn(259, slots)
        for value in (False, "true"):
            changed = copy.deepcopy(plan)
            changed["activity_jni"] = value
            with self.assertRaisesRegex(InputError, "invalid activity JNI contract"):
                validate_export_plan(changed)
        changed = copy.deepcopy(plan)
        changed["jni_trampolines"].pop()
        with self.assertRaisesRegex(InputError, "JNI trampoline coverage differs"):
            validate_export_plan(changed)

    def test_activity_contract_generates_shared_owner_routes_and_links(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sr-d5-activity-") as temporary:
            root = Path(temporary)
            plan = generate_export_kit(APK, LEDGER, D4, root / "kit", activity_jni=True)
            mb = (root / "kit/libMBExpMobile_so/sr_exports.c").read_text()
            self.assertIn("sr_rt_export_activity_jni", mb)
            self.assertIn("sr_d5_slots, 25u", mb)
            gate = run_export_linux_gate(root / "kit", root / "gate")
        self.assertEqual(gate["decision"], "PASS")
        self.assertEqual(gate["jni_trampolines"], plan["summary"]["jni_trampolines"])

    def test_field_contract_preserves_previous_plans_and_checks_typed_jni_bridge(self) -> None:
        previous = build_export_plan(APK, self.ledger, self.marshal, self.thunk, activity_jni=True)
        self.assertNotIn("activity_jni_fields", previous)
        self.assertEqual(len(previous["jni_trampolines"]), 25)
        with self.assertRaisesRegex(InputError, "requires activity JNI"):
            build_export_plan(APK, self.ledger, self.marshal, self.thunk, activity_jni_fields=True)
        with tempfile.TemporaryDirectory(prefix="sr-d5-fields-") as temporary:
            root = Path(temporary)
            plan = generate_export_kit(APK, LEDGER, D4, root / "kit",
                                       activity_jni=True, activity_jni_fields=True)
            self.assertEqual(len(plan["jni_trampolines"]), 44)
            slots = {item["slot"] for item in plan["jni_trampolines"]}
            self.assertLessEqual(set(range(94, 113)), slots)
            self.assertNotIn(146, slots)
            mb = (root / "kit/libMBExpMobile_so/sr_exports.c").read_text()
            self.assertIn("sr_d5_slots, 44u", mb)
            gate = run_export_linux_gate(root / "kit", root / "gate")
        self.assertEqual(gate["decision"], "PASS")
        self.assertEqual(build_export_plan(APK, self.ledger, self.marshal, self.thunk,
                                           activity_jni=True), previous)
        for value in (False, "true"):
            changed = copy.deepcopy(plan); changed["activity_jni_fields"] = value
            with self.assertRaisesRegex(InputError, "invalid field JNI contract"):
                validate_export_plan(changed)
        changed = copy.deepcopy(plan); del changed["activity_jni"]
        with self.assertRaisesRegex(InputError, "invalid field JNI contract"):
            validate_export_plan(changed)
        changed = copy.deepcopy(plan); changed["jni_trampolines"].pop()
        with self.assertRaisesRegex(InputError, "JNI trampoline coverage differs"):
            validate_export_plan(changed)

    def test_array_contract_preserves_field_plan_and_checks_typed_regions(self) -> None:
        previous = build_export_plan(APK, self.ledger, self.marshal, self.thunk,
                                     activity_jni=True, activity_jni_fields=True)
        self.assertNotIn("activity_jni_arrays", previous)
        self.assertEqual(len(previous["jni_trampolines"]), 44)
        with self.assertRaisesRegex(InputError, "requires activity and field JNI"):
            build_export_plan(APK, self.ledger, self.marshal, self.thunk,
                              activity_jni=True, activity_jni_arrays=True)
        with tempfile.TemporaryDirectory(prefix="sr-d5-arrays-") as temporary:
            root = Path(temporary)
            plan = generate_export_kit(APK, LEDGER, D4, root / "kit", activity_jni=True,
                                       activity_jni_fields=True, activity_jni_arrays=True)
            self.assertEqual(len(plan["jni_trampolines"]), 61)
            slots = {item["slot"] for item in plan["jni_trampolines"]}
            self.assertLessEqual({171, *range(199, 215)}, slots)
            self.assertNotIn(183, slots)
            self.assertIn("sr_d5_slots, 61u", (root / "kit/libMBExpMobile_so/sr_exports.c").read_text())
            gate = run_export_linux_gate(root / "kit", root / "gate")
        self.assertEqual(gate["decision"], "PASS")
        self.assertEqual(build_export_plan(APK, self.ledger, self.marshal, self.thunk,
                                           activity_jni=True, activity_jni_fields=True), previous)
        for value in (False, "true"):
            changed = copy.deepcopy(plan); changed["activity_jni_arrays"] = value
            with self.assertRaisesRegex(InputError, "invalid array JNI contract"):
                validate_export_plan(changed)
        changed = copy.deepcopy(plan); del changed["activity_jni_fields"]
        with self.assertRaisesRegex(InputError, "invalid array JNI contract"):
            validate_export_plan(changed)
        changed = copy.deepcopy(plan); changed["jni_trampolines"].pop()
        with self.assertRaisesRegex(InputError, "JNI trampoline coverage differs"):
            validate_export_plan(changed)

    def test_void_contract_preserves_array_plan_and_checks_call_variants(self) -> None:
        options = dict(activity_jni=True, activity_jni_fields=True, activity_jni_arrays=True)
        previous = build_export_plan(APK, self.ledger, self.marshal, self.thunk, **options)
        self.assertNotIn("activity_jni_void", previous)
        self.assertEqual(len(previous["jni_trampolines"]), 61)
        with self.assertRaisesRegex(InputError, "void JNI contract requires"):
            build_export_plan(APK, self.ledger, self.marshal, self.thunk,
                              activity_jni=True, activity_jni_void=True)
        with tempfile.TemporaryDirectory(prefix="sr-d5-void-") as temporary:
            root = Path(temporary)
            plan = generate_export_kit(APK, LEDGER, D4, root / "kit", **options, activity_jni_void=True)
            self.assertEqual(len(plan["jni_trampolines"]), 64)
            self.assertLessEqual({61, 62, 63}, {item["slot"] for item in plan["jni_trampolines"]})
            gate = run_export_linux_gate(root / "kit", root / "gate")
        self.assertEqual(gate["decision"], "PASS")
        self.assertEqual(build_export_plan(APK, self.ledger, self.marshal, self.thunk, **options), previous)
        for value in (False, "true"):
            changed = copy.deepcopy(plan); changed["activity_jni_void"] = value
            with self.assertRaisesRegex(InputError, "invalid void JNI contract"):
                validate_export_plan(changed)
        changed = copy.deepcopy(plan); del changed["activity_jni_arrays"]
        with self.assertRaisesRegex(InputError, "invalid void JNI contract"):
            validate_export_plan(changed)

    def test_missing_loaded_library_fails_before_export_generation(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sr-d5-apk-") as temporary:
            changed_apk = Path(temporary) / "changed.apk"
            with zipfile.ZipFile(APK) as source, zipfile.ZipFile(changed_apk, "w") as target:
                for info in source.infolist():
                    data = source.read(info.filename)
                    if info.filename == "classes.dex":
                        self.assertEqual(data.count(b"fmodex"), 1)
                        data = data.replace(b"fmodex", b"absent")
                    target.writestr(info, data)
            with self.assertRaisesRegex(InputError, "loaded library is absent"):
                build_export_plan(changed_apk, self.ledger, self.marshal, self.thunk)

    def test_generated_reverse_entries_compile_link_and_enter_translated_code(self) -> None:
        with tempfile.TemporaryDirectory(prefix="sr-d5-kit-") as temporary:
            root = Path(temporary)
            kit = root / "kit"
            plan = generate_export_kit(APK, LEDGER, D4, kit)
            compiled = compile_export_kit(kit)
            gate = run_export_linux_gate(kit, root / "gate")
        self.assertEqual(compiled["decision"], "PASS")
        self.assertEqual(compiled["sources"], 8)
        self.assertEqual(gate["exports_entered"], plan["summary"]["exported_entries"])
        self.assertEqual(gate["bridge_providers"], 1)
        self.assertEqual(gate["load_alignment_violations"], 0)


if __name__ == "__main__":
    unittest.main()

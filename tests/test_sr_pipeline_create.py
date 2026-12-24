from __future__ import annotations

import json
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from armport import sr_artifacts, sr_pipeline, sr_pipeline_create
from armport.errors import InputError
from armport.game_engines import detect_engine
from armport.sr_exports import _original_libraries
from armport.sr_product import start_options

from tests.helpers import write_arm_elf
from tests.sr_filesystem import isolate_locks


class SrPipelineCreateTests(unittest.TestCase):
    def setUp(self) -> None:
        isolate_locks(self)
        self.temporary = tempfile.TemporaryDirectory()
        self.workspace = Path(self.temporary.name) / "armport-workspace"
        self.pipelines = self.workspace / "pipelines"
        self.pipelines.mkdir(parents=True)
        inputs = self.workspace / "projects" / "game" / "inputs"
        inputs.mkdir(parents=True)
        library = Path(self.temporary.name) / "libgame.so"
        write_arm_elf(library)
        self.apk = inputs / "source.apk"
        with zipfile.ZipFile(self.apk, "w") as archive:
            archive.write(library, "lib/armeabi-v7a/libgame.so")
            archive.writestr("lib/arm64-v8a/libother.so", b"not translated")
        patcher = patch.object(sr_pipeline, "REPO_ROOT", Path(self.temporary.name))
        patcher.start()
        self.addCleanup(patcher.stop)

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def proposal(self) -> dict:
        report = sr_pipeline_create.inspect_apk(self.pipelines, "projects/game/inputs/source.apk")
        self.assertEqual(report["other_abis"], ["arm64-v8a"])
        return {**report["proposal"], "endpoint": "http://192.0.2.1:49321"}

    def test_options_list_workspace_apks_and_graph_defaults(self) -> None:
        options = sr_pipeline_create.options(self.pipelines)
        self.assertEqual(options["apks"], ["projects/game/inputs/source.apk"])
        self.assertEqual(set(sr_pipeline_create.OPTIMIZATION_SUMMARIES), set(sr_pipeline_create.OPTION_PROPERTIES))
        defaults = {item["name"] for item in options["optimizations"] if item["default"]}
        self.assertEqual(defaults, set(sr_pipeline_create._graph()["vars"]["GUEST_OPTIMIZATIONS"]))
        # The Warband mod launcher stages are not offered, and stay off in what is created.
        self.assertEqual([item["name"] for item in options["groups"]], ["baseline-native", "optimized-native"])
        self.assertIn("mod-release", self.proposal()["disabled_groups"])

    def test_creates_inputs_profile_and_a_loadable_pipeline(self) -> None:
        proposal = self.proposal()
        self.assertEqual((proposal["project"], proposal["pipeline"]), ("game", "game-sr"))
        result = sr_pipeline_create.create_pipeline(self.pipelines, str(self.apk), proposal)
        self.assertEqual(result["pipeline"], "game-sr")
        pipeline = sr_pipeline.Pipeline(self.pipelines / "game-sr")
        libraries = pipeline.variables["LIBRARIES"]
        self.assertEqual([item["key"] for item in libraries], ["game", "support"])
        self.assertTrue((self.workspace / "projects/game/inputs/armeabi-v7a/libgame.so").is_file())
        profile = json.loads((self.workspace / "projects/game/configs/game-sr-product.json").read_text())
        self.assertEqual(profile["runtime_owner"], "libgame.so")
        with self.assertRaisesRegex(InputError, "already exists"):
            sr_pipeline_create.create_pipeline(self.pipelines, str(self.apk), proposal)

    def test_game_options_reach_the_profile_only_without_mods(self) -> None:
        proposal = {**self.proposal(), "game_options": {"immersive": True, "refresh_rate": "choose", "shape": "choose",
                                                         "thread_booster": True, "deep_depth": True}}
        with self.assertRaisesRegex(InputError, "need mod support to be off"):
            sr_pipeline_create.create_pipeline(self.pipelines, str(self.apk), proposal)
        proposal["mod_support"] = False
        with self.assertRaisesRegex(InputError, "refresh_rate must be"):
            sr_pipeline_create.create_pipeline(self.pipelines, str(self.apk), {**proposal, "game_options": {"refresh_rate": 7}})
        sr_pipeline_create.create_pipeline(self.pipelines, str(self.apk), proposal)
        profile = json.loads((self.workspace / "projects/game/configs/game-sr-product.json").read_text())
        self.assertEqual((profile["display"], profile["thread_booster"]), ({"immersive": True, "refresh_rate": "choose", "shape": "choose"}, True))
        self.assertEqual(profile["egl_depth_bits"], 24)
        self.assertEqual(start_options(profile), ({"choices": [], "display": profile["display"]}, True))
        self.assertEqual(start_options({**profile, "display": {"refresh_rate": 90, "shape": "16:9"}})[1], False)

    def test_engine_detection(self) -> None:
        self.assertIsNone(detect_engine([{"name": "libgame.so", "needed": ["libc.so"]}], None))
        self.assertEqual(detect_engine([{"name": "libgame.so", "needed": ["libGLESv2.so"]}], None), "opengl")
        self.assertEqual(detect_engine([{"name": "libUE4.so", "needed": ["libGLESv2.so"]}], None), "unreal")
        self.assertEqual(detect_engine([], {"version": None}), "unity")

    def test_uploaded_apk_names_the_project_and_loader_stubs_yield_to_the_real_library(self) -> None:
        real = Path(self.temporary.name) / "libgame.so"
        padded = real.read_bytes() + bytes(8 * real.stat().st_size)
        upload = sr_pipeline_create.ApkUpload("Lord&Master+'v1.70'.apk")
        self.addCleanup(upload.close)
        apk = upload.path
        with zipfile.ZipFile(apk, "w") as archive:
            archive.write(real, "lib/armeabi-v7a/libgame.so")
            archive.writestr("assets/libs/armeabi-v7a/libgame.so", padded)
        upload.finish("0123456789abcdef")
        report = sr_pipeline_create.inspect_apk(self.pipelines, upload.token, upload)
        library, = report["libraries"]
        self.assertEqual((library["size"], library["entry"], library["loader"]),
                         (len(padded), "assets/libs/armeabi-v7a/libgame.so", True))
        proposal = {**report["proposal"], "endpoint": "http://192.0.2.1:49321"}
        self.assertEqual((proposal["project"], proposal["pipeline"], proposal["title"]),
                         ("lord-master-v1-70", "lord-master-v1-70-sr", "lord-master-v1-70 libgame.so SR"))
        with self.assertRaisesRegex(InputError, "upload the APK again"):
            sr_pipeline_create.create_pipeline(self.pipelines, "upload:000000000000/old.apk", proposal, upload=upload)
        self.assertFalse((self.workspace / "projects/lord-master-v1-70").exists())
        sr_pipeline_create.create_pipeline(self.pipelines, upload.token, proposal, upload=upload)
        stored = self.workspace / "projects/lord-master-v1-70/inputs/source.apk"
        self.assertEqual(stored.read_bytes(), apk.read_bytes())
        self.assertTrue(sr_pipeline.Pipeline(self.pipelines / "lord-master-v1-70-sr").variables["APK"].endswith("inputs/source.apk"))
        written = self.workspace / "projects/lord-master-v1-70/inputs/armeabi-v7a/libgame.so"
        self.assertEqual(written.read_bytes(), padded)
        self.assertEqual([(name, data) for _, name, data in _original_libraries(apk)], [("libgame.so", padded)])

    def unity_report(self, version: bytes, libraries: dict[str, bytes], abis=("armeabi-v7a",)) -> dict:
        library = (Path(self.temporary.name) / "libgame.so").read_bytes()
        with zipfile.ZipFile(self.apk, "w") as archive:
            archive.writestr("assets/bin/Data/unity default resources", bytes(20) + b"1.2.3f4\0")
            archive.writestr("assets/bin/Data/globalgamemanagers", bytes(20) + version + b"\0")
            for abi in abis:
                for name, extra in {"libunity.so": b"", **libraries}.items():
                    archive.writestr(f"lib/{abi}/{name}", library + extra)
        return sr_pipeline_create.inspect_apk(self.pipelines, str(self.apk))

    def test_unity_version_and_scripting_runtime_choose_the_advice(self) -> None:
        self.assertIsNone(sr_pipeline_create.inspect_apk(self.pipelines, str(self.apk))["unity"])
        mono = b"\0Mono AOT Compiler 2.6.5 (tarball)\0Mono Ahead of Time compiler - compiling\0"
        report = self.unity_report(b"4.0.0f7", {"libmono.so": mono})
        self.assertEqual({key: report["unity"][key] for key in ("version", "scripting", "mono_version", "ahead_of_time")},
                         {"version": "4.0.0f7", "scripting": "mono", "mono_version": "2.6.5", "ahead_of_time": True})
        self.assertEqual(len(report["game_notes"]), 1)
        self.assertIn("compiles it in advance as libcsharp.so", report["game_notes"][0])

        report = self.unity_report(b"2018.4.1f1", {"libmonobdwgc-2.0.so": b""})
        self.assertIn("no ahead-of-time compiler", report["game_notes"][0])

        report = self.unity_report(b"6000.0.23f1", {"libil2cpp.so": b""})
        self.assertEqual((report["unity"]["version"], report["unity"]["scripting"]), ("6000.0.23f1", "il2cpp"))
        self.assertIn("look for its arm64-v8a APK", report["game_notes"][0])

    def test_csharp_is_compiled_by_a_stage_and_loads_before_mono_starts(self) -> None:
        library = (Path(self.temporary.name) / "libgame.so").read_bytes()
        with zipfile.ZipFile(self.apk, "w") as archive:
            archive.writestr("assets/bin/Data/Managed/mscorlib.dll", bytes(1000))
            archive.writestr("lib/armeabi-v7a/libmono.so", library + b"Mono Ahead of Time compiler")
            archive.writestr("lib/armeabi-v7a/libunity.so", library)
        report = sr_pipeline_create.inspect_apk(self.pipelines, str(self.apk))
        for item in report["libraries"]:
            if item["name"] == "libunity.so":
                item["needed"] = ["libmono.so"]
        names = [item["name"] for item in report["libraries"]]
        proposal = sr_pipeline_create.propose(report["libraries"], names, project="game")
        records = {item["name"]: item for item in proposal["libraries"]}
        self.assertEqual(records["libcsharp.so"]["dependencies"], ["libmono.so"])
        self.assertEqual(records["libunity.so"]["dependencies"], ["libmono.so", "libcsharp.so"])
        self.assertEqual((proposal["runtime_owner"], proposal["warnings"]), ("libmono.so", []))
        proposal["endpoint"] = "http://192.0.2.1:49321"
        forged = json.loads(json.dumps(proposal))
        next(item for item in forged["libraries"] if item.get("build"))["build"]["mono"] = "libother.so"
        with self.assertRaisesRegex(InputError, "cannot build libcsharp.so"):
            sr_pipeline_create.create_pipeline(self.pipelines, str(self.apk), forged)
        created = sr_pipeline_create.create_pipeline(self.pipelines, str(self.apk), {**proposal, "csharp_strip": True})
        self.assertIs(created["started"], False)  # A library's image range once took the place of start.
        pipeline = sr_pipeline.Pipeline(self.pipelines / "game-sr")
        self.assertIn("mono-aot.csharp", pipeline.by_id["funnel.csharp"]["after"])
        self.assertNotIn("funnel.csharp", pipeline.by_id["mono-aot.csharp"]["after"])
        self.assertIn("{CSHARP_STRIP}", pipeline.by_id["mono-aot.csharp"]["command"])
        self.assertEqual(json.loads((self.pipelines / "game-sr" / "pipeline.json").read_text())["vars"]["CSHARP_STRIP"], "on")
        profile = json.loads(next((self.pipelines.parent / "projects" / "game" / "configs").glob("*-product.json")).read_text())
        self.assertEqual([item["name"] for item in profile["libraries"] if item.get("order_only")], ["libcsharp.so"])

    def test_an_apk_with_64_bit_libraries_needs_no_translation(self) -> None:
        note, = self.unity_report(b"2022.3.10f1", {"libil2cpp.so": b""}, ("armeabi-v7a", "arm64-v8a"))["game_notes"]
        self.assertIn("does not need translating", note)
        with self.assertRaisesRegex(InputError, "only has 64-bit libraries"):
            self.unity_report(b"2022.3.10f1", {}, ("arm64-v8a",))

    def test_android_cxx_library_is_built_by_the_pipeline_without_a_warning(self) -> None:
        library = {**sr_pipeline_create.inspect_apk(self.pipelines, str(self.apk))["libraries"][0],
                   "needed": ["libc.so", "libstdc++.so"]}
        proposal = sr_pipeline_create.propose([library], ["libgame.so"], project="game")
        self.assertEqual(proposal["warnings"], [])
        sr_pipeline_create.create_pipeline(self.pipelines, str(self.apk), {**proposal, "endpoint": "http://192.0.2.1:49321"})
        pipeline = sr_pipeline.Pipeline(self.pipelines / "game-sr")
        self.assertEqual([item["key"] for item in pipeline.variables["LIBRARIES"]], ["game", "stdcpp", "support"])
        self.assertIn("guest-cxx.stdcpp", pipeline.by_id)

    def test_a_rejected_proposal_writes_nothing(self) -> None:
        proposal = {**self.proposal(), "endpoint": "192.0.2.1"}
        with self.assertRaisesRegex(InputError, "endpoint"):
            sr_pipeline_create.create_pipeline(self.pipelines, str(self.apk), proposal)
        proposal = {**self.proposal(), "optimizations": ["writable-got-words"]}
        with self.assertRaisesRegex(InputError, "requires"):
            sr_pipeline_create.create_pipeline(self.pipelines, str(self.apk), proposal)
        proposal = self.proposal()
        proposal["support_base"] = proposal["libraries"][0]["guest_base"] + 65536
        with patch.object(sr_pipeline_create, "_library_facts", return_value={"span": 65537}):
            with self.assertRaisesRegex(InputError, "does not fit"):
                sr_pipeline_create.create_pipeline(self.pipelines, str(self.apk), proposal)
        self.assertFalse((self.pipelines / "game-sr").exists())
        self.assertFalse((self.workspace / "projects/game/configs").exists())

    def test_artifacts_describe_the_inputs_and_refuse_outside_paths(self) -> None:
        sr_pipeline_create.create_pipeline(self.pipelines, str(self.apk), self.proposal())
        document = sr_artifacts.pipeline_artifacts(self.pipelines, "game-sr")
        game = document["libraries"][0]
        self.assertEqual([(item["label"], item["exists"]) for item in game["artifacts"]], [("ARMv7 input", True)])
        self.assertEqual(sr_artifacts.elf_summary(self.pipelines, game["artifacts"][0]["path"])["machine"], "EM_ARM")
        apk = sr_artifacts.apk_summary(self.pipelines, document["apks"][0]["path"])
        self.assertEqual((apk["abis"], apk["signature"]["v1"]), (["arm64-v8a", "armeabi-v7a"], False))
        outside = Path(self.temporary.name) / "elsewhere" / "libgame.so"
        outside.parent.mkdir()
        outside.write_bytes(b"")
        for value in (str(outside), "../elsewhere/libgame.so", "projects/game/inputs/source.apk"):
            with self.assertRaises(KeyError):
                sr_artifacts.elf_summary(self.pipelines, value)


if __name__ == "__main__":
    unittest.main()

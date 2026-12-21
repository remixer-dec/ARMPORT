from __future__ import annotations

import json
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from armport import sr_artifacts, sr_pipeline, sr_pipeline_create
from armport.errors import InputError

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
        defaults = {item["name"] for item in options["optimizations"] if item["default"]}
        self.assertEqual(defaults, set(sr_pipeline_create._graph()["vars"]["GUEST_OPTIMIZATIONS"]))
        self.assertIn("mod-release", [item["name"] for item in options["groups"]])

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

    def test_a_rejected_proposal_writes_nothing(self) -> None:
        proposal = {**self.proposal(), "endpoint": "192.0.2.1"}
        with self.assertRaisesRegex(InputError, "endpoint"):
            sr_pipeline_create.create_pipeline(self.pipelines, str(self.apk), proposal)
        proposal = {**self.proposal(), "optimizations": ["writable-got-words"]}
        with self.assertRaisesRegex(InputError, "requires"):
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

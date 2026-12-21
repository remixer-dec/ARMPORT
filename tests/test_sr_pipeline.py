from __future__ import annotations

import json
import sys
import tempfile
import time
import unittest
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from armport.errors import InputError
from armport.sr_pipeline import (
    _RUNS_MIN_FREE_GIB, Pipeline, adopt, approve, frozen_run_directories, reserve_run_directory, restart, snapshot, start,
    stop, supervise,
)

from tests.sr_filesystem import isolate_locks

PY = sys.executable
# Writes {"decision": DECISION} to OUT, exits CODE.
WRITE = ("import json,sys,pathlib; p=pathlib.Path(sys.argv[1]); p.parent.mkdir(parents=True,exist_ok=True);"
         " p.write_text(json.dumps({'decision':sys.argv[2]})); print('stage', sys.argv[2]); sys.exit(int(sys.argv[3]))")


def stage(sid, *, after=(), family=None, dir_of=None, out="{dir}/summary.json", decision="PASS",
          code="0", accepted=("PASS",)):
    item = {"id": sid, "after": list(after), "command": [PY, "-c", WRITE, out, decision, code],
            "gate": {"json": [{"file": out, "field": "decision", "in": list(accepted)}]}}
    if dir_of:
        item["dir_of"] = dir_of
    else:
        item["family"] = family or sid
    return item


class SrPipelineTests(unittest.TestCase):
    def setUp(self) -> None:
        isolate_locks(self)
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.runs = self.root / "runs"

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def make(self, stages, name="demo", variables=None) -> Path:
        directory = self.root / "pipelines" / name
        directory.mkdir(parents=True)
        (directory / "pipeline.json").write_text(json.dumps({
            "schema": "sr_pipeline_v1", "id": name, "repo": str(self.root),
            "runs_root": str(self.runs), "vars": variables or {}, "stages": stages,
            "min_free_gib": 0}))  # Host free space is not under test here.
        return directory

    def test_stages_import_armport_from_the_pipeline_checkout(self) -> None:
        from armport.sr_pipeline import _child_environment
        directory = self.make([stage("emit")])
        (self.root / "src" / "armport").mkdir(parents=True)
        pipeline = Pipeline(directory)
        self.assertEqual(pipeline.source_root, self.root / "src")
        self.assertEqual(_child_environment(pipeline)["PYTHONPATH"].split(":")[0],
                         str(self.root / "src"))
        definition = json.loads((directory / "pipeline.json").read_text())
        (directory / "pipeline.json").write_text(json.dumps(
            {**definition, "repo": str(self.root / "removed-checkout")}))
        with self.assertRaisesRegex(InputError, "repo checkout is missing"):
            Pipeline(directory)

    def test_reservation_counts_every_existing_version_of_the_family(self) -> None:
        now = datetime(2026, 11, 2, tzinfo=timezone.utc)
        self.runs.mkdir()
        (self.runs / "translation-20261102-v2-workers4").mkdir()
        (self.runs / "translation-20261102-v1.emit.log").write_text("")
        (self.runs / "translation-20261101-v9").mkdir()
        self.assertEqual(reserve_run_directory(self.runs, "translation", now=now).name,
                         "translation-20261102-v3")
        self.assertEqual(reserve_run_directory(self.runs, "translation", now=now).name,
                         "translation-20261102-v4")
        with self.assertRaises(InputError):
            reserve_run_directory(self.runs, "../escape", now=now)

    def test_passed_gates_advance_without_manual_starts(self) -> None:
        pipeline = self.make([
            stage("emit"), stage("b2", after=["emit"]),
            stage("a5-canary", after=["b2"], family="sr-a5-int", out="{dir}/canary/s.json"),
            stage("a5-campaign", after=["a5-canary"], dir_of="a5-canary", out="{dir}/campaign/s.json"),
        ])
        self.assertEqual(supervise(pipeline, progress=False), "complete")
        document = snapshot(pipeline)
        self.assertEqual([s["status"] for s in document["stages"]], ["passed"] * 4)
        canary, campaign = document["stages"][2], document["stages"][3]
        self.assertEqual(canary["dir"], campaign["dir"])
        self.assertTrue((Path(canary["dir"]) / "campaign/s.json").is_file())
        self.assertEqual(canary["result"], "stage PASS")
        self.assertTrue(Path(canary["dir"] + ".a5-campaign.log").is_file())

    def test_failed_gate_stops_and_restart_uses_new_versions(self) -> None:
        pipeline = self.make([stage("emit"), stage("b2", after=["emit"], decision="BLOCKED"),
                              stage("a5", after=["b2"])])
        self.assertEqual(supervise(pipeline, progress=False), "failed")
        document = snapshot(pipeline)
        self.assertEqual([s["status"] for s in document["stages"]], ["passed", "failed", "blocked"])
        self.assertEqual(document["stages"][1]["gate"]["detail"], "decision=BLOCKED")
        self.assertIn("gate failed: b2", document["stop_reason"])
        first = document["stages"][1]["dir"]
        # A nonzero exit fails even when the summary says PASS.
        definition = json.loads((pipeline / "pipeline.json").read_text())
        definition["stages"][1] = stage("b2", after=["emit"], code="3")
        (pipeline / "pipeline.json").write_text(json.dumps(definition))
        self.assertEqual(restart(pipeline, "b2"), ["b2", "a5"])
        self.assertEqual(supervise(pipeline, progress=False), "failed")
        document = snapshot(pipeline)
        self.assertEqual(document["stages"][1]["gate"]["detail"], "exit code 3")
        self.assertNotEqual(document["stages"][1]["dir"], first)
        self.assertTrue(Path(first).is_dir())  # Failed evidence is retained.

        definition["stages"][1] = stage("b2", after=["emit"], decision="BLOCKED",
                                        accepted=["PASS", "BLOCKED"])
        (pipeline / "pipeline.json").write_text(json.dumps(definition))
        restart(pipeline, "b2")
        self.assertEqual(supervise(pipeline, progress=False), "complete")
        document = snapshot(pipeline)
        self.assertEqual(document["stages"][1]["attempts"], 3)
        self.assertEqual(document["stages"][0]["attempts"], 1)  # Upstream untouched.

    def test_worker_loss_waits_then_retries_without_reusing_partial_outputs(self):
        from armport.sr_http_transport import WORKER_TEMPFAIL

        item = stage("remote", after=["owner"], dir_of="owner", out="{dir}/remote.json")
        item["resources"] = ["device:http://worker:8765"]
        item["command"][2] = (
            "import pathlib,sys; marker=pathlib.Path('first-attempt'); "
            f"sys.argv[-1]='0' if marker.exists() else '{WORKER_TEMPFAIL}'; "
            "marker.touch(); " + WRITE
        )
        pipeline = self.make([stage("owner"), item, stage("next", after=["remote"])])
        with patch("armport.sr_pipeline.worker_ready", side_effect=(False, True)) as ready, \
                patch("armport.sr_pipeline._WAIT_SECONDS", 0.01):
            self.assertEqual(supervise(pipeline, progress=False), "complete")
        self.assertEqual(ready.call_count, 2)
        records = Pipeline(pipeline).load_state()["stages"]
        failed, passed = records["remote"]["attempts"]
        self.assertEqual(failed["gate"]["decision"], "WORKER_LOST")
        self.assertEqual(passed["gate"]["decision"], "PASS")
        self.assertNotEqual(failed["dir"], passed["dir"])
        self.assertTrue((Path(failed["dir"]) / "remote.json").is_file())
        self.assertEqual(len(records["next"]["attempts"]), 1)

    def test_stage_timeout_keeps_evidence_and_blocks_dependents(self) -> None:
        slow = stage("emit")
        slow["timeout_seconds"] = 1
        slow["command"][2] = WRITE.replace(
            "sys.exit(int(sys.argv[3]))",
            "__import__('signal').signal(__import__('signal').SIGTERM, "
            "lambda *_: sys.exit(0)); __import__('time').sleep(60)",
        )
        pipeline = self.make([slow, stage("b2", after=["emit"])])
        self.assertEqual(supervise(pipeline, progress=False), "failed")
        emit, b2 = snapshot(pipeline)["stages"]
        self.assertEqual(emit["gate"]["reason_code"], "SR_PIPELINE_STAGE_TIMEOUT")
        self.assertEqual(emit["exit_code"], 0)
        self.assertTrue((Path(emit["dir"]) / "summary.json").is_file())
        self.assertEqual(b2["status"], "blocked")

    def test_stage_timeout_rejects_nonpositive_or_noninteger_values(self) -> None:
        for index, timeout in enumerate((0, -1, True, 1.5, "1")):
            with self.subTest(timeout=timeout):
                pipeline = self.make([{**stage("emit"), "timeout_seconds": timeout}],
                                     name=f"timeout-{index}")
                with self.assertRaisesRegex(InputError, "timeout_seconds"):
                    Pipeline(pipeline)

    def test_instruction_campaigns_only_retains_full_gate_and_downstream_paths(self) -> None:
        directory = self.make([
            stage("emit"),
            stage("a5-canary", after=["emit"], family="sr-a5-int", code="99"),
            stage("a5-campaign", after=["a5-canary"], dir_of="a5-canary",
                  out="{dir}/campaign/s.json", decision="FAIL"),
            stage("a6-canary", after=["a5-campaign"], family="sr-a6-mem"),
            stage("a6-campaign", after=["a6-canary"], dir_of="a6-canary"),
            stage("next", after=["a6-campaign"], out="{dir:a5-canary}/next.json"),
        ])
        path = directory / "pipeline.json"
        definition = json.loads(path.read_text())
        definition["instruction_canaries"] = False
        for index in (1, 3):
            canary, campaign = definition["stages"][index:index+2]
            canary["optional"] = {"setting": "instruction_canaries", "replace_with": campaign["id"]}
        path.write_text(json.dumps(definition))
        pipeline = Pipeline(directory)
        self.assertEqual([s["id"] for s in pipeline.stages],
                         ["emit", "a5-campaign", "a6-campaign", "next"])
        self.assertEqual(pipeline.by_id["a6-campaign"]["after"], ["a5-campaign"])
        self.assertIn("{dir:a5-campaign}/next.json", pipeline.by_id["next"]["command"])
        self.assertEqual(supervise(directory, progress=False), "failed")
        records = {s["id"]: s for s in snapshot(directory)["stages"]}
        self.assertEqual(records["a5-campaign"]["status"], "failed")
        self.assertEqual(records["a6-campaign"]["status"], "blocked")
        definition["stages"][2]["command"][-2] = "PASS"
        path.write_text(json.dumps(definition))
        restart(directory, "a5-campaign")
        self.assertEqual(supervise(directory, progress=False), "complete")
        records = {s["id"]: s for s in snapshot(directory)["stages"]}
        self.assertTrue((Path(records["a5-campaign"]["dir"]) / "next.json").is_file())

    def test_restarting_a_shared_namespace_stage_restarts_its_owner(self) -> None:
        pipeline = self.make([
            stage("canary", family="sr-a6-mem", out="{dir}/canary/s.json"),
            stage("campaign", after=["canary"], dir_of="canary", out="{dir}/campaign/s.json"),
            stage("next", after=["campaign"]),
        ])
        supervise(pipeline, progress=False)
        before = snapshot(pipeline)["stages"][0]["dir"]
        self.assertEqual(restart(pipeline, "campaign"), ["canary", "campaign", "next"])
        supervise(pipeline, progress=False)
        after = snapshot(pipeline)["stages"]
        self.assertNotEqual(after[0]["dir"], before)
        self.assertEqual(after[0]["dir"], after[1]["dir"])

    def test_keep_owner_retries_in_the_passed_owner_directory(self) -> None:
        pipeline = self.make([
            stage("canary", family="sr-a6-mem", out="{dir}/canary/s.json"),
            stage("campaign", after=["canary"], dir_of="canary", out="{dir}/campaign/s.json"),
            stage("next", after=["campaign"]),
        ])
        supervise(pipeline, progress=False)
        before = snapshot(pipeline)["stages"]
        with self.assertRaises(InputError):
            restart(pipeline, "canary", keep_owner=True)
        self.assertEqual(restart(pipeline, "campaign", keep_owner=True), ["campaign", "next"])
        supervise(pipeline, progress=False)
        after = snapshot(pipeline)["stages"]
        self.assertEqual(after[0]["dir"], before[0]["dir"])
        self.assertEqual(after[0]["attempts"], 1)
        self.assertFalse(after[0]["adopted"])
        self.assertEqual(after[1]["dir"], before[0]["dir"])
        self.assertEqual(after[1]["attempts"], 2)

    def test_finished_private_namespaces_share_identical_bytes(self) -> None:
        pipeline = self.make([
            stage("emit"), stage("b2", after=["emit"]),
            stage("canary", after=["b2"], family="sr-a6-mem", out="{dir}/canary/s.json"),
            stage("campaign", after=["canary"], dir_of="canary", out="{dir}/campaign/s.json"),
            stage("next", after=["campaign"], decision="BLOCKED"),
        ])
        self.assertEqual(supervise(pipeline, progress=False), "failed")
        stages = {s["id"]: s for s in snapshot(pipeline)["stages"]}
        emit, b2 = Path(stages["emit"]["dir"]), Path(stages["b2"]["dir"])
        canary, failed = Path(stages["canary"]["dir"]), Path(stages["next"]["dir"])
        frozen = frozen_run_directories(Pipeline(pipeline), json.loads((pipeline / "state.json").read_text()))
        # Shared owners (keep-owner retries) and the failed stage's namespace stay open.
        self.assertEqual(frozen, sorted([emit.resolve(), b2.resolve()]))
        self.assertEqual((emit / "summary.json").stat().st_ino, (b2 / "summary.json").stat().st_ino)
        self.assertNotEqual((emit / "summary.json").stat().st_ino,
                            (failed / "summary.json").stat().st_ino)
        self.assertEqual((canary / "canary/s.json").stat().st_nlink, 1)

    def test_through_stops_after_the_named_stage(self) -> None:
        pipeline = self.make([stage("one"), stage("two", after=["one"])])
        self.assertEqual(supervise(pipeline, through="one", progress=False), "idle")
        self.assertEqual([s["status"] for s in snapshot(pipeline)["stages"]], ["passed", "pending"])
        self.assertEqual(supervise(pipeline, progress=False), "complete")

    def test_through_runs_only_the_named_stage_and_its_dependencies(self) -> None:
        pipeline = self.make([stage("unrelated"), stage("input"), stage("end", after=["input"])])
        self.assertEqual(supervise(pipeline, through="end", progress=False), "idle")
        records = Pipeline(pipeline).load_state()["stages"]
        self.assertEqual({key: value["status"] for key, value in records.items()},
                         {"unrelated": "pending", "input": "passed", "end": "passed"})

    def test_disjoint_branches_overlap_and_one_failure_blocks_only_its_dependents(self) -> None:
        first, second = stage("first"), stage("second")
        signal_code = (
            "import pathlib,sys,time; mine,other=map(pathlib.Path,sys.argv[1:]); "
            "mine.touch(); end=time.monotonic()+4\n"
            "while not other.exists() and time.monotonic() < end: time.sleep(.02)\n"
            "sys.exit(int(not other.exists()) or %d)"
        )
        for item, other, code in ((first, "second", 7), (second, "first", 0)):
            item["command"] = ["{python}", "-c", signal_code % code,
                               "{repo}/" + item["id"], "{repo}/" + other]
            item["resources"] = ["fixture:" + item["id"]]
            item.pop("gate")
        pipeline = self.make_graph(
            [first, second, stage("blocked", after=["first"]), stage("continues", after=["second"])],
            cpu_budget=2)
        self.assertEqual(supervise(pipeline, progress=False), "failed")
        records = Pipeline(pipeline).load_state()["stages"]
        self.assertEqual(records["first"]["attempts"][0]["exit_code"], 7)
        self.assertEqual(records["second"]["status"], "passed")
        self.assertEqual(records["continues"]["status"], "passed")
        self.assertEqual(records["blocked"]["attempts"], [])

    def host_pipeline(self) -> Path:
        """emit runs anywhere; link (via a template) and qualify are AArch64 stages."""
        def python_stage(sid, **extra):
            item = {**stage(sid), **extra}
            item["command"] = ["{python}", *item["command"][1:]]
            return item
        template = python_stage("template", host="aarch64")
        del template["id"]
        directory = self.make([
            python_stage("emit"),
            {"id": "link", "extends": "aarch64-stage", "after": ["emit"], "family": "link"},
            python_stage("qualify", host="aarch64"),
        ])
        definition = json.loads((directory / "pipeline.json").read_text())
        definition["templates"] = {"aarch64-stage": template}
        (directory / "pipeline.json").write_text(json.dumps(definition))
        return directory

    def test_python_routes_only_aarch64_stages_when_configured(self) -> None:
        pipeline = Pipeline(self.host_pipeline())
        with patch.dict("os.environ", {}, clear=False) as environment:
            environment.pop("ARMPORT_AARCH64_PYTHON", None)
            self.assertEqual({sid: pipeline.render("{python}", {}, sid, None) for sid in pipeline.by_id},
                             {"emit": PY, "link": PY, "qualify": PY})
            environment["ARMPORT_AARCH64_PYTHON"] = "/opt/stage-python"
            self.assertEqual({sid: pipeline.render("{python}", {}, sid, None) for sid in pipeline.by_id},
                             {"emit": PY, "link": "/opt/stage-python", "qualify": "/opt/stage-python"})

    def test_stage_host_rejects_unknown_architectures(self) -> None:
        item = stage("emit")
        item["host"] = "x86_64"
        with self.assertRaisesRegex(InputError, "emit host must be aarch64"):
            Pipeline(self.make([item]))

    def test_aarch64_stage_runs_through_the_configured_interpreter(self) -> None:
        wrapper = self.root / "stage-python"
        wrapper.write_text(f"#!/bin/sh\necho routed >> {self.root / 'routed.log'}\nexec {PY} \"$@\"\n")
        wrapper.chmod(0o755)
        with patch.dict("os.environ", {"ARMPORT_AARCH64_PYTHON": str(wrapper)}):
            self.assertEqual(supervise(self.host_pipeline(), progress=False), "complete")
        self.assertEqual((self.root / "routed.log").read_text().split(), ["routed", "routed"])

    def test_render_failure_records_a_failed_attempt_without_reserving_a_run(self) -> None:
        broken = stage("broken")
        broken["files"] = {"{dir}/config.json": {"value": {"$int": ""}}}
        pipeline = self.make([broken])
        self.assertEqual(supervise(pipeline, progress=False), "failed")
        row = snapshot(pipeline)["stages"][0]
        self.assertEqual((row["status"], row["attempts"]), ("failed", 1))
        self.assertIn("$int requires an integer", row["gate"]["detail"])
        self.assertEqual(list(self.runs.iterdir()), [])

    def test_plan_rejects_directory_references_to_skipped_stages(self) -> None:
        pipeline = self.make_graph([stage("unused"), stage("consumer", out="{dir:unused}/summary.json")],
                                   skip={"unused": "disabled"})
        with self.assertRaisesRegex(InputError, "references skipped stage unused"):
            Pipeline(pipeline)

    def test_adopt_requires_the_declared_gate_and_dependencies(self) -> None:
        pipeline = self.make([stage("emit"), stage("b2", after=["emit"])])
        good, bad = self.runs / "emit-old", self.runs / "emit-bad"
        for path, decision in ((good, "PASS"), (bad, "STOP")):
            path.mkdir(parents=True)
            (path / "summary.json").write_text(json.dumps({"decision": decision}))
        with self.assertRaisesRegex(InputError, "dependencies"):
            adopt(pipeline, "b2", good)
        with self.assertRaisesRegex(InputError, "decision=STOP"):
            adopt(pipeline, "emit", bad)
        self.assertTrue(adopt(pipeline, "emit", good)["adopted"])
        self.assertEqual(supervise(pipeline, progress=False), "complete")
        stages = snapshot(pipeline)["stages"]
        self.assertTrue(stages[0]["adopted"] and stages[0]["dir"] == str(good.resolve()))

    def test_undeclared_variables_and_forward_references_are_rejected(self) -> None:
        bad = stage("one")
        bad["command"].append("{MISSING}")
        with self.assertRaisesRegex(InputError, "undefined variable MISSING"):
            Pipeline(self.make([bad], name="vars"))
        with self.assertRaisesRegex(InputError, "cycle"):
            Pipeline(self.make([stage("one", after=["two"]), stage("two", after=["one"])], name="order"))
        ok = stage("one")
        ok["command"].append("{SURVEY}")
        self.assertEqual(Pipeline(self.make([ok], name="ok", variables={"SURVEY": "s"})).variables,
                         {"SURVEY": "s"})

    def test_reused_stage_preserves_exact_source_attempt_timings(self) -> None:
        pipeline = self.make([stage("emit")])
        self.assertEqual(supervise(pipeline, progress=False), "complete")
        original = snapshot(pipeline)["stages"][0]
        source = Path(original["dir"])
        # Make the elapsed interval distinguishable from the adoption time.
        state_path = pipeline / "state.json"
        state = json.loads(state_path.read_text())
        attempt = state["stages"]["emit"]["attempts"][0]
        attempt.update(started_at="2026-11-06T08:48:22Z", ended_at="2026-11-06T08:55:13Z")
        state_path.write_text(json.dumps(state))
        reused = self.runs / "reuse"
        reused.mkdir()
        (reused / "summary.json").write_text('{"decision":"PASS"}')
        adopt(pipeline, "emit", reused, source_run=source)
        displayed = snapshot(pipeline)["stages"][0]
        self.assertTrue(displayed["adopted"])
        self.assertEqual(displayed["started_at"], attempt["started_at"])
        self.assertEqual(displayed["ended_at"], attempt["ended_at"])
        self.assertEqual(displayed["timing_source_run"], source.name)
        self.assertEqual(displayed["dir"], str(reused))

    def test_legacy_resume_provenance_restores_times_but_unrelated_adoption_does_not(self) -> None:
        pipeline = self.make([stage("emit")])
        supervise(pipeline, progress=False)
        original = snapshot(pipeline)["stages"][0]
        for name, source, expected in (("known", original["dir"], True),
                                       ("unknown", str(self.runs / "unrelated"), False)):
            reused = self.runs / name
            reused.mkdir()
            (reused / "summary.json").write_text('{"decision":"PASS"}')
            (reused / "execution-resume.json").write_text(json.dumps({"source": source}))
            adopt(pipeline, "emit", reused)
            displayed = snapshot(pipeline)["stages"][0]
            self.assertEqual(displayed["started_at"], original["started_at"] if expected else None)
            self.assertEqual(displayed["ended_at"], original["ended_at"] if expected else None)
            self.assertEqual(displayed["timing_source_run"], Path(source).name if expected else None)

    def test_stop_interrupts_a_detached_stage_and_resume_uses_a_new_version(self) -> None:
        slow = stage("slow")
        slow["command"] = [PY, "-c", "import time; print('working', flush=True); time.sleep(60)"]
        pipeline = self.make([slow])
        start(pipeline)
        for _ in range(100):
            current = snapshot(pipeline)["stages"][0]
            if current["status"] == "running" and current["log_tail"]:
                break
            time.sleep(0.1)
        self.assertEqual(current["status"], "running")
        self.assertEqual(current["log_tail"], ["working"])
        with self.assertRaisesRegex(InputError, "supervisor is running"):
            supervise(pipeline, progress=False)
        with self.assertRaisesRegex(InputError, "running"):
            restart(pipeline, "slow")
        self.assertTrue(stop(pipeline))
        for _ in range(100):
            document = snapshot(pipeline)
            if not document["supervisor_running"]:
                break
            time.sleep(0.1)
        self.assertEqual(document["status"], "stopped")
        self.assertEqual(document["stages"][0]["status"], "interrupted")
        first = document["stages"][0]["dir"]
        definition = json.loads((pipeline / "pipeline.json").read_text())
        definition["stages"][0] = stage("slow")
        (pipeline / "pipeline.json").write_text(json.dumps(definition))
        self.assertEqual(supervise(pipeline, progress=False), "complete")
        self.assertNotEqual(snapshot(pipeline)["stages"][0]["dir"], first)

    def make_graph(self, stages, variables=None, **product) -> Path:
        graph = self.root / "graphs" / "shared.json"
        graph.parent.mkdir(parents=True, exist_ok=True)
        graph.write_text(json.dumps({"schema": "sr_pipeline_graph_v1", "id": "shared",
                                     "vars": {"WORKERS": "2"}, "stages": stages}))
        name = product.pop("name", "product")
        directory = self.root / "pipelines" / name
        directory.mkdir(parents=True)
        (directory / "pipeline.json").write_text(json.dumps({
            "schema": "sr_pipeline_v1", "id": name, "repo": str(self.root), "graph": str(graph),
            "runs_root": str(self.runs), "vars": variables or {}, "min_free_gib": 0,
            **product}))
        return directory

    def test_shared_graph_expands_libraries_and_argument_groups(self) -> None:
        libraries = [{"key": "main", "name": "libmain.so", "base": "0x10000000", "kind": "product"},
                     {"key": "audio", "name": "libaudio.so", "base": "0x14000000", "kind": "product",
                      "link": "yes"},
                     {"key": "support", "name": "support", "base": "0x16000000", "kind": "support"}]
        funnel = stage("funnel", family="funnel-{item.key}")
        funnel["each"], funnel["where"] = "LIBS", {"kind": "product"}
        funnel["command"] += ["{item.name}", "{WORKERS}"]
        funnel["command"] += [{"each": "RUNTIME_REFS", "where": {"library": "{item.name}"},
                               "args": ["--runtime-reference", "{each.archive}", "{each.matches}"]}]
        emit = stage("emit", after=["funnel"])
        emit["command"] += [{"each": "LIBS", "where": {"kind": "product"},
                             "args": ["--library", "{each.name}:{dir:funnel.{each.key}}/survey"]},
                            {"each": "LIBS", "when": "link", "args": ["--link", "{each.name}={each.base}"]}]
        emit["files"] = {"{dir}/config.json": {"workers": "{WORKERS}", "opts": "{OPTS}",
                         "libraries": {"$each": "LIBS", "$item": {"name": "{each.name}",
                                                                   "base": {"$int": "{each.base}"}}}}}
        pipeline = self.make_graph([funnel, emit], {"LIBS": libraries, "OPTS": ["a", "b"],
            "RUNTIME_REFS": [{"key": "main", "library": "libmain.so", "archive": "runtime.a",
                              "matches": "matches.jsonl"}]})
        loaded = Pipeline(pipeline)
        self.assertEqual([s["id"] for s in loaded.stages], ["funnel.main", "funnel.audio", "emit"])
        self.assertEqual(loaded.by_id["emit"]["after"], ["funnel.main", "funnel.audio"])
        self.assertEqual(loaded.by_id["funnel.main"]["argv"][-3:],
                         ["--runtime-reference", "runtime.a", "matches.jsonl"])
        self.assertNotIn("--runtime-reference", loaded.by_id["funnel.audio"]["argv"])
        self.assertIn("--link", loaded.by_id["emit"]["argv"])
        self.assertEqual(loaded.by_id["emit"]["argv"].count("--link"), 1)
        self.assertEqual(supervise(pipeline, progress=False), "complete")
        document = snapshot(pipeline)
        emit_dir = Path(document["stages"][2]["dir"])
        config = json.loads((emit_dir / "config.json").read_text())
        self.assertEqual(config["opts"], ["a", "b"])
        self.assertEqual(config["libraries"][2]["base"], 0x16000000)
        self.assertTrue(document["stages"][0]["run"].startswith("funnel-main-"))

    def test_skip_blocked_needs_and_manual_stages(self) -> None:
        stages = [stage("one"), stage("two", after=["one"]), stage("three", after=["two"]),
                  {"id": "confirm", "after": ["one"], "manual": "install the worker"},
                  stage("four", after=["confirm"])]
        stages[2]["command"].append("{HOST}")
        pipeline = self.make_graph(stages, {"HOST": ""}, skip={"two": "not in this product"})
        self.assertEqual(supervise(pipeline, progress=False), "blocked")
        statuses = {s["id"]: (s["status"], s["reason"]) for s in snapshot(pipeline)["stages"]}
        self.assertEqual(statuses["two"], ("skipped", "not in this product"))
        self.assertEqual(statuses["three"], ("blocked", "needs HOST"))
        self.assertEqual(statuses["confirm"][0], "manual")
        self.assertEqual(statuses["four"][0], "blocked")
        with self.assertRaisesRegex(InputError, "not a manual stage"):
            approve(pipeline, "four", "x")
        approve(pipeline, "confirm", "worker installed")
        self.assertEqual(supervise(pipeline, progress=False), "blocked")
        statuses = {s["id"]: s["status"] for s in snapshot(pipeline)["stages"]}
        self.assertEqual(statuses["four"], "passed")
        with self.assertRaisesRegex(InputError, r"nothing to run in product: three \(needs HOST\)"):
            start(pipeline)  # A fully blocked pipeline must say why instead of exiting silently.
        self.assertEqual([b["stage"] for b in snapshot(pipeline)["blockers"]], ["three"])
        # Runnable work is listed before blocked branches.
        self.assertEqual([s["id"] for s in snapshot(pipeline)["stages"]][-1], "three")

    def test_empty_variables_fall_back_to_the_env_file(self) -> None:
        one = stage("one")
        one["command"].append("{HOST}")
        (self.root / ".env").write_text("# local\nSR_TEST_BUILDER=10.0.0.9\n")
        pipeline = self.make_graph([one], {"HOST": ""}, env_file=".env",
                                   env_vars={"HOST": "SR_TEST_BUILDER"})
        loaded = Pipeline(pipeline)
        self.assertEqual(loaded.by_id["one"]["needs"], [])
        self.assertEqual(loaded.expand_vars(loaded.by_id["one"]["argv"][-1]), "10.0.0.9")
        (self.root / ".env").write_text("")
        self.assertEqual(Pipeline(pipeline).by_id["one"]["needs"], ["HOST"])

    def test_pipeline_environment_keeps_ipc_off_inherited_temporary_mount(self) -> None:
        import os
        from unittest.mock import patch
        with tempfile.TemporaryDirectory(dir="/tmp", prefix="sr-pipeline-ipc-") as ipc:
            one = stage("one")
            one["command"] = [PY, "-c", (
                "import json,pathlib,socket,tempfile,sys; "
                "d=tempfile.TemporaryDirectory(); "
                "s=socket.socket(socket.AF_UNIX); s.bind(d.name+'/socket'); "
                "pathlib.Path(sys.argv[1]).write_text(json.dumps({'decision':'PASS',"
                "'temporary_root':str(pathlib.Path(d.name).parent)})); "
                "s.close(); d.cleanup()"
            ), "{dir}/summary.json"]
            pipeline = self.make([one])
            definition = json.loads((pipeline / "pipeline.json").read_text())
            definition['environment'] = {'TMPDIR': ipc}
            (pipeline / "pipeline.json").write_text(json.dumps(definition))
            with patch.dict(os.environ, {'TMPDIR': '/inherited-unusable-campaign-path'}):
                self.assertEqual(supervise(pipeline, progress=False), "complete")
            run = Path(snapshot(pipeline)['stages'][0]['dir'])
            self.assertEqual(json.loads((run / 'summary.json').read_text())['temporary_root'], ipc)

    def test_pipeline_environment_rejects_invalid_names_and_values(self) -> None:
        pipeline = self.make([stage("one")])
        definition = json.loads((pipeline / "pipeline.json").read_text())
        for environment in ({'BAD=NAME': 'x'}, {'TMPDIR': 1}, {'TMPDIR': 'bad\0path'}, []):
            with self.subTest(environment=environment):
                definition['environment'] = environment
                (pipeline / 'pipeline.json').write_text(json.dumps(definition))
                with self.assertRaisesRegex(InputError, 'environment must map'):
                    Pipeline(pipeline)

    def test_pipeline_temporary_directory_preflight_records_socket_failure(self) -> None:
        from unittest.mock import patch

        pipeline = self.make_graph([stage("one")], environment={"TMPDIR": str(self.root)})
        with patch("armport.sr_pipeline.socket.socket") as socket_class:
            socket_class.return_value.__enter__.return_value.bind.side_effect = OSError("bind rejected")
            self.assertEqual(supervise(pipeline, progress=False), "failed")
        self.assertIn("TMPDIR cannot host Unix sockets", snapshot(pipeline)["stages"][0]["gate"]["detail"])

    def test_pipeline_temporary_directory_preflight_chmods_the_socket(self) -> None:
        # The host-shared /workspace mount binds sockets but rejects chmod,
        # which the forkserver of every stage process pool needs.
        import os

        chmod = os.chmod

        def rejecting(path, mode, *args, **kwargs):
            if Path(path).name == "socket":
                raise OSError(22, "Invalid argument")
            return chmod(path, mode, *args, **kwargs)

        pipeline = self.make_graph([stage("one")], environment={"TMPDIR": str(self.root)})
        with patch("armport.sr_pipeline.os.chmod", side_effect=rejecting):
            self.assertEqual(supervise(pipeline, progress=False), "failed")
        self.assertIn("TMPDIR cannot host Unix sockets", snapshot(pipeline)["stages"][0]["gate"]["detail"])

    def default_floor(self, pipeline: Path) -> int:
        definition = json.loads((pipeline / "pipeline.json").read_text())
        del definition["min_free_gib"]
        (pipeline / "pipeline.json").write_text(json.dumps(definition))
        self.assertEqual(_RUNS_MIN_FREE_GIB, 2)
        return Pipeline(pipeline).min_free_bytes

    def test_low_free_space_holds_ready_stages_before_reserving_a_run(self) -> None:
        pipeline = self.make([stage("emit"), stage("b2", after=["emit"])])
        floor = self.default_floor(pipeline)
        low = SimpleNamespace(free=floor - 1)
        with patch("armport.sr_pipeline.shutil.disk_usage", return_value=low):
            self.assertEqual(supervise(pipeline, progress=False), "held")
        document = snapshot(pipeline)
        self.assertEqual(document["stages"][0]["status"], "held")
        self.assertIn("SR_PIPELINE_DISK_LOW", document["stop_reason"])
        self.assertFalse(self.runs.exists() and any(self.runs.iterdir()))
        with patch("armport.sr_pipeline.shutil.disk_usage", return_value=SimpleNamespace(free=floor)):
            self.assertEqual(supervise(pipeline, progress=False), "complete")  # Space freed.

    def test_free_space_exactly_at_the_floor_launches_stages(self) -> None:
        pipeline = self.make([stage("emit")])
        at_floor = SimpleNamespace(free=self.default_floor(pipeline))
        with patch("armport.sr_pipeline.shutil.disk_usage", return_value=at_floor):
            self.assertEqual(supervise(pipeline, progress=False), "complete")
        self.assertEqual(snapshot(pipeline)["stages"][0]["status"], "passed")

    def test_free_space_floor_rejects_invalid_values(self) -> None:
        pipeline = self.make([stage("emit")])
        definition = json.loads((pipeline / "pipeline.json").read_text())
        for value in (-1, 1.5, "2", True):
            with self.subTest(value=value):
                definition["min_free_gib"] = value
                (pipeline / "pipeline.json").write_text(json.dumps(definition))
                with self.assertRaisesRegex(InputError, "min_free_gib"):
                    Pipeline(pipeline)

    def test_hold_waits_for_another_pipeline_and_stops_if_it_failed(self) -> None:
        first = self.make([stage("x", decision="STOP")], name="first")
        device = stage("device", family="dev")
        device["resources"] = ["device:{ENDPOINT}"]
        second = self.make_graph([stage("host"), device], {"ENDPOINT": "w1"}, name="second",
                                 hold={"device": {"pipeline": "first"}})
        self.assertEqual(supervise(second, progress=False), "held")  # first never ran: idle.
        document = snapshot(second)
        self.assertEqual([s["status"] for s in document["stages"]], ["passed", "held"])
        supervise(first, progress=False)
        self.assertEqual(supervise(second, progress=False), "held")
        self.assertIn("first stopped: its stage x failed", snapshot(second)["stop_reason"])
        definition = json.loads((first / "pipeline.json").read_text())
        definition["stages"][0] = stage("x")
        (first / "pipeline.json").write_text(json.dumps(definition))
        restart(first, "x")
        supervise(first, progress=False)
        self.assertEqual(supervise(second, progress=False), "complete")

    def test_shared_resource_makes_stages_wait(self) -> None:
        from armport.sr_pipeline import _acquire, _release
        device = stage("device", family="dev")
        device["resources"] = ["device:{ENDPOINT}"]
        pipeline = self.make_graph([device], {"ENDPOINT": "w1"})
        loaded = Pipeline(pipeline)
        handles = _acquire(loaded, ["device:w1"], "other")
        self.assertIsInstance(handles, list)
        self.assertIn("in use by product/other", _acquire(loaded, ["device:w1"], "again"))
        start(pipeline)
        for _ in range(100):
            document = snapshot(pipeline)
            if document["stages"][0]["status"] == "waiting":
                break
            time.sleep(0.1)
        self.assertEqual(document["stages"][0]["status"], "waiting")
        _release(handles)
        for _ in range(400):
            if not snapshot(pipeline)["supervisor_running"]:
                break
            time.sleep(0.1)
        self.assertEqual(snapshot(pipeline)["status"], "complete")

    def test_queued_start_takes_over_with_the_updated_definition(self) -> None:
        slow = stage("slow")
        slow["command"][2] = "import time; time.sleep(1.5); " + WRITE
        pipeline = self.make([slow])
        start(pipeline)
        definition = json.loads((pipeline / "pipeline.json").read_text())
        definition["stages"].append(stage("later", after=["slow"]))
        definition["state_aliases"] = {}
        (pipeline / "pipeline.json").write_text(json.dumps(definition))
        with self.assertRaisesRegex(InputError, "running"):
            start(pipeline)
        start(pipeline, queue=True)
        self.assertTrue(snapshot(pipeline)["queued"])
        for _ in range(200):
            document = snapshot(pipeline)
            if document["status"] == "complete" and not document["supervisor_running"]:
                break
            time.sleep(0.1)
        self.assertEqual([s["status"] for s in document["stages"]], ["passed", "passed"])

    def test_state_aliases_carry_renamed_stages(self) -> None:
        pipeline = self.make([stage("b2")])
        supervise(pipeline, progress=False)
        renamed = stage("b2", family="sr-b2")
        renamed["each"], renamed["id"] = "LIBS", "b2"
        definition = json.loads((pipeline / "pipeline.json").read_text())
        definition.update(stages=[renamed], vars={"LIBS": [{"key": "ue3"}]},
                          state_aliases={"b2.ue3": "b2"})
        (pipeline / "pipeline.json").write_text(json.dumps(definition))
        self.assertEqual(snapshot(pipeline)["stages"][0]["status"], "passed")
        self.assertEqual(supervise(pipeline, progress=False), "complete")
        self.assertEqual(snapshot(pipeline)["stages"][0]["attempts"], 1)

    def test_declared_adoptions_and_approvals_are_gate_checked(self) -> None:
        good, bad = self.runs / "good", self.runs / "bad"
        for path, decision in ((good, "PASS"), (bad, "STOP")):
            path.mkdir(parents=True)
            (path / "summary.json").write_text(json.dumps({"decision": decision}))
        stages = [stage("survey"), {"id": "confirm", "after": ["survey"], "manual": "check"},
                  stage("next", after=["confirm"])]
        pipeline = self.make_graph(stages, adopted={"survey": str(good)}, approved={"confirm": "ok"})
        self.assertEqual(supervise(pipeline, progress=False), "complete")
        self.assertEqual(snapshot(pipeline)["stages"][0]["dir"], str(good))
        other = self.make_graph(stages, name="other", adopted={"survey": str(bad)})
        self.assertEqual(supervise(other, progress=False), "failed")

    def test_dashboard_lists_and_restarts_pipelines(self) -> None:
        import threading
        import urllib.error
        import urllib.request
        from armport.project_service import create_project_server

        pipeline = self.make([stage("emit"), stage("b2", after=["emit"], decision="STOP")])
        supervise(pipeline, progress=False)
        server = create_project_server(self.root, port=0)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        host, port = server.server_address[:2]
        base = f"http://{host}:{port}"

        def call(path, body=None, origin=None):
            request = urllib.request.Request(base + path, data=None if body is None else json.dumps(body).encode(),
                                             headers={"Content-Type": "application/json",
                                                      **({"Origin": origin} if origin else {})})
            try:
                with urllib.request.urlopen(request) as response:
                    return response.status, json.load(response)
            except urllib.error.HTTPError as error:
                with error:
                    return error.code, json.load(error)
        try:
            status, listing = call("/api/v1/sr-pipelines")
            self.assertEqual(status, 200)
            item = listing["pipelines"][0]
            self.assertEqual((item["id"], item["status"], item["passed"]), ("demo", "failed", 1))
            self.assertEqual(item["stages"][0]["dir"].split("/")[0], "runs")  # Workspace-relative.
            self.assertEqual(call("/api/v1/sr-pipelines/missing")[0], 404)
            self.assertEqual(call("/api/v1/sr-pipelines/demo/restart", {"stage": "b2"},
                                  origin="http://evil.example")[0], 409)
            status, document = call("/api/v1/sr-pipelines/demo/restart", {"stage": "b2", "start": False},
                                    origin=base)
            self.assertEqual((status, document["stages"][1]["status"]), (202, "pending"))
            self.assertEqual(call("/api/v1/sr-pipelines/demo/stop", {})[0], 400)
            self.assertEqual(call("/api/v1/sr-pipelines/demo/bogus", {})[0], 404)
            with Pipeline(pipeline).lock():  # A running supervisor blocks restarts.
                self.assertEqual(call("/api/v1/sr-pipelines/demo/restart", {"stage": "b2"})[0], 409)
        finally:
            server.shutdown()
            server.server_close()


if __name__ == "__main__":
    unittest.main()

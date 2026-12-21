from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from armport import sr_runs_view
from armport.sr_pipeline import supervise

from tests.sr_filesystem import isolate_locks
from tests.test_sr_pipeline import stage


class SrRunsViewTests(unittest.TestCase):
    def setUp(self) -> None:
        isolate_locks(self)
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.runs = self.root / "runs"
        self.pipelines = self.root / "pipelines"
        directory = self.pipelines / "demo"
        directory.mkdir(parents=True)
        (directory / "pipeline.json").write_text(json.dumps({
            "schema": "sr_pipeline_v1", "id": "demo", "repo": str(self.root),
            "runs_root": str(self.runs), "min_free_gib": 0,
            "stages": [stage("funnel.lib", family="funnel"), stage("a9", after=["funnel.lib"])],
        }))
        self.assertEqual(supervise(directory, progress=False), "complete")
        self.stages = {item["id"]: item for item in sr_runs_view.pipeline_runs(self.pipelines)["pipelines"][0]["stages"]}

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def test_stage_attempts_and_unattached_runs_come_from_the_runs_root(self) -> None:
        (self.runs / "manual-run").mkdir()
        view = sr_runs_view.pipeline_runs(self.pipelines)["pipelines"][0]
        funnel = next(item for item in view["stages"] if item["id"] == "funnel.lib")
        self.assertEqual(funnel["ref"], f"runs/{funnel['run']}")
        self.assertEqual([(item["decision"], item["exists"]) for item in funnel["attempts"]], [("PASS", True)])
        self.assertEqual([item["run"] for item in view["other_runs"]], ["manual-run"])

    def test_run_detail_shows_results_and_logs_of_one_run(self) -> None:
        detail = sr_runs_view.run_detail(self.pipelines, self.stages["a9"]["ref"], stage="a9")
        self.assertEqual([item["stage"] for item in detail["used_by"]], ["a9"])
        self.assertEqual(detail["documents"], [{"path": "summary.json", "document": {"decision": "PASS"}}])
        self.assertIn("stage PASS", detail["logs"][0]["lines"])

    def test_refs_and_result_paths_stay_inside_pipeline_runs(self) -> None:
        (self.root / "secret.json").write_text("{}")
        for ref in ("pipelines/demo", "../secret", str(self.runs), "runs"):
            with self.assertRaises(sr_runs_view.RunNotFound):
                sr_runs_view.run_detail(self.pipelines, ref)
        ref = self.stages["a9"]["ref"]
        for path in ("../../secret.json", "../../pipelines/demo/pipeline.json"):
            with self.assertRaises(sr_runs_view.RunNotFound):
                sr_runs_view.run_result(self.pipelines, ref, path)
        self.assertEqual(sr_runs_view.run_result(self.pipelines, ref, "summary.json")["document"], {"decision": "PASS"})

    def test_opcode_coverage_joins_the_census_with_the_device_ledger(self) -> None:
        census = self.runs / self.stages["funnel.lib"]["run"] / "survey" / "census"
        census.mkdir(parents=True)
        census.joinpath("forms.jsonl").write_text("".join(json.dumps(item) + "\n" for item in (
            {"form_key": {"base_mnemonic": "add"}, "instance_count": 2, "pc_count": 10},
            {"form_key": {"base_mnemonic": "svc"}, "instance_count": 1, "pc_count": 4},
        )))
        ledger = self.runs / self.stages["a9"]["run"] / "a9"
        ledger.mkdir()
        ledger.joinpath("form-ledger.json").write_text(json.dumps({"forms": [
            {"form_key": {"base_mnemonic": "add"}, "instances": [{"status": "qualified", "accepted_pc_count": 9}]},
            {"form_key": {"base_mnemonic": "svc"}, "instances": [
                {"status": "waived", "reason": "hle_native", "accepted_pc_count": 3}]},
        ]}))
        report = sr_runs_view.opcode_coverage(self.pipelines, "demo")
        rows = {item["opcode"]: item for item in report["items"]}
        self.assertEqual((rows["add"]["qualified_pcs"], rows["add"]["held_out_pcs"]), (9, 1))
        self.assertEqual((rows["svc"]["waived_pcs"], rows["svc"]["waived_reasons"]), (3, {"hle_native": 3}))
        self.assertEqual((report["total_pcs"], report["qualified_pcs"]), (14, 9))


if __name__ == "__main__":
    unittest.main()

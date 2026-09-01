from __future__ import annotations

import json
import os
import sys
import tempfile
import time
import unittest
import urllib.request
from pathlib import Path
from urllib.parse import quote
from unittest.mock import patch

from armport.io import write_json, write_jsonl
from armport.project_jobs import ProjectJobController, _child_environment
from armport.project_service import ProjectWorkspace, create_project_server


class MilestoneOTests(unittest.TestCase):
    def test_worker_python_paths_are_absolute_for_workspace_cwd(self) -> None:
        environment = _child_environment()
        self.assertTrue(
            all(Path(item).is_absolute() for item in environment["PYTHONPATH"].split(os.pathsep))
        )

    def test_workspace_exposes_problem_blocks_and_annotated_instructions(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            run = root / "runs" / "failed"
            run.mkdir(parents=True)
            function_id = "sample.so:problem"
            write_jsonl(
                run / "analyzed_functions.jsonl",
                [
                    {
                        "function_id": function_id,
                        "symbol": "problem",
                        "source_isa": "thumb",
                        "classification": {"lane": "direct", "reasons": []},
                        "instructions": [
                            {"offset": 0, "size": 2, "mnemonic": "ldr", "operands_text": "r0, [r1]"},
                            {"offset": 2, "size": 2, "mnemonic": "bx", "operands_text": "lr"},
                        ],
                        "calls": [],
                    }
                ],
            )
            write_json(
                run / "manifests" / "problem.json",
                {
                    "function_id": function_id,
                    "status": "translation_failed",
                    "reasons": ["rules: pointer base is unproven"],
                    "engine_attempts": [
                        {
                            "attempt_id": "attempt-1",
                            "engine": "rules",
                            "region_id": "region-1",
                            "status": "declined",
                            "reason_codes": ["RULE_MEMORY_BASE_UNPROVEN"],
                            "diagnostics": ["RULE_MEMORY_BASE_UNPROVEN: pointer base is unproven"],
                        }
                    ],
                },
            )
            write_jsonl(
                run / "translation-coverage.jsonl",
                [
                    {"function_id": function_id, "source_offset": 0, "status": "uncovered", "engine": None},
                    {"function_id": function_id, "source_offset": 2, "status": "uncovered", "engine": None},
                ],
            )
            write_json(run / "summary.json", {"status": "incomplete", "counts": {"extracted": 1}})

            workspace = ProjectWorkspace(root)
            run_id = workspace.workspace_snapshot()["runs"][0]["run_id"]
            problems = workspace.problems(run_id)
            detail = workspace.function_detail(run_id, function_id)

        self.assertEqual(problems["total"], 1)
        self.assertEqual(problems["items"][0]["reason_codes"], ["RULE_MEMORY_BASE_UNPROVEN"])
        self.assertTrue(all(item["problem"] for item in detail["packet"]["instructions"]))
        self.assertEqual(detail["packet"]["instructions"][0]["coverage"]["status"], "uncovered")

    def test_workspace_aggregates_opcode_coverage(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            run = root / "runs" / "covered"
            run.mkdir(parents=True)
            function_id = "sample.so:covered"
            write_jsonl(
                run / "analyzed_functions.jsonl",
                [
                    {
                        "function_id": function_id,
                        "symbol": "covered",
                        "instructions": [
                            {"offset": 0, "size": 2, "mnemonic": "add"},
                            {"offset": 2, "size": 2, "mnemonic": "add"},
                            {"offset": 4, "size": 2, "mnemonic": "bx"},
                        ],
                    }
                ],
            )
            write_jsonl(
                run / "translation-coverage.jsonl",
                [
                    {"function_id": function_id, "source_offset": 0, "status": "verified"},
                    {"function_id": function_id, "source_offset": 2, "status": "uncovered"},
                    {"function_id": function_id, "source_offset": 4, "status": "verified"},
                ],
            )
            write_json(run / "summary.json", {"status": "complete"})
            workspace = ProjectWorkspace(root)
            run_id = workspace.workspace_snapshot()["runs"][0]["run_id"]
            result = workspace.opcode_coverage(run_id)

        rows = {item["opcode"]: item for item in result["items"]}
        self.assertEqual(rows["add"]["instructions"], 2)
        self.assertEqual(rows["add"]["covered"], 1)
        self.assertEqual(rows["bx"]["coverage_percent"], 100)

    def test_workspace_caches_run_discovery_and_refreshes_event_offsets(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            run = root / "runs" / "one"
            run.mkdir(parents=True)
            events = run / "translation-events.jsonl"
            write_json(run / "summary.json", {"status": "incomplete"})
            write_jsonl(
                events,
                [
                    {"event_id": 1, "type": "started"},
                    {"event_id": 2, "type": "progress"},
                ],
            )
            workspace = ProjectWorkspace(root)

            with patch("armport.project_service.os.walk", wraps=os.walk) as walk:
                first = workspace.workspace_snapshot()
                second = workspace.workspace_snapshot()
            run_id = first["runs"][0]["run_id"]
            initial = workspace.events(run_id, after=1)
            with events.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps({"event_id": 3, "type": "completed"}) + "\n")
            appended = workspace.events(run_id, after=2)

        self.assertEqual(walk.call_count, 1)
        self.assertEqual(first["runs"], second["runs"])
        self.assertEqual([item["event_id"] for item in initial["events"]], [2])
        self.assertEqual([item["event_id"] for item in appended["events"]], [3])

    def test_job_progress_is_artifact_backed_and_resume_rechecks_hash(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "input.so"
            config = root / "config.json"
            source.write_bytes(b"source")
            config.write_text("{}", encoding="utf-8")

            def command(_source: Path, _config: Path | None, _output: Path) -> list[str]:
                script = "import json,sys; print(json.dumps({'stage':'scan','cached':False}), file=sys.stderr)"
                return [sys.executable, "-c", script]

            jobs = ProjectJobController(root, command_factory=command)
            started = jobs.start(input_path="input.so", config_path="config.json", output_path="runs/one")
            terminal = _wait_for_job(jobs, started["job_id"])
            eligibility = jobs.resume_eligibility(root / "runs" / "one")
            source.write_bytes(b"changed")
            changed = jobs.resume_eligibility(root / "runs" / "one")
            jobs.shutdown()

        self.assertEqual(terminal["status"], "succeeded")
        self.assertIn("scan", terminal["completed_stages"])
        self.assertTrue(eligibility["eligible"])
        self.assertEqual(changed["reason_code"], "RESUME_INPUT_CHANGED")

    def test_http_service_is_localhost_only_and_serves_reconstructed_runs(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            run = root / "run"
            run.mkdir()
            write_json(run / "summary.json", {"status": "incomplete"})
            server = create_project_server(root, port=0)
            import threading

            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                host, port = server.server_address[:2]
                with urllib.request.urlopen(f"http://{host}:{port}/api/v1/workspace") as response:
                    value = json.load(response)
                    self.assertEqual(response.headers["Cache-Control"], "no-store")
                    self.assertIn(
                        "script-src 'self' 'unsafe-eval'",
                        response.headers["Content-Security-Policy"],
                    )
                self.assertEqual(value["workspace"]["run_count"], 1)
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=2)
            with self.assertRaisesRegex(ValueError, "requires --allow-remote"):
                create_project_server(root, host="0.0.0.0", port=0)
            remote = create_project_server(
                root, host="0.0.0.0", port=0, allow_remote=True
            )
            remote.server_close()

    def test_uploads_use_managed_directories_and_allocate_run_output(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)

            def command(_source: Path, _config: Path | None, _output: Path) -> list[str]:
                return [sys.executable, "-c", "pass"]

            server = create_project_server(root, port=0, job_command_factory=command)
            import threading

            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                host, port = server.server_address[:2]
                origin = f"http://{host}:{port}"
                uploaded_input = _upload(origin, "input", "demo.so", b"elf-fixture")
                uploaded_config = _upload(origin, "config", "release.json", b'{"schema_version":1}')
                request = urllib.request.Request(
                    f"{origin}/api/v1/jobs",
                    data=json.dumps(
                        {
                            "input": uploaded_input["path"],
                            "config": "configs/local-rules.json",
                        }
                    ).encode(),
                    headers={"Content-Type": "application/json", "Origin": origin},
                    method="POST",
                )
                with urllib.request.urlopen(request) as response:
                    job = json.load(response)
                terminal = _wait_for_job(server.jobs, job["job_id"])
                run_record = server.workspace.workspace_snapshot()["runs"][0]
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=2)

        self.assertEqual(terminal["status"], "succeeded")
        self.assertTrue(uploaded_input["path"].startswith("inputs/"))
        self.assertTrue(uploaded_config["path"].startswith("configs/"))
        self.assertTrue(str(terminal["launch"]["output"]).startswith("runs/"))
        self.assertEqual(
            run_record["target_profile"]["name"],
            "local-android-arm64-api-21",
        )


def _wait_for_job(controller: ProjectJobController, job_id: str) -> dict[str, object]:
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        value = controller.job(job_id)
        if value.get("status") not in {"queued", "running", "cancel_requested"}:
            return value
        time.sleep(0.02)
    raise AssertionError("job did not finish")


def _upload(origin: str, kind: str, filename: str, body: bytes) -> dict[str, object]:
    request = urllib.request.Request(
        f"{origin}/api/v1/uploads/{kind}?filename={quote(filename)}",
        data=body,
        headers={"Content-Type": "application/octet-stream", "Origin": origin},
        method="POST",
    )
    with urllib.request.urlopen(request) as response:
        return json.load(response)


if __name__ == "__main__":
    unittest.main()

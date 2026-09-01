from __future__ import annotations

import io
import unittest
from contextlib import redirect_stderr, redirect_stdout
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from armport.io import read_json, write_json
from armport.mproj_integration_contracts import (
    ArtifactCatalog,
    ArtifactReference,
    CacheSnapshot,
    CountMetric,
    GateResult,
    IntegrationState,
    MprojIntegrationContractError,
    ProgressSnapshot,
    ResourceSnapshot,
    StageReceipt,
)
from armport.mproj_integration_reporting import (
    ModelStatusReporter,
    load_integration_state,
    render_model_status,
)
from armport.mproj_integration_artifacts import (
    artifact_reference,
    publish_stage_boundary,
)
from tools.mproj_unit_integrate import EXIT_INVALID_STATE, main


def _state(
    *,
    stage: str = "campaign.forward",
    status: str = "running",
    completed: int = 4,
    work_completed: int = 30,
) -> IntegrationState:
    return IntegrationState(
        stage=stage,
        status=status,
        progress=ProgressSnapshot(
            items_completed=completed,
            items_total=10,
            work_completed=work_completed,
            work_total=100,
        ),
        resources=ResourceSnapshot(
            active_workers=3 if status == "running" else 0,
            effective_cores=4,
            cpu_cores=2.5 if status == "running" else 0.0,
            rss_bytes=3 * 1024**3,
            memory_limit_bytes=8 * 1024**3,
        ),
        cache=CacheSnapshot(hits=7, misses=3, rejected_entries=1),
        retries=1,
        last_event_sequence=12,
        eta_seconds=125 if status == "running" else None,
        reasons=(("CFG_EDGE", 2), ("FAULT_ADDRESS", 3)),
    )


class MprojIntegrationContractTests(unittest.TestCase):
    def test_stage_publication_replaces_only_receipt_incomplete_boundary(self) -> None:
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            artifact_path = root / "attempts" / "freeze" / "units.jsonl"
            artifact_path.parent.mkdir(parents=True)
            artifact_path.write_text("{}\n")
            incomplete = root / "stages" / "freeze"
            incomplete.mkdir(parents=True)
            (incomplete / "partial.log").write_text("interrupted")
            artifact = artifact_reference(
                run_root=root,
                role="cohort.units",
                path=artifact_path,
            )
            catalog, receipt, pointer = publish_stage_boundary(
                run_root=root,
                stage="freeze",
                adapter_id="mproj-freeze-v1",
                previous_catalog=None,
                produced=(artifact,),
                gate=GateResult(
                    status="passed",
                    decision="CONTINUE",
                    metrics=(),
                    result_artifact_roles=("cohort.units",),
                ),
            )
            self.assertEqual(catalog.stage, "freeze")
            self.assertEqual(receipt.gate.status, "passed")
            self.assertTrue((root / pointer.receipt_path).is_file())
            self.assertTrue((root / "stages" / ".freeze.incomplete-1").is_dir())

    def test_catalog_and_receipt_round_trip(self) -> None:
        artifact = ArtifactReference(
            role="cohort.units",
            relative_path="freeze/units.jsonl.gz",
            schema_version=1,
            record_count=1_806,
            byte_count=123_456,
            artifact_id="a" * 64,
        )
        catalog = ArtifactCatalog(stage="freeze", artifacts=(artifact,))
        parsed = ArtifactCatalog.from_record(catalog.to_record())
        self.assertEqual(parsed, catalog)
        self.assertIs(parsed.artifact("cohort.units"), parsed.artifacts[0])

        gate = GateResult(
            status="passed",
            decision="CONTINUE",
            metrics=(CountMetric("raw_pcs", 7_199, 7_199),),
            result_artifact_roles=("cohort.units",),
        )
        receipt = StageReceipt(
            stage="freeze",
            adapter_id="mproj-freeze-v1",
            input_catalog_id="b" * 64,
            output_catalog_id=catalog.to_record()["catalog_id"],
            gate=gate,
        )
        self.assertEqual(StageReceipt.from_record(receipt.to_record()), receipt)

    def test_catalog_rejects_unsafe_path_and_tampered_identity(self) -> None:
        with self.assertRaises(MprojIntegrationContractError):
            ArtifactReference(
                role="cohort.units",
                relative_path="../units.jsonl",
                schema_version=1,
                record_count=1,
                byte_count=1,
                artifact_id="a" * 64,
            )
        catalog = ArtifactCatalog(
            stage="freeze",
            artifacts=(
                ArtifactReference(
                    role="cohort.units",
                    relative_path="freeze/units.jsonl",
                    schema_version=1,
                    record_count=1,
                    byte_count=1,
                    artifact_id="a" * 64,
                ),
            ),
        )
        record = catalog.to_record()
        record["stage"] = "other"
        with self.assertRaises(MprojIntegrationContractError):
            ArtifactCatalog.from_record(record)

    def test_gate_cannot_continue_after_failure(self) -> None:
        with self.assertRaises(MprojIntegrationContractError):
            GateResult(status="failed", decision="CONTINUE", metrics=())


class MprojIntegrationReportingTests(unittest.TestCase):
    def test_state_round_trip_and_compact_render(self) -> None:
        state = _state()
        with TemporaryDirectory() as temporary:
            path = Path(temporary) / "integration-state.json"
            write_json(path, state.to_record())
            with patch(
                "armport.mproj_integration_reporting.read_json",
                wraps=read_json,
            ) as bounded_read:
                parsed = load_integration_state(path)
            bounded_read.assert_called_once_with(path)
        self.assertEqual(parsed, state)
        rendered = render_model_status(parsed, reason_limit=1)
        self.assertIn("stage_number=outside-run", rendered)
        self.assertIn(
            "stage_number=1/8", render_model_status(_state(stage="freeze"))
        )
        self.assertIn("items=4/10 progress=40.0% work=30.0%", rendered)
        self.assertIn("cores=3/4 cpu=2.5", rendered)
        self.assertIn("rss=3.0GiB/8.0GiB eta=2m05s", rendered)
        self.assertIn("uptime=?", rendered)
        self.assertIn("reasons=FAULT_ADDRESS:3", rendered)
        self.assertNotIn("CFG_EDGE", rendered)
        self.assertNotIn("id=", rendered)
        self.assertNotIn("sha", rendered.lower())

    def test_reporter_atomically_publishes_and_rate_limits(self) -> None:
        now = [0.0]
        output: list[str] = []
        with TemporaryDirectory() as temporary:
            path = Path(temporary) / "integration-state.json"
            reporter = ModelStatusReporter(
                path,
                interval_seconds=60,
                clock=lambda: now[0],
                output=output.append,
            )
            self.assertTrue(reporter.publish(_state()))
            now[0] = 10.0
            self.assertFalse(reporter.publish(_state(completed=5)))
            now[0] = 61.0
            self.assertTrue(reporter.publish(_state(completed=6)))
            now[0] = 62.0
            self.assertTrue(
                reporter.publish(
                    _state(status="passed", completed=10, work_completed=100)
                )
            )
            self.assertEqual(
                IntegrationState.from_record(read_json(path)).status,
                "passed",
            )
            self.assertEqual(IntegrationState.from_record(read_json(path)).uptime_seconds, 62)
        self.assertEqual(len(output), 3)
        self.assertIn("uptime=1m01s", output[1])
        self.assertTrue(output[-1].endswith("decision=CONTINUE"))

    def test_uptime_is_shared_across_stage_reporters_and_legacy_state_roundtrips(self):
        state = _state()
        legacy = state.to_record()
        self.assertNotIn("uptime_seconds", legacy)
        self.assertEqual(IntegrationState.from_record(legacy).to_record(), legacy)
        output = []
        with TemporaryDirectory() as temporary:
            path = Path(temporary) / "integration-state.json"
            for now, stage in ((75, "freeze"), (3665, "semantic-preflight")):
                reporter = ModelStatusReporter(
                    path, started_at=10, clock=lambda: now, output=output.append,
                )
                reporter.publish(replace(state, stage=stage, eta_seconds=None))
                self.assertEqual(load_integration_state(path).uptime_seconds, now - 10)
        self.assertIn("eta=? uptime=1m05s", output[0])
        self.assertIn("eta=? uptime=1h00m", output[1])

    def test_phase_transitions_emit_immediately_and_preserve_resume_stage(self):
        state = replace(_state(stage="canary-campaign"), phase="campaign.forward")
        output = []
        with TemporaryDirectory() as temporary:
            path = Path(temporary) / "integration-state.json"
            reporter = ModelStatusReporter(
                path, interval_seconds=60, clock=lambda: 0, output=output.append,
            )
            self.assertTrue(reporter.publish(state))
            self.assertFalse(reporter.publish(replace(state, phase="campaign.forward")))
            self.assertTrue(reporter.publish(replace(state, phase="campaign.reverse")))
            restored = load_integration_state(path)
            self.assertEqual(restored.stage, "canary-campaign")
            self.assertEqual(restored.phase, "campaign.reverse")
            self.assertEqual(IntegrationState.from_record(state.to_record()), state)
        self.assertIn("phase=campaign.reverse", output[-1])
        legacy = _state().to_record()
        self.assertNotIn("phase", legacy)
        self.assertEqual(IntegrationState.from_record(legacy).to_record(), legacy)
        for invalid in ("", "phase with spaces", "phase=forged", "x" * 161):
            with self.subTest(phase=invalid), self.assertRaises(MprojIntegrationContractError):
                replace(state, phase=invalid)

    def test_unmeasured_progress_is_unknown_but_measured_zero_remains_zero(self):
        unmeasured = replace(_state(), progress=ProgressSnapshot(0, 0, 0, 0))
        self.assertIn("items=0/? progress=? work=?", render_model_status(unmeasured))
        self.assertIn("items=0/10 progress=0.0%", render_model_status(_state(completed=0)))
        self.assertIn("progress=100.0%", render_model_status(replace(unmeasured, status="passed")))

    def test_default_reporter_flushes_redirected_status_output(self) -> None:
        class Stream(io.StringIO):
            flushes = 0

            def flush(self) -> None:
                self.flushes += 1
                super().flush()

        stream = Stream()
        with TemporaryDirectory() as temporary, redirect_stdout(stream):
            reporter = ModelStatusReporter(
                Path(temporary) / "integration-state.json"
            )
            reporter.publish(_state(), force=True)
        self.assertGreater(stream.flushes, 0)
        self.assertIn("stage_number=outside-run", stream.getvalue())

    def test_status_cli_is_compact_and_fails_closed(self) -> None:
        with TemporaryDirectory() as temporary:
            root = Path(temporary)
            state_path = root / "integration-state.json"
            write_json(state_path, _state().to_record())
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                returncode = main(["status", "--state", str(state_path)])
            self.assertEqual(returncode, 0)
            self.assertEqual(len(stdout.getvalue().splitlines()), 1)

            invalid = root / "invalid.json"
            write_json(invalid, {"status": "passed"})
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                returncode = main(["status", "--state", str(invalid)])
            self.assertEqual(returncode, EXIT_INVALID_STATE)
            self.assertEqual(
                stderr.getvalue().strip(),
                "stage=status status=failed reason=INVALID_STATE decision=STOP",
            )


if __name__ == "__main__":
    unittest.main()

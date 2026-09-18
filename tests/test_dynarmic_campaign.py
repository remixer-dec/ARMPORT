from __future__ import annotations

import unittest
import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch

from armport.dynarmic_campaign import (
    DYNARMIC_CAMPAIGN_VERSION,
    DynarmicCampaignProgress,
    DynarmicCampaignPlan,
    accept_dynarmic_campaign,
    create_dynarmic_campaign_adapter,
    run_dynarmic_campaign,
)
from armport.dynarmic_verification_adapter import (
    DYNARMIC_BACKEND,
    DYNARMIC_PROFILE,
    DynarmicCaseSpecification,
    DynarmicInitialState,
    DynarmicQualificationSpecification,
)
from armport.verification_boundary import VerificationBoundaryError
from armport.io import read_json
from armport.mproj_integration_contracts import ArtifactCatalog, StageContext


def _specification() -> DynarmicQualificationSpecification:
    source_key = ("source-artifact", 0x1000, "arm", 4)
    state = DynarmicInitialState(
        (0,) * 15,
        (0,) * 32,
        0,
        0,
        0x400F00,
        1,
        "case-0",
    )
    # create() supplies the complete frozen mutation set.  The campaign
    # runner's normal pilot specifications contain the full 384-case matrix;
    # this compact record is only for plan and pre-execution gate checks.
    return DynarmicQualificationSpecification.create(
        SimpleNamespace(
            target=SimpleNamespace(target_identity="target-0"),
            source_instruction_key=source_key,
        ),
        cases=(DynarmicCaseSpecification("case-0", state, ("operation:vadd.f32",)),),
    )


class DynarmicCampaignPlanTests(unittest.TestCase):
    def test_progress_file_and_remote_use_counted_stage_and_phase_labels(self) -> None:
        remote_calls: list[dict[str, object]] = []

        class FakeRemote:
            def report(self, **values: object) -> bool:
                remote_calls.append(values)
                return True

        with TemporaryDirectory() as temporary:
            progress_path = Path(temporary) / "progress.json"
            output: list[str] = []
            reporter = DynarmicCampaignProgress(
                progress_path,
                remote=FakeRemote(),
                interval_seconds=0,
                output=output.append,
            )
            reporter({
                "schema_version": 1,
                "kind": "progress",
                "stage": "dynarmic-campaign(2/4)",
                "phase": "shard-and-merge(37/10679)",
                "status": "running",
                "items_completed": 37,
                "items_total": 10679,
                "work_completed": 14467,
                "work_total": 4173937,
                "overall_percent": 37.5,
                "eta_seconds": None,
            })
            progress = read_json(progress_path)

        self.assertEqual(output[0].split()[:3], [
            "stage=dynarmic-campaign(2/4)",
            "phase=shard-and-merge(37/10679)",
            "status=running",
        ])
        self.assertEqual(remote_calls[0]["stage"], "dynarmic-campaign(2/4)")
        self.assertEqual(remote_calls[0]["phase"], "shard-and-merge(37/10679)")
        self.assertEqual(progress["stage"], "dynarmic-campaign(2/4)")
        self.assertEqual(progress["phase"], "shard-and-merge(37/10679)")

    def test_plan_round_trip_preserves_backend_and_exact_cohort(self) -> None:
        specification = _specification()
        plan = DynarmicCampaignPlan.create(
            source_artifact_identity="source-artifact",
            specifications=(specification,),
            predeclared_source_keys=specification.source_instruction_keys,
            accepted_source_keys=(),
            remaining_exact_pcs=100,
            marginal_threshold=10,
        )
        self.assertEqual(DynarmicCampaignPlan.from_record(plan.as_record()), plan)
        self.assertEqual(plan.backend, DYNARMIC_BACKEND)
        self.assertEqual(plan.profile, DYNARMIC_PROFILE)
        self.assertEqual(plan.campaign_version, DYNARMIC_CAMPAIGN_VERSION)

    def test_static_marginal_gate_stops_before_case_execution(self) -> None:
        specification = _specification()
        plan = DynarmicCampaignPlan.create(
            source_artifact_identity="source-artifact",
            specifications=(specification,),
            predeclared_source_keys=specification.source_instruction_keys,
            accepted_source_keys=(),
            remaining_exact_pcs=100,
            marginal_threshold=2,
        )
        boundary = SimpleNamespace(
            target=SimpleNamespace(
                target_identity="target-0",
                backend_label=DYNARMIC_BACKEND,
            ),
            source_instruction_key=specification.source_instruction_keys[0],
        )
        result = run_dynarmic_campaign(
            plan=plan,
            boundaries={"target-0": boundary},
        )
        self.assertEqual(result.report["status"], "blocked")
        self.assertEqual(result.report["decision"], "STOP")
        self.assertEqual(result.report["reason_counts"], {"DYNARMIC_MARGINAL_PC_GATE": 1})
        self.assertEqual(result.report["marginal_exact_pcs"], 1)
        self.assertEqual(result.report["marginal_threshold"], 2)
        self.assertEqual(result.evidence, ())

    def test_plan_rejects_a_narrower_target_cohort(self) -> None:
        specification = _specification()
        with self.assertRaisesRegex(VerificationBoundaryError, "DYNARMIC_CAMPAIGN_PLAN"):
            DynarmicCampaignPlan.create(
                source_artifact_identity="source-artifact",
                specifications=(specification,),
                predeclared_source_keys=(
                    ("source-artifact", 0x1000, "arm", 4),
                    ("source-artifact", 0x1004, "arm", 4),
                ),
                accepted_source_keys=(),
                remaining_exact_pcs=100,
                marginal_threshold=1,
            )

    def test_shard_merge_replay_determinism_and_separate_acceptance(self) -> None:
        source_key = ("source-artifact", 0x1000, "arm", 4)
        state = DynarmicInitialState(
            (0,) * 15,
            (0,) * 32,
            0,
            0,
            0x400F00,
            1,
            "case-1",
        )
        specification = DynarmicQualificationSpecification.create(
            SimpleNamespace(
                target=SimpleNamespace(target_identity="target-1"),
                source_instruction_key=source_key,
            ),
            cases=(
                DynarmicCaseSpecification("case-0", replace_state(state, "case-0"), ("operation:vadd.f32",)),
                DynarmicCaseSpecification("case-1", state, ("operation:vadd.f32",)),
            ),
        )
        plan = DynarmicCampaignPlan.create(
            source_artifact_identity="source-artifact",
            specifications=(specification,),
            predeclared_source_keys=(source_key,),
            accepted_source_keys=(),
            remaining_exact_pcs=100,
            marginal_threshold=1,
        )
        boundary = SimpleNamespace(
            target=SimpleNamespace(
                target_identity="target-1",
                backend_label=DYNARMIC_BACKEND,
            ),
            source_instruction_key=source_key,
        )
        observation = SimpleNamespace(
            side="source",
            executor_identity="test-executor",
            entry_id="entry",
            exit_id="fallthrough",
            projected_state=SimpleNamespace(components=()),
            memory_effects=(),
            runtime_effects=(),
        )
        result = SimpleNamespace(
            passed=True,
            source_observation=observation,
            target_observation=observation,
        )
        with patch(
            "armport.dynarmic_verification_adapter.verify_dynarmic_case",
            return_value=result,
        ), patch(
            "armport.dynarmic_verification_adapter._detect_mutation",
            return_value=True,
        ):
            campaign = run_dynarmic_campaign(plan=plan, boundaries={"target-1": boundary})
            accepted = accept_dynarmic_campaign(
                campaign,
                expected_state_identity=campaign.state_identity,
            )
        self.assertEqual(campaign.report["status"], "passed")
        self.assertEqual(campaign.report["decision"], "CONTINUE")
        self.assertEqual(campaign.report["marginal_exact_pcs"], 1)
        self.assertEqual(len(accepted.evidence), 1)

    def test_explicit_stage_adapter_persists_bound_campaign_and_state(self) -> None:
        specification = _specification()
        plan = DynarmicCampaignPlan.create(
            source_artifact_identity="source-artifact",
            specifications=(specification,),
            predeclared_source_keys=specification.source_instruction_keys,
            accepted_source_keys=(),
            remaining_exact_pcs=100,
            marginal_threshold=1,
        )
        boundary = SimpleNamespace(
            target=SimpleNamespace(
                target_identity="target-0",
                backend_label=DYNARMIC_BACKEND,
            ),
            source_instruction_key=specification.source_instruction_keys[0],
        )
        observation = SimpleNamespace(
            side="source",
            executor_identity="test-executor",
            entry_id="entry",
            exit_id="fallthrough",
            projected_state=SimpleNamespace(components=()),
            memory_effects=(),
            runtime_effects=(),
        )
        verification = SimpleNamespace(
            passed=True,
            source_observation=observation,
            target_observation=observation,
        )
        with TemporaryDirectory() as temporary:
            run_root = Path(temporary) / "run"
            attempt_root = run_root / "attempt-1"
            attempt_root.mkdir(parents=True)
            adapter = create_dynarmic_campaign_adapter(
                plan=plan,
                boundaries={"target-0": boundary},
            )
            events: list[dict[str, object]] = []
            with patch(
                "armport.dynarmic_verification_adapter.verify_dynarmic_case",
                return_value=verification,
            ), patch(
                "armport.dynarmic_verification_adapter._detect_mutation",
                return_value=True,
            ):
                candidate = adapter.execute(
                    StageContext(run_root, attempt_root, ArtifactCatalog("input", ())),
                    SimpleNamespace(emit=events.append),
                )
            output_catalog = ArtifactCatalog("dynarmic-campaign", candidate.artifacts)
            gate = adapter.validate_result(candidate, output_catalog)
            self.assertEqual(gate.status, "passed")
            self.assertEqual(events[-1]["stage"], "dynarmic-campaign(4/4)")
            self.assertEqual(events[-1]["phase"], "exact-pc-gate(1/1)")
            paths = {item.role: run_root / item.relative_path for item in candidate.artifacts}
            self.assertEqual(read_json(paths["dynarmic.state"])["state_identity"],
                             read_json(paths["dynarmic.campaign"])["report"]["state_identity"])
            accepted_path = run_root / "accepted-dynarmic.json"
            environment = dict(os.environ)
            environment["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
            completed = subprocess.run(
                [
                    sys.executable,
                    str(Path(__file__).resolve().parents[1] / "tools" / "mproj_unit_campaign_accept.py"),
                    "--backend", "dynarmic_a32",
                    "--campaign-result", str(paths["dynarmic.campaign"]),
                    "--campaign-state", str(paths["dynarmic.state"]),
                    "--expect-state-identity",
                    read_json(paths["dynarmic.state"])["state_identity"],
                    "--output", str(accepted_path),
                ],
                env=environment,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(completed.returncode, 0, completed.stderr)
            self.assertEqual(read_json(accepted_path)["kind"], "dynarmic_a32_accepted_campaign")

    def test_campaign_stops_on_first_forward_failure(self) -> None:
        first = _specification()
        second_key = ("source-artifact", 0x1004, "arm", 4)
        second = DynarmicQualificationSpecification.create(
            SimpleNamespace(
                target=SimpleNamespace(target_identity="target-1"),
                source_instruction_key=second_key,
            ),
            cases=first.cases,
        )
        plan = DynarmicCampaignPlan.create(
            source_artifact_identity="source-artifact",
            specifications=(first, second),
            predeclared_source_keys=(first.source_instruction_keys[0], second_key),
            accepted_source_keys=(),
            remaining_exact_pcs=100,
            marginal_threshold=1,
        )
        boundaries = {
            target: SimpleNamespace(
                target=SimpleNamespace(
                    target_identity=target,
                    backend_label=DYNARMIC_BACKEND,
                ),
                source_instruction_key=key,
            )
            for target, key in (("target-0", first.source_instruction_keys[0]), ("target-1", second_key))
        }
        observation = SimpleNamespace(
            side="source",
            executor_identity="test-executor",
            entry_id="entry",
            exit_id="fallthrough",
            projected_state=SimpleNamespace(components=()),
            memory_effects=(),
            runtime_effects=(),
        )
        calls: list[str] = []

        def verify(boundary, _state):
            calls.append(boundary.target.target_identity)
            return SimpleNamespace(
                passed=boundary.target.target_identity != "target-0",
                source_observation=observation,
                target_observation=observation,
            )

        with patch(
            "armport.dynarmic_verification_adapter.verify_dynarmic_case",
            side_effect=verify,
        ):
            with self.assertRaisesRegex(VerificationBoundaryError, "DYNARMIC_FORWARD_GATE"):
                run_dynarmic_campaign(plan=plan, boundaries=boundaries)
        self.assertEqual(calls, ["target-0"])


def replace_state(state: DynarmicInitialState, case_name: str) -> DynarmicInitialState:
    return DynarmicInitialState(
        state.registers,
        state.s_registers,
        state.cpsr_nzcv,
        state.fpscr,
        state.stack_pointer,
        state.instruction_limit,
        case_name,
    )


if __name__ == "__main__":
    unittest.main()

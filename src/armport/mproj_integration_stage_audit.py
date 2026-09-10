"""State-delta audit adapter for Mproj integration stages."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

from armport.io import read_json, stable_digest
from armport.mproj_integration_contracts import CountMetric, GateResult, StageContext
from armport.mproj_integration_stage_base import BaseAdapter, StageCandidate, TOOLS_ROOT
from armport.mproj_unit_integration import IntegrationConfig


class StateDeltaAdapter(BaseAdapter):
    name = "state-delta"
    adapter_id = "mproj-state-delta-v2-before-execution"
    required_roles = ("cohort.units", "static.execution_plans")
    produced_roles = ("audit.state_delta",)

    def execute(self, context: StageContext, event_sink: Any) -> StageCandidate:
        report = context.attempt_root / "audit" / "state-delta-report.json"
        report.parent.mkdir(parents=True, exist_ok=False)
        config = self.config.group("state_delta")
        argv = [
            sys.executable, str(TOOLS_ROOT / "mproj_state_delta_audit.py"),
            "--baseline", str(_config_path(self.config, config["baseline"])),
            "--candidate", str(_config_path(self.config, config["candidate"])),
            "--gate", str(config["gate"]), "--target", str(config["target"]),
            "--report", str(report),
        ]
        result = self.launcher.run(argv, attempt_root=context.attempt_root)
        value = read_json(report)
        body = dict(value)
        report_id = body.pop("report_id", None)
        expected_decision = str(config["required_decision"])
        passed = (
            result.returncode == 0
            and report_id == stable_digest(body)
            and body.get("decision") == expected_decision == "READY"
            and body.get("status") == "passed"
        )
        projected = max(0, int(body.get("projected_exact_pcs", 0)))
        target = int(config["target"])
        gate = GateResult(
            status="passed" if passed else "blocked", decision="CONTINUE" if passed else "STOP",
            metrics=(CountMetric("projected_pcs", min(projected, target), target),),
            reasons=() if passed else (("STATE_DELTA_BLOCKED", 1),),
            result_artifact_roles=("audit.state_delta",),
        )
        return StageCandidate(gate, (self._artifact(context, "audit.state_delta", report),), result.attempts - 1)


def _config_path(config: IntegrationConfig, value: Any) -> Path:
    path = Path(str(value))
    return (config.path.parent / path).resolve(strict=True) if not path.is_absolute() else path.resolve(strict=True)

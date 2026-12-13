#!/usr/bin/env python3
"""Fail closed unless an ARM64 APK build has current full source qualification."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from armport.errors import InputError
from armport.io import write_json
from armport.sr_qualification_source import QUALIFICATION_DRIVERS, require_translator_digest


# Per-library stages come from the qualified configuration's libraries.
LIBRARY_STAGES = ("target-", "coverage-", "b2-")
SHARED_STAGES = {
    "affected-plan",
    "static-admission",
    "canary-forward",
    "canary-forward-gate",
    "canary-replay",
    "canary-replay-gate",
    "campaign-forward",
    "campaign-forward-gate",
    "campaign-replay",
    "campaign-replay-gate",
}


def required_stages(config: dict) -> set[str]:
    libraries = config.get("libraries")
    names = [row.get("name") for row in libraries] if isinstance(libraries, list) else []
    if not names or not all(isinstance(name, str) and name for name in names):
        raise ValueError("qualification config declares no libraries")
    return SHARED_STAGES | {prefix + name for name in names for prefix in LIBRARY_STAGES}


GATES = (
    "canary-forward-gate.json",
    "canary-replay-gate.json",
    "campaign-forward-gate.json",
    "campaign-replay-gate.json",
)


def read_json(path: Path) -> dict:
    try:
        value = json.loads(path.read_text())
    except (OSError, ValueError) as exc:
        raise ValueError(f"missing or invalid qualification artifact: {path.name}") from exc
    if not isinstance(value, dict):
        raise ValueError(f"invalid qualification artifact: {path.name}")
    return value


def campaign_scope(run: Path, config: dict, status: dict) -> dict:
    """Bind campaign gates to the declared full or sampled campaign plan."""
    gates = [read_json(run / name) for name in GATES if name.startswith("campaign-")]
    if not config.get("campaign_sample"):
        if any(gate.get("scope") != "affected_functions" for gate in gates):
            raise ValueError("campaign gates do not cover every affected function")
        return dict(mode="affected_functions")
    record = read_json(run / "campaign-sample.json")
    plan = (run / "campaign-sample-plan").resolve()
    summary = read_json(plan / "pilot-summary.json")
    declared = status.get("campaign_scope")
    if (any(gate.get("scope") != "frozen_pilot" or Path(gate.get("plan", "")).resolve() != plan
            for gate in gates)
            or "sampling" not in summary
            or summary.get("artifact_identity") != record.get("artifact_identity")
            or not isinstance(declared, dict) or declared.get("mode") != "sampled"
            or declared.get("artifact_identity") != record.get("artifact_identity")):
        raise ValueError("sampled campaign gates do not bind the declared sample plan")
    return dict(mode="sampled", functions=record["functions"], exact_pc=record["exact_pc"],
                sampling=record["sampling"])


def validate(run: Path, source_root: Path) -> tuple[int, int, dict]:
    status_path = run / "qualification-status.json"
    status = read_json(status_path)
    config = read_json(run / "qualification-config.json")
    required = required_stages(config)
    completed = status.get("completed")
    if (status.get("decision") != "PASS" or status.get("through") != "campaign"
            or not isinstance(completed, list) or set(completed) != required
            or status.get("failed_gate") is not None):
        raise ValueError(f"qualification must be a complete {len(required)}-stage campaign PASS")

    if config.get("engine_lowering") != "region-v2" or config.get("progress_through") != "campaign":
        raise ValueError("qualification does not cover the current region-v2 campaign contract")

    expected_by_scope = {}
    for name in GATES:
        gate = read_json(run / name)
        exact = gate.get("exact_pc")
        if (gate.get("decision") != "PASS" or gate.get("fresh_replay") not in {"PASS", "NOT_RUN"}
                or not isinstance(exact, dict)):
            raise ValueError(f"qualification gate failed: {name}")
        numerator, denominator = exact.get("numerator"), exact.get("denominator")
        if (type(numerator) is not int or type(denominator) is not int
                or denominator <= 0 or numerator != denominator):
            raise ValueError(f"qualification exact-PC gate is incomplete: {name}")
        if name.endswith("forward-gate.json") and gate.get("fresh_replay") != "NOT_RUN":
            raise ValueError(f"unexpected forward gate state: {name}")
        if name.endswith("replay-gate.json") and gate.get("fresh_replay") != "PASS":
            raise ValueError(f"replay qualification is missing: {name}")
        scope = "canary" if name.startswith("canary-") else "campaign"
        previous = expected_by_scope.setdefault(scope, denominator)
        if denominator != previous:
            raise ValueError(f"qualification exact-PC scope differs between {scope} gates")
    scope = campaign_scope(run, config, status)

    try:
        require_translator_digest(status.get("translator_digest"), source_root)
    except InputError as exc:
        raise ValueError(str(exc)) from exc
    campaign = read_json(run / "campaign-replay-gate.json")["exact_pc"]
    return campaign["numerator"], campaign["denominator"], scope


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", required=True, type=Path)
    parser.add_argument("--source-root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--gate-output", type=Path)
    args = parser.parse_args()
    try:
        numerator, denominator, scope = validate(args.run.resolve(), args.source_root.resolve())
    except ValueError as exc:
        print(f"ARM64_BUILD_QUALIFICATION: REJECTED: {exc}", file=sys.stderr)
        return 2
    if args.gate_output is not None:
        write_json(args.gate_output, dict(
            decision="PASS", exact_pc=dict(numerator=numerator, denominator=denominator),
            campaign_scope=scope))
    detail = ""
    if scope["mode"] == "sampled":
        functions = scope["functions"]
        detail = (f" SAMPLED functions={functions['selected']}/{functions['total']}"
                  f" cohort-exact-PC={scope['exact_pc']['numerator']}/{scope['exact_pc']['denominator']}")
    print(f"ARM64_BUILD_QUALIFICATION: PASS campaign exact-PC={numerator}/{denominator}{detail}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

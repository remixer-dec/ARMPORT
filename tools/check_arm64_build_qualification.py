#!/usr/bin/env python3
"""Fail closed unless an ARM64 APK build has current full source qualification."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


REQUIRED_STAGES = {
    "target-libMBExpMobile.so",
    "coverage-libMBExpMobile.so",
    "target-libfmodex.so",
    "coverage-libfmodex.so",
    "target-libsr_guest_support.so",
    "coverage-libsr_guest_support.so",
    "b2-libMBExpMobile.so",
    "b2-libfmodex.so",
    "b2-libsr_guest_support.so",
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


def translator_inputs(root: Path):
    for path in (root / "src/armport").rglob("*"):
        if path.is_file() and path.suffix in {".py", ".c", ".h", ".S"}:
            yield path
    for path in (root / "tools").glob("sr_*.py"):
        if path.is_file():
            yield path
    for path in (root / "native/sr_runtime").rglob("*"):
        if path.is_file() and path.suffix in {".c", ".h", ".S"}:
            yield path


def validate(run: Path, source_root: Path) -> tuple[int, int]:
    status_path = run / "qualification-status.json"
    status = read_json(status_path)
    completed = status.get("completed")
    if (status.get("decision") != "PASS" or status.get("through") != "campaign"
            or not isinstance(completed, list) or set(completed) != REQUIRED_STAGES
            or status.get("failed_gate") is not None):
        raise ValueError("qualification must be a complete 19-stage campaign PASS")

    config = read_json(run / "qualification-config.json")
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

    qualified_at = status_path.stat().st_mtime
    stale = [p for p in translator_inputs(source_root) if p.stat().st_mtime > qualified_at]
    if stale:
        labels = ", ".join(str(p.relative_to(source_root)) for p in sorted(stale)[:4])
        extra = " ..." if len(stale) > 4 else ""
        raise ValueError(f"translator/runtime source changed after qualification: {labels}{extra}")
    campaign = read_json(run / "campaign-replay-gate.json")["exact_pc"]
    return campaign["numerator"], campaign["denominator"]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--run", required=True, type=Path)
    parser.add_argument("--source-root", type=Path, default=Path(__file__).resolve().parents[1])
    args = parser.parse_args()
    try:
        numerator, denominator = validate(args.run.resolve(), args.source_root.resolve())
    except ValueError as exc:
        print(f"ARM64_BUILD_QUALIFICATION: REJECTED: {exc}", file=sys.stderr)
        return 2
    print(f"ARM64_BUILD_QUALIFICATION: PASS campaign exact-PC={numerator}/{denominator}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

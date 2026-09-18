"""Milestone-G translation plans, coverage, summaries, and live events."""

from __future__ import annotations

import json
import os
import threading
from collections import defaultdict
from collections.abc import Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .contracts import TRANSLATION_ARTIFACT_SCHEMA_VERSION
from .io import read_json, read_jsonl, stable_digest, write_json, write_jsonl
from .translation_engine import ENGINE_CONTRACT_VERSION


class TranslationEventLog:
    """Thread-safe append-only event writer with monotonic local IDs."""

    def __init__(self, path: Path, *, session_id: str | None = None):
        self.path = path
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._next_id = self._read_next_id()
        self.session_id = session_id or f"session-{self._next_id:08d}"

    def emit(self, event_type: str, **detail: Any) -> dict[str, Any]:
        with self._lock:
            event = {
                "schema_version": TRANSLATION_ARTIFACT_SCHEMA_VERSION,
                "event_id": self._next_id,
                "session_id": self.session_id,
                "recorded_at": datetime.now(timezone.utc).isoformat(),
                "type": event_type,
                **detail,
            }
            encoded = json.dumps(
                event, sort_keys=True, separators=(",", ":"), ensure_ascii=True
            )
            with self.path.open("a", encoding="utf-8") as handle:
                handle.write(encoded + "\n")
                handle.flush()
                os.fsync(handle.fileno())
            self._next_id += 1
            return event

    def _read_next_id(self) -> int:
        if not self.path.is_file():
            return 1
        last = 0
        for event in read_jsonl(self.path):
            value = event.get("event_id")
            if isinstance(value, int) and value > last:
                last = value
        return last + 1


def write_translation_plan(
    artifact_dir: Path,
    *,
    plans: list[dict[str, Any]],
    route: list[str],
    target: str,
    target_style: str,
    engines: list[dict[str, Any]],
    address_profile: str | None = None,
) -> dict[str, Any]:
    body = {
        "schema_version": TRANSLATION_ARTIFACT_SCHEMA_VERSION,
        "engine_contract_version": ENGINE_CONTRACT_VERSION,
        "route": list(route),
        "target": {"triple": target, "style": target_style},
        "engines": sorted(engines, key=lambda item: str(item["name"])),
        "functions": sorted(plans, key=lambda item: str(item["function_id"])),
    }
    if address_profile is not None:
        body["address_profile"] = address_profile
    value = {**body, "plan_digest": stable_digest(body)}
    write_json(artifact_dir / "translation-plan.json", value)
    return value


def update_region_fragment_verification(
    manifest_dir: Path,
    *,
    manifest: dict[str, Any],
    status: str,
) -> int:
    """Apply final whole-function evidence to selected fragment artifacts."""

    if status not in {"passed", "failed", "superseded"}:
        raise ValueError(f"invalid fragment verification status {status!r}")
    root = manifest_dir.resolve()
    updated = 0
    for attempt in manifest.get("engine_attempts", []):
        if not isinstance(attempt, dict) or not attempt.get(
            "selected_for_composition"
        ):
            continue
        reference = attempt.get("fragment_artifact")
        if not isinstance(reference, str) or not reference:
            continue
        path = (manifest_dir / reference).resolve()
        try:
            path.relative_to(root)
        except ValueError:
            continue
        if not path.is_file():
            continue
        try:
            artifact = read_json(path)
        except (OSError, ValueError):
            continue
        cached_attempt = artifact.get("attempt")
        if (
            artifact.get("kind") != "region_attempt"
            or not isinstance(cached_attempt, dict)
            or cached_attempt.get("result_id") != attempt.get("result_id")
            or artifact.get("function_id") != manifest.get("function_id")
        ):
            continue
        artifact["verification_status"] = status
        artifact["composition_result_id"] = attempt.get(
            "composition_result_id"
        )
        write_json(path, artifact)
        updated += 1
    return updated


def write_rule_verification_binding(
    artifact_dir: Path,
    *,
    function_id: str,
    record: dict[str, Any],
) -> Path:
    """Persist one direct-rule verification binding outside legacy schemas."""

    from .io import safe_name

    path = artifact_dir / "verification-bindings" / f"{safe_name(function_id)}.json"
    write_json(path, record)
    return path


def read_rule_verification_binding(path: Path) -> dict[str, Any]:
    """Read one separately persisted direct-rule verification binding."""

    value = read_json(path)
    if (
        value.get("schema_version") != 1
        or value.get("kind") != "direct_rule_verification_binding"
    ):
        raise ValueError("direct-rule verification binding header is invalid")
    return value


def publish_translation_artifacts(
    artifact_dir: Path,
    *,
    packets: Sequence[dict[str, Any]],
    manifests: list[dict[str, Any]],
    outcomes: list[dict[str, Any]] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Publish coverage and engine totals, optionally preserving session metrics."""

    plan_path = artifact_dir / "translation-plan.json"
    plan = read_json(plan_path)
    plans_by_id = {
        str(item["function_id"]): item
        for item in plan.get("functions", [])
        if isinstance(item, dict) and item.get("function_id")
    }
    manifests_by_id = {
        str(item["function_id"]): item
        for item in manifests
        if item.get("function_id")
    }
    coverage: list[dict[str, Any]] = []
    canonical_packets = getattr(packets, "iter_canonical", None)
    packet_iterator = (
        canonical_packets()
        if callable(canonical_packets)
        else iter(sorted(packets, key=lambda item: str(item["function_id"])))
    )
    for packet in packet_iterator:
        function_id = str(packet["function_id"])
        function_plan = plans_by_id.get(function_id, {})
        manifest = manifests_by_id.get(function_id, {})
        engine = manifest.get("engine") or {}
        engine_name = engine.get("name") if isinstance(engine, dict) else None
        status = str(manifest.get("status", "not_attempted"))
        coverage_status = (
            status if status in {"translated", "verified"} else "uncovered"
        )
        regions = function_plan.get("regions", [])
        region = regions[0] if regions and isinstance(regions[0], dict) else {}
        instruction_by_id = {
            str(item["instruction_id"]): item
            for item in function_plan.get("instructions", [])
            if isinstance(item, dict) and item.get("instruction_id")
        }
        result_id = manifest.get("engine_result_id")
        metadata = manifest.get("model_metadata", {})
        matched_rules = (
            metadata.get("matched_rules", [])
            if isinstance(metadata, dict)
            else []
        )
        rule_by_instruction = {
            str(item["instruction_id"]): str(item["rule_id"])
            for item in matched_rules
            if isinstance(item, dict)
            and item.get("instruction_id")
            and item.get("rule_id")
        }
        attribution_by_instruction: dict[str, dict[str, Any]] = {}
        composition = (
            metadata.get("composition", {})
            if isinstance(metadata, dict)
            else {}
        )
        fragments = (
            composition.get("fragments", [])
            if isinstance(composition, dict)
            else []
        )
        for fragment in fragments:
            if not isinstance(fragment, dict):
                continue
            for instruction_id in fragment.get("instruction_ids", []):
                attribution_by_instruction[str(instruction_id)] = fragment
        for instruction_id in region.get("instruction_ids", []):
            instruction = instruction_by_id.get(str(instruction_id), {})
            attribution = attribution_by_instruction.get(str(instruction_id), {})
            coverage.append(
                {
                    "schema_version": TRANSLATION_ARTIFACT_SCHEMA_VERSION,
                    "function_id": function_id,
                    "plan_id": function_plan.get("plan_id"),
                    "region_id": attribution.get(
                        "region_id", region.get("region_id")
                    ),
                    "instruction_id": instruction_id,
                    "source_offset": instruction.get("offset"),
                    "source_size": instruction.get("size"),
                    "mnemonic": instruction.get("mnemonic"),
                    "status": coverage_status,
                    "engine": attribution.get("engine", engine_name),
                    "engine_result_id": attribution.get(
                        "engine_result_id", result_id
                    ),
                    "rule_id": rule_by_instruction.get(str(instruction_id)),
                }
            )
    coverage.sort(
        key=lambda item: (
            str(item["function_id"]),
            int(item.get("source_offset") or 0),
            str(item["instruction_id"]),
        )
    )
    write_jsonl(artifact_dir / "translation-coverage.jsonl", coverage)

    previous: dict[str, Any] = {}
    summary_path = artifact_dir / "engine-summary.json"
    if outcomes is None and summary_path.is_file():
        previous = read_json(summary_path)
    session = _session_metrics(outcomes) if outcomes is not None else previous.get(
        "session", {}
    )
    summary = _engine_summary(
        plan=plan,
        manifests=manifests,
        coverage=coverage,
        session=session,
    )
    write_json(summary_path, summary)
    if outcomes is None:
        events_path = artifact_dir / "translation-events.jsonl"
        session_id = _latest_session_id(events_path)
        if session_id is not None:
            TranslationEventLog(events_path, session_id=session_id).emit(
                "translation_verification_published",
                plan_digest=plan.get("plan_digest"),
                verified_functions=sum(
                    item.get("status") == "verified" for item in manifests
                ),
                failed_functions=sum(
                    item.get("status") == "translation_failed"
                    for item in manifests
                ),
                verified_source_instructions=summary["counts"][
                    "verified_source_instructions"
                ],
            )
    return coverage, summary


def _latest_session_id(path: Path) -> str | None:
    if not path.is_file():
        return None
    latest: str | None = None
    for event in read_jsonl(path):
        if event.get("session_id"):
            latest = str(event["session_id"])
    return latest


def _session_metrics(outcomes: list[dict[str, Any]]) -> dict[str, Any]:
    engines: dict[str, dict[str, Any]] = defaultdict(
        lambda: {
            "attempts": 0,
            "translated": 0,
            "declined": 0,
            "unavailable": 0,
            "failed": 0,
            "cache_hits": 0,
            "duration_ms": 0.0,
            "reported_cost_total": 0.0,
            "reported_usage": {},
            "reason_codes": {},
        }
    )
    for outcome in outcomes:
        cached_engine = outcome.get("engine")
        if outcome.get("cached") and cached_engine:
            engines[str(cached_engine)]["cache_hits"] += 1
        for attempt in outcome.get("engine_attempts", []):
            name = str(attempt["engine"])
            aggregate = engines[name]
            if attempt.get("cached"):
                aggregate["cache_hits"] += 1
                continue
            aggregate["attempts"] += 1
            status = str(attempt.get("status"))
            if status in {"translated", "declined", "unavailable", "failed"}:
                aggregate[status] += 1
            aggregate["duration_ms"] += float(attempt.get("duration_ms", 0.0))
            cost = attempt.get("reported_cost")
            if isinstance(cost, (int, float)) and not isinstance(cost, bool):
                aggregate["reported_cost_total"] += float(cost)
            elif isinstance(cost, dict):
                amount = cost.get("amount")
                if isinstance(amount, (int, float)) and not isinstance(amount, bool):
                    aggregate["reported_cost_total"] += float(amount)
            usage = attempt.get("reported_usage")
            if isinstance(usage, dict):
                for key, value in usage.items():
                    if isinstance(value, (int, float)) and not isinstance(value, bool):
                        totals = aggregate["reported_usage"]
                        totals[str(key)] = totals.get(str(key), 0) + value
            for reason_code in attempt.get("reason_codes", []):
                reasons = aggregate["reason_codes"]
                code = str(reason_code)
                reasons[code] = reasons.get(code, 0) + 1
    return {
        "functions": len(outcomes),
        "engines": {
            name: {
                **values,
                "duration_ms": round(values["duration_ms"], 3),
                "reported_cost_total": round(
                    values["reported_cost_total"], 8
                ),
                "reported_usage": dict(sorted(values["reported_usage"].items())),
                "reason_codes": dict(sorted(values["reason_codes"].items())),
            }
            for name, values in sorted(engines.items())
        },
    }


def _engine_summary(
    *,
    plan: dict[str, Any],
    manifests: list[dict[str, Any]],
    coverage: list[dict[str, Any]],
    session: dict[str, Any],
) -> dict[str, Any]:
    engines: dict[str, dict[str, Any]] = defaultdict(
        lambda: {
            "functions_translated": 0,
            "functions_verified": 0,
            "source_instructions_translated": 0,
            "source_instructions_verified": 0,
            "recorded_attempts": 0,
            "recorded_attempt_duration_ms": 0,
            "recorded_verified_attempts": 0,
        }
    )
    for manifest in manifests:
        identity = manifest.get("engine")
        if not isinstance(identity, dict) or not identity.get("name"):
            continue
        name = str(identity["name"])
        status = manifest.get("status")
        if status in {"translated", "verified"}:
            engines[name]["functions_translated"] += 1
        if status == "verified":
            engines[name]["functions_verified"] += 1
        for attempt in manifest.get("engine_attempts", []):
            if not isinstance(attempt, dict) or not attempt.get("engine"):
                continue
            attempt_engine = str(attempt["engine"])
            if not attempt.get("cached"):
                engines[attempt_engine]["recorded_attempts"] += 1
                engines[attempt_engine]["recorded_attempt_duration_ms"] += round(
                    float(attempt.get("duration_ms", 0.0)), 3
                )
            if attempt.get("verification_status") == "passed":
                engines[attempt_engine]["recorded_verified_attempts"] += 1
    for record in coverage:
        name = record.get("engine")
        if not name:
            continue
        if record.get("status") in {"translated", "verified"}:
            engines[str(name)]["source_instructions_translated"] += 1
        if record.get("status") == "verified":
            engines[str(name)]["source_instructions_verified"] += 1

    session_engines = session.get("engines", {}) if isinstance(session, dict) else {}
    all_names = sorted(set(engines) | set(session_engines))
    return {
        "schema_version": TRANSLATION_ARTIFACT_SCHEMA_VERSION,
        "engine_contract_version": ENGINE_CONTRACT_VERSION,
        "plan_digest": plan.get("plan_digest"),
        "route": plan.get("route", []),
        "target": plan.get("target", {}),
        "counts": {
            "functions": len(plan.get("functions", [])),
            "source_instructions": len(coverage),
            "translated_source_instructions": sum(
                item.get("status") in {"translated", "verified"}
                for item in coverage
            ),
            "verified_source_instructions": sum(
                item.get("status") == "verified" for item in coverage
            ),
        },
        "session": session,
        "engines": {
            name: {
                **engines.get(name, {}),
                "current_session": session_engines.get(name, {}),
            }
            for name in all_names
        },
    }

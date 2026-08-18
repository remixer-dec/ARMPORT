"""Aggregate compatibility evidence from completed ARMport run directories."""

from __future__ import annotations

from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Iterable

from .contracts import COMPATIBILITY_CORPUS_SCHEMA_VERSION
from .io import read_json, sha256_file, stable_digest

CORPUS_REPORT_SCHEMA_VERSION = COMPATIBILITY_CORPUS_SCHEMA_VERSION
METHOD_MIX_TARGET = {"rules": 70.0, "llm": 29.0, "edge": 1.0}


def audit_corpus_manifest(path: Path) -> dict[str, Any]:
    """Validate a local-only paired corpus without claiming semantic equivalence."""

    manifest_path = path.resolve()
    manifest = read_json(manifest_path)
    if manifest.get("schema_version") != 1:
        raise ValueError("corpus manifest schema_version must be 1")
    rights = manifest.get("rights")
    if not isinstance(rights, dict) or not rights.get(
        "review_required_before_redistribution"
    ):
        raise ValueError("corpus manifest must preserve redistribution review")
    entries = manifest.get("entries")
    if not isinstance(entries, list) or not entries:
        raise ValueError("corpus manifest entries must be a non-empty array")
    root = manifest_path.parent
    audited: list[dict[str, Any]] = []
    identifiers: set[str] = set()
    label_counts: Counter[str] = Counter()
    for entry in entries:
        if not isinstance(entry, dict):
            raise ValueError("corpus manifest entry must be an object")
        identifier = str(entry.get("id", ""))
        if not identifier or identifier in identifiers:
            raise ValueError(f"corpus manifest has missing or duplicate id {identifier!r}")
        identifiers.add(identifier)
        source = _manifest_member(root, entry.get("source"))
        reference = _manifest_member(root, entry.get("target_reference"))
        if source.name != reference.name:
            raise ValueError(f"corpus pair {identifier} does not preserve basename")
        source_elf = _elf_identity(source)
        reference_elf = _elf_identity(reference)
        if source_elf != {"class": 32, "machine": "EM_ARM", "little_endian": True}:
            raise ValueError(f"corpus source {source} is not little-endian ELF32 ARM")
        if reference_elf != {
            "class": 64,
            "machine": "EM_AARCH64",
            "little_endian": True,
        }:
            raise ValueError(
                f"corpus target reference {reference} is not little-endian ELF64 AArch64"
            )
        labels = sorted({str(item) for item in entry.get("labels", []) if str(item)})
        if not labels:
            raise ValueError(f"corpus pair {identifier} has no labels")
        label_counts.update(labels)
        audited.append(
            {
                "id": identifier,
                "source": _file_evidence(source, root),
                "target_reference": _file_evidence(reference, root),
                "labels": labels,
            }
        )
    body = {
        "schema_version": 1,
        "status": "audited",
        "release": manifest.get("release"),
        "rights": rights,
        "declared_gaps": sorted(
            str(item) for item in manifest.get("declared_gaps", [])
        ),
        "counts": {
            "pairs": len(audited),
            "labels": dict(sorted(label_counts.items())),
        },
        "entries": audited,
        "paired_target_is_corroboration_not_translation_truth": True,
        "redistribution_permission_is_not_inferred": True,
    }
    return {**body, "corpus_id": stable_digest(body)}


def discover_run_directories(inputs: Iterable[Path]) -> list[Path]:
    """Resolve explicit runs or trees containing compatibility reports."""

    runs: set[Path] = set()
    for raw in inputs:
        path = raw.resolve()
        if path.is_file() and path.name == "compatibility-report.json":
            runs.add(path.parent)
        elif path.is_dir() and (path / "compatibility-report.json").is_file():
            runs.add(path)
        elif path.is_dir():
            runs.update(
                candidate.parent.resolve()
                for candidate in path.rglob("compatibility-report.json")
            )
        else:
            raise ValueError(f"run input does not exist: {raw}")
    return sorted(runs)


def _manifest_member(root: Path, value: Any) -> Path:
    if not isinstance(value, str) or not value:
        raise ValueError("corpus manifest paths must be non-empty strings")
    candidate = (root / value).resolve()
    try:
        candidate.relative_to(root)
    except ValueError as error:
        raise ValueError(f"corpus manifest path escapes its root: {value}") from error
    if not candidate.is_file():
        raise ValueError(f"corpus manifest member does not exist: {value}")
    return candidate


def _elf_identity(path: Path) -> dict[str, Any]:
    header = path.read_bytes()[:20]
    if len(header) < 20 or header[:4] != b"\x7fELF":
        raise ValueError(f"corpus member is not an ELF file: {path}")
    elf_class = {1: 32, 2: 64}.get(header[4])
    little_endian = header[5] == 1
    if elf_class is None or header[5] not in {1, 2}:
        raise ValueError(f"corpus member has unsupported ELF identity: {path}")
    byte_order = "little" if little_endian else "big"
    machine_number = int.from_bytes(header[18:20], byte_order)
    machine = {40: "EM_ARM", 183: "EM_AARCH64"}.get(
        machine_number, f"EM_{machine_number}"
    )
    return {
        "class": elf_class,
        "machine": machine,
        "little_endian": little_endian,
    }


def _file_evidence(path: Path, root: Path) -> dict[str, Any]:
    return {
        "path": str(path.relative_to(root)),
        "sha256": sha256_file(path),
        "size_bytes": path.stat().st_size,
        "elf": _elf_identity(path),
    }


def build_corpus_report(run_directories: Iterable[Path]) -> dict[str, Any]:
    """Build one strict report from normal per-run source-of-truth artifacts."""

    directories = sorted({path.resolve() for path in run_directories})
    if not directories:
        raise ValueError("no ARMport run directories were found")
    runs = [_load_run(path) for path in directories]

    source_abis: Counter[str] = Counter()
    target_profiles: Counter[str] = Counter()
    validation_levels: Counter[str] = Counter()
    instruction_families: dict[str, dict[str, Any]] = {}
    engine_statuses: dict[str, Counter[str]] = defaultdict(Counter)
    failure_reasons: dict[str, Counter[str]] = defaultdict(Counter)
    route_values: dict[str, list[dict[str, Any]]] = defaultdict(list)

    for run in runs:
        source_abis[run["source_abi_key"]] += 1
        target_profiles[run["target_profile_key"]] += 1
        validation_levels[run["validation_level"]["name"]] += 1
        route_values[run["route_key"]].append(run)
        for family, evidence in run["instruction_families"].items():
            aggregate = instruction_families.setdefault(
                family,
                {
                    "source_instructions": 0,
                    "coverage_statuses": Counter(),
                    "engines": defaultdict(Counter),
                },
            )
            aggregate["source_instructions"] += int(
                evidence.get("source_instructions", 0)
            )
            aggregate["coverage_statuses"].update(
                _integer_counts(evidence.get("coverage_statuses", {}))
            )
            for engine, counts in evidence.get("engines", {}).items():
                normalized = _integer_counts(counts)
                aggregate["engines"][str(engine)].update(normalized)
                engine_statuses[str(engine)].update(normalized)
        for category, reasons in run["failure_reasons"].items():
            failure_reasons[category].update(_integer_counts(reasons))

    family_document = {
        family: {
            "source_instructions": value["source_instructions"],
            "coverage_statuses": dict(
                sorted(value["coverage_statuses"].items())
            ),
            "engines": {
                engine: dict(sorted(counts.items()))
                for engine, counts in sorted(value["engines"].items())
            },
        }
        for family, value in sorted(instruction_families.items())
    }
    routes = {
        route: _aggregate_route(values)
        for route, values in sorted(route_values.items())
    }
    report = {
        "schema_version": CORPUS_REPORT_SCHEMA_VERSION,
        "status": "measured",
        "counts": {
            "runs": len(runs),
            "unique_inputs": len({run["input_sha256"] for run in runs}),
            "routing_orders": len(routes),
            "source_instructions": sum(
                value["source_instructions"]
                for value in family_document.values()
            ),
        },
        "dimensions": {
            "source_abi": dict(sorted(source_abis.items())),
            "target_profile": dict(sorted(target_profiles.items())),
            "validation_level": dict(sorted(validation_levels.items())),
            "instruction_family": family_document,
            "engine": {
                name: dict(sorted(counts.items()))
                for name, counts in sorted(engine_statuses.items())
            },
            "failure_reason": {
                category: dict(sorted(counts.items()))
                for category, counts in sorted(failure_reasons.items())
            },
        },
        "routing_orders": routes,
        "routing_comparisons": _routing_comparisons(runs),
        "method_mix_70_29_1": _method_mix(engine_statuses),
        "runs": runs,
        "notes": [
            "Only verified instruction attribution contributes to method mix.",
            "Cost is provider-reported; absent cost remains absent rather than zero.",
            "Routing comparisons pair only identical input hashes and target profiles.",
            "A lower rejection count is not behavior validation.",
        ],
    }
    report["corpus_id"] = stable_digest(
        {
            "schema_version": report["schema_version"],
            "run_ids": [run["run_id"] for run in runs],
        }
    )
    return report


def _load_run(path: Path) -> dict[str, Any]:
    compatibility_path = path / "compatibility-report.json"
    manifest_path = path / "run-manifest.json"
    if not compatibility_path.is_file() or not manifest_path.is_file():
        raise ValueError(f"{path} is missing compatibility-report.json or run-manifest.json")
    compatibility = read_json(compatibility_path)
    manifest = read_json(manifest_path)
    if int(compatibility.get("schema_version", 0)) < 2:
        raise ValueError(f"{compatibility_path} predates compatibility evidence schema 2")
    evidence = compatibility.get("compatibility_evidence")
    if not isinstance(evidence, dict):
        raise ValueError(f"{compatibility_path} has no compatibility_evidence")
    compatibility_input = compatibility.get("input", {})
    manifest_input = manifest.get("input", {})
    input_sha256 = str(compatibility_input.get("sha256", ""))
    if not input_sha256 or input_sha256 != manifest_input.get("sha256"):
        raise ValueError(f"{path} has mismatched input identities")

    configuration = manifest.get("configuration", {})
    route = [str(item) for item in configuration.get("translation_route", [])]
    route_key = ",".join(route) if route else "not_recorded"
    source_abi = evidence.get("source_abi", {})
    target_profile = evidence.get("target_profile", {})
    validation_level = evidence.get("validation_level", {})
    source_abi_key = str(source_abi.get("name") or source_abi.get("machine") or "unknown")
    target_profile_key = str(
        target_profile.get("profile_id")
        or target_profile.get("triple")
        or "not_configured"
    )
    family_evidence = evidence.get("instruction_families", {})
    if not isinstance(family_evidence, dict):
        raise ValueError(f"{compatibility_path} has invalid instruction families")
    verified_by_engine: Counter[str] = Counter()
    for family in family_evidence.values():
        if not isinstance(family, dict):
            continue
        for engine, counts in family.get("engines", {}).items():
            if isinstance(counts, dict):
                verified_by_engine[str(engine)] += int(counts.get("verified", 0))

    output = compatibility.get("output", {})
    validation_ladder = compatibility.get("validation_ladder", {})
    engine_summary_path = path / "engine-summary.json"
    engine_summary = (
        read_json(engine_summary_path) if engine_summary_path.is_file() else {}
    )
    reported_cost = _reported_cost(engine_summary)
    run_body = {
        "path": str(path),
        "input_sha256": input_sha256,
        "input_path": compatibility_input.get("path"),
        "source_abi": source_abi,
        "source_abi_key": source_abi_key,
        "target_profile": target_profile,
        "target_profile_key": target_profile_key,
        "route": route,
        "route_key": route_key,
        "validation_level": validation_level,
        "instruction_families": family_evidence,
        "failure_reasons": evidence.get("failure_reasons", {}),
        "verified_by_engine": dict(sorted(verified_by_engine.items())),
        "metrics": {
            "duration_ms": manifest.get("total_duration_ms"),
            "reported_cost": reported_cost,
            "output_size_bytes": output.get("size_bytes"),
            "output_sha256": output.get("sha256"),
            "loader_status": validation_ladder.get("level_1_loader"),
            "behavior_status": validation_ladder.get(
                "level_2_3_differential_exported_paths"
            ),
            "application_status": validation_ladder.get(
                "level_4_application_integration"
            ),
            "release_ready": bool(compatibility.get("release_ready")),
        },
    }
    return {
        "run_id": "run-" + stable_digest(
            {
                "input_sha256": input_sha256,
                "configuration_digest": configuration.get("effective_digest"),
                "route": route,
                "target_profile": target_profile_key,
                "output_sha256": output.get("sha256"),
            }
        )[:20],
        **run_body,
    }


def _reported_cost(engine_summary: dict[str, Any]) -> float | None:
    session = engine_summary.get("session", {})
    engines = session.get("engines", {}) if isinstance(session, dict) else {}
    values: list[float] = []
    if isinstance(engines, dict):
        for evidence in engines.values():
            if not isinstance(evidence, dict):
                continue
            value = evidence.get("reported_cost_total")
            if isinstance(value, (int, float)) and not isinstance(value, bool):
                values.append(float(value))
    return round(sum(values), 8) if values else None


def _aggregate_route(runs: list[dict[str, Any]]) -> dict[str, Any]:
    verified = Counter()
    durations: list[float] = []
    costs: list[float] = []
    sizes: list[int] = []
    for run in runs:
        verified.update(run["verified_by_engine"])
        metrics = run["metrics"]
        _append_number(durations, metrics.get("duration_ms"))
        _append_number(costs, metrics.get("reported_cost"))
        value = metrics.get("output_size_bytes")
        if isinstance(value, int) and not isinstance(value, bool):
            sizes.append(value)
    return {
        "runs": len(runs),
        "verified_source_instructions": sum(verified.values()),
        "verified_by_engine": dict(sorted(verified.items())),
        "total_duration_ms": round(sum(durations), 3),
        "reported_cost_total": round(sum(costs), 8) if costs else None,
        "output_size_bytes_total": sum(sizes) if sizes else None,
        "behavior_passed_runs": sum(
            run["metrics"]["behavior_status"] == "passed" for run in runs
        ),
        "application_passed_runs": sum(
            run["metrics"]["application_status"] == "passed" for run in runs
        ),
        "release_ready_runs": sum(run["metrics"]["release_ready"] for run in runs),
    }


def _routing_comparisons(runs: list[dict[str, Any]]) -> list[dict[str, Any]]:
    groups: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for run in runs:
        groups[(run["input_sha256"], run["target_profile_key"])].append(run)
    result = []
    for (input_sha256, target_profile), values in sorted(groups.items()):
        if len({run["route_key"] for run in values}) < 2:
            continue
        ordered = sorted(values, key=lambda item: (item["route_key"], item["run_id"]))
        result.append(
            {
                "comparison_id": "comparison-" + stable_digest(
                    {
                        "input_sha256": input_sha256,
                        "target_profile": target_profile,
                        "runs": [run["run_id"] for run in ordered],
                    }
                )[:20],
                "input_sha256": input_sha256,
                "target_profile": target_profile,
                "runs": [
                    {
                        "run_id": run["run_id"],
                        "route": run["route"],
                        "validation_level": run["validation_level"],
                        "verified_source_instructions": sum(
                            run["verified_by_engine"].values()
                        ),
                        **run["metrics"],
                    }
                    for run in ordered
                ],
                "leaders": {
                    "most_verified_instructions": _leader(
                        ordered,
                        lambda item: sum(item["verified_by_engine"].values()),
                        maximize=True,
                    ),
                    "shortest_duration": _leader(
                        ordered,
                        lambda item: item["metrics"].get("duration_ms"),
                        maximize=False,
                    ),
                    "lowest_reported_cost": _leader(
                        ordered,
                        lambda item: item["metrics"].get("reported_cost"),
                        maximize=False,
                    ),
                    "smallest_output": _leader(
                        ordered,
                        lambda item: item["metrics"].get("output_size_bytes"),
                        maximize=False,
                    ),
                    "highest_validation_level": _leader(
                        ordered,
                        lambda item: item["validation_level"].get("ordinal"),
                        maximize=True,
                    ),
                },
            }
        )
    return result


def _leader(
    runs: list[dict[str, Any]],
    value_for: Any,
    *,
    maximize: bool,
) -> list[str]:
    measured = [
        (run, value_for(run))
        for run in runs
        if isinstance(value_for(run), (int, float))
        and not isinstance(value_for(run), bool)
    ]
    if not measured:
        return []
    best = (max if maximize else min)(value for _, value in measured)
    return sorted(run["run_id"] for run, value in measured if value == best)


def _method_mix(engine_statuses: dict[str, Counter[str]]) -> dict[str, Any]:
    verified = {
        engine: int(engine_statuses.get(engine, Counter()).get("verified", 0))
        for engine in METHOD_MIX_TARGET
    }
    denominator = sum(verified.values())
    shares = {
        engine: round(100.0 * count / denominator, 4) if denominator else None
        for engine, count in verified.items()
    }
    return {
        "status": "measured" if denominator else "no_verified_attribution",
        "basis": "verified source instructions attributed to rules, llm, or edge",
        "verified_source_instructions": verified,
        "actual_percent": shares,
        "target_percent": METHOD_MIX_TARGET,
        "delta_percentage_points": {
            engine: (
                round(shares[engine] - target, 4)
                if shares[engine] is not None
                else None
            )
            for engine, target in METHOD_MIX_TARGET.items()
        },
        "other_verified_engines": {
            engine: int(counts.get("verified", 0))
            for engine, counts in sorted(engine_statuses.items())
            if engine not in METHOD_MIX_TARGET and counts.get("verified", 0)
        },
        "target_is_a_stretch_goal_not_an_acceptance_quota": True,
    }


def _integer_counts(value: Any) -> dict[str, int]:
    if not isinstance(value, dict):
        return {}
    return {
        str(key): int(count)
        for key, count in value.items()
        if isinstance(count, int) and not isinstance(count, bool)
    }


def _append_number(values: list[float], value: Any) -> None:
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        values.append(float(value))

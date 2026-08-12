"""Deterministic marginal unique-source-mass campaign selection."""

from __future__ import annotations

from bisect import bisect_left
from collections import Counter
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from .io import sha256_file, stable_digest
from .mproj_bridge import (
    MprojCache,
    MprojCacheError,
    _source_instruction_mappings,
    _validate_cache_source_identity,
)

MPROJ_SELECTION_SCHEMA_VERSION = 1
MPROJ_SELECTION_VERSION = "marginal-unique-source-mass-v5"
MPROJ_SELECTION_STRATA_VERSION = "exact-runtime-boundary-strata-v1"
_EMPTY_SLOT = 0xFFFF_FFFF

_BASELINE_EXIT_KINDS = frozenset(
    {"validated_fragment_entry", "runtime_native_return_boundary"}
)
_TYPED_EXIT_KINDS = frozenset(
    {
        "validated_future_entry",
        "validated_runtime_prefix_boundary",
        "declared_indirect_resolver",
        "declared_cache_runtime_helper",
    }
)
_STRATUM_ALIASES = {
    "runtime_ras_only": "runtime_ras",
    "bounded_native_context_only": "bounded_native_context",
}
_PLANNABLE_COMPONENTS = frozenset(
    {"runtime_ras", "bounded_native_context", *_TYPED_EXIT_KINDS}
)

InstructionKey = tuple[int, str, int]


def select_mproj_campaign_records(
    *,
    cache: MprojCache,
    source_path: Path,
    graph_report: dict[str, Any],
    graph_records: Iterable[dict[str, Any]],
    closure_report: dict[str, Any],
    closure_records: Iterable[dict[str, Any]],
    packets: Iterable[dict[str, Any]],
    packet_corpus_sha256: str,
    runtime_sha256: str,
    projection_manifest_id: str,
    fault_scenario_suite_id: str,
    prior_promotions: Iterable[dict[str, Any]] = (),
    excluded_record_indices: Iterable[int] = (),
    fault_free_only: bool = False,
    requested_fragment_count: int | None = None,
    requested_unique_instruction_budget: int | None = None,
    selection_stratum: str = "ordinary_eligible",
) -> dict[str, Any]:
    """Select eligible records by exact uncovered source instruction sets."""

    if (requested_fragment_count is None) == (
        requested_unique_instruction_budget is None
    ):
        raise MprojCacheError(
            "MPROJ_SELECTION_LIMIT: provide exactly one count or unique budget"
        )
    if requested_fragment_count is not None and requested_fragment_count <= 0:
        raise MprojCacheError("MPROJ_SELECTION_LIMIT: fragment count must be positive")
    if (
        requested_unique_instruction_budget is not None
        and requested_unique_instruction_budget <= 0
    ):
        raise MprojCacheError("MPROJ_SELECTION_LIMIT: unique budget must be positive")
    source = source_path.resolve()
    _validate_cache_source_identity(cache, source)
    source_sha256 = sha256_file(source)
    if (
        graph_report.get("cache_sha256") != cache.sha256
        or graph_report.get("source_sha256") != source_sha256
        or graph_report.get("runtime_sha256") != runtime_sha256
        or closure_report.get("graph_id") != graph_report.get("graph_id")
        or closure_report.get("cache_sha256") != cache.sha256
        or closure_report.get("source_sha256") != source_sha256
        or closure_report.get("runtime_sha256") != runtime_sha256
    ):
        raise MprojCacheError("MPROJ_SELECTION_INPUT: graph or closure is stale")
    graph_values = tuple(graph_records)
    if graph_report.get("record_ids_digest") != stable_digest(
        [item.get("record_id") for item in graph_values]
    ):
        raise MprojCacheError("MPROJ_SELECTION_INPUT: graph records are stale")
    closure_values = tuple(closure_records)
    if closure_report.get("decision_ids_digest") != stable_digest(
        [item.get("decision_id") for item in closure_values]
    ):
        raise MprojCacheError("MPROJ_SELECTION_INPUT: closure records are stale")

    normalized_stratum = _normalize_selection_stratum(selection_stratum)

    instruction_sets = mproj_fragment_instruction_sets(
        cache=cache,
        source_path=source,
        packets=packets,
    )
    graph_by_index = {
        int(item["record_index"]): item
        for item in graph_values
        if item.get("record_kind") == "fragment"
    }
    plannable_decisions = {
        int(item["record_index"]): item
        for item in closure_values
        if item.get("record_kind") == "fragment"
        and _selection_planning_exclusion(item) is None
        and (
            not fault_free_only
            or not (
                (item.get("dependencies") or {}).get("memory_effects") or {}
            ).get("faultable_instructions")
        )
    }
    decisions = {
        index: item
        for index, item in plannable_decisions.items()
        if _decision_matches_stratum(item, normalized_stratum)
    }
    prior_indices = {
        int(item["record_index"])
        for item in prior_promotions
        if item.get("record_kind") == "fragment" and item.get("promoted")
    }
    excluded_indices = set(excluded_record_indices)
    if any(index < 0 for index in excluded_indices):
        raise MprojCacheError("MPROJ_SELECTION_EXCLUSION: invalid record index")
    covered: set[InstructionKey] = set()
    for index in prior_indices:
        covered.update(instruction_sets.get(index, ()))

    candidates = {
        index: values
        for index, values in instruction_sets.items()
        if index in decisions
        and index not in prior_indices
        and index not in excluded_indices
        and values
    }
    selected = greedy_marginal_selection(
        instruction_sets=candidates,
        initially_covered=covered,
        feature_records={
            index: _selection_features(
                graph_by_index.get(index, {}), decisions[index]
            )
            for index in candidates
        },
        requested_fragment_count=requested_fragment_count,
        requested_unique_instruction_budget=requested_unique_instruction_budget,
    )
    ordered_indices = [int(item["record_index"]) for item in selected]
    strata = _strata_report(
        decisions=plannable_decisions,
        instruction_sets=instruction_sets,
        initially_covered=covered,
        graph_by_index=graph_by_index,
        excluded_indices=excluded_indices,
        fault_free_only=fault_free_only,
    )
    exclusion_counts = Counter(
        reason
        for item in closure_values
        if item.get("record_kind") == "fragment"
        for reason in [_selection_planning_exclusion(item)]
        if reason is not None
    )
    excluded_body = {
        "explicit_record_indices": sorted(excluded_indices),
        "explicit_record_indices_digest": stable_digest(sorted(excluded_indices)),
        "fault_free_only": fault_free_only,
        "static_reason_counts": dict(sorted(exclusion_counts.items())),
        "records_outside_selected_stratum": len(plannable_decisions) - len(decisions),
    }
    body = {
        "schema_version": MPROJ_SELECTION_SCHEMA_VERSION,
        "selection_version": MPROJ_SELECTION_VERSION,
        "cache_sha256": cache.sha256,
        "source_sha256": source_sha256,
        "runtime_sha256": runtime_sha256,
        "graph_id": graph_report["graph_id"],
        "closure_id": closure_report["closure_id"],
        "packet_corpus_sha256": packet_corpus_sha256,
        "projection_manifest_id": projection_manifest_id,
        "fault_scenario_suite_id": fault_scenario_suite_id,
        "strata_version": MPROJ_SELECTION_STRATA_VERSION,
        "selection_stratum": _stratum_name(normalized_stratum),
        "selection_stratum_components": sorted(normalized_stratum),
        "stratum_report": strata,
        "exclusions": excluded_body,
        "exclusions_id": stable_digest(excluded_body),
        "prior_promoted_record_indices_digest": stable_digest(sorted(prior_indices)),
        "excluded_record_indices": sorted(excluded_indices),
        "fault_free_only": fault_free_only,
        "requested_fragment_count": requested_fragment_count,
        "requested_unique_instruction_budget": requested_unique_instruction_budget,
        "selected_decision_ids_digest": stable_digest(
            [decisions[index]["decision_id"] for index in ordered_indices]
        ),
        "selected_record_indices_digest": stable_digest(ordered_indices),
        "selected_fragment_records": len(selected),
        "cumulative_marginal_instructions": (
            selected[-1]["cumulative_marginal_instructions"] if selected else 0
        ),
        "selections": selected,
    }
    return {**body, "selection_manifest_id": stable_digest(body)}


def greedy_marginal_selection(
    *,
    instruction_sets: Mapping[int, set[InstructionKey]],
    initially_covered: set[InstructionKey] | None = None,
    feature_records: Mapping[int, dict[str, Any]] | None = None,
    requested_fragment_count: int | None = None,
    requested_unique_instruction_budget: int | None = None,
) -> list[dict[str, Any]]:
    covered = set(initially_covered or ())
    remaining = dict(instruction_sets)
    features = feature_records or {}
    binding_counts: Counter[int] = Counter()
    result: list[dict[str, Any]] = []
    cumulative = 0
    while remaining:
        if requested_fragment_count is not None and len(result) >= requested_fragment_count:
            break
        if (
            requested_unique_instruction_budget is not None
            and cumulative >= requested_unique_instruction_budget
        ):
            break

        def rank(index: int) -> tuple[int, int, int, int, int, int]:
            marginal = len(remaining[index] - covered)
            feature = features.get(index, {})
            binding = int(feature.get("bindings_index", -1))
            return (
                marginal,
                int(feature.get("behavior_strata", 0)),
                -binding_counts[binding],
                int(feature.get("feature_diversity", 0)),
                -int(feature.get("deferred_requirements", 0)),
                -index,
            )

        index = max(remaining, key=rank)
        values = remaining.pop(index)
        marginal_values = values - covered
        if not marginal_values:
            break
        feature = features.get(index, {})
        cumulative += len(marginal_values)
        binding = int(feature.get("bindings_index", -1))
        binding_counts[binding] += 1
        result.append(
            {
                "ordinal": len(result),
                "record_index": index,
                "raw_unique_instruction_mass": len(values),
                "marginal_unique_instruction_mass": len(marginal_values),
                "cumulative_marginal_instructions": cumulative,
                "bindings_index": binding,
                "behavior_strata": int(feature.get("behavior_strata", 0)),
                "feature_diversity": int(feature.get("feature_diversity", 0)),
                "deferred_requirements": int(
                    feature.get("deferred_requirements", 0)
                ),
                "selection_reason": "maximum_marginal_uncovered_unique_source_mass",
            }
        )
        covered.update(values)
    return result


def mproj_fragment_instruction_sets(
    *, cache: MprojCache, source_path: Path, packets: Iterable[dict[str, Any]]
) -> dict[int, set[InstructionKey]]:
    try:
        from elftools.elf.elffile import ELFFile
    except ImportError as error:  # pragma: no cover
        raise MprojCacheError("pyelftools is required for campaign selection") from error
    with source_path.open("rb") as handle:
        elf = ELFFile(handle)
        sections = {
            index: (int(section["sh_addr"]), int(section["sh_size"]))
            for index, section in enumerate(elf.iter_sections())
        }
    active = sorted(
        value for value in set(cache.fragment_hash_slots) if value != _EMPTY_SLOT
    )
    markers = sorted((cache.fragments[index].guest_address, index) for index in active)
    addresses = [item[0] for item in markers]
    result: dict[int, set[InstructionKey]] = {}
    for packet in packets:
        boundary = (packet.get("extraction_evidence") or {}).get("boundary") or {}
        try:
            section_index = int(boundary["section_index"])
            section_offset = int(boundary["section_offset"])
            size = int(boundary.get("size", packet["code_size"]))
            section_address, section_size = sections[section_index]
        except (KeyError, TypeError, ValueError) as error:
            raise MprojCacheError(
                "MPROJ_SELECTION_INPUT: packet has no exact source range"
            ) from error
        if section_offset < 0 or size <= 0 or section_offset + size > section_size:
            raise MprojCacheError("MPROJ_SELECTION_INPUT: packet range is invalid")
        start = section_address + section_offset
        end = start + size
        left = bisect_left(addresses, start)
        right = bisect_left(addresses, end)
        matches = [
            (index, cache.fragments[index]) for _, index in markers[left:right]
        ]
        mappings = _source_instruction_mappings(
            cache=cache,
            packet=packet,
            function_start=start,
            fragments=matches,
            futures=(),
        )
        source_isa = str(packet.get("source_isa", "unknown"))
        for mapping in mappings:
            key = (
                start + int(mapping["source_offset"]),
                source_isa,
                int(mapping.get("source_size", 0)),
            )
            for candidate in mapping.get("cache_candidates") or ():
                index = int(candidate["fragment_index"])
                result.setdefault(index, set()).add(key)
    return result


def _selection_features(
    graph: dict[str, Any], decision: dict[str, Any]
) -> dict[str, Any]:
    dependencies = decision.get("dependencies") or {}
    cfg = dependencies.get("cfg") or {}
    memory = (dependencies.get("memory_effects") or {}).get("classes") or {}
    semantics = graph.get("aarch64_semantics") or {}
    flags = semantics.get("flags") or {}
    binding = (dependencies.get("binding_profile") or {}).get("index", -1)
    diversity = len(memory)
    diversity += int(bool(flags.get("reads_nzcv") or flags.get("writes_nzcv")))
    diversity += int(bool((semantics.get("register_reads") or [])))
    diversity += int(bool((dependencies.get("fault_metadata") or {}).get("faultable")))
    return {
        "bindings_index": int(binding),
        "behavior_strata": len(cfg.get("required_path_outcomes") or ())
        + len(cfg.get("required_exits") or ()),
        "feature_diversity": diversity,
        "deferred_requirements": len(decision.get("blockers") or ()),
    }


def _selection_planning_exclusion(decision: dict[str, Any]) -> str | None:
    """Return why a closure record cannot enter any bounded E3 stratum."""

    if not decision.get("promoted") or decision.get("blockers"):
        return "not_e2_static_closure"
    dependencies = decision.get("dependencies") or {}
    memory = dependencies.get("memory_effects") or {}
    fault_metadata = dependencies.get("fault_metadata") or {}
    if memory.get("faultable_instructions") and fault_metadata.get("status") != "decoded":
        return "fault_restart_metadata_unavailable"
    entry_sources = set((dependencies.get("entry_register_sources") or {}).values())
    if entry_sources & {"thread_tls_context", "undeclared"}:
        return "unmodeled_runtime_private_entry_state"
    if set((memory.get("classes") or {}).keys()) & {
        "bounded_thread_tls_context",
        "unclassified",
    }:
        return "unmodeled_runtime_private_memory"
    required_exits = (dependencies.get("cfg") or {}).get("required_exits") or ()
    if not required_exits:
        return "no_static_boundary_exit"
    target_kinds = {str(item.get("target_kind")) for item in required_exits}
    if not target_kinds <= _BASELINE_EXIT_KINDS | _TYPED_EXIT_KINDS:
        return "unknown_or_ambiguous_typed_exit"
    components = _decision_stratum_components(decision)
    if not components <= _PLANNABLE_COMPONENTS:
        return "unknown_planning_stratum"
    return None


def _selection_campaign_eligible(decision: dict[str, Any]) -> bool:
    """Mirror the current E3 runner gate for the ordinary stratum."""

    return (
        _selection_planning_exclusion(decision) is None
        and not _decision_stratum_components(decision)
    )


def _decision_stratum_components(decision: Mapping[str, Any]) -> frozenset[str]:
    """Describe only the new runtime contracts a record would require."""

    dependencies = decision.get("dependencies") or {}
    memory = dependencies.get("memory_effects") or {}
    entry_sources = set((dependencies.get("entry_register_sources") or {}).values())
    memory_classes = set((memory.get("classes") or {}).keys())
    components: set[str] = set()
    if "runtime_ras" in entry_sources or "bounded_ras" in memory_classes:
        components.add("runtime_ras")
    if (
        "bounded_native_context" in entry_sources
        or "bounded_native_context" in memory_classes
    ):
        components.add("bounded_native_context")
    components.update(
        str(item.get("target_kind"))
        for item in ((dependencies.get("cfg") or {}).get("required_exits") or ())
        if str(item.get("target_kind")) in _TYPED_EXIT_KINDS
    )
    return frozenset(components)


def _normalize_selection_stratum(value: str) -> frozenset[str]:
    """Parse one exact stratum, including compatible ``+`` combinations."""

    raw = value.strip()
    if not raw:
        raise MprojCacheError("MPROJ_SELECTION_STRATUM: stratum is empty")
    if raw == "ordinary_eligible":
        return frozenset()
    components = {
        _STRATUM_ALIASES.get(item.strip(), item.strip())
        for item in raw.split("+")
        if item.strip()
    }
    unknown = components - _PLANNABLE_COMPONENTS
    if not components or unknown:
        raise MprojCacheError(
            "MPROJ_SELECTION_STRATUM: unknown exact component(s): "
            + ", ".join(sorted(unknown or components))
        )
    return frozenset(components)


def _stratum_name(components: frozenset[str]) -> str:
    return "ordinary_eligible" if not components else "+".join(sorted(components))


def _decision_matches_stratum(
    decision: Mapping[str, Any], selected: frozenset[str]
) -> bool:
    return _decision_stratum_components(decision) == selected


def _strata_report(
    *,
    decisions: Mapping[int, dict[str, Any]],
    instruction_sets: Mapping[int, set[InstructionKey]],
    initially_covered: set[InstructionKey],
    graph_by_index: Mapping[int, dict[str, Any]],
    excluded_indices: set[int],
    fault_free_only: bool,
) -> dict[str, Any]:
    """Publish exact marginal mass for every observed compatible stratum."""

    grouped: dict[frozenset[str], dict[int, set[InstructionKey]]] = {}
    for index, decision in decisions.items():
        if index in excluded_indices:
            continue
        if fault_free_only and (
            ((decision.get("dependencies") or {}).get("memory_effects") or {}).get(
                "faultable_instructions"
            )
        ):
            continue
        values = instruction_sets.get(index)
        if values:
            grouped.setdefault(_decision_stratum_components(decision), {})[
                index
            ] = values

    entries = []
    for components, candidates in sorted(
        grouped.items(), key=lambda item: _stratum_name(item[0])
    ):
        exact_union: set[InstructionKey] = set()
        dependency_subtypes: Counter[str] = Counter()
        exit_subtypes: Counter[str] = Counter()
        for index, values in candidates.items():
            exact_union.update(values)
            dependency_subtypes.update(
                _dependency_subtypes(decisions[index])
            )
            exit_subtypes.update(
                str(item.get("target_kind"))
                for item in (
                    ((decisions[index].get("dependencies") or {}).get("cfg") or {}).get(
                        "required_exits"
                    )
                    or ()
                )
            )
        top = greedy_marginal_selection(
            instruction_sets=candidates,
            initially_covered=initially_covered,
            feature_records={
                index: _selection_features(
                    graph_by_index.get(index, {}), decisions[index]
                )
                for index in candidates
            },
            requested_fragment_count=min(10, len(candidates)),
        )
        entries.append(
            {
                "stratum": _stratum_name(components),
                "components": sorted(components),
                "record_count": len(candidates),
                "exact_unique_source_instructions": len(exact_union),
                "exact_marginal_unique_source_instructions": len(
                    exact_union - initially_covered
                ),
                "dependency_subtypes": dict(sorted(dependency_subtypes.items())),
                "exit_subtypes": dict(sorted(exit_subtypes.items())),
                "top_records": top,
            }
        )
    body = {
        "strata_version": MPROJ_SELECTION_STRATA_VERSION,
        "prior_covered_unique_source_instructions": len(initially_covered),
        "strata": entries,
    }
    return {**body, "strata_report_id": stable_digest(body)}


def _dependency_subtypes(decision: Mapping[str, Any]) -> set[str]:
    dependencies = decision.get("dependencies") or {}
    memory = dependencies.get("memory_effects") or {}
    entry_sources = set((dependencies.get("entry_register_sources") or {}).values())
    memory_classes = set((memory.get("classes") or {}).keys())
    return {
        *(f"entry:{item}" for item in entry_sources),
        *(f"memory:{item}" for item in memory_classes),
    }

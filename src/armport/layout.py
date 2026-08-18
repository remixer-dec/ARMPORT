"""Automated module-level layout planning and immutable layout ledgers."""

from __future__ import annotations

from collections import defaultdict
from copy import deepcopy
from typing import Any

from .contracts import LAYOUT_PLANNER_CONTRACT_VERSION
from .errors import ProviderError
from .models import SCHEMA_VERSION
from .provider import ModelProvider

_ROLES = {
    "pointer",
    "code_pointer",
    "size",
    "signed_integer",
    "unsigned_integer",
    "floating_point",
    "opaque_bytes",
    "unknown",
}
_OUTCOMES = {"native_lp64", "legacy_layout", "opaque"}
_STRIDE_ROLES = {"pointer_array", "fixed_width", "unknown"}


def plan_layouts(
    *,
    provider: ModelProvider | None,
    candidates: dict[str, Any],
    module_context: dict[str, Any],
    functions: list[dict[str, Any]],
) -> dict[str, Any]:
    object_candidates = candidates.get("object_candidates", [])
    if not object_candidates:
        return {
            "schema_version": SCHEMA_VERSION,
            "ledger_version": 2,
            "status": "frozen",
            "object_families": [],
            "unresolved_candidates": [],
        }

    if provider is None:
        # Layout admission is local to its consumers.  Freezing every observed
        # candidate as unresolved lets independent functions proceed while the
        # layout-sensitive functions still decline fail-closed.
        return validate_and_freeze_layouts(
            {
                "object_families": [],
                "unresolved_candidates": sorted(
                    str(item["candidate_id"])
                    for item in object_candidates
                    if item.get("candidate_id")
                ),
            },
            candidates,
        )

    relevant_ids = {
        item["function_id"] for item in object_candidates if item.get("function_id")
    }
    compact_functions = [
        {
            "function_id": item["function_id"],
            "symbol": item["symbol"],
            "source_isa": item["source_isa"],
            "assembly": item["assembly"],
            "calls": item["calls"],
            "global_references": item["global_references"],
        }
        for item in functions
        if item["function_id"] in relevant_ids
    ]
    request = {
        "contract_version": LAYOUT_PLANNER_CONTRACT_VERSION,
        "task": "plan_layouts",
        "instructions": [
            "Infer only module-consistent ARMv7-to-AArch64 layout facts.",
            "Do not merge candidates from different deterministic clusters.",
            "Keep every candidate in a cluster in one family or unresolved.",
            "Choose native_lp64, legacy_layout, or opaque for each family.",
            "For native_lp64, resolve every field, allocation, copy, and stride site.",
            "Do not widen serialized, protocol, handle, or unknown values.",
            "Unknown or contradictory evidence must remain unresolved.",
        ],
        "response_schema": {
            "status": "planned",
            "object_families": [
                {
                    "object_family": "obj_1",
                    "source_candidates": ["object_candidate_1"],
                    "outcome": "native_lp64",
                    "fields": [
                        {
                            "armv7_offset": 4,
                            "aarch64_offset": 8,
                            "role": "pointer",
                            "confidence": 0.97,
                        }
                    ],
                    "armv7_size": 8,
                    "aarch64_size": 16,
                    "allocation_facts": [
                        {"site_id": "module:function:allocation:12",
                         "aarch64_size": 16}
                    ],
                    "copy_facts": [
                        {"site_id": "module:function:copy:20",
                         "aarch64_size": 16}
                    ],
                    "stride_facts": [
                        {
                            "site_id": "module:function:stride:24",
                            "role": "pointer_array",
                            "aarch64_stride": 8,
                        }
                    ],
                    "unresolved_contradictions": [],
                    "assumptions": [],
                }
            ],
            "unresolved_candidates": [],
        },
        "module_context": module_context,
        "layout_candidates": candidates,
        "related_functions": compact_functions,
    }
    response = provider.invoke(request)
    return validate_and_freeze_layouts(response, candidates)


def validate_and_freeze_layouts(
    document: dict[str, Any], candidates: dict[str, Any]
) -> dict[str, Any]:
    families = document.get("object_families")
    unresolved = document.get("unresolved_candidates", [])
    if not isinstance(families, list) or not isinstance(unresolved, list):
        raise ProviderError(
            "layout response needs object_families and unresolved_candidates arrays"
        )

    object_candidates = candidates.get("object_candidates", [])
    expected = {item["candidate_id"] for item in object_candidates}
    candidates_by_id = {
        item["candidate_id"]: item for item in object_candidates
    }
    cluster_by_candidate = {
        item["candidate_id"]: item.get("cluster_id")
        for item in object_candidates
    }
    assigned_to: dict[str, str] = {}
    family_names: set[str] = set()
    normalized_families: list[dict[str, Any]] = []
    for family in families:
        if not isinstance(family, dict):
            raise ProviderError("each object family must be an object")
        name = family.get("object_family")
        sources = family.get("source_candidates")
        outcome = family.get("outcome")
        fields = family.get("fields")
        if not isinstance(name, str) or not name:
            raise ProviderError("object_family must be a non-empty string")
        if name in family_names:
            raise ProviderError(f"duplicate object_family {name!r}")
        family_names.add(name)
        if not isinstance(sources, list) or not all(
            isinstance(item, str) for item in sources
        ):
            raise ProviderError(f"{name}: source_candidates must be strings")
        if not sources:
            raise ProviderError(f"{name}: source_candidates cannot be empty")
        if len(sources) != len(set(sources)):
            raise ProviderError(f"{name}: duplicate source candidate")
        if outcome not in _OUTCOMES:
            raise ProviderError(f"{name}: invalid layout outcome {outcome!r}")
        if not isinstance(fields, list):
            raise ProviderError(f"{name}: fields must be an array")
        for source in sources:
            if source in assigned_to:
                raise ProviderError(
                    f"{source}: assigned to both {assigned_to[source]} and {name}"
                )
            assigned_to[source] = name
        source_clusters = {
            cluster_by_candidate.get(source)
            for source in sources
            if cluster_by_candidate.get(source) is not None
        }
        if len(source_clusters) > 1:
            raise ProviderError(
                f"{name}: source candidates cross deterministic object clusters"
            )

        normalized_fields = _normalize_fields(
            name, fields, sources, candidates_by_id
        )
        normalized = {
            "object_family": name,
            "cluster_id": next(iter(source_clusters), None),
            "source_candidates": sorted(sources),
            "outcome": outcome,
            "fields": normalized_fields,
            "armv7_size": _optional_nonnegative_int(
                family.get("armv7_size"), f"{name}.armv7_size"
            ),
            "aarch64_size": _optional_nonnegative_int(
                family.get("aarch64_size"), f"{name}.aarch64_size"
            ),
            "armv7_alignment": _optional_alignment(
                family.get("armv7_alignment"), f"{name}.armv7_alignment"
            ),
            "aarch64_alignment": _optional_alignment(
                family.get("aarch64_alignment"), f"{name}.aarch64_alignment"
            ),
            "allocation_facts": _normalize_site_facts(
                name,
                "allocation",
                family.get("allocation_facts", []),
                sources,
                candidates_by_id,
                outcome,
            ),
            "copy_facts": _normalize_site_facts(
                name,
                "copy",
                family.get("copy_facts", []),
                sources,
                candidates_by_id,
                outcome,
            ),
            "stride_facts": _normalize_stride_facts(
                name,
                family.get("stride_facts", []),
                sources,
                candidates_by_id,
                outcome,
            ),
            "consumers": sorted(
                {
                    function_id
                    for source in sources
                    for function_id in candidates_by_id.get(source, {}).get(
                        "consumers", []
                    )
                }
            ),
            "pointer_truncations": [
                deepcopy(item)
                for source in sources
                for item in candidates_by_id.get(source, {}).get(
                    "unresolved_truncations", []
                )
            ],
            "unresolved_contradictions": _string_list(
                family.get("unresolved_contradictions", []),
                f"{name}.unresolved_contradictions",
            ),
            "assumptions": _string_list(
                family.get("assumptions", []), f"{name}.assumptions"
            ),
        }
        normalized_families.append(
            _validate_family_invariants(normalized, candidates_by_id)
        )

    unresolved_set = {str(item) for item in unresolved}
    assigned = set(assigned_to)
    duplicated = assigned & unresolved_set
    unknown = (assigned | unresolved_set) - expected
    missing = expected - assigned - unresolved_set
    if duplicated:
        raise ProviderError(
            "layout candidates are both assigned and unresolved: "
            + ", ".join(sorted(duplicated))
        )
    if unknown:
        raise ProviderError(
            "layout response references unknown candidates: "
            + ", ".join(sorted(unknown))
        )
    if missing:
        raise ProviderError(
            "layout response omitted candidates: " + ", ".join(sorted(missing))
        )
    _validate_cluster_atomicity(
        candidates, assigned_to, unresolved_set
    )
    _validate_shared_site_consistency(normalized_families)
    return {
        "schema_version": SCHEMA_VERSION,
        "ledger_version": 2,
        "status": "frozen",
        "object_families": sorted(
            normalized_families, key=lambda item: item["object_family"]
        ),
        "unresolved_candidates": sorted(unresolved_set),
    }


def layouts_for_function(
    function_id: str,
    candidates: dict[str, Any],
    frozen: dict[str, Any],
) -> tuple[list[dict[str, Any]], list[str]]:
    candidate_ids = {
        item["candidate_id"]
        for item in candidates.get("object_candidates", [])
        if item.get("function_id") == function_id
    }
    unresolved = candidate_ids & set(frozen.get("unresolved_candidates", []))
    facts = [
        family
        for family in frozen.get("object_families", [])
        if candidate_ids & set(family.get("source_candidates", []))
    ]
    unresolved |= {
        candidate_id
        for family in facts
        if family.get("outcome") == "opaque"
        or family.get("requires_low_address_arena")
        for candidate_id in (
            candidate_ids & set(family.get("source_candidates", []))
        )
    }
    assigned = (
        set().union(
            *(set(item.get("source_candidates", [])) for item in facts)
        )
        if facts
        else set()
    )
    unresolved |= candidate_ids - assigned
    return facts, sorted(unresolved)


def _normalize_fields(
    name: str,
    fields: list[Any],
    sources: list[str],
    candidates_by_id: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    seen_arm_offsets: set[int] = set()
    seen_a64_offsets: set[int] = set()
    normalized = []
    for field in fields:
        try:
            arm_offset = _required_nonnegative_int(
                field["armv7_offset"], f"{name}.armv7_offset"
            )
            target_offset = _required_nonnegative_int(
                field["aarch64_offset"], f"{name}.aarch64_offset"
            )
            role = str(field["role"])
            raw_confidence = field["confidence"]
            if isinstance(raw_confidence, bool) or not isinstance(
                raw_confidence, (int, float)
            ):
                raise ValueError
            confidence = float(raw_confidence)
        except (KeyError, TypeError, ValueError, ProviderError) as error:
            raise ProviderError(f"{name}: invalid field record") from error
        if role not in _ROLES:
            raise ProviderError(f"{name}: invalid field role {role!r}")
        if not 0.0 <= confidence <= 1.0:
            raise ProviderError(f"{name}: confidence must be between zero and one")
        if arm_offset in seen_arm_offsets:
            raise ProviderError(f"{name}: duplicate ARMv7 offset {arm_offset}")
        if target_offset in seen_a64_offsets:
            raise ProviderError(f"{name}: overlapping AArch64 field offset")
        seen_arm_offsets.add(arm_offset)
        seen_a64_offsets.add(target_offset)
        observations = [
            candidate_field
            for source in sources
            for candidate_field in candidates_by_id.get(source, {}).get("fields", [])
            if int(candidate_field["armv7_offset"]) == arm_offset
        ]
        normalized.append(
            {
                "armv7_offset": arm_offset,
                "aarch64_offset": target_offset,
                "role": role,
                "confidence": confidence,
                "observed_widths": sorted(
                    {
                        int(width)
                        for item in observations
                        for width in item.get("observed_widths", [])
                    }
                ),
                "observed_directions": sorted(
                    {
                        str(direction)
                        for item in observations
                        for direction in item.get("observed_directions", [])
                    }
                ),
                "evidence": [
                    deepcopy(evidence)
                    for item in observations
                    for evidence in item.get("evidence", [])
                ],
                "consumers": sorted(
                    {
                        str(consumer)
                        for item in observations
                        for consumer in item.get("consumers", [])
                    }
                ),
            }
        )
    return sorted(normalized, key=lambda item: item["armv7_offset"])


def _normalize_site_facts(
    name: str,
    kind: str,
    supplied: Any,
    sources: list[str],
    candidates_by_id: dict[str, dict[str, Any]],
    outcome: str,
) -> list[dict[str, Any]]:
    if not isinstance(supplied, list):
        raise ProviderError(f"{name}: {kind}_facts must be an array")
    observed_key = f"{kind}_sites"
    observed = {
        item["site_id"]: item
        for source in sources
        for item in candidates_by_id.get(source, {}).get(observed_key, [])
    }
    supplied_by_id: dict[str, dict[str, Any]] = {}
    for item in supplied:
        if not isinstance(item, dict) or not isinstance(item.get("site_id"), str):
            raise ProviderError(f"{name}: invalid {kind} fact")
        site_id = item["site_id"]
        if site_id in supplied_by_id:
            raise ProviderError(f"{name}: duplicate {kind} site {site_id}")
        supplied_by_id[site_id] = item
    unknown = set(supplied_by_id) - set(observed)
    if unknown:
        raise ProviderError(
            f"{name}: unknown {kind} sites " + ", ".join(sorted(unknown))
        )
    if outcome == "native_lp64" and set(observed) - set(supplied_by_id):
        raise ProviderError(
            f"{name}: native_lp64 omits {kind} sites "
            + ", ".join(sorted(set(observed) - set(supplied_by_id)))
        )

    result = []
    for site_id, source in sorted(observed.items()):
        target = supplied_by_id.get(site_id, {}).get("aarch64_size")
        source_size = source.get("armv7_size")
        if outcome in {"native_lp64", "legacy_layout"} and source_size is None:
            raise ProviderError(
                f"{name}: {kind} source size at {site_id} is unresolved"
            )
        if outcome == "legacy_layout":
            if target is not None and not _size_facts_equal(
                target, source_size
            ):
                raise ProviderError(
                    f"{name}: legacy_layout changes {kind} size at {site_id}"
                )
            target = deepcopy(source_size)
        elif outcome == "native_lp64":
            if target is None:
                raise ProviderError(
                    f"{name}: native_lp64 needs AArch64 {kind} size at {site_id}"
                )
            target = _normalize_target_size(
                target,
                f"{name}.{kind}_facts[{site_id}].aarch64_size",
                source_size,
            )
        result.append(
            {
                "site_id": site_id,
                "function_id": source.get("function_id"),
                "callee": source.get("allocator") or source.get("callee"),
                "armv7_size": deepcopy(source_size),
                "aarch64_size": deepcopy(target),
                "source": {
                    key: deepcopy(value)
                    for key, value in source.items()
                    if key
                    in {
                        "destination",
                        "source",
                        "result_origin_id",
                        "instruction_offset",
                    }
                },
            }
        )
    return result


def _normalize_stride_facts(
    name: str,
    supplied: Any,
    sources: list[str],
    candidates_by_id: dict[str, dict[str, Any]],
    outcome: str,
) -> list[dict[str, Any]]:
    if not isinstance(supplied, list):
        raise ProviderError(f"{name}: stride_facts must be an array")
    observed = {
        item["site_id"]: item
        for source in sources
        for item in candidates_by_id.get(source, {}).get("stride_sites", [])
    }
    supplied_by_id: dict[str, dict[str, Any]] = {}
    for item in supplied:
        if not isinstance(item, dict) or not isinstance(item.get("site_id"), str):
            raise ProviderError(f"{name}: invalid stride fact")
        site_id = item["site_id"]
        if site_id in supplied_by_id:
            raise ProviderError(f"{name}: duplicate stride site {site_id}")
        supplied_by_id[site_id] = item
    unknown = set(supplied_by_id) - set(observed)
    if unknown:
        raise ProviderError(
            f"{name}: unknown stride sites " + ", ".join(sorted(unknown))
        )
    if outcome == "native_lp64" and set(observed) - set(supplied_by_id):
        raise ProviderError(
            f"{name}: native_lp64 omits stride sites "
            + ", ".join(sorted(set(observed) - set(supplied_by_id)))
        )

    result = []
    for site_id, source in sorted(observed.items()):
        supplied_fact = supplied_by_id.get(site_id, {})
        role = str(supplied_fact.get("role", "unknown"))
        if role not in _STRIDE_ROLES:
            raise ProviderError(f"{name}: invalid stride role {role!r}")
        arm_stride = int(source["armv7_stride"])
        if arm_stride <= 0:
            raise ProviderError(f"{name}: stride {site_id} must be positive")
        target_stride = supplied_fact.get("aarch64_stride")
        if target_stride is not None:
            target_stride = _optional_nonnegative_int(
                target_stride, f"{name}.{site_id}.aarch64_stride"
            )
        if outcome == "legacy_layout":
            if target_stride not in {None, arm_stride}:
                raise ProviderError(
                    f"{name}: legacy_layout changes stride at {site_id}"
                )
            target_stride = arm_stride
            role = "fixed_width" if role == "unknown" else role
        if outcome == "native_lp64":
            if (
                source.get("suggested_role", "unknown") == "unknown"
                and not source.get("pointer_evidence")
            ):
                raise ProviderError(
                    f"{name}: stride {site_id} has no deterministic element role"
                )
            if role == "unknown" or target_stride is None:
                raise ProviderError(
                    f"{name}: native_lp64 leaves stride {site_id} unresolved"
                )
            if target_stride <= 0:
                raise ProviderError(
                    f"{name}: stride {site_id} must remain positive"
                )
            if role == "pointer_array":
                if not source.get("pointer_evidence"):
                    raise ProviderError(
                        f"{name}: stride {site_id} lacks pointer-array evidence"
                    )
                if arm_stride == 4 and target_stride != 8:
                    raise ProviderError(
                        f"{name}: pointer-array stride {site_id} must widen to eight"
                    )
            elif target_stride != arm_stride:
                raise ProviderError(
                    f"{name}: fixed-width stride {site_id} cannot change"
                )
        result.append(
            {
                "site_id": site_id,
                "function_id": source.get("function_id"),
                "armv7_stride": arm_stride,
                "aarch64_stride": target_stride,
                "role": role,
                "access_width": source.get("access_width"),
                "confidence": source.get("confidence", 0.0),
                "evidence": (
                    "loaded element is subsequently used as an address"
                    if source.get("pointer_evidence")
                    else "indexed access only; element role unresolved"
                ),
            }
        )
    return result


def _validate_family_invariants(
    family: dict[str, Any], candidates_by_id: dict[str, dict[str, Any]]
) -> dict[str, Any]:
    name = family["object_family"]
    outcome = family["outcome"]
    fields = family["fields"]
    observed_offsets = {
        int(field["armv7_offset"])
        for candidate_id in family["source_candidates"]
        for field in candidates_by_id.get(candidate_id, {}).get("fields", [])
    }
    planned_offsets = {int(field["armv7_offset"]) for field in fields}
    missing = observed_offsets - planned_offsets
    invented = planned_offsets - observed_offsets
    if invented:
        raise ProviderError(
            f"{name}: planned fields lack observations at ARMv7 offsets "
            + ", ".join(str(item) for item in sorted(invented))
        )
    if missing and outcome != "opaque":
        raise ProviderError(
            f"{name}: assigned candidates omit observed ARMv7 offsets "
            + ", ".join(str(item) for item in sorted(missing))
        )

    if outcome == "legacy_layout":
        if any(
            field["armv7_offset"] != field["aarch64_offset"]
            for field in fields
        ):
            raise ProviderError(f"{name}: legacy_layout cannot move fields")
        if (family["armv7_size"] is None) != (family["aarch64_size"] is None):
            raise ProviderError(
                f"{name}: legacy_layout sizes must both be known or both be null"
            )
        if family["armv7_size"] != family["aarch64_size"]:
            raise ProviderError(f"{name}: legacy_layout sizes must match")

    if outcome != "opaque":
        _validate_role_evidence(
            name, fields, family["source_candidates"], candidates_by_id
        )
    if outcome == "native_lp64":
        if family["unresolved_contradictions"]:
            raise ProviderError(
                f"{name}: native_lp64 has unresolved contradictions"
            )
        if family["pointer_truncations"]:
            raise ProviderError(
                f"{name}: native_lp64 has unresolved pointer truncations"
            )
        if any(field["role"] == "unknown" for field in fields):
            raise ProviderError(f"{name}: native_lp64 cannot freeze unknown roles")
        target_order = [
            field["aarch64_offset"]
            for field in sorted(fields, key=lambda item: item["armv7_offset"])
        ]
        if target_order != sorted(target_order):
            raise ProviderError(f"{name}: field order changed during LP64 migration")

    intervals: list[tuple[int, int]] = []
    arm_intervals: list[tuple[int, int]] = []
    arm_alignments: list[int] = []
    target_alignments: list[int] = []
    for field in fields:
        role = field["role"]
        arm_width = max(field.get("observed_widths", []), default=4)
        target_width = _target_field_width(role, field, outcome)
        target_offset = field["aarch64_offset"]
        arm_alignments.append(min(arm_width, 4))
        target_alignment = (
            8
            if outcome == "native_lp64"
            and role in {"pointer", "code_pointer", "size"}
            else (
                min(target_width, 8)
                if outcome == "native_lp64"
                and role
                in {
                    "signed_integer",
                    "unsigned_integer",
                    "floating_point",
                }
                else min(target_width, 4)
            )
        )
        target_alignments.append(target_alignment)
        if outcome == "native_lp64" and target_alignment > 1 and (
            target_offset % target_alignment
        ):
            raise ProviderError(
                f"{name}: {role} field at {target_offset} is misaligned"
            )
        interval = (target_offset, target_offset + target_width)
        if any(
            interval[0] < other[1] and other[0] < interval[1]
            for other in intervals
        ):
            raise ProviderError(f"{name}: AArch64 fields overlap")
        intervals.append(interval)
        arm_interval = (field["armv7_offset"], field["armv7_offset"] + arm_width)
        if any(
            arm_interval[0] < other[1] and other[0] < arm_interval[1]
            for other in arm_intervals
        ):
            raise ProviderError(f"{name}: ARMv7 field observations overlap")
        arm_intervals.append(arm_interval)
    required_arm_alignment = max(arm_alignments, default=None)
    required_target_alignment = max(target_alignments, default=None)
    family["armv7_alignment"] = _resolved_alignment(
        name,
        "ARMv7",
        family["armv7_alignment"],
        required_arm_alignment,
    )
    family["aarch64_alignment"] = _resolved_alignment(
        name,
        "AArch64",
        family["aarch64_alignment"],
        required_target_alignment,
    )

    has_layout_evidence = bool(
        fields
        or family["allocation_facts"]
        or family["copy_facts"]
        or family["stride_facts"]
    )
    if outcome == "native_lp64" and has_layout_evidence:
        if family["armv7_size"] is None or family["aarch64_size"] is None:
            raise ProviderError(
                f"{name}: {outcome} requires complete ARMv7 and AArch64 sizes"
            )
        if (
            family["armv7_alignment"] is None
            or family["aarch64_alignment"] is None
        ):
            raise ProviderError(
                f"{name}: {outcome} requires complete alignment facts"
            )

    if intervals and family["aarch64_size"] is not None:
        required = max(end for _, end in intervals)
        if family["aarch64_size"] < required:
            raise ProviderError(
                f"{name}: AArch64 size is smaller than its fields"
            )
        alignment = family["aarch64_alignment"]
        if alignment and family["aarch64_size"] % alignment:
            raise ProviderError(
                f"{name}: AArch64 size lacks required tail padding"
            )
    if arm_intervals and family["armv7_size"] is not None:
        required = max(end for _, end in arm_intervals)
        if family["armv7_size"] < required:
            raise ProviderError(
                f"{name}: ARMv7 size is smaller than observed fields"
            )
        alignment = family["armv7_alignment"]
        if alignment and family["armv7_size"] % alignment:
            raise ProviderError(
                f"{name}: ARMv7 size lacks required tail padding"
            )
    _validate_site_size_coherence(family)
    family["requires_low_address_arena"] = (
        outcome == "legacy_layout"
        and (
            any(
                field["role"] in {"pointer", "code_pointer"}
                for field in fields
            )
            or any(
                fact["role"] == "pointer_array"
                for fact in family["stride_facts"]
            )
            or bool(family["pointer_truncations"])
        )
    )
    return family


def _validate_role_evidence(
    name: str,
    fields: list[dict[str, Any]],
    sources: list[str],
    candidates_by_id: dict[str, dict[str, Any]],
) -> None:
    suggestions: dict[int, set[str]] = {}
    for source in sources:
        for field in candidates_by_id.get(source, {}).get("fields", []):
            if float(field.get("confidence", 0.0)) < 0.8:
                continue
            suggestions.setdefault(int(field["armv7_offset"]), set()).add(
                str(field.get("suggested_role"))
            )
    for field in fields:
        roles = suggestions.get(field["armv7_offset"], set()) - {"unknown"}
        if len(roles) > 1:
            raise ProviderError(
                f"{name}: contradictory roles at ARMv7 offset "
                f"{field['armv7_offset']}"
            )
        if roles and field["role"] not in roles:
            raise ProviderError(
                f"{name}: role at ARMv7 offset {field['armv7_offset']} "
                "contradicts deterministic evidence"
            )


def _validate_site_size_coherence(family: dict[str, Any]) -> None:
    arm_size = family["armv7_size"]
    target_size = family["aarch64_size"]
    if arm_size is None or target_size is None:
        return
    for kind in ("allocation_facts", "copy_facts"):
        for fact in family[kind]:
            observed = _constant_size(fact["armv7_size"])
            planned = _constant_size(fact["aarch64_size"])
            if observed == arm_size and planned is not None and planned != target_size:
                raise ProviderError(
                    f"{family['object_family']}: {kind[:-1]} {fact['site_id']} "
                    "disagrees with the frozen object size"
                )


def _validate_shared_site_consistency(
    families: list[dict[str, Any]],
) -> None:
    seen: dict[tuple[str, str], tuple[str, Any]] = {}
    for family in families:
        for fact_kind in ("allocation_facts", "copy_facts"):
            for fact in family[fact_kind]:
                key = (fact_kind, fact["site_id"])
                current = (family["object_family"], fact["aarch64_size"])
                previous = seen.get(key)
                if previous and not _size_facts_equal(
                    previous[1], current[1]
                ):
                    raise ProviderError(
                        f"{fact['site_id']}: one {fact_kind[:-6]} site has "
                        f"conflicting target sizes in {previous[0]} and "
                        f"{current[0]}"
                    )
                seen[key] = current


def _validate_cluster_atomicity(
    candidates: dict[str, Any],
    assigned_to: dict[str, str],
    unresolved: set[str],
) -> None:
    clusters = candidates.get("object_clusters", [])
    if not clusters:
        groups: dict[str, list[str]] = defaultdict(list)
        for item in candidates.get("object_candidates", []):
            if item.get("cluster_id"):
                groups[str(item["cluster_id"])].append(item["candidate_id"])
        clusters = [
            {"cluster_id": name, "candidate_ids": values}
            for name, values in groups.items()
        ]
    for cluster in clusters:
        candidate_ids = set(cluster.get("candidate_ids", []))
        if not candidate_ids:
            continue
        family_names = {
            assigned_to[item] for item in candidate_ids if item in assigned_to
        }
        unresolved_members = candidate_ids & unresolved
        if len(family_names) > 1 or (family_names and unresolved_members):
            raise ProviderError(
                f"{cluster['cluster_id']}: related candidates must freeze "
                "as one family or remain unresolved together"
            )


def _target_field_width(
    role: str, field: dict[str, Any], outcome: str
) -> int:
    if outcome == "native_lp64" and role in {"pointer", "code_pointer", "size"}:
        return 8
    observed = {int(width) for width in field.get("observed_widths", [])}
    default = 1 if role == "opaque_bytes" else 4
    return max(observed, default=default)


def _constant_size(value: Any) -> int | None:
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    if isinstance(value, dict) and value.get("kind") == "constant":
        try:
            raw = value["value"]
            return (
                raw
                if isinstance(raw, int) and not isinstance(raw, bool)
                else None
            )
        except (KeyError, TypeError, ValueError):
            return None
    return None


def _normalize_target_size(
    value: Any, field: str, source_size: Any
) -> Any:
    if isinstance(value, bool):
        raise ProviderError(f"{field} must be a size fact")
    if isinstance(value, int):
        if value < 0:
            raise ProviderError(f"{field} cannot be negative")
        normalized: Any = value
    elif isinstance(value, dict):
        normalized = deepcopy(value)
        kind = normalized.get("kind")
        if kind == "constant":
            constant = _constant_size(normalized)
            if constant is None or constant < 0:
                raise ProviderError(f"{field} has an invalid constant")
            normalized["value"] = constant
        elif kind == "size":
            if not isinstance(normalized.get("expression"), str) or not normalized[
                "expression"
            ]:
                raise ProviderError(f"{field} needs a size expression")
        else:
            raise ProviderError(
                f"{field} must be an integer, constant, or size expression"
            )
    else:
        raise ProviderError(f"{field} must be a structured size fact")
    if _constant_size(source_size) is not None and _constant_size(
        normalized
    ) is None:
        raise ProviderError(
            f"{field} must remain an exact constant for an exact source size"
        )
    return normalized


def _size_facts_equal(left: Any, right: Any) -> bool:
    left_constant = _constant_size(left)
    right_constant = _constant_size(right)
    if left_constant is not None or right_constant is not None:
        return left_constant is not None and left_constant == right_constant
    return left == right


def _optional_nonnegative_int(value: Any, field: str) -> int | None:
    if value is None:
        return None
    return _required_nonnegative_int(value, field)


def _required_nonnegative_int(value: Any, field: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ProviderError(f"{field} must be an integer")
    parsed = value
    if parsed < 0:
        raise ProviderError(f"{field} cannot be negative")
    return parsed


def _optional_alignment(value: Any, field: str) -> int | None:
    parsed = _optional_nonnegative_int(value, field)
    if parsed is not None and (parsed == 0 or parsed & (parsed - 1)):
        raise ProviderError(f"{field} must be a positive power of two")
    return parsed


def _resolved_alignment(
    name: str,
    architecture: str,
    supplied: int | None,
    required: int | None,
) -> int | None:
    if supplied is not None and required is not None and supplied < required:
        raise ProviderError(
            f"{name}: {architecture} alignment is smaller than its fields"
        )
    return supplied if supplied is not None else required


def _string_list(value: Any, field: str) -> list[str]:
    if not isinstance(value, list) or not all(
        isinstance(item, str) for item in value
    ):
        raise ProviderError(f"{field} must be an array of strings")
    return list(value)

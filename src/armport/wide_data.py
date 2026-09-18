"""Fail-closed wide-data pointer-use closure plans.

The frozen layout ledger remains authoritative for representation facts.  This
module derives a use/dependency contract from that ledger and the complete
wide-use facts emitted by :mod:`armport.provenance`; it is deliberately not a
second layout database.
"""

from __future__ import annotations

from collections import Counter, defaultdict, deque
from copy import deepcopy
from enum import Enum
from typing import Any, Iterable, TypeAlias

from .analyze import _wide_dominated_pointer_roundtrips
from .errors import ProviderError
from .io import stable_digest
from .wide_runtime import wide_runtime_call_contracts
from .layout import map_wide_source_offset
from .memory_calls import (
    ALLOCATOR_SIZE_ARGUMENTS,
    COPY_ARGUMENTS,
    DEALLOCATOR_POINTER_ARGUMENTS,
)
from .provenance import _build_blocks
from .target_profile import normalize_wide_call_contract
from .translation_engine import instruction_identity
from .errors import InputError


WIDE_DATA_PLAN_SCHEMA_VERSION = 1

WIDE_REJECTED_SHAPE_MATRIX: tuple[tuple[str, str, str], ...] = (
    ("pointer_shift", "comparison_arithmetic", "POINTER_TRUNCATION_OBSERVABLE"),
    ("opaque_store", "storage_escape", "POINTER_ESCAPE_OPAQUE"),
    ("source_stack", "stack_slot", "SOURCE_STACK_SLOT_UNRESOLVED"),
    ("external_call", "call_argument", "CALL_LAYOUT_CONTRACT_MISSING"),
    ("variadic_call", "call_argument", "CALL_LAYOUT_CONTRACT_MISSING"),
    ("layout_copy", "copy_byte_use", "LAYOUT_COPY_UNSUPPORTED"),
    ("jni_call", "call_argument", "CALL_LAYOUT_CONTRACT_MISSING"),
    ("callback", "call_argument", "INDIRECT_CALL_TARGET_UNRESOLVED"),
    ("thread_shared_allocator", "allocation_lifecycle", "CALL_LAYOUT_CONTRACT_MISSING"),
    ("serialization", "storage_escape", "POINTER_ESCAPE_OPAQUE"),
    ("pointer_hash", "comparison_arithmetic", "POINTER_TRUNCATION_OBSERVABLE"),
    ("mproj_boundary", "call_argument", "CALL_LAYOUT_CONTRACT_MISSING"),
    ("dynarmic_boundary", "call_argument", "CALL_LAYOUT_CONTRACT_MISSING"),
    ("recursion", "call_argument", "UNRESOLVED_POINTER_USE"),
    ("atomic_access", "field_access", "UNRESOLVED_POINTER_USE"),
    ("mixed_code_data_pointer", "storage_escape", "MIXED_CODE_DATA_POINTER"),
)


class WideDataContractError(ValueError):
    """A wide-data plan or one of its frozen inputs is inconsistent."""


class WideValueRole(str, Enum):
    """Roles whose representation matters to the initial wide-data slice."""

    POINTER = "pointer"
    CODE_POINTER = "code_pointer"
    SCALAR = "scalar"
    NULL = "null"
    POSSIBLE_POINTER = "possible_pointer"
    UNRESOLVED = "unresolved"


class WideUseKind(str, Enum):
    """Stable categories stored in a derived closure plan."""

    PRODUCER = "producer"
    USE = "use"
    ALIAS_TRANSFER = "alias_transfer"
    FIELD_ACCESS = "field_access"
    ARRAY_ACCESS = "array_access"
    CALL_ARGUMENT = "call_argument"
    CALL_RETURN = "call_return"
    LIFECYCLE = "allocation_lifecycle"
    COMPARISON = "comparison_arithmetic"
    COPY = "copy_byte_use"
    STORAGE_ESCAPE = "storage_escape"
    STACK = "stack_slot"
    JOIN = "join"
    RELOCATION = "relocation"


WideDataPlan: TypeAlias = dict[str, Any]


WIDE_DATA_REASON_CODES = (
    "UNRESOLVED_POINTER_PRODUCER",
    "UNRESOLVED_POINTER_USE",
    "POINTER_ROLE_CONFLICT",
    "POINTER_TRUNCATION_OBSERVABLE",
    "INDIRECT_CALL_TARGET_UNRESOLVED",
    "POINTER_ESCAPE_OPAQUE",
    "LAYOUT_FAMILY_INCOMPLETE",
    "CALL_LAYOUT_CONTRACT_MISSING",
    "GLOBAL_POINTER_RELOCATION_UNRESOLVED",
    "SOURCE_STACK_SLOT_UNRESOLVED",
    "MIXED_CODE_DATA_POINTER",
    "LAYOUT_COPY_UNSUPPORTED",
)
_REASON_SET = frozenset(WIDE_DATA_REASON_CODES)
_REASON_ORDER = {reason: index for index, reason in enumerate(WIDE_DATA_REASON_CODES)}

_TRACE_CATEGORIES: tuple[tuple[str, WideUseKind], ...] = (
    ("wide_producers", WideUseKind.PRODUCER),
    ("wide_use_sites", WideUseKind.USE),
    ("wide_alias_transfers", WideUseKind.ALIAS_TRANSFER),
    ("wide_field_accesses", WideUseKind.FIELD_ACCESS),
    ("wide_array_accesses", WideUseKind.ARRAY_ACCESS),
    ("wide_call_arguments", WideUseKind.CALL_ARGUMENT),
    ("wide_call_returns", WideUseKind.CALL_RETURN),
    ("wide_lifecycle_sites", WideUseKind.LIFECYCLE),
    ("wide_comparisons", WideUseKind.COMPARISON),
    ("wide_copy_uses", WideUseKind.COPY),
    ("wide_storage_escapes", WideUseKind.STORAGE_ESCAPE),
    ("wide_stack_sites", WideUseKind.STACK),
    ("wide_join_sites", WideUseKind.JOIN),
)

_INTERNAL_REASON_MAP = {
    "COPY_SIZE_UNRESOLVED": "LAYOUT_FAMILY_INCOMPLETE",
    "POINTER_MASKING_UNRESOLVED": "POINTER_TRUNCATION_OBSERVABLE",
    "POINTER_ORDERING_UNRESOLVED": "UNRESOLVED_POINTER_USE",
}


def build_wide_data_plan(
    *,
    selected_families: Iterable[str],
    layout_candidates: dict[str, Any],
    approved_layouts: dict[str, Any],
    module_context: dict[str, Any],
    functions: list[dict[str, Any]],
    call_adapters: Iterable[dict[str, Any]] = (),
) -> WideDataPlan:
    """Derive one deterministic module-level closure/admission plan.

    Construction errors mean that the supplied artifacts cannot be indexed or
    cross-checked.  Supported but unresolved program behavior instead produces
    a rejected plan with stable W11 reason codes.
    """

    return _derive_plan(
        selected_families=selected_families,
        layout_candidates=layout_candidates,
        approved_layouts=approved_layouts,
        module_context=module_context,
        functions=functions,
        call_adapters=call_adapters,
    )


def validate_wide_data_plan(
    plan: dict[str, Any],
    layout_candidates: dict[str, Any],
    approved_layouts: dict[str, Any],
    module_context: dict[str, Any],
    functions: list[dict[str, Any]],
    *,
    call_adapters: Iterable[dict[str, Any]] = (),
) -> WideDataPlan:
    """Reconstruct every plan reference and reject any semantic drift."""

    if not isinstance(plan, dict):
        raise WideDataContractError("wide-data plan must be an object")
    if plan.get("schema_version") != WIDE_DATA_PLAN_SCHEMA_VERSION:
        raise WideDataContractError("unsupported wide-data plan schema")
    selected = plan.get("selected_families")
    if not isinstance(selected, list) or not all(
        isinstance(item, str) for item in selected
    ):
        raise WideDataContractError("selected_families must be a string array")
    rebuilt = _derive_plan(
        selected_families=selected,
        layout_candidates=layout_candidates,
        approved_layouts=approved_layouts,
        module_context=module_context,
        functions=functions,
        call_adapters=call_adapters,
    )
    if rebuilt != plan:
        raise WideDataContractError(
            "wide-data plan does not match its candidate/layout/use indexes"
        )
    return rebuilt


def wide_plan_for_function(
    function_id: str, plan: dict[str, Any]
) -> dict[str, Any] | None:
    """Return an admitted per-function view bound to the module contract."""

    if plan.get("status") != "frozen" or plan.get("admission", {}).get(
        "decision"
    ) != "ADMIT":
        return None
    function = next(
        (
            item
            for item in plan.get("functions", [])
            if item.get("function_id") == function_id
        ),
        None,
    )
    if function is None or function.get("status") != "admitted":
        return None
    site_ids = set(function.get("record_ids", []))
    origins = set(function.get("origin_ids", []))
    adapter_ids = set(function.get("call_adapter_ids", []))
    return {
        "schema_version": WIDE_DATA_PLAN_SCHEMA_VERSION,
        "address_profile": "wide_data64",
        "contract_id": plan["contract_id"],
        "approved_layouts_identity": plan["approved_layouts_identity"],
        "selected_families": list(plan["selected_families"]),
        "admitted_instruction_ids": list(plan["admitted_instruction_ids"]),
        "function_id": function_id,
        "family_references": [
            deepcopy(item)
            for item in plan.get("family_references", [])
            if item.get("object_family") in function.get("object_families", [])
        ],
        "sites": [
            deepcopy(item)
            for item in plan.get("sites", [])
            if item.get("record_id") in site_ids
        ],
        "dependency_edges": [
            deepcopy(item)
            for item in plan.get("dependency_edges", [])
            if item.get("source_origin_id") in origins
            or item.get("destination_origin_id") in origins
        ],
        "call_adapters": [
            deepcopy(item)
            for item in plan.get("call_adapters", [])
            if item.get("adapter_id") in adapter_ids
        ],
        "call_edges": [
            deepcopy(item) for item in plan.get("call_edges", [])
            if item.get("function_id") == function_id
        ],
        "wide_runtime": deepcopy(plan["wide_runtime"]),
    }


def _derive_plan(
    *,
    selected_families: Iterable[str],
    layout_candidates: dict[str, Any],
    approved_layouts: dict[str, Any],
    module_context: dict[str, Any],
    functions: list[dict[str, Any]],
    call_adapters: Iterable[dict[str, Any]],
) -> WideDataPlan:
    selected = _normalize_selected_families(selected_families)
    frozen_selection = approved_layouts.get("selected_families")
    if frozen_selection is not None and not set(selected) <= set(frozen_selection):
        raise WideDataContractError(
            "selected_families contains a family outside the frozen layout cohort"
        )
    approved_layouts_identity = "wide-layouts-" + stable_digest(
        approved_layouts
    )
    indexes = _build_indexes(
        selected,
        layout_candidates,
        approved_layouts,
        module_context,
        functions,
        call_adapters,
    )
    source_records = _source_records(indexes)
    edges, origin_roles = _dependency_graph(indexes, source_records)
    active_origins, origin_families = _walk_dependencies(
        indexes["root_origins"], indexes["origin_families"], edges
    )
    indexes["active_origin_families"] = origin_families

    active_records = [
        item
        for item in source_records
        if _record_is_active(item, active_origins)
    ]
    site_records: list[dict[str, Any]] = []
    unresolved: list[dict[str, Any]] = []
    used_adapters: dict[str, dict[str, Any]] = {}
    for item in active_records:
        families = sorted(
            {
                family
                for origin in item["origin_ids"]
                for family in origin_families.get(origin, ())
                if family in indexes["selected_family_set"]
            }
        )
        role = _role_for_record(item, origin_roles)
        reason, adapter = _admission_reason(
            item,
            indexes=indexes,
            active_origins=active_origins,
            origin_roles=origin_roles,
        )
        if adapter is not None:
            used_adapters[str(adapter["adapter_id"])] = adapter
        record = {
            "record_id": item["record_id"],
            "site_id": item["site_id"],
            "function_id": item["function_id"],
            "instruction_id": item["instruction_id"],
            "use_kind": item["use_kind"],
            "operation": item["operation"],
            "role": role,
            "object_families": families,
            "origin_ids": sorted(item["origin_ids"]),
            "status": "unresolved" if reason else "admitted",
            "reason_code": reason,
            "source_record": deepcopy(item["source_record"]),
        }
        if (reason is None
                and item["source_record"].get("kind") == "pointer_difference"):
            _, record["pointer_difference"] = _pointer_difference_contract(
                item["source_record"], indexes
            )
        site_records.append(record)
        if reason:
            unresolved.append(
                {
                    "function_id": item["function_id"],
                    "site_id": item["site_id"],
                    "record_id": item["record_id"],
                    "reason_code": reason,
                    "label": _reason_label(reason),
                }
            )

    # A reached origin that belongs to an omitted layout family is itself an
    # unresolved dependency, even when the first consumer happened to carry no
    # W10 reason code.
    for origin in sorted(active_origins):
        actual = indexes["candidate_family_by_origin"].get(origin)
        if actual is None or actual in indexes["selected_family_set"]:
            continue
        unresolved.append(
            {
                "function_id": indexes["origin_function"].get(origin),
                "site_id": f"origin:{origin}",
                "record_id": f"origin:{origin}",
                "reason_code": "LAYOUT_FAMILY_INCOMPLETE",
                "label": "a reached origin belongs to an unselected layout family",
            }
        )

    cohort_seed = _reachable_function_ids({
        str(item["function_id"])
        for item in site_records if item["function_id"] is not None
    } | {
        str(indexes["candidates_by_id"][candidate_id]["function_id"])
        for candidate_id in indexes["selected_candidates"]
    }, indexes)
    call_edges = _call_edge_records(cohort_seed, indexes)
    unresolved.extend(_static_cohort_issues(cohort_seed, indexes, call_edges))
    for edge in call_edges:
        if edge["adapter_id"] is not None and edge["source_symbol"] is not None:
            adapter = _adapter_for_target(edge["source_symbol"], indexes)
            if adapter is not None:
                used_adapters[str(adapter["adapter_id"])] = adapter

    unresolved = _unique_unresolved(unresolved)
    unresolved_by_function: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for item in unresolved:
        if item.get("function_id") is not None:
            unresolved_by_function[str(item["function_id"])].append(item)

    records_by_function: dict[str, list[dict[str, Any]]] = defaultdict(list)
    origins_by_function: dict[str, set[str]] = defaultdict(set)
    adapters_by_function: dict[str, set[str]] = defaultdict(set)
    for edge in call_edges:
        if edge["adapter_id"] is not None:
            adapters_by_function[edge["function_id"]].add(edge["adapter_id"])
    for item in site_records:
        function_id = item.get("function_id")
        if function_id is None:
            continue
        function_id = str(function_id)
        records_by_function[function_id].append(item)
        origins_by_function[function_id].update(item["origin_ids"])
        adapter = _adapter_for_source_record(
            item["source_record"], indexes=indexes
        )
        if adapter is not None and str(adapter["adapter_id"]) in used_adapters:
            adapters_by_function[function_id].add(str(adapter["adapter_id"]))

    cohort_functions = sorted(cohort_seed)
    admitted_instruction_ids = sorted(
        instruction_identity(indexes["functions_by_id"][function_id], instruction)
        for function_id in cohort_functions
        for instruction in indexes["functions_by_id"][function_id].get(
            "instructions", []
        )
    )
    function_records = []
    for function_id in cohort_functions:
        failures = unresolved_by_function.get(function_id, [])
        records = records_by_function.get(function_id, [])
        function_records.append(
            {
                "function_id": function_id,
                "status": "rejected" if failures else "admitted",
                "object_families": sorted(
                    {
                        family
                        for item in records
                        for family in item["object_families"]
                    }
                    | {
                        family
                        for origin in origins_by_function.get(function_id, set())
                        for family in origin_families.get(origin, ())
                        if family in indexes["selected_family_set"]
                    }
                ),
                "origin_ids": sorted(origins_by_function.get(function_id, set())),
                "record_ids": sorted(item["record_id"] for item in records),
                "call_adapter_ids": sorted(adapters_by_function[function_id]),
                "reason_codes": sorted(
                    {item["reason_code"] for item in failures},
                    key=_reason_sort_key,
                ),
            }
        )

    decision = "REJECT" if unresolved else "ADMIT"
    reason_counts = Counter(item["reason_code"] for item in unresolved)
    first_reason = min(reason_counts, key=_reason_sort_key) if reason_counts else None
    active_edges = [
        edge
        for edge in edges
        if edge["source_origin_id"] in active_origins
        and edge["destination_origin_id"] in active_origins
    ]
    plan: WideDataPlan = {
        "schema_version": WIDE_DATA_PLAN_SCHEMA_VERSION,
        "address_profile": "wide_data64",
        "status": "rejected" if unresolved else "frozen",
        "selected_families": selected,
        "approved_layouts_identity": approved_layouts_identity,
        "admitted_instruction_ids": admitted_instruction_ids,
        "family_references": [
            _family_reference(indexes["families_by_name"][name], indexes)
            for name in selected
        ],
        "functions": function_records,
        "sites": sorted(site_records, key=lambda item: item["record_id"]),
        "dependency_edges": active_edges,
        "call_adapters": [used_adapters[key] for key in sorted(used_adapters)],
        "call_edges": call_edges,
        "wide_runtime": wide_runtime_call_contracts(selected),
        "rejected_shapes": [
            {
                "shape": shape,
                "use_kind": use_kind,
                "reason_code": reason,
                "count": 1,
            }
            for shape, use_kind, reason in WIDE_REJECTED_SHAPE_MATRIX
        ],
        "unresolved": unresolved,
        "admission": {
            "decision": decision,
            "first_failed_gate": (
                None
                if first_reason is None
                else {
                    "gate": _reason_gate(first_reason),
                    "reason_code": first_reason,
                }
            ),
            "counts": {
                "families": len(selected),
                "functions": len(function_records),
                "admitted_functions": sum(
                    item["status"] == "admitted" for item in function_records
                ),
                "rejected_functions": sum(
                    item["status"] == "rejected" for item in function_records
                ),
                "sites": len({item["site_id"] for item in site_records}),
                "records": len(site_records),
                "dependency_edges": len(active_edges),
            },
            "reason_counts": {
                reason: reason_counts[reason]
                for reason in sorted(reason_counts, key=_reason_sort_key)
            },
            "dominant_reasons": [
                {"reason_code": reason, "count": count}
                for reason, count in sorted(
                    reason_counts.items(),
                    key=lambda item: (-item[1], _reason_sort_key(item[0])),
                )[:5]
            ],
        },
    }
    if not unresolved:
        plan["contract_id"] = f"wide-data-{stable_digest(plan)}"
    return plan


def _normalize_selected_families(values: Iterable[str]) -> list[str]:
    if isinstance(values, (str, bytes)):
        raise WideDataContractError("selected_families must be an iterable of names")
    try:
        selected = [str(item) for item in values]
    except TypeError as error:
        raise WideDataContractError("selected_families must be iterable") from error
    if not selected or any(not item for item in selected):
        raise WideDataContractError("at least one nonempty pilot family is required")
    if len(selected) != len(set(selected)):
        raise WideDataContractError("selected_families contains duplicates")
    return sorted(selected)


def _static_cohort_issues(
    function_ids: set[str], indexes: dict[str, Any], call_edges: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    issues: list[dict[str, Any]] = []
    recursive = _recursive_function_ids(indexes)

    def add(function_id: str, site_id: str, reason: str) -> None:
        issues.append({
            "function_id": function_id, "site_id": site_id,
            "record_id": f"static:{site_id}", "reason_code": reason,
            "label": _reason_label(reason),
        })

    for function_id in sorted(function_ids):
        packet = indexes["functions_by_id"][function_id]
        trace = indexes["traces_by_function"].get(function_id, {})
        if function_id in recursive:
            add(function_id, f"{function_id}:call_graph", "UNRESOLVED_POINTER_USE")
        if packet.get("has_indirect_control_flow"):
            add(function_id, f"{function_id}:indirect", "INDIRECT_CALL_TARGET_UNRESOLVED")
        if packet.get("has_variadic_call"):
            add(function_id, f"{function_id}:variadic", "CALL_LAYOUT_CONTRACT_MISSING")
        if packet.get("has_switch") or packet.get("has_simd") or (
            (packet.get("classification") or {}).get("lane") == "unsupported"
        ):
            add(function_id, f"{function_id}:unsupported", "UNRESOLVED_POINTER_USE")
        for stack in trace.get("wide_stack_sites", []):
            add(function_id, str(stack["site_id"]), "SOURCE_STACK_SLOT_UNRESOLVED")
        for instruction in packet.get("instructions", []):
            mnemonic = str(instruction.get("mnemonic", "")).lower().replace(".w", "")
            offset = instruction.get("offset")
            if mnemonic.startswith(("ldrex", "strex", "swp", "lda", "stl")):
                add(function_id, f"{function_id}:atomic:{offset}", "UNRESOLVED_POINTER_USE")
            if mnemonic == "blx":
                add(function_id, f"{function_id}:indirect_call:{offset}", "INDIRECT_CALL_TARGET_UNRESOLVED")
    for edge in call_edges:
        reason = _call_edge_reason(edge, indexes)
        if reason is not None:
            add(edge["function_id"], edge["site_id"], reason)
    return issues


def _call_edge_reason(edge: dict[str, Any], indexes: dict[str, Any]) -> str | None:
    """Admit a whole direct call using the current trace and reviewed boundary."""

    target = edge["source_symbol"]
    prototype = indexes["prototypes"].get(target) if target else None
    if target is None:
        return "INDIRECT_CALL_TARGET_UNRESOLVED"
    if (not isinstance(prototype, dict)
            or prototype.get("arguments_complete") is not True
            or prototype.get("variadic") is True
            or target.startswith(("Java_", "JNI", "JNIEnv_"))
            or any(isinstance(arg, dict) and arg.get("jni_role")
                   for arg in prototype.get("arguments", []))):
        return "CALL_LAYOUT_CONTRACT_MISSING"
    source = edge.get("source_signature")
    target_signature = edge.get("target_signature")
    rules = edge.get("argument_rules")
    if (not isinstance(source, dict) or not isinstance(target_signature, dict)
            or not isinstance(source.get("arguments"), list)
            or not isinstance(target_signature.get("arguments"), list)
            or not isinstance(rules, list)
            or len(source["arguments"]) != len(target_signature["arguments"])
            or len(rules) != len(source["arguments"])
            or any(not isinstance(role, str) or role not in {"pointer", "size", "signed_integer", "unsigned_integer"}
                   for role in source["arguments"])
            or edge.get("source_provenance") is None):
        return "CALL_LAYOUT_CONTRACT_MISSING"
    boundary_class = edge["boundary_class"]
    if boundary_class == "legacy_or_opaque_reject":
        return "CALL_LAYOUT_CONTRACT_MISSING"
    if boundary_class == "translated_wide_internal":
        return None
    if _copy_call_closed(edge["function_id"], edge["source_offset"], target, indexes):
        return None
    adapter = _adapter_for_target(target, indexes)
    if adapter is None or edge["adapter_id"] != adapter["adapter_id"]:
        return "CALL_LAYOUT_CONTRACT_MISSING"
    if "runtime_symbol" in adapter:
        return None
    if (edge["target_symbol"] != adapter["target_symbol"]
            or edge["source_signature"] != adapter["source_signature"]
            or edge["target_signature"] != adapter["target_signature"]):
        return "CALL_LAYOUT_CONTRACT_MISSING"
    key = (edge["function_id"], edge["source_offset"])
    arguments = indexes["call_arguments_by_site"].get(key, [])
    by_ordinal = {item.get("argument_ordinal"): item for item in arguments}
    if len(by_ordinal) != len(arguments):
        return "CALL_LAYOUT_CONTRACT_MISSING"
    for ordinal, role in enumerate(adapter["source_signature"]["arguments"]):
        fact = by_ordinal.get(ordinal)
        if role != "pointer":
            continue
        if not isinstance(fact, dict):
            return "CALL_LAYOUT_CONTRACT_MISSING"
        rule = adapter["argument_rules"][ordinal]
        if fact.get("value_role") == "null":
            if not rule["nullable"]:
                return "CALL_LAYOUT_CONTRACT_MISSING"
            continue
        families = indexes["active_origin_families"].get(fact.get("value_origin_id"), set())
        if not families or not families <= set(adapter["families"]):
            return "LAYOUT_FAMILY_INCOMPLETE"
        if fact.get("value_bias") not in {0, None}:
            return "CALL_LAYOUT_CONTRACT_MISSING"
    size_argument = adapter["size_argument"]
    if size_argument is None:
        family = indexes["families_by_name"][adapter["families"][0]]
        if family.get("armv7_size") != adapter["max_bytes"]:
            return "CALL_LAYOUT_CONTRACT_MISSING"
    else:
        fact = by_ordinal.get(size_argument)
        value = fact.get("value") if isinstance(fact, dict) else None
        if (not isinstance(value, dict) or value.get("kind") != "constant"
                or type(value.get("value")) is not int
                or not 0 <= value["value"] <= adapter["max_bytes"]
                or edge.get("size_argument") != size_argument
                or edge.get("source_byte_count") != value["value"]
                or edge.get("max_bytes") != adapter["max_bytes"]):
            return "CALL_LAYOUT_CONTRACT_MISSING"
    if adapter["source_signature"]["return_role"] == "pointer":
        result = indexes["call_returns_by_site"].get(key)
        if not isinstance(result, dict):
            return "CALL_LAYOUT_CONTRACT_MISSING"
        families = indexes["active_origin_families"].get(result.get("result_origin_id"), set())
        if not families or not families <= set(adapter["families"]):
            return "LAYOUT_FAMILY_INCOMPLETE"
    return None


def _call_edge_records(
    function_ids: set[str], indexes: dict[str, Any]
) -> list[dict[str, Any]]:
    """Freeze each reachable direct call, including scalar-only edges."""

    edges: list[dict[str, Any]] = []
    for function_id in sorted(function_ids):
        for offset, target in indexes["direct_calls_by_function"][function_id]:
            prototype = indexes["prototypes"].get(target) if target else None
            source = (
                {
                    "arguments": [item.get("role") for item in prototype["arguments"]],
                    "return_role": prototype.get("return_role"),
                }
                if isinstance(prototype, dict)
                and isinstance(prototype.get("arguments"), list)
                and all(isinstance(item, dict) for item in prototype["arguments"])
                else None
            )
            adapter = _adapter_for_target(target, indexes) if target else None
            if target in indexes["function_by_symbol"]:
                boundary_class = "translated_wide_internal"
                target_symbol = target
                target_signature = _target_signature_for_source(source, extend_size=False)
                runtime_requirements: list[str] = []
                conversion_direction = "none"
                failure = "callee_source_contract"
                may_retain = False
                may_callback = False
                logical_effects = ["callee_closure"]
                adapter_id = None
            elif _copy_call_closed(function_id, offset, target, indexes):
                boundary_class = "native_pointer_only"
                target_symbol = target
                target_signature = _target_signature_for_source(source)
                runtime_requirements = []
                conversion_direction = "w22_frozen_layout_copy"
                failure = "source_copy_contract"
                may_retain = False
                may_callback = False
                logical_effects = ["frozen_layout_copy"]
                adapter_id = None
            elif adapter is not None:
                boundary_class = adapter.get("boundary_class", "legacy_or_opaque_reject")
                target_symbol = adapter.get("runtime_symbol", adapter.get("target_symbol"))
                target_signature = deepcopy(adapter.get("target_signature"))
                runtime_requirements = (
                    [adapter["runtime_contract_id"]]
                    if "runtime_contract_id" in adapter
                    else list(adapter.get("runtime_requirements", []))
                )
                conversion_direction = adapter.get("direction", adapter.get("pointer_layout_conversion"))
                failure = adapter.get("failure", "wide_runtime_source_contract")
                may_retain = adapter.get("may_retain_pointer", False)
                may_callback = adapter.get("may_invoke_callback", False)
                logical_effects = adapter.get("logical_effects", ["allocation_lifecycle"])
                adapter_id = adapter["adapter_id"]
                if "runtime_symbol" in adapter:
                    boundary_class = "native_pointer_only"
            else:
                boundary_class = "legacy_or_opaque_reject"
                target_symbol = target
                target_signature = None
                runtime_requirements = []
                conversion_direction = None
                failure = None
                may_retain = None
                may_callback = None
                logical_effects = []
                adapter_id = None
            argument_rules, return_rule = _call_edge_rules(
                source, target_signature, target=target,
                boundary_class=boundary_class,
                reviewed=adapter,
            )
            size_ordinal = (
                adapter.get("size_argument")
                if isinstance(adapter, dict) and "runtime_symbol" not in adapter
                else None
            )
            size_facts = indexes["call_arguments_by_site"].get((function_id, offset), [])
            size_matches = [item.get("value") for item in size_facts
                            if item.get("argument_ordinal") == size_ordinal]
            source_byte_count = (
                size_matches[0].get("value")
                if type(size_ordinal) is int and len(size_matches) == 1
                and isinstance(size_matches[0], dict)
                and size_matches[0].get("kind") == "constant"
                else None
            )
            edge_record = {
                "site_id": f"{function_id}:call:{offset}",
                "function_id": function_id,
                "source_offset": offset,
                "source_symbol": target,
                "target_symbol": target_symbol,
                "boundary_class": boundary_class,
                "source_signature": source,
                "source_provenance": prototype.get("provenance") if isinstance(prototype, dict) else None,
                "target_signature": target_signature,
                "adapter_id": adapter_id,
                "families": list(adapter.get("families", [])) if adapter else [],
                "conversion_direction": conversion_direction,
                "failure": failure,
                "may_retain_pointer": may_retain,
                "may_invoke_callback": may_callback,
                "runtime_requirements": runtime_requirements,
                "logical_effects": logical_effects,
                "argument_rules": argument_rules,
                "return_rule": return_rule,
            }
            if type(size_ordinal) is int:
                edge_record.update({
                    "size_argument": size_ordinal,
                    "source_byte_count": source_byte_count,
                    "max_bytes": adapter.get("max_bytes"),
                })
            edges.append(edge_record)
    return edges


def _call_edge_rules(
    source: dict[str, Any] | None, target_signature: dict[str, Any] | None,
    *, target: str | None, boundary_class: str,
    reviewed: dict[str, Any] | None,
) -> tuple[list[dict[str, Any]] | None, dict[str, Any] | None]:
    if isinstance(reviewed, dict) and "argument_rules" in reviewed:
        return deepcopy(reviewed["argument_rules"]), deepcopy(reviewed["return_rule"])
    if source is None or target_signature is None:
        return None, None

    def rule(source_role: str, target_role: str, *, returned: bool = False) -> dict[str, Any]:
        pointer = source_role == "pointer"
        size = source_role == "size" and target_role == "native_size"
        conversion = (
            "identity64" if pointer else
            "frozen_layout_size" if size and target in COPY_ARGUMENTS else
            "checked_target_size" if size and target in {"malloc", "calloc", "realloc"} else
            "zero_extend32" if size else "none"
        )
        ownership = (
            "released" if pointer and target == "free" else
            "replaced_on_success" if pointer and target == "realloc" else
            "borrowed" if pointer else "none"
        )
        return {
            "source_width": 32,
            "target_width": 64 if target_role in {"data_pointer64", "native_size"} else 32,
            "conversion": conversion,
            "ownership": ownership if not returned else ("borrowed" if pointer else "none"),
            "nullable": pointer,
            "alias": "preserved" if pointer else "none",
        }

    arguments = [
        rule(src, dst)
        for src, dst in zip(source["arguments"], target_signature["arguments"])
    ]
    returned = source["return_role"]
    target_returned = target_signature["return_role"]
    return arguments, (
        rule(returned, target_returned, returned=True)
        if returned not in {None, "void"} and target_returned not in {None, "void"}
        else None
    )


def _target_signature_for_source(
    source: dict[str, Any] | None, *, extend_size: bool = True,
) -> dict[str, Any] | None:
    if source is None:
        return None
    return {
        "arguments": [
            "data_pointer64" if role == "pointer"
            else "native_size" if extend_size and role == "size" else role
            for role in source["arguments"]
        ],
        "return_role": (
            "data_pointer64" if source["return_role"] == "pointer"
            else "native_size" if extend_size and source["return_role"] == "size"
            else source["return_role"]
        ),
    }


def _reachable_function_ids(
    roots: set[str], indexes: dict[str, Any]
) -> set[str]:
    reached = set(roots)
    queue = deque(sorted(roots))
    while queue:
        function_id = queue.popleft()
        for _, target in indexes["direct_calls_by_function"][function_id]:
            callee = indexes["function_by_symbol"].get(target)
            if callee is not None and callee not in reached:
                reached.add(callee)
                queue.append(callee)
    return reached


def _recursive_function_ids(indexes: dict[str, Any]) -> set[str]:
    adjacency: dict[str, set[str]] = defaultdict(set)
    for function_id, calls in indexes["direct_calls_by_function"].items():
        for _, target in calls:
            callee = indexes["function_by_symbol"].get(target)
            if callee is not None:
                adjacency[function_id].add(callee)
    reverse: dict[str, set[str]] = defaultdict(set)
    for function_id, callees in adjacency.items():
        for callee in callees:
            reverse[callee].add(function_id)
    visited: set[str] = set()
    finish_order: list[str] = []
    for root in sorted(indexes["functions_by_id"]):
        if root in visited:
            continue
        visited.add(root)
        work = [(root, iter(sorted(adjacency.get(root, ()))))]
        while work:
            node, neighbors = work[-1]
            try:
                neighbor = next(neighbors)
            except StopIteration:
                work.pop()
                finish_order.append(node)
                continue
            if neighbor not in visited:
                visited.add(neighbor)
                work.append((neighbor, iter(sorted(adjacency.get(neighbor, ())))))
    recursive: set[str] = set()
    assigned: set[str] = set()
    for root in reversed(finish_order):
        if root in assigned:
            continue
        members: list[str] = []
        work = [root]
        assigned.add(root)
        while work:
            node = work.pop()
            members.append(node)
            for neighbor in sorted(reverse.get(node, ()), reverse=True):
                if neighbor not in assigned:
                    assigned.add(neighbor)
                    work.append(neighbor)
        if len(members) > 1 or root in adjacency.get(root, ()):
            recursive.update(members)
    return recursive


def _build_indexes(
    selected: list[str],
    candidates: dict[str, Any],
    layouts: dict[str, Any],
    context: dict[str, Any],
    functions: list[dict[str, Any]],
    call_adapters: Iterable[dict[str, Any]],
) -> dict[str, Any]:
    if not isinstance(candidates, dict) or not isinstance(layouts, dict):
        raise WideDataContractError("layout artifacts must be objects")
    if candidates.get("address_profile") != "wide_data64":
        raise WideDataContractError("layout candidates lack wide_data64 use facts")
    if layouts.get("status") != "frozen":
        raise WideDataContractError("approved layout ledger is not frozen")
    ledger_version = layouts.get("ledger_version")
    if not isinstance(ledger_version, int) or isinstance(ledger_version, bool):
        raise WideDataContractError("approved layout ledger has no integer version")

    functions_by_id = _unique_index(functions, "function_id", "function packet")
    instruction_ids: dict[str, set[int]] = {}
    symbols: dict[str, list[str]] = defaultdict(list)
    for function_id, packet in functions_by_id.items():
        instructions = packet.get("instructions", [])
        if not isinstance(instructions, list):
            raise WideDataContractError(f"{function_id}: instructions must be an array")
        offsets = []
        for instruction in instructions:
            if not isinstance(instruction, dict):
                raise WideDataContractError(f"{function_id}: invalid instruction record")
            try:
                offsets.append(int(instruction["offset"]))
            except (KeyError, TypeError, ValueError) as error:
                raise WideDataContractError(
                    f"{function_id}: instruction offset is invalid"
                ) from error
        if len(offsets) != len(set(offsets)):
            raise WideDataContractError(f"{function_id}: duplicate instruction offset")
        instruction_ids[function_id] = set(offsets)
        symbol = _base_symbol(str(packet.get("symbol", "")))
        if symbol:
            symbols[symbol].append(function_id)
    function_by_symbol = {
        symbol: values[0]
        for symbol, values in symbols.items()
        if len(values) == 1
    }
    direct_calls_by_function: dict[str, list[tuple[int, str | None]]] = {}
    for function_id, packet in functions_by_id.items():
        calls: list[tuple[int, str | None]] = []
        for instruction in packet.get("instructions", []):
            if str(instruction.get("mnemonic", "")).lower().replace(".w", "") != "bl":
                continue
            operands = instruction.get("operands", [])
            target = (
                _base_symbol(str(operands[0].get("label")))
                if operands and isinstance(operands[0], dict)
                and isinstance(operands[0].get("label"), str) else None
            )
            calls.append((int(instruction["offset"]), target))
        direct_calls_by_function[function_id] = sorted(calls)

    candidate_values = candidates.get("object_candidates")
    if not isinstance(candidate_values, list):
        raise WideDataContractError("object_candidates must be an array")
    candidates_by_id = _unique_index(
        candidate_values, "candidate_id", "layout candidate"
    )
    origin_candidate: dict[str, str] = {}
    origin_function: dict[str, str] = {}
    for candidate_id, candidate in candidates_by_id.items():
        function_id = str(candidate.get("function_id", ""))
        if function_id not in functions_by_id:
            raise WideDataContractError(
                f"{candidate_id}: candidate references an unknown function"
            )
        origin = candidate.get("origin")
        origin_id = origin.get("origin_id") if isinstance(origin, dict) else None
        if not isinstance(origin_id, str) or not origin_id:
            raise WideDataContractError(f"{candidate_id}: candidate has no origin ID")
        if origin_id in origin_candidate:
            raise WideDataContractError(f"duplicate candidate origin {origin_id!r}")
        origin_candidate[origin_id] = candidate_id
        origin_function[origin_id] = function_id

    family_values = layouts.get("object_families")
    if not isinstance(family_values, list):
        raise WideDataContractError("object_families must be an array")
    families_by_name = _unique_index(
        family_values, "object_family", "layout family"
    )
    unknown_selected = set(selected) - set(families_by_name)
    if unknown_selected:
        raise WideDataContractError(
            "selected layout family is unknown: " + sorted(unknown_selected)[0]
        )
    unresolved_candidates = layouts.get("unresolved_candidates", [])
    if not isinstance(unresolved_candidates, list):
        raise WideDataContractError("unresolved_candidates must be an array")
    unresolved_set = {str(item) for item in unresolved_candidates}

    candidate_family: dict[str, str] = {}
    for family_name, family in families_by_name.items():
        sources = family.get("source_candidates")
        if not isinstance(sources, list) or not sources:
            raise WideDataContractError(
                f"{family_name}: source_candidates must be a nonempty array"
            )
        if len(sources) != len(set(sources)):
            raise WideDataContractError(f"{family_name}: duplicate source candidate")
        for source in sources:
            if source not in candidates_by_id:
                raise WideDataContractError(
                    f"{family_name}: unknown candidate reference {source!r}"
                )
            if source in unresolved_set:
                raise WideDataContractError(
                    f"{family_name}: candidate is both approved and unresolved"
                )
            if source in candidate_family:
                raise WideDataContractError(
                    f"{source}: candidate belongs to multiple layout families"
                )
            candidate_family[str(source)] = family_name
        _validate_family_references(family_name, family, sources, candidates_by_id)

    selected_candidates = {
        str(candidate_id)
        for family_name in selected
        for candidate_id in families_by_name[family_name]["source_candidates"]
    }
    selected_clusters: dict[str, set[str]] = defaultdict(set)
    for candidate_id in selected_candidates:
        cluster = candidates_by_id[candidate_id].get("cluster_id")
        if cluster is not None:
            selected_clusters[str(cluster)].add(candidate_id)
    clusters = candidates.get("object_clusters", [])
    if not isinstance(clusters, list):
        raise WideDataContractError("object_clusters must be an array")
    clusters_by_id = _unique_index(clusters, "cluster_id", "layout cluster")
    for cluster_id, members in selected_clusters.items():
        cluster = clusters_by_id.get(cluster_id)
        if cluster is None:
            raise WideDataContractError(
                f"selected candidate references unknown cluster {cluster_id!r}"
            )
        expected = {str(item) for item in cluster.get("candidate_ids", [])}
        family_names = {
            candidate_family.get(candidate_id) for candidate_id in expected
        }
        if None in family_names or len(family_names) != 1 or members != expected:
            raise WideDataContractError(
                f"{cluster_id}: selected layout family is not cluster-atomic"
            )

    provenance = candidates.get("provenance")
    if not isinstance(provenance, list):
        raise WideDataContractError("wide provenance must be an array")
    traces_by_function = _unique_index(provenance, "function_id", "wide trace")
    producers_by_origin: dict[str, dict[str, Any]] = {}
    closed_loaded_origins: set[str] = set()
    call_arguments_by_site: dict[tuple[str, int], list[dict[str, Any]]] = defaultdict(list)
    call_returns_by_site: dict[tuple[str, int], dict[str, Any]] = {}
    for trace in traces_by_function.values():
        trace_function = str(trace["function_id"])
        for argument in trace.get("wide_call_arguments", []):
            if isinstance(argument, dict) and type(argument.get("instruction_offset")) is int:
                call_arguments_by_site[(trace_function, argument["instruction_offset"])].append(argument)
        for returned in trace.get("wide_call_returns", []):
            if isinstance(returned, dict) and type(returned.get("instruction_offset")) is int:
                key = (trace_function, returned["instruction_offset"])
                if key in call_returns_by_site:
                    raise WideDataContractError(f"{trace_function}: duplicate call return site")
                call_returns_by_site[key] = returned
        closed_loaded_origins.update(
            loaded for _, loaded in _wide_dominated_pointer_roundtrips(trace)
        )
        for producer in trace.get("wide_producers", []):
            origin = producer.get("origin_id") if isinstance(producer, dict) else None
            if isinstance(origin, str) and origin:
                producers_by_origin[origin] = producer
    missing_traces = {
        str(candidates_by_id[item]["function_id"])
        for item in selected_candidates
    } - set(traces_by_function)
    if missing_traces:
        raise WideDataContractError(
            "selected family has no wide trace for " + sorted(missing_traces)[0]
        )

    prototypes = context.get("known_prototypes", {})
    if not isinstance(prototypes, dict):
        raise WideDataContractError("known_prototypes must be an object")
    adapters_by_target = _normalize_call_adapters(call_adapters, prototypes)
    candidate_family_by_origin = {
        origin: candidate_family[candidate_id]
        for origin, candidate_id in origin_candidate.items()
        if candidate_id in candidate_family
    }
    root_origins = {
        origin
        for origin, candidate_id in origin_candidate.items()
        if candidate_id in selected_candidates
    }
    if not root_origins:
        raise WideDataContractError("selected families have no candidate origins")
    origin_families = {
        origin: {candidate_family_by_origin[origin]}
        for origin in root_origins
    }
    relocations = candidates.get("wide_relocation_sites", [])
    if not isinstance(relocations, list):
        raise WideDataContractError("wide_relocation_sites must be an array")
    _unique_index(relocations, "site_id", "wide relocation")
    return {
        "ledger_version": ledger_version,
        "selected_families": selected,
        "selected_family_set": set(selected),
        "selected_candidates": selected_candidates,
        "functions_by_id": functions_by_id,
        "instruction_ids": instruction_ids,
        "function_by_symbol": function_by_symbol,
        "direct_calls_by_function": direct_calls_by_function,
        "candidates_by_id": candidates_by_id,
        "candidate_by_origin": origin_candidate,
        "candidate_family_by_origin": candidate_family_by_origin,
        "origin_function": origin_function,
        "families_by_name": families_by_name,
        "traces_by_function": traces_by_function,
        "call_arguments_by_site": call_arguments_by_site,
        "call_returns_by_site": call_returns_by_site,
        "producers_by_origin": producers_by_origin,
        "closed_loaded_origins": closed_loaded_origins,
        "prototypes": prototypes,
        "adapters_by_target": adapters_by_target,
        "relocations": relocations,
        "root_origins": root_origins,
        "origin_families": origin_families,
    }


def _unique_index(
    values: Any, key: str, label: str
) -> dict[str, dict[str, Any]]:
    if not isinstance(values, list):
        raise WideDataContractError(f"{label} records must be an array")
    result: dict[str, dict[str, Any]] = {}
    for value in values:
        if not isinstance(value, dict):
            raise WideDataContractError(f"each {label} must be an object")
        identity = value.get(key)
        if not isinstance(identity, str) or not identity:
            raise WideDataContractError(f"{label} has no {key}")
        if identity in result:
            raise WideDataContractError(f"duplicate {label} {identity!r}")
        result[identity] = value
    return result


def _validate_family_references(
    name: str,
    family: dict[str, Any],
    sources: list[str],
    candidates_by_id: dict[str, dict[str, Any]],
) -> None:
    fields = family.get("fields")
    if not isinstance(fields, list):
        raise WideDataContractError(f"{name}: fields must be an array")
    by_offset: dict[int, dict[str, Any]] = {}
    for field in fields:
        if not isinstance(field, dict):
            raise WideDataContractError(f"{name}: invalid field reference")
        try:
            offset = int(field["armv7_offset"])
        except (KeyError, TypeError, ValueError) as error:
            raise WideDataContractError(f"{name}: invalid field offset") from error
        if offset < 0 or offset in by_offset:
            raise WideDataContractError(f"{name}: duplicate or negative field offset")
        role = field.get("role")
        if not isinstance(role, str) or not role:
            raise WideDataContractError(f"{name}: field role is missing")
        by_offset[offset] = field
    observed = {
        int(field["armv7_offset"])
        for source in sources
        for field in candidates_by_id[source].get("fields", [])
    }
    if set(by_offset) != observed:
        raise WideDataContractError(
            f"{name}: frozen field references do not match candidate observations"
        )
    for offset, field in by_offset.items():
        observed_roles = {
            str(candidate_field.get("suggested_role"))
            for source in sources
            for candidate_field in candidates_by_id[source].get("fields", [])
            if int(candidate_field.get("armv7_offset", -1)) == offset
            and candidate_field.get("suggested_role") not in {None, "unknown"}
        }
        if len(observed_roles) > 1 or (
            observed_roles and field.get("role") not in observed_roles
        ):
            raise WideDataContractError(
                f"{name}: field role conflicts with candidate evidence"
            )
    for fact_name, source_name in (
        ("allocation_facts", "allocation_sites"),
        ("copy_facts", "copy_sites"),
        ("stride_facts", "stride_sites"),
    ):
        facts = family.get(fact_name, [])
        if not isinstance(facts, list):
            raise WideDataContractError(f"{name}: {fact_name} must be an array")
        fact_ids = [item.get("site_id") for item in facts if isinstance(item, dict)]
        if len(fact_ids) != len(facts) or len(fact_ids) != len(set(fact_ids)):
            raise WideDataContractError(f"{name}: invalid or duplicate {fact_name}")
        observed_ids = {
            str(item["site_id"])
            for source in sources
            for item in candidates_by_id[source].get(source_name, [])
        }
        if set(fact_ids) != observed_ids:
            raise WideDataContractError(
                f"{name}: incomplete or stale {fact_name} reference"
            )


def _normalize_call_adapters(
    adapters: Iterable[dict[str, Any]], prototypes: dict[str, Any]
) -> dict[str, dict[str, Any]]:
    if isinstance(adapters, (str, bytes, dict)):
        raise WideDataContractError("call_adapters must be an iterable of records")
    result: dict[str, dict[str, Any]] = {}
    identities: set[str] = set()
    for adapter in adapters:
        if not isinstance(adapter, dict):
            raise WideDataContractError("call adapter must be an object")
        adapter_id = adapter.get("adapter_id")
        target = adapter.get("target")
        if not isinstance(adapter_id, str) or not adapter_id:
            raise WideDataContractError("call adapter has no adapter_id")
        if adapter_id in identities:
            raise WideDataContractError(f"duplicate call adapter {adapter_id!r}")
        identities.add(adapter_id)
        if not isinstance(target, str) or not target:
            raise WideDataContractError(f"{adapter_id}: adapter target is missing")
        target = _base_symbol(target)
        if target in result:
            raise WideDataContractError(f"duplicate adapter target {target!r}")
        target_symbol = adapter.get("target_symbol")
        if not isinstance(target_symbol, str) or not target_symbol:
            raise WideDataContractError(f"{adapter_id}: target symbol is missing")
        declared = {key: value for key, value in adapter.items()
                    if key not in {"target", "target_symbol"}}
        try:
            normalized = normalize_wide_call_contract(
                declared, source_symbol=target, target_symbol=target_symbol,
            )
        except InputError as error:
            raise WideDataContractError(str(error)) from error
        if normalized != adapter:
            raise WideDataContractError(f"{adapter_id}: wide adapter is not canonical")
        source = normalized["source_signature"]
        prototype = prototypes.get(target)
        if (not isinstance(prototype, dict)
                or prototype.get("arguments_complete") is not True
                or prototype.get("variadic") is True
                or any(isinstance(item, dict) and item.get("jni_role")
                       for item in prototype.get("arguments", []))
                or not _prototype_matches_signature(
            prototype, source
        )):
            raise WideDataContractError(
                f"{adapter_id}: source signature disagrees with the prototype index"
            )
        result[target] = normalized
    return result


def _normalize_signature(value: Any, adapter_id: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise WideDataContractError(f"{adapter_id}: signature must be an object")
    arguments = value.get("arguments")
    if not isinstance(arguments, list) or not all(
        isinstance(item, str) and item for item in arguments
    ):
        raise WideDataContractError(f"{adapter_id}: signature arguments are invalid")
    return_role = value.get("return_role")
    if return_role is not None and not isinstance(return_role, str):
        raise WideDataContractError(f"{adapter_id}: return role is invalid")
    return {"arguments": list(arguments), "return_role": return_role}


def _prototype_matches_signature(
    prototype: dict[str, Any], signature: dict[str, Any]
) -> bool:
    arguments = prototype.get("arguments", [])
    if not isinstance(arguments, list):
        return False
    roles = [
        item.get("role") if isinstance(item, dict) else None for item in arguments
    ]
    return roles == signature["arguments"] and prototype.get(
        "return_role"
    ) == signature["return_role"]


def _source_records(indexes: dict[str, Any]) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    record_ids: set[str] = set()
    for function_id, trace in sorted(indexes["traces_by_function"].items()):
        if function_id not in indexes["functions_by_id"]:
            raise WideDataContractError(
                f"wide trace references unknown function {function_id!r}"
            )
        for category, use_kind in _TRACE_CATEGORIES:
            values = trace.get(category)
            if not isinstance(values, list):
                raise WideDataContractError(
                    f"{function_id}: trace lacks {category} records"
                )
            for source in values:
                if not isinstance(source, dict):
                    raise WideDataContractError(
                        f"{function_id}: invalid {category} record"
                    )
                site_id = source.get("site_id")
                if not isinstance(site_id, str) or not site_id:
                    raise WideDataContractError(
                        f"{function_id}: {category} record has no site ID"
                    )
                source_function = source.get("function_id")
                if source_function not in {None, function_id}:
                    raise WideDataContractError(
                        f"{site_id}: record function disagrees with its trace"
                    )
                offset = source.get("instruction_offset")
                if offset is not None:
                    try:
                        offset = int(offset)
                    except (TypeError, ValueError) as error:
                        raise WideDataContractError(
                            f"{site_id}: instruction offset is invalid"
                        ) from error
                    if offset not in indexes["instruction_ids"][function_id]:
                        raise WideDataContractError(
                            f"{site_id}: record references an unknown instruction"
                        )
                record_id = f"{category}:{site_id}"
                if record_id in record_ids:
                    raise WideDataContractError(f"duplicate wide site {record_id!r}")
                record_ids.add(record_id)
                records.append(
                    {
                        "record_id": record_id,
                        "site_id": site_id,
                        "function_id": function_id,
                        "instruction_id": (
                            f"{function_id}:instruction:{offset}"
                            if offset is not None
                            else None
                        ),
                        "use_kind": _specific_use_kind(use_kind, source),
                        "operation": _record_operation(source),
                        "origin_ids": _record_origin_ids(category, source),
                        "category": category,
                        "source_record": source,
                    }
                )
    for source in indexes["relocations"]:
        site_id = str(source["site_id"])
        record_id = f"wide_relocation_sites:{site_id}"
        producer = source.get("producer", {})
        origins = {
            str(producer["origin_id"])
            for producer in (producer,)
            if isinstance(producer, dict) and producer.get("origin_id")
        }
        records.append(
            {
                "record_id": record_id,
                "site_id": site_id,
                "function_id": None,
                "instruction_id": None,
                "use_kind": WideUseKind.RELOCATION.value,
                "operation": str(source.get("relocation_type") or "relocation"),
                "origin_ids": origins,
                "category": "wide_relocation_sites",
                "source_record": source,
            }
        )
    return sorted(records, key=lambda item: item["record_id"])


def _specific_use_kind(default: WideUseKind, source: dict[str, Any]) -> str:
    if default is WideUseKind.USE:
        kind = str(source.get("kind", "use"))
        return kind if kind else WideUseKind.USE.value
    return default.value


def _record_operation(source: dict[str, Any]) -> str | None:
    for key in ("operation", "kind", "symbol", "target", "relocation_type"):
        value = source.get(key)
        if isinstance(value, str) and value:
            return value
    return None


def _record_origin_ids(category: str, source: dict[str, Any]) -> set[str]:
    origins: set[str] = set()

    def add(value: Any) -> None:
        if isinstance(value, str) and value:
            origins.add(value)

    def add_fact(value: Any) -> None:
        if not isinstance(value, dict):
            return
        add(value.get("origin_id"))
        add(value.get("source_object_id"))
        for item in value.get("possible_origin_ids", []):
            add(item)

    if category == "wide_producers":
        add(source.get("origin_id"))
        for item in source.get("possible_origin_ids", []):
            add(item)
    elif category in {
        "wide_use_sites",
        "wide_field_accesses",
        "wide_array_accesses",
        "wide_comparisons",
    }:
        add_fact(source.get("origin"))
        add(source.get("object_origin_id"))
        add(source.get("field_origin_id"))
        add(source.get("element_origin_id"))
        add_fact(source.get("other_origin"))
    elif category == "wide_alias_transfers":
        add(source.get("source_origin_id"))
        add(source.get("destination_origin_id"))
    elif category == "wide_call_arguments":
        add(source.get("value_origin_id"))
        add_fact(source.get("value"))
    elif category == "wide_call_returns":
        add(source.get("result_origin_id"))
        for returned in source.get("return_site_facts", []):
            if isinstance(returned, dict):
                add_fact(returned.get("value"))
    elif category == "wide_lifecycle_sites":
        add(source.get("result_origin_id"))
        add(source.get("object_origin_id"))
        add_fact(source.get("old_object"))
        add_fact(source.get("source_pointer"))
    elif category == "wide_copy_uses":
        add(source.get("source_origin_id"))
        add(source.get("destination_origin_id"))
        add_fact(source.get("source"))
        add_fact(source.get("destination"))
    elif category == "wide_storage_escapes":
        add(source.get("value_origin_id"))
        add_fact(source.get("origin"))
        add_fact(source.get("destination_origin"))
    elif category == "wide_join_sites":
        add_fact(source.get("incoming"))
        add_fact(source.get("existing"))
    elif category == "wide_relocation_sites":
        add_fact(source.get("producer"))
    return origins


def _dependency_graph(
    indexes: dict[str, Any], records: list[dict[str, Any]]
) -> tuple[list[dict[str, Any]], dict[str, str]]:
    edges: dict[tuple[str, str, str, str], dict[str, Any]] = {}
    roles: dict[str, str] = {
        origin: WideValueRole.POINTER.value for origin in indexes["root_origins"]
    }

    def connect(kind: str, site_id: str, left: Any, right: Any) -> None:
        if not isinstance(left, str) or not left or not isinstance(right, str) or not right:
            return
        first, second = sorted((left, right))
        key = (kind, site_id, first, second)
        edges[key] = {
            "kind": kind,
            "site_id": site_id,
            "source_origin_id": first,
            "destination_origin_id": second,
        }

    # All candidate origins in one approved family are alternate views of the
    # same frozen object identity.  This is an identity edge; similarity edges
    # from the candidate graph are intentionally ignored.
    for family_name in indexes["selected_families"]:
        sources = indexes["families_by_name"][family_name]["source_candidates"]
        origins = sorted(
            str(indexes["candidates_by_id"][source]["origin"]["origin_id"])
            for source in sources
        )
        for origin in origins:
            roles[origin] = WideValueRole.POINTER.value
        if origins:
            for origin in origins[1:]:
                connect("layout_family_identity", family_name, origins[0], origin)

    for item in records:
        source = item["source_record"]
        category = item["category"]
        site_id = item["site_id"]
        if category == "wide_alias_transfers":
            connect(
                "alias_transfer",
                site_id,
                source.get("source_origin_id"),
                source.get("destination_origin_id"),
            )
        elif category in {"wide_field_accesses", "wide_array_accesses"}:
            object_origin = source.get("object_origin_id")
            produced = source.get("field_origin_id") or source.get("element_origin_id")
            field_role = _field_role_for_access(source, indexes)
            if (
                source.get("direction") == "read"
                and produced
                and field_role in {"pointer", "code_pointer", "pointer_array"}
            ):
                connect("loaded_pointer_value", site_id, object_origin, produced)
                if field_role in {"pointer", "pointer_array"}:
                    roles[str(produced)] = WideValueRole.POINTER.value
                elif field_role == "code_pointer":
                    roles[str(produced)] = WideValueRole.CODE_POINTER.value
        elif category == "wide_call_arguments":
            origin = source.get("value_origin_id")
            target_function = indexes["function_by_symbol"].get(source.get("target"))
            ordinal = source.get("argument_ordinal")
            if origin and target_function and isinstance(ordinal, int):
                destination = f"{target_function}:arg:r{ordinal}"
                connect("direct_call_argument", site_id, origin, destination)
                declared = source.get("declared_role")
                if declared in {"pointer", "code_pointer"}:
                    roles[destination] = declared
        elif category == "wide_call_returns":
            result = source.get("result_origin_id")
            for returned in source.get("return_site_facts", []):
                if not isinstance(returned, dict):
                    continue
                value = returned.get("value")
                origin = value.get("origin_id") if isinstance(value, dict) else None
                connect("direct_call_return", site_id, origin, result)
            if source.get("role") in {"pointer", "code_pointer"} and result:
                roles[str(result)] = str(source["role"])
        elif category == "wide_lifecycle_sites":
            result = source.get("result_origin_id")
            for key in ("old_object", "source_pointer"):
                fact = source.get(key)
                origin = fact.get("origin_id") if isinstance(fact, dict) else None
                connect("allocation_lifecycle", site_id, origin, result)
            if result:
                roles[str(result)] = WideValueRole.POINTER.value
        elif category == "wide_copy_uses":
            connect(
                "copy_dependency",
                site_id,
                source.get("source_origin_id"),
                source.get("destination_origin_id"),
            )
        elif category == "wide_storage_escapes":
            destination = source.get("destination_origin")
            destination_id = (
                destination.get("origin_id")
                if isinstance(destination, dict)
                else None
            )
            connect(
                "stored_pointer_dependency",
                site_id,
                source.get("value_origin_id"),
                destination_id,
            )
        elif category == "wide_producers" and source.get(
            "kind"
        ) == "unresolved":
            for possible in source.get("possible_origin_ids", []):
                connect(
                    "uncertain_producer_dependency",
                    site_id,
                    possible,
                    source.get("origin_id"),
                )
        elif category == "wide_relocation_sites":
            symbol = source.get("symbol")
            relocation_origin = source.get("producer", {}).get("origin_id")
            for record in records:
                producer = record["source_record"]
                if (
                    record["category"] == "wide_producers"
                    and producer.get("symbol") == symbol
                ):
                    connect(
                        "global_relocation_dependency",
                        site_id,
                        producer.get("origin_id"),
                        relocation_origin,
                    )
    for function_id, trace in sorted(indexes["traces_by_function"].items()):
        for stored, loaded in _wide_dominated_pointer_roundtrips(trace):
            connect(
                "stored_loaded_pointer_identity",
                f"{function_id}:roundtrip:{loaded}", stored, loaded,
            )
    return [edges[key] for key in sorted(edges)], roles


def _walk_dependencies(
    roots: set[str],
    initial_families: dict[str, set[str]],
    edges: list[dict[str, Any]],
) -> tuple[set[str], dict[str, set[str]]]:
    neighbors: dict[str, set[str]] = defaultdict(set)
    family_neighbors: dict[str, set[str]] = defaultdict(set)
    identity_kinds = {
        "layout_family_identity", "alias_transfer", "direct_call_argument",
        "direct_call_return", "allocation_lifecycle",
        "uncertain_producer_dependency", "stored_loaded_pointer_identity",
    }
    for edge in edges:
        left = str(edge["source_origin_id"])
        right = str(edge["destination_origin_id"])
        neighbors[left].add(right)
        neighbors[right].add(left)
        if edge["kind"] in identity_kinds:
            family_neighbors[left].add(right)
            family_neighbors[right].add(left)
    active = set(roots)
    families = {origin: set(values) for origin, values in initial_families.items()}
    queue = deque(sorted(roots))
    while queue:
        origin = queue.popleft()
        for neighbor in sorted(neighbors.get(origin, ())):
            if neighbor not in active:
                active.add(neighbor)
                queue.append(neighbor)
        for neighbor in sorted(family_neighbors.get(origin, ())):
            propagated = families.setdefault(neighbor, set())
            before = len(propagated)
            propagated.update(families.get(origin, set()))
            if len(propagated) != before:
                queue.append(neighbor)
    return active, families


def _record_is_active(item: dict[str, Any], active_origins: set[str]) -> bool:
    return bool(item["origin_ids"] & active_origins)


def _role_for_record(item: dict[str, Any], origin_roles: dict[str, str]) -> str:
    roles = {
        origin_roles[origin]
        for origin in item["origin_ids"]
        if origin in origin_roles
    }
    source = item["source_record"]
    declared = source.get("role") or source.get("value_role")
    if declared in {"pointer", "code_pointer", "null", "possible_pointer"}:
        roles.add(str(declared))
    if "pointer" in roles and "code_pointer" in roles:
        return WideValueRole.UNRESOLVED.value
    if "code_pointer" in roles:
        return WideValueRole.CODE_POINTER.value
    if "pointer" in roles:
        return WideValueRole.POINTER.value
    if "null" in roles:
        return WideValueRole.NULL.value
    if "possible_pointer" in roles:
        return WideValueRole.POSSIBLE_POINTER.value
    return WideValueRole.UNRESOLVED.value


def _admission_reason(
    item: dict[str, Any],
    *,
    indexes: dict[str, Any],
    active_origins: set[str],
    origin_roles: dict[str, str],
) -> tuple[str | None, dict[str, Any] | None]:
    source = item["source_record"]
    category = item["category"]
    adapter: dict[str, Any] | None = None

    if any(
        role == "code_pointer"
        for origin, role in origin_roles.items()
        if origin in item["origin_ids"]
    ):
        return "MIXED_CODE_DATA_POINTER", None

    raw_reason = source.get("reason_code")
    reason = _normalize_reason(raw_reason)

    if category == "wide_producers":
        kind = source.get("kind")
        if kind == "loaded_pointer_field_candidate":
            field_role = _field_role_for_producer(source, indexes)
            if field_role == "pointer":
                reason = None
                origin_roles[str(source["origin_id"])] = "pointer"
            elif field_role == "code_pointer":
                reason = "MIXED_CODE_DATA_POINTER"
            else:
                reason = "LAYOUT_FAMILY_INCOMPLETE"
        elif kind == "unresolved" and _nullable_origin_is_closed(
            source, item["function_id"], indexes
        ):
            reason = None
            origin_roles[str(source["origin_id"])] = "pointer"
        elif kind == "argument":
            if source.get("role") == "code_pointer":
                reason = "MIXED_CODE_DATA_POINTER"
            elif source.get("role") != "pointer":
                reason = "UNRESOLVED_POINTER_PRODUCER"
        elif kind in {"allocation", "call_return"} and source.get("role") in {
            None,
            "pointer",
        }:
            reason = None
        elif kind == "address_of_global_candidate":
            reason = "GLOBAL_POINTER_RELOCATION_UNRESOLVED"

    elif category in {"wide_use_sites", "wide_alias_transfers"}:
        kind = source.get("kind")
        if kind == "alias_transfer":
            reason = _interior_bias_reason(source, indexes)
        elif kind in {"field_access", "array_access"}:
            reason = _memory_access_reason(source, indexes)
        elif kind in {"null_comparison", "pointer_equality"}:
            reason = _normalize_reason(source.get("reason_code"))
        elif kind == "call_argument":
            reason, adapter = _call_argument_reason(source, indexes)
        elif kind == "return":
            reason = _return_reason(source, item["function_id"], indexes)
        elif kind == "storage_escape":
            reason = _storage_reason(source, indexes)
        elif kind in {"arithmetic", "array_index"}:
            reason = reason or "POINTER_TRUNCATION_OBSERVABLE"
        elif kind == "pointer_difference":
            reason, _ = _pointer_difference_contract(source, indexes)
        elif kind in {"comparison", "code_address", "unresolved"}:
            reason = reason or "UNRESOLVED_POINTER_USE"
        elif kind not in {None, "use"}:
            reason = reason or "UNRESOLVED_POINTER_USE"
        if source.get("origin", {}).get("kind") == "unresolved_pointer_candidate" and _nullable_origin_is_closed(
            source.get("origin", {}), item["function_id"], indexes
        ):
            if kind in {
                "alias_transfer",
                "field_access",
                "array_access",
                "null_comparison",
                "pointer_equality",
                "call_argument",
                "return",
            }:
                reason = (
                    _memory_access_reason(source, indexes)
                    if kind in {"field_access", "array_access"}
                    else reason if reason not in {"UNRESOLVED_POINTER_PRODUCER"}
                    else None
                )

    elif category in {"wide_field_accesses", "wide_array_accesses"}:
        reason = _memory_access_reason(source, indexes)

    elif category == "wide_call_arguments":
        reason, adapter = _call_argument_reason(source, indexes)

    elif category == "wide_call_returns":
        reason, adapter = _call_return_reason(source, indexes)

    elif category == "wide_lifecycle_sites":
        reason, adapter = _lifecycle_reason(source, indexes)

    elif category == "wide_comparisons":
        kind = source.get("kind")
        if kind in {"null_comparison", "pointer_equality"}:
            reason = _normalize_reason(source.get("reason_code"))
        elif kind == "pointer_bias_arithmetic":
            reason = _interior_bias_reason(source, indexes)
        elif kind == "pointer_difference":
            reason, _ = _pointer_difference_contract(source, indexes)
        else:
            reason = reason or "UNRESOLVED_POINTER_USE"

    elif category == "wide_copy_uses":
        reason = _copy_reason(source, indexes)

    elif category == "wide_storage_escapes":
        reason, adapter = _storage_reason_with_adapter(source, indexes)

    elif category == "wide_stack_sites":
        reason = "SOURCE_STACK_SLOT_UNRESOLVED"

    elif category == "wide_join_sites":
        reason = (
            None
            if source.get("kind") == "nullable_pointer_candidate"
            and _join_is_closed_nullable(source, indexes)
            else reason or "POINTER_ROLE_CONFLICT"
        )

    elif category == "wide_relocation_sites":
        reason = (
            None
            if source.get("target_role") == "data_pointer"
            and source.get("reader_writer_closure") == "closed"
            and source.get("source_width") == 4
            else "GLOBAL_POINTER_RELOCATION_UNRESOLVED"
        )

    if reason not in {None, *_REASON_SET}:
        reason = "UNRESOLVED_POINTER_USE"
    return reason, adapter


def _field_role_for_producer(
    source: dict[str, Any], indexes: dict[str, Any]
) -> str | None:
    object_origin = source.get("object_origin_id")
    family = indexes["candidate_family_by_origin"].get(object_origin)
    if family not in indexes["selected_family_set"]:
        return None
    if ":element:" in str(source.get("origin_id", "")):
        trace = indexes["traces_by_function"].get(source.get("function_id"), {})
        matches = [
            item
            for item in trace.get("wide_array_accesses", [])
            if item.get("instruction_offset") == source.get("instruction_offset")
            and item.get("object_origin_id") == object_origin
        ]
        if len(matches) == 1:
            role = _field_role_for_access(matches[0], indexes)
            return "pointer" if role == "pointer_array" else role
    return _family_field_role(
        indexes["families_by_name"][family], source.get("source_offset")
    )


def _field_role_for_access(
    source: dict[str, Any], indexes: dict[str, Any]
) -> str | None:
    object_origin = source.get("object_origin_id")
    if object_origin is None:
        origin = source.get("origin")
        object_origin = origin.get("origin_id") if isinstance(origin, dict) else None
    family = indexes["candidate_family_by_origin"].get(object_origin)
    if family not in indexes["selected_family_set"]:
        return None
    if source.get("kind") == "array_access" or source.get("index_register"):
        stride = _stride_for_access(indexes["families_by_name"][family], source)
        if stride and stride.get("role") == "record_array":
            return _family_field_role(
                indexes["families_by_name"][family], source.get("source_offset")
            )
        return stride.get("role") if stride else None
    return _family_field_role(
        indexes["families_by_name"][family], source.get("source_offset")
    )


def _family_field_role(family: dict[str, Any], offset: Any) -> str | None:
    try:
        source_offset = int(offset)
    except (TypeError, ValueError):
        return None
    values = [
        str(field.get("role"))
        for field in family.get("fields", [])
        if int(field.get("armv7_offset", -1)) == source_offset
    ]
    return values[0] if len(values) == 1 else None


def _stride_for_access(
    family: dict[str, Any], source: dict[str, Any]
) -> dict[str, Any] | None:
    function_id = source.get("function_id")
    offset = source.get("instruction_offset")
    values = [
        fact
        for fact in family.get("stride_facts", [])
        if fact.get("function_id") == function_id
        and fact.get("site_id", "").endswith(f":{offset}")
    ]
    if len(values) == 1:
        return values[0]
    # Some fixture/provider records use a non-derived site label. Fall back to
    # exact function/stride/width matching, never to instruction position.
    values = [
        fact
        for fact in family.get("stride_facts", [])
        if fact.get("function_id") == function_id
        and fact.get("armv7_stride") == source.get("source_stride")
        and fact.get("access_width") == source.get("access_width")
    ]
    return values[0] if len(values) == 1 else None


def _memory_access_reason(
    source: dict[str, Any], indexes: dict[str, Any]
) -> str | None:
    if source.get("operation") not in {"ldr", "str"}:
        return "UNRESOLVED_POINTER_USE"
    origin = source.get("object_origin_id")
    if origin is None and isinstance(source.get("origin"), dict):
        origin = source["origin"].get("origin_id")
        if source["origin"].get("kind") == "unresolved_pointer_candidate":
            possible = source["origin"].get("possible_origin_ids", [])
            if len(possible) == 1:
                origin = possible[0]
    family_name = indexes["candidate_family_by_origin"].get(origin)
    if family_name not in indexes["selected_family_set"]:
        return "LAYOUT_FAMILY_INCOMPLETE"
    family = indexes["families_by_name"][family_name]
    indexed = source.get("kind") == "array_access" or source.get(
        "index_register"
    ) is not None
    if source.get("writeback"):
        return "UNRESOLVED_POINTER_USE"
    if indexed:
        index_role = _fact_role(source.get("index_fact"))
        if index_role in {"pointer", "code_pointer"}:
            return "POINTER_ROLE_CONFLICT"
        if index_role != "scalar":
            return "UNRESOLVED_POINTER_PRODUCER"
        stride = _stride_for_access(family, source)
        if stride is None or stride.get("role") == "unknown":
            return "LAYOUT_FAMILY_INCOMPLETE"
        if stride.get("role") == "record_array":
            role = _family_field_role(family, source.get("source_offset"))
            if role is None or role in {"unknown", "code_pointer"}:
                return "LAYOUT_FAMILY_INCOMPLETE"
            fields = [field for field in family.get("fields", [])
                      if field.get("armv7_offset") == source.get("source_offset")]
            if len(fields) != 1 or fields[0].get("armv7_width") != source.get("access_width"):
                return "LAYOUT_FAMILY_INCOMPLETE"
        return None
    role = _family_field_role(family, source.get("source_offset"))
    if role is None or role in {"unknown", "code_pointer"}:
        return (
            "MIXED_CODE_DATA_POINTER"
            if role == "code_pointer"
            else "LAYOUT_FAMILY_INCOMPLETE"
        )
    fields = [
        field
        for field in family.get("fields", [])
        if int(field.get("armv7_offset", -1)) == int(source.get("source_offset", -2))
    ]
    observed_widths = {
        int(width)
        for field in fields
        for width in field.get("observed_widths", [])
    }
    width = source.get("access_width")
    if width is not None and observed_widths and int(width) not in observed_widths:
        return "LAYOUT_FAMILY_INCOMPLETE"
    return None


def _interior_bias_reason(
    source: dict[str, Any], indexes: dict[str, Any]
) -> str | None:
    origin = source.get("source_origin_id")
    if origin is None and isinstance(source.get("origin"), dict):
        origin = source["origin"].get("origin_id")
    family_name = indexes["candidate_family_by_origin"].get(origin)
    if family_name is None:
        reached = indexes.get("active_origin_families", {}).get(origin, ())
        if len(reached) == 1:
            family_name = next(iter(reached))
    bias = source.get("constant_bias", source.get("bias", source.get("constant", 0)))
    if bias == 0:
        return None
    if family_name not in indexes["selected_family_set"]:
        return "LAYOUT_FAMILY_INCOMPLETE"
    family = indexes["families_by_name"][family_name]
    size = family.get("armv7_size")
    if isinstance(size, bool) or not isinstance(size, int) or size <= 0:
        return "LAYOUT_FAMILY_INCOMPLETE"
    if isinstance(bias, bool) or not isinstance(bias, int) or not 0 <= bias < size:
        return "POINTER_TRUNCATION_OBSERVABLE"
    if indexes["ledger_version"] == 3:
        try:
            map_wide_source_offset(family, bias)
        except ProviderError:
            return "POINTER_TRUNCATION_OBSERVABLE"
    return None


def _pointer_difference_contract(
    source: dict[str, Any], indexes: dict[str, Any]
) -> tuple[str | None, dict[str, Any] | None]:
    """Prove one live object and an exact source/target element equation."""
    operands = source.get("operands")
    if (source.get("operation") != "sub"
            or not source.get("same_static_origin_candidate")
            or not isinstance(operands, list) or len(operands) != 3):
        return "UNRESOLVED_POINTER_USE", None
    left = operands[1].get("fact") if isinstance(operands[1], dict) else None
    right = operands[2].get("fact") if isinstance(operands[2], dict) else None
    if not isinstance(left, dict) or not isinstance(right, dict):
        return "UNRESOLVED_POINTER_USE", None
    origin = left.get("origin_id")
    if (not isinstance(origin, str) or not origin
            or right.get("origin_id") != origin
            or left.get("kind") not in {"argument", "allocation", "call_return"}
            or right.get("kind") != left.get("kind")):
        return "UNRESOLVED_POINTER_USE", None
    producer = indexes["producers_by_origin"].get(origin)
    function_id = source.get("function_id")
    if (not isinstance(producer, dict)
            or producer.get("kind") != left["kind"]
            or producer.get("function_id") != function_id):
        return "UNRESOLVED_POINTER_USE", None
    packet = indexes["functions_by_id"].get(function_id)
    if not isinstance(packet, dict):
        return "UNRESOLVED_POINTER_USE", None
    offset = source.get("instruction_offset")
    if type(offset) is not int:
        return "UNRESOLVED_POINTER_USE", None
    cache = indexes.setdefault("pointer_difference_cfg", {})
    if function_id not in cache:
        instructions = sorted(packet.get("instructions", []), key=lambda item: int(item["offset"]))
        if not instructions:
            return "UNRESOLVED_POINTER_USE", None
        blocks, successors = _build_blocks(instructions)
        indegree = {block: 0 for block in blocks}
        for following in successors.values():
            for block in following:
                indegree[block] += 1
        queue = deque(sorted(block for block, degree in indegree.items() if degree == 0))
        visited = 0
        while queue:
            block = queue.popleft()
            visited += 1
            for following in successors[block]:
                indegree[following] -= 1
                if indegree[following] == 0:
                    queue.append(following)
        cache[function_id] = {
            "acyclic": visited == len(blocks),
            "call_offsets": sorted(
                int(item["offset"]) for item in instructions
                if str(item.get("mnemonic", "")).lower().replace(".w", "")
                in {"bl", "blx"}
            ),
        }
    if not cache[function_id]["acyclic"]:
        return "UNRESOLVED_POINTER_USE", None
    producer_offset = producer.get("instruction_offset")
    if producer_offset is not None and (
        type(producer_offset) is not int or producer_offset >= offset
    ):
        return "UNRESOLVED_POINTER_USE", None
    start = -1 if producer_offset is None else producer_offset
    if any(start < call < offset for call in cache[function_id]["call_offsets"]):
        return "UNRESOLVED_POINTER_USE", None
    family_name = indexes["candidate_family_by_origin"].get(origin)
    if family_name is None:
        reached = indexes.get("active_origin_families", {}).get(origin, ())
        if len(reached) == 1:
            family_name = next(iter(reached))
    if family_name not in indexes["selected_family_set"]:
        return "LAYOUT_FAMILY_INCOMPLETE", None
    family = indexes["families_by_name"][family_name]
    if indexes["ledger_version"] != 3:
        return "LAYOUT_FAMILY_INCOMPLETE", None
    if family["outcome"] == "opaque":
        source_stride = target_stride = 1
    elif family["outcome"] == "wide_data64":
        strides = family.get("stride_facts", [])
        if strides:
            pairs = {(item["armv7_stride"], item["aarch64_stride"])
                     for item in strides}
            if len(pairs) != 1:
                return "LAYOUT_FAMILY_INCOMPLETE", None
            source_stride, target_stride = next(iter(pairs))
        else:
            source_stride = family.get("armv7_size")
            target_stride = family.get("aarch64_size")
    else:
        return "LAYOUT_FAMILY_INCOMPLETE", None
    if (type(source_stride) is not int or type(target_stride) is not int
            or source_stride <= 0 or target_stride <= 0):
        return "LAYOUT_FAMILY_INCOMPLETE", None
    left_bias, right_bias = left.get("bias", 0), right.get("bias", 0)
    if (type(left_bias) is not int or type(right_bias) is not int
            or left_bias % source_stride or right_bias % source_stride):
        return "POINTER_TRUNCATION_OBSERVABLE", None
    try:
        left_target = map_wide_source_offset(family, left_bias)
        right_target = map_wide_source_offset(family, right_bias)
    except ProviderError:
        return "POINTER_TRUNCATION_OBSERVABLE", None
    target_difference = left_target - right_target
    source_difference = left_bias - right_bias
    if (target_difference % target_stride
            or target_difference // target_stride
            != source_difference // source_stride):
        return "POINTER_TRUNCATION_OBSERVABLE", None
    return None, {
        "family": family_name,
        "source_stride": source_stride,
        "target_stride": target_stride,
        "left_bias": left_bias,
        "right_bias": right_bias,
        "same_live_object_proof": "one_origin_acyclic_no_intervening_call",
    }


def _call_argument_reason(
    source: dict[str, Any], indexes: dict[str, Any]
) -> tuple[str | None, dict[str, Any] | None]:
    target = source.get("target")
    if not isinstance(target, str) or not target:
        return "INDIRECT_CALL_TARGET_UNRESOLVED", None
    target = _base_symbol(target)
    if source.get("declared_role") == "code_pointer" or source.get(
        "value_role"
    ) == "code_pointer":
        return "MIXED_CODE_DATA_POINTER", None
    ordinal = source.get("argument_ordinal")
    prototype = indexes["prototypes"].get(target)
    if not isinstance(ordinal, int) or not isinstance(prototype, dict):
        return "CALL_LAYOUT_CONTRACT_MISSING", None
    arguments = prototype.get("arguments", [])
    if ordinal >= len(arguments) or not isinstance(arguments[ordinal], dict):
        return "CALL_LAYOUT_CONTRACT_MISSING", None
    if arguments[ordinal].get("role") != "pointer":
        return "POINTER_ROLE_CONFLICT", None
    raw_reason = _normalize_reason(source.get("reason_code"))
    if raw_reason == "UNRESOLVED_POINTER_PRODUCER":
        value = source.get("value")
        origin = value.get("origin_id") if isinstance(value, dict) else None
        producer = indexes["producers_by_origin"].get(origin)
        if (
            not isinstance(producer, dict)
            or producer.get("kind") != "loaded_pointer_field_candidate"
            or origin not in indexes["closed_loaded_origins"]
            or _field_role_for_producer(producer, indexes) != "pointer"
        ):
            return raw_reason, None
    elif raw_reason is not None:
        return raw_reason, None
    if target in indexes["function_by_symbol"]:
        return None, None
    if _copy_call_closed(source.get("function_id"), source.get("instruction_offset"), target, indexes):
        return None, None
    adapter = _adapter_for_target(target, indexes)
    if adapter is None:
        return "CALL_LAYOUT_CONTRACT_MISSING", None
    origin = source.get("value_origin_id")
    families = indexes["active_origin_families"].get(origin, set())
    if "runtime_symbol" not in adapter and families and not families <= set(adapter["families"]):
        return "LAYOUT_FAMILY_INCOMPLETE", None
    if (source.get("value_role") == "null"
            and "argument_rules" in adapter
            and not adapter["argument_rules"][ordinal]["nullable"]):
        return "CALL_LAYOUT_CONTRACT_MISSING", None
    return None, adapter


def _call_return_reason(
    source: dict[str, Any], indexes: dict[str, Any]
) -> tuple[str | None, dict[str, Any] | None]:
    target = source.get("target")
    if not isinstance(target, str) or not target:
        return "INDIRECT_CALL_TARGET_UNRESOLVED", None
    target = _base_symbol(target)
    if source.get("role") == "code_pointer":
        return "MIXED_CODE_DATA_POINTER", None
    if source.get("role") != "pointer":
        # Scalar/void call returns do not participate merely because another
        # pointer argument at the call site is active.
        return None, None
    prototype = indexes["prototypes"].get(target)
    if not isinstance(prototype, dict) or prototype.get("return_role") != "pointer":
        return "CALL_LAYOUT_CONTRACT_MISSING", None
    if target in indexes["function_by_symbol"]:
        returned = source.get("return_site_facts", [])
        if not returned:
            return "UNRESOLVED_POINTER_PRODUCER", None
        return _normalize_reason(source.get("reason_code")), None
    if _copy_call_closed(source.get("function_id"), source.get("instruction_offset"), target, indexes):
        return None, None
    adapter = _adapter_for_target(target, indexes)
    if adapter is None:
        return "CALL_LAYOUT_CONTRACT_MISSING", None
    families = indexes["active_origin_families"].get(source.get("result_origin_id"), set())
    if "runtime_symbol" not in adapter and families and not families <= set(adapter["families"]):
        return "LAYOUT_FAMILY_INCOMPLETE", None
    return None, adapter


def _lifecycle_reason(
    source: dict[str, Any], indexes: dict[str, Any]
) -> tuple[str | None, dict[str, Any] | None]:
    symbol = source.get("symbol")
    if not isinstance(symbol, str):
        return "CALL_LAYOUT_CONTRACT_MISSING", None
    symbol = _base_symbol(symbol)
    operation = source.get("operation")
    if operation in {"allocate", "resize"}:
        sizes = source.get("source_size_arguments", [])
        if not isinstance(sizes, list) or not sizes or any(
            item is None or _fact_role(item) in {"pointer", "code_pointer"}
            for item in sizes
        ):
            return "LAYOUT_FAMILY_INCOMPLETE", None
    pointer = (
        source.get("old_object") if operation == "resize"
        else source.get("source_pointer")
    )
    if operation in {"deallocate", "resize"} and pointer is None:
        return "UNRESOLVED_POINTER_PRODUCER", None
    adapter = _adapter_for_target(symbol, indexes)
    if adapter is None:
        return "CALL_LAYOUT_CONTRACT_MISSING", None
    return None, adapter


def _return_reason(
    source: dict[str, Any], function_id: str, indexes: dict[str, Any]
) -> str | None:
    packet = indexes["functions_by_id"][function_id]
    prototype = indexes["prototypes"].get(_base_symbol(str(packet.get("symbol", ""))))
    if not isinstance(prototype, dict) or prototype.get("return_role") != "pointer":
        return "CALL_LAYOUT_CONTRACT_MISSING"
    if source.get("role") == "code_pointer":
        return "MIXED_CODE_DATA_POINTER"
    return None


def _storage_reason(
    source: dict[str, Any], indexes: dict[str, Any]
) -> str | None:
    reason, _ = _storage_reason_with_adapter(source, indexes)
    return reason


def _storage_reason_with_adapter(
    source: dict[str, Any], indexes: dict[str, Any]
) -> tuple[str | None, dict[str, Any] | None]:
    destination = source.get("destination_kind")
    if destination == "known_field":
        if source.get("operation") != "str":
            return "UNRESOLVED_POINTER_USE", None
        destination_origin = source.get("destination_origin")
        origin = (
            destination_origin.get("origin_id")
            if isinstance(destination_origin, dict)
            else None
        )
        family_name = indexes["candidate_family_by_origin"].get(origin)
        if family_name not in indexes["selected_family_set"]:
            return "LAYOUT_FAMILY_INCOMPLETE", None
        if source.get("index_register") is not None:
            if source.get("writeback"):
                return "UNRESOLVED_POINTER_USE", None
            index_role = _fact_role(source.get("index_fact"))
            if index_role in {"pointer", "code_pointer"}:
                return "POINTER_ROLE_CONFLICT", None
            if index_role != "scalar":
                return "UNRESOLVED_POINTER_PRODUCER", None
            stride = _stride_for_access(
                indexes["families_by_name"][family_name], source
            )
            if stride is None:
                return "LAYOUT_FAMILY_INCOMPLETE", None
            if stride.get("role") == "record_array":
                field_role = _family_field_role(
                    indexes["families_by_name"][family_name],
                    source.get("source_offset"),
                )
                if field_role == "pointer":
                    return None, None
            if stride.get("role") != "pointer_array":
                return "LAYOUT_FAMILY_INCOMPLETE", None
            return None, None
        role = _family_field_role(
            indexes["families_by_name"][family_name], source.get("source_offset")
        )
        if role == "code_pointer":
            return "MIXED_CODE_DATA_POINTER", None
        return (
            (None, None)
            if role == "pointer"
            else ("LAYOUT_FAMILY_INCOMPLETE", None)
        )
    if destination in {"internal_call", "return"}:
        return None, None
    if destination == "external_call":
        target = source.get("target")
        if _copy_call_closed(source.get("function_id"), source.get("instruction_offset"), target, indexes):
            return None, None
        adapter = (
            _adapter_for_target(_base_symbol(target), indexes)
            if isinstance(target, str)
            else None
        )
        return (
            (None, adapter)
            if adapter is not None
            else ("CALL_LAYOUT_CONTRACT_MISSING", None)
        )
    if destination in {"known_global", "global"}:
        return "GLOBAL_POINTER_RELOCATION_UNRESOLVED", None
    if destination in {"source_stack_slot", "stack"}:
        return "SOURCE_STACK_SLOT_UNRESOLVED", None
    if destination in {"integer"}:
        return "POINTER_TRUNCATION_OBSERVABLE", None
    return "POINTER_ESCAPE_OPAQUE", None


def _copy_reason(source: dict[str, Any], indexes: dict[str, Any]) -> str | None:
    target = source.get("operation")
    if target not in {"memcpy", "memmove", "bcopy"}:
        return "LAYOUT_COPY_UNSUPPORTED"
    if source.get("byte_count") is None:
        return "LAYOUT_COPY_UNSUPPORTED"
    if _fact_role(source.get("byte_count")) in {"pointer", "code_pointer"}:
        return "POINTER_ROLE_CONFLICT"
    source_family = indexes["candidate_family_by_origin"].get(source.get("source_origin_id"))
    destination_family = indexes["candidate_family_by_origin"].get(source.get("destination_origin_id"))
    if source_family is None or source_family != destination_family:
        return "LAYOUT_COPY_UNSUPPORTED"
    family = indexes["families_by_name"].get(source_family)
    if family is None or family.get("outcome") not in {"opaque", "wide_data64"}:
        return "LAYOUT_COPY_UNSUPPORTED"
    site_id = source.get("site_id")
    facts = [fact for fact in family.get("copy_facts", []) if fact.get("site_id") == site_id]
    if len(facts) != 1 or facts[0].get("source_family") != source_family or facts[0].get("destination_family") != source_family:
        return "LAYOUT_COPY_UNSUPPORTED"
    count = source["byte_count"]
    source_size = count.get("value") if isinstance(count, dict) and count.get("kind") == "constant" else None
    if (type(source_size) is not int or not 0 <= source_size <= 0xffffffff
            or source_size != facts[0].get("element_count_provenance", {}).get("source_size")
            or source_size != family["armv7_size"] * facts[0]["target_size_expression"]["element_count"]):
        return "LAYOUT_COPY_UNSUPPORTED"
    return None


def _copy_call_closed(function_id: Any, offset: Any, target: Any,
                      indexes: dict[str, Any]) -> bool:
    if target not in {"memcpy", "memmove", "bcopy"} or not isinstance(function_id, str) or type(offset) is not int:
        return False
    prototype = indexes["prototypes"].get(target)
    if not isinstance(prototype, dict) or prototype.get("arguments_complete") is not True or prototype.get("variadic"):
        return False
    expected = ["pointer", "pointer", "size"]
    actual = [item.get("role") if isinstance(item, dict) else None
              for item in prototype.get("arguments", [])]
    if actual != expected or prototype.get("return_role") != (None if target == "bcopy" else "pointer"):
        return False
    trace = indexes["traces_by_function"].get(function_id, {})
    matches = [site for site in trace.get("wide_copy_uses", [])
               if site.get("instruction_offset") == offset and site.get("operation") == target]
    return len(matches) == 1 and _copy_reason(matches[0], indexes) is None


def _nullable_origin_is_closed(
    source: dict[str, Any], function_id: str, indexes: dict[str, Any]
) -> bool:
    possible = source.get("possible_origin_ids", [])
    if not isinstance(possible, list) or len(set(possible)) != 1:
        return False
    origin = str(possible[0])
    if indexes["candidate_family_by_origin"].get(origin) not in indexes[
        "selected_family_set"
    ]:
        return False
    offset = source.get("producer_offset")
    trace = indexes["traces_by_function"].get(function_id, {})
    return any(
        item.get("instruction_offset") == offset
        and item.get("kind") == "nullable_pointer_candidate"
        and _join_is_closed_nullable(item, indexes)
        for item in trace.get("wide_join_sites", [])
    )


def _join_is_closed_nullable(
    source: dict[str, Any], indexes: dict[str, Any]
) -> bool:
    facts = (source.get("incoming"), source.get("existing"))
    pointer_origins = {
        fact.get("origin_id")
        for fact in facts
        if isinstance(fact, dict) and _fact_role(fact) == "pointer"
    }
    zero_count = sum(
        isinstance(fact, dict)
        and fact.get("kind") == "constant"
        and fact.get("value") == 0
        for fact in facts
    )
    return (
        len(pointer_origins) == 1
        and zero_count == 1
        and indexes["candidate_family_by_origin"].get(next(iter(pointer_origins)))
        in indexes["selected_family_set"]
    )


def _adapter_for_target(
    target: str, indexes: dict[str, Any]
) -> dict[str, Any] | None:
    if (target.startswith("Java_") or target.startswith("JNI")
            or target.startswith("JNIEnv_")
            or target in {"mproj_bridge", "dynarmic_dispatch"}):
        return None
    declared = indexes["adapters_by_target"].get(target)
    if declared is not None:
        families = declared["families"]
        if not set(families) <= indexes["selected_family_set"]:
            return None
        boundary_class = declared["boundary_class"]
        if boundary_class == "native_pointer_only" and all(
            indexes["families_by_name"][name].get("outcome") == "opaque"
            for name in families
        ):
            return deepcopy(declared)
        if boundary_class == "native_layout_adapter" and all(
            indexes["families_by_name"][name].get("outcome") == "wide_data64"
            for name in families
        ) and declared["size_argument"] is None and all(
            indexes["families_by_name"][name].get("armv7_size") == declared["max_bytes"]
            for name in families
        ):
            return deepcopy(declared)
        return None
    supported_runtime_calls = {"malloc", "calloc", "realloc", "free"}
    if target not in supported_runtime_calls:
        return None
    prototype = indexes["prototypes"].get(target)
    if not isinstance(prototype, dict):
        return None
    source_arguments = [
        str(item.get("role"))
        for item in prototype.get("arguments", [])
        if isinstance(item, dict)
    ]
    if len(source_arguments) != len(prototype.get("arguments", [])):
        return None
    target_arguments = [
        "native_size" if role == "size" else "data_pointer64" if role == "pointer" else role
        for role in source_arguments
    ]
    runtime = wide_runtime_call_contracts(indexes["selected_families"])
    runtime_call = runtime["calls"][target]
    return {
        "adapter_id": f"armport.wide_data64.{target}",
        "target": target,
        "runtime_symbol": runtime_call["runtime_symbol"],
        "runtime_contract_id": runtime["contract_id"],
        "adapter_kind": (
            "required_wide_allocator_contract"
            if target in ALLOCATOR_SIZE_ARGUMENTS
            else "required_wide_deallocator_contract"
        ),
        "source_signature": {
            "arguments": source_arguments,
            "return_role": prototype.get("return_role"),
        },
        "target_signature": {
            "arguments": target_arguments,
            "return_role": (
                "data_pointer64"
                if prototype.get("return_role") == "pointer"
                else prototype.get("return_role")
            ),
        },
        "pointer_layout_conversion": (
            "allocator_result_and_source_size_extension"
            if target in ALLOCATOR_SIZE_ARGUMENTS
            else "data_pointer64_argument"
        ),
    }


def _adapter_for_source_record(
    source: dict[str, Any], *, indexes: dict[str, Any]
) -> dict[str, Any] | None:
    target = source.get("target") or source.get("symbol")
    if not isinstance(target, str):
        return None
    return _adapter_for_target(_base_symbol(target), indexes)


def _family_reference(
    family: dict[str, Any], indexes: dict[str, Any]
) -> dict[str, Any]:
    return {
        "object_family": str(family["object_family"]),
        "ledger_version": indexes["ledger_version"],
        "source_candidates": sorted(str(item) for item in family["source_candidates"]),
        "field_references": [
            {
                "armv7_offset": int(field["armv7_offset"]),
                "role": str(field["role"]),
            }
            for field in sorted(
                family.get("fields", []),
                key=lambda item: int(item["armv7_offset"]),
            )
        ],
        "allocation_site_ids": sorted(
            str(item["site_id"]) for item in family.get("allocation_facts", [])
        ),
        "copy_site_ids": sorted(
            str(item["site_id"]) for item in family.get("copy_facts", [])
        ),
        "stride_site_ids": sorted(
            str(item["site_id"]) for item in family.get("stride_facts", [])
        ),
    }


def _normalize_reason(value: Any) -> str | None:
    if value is None:
        return None
    reason = _INTERNAL_REASON_MAP.get(str(value), str(value))
    return reason if reason in _REASON_SET else "UNRESOLVED_POINTER_USE"


def _fact_role(value: Any) -> str:
    if not isinstance(value, dict):
        return "unresolved"
    role = value.get("role")
    if role in {"pointer", "code_pointer"}:
        return str(role)
    if isinstance(role, str) and role not in {"unresolved", "unknown"}:
        return "scalar"
    if value.get("kind") in {"allocation", "call_return"}:
        return "pointer"
    if value.get("kind") == "constant" and value.get("value") == 0:
        return "null"
    return "scalar" if value.get("kind") in {"constant", "size"} else "unresolved"


def _unique_unresolved(values: list[dict[str, Any]]) -> list[dict[str, Any]]:
    unique = {
        (
            str(item.get("function_id")),
            str(item["site_id"]),
            str(item["reason_code"]),
        ): item
        for item in values
    }
    return [
        unique[key]
        for key in sorted(
            unique,
            key=lambda item: (
                _reason_sort_key(item[2]),
                item[0],
                item[1],
            ),
        )
    ]


def _reason_sort_key(reason: str) -> tuple[int, str]:
    return (_REASON_ORDER.get(reason, len(_REASON_ORDER)), reason)


def _reason_gate(reason: str) -> str:
    if reason in {"LAYOUT_FAMILY_INCOMPLETE", "LAYOUT_COPY_UNSUPPORTED"}:
        return "layout_closure"
    if reason in {"UNRESOLVED_POINTER_PRODUCER", "POINTER_ROLE_CONFLICT"}:
        return "role_closure"
    if reason in {
        "CALL_LAYOUT_CONTRACT_MISSING",
        "INDIRECT_CALL_TARGET_UNRESOLVED",
    }:
        return "call_closure"
    if reason == "GLOBAL_POINTER_RELOCATION_UNRESOLVED":
        return "relocation_closure"
    if reason == "SOURCE_STACK_SLOT_UNRESOLVED":
        return "stack_closure"
    if reason == "POINTER_ESCAPE_OPAQUE":
        return "escape_closure"
    return "use_closure"


def _reason_label(reason: str) -> str:
    return {
        "UNRESOLVED_POINTER_PRODUCER": "pointer producer cannot be typed",
        "UNRESOLVED_POINTER_USE": "pointer consumer has no admitted semantic rule",
        "POINTER_ROLE_CONFLICT": "value is required to have conflicting roles",
        "POINTER_TRUNCATION_OBSERVABLE": "source representation can be observed",
        "INDIRECT_CALL_TARGET_UNRESOLVED": "complete call target set is unknown",
        "POINTER_ESCAPE_OPAQUE": "pointer escapes to an opaque boundary",
        "LAYOUT_FAMILY_INCOMPLETE": "required frozen layout fact is absent",
        "CALL_LAYOUT_CONTRACT_MISSING": "call boundary lacks a matching contract",
        "GLOBAL_POINTER_RELOCATION_UNRESOLVED": "global relocation closure is incomplete",
        "SOURCE_STACK_SLOT_UNRESOLVED": "source stack slot has no target mapping",
        "MIXED_CODE_DATA_POINTER": "value mixes code and data pointer roles",
        "LAYOUT_COPY_UNSUPPORTED": "copy lacks one exact whole-object layout contract",
    }[reason]


def _base_symbol(value: str) -> str:
    return value.split("@", 1)[0]


__all__ = [
    "WIDE_DATA_PLAN_SCHEMA_VERSION",
    "WIDE_DATA_REASON_CODES",
    "WideDataContractError",
    "WideDataPlan",
    "WideUseKind",
    "WideValueRole",
    "build_wide_data_plan",
    "validate_wide_data_plan",
    "wide_plan_for_function",
]

"""Deterministic function lanes and source-free layout evidence."""

from __future__ import annotations

from collections import defaultdict
from pathlib import Path
from typing import Any

from .abi import import_lowerings_for
from .context import build_signature_context
from .io import read_json
from .models import FunctionPacket, SCHEMA_VERSION
from .provenance import trace_module_provenance

_ALLOCATORS = {
    "malloc",
    "calloc",
    "realloc",
    "aligned_alloc",
    "memalign",
    "_Znwj",
    "_Znaj",
    "_ZnwjRKSt9nothrow_t",
    "_ZnajRKSt9nothrow_t",
}
_STRUCTURE_COPIES = {
    "memcpy",
    "memmove",
    "bcopy",
    "__memcpy_chk",
    "__memmove_chk",
    "__aeabi_memcpy",
    "__aeabi_memcpy4",
    "__aeabi_memcpy8",
    "__aeabi_memmove",
    "__aeabi_memmove4",
    "__aeabi_memmove8",
}
_EXCEPTION_SYMBOL_PARTS = {
    "__cxa_throw",
    "__cxa_begin_catch",
    "__cxa_end_catch",
    "__gxx_personality",
    "_Unwind_",
}


def load_prototypes(path: Path | None) -> dict[str, Any]:
    if path is None:
        return {"functions": {}}
    value = read_json(path)
    functions = value.get("functions", {})
    if not isinstance(functions, dict):
        raise ValueError("prototype file 'functions' must be an object")
    if not all(isinstance(name, str) for name in functions):
        raise ValueError("prototype function names must be strings")
    return value


def analyze_functions(
    raw_packets: list[dict[str, Any]],
    *,
    prototypes: dict[str, Any] | None = None,
    inventory: dict[str, Any] | None = None,
    max_instructions: int = 1500,
) -> tuple[list[dict[str, Any]], dict[str, Any], dict[str, Any]]:
    """Classify packets and produce one evidence-backed module layout graph."""

    packets = [FunctionPacket.from_dict(item) for item in raw_packets]
    known, signature_evidence = build_signature_context(
        raw_packets,
        inventory=inventory,
        user_prototypes=prototypes,
    )
    traces, inferred_prototypes = trace_module_provenance(packets, known)
    known.update(inferred_prototypes)
    for packet in packets:
        packet.has_variadic_call = any(
            bool(known.get(_base_symbol(call), {}).get("variadic"))
            for call in packet.calls
        )
        packet.classification = _classify(
            packet,
            traces[packet.function_id],
            max_instructions=max_instructions,
        )

    candidates = _build_layout_candidates(packets, traces)
    clusters, evidence_edges = _cluster_object_candidates(
        packets, candidates, traces
    )
    cluster_by_candidate = {
        candidate_id: cluster["cluster_id"]
        for cluster in clusters
        for candidate_id in cluster["candidate_ids"]
    }
    for candidate in candidates:
        candidate["cluster_id"] = cluster_by_candidate[candidate["candidate_id"]]

    lane_counts: dict[str, int] = defaultdict(int)
    for packet in packets:
        lane_counts[packet.classification["lane"]] += 1

    context = {
        "schema_version": SCHEMA_VERSION,
        "module_ids": sorted({packet.module_id for packet in packets}),
        "lane_counts": dict(sorted(lane_counts.items())),
        "known_prototypes": known,
        "signature_evidence": signature_evidence,
        "inferred_internal_prototypes": inferred_prototypes,
        "call_graph": {
            packet.function_id: packet.calls for packet in packets if packet.calls
        },
        "global_users": _global_users(packets),
        "layout_clusters": clusters,
        "provenance_summary": {
            function_id: {
                key: len(value)
                for key, value in trace.items()
                if isinstance(value, list) and value
            }
            for function_id, trace in sorted(traces.items())
            if any(isinstance(value, list) and value for value in trace.values())
        },
        "unsupported_functions": [
            {
                "function_id": packet.function_id,
                "reasons": packet.classification["reasons"],
            }
            for packet in packets
            if packet.classification["lane"] == "unsupported"
        ],
    }
    inventory_imports = {
        _base_symbol(str(item["name"]))
        for item in (
            inventory.get("symbols", {}).get("imports", [])
            + inventory.get("symbols", {}).get("undefined", [])
        )
    } if inventory else set()
    context["import_lowerings"] = import_lowerings_for(inventory_imports)
    layout_document = {
        "schema_version": SCHEMA_VERSION,
        "status": "candidates",
        "object_candidates": candidates,
        "object_clusters": clusters,
        "evidence_edges": evidence_edges,
        "provenance": [
            traces[function_id] for function_id in sorted(traces)
            if candidates and any(
                item["function_id"] == function_id for item in candidates
            )
        ],
        "rules": {
            "roles": [
                "pointer",
                "code_pointer",
                "size",
                "signed_integer",
                "unsigned_integer",
                "floating_point",
                "opaque_bytes",
                "unknown",
            ],
            "require_consistent_offsets": True,
            "freeze_cluster_as_one_family": True,
            "freeze_size_copy_stride_with_fields": True,
            "unknown_fields_must_remain_unknown": True,
            "unsupported_operations_kill_facts": True,
        },
    }
    return [packet.to_dict() for packet in packets], context, layout_document


def _classify(
    packet: FunctionPacket,
    trace: dict[str, Any],
    *,
    max_instructions: int,
) -> dict[str, Any]:
    unsupported: list[str] = []
    if packet.decode_confidence != 1.0:
        unsupported.append("decode confidence is not exact")
    if packet.has_switch:
        unsupported.append("unresolved switch or jump-table dispatch")
    if packet.has_indirect_control_flow:
        unsupported.append("unresolved indirect control flow")
    if packet.has_variadic_call:
        unsupported.append("variadic call without a closed lowering contract")
    if packet.has_simd:
        unsupported.append("SIMD translation is outside the MVP lane")
    if len(packet.instructions) > max_instructions:
        unsupported.append(
            f"function has {len(packet.instructions)} instructions; limit is "
            f"{max_instructions}"
        )
    if any(
        part in call
        for call in packet.calls
        for part in _EXCEPTION_SYMBOL_PARTS
    ):
        unsupported.append("C++ exception machinery")
    if unsupported:
        return {
            "lane": "unsupported",
            "reasons": unsupported,
            "layout_sensitive": False,
        }

    context_reasons: list[str] = []
    normalized_calls = {_base_symbol(call) for call in packet.calls}
    if normalized_calls & _ALLOCATORS:
        context_reasons.append("allocation or reallocation")
    if normalized_calls & _STRUCTURE_COPIES:
        context_reasons.append("probable structure-sized memory copy")
    if packet.symbol.startswith(("_Z", "__Z")):
        context_reasons.append("C++ object method")
    if any(
        int(access.get("object_offset", 0)) > 0
        for access in trace["object_accesses"]
    ):
        context_reasons.append("fixed-offset access through a proven origin")
    if any(
        flow.get("inferred_role") in {"pointer", "code_pointer"}
        or (
            flow.get("kind") == "store"
            and flow.get("value", {}).get("kind")
            in {"allocation", "call_return"}
        )
        for flow in trace["field_flows"]
    ):
        context_reasons.append("pointer-bearing field evidence")
    if any(
        site.get("armv7_stride") == 4 and site.get("access_width") == 4
        for site in trace["stride_sites"]
    ):
        context_reasons.append("possible four-byte pointer array")
    if trace["truncations"]:
        context_reasons.append("pointer-origin value may be truncated")

    if context_reasons:
        return {
            "lane": "context_sensitive",
            "reasons": sorted(set(context_reasons)),
            "layout_sensitive": True,
        }
    return {
        "lane": "direct",
        "reasons": ["no deterministic pointer-layout risk found"],
        "layout_sensitive": False,
    }


def _build_layout_candidates(
    packets: list[FunctionPacket],
    traces: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    ordinal = 1
    for packet in sorted(packets, key=lambda item: item.function_id):
        if packet.classification["lane"] != "context_sensitive":
            continue
        trace = traces[packet.function_id]
        by_origin: dict[str, list[dict[str, Any]]] = defaultdict(list)
        origins: dict[str, dict[str, Any]] = {}
        for access in trace["object_accesses"]:
            origin = access.get("object_origin", {})
            origin_id = origin.get("origin_id")
            if origin_id:
                by_origin[str(origin_id)].append(access)
                origins[str(origin_id)] = origin
        for site in trace["allocation_sites"]:
            origin_id = site.get("result_origin_id")
            if origin_id:
                origins.setdefault(
                    str(origin_id),
                    {
                        "kind": "allocation",
                        "origin_id": str(origin_id),
                        "bias": 0,
                    },
                )
            source = site.get("source")
            if _fact_origin(source):
                origins.setdefault(str(_fact_origin(source)), dict(source))
        for site in trace["copy_sites"]:
            for key in ("source", "destination"):
                fact = site.get(key)
                if _fact_origin(fact):
                    origins.setdefault(str(_fact_origin(fact)), dict(fact))
        for truncation in trace["truncations"]:
            fact = truncation.get("source")
            if _fact_origin(fact):
                origins.setdefault(str(_fact_origin(fact)), dict(fact))
        for returned in trace["return_values"]:
            fact = returned.get("value")
            if _fact_origin(fact):
                origins.setdefault(str(_fact_origin(fact)), dict(fact))

        for origin_id in sorted(origins):
            accesses = by_origin.get(origin_id, [])
            origin = origins[origin_id]
            fields = [
                _field_candidate(trace, origin_id, offset, accesses)
                for offset in sorted(
                    {
                        int(item["object_offset"])
                        for item in accesses
                        if not item.get("index")
                    }
                )
            ]
            strides = [
                item
                for item in trace["stride_sites"]
                if item.get("object_origin_id") == origin_id
            ]
            pointer_elements = {
                flow.get("field_origin_id")
                for flow in trace["field_flows"]
                if flow.get("inferred_role") in {"pointer", "code_pointer"}
            }
            normalized_strides = []
            for item in strides:
                enriched = dict(item)
                if item.get("element_origin_id") in pointer_elements:
                    enriched["pointer_evidence"] = True
                    enriched["suggested_role"] = "pointer_array"
                    enriched["confidence"] = 0.9
                else:
                    enriched["suggested_role"] = "unknown"
                    enriched["confidence"] = 0.0
                normalized_strides.append(enriched)

            allocation_sites = [
                item
                for item in trace["allocation_sites"]
                if item.get("result_origin_id") == origin_id
                or _fact_origin(item.get("source")) == origin_id
            ]
            copy_sites = [
                item
                for item in trace["copy_sites"]
                if origin_id
                in {
                    _fact_origin(item.get("source")),
                    _fact_origin(item.get("destination")),
                }
            ]
            result.append(
                {
                    "candidate_id": f"object_candidate_{ordinal}",
                    "function_id": packet.function_id,
                    "base_register": origin.get("argument"),
                    "origin": origin,
                    "fields": fields,
                    "allocation_sites": allocation_sites,
                    "copy_sites": copy_sites,
                    "stride_sites": normalized_strides,
                    "consumers": [packet.function_id],
                    "unresolved_truncations": [
                        item
                        for item in trace["truncations"]
                        if _fact_origin(item.get("source")) == origin_id
                    ],
                }
            )
            ordinal += 1
    return result


def _field_candidate(
    trace: dict[str, Any],
    origin_id: str,
    offset: int,
    accesses: list[dict[str, Any]],
) -> dict[str, Any]:
    at_offset = [
        item
        for item in accesses
        if not item.get("index") and int(item["object_offset"]) == offset
    ]
    flows = [
        item
        for item in trace["field_flows"]
        if item.get("object_origin_id") == origin_id
        and item.get("armv7_offset") == offset
    ]
    role, confidence, evidence = _infer_field_role(at_offset, flows)
    return {
        "armv7_offset": offset,
        "observed_widths": sorted(
            {int(item.get("width", 4)) for item in at_offset}
        ),
        "observed_directions": sorted(
            {str(item.get("direction")) for item in at_offset}
        ),
        "suggested_role": role,
        "confidence": confidence,
        "evidence": evidence,
        "consumers": sorted(
            {
                str(item.get("function_id"))
                for item in flows
                if item.get("function_id")
            }
            | {str(trace["function_id"])}
        ),
    }


def _infer_field_role(
    accesses: list[dict[str, Any]],
    flows: list[dict[str, Any]],
) -> tuple[str, float, list[dict[str, Any]]]:
    evidence: list[dict[str, Any]] = []
    inferred = [
        item for item in flows
        if item.get("kind") == "load_use"
        and item.get("inferred_role") in {"pointer", "code_pointer"}
    ]
    if inferred:
        strongest = max(inferred, key=lambda item: float(item["confidence"]))
        evidence.extend(
            {
                "kind": "loaded_value_use",
                "site_id": item["site_id"],
                "detail": item["evidence"],
            }
            for item in inferred
        )
        return (
            str(strongest["inferred_role"]),
            float(strongest["confidence"]),
            evidence,
        )
    stored_pointers = [
        item for item in flows
        if item.get("kind") == "store"
        and _pointer_fact(item.get("value"))
    ]
    if stored_pointers:
        evidence.extend(
            {
                "kind": "stored_pointer_origin",
                "site_id": item["site_id"],
                "origin": item["value"].get("origin_id"),
            }
            for item in stored_pointers
        )
        return "pointer", 0.86, evidence

    widths = {int(item.get("width", 4)) for item in accesses}
    if widths == {8}:
        return (
            "opaque_bytes",
            0.45,
            [{"kind": "access_width", "detail": "always accessed as eight bytes"}],
        )
    return (
        "unknown",
        0.0,
        [{"kind": "fixed_offset", "detail": "semantic role unresolved"}],
    )


def _cluster_object_candidates(
    packets: list[FunctionPacket],
    candidates: list[dict[str, Any]],
    traces: dict[str, dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    parent = {item["candidate_id"]: item["candidate_id"] for item in candidates}
    candidate_by_origin = {
        (item["function_id"], item["origin"]["origin_id"]): item["candidate_id"]
        for item in candidates
    }
    packets_by_symbol: dict[str, list[FunctionPacket]] = defaultdict(list)
    for packet in packets:
        packets_by_symbol[_base_symbol(packet.symbol)].append(packet)
    packet_by_symbol = {
        symbol: values[0]
        for symbol, values in packets_by_symbol.items()
        if len(values) == 1
    }
    edges: list[dict[str, Any]] = []

    def find(value: str) -> str:
        while parent[value] != value:
            parent[value] = parent[parent[value]]
            value = parent[value]
        return value

    def add_edge(
        left: str,
        right: str,
        kind: str,
        confidence: float,
        evidence: dict[str, Any],
        *,
        links_family: bool,
    ) -> None:
        if left == right:
            return
        first, second = sorted((left, right))
        edges.append(
            {
                "left_candidate": first,
                "right_candidate": second,
                "kind": kind,
                "confidence": confidence,
                "links_family": links_family,
                "evidence": evidence,
            }
        )
        if links_family:
            left_root, right_root = find(first), find(second)
            if left_root != right_root:
                parent[right_root] = left_root

    for caller in packets:
        for call in traces[caller.function_id]["call_sites"]:
            callee = packet_by_symbol.get(str(call.get("target")))
            if callee is None:
                continue
            for register, fact in call.get("arguments", {}).items():
                source = candidate_by_origin.get(
                    (caller.function_id, _fact_origin(fact))
                )
                destination = candidate_by_origin.get(
                    (
                        callee.function_id,
                        f"{callee.function_id}:arg:{register}",
                    )
                )
                if source and destination:
                    bias = int(fact.get("bias", 0))
                    add_edge(
                        source,
                        destination,
                        (
                            "value_passed_to_argument"
                            if bias == 0
                            else "interior_pointer_passed_to_argument"
                        ),
                        1.0 if bias == 0 else 0.75,
                        {
                            "call_site": call["site_id"],
                            "target": callee.function_id,
                            "argument": register,
                            "source_bias": bias,
                        },
                        links_family=bias == 0,
                    )

    for packet in packets:
        for site in traces[packet.function_id]["allocation_sites"]:
            source = candidate_by_origin.get(
                (packet.function_id, _fact_origin(site.get("source")))
            )
            result = candidate_by_origin.get(
                (packet.function_id, str(site.get("result_origin_id")))
            )
            if source and result:
                source_fact = site.get("source") or {}
                bias = int(source_fact.get("bias", 0))
                add_edge(
                    source,
                    result,
                    (
                        "reallocation_preserves_object_family"
                        if bias == 0
                        else "interior_pointer_reallocation"
                    ),
                    1.0 if bias == 0 else 0.75,
                    {
                        "allocation_site": site["site_id"],
                        "allocator": site["allocator"],
                        "source_bias": bias,
                    },
                    links_family=bias == 0,
                )

    for caller in packets:
        for call in traces[caller.function_id]["call_sites"]:
            callee = packet_by_symbol.get(str(call.get("target")))
            if callee is None or call.get("conditional"):
                continue
            result = candidate_by_origin.get(
                (
                    caller.function_id,
                    f"{caller.function_id}:call_return:"
                    f"{call['instruction_offset']}",
                )
            )
            if result is None:
                continue
            for returned in traces[callee.function_id]["return_values"]:
                source = candidate_by_origin.get(
                    (callee.function_id, _fact_origin(returned.get("value")))
                )
                if source:
                    add_edge(
                        source,
                        result,
                        "value_returned_to_caller",
                        0.92,
                        {
                            "call_site": call["site_id"],
                            "return_site": returned["site_id"],
                            "target": callee.function_id,
                        },
                        links_family=True,
                    )

    for index, left in enumerate(candidates):
        left_packet = next(
            item for item in packets if item.function_id == left["function_id"]
        )
        left_offsets = {
            int(item["armv7_offset"]) for item in left["fields"]
        }
        for right in candidates[index + 1 :]:
            right_packet = next(
                item for item in packets if item.function_id == right["function_id"]
            )
            right_offsets = {
                int(item["armv7_offset"]) for item in right["fields"]
            }
            overlap = _jaccard(left_offsets, right_offsets)
            shared_globals = sorted(
                set(left_packet.global_references)
                & set(right_packet.global_references)
            )
            if shared_globals and overlap:
                add_edge(
                    left["candidate_id"],
                    right["candidate_id"],
                    "shared_global_and_offsets",
                    0.65,
                    {"globals": shared_globals, "offset_jaccard": overlap},
                    links_family=False,
                )
            directly_connected = (
                _base_symbol(right_packet.symbol)
                in {_base_symbol(item) for item in left_packet.calls}
                or _base_symbol(left_packet.symbol)
                in {_base_symbol(item) for item in right_packet.calls}
            )
            if directly_connected and overlap:
                add_edge(
                    left["candidate_id"],
                    right["candidate_id"],
                    "call_graph_proximity_and_offsets",
                    0.55,
                    {"offset_jaccard": overlap},
                    links_family=False,
                )
            shared_allocation_sizes = sorted(
                _candidate_constant_sizes(left, "allocation_sites")
                & _candidate_constant_sizes(right, "allocation_sites")
            )
            if shared_allocation_sizes:
                add_edge(
                    left["candidate_id"],
                    right["candidate_id"],
                    "common_allocation_size",
                    0.45,
                    {"armv7_sizes": shared_allocation_sizes},
                    links_family=False,
                )
            shared_copy_sizes = sorted(
                _candidate_constant_sizes(left, "copy_sites")
                & _candidate_constant_sizes(right, "copy_sites")
            )
            if shared_copy_sizes:
                add_edge(
                    left["candidate_id"],
                    right["candidate_id"],
                    "common_copy_size",
                    0.45,
                    {"armv7_sizes": shared_copy_sizes},
                    links_family=False,
                )

    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for candidate in candidates:
        grouped[find(candidate["candidate_id"])].append(candidate)
    clusters: list[dict[str, Any]] = []
    for ordinal, members in enumerate(
        sorted(
            grouped.values(),
            key=lambda group: min(item["candidate_id"] for item in group),
        ),
        1,
    ):
        candidate_ids = sorted(item["candidate_id"] for item in members)
        cluster_edges = [
            edge
            for edge in edges
            if edge["left_candidate"] in candidate_ids
            and edge["right_candidate"] in candidate_ids
        ]
        clusters.append(
            {
                "cluster_id": f"cluster_{ordinal}",
                "candidate_ids": candidate_ids,
                "function_ids": sorted(
                    {item["function_id"] for item in members}
                ),
                "offset_union": sorted(
                    {
                        int(field["armv7_offset"])
                        for item in members
                        for field in item["fields"]
                    }
                ),
                "family_edges": cluster_edges,
            }
        )
    return clusters, sorted(
        edges,
        key=lambda item: (
            item["left_candidate"],
            item["right_candidate"],
            item["kind"],
        ),
    )


def _fact_origin(value: Any) -> str | None:
    return str(value["origin_id"]) if isinstance(value, dict) and value.get(
        "origin_id"
    ) else None


def _pointer_fact(value: Any) -> bool:
    return isinstance(value, dict) and (
        value.get("kind") in {"allocation", "call_return"}
        or value.get("role") in {"pointer", "code_pointer"}
        or bool(value.get("pointer_evidence"))
    )


def _candidate_constant_sizes(
    candidate: dict[str, Any], site_key: str
) -> set[int]:
    result: set[int] = set()
    for site in candidate.get(site_key, []):
        value = site.get("armv7_size")
        if isinstance(value, dict) and value.get("kind") == "constant":
            try:
                result.add(int(value["value"]))
            except (KeyError, TypeError, ValueError):
                pass
    return result


def _jaccard(left: set[int], right: set[int]) -> float:
    if not left or not right:
        return 0.0
    return len(left & right) / len(left | right)


def _global_users(packets: list[FunctionPacket]) -> dict[str, list[str]]:
    users: dict[str, list[str]] = defaultdict(list)
    for packet in packets:
        for symbol in packet.global_references:
            users[symbol].append(packet.function_id)
    return {key: sorted(value) for key, value in sorted(users.items())}


def _base_symbol(value: str) -> str:
    return value.split("@", 1)[0]

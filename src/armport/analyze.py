"""Deterministic function lanes and source-free layout evidence."""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any

from .address_profile import resolve_address_profile
from .abi import import_lowerings_for
from .context import build_signature_context
from .io import read_json
from .models import FunctionPacket, SCHEMA_VERSION
from .provenance import trace_module_provenance

ANALYSIS_CONTRACT_VERSION = 2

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
    raw_packets: Iterable[dict[str, Any]],
    *,
    prototypes: dict[str, Any] | None = None,
    inventory: dict[str, Any] | None = None,
    max_instructions: int = 1500,
    build_layout_graph: bool = True,
    address_profile: str | None = None,
    progress: Callable[[float], None] | None = None,
) -> tuple[list[dict[str, Any]], dict[str, Any], dict[str, Any]]:
    """Classify packets and produce one evidence-backed module layout graph."""

    report_progress = progress or (lambda _percent: None)
    report_progress(0.0)
    capture_wide_uses = resolve_address_profile(address_profile) == "wide_data64"
    packets = [FunctionPacket.from_dict(item) for item in raw_packets]
    if capture_wide_uses:
        packets.sort(key=lambda item: str(item.function_id))
    # These shallow views become the analyzed output. Keeping them beside the
    # dataclass wrappers costs one small mapping per function, not a second copy
    # of every instruction and evidence tree.
    packet_views = [packet.to_dict() for packet in packets]
    known, signature_evidence = build_signature_context(
        packet_views,
        inventory=inventory,
        user_prototypes=prototypes,
        address_profile=address_profile,
    )
    report_progress(20.0)
    traces, inferred_prototypes = trace_module_provenance(
        packets, known, capture_wide_uses=capture_wide_uses
    )
    known.update(inferred_prototypes)
    total_packets = max(len(packets), 1)
    for index, packet in enumerate(packets, 1):
        packet.has_variadic_call = any(
            bool(known.get(_base_symbol(call), {}).get("variadic"))
            for call in packet.calls
        )
        packet.classification = _classify(
            packet,
            traces[packet.function_id],
            max_instructions=max_instructions,
        )
        if index == 1 or index == len(packets) or index % 128 == 0:
            report_progress(20.0 + 35.0 * index / total_packets)
    for packet, view in zip(packets, packet_views):
        view["has_variadic_call"] = packet.has_variadic_call
        view["classification"] = packet.classification

    provenance_summary = {
        function_id: {
            key: len(value)
            for key, value in trace.items()
            if isinstance(value, list) and value
        }
        for function_id, trace in sorted(traces.items())
        if any(isinstance(value, list) and value for value in trace.values())
    }
    layout_trace_ids = {
        packet.function_id
        for packet in packets
        if capture_wide_uses or packet.classification["lane"] == "context_sensitive"
    }
    # Full traces are large. Once classification and the compact provenance
    # summary are fixed, direct/unsupported functions cannot contribute an
    # object candidate or family edge, so retaining their event trees serves
    # no later semantic consumer.
    traces = {
        function_id: trace
        for function_id, trace in traces.items()
        if function_id in layout_trace_ids
    }

    if build_layout_graph:
        report_progress(60.0)
        candidates = _build_layout_candidates(
            packets, traces, capture_wide_uses=capture_wide_uses
        )
        clusters, evidence_edges = _cluster_object_candidates(
            packets, candidates, traces,
            capture_wide_uses=capture_wide_uses,
        )
        cluster_by_candidate = {
            candidate_id: cluster["cluster_id"]
            for cluster in clusters
            for candidate_id in cluster["candidate_ids"]
        }
        for candidate in candidates:
            candidate["cluster_id"] = cluster_by_candidate[
                candidate["candidate_id"]
            ]
        report_progress(85.0)
    else:
        # Coverage-only callers need signature/provenance classification, but
        # never consume the cross-function object-family graph.  Building that
        # graph is intentionally exhaustive and can be quadratic for large C++
        # modules, so make the narrower scope explicit instead of paying for
        # evidence that the caller will discard.
        candidates = []
        clusters = []
        evidence_edges = []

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
        "layout_graph_generated": build_layout_graph,
        "provenance_summary": provenance_summary,
        "unsupported_functions": [
            {
                "function_id": packet.function_id,
                "reasons": packet.classification["reasons"],
            }
            for packet in packets
            if packet.classification["lane"] == "unsupported"
        ],
    }
    if capture_wide_uses:
        context["address_profile"] = "wide_data64"
    inventory_imports = {
        _base_symbol(str(item["name"]))
        for item in (
            inventory.get("symbols", {}).get("imports", [])
            + inventory.get("symbols", {}).get("undefined", [])
        )
    } if inventory else set()
    context["import_lowerings"] = import_lowerings_for(inventory_imports)
    candidate_function_ids = {
        str(item["function_id"])
        for item in candidates
        if item.get("function_id")
    }
    layout_document = {
        "schema_version": SCHEMA_VERSION,
        "status": "candidates",
        "layout_graph_generated": build_layout_graph,
        "object_candidates": candidates,
        "object_clusters": clusters,
        "evidence_edges": evidence_edges,
        "provenance": [
            traces[function_id] for function_id in sorted(traces)
            if capture_wide_uses or function_id in candidate_function_ids
        ],
        "rules": {
            "similarity_edge_policy": "deterministic_spanning_star_v1",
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
    if capture_wide_uses:
        layout_document["address_profile"] = "wide_data64"
        layout_document["wide_relocation_sites"] = _wide_relocation_sites(
            inventory, packets
        )
    report_progress(100.0)
    return packet_views, context, layout_document


def _wide_relocation_sites(
    inventory: dict[str, Any] | None,
    packets: list[FunctionPacket],
) -> list[dict[str, Any]]:
    """Index data-slot relocations as unresolved use facts for wide closure."""

    if not inventory:
        return []
    symbol_types: dict[str, set[str]] = defaultdict(set)
    for symbol in inventory.get("symbols", {}).get("defined", []):
        name = symbol.get("name")
        if isinstance(name, str):
            symbol_types[_base_symbol(name)].add(str(symbol.get("type")))
    references: dict[str, set[str]] = defaultdict(set)
    instruction_references: dict[str, set[str]] = defaultdict(set)
    for packet in packets:
        for name in packet.global_references:
            references[_base_symbol(str(name))].add(packet.function_id)
        for instruction in packet.instructions:
            symbol = (
                instruction.get("symbolic_reference")
                or instruction.get("relocation")
            )
            if isinstance(symbol, str) and symbol:
                instruction_references[_base_symbol(symbol)].add(
                    f"{packet.function_id}:instruction:{int(instruction.get('offset', -1))}"
                )
    result: list[dict[str, Any]] = []
    for group in inventory.get("relocations", []):
        for relocation in group.get("entries", []):
            target = relocation.get("target", {})
            if not isinstance(target, dict) or target.get("executable"):
                continue
            section_index = target.get("section_index")
            section_offset = relocation.get("section_offset")
            if not isinstance(section_index, int) or not isinstance(section_offset, int):
                continue
            symbol = relocation.get("symbol")
            base_symbol = _base_symbol(str(symbol)) if symbol else None
            types = symbol_types.get(base_symbol or "", set())
            target_role = (
                "data_pointer_candidate" if types == {"STT_OBJECT"} else
                "code_pointer_candidate" if types == {"STT_FUNC"} else
                "unresolved"
            )
            site_id = f"relocation:{section_index}:{section_offset}"
            result.append({
                "site_id": site_id,
                "section": target.get("section"),
                "section_index": section_index,
                "source_offset": section_offset,
                "source_width": (
                    4 if relocation.get("type") in {
                        "R_ARM_ABS32", "R_ARM_TARGET1", "R_ARM_RELATIVE",
                        "R_ARM_GLOB_DAT", "R_ARM_JUMP_SLOT",
                    } else None
                ),
                "relocation_type": relocation.get("type"),
                "symbol": base_symbol,
                "target_role": target_role,
                "writable": bool(target.get("writable")),
                "referencing_function_ids": sorted(references.get(base_symbol or "", set())),
                "referencing_instruction_ids": sorted(
                    instruction_references.get(base_symbol or "", set())
                ),
                "reader_site_ids": [],
                "writer_site_ids": [],
                "reader_writer_closure": "unresolved",
                "producer": {
                    "site_id": f"{site_id}:producer",
                    "function_id": None,
                    "instruction_offset": None,
                    "origin_id": site_id,
                    "role": target_role,
                    "kind": "relocated_global",
                },
                "reason_code": "GLOBAL_POINTER_RELOCATION_UNRESOLVED",
            })
    return sorted(result, key=lambda item: (
        item["section_index"], item["source_offset"],
        str(item["relocation_type"]), str(item["symbol"]),
    ))


def _classify(
    packet: FunctionPacket,
    trace: dict[str, Any],
    *,
    max_instructions: int,
) -> dict[str, Any]:
    unsupported: list[str] = []
    if packet.decode_confidence != 1.0:
        unsupported.append("decode confidence is not exact")
    if (
        packet.extraction_evidence.get("decoder_contract") is not None
        and not _exact_decoder_contract(packet)
    ):
        unsupported.append("decoder assumptions are missing, inconsistent, or unproved")
    ownership = packet.extraction_evidence.get("ownership") or {}
    if (
        ownership.get("contract") == "multi_entry_group"
        and not _exact_multi_entry_contract(packet, ownership)
    ):
        unsupported.append(
            "multi-entry group lacks exact instruction-boundary entry contracts"
        )
    if packet.has_switch and not _lowerable_bounded_a32_tables(packet):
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


def _exact_decoder_contract(packet: FunctionPacket) -> bool:
    contract = packet.extraction_evidence.get("decoder_contract")
    proof = packet.extraction_evidence.get("entry_mode_proof")
    expected_mode = "thumb" if packet.source_isa.startswith("thumb") else "arm"
    expected_alignment = 2 if expected_mode == "thumb" else 4
    architecture = (
        contract.get("architecture", {}) if isinstance(contract, dict) else {}
    )
    attributes = (
        architecture.get("attributes", {})
        if isinstance(architecture, dict)
        else {}
    )
    expected_features: list[str] = []
    if isinstance(attributes, dict):
        if attributes.get("TAG_CPU_ARCH_PROFILE") == 77:
            expected_features.append("mclass")
        if attributes.get("TAG_CPU_ARCH") in {
            14, 15, 16, 17, 18, 19, 20, 21, 22
        }:
            expected_features.append("armv8")
    if (
        not isinstance(contract, dict)
        or contract.get("schema_version") != 3
        or contract.get("backend") != "capstone"
        or contract.get("operand_serialization") != "stable_structural_v1"
        or contract.get("isa_state") != expected_mode
        or contract.get("endianness") != "little"
        or contract.get("required_entry_alignment") != expected_alignment
        or contract.get("control_flow_policy")
        != "recursive_descent_from_proven_entries_v3"
        or contract.get("linear_sweep") is not False
        or contract.get("skipdata") is not False
        or contract.get("successful_decode_is_not_state_evidence") is not True
        or contract.get("admitted") is not True
        or not isinstance(architecture, dict)
        or architecture.get("machine") != "EM_ARM"
        or architecture.get("elf_class") != 32
        or architecture.get("endianness") != "little"
        or architecture.get("attribute_conflicts", [])
        or architecture.get("attribute_parse_errors", [])
        or not isinstance(attributes, dict)
        or (
            expected_mode == "arm"
            and (
                attributes.get("TAG_CPU_ARCH_PROFILE") == 77
                or attributes.get("TAG_ARM_ISA_USE") == 0
            )
        )
        or (
            expected_mode == "thumb"
            and attributes.get("TAG_THUMB_ISA_USE") == 0
        )
        or contract.get("capstone_mode_features") != sorted(expected_features)
        or not isinstance(proof, dict)
        or proof.get("method") != "independent_isa_state_evidence_v3"
        or proof.get("selected_mode") != expected_mode
        or proof.get("decoder_used_to_choose_mode") is not False
        or contract.get("entry_mode_proof") != proof
    ):
        return False
    proof_entries = proof.get("entries")
    independent_sources = {
        "elf_stt_func_low_bit",
        "elf_mapping_symbol_span",
        "relocated_pointer_low_bit",
        "direct_interworking_edge",
        "ehabi_relocation_symbol_low_bit",
        "hash_bound_mproj_guest_pc",
    }
    if not isinstance(proof_entries, list) or not proof_entries:
        return False
    if any(
        not isinstance(entry, dict)
        or entry.get("mode") != expected_mode
        or not isinstance(entry.get("sources"), list)
        or not independent_sources.intersection(entry["sources"])
        for entry in proof_entries
    ):
        return False
    boundary = packet.extraction_evidence.get("boundary", {})
    try:
        section_index = int(boundary["section_index"])
        section_offset = int(boundary["section_offset"])
    except (KeyError, TypeError, ValueError):
        return False
    module_hash_prefix = packet.module_id.rsplit(":", 1)[-1]
    for entry in proof_entries:
        if "hash_bound_mproj_guest_pc" not in entry["sources"]:
            continue
        state_proofs = entry.get("state_proofs")
        if not isinstance(state_proofs, list) or not state_proofs:
            return False
        expected_section_offset = section_offset + int(entry.get("offset", -1))
        for state_proof in state_proofs:
            guest_ids = (
                state_proof.get("guest_ids")
                if isinstance(state_proof, dict)
                else None
            )
            try:
                guest_modes_match = bool(guest_ids) and all(
                    ("thumb" if int(guest_id, 0) & 1 else "arm")
                    == expected_mode
                    for guest_id in guest_ids
                )
            except (TypeError, ValueError):
                guest_modes_match = False
            if (
                not isinstance(state_proof, dict)
                or state_proof.get("method") != "hash_bound_mproj_guest_pc_v1"
                or state_proof.get("mode") != expected_mode
                or state_proof.get("section_index") != section_index
                or state_proof.get("section_offset") != expected_section_offset
                or not str(state_proof.get("source_sha256", "")).startswith(
                    module_hash_prefix
                )
                or len(str(state_proof.get("source_sha256", ""))) != 64
                or len(str(state_proof.get("cache_sha256", ""))) != 64
                or len(str(state_proof.get("evidence_id", ""))) != 64
                or len(str(state_proof.get("entry_digest", ""))) != 64
                or not isinstance(guest_ids, list)
                or not guest_modes_match
            ):
                return False
    valid_sizes = {2, 4} if expected_mode == "thumb" else {4}
    return all(
        isinstance(instruction, dict)
        and isinstance(instruction.get("offset"), int)
        and int(instruction["offset"]) % expected_alignment == 0
        and instruction.get("size") in valid_sizes
        for instruction in packet.instructions
    )


def _exact_multi_entry_contract(
    packet: FunctionPacket, ownership: dict[str, Any]
) -> bool:
    entries = ownership.get("entries")
    if not isinstance(entries, list) or len(entries) < 2:
        return False
    offsets = {
        int(item.get("offset", -1))
        for item in packet.instructions
        if isinstance(item, dict)
    }
    seen: set[int] = set()
    for entry in entries:
        if not isinstance(entry, dict):
            return False
        offset = entry.get("offset")
        if (
            not isinstance(offset, int)
            or offset not in offsets
            or offset in seen
            or entry.get("mode") not in {"arm", "thumb"}
            or not isinstance(entry.get("name"), str)
            or not entry.get("name")
        ):
            return False
        seen.add(offset)
    return 0 in seen


def _lowerable_bounded_a32_tables(
    packet: FunctionPacket,
) -> list[dict[str, Any]]:
    """Return only exact table proofs admitted by deterministic lowering."""

    if not packet.has_switch or packet.has_indirect_control_flow:
        return []
    tables = packet.extraction_evidence.get("jump_tables", [])
    if not isinstance(tables, list) or not tables:
        return []
    result: list[dict[str, Any]] = []
    for table in tables:
        if (
            not isinstance(table, dict)
            or table.get("kind") != "a32_add_pc_branch_veneers"
            or table.get("bounds_proof")
            != "adjacent_cmp_and_addls_same_index_register"
            or table.get("target_proof")
            != "complete_in_range_unconditional_a32_branch_veneers"
            or int(table.get("entry_count", 0)) <= 0
            or len(table.get("target_offsets", []))
            != int(table.get("entry_count", 0))
        ):
            return []
        result.append(table)
    return result


def _build_layout_candidates(
    packets: list[FunctionPacket],
    traces: dict[str, dict[str, Any]],
    *,
    capture_wide_uses: bool = False,
) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    ordinal = 1
    for packet in sorted(packets, key=lambda item: item.function_id):
        if packet.classification["lane"] != "context_sensitive":
            continue
        trace = traces[packet.function_id]
        by_origin: dict[str, list[dict[str, Any]]] = defaultdict(list)
        accesses_by_field: dict[tuple[str, int], list[dict[str, Any]]] = defaultdict(list)
        field_offsets_by_origin: dict[str, set[int]] = defaultdict(set)
        flows_by_field: dict[tuple[str, int], list[dict[str, Any]]] = defaultdict(list)
        strides_by_origin: dict[str, list[dict[str, Any]]] = defaultdict(list)
        allocations_by_origin: dict[str, list[dict[str, Any]]] = defaultdict(list)
        copies_by_origin: dict[str, list[dict[str, Any]]] = defaultdict(list)
        truncations_by_origin: dict[str, list[dict[str, Any]]] = defaultdict(list)
        origins: dict[str, dict[str, Any]] = {}
        for access in trace["object_accesses"]:
            origin = access.get("object_origin", {})
            origin_id = origin.get("origin_id")
            if origin_id:
                by_origin[str(origin_id)].append(access)
                origins[str(origin_id)] = origin
                # An indexed access wider than one ARM pointer slot can name a
                # field inside a record element. Keep its within-element
                # offset as field evidence; a four-byte indexed access remains
                # a pointer-array element, not a record field.
                if (not access.get("index")
                        or capture_wide_uses
                        and int(access.get("index_shift", 0)) > 2):
                    field_offset = int(access["object_offset"])
                    accesses_by_field[(str(origin_id), field_offset)].append(access)
                    field_offsets_by_origin[str(origin_id)].add(field_offset)
        for flow in trace["field_flows"]:
            origin_id = flow.get("object_origin_id")
            offset = flow.get("armv7_offset")
            if origin_id is not None and offset is not None:
                flows_by_field[(str(origin_id), int(offset))].append(flow)
        for stride in trace["stride_sites"]:
            origin_id = stride.get("object_origin_id")
            if origin_id is not None:
                strides_by_origin[str(origin_id)].append(stride)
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
            for linked_origin in {
                str(value) for value in (origin_id, _fact_origin(source)) if value
            }:
                allocations_by_origin[linked_origin].append(site)
        for site in trace["copy_sites"]:
            for key in ("source", "destination"):
                fact = site.get(key)
                if _fact_origin(fact):
                    origins.setdefault(str(_fact_origin(fact)), dict(fact))
            for linked_origin in {
                str(_fact_origin(site.get(key)))
                for key in ("source", "destination")
                if _fact_origin(site.get(key))
            }:
                copies_by_origin[linked_origin].append(site)
        for truncation in trace["truncations"]:
            fact = truncation.get("source")
            if _fact_origin(fact):
                origins.setdefault(str(_fact_origin(fact)), dict(fact))
                truncations_by_origin[str(_fact_origin(fact))].append(truncation)
        for returned in trace["return_values"]:
            fact = returned.get("value")
            if _fact_origin(fact):
                origins.setdefault(str(_fact_origin(fact)), dict(fact))
        pointer_elements = {
            flow.get("field_origin_id")
            for flow in trace["field_flows"]
            if flow.get("inferred_role") in {"pointer", "code_pointer"}
        }

        for origin_id in sorted(origins):
            accesses = by_origin.get(origin_id, [])
            origin = origins[origin_id]
            fields = [
                _field_candidate(
                    trace, origin_id, offset, accesses,
                    at_offset=accesses_by_field[(origin_id, offset)],
                    flows=flows_by_field[(origin_id, offset)],
                )
                for offset in sorted(field_offsets_by_origin.get(origin_id, set()))
            ]
            strides = strides_by_origin.get(origin_id, [])
            normalized_strides = []
            for item in strides:
                enriched = dict(item)
                source_stride = int(item["armv7_stride"])
                record_fields = [field for field in fields
                                 if 0 <= int(field["armv7_offset"]) < source_stride]
                record_evidence = (
                    capture_wide_uses and source_stride > 4
                    and int(item.get("access_width", 0)) == 4
                    and len(record_fields) >= 2
                    and len(record_fields) == len(fields)
                    and any(field["suggested_role"] == "pointer"
                            for field in record_fields)
                )
                if record_evidence:
                    enriched["record_evidence"] = True
                    enriched["suggested_role"] = "record_array"
                    enriched["confidence"] = 0.9
                elif (
                    item.get("element_origin_id") in pointer_elements
                    or item.get("pointer_evidence")
                ):
                    enriched["pointer_evidence"] = True
                    enriched["suggested_role"] = "pointer_array"
                    enriched["confidence"] = 0.9
                else:
                    enriched["suggested_role"] = "unknown"
                    enriched["confidence"] = 0.0
                normalized_strides.append(enriched)

            allocation_sites = allocations_by_origin.get(origin_id, [])
            copy_sites = copies_by_origin.get(origin_id, [])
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
                    "unresolved_truncations": truncations_by_origin.get(origin_id, []),
                }
            )
            ordinal += 1
    return result


def _field_candidate(
    trace: dict[str, Any],
    origin_id: str,
    offset: int,
    accesses: list[dict[str, Any]],
    *,
    at_offset: list[dict[str, Any]] | None = None,
    flows: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    at_offset = at_offset if at_offset is not None else [
        item
        for item in accesses
        if not item.get("index") and int(item["object_offset"]) == offset
    ]
    flows = flows if flows is not None else [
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
    *,
    capture_wide_uses: bool = False,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    parent = {item["candidate_id"]: item["candidate_id"] for item in candidates}
    packet_by_id = {packet.function_id: packet for packet in packets}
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
        caller_trace = traces.get(caller.function_id)
        if caller_trace is None:
            continue
        for call in caller_trace["call_sites"]:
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
        packet_trace = traces.get(packet.function_id)
        if packet_trace is None:
            continue
        for site in packet_trace["allocation_sites"]:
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
        caller_trace = traces.get(caller.function_id)
        if caller_trace is None:
            continue
        for call in caller_trace["call_sites"]:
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
            callee_trace = traces.get(callee.function_id)
            if callee_trace is None:
                continue
            for returned in callee_trace["return_values"]:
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

    # Candidate similarity is sparse evidence. Generate only pairs that share
    # a global, call edge, allocation size, or copy size instead of comparing
    # every candidate to every other candidate.
    candidate_by_id = {
        str(item["candidate_id"]): item for item in candidates
    }
    candidates_by_function: dict[str, list[str]] = defaultdict(list)
    globals_index: dict[str, list[str]] = defaultdict(list)
    allocation_size_index: dict[int, list[str]] = defaultdict(list)
    copy_size_index: dict[int, list[str]] = defaultdict(list)
    offsets_by_candidate: dict[str, set[int]] = {}
    globals_by_candidate: dict[str, set[str]] = {}
    allocation_sizes_by_candidate: dict[str, set[int]] = {}
    copy_sizes_by_candidate: dict[str, set[int]] = {}
    for candidate in candidates:
        candidate_id = str(candidate["candidate_id"])
        function_id = str(candidate["function_id"])
        packet = packet_by_id[function_id]
        candidates_by_function[function_id].append(candidate_id)
        offsets_by_candidate[candidate_id] = {
            int(item["armv7_offset"]) for item in candidate["fields"]
        }
        packet_globals = set(packet.global_references)
        globals_by_candidate[candidate_id] = packet_globals
        for symbol in packet_globals:
            globals_index[symbol].append(candidate_id)
        allocation_sizes = _candidate_constant_sizes(
            candidate, "allocation_sites"
        )
        allocation_sizes_by_candidate[candidate_id] = allocation_sizes
        for size in allocation_sizes:
            allocation_size_index[size].append(candidate_id)
        copy_sizes = _candidate_constant_sizes(candidate, "copy_sites")
        copy_sizes_by_candidate[candidate_id] = copy_sizes
        for size in copy_sizes:
            copy_size_index[size].append(candidate_id)

    global_pairs = _spanning_pairs_from_inverted_index(globals_index)
    allocation_pairs = _spanning_pairs_from_inverted_index(
        allocation_size_index
    )
    copy_pairs = _spanning_pairs_from_inverted_index(copy_size_index)
    call_pairs: set[tuple[str, str]] = set()
    function_ids_by_symbol: dict[str, list[str]] = defaultdict(list)
    for packet in packets:
        function_ids_by_symbol[_base_symbol(packet.symbol)].append(
            packet.function_id
        )
    for caller in packets:
        left_candidates = candidates_by_function.get(caller.function_id, [])
        if not left_candidates:
            continue
        for target in {_base_symbol(item) for item in caller.calls}:
            for target_id in function_ids_by_symbol.get(target, []):
                for left_id in left_candidates:
                    for right_id in candidates_by_function.get(target_id, []):
                        if left_id != right_id:
                            call_pairs.add(tuple(sorted((left_id, right_id))))

    relation_pairs = sorted(
        global_pairs | allocation_pairs | copy_pairs | call_pairs
    )
    for left_id, right_id in relation_pairs:
        left = candidate_by_id[left_id]
        right = candidate_by_id[right_id]
        overlap = _jaccard(
            offsets_by_candidate[left_id], offsets_by_candidate[right_id]
        )
        if (left_id, right_id) in global_pairs and overlap:
            add_edge(
                left_id,
                right_id,
                "shared_global_and_offsets",
                0.65,
                {
                    "globals": sorted(
                        globals_by_candidate[left_id]
                        & globals_by_candidate[right_id]
                    ),
                    "offset_jaccard": overlap,
                },
                links_family=False,
            )
        if (left_id, right_id) in call_pairs and overlap:
            add_edge(
                left_id,
                right_id,
                "call_graph_proximity_and_offsets",
                0.55,
                {"offset_jaccard": overlap},
                links_family=False,
            )
        if (left_id, right_id) in allocation_pairs:
            add_edge(
                left_id,
                right_id,
                "common_allocation_size",
                0.45,
                {
                    "armv7_sizes": sorted(
                        allocation_sizes_by_candidate[left_id]
                        & allocation_sizes_by_candidate[right_id]
                    )
                },
                links_family=False,
            )
        if (left_id, right_id) in copy_pairs:
            add_edge(
                left_id,
                right_id,
                "common_copy_size",
                0.45,
                {
                    "armv7_sizes": sorted(
                        copy_sizes_by_candidate[left_id]
                        & copy_sizes_by_candidate[right_id]
                    )
                },
                links_family=False,
            )

    if capture_wide_uses:
        for left_id, right_id in _wide_exact_candidate_links(
            packet_by_symbol, candidate_by_origin, traces
        ):
            add_edge(
                left_id, right_id, "wide_exact_pointer_transfer", 1.0,
                {"proof": "closed_direct_transfer_or_dominated_field_roundtrip"},
                links_family=True,
            )

    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for candidate in candidates:
        grouped[find(candidate["candidate_id"])].append(candidate)
    family_edges_by_root: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for edge in edges:
        left_root = find(str(edge["left_candidate"]))
        if left_root == find(str(edge["right_candidate"])):
            family_edges_by_root[left_root].append(edge)
    clusters: list[dict[str, Any]] = []
    for ordinal, members in enumerate(
        sorted(
            grouped.values(),
            key=lambda group: min(item["candidate_id"] for item in group),
        ),
        1,
    ):
        candidate_ids = sorted(item["candidate_id"] for item in members)
        cluster_root = find(candidate_ids[0])
        cluster_edges = family_edges_by_root.get(cluster_root, [])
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


def _wide_exact_candidate_links(
    packet_by_symbol: dict[str, FunctionPacket],
    candidate_by_origin: dict[tuple[str, str], str],
    traces: dict[str, dict[str, Any]],
) -> list[tuple[str, str]]:
    """Link candidate views through exact pointer transfers via non-candidates.

    This graph contains no similarity edges. A field roundtrip is included only
    for one unconditional store that dominates an unconditional read in the
    same block, with no intervening call that could change the field.
    """

    parent: dict[str, str] = {}

    def find(value: str) -> str:
        parent.setdefault(value, value)
        while parent[value] != value:
            parent[value] = parent[parent[value]]
            value = parent[value]
        return value

    def connect(left: Any, right: Any) -> None:
        if not isinstance(left, str) or not left or not isinstance(right, str) or not right:
            return
        a, b = find(left), find(right)
        if a != b:
            parent[max(a, b)] = min(a, b)

    closed_field_loads: set[str] = set()
    for trace in traces.values():
        for stored_origin, loaded_origin in _wide_dominated_pointer_roundtrips(trace):
            connect(stored_origin, loaded_origin)
            closed_field_loads.add(loaded_origin)

    incoming_by_parameter: dict[str, set[str]] = defaultdict(set)
    call_values: dict[tuple[str, int, int], str] = {}
    for function_id, trace in sorted(traces.items()):
        for call in trace.get("wide_call_arguments", []):
            target = packet_by_symbol.get(str(call.get("target")))
            ordinal = call.get("argument_ordinal")
            if (
                target is not None and isinstance(ordinal, int)
                and call.get("declared_role") == "pointer"
                and (
                    (
                        call.get("value_role") == "pointer"
                        and call.get("reason_code") is None
                    )
                    or (
                        call.get("value_origin_id") in closed_field_loads
                        and call.get("reason_code") == "UNRESOLVED_POINTER_PRODUCER"
                    )
                )
                and call.get("value_bias") == 0
                and not call.get("conditional")
            ):
                origin = call.get("value_origin_id")
                if isinstance(origin, str) and origin:
                    incoming_by_parameter[
                        f"{target.function_id}:arg:r{ordinal}"
                    ].add(origin)
                    call_values[(
                        function_id, int(call["instruction_offset"]), ordinal
                    )] = origin
    # A generic callee can receive distinct object families. Its parameter is
    # an identity bridge only when every static caller supplies one origin.
    for parameter, origins in sorted(incoming_by_parameter.items()):
        if len(origins) == 1:
            connect(next(iter(origins)), parameter)

    for function_id, trace in sorted(traces.items()):
        for call in trace.get("wide_call_returns", []):
            if (
                call.get("role") != "pointer"
                or call.get("reason_code") is not None
                or not call.get("return_site_facts")
                or call.get("conditional")
            ):
                continue
            values = [
                item.get("value") for item in call["return_site_facts"]
                if isinstance(item, dict)
            ]
            non_null = {
                str(value["origin_id"])
                for value in values
                if isinstance(value, dict) and value.get("origin_id")
                and (
                    value.get("role") == "pointer"
                    or value.get("kind") in {"allocation", "call_return"}
                )
            }
            if len(non_null) == 1 and len(values) == len(call["return_site_facts"]):
                if all(
                    isinstance(value, dict) and (
                        value.get("origin_id") in non_null
                        or value.get("kind") == "constant" and value.get("value") == 0
                    )
                    for value in values
                ):
                    returned_origin = next(iter(non_null))
                    target = packet_by_symbol.get(str(call.get("target")))
                    prefix = f"{target.function_id}:arg:r" if target else ""
                    if prefix and returned_origin.startswith(prefix):
                        suffix = returned_origin[len(prefix):]
                        if suffix.isdigit():
                            returned_origin = call_values.get((
                                function_id, int(call["instruction_offset"]),
                                int(suffix),
                            ), "")
                        else:
                            returned_origin = ""
                    connect(returned_origin, call.get("result_origin_id"))
        for lifecycle in trace.get("wide_lifecycle_sites", []):
            if lifecycle.get("operation") != "resize":
                continue
            source = lifecycle.get("old_object")
            if isinstance(source, dict) and source.get("bias", 0) == 0:
                connect(source.get("origin_id"), lifecycle.get("result_origin_id"))

    components: dict[str, list[str]] = defaultdict(list)
    for (_, origin), candidate_id in candidate_by_origin.items():
        components[find(origin)].append(candidate_id)
    return sorted({
        tuple(sorted((members[0], candidate_id)))
        for members in components.values()
        for candidate_id in members[1:]
    })


def _wide_dominated_pointer_roundtrips(
    trace: dict[str, Any],
) -> list[tuple[str, str]]:
    stores_by_field: dict[
        tuple[str, int, str | None, int | None], list[dict[str, Any]]
    ] = defaultdict(list)
    for store in trace.get("wide_storage_escapes", []):
        destination = store.get("destination_origin")
        if (
            store.get("destination_kind") == "known_field"
            and store.get("operation") == "str"
            and store.get("role") == "pointer"
            and not store.get("writeback")
            and isinstance(destination, dict)
            and isinstance(store.get("source_offset"), int)
        ):
            stores_by_field[(
                str(destination.get("origin_id")), int(store["source_offset"]),
                store.get("index_register"), store.get("source_stride"),
            )].append(store)
    call_offsets = {
        int(call["instruction_offset"])
        for call in trace.get("call_sites", [])
    }
    stores_per_array_base: dict[str, int] = defaultdict(int)
    for key, values in stores_by_field.items():
        if key[2] is not None:
            stores_per_array_base[key[0]] += len(values)
    result: list[tuple[str, str]] = []
    for read in (
        trace.get("wide_field_accesses", [])
        + trace.get("wide_array_accesses", [])
    ):
        if (
            read.get("direction") != "read" or read.get("writeback")
            or read.get("operation") != "ldr"
        ):
            continue
        key = (
            str(read.get("object_origin_id")), read.get("source_offset"),
            read.get("index_register"), read.get("source_stride"),
        )
        stores = stores_by_field.get(key, [])
        if len(stores) != 1:
            continue
        store = stores[0]
        if read.get("index_register") is not None and (
            store.get("index_fact") != read.get("index_fact")
            or not isinstance(read.get("index_fact"), dict)
            or _pointer_fact(read["index_fact"])
            or stores_per_array_base[key[0]] != 1
        ):
            continue
        start, end = store.get("instruction_offset"), read.get("instruction_offset")
        if (
            isinstance(start, int) and isinstance(end, int)
            and start < end and store.get("path_block") == read.get("path_block")
            and not store.get("conditional") and not read.get("conditional")
            and not any(start < call_offset < end for call_offset in call_offsets)
        ):
            value = store.get("origin")
            stored_origin = store.get("value_origin_id") or (
                value.get("origin_id") if isinstance(value, dict) else None
            )
            loaded_origin = read.get("field_origin_id") or read.get("element_origin_id")
            if isinstance(stored_origin, str) and isinstance(loaded_origin, str):
                result.append((stored_origin, loaded_origin))
    return sorted(set(result))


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


def _spanning_pairs_from_inverted_index(
    index: dict[Any, list[str]],
) -> set[tuple[str, str]]:
    """Represent each shared-fact bucket with a deterministic linear star.

    Similarity edges do not merge object families.  Materializing every pair
    in a common global/size bucket therefore adds quadratic report volume
    without adding evidence.  An edge from the canonical anchor to every other
    member preserves complete bucket membership in linear space and time.
    """

    pairs: set[tuple[str, str]] = set()
    for candidate_ids in index.values():
        members = sorted(set(candidate_ids))
        if len(members) < 2:
            continue
        anchor = members[0]
        pairs.update((anchor, member) for member in members[1:])
    return pairs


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

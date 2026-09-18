"""Bounded register-origin facts for source-free layout evidence."""

from __future__ import annotations

import json
from collections import Counter, defaultdict, deque
from copy import deepcopy
from typing import Any

from .memory_calls import (
    ALLOCATOR_SIZE_ARGUMENTS as _ALLOCATOR_SIZE_ARGUMENTS,
    COPY_ARGUMENTS as _COPY_ARGUMENTS,
    DEALLOCATOR_POINTER_ARGUMENTS,
)
_TRUNCATING_MNEMONICS = {
    "uxtb",
    "uxth",
    "sxtb",
    "sxth",
    "bfc",
    "ubfx",
    "sbfx",
}
_WIDE_TRACE_KEYS = (
    "wide_reachable_instructions",
    "wide_use_sites", "wide_lifecycle_sites", "wide_producers",
    "wide_alias_transfers", "wide_field_accesses", "wide_array_accesses",
    "wide_call_arguments", "wide_call_returns", "wide_comparisons",
    "wide_copy_uses", "wide_storage_escapes", "wide_stack_sites",
    "wide_join_sites",
)


def trace_module_provenance(
    packets: list[Any], known_prototypes: dict[str, Any], *,
    capture_wide_uses: bool = False,
) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]]:
    working = deepcopy(known_prototypes)
    inferred: dict[str, dict[str, Any]] = {}
    packet_by_id = {str(packet.function_id): packet for packet in packets}
    symbol_counts = Counter(_base_symbol(str(packet.symbol)) for packet in packets)
    callers_by_target: dict[str, list[Any]] = defaultdict(list)
    for packet in (sorted(packets, key=lambda item: str(item.function_id))
                   if capture_wide_uses else packets):
        targets = (
            {
                _call_target(instruction)
                for instruction in packet.instructions
                if _call_kind(
                    str(instruction.get("mnemonic", "")).lower().replace(".w", "")
                )[0] is not None
            }
            if capture_wide_uses else
            {_base_symbol(str(call)) for call in packet.calls}
        )
        for target in sorted(value for value in targets if value is not None):
            callers_by_target[target].append(packet)

    traces = {
        packet.function_id: trace_function_provenance(
            packet, working, capture_wide_uses=capture_wide_uses
        )
        for packet in (sorted(packets, key=lambda item: str(item.function_id))
                       if capture_wide_uses else packets)
    }
    inference_candidates = (
        sorted(packets, key=lambda item: str(item.function_id))
        if capture_wide_uses else list(packets)
    )
    for _ in range(len(packets) + 1 if capture_wide_uses else 8):
        additions: dict[str, dict[str, Any]] = {}
        for packet in inference_candidates:
            symbol = _base_symbol(str(packet.symbol))
            if symbol_counts[symbol] != 1:
                continue
            existing = working.get(symbol, {})
            if existing.get("return_role") not in {None, "unknown"}:
                continue
            returns = traces[packet.function_id]["return_values"]
            return_facts = [item.get("value") for item in returns]
            if (
                not return_facts
                or not all(_pointer_return_value(item) for item in return_facts)
                or not any(
                    isinstance(item, dict) and _is_pointer_fact(item)
                    for item in return_facts
                )
            ):
                continue
            record = deepcopy(existing)
            record.setdefault("arguments", [])
            record.setdefault("arguments_complete", False)
            record.setdefault("variadic", False)
            record.setdefault("provenance", "bounded_internal_return")
            record.setdefault("confidence", 0.92)
            record["return_role"] = "pointer"
            record["return_provenance"] = "all_proven_return_paths_are_pointer_like"
            additions[symbol] = record
        additions = {
            symbol: record
            for symbol, record in additions.items()
            if symbol not in inferred
        }
        if not additions:
            if capture_wide_uses:
                _bind_wide_internal_returns(traces, packets, symbol_counts)
            return traces, inferred
        inferred.update(additions)
        working.update(additions)

        # A newly proven return role can change only functions that call that
        # symbol.  Retracing every unrelated function on every propagation
        # round made large C++ corpus scans needlessly quadratic in practice.
        # Preserve packet order so inference and serialized evidence remain
        # deterministic.
        affected_ids = {
            caller.function_id
            for symbol in additions
            for caller in callers_by_target.get(symbol, [])
        }
        inference_candidates = [
            packet_by_id[function_id] for function_id in sorted(affected_ids)
        ]
        for packet in inference_candidates:
            traces[packet.function_id] = trace_function_provenance(
                packet, working, capture_wide_uses=capture_wide_uses
            )
    if capture_wide_uses:
        _bind_wide_internal_returns(traces, packets, symbol_counts)
    return traces, inferred


def trace_function_provenance(
    packet: Any, known_prototypes: dict[str, Any], *,
    capture_wide_uses: bool = False,
) -> dict[str, Any]:
    instructions = sorted(
        packet.instructions, key=lambda item: int(item.get("offset", -1))
    )
    if not instructions:
        result = _empty_trace(packet.function_id)
        if capture_wide_uses:
            result.update({key: [] for key in _WIDE_TRACE_KEYS})
        return result

    blocks, successors = _build_blocks(instructions)
    entry = min(blocks)
    prototype = known_prototypes.get(_base_symbol(str(packet.symbol)), {})
    prototype_arguments = prototype.get("arguments", [])
    initial = {}
    for index in range(4):
        extra: dict[str, Any] = {"argument": f"r{index}"}
        if index < len(prototype_arguments) and isinstance(
            prototype_arguments[index], dict
        ):
            role = prototype_arguments[index].get("role")
            if role:
                extra["role"] = str(role)
        initial[f"r{index}"] = _origin(
            "argument",
            f"{packet.function_id}:arg:r{index}",
            **extra,
        )
    incoming: dict[int, dict[str, dict[str, Any]]] = {entry: initial}
    joins: list[dict[str, Any]] = []
    queue: deque[int] = deque([entry])
    queued = {entry}
    while queue:
        block = queue.popleft()
        queued.discard(block)
        outgoing, _ = _transfer_block(
            packet.function_id,
            blocks[block],
            incoming[block],
            known_prototypes,
            collect=False,
            capture_wide_uses=capture_wide_uses,
        )
        for successor in successors.get(block, []):
            if capture_wide_uses and successor in incoming:
                joins.extend(_wide_join_records(
                    packet.function_id, successor, block,
                    incoming[successor], outgoing,
                ))
            merged = _merge_states(incoming.get(successor), outgoing)
            if capture_wide_uses and successor in incoming:
                merged = _merge_wide_join_candidates(
                    packet.function_id, successor, incoming[successor],
                    outgoing, merged,
                )
            if merged != incoming.get(successor):
                incoming[successor] = merged
                if successor not in queued:
                    queue.append(successor)
                    queued.add(successor)

    collected: dict[str, list[dict[str, Any]]] = defaultdict(list)
    conditional_blocks = (
        _wide_conditional_blocks(entry, successors, set(incoming))
        if capture_wide_uses else set()
    )
    for block in sorted(blocks):
        if block not in incoming:
            continue
        _, events = _transfer_block(
            packet.function_id,
            blocks[block],
            incoming[block],
            known_prototypes,
            collect=True,
            capture_wide_uses=capture_wide_uses,
            path_conditional=block in conditional_blocks,
        )
        for kind, values in events.items():
            collected[kind].extend(values)

    result = _empty_trace(packet.function_id)
    if capture_wide_uses:
        result.update({key: [] for key in _WIDE_TRACE_KEYS})
    for key in result:
        if key in {"function_id", "fact_policy"}:
            continue
        values = collected.get(key, [])
        result[key] = (
            _unique_wide_records(values) if key in _WIDE_TRACE_KEYS
            else _unique_records(values)
        )
    if capture_wide_uses:
        result["wide_join_sites"] = _unique_wide_records(joins)
        _complete_wide_trace(result, packet, known_prototypes, initial)
        for key in ("wide_use_sites", "wide_lifecycle_sites"):
            result[key].sort(
                key=lambda item: (
                    int(item["instruction_offset"]), str(item["site_id"])
                )
            )
    return result


def _wide_join_records(
    function_id: str,
    successor: int,
    predecessor: int,
    current: dict[str, dict[str, Any]],
    incoming: dict[str, dict[str, Any]],
) -> list[dict[str, Any]]:
    records = []
    for register in sorted(set(current) | set(incoming)):
        left, right = current.get(register), incoming.get(register)
        if left == right or not any(
            isinstance(fact, dict) and (
                _is_pointer_fact(fact) or fact.get("kind") in {
                    "field_value", "unresolved_pointer_candidate",
                }
            ) for fact in (left, right)
        ):
            continue
        nullable = (
            any(isinstance(fact, dict) and _is_pointer_fact(fact)
                for fact in (left, right))
            and any(isinstance(fact, dict)
                    and fact.get("kind") == "constant"
                    and fact.get("value") == 0
                    for fact in (left, right))
        )
        records.append({
            "site_id": f"{function_id}:join:{successor}:{predecessor}:{register}",
            "function_id": function_id,
            "instruction_offset": successor,
            "path_block": predecessor,
            "register": register,
            "incoming": _fact_reference(right) if right else None,
            "existing": _fact_reference(left) if left else None,
            "kind": "nullable_pointer_candidate" if nullable else "role_conflict",
            "reason_code": (
                "UNRESOLVED_POINTER_PRODUCER" if nullable
                else "POINTER_ROLE_CONFLICT"
            ),
        })
    return records


def _merge_wide_join_candidates(
    function_id: str,
    successor: int,
    current: dict[str, dict[str, Any]],
    incoming: dict[str, dict[str, Any]],
    merged: dict[str, dict[str, Any]],
) -> dict[str, dict[str, Any]]:
    """Keep uncertainty observable without preserving a nonidentical role."""

    for register in sorted(set(current) | set(incoming)):
        if register in merged:
            continue
        facts = (current.get(register), incoming.get(register))
        relevant = any(
            isinstance(fact, dict) and (
                _is_pointer_fact(fact) or fact.get("kind") in {
                    "field_value", "unresolved_pointer_candidate",
                }
            ) for fact in facts
        )
        if not relevant:
            continue
        source_origins = [
            str(origin)
            for fact in facts if isinstance(fact, dict)
            for origin in (
                fact.get("possible_origin_ids", [])
                if fact.get("kind") == "unresolved_pointer_candidate" else
                [fact.get("origin_id")]
            )
            if origin is not None
        ]
        nullable = any(
            isinstance(fact, dict)
            and fact.get("kind") == "constant" and fact.get("value") == 0
            for fact in facts
        )
        merged[register] = _wide_unresolved_candidate(
            function_id, successor, register, source_origins,
            conditional=True,
            reason_code=(
                "UNRESOLVED_POINTER_PRODUCER" if nullable or None in facts
                else "POINTER_ROLE_CONFLICT"
            ),
        )
    return merged


def _unique_wide_records(values: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Deduplicate complete wide facts without collapsing distinct path facts."""

    by_value = {
        json.dumps(value, sort_keys=True, separators=(",", ":")): value
        for value in values
    }
    return [by_value[key] for key in sorted(by_value)]


def _complete_wide_trace(
    trace: dict[str, Any],
    packet: Any,
    known_prototypes: dict[str, Any],
    initial: dict[str, dict[str, Any]],
) -> None:
    """Index wide facts from the existing reachable event stream."""

    function_id = str(packet.function_id)
    producers: list[dict[str, Any]] = []
    entry_prototype = known_prototypes.get(_base_symbol(str(packet.symbol)), {})
    for register, fact in sorted(initial.items()):
        producers.append({
            "site_id": f"{function_id}:producer:entry:{register}",
            "function_id": function_id,
            "instruction_offset": None,
            "origin_id": fact["origin_id"],
            "role": fact.get("role", "unresolved"),
            "kind": "argument",
            "register": register,
            "prototype_provenance": entry_prototype.get("provenance"),
        })
    for symbol in sorted({_base_symbol(str(item)) for item in packet.global_references}):
        producers.append({
            "site_id": f"{function_id}:producer:global:{symbol}",
            "function_id": function_id,
            "instruction_offset": None,
            "origin_id": f"{function_id}:global:{symbol}",
            "role": "unresolved",
            "kind": "address_of_global_candidate",
            "symbol": symbol,
            "reason_code": "GLOBAL_POINTER_RELOCATION_UNRESOLVED",
        })
    for site in trace["allocation_sites"]:
        producers.append({
            "site_id": f"{function_id}:producer:{site['instruction_offset']}:allocation",
            "function_id": function_id,
            "instruction_offset": site["instruction_offset"],
            "origin_id": site["result_origin_id"],
            "role": "pointer",
            "kind": "allocation",
            "conditional": site["conditional"],
            "allocator": site["allocator"],
        })
    for call in trace["call_sites"]:
        offset = call["instruction_offset"]
        target = call.get("target")
        prototype = known_prototypes.get(target or "", {})
        arguments = prototype.get("arguments", [])
        if not isinstance(arguments, list):
            arguments = []
        argument_count = (
            len(arguments) if prototype.get("arguments_complete") is True
            else max(4, len(arguments))
        )
        for ordinal in range(argument_count):
            register = f"r{ordinal}"
            value = call["arguments"].get(register) if ordinal < 4 else None
            declared = arguments[ordinal] if ordinal < len(arguments) else None
            declared_role = declared.get("role") if isinstance(declared, dict) else None
            actual_role = _wide_fact_role(value) if value else "unresolved"
            if actual_role == "null" and declared_role not in {
                "pointer", "code_pointer",
            }:
                actual_role = "scalar"
            reason = None
            if target is None:
                reason = "INDIRECT_CALL_TARGET_UNRESOLVED"
            elif ordinal >= 4:
                reason = "SOURCE_STACK_SLOT_UNRESOLVED"
            elif prototype.get("variadic") is True:
                reason = "CALL_LAYOUT_CONTRACT_MISSING"
            elif (value is None or actual_role == "unresolved") and declared_role in {
                "pointer", "code_pointer",
            }:
                reason = (
                    value.get("reason_code", "UNRESOLVED_POINTER_PRODUCER")
                    if isinstance(value, dict) else "UNRESOLVED_POINTER_PRODUCER"
                )
            elif declared_role in {"pointer", "code_pointer"} and actual_role not in {
                declared_role, "null", "unresolved",
            }:
                reason = (
                    "MIXED_CODE_DATA_POINTER"
                    if actual_role in {"pointer", "code_pointer"}
                    else "POINTER_ROLE_CONFLICT"
                )
            elif actual_role in {"pointer", "code_pointer"} and declared_role not in {
                actual_role, None,
            }:
                reason = "POINTER_ROLE_CONFLICT"
            elif actual_role in {"pointer", "code_pointer"} and declared_role is None:
                reason = "CALL_LAYOUT_CONTRACT_MISSING"
            trace["wide_call_arguments"].append({
                "site_id": f"{function_id}:call_arg:{offset}:{ordinal}",
                "function_id": function_id,
                "instruction_offset": offset,
                "call_site": call["site_id"],
                "target": target,
                "target_set": [target] if target else [],
                "argument_ordinal": ordinal,
                "value": value,
                "value_origin_id": value.get("origin_id") if value else None,
                "value_role": actual_role,
                "value_bias": int(value.get("bias", 0)) if value else None,
                "declared_role": declared_role,
                "prototype_provenance": prototype.get("provenance"),
                "conditional": call["conditional"],
                "reason_code": reason,
            })
        return_role = prototype.get("return_role")
        trace["wide_call_returns"].append({
            "site_id": f"{function_id}:call_return:{offset}",
            "function_id": function_id,
            "instruction_offset": offset,
            "call_site": call["site_id"],
            "target": target,
            "result_origin_id": (
                f"{function_id}:allocation:{offset}" if target in _ALLOCATOR_SIZE_ARGUMENTS
                else f"{function_id}:call_return:{offset}"
            ),
            "role": "pointer" if target in _ALLOCATOR_SIZE_ARGUMENTS else (
                return_role or "unresolved"
            ),
            "prototype_provenance": prototype.get("provenance"),
            "conditional": call["conditional"],
            "return_site_facts": [],
        })
        if target not in _ALLOCATOR_SIZE_ARGUMENTS and return_role in {
            "pointer", "code_pointer",
        }:
            producers.append({
                "site_id": f"{function_id}:producer:{offset}:call_return",
                "function_id": function_id,
                "instruction_offset": offset,
                "origin_id": f"{function_id}:call_return:{offset}",
                "role": return_role,
                "kind": "call_return",
                "target": target,
                "conditional": call["conditional"],
                "prototype_provenance": prototype.get("provenance"),
            })
    roles_by_field: dict[str, set[str]] = defaultdict(set)
    for item in trace["field_flows"]:
        if item.get("kind") == "load_use" and item.get("inferred_role") in {
            "pointer", "code_pointer",
        }:
            roles_by_field[str(item["field_origin_id"])].add(
                str(item["inferred_role"])
            )
    for access in trace["object_accesses"]:
        if access["direction"] != "read":
            continue
        offset = access["instruction_offset"]
        origin = access["object_origin"].get("origin_id")
        source_offset = access["object_offset"]
        field_origin = (
            f"{origin}:element:{offset}:{access.get('index_shift', 0)}"
            if access.get("index") else f"{origin}:field:{source_offset}"
        )
        inferred_roles = roles_by_field.get(field_origin, set())
        inferred_role = (
            next(iter(inferred_roles)) if len(inferred_roles) == 1
            else "unresolved"
        )
        producers.append({
            "site_id": f"{function_id}:producer:{offset}:field",
            "function_id": function_id,
            "instruction_offset": offset,
            "origin_id": field_origin,
            "role": "unresolved",
            "inferred_role": inferred_role,
            "family_id": None,
            "kind": "loaded_pointer_field_candidate",
            "object_origin_id": origin,
            "source_offset": source_offset,
            "source_width": access["width"],
            "reason_code": (
                "MIXED_CODE_DATA_POINTER" if len(inferred_roles) > 1 else
                "LAYOUT_FAMILY_INCOMPLETE" if inferred_role in {
                    "pointer", "code_pointer",
                } else "UNRESOLVED_POINTER_PRODUCER"
            ),
        })
    reachable = {
        item["instruction_offset"]
        for item in trace["wide_reachable_instructions"]
    }
    for instruction in packet.instructions:
        offset = int(instruction.get("offset", -1))
        if offset not in reachable:
            continue
        mnemonic = str(instruction.get("mnemonic", "")).lower().replace(".w", "")
        global_symbol = (
            instruction.get("symbolic_reference") or instruction.get("relocation")
        )
        if isinstance(global_symbol, str) and global_symbol and (
            _call_kind(mnemonic)[0] is None
        ):
            global_symbol = _base_symbol(global_symbol)
            producers.append({
                "site_id": f"{function_id}:producer:{offset}:global",
                "function_id": function_id,
                "instruction_offset": offset,
                "origin_id": f"{function_id}:global:{global_symbol}:{offset}",
                "role": "unresolved",
                "kind": "address_of_global_candidate",
                "symbol": global_symbol,
                "reference_kind": instruction.get("symbolic_reference_kind"),
                "reason_code": "GLOBAL_POINTER_RELOCATION_UNRESOLVED",
            })
        if mnemonic in {"mov", "movs", "movw"} and _immediate_operand(
            instruction.get("operands", []), 1
        ) == 0:
            register = _register_operand(instruction.get("operands", []), 0)
            if register:
                producers.append({
                    "site_id": f"{function_id}:producer:{offset}:null",
                    "function_id": function_id,
                    "instruction_offset": offset,
                    "origin_id": f"{function_id}:null:{offset}:{register}",
                    "role": "null_candidate",
                    "kind": "null",
                    "register": register,
                })
        for access in _instruction_accesses(instruction):
            if str(access.get("base")).lower() != "sp":
                continue
            trace["wide_stack_sites"].append({
                "site_id": f"{function_id}:stack:{offset}",
                "function_id": function_id,
                "instruction_offset": offset,
                "source_offset": access["offset"],
                "width": access["width"],
                "direction": access["direction"],
                "writeback": access["writeback"],
                "role": "unresolved",
                "reason_code": "SOURCE_STACK_SLOT_UNRESOLVED",
            })
    for use in trace["wide_use_sites"]:
        kind = use["kind"]
        if use["origin"].get("kind") == "unresolved_pointer_candidate":
            producers.append({
                "site_id": f"{use['origin']['origin_id']}:producer",
                "function_id": function_id,
                "instruction_offset": use["origin"].get("producer_offset"),
                "origin_id": use["origin"]["origin_id"],
                "role": "unresolved",
                "kind": "unresolved",
                "possible_origin_ids": use["origin"].get("possible_origin_ids", []),
                "reason_code": use["origin"].get(
                    "reason_code", "UNRESOLVED_POINTER_PRODUCER"
                ),
            })
        if kind == "alias_transfer":
            trace["wide_alias_transfers"].append({
                "site_id": use["site_id"],
                "function_id": function_id,
                "instruction_offset": use["instruction_offset"],
                "source_origin_id": use["origin"].get("origin_id"),
                "destination_origin_id": use["origin"].get("origin_id"),
                "destination_register": use.get("destination"),
                "constant_bias": use["bias"],
                "operation": use["operation"],
                "path_block": use["path_block"],
                "conditional": use["conditional"],
            })
            if str(use["operation"]).startswith(("add", "sub")):
                trace["wide_comparisons"].append({
                    **use,
                    "kind": "pointer_bias_arithmetic",
                    "constant": use["bias"],
                    "result_role": use["role"],
                    "wrapping_or_truncation_observable": "unresolved",
                })
        elif kind in {"field_access", "array_access"}:
            record = dict(use)
            record["object_origin_id"] = use["origin"].get("origin_id")
            if kind == "array_access":
                record["element_origin_id"] = (
                    f"{record['object_origin_id']}:element:"
                    f"{use['instruction_offset']}:"
                    f"{(use.get('source_stride') or 1).bit_length() - 1}"
                )
            elif record["direction"] == "read":
                record["field_origin_id"] = (
                    f"{record['object_origin_id']}:field:{record['source_offset']}"
                )
            trace[
                "wide_array_accesses" if kind == "array_access"
                else "wide_field_accesses"
            ].append(record)
        elif kind in {
            "comparison", "null_comparison", "pointer_equality",
            "pointer_difference", "arithmetic",
        }:
            trace["wide_comparisons"].append(dict(use))
            if kind == "arithmetic" or (
                kind == "pointer_difference"
                and not use.get("same_static_origin_candidate")
            ):
                trace["wide_storage_escapes"].append({
                    "site_id": use["site_id"],
                    "function_id": function_id,
                    "instruction_offset": use["instruction_offset"],
                    "destination_kind": "integer",
                    "destination_register": use.get("destination"),
                    "value_origin_id": use["origin"].get("origin_id"),
                    "reason_code": use.get("reason_code"),
                })
        elif kind in {"storage_escape", "return"}:
            trace["wide_storage_escapes"].append(dict(use))
        elif kind == "unresolved":
            trace["wide_storage_escapes"].append({
                "site_id": use["site_id"],
                "function_id": function_id,
                "instruction_offset": use["instruction_offset"],
                "destination_kind": "unresolved",
                "value_origin_id": use["origin"].get("origin_id"),
                "reason_code": use.get("reason_code"),
            })
    for copy in trace["copy_sites"]:
        copy_reason = (
            "UNRESOLVED_POINTER_PRODUCER"
            if copy["source"] is None or copy["destination"] is None else
            "COPY_SIZE_UNRESOLVED" if copy["armv7_size"] is None else
            "POINTER_ROLE_CONFLICT" if _wide_fact_role(copy["armv7_size"]) in {
                "pointer", "code_pointer",
            } else None
        )
        trace["wide_copy_uses"].append({
            "site_id": copy["site_id"],
            "function_id": function_id,
            "instruction_offset": copy["instruction_offset"],
            "operation": copy["callee"],
            "source": copy["source"],
            "destination": copy["destination"],
            "source_origin_id": (
                copy["source"].get("origin_id") if copy["source"] else None
            ),
            "destination_origin_id": (
                copy["destination"].get("origin_id")
                if copy["destination"] else None
            ),
            "byte_count": copy["armv7_size"],
            "layout_affected": "unresolved",
            "source_layout_widened": "unresolved",
            "destination_layout_widened": "unresolved",
            "reason_code": copy_reason,
        })
    for argument in trace["wide_call_arguments"]:
        if argument["value_role"] in {"pointer", "code_pointer"} or (
            argument["declared_role"] in {"pointer", "code_pointer"}
            and argument["value"] is not None
        ):
            trace["wide_storage_escapes"].append({
                "site_id": argument["site_id"],
                "function_id": function_id,
                "instruction_offset": argument["instruction_offset"],
                "destination_kind": "external_call" if argument["target"] else "unresolved_call",
                "target": argument["target"],
                "value_origin_id": argument["value_origin_id"],
                "reason_code": argument["reason_code"],
            })
    return_escapes = {
        item["instruction_offset"]: item
        for item in trace["wide_storage_escapes"]
        if item.get("destination_kind") == "return"
    }
    declared_return = entry_prototype.get("return_role")
    for returned in trace["return_values"]:
        value = returned.get("value")
        actual_role = _wide_fact_role(value) if isinstance(value, dict) else "unresolved"
        if declared_return not in {"pointer", "code_pointer"} and actual_role not in {
            "pointer", "code_pointer",
        }:
            continue
        reason = None
        if declared_return in {"pointer", "code_pointer"}:
            if actual_role == "unresolved":
                reason = "UNRESOLVED_POINTER_PRODUCER"
            elif actual_role not in {declared_return, "null"}:
                reason = (
                    "MIXED_CODE_DATA_POINTER"
                    if actual_role in {"pointer", "code_pointer"}
                    else "POINTER_ROLE_CONFLICT"
                )
        elif declared_return is not None and actual_role in {
            "pointer", "code_pointer",
        }:
            reason = "POINTER_ROLE_CONFLICT"
        offset = returned["instruction_offset"]
        escape = return_escapes.get(offset)
        if escape is None:
            trace["wide_storage_escapes"].append({
                "site_id": returned["site_id"],
                "function_id": function_id,
                "instruction_offset": offset,
                "destination_kind": "return",
                "value_origin_id": value.get("origin_id") if isinstance(value, dict) else None,
                "value_role": actual_role,
                "conditional": returned.get("conditional", False),
                "reason_code": reason,
            })
        else:
            escape["value_origin_id"] = (
                value.get("origin_id") if isinstance(value, dict) else None
            )
            escape["value_role"] = actual_role
            escape["reason_code"] = reason
    trace["wide_producers"] = _unique_wide_records(producers)
    for key in _WIDE_TRACE_KEYS:
        if key not in {"wide_use_sites", "wide_lifecycle_sites", "wide_producers", "wide_join_sites"}:
            trace[key] = _unique_wide_records(trace[key])


def _bind_wide_internal_returns(
    traces: dict[str, dict[str, Any]],
    packets: list[Any],
    symbol_counts: Counter[str],
) -> None:
    by_symbol = {
        _base_symbol(str(packet.symbol)): str(packet.function_id)
        for packet in packets
        if symbol_counts[_base_symbol(str(packet.symbol))] == 1
    }
    for trace in traces.values():
        for escape in trace["wide_storage_escapes"]:
            if escape.get("destination_kind") != "external_call":
                continue
            callee_id = by_symbol.get(escape.get("target"))
            escape["destination_kind"] = (
                "internal_call" if callee_id else "external_call"
            )
            if callee_id:
                escape["target_function_id"] = callee_id
        for call in trace["wide_call_returns"]:
            callee_id = by_symbol.get(call.get("target"))
            if callee_id is None:
                continue
            call["target_function_id"] = callee_id
            call["return_site_facts"] = [
                dict(item) for item in traces[callee_id]["return_values"]
            ]
            if call["role"] in {"pointer", "code_pointer"}:
                returned = call["return_site_facts"]
                if not returned:
                    call["reason_code"] = "UNRESOLVED_POINTER_PRODUCER"
                elif any(
                    _wide_fact_role(item["value"]) not in {call["role"], "null"}
                    if isinstance(item.get("value"), dict) else True
                    for item in returned
                ):
                    call["reason_code"] = "POINTER_ROLE_CONFLICT"
                elif any(
                    isinstance(item.get("value"), dict)
                    and item["value"].get("kind") == "constant"
                    and item["value"].get("value") == 0
                    for item in returned
                ) and any(
                    isinstance(item.get("value"), dict)
                    and _is_pointer_fact(item["value"])
                    for item in returned
                ):
                    families = {
                        item["value"].get("family_id")
                        for item in returned
                        if isinstance(item.get("value"), dict)
                        and _is_pointer_fact(item["value"])
                    }
                    if None in families or len(families) != 1:
                        call["reason_code"] = "LAYOUT_FAMILY_INCOMPLETE"


def _empty_trace(function_id: str) -> dict[str, Any]:
    return {
        "function_id": function_id,
        "fact_policy": "merge_only_identical_kill_on_unknown",
        "object_accesses": [],
        "allocation_sites": [],
        "copy_sites": [],
        "stride_sites": [],
        "field_flows": [],
        "call_sites": [],
        "truncations": [],
        "return_values": [],
    }


def _transfer_block(
    function_id: str,
    instructions: list[dict[str, Any]],
    incoming: dict[str, dict[str, Any]],
    known_prototypes: dict[str, Any],
    *,
    collect: bool,
    capture_wide_uses: bool = False,
    path_conditional: bool = False,
) -> tuple[dict[str, dict[str, Any]], dict[str, list[dict[str, Any]]]]:
    state = deepcopy(incoming)
    events: dict[str, list[dict[str, Any]]] = defaultdict(list)
    path_block = int(instructions[0].get("offset", -1))
    for instruction_index, instruction in enumerate(instructions):
        offset = int(instruction.get("offset", -1))
        mnemonic = str(instruction.get("mnemonic", "")).lower().replace(".w", "")
        operands = instruction.get("operands", [])
        conditional_data = _conditional_data_instruction(mnemonic)
        memory_result: tuple[str, dict[str, Any]] | None = None

        if capture_wide_uses:
            _emit(
                events, "wide_reachable_instructions",
                {"instruction_offset": offset}, collect,
            )
            _record_wide_use_sites(
                events, function_id, instruction, state, known_prototypes,
                path_block=path_block, collect=collect,
                path_conditional=path_conditional,
                following_mnemonic=(
                    str(instructions[instruction_index + 1].get("mnemonic", ""))
                    .lower().replace(".w", "")
                    if instruction_index + 1 < len(instructions) else None
                ),
            )

        for access in _instruction_accesses(instruction):
            base = access.get("base")
            base_fact = state.get(str(base))
            if base_fact is None or base_fact.get("kind") in {
                "constant", "unresolved_pointer_candidate",
            }:
                continue
            base_fact["pointer_evidence"] = True
            object_offset = int(base_fact.get("bias", 0)) + int(
                access.get("offset", 0)
            )
            object_access = {
                **access,
                "object_origin": _origin_reference(base_fact),
                "object_offset": object_offset,
                "evidence": "register origin reaches a memory base",
            }
            root_argument = base_fact.get("argument")
            if root_argument:
                object_access["base_argument"] = root_argument
            _emit(events, "object_accesses", object_access, collect)

            index = access.get("index")
            element_origin_id = (
                f"{base_fact['origin_id']}:element:"
                f"{offset}:{int(access.get('index_shift', 0))}"
            )
            if index:
                stored_value = (
                    state.get(_register_operand(operands, 0) or "")
                    if access.get("direction") == "write" else None
                )
                _emit(
                    events,
                    "stride_sites",
                    {
                        "site_id": f"{function_id}:stride:{offset}",
                        "function_id": function_id,
                        "instruction_offset": offset,
                        "object_origin_id": base_fact["origin_id"],
                        "armv7_stride": (
                            1 << int(access.get("index_shift", 0))
                        ),
                        "access_width": int(access.get("width", 4)),
                        "element_origin_id": element_origin_id,
                        "pointer_evidence": bool(
                            capture_wide_uses
                            and isinstance(stored_value, dict)
                            and _wide_fact_role(stored_value) == "pointer"
                        ),
                    },
                    collect,
                )

            if access.get("direction") == "read":
                destination = _register_operand(operands, 0)
                if destination and not conditional_data:
                    memory_result = (
                        destination,
                        _origin(
                            "field_value",
                            (
                                element_origin_id
                                if index
                                else f"{base_fact['origin_id']}:field:{object_offset}"
                            ),
                            source_object_id=base_fact["origin_id"],
                            source_offset=object_offset,
                        ),
                    )
            elif access.get("direction") == "write":
                source = _register_operand(operands, 0)
                source_fact = state.get(source) if source else None
                if source_fact:
                    _emit(
                        events,
                        "field_flows",
                        {
                            "site_id": f"{function_id}:field_store:{offset}",
                            "function_id": function_id,
                            "kind": "store",
                            "object_origin_id": base_fact["origin_id"],
                            "armv7_offset": object_offset,
                            "value": _fact_reference(source_fact),
                        },
                        collect,
                    )

        for operand in operands:
            if operand.get("type") != "memory":
                continue
            base_fact = state.get(str(operand.get("base")))
            if base_fact and base_fact.get("kind") == "field_value":
                _emit_pointer_use(
                    events, function_id, offset, base_fact, "used_as_address", collect
                )

        propagated = (
            None
            if conditional_data
            else _propagated_fact(
                mnemonic, operands, state, capture_wide_uses=capture_wide_uses
            )
        )
        destination = _register_operand(operands, 0)
        if mnemonic in _TRUNCATING_MNEMONICS and len(operands) >= 2:
            source = _register_operand(operands, 1)
            source_fact = state.get(source) if source else None
            if source_fact and _is_pointer_fact(source_fact):
                _emit(
                    events,
                    "truncations",
                    {
                        "site_id": f"{function_id}:truncate:{offset}",
                        "function_id": function_id,
                        "instruction_offset": offset,
                        "source": _fact_reference(source_fact),
                        "operation": mnemonic,
                    },
                    collect,
                )

        call_kind, conditional_call = _call_kind(mnemonic)
        is_call = call_kind is not None
        if is_call:
            target = _call_target(instruction)
            prototype = known_prototypes.get(target or "", {})
            prior_r0 = state.get("r0")
            arguments = {
                f"r{index}": _fact_reference(state[f"r{index}"])
                for index in range(4)
                if f"r{index}" in state
            }
            call_site = {
                "site_id": f"{function_id}:call:{offset}",
                "function_id": function_id,
                "instruction_offset": offset,
                "target": target,
                "arguments": arguments,
                "conditional": conditional_call or path_conditional,
            }
            _emit(events, "call_sites", call_site, collect)
            if capture_wide_uses and (
                target in _ALLOCATOR_SIZE_ARGUMENTS
                or target in DEALLOCATOR_POINTER_ARGUMENTS
            ):
                source_pointer = (
                    _state_reference(
                        state, f"r{DEALLOCATOR_POINTER_ARGUMENTS[target]}"
                    ) if target in DEALLOCATOR_POINTER_ARGUMENTS else None
                )
                _emit(
                    events,
                    "wide_lifecycle_sites",
                    {
                        "site_id": f"{function_id}:lifecycle:{offset}",
                        "function_id": function_id,
                        "instruction_offset": offset,
                        "operation": (
                            "resize" if target == "realloc" else
                            "allocate" if target in _ALLOCATOR_SIZE_ARGUMENTS else
                            "deallocate"
                        ),
                        "symbol": target,
                        "old_object": _state_reference(state, "r0")
                        if target == "realloc" else None,
                        "source_pointer": source_pointer,
                        "source_size_arguments": [
                            _state_reference(state, f"r{index}")
                            for index in _ALLOCATOR_SIZE_ARGUMENTS.get(target, ())
                        ],
                        "result_origin_id": f"{function_id}:allocation:{offset}"
                        if target in _ALLOCATOR_SIZE_ARGUMENTS else None,
                        "object_origin_id": (
                            f"{function_id}:allocation:{offset}"
                            if target in _ALLOCATOR_SIZE_ARGUMENTS else
                            source_pointer.get("origin_id")
                            if source_pointer else None
                        ),
                        "conditional": conditional_call or path_conditional,
                        "failure_null_path": (
                            "may_return_null" if target in _ALLOCATOR_SIZE_ARGUMENTS
                            else "not_applicable"
                        ),
                    },
                    collect,
                )
            for index, argument in enumerate(
                prototype.get("arguments", [])
            ):
                if not isinstance(argument, dict) or argument.get(
                    "role"
                ) not in {"pointer", "code_pointer"}:
                    continue
                fact = state.get(f"r{index}")
                if fact and fact.get("kind") == "field_value":
                    _emit_pointer_use(
                        events,
                        function_id,
                        offset,
                        fact,
                        (
                            "passed_to_code_pointer_argument"
                            if argument.get("role") == "code_pointer"
                            else "passed_to_pointer_argument"
                        ),
                        collect,
                    )
            if target in _ALLOCATOR_SIZE_ARGUMENTS:
                site_id = f"{function_id}:allocation:{offset}"
                size = _allocation_size(
                    target, _ALLOCATOR_SIZE_ARGUMENTS[target], state
                )
                _emit(
                    events,
                    "allocation_sites",
                    {
                        "site_id": site_id,
                        "function_id": function_id,
                        "instruction_offset": offset,
                        "allocator": target,
                        "armv7_size": size,
                        "result_origin_id": site_id,
                        "source": (
                            _state_reference(state, "r0")
                            if target == "realloc"
                            else None
                        ),
                        "conditional": conditional_call or path_conditional,
                    },
                    collect,
                )
            if target in _COPY_ARGUMENTS:
                destination_index, source_index, size_index = _COPY_ARGUMENTS[target]
                _emit(
                    events,
                    "copy_sites",
                    {
                        "site_id": f"{function_id}:copy:{offset}",
                        "function_id": function_id,
                        "instruction_offset": offset,
                        "callee": target,
                        "destination": _state_reference(
                            state, f"r{destination_index}"
                        ),
                        "source": _state_reference(state, f"r{source_index}"),
                        "armv7_size": _state_reference(
                            state, f"r{size_index}"
                        ),
                    },
                    collect,
                )
            for register in ("r0", "r1", "r2", "r3", "r12"):
                state.pop(register, None)
            if capture_wide_uses and conditional_call and (
                target in _ALLOCATOR_SIZE_ARGUMENTS
                or prototype.get("return_role") in {"pointer", "code_pointer"}
            ):
                possible = (
                    [str(prior_r0["origin_id"])]
                    if isinstance(prior_r0, dict) and prior_r0.get("origin_id")
                    else []
                )
                possible.append(
                    f"{function_id}:allocation:{offset}"
                    if target in _ALLOCATOR_SIZE_ARGUMENTS
                    else f"{function_id}:call_return:{offset}"
                )
                state["r0"] = _wide_unresolved_candidate(
                    function_id, offset, "r0", possible, conditional=True
                )
            if target in _ALLOCATOR_SIZE_ARGUMENTS and not conditional_call:
                state["r0"] = _origin(
                    "allocation", f"{function_id}:allocation:{offset}"
                )
            elif not conditional_call:
                return_role = prototype.get("return_role")
                if return_role in {"pointer", "code_pointer"}:
                    state["r0"] = _origin(
                        "call_return",
                        f"{function_id}:call_return:{offset}",
                        callee=target,
                        **({"role": return_role} if capture_wide_uses else {}),
                    )
                elif return_role in {"size", "signed_integer_64"}:
                    state["r0"] = {
                        "kind": "size",
                        "origin_id": f"{function_id}:call_return:{offset}",
                        "expression": f"{target or 'call'}()",
                    }
            continue

        if mnemonic in {"bx", "blx"} and operands:
            target_register = _register_operand(operands, 0)
            target_fact = state.get(target_register) if target_register else None
            if target_fact and target_fact.get("kind") == "field_value":
                _emit_pointer_use(
                    events,
                    function_id,
                    offset,
                    target_fact,
                    "used_as_code_address",
                    collect,
                )

        if _is_return_instruction(instruction):
            _emit(
                events,
                "return_values",
                {
                    "site_id": f"{function_id}:return:{offset}",
                    "function_id": function_id,
                    "instruction_offset": offset,
                    "value": _state_reference(state, "r0"),
                    "conditional": path_conditional or _conditional_data_instruction(mnemonic),
                },
                collect,
            )

        written = {
            str(register)
            for register in instruction.get("registers_written", [])
            if str(register).startswith("r")
        }
        wide_sources = (
            sorted({
                str(state[register]["origin_id"])
                for register in instruction.get("registers_read", [])
                if register in state
                and state[register].get("origin_id")
                and (_is_pointer_fact(state[register])
                     or state[register].get("kind") in {
                         "field_value", "unresolved_pointer_candidate",
                     })
            })
            if capture_wide_uses else []
        )
        for register in written:
            state.pop(register, None)
        if (
            destination
            and destination.startswith("r")
            and _first_operand_is_written(mnemonic, destination, written)
        ):
            state.pop(destination, None)
        if propagated is not None and destination:
            state[destination] = propagated
        elif memory_result is not None:
            state[memory_result[0]] = memory_result[1]
        elif (
            capture_wide_uses and destination and destination in written
            and wide_sources
        ):
            state[destination] = _wide_unresolved_candidate(
                function_id, offset, destination, wide_sources,
                conditional=conditional_data,
            )
    return state, events


def _instruction_accesses(instruction: dict[str, Any]) -> list[dict[str, Any]]:
    offset = int(instruction.get("offset", -1))
    mnemonic = str(instruction.get("mnemonic", "")).lower()
    result: list[dict[str, Any]] = []
    for operand in instruction.get("operands", []):
        if operand.get("type") != "memory":
            continue
        result.append(
            {
                "instruction_offset": offset,
                "mnemonic": mnemonic,
                "base": operand.get("base"),
                "index": operand.get("index"),
                "offset": int(operand.get("displacement", 0)),
                "width": _memory_width(mnemonic),
                "direction": (
                    "read"
                    if mnemonic.startswith(("ldr", "ldm", "vldr"))
                    else "write"
                ),
                "writeback": bool(instruction.get("writeback")),
                "index_shift": (
                    int(operand.get("shift_value", 0))
                    if operand.get("index")
                    else 0
                ),
            }
        )
    return result


def _record_wide_use_sites(
    events: dict[str, list[dict[str, Any]]],
    function_id: str,
    instruction: dict[str, Any],
    state: dict[str, dict[str, Any]],
    known_prototypes: dict[str, Any],
    *,
    path_block: int,
    collect: bool,
    following_mnemonic: str | None,
    path_conditional: bool,
) -> None:
    """Record every reachable read of a proven or possible pointer origin.

    The record is deliberately a use fact, not an admission decision. A later
    closure pass must match it to a frozen family and reject unresolved kinds.
    """

    offset = int(instruction.get("offset", -1))
    mnemonic = str(instruction.get("mnemonic", "")).lower().replace(".w", "")
    operands = instruction.get("operands", [])
    accesses = _instruction_accesses(instruction)
    call_kind, conditional_call = _call_kind(mnemonic)
    target = _call_target(instruction) if call_kind else None
    prototype = known_prototypes.get(target or "", {}) if call_kind else {}
    prototype_arguments = prototype.get("arguments", []) if isinstance(prototype, dict) else []
    reads = {
        str(register).lower()
        for register in instruction.get("registers_read", [])
        if str(register).lower().startswith("r")
    }
    first = _register_operand(operands, 0)
    written = {
        str(register).lower()
        for register in instruction.get("registers_written", [])
    }
    first_is_written = bool(first and _first_operand_is_written(mnemonic, first, written))
    equality_branch = following_mnemonic in {"beq", "bne"}
    for index, operand in enumerate(operands):
        if not isinstance(operand, dict):
            continue
        if operand.get("type") == "register":
            name = str(operand.get("name", "")).lower()
            if name.startswith("r") and (index != 0 or not first_is_written):
                reads.add(name)
        elif operand.get("type") == "memory":
            for name in (operand.get("base"), operand.get("index")):
                if isinstance(name, str) and name.lower().startswith("r"):
                    reads.add(name.lower())
    if call_kind:
        argument_count = (
            min(len(prototype_arguments), 4)
            if isinstance(prototype, dict)
            and prototype.get("arguments_complete") is True
            and isinstance(prototype_arguments, list)
            else 4
        )
        # Decoder register-read sets conservatively name all volatile ABI
        # registers at a call.  A complete prototype is the authoritative
        # boundary and must not turn the unused volatile registers into
        # pointer arguments (or escapes) merely because they remain live.
        reads.difference_update({"r0", "r1", "r2", "r3"})
        reads.update(f"r{index}" for index in range(argument_count))
    if _is_return_instruction(instruction):
        reads.add("r0")

    for register in sorted(reads):
        fact = state.get(register)
        memory_base = any(
            register == str(access.get("base", "")).lower()
            for access in accesses
        )
        if not isinstance(fact, dict) or not (
            _is_pointer_fact(fact) or fact.get("kind") in {
                "field_value", "unresolved_pointer_candidate",
            } or (memory_base and fact.get("kind") != "constant")
        ):
            continue
        candidate = fact.get("kind") == "unresolved_pointer_candidate"
        role = str(fact.get("role") or (
            "possible_pointer" if fact.get("kind") in {
                "field_value", "unresolved_pointer_candidate",
            } or (memory_base and not _is_pointer_fact(fact))
            else "pointer" if _is_pointer_fact(fact)
            else "unresolved"
        ))
        record: dict[str, Any] = {
            "site_id": f"{function_id}:wide_use:{offset}:{register}",
            "function_id": function_id,
            "instruction_id": f"{function_id}:instruction:{offset}",
            "instruction_offset": offset,
            "path_block": path_block,
            "operation": mnemonic,
            "register": register,
            "destination": first if first_is_written else None,
            "origin": _origin_reference(fact),
            "role": role,
            "conditional": (
                path_conditional or conditional_call
                or _conditional_data_instruction(mnemonic)
            ),
            "kind": "unresolved",
            "reason_code": "UNRESOLVED_POINTER_USE",
        }
        if mnemonic.startswith(("cmp", "cmn", "tst", "teq", "sub", "adds", "lsl", "lsr", "asr", "ror")) or mnemonic in {"cbz", "cbnz", "and", "ands", "bic", "bics", "orr"}:
            record["operands"] = [
                (
                    {"register": name, "fact": _state_reference(state, name)}
                    if (name := _register_operand(operands, ordinal)) else
                    {"immediate": immediate}
                    if (immediate := _immediate_operand(operands, ordinal)) is not None else
                    {"kind": str(operand.get("type", "unresolved"))}
                )
                for ordinal, operand in enumerate(operands)
                if isinstance(operand, dict)
            ]
            record["result_role"] = (
                "condition_flags" if mnemonic.startswith(("cmp", "cmn", "tst", "teq"))
                or mnemonic in {"cbz", "cbnz"} else "unresolved"
            )
            record["constant"] = next(
                (int(operand["value"]) for operand in operands
                 if isinstance(operand, dict) and operand.get("type") == "immediate"
                 and isinstance(operand.get("value"), int)), None,
            )
            record["wrapping_or_truncation_observable"] = mnemonic.startswith(
                ("sub", "adds", "lsl", "lsr", "asr", "ror")
            )
        if call_kind:
            if target is None:
                record["reason_code"] = "INDIRECT_CALL_TARGET_UNRESOLVED"
            elif register.startswith("r") and register[1:].isdigit() and int(register[1:]) < 4:
                ordinal = int(register[1:])
                declaration = (
                    prototype_arguments[ordinal]
                    if isinstance(prototype_arguments, list)
                    and ordinal < len(prototype_arguments)
                    else None
                )
                record.update(
                    kind="call_argument",
                    target=target,
                    argument_ordinal=ordinal,
                    declared_role=(
                        declaration.get("role") if isinstance(declaration, dict) else None
                    ),
                    prototype_provenance=(
                        prototype.get("provenance") if isinstance(prototype, dict) else None
                    ),
                )
                if not isinstance(declaration, dict):
                    record["reason_code"] = "CALL_LAYOUT_CONTRACT_MISSING"
                elif declaration.get("role") not in {"pointer", "code_pointer"}:
                    record["reason_code"] = "POINTER_ROLE_CONFLICT"
                elif role in {"pointer", "code_pointer"} and role != declaration.get("role"):
                    record["reason_code"] = "MIXED_CODE_DATA_POINTER"
                else:
                    record.pop("reason_code")
        elif any(register == str(access.get("base", "")).lower() for access in accesses):
            matched = next(
                access for access in accesses
                if register == str(access.get("base", "")).lower()
            )
            record.update(
                kind="array_access" if matched.get("index") else "field_access",
                source_offset=int(fact.get("bias", 0)) + int(matched["offset"]),
                access_width=int(matched["width"]),
                direction=str(matched["direction"]),
                index_register=matched.get("index"),
                index_fact=_state_reference(state, str(matched.get("index")))
                if matched.get("index") else None,
                source_stride=(1 << int(matched.get("index_shift", 0)))
                if matched.get("index") else None,
                writeback=bool(matched["writeback"]),
            )
            if role == "code_pointer":
                record["reason_code"] = "MIXED_CODE_DATA_POINTER"
            elif role == "possible_pointer":
                record["reason_code"] = "UNRESOLVED_POINTER_PRODUCER"
            elif role != "pointer":
                record["reason_code"] = "POINTER_ROLE_CONFLICT"
            else:
                record.pop("reason_code")
        elif any(register == str(access.get("index", "")).lower() for access in accesses):
            record["kind"] = "array_index"
            record["reason_code"] = "POINTER_ROLE_CONFLICT"
        elif mnemonic.startswith(("str", "stm", "push")) and register == first:
            base = accesses[0].get("base") if accesses else None
            base_fact = state.get(str(base)) if base else None
            global_symbol = (
                instruction.get("symbolic_reference")
                or instruction.get("relocation")
            )
            record.update(
                kind="storage_escape",
                destination_kind=(
                    "known_global" if isinstance(global_symbol, str)
                    and global_symbol and accesses else
                    "source_stack_slot" if base == "sp" else
                    "known_field" if isinstance(base_fact, dict)
                    and _is_pointer_fact(base_fact) and accesses else "opaque_memory"
                ),
                destination_symbol=(
                    _base_symbol(global_symbol)
                    if isinstance(global_symbol, str) and global_symbol else None
                ),
                destination_origin=_origin_reference(base_fact)
                if isinstance(base_fact, dict) else None,
                source_offset=(
                    int(base_fact.get("bias", 0)) + int(accesses[0]["offset"])
                    if accesses and isinstance(base_fact, dict)
                    else int(accesses[0]["offset"]) if accesses else None
                ),
                index_register=accesses[0].get("index") if accesses else None,
                index_fact=(
                    _state_reference(state, str(accesses[0].get("index")))
                    if accesses and accesses[0].get("index") else None
                ),
                source_stride=(
                    1 << int(accesses[0].get("index_shift", 0))
                    if accesses and accesses[0].get("index") else None
                ),
                access_width=int(accesses[0]["width"]) if accesses else None,
                writeback=bool(accesses[0]["writeback"]) if accesses else False,
            )
            record["reason_code"] = (
                "GLOBAL_POINTER_RELOCATION_UNRESOLVED"
                if record["destination_kind"] == "known_global"
                else "SOURCE_STACK_SLOT_UNRESOLVED"
                if record["destination_kind"] == "source_stack_slot"
                else
                "LAYOUT_FAMILY_INCOMPLETE"
                if record["destination_kind"] == "known_field"
                else "POINTER_ESCAPE_OPAQUE"
            )
        elif _is_return_instruction(instruction) and register == "r0":
            record.update(kind="return", destination_kind="return")
            if role != "possible_pointer":
                record.pop("reason_code")
        elif mnemonic in {"mov", "movs"} and len(operands) >= 2 and (
            _register_operand(operands, 1) == register
            and not int(operands[1].get("shift_type", 0))
            and not int(operands[1].get("shift_value", 0))
        ):
            record.update(kind="alias_transfer", destination=first, bias=0)
            record.pop("reason_code")
        elif mnemonic in {"add", "adds", "sub", "subs"} and (
            _register_operand(operands, 1) == register
            and (immediate := _immediate_operand(operands, 2)) is not None
        ):
            bias = immediate if mnemonic.startswith("add") else -immediate
            record.update(kind="alias_transfer", destination=first, bias=bias)
            record["operands"] = [
                {"register": register, "fact": _state_reference(state, register)},
                {"immediate": immediate},
            ]
            record["result_role"] = role
            record["constant"] = bias
            record["wrapping_or_truncation_observable"] = "unresolved"
            record.pop("reason_code")
        elif mnemonic in {"cbz", "cbnz"} or mnemonic.startswith("cmp"):
            first_operand = _register_operand(operands, 0)
            second_operand = _register_operand(operands, 1)
            other_register = (
                second_operand if register == first_operand else first_operand
            )
            other = state.get(other_register) if other_register else None
            zero = mnemonic in {"cbz", "cbnz"} or (
                _immediate_operand(operands, 1) == 0
                if register == first_operand else _immediate_operand(operands, 0) == 0
            ) or (
                isinstance(other, dict)
                and other.get("kind") == "constant"
                and other.get("value") == 0
            )
            if zero:
                record["kind"] = "null_comparison"
                if mnemonic in {"cbz", "cbnz"} or equality_branch:
                    record.pop("reason_code")
                else:
                    record["reason_code"] = "POINTER_ORDERING_UNRESOLVED"
            elif isinstance(other, dict) and _is_pointer_fact(other):
                record["kind"] = "pointer_equality"
                if equality_branch:
                    record.pop("reason_code")
                else:
                    record["reason_code"] = "POINTER_ORDERING_UNRESOLVED"
            else:
                record["kind"] = "comparison"
                record["reason_code"] = "POINTER_ROLE_CONFLICT"
        elif mnemonic.startswith(("cmn", "tst", "teq")):
            record["kind"] = "comparison"
            record["reason_code"] = "POINTER_ROLE_CONFLICT"
        elif mnemonic.startswith(("sub", "subs")):
            other_register = _register_operand(operands, 2)
            other = state.get(other_register) if other_register else None
            record["kind"] = "pointer_difference"
            if isinstance(other, dict) and (
                other.get("origin_id") == fact.get("origin_id")
                and _is_pointer_fact(other)
            ):
                record["other_origin"] = _origin_reference(other)
                record["same_static_origin_candidate"] = True
            record["reason_code"] = "UNRESOLVED_POINTER_USE"
        elif mnemonic in {"bx", "blx"}:
            record["kind"] = "code_address"
            record["reason_code"] = "MIXED_CODE_DATA_POINTER"
        elif mnemonic in _TRUNCATING_MNEMONICS or mnemonic.startswith(("lsl", "lsr", "asr", "ror")):
            record["kind"] = "arithmetic"
            record["reason_code"] = "POINTER_TRUNCATION_OBSERVABLE"
        elif mnemonic in {"and", "ands", "bic", "bics", "orr"}:
            record["kind"] = "arithmetic"
            record["reason_code"] = "POINTER_MASKING_UNRESOLVED"
        if candidate and record.get("reason_code") in {
            None, "UNRESOLVED_POINTER_USE", "UNRESOLVED_POINTER_PRODUCER",
        }:
            record["reason_code"] = fact.get(
                "reason_code", "UNRESOLVED_POINTER_PRODUCER"
            )
        _emit(events, "wide_use_sites", record, collect)


def _wide_unresolved_candidate(
    function_id: str,
    offset: int,
    register: str,
    source_origins: list[str],
    *,
    conditional: bool,
    reason_code: str = "UNRESOLVED_POINTER_PRODUCER",
) -> dict[str, Any]:
    return {
        "kind": "unresolved_pointer_candidate",
        "origin_id": f"{function_id}:unresolved:{offset}:{register}",
        "possible_origin_ids": sorted(set(source_origins)),
        "producer_offset": offset,
        "conditional": conditional,
        "reason_code": reason_code,
    }


def _propagated_fact(
    mnemonic: str,
    operands: list[dict[str, Any]],
    state: dict[str, dict[str, Any]],
    *,
    capture_wide_uses: bool = False,
) -> dict[str, Any] | None:
    if mnemonic in {"mov", "movs"} and len(operands) >= 2:
        source_register = _register_operand(operands, 1)
        source_operand = operands[1]
        shifted = bool(
            int(source_operand.get("shift_type", 0))
            or int(source_operand.get("shift_value", 0))
        )
        if source_register in state and not shifted:
            return deepcopy(state[source_register])
        immediate = _immediate_operand(operands, 1)
        if immediate is not None:
            return _constant(immediate)
    if mnemonic in {"movw", "movt"} and len(operands) >= 2:
        immediate = _immediate_operand(operands, 1)
        if immediate is not None and mnemonic == "movw":
            return _constant(immediate)
        destination = _register_operand(operands, 0)
        previous = state.get(destination or "")
        if (
            immediate is not None
            and mnemonic == "movt"
            and previous
            and previous.get("kind") == "constant"
        ):
            return _constant(
                (int(previous["value"]) & 0xFFFF) | (immediate << 16)
            )
        return None
    if mnemonic in {"add", "adds", "sub", "subs"} and len(operands) >= 3:
        left = state.get(_register_operand(operands, 1) or "")
        right = state.get(_register_operand(operands, 2) or "")
        immediate = _immediate_operand(operands, 2)
        if left and immediate is not None:
            if left.get("kind") == "constant":
                value = int(left["value"])
                return _constant(value + immediate if mnemonic.startswith("add")
                                 else value - immediate)
            if "origin_id" in left:
                result = deepcopy(left)
                adjustment = immediate if mnemonic.startswith("add") else -immediate
                result["bias"] = int(result.get("bias", 0)) + adjustment
                return result
        if (
            mnemonic.startswith("sub")
            and left
            and right
            and _is_pointer_fact(left)
            and _is_pointer_fact(right)
        ):
            if capture_wide_uses:
                # W11 still has to prove that this static origin denotes one
                # live object on an acyclic, call-free path.  Keeping a scalar
                # result here avoids tainting a potentially valid difference
                # as a second pointer producer.
                if left.get("origin_id") != right.get("origin_id"):
                    return None
            return {
                "kind": "size",
                "origin_id": (
                    f"ptrdiff:{left.get('origin_id')}:{right.get('origin_id')}"
                ),
                "expression": "pointer_difference",
            }
        if left and right and left.get("kind") == right.get("kind") == "constant":
            value = int(left["value"]) + (
                int(right["value"])
                if mnemonic.startswith("add")
                else -int(right["value"])
            )
            return _constant(value)
    if mnemonic in {"lsl", "lsls"} and len(operands) >= 3:
        source = state.get(_register_operand(operands, 1) or "")
        shift = _immediate_operand(operands, 2)
        if source and source.get("kind") == "constant" and shift is not None:
            return _constant(int(source["value"]) << shift)
        if source and shift is not None and not (
            capture_wide_uses and _is_pointer_fact(source)
        ):
            return {
                "kind": "size",
                "origin_id": f"scaled:{source.get('origin_id')}:{shift}",
                "expression": f"{_expression(source)} << {shift}",
            }
    if mnemonic in {"mul", "muls"} and len(operands) >= 3:
        left = state.get(_register_operand(operands, 1) or "")
        right = state.get(_register_operand(operands, 2) or "")
        if left and right:
            if capture_wide_uses and (
                _is_pointer_fact(left) or _is_pointer_fact(right)
            ):
                return None
            if left.get("kind") == right.get("kind") == "constant":
                return _constant(int(left["value"]) * int(right["value"]))
            return {
                "kind": "size",
                "origin_id": (
                    f"product:{left.get('origin_id')}:{right.get('origin_id')}"
                ),
                "expression": f"{_expression(left)} * {_expression(right)}",
            }
    return None


def _allocation_size(
    target: str,
    argument_indices: tuple[int, ...],
    state: dict[str, dict[str, Any]],
) -> dict[str, Any] | None:
    facts = [state.get(f"r{index}") for index in argument_indices]
    if any(fact is None for fact in facts):
        return None
    if target == "calloc":
        left, right = facts
        if left.get("kind") == right.get("kind") == "constant":
            return _constant(int(left["value"]) * int(right["value"]))
        return {
            "kind": "size",
            "expression": f"{_expression(left)} * {_expression(right)}",
            "factors": [_fact_reference(left), _fact_reference(right)],
        }
    return _fact_reference(facts[0])


def _emit_pointer_use(
    events: dict[str, list[dict[str, Any]]],
    function_id: str,
    offset: int,
    fact: dict[str, Any],
    use: str,
    collect: bool,
) -> None:
    _emit(
        events,
        "field_flows",
        {
            "site_id": f"{function_id}:field_use:{offset}:{fact['origin_id']}",
            "function_id": function_id,
            "kind": "load_use",
            "field_origin_id": fact["origin_id"],
            "object_origin_id": fact.get("source_object_id"),
            "armv7_offset": fact.get("source_offset"),
            "inferred_role": (
                "code_pointer"
                if use
                in {
                    "used_as_code_address",
                    "passed_to_code_pointer_argument",
                }
                else "pointer"
            ),
            "confidence": (
                0.96
                if use
                in {
                    "used_as_code_address",
                    "passed_to_code_pointer_argument",
                }
                else 0.9
            ),
            "evidence": use,
        },
        collect,
    )


def _build_blocks(
    instructions: list[dict[str, Any]],
) -> tuple[dict[int, list[dict[str, Any]]], dict[int, list[int]]]:
    offsets = [int(item["offset"]) for item in instructions]
    valid_offsets = set(offsets)
    boundaries = {offsets[0]}
    for index, instruction in enumerate(instructions):
        target = _local_target_offset(instruction)
        if target in valid_offsets:
            boundaries.add(target)
        if _instruction_ends_block(instruction) and index + 1 < len(instructions):
            boundaries.add(offsets[index + 1])

    blocks: dict[int, list[dict[str, Any]]] = {}
    current: int | None = None
    for instruction in instructions:
        offset = int(instruction["offset"])
        if offset in boundaries:
            current = offset
            blocks[current] = []
        blocks[current].append(instruction)

    block_for_instruction = {
        int(instruction["offset"]): block
        for block, values in blocks.items()
        for instruction in values
    }
    ordered_blocks = sorted(blocks)
    successors: dict[int, list[int]] = {}
    for ordinal, block in enumerate(ordered_blocks):
        last = blocks[block][-1]
        target = _local_target_offset(last)
        values: list[int] = []
        if target in block_for_instruction:
            values.append(block_for_instruction[target])
        if (
            ordinal + 1 < len(ordered_blocks)
            and not _instruction_is_unconditional_exit(last)
        ):
            values.append(ordered_blocks[ordinal + 1])
        successors[block] = sorted(set(values))
    return blocks, successors


def _merge_states(
    current: dict[str, dict[str, Any]] | None,
    incoming: dict[str, dict[str, Any]],
) -> dict[str, dict[str, Any]]:
    if current is None:
        return deepcopy(incoming)
    return {
        register: deepcopy(fact)
        for register, fact in current.items()
        if incoming.get(register) == fact
    }


def _wide_conditional_blocks(
    entry: int,
    successors: dict[int, list[int]],
    reachable: set[int],
) -> set[int]:
    """Mark blocks that are absent from at least one reachable exit path."""

    blocks = sorted(reachable)
    if not blocks:
        return set()
    position = {block: index for index, block in enumerate(blocks)}
    exit_index = len(blocks)
    predecessors: list[list[int]] = [[] for _ in range(exit_index + 1)]
    next_indices: list[list[int]] = []
    for block in blocks:
        following = [position[item] for item in successors.get(block, [])
                     if item in position]
        if not following:
            following = [exit_index]
        next_indices.append(following)
        for successor in following:
            predecessors[successor].append(position[block])
    if not predecessors[exit_index]:
        return reachable
    next_indices.append([])
    all_bits = (1 << (exit_index + 1)) - 1
    dominators = [all_bits] * (exit_index + 1)
    entry_index = position[entry]
    dominators[entry_index] = 1 << entry_index
    pending = deque(index for index in range(exit_index + 1)
                    if index != entry_index)
    queued = set(pending)
    while pending:
        index = pending.popleft()
        queued.discard(index)
        common = all_bits
        for predecessor in predecessors[index]:
            common &= dominators[predecessor]
        updated = common | (1 << index)
        if updated == dominators[index]:
            continue
        dominators[index] = updated
        for successor in next_indices[index]:
            if successor not in queued:
                pending.append(successor)
                queued.add(successor)
    exit_dominators = dominators[exit_index]
    return {
        block for block, index in position.items()
        if not exit_dominators & (1 << index)
    }


def _local_target_offset(instruction: dict[str, Any]) -> int | None:
    for operand in reversed(instruction.get("operands", [])):
        if operand.get("type") != "target":
            continue
        label = str(operand.get("label", ""))
        if label.startswith(".Lsrc_"):
            try:
                return int(label[6:], 16)
            except ValueError:
                return None
    return None


def _call_target(instruction: dict[str, Any]) -> str | None:
    relocation = instruction.get("relocation")
    if relocation:
        return _base_symbol(str(relocation))
    for operand in reversed(instruction.get("operands", [])):
        if operand.get("type") == "target":
            label = str(operand.get("label"))
            return None if label.startswith(".Lsrc_") else _base_symbol(label)
    return None


def _origin(kind: str, origin_id: str, **extra: Any) -> dict[str, Any]:
    return {"kind": kind, "origin_id": origin_id, "bias": 0, **extra}


def _constant(value: int) -> dict[str, Any]:
    return {"kind": "constant", "value": int(value), "expression": str(int(value))}


def _origin_reference(fact: dict[str, Any]) -> dict[str, Any]:
    return {
        key: deepcopy(value)
        for key, value in fact.items()
        if key in {
            "kind",
            "origin_id",
            "bias",
            "argument",
            "source_object_id",
            "source_offset",
            "callee",
            "role",
            "pointer_evidence",
            "possible_origin_ids",
            "producer_offset",
            "conditional",
            "reason_code",
        }
    }


def _fact_reference(fact: dict[str, Any]) -> dict[str, Any]:
    return deepcopy(fact)


def _state_reference(
    state: dict[str, dict[str, Any]], register: str
) -> dict[str, Any] | None:
    fact = state.get(register)
    return _fact_reference(fact) if fact else None


def _expression(fact: dict[str, Any]) -> str:
    return str(
        fact.get("expression")
        or fact.get("origin_id")
        or fact.get("kind")
    )


def _register_operand(
    operands: list[dict[str, Any]], index: int
) -> str | None:
    if index >= len(operands) or operands[index].get("type") != "register":
        return None
    return str(operands[index].get("name"))


def _immediate_operand(
    operands: list[dict[str, Any]], index: int
) -> int | None:
    if index >= len(operands) or operands[index].get("type") != "immediate":
        return None
    try:
        return int(operands[index]["value"])
    except (KeyError, TypeError, ValueError):
        return None


def _instruction_ends_block(instruction: dict[str, Any]) -> bool:
    mnemonic = str(instruction.get("mnemonic", "")).lower().replace(".w", "")
    call_kind, _ = _call_kind(mnemonic)
    conditions = _condition_codes()
    branch = (
        mnemonic in {"b", "bal", "bx", "cbz", "cbnz"}
        or (mnemonic.startswith("b") and mnemonic[1:] in conditions)
    )
    writes_pc = (
        "pc" in instruction.get("registers_written", [])
        and call_kind is None
    )
    return branch or writes_pc


def _is_return_instruction(instruction: dict[str, Any]) -> bool:
    mnemonic = str(instruction.get("mnemonic", "")).lower().replace(".w", "")
    operands = instruction.get("operands", [])
    first = _register_operand(operands, 0)
    second = _register_operand(operands, 1)
    writes = {str(item) for item in instruction.get("registers_written", [])}
    return (
        (mnemonic.startswith("bx") and first == "lr")
        or (mnemonic.startswith("mov") and first == "pc" and second == "lr")
        or (mnemonic.startswith("pop") and "pc" in writes)
        or (
            mnemonic.startswith("ldm")
            and first == "sp"
            and "pc" in writes
        )
    )


def _first_operand_is_written(
    mnemonic: str, destination: str, structured_writes: set[str]
) -> bool:
    if destination in structured_writes:
        return True
    branch = (
        mnemonic in {"b", "bal", "bx", "cbz", "cbnz"}
        or (
            mnemonic.startswith("b")
            and mnemonic[1:] in _condition_codes()
        )
    )
    if branch or mnemonic.startswith(
        ("str", "stm", "cmp", "cmn", "tst", "teq", "push")
    ):
        return False
    return True


def _instruction_is_unconditional_exit(
    instruction: dict[str, Any],
) -> bool:
    mnemonic = str(instruction.get("mnemonic", "")).lower().replace(".w", "")
    call_kind, _ = _call_kind(mnemonic)
    if call_kind is not None:
        return False
    if mnemonic in {"b", "bal", "bx"}:
        return True
    if mnemonic in {"cbz", "cbnz"}:
        return False
    conditions = _condition_codes()
    if mnemonic.startswith("b") and mnemonic[1:] in conditions:
        return False
    writes_pc = (
        "pc" in instruction.get("registers_written", [])
        and call_kind is None
    )
    return writes_pc and not _conditional_data_instruction(mnemonic)


def _call_kind(mnemonic: str) -> tuple[str | None, bool]:
    conditions = _condition_codes()
    if mnemonic.startswith("blx"):
        suffix = mnemonic[3:]
        return ("blx", bool(suffix)) if suffix in conditions | {""} else (
            None,
            False,
        )
    if mnemonic.startswith("bl"):
        suffix = mnemonic[2:]
        return ("bl", bool(suffix)) if suffix in conditions | {""} else (
            None,
            False,
        )
    return None, False


def _conditional_data_instruction(mnemonic: str) -> bool:
    bases = (
        "ldrd",
        "ldrsh",
        "ldrsb",
        "ldrh",
        "ldrb",
        "ldr",
        "strd",
        "strh",
        "strb",
        "str",
        "movw",
        "movt",
        "mov",
        "add",
        "sub",
        "mul",
        "lsl",
        "uxtb",
        "uxth",
        "sxtb",
        "sxth",
        "ubfx",
        "sbfx",
        "pop",
        "ldm",
    )
    for base in bases:
        if not mnemonic.startswith(base):
            continue
        suffix = mnemonic[len(base):]
        return suffix in _condition_codes()
    return False


def _condition_codes() -> set[str]:
    return {
        "eq",
        "ne",
        "hs",
        "lo",
        "mi",
        "pl",
        "vs",
        "vc",
        "hi",
        "ls",
        "ge",
        "lt",
        "gt",
        "le",
    }


def _is_pointer_fact(fact: dict[str, Any]) -> bool:
    return (
        fact.get("kind") in {"allocation", "call_return"}
        or fact.get("role") in {"pointer", "code_pointer"}
        or bool(fact.get("pointer_evidence"))
    )


def _wide_fact_role(fact: dict[str, Any]) -> str:
    declared = fact.get("role")
    if isinstance(declared, str) and declared:
        return declared
    if _is_pointer_fact(fact):
        return "pointer"
    if fact.get("kind") == "constant" and fact.get("value") == 0:
        return "null"
    if fact.get("kind") in {"constant", "size"}:
        return "scalar"
    return "unresolved"


def _pointer_return_value(value: Any) -> bool:
    if not isinstance(value, dict):
        return False
    return _is_pointer_fact(value) or (
        value.get("kind") == "constant" and value.get("value") == 0
    )


def _memory_width(mnemonic: str) -> int:
    if mnemonic.startswith(("ldrb", "strb")):
        return 1
    if mnemonic.startswith(("ldrh", "strh")):
        return 2
    if mnemonic.startswith(("ldrd", "strd")):
        return 8
    return 4


def _emit(
    events: dict[str, list[dict[str, Any]]],
    kind: str,
    record: dict[str, Any],
    collect: bool,
) -> None:
    if collect:
        events[kind].append(record)


def _unique_records(values: list[dict[str, Any]]) -> list[dict[str, Any]]:
    unique: dict[str, dict[str, Any]] = {}
    for value in values:
        key = str(
            (
                value.get("site_id"),
                value.get("instruction_offset"),
                value.get("object_origin_id"),
                value.get("object_offset"),
            )
        )
        unique[key] = value
    return sorted(
        unique.values(),
        key=lambda item: (
            str(item.get("site_id")),
            int(item.get("instruction_offset", -1)),
            str(item.get("object_origin_id")),
            int(item.get("object_offset", -1)),
        ),
    )


def _base_symbol(value: str) -> str:
    return value.split("@", 1)[0]

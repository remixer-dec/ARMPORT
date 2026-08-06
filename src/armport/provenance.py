"""Bounded register-origin facts for source-free layout evidence."""

from __future__ import annotations

from collections import Counter, defaultdict, deque
from copy import deepcopy
from typing import Any

_ALLOCATOR_SIZE_ARGUMENTS = {
    "malloc": (0,),
    "calloc": (0, 1),
    "realloc": (1,),
    "aligned_alloc": (1,),
    "memalign": (1,),
    "_Znwj": (0,),
    "_Znaj": (0,),
    "_ZnwjRKSt9nothrow_t": (0,),
    "_ZnajRKSt9nothrow_t": (0,),
}
_COPY_ARGUMENTS = {
    "memcpy": (0, 1, 2),
    "memmove": (0, 1, 2),
    "__memcpy_chk": (0, 1, 2),
    "__memmove_chk": (0, 1, 2),
    "__aeabi_memcpy": (0, 1, 2),
    "__aeabi_memcpy4": (0, 1, 2),
    "__aeabi_memcpy8": (0, 1, 2),
    "__aeabi_memmove": (0, 1, 2),
    "__aeabi_memmove4": (0, 1, 2),
    "__aeabi_memmove8": (0, 1, 2),
    "bcopy": (1, 0, 2),
}
_TRUNCATING_MNEMONICS = {
    "uxtb",
    "uxth",
    "sxtb",
    "sxth",
    "bfc",
    "ubfx",
    "sbfx",
}


def trace_module_provenance(
    packets: list[Any], known_prototypes: dict[str, Any]
) -> tuple[dict[str, dict[str, Any]], dict[str, dict[str, Any]]]:
    working = deepcopy(known_prototypes)
    inferred: dict[str, dict[str, Any]] = {}
    symbol_counts = Counter(_base_symbol(str(packet.symbol)) for packet in packets)
    callers_by_target: dict[str, list[Any]] = defaultdict(list)
    for packet in packets:
        for target in {
            _base_symbol(str(call)) for call in packet.calls
        }:
            callers_by_target[target].append(packet)

    traces = {
        packet.function_id: trace_function_provenance(packet, working)
        for packet in packets
    }
    inference_candidates = list(packets)
    for _ in range(8):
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
            packet for packet in packets if packet.function_id in affected_ids
        ]
        for packet in inference_candidates:
            traces[packet.function_id] = trace_function_provenance(packet, working)
    return traces, inferred


def trace_function_provenance(
    packet: Any, known_prototypes: dict[str, Any]
) -> dict[str, Any]:
    instructions = sorted(
        packet.instructions, key=lambda item: int(item.get("offset", -1))
    )
    if not instructions:
        return _empty_trace(packet.function_id)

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
        )
        for successor in successors.get(block, []):
            merged = _merge_states(incoming.get(successor), outgoing)
            if merged != incoming.get(successor):
                incoming[successor] = merged
                if successor not in queued:
                    queue.append(successor)
                    queued.add(successor)

    collected: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for block in sorted(blocks):
        if block not in incoming:
            continue
        _, events = _transfer_block(
            packet.function_id,
            blocks[block],
            incoming[block],
            known_prototypes,
            collect=True,
        )
        for kind, values in events.items():
            collected[kind].extend(values)

    result = _empty_trace(packet.function_id)
    for key in result:
        if key in {"function_id", "fact_policy"}:
            continue
        result[key] = _unique_records(collected.get(key, []))
    return result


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
) -> tuple[dict[str, dict[str, Any]], dict[str, list[dict[str, Any]]]]:
    state = deepcopy(incoming)
    events: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for instruction in instructions:
        offset = int(instruction.get("offset", -1))
        mnemonic = str(instruction.get("mnemonic", "")).lower().replace(".w", "")
        operands = instruction.get("operands", [])
        conditional_data = _conditional_data_instruction(mnemonic)
        memory_result: tuple[str, dict[str, Any]] | None = None

        for access in _instruction_accesses(instruction):
            base = access.get("base")
            base_fact = state.get(str(base))
            if base_fact is None or base_fact.get("kind") == "constant":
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
                        "pointer_evidence": False,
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
            else _propagated_fact(mnemonic, operands, state)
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
                "conditional": conditional_call,
            }
            _emit(events, "call_sites", call_site, collect)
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
                        "conditional": conditional_call,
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
                    "conditional": _conditional_data_instruction(mnemonic),
                },
                collect,
            )

        written = {
            str(register)
            for register in instruction.get("registers_written", [])
            if str(register).startswith("r")
        }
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


def _propagated_fact(
    mnemonic: str,
    operands: list[dict[str, Any]],
    state: dict[str, dict[str, Any]],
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
        if source and shift is not None:
            return {
                "kind": "size",
                "origin_id": f"scaled:{source.get('origin_id')}:{shift}",
                "expression": f"{_expression(source)} << {shift}",
            }
    if mnemonic in {"mul", "muls"} and len(operands) >= 3:
        left = state.get(_register_operand(operands, 1) or "")
        right = state.get(_register_operand(operands, 2) or "")
        if left and right:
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

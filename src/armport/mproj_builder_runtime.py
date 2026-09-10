"""Runtime-bound entry and helper subfragment construction."""

from __future__ import annotations

import copy
from collections import defaultdict
from typing import Any

from .io import stable_digest
from .mproj_block_anchors import MprojBlockAnchor
from .mproj_bridge import MprojCache
from .mproj_builder_linear import _key_from_record
from .mproj_builder_models import _MprojPreHelperSubfragment
from .mproj_cfg_graph import source_control_descriptor as _source_control_descriptor
from .mproj_dispatcher import MprojDispatchKey, MprojIsaState
from .mproj_fragment_ir import _decode_a64_semantics
from .mproj_runtime_contracts import MprojRuntimeContractRegistry
from .mproj_source_ownership import MprojSourceOwnershipIndex
from .mproj_verification_ir import MprojSourceInstruction


def _recover_entry_to_first_direct_call(
    *,
    source_regions: tuple[Any, ...],
    fragment_index: int,
    graph_record: Mapping[str, Any],
    decision: Mapping[str, Any],
    ownership_index: MprojSourceOwnershipIndex,
) -> tuple[
    tuple[MprojSourceInstruction, ...],
    tuple[dict[str, Any], ...],
] | None:
    """Decode an exact graph entry prefix when packets begin inside its span.

    Large graph spans can collect instructions from many recovered functions.
    Such an owner may contain hundreds of unrelated calls even though its
    translated entry reaches one helper after a short prefix.  The immutable
    ELF entry and the exact dispatch key provide a narrower attribution.  Stop
    at the first direct call and leave the helper body opaque.
    """

    import capstone
    from capstone import arm_const

    from .extract import _instruction_details

    try:
        entry_key = _key_from_record(decision["key"])
        span = graph_record["source_span"]
        span_start = int(str(span["start_guest_pc"]), 0)
        span_end = int(str(span["end_guest_pc_exclusive"]), 0)
    except (KeyError, TypeError, ValueError):
        return None
    if entry_key.guest_pc != span_start or not span_start < span_end:
        return None
    exact_entry_owners = ownership_index.graph_by_dispatch_key.get(
        (
            entry_key.guest_pc,
            entry_key.isa_state,
            entry_key.bindings_index,
        ),
        (),
    )
    if tuple(exact_entry_owners) != (fragment_index,):
        return None
    region = next(
        (
            item
            for item in source_regions
            if int(item.start) <= span_start
            and span_start < int(item.start) + len(item.data)
        ),
        None,
    )
    if region is None:
        return None
    decode_end = min(span_end, int(region.start) + len(region.data))
    offset = span_start - int(region.start)
    decoder = capstone.Cs(
        capstone.CS_ARCH_ARM,
        (
            capstone.CS_MODE_THUMB
            if entry_key.isa_state is MprojIsaState.THUMB
            else capstone.CS_MODE_ARM
        )
        | capstone.CS_MODE_LITTLE_ENDIAN,
    )
    decoder.detail = True
    decoder.skipdata = False
    instructions: list[MprojSourceInstruction] = []
    effects: list[dict[str, Any]] = []
    cursor = span_start
    try:
        decoded = decoder.disasm(
            region.data[offset : offset + decode_end - span_start],
            span_start,
        )
        for decoded_instruction in decoded:
            if int(decoded_instruction.address) != cursor:
                return None
            raw, _, _ = _instruction_details(
                instruction=decoded_instruction,
                function_start=span_start,
                relocation=None,
                direct_label=None,
                arm_const=arm_const,
            )
            instruction = MprojSourceInstruction(
                cursor,
                entry_key.isa_state,
                int(decoded_instruction.size),
            )
            effect_body = {
                "side": "arm32_source",
                "guest_pc": f"0x{instruction.guest_pc:x}",
                "isa_state": entry_key.isa_state.value,
                "size": instruction.size,
                "mnemonic": str(raw.get("mnemonic", "")).lower(),
                "register_reads": sorted(
                    str(value) for value in raw.get("registers_read", ())
                ),
                "register_writes": sorted(
                    str(value) for value in raw.get("registers_written", ())
                ),
                "operands": copy.deepcopy(list(raw.get("operands", ()))),
                "writeback": bool(raw.get("writeback")),
                "cache_candidate_count": 1,
                "cache_candidate_fragment_indices": [fragment_index],
                "source_effect_conflict": False,
            }
            control = None
            if "pc" in effect_body["register_writes"]:
                control = _source_control_descriptor(
                    regions=source_regions,
                    guest_pc=instruction.guest_pc,
                    isa_state=instruction.isa_state,
                    size=instruction.size,
                    decoder=decoder,
                )
                effect_body["control_flow"] = control
            instructions.append(instruction)
            effects.append(
                {**effect_body, "effect_id": stable_digest(effect_body)}
            )
            cursor += instruction.size
            if control is None:
                continue
            if control.get("kind") == "direct_call":
                return tuple(instructions), tuple(effects)
            if control.get("kind") != "conditional_direct_branch":
                return None
    except (AttributeError, TypeError, ValueError, capstone.CsError):
        return None
    return None

def _entry_to_helper_subfragments(
    *,
    cache: MprojCache,
    fragment_index: int,
    decision: dict[str, Any],
    source_instructions: tuple[MprojSourceInstruction, ...],
    source_effects: tuple[dict[str, Any], ...],
    runtime_contract_registry: MprojRuntimeContractRegistry,
    anchors: tuple[MprojBlockAnchor, ...],
) -> tuple[_MprojPreHelperSubfragment, ...]:
    """Select exact entry regions ending at a uniquely paired helper edge.

    The helper call is included because its control transfer is part of the
    caller.  The helper target is outside both credited instruction sets and
    remains an opaque execution cutpoint.  Fragment entry is preferred; exact
    metadata anchors provide progressively later fallbacks when an earlier CFG
    path bypasses the helper.
    """

    if not source_instructions or len(source_instructions) != len(source_effects):
        return ()
    required_exits = tuple(
        ((decision.get("dependencies") or {}).get("cfg") or {}).get(
            "required_exits", ()
        )
    )
    helper_exits = tuple(
        item
        for item in required_exits
        if str(item.get("edge_id", ""))
        in runtime_contract_registry.helper_entries_by_edge
    )
    if len(helper_exits) != 1:
        return ()
    helper_exit = helper_exits[0]
    helper_contract = runtime_contract_registry.helper_entries_by_edge[
        str(helper_exit["edge_id"])
    ]
    matching_source_calls = tuple(
        index
        for index, effect in enumerate(source_effects)
        if str(effect.get("effect_id", ""))
        == helper_contract.source_control_effect_id
    )
    if len(matching_source_calls) != 1:
        return ()
    source_call_index = matching_source_calls[0]
    source_control = source_effects[source_call_index].get("control_flow") or {}
    if (
        source_control.get("kind") != "direct_call"
        or source_control.get("target_guest_pc") != helper_contract.key.guest_pc
    ):
        return ()

    if fragment_index < 0 or fragment_index >= len(cache.fragments):
        return ()
    fragment = cache.fragments[fragment_index]
    fragment_start = fragment.code_offset_instructions * 4
    instruction_offset = helper_exit.get("instruction_offset")
    if (
        not isinstance(instruction_offset, int)
        or instruction_offset < 0
        or instruction_offset % 4
    ):
        return ()
    helper_origin = fragment_start + instruction_offset
    cache_end = helper_origin + 4
    fragment_end = fragment_start + len(fragment.code)
    if (
        cache_end > fragment_end
        or fragment_start <= helper_contract.target_code_offset < cache_end
    ):
        return ()

    decision_entry = _key_from_record(decision["key"])
    entries: list[tuple[int, int, MprojDispatchKey, MprojBlockAnchor | None]] = [
        (fragment_start, 0, decision_entry, None)
    ]
    source_indices_by_pc: defaultdict[int, list[int]] = defaultdict(list)
    for index, instruction in enumerate(source_instructions):
        source_indices_by_pc[instruction.guest_pc].append(index)
    for anchor in anchors:
        source_indices = source_indices_by_pc.get(anchor.key.guest_pc, ())
        if (
            anchor.owner_fragment_index != fragment_index
            or anchor.key.isa_state is not decision_entry.isa_state
            or anchor.key.bindings_index != decision_entry.bindings_index
            or not fragment_start < anchor.cache_code_offset <= helper_origin
            or len(source_indices) != 1
            or source_indices[0] > source_call_index
        ):
            continue
        entries.append(
            (anchor.cache_code_offset, source_indices[0], anchor.key, anchor)
        )

    result: list[_MprojPreHelperSubfragment] = []
    for cache_start, source_start_index, entry_key, entry_anchor in sorted(
        entries, key=lambda item: (item[0], item[1])
    ):
        selected_instructions = source_instructions[
            source_start_index:source_call_index + 1
        ]
        selected_effects = source_effects[source_start_index:source_call_index + 1]
        if (
            not selected_instructions
            or helper_contract.key.guest_pc
            in {item.guest_pc for item in selected_instructions}
        ):
            continue
        selected_exits = tuple(
            copy.deepcopy(item)
            for item in required_exits
            if isinstance(item.get("instruction_offset"), int)
            and cache_start
            <= fragment_start + int(item["instruction_offset"])
            <= helper_origin
        )
        if not any(
            item.get("edge_id") == helper_exit.get("edge_id")
            for item in selected_exits
        ):
            continue
        cache_code = fragment.code[
            cache_start - fragment_start:cache_end - fragment_start
        ]
        code_targets = {
            int(item["target_code_offset"]): {
                "target_kind": str(item.get("target_kind", ""))
            }
            for item in selected_exits
            if isinstance(item.get("target_code_offset"), int)
        }
        cache_semantics = _decode_a64_semantics(
            cache_code,
            start=cache_start,
            code_targets=code_targets,
        )
        if not cache_semantics["fully_decoded"] or cache_semantics["traps"]:
            continue
        result.append(
            _MprojPreHelperSubfragment(
                required_exits=selected_exits,
                entry_key=entry_key,
                entry_anchor=entry_anchor,
                source_instructions=selected_instructions,
                source_effects=selected_effects,
                cache_start=cache_start,
                cache_end=cache_end,
                cache_code=cache_code,
                cache_semantics=cache_semantics,
                attribution_method=(
                    "anchored_entry_to_exact_helper_call_v1"
                    if entry_anchor is not None
                    else "entry_to_exact_helper_call_v2_declared_early_exits"
                ),
            )
        )
    return tuple(result)

def _entry_to_runtime_return_subfragments(
    *,
    cache: MprojCache,
    fragment_index: int,
    decision: dict[str, Any],
    source_instructions: tuple[MprojSourceInstruction, ...],
    source_effects: tuple[dict[str, Any], ...],
    runtime_contract_registry: MprojRuntimeContractRegistry,
    anchors: tuple[MprojBlockAnchor, ...],
) -> tuple[_MprojPreHelperSubfragment, ...]:
    """Bound one source return to Mproj's hit and resolver-miss exits."""

    if not source_instructions or len(source_instructions) != len(source_effects):
        return ()
    required_exits = tuple(
        ((decision.get("dependencies") or {}).get("cfg") or {}).get(
            "required_exits", ()
        )
    )
    return_exits = tuple(
        item
        for item in required_exits
        if str(item.get("edge_id", ""))
        in runtime_contract_registry.native_returns_by_edge
    )
    resolver_exits = tuple(
        item
        for item in required_exits
        if str(item.get("edge_id", ""))
        in runtime_contract_registry.resolver_contracts_by_edge
    )
    if not return_exits or not resolver_exits:
        return ()
    if not 0 <= fragment_index < len(cache.fragments):
        return ()
    fragment = cache.fragments[fragment_index]
    fragment_start = fragment.code_offset_instructions * 4
    fragment_end = fragment_start + len(fragment.code)
    boundary_exits = (*return_exits, *resolver_exits)
    boundary_origins = tuple(
        fragment_start + int(item["instruction_offset"])
        for item in boundary_exits
        if isinstance(item.get("instruction_offset"), int)
        and int(item["instruction_offset"]) >= 0
        and int(item["instruction_offset"]) % 4 == 0
    )
    if len(boundary_origins) != len(boundary_exits):
        return ()
    cache_end = max(boundary_origins) + 4
    if cache_end > fragment_end:
        return ()

    decision_entry = _key_from_record(decision["key"])
    source_indices_by_pc: defaultdict[int, list[int]] = defaultdict(list)
    for index, instruction in enumerate(source_instructions):
        source_indices_by_pc[instruction.guest_pc].append(index)
    entries: list[tuple[int, int, MprojDispatchKey, MprojBlockAnchor | None]] = [
        (fragment_start, 0, decision_entry, None)
    ]
    for anchor in anchors:
        indices = source_indices_by_pc.get(anchor.key.guest_pc, ())
        if (
            anchor.owner_fragment_index == fragment_index
            and anchor.key.isa_state is decision_entry.isa_state
            and anchor.key.bindings_index == decision_entry.bindings_index
            and fragment_start < anchor.cache_code_offset < cache_end
            and len(indices) == 1
        ):
            entries.append(
                (anchor.cache_code_offset, indices[0], anchor.key, anchor)
            )

    result: list[_MprojPreHelperSubfragment] = []
    for cache_start, source_start, entry_key, entry_anchor in sorted(entries):
        return_indices = tuple(
            index
            for index in range(source_start, len(source_effects))
            if (source_effects[index].get("control_flow") or {}).get("kind")
            == "indirect_return"
        )
        if not return_indices:
            continue
        source_end = return_indices[0] + 1
        selected_instructions = source_instructions[source_start:source_end]
        selected_effects = source_effects[source_start:source_end]
        if not selected_instructions or any(
            left.guest_pc + left.size != right.guest_pc
            for left, right in zip(
                selected_instructions, selected_instructions[1:]
            )
        ):
            continue
        selected_exits = tuple(
            copy.deepcopy(item)
            for item in required_exits
            if isinstance(item.get("instruction_offset"), int)
            and cache_start
            <= fragment_start + int(item["instruction_offset"])
            < cache_end
        )
        selected_edge_ids = {str(item.get("edge_id", "")) for item in selected_exits}
        if not (
            selected_edge_ids
            & runtime_contract_registry.native_returns_by_edge.keys()
            and selected_edge_ids
            & runtime_contract_registry.resolver_contracts_by_edge.keys()
        ):
            continue
        cache_code = fragment.code[
            cache_start - fragment_start:cache_end - fragment_start
        ]
        cache_semantics = _decode_a64_semantics(
            cache_code,
            start=cache_start,
            code_targets={
                int(item["target_code_offset"]): {
                    "target_kind": str(item.get("target_kind", ""))
                }
                for item in selected_exits
                if isinstance(item.get("target_code_offset"), int)
            },
        )
        if not cache_semantics["fully_decoded"] or cache_semantics["traps"]:
            continue
        result.append(
            _MprojPreHelperSubfragment(
                required_exits=selected_exits,
                entry_key=entry_key,
                entry_anchor=entry_anchor,
                source_instructions=selected_instructions,
                source_effects=selected_effects,
                cache_start=cache_start,
                cache_end=cache_end,
                cache_code=cache_code,
                cache_semantics=cache_semantics,
                attribution_method=(
                    "anchored_entry_to_runtime_return_v1"
                    if entry_anchor is not None
                    else "entry_to_runtime_return_v1"
                ),
            )
        )
    return tuple(result)

def _entry_to_runtime_resolver_subfragments(
    *,
    cache: MprojCache,
    fragment_index: int,
    decision: dict[str, Any],
    source_instructions: tuple[MprojSourceInstruction, ...],
    source_effects: tuple[dict[str, Any], ...],
    runtime_contract_registry: MprojRuntimeContractRegistry,
    anchors: tuple[MprojBlockAnchor, ...],
) -> tuple[_MprojPreHelperSubfragment, ...]:
    """Bound one ARM indirect transfer to Mproj's cached hit/miss split."""

    if not source_instructions or len(source_instructions) != len(source_effects):
        return ()
    required_exits = tuple(
        ((decision.get("dependencies") or {}).get("cfg") or {}).get(
            "required_exits", ()
        )
    )
    hit_exits = tuple(
        item
        for item in required_exits
        if item.get("target_kind") == "declared_indirect_resolver"
        and str(item.get("edge_id", ""))
        in runtime_contract_registry.resolver_contracts_by_edge
    )
    miss_exits = tuple(
        item
        for item in required_exits
        if item.get("target_kind") == "validated_runtime_prefix_boundary"
        and str(item.get("edge_id", ""))
        in runtime_contract_registry.resolver_contracts_by_edge
    )
    if len(hit_exits) != 1 or len(miss_exits) != 1:
        return ()
    hit_contract = runtime_contract_registry.resolver_contracts_by_edge[
        str(hit_exits[0]["edge_id"])
    ]
    miss_contract = runtime_contract_registry.resolver_contracts_by_edge[
        str(miss_exits[0]["edge_id"])
    ]
    if (
        hit_contract.resolver_path != "finite_cached_resolver_hit_v1"
        or miss_contract.resolver_path != "finite_cached_resolver_miss_v1"
        or len(hit_contract.target_keys) != 1
        or hit_contract.target_keys != miss_contract.target_keys
    ):
        return ()
    if not 0 <= fragment_index < len(cache.fragments):
        return ()
    fragment = cache.fragments[fragment_index]
    fragment_start = fragment.code_offset_instructions * 4
    fragment_end = fragment_start + len(fragment.code)
    selected_boundary_exits = (*hit_exits, *miss_exits)
    boundary_origins = tuple(
        fragment_start + int(item["instruction_offset"])
        for item in selected_boundary_exits
        if isinstance(item.get("instruction_offset"), int)
        and int(item["instruction_offset"]) >= 0
        and int(item["instruction_offset"]) % 4 == 0
    )
    if len(boundary_origins) != 2:
        return ()
    cache_end = max(boundary_origins) + 4
    if cache_end > fragment_end:
        return ()

    decision_entry = _key_from_record(decision["key"])
    source_indices_by_pc: defaultdict[int, list[int]] = defaultdict(list)
    for index, instruction in enumerate(source_instructions):
        source_indices_by_pc[instruction.guest_pc].append(index)
    entries: list[tuple[int, int, MprojDispatchKey, MprojBlockAnchor | None]] = [
        (fragment_start, 0, decision_entry, None)
    ]
    for anchor in anchors:
        indices = source_indices_by_pc.get(anchor.key.guest_pc, ())
        if (
            anchor.owner_fragment_index == fragment_index
            and anchor.key.isa_state is decision_entry.isa_state
            and anchor.key.bindings_index == decision_entry.bindings_index
            and fragment_start < anchor.cache_code_offset < cache_end
            and len(indices) == 1
        ):
            entries.append((anchor.cache_code_offset, indices[0], anchor.key, anchor))

    result: list[_MprojPreHelperSubfragment] = []
    for cache_start, source_start, entry_key, entry_anchor in sorted(entries):
        indirect_indices = tuple(
            index
            for index in range(source_start, len(source_effects))
            if (source_effects[index].get("control_flow") or {}).get("kind")
            in {"indirect_branch", "indirect_call"}
        )
        if not indirect_indices:
            continue
        source_end = indirect_indices[0] + 1
        selected_instructions = source_instructions[source_start:source_end]
        selected_effects = source_effects[source_start:source_end]
        if not selected_instructions or any(
            left.guest_pc + left.size != right.guest_pc
            for left, right in zip(selected_instructions, selected_instructions[1:])
        ):
            continue
        selected_exits = tuple(copy.deepcopy(item) for item in selected_boundary_exits)
        cache_code = fragment.code[
            cache_start - fragment_start:cache_end - fragment_start
        ]
        cache_semantics = _decode_a64_semantics(
            cache_code,
            start=cache_start,
            code_targets={
                int(item["target_code_offset"]): {
                    "target_kind": str(item.get("target_kind", ""))
                }
                for item in selected_exits
                if isinstance(item.get("target_code_offset"), int)
            },
        )
        if not cache_semantics["fully_decoded"] or cache_semantics["traps"]:
            continue
        result.append(
            _MprojPreHelperSubfragment(
                required_exits=selected_exits,
                entry_key=entry_key,
                entry_anchor=entry_anchor,
                source_instructions=selected_instructions,
                source_effects=selected_effects,
                cache_start=cache_start,
                cache_end=cache_end,
                cache_code=cache_code,
                cache_semantics=cache_semantics,
                attribution_method=(
                    "anchored_entry_to_runtime_resolver_v1"
                    if entry_anchor is not None
                    else "entry_to_runtime_resolver_v1"
                ),
            )
        )
    return tuple(result)

"""Linear verification-unit construction and its proof helpers."""

from __future__ import annotations

import copy
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from .io import stable_digest
from .mproj_address_equations import source_entry_address_equation
from .mproj_block_anchors import MPROJ_BLOCK_ANCHOR_LIVE_STATE, MprojBlockAnchor, metadata_event_identity
from .mproj_bridge import MprojCache, MprojCacheError
from .mproj_builder_delimiters import (
    _MprojInternalPredicateJoin,
    _coalesce_exclusive_monitor_delimiters,
    _coalesce_native_predicate_guard_delimiters,
    _metadata_unit_delimiters,
)
from .mproj_cfg_graph import (
    cache_control_flow_region as _cache_control_flow_region,
    source_control_flow_region as _source_control_flow_region,
)
from .mproj_dispatcher import MprojDispatchKey, MprojIsaState
from .mproj_fragment_ir import _decode_a64_semantics
from .mproj_memory_events import (
    _analyze_ordered_memory_access_contracts,
    _cache_memory_events,
    _source_memory_events,
)
from .mproj_runtime_contracts import (
    MprojExitContract,
    MprojRuntimeContractRegistry,
    build_immutable_literal_contracts,
    build_mproj_exit_contract,
    build_mproj_readonly_runtime_slot_records,
)
from .mproj_source_ownership import MprojSourceOwnershipIndex, MprojSourceOwnershipProof
from .mproj_verification_ir import (
    MprojCutpoint,
    MprojCutpointKind,
    MprojCutpointSide,
    MprojPairedExit,
    MprojSourceInstruction,
    MprojVerificationUnit,
)


_LIVE_BOUNDARY_STATE = (
    "bounded_memory",
    "cpsr",
    "fpscr",
    "guest_stack",
    "r0-r14",
    "thread_state",
    "vector_image",
)
_RELEVANCE_BASIS_VERSION = "architectural-source-effects-contracts-v4-runtime-ras"


def _build_metadata_linear_units_variant(
    *,
    cache: MprojCache,
    source_path: Path,
    source_sha256: str,
    runtime_sha256: str,
    graph_record: dict[str, Any],
    graph_by_fragment: Mapping[int, dict[str, Any]],
    ownership_index: MprojSourceOwnershipIndex,
    decision: dict[str, Any],
    source_instructions: tuple[MprojSourceInstruction, ...],
    source_effects: tuple[dict[str, Any], ...],
    all_source_boundaries: frozenset[tuple[int, MprojIsaState]],
    anchors: tuple[MprojBlockAnchor, ...],
    metadata_events: tuple[Any, ...],
    runtime_contract_registry: MprojRuntimeContractRegistry,
    coalesce_owned_predicate_regions: bool,
) -> tuple[
    tuple[MprojVerificationUnit, ...],
    Counter[str],
    tuple[MprojBlockAnchor, ...],
    tuple[dict[str, Any], ...],
]:
    """Build independently materializable straight-line anchor-to-anchor units.

    The endpoint metadata is used only as an exact pairing/materialization
    contract.  Admission still requires unique source ownership and completely
    decoded, exactly paired CFGs on both sides.  Memory-bearing slices require
    ordered per-event contracts and explicit normal-exit and fault-restart
    obligations.  Consecutive native fault anchors for one guest instruction
    remain event boundaries, but are not allowed to split its unit interval.
    """

    reasons: Counter[str] = Counter()
    memory_rejections: list[dict[str, Any]] = []
    if not anchors or not source_instructions or len(source_instructions) != len(
        source_effects
    ):
        return (), reasons, (), ()
    fragment_index = int(graph_record["record_index"])
    runtime_register_contracts = (
        runtime_contract_registry.register_contracts_by_fragment.get(
            fragment_index, ()
        )
    )
    fragment = cache.fragments[fragment_index]
    fragment_start = fragment.code_offset_instructions * 4
    fragment_end = fragment_start + len(fragment.code)
    entry_key = _key_from_record(decision["key"])
    if entry_key != MprojDispatchKey.from_guest_id(
        fragment.guest_id, fragment.bindings_index
    ):
        reasons["MPROJ_UNIT_BUILD_METADATA_FRAGMENT_ENTRY_AMBIGUOUS"] += 1
        return (), reasons, (), ()

    anchors_by_offset: dict[int, list[MprojBlockAnchor]] = defaultdict(list)
    for anchor in anchors:
        if (
            anchor.owner_record_id != str(graph_record["record_id"])
            or anchor.owner_fragment_index != fragment_index
            or anchor.key.bindings_index != fragment.bindings_index
            or not fragment_start < anchor.cache_code_offset < fragment_end
        ):
            reasons["MPROJ_UNIT_BUILD_METADATA_ANCHOR_OWNER_AMBIGUOUS"] += 1
            continue
        anchors_by_offset[anchor.cache_code_offset].append(anchor)
    ambiguous_offsets = {
        offset for offset, values in anchors_by_offset.items() if len(values) != 1
    }
    reasons["MPROJ_UNIT_BUILD_METADATA_ANCHOR_AMBIGUOUS"] += len(
        ambiguous_offsets
    )
    exact_anchors = {
        offset: values[0]
        for offset, values in anchors_by_offset.items()
        if len(values) == 1
    }
    if not exact_anchors:
        return (), reasons, (), ()

    instruction_effects = {
        instruction.identity: effect
        for instruction, effect in zip(source_instructions, source_effects)
    }
    source_positions = {}
    for isa_state in MprojIsaState:
        indexed = tuple(
            (item.guest_pc, index)
            for index, item in enumerate(source_instructions)
            if item.isa_state is isa_state
        )
        source_positions[isa_state] = (
            tuple(item[0] for item in indexed),
            tuple(item[1] for item in indexed),
        )
    delimiters = _metadata_unit_delimiters(
        fragment_start=fragment_start,
        entry_key=entry_key,
        exact_anchors=exact_anchors,
    )
    delimiters = _coalesce_exclusive_monitor_delimiters(
        delimiters=delimiters,
        source_instructions=source_instructions,
        instruction_effects=instruction_effects,
    )
    exit_contracts = tuple(
        contract
        for required_exit in (
            ((decision.get("dependencies") or {}).get("cfg") or {}).get(
                "required_exits", ()
            )
        )
        if (
            contract := build_mproj_exit_contract(
                required_exit=required_exit,
                graph_record=graph_record,
                dispatcher_index=cache,
                metadata_index=None,
                runtime_contract_registry=runtime_contract_registry,
            )
        )
        is not None
    )
    delimiters, derived_guard_entries = (
        _coalesce_native_predicate_guard_delimiters(
            delimiters=delimiters,
            fragment_code=fragment.code,
            fragment_start=fragment_start,
            source_instructions=source_instructions,
            instruction_effects=instruction_effects,
            exit_contracts=exit_contracts,
        )
    )
    if coalesce_owned_predicate_regions:
        delimiters = _coalesce_owned_predicate_guard_regions(
            delimiters=delimiters,
            fragment_code=fragment.code,
            fragment_start=fragment_start,
            source_instructions=source_instructions,
            instruction_effects=instruction_effects,
            source_boundaries=all_source_boundaries,
        )
    units: list[MprojVerificationUnit] = []
    used: dict[str, MprojBlockAnchor] = {}
    for (cache_start, start_key, start_boundary), (
        cache_end,
        end_key,
        end_boundary,
    ) in zip(delimiters, delimiters[1:]):
        # Internal predicate joins are proved unit ends, not independently
        # materializable entries. The next real anchor starts the next slice.
        if start_boundary is not None and not isinstance(
            start_boundary, MprojBlockAnchor
        ):
            continue
        start_anchor = (
            start_boundary
            if isinstance(start_boundary, MprojBlockAnchor)
            else None
        )
        end_anchor = (
            end_boundary
            if isinstance(end_boundary, MprojBlockAnchor)
            else None
        )
        end_contract = (
            end_boundary
            if isinstance(end_boundary, MprojExitContract)
            else None
        )
        end_join = (
            end_boundary
            if isinstance(end_boundary, _MprojInternalPredicateJoin)
            else None
        )
        unit_runtime_register_contracts = tuple(
            item
            for item in runtime_register_contracts
            if any(
                cache_start <= offset < cache_end
                for offset in item.instruction_offsets
            )
        )
        if any(cache_start < offset < cache_end for offset in ambiguous_offsets):
            reasons["MPROJ_UNIT_BUILD_METADATA_ANCHOR_AMBIGUOUS"] += 1
            continue
        if (
            end_boundary is None
            or start_key.bindings_index != end_key.bindings_index
            or start_key.isa_state is not end_key.isa_state
            or end_key.guest_pc <= start_key.guest_pc
            or (end_key.guest_pc, end_key.isa_state) not in all_source_boundaries
        ):
            reasons["MPROJ_UNIT_BUILD_METADATA_SOURCE_ENDPOINT_AMBIGUOUS"] += 1
            continue
        pcs, indices = source_positions[start_key.isa_state]
        left = bisect_left(pcs, start_key.guest_pc)
        right = bisect_left(pcs, end_key.guest_pc, lo=left)
        selected = tuple(
            source_instructions[indices[index]]
            for index in range(left, right)
        )
        if (
            not selected
            or selected[0].guest_pc != start_key.guest_pc
            or selected[-1].guest_pc + selected[-1].size != end_key.guest_pc
        ):
            reasons["MPROJ_UNIT_BUILD_METADATA_SOURCE_INTERVAL_INCOMPLETE"] += 1
            continue
        selected_effects = tuple(
            instruction_effects.get(item.identity) for item in selected
        )
        if any(item is None for item in selected_effects):
            reasons["MPROJ_UNIT_BUILD_METADATA_SOURCE_EFFECT_MISSING"] += 1
            continue
        concrete_source_effects = tuple(
            item for item in selected_effects if item is not None
        )
        ownership_proof = ownership_index.legacy_contextual_proof(
            fragment_index=fragment_index,
            start_key=start_key,
            end_key=end_key,
            effects=concrete_source_effects,
        )
        if ownership_proof is None:
            end_candidates = ownership_index.graph_by_dispatch_key.get(
                (
                    end_key.guest_pc,
                    end_key.isa_state,
                    end_key.bindings_index,
                ),
                (),
            )
            resolved_owner = ownership_index.resolve_interval(
                start_key=start_key,
                end_key=end_key,
                effects=concrete_source_effects,
                expected_fragment_index=fragment_index,
                declared_successor_indices=end_candidates,
            )
            if isinstance(resolved_owner, MprojSourceOwnershipProof):
                ownership_proof = resolved_owner.as_record()
        if ownership_proof is None:
            reasons["MPROJ_UNIT_BUILD_METADATA_SOURCE_OWNERSHIP_AMBIGUOUS"] += 1
            continue
        source_memory_effects = tuple(
            item
            for item in concrete_source_effects
            if _is_source_memory_effect(item)
        )
        source_cfg = (
            {"linear": True, "required_path_outcome_ids": ()}
            if _linear_source_region(
                selected, concrete_source_effects, allow_memory=True
            )
            else _source_control_flow_region(
                instructions=selected,
                effects=concrete_source_effects,
                exit_guest_pc=end_key.guest_pc,
            )
        )
        if source_cfg is None:
            reasons[
                "MPROJ_UNIT_BUILD_METADATA_PREDICATE_CFG_REQUIRED"
                if any(
                    event.get("source_condition", "al") != "al"
                    for effect in source_memory_effects
                    for event in _source_memory_events(effect)
                )
                else "MPROJ_UNIT_BUILD_METADATA_SOURCE_CFG_NOT_LINEAR"
            ] += 1
            continue

        cache_code = cache.code_image[cache_start:cache_end]
        cache_semantics = _decode_a64_semantics(
            cache_code,
            start=cache_start,
            code_targets={},
        )
        if not cache_semantics["fully_decoded"]:
            reasons["MPROJ_UNIT_BUILD_METADATA_CACHE_DECODE_INCOMPLETE"] += 1
            continue
        cache_cfg = (
            {"linear": True, "required_path_outcome_ids": ()}
            if not cache_semantics["control_flow"]
            else _cache_control_flow_region(
                cache_code=cache_code,
                cache_start=cache_start,
                cache_end=cache_end,
                trace_start=fragment_start,
                trace_end=fragment_end,
            )
        )
        if cache_cfg is None or cache_semantics["traps"]:
            reasons[
                "MPROJ_UNIT_BUILD_METADATA_PREDICATE_CFG_REQUIRED"
                if any(
                    event.get("source_condition", "al") != "al"
                    for effect in source_memory_effects
                    for event in _source_memory_events(effect)
                )
                else "MPROJ_UNIT_BUILD_METADATA_CACHE_CFG_NOT_LINEAR"
            ] += 1
            continue
        memory = cache_semantics["memory"]
        raw_cache_has_memory = any(
            int(memory[name]) for name in ("read", "write", "unknown")
        )
        memory_contracts, memory_rejection_family = (
            _analyze_ordered_memory_access_contracts(
                cache_code=cache_code,
                cache_start=cache_start,
                source_effects=source_memory_effects,
                metadata_events=metadata_events,
                allow_atomic=_ENABLE_TYPED_ATOMIC_MEMORY,
            )
            if raw_cache_has_memory or source_memory_effects
            else ((), None)
        )
        cache_has_memory = bool(
            raw_cache_has_memory
            and memory_rejection_family != "cache_private_memory_only"
        )
        legacy_memory_contract = bool(
            memory_contracts
            and start_anchor is not None
            and start_anchor.metadata_event_kind == "fault_point"
            and all(
                int(str(effect["guest_pc"]), 0) == start_key.guest_pc
                for effect in source_memory_effects
            )
        )
        metadata_anchor = start_anchor or end_anchor or (
            exact_anchors.get(int(memory_contracts[0]["cache_instruction_offset"]))
            if memory_contracts else None
        )
        if memory_contracts and metadata_anchor is None:
            reasons["MPROJ_UNIT_BUILD_METADATA_MEMORY_CONTRACT_REQUIRED"] += 1
            continue
        fault_metadata = (
            _paired_fault_metadata(
                contracts=memory_contracts,
                metadata_events=metadata_events,
                metadata_sha256=metadata_anchor.metadata_sha256,
            )
            if memory_contracts and not legacy_memory_contract
            else ()
        )
        if cache_has_memory and (
            not memory_contracts
            or not legacy_memory_contract and not fault_metadata
        ):
            reasons["MPROJ_UNIT_BUILD_METADATA_MEMORY_CONTRACT_REQUIRED"] += 1
            memory_rejections.append(
                _memory_contract_rejection_profile(
                    family=(
                        memory_rejection_family
                        if not memory_contracts
                        else "fault_metadata_unpaired"
                    ),
                    selected=selected,
                    source_effects=source_memory_effects,
                    cache_code=cache_code,
                    cache_start=cache_start,
                    metadata_events=metadata_events,
                )
            )
            continue
        immutable_source_literals = bool(
            source_memory_effects
            and not cache_has_memory
            and _source_memory_is_immutable_literal_only(source_memory_effects)
        )
        if source_memory_effects and not cache_has_memory and not immutable_source_literals:
            reasons["MPROJ_UNIT_BUILD_METADATA_MEMORY_PAIRING_AMBIGUOUS"] += 1
            continue
        # A slice can contain both architectural memory and a VLDR folded to
        # an immediate. The latter still needs its immutable source-byte proof.
        literal_effects = tuple(
            effect
            for effect in source_memory_effects
            if (events := _source_memory_events(effect))
            and all(_source_event_is_immutable_literal(event) for event in events)
        )
        literal_contracts = (
            build_immutable_literal_contracts(
                source_path=source_path,
                source_sha256=source_sha256,
                effects=literal_effects,
            )
            if literal_effects
            else ()
        )
        if len(literal_contracts) != len(literal_effects):
            reasons["MPROJ_UNIT_BUILD_LITERAL_CONTRACT_REQUIRED"] += 1
            continue
        memory_accesses: tuple[dict[str, Any], ...] = ()
        required_fault_ids: tuple[str, ...] = ()
        if memory_contracts:
            accesses = []
            for ordinal, memory_contract in enumerate(memory_contracts):
                event_contract = (
                    fault_metadata[ordinal] if fault_metadata else None
                )
                access_body = {
                    "access_engine_version": (
                        "typed-atomic-ordered-events-v4"
                        if memory_contract.get("semantic_kind", "ordinary")
                        != "ordinary"
                        else "paired-ordered-events-v2"
                        if legacy_memory_contract
                        else "paired-ordered-events-v3-per-event-restart"
                    ),
                    "source_guest_pc": (
                        f"0x{start_key.guest_pc:x}"
                        if legacy_memory_contract
                        else f"0x{int(memory_contract['source_guest_pc']):x}"
                    ),
                    "cache_instruction_offset": int(
                        memory_contract["cache_instruction_offset"]
                    ),
                    "access_event_ordinal": ordinal,
                    "source_event_subordinal": int(
                        memory_contract["source_event_subordinal"]
                    ),
                    "cache_event_subordinal": int(
                        memory_contract["cache_event_subordinal"]
                    ),
                    "access_class": str(memory_contract["access_class"]),
                    "access_size": int(memory_contract["access_size"]),
                    "semantic_kind": str(
                        memory_contract.get("semantic_kind", "ordinary")
                    ),
                    "memory_ordering": str(
                        memory_contract.get("memory_ordering", "relaxed")
                    ),
                    "exclusive_monitor_identity": memory_contract.get(
                        "exclusive_monitor_identity"
                    ),
                    "status_result_register": memory_contract.get(
                        "status_result_register"
                    ),
                    "source_status_result_register": memory_contract.get(
                        "source_status_result_register"
                    ),
                    "cache_status_result_register": memory_contract.get(
                        "cache_status_result_register"
                    ),
                    "source_mnemonic": str(memory_contract["source_mnemonic"]),
                    "cache_mnemonic": str(memory_contract["cache_mnemonic"]),
                    "source_address": copy.deepcopy(memory_contract["source_address"]),
                    "source_entry_address_equation": _source_entry_address_equation(
                        effects=concrete_source_effects,
                        source_effect_id=str(memory_contract["source_effect_id"]),
                        address=memory_contract["source_address"],
                    ),
                    "source_writeback": bool(memory_contract["source_writeback"]),
                    "cache_writeback": bool(memory_contract["cache_writeback"]),
                    "source_condition": str(
                        memory_contract.get("source_condition", "al")
                    ),
                    "predicate_outcomes": copy.deepcopy(
                        memory_contract.get("predicate_outcomes", ())
                    ),
                    "entry_anchor_id": (
                        start_anchor.anchor_id
                        if start_anchor is not None
                        else None
                    ),
                    "metadata_sha256": metadata_anchor.metadata_sha256,
                    "source_effect_id": str(memory_contract["source_effect_id"]),
                    "cache_semantics_digest": cache_semantics[
                        "instruction_semantics_digest"
                    ],
                }
                if event_contract is not None:
                    access_body.update(event_contract)
                access_id = stable_digest(access_body)
                fault_body = {
                    "access_id": access_id,
                    "outcome": "permission_denied",
                    "fault_ordinal": ordinal,
                }
                accesses.append(
                    {
                        **access_body,
                        "access_id": access_id,
                        "fault_id": stable_digest(fault_body),
                    }
                )
            memory_accesses = tuple(accesses)
            required_fault_ids = tuple(item["fault_id"] for item in accesses)
        predicated_memory_outcome_ids = tuple(
            str(outcome["outcome_id"])
            for access in memory_accesses
            for outcome in access.get("predicate_outcomes", ())
        )
        owned_guard_offsets = _owned_metadata_predicate_guards(
            cache_code=cache_code,
            cache_start=cache_start,
            cache_end=cache_end,
            memory_accesses=memory_accesses,
        )
        if predicated_memory_outcome_ids and owned_guard_offsets is None:
            # A native memory instruction is unconditional. A source
            # predicate is admissible only when this exact unit also owns the
            # inverse native guard which implements it. An exact preceding
            # anchor may also own flag/register setup before that guard.
            reasons[
                "MPROJ_UNIT_BUILD_METADATA_PREDICATE_GUARD_REQUIRED"
            ] += 1
            continue

        entry_anchor_id = start_anchor.anchor_id if start_anchor is not None else None
        entry_kind = (
            MprojCutpointKind.UNIT_ENTRY
            if start_anchor is not None
            else MprojCutpointKind.FRAGMENT_ENTRY
        )
        entries = (
            MprojCutpoint.create(
                side=MprojCutpointSide.CACHE,
                kind=entry_kind,
                key=start_key,
                live_state=MPROJ_BLOCK_ANCHOR_LIVE_STATE,
                entry_anchor_id=entry_anchor_id,
                cache_code_offset=cache_start,
            ),
            MprojCutpoint.create(
                side=MprojCutpointSide.SOURCE,
                kind=entry_kind,
                key=start_key,
                live_state=MPROJ_BLOCK_ANCHOR_LIVE_STATE,
                entry_anchor_id=entry_anchor_id,
            ),
        )
        edge_id = stable_digest(
            {
                "owner_record_id": graph_record["record_id"],
                "cache_range": [cache_start, cache_end],
                "source_entry": start_key.as_record(),
                "source_exit": end_key.as_record(),
                "entry_anchor_id": entry_anchor_id,
                "boundary_contract_id": (
                    end_anchor.anchor_id
                    if end_anchor is not None
                    else end_contract.contract_id
                    if end_contract is not None
                    else end_join.contract_id
                ),
            }
        )
        exit_kind = (
            MprojCutpointKind.UNIT_SUCCESSOR
            if end_anchor is not None or end_join is not None
            else end_contract.cutpoint_kind
        )
        boundary_contract_id = (
            end_anchor.anchor_id
            if end_anchor is not None
            else end_contract.contract_id
            if end_contract is not None
            else end_join.contract_id
        )
        cache_exit = MprojCutpoint.create(
            side=MprojCutpointSide.CACHE,
            kind=exit_kind,
            key=end_key,
            live_state=MPROJ_BLOCK_ANCHOR_LIVE_STATE,
            edge_id=edge_id,
            boundary_contract_id=boundary_contract_id,
            cache_code_offset=cache_end,
        )
        source_exit = MprojCutpoint.create(
            side=MprojCutpointSide.SOURCE,
            kind=exit_kind,
            key=end_key,
            live_state=MPROJ_BLOCK_ANCHOR_LIVE_STATE,
            edge_id=edge_id,
            boundary_contract_id=boundary_contract_id,
        )
        paired_exit = MprojPairedExit.create(
            exit_kind=exit_kind,
            cache_cutpoint=cache_exit,
            source_cutpoints=(source_exit,),
        )
        paired_exits = [paired_exit]
        for access in memory_accesses:
            fault_id = str(access["fault_id"])
            fault_key = MprojDispatchKey(
                guest_pc=int(str(access["source_guest_pc"]), 0),
                isa_state=start_key.isa_state,
                bindings_index=start_key.bindings_index,
            )
            fault_cache = MprojCutpoint.create(
                side=MprojCutpointSide.CACHE,
                kind=MprojCutpointKind.FAULT_RESTART,
                key=fault_key,
                live_state=MPROJ_BLOCK_ANCHOR_LIVE_STATE,
                edge_id=fault_id,
                boundary_contract_id=str(
                    access.get("fault_boundary_contract_id")
                    or start_anchor.anchor_id
                ),
                cache_code_offset=int(access["cache_instruction_offset"]),
            )
            fault_source = MprojCutpoint.create(
                side=MprojCutpointSide.SOURCE,
                kind=MprojCutpointKind.FAULT_RESTART,
                key=fault_key,
                live_state=MPROJ_BLOCK_ANCHOR_LIVE_STATE,
                edge_id=fault_id,
                boundary_contract_id=str(
                    access.get("fault_boundary_contract_id")
                    or start_anchor.anchor_id
                ),
            )
            paired_exits.append(
                MprojPairedExit.create(
                    exit_kind=MprojCutpointKind.FAULT_RESTART,
                    cache_cutpoint=fault_cache,
                    source_cutpoints=(fault_source,),
                )
            )
        source_cfg_body = {
            "entry": start_key.as_record(),
            "exit": end_key.as_record(),
            "instructions": [item.as_record() for item in selected],
            "effects": list(concrete_source_effects),
            **(
                {"linear": True}
                if source_cfg["linear"]
                else source_cfg
            ),
        }
        cache_cfg_body = {
            "cache_range": [cache_start, cache_end],
            "instruction_semantics_digest": cache_semantics[
                "instruction_semantics_digest"
            ],
            "instruction_count": cache_semantics["instruction_count"],
            **(
                {"linear": True}
                if cache_cfg["linear"]
                else cache_cfg
            ),
        }
        cfg_is_linear = bool(source_cfg["linear"] and cache_cfg["linear"])
        dominance_body = {
            "entry_dominates_all_source_pcs": True,
            "exits_postdominate_credited_paths": True,
            "sibling_units_disjoint_by_predicate": True,
            "method": (
                "paired_linear_metadata_endpoint_cfg"
                if cfg_is_linear
                else "paired_acyclic_direct_metadata_endpoint_cfg"
            ),
            "source_cfg_digest": stable_digest(source_cfg_body),
            "cache_cfg_digest": stable_digest(cache_cfg_body),
        }
        pairing_body = {
            "method": (
                "exact_metadata_entry_declared_exit_native_guard_group"
                if end_contract is not None
                else "exact_metadata_entry_internal_predicate_join"
                if end_join is not None
                else "exact_metadata_endpoints_contextual_unique_source_ownership"
                if cfg_is_linear
                else "exact_metadata_endpoints_contextual_unique_source_ownership_cfg"
            ),
            "candidate_pairs": 1,
            "address_proximity_only": False,
            "entry_anchor_id": entry_anchor_id,
            "exit_anchor_id": (
                end_anchor.anchor_id if end_anchor is not None else None
            ),
            "source_instruction_set_digest": stable_digest(
                [item.as_record() for item in selected]
            ),
            "cache_instruction_semantics_digest": cache_semantics[
                "instruction_semantics_digest"
            ],
            "source_ownership_proof": ownership_proof,
        }
        if cache_start in derived_guard_entries:
            pairing_body["derived_native_guard_entry"] = copy.deepcopy(
                derived_guard_entries[cache_start]
            )
            pairing_body["derived_native_guard_entry"].update(
                unit_exit_offset=cache_end,
                source_instruction_count=len(selected),
            )
        if owned_guard_offsets:
            pairing_body["owned_native_memory_guard_offsets"] = list(
                owned_guard_offsets
            )
        if end_join is not None:
            pairing_body["internal_predicate_join_boundary"] = (
                end_join.as_record()
            )
        cache_effect = {
            "side": "aarch64_cache",
            "instruction_semantics_digest": cache_semantics[
                "instruction_semantics_digest"
            ],
            "register_reads": cache_semantics["register_reads"],
            "register_writes": cache_semantics["register_writes"],
            "flags": cache_semantics["flags"],
        }
        runtime_slot_records = build_mproj_readonly_runtime_slot_records(
            cache=cache,
            fragment_index=fragment_index,
            runtime_sha256=runtime_sha256,
            cache_start=cache_start,
            cache_end=cache_end,
        )
        unit = MprojVerificationUnit.create(
            cache_sha256=cache.sha256,
            source_sha256=source_sha256,
            runtime_sha256=runtime_sha256,
            binding_profile_id=(
                start_anchor.binding_profile_id
                if start_anchor is not None
                else str(decision["dependencies"]["binding_profile"]["profile_id"])
            ),
            owner_record_id=str(graph_record["record_id"]),
            owner_fragment_index=fragment_index,
            cache_start=cache_start,
            cache_end=cache_end,
            source_instructions=selected,
            entry_cutpoints=entries,
            paired_exits=paired_exits,
            live_in=MPROJ_BLOCK_ANCHOR_LIVE_STATE,
            normalized_effects=(
                *concrete_source_effects,
                *(item.as_record() for item in literal_contracts),
                *(item.as_record() for item in unit_runtime_register_contracts),
                *runtime_slot_records,
                cache_effect,
            ),
            memory_accesses=memory_accesses,
            required_path_outcome_ids=(
                *source_cfg["required_path_outcome_ids"],
                *cache_cfg["required_path_outcome_ids"],
                *predicated_memory_outcome_ids,
            ),
            required_fault_ids=required_fault_ids,
            required_state_obligations=_relevant_state_obligations(
                (
                    *concrete_source_effects,
                    *(
                        item.as_record()
                        for item in unit_runtime_register_contracts
                    ),
                    cache_effect,
                ),
                has_memory=bool(memory_accesses),
                memory_accesses=memory_accesses,
            ),
            dominance_proof={
                **dominance_body,
                "proof_digest": stable_digest(dominance_body),
            },
            pairing_proof={
                **(
                    pairing_body
                    | {
                        "immutable_literal_contract_ids": sorted(
                            item.contract_id for item in literal_contracts
                        )
                    }
                    if literal_contracts
                    else pairing_body
                ),
                "proof_digest": stable_digest(
                    pairing_body
                    | {
                        "immutable_literal_contract_ids": sorted(
                            item.contract_id for item in literal_contracts
                        )
                    }
                    if literal_contracts
                    else pairing_body
                ),
            },
        )
        units.append(unit)
        if end_anchor is not None:
            used[end_anchor.anchor_id] = end_anchor
        if start_anchor is not None:
            used[start_anchor.anchor_id] = start_anchor

    return (
        tuple(units),
        reasons,
        tuple(used.values()),
        tuple(memory_rejections),
    )

def _build_metadata_linear_units(
    *,
    cache: MprojCache,
    source_path: Path,
    source_sha256: str,
    runtime_sha256: str,
    graph_record: dict[str, Any],
    graph_by_fragment: Mapping[int, dict[str, Any]],
    ownership_index: MprojSourceOwnershipIndex,
    decision: dict[str, Any],
    source_instructions: tuple[MprojSourceInstruction, ...],
    source_effects: tuple[dict[str, Any], ...],
    all_source_boundaries: frozenset[tuple[int, MprojIsaState]],
    anchors: tuple[MprojBlockAnchor, ...],
    metadata_events: tuple[Any, ...],
    runtime_contract_registry: MprojRuntimeContractRegistry,
) -> tuple[
    tuple[MprojVerificationUnit, ...],
    Counter[str],
    tuple[MprojBlockAnchor, ...],
    tuple[dict[str, Any], ...],
]:
    """Build the original and expanded predicate regions monotonically.

    A broader guarded interval can prove source PCs that an anchor-to-anchor
    slice cannot, while a narrower slice may still be independently valid.
    Build both statically declared shapes and retain their identity-distinct
    units.  This prevents a new grouping rule from silently replacing older
    cache-compatible units.
    """

    common = dict(
        cache=cache,
        source_path=source_path,
        source_sha256=source_sha256,
        runtime_sha256=runtime_sha256,
        graph_record=graph_record,
        graph_by_fragment=graph_by_fragment,
        ownership_index=ownership_index,
        decision=decision,
        source_instructions=source_instructions,
        source_effects=source_effects,
        all_source_boundaries=all_source_boundaries,
        anchors=anchors,
        metadata_events=metadata_events,
        runtime_contract_registry=runtime_contract_registry,
    )
    original = _build_metadata_linear_units_variant(
        **common, coalesce_owned_predicate_regions=False
    )
    expanded = _build_metadata_linear_units_variant(
        **common, coalesce_owned_predicate_regions=True
    )
    units_by_id = {
        unit.unit_id: unit for result in (original, expanded) for unit in result[0]
    }
    anchors_by_id = {
        anchor.anchor_id: anchor
        for result in (original, expanded)
        for anchor in result[2]
    }
    memory_rejections: list[dict[str, Any]] = []
    for result in (original, expanded):
        for profile in result[3]:
            if profile not in memory_rejections:
                memory_rejections.append(profile)
    return (
        tuple(sorted(
            units_by_id.values(),
            key=lambda unit: (unit.cache_start, unit.cache_end, unit.unit_id),
        )),
        original[1] | expanded[1],
        tuple(sorted(
            anchors_by_id.values(),
            key=lambda anchor: (anchor.cache_code_offset, anchor.anchor_id),
        )),
        tuple(memory_rejections),
    )

def _metadata_native_inverse_guard_index(
    *, cache_code: bytes, cache_start: int,
) -> tuple[dict[int, Any], dict[int, dict[str, tuple[int, int]]]]:
    """Index the nearest enclosing inverse branch at each native instruction."""

    import capstone

    decoder = capstone.Cs(
        capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN
    )
    decoder.detail = True
    decoded = {
        int(item.address): item
        for item in decoder.disasm(cache_code, cache_start)
    }
    inverse = {
        "eq": "ne", "ne": "eq", "cs": "cc", "cc": "cs",
        "mi": "pl", "pl": "mi", "vs": "vc", "vc": "vs",
        "hi": "ls", "ls": "hi", "ge": "lt", "lt": "ge",
        "gt": "le", "le": "gt",
    }
    active: dict[str, list[tuple[int, int]]] = defaultdict(list)
    enclosing: dict[int, dict[str, tuple[int, int]]] = {}
    for offset, instruction in decoded.items():
        at_offset = {}
        for condition, stack in active.items():
            while stack and stack[-1][1] <= offset:
                stack.pop()
            if stack:
                at_offset[condition] = stack[-1]
        enclosing[offset] = at_offset
        mnemonic = instruction.mnemonic.lower()
        if not mnemonic.startswith("b."):
            continue
        condition = mnemonic[2:]
        condition = {"hs": "cs", "lo": "cc"}.get(condition, condition)
        if (
            condition in inverse
            and len(instruction.operands) == 1
            and instruction.operands[0].type == capstone.CS_OP_IMM
        ):
            target = int(instruction.operands[0].imm)
            if target > offset and target % 4 == 0:
                active[inverse[condition]].append((offset, target))
    return decoded, enclosing

def _owned_metadata_predicate_guards(
    *,
    cache_code: bytes,
    cache_start: int,
    cache_end: int,
    memory_accesses: tuple[dict[str, Any], ...],
) -> tuple[int, ...] | None:
    """Require each predicated event's inverse guard inside this exact unit.

    This is construction admission only. Runtime re-decodes complete event
    groups and checks their companions, predicate state, and exit boundaries.
    """

    predicated = tuple(
        item for item in memory_accesses
        if item.get("source_condition", "al") != "al"
    )
    if not predicated:
        return ()
    _, enclosing = _metadata_native_inverse_guard_index(
        cache_code=cache_code, cache_start=cache_start
    )
    owned = set()
    for access in predicated:
        condition = str(access.get("source_condition"))
        condition = {"hs": "cs", "lo": "cc"}.get(condition, condition)
        guard = enclosing.get(
            int(access["cache_instruction_offset"]), {}
        ).get(condition)
        if guard is None or guard[1] > cache_end:
            return None
        owned.add(guard[0])
    return tuple(sorted(owned))

def _coalesce_owned_predicate_guard_regions(
    *,
    delimiters: tuple[tuple[int, MprojDispatchKey, Any], ...],
    fragment_code: bytes,
    fragment_start: int,
    source_instructions: tuple[MprojSourceInstruction, ...],
    instruction_effects: Mapping[tuple[int, str, int], Mapping[str, Any]],
    source_boundaries: frozenset[tuple[int, MprojIsaState]] = frozenset(),
) -> tuple[tuple[int, MprojDispatchKey, Any], ...]:
    """Retain an existing entry before guarded setup and all enclosed accesses.

    Delimiter selection introduces no new entry snapshot or semantic proof.
    The selected interval still needs complete source ownership, paired memory,
    closed CFGs, and owned guards in the normal metadata admission path.
    A final complete group may use an end-only join when its last exact
    memory anchor and decoded source boundary prove that endpoint.
    """

    decoded, enclosing = _metadata_native_inverse_guard_index(
        cache_code=fragment_code, cache_start=fragment_start
    )
    source_by_key = {
        (item.guest_pc, item.isa_state): instruction_effects.get(item.identity)
        for item in source_instructions
    }
    source_items = {
        (item.guest_pc, item.isa_state): item for item in source_instructions
    }
    offsets = tuple(item[0] for item in delimiters)
    removed: set[int] = set()
    appended: dict[int, tuple[int, MprojDispatchKey, Any]] = {}
    for offset, key, _ in delimiters:
        native = decoded.get(offset)
        effect = source_by_key.get((key.guest_pc, key.isa_state))
        if native is None or effect is None or not _cache_memory_events(native):
            continue
        conditions = {
            str(item.get("source_condition", "al"))
            for item in _source_memory_events(effect)
        }
        if len(conditions) != 1 or "al" in conditions:
            continue
        condition = next(iter(conditions))
        condition = {"hs": "cs", "lo": "cc"}.get(condition, condition)
        guard = enclosing.get(offset, {}).get(condition)
        if guard is None:
            continue
        left = bisect_right(offsets, guard[0]) - 1
        right = bisect_left(offsets, guard[1])
        if left < 0:
            continue
        _, start_key, start_boundary = delimiters[left]
        if right >= len(delimiters):
            last_offset, last_key, _ = delimiters[-1]
            last_native = decoded.get(last_offset)
            last_source = source_items.get((last_key.guest_pc, last_key.isa_state))
            if (
                last_native is None or last_source is None
                or not _cache_memory_events(last_native)
                or last_offset + int(last_native.size) != guard[1]
                or (last_source.guest_pc + last_source.size, last_source.isa_state)
                not in source_boundaries
            ):
                continue
            end_key = MprojDispatchKey(
                guest_pc=last_source.guest_pc + last_source.size,
                isa_state=last_key.isa_state,
                bindings_index=last_key.bindings_index,
            )
            join = _MprojInternalPredicateJoin.create(
                key=end_key, cache_code_offset=guard[1],
                guard_instruction_offset=guard[0],
            )
            endpoint = (guard[1], end_key, join)
            previous = appended.get(guard[1])
            if previous is not None and previous != endpoint:
                continue
        else:
            endpoint = delimiters[right]
            _, end_key, _ = endpoint
        if (
            start_boundary is not None
            and not isinstance(start_boundary, MprojBlockAnchor)
            or start_key.bindings_index != end_key.bindings_index
            or start_key.isa_state is not end_key.isa_state
            or start_key.guest_pc >= end_key.guest_pc
        ):
            continue
        removed.update(range(left + 1, right))
        if right >= len(delimiters):
            appended[endpoint[0]] = endpoint
    return tuple(sorted(
        (
            *(item for index, item in enumerate(delimiters) if index not in removed),
            *appended.values(),
        ), key=lambda item: item[0],
    ))

def _build_linear_whole_fragment_unit(
    *,
    cache: MprojCache,
    source_sha256: str,
    runtime_sha256: str,
    graph_record: dict[str, Any],
    decision: dict[str, Any],
    source_instructions: tuple[MprojSourceInstruction, ...],
    source_effects: tuple[dict[str, Any], ...],
    ownership_proof: dict[str, Any] | None,
    runtime_contract_registry: MprojRuntimeContractRegistry,
) -> MprojVerificationUnit:
    if ownership_proof is None:
        raise MprojCacheError("MPROJ_UNIT_BUILD_INTERNAL: source owner disappeared")
    fragment_index = int(graph_record["record_index"])
    runtime_register_contracts = (
        runtime_contract_registry.register_contracts_by_fragment.get(
            fragment_index, ()
        )
    )
    fragment = cache.fragments[fragment_index]
    cache_start = fragment.code_offset_instructions * 4
    cache_end = cache_start + len(fragment.code)
    entry_key = _key_from_record(decision["key"])
    required_exit = decision["dependencies"]["cfg"]["required_exits"][0]
    exit_contract = build_mproj_exit_contract(
        required_exit=required_exit,
        graph_record=graph_record,
        dispatcher_index=cache,
        metadata_index=None,
        runtime_contract_registry=runtime_contract_registry,
    )
    if exit_contract is None:  # guarded by _construction_rejection
        raise MprojCacheError("MPROJ_UNIT_BUILD_INTERNAL: fixed exit disappeared")
    exit_key = exit_contract.key
    exit_kind = exit_contract.cutpoint_kind
    entry_cutpoints = (
        MprojCutpoint.create(
            side=MprojCutpointSide.CACHE,
            kind=MprojCutpointKind.FRAGMENT_ENTRY,
            key=entry_key,
            live_state=_LIVE_BOUNDARY_STATE,
            cache_code_offset=cache_start,
        ),
        MprojCutpoint.create(
            side=MprojCutpointSide.SOURCE,
            kind=MprojCutpointKind.FRAGMENT_ENTRY,
            key=entry_key,
            live_state=_LIVE_BOUNDARY_STATE,
        ),
    )
    edge_id = str(required_exit["edge_id"])
    cache_exit = MprojCutpoint.create(
        side=MprojCutpointSide.CACHE,
        kind=exit_kind,
        key=exit_key,
        live_state=_LIVE_BOUNDARY_STATE,
        edge_id=edge_id,
        cache_code_offset=int(required_exit["target_code_offset"]),
    )
    source_exit = MprojCutpoint.create(
        side=MprojCutpointSide.SOURCE,
        kind=exit_kind,
        key=exit_key,
        live_state=_LIVE_BOUNDARY_STATE,
        edge_id=edge_id,
    )
    paired_exit = MprojPairedExit.create(
        exit_kind=exit_kind,
        cache_cutpoint=cache_exit,
        source_cutpoints=(source_exit,),
    )
    source_cfg_body = {
        "entry": entry_key.as_record(),
        "instructions": [item.as_record() for item in source_instructions],
        "effects": list(source_effects),
        "exit": exit_key.as_record(),
        "linear": True,
    }
    cache_cfg = decision["dependencies"]["cfg"]
    dominance_body = {
        "entry_dominates_all_source_pcs": True,
        "exits_postdominate_credited_paths": True,
        "sibling_units_disjoint_by_predicate": True,
        "method": "paired_linear_whole_fragment_cfg",
        "source_cfg_digest": stable_digest(source_cfg_body),
        "cache_cfg_digest": stable_digest(cache_cfg),
    }
    pairing_body = {
        "method": "exact_whole_fragment_identity",
        "candidate_pairs": 1,
        "address_proximity_only": False,
        "owner_record_id": graph_record["record_id"],
        "entry_key": entry_key.as_record(),
        "source_instruction_set_digest": stable_digest(
            [item.as_record() for item in source_instructions]
        ),
        "cache_instruction_semantics_digest": graph_record["aarch64_semantics"][
            "instruction_semantics_digest"
        ],
        "source_ownership_proof_id": ownership_proof["proof_id"],
    }
    cache_effect = {
        "side": "aarch64_cache",
        "instruction_semantics_digest": graph_record["aarch64_semantics"][
            "instruction_semantics_digest"
        ],
        "register_reads": graph_record["aarch64_semantics"]["register_reads"],
        "register_writes": graph_record["aarch64_semantics"]["register_writes"],
        "flags": graph_record["aarch64_semantics"]["flags"],
    }
    runtime_slot_records = build_mproj_readonly_runtime_slot_records(
        cache=cache,
        fragment_index=fragment_index,
        runtime_sha256=runtime_sha256,
        cache_start=cache_start,
        cache_end=cache_end,
    )
    return MprojVerificationUnit.create(
        cache_sha256=cache.sha256,
        source_sha256=source_sha256,
        runtime_sha256=runtime_sha256,
        binding_profile_id=str(
            decision["dependencies"]["binding_profile"]["profile_id"]
        ),
        owner_record_id=str(graph_record["record_id"]),
        owner_fragment_index=fragment_index,
        cache_start=cache_start,
        cache_end=cache_end,
        source_instructions=source_instructions,
        entry_cutpoints=entry_cutpoints,
        paired_exits=(paired_exit,),
        live_in=_LIVE_BOUNDARY_STATE,
        normalized_effects=(
            *source_effects,
            *(item.as_record() for item in runtime_register_contracts),
            *runtime_slot_records,
            cache_effect,
        ),
        required_state_obligations=_relevant_state_obligations(
            (
                *source_effects,
                *(item.as_record() for item in runtime_register_contracts),
                cache_effect,
            )
        ),
        dominance_proof={
            **dominance_body,
            "proof_digest": stable_digest(dominance_body),
        },
        pairing_proof={
            **pairing_body,
            "proof_digest": stable_digest(pairing_body),
        },
    )

def _linear_source_region(
    instructions: tuple[MprojSourceInstruction, ...],
    effects: tuple[dict[str, Any], ...],
    *,
    allow_memory: bool = False,
) -> bool:
    if len(instructions) != len(effects):
        return False
    if any(
        left.guest_pc + left.size != right.guest_pc
        for left, right in zip(instructions, instructions[1:])
    ):
        return False
    control_mnemonics = {
        "b",
        "bl",
        "blx",
        "bx",
        "cbz",
        "cbnz",
        "tbb",
        "tbh",
    }
    for effect in effects:
        mnemonic = str(effect.get("mnemonic", ""))
        if mnemonic in control_mnemonics or mnemonic.startswith("b."):
            return False
        if "pc" in effect.get("register_writes", ()):
            return False
        if not allow_memory and any(
            operand.get("type") == "memory"
            for operand in effect.get("operands", ())
            if isinstance(operand, dict)
        ):
            return False
    return True

def _is_source_memory_effect(effect: Mapping[str, Any]) -> bool:
    mnemonic = _normalized_arm_memory_mnemonic(
        str(effect.get("mnemonic", "")).lower()
    )
    return mnemonic.startswith(
        (
            "ldr",
            "str",
            "ldm",
            "stm",
            "ldaex",
            "stlex",
            "swp",
            "vldr",
            "vstr",
            "vld1.",
            "vst1.",
        )
    ) or mnemonic in {
        "push",
        "pop",
    }

def _source_event_is_immutable_literal(event: Mapping[str, Any]) -> bool:
    address = event.get("source_address")
    return (
        event.get("access_class") == "read"
        and isinstance(address, Mapping)
        and isinstance(address.get("absolute"), int)
    )

def _source_memory_is_immutable_literal_only(
    effects: tuple[Mapping[str, Any], ...],
) -> bool:
    events = [event for effect in effects for event in _source_memory_events(effect)]
    return bool(events) and all(_source_event_is_immutable_literal(event) for event in events)

def _memory_contract_rejection_profile(
    *,
    family: str | None,
    selected: tuple[MprojSourceInstruction, ...],
    source_effects: tuple[Mapping[str, Any], ...],
    cache_code: bytes,
    cache_start: int,
    metadata_events: tuple[Any, ...],
) -> dict[str, Any]:
    """Describe rejected intervals without retaining their large PC sets."""

    import capstone

    decoder = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    decoder.detail = True
    decoder.skipdata = False
    instructions = tuple(decoder.disasm(cache_code, cache_start))
    source_events = [
        event for effect in source_effects for event in _source_memory_events(effect)
    ]
    cache_events = [
        event
        for instruction in instructions
        if any(operand.type == capstone.CS_OP_MEM for operand in instruction.operands)
        for event in _cache_memory_events(instruction)
        if event.get("cache_base") != "sp"
    ]
    metadata_pcs_by_offset: defaultdict[int, set[int]] = defaultdict(set)
    for event in metadata_events:
        if event.kind == "fault_point":
            metadata_pcs_by_offset[int(event.cache_instruction_offset)].add(
                int(event.guest_pc) & ~1
            )
    source_events_by_pc: defaultdict[int, list[dict[str, Any]]] = defaultdict(list)
    for event in source_events:
        if isinstance(event.get("source_guest_pc"), int):
            source_events_by_pc[int(event["source_guest_pc"])].append(event)
    cache_events_by_pc: defaultdict[int, list[dict[str, Any]]] = defaultdict(list)
    for event in cache_events:
        pcs = metadata_pcs_by_offset.get(int(event["cache_instruction_offset"]), set())
        if len(pcs) == 1:
            cache_events_by_pc[next(iter(pcs))].append(event)
    event_shape_pcs = sorted(set(source_events_by_pc) | set(cache_events_by_pc))
    event_count_shapes = tuple(
        f"{len(source_events_by_pc[pc])}:{len(cache_events_by_pc[pc])}"
        for pc in event_shape_pcs
        if len(source_events_by_pc[pc]) != len(cache_events_by_pc[pc])
    )
    event_size_shapes = tuple(
        "+".join(str(int(event["access_size"])) for event in source_events_by_pc[pc])
        + ":"
        + "+".join(str(int(event["access_size"])) for event in cache_events_by_pc[pc])
        for pc in event_shape_pcs
        if len(source_events_by_pc[pc]) != len(cache_events_by_pc[pc])
    )
    return {
        "family": family or "unclassified",
        "source_pcs": tuple(item.guest_pc for item in selected),
        "source_mnemonics": tuple(
            str(effect.get("mnemonic", "unknown")).lower()
            for effect in source_effects
        ),
        "source_bases": tuple(
            str(operand.get("base") or "none").lower()
            for effect in source_effects
            for operand in effect.get("operands", ())
            if isinstance(operand, Mapping) and operand.get("type") == "memory"
        ),
        "cache_mnemonics": tuple(
            instruction.mnemonic.lower()
            for instruction in instructions
        ),
        "cache_bases": tuple(
            instruction.reg_name(operand.mem.base).lower()
            if operand.mem.base
            else "none"
            for instruction in instructions
            for operand in instruction.operands
            if operand.type == capstone.CS_OP_MEM
        ),
        "event_count_shapes": event_count_shapes,
        "event_size_shapes": event_size_shapes,
    }

def _paired_fault_metadata(
    *,
    contracts: tuple[dict[str, Any], ...],
    metadata_events: tuple[Any, ...],
    metadata_sha256: str,
) -> tuple[dict[str, Any], ...]:
    """Bind every paired memory event to one exact restart metadata record."""

    results: list[dict[str, Any]] = []
    for contract in contracts:
        source_guest_pc = contract.get("source_guest_pc")
        if not isinstance(source_guest_pc, int):
            return ()
        cache_offset = int(contract["cache_instruction_offset"])
        matches = [
            event
            for event in metadata_events
            if event.kind == "fault_point"
            and event.cache_instruction_offset == cache_offset
            and event.guest_pc & ~1 == source_guest_pc
        ]
        if len(matches) != 1:
            return ()
        event = matches[0]
        restart_lengths = {
            int(candidate.restart_sequence_length)
            for candidate in metadata_events
            if candidate.kind == "restart_sequence"
            and candidate.cache_instruction_offset == cache_offset
        }
        if len(restart_lengths) > 1:
            return ()
        event_record = event.as_record()
        event_id = metadata_event_identity(
            metadata_sha256=metadata_sha256,
            event_record=event_record,
        )
        results.append(
            {
                "fault_boundary_contract_id": event_id,
                "fault_metadata_event_id": event_id,
                "fault_adjust_register": event.adjust_register,
                "fault_adjust_offset": event.adjust_offset,
                "fault_restart_sequence_length": (
                    next(iter(restart_lengths)) if restart_lengths else 0
                ),
            }
        )
    return tuple(results)

def _normalized_arm_memory_mnemonic(mnemonic: str) -> str:
    """Remove only ARM condition suffixes, preserving addressing modes."""

    conditions = {
        "eq", "ne", "cs", "hs", "cc", "lo", "mi", "pl", "vs", "vc",
        "hi", "ls", "ge", "lt", "gt", "le", "al",
    }
    bases = (
        "ldrsb", "ldrsh", "ldrb", "ldrh", "ldrd", "ldr",
        "strb", "strh", "strd", "str",
        "ldmia", "ldmib", "ldmda", "ldmdb", "ldm",
        "stmia", "stmib", "stmda", "stmdb", "stm",
        "vldr", "vstr", "vld1.8", "vld1.16", "vld1.32", "vld1.64",
        "vst1.8", "vst1.16", "vst1.32", "vst1.64",
        "push", "pop",
    )
    for base in bases:
        if mnemonic == base or (
            mnemonic.startswith(base) and mnemonic[len(base):] in conditions
        ):
            return base
    return mnemonic

def _source_entry_address_equation(
    *,
    effects: Iterable[Mapping[str, Any]],
    source_effect_id: str,
    address: Mapping[str, Any],
) -> dict[str, Any] | None:
    """Rewrite an event-time address as an affine entry-state equation."""
    return source_entry_address_equation(
        effects=effects,
        source_effect_id=source_effect_id,
        address=address,
    )

def _relevant_state_obligations(
    effects: Iterable[Mapping[str, Any]],
    *,
    has_memory: bool = False,
    memory_accesses: Iterable[Mapping[str, Any]] = (),
    state_bound_return: bool = False,
    state_bound_resolver: bool = False,
) -> tuple[dict[str, Any], ...]:
    """Derive the minimal deterministic architectural basis from live ops."""

    values = tuple(copy.deepcopy(dict(item)) for item in effects)
    source_values = tuple(
        item for item in values if item.get("side") == "arm32_source"
    )
    cache_values = tuple(
        item for item in values if item.get("side") == "aarch64_cache"
    )
    guest_q_live = any(
        item.get("kind") == "runtime_register_semantic_projection"
        and item.get("register_name") == "x19"
        and item.get("semantic_source") == "guest_cpsr_q_sticky"
        for item in values
    )
    source_registers = {
        str(register).lower()
        for effect in source_values
        for field in ("register_reads", "register_writes")
        for register in effect.get(field, ())
    }
    source_mnemonics = {
        str(item.get("mnemonic", "")).lower() for item in source_values
    }
    guest_q_live = guest_q_live or bool(
        source_mnemonics
        & {"qadd", "qsub", "qdadd", "qdsub", "ssat", "usat"}
    )
    guest_ge_live = bool(
        source_mnemonics
        & {
            "sadd8", "ssub8", "uadd8", "usub8",
            "sadd16", "ssub16", "uadd16", "usub16",
            "sasx", "ssax", "uasx", "usax", "sel",
        }
    )
    guest_cpsr_live = bool({"cpsr", "nzcv"} & source_registers) or any(
        bool((item.get("flags") or {}).get(name))
        for item in source_values
        for name in ("reads_nzcv", "writes_nzcv")
    )
    guest_cpsr_written = bool({"cpsr", "nzcv"} & {
        str(register).lower()
        for effect in source_values
        for register in effect.get("register_writes", ())
    }) or any(
        bool((item.get("flags") or {}).get("writes_nzcv"))
        for item in source_values
    )
    cache_temporary_flags = not guest_cpsr_written and any(
        bool((item.get("flags") or {}).get("writes_nzcv"))
        for item in cache_values
    )
    vector_live = any(
        mnemonic.startswith("v") for mnemonic in source_mnemonics if mnemonic
    ) or any(
        len(register) > 1
        and register[0] in {"s", "d", "q", "v"}
        and register[1:].isdigit()
        for register in source_registers
    )
    fpscr_live = "fpscr" in source_registers or vector_live
    access_values = tuple(memory_accesses)
    predicated_memory_live = any(
        str(item.get("source_condition", "al")) != "al"
        for item in access_values
    )
    guest_cpsr_live = guest_cpsr_live or predicated_memory_live
    families = (
        ["scalar:guest_data_pointers"]
        if has_memory
        else [
            "scalar:zero",
            "scalar:one",
            "scalar:all_ones",
            "scalar:sign_boundary",
            "scalar:lane",
        ]
    )
    relevance_classes = [
        "bounded_pointer_memory" if has_memory else "scalar_live_register_edges"
    ]
    semantic_kinds = {
        str(item.get("semantic_kind", "ordinary")) for item in access_values
    }
    if {"exclusive-read", "exclusive-write"} <= semantic_kinds:
        families.extend(("atomic:monitor_success", "atomic:monitor_failure"))
        relevance_classes.append("exclusive_monitor_outcomes")
    if "atomic-rmw" in semantic_kinds:
        families.append("atomic:rmw")
        relevance_classes.append("atomic_read_modify_write")
    if guest_cpsr_live or cache_temporary_flags:
        families.extend(("nzcv:0", "nzcv:7", "nzcv:8", "nzcv:f"))
    if guest_q_live:
        families.extend(("cpsr_q:clear", "cpsr_q:set"))
        relevance_classes.append("guest_cpsr_q_sticky_live")
    if guest_ge_live:
        families.extend(("cpsr_ge:0", "cpsr_ge:5", "cpsr_ge:a", "cpsr_ge:f"))
        relevance_classes.append("guest_cpsr_ge_lane_live")
    if state_bound_return:
        families.extend(("runtime_ras:empty", "runtime_ras:nonempty"))
        relevance_classes.append("state_bound_runtime_ras_hit_miss")
    if state_bound_resolver:
        families.extend(("runtime_resolver:cached", "runtime_resolver:uncached"))
        relevance_classes.append("finite_cached_resolver_hit_miss")
    if guest_cpsr_live:
        relevance_classes.append("guest_cpsr_nzcv_live")
    if predicated_memory_live:
        relevance_classes.append("predicated_memory_saved_guest_nzcv")
    if cache_temporary_flags:
        relevance_classes.append("cache_temporary_nzcv_noninterference")
    if vector_live:
        families.extend(
            (
                "vector:zero",
                "vector:signed_zero",
                "vector:nan",
                "vector:lane",
            )
        )
        relevance_classes.append("fp_vector_live")
    if fpscr_live:
        families.extend(
            (
                "fpscr:nearest",
                "fpscr:toward_zero",
            )
        )
        relevance_classes.append("fpscr_control_status_nzcv_live")
    relevance_body = {
        "basis_version": _RELEVANCE_BASIS_VERSION,
        "effect_digest": stable_digest(values),
        "source_registers": sorted(source_registers),
        "source_mnemonics": sorted(source_mnemonics),
        "memory_semantic_kinds": sorted(semantic_kinds),
        "relevance_classes": relevance_classes,
    }
    relevance_digest = stable_digest(relevance_body)
    result = []
    for family in sorted(set(families)):
        body = {
            "basis_version": _RELEVANCE_BASIS_VERSION,
            "recipe_family": family,
            "relevance_digest": relevance_digest,
            "relevance_classes": relevance_classes,
        }
        result.append({**body, "obligation_id": stable_digest(body)})
    return tuple(result)

def _key_from_record(record: Mapping[str, Any]) -> MprojDispatchKey:
    return MprojDispatchKey.create(
        guest_pc=int(str(record["guest_pc"]), 0),
        isa_state=str(record["isa_state"]),
        bindings_index=int(record["bindings_index"]),
    )

def _typed_memory_access_descriptors(
    *,
    contracts: tuple[dict[str, Any], ...],
    source_effects: tuple[Mapping[str, Any], ...],
    metadata_events: tuple[Any, ...],
    metadata_sha256: str,
    cache_semantics_digest: str,
    entry_anchor_id: str | None = None,
) -> tuple[dict[str, Any], ...] | None:
    """Project paired ordered events into complete unit fault descriptors.

    Whole-fragment CFG units and metadata-delimited units use the same typed
    event contract.  This helper is intentionally strict: every dynamic event
    must bind one exact fault metadata record before the unit can be admitted.
    """

    if not contracts:
        return ()
    fault_metadata = _paired_fault_metadata(
        contracts=contracts,
        metadata_events=metadata_events,
        metadata_sha256=metadata_sha256,
    )
    if len(fault_metadata) != len(contracts):
        return None
    accesses: list[dict[str, Any]] = []
    for ordinal, (memory_contract, event_contract) in enumerate(
        zip(contracts, fault_metadata, strict=True)
    ):
        access_body = {
            "access_engine_version": (
                "typed-atomic-ordered-events-v4"
                if memory_contract.get("semantic_kind", "ordinary")
                != "ordinary"
                else "paired-ordered-events-v3-per-event-restart"
            ),
            "source_guest_pc": (
                f"0x{int(memory_contract['source_guest_pc']):x}"
            ),
            "cache_instruction_offset": int(
                memory_contract["cache_instruction_offset"]
            ),
            "access_event_ordinal": ordinal,
            "source_event_subordinal": int(
                memory_contract["source_event_subordinal"]
            ),
            "cache_event_subordinal": int(
                memory_contract["cache_event_subordinal"]
            ),
            "access_class": str(memory_contract["access_class"]),
            "access_size": int(memory_contract["access_size"]),
            "semantic_kind": str(
                memory_contract.get("semantic_kind", "ordinary")
            ),
            "memory_ordering": str(
                memory_contract.get("memory_ordering", "relaxed")
            ),
            "exclusive_monitor_identity": memory_contract.get(
                "exclusive_monitor_identity"
            ),
            "status_result_register": memory_contract.get(
                "status_result_register"
            ),
            "source_status_result_register": memory_contract.get(
                "source_status_result_register"
            ),
            "cache_status_result_register": memory_contract.get(
                "cache_status_result_register"
            ),
            "source_mnemonic": str(memory_contract["source_mnemonic"]),
            "cache_mnemonic": str(memory_contract["cache_mnemonic"]),
            "source_address": copy.deepcopy(memory_contract["source_address"]),
            "source_entry_address_equation": _source_entry_address_equation(
                effects=source_effects,
                source_effect_id=str(memory_contract["source_effect_id"]),
                address=memory_contract["source_address"],
            ),
            "source_writeback": bool(memory_contract["source_writeback"]),
            "cache_writeback": bool(memory_contract["cache_writeback"]),
            "source_condition": str(
                memory_contract.get("source_condition", "al")
            ),
            "predicate_outcomes": copy.deepcopy(
                memory_contract.get("predicate_outcomes", ())
            ),
            "entry_anchor_id": entry_anchor_id,
            "metadata_sha256": metadata_sha256,
            "source_effect_id": str(memory_contract["source_effect_id"]),
            "cache_semantics_digest": cache_semantics_digest,
            **event_contract,
        }
        access_id = stable_digest(access_body)
        accesses.append(
            {
                **access_body,
                "access_id": access_id,
                "fault_id": stable_digest(
                    {
                        "access_id": access_id,
                        "outcome": "permission_denied",
                        "fault_ordinal": ordinal,
                    }
                ),
            }
        )
    return tuple(accesses)


# The CFG leaf owns this construction switch. Import it after defining the
# linear helper closure so either leaf can be imported first safely.
from .mproj_builder_cfg import _ENABLE_TYPED_ATOMIC_MEMORY

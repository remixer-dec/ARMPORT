"""CFG-shaped verification-unit construction helpers."""

from __future__ import annotations

import copy
import hashlib
from pathlib import Path
from typing import Any

from .io import stable_digest
from .mproj_block_anchors import MPROJ_BLOCK_ANCHOR_LIVE_STATE, MprojBlockAnchor
from .mproj_bridge import MprojCache


_ENABLE_TYPED_ATOMIC_MEMORY = True


from .mproj_builder_linear import (
    _LIVE_BOUNDARY_STATE,
    _analyze_ordered_memory_access_contracts,
    _is_source_memory_effect,
    _key_from_record,
    _relevant_state_obligations,
    _source_event_is_immutable_literal,
    _source_memory_events,
    _typed_memory_access_descriptors,
)
from .mproj_builder_models import _MprojPreHelperSubfragment
from .mproj_cfg_graph import (
    build_cache_cfg_region,
    build_source_cfg_region,
    is_conditional_direct_instruction as _is_conditional_direct_instruction,
    pair_cfg_regions,
    pair_state_bound_resolver_cfg_regions,
    pair_state_bound_return_cfg_regions,
)
from .mproj_cfg_models import MprojPairedCfgProof
from .mproj_cfg import normalized_cfg_effect_digest
from .mproj_cfg_solver import source_path_infeasibility_certificates
from .mproj_dispatcher import MprojDispatchKey, MprojIsaState
from .mproj_fragment_ir import _decode_a64_semantics
from .mproj_memory_events import _cache_memory_events
from .mproj_runtime_contracts import (
    MprojExitContract,
    MprojRuntimeContractRegistry,
    build_immutable_literal_contracts,
    build_mproj_exit_contract,
    build_mproj_readonly_runtime_slot_records,
)
from .mproj_verification_ir import (
    MprojCutpoint,
    MprojCutpointKind,
    MprojCutpointSide,
    MprojPairedExit,
    MprojSourceInstruction,
    MprojVerificationUnit,
    mproj_cache_path_outcome,
    mproj_source_path_outcome,
)


def _single_slot_resolver_cache_outcomes(
    *, cache_code: bytes, cache_start: int
) -> dict[int, str]:
    """Bind collision-probe backedges out of a one-slot exact-or-zero table."""

    import capstone

    decoder = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    decoder.detail = True
    outcomes: dict[int, str] = {}
    for instruction in decoder.disasm(cache_code, cache_start):
        if not _is_conditional_direct_instruction(instruction):
            continue
        targets = tuple(
            int(operand.imm)
            for operand in instruction.operands
            if operand.type == capstone.CS_OP_IMM
        )
        if len(targets) == 1 and targets[0] <= int(instruction.address):
            outcomes[int(instruction.address)] = "fallthrough"
    return outcomes

def _build_general_cfg_whole_fragment_unit(
    *,
    cache: MprojCache,
    source_path: Path,
    source_sha256: str,
    runtime_sha256: str,
    graph_record: dict[str, Any],
    decision: dict[str, Any],
    source_instructions: tuple[MprojSourceInstruction, ...],
    source_effects: tuple[dict[str, Any], ...],
    ownership_proof: dict[str, Any] | None,
    all_source_boundaries: frozenset[tuple[int, MprojIsaState]],
    runtime_contract_registry: MprojRuntimeContractRegistry,
    metadata_events: tuple[Any, ...],
    required_exits_override: tuple[dict[str, Any], ...] | None = None,
    cache_start_override: int | None = None,
    cache_end_override: int | None = None,
    cache_semantics_override: dict[str, Any] | None = None,
    entry_key_override: MprojDispatchKey | None = None,
    entry_anchor: MprojBlockAnchor | None = None,
    attribution_method: str | None = None,
    cfg_edge_pairs_override: tuple[tuple[str, str], ...] | None = None,
) -> MprojVerificationUnit | None:
    """Admit an entry-bounded CFG region only when every edge pairs exactly."""

    if (
        ownership_proof is None
        or not source_instructions
        or len(source_instructions) != len(source_effects)
    ):
        return None
    dependencies = decision.get("dependencies") or {}
    cfg = dependencies.get("cfg") or {}
    required_exits = (
        required_exits_override
        if required_exits_override is not None
        else tuple(cfg.get("required_exits") or ())
    )
    if not required_exits:
        return None
    contracts = tuple(
        build_mproj_exit_contract(
            required_exit=item,
            graph_record=graph_record,
            dispatcher_index=cache,
            metadata_index=None,
            runtime_contract_registry=runtime_contract_registry,
        )
        for item in required_exits
    )
    if any(item is None for item in contracts):
        return None
    exit_contracts = tuple(item for item in contracts if item is not None)
    exit_contract_pairs = tuple(zip(required_exits, exit_contracts, strict=True))
    entry_key = entry_key_override or _key_from_record(decision["key"])
    state_bound_return_contract_shape = (
        attribution_method is not None
        and "runtime_return" in attribution_method
        and len(exit_contracts) in {2, 3}
        and {item.cutpoint_kind for item in exit_contracts}
        == (
            {MprojCutpointKind.NATIVE_RETURN, MprojCutpointKind.RUNTIME_PREFIX}
            if len(exit_contracts) == 2
            else {
                MprojCutpointKind.FRAGMENT_EXIT,
                MprojCutpointKind.NATIVE_RETURN,
                MprojCutpointKind.RUNTIME_PREFIX,
            }
        )
        and len({
            item.key
            for item in exit_contracts
            if item.cutpoint_kind
            in {MprojCutpointKind.NATIVE_RETURN, MprojCutpointKind.RUNTIME_PREFIX}
        }) == 1
        and all(
            item.stop_rule
            in {
                "at_state_bound_architectural_ras_return_target",
                "state_bound_return_target_v1",
                "before_exact_dispatch_target",
            }
            for item in exit_contracts
        )
    )
    state_bound_resolver_contract_shape = (
        attribution_method is not None
        and "runtime_resolver" in attribution_method
        and len(exit_contracts) == 2
        and {item.cutpoint_kind for item in exit_contracts}
        == {MprojCutpointKind.INDIRECT_RESOLVER, MprojCutpointKind.RUNTIME_PREFIX}
        and len({item.key for item in exit_contracts}) == 1
        and {
            runtime_contract_registry.resolver_contracts_by_edge[item.edge_id].resolver_path
            for item in exit_contracts
        }
        == {"finite_cached_resolver_hit_v1", "finite_cached_resolver_miss_v1"}
    )
    if any(
        item.cutpoint_kind is not MprojCutpointKind.PRE_HELPER
        and (item.key.guest_pc, item.key.isa_state) not in all_source_boundaries
        for item in exit_contracts
    ):
        return None
    fragment_index = int(graph_record["record_index"])
    runtime_register_contracts = (
        runtime_contract_registry.register_contracts_by_fragment.get(
            fragment_index, ()
        )
    )
    fragment = cache.fragments[fragment_index]
    fragment_start = fragment.code_offset_instructions * 4
    fragment_end = fragment_start + len(fragment.code)
    cache_start = cache_start_override or fragment_start
    cache_end = cache_end_override or fragment_end
    if (
        cache_start < fragment_start
        or cache_start % 4
        or cache_end <= cache_start
        or cache_end > fragment_end
        or cache_end % 4
    ):
        return None
    cache_code = fragment.code[
        cache_start - fragment_start:cache_end - fragment_start
    ]
    runtime_register_contracts = tuple(
        item
        for item in runtime_register_contracts
        if any(cache_start <= offset < cache_end for offset in item.instruction_offsets)
    )
    cache_semantics = (
        cache_semantics_override
        if cache_semantics_override is not None
        else graph_record.get("aarch64_semantics") or {}
    )
    cache_memory = cache_semantics.get("memory") or {}
    raw_cache_has_memory = any(
        int(cache_memory.get(name, 0)) for name in ("read", "write", "unknown")
    )
    source_memory_effects = tuple(
        item for item in source_effects if _is_source_memory_effect(item)
    )
    cache_return_targets: dict[int, tuple[int, ...]] = {}
    cache_indirect_targets: dict[int, tuple[int, ...]] = {}
    for required_exit, contract in exit_contract_pairs:
        instruction_offset = required_exit.get("instruction_offset")
        if not isinstance(instruction_offset, int):
            return None
        origin = fragment_start + instruction_offset
        if contract.cutpoint_kind is MprojCutpointKind.NATIVE_RETURN:
            cache_return_targets.setdefault(origin, ())
            cache_return_targets[origin] = tuple(sorted({
                *cache_return_targets[origin], contract.target_code_offset
            }))
        elif contract.cutpoint_kind in {
            MprojCutpointKind.RUNTIME_PREFIX,
            MprojCutpointKind.INDIRECT_RESOLVER,
        }:
            cache_indirect_targets.setdefault(origin, ())
            cache_indirect_targets[origin] = tuple(sorted({
                *cache_indirect_targets[origin], contract.target_code_offset
            }))
    cache_region = None
    resolver_cache_instruction_offsets = None
    resolver_cache_outcomes = (
        _single_slot_resolver_cache_outcomes(
            cache_code=cache_code,
            cache_start=cache_start,
        )
        if state_bound_resolver_contract_shape
        else {}
    )
    if state_bound_resolver_contract_shape:
        cache_region, _ = build_cache_cfg_region(
            cache_code=cache_code,
            cache_start=cache_start,
            entry_code_offset=cache_start,
            materialized_boundaries=(
                cache_start,
                *(item.target_code_offset for item in exit_contracts),
            ),
            declared_exit_code_offsets=(
                item.target_code_offset for item in exit_contracts
            ),
            finite_indirect_targets=cache_indirect_targets,
            return_targets=cache_return_targets,
            state_bound_outcomes=resolver_cache_outcomes,
            allow_unreachable_padding=True,
        )
        if cache_region is None:
            return None
        resolver_cache_instruction_offsets = frozenset(
            item.origin for item in cache_region.nodes
        )
    memory_contracts, memory_rejection_family = (
        _analyze_ordered_memory_access_contracts(
            cache_code=cache_code,
            cache_start=cache_start,
            source_effects=source_memory_effects,
            metadata_events=metadata_events,
            allow_atomic=_ENABLE_TYPED_ATOMIC_MEMORY,
            private_cache_bases=(
                # Capstone canonicalizes AArch64 x29 to ``fp``.
                frozenset({"sp", "fp"})
                if state_bound_return_contract_shape
                else frozenset({"sp", "x24", "x26"})
                if state_bound_resolver_contract_shape
                else frozenset({"sp"})
            ),
            included_cache_instruction_offsets=(
                resolver_cache_instruction_offsets
                if state_bound_resolver_contract_shape
                else None
            ),
        )
        if raw_cache_has_memory or source_memory_effects
        else ((), None)
    )
    cache_has_architectural_memory = bool(
        raw_cache_has_memory
        and memory_rejection_family != "cache_private_memory_only"
    )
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
        return None
    if cache_has_architectural_memory and not memory_contracts:
        return None
    dynamic_source_memory = tuple(
        item for item in source_memory_effects if item not in literal_effects
    )
    if dynamic_source_memory and not memory_contracts:
        return None
    metadata_owner_index = fragment.metadata_owner_index
    if memory_contracts and metadata_owner_index is None:
        return None
    metadata_sha256 = (
        hashlib.sha256(cache.fragments[metadata_owner_index].metadata).hexdigest()
        if metadata_owner_index is not None
        else hashlib.sha256(b"").hexdigest()
    )
    memory_accesses = _typed_memory_access_descriptors(
        contracts=memory_contracts,
        source_effects=source_effects,
        metadata_events=metadata_events,
        metadata_sha256=metadata_sha256,
        cache_semantics_digest=str(
            cache_semantics.get("instruction_semantics_digest", "")
        ),
    )
    if memory_accesses is None:
        return None
    required_fault_ids = tuple(
        str(item["fault_id"]) for item in memory_accesses
    )
    predicated_memory_outcome_ids = tuple(
        str(outcome["outcome_id"])
        for access in memory_accesses
        for outcome in access.get("predicate_outcomes", ())
    )
    source_return_origins = tuple(
        instruction.guest_pc
        for instruction, effect in zip(source_instructions, source_effects, strict=True)
        if (effect.get("control_flow") or {}).get("kind") == "indirect_return"
    )
    source_indirect_origins = tuple(
        instruction.guest_pc
        for instruction, effect in zip(source_instructions, source_effects, strict=True)
        if (effect.get("control_flow") or {}).get("kind")
        in {"indirect_branch", "indirect_call"}
    )
    return_guest_targets = tuple(
        item.key.guest_pc
        for item in exit_contracts
        if item.cutpoint_kind is MprojCutpointKind.NATIVE_RETURN
    )
    finite_guest_targets = tuple(sorted({
        item.key.guest_pc
        for item in exit_contracts
        if item.cutpoint_kind
        in {MprojCutpointKind.RUNTIME_PREFIX, MprojCutpointKind.INDIRECT_RESOLVER}
    }))
    if (
        (source_return_origins and len(source_return_origins) != 1)
        or (source_indirect_origins and len(source_indirect_origins) != 1)
    ):
        return None
    source_return_target_values = tuple(
        sorted({*return_guest_targets, *finite_guest_targets})
    )
    source_return_targets = (
        {source_return_origins[0]: source_return_target_values}
        if source_return_origins and source_return_target_values
        else {}
    )
    finite_source_targets = (
        {source_indirect_origins[0]: finite_guest_targets}
        if source_indirect_origins and finite_guest_targets
        else {}
    )
    source_region, _ = build_source_cfg_region(
        instructions=source_instructions,
        effects=source_effects,
        entry_guest_pc=entry_key.guest_pc,
        materialized_boundaries=(
            entry_key.guest_pc,
            *(item.key.guest_pc for item in exit_contracts),
        ),
        declared_exit_guest_pcs=(item.key.guest_pc for item in exit_contracts),
        finite_indirect_targets=finite_source_targets,
        return_targets=source_return_targets,
    )
    if source_region is None:
        return None
    if cache_region is None:
        cache_region, _ = build_cache_cfg_region(
            cache_code=cache_code,
            cache_start=cache_start,
            entry_code_offset=cache_start,
            materialized_boundaries=(
                cache_start,
                *(item.target_code_offset for item in exit_contracts),
            ),
            declared_exit_code_offsets=(
                item.target_code_offset for item in exit_contracts
            ),
            finite_indirect_targets=cache_indirect_targets,
            return_targets=cache_return_targets,
            state_bound_outcomes=resolver_cache_outcomes,
            allow_unreachable_padding=(
                attribution_method is not None
                and (
                    "runtime_return" in attribution_method
                    or "runtime_resolver" in attribution_method
                )
            ),
        )
    if cache_region is None:
        return None
    endpoint_pairs = tuple(
        (item.contract_id, item.contract_id) for item in exit_contracts
    )
    source_effects_id = None
    cache_effects_id = None
    if cfg_edge_pairs_override is None:
        if memory_contracts:
            memory_contract_identity = stable_digest(memory_contracts)
            source_effects_id = normalized_cfg_effect_digest(
                source_region, memory_contract=memory_contract_identity
            )
            cache_effects_id = normalized_cfg_effect_digest(
                cache_region, memory_contract=memory_contract_identity
            )
        else:
            # Preserve the identity of the previously admitted memory-free CFG
            # unit.  A stronger builder may add independent units, but must not
            # invalidate already-proved evidence by salting an unchanged proof.
            source_effects_id = normalized_cfg_effect_digest(source_region)
            cache_effects_id = normalized_cfg_effect_digest(cache_region)
        if source_effects_id is None or cache_effects_id is None:
            return None
    state_bound_return = state_bound_return_contract_shape
    state_bound_resolver = state_bound_resolver_contract_shape
    if state_bound_return:
        native_contract = next(
            item
            for item in exit_contracts
            if item.cutpoint_kind is MprojCutpointKind.NATIVE_RETURN
        )
        resolver_contract = next(
            item
            for item in exit_contracts
            if item.cutpoint_kind is MprojCutpointKind.RUNTIME_PREFIX
        )
        normal_contract = next(
            (
                item
                for item in exit_contracts
                if item.cutpoint_kind is MprojCutpointKind.FRAGMENT_EXIT
            ),
            None,
        )
        cfg_proof = pair_state_bound_return_cfg_regions(
            source_region=source_region,
            cache_region=cache_region,
            entry_key=entry_key.as_record(),
            binding_identity=entry_key.bindings_index,
            architectural_guest_pc=native_contract.key.guest_pc,
            native_target_code_offset=native_contract.target_code_offset,
            resolver_target_code_offset=resolver_contract.target_code_offset,
            endpoint_identity_pairs=endpoint_pairs,
            architectural_fallthrough_guest_pc=(
                normal_contract.key.guest_pc
                if normal_contract is not None
                else None
            ),
            normal_target_code_offset=(
                normal_contract.target_code_offset
                if normal_contract is not None
                else None
            ),
        )
    elif state_bound_resolver:
        cached_contract = next(
            item
            for item in exit_contracts
            if item.cutpoint_kind is MprojCutpointKind.INDIRECT_RESOLVER
        )
        miss_contract = next(
            item
            for item in exit_contracts
            if item.cutpoint_kind is MprojCutpointKind.RUNTIME_PREFIX
        )
        cfg_proof = pair_state_bound_resolver_cfg_regions(
            source_region=source_region,
            cache_region=cache_region,
            entry_key=entry_key.as_record(),
            binding_identity=entry_key.bindings_index,
            architectural_guest_pc=cached_contract.key.guest_pc,
            cached_target_code_offset=cached_contract.target_code_offset,
            resolver_target_code_offset=miss_contract.target_code_offset,
            endpoint_identity_pairs=endpoint_pairs,
        )
    elif cfg_edge_pairs_override is not None:
        source_exit_ids = {item.edge_id for item in source_region.exits}
        cache_exit_ids = {item.edge_id for item in cache_region.exits}
        if (
            not cfg_edge_pairs_override
            or len(set(cfg_edge_pairs_override)) != len(cfg_edge_pairs_override)
            or any(
                source_id not in source_exit_ids or cache_id not in cache_exit_ids
                for source_id, cache_id in cfg_edge_pairs_override
            )
        ):
            return None
        cfg_proof = MprojPairedCfgProof.create(
            source_region=source_region,
            cache_region=cache_region,
            entry_key=entry_key.as_record(),
            binding_identity=entry_key.bindings_index,
            edge_pairs=cfg_edge_pairs_override,
            endpoint_identity_ids=(
                stable_digest({"source": left, "cache": right})
                for left, right in endpoint_pairs
            ),
        )
    else:
        cfg_proof = pair_cfg_regions(
            source_region=source_region,
            cache_region=cache_region,
            entry_key=entry_key.as_record(),
            binding_identity=entry_key.bindings_index,
            source_effects_digest=source_effects_id,
            cache_effects_digest=cache_effects_id,
            endpoint_identity_pairs=endpoint_pairs,
        )
    if cfg_proof is None:
        return None
    cache_edges = {item.edge_id: item for item in cache_region.exits}
    source_edges = {item.edge_id: item for item in source_region.exits}
    paired_exits: list[MprojPairedExit] = []
    source_path_by_edge = {
        item.edge_id: str(
            mproj_source_path_outcome(
                instruction_guest_pc=item.origin,
                outcome=str(item.outcome),
                target_guest_pc=int(item.destination),
                target_scope=item.target_scope,
            )["outcome_id"]
        )
        for item in source_region.edges
        if item.outcome is not None and item.destination is not None
    }
    cache_path_by_edge = {
        item.edge_id: str(
            mproj_cache_path_outcome(
                instruction_offset=item.origin - cache_start,
                outcome=str(item.outcome),
                target_code_offset=int(item.destination),
                target_scope=item.target_scope,
            )["outcome_id"]
        )
        for item in cache_region.edges
        if item.outcome is not None and item.destination is not None
    }
    source_infeasible_certificates = (
        source_path_infeasibility_certificates(
            instructions=source_instructions,
            effects=source_effects,
        )
    )
    source_infeasible_ids = {
        str(item["outcome_id"])
        for item in source_infeasible_certificates
    }
    cache_infeasible_ids: set[str] = set()
    paired_infeasible_certificates: list[dict[str, Any]] = []
    if source_infeasible_ids:
        for source_edge_id, cache_edge_id in cfg_proof.edge_pairs:
            source_outcome_id = source_path_by_edge.get(source_edge_id)
            cache_outcome_id = cache_path_by_edge.get(cache_edge_id)
            if source_outcome_id not in source_infeasible_ids:
                continue
            if cache_outcome_id is None:
                return None
            cache_infeasible_ids.add(cache_outcome_id)
            certificate = next(
                item
                for item in source_infeasible_certificates
                if str(item["outcome_id"]) == source_outcome_id
            )
            paired_infeasible_certificates.append(
                {
                    **copy.deepcopy(certificate),
                    "cache_outcome_id": cache_outcome_id,
                }
            )
        if len(paired_infeasible_certificates) != len(
            source_infeasible_certificates
        ):
            return None
    infeasible_paired_exit_count = 0
    for source_edge_id, cache_edge_id in cfg_proof.edge_pairs:
        source_edge = source_edges.get(source_edge_id)
        cache_edge = cache_edges.get(cache_edge_id)
        if source_edge is None or cache_edge is None:
            continue
        contract = next(
            (
                item
                for required_exit, item in exit_contract_pairs
                if item.key.guest_pc == source_edge.destination
                and item.target_code_offset == cache_edge.destination
                and cache_edge.origin
                == fragment_start + int(required_exit["instruction_offset"])
            ),
            None,
        )
        if contract is None:
            return None
        source_edge_identity = contract.edge_id
        cache_edge_identity = contract.edge_id
        if source_edge.edge_id in source_path_by_edge:
            source_edge_identity = source_path_by_edge[source_edge.edge_id]
        if cache_edge.edge_id in cache_path_by_edge:
            cache_edge_identity = cache_path_by_edge[cache_edge.edge_id]
        if source_edge_identity in source_infeasible_ids:
            if cache_edge_identity not in cache_infeasible_ids:
                return None
            infeasible_paired_exit_count += 1
            continue
        cache_cutpoint = MprojCutpoint.create(
            side=MprojCutpointSide.CACHE,
            kind=contract.cutpoint_kind,
            key=contract.key,
            live_state=_LIVE_BOUNDARY_STATE,
            edge_id=cache_edge_identity,
            boundary_contract_id=contract.contract_id,
            cache_code_offset=contract.target_code_offset,
        )
        source_contract_id = contract.contract_id
        source_cutpoint_kind = contract.cutpoint_kind
        if state_bound_return or state_bound_resolver:
            source_edge_identity = stable_digest(
                {
                    "state_bound_private_source_edge": source_edge.edge_id,
                    "paired_cfg_proof_id": cfg_proof.proof_id,
                }
            )
            source_contract_id = stable_digest(
                {
                    "state_bound_private_contract_ids": sorted(
                        item.contract_id for item in exit_contracts
                    ),
                    "architectural_key": contract.key.as_record(),
                }
            )
            source_cutpoint_kind = (
                MprojCutpointKind.FRAGMENT_EXIT
                if state_bound_return
                else MprojCutpointKind.INDIRECT_RESOLVER
            )
        source_cutpoint = MprojCutpoint.create(
            side=MprojCutpointSide.SOURCE,
            kind=source_cutpoint_kind,
            key=contract.key,
            live_state=_LIVE_BOUNDARY_STATE,
            edge_id=source_edge_identity,
            boundary_contract_id=source_contract_id,
        )
        paired_exits.append(
            MprojPairedExit.create(
                exit_kind=contract.cutpoint_kind,
                cache_cutpoint=cache_cutpoint,
                source_cutpoints=(source_cutpoint,),
            )
        )
    expected_paired_exit_count = (
        len(cfg_edge_pairs_override)
        if cfg_edge_pairs_override is not None
        else
        len(cache_region.exits)
        if state_bound_return or state_bound_resolver
        else len(source_region.exits)
    ) - infeasible_paired_exit_count
    if len(paired_exits) != expected_paired_exit_count:
        return None
    for access in memory_accesses:
        fault_id = str(access["fault_id"])
        fault_key = MprojDispatchKey(
            guest_pc=int(str(access["source_guest_pc"]), 0),
            isa_state=entry_key.isa_state,
            bindings_index=entry_key.bindings_index,
        )
        boundary_contract_id = str(access["fault_boundary_contract_id"])
        paired_exits.append(
            MprojPairedExit.create(
                exit_kind=MprojCutpointKind.FAULT_RESTART,
                cache_cutpoint=MprojCutpoint.create(
                    side=MprojCutpointSide.CACHE,
                    kind=MprojCutpointKind.FAULT_RESTART,
                    key=fault_key,
                    live_state=_LIVE_BOUNDARY_STATE,
                    edge_id=fault_id,
                    boundary_contract_id=boundary_contract_id,
                    cache_code_offset=int(access["cache_instruction_offset"]),
                ),
                source_cutpoints=(
                    MprojCutpoint.create(
                        side=MprojCutpointSide.SOURCE,
                        kind=MprojCutpointKind.FAULT_RESTART,
                        key=fault_key,
                        live_state=_LIVE_BOUNDARY_STATE,
                        edge_id=fault_id,
                        boundary_contract_id=boundary_contract_id,
                    ),
                ),
            )
        )
    entry_kind = (
        MprojCutpointKind.UNIT_ENTRY
        if entry_anchor is not None
        else MprojCutpointKind.FRAGMENT_ENTRY
    )
    entry_live_state = (
        MPROJ_BLOCK_ANCHOR_LIVE_STATE
        if entry_anchor is not None
        else _LIVE_BOUNDARY_STATE
    )
    entry_cutpoints = tuple(
        MprojCutpoint.create(
            side=side,
            kind=entry_kind,
            key=entry_key,
            live_state=entry_live_state,
            entry_anchor_id=(
                entry_anchor.anchor_id if entry_anchor is not None else None
            ),
            cache_code_offset=cache_start if side is MprojCutpointSide.CACHE else None,
        )
        for side in (MprojCutpointSide.CACHE, MprojCutpointSide.SOURCE)
    )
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
    dominance = {
        "entry_dominates_all_source_pcs": True,
        "exits_postdominate_credited_paths": True,
        "sibling_units_disjoint_by_predicate": True,
        "method": "paired_cfg_reachability_and_declared_exits_v2",
        "source_region_id": source_region.region_id,
        "cache_region_id": cache_region.region_id,
    }
    if attribution_method is not None:
        dominance["subfragment_attribution"] = attribution_method
    pairing = {
        "method": "paired_cfg_identity_effect_and_endpoint_contracts_v2",
        "candidate_pairs": 1,
        "address_proximity_only": False,
        "paired_cfg_proof_id": cfg_proof.proof_id,
        "endpoint_contract_ids": sorted(item.contract_id for item in exit_contracts),
        "source_ownership_proof_id": ownership_proof["proof_id"],
        "loop_backedge": any(
            item.kind == "backedge" for item in source_region.exits
        ),
    }
    if paired_infeasible_certificates:
        pairing["infeasible_path_certificates"] = sorted(
            paired_infeasible_certificates,
            key=lambda item: (
                str(item.get("branch_guest_pc", "")),
                str(item.get("outcome", "")),
            ),
        )
    if attribution_method is not None:
        pairing["subfragment_attribution"] = attribution_method
    if cfg_edge_pairs_override is not None:
        pairing["metadata_cfg_exit_projection"] = {
            "method": "unique_decoded_boundary_projection_v1",
            "boundary_contract_ids": sorted(
                item.contract_id for item in exit_contracts
            ),
            "source_exit_edge_count": len(source_region.exits),
            "cache_exit_edge_count": len(cache_region.exits),
            "paired_boundary_count": len(cfg_edge_pairs_override),
        }
    if state_bound_resolver:
        selected = exit_contracts[0].key
        pairing["state_bound_resolver"] = {
            "selected_key": selected.as_record(),
            "cached_target_code_offset": next(
                item.target_code_offset
                for item in exit_contracts
                if item.cutpoint_kind is MprojCutpointKind.INDIRECT_RESOLVER
            ),
            "paths": ["cached", "uncached"],
            "collision_policy": "single_slot_zero_or_exact_key_v1",
            "forced_cache_path_outcomes": [
                {
                    "cache_instruction_offset": origin,
                    "outcome": outcome,
                }
                for origin, outcome in sorted(resolver_cache_outcomes.items())
            ],
        }
    if memory_accesses:
        pairing["ordered_memory_access_ids"] = sorted(
            str(item["access_id"]) for item in memory_accesses
        )
    if literal_contracts:
        pairing["immutable_literal_contract_ids"] = sorted(
            item.contract_id for item in literal_contracts
        )
    return MprojVerificationUnit.create(
        cache_sha256=cache.sha256,
        source_sha256=source_sha256,
        runtime_sha256=runtime_sha256,
        binding_profile_id=str(
            entry_anchor.binding_profile_id
            if entry_anchor is not None
            else dependencies["binding_profile"]["profile_id"]
        ),
        owner_record_id=str(graph_record["record_id"]),
        owner_fragment_index=fragment_index,
        cache_start=cache_start,
        cache_end=cache_end,
        source_instructions=source_instructions,
        entry_cutpoints=entry_cutpoints,
        paired_exits=paired_exits,
        live_in=entry_live_state,
        normalized_effects=(
            *source_effects,
            *(item.as_record() for item in literal_contracts),
            *(item.as_record() for item in runtime_register_contracts),
            *runtime_slot_records,
            cache_effect,
        ),
        memory_accesses=memory_accesses,
        required_path_outcome_ids=(
            *(
                outcome_id
                for outcome_id in source_path_by_edge.values()
                if outcome_id not in source_infeasible_ids
            ),
            *(
                outcome_id
                for outcome_id in cache_path_by_edge.values()
                if outcome_id not in cache_infeasible_ids
            ),
            *predicated_memory_outcome_ids,
        ),
        required_fault_ids=required_fault_ids,
        required_state_obligations=_relevant_state_obligations(
            (
                *source_effects,
                *(item.as_record() for item in runtime_register_contracts),
                cache_effect,
            ),
            has_memory=bool(memory_accesses),
            memory_accesses=memory_accesses,
            state_bound_return=state_bound_return,
            state_bound_resolver=state_bound_resolver,
        ),
        dominance_proof={**dominance, "proof_digest": stable_digest(dominance)},
        pairing_proof={**pairing, "proof_digest": stable_digest(pairing)},
    )

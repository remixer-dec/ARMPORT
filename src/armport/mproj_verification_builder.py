"""Deterministic, fail-closed construction of Mproj verification units.

The first builder version deliberately emits only the degenerate whole-fragment
unit when both sides describe one linear, ordinary boundary-to-boundary region.
The source/cache CFGs still drive the decision: conditional paths, faultable
memory, helper/runtime exits, ambiguous targets, and missing source ownership
are recorded as stable rejections instead of being guessed from addresses.

This gives E3 a reproducible unit producer while the metadata decoder grows the
per-block guest-PC/effect anchors required for sound subfragment splitting.
"""

from __future__ import annotations

import copy
import hashlib
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from .mproj_address_equations import source_entry_address_equation
from .io import sha256_file, stable_digest
from .mproj_block_anchors import (
    MPROJ_BLOCK_ANCHOR_LIVE_STATE,
    MprojBlockAnchor,
    metadata_event_identity,
)
from .mproj_bridge import (
    MprojCache,
    MprojCacheError,
    _packet_ranges,
    _source_instruction_mappings,
    _validate_cache_source_identity,
)
from .mproj_dispatcher import MprojDispatchKey, MprojIsaState
from .mproj_emulator import MprojUnicornBoundaryRunner
from .mproj_cfg import (
    MprojPairedCfgProof,
    _arm_branch_condition,
    _acyclic_region_is_complete,
    _cache_control_flow_region,
    _is_conditional_direct_instruction,
    _predicated_effect_condition,
    _source_control_descriptor,
    _source_control_flow_region,
    build_cache_cfg_region,
    build_source_cfg_region,
    normalized_cfg_effect_digest,
    pair_cfg_edge_identities,
    pair_cfg_regions,
    pair_state_bound_resolver_cfg_regions,
    pair_state_bound_return_cfg_regions,
    source_path_infeasibility_certificates,
)
from .mproj_fragment_ir import (
    MPROJ_A64_SEMANTICS_BACKEND_VERSION,
    _decode_a64_semantics,
)
from .mproj_static_closure import (
    MPROJ_STATIC_CLOSURE_BACKEND_VERSION,
    _validate_graph,
)
from .mproj_source_ownership import (
    MprojOwnershipRejection,
    MprojSourceOwnershipIndex,
    MprojSourceOwnershipProof,
    _contextual_source_owner_proof,
)
from .mproj_runtime_contracts import (
    MprojExitContract,
    MprojRuntimeContractRegistry,
    _canonical_state_bound_return_key,
    build_immutable_literal_contracts,
    build_mproj_exit_contract,
    build_mproj_readonly_runtime_slot_records,
)
from .mproj_memory_events import (
    _analyze_ordered_memory_access_contracts,
    _cache_memory_events,
    _pair_memory_events_by_fault_metadata,
    _source_memory_events,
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
    mproj_verification_unit_manifest,
)
from .mproj_builder_models import (
    MPROJ_VERIFICATION_BUILDER_SCHEMA_VERSION,
    MPROJ_VERIFICATION_BUILDER_VERSION,
    MprojVerificationUnitConstruction,
    MprojVerificationUnitRejection,
    _MprojPreHelperSubfragment,
    _rejection_body,
)
from .mproj_builder_delimiters import (
    _MprojInternalPredicateJoin,
    _coalesce_exclusive_monitor_delimiters,
    _coalesce_native_predicate_guard_delimiters,
    _complete_exclusive_monitor_sequence,
    _metadata_unit_delimiters,
)
from .mproj_builder_linear import (
    _LIVE_BOUNDARY_STATE,
    _RELEVANCE_BASIS_VERSION,
    _build_linear_whole_fragment_unit,
    _build_metadata_linear_units,
    _build_metadata_linear_units_variant,
    _coalesce_owned_predicate_guard_regions,
    _is_source_memory_effect,
    _key_from_record,
    _linear_source_region,
    _memory_contract_rejection_profile,
    _metadata_native_inverse_guard_index,
    _normalized_arm_memory_mnemonic,
    _owned_metadata_predicate_guards,
    _paired_fault_metadata,
    _relevant_state_obligations,
    _source_entry_address_equation,
    _source_event_is_immutable_literal,
    _source_memory_is_immutable_literal_only,
    _typed_memory_access_descriptors,
)
from .mproj_builder_cfg import (
    _ENABLE_TYPED_ATOMIC_MEMORY,
    _build_general_cfg_whole_fragment_unit,
    _single_slot_resolver_cache_outcomes,
)
from .mproj_builder_runtime import (
    _recover_entry_to_first_direct_call,
    _entry_to_helper_subfragments,
    _entry_to_runtime_return_subfragments,
    _entry_to_runtime_resolver_subfragments,
)
from .mproj_verification_adapter import MprojVerificationBoundaryAdapter

_EMPTY_SLOT = 0xFFFF_FFFF


def _unit_anchor_ids(
    units: Iterable[MprojVerificationUnit],
) -> frozenset[str]:
    """Return the complete anchor dependency set for retained units."""

    values = tuple(units)
    result = {
        entry.entry_anchor_id
        for unit in values
        for entry in unit.entry_cutpoints
        if entry.entry_anchor_id is not None
    }
    for unit in values:
        non_anchor_contract_ids = {
            str(value)
            for value in (
                *((unit.pairing_proof.get(
                    "metadata_cfg_exit_projection"
                ) or {}).get("boundary_contract_ids") or ()),
                (unit.pairing_proof.get(
                    "internal_predicate_join_boundary"
                ) or {}).get("contract_id"),
            )
            if value is not None
        }
        result.update(
            paired.cache_cutpoint.boundary_contract_id
            for paired in unit.paired_exits
            if paired.exit_kind is MprojCutpointKind.UNIT_SUCCESSOR
            and paired.cache_cutpoint.boundary_contract_id is not None
            and paired.cache_cutpoint.boundary_contract_id
            not in non_anchor_contract_ids
        )
    return frozenset(result)


def build_mproj_verification_units(
    *,
    cache: MprojCache,
    source_path: Path,
    runtime_sha256: str,
    graph_report: dict[str, Any],
    graph_records: Iterable[dict[str, Any]],
    static_closure_report: dict[str, Any],
    static_closure_records: Iterable[dict[str, Any]],
    packets: Iterable[dict[str, Any]],
    packet_corpus_sha256: str | None = None,
    ownership_cache_path: Path | None = None,
    include_raw_elf_ownership_fallback: bool = True,
    owner_fragment_indices: frozenset[int] | None = None,
    progress_callback: Callable[[str, int, int], None] | None = None,
) -> MprojVerificationUnitConstruction:
    """Build every currently provable linear whole-fragment verification unit.

    Every active fragment receives exactly one unit or one stable rejection.
    Futures are boundary targets, not unit owners in this builder version.
    Construction never promotes a unit; dynamic evidence remains mandatory.
    """

    def progress(stage: str, completed: int, total: int) -> None:
        if progress_callback is not None:
            progress_callback(stage, completed, total)

    source = source_path.resolve()
    _validate_cache_source_identity(cache, source)
    source_sha256 = sha256_file(source)
    _sha256("runtime", runtime_sha256)
    if packet_corpus_sha256 is not None:
        _sha256("packet corpus", packet_corpus_sha256)
    graph_record_ids: list[str] = []
    progress("validate_graph", 0, 1)
    if owner_fragment_indices is None:
        graph_values = tuple(graph_records)
        graph_record_ids.extend(
            str(item.get("record_id", "")) for item in graph_values
        )
        _validate_graph(
            cache=cache,
            source_sha256=source_sha256,
            runtime_sha256=runtime_sha256,
            graph_report=graph_report,
            graph_records=graph_values,
        )
    else:
        retained_graph_values: list[dict[str, Any]] = []

        def validated_graph_stream():
            for record in graph_records:
                graph_record_ids.append(str(record.get("record_id", "")))
                if record.get("record_kind") == "fragment":
                    retained_graph_values.append(record)
                yield record

        _validate_graph(
            cache=cache,
            source_sha256=source_sha256,
            runtime_sha256=runtime_sha256,
            graph_report=graph_report,
            graph_records=validated_graph_stream(),
        )
        graph_values = tuple(retained_graph_values)
    progress("validate_graph", 1, 1)
    progress("validate_closure", 0, 1)
    decisions = _validated_closure_decisions(
        cache=cache,
        source_sha256=source_sha256,
        runtime_sha256=runtime_sha256,
        graph_id=str(graph_report["graph_id"]),
        report=static_closure_report,
        records=static_closure_records,
        owner_fragment_indices=owner_fragment_indices,
    )
    progress("validate_closure", 1, 1)
    fragment_decisions = {
        int(index): value
        for (kind, index), value in decisions.items()
        if kind == "fragment"
        and (
            owner_fragment_indices is None
            or int(index) in owner_fragment_indices
        )
    }
    graph_by_fragment = {
        int(record["record_index"]): record
        for record in graph_values
        if record["record_kind"] == "fragment"
    }
    if any(
        (record.get("aarch64_semantics") or {}).get("backend_version")
        != MPROJ_A64_SEMANTICS_BACKEND_VERSION
        for record in graph_by_fragment.values()
    ):
        raise MprojCacheError("MPROJ_UNIT_BUILD_GRAPH: semantics backend differs")
    runner = MprojUnicornBoundaryRunner(
        cache=cache,
        source_path=source,
        runtime_sha256=runtime_sha256,
    )
    boundary_adapter = MprojVerificationBoundaryAdapter(runner)
    ownership_identity = {
        "cache_sha256": cache.sha256,
        "source_sha256": source_sha256,
        "graph_id": graph_report["graph_id"],
        "packet_corpus_sha256": packet_corpus_sha256,
        "closure_id": static_closure_report["closure_id"],
        "include_raw_elf_fallback": include_raw_elf_ownership_fallback,
    }
    progress("load_ownership", 0, 1)
    if ownership_cache_path is not None and ownership_cache_path.is_file() and Path(
        str(ownership_cache_path) + ".manifest.json"
    ).is_file():
        ownership_index = (
            MprojSourceOwnershipIndex.load_cache(
                ownership_cache_path,
                cache=cache,
                graph_records=graph_values,
                input_identity=ownership_identity,
            )
            if owner_fragment_indices is None
            else MprojSourceOwnershipIndex.load_filtered_cache(
                ownership_cache_path,
                cache=cache,
                graph_records=graph_values,
                graph_record_ids_digest=stable_digest(sorted(graph_record_ids)),
                input_identity=ownership_identity,
                owner_fragment_indices=owner_fragment_indices,
            )
        )
    else:
        packet_values = tuple(packets)
        ownership_index = MprojSourceOwnershipIndex.build(
            cache=cache,
            source_path=source,
            source_regions=runner.elf_regions,
            packets=packet_values,
            graph_records=graph_values,
            identity=ownership_identity,
            include_raw_elf_fallback=include_raw_elf_ownership_fallback,
        )
        if ownership_cache_path is not None:
            ownership_index.write_cache(
                ownership_cache_path,
                input_identity=ownership_identity,
            )
        del packet_values
    progress("load_ownership", 1, 1)
    # Ownership retains the fragment graph records used by construction.  Do
    # not also retain the complete graph tuple (notably all future records) or
    # a second fragment dictionary throughout the 521k-PC build.
    graph_by_fragment = ownership_index.graph_by_fragment
    del graph_values
    source_by_fragment = ownership_index.instructions_by_owner
    source_effects = ownership_index.effects_by_owner
    all_source_boundaries = ownership_index.all_boundaries
    recovered_helper_prefixes: dict[
        int,
        tuple[
            tuple[MprojSourceInstruction, ...],
            tuple[dict[str, Any], ...],
        ],
    ] = {}
    progress("recover_helper_prefixes", 0, len(fragment_decisions))
    for prefix_ordinal, (fragment_index, decision) in enumerate(
        sorted(fragment_decisions.items()), 1
    ):
        progress(
            "recover_helper_prefixes",
            prefix_ordinal - 1,
            len(fragment_decisions),
        )
        helper_exits = tuple(
            item
            for item in (
                ((decision.get("dependencies") or {}).get("cfg") or {}).get(
                    "required_exits", ()
                )
            )
            if item.get("target_kind") == "declared_cache_runtime_helper"
        )
        if len(helper_exits) != 1:
            continue
        instructions = source_by_fragment.get(fragment_index, ())
        effects = source_effects.get(fragment_index, ())
        entry_key = _key_from_record(decision["key"])
        direct_calls = tuple(
            item
            for item in effects
            if (item.get("control_flow") or {}).get("kind") == "direct_call"
        )
        if (
            instructions
            and instructions[0].guest_pc == entry_key.guest_pc
            and len(direct_calls) == 1
        ):
            continue
        recovered = _recover_entry_to_first_direct_call(
            source_regions=runner.elf_regions,
            fragment_index=fragment_index,
            graph_record=graph_by_fragment[fragment_index],
            decision=decision,
            ownership_index=ownership_index,
        )
        if recovered is not None:
            recovered_helper_prefixes[fragment_index] = recovered
    progress(
        "recover_helper_prefixes", len(fragment_decisions), len(fragment_decisions)
    )
    if recovered_helper_prefixes:
        all_source_boundaries = frozenset(
            {
                *all_source_boundaries,
                *(
                    (boundary, instruction.isa_state)
                    for instructions, _ in recovered_helper_prefixes.values()
                    for instruction in instructions
                    for boundary in (
                        instruction.guest_pc,
                        instruction.guest_pc + instruction.size,
                    )
                ),
            }
        )
    runtime_source_effects = {
        **source_effects,
        **{
            fragment_index: effects
            for fragment_index, (_, effects) in recovered_helper_prefixes.items()
        },
    }
    progress("build_runtime_contracts", 0, 1)
    runtime_contract_registry = MprojRuntimeContractRegistry.build_for_units(
        cache=cache,
        source_sha256=source_sha256,
        runtime_sha256=runtime_sha256,
        decisions_by_fragment=fragment_decisions,
        source_effects_by_fragment=runtime_source_effects,
        source_boundaries=all_source_boundaries,
    )
    progress("build_runtime_contracts", 1, 1)
    units: list[MprojVerificationUnit] = []
    used_anchors: dict[str, MprojBlockAnchor] = {}
    rejections: list[MprojVerificationUnitRejection] = []
    metadata_interval_rejections: Counter[str] = Counter()
    metadata_memory_rejection_intervals: Counter[str] = Counter()
    metadata_memory_rejection_pcs: defaultdict[str, set[int]] = defaultdict(set)
    metadata_memory_source_mnemonics: defaultdict[str, Counter[str]] = defaultdict(Counter)
    metadata_memory_cache_mnemonics: defaultdict[str, Counter[str]] = defaultdict(Counter)
    metadata_memory_source_bases: defaultdict[str, Counter[str]] = defaultdict(Counter)
    metadata_memory_cache_bases: defaultdict[str, Counter[str]] = defaultdict(Counter)
    metadata_memory_event_count_shapes: defaultdict[str, Counter[str]] = defaultdict(
        Counter
    )
    metadata_memory_event_size_shapes: defaultdict[str, Counter[str]] = defaultdict(
        Counter
    )
    metadata_anchor_count = 0
    fragments_with_metadata_anchors = 0
    all_active = sorted(
        value for value in set(cache.fragment_hash_slots) if value != _EMPTY_SLOT
    )
    active = (
        all_active
        if owner_fragment_indices is None
        else sorted(set(all_active) & set(owner_fragment_indices))
    )
    progress("construct_owners", 0, len(active))
    for owner_ordinal, fragment_index in enumerate(active, 1):
        progress("construct_owners", owner_ordinal - 1, len(active))
        graph_record = graph_by_fragment[fragment_index]
        decision = decisions[("fragment", fragment_index)]
        if decision.get("record_id") != graph_record.get("record_id"):
            raise MprojCacheError(
                "MPROJ_UNIT_BUILD_CLOSURE: decision owner record differs"
            )
        owner_instructions = source_by_fragment.get(fragment_index, ())
        owner_effects = source_effects.get(fragment_index, ())
        anchors = runner.metadata_block_anchors(
            owner_record_id=str(graph_record["record_id"]),
            fragment_index=fragment_index,
        )
        fragment_metadata_events = runner._fragment_metadata_events(
            fragment_index
        )
        metadata_anchor_count += len(anchors)
        fragments_with_metadata_anchors += bool(anchors)
        (
            metadata_units,
            metadata_reasons,
            metadata_used_anchors,
            metadata_memory_rejections,
        ) = (
            _build_metadata_linear_units(
                cache=cache,
                source_path=source,
                source_sha256=source_sha256,
                runtime_sha256=runtime_sha256,
                graph_record=graph_record,
                graph_by_fragment=graph_by_fragment,
                ownership_index=ownership_index,
                decision=decision,
                source_instructions=owner_instructions,
                source_effects=owner_effects,
                all_source_boundaries=all_source_boundaries,
                anchors=anchors,
                metadata_events=fragment_metadata_events,
                runtime_contract_registry=runtime_contract_registry,
            )
        )
        metadata_interval_rejections.update(metadata_reasons)
        for profile in metadata_memory_rejections:
            family = str(profile["family"])
            metadata_memory_rejection_intervals[family] += 1
            metadata_memory_rejection_pcs[family].update(profile["source_pcs"])
            metadata_memory_source_mnemonics[family].update(
                profile["source_mnemonics"]
            )
            metadata_memory_cache_mnemonics[family].update(
                profile["cache_mnemonics"]
            )
            metadata_memory_source_bases[family].update(profile["source_bases"])
            metadata_memory_cache_bases[family].update(profile["cache_bases"])
            metadata_memory_event_count_shapes[family].update(
                profile["event_count_shapes"]
            )
            metadata_memory_event_size_shapes[family].update(
                profile["event_size_shapes"]
            )
        retained_metadata_units = bool(metadata_units)
        metadata_source_keys = {
            instruction.identity
            for unit in metadata_units
            for instruction in unit.source_instructions
        }
        metadata_needs_cfg_fallback = bool(
            metadata_reasons[
                "MPROJ_UNIT_BUILD_METADATA_PREDICATE_GUARD_REQUIRED"
            ]
            or metadata_reasons[
                "MPROJ_UNIT_BUILD_METADATA_PREDICATE_CFG_REQUIRED"
            ]
            or any(
                instruction.identity not in metadata_source_keys
                and any(
                    event.get("source_condition", "al") != "al"
                    for event in _source_memory_events(effect)
                )
                for instruction, effect in zip(
                    owner_instructions, owner_effects, strict=True
                )
            )
        )
        if retained_metadata_units:
            helper_edge_ids = {
                str(item.get("edge_id", ""))
                for item in (
                    ((decision.get("dependencies") or {}).get("cfg") or {}).get(
                        "required_exits", ()
                    )
                )
                if item.get("target_kind") == "declared_cache_runtime_helper"
            }
            native_return_edge_ids = {
                str(item.get("edge_id", ""))
                for item in (
                    ((decision.get("dependencies") or {}).get("cfg") or {}).get(
                        "required_exits", ()
                    )
                )
                if item.get("target_kind") == "runtime_native_return_boundary"
            }
            resolver_edge_ids = {
                str(item.get("edge_id", ""))
                for item in (
                    ((decision.get("dependencies") or {}).get("cfg") or {}).get(
                        "required_exits", ()
                    )
                )
                if item.get("target_kind") == "validated_runtime_prefix_boundary"
            }
            indirect_resolver_edge_ids = {
                str(item.get("edge_id", ""))
                for item in (
                    ((decision.get("dependencies") or {}).get("cfg") or {}).get(
                        "required_exits", ()
                    )
                )
                if item.get("target_kind") == "declared_indirect_resolver"
            }
            if not metadata_needs_cfg_fallback and not (
                helper_edge_ids
                & runtime_contract_registry.helper_entries_by_edge.keys()
                or native_return_edge_ids
                & runtime_contract_registry.native_returns_by_edge.keys()
                and resolver_edge_ids
                & runtime_contract_registry.resolver_contracts_by_edge.keys()
                or indirect_resolver_edge_ids
                & runtime_contract_registry.resolver_contracts_by_edge.keys()
                and resolver_edge_ids
                & runtime_contract_registry.resolver_contracts_by_edge.keys()
            ):
                units.extend(metadata_units)
                used_anchors.update(
                    (item.anchor_id, item) for item in metadata_used_anchors
                )
                continue
        helper_instructions, helper_effects = recovered_helper_prefixes.get(
            fragment_index,
            (owner_instructions, owner_effects),
        )
        pre_helper_candidates = (
            *_entry_to_metadata_cfg_subfragments(
                cache=cache,
                fragment_index=fragment_index,
                source_instructions=owner_instructions,
                source_effects=owner_effects,
                all_source_boundaries=all_source_boundaries,
                anchors=anchors,
            ),
            *_entry_to_helper_subfragments(
                cache=cache,
                fragment_index=fragment_index,
                decision=decision,
                source_instructions=helper_instructions,
                source_effects=helper_effects,
                runtime_contract_registry=runtime_contract_registry,
                anchors=anchors,
            ),
            *_entry_to_runtime_return_subfragments(
                cache=cache,
                fragment_index=fragment_index,
                decision=decision,
                source_instructions=owner_instructions,
                source_effects=owner_effects,
                runtime_contract_registry=runtime_contract_registry,
                anchors=anchors,
            ),
            *_entry_to_conditional_runtime_return_subfragments(
                cache=cache,
                fragment_index=fragment_index,
                decision=decision,
                source_instructions=owner_instructions,
                source_effects=owner_effects,
                all_source_boundaries=all_source_boundaries,
                anchors=anchors,
            ),
            *_entry_to_runtime_resolver_subfragments(
                cache=cache,
                fragment_index=fragment_index,
                decision=decision,
                source_instructions=owner_instructions,
                source_effects=owner_effects,
                runtime_contract_registry=runtime_contract_registry,
                anchors=anchors,
            ),
        )
        pre_helper_unit = None
        selected_pre_helper = None
        for pre_helper in pre_helper_candidates:
            pre_helper_owner = _whole_fragment_source_owner_proof(
                ownership_index=ownership_index,
                fragment_index=fragment_index,
                decision=decision,
                source_instructions=pre_helper.source_instructions,
                source_effects=pre_helper.source_effects,
                start_key_override=pre_helper.entry_key,
            )
            pre_helper_owner_proof = (
                pre_helper_owner
                if isinstance(pre_helper_owner, dict)
                else pre_helper_owner.as_record()
                if isinstance(pre_helper_owner, MprojSourceOwnershipProof)
                else None
            )
            candidate_unit = _build_general_cfg_whole_fragment_unit(
                cache=cache,
                source_path=source,
                source_sha256=source_sha256,
                runtime_sha256=runtime_sha256,
                graph_record=graph_record,
                decision=decision,
                source_instructions=pre_helper.source_instructions,
                source_effects=pre_helper.source_effects,
                ownership_proof=pre_helper_owner_proof,
                all_source_boundaries=all_source_boundaries,
                runtime_contract_registry=runtime_contract_registry,
                metadata_events=fragment_metadata_events,
                required_exits_override=pre_helper.required_exits,
                cache_start_override=pre_helper.cache_start,
                cache_end_override=pre_helper.cache_end,
                cache_semantics_override=pre_helper.cache_semantics,
                entry_key_override=pre_helper.entry_key,
                entry_anchor=pre_helper.entry_anchor,
                attribution_method=pre_helper.attribution_method,
                cfg_edge_pairs_override=(
                    pre_helper.cfg_edge_pairs or None
                ),
            )
            if candidate_unit is not None:
                pre_helper_unit = candidate_unit
                selected_pre_helper = pre_helper
                break
        if pre_helper_unit is not None:
            nonoverlapping_metadata_units = tuple(
                item
                for item in metadata_units
                if item.cache_end <= pre_helper_unit.cache_start
                or pre_helper_unit.cache_end <= item.cache_start
            )
            units.extend(nonoverlapping_metadata_units)
            units.append(pre_helper_unit)
            retained_anchor_ids = _unit_anchor_ids(
                (*nonoverlapping_metadata_units, pre_helper_unit)
            )
            used_anchors.update(
                (item.anchor_id, item)
                for item in (
                    *metadata_used_anchors,
                    *((selected_pre_helper.entry_anchor,)
                      if selected_pre_helper is not None
                      and selected_pre_helper.entry_anchor is not None
                      else ()),
                )
                if item.anchor_id in retained_anchor_ids
            )
            continue
        bounded_instructions, bounded_effects = _bounded_source_region(
            cache=cache,
            decision=decision,
            source_instructions=owner_instructions,
            source_effects=owner_effects,
            graph_record=graph_record,
            runtime_contract_registry=runtime_contract_registry,
        )
        whole_owner = _whole_fragment_source_owner_proof(
            ownership_index=ownership_index,
            fragment_index=fragment_index,
            decision=decision,
            source_instructions=bounded_instructions,
            source_effects=bounded_effects,
        )
        whole_owner_proof = (
            whole_owner
            if isinstance(whole_owner, dict)
            else whole_owner.as_record()
            if isinstance(whole_owner, MprojSourceOwnershipProof)
            else None
        )
        cfg_unit = _build_general_cfg_whole_fragment_unit(
            cache=cache,
            source_path=source,
            source_sha256=source_sha256,
            runtime_sha256=runtime_sha256,
            graph_record=graph_record,
            decision=decision,
            source_instructions=bounded_instructions,
            source_effects=bounded_effects,
            ownership_proof=whole_owner_proof,
            all_source_boundaries=all_source_boundaries,
            runtime_contract_registry=runtime_contract_registry,
            metadata_events=fragment_metadata_events,
        )
        if cfg_unit is not None:
            nonoverlapping_metadata_units = tuple(
                item
                for item in metadata_units
                if item.cache_end <= cfg_unit.cache_start
                or cfg_unit.cache_end <= item.cache_start
            )
            units.extend(nonoverlapping_metadata_units)
            retained_anchor_ids = _unit_anchor_ids(nonoverlapping_metadata_units)
            used_anchors.update(
                (item.anchor_id, item)
                for item in metadata_used_anchors
                if item.anchor_id in retained_anchor_ids
            )
            units.append(cfg_unit)
            continue
        if retained_metadata_units:
            # The already-constructed metadata units remain sound.  Failure
            # to prove the additional pre-helper CFG must not replace them or
            # claim the opaque helper boundary.
            units.extend(metadata_units)
            used_anchors.update(
                (item.anchor_id, item) for item in metadata_used_anchors
            )
            continue
        rejection = _construction_rejection(
            cache=cache,
            graph_record=graph_record,
            decision=decision,
            source_instructions=bounded_instructions,
            source_effects=bounded_effects,
            all_source_boundaries=all_source_boundaries,
            source_sha256=source_sha256,
            runtime_sha256=runtime_sha256,
            runtime_contract_registry=runtime_contract_registry,
            ownership_result=whole_owner,
        )
        if rejection is not None:
            rejections.append(rejection)
            continue
        units.append(
            _build_linear_whole_fragment_unit(
                cache=cache,
                source_sha256=source_sha256,
                runtime_sha256=runtime_sha256,
                graph_record=graph_record,
                decision=decision,
                source_instructions=bounded_instructions,
                source_effects=bounded_effects,
                ownership_proof=whole_owner_proof,
                runtime_contract_registry=runtime_contract_registry,
            )
        )
    progress("construct_owners", len(active), len(active))

    units.sort(key=lambda item: (item.owner_fragment_index, item.cache_start, item.unit_id))
    for unit in units:
        boundary_adapter.bind_constructed_unit(unit)
    anchors = tuple(
        sorted(
            used_anchors.values(),
            key=lambda item: (
                item.owner_fragment_index,
                item.cache_code_offset,
                item.anchor_id,
            ),
        )
    )
    manifest = mproj_verification_unit_manifest(units)
    pre_helper_subfragment_units = tuple(
        item
        for item in units
        if str(item.pairing_proof.get("subfragment_attribution", "")).endswith(
            "entry_to_exact_helper_call_v1"
        )
        or item.pairing_proof.get("subfragment_attribution")
        == "entry_to_exact_helper_call_v2_declared_early_exits"
    )
    pre_helper_subfragment_pcs = sorted(
        {
            instruction.identity
            for item in pre_helper_subfragment_units
            for instruction in item.source_instructions
        }
    )
    reason_counts = Counter(item.reason_code for item in rejections)
    accounted_fragments = sorted(
        {
            *(item.owner_fragment_index for item in units),
            *(item.owner_fragment_index for item in rejections),
        }
    )
    body = {
        "schema_version": MPROJ_VERIFICATION_BUILDER_SCHEMA_VERSION,
        "builder_version": MPROJ_VERIFICATION_BUILDER_VERSION,
        "cache_sha256": cache.sha256,
        "source_sha256": source_sha256,
        "runtime_sha256": runtime_sha256,
        "graph_id": graph_report["graph_id"],
        "static_closure_id": static_closure_report["closure_id"],
        "packet_corpus_sha256": packet_corpus_sha256,
        "active_fragments": len(active),
        "total_active_fragments": len(all_active),
        "construction_scope": (
            "complete_active_manifest"
            if owner_fragment_indices is None
            else "identity_bound_owner_subset"
        ),
        "construction_scope_fragment_ids_digest": stable_digest(active),
        "constructed_units": len(units),
        "constructed_metadata_units": sum(
            any(entry.entry_anchor_id is not None for entry in item.entry_cutpoints)
            or item.paired_exits[0].exit_kind is MprojCutpointKind.UNIT_SUCCESSOR
            for item in units
        ),
        "fragments_with_units": len(
            {item.owner_fragment_index for item in units}
        ),
        "rejected_fragments": len(rejections),
        "metadata_anchors_discovered": metadata_anchor_count,
        "metadata_anchors_materialized": len(anchors),
        "fragments_with_metadata_anchors": fragments_with_metadata_anchors,
        "metadata_interval_rejection_counts": dict(
            sorted(metadata_interval_rejections.items())
        ),
        "metadata_memory_rejection_profiles": [
            {
                "family": family,
                "intervals": metadata_memory_rejection_intervals[family],
                "unique_source_pcs": len(metadata_memory_rejection_pcs[family]),
                "source_pcs_digest": stable_digest(
                    sorted(metadata_memory_rejection_pcs[family])
                ),
                "source_mnemonic_counts": dict(
                    sorted(metadata_memory_source_mnemonics[family].items())
                ),
                "cache_mnemonic_counts": dict(
                    sorted(metadata_memory_cache_mnemonics[family].items())
                ),
                "source_base_counts": dict(
                    sorted(metadata_memory_source_bases[family].items())
                ),
                "cache_base_counts": dict(
                    sorted(metadata_memory_cache_bases[family].items())
                ),
                "event_count_shape_counts": dict(
                    sorted(metadata_memory_event_count_shapes[family].items())
                ),
                "event_size_shape_counts": dict(
                    sorted(metadata_memory_event_size_shapes[family].items())
                ),
            }
            for family in sorted(metadata_memory_rejection_intervals)
        ],
        "all_active_fragments_accounted": accounted_fragments == active,
        "accounted_fragment_indices_digest": stable_digest(accounted_fragments),
        "unit_manifest_id": manifest["manifest_id"],
        "source_ownership_index_id": ownership_index.index_id,
        "runtime_contract_registry_id": runtime_contract_registry.registry_id,
        "declared_pre_helper_contracts": len(
            runtime_contract_registry.helper_entries_by_edge
        ),
        "constructed_pre_helper_subfragments": len(
            pre_helper_subfragment_units
        ),
        "constructed_anchored_pre_helper_subfragments": sum(
            item.pairing_proof.get("subfragment_attribution")
            == "anchored_entry_to_exact_helper_call_v1"
            for item in pre_helper_subfragment_units
        ),
        "constructed_pre_helper_subfragment_source_pcs": len(
            pre_helper_subfragment_pcs
        ),
        "recovered_entry_helper_prefixes": len(recovered_helper_prefixes),
        "recovered_entry_helper_prefix_source_pcs": len(
            {
                item.identity
                for instructions, _ in recovered_helper_prefixes.values()
                for item in instructions
            }
        ),
        "pre_helper_subfragment_source_pcs_digest": stable_digest(
            pre_helper_subfragment_pcs
        ),
        "unit_ids_digest": stable_digest([item.unit_id for item in units]),
        "anchor_ids_digest": stable_digest([item.anchor_id for item in anchors]),
        "rejection_ids_digest": stable_digest(
            [item.rejection_id for item in rejections]
        ),
        "reason_counts": dict(sorted(reason_counts.items())),
        "policy": {
            "dynamic_evidence_claimed": False,
            "address_proximity_pairing_allowed": False,
            "ambiguous_target_admitted": False,
            "subfragment_without_metadata_anchor_admitted": True,
            "uncontracted_subfragment_without_metadata_anchor_admitted": False,
            "entry_to_exact_helper_call_subfragment_admitted": True,
            "metadata_anchor_is_coverage_evidence": False,
            "linear_metadata_endpoint_pairing_only": False,
            "acyclic_direct_cfg_metadata_regions_admitted": True,
            "helper_or_runtime_contract_admitted": True,
            "unknown_helper_emulation_allowed": False,
            "arbitrary_loop_proof_allowed": False,
            "same_key_multi_edge_admitted": False,
            "contextual_unique_source_ownership_admitted": True,
            "single_event_memory_fault_contract_admitted": True,
            "multi_event_memory_contract_admitted": True,
            "immutable_literal_address_contract_required": True,
            "predicated_memory_outcomes_separate": True,
            "ordered_fault_addresses_rewritten_to_entry_state": True,
            "whole_fragment_cfg_ordered_memory_admitted": True,
            "whole_fragment_is_degenerate_unit": True,
        },
    }
    result = MprojVerificationUnitConstruction(
        units=tuple(units),
        anchors=anchors,
        rejections=tuple(rejections),
        report={**body, "construction_id": stable_digest(body)},
    )
    progress("validate_result", 0, 1)
    validate_mproj_verification_unit_construction(
        report=result.report,
        units=result.units,
        anchors=result.anchors,
        rejections=result.rejections,
    )
    progress("validate_result", 1, 1)
    return result


def validate_mproj_verification_unit_construction(
    *,
    report: Mapping[str, Any],
    units: Iterable[MprojVerificationUnit | Mapping[str, Any]],
    rejections: Iterable[MprojVerificationUnitRejection | Mapping[str, Any]],
    anchors: Iterable[MprojBlockAnchor | Mapping[str, Any]] = (),
) -> None:
    """Validate a persisted builder report and its complete owner accounting."""

    unit_values = tuple(
        item
        if isinstance(item, MprojVerificationUnit)
        else MprojVerificationUnit.from_record(item)
        for item in units
    )
    anchor_values = tuple(
        item
        if isinstance(item, MprojBlockAnchor)
        else MprojBlockAnchor.from_record(item)
        for item in anchors
    )
    rejection_values = tuple(
        item
        if isinstance(item, MprojVerificationUnitRejection)
        else MprojVerificationUnitRejection.from_record(item)
        for item in rejections
    )
    for item in unit_values:
        item.validate_identity()
    for item in anchor_values:
        item.validate_identity()
    for item in rejection_values:
        item.validate_identity()
    body = {key: copy.deepcopy(value) for key, value in report.items() if key != "construction_id"}
    if (
        report.get("schema_version") != MPROJ_VERIFICATION_BUILDER_SCHEMA_VERSION
        or report.get("builder_version") != MPROJ_VERIFICATION_BUILDER_VERSION
        or report.get("construction_id") != stable_digest(body)
    ):
        raise MprojCacheError("MPROJ_UNIT_BUILD_REPORT: identity is stale")
    manifest = mproj_verification_unit_manifest(unit_values)
    owner_indices = sorted({
        *(item.owner_fragment_index for item in unit_values),
        *(item.owner_fragment_index for item in rejection_values),
    })
    anchor_ids = {item.anchor_id for item in anchor_values}
    required_anchor_ids = {
        entry.entry_anchor_id
        for unit in unit_values
        for entry in unit.entry_cutpoints
        if entry.entry_anchor_id is not None
    }
    required_anchor_ids.update(_unit_anchor_ids(unit_values))
    reason_counts = Counter(item.reason_code for item in rejection_values)
    if (
        report.get("active_fragments") != len(owner_indices)
        or report.get("constructed_units") != len(unit_values)
        or report.get("fragments_with_units")
        != len({item.owner_fragment_index for item in unit_values})
        or report.get("rejected_fragments") != len(rejection_values)
        or report.get("all_active_fragments_accounted") is not True
        or report.get("accounted_fragment_indices_digest")
        != stable_digest(owner_indices)
        or report.get("unit_manifest_id") != manifest["manifest_id"]
        or report.get("unit_ids_digest")
        != stable_digest([item.unit_id for item in unit_values])
        or report.get("rejection_ids_digest")
        != stable_digest([item.rejection_id for item in rejection_values])
        or report.get("anchor_ids_digest")
        != stable_digest([item.anchor_id for item in anchor_values])
        or report.get("metadata_anchors_materialized") != len(anchor_values)
        or len(anchor_ids) != len(anchor_values)
        or required_anchor_ids != anchor_ids
        or report.get("reason_counts") != dict(sorted(reason_counts.items()))
    ):
        raise MprojCacheError("MPROJ_UNIT_BUILD_REPORT: accounting differs")












def _pair_metadata_cfg_exit_boundaries(
    *,
    source_region: Any,
    cache_region: Any,
    source_normal_exit: int,
    cache_normal_exit: int,
) -> tuple[tuple[Any, Any], ...] | None:
    """Pair unique exits after predicate lowering, never raw branch counts.

    One ARM predicate can lower to an inverse native guard around several
    instructions.  Both native guard outcomes can therefore reach the same
    exact unit boundary even though the source CFG has one fallthrough edge.
    Collapse only edges with an identical decoded destination.  The normal
    endpoint is supplied by the metadata interval; every other endpoint must
    have one unique control-flow signature on both ISAs.

    This is only an endpoint projection.  The complete source/cache regions
    remain identity-bound, and all of their branch outcomes remain mandatory
    dynamic obligations on the resulting unit.
    """

    def grouped(region: Any) -> dict[int, tuple[Any, ...]] | None:
        values: defaultdict[int, list[Any]] = defaultdict(list)
        for edge in region.exits:
            if edge.destination is None:
                return None
            values[int(edge.destination)].append(edge)
        return {
            destination: tuple(sorted(edges, key=lambda item: (
                item.origin, item.kind, item.edge_id
            )))
            for destination, edges in values.items()
        }

    source_groups = grouped(source_region)
    cache_groups = grouped(cache_region)
    if (
        source_groups is None
        or cache_groups is None
        or (source_normal_exit in source_groups)
        != (cache_normal_exit in cache_groups)
        or len(source_groups) != len(cache_groups)
    ):
        return None

    def signature(edges: tuple[Any, ...]) -> tuple[str, bool] | None:
        target_kinds = {
            str(edge.target_kind or "ordinary") for edge in edges
        }
        backedges = {edge.kind == "backedge" for edge in edges}
        if len(target_kinds) != 1 or len(backedges) != 1:
            return None
        return next(iter(target_kinds)), next(iter(backedges))

    pairs = (
        [(
            source_groups[source_normal_exit][0],
            cache_groups[cache_normal_exit][0],
        )]
        if source_normal_exit in source_groups
        else []
    )
    source_remaining: defaultdict[tuple[str, bool], list[int]] = defaultdict(list)
    cache_remaining: defaultdict[tuple[str, bool], list[int]] = defaultdict(list)
    for destination, edges in source_groups.items():
        if destination == source_normal_exit:
            continue
        value = signature(edges)
        if value is None:
            return None
        source_remaining[value].append(destination)
    for destination, edges in cache_groups.items():
        if destination == cache_normal_exit:
            continue
        value = signature(edges)
        if value is None:
            return None
        cache_remaining[value].append(destination)
    if set(source_remaining) != set(cache_remaining):
        return None
    for key in sorted(source_remaining):
        source_destinations = source_remaining[key]
        cache_destinations = cache_remaining[key]
        if len(source_destinations) != len(cache_destinations):
            return None
        source_edges = tuple(
            source_groups[destination][0]
            for destination in sorted(
                source_destinations,
                key=lambda value: source_groups[value][0].origin,
            )
        )
        cache_edges = tuple(
            cache_groups[destination][0]
            for destination in sorted(
                cache_destinations,
                key=lambda value: cache_groups[value][0].origin,
            )
        )
        if len(source_edges) > 1 and not (
            all(
                len(source_groups[destination]) == 1
                and source_groups[destination][0].kind
                in {"conditional_taken", "conditional_fallthrough"}
                for destination in source_destinations
            )
            and all(
                len(cache_groups[destination]) == 1
                and cache_groups[destination][0].kind == "direct_branch"
                for destination in cache_destinations
            )
        ):
            return None
        pairs.extend(zip(source_edges, cache_edges, strict=True))
    return tuple(pairs)


def _coalesce_terminal_predicate_control_region(
    *,
    delimiters: tuple[tuple[int, MprojDispatchKey, Any], ...],
    fragment_code: bytes,
    fragment_start: int,
    source_instructions: tuple[MprojSourceInstruction, ...],
    instruction_effects: Mapping[tuple[int, str, int], Mapping[str, Any]],
    source_boundaries: frozenset[tuple[int, MprojIsaState]],
) -> tuple[tuple[int, MprojDispatchKey, Any], ...]:
    """Close a final guarded memory/control group at its exact join.

    Some predicate lowerings end with a direct branch inside the guard, so the
    final metadata anchor is one instruction before the native guard target.
    Admit only a same-predicate source suffix ending in one conditional direct
    branch and a native suffix ending in one unconditional direct branch.
    The resulting join is end-only and cannot seed another unit.
    """

    import capstone

    if len(delimiters) < 2:
        return delimiters
    decoded, enclosing = _metadata_native_inverse_guard_index(
        cache_code=fragment_code, cache_start=fragment_start
    )
    source_positions = {
        (item.guest_pc, item.isa_state): index
        for index, item in enumerate(source_instructions)
    }
    offsets = tuple(item[0] for item in delimiters)
    for position, (access_offset, access_key, _) in enumerate(delimiters[1:], 1):
        source_index = source_positions.get(
            (access_key.guest_pc, access_key.isa_state)
        )
        effect = (
            instruction_effects.get(source_instructions[source_index].identity)
            if source_index is not None
            else None
        )
        events = _source_memory_events(effect or {})
        conditions = {
            str(item.get("source_condition", "al")) for item in events
        }
        if not events or len(conditions) != 1 or "al" in conditions:
            continue
        condition = next(iter(conditions))
        condition = {"hs": "cs", "lo": "cc"}.get(condition, condition)
        guard = enclosing.get(access_offset, {}).get(condition)
        if guard is None:
            continue
        target = int(guard[1])
        if target <= offsets[-1] or target != fragment_start + len(fragment_code):
            continue
        suffix_instructions = []
        suffix_effects = []
        for instruction in source_instructions[source_index:]:
            candidate = instruction_effects.get(instruction.identity)
            if candidate is None:
                suffix_instructions = []
                break
            candidate_control = candidate.get("control_flow") or {}
            predicate = (
                _arm_branch_condition(
                    str(candidate_control.get("mnemonic")
                        or candidate.get("mnemonic", "")).lower()
                )
                if candidate_control.get("kind")
                == "conditional_direct_branch"
                else _predicated_effect_condition(
                    str(candidate.get("mnemonic", ""))
                )
            )
            predicate = {"hs": "cs", "lo": "cc"}.get(predicate, predicate)
            if predicate != condition:
                break
            suffix_instructions.append(instruction)
            suffix_effects.append(candidate)
            if candidate.get("control_flow"):
                break
        if not suffix_instructions or len(suffix_instructions) < 2:
            continue
        controls = tuple(
            item.get("control_flow") or {} for item in suffix_effects
            if item.get("control_flow")
        )
        if (
            len(controls) != 1
            or suffix_effects[-1].get("control_flow") is None
            or controls[0].get("kind") != "conditional_direct_branch"
            or not isinstance(controls[0].get("target_guest_pc"), int)
            or not any(_source_memory_events(item) for item in suffix_effects[:-1])
        ):
            continue
        source_end = (
            suffix_instructions[-1].guest_pc + suffix_instructions[-1].size
        )
        if (
            (source_end, access_key.isa_state) not in source_boundaries
            or (int(controls[0]["target_guest_pc"]), access_key.isa_state)
            not in source_boundaries
        ):
            continue
        native_suffix = tuple(
            decoded[offset]
            for offset in range(access_offset, target, 4)
            if offset in decoded
        )
        if (
            len(native_suffix) * 4 != target - access_offset
            or native_suffix[-1].mnemonic.lower() != "b"
            or len(native_suffix[-1].operands) != 1
            or native_suffix[-1].operands[0].type != capstone.CS_OP_IMM
            or access_offset <= int(native_suffix[-1].operands[0].imm) < target
            or any(
                instruction.mnemonic.lower() == "b"
                for instruction in native_suffix[:-1]
            )
        ):
            continue
        left = bisect_right(offsets, int(guard[0])) - 1
        if left < 0:
            continue
        _, start_key, start_boundary = delimiters[left]
        if (
            start_boundary is not None
            and not isinstance(start_boundary, MprojBlockAnchor)
            or start_key.isa_state is not access_key.isa_state
            or start_key.bindings_index != access_key.bindings_index
            or start_key.guest_pc >= source_end
        ):
            continue
        end_key = MprojDispatchKey(
            guest_pc=source_end,
            isa_state=access_key.isa_state,
            bindings_index=access_key.bindings_index,
        )
        join = _MprojInternalPredicateJoin.create(
            key=end_key,
            cache_code_offset=target,
            guard_instruction_offset=int(guard[0]),
        )
        return (
            *delimiters[:left + 1],
            (target, end_key, join),
        )
    return delimiters


def _entry_to_metadata_cfg_subfragments(
    *,
    cache: MprojCache,
    fragment_index: int,
    source_instructions: tuple[MprojSourceInstruction, ...],
    source_effects: tuple[dict[str, Any], ...],
    all_source_boundaries: frozenset[tuple[int, MprojIsaState]],
    anchors: tuple[MprojBlockAnchor, ...],
) -> tuple[_MprojPreHelperSubfragment, ...]:
    """Recover exact anchored guarded regions with more than one CFG exit.

    A metadata slice normally has one successor.  Predicate lowering can also
    contain a direct source/cache branch whose other edge leaves that slice.
    Derive both CFGs independently, require one unambiguous structural pairing,
    and declare every paired boundary before asking the ordinary whole-CFG
    constructor to prove effects, memory, faults, ownership, and replay.
    """

    import capstone

    if (
        not 0 <= fragment_index < len(cache.fragments)
        or not source_instructions
        or len(source_instructions) != len(source_effects)
    ):
        return ()
    fragment = cache.fragments[fragment_index]
    fragment_start = fragment.code_offset_instructions * 4
    instruction_effects = {
        instruction.identity: effect
        for instruction, effect in zip(
            source_instructions, source_effects, strict=True
        )
    }
    anchors_by_offset: defaultdict[int, list[MprojBlockAnchor]] = defaultdict(list)
    for anchor in anchors:
        if anchor.owner_fragment_index == fragment_index:
            anchors_by_offset[anchor.cache_code_offset].append(anchor)
    exact_anchors = {
        offset: values[0]
        for offset, values in anchors_by_offset.items()
        if len(values) == 1
    }
    delimiters = _metadata_unit_delimiters(
        fragment_start=fragment_start,
        entry_key=MprojDispatchKey.from_guest_id(
            fragment.guest_id, fragment.bindings_index
        ),
        exact_anchors=exact_anchors,
    )
    delimiters = _coalesce_exclusive_monitor_delimiters(
        delimiters=delimiters,
        source_instructions=source_instructions,
        instruction_effects=instruction_effects,
    )
    delimiters, _ = _coalesce_native_predicate_guard_delimiters(
        delimiters=delimiters,
        fragment_code=fragment.code,
        fragment_start=fragment_start,
        source_instructions=source_instructions,
        instruction_effects=instruction_effects,
        exit_contracts=(),
    )
    delimiters = _coalesce_owned_predicate_guard_regions(
        delimiters=delimiters,
        fragment_code=fragment.code,
        fragment_start=fragment_start,
        source_instructions=source_instructions,
        instruction_effects=instruction_effects,
        source_boundaries=all_source_boundaries,
    )
    delimiters = _coalesce_terminal_predicate_control_region(
        delimiters=delimiters,
        fragment_code=fragment.code,
        fragment_start=fragment_start,
        source_instructions=source_instructions,
        instruction_effects=instruction_effects,
        source_boundaries=all_source_boundaries,
    )
    boundary_positions: defaultdict[
        tuple[int, MprojIsaState], set[int]
    ] = defaultdict(set)
    for index, instruction in enumerate(source_instructions):
        boundary_positions[(instruction.guest_pc, instruction.isa_state)].add(
            index
        )
        boundary_positions[
            (instruction.guest_pc + instruction.size, instruction.isa_state)
        ].add(index + 1)

    def unique_boundary_index(key: MprojDispatchKey) -> int | None:
        positions = boundary_positions.get((key.guest_pc, key.isa_state), ())
        return next(iter(positions)) if len(positions) == 1 else None
    decoder = capstone.Cs(
        capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN
    )
    decoder.detail = True
    result: list[_MprojPreHelperSubfragment] = []
    for (cache_start, start_key, start_boundary), (
        cache_end, end_key, _
    ) in zip(delimiters, delimiters[1:]):
        if (
            start_boundary is not None
            and not isinstance(start_boundary, MprojBlockAnchor)
        ):
            continue
        start_index = unique_boundary_index(start_key)
        end_index = unique_boundary_index(end_key)
        if (
            start_index is None
            or end_index is None
            or end_index <= start_index
            or start_key.isa_state is not end_key.isa_state
            or start_key.bindings_index != end_key.bindings_index
        ):
            continue
        selected_instructions = source_instructions[start_index:end_index]
        selected_effects = source_effects[start_index:end_index]
        if (
            not selected_instructions
            or selected_instructions[-1].guest_pc
            + selected_instructions[-1].size != end_key.guest_pc
            or not any(
                event.get("source_condition", "al") != "al"
                for effect in selected_effects
                for event in _source_memory_events(effect)
            )
        ):
            continue
        source_nodes = {item.guest_pc for item in selected_instructions}
        source_exits = {end_key.guest_pc}
        unsupported_source_control = False
        for effect in selected_effects:
            control = effect.get("control_flow") or {}
            kind = control.get("kind")
            target = control.get("target_guest_pc")
            if kind in {"indirect_branch", "indirect_call", "indirect_return"}:
                unsupported_source_control = True
                break
            if (
                kind in {
                    "conditional_direct_branch",
                    "unconditional_direct_branch",
                    "direct_call",
                }
                and isinstance(target, int)
                and target not in source_nodes
            ):
                source_exits.add(target)
        if unsupported_source_control or any(
            (pc, start_key.isa_state) not in all_source_boundaries
            for pc in source_exits
        ):
            continue
        cache_code = fragment.code[
            cache_start - fragment_start:cache_end - fragment_start
        ]
        decoded = tuple(decoder.disasm(cache_code, cache_start))
        if len(decoded) * 4 != len(cache_code):
            continue
        cache_nodes = {int(item.address) for item in decoded}
        cache_exits = {cache_end}
        unsupported_cache_control = False
        for instruction in decoded:
            try:
                groups = {
                    instruction.group_name(group)
                    for group in instruction.groups
                    if instruction.group_name(group)
                }
            except (AttributeError, capstone.CsError):
                unsupported_cache_control = True
                break
            if groups & {"ret", "return"}:
                unsupported_cache_control = True
                break
            if groups & {"jump", "call"}:
                targets = tuple(
                    int(operand.imm)
                    for operand in instruction.operands
                    if operand.type == capstone.CS_OP_IMM
                )
                if len(targets) != 1:
                    unsupported_cache_control = True
                    break
                if targets[0] not in cache_nodes:
                    cache_exits.add(targets[0])
        if unsupported_cache_control or len(source_exits) < 2 or len(cache_exits) < 2:
            continue
        source_region, _ = build_source_cfg_region(
            instructions=selected_instructions,
            effects=selected_effects,
            entry_guest_pc=start_key.guest_pc,
            materialized_boundaries=source_exits,
            declared_exit_guest_pcs=source_exits,
        )
        cache_region, _ = build_cache_cfg_region(
            cache_code=cache_code,
            cache_start=cache_start,
            entry_code_offset=cache_start,
            materialized_boundaries=cache_exits,
            declared_exit_code_offsets=cache_exits,
        )
        if source_region is None or cache_region is None:
            continue
        edge_pairs = pair_cfg_edge_identities(
            source_region=source_region, cache_region=cache_region
        )
        source_exit_by_id = {item.edge_id: item for item in source_region.exits}
        cache_exit_by_id = {item.edge_id: item for item in cache_region.exits}
        paired_boundaries = (
            tuple(
                (source_exit_by_id[source_id], cache_exit_by_id[cache_id])
                for source_id, cache_id in edge_pairs
                if source_id in source_exit_by_id
                and cache_id in cache_exit_by_id
            )
            if edge_pairs is not None
            else _pair_metadata_cfg_exit_boundaries(
                source_region=source_region,
                cache_region=cache_region,
                source_normal_exit=end_key.guest_pc,
                cache_normal_exit=cache_end,
            )
        )
        if not paired_boundaries:
            continue
        required_exits = []
        for source_edge, cache_edge in paired_boundaries:
            if (
                source_edge.destination is None
                or cache_edge.destination is None
                or (
                    int(source_edge.destination), start_key.isa_state
                ) not in all_source_boundaries
            ):
                required_exits = []
                break
            target_key = MprojDispatchKey(
                guest_pc=int(source_edge.destination),
                isa_state=start_key.isa_state,
                bindings_index=start_key.bindings_index,
            )
            body = {
                "instruction_offset": int(cache_edge.origin) - fragment_start,
                "target_kind": "metadata_internal_cfg_boundary_v1",
                "target_code_offset": int(cache_edge.destination),
                "selected_target_key": target_key.as_record(),
                "source_origin_guest_pc": int(source_edge.origin),
            }
            required_exits.append({**body, "edge_id": stable_digest(body)})
        if not required_exits:
            continue
        cache_semantics = _decode_a64_semantics(
            cache_code,
            start=cache_start,
            code_targets={
                int(item["target_code_offset"]): {
                    "target_kind": str(item["target_kind"])
                }
                for item in required_exits
            },
        )
        if not cache_semantics["fully_decoded"] or cache_semantics["traps"]:
            continue
        result.append(_MprojPreHelperSubfragment(
            required_exits=tuple(required_exits),
            entry_key=start_key,
            entry_anchor=(
                start_boundary
                if isinstance(start_boundary, MprojBlockAnchor)
                else None
            ),
            source_instructions=selected_instructions,
            source_effects=selected_effects,
            cache_start=cache_start,
            cache_end=cache_end,
            cache_code=cache_code,
            cache_semantics=cache_semantics,
            attribution_method="anchored_metadata_cfg_region_v1",
            cfg_edge_pairs=tuple(
                (source_edge.edge_id, cache_edge.edge_id)
                for source_edge, cache_edge in paired_boundaries
            ),
        ))
    return tuple(result)


def _whole_fragment_source_owner_proof(
    *,
    ownership_index: MprojSourceOwnershipIndex,
    fragment_index: int,
    decision: dict[str, Any],
    source_instructions: tuple[MprojSourceInstruction, ...],
    source_effects: tuple[dict[str, Any], ...],
    start_key_override: MprojDispatchKey | None = None,
) -> dict[str, Any] | MprojSourceOwnershipProof | MprojOwnershipRejection:
    """Resolve a whole source span through the same exact contextual index."""

    if not source_instructions or len(source_instructions) != len(source_effects):
        return MprojOwnershipRejection.create(
            reason="missing",
            initial_candidates=(),
            constraint_steps=(),
            remaining_candidates=(),
        )
    entry_key = start_key_override or _key_from_record(decision["key"])
    final = source_instructions[-1]
    end_key = MprojDispatchKey(
        guest_pc=final.guest_pc + final.size,
        isa_state=entry_key.isa_state,
        bindings_index=entry_key.bindings_index,
    )
    legacy = ownership_index.legacy_contextual_proof(
        fragment_index=fragment_index,
        start_key=entry_key,
        end_key=end_key,
        effects=source_effects,
    )
    if legacy is not None:
        return legacy
    return ownership_index.resolve_interval(
        start_key=entry_key,
        end_key=end_key,
        effects=source_effects,
        expected_fragment_index=fragment_index,
    )








def _entry_to_conditional_runtime_return_subfragments(
    *,
    cache: MprojCache,
    fragment_index: int,
    decision: dict[str, Any],
    source_instructions: tuple[MprojSourceInstruction, ...],
    source_effects: tuple[dict[str, Any], ...],
    all_source_boundaries: frozenset[tuple[int, MprojIsaState]],
    anchors: tuple[MprojBlockAnchor, ...],
) -> tuple[_MprojPreHelperSubfragment, ...]:
    """Recover a predicated ARM return and Mproj's guarded RAS tail.

    Mproj lowers a predicated return to an inverse branch around the complete
    architectural effect, followed by its private RAS hit/miss sequence.  Old
    graph artifacts may not declare those tail exits when the source decoder
    did not recognize predicated POP-to-PC.  Derive them only from an exact
    metadata entry and the fully decoded three-endpoint shape.
    """

    import capstone

    if (
        not 0 <= fragment_index < len(cache.fragments)
        or not source_instructions
        or len(source_instructions) != len(source_effects)
    ):
        return ()
    return_indices = tuple(
        index
        for index, effect in enumerate(source_effects)
        if (effect.get("control_flow") or {}).get("kind") == "indirect_return"
        and _predicated_effect_condition(
            str(
                (effect.get("control_flow") or {}).get("mnemonic")
                or effect.get("mnemonic")
                or ""
            ).lower()
        )
        is not None
    )
    if not return_indices:
        return ()
    fragment = cache.fragments[fragment_index]
    fragment_start = fragment.code_offset_instructions * 4
    fragment_end = fragment_start + len(fragment.code)
    entry = _key_from_record(decision["key"])
    source_indices_by_pc: defaultdict[int, list[int]] = defaultdict(list)
    for index, instruction in enumerate(source_instructions):
        source_indices_by_pc[instruction.guest_pc].append(index)
    entries: list[tuple[int, int, MprojDispatchKey, MprojBlockAnchor]] = []
    for anchor in anchors:
        indices = source_indices_by_pc.get(anchor.key.guest_pc, ())
        if (
            anchor.owner_fragment_index == fragment_index
            and anchor.key.isa_state is entry.isa_state
            and anchor.key.bindings_index == entry.bindings_index
            and fragment_start <= anchor.cache_code_offset < fragment_end
            and len(indices) == 1
        ):
            entries.append(
                (anchor.cache_code_offset, indices[0], anchor.key, anchor)
            )
    if not entries:
        return ()

    decoder = capstone.Cs(
        capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN
    )
    decoder.detail = True
    inverse = {
        "eq": "ne", "ne": "eq", "cs": "cc", "cc": "cs",
        "mi": "pl", "pl": "mi", "vs": "vc", "vc": "vs",
        "hi": "ls", "ls": "hi", "ge": "lt", "lt": "ge",
        "gt": "le", "le": "gt",
    }
    result: list[_MprojPreHelperSubfragment] = []
    for cache_start, source_start, start_key, entry_anchor in sorted(entries):
        eligible_returns = tuple(
            index for index in return_indices if index >= source_start
        )
        if not eligible_returns:
            continue
        source_end = eligible_returns[0] + 1
        selected_instructions = source_instructions[source_start:source_end]
        selected_effects = source_effects[source_start:source_end]
        if (
            not selected_instructions
            or any(
                left.guest_pc + left.size != right.guest_pc
                for left, right in zip(
                    selected_instructions, selected_instructions[1:]
                )
            )
            or any(
                (effect.get("control_flow") or {}).get("kind")
                not in {None, "indirect_return"}
                for effect in selected_effects
            )
        ):
            continue
        return_effect = selected_effects[-1]
        condition = _predicated_effect_condition(
            str(
                (return_effect.get("control_flow") or {}).get("mnemonic")
                or return_effect.get("mnemonic")
                or ""
            ).lower()
        )
        predicates = tuple(
            _predicated_effect_condition(str(effect.get("mnemonic", "")).lower())
            for effect in selected_effects
        )
        if (
            condition not in inverse
            or any(value not in {None, condition} for value in predicates)
            or not any(
                value == condition and _source_memory_events(effect)
                for value, effect in zip(predicates, selected_effects, strict=True)
            )
        ):
            continue
        fallthrough_pc = (
            selected_instructions[-1].guest_pc
            + selected_instructions[-1].size
        )
        if (fallthrough_pc, start_key.isa_state) not in all_source_boundaries:
            continue
        normal_key = MprojDispatchKey(
            guest_pc=fallthrough_pc,
            isa_state=start_key.isa_state,
            bindings_index=start_key.bindings_index,
        )
        normal_fragments = tuple(
            (index, candidate)
            for index, candidate in enumerate(cache.fragments)
            if candidate.code_offset_instructions * 4 >= cache_start
            and MprojDispatchKey.from_guest_id(
                candidate.guest_id, candidate.bindings_index
            ) == normal_key
        )
        return_key = _canonical_state_bound_return_key(cache, start_key.as_record())
        if (
            len(normal_fragments) != 1
            or return_key is None
            or (return_key.guest_pc, return_key.isa_state)
            not in all_source_boundaries
        ):
            continue
        normal_index, normal_fragment = normal_fragments[0]
        cache_end = normal_fragment.code_offset_instructions * 4
        if not cache_start < cache_end <= fragment_end:
            continue
        cache_code = fragment.code[
            cache_start - fragment_start:cache_end - fragment_start
        ]
        decoded = tuple(decoder.disasm(cache_code, cache_start))
        if not decoded or len(decoded) * 4 != len(cache_code):
            continue

        def instruction_groups(instruction: Any) -> set[str]:
            try:
                return {
                    instruction.group_name(group)
                    for group in instruction.groups
                    if instruction.group_name(group)
                }
            except (AttributeError, capstone.CsError):
                return set()

        controls = tuple(
            instruction
            for instruction in decoded
            if instruction_groups(instruction) & {"jump", "call", "ret", "return"}
        )
        returns = tuple(
            instruction
            for instruction in controls
            if instruction.mnemonic.lower().startswith("ret")
            or instruction_groups(instruction) & {"ret", "return"}
        )
        guards = []
        for instruction in controls:
            mnemonic = instruction.mnemonic.lower()
            branch_condition = (
                mnemonic.removeprefix("b.")
                if mnemonic.startswith("b.")
                else _arm_branch_condition(mnemonic)
            )
            immediates = tuple(
                int(operand.imm)
                for operand in instruction.operands
                if operand.type == capstone.CS_OP_IMM
            )
            if (
                branch_condition == inverse[condition]
                and immediates == (cache_end,)
            ):
                guards.append(instruction)
        if (
            len(returns) != 1
            or int(returns[0].address) + 4 != cache_end
            or len(guards) != 1
        ):
            continue
        resolver = next(
            (
                instruction
                for instruction in controls
                if int(instruction.address) + 4 == int(returns[0].address)
                and _is_conditional_direct_instruction(instruction)
                and tuple(
                    int(operand.imm)
                    for operand in instruction.operands
                    if operand.type == capstone.CS_OP_IMM
                )
            ),
            None,
        )
        if resolver is None or set(controls) != {guards[0], resolver, returns[0]}:
            continue
        resolver_target = next(
            int(operand.imm)
            for operand in resolver.operands
            if operand.type == capstone.CS_OP_IMM
        )
        if (
            resolver_target in {cache_end, int(returns[0].address)}
            or not 0 <= resolver_target <= len(cache.code_image) - 4
            or resolver_target % 4
        ):
            continue
        normal_body = {
            "instruction_offset": int(guards[0].address) - fragment_start,
            "target_kind": "validated_fragment_entry",
            "target_code_offset": cache_end,
            "target_fragment_indices": [normal_index],
            "target_binding_indices": [normal_key.bindings_index],
            "source_origin_guest_pc": selected_instructions[-1].guest_pc,
        }
        native_body = {
            "instruction_offset": int(returns[0].address) - fragment_start,
            "target_kind": "runtime_native_return_boundary",
            "selected_target_key": return_key.as_record(),
            "derivation": "decoded_conditional_return_tail_v1",
        }
        resolver_body = {
            "instruction_offset": int(resolver.address) - fragment_start,
            "target_kind": "validated_runtime_prefix_boundary",
            "target_code_offset": resolver_target,
            "target_code_sha256": hashlib.sha256(
                cache.code_image[resolver_target:resolver_target + 4]
            ).hexdigest(),
            "selected_target_key": return_key.as_record(),
            "resolver_path": "state_bound_return_target_v1",
            "derivation": "decoded_conditional_return_tail_v1",
        }
        required_exits = tuple(
            {**body, "edge_id": stable_digest(body)}
            for body in (normal_body, native_body, resolver_body)
        )
        cache_semantics = _decode_a64_semantics(
            cache_code,
            start=cache_start,
            code_targets={
                int(item["target_code_offset"]): {
                    "target_kind": str(item["target_kind"])
                }
                for item in required_exits
                if isinstance(item.get("target_code_offset"), int)
            },
        )
        if not cache_semantics["fully_decoded"] or cache_semantics["traps"]:
            continue
        result.append(_MprojPreHelperSubfragment(
            required_exits=required_exits,
            entry_key=start_key,
            entry_anchor=entry_anchor,
            source_instructions=selected_instructions,
            source_effects=selected_effects,
            cache_start=cache_start,
            cache_end=cache_end,
            cache_code=cache_code,
            cache_semantics=cache_semantics,
            attribution_method="anchored_conditional_runtime_return_v1",
        ))
    return tuple(result)








def _construction_rejection(
    *,
    cache: MprojCache,
    graph_record: dict[str, Any],
    decision: dict[str, Any],
    source_instructions: tuple[MprojSourceInstruction, ...],
    source_effects: tuple[dict[str, Any], ...],
    all_source_boundaries: frozenset[tuple[int, MprojIsaState]],
    source_sha256: str,
    runtime_sha256: str,
    runtime_contract_registry: MprojRuntimeContractRegistry,
    ownership_result: (
        dict[str, Any] | MprojSourceOwnershipProof | MprojOwnershipRejection
    ),
) -> MprojVerificationUnitRejection | None:
    fragment_index = int(graph_record["record_index"])

    def reject(reason: str, **details: Any) -> MprojVerificationUnitRejection:
        return MprojVerificationUnitRejection.create(
            owner_record_id=str(graph_record["record_id"]),
            owner_fragment_index=fragment_index,
            decision_id=str(decision["decision_id"]),
            reason_code=reason,
            details=details,
        )

    if not decision.get("promoted"):
        return reject(
            "MPROJ_UNIT_BUILD_STATIC_CLOSURE_BLOCKED",
            blockers=list(decision.get("blockers") or ()),
        )
    if not source_instructions:
        return reject("MPROJ_UNIT_BUILD_SOURCE_OWNERSHIP_MISSING")
    if not isinstance(ownership_result, (dict, MprojSourceOwnershipProof)):
        reason = getattr(ownership_result, "reason", "ambiguous")
        initial_candidates = tuple(
            getattr(ownership_result, "initial_candidates", ())
        )
        return reject(
            "MPROJ_UNIT_BUILD_SOURCE_OWNERSHIP_MISSING"
            if reason == "missing" and not initial_candidates
            else "MPROJ_UNIT_BUILD_SOURCE_OWNERSHIP_AMBIGUOUS"
        )
    entry_key = _key_from_record(decision["key"])
    if source_instructions[0].guest_pc != entry_key.guest_pc or any(
        item.isa_state is not entry_key.isa_state for item in source_instructions
    ):
        return reject("MPROJ_UNIT_BUILD_SOURCE_ENTRY_AMBIGUOUS")
    dependencies = decision["dependencies"]
    cfg = dependencies["cfg"]
    outcomes = tuple(cfg.get("required_path_outcomes") or ())
    exits = tuple(cfg.get("required_exits") or ())
    if outcomes or len(exits) != 1:
        return reject(
            "MPROJ_UNIT_BUILD_CACHE_CFG_NOT_LINEAR",
            required_path_outcomes=len(outcomes),
            required_exits=len(exits),
        )
    memory = dependencies.get("memory_effects") or {}
    if memory.get("faultable_instructions") or any(
        int(value) for value in (memory.get("classes") or {}).values()
    ):
        return reject("MPROJ_UNIT_BUILD_MEMORY_CONTRACT_REQUIRED")
    exit_contract = build_mproj_exit_contract(
        required_exit=exits[0],
        graph_record=graph_record,
        dispatcher_index=cache,
        metadata_index=None,
        runtime_contract_registry=runtime_contract_registry,
    )
    if exit_contract is None:
        return reject(
            "MPROJ_UNIT_BUILD_EXIT_CONTRACT_REQUIRED",
            target_kind=exits[0].get("target_kind"),
        )
    if not _linear_source_region(source_instructions, source_effects) and not (
        exit_contract.cutpoint_kind is MprojCutpointKind.PRE_HELPER
        and _source_endpoint_region(
            source_instructions=source_instructions,
            source_effects=source_effects,
            exit_contract=exit_contract,
        )
    ):
        return reject("MPROJ_UNIT_BUILD_SOURCE_CFG_NOT_LINEAR")
    exit_key = exit_contract.key
    if exit_key == entry_key or (
        exit_contract.cutpoint_kind is not MprojCutpointKind.PRE_HELPER
        and (exit_key.guest_pc, exit_key.isa_state) not in all_source_boundaries
    ):
        return reject("MPROJ_UNIT_BUILD_SOURCE_EXIT_UNDECLARED")
    target_offset = exits[0].get("target_code_offset")
    if not isinstance(target_offset, int) or target_offset < 0 or target_offset % 4:
        return reject("MPROJ_UNIT_BUILD_CACHE_EXIT_UNDECLARED")
    return None


def _bounded_source_region(
    *,
    cache: MprojCache,
    decision: dict[str, Any],
    source_instructions: tuple[MprojSourceInstruction, ...],
    source_effects: tuple[dict[str, Any], ...],
    graph_record: dict[str, Any],
    runtime_contract_registry: MprojRuntimeContractRegistry,
) -> tuple[tuple[MprojSourceInstruction, ...], tuple[dict[str, Any], ...]]:
    """Clip overlapping binding attribution at an independently fixed exit."""

    exits = tuple(
        (decision.get("dependencies") or {}).get("cfg", {}).get(
            "required_exits", ()
        )
    )
    if len(exits) != 1:
        return source_instructions, source_effects
    exit_contract = build_mproj_exit_contract(
        required_exit=exits[0],
        graph_record=graph_record,
        dispatcher_index=cache,
        metadata_index=None,
        runtime_contract_registry=runtime_contract_registry,
    )
    exit_key = exit_contract.key if exit_contract is not None else None
    entry_key = _key_from_record(decision["key"])
    if (
        exit_contract is not None
        and exit_contract.cutpoint_kind is MprojCutpointKind.PRE_HELPER
    ):
        matching = tuple(
            index
            for index, effect in enumerate(source_effects)
            if (effect.get("control_flow") or {}).get("kind") == "direct_call"
            and (effect.get("control_flow") or {}).get("target_guest_pc")
            == exit_contract.key.guest_pc
        )
        if len(matching) == 1:
            end = matching[0] + 1
            return source_instructions[:end], source_effects[:end]
    if (
        exit_key is None
        or exit_key.isa_state is not entry_key.isa_state
        or exit_key.guest_pc <= entry_key.guest_pc
    ):
        return source_instructions, source_effects
    selected = tuple(
        index
        for index, instruction in enumerate(source_instructions)
        if entry_key.guest_pc <= instruction.guest_pc < exit_key.guest_pc
    )
    return (
        tuple(source_instructions[index] for index in selected),
        tuple(source_effects[index] for index in selected),
    )




def _source_ownership_v8_inline_reference(
    *,
    cache: MprojCache,
    source_path: Path,
    source_regions: tuple[Any, ...],
    packets: tuple[dict[str, Any], ...],
) -> tuple[
    dict[int, tuple[MprojSourceInstruction, ...]],
    dict[int, tuple[dict[str, Any], ...]],
    frozenset[tuple[int, MprojIsaState]],
]:
    ranges = _packet_ranges(source_path, list(packets))
    active = sorted(
        value for value in set(cache.fragment_hash_slots) if value != _EMPTY_SLOT
    )
    fragments_by_guest = sorted(
        (cache.fragments[index].guest_address, index, cache.fragments[index])
        for index in active
    )
    fragment_guest_pcs = tuple(item[0] for item in fragments_by_guest)
    futures_by_guest = sorted(
        (item.guest_address, index, item)
        for index, item in enumerate(cache.futures)
    )
    future_guest_pcs = tuple(item[0] for item in futures_by_guest)
    instructions_by_owner: dict[int, dict[tuple[int, str, int], MprojSourceInstruction]] = {}
    effects_by_owner: dict[int, dict[tuple[int, str, int], dict[str, Any]]] = {}
    candidate_owners_by_instruction: dict[tuple[int, str, int], set[int]] = {}
    conflicting_effects: set[tuple[int, tuple[int, str, int]]] = set()
    all_boundaries: set[tuple[int, MprojIsaState]] = set()
    source_control_cache: dict[tuple[int, str, int], dict[str, Any]] = {}
    source_control_decoders: dict[MprojIsaState, Any] = {}
    for packet in packets:
        start, end, _ = ranges[str(packet["function_id"])]
        fragment_left = bisect_left(fragment_guest_pcs, start)
        fragment_right = bisect_left(fragment_guest_pcs, end, lo=fragment_left)
        fragments = [
            (index, fragment)
            for _, index, fragment in fragments_by_guest[
                fragment_left:fragment_right
            ]
        ]
        future_left = bisect_left(future_guest_pcs, start)
        future_right = bisect_left(future_guest_pcs, end, lo=future_left)
        futures = [
            (index, future)
            for _, index, future in futures_by_guest[future_left:future_right]
        ]
        mappings = _source_instruction_mappings(
            cache=cache,
            packet=packet,
            function_start=start,
            fragments=fragments,
            futures=futures,
        )
        by_offset = {
            int(item["offset"]): item for item in packet.get("instructions", ())
        }
        isa_state = (
            MprojIsaState.THUMB
            if str(packet.get("source_isa", "")).startswith("thumb")
            else MprojIsaState.ARM
        )
        for mapping in mappings:
            guest_pc = start + int(mapping["source_offset"])
            size = int(mapping["source_size"])
            instruction = MprojSourceInstruction(guest_pc, isa_state, size)
            all_boundaries.add((guest_pc, isa_state))
            all_boundaries.add((guest_pc + size, isa_state))
            raw = by_offset[int(mapping["source_offset"])]
            cache_candidates = tuple(mapping.get("cache_candidates") or ())
            candidate_owners_by_instruction.setdefault(instruction.identity, set()).update(
                int(item["fragment_index"]) for item in cache_candidates
            )
            effect_body = {
                "side": "arm32_source",
                "guest_pc": f"0x{guest_pc:x}",
                "isa_state": isa_state.value,
                "size": size,
                "mnemonic": str(raw.get("mnemonic", "")).lower(),
                "register_reads": sorted(str(value) for value in raw.get("registers_read", ())),
                "register_writes": sorted(
                    str(value) for value in raw.get("registers_written", ())
                ),
                "operands": copy.deepcopy(list(raw.get("operands", ()))),
                "writeback": bool(raw.get("writeback")),
            }
            if "pc" in effect_body["register_writes"]:
                control = source_control_cache.get(instruction.identity)
                if control is None:
                    decoder = source_control_decoders.get(isa_state)
                    if decoder is None:
                        import capstone

                        decoder = capstone.Cs(
                            capstone.CS_ARCH_ARM,
                            (
                                capstone.CS_MODE_THUMB
                                if isa_state is MprojIsaState.THUMB
                                else capstone.CS_MODE_ARM
                            )
                            | capstone.CS_MODE_LITTLE_ENDIAN,
                        )
                        decoder.detail = True
                        source_control_decoders[isa_state] = decoder
                    control = _source_control_descriptor(
                        regions=source_regions,
                        guest_pc=guest_pc,
                        isa_state=isa_state,
                        size=size,
                        decoder=decoder,
                    )
                    source_control_cache[instruction.identity] = control
                effect_body["control_flow"] = control
            effect = {**effect_body, "effect_id": stable_digest(effect_body)}
            for candidate in cache_candidates:
                owner = int(candidate["fragment_index"])
                key = instruction.identity
                previous = instructions_by_owner.setdefault(owner, {}).setdefault(
                    key, instruction
                )
                if previous != instruction:
                    raise MprojCacheError(
                        "MPROJ_UNIT_BUILD_SOURCE_OWNERSHIP: conflicting instruction"
                    )
                previous_effect = effects_by_owner.setdefault(owner, {}).setdefault(
                    key, effect
                )
                if previous_effect != effect:
                    conflicting_effects.add((owner, key))
                    effects_by_owner[owner][key] = min(
                        (previous_effect, effect), key=lambda item: item["effect_id"]
                    )
    instruction_result = {
        owner: tuple(value[key] for key in sorted(value))
        for owner, value in instructions_by_owner.items()
    }
    effect_result: dict[int, tuple[dict[str, Any], ...]] = {}
    for owner, values in effects_by_owner.items():
        result: list[dict[str, Any]] = []
        for key in sorted(values):
            candidates = sorted(candidate_owners_by_instruction.get(key, ()))
            body = {
                field: copy.deepcopy(item)
                for field, item in values[key].items()
                if field != "effect_id"
            }
            body.update(
                {
                    "cache_candidate_count": len(candidates),
                    "cache_candidate_fragment_indices": candidates,
                    "source_effect_conflict": (owner, key) in conflicting_effects,
                }
            )
            result.append({**body, "effect_id": stable_digest(body)})
        effect_result[owner] = tuple(result)
    return instruction_result, effect_result, frozenset(all_boundaries)




def _source_endpoint_region(
    *,
    source_instructions: tuple[MprojSourceInstruction, ...],
    source_effects: tuple[dict[str, Any], ...],
    exit_contract: MprojExitContract,
) -> bool:
    """Accept straight-line source code ending at one exact typed boundary."""

    if (
        len(source_instructions) != len(source_effects)
        or not source_instructions
        or any(
            left.guest_pc + left.size != right.guest_pc
            for left, right in zip(source_instructions, source_instructions[1:])
        )
        or not _linear_source_region(
            source_instructions[:-1], source_effects[:-1]
        )
    ):
        return False
    final_control = source_effects[-1].get("control_flow") or {}
    if exit_contract.cutpoint_kind is MprojCutpointKind.PRE_HELPER:
        return (
            final_control.get("kind") == "direct_call"
            and final_control.get("target_guest_pc")
            == exit_contract.key.guest_pc
        )
    if exit_contract.cutpoint_kind is MprojCutpointKind.NATIVE_RETURN:
        return final_control.get("kind") == "indirect_return"
    if exit_contract.cutpoint_kind is MprojCutpointKind.RUNTIME_PREFIX:
        return (
            final_control.get("kind")
            in {"direct_call", "unconditional_direct_branch"}
            and final_control.get("target_guest_pc")
            == exit_contract.key.guest_pc
        )
    return False


def _source_control_descriptor_v8_inline_reference(
    *,
    regions: tuple[Any, ...],
    guest_pc: int,
    isa_state: MprojIsaState,
    size: int,
    decoder: Any | None = None,
) -> dict[str, Any]:
    """Decode one source PC write into a target-bearing CFG operation."""

    import capstone

    region = next(
        (
            item
            for item in regions
            if item.start <= guest_pc
            and guest_pc + size <= item.start + len(item.data)
        ),
        None,
    )
    if region is None:
        return {"kind": "undecoded", "target_guest_pc": None}
    offset = guest_pc - region.start
    if decoder is None:
        decoder = capstone.Cs(
            capstone.CS_ARCH_ARM,
            (
                capstone.CS_MODE_THUMB
                if isa_state is MprojIsaState.THUMB
                else capstone.CS_MODE_ARM
            )
            | capstone.CS_MODE_LITTLE_ENDIAN,
        )
        decoder.detail = True
    instruction = next(
        decoder.disasm(region.data[offset:offset + size], guest_pc), None
    )
    if instruction is None or instruction.size != size:
        return {"kind": "undecoded", "target_guest_pc": None}
    try:
        groups = {
            instruction.group_name(group)
            for group in instruction.groups
            if instruction.group_name(group)
        }
        targets = [
            int(operand.imm) & 0xFFFF_FFFF
            for operand in instruction.operands
            if operand.type == capstone.CS_OP_IMM
        ]
    except (AttributeError, capstone.CsError):
        return {"kind": "undecoded", "target_guest_pc": None}
    mnemonic = instruction.mnemonic.lower()
    if "call" in groups:
        kind = "direct_call" if len(targets) == 1 else "indirect_call"
    elif "jump" in groups and len(targets) == 1:
        kind = (
            "unconditional_direct_branch"
            if mnemonic == "b"
            else "conditional_direct_branch"
        )
    elif groups & {"ret", "return"} or mnemonic in {"bx", "pop"}:
        kind = "indirect_return"
    elif "jump" in groups:
        kind = "indirect_branch"
    else:
        kind = "unsupported_pc_write"
    return {
        "kind": kind,
        "mnemonic": mnemonic,
        "target_guest_pc": targets[0] if len(targets) == 1 else None,
    }


def _source_control_flow_region_v8_inline_reference(
    *,
    instructions: tuple[MprojSourceInstruction, ...],
    effects: tuple[dict[str, Any], ...],
    exit_guest_pc: int,
) -> dict[str, Any] | None:
    """Build an exact acyclic intraregion source CFG or fail closed."""

    if len(instructions) != len(effects) or not instructions:
        return None
    if any(
        left.guest_pc + left.size != right.guest_pc
        for left, right in zip(instructions, instructions[1:])
    ):
        return None
    nodes = {item.guest_pc for item in instructions}
    if instructions[-1].guest_pc + instructions[-1].size != exit_guest_pc:
        return None
    successors: dict[int, tuple[int, ...]] = {}
    outcomes: list[dict[str, Any]] = []
    control_nodes = 0
    for instruction, effect in zip(instructions, effects, strict=True):
        pc = instruction.guest_pc
        fallthrough = pc + instruction.size
        writes_pc = "pc" in effect.get("register_writes", ())
        if not writes_pc:
            targets = (fallthrough,)
        else:
            control = effect.get("control_flow") or {}
            kind = control.get("kind")
            target = control.get("target_guest_pc")
            if kind == "conditional_direct_branch" and isinstance(target, int):
                targets = (fallthrough, target)
                control_nodes += 1
                for outcome, destination in (
                    ("fallthrough", fallthrough),
                    ("taken", target),
                ):
                    outcomes.append(
                        mproj_source_path_outcome(
                            instruction_guest_pc=pc,
                            outcome=outcome,
                            target_guest_pc=destination,
                            target_scope=(
                                "local" if destination in nodes else "boundary"
                            ),
                        )
                    )
            elif kind == "unconditional_direct_branch" and isinstance(target, int):
                targets = (target,)
                control_nodes += 1
            else:
                return None
        if any(
            target not in nodes | {exit_guest_pc} or target <= pc
            for target in targets
        ):
            return None
        successors[pc] = tuple(dict.fromkeys(targets))
    if not _acyclic_region_is_complete(
        entry=instructions[0].guest_pc,
        exit_value=exit_guest_pc,
        nodes=nodes,
        successors=successors,
    ):
        return None
    return {
        "linear": control_nodes == 0,
        "cfg_version": "source-acyclic-direct-v1",
        "successors": [
            {
                "guest_pc": f"0x{pc:x}",
                "target_guest_pcs": [f"0x{value:x}" for value in successors[pc]],
            }
            for pc in sorted(successors)
        ],
        "required_path_outcomes": outcomes,
        "required_path_outcome_ids": tuple(
            item["outcome_id"] for item in outcomes
        ),
    }


def _cache_control_flow_region_v8_inline_reference(
    *,
    cache_code: bytes,
    cache_start: int,
    cache_end: int,
    trace_start: int | None = None,
    trace_end: int | None = None,
) -> dict[str, Any] | None:
    """Build the corresponding exact acyclic direct AArch64 CFG."""

    import capstone

    trace_start = cache_start if trace_start is None else trace_start
    trace_end = cache_end if trace_end is None else trace_end
    if not 0 <= trace_start <= cache_start < cache_end <= trace_end:
        return None
    decoder = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    decoder.detail = True
    decoder.skipdata = False
    instructions = tuple(decoder.disasm(cache_code, cache_start))
    if (
        not instructions
        or instructions[0].address != cache_start
        or instructions[-1].address + instructions[-1].size != cache_end
        or len(instructions) * 4 != len(cache_code)
    ):
        return None
    nodes = {int(item.address) for item in instructions}
    successors: dict[int, tuple[int, ...]] = {}
    outcomes: list[dict[str, Any]] = []
    control_nodes = 0
    for instruction in instructions:
        pc = int(instruction.address)
        fallthrough = pc + int(instruction.size)
        try:
            groups = {
                instruction.group_name(group)
                for group in instruction.groups
                if instruction.group_name(group)
            }
            targets = [
                int(operand.imm)
                for operand in instruction.operands
                if operand.type == capstone.CS_OP_IMM
            ]
        except (AttributeError, capstone.CsError):
            return None
        is_control = bool(groups & {"jump", "call", "ret", "return"})
        if not is_control:
            destinations = (fallthrough,)
        elif _is_conditional_direct_instruction(instruction) and len(targets) == 1:
            destinations = (fallthrough, targets[0])
            control_nodes += 1
            for outcome, destination in (
                ("fallthrough", fallthrough),
                ("taken", targets[0]),
            ):
                outcomes.append(
                    mproj_cache_path_outcome(
                        instruction_offset=pc - trace_start,
                        outcome=outcome,
                        target_code_offset=destination,
                        target_scope=(
                            "local"
                            if trace_start <= destination < trace_end
                            else "boundary"
                        ),
                    )
                )
        elif (
            instruction.mnemonic.lower() == "b"
            and "jump" in groups
            and len(targets) == 1
        ):
            destinations = (targets[0],)
            control_nodes += 1
        else:
            return None
        if any(
            target not in nodes | {cache_end} or target <= pc
            for target in destinations
        ):
            return None
        successors[pc] = tuple(dict.fromkeys(destinations))
    if not _acyclic_region_is_complete(
        entry=cache_start,
        exit_value=cache_end,
        nodes=nodes,
        successors=successors,
    ):
        return None
    return {
        "linear": control_nodes == 0,
        "cfg_version": "cache-acyclic-direct-v1",
        "successors": [
            {
                "cache_code_offset": pc,
                "target_code_offsets": list(successors[pc]),
            }
            for pc in sorted(successors)
        ],
        "required_path_outcomes": outcomes,
        "required_path_outcome_ids": tuple(
            item["outcome_id"] for item in outcomes
        ),
    }


def _is_conditional_direct_instruction_v8_inline_reference(instruction: Any) -> bool:
    try:
        import capstone

        groups = {
            instruction.group_name(group)
            for group in instruction.groups
            if instruction.group_name(group)
        }
        has_immediate = any(
            operand.type == capstone.CS_OP_IMM
            for operand in instruction.operands
        )
    except (AttributeError, capstone.CsError):
        return False
    return (
        has_immediate
        and "jump" in groups
        and "call" not in groups
        and instruction.mnemonic.lower() != "b"
    )


def _acyclic_region_is_complete_v8_inline_reference(
    *,
    entry: int,
    exit_value: int,
    nodes: set[int],
    successors: Mapping[int, tuple[int, ...]],
) -> bool:
    """Require every credited node to be reachable and postdominated by exit."""

    reachable = {entry}
    pending = [entry]
    while pending:
        node = pending.pop()
        for successor in successors.get(node, ()):
            if successor not in reachable:
                reachable.add(successor)
                if successor != exit_value:
                    pending.append(successor)
    if reachable != nodes | {exit_value}:
        return False
    reaches_exit = {exit_value}
    for node in sorted(nodes, reverse=True):
        if successors.get(node) and all(
            successor in reaches_exit for successor in successors[node]
        ):
            reaches_exit.add(node)
    return reaches_exit == nodes | {exit_value}


def _contextual_source_owner_proof_v8_inline_reference(
    *,
    fragment_index: int,
    start_key: MprojDispatchKey,
    end_key: MprojDispatchKey,
    effects: tuple[dict[str, Any], ...],
    graph_by_fragment: Mapping[int, dict[str, Any]],
) -> dict[str, Any] | None:
    """Prove one owner from the complete interval, never from proximity.

    Packet mapping can conservatively name several overlapping fragments for a
    single source instruction.  An interval is admitted only when every
    instruction, both metadata endpoints, the binding/ISA identity, and the
    current graph source span leave exactly one common owner.
    """

    if not effects or any(item.get("source_effect_conflict") is True for item in effects):
        return None
    candidate_sets = []
    for effect in effects:
        candidates = {
            int(value)
            for value in effect.get("cache_candidate_fragment_indices", ())
        }
        if not candidates:
            return None
        candidate_sets.append(candidates)
    common = set.intersection(*candidate_sets)
    if all(values == {fragment_index} for values in candidate_sets):
        body = {
            "method": "per_instruction_unique_owner_v1",
            "owner_fragment_index": fragment_index,
            "source_entry": start_key.as_record(),
            "source_exit": end_key.as_record(),
            "per_instruction_candidate_sets_digest": stable_digest(
                [sorted(values) for values in candidate_sets]
            ),
            "common_candidate_fragment_indices": [fragment_index],
            "contextually_compatible_records": [],
            "unique": True,
        }
        return {**body, "proof_id": stable_digest(body)}
    contextual: list[int] = []
    context_records: list[dict[str, Any]] = []
    for candidate in sorted(common):
        record = graph_by_fragment.get(candidate)
        if record is None:
            continue
        try:
            key = _key_from_record(record["key"])
            span = record["source_span"]
            span_start = int(str(span["start_guest_pc"]), 0)
            span_end = int(str(span["end_guest_pc_exclusive"]), 0)
        except (KeyError, TypeError, ValueError):
            continue
        if (
            key.bindings_index == start_key.bindings_index
            and key.isa_state is start_key.isa_state
            and start_key.isa_state is end_key.isa_state
            and span_start <= start_key.guest_pc
            and end_key.guest_pc <= span_end
        ):
            contextual.append(candidate)
            context_records.append(
                {
                    "fragment_index": candidate,
                    "record_id": record["record_id"],
                    "entry_key": record["key"],
                    "source_span": span,
                    "future_edge_ids": sorted(
                        str(item.get("edge_id"))
                        for item in record.get("future_edges", ())
                        if item.get("edge_id") is not None
                    ),
                }
            )
    if contextual != [fragment_index]:
        return None
    body = {
        "method": "interval_candidate_intersection_plus_graph_context_v1",
        "owner_fragment_index": fragment_index,
        "source_entry": start_key.as_record(),
        "source_exit": end_key.as_record(),
        "per_instruction_candidate_sets_digest": stable_digest(
            [sorted(values) for values in candidate_sets]
        ),
        "common_candidate_fragment_indices": sorted(common),
        "contextually_compatible_records": context_records,
        "unique": True,
    }
    return {**body, "proof_id": stable_digest(body)}


def _single_memory_access_contract(
    *,
    cache_code: bytes,
    cache_start: int,
    source_effect: Mapping[str, Any],
) -> dict[str, Any] | None:
    """Compatibility wrapper for callers testing the original scalar family."""

    values = _ordered_memory_access_contracts(
        cache_code=cache_code,
        cache_start=cache_start,
        source_effects=(source_effect,),
    )
    return values[0] if len(values) == 1 else None




def _ordered_memory_access_contracts(
    *,
    cache_code: bytes,
    cache_start: int,
    source_effects: tuple[Mapping[str, Any], ...],
) -> tuple[dict[str, Any], ...]:
    """Pair exact ordered source/cache memory events, including pair/writeback.

    Compound instructions are expanded into scalar architectural events.  The
    complete class/width/order sequence must match.  Atomics, vector accesses,
    PC-relative source addressing, and shapes without an exact effective
    address remain rejected.
    """

    contracts, _ = _analyze_ordered_memory_access_contracts(
        cache_code=cache_code,
        cache_start=cache_start,
        source_effects=source_effects,
    )
    return contracts


def _analyze_ordered_memory_access_contracts_v9_inline_reference(
    *,
    cache_code: bytes,
    cache_start: int,
    source_effects: tuple[Mapping[str, Any], ...],
    metadata_events: tuple[Any, ...] | None = None,
) -> tuple[tuple[dict[str, Any], ...], str | None]:
    """Return an exact contract or one stable, broadly actionable family.

    The family is diagnostic only: it never relaxes admission.  Keeping the
    classification beside the pairing algorithm prevents a reporting tool
    from drifting away from the actual fail-closed decision.
    """

    import capstone

    source_events: list[dict[str, Any]] = []
    for effect in source_effects:
        values = _source_memory_events(effect)
        if not values:
            return (), "source_event_shape_unsupported"
        source_events.extend(values)

    decoder = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    decoder.detail = True
    decoder.skipdata = False
    instructions = tuple(decoder.disasm(cache_code, cache_start))
    cache_events: list[dict[str, Any]] = []
    private_cache_events = 0
    for instruction in instructions:
        if any(operand.type == capstone.CS_OP_MEM for operand in instruction.operands):
            values = _cache_memory_events(instruction)
            if not values:
                mnemonic = instruction.mnemonic.lower()
                if mnemonic.startswith(
                    ("ldxr", "ldaxr", "ldxp", "ldaxp", "stxr", "stlxr", "stxp", "stlxp", "cas", "swp")
                ):
                    family = "cache_atomic_or_exclusive"
                elif any(
                    instruction.reg_name(operand.reg).lower().startswith(
                        ("b", "h", "s", "d", "q", "v")
                    )
                    for operand in instruction.operands
                    if operand.type == capstone.CS_OP_REG
                ):
                    family = "cache_vector_or_fp"
                else:
                    family = "cache_event_shape_unsupported"
                return (), family
            for value in values:
                if value.get("cache_base") == "sp":
                    private_cache_events += 1
                else:
                    cache_events.append(value)
    if not source_events and not cache_events and private_cache_events:
        return (), "cache_private_memory_only"
    if not source_events and cache_events:
        return (), "cache_memory_without_source_event"
    if source_events and not cache_events:
        return (), "source_memory_without_cache_event"
    if source_events and cache_events and metadata_events is not None:
        return _pair_memory_events_by_fault_metadata(
            source_events=source_events,
            cache_events=cache_events,
            metadata_events=metadata_events,
        )
    paired = _pair_or_coalesce_memory_events(
        sources=source_events,
        cached=cache_events,
    )
    if paired is None:
        return (), "event_count_mismatch"
    result = []
    for source, cached in paired:
        result.append(
            {
                **source,
                **{key: value for key, value in cached.items() if key != "cache_base"},
            }
        )
    return tuple(result), None


def _pair_memory_events_by_fault_metadata_v9_inline_reference(
    *,
    source_events: list[dict[str, Any]],
    cache_events: list[dict[str, Any]],
    metadata_events: tuple[Any, ...],
) -> tuple[tuple[dict[str, Any], ...], str | None]:
    """Pair events inside each exact metadata-declared source instruction."""

    guest_pcs_by_offset: defaultdict[int, set[int]] = defaultdict(set)
    for event in metadata_events:
        if event.kind == "fault_point":
            guest_pcs_by_offset[int(event.cache_instruction_offset)].add(
                int(event.guest_pc) & ~1
            )
    source_by_pc: defaultdict[int, list[dict[str, Any]]] = defaultdict(list)
    source_pc_order: list[int] = []
    for event in source_events:
        pc = event.get("source_guest_pc")
        if not isinstance(pc, int):
            return (), "source_event_pc_missing"
        if pc not in source_by_pc:
            source_pc_order.append(pc)
        source_by_pc[pc].append(event)
    cache_by_pc: defaultdict[int, list[dict[str, Any]]] = defaultdict(list)
    for event in cache_events:
        pcs = guest_pcs_by_offset.get(int(event["cache_instruction_offset"]), set())
        if len(pcs) != 1:
            return (), "cache_event_fault_metadata_ambiguous"
        cache_by_pc[next(iter(pcs))].append(event)
    # ARM PC-relative literal reads are immutable source-image inputs.  Mproj
    # may fold them into AArch64 immediates, so they legitimately have no
    # cache-side fault site even when the same interval also contains dynamic
    # memory.  Remove only wholly unmatched literal PCs; every dynamic source
    # event and every cache event must still have an exact metadata peer.
    unmatched_source_pcs = set(source_by_pc) - set(cache_by_pc)
    for pc in unmatched_source_pcs:
        if all(_source_event_is_immutable_literal(item) for item in source_by_pc[pc]):
            del source_by_pc[pc]
    if set(source_by_pc) != set(cache_by_pc):
        return (), "event_guest_pc_set_mismatch"
    result: list[dict[str, Any]] = []
    for pc in source_pc_order:
        if pc not in source_by_pc:
            continue
        sources = source_by_pc[pc]
        cached = cache_by_pc[pc]
        paired = _pair_or_coalesce_memory_events(sources=sources, cached=cached)
        if paired is None:
            return (), "event_count_mismatch"
        for source, cache_event in paired:
            result.append(
                {
                    **source,
                    **{
                        key: value
                        for key, value in cache_event.items()
                        if key != "cache_base"
                    },
                }
            )
    return tuple(result), None




def _pair_or_coalesce_memory_events(
    *,
    sources: list[dict[str, Any]],
    cached: list[dict[str, Any]],
) -> list[tuple[dict[str, Any], dict[str, Any]]] | None:
    """Pair ordered events, allowing exact contiguous ARM32 packing.

    A translator may implement adjacent words from one LDM/STM as one wider
    AArch64 access.  Coalescing is admitted only within one source instruction
    and only when class, address equation, subordinal order, and total byte
    width prove the two descriptions cover the identical byte interval.
    """

    result: list[tuple[dict[str, Any], dict[str, Any]]] = []
    source_index = 0
    for cache_event in cached:
        cache_size = int(cache_event["access_size"])
        if cache_size <= 0 or source_index >= len(sources):
            return None
        group: list[dict[str, Any]] = []
        group_size = 0
        while source_index < len(sources) and group_size < cache_size:
            source = sources[source_index]
            if source.get("access_class") != cache_event.get("access_class"):
                return None
            source_size = int(source["access_size"])
            if source_size <= 0:
                return None
            group.append(source)
            group_size += source_size
            source_index += 1
        if group_size != cache_size or not _source_events_are_contiguous(group):
            return None
        combined = {
            **group[0],
            "access_size": cache_size,
            "source_event_count": len(group),
        }
        result.append((combined, cache_event))
    if source_index != len(sources):
        return None
    return result


def _source_events_are_contiguous(events: list[dict[str, Any]]) -> bool:
    if not events:
        return False
    first = events[0]
    effect_id = first.get("source_effect_id")
    first_ordinal = int(first.get("source_event_subordinal", -1))
    first_address = first.get("source_address")
    if not isinstance(first_address, Mapping) or first_ordinal < 0:
        return False
    offset = 0
    for ordinal, event in enumerate(events):
        if (
            event.get("source_effect_id") != effect_id
            or int(event.get("source_event_subordinal", -1))
            != first_ordinal + ordinal
            or bool(event.get("source_writeback"))
            != bool(first.get("source_writeback"))
        ):
            return False
        address = event.get("source_address")
        if not isinstance(address, Mapping):
            return False
        if "absolute" in first_address:
            if set(address) != {"absolute"} or address.get("absolute") != int(
                first_address["absolute"]
            ) + offset:
                return False
        else:
            stable_keys = {"base", "index", "scale", "shift_type", "shift_value"}
            if any(address.get(key) != first_address.get(key) for key in stable_keys):
                return False
            if int(address.get("displacement", 0)) != int(
                first_address.get("displacement", 0)
            ) + offset:
                return False
        offset += int(event["access_size"])
    return True










def _source_memory_events_v9_inline_reference(effect: Mapping[str, Any]) -> tuple[dict[str, Any], ...]:
    encoded_mnemonic = str(effect.get("mnemonic", "")).lower()
    mnemonic = _normalized_arm_memory_mnemonic(encoded_mnemonic)
    operands = tuple(effect.get("operands", ()))
    memory = next(
        (
            item
            for item in operands
            if isinstance(item, Mapping) and item.get("type") == "memory"
        ),
        None,
    )
    access_class = (
        "read"
        if mnemonic.startswith(("ldr", "ldm", "vldr", "vld1."))
        or mnemonic == "pop"
        else "write"
        if mnemonic.startswith(("str", "stm", "vstr", "vst1."))
        or mnemonic == "push"
        else None
    )
    if access_class is None:
        return ()
    scalar_size = (
        1
        if mnemonic in {"ldrb", "ldrsb", "strb"}
        else 2
        if mnemonic in {"ldrh", "ldrsh", "strh"}
        else 4
    )
    register_operands = [
        item
        for item in operands
        if isinstance(item, Mapping) and item.get("type") == "register"
    ]
    if mnemonic.startswith(("vldr", "vstr", "vld1.", "vst1.")):
        if memory is None:
            return ()
        base = str(memory.get("base") or "").lower()
        index_name = memory.get("index")
        index = str(index_name).lower() if index_name is not None else None
        transferred = register_operands
        if not transferred or index is not None:
            return ()
        names = [str(item.get("name", "")).lower() for item in transferred]
        if mnemonic.startswith(("vldr", "vstr")):
            if len(names) != 1 or not names[0].startswith(("s", "d")):
                return ()
            size = 4 if names[0].startswith("s") else 8
        else:
            if any(not name.startswith(("d", "q")) for name in names):
                return ()
            size = sum(8 if name.startswith("d") else 16 for name in names)
        address = _source_scalar_address(
            effect=effect,
            base=base,
            index=None,
            memory=memory,
        )
        if address is None:
            return ()
        addresses = [address]
    elif mnemonic.startswith(("ldm", "stm")) or mnemonic in {"push", "pop"}:
        if mnemonic in {"push", "pop"}:
            base = "sp"
            transferred = register_operands
        else:
            if len(register_operands) < 2:
                return ()
            base = str(register_operands[0].get("name", "")).lower()
            transferred = register_operands[1:]
        if base not in {"sp", "r13"} and _guest_gpr_index(base) is None:
            return ()
        mode = (
            "db"
            if mnemonic == "push"
            else "ia"
            if mnemonic == "pop" or mnemonic in {"ldm", "stm"}
            else mnemonic[3:]
        )
        if mode not in {"ia", "ib", "da", "db"} or not transferred:
            return ()
        displacement = {
            "ia": 0,
            "ib": 4,
            "da": -4 * (len(transferred) - 1),
            "db": -4 * len(transferred),
        }[mode]
        addresses = [
            {"base": base, "index": None, "displacement": displacement + 4 * index,
             "scale": 1, "shift_type": 0, "shift_value": 0}
            for index in range(len(transferred))
        ]
        size = 4
    else:
        if memory is None:
            return ()
        base = str(memory.get("base") or "").lower()
        index_name = memory.get("index")
        index = str(index_name).lower() if index_name is not None else None
        address = _source_scalar_address(
            effect=effect,
            base=base,
            index=index,
            memory=memory,
        )
        if address is None:
            return ()
        count = 2 if mnemonic in {"ldrd", "strd"} else 1
        addresses = [
            (
                {"absolute": int(address["absolute"]) + scalar_size * ordinal}
                if "absolute" in address
                else {
                    **address,
                    "displacement": int(address.get("displacement", 0))
                    + scalar_size * ordinal,
                }
            )
            for ordinal in range(count)
        ]
        size = scalar_size
    return tuple(
        {
            "access_class": access_class,
            "access_size": size,
            "source_mnemonic": encoded_mnemonic,
            "source_address": address,
            "source_writeback": bool(effect.get("writeback")),
            "source_effect_id": str(effect["effect_id"]),
            "source_guest_pc": (
                int(str(effect["guest_pc"]), 0)
                if effect.get("guest_pc") is not None
                else None
            ),
            "source_event_subordinal": ordinal,
        }
        for ordinal, address in enumerate(addresses)
    )


def _cache_memory_events_v9_inline_reference(instruction: Any) -> tuple[dict[str, Any], ...]:
    import capstone

    mnemonic = instruction.mnemonic.lower()
    if mnemonic.startswith(("ldxr", "ldaxr", "stxr", "stlxr", "cas", "swp")):
        return ()
    access_class = (
        "read" if mnemonic.startswith("ld") else "write" if mnemonic.startswith("st") else None
    )
    memory = [item for item in instruction.operands if item.type == capstone.CS_OP_MEM]
    registers = [item for item in instruction.operands if item.type == capstone.CS_OP_REG]
    if access_class is None or len(memory) != 1 or not registers:
        return ()
    vector_structure = mnemonic in {"ld1", "st1"}
    pair = mnemonic.startswith(("ldp", "stp", "ldnp", "stnp"))
    transferred = registers if vector_structure else registers[:2] if pair else registers[:1]
    if pair and len(transferred) != 2:
        return ()
    names = [instruction.reg_name(item.reg).lower() for item in transferred]
    memory_base = (
        instruction.reg_name(memory[0].mem.base).lower()
        if memory[0].mem.base
        else "none"
    )
    if vector_structure:
        if any(not name.startswith("v") for name in names):
            return ()
        import re

        arrangements = re.findall(r"v\d+\.(\d+)([bhsd])", instruction.op_str.lower())
        lane_width = {"b": 1, "h": 2, "s": 4, "d": 8}
        if len(arrangements) != len(names):
            return ()
        sizes = [int(lanes) * lane_width[kind] for lanes, kind in arrangements]
    elif any(not name.startswith(("w", "x", "s", "d", "q")) for name in names):
        return ()
    elif mnemonic.startswith(("ldrb", "ldurb", "ldrsb", "ldursb", "strb", "sturb")):
        sizes = [1] * len(names)
    elif mnemonic.startswith(("ldrh", "ldurh", "ldrsh", "ldursh", "strh", "sturh")):
        sizes = [2] * len(names)
    elif mnemonic.startswith(("ldrsw", "ldursw")):
        sizes = [4] * len(names)
    else:
        sizes = [
            8 if name.startswith(("x", "d")) else 16 if name.startswith("q") else 4
            for name in names
        ]
    if vector_structure:
        sizes = [sum(sizes)]
    return tuple(
        {
            "cache_instruction_offset": int(instruction.address),
            "cache_mnemonic": mnemonic,
            "cache_writeback": bool(getattr(instruction, "writeback", False)),
            "cache_base": memory_base,
            "cache_event_subordinal": ordinal,
            "access_class": access_class,
            "access_size": size,
        }
        for ordinal, size in enumerate(sizes)
    )




def _source_scalar_address(
    *,
    effect: Mapping[str, Any],
    base: str,
    index: str | None,
    memory: Mapping[str, Any],
) -> dict[str, Any] | None:
    """Normalize one exact ARM effective-address equation.

    ARM/Thumb PC-relative literal bases are architectural constants at a
    decoded instruction and therefore do not depend on generated live state.
    """

    displacement = int(memory.get("displacement", 0))
    shift_value = int(memory.get("shift_value", 0))
    shift_type = int(memory.get("shift_type", 0))
    # The current execution address projector implements immediate LSL only.
    # Other ARM shifts must remain outside the unit pool until that projector's
    # backend identity is deliberately advanced.
    if index is not None and shift_value and shift_type != 2:
        return None
    if base == "pc":
        if index is not None:
            return None
        guest_pc = effect.get("guest_pc")
        isa_state = effect.get("isa_state")
        if guest_pc is None or isa_state not in {"arm", "thumb"}:
            return None
        pc = int(str(guest_pc), 0)
        architectural_pc = pc + 8 if isa_state == "arm" else (pc + 4) & ~3
        return {
            "absolute": (architectural_pc + displacement) & 0xFFFF_FFFF,
        }
    if (
        (base not in {"sp", "r13"} and _guest_gpr_index(base) is None)
        or (index is not None and _guest_gpr_index(index) is None)
        or index == base
    ):
        return None
    return {
        "base": base,
        "index": index,
        "displacement": displacement,
        "scale": int(memory.get("scale", 1)),
        "shift_type": shift_type,
        "shift_value": shift_value,
    }




def _guest_gpr_index(name: str) -> int | None:
    normalized = {
        "sb": "r9",
        "sl": "r10",
        "fp": "r11",
        "ip": "r12",
    }.get(name.lower(), name.lower())
    if normalized.startswith("r") and normalized[1:].isdigit():
        index = int(normalized[1:])
        if 0 <= index <= 12:
            return index
    return None




def _fixed_exit_key(
    *, cache: MprojCache, required_exit: dict[str, Any]
) -> MprojDispatchKey | None:
    target_kind = str(required_exit.get("target_kind", ""))
    target_offset = required_exit.get("target_code_offset")
    if target_kind == "validated_fragment_entry":
        indices = required_exit.get("target_fragment_indices") or []
        bindings = required_exit.get("target_binding_indices") or []
        if len(indices) != 1 or len(bindings) != 1:
            return None
        index = int(indices[0])
        if not 0 <= index < len(cache.fragments):
            return None
        fragment = cache.fragments[index]
        if (
            int(bindings[0]) != fragment.bindings_index
            or target_offset != fragment.code_offset_instructions * 4
        ):
            return None
        return MprojDispatchKey.from_guest_id(
            fragment.guest_id, fragment.bindings_index
        )
    if target_kind == "validated_future_entry":
        index = required_exit.get("target_future_index")
        bindings = required_exit.get("target_binding_indices") or []
        if not isinstance(index, int) or not 0 <= index < len(cache.futures):
            return None
        future = cache.futures[index]
        if (
            bindings != [future.bindings_index]
            or target_offset != future.code_offset_instructions * 4
        ):
            return None
        return MprojDispatchKey.from_guest_id(future.guest_id, future.bindings_index)
    return None


def _validated_closure_decisions(
    *,
    cache: MprojCache,
    source_sha256: str,
    runtime_sha256: str,
    graph_id: str,
    report: dict[str, Any],
    records: Iterable[dict[str, Any]],
    owner_fragment_indices: frozenset[int] | None = None,
) -> dict[tuple[str, int], dict[str, Any]]:
    body = {key: value for key, value in report.items() if key != "closure_id"}
    if report.get("closure_id") != stable_digest(body):
        raise MprojCacheError("MPROJ_UNIT_BUILD_CLOSURE: report identity is stale")
    if (
        report.get("backend_version") != MPROJ_STATIC_CLOSURE_BACKEND_VERSION
        or report.get("cache_sha256") != cache.sha256
        or report.get("source_sha256") != source_sha256
        or report.get("runtime_sha256") != runtime_sha256
        or report.get("graph_id") != graph_id
    ):
        raise MprojCacheError("MPROJ_UNIT_BUILD_CLOSURE: artifact identity differs")
    result: dict[tuple[str, int], dict[str, Any]] = {}
    actual: set[tuple[str, int]] = set()
    ids: list[str] = []
    for record in records:
        decision_body = {
            key: value for key, value in record.items() if key != "decision_id"
        }
        decision_id = str(record.get("decision_id", ""))
        if decision_id != stable_digest(decision_body):
            raise MprojCacheError("MPROJ_UNIT_BUILD_CLOSURE: decision is stale")
        identity = (str(record.get("record_kind")), int(record.get("record_index", -1)))
        if identity in actual:
            raise MprojCacheError("MPROJ_UNIT_BUILD_CLOSURE: duplicate decision")
        if (
            record.get("cache_sha256") != cache.sha256
            or record.get("source_sha256") != source_sha256
            or record.get("runtime_sha256") != runtime_sha256
            or record.get("graph_id") != graph_id
        ):
            raise MprojCacheError("MPROJ_UNIT_BUILD_CLOSURE: decision identity differs")
        if bool(record.get("promoted")) != (
            record.get("evidence_tier") == "E2" and not record.get("blockers")
        ):
            raise MprojCacheError("MPROJ_UNIT_BUILD_CLOSURE: decision tier differs")
        actual.add(identity)
        if (
            owner_fragment_indices is None
            or identity[0] == "fragment"
            and identity[1] in owner_fragment_indices
        ):
            result[identity] = record
        ids.append(decision_id)
    expected = {
        *(('fragment', index) for index in sorted(
            value for value in set(cache.fragment_hash_slots) if value != _EMPTY_SLOT
        )),
        *(('future', index) for index in range(len(cache.futures))),
    }
    if (
        len(actual) != int(report.get("records", -1))
        or actual != expected
        or report.get("decision_ids_digest") != stable_digest(ids)
    ):
        raise MprojCacheError("MPROJ_UNIT_BUILD_CLOSURE: accounting differs")
    return result




def _sha256(name: str, value: str) -> None:
    if len(value) != 64:
        raise MprojCacheError(f"MPROJ_UNIT_BUILD_IDENTITY: invalid {name} SHA-256")
    try:
        int(value, 16)
    except ValueError as error:
        raise MprojCacheError(
            f"MPROJ_UNIT_BUILD_IDENTITY: invalid {name} SHA-256"
        ) from error

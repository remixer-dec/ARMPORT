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


MPROJ_VERIFICATION_BUILDER_SCHEMA_VERSION = 6
MPROJ_VERIFICATION_BUILDER_VERSION = (
    "paired-cfg-ordered-memory-fault-contracts-v31-conditional-return-tail"
    "-infeasible-path-certificates"
)
_EMPTY_SLOT = 0xFFFF_FFFF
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
_ENABLE_TYPED_ATOMIC_MEMORY = True


@dataclass(frozen=True, slots=True)
class MprojVerificationUnitRejection:
    owner_record_id: str
    owner_fragment_index: int
    decision_id: str
    reason_code: str
    details: dict[str, Any]
    rejection_id: str

    @classmethod
    def create(
        cls,
        *,
        owner_record_id: str,
        owner_fragment_index: int,
        decision_id: str,
        reason_code: str,
        details: Mapping[str, Any] | None = None,
    ) -> "MprojVerificationUnitRejection":
        if not reason_code.startswith("MPROJ_UNIT_BUILD_"):
            raise MprojCacheError("MPROJ_UNIT_BUILD_REJECTION: invalid reason code")
        body = _rejection_body(
            owner_record_id=owner_record_id,
            owner_fragment_index=owner_fragment_index,
            decision_id=decision_id,
            reason_code=reason_code,
            details=copy.deepcopy(dict(details or {})),
        )
        return cls(
            owner_record_id=owner_record_id,
            owner_fragment_index=owner_fragment_index,
            decision_id=decision_id,
            reason_code=reason_code,
            details=body["details"],
            rejection_id=stable_digest(body),
        )

    def as_record(self) -> dict[str, Any]:
        return {
            **_rejection_body(
                owner_record_id=self.owner_record_id,
                owner_fragment_index=self.owner_fragment_index,
                decision_id=self.decision_id,
                reason_code=self.reason_code,
                details=self.details,
            ),
            "rejection_id": self.rejection_id,
        }

    def validate_identity(self) -> None:
        rebuilt = self.create(
            owner_record_id=self.owner_record_id,
            owner_fragment_index=self.owner_fragment_index,
            decision_id=self.decision_id,
            reason_code=self.reason_code,
            details=self.details,
        )
        if rebuilt.rejection_id != self.rejection_id:
            raise MprojCacheError("MPROJ_UNIT_BUILD_REJECTION: identity is stale")

    @classmethod
    def from_record(
        cls, record: Mapping[str, Any]
    ) -> "MprojVerificationUnitRejection":
        try:
            value = cls.create(
                owner_record_id=str(record["owner_record_id"]),
                owner_fragment_index=int(record["owner_fragment_index"]),
                decision_id=str(record["decision_id"]),
                reason_code=str(record["reason_code"]),
                details=record.get("details") or {},
            )
        except (KeyError, TypeError, ValueError) as error:
            raise MprojCacheError(
                "MPROJ_UNIT_BUILD_REJECTION: invalid record"
            ) from error
        if (
            record.get("schema_version") != MPROJ_VERIFICATION_BUILDER_SCHEMA_VERSION
            or record.get("builder_version") != MPROJ_VERIFICATION_BUILDER_VERSION
            or record.get("rejection_id") != value.rejection_id
        ):
            raise MprojCacheError("MPROJ_UNIT_BUILD_REJECTION: identity is stale")
        return value


@dataclass(frozen=True, slots=True)
class _MprojPreHelperSubfragment:
    """Exact fragment or anchored entry region ending at a runtime boundary."""

    required_exits: tuple[dict[str, Any], ...]
    entry_key: MprojDispatchKey
    entry_anchor: MprojBlockAnchor | None
    source_instructions: tuple[MprojSourceInstruction, ...]
    source_effects: tuple[dict[str, Any], ...]
    cache_start: int
    cache_end: int
    cache_code: bytes
    cache_semantics: dict[str, Any]
    attribution_method: str
    cfg_edge_pairs: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True, slots=True)
class _MprojInternalPredicateJoin:
    """Identity-bound unit end that must never be used as an entry."""

    key: MprojDispatchKey
    cache_code_offset: int
    guard_instruction_offset: int
    contract_id: str

    @classmethod
    def create(
        cls,
        *,
        key: MprojDispatchKey,
        cache_code_offset: int,
        guard_instruction_offset: int,
    ) -> "_MprojInternalPredicateJoin":
        if (
            cache_code_offset <= guard_instruction_offset
            or cache_code_offset % 4
            or guard_instruction_offset % 4
        ):
            raise MprojCacheError(
                "MPROJ_UNIT_BUILD_INTERNAL_PREDICATE_JOIN: invalid boundary"
            )
        body = {
            "method": "inverse_guard_target_source_boundary_v2",
            "boundary_scope": "end_only",
            "key": key.as_record(),
            "cache_code_offset": cache_code_offset,
            "guard_instruction_offset": guard_instruction_offset,
        }
        return cls(
            key=key,
            cache_code_offset=cache_code_offset,
            guard_instruction_offset=guard_instruction_offset,
            contract_id=stable_digest(body),
        )

    def as_record(self) -> dict[str, Any]:
        body = {
            "method": "inverse_guard_target_source_boundary_v2",
            "boundary_scope": "end_only",
            "key": self.key.as_record(),
            "cache_code_offset": self.cache_code_offset,
            "guard_instruction_offset": self.guard_instruction_offset,
        }
        return {**body, "contract_id": self.contract_id}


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


@dataclass(frozen=True, slots=True)
class MprojVerificationUnitConstruction:
    units: tuple[MprojVerificationUnit, ...]
    anchors: tuple[MprojBlockAnchor, ...]
    rejections: tuple[MprojVerificationUnitRejection, ...]
    report: dict[str, Any]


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


def _metadata_unit_delimiters(
    *,
    fragment_start: int,
    entry_key: MprojDispatchKey,
    exact_anchors: Mapping[int, MprojBlockAnchor],
) -> tuple[tuple[int, MprojDispatchKey, MprojBlockAnchor | None], ...]:
    """Keep the first native boundary for each consecutive guest key.

    Mproj emits one fault-point record per lowered native memory event.  An
    ARM LDM/STM can therefore have several consecutive anchors with the same
    guest key.  Treating every record as a unit delimiter truncates the cache
    interval after its first native load/store.  The first anchor is the exact
    entry for that guest instruction; later same-key anchors stay available to
    per-event fault metadata pairing inside the resulting interval.

    Equality includes ISA state and binding identity.  A same-PC anchor with a
    different state or binding is never collapsed.
    """

    delimiters: list[tuple[int, MprojDispatchKey, MprojBlockAnchor | None]] = [
        (fragment_start, entry_key, None)
    ]
    previous_key = entry_key
    for offset, anchor in sorted(exact_anchors.items()):
        if anchor.key == previous_key:
            continue
        delimiters.append((offset, anchor.key, anchor))
        previous_key = anchor.key
    return tuple(delimiters)


def _coalesce_native_predicate_guard_delimiters(
    *,
    delimiters: tuple[tuple[int, MprojDispatchKey, Any], ...],
    fragment_code: bytes,
    fragment_start: int,
    source_instructions: tuple[MprojSourceInstruction, ...],
    instruction_effects: Mapping[
        tuple[int, str, int], Mapping[str, Any]
    ],
    exit_contracts: tuple[MprojExitContract, ...],
) -> tuple[
    tuple[tuple[int, MprojDispatchKey, Any], ...],
    dict[int, dict[str, Any]],
]:
    """Keep one inverse native guard and its complete lowering together.

    Fault metadata anchors individual native memory instructions. A single
    ARM predicate can guard several consecutive source memory instructions,
    while the next exact anchor can follow an unconditional flag/register
    completion suffix. Split at the next guard (or anchor), never inside the
    guarded memory group. Unsupported predicates, joins, suffix effects, and
    cache memory/control remain unchanged and are rejected by admission.
    """

    import capstone

    if len(delimiters) < 2:
        return delimiters, {}
    decoder = capstone.Cs(
        capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN
    )
    decoder.detail = True
    decoded = {
        int(item.address): item
        for item in decoder.disasm(fragment_code, fragment_start)
    }
    source_by_key = {
        (item.guest_pc, item.isa_state): (
            item,
            instruction_effects.get(item.identity),
        )
        for item in source_instructions
    }
    inverse = {
        "eq": "ne", "ne": "eq", "cs": "cc", "cc": "cs",
        "mi": "pl", "pl": "mi", "vs": "vc", "vc": "vs",
        "hi": "ls", "ls": "hi", "ge": "lt", "lt": "ge",
        "gt": "le", "le": "gt",
    }

    def source_memory_condition(
        key: MprojDispatchKey,
    ) -> tuple[MprojSourceInstruction, str] | None:
        pair = source_by_key.get((key.guest_pc, key.isa_state))
        if pair is None or pair[1] is None:
            return None
        events = _source_memory_events(pair[1])
        conditions = {str(item.get("source_condition", "al")) for item in events}
        if not events or len(conditions) != 1 or "al" in conditions:
            return None
        return pair[0], next(iter(conditions))

    def inverse_guard_before(
        offset: int, key: MprojDispatchKey,
    ) -> Any | None:
        source = source_memory_condition(key)
        guard = decoded.get(offset - 4)
        if (
            source is None
            or guard is None
            or guard.mnemonic.lower() not in {
                "b.eq", "b.ne", "b.cs", "b.hs", "b.cc", "b.lo",
                "b.mi", "b.pl", "b.vs", "b.vc", "b.hi", "b.ls",
                "b.ge", "b.lt", "b.gt", "b.le",
            }
            or len(guard.operands) != 1
            or guard.operands[0].type != capstone.CS_OP_IMM
        ):
            return None
        branch_condition = guard.mnemonic.lower().removeprefix("b.")
        branch_condition = {"hs": "cs", "lo": "cc"}.get(
            branch_condition, branch_condition
        )
        return (
            guard
            if inverse.get(source[1]) == branch_condition
            and int(guard.operands[0].imm) > offset
            else None
        )

    def suffix_is_proved(
        *,
        start_key: MprojDispatchKey,
        guarded_source_end: int,
        end_key: MprojDispatchKey,
        condition: str,
        guarded_cache_start: int,
        join_offset: int,
        unit_end: int,
    ) -> tuple[bool, tuple[MprojSourceInstruction, ...]]:
        interval = tuple(
            item
            for item in source_instructions
            if item.isa_state is start_key.isa_state
            and start_key.guest_pc <= item.guest_pc < end_key.guest_pc
        )
        tail_instructions = tuple(
            item for item in interval if item.guest_pc >= guarded_source_end
        )
        tail_effects = tuple(
            instruction_effects.get(item.identity)
            for item in tail_instructions
        )
        if any(item is None for item in tail_effects):
            return False, interval
        seen_unconditional = False
        guarded_tail = []
        unconditional_tail = []
        for effect in tail_effects:
            assert effect is not None
            predicate = _predicated_effect_condition(
                str(effect.get("mnemonic", ""))
            )
            if (
                _source_memory_events(effect)
                or effect.get("control_flow")
                or predicate not in {None, condition}
                or seen_unconditional and predicate is not None
            ):
                return False, interval
            if predicate == condition:
                guarded_tail.append(effect)
            else:
                seen_unconditional = True
                unconditional_tail.append(effect)

        def neutral_cache_slice(start: int, end: int) -> bool:
            if start > end:
                return False
            if start == end:
                return True
            semantics = _decode_a64_semantics(
                fragment_code[
                    start - fragment_start:end - fragment_start
                ],
                start=start,
                code_targets={},
            )
            memory = semantics["memory"]
            return bool(
                semantics["fully_decoded"]
                and not semantics["control_flow"]
                and not semantics["traps"]
                and not any(
                    int(memory[name]) for name in ("read", "write", "unknown")
                )
            )

        guarded_cache = guarded_cache_start < join_offset
        unconditional_cache = join_offset < unit_end
        return (
            bool(
                neutral_cache_slice(guarded_cache_start, join_offset)
                and neutral_cache_slice(join_offset, unit_end)
                and bool(guarded_tail) == guarded_cache
                and bool(unconditional_tail) == unconditional_cache
            ),
            interval,
        )

    result = [delimiters[0]]
    proofs: dict[int, dict[str, Any]] = {}
    position = 1
    while position < len(delimiters):
        access_offset, start_key, start_anchor = delimiters[position]
        source = source_memory_condition(start_key)
        access_instruction = decoded.get(access_offset)
        guard = inverse_guard_before(access_offset, start_key)
        if (
            source is None
            or access_instruction is None
            or not _cache_memory_events(access_instruction)
            or guard is None
            or int(guard.address) < result[-1][0]
        ):
            if result[-1] != delimiters[position]:
                result.append(delimiters[position])
            position += 1
            continue
        source_instruction, condition = source
        target = int(guard.operands[0].imm)
        if target <= access_offset:
            if result[-1] != delimiters[position]:
                result.append(delimiters[position])
            position += 1
            continue

        group_end = position
        last_source = source_instruction
        while group_end < len(delimiters):
            offset, key, _ = delimiters[group_end]
            candidate = source_memory_condition(key)
            native = decoded.get(offset)
            if (
                offset >= target
                or candidate is None
                or candidate[1] != condition
                or native is None
                or not _cache_memory_events(native)
            ):
                break
            last_source = candidate[0]
            group_end += 1
        guarded_source_end = last_source.guest_pc + last_source.size
        endpoint: tuple[int, MprojDispatchKey, Any] | None = None
        endpoint_is_delimiter = False
        endpoint_starts_guard = False
        interval: tuple[MprojSourceInstruction, ...] = ()
        if group_end < len(delimiters):
            candidate = delimiters[group_end]
            candidate_guard = inverse_guard_before(candidate[0], candidate[1])
            endpoint_offset = (
                int(candidate_guard.address)
                if candidate_guard is not None
                else candidate[0]
            )
            suffix_ok, interval = suffix_is_proved(
                start_key=start_key,
                guarded_source_end=guarded_source_end,
                end_key=candidate[1],
                condition=condition,
                guarded_cache_start=(
                    int(decoded[delimiters[group_end - 1][0]].address)
                    + int(decoded[delimiters[group_end - 1][0]].size)
                ),
                join_offset=target,
                unit_end=endpoint_offset,
            )
            if suffix_ok:
                endpoint = (endpoint_offset, candidate[1], candidate[2])
                endpoint_is_delimiter = True
                endpoint_starts_guard = candidate_guard is not None
        else:
            contract = next(
                (
                    item
                    for item in exit_contracts
                    if item.target_code_offset == target
                    and item.key.guest_pc == guarded_source_end
                    and item.key.isa_state is start_key.isa_state
                    and item.key.bindings_index == start_key.bindings_index
                ),
                None,
            )
            if contract is not None:
                endpoint = (target, contract.key, contract)
                interval = tuple(
                    item
                    for item in source_instructions
                    if item.isa_state is start_key.isa_state
                    and start_key.guest_pc <= item.guest_pc < contract.key.guest_pc
                )
        last_native = decoded[delimiters[group_end - 1][0]]
        next_source = source_by_key.get(
            (guarded_source_end, start_key.isa_state)
        )
        next_effect = next_source[1] if next_source is not None else None
        next_predicate = (
            _predicated_effect_condition(
                str(next_effect.get("mnemonic", "")).lower()
            )
            if next_effect is not None
            else None
        )
        if (
            endpoint is None
            and (
                group_end == len(delimiters)
                or next_effect is not None and next_predicate is None
            )
            and target == int(last_native.address) + int(last_native.size)
            and (guarded_source_end, start_key.isa_state) in source_by_key
        ):
            join_key = MprojDispatchKey(
                guest_pc=guarded_source_end,
                isa_state=start_key.isa_state,
                bindings_index=start_key.bindings_index,
            )
            join = _MprojInternalPredicateJoin.create(
                key=join_key,
                cache_code_offset=target,
                guard_instruction_offset=int(guard.address),
            )
            endpoint = (target, join_key, join)
            interval = tuple(
                item
                for item in source_instructions
                if item.isa_state is start_key.isa_state
                and start_key.guest_pc <= item.guest_pc < guarded_source_end
            )
        group_keys = {
            delimiters[index][1].guest_pc
            for index in range(position, group_end)
        }
        interval_memory_keys = {
            item.guest_pc
            for item in interval
            if (
                effect := instruction_effects.get(item.identity)
            ) is not None
            and _source_memory_events(effect)
        }
        if (
            endpoint is None
            or target < int(decoded[delimiters[group_end - 1][0]].address)
            + int(decoded[delimiters[group_end - 1][0]].size)
            or interval_memory_keys != group_keys
        ):
            if result[-1] != delimiters[position]:
                result.append(delimiters[position])
            position += 1
            continue
        guard_offset = int(guard.address)
        start = (guard_offset, start_key, start_anchor)
        if result[-1][0] != guard_offset:
            result.append(start)
        elif result[-1] != start:
            if result[-1] != delimiters[position]:
                result.append(delimiters[position])
            position += 1
            continue
        if result[-1] != endpoint:
            result.append(endpoint)
        proofs[guard_offset] = {
            "method": "immediate_inverse_guard_complete_memory_group_join_v2",
            "anchor_cache_offset": access_offset,
            "guard_instruction_offset": guard_offset,
            "target_code_offset": target,
            "unit_exit_offset": endpoint[0],
            "source_condition": condition,
            "source_instruction_count": len(interval),
            "guarded_source_instruction_count": len(group_keys),
            "end_boundary_scope": (
                "end_only"
                if isinstance(endpoint[2], _MprojInternalPredicateJoin)
                else "materializable_or_declared"
            ),
        }
        position = (
            group_end
            if endpoint_is_delimiter and endpoint_starts_guard
            else group_end + (1 if endpoint_is_delimiter else 0)
        )
    return tuple(result), proofs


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


def _coalesce_exclusive_monitor_delimiters(
    *,
    delimiters: tuple[
        tuple[int, MprojDispatchKey, MprojBlockAnchor | None], ...
    ],
    source_instructions: tuple[MprojSourceInstruction, ...],
    instruction_effects: Mapping[
        tuple[int, str, int], Mapping[str, Any]
    ],
) -> tuple[tuple[int, MprojDispatchKey, MprojBlockAnchor | None], ...]:
    """Keep LDREX/STREX semantics in one independently entered unit.

    Fault metadata normally places an exact anchor at both exclusive memory
    operations.  Splitting at the STREX anchor loses the monitor established
    by the preceding LDREX and can only prove the read half.  Remove that one
    internal delimiter when the complete source slice, from the previous
    exact entry through the store-exclusive, contains a well-formed monitor
    sequence.  The following anchor remains the exact exit and all individual
    fault metadata remains available to the ordered event contract.

    This is semantic and corpus-independent: an unmatched store-exclusive,
    an intervening write, an ISA/binding transition, or a missing following
    endpoint remains split and therefore fails closed.
    """

    if len(delimiters) < 3:
        return delimiters
    result = [delimiters[0]]
    for position in range(1, len(delimiters) - 1):
        current = delimiters[position]
        previous = result[-1]
        _, start_key, _ = previous
        _, current_key, _ = current
        if (
            start_key.isa_state is not current_key.isa_state
            or start_key.bindings_index != current_key.bindings_index
            or current_key.guest_pc <= start_key.guest_pc
        ):
            result.append(current)
            continue
        interval_effects = []
        current_events: list[dict[str, Any]] = []
        for instruction in source_instructions:
            if instruction.isa_state is not start_key.isa_state:
                continue
            if not start_key.guest_pc <= instruction.guest_pc <= current_key.guest_pc:
                continue
            effect = instruction_effects.get(instruction.identity)
            if effect is None:
                interval_effects = []
                break
            events = _source_memory_events(effect)
            interval_effects.extend(events)
            if instruction.guest_pc == current_key.guest_pc:
                current_events.extend(events)
        kinds = [str(item.get("semantic_kind", "ordinary")) for item in interval_effects]
        if (
            any(item.get("semantic_kind") == "exclusive-write" for item in current_events)
            and "exclusive-read" in kinds
            and "exclusive-write" in kinds
            and _complete_exclusive_monitor_sequence(interval_effects)
        ):
            continue
        result.append(current)
    result.append(delimiters[-1])
    return tuple(result)


def _complete_exclusive_monitor_sequence(events: list[dict[str, Any]]) -> bool:
    """Require every store-exclusive to consume a live in-slice monitor."""

    monitor_live = False
    saw_pair = False
    for event in events:
        kind = event.get("semantic_kind", "ordinary")
        if kind == "exclusive-read":
            monitor_live = True
        elif kind == "exclusive-write":
            if not monitor_live:
                return False
            monitor_live = False
            saw_pair = True
        elif monitor_live and event.get("access_class") in {"write", "read_write"}:
            return False
    return saw_pair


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


def _source_event_is_immutable_literal(event: Mapping[str, Any]) -> bool:
    address = event.get("source_address")
    return (
        event.get("access_class") == "read"
        and isinstance(address, Mapping)
        and isinstance(address.get("absolute"), int)
    )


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


def _key_from_record(record: Mapping[str, Any]) -> MprojDispatchKey:
    return MprojDispatchKey.create(
        guest_pc=int(str(record["guest_pc"]), 0),
        isa_state=str(record["isa_state"]),
        bindings_index=int(record["bindings_index"]),
    )


def _rejection_body(**values: Any) -> dict[str, Any]:
    return {
        "schema_version": MPROJ_VERIFICATION_BUILDER_SCHEMA_VERSION,
        "builder_version": MPROJ_VERIFICATION_BUILDER_VERSION,
        "owner_record_id": values["owner_record_id"],
        "owner_fragment_index": values["owner_fragment_index"],
        "decision_id": values["decision_id"],
        "reason_code": values["reason_code"],
        "details": copy.deepcopy(values["details"]),
    }


def _sha256(name: str, value: str) -> None:
    if len(value) != 64:
        raise MprojCacheError(f"MPROJ_UNIT_BUILD_IDENTITY: invalid {name} SHA-256")
    try:
        int(value, 16)
    except ValueError as error:
        raise MprojCacheError(
            f"MPROJ_UNIT_BUILD_IDENTITY: invalid {name} SHA-256"
        ) from error

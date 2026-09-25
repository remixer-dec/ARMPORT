from __future__ import annotations

from armport.io import stable_digest
from armport.mproj_dispatcher import MprojDispatchKey, MprojIsaState
from armport.mproj_exit_automaton import MprojPairedExitAutomaton
from armport.mproj_verification_ir import (
    MprojCutpoint,
    MprojCutpointKind,
    MprojCutpointSide,
    MprojPairedExit,
    MprojSourceInstruction,
    MprojVerificationUnit,
    MprojVerificationUnitEvidence,
)


_UNIT_LIVE_STATE = (
    "r0-r14",
    "cpsr",
    "fpscr",
    "vector_image",
    "guest_stack",
    "bounded_memory",
    "thread_state",
)


def _proof(**values):
    return {**values, "proof_digest": stable_digest(values)}


def _verification_unit(
    *,
    source_pc: int,
    cache_start: int,
    exit_pc: int,
    successor_unit_ids=(),
    paired_exit_count: int = 1,
    cache_sha256: str = "a" * 64,
    source_sha256: str = "b" * 64,
    runtime_sha256: str = "c" * 64,
    owner_record_id: str = "d" * 64,
    owner_fragment_index: int = 0,
    exit_bindings_index: int = 0,
    cache_size: int = 4,
    cache_exit_offset: int | None = None,
    cache_exit_boundary_contract_id: str | None = None,
    normalized_effects=None,
    pairing_method: str = "guest_pc_metadata_and_normalized_effects",
    exit_kind: MprojCutpointKind = MprojCutpointKind.FRAGMENT_EXIT,
    memory_accesses=(),
) -> MprojVerificationUnit:
    entry_key = MprojDispatchKey(source_pc, MprojIsaState.ARM, 0)
    entry_cutpoints = tuple(
        MprojCutpoint.create(
            side=side,
            kind=MprojCutpointKind.UNIT_ENTRY,
            key=entry_key,
            live_state=_UNIT_LIVE_STATE,
            cache_code_offset=(
                cache_start if side is MprojCutpointSide.CACHE else None
            ),
        )
        for side in (MprojCutpointSide.CACHE, MprojCutpointSide.SOURCE)
    )
    paired_exits = []
    for ordinal in range(paired_exit_count):
        edge_id = stable_digest({"edge": cache_start, "ordinal": ordinal})
        exit_key = MprojDispatchKey(
            exit_pc + ordinal * 4,
            MprojIsaState.ARM,
            exit_bindings_index,
        )
        cache_cutpoint = MprojCutpoint.create(
            side=MprojCutpointSide.CACHE,
            kind=exit_kind,
            key=exit_key,
            live_state=_UNIT_LIVE_STATE,
            edge_id=edge_id,
            boundary_contract_id=cache_exit_boundary_contract_id,
            cache_code_offset=(
                cache_start + cache_size
                if cache_exit_offset is None
                else cache_exit_offset
            ),
        )
        source_cutpoint = MprojCutpoint.create(
            side=MprojCutpointSide.SOURCE,
            kind=exit_kind,
            key=exit_key,
            live_state=_UNIT_LIVE_STATE,
            edge_id=edge_id,
        )
        paired_exits.append(
            MprojPairedExit.create(
                exit_kind=exit_kind,
                cache_cutpoint=cache_cutpoint,
                source_cutpoints=(source_cutpoint,),
                successor_unit_ids=successor_unit_ids if ordinal == 0 else (),
            )
        )
    for access in memory_accesses:
        fault_id = str(access["fault_id"])
        fault_key = MprojDispatchKey(
            int(str(access["source_guest_pc"]), 0),
            MprojIsaState.ARM,
            0,
        )
        fault_cache = MprojCutpoint.create(
            side=MprojCutpointSide.CACHE,
            kind=MprojCutpointKind.FAULT_RESTART,
            key=fault_key,
            live_state=_UNIT_LIVE_STATE,
            edge_id=fault_id,
            cache_code_offset=int(access["cache_instruction_offset"]),
        )
        fault_source = MprojCutpoint.create(
            side=MprojCutpointSide.SOURCE,
            kind=MprojCutpointKind.FAULT_RESTART,
            key=fault_key,
            live_state=_UNIT_LIVE_STATE,
            edge_id=fault_id,
        )
        paired_exits.append(
            MprojPairedExit.create(
                exit_kind=MprojCutpointKind.FAULT_RESTART,
                cache_cutpoint=fault_cache,
                source_cutpoints=(fault_source,),
            )
        )
    return MprojVerificationUnit.create(
        cache_sha256=cache_sha256,
        source_sha256=source_sha256,
        runtime_sha256=runtime_sha256,
        binding_profile_id="e" * 64,
        owner_record_id=owner_record_id,
        owner_fragment_index=owner_fragment_index,
        cache_start=cache_start,
        cache_end=cache_start + cache_size,
        source_instructions=(
            MprojSourceInstruction(source_pc, MprojIsaState.ARM, 4),
        ),
        entry_cutpoints=entry_cutpoints,
        paired_exits=paired_exits,
        live_in=_UNIT_LIVE_STATE,
        normalized_effects=(
            ({"kind": "fixture_effect", "ordinal": cache_start},)
            if normalized_effects is None
            else normalized_effects
        ),
        memory_accesses=memory_accesses,
        required_fault_ids=tuple(
            str(access["fault_id"]) for access in memory_accesses
        ),
        dominance_proof=_proof(
            entry_dominates_all_source_pcs=True,
            exits_postdominate_credited_paths=True,
            sibling_units_disjoint_by_predicate=True,
            method="fixture_cfg",
        ),
        pairing_proof=_proof(
            method=pairing_method,
            candidate_pairs=1,
            address_proximity_only=False,
        ),
    )


def _unit_evidence(unit: MprojVerificationUnit, *, promoted: bool = True):
    mutations = {
        name: stable_digest({"mutation": name, "unit": unit.unit_id})
        for name in (
            "cutpoint",
            "source_pc_set",
            "live_in",
            "dominance",
            "comparator",
        )
    }
    return MprojVerificationUnitEvidence.create(
        campaign_id="f" * 64,
        backend_id="9" * 64,
        differential_contract_id="8" * 64,
        exit_automaton_id=MprojPairedExitAutomaton(unit).automaton_id,
        unit_id=unit.unit_id,
        passing_witness_ids=(stable_digest({"witness": unit.unit_id}),),
        satisfied_obligation_ids=unit.required_obligation_ids,
        negative_mutation_ids=mutations,
        claimed_promoted=promoted,
    )

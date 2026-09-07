from __future__ import annotations

import copy
import hashlib
import platform
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from armport.io import (
    CanonicalJsonlSpool,
    read_jsonl,
    sha256_file,
    stable_digest,
    write_gzip_jsonl,
)
from armport.mproj_block_anchors import (
    MPROJ_BLOCK_ANCHOR_LIVE_STATE,
    MprojBlockAnchor,
    mproj_unit_entry_anchor_claim_matches,
)
from armport.extract import scan_elf
from armport.mproj_bridge import (
    MprojBindingProfile,
    MprojCache,
    MprojCacheError,
    MprojFragment,
    MprojFuture,
    parse_mproj_cache,
    run_mproj_pretranslator,
)
from armport.mproj_bindings import (
    MprojVectorView,
    binding_decoder_manifest,
    collect_mproj_binding_offset_evidence,
    decode_all_mproj_binding_profiles,
    decode_mproj_binding_profile,
)
from armport.mproj_campaign import (
    MprojGeneratedStateRecipe,
    _key_from_record,
    _materialize_fault_scenario_state,
    _required_fault_outcomes,
    _select_fault_scenario_materialization,
    generate_mproj_state_recipes,
    mproj_state_recipe_from_record,
    materialize_mproj_generated_state,
    merge_mproj_differential_campaigns,
    run_mproj_differential_campaign,
    run_mproj_verification_unit_case,
    _validate_fault_observation,
)
from armport.mproj_fault_scenarios import (
    MprojFaultScenario,
    build_mproj_fault_scenarios,
)
from armport.mproj_dispatcher import (
    MprojDispatchError,
    MprojDispatchKey,
    MprojDispatcher,
    MprojExecutionKind,
    MprojFallbackTarget,
    MprojIsaState,
)
from armport.mproj_differential import (
    MprojDifferentialArchitecture,
    MprojDifferentialHarness,
    MprojDifferentialObservation,
    boundary_state_from_record,
    minimize_mproj_differential_failure,
    observation_from_emulator_run,
)
from armport.mproj_address_equations import source_entry_address_equation
from armport.mproj_memory_events import predicated_memory_outcomes
from armport.mproj_emulator import (
    GUEST_DATA_BASE,
    GUEST_REGION_SIZE,
    GUEST_STACK_BASE,
    MprojConcreteMemoryRegion,
    MprojConcreteState,
    MprojUnicornBoundaryRunner,
    _architectural_unit_fault_address,
    _cache_nzcv_after_fp_shadow_write,
    _load_elf_regions,
    _materialize_cache_paired_access_address,
    _materialize_cache_unit_vector_live_ins,
    _pair_cache_integer_flag_effects,
    _project_arm32_integer_nzcv,
    _project_arm32_q_ge_unit,
    _project_arm32_sel_unit,
    _paired_fault_adjustment_required,
    _guest_q_contract_for_unit,
    _readonly_runtime_slot_offsets_for_unit,
    _source_fault_has_explicit_memory_operand,
    _source_predicated_effects_by_pc,
    _source_predicated_instruction_trace_record,
    _source_fp_compare_transfer_index,
    _unpaired_trailing_gpr_definition,
    _validate_native_memory_guard,
    _validate_entry_load_materializations,
    _validate_entry_register_materializations,
    _validate_fp_transfer_cache_shape,
    mproj_cpsr_with_ge,
    mproj_cpsr_with_q,
)
from armport.mproj_flag_ownership import (
    MPROJ_FP_FLAG_OWNERSHIP_VERSION,
    source_fp_compare_transfer_plan,
)
from armport.mproj_fp_semantics import normalize_mproj_fp_mnemonic
from armport.mproj_execution_cache import (
    MprojExecutionCache,
    MprojExecutionCacheKey,
)
from armport.mproj_cfg import (
    MprojDirectedPathRecipe,
    _register_is_scalar_f32_integer_result,
    build_directed_path_recipes,
    build_cache_cfg_region,
    build_source_cfg_region,
    normalized_cfg_effect_digest,
    pair_cfg_regions,
    pair_state_bound_return_cfg_regions,
    source_control_descriptor,
    source_path_infeasibility_certificates,
    source_control_flow_region,
)
from armport.mproj_exit_automaton import MprojPairedExitAutomaton
from armport.mproj_fragment_ir import (
    build_mproj_fragment_graph,
    measure_mproj_source_coverage,
)
from armport.mproj_verification_ir import (
    MprojCutpoint,
    MprojCutpointKind,
    MprojCutpointSide,
    MprojPairedExit,
    MprojSourceInstruction,
    MprojVerificationUnit,
    MprojVerificationUnitEvidence,
    mproj_verification_unit_manifest,
    measure_mproj_verification_unit_exact_pc_gate,
    validate_mproj_accepted_verification_unit_evidence,
    validate_mproj_verification_unit_evidence,
)
from armport.mproj_verification_builder import (
    MprojVerificationUnitRejection,
    _analyze_ordered_memory_access_contracts,
    _build_general_cfg_whole_fragment_unit,
    _cache_control_flow_region,
    _coalesce_exclusive_monitor_delimiters,
    _coalesce_native_predicate_guard_delimiters,
    _coalesce_owned_predicate_guard_regions,
    _coalesce_terminal_predicate_control_region,
    _entry_to_helper_subfragments,
    _metadata_unit_delimiters,
    _ordered_memory_access_contracts,
    _owned_metadata_predicate_guards,
    _pair_metadata_cfg_exit_boundaries,
    _paired_fault_metadata,
    _relevant_state_obligations,
    _recover_entry_to_first_direct_call,
    _single_memory_access_contract,
    _source_entry_address_equation,
    _source_control_flow_region,
    _source_memory_is_immutable_literal_only,
    _typed_memory_access_descriptors,
    _unit_anchor_ids,
    build_mproj_verification_units,
    validate_mproj_verification_unit_construction,
)
from armport.mproj_unit_campaign import (
    MprojVerificationUnitMutationProof,
    MprojVerificationUnitWitness,
    _directed_loaded_compare_accepts_value,
    _fault_reachability_recipe,
    _materialize_bounded_stack_state,
    _materialize_directed_fault_state,
    _materialize_directed_path_state,
    _materialize_memory_access_state,
    _materialize_matching_runtime_fault_page,
    _relaxable_directed_fault_address_overrides,
    _materialize_state_bound_return_state,
    _materialize_unit_campaign_state,
    _plan_entry_load_values,
    _deterministic_guest_sp_delta,
    _retarget_predicated_source_to_cache_branch,
    aggregate_mproj_verification_unit_campaign,
    assemble_mproj_verification_unit_campaign,
    execute_mproj_verification_unit_campaign,
    mproj_verification_unit_execution_record,
    validate_mproj_verification_unit_campaign,
    _witness_body,
)
from armport.mproj_unit_campaign_stream import (
    assemble_mproj_verification_unit_campaign_streaming,
)
from armport.mproj_memory_events import (
    _pair_or_coalesce_memory_events,
    analyze_ordered_memory_access_contracts,
    arm_condition_holds,
    cache_memory_events,
    source_memory_events,
)
from armport.mproj_fault_metadata import (
    MprojDecodedMetadataEvent,
    analyze_mproj_fault_metadata,
    decode_mproj_metadata_stream,
)
from armport.mproj_static_closure import analyze_mproj_static_closure
from armport.mproj_source_ownership import (
    MprojOwnershipRejection,
    MprojSourceOwnershipIndex,
    MprojSourceOwnershipProof,
)
from armport.mproj_runtime_contracts import (
    build_immutable_literal_contracts,
    MprojImmutableLiteralContract,
    MprojExitContract,
    MprojHelperEntryContract,
    MprojRuntimeContractRegistry,
    MprojRuntimeRegisterContract,
    MprojRuntimeSlotContract,
    build_mproj_exit_contract,
    build_mproj_readonly_runtime_slot_records,
)
from armport.mproj_runtime import (
    ORACLE_STDOUT,
    establish_mproj_runtime_baseline,
    read_cache_name,
    write_mproj_runtime_oracle,
)
from armport.mproj_runtime_state import (
    MprojBoundaryState,
    MprojExitReason,
    MprojGuestStack,
    MprojMemoryRegionState,
    MprojRuntimeStateContract,
    MprojThreadState,
)
from armport.mproj_selection import greedy_marginal_selection
from armport.mproj_selection import (
    _decision_stratum_components,
    _normalize_selection_stratum,
)
from armport.mproj_unit_sharding import plan_mproj_unit_shards
from armport.mproj_unit_prioritization import (
    admit_mproj_fp_semantics_units,
    admit_mproj_pathwise_fp_transfer_units,
    admit_mproj_pre_helper_units,
    admit_mproj_single_fp_transfer_units,
    prioritize_mproj_verification_units,
)
from armport.mproj_semantic_repair import (
    build_mproj_executable_integer_flag_step_repair,
    build_mproj_executable_nzcv_repair,
    mproj_semantic_repair_manifest,
    plan_mproj_nzcv_repair,
)
from tools.mproj_differential_campaign import _timed_progress_update
from .helpers import write_arm_elf
from .test_milestone_k import _write_portable_cache


PROJECT_ROOT = Path(__file__).resolve().parents[1]
RUNTIME = PROJECT_ROOT / "mproj/integration-package/linux/files/mproj_translator"
PRETRANSLATOR = (
    PROJECT_ROOT / "mproj/integration-package/linux/files/mproj_pretranslator"
)
CACHE_NAME = PROJECT_ROOT / "cachename.txt"
REAL_CACHES = (
    PROJECT_ROOT
    / "armport-workspace/runs/milestone-t-mproj-state-20260809/libfmodex.so/mproj-cache/libfmodex.so.mproj",
    PROJECT_ROOT
    / "armport-workspace/runs/milestone-t-mproj-state-20260809/libMBExpMobile.so/mproj-cache/libMBExpMobile.so.mproj",
)
REAL_SOURCES = (
    PROJECT_ROOT
    / "armport-workspace/runs/milestone-t-apk-20260801/source-libraries/armeabi-v7a/libfmodex.so",
    PROJECT_ROOT
    / "armport-workspace/runs/milestone-t-apk-20260801/source-libraries/armeabi-v7a/libMBExpMobile.so",
)
_VECTOR_PATTERNS_FOR_TEST = {
    "zero",
    "signed_zero",
    "infinity",
    "nan",
    "denormal",
    "lane",
    "random",
}


def _cache() -> MprojCache:
    fragments = (
        MprojFragment(0x1000, 0, 1, 0, 0, code=b"\x00" * 4),
        MprojFragment(0x1001, 1, 1, 1, 0, code=b"\x01" * 4),
    )
    return MprojCache(
        path=Path("fixture.cache"),
        sha256="a" * 64,
        size=8,
        signature_version=3,
        source_inode=0,
        source_device=0,
        source_mtime_seconds=0,
        source_mtime_nanoseconds=0,
        source_size=0,
        source_mapping_base=0,
        source_mapping_size=0,
        recorded_source_path="fixture",
        fragment_hash_slots=(0, 1),
        fragments=fragments,
        futures=(MprojFuture(0x2000, 0, 2),),
        binding_profiles=(
            MprojBindingProfile(b"\x00" * 48),
            MprojBindingProfile(b"\x01" * 48),
        ),
        metadata_size=0,
        code_offset=0,
        code_size=8,
        code_image_size=12,
        code=b"\x00" * 8,
        code_image=b"\x00" * 12,
        source_signature_kind="filesystem_identity",
        source_signature_offset=0,
        source_signature_size=0,
        source_crc32=None,
        source_build_id="",
        producer_build_id="b" * 40,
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


class MilestoneRTests(unittest.TestCase):
    def test_metadata_anchor_materializes_internal_unit_entry(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "internal.o"
            cache_path = root / "internal.mproj"
            write_arm_elf(source)
            _write_portable_cache(cache_path, source)
            parsed = parse_mproj_cache(cache_path)
            raw_profile = bytearray(48)
            raw_profile[32:36] = (1).to_bytes(4, "little")
            add = bytes.fromhex("00040011")
            branch = bytes.fromhex("01000014")
            native_return = bytes.fromhex("c0035fd6")
            first = replace(
                parsed.fragments[0],
                bindings_index=0,
                code_offset_instructions=1,
                metadata_owner_index=0,
                metadata=b"\0",
                code=add + add + branch,
            )
            second = replace(
                parsed.fragments[0],
                guest_id=4,
                bindings_index=1,
                code_offset_instructions=4,
                code=native_return,
            )
            image = bytes(4) + first.code + second.code
            cache = replace(
                parsed,
                fragment_hash_slots=(0, 1),
                fragments=(first, second),
                binding_profiles=(
                    MprojBindingProfile(bytes(raw_profile)),
                    MprojBindingProfile(bytes(raw_profile)),
                ),
                code_size=len(image),
                code_image_size=len(image),
                code=image,
                code_image=image,
            )
            runner = MprojUnicornBoundaryRunner(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
            )
            owner_record_id = "d" * 64
            anchor = MprojBlockAnchor.create(
                cache_sha256=cache.sha256,
                source_sha256=runner.source_sha256,
                runtime_sha256=runner.runtime_sha256,
                owner_record_id=owner_record_id,
                owner_fragment_index=0,
                key=MprojDispatchKey(0, MprojIsaState.ARM, 0),
                cache_code_offset=8,
                cache_instruction_sha256=hashlib.sha256(add).hexdigest(),
                metadata_owner_fragment_index=int(first.metadata_owner_index),
                metadata_sha256=hashlib.sha256(first.metadata).hexdigest(),
                metadata_event_id=stable_digest({"synthetic_metadata_event": 8}),
                metadata_event_kind="return_target",
                metadata_return_state=bytes(raw_profile[:34]),
                entry_binding_profile=bytes(raw_profile),
                guest_pc_bookkeeping=runner._entry_pc_bookkeeping(0),
            )
            entry_key = anchor.key
            entries = tuple(
                MprojCutpoint.create(
                    side=side,
                    kind=MprojCutpointKind.UNIT_ENTRY,
                    key=entry_key,
                    live_state=MPROJ_BLOCK_ANCHOR_LIVE_STATE,
                    entry_anchor_id=anchor.anchor_id,
                    cache_code_offset=8 if side is MprojCutpointSide.CACHE else None,
                )
                for side in (MprojCutpointSide.CACHE, MprojCutpointSide.SOURCE)
            )
            exit_key = MprojDispatchKey(4, MprojIsaState.ARM, 1)
            edge_id = stable_digest({"internal_exit": 16})
            cache_exit = MprojCutpoint.create(
                side=MprojCutpointSide.CACHE,
                kind=MprojCutpointKind.FRAGMENT_EXIT,
                key=exit_key,
                live_state=MPROJ_BLOCK_ANCHOR_LIVE_STATE,
                edge_id=edge_id,
                cache_code_offset=16,
            )
            source_exit = MprojCutpoint.create(
                side=MprojCutpointSide.SOURCE,
                kind=MprojCutpointKind.FRAGMENT_EXIT,
                key=exit_key,
                live_state=MPROJ_BLOCK_ANCHOR_LIVE_STATE,
                edge_id=edge_id,
            )
            unit = MprojVerificationUnit.create(
                cache_sha256=cache.sha256,
                source_sha256=runner.source_sha256,
                runtime_sha256=runner.runtime_sha256,
                binding_profile_id=anchor.binding_profile_id,
                owner_record_id=owner_record_id,
                owner_fragment_index=0,
                cache_start=8,
                cache_end=16,
                source_instructions=(
                    MprojSourceInstruction(0, MprojIsaState.ARM, 4),
                ),
                entry_cutpoints=entries,
                paired_exits=(
                    MprojPairedExit.create(
                        exit_kind=MprojCutpointKind.FRAGMENT_EXIT,
                        cache_cutpoint=cache_exit,
                        source_cutpoints=(source_exit,),
                    ),
                ),
                live_in=MPROJ_BLOCK_ANCHOR_LIVE_STATE,
                dominance_proof=_proof(
                    entry_dominates_all_source_pcs=True,
                    exits_postdominate_credited_paths=True,
                    sibling_units_disjoint_by_predicate=True,
                    method="fixture_internal_cfg",
                ),
                pairing_proof=_proof(
                    method="guest_pc_metadata_and_normalized_effects",
                    candidate_pairs=1,
                    address_proximity_only=False,
                ),
            )
            execution = run_mproj_verification_unit_case(
                runner=runner,
                unit=unit,
                entry_anchor=anchor,
                state=self._concrete_state(entry_key, r0=41, guest_lr=0x2000),
                deterministic_seed=83,
            )

        self.assertTrue(execution.differential_result.passed)
        self.assertEqual(execution.cache_run.trace[0], 4)
        self.assertEqual(MprojBlockAnchor.from_record(anchor.as_record()), anchor)
        stale_anchor = anchor.as_record()
        stale_anchor["cache_code_offset"] = 12
        with self.assertRaisesRegex(MprojCacheError, "anchor record is stale"):
            MprojBlockAnchor.from_record(stale_anchor)
        with self.assertRaisesRegex(MprojCacheError, "anchor is missing"):
            run_mproj_verification_unit_case(
                runner=runner,
                unit=unit,
                state=self._concrete_state(entry_key, r0=41, guest_lr=0x2000),
                deterministic_seed=83,
            )

    def test_verification_unit_identity_obligations_and_overlap_union(self) -> None:
        first = _verification_unit(source_pc=0x1000, cache_start=0, exit_pc=0x1004)
        overlapping = _verification_unit(
            source_pc=0x1000, cache_start=4, exit_pc=0x1008
        )
        manifest = mproj_verification_unit_manifest((first, overlapping))
        promoted = validate_mproj_verification_unit_evidence(
            units=(first, overlapping),
            evidence=(_unit_evidence(first), _unit_evidence(overlapping)),
        )

        self.assertEqual(manifest["units"], 2)
        self.assertEqual(manifest["unique_source_instructions"], 1)
        self.assertEqual(set(promoted), {first.unit_id, overlapping.unit_id})
        self.assertEqual(MprojVerificationUnit.from_record(first.as_record()), first)
        first_evidence = _unit_evidence(first)
        self.assertEqual(
            MprojVerificationUnitEvidence.from_record(first_evidence.as_record()),
            first_evidence,
        )
        mutated_records = []
        cutpoint_mutation = first.as_record()
        cutpoint_mutation["entry_cutpoints"][0]["cutpoint_id"] = "0" * 64
        mutated_records.append(cutpoint_mutation)
        source_mutation = first.as_record()
        source_mutation["source_instructions"][0]["guest_pc"] = "0x1004"
        mutated_records.append(source_mutation)
        live_in_mutation = first.as_record()
        live_in_mutation["live_in"].append("opaque_private_state")
        mutated_records.append(live_in_mutation)
        dominance_mutation = first.as_record()
        dominance_mutation["dominance_proof"][
            "sibling_units_disjoint_by_predicate"
        ] = False
        mutated_records.append(dominance_mutation)
        for record in mutated_records:
            with self.assertRaises(MprojCacheError):
                MprojVerificationUnit.from_record(record)
        mutated = replace(
            first,
            source_instructions=(
                MprojSourceInstruction(0x1004, MprojIsaState.ARM, 4),
            ),
        )
        with self.assertRaisesRegex(MprojCacheError, "UNIT_IDENTITY"):
            mutated.validate_identity()

        incomplete = MprojVerificationUnitEvidence.create(
            campaign_id="f" * 64,
            backend_id="9" * 64,
            differential_contract_id="8" * 64,
            exit_automaton_id=MprojPairedExitAutomaton(first).automaton_id,
            unit_id=first.unit_id,
            passing_witness_ids=("1" * 64,),
            satisfied_obligation_ids=first.required_obligation_ids[:-1],
            negative_mutation_ids=_unit_evidence(first).negative_mutation_ids,
            claimed_promoted=True,
        )
        with self.assertRaisesRegex(MprojCacheError, "incomplete proof"):
            validate_mproj_verification_unit_evidence(
                units=(first,), evidence=(incomplete,)
            )

    def test_accepted_evidence_allows_valid_independent_campaigns(self) -> None:
        first = _verification_unit(source_pc=0x1000, cache_start=0, exit_pc=0x1004)
        second = _verification_unit(source_pc=0x1004, cache_start=4, exit_pc=0x1008)
        first_evidence = _unit_evidence(first)
        ordinary_second = _unit_evidence(second)
        second_evidence = MprojVerificationUnitEvidence.create(
            campaign_id="e" * 64,
            backend_id="7" * 64,
            differential_contract_id="6" * 64,
            exit_automaton_id=ordinary_second.exit_automaton_id,
            unit_id=ordinary_second.unit_id,
            passing_witness_ids=ordinary_second.passing_witness_ids,
            satisfied_obligation_ids=ordinary_second.satisfied_obligation_ids,
            negative_mutation_ids=ordinary_second.negative_mutation_ids,
            claimed_promoted=True,
        )

        with self.assertRaisesRegex(MprojCacheError, "mixed evidence identities"):
            validate_mproj_verification_unit_evidence(
                units=(first, second),
                evidence=(first_evidence, second_evidence),
            )
        promoted = validate_mproj_accepted_verification_unit_evidence(
            units=(first, second),
            evidence=(first_evidence, second_evidence),
        )
        self.assertEqual(set(promoted), {first.unit_id, second.unit_id})

        stale = MprojVerificationUnitEvidence.create(
            campaign_id=second_evidence.campaign_id,
            backend_id=second_evidence.backend_id,
            differential_contract_id=second_evidence.differential_contract_id,
            exit_automaton_id="0" * 64,
            unit_id=second_evidence.unit_id,
            passing_witness_ids=second_evidence.passing_witness_ids,
            satisfied_obligation_ids=second_evidence.satisfied_obligation_ids,
            negative_mutation_ids=second_evidence.negative_mutation_ids,
            claimed_promoted=True,
        )
        with self.assertRaisesRegex(MprojCacheError, "exit automaton identity is stale"):
            validate_mproj_accepted_verification_unit_evidence(
                units=(first, second),
                evidence=(first_evidence, stale),
            )

    def test_verification_unit_failed_predecessor_blocks_only_dependent_unit(self) -> None:
        successor = _verification_unit(
            source_pc=0x1004, cache_start=4, exit_pc=0x1008
        )
        predecessor = _verification_unit(
            source_pc=0x1000,
            cache_start=0,
            exit_pc=0x1004,
            successor_unit_ids=(successor.unit_id,),
        )
        promoted = validate_mproj_verification_unit_evidence(
            units=(predecessor, successor),
            evidence=(_unit_evidence(predecessor), _unit_evidence(successor, promoted=False)),
        )
        self.assertEqual(set(promoted), {predecessor.unit_id})

        with self.assertRaisesRegex(MprojCacheError, "incomplete proof"):
            validate_mproj_verification_unit_evidence(
                units=(predecessor, successor),
                evidence=(
                    _unit_evidence(predecessor, promoted=False),
                    _unit_evidence(successor),
                ),
            )

    def test_exact_pc_gate_ignores_unpromoted_evidence_records(self) -> None:
        promoted_unit = _verification_unit(
            source_pc=0x1000, cache_start=0, exit_pc=0x1004
        )
        lower_tier_unit = _verification_unit(
            source_pc=0x1004, cache_start=4, exit_pc=0x1008
        )
        gate = measure_mproj_verification_unit_exact_pc_gate(
            units=(promoted_unit, lower_tier_unit),
            evidence=(
                _unit_evidence(promoted_unit),
                _unit_evidence(lower_tier_unit, promoted=False),
            ),
        )

        self.assertEqual(gate["units"], 2)
        self.assertEqual(gate["promoted_units"], 1)
        self.assertEqual(gate["exact_pcs"], 2)
        self.assertEqual(gate["promoted_exact_pcs"], 1)
        self.assertEqual(gate["forward_percent"], 50.0)

    def test_verification_unit_builder_emits_only_exact_linear_fragment(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "cross.o"
            cache_path = root / "cross.mproj"
            write_arm_elf(source)
            _write_portable_cache(cache_path, source)
            parsed = parse_mproj_cache(cache_path)
            raw_profile = bytearray(48)
            raw_profile[32:36] = (1).to_bytes(4, "little")
            profiles = (
                MprojBindingProfile(bytes(raw_profile)),
                MprojBindingProfile(bytes(raw_profile)),
            )
            add_and_branch = bytes.fromhex("0004001101000014")
            native_return = bytes.fromhex("c0035fd6")
            first = replace(
                parsed.fragments[0],
                bindings_index=0,
                code_offset_instructions=1,
                code=add_and_branch,
            )
            second = replace(
                parsed.fragments[0],
                guest_id=4,
                bindings_index=1,
                prefix_len_instructions=0,
                code_offset_instructions=3,
                code=native_return,
            )
            image = bytes(4) + add_and_branch + native_return
            cache = replace(
                parsed,
                fragment_hash_slots=(0, 1),
                fragments=(first, second),
                futures=(),
                binding_profiles=profiles,
                code_size=len(image),
                code_image_size=len(image),
                code=image,
                code_image=image,
            )
            graph = build_mproj_fragment_graph(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
                baseline_id="d" * 64,
            )
            graph_records = tuple(item.as_record() for item in graph.records)
            closure = analyze_mproj_static_closure(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
                graph_report=graph.report,
                graph_records=graph_records,
            )
            closure_records = tuple(
                item.as_record() for item in closure.decisions
            )
            packets, rejected = scan_elf(source)
            construction = build_mproj_verification_units(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
                graph_report=graph.report,
                graph_records=graph_records,
                static_closure_report=closure.report,
                static_closure_records=closure_records,
                packets=packets,
            )
            repeated = build_mproj_verification_units(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
                graph_report=graph.report,
                graph_records=graph_records,
                static_closure_report=closure.report,
                static_closure_records=closure_records,
                packets=packets,
            )
            stale_report = {
                **closure.report,
                "backend_version": "capstone-cfg-dataflow-exit-identity-v1",
            }
            stale_report["closure_id"] = stable_digest(
                {
                    key: value
                    for key, value in stale_report.items()
                    if key != "closure_id"
                }
            )
            with self.assertRaisesRegex(MprojCacheError, "artifact identity"):
                build_mproj_verification_units(
                    cache=cache,
                    source_path=source,
                    runtime_sha256="c" * 64,
                    graph_report=graph.report,
                    graph_records=graph_records,
                    static_closure_report=stale_report,
                    static_closure_records=closure_records,
                    packets=packets,
                )
            unit = construction.units[0]
            runner = MprojUnicornBoundaryRunner(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
            )
            execution = run_mproj_verification_unit_case(
                runner=runner,
                unit=unit,
                state=self._concrete_state(
                    MprojDispatchKey(0, MprojIsaState.ARM, 0),
                    r0=41,
                    guest_lr=0x2000,
                ),
                deterministic_seed=73,
            )
            unit_campaign = aggregate_mproj_verification_unit_campaign(
                runner=runner,
                units=(unit,),
                executions=(execution,),
            )
            unvisited_path_id = stable_digest(
                {"unit": unit.unit_id, "outcome": "unvisited_sibling"}
            )
            path_incomplete_unit = MprojVerificationUnit.create(
                cache_sha256=unit.cache_sha256,
                source_sha256=unit.source_sha256,
                runtime_sha256=unit.runtime_sha256,
                binding_profile_id=unit.binding_profile_id,
                owner_record_id=unit.owner_record_id,
                owner_fragment_index=unit.owner_fragment_index,
                cache_start=unit.cache_start,
                cache_end=unit.cache_end,
                source_instructions=unit.source_instructions,
                entry_cutpoints=unit.entry_cutpoints,
                paired_exits=unit.paired_exits,
                live_in=unit.live_in,
                normalized_effects=unit.normalized_effects,
                memory_accesses=unit.memory_accesses,
                required_path_outcome_ids=(unvisited_path_id,),
                required_fault_ids=unit.required_fault_ids,
                entry_dependency_unit_ids=unit.entry_dependency_unit_ids,
                dominance_proof=unit.dominance_proof,
                pairing_proof=unit.pairing_proof,
                opaque_dependencies=unit.opaque_dependencies,
            )
            path_incomplete_execution = run_mproj_verification_unit_case(
                runner=runner,
                unit=path_incomplete_unit,
                state=self._concrete_state(
                    MprojDispatchKey(0, MprojIsaState.ARM, 0),
                    r0=41,
                    guest_lr=0x2000,
                ),
                deterministic_seed=79,
            )
            path_incomplete_campaign = (
                aggregate_mproj_verification_unit_campaign(
                    runner=runner,
                    units=(path_incomplete_unit,),
                    executions=(path_incomplete_execution,),
                )
            )
            anchored_first = replace(
                first,
                metadata_owner_index=0,
                metadata=bytes((1, 0x81, 0x84, 0)),
            )
            anchored_cache = replace(
                cache,
                fragments=(anchored_first, second),
            )
            anchored_graph = build_mproj_fragment_graph(
                cache=anchored_cache,
                source_path=source,
                runtime_sha256="c" * 64,
                baseline_id="d" * 64,
            )
            anchored_graph_records = tuple(
                item.as_record() for item in anchored_graph.records
            )
            anchored_closure = analyze_mproj_static_closure(
                cache=anchored_cache,
                source_path=source,
                runtime_sha256="c" * 64,
                graph_report=anchored_graph.report,
                graph_records=anchored_graph_records,
            )
            anchored_construction = build_mproj_verification_units(
                cache=anchored_cache,
                source_path=source,
                runtime_sha256="c" * 64,
                graph_report=anchored_graph.report,
                graph_records=anchored_graph_records,
                static_closure_report=anchored_closure.report,
                static_closure_records=tuple(
                    item.as_record() for item in anchored_closure.decisions
                ),
                packets=packets,
            )
            metadata_unit = next(
                item
                for item in anchored_construction.units
                if item.owner_fragment_index == 0
            )
            anchored_runner = MprojUnicornBoundaryRunner(
                cache=anchored_cache,
                source_path=source,
                runtime_sha256="c" * 64,
            )
            metadata_execution = run_mproj_verification_unit_case(
                runner=anchored_runner,
                unit=metadata_unit,
                state=self._concrete_state(
                    MprojDispatchKey(0, MprojIsaState.ARM, 0),
                    r0=41,
                    guest_lr=0x2000,
                ),
                deterministic_seed=89,
            )
            complete_metadata_campaign = execute_mproj_verification_unit_campaign(
                runner=MprojUnicornBoundaryRunner(
                    cache=anchored_cache,
                    source_path=source,
                    runtime_sha256="c" * 64,
                ),
                units=(metadata_unit,),
                anchors=anchored_construction.anchors,
                master_seed=89,
            )

        self.assertEqual(rejected, [])
        self.assertEqual(construction.report, repeated.report)
        self.assertTrue(construction.report["all_active_fragments_accounted"])
        self.assertFalse(construction.report["policy"]["dynamic_evidence_claimed"])
        self.assertEqual(len(construction.units), 1)
        self.assertEqual(len(construction.rejections), 1)
        self.assertEqual(
            construction.rejections[0].reason_code,
            "MPROJ_UNIT_BUILD_SOURCE_OWNERSHIP_AMBIGUOUS",
        )
        self.assertEqual(unit.owner_fragment_index, 0)
        self.assertEqual(
            [item.identity for item in unit.source_instructions],
            [(0, "arm", 4)],
        )
        self.assertEqual(unit.cache_start, 4)
        self.assertEqual(unit.cache_end, 12)
        self.assertEqual(
            unit.paired_exits[0].cache_cutpoint.cache_code_offset, 12
        )
        self.assertEqual(
            unit.paired_exits[0].source_cutpoints[0].key,
            MprojDispatchKey(4, MprojIsaState.ARM, 1),
        )
        self.assertEqual(MprojVerificationUnit.from_record(unit.as_record()), unit)
        self.assertEqual(
            MprojVerificationUnitRejection.from_record(
                construction.rejections[0].as_record()
            ),
            construction.rejections[0],
        )
        validate_mproj_verification_unit_construction(
            report=construction.report,
            units=(item.as_record() for item in construction.units),
            rejections=(
                item.as_record() for item in construction.rejections
            ),
        )
        stale_construction_report = {
            **construction.report,
            "constructed_units": 2,
        }
        stale_construction_report["construction_id"] = stable_digest(
            {
                key: value
                for key, value in stale_construction_report.items()
                if key != "construction_id"
            }
        )
        with self.assertRaisesRegex(MprojCacheError, "accounting differs"):
            validate_mproj_verification_unit_construction(
                report=stale_construction_report,
                units=construction.units,
                rejections=construction.rejections,
            )
        self.assertTrue(execution.differential_result.passed)
        self.assertEqual(unit_campaign.report["status"], "partial")
        self.assertEqual(
            unit_campaign.report["promotion_reason_counts"],
            {"MPROJ_UNIT_OBLIGATION_INCOMPLETE": 1},
        )
        self.assertEqual(
            anchored_construction.report["constructed_metadata_units"], 1
        )
        self.assertEqual(len(anchored_construction.anchors), 1)
        self.assertEqual(metadata_unit.cache_start, 4)
        self.assertEqual(metadata_unit.cache_end, 8)
        self.assertEqual(
            [item.identity for item in metadata_unit.source_instructions],
            [(0, "arm", 4)],
        )
        self.assertTrue(metadata_execution.differential_result.passed)
        self.assertEqual(complete_metadata_campaign.report["status"], "complete")
        self.assertEqual(complete_metadata_campaign.report["promoted_units"], 1)
        validate_mproj_verification_unit_construction(
            report=anchored_construction.report,
            units=(item.as_record() for item in anchored_construction.units),
            rejections=(
                item.as_record() for item in anchored_construction.rejections
            ),
            anchors=(item.as_record() for item in anchored_construction.anchors),
        )
        self.assertEqual(complete_metadata_campaign.report["promoted_units"], 1)
        self.assertTrue(complete_metadata_campaign.evidence[0].claimed_promoted)
        self.assertEqual(
            set(unit_campaign.mutation_proofs[0].mutation_ids),
            {
                "cutpoint",
                "source_pc_set",
                "live_in",
                "dominance",
                "comparator",
            },
        )
        self.assertEqual(
            MprojVerificationUnitWitness.from_record(
                unit_campaign.witnesses[0].as_record()
            ),
            unit_campaign.witnesses[0],
        )
        self.assertEqual(
            MprojVerificationUnitMutationProof.from_record(
                unit_campaign.mutation_proofs[0].as_record()
            ),
            unit_campaign.mutation_proofs[0],
        )
        validate_mproj_verification_unit_campaign(
            report=unit_campaign.report,
            units=(unit.as_record(),),
            witnesses=(item.as_record() for item in unit_campaign.witnesses),
            mutation_proofs=(
                item.as_record() for item in unit_campaign.mutation_proofs
            ),
            evidence=(item.as_record() for item in unit_campaign.evidence),
        )
        empty_campaign = assemble_mproj_verification_unit_campaign(
            units=(unit,),
            witnesses=(),
            mutation_proofs=(),
            cache_sha256=unit.cache_sha256,
            source_sha256=unit.source_sha256,
            runtime_sha256=unit.runtime_sha256,
            backend_id=unit_campaign.report["backend_id"],
            differential_contract_id=unit_campaign.report[
                "differential_contract_id"
            ],
        )
        self.assertEqual(empty_campaign.report["status"], "partial")
        self.assertFalse(empty_campaign.evidence[0].claimed_promoted)
        self.assertEqual(
            empty_campaign.report["promotion_records"][0]["reason_code"],
            "MPROJ_UNIT_NO_PASSING_WITNESS",
        )
        self.assertTrue(
            path_incomplete_campaign.witnesses[0].passed
        )
        self.assertTrue(
            path_incomplete_campaign.mutation_proofs[0].all_mutations_detected
        )
        self.assertFalse(
            path_incomplete_campaign.evidence[0].claimed_promoted
        )
        self.assertEqual(
            path_incomplete_campaign.report["promotion_records"][0][
                "reason_code"
            ],
            "MPROJ_UNIT_OBLIGATION_INCOMPLETE",
        )

    def test_verification_unit_single_memory_fault_executes_both_boundaries(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "memory.o"
            cache_path = root / "memory.mproj"
            # add r0, r0, #1; ldr r0, [r1]; bx lr
            write_arm_elf(
                source,
                text=bytes.fromhex("010080e2000091e51eff2fe1"),
            )
            _write_portable_cache(cache_path, source)
            parsed = parse_mproj_cache(cache_path)
            raw_profile = bytearray(48)
            raw_profile[32:36] = (1).to_bytes(4, "little")
            # add w0, w0, #1; ldr w0, [x1]; ret
            code = bytes.fromhex("00040011200040b9c0035fd6")
            fragment = replace(
                parsed.fragments[0],
                bindings_index=0,
                code_offset_instructions=1,
                metadata_owner_index=0,
                # Fault anchor at cache +4 / guest +4, then a return-target
                # endpoint at cache +8 / guest +8.
                # The r1/-4 adjustment describes native state accumulated
                # before a whole-fragment fault.  Direct entry at this unit
                # starts from architectural registers, so it must not be
                # applied again when projecting the unit fault boundary.
                metadata=bytes.fromhex("61fcc0818401818400"),
                code=code,
            )
            code_image = bytes(4) + code
            cache = replace(
                parsed,
                fragment_hash_slots=(0,),
                fragments=(fragment,),
                futures=(),
                binding_profiles=(MprojBindingProfile(bytes(raw_profile)),),
                code_size=len(code_image),
                code_image_size=len(code_image),
                code=code_image,
                code_image=code_image,
            )
            graph = build_mproj_fragment_graph(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
                baseline_id="d" * 64,
            )
            graph_records = tuple(item.as_record() for item in graph.records)
            closure = analyze_mproj_static_closure(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
                graph_report=graph.report,
                graph_records=graph_records,
            )
            packets, rejected = scan_elf(source)
            construction = build_mproj_verification_units(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
                graph_report=graph.report,
                graph_records=graph_records,
                static_closure_report=closure.report,
                static_closure_records=tuple(
                    item.as_record() for item in closure.decisions
                ),
                packets=packets,
            )
            memory_unit = next(
                item for item in construction.units if item.memory_accesses
            )
            automaton = MprojPairedExitAutomaton(memory_unit)
            campaign = execute_mproj_verification_unit_campaign(
                runner=MprojUnicornBoundaryRunner(
                    cache=cache,
                    source_path=source,
                    runtime_sha256="c" * 64,
                ),
                units=construction.units,
                anchors=construction.anchors,
                master_seed=89,
            )
            replay = execute_mproj_verification_unit_campaign(
                runner=MprojUnicornBoundaryRunner(
                    cache=cache,
                    source_path=source,
                    runtime_sha256="c" * 64,
                ),
                units=reversed(construction.units),
                anchors=reversed(construction.anchors),
                master_seed=89,
            )
            cache_directory = root / "execution-cache"
            first_cache = MprojExecutionCache(cache_directory)
            first_records = []
            cached_first = execute_mproj_verification_unit_campaign(
                runner=MprojUnicornBoundaryRunner(
                    cache=cache,
                    source_path=source,
                    runtime_sha256="c" * 64,
                ),
                units=construction.units,
                anchors=construction.anchors,
                master_seed=89,
                retain_executions=False,
                execution_sink=lambda item: first_records.append(
                    dict(item)
                    if isinstance(item, dict)
                    else mproj_verification_unit_execution_record(item)
                ),
                execution_cache=first_cache,
            )
            second_cache = MprojExecutionCache(cache_directory)
            second_records = []
            cached_second = execute_mproj_verification_unit_campaign(
                runner=MprojUnicornBoundaryRunner(
                    cache=cache,
                    source_path=source,
                    runtime_sha256="c" * 64,
                ),
                units=reversed(construction.units),
                anchors=reversed(construction.anchors),
                master_seed=89,
                retain_executions=False,
                execution_sink=lambda item: second_records.append(
                    dict(item)
                    if isinstance(item, dict)
                    else mproj_verification_unit_execution_record(item)
                ),
                execution_cache=second_cache,
            )

        self.assertEqual(rejected, [])
        self.assertEqual(memory_unit.cache_start, 8)
        self.assertEqual(memory_unit.cache_end, 12)
        self.assertEqual(memory_unit.memory_accesses[0]["access_class"], "read")
        self.assertEqual(memory_unit.memory_accesses[0]["access_size"], 4)
        self.assertEqual(len(memory_unit.required_fault_ids), 1)
        self.assertEqual(
            {item.exit_kind for item in memory_unit.paired_exits},
            {MprojCutpointKind.UNIT_SUCCESSOR, MprojCutpointKind.FAULT_RESTART},
        )
        self.assertNotIn(memory_unit.cache_start, automaton.cache_stop_code_offsets)
        self.assertNotIn(
            memory_unit.source_instructions[0].guest_pc,
            automaton.source_stop_guest_pcs,
        )
        memory_executions = tuple(
            item for item in campaign.executions if item.unit_id == memory_unit.unit_id
        )
        self.assertTrue(memory_executions)
        self.assertTrue(all(item.cache_run.executed for item in memory_executions))
        self.assertTrue(all(item.source_run.executed for item in memory_executions))
        self.assertTrue(
            all(item.differential_result.passed for item in memory_executions),
            [
                (
                    item.fault_obligation_id is not None,
                    [
                        (
                            mismatch.code,
                            mismatch.source_value,
                            mismatch.cache_value,
                        )
                        for mismatch in item.differential_result.mismatches
                    ],
                )
                for item in memory_executions
                if not item.differential_result.passed
            ],
        )
        self.assertEqual(
            sum(item.fault_obligation_id is not None for item in memory_executions),
            1,
        )
        self.assertEqual(campaign.report["status"], "complete")
        self.assertEqual(replay.report, campaign.report)
        self.assertEqual(
            [item.as_record() for item in replay.executions],
            [item.as_record() for item in campaign.executions],
        )
        self.assertEqual(replay.witnesses, campaign.witnesses)
        self.assertEqual(replay.mutation_proofs, campaign.mutation_proofs)
        self.assertEqual(replay.evidence, campaign.evidence)
        self.assertEqual(cached_first.report, cached_second.report)
        self.assertEqual(
            sorted(first_records, key=lambda item: item["execution_id"]),
            sorted(second_records, key=lambda item: item["execution_id"]),
        )
        self.assertGreater(first_cache.summary()["writes"], 0)
        self.assertEqual(
            second_cache.summary()["hits"],
            len(second_records),
        )
        self.assertTrue(
            construction.report["policy"][
                "single_event_memory_fault_contract_admitted"
            ]
        )
        source_effect = {
            "mnemonic": "ldr",
            "operands": ({"type": "memory"},),
            "writeback": False,
        }
        self.assertIsNone(
            _single_memory_access_contract(
                cache_code=bytes.fromhex("40044029"),  # ldp w0, w1, [x2]
                cache_start=8,
                source_effect=source_effect,
            )
        )

    def test_acyclic_direct_cfg_requires_every_source_and_cache_path(self) -> None:
        instructions = tuple(
            MprojSourceInstruction(pc, MprojIsaState.ARM, 4)
            for pc in (0x1000, 0x1004, 0x1008)
        )
        effects = (
            {
                "mnemonic": "beq",
                "register_writes": ["pc"],
                "control_flow": {
                    "kind": "conditional_direct_branch",
                    "mnemonic": "beq",
                    "target_guest_pc": 0x1008,
                },
            },
            {"mnemonic": "add", "register_writes": ["r0"]},
            {"mnemonic": "add", "register_writes": ["r1"]},
        )
        source_cfg = _source_control_flow_region(
            instructions=instructions,
            effects=effects,
            exit_guest_pc=0x100C,
        )
        cache_cfg = _cache_control_flow_region(
            # b.eq +8; add w0,w0,#1; add w1,w1,#1
            cache_code=bytes.fromhex("400000540004001121040011"),
            cache_start=0,
            cache_end=12,
        )
        self.assertIsNotNone(source_cfg)
        self.assertIsNotNone(cache_cfg)
        self.assertFalse(source_cfg["linear"])
        self.assertFalse(cache_cfg["linear"])
        self.assertEqual(len(source_cfg["required_path_outcome_ids"]), 2)
        self.assertEqual(len(cache_cfg["required_path_outcome_ids"]), 2)

        cyclic_effects = (
            {
                **effects[0],
                "control_flow": {
                    **effects[0]["control_flow"],
                    "target_guest_pc": 0x1000,
                },
            },
            *effects[1:],
        )
        self.assertIsNone(
            _source_control_flow_region(
                instructions=instructions,
                effects=cyclic_effects,
                exit_guest_pc=0x100C,
            )
        )

    def test_ordered_memory_pair_contract_and_marginal_pc_priority(self) -> None:
        source_effect = {
            "side": "arm32_source",
            "guest_pc": "0x1000",
            "isa_state": "arm",
            "size": 4,
            "mnemonic": "ldrd",
            "register_reads": ["r2"],
            "register_writes": ["r0", "r1"],
            "operands": [
                {"type": "register", "name": "r0"},
                {"type": "register", "name": "r1"},
                {
                    "type": "memory",
                    "base": "r2",
                    "index": None,
                    "displacement": 0,
                    "scale": 1,
                    "shift_type": 0,
                    "shift_value": 0,
                },
            ],
            "writeback": False,
        }
        source_effect["effect_id"] = stable_digest(source_effect)
        contracts = _ordered_memory_access_contracts(
            cache_code=bytes.fromhex("40044029"),  # ldp w0, w1, [x2]
            cache_start=8,
            source_effects=(source_effect,),
        )
        self.assertEqual(len(contracts), 2)
        self.assertEqual(
            [item["source_event_subordinal"] for item in contracts],
            [0, 1],
        )
        self.assertEqual(
            [item["cache_event_subordinal"] for item in contracts],
            [0, 1],
        )
        fault_event = MprojDecodedMetadataEvent(
            kind="fault_point",
            encoded_offset=0,
            cache_instruction_offset=8,
            guest_pc=0x1000,
            adjust_register=2,
            adjust_offset=-8,
            return_state=bytes(34),
        )
        fault_metadata = _paired_fault_metadata(
            contracts=contracts,
            metadata_events=(fault_event,),
            metadata_sha256="a" * 64,
        )
        self.assertEqual(len(fault_metadata), 2)
        self.assertEqual(
            {item["fault_adjust_register"] for item in fault_metadata}, {2}
        )
        self.assertEqual(
            {item["fault_adjust_offset"] for item in fault_metadata}, {-8}
        )

        accesses = _typed_memory_access_descriptors(
            contracts=contracts,
            source_effects=(source_effect,),
            metadata_events=(fault_event,),
            metadata_sha256="a" * 64,
            cache_semantics_digest="b" * 64,
        )
        self.assertIsNotNone(accesses)
        assert accesses is not None
        self.assertEqual(len(accesses), 2)
        self.assertEqual(
            [item["access_event_ordinal"] for item in accesses], [0, 1]
        )
        self.assertEqual(len({item["fault_id"] for item in accesses}), 2)
        self.assertTrue(
            all(item["fault_boundary_contract_id"] for item in accesses)
        )

        first = _verification_unit(source_pc=0x1000, cache_start=0, exit_pc=0x1004)
        second = _verification_unit(
            source_pc=0x2000,
            cache_start=4,
            exit_pc=0x2004,
            owner_fragment_index=1,
            owner_record_id="1" * 64,
        )
        plan = prioritize_mproj_verification_units(
            units=(second, first),
            covered_source_instructions=first.source_instructions,
        )
        self.assertEqual(plan["selected_units"], 1)
        self.assertEqual(plan["selections"][0]["unit_id"], second.unit_id)
        self.assertEqual(plan["cumulative_marginal_unique_pcs"], 1)
        eligible_plan = prioritize_mproj_verification_units(
            units=(second, first),
            eligible_source_instructions=first.source_instructions,
        )
        self.assertEqual(eligible_plan["selected_units"], 1)
        self.assertEqual(
            eligible_plan["selections"][0]["unit_id"], first.unit_id
        )
        self.assertEqual(
            eligible_plan["eligible_source_instructions"], 1
        )

    def test_memory_pairing_recovers_reordered_block_transfer_addresses(self) -> None:
        def source_event(displacement: int, ordinal: int) -> dict[str, object]:
            return {
                "access_class": "write",
                "access_size": 4,
                "source_address": {
                    "base": "sp",
                    "index": None,
                    "displacement": displacement,
                    "scale": 1,
                    "shift_type": 0,
                    "shift_value": 0,
                },
                "source_writeback": True,
                "source_effect_id": "push-effect",
                "source_event_subordinal": ordinal,
                "semantic_kind": "ordinary",
                "memory_ordering": "relaxed",
                "exclusive_monitor_identity": None,
                "status_result_register": None,
            }

        def cache_event(displacement: int, ordinal: int) -> dict[str, object]:
            return {
                "access_class": "write",
                "access_size": 4,
                "cache_base": "x13",
                "cache_index": None,
                "cache_displacement": displacement,
                "cache_event_subordinal": ordinal,
                "semantic_kind": "ordinary",
                "memory_ordering": "relaxed",
                "exclusive_monitor_identity": None,
                "status_result_register": None,
            }

        paired = _pair_or_coalesce_memory_events(
            [source_event(-16 + 4 * ordinal, ordinal) for ordinal in range(4)],
            [
                cache_event(-8, 0),
                cache_event(-8, 1),
                cache_event(-16, 0),
                cache_event(-16, 1),
            ],
        )
        self.assertIsNotNone(paired)
        self.assertEqual(
            [source["source_event_subordinal"] for source, _ in paired or ()],
            [2, 3, 0, 1],
        )

    def test_single_fp_transfer_admission_plan_is_identity_bound(self) -> None:
        compare = {
            "side": "arm32_source",
            "mnemonic": "vcmpe.f32",
            "register_writes": ["fpscr_nzcv"],
        }
        transfer = {
            "side": "arm32_source",
            "mnemonic": "vmrs",
            "register_reads": ["fpscr_nzcv"],
            "register_writes": ["cpsr"],
            "operands": [
                {"type": "register", "name": "apsr_nzcv"},
                {"type": "register", "name": "fpscr"},
            ],
        }
        cache = {"side": "aarch64_cache"}
        admitted = _verification_unit(
            source_pc=0x1000,
            cache_start=0,
            exit_pc=0x1004,
            normalized_effects=(compare, transfer, cache),
            pairing_method="paired_cfg_identity_effect_and_endpoint_contracts_v2",
        )
        branched = _verification_unit(
            source_pc=0x2000,
            cache_start=4,
            exit_pc=0x2004,
            owner_fragment_index=1,
            owner_record_id="1" * 64,
            normalized_effects=(
                compare,
                transfer,
                {
                    "side": "arm32_source",
                    "control_flow": {"kind": "conditional_direct_branch"},
                },
                cache,
            ),
            pairing_method="paired_cfg_identity_effect_and_endpoint_contracts_v2",
        )
        units = (branched, admitted)
        candidate = prioritize_mproj_verification_units(units=units)
        plan = admit_mproj_single_fp_transfer_units(
            units=units,
            candidate_priority_plan=candidate,
        )
        self.assertEqual(plan["selected_units"], 1)
        self.assertEqual(plan["selections"][0]["unit_id"], admitted.unit_id)
        self.assertEqual(plan["policy"]["minimum_promotion_percent"], 97)
        self.assertEqual(
            plan["rejection_counts"], {"conditional_direct_branch": 1}
        )
        stale = {**candidate, "selected_units": 99}
        with self.assertRaisesRegex(MprojCacheError, "identity is stale"):
            admit_mproj_single_fp_transfer_units(
                units=units,
                candidate_priority_plan=stale,
            )

    def test_pathwise_fp_transfer_admission_is_predeclared(self) -> None:
        compare = {
            "side": "arm32_source",
            "mnemonic": "vcmpe.f32",
            "register_writes": ["fpscr_nzcv"],
        }
        transfer = {
            "side": "arm32_source",
            "mnemonic": "vmrs",
            "register_reads": ["fpscr_nzcv"],
            "register_writes": ["cpsr"],
            "operands": [
                {"type": "register", "name": "apsr_nzcv"},
                {"type": "register", "name": "fpscr"},
            ],
        }
        branch = {
            "side": "arm32_source",
            "mnemonic": "ble",
            "control_flow": {"kind": "conditional_direct_branch"},
        }
        unit = _verification_unit(
            source_pc=0x1000,
            cache_start=0,
            exit_pc=0x1004,
            normalized_effects=(
                compare, transfer, branch, compare, transfer,
                {"side": "aarch64_cache"},
            ),
            pairing_method="paired_cfg_identity_effect_and_endpoint_contracts_v2",
        )
        candidate = prioritize_mproj_verification_units(units=(unit,))
        plan = admit_mproj_pathwise_fp_transfer_units(
            units=(unit,), candidate_priority_plan=candidate
        )
        self.assertEqual(plan["selected_units"], 1)
        self.assertEqual(
            plan["selections"][0]["transfer_selection"], "last_executed"
        )
        self.assertEqual(plan["policy"]["minimum_promotion_percent"], 97)

    def test_fp_semantics_admission_normalizes_the_observed_opcode_table(self) -> None:
        observed = (
            "vadd.f32", "vadd.f64", "vsub.f32", "vsub.f64",
            "vmul.f32", "vmul.f64", "vnmul.f32", "vdiv.f32",
            "vdiv.f64", "vabs.f32", "vneg.f32", "vsqrt.f64",
            "vmla.f32", "vmls.f32", "vnmla.f32", "vnmls.f32",
            "vcmp.f32", "vcmpe.f32", "vmrs", "vcvt.f32.f64",
            "vcvt.f64.f32", "vcvt.f32.s32", "vcvt.f32.u32",
            "vcvt.f64.s32", "vcvt.s32.f32", "vcvt.s32.f64",
            "vcvt.u32.f32", "vcvt.u32.f64", "vmov", "vmov.f32",
            "vmov.f64", "vmov.i32", "vmov.32", "vdup.32", "vldr",
            "vstr", "vld1.8", "vld1.32", "vld1.64", "vst1.8",
            "vst1.32", "vst1.64",
        )
        conditions = ("eq", "ne", "hs", "lo", "mi", "pl", "hi", "ls",
                      "ge", "lt", "gt", "le")

        def conditioned(mnemonic: str, condition: str) -> str:
            stem, separator, suffix = mnemonic.partition(".")
            return f"{stem}{condition}{separator}{suffix}"

        effects = []
        for mnemonic in observed:
            for condition in (None, *conditions):
                rendered = mnemonic if condition is None else conditioned(
                    mnemonic, condition
                )
                base, parsed_condition, type_suffix = (
                    normalize_mproj_fp_mnemonic(rendered)
                )
                self.assertEqual(parsed_condition, condition, rendered)
                self.assertEqual(base, mnemonic.partition(".")[0], rendered)
                self.assertEqual(
                    type_suffix, mnemonic.partition(".")[2] or None, rendered
                )
                effect = {"side": "arm32_source", "mnemonic": rendered}
                if base == "vmrs":
                    effect.update({
                        "register_reads": ["fpscr_nzcv"],
                        "register_writes": ["cpsr"],
                        "operands": [
                            {"type": "register", "name": "apsr_nzcv"},
                            {"type": "register", "name": "fpscr"},
                        ],
                    })
                effects.append(effect)
        unit = _verification_unit(
            source_pc=0x3000,
            cache_start=0,
            exit_pc=0x3004,
            normalized_effects=tuple(effects),
        )
        candidate = prioritize_mproj_verification_units(units=(unit,))
        plan = admit_mproj_fp_semantics_units(
            units=(unit,), candidate_priority_plan=candidate
        )
        # Mnemonic normalization is not executable-shape admission. These
        # synthetic effects have no operand or lowering contracts.
        self.assertEqual(plan["selected_units"], 0)

    def test_fp_semantics_admission_rejects_near_misses_and_futures(self) -> None:
        vmrs = {
            "side": "arm32_source",
            "mnemonic": "vmrs",
            "register_reads": ["fpscr"],
            "register_writes": ["r0"],
            "operands": [
                {"type": "register", "name": "r0"},
                {"type": "register", "name": "fpscr"},
            ],
        }
        cases = (
            ("vfoo.f32", False),
            ("vadd.f16", False),
            ("vcvt.f64.u64", False),
            (vmrs, False),
            ("vadd.f32", True),
        )
        units = tuple(
            _verification_unit(
                source_pc=0x4000 + ordinal * 0x10,
                cache_start=ordinal * 4,
                exit_pc=0x4004 + ordinal * 0x10,
                owner_fragment_index=ordinal,
                owner_record_id=f"{ordinal + 1:x}" * 64,
                normalized_effects=(
                    item if isinstance(item, dict) else {
                        "side": "arm32_source", "mnemonic": item
                    },
                ),
                exit_kind=(
                    MprojCutpointKind.FUTURE_ENTRY
                    if future else MprojCutpointKind.FRAGMENT_EXIT
                ),
            )
            for ordinal, (item, future) in enumerate(cases)
        )
        candidate = prioritize_mproj_verification_units(units=units)
        plan = admit_mproj_fp_semantics_units(
            units=units, candidate_priority_plan=candidate
        )
        self.assertEqual(plan["selected_units"], 0)
        self.assertEqual(
            plan["rejection_counts"],
            {"future_exit": 1, "unsupported_vfp_neon_opcode": 4},
        )

    def test_neon_structure_mapping_uses_exact_host_byte_slices(self) -> None:
        import capstone

        decoder = capstone.Cs(
            capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN
        )
        decoder.detail = True

        class Engine:
            def __init__(self) -> None:
                self.registers = {}

            def reg_read(self, register: int) -> int:
                return self.registers.get(register, 0)

            def reg_write(self, register: int, value: int) -> None:
                self.registers[register] = value

            def mem_write(self, address: int, value: bytes) -> None:
                raise AssertionError((address, value))

        vector = bytes(range(256))
        cases = (
            ("vld1.64", ("d16",), bytes.fromhex("107c400c")),
            ("vld1.64", ("d16", "d17"), bytes.fromhex("107c404c")),
            ("vst1.64", ("d16",), bytes.fromhex("107c000c")),
            ("vst1.64", ("d16", "d17"), bytes.fromhex("107c004c")),
        )
        for mnemonic, registers, code in cases:
            with self.subTest(mnemonic=mnemonic, registers=registers):
                effect = {
                    "side": "arm32_source",
                    "mnemonic": mnemonic,
                    "register_reads": (
                        list(registers) if mnemonic == "vst1.64" else []
                    ),
                    "register_writes": (
                        list(registers) if mnemonic == "vld1.64" else []
                    ),
                    "operands": [
                        *(
                            {"type": "register", "name": register}
                            for register in registers
                        ),
                        {"type": "memory", "base": "r0"},
                    ],
                }
                decoded = {
                    instruction.address: instruction
                    for instruction in decoder.disasm(code, 0)
                }
                mappings = _materialize_cache_unit_vector_live_ins(
                    engine=Engine(),
                    unit=SimpleNamespace(
                        cache_start=0,
                        cache_end=4,
                        normalized_effects=(effect,),
                    ),
                    decoded=decoded,
                    vector_image=vector,
                )
                self.assertEqual(set(mappings), set(registers))
                self.assertEqual(
                    [mappings[name].host_register for name in registers],
                    [16] * len(registers),
                )
                self.assertEqual(
                    [mappings[name].byte_offset for name in registers],
                    [0, 8][:len(registers)],
                )
                self.assertEqual(
                    [mappings[name].width for name in registers],
                    [8] * len(registers),
                )

    def test_neon_structure_mapping_rejects_a_list_wider_than_host_view(self) -> None:
        import capstone

        decoder = capstone.Cs(
            capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN
        )
        decoder.detail = True
        decoded = {
            instruction.address: instruction
            for instruction in decoder.disasm(
                bytes.fromhex("107c404c"), 0  # ld1 {v16.2d}, [x0]
            )
        }
        registers = ("d16", "d17", "d18")
        effect = {
            "side": "arm32_source",
            "mnemonic": "vld1.64",
            "register_writes": list(registers),
            "operands": [
                *(
                    {"type": "register", "name": register}
                    for register in registers
                ),
                {"type": "memory", "base": "r0"},
            ],
        }
        engine = SimpleNamespace(
            reg_read=lambda register: 0,
            reg_write=lambda register, value: None,
            mem_write=lambda address, value: None,
        )
        with self.assertRaisesRegex(
            MprojCacheError, "structure slices overlap or exceed view"
        ):
            _materialize_cache_unit_vector_live_ins(
                engine=engine,
                unit=SimpleNamespace(
                    cache_start=0,
                    cache_end=4,
                    normalized_effects=(effect,),
                ),
                decoded=decoded,
                vector_image=bytes(256),
            )

        overlapping_effects = tuple(
            {
                "side": "arm32_source",
                "mnemonic": "vst1.64",
                "register_reads": [register],
                "operands": [
                    {"type": "register", "name": register},
                    {"type": "memory", "base": "r0"},
                ],
            }
            for register in ("d16", "d17")
        )
        overlapping_cache = {
            instruction.address: instruction
            for instruction in decoder.disasm(
                bytes.fromhex("107c000c107c000c"), 0
            )
        }
        with self.assertRaisesRegex(
            MprojCacheError, "structure slices overlap or exceed view"
        ):
            _materialize_cache_unit_vector_live_ins(
                engine=engine,
                unit=SimpleNamespace(
                    cache_start=0,
                    cache_end=8,
                    normalized_effects=overlapping_effects,
                ),
                decoded=overlapping_cache,
                vector_image=bytes(256),
            )

        with self.assertRaisesRegex(
            MprojCacheError, "structure register view is unsupported"
        ):
            _materialize_cache_unit_vector_live_ins(
                engine=engine,
                unit=SimpleNamespace(
                    cache_start=0,
                    cache_end=4,
                    normalized_effects=({
                        "side": "arm32_source",
                        "mnemonic": "vld1.64",
                        "register_writes": ["v16"],
                        "operands": [
                            {"type": "register", "name": "v16"},
                            {"type": "memory", "base": "r0"},
                        ],
                    },),
                ),
                decoded=decoded,
                vector_image=bytes(256),
            )

    def test_vmov_lane_requires_matching_earlier_packed_slice(self) -> None:
        import capstone

        decoder = capstone.Cs(
            capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN
        )
        decoder.detail = True
        load = {
            "side": "arm32_source",
            "mnemonic": "vld1.32",
            "register_reads": ["r3"],
            "register_writes": ["d18", "d19"],
            "operands": [
                {"type": "register", "name": "d18"},
                {"type": "register", "name": "d19"},
                {"type": "memory", "base": "r3"},
            ],
        }
        lane = {
            "side": "arm32_source",
            "mnemonic": "vmov.32",
            "register_reads": ["d19"],
            "register_writes": ["r0"],
            "operands": [
                {"type": "register", "name": "r0"},
                {"type": "register", "name": "d19"},
            ],
        }
        engine = SimpleNamespace(
            reg_read=lambda register: 0,
            reg_write=lambda register, value: None,
            mem_write=lambda address, value: None,
        )

        def decoded(code: bytes) -> dict[int, object]:
            return {
                instruction.address: instruction
                for instruction in decoder.disasm(code, 0)
            }

        mappings = _materialize_cache_unit_vector_live_ins(
            engine=engine,
            unit=SimpleNamespace(
                cache_start=0,
                cache_end=8,
                normalized_effects=(load, lane),
            ),
            # ld1 {v18.4s},[x3]; mov w0,v18.s[3]
            decoded=decoded(bytes.fromhex("7278404c403e1c0e")),
            vector_image=bytes(256),
        )
        self.assertEqual(mappings["d19"].byte_offset, 8)

        with self.assertRaisesRegex(
            MprojCacheError, "VMOV.32 lane provenance is missing"
        ):
            _materialize_cache_unit_vector_live_ins(
                engine=engine,
                unit=SimpleNamespace(
                    cache_start=0,
                    cache_end=4,
                    normalized_effects=(lane,),
                ),
                decoded=decoded(bytes.fromhex("403e1c0e")),
                vector_image=bytes(256),
            )
        with self.assertRaisesRegex(
            MprojCacheError, "VMOV.32 lane provenance is missing"
        ):
            _materialize_cache_unit_vector_live_ins(
                engine=engine,
                unit=SimpleNamespace(
                    cache_start=0,
                    cache_end=8,
                    normalized_effects=(load, lane),
                ),
                # The cache lane belongs to low d18, not source d19.
                decoded=decoded(bytes.fromhex("7278404c403e0c0e")),
                vector_image=bytes(256),
            )

    def test_expanded_accumulates_map_ssa_live_ins_and_reject_near_misses(
        self,
    ) -> None:
        import capstone
        from unicorn import arm64_const

        decoder = capstone.Cs(
            capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN
        )
        decoder.detail = True

        class Engine:
            def __init__(self) -> None:
                self.registers = {}

            def reg_read(self, register: int) -> int:
                return self.registers.get(register, 0)

            def reg_write(self, register: int, value: int) -> None:
                self.registers[register] = value

            def mem_write(self, address: int, value: bytes) -> None:
                raise AssertionError((address, value))

        sequences = {
            "vmla.f32": bytes.fromhex("c008271ec42a201e"),
            "vmls.f32": bytes.fromhex("c088271ec42a201e"),
            "vnmla.f32": bytes.fromhex("c042211ec188271e0428211e"),
            "vnmls.f32": bytes.fromhex("c042211ec108271e0428211e"),
        }
        vector = bytearray(256)
        for register, value in ((8, 0x11111111), (12, 0x22222222), (14, 0x33333333)):
            vector[register * 4:register * 4 + 4] = value.to_bytes(4, "little")

        def effect(mnemonic: str, operands: tuple[str, str, str]) -> dict:
            return {
                "side": "arm32_source",
                "mnemonic": mnemonic,
                "register_reads": list(operands),
                "register_writes": [operands[0]],
                "operands": [
                    {"type": "register", "name": name} for name in operands
                ],
            }

        def decoded(code: bytes) -> dict[int, object]:
            return {
                instruction.address: instruction
                for instruction in decoder.disasm(code, 0)
            }

        for mnemonic, code in sequences.items():
            for operands in (
                ("s8", "s12", "s14"),
                ("s8", "s8", "s14"),
                ("s8", "s12", "s8"),
            ):
                with self.subTest(mnemonic=mnemonic, operands=operands):
                    engine = Engine()
                    mappings = _materialize_cache_unit_vector_live_ins(
                        engine=engine,
                        unit=SimpleNamespace(
                            cache_start=0,
                            cache_end=len(code),
                            normalized_effects=(effect(mnemonic, operands),),
                        ),
                        decoded=decoded(code),
                        vector_image=bytes(vector),
                    )
                    self.assertEqual(mappings["s8"].host_name, "s4")
                    self.assertEqual(
                        engine.registers[arm64_const.UC_ARM64_REG_Q22]
                        & 0xFFFF_FFFF,
                        0x11111111,
                    )

        folded_move = {
            "side": "arm32_source",
            "mnemonic": "vmov.f32",
            "register_reads": ["s15"],
            "register_writes": ["s13"],
            "operands": [
                {"type": "register", "name": "s13"},
                {"type": "register", "name": "s15"},
            ],
        }
        integer_bookkeeping = {
            "side": "arm32_source",
            "mnemonic": "add",
            "register_reads": ["r1", "r10"],
            "register_writes": ["r10"],
            "operands": [],
        }
        folded = _materialize_cache_unit_vector_live_ins(
            engine=Engine(),
            unit=SimpleNamespace(
                cache_start=0,
                cache_end=len(sequences["vnmls.f32"]),
                normalized_effects=(
                    folded_move,
                    integer_bookkeeping,
                    effect("vnmls.f32", ("s13", "s11", "s14")),
                ),
            ),
            decoded=decoded(sequences["vnmls.f32"]),
            vector_image=bytes(vector),
        )
        self.assertEqual(folded["s13"].host_name, "s4")

        # The expanded sequence is owned by VMLA as a whole.  Its temporary
        # FMUL must not be reused as the match for a following scalar VMUL.
        following_scalar = effect("vmul.f32", ("s9", "s9", "s16"))
        expanded_then_scalar_code = (
            sequences["vmla.f32"] + bytes.fromhex("940a281e")
        )
        expanded_then_scalar = _materialize_cache_unit_vector_live_ins(
            engine=Engine(),
            unit=SimpleNamespace(
                cache_start=0,
                cache_end=len(expanded_then_scalar_code),
                normalized_effects=(
                    effect("vmla.f32", ("s8", "s12", "s14")),
                    following_scalar,
                ),
            ),
            decoded=decoded(expanded_then_scalar_code),
            vector_image=bytes(vector),
        )
        self.assertEqual(expanded_then_scalar["s9"].host_name, "s20")

        vector_barrier = {
            "side": "arm32_source",
            "mnemonic": "vabs.f32",
            "register_reads": ["s15"],
            "register_writes": ["s15"],
            "operands": [
                {"type": "register", "name": "s15"},
                {"type": "register", "name": "s15"},
            ],
        }
        with self.assertRaisesRegex(MprojCacheError, "unexplained intervening FP definition"):
            _materialize_cache_unit_vector_live_ins(
                engine=Engine(),
                unit=SimpleNamespace(
                    cache_start=0,
                    cache_end=len(sequences["vnmls.f32"]),
                    normalized_effects=(
                        folded_move,
                        vector_barrier,
                        effect("vnmls.f32", ("s13", "s11", "s14")),
                    ),
                ),
                decoded=decoded(sequences["vnmls.f32"]),
                vector_image=bytes(vector),
            )

        near_misses = {
            "vmla.f32": bytes.fromhex("c42a201ec008271e"),
            "vmls.f32": sequences["vmla.f32"],
            "vnmla.f32": bytes.fromhex("c188271ec042211e0428211e"),
            "vnmls.f32": bytes.fromhex("c042211ec188271e0428211e"),
        }
        for mnemonic, code in near_misses.items():
            with self.subTest(near_miss=mnemonic):
                with self.assertRaisesRegex(
                    MprojCacheError, "expanded accumulate sequence differs"
                ):
                    _materialize_cache_unit_vector_live_ins(
                        engine=Engine(),
                        unit=SimpleNamespace(
                            cache_start=0,
                            cache_end=len(code),
                            normalized_effects=(
                                effect(mnemonic, ("s8", "s12", "s14")),
                            ),
                        ),
                        decoded=decoded(code),
                        vector_image=bytes(vector),
                    )
        with self.assertRaisesRegex(
            MprojCacheError, "expanded accumulate sequence differs"
        ):
            _materialize_cache_unit_vector_live_ins(
                engine=Engine(),
                unit=SimpleNamespace(
                    cache_start=0,
                    cache_end=4,
                    normalized_effects=(
                        effect("vmla.f32", ("s8", "s12", "s14")),
                    ),
                ),
                decoded=decoded(bytes.fromhex("c458071f")),  # fused FMADD
                vector_image=bytes(vector),
            )

    def test_scalar_fp_mapping_covers_exact_precision_and_ssa_aliases(self) -> None:
        import capstone
        from unicorn import arm64_const

        decoder = capstone.Cs(
            capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN
        )
        decoder.detail = True

        class Engine:
            def __init__(self) -> None:
                self.registers = {}

            def reg_read(self, register: int) -> int:
                return self.registers.get(register, 0)

            def reg_write(self, register: int, value: int) -> None:
                self.registers[register] = value

            def mem_write(self, address: int, value: bytes) -> None:
                raise AssertionError((address, value))

        cases = (
            ("vadd.f32", "c42a201e", ("s8", "s8", "s14"), 4),
            ("vsub.f32", "c43a201e", ("s8", "s8", "s14"), 4),
            ("vmul.f32", "c40a201e", ("s8", "s8", "s14"), 4),
            ("vnmul.f32", "c48a201e", ("s8", "s8", "s14"), 4),
            ("vdiv.f32", "c41a201e", ("s8", "s8", "s14"), 4),
            ("vabs.f32", "c4c2201e", ("s8", "s8"), 4),
            ("vneg.f32", "c442211e", ("s8", "s8"), 4),
            ("vadd.f64", "c42a601e", ("d8", "d8", "d14"), 8),
            ("vsub.f64", "c43a601e", ("d8", "d8", "d14"), 8),
            ("vmul.f64", "c40a601e", ("d8", "d8", "d14"), 8),
            ("vdiv.f64", "c41a601e", ("d8", "d8", "d14"), 8),
            ("vsqrt.f64", "c4c2611e", ("d8", "d8"), 8),
        )
        vector = bytearray(256)
        vector[8 * 4:8 * 4 + 4] = (0x11223344).to_bytes(4, "little")
        vector[8 * 8:8 * 8 + 8] = (0x1122334455667788).to_bytes(8, "little")

        def decoded(code: bytes) -> dict[int, object]:
            return {
                instruction.address: instruction
                for instruction in decoder.disasm(code, 0)
            }

        for mnemonic, code_hex, operands, width in cases:
            with self.subTest(mnemonic=mnemonic):
                effect = {
                    "side": "arm32_source",
                    "mnemonic": mnemonic,
                    "register_reads": list(operands[1:]),
                    "register_writes": [operands[0]],
                    "operands": [
                        {"type": "register", "name": name}
                        for name in operands
                    ],
                }
                engine = Engine()
                mappings = _materialize_cache_unit_vector_live_ins(
                    engine=engine,
                    unit=SimpleNamespace(
                        cache_start=0,
                        cache_end=4,
                        normalized_effects=(effect,),
                    ),
                    decoded=decoded(bytes.fromhex(code_hex)),
                    vector_image=bytes(vector),
                )
                self.assertEqual(mappings[operands[0]].host_register, 4)
                expected = int.from_bytes(
                    vector[
                        int(operands[0][1:]) * width:
                        int(operands[0][1:]) * width + width
                    ],
                    "little",
                )
                self.assertEqual(
                    engine.registers[arm64_const.UC_ARM64_REG_Q22]
                    & ((1 << (width * 8)) - 1),
                    expected,
                )

        def scalar_effect(
            mnemonic: str, destination: str, *sources: str
        ) -> dict[str, object]:
            return {
                "side": "arm32_source",
                "mnemonic": mnemonic,
                "register_reads": list(sources),
                "register_writes": [destination],
                "operands": [
                    {"type": "register", "name": name}
                    for name in (destination, *sources)
                ],
            }

        redefined = _materialize_cache_unit_vector_live_ins(
            engine=Engine(),
            unit=SimpleNamespace(
                cache_start=0,
                cache_end=8,
                normalized_effects=(
                    scalar_effect("vmul.f32", "s9", "s9", "s8"),
                    scalar_effect("vmul.f32", "s9", "s9", "s17"),
                ),
            ),
            decoded=decoded(bytes.fromhex("940a281e890a311e")),
            vector_image=bytes(vector),
        )
        self.assertEqual(redefined["s9"].host_name, "s9")

        with self.assertRaisesRegex(
            MprojCacheError, "scalar FP output conflicts"
        ):
            _materialize_cache_unit_vector_live_ins(
                engine=Engine(),
                unit=SimpleNamespace(
                    cache_start=0,
                    cache_end=8,
                    normalized_effects=(
                        scalar_effect("vabs.f32", "s8", "s10"),
                        scalar_effect("vabs.f32", "s9", "s11"),
                    ),
                ),
                decoded=decoded(bytes.fromhex("c4c2201ec4c2201e")),
                vector_image=bytes(vector),
            )

        bad_precision = {
            "side": "arm32_source",
            "mnemonic": "vadd.f32",
            "register_reads": ["d8", "d14"],
            "register_writes": ["d8"],
            "operands": [
                {"type": "register", "name": name}
                for name in ("d8", "d8", "d14")
            ],
        }
        with self.assertRaisesRegex(
            MprojCacheError, "unsupported source operands or predication"
        ):
            _materialize_cache_unit_vector_live_ins(
                engine=Engine(),
                unit=SimpleNamespace(
                    cache_start=0,
                    cache_end=4,
                    normalized_effects=(bad_precision,),
                ),
                decoded=decoded(bytes.fromhex("c42a601e")),
                vector_image=bytes(vector),
            )

    def test_conversion_mapping_covers_direct_bridged_and_folded_shapes(
        self,
    ) -> None:
        import capstone
        from unicorn import arm64_const

        decoder = capstone.Cs(
            capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN
        )
        decoder.detail = True

        class Engine:
            def __init__(self) -> None:
                self.registers = {}

            def reg_read(self, register: int) -> int:
                return self.registers.get(register, 0)

            def reg_write(self, register: int, value: int) -> None:
                self.registers[register] = value

            def mem_write(self, address: int, value: bytes) -> None:
                raise AssertionError((address, value))

        def decoded(code: bytes) -> dict[int, object]:
            return {
                instruction.address: instruction
                for instruction in decoder.disasm(code, 0)
            }

        def conversion(
            mnemonic: str, destination: str, source: str
        ) -> dict[str, object]:
            return {
                "side": "arm32_source",
                "mnemonic": mnemonic,
                "register_reads": [source],
                "register_writes": [destination],
                "operands": [
                    {"type": "register", "name": destination},
                    {"type": "register", "name": source},
                ],
            }

        cases = (
            ("vcvt.f32.f64", "s8", "d10", "c442621e", 8),
            ("vcvt.f64.f32", "d8", "s14", "c4c2221e", 4),
            ("vcvt.f32.s32", "s8", "s14", "c4da215e", 4),
            ("vcvt.f32.u32", "s8", "s14", "c4da217e", 4),
            (
                "vcvt.f64.s32",
                "d8",
                "s14",
                "d002261e0402621e",
                4,
            ),
            ("vcvt.s32.f32", "s8", "s14", "c4baa15e", 4),
            ("vcvt.u32.f32", "s8", "s14", "c4baa17e", 4),
            (
                "vcvt.s32.f64",
                "s8",
                "d10",
                "d002781e0402271e",
                8,
            ),
            (
                "vcvt.u32.f64",
                "s8",
                "d10",
                "d002791e0402271e",
                8,
            ),
        )
        vector = bytearray(256)
        vector[14 * 4:14 * 4 + 4] = (0x11223344).to_bytes(4, "little")
        vector[10 * 8:10 * 8 + 8] = (
            0x1122334455667788
        ).to_bytes(8, "little")
        for mnemonic, destination, source, code_hex, source_width in cases:
            with self.subTest(mnemonic=mnemonic):
                engine = Engine()
                code = bytes.fromhex(code_hex)
                mappings = _materialize_cache_unit_vector_live_ins(
                    engine=engine,
                    unit=SimpleNamespace(
                        cache_start=0,
                        cache_end=len(code),
                        normalized_effects=(
                            conversion(mnemonic, destination, source),
                        ),
                    ),
                    decoded=decoded(code),
                    vector_image=bytes(vector),
                )
                self.assertEqual(mappings[destination].host_register, 4)
                source_offset = int(source[1:]) * source_width
                source_value = int.from_bytes(
                    vector[source_offset:source_offset + source_width],
                    "little",
                )
                self.assertEqual(
                    engine.registers[arm64_const.UC_ARM64_REG_Q22]
                    & ((1 << (source_width * 8)) - 1),
                    source_value,
                )

        move_into_scalar = {
            "side": "arm32_source",
            "mnemonic": "vmov",
            "register_reads": ["r3"],
            "register_writes": ["s14"],
            "operands": [
                {"type": "register", "name": "s14"},
                {"type": "register", "name": "r3"},
            ],
        }
        folded_input_code = bytes.fromhex("6400221e")  # scvtf s4,w3
        folded_input = _materialize_cache_unit_vector_live_ins(
            engine=Engine(),
            unit=SimpleNamespace(
                cache_start=0,
                cache_end=len(folded_input_code),
                normalized_effects=(
                    move_into_scalar,
                    conversion("vcvt.f32.s32", "s8", "s14"),
                ),
            ),
            decoded=decoded(folded_input_code),
            vector_image=bytes(vector),
        )
        self.assertEqual(folded_input["s8"].host_name, "s4")

        move_from_scalar = {
            "side": "arm32_source",
            "mnemonic": "vmov",
            "register_reads": ["s8"],
            "register_writes": ["r0"],
            "operands": [
                {"type": "register", "name": "r0"},
                {"type": "register", "name": "s8"},
            ],
        }
        folded_output_code = bytes.fromhex("c002381e")  # fcvtzs w0,s22
        folded_output_engine = Engine()
        folded_output = _materialize_cache_unit_vector_live_ins(
            engine=folded_output_engine,
            unit=SimpleNamespace(
                cache_start=0,
                cache_end=len(folded_output_code),
                normalized_effects=(
                    conversion("vcvt.s32.f32", "s8", "s14"),
                    move_from_scalar,
                ),
            ),
            decoded=decoded(folded_output_code),
            vector_image=bytes(vector),
        )
        self.assertNotIn("s8", folded_output)
        self.assertEqual(
            folded_output_engine.registers[arm64_const.UC_ARM64_REG_Q22]
            & 0xFFFF_FFFF,
            0x11223344,
        )

        near_misses = (
            (
                conversion("vcvt.f32.u32", "s8", "s14"),
                bytes.fromhex("c4da215e"),
                "conversion precision or operands differ",
            ),
            (
                conversion("vcvt.f64.s32", "d8", "s14"),
                bytes.fromhex("0402621e"),
                "conversion input bridge is missing",
            ),
            (
                conversion("vcvt.s32.f64", "s8", "d10"),
                bytes.fromhex("d002781e"),
                "conversion output bridge is missing",
            ),
        )
        for effect, code, reason in near_misses:
            with self.subTest(near_miss=reason):
                with self.assertRaisesRegex(MprojCacheError, reason):
                    _materialize_cache_unit_vector_live_ins(
                        engine=Engine(),
                        unit=SimpleNamespace(
                            cache_start=0,
                            cache_end=len(code),
                            normalized_effects=(effect,),
                        ),
                        decoded=decoded(code),
                        vector_image=bytes(vector),
                    )

        predicated = conversion("vcvtlo.f32.u32", "s8", "s14")
        guarded_code = bytes.fromhex("42000054c4da217e")
        guarded = _materialize_cache_unit_vector_live_ins(
            engine=Engine(),
            unit=SimpleNamespace(
                cache_start=0,
                cache_end=len(guarded_code),
                normalized_effects=(predicated,),
            ),
            decoded=decoded(guarded_code),
            vector_image=bytes(vector),
        )
        self.assertEqual(guarded["s8"].host_register, 4)
        for code in (
            bytes.fromhex("43000054c4da217e"),  # same, not inverse condition
            bytes.fromhex("22000054c4da217e"),  # branch does not span conversion
        ):
            with self.subTest(predicated_near_miss=code[:4].hex()):
                with self.assertRaisesRegex(
                    MprojCacheError, "predicated FP inverse guard differs"
                ):
                    _materialize_cache_unit_vector_live_ins(
                        engine=Engine(),
                        unit=SimpleNamespace(
                            cache_start=0,
                            cache_end=len(code),
                            normalized_effects=(predicated,),
                        ),
                        decoded=decoded(code),
                        vector_image=bytes(vector),
                    )

    def test_vmov_mapping_covers_views_immediates_splits_and_predicates(
        self,
    ) -> None:
        import capstone
        from unicorn import arm64_const

        decoder = capstone.Cs(
            capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN
        )
        decoder.detail = True

        class Engine:
            def __init__(self) -> None:
                self.registers = {}

            def reg_read(self, register: int) -> int:
                return self.registers.get(register, 0)

            def reg_write(self, register: int, value: int) -> None:
                self.registers[register] = value

            def mem_write(self, address: int, value: bytes) -> None:
                raise AssertionError((address, value))

        def decoded(code: bytes) -> dict[int, object]:
            return {
                instruction.address: instruction
                for instruction in decoder.disasm(code, 0)
            }

        def effect(
            mnemonic: str,
            operands: tuple[tuple[str, object], ...],
            reads: tuple[str, ...],
            writes: tuple[str, ...],
        ) -> dict[str, object]:
            return {
                "side": "arm32_source",
                "mnemonic": mnemonic,
                "register_reads": list(reads),
                "register_writes": list(writes),
                "operands": [
                    {"type": kind, "name" if kind == "register" else "value": value}
                    for kind, value in operands
                ],
            }

        register = lambda name: ("register", name)
        floating = lambda value: ("floating_point", value)
        immediate = lambda value: ("immediate", value)
        cases = (
            (
                effect(
                    "vmov.f32",
                    (register("s8"), register("s14")),
                    ("s14",),
                    ("s8",),
                ),
                "c442201e",
                "s8",
                4,
                22,
            ),
            (
                effect(
                    "vmov.f64",
                    (register("d8"), register("d10")),
                    ("d10",),
                    ("d8",),
                ),
                "c442601e",
                "d8",
                8,
                22,
            ),
            (
                effect("vmov.f32", (register("s8"), floating(1.0)), (), ("s8",)),
                "04102e1e",
                "s8",
                4,
                None,
            ),
            (
                effect("vmov.f64", (register("d8"), floating(2.0)), (), ("d8",)),
                "0410601e",
                "d8",
                8,
                None,
            ),
            (
                effect("vmov.i32", (register("d8"), immediate(0)), (), ("d8",)),
                "0404000f",
                "d8",
                8,
                None,
            ),
            (
                effect("vmov.i32", (register("q8"), immediate(0)), (), ("q8",)),
                "0404004f",
                "q8",
                16,
                None,
            ),
            (
                effect("vmov", (register("s8"), register("r7")), ("r7",), ("s8",)),
                "e400271e",
                "s8",
                4,
                None,
            ),
            (
                effect("vmov", (register("r7"), register("s14")), ("s14",), ("r7",)),
                "c702261e",
                None,
                4,
                22,
            ),
            (
                effect(
                    "vmov",
                    (register("d8"), register("r0"), register("r1")),
                    ("r0", "r1"),
                    ("d8",),
                ),
                "108001aa0402679e",
                "d8",
                8,
                None,
            ),
            (
                effect(
                    "vmov",
                    (register("r0"), register("r1"), register("d10")),
                    ("d10",),
                    ("r0", "r1"),
                ),
                "c002261ec13e0c0e",
                None,
                8,
                22,
            ),
            (
                effect(
                    "vmovge.f32",
                    (register("s8"), register("s14")),
                    ("s14",),
                    ("s8",),
                ),
                "c4ae241e",
                "s8",
                4,
                22,
            ),
            (
                effect(
                    "vmovge.f32",
                    (register("s8"), register("s14")),
                    ("s14",),
                    ("s8",),
                ),
                "84bc361e",
                "s8",
                4,
                22,
            ),
        )
        vector = bytearray(256)
        vector[8 * 4:8 * 4 + 4] = (0x88776655).to_bytes(4, "little")
        vector[14 * 4:14 * 4 + 4] = (0x11223344).to_bytes(4, "little")
        vector[10 * 8:10 * 8 + 8] = (
            0x1122334455667788
        ).to_bytes(8, "little")
        for source_effect, code_hex, output, width, live_host in cases:
            with self.subTest(mnemonic=source_effect["mnemonic"], code=code_hex):
                engine = Engine()
                code = bytes.fromhex(code_hex)
                mappings = _materialize_cache_unit_vector_live_ins(
                    engine=engine,
                    unit=SimpleNamespace(
                        cache_start=0,
                        cache_end=len(code),
                        normalized_effects=(source_effect,),
                    ),
                    decoded=decoded(code),
                    vector_image=bytes(vector),
                )
                if output is not None:
                    self.assertEqual(mappings[output].host_register, 4)
                    self.assertEqual(mappings[output].width, width)
                if live_host is not None:
                    self.assertIn(
                        getattr(arm64_const, f"UC_ARM64_REG_Q{live_host}"),
                        engine.registers,
                    )

        redefinitions = (
            effect(
                "vmov.f32",
                (register("s8"), register("s10")),
                ("s10",),
                ("s8",),
            ),
            effect(
                "vmov.f32",
                (register("s8"), register("s12")),
                ("s12",),
                ("s8",),
            ),
        )
        redefinition_code = bytes.fromhex("8442201ec542201e")
        redefined = _materialize_cache_unit_vector_live_ins(
            engine=Engine(),
            unit=SimpleNamespace(
                cache_start=0,
                cache_end=len(redefinition_code),
                normalized_effects=redefinitions,
            ),
            decoded=decoded(redefinition_code),
            vector_image=bytes(vector),
        )
        self.assertEqual(redefined["s8"].host_name, "s5")

        near_misses = (
            (
                effect(
                    "vmov.f32",
                    (register("s8"), register("s14")),
                    ("s14",),
                    ("s8",),
                ),
                "c442601e",
                "VMOV precision differs",
            ),
            (
                effect(
                    "vmovge.f32",
                    (register("s8"), register("s14")),
                    ("s14",),
                    ("s8",),
                ),
                "c4bc241e",
                "predicated VMOV condition differs",
            ),
            (
                effect(
                    "vmov",
                    (register("r0"), register("r1"), register("d10")),
                    ("d10",),
                    ("r0", "r1"),
                ),
                "c702261ec83e040e",
                "split 64-bit VMOV differs",
            ),
            (
                effect("vmov.i32", (register("d8"), immediate(0)), (), ("d8",)),
                "0404004f",
                "immediate VMOV differs",
            ),
            (
                effect(
                    "vmov",
                    (register("d8"), register("r0"), register("r1")),
                    ("r0", "r1"),
                    ("d8",),
                ),
                "100002aa0402679e",
                "joined 64-bit VMOV differs",
            ),
        )
        for source_effect, code_hex, reason in near_misses:
            with self.subTest(near_miss=reason):
                code = bytes.fromhex(code_hex)
                with self.assertRaisesRegex(MprojCacheError, reason):
                    _materialize_cache_unit_vector_live_ins(
                        engine=Engine(),
                        unit=SimpleNamespace(
                            cache_start=0,
                            cache_end=len(code),
                            normalized_effects=(source_effect,),
                        ),
                        decoded=decoded(code),
                        vector_image=bytes(vector),
                    )

    def test_conversion_edge_domain_executes_arm32_against_aarch64(self) -> None:
        def effect(
            mnemonic: str, destination: str, source: str
        ) -> dict[str, object]:
            return {
                "side": "arm32_source",
                "mnemonic": mnemonic,
                "register_reads": [source],
                "register_writes": [destination],
                "operands": [
                    {"type": "register", "name": destination},
                    {"type": "register", "name": source},
                ],
            }

        f32_domain = (
            ("zero", 0x0000_0000),
            ("signed_zero", 0x8000_0000),
            ("fractional", 0x3FC0_0000),
            ("negative_fractional", 0xBFC0_0000),
            ("finite_extreme", 0x7F7F_FFFF),
            ("infinity", 0x7F80_0000),
            ("quiet_nan", 0x7FC1_2345),
            ("signaling_nan", 0x7F80_0001),
        )
        f64_domain = (
            ("zero", 0x0000_0000_0000_0000),
            ("signed_zero", 0x8000_0000_0000_0000),
            ("fractional", 0x3FF8_0000_0000_0000),
            ("negative_fractional", 0xBFF8_0000_0000_0000),
            ("finite_extreme", 0x7FEF_FFFF_FFFF_FFFF),
            ("infinity", 0x7FF0_0000_0000_0000),
            ("quiet_nan", 0x7FF8_0000_0000_1234),
            ("signaling_nan", 0x7FF0_0000_0000_0001),
        )
        signed_domain = (
            ("zero", 0),
            ("signed_min", 0x8000_0000),
            ("signed_max", 0x7FFF_FFFF),
        )
        unsigned_domain = (
            ("zero", 0),
            ("unsigned_max", 0xFFFF_FFFF),
        )
        cases = (
            (
                "vcvt.f32.f64", "s8", "d10", "ca4bb7ee",
                "c442621e", f64_domain,
            ),
            (
                "vcvt.f64.f32", "d8", "s14", "c78ab7ee",
                "c4c2221e", f32_domain,
            ),
            (
                "vcvt.f32.s32", "s8", "s14", "c74ab8ee",
                "c4da215e", signed_domain,
            ),
            (
                "vcvt.f32.u32", "s8", "s14", "474ab8ee",
                "c4da217e", unsigned_domain,
            ),
            (
                "vcvt.f64.s32", "d8", "s14", "c78bb8ee",
                "d002261e0402621e", signed_domain,
            ),
            (
                "vcvt.s32.f32", "s8", "s14", "c74abdee",
                "c4baa15e", f32_domain,
            ),
            (
                "vcvt.s32.f64", "s8", "d10", "ca4bbdee",
                "d002781e0402271e", f64_domain,
            ),
            (
                "vcvt.u32.f32", "s8", "s14", "c74abcee",
                "c4baa17e", f32_domain,
            ),
            (
                "vcvt.u32.f64", "s8", "d10", "ca4bbcee",
                "d002791e0402271e", f64_domain,
            ),
        )
        for mnemonic, destination, source, arm, native, domain in cases:
            source_width = 8 if source.startswith("d") else 4
            source_offset = int(source[1:]) * source_width
            destination_width = 8 if destination.startswith("d") else 4
            destination_offset = int(destination[1:]) * destination_width
            for label, value in domain:
                with self.subTest(mnemonic=mnemonic, domain=label):
                    vector = bytearray(256)
                    vector[
                        source_offset:source_offset + source_width
                    ] = int(value).to_bytes(source_width, "little")
                    vector[
                        destination_offset:destination_offset + destination_width
                    ] = bytes([0xA5]) * destination_width
                    source_state, cache_state = self._run_synthetic_fp_unit(
                        source_code=bytes.fromhex(arm + "1eff2fe1"),
                        cache_code=bytes.fromhex(native + "c0035fd6"),
                        effects=(effect(mnemonic, destination, source),),
                        vector_image=bytes(vector),
                    )
                    self.assertEqual(source_state.boundary, cache_state.boundary)
                    self.assertEqual(source_state.vector_image, cache_state.vector_image)

    def test_move_shapes_execute_arm32_against_aarch64(self) -> None:
        def effect(
            mnemonic: str,
            operands: tuple[tuple[str, object], ...],
            reads: tuple[str, ...],
            writes: tuple[str, ...],
        ) -> dict[str, object]:
            return {
                "side": "arm32_source",
                "mnemonic": mnemonic,
                "register_reads": list(reads),
                "register_writes": list(writes),
                "operands": [
                    {
                        "type": kind,
                        "name" if kind == "register" else "value": value,
                    }
                    for kind, value in operands
                ],
            }

        register = lambda name: ("register", name)
        floating = lambda value: ("floating_point", value)
        immediate = lambda value: ("immediate", value)

        cases = (
            (
                "register_f32",
                "474ab0ee", "c442201e",
                effect(
                    "vmov.f32",
                    (register("s8"), register("s14")),
                    ("s14",), ("s8",),
                ),
                {"s14": 0x7FC1_2345, "s8": 0xA5A5_A5A5}, {}, 0x10,
            ),
            (
                "register_f64",
                "4a8bb0ee", "c442601e",
                effect(
                    "vmov.f64",
                    (register("d8"), register("d10")),
                    ("d10",), ("d8",),
                ),
                {"d10": 0x8000_0000_0000_0000, "d8": 0xA5A5_A5A5_A5A5_A5A5},
                {}, 0x10,
            ),
            (
                "immediate_f32",
                "004ab7ee", "04102e1e",
                effect(
                    "vmov.f32", (register("s8"), floating(1.0)), (), ("s8",)
                ),
                {"s8": 0xA5A5_A5A5}, {}, 0x10,
            ),
            (
                "immediate_f64",
                "008bb0ee", "0410601e",
                effect(
                    "vmov.f64", (register("d8"), floating(2.0)), (), ("d8",)
                ),
                {"d8": 0xA5A5_A5A5_A5A5_A5A5}, {}, 0x10,
            ),
            (
                "immediate_i32_d",
                "108080f2", "04e4002f",
                effect(
                    "vmov.i32", (register("d8"), immediate(0)), (), ("d8",)
                ),
                {"d8": 0xA5A5_A5A5_A5A5_A5A5}, {}, 0x10,
            ),
            (
                "immediate_i32_q",
                "5000c0f2", "04e4006f",
                effect(
                    "vmov.i32", (register("q8"), immediate(0)), (), ("q8",)
                ),
                {
                    "q8": 0xA5A5_A5A5_A5A5_A5A5_A5A5_A5A5_A5A5_A5A5,
                },
                {}, 0x10,
            ),
            (
                "gpr_to_s",
                "107a04ee", "e400271e",
                effect(
                    "vmov", (register("s8"), register("r7")),
                    ("r7",), ("s8",),
                ),
                {"s8": 0xA5A5_A5A5}, {7: 0x7F80_0001}, 0x10,
            ),
            (
                "s_to_gpr",
                "107a17ee", "c702261e",
                effect(
                    "vmov", (register("r7"), register("s14")),
                    ("s14",), ("r7",),
                ),
                {"s14": 0x8000_0000}, {7: 0xA5A5_A5A5}, 0x10,
            ),
            (
                "two_gprs_to_d",
                "180b41ec", "108001aa0402679e",
                effect(
                    "vmov",
                    (register("d8"), register("r0"), register("r1")),
                    ("r0", "r1"), ("d8",),
                ),
                {"d8": 0xA5A5_A5A5_A5A5_A5A5},
                {0: 0x0123_4567, 1: 0x89AB_CDEF}, 0x10,
            ),
            (
                "d_to_two_gprs",
                "1a0b51ec", "c002261ec13e0c0e",
                effect(
                    "vmov",
                    (register("r0"), register("r1"), register("d10")),
                    ("d10",), ("r0", "r1"),
                ),
                {"d10": 0x89AB_CDEF_0123_4567},
                {0: 0xA5A5_A5A5, 1: 0x5A5A_5A5A}, 0x10,
            ),
            (
                "vdup_d",
                "100b88ee", "040c040e",
                effect(
                    "vdup.32", (register("d8"), register("r0")),
                    ("r0",), ("d8",),
                ),
                {"d8": 0xA5A5_A5A5_A5A5_A5A5}, {0: 0x8123_4567}, 0x10,
            ),
            (
                "vdup_q",
                "900ba0ee", "040c044e",
                effect(
                    "vdup.32", (register("q8"), register("r0")),
                    ("r0",), ("q8",),
                ),
                {
                    "q8": 0xA5A5_A5A5_A5A5_A5A5_A5A5_A5A5_A5A5_A5A5,
                },
                {0: 0x8123_4567}, 0x10,
            ),
            (
                "predicated_taken",
                "474ab0ae", "c4ae241e",
                effect(
                    "vmovge.f32",
                    (register("s8"), register("s14")),
                    ("s14",), ("s8",),
                ),
                {"s8": 0x3F80_0000, "s14": 0xC020_0000}, {}, 0x10,
            ),
            (
                "predicated_suppressed",
                "474ab0ae", "c4ae241e",
                effect(
                    "vmovge.f32",
                    (register("s8"), register("s14")),
                    ("s14",), ("s8",),
                ),
                {"s8": 0x3F80_0000, "s14": 0xC020_0000}, {}, 0x8000_0010,
            ),
        )
        for label, arm, native, source_effect, vector_values, gprs, cpsr in cases:
            with self.subTest(shape=label):
                vector = bytearray(256)
                for name, value in vector_values.items():
                    width = {"s": 4, "d": 8, "q": 16}[name[0]]
                    offset = int(name[1:]) * width
                    vector[offset:offset + width] = int(value).to_bytes(
                        width, "little"
                    )
                source_state, cache_state = self._run_synthetic_fp_unit(
                    source_code=bytes.fromhex(arm + "1eff2fe1"),
                    cache_code=bytes.fromhex(native + "c0035fd6"),
                    effects=(source_effect,),
                    vector_image=bytes(vector),
                    gprs=gprs,
                    cpsr=cpsr,
                )
                self.assertEqual(source_state.boundary, cache_state.boundary)
                self.assertEqual(source_state.vector_image, cache_state.vector_image)

        structure = {
            "side": "arm32_source",
            "mnemonic": "vld1.32",
            "register_reads": ["r2"],
            "register_writes": ["d16", "d17"],
            "operands": [
                {"type": "register", "name": "d16"},
                {"type": "register", "name": "d17"},
                {"type": "memory", "base": "r2"},
            ],
        }
        lane_move = effect(
            "vmov.32",
            (register("r0"), register("d17")),
            ("d17",), ("r0",),
        )
        payload = bytes.fromhex("00112233445566778899aabbccddeeff")
        source_state, cache_state = self._run_synthetic_fp_unit(
            source_code=bytes.fromhex("8f0a62f4900b11ee1eff2fe1"),
            cache_code=bytes.fromhex("5078404c003e140ec0035fd6"),
            effects=(structure, lane_move),
            gprs={2: GUEST_DATA_BASE + 0x80},
            guest_data_patches=((0x80, payload),),
        )
        self.assertEqual(source_state.boundary, cache_state.boundary)
        self.assertEqual(source_state.vector_image, cache_state.vector_image)
        self.assertEqual(source_state.boundary.gpr_r0_r14[0], 0xBBAA_9988)

        wrong_gpr_effect = effect(
            "vmov", (register("s8"), register("r7")),
            ("r7",), ("s8",),
        )
        with self.assertRaisesRegex(MprojCacheError, "GPR-to-scalar VMOV differs"):
            self._run_synthetic_fp_unit(
                source_code=bytes.fromhex("107a04ee1eff2fe1"),
                cache_code=bytes.fromhex("c400271ec0035fd6"),
                effects=(wrong_gpr_effect,),
                gprs={7: 0x1234_5678},
            )
        vdup_d = effect(
            "vdup.32", (register("d8"), register("r0")),
            ("r0",), ("d8",),
        )
        for label, native in (
            ("wrong_gpr", "240c040e"),
            ("wrong_width", "040c044e"),
        ):
            with self.subTest(near_miss=label):
                with self.assertRaisesRegex(
                    MprojCacheError, "VDUP.32 operands differ"
                ):
                    self._run_synthetic_fp_unit(
                        source_code=bytes.fromhex("100b88ee1eff2fe1"),
                        cache_code=bytes.fromhex(native + "c0035fd6"),
                        effects=(vdup_d,),
                        gprs={0: 0x1234_5678},
                    )

    def test_fp_extended_precisions_execute_and_preserve_architectural_state(self) -> None:
        # Destination and source allocations deliberately differ across ISAs.
        cases = (
            ("vabs.f64", "ca8bb0ee", "c4c2601e", ("d8", "d10"), 8),
            ("vneg.f64", "4a8bb1ee", "c442611e", ("d8", "d10"), 8),
            ("vnmul.f64", "4c8b2aee", "c48a771e", ("d8", "d10", "d12"), 8),
            ("vsqrt.f32", "c74ab1ee", "c4c2211e", ("s8", "s14"), 4),
        )
        for mnemonic, arm, native, names, width in cases:
            edges = ((0x80000000, 0x40800000, 0xBF800000, 0x7F800000,
                      0x7FC01234, 0x7F800001, 1) if width == 4 else
                     (0x8000000000000000, 0x4010000000000000, 0xBFF0000000000000,
                      0x7FF0000000000000, 0x7FF8000000001234, 0x7FF0000000000001, 1))
            effect = {
                "side": "arm32_source", "mnemonic": mnemonic,
                "register_reads": names[1:], "register_writes": names[:1],
                "operands": [{"type": "register", "name": name} for name in names],
            }
            for bits in edges:
                with self.subTest(mnemonic=mnemonic, edge=edges.index(bits)):
                    image = bytearray(bytes(range(256)))
                    start = int(names[1][1:]) * width
                    image[start:start + width] = bits.to_bytes(width, "little")
                    if len(names) == 3:
                        image[96:104] = (0x4000000000000000).to_bytes(8, "little")
                    source, cache = self._run_synthetic_fp_unit(
                        source_code=bytes.fromhex(arm + "1eff2fe1"),
                        cache_code=bytes.fromhex(native + "c0035fd6"),
                        effects=(effect,), vector_image=bytes(image),
                        cpsr=0xA0000010, fpscr=0x50000002,
                        validate_admission=True,
                    )
                    self.assertEqual(source.boundary, cache.boundary)
                    self.assertEqual(source.vector_image, cache.vector_image)
                    self.assertEqual(source.boundary.cpsr, 0xA0000010)
                    self.assertEqual(source.boundary.fpscr & 0xF0000002, 0x50000002)
                    destination = int(names[0][1:]) * width
                    result = int.from_bytes(source.vector_image[destination:destination + width], "little")
                    if mnemonic in {"vabs.f64", "vneg.f64"}:
                        expected = (bits & 0x7FFFFFFFFFFFFFFF if mnemonic == "vabs.f64"
                                    else bits ^ 0x8000000000000000)
                        self.assertEqual(result, expected)
                        self.assertEqual(source.boundary.fpscr, 0x50000002)
                    if bits == edges[1]:
                        self.assertEqual(result, {
                            "vabs.f64": 0x4010000000000000,
                            "vneg.f64": 0xC010000000000000,
                            "vnmul.f64": 0xC020000000000000,
                            "vsqrt.f32": 0x40000000,
                        }[mnemonic])

    def test_fp_extended_precision_rounding_and_controls(self) -> None:
        def run(mnemonic, arm, native, names, values, fpscr):
            width = 4 if mnemonic.endswith(".f32") else 8
            vector = bytearray(256)
            for name, value in zip(names[1:], values, strict=True):
                offset = int(name[1:]) * width
                vector[offset:offset + width] = value.to_bytes(width, "little")
            effect = {
                "side": "arm32_source", "mnemonic": mnemonic,
                "register_reads": names[1:], "register_writes": names[:1],
                "operands": [{"type": "register", "name": name} for name in names],
            }
            source, cache = self._run_synthetic_fp_unit(
                source_code=bytes.fromhex(arm + "1eff2fe1"),
                cache_code=bytes.fromhex(native + "c0035fd6"),
                effects=(effect,), vector_image=bytes(vector), fpscr=fpscr,
            )
            self.assertEqual(source.boundary, cache.boundary)
            self.assertEqual(source.vector_image, cache.vector_image)
            self.assertEqual(source.boundary.fpscr & 0x03C00000, fpscr & 0x03C00000)
            start = int(names[0][1:]) * width
            return int.from_bytes(source.vector_image[start:start + width], "little"), source.boundary.fpscr

        for mode in range(4):
            with self.subTest(rounding=mode):
                bits, status = run("vsqrt.f32", "c74ab1ee", "c4c2211e", ("s8", "s14"),
                                   (0x40000000,), mode << 22)
                self.assertEqual(bits, 0x3FB504F4 if mode == 1 else 0x3FB504F3)
                self.assertTrue(status & (1 << 4))
                _, status = run("vnmul.f64", "4c8b2aee", "c48a771e", ("d8", "d10", "d12"),
                                (0x3FF0000000000001, 0x3FF0000000000001), mode << 22)
                self.assertTrue(status & (1 << 4))
        for mnemonic, arm, native, names, nan, zero in (
            ("vsqrt.f32", "c74ab1ee", "c4c2211e", ("s8", "s14"), (0x7FC01234,), (1,)),
            ("vnmul.f64", "4c8b2aee", "c48a771e", ("d8", "d10", "d12"),
             (0x7FF8000000001234, 0x3FF0000000000000), (1, 0x3FF0000000000000)),
        ):
            with self.subTest(mnemonic=mnemonic, control="DN"):
                _, status = run(mnemonic, arm, native, names, nan, (1 << 25) | 1)
                self.assertTrue(status & 1)  # Preexisting IOC stays sticky.
            with self.subTest(mnemonic=mnemonic, control="FZ"):
                _, status = run(mnemonic, arm, native, names, zero, 1 << 24)
                self.assertTrue(status & (1 << 7))

    def test_fp_compare_f64_register_zero_signaling_and_transfer(self) -> None:
        transfer = {
            "side": "arm32_source", "mnemonic": "vmrs",
            "register_reads": ["fpscr_nzcv"], "register_writes": ["cpsr"],
            "operands": [{"type": "register", "name": name}
                         for name in ("apsr_nzcv", "fpscr")],
        }
        edges = ((0, 6, False), (0x8000000000000000, 6, False),
                 (0x3FF0000000000000, 2, False), (0xBFF0000000000000, 8, False),
                 (0x7FF0000000000000, 2, False),
                 (0x7FF8000000001234, 3, False), (0x7FF0000000000001, 3, True))
        for signaling in (False, True):
            for zero in (False, True):
                mnemonic = "vcmpe.f64" if signaling else "vcmp.f64"
                arm = ("c0abb5ee" if signaling else "40abb5ee") if zero else (
                    "ccabb4ee" if signaling else "4cabb4ee")
                native = ("d822601e" if signaling else "c822601e") if zero else (
                    "d022771e" if signaling else "c022771e")
                effect = {
                    "side": "arm32_source", "mnemonic": mnemonic,
                    "register_reads": ["d10"] if zero else ["d10", "d12"],
                    "register_writes": ["fpscr_nzcv"],
                    "operands": [{"type": "register", "name": "d10"},
                                 {"type": "floating_point", "value": 0.0} if zero else
                                 {"type": "register", "name": "d12"}],
                }
                for bits, nzcv, snan in edges:
                    with self.subTest(mnemonic=mnemonic, zero=zero, outcome=nzcv, snan=snan):
                        vector = bytearray(256)
                        vector[80:88] = bits.to_bytes(8, "little")
                        # Both folded VMRS and independent FPSCR ownership.
                        for vmrs in (False, True):
                            source, cache = self._run_synthetic_fp_unit(
                                source_code=bytes.fromhex(arm + ("10faf1ee" if vmrs else "") + "1eff2fe1"),
                                cache_code=bytes.fromhex(native + "c0035fd6"),
                                effects=(effect, transfer) if vmrs else (effect,),
                                vector_image=bytes(vector), cpsr=0xA0000010, fpscr=2,
                                validate_admission=True,
                            )
                            self.assertEqual(source.boundary, cache.boundary)
                            self.assertEqual(source.vector_image, cache.vector_image)
                            self.assertEqual(source.boundary.fpscr, (nzcv << 28) | 2 | int(snan or (signaling and nzcv == 3)))
                            self.assertEqual(source.boundary.cpsr >> 28, nzcv if vmrs else 0xA)

    def test_fp_extended_precision_boundaries_and_f64_directed_inputs(self) -> None:
        import capstone
        import math
        import struct
        from armport.mproj_cfg import _solve_f64_compare_input
        from armport.mproj_fp_semantics import (
            MPROJ_FP_SEMANTICS_VERSION, MPROJ_FP_EXTENDED_PRECISIONS_VERSION,
            classify_mproj_fp_source_mnemonic, mproj_fp_semantics_version,
            validate_mproj_fp_source_shapes,
        )

        def effect(mnemonic, names, *, compare=False):
            return {"side": "arm32_source", "mnemonic": mnemonic,
                    "register_reads": names if compare else names[1:],
                    "register_writes": ["fpscr_nzcv"] if compare else names[:1],
                    "operands": [{"type": "register", "name": name} for name in names]}

        decoder = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
        decoder.detail = True
        for mnemonic, names in (
            ("vabs.f64", ("d8", "d10")), ("vneg.f64", ("d8", "d10")),
            ("vnmul.f64", ("d8", "d10", "d12")), ("vsqrt.f32", ("s8", "s14")),
            ("vcmp.f64", ("d10", "d12")), ("vcmpe.f64", ("d10", "d12")),
        ):
            compare = mnemonic.startswith("vcmp")
            item = effect(mnemonic, names, compare=compare)
            validate_mproj_fp_source_shapes((item,))
            self.assertEqual(mproj_fp_semantics_version((item,)), MPROJ_FP_EXTENDED_PRECISIONS_VERSION)
            self.assertIsNotNone(classify_mproj_fp_source_mnemonic(mnemonic))
            for bad in (
                {**item, "mnemonic": mnemonic.replace(".", "ne.", 1)},
                effect(mnemonic, tuple(("s" if n[0] == "d" else "d") + n[1:] for n in names), compare=compare),
                {**item, "operands": item["operands"][:-1]},
            ):
                with self.assertRaises(MprojCacheError):
                    validate_mproj_fp_source_shapes((bad,))
        self.assertEqual(mproj_fp_semantics_version((effect("vabs.f32", ("s8", "s10")),)), MPROJ_FP_SEMANTICS_VERSION)
        for mnemonic in ("vabs.f16", "vneg.f16", "vnmul.f16", "vsqrt.f16", "vcmp.f16", "vcmpe.f16"):
            self.assertIsNone(classify_mproj_fp_source_mnemonic(mnemonic))

        compare = effect("vcmpe.f64", ("d10", "d12"), compare=True)
        unit = SimpleNamespace(cache_start=0, cache_end=4, normalized_effects=(compare,))
        for code in ("c022771e", "d022371e", "d822601e"):
            decoded = {i.address: i for i in decoder.disasm(bytes.fromhex(code), 0)}
            with self.assertRaises(MprojCacheError):
                # Wrong signaling/width, or register replaced with zero.
                _validate_fp_transfer_cache_shape(unit, decoded, None)
                _materialize_cache_unit_vector_live_ins(engine=None, unit=unit, decoded=decoded, vector_image=bytes(256))

        for left, right in ((0, 3), (17, 31)):
            compare = effect("vcmp.f64", (f"d{left}", f"d{right}"), compare=True)
            # Exact sign producers generalize independently of the D allocation.
            prefix = (effect("vneg.f64", (f"d{left}", f"d{left}")),)
            for condition in ("eq", "gt", "lt", "vs"):
                for taken in (False, True):
                    solved = _solve_f64_compare_input(effects=(*prefix, compare), compare_index=1,
                        condition=condition, desired_taken=taken)
                    self.assertIsNotNone(solved)
                    self.assertEqual(set(solved), {2 * left, 2 * left + 1, 2 * right, 2 * right + 1})
                    def value(index):
                        bits = solved[2 * index] | (solved[2 * index + 1] << 32)
                        return struct.unpack("<d", bits.to_bytes(8, "little"))[0]
                    a, b = -value(left), value(right)
                    holds = {"eq": a == b, "gt": a > b, "lt": a < b or math.isnan(a) or math.isnan(b),
                             "vs": math.isnan(a) or math.isnan(b)}[condition]
                    self.assertEqual(holds, taken)
            for clobber in (f"s{left * 2 + 1}", f"d{left}", f"q{left // 2}"):
                bad = effect("vldr", (clobber,))
                self.assertIsNone(_solve_f64_compare_input(effects=(bad, compare), compare_index=1,
                    condition="gt", desired_taken=True))
        compare = effect("vcmp.f64", ("d0", "d1"), compare=True)
        self.assertIsNone(_solve_f64_compare_input(effects=(compare,), compare_index=0,
            condition="gt", desired_taken=True, initial_vector_overrides={0: 0, 1: 0, 2: 0, 3: 0}))
        self.assertIsNone(_solve_f64_compare_input(effects=(compare,), compare_index=0,
            condition="gt", desired_taken=True, initial_vector_overrides={0: 1, 1: 0, 2: 0, 3: 0}))
        transfer = {"side": "arm32_source", "mnemonic": "vmrs",
                    "register_reads": ["fpscr_nzcv"], "register_writes": ["cpsr"],
                    "operands": [{"type": "register", "name": name} for name in ("apsr_nzcv", "fpscr")]}
        branch = {"side": "arm32_source", "mnemonic": "bgt",
                  "register_reads": ["cpsr"], "register_writes": ["pc"], "operands": [],
                  "control_flow": {"kind": "conditional_direct_branch", "mnemonic": "bgt", "target_guest_pc": 0x1900}}
        for zero in (False, True):
            item = compare if not zero else {**compare, "register_reads": ["d0"],
                "operands": [compare["operands"][0], {"type": "immediate", "value": 0}]}
            recipes, rejected = build_directed_path_recipes(
                source_instructions=tuple(MprojSourceInstruction(0x1800 + i * 4, MprojIsaState.ARM, 4) for i in range(3)),
                effects=(item, transfer, branch),
            )
            self.assertEqual(rejected, ())
            self.assertEqual({r.desired_outcome for r in recipes}, {"taken", "fallthrough"})
            self.assertTrue(all(r.derivation == "backward_exact_f64_compare_inputs" for r in recipes))

    def test_fpscr_exception_stickiness_controls_and_edges_match(self) -> None:
        def binary_effect(mnemonic: str) -> dict[str, object]:
            precision = mnemonic.rpartition(".")[2]
            destination, left, right = (
                ("d8", "d10", "d12")
                if precision == "f64"
                else ("s8", "s14", "s16")
            )
            return {
                "side": "arm32_source",
                "mnemonic": mnemonic,
                "register_reads": [left, right],
                "register_writes": [destination],
                "operands": [
                    {"type": "register", "name": destination},
                    {"type": "register", "name": left},
                    {"type": "register", "name": right},
                ],
            }

        def unary_effect(mnemonic: str) -> dict[str, object]:
            return {
                "side": "arm32_source",
                "mnemonic": mnemonic,
                "register_reads": ["d10"],
                "register_writes": ["d8"],
                "operands": [
                    {"type": "register", "name": "d8"},
                    {"type": "register", "name": "d10"},
                ],
            }

        def run_binary(
            mnemonic: str,
            arm: str,
            native: str,
            left: int,
            right: int,
            *,
            fpscr: int = 0,
            cpsr: int = 0x10,
        ) -> MprojConcreteState:
            width = 8 if mnemonic.endswith(".f64") else 4
            left_index, right_index = ((10, 12) if width == 8 else (14, 16))
            vector = bytearray(256)
            vector[left_index * width:(left_index + 1) * width] = left.to_bytes(
                width, "little"
            )
            vector[right_index * width:(right_index + 1) * width] = right.to_bytes(
                width, "little"
            )
            source_state, cache_state = self._run_synthetic_fp_unit(
                source_code=bytes.fromhex(arm + "1eff2fe1"),
                cache_code=bytes.fromhex(native + "c0035fd6"),
                effects=(binary_effect(mnemonic),),
                vector_image=bytes(vector),
                fpscr=fpscr,
                cpsr=cpsr,
            )
            self.assertEqual(source_state.boundary, cache_state.boundary)
            self.assertEqual(source_state.vector_image, cache_state.vector_image)
            return source_state

        def run_sqrt(value: int, *, fpscr: int = 0) -> MprojConcreteState:
            vector = bytearray(256)
            vector[80:88] = value.to_bytes(8, "little")
            source_state, cache_state = self._run_synthetic_fp_unit(
                source_code=bytes.fromhex("ca8bb1ee1eff2fe1"),
                cache_code=bytes.fromhex("c4c2611ec0035fd6"),
                effects=(unary_effect("vsqrt.f64"),),
                vector_image=bytes(vector),
                fpscr=fpscr,
            )
            self.assertEqual(source_state.boundary, cache_state.boundary)
            self.assertEqual(source_state.vector_image, cache_state.vector_image)
            return source_state

        status_cases = (
            (
                "invalid_sqrt", run_sqrt,
                (0xBFF0_0000_0000_0000,), {}, 1 << 0,
            ),
            (
                "divide_by_zero", run_binary,
                ("vdiv.f32", "084a87ee", "c41a371e", 0x3F80_0000, 0),
                {}, 1 << 1,
            ),
            (
                "overflow", run_binary,
                (
                    "vmul.f32", "084a27ee", "c40a371e",
                    0x7F7F_FFFF, 0x4000_0000,
                ),
                {}, (1 << 2) | (1 << 4),
            ),
            (
                "underflow", run_binary,
                (
                    "vmul.f32", "084a27ee", "c40a371e",
                    0x0080_0000, 0x3DCC_CCCD,
                ),
                {}, (1 << 3) | (1 << 4),
            ),
            (
                "input_denormal", run_binary,
                ("vadd.f32", "084a37ee", "c42a371e", 1, 0),
                {"fpscr": 1 << 24}, (1 << 7),
            ),
        )
        for label, operation, arguments, keywords, expected in status_cases:
            with self.subTest(status=label):
                result = operation(*arguments, **keywords)
                self.assertEqual(result.boundary.fpscr & expected, expected)

        sqrt_edges = (
            ("positive_infinity", 0x7FF0_0000_0000_0000, 0),
            ("negative_zero", 0x8000_0000_0000_0000, 0),
            ("quiet_nan", 0x7FF8_0000_0000_1234, 0),
            ("signaling_nan", 0x7FF0_0000_0000_0001, 1),
        )
        for label, value, expected_ioc in sqrt_edges:
            with self.subTest(sqrt_edge=label):
                result = run_sqrt(value)
                self.assertEqual(result.boundary.fpscr & 1, expected_ioc)
                if label == "negative_zero":
                    self.assertEqual(
                        int.from_bytes(result.vector_image[64:72], "little"),
                        0x8000_0000_0000_0000,
                    )

        status_bits = (1 << 0, 1 << 1, 1 << 2, 1 << 3, 1 << 4, 1 << 7)
        for bit in status_bits:
            with self.subTest(sticky=bit, operation="exact"):
                exact = run_binary(
                    "vadd.f32", "084a37ee", "c42a371e",
                    0x3F80_0000, 0x3F80_0000, fpscr=bit,
                )
                self.assertEqual(exact.boundary.fpscr & bit, bit)
            with self.subTest(sticky=bit, operation="exceptional"):
                exceptional = run_binary(
                    "vdiv.f32", "084a87ee", "c41a371e",
                    0x3F80_0000, 0, fpscr=bit,
                )
                self.assertEqual(
                    exceptional.boundary.fpscr & (bit | (1 << 1)),
                    bit | (1 << 1),
                )

        control_mask = 0b111 << 24
        exact_controls = run_binary(
            "vadd.f32", "084a37ee", "c42a371e",
            0x3F80_0000, 0x3F80_0000, fpscr=control_mask,
        )
        self.assertEqual(exact_controls.boundary.fpscr & control_mask, control_mask)
        default_nan = run_binary(
            "vadd.f32", "084a37ee", "c42a371e",
            0x7FC1_2345, 0x3F80_0000, fpscr=1 << 25,
        )
        self.assertEqual(
            int.from_bytes(default_nan.vector_image[32:36], "little"),
            0x7FC0_0000,
        )
        separated = run_binary(
            "vadd.f32", "084a37ee", "c42a371e",
            0x3F80_0000, 0x3F80_0000,
            fpscr=0x5000_0000,
            cpsr=0xA000_0010,
        )
        self.assertEqual(separated.boundary.cpsr & 0xF000_0000, 0xA000_0000)
        self.assertEqual(separated.boundary.fpscr & 0xF000_0000, 0x5000_0000)
        f64 = run_binary(
            "vadd.f64", "0c8b3aee", "c42a771e",
            0x3FF8_0000_0000_0000,
            0xBFE0_0000_0000_0000,
        )
        self.assertEqual(
            int.from_bytes(f64.vector_image[64:72], "little"),
            0x3FF0_0000_0000_0000,
        )

    def test_fpscr_rounding_modes_apply_to_arithmetic_and_conversion(self) -> None:
        add_effect = {
            "side": "arm32_source",
            "mnemonic": "vadd.f32",
            "register_reads": ["s14", "s16"],
            "register_writes": ["s8"],
            "operands": [
                {"type": "register", "name": "s8"},
                {"type": "register", "name": "s14"},
                {"type": "register", "name": "s16"},
            ],
        }
        conversion_effect = {
            "side": "arm32_source",
            "mnemonic": "vcvt.f32.s32",
            "register_reads": ["s14"],
            "register_writes": ["s8"],
            "operands": [
                {"type": "register", "name": "s8"},
                {"type": "register", "name": "s14"},
            ],
        }
        expected_add = (
            0x3F80_0000,
            0x3F80_0001,
            0x3F80_0000,
            0x3F80_0000,
        )
        expected_conversion = (
            0x4F00_0000,
            0x4F00_0000,
            0x4EFF_FFFF,
            0x4EFF_FFFF,
        )
        for mode in range(4):
            with self.subTest(rounding_mode=mode, operation="arithmetic"):
                vector = bytearray(256)
                vector[56:60] = (0x3F80_0000).to_bytes(4, "little")
                vector[64:68] = (0x3380_0000).to_bytes(4, "little")
                source, cache = self._run_synthetic_fp_unit(
                    source_code=bytes.fromhex("084a37ee1eff2fe1"),
                    cache_code=bytes.fromhex("c42a371ec0035fd6"),
                    effects=(add_effect,),
                    vector_image=bytes(vector),
                    fpscr=mode << 22,
                )
                self.assertEqual(source.boundary, cache.boundary)
                self.assertEqual(source.vector_image, cache.vector_image)
                self.assertEqual(
                    int.from_bytes(source.vector_image[32:36], "little"),
                    expected_add[mode],
                )
            with self.subTest(rounding_mode=mode, operation="conversion"):
                vector = bytearray(256)
                vector[56:60] = (0x7FFF_FFFF).to_bytes(4, "little")
                source, cache = self._run_synthetic_fp_unit(
                    source_code=bytes.fromhex("c74ab8ee1eff2fe1"),
                    cache_code=bytes.fromhex("c4da215ec0035fd6"),
                    effects=(conversion_effect,),
                    vector_image=bytes(vector),
                    fpscr=mode << 22,
                )
                self.assertEqual(source.boundary, cache.boundary)
                self.assertEqual(source.vector_image, cache.vector_image)
                self.assertEqual(
                    int.from_bytes(source.vector_image[32:36], "little"),
                    expected_conversion[mode],
                )
                self.assertTrue(source.boundary.fpscr & (1 << 4))

    def test_expanded_accumulates_execute_arm32_against_aarch64(self) -> None:
        def effect(
            mnemonic: str,
            destination: str = "s8",
            left: str = "s14",
            right: str = "s16",
        ) -> dict[str, object]:
            return {
                "side": "arm32_source",
                "mnemonic": mnemonic,
                "register_reads": [destination, left, right],
                "register_writes": [destination],
                "operands": [
                    {"type": "register", "name": name}
                    for name in (destination, left, right)
                ],
            }

        cases = (
            (
                "vmla.f32", "084a07ee",
                "d80a371e842a381e", "s14", "s16",
            ),
            (
                "vmls.f32", "484a07ee",
                "d88a371e842a381e", "s14", "s16",
            ),
            (
                "vnmla.f32", "484a17ee",
                "9842211ec48a371e042b241e", "s14", "s16",
            ),
            (
                "vnmls.f32", "084a17ee",
                "9842211ec40a371e042b241e", "s14", "s16",
            ),
        )
        for mnemonic, arm, native, left, right in cases:
            with self.subTest(mnemonic=mnemonic):
                vector = bytearray(256)
                vector[32:36] = (0x3FC0_0000).to_bytes(4, "little")
                vector[56:60] = (0x4000_0000).to_bytes(4, "little")
                vector[64:68] = (0x4040_0000).to_bytes(4, "little")
                source, cache = self._run_synthetic_fp_unit(
                    source_code=bytes.fromhex(arm + "1eff2fe1"),
                    cache_code=bytes.fromhex(native + "c0035fd6"),
                    effects=(effect(mnemonic, left=left, right=right),),
                    vector_image=bytes(vector),
                )
                self.assertEqual(source.boundary, cache.boundary)
                self.assertEqual(source.vector_image, cache.vector_image)

    def test_f64_accumulates_execute_rounding_and_exception_edges(self) -> None:
        cases = (
            ("vmla.f64", "0c8b0aee", "d80a771e842a781e", 0x401E000000000000),
            ("vmls.f64", "4c8b0aee", "d88a771e842a781e", 0xC012000000000000),
            ("vnmla.f64", "4c8b1aee", "9842611ec48a771e042b641e", 0xC01E000000000000),
            ("vnmls.f64", "0c8b1aee", "9842611ec40a771e042b641e", 0x4012000000000000),
        )
        one = 0x3FF0000000000000
        scenarios = [
            ("finite", (0x3FF8000000000000, 0x4000000000000000, 0x4008000000000000), 0),
            ("signed_zero", (0x8000000000000000, 0, one), 0),
            ("invalid_product", (one, 0, 0x7FF0000000000000), 0),
            ("qnan_priority", (0x7FF8000000001234, 0x7FF8000000005678, one), 0),
            ("snan", (one, 0x7FF0000000000001, one), 0),
            ("default_nan", (0x7FF8000000001234, one, one), 1 << 25),
            ("subnormal", (0, 1, one), 0),
            ("flush_to_zero", (0, 1, one), 1 << 24),
            ("underflow", (0, 0x0010000000000000, 0x3CA0000000000000), 0),
            ("overflow", (0, 0x7FEFFFFFFFFFFFFF, 0x4000000000000000), 0),
        ]
        # Product rounds to 1 before cancellation (a fused operation differs).
        scenarios.extend(
            (f"rounding_{mode}", (one, one + 1, one - 2), mode << 22)
            for mode in range(4)
        )
        for mnemonic, arm, native, finite_expected in cases:
            effect = {
                "side": "arm32_source", "mnemonic": mnemonic,
                "register_reads": ["d8", "d10", "d12"], "register_writes": ["d8"],
                "operands": [{"type": "register", "name": n} for n in ("d8", "d10", "d12")],
            }
            for label, values, controls in scenarios:
                with self.subTest(mnemonic=mnemonic, case=label):
                    if label.startswith("rounding") and mnemonic in {"vmla.f64", "vnmla.f64"}:
                        values = (values[0] | (1 << 63), *values[1:])
                    vector = bytearray(bytes(range(256)))
                    for register, value in zip((8, 10, 12), values, strict=True):
                        vector[register * 8:register * 8 + 8] = value.to_bytes(8, "little")
                    source, cache = self._run_synthetic_fp_unit(
                        source_code=bytes.fromhex(arm + "1eff2fe1"),
                        cache_code=bytes.fromhex(native + "c0035fd6"),
                        effects=(effect,), vector_image=bytes(vector),
                        cpsr=0xA0000010, fpscr=controls | 0x50000002,
                        validate_admission=True,
                    )
                    self.assertEqual(source.boundary, cache.boundary)
                    self.assertEqual(source.vector_image, cache.vector_image)
                    self.assertEqual(source.boundary.cpsr, 0xA0000010)
                    self.assertEqual(source.boundary.fpscr & 0xF3C00002, controls | 0x50000002)
                    result = int.from_bytes(source.vector_image[64:72], "little")
                    if label == "finite":
                        self.assertEqual(result, finite_expected)
                    elif label == "rounding_0":
                        self.assertEqual(result, 0)
                        self.assertTrue(source.boundary.fpscr & (1 << 4))
                    elif label in {"invalid_product", "snan"}:
                        self.assertTrue(source.boundary.fpscr & 1)
                    elif label == "flush_to_zero":
                        self.assertTrue(source.boundary.fpscr & (1 << 7))

    def test_f64_accumulates_mapping_boundary_aliases_and_identity_scope(self) -> None:
        import capstone
        from armport.mproj_fp_semantics import (
            MPROJ_FP_SEMANTICS_VERSION, MPROJ_FP_EXTENDED_PRECISIONS_VERSION,
            MPROJ_FP_F64_ACCUMULATES_VERSION, MPROJ_FP_ORDERED_ACCUMULATES_VERSION,
            mproj_fp_semantics_version,
        )

        decoder = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
        decoder.detail = True

        def effect(mnemonic, names):
            return {"side": "arm32_source", "mnemonic": mnemonic,
                    "register_reads": names, "register_writes": names[:1],
                    "operands": [{"type": "register", "name": n} for n in names]}

        def mapping(item, code):
            return _materialize_cache_unit_vector_live_ins(
                engine=None,
                unit=SimpleNamespace(cache_start=0, cache_end=len(code), normalized_effects=(item,)),
                decoded={i.address: i for i in decoder.disasm(code, 0)},
                vector_image=bytes(range(256)),
            )

        for base, native in (
            ("vmla", "d80a771e842a781e"), ("vmls", "d88a771e842a781e"),
            ("vnmla", "9842611ec48a771e042b641e"),
            ("vnmls", "9842611ec40a771e042b641e"),
        ):
            code = bytes.fromhex(native)
            for names in (("d8", "d10", "d12"), ("d31", "d18", "d23"),
                          ("d8", "d8", "d12"), ("d8", "d10", "d8"),
                          ("d8", "d10", "d10"), ("d8", "d8", "d8")):
                with self.subTest(base=base, names=names):
                    item = effect(base + ".f64", names)
                    self.assertEqual(mapping(item, code)[names[0]].host_name, "d4")
            item = effect(base + ".f64", ("d8", "d10", "d12"))
            extended = effect("vabs.f64", ("d8", "d10"))
            self.assertEqual(mproj_fp_semantics_version((extended,)), MPROJ_FP_EXTENDED_PRECISIONS_VERSION)
            for effects in ((item, extended), (extended, item)):
                self.assertEqual(
                    mproj_fp_semantics_version(iter(effects)),
                    MPROJ_FP_ORDERED_ACCUMULATES_VERSION
                    if effects[0] is extended else MPROJ_FP_F64_ACCUMULATES_VERSION,
                )
            self.assertEqual(mproj_fp_semantics_version((effect(base + ".f32", ("s8", "s10", "s12")),)), MPROJ_FP_SEMANTICS_VERSION)
            for bad in (
                effect(base + "ne.f64", ("d8", "d10", "d12")),
                effect(base + ".f16", ("s8", "s10", "s12")),
                effect(base + ".f64", ("d8", "s10", "d12")),
                effect(base + ".f64", ("d8", "d10")),
                {**item, "operands": [dict(o, vector_index=0) for o in item["operands"]]},
            ):
                with self.subTest(base=base, boundary="source"):
                    with self.assertRaisesRegex(MprojCacheError, "MPROJ_FP_SHAPE"):
                        mapping(bad, code)
            # Fused operations, wrong width/sign, reversed order, and a
            # temporary clobbering a still-live input must all fail closed.
            wrong_sign = bytearray(code)
            multiply_offset = 4 if base.startswith("vn") else 0
            wrong_sign[multiply_offset + 1] ^= 0x80
            clobbered = bytearray(code)
            # The second operation reads the temporary before its intended use:
            # FN* reads the negated destination, or FADD reads the product twice.
            clobbered[4:8] = (
                (int.from_bytes(code[4:8], "little") & ~(31 << 5)) | (24 << 5)
            ).to_bytes(4, "little")
            wrong_width = b"".join(
                (int.from_bytes(code[i:i + 4], "little") & ~(1 << 22)).to_bytes(4, "little")
                for i in range(0, len(code), 4)
            )
            for bad_code in (bytes.fromhex("c458471f"), wrong_width, bytes(wrong_sign),
                             code[4:] + code[:4], bytes(clobbered)):
                with self.subTest(base=base, boundary="lowering"):
                    with self.assertRaisesRegex(MprojCacheError, "expanded accumulate sequence differs"):
                        mapping(item, bad_code)

    def test_fp_memory_success_writeback_and_predication_match(self) -> None:
        def scalar_effect(
            mnemonic: str, register: str, *, load: bool
        ) -> dict[str, object]:
            return {
                "side": "arm32_source",
                "mnemonic": mnemonic,
                "register_reads": ["r1", *(() if load else (register,))],
                "register_writes": [register] if load else [],
                "operands": [
                    {"type": "register", "name": register},
                    {
                        "type": "memory", "base": "r1", "index": None,
                        "displacement": 0, "scale": 1,
                        "shift_type": 0, "shift_value": 0,
                    },
                ],
                "writeback": False,
            }

        scalar_cases = (
            ("vldr", "s8", True, "004a91ed", "240040bd", 4, 0x80),
            ("vstr", "s8", False, "004a81ed", "240000bd", 4, 0x80),
            ("vldr", "s8", True, "004a91ed", "240040bc", 4, 0x88),
            ("vstr", "s8", False, "004a81ed", "240000bc", 4, 0x88),
            # Four-byte alignment is admitted for the ARM D-register transfer;
            # this address deliberately is not eight-byte aligned.
            ("vldr", "d8", True, "008b91ed", "240040fd", 8, 0x84),
            ("vstr", "d8", False, "008b81ed", "240000fd", 8, 0x84),
            ("vldr", "d8", True, "008b91ed", "240040fc", 8, 0x8C),
            ("vstr", "d8", False, "008b81ed", "240000fc", 8, 0x8C),
        )
        for mnemonic, register, load, arm, native, width, offset in scalar_cases:
            with self.subTest(mnemonic=mnemonic, register=register):
                payload = bytes(range(0x31, 0x31 + width))
                vector = bytearray(256)
                vector_offset = int(register[1:]) * width
                if not load:
                    vector[vector_offset:vector_offset + width] = payload
                source, cache = self._run_synthetic_fp_unit(
                    source_code=bytes.fromhex(arm + "1eff2fe1"),
                    cache_code=bytes.fromhex(native + "c0035fd6"),
                    effects=(scalar_effect(mnemonic, register, load=load),),
                    vector_image=bytes(vector),
                    gprs={1: GUEST_DATA_BASE + offset},
                    guest_data_patches=(
                        ((offset, payload),) if load else ()
                    ),
                )
                self.assertEqual(source.boundary, cache.boundary)
                self.assertEqual(source.vector_image, cache.vector_image)
                self.assertEqual(source.memory, cache.memory)
                if load:
                    self.assertEqual(
                        source.vector_image[vector_offset:vector_offset + width],
                        payload,
                    )
                else:
                    self.assertEqual(
                        source.memory[0].data[offset:offset + width], payload
                    )

        with self.assertRaisesRegex(MprojCacheError, "MPROJ_VECTOR_MAPPING"):
            self._run_synthetic_fp_unit(
                source_code=bytes.fromhex("004a91ed1eff2fe1"),
                # LDUR Q4,[X1] is not a scalar-S lowering.
                cache_code=bytes.fromhex("2400c03cc0035fd6"),
                effects=(scalar_effect("vldr", "s8", load=True),),
                vector_image=bytes(256),
                gprs={1: GUEST_DATA_BASE + 0x80},
                guest_data_patches=((0x80, bytes(16)),),
            )

        def structure_effect(
            mnemonic: str,
            registers: tuple[str, ...],
            *,
            load: bool,
            writeback: bool,
        ) -> dict[str, object]:
            return {
                "side": "arm32_source",
                "mnemonic": mnemonic,
                "register_reads": ["r2", *(() if load else registers)],
                "register_writes": [*registers, *(("r2",) if writeback else ())]
                if load
                else (["r2"] if writeback else []),
                "operands": [
                    *(
                        {"type": "register", "name": register}
                        for register in registers
                    ),
                    {
                        "type": "memory", "base": "r2", "index": None,
                        "displacement": 0, "scale": 1,
                        "shift_type": 0, "shift_value": 0,
                    },
                ],
                "writeback": writeback,
            }

        structure_cases = (
            (
                "one_d_load", "vld1.8", ("d16",), True, False,
                "0f0762f4", "5070400c", 8,
            ),
            (
                "one_d_store", "vst1.8", ("d16",), False, False,
                "0f0742f4", "5070000c", 8,
            ),
            (
                "two_d_load", "vld1.32", ("d16", "d17"), True, False,
                "8f0a62f4", "5078404c", 16,
            ),
            (
                "two_d_store", "vst1.32", ("d16", "d17"), False, False,
                "8f0a42f4", "5078004c", 16,
            ),
            (
                "writeback_load", "vld1.64", ("d16", "d17"), True, True,
                "cd0a62f4", "507cdf4c", 16,
            ),
            (
                "writeback_store", "vst1.64", ("d16", "d17"), False, True,
                "cd0a42f4", "507c9f4c", 16,
            ),
        )
        for label, mnemonic, registers, load, writeback, arm, native, width in (
            structure_cases
        ):
            with self.subTest(structure=label):
                offset = 0xA0
                payload = bytes(range(0x41, 0x41 + width))
                vector = bytearray(256)
                if not load:
                    vector[128:128 + width] = payload
                source, cache = self._run_synthetic_fp_unit(
                    source_code=bytes.fromhex(arm + "1eff2fe1"),
                    cache_code=bytes.fromhex(native + "c0035fd6"),
                    effects=(
                        structure_effect(
                            mnemonic,
                            registers,
                            load=load,
                            writeback=writeback,
                        ),
                    ),
                    vector_image=bytes(vector),
                    gprs={2: GUEST_DATA_BASE + offset},
                    guest_data_patches=(
                        ((offset, payload),) if load else ()
                    ),
                )
                self.assertEqual(source.boundary, cache.boundary)
                self.assertEqual(source.vector_image, cache.vector_image)
                self.assertEqual(source.memory, cache.memory)
                self.assertEqual(
                    source.boundary.gpr_r0_r14[2],
                    GUEST_DATA_BASE + offset + (width if writeback else 0),
                )

        for load, arm, native in (
            (True, "004a910d", "41000054240040bd"),
            (False, "004a810d", "41000054240000bd"),
        ):
            source_effect = scalar_effect(
                "vldreq" if load else "vstreq", "s8", load=load
            )
            for taken in (True, False):
                with self.subTest(
                    predicate="taken" if taken else "suppressed", load=load
                ):
                    offset = 0xC0
                    payload = bytes.fromhex("67452381")
                    vector = bytearray(256)
                    vector[32:36] = (
                        bytes.fromhex("a5a5a5a5") if load else payload
                    )
                    address = (
                        GUEST_DATA_BASE + offset if taken else 0xDEAD_0000
                    )
                    source, cache = self._run_synthetic_fp_unit(
                        source_code=bytes.fromhex(arm + "1eff2fe1"),
                        cache_code=bytes.fromhex(native + "c0035fd6"),
                        effects=(source_effect,),
                        vector_image=bytes(vector),
                        gprs={1: address},
                        cpsr=0x4000_0010 if taken else 0x10,
                        guest_data_patches=(
                            ((offset, payload),) if load and taken else ()
                        ),
                    )
                    self.assertEqual(source.boundary, cache.boundary)
                    self.assertEqual(source.vector_image, cache.vector_image)
                    self.assertEqual(source.memory, cache.memory)
                    if not taken:
                        self.assertEqual(source.vector_image[32:36], vector[32:36])
                        self.assertEqual(source.boundary.fpscr, 0)

    def test_fp_canonical_vector_stack_and_folded_literal_contracts(self) -> None:
        def register(name: str) -> dict[str, object]:
            return {"type": "register", "name": name}

        def arithmetic(
            mnemonic: str, destination: str, left: str, right: str
        ) -> dict[str, object]:
            return {
                "side": "arm32_source", "guest_pc": "0x0",
                "isa_state": "arm", "size": 4, "mnemonic": mnemonic,
                "register_reads": [left, right],
                "register_writes": [destination],
                "operands": [register(destination), register(left), register(right)],
            }

        cases = (
            (
                "scaled_s", bytes.fromhex("064a35ee1eff2fe1"),
                bytes.fromhex("eb3300bde92b40bd20292b1ec0035fd6"),
                arithmetic("vadd.f32", "s8", "s10", "s12"),
            ),
            (
                "unscaled_d", bytes.fromhex("0c8b3aee1eff2fe1"),
                bytes.fromhex("ea0306fce90345fc20296a1ec0035fd6"),
                arithmetic("vadd.f64", "d8", "d10", "d12"),
            ),
            (
                "q_alias", bytes.fromhex("484ab0ee1eff2fe1"),
                bytes.fromhex("ea17803de913c03d2041201ec0035fd6"),
                {
                    "side": "arm32_source", "guest_pc": "0x0",
                    "isa_state": "arm", "size": 4, "mnemonic": "vmov.f32",
                    "register_reads": ["s16"], "register_writes": ["s8"],
                    "operands": [register("s8"), register("s16")],
                },
            ),
        )
        image = bytes((index * 37 + 11) & 0xff for index in range(256))
        for label, arm, native, effect in cases:
            with self.subTest(label=label):
                source, cache = self._run_synthetic_fp_unit(
                    source_code=arm, cache_code=native, effects=(effect,),
                    vector_image=image, validate_admission=True,
                )
                self.assertEqual(source.boundary, cache.boundary)
                self.assertEqual(source.vector_image, cache.vector_image)

        literal_body = {
            "side": "arm32_source", "guest_pc": "0x0", "isa_state": "arm",
            "size": 4, "mnemonic": "vldr", "register_reads": ["pc"],
            "register_writes": ["s8"],
            "operands": [
                register("s8"),
                {"type": "memory", "base": "pc", "index": None,
                 "displacement": 0, "scale": 1,
                 "shift_type": 0, "shift_value": 0},
            ],
            "writeback": False,
        }
        literal = {**literal_body, "effect_id": stable_digest(literal_body)}
        source, cache = self._run_synthetic_fp_unit(
            source_code=bytes.fromhex("004a9fed1eff2fe100000000"),
            source_exit_pc=12,
            cache_code=bytes.fromhex("e003271ec0035fd6"),
            effects=(literal,), attach_literal_contracts=True,
        )
        self.assertEqual(source.vector_image, cache.vector_image)

        predicated_literal = {
            **literal,
            "mnemonic": "vldrlo",
        }
        for cpsr in (0x10, 0x2000_0010):
            with self.subTest(
                predicated_literal="loaded" if cpsr == 0x10 else "suppressed"
            ):
                source, cache = self._run_synthetic_fp_unit(
                    source_code=bytes.fromhex("004a9f3d1eff2fe100000000"),
                    cache_code=bytes.fromhex(
                        "42000054e003271ec0035fd6"
                    ),
                    effects=(predicated_literal,),
                    vector_image=bytes(range(256)),
                    cpsr=cpsr,
                    attach_literal_contracts=True,
                )
                self.assertEqual(source.vector_image, cache.vector_image)
        with self.assertRaisesRegex(
            MprojCacheError, "predicated FP inverse guard differs"
        ):
            self._run_synthetic_fp_unit(
                source_code=bytes.fromhex("004a9f3d1eff2fe100000000"),
                cache_code=bytes.fromhex("43000054e003271ec0035fd6"),
                effects=(predicated_literal,),
                attach_literal_contracts=True,
            )

        near_misses = (
            bytes.fromhex("293840bd20292b1ec0035fd6"),  # non-SP load
            bytes.fromhex("e953407d20292b1ec0035fd6"),  # H-width load
            bytes.fromhex("20292b1ee02700bdc0035fd6"),  # wrong store provenance
            bytes.fromhex("20292b1e4128231ec0035fd6"),  # trailing arithmetic
        )
        s_effect = arithmetic("vadd.f32", "s8", "s10", "s12")
        for native in near_misses:
            with self.subTest(near_miss=native[:4].hex()):
                with self.assertRaisesRegex(MprojCacheError, "MPROJ_VECTOR_MAPPING"):
                    self._run_synthetic_fp_unit(
                        source_code=bytes.fromhex("064a35ee1eff2fe1"),
                        cache_code=native, effects=(s_effect,), vector_image=image,
                    )

        for attach in (False,):
            with self.assertRaisesRegex(MprojCacheError, "MPROJ_VECTOR_MAPPING"):
                self._run_synthetic_fp_unit(
                    source_code=bytes.fromhex("004a9fed1eff2fe100000000"),
                    source_exit_pc=12,
                    cache_code=bytes.fromhex("e003271ec0035fd6"),
                    effects=(literal,), attach_literal_contracts=attach,
                )

        contract = MprojImmutableLiteralContract.create(
            source_sha256="a" * 64, source_effect_id="b" * 64,
            guest_pc=0, isa_state="arm", architectural_pc=8,
            literal_address=8, literal_bytes=bytes(4),
            relocation_interpretation={"type": "none", "symbol": None,
                                       "symbol_value": None, "addend": None,
                                       "section": None},
            destination_register="s8", materialization_kind="literal_value",
            addend=0, resulting_guest_value=0,
        )
        legacy = contract.as_record()
        legacy["contract_version"] = "typed-hash-bound-runtime-contract-v3-literals"
        legacy["contract_id"] = stable_digest({
            key: value for key, value in legacy.items()
            if key not in {"side", "contract_id"}
        })
        self.assertEqual(
            MprojImmutableLiteralContract.from_record(legacy).as_record(), legacy
        )
        stale = dict(legacy, resulting_guest_value="0x1")
        with self.assertRaisesRegex(MprojCacheError, "identity is stale"):
            MprojImmutableLiteralContract.from_record(stale)

    def test_fp_vector_projection_preserves_definitions_skipped_by_integer_branch(self) -> None:
        register = lambda name: {"type": "register", "name": name}
        effects = (
            {"side": "arm32_source", "mnemonic": "cmp",
             "register_reads": ["r0"], "register_writes": ["cpsr"],
             "operands": [register("r0"), {"type": "immediate", "value": 0}]},
            {"side": "arm32_source", "mnemonic": "beq",
             "register_reads": ["cpsr"], "register_writes": ["pc"],
             "operands": [], "control_flow": {"kind": "conditional_direct_branch"}},
            {"side": "arm32_source", "mnemonic": "vmov.f32",
             "register_reads": [], "register_writes": ["s0"],
             "operands": [register("s0"), {"type": "floating_point", "value": 0.5}]},
        )
        initial = bytes(range(256))
        for value in (0, 1):
            with self.subTest(branch_input=value):
                source, cache = self._run_synthetic_fp_unit(
                    source_code=bytes.fromhex("000050e30000000a000ab6ee1eff2fe1"),
                    cache_code=bytes.fromhex("1f0000714000005410102c1ec0035fd6"),
                    effects=effects, vector_image=initial, gprs={0: value},
                )
                self.assertEqual(source.vector_image, cache.vector_image)
                self.assertEqual(cache.vector_image[:4],
                                 initial[:4] if value == 0 else bytes.fromhex("0000003f"))
                self.assertEqual(cache.vector_image[4:], initial[4:])

        # An earlier definition in a different cache register must survive
        # when the later write is skipped, including after scratch allocation.
        first = {**effects[2], "operands": [register("s0"),
                                          {"type": "floating_point", "value": 1.0}]}
        for value in (0, 1):
            with self.subTest(redefinition_input=value):
                source, cache = self._run_synthetic_fp_unit(
                    source_code=bytes.fromhex("000ab7ee000050e30000000a000ab6ee1eff2fe1"),
                    cache_code=bytes.fromhex("11102e1e1f0000714000005410102c1ec0035fd6"),
                    effects=(first, *effects), vector_image=initial, gprs={0: value},
                )
                self.assertEqual(source.vector_image, cache.vector_image)
                self.assertEqual(cache.vector_image[:4],
                                 bytes.fromhex("0000803f") if value == 0 else bytes.fromhex("0000003f"))
        with self.assertRaisesRegex(MprojCacheError, "MPROJ_VECTOR_MAPPING"):
            self._run_synthetic_fp_unit(
                source_code=bytes.fromhex("000050e30000000a000ab6ee1eff2fe1"),
                cache_code=bytes.fromhex("1f0000714000005410106c1ec0035fd6"),
                effects=effects, vector_image=initial, gprs={0: 0},
            )

    def test_fp_compare_transfer_drives_predicated_memory_guard(self) -> None:
        compare = {
            "side": "arm32_source",
            "guest_pc": "0x0",
            "isa_state": "arm",
            "size": 4,
            "mnemonic": "vcmpe.f32",
            "register_reads": ["s0", "s1"],
            "register_writes": ["fpscr_nzcv"],
            "operands": [
                {"type": "register", "name": "s0"},
                {"type": "register", "name": "s1"},
            ],
        }
        transfer = {
            "side": "arm32_source",
            "guest_pc": "0x4",
            "isa_state": "arm",
            "size": 4,
            "mnemonic": "vmrs",
            "register_reads": ["fpscr_nzcv"],
            "register_writes": ["cpsr"],
            "operands": [
                {"type": "register", "name": "apsr_nzcv"},
                {"type": "register", "name": "fpscr"},
            ],
        }
        binding_raw = bytearray(48)
        binding_raw[0] = 0x20
        binding_raw[1] = 0x21
        binding_raw[4] = 0xA8
        binding_raw[32:36] = (1).to_bytes(4, "little")
        offset = 0xC0
        payload = bytes.fromhex("67452381")

        for label, arm_companion, cache_companion, companion_effect in (
            (
                "add",
                "01208202",
                "42040011",
                {
                    "mnemonic": "addeq",
                    "register_reads": ["r2"],
                    "register_writes": ["r2"],
                    "operands": [
                        {"type": "register", "name": "r2"},
                        {"type": "register", "name": "r2"},
                        {"type": "immediate", "value": 1},
                    ],
                },
            ),
            (
                "mov",
                "0220a001",
                "e203022a",
                {
                    "mnemonic": "moveq",
                    "register_reads": ["r2"],
                    "register_writes": ["r2"],
                    "operands": [
                        {"type": "register", "name": "r2"},
                        {"type": "register", "name": "r2"},
                    ],
                },
            ),
        ):
            companion = {
                "side": "arm32_source",
                "guest_pc": "0x8",
                "isa_state": "arm",
                "size": 4,
                **companion_effect,
            }
            companion["effect_id"] = stable_digest(companion)
            memory_body = {
                "side": "arm32_source",
                "guest_pc": "0xc",
                "isa_state": "arm",
                "size": 4,
                "mnemonic": "vldreq",
                "register_reads": ["r1", "cpsr"],
                "register_writes": ["s8"],
                "operands": [
                    {"type": "register", "name": "s8"},
                    {
                        "type": "memory",
                        "base": "r1",
                        "index": None,
                        "displacement": 0,
                        "scale": 1,
                        "shift_type": 0,
                        "shift_value": 0,
                    },
                ],
                "writeback": False,
            }
            memory_effect = {
                **memory_body,
                "effect_id": stable_digest(memory_body),
            }
            predicate_outcomes = predicated_memory_outcomes(
                effect_id=memory_effect["effect_id"],
                condition="eq",
            )
            access = {
                "source_effect_id": memory_effect["effect_id"],
                "source_guest_pc": "0xc",
                "cache_instruction_offset": 16,
                "source_event_subordinal": 0,
                "source_event_count": 1,
                "cache_event_subordinal": 0,
                "source_condition": "eq",
                "predicate_outcomes": predicate_outcomes,
                "access_size": 4,
                "access_class": "read",
                "fault_granularity": None,
                "fault_id": stable_digest(
                    {"kind": "guarded-read", "companion": label}
                ),
            }

            for taken in (True, False):
                with self.subTest(companion=label, taken=taken):
                    vector = bytearray(256)
                    vector[0:4] = (0x3F800000).to_bytes(4, "little")
                    vector[4:8] = (
                        0x3F800000 if taken else 0x40000000
                    ).to_bytes(4, "little")
                    vector[32:36] = bytes.fromhex("a5a5a5a5")
                    address = (
                        GUEST_DATA_BASE + offset if taken else 0xDEAD_0000
                    )
                    source, cache = self._run_synthetic_fp_unit(
                        source_code=bytes.fromhex(
                            "e00ab4ee10faf1ee"
                            + arm_companion
                            + "004a910d1eff2fe1"
                        ),
                        cache_code=bytes.fromhex(
                            "1020211e"
                            + "61000054"
                            + cache_companion
                            + "240040bdc0035fd6"
                        ),
                        effects=(compare, transfer, companion, memory_effect),
                        memory_accesses=(access,),
                        binding_profile_raw=bytes(binding_raw),
                        vector_image=bytes(vector),
                        gprs={1: address, 2: 0},
                        guest_data_patches=(
                            ((offset, payload),) if taken else ()
                        ),
                        validate_admission=True,
                    )
                    self.assertEqual(source.boundary, cache.boundary)
                    self.assertEqual(source.vector_image, cache.vector_image)
                    self.assertEqual(source.memory, cache.memory)
                    self.assertEqual(
                        source.vector_image[32:36],
                        payload if taken else bytes.fromhex("a5a5a5a5"),
                    )
                    self.assertEqual(
                        source.boundary.gpr_r0_r14[2],
                        1 if label == "add" and taken else 0,
                    )

        near_misses = (
            ("condition", "01208212", "42040011", "addne", 1, False),
            ("flags", "01209202", "42040031", "addseq", 1, True),
            ("operand", "02208202", "42040011", "addeq", 2, False),
        )
        vector = bytearray(256)
        vector[0:8] = (0x3F800000).to_bytes(4, "little") * 2
        for label, arm_code, cache_code, mnemonic, immediate, writes_flags in near_misses:
            bad_companion = {
                "side": "arm32_source",
                "guest_pc": "0x8",
                "isa_state": "arm",
                "size": 4,
                "mnemonic": mnemonic,
                "register_reads": ["r2"],
                "register_writes": ["r2"],
                "flags": {"writes_nzcv": writes_flags},
                "operands": [
                    {"type": "register", "name": "r2"},
                    {"type": "register", "name": "r2"},
                    {"type": "immediate", "value": immediate},
                ],
            }
            bad_companion["effect_id"] = stable_digest(bad_companion)
            with self.subTest(near_miss=label):
                with self.assertRaisesRegex(
                    MprojCacheError,
                    "MPROJ_MEMORY_PREDICATE: native guard is not proved",
                ):
                    self._run_synthetic_fp_unit(
                        source_code=bytes.fromhex(
                            "e00ab4ee10faf1ee" + arm_code
                            + "004a910d1eff2fe1"
                        ),
                        cache_code=bytes.fromhex(
                            "1020211e61000054" + cache_code
                            + "240040bdc0035fd6"
                        ),
                        effects=(
                            compare,
                            transfer,
                            bad_companion,
                            memory_effect,
                        ),
                        memory_accesses=(access,),
                        binding_profile_raw=bytes(binding_raw),
                        vector_image=bytes(vector),
                        gprs={1: GUEST_DATA_BASE + offset, 2: 0},
                        guest_data_patches=((offset, payload),),
                    )

    def test_neon_multi_register_fault_restart_preserves_partial_completion(
        self,
    ) -> None:
        cases = (
            (
                "load",
                "vld1.64",
                bytes.fromhex("cd0a62f4"),
                bytes.fromhex("507cdf4c"),
                True,
            ),
            (
                "store",
                "vst1.64",
                bytes.fromhex("cd0a42f4"),
                bytes.fromhex("507c9f4c"),
                False,
            ),
        )
        for label, mnemonic, arm_memory, cache_memory, load in cases:
            with self.subTest(access=label):
                with tempfile.TemporaryDirectory() as temporary:
                    root = Path(temporary)
                    source = root / f"neon-{label}-fault.o"
                    cache_path = root / f"neon-{label}-fault.mproj"
                    write_arm_elf(
                        source,
                        text=arm_memory + bytes.fromhex("1eff2fe1"),
                    )
                    _write_portable_cache(cache_path, source)
                    parsed = parse_mproj_cache(cache_path)
                    raw_profile = bytearray(48)
                    raw_profile[32:36] = (1).to_bytes(4, "little")
                    code = cache_memory + bytes.fromhex("c0035fd6")
                    fragment = replace(
                        parsed.fragments[0],
                        bindings_index=0,
                        code_offset_instructions=1,
                        metadata_owner_index=0,
                        metadata=bytes.fromhex("c0808001818400"),
                        code=code,
                    )
                    code_image = bytes(4) + code
                    cache = replace(
                        parsed,
                        fragment_hash_slots=(0,),
                        fragments=(fragment,),
                        futures=(),
                        binding_profiles=(
                            MprojBindingProfile(bytes(raw_profile)),
                        ),
                        code_size=len(code_image),
                        code_image_size=len(code_image),
                        code=code_image,
                        code_image=code_image,
                    )
                    runner = MprojUnicornBoundaryRunner(
                        cache=cache,
                        source_path=source,
                        runtime_sha256="c" * 64,
                    )
                    effect_body = {
                        "side": "arm32_source",
                        "guest_pc": "0x0",
                        "isa_state": "arm",
                        "size": 4,
                        "mnemonic": mnemonic,
                        "register_reads": [
                            "r2",
                            *(() if load else ("d16", "d17")),
                        ],
                        "register_writes": [
                            *(("d16", "d17") if load else ()),
                            "r2",
                        ],
                        "operands": [
                            {"type": "register", "name": "d16"},
                            {"type": "register", "name": "d17"},
                            {
                                "type": "memory",
                                "base": "r2",
                                "index": None,
                                "displacement": 0,
                                "scale": 1,
                                "shift_type": 0,
                                "shift_value": 0,
                            },
                        ],
                        "writeback": True,
                    }
                    effect = {
                        **effect_body,
                        "effect_id": stable_digest(effect_body),
                    }
                    metadata_events = runner._fragment_metadata_events(0)
                    contracts, reason = _analyze_ordered_memory_access_contracts(
                        cache_code=cache_memory,
                        cache_start=4,
                        source_effects=(effect,),
                        metadata_events=metadata_events,
                    )
                    self.assertIsNone(reason)
                    self.assertEqual(
                        [item["access_size"] for item in contracts],
                        [8, 8],
                    )
                    accesses = _typed_memory_access_descriptors(
                        contracts=contracts,
                        source_effects=(effect,),
                        metadata_events=metadata_events,
                        metadata_sha256=hashlib.sha256(
                            fragment.metadata
                        ).hexdigest(),
                        cache_semantics_digest=stable_digest(
                            {"code": cache_memory.hex()}
                        ),
                    )
                    self.assertIsNotNone(accesses)
                    unit = _verification_unit(
                        source_pc=0,
                        cache_start=4,
                        exit_pc=4,
                        cache_sha256=cache.sha256,
                        source_sha256=runner.source_sha256,
                        cache_size=4,
                        cache_exit_offset=8,
                        normalized_effects=(effect,),
                        memory_accesses=accesses,
                    )
                    self.assertEqual(len(unit.required_fault_ids), 2)

                    key = MprojDispatchKey(0, MprojIsaState.ARM, 0)
                    state = self._concrete_state(key, r0=0, guest_lr=4)
                    base = GUEST_DATA_BASE + 0x100
                    registers = list(state.boundary.gpr_r0_r14)
                    registers[2] = base
                    vector = bytearray([0xA5] * 256)
                    payload = bytes(range(0x31, 0x41))
                    memory = list(state.memory)
                    data = bytearray(memory[0].data)
                    data[0x100:0x110] = payload if load else bytes([0xCC] * 16)
                    if not load:
                        vector[128:144] = payload
                    memory[0] = replace(memory[0], data=bytes(data))
                    state = replace(
                        state,
                        boundary=replace(
                            state.boundary,
                            gpr_r0_r14=tuple(registers),
                            vector_registers_sha256=hashlib.sha256(
                                vector
                            ).hexdigest(),
                            memory=tuple(
                                item.state_record() for item in memory
                            ),
                        ),
                        vector_image=bytes(vector),
                        memory=tuple(memory),
                    )

                    executions = []
                    for access in accesses:
                        candidate = MprojFaultScenario(
                            fragment_index=0,
                            decision_id=unit.owner_record_id,
                            key=key,
                            fault_id=str(access["fault_id"]),
                            guest_pc=0,
                            cache_instruction_offset=4,
                            access_class=str(access["access_class"]),
                            denial_mode=(
                                "deny_read_at_exact_access"
                                if load
                                else "deny_write_at_exact_access"
                            ),
                            adjust_register=None,
                            adjust_offset=0,
                            restart_sequence_length=0,
                            metadata_sha256=str(access["metadata_sha256"]),
                            deterministic_seed=7,
                            materialization_recipe_id="1" * 64,
                            materialization_mode="generated",
                            materialization_pointer_register=None,
                            materialization_register_value=0,
                            materialization_memory_word=0,
                            scenario_id="0" * 64,
                        )
                        scenario = replace(
                            candidate,
                            scenario_id=stable_digest(
                                candidate._identity_body()
                            ),
                        )
                        executions.append(
                            run_mproj_verification_unit_case(
                                runner=runner,
                                unit=unit,
                                state=state,
                                deterministic_seed=7,
                                fault_obligation_id=str(access["fault_id"]),
                                recipe_id="1" * 64,
                                fault_scenario=scenario,
                            )
                        )

                self.assertTrue(
                    all(
                        execution.differential_result.passed
                        for execution in executions
                    )
                )
                self.assertEqual(
                    [
                        int(execution.source_run.fault["address"], 0)
                        for execution in executions
                    ],
                    [base, base + 8],
                )
                for execution in executions:
                    self.assertEqual(
                        execution.source_run.final_state.boundary.fault_restart,
                        execution.cache_run.final_state.boundary.fault_restart,
                    )
                    self.assertEqual(
                        execution.source_run.final_state.boundary.gpr_r0_r14[2],
                        base,
                    )
                    self.assertEqual(
                        execution.cache_run.final_state.boundary.gpr_r0_r14[2],
                        base,
                    )

                first, second = executions
                if load:
                    self.assertEqual(
                        first.source_run.final_state.vector_image[128:144],
                        bytes([0xA5] * 16),
                    )
                    self.assertEqual(
                        second.source_run.final_state.vector_image[128:144],
                        payload[:8] + bytes([0xA5] * 8),
                    )
                else:
                    first_data = first.source_run.final_state.memory[0].data
                    second_data = second.source_run.final_state.memory[0].data
                    self.assertEqual(
                        first_data[0x100:0x110], bytes([0xCC] * 16)
                    )
                    self.assertEqual(
                        second_data[0x100:0x110],
                        payload[:8] + bytes([0xCC] * 8),
                    )

    def test_neon_memory_event_admission_rejects_near_misses(self) -> None:
        def effect(
            registers: tuple[str, ...],
            *,
            memories: tuple[dict[str, object], ...] | None = None,
        ) -> dict[str, object]:
            memory_operands = memories or ({
                "type": "memory",
                "base": "r2",
                "index": None,
                "displacement": 0,
                "scale": 1,
                "shift_type": 0,
                "shift_value": 0,
            },)
            body = {
                "side": "arm32_source",
                "guest_pc": "0x1000",
                "isa_state": "arm",
                "size": 4,
                "mnemonic": "vld1.64",
                "register_reads": ["r2"],
                "register_writes": list(registers),
                "operands": [
                    *(
                        {"type": "register", "name": register}
                        for register in registers
                    ),
                    *memory_operands,
                ],
                "writeback": False,
            }
            return {**body, "effect_id": stable_digest(body)}

        indexed = {
            "type": "memory",
            "base": "r2",
            "index": "r3",
            "displacement": 0,
            "scale": 1,
            "shift_type": 0,
            "shift_value": 0,
        }
        plain = {**indexed, "index": None}
        near_misses = (
            effect(("d16", "d18")),
            effect(("d16", "d17", "d18")),
            effect(("d16", "d17"), memories=(indexed,)),
            effect(("d16", "d17"), memories=(plain, plain)),
        )
        for candidate in near_misses:
            with self.subTest(operands=candidate["operands"]):
                self.assertEqual(source_memory_events(candidate), ())

        one_d = effect(("d16",))
        for label, code in (
            ("width_mismatch", bytes.fromhex("500040bd")),
            ("event_count_mismatch", bytes.fromhex("507c404c")),
        ):
            with self.subTest(pairing=label):
                contracts, reason = _analyze_ordered_memory_access_contracts(
                    cache_code=code,
                    cache_start=0,
                    source_effects=(one_d,),
                )
                self.assertEqual(contracts, ())
                self.assertEqual(reason, "event_count_mismatch")

    def test_scalar_vldr_fault_restart_executes_both_boundaries(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "vldr-fault.o"
            cache_path = root / "vldr-fault.mproj"
            # add r0,r0,#1; vldr s8,[r1]; bx lr
            write_arm_elf(
                source,
                text=bytes.fromhex("010080e2004a91ed1eff2fe1"),
            )
            _write_portable_cache(cache_path, source)
            parsed = parse_mproj_cache(cache_path)
            raw_profile = bytearray(48)
            raw_profile[32:36] = (1).to_bytes(4, "little")
            code = bytes.fromhex("00040011240040bdc0035fd6")
            fragment = replace(
                parsed.fragments[0],
                bindings_index=0,
                code_offset_instructions=1,
                metadata_owner_index=0,
                metadata=bytes.fromhex("61fcc0818401818400"),
                code=code,
            )
            code_image = bytes(4) + code
            cache = replace(
                parsed,
                fragment_hash_slots=(0,),
                fragments=(fragment,),
                futures=(),
                binding_profiles=(MprojBindingProfile(bytes(raw_profile)),),
                code_size=len(code_image),
                code_image_size=len(code_image),
                code=code_image,
                code_image=code_image,
            )
            graph = build_mproj_fragment_graph(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
                baseline_id="d" * 64,
            )
            graph_records = tuple(item.as_record() for item in graph.records)
            closure = analyze_mproj_static_closure(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
                graph_report=graph.report,
                graph_records=graph_records,
            )
            packets, rejected = scan_elf(source)
            construction = build_mproj_verification_units(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
                graph_report=graph.report,
                graph_records=graph_records,
                static_closure_report=closure.report,
                static_closure_records=tuple(
                    item.as_record() for item in closure.decisions
                ),
                packets=packets,
            )
            memory_unit = next(
                unit
                for unit in construction.units
                if any(
                    str(effect.get("mnemonic", "")).lower().startswith("vldr")
                    for effect in unit.normalized_effects
                )
            )
            campaign = execute_mproj_verification_unit_campaign(
                runner=MprojUnicornBoundaryRunner(
                    cache=cache,
                    source_path=source,
                    runtime_sha256="c" * 64,
                ),
                units=construction.units,
                anchors=construction.anchors,
                master_seed=0x46505F4D454D,
            )

        self.assertEqual(rejected, [])
        self.assertEqual(len(memory_unit.memory_accesses), 1)
        self.assertEqual(memory_unit.memory_accesses[0]["access_size"], 4)
        self.assertEqual(memory_unit.memory_accesses[0]["access_class"], "read")
        executions = tuple(
            item
            for item in campaign.executions
            if item.unit_id == memory_unit.unit_id
        )
        self.assertTrue(executions)
        self.assertTrue(all(item.differential_result.passed for item in executions))
        fault = next(item for item in executions if item.fault_obligation_id)
        self.assertEqual(
            fault.source_run.fault["address"],
            fault.cache_run.fault["address"],
        )
        self.assertEqual(
            fault.source_run.final_state.boundary.fault_restart,
            fault.cache_run.final_state.boundary.fault_restart,
        )

    def test_memory_contract_width_vector_literal_and_metadata_pairing(self) -> None:
        def effect(
            mnemonic: str,
            register: str,
            *,
            base: str = "r1",
            displacement: int = 0,
        ) -> dict[str, object]:
            body: dict[str, object] = {
                "side": "arm32_source",
                "guest_pc": "0x1000",
                "isa_state": "arm",
                "size": 4,
                "mnemonic": mnemonic,
                "register_reads": [base],
                "register_writes": [register],
                "operands": [
                    {"type": "register", "name": register},
                    {
                        "type": "memory",
                        "base": base,
                        "index": None,
                        "displacement": displacement,
                        "scale": 1,
                        "shift_type": 0,
                        "shift_value": 0,
                    },
                ],
                "writeback": False,
            }
            return {**body, "effect_id": stable_digest(body)}

        byte_contract = _ordered_memory_access_contracts(
            cache_code=bytes.fromhex("20004039"),  # ldrb w0, [x1]
            cache_start=0,
            source_effects=(effect("ldrb", "r0"),),
        )
        self.assertEqual(byte_contract[0]["access_size"], 1)

        shifted = effect("ldrb", "r0")
        shifted["operands"][1].update(
            index="r2", shift_type=1, shift_value=3
        )
        shifted["effect_id"] = stable_digest(
            {key: value for key, value in shifted.items() if key != "effect_id"}
        )
        self.assertEqual(
            _ordered_memory_access_contracts(
                cache_code=bytes.fromhex("20004039"),
                cache_start=0,
                source_effects=(shifted,),
            ),
            (),
        )

        vector_contract = _ordered_memory_access_contracts(
            cache_code=bytes.fromhex("2078004c"),  # st1 {v0.4s}, [x1]
            cache_start=0,
            source_effects=(effect("vst1.32", "q0"),),
        )
        self.assertEqual(
            [item["access_size"] for item in vector_contract], [8, 8]
        )
        self.assertEqual(
            [item["source_event_subordinal"] for item in vector_contract],
            [0, 1],
        )
        self.assertEqual(
            [item["cache_event_subordinal"] for item in vector_contract],
            [0, 1],
        )

        literal = effect("vldr", "s0", base="pc", displacement=4)
        literal_contract = _ordered_memory_access_contracts(
            cache_code=bytes.fromhex("200040bd"),  # ldr s0, [x1]
            cache_start=0,
            source_effects=(literal,),
        )
        self.assertEqual(
            literal_contract[0]["source_address"], {"absolute": 0x100C}
        )
        self.assertTrue(_source_memory_is_immutable_literal_only((literal,)))

        fault_event = MprojDecodedMetadataEvent(
            kind="fault_point",
            encoded_offset=0,
            cache_instruction_offset=4,
            guest_pc=0x1000,
            adjust_register=1,
            adjust_offset=0,
            return_state=bytes(34),
        )
        contracts, reason = _analyze_ordered_memory_access_contracts(
            # native-stack load; then the metadata-bound guest byte load
            cache_code=bytes.fromhex("e00340b920004039"),
            cache_start=0,
            source_effects=(effect("ldrb", "r0"),),
            metadata_events=(fault_event,),
        )
        self.assertIsNone(reason)
        self.assertEqual(len(contracts), 1)
        self.assertEqual(contracts[0]["cache_instruction_offset"], 4)

        dynamic = effect("ldr", "r0", base="r2")
        dynamic["guest_pc"] = "0x1004"
        dynamic["effect_id"] = stable_digest(
            {key: value for key, value in dynamic.items() if key != "effect_id"}
        )
        dynamic_fault = MprojDecodedMetadataEvent(
            kind="fault_point",
            encoded_offset=0,
            cache_instruction_offset=0,
            guest_pc=0x1004,
            adjust_register=2,
            adjust_offset=0,
            return_state=bytes(34),
        )
        contracts, reason = _analyze_ordered_memory_access_contracts(
            cache_code=bytes.fromhex("400040b9"),  # ldr w0, [x2]
            cache_start=0,
            source_effects=(literal, dynamic),
            metadata_events=(dynamic_fault,),
        )
        self.assertIsNone(reason)
        self.assertEqual(len(contracts), 1)
        self.assertEqual(contracts[0]["source_guest_pc"], 0x1004)

        stm_body: dict[str, object] = {
            "side": "arm32_source",
            "guest_pc": "0x1010",
            "isa_state": "arm",
            "size": 4,
            "mnemonic": "stm",
            "register_reads": ["r0", "r1", "r2"],
            "register_writes": [],
            "operands": [
                {"type": "register", "name": "r2"},
                {"type": "register", "name": "r0"},
                {"type": "register", "name": "r1"},
            ],
            "writeback": False,
        }
        stm = {**stm_body, "effect_id": stable_digest(stm_body)}
        packed_fault = MprojDecodedMetadataEvent(
            kind="fault_point",
            encoded_offset=0,
            cache_instruction_offset=0,
            guest_pc=0x1010,
            adjust_register=2,
            adjust_offset=0,
            return_state=bytes(34),
        )
        contracts, reason = _analyze_ordered_memory_access_contracts(
            cache_code=bytes.fromhex("400000f9"),  # str x0, [x2]
            cache_start=0,
            source_effects=(stm,),
            metadata_events=(packed_fault,),
        )
        self.assertIsNone(reason)
        self.assertEqual(len(contracts), 1)
        self.assertEqual(contracts[0]["access_size"], 8)
        self.assertEqual(contracts[0]["source_event_count"], 2)

    def test_immutable_literal_contract_binds_pc_bytes_and_address_result(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / "literal.o"
            literal_value = 0x1020_3040
            write_arm_elf(
                source,
                text=(
                    bytes.fromhex("00009fe5")
                    + bytes.fromhex("00208fe0")
                    + literal_value.to_bytes(4, "little")
                ),
            )
            load_body = {
                "side": "arm32_source",
                "guest_pc": "0x0",
                "isa_state": "arm",
                "size": 4,
                "mnemonic": "ldr",
                "register_reads": ["pc"],
                "register_writes": ["r0"],
                "operands": [
                    {"type": "register", "name": "r0"},
                    {
                        "type": "memory",
                        "base": "pc",
                        "index": None,
                        "displacement": 0,
                        "scale": 1,
                        "shift_type": 0,
                        "shift_value": 0,
                    },
                ],
                "writeback": False,
            }
            load = {**load_body, "effect_id": stable_digest(load_body)}
            add_body = {
                "side": "arm32_source",
                "guest_pc": "0x4",
                "isa_state": "arm",
                "size": 4,
                "mnemonic": "add",
                "register_reads": ["r0", "pc"],
                "register_writes": ["r2"],
                "operands": [
                    {"type": "register", "name": "r2"},
                    {"type": "register", "name": "r0"},
                    {"type": "register", "name": "pc"},
                ],
            }
            add = {**add_body, "effect_id": stable_digest(add_body)}
            contracts = build_immutable_literal_contracts(
                source_path=source,
                source_sha256=sha256_file(source),
                effects=(load, add),
            )

        self.assertEqual(len(contracts), 1)
        contract = contracts[0]
        self.assertEqual(contract.literal_address, 8)
        self.assertEqual(contract.literal_bytes, literal_value.to_bytes(4, "little"))
        self.assertEqual(contract.destination_register, "r2")
        self.assertEqual(contract.materialization_kind, "pc_relative_address")
        self.assertEqual(contract.resulting_guest_value, literal_value + 12)
        self.assertEqual(contract.as_record()["contract_id"], contract.contract_id)

    def test_predicated_memory_names_taken_and_suppressed_outcomes(self) -> None:
        body = {
            "side": "arm32_source",
            "guest_pc": "0x1000",
            "isa_state": "arm",
            "size": 4,
            "mnemonic": "ldreq",
            "register_reads": ["r1", "cpsr"],
            "register_writes": ["r0"],
            "operands": [
                {"type": "register", "name": "r0"},
                {
                    "type": "memory",
                    "base": "r1",
                    "index": None,
                    "displacement": 0,
                    "scale": 1,
                    "shift_type": 0,
                    "shift_value": 0,
                },
            ],
            "writeback": False,
        }
        event = source_memory_events(
            {**body, "effect_id": stable_digest(body)}
        )[0]
        self.assertEqual(event["source_condition"], "eq")
        self.assertEqual(
            [item["outcome"] for item in event["predicate_outcomes"]],
            ["taken", "not_taken"],
        )
        self.assertTrue(arm_condition_holds("eq", 0b0100))
        self.assertFalse(arm_condition_holds("eq", 0))
        obligations = _relevant_state_obligations(
            ({**body, "effect_id": stable_digest(body)},),
            has_memory=True,
            memory_accesses=(event,),
        )
        self.assertTrue(
            {"nzcv:0", "nzcv:7"}
            <= {item["recipe_family"] for item in obligations}
        )

    def test_source_predicated_instruction_trace_names_exact_outcome(self) -> None:
        effect = {
            "effect_id": "a" * 64,
            "side": "arm32_source",
            "guest_pc": "0x1000",
            "mnemonic": "movgt",
        }
        executed = _source_predicated_instruction_trace_record(effect, cpsr=0)
        suppressed = _source_predicated_instruction_trace_record(
            effect, cpsr=0b0100 << 28
        )
        self.assertEqual(executed["kind"], "source_predicated_instruction")
        self.assertEqual(executed["condition"], "gt")
        self.assertEqual(executed["outcome"], "executed")
        self.assertEqual(suppressed["outcome"], "suppressed")
        self.assertNotEqual(executed["outcome_id"], suppressed["outcome_id"])

        fp_effect = {
            **effect,
            "effect_id": "b" * 64,
            "guest_pc": "0x1004",
            "mnemonic": "vmovge.f32",
        }
        self.assertEqual(
            _source_predicated_instruction_trace_record(fp_effect, cpsr=0)[
                "outcome"
            ],
            "executed",
        )
        for near_miss in ("orrs", "bgt"):
            self.assertIsNone(
                _source_predicated_instruction_trace_record(
                    {**effect, "mnemonic": near_miss}, cpsr=0
                )
            )

        aligned = SimpleNamespace(
            source_instructions=(
                MprojSourceInstruction(0x2000, MprojIsaState.ARM, 4),
                MprojSourceInstruction(0x2004, MprojIsaState.ARM, 4),
            ),
            normalized_effects=(
                {
                    "side": "arm32_source",
                    "mnemonic": "movgt",
                    "size": 4,
                    "isa_state": "arm",
                },
                {
                    "side": "arm32_source",
                    "mnemonic": "vmovle.f32",
                    "size": 4,
                    "isa_state": "arm",
                },
                {"side": "aarch64_cache", "mnemonic": "fmov"},
            ),
        )
        self.assertEqual(
            tuple(_source_predicated_effects_by_pc(aligned)),
            (0x2000, 0x2004),
        )
        for near_miss in (
            SimpleNamespace(
                source_instructions=aligned.source_instructions[:1],
                normalized_effects=aligned.normalized_effects,
            ),
            SimpleNamespace(
                source_instructions=aligned.source_instructions,
                normalized_effects=(
                    {**aligned.normalized_effects[0], "guest_pc": "0x2004"},
                    aligned.normalized_effects[1],
                ),
            ),
        ):
            with self.assertRaisesRegex(MprojCacheError, "alignment"):
                _source_predicated_effects_by_pc(near_miss)

    def test_directed_memory_planner_honors_fixed_recipe_registers(self) -> None:
        base_recipe = generate_mproj_state_recipes(0x4E5334)[0]
        load_address = {
            "coefficients": {"r1": 1},
            "constant": 568,
        }
        load = {
            "access_engine_version": "paired-ordered-events-v3-per-event-restart",
            "access_event_ordinal": 0,
            "access_size": 4,
            "source_address": {
                "base": "r1", "index": None, "displacement": 568,
                "scale": 1, "shift_type": 0, "shift_value": 0,
            },
            "source_entry_address_equation": load_address,
            "fault_id": "a" * 64,
            "source_condition": "al",
        }
        derived = {
            **load,
            "access_event_ordinal": 1,
            "access_size": 16,
            "source_address": {
                "base": "r3", "index": None, "displacement": 0,
                "scale": 1, "shift_type": 0, "shift_value": 0,
            },
            "source_entry_address_equation": {
                "coefficients": {"r2": 32},
                "constant": 0,
                "load_coefficients": {"0": 1},
                "load_materializations": [{
                    "ordinal": 0,
                    "destination_register": "r2",
                    "width": 4,
                    "address_equation": load_address,
                }],
                "load_value_model": "per-load-ssa-v1",
            },
            "fault_id": "b" * 64,
        }

        class Runner:
            elf_regions = ()

            @staticmethod
            def materialize_writable_elf_state(state, *, pattern):
                return state

            @staticmethod
            def prepared_source_accesses(_unit):
                return (load, derived)

        fixed = {1: GUEST_DATA_BASE + 0xEC8, 2: 0}
        state = _materialize_unit_campaign_state(
            runner=Runner(),
            unit=SimpleNamespace(
                memory_accesses=(load, derived),
                normalized_effects=(),
                pairing_proof={},
            ),
            entry_key=MprojDispatchKey(0x1000, MprojIsaState.ARM, 0),
            recipe=base_recipe,
            fixed_gpr_overrides=fixed,
        )
        self.assertEqual(state.boundary.gpr_r0_r14[1], fixed[1])
        self.assertEqual(state.boundary.gpr_r0_r14[2], fixed[2])
        guest_data = next(item for item in state.memory if item.name == "guest_data")
        offset = fixed[1] + 568 - guest_data.start
        loaded = int.from_bytes(guest_data.data[offset:offset + 4], "little")
        derived_address = (fixed[2] * 32 + loaded) & 0xFFFF_FFFF
        self.assertTrue(
            any(
                item.start <= derived_address
                and derived_address + 16 <= item.start + len(item.data)
                for item in state.memory
            )
        )

        conflicting = {
            **load,
            "source_entry_address_equation": {
                **load_address,
                "register_materializations": [{
                    "ordinal": 0,
                    "register": "r1",
                    "value": 0,
                    "reason": "shift_zero_source",
                }],
            },
        }
        with self.assertRaisesRegex(
            MprojCacheError, "register materialization values conflict"
        ):
            _materialize_memory_access_state(
                state=materialize_mproj_generated_state(
                    key=MprojDispatchKey(0x1000, MprojIsaState.ARM, 0),
                    recipe=base_recipe,
                ),
                accesses=(conflicting,),
                fixed_gpr_overrides=fixed,
            )

    def test_directed_cfg_recipe_backsolves_cmp_live_register(self) -> None:
        instructions = tuple(
            MprojSourceInstruction(pc, MprojIsaState.ARM, 4)
            for pc in (0x1000, 0x1004, 0x1008)
        )
        effects = (
            {
                "side": "arm32_source",
                "mnemonic": "add",
                "register_reads": ["r1"],
                "register_writes": ["r0"],
                "operands": [
                    {"type": "register", "name": "r0"},
                    {"type": "register", "name": "r1"},
                    {"type": "immediate", "value": 3},
                ],
            },
            {
                "side": "arm32_source",
                "mnemonic": "cmp",
                "register_reads": ["r0"],
                "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r0"},
                    {"type": "immediate", "value": 8},
                ],
                "flags": {"writes_nzcv": True},
            },
            {
                "side": "arm32_source",
                "mnemonic": "beq",
                "register_reads": ["cpsr"],
                "register_writes": ["pc"],
                "operands": [],
                "control_flow": {
                    "kind": "conditional_direct_branch",
                    "mnemonic": "beq",
                    "target_guest_pc": 0x1010,
                },
            },
        )
        recipes, rejected = build_directed_path_recipes(
            source_instructions=instructions,
            effects=effects,
        )
        self.assertEqual(rejected, ())
        self.assertEqual(len(recipes), 2)
        taken = next(item for item in recipes if item.desired_outcome == "taken")
        self.assertEqual(dict(taken.gpr_overrides)[1], 5)
        self.assertEqual(taken.derivation, "backward_cmp_live_inputs")

    def test_directed_cfg_recipe_backsolves_integer_flag_writers(self) -> None:
        instructions = tuple(
            MprojSourceInstruction(0x1400 + ordinal * 4, MprojIsaState.ARM, 4)
            for ordinal in range(2)
        )
        cases = (
            (
                "orrs",
                [
                    {"type": "register", "name": "r0"},
                    {"type": "register", "name": "r1"},
                    {
                        "type": "register",
                        "name": "r2",
                        "shift_type": 2,
                        "shift_value": 31,
                    },
                ],
            ),
            (
                "lsls",
                [
                    {"type": "register", "name": "r0"},
                    {
                        "type": "register",
                        "name": "r1",
                        "shift_type": 2,
                        "shift_value": 9,
                    },
                ],
            ),
        )
        for mnemonic, operands in cases:
            with self.subTest(mnemonic=mnemonic):
                effects = (
                    {
                        "side": "arm32_source",
                        "mnemonic": mnemonic,
                        "register_reads": ["r1", "r2"],
                        "register_writes": ["r0"],
                        "operands": operands,
                    },
                    {
                        "side": "arm32_source",
                        "mnemonic": "bne",
                        "register_reads": ["cpsr"],
                        "register_writes": ["pc"],
                        "operands": [],
                        "control_flow": {
                            "kind": "conditional_direct_branch",
                            "mnemonic": "bne",
                            "target_guest_pc": 0x1410,
                        },
                    },
                )
                recipes, rejected = build_directed_path_recipes(
                    source_instructions=instructions,
                    effects=effects,
                )
                self.assertEqual(rejected, ())
                self.assertEqual(
                    {item.desired_outcome for item in recipes},
                    {"taken", "fallthrough"},
                )
                self.assertTrue(
                    all("exact_flag_inputs" in item.derivation for item in recipes)
                )

    def test_directed_cfg_recipe_backsolves_cmn_modular_zero(self) -> None:
        def branch(start: int) -> dict[str, object]:
            return {
                "side": "arm32_source",
                "mnemonic": "beq",
                "register_reads": ["cpsr"],
                "register_writes": ["pc"],
                "operands": [],
                "control_flow": {
                    "kind": "conditional_direct_branch",
                    "mnemonic": "beq",
                    "target_guest_pc": start + 0x10,
                },
            }

        for start, immediate in ((0x3F63C, 2), (0xC344C, 139)):
            with self.subTest(immediate=immediate):
                instructions = tuple(
                    MprojSourceInstruction(
                        start + ordinal * 4, MprojIsaState.ARM, 4
                    )
                    for ordinal in range(2)
                )
                effects = (
                    {
                        "side": "arm32_source",
                        "mnemonic": "cmn",
                        "register_reads": ["r0"],
                        "register_writes": ["cpsr"],
                        "operands": [
                            {"type": "register", "name": "r0"},
                            {"type": "immediate", "value": immediate},
                        ],
                    },
                    branch(start),
                )
                recipes, rejected = build_directed_path_recipes(
                    source_instructions=instructions,
                    effects=effects,
                )
                self.assertEqual(rejected, ())
                self.assertEqual(
                    {item.desired_outcome for item in recipes},
                    {"taken", "fallthrough"},
                )
                taken = next(
                    item for item in recipes if item.desired_outcome == "taken"
                )
                self.assertEqual(
                    dict(taken.gpr_overrides)[0],
                    (-immediate) & 0xFFFF_FFFF,
                )

        prefixed_effects = (
            {
                "side": "arm32_source",
                "mnemonic": "mov",
                "register_reads": [],
                "register_writes": ["r4"],
                "operands": [
                    {"type": "register", "name": "r4"},
                    {"type": "immediate", "value": 7},
                ],
            },
            {
                "side": "arm32_source",
                "mnemonic": "cmn",
                "register_reads": ["r0"],
                "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r0"},
                    {"type": "immediate", "value": 17},
                ],
            },
            branch(0x7004),
        )
        prefixed_recipes, prefixed_rejected = build_directed_path_recipes(
            source_instructions=tuple(
                MprojSourceInstruction(
                    0x7000 + ordinal * 4, MprojIsaState.ARM, 4
                )
                for ordinal in range(3)
            ),
            effects=prefixed_effects,
        )
        self.assertEqual(prefixed_rejected, ())
        prefixed_taken = next(
            item for item in prefixed_recipes
            if item.branch_guest_pc == 0x7008
            and item.desired_outcome == "taken"
        )
        self.assertEqual(
            dict(prefixed_taken.gpr_overrides)[0],
            (-17) & 0xFFFF_FFFF,
        )

        near_miss_effects = (
            {
                "side": "arm32_source",
                "mnemonic": "cmn",
                "register_reads": ["r0"],
                "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r0"},
                    {
                        "type": "immediate",
                        "value": 2,
                        "shift_type": 7,
                        "shift_value": 1,
                    },
                ],
            },
            branch(0x3F63C),
        )
        near_miss, near_miss_rejected = build_directed_path_recipes(
            source_instructions=(
                MprojSourceInstruction(0x3F63C, MprojIsaState.ARM, 4),
                MprojSourceInstruction(0x3F640, MprojIsaState.ARM, 4),
            ),
            effects=near_miss_effects,
        )
        self.assertEqual(near_miss, ())
        self.assertEqual(len(near_miss_rejected), 2)

    def test_directed_cfg_recipe_preserves_local_tst_for_predicated_moves(self) -> None:
        effects = (
            {
                "side": "arm32_source",
                "mnemonic": "tst",
                "register_reads": ["r3"],
                "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r3"},
                    {"type": "immediate", "value": 2},
                ],
            },
            {
                "side": "arm32_source",
                "mnemonic": "movne",
                "register_reads": [],
                "register_writes": ["r3"],
                "operands": [
                    {"type": "register", "name": "r3"},
                    {"type": "immediate", "value": 3},
                ],
            },
            {
                "side": "arm32_source",
                "mnemonic": "moveq",
                "register_reads": [],
                "register_writes": ["r3"],
                "operands": [
                    {"type": "register", "name": "r3"},
                    {"type": "immediate", "value": 9},
                ],
            },
            {
                "side": "arm32_source",
                "mnemonic": "cmp",
                "register_reads": ["r3", "r0"],
                "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r3"},
                    {"type": "register", "name": "r0"},
                ],
            },
            {
                "side": "arm32_source",
                "mnemonic": "movhs",
                "register_reads": ["r0"],
                "register_writes": ["r3"],
                "operands": [
                    {"type": "register", "name": "r3"},
                    {"type": "register", "name": "r0"},
                ],
            },
        )
        instructions = tuple(
            MprojSourceInstruction(0x6200 + ordinal * 4, MprojIsaState.ARM, 4)
            for ordinal in range(len(effects))
        )
        recipes, rejected = build_directed_path_recipes(
            source_instructions=instructions,
            effects=effects,
        )
        self.assertEqual(rejected, ())
        self.assertEqual(
            {
                (item.branch_guest_pc, item.desired_outcome)
                for item in recipes
            },
            {
                (0x6204, "fallthrough"), (0x6204, "taken"),
                (0x6208, "fallthrough"), (0x6208, "taken"),
                (0x6210, "fallthrough"), (0x6210, "taken"),
            },
        )

        entry_v_effects = (
            {
                "side": "arm32_source", "mnemonic": "tst",
                "register_reads": ["r2"], "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r2"},
                    {"type": "immediate", "value": 1},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "movvs",
                "register_reads": [], "register_writes": ["r1"],
                "operands": [
                    {"type": "register", "name": "r1"},
                    {"type": "immediate", "value": 1},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "cmp",
                "register_reads": ["r1"], "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r1"},
                    {"type": "immediate", "value": 1},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "beq",
                "register_reads": ["cpsr"], "register_writes": ["pc"],
                "operands": [],
                "control_flow": {
                    "kind": "conditional_direct_branch",
                    "mnemonic": "beq", "target_guest_pc": 0x6320,
                },
            },
        )
        entry_v_recipes, entry_v_rejected = build_directed_path_recipes(
            source_instructions=tuple(
                MprojSourceInstruction(
                    0x6300 + ordinal * 4, MprojIsaState.ARM, 4
                )
                for ordinal in range(len(entry_v_effects))
            ),
            effects=entry_v_effects,
        )
        self.assertEqual(entry_v_rejected, ())
        self.assertEqual(
            {
                (item.desired_outcome, item.nzcv_override)
                for item in entry_v_recipes
                if item.branch_guest_pc == 0x630C
            },
            {("fallthrough", 0), ("taken", 1)},
        )

        predicated_writer_effects = (
            {
                **entry_v_effects[0],
                "mnemonic": "tstne",
                "register_reads": ["cpsr", "r2"],
            },
            *entry_v_effects[1:],
        )
        _, predicated_writer_rejected = build_directed_path_recipes(
            source_instructions=tuple(
                MprojSourceInstruction(
                    0x6300 + ordinal * 4, MprojIsaState.ARM, 4
                )
                for ordinal in range(len(predicated_writer_effects))
            ),
            effects=predicated_writer_effects,
        )
        self.assertTrue(
            any(item["guest_pc"] == 0x630C for item in predicated_writer_rejected)
        )

    def test_predicate_cache_retarget_matches_exact_compare_guards(self) -> None:
        def recipe(pc: int, outcome: str, tag: str) -> MprojDirectedPathRecipe:
            return MprojDirectedPathRecipe.create(
                target_outcome_id=tag * 64,
                branch_guest_pc=pc,
                desired_outcome=outcome,
                gpr_overrides={},
                vector_u32_overrides={},
                guest_data_u32_overrides={},
                nzcv_override=None,
                derivation="test_compare_guard",
            )

        def edges(origin: int, condition: str) -> tuple[SimpleNamespace, ...]:
            return (
                SimpleNamespace(
                    origin=origin,
                    outcome="fallthrough",
                    destination=origin + 4,
                    condition=condition,
                ),
                SimpleNamespace(
                    origin=origin,
                    outcome="taken",
                    destination=origin + 8,
                    condition=condition,
                ),
            )

        source_effects = (
            {
                "side": "arm32_source", "guest_pc": "0x2000",
                "mnemonic": "cmp", "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r1"},
                    {"type": "register", "name": "r3"},
                ],
            },
            {
                "side": "arm32_source", "guest_pc": "0x2004",
                "mnemonic": "movgt",
            },
            {
                "side": "arm32_source", "guest_pc": "0x2008",
                "mnemonic": "cmp", "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r1"},
                    {"type": "immediate", "value": 10},
                ],
            },
            {
                "side": "arm32_source", "guest_pc": "0x200c",
                "mnemonic": "movgt",
            },
        )
        source_recipes = tuple(
            recipe(pc, outcome, tag)
            for pc, base in ((0x2004, "a"), (0x200C, "c"))
            for outcome, tag in (("fallthrough", base), ("taken", chr(ord(base) + 1)))
        )
        cache_edges = edges(0x1004, "b.le")
        result = _retarget_predicated_source_to_cache_branch(
            unit=SimpleNamespace(),
            source_effects=source_effects,
            source_recipes=source_recipes,
            cache_region=SimpleNamespace(edges=cache_edges),
            cache_code=bytes.fromhex("3f2800714d0000541f2003d5"),
            cache_start=0x1000,
            cache_instruction_base=0x1000,
            cache_scope_end=0x1100,
        )
        self.assertEqual(
            {(item.branch_guest_pc, item.desired_outcome) for item in result},
            {(0x200C, "taken"), (0x200C, "fallthrough")},
        )
        self.assertTrue(
            all(
                item.derivation.endswith(
                    ":predicated_source_cache_branch_exact_compare"
                )
                for item in result
            )
        )

        unsupported = _retarget_predicated_source_to_cache_branch(
            unit=SimpleNamespace(),
            source_effects=source_effects,
            source_recipes=source_recipes,
            cache_region=SimpleNamespace(edges=cache_edges),
            cache_code=bytes.fromhex("5f2800714d0000541f2003d5"),
            cache_start=0x1000,
            cache_instruction_base=0x1000,
            cache_scope_end=0x1100,
        )
        self.assertEqual(unsupported, ())

        shared_effects = (
            {
                "side": "arm32_source", "guest_pc": "0x3000",
                "mnemonic": "cmp", "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r3"},
                    {"type": "immediate", "value": 255},
                ],
            },
            {
                "side": "arm32_source", "guest_pc": "0x3004",
                "mnemonic": "movhs",
            },
            {
                "side": "arm32_source", "guest_pc": "0x3008",
                "mnemonic": "movths",
            },
        )
        shared_recipes = tuple(
            recipe(pc, outcome, tag)
            for pc, base in ((0x3004, "e"), (0x3008, "g"))
            for outcome, tag in (("fallthrough", base), ("taken", chr(ord(base) + 1)))
        )
        shared_edges = (*edges(0x4004, "b.lo"), *edges(0x4010, "b.lo"))
        shared = _retarget_predicated_source_to_cache_branch(
            unit=SimpleNamespace(),
            source_effects=shared_effects,
            source_recipes=shared_recipes,
            cache_region=SimpleNamespace(edges=shared_edges),
            cache_code=bytes.fromhex(
                "7ffc037143000054e21f805203e09f52430000541f2003d5"
            ),
            cache_start=0x4000,
            cache_instruction_base=0x4000,
            cache_scope_end=0x4100,
        )
        self.assertEqual(
            {(item.branch_guest_pc, item.desired_outcome) for item in shared},
            {
                (0x3004, "taken"), (0x3004, "fallthrough"),
                (0x3008, "taken"), (0x3008, "fallthrough"),
            },
        )

    def test_directed_cfg_recipe_certifies_infeasible_sequential_branch_outcome(
        self,
    ) -> None:
        def compare(immediate: int) -> dict[str, object]:
            return {
                "side": "arm32_source",
                "mnemonic": "cmp",
                "register_reads": ["r7"],
                "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r7"},
                    {"type": "immediate", "value": immediate},
                ],
            }

        def branch(mnemonic: str, target: int) -> dict[str, object]:
            return {
                "side": "arm32_source",
                "mnemonic": mnemonic,
                "register_reads": ["cpsr"],
                "register_writes": ["pc"],
                "operands": [],
                "control_flow": {
                    "kind": "conditional_direct_branch",
                    "mnemonic": mnemonic,
                    "target_guest_pc": target,
                },
            }

        instructions = tuple(
            MprojSourceInstruction(0x8CDD8 + ordinal * 4, MprojIsaState.ARM, 4)
            for ordinal in range(3)
        )
        effects = (
            compare(0),
            branch("bhi", 0x8D228),
            branch("beq", 0x8D258),
        )
        certificates = source_path_infeasibility_certificates(
            instructions=instructions,
            effects=effects,
        )
        self.assertEqual(len(certificates), 1)
        self.assertEqual(
            (certificates[0]["branch_guest_pc"], certificates[0]["outcome"]),
            ("0x8cde0", "fallthrough"),
        )
        self.assertEqual(certificates[0]["reachable_nzcv"], [6])

        recipes, rejected = build_directed_path_recipes(
            source_instructions=instructions,
            effects=effects,
        )
        self.assertEqual(rejected, ())
        self.assertEqual(
            {
                (item.branch_guest_pc, item.desired_outcome)
                for item in recipes
            },
            {
                (0x8CDDC, "fallthrough"),
                (0x8CDDC, "taken"),
                (0x8CDE0, "taken"),
            },
        )

        near_miss = (compare(1), effects[1], effects[2])
        self.assertEqual(
            source_path_infeasibility_certificates(
                instructions=instructions,
                effects=near_miss,
            ),
            (),
        )
        predicated_compare = (
            {**compare(0), "mnemonic": "cmpne"},
            effects[1],
            effects[2],
        )
        self.assertEqual(
            source_path_infeasibility_certificates(
                instructions=instructions,
                effects=predicated_compare,
            ),
            (),
        )

        interrupted_instructions = tuple(
            MprojSourceInstruction(0x8CDD8 + ordinal * 4, MprojIsaState.ARM, 4)
            for ordinal in range(4)
        )
        unconditional = {
            "side": "arm32_source",
            "mnemonic": "b",
            "register_reads": [],
            "register_writes": [],
            "operands": [],
            "control_flow": {
                "kind": "unconditional_direct_branch",
                "target_guest_pc": 0x8D300,
            },
        }
        self.assertEqual(
            source_path_infeasibility_certificates(
                instructions=interrupted_instructions,
                effects=(compare(0), effects[1], unconditional, effects[2]),
            ),
            (),
        )
        self.assertEqual(
            source_path_infeasibility_certificates(
                instructions=interrupted_instructions,
                effects=(
                    *effects,
                    {
                        "side": "arm32_source",
                        "mnemonic": "nop",
                        "register_reads": [],
                        "register_writes": [],
                        "operands": [],
                    },
                ),
            ),
            (),
        )

    def test_directed_cfg_recipe_propagates_entry_nzcv_through_predicated_load(
        self,
    ) -> None:
        def load(*, writeback: bool = False) -> dict[str, object]:
            return {
                "side": "arm32_source",
                "mnemonic": "ldrbne",
                "register_reads": ["sp"],
                "register_writes": ["r3"],
                "operands": [
                    {"type": "register", "name": "r3"},
                    {
                        "type": "memory",
                        "base": "sp",
                        "displacement": 748,
                        "index": None,
                        "scale": 1,
                        "shift_type": 0,
                        "shift_value": 0,
                    },
                ],
                "writeback": writeback,
            }

        effects = (
            load(),
            {
                "side": "arm32_source",
                "mnemonic": "tst",
                "register_reads": ["r3"],
                "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r3"},
                    {"type": "immediate", "value": 32},
                ],
            },
            {
                "side": "arm32_source",
                "mnemonic": "moveq",
                "register_reads": [],
                "register_writes": ["r1"],
                "operands": [
                    {"type": "register", "name": "r1"},
                    {"type": "immediate", "value": 1},
                ],
            },
            {
                "side": "arm32_source",
                "mnemonic": "movne",
                "register_reads": [],
                "register_writes": ["r1"],
                "operands": [
                    {"type": "register", "name": "r1"},
                    {"type": "immediate", "value": 2},
                ],
            },
            {
                "side": "arm32_source",
                "mnemonic": "ands",
                "register_reads": ["r3", "r7"],
                "register_writes": ["r3", "cpsr"],
                "operands": [
                    {"type": "register", "name": "r3"},
                    {"type": "register", "name": "r7"},
                    {"type": "immediate", "value": 6},
                ],
            },
        )
        instructions = tuple(
            MprojSourceInstruction(0x6400 + ordinal * 4, MprojIsaState.ARM, 4)
            for ordinal in range(len(effects))
        )
        recipes, rejected = build_directed_path_recipes(
            source_instructions=instructions,
            effects=effects,
        )
        self.assertEqual(rejected, ())
        by_outcome = {
            (item.branch_guest_pc, item.desired_outcome): item
            for item in recipes
        }
        self.assertEqual(
            set(by_outcome),
            {
                (0x6400, "fallthrough"), (0x6400, "taken"),
                (0x6408, "fallthrough"), (0x6408, "taken"),
                (0x640C, "fallthrough"), (0x640C, "taken"),
            },
        )
        stack_offset = 0x8000 + 748
        loaded_values = {
            key: dict(recipe.guest_stack_u32_overrides)[stack_offset]
            for key, recipe in by_outcome.items()
            if key[0] in {0x6408, 0x640C}
        }
        self.assertFalse(loaded_values[(0x6408, "taken")] & 32)
        self.assertFalse(loaded_values[(0x640C, "fallthrough")] & 32)
        self.assertTrue(loaded_values[(0x6408, "fallthrough")] & 32)
        self.assertTrue(loaded_values[(0x640C, "taken")] & 32)

        near_miss, near_miss_rejected = build_directed_path_recipes(
            source_instructions=instructions,
            effects=(load(writeback=True), *effects[1:]),
        )
        self.assertFalse(
            any(item.branch_guest_pc in {0x6408, 0x640C} for item in near_miss)
        )
        self.assertEqual(
            {item["guest_pc"] for item in near_miss_rejected},
            {0x6408, 0x640C},
        )

    def test_directed_predicate_recipe_drives_vmrs_from_fpscr_nzcv(self) -> None:
        instructions = tuple(
            MprojSourceInstruction(pc, MprojIsaState.ARM, 4)
            for pc in (0x1000, 0x1004, 0x1008)
        )
        effects = (
            {
                "side": "arm32_source",
                "effect_id": "1" * 64,
                "mnemonic": "vldr",
                "register_reads": ["sp"],
                "register_writes": ["s0"],
                "operands": [],
            },
            {
                "side": "arm32_source",
                "effect_id": "2" * 64,
                "mnemonic": "vmrs",
                "register_reads": ["fpscr"],
                "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "apsr_nzcv"},
                    {"type": "register", "name": "fpscr"},
                ],
            },
            {
                "side": "arm32_source",
                "effect_id": "3" * 64,
                "mnemonic": "movgt",
                "register_reads": ["cpsr"],
                "register_writes": ["r6"],
                "operands": [
                    {"type": "register", "name": "r6"},
                    {"type": "immediate", "value": 2},
                ],
            },
        )
        recipes, rejected = build_directed_path_recipes(
            source_instructions=instructions,
            effects=effects,
        )
        self.assertEqual(rejected, ())
        self.assertEqual(len(recipes), 2)
        executed = next(item for item in recipes if item.desired_outcome == "taken")
        self.assertIsNone(executed.nzcv_override)
        self.assertIsNotNone(executed.fpscr_nzcv_override)
        self.assertEqual(executed.derivation, "direct_fpscr_nzcv_via_vmrs")

    def test_directed_cfg_recipe_solves_live_f32_compare_inputs(self) -> None:
        instructions = tuple(
            MprojSourceInstruction(0x1800 + ordinal * 4, MprojIsaState.ARM, 4)
            for ordinal in range(3)
        )
        effects = (
            {
                "side": "arm32_source",
                "mnemonic": "vcmpe.f32",
                "register_reads": ["s0", "s2"],
                "register_writes": ["fpscr_nzcv"],
                "operands": [
                    {"type": "register", "name": "s0"},
                    {"type": "register", "name": "s2"},
                ],
            },
            {
                "side": "arm32_source",
                "mnemonic": "vmrs",
                "register_reads": ["fpscr_nzcv"],
                "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "apsr_nzcv"},
                    {"type": "register", "name": "fpscr"},
                ],
            },
            {
                "side": "arm32_source",
                "mnemonic": "bgt",
                "register_reads": ["cpsr"],
                "register_writes": ["pc"],
                "operands": [],
                "control_flow": {
                    "kind": "conditional_direct_branch",
                    "mnemonic": "bgt",
                    "target_guest_pc": 0x1900,
                },
            },
        )
        recipes, rejected = build_directed_path_recipes(
            source_instructions=instructions, effects=effects
        )
        self.assertEqual(rejected, ())
        self.assertEqual(len(recipes), 2)
        taken = next(item for item in recipes if item.desired_outcome == "taken")
        self.assertEqual(
            set(dict(taken.vector_u32_overrides)), {0, 2}
        )
        self.assertIsNone(taken.fpscr_nzcv_override)
        self.assertEqual(taken.derivation, "forward_exact_f32_path_inputs")

    def test_directed_cfg_recipe_patches_dynamic_vldr_in_guest_data(self) -> None:
        instructions = tuple(
            MprojSourceInstruction(0x1A00 + ordinal * 4, MprojIsaState.ARM, 4)
            for ordinal in range(4)
        )
        effects = (
            {
                "side": "arm32_source", "mnemonic": "vldr",
                "register_reads": ["sl"], "register_writes": ["s0"],
                "operands": [
                    {"type": "register", "name": "s0"},
                    {
                        "type": "memory", "base": "sl", "index": None,
                        "displacement": 540, "scale": 1,
                        "shift_type": 0, "shift_value": 0,
                    },
                ],
                "writeback": False,
            },
            {
                "side": "arm32_source", "mnemonic": "vcmpe.f32",
                "register_reads": ["s0"], "register_writes": ["fpscr_nzcv"],
                "operands": [
                    {"type": "register", "name": "s0"},
                    {"type": "immediate", "value": 0},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "vmrs",
                "register_reads": ["fpscr_nzcv"], "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "apsr_nzcv"},
                    {"type": "register", "name": "fpscr"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "bgt",
                "register_reads": ["cpsr"], "register_writes": ["pc"],
                "operands": [],
                "control_flow": {
                    "kind": "conditional_direct_branch", "mnemonic": "bgt",
                    "target_guest_pc": 0x1B00,
                },
            },
        )
        recipes, rejected = build_directed_path_recipes(
            source_instructions=instructions, effects=effects
        )
        self.assertEqual(rejected, ())
        taken = next(item for item in recipes if item.desired_outcome == "taken")
        self.assertEqual(dict(taken.gpr_overrides)[10], GUEST_DATA_BASE + 0x2000)
        offset = 0x2000 + 540
        self.assertIn(offset, dict(taken.guest_data_u32_overrides))
        key = MprojDispatchKey(0x1A00, MprojIsaState.ARM, 0)
        state = materialize_mproj_generated_state(
            key=key, recipe=generate_mproj_state_recipes(0x4E5334)[0]
        )
        materialized = _materialize_directed_path_state(
            state=state, recipe=taken
        )
        guest_data = next(item for item in materialized.memory if item.name == "guest_data")
        self.assertEqual(
            int.from_bytes(guest_data.data[offset:offset + 4], "little"),
            dict(taken.guest_data_u32_overrides)[offset],
        )
        self.assertEqual(
            materialized.boundary.memory,
            tuple(item.state_record() for item in materialized.memory),
        )

    def test_directed_cfg_recipe_uses_immutable_f32_vldr_literal(self) -> None:
        instructions = tuple(
            MprojSourceInstruction(0x1A80 + ordinal * 4, MprojIsaState.ARM, 4)
            for ordinal in range(8)
        )
        literal_effect_id = "1" * 64
        source_effects = (
            {
                "side": "arm32_source", "mnemonic": "ldr",
                "register_reads": ["sl"], "register_writes": ["r0"],
                "operands": [
                    {"type": "register", "name": "r0"},
                    {
                        "type": "memory", "base": "sl", "index": None,
                        "displacement": 532, "scale": 1,
                        "shift_type": 0, "shift_value": 0,
                    },
                ],
                "writeback": False,
            },
            {
                "side": "arm32_source", "mnemonic": "cmp",
                "register_reads": ["r0"], "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r0"},
                    {"type": "immediate", "value": 124},
                ],
                "flags": {"writes_nzcv": True},
            },
            {
                "side": "arm32_source", "mnemonic": "bne",
                "register_reads": ["cpsr"], "register_writes": ["pc"],
                "operands": [],
                "control_flow": {
                    "kind": "conditional_direct_branch", "mnemonic": "bne",
                    "target_guest_pc": 0x1B40,
                },
            },
            {
                "side": "arm32_source", "effect_id": literal_effect_id,
                "mnemonic": "vldr",
                "register_reads": ["pc"], "register_writes": ["s0"],
                "operands": [
                    {"type": "register", "name": "s0"},
                    {
                        "type": "memory", "base": "pc", "index": None,
                        "displacement": 32, "scale": 1,
                        "shift_type": 0, "shift_value": 0,
                    },
                ],
                "writeback": False,
            },
            {
                "side": "arm32_source", "mnemonic": "vldr",
                "register_reads": ["sl"], "register_writes": ["s2"],
                "operands": [
                    {"type": "register", "name": "s2"},
                    {
                        "type": "memory", "base": "sl", "index": None,
                        "displacement": 544, "scale": 1,
                        "shift_type": 0, "shift_value": 0,
                    },
                ],
                "writeback": False,
            },
            {
                "side": "arm32_source", "mnemonic": "vcmpe.f32",
                "register_reads": ["s0", "s2"],
                "register_writes": ["fpscr_nzcv"],
                "operands": [
                    {"type": "register", "name": "s0"},
                    {"type": "register", "name": "s2"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "vmrs",
                "register_reads": ["fpscr_nzcv"], "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "apsr_nzcv"},
                    {"type": "register", "name": "fpscr"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "bgt",
                "register_reads": ["cpsr"], "register_writes": ["pc"],
                "operands": [],
                "control_flow": {
                    "kind": "conditional_direct_branch", "mnemonic": "bgt",
                    "target_guest_pc": 0x1B80,
                },
            },
        )
        literal_contract = {
            "side": "architectural_contract",
            "kind": "immutable_literal_address_materialization",
            "materialization_kind": "literal_value",
            "source_effect_id": literal_effect_id,
            "literal_bytes": "a4707d3f",
        }
        recipes, rejected = build_directed_path_recipes(
            source_instructions=instructions,
            effects=(*source_effects, literal_contract),
        )
        self.assertEqual(rejected, ())
        fp_branch_pc = 0x1A9C
        fp_recipes = [item for item in recipes if item.branch_guest_pc == fp_branch_pc]
        self.assertEqual(
            {item.desired_outcome for item in fp_recipes},
            {"taken", "fallthrough"},
        )
        self.assertTrue(
            all(
                item.derivation.startswith("backward_vcmpe_exact_f32_inputs")
                for item in fp_recipes
            )
        )
        prior_fallthrough = next(
            item
            for item in recipes
            if item.branch_guest_pc == 0x1A88
            and item.desired_outcome == "fallthrough"
        )
        shared_base = dict(prior_fallthrough.gpr_overrides)[10]
        self.assertTrue(
            all(0 not in dict(item.vector_u32_overrides) for item in fp_recipes)
        )
        self.assertTrue(
            all(dict(item.gpr_overrides)[10] == shared_base for item in fp_recipes)
        )
        dynamic_offset = shared_base - GUEST_DATA_BASE + 544
        self.assertTrue(
            all(
                dynamic_offset in dict(item.guest_data_u32_overrides)
                for item in fp_recipes
            )
        )

        unsupported_contract = {
            **literal_contract,
            "materialization_kind": "literal_address",
        }
        unsupported_recipes, unsupported_rejected = build_directed_path_recipes(
            source_instructions=instructions,
            effects=(*source_effects, unsupported_contract),
        )
        self.assertFalse(
            any(item.branch_guest_pc == fp_branch_pc for item in unsupported_recipes)
        )
        self.assertEqual(len(unsupported_rejected), 2)

    def test_f32_path_solver_brackets_immutable_literal_threshold(self) -> None:
        import struct

        instructions = tuple(
            MprojSourceInstruction(0x1C00 + ordinal * 4, MprojIsaState.ARM, 4)
            for ordinal in range(4)
        )
        literal_effect_id = "2" * 64
        effects = (
            {
                "side": "arm32_source",
                "effect_id": literal_effect_id,
                "mnemonic": "vldr",
                "register_reads": ["pc"],
                "register_writes": ["s2"],
                "operands": [
                    {"type": "register", "name": "s2"},
                    {
                        "type": "memory",
                        "base": "pc",
                        "index": None,
                        "displacement": 92,
                        "scale": 1,
                        "shift_type": 0,
                        "shift_value": 0,
                    },
                ],
            },
            {
                "side": "arm32_source",
                "mnemonic": "vcmpe.f32",
                "register_reads": ["s0", "s2"],
                "register_writes": ["fpscr_nzcv"],
                "operands": [
                    {"type": "register", "name": "s0"},
                    {"type": "register", "name": "s2"},
                ],
            },
            {
                "side": "arm32_source",
                "mnemonic": "vmrs",
                "register_reads": ["fpscr_nzcv"],
                "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "apsr_nzcv"},
                    {"type": "register", "name": "fpscr"},
                ],
            },
            {
                "side": "arm32_source",
                "mnemonic": "bgt",
                "register_reads": ["cpsr"],
                "register_writes": ["pc"],
                "operands": [],
                "control_flow": {
                    "kind": "conditional_direct_branch",
                    "mnemonic": "bgt",
                    "target_guest_pc": 0x1D00,
                },
            },
        )
        literal_contract = {
            "side": "architectural_contract",
            "kind": "immutable_literal_address_materialization",
            "materialization_kind": "literal_value",
            "source_effect_id": literal_effect_id,
            "literal_bytes": "00005c42",
        }

        recipes, rejected = build_directed_path_recipes(
            source_instructions=instructions,
            effects=(*effects, literal_contract),
        )

        self.assertEqual(rejected, ())
        self.assertEqual(
            {item.desired_outcome for item in recipes},
            {"taken", "fallthrough"},
        )
        taken = next(item for item in recipes if item.desired_outcome == "taken")
        self.assertEqual(dict(taken.vector_u32_overrides)[0], 0x425C_0001)

        # An independent integer guard forces the backward FP solver while
        # retaining the state needed to reach the later comparison.
        prefix = (
            {
                "side": "arm32_source", "mnemonic": "cmp",
                "register_reads": ["r1"], "register_writes": ["cpsr"],
                "operands": [{"type": "register", "name": "r1"},
                             {"type": "immediate", "value": 74}],
            },
            {
                "side": "arm32_source", "mnemonic": "bne",
                "register_reads": ["cpsr"], "register_writes": ["pc"],
                "operands": [],
                "control_flow": {"kind": "conditional_direct_branch",
                                 "mnemonic": "bne", "target_guest_pc": 0x1E00},
            },
        )
        guarded_instructions = tuple(
            MprojSourceInstruction(0x1BF8 + ordinal * 4, MprojIsaState.ARM, 4)
            for ordinal in range(6)
        )
        for threshold in (55.0, 137.5, -55.0):
            with self.subTest(threshold=threshold):
                contract = {**literal_contract,
                            "literal_bytes": struct.pack("<f", threshold).hex()}
                guarded, failures = build_directed_path_recipes(
                    source_instructions=guarded_instructions,
                    effects=(*prefix, *effects, contract),
                )
                self.assertEqual(failures, ())
                self.assertEqual(len(guarded), 4)
                taken = next(item for item in guarded
                             if item.branch_guest_pc == 0x1C0C
                             and item.desired_outcome == "taken")
                self.assertEqual(dict(taken.gpr_overrides)[1], 74)
                value = struct.unpack("<f", dict(taken.vector_u32_overrides)[0].to_bytes(4, "little"))[0]
                self.assertGreater(value, threshold)
        guarded, failures = build_directed_path_recipes(
            source_instructions=guarded_instructions,
            effects=(*prefix, *effects,
                     {**literal_contract, "materialization_kind": "literal_address"}),
        )
        self.assertEqual(len(failures), 2)
        self.assertTrue(all(item.branch_guest_pc == 0x1BFC for item in guarded))

        unsupported_recipes, unsupported_rejected = build_directed_path_recipes(
            source_instructions=instructions,
            effects=(
                *effects,
                {**literal_contract, "materialization_kind": "literal_address"},
            ),
        )
        self.assertEqual(unsupported_recipes, ())
        self.assertEqual(len(unsupported_rejected), 2)

    def test_directed_cfg_recipe_patches_dynamic_ldr_for_compare(self) -> None:
        instructions = tuple(
            MprojSourceInstruction(0x1B00 + ordinal * 4, MprojIsaState.ARM, 4)
            for ordinal in range(3)
        )
        effects = (
            {
                "side": "arm32_source", "mnemonic": "ldr",
                "register_reads": ["r4"], "register_writes": ["r0"],
                "operands": [
                    {"type": "register", "name": "r0"},
                    {
                        "type": "memory", "base": "r4", "index": None,
                        "displacement": 20, "scale": 1,
                        "shift_type": 0, "shift_value": 0,
                    },
                ],
                "writeback": False,
            },
            {
                "side": "arm32_source", "mnemonic": "cmp",
                "register_reads": ["r0"], "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r0"},
                    {"type": "immediate", "value": 8},
                ],
                "flags": {"writes_nzcv": True},
            },
            {
                "side": "arm32_source", "mnemonic": "beq",
                "register_reads": ["cpsr"], "register_writes": ["pc"],
                "operands": [],
                "control_flow": {
                    "kind": "conditional_direct_branch", "mnemonic": "beq",
                    "target_guest_pc": 0x1C00,
                },
            },
        )
        recipes, rejected = build_directed_path_recipes(
            source_instructions=instructions, effects=effects
        )
        self.assertEqual(rejected, ())
        taken = next(item for item in recipes if item.desired_outcome == "taken")
        base_offset = 5 * 0x1000
        self.assertEqual(
            dict(taken.gpr_overrides)[4],
            GUEST_DATA_BASE + base_offset,
        )
        self.assertEqual(
            dict(taken.guest_data_u32_overrides)[base_offset + 20],
            8,
        )

    def test_directed_cfg_recipe_uses_constant_shifted_load_index(self) -> None:
        def solve(
            *, base_register: str, index_register: str,
            shift: str, seed: int, amount: int,
        ):
            instructions = tuple(
                MprojSourceInstruction(
                    0x1C80 + ordinal * 4, MprojIsaState.ARM, 4
                )
                for ordinal in range(5)
            )
            effects = (
                {
                    "side": "arm32_source", "mnemonic": "movs",
                    "register_reads": [],
                    "register_writes": [index_register, "cpsr"],
                    "operands": [
                        {"type": "register", "name": index_register},
                        {"type": "immediate", "value": seed},
                    ],
                },
                {
                    "side": "arm32_source", "mnemonic": shift,
                    "register_reads": [index_register],
                    "register_writes": [index_register, "cpsr"],
                    "operands": [
                        {"type": "register", "name": index_register},
                        {"type": "register", "name": index_register},
                        {"type": "immediate", "value": amount},
                    ],
                },
                {
                    "side": "arm32_source", "mnemonic": "ldr",
                    "register_reads": [base_register, index_register],
                    "register_writes": ["r0"],
                    "operands": [
                        {"type": "register", "name": "r0"},
                        {
                            "type": "memory", "base": base_register,
                            "index": index_register, "displacement": 0,
                            "scale": 1, "shift_type": 0, "shift_value": 0,
                        },
                    ],
                    "writeback": False,
                },
                {
                    "side": "arm32_source", "mnemonic": "cmp",
                    "register_reads": ["r0"], "register_writes": ["cpsr"],
                    "operands": [
                        {"type": "register", "name": "r0"},
                        {"type": "immediate", "value": 0},
                    ],
                    "flags": {"writes_nzcv": True},
                },
                {
                    "side": "arm32_source", "mnemonic": "beq",
                    "register_reads": ["cpsr"], "register_writes": ["pc"],
                    "operands": [],
                    "control_flow": {
                        "kind": "conditional_direct_branch",
                        "mnemonic": "beq", "target_guest_pc": 0x1D80,
                    },
                },
            )
            return instructions, effects, build_directed_path_recipes(
                source_instructions=instructions, effects=effects
            )

        for case in (
            {"base_register": "r5", "index_register": "r4",
             "shift": "lsls", "seed": 234, "amount": 1},
            {"base_register": "r7", "index_register": "r2",
             "shift": "lsrs", "seed": 288, "amount": 2},
        ):
            with self.subTest(case=case):
                _, _, (recipes, rejected) = solve(**case)
                self.assertEqual(rejected, ())
                self.assertEqual(
                    {item.desired_outcome for item in recipes},
                    {"taken", "fallthrough"},
                )
                taken = next(
                    item for item in recipes
                    if item.desired_outcome == "taken"
                )
                self.assertIn(
                    0, dict(taken.guest_data_u32_overrides).values()
                )

        instructions, effects, _ = solve(
            base_register="r5", index_register="r4",
            shift="lsls", seed=234, amount=1,
        )
        dynamic_shift = list(effects)
        dynamic_shift[1] = {
            **dynamic_shift[1],
            "mnemonic": "lsl",
            "register_reads": ["r4", "r3"],
            "register_writes": ["r4"],
            "operands": [
                {"type": "register", "name": "r4"},
                {"type": "register", "name": "r4"},
                {"type": "register", "name": "r3"},
            ],
        }
        near_miss, near_miss_rejected = build_directed_path_recipes(
            source_instructions=instructions, effects=tuple(dynamic_shift)
        )
        self.assertEqual(near_miss, ())
        self.assertEqual(len(near_miss_rejected), 2)

    def test_directed_cfg_recipe_accounts_for_push_stack_prefix(self) -> None:
        instructions = tuple(
            MprojSourceInstruction(0x1D00 + ordinal * 4, MprojIsaState.ARM, 4)
            for ordinal in range(4)
        )
        effects = (
            {
                "effect_id": "a" * 64,
                "side": "arm32_source", "guest_pc": "0x1d00",
                "isa_state": "arm", "mnemonic": "push",
                "register_reads": ["sp", "r4", "r5"],
                "register_writes": ["sp"],
                "operands": [
                    {"type": "register", "name": "r4"},
                    {"type": "register", "name": "r5"},
                ],
                "writeback": True,
            },
            {
                "effect_id": "b" * 64,
                "side": "arm32_source", "guest_pc": "0x1d04",
                "isa_state": "arm", "mnemonic": "ldr",
                "register_reads": ["sp"], "register_writes": ["r0"],
                "operands": [
                    {"type": "register", "name": "r0"},
                    {
                        "type": "memory", "base": "sp", "index": None,
                        "displacement": 8, "scale": 1,
                        "shift_type": 0, "shift_value": 0,
                    },
                ],
                "writeback": False,
            },
            {
                "effect_id": "c" * 64,
                "side": "arm32_source", "guest_pc": "0x1d08",
                "isa_state": "arm", "mnemonic": "cmp",
                "register_reads": ["r0"], "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r0"},
                    {"type": "immediate", "value": 0},
                ],
                "flags": {"writes_nzcv": True},
            },
            {
                "effect_id": "d" * 64,
                "side": "arm32_source", "guest_pc": "0x1d0c",
                "isa_state": "arm", "mnemonic": "beq",
                "register_reads": ["cpsr"], "register_writes": ["pc"],
                "operands": [],
                "control_flow": {
                    "kind": "conditional_direct_branch", "mnemonic": "beq",
                    "target_guest_pc": 0x1E00,
                },
            },
        )
        recipes, rejected = build_directed_path_recipes(
            source_instructions=instructions, effects=effects
        )
        self.assertEqual(rejected, ())
        taken = next(item for item in recipes if item.desired_outcome == "taken")
        self.assertEqual(dict(taken.guest_stack_u32_overrides), {0x8000: 0})

    def test_directed_cfg_recipe_patches_exact_writable_elf_load(self) -> None:
        instructions = tuple(
            MprojSourceInstruction(0x2400 + ordinal * 4, MprojIsaState.ARM, 4)
            for ordinal in range(5)
        )
        literal_effect_id = "a" * 64
        effects = (
            {
                "side": "arm32_source", "effect_id": literal_effect_id,
                "guest_pc": "0x2400", "isa_state": "arm", "mnemonic": "ldr",
                "register_reads": ["pc"], "register_writes": ["r3"],
                "operands": [
                    {"type": "register", "name": "r3"},
                    {
                        "type": "memory", "base": "pc", "index": None,
                        "displacement": 0, "scale": 1,
                        "shift_type": 0, "shift_value": 0,
                    },
                ],
            },
            {
                "side": "arm32_source", "guest_pc": "0x2404",
                "isa_state": "arm", "mnemonic": "add",
                "register_reads": ["pc", "r3"], "register_writes": ["r3"],
                "operands": [
                    {"type": "register", "name": "r3"},
                    {"type": "register", "name": "pc"},
                    {"type": "register", "name": "r3"},
                ],
            },
            {
                "side": "arm32_source", "guest_pc": "0x2408",
                "isa_state": "arm", "mnemonic": "ldr",
                "register_reads": ["r3"], "register_writes": ["r0"],
                "operands": [
                    {"type": "register", "name": "r0"},
                    {
                        "type": "memory", "base": "r3", "index": None,
                        "displacement": 0, "scale": 1,
                        "shift_type": 0, "shift_value": 0,
                    },
                ],
            },
            {
                "side": "arm32_source", "guest_pc": "0x240c",
                "isa_state": "arm", "mnemonic": "cmp",
                "register_reads": ["r0"], "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r0"},
                    {"type": "immediate", "value": 8},
                ],
            },
            {
                "side": "arm32_source", "guest_pc": "0x2410",
                "isa_state": "arm", "mnemonic": "beq",
                "register_reads": ["cpsr"], "register_writes": ["pc"],
                "operands": [],
                "control_flow": {
                    "kind": "conditional_direct_branch", "mnemonic": "beq",
                    "target_guest_pc": 0x2500,
                },
            },
            {
                "side": "architectural_contract",
                "kind": "immutable_literal_address_materialization",
                "materialization_kind": "literal_value",
                "source_effect_id": literal_effect_id,
                "literal_bytes": "f40f0000",
            },
        )
        recipes, rejected = build_directed_path_recipes(
            source_instructions=instructions,
            effects=effects,
            writable_elf_ranges=((0x3400, 0x3500),),
        )
        self.assertEqual(rejected, ())
        taken = next(item for item in recipes if item.desired_outcome == "taken")
        self.assertEqual(dict(taken.elf_memory_u32_overrides), {0x3400: 8})
        state = materialize_mproj_generated_state(
            key=MprojDispatchKey(0x2400, MprojIsaState.ARM, 0),
            recipe=generate_mproj_state_recipes(0x4E5334)[0],
        )
        materialized = _materialize_directed_path_state(
            state=state, recipe=taken
        )
        self.assertEqual(
            {item.address: item.data for item in materialized.elf_memory_patches},
            {0x3400: (8).to_bytes(4, "little")},
        )
        near_miss, near_miss_rejected = build_directed_path_recipes(
            source_instructions=instructions,
            effects=effects,
            writable_elf_ranges=((0x3500, 0x3600),),
        )
        self.assertEqual(near_miss, ())
        self.assertEqual(len(near_miss_rejected), 2)

    def test_directed_cfg_recipe_resolves_pc_relative_elf_chain(self) -> None:
        instructions = tuple(
            MprojSourceInstruction(0x3000 + ordinal * 4, MprojIsaState.ARM, 4)
            for ordinal in range(5)
        )
        literal_value = 0x1FF4
        effects = (
            {
                "side": "arm32_source", "guest_pc": "0x3000",
                "isa_state": "arm", "mnemonic": "ldr",
                "register_reads": ["pc"], "register_writes": ["r3"],
                "operands": [
                    {"type": "register", "name": "r3"},
                    {
                        "type": "memory", "base": "pc", "index": None,
                        "displacement": 0x100, "scale": 1,
                        "shift_type": 0, "shift_value": 0,
                    },
                ],
                "writeback": False,
            },
            {
                "side": "arm32_source", "guest_pc": "0x3004",
                "isa_state": "arm", "mnemonic": "add",
                "register_reads": ["pc", "r3"], "register_writes": ["r3"],
                "operands": [
                    {"type": "register", "name": "r3"},
                    {"type": "register", "name": "pc"},
                    {"type": "register", "name": "r3"},
                ],
                "writeback": False,
            },
            {
                "side": "arm32_source", "guest_pc": "0x3008",
                "isa_state": "arm", "mnemonic": "ldr",
                "register_reads": ["r3"], "register_writes": ["r0"],
                "operands": [
                    {"type": "register", "name": "r0"},
                    {
                        "type": "memory", "base": "r3", "index": None,
                        "displacement": 0, "scale": 1,
                        "shift_type": 0, "shift_value": 0,
                    },
                ],
                "writeback": False,
            },
            {
                "side": "arm32_source", "guest_pc": "0x300c",
                "isa_state": "arm", "mnemonic": "cmp",
                "register_reads": ["r0"], "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r0"},
                    {"type": "immediate", "value": 8},
                ],
            },
            {
                "side": "arm32_source", "guest_pc": "0x3010",
                "isa_state": "arm", "mnemonic": "beq",
                "register_reads": ["cpsr"], "register_writes": ["pc"],
                "operands": [],
                "control_flow": {
                    "kind": "conditional_direct_branch", "mnemonic": "beq",
                    "target_guest_pc": 0x3100,
                },
            },
        )
        immutable = ((0x3108, literal_value.to_bytes(4, "little")),)
        recipes, rejected = build_directed_path_recipes(
            source_instructions=instructions,
            effects=effects,
            writable_elf_ranges=((0x5000, 0x5100),),
            immutable_elf_regions=immutable,
        )
        self.assertEqual(rejected, ())
        self.assertEqual(
            {
                item.desired_outcome
                for item in recipes
                if item.branch_guest_pc == 0x3010
            },
            {"taken", "fallthrough"},
        )
        for item in recipes:
            self.assertEqual(
                dict(item.elf_memory_u32_overrides),
                {0x5000: 8 if item.desired_outcome == "taken" else 7},
            )

        near_miss, near_miss_rejected = build_directed_path_recipes(
            source_instructions=instructions,
            effects=effects,
            writable_elf_ranges=((0x5004, 0x5100),),
            immutable_elf_regions=immutable,
        )
        self.assertEqual(near_miss, ())
        self.assertEqual(len(near_miss_rejected), 2)

    def test_directed_cfg_recipe_handles_predicated_comparison_and_shared_index(self) -> None:
        def load(destination: str, base: str) -> dict[str, object]:
            return {
                "side": "arm32_source", "mnemonic": "ldrb",
                "register_reads": [base, "r3"],
                "register_writes": [destination],
                "operands": [
                    {"type": "register", "name": destination},
                    {
                        "type": "memory", "base": base, "index": "r3",
                        "displacement": 0, "scale": 1,
                        "shift_type": 0, "shift_value": 0,
                    },
                ],
                "writeback": False,
            }

        instructions = tuple(
            MprojSourceInstruction(0x3500 + ordinal * 4, MprojIsaState.ARM, 4)
            for ordinal in range(4)
        )
        effects = (
            load("ip", "r0"),
            load("r4", "r1"),
            {
                "side": "arm32_source", "mnemonic": "cmp",
                "register_reads": ["ip", "r4"], "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "ip"},
                    {"type": "register", "name": "r4"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "bne",
                "register_reads": ["cpsr"], "register_writes": ["pc"],
                "operands": [],
                "control_flow": {
                    "kind": "conditional_direct_branch", "mnemonic": "bne",
                    "target_guest_pc": 0x3600,
                },
            },
        )
        recipes, rejected = build_directed_path_recipes(
            source_instructions=instructions, effects=effects
        )
        self.assertEqual(rejected, ())
        branch_recipes = [
            item for item in recipes if item.branch_guest_pc == 0x350C
        ]
        self.assertEqual(
            {item.desired_outcome for item in branch_recipes},
            {"taken", "fallthrough"},
        )
        self.assertTrue(all(len(item.guest_data_u32_overrides) == 2 for item in branch_recipes))
        self.assertTrue(all(dict(item.gpr_overrides)[3] == 0 for item in branch_recipes))

        predicated_instructions = tuple(
            MprojSourceInstruction(0x3600 + ordinal * 4, MprojIsaState.ARM, 4)
            for ordinal in range(3)
        )
        predicated_effects = (
            {
                "side": "arm32_source", "mnemonic": "cmp",
                "register_reads": ["r3"], "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r3"},
                    {"type": "immediate", "value": 32},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "cmpne",
                "register_reads": ["r3"], "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r3"},
                    {"type": "immediate", "value": 9},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "bne",
                "register_reads": ["cpsr"], "register_writes": ["pc"],
                "operands": [],
                "control_flow": {
                    "kind": "conditional_direct_branch", "mnemonic": "bne",
                    "target_guest_pc": 0x3700,
                },
            },
        )
        predicated_recipes, predicated_rejected = build_directed_path_recipes(
            source_instructions=predicated_instructions,
            effects=predicated_effects,
        )
        self.assertEqual(predicated_rejected, ())
        self.assertEqual(
            {
                item.desired_outcome
                for item in predicated_recipes
                if item.branch_guest_pc == 0x3608
            },
            {"taken", "fallthrough"},
        )

        near_miss_effects = (
            load("ip", "r0"),
            {
                "side": "arm32_source", "mnemonic": "ldr",
                "register_reads": ["r3"], "register_writes": ["r6"],
                "operands": [
                    {"type": "register", "name": "r6"},
                    {
                        "type": "memory", "base": "r3", "index": None,
                        "displacement": 0, "scale": 1,
                        "shift_type": 0, "shift_value": 0,
                    },
                ],
                "writeback": False,
            },
            load("r4", "r1"),
            effects[2],
            effects[3],
        )
        near_miss, near_miss_rejected = build_directed_path_recipes(
            source_instructions=instructions, effects=near_miss_effects
        )
        self.assertEqual(near_miss, ())
        self.assertTrue(near_miss_rejected)

    def test_directed_cfg_recipe_handles_narrow_sign_extension_boundaries(self) -> None:
        instructions = tuple(
            MprojSourceInstruction(0x3800 + ordinal * 4, MprojIsaState.ARM, 4)
            for ordinal in range(5)
        )
        effects = (
            {
                "side": "arm32_source", "mnemonic": "add",
                "register_reads": ["r3", "r0"], "register_writes": ["r3"],
                "operands": [
                    {"type": "register", "name": "r3"},
                    {"type": "register", "name": "r3"},
                    {"type": "register", "name": "r0"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "uxth",
                "register_reads": ["r3"], "register_writes": ["r0"],
                "operands": [
                    {"type": "register", "name": "r0"},
                    {"type": "register", "name": "r3"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "sxth",
                "register_reads": ["r0"], "register_writes": ["ip"],
                "operands": [
                    {"type": "register", "name": "ip"},
                    {"type": "register", "name": "r0"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "cmp",
                "register_reads": ["r3", "ip"], "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r3"},
                    {"type": "register", "name": "ip"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "bne",
                "register_reads": ["cpsr"], "register_writes": ["pc"],
                "operands": [],
                "control_flow": {
                    "kind": "conditional_direct_branch", "mnemonic": "bne",
                    "target_guest_pc": 0x3900,
                },
            },
        )
        recipes, rejected = build_directed_path_recipes(
            source_instructions=instructions, effects=effects
        )
        self.assertEqual(rejected, ())
        self.assertEqual(
            {
                item.desired_outcome
                for item in recipes
                if item.branch_guest_pc == 0x3810
            },
            {"taken", "fallthrough"},
        )

        near_miss_effects = (
            *effects[:2],
            {**effects[2], "mnemonic": "sxtw"},
            *effects[3:],
        )
        near_miss, near_miss_rejected = build_directed_path_recipes(
            source_instructions=instructions, effects=near_miss_effects
        )
        self.assertEqual(near_miss, ())
        self.assertTrue(near_miss_rejected)

    def test_directed_cfg_recipe_handles_multiword_carry_borrow_and_ldmib(self) -> None:
        def branch_effect(mnemonic: str = "bne") -> dict[str, object]:
            return {
                "side": "arm32_source", "mnemonic": mnemonic,
                "register_reads": ["cpsr"], "register_writes": ["pc"],
                "operands": [],
                "control_flow": {
                    "kind": "conditional_direct_branch", "mnemonic": mnemonic,
                    "target_guest_pc": 0x3A00,
                },
            }

        def recipes_for(effects: tuple[dict[str, object], ...], start: int) -> tuple:
            instructions = tuple(
                MprojSourceInstruction(start + ordinal * 4, MprojIsaState.ARM, 4)
                for ordinal in range(len(effects))
            )
            return build_directed_path_recipes(
                source_instructions=instructions, effects=effects
            )

        pair_load = {
            "side": "arm32_source", "mnemonic": "ldrd",
            "register_reads": ["sp"], "register_writes": ["r0", "r1"],
            "operands": [
                {"type": "register", "name": "r0"},
                {"type": "register", "name": "r1"},
                {
                    "type": "memory", "base": "sp", "index": None,
                    "displacement": 16, "scale": 1,
                    "shift_type": 0, "shift_value": 0,
                },
            ],
        }
        carry_effects = (
            pair_load,
            {
                "side": "arm32_source", "mnemonic": "adds",
                "register_reads": ["r0", "r6"], "register_writes": ["r0"],
                "operands": [
                    {"type": "register", "name": "r0"},
                    {"type": "register", "name": "r0"},
                    {"type": "register", "name": "r6"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "adc",
                "register_reads": ["cpsr", "r1", "r7"],
                "register_writes": ["cpsr", "r1"],
                "operands": [
                    {"type": "register", "name": "r1"},
                    {"type": "register", "name": "r1"},
                    {"type": "register", "name": "r7"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "cmp",
                "register_reads": ["r1", "r2"], "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r1"},
                    {"type": "register", "name": "r2"},
                ],
            },
            branch_effect(),
        )
        recipes, rejected = recipes_for(carry_effects, 0x3A20)
        self.assertEqual(rejected, ())
        self.assertEqual(
            {item.desired_outcome for item in recipes if item.branch_guest_pc == 0x3A30},
            {"taken", "fallthrough"},
        )

        borrow_effects = (
            pair_load,
            {
                **carry_effects[1], "mnemonic": "subs",
            },
            {
                **carry_effects[2], "mnemonic": "sbc",
            },
            carry_effects[3],
            branch_effect(),
        )
        borrow_recipes, borrow_rejected = recipes_for(borrow_effects, 0x3C00)
        self.assertEqual(borrow_rejected, ())
        self.assertEqual(
            {item.desired_outcome for item in borrow_recipes if item.branch_guest_pc == 0x3C10},
            {"taken", "fallthrough"},
        )

        ldmib_effects = (
            {
                "side": "arm32_source", "mnemonic": "ldmib",
                "register_reads": ["r5"], "register_writes": ["r1", "lr"],
                "operands": [
                    {"type": "register", "name": "r5"},
                    {"type": "register", "name": "r1"},
                    {"type": "register", "name": "lr"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "add",
                "register_reads": ["r8", "lr"], "register_writes": ["r2"],
                "operands": [
                    {"type": "register", "name": "r2"},
                    {"type": "register", "name": "r8"},
                    {"type": "register", "name": "lr"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "cmp",
                "register_reads": ["r1", "r2"], "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r1"},
                    {"type": "register", "name": "r2"},
                ],
            },
            branch_effect(),
        )
        ldmib_recipes, ldmib_rejected = recipes_for(ldmib_effects, 0x3D00)
        self.assertEqual(ldmib_rejected, ())
        self.assertEqual(
            {item.desired_outcome for item in ldmib_recipes if item.branch_guest_pc == 0x3D0C},
            {"taken", "fallthrough"},
        )

        near_miss, near_miss_rejected = recipes_for(
            ({**carry_effects[0]}, {**carry_effects[1], "mnemonic": "add"}, *carry_effects[2:]),
            0x3E00,
        )
        self.assertEqual(near_miss, ())
        self.assertTrue(near_miss_rejected)

    def test_directed_cfg_recipe_handles_shifted_logical_flag_chains(self) -> None:
        def instructions(start: int, count: int) -> tuple[MprojSourceInstruction, ...]:
            return tuple(
                MprojSourceInstruction(start + ordinal * 4, MprojIsaState.ARM, 4)
                for ordinal in range(count)
            )

        def branch(mnemonic: str, target: int) -> dict[str, object]:
            return {
                "side": "arm32_source", "mnemonic": mnemonic,
                "register_reads": ["cpsr"], "register_writes": ["pc"],
                "operands": [],
                "control_flow": {
                    "kind": "conditional_direct_branch", "mnemonic": mnemonic,
                    "target_guest_pc": target,
                },
            }

        shifted_effects = (
            {
                "side": "arm32_source", "mnemonic": "lsrs",
                "register_reads": ["r1"], "register_writes": ["r2"],
                "operands": [
                    {"type": "register", "name": "r2"},
                    {
                        "type": "register", "name": "r1",
                        "shift_type": 3, "shift_value": 8,
                    },
                ],
            },
            branch("beq", 0x4050),
            {
                "side": "arm32_source", "mnemonic": "cmp",
                "register_reads": ["r2"], "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r2"},
                    {"type": "immediate", "value": 0x10000},
                ],
            },
            branch("blo", 0x4060),
        )
        shifted_recipes, shifted_rejected = build_directed_path_recipes(
            source_instructions=instructions(0x4000, len(shifted_effects)),
            effects=shifted_effects,
        )
        self.assertEqual(shifted_rejected, ())
        self.assertEqual(
            {
                (item.branch_guest_pc, item.desired_outcome)
                for item in shifted_recipes
            },
            {
                (0x4004, "taken"), (0x4004, "fallthrough"),
                (0x400C, "taken"), (0x400C, "fallthrough"),
            },
        )

        logical_effects = (
            {
                "side": "arm32_source", "mnemonic": "lsl",
                "register_reads": ["r1"], "register_writes": ["ip"],
                "operands": [
                    {"type": "register", "name": "ip"},
                    {
                        "type": "register", "name": "r1",
                        "shift_type": 2, "shift_value": 1,
                    },
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "mvns",
                "register_reads": ["ip"], "register_writes": ["ip"],
                "operands": [
                    {"type": "register", "name": "ip"},
                    {
                        "type": "register", "name": "ip",
                        "shift_type": 1, "shift_value": 21,
                    },
                ],
            },
            branch("bne", 0x4120),
            {
                "side": "arm32_source", "mnemonic": "orrs",
                "register_reads": ["r0", "r1"], "register_writes": ["ip"],
                "operands": [
                    {"type": "register", "name": "ip"},
                    {"type": "register", "name": "r0"},
                    {
                        "type": "register", "name": "r1",
                        "shift_type": 2, "shift_value": 12,
                    },
                ],
            },
            branch("bne", 0x4130),
        )
        logical_recipes, logical_rejected = build_directed_path_recipes(
            source_instructions=instructions(0x4100, len(logical_effects)),
            effects=logical_effects,
        )
        self.assertEqual(logical_rejected, ())
        self.assertEqual(
            {
                (item.branch_guest_pc, item.desired_outcome)
                for item in logical_recipes
            },
            {
                (0x4108, "taken"), (0x4108, "fallthrough"),
                (0x4110, "taken"), (0x4110, "fallthrough"),
            },
        )

        near_miss_effects = (
            logical_effects[0],
            {
                **logical_effects[1],
                "operands": [
                    logical_effects[1]["operands"][0],
                    {**logical_effects[1]["operands"][1], "shift_type": 7},
                ],
            },
            *logical_effects[2:],
        )
        near_miss, near_miss_rejected = build_directed_path_recipes(
            source_instructions=instructions(0x4100, len(near_miss_effects)),
            effects=near_miss_effects,
        )
        self.assertFalse(any(item.branch_guest_pc == 0x4108 for item in near_miss))
        self.assertTrue(
            any(
                item.get("guest_pc") == 0x4108
                or item.get("guest_pc") == "0x4108"
                for item in near_miss_rejected
            )
        )

    def test_directed_cfg_recipe_keeps_adjacent_narrow_loads_independent(self) -> None:
        def branch(mnemonic: str, target: int) -> dict[str, object]:
            return {
                "side": "arm32_source", "mnemonic": mnemonic,
                "register_reads": ["cpsr"], "register_writes": ["pc"],
                "operands": [],
                "control_flow": {
                    "kind": "conditional_direct_branch", "mnemonic": mnemonic,
                    "target_guest_pc": target,
                },
            }

        effects = (
            {
                "side": "arm32_source", "mnemonic": "ldrh",
                "register_reads": ["ip", "r3"], "register_writes": ["r6"],
                "operands": [
                    {"type": "register", "name": "r6"},
                    {
                        "type": "memory", "base": "ip", "index": "r3",
                        "displacement": 0, "scale": 1,
                        "shift_type": 0, "shift_value": 0,
                    },
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "add",
                "register_reads": ["ip", "r3"], "register_writes": ["r8"],
                "operands": [
                    {"type": "register", "name": "r8"},
                    {"type": "register", "name": "ip"},
                    {"type": "register", "name": "r3"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "add",
                "register_reads": ["r0"], "register_writes": ["r0"],
                "operands": [
                    {"type": "register", "name": "r0"},
                    {"type": "register", "name": "r0"},
                    {"type": "immediate", "value": 1},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "cmp",
                "register_reads": ["r6", "r1"], "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r6"},
                    {"type": "register", "name": "r1"},
                ],
            },
            branch("bgt", 0x5A894),
            {
                "side": "arm32_source", "mnemonic": "ldrh",
                "register_reads": ["r8"], "register_writes": ["r6"],
                "operands": [
                    {"type": "register", "name": "r6"},
                    {
                        "type": "memory", "base": "r8", "index": None,
                        "displacement": 2, "scale": 1,
                        "shift_type": 0, "shift_value": 0,
                    },
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "cmp",
                "register_reads": ["r1", "r6"], "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r1"},
                    {"type": "register", "name": "r6"},
                ],
            },
            branch("ble", 0x5A8A0),
        )
        instructions = tuple(
            MprojSourceInstruction(0x5A874 + ordinal * 4, MprojIsaState.ARM, 4)
            for ordinal in range(len(effects))
        )
        recipes, rejected = build_directed_path_recipes(
            source_instructions=instructions,
            effects=effects,
        )
        self.assertEqual(rejected, ())
        self.assertEqual(
            {
                (item.branch_guest_pc, item.desired_outcome)
                for item in recipes
            },
            {
                (0x5A884, "taken"), (0x5A884, "fallthrough"),
                (0x5A890, "taken"), (0x5A890, "fallthrough"),
            },
        )

        near_miss_effects = (
            *effects[:5],
            {
                **effects[5],
                "operands": [
                    effects[5]["operands"][0],
                    {**effects[5]["operands"][1], "shift_type": 7},
                ],
            },
            *effects[6:],
        )
        near_miss, near_miss_rejected = build_directed_path_recipes(
            source_instructions=instructions,
            effects=near_miss_effects,
        )
        self.assertFalse(any(item.branch_guest_pc == 0x5A890 for item in near_miss))
        self.assertTrue(
            any(item.get("guest_pc") == 0x5A890 for item in near_miss_rejected)
        )

    def test_directed_cfg_recipe_merges_adjacent_narrow_prefix_bytes(self) -> None:
        def branch(mnemonic: str, target: int) -> dict[str, object]:
            return {
                "side": "arm32_source", "mnemonic": mnemonic,
                "register_reads": ["cpsr"], "register_writes": ["pc"],
                "operands": [],
                "control_flow": {
                    "kind": "conditional_direct_branch", "mnemonic": mnemonic,
                    "target_guest_pc": target,
                },
            }

        effects: list[dict[str, object]] = []
        for displacement, mnemonic, target in (
            (0, "ldrb", None), (0, "cmp", None), (0, "bne", 0x6010),
            (1, "ldrb", None), (0, "cmp", None), (0, "beq", 0x6014),
            (2, "ldrb", None), (0, "cmp", None), (0, "beq", 0x6018),
        ):
            if mnemonic == "ldrb":
                effects.append(
                    {
                        "side": "arm32_source", "mnemonic": "ldrb",
                        "register_reads": ["r0"], "register_writes": ["r3"],
                        "operands": [
                            {"type": "register", "name": "r3"},
                            {
                                "type": "memory", "base": "r0", "index": None,
                                "displacement": displacement, "scale": 1,
                                "shift_type": 0, "shift_value": 0,
                            },
                        ],
                    }
                )
            elif mnemonic == "cmp":
                effects.append(
                    {
                        "side": "arm32_source", "mnemonic": "cmp",
                        "register_reads": ["r3"], "register_writes": ["cpsr"],
                        "operands": [
                            {"type": "register", "name": "r3"},
                            {"type": "immediate", "value": 0},
                        ],
                    }
                )
            else:
                effects.append(branch(mnemonic, int(target)))
        instructions = tuple(
            MprojSourceInstruction(0x6000 + ordinal * 4, MprojIsaState.ARM, 4)
            for ordinal in range(len(effects))
        )
        recipes, rejected = build_directed_path_recipes(
            source_instructions=instructions,
            effects=tuple(effects),
        )
        self.assertEqual(rejected, ())
        self.assertEqual(
            {
                (item.branch_guest_pc, item.desired_outcome)
                for item in recipes
            },
            {
                (0x6008, "taken"), (0x6008, "fallthrough"),
                (0x6014, "taken"), (0x6014, "fallthrough"),
                (0x6020, "taken"), (0x6020, "fallthrough"),
            },
        )

    def test_directed_cfg_recipe_patches_preindexed_writeback_ldr(self) -> None:
        instructions = tuple(
            MprojSourceInstruction(0x1B80 + ordinal * 4, MprojIsaState.ARM, 4)
            for ordinal in range(3)
        )
        effects = (
            {
                "side": "arm32_source", "mnemonic": "ldr",
                "register_reads": ["r7"], "register_writes": ["r4", "r7"],
                "operands": [
                    {"type": "register", "name": "r4"},
                    {
                        "type": "memory", "base": "r7", "index": None,
                        "displacement": 44, "scale": 1,
                        "shift_type": 0, "shift_value": 0,
                    },
                ],
                "writeback": True,
                "post_index": False,
            },
            {
                "side": "arm32_source", "mnemonic": "cmp",
                "register_reads": ["r4"], "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r4"},
                    {"type": "immediate", "value": 8},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "beq",
                "register_reads": ["cpsr"], "register_writes": ["pc"],
                "operands": [],
                "control_flow": {
                    "kind": "conditional_direct_branch", "mnemonic": "beq",
                    "target_guest_pc": 0x1C80,
                },
            },
        )
        recipes, rejected = build_directed_path_recipes(
            source_instructions=instructions, effects=effects
        )
        self.assertEqual(rejected, ())
        taken = next(item for item in recipes if item.desired_outcome == "taken")
        base_offset = 8 * 0x1000
        self.assertEqual(
            dict(taken.gpr_overrides)[7],
            GUEST_DATA_BASE + base_offset - 44,
        )
        self.assertEqual(
            dict(taken.guest_data_u32_overrides)[base_offset],
            8,
        )

    def test_directed_cfg_recipe_solves_writeback_load_base_alias(self) -> None:
        instructions = tuple(
            MprojSourceInstruction(0x1BC0 + ordinal * 4, MprojIsaState.ARM, 4)
            for ordinal in range(3)
        )
        effects = (
            {
                "side": "arm32_source", "mnemonic": "ldr",
                "register_reads": ["r5"], "register_writes": ["r4", "r5"],
                "operands": [
                    {"type": "register", "name": "r4"},
                    {
                        "type": "memory", "base": "r5", "index": None,
                        "displacement": 44, "scale": 1,
                        "shift_type": 0, "shift_value": 0,
                    },
                ],
                "writeback": True,
                "post_index": False,
            },
            {
                "side": "arm32_source", "mnemonic": "cmp",
                "register_reads": ["r4", "r5"],
                "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r4"},
                    {"type": "register", "name": "r5"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "beq",
                "register_reads": ["cpsr"], "register_writes": ["pc"],
                "operands": [],
                "control_flow": {
                    "kind": "conditional_direct_branch", "mnemonic": "beq",
                    "target_guest_pc": 0x1CC0,
                },
            },
        )
        recipes, rejected = build_directed_path_recipes(
            source_instructions=instructions, effects=effects
        )
        self.assertEqual(rejected, ())
        self.assertEqual(len(recipes), 2)
        taken = next(item for item in recipes if item.desired_outcome == "taken")
        updated_base = (dict(taken.gpr_overrides)[5] + 44) & 0xFFFF_FFFF
        load_offset = updated_base - GUEST_DATA_BASE
        memory = dict(taken.guest_data_u32_overrides)
        loaded = sum(
            (
                memory[(load_offset + ordinal) & ~3]
                >> (((load_offset + ordinal) & 3) * 8)
                & 0xFF
            ) << (ordinal * 8)
            for ordinal in range(4)
        )
        self.assertEqual(loaded, updated_base)

        self_indexed_load = dict(effects[0])
        self_indexed_operands = [dict(item) for item in effects[0]["operands"]]
        self_indexed_operands[1]["index"] = "r5"
        self_indexed_load["operands"] = self_indexed_operands
        near_miss, near_miss_rejected = build_directed_path_recipes(
            source_instructions=instructions,
            effects=(self_indexed_load, *effects[1:]),
        )
        self.assertLess(len(near_miss), 2)
        self.assertTrue(near_miss_rejected)

    def test_directed_cfg_recipe_composes_ldr_address_with_prior_edge(self) -> None:
        instructions = tuple(
            MprojSourceInstruction(0x1C00 + ordinal * 4, MprojIsaState.ARM, 4)
            for ordinal in range(7)
        )
        effects = (
            {
                "side": "arm32_source", "mnemonic": "movw",
                "register_reads": [], "register_writes": ["r0"],
                "operands": [
                    {"type": "register", "name": "r0"},
                    {"type": "immediate", "value": 10006},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "cmp",
                "register_reads": ["r8", "r0"], "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r8"},
                    {"type": "register", "name": "r0"},
                ],
                "flags": {"writes_nzcv": True},
            },
            {
                "side": "arm32_source", "mnemonic": "bhi",
                "register_reads": ["cpsr"], "register_writes": ["pc"],
                "operands": [],
                "control_flow": {
                    "kind": "conditional_direct_branch", "mnemonic": "bhi",
                    "target_guest_pc": 0x1D00,
                },
            },
            {
                "side": "arm32_source", "mnemonic": "add",
                "register_reads": ["r5", "r8"], "register_writes": ["r0"],
                "operands": [
                    {"type": "register", "name": "r0"},
                    {"type": "register", "name": "r5"},
                    {
                        "type": "register", "name": "r8",
                        "shift_type": 2, "shift_value": 3,
                    },
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "ldr",
                "register_reads": ["r0"], "register_writes": ["r1"],
                "operands": [
                    {"type": "register", "name": "r1"},
                    {
                        "type": "memory", "base": "r0", "index": None,
                        "displacement": 2000, "scale": 1,
                        "shift_type": 0, "shift_value": 0,
                    },
                ],
                "writeback": False,
            },
            {
                "side": "arm32_source", "mnemonic": "cmp",
                "register_reads": ["r1", "r8"], "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r1"},
                    {"type": "register", "name": "r8"},
                ],
                "flags": {"writes_nzcv": True},
            },
            {
                "side": "arm32_source", "mnemonic": "beq",
                "register_reads": ["cpsr"], "register_writes": ["pc"],
                "operands": [],
                "control_flow": {
                    "kind": "conditional_direct_branch", "mnemonic": "beq",
                    "target_guest_pc": 0x1E00,
                },
            },
        )
        recipes, rejected = build_directed_path_recipes(
            source_instructions=instructions, effects=effects
        )
        self.assertEqual(rejected, ())
        final = next(
            item
            for item in recipes
            if item.branch_guest_pc == 0x1C18
            and item.desired_outcome == "taken"
        )
        registers = dict(final.gpr_overrides)
        self.assertLessEqual(registers[8], 10006)
        expected_base = GUEST_DATA_BASE + 0x1000
        self.assertEqual(registers[5] + (registers[8] << 3), expected_base)
        self.assertEqual(
            dict(final.guest_data_u32_overrides)[0x1000 + 2000],
            registers[8],
        )

    def test_directed_cfg_recipe_preserves_future_load_base_across_prefix(self) -> None:
        instructions = tuple(
            MprojSourceInstruction(0x1F00 + ordinal * 4, MprojIsaState.ARM, 4)
            for ordinal in range(5)
        )
        effects = (
            {
                "side": "arm32_source", "mnemonic": "cmp",
                "register_reads": ["r1", "r5"], "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r1"},
                    {"type": "register", "name": "r5"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "beq",
                "register_reads": ["cpsr"], "register_writes": ["pc"],
                "operands": [],
                "control_flow": {
                    "kind": "conditional_direct_branch", "mnemonic": "beq",
                    "target_guest_pc": 0x2000,
                },
            },
            {
                "side": "arm32_source", "mnemonic": "ldr",
                "register_reads": ["r1"], "register_writes": ["r2"],
                "operands": [
                    {"type": "register", "name": "r2"},
                    {
                        "type": "memory", "base": "r1", "index": None,
                        "displacement": 16, "scale": 1,
                        "shift_type": 0, "shift_value": 0,
                    },
                ],
                "writeback": False,
            },
            {
                "side": "arm32_source", "mnemonic": "cmp",
                "register_reads": ["r2", "r0"], "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r2"},
                    {"type": "register", "name": "r0"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "bls",
                "register_reads": ["cpsr"], "register_writes": ["pc"],
                "operands": [],
                "control_flow": {
                    "kind": "conditional_direct_branch", "mnemonic": "bls",
                    "target_guest_pc": 0x2100,
                },
            },
        )
        recipes, rejected = build_directed_path_recipes(
            source_instructions=instructions, effects=effects
        )
        self.assertEqual(rejected, ())
        final = next(
            item
            for item in recipes
            if item.branch_guest_pc == 0x1F10
            and item.desired_outcome == "taken"
        )
        registers = dict(final.gpr_overrides)
        base_offset = 2 * 0x1000
        self.assertEqual(
            registers[1], GUEST_DATA_BASE + base_offset
        )
        self.assertIn(
            base_offset + 16, dict(final.guest_data_u32_overrides)
        )

    def test_directed_cfg_recipe_reuses_indexed_narrow_load_across_edges(self) -> None:
        instructions = tuple(
            MprojSourceInstruction(0x3200 + ordinal * 4, MprojIsaState.ARM, 4)
            for ordinal in range(6)
        )
        load = {
            "side": "arm32_source", "mnemonic": "ldrh",
            "register_reads": ["r0", "r8"], "register_writes": ["r0"],
            "operands": [
                {"type": "register", "name": "r0"},
                {
                    "type": "memory", "base": "r0", "index": "r8",
                    "displacement": 0, "scale": 1,
                    "shift_type": 0, "shift_value": 0,
                },
            ],
            "writeback": False,
        }
        effects = (
            {
                "side": "arm32_source", "mnemonic": "movw",
                "register_reads": [], "register_writes": ["r8"],
                "operands": [
                    {"type": "register", "name": "r8"},
                    {"type": "immediate", "value": 0x120},
                ],
            },
            load,
            {
                "side": "arm32_source", "mnemonic": "tst",
                "register_reads": ["r0"], "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r0"},
                    {"type": "immediate", "value": 0xFF},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "beq",
                "register_reads": ["cpsr"], "register_writes": ["pc"],
                "operands": [],
                "control_flow": {
                    "kind": "conditional_direct_branch", "mnemonic": "beq",
                    "target_guest_pc": 0x3300,
                },
            },
            {
                "side": "arm32_source", "mnemonic": "cmp",
                "register_reads": ["r0"], "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r0"},
                    {"type": "immediate", "value": 0xFF},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "bhi",
                "register_reads": ["cpsr"], "register_writes": ["pc"],
                "operands": [],
                "control_flow": {
                    "kind": "conditional_direct_branch", "mnemonic": "bhi",
                    "target_guest_pc": 0x3400,
                },
            },
        )
        recipes, rejected = build_directed_path_recipes(
            source_instructions=instructions, effects=effects
        )
        self.assertEqual(rejected, ())
        self.assertEqual(
            {
                item.desired_outcome
                for item in recipes
                if item.branch_guest_pc == 0x3214
            },
            {"taken", "fallthrough"},
        )

        malformed_load = {
            **load,
            "operands": [
                load["operands"][0],
                {**load["operands"][1], "shift_type": 7},
            ],
        }
        near_miss, near_miss_rejected = build_directed_path_recipes(
            source_instructions=instructions,
            effects=(effects[0], malformed_load, *effects[2:]),
        )
        self.assertFalse(
            any(item.branch_guest_pc == 0x3214 for item in near_miss)
        )
        self.assertTrue(
            any(item.get("guest_pc") == 0x3214 for item in near_miss_rejected)
        )

    def test_directed_cfg_recipe_separates_loaded_pointer_lifetimes(self) -> None:
        mnemonics = (
            "ldr", "ldr", "ands", "beq", "ldr", "cmp", "beq",
            "ldr", "cmp", "beq", "ldr", "ands", "beq",
        )
        instructions = tuple(
            MprojSourceInstruction(0x2200 + ordinal * 4, MprojIsaState.ARM, 4)
            for ordinal in range(len(mnemonics))
        )
        load = lambda base, displacement: {
            "side": "arm32_source", "mnemonic": "ldr",
            "register_reads": [base], "register_writes": ["r3"],
            "operands": [
                {"type": "register", "name": "r3"},
                {
                    "type": "memory", "base": base, "index": None,
                    "displacement": displacement, "scale": 1,
                    "shift_type": 0, "shift_value": 0,
                },
            ],
            "writeback": False,
        }
        compare = {
            "side": "arm32_source", "mnemonic": "cmp",
            "register_reads": ["r3"], "register_writes": ["cpsr"],
            "operands": [
                {"type": "register", "name": "r3"},
                {"type": "immediate", "value": 0},
            ],
            "flags": {"writes_nzcv": True},
        }
        ands = {
            "side": "arm32_source", "mnemonic": "ands",
            "register_reads": ["r3"], "register_writes": ["r3", "cpsr"],
            "operands": [
                {"type": "register", "name": "r3"},
                {"type": "register", "name": "r3"},
                {"type": "immediate", "value": 2},
            ],
            "flags": {"writes_nzcv": True},
        }
        def branch(ordinal: int) -> dict:
            return {
                "side": "arm32_source", "mnemonic": "beq",
                "register_reads": ["cpsr"], "register_writes": ["pc"],
                "operands": [],
                "control_flow": {
                    "kind": "conditional_direct_branch", "mnemonic": "beq",
                    "target_guest_pc": 0x2300 + ordinal * 4,
                },
            }
        effects = (
            load("r0", 92), load("r3", 276), ands, branch(0),
            load("r0", 28), compare, branch(1), load("r0", 392),
            compare, branch(2), load("r3", 276), ands, branch(3),
        )
        recipes, rejected = build_directed_path_recipes(
            source_instructions=instructions, effects=effects
        )
        self.assertEqual(rejected, ())
        final = next(
            item for item in recipes
            if item.branch_guest_pc == 0x2230
            and item.desired_outcome == "taken"
        )
        memory = dict(final.guest_data_u32_overrides)
        first_pointer = memory[0x1000 + 92]
        second_pointer = memory[0x1000 + 392]
        self.assertNotEqual(first_pointer, second_pointer)
        self.assertEqual(memory[first_pointer - GUEST_DATA_BASE + 276], 2)
        self.assertEqual(memory[second_pointer - GUEST_DATA_BASE + 276], 0)

    def test_directed_cfg_recipe_jointly_solves_prior_fp_branches_and_vadd(self) -> None:
        mnemonics = (
            "vcmpe.f32", "vmrs", "ble", "vcmpe.f32", "vmrs", "bhi",
            "vadd.f32", "vcmpe.f32", "vmrs", "bmi",
        )
        instructions = tuple(
            MprojSourceInstruction(0x1C00 + ordinal * 4, MprojIsaState.ARM, 4)
            for ordinal in range(len(mnemonics))
        )
        compare = lambda left, right: {
            "side": "arm32_source", "mnemonic": "vcmpe.f32",
            "register_reads": [left] + ([] if isinstance(right, int) else [right]),
            "register_writes": ["fpscr_nzcv"],
            "operands": [
                {"type": "register", "name": left},
                ({"type": "immediate", "value": right} if isinstance(right, int)
                 else {"type": "register", "name": right}),
            ],
        }
        vmrs = {
            "side": "arm32_source", "mnemonic": "vmrs",
            "register_reads": ["fpscr_nzcv"], "register_writes": ["cpsr"],
            "operands": [
                {"type": "register", "name": "apsr_nzcv"},
                {"type": "register", "name": "fpscr"},
            ],
        }
        def branch(index: int, mnemonic: str) -> dict:
            return {
                "side": "arm32_source", "mnemonic": mnemonic,
                "register_reads": ["cpsr"], "register_writes": ["pc"],
                "operands": [],
                "control_flow": {
                    "kind": "conditional_direct_branch", "mnemonic": mnemonic,
                    "target_guest_pc": 0x1D00 + index * 4,
                },
            }
        effects = (
            compare("s0", 0), vmrs, branch(0, "ble"),
            compare("s2", "s1"), vmrs, branch(1, "bhi"),
            {
                "side": "arm32_source", "mnemonic": "vadd.f32",
                "register_reads": ["s2", "s0"], "register_writes": ["s0"],
                "operands": [
                    {"type": "register", "name": "s0"},
                    {"type": "register", "name": "s2"},
                    {"type": "register", "name": "s0"},
                ],
            },
            compare("s1", "s0"), vmrs, branch(2, "bmi"),
        )
        recipes, rejected = build_directed_path_recipes(
            source_instructions=instructions, effects=effects
        )
        self.assertEqual(rejected, ())
        final = [item for item in recipes if item.branch_guest_pc == 0x1C24]
        self.assertEqual({item.desired_outcome for item in final}, {"taken", "fallthrough"})
        self.assertTrue(all(item.derivation.startswith("forward_exact_f32") for item in final))

    def test_directed_cfg_recipe_solves_f32_to_gpr_conversion_chain(self) -> None:
        instructions = tuple(
            MprojSourceInstruction(0x2700 + ordinal * 4, MprojIsaState.ARM, 4)
            for ordinal in range(11)
        )
        effects = (
            {
                "side": "arm32_source", "mnemonic": "vcvt.f32.u32",
                "register_reads": ["s13"], "register_writes": ["s15"],
                "operands": [
                    {"type": "register", "name": "s15"},
                    {"type": "register", "name": "s13"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "vmov",
                "register_reads": ["r2"], "register_writes": ["s13"],
                "operands": [
                    {"type": "register", "name": "s13"},
                    {"type": "register", "name": "r2"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "vsub.f32",
                "register_reads": ["s15", "s14"], "register_writes": ["s14"],
                "operands": [
                    {"type": "register", "name": "s14"},
                    {"type": "register", "name": "s15"},
                    {"type": "register", "name": "s14"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "vcvt.f32.u32",
                "register_reads": ["s13"], "register_writes": ["s15"],
                "operands": [
                    {"type": "register", "name": "s15"},
                    {"type": "register", "name": "s13"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "vdiv.f32",
                "register_reads": ["s14", "s15"], "register_writes": ["s15"],
                "operands": [
                    {"type": "register", "name": "s15"},
                    {"type": "register", "name": "s14"},
                    {"type": "register", "name": "s15"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "vmul.f32",
                "register_reads": ["s15", "s16"], "register_writes": ["s15"],
                "operands": [
                    {"type": "register", "name": "s15"},
                    {"type": "register", "name": "s15"},
                    {"type": "register", "name": "s16"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "vcvt.s32.f32",
                "register_reads": ["s15"], "register_writes": ["s15"],
                "operands": [
                    {"type": "register", "name": "s15"},
                    {"type": "register", "name": "s15"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "vmov",
                "register_reads": ["s15"], "register_writes": ["r3"],
                "operands": [
                    {"type": "register", "name": "r3"},
                    {"type": "register", "name": "s15"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "cmp",
                "register_reads": ["r3"], "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r3"},
                    {"type": "immediate", "value": 0},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "movlt",
                "register_reads": ["cpsr", "r7"], "register_writes": ["r3"],
                "operands": [
                    {"type": "register", "name": "r3"},
                    {"type": "register", "name": "r7"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "nop",
                "register_reads": [], "register_writes": [], "operands": [],
            },
        )
        recipes, rejected = build_directed_path_recipes(
            source_instructions=instructions, effects=effects
        )
        self.assertEqual(rejected, ())
        final = [item for item in recipes if item.branch_guest_pc == 0x2724]
        self.assertEqual(
            {item.desired_outcome for item in final}, {"taken", "fallthrough"}
        )
        self.assertTrue(all(item.vector_u32_overrides for item in final))
        self.assertTrue(all(dict(item.gpr_overrides).get(2) == 1 for item in final))

        unsupported = list(effects)
        unsupported[4] = {**unsupported[4], "mnemonic": "vrecpe.f32"}
        _, unsupported_rejected = build_directed_path_recipes(
            source_instructions=instructions, effects=unsupported
        )
        self.assertEqual(
            [item["reason"] for item in unsupported_rejected],
            ["comparison_expression_unsupported", "comparison_expression_unsupported"],
        )

        alias_clobber = {
            "side": "arm32_source", "mnemonic": "veor",
            "register_reads": ["d8"], "register_writes": ["d7"],
            "operands": [
                {"type": "register", "name": "d7"},
                {"type": "register", "name": "d8"},
                {"type": "register", "name": "d8"},
            ],
        }
        aliased_effects = (*effects[:2], alias_clobber, *effects[2:])
        aliased_instructions = tuple(
            MprojSourceInstruction(0x2700 + ordinal * 4, MprojIsaState.ARM, 4)
            for ordinal in range(len(aliased_effects))
        )
        _, aliased_rejected = build_directed_path_recipes(
            source_instructions=aliased_instructions, effects=aliased_effects
        )
        self.assertEqual(
            [item["reason"] for item in aliased_rejected],
            ["comparison_expression_unsupported", "comparison_expression_unsupported"],
        )

    def test_directed_cfg_recipe_solves_signed_gpr_to_f32_conversion(self) -> None:
        instructions = tuple(
            MprojSourceInstruction(0x27C0 + ordinal * 4, MprojIsaState.ARM, 4)
            for ordinal in range(7)
        )
        effects = (
            {
                "side": "arm32_source", "mnemonic": "add",
                "register_reads": ["r1", "r2"], "register_writes": ["r4"],
                "operands": [
                    {"type": "register", "name": "r4"},
                    {"type": "register", "name": "r1"},
                    {"type": "register", "name": "r2"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "add",
                "register_reads": ["r4"], "register_writes": ["r4"],
                "operands": [
                    {"type": "register", "name": "r4"},
                    {"type": "register", "name": "r4"},
                    {"type": "immediate", "value": 7},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "vmov",
                "register_reads": ["r4"], "register_writes": ["s5"],
                "operands": [
                    {"type": "register", "name": "s5"},
                    {"type": "register", "name": "r4"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "vcvt.f32.s32",
                "register_reads": ["s5"], "register_writes": ["s6"],
                "operands": [
                    {"type": "register", "name": "s6"},
                    {"type": "register", "name": "s5"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "vcmpe.f32",
                "register_reads": ["s6"], "register_writes": ["fpscr_nzcv"],
                "operands": [
                    {"type": "register", "name": "s6"},
                    {"type": "floating_point", "value": 0.0},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "vmrs",
                "register_reads": ["fpscr_nzcv"], "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "apsr_nzcv"},
                    {"type": "register", "name": "fpscr"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "vstrgt",
                "register_reads": ["cpsr", "s6", "r8"], "register_writes": [],
                "operands": [
                    {"type": "register", "name": "s6"},
                    {
                        "type": "memory", "base": "r8", "index": None,
                        "displacement": 0, "scale": 1,
                        "shift_type": 0, "shift_value": 0,
                    },
                ],
                "writeback": False,
            },
        )
        recipes, rejected = build_directed_path_recipes(
            source_instructions=instructions, effects=effects
        )
        self.assertEqual(rejected, ())
        final = [item for item in recipes if item.branch_guest_pc == 0x27D8]
        self.assertEqual(
            {item.desired_outcome for item in final}, {"taken", "fallthrough"}
        )
        for recipe in final:
            gpr = dict(recipe.gpr_overrides)
            raw = (gpr[1] + gpr[2] + 7) & 0xFFFF_FFFF
            signed = raw if raw < 0x8000_0000 else raw - 0x1_0000_0000
            self.assertEqual(signed > 0, recipe.desired_outcome == "taken")
            self.assertNotIn(5, dict(recipe.vector_u32_overrides))
            self.assertNotIn(6, dict(recipe.vector_u32_overrides))

        malformed = list(effects)
        malformed[2] = {**malformed[2], "register_reads": ["r3"]}
        malformed_recipes, malformed_rejected = build_directed_path_recipes(
            source_instructions=instructions, effects=tuple(malformed)
        )
        self.assertFalse(
            any(item.branch_guest_pc == 0x27D8 for item in malformed_recipes)
        )
        self.assertEqual(len(malformed_rejected), 2)

        predicated = list(effects)
        predicated[3] = {**predicated[3], "mnemonic": "vcvtne.f32.s32"}
        predicated_recipes, predicated_rejected = build_directed_path_recipes(
            source_instructions=instructions, effects=tuple(predicated)
        )
        self.assertFalse(
            any(item.branch_guest_pc == 0x27D8 for item in predicated_recipes)
        )
        self.assertEqual(len(predicated_rejected), 2)

    def test_directed_cfg_recipe_preserves_suppressed_predicated_vmov_lane(self) -> None:
        instructions = tuple(
            MprojSourceInstruction(0x2600 + ordinal * 4, MprojIsaState.ARM, 4)
            for ordinal in range(5)
        )
        effects = (
            {
                "side": "arm32_source", "mnemonic": "vmrs",
                "register_reads": ["fpscr_nzcv"], "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "apsr_nzcv"},
                    {"type": "register", "name": "fpscr"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "vmovls.f32",
                "register_reads": ["s9"], "register_writes": ["s15"],
                "operands": [
                    {"type": "register", "name": "s15"},
                    {"type": "register", "name": "s9"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "vcmpe.f32",
                "register_reads": ["s14", "s15"],
                "register_writes": ["fpscr_nzcv"],
                "operands": [
                    {"type": "register", "name": "s15"},
                    {"type": "register", "name": "s14"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "vmrs",
                "register_reads": ["fpscr_nzcv"], "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "apsr_nzcv"},
                    {"type": "register", "name": "fpscr"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "vmovlt.f32",
                "register_reads": ["s1"], "register_writes": ["s0"],
                "operands": [
                    {"type": "register", "name": "s0"},
                    {"type": "register", "name": "s1"},
                ],
            },
        )
        recipes, rejected = build_directed_path_recipes(
            source_instructions=instructions, effects=effects
        )
        self.assertEqual(rejected, ())
        final = [item for item in recipes if item.branch_guest_pc == 0x2610]
        self.assertEqual(
            {item.desired_outcome for item in final}, {"taken", "fallthrough"}
        )
        self.assertTrue(all(item.vector_u32_overrides for item in final))

    def test_directed_cfg_recipe_recovers_rotated_immediate_carry(self) -> None:
        cases = (
            (
                "tst", "bne", 0x100,
                [
                    {"type": "register", "name": "r3"},
                    {"type": "immediate", "value": 0x100},
                ],
            ),
            (
                "ands", "rsbmi", -0x8000_0000,
                [
                    {"type": "register", "name": "r3"},
                    {"type": "register", "name": "r0"},
                    {"type": "immediate", "value": -0x8000_0000},
                ],
            ),
        )
        for ordinal, (writer, consumer, _immediate, operands) in enumerate(cases):
            base = 0x2900 + ordinal * 0x100
            instructions = tuple(
                MprojSourceInstruction(
                    base + index * 4, MprojIsaState.ARM, 4
                )
                for index in range(2)
            )
            effects = (
                {
                    "side": "arm32_source", "mnemonic": writer,
                    "register_reads": ["r3"] if writer == "tst" else ["r0"],
                    "register_writes": ["cpsr"] if writer == "tst" else ["r3"],
                    "operands": operands,
                },
                {
                    "side": "arm32_source", "mnemonic": consumer,
                    "register_reads": ["cpsr"],
                    "register_writes": ["pc"] if consumer.startswith("b") else ["r0"],
                    "operands": (
                        []
                        if consumer.startswith("b")
                        else [
                            {"type": "register", "name": "r0"},
                            {"type": "register", "name": "r0"},
                            {"type": "immediate", "value": 0},
                        ]
                    ),
                    **(
                        {
                            "control_flow": {
                                "kind": "conditional_direct_branch",
                                "mnemonic": consumer,
                                "target_guest_pc": base + 0x40,
                            }
                        }
                        if consumer.startswith("b")
                        else {}
                    ),
                },
            )
            recipes, rejected = build_directed_path_recipes(
                source_instructions=instructions, effects=effects
            )
            self.assertEqual(rejected, ())
            self.assertEqual(
                {
                    item.desired_outcome
                    for item in recipes
                    if item.branch_guest_pc == base + 4
                },
                {"taken", "fallthrough"},
            )

        malformed = list(effects)
        malformed[0] = {
            **malformed[0],
            "mnemonic": "tst",
            "register_reads": ["r3"],
            "register_writes": ["cpsr"],
            "operands": [
                {"type": "register", "name": "r3"},
                {"type": "immediate", "value": 0x1234_5678},
            ],
        }
        malformed[1] = {
            **malformed[1],
            "mnemonic": "bne",
            "register_writes": ["pc"],
            "operands": [],
            "control_flow": {
                "kind": "conditional_direct_branch", "mnemonic": "bne",
                "target_guest_pc": 0x2B40,
            },
        }
        recipes, rejected = build_directed_path_recipes(
            source_instructions=instructions, effects=tuple(malformed)
        )
        self.assertFalse(
            any(item.branch_guest_pc == 0x2A04 for item in recipes)
        )
        self.assertEqual(len(rejected), 2)

    def test_directed_cfg_recipe_keeps_predicated_addend_nzcv(self) -> None:
        instructions = tuple(
            MprojSourceInstruction(0x2C00 + index * 4, MprojIsaState.ARM, 4)
            for index in range(4)
        )
        effects = (
            {
                "side": "arm32_source", "mnemonic": "rsbeq",
                "register_reads": ["r5"], "register_writes": ["r5"],
                "operands": [
                    {"type": "register", "name": "r5"},
                    {"type": "register", "name": "r5"},
                    {"type": "immediate", "value": 0},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "add",
                "register_reads": ["r2", "r5"], "register_writes": ["r2"],
                "operands": [
                    {"type": "register", "name": "r2"},
                    {"type": "register", "name": "r5"},
                    {"type": "register", "name": "r2"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "cmp",
                "register_reads": ["r2"], "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r2"},
                    {"type": "immediate", "value": 0},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "movle",
                "register_reads": ["cpsr"], "register_writes": ["r2"],
                "operands": [
                    {"type": "register", "name": "r2"},
                    {"type": "immediate", "value": 0},
                ],
            },
        )
        recipes, rejected = build_directed_path_recipes(
            source_instructions=instructions, effects=effects
        )
        self.assertEqual(rejected, ())
        final = [item for item in recipes if item.branch_guest_pc == 0x2C0C]
        self.assertEqual(
            {item.desired_outcome for item in final}, {"taken", "fallthrough"}
        )
        self.assertTrue(all(item.nzcv_override is not None for item in final))

        unsupported = list(effects)
        unsupported[0] = {
            **unsupported[0],
            "mnemonic": "muleq",
            "register_reads": ["r5", "r6"],
            "operands": [
                {"type": "register", "name": "r5"},
                {"type": "register", "name": "r5"},
                {"type": "register", "name": "r6"},
            ],
        }
        near_miss, near_miss_rejected = build_directed_path_recipes(
            source_instructions=instructions, effects=tuple(unsupported)
        )
        self.assertFalse(
            any(item.branch_guest_pc == 0x2C0C for item in near_miss)
        )
        self.assertEqual(
            sum(
                item.get("guest_pc") == 0x2C0C
                for item in near_miss_rejected
            ),
            2,
        )

    def test_directed_cfg_recipe_interprets_f32_f64_sqrt_chain(self) -> None:
        mnemonics = (
            "vldr", "vmla.f32", "vcvt.f64.f32", "vsqrt.f64",
            "vcvt.f32.f64", "vmul.f32", "vcmpe.f32", "vmrs",
            "vmovhi.f32",
        )
        instructions = tuple(
            MprojSourceInstruction(0x2D00 + index * 4, MprojIsaState.ARM, 4)
            for index in range(len(mnemonics))
        )
        effects = (
            {
                "side": "arm32_source", "mnemonic": "vldr",
                "register_reads": ["r4"], "register_writes": ["s14"],
                "operands": [
                    {"type": "register", "name": "s14"},
                    {
                        "type": "memory", "base": "r4", "index": None,
                        "displacement": 4, "scale": 1,
                        "shift_type": 0, "shift_value": 0,
                    },
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "vmla.f32",
                "register_reads": ["s14", "s15"],
                "register_writes": ["s15"],
                "operands": [
                    {"type": "register", "name": "s15"},
                    {"type": "register", "name": "s14"},
                    {"type": "register", "name": "s14"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "vcvt.f64.f32",
                "register_reads": ["s15"], "register_writes": ["d7"],
                "operands": [
                    {"type": "register", "name": "d7"},
                    {"type": "register", "name": "s15"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "vsqrt.f64",
                "register_reads": ["d7"], "register_writes": ["d7"],
                "operands": [
                    {"type": "register", "name": "d7"},
                    {"type": "register", "name": "d7"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "vcvt.f32.f64",
                "register_reads": ["d7"], "register_writes": ["s15"],
                "operands": [
                    {"type": "register", "name": "s15"},
                    {"type": "register", "name": "d7"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "vmul.f32",
                "register_reads": ["s12", "s15"],
                "register_writes": ["s15"],
                "operands": [
                    {"type": "register", "name": "s15"},
                    {"type": "register", "name": "s15"},
                    {"type": "register", "name": "s12"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "vcmpe.f32",
                "register_reads": ["s13", "s15"],
                "register_writes": ["fpscr_nzcv"],
                "operands": [
                    {"type": "register", "name": "s15"},
                    {"type": "register", "name": "s13"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "vmrs",
                "register_reads": ["fpscr_nzcv"],
                "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "apsr_nzcv"},
                    {"type": "register", "name": "fpscr"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "vmovhi.f32",
                "register_reads": ["s13"], "register_writes": ["s15"],
                "operands": [
                    {"type": "register", "name": "s15"},
                    {"type": "register", "name": "s13"},
                ],
            },
        )
        recipes, rejected = build_directed_path_recipes(
            source_instructions=instructions, effects=effects
        )
        self.assertEqual(rejected, ())
        final = [item for item in recipes if item.branch_guest_pc == 0x2D20]
        self.assertEqual(
            {item.desired_outcome for item in final}, {"taken", "fallthrough"}
        )
        self.assertTrue(
            all(item.derivation == "forward_exact_f32_path_inputs" for item in final)
        )

        unsupported = list(effects)
        unsupported[3] = {
            **unsupported[3],
            "mnemonic": "vdiv.f64",
            "register_reads": ["d6", "d7"],
            "operands": [
                {"type": "register", "name": "d7"},
                {"type": "register", "name": "d7"},
                {"type": "register", "name": "d6"},
            ],
        }
        near_miss, near_miss_rejected = build_directed_path_recipes(
            source_instructions=instructions, effects=tuple(unsupported)
        )
        self.assertFalse(
            any(item.branch_guest_pc == 0x2D20 for item in near_miss)
        )
        self.assertEqual(
            sum(
                item.get("guest_pc") == 0x2D20
                for item in near_miss_rejected
            ),
            2,
        )

    def test_directed_cfg_recipe_keeps_loaded_vldr_bases_and_values_distinct(
        self,
    ) -> None:
        instructions = tuple(
            MprojSourceInstruction(0x2A00 + ordinal * 4, MprojIsaState.ARM, 4)
            for ordinal in range(9)
        )
        effects = (
            {
                "side": "arm32_source", "mnemonic": "ldr",
                "register_reads": ["r0"], "register_writes": ["r1"],
                "operands": [
                    {"type": "register", "name": "r1"},
                    {"type": "memory", "base": "r0", "index": None,
                     "displacement": 0, "scale": 1,
                     "shift_type": 0, "shift_value": 0},
                ],
                "writeback": False,
            },
            {
                "side": "arm32_source", "mnemonic": "add",
                "register_reads": ["r1"], "register_writes": ["r2"],
                "operands": [
                    {"type": "register", "name": "r2"},
                    {"type": "register", "name": "r1"},
                    {"type": "immediate", "value": 64},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "vldr",
                "register_reads": ["r2"], "register_writes": ["s2"],
                "operands": [
                    {"type": "register", "name": "s2"},
                    {"type": "memory", "base": "r2", "index": None,
                     "displacement": 0, "scale": 1,
                     "shift_type": 0, "shift_value": 0},
                ],
                "writeback": False,
            },
            {
                "side": "arm32_source", "mnemonic": "vcvt.f32.s32",
                "register_reads": ["s2"], "register_writes": ["s2"],
                "operands": [
                    {"type": "register", "name": "s2"},
                    {"type": "register", "name": "s2"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "add",
                "register_reads": ["r1"], "register_writes": ["r2"],
                "operands": [
                    {"type": "register", "name": "r2"},
                    {"type": "register", "name": "r1"},
                    {"type": "immediate", "value": 128},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "vldr",
                "register_reads": ["r2"], "register_writes": ["s4"],
                "operands": [
                    {"type": "register", "name": "s4"},
                    {"type": "memory", "base": "r2", "index": None,
                     "displacement": 0, "scale": 1,
                     "shift_type": 0, "shift_value": 0},
                ],
                "writeback": False,
            },
            {
                "side": "arm32_source", "mnemonic": "vcmpe.f32",
                "register_reads": ["s2", "s4"],
                "register_writes": ["fpscr_nzcv"],
                "operands": [
                    {"type": "register", "name": "s2"},
                    {"type": "register", "name": "s4"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "vmrs",
                "register_reads": ["fpscr_nzcv"], "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "apsr_nzcv"},
                    {"type": "register", "name": "fpscr"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "vmovmi.f32",
                "register_reads": ["s4"], "register_writes": ["s2"],
                "operands": [
                    {"type": "register", "name": "s2"},
                    {"type": "register", "name": "s4"},
                ],
            },
        )
        recipes, rejected = build_directed_path_recipes(
            source_instructions=instructions, effects=effects
        )
        self.assertEqual(rejected, ())
        self.assertEqual(
            {item.desired_outcome for item in recipes},
            {"taken", "fallthrough"},
        )
        self.assertTrue(
            all(len(item.guest_data_u32_overrides) == 3 for item in recipes)
        )

        indexed = list(effects)
        indexed_address = dict(indexed[5]["operands"][1])
        indexed_address["index"] = "r3"
        indexed[5] = {
            **indexed[5],
            "register_reads": ["r2", "r3"],
            "operands": [indexed[5]["operands"][0], indexed_address],
        }
        near_miss, near_miss_rejected = build_directed_path_recipes(
            source_instructions=instructions, effects=tuple(indexed)
        )
        self.assertEqual(near_miss, ())
        self.assertEqual(len(near_miss_rejected), 2)

    def test_directed_cfg_recipe_jointly_solves_fp_selected_orrs_inputs(
        self,
    ) -> None:
        instructions = tuple(
            MprojSourceInstruction(0x2B00 + ordinal * 4, MprojIsaState.ARM, 4)
            for ordinal in range(12)
        )
        effects = (
            {
                "side": "arm32_source", "mnemonic": "vldr",
                "register_reads": ["r8"], "register_writes": ["s0"],
                "operands": [
                    {"type": "register", "name": "s0"},
                    {"type": "memory", "base": "r8", "index": None,
                     "displacement": 0, "scale": 1,
                     "shift_type": 0, "shift_value": 0},
                ],
                "writeback": False,
            },
            {"side": "arm32_source", "mnemonic": "mov",
             "register_reads": [], "register_writes": ["r0"],
             "operands": [{"type": "register", "name": "r0"},
                          {"type": "immediate", "value": 0}]},
            {
                "side": "arm32_source", "guest_pc": "0x2b08",
                "isa_state": "arm", "mnemonic": "vldr",
                "register_reads": ["pc"], "register_writes": ["s4"],
                "operands": [
                    {"type": "register", "name": "s4"},
                    {"type": "memory", "base": "pc", "index": None,
                     "displacement": 0x100, "scale": 1,
                     "shift_type": 0, "shift_value": 0},
                ],
                "writeback": False,
            },
            {"side": "arm32_source", "mnemonic": "mov",
             "register_reads": [], "register_writes": ["r1"],
             "operands": [{"type": "register", "name": "r1"},
                          {"type": "immediate", "value": 0}]},
            {"side": "arm32_source", "mnemonic": "vcmpe.f32",
             "register_reads": ["s0", "s4"],
             "register_writes": ["fpscr_nzcv"],
             "operands": [{"type": "register", "name": "s0"},
                          {"type": "register", "name": "s4"}]},
            {"side": "arm32_source", "mnemonic": "vmrs",
             "register_reads": ["fpscr_nzcv"], "register_writes": ["cpsr"],
             "operands": [{"type": "register", "name": "apsr_nzcv"},
                          {"type": "register", "name": "fpscr"}]},
            {"side": "arm32_source", "mnemonic": "vcmpe.f32",
             "register_reads": ["s0"], "register_writes": ["fpscr_nzcv"],
             "operands": [{"type": "register", "name": "s0"},
                          {"type": "immediate", "value": 0}]},
            {"side": "arm32_source", "mnemonic": "movmi",
             "register_reads": [], "register_writes": ["r0"],
             "operands": [{"type": "register", "name": "r0"},
                          {"type": "immediate", "value": 1}]},
            {"side": "arm32_source", "mnemonic": "vmrs",
             "register_reads": ["fpscr_nzcv"], "register_writes": ["cpsr"],
             "operands": [{"type": "register", "name": "apsr_nzcv"},
                          {"type": "register", "name": "fpscr"}]},
            {"side": "arm32_source", "mnemonic": "movmi",
             "register_reads": [], "register_writes": ["r1"],
             "operands": [{"type": "register", "name": "r1"},
                          {"type": "immediate", "value": 1}]},
            {"side": "arm32_source", "mnemonic": "orrs",
             "register_reads": ["r0", "r1"],
             "register_writes": ["r0", "cpsr"],
             "operands": [{"type": "register", "name": "r0"},
                          {"type": "register", "name": "r1"},
                          {"type": "register", "name": "r0"}]},
            {"side": "arm32_source", "mnemonic": "vmovne.f32",
             "register_reads": ["s2"], "register_writes": ["s0"],
             "operands": [{"type": "register", "name": "s0"},
                          {"type": "register", "name": "s2"}]},
        )
        literal_address = 0x2B08 + 8 + 0x100
        recipes, rejected = build_directed_path_recipes(
            source_instructions=instructions,
            effects=effects,
            immutable_elf_regions=(
                (literal_address, (0xC2C8_0000).to_bytes(4, "little")),
            ),
        )
        self.assertEqual(rejected, ())
        final = [item for item in recipes if item.branch_guest_pc == 0x2B2C]
        self.assertEqual(
            {item.desired_outcome for item in final},
            {"taken", "fallthrough"},
        )

        unsupported = list(effects)
        unsupported[10] = {**unsupported[10], "mnemonic": "orns"}
        near_miss, near_miss_rejected = build_directed_path_recipes(
            source_instructions=instructions,
            effects=tuple(unsupported),
            immutable_elf_regions=(
                (literal_address, (0xC2C8_0000).to_bytes(4, "little")),
            ),
        )
        self.assertFalse(
            any(item.branch_guest_pc == 0x2B2C for item in near_miss)
        )
        self.assertEqual(len(near_miss_rejected), 2)

    def test_directed_cfg_recipe_includes_prior_edge_reachability(self) -> None:
        instructions = tuple(
            MprojSourceInstruction(0x2000 + ordinal * 4, MprojIsaState.ARM, 4)
            for ordinal in range(4)
        )
        effects = (
            {
                "side": "arm32_source", "mnemonic": "cmp",
                "register_reads": ["r0"], "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r0"},
                    {"type": "immediate", "value": 0},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "bne",
                "register_reads": ["cpsr"], "register_writes": ["pc"],
                "operands": [],
                "control_flow": {
                    "kind": "conditional_direct_branch",
                    "mnemonic": "bne", "target_guest_pc": 0x2100,
                },
            },
            {
                "side": "arm32_source", "mnemonic": "cmp",
                "register_reads": ["r1"], "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r1"},
                    {"type": "immediate", "value": 4},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "bhi",
                "register_reads": ["cpsr"], "register_writes": ["pc"],
                "operands": [],
                "control_flow": {
                    "kind": "conditional_direct_branch",
                    "mnemonic": "bhi", "target_guest_pc": 0x2200,
                },
            },
        )
        recipes, rejected = build_directed_path_recipes(
            source_instructions=instructions, effects=effects
        )
        self.assertEqual(rejected, ())
        later = next(
            item
            for item in recipes
            if item.branch_guest_pc == 0x200C
            and item.desired_outcome == "taken"
        )
        self.assertEqual(dict(later.gpr_overrides)[0], 0)
        self.assertGreater(dict(later.gpr_overrides)[1], 4)
        self.assertIn("prefix_edges", later.derivation)

    def test_directed_cfg_recipe_uses_movw_register_constant(self) -> None:
        instructions = tuple(
            MprojSourceInstruction(0x3000 + ordinal * 4, MprojIsaState.ARM, 4)
            for ordinal in range(3)
        )
        effects = (
            {
                "side": "arm32_source", "mnemonic": "movw",
                "register_reads": [], "register_writes": ["r1"],
                "operands": [
                    {"type": "register", "name": "r1"},
                    {"type": "immediate", "value": 0x1234},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "cmp",
                "register_reads": ["r0", "r1"], "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r0"},
                    {"type": "register", "name": "r1"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "bhi",
                "register_reads": ["cpsr"], "register_writes": ["pc"],
                "operands": [],
                "control_flow": {
                    "kind": "conditional_direct_branch",
                    "mnemonic": "bhi", "target_guest_pc": 0x3100,
                },
            },
        )
        recipes, rejected = build_directed_path_recipes(
            source_instructions=instructions, effects=effects
        )
        self.assertEqual(rejected, ())
        taken = next(item for item in recipes if item.desired_outcome == "taken")
        self.assertEqual(dict(taken.gpr_overrides), {0: 0x1235})

    def test_directed_cfg_recipe_uses_movw_movt_register_constant(self) -> None:
        instructions = tuple(
            MprojSourceInstruction(0x4000 + ordinal * 4, MprojIsaState.ARM, 4)
            for ordinal in range(4)
        )
        effects = (
            {
                "side": "arm32_source", "mnemonic": "movw",
                "register_reads": [], "register_writes": ["r2"],
                "operands": [
                    {"type": "register", "name": "r2"},
                    {"type": "immediate", "value": 0x5678},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "movt",
                "register_reads": ["r2"], "register_writes": ["r2"],
                "operands": [
                    {"type": "register", "name": "r2"},
                    {"type": "immediate", "value": 0x1234},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "cmp",
                "register_reads": ["r0", "r2"], "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r0"},
                    {"type": "register", "name": "r2"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "beq",
                "register_reads": ["cpsr"], "register_writes": ["pc"],
                "operands": [],
                "control_flow": {
                    "kind": "conditional_direct_branch",
                    "mnemonic": "beq", "target_guest_pc": 0x4100,
                },
            },
        )
        recipes, rejected = build_directed_path_recipes(
            source_instructions=instructions, effects=effects
        )
        self.assertEqual(rejected, ())
        taken = next(item for item in recipes if item.desired_outcome == "taken")
        self.assertEqual(dict(taken.gpr_overrides), {0: 0x12345678})

    def test_directed_fault_state_preserves_prior_vldr_fallthrough_value(self) -> None:
        base_recipe = generate_mproj_state_recipes(0x4E5334)[0]
        state = materialize_mproj_generated_state(
            key=MprojDispatchKey(0x1A00, MprojIsaState.ARM, 0),
            recipe=base_recipe,
        )
        branch_guest_pc = 0x1A08
        first_fault_id = "a" * 64
        second_fault_id = "b" * 64
        first = {
            "access_engine_version": "paired-ordered-events-v3-per-event-restart",
            "access_event_ordinal": 0,
            "access_size": 4,
            "source_guest_pc": "0x1a00",
            "source_address": {
                "base": "sl", "index": None, "displacement": 540,
                "scale": 1, "shift_type": 0, "shift_value": 0,
            },
            "fault_id": first_fault_id,
            "source_condition": "al",
        }
        second = {
            **first,
            "access_event_ordinal": 1,
            "source_guest_pc": "0x1a0c",
            "source_address": {**first["source_address"], "displacement": 544},
            "fault_id": second_fault_id,
        }
        directed = MprojDirectedPathRecipe.create(
            target_outcome_id="c" * 64,
            branch_guest_pc=branch_guest_pc,
            desired_outcome="fallthrough",
            gpr_overrides={10: GUEST_DATA_BASE + 0x2000},
            vector_u32_overrides={},
            guest_data_u32_overrides={0x2000 + 540: 0x3F800000},
            nzcv_override=None,
            derivation="test_prior_vldr",
        )
        selected = _fault_reachability_recipe(
            access=second,
            source_effects=(
                {
                    "side": "arm32_source",
                    "guest_pc": hex(branch_guest_pc),
                    "control_flow": {
                        "kind": "conditional_direct_branch",
                        "target_guest_pc": 0x1A20,
                    },
                },
            ),
            directed_recipes=(directed,),
        )
        self.assertEqual(selected, directed)
        focused = _materialize_memory_access_state(
            state=state,
            accesses=(first, second),
            focus_fault_id=second_fault_id,
        )
        combined = _materialize_directed_fault_state(
            state=focused,
            recipe=directed,
            accesses=(first, second),
            focus_fault_id=second_fault_id,
        )
        registers = combined.boundary.gpr_r0_r14
        first_address = registers[10] + 540
        second_address = registers[10] + 544
        self.assertEqual(first_address & -0x1000, second_address & -0x1000)
        region = next(
            item
            for item in combined.memory
            if item.start <= first_address < item.start + len(item.data)
        )
        offset = first_address - region.start
        self.assertEqual(
            int.from_bytes(region.data[offset:offset + 4], "little"),
            0x3F800000,
        )
        self.assertEqual(
            combined.boundary.memory,
            tuple(item.state_record() for item in combined.memory),
        )

    def test_directed_fault_loaded_compare_replacement_preserves_named_edge(
        self,
    ) -> None:
        branch_guest_pc = 0x1A08
        effects = (
            {
                "side": "arm32_source",
                "guest_pc": "0x1a00",
                "mnemonic": "ldr",
                "register_writes": ["r1"],
            },
            {
                "side": "arm32_source",
                "guest_pc": "0x1a04",
                "mnemonic": "cmp",
                "operands": [
                    {"type": "register", "name": "r1"},
                    {"type": "immediate", "value": 0},
                ],
            },
            {
                "side": "arm32_source",
                "guest_pc": hex(branch_guest_pc),
                "mnemonic": "beq",
                "control_flow": {
                    "kind": "conditional_direct_branch",
                    "mnemonic": "beq",
                    "target_guest_pc": 0x1A20,
                },
            },
        )
        fallthrough = MprojDirectedPathRecipe.create(
            target_outcome_id="d" * 64,
            branch_guest_pc=branch_guest_pc,
            desired_outcome="fallthrough",
            gpr_overrides={},
            vector_u32_overrides={},
            guest_data_u32_overrides={},
            nzcv_override=None,
            derivation="test_loaded_compare",
        )
        self.assertTrue(
            _directed_loaded_compare_accepts_value(
                recipe=fallthrough,
                effects=effects,
                destination_register="r1",
                value=1,
            )
        )
        self.assertFalse(
            _directed_loaded_compare_accepts_value(
                recipe=fallthrough,
                effects=effects,
                destination_register="r1",
                value=0,
            )
        )
        register_compare = (
            effects[0],
            {
                **effects[1],
                "operands": [
                    {"type": "register", "name": "r1"},
                    {"type": "register", "name": "r2"},
                ],
            },
            effects[2],
        )
        self.assertFalse(
            _directed_loaded_compare_accepts_value(
                recipe=fallthrough,
                effects=register_compare,
                destination_register="r1",
                value=1,
            )
        )

    def test_runtime_fault_pages_materialize_both_paired_addresses(self) -> None:
        state = materialize_mproj_generated_state(
            key=MprojDispatchKey(0x1A00, MprojIsaState.ARM, 0),
            recipe=generate_mproj_state_recipes(0x4E5334)[0],
        )
        execution = SimpleNamespace(
            source_run=SimpleNamespace(
                exit_reason=MprojExitReason.FAULT_RESTART,
                fault={"address": "0x31000100", "size": 4},
            ),
            cache_run=SimpleNamespace(
                exit_reason=MprojExitReason.FAULT_RESTART,
                fault={"address": "0x32000200", "size": 8},
            ),
        )
        expanded = _materialize_matching_runtime_fault_page(state, execution)
        self.assertIsNotNone(expanded)
        starts = {item.start for item in expanded.memory}
        self.assertIn(0x31000000, starts)
        self.assertIn(0x32000000, starts)
        self.assertIsNone(
            _materialize_matching_runtime_fault_page(expanded, execution)
        )
        one_sided = SimpleNamespace(
            source_run=SimpleNamespace(
                exit_reason=MprojExitReason.RUNTIME_HELPER,
                fault=None,
            ),
            cache_run=SimpleNamespace(
                exit_reason=MprojExitReason.FAULT_RESTART,
                fault={"address": "0x33000300", "size": 4},
            ),
        )
        expanded = _materialize_matching_runtime_fault_page(state, one_sided)
        self.assertIsNotNone(expanded)
        self.assertIn(0x33000000, {item.start for item in expanded.memory})

    def test_focused_fault_label_requires_observed_restart_edge(self) -> None:
        fault_id = "d" * 64
        unit = _verification_unit(
            source_pc=0x1000,
            cache_start=0x2000,
            exit_pc=0x1004,
        )
        normal = SimpleNamespace(
            exit_reason=MprojExitReason.FRAGMENT_EXIT,
            fault=None,
            typed_exit={"edge_id": fault_id},
        )
        with self.assertRaisesRegex(
            MprojCacheError, "MPROJ_UNIT_CASE_FAULT"
        ):
            _validate_fault_observation(
                unit=unit,
                fault_obligation_id=fault_id,
                cache_run=normal,
                source_run=normal,
            )
        restarted = SimpleNamespace(
            exit_reason=MprojExitReason.FAULT_RESTART,
            fault={"address": "0x30001000"},
            typed_exit={"edge_id": fault_id},
        )
        _validate_fault_observation(
            unit=unit,
            fault_obligation_id=fault_id,
            cache_run=restarted,
            source_run=restarted,
        )
        self.assertEqual(
            _architectural_unit_fault_address(
                0xFFFF_FFFF_E222_2220,
                observed_fault_id=fault_id,
            ),
            0xE222_2220,
        )
        self.assertEqual(
            _architectural_unit_fault_address(
                0xFFFF_FFFF_E222_2220,
                observed_fault_id=None,
            ),
            0xFFFF_FFFF_E222_2220,
        )

    def test_joint_fault_solver_handles_base_index_alias_and_event_ordinal(self) -> None:
        recipe = generate_mproj_state_recipes(0x4E5334)[0]
        state = materialize_mproj_generated_state(
            key=MprojDispatchKey(0x1000, MprojIsaState.ARM, 0),
            recipe=recipe,
        )
        first = {
            "access_engine_version": "paired-ordered-events-v3-per-event-restart",
            "access_event_ordinal": 0,
            "access_size": 4,
            "source_address": {
                "base": "r0",
                "index": "r1",
                "displacement": 0,
                "scale": 1,
                "shift_type": 0,
                "shift_value": 0,
            },
            "fault_id": "1" * 64,
            "source_condition": "al",
        }
        second = {
            **first,
            "access_event_ordinal": 1,
            "source_address": {
                "base": "r1",
                "index": None,
                "displacement": 4,
                "scale": 1,
                "shift_type": 0,
                "shift_value": 0,
            },
            "fault_id": "2" * 64,
        }
        solved = _materialize_memory_access_state(
            state=state,
            accesses=(first, second),
            focus_fault_id=second["fault_id"],
        )
        registers = solved.boundary.gpr_r0_r14
        first_address = (registers[0] + registers[1]) & 0xFFFF_FFFF
        second_address = (registers[1] + 4) & 0xFFFF_FFFF
        self.assertEqual(first_address & -0x1000, second_address & -0x1000)
        self.assertGreaterEqual(first_address, GUEST_DATA_BASE)
        self.assertGreaterEqual(second_address, GUEST_DATA_BASE)

    def test_directed_fault_address_relocation_requires_exact_cmp_branch(self) -> None:
        register = lambda name: {"type": "register", "name": name}
        immediate = lambda value: {"type": "immediate", "value": value}
        compare = {
            "side": "arm32_source",
            "guest_pc": "0x1000",
            "mnemonic": "cmp",
            "operands": [register("r3"), immediate(0)],
        }
        branch = {
            "side": "arm32_source",
            "guest_pc": "0x1004",
            "mnemonic": "bhs",
            "control_flow": {
                "kind": "conditional_direct_branch",
                "mnemonic": "bhs",
            },
        }
        recipe = MprojDirectedPathRecipe.create(
            target_outcome_id="a" * 64,
            branch_guest_pc=0x1004,
            desired_outcome="taken",
            gpr_overrides={3: 1},
            vector_u32_overrides={},
            guest_data_u32_overrides={},
            nzcv_override=None,
            derivation="test",
        )
        access = {
            "source_address": {
                "base": "r3",
                "index": None,
                "displacement": 8,
            },
        }
        self.assertEqual(
            _relaxable_directed_fault_address_overrides(
                recipe=recipe,
                effects=(compare, branch),
                accesses=(access,),
            ),
            frozenset({3}),
        )
        for effects, changed_access in (
            (({**compare, "mnemonic": "tst"}, branch), access),
            ((compare, {"side": "arm32_source", "mnemonic": "mov"}, branch), access),
            ((compare, branch), {"source_address": {"base": "r2"}}),
        ):
            with self.subTest(near_miss=(effects, changed_access)):
                self.assertFalse(
                    _relaxable_directed_fault_address_overrides(
                        recipe=recipe,
                        effects=effects,
                        accesses=(changed_access,),
                    )
                )

    def test_joint_fault_solver_materializes_every_free_address_register(self) -> None:
        recipe = generate_mproj_state_recipes(0x4E5334)[0]
        state = materialize_mproj_generated_state(
            key=MprojDispatchKey(0x1000, MprojIsaState.ARM, 0),
            recipe=recipe,
        )
        registers = list(state.boundary.gpr_r0_r14)
        registers[1] = 0xFFFF_FFFF
        state = replace(
            state,
            boundary=replace(
                state.boundary,
                gpr_r0_r14=tuple(registers),
            ),
        )
        access = {
            "access_engine_version": "paired-ordered-events-v3-per-event-restart",
            "access_event_ordinal": 0,
            "access_size": 4,
            "source_address": {
                "base": "r0",
                "index": "r1",
                "displacement": 0,
                "scale": 1,
                "shift_type": 0,
                "shift_value": 0,
            },
            "fault_id": "3" * 64,
            "source_condition": "al",
        }
        solved = _materialize_memory_access_state(
            state=state,
            accesses=(access,),
            focus_fault_id=access["fault_id"],
        )
        solved_registers = solved.boundary.gpr_r0_r14
        self.assertEqual(solved_registers[1], 0)
        self.assertEqual(
            (solved_registers[0] + solved_registers[1]) & 0xFFF,
            0,
        )

    def test_joint_fault_solver_materializes_constant_entry_address(self) -> None:
        state = materialize_mproj_generated_state(
            key=MprojDispatchKey(0x1000, MprojIsaState.ARM, 0),
            recipe=generate_mproj_state_recipes(0x4E5334)[0],
        )
        address = GUEST_DATA_BASE + 0x1234
        access = {
            "access_engine_version": "paired-ordered-events-v3-per-event-restart",
            "access_event_ordinal": 0,
            "access_size": 4,
            "source_address": {"absolute": address},
            "source_entry_address_equation": {
                "coefficients": {}, "constant": address,
            },
            "fault_id": "7" * 64,
            "source_condition": "al",
        }
        solved = _materialize_memory_access_state(
            state=state,
            accesses=(access,),
        )
        self.assertTrue(
            any(
                region.start <= address
                and address + 4 <= region.start + len(region.data)
                for region in solved.memory
            )
        )

    def test_joint_fault_solver_coalesces_aliased_load_values(self) -> None:
        state = materialize_mproj_generated_state(
            key=MprojDispatchKey(0x1000, MprojIsaState.ARM, 0),
            recipe=generate_mproj_state_recipes(0x4E5334)[0],
        )
        common = {
            "access_engine_version": "paired-ordered-events-v3-per-event-restart",
            "access_size": 4,
            "source_condition": "al",
            "source_address": {"base": "r0", "displacement": 0},
        }
        dependency_address = {"coefficients": {"r0": 1}, "constant": 0}
        dependencies = [
            {
                "ordinal": ordinal,
                "destination_register": register,
                "width": 4,
                "address_equation": dependency_address,
            }
            for ordinal, register in enumerate(("r1", "r2"))
        ]
        accesses = (
            {
                **common,
                "access_event_ordinal": 0,
                "source_entry_address_equation": dependency_address,
                "fault_id": "8" * 64,
            },
            {
                **common,
                "access_event_ordinal": 1,
                "source_entry_address_equation": {
                    "coefficients": {}, "constant": 0,
                    "load_coefficients": {"0": 1},
                    "load_value_model": "per-load-ssa-v1",
                    "load_materializations": dependencies,
                },
                "fault_id": "9" * 64,
            },
            {
                **common,
                "access_event_ordinal": 2,
                "source_entry_address_equation": {
                    "coefficients": {}, "constant": 0,
                    "load_coefficients": {"1": 1},
                    "load_value_model": "per-load-ssa-v1",
                    "load_materializations": dependencies,
                },
                "fault_id": "a" * 64,
            },
        )
        solved = _materialize_memory_access_state(
            state=state,
            accesses=accesses,
        )
        registers = solved.boundary.gpr_r0_r14
        planned = _plan_entry_load_values(
            accesses=accesses,
            registers=registers,
            memory=solved.memory,
        )
        self.assertEqual(planned[0], planned[1])
        self.assertEqual(
            registers[1:3], state.boundary.gpr_r0_r14[1:3]
        )
        load_address = registers[0]
        region = next(
            item
            for item in solved.memory
            if item.start <= load_address
            and load_address + 4 <= item.start + len(item.data)
        )
        offset = load_address - region.start
        self.assertEqual(
            int.from_bytes(region.data[offset:offset + 4], "little"),
            planned[0],
        )

    def test_joint_fault_solver_accepts_wrapped_shared_register_equation(self) -> None:
        recipe = generate_mproj_state_recipes(0x4E5334)[0]
        state = materialize_mproj_generated_state(
            key=MprojDispatchKey(0x1000, MprojIsaState.ARM, 0),
            recipe=recipe,
        )
        common = {
            "access_engine_version": "paired-ordered-events-v3-per-event-restart",
            "access_size": 4,
            "source_condition": "al",
        }
        accesses = (
            {
                **common,
                "access_event_ordinal": 0,
                "source_address": {
                    "base": "r1", "index": None, "displacement": 0,
                    "scale": 1, "shift_type": 0, "shift_value": 0,
                },
                "fault_id": "4" * 64,
            },
            {
                **common,
                "access_event_ordinal": 1,
                "source_address": {
                    "base": "r0", "index": None, "displacement": 4,
                    "scale": 1, "shift_type": 0, "shift_value": 0,
                },
                "fault_id": "5" * 64,
            },
            {
                **common,
                "access_event_ordinal": 2,
                "source_address": {
                    "base": "r0", "index": "r1", "displacement": 0,
                    "scale": 1, "shift_type": 0, "shift_value": 3,
                },
                "fault_id": "6" * 64,
            },
        )
        solved = _materialize_memory_access_state(
            state=state,
            accesses=accesses,
            focus_fault_id=accesses[-1]["fault_id"],
        )
        registers = solved.boundary.gpr_r0_r14
        wrapped = (registers[0] + (registers[1] << 3)) & 0xFFFF_FFFF
        self.assertTrue(
            any(
                region.start <= wrapped
                and wrapped + 4 <= region.start + len(region.data)
                for region in solved.memory
            )
        )

    def test_implicit_multi_access_fault_uses_typed_event_address(self) -> None:
        self.assertFalse(
            _source_fault_has_explicit_memory_operand(
                {"source_mnemonic": "ldmiaeq"}
            )
        )
        self.assertFalse(
            _source_fault_has_explicit_memory_operand(
                {"source_mnemonic": "push"}
            )
        )
        self.assertTrue(
            _source_fault_has_explicit_memory_operand(
                {"source_mnemonic": "ldr"}
            )
        )

    def test_isolated_nonwriteback_fault_does_not_reapply_metadata_adjustment(self) -> None:
        access = {
            "fault_id": "a" * 64,
            "cache_instruction_offset": 0x1234,
            "source_address": {"base": "r0", "displacement": 0},
            "fault_adjust_offset": 0,
            "source_writeback": False,
            "cache_writeback": False,
        }
        automaton = SimpleNamespace(
            unit=SimpleNamespace(memory_accesses=(access,))
        )
        self.assertFalse(
            _paired_fault_adjustment_required(
                paired_exit_automaton=automaton,
                typed_exit={"edge_id": "a" * 64},
            )
        )
        access["source_writeback"] = True
        access["source_address"]["displacement"] = 16
        access["fault_adjust_offset"] = -16
        self.assertTrue(
            _paired_fault_adjustment_required(
                paired_exit_automaton=automaton,
                typed_exit={"edge_id": "a" * 64},
            )
        )
        access["source_address"]["displacement"] = 0
        self.assertFalse(
            _paired_fault_adjustment_required(
                paired_exit_automaton=automaton,
                typed_exit={"edge_id": "a" * 64},
            )
        )

    def test_fault_address_equation_projects_dynamic_stack_to_entry_state(self) -> None:
        adjust = {
            "effect_id": "a" * 64,
            "side": "arm32_source",
            "mnemonic": "sub",
            "register_reads": ["sp", "r3"],
            "register_writes": ["sp"],
            "operands": [
                {"type": "register", "name": "sp"},
                {"type": "register", "name": "sp"},
                {"type": "register", "name": "r3"},
            ],
        }
        memory = {
            "effect_id": "b" * 64,
            "side": "arm32_source",
            "mnemonic": "ldr",
            "register_reads": ["sp"],
            "register_writes": ["r0"],
            "operands": [],
        }
        equation = _source_entry_address_equation(
            effects=(adjust, memory),
            source_effect_id=memory["effect_id"],
            address={
                "base": "sp",
                "index": None,
                "displacement": 12,
                "scale": 1,
                "shift_type": 0,
                "shift_value": 0,
            },
        )
        self.assertEqual(
            equation,
            {"coefficients": {"r13": 1, "r3": -1}, "constant": 12},
        )

    def test_shared_address_equation_uses_literal_and_arm_pc_contract(self) -> None:
        effects = (
            {
                "effect_id": "a" * 64,
                "side": "arm32_source",
                "guest_pc": "0x1000",
                "isa_state": "arm",
                "mnemonic": "ldr",
                "register_writes": ["r1"],
                "operands": [
                    {"type": "register", "name": "r1"},
                    {"type": "memory", "base": "pc", "displacement": 16},
                ],
            },
            {
                "effect_id": "b" * 64,
                "side": "arm32_source",
                "guest_pc": "0x1004",
                "isa_state": "arm",
                "mnemonic": "add",
                "register_writes": ["r1"],
                "operands": [
                    {"type": "register", "name": "r1"},
                    {"type": "register", "name": "pc"},
                    {"type": "register", "name": "r1"},
                ],
            },
            {
                "effect_id": "c" * 64,
                "side": "arm32_source",
                "guest_pc": "0x1008",
                "isa_state": "arm",
                "mnemonic": "ldr",
                "register_writes": ["r0"],
                "operands": [],
            },
            {
                "side": "architectural_contract",
                "kind": "immutable_literal_address_materialization",
                "guest_pc": "0x1000",
                "destination_register": "r1",
                "literal_bytes": "34120000",
            },
        )
        self.assertEqual(
            source_entry_address_equation(
                effects=effects,
                source_effect_id="c" * 64,
                address={
                    "base": "r5",
                    "index": "r1",
                    "displacement": 4,
                    "scale": 1,
                    "shift_type": 0,
                    "shift_value": 0,
                },
            ),
            {
                "coefficients": {"r5": 1},
                "constant": 0x1234 + 0x100C + 4,
            },
        )

        alias_effect = {
            "effect_id": "d" * 64,
            "side": "arm32_source",
            "guest_pc": "0x2000",
            "isa_state": "arm",
            "size": 4,
            "mnemonic": "ldr",
            "register_writes": ["fp"],
            "operands": [
                {"type": "register", "name": "fp"},
                {"type": "memory", "base": "pc", "displacement": 8},
            ],
        }
        alias_target = {
            "effect_id": "e" * 64,
            "side": "arm32_source",
            "guest_pc": "0x2004",
            "isa_state": "arm",
            "size": 4,
            "mnemonic": "ldr",
            "register_writes": ["r0"],
            "operands": [],
        }
        alias_contract = {
            "side": "architectural_contract",
            "kind": "immutable_literal_address_materialization",
            "guest_pc": "0x2000",
            "destination_register": "fp",
            "literal_bytes": "78563412",
        }
        self.assertEqual(
            source_entry_address_equation(
                effects=(alias_effect, alias_target, alias_contract),
                source_effect_id=alias_target["effect_id"],
                address={"base": "fp", "index": None, "displacement": 4},
            ),
            {"coefficients": {}, "constant": 0x1234567C},
        )

    def test_shared_address_equation_materializes_word_load_dependency(self) -> None:
        first_effect = {
            "effect_id": "a" * 64,
            "side": "arm32_source",
            "guest_pc": "0x2000",
            "isa_state": "arm",
            "size": 4,
            "mnemonic": "ldr",
            "register_reads": ["r0"],
            "register_writes": ["r2"],
            "operands": [
                {"type": "register", "name": "r2"},
                {
                    "type": "memory", "base": "r0", "index": None,
                    "displacement": 0, "scale": 1,
                    "shift_type": 0, "shift_value": 0,
                },
            ],
            "writeback": False,
        }
        second_effect = {
            "effect_id": "b" * 64,
            "side": "arm32_source",
            "guest_pc": "0x2004",
            "isa_state": "arm",
            "size": 4,
            "mnemonic": "ldr",
            "register_reads": ["r2"],
            "register_writes": ["r1"],
            "operands": [
                {"type": "register", "name": "r1"},
                {
                    "type": "memory", "base": "r2", "index": None,
                    "displacement": 12, "scale": 1,
                    "shift_type": 0, "shift_value": 0,
                },
            ],
            "writeback": False,
        }
        equation = source_entry_address_equation(
            effects=(first_effect, second_effect),
            source_effect_id=second_effect["effect_id"],
            address=second_effect["operands"][1],
        )
        self.assertEqual(
            equation,
            {
                "coefficients": {},
                "constant": 12,
                "load_coefficients": {"0": 1},
                "load_value_model": "per-load-ssa-v1",
                "load_materializations": [
                    {
                        "ordinal": 0,
                        "destination_register": "r2",
                        "width": 4,
                        "address_equation": {
                            "coefficients": {"r0": 1},
                            "constant": 0,
                        },
                        "prior_write_count": 0,
                    }
                ],
            },
        )

        state = materialize_mproj_generated_state(
            key=MprojDispatchKey(0x2000, MprojIsaState.ARM, 0),
            recipe=generate_mproj_state_recipes(0x4E5334)[0],
        )
        common = {
            "access_engine_version": "paired-ordered-events-v3-per-event-restart",
            "access_size": 4,
            "source_condition": "al",
        }
        accesses = (
            {
                **common,
                "access_event_ordinal": 0,
                "source_address": first_effect["operands"][1],
                "source_entry_address_equation": {
                    "coefficients": {"r0": 1}, "constant": 0,
                },
                "fault_id": "1" * 64,
            },
            {
                **common,
                "access_event_ordinal": 1,
                "source_address": second_effect["operands"][1],
                "source_entry_address_equation": equation,
                "fault_id": "2" * 64,
            },
        )
        solved = _materialize_memory_access_state(
            state=state,
            accesses=accesses,
        )
        registers = solved.boundary.gpr_r0_r14
        load_address = registers[0]
        region = next(
            item
            for item in solved.memory
            if item.start <= load_address
            and load_address + 4 <= item.start + len(item.data)
        )
        offset = load_address - region.start
        observed = int.from_bytes(
            region.data[offset:offset + 4], "little"
        )
        self.assertEqual(
            _validate_entry_load_materializations(solved, equation),
            {0: observed},
        )
        damaged = bytearray(region.data)
        damaged[offset:offset + 4] = (observed ^ 1).to_bytes(4, "little")
        damaged_memory = tuple(
            replace(item, data=bytes(damaged)) if item is region else item
            for item in solved.memory
        )
        damaged_state = replace(
            solved,
            memory=damaged_memory,
            boundary=replace(
                solved.boundary,
                memory=tuple(item.state_record() for item in damaged_memory),
            ),
        )
        self.assertEqual(
            _validate_entry_load_materializations(damaged_state, equation),
            {0: observed ^ 1},
        )

    def test_immutable_elf_load_ssa_recovers_real_bytes_and_rejects_ambiguous_overlap(
        self,
    ) -> None:
        literal_address = 0x20
        text = bytearray(0x1000)
        text[0:4] = bytes.fromhex("1eff2fe1")
        text[literal_address:literal_address + 4] = literal_address.to_bytes(
            4, "little"
        )

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "immutable-load-load.o"
            cache_path = root / "immutable-load.mproj"
            write_arm_elf(source, text=bytes(text))
            _write_portable_cache(cache_path, source)
            parsed = parse_mproj_cache(cache_path)
            raw_profile = bytearray(48)
            raw_profile[32:36] = (1).to_bytes(4, "little")
            cache = replace(
                parsed,
                binding_profiles=(MprojBindingProfile(bytes(raw_profile)),),
            )
            runner = MprojUnicornBoundaryRunner(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
            )
            access = {
                "access_engine_version": (
                    "paired-ordered-events-v3-per-event-restart"
                ),
                "access_event_ordinal": 1,
                "access_size": 4,
                "source_condition": "al",
                "source_address": {
                    "base": "r2",
                    "index": None,
                    "displacement": 12,
                    "scale": 1,
                    "shift_type": 0,
                    "shift_value": 0,
                },
                "source_entry_address_equation": {
                    "coefficients": {},
                    "constant": 12,
                    "load_coefficients": {"0": 1},
                    "load_value_model": "per-load-ssa-v1",
                    "load_materializations": [
                        {
                            "ordinal": 0,
                            "destination_register": "r2",
                            "width": 4,
                            "address_equation": {
                                "coefficients": {"r0": 1},
                                "constant": 0,
                            },
                            "prior_write_count": 0,
                        }
                    ],
                },
                "fault_id": "1" * 64,
            }
            state = self._concrete_state(
                MprojDispatchKey(0, MprojIsaState.ARM, 0),
                r0=literal_address,
                guest_lr=4,
            )
            registers = list(state.boundary.gpr_r0_r14)
            immutable = tuple(
                region
                for region in runner.elf_regions
                if "w" not in region.permissions
            )
            planned = _plan_entry_load_values(
                accesses=(access,),
                registers=registers,
                memory=state.memory,
                immutable_memory=immutable,
            )
            self.assertEqual(planned, {0: literal_address})
            self.assertEqual(registers[0], literal_address)

            solved = _materialize_memory_access_state(
                state=state,
                accesses=(access,),
                elf_regions=runner.elf_regions,
            )
            self.assertEqual(
                solved.boundary.gpr_r0_r14[0], literal_address
            )
            equation = access["source_entry_address_equation"]
            self.assertEqual(
                _validate_entry_load_materializations(solved, equation),
                {0: literal_address},
            )
            region = next(
                item
                for item in solved.memory
                if item.start <= literal_address
                < item.start + len(item.data)
            )
            offset = literal_address - region.start
            self.assertNotIn("w", region.permissions)
            self.assertEqual(
                region.data[offset:offset + 4],
                literal_address.to_bytes(4, "little"),
            )
            self.assertEqual(
                solved.boundary.memory,
                tuple(item.state_record() for item in solved.memory),
            )

            with self.assertRaisesRegex(
                MprojCacheError, "load SSA source is ambiguous"
            ):
                _plan_entry_load_values(
                    accesses=(access,),
                    registers=registers,
                    memory=state.memory,
                    immutable_memory=immutable + (immutable[0],),
                )

    def test_shared_address_equation_handles_thumb_load_and_writeback_base(self) -> None:
        thumb_load = {
            "effect_id": "a" * 64,
            "side": "arm32_source",
            "guest_pc": "0x3000",
            "isa_state": "thumb",
            "size": 2,
            "mnemonic": "ldr",
            "register_reads": ["r0"],
            "register_writes": ["r2"],
            "operands": [
                {"type": "register", "name": "r2"},
                {
                    "type": "memory", "base": "r0", "index": None,
                    "displacement": 0, "scale": 1,
                    "shift_type": 0, "shift_value": 0,
                },
            ],
            "writeback": False,
        }
        thumb_target = {
            "effect_id": "b" * 64,
            "side": "arm32_source",
            "guest_pc": "0x3002",
            "isa_state": "thumb",
            "size": 2,
            "mnemonic": "ldr",
            "register_reads": ["r2"],
            "register_writes": ["r3"],
            "operands": [],
        }
        thumb_equation = source_entry_address_equation(
            effects=(thumb_load, thumb_target),
            source_effect_id=thumb_target["effect_id"],
            address={"base": "r2", "index": None, "displacement": 4},
        )
        self.assertEqual(thumb_equation["coefficients"], {})
        self.assertEqual(thumb_equation["constant"], 4)
        self.assertEqual(thumb_equation["load_coefficients"], {"0": 1})
        self.assertEqual(thumb_equation["load_value_model"], "per-load-ssa-v1")
        self.assertEqual(len(thumb_equation["load_materializations"]), 1)

        writeback_load = {
            "effect_id": "c" * 64,
            "side": "arm32_source",
            "guest_pc": "0x4000",
            "isa_state": "arm",
            "size": 4,
            "mnemonic": "ldr",
            "register_reads": ["r1", "r2"],
            "register_writes": ["r2", "r3"],
            "operands": [
                {"type": "register", "name": "r3"},
                {
                    "type": "memory", "base": "r2", "index": "r1",
                    "displacement": 0, "scale": 1,
                    "shift_type": 2, "shift_value": 3,
                },
            ],
            "writeback": True,
        }
        writeback_target = {
            "effect_id": "d" * 64,
            "side": "arm32_source",
            "guest_pc": "0x4004",
            "isa_state": "arm",
            "size": 4,
            "mnemonic": "ldr",
            "register_reads": ["r2"],
            "register_writes": ["r0"],
            "operands": [],
        }
        self.assertEqual(
            source_entry_address_equation(
                effects=(writeback_load, writeback_target),
                source_effect_id=writeback_target["effect_id"],
                address={"base": "r2", "index": None, "displacement": 4},
            ),
            {
                "coefficients": {"r1": 8, "r2": 1},
                "constant": 4,
            },
        )

    def test_shared_address_equation_materializes_mla_zero_operand(self) -> None:
        multiply = {
            "effect_id": "a" * 64,
            "side": "arm32_source",
            "guest_pc": "0x5000",
            "isa_state": "arm",
            "size": 4,
            "mnemonic": "mla",
            "register_reads": ["r0", "r1", "fp"],
            "register_writes": ["r7"],
            "operands": [
                {"type": "register", "name": "r7"},
                {"type": "register", "name": "r1"},
                {"type": "register", "name": "r0"},
                {"type": "register", "name": "fp"},
            ],
        }
        target = {
            "effect_id": "b" * 64,
            "side": "arm32_source",
            "guest_pc": "0x5004",
            "isa_state": "arm",
            "size": 4,
            "mnemonic": "ldr",
            "register_reads": ["r7"],
            "register_writes": ["r2"],
            "operands": [],
        }
        equation = source_entry_address_equation(
            effects=(multiply, target),
            source_effect_id=target["effect_id"],
            address={"base": "r7", "index": None, "displacement": 8},
        )
        self.assertEqual(
            equation,
            {
                "coefficients": {"r11": 1},
                "constant": 8,
                "register_materializations": [
                    {
                        "ordinal": 0,
                        "register": "r1",
                        "value": 0,
                        "reason": "mla_zero_multiplicand",
                    }
                ],
            },
        )
        state = materialize_mproj_generated_state(
            key=MprojDispatchKey(0x5000, MprojIsaState.ARM, 0),
            recipe=generate_mproj_state_recipes(0x4E5334)[0],
        )
        access = {
            "access_engine_version": "paired-ordered-events-v3-per-event-restart",
            "access_event_ordinal": 0,
            "access_size": 4,
            "source_address": {"base": "r7", "displacement": 8},
            "source_entry_address_equation": equation,
            "fault_id": "8" * 64,
            "source_condition": "al",
        }
        solved = _materialize_memory_access_state(
            state=state,
            accesses=(access,),
        )
        self.assertEqual(solved.boundary.gpr_r0_r14[1], 0)
        _validate_entry_register_materializations(solved, equation)
        registers = list(solved.boundary.gpr_r0_r14)
        registers[1] = 1
        damaged = replace(
            solved,
            boundary=replace(
                solved.boundary,
                gpr_r0_r14=tuple(registers),
            ),
        )
        with self.assertRaisesRegex(
            MprojCacheError, "register materialization value differs"
        ):
            _validate_entry_register_materializations(damaged, equation)

    def test_shared_address_equation_handles_remaining_affine_arithmetic(self) -> None:
        target = {
            "effect_id": "f" * 64,
            "side": "arm32_source",
            "guest_pc": "0x6004",
            "isa_state": "arm",
            "size": 4,
            "mnemonic": "ldr",
            "register_writes": ["r0"],
            "operands": [],
        }

        def equation(effect: dict[str, object], register: str) -> dict[str, object]:
            result = source_entry_address_equation(
                effects=(effect, target),
                source_effect_id=target["effect_id"],
                address={"base": register, "index": None, "displacement": 0},
            )
            self.assertIsNotNone(result)
            return result

        common = {
            "effect_id": "e" * 64,
            "side": "arm32_source",
            "guest_pc": "0x6000",
            "isa_state": "arm",
            "size": 4,
        }
        reverse_subtract = {
            **common,
            "mnemonic": "rsb",
            "register_writes": ["r1"],
            "operands": [
                {"type": "register", "name": "r1"},
                {"type": "register", "name": "r1"},
                {"type": "immediate", "value": 1},
            ],
        }
        self.assertEqual(
            equation(reverse_subtract, "r1"),
            {"coefficients": {"r1": -1}, "constant": 1},
        )

        thumb_add = {
            **common,
            "isa_state": "thumb",
            "size": 2,
            "mnemonic": "add",
            "register_writes": ["r2"],
            "operands": [
                {"type": "register", "name": "r2"},
                {"type": "register", "name": "ip"},
            ],
        }
        self.assertEqual(
            equation(thumb_add, "r2"),
            {"coefficients": {"r12": 1, "r2": 1}, "constant": 0},
        )

        left_shift = {
            **common,
            "mnemonic": "lsls",
            "register_writes": ["r3"],
            "operands": [
                {"type": "register", "name": "r3"},
                {"type": "register", "name": "r3"},
                {"type": "immediate", "value": 1},
            ],
        }
        self.assertEqual(
            equation(left_shift, "r3"),
            {"coefficients": {"r3": 2}, "constant": 0},
        )

        arithmetic_shift = {
            **common,
            "mnemonic": "asr",
            "register_writes": ["r4"],
            "operands": [
                {"type": "register", "name": "r4"},
                {
                    "type": "register", "name": "r6",
                    "shift_type": 1, "shift_value": 4,
                },
            ],
        }
        self.assertEqual(
            equation(arithmetic_shift, "r4"),
            {
                "coefficients": {},
                "constant": 0,
                "register_materializations": [
                    {
                        "ordinal": 0,
                        "register": "r6",
                        "value": 0,
                        "reason": "shift_zero_source",
                    }
                ],
            },
        )

    def test_fault_address_equation_preserves_compare_inputs_and_shifted_add(self) -> None:
        compare = {
            "effect_id": "a" * 64,
            "side": "arm32_source",
            "mnemonic": "cmp",
            "register_reads": ["r0", "r6"],
            "register_writes": ["cpsr"],
            "operands": [
                {"type": "register", "name": "r6"},
                {"type": "register", "name": "r0"},
            ],
        }
        address = {
            "effect_id": "b" * 64,
            "side": "arm32_source",
            "mnemonic": "add",
            "register_reads": ["r4", "r6"],
            "register_writes": ["r0"],
            "operands": [
                {"type": "register", "name": "r0"},
                {"type": "register", "name": "r4"},
                {
                    "type": "register",
                    "name": "r6",
                    "shift_type": 2,
                    "shift_value": 3,
                },
            ],
        }
        memory = {
            "effect_id": "c" * 64,
            "side": "arm32_source",
            "mnemonic": "ldr",
            "register_reads": ["r0"],
            "register_writes": ["r1"],
            "operands": [],
        }
        equation = _source_entry_address_equation(
            effects=(compare, address, memory),
            source_effect_id=memory["effect_id"],
            address={
                "base": "r0",
                "index": None,
                "displacement": 2000,
                "scale": 1,
                "shift_type": 0,
                "shift_value": 0,
            },
        )
        self.assertEqual(
            equation,
            {"coefficients": {"r4": 1, "r6": 8}, "constant": 2000},
        )

    def test_fault_address_equation_proves_predicated_zero_shifted_orr(self) -> None:
        def effect(
            tag: str,
            pc: int,
            mnemonic: str,
            *,
            reads: list[str] | None = None,
            writes: list[str] | None = None,
            operands: list[dict[str, object]] | None = None,
        ) -> dict[str, object]:
            return {
                "effect_id": tag * 64,
                "side": "arm32_source",
                "guest_pc": f"0x{pc:x}",
                "isa_state": "arm",
                "size": 4,
                "mnemonic": mnemonic,
                "register_reads": reads or [],
                "register_writes": writes or [],
                "operands": operands or [],
            }

        vmrs = effect(
            "a", 0x7000, "vmrs",
            reads=["fpscr_nzcv"], writes=["cpsr"],
        )
        selector = effect(
            "b", 0x7004, "movgt", writes=["r6"],
            operands=[
                {"type": "register", "name": "r6"},
                {"type": "immediate", "value": 1},
            ],
        )
        combine = effect(
            "c", 0x7008, "orr", reads=["r1", "r6"], writes=["r0"],
            operands=[
                {"type": "register", "name": "r0"},
                {"type": "register", "name": "r1"},
                {
                    "type": "register", "name": "r6",
                    "shift_type": 2, "shift_value": 2,
                },
            ],
        )
        target = effect("d", 0x700C, "ldr", reads=["r0"], writes=["r2"])
        equation = source_entry_address_equation(
            effects=(vmrs, selector, combine, target),
            source_effect_id=target["effect_id"],
            address={"base": "r0", "index": None, "displacement": 0},
        )
        self.assertEqual(
            equation,
            {
                "coefficients": {"r1": 1},
                "constant": 0,
                "register_materializations": [{
                    "ordinal": 0, "register": "r6", "value": 0,
                    "reason": "predicated_move_fallthrough",
                }],
                "state_materializations": [{
                    "ordinal": 0, "kind": "fpscr_nzcv", "value": 1,
                    "reason": "predicated_move_fallthrough",
                }],
            },
        )
        state = materialize_mproj_generated_state(
            key=MprojDispatchKey(0x7000, MprojIsaState.ARM, 0),
            recipe=generate_mproj_state_recipes(0x4E5334)[0],
        )
        access = {
            "access_engine_version": "paired-ordered-events-v3-per-event-restart",
            "access_event_ordinal": 0,
            "access_size": 4,
            "source_address": {"base": "r0", "displacement": 0},
            "source_entry_address_equation": equation,
            "fault_id": "e" * 64,
            "source_condition": "al",
        }
        solved = _materialize_memory_access_state(state=state, accesses=(access,))
        self.assertEqual(solved.boundary.gpr_r0_r14[6], 0)
        self.assertEqual((solved.boundary.fpscr >> 28) & 0xF, 1)
        _validate_entry_register_materializations(solved, equation)

        compare = effect(
            "1", 0x7100, "vcmpe.f32",
            reads=["s4", "s6"], writes=["fpscr_nzcv"],
            operands=[
                {"type": "register", "name": "s4"},
                {"type": "register", "name": "s6"},
            ],
        )
        clear = effect(
            "2", 0x7104, "mov", writes=["r0"],
            operands=[
                {"type": "register", "name": "r0"},
                {"type": "immediate", "value": 0},
            ],
        )
        local_vmrs = effect(
            "3", 0x7108, "vmrs", reads=["fpscr_nzcv"], writes=["cpsr"]
        )
        local_selector = effect(
            "4", 0x710C, "movpl", writes=["r0"],
            operands=[
                {"type": "register", "name": "r0"},
                {"type": "immediate", "value": 1},
            ],
        )
        local_combine = {
            **combine,
            "effect_id": "5" * 64,
            "guest_pc": "0x7110",
            "register_reads": ["r7", "r0"],
            "register_writes": ["r2"],
            "operands": [
                {"type": "register", "name": "r2"},
                {"type": "register", "name": "r7"},
                {
                    "type": "register", "name": "r0",
                    "shift_type": 2, "shift_value": 2,
                },
            ],
        }
        local_target = effect("6", 0x7114, "ldr", reads=["r2"], writes=["r3"])
        local_effects = (
            compare, clear, local_vmrs, local_selector, local_combine, local_target
        )
        local_equation = source_entry_address_equation(
            effects=local_effects,
            source_effect_id=local_target["effect_id"],
            address={"base": "r2", "index": None, "displacement": 0},
        )
        self.assertEqual(local_equation["coefficients"], {"r7": 1})
        self.assertEqual(
            [(item["index"], item["value"]) for item in local_equation["state_materializations"]],
            [(4, 0), (6, 0x3F80_0000)],
        )
        local_access = {
            **access,
            "source_address": {"base": "r2", "displacement": 0},
            "source_entry_address_equation": local_equation,
        }
        local_solved = _materialize_memory_access_state(
            state=state, accesses=(local_access,)
        )
        self.assertEqual(
            int.from_bytes(local_solved.vector_image[16:20], "little"), 0
        )
        self.assertEqual(
            int.from_bytes(local_solved.vector_image[24:28], "little"),
            0x3F80_0000,
        )
        _validate_entry_register_materializations(local_solved, local_equation)

        unsupported_orns = {**combine, "mnemonic": "orns"}
        self.assertIsNone(
            source_entry_address_equation(
                effects=(vmrs, selector, unsupported_orns, target),
                source_effect_id=target["effect_id"],
                address={"base": "r0", "index": None, "displacement": 0},
            )
        )
        clobber = effect("7", 0x70FC, "vmov", writes=["d2"])
        self.assertIsNone(
            source_entry_address_equation(
                effects=(clobber, *local_effects),
                source_effect_id=local_target["effect_id"],
                address={"base": "r2", "index": None, "displacement": 0},
            )
        )

    def test_typed_exclusive_memory_requires_atomic_activation(self) -> None:
        import capstone

        def effect(mnemonic: str, pc: int, registers: list[str]) -> dict[str, object]:
            body: dict[str, object] = {
                "side": "arm32_source",
                "guest_pc": f"0x{pc:x}",
                "isa_state": "arm",
                "size": 4,
                "mnemonic": mnemonic,
                "register_reads": ["r1"],
                "register_writes": registers[:1],
                "operands": [
                    *({"type": "register", "name": item} for item in registers),
                    {
                        "type": "memory",
                        "base": "r1",
                        "index": None,
                        "displacement": 0,
                        "scale": 1,
                        "shift_type": 0,
                        "shift_value": 0,
                    },
                ],
                "writeback": False,
            }
            return {**body, "effect_id": stable_digest(body)}

        load = effect("ldrex", 0x1000, ["r0"])
        store = effect("strex", 0x1004, ["r2", "r0"])
        self.assertEqual(source_memory_events(load)[0]["semantic_kind"], "exclusive-read")
        self.assertEqual(
            source_memory_events(store)[0]["status_result_register"],
            "r2",
        )
        decoder = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
        decoder.detail = True
        native = tuple(
            decoder.disasm(
                bytes.fromhex("207c5f88207c0288"), 0
            )
        )
        self.assertEqual(cache_memory_events(native[0])[0]["semantic_kind"], "exclusive-read")
        self.assertEqual(cache_memory_events(native[1])[0]["status_result_register"], "w2")
        metadata = (
            MprojDecodedMetadataEvent(
                kind="fault_point",
                encoded_offset=0,
                cache_instruction_offset=0,
                guest_pc=0x1000,
                adjust_register=1,
                adjust_offset=0,
                return_state=bytes(34),
            ),
            MprojDecodedMetadataEvent(
                kind="fault_point",
                encoded_offset=0,
                cache_instruction_offset=4,
                guest_pc=0x1004,
                adjust_register=1,
                adjust_offset=0,
                return_state=bytes(34),
            ),
        )
        contracts, reason = analyze_ordered_memory_access_contracts(
            cache_code=bytes.fromhex("207c5f88207c0288"),
            cache_start=0,
            source_effects=(load, store),
            metadata_events=metadata,
        )
        self.assertEqual((contracts, reason), ((), "source_atomic_or_exclusive"))
        contracts, reason = analyze_ordered_memory_access_contracts(
            cache_code=bytes.fromhex("207c5f88207c0288"),
            cache_start=0,
            source_effects=(load, store),
            metadata_events=metadata,
            allow_atomic=True,
        )
        self.assertIsNone(reason)
        self.assertEqual(
            [item["semantic_kind"] for item in contracts],
            ["exclusive-read", "exclusive-write"],
        )
        self.assertEqual(contracts[1]["source_status_result_register"], "r2")
        self.assertEqual(contracts[1]["cache_status_result_register"], "w2")

        acquire_native = bytes.fromhex("20fc5f88207c0288")
        acquire_contracts, acquire_reason = analyze_ordered_memory_access_contracts(
            cache_code=acquire_native,
            cache_start=0,
            source_effects=(load, store),
            metadata_events=metadata,
            allow_atomic=True,
        )
        self.assertEqual(acquire_contracts, ())
        self.assertEqual(acquire_reason, "event_count_mismatch")

    def test_ordered_memory_can_exclude_typed_private_ras_base(self) -> None:
        source_effect = {
            "side": "arm32_source",
            "mnemonic": "pop",
            "guest_pc": "0x1000",
            "isa_state": "arm",
            "register_reads": ("sp",),
            "register_writes": ("r4", "r5", "fp", "pc", "sp"),
            "operands": tuple(
                {"type": "register", "name": name}
                for name in ("r4", "r5", "fp", "pc")
            ),
            "writeback": False,
        }
        source_effect = {
            **source_effect,
            "effect_id": stable_digest(source_effect),
        }
        cache_code = bytes.fromhex("ab3d4129a415c228b07bffa9")

        contracts, reason = analyze_ordered_memory_access_contracts(
            cache_code=cache_code,
            cache_start=0,
            source_effects=(source_effect,),
        )
        self.assertEqual((contracts, reason), ((), "cache_event_shape_unsupported"))

        contracts, reason = analyze_ordered_memory_access_contracts(
            cache_code=cache_code,
            cache_start=0,
            source_effects=(source_effect,),
            private_cache_bases=frozenset({"sp", "fp"}),
        )
        self.assertIsNone(reason)
        self.assertEqual(len(contracts), 4)
        self.assertEqual(
            {item["cache_instruction_offset"] for item in contracts},
            {0, 4},
        )

    def test_ordered_memory_ignores_unreachable_cache_padding(self) -> None:
        source_effect = {
            "side": "arm32_source",
            "mnemonic": "ldr",
            "guest_pc": "0x1000",
            "isa_state": "arm",
            "register_reads": ("r1",),
            "register_writes": ("r0",),
            "operands": (
                {"type": "register", "name": "r0"},
                {
                    "type": "memory",
                    "base": "r1",
                    "index": None,
                    "displacement": 0,
                },
            ),
            "writeback": False,
        }
        source_effect = {
            **source_effect,
            "effect_id": stable_digest(source_effect),
        }
        metadata = (
            MprojDecodedMetadataEvent(
                kind="fault_point",
                encoded_offset=0,
                cache_instruction_offset=0,
                guest_pc=0x1000,
                adjust_register=1,
                adjust_offset=0,
                return_state=bytes(34),
            ),
            MprojDecodedMetadataEvent(
                kind="fault_point",
                encoded_offset=0,
                cache_instruction_offset=4,
                guest_pc=0x1004,
                adjust_register=1,
                adjust_offset=0,
                return_state=bytes(34),
            ),
        )
        cache_code = bytes.fromhex("200040b8210440b9")

        contracts, reason = analyze_ordered_memory_access_contracts(
            cache_code=cache_code,
            cache_start=0,
            source_effects=(source_effect,),
            metadata_events=metadata,
            included_cache_instruction_offsets=frozenset({0}),
        )

        self.assertIsNone(reason)
        self.assertEqual(len(contracts), 1)
        self.assertEqual(contracts[0]["cache_instruction_offset"], 0)

    def test_metadata_delimiters_group_consecutive_same_guest_key(self) -> None:
        entry = MprojDispatchKey(0x1000, MprojIsaState.ARM, 7)
        next_key = MprojDispatchKey(0x1004, MprojIsaState.ARM, 7)
        exit_key = MprojDispatchKey(0x1008, MprojIsaState.ARM, 7)
        first = SimpleNamespace(key=next_key)
        repeated = SimpleNamespace(key=next_key)
        exit_anchor = SimpleNamespace(key=exit_key)

        delimiters = _metadata_unit_delimiters(
            fragment_start=0x20,
            entry_key=entry,
            exact_anchors={0x28: first, 0x2C: repeated, 0x34: exit_anchor},
        )

        self.assertEqual(
            [(offset, key) for offset, key, _ in delimiters],
            [(0x20, entry), (0x28, next_key), (0x34, exit_key)],
        )
        self.assertIs(delimiters[1][2], first)
        self.assertFalse(any(item[2] is repeated for item in delimiters))

        rebound = SimpleNamespace(
            key=MprojDispatchKey(0x1004, MprojIsaState.ARM, 8)
        )
        rebound_delimiters = _metadata_unit_delimiters(
            fragment_start=0x20,
            entry_key=entry,
            exact_anchors={0x28: first, 0x2C: rebound},
        )
        self.assertEqual(len(rebound_delimiters), 3)

    def test_metadata_delimiters_keep_complete_native_predicate_guard(self) -> None:
        entry = MprojDispatchKey(0x1000, MprojIsaState.ARM, 7)
        load_key = MprojDispatchKey(0x1004, MprojIsaState.ARM, 7)
        store_key = MprojDispatchKey(0x1008, MprojIsaState.ARM, 7)
        exit_key = MprojDispatchKey(0x100C, MprojIsaState.ARM, 7)
        load_anchor = SimpleNamespace(key=load_key)
        store_anchor = SimpleNamespace(key=store_key)
        instructions = (
            MprojSourceInstruction(0x1004, MprojIsaState.ARM, 4),
            MprojSourceInstruction(0x1008, MprojIsaState.ARM, 4),
        )

        def effect(pc: int, mnemonic: str, destination: str) -> dict[str, Any]:
            body = {
                "side": "arm32_source",
                "guest_pc": f"0x{pc:x}",
                "isa_state": "arm",
                "size": 4,
                "mnemonic": mnemonic,
                "register_reads": ["r1", "cpsr"],
                "register_writes": [destination] if mnemonic.startswith("ldr") else [],
                "operands": [
                    {"type": "register", "name": destination},
                    {
                        "type": "memory", "base": "r1", "index": None,
                        "displacement": 0, "scale": 1,
                        "shift_type": 0, "shift_value": 0,
                    },
                ],
                "writeback": False,
            }
            return {**body, "effect_id": stable_digest(body)}

        load = effect(0x1004, "ldrbne", "r3")
        store = effect(0x1008, "strne", "r3")
        effects = {
            instructions[0].identity: load,
            instructions[1].identity: store,
        }
        exit_contract = MprojExitContract.create(
            cutpoint_kind=MprojCutpointKind.FRAGMENT_EXIT,
            key=exit_key,
            edge_id="1" * 64,
            target_kind="validated_fragment_entry",
            target_code_offset=0x30,
            target_code_sha256="2" * 64,
            stop_rule="before_exact_dispatch_target",
            source_sha256="3" * 64,
            cache_sha256="4" * 64,
            runtime_sha256="5" * 64,
        )
        delimiters = (
            (0x20, entry, None),
            (0x28, load_key, load_anchor),
            (0x2C, store_key, store_anchor),
        )
        # B.EQ skips the complete LDRB/STR pair to the declared exit.
        code = bytes.fromhex("1f2003d560000054a31d4039830000b9")
        merged, proofs = _coalesce_native_predicate_guard_delimiters(
            delimiters=delimiters,
            fragment_code=code,
            fragment_start=0x20,
            source_instructions=instructions,
            instruction_effects=effects,
            exit_contracts=(exit_contract,),
        )
        self.assertEqual([item[0] for item in merged], [0x20, 0x24, 0x30])
        self.assertIs(merged[1][2], load_anchor)
        self.assertIs(merged[2][2], exit_contract)
        self.assertEqual(proofs[0x24]["source_instruction_count"], 2)

        # Production shape: the source continues with an unconditional branch,
        # while the native inverse guard joins exactly after both accesses.
        # That exact join is a legal unit end but not a reusable entry anchor.
        branch_instruction = MprojSourceInstruction(
            0x100C, MprojIsaState.ARM, 4
        )
        branch_effect = {
            "side": "arm32_source",
            "guest_pc": "0x100c",
            "isa_state": "arm",
            "size": 4,
            "mnemonic": "b",
            "register_reads": [],
            "register_writes": ["pc"],
            "operands": [{"type": "immediate", "value": 0xF00}],
            "control_flow": {
                "kind": "unconditional_direct_branch",
                "mnemonic": "b",
                "target_guest_pc": 0xF00,
            },
        }
        branch_effect = {
            **branch_effect,
            "effect_id": stable_digest(branch_effect),
        }
        internal, internal_proofs = (
            _coalesce_native_predicate_guard_delimiters(
                delimiters=delimiters,
                fragment_code=code,
                fragment_start=0x20,
                source_instructions=(*instructions, branch_instruction),
                instruction_effects={
                    **effects,
                    branch_instruction.identity: branch_effect,
                },
                exit_contracts=(),
            )
        )
        self.assertEqual([item[0] for item in internal], [0x20, 0x24, 0x30])
        self.assertEqual(internal[2][1], exit_key)
        self.assertEqual(internal[2][2].as_record()["boundary_scope"], "end_only")
        self.assertEqual(
            internal_proofs[0x24]["end_boundary_scope"], "end_only"
        )

        conditional_branch = {
            **branch_effect,
            "mnemonic": "bne",
            "control_flow": {
                **branch_effect["control_flow"],
                "kind": "conditional_direct_branch",
                "mnemonic": "bne",
            },
        }
        conditional_branch["effect_id"] = stable_digest(conditional_branch)
        conditional_join, conditional_join_proofs = (
            _coalesce_native_predicate_guard_delimiters(
                delimiters=delimiters,
                fragment_code=code,
                fragment_start=0x20,
                source_instructions=(*instructions, branch_instruction),
                instruction_effects={
                    **effects,
                    branch_instruction.identity: conditional_branch,
                },
                exit_contracts=(),
            )
        )
        self.assertEqual([item[0] for item in conditional_join], [0x20, 0x24, 0x30])
        self.assertEqual(conditional_join_proofs[0x24]["target_code_offset"], 0x30)

        # A later exact anchor must not suppress the already complete guarded
        # group merely because an ordinary control-flow suffix cannot be
        # folded into that group.  Stop before the unpredicated suffix and
        # retain the later anchor independently.
        later_key = MprojDispatchKey(0x1010, MprojIsaState.ARM, 7)
        later_anchor = SimpleNamespace(key=later_key)
        later_delimiters = (*delimiters, (0x38, later_key, later_anchor))
        later_join, later_join_proofs = (
            _coalesce_native_predicate_guard_delimiters(
                delimiters=later_delimiters,
                fragment_code=code + bytes.fromhex("020000141f2003d5"),
                fragment_start=0x20,
                source_instructions=(*instructions, branch_instruction),
                instruction_effects={
                    **effects, branch_instruction.identity: branch_effect,
                },
                exit_contracts=(),
            )
        )
        self.assertEqual(
            [item[0] for item in later_join], [0x20, 0x24, 0x30, 0x38]
        )
        self.assertEqual(later_join_proofs[0x24]["unit_exit_offset"], 0x30)
        self.assertIs(later_join[-1][2], later_anchor)

        # The next instruction's condition is irrelevant when stopping before
        # it; a native target beyond the proved source boundary is not.
        unsupported_join, unsupported_join_proofs = (
            _coalesce_native_predicate_guard_delimiters(
                delimiters=delimiters,
                fragment_code=code[:4] + bytes.fromhex("80000054") + code[8:],
                fragment_start=0x20,
                source_instructions=(*instructions, branch_instruction),
                instruction_effects={
                    **effects, branch_instruction.identity: conditional_branch,
                },
                exit_contracts=(),
            )
        )
        self.assertEqual(unsupported_join, delimiters)
        self.assertFalse(unsupported_join_proofs)

        # A real lowering can join after the final guarded access, execute an
        # unconditional flag-only suffix, and stop immediately before the
        # next inverse guard. Both guarded groups must remain independently
        # materializable from their first fault anchors.
        compare_instruction = MprojSourceInstruction(
            0x100C, MprojIsaState.ARM, 4
        )
        next_load_instruction = MprojSourceInstruction(
            0x1010, MprojIsaState.ARM, 4
        )
        next_store_instruction = MprojSourceInstruction(
            0x1014, MprojIsaState.ARM, 4
        )
        compare_effect = {
            "side": "arm32_source",
            "guest_pc": "0x100c",
            "isa_state": "arm",
            "size": 4,
            "mnemonic": "cmp",
            "register_reads": ["r4"],
            "register_writes": ["cpsr"],
            "operands": [
                {"type": "register", "name": "r4"},
                {"type": "immediate", "value": 0},
            ],
        }
        compare_effect = {
            **compare_effect,
            "effect_id": stable_digest(compare_effect),
        }
        joined_instructions = (
            *instructions,
            compare_instruction,
            next_load_instruction,
            next_store_instruction,
        )
        next_load = effect(0x1010, "ldrbne", "r3")
        next_store = effect(0x1014, "strne", "r3")
        joined_effects = {
            **effects,
            compare_instruction.identity: compare_effect,
            next_load_instruction.identity: next_load,
            next_store_instruction.identity: next_store,
        }
        next_load_anchor = SimpleNamespace(key=MprojDispatchKey(
            0x1010, MprojIsaState.ARM, 7
        ))
        next_store_anchor = SimpleNamespace(key=MprojDispatchKey(
            0x1014, MprojIsaState.ARM, 7
        ))
        joined_exit = MprojExitContract.create(
            cutpoint_kind=MprojCutpointKind.FRAGMENT_EXIT,
            key=MprojDispatchKey(0x1018, MprojIsaState.ARM, 7),
            edge_id="6" * 64,
            target_kind="validated_fragment_entry",
            target_code_offset=0x40,
            target_code_sha256="7" * 64,
            stop_rule="before_exact_dispatch_target",
            source_sha256="3" * 64,
            cache_sha256="4" * 64,
            runtime_sha256="5" * 64,
        )
        joined_delimiters = (
            (0x20, entry, None),
            (0x28, load_key, load_anchor),
            (0x2C, store_key, store_anchor),
            (0x38, next_load_anchor.key, next_load_anchor),
            (0x3C, next_store_anchor.key, next_store_anchor),
        )
        joined_code = bytes.fromhex(
            "1f2003d560000054a31d4039830000b9"
            "9f00007160000054a31d4039830000b9"
        )
        joined, joined_proofs = _coalesce_native_predicate_guard_delimiters(
            delimiters=joined_delimiters,
            fragment_code=joined_code,
            fragment_start=0x20,
            source_instructions=joined_instructions,
            instruction_effects=joined_effects,
            exit_contracts=(joined_exit,),
        )
        self.assertEqual(
            [item[0] for item in joined], [0x20, 0x24, 0x34, 0x40]
        )
        self.assertEqual(joined_proofs[0x24]["target_code_offset"], 0x30)
        self.assertEqual(joined_proofs[0x24]["unit_exit_offset"], 0x34)
        self.assertEqual(
            joined_proofs[0x24]["guarded_source_instruction_count"], 2
        )
        self.assertEqual(joined_proofs[0x24]["source_instruction_count"], 3)

        predicated_compare = {
            **compare_effect,
            "mnemonic": "cmpne",
        }
        predicated_compare["effect_id"] = stable_digest(predicated_compare)
        unsupported_effects = {
            **joined_effects,
            compare_instruction.identity: predicated_compare,
        }
        unsupported, unsupported_proofs = (
            _coalesce_native_predicate_guard_delimiters(
                delimiters=joined_delimiters,
                fragment_code=joined_code,
                fragment_start=0x20,
                source_instructions=joined_instructions,
                instruction_effects=unsupported_effects,
                exit_contracts=(joined_exit,),
            )
        )
        self.assertNotIn(0x24, unsupported_proofs)
        self.assertIn(0x28, [item[0] for item in unsupported])

        anchor = SimpleNamespace(
            anchor_id="anchor",
            owner_record_id="owner",
            owner_fragment_index=7,
            cache_code_offset=0x28,
            binding_profile_id="binding",
            live_state=("r0-r14",),
            key=load_key,
        )
        unit = SimpleNamespace(
            entry_cutpoints=(
                SimpleNamespace(entry_anchor_id="anchor", key=load_key),
            ),
            pairing_proof={"derived_native_guard_entry": proofs[0x24]},
            owner_record_id="owner",
            owner_fragment_index=7,
            cache_start=0x24,
            cache_end=0x30,
            binding_profile_id="binding",
            live_in=("r0-r14",),
        )
        self.assertTrue(mproj_unit_entry_anchor_claim_matches(unit, anchor))
        self.assertFalse(
            mproj_unit_entry_anchor_claim_matches(
                SimpleNamespace(
                    **{
                        **unit.__dict__,
                        "pairing_proof": {
                            "derived_native_guard_entry": {
                                **proofs[0x24],
                                "target_code_offset": 0x34,
                            }
                        },
                    }
                ),
                anchor,
            )
        )

        for label, changed_code, changed_effects in (
            ("wrong_branch", bytes.fromhex("1f2003d561000054a31d4039830000b9"), effects),
            ("mixed_condition", code, {**effects, instructions[1].identity: effect(0x1008, "streq", "r3")}),
        ):
            with self.subTest(near_miss=label):
                unchanged, rejected = _coalesce_native_predicate_guard_delimiters(
                    delimiters=delimiters,
                    fragment_code=changed_code,
                    fragment_start=0x20,
                    source_instructions=instructions,
                    instruction_effects=changed_effects,
                    exit_contracts=(exit_contract,),
                )
                self.assertEqual(unchanged, delimiters)
                self.assertFalse(rejected)

    def test_metadata_predicate_region_keeps_preceding_entry_and_setup(self) -> None:
        import capstone

        # ARM: LDR; ORRNE; STRNE; LDRNE; STR.
        # A64: LDR; B.EQ join; ORR; STR; LDR; join: STR.
        code = bytes.fromhex(
            "a40040b98000005463000032230000b9220040b9a20000b9"
        )
        decoder = capstone.Cs(
            capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN
        )
        decoder.detail = True
        decoded = {item.address: item for item in decoder.disasm(code, 0x20)}
        self.assertEqual(decoded[0x24].mnemonic, "b.eq")
        self.assertEqual(decoded[0x24].operands[0].imm, 0x34)
        self.assertEqual(decoded[0x28].mnemonic, "orr")
        instructions = tuple(
            MprojSourceInstruction(0x1000 + index * 4, MprojIsaState.ARM, 4)
            for index in range(5)
        )
        effects = []
        for item, mnemonic, register, base in zip(
            instructions, ("ldr", "orrne", "strne", "ldrne", "str"),
            ("r4", "r3", "r3", "r2", "r2"),
            ("r5", "r3", "r1", "r1", "r5"), strict=True,
        ):
            operands = [
                {"type": "register", "name": register},
                {"type": "memory", "base": base, "index": None,
                 "displacement": 0, "scale": 1,
                 "shift_type": 0, "shift_value": 0},
            ]
            if mnemonic == "orrne":
                operands = [
                    {"type": "register", "name": "r3"},
                    {"type": "register", "name": "r3"},
                    {"type": "immediate", "value": 1},
                ]
            body = {
                "side": "arm32_source", "guest_pc": f"0x{item.guest_pc:x}",
                "isa_state": "arm", "size": 4, "mnemonic": mnemonic,
                "register_reads": [base, "cpsr"],
                "register_writes": [register] if not mnemonic.startswith("str") else [],
                "operands": operands, "writeback": False,
            }
            effects.append({**body, "effect_id": stable_digest(body)})
        # The fragment entry is already materializable. The setup has no
        # metadata anchor of its own, so the group must retain that entry.
        delimiters = tuple(
            (offset, MprojDispatchKey(pc, MprojIsaState.ARM, 7), None)
            for offset, pc in ((0x20, 0x1000), (0x2C, 0x1008),
                               (0x30, 0x100C), (0x34, 0x1010))
        )
        arguments = dict(
            delimiters=delimiters, fragment_code=code, fragment_start=0x20,
            source_instructions=instructions,
            instruction_effects=dict(zip(
                (item.identity for item in instructions), effects, strict=True
            )),
        )
        self.assertEqual(
            _coalesce_owned_predicate_guard_regions(**arguments),
            (delimiters[0], delimiters[-1]),
        )
        final_arguments = {
            **arguments, "delimiters": delimiters[:-1],
            "source_boundaries": frozenset({(0x1010, MprojIsaState.ARM)}),
        }
        final_group = _coalesce_owned_predicate_guard_regions(**final_arguments)
        self.assertEqual([item[0] for item in final_group], [0x20, 0x34])
        self.assertEqual(final_group[-1][1].guest_pc, 0x1010)
        self.assertEqual(final_group[-1][2].as_record()["boundary_scope"], "end_only")
        self.assertEqual(_coalesce_owned_predicate_guard_regions(**{
            **final_arguments, "source_boundaries": frozenset(),
        }), delimiters[:-1])
        accesses = tuple(
            {
                **cache_memory_events(decoded[offset])[0],
                "cache_instruction_offset": offset,
                "source_condition": "ne",
                "source_effect_id": effects[index]["effect_id"],
                "source_guest_pc": effects[index]["guest_pc"],
                "cache_event_subordinal": 0, "source_event_subordinal": 0,
                "source_event_count": 1,
            }
            for index, offset in ((2, 0x2C), (3, 0x30))
        )
        self.assertEqual(_owned_metadata_predicate_guards(
            cache_code=code[:20], cache_start=0x20, cache_end=0x34,
            memory_accesses=accesses,
        ), (0x24,))
        _validate_native_memory_guard(
            decoded[0x24], accesses, decoded, cache_end=0x34,
            source_effects=tuple(effects),
        )
        wrong_branch = code[:4] + bytes.fromhex("81000054") + code[8:]
        self.assertEqual(_coalesce_owned_predicate_guard_regions(
            **{**arguments, "fragment_code": wrong_branch}
        ), delimiters)
        self.assertIsNone(_owned_metadata_predicate_guards(
            cache_code=wrong_branch[:20], cache_start=0x20, cache_end=0x34,
            memory_accesses=accesses,
        ))
        shifted = copy.deepcopy(effects)
        shifted[1]["operands"][1]["shift_type"] = 1
        shifted[1]["operands"][1]["shift_value"] = 2
        for changed_accesses, changed_effects in (
            (accesses[1:], effects),  # unaccounted native store
            (accesses, shifted),     # unsupported shifted source companion
        ):
            with self.subTest(near_miss=changed_accesses == accesses):
                with self.assertRaisesRegex(MprojCacheError, "native guard is not proved"):
                    _validate_native_memory_guard(
                        decoded[0x24], changed_accesses, decoded, cache_end=0x34,
                        source_effects=tuple(changed_effects),
                    )

    def test_native_memory_guard_validates_every_predicated_access_group(self) -> None:
        import capstone

        decoder = capstone.Cs(
            capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN
        )
        decoder.detail = True
        instructions = tuple(decoder.disasm(
            bytes.fromhex("60000054a31d4039830000b9"), 0x24
        ))
        decoded = {item.address: item for item in instructions}
        accesses = []
        for ordinal, instruction in enumerate(instructions[1:]):
            native = cache_memory_events(instruction)
            self.assertEqual(len(native), 1)
            accesses.append({
                **native[0],
                "source_effect_id": str(ordinal + 1) * 64,
                "source_guest_pc": f"0x{0x1004 + ordinal * 4:x}",
                "source_condition": "ne",
                "cache_instruction_offset": instruction.address,
                "cache_event_subordinal": 0,
                "source_event_subordinal": 0,
                "source_event_count": 1,
            })
        _validate_native_memory_guard(
            instructions[0], tuple(accesses), decoded, cache_end=0x30
        )
        with self.assertRaisesRegex(
            MprojCacheError, "guard group is ambiguous"
        ):
            _validate_native_memory_guard(
                instructions[0],
                (accesses[0], {**accesses[1], "source_condition": "eq"}),
                decoded,
                cache_end=0x30,
            )

        combined_instructions = tuple(decoder.disasm(
            bytes.fromhex("80000054a31d4039"), 0x24
        ))
        combined_decoded = {
            item.address: item for item in combined_instructions
        }
        combined_access = ({
            **accesses[0],
            "cache_instruction_offset": 0x28,
        },)
        source_effects = (
            {
                "side": "arm32_source",
                "effect_id": combined_access[0]["source_effect_id"],
                "guest_pc": "0x1004",
                "mnemonic": "ldrne",
            },
            {
                "side": "arm32_source",
                "guest_pc": "0x1008",
                "mnemonic": "beq",
                "control_flow": {
                    "kind": "conditional_direct_branch",
                    "mnemonic": "beq",
                },
            },
        )
        _validate_native_memory_guard(
            combined_instructions[0],
            combined_access,
            combined_decoded,
            cache_end=0x2c,
            source_effects=source_effects,
            declared_target_offsets=frozenset({0x34}),
        )
        for effects, targets in (
            (source_effects, frozenset()),
            (
                (
                    source_effects[0],
                    {"side": "arm32_source", "mnemonic": "mov"},
                    source_effects[1],
                ),
                frozenset({0x34}),
            ),
        ):
            with self.subTest(combined_near_miss=(effects, targets)):
                with self.assertRaisesRegex(
                    MprojCacheError, "native guard is not proved"
                ):
                    _validate_native_memory_guard(
                        combined_instructions[0],
                        combined_access,
                        combined_decoded,
                        cache_end=0x2c,
                        source_effects=effects,
                        declared_target_offsets=targets,
                    )

    def test_metadata_delimiters_keep_exclusive_pair_atomic(self) -> None:
        entry = MprojDispatchKey(0x1000, MprojIsaState.ARM, 7)
        store_key = MprojDispatchKey(0x1004, MprojIsaState.ARM, 7)
        exit_key = MprojDispatchKey(0x1008, MprojIsaState.ARM, 7)
        store_anchor = SimpleNamespace(key=store_key)
        exit_anchor = SimpleNamespace(key=exit_key)
        instructions = (
            MprojSourceInstruction(0x1000, MprojIsaState.ARM, 4),
            MprojSourceInstruction(0x1004, MprojIsaState.ARM, 4),
        )

        def memory_effect(pc: int, mnemonic: str) -> dict[str, object]:
            body: dict[str, object] = {
                "side": "arm32_source",
                "guest_pc": f"0x{pc:x}",
                "isa_state": "arm",
                "size": 4,
                "mnemonic": mnemonic,
                "register_reads": ["r1"],
                "register_writes": ["r0" if mnemonic == "ldrex" else "r2"],
                "operands": [
                    {"type": "register", "name": "r0"},
                    {
                        "type": "memory",
                        "base": "r1",
                        "index": None,
                        "displacement": 0,
                        "scale": 1,
                        "shift_type": 0,
                        "shift_value": 0,
                    },
                ],
                "writeback": False,
            }
            return {**body, "effect_id": stable_digest(body)}

        effects = {
            instructions[0].identity: memory_effect(0x1000, "ldrex"),
            instructions[1].identity: memory_effect(0x1004, "strex"),
        }
        delimiters = _metadata_unit_delimiters(
            fragment_start=0x20,
            entry_key=entry,
            exact_anchors={0x24: store_anchor, 0x28: exit_anchor},
        )
        coalesced = _coalesce_exclusive_monitor_delimiters(
            delimiters=delimiters,
            source_instructions=instructions,
            instruction_effects=effects,
        )
        self.assertEqual(
            [(offset, key) for offset, key, _ in coalesced],
            [(0x20, entry), (0x28, exit_key)],
        )

    def test_exclusive_atomic_and_fault_semantics_execute_end_to_end(self) -> None:
        def build_fixture(root: Path, source_code: bytes, cache_code: bytes, metadata: bytes):
            source = root / "atomic.o"
            cache_path = root / "atomic.mproj"
            write_arm_elf(source, text=source_code)
            _write_portable_cache(cache_path, source)
            parsed = parse_mproj_cache(cache_path)
            profile = bytearray(48)
            profile[32:36] = (1).to_bytes(4, "little")
            fragment = replace(
                parsed.fragments[0],
                bindings_index=0,
                code_offset_instructions=1,
                metadata_owner_index=0,
                metadata=metadata,
                code=cache_code,
            )
            image = bytes(4) + cache_code
            cache = replace(
                parsed,
                fragment_hash_slots=(0,),
                fragments=(fragment,),
                futures=(),
                binding_profiles=(MprojBindingProfile(bytes(profile)),),
                code_size=len(image),
                code_image_size=len(image),
                code=image,
                code_image=image,
            )
            graph = build_mproj_fragment_graph(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
                baseline_id="d" * 64,
            )
            graph_records = tuple(item.as_record() for item in graph.records)
            closure = analyze_mproj_static_closure(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
                graph_report=graph.report,
                graph_records=graph_records,
            )
            packets, _ = scan_elf(source)
            construction = build_mproj_verification_units(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
                graph_report=graph.report,
                graph_records=graph_records,
                static_closure_report=closure.report,
                static_closure_records=tuple(
                    item.as_record() for item in closure.decisions
                ),
                packets=packets,
            )
            matching_units = tuple(
                item
                for item in construction.units
                if any(
                    access.get("semantic_kind") != "ordinary"
                    for access in item.memory_accesses
                )
            )
            self.assertTrue(matching_units, construction.report)
            unit = matching_units[0]
            return source, cache, unit

        def state_for(key: MprojDispatchKey, *, value: int, initial: int):
            state = self._concrete_state(key, r0=0, guest_lr=0x2000)
            registers = list(state.boundary.gpr_r0_r14)
            registers[1] = GUEST_DATA_BASE + 0x40
            registers[3] = value
            data = bytearray(state.memory[0].data)
            data[0x40:0x44] = initial.to_bytes(4, "little")
            memory = (replace(state.memory[0], data=bytes(data)), *state.memory[1:])
            return replace(
                state,
                boundary=replace(
                    state.boundary,
                    gpr_r0_r14=tuple(registers),
                    memory=tuple(item.state_record() for item in memory),
                ),
                memory=memory,
            )

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, cache, exclusive = build_fixture(
                root,
                # ldrex r0,[r1]; strex r2,r3,[r1]; bx lr
                bytes.fromhex("9f0f91e1932f81e11eff2fe1"),
                # ldxr w0,[x1]; stxr w2,w3,[x1]; ret
                bytes.fromhex("207c5f88237c0288c0035fd6"),
                # Both faults plus the exact post-STXR endpoint.
                bytes.fromhex("c08080c0818401818400"),
            )
            self.assertEqual(
                [item["semantic_kind"] for item in exclusive.memory_accesses],
                ["exclusive-read", "exclusive-write"],
            )
            runner = MprojUnicornBoundaryRunner(
                cache=cache, source_path=source, runtime_sha256="c" * 64
            )
            key = MprojDispatchKey(0, MprojIsaState.ARM, 0)
            success = run_mproj_verification_unit_case(
                runner=runner,
                unit=exclusive,
                state=state_for(key, value=0xA1B2C3D4, initial=0x11223344),
                deterministic_seed=101,
                exclusive_monitor_outcome="success",
            )
            failure = run_mproj_verification_unit_case(
                runner=runner,
                unit=exclusive,
                state=state_for(key, value=0xA1B2C3D4, initial=0x11223344),
                deterministic_seed=103,
                exclusive_monitor_outcome="failure",
            )
            self.assertTrue(success.differential_result.passed)
            self.assertTrue(failure.differential_result.passed)
            self.assertEqual(success.source_run.final_state.boundary.gpr_r0_r14[2], 0)
            self.assertEqual(failure.source_run.final_state.boundary.gpr_r0_r14[2], 1)
            self.assertEqual(
                success.source_run.final_state.memory[0].data[0x40:0x44],
                bytes.fromhex("d4c3b2a1"),
            )
            self.assertEqual(
                failure.source_run.final_state.memory[0].data[0x40:0x44],
                bytes.fromhex("44332211"),
            )

            scenarios = build_mproj_fault_scenarios(
                fragment_index=0,
                decision_id="f" * 64,
                key=key,
                metadata=cache.fragments[0].metadata,
                events=runner._fragment_metadata_events(0),
                required_faults=exclusive.memory_accesses,
                access_classes={
                    int(item["cache_instruction_offset"]): str(item["access_class"])
                    for item in exclusive.memory_accesses
                },
                master_seed=107,
            )
            fault = run_mproj_verification_unit_case(
                runner=runner,
                unit=exclusive,
                state=state_for(key, value=0xA1B2C3D4, initial=0x11223344),
                deterministic_seed=109,
                fault_obligation_id=scenarios[0].fault_id,
                recipe_id=stable_digest({"atomic_fault": 0}),
                fault_scenario=scenarios[0],
            )
            self.assertTrue(fault.differential_result.passed)
            self.assertEqual(
                fault.cache_run.typed_exit["exclusive_monitor_state"], "cleared"
            )
            self.assertEqual(
                fault.source_run.typed_exit["exclusive_monitor_state"], "cleared"
            )

            rmw_root = root / "rmw"
            rmw_root.mkdir()
            rmw_source, rmw_cache, rmw = build_fixture(
                rmw_root,
                # swp r0,r3,[r1]; bx lr
                bytes.fromhex("930001e11eff2fe1"),
                # swp w3,w0,[x1]; ret
                bytes.fromhex("208023b8c0035fd6"),
                bytes.fromhex("c0808001818400"),
            )
            self.assertEqual(
                [item["semantic_kind"] for item in rmw.memory_accesses],
                ["atomic-rmw"],
            )
            rmw_execution = run_mproj_verification_unit_case(
                runner=MprojUnicornBoundaryRunner(
                    cache=rmw_cache,
                    source_path=rmw_source,
                    runtime_sha256="c" * 64,
                ),
                unit=rmw,
                state=state_for(key, value=0x55667788, initial=0x11223344),
                deterministic_seed=113,
            )
            self.assertTrue(rmw_execution.differential_result.passed)
            self.assertEqual(
                rmw_execution.source_run.final_state.boundary.gpr_r0_r14[0],
                0x11223344,
            )
            self.assertEqual(
                rmw_execution.source_run.final_state.memory[0].data[0x40:0x44],
                bytes.fromhex("88776655"),
            )

    def test_paired_exit_automaton_preserves_independent_exit_disagreement(self) -> None:
        unit = _verification_unit(
            source_pc=0x1000,
            cache_start=0,
            exit_pc=0x1004,
            paired_exit_count=2,
        )
        automaton = MprojPairedExitAutomaton(unit)
        first, second = unit.paired_exits
        cache_token = automaton.capture_cache(
            next_key=first.cache_cutpoint.key,
            exit_reason=MprojExitReason.FRAGMENT_EXIT,
            typed_exit={"edge_id": first.cache_cutpoint.edge_id},
        )
        source_token = automaton.capture_source(
            next_key=second.source_cutpoints[0].key,
            exit_reason=MprojExitReason.FRAGMENT_EXIT,
            typed_exit={"edge_id": second.source_cutpoints[0].edge_id},
        )
        disagreement = automaton.compare(
            cache_token=cache_token, source_token=source_token
        )
        matched = automaton.compare(
            cache_token=cache_token,
            source_token=automaton.capture_source(
                next_key=first.source_cutpoints[0].key,
                exit_reason=MprojExitReason.FRAGMENT_EXIT,
                typed_exit={"edge_id": first.source_cutpoints[0].edge_id},
            ),
        )

        self.assertFalse(disagreement.matched)
        self.assertEqual(
            [item["code"] for item in disagreement.mismatches],
            ["MPROJ_DIFF_EXIT", "MPROJ_DIFF_NEXT_KEY"],
        )
        self.assertTrue(matched.matched)

    def test_edge_aware_same_key_exit_selection(self) -> None:
        base = _verification_unit(
            source_pc=0x1000, cache_start=0, exit_pc=0x1004
        )
        key = base.paired_exits[0].cache_cutpoint.key
        pairs = []
        for ordinal in range(2):
            edge_id = stable_digest({"same_key_edge": ordinal})
            pairs.append(
                MprojPairedExit.create(
                    exit_kind=MprojCutpointKind.FRAGMENT_EXIT,
                    cache_cutpoint=MprojCutpoint.create(
                        side=MprojCutpointSide.CACHE,
                        kind=MprojCutpointKind.FRAGMENT_EXIT,
                        key=key,
                        live_state=_UNIT_LIVE_STATE,
                        edge_id=edge_id,
                        cache_code_offset=4,
                    ),
                    source_cutpoints=(
                        MprojCutpoint.create(
                            side=MprojCutpointSide.SOURCE,
                            kind=MprojCutpointKind.FRAGMENT_EXIT,
                            key=key,
                            live_state=_UNIT_LIVE_STATE,
                            edge_id=edge_id,
                        ),
                    ),
                )
            )
        unit = MprojVerificationUnit.create(
            cache_sha256=base.cache_sha256,
            source_sha256=base.source_sha256,
            runtime_sha256=base.runtime_sha256,
            binding_profile_id=base.binding_profile_id,
            owner_record_id=base.owner_record_id,
            owner_fragment_index=base.owner_fragment_index,
            cache_start=base.cache_start,
            cache_end=base.cache_end,
            source_instructions=base.source_instructions,
            entry_cutpoints=base.entry_cutpoints,
            paired_exits=pairs,
            live_in=base.live_in,
            normalized_effects=base.normalized_effects,
            dominance_proof=base.dominance_proof,
            pairing_proof=base.pairing_proof,
        )
        automaton = MprojPairedExitAutomaton(unit)
        with self.assertRaisesRegex(MprojCacheError, "ambiguous"):
            automaton.cache_token_at_code_offset(4)
        selected = automaton.cache_token_at_code_offset(
            4, observed_edge_id=pairs[1].cache_cutpoint.edge_id
        )
        source = automaton.source_token_at(
            guest_pc=key.guest_pc,
            isa_state=key.isa_state,
            observed_edge_id=pairs[1].source_cutpoints[0].edge_id,
        )
        self.assertEqual(selected.edge_id, pairs[1].cache_cutpoint.edge_id)
        self.assertTrue(
            automaton.compare(cache_token=selected, source_token=source).matched
        )

    def test_local_fallthrough_selects_unique_non_path_endpoint_exit(self) -> None:
        base = _verification_unit(
            source_pc=0x1000, cache_start=0, exit_pc=0x1004
        )
        key = base.paired_exits[0].cache_cutpoint.key
        endpoint_id = stable_digest({"endpoint_contract": 0})
        direct_exit_id = stable_digest({"direct_path": 0})
        observed_fallthrough_id = stable_digest({"local_fallthrough": 0})

        def paired(edge_id: str) -> MprojPairedExit:
            return MprojPairedExit.create(
                exit_kind=MprojCutpointKind.FRAGMENT_EXIT,
                cache_cutpoint=MprojCutpoint.create(
                    side=MprojCutpointSide.CACHE,
                    kind=MprojCutpointKind.FRAGMENT_EXIT,
                    key=key,
                    live_state=_UNIT_LIVE_STATE,
                    edge_id=edge_id,
                    cache_code_offset=4,
                ),
                source_cutpoints=(
                    MprojCutpoint.create(
                        side=MprojCutpointSide.SOURCE,
                        kind=MprojCutpointKind.FRAGMENT_EXIT,
                        key=key,
                        live_state=_UNIT_LIVE_STATE,
                        edge_id=edge_id,
                    ),
                ),
            )

        unit = MprojVerificationUnit.create(
            cache_sha256=base.cache_sha256,
            source_sha256=base.source_sha256,
            runtime_sha256=base.runtime_sha256,
            binding_profile_id=base.binding_profile_id,
            owner_record_id=base.owner_record_id,
            owner_fragment_index=base.owner_fragment_index,
            cache_start=base.cache_start,
            cache_end=base.cache_end,
            source_instructions=base.source_instructions,
            entry_cutpoints=base.entry_cutpoints,
            paired_exits=(paired(endpoint_id), paired(direct_exit_id)),
            live_in=base.live_in,
            normalized_effects=base.normalized_effects,
            required_path_outcome_ids=(
                observed_fallthrough_id,
                direct_exit_id,
            ),
            dominance_proof=base.dominance_proof,
            pairing_proof=base.pairing_proof,
        )
        automaton = MprojPairedExitAutomaton(unit)
        cache = automaton.cache_token_at_code_offset(
            4, observed_edge_id=observed_fallthrough_id
        )
        source = automaton.source_token_at(
            guest_pc=key.guest_pc,
            isa_state=key.isa_state,
            observed_edge_id=observed_fallthrough_id,
        )
        self.assertEqual(cache.edge_id, endpoint_id)
        self.assertEqual(source.edge_id, endpoint_id)
        self.assertTrue(
            automaton.compare(cache_token=cache, source_token=source).matched
        )

        traced_predicate_id = stable_digest({"traced_predicate": 0})
        with self.assertRaisesRegex(MprojCacheError, "ambiguous"):
            automaton.source_token_at(
                guest_pc=key.guest_pc,
                isa_state=key.isa_state,
                observed_edge_id=traced_predicate_id,
            )
        traced_source = automaton.source_token_at(
            guest_pc=key.guest_pc,
            isa_state=key.isa_state,
            observed_edge_id=traced_predicate_id,
            observed_edge_is_local_trace=True,
        )
        self.assertEqual(traced_source.edge_id, endpoint_id)

    def test_directed_cfg_prefers_exact_zero_through_f32_integer_result(self) -> None:
        mnemonics = (
            "vmov", "vcvt.f32.u32", "vmov.f32", "vdiv.f32", "vmul.f32",
            "vmov.f32", "vmul.f32", "vcvt.u32.f32", "vmov", "cmp", "movlo",
        )
        instructions = tuple(
            MprojSourceInstruction(0x2740 + index * 4, MprojIsaState.ARM, 4)
            for index in range(len(mnemonics))
        )
        reg = lambda name: {"type": "register", "name": name}
        effects = (
            {"side": "arm32_source", "mnemonic": "vmov",
             "register_reads": ["r0"], "register_writes": ["s0"],
             "operands": [reg("s0"), reg("r0")]},
            {"side": "arm32_source", "mnemonic": "vcvt.f32.u32",
             "register_reads": ["s0"], "register_writes": ["s0"],
             "operands": [reg("s0"), reg("s0")]},
            {"side": "arm32_source", "mnemonic": "vmov.f32",
             "register_reads": [], "register_writes": ["s2"],
             "operands": [reg("s2"), {"type": "floating_point", "value": 255.0}]},
            {"side": "arm32_source", "mnemonic": "vdiv.f32",
             "register_reads": ["s0", "s2"], "register_writes": ["s0"],
             "operands": [reg("s0"), reg("s0"), reg("s2")]},
            {"side": "arm32_source", "mnemonic": "vmul.f32",
             "register_reads": ["s0"], "register_writes": ["s0"],
             "operands": [reg("s0"), reg("s0"), reg("s0")]},
            {"side": "arm32_source", "mnemonic": "vmov.f32",
             "register_reads": [], "register_writes": ["s2"],
             "operands": [reg("s2"), {"type": "floating_point", "value": 256.0}]},
            {"side": "arm32_source", "mnemonic": "vmul.f32",
             "register_reads": ["s0", "s2"], "register_writes": ["s0"],
             "operands": [reg("s0"), reg("s0"), reg("s2")]},
            {"side": "arm32_source", "mnemonic": "vcvt.u32.f32",
             "register_reads": ["s0"], "register_writes": ["s0"],
             "operands": [reg("s0"), reg("s0")]},
            {"side": "arm32_source", "mnemonic": "vmov",
             "register_reads": ["s0"], "register_writes": ["r1"],
             "operands": [reg("r1"), reg("s0")]},
            {"side": "arm32_source", "mnemonic": "cmp",
             "register_reads": ["r1"], "register_writes": ["cpsr"],
             "operands": [reg("r1"), {"type": "immediate", "value": 255}]},
            {"side": "arm32_source", "mnemonic": "movlo",
             "register_reads": ["cpsr"], "register_writes": ["r2"],
             "operands": [reg("r2"), {"type": "immediate", "value": 1}]},
        )
        self.assertTrue(
            _register_is_scalar_f32_integer_result(effects, 9, "r1")
        )
        near_miss = list(effects)
        near_miss[7] = {**near_miss[7], "mnemonic": "vcvt.f32.u32"}
        self.assertFalse(
            _register_is_scalar_f32_integer_result(tuple(near_miss), 9, "r1")
        )

        recipes, rejected = build_directed_path_recipes(
            source_instructions=instructions, effects=effects
        )
        self.assertEqual(rejected, ())
        taken = next(
            item for item in recipes
            if item.branch_guest_pc == 0x2768 and item.desired_outcome == "taken"
        )
        self.assertEqual(dict(taken.gpr_overrides)[0], 0)

    def test_verification_unit_unvisited_sibling_exit_cannot_promote(self) -> None:
        unit = _verification_unit(
            source_pc=0x1000,
            cache_start=0,
            exit_pc=0x1004,
            paired_exit_count=2,
        )
        evidence = MprojVerificationUnitEvidence.create(
            campaign_id="f" * 64,
            backend_id="9" * 64,
            differential_contract_id="8" * 64,
            exit_automaton_id=MprojPairedExitAutomaton(unit).automaton_id,
            unit_id=unit.unit_id,
            passing_witness_ids=("1" * 64,),
            satisfied_obligation_ids=(unit.paired_exits[0].paired_exit_id,),
            negative_mutation_ids=_unit_evidence(unit).negative_mutation_ids,
            claimed_promoted=True,
        )
        with self.assertRaisesRegex(MprojCacheError, "incomplete proof"):
            validate_mproj_verification_unit_evidence(
                units=(unit,), evidence=(evidence,)
            )

    def test_marginal_selector_counts_overlap_once_and_is_deterministic(self) -> None:
        instruction_sets = {
            7: {(0x1000, "arm", 4), (0x1004, "arm", 4), (0x1008, "arm", 4)},
            8: {(0x1000, "arm", 4), (0x1004, "arm", 4), (0x2000, "arm", 4)},
            9: {(0x3000, "arm", 4), (0x3004, "arm", 4)},
        }
        features = {
            7: {"bindings_index": 1, "behavior_strata": 0},
            8: {"bindings_index": 1, "behavior_strata": 0},
            9: {"bindings_index": 2, "behavior_strata": 1},
        }
        first = greedy_marginal_selection(
            instruction_sets=instruction_sets,
            feature_records=features,
            requested_fragment_count=3,
        )
        second = greedy_marginal_selection(
            instruction_sets=instruction_sets,
            feature_records=features,
            requested_fragment_count=3,
        )
        self.assertEqual(first, second)
        self.assertEqual([item["record_index"] for item in first], [7, 9, 8])
        self.assertEqual(
            [item["marginal_unique_instruction_mass"] for item in first],
            [3, 2, 1],
        )
        self.assertEqual(first[-1]["cumulative_marginal_instructions"], 6)

    def test_marginal_selector_prior_coverage_changes_order(self) -> None:
        instruction_sets = {
            1: {(0x1000, "arm", 4), (0x1004, "arm", 4)},
            2: {(0x2000, "arm", 4)},
        }
        selected = greedy_marginal_selection(
            instruction_sets=instruction_sets,
            initially_covered={(0x1000, "arm", 4), (0x1004, "arm", 4)},
            requested_fragment_count=1,
        )
        self.assertEqual(selected[0]["record_index"], 2)

    def test_exact_runtime_boundary_strata_are_composable(self) -> None:
        decision = {
            "dependencies": {
                "entry_register_sources": {"x29": "runtime_ras"},
                "memory_effects": {"classes": {"bounded_ras": 1}},
                "cfg": {
                    "required_exits": [
                        {"target_kind": "validated_future_entry"},
                        {"target_kind": "validated_fragment_entry"},
                    ]
                },
            }
        }
        expected = frozenset({"runtime_ras", "validated_future_entry"})
        self.assertEqual(_decision_stratum_components(decision), expected)
        self.assertEqual(
            _normalize_selection_stratum(
                "runtime_ras_only+validated_future_entry"
            ),
            expected,
        )
        with self.assertRaisesRegex(MprojCacheError, "unknown exact component"):
            _normalize_selection_stratum("runtime_ras+unknown_helper")

    @staticmethod
    def _boundary_state(*, r0: int = 0) -> MprojBoundaryState:
        key = MprojDispatchKey(0x1000, MprojIsaState.ARM, 0)
        registers = [0] * 15
        registers[0] = r0
        registers[13] = 0x8000
        return MprojBoundaryState(
            key=key,
            gpr_r0_r14=tuple(registers),
            cpsr=0,
            fpscr=0,
            vector_registers_sha256="1" * 64,
            guest_stack=MprojGuestStack(0x8000, 0x7000, 0x9000),
            ras=(),
            memory=(MprojMemoryRegionState(0x7000, 0x2000, "rw", "2" * 64),),
            thread=MprojThreadState("thread-0", 0, 0x1234, 0),
        )

    @staticmethod
    def _concrete_state(
        key: MprojDispatchKey, *, r0: int, guest_lr: int
    ) -> MprojConcreteState:
        vector_image = bytes(256)
        memory = (
            MprojConcreteMemoryRegion(
                "guest_data", GUEST_DATA_BASE, bytes(0x1000)
            ),
            MprojConcreteMemoryRegion(
                "guest_stack", GUEST_STACK_BASE, bytes(GUEST_REGION_SIZE)
            ),
        )
        registers = [0] * 15
        registers[0] = r0
        registers[13] = GUEST_STACK_BASE + GUEST_REGION_SIZE // 2
        registers[14] = guest_lr
        boundary = MprojBoundaryState(
            key=key,
            gpr_r0_r14=tuple(registers),
            cpsr=0x10 | (1 << 5 if key.isa_state is MprojIsaState.THUMB else 0),
            fpscr=0,
            vector_registers_sha256=hashlib.sha256(vector_image).hexdigest(),
            guest_stack=MprojGuestStack(
                registers[13],
                GUEST_STACK_BASE,
                GUEST_STACK_BASE + GUEST_REGION_SIZE,
            ),
            ras=(),
            memory=tuple(item.state_record() for item in memory),
            thread=MprojThreadState("unicorn-test", 0, 0, 0),
        )
        return MprojConcreteState(boundary, vector_image, memory)

    def _run_synthetic_fp_unit(
        self,
        *,
        source_code: bytes,
        cache_code: bytes,
        effects: tuple[dict[str, object], ...],
        memory_accesses: tuple[dict[str, object], ...] = (),
        binding_profile_raw: bytes | None = None,
        vector_image: bytes | None = None,
        gprs: dict[int, int] | None = None,
        cpsr: int = 0x10,
        fpscr: int = 0,
        guest_data_patches: tuple[tuple[int, bytes], ...] = (),
        validate_admission: bool = False,
        source_exit_pc: int | None = None,
        attach_literal_contracts: bool = False,
    ) -> tuple[MprojConcreteState, MprojConcreteState]:
        """Execute one synthetic ARM/V8 FP unit through the real runners."""

        source_exit_pc = len(source_code) if source_exit_pc is None else source_exit_pc
        if bytes.fromhex("1eff2fe1") not in source_code[:source_exit_pc]:
            raise AssertionError("synthetic ARM unit must exit through BX LR")
        if not cache_code.endswith(bytes.fromhex("c0035fd6")):
            raise AssertionError("synthetic cache unit must end in RET")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "fp-unit.o"
            cache_path = root / "fp-unit.mproj"
            write_arm_elf(source, text=source_code)
            _write_portable_cache(cache_path, source, native_code=cache_code)
            cache = parse_mproj_cache(cache_path)
            raw = bytearray(48)
            raw[32:36] = (1).to_bytes(4, "little")
            if binding_profile_raw is not None:
                raw[:] = binding_profile_raw
            cache = replace(
                cache,
                fragments=(replace(cache.fragments[0], code=cache_code),),
                binding_profiles=(MprojBindingProfile(bytes(raw)),),
            )
            runner = MprojUnicornBoundaryRunner(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
            )
            unit_effects = effects
            if attach_literal_contracts:
                unit_effects = (
                    *effects,
                    *(
                        contract.as_record()
                        for contract in build_immutable_literal_contracts(
                            source_path=source,
                            source_sha256=runner.source_sha256,
                            effects=effects,
                        )
                    ),
                )
            unit = _verification_unit(
                source_pc=0,
                cache_start=4,
                exit_pc=source_exit_pc,
                cache_sha256=cache.sha256,
                source_sha256=runner.source_sha256,
                cache_size=len(cache_code) - 4,
                cache_exit_offset=len(cache_code),
                normalized_effects=unit_effects,
                memory_accesses=memory_accesses,
            )
            automaton = MprojPairedExitAutomaton(unit)
            if validate_admission:
                admission = admit_mproj_fp_semantics_units(
                    units=(unit,),
                    candidate_priority_plan=prioritize_mproj_verification_units(units=(unit,)),
                    cache=cache,
                )
                self.assertEqual(admission["rejection_counts"], {})
                self.assertEqual(admission["selected_units"], 1)
            key = MprojDispatchKey(0, MprojIsaState.ARM, 0)
            state = self._concrete_state(
                key, r0=(gprs or {}).get(0, 0), guest_lr=len(source_code)
            )
            registers = list(state.boundary.gpr_r0_r14)
            for index, value in (gprs or {}).items():
                registers[index] = value & 0xFFFF_FFFF
            image = bytes(256) if vector_image is None else vector_image
            memory = list(state.memory)
            if guest_data_patches:
                data = bytearray(memory[0].data)
                for offset, value in guest_data_patches:
                    data[offset:offset + len(value)] = value
                memory[0] = replace(memory[0], data=bytes(data))
            boundary = replace(
                state.boundary,
                gpr_r0_r14=tuple(registers),
                cpsr=cpsr,
                fpscr=fpscr,
                vector_registers_sha256=hashlib.sha256(image).hexdigest(),
                memory=tuple(item.state_record() for item in memory),
            )
            state = replace(
                state,
                boundary=boundary,
                vector_image=image,
                memory=tuple(memory),
            )
            target = runner.dispatcher.require(key)
            source_run = runner.run_arm(
                target=target,
                state=state,
                paired_exit_automaton=automaton,
            )
            cache_run = runner.run_cache(
                target=target,
                state=state,
                paired_exit_automaton=automaton,
            )
        return source_run.final_state, cache_run.final_state

    def test_dispatch_key_keeps_pc_state_and_binding_independent(self) -> None:
        dispatcher = MprojDispatcher(
            cache=_cache(), source_sha256="b" * 64, runtime_sha256="c" * 64
        )
        arm = MprojDispatchKey(0x1000, MprojIsaState.ARM, 0)
        thumb = MprojDispatchKey(0x1000, MprojIsaState.THUMB, 1)

        self.assertEqual(dispatcher.require(arm).fragment_index, 0)
        self.assertEqual(dispatcher.require(thumb).fragment_index, 1)
        self.assertIsNone(
            dispatcher.lookup(MprojDispatchKey(0x1000, MprojIsaState.ARM, 1))
        )
        with self.assertRaisesRegex(MprojDispatchError, "misaligned"):
            MprojDispatchKey(0x1002, MprojIsaState.ARM, 0)

    def test_binding_profile_materializes_and_captures_dirty_vector_views(self) -> None:
        raw = bytearray(48)
        raw[3] = 0xA5  # dirty guest S5 in host V3
        raw[7] = 0x42  # clean guest D2 in host V7
        raw[9] = 0xE4  # dirty guest Q4 in host V9
        raw[32:36] = (1).to_bytes(4, "little")
        profile = decode_mproj_binding_profile(
            MprojBindingProfile(bytes(raw)), index=4
        )
        image = bytes(range(256))

        host = profile.materialize_vectors(image)

        self.assertEqual(
            [(item.guest_view, item.guest_index, item.dirty) for item in profile.vector_bindings],
            [
                (MprojVectorView.S, 5, True),
                (MprojVectorView.D, 2, False),
                (MprojVectorView.Q, 4, True),
            ],
        )
        self.assertEqual(host[3], int.from_bytes(image[20:24], "little"))
        self.assertEqual(host[7], int.from_bytes(image[16:24], "little"))
        self.assertEqual(host[9], int.from_bytes(image[64:80], "little"))
        changed = list(host)
        changed[3] = 0xAABBCCDD
        changed[7] = 0
        changed[9] = int.from_bytes(b"Q" * 16, "little")
        captured = profile.capture_vectors(image, changed)
        self.assertEqual(captured[20:24], bytes.fromhex("ddccbbaa"))
        self.assertEqual(captured[16:20], image[16:20])
        self.assertEqual(captured[64:80], b"Q" * 16)

    def test_real_binding_corpora_decode_round_trip_and_match_spill_offsets(self) -> None:
        if not all(path.is_file() for path in REAL_CACHES):
            self.skipTest("retained FMOD and MBExp Mproj caches are unavailable")
        observed_views: set[MprojVectorView] = set()
        observed_mnemonics: set[str] = set()
        evidence_count = 0
        for cache_path in REAL_CACHES:
            cache = parse_mproj_cache(cache_path)
            profiles = decode_all_mproj_binding_profiles(cache.binding_profiles)
            manifest = binding_decoder_manifest(profiles)
            raw_hashes = [
                hashlib.sha256(profile.raw).hexdigest()
                for profile in cache.binding_profiles
            ]

            self.assertEqual(len(profiles), len(cache.binding_profiles))
            self.assertEqual(
                manifest["ordered_raw_profile_sha256s_digest"],
                stable_digest(raw_hashes),
            )
            for profile, raw_hash in zip(profiles, raw_hashes):
                self.assertEqual(profile.raw_sha256, raw_hash)
                written: list[tuple[int, int]] = []
                for binding in profile.vector_bindings:
                    observed_views.add(binding.guest_view)
                    if not binding.dirty:
                        continue
                    interval = (
                        binding.guest_byte_offset,
                        binding.guest_byte_offset + binding.byte_size,
                    )
                    self.assertTrue(
                        all(
                            interval[1] <= left or right <= interval[0]
                            for left, right in written
                        )
                    )
                    written.append(interval)
                image = bytes(
                    ((position * 131 + profile.index * 17) & 0xFF)
                    for position in range(256)
                )
                self.assertEqual(
                    profile.capture_vectors(
                        image, profile.materialize_vectors(image)
                    ),
                    image,
                )

            evidence = collect_mproj_binding_offset_evidence(cache)
            evidence_count += len(evidence)
            observed_mnemonics.update(item.mnemonic for item in evidence)
            for item in evidence:
                self.assertEqual(item.observed_byte_offset, item.expected_byte_offset)
                self.assertEqual(
                    item.expected_byte_offset,
                    item.guest_index * item.byte_size,
                )

        self.assertEqual(observed_views, set(MprojVectorView))
        self.assertGreater(evidence_count, 10_000)
        self.assertGreaterEqual(len(observed_mnemonics), 3)

    def test_fault_metadata_decoder_and_real_owner_stream_accounting(self) -> None:
        events = decode_mproj_metadata_stream(
            bytes.fromhex("c58280c1878c488100"),
            initial_cache_instruction_offset=92,
            initial_guest_pc=0x11A30,
            initial_state_code=1,
            initial_state_aux=0,
            initial_return_state=bytes(34),
        )
        self.assertEqual(
            [(item.kind, item.cache_instruction_offset, item.guest_pc) for item in events],
            [
                ("fault_point", 100, 0x11A30),
                ("fault_point", 128, 0x11A3C),
                ("restart_sequence", 132, 0x11A3C),
            ],
        )
        self.assertEqual(events[-1].restart_sequence_length, 32)
        with self.assertRaisesRegex(MprojCacheError, "terminator|TRAILING"):
            decode_mproj_metadata_stream(
                b"\0\0",
                initial_cache_instruction_offset=0,
                initial_guest_pc=0,
                initial_state_code=0,
                initial_state_aux=0,
                initial_return_state=bytes(34),
            )

        if not all(path.is_file() for path in (*REAL_CACHES, *REAL_SOURCES)):
            self.skipTest("retained FMOD and MBExp Mproj corpora are unavailable")
        expected = ((16_782, 9_105, 64_960), (48_358, 18_220, 233_101))
        for source, cache_path, counts in zip(REAL_SOURCES, REAL_CACHES, expected):
            evidence = analyze_mproj_fault_metadata(
                cache=parse_mproj_cache(cache_path), source_path=source
            )
            self.assertEqual(len(evidence.records), counts[0])
            self.assertEqual(evidence.report["metadata_owner_streams"], counts[1])
            self.assertEqual(evidence.report["event_counts"]["fault_point"], counts[2])
            self.assertTrue(evidence.report["all_active_fragments_accounted"])
            self.assertTrue(
                evidence.report["policy"][
                    "guest_pcs_are_executable_source_addresses"
                ]
            )

    def test_future_prefers_exact_cached_fragment(self) -> None:
        dispatcher = MprojDispatcher(
            cache=_cache(), source_sha256="b" * 64, runtime_sha256="c" * 64
        )
        future = MprojDispatchKey(0x2000, MprojIsaState.ARM, 0)
        target = MprojDispatchKey(0x1000, MprojIsaState.THUMB, 1)

        result = dispatcher.resolve_future(future_key=future, target_key=target)

        self.assertEqual(result.resolution_path, "existing_cached_fragment")
        self.assertEqual(result.target.fragment_index, 1)
        self.assertFalse(result.target.as_record()["contains_native_address"])

    def test_future_fallback_is_identity_bound_and_cached(self) -> None:
        dispatcher = MprojDispatcher(
            cache=_cache(), source_sha256="b" * 64, runtime_sha256="c" * 64
        )
        future = MprojDispatchKey(0x2000, MprojIsaState.ARM, 0)
        target = MprojDispatchKey(0x3000, MprojIsaState.ARM, 0)
        calls = 0

        def fallback(request):
            nonlocal calls
            calls += 1
            return MprojFallbackTarget(
                request_id=request.request_id,
                key=request.target_key,
                execution_kind=MprojExecutionKind.EMULATOR,
                artifact_sha256="d" * 64,
                code_offset=4,
                code_size=8,
                code_sha256="e" * 64,
                evidence_tier="E1",
                validation_id="f" * 64,
            )

        first = dispatcher.resolve_future(
            future_key=future, target_key=target, fallback=fallback
        )
        second = dispatcher.resolve_future(
            future_key=future, target_key=target, fallback=fallback
        )

        self.assertEqual(calls, 1)
        self.assertEqual(first.resolution_path, "emulator_fallback")
        self.assertEqual(second.resolution_path, "dynamic_identity_cache")
        self.assertTrue(second.dynamic_cache_hit)
        self.assertEqual(dispatcher.manifest()["dynamic_targets"], 1)

    def test_future_rejects_unbound_fallback_result(self) -> None:
        dispatcher = MprojDispatcher(
            cache=_cache(), source_sha256="b" * 64, runtime_sha256="c" * 64
        )
        future = MprojDispatchKey(0x2000, MprojIsaState.ARM, 0)
        target = MprojDispatchKey(0x3000, MprojIsaState.ARM, 0)

        def fallback(request):
            return MprojFallbackTarget(
                request_id="0" * 64,
                key=request.target_key,
                execution_kind=MprojExecutionKind.TRANSLATOR,
                artifact_sha256="d" * 64,
                code_offset=0,
                code_size=4,
                code_sha256="e" * 64,
                evidence_tier="E2",
                validation_id="f" * 64,
            )

        with self.assertRaisesRegex(MprojDispatchError, "not bound"):
            dispatcher.resolve_future(
                future_key=future, target_key=target, fallback=fallback
            )

    def test_runtime_boundary_state_is_hash_bound_to_dispatch(self) -> None:
        dispatcher = MprojDispatcher(
            cache=_cache(), source_sha256="b" * 64, runtime_sha256="c" * 64
        )
        key = MprojDispatchKey(0x1000, MprojIsaState.ARM, 0)
        registers = [0] * 15
        registers[13] = 0x8000
        state = MprojBoundaryState(
            key=key,
            gpr_r0_r14=tuple(registers),
            cpsr=0,
            fpscr=0,
            vector_registers_sha256="1" * 64,
            guest_stack=MprojGuestStack(0x8000, 0x7000, 0x9000),
            ras=(),
            memory=(MprojMemoryRegionState(0x7000, 0x2000, "rw", "2" * 64),),
            thread=MprojThreadState("thread-0", 0, 0x1234, 0),
        )
        contract = MprojRuntimeStateContract(dispatcher)

        ticket = contract.enter(target=dispatcher.require(key), state=state)
        transition = contract.exit(
            ticket=ticket,
            state=state,
            reason=MprojExitReason.SYSCALL,
            next_key=key,
        )

        self.assertEqual(transition.entry_state_id, state.state_id)
        self.assertEqual(transition.exit_state_id, state.state_id)
        self.assertEqual(len(transition.transition_id), 64)
        self.assertTrue(contract.manifest()["implementation_status"]["boundary_schema_enforced"])

    def test_runtime_boundary_rejects_cpsr_state_disagreement(self) -> None:
        key = MprojDispatchKey(0x1000, MprojIsaState.ARM, 0)
        registers = [0] * 15
        registers[13] = 0x8000
        with self.assertRaisesRegex(MprojDispatchError, "CPSR T bit"):
            MprojBoundaryState(
                key=key,
                gpr_r0_r14=tuple(registers),
                cpsr=1 << 5,
                fpscr=0,
                vector_registers_sha256="1" * 64,
                guest_stack=MprojGuestStack(0x8000, 0x7000, 0x9000),
                ras=(),
                memory=(),
                thread=MprojThreadState("thread-0", 0, 0, 0),
            )

    def test_boundary_differential_passes_exact_state_and_detects_mutation(self) -> None:
        dispatcher = MprojDispatcher(
            cache=_cache(), source_sha256="b" * 64, runtime_sha256="c" * 64
        )
        state = self._boundary_state()
        target = dispatcher.require(state.key)
        harness = MprojDifferentialHarness(MprojRuntimeStateContract(dispatcher))
        case = harness.make_case(
            target=target,
            initial_state=state,
            source_end_guest_pc=0x1004,
            deterministic_seed=17,
            expected_exit_reasons=(MprojExitReason.RETURN,),
        )

        def observation(architecture, exit_state):
            return MprojDifferentialObservation(
                case_id=case.case_id,
                architecture=architecture,
                artifact_sha256=(
                    dispatcher.source_sha256
                    if architecture is MprojDifferentialArchitecture.ARM32_SOURCE
                    else dispatcher.cache.sha256
                ),
                backend_name="fixture-emulator",
                backend_sha256="3" * 64,
                deterministic_seed=17,
                initial_state_id=state.state_id,
                target_validation_id=target.validation_id,
                executed=True,
                exit_reason=MprojExitReason.RETURN,
                next_key=exit_state.key,
                boundary_projection_id="5" * 64,
                exit_state=exit_state,
                trace_sha256="4" * 64,
                fault=None,
            )

        source = observation(MprojDifferentialArchitecture.ARM32_SOURCE, state)
        matched = observation(MprojDifferentialArchitecture.AARCH64_CACHE, state)
        mutated = observation(
            MprojDifferentialArchitecture.AARCH64_CACHE,
            self._boundary_state(r0=1),
        )

        passed = harness.compare(case=case, source=source, cache=matched)
        failed = harness.compare(case=case, source=source, cache=mutated)

        self.assertTrue(passed.passed)
        self.assertEqual(passed.as_record()["case_evidence_tier"], "E3")
        self.assertFalse(failed.passed)
        self.assertEqual(failed.mismatches[0].code, "MPROJ_DIFF_GPR_R0")
        minimized = minimize_mproj_differential_failure(
            result=failed, source=source, cache=mutated
        )
        self.assertEqual(
            [item["register"] for item in minimized["changed_registers"]],
            ["r0"],
        )
        self.assertEqual(minimized["unchanged_registers_removed"], 14)
        self.assertEqual(boundary_state_from_record(state.as_record()), state)
        self.assertTrue(
            harness.manifest()["implementation_status"]["arm_emulator_runner"]
        )

    def test_real_unicorn_arm_thumb_and_cached_aarch64_boundaries(self) -> None:
        scenarios = (
            {
                "thumb": False,
                "source_code": None,
                "native_code": bytes.fromhex("00040011c0035fd6"),
                "guest_id": 0,
                "r0": 41,
                "expected_r0": 42,
                "source_end": 8,
                "guest_lr": 0x2000,
            },
            {
                "thumb": True,
                "source_code": bytes.fromhex("00bf7047"),
                "native_code": bytes.fromhex("0000002ac0035fd6"),
                "guest_id": 1,
                "r0": 41,
                "expected_r0": 41,
                "source_end": 4,
                "guest_lr": 0x2001,
            },
        )
        for scenario in scenarios:
            with self.subTest(thumb=scenario["thumb"]), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                source = root / "source.o"
                cache_path = root / "source.mproj"
                write_arm_elf(
                    source,
                    text=scenario["source_code"],
                    thumb=bool(scenario["thumb"]),
                )
                _write_portable_cache(
                    cache_path,
                    source,
                    native_code=scenario["native_code"],
                    guest_id=int(scenario["guest_id"]),
                )
                cache = parse_mproj_cache(cache_path)
                raw_profile = bytearray(48)
                raw_profile[32:36] = (1).to_bytes(4, "little")
                cache = replace(
                    cache,
                    binding_profiles=(MprojBindingProfile(bytes(raw_profile)),),
                )
                runner = MprojUnicornBoundaryRunner(
                    cache=cache,
                    source_path=source,
                    runtime_sha256="c" * 64,
                )
                key = MprojDispatchKey.from_guest_id(
                    int(scenario["guest_id"]), 0
                )
                state = self._concrete_state(
                    key,
                    r0=int(scenario["r0"]),
                    guest_lr=int(scenario["guest_lr"]),
                )
                target = runner.dispatcher.require(key)
                cache_run = runner.run_cache(target=target, state=state)
                source_run = runner.run_arm(
                    target=target,
                    state=state,
                    boundary_projection=cache_run.boundary_projection,
                )
                harness = MprojDifferentialHarness(
                    MprojRuntimeStateContract(runner.dispatcher)
                )
                case = harness.make_case(
                    target=target,
                    initial_state=state.boundary,
                    source_end_guest_pc=int(scenario["source_end"]),
                    deterministic_seed=23,
                    expected_exit_reasons=(MprojExitReason.RETURN,),
                )
                result = harness.compare(
                    case=case,
                    source=observation_from_emulator_run(
                        case=case,
                        run=source_run,
                        source_sha256=runner.source_sha256,
                        cache_sha256=cache.sha256,
                    ),
                    cache=observation_from_emulator_run(
                        case=case,
                        run=cache_run,
                        source_sha256=runner.source_sha256,
                        cache_sha256=cache.sha256,
                    ),
                )

                self.assertTrue(result.passed, result.mismatches)
                self.assertEqual(
                    source_run.final_state.boundary.gpr_r0_r14[0],
                    scenario["expected_r0"],
                )
                self.assertEqual(source_run.next_key, cache_run.next_key)
                self.assertEqual(
                    runner.backend["shared_library"]["sha256"],
                    sha256_file(Path(runner.backend["shared_library"]["path"])),
                )

    def test_generated_campaign_requires_both_paths_and_replays_deterministically(
        self,
    ) -> None:
        source_code = bytes.fromhex("000050e3010080121eff2fe1")
        cache_code = bytes.fromhex("1f0000714000005400040011c0035fd6")
        recipes = (
            MprojGeneratedStateRecipe(
                0,
                101,
                "test:zero",
                "zero",
                "none",
                0,
                0,
                "lane",
                "incrementing",
            ),
            MprojGeneratedStateRecipe(
                1,
                202,
                "test:one",
                "one",
                "none",
                0,
                0,
                "lane",
                "incrementing",
            ),
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "conditional.o"
            cache_path = root / "conditional.mproj"
            write_arm_elf(source, text=source_code)
            _write_portable_cache(cache_path, source, native_code=cache_code)
            parsed = parse_mproj_cache(cache_path)
            raw_profile = bytearray(48)
            raw_profile[32:36] = (1).to_bytes(4, "little")
            fragment = replace(parsed.fragments[0], code=cache_code)
            cache = replace(
                parsed,
                fragments=(fragment,),
                binding_profiles=(MprojBindingProfile(bytes(raw_profile)),),
                code_size=4 + len(cache_code),
                code_image_size=4 + len(cache_code),
                code=bytes(4) + cache_code,
                code_image=bytes(4) + cache_code,
            )
            graph = build_mproj_fragment_graph(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
                baseline_id="d" * 64,
            )
            closure = analyze_mproj_static_closure(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
                graph_report=graph.report,
                graph_records=(item.as_record() for item in graph.records),
            )
            runner = MprojUnicornBoundaryRunner(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
            )

            progress = []
            first = run_mproj_differential_campaign(
                runner=runner,
                static_closure_report=closure.report,
                static_closure_records=(
                    item.as_record() for item in closure.decisions
                ),
                master_seed=77,
                recipes=recipes,
                progress_callback=progress.append,
            )
            second = run_mproj_differential_campaign(
                runner=runner,
                static_closure_report=closure.report,
                static_closure_records=(
                    item.as_record() for item in closure.decisions
                ),
                master_seed=77,
                recipes=recipes,
            )
            incomplete = run_mproj_differential_campaign(
                runner=runner,
                static_closure_report=closure.report,
                static_closure_records=(
                    item.as_record() for item in closure.decisions
                ),
                master_seed=77,
                recipes=recipes[:1],
            )
            merged = merge_mproj_differential_campaigns(
                ((first.report, first.promotions),)
            )
            packets, rejected = scan_elf(source)
            coverage, _ = measure_mproj_source_coverage(
                cache=cache,
                source_path=source,
                graph_report=graph.report,
                graph_records=(item.as_record() for item in graph.records),
                packets=packets,
                static_closure_report=closure.report,
                static_closure_records=(
                    item.as_record() for item in closure.decisions
                ),
                e3_campaign_report=merged.report,
                e3_promotion_records=merged.promotions,
            )
            stale_body = {
                **{
                    key: value
                    for key, value in first.report.items()
                    if key != "report_id"
                },
                "backend_id": "e" * 64,
            }
            stale_report = {
                **stale_body,
                "report_id": stable_digest(stale_body),
            }
            with self.assertRaisesRegex(MprojCacheError, "campaign|stale"):
                measure_mproj_source_coverage(
                    cache=cache,
                    source_path=source,
                    graph_report=graph.report,
                    graph_records=(item.as_record() for item in graph.records),
                    packets=packets,
                    static_closure_report=closure.report,
                    static_closure_records=(
                        item.as_record() for item in closure.decisions
                    ),
                    e3_campaign_report=stale_report,
                    e3_promotion_records=first.promotions,
                )
            stale_planning_body = {
                **{
                    key: value
                    for key, value in first.report.items()
                    if key != "report_id"
                },
                "fault_scenario_planning_failures": [
                    {
                        "record_index": 0,
                        "decision_id": "0" * 64,
                        "reason": "mutated planning result",
                    }
                ],
            }
            stale_planning_report = {
                **stale_planning_body,
                "report_id": stable_digest(stale_planning_body),
            }
            with self.assertRaisesRegex(MprojCacheError, "campaign contract"):
                measure_mproj_source_coverage(
                    cache=cache,
                    source_path=source,
                    graph_report=graph.report,
                    graph_records=(item.as_record() for item in graph.records),
                    packets=packets,
                    static_closure_report=closure.report,
                    static_closure_records=(
                        item.as_record() for item in closure.decisions
                    ),
                    e3_campaign_report=stale_planning_report,
                    e3_promotion_records=first.promotions,
                )

        promotion = first.promotions[0]
        self.assertTrue(promotion["promoted"])
        self.assertEqual(len(promotion["required_outcome_ids"]), 2)
        self.assertEqual(
            promotion["required_outcome_ids"], promotion["visited_outcome_ids"]
        )
        self.assertTrue(promotion["mutation_proof"]["all_mutations_detected"])
        self.assertEqual(rejected, [])
        self.assertEqual(
            coverage["certainty_cumulative"]["E3_or_stronger_instructions"],
            coverage["denominator"]["instructions"],
        )
        self.assertEqual(
            coverage["exact_instruction_status"]["E3"],
            coverage["denominator"]["instructions"],
        )
        self.assertFalse(incomplete.promotions[0]["promoted"])
        self.assertEqual(
            incomplete.promotions[0]["reason_code"],
            "MPROJ_E3_REQUIRED_PATH_OUTCOME_UNVISITED",
        )
        self.assertEqual(first.report, second.report)
        self.assertEqual(progress[0]["actual_percent"], 0.0)
        self.assertEqual(progress[0]["phase"], "planning_fault_scenarios")
        self.assertEqual(progress[-1]["actual_percent"], 100.0)
        self.assertEqual(progress[-1]["phase"], "finalizing")
        self.assertEqual(progress[-1]["completed_fragment_records"], 1)
        self.assertEqual(first.cases, second.cases)
        self.assertEqual(first.observations, second.observations)
        self.assertEqual(first.results, second.results)
        self.assertEqual(merged.report["shard_campaigns"], 1)
        self.assertEqual(merged.report["e3_fragment_records"], 1)
        with self.assertRaisesRegex(MprojCacheError, "duplicate"):
            merge_mproj_differential_campaigns(
                (
                    (first.report, first.promotions),
                    (first.report, first.promotions),
                )
            )
        self.assertEqual(
            mproj_state_recipe_from_record(recipes[0].as_record()), recipes[0]
        )
        stale = {**recipes[0].as_record(), "seed": 303}
        with self.assertRaisesRegex(MprojCacheError, "stale"):
            mproj_state_recipe_from_record(stale)
        generated = generate_mproj_state_recipes(9)
        by_family = {item.family: item for item in generated}
        self.assertEqual({item.nzcv for item in generated}, set(range(16)))
        self.assertTrue(
            _VECTOR_PATTERNS_FOR_TEST
            <= {item.vector_pattern for item in generated}
        )
        self.assertEqual(len(generated), len(by_family))
        self.assertTrue(
            {
                "atomic:monitor_success",
                "atomic:monitor_failure",
                "atomic:rmw",
            }
            <= by_family.keys()
        )
        packed = materialize_mproj_generated_state(
            key=MprojDispatchKey(0, MprojIsaState.ARM, 0),
            recipe=by_family["path:packed_high_16_selector_5"],
        )
        self.assertEqual(packed.boundary.gpr_r0_r14[2:4], (0x0010_0000, 5))
        memory = materialize_mproj_generated_state(
            key=MprojDispatchKey(0, MprojIsaState.ARM, 0),
            recipe=by_family["path:bounded_table_byte_9"],
        )
        self.assertEqual(memory.boundary.gpr_r0_r14[1:3], (0, GUEST_DATA_BASE))
        self.assertEqual(memory.memory[0].data[:4], b"\x09" * 4)
        writable = materialize_mproj_generated_state(
            key=MprojDispatchKey(0, MprojIsaState.ARM, 0),
            recipe=by_family["path:writable_global_object"],
        )
        self.assertEqual(
            by_family["path:writable_global_object"].elf_memory_pattern,
            "bss_pointer_roots_to_guest_data",
        )
        self.assertEqual(writable.memory[0].data[0x0BC8], 9)
        self.assertEqual(
            writable.memory[0].data[0xC288:0xC28C],
            (1).to_bytes(4, "little"),
        )

    def test_campaign_progress_emits_every_ten_percent_checkpoint(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "progress.o"
            cache_path = root / "progress.mproj"
            write_arm_elf(source)
            _write_portable_cache(cache_path, source)
            parsed = parse_mproj_cache(cache_path)
            raw_profile = bytearray(48)
            raw_profile[32:36] = (1).to_bytes(4, "little")
            native_return = bytes.fromhex("c0035fd6")
            fragments = tuple(
                replace(
                    parsed.fragments[0],
                    bindings_index=index,
                    code_offset_instructions=index + 1,
                    code=native_return,
                )
                for index in range(10)
            )
            image = bytes(4) + native_return * len(fragments)
            cache = replace(
                parsed,
                fragment_hash_slots=tuple(range(len(fragments))),
                fragments=fragments,
                futures=(),
                binding_profiles=tuple(
                    MprojBindingProfile(bytes(raw_profile))
                    for _ in fragments
                ),
                code_size=len(image),
                code_image_size=len(image),
                code=image,
                code_image=image,
            )
            graph = build_mproj_fragment_graph(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
                baseline_id="d" * 64,
            )
            closure = analyze_mproj_static_closure(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
                graph_report=graph.report,
                graph_records=(item.as_record() for item in graph.records),
            )
            runner = MprojUnicornBoundaryRunner(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
            )
            progress = []

            run_mproj_differential_campaign(
                runner=runner,
                static_closure_report=closure.report,
                static_closure_records=(
                    item.as_record() for item in closure.decisions
                ),
                master_seed=99,
                recipes=generate_mproj_state_recipes(99)[:1],
                fragment_indices=range(10),
                progress_callback=progress.append,
            )

        running = [
            update["actual_percent"]
            for update in progress
            if update["phase"] == "running"
        ]
        self.assertEqual(running, [float(value) for value in range(0, 101, 10)])
        self.assertEqual(progress[-1]["phase"], "finalizing")
        self.assertEqual(progress[-1]["actual_percent"], 100.0)
        self.assertEqual(progress[-1]["completed_fragment_records"], 10)

        timed = _timed_progress_update(
            {
                "phase": "running",
                "completed_fragment_records": 2,
                "total_fragment_records": 10,
                "actual_percent": 20.0,
            },
            elapsed_seconds=104.0,
            phase_elapsed_seconds=4.0,
            phase_start_completed=0,
        )
        self.assertEqual(timed["elapsed_seconds"], 104.0)
        self.assertEqual(timed["phase_elapsed_seconds"], 4.0)
        self.assertEqual(timed["fragments_per_second"], 0.5)
        self.assertEqual(timed["estimated_remaining_seconds"], 16.0)
        complete = _timed_progress_update(
            {
                "phase": "complete",
                "completed_fragment_records": 10,
                "total_fragment_records": 10,
                "actual_percent": 100.0,
            },
            elapsed_seconds=5.0,
            phase_elapsed_seconds=5.0,
            phase_start_completed=0,
        )
        self.assertEqual(complete["estimated_remaining_seconds"], 0.0)

    def test_unicorn_cross_fragment_alternate_binding_and_typed_exits(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "cross.o"
            cache_path = root / "cross.mproj"
            write_arm_elf(source)
            _write_portable_cache(cache_path, source)
            parsed = parse_mproj_cache(cache_path)
            raw = bytearray(48)
            raw[32:36] = (1).to_bytes(4, "little")
            profiles = (
                MprojBindingProfile(bytes(raw)),
                MprojBindingProfile(bytes(raw)),
            )
            add_and_branch = bytes.fromhex("0004001101000014")
            native_return = bytes.fromhex("c0035fd6")
            first_fragment = replace(
                parsed.fragments[0],
                bindings_index=0,
                code_offset_instructions=1,
                code=add_and_branch,
            )
            second_fragment = replace(
                parsed.fragments[0],
                guest_id=4,
                bindings_index=1,
                prefix_len_instructions=0,
                code_offset_instructions=3,
                code=native_return,
            )
            image = bytes(4) + add_and_branch + native_return
            cache = replace(
                parsed,
                fragment_hash_slots=(0, 1),
                fragments=(first_fragment, second_fragment),
                futures=(),
                binding_profiles=profiles,
                code_size=len(image),
                code_image_size=len(image),
                code=image,
                code_image=image,
            )
            runner = MprojUnicornBoundaryRunner(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
            )
            key = MprojDispatchKey(0, MprojIsaState.ARM, 0)
            state = self._concrete_state(key, r0=41, guest_lr=0x2000)
            target = runner.dispatcher.require(key)
            cache_run = runner.run_cache(target=target, state=state)
            unit = _verification_unit(
                source_pc=0,
                cache_start=first_fragment.code_offset_instructions * 4,
                exit_pc=4,
                cache_sha256=runner.cache.sha256,
                source_sha256=runner.source_sha256,
                runtime_sha256=runner.runtime_sha256,
                owner_fragment_index=0,
                exit_bindings_index=1,
                cache_size=len(first_fragment.code),
                cache_exit_offset=(
                    second_fragment.code_offset_instructions * 4
                ),
            )
            exit_automaton = MprojPairedExitAutomaton(unit)
            unit_execution = run_mproj_verification_unit_case(
                runner=runner,
                unit=unit,
                state=state,
                deterministic_seed=71,
            )
            automaton_cache_run = runner.run_cache(
                target=target,
                state=state,
                paired_exit_automaton=exit_automaton,
            )
            automaton_source_run = runner.run_arm(
                target=target,
                state=state,
                paired_exit_automaton=exit_automaton,
            )
            paired_exit_result = exit_automaton.compare(
                cache_token=exit_automaton.token_from_id(
                    automaton_cache_run.typed_exit["paired_exit_token_id"]
                ),
                source_token=exit_automaton.token_from_id(
                    automaton_source_run.typed_exit["paired_exit_token_id"]
                ),
            )
            projected_automaton_source_run = (
                runner.project_independently_paired_source_run(
                    target=target,
                    initial=state,
                    cache_run=automaton_cache_run,
                    source_run=automaton_source_run,
                    paired_exit_result=paired_exit_result,
                )
            )
            automaton_harness = MprojDifferentialHarness(
                MprojRuntimeStateContract(runner.dispatcher)
            )
            automaton_case = automaton_harness.make_case(
                target=target,
                initial_state=state.boundary,
                source_end_guest_pc=4,
                deterministic_seed=71,
                expected_exit_reasons=(MprojExitReason.FRAGMENT_EXIT,),
            )
            automaton_result = automaton_harness.compare(
                case=automaton_case,
                source=observation_from_emulator_run(
                    case=automaton_case,
                    run=projected_automaton_source_run,
                    source_sha256=runner.source_sha256,
                    cache_sha256=runner.cache.sha256,
                ),
                cache=observation_from_emulator_run(
                    case=automaton_case,
                    run=automaton_cache_run,
                    source_sha256=runner.source_sha256,
                    cache_sha256=runner.cache.sha256,
                ),
                paired_exit_result=paired_exit_result,
            )
            stale_projection_run = runner.run_arm(
                target=target,
                state=state,
                stop_guest_pcs=frozenset({4}),
                exit_bindings_index=1,
                boundary_projection=replace(
                    cache_run.boundary_projection,
                    next_key=key,
                ),
            )
            source_run = runner.run_arm(
                target=target,
                state=state,
                stop_guest_pcs=frozenset({4}),
                exit_bindings_index=1,
            )
            same_pc_source_run = runner.run_arm(
                target=target,
                state=state,
                stop_guest_pcs=frozenset({0}),
                exit_bindings_index=1,
            )

            future_fragment_code = bytes.fromhex(
                "000400118f00805201000014"
            )
            future_image = bytes(4) + future_fragment_code + native_return
            future_cache = replace(
                cache,
                fragment_hash_slots=(0,),
                fragments=(replace(first_fragment, code=future_fragment_code),),
                futures=(MprojFuture(4, 1, 4),),
                code_size=len(future_image),
                code_image_size=len(future_image),
                code=future_image,
                code_image=future_image,
            )
            future_runner = MprojUnicornBoundaryRunner(
                cache=future_cache,
                source_path=source,
                runtime_sha256="c" * 64,
            )
            future_run = future_runner.run_cache(
                target=future_runner.dispatcher.require(key), state=state
            )
            future_requirement = {
                "edge_id": "e" * 64,
                "instruction_offset": 8,
                "target_code_offset": 16,
                "target_code_sha256": hashlib.sha256(native_return).hexdigest(),
                "target_future_index": 0,
                "target_kind": "validated_future_entry",
            }
            typed_future_run = future_runner.run_cache(
                target=future_runner.dispatcher.require(key),
                state=state,
                typed_boundary_requirements=(future_requirement,),
            )
            typed_future_source = future_runner.run_arm(
                target=future_runner.dispatcher.require(key),
                state=state,
                stop_guest_pcs=frozenset({4}),
                exit_bindings_index=1,
                typed_boundary=typed_future_run.typed_exit,
            )
            future_manifest = future_runner.future_resolver_manifest()
            future_key = MprojDispatchKey(4, MprojIsaState.ARM, 1)
            fallback_target = future_runner.source_fallback_target(future_key)
            fallback_state = self._concrete_state(
                future_key, r0=7, guest_lr=0x2000
            )
            fallback_run = future_runner.run_arm(
                target=fallback_target, state=fallback_state
            )
            future_graph = build_mproj_fragment_graph(
                cache=future_cache,
                source_path=source,
                runtime_sha256="c" * 64,
                baseline_id="d" * 64,
            )
            future_closure = analyze_mproj_static_closure(
                cache=future_cache,
                source_path=source,
                runtime_sha256="c" * 64,
                graph_report=future_graph.report,
                graph_records=(
                    item.as_record() for item in future_graph.records
                ),
                future_resolver_manifest=future_manifest,
            )

            runtime_branch = bytes.fromhex("ffffff17")
            runtime_image = bytes(4) + runtime_branch
            runtime_cache = replace(
                parsed,
                fragments=(replace(first_fragment, code=runtime_branch),),
                fragment_hash_slots=(0,),
                futures=(),
                binding_profiles=(profiles[0],),
                code_size=len(runtime_image),
                code_image_size=len(runtime_image),
                code=runtime_image,
                code_image=runtime_image,
            )
            runtime_runner = MprojUnicornBoundaryRunner(
                cache=runtime_cache,
                source_path=source,
                runtime_sha256="c" * 64,
            )
            runtime_run = runtime_runner.run_cache(
                target=runtime_runner.dispatcher.require(key), state=state
            )
            runtime_requirement = {
                "edge_id": "f" * 64,
                "instruction_offset": 0,
                "target_code_offset": 0,
                "target_code_sha256": hashlib.sha256(bytes(4)).hexdigest(),
                "target_kind": "validated_runtime_prefix_boundary",
            }
            typed_runtime_run = runtime_runner.run_cache(
                target=runtime_runner.dispatcher.require(key),
                state=state,
                typed_boundary_requirements=(runtime_requirement,),
            )
            with self.assertRaisesRegex(MprojCacheError, "target code differs"):
                runtime_runner.run_cache(
                    target=runtime_runner.dispatcher.require(key),
                    state=state,
                    typed_boundary_requirements=(
                        {**runtime_requirement, "target_code_sha256": "0" * 64},
                    ),
                )

            helper_branch = bytes.fromhex("01000014")
            helper_entry = bytes.fromhex("1f2003d5")
            helper_image = bytes(4) + helper_branch + helper_entry
            helper_cache = replace(
                parsed,
                fragments=(replace(first_fragment, code=helper_branch),),
                fragment_hash_slots=(0,),
                futures=(),
                binding_profiles=(profiles[0],),
                code_size=len(helper_image),
                code_image_size=len(helper_image),
                code=helper_image,
                code_image=helper_image,
            )
            helper_runner = MprojUnicornBoundaryRunner(
                cache=helper_cache,
                source_path=source,
                runtime_sha256="c" * 64,
            )
            helper_requirement = {
                "edge_id": "a" * 64,
                "instruction_offset": 0,
                "target_code_offset": 8,
                "target_code_sha256": hashlib.sha256(helper_entry).hexdigest(),
                "target_kind": "declared_cache_runtime_helper",
            }
            typed_helper_run = helper_runner.run_cache(
                target=helper_runner.dispatcher.require(key),
                state=state,
                typed_boundary_requirements=(helper_requirement,),
            )
            typed_helper_source = helper_runner.run_arm(
                target=helper_runner.dispatcher.require(key),
                state=state,
                stop_guest_pcs=frozenset({0}),
                exit_bindings_index=0,
                boundary_projection=typed_helper_run.boundary_projection,
                typed_boundary=typed_helper_run.typed_exit,
            )

        self.assertEqual(cache_run.exit_reason, MprojExitReason.FRAGMENT_EXIT)
        self.assertTrue(paired_exit_result.matched)
        self.assertTrue(automaton_result.passed)
        self.assertTrue(unit_execution.differential_result.passed)
        self.assertEqual(unit_execution.as_record()["status"], "passed")
        self.assertTrue(
            stale_projection_run.typed_exit["independent_source_projection"]
        )
        self.assertEqual(cache_run.next_key, MprojDispatchKey(4, MprojIsaState.ARM, 1))
        self.assertEqual(cache_run.final_state.boundary, source_run.final_state.boundary)
        self.assertEqual(cache_run.final_state.boundary.gpr_r0_r14[0], 42)
        self.assertEqual(same_pc_source_run.instruction_count, 0)
        self.assertEqual(
            same_pc_source_run.next_key,
            MprojDispatchKey(0, MprojIsaState.ARM, 1),
        )
        self.assertEqual(
            same_pc_source_run.exit_reason,
            MprojExitReason.FRAGMENT_EXIT,
        )
        self.assertEqual(future_run.exit_reason, MprojExitReason.FUTURE)
        self.assertEqual(future_run.typed_exit["future_index"], 0)
        self.assertEqual(future_manifest["resolved_future_indices"], [0])
        self.assertEqual(future_manifest["rejected_futures"], [])
        self.assertEqual(fallback_target.execution_kind, MprojExecutionKind.EMULATOR)
        self.assertEqual(fallback_run.exit_reason, MprojExitReason.RETURN)
        self.assertEqual(future_closure.report["e2_records"], 2)
        self.assertEqual(
            typed_future_run.typed_exit["exit_kind"],
            "validated_future_entry",
        )
        self.assertEqual(typed_future_source.exit_reason, MprojExitReason.FUTURE)
        self.assertEqual(
            typed_future_source.typed_exit["boundary_id"],
            typed_future_run.typed_exit["boundary_id"],
        )
        self.assertEqual(runtime_run.exit_reason, MprojExitReason.RUNTIME_HELPER)
        self.assertEqual(runtime_run.typed_exit["kind"], "hash_bound_runtime_boundary")
        self.assertEqual(
            typed_runtime_run.typed_exit["exit_kind"],
            "validated_runtime_prefix_boundary",
        )
        self.assertEqual(
            typed_helper_run.typed_exit["exit_kind"],
            "declared_cache_runtime_helper",
        )
        self.assertEqual(
            typed_helper_run.typed_exit["validation_kind"],
            "exact_hash_bound_helper_entry",
        )
        self.assertEqual(
            typed_helper_source.typed_exit["boundary_id"],
            typed_helper_run.typed_exit["boundary_id"],
        )

    def test_unicorn_bounded_runtime_ras_materialization_and_guards(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "ras.o"
            cache_path = root / "ras.mproj"
            write_arm_elf(source)
            _write_portable_cache(cache_path, source)
            parsed = parse_mproj_cache(cache_path)
            raw_profile = bytearray(48)
            raw_profile[32:36] = (1).to_bytes(4, "little")
            push_code = bytes.fromhex("ae7b81a8c0035fd6")
            push_image = bytes(4) + push_code
            push_cache = replace(
                parsed,
                fragments=(replace(parsed.fragments[0], code=push_code),),
                binding_profiles=(MprojBindingProfile(bytes(raw_profile)),),
                code_size=len(push_image),
                code_image_size=len(push_image),
                code=push_image,
                code_image=push_image,
            )
            push_runner = MprojUnicornBoundaryRunner(
                cache=push_cache,
                source_path=source,
                runtime_sha256="c" * 64,
            )
            key = MprojDispatchKey(0, MprojIsaState.ARM, 0)
            target = push_runner.dispatcher.require(key)
            base = self._concrete_state(key, r0=0, guest_lr=0x2000)
            empty = push_runner.materialize_ras_state(base, depth=0)
            one = push_runner.materialize_ras_state(base, depth=1)
            two = push_runner.materialize_ras_state(base, depth=2)
            empty_run = push_runner.run_cache(target=target, state=empty)
            one_run = push_runner.run_cache(target=target, state=one)
            repeated_empty = push_runner.run_cache(target=target, state=empty)
            overflow = push_runner.run_cache(target=target, state=two)

            pop_code = bytes.fromhex("b07bffa9c0035fd6")
            pop_image = bytes(4) + pop_code
            pop_cache = replace(
                parsed,
                fragments=(replace(parsed.fragments[0], code=pop_code),),
                binding_profiles=(MprojBindingProfile(bytes(raw_profile)),),
                code_size=len(pop_image),
                code_image_size=len(pop_image),
                code=pop_image,
                code_image=pop_image,
            )
            pop_runner = MprojUnicornBoundaryRunner(
                cache=pop_cache,
                source_path=source,
                runtime_sha256="c" * 64,
            )
            pop_target = pop_runner.dispatcher.require(key)
            pop_entry = pop_runner.make_ras_entry(
                pop_target, target_code_offset=8
            )
            pop_one = replace(
                base,
                boundary=replace(base.boundary, ras=(pop_entry,)),
            )
            pop_two = replace(
                base,
                boundary=replace(base.boundary, ras=(pop_entry, pop_entry)),
            )
            underflow = pop_runner.run_cache(target=pop_target, state=base)
            pop_one_run = pop_runner.run_cache(
                target=pop_target, state=pop_one, instruction_limit=1
            )
            pop_two_run = pop_runner.run_cache(
                target=pop_target, state=pop_two, instruction_limit=1
            )
            stale = replace(pop_entry, target_validation_id="0" * 64)
            with self.assertRaisesRegex(MprojCacheError, "entry identity is stale"):
                pop_runner.run_cache(
                    target=pop_target,
                    state=replace(
                        base,
                        boundary=replace(base.boundary, ras=(stale,)),
                    ),
                )

        self.assertEqual(empty_run.typed_exit["ras_entry_depth"], 0)
        self.assertEqual(empty_run.typed_exit["ras_exit_depth"], 1)
        self.assertEqual(one_run.typed_exit["ras_exit_depth"], 2)
        self.assertEqual(empty_run.run_id, repeated_empty.run_id)
        self.assertEqual(overflow.exit_reason, MprojExitReason.BOUNDED_FAULT)
        self.assertEqual(
            overflow.typed_exit["kind"], "bounded_ras_access_rejected"
        )
        self.assertEqual(underflow.exit_reason, MprojExitReason.BOUNDED_FAULT)
        self.assertEqual(pop_one_run.typed_exit["ras_exit_depth"], 0)
        self.assertEqual(pop_two_run.typed_exit["ras_exit_depth"], 1)

    def test_state_bound_return_materializes_exact_pop_slot_and_ras_key(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "return-state.o"
            cache_path = root / "return-state.mproj"
            write_arm_elf(source)
            _write_portable_cache(cache_path, source)
            parsed = parse_mproj_cache(cache_path)
            raw_profile = bytearray(48)
            raw_profile[32:36] = (1).to_bytes(4, "little")
            entry_fragment = replace(
                parsed.fragments[0],
                guest_id=0,
                bindings_index=0,
                code_offset_instructions=1,
                code=bytes.fromhex("c0035fd6"),
            )
            return_fragment = replace(
                parsed.fragments[0],
                guest_id=4,
                bindings_index=1,
                code_offset_instructions=2,
                code=bytes.fromhex("c0035fd6"),
            )
            image = bytes(4) + entry_fragment.code + return_fragment.code
            cache = replace(
                parsed,
                fragment_hash_slots=(0, 1),
                fragments=(entry_fragment, return_fragment),
                futures=(),
                binding_profiles=(
                    MprojBindingProfile(bytes(raw_profile)),
                    MprojBindingProfile(bytes(raw_profile)),
                ),
                code_size=len(image),
                code_image_size=len(image),
                code=image,
                code_image=image,
            )
            runner = MprojUnicornBoundaryRunner(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
            )
            selected = MprojDispatchKey(4, MprojIsaState.ARM, 1)
            shared_source = MprojCutpoint.create(
                side=MprojCutpointSide.SOURCE,
                kind=MprojCutpointKind.FRAGMENT_EXIT,
                key=selected,
                live_state=("pc", "sp", "r0-r14"),
                edge_id="d" * 64,
                boundary_contract_id="e" * 64,
            )
            paired_exits = tuple(
                MprojPairedExit.create(
                    exit_kind=kind,
                    cache_cutpoint=MprojCutpoint.create(
                        side=MprojCutpointSide.CACHE,
                        kind=kind,
                        key=selected,
                        live_state=("pc", "sp", "r0-r14"),
                        edge_id=edge,
                        boundary_contract_id=contract,
                        cache_code_offset=offset,
                    ),
                    source_cutpoints=(shared_source,),
                )
                for kind, edge, contract, offset in (
                    (MprojCutpointKind.NATIVE_RETURN, "a" * 64, "b" * 64, 8),
                    (MprojCutpointKind.RUNTIME_PREFIX, "f" * 64, "1" * 64, 12),
                )
            )
            pop_effects = (
                {
                    "side": "arm32_source",
                    "mnemonic": "add",
                    "register_writes": ("sp",),
                    "operands": (
                        {"type": "register", "name": "sp"},
                        {"type": "register", "name": "sp"},
                        {"type": "immediate", "value": 16},
                    ),
                },
                {
                    "side": "arm32_source",
                    "mnemonic": "vpop",
                    "register_writes": ("sp", "d8", "d9"),
                    "operands": (
                        {"type": "register", "name": "d8"},
                        {"type": "register", "name": "d9"},
                    ),
                },
                {
                    "side": "arm32_source",
                    "mnemonic": "pop",
                    "register_writes": ("r4", "r5", "fp", "pc", "sp"),
                    "operands": tuple(
                        {"type": "register", "name": name}
                        for name in ("r4", "r5", "fp", "pc")
                    ),
                    "control_flow": {
                        "kind": "indirect_return",
                        "mnemonic": "pop",
                        "target_guest_pc": None,
                    },
                },
            )
            unit = SimpleNamespace(
                paired_exits=paired_exits,
                normalized_effects=pop_effects,
            )
            recipe = next(
                item
                for item in generate_mproj_state_recipes(0x4E5334)
                if item.family == "runtime_ras:nonempty"
            )
            state = materialize_mproj_generated_state(
                key=MprojDispatchKey(0, MprojIsaState.ARM, 0), recipe=recipe
            )
            materialized = _materialize_state_bound_return_state(
                runner=runner,
                unit=unit,
                state=state,
                ras_nonempty=True,
            )
            self.assertEqual(_deterministic_guest_sp_delta(pop_effects[:-1]), 32)
            self.assertEqual(materialized.boundary.ras[-1].guest_pc, 4)
            self.assertEqual(materialized.boundary.ras[-1].bindings_index, 1)
            slot_address = state.boundary.gpr_r0_r14[13] + 32 + 12
            stack = next(
                item for item in materialized.memory if item.name == "guest_stack"
            )
            offset = slot_address - stack.start
            self.assertEqual(
                int.from_bytes(stack.data[offset:offset + 4], "little"), 4
            )
            empty = _materialize_state_bound_return_state(
                runner=runner,
                unit=unit,
                state=state,
                ras_nonempty=False,
            )
            self.assertEqual(empty.boundary.ras, ())
            with self.assertRaisesRegex(MprojCacheError, "dynamic SP"):
                _deterministic_guest_sp_delta(
                    (
                        {
                            "mnemonic": "sub",
                            "register_writes": ("sp",),
                            "operands": (
                                {"type": "register", "name": "sp"},
                                {"type": "register", "name": "sp"},
                                {"type": "register", "name": "r0"},
                            ),
                        },
                    )
                )

        obligations = _relevant_state_obligations(
            ({"side": "arm32_source", "mnemonic": "bx"},),
            state_bound_return=True,
        )
        self.assertTrue(
            {"runtime_ras:empty", "runtime_ras:nonempty"}
            <= {item["recipe_family"] for item in obligations}
        )

    def test_unicorn_guest_memory_nzcv_and_fpscr_round_trip(self) -> None:
        source_code = bytes.fromhex("001080e5000051e31eff2fe1")
        cache_code = bytes.fromhex("010000b93f000071c0035fd6")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "memory.o"
            cache_path = root / "memory.mproj"
            write_arm_elf(source, text=source_code)
            _write_portable_cache(cache_path, source, native_code=cache_code)
            cache = parse_mproj_cache(cache_path)
            raw = bytearray(48)
            raw[32:36] = (1).to_bytes(4, "little")
            cache = replace(
                cache,
                fragments=(replace(cache.fragments[0], code=cache_code),),
                binding_profiles=(MprojBindingProfile(bytes(raw)),),
            )
            runner = MprojUnicornBoundaryRunner(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
            )
            key = MprojDispatchKey(0, MprojIsaState.ARM, 0)
            base = self._concrete_state(key, r0=0, guest_lr=0x2000)
            registers = list(base.boundary.gpr_r0_r14)
            registers[0] = GUEST_DATA_BASE + 0x40
            registers[1] = 0x1234_5678
            boundary = replace(
                base.boundary,
                gpr_r0_r14=tuple(registers),
                fpscr=(3 << 22) | (1 << 24) | 0x1F00,
            )
            state = replace(base, boundary=boundary)
            target = runner.dispatcher.require(key)
            source_run = runner.run_arm(target=target, state=state)
            cache_run = runner.run_cache(target=target, state=state)
            second_registers = list(base.boundary.gpr_r0_r14)
            second_registers[0] = GUEST_STACK_BASE + 0x40
            second_registers[1] = 0xAABB_CCDD
            second_state = replace(
                base,
                boundary=replace(
                    base.boundary,
                    gpr_r0_r14=tuple(second_registers),
                ),
            )
            second_source_run = runner.run_arm(target=target, state=second_state)
            second_cache_run = runner.run_cache(target=target, state=second_state)

        self.assertEqual(source_run.final_state.boundary, cache_run.final_state.boundary)
        self.assertEqual(
            source_run.final_state.boundary.fpscr,
            (3 << 22) | (1 << 24),
        )
        self.assertEqual(
            source_run.final_state.memory[0].data[0x40:0x44],
            bytes.fromhex("78563412"),
        )
        self.assertTrue(source_run.final_state.boundary.cpsr & (1 << 29))
        self.assertEqual(
            second_source_run.final_state.boundary,
            second_cache_run.final_state.boundary,
        )
        self.assertEqual(
            second_source_run.final_state.memory[0].data[0x40:0x44],
            bytes(4),
        )
        self.assertEqual(
            second_cache_run.final_state.memory[0].data[0x40:0x44],
            bytes(4),
        )
        self.assertEqual(
            second_source_run.final_state.memory[1].data[0x40:0x44],
            bytes.fromhex("ddccbbaa"),
        )
        self.assertEqual(
            second_cache_run.final_state.memory[1].data[0x40:0x44],
            bytes.fromhex("ddccbbaa"),
        )
        empty_data_digest = hashlib.sha256(bytes(0x1000)).hexdigest()
        for run in (second_source_run, second_cache_run):
            before = {
                item["name"]: item["sha256"]
                for item in run.writable_region_digests_before
            }
            after = {
                item["name"]: item["sha256"]
                for item in run.writable_region_digests_after
            }
            self.assertEqual(before["guest_data"], empty_data_digest)
            self.assertEqual(after["guest_data"], empty_data_digest)

    def test_cache_fp_compare_publishes_fpscr_without_leaking_cpsr(self) -> None:
        # fcmp d0, d0; nop; mrs x21, nzcv; ret.  The neutral instruction
        # represents real compare consumers/materialization between the
        # temporary PSTATE write and publication to the FPSCR shadow.
        cache_code = bytes.fromhex("0020601e1f2003d515423bd5c0035fd6")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "fp-compare.o"
            cache_path = root / "fp-compare.mproj"
            write_arm_elf(source, text=bytes.fromhex("1eff2fe1"))
            _write_portable_cache(cache_path, source, native_code=cache_code)
            cache = parse_mproj_cache(cache_path)
            raw = bytearray(48)
            raw[32:36] = (1).to_bytes(4, "little")
            cache = replace(
                cache,
                fragments=(replace(cache.fragments[0], code=cache_code),),
                binding_profiles=(MprojBindingProfile(bytes(raw)),),
            )
            runner = MprojUnicornBoundaryRunner(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
            )
            key = MprojDispatchKey(0, MprojIsaState.ARM, 0)
            base = self._concrete_state(key, r0=0, guest_lr=0x2000)
            initial_cpsr = 0xA000_0010
            state = replace(
                base,
                boundary=replace(base.boundary, cpsr=initial_cpsr),
            )
            run = runner.run_cache(
                target=runner.dispatcher.require(key),
                state=state,
            )

        self.assertEqual(run.final_state.boundary.cpsr, initial_cpsr)
        self.assertEqual(
            run.final_state.boundary.fpscr & 0xF000_0000,
            0x6000_0000,
        )
        self.assertEqual(
            [item["kind"] for item in run.boundary_projection.flag_provenance],
            ["fp_compare", "nzcv_read_x21", "cache_fp_nzcv_restored"],
        )

    def test_folded_single_fp_compare_transfers_to_fpscr_and_guest_cpsr(self) -> None:
        # fcmp d0,d0; nop; ret.  There is no materialized x21 publication or
        # PSTATE restore: the unit's exact source effects prove that VMRS made
        # this one compare the final guest CPSR writer.
        cache_code = bytes.fromhex("1020601e1f2003d5c0035fd6")
        effects = (
            {
                "side": "arm32_source",
                "mnemonic": "vcmpe.f64",
                "register_reads": ["d0"],
                "register_writes": ["fpscr_nzcv"],
                "operands": [
                    {"type": "register", "name": "d0"},
                    {"type": "register", "name": "d0"},
                ],
            },
            {
                "side": "arm32_source",
                "mnemonic": "vmrs",
                "register_reads": ["fpscr_nzcv"],
                "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "apsr_nzcv"},
                    {"type": "register", "name": "fpscr"},
                ],
            },
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "folded-fp-compare.o"
            cache_path = root / "folded-fp-compare.mproj"
            write_arm_elf(source, text=bytes.fromhex("1eff2fe1"))
            _write_portable_cache(cache_path, source, native_code=cache_code)
            cache = parse_mproj_cache(cache_path)
            raw = bytearray(48)
            raw[32:36] = (1).to_bytes(4, "little")
            cache = replace(
                cache,
                fragments=(replace(cache.fragments[0], code=cache_code),),
                binding_profiles=(MprojBindingProfile(bytes(raw)),),
            )
            runner = MprojUnicornBoundaryRunner(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
            )
            unit = _verification_unit(
                source_pc=0,
                cache_start=4,
                exit_pc=4,
                cache_sha256=cache.sha256,
                source_sha256=runner.source_sha256,
                cache_size=8,
                cache_exit_offset=12,
                normalized_effects=effects,
            )
            key = MprojDispatchKey(0, MprojIsaState.ARM, 0)
            base = self._concrete_state(key, r0=0, guest_lr=4)
            state = replace(
                base,
                boundary=replace(base.boundary, cpsr=0xA000_0010),
            )
            run = runner.run_cache(
                target=runner.dispatcher.require(key),
                state=state,
                paired_exit_automaton=MprojPairedExitAutomaton(unit),
            )

        self.assertEqual(run.final_state.boundary.cpsr, 0x6000_0010)
        self.assertEqual(
            run.final_state.boundary.fpscr & 0xF000_0000,
            0x6000_0000,
        )
        self.assertEqual(
            [item["kind"] for item in run.boundary_projection.flag_provenance],
            [
                "fp_compare",
                "cache_temporary_fp_compare",
                "cache_executed_guest_nzcv_projection",
            ],
        )

    def test_final_vmrs_transfer_wins_over_earlier_integer_flag_repair(self) -> None:
        # cmp w0,#0; fcmp d0,d0; nop; ret.  The source's final VMRS owns
        # boundary NZCV even though an earlier integer writer used a sidecar.
        cache_code = bytes.fromhex(
            "1f0000711020601e1f2003d5c0035fd6"
        )
        effects = (
            {
                "side": "arm32_source",
                "guest_pc": "0x0",
                "isa_state": "arm",
                "size": 4,
                "effect_id": "1" * 64,
                "mnemonic": "cmp",
                "register_reads": ["r0"],
                "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r0"},
                    {"type": "immediate", "value": 0},
                ],
            },
            {
                "side": "arm32_source",
                "guest_pc": "0x4",
                "isa_state": "arm",
                "size": 4,
                "mnemonic": "vcmpe.f64",
                "register_reads": ["d0"],
                "register_writes": ["fpscr_nzcv"],
                "operands": [
                    {"type": "register", "name": "d0"},
                    {"type": "register", "name": "d0"},
                ],
            },
            {
                "side": "arm32_source",
                "guest_pc": "0x8",
                "isa_state": "arm",
                "size": 4,
                "mnemonic": "vmrs",
                "register_reads": ["fpscr_nzcv"],
                "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "apsr_nzcv"},
                    {"type": "register", "name": "fpscr"},
                ],
            },
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "integer-then-fp.o"
            cache_path = root / "integer-then-fp.mproj"
            write_arm_elf(source, text=bytes.fromhex("1eff2fe1"))
            _write_portable_cache(cache_path, source, native_code=cache_code)
            cache = parse_mproj_cache(cache_path)
            raw = bytearray(48)
            raw[32:36] = (1).to_bytes(4, "little")
            cache = replace(
                cache,
                fragments=(replace(cache.fragments[0], code=cache_code),),
                binding_profiles=(MprojBindingProfile(bytes(raw)),),
            )
            runner = MprojUnicornBoundaryRunner(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
            )
            unit = _verification_unit(
                source_pc=0,
                cache_start=4,
                exit_pc=4,
                cache_sha256=cache.sha256,
                source_sha256=runner.source_sha256,
                cache_size=12,
                cache_exit_offset=16,
                normalized_effects=effects,
            )
            key = MprojDispatchKey(0, MprojIsaState.ARM, 0)
            state = self._concrete_state(key, r0=1, guest_lr=4)
            run = runner.run_cache(
                target=runner.dispatcher.require(key),
                state=state,
                paired_exit_automaton=MprojPairedExitAutomaton(unit),
            )

        self.assertEqual(run.final_state.boundary.cpsr, 0x6000_0010)
        provenance = tuple(
            item["kind"] for item in run.boundary_projection.flag_provenance
        )
        self.assertIn("arm32_integer_flag_step_executable_repair", provenance)
        self.assertEqual(provenance[-1], "cache_executed_guest_nzcv_projection")
        self.assertNotIn(
            "cache_executed_arm32_integer_nzcv_projection", provenance
        )

    def test_vcmpe_vmrs_nan_unordered_and_cumulative_status_match(self) -> None:
        # ARM: vcmpe.f32 s0,s1; vmrs APSR_nzcv,FPSCR; bx lr.
        source_code = bytes.fromhex("e00ab4ee10faf1ee1eff2fe1")
        # AArch64: fcmpe s0,s1; ret.  VMRS is folded into the unit contract.
        cache_code = bytes.fromhex("1020211ec0035fd6")
        effects = (
            {
                "side": "arm32_source",
                "mnemonic": "vcmpe.f32",
                "register_reads": ["s0", "s1"],
                "register_writes": ["fpscr_nzcv"],
                "operands": [
                    {"type": "register", "name": "s0"},
                    {"type": "register", "name": "s1"},
                ],
            },
            {
                "side": "arm32_source",
                "mnemonic": "vmrs",
                "register_reads": ["fpscr_nzcv"],
                "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "apsr_nzcv"},
                    {"type": "register", "name": "fpscr"},
                ],
            },
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "nan-compare.o"
            cache_path = root / "nan-compare.mproj"
            write_arm_elf(source, text=source_code)
            _write_portable_cache(cache_path, source, native_code=cache_code)
            cache = parse_mproj_cache(cache_path)
            raw = bytearray(48)
            raw[0] = 0x20  # host s0 owns guest s0
            raw[1] = 0x21  # host s1 owns guest s1
            raw[32:36] = (1).to_bytes(4, "little")
            cache = replace(
                cache,
                fragments=(replace(cache.fragments[0], code=cache_code),),
                binding_profiles=(MprojBindingProfile(bytes(raw)),),
            )
            runner = MprojUnicornBoundaryRunner(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
            )
            unit = _verification_unit(
                source_pc=0,
                cache_start=4,
                exit_pc=12,
                cache_sha256=cache.sha256,
                source_sha256=runner.source_sha256,
                cache_size=4,
                cache_exit_offset=8,
                normalized_effects=effects,
            )
            automaton = MprojPairedExitAutomaton(unit)
            key = MprojDispatchKey(0, MprojIsaState.ARM, 0)
            cases = (
                ("finite_equal", 0x3F80_0000, 0x3F80_0000, 0, 0x6000_0000, 0),
                ("quiet_nan", 0x7FC0_0000, 0x3F80_0000, 0, 0x3000_0000, 1),
                ("signaling_nan", 0x7F80_0001, 0x3F80_0000, 0, 0x3000_0000, 1),
                ("sticky_ioc", 0x3F80_0000, 0x3F80_0000, 1, 0x6000_0000, 1),
            )
            runs = []
            for name, left, right, initial_ioc, expected_nzcv, expected_ioc in cases:
                vector = bytearray(256)
                vector[0:4] = left.to_bytes(4, "little")
                vector[4:8] = right.to_bytes(4, "little")
                base = self._concrete_state(key, r0=0, guest_lr=12)
                state = replace(
                    base,
                    boundary=replace(
                        base.boundary,
                        fpscr=initial_ioc,
                        vector_registers_sha256=hashlib.sha256(vector).hexdigest(),
                    ),
                    vector_image=bytes(vector),
                )
                source_run = runner.run_arm(
                    target=runner.dispatcher.require(key),
                    state=state,
                    paired_exit_automaton=automaton,
                )
                cache_run = runner.run_cache(
                    target=runner.dispatcher.require(key),
                    state=state,
                    paired_exit_automaton=automaton,
                )
                runs.append(
                    (
                        name,
                        source_run.final_state.boundary,
                        cache_run.final_state.boundary,
                        expected_nzcv,
                        expected_ioc,
                    )
                )

        for name, source_boundary, cache_boundary, expected_nzcv, expected_ioc in runs:
            with self.subTest(name=name):
                self.assertEqual(source_boundary, cache_boundary)
                self.assertEqual(source_boundary.cpsr & 0xF000_0000, expected_nzcv)
                self.assertEqual(source_boundary.fpscr & 0xF000_0000, expected_nzcv)
                self.assertEqual(source_boundary.fpscr & 1, expected_ioc)

    def test_vfp_rounding_denormal_and_default_nan_match_fpcr_fpsr(self) -> None:
        # ARM: vadd.f32 s0,s0,s1; bx lr. AArch64: fadd s0,s0,s1; ret.
        source_code = bytes.fromhex("200a30ee1eff2fe1")
        cache_code = bytes.fromhex("0028211ec0035fd6")
        effects = (
            {
                "side": "arm32_source",
                "mnemonic": "vadd.f32",
                "register_reads": ["s0", "s1"],
                "register_writes": ["s0"],
                "operands": [
                    {"type": "register", "name": "s0"},
                    {"type": "register", "name": "s0"},
                    {"type": "register", "name": "s1"},
                ],
            },
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "fp-controls.o"
            cache_path = root / "fp-controls.mproj"
            write_arm_elf(source, text=source_code)
            _write_portable_cache(cache_path, source, native_code=cache_code)
            cache = parse_mproj_cache(cache_path)
            raw = bytearray(48)
            raw[0] = 0xA0  # dirty host s0 owns guest s0
            raw[1] = 0x21  # clean host s1 owns guest s1
            raw[32:36] = (1).to_bytes(4, "little")
            cache = replace(
                cache,
                fragments=(replace(cache.fragments[0], code=cache_code),),
                binding_profiles=(MprojBindingProfile(bytes(raw)),),
            )
            runner = MprojUnicornBoundaryRunner(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
            )
            unit = _verification_unit(
                source_pc=0,
                cache_start=4,
                exit_pc=8,
                cache_sha256=cache.sha256,
                source_sha256=runner.source_sha256,
                cache_size=4,
                cache_exit_offset=8,
                normalized_effects=effects,
            )
            automaton = MprojPairedExitAutomaton(unit)
            key = MprojDispatchKey(0, MprojIsaState.ARM, 0)
            cases = (
                ("nearest", 0, 0x3F80_0000, 0x3380_0000, 0x3F80_0000),
                ("plus_inf", 1 << 22, 0x3F80_0000, 0x3380_0000, 0x3F80_0001),
                ("minus_inf", 2 << 22, 0x3F80_0000, 0x3380_0000, 0x3F80_0000),
                ("toward_zero", 3 << 22, 0x3F80_0000, 0x3380_0000, 0x3F80_0000),
                ("default_nan", 1 << 25, 0x7FC1_2345, 0x3F80_0000, 0x7FC0_0000),
                ("flush_to_zero", 1 << 24, 0x0000_0001, 0, 0),
                ("preserve_denormal", 0, 0x0000_0001, 0, 0x0000_0001),
            )
            runs = []
            for name, fpscr, left, right, expected in cases:
                vector = bytearray(256)
                vector[0:4] = left.to_bytes(4, "little")
                vector[4:8] = right.to_bytes(4, "little")
                base = self._concrete_state(key, r0=0, guest_lr=8)
                state = replace(
                    base,
                    boundary=replace(
                        base.boundary,
                        fpscr=fpscr,
                        vector_registers_sha256=hashlib.sha256(vector).hexdigest(),
                    ),
                    vector_image=bytes(vector),
                )
                source_run = runner.run_arm(
                    target=runner.dispatcher.require(key),
                    state=state,
                    paired_exit_automaton=automaton,
                )
                cache_run = runner.run_cache(
                    target=runner.dispatcher.require(key),
                    state=state,
                    paired_exit_automaton=automaton,
                )
                runs.append((name, source_run.final_state, cache_run.final_state, expected))

        for name, source_state, cache_state, expected in runs:
            with self.subTest(name=name):
                self.assertEqual(source_state.boundary, cache_state.boundary)
                self.assertEqual(source_state.vector_image, cache_state.vector_image)
                self.assertEqual(
                    int.from_bytes(source_state.vector_image[0:4], "little"),
                    expected,
                )
                if name in {"nearest", "plus_inf", "minus_inf", "toward_zero"}:
                    self.assertTrue(source_state.boundary.fpscr & (1 << 4))
                if name == "flush_to_zero":
                    self.assertTrue(source_state.boundary.fpscr & (1 << 7))

    def test_source_fp_compare_transfer_tracks_final_cpsr_writer(self) -> None:
        compare = {
            "side": "arm32_source",
            "mnemonic": "vcmpe.f32",
            "register_writes": ["fpscr_nzcv"],
            "operands": [],
        }
        transfer = {
            "side": "arm32_source",
            "mnemonic": "vmrs",
            "register_reads": ["fpscr_nzcv"],
            "register_writes": ["cpsr"],
            "operands": [
                {"type": "register", "name": "apsr_nzcv"},
                {"type": "register", "name": "fpscr"},
            ],
        }
        self.assertEqual(
            _source_fp_compare_transfer_index((compare, transfer)), 0
        )
        neutral = {
            "side": "arm32_source",
            "mnemonic": "mov",
            "register_writes": ["r0"],
        }
        self.assertIsNone(
            _source_fp_compare_transfer_index((compare, neutral, transfer))
        )
        self.assertIsNone(_source_fp_compare_transfer_index((compare,)))
        self.assertIsNone(
            _source_fp_compare_transfer_index(
                (
                    compare,
                    transfer,
                    {
                        "side": "arm32_source",
                        "mnemonic": "cmp",
                        "register_writes": ["cpsr"],
                        "operands": [],
                    },
                )
            )
        )
        fpscr_clobber = {
            "side": "arm32_source",
            "mnemonic": "vmsr",
            "register_reads": ["r0"],
            "register_writes": ["fpscr_nzcv"],
            "operands": [
                {"type": "register", "name": "fpscr"},
                {"type": "register", "name": "r0"},
            ],
        }
        self.assertIsNone(
            source_fp_compare_transfer_plan(
                (compare, fpscr_clobber, transfer)
            )
        )
        imprecise_transfer = {
            **transfer,
            "register_reads": [],
            "operands": [{"type": "register", "name": "fpscr"}],
        }
        self.assertIsNone(
            source_fp_compare_transfer_plan((compare, imprecise_transfer))
        )

        adjacent_manifest = mproj_semantic_repair_manifest(
            SimpleNamespace(
                unit_id="1" * 64,
                normalized_effects=(compare, transfer),
            )
        )
        self.assertEqual(
            adjacent_manifest["fp_flag_ownership_version"],
            MPROJ_FP_FLAG_OWNERSHIP_VERSION,
        )
        self.assertIn(
            "adjacent_vcmp_vmrs_transfer",
            adjacent_manifest["semantic_features"],
        )
        clobbered_manifest = mproj_semantic_repair_manifest(
            SimpleNamespace(
                unit_id="2" * 64,
                normalized_effects=(compare, fpscr_clobber, transfer),
            )
        )
        self.assertNotIn(
            "source_vmrs_ownership",
            clobbered_manifest.get("semantic_features", ()),
        )

        import capstone

        decoder = capstone.Cs(
            capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN
        )
        decoder.detail = True

        def decoded(code: bytes) -> dict[int, object]:
            return {item.address: item for item in decoder.disasm(code, 4)}

        exact_plan = source_fp_compare_transfer_plan((compare, transfer))
        self.assertIsNotNone(exact_plan)
        shape_unit = SimpleNamespace(
            cache_start=4,
            cache_end=8,
            normalized_effects=(compare, transfer),
        )
        _validate_fp_transfer_cache_shape(
            shape_unit,
            decoded(bytes.fromhex("1020211e")),  # fcmpe s0,s1
            exact_plan,
        )
        with self.assertRaisesRegex(
            MprojCacheError, "compare signaling or precision differs"
        ):
            _validate_fp_transfer_cache_shape(
                shape_unit,
                decoded(bytes.fromhex("0020211e")),  # fcmp s0,s1
                exact_plan,
            )

    def test_pathwise_fp_compare_transfer_uses_last_executed_pair(self) -> None:
        compare = {
            "side": "arm32_source",
            "mnemonic": "vcmpe.f32",
            "register_writes": ["fpscr_nzcv"],
        }
        transfer = {
            "side": "arm32_source",
            "mnemonic": "vmrs",
            "register_reads": ["fpscr_nzcv"],
            "register_writes": ["cpsr"],
            "operands": [
                {"type": "register", "name": "apsr_nzcv"},
                {"type": "register", "name": "fpscr"},
            ],
        }
        branch = {
            "side": "arm32_source",
            "mnemonic": "ble",
            "control_flow": {"kind": "conditional_direct_branch"},
        }
        plan = source_fp_compare_transfer_plan(
            (compare, transfer, branch, compare, transfer)
        )
        self.assertIsNotNone(plan)
        assert plan is not None
        self.assertEqual(plan.selection, "last_executed")
        self.assertEqual(plan.source_compare_count, 2)
        self.assertIsNone(plan.source_compare_ordinal)
        self.assertIsNone(
            source_fp_compare_transfer_plan(
                (compare, transfer, branch, compare, transfer, {
                    "side": "arm32_source",
                    "mnemonic": "ands",
                    "register_writes": ["cpsr"],
                })
            )
        )
        self.assertIsNone(
            _source_fp_compare_transfer_index(
                (
                    compare,
                    transfer,
                    compare,
                    transfer,
                )
            )
        )

    def test_fp_ownership_has_a_dependency_scoped_execution_cache_key(self) -> None:
        neutral = _verification_unit(
            source_pc=0x1000,
            cache_start=0,
            exit_pc=0x1004,
        )
        compare = {
            "side": "arm32_source",
            "mnemonic": "vcmpe.f32",
            "register_writes": ["fpscr_nzcv"],
        }
        transfer = {
            "side": "arm32_source",
            "mnemonic": "vmrs",
            "register_reads": ["fpscr_nzcv"],
            "register_writes": ["cpsr"],
            "operands": [
                {"type": "register", "name": "apsr_nzcv"},
                {"type": "register", "name": "fpscr"},
            ],
        }
        fp_unit = _verification_unit(
            source_pc=0x2000,
            cache_start=4,
            exit_pc=0x2004,
            normalized_effects=(compare, transfer),
        )

        def key(unit: MprojVerificationUnit) -> MprojExecutionCacheKey:
            return MprojExecutionCacheKey.create(
                unit=unit,
                backend_manifest={"backend": "fixture", "backend_id": "f" * 64},
                differential_contract_id="e" * 64,
                obligation_id="d" * 64,
                recipe_id="c" * 64,
                deterministic_seed=1,
                runner_limits={"instruction_limit": 1},
            )

        neutral_key = key(neutral)
        fp_key = key(fp_unit)
        self.assertEqual(neutral_key.repair_family, "none")
        self.assertEqual(
            neutral_key.repair_component_id,
            stable_digest(
                {
                    "repair_version": None,
                    "repair_family": "none",
                    "repair_plan_id": None,
                }
            ),
        )
        self.assertEqual(
            fp_key.repair_family,
            "fp_flag_transfer_source_ordinal+fp_semantics",
        )
        self.assertNotEqual(
            fp_key.repair_component_id,
            neutral_key.repair_component_id,
        )

    def test_vmrs_owned_fp_flags_remain_live_for_cache_branch(self) -> None:
        compare = {
            "side": "arm32_source",
            "mnemonic": "vcmpe.f32",
            "register_writes": ["fpscr_nzcv"],
            "operands": [
                {"type": "register", "name": "s0"},
                {"type": "immediate", "value": 0},
            ],
        }
        transfer = {
            "side": "arm32_source",
            "mnemonic": "vmrs",
            "register_reads": ["fpscr_nzcv"],
            "register_writes": ["cpsr"],
            "operands": [
                {"type": "register", "name": "apsr_nzcv"},
                {"type": "register", "name": "fpscr"},
            ],
        }
        plan = source_fp_compare_transfer_plan((compare, transfer))
        self.assertIsNotNone(plan)
        self.assertEqual(
            _cache_nzcv_after_fp_shadow_write(
                plan, guest_nzcv=0x4000_0000, fp_nzcv=0x8000_0000
            ),
            0x8000_0000,
        )
        self.assertEqual(
            _cache_nzcv_after_fp_shadow_write(
                None, guest_nzcv=0x4000_0000, fp_nzcv=0x8000_0000
            ),
            0x4000_0000,
        )
        self.assertIsNone(
            _source_fp_compare_transfer_index(
                (
                    compare,
                    transfer,
                    {
                        "side": "arm32_source",
                        "mnemonic": "ands",
                        "register_writes": ["r0"],
                        "operands": [],
                    },
                )
            )
        )

    def test_state_obligations_separate_guest_and_cache_temporary_nzcv(self) -> None:
        fp_effects = (
            {
                "side": "arm32_source",
                "mnemonic": "vcmpe.f64",
                "register_reads": ("d0", "d1"),
                "register_writes": ("fpscr",),
            },
            {
                "side": "aarch64_cache",
                "register_reads": ("d0", "d1"),
                "register_writes": ("nzcv", "x21"),
                "flags": {"reads_nzcv": True, "writes_nzcv": True},
            },
        )
        fp_obligations = _relevant_state_obligations(fp_effects)
        fp_classes = set(fp_obligations[0]["relevance_classes"])
        fp_families = {item["recipe_family"] for item in fp_obligations}
        integer_effects = (
            {
                "side": "arm32_source",
                "mnemonic": "cmp",
                "register_reads": ("r0", "r1"),
                "register_writes": ("cpsr",),
            },
            fp_effects[1],
        )
        integer_classes = set(
            _relevant_state_obligations(integer_effects)[0]["relevance_classes"]
        )

        self.assertIn("cache_temporary_nzcv_noninterference", fp_classes)
        self.assertIn("fpscr_control_status_nzcv_live", fp_classes)
        self.assertNotIn("guest_cpsr_nzcv_live", fp_classes)
        self.assertTrue({"nzcv:0", "nzcv:f"} <= fp_families)
        self.assertIn("guest_cpsr_nzcv_live", integer_classes)
        self.assertNotIn("cache_temporary_nzcv_noninterference", integer_classes)

    def test_verification_unit_pc_equation_and_completion_suffix_fail_closed(self) -> None:
        import capstone

        decoder = capstone.Cs(
            capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN
        )
        decoder.detail = True

        pc_code = bytes.fromhex("8fc31f51ef714551e201040b")
        pc_decoded = {
            instruction.address: instruction
            for instruction in decoder.disasm(pc_code, 0)
        }
        pc_effect = {
            "side": "arm32_source",
            "guest_pc": "0x88808",
            "isa_state": "arm",
            "mnemonic": "add",
            "operands": [
                {"type": "register", "name": "r2"},
                {"type": "register", "name": "pc"},
                {"type": "register", "name": "r4"},
            ],
        }
        unit = SimpleNamespace(
            cache_start=0,
            cache_end=len(pc_code),
            normalized_effects=(pc_effect,),
        )
        runner = object.__new__(MprojUnicornBoundaryRunner)
        runner.elf_regions = ()
        expected = (0x88810 + 0x7F0 + (0x15C << 12)) & 0xFFFF_FFFF
        self.assertEqual(
            runner._recover_unit_pc_bookkeeping_from_literals(
                unit=unit, decoded=pc_decoded
            ),
            expected,
        )

        wrong_addend = bytes.fromhex("8fc31f51ef714551e201030b")
        self.assertIsNone(
            runner._recover_unit_pc_bookkeeping_from_literals(
                unit=unit,
                decoded={
                    instruction.address: instruction
                    for instruction in decoder.disasm(wrong_addend, 0)
                },
            )
        )

        completion_code = bytes.fromhex("c000000b21a01411")
        completion_decoded = {
            instruction.address: instruction
            for instruction in decoder.disasm(completion_code, 0)
        }
        completion_effect = {
            "side": "arm32_source",
            "mnemonic": "add",
            "register_writes": ["r0"],
            "operands": [
                {"type": "register", "name": "r0"},
                {"type": "register", "name": "r6"},
                {"type": "register", "name": "r0"},
            ],
        }
        completion_unit = SimpleNamespace(
            cache_start=0,
            cache_end=len(completion_code),
            normalized_effects=(completion_effect,),
        )
        self.assertEqual(
            _unpaired_trailing_gpr_definition(
                unit=completion_unit, decoded=completion_decoded
            ),
            (4, 1),
        )
        flag_writing_suffix = bytes.fromhex("c000000b21a01431")
        self.assertIsNone(
            _unpaired_trailing_gpr_definition(
                unit=completion_unit,
                decoded={
                    instruction.address: instruction
                    for instruction in decoder.disasm(flag_writing_suffix, 0)
                },
            )
        )

    def test_real_unicorn_vfp_and_metadata_pc_anchor_materialization(self) -> None:
        if not all(path.is_file() for path in (*REAL_CACHES, *REAL_SOURCES, RUNTIME)):
            self.skipTest("retained Mproj runtime and corpora are unavailable")
        recipe = generate_mproj_state_recipes(0x4D414E474F)[0]
        scenarios = (
            # The FMOD fragment starts at an internal loop entry.  Its first
            # call materializes guest LR from w28; persistent return-target
            # metadata proves that the required entry anchor is 0x78800.
            (0, 5_839, 0x78800),
            # This sibling materializes LR through a MOV-immediate followed by
            # ADD w14,w28,w14.  The affine anchor must compose both operands.
            (0, 10_386, 0x78800),
            # This MBExp child inherits the exact two-instruction w28 anchor
            # materialized by metadata-owner fragment 485.
            (1, 486, 0x1E5000),
            # This MBExp alternate-binding fragment is a VFP literal result.
            # It proves ARM VFP is enabled in the source Unicorn instance.
            (1, 30_148, None),
        )
        for corpus_index, fragment_index, expected_anchor in scenarios:
            cache = parse_mproj_cache(REAL_CACHES[corpus_index])
            runner = MprojUnicornBoundaryRunner(
                cache=cache,
                source_path=REAL_SOURCES[corpus_index],
                runtime_sha256=sha256_file(RUNTIME),
            )
            fragment = cache.fragments[fragment_index]
            key = MprojDispatchKey.from_guest_id(
                fragment.guest_id, fragment.bindings_index
            )
            target = runner.dispatcher.require(key)
            state = materialize_mproj_generated_state(key=key, recipe=recipe)
            cache_run = runner.run_cache(target=target, state=state)
            self.assertEqual(cache_run.exit_reason, MprojExitReason.FRAGMENT_EXIT)
            self.assertIsNotNone(cache_run.next_key)
            source_run = runner.run_arm(
                target=target,
                state=state,
                stop_guest_pcs=frozenset({cache_run.next_key.guest_pc}),
                exit_bindings_index=cache_run.next_key.bindings_index,
            )
            self.assertEqual(source_run.exit_reason, MprojExitReason.FRAGMENT_EXIT)
            self.assertEqual(source_run.final_state, cache_run.final_state)
            if expected_anchor is not None:
                self.assertEqual(
                    runner._entry_pc_bookkeeping(fragment_index),
                    expected_anchor,
                )

    def test_real_unicorn_writable_global_path_state(self) -> None:
        if not all(path.is_file() for path in (REAL_CACHES[1], REAL_SOURCES[1], RUNTIME)):
            self.skipTest("retained MBExp Mproj corpus is unavailable")
        cache = parse_mproj_cache(REAL_CACHES[1])
        runner = MprojUnicornBoundaryRunner(
            cache=cache,
            source_path=REAL_SOURCES[1],
            runtime_sha256=sha256_file(RUNTIME),
        )
        fragment_index = 486
        fragment = cache.fragments[fragment_index]
        key = MprojDispatchKey.from_guest_id(
            fragment.guest_id, fragment.bindings_index
        )
        recipe = next(
            item
            for item in generate_mproj_state_recipes(0x4D414E474F)
            if item.family == "path:writable_global_object"
        )
        state = runner.materialize_writable_elf_state(
            materialize_mproj_generated_state(key=key, recipe=recipe),
            pattern=recipe.elf_memory_pattern,
        )
        patches = {item.address: item.data for item in state.elf_memory_patches}
        self.assertEqual(patches[0x7B9440], GUEST_DATA_BASE.to_bytes(4, "little"))
        target = runner.dispatcher.require(key)
        cache_run = runner.run_cache(target=target, state=state)
        self.assertIn(
            (100, "fallthrough"),
            {
                (item["instruction_offset"], item["outcome"])
                for item in cache_run.branch_trace
                if item.get("outcome") is not None
            },
        )
        source_run = runner.run_arm(
            target=target,
            state=state,
            stop_guest_pcs=frozenset({cache_run.next_key.guest_pc}),
            exit_bindings_index=cache_run.next_key.bindings_index,
            boundary_projection=cache_run.boundary_projection,
        )
        self.assertEqual(source_run.final_state, cache_run.final_state)

    def test_real_unicorn_decoded_fault_restart_parity(self) -> None:
        if not all(path.is_file() for path in (REAL_CACHES[0], REAL_SOURCES[0], RUNTIME)):
            self.skipTest("retained FMOD Mproj corpus is unavailable")
        cache = parse_mproj_cache(REAL_CACHES[0])
        runner = MprojUnicornBoundaryRunner(
            cache=cache,
            source_path=REAL_SOURCES[0],
            runtime_sha256=sha256_file(RUNTIME),
        )
        fragment_index = 11_765
        fragment = cache.fragments[fragment_index]
        key = MprojDispatchKey.from_guest_id(
            fragment.guest_id, fragment.bindings_index
        )
        recipe = next(
            item
            for item in generate_mproj_state_recipes(0x4D414E474F)
            if item.family == "scalar:zero"
        )
        state = materialize_mproj_generated_state(key=key, recipe=recipe)
        target = runner.dispatcher.require(key)
        cache_run = runner.run_cache(target=target, state=state)
        source_run = runner.run_arm(
            target=target,
            state=state,
            exit_bindings_index=cache_run.next_key.bindings_index,
        )

        self.assertEqual(cache_run.exit_reason, MprojExitReason.FAULT_RESTART)
        self.assertEqual(source_run.exit_reason, MprojExitReason.FAULT_RESTART)
        self.assertEqual(source_run.next_key, cache_run.next_key)
        self.assertEqual(source_run.final_state, cache_run.final_state)
        self.assertEqual(source_run.fault, cache_run.fault)
        self.assertTrue(
            runner.manifest()["implementation_status"][
                "fault_restart_metadata_replay"
            ]
        )

    def test_real_targeted_fault_sites_are_order_independent_and_restore_pages(
        self,
    ) -> None:
        closure_records = (
            PROJECT_ROOT
            / "armport-workspace/runs/milestone-r-e3-20260810/"
            "libMBExpMobile.so/closure-v2.jsonl"
        )
        if not all(
            path.is_file()
            for path in (REAL_CACHES[1], REAL_SOURCES[1], RUNTIME, closure_records)
        ):
            self.skipTest("retained MBExp fault corpus is unavailable")
        cache = parse_mproj_cache(REAL_CACHES[1])
        runner = MprojUnicornBoundaryRunner(
            cache=cache,
            source_path=REAL_SOURCES[1],
            runtime_sha256=sha256_file(RUNTIME),
        )
        fragment_index = 486
        decision = next(
            item
            for item in read_jsonl(closure_records)
            if item.get("record_index") == fragment_index
        )
        key = _key_from_record(decision["key"])
        fragment = cache.fragments[fragment_index]
        target = runner.dispatcher.require(key)
        base_recipe = generate_mproj_state_recipes(0x4D414E474F)[0]
        scenarios = build_mproj_fault_scenarios(
            fragment_index=fragment_index,
            decision_id=decision["decision_id"],
            key=key,
            metadata=fragment.metadata,
            events=runner._fragment_metadata_events(fragment_index),
            required_faults=_required_fault_outcomes(decision),
            access_classes=runner.fault_access_classes(fragment_index),
            master_seed=0x4D414E474F,
        )
        scenarios = tuple(
            _select_fault_scenario_materialization(
                runner=runner,
                target=target,
                key=key,
                recipes=generate_mproj_state_recipes(0x4D414E474F),
                scenario=scenario,
                instruction_limit=1_000,
            )
            for scenario in scenarios
        )

        ordinary_state = materialize_mproj_generated_state(
            key=key, recipe=base_recipe
        )
        normal_before = runner.run_cache(target=target, state=ordinary_state)

        def execute(scenario):
            recipe = replace(
                base_recipe,
                seed=scenario.deterministic_seed,
                family=f"fault:{scenario.fault_id}",
            )
            state = _materialize_fault_scenario_state(
                key=key, recipe=recipe, scenario=scenario
            )
            cache_run = runner.run_cache(
                target=target, state=state, fault_scenario=scenario
            )
            self.assertTrue(
                runner.probe_cache_fault_scenario(
                    target=target,
                    state=state,
                    fault_scenario=scenario,
                )
            )
            source_run = runner.run_arm(
                target=target,
                state=state,
                exit_bindings_index=cache_run.next_key.bindings_index,
                boundary_projection=cache_run.boundary_projection,
                fault_scenario=scenario,
            )
            self.assertEqual(cache_run.exit_reason, MprojExitReason.FAULT_RESTART)
            self.assertEqual(source_run.exit_reason, MprojExitReason.FAULT_RESTART)
            self.assertEqual(cache_run.fault, source_run.fault)
            self.assertEqual(cache_run.final_state, source_run.final_state)
            return cache_run, source_run

        forward = {item.scenario_id: execute(item) for item in scenarios}
        reverse = {
            item.scenario_id: execute(item) for item in reversed(scenarios)
        }
        self.assertEqual(
            {
                key: (cache_run.run_id, source_run.run_id)
                for key, (cache_run, source_run) in forward.items()
            },
            {
                key: (cache_run.run_id, source_run.run_id)
                for key, (cache_run, source_run) in reverse.items()
            },
        )

        first, second = scenarios[:2]
        first_address = int(forward[first.scenario_id][0].fault["address"], 0)
        second_address = int(forward[second.scenario_id][0].fault["address"], 0)
        self.assertNotEqual(
            first.cache_instruction_offset, second.cache_instruction_offset
        )
        self.assertEqual(first_address & -0x1000, second_address & -0x1000)

        normal_after = runner.run_cache(target=target, state=ordinary_state)
        self.assertEqual(normal_before.run_id, normal_after.run_id)
        self.assertEqual(normal_before.final_state, normal_after.final_state)

        state = _materialize_fault_scenario_state(
            key=key,
            recipe=replace(
                base_recipe,
                seed=first.deterministic_seed,
                family=f"fault:{first.fault_id}",
            ),
            scenario=first,
        )
        mutations = (
            replace(first, guest_pc=first.guest_pc + 4),
            replace(first, denial_mode="deny_write_at_target_page"),
            replace(first, adjust_offset=first.adjust_offset + 4),
            replace(
                first,
                restart_sequence_length=first.restart_sequence_length + 1,
            ),
        )
        for mutation in mutations:
            with self.subTest(mutation=mutation):
                with self.assertRaisesRegex(
                    MprojCacheError, "MPROJ_FAULT_SCENARIO_IDENTITY"
                ):
                    runner.run_cache(
                        target=target,
                        state=state,
                        fault_scenario=mutation,
                    )

    def test_fragment_ir_accounts_for_fragments_futures_and_backend_gaps(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / "source.o"
            write_arm_elf(source)
            source_stat = source.stat()
            cache = replace(
                _cache(),
                source_size=source_stat.st_size,
                source_inode=source_stat.st_ino,
                source_device=source_stat.st_dev,
                source_mtime_seconds=source_stat.st_mtime_ns // 1_000_000_000,
                source_mtime_nanoseconds=source_stat.st_mtime_ns % 1_000_000_000,
                fragments=(
                    MprojFragment(
                        0x1000,
                        0,
                        1,
                        0,
                        0,
                        code=bytes.fromhex("c0035fd6"),
                    ),
                    MprojFragment(0x1001, 1, 1, 1, 0, code=b"\xff" * 4),
                ),
            )
            graph = build_mproj_fragment_graph(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
                baseline_id="d" * 64,
            )

        self.assertEqual(len(graph.records), 3)
        self.assertTrue(graph.report["all_records_accounted"])
        self.assertEqual(graph.report["tier_counts"], {"E0": 1, "E1": 2})
        self.assertIn("MPROJ_A64_DECODE_INCOMPLETE", graph.report["backend_defect_counts"])
        self.assertTrue(
            graph.report["coverage"]["attribution_alone_does_not_count"]
        )
        self.assertTrue(
            all(
                item.body["frequency"]["graph_fan_in"] is not None
                for item in graph.records
            )
        )

    def test_fragment_ir_coverage_counts_only_executable_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source.o"
            cache_path = root / "source.mproj"
            write_arm_elf(source)
            _write_portable_cache(cache_path, source)
            cache = parse_mproj_cache(cache_path)
            packets, rejected = scan_elf(source)
            graph = build_mproj_fragment_graph(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
                baseline_id="d" * 64,
            )
            packet_digest = stable_digest(packets)
            ownership_cache = root / "ownership.jsonl.gz"

            report, frequencies = measure_mproj_source_coverage(
                cache=cache,
                source_path=source,
                graph_report=graph.report,
                graph_records=(item.as_record() for item in graph.records),
                packets=packets,
                packet_corpus_sha256=packet_digest,
                ownership_cache_path=ownership_cache,
            )
            cached_report, cached_frequencies = measure_mproj_source_coverage(
                cache=cache,
                source_path=source,
                graph_report=graph.report,
                graph_records=(item.as_record() for item in graph.records),
                packets=packets,
                packet_corpus_sha256=packet_digest,
                ownership_cache_path=ownership_cache,
            )
            fragment = cache.fragments[0]
            unit = _verification_unit(
                source_pc=fragment.guest_address,
                cache_start=fragment.code_offset_instructions * 4,
                exit_pc=fragment.guest_address + 4,
                cache_sha256=cache.sha256,
                source_sha256=sha256_file(source),
                owner_record_id=graph.records[0].record_id,
            )
            unit_report, _ = measure_mproj_source_coverage(
                cache=cache,
                source_path=source,
                graph_report=graph.report,
                graph_records=(item.as_record() for item in graph.records),
                packets=packets,
                packet_corpus_sha256=packet_digest,
                ownership_cache_path=ownership_cache,
                verification_units=(unit,),
                verification_unit_evidence=(_unit_evidence(unit),),
            )

        self.assertEqual(rejected, [])
        self.assertEqual(cached_report, report)
        self.assertEqual(cached_frequencies, frequencies)
        self.assertEqual(report["denominator"]["instructions"], 2)
        self.assertEqual(report["executable"]["instructions"], 2)
        self.assertEqual(report["status"], "target_met_at_e1")
        self.assertTrue(report["target"]["met_at_e1"])
        self.assertTrue(report["accounting_complete"])
        self.assertEqual(len(frequencies), 1)
        self.assertEqual(frequencies[0]["static_source_instruction_mass"], 2)
        self.assertEqual(unit_report["verification_units"]["promoted"], 1)
        self.assertEqual(
            unit_report["certainty_cumulative"]["E3_or_stronger_instructions"],
            1,
        )

    def test_jsonl_reader_detects_gzip_at_an_extensionless_cache_path(self) -> None:
        records = ({"value": 1}, {"value": 2})
        with tempfile.TemporaryDirectory() as temporary:
            cache_path = Path(temporary) / "opaque-cache-key"
            write_gzip_jsonl(cache_path, records)
            loaded = tuple(read_jsonl(cache_path))
        self.assertEqual(loaded, records)

    def test_external_execution_sort_and_memory_shard_plan_are_deterministic(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            records = [
                {"execution_id": f"{value:064x}", "nested": {"value": value}}
                for value in (7, 1, 9, 3, 2)
            ]
            expected = root / "expected.jsonl.gz"
            actual = root / "actual.jsonl.gz"
            ordered = sorted(records, key=lambda item: item["execution_id"])
            write_gzip_jsonl(expected, ordered)
            with CanonicalJsonlSpool(
                directory=root,
                record_key="execution_id",
                chunk_records=2,
            ) as spool:
                for record in records:
                    spool.add(record)
                summary = spool.write(actual)
            plan = plan_mproj_unit_shards(
                ((record["execution_id"], index + 1) for index, record in enumerate(records)),
                available_memory_mib=12_000,
                cpu_count=10,
                runner_rss_mib=1_100,
                reserve_percent=30,
                target_obligations_per_shard=3,
            )
            actual_bytes = actual.read_bytes()
            expected_bytes = expected.read_bytes()

        self.assertEqual(actual_bytes, expected_bytes)
        self.assertEqual(summary["stable_digest"], stable_digest(ordered))
        self.assertEqual(summary["records"], len(records))
        self.assertEqual(plan["recommended_workers"], 5)
        self.assertTrue(plan["worker_count_is_not_identity_input"])
        self.assertEqual(sum(item["units"] for item in plan["shards"]), 5)

    def test_streaming_unit_campaign_is_identity_equivalent(self) -> None:
        unit = _verification_unit(
            source_pc=0x1000, cache_start=0, exit_pc=0x1004
        )
        automaton = MprojPairedExitAutomaton(unit)
        witness_body = _witness_body(
            unit_id=unit.unit_id,
            automaton_id=automaton.automaton_id,
            execution_id="1" * 64,
            case_id="2" * 64,
            backend_id="3" * 64,
            differential_contract_id="4" * 64,
            differential_result_id="5" * 64,
            paired_exit_result_id="6" * 64,
            matched_paired_exit_id=unit.paired_exits[0].paired_exit_id,
            state_obligation_id=None,
            fault_obligation_id=None,
            recipe_id=None,
            observed_obligation_ids=unit.required_obligation_ids,
            passed=True,
            reason_code="MPROJ_UNIT_WITNESS_MATCH",
        )
        witness = MprojVerificationUnitWitness.from_record(
            {**witness_body, "witness_id": stable_digest(witness_body)}
        )
        mutations = []
        for mutation_class in (
            "cutpoint",
            "source_pc_set",
            "live_in",
            "dominance",
            "comparator",
        ):
            body = {
                "mutation_class": mutation_class,
                "detected": True,
                "fixture": unit.unit_id,
            }
            mutations.append({**body, "mutation_id": stable_digest(body)})
        proof = MprojVerificationUnitMutationProof.create(
            unit_id=unit.unit_id,
            witness_id=witness.witness_id,
            mutations=mutations,
        )
        legacy = assemble_mproj_verification_unit_campaign(
            units=(unit,),
            witnesses=(witness,),
            mutation_proofs=(proof,),
            cache_sha256=unit.cache_sha256,
            source_sha256=unit.source_sha256,
            runtime_sha256=unit.runtime_sha256,
            backend_id=witness.backend_id,
            differential_contract_id=witness.differential_contract_id,
        )
        with tempfile.TemporaryDirectory() as temporary:
            evidence_path = Path(temporary) / "evidence.jsonl"
            report = assemble_mproj_verification_unit_campaign_streaming(
                units=(unit.as_record(),),
                witnesses=(witness.as_record(),),
                mutation_proofs=(proof.as_record(),),
                execution_errors=(),
                evidence_path=evidence_path,
                cache_sha256=unit.cache_sha256,
                source_sha256=unit.source_sha256,
                runtime_sha256=unit.runtime_sha256,
                backend_id=witness.backend_id,
                differential_contract_id=witness.differential_contract_id,
            )
            streamed_evidence = tuple(read_jsonl(evidence_path))

        self.assertEqual(report, legacy.report)
        self.assertEqual(
            streamed_evidence,
            tuple(item.as_record() for item in legacy.evidence),
        )

    def test_nzcv_repair_matches_semantics_and_rejects_near_misses(self) -> None:
        neutral = SimpleNamespace(
            unit_id="1" * 64,
            normalized_effects=(
                {"side": "arm32_source", "mnemonic": "vldr", "effect_id": "0" * 64},
                {"side": "arm32_source", "mnemonic": "vld1.32", "effect_id": "1" * 64},
                {"side": "arm32_source", "mnemonic": "smlabb", "effect_id": "2" * 64},
            ),
        )
        vmrs = SimpleNamespace(
            unit_id="f" * 64,
            normalized_effects=(
                {"side": "arm32_source", "mnemonic": "vmrs", "effect_id": "e" * 64},
                {"side": "arm32_source", "mnemonic": "smlabb", "effect_id": "d" * 64},
            ),
        )
        movs = SimpleNamespace(
            unit_id="3" * 64,
            normalized_effects=(
                {
                    "side": "arm32_source",
                    "mnemonic": "movs",
                    "effect_id": "4" * 64,
                    "isa_state": "thumb",
                    "size": 2,
                    "operands": (
                        {"type": "register", "name": "r2"},
                        {"type": "immediate", "value": 0},
                    ),
                },
            ),
        )
        near_miss = SimpleNamespace(
            unit_id="5" * 64,
            normalized_effects=(
                {
                    **movs.normalized_effects[0],
                    "operands": (
                        {"type": "register", "name": "r2"},
                        {
                            "type": "register",
                            "name": "r3",
                            "shift": {"type": "lsl", "value": 1},
                        },
                    ),
                },
            ),
        )
        consumed_before_boundary = SimpleNamespace(
            unit_id="6" * 64,
            normalized_effects=(
                {
                    "side": "arm32_source",
                    "mnemonic": "adds",
                    "effect_id": "7" * 64,
                    "operands": (
                        {"type": "register", "name": "r0"},
                        {"type": "register", "name": "r0"},
                        {"type": "immediate", "value": 1},
                    ),
                    "register_writes": ("r0",),
                },
                {
                    "side": "arm32_source",
                    "mnemonic": "movne",
                    "effect_id": "8" * 64,
                    "operands": (
                        {"type": "register", "name": "r1"},
                        {"type": "register", "name": "r2"},
                    ),
                    "register_writes": ("r1",),
                },
            ),
        )
        compare_chain = SimpleNamespace(
            unit_id="a" * 64,
            normalized_effects=(
                {
                    "side": "arm32_source",
                    "mnemonic": "add",
                    "effect_id": "b" * 64,
                    "operands": (
                        {"type": "register", "name": "r0"},
                        {"type": "register", "name": "r0"},
                        {"type": "immediate", "value": 1},
                    ),
                    "register_writes": ("r0",),
                },
                {
                    "side": "arm32_source",
                    "mnemonic": "cmp",
                    "effect_id": "c" * 64,
                    "operands": (
                        {"type": "register", "name": "r0"},
                        {"type": "immediate", "value": 0x8000_0000},
                    ),
                    "register_writes": ("cpsr",),
                },
            ),
        )
        neutral_plan = plan_mproj_nzcv_repair(neutral)
        movs_plan = plan_mproj_nzcv_repair(movs)
        registers = (0, 0, 0, *([0] * 12))

        self.assertIsNotNone(neutral_plan)
        self.assertIsNone(plan_mproj_nzcv_repair(vmrs))
        self.assertEqual(
            neutral_plan.apply(
                initial_cpsr=0xB0000010,
                cache_cpsr=0x40000010,
                final_gprs=registers,
            ),
            0xB0000010,
        )
        self.assertIsNotNone(movs_plan)
        self.assertEqual(
            movs_plan.apply(
                initial_cpsr=0x30000010,
                cache_cpsr=0x00000010,
                final_gprs=registers,
            ),
            0x70000010,
        )
        self.assertIsNone(plan_mproj_nzcv_repair(near_miss))
        self.assertIsNone(plan_mproj_nzcv_repair(consumed_before_boundary))
        compare_plan = plan_mproj_nzcv_repair(compare_chain)
        self.assertIsNotNone(compare_plan)
        self.assertEqual(compare_plan.family, "cmp")
        self.assertEqual(
            compare_plan.apply(
                initial_cpsr=0xF000_0010,
                cache_cpsr=0x10,
                final_gprs=(0x7FFF_FFFF, *([0] * 14)),
            ),
            0x9000_0010,
        )

    def test_cache_operand_integer_flags_preserve_logical_carry_and_borrow(self) -> None:
        import capstone
        import unicorn
        from unicorn import arm64_const

        def register(index: int) -> SimpleNamespace:
            return SimpleNamespace(type=capstone.CS_OP_REG, reg=index)

        immediate = SimpleNamespace(type=capstone.CS_OP_IMM, imm=8)
        shift = SimpleNamespace(
            mnemonic="lsl",
            operands=(register(6), register(6), immediate),
            reg_name=lambda value: f"w{value}",
        )
        logical = SimpleNamespace(
            mnemonic="orr",
            operands=(register(5), register(5), register(6)),
            reg_name=lambda value: f"w{value}",
        )
        source_effects = (
            {
                "side": "arm32_source",
                "mnemonic": "lsls",
                "operands": (
                    {"type": "register", "name": "r6"},
                    {"type": "register", "name": "r6"},
                    {"type": "immediate", "value": 8},
                ),
            },
            {
                "side": "arm32_source",
                "mnemonic": "orrs",
                "operands": (
                    {"type": "register", "name": "r5"},
                    {"type": "register", "name": "r6"},
                ),
            },
        )
        paired = _pair_cache_integer_flag_effects(
            unit=SimpleNamespace(
                cache_start=0x1000,
                cache_end=0x1008,
                normalized_effects=source_effects,
            ),
            decoded={0x1000: shift, 0x1004: logical},
        )
        self.assertEqual(tuple(paired), (0x1000, 0x1004))

        shifted_source = {
            "side": "arm32_source",
            "mnemonic": "orrs",
            "operands": (
                {"type": "register", "name": "r0"},
                {"type": "register", "name": "r1"},
                {
                    "type": "register",
                    "name": "r2",
                    "shift_type": 2,
                    "shift_value": 12,
                },
            ),
        }
        shifted_cache = SimpleNamespace(
            mnemonic="orr",
            operands=(
                register(0),
                register(1),
                SimpleNamespace(
                    type=capstone.CS_OP_REG,
                    reg=2,
                    shift=SimpleNamespace(type=1, value=12),
                ),
            ),
            reg_name=lambda value: f"w{value}",
        )
        shifted_paired = _pair_cache_integer_flag_effects(
            unit=SimpleNamespace(
                cache_start=0x1100,
                cache_end=0x1104,
                normalized_effects=(shifted_source,),
            ),
            decoded={0x1100: shifted_cache},
        )
        self.assertEqual(tuple(shifted_paired), (0x1100,))
        shifted_mismatch = {
            **shifted_source,
            "operands": (
                *shifted_source["operands"][:-1],
                {**shifted_source["operands"][-1], "shift_value": 11},
            ),
        }
        self.assertEqual(
            _pair_cache_integer_flag_effects(
                unit=SimpleNamespace(
                    cache_start=0x1100,
                    cache_end=0x1104,
                    normalized_effects=(shifted_mismatch,),
                ),
                decoded={0x1100: shifted_cache},
            ),
            {},
        )

        engine = unicorn.Uc(unicorn.UC_ARCH_ARM64, unicorn.UC_MODE_ARM)
        engine.reg_write(arm64_const.UC_ARM64_REG_W6, 0x0180_0000)
        shifted = _project_arm32_integer_nzcv(
            engine=engine,
            effect={
                "mnemonic": "lsls",
                "operands": (
                    {"type": "register", "name": "r6"},
                    {"type": "register", "name": "r6"},
                    {"type": "immediate", "value": 8},
                ),
            },
            prior_nzcv=0x1000_0000,
        )
        self.assertEqual(shifted, 0xB000_0000)

        engine.reg_write(arm64_const.UC_ARM64_REG_W5, 0)
        engine.reg_write(arm64_const.UC_ARM64_REG_W6, 0x8000_0000)
        combined = _project_arm32_integer_nzcv(
            engine=engine,
            effect={
                "mnemonic": "orrs",
                "operands": (
                    {"type": "register", "name": "r5"},
                    {"type": "register", "name": "r6"},
                ),
            },
            prior_nzcv=shifted,
        )
        self.assertEqual(combined, 0xB000_0000)

        engine.reg_write(arm64_const.UC_ARM64_REG_W0, 0)
        engine.reg_write(arm64_const.UC_ARM64_REG_W1, 0)
        subtracted = _project_arm32_integer_nzcv(
            engine=engine,
            effect={
                "mnemonic": "sbcs",
                "operands": (
                    {"type": "register", "name": "r0"},
                    {"type": "register", "name": "r0"},
                    {"type": "register", "name": "r1"},
                ),
            },
            prior_nzcv=0,
        )
        self.assertEqual(subtracted, 0x8000_0000)

    def test_cache_operand_shift_flags_cover_arm32_register_count_edges(self) -> None:
        import capstone
        import unicorn
        from unicorn import arm64_const

        def register(index: int) -> SimpleNamespace:
            return SimpleNamespace(type=capstone.CS_OP_REG, reg=index)

        def instruction(mnemonic: str) -> SimpleNamespace:
            return SimpleNamespace(
                mnemonic=mnemonic,
                operands=(register(0), register(1), register(2)),
                reg_name=lambda value: f"w{value}",
            )

        def effect(mnemonic: str) -> dict[str, object]:
            return {
                "side": "arm32_source",
                "mnemonic": mnemonic,
                "operands": (
                    {"type": "register", "name": "r0"},
                    {"type": "register", "name": "r1"},
                    {"type": "register", "name": "r2"},
                ),
            }

        effects = tuple(
            effect(mnemonic) for mnemonic in ("lsls", "lsrs", "asrs", "rors")
        )
        paired = _pair_cache_integer_flag_effects(
            unit=SimpleNamespace(
                cache_start=0x1000,
                cache_end=0x1010,
                normalized_effects=effects,
            ),
            decoded={
                0x1000: instruction("lsl"),
                0x1004: instruction("lsr"),
                0x1008: instruction("asr"),
                0x100C: instruction("ror"),
            },
        )
        self.assertEqual(tuple(paired), (0x1000, 0x1004, 0x1008, 0x100C))

        two_operand = {
            "side": "arm32_source",
            "mnemonic": "rors",
            "operands": (
                {"type": "register", "name": "r1"},
                {"type": "register", "name": "r2"},
            ),
        }
        paired_two_operand = _pair_cache_integer_flag_effects(
            unit=SimpleNamespace(
                cache_start=0x1100,
                cache_end=0x1104,
                normalized_effects=(two_operand,),
            ),
            decoded={
                0x1100: SimpleNamespace(
                    mnemonic="rorv",
                    operands=(register(1), register(1), register(2)),
                    reg_name=lambda value: f"w{value}",
                )
            },
        )
        self.assertEqual(tuple(paired_two_operand), (0x1100,))

        engine = unicorn.Uc(unicorn.UC_ARCH_ARM64, unicorn.UC_MODE_ARM)
        cases = (
            ("lsls", 0x0000_0001, 0, 0x3000_0000),
            ("lsls", 0x0000_0001, 32, 0x7000_0000),
            ("lsls", 0x0000_0001, 33, 0x5000_0000),
            ("lsls", 0x0000_0001, 256, 0x3000_0000),
            ("lsrs", 0x8000_0000, 0, 0xB000_0000),
            ("lsrs", 0x8000_0000, 32, 0x7000_0000),
            ("lsrs", 0x8000_0000, 33, 0x5000_0000),
            ("lsrs", 0x8000_0000, 256, 0xB000_0000),
            ("asrs", 0x8000_0000, 0, 0xB000_0000),
            ("asrs", 0x8000_0000, 32, 0xB000_0000),
            ("asrs", 0x8000_0000, 33, 0xB000_0000),
            ("asrs", 0x8000_0000, 256, 0xB000_0000),
            ("rors", 0x0000_0001, 0, 0x3000_0000),
            ("rors", 0x0000_0001, 32, 0x1000_0000),
            ("rors", 0x0000_0001, 33, 0xB000_0000),
            ("rors", 0x0000_0001, 64, 0x1000_0000),
            ("rors", 0x0000_0001, 256, 0x3000_0000),
        )
        for mnemonic, source, count, expected in cases:
            with self.subTest(mnemonic=mnemonic, count=count):
                engine.reg_write(arm64_const.UC_ARM64_REG_W1, source)
                engine.reg_write(arm64_const.UC_ARM64_REG_W2, count)
                projected = _project_arm32_integer_nzcv(
                    engine=engine,
                    effect=effect(mnemonic),
                    prior_nzcv=0x3000_0000,
                )
                self.assertEqual(projected, expected)

    def test_cache_operand_rrx_flags_and_shift_pairing_fail_closed(self) -> None:
        import capstone
        import unicorn
        from unicorn import arm64_const

        def register(index: int) -> SimpleNamespace:
            return SimpleNamespace(type=capstone.CS_OP_REG, reg=index)

        immediate = SimpleNamespace(type=capstone.CS_OP_IMM, imm=1)
        cache_rrx = SimpleNamespace(
            mnemonic="extr",
            operands=(register(0), register(1), register(1), immediate),
            reg_name=lambda value: f"w{value}",
        )
        source_rrx = {
            "side": "arm32_source",
            "mnemonic": "rrxs",
            "operands": (
                {"type": "register", "name": "r0"},
                {"type": "register", "name": "r1"},
            ),
        }
        paired = _pair_cache_integer_flag_effects(
            unit=SimpleNamespace(
                cache_start=0x2000,
                cache_end=0x2004,
                normalized_effects=(source_rrx,),
            ),
            decoded={0x2000: cache_rrx},
        )
        self.assertEqual(tuple(paired), (0x2000,))

        shifted_source = {
            **source_rrx,
            "operands": (
                {"type": "register", "name": "r0"},
                {
                    "type": "register",
                    "name": "r1",
                    "shift_type": 7,
                    "shift_register": "r2",
                },
            ),
        }
        rejected = _pair_cache_integer_flag_effects(
            unit=SimpleNamespace(
                cache_start=0x2000,
                cache_end=0x2004,
                normalized_effects=(shifted_source,),
            ),
            decoded={0x2000: cache_rrx},
        )
        self.assertEqual(rejected, {})

        engine = unicorn.Uc(unicorn.UC_ARCH_ARM64, unicorn.UC_MODE_ARM)
        engine.reg_write(arm64_const.UC_ARM64_REG_W1, 1)
        self.assertEqual(
            _project_arm32_integer_nzcv(
                engine=engine,
                effect=source_rrx,
                prior_nzcv=0x3000_0000,
            ),
            0xB000_0000,
        )
        self.assertEqual(
            _project_arm32_integer_nzcv(
                engine=engine,
                effect=source_rrx,
                prior_nzcv=0x1000_0000,
            ),
            0x7000_0000,
        )

    def test_arm32_q_and_ge_projection_covers_saturation_and_lane_edges(self) -> None:
        def reg(name: str) -> dict[str, object]:
            return {"type": "register", "name": name}

        def imm(value: int) -> dict[str, object]:
            return {"type": "immediate", "value": value}

        def project(
            mnemonic: str,
            operands: tuple[dict[str, object], ...],
            *,
            r1: int,
            r2: int = 0,
            cpsr: int = 0xA000_0010,
        ) -> int | None:
            gprs = [0] * 15
            gprs[1], gprs[2] = r1, r2
            return _project_arm32_q_ge_unit(
                unit=SimpleNamespace(
                    normalized_effects=(
                        {
                            "side": "arm32_source",
                            "mnemonic": mnemonic,
                            "condition": "al",
                            "operands": operands,
                        },
                    )
                ),
                initial_cpsr=cpsr,
                initial_gprs=tuple(gprs),
            )

        three_registers = (reg("r0"), reg("r1"), reg("r2"))
        self.assertEqual(
            project("qadd", three_registers, r1=0x7FFF_FFFF, r2=1),
            0xA800_0010,
        )
        self.assertEqual(
            project("qadd", three_registers, r1=1, r2=1, cpsr=0xA800_0010),
            0xA800_0010,
        )
        self.assertEqual(
            project("qdadd", three_registers, r1=0, r2=0x4000_0000),
            0xA800_0010,
        )
        self.assertEqual(
            project("ssat", (reg("r0"), imm(8), reg("r1")), r1=128),
            0xA800_0010,
        )
        self.assertEqual(
            project("usat", (reg("r0"), imm(8), reg("r1")), r1=0xFFFF_FFFF),
            0xA800_0010,
        )

        self.assertEqual(
            project("sadd8", three_registers, r1=0x0180_FF7F, r2=0xFFFF_0001),
            0xA009_0010,
        )
        self.assertEqual(
            project("uadd8", three_registers, r1=0x00FF_00FF, r2=0x0100_FF01),
            0xA001_0010,
        )
        self.assertEqual(
            project("sasx", three_registers, r1=0xFFFF_0001, r2=0x0002_0001),
            0xA00C_0010,
        )
        self.assertEqual(
            project("usax", three_registers, r1=0xFFFF_0001, r2=0x0002_0001),
            0xA00C_0010,
        )
        self.assertEqual(mproj_cpsr_with_ge(0xF80F_0010, 5), 0xF805_0010)
        with self.assertRaises(MprojCacheError):
            mproj_cpsr_with_ge(0, 16)

    def test_arm32_q_ge_projection_and_recipes_fail_closed_and_track_liveness(self) -> None:
        operands = (
            {"type": "register", "name": "r0"},
            {"type": "register", "name": "r1"},
            {"type": "register", "name": "r2"},
        )
        rejected = _project_arm32_q_ge_unit(
            unit=SimpleNamespace(
                normalized_effects=(
                    {
                        "side": "arm32_source",
                        "mnemonic": "mov",
                        "register_writes": ("r1",),
                    },
                    {
                        "side": "arm32_source",
                        "mnemonic": "qadd",
                        "operands": operands,
                    },
                )
            ),
            initial_cpsr=0,
            initial_gprs=(0,) * 15,
        )
        conditional = _project_arm32_q_ge_unit(
            unit=SimpleNamespace(
                normalized_effects=(
                    {
                        "side": "arm32_source",
                        "mnemonic": "qadd",
                        "condition": "ne",
                        "operands": operands,
                    },
                )
            ),
            initial_cpsr=0,
            initial_gprs=(0,) * 15,
        )
        self.assertIsNone(rejected)
        self.assertIsNone(conditional)

        selected = _project_arm32_sel_unit(
            unit=SimpleNamespace(
                normalized_effects=(
                    {
                        "side": "arm32_source",
                        "mnemonic": "sel",
                        "operands": operands,
                    },
                )
            ),
            initial_cpsr=mproj_cpsr_with_ge(0, 0b0101),
            initial_gprs=(0, 0x1122_3344, 0xAABB_CCDD, *([0] * 12)),
        )
        self.assertEqual(selected, (0, 0xAA22_CC44))

        rejected_sel = _project_arm32_sel_unit(
            unit=SimpleNamespace(
                normalized_effects=(
                    {
                        "side": "arm32_source",
                        "mnemonic": "msr",
                        "register_writes": ("cpsr",),
                    },
                    {
                        "side": "arm32_source",
                        "mnemonic": "sel",
                        "operands": operands,
                    },
                )
            ),
            initial_cpsr=0,
            initial_gprs=(0,) * 15,
        )
        self.assertIsNone(rejected_sel)

        obligations = _relevant_state_obligations(
            (
                {
                    "side": "arm32_source",
                    "mnemonic": "sel",
                    "register_reads": ("cpsr", "r1", "r2"),
                    "register_writes": ("r0",),
                },
            )
        )
        families = {item["recipe_family"] for item in obligations}
        classes = set(obligations[0]["relevance_classes"])
        self.assertTrue({"cpsr_ge:0", "cpsr_ge:5", "cpsr_ge:a", "cpsr_ge:f"} <= families)
        self.assertIn("guest_cpsr_ge_lane_live", classes)

    def test_executable_integer_flag_steps_run_arm32_edge_semantics(self) -> None:
        import unicorn
        from unicorn import arm64_const, arm_const

        code = 0x10_0000
        done = code + 0x1000
        state_address = 0x20_0000
        cases = (
            ("adds", (0, 0xFFFF_FFFF, 1), 0, 0x6000_0000, False),
            ("subs", (0, 0, 1), 0, 0x8000_0000, False),
            ("orrs", (0, 0, 0), 0x3000_0000, 0x7000_0000, False),
            ("lsls", (0, 1, 32), 0x1000_0000, 0x7000_0000, False),
            ("asrs", (0, 0x8000_0000, 32), 0x1000_0000, 0xB000_0000, False),
            ("rrxs", (0, 1), 0x3000_0000, 0xB000_0000, False),
            ("lsls", (0, 0x8000_0001, 0), 0x3000_0000, 0xB000_0000, True),
            ("lsls", (0, 1, 32), 0x1000_0000, 0x7000_0000, True),
            ("lsls", (0, 1, 33), 0x3000_0000, 0x5000_0000, True),
            ("lsrs", (0, 0x8000_0000, 32), 0x1000_0000, 0x7000_0000, True),
            ("lsrs", (0, 0x8000_0000, 33), 0x3000_0000, 0x5000_0000, True),
            ("asrs", (0, 0x8000_0000, 33), 0x1000_0000, 0xB000_0000, True),
            ("rors", (0, 0x8000_0001, 32), 0x1000_0000, 0xB000_0000, True),
            ("rors", (0, 0x8000_0001, 0x100), 0x3000_0000, 0xB000_0000, True),
        )
        for index, (mnemonic, values, prior, expected, register_amount) in enumerate(cases):
            operands = tuple(
                {"type": "register", "name": f"r{operand_index}"}
                for operand_index in range(len(values))
            )
            if mnemonic in {"lsls", "lsrs", "asrs", "rors"} and not register_amount:
                operands = (
                    {"type": "register", "name": "r0"},
                    {"type": "register", "name": "r1"},
                    {"type": "immediate", "value": values[2]},
                )
            artifact = build_mproj_executable_integer_flag_step_repair(
                effect={
                    "effect_id": str(index),
                    "mnemonic": mnemonic,
                    "operands": operands,
                },
                original_cache_bytes=bytes.fromhex("1f2003d5"),
                sidecar_address=code,
                state_address=state_address,
            )
            self.assertIsNotNone(artifact)
            self.assertLessEqual(len(artifact.sidecar_bytes), 0x100)
            engine = unicorn.Uc(unicorn.UC_ARCH_ARM64, unicorn.UC_MODE_ARM)
            engine.mem_map(code, 0x2000)
            engine.mem_map(state_address, 0x1000)
            engine.mem_write(code, artifact.sidecar_bytes)
            image = bytearray(0x40)
            image[:8] = prior.to_bytes(8, "little")
            for operand_index, value in enumerate(values):
                start = 8 * (operand_index + 1)
                image[start:start + 8] = value.to_bytes(8, "little")
            engine.mem_write(state_address, bytes(image))
            engine.reg_write(arm64_const.UC_ARM64_REG_X19, done)
            engine.emu_start(
                code, done, count=artifact.instruction_count + 1
            )
            self.assertEqual(
                engine.reg_read(arm64_const.UC_ARM64_REG_NZCV) & 0xF000_0000,
                expected,
                (mnemonic, values, register_amount),
            )

        rejected = build_mproj_executable_integer_flag_step_repair(
            effect={
                "effect_id": "near-miss",
                "mnemonic": "orrs",
                "operands": (
                    {
                        "type": "register", "name": "r0",
                        "shift_type": 1,
                        "shift_value": 3,
                    },
                    {"type": "register", "name": "r1"},
                ),
            },
            original_cache_bytes=bytes.fromhex("1f2003d5"),
            sidecar_address=code,
            state_address=state_address,
        )
        self.assertIsNone(rejected)

        opcodes = {
            "ands": 0,
            "eors": 1,
            "tst": 8,
            "teq": 9,
            "cmp": 10,
            "orrs": 12,
            "bics": 14,
            "mvns": 15,
        }
        immediate_shift_bits = {1: 2, 2: 0, 3: 1, 4: 3, 5: 3}
        register_shift_bits = {6: 2, 7: 0, 8: 1, 9: 3}

        def arm_writer_bytes(
            mnemonic: str,
            operands: tuple[dict[str, object], ...],
        ) -> bytes:
            destination = int(str(operands[0]["name"])[1:])
            right = operands[-1]
            right_register = int(str(right["name"])[1:])
            if mnemonic in {"tst", "teq", "cmp"}:
                left = destination
                destination = 0
            elif mnemonic == "mvns":
                left = 0
            else:
                left_operand = operands[0] if len(operands) == 2 else operands[1]
                left = int(str(left_operand["name"])[1:])
            shift_type = int(right["shift_type"])
            if shift_type in register_shift_bits:
                count = int(str(right["shift_register"])[1:])
                operand2 = (
                    (count << 8)
                    | (register_shift_bits[shift_type] << 5)
                    | (1 << 4)
                    | right_register
                )
            else:
                amount = int(right["shift_value"])
                encoded_amount = (
                    0 if shift_type in {1, 3, 5} and amount in {0, 32}
                    else amount
                )
                operand2 = (
                    (encoded_amount << 7)
                    | (immediate_shift_bits[shift_type] << 5)
                    | right_register
                )
            word = (
                0xE000_0000
                | (opcodes[mnemonic] << 21)
                | (1 << 20)
                | (left << 16)
                | (destination << 12)
                | operand2
            )
            return word.to_bytes(4, "little")

        shifted_cases = (
            ("ands", 2, 1, None, (0, 0xFFFF_FFFF, 0x8000_0000), 0x1000_0000),
            ("bics", 3, 32, None, (0, 0xFFFF_FFFF, 0x8000_0000), 0x1000_0000),
            ("eors", 1, 32, None, (0, 0, 0x8000_0000), 0x1000_0000),
            ("orrs", 4, 1, None, (0, 0, 1), 0x1000_0000),
            ("mvns", 5, 0, None, (0, 1), 0x3000_0000),
            ("tst", 7, None, 0, (0xFFFF_FFFF, 1), 0x3000_0000),
            ("teq", 8, None, 32, (0, 0x8000_0000), 0x1000_0000),
            ("cmp", 3, 1, None, (0x7FFF_FFFF, 0xFFFF_FFFE), 0),
            ("orrs", 6, None, 33, (0, 0, 0x8000_0000), 0x1000_0000),
            ("orrs", 9, None, 256, (0, 0, 1), 0x3000_0000),
        )
        arm_code = 0x30_0000
        for case_index, (
            mnemonic,
            shift_type,
            shift_value,
            register_count,
            values,
            prior,
        ) in enumerate(shifted_cases):
            with self.subTest(shifted_logical=mnemonic, count=register_count):
                operands = tuple(
                    {"type": "register", "name": f"r{operand_index}"}
                    for operand_index in range(len(values))
                )
                shifted_right = {**operands[-1], "shift_type": shift_type}
                if register_count is None:
                    shifted_right["shift_value"] = shift_value
                else:
                    shifted_right["shift_register"] = "r3"
                operands = (*operands[:-1], shifted_right)

                arm = unicorn.Uc(unicorn.UC_ARCH_ARM, unicorn.UC_MODE_ARM)
                arm.mem_map(arm_code, 0x1000)
                arm.mem_write(arm_code, arm_writer_bytes(mnemonic, operands))
                for operand_index, value in enumerate(values):
                    arm.reg_write(
                        getattr(
                            arm_const,
                            f"UC_ARM_REG_R{operand_index}",
                        ),
                        value,
                    )
                if register_count is not None:
                    arm.reg_write(arm_const.UC_ARM_REG_R3, register_count)
                arm.reg_write(arm_const.UC_ARM_REG_CPSR, prior | 0x10)
                arm.emu_start(arm_code, arm_code + 4, count=1)
                arm_nzcv = (
                    arm.reg_read(arm_const.UC_ARM_REG_CPSR)
                    & 0xF000_0000
                )

                artifact = build_mproj_executable_integer_flag_step_repair(
                    effect={
                        "effect_id": f"shifted-{case_index}",
                        "mnemonic": mnemonic,
                        "operands": operands,
                    },
                    original_cache_bytes=bytes.fromhex("1f2003d5"),
                    sidecar_address=code,
                    state_address=state_address,
                )
                self.assertIsNotNone(artifact)
                self.assertLessEqual(len(artifact.sidecar_bytes), 0x100)
                native = unicorn.Uc(
                    unicorn.UC_ARCH_ARM64, unicorn.UC_MODE_ARM
                )
                native.mem_map(code, 0x2000)
                native.mem_map(state_address, 0x1000)
                native.mem_write(code, artifact.sidecar_bytes)
                image = bytearray(0x40)
                image[:8] = prior.to_bytes(8, "little")
                for operand_index, value in enumerate(values):
                    start = 8 * (operand_index + 1)
                    image[start:start + 8] = value.to_bytes(8, "little")
                if register_count is not None:
                    start = 8 * (len(values) + 1)
                    image[start:start + 8] = register_count.to_bytes(8, "little")
                native.mem_write(state_address, bytes(image))
                native.reg_write(arm64_const.UC_ARM64_REG_X19, done)
                native.emu_start(
                    code, done, count=artifact.instruction_count + 1
                )
                self.assertEqual(
                    native.reg_read(arm64_const.UC_ARM64_REG_NZCV)
                    & 0xF000_0000,
                    arm_nzcv,
                )

        immediate_cases = (
            ("tst", (0xFFFF_FFFF, 1), 0, 1, "preserve", 0x3000_0000),
            ("ands", (0, 0xFFFF_FFFF, 0x8000_0000), 1, 2, 1, 0),
        )
        for case_index, (
            mnemonic,
            values,
            rotate,
            immediate_byte,
            carry_owner,
            prior,
        ) in enumerate(immediate_cases):
            with self.subTest(logical_immediate=mnemonic, rotate=rotate):
                operands = tuple(
                    {"type": "register", "name": f"r{operand_index}"}
                    for operand_index in range(len(values) - 1)
                ) + ({"type": "immediate", "value": values[-1]},)
                destination = 0
                left = 0 if mnemonic == "tst" else 1
                word = (
                    0xE000_0000
                    | (1 << 25)
                    | (opcodes[mnemonic] << 21)
                    | (1 << 20)
                    | (left << 16)
                    | (destination << 12)
                    | (rotate << 8)
                    | immediate_byte
                )
                arm = unicorn.Uc(unicorn.UC_ARCH_ARM, unicorn.UC_MODE_ARM)
                arm.mem_map(arm_code, 0x1000)
                arm.mem_write(arm_code, word.to_bytes(4, "little"))
                for operand_index, value in enumerate(values[:-1]):
                    arm.reg_write(
                        getattr(arm_const, f"UC_ARM_REG_R{operand_index}"),
                        value,
                    )
                arm.reg_write(arm_const.UC_ARM_REG_CPSR, prior | 0x10)
                arm.emu_start(arm_code, arm_code + 4, count=1)
                arm_nzcv = (
                    arm.reg_read(arm_const.UC_ARM_REG_CPSR) & 0xF000_0000
                )

                artifact = build_mproj_executable_integer_flag_step_repair(
                    effect={
                        "effect_id": f"immediate-{case_index}",
                        "mnemonic": mnemonic,
                        "operands": operands,
                        "logical_immediate_carry": carry_owner,
                    },
                    original_cache_bytes=bytes.fromhex("1f2003d5"),
                    sidecar_address=code,
                    state_address=state_address,
                )
                self.assertIsNotNone(artifact)
                native = unicorn.Uc(
                    unicorn.UC_ARCH_ARM64, unicorn.UC_MODE_ARM
                )
                native.mem_map(code, 0x2000)
                native.mem_map(state_address, 0x1000)
                native.mem_write(code, artifact.sidecar_bytes)
                image = bytearray(0x40)
                image[:8] = prior.to_bytes(8, "little")
                for operand_index, value in enumerate(values):
                    start = 8 * (operand_index + 1)
                    image[start:start + 8] = value.to_bytes(8, "little")
                native.mem_write(state_address, bytes(image))
                native.reg_write(arm64_const.UC_ARM64_REG_X19, done)
                native.emu_start(
                    code, done, count=artifact.instruction_count + 1
                )
                self.assertEqual(
                    native.reg_read(arm64_const.UC_ARM64_REG_NZCV)
                    & 0xF000_0000,
                    arm_nzcv,
                )

    def test_cache_paired_access_address_materializes_base_and_index(self) -> None:
        import capstone
        import unicorn
        from unicorn import arm64_const

        decoder = capstone.Cs(
            capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN
        )
        decoder.detail = True
        instruction = next(
            decoder.disasm((0xB8657880).to_bytes(4, "little"), 0x1000)
        )
        engine = unicorn.Uc(unicorn.UC_ARCH_ARM64, unicorn.UC_MODE_ARM)
        engine.reg_write(arm64_const.UC_ARM64_REG_X4, 0x1111)
        engine.reg_write(arm64_const.UC_ARM64_REG_X5, 3)
        materialized = _materialize_cache_paired_access_address(
            engine,
            instruction,
            semantic_address=0x3000_8020,
        )
        self.assertIsNotNone(materialized)
        self.assertEqual(
            engine.reg_read(arm64_const.UC_ARM64_REG_X4),
            0x3000_8020 - 12,
        )

    def test_executable_nzcv_chain_sidecar_matches_reference_semantics(self) -> None:
        import unicorn
        from unicorn import arm64_const

        effects = (
            {
                "side": "arm32_source",
                "mnemonic": "movs",
                "effect_id": "6" * 64,
                "isa_state": "thumb",
                "size": 2,
                "operands": (
                    {"type": "register", "name": "r3"},
                    {"type": "immediate", "value": 0x80},
                ),
            },
            {
                "side": "arm32_source",
                "mnemonic": "lsls",
                "effect_id": "7" * 64,
                "isa_state": "thumb",
                "size": 2,
                "operands": (
                    {"type": "register", "name": "r3"},
                    {"type": "register", "name": "r3"},
                    {"type": "immediate", "value": 2},
                ),
            },
            {
                "side": "arm32_source",
                "mnemonic": "movs",
                "effect_id": "8" * 64,
                "isa_state": "thumb",
                "size": 2,
                "operands": (
                    {"type": "register", "name": "r2"},
                    {"type": "immediate", "value": 0},
                ),
            },
        )
        unit = SimpleNamespace(unit_id="9" * 64, normalized_effects=effects)
        prelude = 0x10_0000
        postlude = prelude + 0x1000
        done = prelude + 0x2000
        state_address = 0x20_0000
        original_entry = 0x30_0000
        artifact = build_mproj_executable_nzcv_repair(
            unit=unit,
            original_cache_bytes=bytes.fromhex("1f2003d5"),
            prelude_address=prelude,
            postlude_address=postlude,
            state_address=state_address,
            original_entry_address=original_entry,
        )
        self.assertIsNotNone(artifact)
        engine = unicorn.Uc(unicorn.UC_ARCH_ARM64, unicorn.UC_MODE_ARM)
        for address in (prelude, state_address, original_entry):
            engine.mem_map(address, 0x1000, unicorn.UC_PROT_ALL)
        engine.mem_map(postlude, 0x2000, unicorn.UC_PROT_ALL)
        engine.mem_write(postlude, artifact.postlude_bytes)
        engine.mem_write(original_entry, bytes.fromhex("1f2003d5"))
        initial = 0x3000_0000
        engine.mem_write(state_address, initial.to_bytes(8, "little"))
        engine.reg_write(arm64_const.UC_ARM64_REG_NZCV, initial)
        self.assertEqual(
            int.from_bytes(engine.mem_read(state_address, 8), "little")
            & 0xF000_0000,
            initial,
        )
        engine.reg_write(arm64_const.UC_ARM64_REG_NZCV, 0xA000_0000)
        engine.reg_write(arm64_const.UC_ARM64_REG_X19, done)
        engine.emu_start(postlude, done, count=artifact.instruction_count + 1)
        expected = artifact.plan.apply(
            initial_cpsr=initial,
            cache_cpsr=0x10,
            final_gprs=(0,) * 15,
        )
        self.assertEqual(
            engine.reg_read(arm64_const.UC_ARM64_REG_NZCV) & 0xF000_0000,
            expected & 0xF000_0000,
        )
        record = artifact.as_record()
        self.assertEqual(record["original_cache_bytes"], "1f2003d5")
        self.assertNotEqual(record["rewritten_bytes"], record["original_cache_bytes"])

        compare_unit = SimpleNamespace(
            unit_id="a" * 64,
            normalized_effects=(
                {
                    "side": "arm32_source",
                    "mnemonic": "cmp",
                    "effect_id": "b" * 64,
                    "operands": (
                        {"type": "register", "name": "r0"},
                        {"type": "immediate", "value": 0x8000_0000},
                    ),
                    "register_writes": ("cpsr",),
                },
            ),
        )
        compare_artifact = build_mproj_executable_nzcv_repair(
            unit=compare_unit,
            original_cache_bytes=bytes.fromhex("1f2003d5"),
            prelude_address=prelude,
            postlude_address=postlude,
            state_address=state_address,
            original_entry_address=original_entry,
        )
        self.assertIsNotNone(compare_artifact)
        compare_engine = unicorn.Uc(unicorn.UC_ARCH_ARM64, unicorn.UC_MODE_ARM)
        compare_engine.mem_map(postlude, 0x2000, unicorn.UC_PROT_ALL)
        compare_engine.mem_write(postlude, compare_artifact.postlude_bytes)
        compare_engine.reg_write(arm64_const.UC_ARM64_REG_X0, 0x7FFF_FFFF)
        compare_engine.reg_write(arm64_const.UC_ARM64_REG_NZCV, 0)
        compare_engine.reg_write(arm64_const.UC_ARM64_REG_X19, done)
        compare_engine.emu_start(
            postlude,
            done,
            count=compare_artifact.instruction_count + 1,
        )
        self.assertEqual(
            compare_engine.reg_read(arm64_const.UC_ARM64_REG_NZCV)
            & 0xF000_0000,
            0x9000_0000,
        )

    def test_unit_derived_stack_state_bounds_dynamic_and_large_adjustments(self) -> None:
        recipe = next(
            item
            for item in generate_mproj_state_recipes(master_seed=0x4E5334)
            if item.family == "scalar:guest_data_pointers"
        )
        key = MprojDispatchKey(0x1000, MprojIsaState.ARM, 0)
        state = materialize_mproj_generated_state(key=key, recipe=recipe)
        unit = SimpleNamespace(
            normalized_effects=(
                {
                    "side": "arm32_source",
                    "mnemonic": "sub",
                    "operands": (
                        {"type": "register", "name": "sp"},
                        {"type": "register", "name": "sp"},
                        {"type": "register", "name": "r3"},
                    ),
                },
                {
                    "side": "arm32_source",
                    "mnemonic": "add",
                    "operands": (
                        {"type": "register", "name": "sp"},
                        {"type": "register", "name": "sp"},
                        {"type": "immediate", "value": 32768},
                    ),
                },
            )
        )
        bounded = _materialize_bounded_stack_state(state=state, unit=unit)
        pointer = bounded.boundary.guest_stack.pointer
        self.assertEqual(bounded.boundary.gpr_r0_r14[3], 1)
        self.assertEqual(bounded.boundary.gpr_r0_r14[13], pointer)
        self.assertGreaterEqual(pointer - 1, GUEST_STACK_BASE)
        self.assertLessEqual(
            pointer - 1 + 32768,
            GUEST_STACK_BASE + GUEST_REGION_SIZE,
        )

    def test_static_closure_promotes_unique_overlapping_source_mass(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source.o"
            cache_path = root / "source.mproj"
            write_arm_elf(source)
            _write_portable_cache(cache_path, source)
            base_cache = parse_mproj_cache(cache_path)
            raw_profile = bytearray(48)
            raw_profile[32:36] = (1).to_bytes(4, "little")
            cache = replace(
                base_cache,
                fragment_hash_slots=(0, 1),
                fragments=(
                    MprojFragment(
                        base_cache.fragments[0].guest_id,
                        0,
                        0,
                        0,
                        0,
                        code=bytes.fromhex("c0035fd6"),
                    ),
                    MprojFragment(
                        base_cache.fragments[0].guest_id,
                        1,
                        0,
                        1,
                        0,
                        code=b"\xff" * 4,
                    ),
                ),
                futures=(),
                binding_profiles=(
                    MprojBindingProfile(bytes(raw_profile)),
                    MprojBindingProfile(bytes(raw_profile)),
                ),
                code_size=8,
                code_image_size=8,
                code=bytes.fromhex("c0035fd6") + b"\xff" * 4,
                code_image=bytes.fromhex("c0035fd6") + b"\xff" * 4,
            )
            graph = build_mproj_fragment_graph(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
                baseline_id="d" * 64,
            )
            closure = analyze_mproj_static_closure(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
                graph_report=graph.report,
                graph_records=(item.as_record() for item in graph.records),
            )
            packets, rejected = scan_elf(source)
            report, _ = measure_mproj_source_coverage(
                cache=cache,
                source_path=source,
                graph_report=graph.report,
                graph_records=(item.as_record() for item in graph.records),
                packets=packets,
                static_closure_report=closure.report,
                static_closure_records=(
                    item.as_record() for item in closure.decisions
                ),
            )
            stale = {**graph.report, "runtime_sha256": "e" * 64}
            with self.assertRaisesRegex(MprojCacheError, "identity|stale"):
                analyze_mproj_static_closure(
                    cache=cache,
                    source_path=source,
                    runtime_sha256="c" * 64,
                    graph_report=stale,
                    graph_records=(
                        item.as_record() for item in graph.records
                    ),
                )

        self.assertEqual(rejected, [])
        self.assertEqual(closure.report["e2_records"], 1)
        self.assertEqual(report["denominator"]["instructions"], 2)
        self.assertEqual(
            report["certainty_cumulative"]["E2_or_stronger_instructions"], 2
        )
        self.assertEqual(report["exact_instruction_status"]["E2"], 2)

    def test_static_closure_uses_reachable_code_and_corrected_a64_access(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source.o"
            cache_path = root / "source.mproj"
            write_arm_elf(source)
            _write_portable_cache(cache_path, source)
            parsed = parse_mproj_cache(cache_path)
            # FMOV (immediate) writes S23; RET ends the reachable CFG.  The
            # trailing LDR is valid A64 data but must not create a fault need.
            raw_profile = bytearray(48)
            raw_profile[32:36] = (1).to_bytes(4, "little")
            native = bytes.fromhex("17102e1ec0035fd6000040f9")
            fragment = replace(parsed.fragments[0], code=native)
            cache = replace(
                parsed,
                fragments=(fragment,),
                binding_profiles=(MprojBindingProfile(bytes(raw_profile)),),
                code_size=4 + len(native),
                code_image_size=4 + len(native),
                code=bytes(4) + native,
                code_image=bytes(4) + native,
            )
            graph = build_mproj_fragment_graph(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
                baseline_id="d" * 64,
            )
            closure = analyze_mproj_static_closure(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
                graph_report=graph.report,
                graph_records=(item.as_record() for item in graph.records),
            )

        decision = closure.decisions[0]
        self.assertTrue(decision.promoted)
        self.assertEqual(decision.blockers, ())
        self.assertEqual(decision.dependencies["decode"]["instruction_count"], 3)
        self.assertEqual(
            decision.dependencies["decode"]["reachable_instruction_count"], 2
        )
        self.assertFalse(decision.dependencies["fault_metadata"]["faultable"])

    def test_cfg_direct_call_stops_before_opaque_helper(self) -> None:
        instructions = tuple(
            MprojSourceInstruction(pc, MprojIsaState.ARM, 4)
            for pc in (0x1000, 0x1004)
        )
        region, rejection = build_source_cfg_region(
            instructions=instructions,
            effects=(
                {"mnemonic": "mov", "register_writes": ["r0"]},
                {
                    "mnemonic": "bl",
                    "register_writes": ["lr", "pc"],
                    "control_flow": {
                        "kind": "direct_call",
                        "mnemonic": "bl",
                        "target_guest_pc": 0x2000,
                    },
                },
            ),
            entry_guest_pc=0x1000,
            materialized_boundaries=(),
            declared_exit_guest_pcs=(0x2000,),
        )
        self.assertIsNone(rejection)
        self.assertIsNotNone(region)
        self.assertEqual(region.exits[0].kind, "direct_call")
        self.assertEqual(region.exits[0].destination, 0x2000)

    def test_cfg_return_requires_unique_architectural_key(self) -> None:
        instructions = (MprojSourceInstruction(0x1000, MprojIsaState.ARM, 4),)
        effects = (
            {
                "mnemonic": "bx",
                "register_writes": ["pc"],
                "control_flow": {
                    "kind": "indirect_return",
                    "mnemonic": "bx",
                    "target_guest_pc": None,
                },
            },
        )
        _, rejection = build_source_cfg_region(
            instructions=instructions,
            effects=effects,
            entry_guest_pc=0x1000,
            materialized_boundaries=(),
            declared_exit_guest_pcs=(0x2000, 0x3000),
            return_targets={0x1000: (0x2000, 0x3000)},
        )
        self.assertEqual(rejection, "RETURN_ARCHITECTURAL_KEY_AMBIGUOUS")
        region, rejection = build_source_cfg_region(
            instructions=instructions,
            effects=effects,
            entry_guest_pc=0x1000,
            materialized_boundaries=(),
            declared_exit_guest_pcs=(0x2000,),
            return_targets={0x1000: (0x2000,)},
        )
        self.assertIsNone(rejection)
        self.assertEqual(region.exits[0].kind, "return")

    def test_source_control_descriptor_recognizes_predicated_returns(self) -> None:
        for label, code in (
            ("popne_pc", bytes.fromhex("7080bd18")),
            ("bxne_lr", bytes.fromhex("1eff2f11")),
        ):
            with self.subTest(shape=label):
                control = source_control_descriptor(
                    regions=(SimpleNamespace(start=0x1000, data=code),),
                    guest_pc=0x1000,
                    isa_state=MprojIsaState.ARM,
                    size=4,
                )
                self.assertEqual(control["kind"], "indirect_return")
                self.assertEqual(control["mnemonic"][-2:], "ne")

        no_pc = source_control_descriptor(
            regions=(SimpleNamespace(
                start=0x1000, data=bytes.fromhex("3000bd18")
            ),),
            guest_pc=0x1000,
            isa_state=MprojIsaState.ARM,
            size=4,
        )
        self.assertNotEqual(no_pc["kind"], "indirect_return")
        bx_register = source_control_descriptor(
            regions=(SimpleNamespace(
                start=0x1000, data=bytes.fromhex("13ff2f11")
            ),),
            guest_pc=0x1000,
            isa_state=MprojIsaState.ARM,
            size=4,
        )
        self.assertEqual(bx_register["kind"], "indirect_branch")

    def test_cfg_backedge_splits_only_at_materializable_header(self) -> None:
        instructions = tuple(
            MprojSourceInstruction(pc, MprojIsaState.ARM, 4)
            for pc in (0x1000, 0x1004)
        )
        effects = (
            {"mnemonic": "add", "register_writes": ["r0"]},
            {
                "mnemonic": "b",
                "register_writes": ["pc"],
                "control_flow": {
                    "kind": "unconditional_direct_branch",
                    "mnemonic": "b",
                    "target_guest_pc": 0x1000,
                },
            },
        )
        _, rejection = build_source_cfg_region(
            instructions=instructions,
            effects=effects,
            entry_guest_pc=0x1000,
            materialized_boundaries=(),
            declared_exit_guest_pcs=(),
        )
        self.assertEqual(rejection, "LOOP_ENTRY_UNMATERIALIZED")
        region, rejection = build_source_cfg_region(
            instructions=instructions,
            effects=effects,
            entry_guest_pc=0x1000,
            materialized_boundaries=(0x1000,),
            declared_exit_guest_pcs=(),
        )
        self.assertIsNone(rejection)
        self.assertEqual(region.exits[0].kind, "backedge")

    def test_cfg_unknown_indirect_target_rejects(self) -> None:
        _, rejection = build_source_cfg_region(
            instructions=(MprojSourceInstruction(0x1000, MprojIsaState.ARM, 4),),
            effects=(
                {
                    "mnemonic": "bx",
                    "register_writes": ["pc"],
                    "control_flow": {
                        "kind": "indirect_branch",
                        "target_guest_pc": None,
                    },
                },
            ),
            entry_guest_pc=0x1000,
            materialized_boundaries=(),
            declared_exit_guest_pcs=(),
        )
        self.assertEqual(rejection, "INDIRECT_TARGET_OPAQUE")

    def test_cfg_unvisited_sibling_cannot_promote(self) -> None:
        instructions = tuple(
            MprojSourceInstruction(pc, MprojIsaState.ARM, 4)
            for pc in (0x1000, 0x1004, 0x1008)
        )
        _, rejection = build_source_cfg_region(
            instructions=instructions,
            effects=(
                {
                    "mnemonic": "b",
                    "register_writes": ["pc"],
                    "control_flow": {
                        "kind": "unconditional_direct_branch",
                        "target_guest_pc": 0x1008,
                    },
                },
                {"mnemonic": "add", "register_writes": ["r0"]},
                {"mnemonic": "add", "register_writes": ["r1"]},
            ),
            entry_guest_pc=0x1000,
            materialized_boundaries=(),
            declared_exit_guest_pcs=(0x100C,),
        )
        self.assertEqual(rejection, "SOURCE_CREDITED_NODE_UNREACHABLE")

    def test_cfg_pairing_collapses_isa_specific_linear_lowering(self) -> None:
        source, source_rejection = build_source_cfg_region(
            instructions=(
                MprojSourceInstruction(0x1000, MprojIsaState.ARM, 4),
                MprojSourceInstruction(0x1004, MprojIsaState.ARM, 4),
            ),
            effects=(
                {"mnemonic": "mov", "register_writes": ["r0"]},
                {
                    "mnemonic": "b",
                    "register_writes": ["pc"],
                    "control_flow": {
                        "kind": "unconditional_direct_branch",
                        "target_guest_pc": 0x1008,
                    },
                },
            ),
            entry_guest_pc=0x1000,
            materialized_boundaries=(),
            declared_exit_guest_pcs=(0x1008,),
        )
        cache, cache_rejection = build_cache_cfg_region(
            cache_code=bytes.fromhex(
                "1f2003d51f2003d51f2003d501000014"
            ),
            cache_start=0,
            entry_code_offset=0,
            materialized_boundaries=(),
            declared_exit_code_offsets=(16,),
        )
        self.assertIsNone(source_rejection)
        self.assertIsNone(cache_rejection)
        source_digest = normalized_cfg_effect_digest(source)
        cache_digest = normalized_cfg_effect_digest(cache)
        self.assertEqual(source_digest, cache_digest)
        proof = pair_cfg_regions(
            source_region=source,
            cache_region=cache,
            entry_key=MprojDispatchKey(
                0x1000, MprojIsaState.ARM, 0
            ).as_record(),
            binding_identity=0,
            source_effects_digest=source_digest,
            cache_effects_digest=cache_digest,
            endpoint_identity_pairs=(("a" * 64, "a" * 64),),
        )
        self.assertIsNotNone(proof)
        self.assertEqual(len(proof.edge_pairs), 1)

    def test_metadata_cfg_pairing_collapses_only_identical_exit_boundaries(
        self,
    ) -> None:
        source, source_rejection = build_source_cfg_region(
            instructions=(
                MprojSourceInstruction(0x1000, MprojIsaState.ARM, 4),
                MprojSourceInstruction(0x1004, MprojIsaState.ARM, 4),
            ),
            effects=(
                {
                    "mnemonic": "beq",
                    "register_writes": ["pc"],
                    "control_flow": {
                        "kind": "conditional_direct_branch",
                        "target_guest_pc": 0x2000,
                    },
                },
                {"mnemonic": "ldrne", "register_writes": ["r0"]},
            ),
            entry_guest_pc=0x1000,
            materialized_boundaries=(0x1008, 0x2000),
            declared_exit_guest_pcs=(0x1008, 0x2000),
        )
        cache, cache_rejection = build_cache_cfg_region(
            # Outer source branch, then an inverse guard whose taken and
            # fallthrough paths both reach the same exact normal endpoint.
            cache_code=bytes.fromhex("0001005440000054a31d4039"),
            cache_start=0,
            entry_code_offset=0,
            materialized_boundaries=(12, 32),
            declared_exit_code_offsets=(12, 32),
        )
        self.assertIsNone(source_rejection)
        self.assertIsNone(cache_rejection)
        self.assertEqual((len(source.exits), len(cache.exits)), (2, 3))
        pairs = _pair_metadata_cfg_exit_boundaries(
            source_region=source,
            cache_region=cache,
            source_normal_exit=0x1008,
            cache_normal_exit=12,
        )
        self.assertIsNotNone(pairs)
        self.assertEqual(len(pairs), 2)
        projection_contract_id = "6" * 64
        projected_unit = SimpleNamespace(
            entry_cutpoints=(),
            paired_exits=(SimpleNamespace(
                exit_kind=MprojCutpointKind.UNIT_SUCCESSOR,
                cache_cutpoint=SimpleNamespace(
                    boundary_contract_id=projection_contract_id,
                ),
            ),),
            pairing_proof={
                "metadata_cfg_exit_projection": {
                    "boundary_contract_ids": [projection_contract_id],
                },
            },
        )
        self.assertEqual(_unit_anchor_ids((projected_unit,)), frozenset())

        unpaired_cache, unpaired_rejection = build_cache_cfg_region(
            # The extra conditional escape creates a third unique boundary;
            # it must not be hidden by destination collapsing.
            cache_code=bytes.fromhex(
                "000100546000005401010054a31d4039"
            ),
            cache_start=0,
            entry_code_offset=0,
            materialized_boundaries=(16, 32, 40),
            declared_exit_code_offsets=(16, 32, 40),
        )
        self.assertIsNone(unpaired_rejection)
        self.assertIsNone(_pair_metadata_cfg_exit_boundaries(
            source_region=source,
            cache_region=unpaired_cache,
            source_normal_exit=0x1008,
            cache_normal_exit=16,
        ))

    def test_metadata_cfg_pairing_orders_lowered_terminal_exits(self) -> None:
        source, source_rejection = build_source_cfg_region(
            instructions=tuple(
                MprojSourceInstruction(
                    0x1000 + index * 4, MprojIsaState.ARM, 4
                )
                for index in range(3)
            ),
            effects=(
                {
                    "mnemonic": "beq", "register_writes": ["pc"],
                    "control_flow": {
                        "kind": "conditional_direct_branch",
                        "target_guest_pc": 0x2000,
                    },
                },
                {
                    "mnemonic": "bne", "register_writes": ["pc"],
                    "control_flow": {
                        "kind": "conditional_direct_branch",
                        "target_guest_pc": 0x3000,
                    },
                },
                {
                    "mnemonic": "bl", "register_writes": ["pc"],
                    "control_flow": {
                        "kind": "direct_call",
                        "target_guest_pc": 0x4000,
                    },
                },
            ),
            entry_guest_pc=0x1000,
            materialized_boundaries=(0x2000, 0x3000, 0x4000),
            declared_exit_guest_pcs=(0x2000, 0x3000, 0x4000),
        )
        self.assertIsNone(source_rejection)
        cache_arguments = {
            "cache_start": 0,
            "entry_code_offset": 0,
            "materialized_boundaries": (0x40, 0x44, 0x48),
            "declared_exit_code_offsets": (0x40, 0x44, 0x48),
        }
        cache, cache_rejection = build_cache_cfg_region(
            # Two inverse guards each lead through one terminal direct branch;
            # the final path is a uniquely typed call.
            cache_code=bytes.fromhex(
                "410000540f000014400000540e0000140e000094"
            ),
            **cache_arguments,
        )
        self.assertIsNone(cache_rejection)
        pairs = _pair_metadata_cfg_exit_boundaries(
            source_region=source,
            cache_region=cache,
            source_normal_exit=0x100C,
            cache_normal_exit=20,
        )
        self.assertIsNotNone(pairs)
        self.assertEqual(len(pairs), 3)

        wrong_cache, wrong_rejection = build_cache_cfg_region(
            # Replacing a terminal direct exit with another conditional edge
            # makes the ordered lowering ambiguous and must fail closed.
            cache_code=bytes.fromhex(
                "41000054e0010054400000540e0000140e000094"
            ),
            **cache_arguments,
        )
        self.assertIsNone(wrong_rejection)
        self.assertIsNone(_pair_metadata_cfg_exit_boundaries(
            source_region=source,
            cache_region=wrong_cache,
            source_normal_exit=0x100C,
            cache_normal_exit=20,
        ))

    def test_metadata_terminal_predicate_control_group_gets_end_only_join(
        self,
    ) -> None:
        instructions = tuple(
            MprojSourceInstruction(
                0x1000 + index * 4, MprojIsaState.ARM, 4
            )
            for index in range(5)
        )

        def effect(
            instruction: MprojSourceInstruction,
            mnemonic: str,
            *,
            memory: bool = False,
            target: int | None = None,
        ) -> dict[str, Any]:
            body: dict[str, Any] = {
                "side": "arm32_source",
                "guest_pc": f"0x{instruction.guest_pc:x}",
                "isa_state": "arm",
                "size": 4,
                "mnemonic": mnemonic,
                "register_reads": ["r1", "cpsr"],
                "register_writes": (
                    ["pc"] if target is not None
                    else [] if mnemonic.startswith("str")
                    else ["r3"]
                ),
                "operands": (
                    [
                        {"type": "register", "name": "r3"},
                        {
                            "type": "memory", "base": "r1", "index": None,
                            "displacement": 0, "scale": 1,
                            "shift_type": 0, "shift_value": 0,
                        },
                    ]
                    if memory else []
                ),
                "writeback": False,
            }
            if target is not None:
                body["control_flow"] = {
                    "kind": "conditional_direct_branch",
                    "mnemonic": mnemonic,
                    "target_guest_pc": target,
                }
            return {**body, "effect_id": stable_digest(body)}

        effects = (
            effect(instructions[0], "ldr", memory=True),
            effect(instructions[1], "cmp"),
            effect(instructions[2], "ldreq", memory=True),
            effect(instructions[3], "streq", memory=True),
            effect(instructions[4], "beq", target=0x2000),
        )
        by_identity = dict(zip(
            (item.identity for item in instructions), effects, strict=True
        ))
        delimiters = (
            (0, MprojDispatchKey(0x1000, MprojIsaState.ARM, 7), None),
            (12, MprojDispatchKey(0x1008, MprojIsaState.ARM, 7), None),
            (16, MprojDispatchKey(0x100C, MprojIsaState.ARM, 7), None),
        )
        code = bytes.fromhex(
            "a31d40391f00007181000054a31d4039830000b90b000014"
        )
        arguments = {
            "delimiters": delimiters,
            "fragment_code": code,
            "fragment_start": 0,
            "source_instructions": instructions,
            "instruction_effects": by_identity,
            "source_boundaries": frozenset({
                (0x1014, MprojIsaState.ARM),
                (0x2000, MprojIsaState.ARM),
            }),
        }
        coalesced = _coalesce_terminal_predicate_control_region(**arguments)
        self.assertEqual([item[0] for item in coalesced], [0, 24])
        self.assertEqual(coalesced[-1][1].guest_pc, 0x1014)
        self.assertEqual(
            coalesced[-1][2].as_record()["boundary_scope"], "end_only"
        )

        wrong_effects = list(effects)
        wrong_effects[-1] = effect(
            instructions[-1], "bne", target=0x2000
        )
        for changed_code, changed_effects in (
            (code, tuple(wrong_effects)),
            (code[:-4] + bytes.fromhex("00010054"), effects),
        ):
            with self.subTest(near_miss=changed_code == code):
                unchanged = _coalesce_terminal_predicate_control_region(**{
                    **arguments,
                    "fragment_code": changed_code,
                    "instruction_effects": dict(zip(
                        (item.identity for item in instructions),
                        changed_effects,
                        strict=True,
                    )),
                })
                self.assertEqual(unchanged, delimiters)

    def test_cfg_state_bound_return_pairs_only_exact_ras_hit_miss(self) -> None:
        source, source_rejection = build_source_cfg_region(
            instructions=(
                MprojSourceInstruction(0x1000, MprojIsaState.ARM, 4),
            ),
            effects=(
                {
                    "mnemonic": "bx",
                    "control_flow": {
                        "kind": "indirect_return",
                        "mnemonic": "bx",
                        "target_guest_pc": None,
                    },
                },
            ),
            entry_guest_pc=0x1000,
            materialized_boundaries=(0x2000,),
            declared_exit_guest_pcs=(0x2000,),
            return_targets={0x1000: (0x2000,)},
        )
        cache, cache_rejection = build_cache_cfg_region(
            # cbz x29, +0x20; ret; unreachable nop
            cache_code=bytes.fromhex("1d0100b4c0035fd61f2003d5"),
            cache_start=0,
            entry_code_offset=0,
            materialized_boundaries=(0x20, 0x100),
            declared_exit_code_offsets=(0x20, 0x100),
            return_targets={4: (0x100,)},
            allow_unreachable_padding=True,
        )
        self.assertIsNone(source_rejection)
        self.assertIsNone(cache_rejection)
        assert source is not None and cache is not None
        self.assertEqual({item.origin for item in cache.nodes}, {0, 4})
        proof = pair_state_bound_return_cfg_regions(
            source_region=source,
            cache_region=cache,
            entry_key=MprojDispatchKey(
                0x1000, MprojIsaState.ARM, 0
            ).as_record(),
            binding_identity=0,
            architectural_guest_pc=0x2000,
            native_target_code_offset=0x100,
            resolver_target_code_offset=0x20,
            endpoint_identity_pairs=(("a" * 64, "a" * 64), ("b" * 64, "b" * 64)),
        )
        self.assertIsNotNone(proof)
        assert proof is not None
        self.assertEqual(len(proof.edge_pairs), 2)
        self.assertEqual(len({left for left, _ in proof.edge_pairs}), 1)
        self.assertIsNone(
            pair_state_bound_return_cfg_regions(
                source_region=source,
                cache_region=cache,
                entry_key=MprojDispatchKey(
                    0x1000, MprojIsaState.ARM, 0
                ).as_record(),
                binding_identity=0,
                architectural_guest_pc=0x2004,
                native_target_code_offset=0x100,
                resolver_target_code_offset=0x20,
                endpoint_identity_pairs=(
                    ("a" * 64, "a" * 64),
                    ("b" * 64, "b" * 64),
                ),
            )
        )

        indirect, indirect_rejection = build_source_cfg_region(
            instructions=(
                MprojSourceInstruction(0x1000, MprojIsaState.ARM, 4),
            ),
            effects=(
                {
                    "mnemonic": "bx",
                    "control_flow": {
                        "kind": "indirect_branch",
                        "mnemonic": "bx",
                        "target_guest_pc": None,
                    },
                },
            ),
            entry_guest_pc=0x1000,
            materialized_boundaries=(0x2000,),
            declared_exit_guest_pcs=(0x2000,),
            finite_indirect_targets={0x1000: (0x2000,)},
        )
        self.assertIsNone(indirect_rejection)
        assert indirect is not None
        self.assertIsNone(
            pair_state_bound_return_cfg_regions(
                source_region=indirect,
                cache_region=cache,
                entry_key=MprojDispatchKey(
                    0x1000, MprojIsaState.ARM, 0
                ).as_record(),
                binding_identity=0,
                architectural_guest_pc=0x2000,
                native_target_code_offset=0x100,
                resolver_target_code_offset=0x20,
                endpoint_identity_pairs=(
                    ("a" * 64, "a" * 64),
                    ("b" * 64, "b" * 64),
                ),
            )
        )

        extra, extra_rejection = build_cache_cfg_region(
            # Two independent resolver misses plus the native hit.
            cache_code=bytes.fromhex("7d0000b47d0000b4c0035fd6"),
            cache_start=0,
            entry_code_offset=0,
            materialized_boundaries=(12, 16, 0x100),
            declared_exit_code_offsets=(12, 16, 0x100),
            return_targets={8: (0x100,)},
        )
        self.assertIsNone(extra_rejection)
        assert extra is not None
        self.assertIsNone(
            pair_state_bound_return_cfg_regions(
                source_region=source,
                cache_region=extra,
                entry_key=MprojDispatchKey(
                    0x1000, MprojIsaState.ARM, 0
                ).as_record(),
                binding_identity=0,
                architectural_guest_pc=0x2000,
                native_target_code_offset=0x100,
                resolver_target_code_offset=12,
                endpoint_identity_pairs=(
                    ("a" * 64, "a" * 64),
                    ("b" * 64, "b" * 64),
                ),
            )
        )

    def test_cfg_predicated_return_pairs_guard_fallthrough_and_ras_split(
        self,
    ) -> None:
        source, source_rejection = build_source_cfg_region(
            instructions=(
                MprojSourceInstruction(0x1000, MprojIsaState.ARM, 4),
            ),
            effects=(
                {
                    "mnemonic": "popne",
                    "control_flow": {
                        "kind": "indirect_return",
                        "mnemonic": "popne",
                        "target_guest_pc": None,
                    },
                },
            ),
            entry_guest_pc=0x1000,
            materialized_boundaries=(0x1004, 0x2000),
            declared_exit_guest_pcs=(0x1004, 0x2000),
            return_targets={0x1000: (0x2000,)},
        )
        cache, cache_rejection = build_cache_cfg_region(
            # b.eq normal; cbnz x29, resolver; ret
            cache_code=bytes.fromhex("600000547d0000b5c0035fd6"),
            cache_start=0,
            entry_code_offset=0,
            materialized_boundaries=(12, 16, 0x100),
            declared_exit_code_offsets=(12, 16, 0x100),
            return_targets={8: (0x100,)},
        )
        self.assertIsNone(source_rejection)
        self.assertIsNone(cache_rejection)
        assert source is not None and cache is not None
        proof = pair_state_bound_return_cfg_regions(
            source_region=source,
            cache_region=cache,
            entry_key=MprojDispatchKey(
                0x1000, MprojIsaState.ARM, 0
            ).as_record(),
            binding_identity=0,
            architectural_guest_pc=0x2000,
            native_target_code_offset=0x100,
            resolver_target_code_offset=16,
            endpoint_identity_pairs=(
                ("a" * 64, "a" * 64),
                ("b" * 64, "b" * 64),
                ("c" * 64, "c" * 64),
            ),
            architectural_fallthrough_guest_pc=0x1004,
            normal_target_code_offset=12,
        )
        self.assertIsNotNone(proof)
        assert proof is not None
        self.assertEqual(len(proof.edge_pairs), 3)
        self.assertEqual(len({left for left, _ in proof.edge_pairs}), 2)

        self.assertIsNone(
            pair_state_bound_return_cfg_regions(
                source_region=source,
                cache_region=cache,
                entry_key=MprojDispatchKey(
                    0x1000, MprojIsaState.ARM, 0
                ).as_record(),
                binding_identity=0,
                architectural_guest_pc=0x2000,
                native_target_code_offset=0x100,
                resolver_target_code_offset=16,
                endpoint_identity_pairs=(
                    ("a" * 64, "a" * 64),
                    ("b" * 64, "b" * 64),
                    ("c" * 64, "c" * 64),
                ),
                architectural_fallthrough_guest_pc=0x1008,
                normal_target_code_offset=12,
            )
        )

    def test_cfg_state_bound_resolver_prunes_collision_backedge(self) -> None:
        cache_code = bytes.fromhex(
            "7807010a5803188b1047c128500300341002014bb0ffff35"
            "9102118b20023fd6"
        )
        common = {
            "cache_code": cache_code,
            "cache_start": 0,
            "entry_code_offset": 0,
            "materialized_boundaries": (0x74, 0x100),
            "declared_exit_code_offsets": (0x74, 0x100),
            "finite_indirect_targets": {28: (0x100,)},
            "allow_unreachable_padding": True,
        }

        cache, rejection = build_cache_cfg_region(**common)
        self.assertIsNone(cache)
        self.assertEqual(rejection, "LOOP_ENTRY_UNMATERIALIZED")

        cache, rejection = build_cache_cfg_region(
            **common,
            state_bound_outcomes={20: "fallthrough"},
        )
        self.assertIsNone(rejection)
        assert cache is not None
        self.assertEqual(len(cache.exits), 2)
        self.assertEqual(
            {(item.origin, item.destination) for item in cache.exits},
            {(12, 0x74), (28, 0x100)},
        )

    def _ownership_index_for_test(self) -> MprojSourceOwnershipIndex:
        records = {
            index: {
                "record_id": f"{index + 1:064x}",
                "record_index": index,
                "record_kind": "fragment",
                "key": {
                    "guest_pc": "0x0",
                    "isa_state": "arm",
                    "bindings_index": 0,
                },
                "source_span": {
                    "start_guest_pc": "0x1000",
                    "end_guest_pc_exclusive": "0x1010",
                },
                "future_edges": [],
            }
            for index in (1, 2)
        }
        return MprojSourceOwnershipIndex(
            instructions_by_owner={},
            effects_by_owner={},
            all_boundaries=frozenset(),
            candidates_by_guest_key={},
            fragment_spans={1: (0x1000, 0x1010), 2: (0x1000, 0x1010)},
            graph_by_fragment=records,
            graph_by_dispatch_key={},
            predecessor_fragments={1: (), 2: ()},
            successor_fragments={1: (), 2: ()},
            metadata_endpoint_candidates={},
            index_id="f" * 64,
        )

    def test_contextual_owner_requires_one_surviving_candidate(self) -> None:
        index = self._ownership_index_for_test()
        key = MprojDispatchKey(0x1000, MprojIsaState.ARM, 0)
        end = MprojDispatchKey(0x1004, MprojIsaState.ARM, 0)
        proof = index.resolve_interval(
            start_key=key,
            end_key=end,
            effects=(
                {
                    "cache_candidate_fragment_indices": [1, 2],
                    "source_effect_conflict": False,
                },
                {
                    "cache_candidate_fragment_indices": [1],
                    "source_effect_conflict": False,
                },
            ),
            expected_fragment_index=1,
        )
        self.assertIsInstance(proof, MprojSourceOwnershipProof)
        self.assertEqual(proof.selected_fragment, 1)

    def test_contextual_owner_does_not_score_or_choose_between_ties(self) -> None:
        index = self._ownership_index_for_test()
        result = index.resolve_interval(
            start_key=MprojDispatchKey(0x1000, MprojIsaState.ARM, 0),
            end_key=MprojDispatchKey(0x1004, MprojIsaState.ARM, 0),
            effects=(
                {
                    "cache_candidate_fragment_indices": [1, 2],
                    "source_effect_conflict": False,
                },
            ),
        )
        self.assertIsInstance(result, MprojOwnershipRejection)
        self.assertEqual(result.reason, "ambiguous")
        self.assertEqual(result.remaining_candidates, (1, 2))

    def test_source_owner_graph_span_fallback_is_cached_exactly(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source.o"
            cache_path = root / "source.mproj"
            write_arm_elf(source)
            _write_portable_cache(cache_path, source)
            cache = parse_mproj_cache(cache_path)
            graph_record = {
                "record_id": "a" * 64,
                "record_index": 0,
                "record_kind": "fragment",
                "key": {
                    "guest_pc": "0x1000",
                    "isa_state": "arm",
                    "bindings_index": 0,
                },
                "source_span": {
                    "start_guest_pc": "0x1000",
                    "end_guest_pc_exclusive": "0x1004",
                },
                "future_edges": [],
            }
            packet = {
                "function_id": "function",
                "source_isa": "arm",
                "instructions": [
                    {
                        "offset": 0,
                        "size": 4,
                        "mnemonic": "mov",
                        "registers_read": [],
                        "registers_written": ["r0"],
                        "operands": [],
                    }
                ],
            }
            mapping = {
                "source_offset": 0,
                "source_size": 4,
                "cache_candidates": [],
            }
            identity = {"cache_sha256": cache.sha256, "fixture": "span"}
            with patch(
                "armport.mproj_source_ownership._packet_ranges",
                return_value={"function": (0x1000, 0x1004, 0x1000)},
            ), patch(
                "armport.mproj_source_ownership._source_instruction_mappings",
                return_value=[mapping],
            ):
                index = MprojSourceOwnershipIndex.build(
                    cache=cache,
                    source_path=source,
                    source_regions=(),
                    packets=(packet,),
                    graph_records=(graph_record,),
                    identity=identity,
                )
            self.assertEqual(
                index.candidates_for_pc(0x1000, MprojIsaState.ARM), (0,)
            )
            self.assertEqual(index.instructions_by_owner[0][0].guest_pc, 0x1000)
            ownership_cache = root / "ownership.jsonl.gz"
            index.write_cache(ownership_cache, input_identity=identity)
            loaded = MprojSourceOwnershipIndex.load_cache(
                ownership_cache,
                cache=cache,
                graph_records=(graph_record,),
                input_identity=identity,
            )
            self.assertEqual(loaded.index_id, index.index_id)

    def test_packet_subfragment_fallback_retains_direct_owner_candidate(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source.o"
            cache_path = root / "source.mproj"
            write_arm_elf(source)
            _write_portable_cache(cache_path, source)
            cache = parse_mproj_cache(cache_path)
            graph_records = (
                {
                    "record_id": "a" * 64,
                    "record_index": 0,
                    "record_kind": "fragment",
                    "key": {
                        "guest_pc": "0x1000",
                        "isa_state": "arm",
                        "bindings_index": 0,
                    },
                    "source_span": {
                        "start_guest_pc": "0x1000",
                        "end_guest_pc_exclusive": "0x1004",
                    },
                    "future_edges": [],
                },
                {
                    "record_id": "b" * 64,
                    "record_index": 1,
                    "record_kind": "fragment",
                    "key": {
                        "guest_pc": "0x0",
                        "isa_state": "arm",
                        "bindings_index": 0,
                    },
                    "source_span": {
                        "start_guest_pc": "0x0",
                        "end_guest_pc_exclusive": "0x1004",
                    },
                    "future_edges": [],
                },
            )
            packet = {
                "function_id": "function",
                "source_isa": "arm",
                "instructions": [
                    {
                        "offset": 0,
                        "size": 4,
                        "mnemonic": "mov",
                        "registers_read": [],
                        "registers_written": ["r0"],
                        "operands": [],
                    }
                ],
            }
            mapping = {
                "source_offset": 0,
                "source_size": 4,
                "cache_candidates": [{"fragment_index": 0}],
            }
            with patch(
                "armport.mproj_source_ownership._packet_ranges",
                return_value={"function": (0x1000, 0x1004, 0x1000)},
            ), patch(
                "armport.mproj_source_ownership._source_instruction_mappings",
                return_value=[mapping],
            ):
                index = MprojSourceOwnershipIndex.build(
                    cache=cache,
                    source_path=source,
                    source_regions=(),
                    packets=(packet,),
                    graph_records=graph_records,
                    identity={"cache_sha256": cache.sha256, "fixture": "union"},
                )
            self.assertEqual(
                index.effects_by_owner[1][0][
                    "cache_candidate_fragment_indices"
                ],
                [0, 1],
            )
            self.assertEqual(
                index.candidates_for_pc(0x1000, MprojIsaState.ARM), (0, 1)
            )

    def test_source_owner_decodes_graph_span_when_function_mapping_is_absent(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source.o"
            cache_path = root / "source.mproj"
            write_arm_elf(source)
            _write_portable_cache(cache_path, source)
            cache = parse_mproj_cache(cache_path)
            graph_record = {
                "record_id": "b" * 64,
                "record_index": 0,
                "record_kind": "fragment",
                "key": {
                    "guest_pc": "0x0",
                    "isa_state": "arm",
                    "bindings_index": 0,
                },
                "source_span": {
                    "start_guest_pc": "0x0",
                    "end_guest_pc_exclusive": "0x4",
                },
                "future_edges": [],
            }
            packet = {
                "function_id": "function",
                "source_isa": "arm",
                "instructions": [],
            }
            source_regions = _load_elf_regions(
                source, cache.source_mapping_base
            )
            with patch(
                "armport.mproj_source_ownership._packet_ranges",
                return_value={"function": (0, 4, 0)},
            ), patch(
                "armport.mproj_source_ownership._source_instruction_mappings",
                return_value=[],
            ):
                index = MprojSourceOwnershipIndex.build(
                    cache=cache,
                    source_path=source,
                    source_regions=source_regions,
                    packets=(packet,),
                    graph_records=(graph_record,),
                    identity={"cache_sha256": cache.sha256, "fixture": "elf"},
                )
            self.assertEqual(
                index.candidates_for_pc(0, MprojIsaState.ARM), (0,)
            )
            self.assertEqual(
                [item.guest_pc for item in index.instructions_by_owner[0]],
                [0],
            )
            self.assertEqual(
                index.effects_by_owner[0][0]["guest_pc"], "0x0"
            )

    def test_runtime_slot_contract_recovers_exact_read_and_rejects_near_misses(
        self,
    ) -> None:
        cache = SimpleNamespace(
            sha256="a" * 64,
            fragments=(
                SimpleNamespace(
                    code_offset_instructions=0,
                    # ldr x16, [x20, #8]
                    code=bytes.fromhex("900640f9"),
                ),
            ),
        )
        records = build_mproj_readonly_runtime_slot_records(
            cache=cache,
            fragment_index=0,
            runtime_sha256="c" * 64,
            cache_start=0,
            cache_end=4,
        )
        self.assertEqual(len(records), 1)
        contract = MprojRuntimeSlotContract.from_record(records[0])
        self.assertEqual(contract.base_register_role, "x20_context")
        self.assertEqual(contract.offset, 8)
        self.assertEqual(contract.width, 8)
        self.assertEqual(contract.access_class, "read")
        self.assertEqual(contract.semantic_source, "opaque_runtime_token")
        self.assertEqual(records[0]["cache_instruction_offsets"], [0])

        unit = _verification_unit(
            source_pc=0x1000,
            cache_start=0,
            exit_pc=0x1004,
            normalized_effects=records,
        )
        self.assertEqual(
            _readonly_runtime_slot_offsets_for_unit(unit, cache),
            frozenset({0}),
        )

        generalized = SimpleNamespace(
            sha256="a" * 64,
            fragments=(
                SimpleNamespace(
                    code_offset_instructions=0,
                    # ldr x17, [x24, #16]
                    code=bytes.fromhex("110b40f9"),
                ),
            ),
        )
        generalized_records = build_mproj_readonly_runtime_slot_records(
            cache=generalized,
            fragment_index=0,
            runtime_sha256="c" * 64,
            cache_start=0,
            cache_end=4,
        )
        generalized_contract = MprojRuntimeSlotContract.from_record(
            generalized_records[0]
        )
        self.assertEqual(
            (generalized_contract.base_register_role, generalized_contract.offset),
            ("x24_context", 16),
        )

        cursor_cache = SimpleNamespace(
            sha256="a" * 64,
            fragments=(
                SimpleNamespace(
                    code_offset_instructions=0,
                    # ldp w16, w17, [x24], #8
                    code=bytes.fromhex("1047c128"),
                ),
            ),
        )
        cursor_records = build_mproj_readonly_runtime_slot_records(
            cache=cursor_cache,
            fragment_index=0,
            runtime_sha256="c" * 64,
            cache_start=0,
            cache_end=4,
        )
        self.assertEqual(
            [(item["offset"], item["width"]) for item in cursor_records],
            [(0, 4), (4, 4)],
        )
        self.assertTrue(
            all(
                "private_base_writeback:x24:+8" in item["effects"]
                for item in cursor_records
            )
        )
        repeated_cursor_cache = SimpleNamespace(
            sha256="a" * 64,
            fragments=(
                SimpleNamespace(
                    code_offset_instructions=0,
                    code=bytes.fromhex("1047c1281047c128"),
                ),
            ),
        )
        repeated_cursor_records = build_mproj_readonly_runtime_slot_records(
            cache=repeated_cursor_cache,
            fragment_index=0,
            runtime_sha256="c" * 64,
            cache_start=0,
            cache_end=8,
        )
        self.assertEqual(
            [item["offset"] for item in repeated_cursor_records],
            [0, 4, 8, 12],
        )

        consumer_cache = SimpleNamespace(
            sha256="a" * 64,
            fragments=(
                SimpleNamespace(
                    code_offset_instructions=0,
                    # ldr x16, [x20, #8]; add x16, x16, #1
                    code=bytes.fromhex("900640f910060091"),
                ),
            ),
        )
        consumer_record = build_mproj_readonly_runtime_slot_records(
            cache=consumer_cache,
            fragment_index=0,
            runtime_sha256="c" * 64,
            cache_start=0,
            cache_end=8,
        )[0]
        self.assertNotEqual(
            consumer_record["use_chain_digest"], records[0]["use_chain_digest"]
        )

        for code in (
            bytes.fromhex("900600f9"),  # str x16, [x20, #8]
            bytes.fromhex("f00640f9"),  # ldr x16, [x23, #8]
            bytes.fromhex("800640f9"),  # ldr x0, [x20, #8]
            bytes.fromhex("1047c228"),  # unsupported x24 cursor step of 16
        ):
            near_miss = SimpleNamespace(
                sha256="a" * 64,
                fragments=(
                    SimpleNamespace(code_offset_instructions=0, code=code),
                ),
            )
            self.assertEqual(
                build_mproj_readonly_runtime_slot_records(
                    cache=near_miss,
                    fragment_index=0,
                    runtime_sha256="c" * 64,
                    cache_start=0,
                    cache_end=4,
                ),
                (),
            )

    def test_runtime_slot_contract_gates_exact_cache_execution(self) -> None:
        native_code = bytes.fromhex("900640f9c0035fd6")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "runtime-slot.o"
            cache_path = root / "runtime-slot.mproj"
            write_arm_elf(source)
            _write_portable_cache(cache_path, source, native_code=native_code)
            cache = parse_mproj_cache(cache_path)
            raw_profile = bytearray(48)
            raw_profile[32:36] = (1).to_bytes(4, "little")
            cache = replace(
                cache,
                fragments=(replace(cache.fragments[0], code=native_code),),
                binding_profiles=(MprojBindingProfile(bytes(raw_profile)),),
            )
            runner = MprojUnicornBoundaryRunner(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
            )
            fragment = cache.fragments[0]
            cache_start = fragment.code_offset_instructions * 4
            records = build_mproj_readonly_runtime_slot_records(
                cache=cache,
                fragment_index=0,
                runtime_sha256="c" * 64,
                cache_start=cache_start,
                cache_end=cache_start + 4,
            )
            contracted = _verification_unit(
                source_pc=0,
                cache_start=cache_start,
                exit_pc=4,
                cache_sha256=cache.sha256,
                source_sha256=runner.source_sha256,
                cache_size=4,
                cache_exit_offset=cache_start + 4,
                normalized_effects=records,
            )
            key = MprojDispatchKey(0, MprojIsaState.ARM, 0)
            state = self._concrete_state(key, r0=0, guest_lr=4)
            plain_run = runner.run_cache(
                target=runner.dispatcher.require(key),
                state=state,
            )
            contracted_run = runner.run_cache(
                target=runner.dispatcher.require(key),
                state=state,
                paired_exit_automaton=MprojPairedExitAutomaton(contracted),
            )

        self.assertEqual(plain_run.exit_reason, MprojExitReason.RUNTIME_HELPER)
        self.assertEqual(
            contracted_run.exit_reason, MprojExitReason.FRAGMENT_EXIT
        )
        self.assertEqual(contracted_run.instruction_count, 1)

    def test_guest_q_register_contract_is_exact_and_fail_closed(self) -> None:
        cache_sha256 = "a" * 64
        runtime_sha256 = "c" * 64
        decision = {
            "key": {
                "guest_pc": "0x1000",
                "isa_state": "arm",
                "bindings_index": 0,
            },
            "dependencies": {
                "entry_register_sources": {
                    "x19": "bounded_native_context",
                },
                "cfg": {"required_exits": []},
            },
        }

        def registry(code: bytes, mnemonic: str = "smlabb"):
            return MprojRuntimeContractRegistry.build_for_units(
                cache=SimpleNamespace(
                    sha256=cache_sha256,
                    fragments=(
                        SimpleNamespace(
                            code_offset_instructions=4,
                            code=code,
                        ),
                    ),
                ),
                source_sha256="b" * 64,
                runtime_sha256=runtime_sha256,
                decisions_by_fragment={0: decision},
                source_effects_by_fragment={
                    0: ({"mnemonic": mnemonic, "effect_id": "d" * 64},)
                },
            )

        exact = registry(bytes.fromhex("0000002b73769f1a"))
        contract = exact.register_contracts_by_fragment[0][0]
        self.assertEqual(contract.instruction_offsets, (20,))
        self.assertEqual(
            MprojRuntimeRegisterContract.from_record(contract.as_record()),
            contract,
        )
        self.assertEqual(
            registry(bytes.fromhex("1f2003d573769f1a"))
            .register_contracts_by_fragment,
            {},
        )
        self.assertEqual(
            registry(bytes.fromhex("0000002b600240f9"))
            .register_contracts_by_fragment,
            {},
        )
        self.assertEqual(
            registry(bytes.fromhex("0000002b73769f1a"), "mul")
            .register_contracts_by_fragment,
            {},
        )

        legacy_cache = SimpleNamespace(
            sha256=cache_sha256,
            fragments=(SimpleNamespace(
                code_offset_instructions=1,
                code=bytes.fromhex("0000002b73769f1a"),
            ),),
        )
        legacy_unit = SimpleNamespace(
            cache_sha256=cache_sha256,
            runtime_sha256=runtime_sha256,
            owner_fragment_index=0,
            cache_start=4,
            cache_end=12,
            normalized_effects=(
                {"side": "arm32_source", "mnemonic": "smlabb"},
            ),
        )
        recovered = _guest_q_contract_for_unit(legacy_unit, cache=legacy_cache)
        self.assertIsNotNone(recovered)
        self.assertEqual(recovered.instruction_offsets, (8,))
        self.assertIsNone(_guest_q_contract_for_unit(
            SimpleNamespace(**{
                **vars(legacy_unit),
                "normalized_effects": (
                {"side": "arm32_source", "mnemonic": "smlabb"},
                {"side": "arm32_source", "mnemonic": "smlabb"},
                ),
            }),
            cache=legacy_cache,
        ))

    def test_guest_q_recipe_materialization_and_unit_contract_validation(self) -> None:
        recipes = {
            item.family: item for item in generate_mproj_state_recipes(0x4E5334)
        }
        self.assertIn("cpsr_q:clear", recipes)
        self.assertIn("cpsr_q:set", recipes)
        self.assertIn("cpsr_ge:a", recipes)
        contract = MprojRuntimeRegisterContract.create(
            cache_sha256="a" * 64,
            runtime_sha256="c" * 64,
            owner_fragment_index=0,
            register_name="x19",
            semantic_source="guest_cpsr_q_sticky",
            materialization="cpsr_q_to_boolean",
            dematerialization="boolean_to_cpsr_q",
            use_chain_digest="d" * 64,
            instruction_offsets=(0,),
        )
        unit = _verification_unit(
            source_pc=0x1000,
            cache_start=0,
            exit_pc=0x1004,
            normalized_effects=(contract.as_record(),),
        )
        self.assertEqual(_guest_q_contract_for_unit(unit), contract)
        runner = SimpleNamespace(
            materialize_writable_elf_state=lambda state, pattern: state
        )
        clear = _materialize_unit_campaign_state(
            runner=runner,
            unit=unit,
            entry_key=unit.entry_cutpoints[0].key,
            recipe=recipes["cpsr_q:clear"],
        )
        set_state = _materialize_unit_campaign_state(
            runner=runner,
            unit=unit,
            entry_key=unit.entry_cutpoints[0].key,
            recipe=recipes["cpsr_q:set"],
        )
        ge_state = _materialize_unit_campaign_state(
            runner=runner,
            unit=unit,
            entry_key=unit.entry_cutpoints[0].key,
            recipe=recipes["cpsr_ge:a"],
        )
        self.assertFalse(clear.boundary.cpsr & (1 << 27))
        self.assertTrue(set_state.boundary.cpsr & (1 << 27))
        self.assertEqual((ge_state.boundary.cpsr >> 16) & 0xF, 0xA)
        self.assertEqual(mproj_cpsr_with_q(0xF000_0010, set_q=True), 0xF800_0010)
        self.assertEqual(mproj_cpsr_with_q(0xF800_0010, set_q=False), 0xF000_0010)

    def test_pre_helper_contract_credits_only_the_caller(self) -> None:
        key = MprojDispatchKey(0x2000, MprojIsaState.ARM, 0)
        helper = MprojHelperEntryContract.create(
            cache_sha256="a" * 64,
            source_sha256="b" * 64,
            runtime_sha256="c" * 64,
            edge_id="d" * 64,
            key=key,
            target_code_offset=0x40,
            target_code_sha256="e" * 64,
            source_control_effect_id="1" * 64,
            source_exit_set_digest="2" * 64,
        )
        registry = MprojRuntimeContractRegistry(
            "a" * 64,
            "b" * 64,
            "c" * 64,
            {"d" * 64: helper},
            {},
            {},
            {},
            {},
            "f" * 64,
        )
        contract = build_mproj_exit_contract(
            required_exit={
                "edge_id": "d" * 64,
                "target_kind": "declared_cache_runtime_helper",
                "target_code_offset": 0x40,
                "target_code_sha256": "e" * 64,
            },
            graph_record={},
            dispatcher_index=SimpleNamespace(sha256="a" * 64),
            metadata_index=None,
            runtime_contract_registry=registry,
        )
        self.assertEqual(contract.cutpoint_kind, MprojCutpointKind.PRE_HELPER)
        self.assertEqual(contract.key, key)
        self.assertIsNone(
            build_mproj_exit_contract(
                required_exit={
                    "edge_id": "1" * 64,
                    "target_kind": "declared_cache_runtime_helper",
                    "target_code_offset": 0x40,
                },
                graph_record={},
                dispatcher_index=SimpleNamespace(sha256="a" * 64),
                metadata_index=None,
                runtime_contract_registry=registry,
            )
        )

    def test_pre_helper_registry_pairs_one_helper_among_multiple_exits(self) -> None:
        helper_exit = {
            "edge_id": "d" * 64,
            "target_kind": "declared_cache_runtime_helper",
            "target_code_offset": 0x40,
            "target_code_sha256": "e" * 64,
        }
        fragment_exit = {
            "edge_id": "4" * 64,
            "target_kind": "validated_fragment_entry",
            "target_code_offset": 0x80,
            "target_code_sha256": "5" * 64,
        }
        decision = {
            "key": {"guest_pc": "0x1000", "isa_state": "arm", "bindings_index": 3},
            "dependencies": {"cfg": {"required_exits": [helper_exit, fragment_exit]}},
        }
        branch = {
            "effect_id": "6" * 64,
            "control_flow": {
                "kind": "conditional_direct_branch",
                "target_guest_pc": 0x1800,
            },
        }
        call = {
            "effect_id": "7" * 64,
            "control_flow": {"kind": "direct_call", "target_guest_pc": 0x2000},
        }
        registry = MprojRuntimeContractRegistry.build_for_units(
            cache=SimpleNamespace(sha256="a" * 64),
            source_sha256="b" * 64,
            runtime_sha256="c" * 64,
            decisions_by_fragment={9: decision},
            source_effects_by_fragment={9: (branch, call)},
        )
        helper = registry.helper_entries_by_edge["d" * 64]
        self.assertEqual(helper.key.guest_pc, 0x2000)
        self.assertEqual(helper.source_control_effect_id, "7" * 64)
        self.assertEqual(
            helper.pairing_rule,
            "unique_declared_helper_edge_and_unique_source_direct_call",
        )

        ambiguous = MprojRuntimeContractRegistry.build_for_units(
            cache=SimpleNamespace(sha256="a" * 64),
            source_sha256="b" * 64,
            runtime_sha256="c" * 64,
            decisions_by_fragment={9: decision},
            source_effects_by_fragment={
                9: (
                    call,
                    {
                        "effect_id": "8" * 64,
                        "control_flow": {
                            "kind": "direct_call",
                            "target_guest_pc": 0x3000,
                        },
                    },
                )
            },
        )
        self.assertEqual(ambiguous.helper_entries_by_edge, {})

    def test_recovers_exact_entry_prefix_to_first_direct_call(self) -> None:
        decision = {
            "key": {
                "guest_pc": "0x1000",
                "isa_state": "arm",
                "bindings_index": 0,
            }
        }
        graph_record = {
            "source_span": {
                "start_guest_pc": "0x1000",
                "end_guest_pc_exclusive": "0x1010",
            }
        }
        ownership = SimpleNamespace(
            graph_by_dispatch_key={
                (0x1000, MprojIsaState.ARM, 0): (0,)
            }
        )
        recovered = _recover_entry_to_first_direct_call(
            source_regions=(
                SimpleNamespace(
                    start=0x1000,
                    # ADD r0, r0, #1; BL 0x100c; MOV r0, r0.
                    data=bytes.fromhex("010080e2000000eb0000a0e1"),
                ),
            ),
            fragment_index=0,
            graph_record=graph_record,
            decision=decision,
            ownership_index=ownership,
        )
        self.assertIsNotNone(recovered)
        instructions, effects = recovered
        self.assertEqual(
            tuple(item.guest_pc for item in instructions),
            (0x1000, 0x1004),
        )
        self.assertEqual(
            (effects[-1].get("control_flow") or {}).get("kind"),
            "direct_call",
        )
        self.assertEqual(
            effects[-1]["cache_candidate_fragment_indices"],
            [0],
        )

        ownership.graph_by_dispatch_key[
            (0x1000, MprojIsaState.ARM, 0)
        ] = (0, 1)
        self.assertIsNone(
            _recover_entry_to_first_direct_call(
                source_regions=(
                    SimpleNamespace(
                        start=0x1000,
                        data=bytes.fromhex("010080e2000000eb"),
                    ),
                ),
                fragment_index=0,
                graph_record=graph_record,
                decision=decision,
                ownership_index=ownership,
            )
        )

    def test_entry_to_helper_subfragment_excludes_post_helper_code(self) -> None:
        helper_exit = {
            "edge_id": "d" * 64,
            "target_kind": "declared_cache_runtime_helper",
            "instruction_offset": 4,
            "target_code_offset": 16,
            "target_code_sha256": "e" * 64,
        }
        early_exit = {
            "edge_id": "4" * 64,
            "target_kind": "validated_fragment_entry",
            "instruction_offset": 0,
            "target_code_offset": 8,
            "target_code_sha256": "5" * 64,
        }
        key = MprojDispatchKey(0x2000, MprojIsaState.ARM, 0)
        helper = MprojHelperEntryContract.create(
            cache_sha256="a" * 64,
            source_sha256="b" * 64,
            runtime_sha256="c" * 64,
            edge_id="d" * 64,
            key=key,
            target_code_offset=16,
            target_code_sha256="e" * 64,
            source_control_effect_id="7" * 64,
            source_exit_set_digest="8" * 64,
        )
        registry = MprojRuntimeContractRegistry(
            "a" * 64,
            "b" * 64,
            "c" * 64,
            {"d" * 64: helper},
            {},
            {},
            {},
            {},
            "f" * 64,
        )
        instructions = tuple(
            MprojSourceInstruction(pc, MprojIsaState.ARM, 4)
            for pc in (0x1000, 0x1004, 0x1008)
        )
        effects = (
            {
                "effect_id": "6" * 64,
                "side": "arm32_source",
                "guest_pc": "0x1000",
                "mnemonic": "beq",
                "control_flow": {
                    "kind": "conditional_direct_branch",
                    "target_guest_pc": 0x1008,
                    "mnemonic": "beq",
                },
            },
            {
                "effect_id": "7" * 64,
                "side": "arm32_source",
                "guest_pc": "0x1004",
                "mnemonic": "bl",
                "control_flow": {
                    "kind": "direct_call",
                    "target_guest_pc": 0x2000,
                },
            },
            {
                "effect_id": "9" * 64,
                "side": "arm32_source",
                "guest_pc": "0x1008",
                "mnemonic": "mov",
                "control_flow": {"kind": "fallthrough"},
            },
        )
        # B.EQ 0x8; BL 0x10; NOP.  The branch is an independently declared
        # early exit and the final NOP is post-helper.
        cache_code = bytes.fromhex("40000054030000941f2003d5")
        cache = SimpleNamespace(
            fragments=(
                SimpleNamespace(
                    code_offset_instructions=0,
                    code=cache_code,
                    metadata_owner_index=None,
                ),
            )
        )
        candidates = _entry_to_helper_subfragments(
            cache=cache,
            fragment_index=0,
            decision={
                "key": {
                    "guest_pc": "0x1000",
                    "isa_state": "arm",
                    "bindings_index": 0,
                },
                "dependencies": {
                    "cfg": {"required_exits": [helper_exit, early_exit]}
                },
            },
            source_instructions=instructions,
            source_effects=effects,
            runtime_contract_registry=registry,
            anchors=(
                SimpleNamespace(
                    owner_fragment_index=0,
                    key=MprojDispatchKey(0x1004, MprojIsaState.ARM, 0),
                    cache_code_offset=4,
                    anchor_id="a" * 64,
                    binding_profile_id="b" * 64,
                ),
            ),
        )
        self.assertEqual(len(candidates), 2)
        selected = candidates[0]
        self.assertEqual(selected.source_instructions, instructions[:2])
        self.assertEqual(selected.source_effects, effects[:2])
        self.assertEqual(selected.cache_code, cache_code[:8])
        self.assertEqual((selected.cache_start, selected.cache_end), (0, 8))
        self.assertEqual(
            {item["edge_id"] for item in selected.required_exits},
            {"4" * 64, "d" * 64},
        )
        anchored = candidates[1]
        self.assertEqual(anchored.source_instructions, instructions[1:2])
        self.assertEqual(anchored.cache_code, cache_code[4:8])
        self.assertEqual((anchored.cache_start, anchored.cache_end), (4, 8))
        self.assertEqual(
            [item["edge_id"] for item in anchored.required_exits], ["d" * 64]
        )
        self.assertIsNotNone(anchored.entry_anchor)

        source_region, source_rejection = build_source_cfg_region(
            instructions=selected.source_instructions,
            effects=selected.source_effects,
            entry_guest_pc=0x1000,
            materialized_boundaries=(0x1000,),
            declared_exit_guest_pcs=(0x1008, 0x2000),
        )
        cache_region, cache_rejection = build_cache_cfg_region(
            cache_code=selected.cache_code,
            cache_start=selected.cache_start,
            entry_code_offset=selected.cache_start,
            materialized_boundaries=(selected.cache_start,),
            declared_exit_code_offsets=(8, 16),
        )
        self.assertIsNone(source_rejection)
        self.assertIsNone(cache_rejection)
        self.assertIsNotNone(source_region)
        self.assertIsNotNone(cache_region)
        assert source_region is not None and cache_region is not None
        self.assertIsNotNone(
            pair_cfg_regions(
                source_region=source_region,
                cache_region=cache_region,
                entry_key={
                    "guest_pc": "0x1000",
                    "isa_state": "arm",
                    "bindings_index": 0,
                },
                binding_identity=0,
                source_effects_digest=normalized_cfg_effect_digest(source_region),
                cache_effects_digest=normalized_cfg_effect_digest(cache_region),
                endpoint_identity_pairs=(
                    (helper.contract_id, helper.contract_id),
                    ("4" * 64, "4" * 64),
                ),
            )
        )

        anchored_unit = _build_general_cfg_whole_fragment_unit(
            cache=SimpleNamespace(sha256="a" * 64, fragments=cache.fragments),
            source_path=Path("/dev/null"),
            source_sha256="b" * 64,
            runtime_sha256="c" * 64,
            graph_record={
                "record_index": 0,
                "record_id": "9" * 64,
                "aarch64_semantics": anchored.cache_semantics,
            },
            decision={
                "key": {
                    "guest_pc": "0x1000",
                    "isa_state": "arm",
                    "bindings_index": 0,
                },
                "dependencies": {
                    "cfg": {"required_exits": [helper_exit, early_exit]},
                    "binding_profile": {"profile_id": "b" * 64},
                },
            },
            source_instructions=anchored.source_instructions,
            source_effects=anchored.source_effects,
            ownership_proof={"proof_id": "3" * 64},
            all_source_boundaries=frozenset(),
            runtime_contract_registry=registry,
            metadata_events=(),
            required_exits_override=anchored.required_exits,
            cache_start_override=anchored.cache_start,
            cache_end_override=anchored.cache_end,
            cache_semantics_override=anchored.cache_semantics,
            entry_key_override=anchored.entry_key,
            entry_anchor=anchored.entry_anchor,
            attribution_method="anchored_entry_to_exact_helper_call_v1",
        )
        self.assertIsNotNone(anchored_unit)
        assert anchored_unit is not None
        self.assertEqual((anchored_unit.cache_start, anchored_unit.cache_end), (4, 8))
        self.assertEqual(
            {item.guest_pc for item in anchored_unit.source_instructions},
            {0x1004},
        )
        self.assertEqual(
            {
                item.kind
                for item in anchored_unit.entry_cutpoints
            },
            {MprojCutpointKind.UNIT_ENTRY},
        )
        candidate_plan = prioritize_mproj_verification_units(
            units=(anchored_unit,)
        )
        admission = admit_mproj_pre_helper_units(
            units=(anchored_unit,),
            candidate_priority_plan=candidate_plan,
        )
        self.assertEqual(admission["selected_units"], 1)
        self.assertEqual(admission["predeclared_e2_source_pcs"], 1)
        self.assertEqual(
            admission["policy"]["promotion_denominator"],
            "exact_predeclared_e2_source_pc_union",
        )
        rejection_diagnostics = []
        level1_admission = admit_mproj_pre_helper_units(
            units=(anchored_unit,),
            candidate_priority_plan=candidate_plan,
            level1=True,
            rejection_callback=lambda unit_id, reason: rejection_diagnostics.append(
                (unit_id, reason)
            ),
        )
        self.assertEqual(level1_admission["selected_units"], 0)
        self.assertEqual(
            level1_admission["rejection_counts"],
            {"level1_fragment_entry_required": 1},
        )
        self.assertEqual(
            rejection_diagnostics,
            [(anchored_unit.unit_id, "level1_fragment_entry_required")],
        )

    def test_native_return_compares_pc_lr_sp_and_binding(self) -> None:
        live = ("pc", "lr", "sp", "isa_state", "binding_identity")
        key = MprojDispatchKey(0x3000, MprojIsaState.ARM, 4)
        cache_cutpoint = MprojCutpoint.create(
            side=MprojCutpointSide.CACHE,
            kind=MprojCutpointKind.NATIVE_RETURN,
            key=key,
            live_state=live,
            cache_code_offset=4,
        )
        source_cutpoint = MprojCutpoint.create(
            side=MprojCutpointSide.SOURCE,
            kind=MprojCutpointKind.NATIVE_RETURN,
            key=key,
            live_state=live,
        )
        paired = MprojPairedExit.create(
            exit_kind=MprojCutpointKind.NATIVE_RETURN,
            cache_cutpoint=cache_cutpoint,
            source_cutpoints=(source_cutpoint,),
        )
        self.assertEqual(paired.cache_cutpoint.live_state, tuple(sorted(live)))
        with self.assertRaises(MprojCacheError):
            MprojPairedExit.create(
                exit_kind=MprojCutpointKind.NATIVE_RETURN,
                cache_cutpoint=cache_cutpoint,
                source_cutpoints=(
                    MprojCutpoint.create(
                        side=MprojCutpointSide.SOURCE,
                        kind=MprojCutpointKind.NATIVE_RETURN,
                        key=MprojDispatchKey(0x3000, MprojIsaState.ARM, 5),
                        live_state=live,
                    ),
                ),
            )

    def test_v8_linear_unit_identity_is_unchanged(self) -> None:
        instructions = tuple(
            MprojSourceInstruction(pc, MprojIsaState.ARM, 4)
            for pc in (0x1000, 0x1004, 0x1008)
        )
        effects = tuple(
            {"mnemonic": "add", "register_writes": [f"r{index}"]}
            for index in range(3)
        )
        extracted = source_control_flow_region(
            instructions=instructions,
            effects=effects,
            exit_guest_pc=0x100C,
        )
        compatibility_export = _source_control_flow_region(
            instructions=instructions,
            effects=effects,
            exit_guest_pc=0x100C,
        )
        self.assertEqual(extracted, compatibility_export)
        self.assertEqual(extracted["cfg_version"], "source-acyclic-direct-v1")

    def test_pinned_runtime_loads_matching_cache_and_runs_oracle(self) -> None:
        if (
            platform.machine().lower() not in {"aarch64", "arm64"}
            or not RUNTIME.is_file()
            or not PRETRANSLATOR.is_file()
        ):
            self.skipTest("pinned ARM64 Mproj runtime is unavailable")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "oracle"
            write_mproj_runtime_oracle(source)
            cache = Path(f"{source}{read_cache_name(CACHE_NAME)}")
            producer = run_mproj_pretranslator(
                binary=PRETRANSLATOR, source_path=source, output_path=cache
            )
            report_path = root / "baseline.json"
            report = establish_mproj_runtime_baseline(
                runtime_binary=RUNTIME,
                source_path=source,
                cache_path=cache,
                cache_name_path=CACHE_NAME,
                expected_stdout=ORACLE_STDOUT,
                producer_execution=producer,
                output_path=report_path,
            )

        self.assertEqual(report["status"], "passed")
        self.assertTrue(report["cache"]["loaded_by_runtime"])
        self.assertTrue(report["scenario"]["behavior_matched"])
        self.assertTrue(report["claims"]["functional_cache_baseline"])
        self.assertEqual(report["runtime"]["sha256"], sha256_file(RUNTIME))
        self.assertEqual(len(report["baseline_id"]), 64)
        self.assertEqual(
            report["scenario"]["expected_stdout_sha256"],
            hashlib.sha256(ORACLE_STDOUT).hexdigest(),
        )


if __name__ == "__main__":
    unittest.main()

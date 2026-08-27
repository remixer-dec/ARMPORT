from __future__ import annotations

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
from armport.mproj_fault_scenarios import build_mproj_fault_scenarios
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
    _pair_cache_integer_flag_effects,
    _project_arm32_integer_nzcv,
    _project_arm32_q_ge_unit,
    _project_arm32_sel_unit,
    _paired_fault_adjustment_required,
    _guest_q_contract_for_unit,
    _source_fault_has_explicit_memory_operand,
    _source_fp_compare_transfer_index,
    _validate_entry_load_materializations,
    _validate_entry_register_materializations,
    mproj_cpsr_with_ge,
    mproj_cpsr_with_q,
)
from armport.mproj_flag_ownership import source_fp_compare_transfer_plan
from armport.mproj_execution_cache import MprojExecutionCache
from armport.mproj_cfg import (
    MprojDirectedPathRecipe,
    build_directed_path_recipes,
    build_cache_cfg_region,
    build_source_cfg_region,
    normalized_cfg_effect_digest,
    pair_cfg_regions,
    pair_state_bound_return_cfg_regions,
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
    validate_mproj_verification_unit_evidence,
)
from armport.mproj_verification_builder import (
    MprojVerificationUnitRejection,
    _analyze_ordered_memory_access_contracts,
    _build_general_cfg_whole_fragment_unit,
    _cache_control_flow_region,
    _coalesce_exclusive_monitor_delimiters,
    _entry_to_helper_subfragments,
    _metadata_unit_delimiters,
    _ordered_memory_access_contracts,
    _paired_fault_metadata,
    _relevant_state_obligations,
    _recover_entry_to_first_direct_call,
    _single_memory_access_contract,
    _source_entry_address_equation,
    _source_control_flow_region,
    _source_memory_is_immutable_literal_only,
    _typed_memory_access_descriptors,
    build_mproj_verification_units,
    validate_mproj_verification_unit_construction,
)
from armport.mproj_unit_campaign import (
    MprojVerificationUnitMutationProof,
    MprojVerificationUnitWitness,
    _fault_reachability_recipe,
    _materialize_bounded_stack_state,
    _materialize_directed_fault_state,
    _materialize_directed_path_state,
    _materialize_memory_access_state,
    _materialize_matching_runtime_fault_page,
    _materialize_state_bound_return_state,
    _materialize_unit_campaign_state,
    _deterministic_guest_sp_delta,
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
    MprojHelperEntryContract,
    MprojRuntimeContractRegistry,
    MprojRuntimeRegisterContract,
    build_mproj_exit_contract,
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
    admit_mproj_pathwise_fp_transfer_units,
    admit_mproj_pre_helper_units,
    admit_mproj_single_fp_transfer_units,
    prioritize_mproj_verification_units,
)
from armport.mproj_semantic_repair import (
    build_mproj_executable_integer_flag_step_repair,
    build_mproj_executable_nzcv_repair,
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
            kind=MprojCutpointKind.FRAGMENT_EXIT,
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
            kind=MprojCutpointKind.FRAGMENT_EXIT,
            key=exit_key,
            live_state=_UNIT_LIVE_STATE,
            edge_id=edge_id,
        )
        paired_exits.append(
            MprojPairedExit.create(
                exit_kind=MprojCutpointKind.FRAGMENT_EXIT,
                cache_cutpoint=cache_cutpoint,
                source_cutpoints=(source_cutpoint,),
                successor_unit_ids=successor_unit_ids if ordinal == 0 else (),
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
            "register_writes": ["cpsr"],
            "operands": [{"type": "register", "name": "fpscr"}],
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
            "register_writes": ["cpsr"],
            "operands": [{"type": "register", "name": "fpscr"}],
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
        self.assertEqual(vector_contract[0]["access_size"], 16)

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
        _, entry_v_rejected = build_directed_path_recipes(
            source_instructions=tuple(
                MprojSourceInstruction(
                    0x6300 + ordinal * 4, MprojIsaState.ARM, 4
                )
                for ordinal in range(len(entry_v_effects))
            ),
            effects=entry_v_effects,
        )
        self.assertTrue(
            any(item["guest_pc"] == 0x630C for item in entry_v_rejected)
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
        normal = SimpleNamespace(
            exit_reason=MprojExitReason.FRAGMENT_EXIT,
            fault=None,
            typed_exit={"edge_id": fault_id},
        )
        with self.assertRaisesRegex(
            MprojCacheError, "MPROJ_UNIT_CASE_FAULT"
        ):
            _validate_fault_observation(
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
                    "coefficients": {"r1": 1}, "constant": 0,
                    "load_materializations": dependencies,
                },
                "fault_id": "9" * 64,
            },
            {
                **common,
                "access_event_ordinal": 2,
                "source_entry_address_equation": {
                    "coefficients": {"r2": 1}, "constant": 0,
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
        self.assertEqual(registers[1], registers[2])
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
            registers[1],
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
                "coefficients": {"r2": 1},
                "constant": 12,
                "load_materializations": [
                    {
                        "ordinal": 0,
                        "destination_register": "r2",
                        "width": 4,
                        "address_equation": {
                            "coefficients": {"r0": 1},
                            "constant": 0,
                        },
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
        self.assertEqual(
            int.from_bytes(region.data[offset:offset + 4], "little"),
            registers[2],
        )
        _validate_entry_load_materializations(solved, equation)
        damaged = bytearray(region.data)
        damaged[offset:offset + 4] = (registers[2] ^ 1).to_bytes(4, "little")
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
        with self.assertRaisesRegex(
            MprojCacheError, "load dependency value differs"
        ):
            _validate_entry_load_materializations(damaged_state, equation)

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
        self.assertEqual(thumb_equation["coefficients"], {"r2": 1})
        self.assertEqual(thumb_equation["constant"], 4)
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
        self.assertEqual({item.nzcv for item in generated}, set(range(16)))
        self.assertTrue(
            _VECTOR_PATTERNS_FOR_TEST
            <= {item.vector_pattern for item in generated}
        )
        self.assertEqual(len(generated), 72)
        by_family = {item.family: item for item in generated}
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
        cache_code = bytes.fromhex("0020601e1f2003d5c0035fd6")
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
                "cache_fp_nzcv_transferred_to_guest",
            ],
        )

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
            "register_writes": ["cpsr"],
            "operands": [
                {"type": "register", "name": "apsr_nzcv"},
                {"type": "register", "name": "fpscr"},
            ],
        }
        self.assertEqual(
            _source_fp_compare_transfer_index((compare, transfer)), 0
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

    def test_pathwise_fp_compare_transfer_uses_last_executed_pair(self) -> None:
        compare = {
            "side": "arm32_source",
            "mnemonic": "vcmpe.f32",
            "register_writes": ["fpscr_nzcv"],
        }
        transfer = {
            "side": "arm32_source",
            "mnemonic": "vmrs",
            "register_writes": ["cpsr"],
            "operands": [{"type": "register", "name": "fpscr"}],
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
                {"side": "arm32_source", "mnemonic": "smlabb", "effect_id": "2" * 64},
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
        level1_admission = admit_mproj_pre_helper_units(
            units=(anchored_unit,),
            candidate_priority_plan=candidate_plan,
            level1=True,
        )
        self.assertEqual(level1_admission["selected_units"], 0)
        self.assertEqual(
            level1_admission["rejection_counts"],
            {"level1_fragment_entry_required": 1},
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

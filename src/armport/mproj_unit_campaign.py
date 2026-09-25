"""Campaign aggregation for identity-bound Mproj verification units."""

from __future__ import annotations

import copy
import gc
import hashlib
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, replace
from typing import Any

from .io import stable_digest
from .mproj_unicorn_resources import _campaign_resources, _measured
from .mproj_address_equations import source_entry_address_equation
from .mproj_block_anchors import MprojBlockAnchor
from .mproj_bridge import MprojCacheError
from .mproj_campaign import (
    MprojVerificationUnitCaseExecution,
    MprojGeneratedStateRecipe,
    _prepare_unit,
    _PreparedUnit,
    generate_mproj_state_recipes,
    materialize_mproj_generated_state,
    _materialize_mproj_generated_state,
    run_mproj_verification_unit_case,
)
from .mproj_differential import (
    MprojDifferentialArchitecture,
    MprojDifferentialHarness,
)
from .mproj_emulator import (
    GUEST_DATA_BASE,
    GUEST_STACK_BASE,
    PAGE_SIZE,
    MprojConcreteMemoryRegion,
    MprojConcreteMemoryPatch,
    MprojConcreteState,
    _MprojConcreteStateDraft,
    MprojUnicornBoundaryRunner,
    mproj_cpsr_with_ge,
    mproj_cpsr_with_q,
)
from .mproj_entry_contracts import (
    MprojEntryContractError,
    entry_register_materialization_plan,
    entry_register_materializations_match,
    recovered_loop_entry_equation_is_proven as _loop_equation_is_proven,
    source_access_has_linear_entry_prefix as _access_has_linear_prefix,
    unit_allows_recovered_entry_equations as _unit_allows_recovered_equations,
)
from .mproj_execution_cache import (
    MprojExecutionCache,
    MprojExecutionCacheKey,
)
from .mproj_unit_result_cache import (
    MprojUnitResultCache,
    MprojUnitResultCacheKey,
)
from .mproj_verification_adapter import reset_mproj_unit_execution_state
from .mproj_exit_automaton import MprojPairedExitAutomaton
from .mproj_fault_scenarios import MprojFaultScenario
from .mproj_cfg import (
    MprojDirectedPathRecipe,
    _arm_branch_condition,
    _predicated_effect_condition,
    build_cache_cfg_region,
    build_directed_path_recipes,
    build_source_cfg_region,
    pair_cfg_edge_identities,
)
from .mproj_memory_events import arm_condition_holds
from .mproj_runtime_state import MprojExitReason, MprojRuntimeStateContract
from .mproj_semantic_repair import (
    arm32_integer_flag_writer_mnemonic,
    mproj_semantic_repair_manifest,
)
from .mproj_verification_ir import (
    MprojCutpointKind,
    MprojVerificationUnit,
    MprojVerificationUnitEvidence,
    mproj_cache_path_outcome,
    mproj_source_path_outcome,
    mproj_verification_unit_manifest,
    validate_mproj_verification_unit_evidence,
)


# Bump the narrowest affected component after a campaign-side semantic fix.
# If the affected units cannot be identified statically, bump core instead.


from .mproj_unit_state import (
    _address_is_in_declared_guest_memory,
    _collect_entry_load_dependencies,
    _cpsr_for_focused_memory_predicate,
    _deterministic_guest_sp_delta,
    _evaluate_access_address,
    _evaluate_entry_address_equation,
    _guest_gpr_index,
    _materialize_bounded_stack_state,
    _materialize_directed_path_state,
    _materialize_entry_load_dependencies,
    _materialize_entry_state_requirements,
    _materialize_finite_resolver_state,
    _materialize_memory_access_state,
    _materialize_recovered_entry_access_state,
    _materialize_solved_access_pages,
    _materialize_state_bound_return_state,
    _materialize_unit_campaign_state,
    _plan_entry_load_values,
)

from .mproj_unit_fault_state import (
    _access_with_entry_address_equation,
    _directed_loaded_compare_accepts_value,
    _materialize_directed_fault_state,
    _materialize_matching_runtime_fault_page,
    _prepare_focused_fault_runtime_memory,
    _relaxable_directed_fault_address_overrides,
)

from .mproj_unit_preflight import (
    _DirectedPreflightInputs,
    _directed_preflight_worker_inputs,
    _directed_preflight_worker_runner,
    _initialize_directed_preflight_worker,
    _preflight_directed_source_recipes,
    _prepare_directed_preflight_inputs,
    _run_directed_preflight_worker,
    preflight_mproj_directed_source_recipes,
    preflight_mproj_directed_source_recipes_parallel,
)

from .mproj_unit_planning import (
    MPROJ_UNIT_EXECUTION_COMPONENT_VERSIONS,
    MPROJ_UNIT_EXECUTION_PLAN_VERSION,
    _MPROJ_CFG_LEGACY_COMPONENT_VERSION,
    _PreparedUnitAnalysis,
    _cache_branch_guard_signatures,
    _fault_reachability_recipe,
    _predicated_memory_path_recipes,
    _prepare_unit_analysis,
    _prepare_unit_execution_plan,
    _retarget_predicated_source_to_cache_branch,
    _retarget_source_predicates_to_cache_edges,
    _source_compare_guard_signature,
    _source_gpr_index,
    _unit_cfg_regions_are_proven,
    build_mproj_verification_unit_execution_plan,
)

from .mproj_unit_campaign_models import (
    MPROJ_UNIT_CAMPAIGN_SCHEMA_VERSION,
    MPROJ_UNIT_CAMPAIGN_VERSION,
    MprojVerificationUnitCampaign,
    MprojVerificationUnitMutationProof,
    MprojVerificationUnitWitness,
    _MUTATION_CLASSES,
    _digest_set,
    _observed_obligations,
    _sha256,
    _validate_execution,
    _validate_execution_against_automaton,
    _mutation_proof_body,
    _witness_body,
)

from .mproj_unit_campaign_evidence import (
    _accept_cached_unit_result,
    _execution_errors,
    _negative_mutation_basis,
    _prove_comparator_mutation,
    _prove_negative_mutations,
    _structural_mutation,
    assemble_mproj_verification_unit_campaign,
    validate_mproj_verification_unit_campaign,
)

def execute_mproj_verification_unit_campaign(
    *, runner: MprojUnicornBoundaryRunner, units: Iterable[MprojVerificationUnit],
    anchors: Iterable[MprojBlockAnchor], master_seed: int,
    instruction_limit: int = 10_000,
    execution_sink: Callable[[MprojVerificationUnitCaseExecution | Mapping[str, Any]], None] | None = None,
    retain_executions: bool = True,
    execution_cache: MprojExecutionCache | None = None,
    unit_result_cache: MprojUnitResultCache | None = None,
    unit_result_cache_read: bool = True,
    execution_artifact_mode: str = "full", gc_engine_budget: int = 16,
) -> MprojVerificationUnitCampaign:
    """Execute a campaign and return its fully materialized canonical result."""
    return _execute_mproj_verification_unit_campaign(
        runner=runner, units=units, anchors=anchors, master_seed=master_seed,
        instruction_limit=instruction_limit, execution_sink=execution_sink,
        retain_executions=retain_executions, execution_cache=execution_cache,
        unit_result_cache=unit_result_cache,
        unit_result_cache_read=unit_result_cache_read,
        execution_artifact_mode=execution_artifact_mode,
        gc_engine_budget=gc_engine_budget,
    )


@_campaign_resources
def _execute_mproj_verification_unit_campaign(
    *,
    runner: MprojUnicornBoundaryRunner,
    units: Iterable[MprojVerificationUnit],
    anchors: Iterable[MprojBlockAnchor],
    master_seed: int,
    instruction_limit: int = 10_000,
    execution_sink: Callable[[MprojVerificationUnitCaseExecution | Mapping[str, Any]], None]
    | None = None,
    retain_executions: bool = True,
    execution_cache: MprojExecutionCache | None = None,
    unit_result_cache: MprojUnitResultCache | None = None,
    unit_result_cache_read: bool = True,
    execution_artifact_mode: str = "full",
    _result_sink: Callable | None = None,
    _progress_sink: Callable[[int, int], None] | None = None,
    gc_engine_budget: int = 16,
) -> MprojVerificationUnitCampaign | None:
    """Execute every relevance-derived state obligation and aggregate proof."""

    unit_values = tuple(units)
    if gc_engine_budget <= 0:
        raise ValueError("gc_engine_budget must be positive")
    if _result_sink is not None and retain_executions:
        raise ValueError("bounded result streaming cannot retain executions")
    runner._gc_engine_budget = gc_engine_budget
    if not retain_executions and execution_sink is None:
        raise MprojCacheError(
            "MPROJ_UNIT_CAMPAIGN: non-retained executions require a sink"
        )
    if execution_cache is not None and retain_executions:
        raise MprojCacheError(
            "MPROJ_UNIT_CAMPAIGN: cached execution requires streaming mode"
        )
    if unit_result_cache is not None and (
        retain_executions
        or execution_cache is not None
        or execution_artifact_mode != "identity"
    ):
        raise MprojCacheError(
            "MPROJ_UNIT_CAMPAIGN: unit-result cache requires identity streaming"
        )
    if not unit_result_cache_read and unit_result_cache is None:
        raise MprojCacheError(
            "MPROJ_UNIT_CAMPAIGN: write-only result cache requires a cache"
        )
    anchor_values = tuple(anchors)
    anchors_by_id = {item.anchor_id: item for item in anchor_values}
    if len(anchors_by_id) != len(anchor_values):
        raise MprojCacheError("MPROJ_UNIT_CAMPAIGN: duplicate entry anchor")
    for anchor in anchor_values:
        anchor.validate_identity()
    recipes = generate_mproj_state_recipes(master_seed=master_seed)
    recipes_by_family = {item.family: item for item in recipes}
    if len(recipes_by_family) != len(recipes):
        raise MprojCacheError("MPROJ_UNIT_CAMPAIGN: duplicate recipe family")
    executions: list[MprojVerificationUnitCaseExecution] = []
    execution_errors: list[dict[str, Any]] = []
    streamed_witnesses: list[MprojVerificationUnitWitness] = []
    streamed_proofs: dict[
        str, tuple[MprojVerificationUnitWitness, MprojVerificationUnitMutationProof]
    ] = {}
    observed_path_by_unit: dict[str, set[str]] = defaultdict(set)
    executed_recipe_ids: dict[str, set[str]] = defaultdict(set)
    harness = MprojDifferentialHarness(MprojRuntimeStateContract(runner.dispatcher))
    current_unit_execution_ids: list[str] = []
    current_unit_mutation_basis: list[dict[str, Any]] = []
    current_unit_comparator_mutations: dict[str, dict[str, Any]] = {}

    def accept_execution(
        execution: MprojVerificationUnitCaseExecution,
        cache_key: MprojExecutionCacheKey | None = None,
    ) -> None:
        if execution_sink is not None:
            with runner.measurements.phase("result_output"):
                execution_sink(execution)
        current_unit_execution_ids.append(str(execution.as_record()["execution_id"]))
        unit = units_by_id.get(execution.unit_id)
        if unit is None:
            raise MprojCacheError(
                "MPROJ_UNIT_CAMPAIGN: execution names unknown unit"
            )
        witness = MprojVerificationUnitWitness._from_prepared_execution(
            prepared=runner._prepared_campaign_unit, execution=execution
        )
        if (
            witness.backend_id != runner.backend_id
            or witness.differential_contract_id != harness.contract_id
        ):
            raise MprojCacheError(
                "MPROJ_UNIT_CAMPAIGN: streamed execution identity differs"
            )
        if witness.passed:
            observed_path_by_unit[unit.unit_id].update(
                set(unit.required_path_outcome_ids)
                & set(witness.observed_obligation_ids)
            )
        if retain_executions:
            executions.append(execution)
            return
        streamed_witnesses.append(witness)
        prior = streamed_proofs.get(unit.unit_id)
        if unit_result_cache is not None and witness.passed:
            if not current_unit_mutation_basis:
                current_unit_mutation_basis.extend(
                    _negative_mutation_basis(unit)
                )
            comparator = _prove_comparator_mutation(
                witness=witness,
                execution=execution,
                harness=harness,
            )
            current_unit_comparator_mutations[witness.witness_id] = comparator
            proof = (
                MprojVerificationUnitMutationProof.create(
                    unit_id=unit.unit_id,
                    witness_id=witness.witness_id,
                    mutations=(*current_unit_mutation_basis, comparator),
                )
                if prior is None or witness.witness_id < prior[0].witness_id
                else None
            )
        else:
            proof_required = witness.passed and (
                execution_cache is not None
                or prior is None
                or witness.witness_id < prior[0].witness_id
            )
            proof = (
                _prove_negative_mutations(
                    unit=unit,
                    witness=witness,
                    execution=execution,
                    harness=harness,
                )
                if proof_required
                else None
            )
        if proof is not None and (
            prior is None or witness.witness_id < prior[0].witness_id
        ):
            streamed_proofs[unit.unit_id] = (witness, proof)
        if execution_cache is not None and cache_key is not None:
            execution_cache.store(
                cache_key,
                execution=mproj_verification_unit_execution_record(execution),
                witness=witness.as_record(),
                mutation_proof=(proof.as_record() if proof is not None else None),
            )

    def accept_cached(record: Mapping[str, Any]) -> None:
        witness = MprojVerificationUnitWitness.from_record(record["witness"])
        unit = units_by_id.get(witness.unit_id)
        if unit is None:
            raise MprojCacheError("MPROJ_EXECUTION_CACHE_READ: unknown unit")
        if (
            witness.backend_id != runner.backend_id
            or witness.differential_contract_id != harness.contract_id
        ):
            raise MprojCacheError(
                "MPROJ_EXECUTION_CACHE_READ: execution identity differs"
            )
        execution_record = copy.deepcopy(dict(record["execution"]))
        if execution_record.get("execution_id") != witness.execution_id:
            raise MprojCacheError(
                "MPROJ_EXECUTION_CACHE_READ: execution and witness differ"
            )
        if execution_sink is not None:
            with runner.measurements.phase("result_output"):
                execution_sink(execution_record)
        streamed_witnesses.append(witness)
        if witness.passed:
            observed_path_by_unit[unit.unit_id].update(
                set(unit.required_path_outcome_ids)
                & set(witness.observed_obligation_ids)
            )
        proof_record = record.get("mutation_proof")
        if witness.passed:
            if not isinstance(proof_record, Mapping):
                raise MprojCacheError(
                    "MPROJ_EXECUTION_CACHE_READ: passing proof is missing"
                )
            proof = MprojVerificationUnitMutationProof.from_record(proof_record)
            if proof.unit_id != unit.unit_id or proof.witness_id != witness.witness_id:
                raise MprojCacheError(
                    "MPROJ_EXECUTION_CACHE_READ: mutation proof differs"
                )
            prior = streamed_proofs.get(unit.unit_id)
            if prior is None or witness.witness_id < prior[0].witness_id:
                streamed_proofs[unit.unit_id] = (witness, proof)

    units_by_id = {item.unit_id: item for item in unit_values}
    if len(units_by_id) != len(unit_values):
        raise MprojCacheError("MPROJ_UNIT_CAMPAIGN: duplicate unit identity")

    def record_error(
        unit: MprojVerificationUnit,
        obligation_id: str,
        recipe_id: str,
        error: Exception,
    ) -> None:
        error_body = {
            "schema_version": MPROJ_UNIT_CAMPAIGN_SCHEMA_VERSION,
            "campaign_version": MPROJ_UNIT_CAMPAIGN_VERSION,
            "unit_id": unit.unit_id,
            "obligation_id": obligation_id,
            "recipe_id": recipe_id,
            "error_code": str(error).split(":", 1)[0],
            "message": str(error),
        }
        execution_errors.append(
            {**error_body, "error_id": stable_digest(error_body)}
        )
    def flush_results():
        runner.measurements.sample_rss()
        if _result_sink is not None:
            with runner.measurements.phase("result_output"):
                _result_sink(
                    streamed_witnesses,
                    (item[1] for item in streamed_proofs.values()),
                    execution_errors,
                )
            streamed_witnesses.clear()
            streamed_proofs.clear()
            execution_errors.clear()
            observed_path_by_unit.clear()
            executed_recipe_ids.clear()

    for unit_ordinal, unit in enumerate(unit_values, 1):
        flush_results()
        if _progress_sink is not None:
            _progress_sink(unit_ordinal - 1, len(unit_values))
        reset_mproj_unit_execution_state(runner)
        runner.measurements.counts["units"] += 1
        unit = _prepare_unit(runner, unit, harness)
        current_unit_execution_ids = []
        current_unit_mutation_basis = []
        current_unit_comparator_mutations = {}
        witness_start = len(streamed_witnesses)
        error_start = len(execution_errors)
        entry_key = unit.entry_cutpoints[0].key
        entry_anchor_ids = {
            item.entry_anchor_id
            for item in unit.entry_cutpoints
            if item.entry_anchor_id is not None
        }
        if len(entry_anchor_ids) > 1:
            raise MprojCacheError("MPROJ_UNIT_CAMPAIGN: ambiguous entry anchor")
        entry_anchor = (
            anchors_by_id.get(next(iter(entry_anchor_ids)))
            if entry_anchor_ids
            else None
        )
        if entry_anchor_ids and entry_anchor is None:
            raise MprojCacheError("MPROJ_UNIT_CAMPAIGN: entry anchor is missing")
        if not unit.required_state_obligations:
            raise MprojCacheError("MPROJ_UNIT_CAMPAIGN: relevance basis is missing")
        prepared_analysis = None
        unit_cache_key = None
        if unit_result_cache is not None:
            plan, prepared_analysis = _prepare_unit_execution_plan(
                runner=runner,
                unit=unit,
                anchor=entry_anchor,
                differential_contract_id=harness.contract_id,
                master_seed=master_seed,
                instruction_limit=instruction_limit,
                artifact_mode=execution_artifact_mode,
                recipes=recipes,
            )
            unit_cache_key = MprojUnitResultCacheKey.create(plan)
            cache_accepted = False
            if unit_result_cache_read:
                for cached_unit, cache_kind in unit_result_cache.candidates(
                    unit_cache_key,
                    source_guest_pcs=(
                        instruction.guest_pc for instruction in unit.source_instructions
                    ),
                ):
                    try:
                        _accept_cached_unit_result(
                            record=cached_unit,
                            unit=unit,
                            runner=runner,
                            differential_contract_id=harness.contract_id,
                            execution_sink=execution_sink,
                            witnesses=streamed_witnesses,
                            proofs=streamed_proofs,
                            execution_errors=execution_errors,
                            compatible_backend_rebind=cache_kind == "compatible",
                        )
                    except (MprojCacheError, KeyError, TypeError, ValueError):
                        unit_result_cache.reject_loaded(
                            key=unit_cache_key,
                            compatible=cache_kind == "compatible",
                            recovered=cache_kind == "recovered",
                        )
                    else:
                        if cache_kind != "compatible" and any(
                            witness.get("schema_version")
                            != MPROJ_UNIT_CAMPAIGN_SCHEMA_VERSION
                            or witness.get("campaign_version")
                            != MPROJ_UNIT_CAMPAIGN_VERSION
                            for witness in cached_unit["witnesses"]
                        ):
                            # An exact execution plan can outlive the campaign's
                            # artifact format. Retain reuse, but require a fresh
                            # determinism reference for normalized legacy records.
                            unit_result_cache.artifact_rebind_hits += 1
                        cache_accepted = True
                        break
            if cache_accepted:
                continue
        for obligation in unit.required_state_obligations:
            family = str(obligation["recipe_family"])
            recipe = recipes_by_family.get(family)
            if recipe is None:
                raise MprojCacheError(
                    "MPROJ_UNIT_CAMPAIGN: relevance recipe is unavailable"
                )
            executed_recipe_ids[unit.unit_id].add(recipe.recipe_id)
            try:
                state = _materialize_unit_campaign_state(
                    runner=runner,
                    unit=unit,
                    entry_key=entry_key,
                    recipe=recipe,
                )
            except Exception as error:
                record_error(
                    unit,
                    str(obligation["obligation_id"]),
                    recipe.recipe_id,
                    error,
                )
                continue
            cache_key = (
                MprojExecutionCacheKey.create(
                    unit=unit,
                    backend_manifest=runner.backend,
                    differential_contract_id=harness.contract_id,
                    obligation_id=str(obligation["obligation_id"]),
                    recipe_id=recipe.recipe_id,
                    deterministic_seed=recipe.seed,
                    runner_limits={"instruction_limit": instruction_limit},
                )
                if execution_cache is not None
                else None
            )
            cached = execution_cache.load(cache_key) if execution_cache is not None else None
            if cached is not None:
                accept_cached(cached)
                continue
            try:
                execution = _run_unit_case_with_runtime_memory(
                    runner=runner,
                    unit=unit,
                    state=state,
                    deterministic_seed=recipe.seed,
                    entry_anchor=entry_anchor,
                    state_obligation_id=str(obligation["obligation_id"]),
                    recipe_id=recipe.recipe_id,
                    exclusive_monitor_outcome=(
                        "failure"
                        if family == "atomic:monitor_failure"
                        else "success"
                        if family == "atomic:monitor_success"
                        else "natural"
                    ),
                    instruction_limit=instruction_limit,
                )
            except Exception as error:  # fail one obligation closed, not the shard
                record_error(
                    unit,
                    str(obligation["obligation_id"]),
                    recipe.recipe_id,
                    error,
                )
            else:
                accept_execution(execution, cache_key)
        required_paths = set(unit.required_path_outcome_ids)
        if prepared_analysis is None:
            prepared_analysis = _prepare_unit_analysis(
                runner=runner, unit=unit
            )
        cfg_recipes = prepared_analysis.source_recipes
        cfg_rejections = prepared_analysis.rejections
        directed_recipes = prepared_analysis.directed_recipes
        for directed in directed_recipes:
            exploration_id = directed.target_outcome_id
            if (
                exploration_id not in required_paths
                or exploration_id in observed_path_by_unit[unit.unit_id]
            ):
                continue
            executed_recipe_ids[unit.unit_id].add(directed.recipe_id)
            base_recipe = recipes_by_family["scalar:lane"]
            try:
                state = _materialize_unit_campaign_state(
                    runner=runner,
                    unit=unit,
                    entry_key=entry_key,
                    recipe=base_recipe,
                )
                state = _materialize_directed_path_state(
                    state=state,
                    recipe=directed,
                )
            except Exception as error:
                record_error(unit, exploration_id, directed.recipe_id, error)
                continue
            cache_key = (
                MprojExecutionCacheKey.create(
                    unit=unit,
                    backend_manifest=runner.backend,
                    differential_contract_id=harness.contract_id,
                    obligation_id=exploration_id,
                    recipe_id=directed.recipe_id,
                    deterministic_seed=int(directed.recipe_id[:16], 16),
                    runner_limits={"instruction_limit": instruction_limit},
                )
                if execution_cache is not None
                else None
            )
            cached = (
                execution_cache.load(cache_key)
                if execution_cache is not None
                else None
            )
            if cached is not None:
                accept_cached(cached)
                continue
            try:
                execution = _run_unit_case_with_runtime_memory(
                    runner=runner,
                    unit=unit,
                    state=state,
                    deterministic_seed=int(directed.recipe_id[:16], 16),
                    entry_anchor=entry_anchor,
                    recipe_id=directed.recipe_id,
                    instruction_limit=instruction_limit,
                )
            except Exception as error:
                record_error(unit, exploration_id, directed.recipe_id, error)
            else:
                accept_execution(execution, cache_key)
        directed_ids = {item.target_outcome_id for item in directed_recipes}
        rejected_ids = {
            str(item["outcome_id"])
            for item in cfg_rejections
            if item.get("outcome_id") is not None
        }
        for exploration_id in sorted(
            required_paths - observed_path_by_unit[unit.unit_id]
        ):
            reason = (
                "MPROJ_CFG_EDGE_NOT_REACHED_BY_DIRECTED_RECIPE"
                if exploration_id in directed_ids
                else "MPROJ_CFG_EXPRESSION_UNSUPPORTED"
                if exploration_id in rejected_ids
                else "MPROJ_CFG_EDGE_PAIR_REMAINS_UNOBSERVED"
            )
            recipe_id = stable_digest(
                {
                    "unit_id": unit.unit_id,
                    "outcome_id": exploration_id,
                    "reason": reason,
                }
            )
            record_error(
                unit,
                exploration_id,
                recipe_id,
                MprojCacheError(f"{reason}: required edge was not observed"),
            )
        for access in unit.memory_accesses:
            fault_id = str(access["fault_id"])
            recipe = recipes_by_family["scalar:guest_data_pointers"]
            reachability_recipe = _fault_reachability_recipe(
                access=access,
                source_effects=unit.normalized_effects,
                directed_recipes=cfg_recipes,
            )
            fault_recipe_id = stable_digest(
                {
                    "version": "directed-fault-reachability-v2-affine-addresses",
                    "unit_id": unit.unit_id,
                    "fault_id": fault_id,
                    "base_recipe_id": recipe.recipe_id,
                    "directed_recipe_id": (
                        reachability_recipe.recipe_id
                        if reachability_recipe is not None
                        else None
                    ),
                }
            )
            fault_seed = int(fault_recipe_id[:16], 16)
            executed_recipe_ids[unit.unit_id].add(fault_recipe_id)
            try:
                state = _materialize_unit_campaign_state(
                    runner=runner,
                    unit=unit,
                    entry_key=entry_key,
                    recipe=recipe,
                    focus_fault_id=fault_id,
                )
                if reachability_recipe is not None:
                    state = _materialize_directed_fault_state(
                        state=state,
                        recipe=reachability_recipe,
                        accesses=unit.memory_accesses,
                        source_effects=(
                            unit.normalized_effects
                            if _unit_allows_recovered_equations(unit)
                            or all(
                                _access_has_linear_prefix(unit, item)
                                for item in unit.memory_accesses
                            )
                            else ()
                        ),
                        focus_fault_id=fault_id,
                    )
                    if isinstance(
                        unit.pairing_proof.get("state_bound_resolver"), Mapping
                    ):
                        state = _materialize_finite_resolver_state(
                            unit=unit,
                            state=state,
                            cached=state.runtime_resolver_cached is not False,
                            focus_fault_id=fault_id,
                        )
                    state = _materialize_bounded_stack_state(
                        state=state,
                        unit=unit,
                    )
            except Exception as error:
                record_error(unit, fault_id, fault_recipe_id, error)
                continue
            access_class = str(access["access_class"])
            scenario = MprojFaultScenario(
                fragment_index=unit.owner_fragment_index,
                decision_id=unit.owner_record_id,
                key=entry_key,
                fault_id=fault_id,
                guest_pc=int(str(access["source_guest_pc"]), 0),
                cache_instruction_offset=int(access["cache_instruction_offset"]),
                access_class=access_class,
                denial_mode={
                    "read": "deny_read_at_exact_access",
                    "write": "deny_write_at_exact_access",
                    "read_write": "deny_read_write_at_exact_access",
                }[access_class],
                adjust_register=(
                    int(access["fault_adjust_register"])
                    if access.get("fault_adjust_register") is not None
                    else None
                ),
                adjust_offset=int(access.get("fault_adjust_offset", 0)),
                restart_sequence_length=int(
                    access.get("fault_restart_sequence_length", 0)
                ),
                metadata_sha256=str(access["metadata_sha256"]),
                deterministic_seed=fault_seed,
                materialization_recipe_id=fault_recipe_id,
                materialization_mode="generated",
                materialization_pointer_register=None,
                materialization_register_value=0,
                materialization_memory_word=0,
                scenario_id="0" * 64,
            )
            scenario = replace(
                scenario, scenario_id=stable_digest(scenario._identity_body())
            )
            cache_key = (
                MprojExecutionCacheKey.create(
                    unit=unit,
                    backend_manifest=runner.backend,
                    differential_contract_id=harness.contract_id,
                    obligation_id=fault_id,
                    recipe_id=fault_recipe_id,
                    deterministic_seed=fault_seed,
                    runner_limits={"instruction_limit": instruction_limit},
                )
                if execution_cache is not None
                else None
            )
            cached = execution_cache.load(cache_key) if execution_cache is not None else None
            if cached is not None:
                accept_cached(cached)
                continue
            try:
                state = _prepare_focused_fault_runtime_memory(
                    runner=runner,
                    unit=unit,
                    state=state,
                    deterministic_seed=fault_seed,
                    entry_anchor=entry_anchor,
                    recipe_id=fault_recipe_id,
                    instruction_limit=instruction_limit,
                )
                execution = run_mproj_verification_unit_case(
                    runner=runner,
                    unit=unit,
                    state=state,
                    deterministic_seed=fault_seed,
                    entry_anchor=entry_anchor,
                    fault_obligation_id=fault_id,
                    recipe_id=fault_recipe_id,
                    fault_scenario=scenario,
                    instruction_limit=instruction_limit,
                )
            except Exception as error:
                record_error(unit, fault_id, fault_recipe_id, error)
            else:
                accept_execution(execution, cache_key)
        if unit_result_cache is not None and unit_cache_key is not None:
            selected = streamed_proofs.get(unit.unit_id)
            unit_witnesses = streamed_witnesses[witness_start:]
            observed = {
                obligation_id
                for witness in unit_witnesses
                if witness.passed
                for obligation_id in witness.observed_obligation_ids
            }
            if (
                selected is not None
                and selected[1].all_mutations_detected
                and observed == set(unit.required_obligation_ids)
                and not unit.opaque_dependencies
                and len(execution_errors) == error_start
            ):
                unit_result_cache.store(
                    unit_cache_key,
                    execution_ids=current_unit_execution_ids,
                    witnesses=(item.as_record() for item in unit_witnesses),
                    mutation_proof=selected[1].as_record(),
                    mutation_basis=current_unit_mutation_basis,
                    comparator_mutations=current_unit_comparator_mutations.values(),
                    errors=(),
                )
    flush_results()
    if _progress_sink is not None:
        _progress_sink(len(unit_values), len(unit_values))
    if _result_sink is not None:
        return None
    if not retain_executions:
        proofs = [
            streamed_proofs[unit.unit_id][1]
            for unit in unit_values
            if unit.unit_id in streamed_proofs
        ]
        manifest = mproj_verification_unit_manifest(unit_values)
        campaign = assemble_mproj_verification_unit_campaign(
            units=unit_values,
            witnesses=streamed_witnesses,
            mutation_proofs=tuple(proofs),
            cache_sha256=runner.cache.sha256,
            source_sha256=runner.source_sha256,
            runtime_sha256=runner.runtime_sha256,
            backend_id=runner.backend_id,
            differential_contract_id=harness.contract_id,
            unit_manifest_id=manifest["manifest_id"],
            execution_errors=execution_errors,
        )
        return replace(campaign, execution_errors=campaign.execution_errors)
    return aggregate_mproj_verification_unit_campaign(
        runner=runner,
        units=unit_values,
        executions=executions,
        execution_errors=execution_errors,
    )


def mproj_verification_unit_execution_record(
    execution: MprojVerificationUnitCaseExecution,
) -> dict[str, Any]:
    """Return the complete canonical record retained by tools and the cache."""

    return {
        **execution.as_record(),
        "case": execution.case.as_record(),
        "cache_run": execution.cache_run.as_record(),
        "source_run": execution.source_run.as_record(),
        "cache_observation": execution.cache_observation.as_record(),
        "source_observation": execution.source_observation.as_record(),
        "paired_exit_result": execution.paired_exit_result.as_record(),
        "differential_result": execution.differential_result.as_record(),
    }


def aggregate_mproj_verification_unit_campaign(
    *,
    runner: MprojUnicornBoundaryRunner,
    units: Iterable[MprojVerificationUnit],
    executions: Iterable[MprojVerificationUnitCaseExecution],
    execution_errors: Iterable[Mapping[str, Any]] = (),
) -> MprojVerificationUnitCampaign:
    """Convert executed unit cases into complete promotion evidence."""

    unit_values = tuple(units)
    execution_values = tuple(
        sorted(
            executions,
            key=lambda item: str(item.as_record()["execution_id"]),
        )
    )
    error_values = _execution_errors(execution_errors)
    manifest = mproj_verification_unit_manifest(unit_values)
    by_id = {item.unit_id: item for item in unit_values}
    for error in error_values:
        unit = by_id.get(str(error["unit_id"]))
        obligation_id = str(error["obligation_id"])
        recipe_id = str(error["recipe_id"])
        if unit is None or (
            obligation_id not in set(unit.required_obligation_ids)
        ):
            raise MprojCacheError("MPROJ_UNIT_CAMPAIGN: execution error is stale")
    if any(
        item.cache_sha256 != runner.cache.sha256
        or item.source_sha256 != runner.source_sha256
        or item.runtime_sha256 != runner.runtime_sha256
        for item in unit_values
    ):
        raise MprojCacheError("MPROJ_UNIT_CAMPAIGN: unit artifacts differ")
    witnesses: list[MprojVerificationUnitWitness] = []
    passing_witnesses_by_unit: dict[
        str, list[MprojVerificationUnitWitness]
    ] = defaultdict(list)
    execution_by_witness: dict[str, MprojVerificationUnitCaseExecution] = {}
    for execution in execution_values:
        unit = by_id.get(execution.unit_id)
        if unit is None:
            raise MprojCacheError("MPROJ_UNIT_CAMPAIGN: execution names unknown unit")
        witness = MprojVerificationUnitWitness.from_execution(
            unit=unit, execution=execution
        )
        if witness.backend_id != runner.backend_id:
            raise MprojCacheError("MPROJ_UNIT_CAMPAIGN: execution backend differs")
        witnesses.append(witness)
        if witness.passed:
            passing_witnesses_by_unit[witness.unit_id].append(witness)
        execution_by_witness[witness.witness_id] = execution
    if len(execution_by_witness) != len(witnesses):
        raise MprojCacheError("MPROJ_UNIT_CAMPAIGN: duplicate witness identity")
    harness = MprojDifferentialHarness(MprojRuntimeStateContract(runner.dispatcher))
    if any(
        item.differential_contract_id != harness.contract_id for item in witnesses
    ):
        raise MprojCacheError("MPROJ_UNIT_CAMPAIGN: differential contract differs")
    proofs: list[MprojVerificationUnitMutationProof] = []
    for unit in unit_values:
        passing = passing_witnesses_by_unit.get(unit.unit_id, ())
        if passing:
            proof_witness = min(passing, key=lambda item: item.witness_id)
            proofs.append(
                _prove_negative_mutations(
                    unit=unit,
                    witness=proof_witness,
                    execution=execution_by_witness[proof_witness.witness_id],
                    harness=harness,
                )
            )
    campaign = assemble_mproj_verification_unit_campaign(
        units=unit_values,
        witnesses=witnesses,
        mutation_proofs=proofs,
        cache_sha256=runner.cache.sha256,
        source_sha256=runner.source_sha256,
        runtime_sha256=runner.runtime_sha256,
        backend_id=runner.backend_id,
        differential_contract_id=harness.contract_id,
        unit_manifest_id=manifest["manifest_id"],
        execution_errors=error_values,
    )
    return replace(
        campaign,
        executions=execution_values,
        execution_errors=error_values,
    )


def _run_unit_case_with_runtime_memory(
    *,
    runner: MprojUnicornBoundaryRunner,
    unit: MprojVerificationUnit,
    state: MprojConcreteState,
    **case_arguments: Any,
) -> MprojVerificationUnitCaseExecution:
    """Materialize matching source/cache fault pages before evidence capture."""

    attempts = max(1, len(unit.memory_accesses) + 1)
    for _ in range(attempts):
        execution = run_mproj_verification_unit_case(
            runner=runner,
            unit=unit,
            state=state,
            **case_arguments,
        )
        expanded = _materialize_matching_runtime_fault_page(state, execution)
        if expanded is None:
            return execution
        state = expanded
    raise MprojCacheError(
        "MPROJ_UNIT_MEMORY_STATE: runtime memory materialization did not converge"
    )


def _materialize_single_memory_access_state(
    *,
    state: MprojConcreteState,
    access: Mapping[str, Any],
) -> MprojConcreteState:
    """Solve the v4 scalar address expression into bounded guest data."""

    return _materialize_memory_access_state(state=state, accesses=(access,))

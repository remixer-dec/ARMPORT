"""Campaign aggregation for identity-bound Mproj verification units."""

from __future__ import annotations

import copy
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, replace
from typing import Any

from .io import stable_digest
from .mproj_block_anchors import MprojBlockAnchor
from .mproj_bridge import MprojCacheError
from .mproj_campaign import (
    MprojVerificationUnitCaseExecution,
    generate_mproj_state_recipes,
    materialize_mproj_generated_state,
    run_mproj_verification_unit_case,
)
from .mproj_differential import (
    MprojDifferentialArchitecture,
    MprojDifferentialHarness,
)
from .mproj_emulator import GUEST_DATA_BASE, MprojConcreteState, MprojUnicornBoundaryRunner
from .mproj_execution_cache import (
    MprojExecutionCache,
    MprojExecutionCacheKey,
)
from .mproj_exit_automaton import MprojPairedExitAutomaton
from .mproj_fault_scenarios import MprojFaultScenario
from .mproj_cfg import (
    MprojDirectedPathRecipe,
    build_directed_path_recipes,
    is_conditional_direct_instruction,
)
from .mproj_memory_events import arm_condition_holds
from .mproj_runtime_state import MprojRuntimeStateContract
from .mproj_verification_ir import (
    MprojVerificationUnit,
    MprojVerificationUnitEvidence,
    mproj_cache_path_outcome,
    mproj_verification_unit_manifest,
    validate_mproj_verification_unit_evidence,
)


MPROJ_UNIT_CAMPAIGN_SCHEMA_VERSION = 4
MPROJ_UNIT_CAMPAIGN_VERSION = (
    "verification-unit-obligation-campaign-v7-directed-fault-predicate"
)
_MUTATION_CLASSES = (
    "cutpoint",
    "source_pc_set",
    "live_in",
    "dominance",
    "comparator",
)


@dataclass(frozen=True, slots=True)
class MprojVerificationUnitWitness:
    unit_id: str
    automaton_id: str
    execution_id: str
    case_id: str
    backend_id: str
    differential_contract_id: str
    differential_result_id: str
    paired_exit_result_id: str
    matched_paired_exit_id: str | None
    state_obligation_id: str | None
    fault_obligation_id: str | None
    recipe_id: str | None
    observed_obligation_ids: tuple[str, ...]
    passed: bool
    reason_code: str
    witness_id: str

    @classmethod
    def from_execution(
        cls,
        *,
        unit: MprojVerificationUnit,
        execution: MprojVerificationUnitCaseExecution,
    ) -> "MprojVerificationUnitWitness":
        _validate_execution(unit=unit, execution=execution)
        observed = _observed_obligations(unit=unit, execution=execution)
        passed = bool(
            execution.differential_result.passed
            and execution.paired_exit_result.matched
            and execution.paired_exit_result.matched_paired_exit_id is not None
        )
        body = _witness_body(
            unit_id=unit.unit_id,
            automaton_id=execution.automaton_id,
            execution_id=str(execution.as_record()["execution_id"]),
            case_id=execution.case.case_id,
            backend_id=execution.cache_run.backend_id,
            differential_contract_id=execution.case.contract_id,
            differential_result_id=execution.differential_result.result_id,
            paired_exit_result_id=execution.paired_exit_result.result_id,
            matched_paired_exit_id=(
                execution.paired_exit_result.matched_paired_exit_id
            ),
            state_obligation_id=execution.state_obligation_id,
            fault_obligation_id=execution.fault_obligation_id,
            recipe_id=execution.recipe_id,
            observed_obligation_ids=observed,
            passed=passed,
            reason_code=(
                "MPROJ_UNIT_WITNESS_MATCH"
                if passed
                else "MPROJ_UNIT_WITNESS_DIFFERENTIAL_FAILURE"
            ),
        )
        return cls(
            unit_id=unit.unit_id,
            automaton_id=execution.automaton_id,
            execution_id=body["execution_id"],
            case_id=execution.case.case_id,
            backend_id=execution.cache_run.backend_id,
            differential_contract_id=execution.case.contract_id,
            differential_result_id=execution.differential_result.result_id,
            paired_exit_result_id=execution.paired_exit_result.result_id,
            matched_paired_exit_id=body["matched_paired_exit_id"],
            state_obligation_id=body["state_obligation_id"],
            fault_obligation_id=body["fault_obligation_id"],
            recipe_id=body["recipe_id"],
            observed_obligation_ids=observed,
            passed=passed,
            reason_code=body["reason_code"],
            witness_id=stable_digest(body),
        )

    @classmethod
    def from_record(
        cls, record: Mapping[str, Any]
    ) -> "MprojVerificationUnitWitness":
        try:
            obligations = _digest_set(
                "observed obligation", record["observed_obligation_ids"]
            )
            values = {
                "unit_id": str(record["unit_id"]),
                "automaton_id": str(record["automaton_id"]),
                "execution_id": str(record["execution_id"]),
                "case_id": str(record["case_id"]),
                "backend_id": str(record["backend_id"]),
                "differential_contract_id": str(
                    record["differential_contract_id"]
                ),
                "differential_result_id": str(record["differential_result_id"]),
                "paired_exit_result_id": str(record["paired_exit_result_id"]),
                "matched_paired_exit_id": (
                    str(record["matched_paired_exit_id"])
                    if record.get("matched_paired_exit_id") is not None
                    else None
                ),
                "state_obligation_id": (
                    str(record["state_obligation_id"])
                    if record.get("state_obligation_id") is not None
                    else None
                ),
                "fault_obligation_id": (
                    str(record["fault_obligation_id"])
                    if record.get("fault_obligation_id") is not None
                    else None
                ),
                "recipe_id": (
                    str(record["recipe_id"])
                    if record.get("recipe_id") is not None
                    else None
                ),
                "observed_obligation_ids": obligations,
                "passed": bool(record["passed"]),
                "reason_code": str(record["reason_code"]),
            }
        except (KeyError, TypeError, ValueError) as error:
            raise MprojCacheError("MPROJ_UNIT_WITNESS: invalid record") from error
        for name in (
            "unit_id",
            "automaton_id",
            "execution_id",
            "case_id",
            "backend_id",
            "differential_contract_id",
            "differential_result_id",
            "paired_exit_result_id",
        ):
            _sha256(name, values[name])
        if values["matched_paired_exit_id"] is not None:
            _sha256("matched paired exit", values["matched_paired_exit_id"])
        if (
            values["state_obligation_id"] is not None
            and values["fault_obligation_id"] is not None
        ) or (
            (
                values["state_obligation_id"] is not None
                or values["fault_obligation_id"] is not None
            )
            and values["recipe_id"] is None
        ):
            raise MprojCacheError("MPROJ_UNIT_WITNESS: state recipe is inconsistent")
        if values["recipe_id"] is not None:
            _sha256("state recipe", values["recipe_id"])
        if values["state_obligation_id"] is not None:
            _sha256("state obligation", values["state_obligation_id"])
        if values["fault_obligation_id"] is not None:
            _sha256("fault obligation", values["fault_obligation_id"])
            _sha256("fault recipe", values["recipe_id"])
        expected_reason = (
            "MPROJ_UNIT_WITNESS_MATCH"
            if values["passed"]
            else "MPROJ_UNIT_WITNESS_DIFFERENTIAL_FAILURE"
        )
        if (
            values["reason_code"] != expected_reason
            or (
                values["passed"]
                and values["matched_paired_exit_id"] is None
            )
            or (
                values["matched_paired_exit_id"] is not None
                and values["matched_paired_exit_id"]
                not in values["observed_obligation_ids"]
            )
        ):
            raise MprojCacheError("MPROJ_UNIT_WITNESS: status is inconsistent")
        body = _witness_body(**values)
        if (
            record.get("schema_version") != MPROJ_UNIT_CAMPAIGN_SCHEMA_VERSION
            or record.get("campaign_version") != MPROJ_UNIT_CAMPAIGN_VERSION
            or record.get("witness_id") != stable_digest(body)
        ):
            raise MprojCacheError("MPROJ_UNIT_WITNESS: identity is stale")
        return cls(**values, witness_id=str(record["witness_id"]))

    def as_record(self) -> dict[str, Any]:
        return {
            **_witness_body(
                unit_id=self.unit_id,
                automaton_id=self.automaton_id,
                execution_id=self.execution_id,
                case_id=self.case_id,
                backend_id=self.backend_id,
                differential_contract_id=self.differential_contract_id,
                differential_result_id=self.differential_result_id,
                paired_exit_result_id=self.paired_exit_result_id,
                matched_paired_exit_id=self.matched_paired_exit_id,
                state_obligation_id=self.state_obligation_id,
                fault_obligation_id=self.fault_obligation_id,
                recipe_id=self.recipe_id,
                observed_obligation_ids=self.observed_obligation_ids,
                passed=self.passed,
                reason_code=self.reason_code,
            ),
            "witness_id": self.witness_id,
        }


@dataclass(frozen=True, slots=True)
class MprojVerificationUnitMutationProof:
    unit_id: str
    witness_id: str
    mutations: tuple[dict[str, Any], ...]
    all_mutations_detected: bool
    proof_id: str

    @property
    def mutation_ids(self) -> dict[str, str]:
        return {
            str(item["mutation_class"]): str(item["mutation_id"])
            for item in self.mutations
            if item.get("detected") is True
        }

    @classmethod
    def create(
        cls,
        *,
        unit_id: str,
        witness_id: str,
        mutations: Iterable[Mapping[str, Any]],
    ) -> "MprojVerificationUnitMutationProof":
        _sha256("unit", unit_id)
        _sha256("witness", witness_id)
        values = tuple(copy.deepcopy(dict(item)) for item in mutations)
        classes = [str(item.get("mutation_class")) for item in values]
        if len(classes) != len(set(classes)):
            raise MprojCacheError("MPROJ_UNIT_MUTATION: duplicate mutation class")
        for item in values:
            body = {key: value for key, value in item.items() if key != "mutation_id"}
            if item.get("mutation_id") != stable_digest(body):
                raise MprojCacheError("MPROJ_UNIT_MUTATION: mutation identity is stale")
        complete = set(classes) == set(_MUTATION_CLASSES) and all(
            item.get("detected") is True for item in values
        )
        body = _mutation_proof_body(
            unit_id=unit_id,
            witness_id=witness_id,
            mutations=values,
            all_mutations_detected=complete,
        )
        return cls(
            unit_id=unit_id,
            witness_id=witness_id,
            mutations=values,
            all_mutations_detected=complete,
            proof_id=stable_digest(body),
        )

    @classmethod
    def from_record(
        cls, record: Mapping[str, Any]
    ) -> "MprojVerificationUnitMutationProof":
        try:
            value = cls.create(
                unit_id=str(record["unit_id"]),
                witness_id=str(record["witness_id"]),
                mutations=record["mutations"],
            )
        except (KeyError, TypeError, ValueError) as error:
            raise MprojCacheError("MPROJ_UNIT_MUTATION: invalid proof record") from error
        if (
            record.get("schema_version") != MPROJ_UNIT_CAMPAIGN_SCHEMA_VERSION
            or record.get("campaign_version") != MPROJ_UNIT_CAMPAIGN_VERSION
            or record.get("all_mutations_detected")
            is not value.all_mutations_detected
            or record.get("proof_id") != value.proof_id
        ):
            raise MprojCacheError("MPROJ_UNIT_MUTATION: proof identity is stale")
        return value

    def as_record(self) -> dict[str, Any]:
        return {
            **_mutation_proof_body(
                unit_id=self.unit_id,
                witness_id=self.witness_id,
                mutations=self.mutations,
                all_mutations_detected=self.all_mutations_detected,
            ),
            "proof_id": self.proof_id,
        }


@dataclass(frozen=True, slots=True)
class MprojVerificationUnitCampaign:
    executions: tuple[MprojVerificationUnitCaseExecution, ...]
    execution_errors: tuple[dict[str, Any], ...]
    witnesses: tuple[MprojVerificationUnitWitness, ...]
    mutation_proofs: tuple[MprojVerificationUnitMutationProof, ...]
    evidence: tuple[MprojVerificationUnitEvidence, ...]
    report: dict[str, Any]


def execute_mproj_verification_unit_campaign(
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
) -> MprojVerificationUnitCampaign:
    """Execute every relevance-derived state obligation and aggregate proof."""

    unit_values = tuple(units)
    if not retain_executions and execution_sink is None:
        raise MprojCacheError(
            "MPROJ_UNIT_CAMPAIGN: non-retained executions require a sink"
        )
    if execution_cache is not None and retain_executions:
        raise MprojCacheError(
            "MPROJ_UNIT_CAMPAIGN: cached execution requires streaming mode"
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
    streamed_proof_inputs: dict[
        str,
        tuple[MprojVerificationUnitWitness, MprojVerificationUnitCaseExecution],
    ] = {}
    streamed_cached_proofs: dict[
        str, tuple[MprojVerificationUnitWitness, MprojVerificationUnitMutationProof]
    ] = {}
    observed_path_by_unit: dict[str, set[str]] = defaultdict(set)
    executed_recipe_ids: dict[str, set[str]] = defaultdict(set)
    harness = MprojDifferentialHarness(MprojRuntimeStateContract(runner.dispatcher))

    def accept_execution(
        execution: MprojVerificationUnitCaseExecution,
        cache_key: MprojExecutionCacheKey | None = None,
    ) -> None:
        if execution_sink is not None:
            execution_sink(execution)
        unit = units_by_id.get(execution.unit_id)
        if unit is None:
            raise MprojCacheError(
                "MPROJ_UNIT_CAMPAIGN: execution names unknown unit"
            )
        witness = MprojVerificationUnitWitness.from_execution(
            unit=unit, execution=execution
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
        prior = streamed_proof_inputs.get(unit.unit_id)
        if witness.passed and (
            prior is None or witness.witness_id < prior[0].witness_id
        ):
            streamed_proof_inputs[unit.unit_id] = (witness, execution)
        if execution_cache is not None and cache_key is not None:
            proof = (
                _prove_negative_mutations(
                    unit=unit,
                    witness=witness,
                    execution=execution,
                    harness=harness,
                )
                if witness.passed
                else None
            )
            execution_cache.store(
                cache_key,
                execution=mproj_verification_unit_execution_record(execution),
                witness=witness.as_record(),
                mutation_proof=(proof.as_record() if proof is not None else None),
            )
            if proof is not None:
                prior = streamed_cached_proofs.get(unit.unit_id)
                if prior is None or witness.witness_id < prior[0].witness_id:
                    streamed_cached_proofs[unit.unit_id] = (witness, proof)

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
            prior = streamed_cached_proofs.get(unit.unit_id)
            if prior is None or witness.witness_id < prior[0].witness_id:
                streamed_cached_proofs[unit.unit_id] = (witness, proof)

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
    for unit in unit_values:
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
                execution = run_mproj_verification_unit_case(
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
        cfg_recipes, cfg_rejections = build_directed_path_recipes(
            source_instructions=unit.source_instructions,
            effects=unit.normalized_effects,
        )
        cache_recipes = _retarget_source_predicates_to_cache_edges(
            runner=runner,
            unit=unit,
            source_recipes=cfg_recipes,
        )
        directed_recipes = (
            *cfg_recipes,
            *cache_recipes,
            *_predicated_memory_path_recipes(unit.memory_accesses),
        )
        for directed in directed_recipes:
            exploration_id = directed.target_outcome_id
            if exploration_id not in required_paths or exploration_id in observed_path_by_unit[unit.unit_id]:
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
                execution = run_mproj_verification_unit_case(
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
            try:
                state = _materialize_unit_campaign_state(
                    runner=runner,
                    unit=unit,
                    entry_key=entry_key,
                    recipe=recipe,
                    focus_fault_id=fault_id,
                )
            except Exception as error:
                record_error(unit, fault_id, recipe.recipe_id, error)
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
                    "read": "deny_read_at_target_page",
                    "write": "deny_write_at_target_page",
                    "read_write": "deny_read_write_at_target_page",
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
                deterministic_seed=recipe.seed,
                materialization_recipe_id=recipe.recipe_id,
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
                execution = run_mproj_verification_unit_case(
                    runner=runner,
                    unit=unit,
                    state=state,
                    deterministic_seed=recipe.seed,
                    entry_anchor=entry_anchor,
                    fault_obligation_id=fault_id,
                    recipe_id=recipe.recipe_id,
                    fault_scenario=scenario,
                    instruction_limit=instruction_limit,
                )
            except Exception as error:
                record_error(unit, fault_id, recipe.recipe_id, error)
            else:
                accept_execution(execution, cache_key)
    if not retain_executions:
        proofs = []
        for unit in unit_values:
            candidates: list[
                tuple[MprojVerificationUnitWitness, MprojVerificationUnitMutationProof]
            ] = []
            if unit.unit_id in streamed_cached_proofs:
                candidates.append(streamed_cached_proofs[unit.unit_id])
            if unit.unit_id in streamed_proof_inputs:
                witness, execution = streamed_proof_inputs[unit.unit_id]
                candidates.append(
                    (
                        witness,
                        _prove_negative_mutations(
                            unit=unit,
                            witness=witness,
                            execution=execution,
                            harness=harness,
                        ),
                    )
                )
            if candidates:
                proofs.append(min(candidates, key=lambda item: item[0].witness_id)[1])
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


def _materialize_unit_campaign_state(
    *,
    runner: MprojUnicornBoundaryRunner,
    unit: MprojVerificationUnit,
    entry_key: Any,
    recipe: Any,
    focus_fault_id: str | None = None,
) -> MprojConcreteState:
    """Materialize one obligation while letting the caller fail one unit closed."""

    state = materialize_mproj_generated_state(key=entry_key, recipe=recipe)
    state = runner.materialize_writable_elf_state(
        state, pattern=recipe.elf_memory_pattern
    )
    state = _materialize_bounded_stack_state(state=state, unit=unit)
    if unit.memory_accesses:
        state = _materialize_memory_access_state(
            state=state,
            accesses=unit.memory_accesses,
            focus_fault_id=focus_fault_id,
        )
    return state


def _predicated_memory_path_recipes(
    accesses: Iterable[Mapping[str, Any]],
) -> tuple[MprojDirectedPathRecipe, ...]:
    result: dict[str, MprojDirectedPathRecipe] = {}
    for access in accesses:
        condition = str(access.get("source_condition", "al"))
        if condition == "al":
            continue
        for outcome in access.get("predicate_outcomes", ()):
            desired = str(outcome.get("outcome"))
            desired_taken = desired == "taken"
            nzcv = next(
                value
                for value in range(16)
                if arm_condition_holds(condition, value) == desired_taken
            )
            recipe = MprojDirectedPathRecipe.create(
                target_outcome_id=str(outcome["outcome_id"]),
                branch_guest_pc=int(str(access["source_guest_pc"]), 0),
                desired_outcome=("taken" if desired_taken else "fallthrough"),
                gpr_overrides={},
                nzcv_override=nzcv,
                derivation="saved_guest_nzcv_predicated_memory",
            )
            result[recipe.target_outcome_id] = recipe
    return tuple(result[key] for key in sorted(result))


def _retarget_source_predicates_to_cache_edges(
    *,
    runner: MprojUnicornBoundaryRunner,
    unit: MprojVerificationUnit,
    source_recipes: tuple[MprojDirectedPathRecipe, ...],
) -> tuple[MprojDirectedPathRecipe, ...]:
    """Pair source predicate states with decoded cache edge identities in order."""

    import capstone

    fragment = runner.cache.fragments[unit.owner_fragment_index]
    fragment_start = fragment.code_offset_instructions * 4
    fragment_end = fragment_start + len(fragment.code)
    code = runner.cache.code_image[unit.cache_start : unit.cache_end]
    decoder = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    decoder.detail = True
    cache_pairs: list[tuple[str, str]] = []
    for instruction in decoder.disasm(code, unit.cache_start):
        if not is_conditional_direct_instruction(instruction):
            continue
        targets = [
            int(operand.imm)
            for operand in instruction.operands
            if operand.type == capstone.CS_OP_IMM
        ]
        if len(targets) != 1:
            continue
        pair = []
        for outcome, destination in (
            ("fallthrough", int(instruction.address + instruction.size)),
            ("taken", targets[0]),
        ):
            pair.append(
                str(
                    mproj_cache_path_outcome(
                        instruction_offset=int(instruction.address) - fragment_start,
                        outcome=outcome,
                        target_code_offset=destination,
                        target_scope=(
                            "local"
                            if fragment_start <= destination < fragment_end
                            else "boundary"
                        ),
                    )["outcome_id"]
                )
            )
        cache_pairs.append((pair[0], pair[1]))
    source_pairs = [
        (source_recipes[index], source_recipes[index + 1])
        for index in range(0, len(source_recipes) - 1, 2)
        if source_recipes[index].branch_guest_pc
        == source_recipes[index + 1].branch_guest_pc
    ]
    result = []
    for source_pair, cache_pair in zip(source_pairs, cache_pairs):
        for recipe, target_id in zip(source_pair, cache_pair, strict=True):
            result.append(
                MprojDirectedPathRecipe.create(
                    target_outcome_id=target_id,
                    branch_guest_pc=recipe.branch_guest_pc,
                    desired_outcome=recipe.desired_outcome,
                    gpr_overrides=dict(recipe.gpr_overrides),
                    nzcv_override=recipe.nzcv_override,
                    fpscr_nzcv_override=recipe.fpscr_nzcv_override,
                    derivation=f"{recipe.derivation}:paired_cache_edge",
                )
            )
    return tuple(result)


def _materialize_directed_path_state(
    *,
    state: MprojConcreteState,
    recipe: MprojDirectedPathRecipe,
) -> MprojConcreteState:
    registers = list(state.boundary.gpr_r0_r14)
    for index, value in recipe.gpr_overrides:
        registers[index] = value
    cpsr = state.boundary.cpsr
    if recipe.nzcv_override is not None:
        cpsr = (cpsr & ~0xF000_0000) | (recipe.nzcv_override << 28)
    fpscr = state.boundary.fpscr
    if recipe.fpscr_nzcv_override is not None:
        fpscr = (fpscr & ~0xF000_0000) | (recipe.fpscr_nzcv_override << 28)
    return replace(
        state,
        boundary=replace(
            state.boundary,
            gpr_r0_r14=tuple(registers),
            cpsr=cpsr,
            fpscr=fpscr,
        ),
    )


def _materialize_single_memory_access_state(
    *,
    state: MprojConcreteState,
    access: Mapping[str, Any],
) -> MprojConcreteState:
    """Solve the v4 scalar address expression into bounded guest data."""

    return _materialize_memory_access_state(state=state, accesses=(access,))


def _materialize_memory_access_state(
    *,
    state: MprojConcreteState,
    accesses: Iterable[Mapping[str, Any]],
    focus_fault_id: str | None = None,
) -> MprojConcreteState:
    """Jointly solve ordered access expressions into bounded guest memory.

    A focused compound-event fault is placed across a page edge so each event
    ordinal can be denied independently.  Conflicting register equations fail
    closed instead of silently changing the modeled address relation.
    """

    values = tuple(accesses)
    focused = next(
        (item for item in values if item.get("fault_id") == focus_fault_id),
        None,
    )
    if focus_fault_id is not None and focused is None:
        raise MprojCacheError("MPROJ_UNIT_MEMORY_STATE: fault access is missing")
    registers = list(state.boundary.gpr_r0_r14)
    equations: list[tuple[Mapping[str, Any], dict[int, int], int]] = []
    for access in values:
        if access.get("access_engine_version") not in {
            "paired-single-event-directed-v1",
            "paired-ordered-events-v2",
            "paired-ordered-events-v3-per-event-restart",
            "typed-atomic-ordered-events-v4",
        }:
            raise MprojCacheError(
                "MPROJ_UNIT_MEMORY_STATE: unsupported access descriptor"
            )
        address = access.get("source_address")
        if not isinstance(address, Mapping):
            raise MprojCacheError(
                "MPROJ_UNIT_MEMORY_STATE: source address is missing"
            )
        entry_equation = access.get("source_entry_address_equation")
        if isinstance(entry_equation, Mapping):
            coefficients = {}
            for name, coefficient in (
                entry_equation.get("coefficients") or {}
            ).items():
                index = 13 if str(name).lower() in {"sp", "r13"} else _guest_gpr_index(str(name))
                if index is None:
                    raise MprojCacheError(
                        "MPROJ_UNIT_MEMORY_STATE: entry address register is unsupported"
                    )
                coefficients[index] = coefficients.get(index, 0) + int(coefficient)
            displacement = int(entry_equation.get("constant", 0))
        else:
            base_name = str(address.get("base", "")).lower()
            base_index = 13 if base_name in {"sp", "r13"} else _guest_gpr_index(base_name)
            index_name = address.get("index")
            index_index = (
                _guest_gpr_index(str(index_name)) if index_name is not None else None
            )
            if base_index is None or (index_name is not None and index_index is None) or index_index == base_index:
                raise MprojCacheError(
                    "MPROJ_UNIT_MEMORY_STATE: address expression is unsupported"
                )
            coefficients = {base_index: 1}
            if index_index is not None:
                shift = int(address.get("shift_value", 0))
                shift_type = int(address.get("shift_type", 0))
                if shift and shift_type not in {0, 2}:
                    raise MprojCacheError(
                        "MPROJ_UNIT_MEMORY_STATE: source address shift is unsupported"
                    )
                coefficients[index_index] = coefficients.get(index_index, 0) + (
                    int(address.get("scale", 1)) << shift
                )
            displacement = int(address.get("displacement", 0))
        if not coefficients:
            raise MprojCacheError(
                "MPROJ_UNIT_MEMORY_STATE: dynamic address has no entry registers"
            )
        equations.append((access, coefficients, displacement))

    assigned: dict[int, int] = {}
    focus_ordinal = int(focused.get("access_event_ordinal", 0)) if focused else None
    ordered = sorted(
        equations,
        key=lambda item: (
            item[0] is not focused,
            int(item[0].get("access_event_ordinal", 0)),
        ),
    )
    for access, coefficients, displacement in ordered:
        ordinal = int(access.get("access_event_ordinal", 0))
        stack_based = 13 in coefficients
        region_start = (
            state.boundary.guest_stack.lower_bound
            if stack_based
            else GUEST_DATA_BASE
        )
        target = region_start + 0x800 + ordinal * 0x20
        if focused is not None:
            if access is focused:
                target = region_start + 0x1000
            elif ordinal < int(focus_ordinal):
                target = region_start + 0x800 + ordinal * 0x20
            else:
                target = region_start + 0x1200 + ordinal * 0x20
        current = displacement + sum(
            coefficient * assigned.get(index, 0)
            for index, coefficient in coefficients.items()
        )
        free = [index for index in coefficients if index not in assigned]
        pivot = next(
            (index for index in free if coefficients[index] == 1),
            free[0] if free else None,
        )
        if pivot is not None:
            coefficient = coefficients[pivot]
            delta = target - current
            if delta % coefficient:
                target += coefficient - (delta % coefficient)
                delta = target - current
            assigned[pivot] = (delta // coefficient) & 0xFFFF_FFFF
            current = target
        if not 0 <= current < 0x1_0000_0000:
            raise MprojCacheError(
                "MPROJ_UNIT_MEMORY_STATE: solved address is outside ARM32"
            )
        if not _address_is_in_declared_guest_memory(state, current, int(access["access_size"])):
            raise MprojCacheError(
                "MPROJ_UNIT_MEMORY_STATE: joint address equations are unbounded"
            )

    for index, value in assigned.items():
        registers[index] = value & 0xFFFF_FFFF
    for access in values:
        solved_address = _evaluate_access_address(access, registers)
        if not _address_is_in_declared_guest_memory(
            state, solved_address, int(access["access_size"])
        ):
            raise MprojCacheError(
                "MPROJ_UNIT_MEMORY_STATE: joint solution changed an earlier address out of bounds"
            )
    if focused is not None:
        expected = _evaluate_access_address(focused, registers)
        if expected & 0xFFF:
            raise MprojCacheError(
                "MPROJ_UNIT_MEMORY_STATE: selected fault ordinal is not page-bound"
            )
        for access in values:
            if int(access.get("access_event_ordinal", 0)) >= int(focus_ordinal):
                continue
            earlier = _evaluate_access_address(access, registers)
            if earlier & -0x1000 == expected & -0x1000:
                raise MprojCacheError(
                    "MPROJ_UNIT_MEMORY_STATE: earlier event shares denied page"
                )
    return replace(
        state,
        boundary=replace(
            state.boundary,
            gpr_r0_r14=tuple(registers),
            guest_stack=(
                replace(state.boundary.guest_stack, pointer=assigned[13])
                if 13 in assigned
                else state.boundary.guest_stack
            ),
            cpsr=_cpsr_for_focused_memory_predicate(
                state.boundary.cpsr, focused
            ),
        ),
    )


def _evaluate_access_address(
    access: Mapping[str, Any], registers: list[int] | tuple[int, ...]
) -> int:
    entry = access.get("source_entry_address_equation")
    if isinstance(entry, Mapping):
        value = int(entry.get("constant", 0))
        for name, coefficient in (entry.get("coefficients") or {}).items():
            normalized = str(name).lower()
            index = 13 if normalized in {"sp", "r13"} else _guest_gpr_index(normalized)
            if index is None:
                raise MprojCacheError(
                    "MPROJ_UNIT_MEMORY_STATE: entry address register is unsupported"
                )
            value += registers[index] * int(coefficient)
        return value & 0xFFFF_FFFF
    address = access["source_address"]
    base_name = str(address.get("base", "")).lower()
    base = 13 if base_name in {"sp", "r13"} else _guest_gpr_index(base_name)
    if base is None:
        raise MprojCacheError("MPROJ_UNIT_MEMORY_STATE: source base is unsupported")
    value = registers[base] + int(address.get("displacement", 0))
    if address.get("index") is not None:
        index = _guest_gpr_index(str(address["index"]))
        if index is None:
            raise MprojCacheError("MPROJ_UNIT_MEMORY_STATE: source index is unsupported")
        value += (
            registers[index]
            * int(address.get("scale", 1))
            * (1 << int(address.get("shift_value", 0)))
        )
    return value & 0xFFFF_FFFF


def _address_is_in_declared_guest_memory(
    state: MprojConcreteState, address: int, width: int
) -> bool:
    return any(
        region.start <= address and address + width <= region.start + len(region.data)
        for region in state.memory
    )


def _cpsr_for_focused_memory_predicate(
    cpsr: int, focused: Mapping[str, Any] | None
) -> int:
    if focused is None:
        return cpsr
    condition = str(focused.get("source_condition", "al"))
    if condition == "al":
        return cpsr
    nzcv = next(value for value in range(16) if arm_condition_holds(condition, value))
    return (cpsr & ~0xF000_0000) | (nzcv << 28)


def _materialize_bounded_stack_state(
    *,
    state: MprojConcreteState,
    unit: MprojVerificationUnit,
) -> MprojConcreteState:
    """Keep unit-local dynamic stack arithmetic inside the declared mapping.

    Global scalar recipes intentionally use extreme values.  Feeding those
    values into a dynamic alloca such as ``sub sp, sp, r3`` creates an invalid
    boundary state before the paired comparison can be recorded.  This small
    directed-state step constrains only leaf registers that feed an SP write,
    and moves the initial SP when a constant positive adjustment requires it.
    It never widens or maps arbitrary guest memory.
    """

    effects = tuple(
        item
        for item in unit.normalized_effects
        if item.get("side") == "arm32_source"
    )
    definitions: dict[int, tuple[int, ...]] = {}
    registers = list(state.boundary.gpr_r0_r14)
    constrained: set[int] = set()

    def constrain_leaves(index: int, seen: set[int]) -> None:
        if index in seen:
            return
        dependencies = definitions.get(index)
        if dependencies and dependencies != (index,):
            for dependency in dependencies:
                constrain_leaves(dependency, seen | {index})
            return
        # A small nonzero value exercises the stack adjustment without letting
        # a generic edge-pattern value escape the bounded mapping.
        registers[index] = 1
        constrained.add(index)

    positive_immediate_adjustment = 0
    frame_pointer_written = False
    found_stack_write = False
    for effect in effects:
        operands = tuple(effect.get("operands") or ())
        mnemonic = str(effect.get("mnemonic", "")).lower()
        destination_name = (
            str(operands[0].get("name", "")).lower()
            if operands and isinstance(operands[0], Mapping)
            else ""
        )
        if destination_name in {"sp", "r13"}:
            found_stack_write = True
            if mnemonic == "sub" and len(operands) >= 3:
                left = operands[1]
                right = operands[2]
                if right.get("type") == "register":
                    index = _guest_gpr_index(str(right.get("name", "")))
                    if index is not None:
                        constrain_leaves(index, set())
                if str(left.get("name", "")).lower() in {"fp", "r11"}:
                    frame_pointer_written = True
            elif (
                mnemonic == "add"
                and len(operands) >= 3
                and operands[2].get("type") == "immediate"
            ):
                positive_immediate_adjustment += max(
                    0, int(operands[2]["value"])
                )
        destination = _guest_gpr_index(destination_name)
        if destination is not None:
            raw_inputs = tuple(
                index
                for operand in operands[1:]
                if isinstance(operand, Mapping)
                for index in (_guest_gpr_index(str(operand.get("name", ""))),)
                if index is not None
            )
            expanded: set[int] = set()
            for dependency in raw_inputs:
                expanded.update(definitions.get(dependency, (dependency,)))
            definitions[destination] = tuple(sorted(expanded))
    if not found_stack_write:
        return state

    stack = state.boundary.guest_stack
    guard = 0x1000
    pointer = stack.pointer
    if positive_immediate_adjustment:
        pointer = min(
            pointer,
            stack.upper_bound - positive_immediate_adjustment - guard,
        )
        pointer = max(pointer, stack.lower_bound + guard)
        pointer &= ~0xF
    registers[13] = pointer
    if frame_pointer_written:
        registers[11] = pointer
        constrained.add(11)
    bounded_stack = replace(stack, pointer=pointer)
    return replace(
        state,
        boundary=replace(
            state.boundary,
            gpr_r0_r14=tuple(registers),
            guest_stack=bounded_stack,
        ),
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


def assemble_mproj_verification_unit_campaign(
    *,
    units: Iterable[MprojVerificationUnit | Mapping[str, Any]],
    witnesses: Iterable[MprojVerificationUnitWitness | Mapping[str, Any]],
    mutation_proofs: Iterable[
        MprojVerificationUnitMutationProof | Mapping[str, Any]
    ],
    cache_sha256: str,
    source_sha256: str,
    runtime_sha256: str,
    backend_id: str,
    differential_contract_id: str,
    unit_manifest_id: str | None = None,
    execution_errors: Iterable[Mapping[str, Any]] = (),
) -> MprojVerificationUnitCampaign:
    """Assemble and validate a persisted unit campaign artifact set."""

    for name, value in (
        ("cache", cache_sha256),
        ("source", source_sha256),
        ("runtime", runtime_sha256),
        ("backend", backend_id),
        ("differential contract", differential_contract_id),
    ):
        _sha256(name, value)
    unit_values = tuple(sorted(
        (
            item
            if isinstance(item, MprojVerificationUnit)
            else MprojVerificationUnit.from_record(item)
            for item in units
        ),
        key=lambda item: item.unit_id,
    ))
    witness_values = tuple(sorted(
        (
            MprojVerificationUnitWitness.from_record(item.as_record())
            if isinstance(item, MprojVerificationUnitWitness)
            else MprojVerificationUnitWitness.from_record(item)
            for item in witnesses
        ),
        key=lambda item: item.witness_id,
    ))
    proof_values = tuple(sorted(
        (
            MprojVerificationUnitMutationProof.from_record(item.as_record())
            if isinstance(item, MprojVerificationUnitMutationProof)
            else MprojVerificationUnitMutationProof.from_record(item)
            for item in mutation_proofs
        ),
        key=lambda item: (item.unit_id, item.proof_id),
    ))
    error_values = _execution_errors(execution_errors)
    manifest = mproj_verification_unit_manifest(unit_values)
    if unit_manifest_id is not None and unit_manifest_id != manifest["manifest_id"]:
        raise MprojCacheError("MPROJ_UNIT_CAMPAIGN: unit manifest differs")
    by_id = {item.unit_id: item for item in unit_values}
    for error in error_values:
        unit = by_id.get(str(error["unit_id"]))
        if unit is None or str(error["obligation_id"]) not in set(
            unit.required_obligation_ids
        ):
            raise MprojCacheError("MPROJ_UNIT_CAMPAIGN: execution error is stale")
    if any(
        item.cache_sha256 != cache_sha256
        or item.source_sha256 != source_sha256
        or item.runtime_sha256 != runtime_sha256
        for item in unit_values
    ):
        raise MprojCacheError("MPROJ_UNIT_CAMPAIGN: unit artifact identity differs")
    for witness in witness_values:
        unit = by_id.get(witness.unit_id)
        if unit is None:
            raise MprojCacheError("MPROJ_UNIT_CAMPAIGN: witness names unknown unit")
        if (
            witness.automaton_id != MprojPairedExitAutomaton(unit).automaton_id
            or witness.backend_id != backend_id
            or witness.differential_contract_id != differential_contract_id
            or not set(witness.observed_obligation_ids)
            <= set(unit.required_obligation_ids)
        ):
            raise MprojCacheError("MPROJ_UNIT_CAMPAIGN: witness identity differs")
        if witness.passed and witness.matched_paired_exit_id not in {
            item.paired_exit_id for item in unit.paired_exits
        }:
            raise MprojCacheError("MPROJ_UNIT_CAMPAIGN: witness exit is undeclared")
    if len({item.witness_id for item in witness_values}) != len(witness_values):
        raise MprojCacheError("MPROJ_UNIT_CAMPAIGN: duplicate witness")
    proof_by_unit: dict[str, MprojVerificationUnitMutationProof] = {}
    passing_witness_units = {
        item.witness_id: item.unit_id for item in witness_values if item.passed
    }
    for proof in proof_values:
        if (
            proof.unit_id not in by_id
            or proof.unit_id in proof_by_unit
            or passing_witness_units.get(proof.witness_id) != proof.unit_id
        ):
            raise MprojCacheError("MPROJ_UNIT_CAMPAIGN: mutation proof differs")
        proof_by_unit[proof.unit_id] = proof

    campaign_body = {
        "schema_version": MPROJ_UNIT_CAMPAIGN_SCHEMA_VERSION,
        "campaign_version": MPROJ_UNIT_CAMPAIGN_VERSION,
        "cache_sha256": cache_sha256,
        "source_sha256": source_sha256,
        "runtime_sha256": runtime_sha256,
        "backend_id": backend_id,
        "differential_contract_id": differential_contract_id,
        "unit_manifest_id": manifest["manifest_id"],
        "unit_ids_digest": stable_digest([item.unit_id for item in unit_values]),
        "witness_ids_digest": stable_digest(
            [item.witness_id for item in witness_values]
        ),
        "mutation_proof_ids_digest": stable_digest(
            [item.proof_id for item in proof_values]
        ),
        "required_state_obligations": sum(
            len(item.required_state_obligations) for item in unit_values
        ),
        "recipe_ids_digest": stable_digest(
            sorted(
                {
                    item.recipe_id
                    for item in witness_values
                    if item.recipe_id is not None
                }
            )
        ),
        "execution_error_ids_digest": stable_digest(
            [item["error_id"] for item in error_values]
        ),
    }
    campaign_id = stable_digest(campaign_body)
    passing_lists: dict[str, list[MprojVerificationUnitWitness]] = defaultdict(list)
    observed_sets: dict[str, set[str]] = defaultdict(set)
    for witness in witness_values:
        if witness.passed:
            passing_lists[witness.unit_id].append(witness)
            observed_sets[witness.unit_id].update(witness.observed_obligation_ids)
    # witness_values is already ordered by witness_id, so grouping in one pass
    # preserves the exact ordering of the previous per-unit filtered scans.
    passing_by_unit = {
        unit_id: tuple(passing_lists.get(unit_id, ())) for unit_id in by_id
    }
    observed_by_unit = {
        unit_id: tuple(sorted(observed_sets.get(unit_id, ()))) for unit_id in by_id
    }
    local_complete = {
        unit_id: bool(passing_by_unit[unit_id])
        and set(observed_by_unit[unit_id]) == set(unit.required_obligation_ids)
        and not unit.opaque_dependencies
        and proof_by_unit.get(unit_id) is not None
        and proof_by_unit[unit_id].all_mutations_detected
        for unit_id, unit in by_id.items()
    }
    predecessors = {unit_id: set() for unit_id in by_id}
    for unit in unit_values:
        for paired in unit.paired_exits:
            for successor in paired.successor_unit_ids:
                predecessors[successor].add(unit.unit_id)
    promoted: set[str] = set()
    changed = True
    while changed:
        changed = False
        for unit_id, unit in by_id.items():
            dependencies = set(unit.entry_dependency_unit_ids) | predecessors[unit_id]
            if local_complete[unit_id] and dependencies <= promoted and unit_id not in promoted:
                promoted.add(unit_id)
                changed = True
    evidence: list[MprojVerificationUnitEvidence] = []
    reasons: dict[str, str] = {}
    for unit in unit_values:
        proof = proof_by_unit.get(unit.unit_id)
        claim = unit.unit_id in promoted
        if claim:
            reason = "MPROJ_UNIT_PROMOTED_COMPLETE_OBLIGATIONS"
        elif unit.opaque_dependencies:
            reason = "MPROJ_UNIT_OPAQUE_DEPENDENCY"
        elif not passing_by_unit[unit.unit_id]:
            reason = "MPROJ_UNIT_NO_PASSING_WITNESS"
        elif set(observed_by_unit[unit.unit_id]) != set(unit.required_obligation_ids):
            reason = "MPROJ_UNIT_OBLIGATION_INCOMPLETE"
        elif proof is None or not proof.all_mutations_detected:
            reason = "MPROJ_UNIT_MUTATION_PROOF_INCOMPLETE"
        else:
            reason = "MPROJ_UNIT_PREDECESSOR_NOT_PROMOTED"
        reasons[unit.unit_id] = reason
        evidence.append(
            MprojVerificationUnitEvidence.create(
                campaign_id=campaign_id,
                backend_id=backend_id,
                differential_contract_id=differential_contract_id,
                exit_automaton_id=MprojPairedExitAutomaton(unit).automaton_id,
                unit_id=unit.unit_id,
                passing_witness_ids=(
                    item.witness_id for item in passing_by_unit[unit.unit_id]
                ),
                satisfied_obligation_ids=observed_by_unit[unit.unit_id],
                negative_mutation_ids=(proof.mutation_ids if proof else {}),
                claimed_promoted=claim,
            )
        )
    validated = validate_mproj_verification_unit_evidence(
        units=unit_values, evidence=evidence
    )
    if set(validated) != promoted:
        raise MprojCacheError("MPROJ_UNIT_CAMPAIGN: promotion closure differs")
    reason_counts = Counter(reasons.values())
    report_body = {
        **campaign_body,
        "campaign_id": campaign_id,
        "status": "complete" if len(promoted) == len(unit_values) else "partial",
        "units": len(unit_values),
        "promoted_units": len(promoted),
        "lower_tier_units": len(unit_values) - len(promoted),
        "witnesses": len(witness_values),
        "passing_witnesses": sum(item.passed for item in witness_values),
        "failed_witnesses": sum(not item.passed for item in witness_values),
        "execution_errors": len(error_values),
        "execution_error_counts": dict(
            sorted(Counter(item["error_code"] for item in error_values).items())
        ),
        "mutation_proofs": len(proof_values),
        "promotion_reason_counts": dict(sorted(reason_counts.items())),
        "evidence_ids_digest": stable_digest(
            [item.evidence_id for item in evidence]
        ),
        "promotion_records": [
            {
                "unit_id": unit.unit_id,
                "promoted": unit.unit_id in promoted,
                "reason_code": reasons[unit.unit_id],
            }
            for unit in unit_values
        ],
        "policy": {
            "passing_cases_alone_promotable": False,
            "obligations_derived_from_execution": True,
            "relevance_state_basis_required": True,
            "all_five_negative_mutations_required": True,
            "opaque_dependencies_promotable": False,
            "predecessor_dependency_closure_required": True,
            "cfg_paths_use_decoded_directed_recipes": True,
            "unsupported_cfg_expressions_reported_not_randomly_searched": True,
            "fault_event_ordinals_jointly_materialized": True,
        },
    }
    return MprojVerificationUnitCampaign(
        executions=(),
        execution_errors=error_values,
        witnesses=witness_values,
        mutation_proofs=proof_values,
        evidence=tuple(evidence),
        report={**report_body, "report_id": stable_digest(report_body)},
    )


def validate_mproj_verification_unit_campaign(
    *,
    report: Mapping[str, Any],
    units: Iterable[MprojVerificationUnit | Mapping[str, Any]],
    witnesses: Iterable[MprojVerificationUnitWitness | Mapping[str, Any]],
    mutation_proofs: Iterable[
        MprojVerificationUnitMutationProof | Mapping[str, Any]
    ],
    evidence: Iterable[MprojVerificationUnitEvidence | Mapping[str, Any]],
    execution_errors: Iterable[Mapping[str, Any]] = (),
) -> None:
    """Reassemble a persisted campaign and require byte-for-byte identities."""

    evidence_values = tuple(
        item
        if isinstance(item, MprojVerificationUnitEvidence)
        else MprojVerificationUnitEvidence.from_record(item)
        for item in evidence
    )
    rebuilt = assemble_mproj_verification_unit_campaign(
        units=units,
        witnesses=witnesses,
        mutation_proofs=mutation_proofs,
        cache_sha256=str(report.get("cache_sha256", "")),
        source_sha256=str(report.get("source_sha256", "")),
        runtime_sha256=str(report.get("runtime_sha256", "")),
        backend_id=str(report.get("backend_id", "")),
        differential_contract_id=str(
            report.get("differential_contract_id", "")
        ),
        unit_manifest_id=str(report.get("unit_manifest_id", "")),
        execution_errors=execution_errors,
    )
    if (
        dict(report) != rebuilt.report
        or [item.as_record() for item in evidence_values]
        != [item.as_record() for item in rebuilt.evidence]
    ):
        raise MprojCacheError("MPROJ_UNIT_CAMPAIGN: persisted artifact differs")


def _prove_negative_mutations(
    *,
    unit: MprojVerificationUnit,
    witness: MprojVerificationUnitWitness,
    execution: MprojVerificationUnitCaseExecution,
    harness: MprojDifferentialHarness,
) -> MprojVerificationUnitMutationProof:
    mutations = [
        _structural_mutation(unit, "cutpoint"),
        _structural_mutation(unit, "source_pc_set"),
        _structural_mutation(unit, "live_in"),
        _structural_mutation(unit, "dominance"),
    ]
    cache_state = execution.cache_observation.exit_state
    registers = list(cache_state.gpr_r0_r14)
    registers[0] ^= 1
    mutated_cache = replace(
        execution.cache_observation,
        exit_state=replace(cache_state, gpr_r0_r14=tuple(registers)),
    )
    result = harness.compare(
        case=execution.case,
        source=execution.source_observation,
        cache=mutated_cache,
        paired_exit_result=execution.paired_exit_result,
    )
    codes = [item.code for item in result.mismatches]
    comparator_body = {
        "mutation_class": "comparator",
        "method": "mutated_cache_observation_gpr_r0",
        "source_witness_id": witness.witness_id,
        "mutated_observation_id": mutated_cache.observation_id,
        "result_id": result.result_id,
        "expected_mismatch_code": "MPROJ_DIFF_GPR_R0",
        "mismatch_codes": codes,
        "detected": "MPROJ_DIFF_GPR_R0" in codes and not result.passed,
    }
    mutations.append(
        {**comparator_body, "mutation_id": stable_digest(comparator_body)}
    )
    return MprojVerificationUnitMutationProof.create(
        unit_id=unit.unit_id,
        witness_id=witness.witness_id,
        mutations=mutations,
    )


def _structural_mutation(
    unit: MprojVerificationUnit, mutation_class: str
) -> dict[str, Any]:
    record = unit.as_record()
    if mutation_class == "cutpoint":
        record["entry_cutpoints"][0]["live_state"].append("mutation_probe")
    elif mutation_class == "source_pc_set":
        alignment = 4 if unit.source_instructions[0].isa_state.value == "arm" else 2
        record["source_instructions"][0]["guest_pc"] = hex(
            unit.source_instructions[0].guest_pc + alignment
        )
    elif mutation_class == "live_in":
        record["live_in"].append("mutation_probe")
    elif mutation_class == "dominance":
        record["dominance_proof"]["sibling_units_disjoint_by_predicate"] = False
    else:  # pragma: no cover - private fixed caller
        raise MprojCacheError("MPROJ_UNIT_MUTATION: unknown structural mutation")
    detected = False
    error_code = None
    try:
        MprojVerificationUnit.from_record(record)
    except MprojCacheError as error:
        detected = True
        error_code = str(error).split(":", 1)[0]
    body = {
        "mutation_class": mutation_class,
        "method": "stale_unit_record_rejected",
        "source_unit_id": unit.unit_id,
        "mutated_record_digest": stable_digest(record),
        "detected": detected,
        "error_code": error_code,
    }
    return {**body, "mutation_id": stable_digest(body)}


def _validate_execution(
    *, unit: MprojVerificationUnit, execution: MprojVerificationUnitCaseExecution
) -> None:
    unit.validate_identity()
    automaton_id = MprojPairedExitAutomaton(unit).automaton_id
    result = execution.differential_result
    paired = execution.paired_exit_result
    if (
        execution.unit_id != unit.unit_id
        or execution.automaton_id != automaton_id
        or paired.automaton_id != automaton_id
        or execution.cache_run.backend_id != execution.source_run.backend_id
        or execution.cache_run.initial_boundary_state_id
        != execution.source_run.initial_boundary_state_id
        or execution.case.case_id != result.case_id
        or execution.source_observation.case_id != execution.case.case_id
        or execution.cache_observation.case_id != execution.case.case_id
        or execution.source_observation.observation_id
        != result.source_observation_id
        or execution.cache_observation.observation_id != result.cache_observation_id
        or result.paired_exit_result_id != paired.result_id
        or execution.source_observation.architecture
        is not MprojDifferentialArchitecture.ARM32_SOURCE
        or execution.cache_observation.architecture
        is not MprojDifferentialArchitecture.AARCH64_CACHE
    ):
        raise MprojCacheError("MPROJ_UNIT_WITNESS: execution identity differs")


def _observed_obligations(
    *, unit: MprojVerificationUnit, execution: MprojVerificationUnitCaseExecution
) -> tuple[str, ...]:
    observed: set[str] = set()
    if execution.state_obligation_id is not None:
        observed.add(execution.state_obligation_id)
    if execution.fault_obligation_id is not None:
        observed.add(execution.fault_obligation_id)
    paired = execution.paired_exit_result.matched_paired_exit_id
    if execution.paired_exit_result.matched and paired is not None:
        observed.add(paired)
    required_paths = set(unit.required_path_outcome_ids)
    predicate_ids = {
        str(outcome["outcome_id"])
        for access in unit.memory_accesses
        for outcome in access.get("predicate_outcomes", ())
    }
    source_paths = {
        str(item["outcome_id"])
        for item in execution.source_run.branch_trace
        if item.get("outcome_id") is not None
    }
    cache_paths = {
        str(item["outcome_id"])
        for item in execution.cache_run.branch_trace
        if item.get("outcome_id") is not None
    }
    observed.update(
        required_paths
        & (
            ((source_paths | cache_paths) - predicate_ids)
            | (source_paths & cache_paths & predicate_ids)
        )
    )
    required_faults = set(unit.required_fault_ids)
    fault_candidates: set[str] = set()
    for record in (
        execution.cache_run.typed_exit,
        execution.cache_run.fault or {},
        *execution.cache_run.branch_trace,
    ):
        for key in ("fault_id", "required_fault_id"):
            if record.get(key) is not None:
                fault_candidates.add(str(record[key]))
        values = record.get("obligation_ids") or ()
        fault_candidates.update(str(value) for value in values)
    observed.update(required_faults & fault_candidates)
    return tuple(sorted(observed))


def _witness_body(**values: Any) -> dict[str, Any]:
    return {
        "schema_version": MPROJ_UNIT_CAMPAIGN_SCHEMA_VERSION,
        "campaign_version": MPROJ_UNIT_CAMPAIGN_VERSION,
        "unit_id": values["unit_id"],
        "automaton_id": values["automaton_id"],
        "execution_id": values["execution_id"],
        "case_id": values["case_id"],
        "backend_id": values["backend_id"],
        "differential_contract_id": values["differential_contract_id"],
        "differential_result_id": values["differential_result_id"],
        "paired_exit_result_id": values["paired_exit_result_id"],
        "matched_paired_exit_id": values["matched_paired_exit_id"],
        "state_obligation_id": values["state_obligation_id"],
        "fault_obligation_id": values["fault_obligation_id"],
        "recipe_id": values["recipe_id"],
        "observed_obligation_ids": list(values["observed_obligation_ids"]),
        "passed": values["passed"],
        "reason_code": values["reason_code"],
    }


def _mutation_proof_body(**values: Any) -> dict[str, Any]:
    return {
        "schema_version": MPROJ_UNIT_CAMPAIGN_SCHEMA_VERSION,
        "campaign_version": MPROJ_UNIT_CAMPAIGN_VERSION,
        "unit_id": values["unit_id"],
        "witness_id": values["witness_id"],
        "mutations": copy.deepcopy(list(values["mutations"])),
        "all_mutations_detected": values["all_mutations_detected"],
    }


def _digest_set(name: str, values: Iterable[str]) -> tuple[str, ...]:
    result = tuple(sorted(set(str(value) for value in values)))
    for value in result:
        _sha256(name, value)
    return result


def _execution_errors(
    values: Iterable[Mapping[str, Any]],
) -> tuple[dict[str, Any], ...]:
    result: list[dict[str, Any]] = []
    for raw in values:
        value = copy.deepcopy(dict(raw))
        body = {key: item for key, item in value.items() if key != "error_id"}
        for name in ("unit_id", "obligation_id", "recipe_id"):
            _sha256(name, str(value.get(name, "")))
        if (
            value.get("schema_version") != MPROJ_UNIT_CAMPAIGN_SCHEMA_VERSION
            or value.get("campaign_version") != MPROJ_UNIT_CAMPAIGN_VERSION
            or value.get("error_id") != stable_digest(body)
            or not str(value.get("error_code", ""))
        ):
            raise MprojCacheError("MPROJ_UNIT_CAMPAIGN: execution error is stale")
        result.append(value)
    ordered = tuple(sorted(result, key=lambda item: item["error_id"]))
    if len({item["error_id"] for item in ordered}) != len(ordered):
        raise MprojCacheError("MPROJ_UNIT_CAMPAIGN: duplicate execution error")
    return ordered


def _sha256(name: str, value: str) -> None:
    if len(value) != 64:
        raise MprojCacheError(f"MPROJ_UNIT_CAMPAIGN: invalid {name} digest")
    try:
        int(value, 16)
    except ValueError as error:
        raise MprojCacheError(
            f"MPROJ_UNIT_CAMPAIGN: invalid {name} digest"
        ) from error

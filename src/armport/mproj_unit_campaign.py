"""Campaign aggregation for identity-bound Mproj verification units."""

from __future__ import annotations

import copy
import gc
import hashlib
import multiprocessing
import re
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable, Mapping
from concurrent.futures import ProcessPoolExecutor, as_completed
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from .io import stable_digest
from .mproj_unicorn_resources import _campaign_resources, _measured
from .mproj_address_equations import source_entry_address_equation
from .mproj_block_anchors import MprojBlockAnchor
from .mproj_bridge import MprojCacheError, parse_mproj_cache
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
    entry_state_materialization_plan,
    entry_state_materializations_match,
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
from .mproj_exit_automaton import MprojPairedExitAutomaton
from .mproj_fault_scenarios import MprojFaultScenario
from .mproj_cfg import (
    MprojDirectedPathRecipe,
    _arm_branch_condition,
    _nzcv_for_compare,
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


MPROJ_UNIT_CAMPAIGN_SCHEMA_VERSION = 4
MPROJ_UNIT_CAMPAIGN_VERSION = (
    "verification-unit-obligation-campaign-v34-complete-cache-admission"
)
MPROJ_UNIT_EXECUTION_PLAN_VERSION = "complete-unit-execution-plan-v1"
# Bump the narrowest affected component after a campaign-side semantic fix.
# If the affected units cannot be identified statically, bump core instead.
MPROJ_UNIT_EXECUTION_COMPONENT_VERSIONS = {
    "core": "unit-execution-core-v3-complete-cache-admission",
    "state": "state-materialization-v1",
    "cfg": "directed-cfg-v10-combined-predicate-cache-guards",
    "memory": "memory-materialization-v1",
    "fault": "fault-execution-v5-equivalent-predicate-address",
    "resolver": "resolver-materialization-v1",
    "mutation": "negative-mutation-v1",
}
_MPROJ_CFG_LEGACY_COMPONENT_VERSION = (
    "directed-cfg-v8-predicated-arithmetic-producers"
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
        return cls._from_checked_execution(unit=unit, execution=execution)

    @classmethod
    def _from_prepared_execution(
        cls, *, prepared: _PreparedUnit, execution: MprojVerificationUnitCaseExecution
    ) -> "MprojVerificationUnitWitness":
        _validate_execution_against_automaton(
            unit=prepared.unit, execution=execution,
            automaton_id=prepared.automaton.automaton_id,
        )
        return cls._from_checked_execution(unit=prepared.unit, execution=execution)

    @classmethod
    def _from_checked_execution(
        cls, *, unit: MprojVerificationUnit, execution: MprojVerificationUnitCaseExecution
    ) -> "MprojVerificationUnitWitness":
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


def build_mproj_verification_unit_execution_plan(
    *,
    runner: MprojUnicornBoundaryRunner,
    unit: MprojVerificationUnit,
    anchor: MprojBlockAnchor | None,
    differential_contract_id: str,
    master_seed: int,
    instruction_limit: int,
    artifact_mode: str,
) -> dict[str, Any]:
    """Describe every candidate execution for one unit without executing it."""

    plan, _ = _prepare_unit_execution_plan(
        runner=runner, unit=unit, anchor=anchor,
        differential_contract_id=differential_contract_id,
        master_seed=master_seed, instruction_limit=instruction_limit,
        artifact_mode=artifact_mode,
        recipes=generate_mproj_state_recipes(master_seed=master_seed),
    )
    return plan


@dataclass(frozen=True, slots=True)
class _PreparedUnitAnalysis:
    source_recipes: tuple[MprojDirectedPathRecipe, ...]
    rejections: tuple[dict[str, Any], ...]
    directed_recipes: tuple[MprojDirectedPathRecipe, ...]


def _prepare_unit_analysis(
    *, runner: MprojUnicornBoundaryRunner, unit: MprojVerificationUnit
) -> _PreparedUnitAnalysis:
    """Build the shared immutable recipe analysis used by plans and execution."""

    with runner.measurements.phase("directed_recipe_solving"):
        source_recipes, rejections = build_directed_path_recipes(
            source_instructions=unit.source_instructions,
            effects=runner.corrected_source_effects(unit),
            writable_elf_ranges=runner.directed_writable_elf_ranges,
            immutable_elf_regions=runner.directed_immutable_elf_regions,
        )
    with runner.measurements.phase("directed_recipe_retargeting"):
        cache_recipes = _retarget_source_predicates_to_cache_edges(
            runner=runner,
            unit=unit,
            source_recipes=source_recipes,
        )
    with runner.measurements.phase("predicated_recipe_construction"):
        predicated_recipes = _predicated_memory_path_recipes(
            unit.memory_accesses
        )
    return _PreparedUnitAnalysis(
        source_recipes=source_recipes,
        rejections=rejections,
        directed_recipes=(
            *source_recipes,
            *cache_recipes,
            *predicated_recipes,
        ),
    )


@_measured("execution_planning")
def _prepare_unit_execution_plan(
    *,
    runner: MprojUnicornBoundaryRunner,
    unit: MprojVerificationUnit,
    anchor: MprojBlockAnchor | None,
    differential_contract_id: str,
    master_seed: int,
    instruction_limit: int,
    artifact_mode: str,
    recipes: tuple[MprojGeneratedStateRecipe, ...],
) -> tuple[dict[str, Any], _PreparedUnitAnalysis]:
    """Describe every candidate execution for one unit without executing it."""

    unit.validate_identity()
    if artifact_mode != "identity" or instruction_limit <= 0:
        raise MprojCacheError("MPROJ_UNIT_EXECUTION_PLAN: invalid runner inputs")
    recipes_by_family = {item.family: item for item in recipes}
    state_recipes = []
    for obligation in unit.required_state_obligations:
        recipe = recipes_by_family.get(str(obligation["recipe_family"]))
        if recipe is None:
            raise MprojCacheError(
                "MPROJ_UNIT_EXECUTION_PLAN: relevance recipe is unavailable"
            )
        state_recipes.append(
            {
                "obligation_id": str(obligation["obligation_id"]),
                "recipe_id": recipe.recipe_id,
                "seed": recipe.seed,
            }
        )
    analysis = _prepare_unit_analysis(runner=runner, unit=unit)
    source_recipes = analysis.source_recipes
    rejections = analysis.rejections
    directed_recipes = analysis.directed_recipes
    fault_recipes = []
    for access in unit.memory_accesses:
        fault_id = str(access["fault_id"])
        base_recipe = recipes_by_family["scalar:guest_data_pointers"]
        reachability = _fault_reachability_recipe(
            access=access,
            source_effects=unit.normalized_effects,
            directed_recipes=source_recipes,
        )
        recipe_id = stable_digest(
            {
                "version": "directed-fault-reachability-v2-affine-addresses",
                "unit_id": unit.unit_id,
                "fault_id": fault_id,
                "base_recipe_id": base_recipe.recipe_id,
                "directed_recipe_id": (
                    reachability.recipe_id if reachability is not None else None
                ),
            }
        )
        fault_recipes.append(
            {
                "fault_id": fault_id,
                "recipe_id": recipe_id,
                "seed": int(recipe_id[:16], 16),
            }
        )
    repair = mproj_semantic_repair_manifest(unit)
    component_names = {"core", "state", "mutation"}
    if unit.required_path_outcome_ids:
        component_names.add("cfg")
    if unit.memory_accesses:
        component_names.update(("memory", "fault"))
    if isinstance(unit.pairing_proof.get("state_bound_resolver"), Mapping):
        component_names.add("resolver")
    body = {
        "schema_version": 1,
        "plan_version": MPROJ_UNIT_EXECUTION_PLAN_VERSION,
        "unit_id": unit.unit_id,
        "source_identity": runner.source_sha256,
        "cache_identity": runner.cache.sha256,
        "runtime_identity": runner.runtime_sha256,
        "backend_identity": runner.backend_id,
        "differential_contract_id": differential_contract_id,
        "anchor_id": anchor.anchor_id if anchor is not None else None,
        "master_seed": master_seed,
        "instruction_limit": instruction_limit,
        "artifact_mode": artifact_mode,
        "execution_components": {
            name: (
                MPROJ_UNIT_EXECUTION_COMPONENT_VERSIONS[name]
                if name != "cfg"
                or any(
                    item.derivation.endswith(
                        ":predicated_source_cache_branch_exact_compare"
                    )
                    for item in directed_recipes
                )
                else _MPROJ_CFG_LEGACY_COMPONENT_VERSION
            )
            for name in sorted(component_names)
        },
        "state_recipes": state_recipes,
        "directed_recipes": [
            {
                "outcome_id": item.target_outcome_id,
                "recipe_id": item.recipe_id,
                "seed": int(item.recipe_id[:16], 16),
            }
            for item in directed_recipes
        ],
        "directed_rejections": sorted(
            (copy.deepcopy(dict(item)) for item in rejections),
            key=lambda item: (
                str(item.get("outcome_id", "")),
                str(item.get("reason_code", item.get("reason", ""))),
            ),
        ),
        "fault_recipes": fault_recipes,
        "repair": repair,
        "required_obligation_ids": list(unit.required_obligation_ids),
    }
    return {**body, "plan_id": stable_digest(body)}, analysis


@dataclass(frozen=True, slots=True)
class _DirectedPreflightInputs:
    anchors_by_id: Mapping[str, MprojBlockAnchor]
    base_recipe: MprojGeneratedStateRecipe
    instruction_limit: int


def _prepare_directed_preflight_inputs(
    *,
    anchors: Iterable[MprojBlockAnchor],
    master_seed: int,
    instruction_limit: int,
) -> _DirectedPreflightInputs:
    """Validate and index call-scoped inputs once, not once per worker task."""

    if instruction_limit <= 0:
        raise MprojCacheError("MPROJ_DIRECTED_SOURCE_PREFLIGHT: invalid limit")
    anchor_values = tuple(anchors)
    anchors_by_id = {item.anchor_id: item for item in anchor_values}
    if len(anchors_by_id) != len(anchor_values):
        raise MprojCacheError("MPROJ_DIRECTED_SOURCE_PREFLIGHT: duplicate anchor")
    recipes_by_family = {
        item.family: item
        for item in generate_mproj_state_recipes(master_seed=master_seed)
    }
    base_recipe = recipes_by_family.get("scalar:lane")
    if base_recipe is None:
        raise MprojCacheError(
            "MPROJ_DIRECTED_SOURCE_PREFLIGHT: base state recipe is unavailable"
        )
    return _DirectedPreflightInputs(anchors_by_id, base_recipe, instruction_limit)


def preflight_mproj_directed_source_recipes(
    *,
    runner: MprojUnicornBoundaryRunner,
    units: Iterable[MprojVerificationUnit],
    anchors: Iterable[MprojBlockAnchor],
    master_seed: int,
    instruction_limit: int = 10_000,
    progress_callback: Callable[[int, int, int, int], None] | None = None,
) -> dict[str, Any]:
    """Execute every generated recipe on ARM32 and require its named edge."""

    inputs = _prepare_directed_preflight_inputs(
        anchors=anchors, master_seed=master_seed, instruction_limit=instruction_limit,
    )
    return _preflight_directed_source_recipes(
        runner=runner, units=units, inputs=inputs, progress_callback=progress_callback,
    )


def _preflight_directed_source_recipes(
    *,
    runner: MprojUnicornBoundaryRunner,
    units: Iterable[MprojVerificationUnit],
    inputs: _DirectedPreflightInputs,
    progress_callback: Callable[[int, int, int, int], None] | None = None,
) -> dict[str, Any]:
    anchors_by_id = inputs.anchors_by_id
    base_recipe = inputs.base_recipe
    instruction_limit = inputs.instruction_limit
    generated_count = 0
    executed_count = 0
    reached_count = 0
    reason_counts: Counter[str] = Counter()
    failure_samples: list[dict[str, Any]] = []
    pending: list[tuple[MprojVerificationUnit, tuple[MprojDirectedPathRecipe, ...]]] = []
    for unit in units:
        unit.validate_identity()
        generated, rejected = build_directed_path_recipes(
            source_instructions=unit.source_instructions,
            effects=runner.corrected_source_effects(unit),
            writable_elf_ranges=runner.directed_writable_elf_ranges,
            immutable_elf_regions=runner.directed_immutable_elf_regions,
        )
        generated_count += len(generated)
        for rejection in rejected:
            reason = str(
                rejection.get("reason_code")
                or rejection.get("reason")
                or "DIRECTED_RECIPE_REJECTED"
            )
            reason_counts[f"RECIPE_REJECTED_{reason.upper()}"] += 1
        if generated:
            pending.append((unit, generated))
    if progress_callback is not None:
        progress_callback(0, generated_count, reached_count, sum(reason_counts.values()))
    processed_count = 0
    reported = 0

    def report_progress(*, force: bool = False) -> None:
        nonlocal reported
        if progress_callback is not None and (
            force or processed_count - reported >= 8
        ):
            progress_callback(
                processed_count,
                generated_count,
                reached_count,
                sum(reason_counts.values()),
            )
            reported = processed_count

    for unit, generated in pending:
        runner.reset_unit_execution_state()
        entry_key = unit.entry_cutpoints[0].key
        entry_anchor_ids = {
            item.entry_anchor_id
            for item in unit.entry_cutpoints
            if item.entry_anchor_id is not None
        }
        if len(entry_anchor_ids) > 1:
            reason_counts["AMBIGUOUS_ENTRY_ANCHOR"] += 1
            processed_count += len(generated)
            report_progress()
            continue
        entry_anchor = (
            anchors_by_id.get(next(iter(entry_anchor_ids)))
            if entry_anchor_ids
            else None
        )
        if entry_anchor_ids and entry_anchor is None:
            reason_counts["ENTRY_ANCHOR_MISSING"] += 1
            processed_count += len(generated)
            report_progress()
            continue
        if entry_anchor is None:
            target = runner.dispatcher.require(entry_key)
        else:
            target = runner._fragment_owner_targets.get(unit.owner_fragment_index)
            if target is None:
                reason_counts["OWNER_TARGET_MISSING"] += 1
                processed_count += len(generated)
                report_progress()
                continue
        automaton = MprojPairedExitAutomaton(unit)
        for directed in generated:
            try:
                state = _materialize_unit_campaign_state(
                    runner=runner,
                    unit=unit,
                    entry_key=entry_key,
                    recipe=base_recipe,
                    fixed_gpr_overrides=dict(directed.gpr_overrides),
                )
                state = _materialize_directed_path_state(
                    state=state,
                    recipe=directed,
                )
                source_run = runner.run_arm(
                    target=target,
                    state=state,
                    paired_exit_automaton=automaton,
                    entry_anchor=entry_anchor,
                    instruction_limit=instruction_limit,
                )
            except Exception as error:
                error_text = str(error)
                error_code = error_text.split(":", 1)[0].strip()
                reason_counts[
                    error_code or "DIRECTED_SOURCE_EXECUTION_ERROR"
                ] += 1
                if len(failure_samples) < 20:
                    detail = (
                        error_text.split(":", 1)[1].strip()
                        if ":" in error_text
                        else error_text
                    )
                    failure_samples.append({
                        "owner_fragment_index": unit.owner_fragment_index,
                        "guest_pc": f"0x{directed.branch_guest_pc:x}",
                        "desired_outcome": directed.desired_outcome,
                        "derivation": directed.derivation,
                        "reason_code": (
                            error_code or "DIRECTED_SOURCE_EXECUTION_ERROR"
                        ),
                        "detail": re.sub(
                            r"(?i)\b[0-9a-f]{64}\b", "<identity>", detail
                        )[:160],
                    })
            else:
                executed_count += 1
                observed = {
                    str(item["outcome_id"])
                    for item in source_run.branch_trace
                    if item.get("outcome_id") is not None
                }
                if directed.target_outcome_id in observed:
                    reached_count += 1
                else:
                    reason_counts["DIRECTED_SOURCE_EDGE_NOT_REACHED"] += 1
                    if len(failure_samples) < 20:
                        observed_labels = sorted({
                            (
                                f"{item.get('kind', 'unknown')}@"
                                f"{item.get('instruction_guest_pc', item.get('guest_pc', '?'))}:"
                                f"{item.get('outcome', '?')}"
                            )
                            for item in source_run.branch_trace
                        })
                        failure_samples.append({
                            "owner_fragment_index": unit.owner_fragment_index,
                            "guest_pc": f"0x{directed.branch_guest_pc:x}",
                            "desired_outcome": directed.desired_outcome,
                            "derivation": directed.derivation,
                            "reason_code": "DIRECTED_SOURCE_EDGE_NOT_REACHED",
                            "observed": observed_labels[:12],
                        })
            processed_count += 1
            report_progress()
    report_progress(force=True)
    return {
        "generated": generated_count,
        "executed": executed_count,
        "reached": reached_count,
        "reason_counts": dict(sorted(reason_counts.items())),
        "failure_samples": failure_samples,
        "status": "passed" if not reason_counts else "blocked",
    }


_directed_preflight_worker_runner: MprojUnicornBoundaryRunner | None = None
_directed_preflight_worker_inputs: _DirectedPreflightInputs | None = None


def _initialize_directed_preflight_worker(
    cache_path: str,
    source_path: str,
    runtime_sha256: str,
    inputs: _DirectedPreflightInputs,
) -> None:
    """Build one isolated Unicorn runner for a source-preflight worker."""

    global _directed_preflight_worker_runner
    global _directed_preflight_worker_inputs
    _directed_preflight_worker_runner = MprojUnicornBoundaryRunner(
        cache=parse_mproj_cache(Path(cache_path)),
        source_path=Path(source_path),
        runtime_sha256=runtime_sha256,
    )
    _directed_preflight_worker_inputs = inputs


def _run_directed_preflight_worker(
    ordinal: int,
    unit: MprojVerificationUnit,
) -> tuple[int, dict[str, Any]]:
    """Execute one unit on the process-local source runner."""

    if (
        _directed_preflight_worker_runner is None
        or _directed_preflight_worker_inputs is None
    ):
        raise MprojCacheError(
            "MPROJ_DIRECTED_SOURCE_PREFLIGHT_WORKER: runner is unavailable"
        )
    result = _preflight_directed_source_recipes(
        runner=_directed_preflight_worker_runner,
        units=(unit,),
        inputs=_directed_preflight_worker_inputs,
    )
    return ordinal, result


def preflight_mproj_directed_source_recipes_parallel(
    *,
    runner: MprojUnicornBoundaryRunner,
    cache_path: Path,
    units: Iterable[MprojVerificationUnit],
    anchors: Iterable[MprojBlockAnchor],
    master_seed: int,
    workers: int,
    instruction_limit: int = 10_000,
    progress_callback: Callable[[int, int, int, int], None] | None = None,
) -> dict[str, Any]:
    """Run source recipes in isolated processes and merge in unit order."""

    if workers <= 0:
        raise MprojCacheError(
            "MPROJ_DIRECTED_SOURCE_PREFLIGHT_WORKER: invalid worker count"
        )
    unit_values = tuple(units)
    anchor_values = tuple(anchors)
    if workers == 1:
        return preflight_mproj_directed_source_recipes(
            runner=runner,
            units=unit_values,
            anchors=anchor_values,
            master_seed=master_seed,
            instruction_limit=instruction_limit,
            progress_callback=progress_callback,
        )

    inputs = _prepare_directed_preflight_inputs(
        anchors=anchor_values,
        master_seed=master_seed,
        instruction_limit=instruction_limit,
    )
    initial_reasons: Counter[str] = Counter()
    pending: list[tuple[int, MprojVerificationUnit, int]] = []
    generated_count = 0
    for ordinal, unit in enumerate(unit_values):
        unit.validate_identity()
        generated, rejected = build_directed_path_recipes(
            source_instructions=unit.source_instructions,
            effects=runner.corrected_source_effects(unit),
            writable_elf_ranges=runner.directed_writable_elf_ranges,
            immutable_elf_regions=runner.directed_immutable_elf_regions,
        )
        generated_count += len(generated)
        for rejection in rejected:
            reason = str(
                rejection.get("reason_code")
                or rejection.get("reason")
                or "DIRECTED_RECIPE_REJECTED"
            )
            initial_reasons[f"RECIPE_REJECTED_{reason.upper()}"] += 1
        if generated:
            pending.append((ordinal, unit, len(generated)))

    if progress_callback is not None:
        progress_callback(
            0, generated_count, 0, sum(initial_reasons.values())
        )
    if not pending:
        return {
            "generated": generated_count,
            "executed": 0,
            "reached": 0,
            "reason_counts": dict(sorted(initial_reasons.items())),
            "failure_samples": [],
            "status": "passed" if not initial_reasons else "blocked",
        }

    results: dict[int, dict[str, Any]] = {}
    expected_counts = {
        ordinal: expected for ordinal, _unit, expected in pending
    }
    completed = 0
    reached = 0
    live_reasons = initial_reasons.copy()
    context = multiprocessing.get_context("spawn")
    with ProcessPoolExecutor(
        max_workers=min(workers, len(pending)),
        mp_context=context,
        initializer=_initialize_directed_preflight_worker,
        initargs=(
            str(cache_path),
            str(runner.source_path),
            runner.runtime_sha256,
            inputs,
        ),
    ) as executor:
        futures = {
            executor.submit(
                _run_directed_preflight_worker,
                ordinal,
                unit,
            ): ordinal
            # Start the largest known recipe groups first to reduce the tail
            # where one busy worker leaves the rest idle. Results still merge
            # by the original unit ordinal, independently of dispatch order.
            for ordinal, unit, _expected in sorted(
                pending, key=lambda item: (-item[2], item[0])
            )
        }
        for future in as_completed(futures):
            ordinal, result = future.result()
            if ordinal != futures[future] or ordinal in results:
                raise MprojCacheError(
                    "MPROJ_DIRECTED_SOURCE_PREFLIGHT_WORKER: "
                    "result does not match submitted unit"
                )
            expected = expected_counts[ordinal]
            if int(result["generated"]) != expected:
                raise MprojCacheError(
                    "MPROJ_DIRECTED_SOURCE_PREFLIGHT_WORKER: "
                    "recipe construction is nondeterministic"
                )
            results[ordinal] = result
            completed += expected
            reached += int(result["reached"])
            live_reasons.update({
                name: int(count)
                for name, count in result["reason_counts"].items()
                if not str(name).startswith("RECIPE_REJECTED_")
            })
            if progress_callback is not None:
                progress_callback(
                    completed,
                    generated_count,
                    reached,
                    sum(live_reasons.values()),
                )

    executed_count = 0
    reached_count = 0
    reason_counts = initial_reasons.copy()
    failure_samples: list[dict[str, Any]] = []
    for ordinal in sorted(results):
        result = results[ordinal]
        executed_count += int(result["executed"])
        reached_count += int(result["reached"])
        reason_counts.update({
            name: int(count)
            for name, count in result["reason_counts"].items()
            if not str(name).startswith("RECIPE_REJECTED_")
        })
        if len(failure_samples) < 20:
            failure_samples.extend(
                result.get("failure_samples", ())[
                    : 20 - len(failure_samples)
                ]
            )
    if completed != generated_count:
        raise MprojCacheError(
            "MPROJ_DIRECTED_SOURCE_PREFLIGHT_WORKER: work is incomplete"
        )
    return {
        "generated": generated_count,
        "executed": executed_count,
        "reached": reached_count,
        "reason_counts": dict(sorted(reason_counts.items())),
        "failure_samples": failure_samples,
        "status": "passed" if not reason_counts else "blocked",
    }


def execute_mproj_verification_unit_campaign(
    *, runner: MprojUnicornBoundaryRunner, units: Iterable[MprojVerificationUnit],
    anchors: Iterable[MprojBlockAnchor], master_seed: int,
    instruction_limit: int = 10_000,
    execution_sink: Callable[[MprojVerificationUnitCaseExecution | Mapping[str, Any]], None] | None = None,
    retain_executions: bool = True,
    execution_cache: MprojExecutionCache | None = None,
    unit_result_cache: MprojUnitResultCache | None = None,
    execution_artifact_mode: str = "full", gc_engine_budget: int = 16,
) -> MprojVerificationUnitCampaign:
    """Execute a campaign and return its fully materialized canonical result."""
    return _execute_mproj_verification_unit_campaign(
        runner=runner, units=units, anchors=anchors, master_seed=master_seed,
        instruction_limit=instruction_limit, execution_sink=execution_sink,
        retain_executions=retain_executions, execution_cache=execution_cache,
        unit_result_cache=unit_result_cache, execution_artifact_mode=execution_artifact_mode,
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
        runner.reset_unit_execution_state()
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
                        key=unit_cache_key, compatible=cache_kind == "compatible",
                        recovered=cache_kind == "recovered",
                    )
                else:
                    if cache_kind != "compatible" and any(
                        witness.get("schema_version") != MPROJ_UNIT_CAMPAIGN_SCHEMA_VERSION
                        or witness.get("campaign_version") != MPROJ_UNIT_CAMPAIGN_VERSION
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
                    fixed_gpr_overrides=dict(directed.gpr_overrides),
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
                        elf_regions=runner.elf_regions,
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
                obligation_id for witness in unit_witnesses if witness.passed
                for obligation_id in witness.observed_obligation_ids
            }
            if (
                selected is not None and selected[1].all_mutations_detected
                and observed == set(unit.required_obligation_ids)
                and not unit.opaque_dependencies and len(execution_errors) == error_start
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


@_measured("materialization")
def _materialize_unit_campaign_state(
    *,
    runner: MprojUnicornBoundaryRunner,
    unit: MprojVerificationUnit,
    entry_key: Any,
    recipe: Any,
    focus_fault_id: str | None = None,
    fixed_gpr_overrides: Mapping[int, int] | None = None,
) -> MprojConcreteState:
    """Materialize one obligation while letting the caller fail one unit closed."""

    state = _materialize_mproj_generated_state(
        key=entry_key, recipe=recipe, state_factory=_MprojConcreteStateDraft,
    )
    if recipe.family in {"cpsr_q:clear", "cpsr_q:set"}:
        state = replace(
            state,
            boundary=replace(
                state.boundary,
                cpsr=mproj_cpsr_with_q(
                    state.boundary.cpsr,
                    set_q=recipe.family == "cpsr_q:set",
                ),
            ),
        )
    if recipe.family.startswith("cpsr_ge:"):
        state = replace(
            state,
            boundary=replace(
                state.boundary,
                cpsr=mproj_cpsr_with_ge(
                    state.boundary.cpsr,
                    int(recipe.family.rsplit(":", 1)[1], 16),
                ),
            ),
        )
    state = runner.materialize_writable_elf_state(
        state, pattern=recipe.elf_memory_pattern
    )
    if unit.memory_accesses:
        prepared_accesses = runner.prepared_source_accesses(unit)
        legacy_accesses = tuple(
            (
                corrected
                if isinstance(
                    access.get("source_entry_address_equation"), Mapping
                )
                else {
                    key: value
                    for key, value in corrected.items()
                    if key != "source_entry_address_equation"
                }
            )
            for access, corrected in zip(
                unit.memory_accesses, prepared_accesses, strict=True
            )
        )
        state = _materialize_memory_access_state(
            state=state,
            accesses=legacy_accesses,
            focus_fault_id=focus_fault_id,
            elf_regions=runner.elf_regions,
            fixed_gpr_overrides=fixed_gpr_overrides,
        )
        recovered_accesses = tuple(
            value
            for access, value in zip(
                unit.memory_accesses, prepared_accesses, strict=True
            )
            if not isinstance(
                access.get("source_entry_address_equation"), Mapping
            )
            and isinstance(
                value.get("source_entry_address_equation"), Mapping
            )
            and (
                _unit_allows_recovered_equations(unit)
                or _loop_equation_is_proven(
                    unit, value["source_entry_address_equation"]
                )
            )
        )
        if recovered_accesses:
            state = _materialize_recovered_entry_access_state(
                state=state,
                legacy_accesses=legacy_accesses,
                recovered_accesses=recovered_accesses,
                elf_regions=runner.elf_regions,
            )
    if recipe.family in {"runtime_ras:empty", "runtime_ras:nonempty"}:
        state = _materialize_state_bound_return_state(
            runner=runner,
            unit=unit,
            state=state,
            ras_nonempty=recipe.family == "runtime_ras:nonempty",
        )
    if isinstance(unit.pairing_proof.get("state_bound_resolver"), Mapping):
        state = _materialize_finite_resolver_state(
            unit=unit,
            state=state,
            cached=recipe.family != "runtime_resolver:uncached",
            focus_fault_id=focus_fault_id,
        )
    # Memory and resolver planning may rewrite scalar recipes after their
    # first materialization. Apply the bounded dynamic-stack constraints to
    # that final entry-register image so an earlier planner cannot restore an
    # extreme value that feeds an SP adjustment.
    state = _materialize_bounded_stack_state(state=state, unit=unit)
    return state.seal()


def _materialize_finite_resolver_state(
    *,
    unit: MprojVerificationUnit,
    state: MprojConcreteState,
    cached: bool,
    focus_fault_id: str | None = None,
) -> MprojConcreteState:
    """Build a bounded source pointer chain ending in one exact dispatch key."""

    relation = unit.pairing_proof.get("state_bound_resolver")
    try:
        selected = relation["selected_key"]
        encoded_target = int(str(selected["guest_id"]), 0)
    except (KeyError, TypeError, ValueError):
        raise MprojCacheError("MPROJ_RESOLVER_STATE: selected key is invalid")
    normalized_effects = tuple(unit.normalized_effects)
    effects = tuple(
        item
        for item in normalized_effects
        if item.get("side") == "arm32_source"
    )
    indirect_index = next(
        (
            index
            for index, effect in enumerate(effects)
            if (effect.get("control_flow") or {}).get("kind")
            in {"indirect_branch", "indirect_call"}
        ),
        None,
    )
    if indirect_index is None:
        raise MprojCacheError("MPROJ_RESOLVER_STATE: source indirect transfer is missing")
    target_register = next(
        (
            str(item["name"]).lower()
            for item in effects[indirect_index].get("operands", ())
            if item.get("type") == "register" and str(item.get("name", "")).lower() != "pc"
        ),
        None,
    )
    if _guest_gpr_index(target_register or "") is None:
        raise MprojCacheError("MPROJ_RESOLVER_STATE: target register is unsupported")

    registers = list(state.boundary.gpr_r0_r14)
    memory = list(state.memory)
    focused_access = next(
        (
            item
            for item in unit.memory_accesses
            if item.get("fault_id") == focus_fault_id
        ),
        None,
    )
    if focus_fault_id is not None and focused_access is None:
        raise MprojCacheError("MPROJ_RESOLVER_STATE: fault access is missing")
    accesses_by_effect = {
        str(item.get("source_effect_id")): item
        for item in unit.memory_accesses
    }
    load_steps: list[
        tuple[int, Mapping[str, Any], Mapping[str, Any], str, int]
    ] = []
    for index, effect in enumerate(effects[:indirect_index]):
        if str(effect.get("mnemonic", "")).lower() not in {"ldr", "ldrt"}:
            continue
        operands = tuple(effect.get("operands", ()))
        destination = next(
            (str(item["name"]).lower() for item in operands if item.get("type") == "register"),
            None,
        )
        address = next(
            (item for item in operands if item.get("type") == "memory"),
            None,
        )
        destination_index = _guest_gpr_index(destination or "")
        base_index = _guest_gpr_index(str((address or {}).get("base", "")))
        if (
            destination_index is None
            or base_index is None
            or address is None
            or address.get("index") is not None
            or int(effect.get("size", 0)) != 4
        ):
            raise MprojCacheError("MPROJ_RESOLVER_STATE: source load chain is unsupported")
        access = accesses_by_effect.get(str(effect.get("effect_id")))
        if access is None:
            raise MprojCacheError("MPROJ_RESOLVER_STATE: load access is missing")
        load_steps.append(
            (index, effect, access, destination, destination_index)
        )

    for ordinal, (index, effect, access, destination, destination_index) in enumerate(
        load_steps
    ):
        address = next(
            item for item in effect.get("operands", ()) if item.get("type") == "memory"
        )
        load_address = _evaluate_access_address(access, registers)
        later_values = {
            (
                _evaluate_access_address(later_access, registers)
                - int(later_address.get("displacement", 0))
            )
            & 0xFFFF_FFFF
            for _, later_effect, later_access, _, _ in load_steps[ordinal + 1:]
            for later_address in (
                next(
                    item
                    for item in later_effect.get("operands", ())
                    if item.get("type") == "memory"
                ),
            )
            if any(
                item.get("type") == "memory"
                and str(item.get("base", "")).lower() == destination
                for item in later_effect.get("operands", ())
            )
        }
        if len(later_values) > 1:
            raise MprojCacheError("MPROJ_RESOLVER_STATE: load chain forks")
        value = (
            next(iter(later_values))
            if later_values
            else encoded_target
            if destination == target_register
            else 0
        )
        matches = tuple(
            region_index
            for region_index, region in enumerate(memory)
            if region.start <= load_address
            and load_address + 4 <= region.start + len(region.data)
        )
        if len(matches) != 1:
            raise MprojCacheError("MPROJ_RESOLVER_STATE: source object is unbounded")
        region_index = matches[0]
        region = memory[region_index]
        data = bytearray(region.data)
        offset = load_address - region.start
        data[offset:offset + 4] = int(value).to_bytes(4, "little")
        memory[region_index] = replace(region, data=bytes(data))

    return replace(
        state,
        runtime_resolver_cached=cached,
        memory=tuple(memory),
        boundary=replace(
            state.boundary,
            memory=tuple(item.state_record() for item in memory),
        ),
    )


def _materialize_state_bound_return_state(
    *,
    runner: MprojUnicornBoundaryRunner,
    unit: MprojVerificationUnit,
    state: MprojConcreteState,
    ras_nonempty: bool,
) -> MprojConcreteState:
    """Bind ARM's return operand and Mproj's private RAS to the same key."""

    return_exits = tuple(
        item
        for item in unit.paired_exits
        if item.exit_kind
        in {MprojCutpointKind.NATIVE_RETURN, MprojCutpointKind.RUNTIME_PREFIX}
    )
    keys = {item.cache_cutpoint.key for item in return_exits}
    if (
        len(return_exits) != 2
        or {item.exit_kind for item in return_exits}
        != {MprojCutpointKind.NATIVE_RETURN, MprojCutpointKind.RUNTIME_PREFIX}
        or len(keys) != 1
    ):
        raise MprojCacheError(
            "MPROJ_UNIT_RETURN_STATE: exact hit/miss return pair is required"
        )
    selected_key = next(iter(keys))
    state = runner.materialize_ras_state(
        state,
        depth=1 if ras_nonempty else 0,
        selected_key=selected_key if ras_nonempty else None,
    )
    encoded_pc = selected_key.guest_pc | int(
        selected_key.isa_state.value == "thumb"
    )
    effects = tuple(
        item
        for item in unit.normalized_effects
        if item.get("side") == "arm32_source"
    )
    returns = tuple(
        (index, item)
        for index, item in enumerate(effects)
        if (item.get("control_flow") or {}).get("kind") == "indirect_return"
    )
    if len(returns) != 1 or returns[0][0] != len(effects) - 1:
        raise MprojCacheError(
            "MPROJ_UNIT_RETURN_STATE: one final architectural return is required"
        )
    final = returns[0][1]
    mnemonic = str(final.get("mnemonic", "")).lower()
    registers = list(state.boundary.gpr_r0_r14)
    if mnemonic == "bx":
        operands = tuple(final.get("operands") or ())
        if len(operands) != 1 or str(operands[0].get("name", "")).lower() not in {
            "lr",
            "r14",
        }:
            raise MprojCacheError(
                "MPROJ_UNIT_RETURN_STATE: bx return must use guest LR"
            )
        registers[14] = encoded_pc
        return replace(
            state,
            boundary=replace(state.boundary, gpr_r0_r14=tuple(registers)),
        )
    if mnemonic != "pop":
        raise MprojCacheError(
            "MPROJ_UNIT_RETURN_STATE: unsupported architectural return form"
        )
    sp_delta = _deterministic_guest_sp_delta(effects[:-1])
    operands = tuple(final.get("operands") or ())
    transferred = tuple(
        str(item.get("name", "")).lower()
        for item in operands
        if isinstance(item, Mapping) and item.get("type") == "register"
    )
    if transferred.count("pc") != 1:
        raise MprojCacheError(
            "MPROJ_UNIT_RETURN_STATE: pop must contain one PC slot"
        )
    address = registers[13] + sp_delta + transferred.index("pc") * 4
    memory = list(state.memory)
    matches = tuple(
        index
        for index, region in enumerate(memory)
        if region.name == "guest_stack"
        and region.start <= address
        and address + 4 <= region.start + len(region.data)
    )
    if len(matches) != 1 or address % 4:
        raise MprojCacheError(
            "MPROJ_UNIT_RETURN_STATE: return slot is outside bounded guest stack"
        )
    index = matches[0]
    region = memory[index]
    data = bytearray(region.data)
    offset = address - region.start
    data[offset:offset + 4] = encoded_pc.to_bytes(4, "little")
    memory[index] = replace(region, data=bytes(data))
    return replace(
        state,
        memory=tuple(memory),
        boundary=replace(
            state.boundary,
            gpr_r0_r14=tuple(registers),
            memory=tuple(item.state_record() for item in memory),
        ),
    )


def _deterministic_guest_sp_delta(
    effects: Iterable[Mapping[str, Any]],
) -> int:
    """Solve only statically sized SP updates preceding a return."""

    delta = 0
    for effect in effects:
        writes = {str(item).lower() for item in effect.get("register_writes", ())}
        if not writes & {"sp", "r13"}:
            continue
        mnemonic = str(effect.get("mnemonic", "")).lower()
        operands = tuple(effect.get("operands") or ())
        if mnemonic in {"add", "sub"} and len(operands) >= 3:
            destination, source, amount = operands[:3]
            if (
                str(destination.get("name", "")).lower() not in {"sp", "r13"}
                or str(source.get("name", "")).lower() not in {"sp", "r13"}
                or amount.get("type") != "immediate"
            ):
                raise MprojCacheError(
                    "MPROJ_UNIT_RETURN_STATE: dynamic SP update is unsupported"
                )
            value = int(amount["value"])
            delta += value if mnemonic == "add" else -value
            continue
        if mnemonic in {"push", "pop", "vpush", "vpop"}:
            widths = []
            for operand in operands:
                if not isinstance(operand, Mapping) or operand.get("type") != "register":
                    continue
                name = str(operand.get("name", "")).lower()
                widths.append(
                    16 if name.startswith("q") else 8 if name.startswith("d") else 4
                )
            if not widths:
                raise MprojCacheError(
                    "MPROJ_UNIT_RETURN_STATE: empty stack transfer is unsupported"
                )
            delta += sum(widths) * (1 if mnemonic.endswith("pop") else -1)
            continue
        raise MprojCacheError(
            "MPROJ_UNIT_RETURN_STATE: SP update is not statically solvable"
        )
    return delta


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
                vector_u32_overrides={},
                guest_data_u32_overrides={},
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
    """Retarget source recipes through the unit's admitted paired CFG proof."""

    fragment = runner.cache.fragments[unit.owner_fragment_index]
    source_effects = tuple(
        item for item in unit.normalized_effects if item.get("side") == "arm32_source"
    )
    source_entry = next(
        item
        for item in unit.entry_cutpoints
        if item.side.value == "arm32_source"
    )
    source_boundaries = {
        cutpoint.key.guest_pc
        for paired in unit.paired_exits
        if paired.exit_kind.value != "fault_restart"
        for cutpoint in paired.source_cutpoints
    }
    cache_boundaries = {
        paired.cache_cutpoint.cache_code_offset
        for paired in unit.paired_exits
        if paired.exit_kind.value != "fault_restart"
        and paired.cache_cutpoint.cache_code_offset is not None
    }
    fragment_start = fragment.code_offset_instructions * 4
    source_region, _ = build_source_cfg_region(
        instructions=unit.source_instructions,
        effects=source_effects,
        entry_guest_pc=source_entry.key.guest_pc,
        materialized_boundaries=(source_entry.key.guest_pc,),
        declared_exit_guest_pcs=source_boundaries,
    )
    cache_region, _ = build_cache_cfg_region(
        cache_code=fragment.code[
            unit.cache_start - fragment_start:unit.cache_end - fragment_start
        ],
        cache_start=unit.cache_start,
        entry_code_offset=unit.cache_start,
        materialized_boundaries=(unit.cache_start,),
        declared_exit_code_offsets=cache_boundaries,
    )
    if (
        source_region is None
        or cache_region is None
        or not _unit_cfg_regions_are_proven(
            unit=unit,
            source_region_id=source_region.region_id,
            cache_region_id=cache_region.region_id,
        )
    ):
        return ()
    edge_pairs = pair_cfg_edge_identities(
        source_region=source_region, cache_region=cache_region
    )
    if edge_pairs is None:
        return _retarget_predicated_source_to_cache_branch(
            unit=unit,
            source_effects=source_effects,
            source_recipes=source_recipes,
            cache_region=cache_region,
            cache_code=fragment.code[
                unit.cache_start - fragment_start:unit.cache_end - fragment_start
            ],
            cache_start=unit.cache_start,
            cache_instruction_base=fragment_start,
            cache_scope_end=fragment_start + len(fragment.code),
        )
    source_edges = {item.edge_id: item for item in source_region.edges}
    cache_edges = {item.edge_id: item for item in cache_region.edges}
    target_map: dict[str, str] = {}
    for source_edge_id, cache_edge_id in edge_pairs:
        source_edge = source_edges[source_edge_id]
        cache_edge = cache_edges[cache_edge_id]
        if (
            source_edge.outcome is None
            or source_edge.destination is None
            or cache_edge.outcome is None
            or cache_edge.destination is None
        ):
            continue
        source_outcome_id = str(
            mproj_source_path_outcome(
                instruction_guest_pc=source_edge.origin,
                outcome=source_edge.outcome,
                target_guest_pc=source_edge.destination,
                target_scope=source_edge.target_scope,
            )["outcome_id"]
        )
        target_map[source_outcome_id] = str(
            mproj_cache_path_outcome(
                instruction_offset=cache_edge.origin - fragment_start,
                outcome=cache_edge.outcome,
                target_code_offset=cache_edge.destination,
                target_scope=(
                    "local"
                    if fragment_start
                    <= cache_edge.destination
                    < fragment_start + len(fragment.code)
                    else "boundary"
                ),
            )["outcome_id"]
        )
    mapped = tuple(
        MprojDirectedPathRecipe.create(
            target_outcome_id=target_map[recipe.target_outcome_id],
            branch_guest_pc=recipe.branch_guest_pc,
            desired_outcome=recipe.desired_outcome,
            gpr_overrides=dict(recipe.gpr_overrides),
            vector_u32_overrides=dict(recipe.vector_u32_overrides),
            guest_data_u32_overrides=dict(recipe.guest_data_u32_overrides),
            guest_stack_u32_overrides=dict(recipe.guest_stack_u32_overrides),
            elf_memory_u32_overrides=dict(recipe.elf_memory_u32_overrides),
            nzcv_override=recipe.nzcv_override,
            fpscr_nzcv_override=recipe.fpscr_nzcv_override,
            derivation=f"{recipe.derivation}:paired_cfg_edge_identity",
        )
        for recipe in source_recipes
        if recipe.target_outcome_id in target_map
    )
    if mapped:
        return mapped
    return _retarget_predicated_source_to_cache_branch(
        unit=unit,
        source_effects=source_effects,
        source_recipes=source_recipes,
        cache_region=cache_region,
        cache_code=fragment.code[
            unit.cache_start - fragment_start:unit.cache_end - fragment_start
        ],
        cache_start=unit.cache_start,
        cache_instruction_base=fragment_start,
        cache_scope_end=fragment_start + len(fragment.code),
    )


def _unit_cfg_regions_are_proven(
    *,
    unit: MprojVerificationUnit,
    source_region_id: str,
    cache_region_id: str,
) -> bool:
    source_proof = unit.dominance_proof.get("source_region_id")
    cache_proof = unit.dominance_proof.get("cache_region_id")
    if source_proof is not None or cache_proof is not None:
        return source_proof == source_region_id and cache_proof == cache_region_id
    ownership = unit.pairing_proof.get("source_ownership_proof")
    return bool(
        unit.dominance_proof.get("entry_dominates_all_source_pcs")
        and unit.dominance_proof.get("exits_postdominate_credited_paths")
        and unit.dominance_proof.get("sibling_units_disjoint_by_predicate")
        and unit.dominance_proof.get("method")
        == "paired_acyclic_direct_metadata_endpoint_cfg"
        and unit.pairing_proof.get("method")
        == "exact_metadata_endpoints_contextual_unique_source_ownership_cfg"
        and unit.pairing_proof.get("address_proximity_only") is False
        and isinstance(ownership, Mapping)
        and ownership.get("unique") is True
        and ownership.get("method")
        in {
            "per_instruction_unique_owner_v1",
            "interval_candidate_intersection_plus_graph_context_v1",
        }
    )


def _retarget_predicated_source_to_cache_branch(
    *,
    unit: MprojVerificationUnit,
    source_effects: tuple[Mapping[str, Any], ...],
    source_recipes: tuple[MprojDirectedPathRecipe, ...],
    cache_region: Any,
    cache_code: bytes,
    cache_start: int,
    cache_instruction_base: int,
    cache_scope_end: int,
) -> tuple[MprojDirectedPathRecipe, ...]:
    """Map one ARM predicate pair to one equivalent cache branch pair."""

    conditional_by_origin: dict[int, list[Any]] = {}
    for edge in cache_region.edges:
        if edge.outcome in {"taken", "fallthrough"}:
            conditional_by_origin.setdefault(edge.origin, []).append(edge)
    cache_guard_signatures = _cache_branch_guard_signatures(
        cache_code=cache_code,
        cache_start=cache_start,
        branch_origins=conditional_by_origin,
    )
    cache_pairs: list[tuple[str, tuple[Any, ...], tuple[Any, ...] | None]] = []
    for origin in sorted(conditional_by_origin):
        edges = tuple(conditional_by_origin[origin])
        if (
            {edge.outcome for edge in edges} != {"taken", "fallthrough"}
            or any(edge.destination is None for edge in edges)
        ):
            continue
        conditions = {
            _arm_branch_condition(str(edge.condition or "").replace(".", ""))
            for edge in edges
        }
        if len(conditions) == 1 and None not in conditions:
            cache_pairs.append(
                (
                    next(iter(conditions)),
                    edges,
                    cache_guard_signatures.get(origin),
                )
            )
    if not cache_pairs:
        return ()
    recipe_pairs: list[
        tuple[
            str,
            tuple[MprojDirectedPathRecipe, ...],
            int,
            tuple[Any, ...] | None,
        ]
    ] = []
    predicate_generation = -1
    flag_writer: Mapping[str, Any] | None = None
    for effect in source_effects:
        mnemonic = str(effect.get("mnemonic", "")).lower()
        source_condition = _predicated_effect_condition(mnemonic)
        if source_condition is not None:
            guest_pc = int(str(effect.get("guest_pc", "0")), 0)
            recipes = tuple(
                recipe
                for recipe in source_recipes
                if recipe.branch_guest_pc == guest_pc
                and recipe.desired_outcome in {"taken", "fallthrough"}
            )
            if {recipe.desired_outcome for recipe in recipes} == {
                "taken",
                "fallthrough",
            }:
                recipe_pairs.append(
                    (
                        source_condition,
                        recipes,
                        predicate_generation,
                        _source_compare_guard_signature(flag_writer),
                    )
                )
        # A predicated flag writer consumes the incoming generation for its
        # own execution guard, then conditionally establishes the next one.
        # Retarget its guard before advancing, otherwise cache branches for
        # instructions such as CMPNE are silently left without recipes.
        if arm32_integer_flag_writer_mnemonic(mnemonic) is not None:
            predicate_generation += 1
            flag_writer = effect if source_condition is None else None
    if not recipe_pairs:
        return ()
    inverse = {
        "eq": "ne", "ne": "eq", "cs": "cc", "cc": "cs",
        "mi": "pl", "pl": "mi", "vs": "vc", "vc": "vs",
        "hi": "ls", "ls": "hi", "ge": "lt", "lt": "ge",
        "gt": "le", "le": "gt",
    }
    result: list[MprojDirectedPathRecipe] = []
    used_sources: set[int] = set()
    used_caches: set[int] = set()

    def append_pair(
        source_index: int, cache_index: int, *, exact_compare: bool
    ) -> None:
        source_condition, recipes, _, _ = recipe_pairs[source_index]
        cache_condition, edges, _ = cache_pairs[cache_index]
        targets = {
            str(edge.outcome): str(
                mproj_cache_path_outcome(
                    instruction_offset=edge.origin - cache_instruction_base,
                    outcome=str(edge.outcome),
                    target_code_offset=int(edge.destination),
                    target_scope=(
                        "local"
                        if cache_instruction_base
                        <= int(edge.destination)
                        < cache_scope_end
                        else "boundary"
                    ),
                )["outcome_id"]
            )
            for edge in edges
        }
        inverted = cache_condition == inverse.get(source_condition)
        for recipe in recipes:
            cache_outcome = (
                "fallthrough"
                if inverted and recipe.desired_outcome == "taken"
                else "taken"
                if inverted
                else recipe.desired_outcome
            )
            result.append(
                MprojDirectedPathRecipe.create(
                    target_outcome_id=targets[cache_outcome],
                    branch_guest_pc=recipe.branch_guest_pc,
                    desired_outcome=cache_outcome,
                    gpr_overrides=dict(recipe.gpr_overrides),
                    vector_u32_overrides=dict(recipe.vector_u32_overrides),
                    guest_data_u32_overrides=dict(recipe.guest_data_u32_overrides),
                    guest_stack_u32_overrides=dict(recipe.guest_stack_u32_overrides),
                    elf_memory_u32_overrides=dict(recipe.elf_memory_u32_overrides),
                    nzcv_override=recipe.nzcv_override,
                    fpscr_nzcv_override=recipe.fpscr_nzcv_override,
                    derivation=(
                        f"{recipe.derivation}:predicated_source_cache_branch"
                        + ("_exact_compare" if exact_compare else "")
                    ),
                )
            )
        used_sources.add(source_index)
        used_caches.add(cache_index)

    # Compare provenance distinguishes a branch-lowered predicate from a
    # neighboring predicate implemented as CSEL, and preserves repeated
    # predicated operations which intentionally share one ARM flag writer.
    for source_index, (source_condition, _, _, source_signature) in enumerate(
        recipe_pairs
    ):
        if source_signature is None:
            continue
        match_index = next(
            (
                index
                for index, (cache_condition, _, cache_signature) in enumerate(
                    cache_pairs
                )
                if index not in used_caches
                and cache_signature == source_signature
                and cache_condition
                in {source_condition, inverse.get(source_condition)}
            ),
            None,
        )
        if match_index is not None:
            append_pair(source_index, match_index, exact_compare=True)

    # Retain the prior conservative condition-order fallback only where at
    # least one side lacks an exact compare signature. Known unequal guards
    # must never be paired merely because their condition codes agree.
    fallback_generations: set[int] = set()
    for source_index, (
        source_condition,
        _,
        generation,
        source_signature,
    ) in enumerate(recipe_pairs):
        if source_index in used_sources or generation in fallback_generations:
            continue
        match_index = next(
            (
                index
                for index, (cache_condition, _, cache_signature) in enumerate(
                    cache_pairs
                )
                if index not in used_caches
                and cache_condition
                in {source_condition, inverse.get(source_condition)}
                and not (
                    source_signature is not None
                    and cache_signature is not None
                    and source_signature != cache_signature
                )
            ),
            None,
        )
        if match_index is None:
            continue
        append_pair(source_index, match_index, exact_compare=False)
        fallback_generations.add(generation)
    return tuple(result)


def _source_gpr_index(name: str) -> int | None:
    aliases = {"sb": 9, "sl": 10, "fp": 11, "ip": 12, "sp": 13, "lr": 14}
    value = name.lower()
    if value in aliases:
        return aliases[value]
    if value.startswith("r") and value[1:].isdigit():
        index = int(value[1:])
        return index if 0 <= index <= 14 else None
    return None


def _source_compare_guard_signature(
    effect: Mapping[str, Any] | None,
) -> tuple[Any, ...] | None:
    if not isinstance(effect, Mapping) or str(effect.get("mnemonic", "")).lower() != "cmp":
        return None
    operands = tuple(effect.get("operands") or ())
    if len(operands) != 2 or any(
        int(operand.get("shift_type", 0) or 0) != 0
        or int(operand.get("shift_value", 0) or 0) != 0
        for operand in operands
        if isinstance(operand, Mapping)
    ):
        return None
    left = operands[0]
    right = operands[1]
    if not isinstance(left, Mapping) or left.get("type") != "register":
        return None
    left_index = _source_gpr_index(str(left.get("name", "")))
    if left_index is None or not isinstance(right, Mapping):
        return None
    if right.get("type") == "immediate" and isinstance(right.get("value"), int):
        return ("cmp", left_index, "immediate", int(right["value"]) & 0xFFFF_FFFF)
    if right.get("type") == "register":
        right_index = _source_gpr_index(str(right.get("name", "")))
        if right_index is not None:
            return ("cmp", left_index, "register", right_index)
    return None


def _cache_branch_guard_signatures(
    *,
    cache_code: bytes,
    cache_start: int,
    branch_origins: Iterable[int],
) -> dict[int, tuple[Any, ...] | None]:
    """Recover the nearest exact A64 CMP guard for each cache branch."""

    import capstone

    decoder = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    decoder.detail = True
    instructions = tuple(decoder.disasm(cache_code, cache_start))
    by_address = {int(item.address): index for index, item in enumerate(instructions)}
    result: dict[int, tuple[Any, ...] | None] = {}
    for origin in branch_origins:
        position = by_address.get(int(origin))
        signature = None
        if position is not None:
            for instruction in reversed(instructions[:position]):
                groups = {
                    instruction.group_name(group)
                    for group in instruction.groups
                    if instruction.group_name(group)
                }
                if groups & {"call", "ret", "return"} or (
                    "jump" in groups and instruction.mnemonic.lower() == "b"
                ):
                    break
                if not bool(getattr(instruction, "update_flags", False)):
                    continue
                if instruction.mnemonic.lower() != "cmp" or len(instruction.operands) != 2:
                    break
                left, right = instruction.operands
                if left.type != capstone.CS_OP_REG:
                    break
                left_name = instruction.reg_name(left.reg).lower()
                if len(left_name) < 2 or left_name[0] not in {"w", "x"} or not left_name[1:].isdigit():
                    break
                left_index = int(left_name[1:])
                if not 0 <= left_index <= 14 or int(right.shift.value) != 0:
                    break
                if right.type == capstone.CS_OP_IMM:
                    signature = (
                        "cmp",
                        left_index,
                        "immediate",
                        int(right.imm) & 0xFFFF_FFFF,
                    )
                elif right.type == capstone.CS_OP_REG:
                    right_name = instruction.reg_name(right.reg).lower()
                    if (
                        len(right_name) >= 2
                        and right_name[0] in {"w", "x"}
                        and right_name[1:].isdigit()
                        and 0 <= int(right_name[1:]) <= 14
                    ):
                        signature = (
                            "cmp", left_index, "register", int(right_name[1:])
                        )
                break
        result[int(origin)] = signature
    return result


def _materialize_directed_path_state(
    *,
    state: MprojConcreteState,
    recipe: MprojDirectedPathRecipe,
) -> MprojConcreteState:
    registers = list(state.boundary.gpr_r0_r14)
    for index, value in recipe.gpr_overrides:
        registers[index] = value
    vector_image = bytearray(state.vector_image)
    for index, value in recipe.vector_u32_overrides:
        vector_image[index * 4:(index + 1) * 4] = value.to_bytes(4, "little")
    memory = list(state.memory)
    if recipe.guest_data_u32_overrides:
        guest_data_index = next(
            (
                index
                for index, region in enumerate(memory)
                if region.name == "guest_data" and region.start == GUEST_DATA_BASE
            ),
            None,
        )
        if guest_data_index is None:
            raise MprojCacheError(
                "MPROJ_CFG_RECIPE: canonical guest-data region is missing"
            )
        region = memory[guest_data_index]
        data = bytearray(region.data)
        for offset, value in recipe.guest_data_u32_overrides:
            if offset < 0 or offset + 4 > len(data):
                raise MprojCacheError(
                    "MPROJ_CFG_RECIPE: guest-data override is outside the region"
                )
            data[offset:offset + 4] = value.to_bytes(4, "little")
        memory[guest_data_index] = replace(region, data=bytes(data))
    if recipe.guest_stack_u32_overrides:
        guest_stack_index = next(
            (
                index
                for index, region in enumerate(memory)
                if region.name == "guest_stack"
            ),
            None,
        )
        if guest_stack_index is None:
            raise MprojCacheError(
                "MPROJ_CFG_RECIPE: canonical guest-stack region is missing"
            )
        region = memory[guest_stack_index]
        data = bytearray(region.data)
        # CFG recipes encode stack words against the canonical solver pointer
        # (stack base + 0x8000).  Memory-state materialization may relocate SP
        # to keep an affine access bounded; carry that same relocation to the
        # directed word instead of patching the stale canonical address.
        stack_offset_delta = (
            registers[13] - (GUEST_STACK_BASE + 0x8000)
        )
        for offset, value in recipe.guest_stack_u32_overrides:
            offset += stack_offset_delta
            if offset < 0 or offset + 4 > len(data):
                raise MprojCacheError(
                    "MPROJ_CFG_RECIPE: guest-stack override is outside the region"
                )
            data[offset:offset + 4] = value.to_bytes(4, "little")
        memory[guest_stack_index] = replace(region, data=bytes(data))
    # Concrete states already require nonoverlapping base patches. Index exact
    # starts, then check adjacent intervals once after sorting the final union;
    # scanning the growing patch list for each override would be quadratic.
    elf_patches_by_address = {
        patch.address: patch for patch in state.elf_memory_patches
    }
    for address, value in recipe.elf_memory_u32_overrides:
        data = value.to_bytes(4, "little")
        matching = elf_patches_by_address.get(address)
        if matching is not None and matching.data == data:
            continue
        if matching is not None:
            raise MprojCacheError(
                "MPROJ_CFG_RECIPE: directed ELF override conflicts with base state"
            )
        elf_patches_by_address[address] = MprojConcreteMemoryPatch(
            name=f"directed_elf_u32_{address:08x}",
            address=address,
            data=data,
        )
    elf_patches = tuple(sorted(elf_patches_by_address.values(), key=lambda item: item.address))
    for left, right in zip(elf_patches, elf_patches[1:]):
        if left.address + len(left.data) > right.address:
            raise MprojCacheError(
                "MPROJ_CFG_RECIPE: directed ELF override conflicts with base state"
            )
    cpsr = state.boundary.cpsr
    if recipe.nzcv_override is not None:
        cpsr = (cpsr & ~0xF000_0000) | (recipe.nzcv_override << 28)
    fpscr = state.boundary.fpscr
    if recipe.fpscr_nzcv_override is not None:
        fpscr = (fpscr & ~0xF000_0000) | (recipe.fpscr_nzcv_override << 28)
    return replace(
        state,
        vector_image=bytes(vector_image),
        memory=tuple(memory),
        elf_memory_patches=elf_patches,
        boundary=replace(
            state.boundary,
            gpr_r0_r14=tuple(registers),
            cpsr=cpsr,
            fpscr=fpscr,
            vector_registers_sha256=hashlib.sha256(vector_image).hexdigest(),
            memory=tuple(item.state_record() for item in memory),
        ),
    )


def _fault_reachability_recipe(
    *,
    access: Mapping[str, Any],
    source_effects: Iterable[Mapping[str, Any]],
    directed_recipes: Iterable[MprojDirectedPathRecipe],
) -> MprojDirectedPathRecipe | None:
    """Select the joint fallthrough witness which reaches one later access."""

    access_guest_pc = int(str(access["source_guest_pc"]), 0)
    predicate_candidates = [
        recipe
        for recipe in directed_recipes
        if recipe.branch_guest_pc == access_guest_pc
        and recipe.desired_outcome == "taken"
    ]
    skipping_branches: set[int] = set()
    for effect in source_effects:
        flow = effect.get("control_flow")
        if not isinstance(flow, Mapping):
            continue
        if str(flow.get("kind")) != "conditional_direct_branch":
            continue
        branch_guest_pc = int(str(effect["guest_pc"]), 0)
        target_guest_pc = int(str(flow["target_guest_pc"]), 0)
        if branch_guest_pc < access_guest_pc < target_guest_pc:
            skipping_branches.add(branch_guest_pc)
    if not skipping_branches:
        if str(access.get("source_condition", "al")) == "al":
            return None
        if len(predicate_candidates) != 1:
            raise MprojCacheError(
                "MPROJ_UNIT_FAULT_REACHABILITY: exact selected-access predicate "
                "recipe is missing"
            )
        return predicate_candidates[0]
    branch_guest_pc = max(skipping_branches)
    candidates = [
        recipe
        for recipe in directed_recipes
        if recipe.branch_guest_pc == branch_guest_pc
        and recipe.desired_outcome == "fallthrough"
    ]
    if len(candidates) != 1:
        raise MprojCacheError(
            "MPROJ_UNIT_FAULT_REACHABILITY: exact fallthrough recipe is missing"
        )
    return candidates[0]


def _materialize_directed_fault_state(
    *,
    state: MprojConcreteState,
    recipe: MprojDirectedPathRecipe,
    accesses: Iterable[Mapping[str, Any]],
    source_effects: Iterable[Mapping[str, Any]] = (),
    elf_regions: Iterable[Any] = (),
    focus_fault_id: str,
) -> MprojConcreteState:
    """Combine a path witness with a page-bound focused fault address.

    The path solver may place an earlier VLDR value at an address derived from
    a temporary base-register override.  The fault solver must replace that
    base to page-align the selected later access.  Re-home each such value at
    the address produced by the final joint address solution so the branch
    witness and fault constraint remain true simultaneously.
    """

    effects = tuple(source_effects)
    elf_regions = tuple(elf_regions)
    values = tuple(
        _access_with_entry_address_equation(access, effects=effects)
        for access in accesses
    )
    directed = _materialize_directed_path_state(state=state, recipe=recipe)
    patch_values = {
        GUEST_DATA_BASE + offset: value
        for offset, value in recipe.guest_data_u32_overrides
    }
    old_addresses = {
        str(access["fault_id"]): _evaluate_access_address(
            (
                {
                    key: value
                    for key, value in access.items()
                    if key != "source_entry_address_equation"
                }
                if (access.get("source_entry_address_equation") or {}).get(
                    "load_coefficients"
                )
                else access
            ),
            directed.boundary.gpr_r0_r14,
        )
        for access in values
    }
    fixed_overrides = dict(recipe.gpr_overrides)
    relaxed_overrides = _relaxable_directed_fault_address_overrides(
        recipe=recipe,
        effects=effects,
        accesses=values,
    )
    for register in relaxed_overrides:
        fixed_overrides.pop(register, None)
    focused = _materialize_memory_access_state(
        state=directed,
        accesses=values,
        focus_fault_id=focus_fault_id,
        fixed_gpr_overrides=fixed_overrides,
        elf_regions=elf_regions,
    )
    for register in relaxed_overrides:
        if not _directed_loaded_compare_accepts_value(
            recipe=recipe,
            effects=effects,
            destination_register=f"r{register}",
            value=focused.boundary.gpr_r0_r14[register],
        ):
            raise MprojCacheError(
                "MPROJ_UNIT_FAULT_REACHABILITY: relocated predicate input differs"
            )
    focused_load_values = _plan_entry_load_values(
        accesses=values,
        registers=focused.boundary.gpr_r0_r14,
        memory=focused.memory,
        immutable_memory=(
            region for region in elf_regions if "w" not in region.permissions
        ),
    )
    unconstrained_load_values = _plan_entry_load_values(
        accesses=values,
        registers=focused.boundary.gpr_r0_r14,
        memory=(),
        immutable_memory=(
            region for region in elf_regions if "w" not in region.permissions
        ),
    )
    replaced_patch_addresses: set[int] = set()
    dependencies = _collect_entry_load_dependencies(values)
    for ordinal, replacement in sorted(unconstrained_load_values.items()):
        dependency = dependencies.get(ordinal)
        if dependency is None or focused_load_values.get(ordinal) == replacement:
            continue
        dependency_address = _evaluate_entry_address_equation(
            dependency["address_equation"],
            focused.boundary.gpr_r0_r14,
            unconstrained_load_values,
        )
        if (
            dependency_address not in patch_values
            or not _directed_loaded_compare_accepts_value(
                recipe=recipe,
                effects=effects,
                destination_register=str(
                    dependency.get("destination_register", "")
                ),
                value=replacement,
            )
        ):
            continue
        focused_load_values[ordinal] = replacement
        replaced_patch_addresses.add(dependency_address)
    if replaced_patch_addresses:
        focused = _materialize_solved_access_pages(
            focused,
            (
                (
                    _evaluate_access_address(
                        access,
                        focused.boundary.gpr_r0_r14,
                        focused_load_values,
                    ),
                    int(access["access_size"]),
                )
                for access in values
            ),
            elf_regions=elf_regions,
        )
        focused = _materialize_entry_load_dependencies(
            state=focused,
            accesses=values,
            registers=focused.boundary.gpr_r0_r14,
            load_values=focused_load_values,
        )
    relocated: dict[int, int] = {}
    for access in values:
        old_address = old_addresses[str(access["fault_id"])]
        width = int(access.get("access_size", 0))
        covering = [
            (patch_address, value)
            for patch_address, value in patch_values.items()
            if patch_address <= old_address
            and old_address + width <= patch_address + 4
        ]
        if len(covering) != 1 or width <= 0:
            continue
        patch_address, value = covering[0]
        if patch_address in replaced_patch_addresses:
            continue
        lane = old_address - patch_address
        address = _evaluate_access_address(
            access,
            focused.boundary.gpr_r0_r14,
            focused_load_values,
        )
        for byte_index in range(width):
            relocated_address = address + byte_index
            relocated_value = (value >> (8 * (lane + byte_index))) & 0xFF
            old = relocated.setdefault(relocated_address, relocated_value)
            if old != relocated_value:
                raise MprojCacheError(
                    "MPROJ_UNIT_FAULT_REACHABILITY: relocated values conflict"
                )
    if not relocated:
        return focused
    memory = list(focused.memory)
    for address, value in sorted(relocated.items()):
        candidates = [
            (index, region)
            for index, region in enumerate(memory)
            if "w" in region.permissions
            and region.start <= address
            and address + 1 <= region.start + len(region.data)
        ]
        if len(candidates) != 1:
            raise MprojCacheError(
                "MPROJ_UNIT_FAULT_REACHABILITY: relocated value is unbounded"
            )
        index, region = candidates[0]
        offset = address - region.start
        data = bytearray(region.data)
        data[offset] = value
        memory[index] = replace(region, data=bytes(data))
    return replace(
        focused,
        memory=tuple(memory),
        boundary=replace(
            focused.boundary,
            memory=tuple(item.state_record() for item in memory),
        ),
    )


def _relaxable_directed_fault_address_overrides(
    *,
    recipe: MprojDirectedPathRecipe,
    effects: tuple[Mapping[str, Any], ...],
    accesses: tuple[Mapping[str, Any], ...],
) -> frozenset[int]:
    """Find predicate inputs which an address solve may safely relocate.

    The final value is checked again after solving.  This admits only an exact
    immediate-CMP recipe for which a representative bounded pointer preserves
    the requested edge; register relations and unsupported flag producers stay
    fixed and fail closed.
    """

    address_registers: set[int] = set()
    for access in accesses:
        equation = access.get("source_entry_address_equation")
        if isinstance(equation, Mapping) and not equation.get("load_coefficients"):
            names = tuple((equation.get("coefficients") or {}).keys())
        else:
            address = access.get("source_address") or {}
            names = tuple(
                name for name in (address.get("base"), address.get("index"))
                if name is not None
            )
        for raw_name in names:
            name = str(raw_name).lower().partition("&")[0]
            index = 13 if name in {"sp", "r13"} else _guest_gpr_index(name)
            if index is not None:
                address_registers.add(index)
    representative = GUEST_DATA_BASE + 0x8000
    return frozenset(
        register
        for register, _ in recipe.gpr_overrides
        if register in address_registers
        and _directed_loaded_compare_accepts_value(
            recipe=recipe,
            effects=effects,
            destination_register=f"r{register}",
            value=representative,
        )
    )


def _directed_loaded_compare_accepts_value(
    *,
    recipe: MprojDirectedPathRecipe,
    effects: tuple[Mapping[str, Any], ...],
    destination_register: str,
    value: int,
) -> bool:
    """Prove that a jointly solved load value preserves one CMP branch."""

    source = tuple(
        effect for effect in effects if effect.get("side") == "arm32_source"
    )
    matches = tuple(
        index for index, effect in enumerate(source)
        if int(str(effect.get("guest_pc", "-1")), 0) == recipe.branch_guest_pc
    )
    if len(matches) != 1 or matches[0] == 0:
        return False
    branch = source[matches[0]]
    compare = source[matches[0] - 1]
    operands = tuple(compare.get("operands", ()))
    mnemonic = str(compare.get("mnemonic", "")).lower()
    branch_mnemonic = str(
        (branch.get("control_flow") or {}).get("mnemonic")
        or branch.get("mnemonic", "")
    ).lower()
    condition = _arm_branch_condition(branch_mnemonic)
    if (
        mnemonic != "cmp"
        or condition is None
        or len(operands) != 2
        or operands[0].get("type") != "register"
        or str(operands[0].get("name", "")).lower()
        != destination_register.lower()
        or operands[1].get("type") != "immediate"
    ):
        return False
    nzcv = _nzcv_for_compare("cmp", value, int(operands[1].get("value", 0)))
    return arm_condition_holds(condition, nzcv) == (
        recipe.desired_outcome == "taken"
    )


def _access_with_entry_address_equation(
    access: Mapping[str, Any],
    *,
    effects: tuple[Mapping[str, Any], ...],
) -> dict[str, Any]:
    """Recover an affine entry equation when a legacy record supports one."""

    value = copy.deepcopy(dict(access))
    if isinstance(value.get("source_entry_address_equation"), Mapping) or not effects:
        return value
    equation = source_entry_address_equation(
        effects=effects,
        source_effect_id=str(value.get("source_effect_id", "")),
        address=value.get("source_address") or {},
    )
    if equation is None:
        # Legacy units admitted event-time address expressions before entry
        # equations were persisted. A base loaded earlier in the unit is not
        # affine in entry GPRs, but the existing bounded event-time solver and
        # preliminary paired execution still validate its realized address.
        return value
    value["source_entry_address_equation"] = equation
    return value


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


def _prepare_focused_fault_runtime_memory(
    *,
    runner: MprojUnicornBoundaryRunner,
    unit: MprojVerificationUnit,
    state: MprojConcreteState,
    deterministic_seed: int,
    entry_anchor: MprojBlockAnchor | None,
    recipe_id: str,
    instruction_limit: int,
) -> MprojConcreteState:
    """Map matching earlier fault pages before selecting a later access.

    A focused fault labels only the selected access.  Running it against an
    unmapped earlier access would attach that label to the earlier restart.
    First execute the ordinary paired unit from the same immutable state and
    add only pages whose source and cache faults match exactly.  The focused
    execution then starts again from the fully prepared state.
    """

    attempts = max(1, len(unit.memory_accesses) * 2 + 1)
    for _ in range(attempts):
        execution = run_mproj_verification_unit_case(
            runner=runner,
            unit=unit,
            state=state,
            deterministic_seed=deterministic_seed,
            entry_anchor=entry_anchor,
            recipe_id=recipe_id,
            instruction_limit=instruction_limit,
        )
        expanded = _materialize_matching_runtime_fault_page(state, execution)
        if expanded is None:
            # This execution only discovers prerequisite runtime pages.  The
            # focused execution below is the evidence-bearing comparator and
            # must decide whether source and cache behavior actually match.
            return state
        state = expanded
    raise MprojCacheError(
        "MPROJ_UNIT_MEMORY_STATE: focused fault preparation did not converge"
    )


def _materialize_matching_runtime_fault_page(
    state: MprojConcreteState,
    execution: MprojVerificationUnitCaseExecution,
) -> MprojConcreteState | None:
    requested = []
    for run in (execution.source_run, execution.cache_run):
        if run.exit_reason is not MprojExitReason.FAULT_RESTART or run.fault is None:
            continue
        raw_address = run.fault.get("address")
        width = int(run.fault.get("size", 1))
        if raw_address is None or width <= 0:
            continue
        address = int(str(raw_address), 0)
        start = address & ~(PAGE_SIZE - 1)
        end = (address + width + PAGE_SIZE - 1) & ~(PAGE_SIZE - 1)
        if start < 0 or end > 0x1_0000_0000:
            return None
        requested.append((start, end))
    if not requested:
        return None
    merged = []
    for start, end in sorted(set(requested)):
        if merged and start <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    memory = list(state.memory)
    added = False
    for start, end in merged:
        if any(
            region.start <= start and end <= region.start + len(region.data)
            for region in memory
        ):
            continue
        if any(
            start < region.start + len(region.data) and region.start < end
            for region in memory
        ):
            raise MprojCacheError(
                "MPROJ_UNIT_MEMORY_STATE: runtime page overlaps declared memory"
            )
        memory.append(
            MprojConcreteMemoryRegion(
                name=f"guest_runtime_page_{start:08x}",
                start=start,
                data=bytes(end - start),
            )
        )
        added = True
    if not added:
        return None
    memory = tuple(sorted(memory, key=lambda item: item.start))
    return replace(
        state,
        memory=memory,
        boundary=replace(
            state.boundary,
            memory=tuple(item.state_record() for item in memory),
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
    elf_regions: Iterable[Any] = (),
    fixed_gpr_overrides: Mapping[int, int] | None = None,
) -> MprojConcreteState:
    """Jointly solve ordered access expressions into bounded guest memory.

    A focused compound-event fault is placed across a page edge so each event
    ordinal can be denied independently.  Conflicting register equations fail
    closed instead of silently changing the modeled address relation.
    """

    values = tuple(accesses)
    state = _materialize_entry_state_requirements(state=state, accesses=values)
    focused = next(
        (item for item in values if item.get("fault_id") == focus_fault_id),
        None,
    )
    if focus_fault_id is not None and focused is None:
        raise MprojCacheError("MPROJ_UNIT_MEMORY_STATE: fault access is missing")
    registers = list(state.boundary.gpr_r0_r14)
    equations: list[tuple[Mapping[str, Any], dict[int, int], int]] = []
    register_materializations: dict[int, Mapping[str, Any]] = {}
    masked_registers: set[int] = set()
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
            for materialization in (
                entry_equation.get("register_materializations") or ()
            ):
                if not isinstance(materialization, Mapping):
                    raise MprojCacheError(
                        "MPROJ_UNIT_MEMORY_STATE: register materialization is invalid"
                    )
                ordinal = int(materialization.get("ordinal", -1))
                prior = register_materializations.get(ordinal)
                if prior is not None and prior != materialization:
                    raise MprojCacheError(
                        "MPROJ_UNIT_MEMORY_STATE: register materializations conflict"
                    )
                register_materializations[ordinal] = materialization
        if (
            isinstance(entry_equation, Mapping)
            and not entry_equation.get("load_coefficients")
        ):
            coefficients = {}
            for name, coefficient in (
                entry_equation.get("coefficients") or {}
            ).items():
                register_name, separator, mask_text = str(name).lower().partition("&")
                index = 13 if register_name in {"sp", "r13"} else _guest_gpr_index(register_name)
                if index is None:
                    raise MprojCacheError(
                        "MPROJ_UNIT_MEMORY_STATE: entry address register is unsupported "
                        f"register={register_name}"
                    )
                if separator:
                    try:
                        mask = int(mask_text, 0)
                    except ValueError as error:
                        raise MprojCacheError(
                            "MPROJ_UNIT_MEMORY_STATE: entry address mask is invalid"
                        ) from error
                    if mask != 0xFFFF:
                        raise MprojCacheError(
                            "MPROJ_UNIT_MEMORY_STATE: entry address mask is unsupported"
                        )
                    masked_registers.add(index)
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
        equations.append((access, coefficients, displacement))

    assigned: dict[int, int] = {}
    fixed_registers: set[int] = set()
    for raw_register, raw_value in sorted((fixed_gpr_overrides or {}).items()):
        register = int(raw_register)
        value = int(raw_value)
        if register < 0 or register > 14 or value < 0 or value > 0xFFFF_FFFF:
            raise MprojCacheError(
                "MPROJ_UNIT_MEMORY_STATE: fixed register override is invalid"
            )
        assigned[register] = value
        fixed_registers.add(register)
    for ordinal, materialization in sorted(register_materializations.items()):
        if ordinal < 0 or materialization.get("reason") not in {
            "mla_zero_multiplicand",
            "predicated_move_fallthrough",
            "shift_zero_source",
        }:
            raise MprojCacheError(
                "MPROJ_UNIT_MEMORY_STATE: register materialization is unsupported"
            )
        register = _guest_gpr_index(str(materialization.get("register", "")))
        value = int(materialization.get("value", -1))
        if register is None or value != 0:
            raise MprojCacheError(
                "MPROJ_UNIT_MEMORY_STATE: register materialization is invalid"
            )
        prior = assigned.setdefault(register, value)
        if prior != value:
            raise MprojCacheError(
                "MPROJ_UNIT_MEMORY_STATE: register materialization values conflict"
            )
        fixed_registers.add(register)
    for register in sorted(masked_registers):
        prior = assigned.setdefault(register, 0)
        if prior != 0:
            raise MprojCacheError(
                "MPROJ_UNIT_MEMORY_STATE: masked register values conflict"
            )
        fixed_registers.add(register)
    ordered = sorted(
        equations,
        key=lambda item: (
            len(item[1]),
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
        target = region_start + 0x8000 + ordinal * 0x20
        free = [index for index in coefficients if index not in assigned]
        pivot = next(
            (index for index in free if coefficients[index] == 1),
            free[0] if free else None,
        )
        if pivot is not None:
            # Every variable used while solving an exact event equation must
            # receive a concrete value.  Leaving a non-pivot variable absent
            # from ``assigned`` made the equation treat it as zero here while
            # the final state retained the generic recipe's value.  A later
            # validation then observed a different, often unbounded address.
            # Pin the remaining free variables to zero before solving the
            # pivot; subsequent equations may only assign variables which
            # cannot retroactively change this event.
            for index in free:
                if index != pivot:
                    assigned[index] = 0
            current = displacement + sum(
                coefficient * assigned[index]
                for index, coefficient in coefficients.items()
                if index != pivot
            )
            coefficient = coefficients[pivot]
            delta = target - current
            if delta % coefficient:
                target += coefficient - (delta % coefficient)
                delta = target - current
            assigned[pivot] = (delta // coefficient) & 0xFFFF_FFFF
            current = target
        else:
            current = displacement + sum(
                coefficient * assigned[index]
                for index, coefficient in coefficients.items()
            )
        # ARM32 address arithmetic wraps modulo 2^32.  Shared-register affine
        # equations can therefore have an integer sum above 2^32 while their
        # architectural address remains valid and bounded.  Validate the
        # wrapped access range instead of rejecting the unbounded integer sum.
        current &= 0xFFFF_FFFF
        if current + int(access["access_size"]) > 0x1_0000_0000:
            raise MprojCacheError(
                "MPROJ_UNIT_MEMORY_STATE: solved address is outside ARM32"
            )
    for index, value in assigned.items():
        registers[index] = value & 0xFFFF_FFFF
    load_values = _plan_entry_load_values(
        accesses=values,
        registers=registers,
        memory=state.memory,
        immutable_memory=(
            region for region in elf_regions if "w" not in region.permissions
        ),
    )
    state = _materialize_solved_access_pages(
        state,
        (
            (
                _evaluate_access_address(access, registers, load_values),
                int(access["access_size"]),
            )
            for access in values
        ),
        elf_regions=elf_regions,
    )
    state = _materialize_entry_load_dependencies(
        state=state,
        accesses=values,
        registers=registers,
        load_values=load_values,
    )
    for access in values:
        solved_address = _evaluate_access_address(access, registers, load_values)
        if not _address_is_in_declared_guest_memory(
            state, solved_address, int(access["access_size"])
        ):
            raise MprojCacheError(
                "MPROJ_UNIT_MEMORY_STATE: joint solution changed an earlier address out of bounds"
            )
    if focused is not None:
        expected = _evaluate_access_address(focused, registers, load_values)
        if not _address_is_in_declared_guest_memory(
            state, expected, int(focused["access_size"])
        ):
            raise MprojCacheError(
                "MPROJ_UNIT_MEMORY_STATE: selected fault access is unbounded"
            )
    guest_stack = state.boundary.guest_stack
    memory = state.memory
    if 13 in assigned and not (
        guest_stack.lower_bound <= assigned[13] <= guest_stack.upper_bound
    ):
        matches = [
            (index, region)
            for index, region in enumerate(memory)
            if region.name == "guest_stack"
        ]
        if len(matches) != 1:
            raise MprojCacheError(
                "MPROJ_UNIT_MEMORY_STATE: bounded guest stack region is missing"
            )
        index, region = matches[0]
        start = min(region.start, assigned[13] & ~(PAGE_SIZE - 1))
        end = max(
            region.start + len(region.data),
            (assigned[13] + PAGE_SIZE) & ~(PAGE_SIZE - 1),
        )
        expanded = replace(
            region,
            start=start,
            data=(
                bytes(region.start - start)
                + region.data
                + bytes(end - region.start - len(region.data))
            ),
        )
        memory_values = list(memory)
        memory_values[index] = expanded
        memory = tuple(memory_values)
        guest_stack = replace(
            guest_stack,
            lower_bound=start,
            upper_bound=end,
        )
    return replace(
        state,
        memory=memory,
        boundary=replace(
            state.boundary,
            gpr_r0_r14=tuple(registers),
            guest_stack=(
                replace(guest_stack, pointer=assigned[13])
                if 13 in assigned
                else guest_stack
            ),
            memory=tuple(item.state_record() for item in memory),
            cpsr=_cpsr_for_focused_memory_predicate(
                state.boundary.cpsr, focused
            ),
        ),
    )


def _materialize_entry_state_requirements(
    *,
    state: MprojConcreteState,
    accesses: Iterable[Mapping[str, Any]],
) -> MprojConcreteState:
    """Apply validated FP state needed by exact recovered address equations."""

    fpscr_nzcv: int | None = None
    vector_values: dict[int, int] = {}
    for access in accesses:
        equation = access.get("source_entry_address_equation")
        if not isinstance(equation, Mapping):
            continue
        try:
            required_nzcv, required_vector = entry_state_materialization_plan(equation)
        except MprojEntryContractError as error:
            raise MprojCacheError(
                "MPROJ_UNIT_MEMORY_STATE: entry state materialization is unsupported"
            ) from error
        if required_nzcv is not None:
            if fpscr_nzcv is not None and fpscr_nzcv != required_nzcv:
                raise MprojCacheError(
                    "MPROJ_UNIT_MEMORY_STATE: entry FPSCR materializations conflict"
                )
            fpscr_nzcv = required_nzcv
        for index, value in required_vector:
            prior = vector_values.setdefault(index, value)
            if prior != value:
                raise MprojCacheError(
                    "MPROJ_UNIT_MEMORY_STATE: entry vector materializations conflict"
                )
    if fpscr_nzcv is None and not vector_values:
        return state
    vector_image = bytearray(state.vector_image)
    for index, value in sorted(vector_values.items()):
        vector_image[index * 4:(index + 1) * 4] = value.to_bytes(4, "little")
    fpscr = state.boundary.fpscr
    if fpscr_nzcv is not None:
        fpscr = (fpscr & ~0xF000_0000) | (fpscr_nzcv << 28)
    return replace(
        state,
        vector_image=bytes(vector_image),
        boundary=replace(
            state.boundary,
            fpscr=fpscr,
            vector_registers_sha256=hashlib.sha256(vector_image).hexdigest(),
        ),
    )


def _materialize_solved_access_pages(
    state: MprojConcreteState,
    accesses: Iterable[tuple[int, int]],
    *,
    elf_regions: Iterable[Any] = (),
) -> MprojConcreteState:
    """Add deterministic bounded pages for solved architectural accesses."""

    memory = list(state.memory)
    elf_values = tuple(elf_regions)
    for address, width in accesses:
        if width <= 0 or address < 0 or address + width > 0x1_0000_0000:
            raise MprojCacheError(
                "MPROJ_UNIT_MEMORY_STATE: solved address is outside ARM32"
            )
        if any(
            region.start <= address
            and address + width <= region.start + len(region.data)
            for region in memory
        ):
            continue
        start = address & ~(PAGE_SIZE - 1)
        end = (address + width + PAGE_SIZE - 1) & ~(PAGE_SIZE - 1)
        overlaps = [
            (index, region)
            for index, region in enumerate(memory)
            if start < region.start + len(region.data) and region.start < end
        ]
        if len(overlaps) > 1:
            raise MprojCacheError(
                "MPROJ_UNIT_MEMORY_STATE: solved page crosses memory regions"
            )
        if overlaps:
            index, region = overlaps[0]
            expanded_start = min(start, region.start)
            expanded_end = max(end, region.start + len(region.data))
            memory[index] = replace(
                region,
                start=expanded_start,
                data=(
                    bytes(region.start - expanded_start)
                    + region.data
                    + bytes(expanded_end - region.start - len(region.data))
                ),
            )
        else:
            backing = tuple(
                region
                for region in elf_values
                if start < region.start + region.memory_size
                and region.start < end
            )
            if backing:
                if (
                    len(backing) != 1
                    or backing[0].start > start
                    or backing[0].start + backing[0].memory_size < end
                ):
                    raise MprojCacheError(
                        "MPROJ_UNIT_MEMORY_STATE: solved page crosses ELF regions"
                    )
                region = backing[0]
                image = region.data + bytes(region.memory_size - len(region.data))
                page_data = image[
                    start - region.start:end - region.start
                ]
                permissions = region.permissions
            else:
                page_data = bytes(end - start)
                permissions = "rw"
            memory.append(
                MprojConcreteMemoryRegion(
                    name=f"guest_solved_page_{start:08x}",
                    start=start,
                    data=page_data,
                    permissions=permissions,
                )
            )
        memory.sort(key=lambda item: item.start)
    values = tuple(memory)
    return replace(
        state,
        memory=values,
        boundary=replace(
            state.boundary,
            memory=tuple(item.state_record() for item in values),
        ),
    )


def _materialize_recovered_entry_access_state(
    *,
    state: MprojConcreteState,
    legacy_accesses: tuple[Mapping[str, Any], ...],
    recovered_accesses: tuple[Mapping[str, Any], ...],
    elf_regions: Iterable[Any] = (),
) -> MprojConcreteState:
    """Add derived memory state without replacing the legacy GPR solution."""

    registers = list(state.boundary.gpr_r0_r14)
    applicable: list[Mapping[str, Any]] = []
    for access in recovered_accesses:
        equation = access.get("source_entry_address_equation")
        if not isinstance(equation, Mapping):
            continue
        try:
            plan = entry_register_materialization_plan(equation)
            state_plan = entry_state_materialization_plan(equation)
        except MprojEntryContractError as error:
            detail = (
                "invalid" if error.reason == "record_invalid" else "unsupported"
            )
            raise MprojCacheError(
                f"MPROJ_UNIT_MEMORY_STATE: register materialization is {detail}"
            ) from error
        if (
            entry_register_materializations_match(registers, plan)
            and entry_state_materializations_match(
                fpscr=state.boundary.fpscr,
                vector_image=state.vector_image,
                plan=state_plan,
            )
        ):
            applicable.append(access)
    if not applicable:
        return state

    load_values = _plan_entry_load_values(
        accesses=applicable,
        registers=registers,
        memory=state.memory,
        immutable_memory=(
            region for region in elf_regions if "w" not in region.permissions
        ),
    )
    dependency_pages = []
    for dependency in _collect_entry_load_dependencies(
        applicable
    ).values():
        equation = dependency.get("address_equation")
        width = int(dependency.get("width", 0))
        if not isinstance(equation, Mapping) or width <= 0:
            raise MprojCacheError(
                "MPROJ_UNIT_MEMORY_STATE: load dependency is invalid"
            )
        dependency_pages.append(
            (
                _evaluate_entry_address_equation(
                    equation, registers, load_values
                ),
                width,
            )
        )
    access_pages = [
        (
            _evaluate_access_address(access, registers, load_values),
            int(access["access_size"]),
        )
        for access in (*legacy_accesses, *applicable)
    ]
    state = _materialize_solved_access_pages(
        state,
        (*dependency_pages, *access_pages),
        elf_regions=elf_regions,
    )
    state = _materialize_entry_load_dependencies(
        state=state,
        accesses=applicable,
        registers=registers,
        load_values=load_values,
    )
    return state


def _evaluate_access_address(
    access: Mapping[str, Any],
    registers: list[int] | tuple[int, ...],
    load_values: Mapping[int, int] | None = None,
) -> int:
    entry = access.get("source_entry_address_equation")
    if isinstance(entry, Mapping):
        return _evaluate_entry_address_equation(entry, registers, load_values)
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


def _evaluate_entry_address_equation(
    equation: Mapping[str, Any],
    registers: list[int] | tuple[int, ...],
    load_values: Mapping[int, int] | None = None,
) -> int:
    """Evaluate one affine equation against the generated ARM entry GPRs."""

    value = int(equation.get("constant", 0))
    for name, coefficient in (equation.get("coefficients") or {}).items():
        normalized, separator, mask_text = str(name).lower().partition("&")
        index = (
            13
            if normalized in {"sp", "r13"}
            else _guest_gpr_index(normalized)
        )
        if index is None:
            raise MprojCacheError(
                "MPROJ_UNIT_MEMORY_STATE: entry address register is unsupported "
                f"register={normalized}"
            )
        register_value = registers[index]
        if separator:
            try:
                mask = int(mask_text, 0)
            except ValueError as error:
                raise MprojCacheError(
                    "MPROJ_UNIT_MEMORY_STATE: entry address mask is invalid"
                ) from error
            if mask != 0xFFFF:
                raise MprojCacheError(
                    "MPROJ_UNIT_MEMORY_STATE: entry address mask is unsupported"
                )
            register_value &= mask
        value += register_value * int(coefficient)
    for ordinal, coefficient in (equation.get("load_coefficients") or {}).items():
        key = int(ordinal)
        if load_values is None or key not in load_values:
            raise MprojCacheError(
                "MPROJ_UNIT_MEMORY_STATE: load SSA value is unavailable"
            )
        value += int(load_values[key]) * int(coefficient)
    return value & 0xFFFF_FFFF


def _materialize_entry_load_dependencies(
    *,
    state: MprojConcreteState,
    accesses: Iterable[Mapping[str, Any]],
    registers: list[int] | tuple[int, ...],
    load_values: Mapping[int, int],
) -> MprojConcreteState:
    """Bind each pointer-producing LDR word to its own SSA value."""

    dependencies = _collect_entry_load_dependencies(accesses)
    if not dependencies:
        return state

    memory = list(state.memory)
    byte_values: dict[int, int] = {}
    for ordinal, dependency in sorted(dependencies.items()):
        if ordinal < 0 or int(dependency.get("width", 0)) != 4:
            raise MprojCacheError(
                "MPROJ_UNIT_MEMORY_STATE: load dependency width is unsupported"
            )
        address_equation = dependency.get("address_equation")
        if not isinstance(address_equation, Mapping) or ordinal not in load_values:
            raise MprojCacheError(
                "MPROJ_UNIT_MEMORY_STATE: load dependency SSA value is unavailable"
            )
        address = _evaluate_entry_address_equation(
            address_equation,
            registers,
            load_values,
        )
        matches = [
            index
            for index, region in enumerate(memory)
            if region.start <= address
            and address + 4 <= region.start + len(region.data)
        ]
        if len(matches) != 1:
            raise MprojCacheError(
                "MPROJ_UNIT_MEMORY_STATE: load dependency is unbounded"
        )
        encoded = (int(load_values[ordinal]) & 0xFFFF_FFFF).to_bytes(4, "little")
        for offset, byte in enumerate(encoded):
            prior = byte_values.get(address + offset)
            if prior is not None and prior != byte:
                raise MprojCacheError(
                    "MPROJ_UNIT_MEMORY_STATE: load dependency bytes conflict"
                )
            byte_values[address + offset] = byte
        region_index = matches[0]
        region = memory[region_index]
        offset = address - region.start
        if region.data[offset:offset + 4] == encoded:
            continue
        if "w" not in region.permissions:
            raise MprojCacheError(
                "MPROJ_UNIT_MEMORY_STATE: load dependency target is read-only"
            )
        data = bytearray(region.data)
        data[offset:offset + 4] = encoded
        memory[region_index] = replace(region, data=bytes(data))
    values = tuple(memory)
    return replace(
        state,
        memory=values,
        boundary=replace(
            state.boundary,
            memory=tuple(item.state_record() for item in values),
        ),
    )


def _collect_entry_load_dependencies(
    accesses: Iterable[Mapping[str, Any]],
) -> dict[int, Mapping[str, Any]]:
    dependencies: dict[int, Mapping[str, Any]] = {}
    for access in accesses:
        equation = access.get("source_entry_address_equation")
        if not isinstance(equation, Mapping):
            continue
        for dependency in equation.get("load_materializations") or ():
            if not isinstance(dependency, Mapping):
                raise MprojCacheError(
                    "MPROJ_UNIT_MEMORY_STATE: load dependency is invalid"
                )
            ordinal = int(dependency.get("ordinal", -1))
            prior = dependencies.get(ordinal)
            if prior is not None and prior != dependency:
                raise MprojCacheError(
                    "MPROJ_UNIT_MEMORY_STATE: load dependencies conflict"
                )
            dependencies[ordinal] = dependency
    return dependencies


def _plan_entry_load_values(
    *,
    accesses: Iterable[Mapping[str, Any]],
    registers: list[int] | tuple[int, ...],
    memory: Iterable[MprojConcreteMemoryRegion] = (),
    immutable_memory: Iterable[Any] = (),
) -> dict[int, int]:
    """Solve dynamic load values without changing architectural entry GPRs."""

    values = tuple(accesses)
    dependencies = _collect_entry_load_dependencies(values)
    if not dependencies:
        return {}
    ssa_ordinals = {
        int(ordinal)
        for access in values
        for equation in (
            access.get("source_entry_address_equation"),
        )
        if isinstance(equation, Mapping)
        for ordinal in (equation.get("load_coefficients") or {})
    }
    ssa_ordinals.update(
        int(ordinal)
        for dependency in dependencies.values()
        for equation in (dependency.get("address_equation"),)
        if isinstance(equation, Mapping)
        for ordinal in (equation.get("load_coefficients") or {})
    )
    if any(
        isinstance(access.get("source_entry_address_equation"), Mapping)
        and access["source_entry_address_equation"].get("load_value_model")
        == "per-load-ssa-v1"
        for access in values
    ):
        ssa_ordinals.update(dependencies)
    regions = tuple(memory)
    immutable_regions = tuple(immutable_memory)
    planned: dict[int, int] = {}
    aliases: dict[int, int] = {}
    for ordinal, dependency in sorted(dependencies.items()):
        address_equation = dependency.get("address_equation")
        if not isinstance(address_equation, Mapping):
            raise MprojCacheError(
                "MPROJ_UNIT_MEMORY_STATE: load dependency is invalid"
            )
        referenced = {
            int(value)
            for value in (address_equation.get("load_coefficients") or {})
        }
        if any(value >= ordinal for value in referenced):
            raise MprojCacheError(
                "MPROJ_UNIT_MEMORY_STATE: load SSA dependency is not ordered"
            )
        address = _evaluate_entry_address_equation(
            address_equation, registers, planned
        )
        state_matches = tuple(
            region
            for region in regions
            if region.start <= address
            and address + 4 <= region.start + len(region.data)
        )
        immutable_matches = tuple(
            region
            for region in immutable_regions
            if region.start <= address
            and address + 4 <= region.start + len(region.data)
        )
        if len(state_matches) > 1 or (
            not state_matches and len(immutable_matches) > 1
        ):
            raise MprojCacheError(
                "MPROJ_UNIT_MEMORY_STATE: load SSA source is ambiguous"
            )
        matches = state_matches or immutable_matches
        if matches and ordinal in ssa_ordinals:
            region = matches[0]
            offset = address - region.start
            value = int.from_bytes(region.data[offset:offset + 4], "little")
        else:
            destination = _guest_gpr_index(
                str(dependency.get("destination_register", ""))
            )
            value = registers[destination] if destination is not None else 0
        prior = aliases.setdefault(address, value)
        if matches and ordinal in ssa_ordinals and prior != value:
            raise MprojCacheError(
                "MPROJ_UNIT_MEMORY_STATE: aliased load differs from existing memory"
            )
        planned[ordinal] = prior
    for access in values:
        address = _evaluate_access_address(access, registers, planned)
        if address + int(access.get("access_size", 0)) > 0x1_0000_0000:
            raise MprojCacheError(
                "MPROJ_UNIT_MEMORY_STATE: load-derived access wraps ARM32"
            )
    return planned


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
        if dependencies:
            # Read-modify-write forms such as `rsb r3, r10, r3` retain the
            # entry value of their destination as a real leaf.  Treat that
            # self-edge as an input instead of dropping it as a dependency
            # cycle, then constrain the other transitive leaves as usual.
            if index in dependencies:
                registers[index] = 1
                constrained.add(index)
            for dependency in dependencies:
                if dependency == index:
                    continue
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
        # Stores, comparisons, and control-flow instructions do not define
        # their first register operand. Treating `str r3, [...]` as a write
        # to r3 erases the dependency chain used by a later dynamic SP update.
        defines_first_register = not (
            mnemonic.startswith(("str", "stm", "push"))
            or mnemonic in {
                "b",
                "bl",
                "blx",
                "bx",
                "cbz",
                "cbnz",
                "cmp",
                "cmn",
                "tst",
                "teq",
            }
        )
        destination = (
            _guest_gpr_index(destination_name)
            if defines_first_register
            else None
        )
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
        "sp": "r13",
        "lr": "r14",
    }.get(name.lower(), name.lower())
    if normalized.startswith("r") and normalized[1:].isdigit():
        index = int(normalized[1:])
        if 0 <= index <= 14:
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


@_measured("mutation_proof")
def _prove_negative_mutations(
    *,
    unit: MprojVerificationUnit,
    witness: MprojVerificationUnitWitness,
    execution: MprojVerificationUnitCaseExecution,
    harness: MprojDifferentialHarness,
) -> MprojVerificationUnitMutationProof:
    mutations = list(_negative_mutation_basis(unit))
    mutations.append(
        _prove_comparator_mutation(
            witness=witness,
            execution=execution,
            harness=harness,
        )
    )
    return MprojVerificationUnitMutationProof.create(
        unit_id=unit.unit_id,
        witness_id=witness.witness_id,
        mutations=mutations,
    )


def _negative_mutation_basis(
    unit: MprojVerificationUnit,
) -> tuple[dict[str, Any], ...]:
    return (
        _structural_mutation(unit, "cutpoint"),
        _structural_mutation(unit, "source_pc_set"),
        _structural_mutation(unit, "live_in"),
        _structural_mutation(unit, "dominance"),
    )


@_measured("comparator_mutation")
def _prove_comparator_mutation(
    *,
    witness: MprojVerificationUnitWitness,
    execution: MprojVerificationUnitCaseExecution,
    harness: MprojDifferentialHarness,
) -> dict[str, Any]:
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
    return {**comparator_body, "mutation_id": stable_digest(comparator_body)}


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
    _validate_execution_against_automaton(
        unit=unit, execution=execution, automaton_id=automaton_id
    )


def _validate_execution_against_automaton(
    *, unit: MprojVerificationUnit, execution: MprojVerificationUnitCaseExecution,
    automaton_id: str,
) -> None:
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


def _accept_cached_unit_result(
    *,
    record: Mapping[str, Any],
    unit: MprojVerificationUnit,
    runner: MprojUnicornBoundaryRunner,
    differential_contract_id: str,
    execution_sink: Callable[[Mapping[str, Any]], None] | None,
    witnesses: list[MprojVerificationUnitWitness],
    proofs: dict[
        str, tuple[MprojVerificationUnitWitness, MprojVerificationUnitMutationProof]
    ],
    execution_errors: list[dict[str, Any]],
    compatible_backend_rebind: bool = False,
) -> None:
    """Rebind compact cached facts to the current campaign artifact version."""

    rebound_witnesses: list[MprojVerificationUnitWitness] = []
    old_to_new: dict[str, MprojVerificationUnitWitness] = {}
    legacy_backend_ids: set[str] = set()
    automaton_id = MprojPairedExitAutomaton(unit).automaton_id
    declared_exits = {item.paired_exit_id for item in unit.paired_exits}
    for raw in record.get("witnesses", ()):
        candidate = dict(raw)
        old_id = str(candidate.pop("witness_id", ""))
        if compatible_backend_rebind:
            legacy_backend_id = str(candidate.get("backend_id", ""))
            _sha256("legacy backend", legacy_backend_id)
            legacy_backend_ids.add(legacy_backend_id)
            candidate["backend_id"] = runner.backend_id
        candidate["schema_version"] = MPROJ_UNIT_CAMPAIGN_SCHEMA_VERSION
        candidate["campaign_version"] = MPROJ_UNIT_CAMPAIGN_VERSION
        body = _witness_body(**candidate)
        witness = MprojVerificationUnitWitness.from_record(
            {**body, "witness_id": stable_digest(body)}
        )
        if (
            len(old_id) != 64
            or witness.unit_id != unit.unit_id
            or witness.backend_id != runner.backend_id
            or witness.differential_contract_id != differential_contract_id
            or witness.automaton_id != automaton_id
            or not set(witness.observed_obligation_ids)
            <= set(unit.required_obligation_ids)
            or (
                witness.passed
                and witness.matched_paired_exit_id not in declared_exits
            )
        ):
            raise MprojCacheError("MPROJ_UNIT_RESULT_CACHE_READ: witness differs")
        old_to_new[old_id] = witness
        rebound_witnesses.append(witness)
    if compatible_backend_rebind and len(legacy_backend_ids) != 1:
        raise MprojCacheError(
            "MPROJ_UNIT_RESULT_CACHE_READ: compatibility backend differs"
        )
    if len(old_to_new) != len(rebound_witnesses):
        raise MprojCacheError("MPROJ_UNIT_RESULT_CACHE_READ: duplicate witness")
    execution_ids = tuple(str(value) for value in record.get("execution_ids", ()))
    if set(execution_ids) != {item.execution_id for item in rebound_witnesses}:
        raise MprojCacheError("MPROJ_UNIT_RESULT_CACHE_READ: executions differ")

    mutation_basis = tuple(
        copy.deepcopy(dict(value)) for value in record.get("mutation_basis", ())
    )
    comparator_by_old_witness: dict[str, dict[str, Any]] = {}
    for raw in record.get("comparator_mutations", ()):
        comparator = copy.deepcopy(dict(raw))
        old_witness_id = str(comparator.get("source_witness_id", ""))
        if old_witness_id in comparator_by_old_witness:
            raise MprojCacheError(
                "MPROJ_UNIT_RESULT_CACHE_READ: duplicate comparator"
            )
        comparator_by_old_witness[old_witness_id] = comparator
    raw_proof = record.get("mutation_proof")
    old_passing_ids = sorted(
        old_id for old_id, witness in old_to_new.items() if witness.passed
    )
    if old_passing_ids:
        old_selected = old_passing_ids[0]
        if (
            not isinstance(raw_proof, Mapping)
            or str(raw_proof.get("unit_id", "")) != unit.unit_id
            or str(raw_proof.get("witness_id", "")) != old_selected
            or set(comparator_by_old_witness) != set(old_passing_ids)
        ):
            raise MprojCacheError("MPROJ_UNIT_RESULT_CACHE_READ: proof differs")
    elif raw_proof is not None or mutation_basis or comparator_by_old_witness:
        raise MprojCacheError("MPROJ_UNIT_RESULT_CACHE_READ: unexpected proof")
    passing = sorted(
        (item for item in rebound_witnesses if item.passed),
        key=lambda item: item.witness_id,
    )
    rebound_proof = None
    selected = None
    if passing:
        selected = passing[0]
        old_selected = next(
            old_id
            for old_id, witness in old_to_new.items()
            if witness.witness_id == selected.witness_id
        )
        comparator = comparator_by_old_witness[old_selected]
        comparator["source_witness_id"] = selected.witness_id
        comparator_body = {
            key: item for key, item in comparator.items() if key != "mutation_id"
        }
        comparator["mutation_id"] = stable_digest(comparator_body)
        rebound_proof = MprojVerificationUnitMutationProof.create(
            unit_id=unit.unit_id,
            witness_id=selected.witness_id,
            mutations=(*mutation_basis, comparator),
        )

    rebound_errors = []
    for raw in record.get("errors", ()):
        body = {
            "schema_version": MPROJ_UNIT_CAMPAIGN_SCHEMA_VERSION,
            "campaign_version": MPROJ_UNIT_CAMPAIGN_VERSION,
            "unit_id": str(raw.get("unit_id", "")),
            "obligation_id": str(raw.get("obligation_id", "")),
            "recipe_id": str(raw.get("recipe_id", "")),
            "error_code": str(raw.get("error_code", "")),
            "message": str(raw.get("message", "")),
        }
        rebound_errors.append({**body, "error_id": stable_digest(body)})
    validated_errors = _execution_errors(rebound_errors)
    if any(value["unit_id"] != unit.unit_id for value in validated_errors):
        raise MprojCacheError("MPROJ_UNIT_RESULT_CACHE_READ: error unit differs")

    observed = {
        obligation_id
        for witness in passing
        for obligation_id in witness.observed_obligation_ids
    }
    if (
        selected is None
        or observed != set(unit.required_obligation_ids)
        or bool(unit.opaque_dependencies)
        or rebound_proof is None
        or not rebound_proof.all_mutations_detected
        or bool(validated_errors)
    ):
        raise MprojCacheError(
            "MPROJ_UNIT_RESULT_CACHE_READ: cached unit is not promotion-complete"
        )

    if execution_sink is not None:
        for execution_id in execution_ids:
            execution_sink({"execution_id": execution_id})
    witnesses.extend(rebound_witnesses)
    proofs[unit.unit_id] = (selected, rebound_proof)
    execution_errors.extend(validated_errors)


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

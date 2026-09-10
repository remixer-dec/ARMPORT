"""Canonical campaign record models and identity helpers."""

from __future__ import annotations

import copy
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from .io import stable_digest
from .mproj_bridge import MprojCacheError
from .mproj_campaign import (
    MprojVerificationUnitCaseExecution,
    _PreparedUnit,
)
from .mproj_differential import MprojDifferentialArchitecture
from .mproj_exit_automaton import MprojPairedExitAutomaton
from .mproj_verification_ir import MprojVerificationUnit, MprojVerificationUnitEvidence


MPROJ_UNIT_CAMPAIGN_SCHEMA_VERSION = 4

MPROJ_UNIT_CAMPAIGN_VERSION = (
    "verification-unit-obligation-campaign-v34-complete-cache-admission"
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

def _sha256(name: str, value: str) -> None:
    if len(value) != 64:
        raise MprojCacheError(f"MPROJ_UNIT_CAMPAIGN: invalid {name} digest")
    try:
        int(value, 16)
    except ValueError as error:
        raise MprojCacheError(
            f"MPROJ_UNIT_CAMPAIGN: invalid {name} digest"
        ) from error

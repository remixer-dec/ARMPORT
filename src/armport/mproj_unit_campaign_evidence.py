"""Campaign evidence assembly, mutation proofs, and cache admission."""

from __future__ import annotations

import copy
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable, Mapping
from dataclasses import replace
from typing import Any

from .io import stable_digest
from .mproj_bridge import MprojCacheError
from .mproj_campaign import MprojVerificationUnitCaseExecution
from .mproj_differential import MprojDifferentialHarness
from .mproj_emulator import MprojUnicornBoundaryRunner
from .mproj_exit_automaton import MprojPairedExitAutomaton
from .mproj_unicorn_resources import _measured
from .mproj_verification_ir import (
    MprojVerificationUnit,
    MprojVerificationUnitEvidence,
    mproj_verification_unit_manifest,
    validate_mproj_verification_unit_evidence,
)
from .mproj_unit_campaign_models import (
    MPROJ_UNIT_CAMPAIGN_SCHEMA_VERSION,
    MPROJ_UNIT_CAMPAIGN_VERSION,
    MprojVerificationUnitCampaign,
    MprojVerificationUnitMutationProof,
    MprojVerificationUnitWitness,
    _sha256,
    _witness_body,
)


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

"""Bounded-memory assembly for persisted Mproj verification campaigns.

Execution produces many witnesses but promotion needs only a small proof state
per unit.  This module validates canonical merged streams incrementally and
retains that state instead of materializing every witness and proof object.
"""

from __future__ import annotations

import heapq
from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .io import CanonicalJsonlSpool, read_jsonl, stable_digest, write_jsonl
from .mproj_bridge import MprojCacheError
from .mproj_exit_automaton import MprojPairedExitAutomaton
from .mproj_unit_campaign import (
    MPROJ_UNIT_CAMPAIGN_SCHEMA_VERSION,
    MPROJ_UNIT_CAMPAIGN_VERSION,
    MprojVerificationUnitMutationProof,
    MprojVerificationUnitWitness,
    _execution_errors,
    _sha256,
)
from .mproj_verification_ir import (
    MPROJ_VERIFICATION_IR_SCHEMA_VERSION,
    MPROJ_VERIFICATION_IR_VERSION,
    MprojVerificationUnit,
    MprojVerificationUnitEvidence,
)


@dataclass(frozen=True, slots=True)
class _UnitState:
    required: frozenset[str]
    opaque: bool
    dependencies: frozenset[str]
    automaton_id: str
    paired_exit_ids: frozenset[str]


@dataclass(frozen=True, slots=True)
class MprojStreamingCampaignResult:
    """Published canonical files, with no retained execution or witness graph."""

    witnesses_path: Path
    mutation_proofs_path: Path
    errors_path: Path
    evidence_path: Path
    report: dict[str, Any]


def execute_mproj_verification_unit_campaign_streaming(
    *, runner, units, anchors, witnesses_path: Path,
    mutation_proofs_path: Path, errors_path: Path, evidence_path: Path,
    chunk_records: int = 256, **kwargs,
) -> MprojStreamingCampaignResult:
    """Retain at most one unit's proof data before canonical disk assembly.

    Static unit indexes remain proportional to the declared cohort. Execution
    records go to the caller's sink; changing chunk size changes no identities.
    """
    from contextlib import ExitStack
    from .mproj_unit_campaign import _execute_mproj_verification_unit_campaign
    from .mproj_differential import MprojDifferentialHarness
    from .mproj_runtime_state import MprojRuntimeStateContract

    unit_values = tuple(units)
    paths = tuple(Path(path) for path in (witnesses_path, mutation_proofs_path, errors_path, evidence_path))
    if len({path.resolve() for path in paths}) != len(paths):
        raise ValueError("streaming artifact paths must be distinct")
    witnesses_path, mutation_proofs_path, errors_path, evidence_path = paths
    with ExitStack() as stack:
        spools = [stack.enter_context(CanonicalJsonlSpool(
            directory=path.parent, record_key=key, chunk_records=chunk_records,
        )) for path, key in zip(paths, ("witness_id", "unit_id", "error_id"))]

        def sink(witnesses, proofs, errors):
            for spool, values in zip(spools, (witnesses, proofs, errors)):
                for value in values:
                    spool.add(value.as_record() if hasattr(value, "as_record") else dict(value))

        _execute_mproj_verification_unit_campaign(
            runner=runner, units=unit_values, anchors=anchors,
            retain_executions=False, _result_sink=sink, **kwargs,
        )
        with runner.measurements.phase("merge"):
            for spool, path in zip(spools, paths):
                spool.write(path)
            report = assemble_mproj_verification_unit_campaign_streaming(
                units=(unit.as_record() for unit in unit_values),
                witnesses=read_jsonl(witnesses_path),
                mutation_proofs=read_jsonl(mutation_proofs_path),
                execution_errors=read_jsonl(errors_path), evidence_path=evidence_path,
                cache_sha256=runner.cache.sha256, source_sha256=runner.source_sha256,
                runtime_sha256=runner.runtime_sha256, backend_id=runner.backend_id,
                differential_contract_id=MprojDifferentialHarness(
                    MprojRuntimeStateContract(runner.dispatcher)
                ).contract_id,
            )
    return MprojStreamingCampaignResult(*paths, report)


def assemble_mproj_verification_unit_campaign_streaming(
    *,
    units: Iterable[Mapping[str, Any]],
    witnesses: Iterable[Mapping[str, Any]],
    mutation_proofs: Iterable[Mapping[str, Any]],
    execution_errors: Iterable[Mapping[str, Any]],
    evidence_path: Path,
    cache_sha256: str,
    source_sha256: str,
    runtime_sha256: str,
    backend_id: str,
    differential_contract_id: str,
    unit_manifest_id: str | None = None,
) -> dict[str, Any]:
    """Assemble a campaign while retaining only indexed per-unit proof state.

    Inputs must already be canonical and unique by their respective identity.
    The resulting report and evidence are identity-compatible with the legacy
    in-memory assembler.
    """

    for name, value in (
        ("cache", cache_sha256),
        ("source", source_sha256),
        ("runtime", runtime_sha256),
        ("backend", backend_id),
        ("differential contract", differential_contract_id),
    ):
        _sha256(name, value)

    states: dict[str, _UnitState] = {}
    unit_order: list[str] = []
    manifest_order: list[tuple[int, int, int, str]] = []
    source_instruction_occurrences = 0
    unique_source_instructions: set[tuple[int, str, int]] = set()
    required_state_obligations = 0
    successor_dependencies: list[tuple[str, str]] = []

    for raw in units:
        unit = MprojVerificationUnit.from_record(raw)
        if unit.unit_id in states:
            raise MprojCacheError("MPROJ_UNIT_SET: duplicate unit identity")
        if (
            unit.cache_sha256 != cache_sha256
            or unit.source_sha256 != source_sha256
            or unit.runtime_sha256 != runtime_sha256
        ):
            raise MprojCacheError("MPROJ_UNIT_CAMPAIGN: unit artifact identity differs")
        dependencies = set(unit.entry_dependency_unit_ids)
        for paired in unit.paired_exits:
            successor_dependencies.extend(
                (successor, unit.unit_id)
                for successor in paired.successor_unit_ids
            )
        states[unit.unit_id] = _UnitState(
            required=frozenset(unit.required_obligation_ids),
            opaque=bool(unit.opaque_dependencies),
            dependencies=frozenset(dependencies),
            automaton_id=MprojPairedExitAutomaton(unit).automaton_id,
            paired_exit_ids=frozenset(
                item.paired_exit_id for item in unit.paired_exits
            ),
        )
        unit_order.append(unit.unit_id)
        manifest_order.append(
            (
                unit.owner_fragment_index,
                unit.cache_start,
                unit.cache_end,
                unit.unit_id,
            )
        )
        source_instruction_occurrences += len(unit.source_instructions)
        unique_source_instructions.update(
            item.identity for item in unit.source_instructions
        )
        required_state_obligations += len(unit.required_state_obligations)

    unit_order.sort()
    manifest_order.sort()
    for left, right in zip(manifest_order, manifest_order[1:]):
        if left[0] == right[0] and left[2] > right[1]:
            raise MprojCacheError("MPROJ_UNIT_SET: cache unit ranges overlap")
    for successor, predecessor in successor_dependencies:
        if successor not in states:
            raise MprojCacheError("MPROJ_UNIT_SET: dependency names an unknown unit")
        current = states[successor]
        states[successor] = _UnitState(
            required=current.required,
            opaque=current.opaque,
            dependencies=current.dependencies | {predecessor},
            automaton_id=current.automaton_id,
            paired_exit_ids=current.paired_exit_ids,
        )
    for state in states.values():
        if not state.dependencies <= states.keys():
            raise MprojCacheError("MPROJ_UNIT_SET: dependency names an unknown unit")

    manifest_body = {
        "schema_version": MPROJ_VERIFICATION_IR_SCHEMA_VERSION,
        "ir_version": MPROJ_VERIFICATION_IR_VERSION,
        "units": len(states),
        "unit_ids_digest": stable_digest([item[3] for item in manifest_order]),
        "source_instruction_occurrences": source_instruction_occurrences,
        "unique_source_instructions": len(unique_source_instructions),
        "policy": {
            "address_proximity_pairing_allowed": False,
            "opaque_dependencies_promotable": False,
            "entry_dependency_closure_required": True,
            "overlap_counted_as_exact_union": True,
        },
    }
    manifest_id = stable_digest(manifest_body)
    if unit_manifest_id is not None and unit_manifest_id != manifest_id:
        raise MprojCacheError("MPROJ_UNIT_CAMPAIGN: unit manifest differs")

    passing_ids: dict[str, list[str]] = defaultdict(list)
    observed: dict[str, set[str]] = defaultdict(set)
    passing_witness_units: dict[str, str] = {}
    witness_ids: list[str] = []
    recipe_ids: set[str] = set()
    passing_witnesses = 0
    previous_witness_id: str | None = None
    for raw in witnesses:
        witness = MprojVerificationUnitWitness.from_record(raw)
        if previous_witness_id is not None and witness.witness_id <= previous_witness_id:
            raise MprojCacheError("MPROJ_UNIT_CAMPAIGN: witness stream is not canonical")
        previous_witness_id = witness.witness_id
        state = states.get(witness.unit_id)
        if state is None:
            raise MprojCacheError("MPROJ_UNIT_CAMPAIGN: witness names unknown unit")
        if (
            witness.automaton_id != state.automaton_id
            or witness.backend_id != backend_id
            or witness.differential_contract_id != differential_contract_id
            or not set(witness.observed_obligation_ids) <= state.required
            or (
                witness.passed
                and witness.matched_paired_exit_id not in state.paired_exit_ids
            )
        ):
            raise MprojCacheError("MPROJ_UNIT_CAMPAIGN: witness identity differs")
        witness_ids.append(witness.witness_id)
        if witness.recipe_id is not None:
            recipe_ids.add(witness.recipe_id)
        if witness.passed:
            passing_witnesses += 1
            passing_ids[witness.unit_id].append(witness.witness_id)
            observed[witness.unit_id].update(witness.observed_obligation_ids)
            passing_witness_units[witness.witness_id] = witness.unit_id

    proof_by_unit: dict[str, MprojVerificationUnitMutationProof] = {}
    proof_order: list[tuple[str, str]] = []
    for raw in mutation_proofs:
        proof = MprojVerificationUnitMutationProof.from_record(raw)
        if (
            proof.unit_id not in states
            or proof.unit_id in proof_by_unit
            or passing_witness_units.get(proof.witness_id) != proof.unit_id
        ):
            raise MprojCacheError("MPROJ_UNIT_CAMPAIGN: mutation proof differs")
        proof_by_unit[proof.unit_id] = proof
        proof_order.append((proof.unit_id, proof.proof_id))
    proof_order.sort()

    error_values = _execution_errors(execution_errors)
    for error in error_values:
        state = states.get(str(error["unit_id"]))
        if state is None or str(error["obligation_id"]) not in state.required:
            raise MprojCacheError("MPROJ_UNIT_CAMPAIGN: execution error is stale")

    campaign_body = {
        "schema_version": MPROJ_UNIT_CAMPAIGN_SCHEMA_VERSION,
        "campaign_version": MPROJ_UNIT_CAMPAIGN_VERSION,
        "cache_sha256": cache_sha256,
        "source_sha256": source_sha256,
        "runtime_sha256": runtime_sha256,
        "backend_id": backend_id,
        "differential_contract_id": differential_contract_id,
        "unit_manifest_id": manifest_id,
        "unit_ids_digest": stable_digest(unit_order),
        "witness_ids_digest": stable_digest(witness_ids),
        "mutation_proof_ids_digest": stable_digest([item[1] for item in proof_order]),
        "required_state_obligations": required_state_obligations,
        "recipe_ids_digest": stable_digest(sorted(recipe_ids)),
        "execution_error_ids_digest": stable_digest(
            [str(item["error_id"]) for item in error_values]
        ),
    }
    campaign_id = stable_digest(campaign_body)

    local_complete = {
        unit_id: bool(passing_ids.get(unit_id))
        and observed.get(unit_id, set()) == state.required
        and not state.opaque
        and unit_id in proof_by_unit
        and proof_by_unit[unit_id].all_mutations_detected
        for unit_id, state in states.items()
    }
    dependents: dict[str, list[str]] = defaultdict(list)
    indegree = {unit_id: len(state.dependencies) for unit_id, state in states.items()}
    for unit_id, state in states.items():
        for dependency in state.dependencies:
            dependents[dependency].append(unit_id)
    ready = [unit_id for unit_id, count in indegree.items() if count == 0]
    heapq.heapify(ready)
    promoted: set[str] = set()
    visited = 0
    while ready:
        unit_id = heapq.heappop(ready)
        visited += 1
        state = states[unit_id]
        if local_complete[unit_id] and state.dependencies <= promoted:
            promoted.add(unit_id)
        for dependent in dependents.get(unit_id, ()):
            indegree[dependent] -= 1
            if indegree[dependent] == 0:
                heapq.heappush(ready, dependent)
    if visited != len(states):
        raise MprojCacheError("MPROJ_UNIT_DEPENDENCY: unit dependency cycle")

    reasons: dict[str, str] = {}
    promotion_records: list[dict[str, Any]] = []
    evidence_ids: list[str] = []

    def evidence_records():
        for unit_id in unit_order:
            state = states[unit_id]
            proof = proof_by_unit.get(unit_id)
            claim = unit_id in promoted
            if claim:
                reason = "MPROJ_UNIT_PROMOTED_COMPLETE_OBLIGATIONS"
            elif state.opaque:
                reason = "MPROJ_UNIT_OPAQUE_DEPENDENCY"
            elif not passing_ids.get(unit_id):
                reason = "MPROJ_UNIT_NO_PASSING_WITNESS"
            elif observed.get(unit_id, set()) != state.required:
                reason = "MPROJ_UNIT_OBLIGATION_INCOMPLETE"
            elif proof is None or not proof.all_mutations_detected:
                reason = "MPROJ_UNIT_MUTATION_PROOF_INCOMPLETE"
            else:
                reason = "MPROJ_UNIT_PREDECESSOR_NOT_PROMOTED"
            reasons[unit_id] = reason
            promotion_records.append(
                {"unit_id": unit_id, "promoted": claim, "reason_code": reason}
            )
            evidence = MprojVerificationUnitEvidence.create(
                campaign_id=campaign_id,
                backend_id=backend_id,
                differential_contract_id=differential_contract_id,
                exit_automaton_id=state.automaton_id,
                unit_id=unit_id,
                passing_witness_ids=passing_ids.get(unit_id, ()),
                satisfied_obligation_ids=observed.get(unit_id, ()),
                negative_mutation_ids=(proof.mutation_ids if proof else {}),
                claimed_promoted=claim,
            )
            evidence_ids.append(evidence.evidence_id)
            yield evidence.as_record()

    write_jsonl(evidence_path, evidence_records())
    reason_counts = Counter(reasons.values())
    report_body = {
        **campaign_body,
        "campaign_id": campaign_id,
        "status": "complete" if len(promoted) == len(states) else "partial",
        "units": len(states),
        "promoted_units": len(promoted),
        "lower_tier_units": len(states) - len(promoted),
        "witnesses": len(witness_ids),
        "passing_witnesses": passing_witnesses,
        "failed_witnesses": len(witness_ids) - passing_witnesses,
        "execution_errors": len(error_values),
        "execution_error_counts": dict(
            sorted(Counter(item["error_code"] for item in error_values).items())
        ),
        "mutation_proofs": len(proof_by_unit),
        "promotion_reason_counts": dict(sorted(reason_counts.items())),
        "evidence_ids_digest": stable_digest(evidence_ids),
        "promotion_records": promotion_records,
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
    return {**report_body, "report_id": stable_digest(report_body)}

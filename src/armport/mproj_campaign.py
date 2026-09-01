"""Deterministic, replayable E3 campaigns for Mproj boundary execution."""

from __future__ import annotations

import hashlib
import gc
from collections import Counter
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field, replace
from functools import lru_cache
from typing import Any

from .io import stable_digest
from .mproj_unicorn_resources import _measured
from .mproj_block_anchors import MprojBlockAnchor
from .mproj_bridge import MprojCacheError
from .mproj_differential import (
    MprojDifferentialCase,
    MprojDifferentialHarness,
    MprojDifferentialObservation,
    MprojDifferentialResult,
    minimize_mproj_differential_failure,
    observation_from_emulator_run,
)
from .mproj_exit_automaton import (
    MprojPairedExitAutomaton,
    MprojPairedExitResult,
)
from .mproj_dispatcher import MprojDispatchKey, MprojDispatchTarget, MprojIsaState
from .mproj_emulator import (
    GUEST_DATA_BASE,
    GUEST_REGION_SIZE,
    GUEST_STACK_BASE,
    NATIVE_RAS_MAX_ENTRIES,
    MprojConcreteMemoryRegion,
    MprojConcreteState,
    MprojEmulatorRun,
    MprojUnicornBoundaryRunner,
)
from .mproj_fault_scenarios import (
    MprojFaultScenario,
    build_mproj_fault_scenarios,
    mproj_fault_scenario_suite_id,
)
from .mproj_runtime_state import (
    MprojBoundaryState,
    MprojExitReason,
    MprojGuestStack,
    MprojMemoryRegionState,
    MprojRuntimeStateContract,
    MprojThreadState,
)
from .mproj_verification_ir import MprojVerificationUnit

MPROJ_CAMPAIGN_SCHEMA_VERSION = 1
MPROJ_CAMPAIGN_VERSION = "generated-path-differential-v13-state-bound-return"
MPROJ_CAMPAIGN_MERGE_VERSION = (
    "generated-path-differential-merge-v13-state-bound-return"
)

_SCALAR_PATTERNS = {
    "zero",
    "one",
    "all_ones",
    "sign_boundary",
    "lane",
    "reverse_lane",
    "guest_data_pointers",
    "branch_2",
    "branch_5",
    "branch_8",
    "branch_9",
    "branch_10",
    "branch_15",
    "branch_16",
    "branch_31",
    "packed_sum_17_selector_1",
    "packed_high_16_selector_1",
    "packed_high_16_selector_5",
    "packed_15_2_selector_5",
    "bounded_table_base",
}
_POINTER_PATTERNS = {
    "none",
    "guest_data_aligned",
    "guest_data_misaligned",
    "guest_stack_aligned",
    "guest_stack_misaligned",
}
_VECTOR_PATTERNS = {
    "zero",
    "signed_zero",
    "infinity",
    "nan",
    "denormal",
    "lane",
    "random",
    "finite_branch_threshold",
}
_MEMORY_PATTERNS = {
    "zero",
    "ones",
    "incrementing",
    "random",
    "byte_8",
    "byte_9",
    "byte_10",
    "byte_9_split_word_1",
}
_ELF_MEMORY_PATTERNS = {"original", "bss_pointer_roots_to_guest_data"}
_COMPARABLE_CACHE_EXITS = {
    MprojExitReason.FRAGMENT_EXIT,
    MprojExitReason.RETURN,
    MprojExitReason.FAULT_RESTART,
    MprojExitReason.FUTURE,
    MprojExitReason.RUNTIME_HELPER,
}
_MUTATION_EXPECTATIONS = {
    "register": "MPROJ_DIFF_GPR_R0",
    "nzcv": "MPROJ_DIFF_CPSR",
    "vector": "MPROJ_DIFF_VECTOR_STATE",
    "memory": "MPROJ_DIFF_MEMORY",
}


@dataclass(frozen=True, slots=True)
class MprojGeneratedStateRecipe:
    ordinal: int
    seed: int
    family: str
    scalar_pattern: str
    pointer_pattern: str
    nzcv: int
    fpscr: int
    vector_pattern: str
    memory_pattern: str
    elf_memory_pattern: str = "original"

    def __post_init__(self) -> None:
        if self.ordinal < 0 or self.seed < 0 or not self.family:
            raise MprojCacheError("MPROJ_CAMPAIGN_RECIPE: invalid identity")
        if self.scalar_pattern not in _SCALAR_PATTERNS:
            raise MprojCacheError("MPROJ_CAMPAIGN_RECIPE: unknown scalar pattern")
        if self.pointer_pattern not in _POINTER_PATTERNS:
            raise MprojCacheError("MPROJ_CAMPAIGN_RECIPE: unknown pointer pattern")
        if not 0 <= self.nzcv < 16 or not 0 <= self.fpscr <= 0xFFFF_FFFF:
            raise MprojCacheError("MPROJ_CAMPAIGN_RECIPE: invalid flags")
        if self.vector_pattern not in _VECTOR_PATTERNS:
            raise MprojCacheError("MPROJ_CAMPAIGN_RECIPE: unknown vector pattern")
        if self.memory_pattern not in _MEMORY_PATTERNS:
            raise MprojCacheError("MPROJ_CAMPAIGN_RECIPE: unknown memory pattern")
        if self.elf_memory_pattern not in _ELF_MEMORY_PATTERNS:
            raise MprojCacheError("MPROJ_CAMPAIGN_RECIPE: unknown ELF memory pattern")

    @property
    def recipe_id(self) -> str:
        return stable_digest(self._identity_body())

    def as_record(self) -> dict[str, Any]:
        return {**self._identity_body(), "recipe_id": self.recipe_id}

    def _identity_body(self) -> dict[str, Any]:
        return {
            "schema_version": MPROJ_CAMPAIGN_SCHEMA_VERSION,
            "ordinal": self.ordinal,
            "seed": self.seed,
            "family": self.family,
            "scalar_pattern": self.scalar_pattern,
            "pointer_pattern": self.pointer_pattern,
            "nzcv": self.nzcv,
            "fpscr": f"0x{self.fpscr:08x}",
            "vector_pattern": self.vector_pattern,
            "memory_pattern": self.memory_pattern,
            "elf_memory_pattern": self.elf_memory_pattern,
        }


@dataclass(frozen=True, slots=True)
class MprojDifferentialCampaign:
    cases: tuple[dict[str, Any], ...]
    observations: tuple[dict[str, Any], ...]
    results: tuple[dict[str, Any], ...]
    promotions: tuple[dict[str, Any], ...]
    report: dict[str, Any]


@dataclass(frozen=True, slots=True)
class MprojVerificationUnitCaseExecution:
    unit_id: str
    automaton_id: str
    state_obligation_id: str | None
    fault_obligation_id: str | None
    recipe_id: str | None
    case: MprojDifferentialCase
    cache_run: MprojEmulatorRun
    source_run: MprojEmulatorRun
    cache_observation: MprojDifferentialObservation
    source_observation: MprojDifferentialObservation
    paired_exit_result: MprojPairedExitResult
    differential_result: MprojDifferentialResult
    _record_items: tuple[tuple[str, Any], ...] = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        body = {
            "schema_version": MPROJ_CAMPAIGN_SCHEMA_VERSION,
            "campaign_version": MPROJ_CAMPAIGN_VERSION,
            "unit_id": self.unit_id,
            "automaton_id": self.automaton_id,
            "state_obligation_id": self.state_obligation_id,
            "fault_obligation_id": self.fault_obligation_id,
            "recipe_id": self.recipe_id,
            "case_id": self.case.case_id,
            "cache_run_id": self.cache_run.run_id,
            "source_run_id": self.source_run.run_id,
            "cache_observation_id": self.cache_observation.observation_id,
            "source_observation_id": self.source_observation.observation_id,
            "paired_exit_result_id": self.paired_exit_result.result_id,
            "differential_result_id": self.differential_result.result_id,
            "status": "passed" if self.differential_result.passed else "failed",
        }
        object.__setattr__(self, "_record_items", tuple(
            {**body, "execution_id": stable_digest(body)}.items()
        ))

    def as_record(self) -> dict[str, Any]:
        return dict(self._record_items)


@dataclass(frozen=True, slots=True)
class _PreparedUnit:
    unit: MprojVerificationUnit
    automaton: MprojPairedExitAutomaton
    harness: MprojDifferentialHarness
    source_end: int
    entry_keys: frozenset[MprojDispatchKey]
    state_obligation_ids: frozenset[str]


@_measured("unit_preparation")
def _prepare_unit(
    runner: MprojUnicornBoundaryRunner,
    unit: MprojVerificationUnit,
    harness: MprojDifferentialHarness,
) -> MprojVerificationUnit:
    from .mproj_prepared import _snapshot

    snapshot = _snapshot(unit)
    # Validate the owned copy, including nested contracts, before reuse.
    automaton = MprojPairedExitAutomaton(snapshot)
    prepared = _PreparedUnit(
        snapshot, automaton, harness,
        max(item.guest_pc + item.size for item in snapshot.source_instructions),
        frozenset(item.key for item in snapshot.entry_cutpoints),
        frozenset(str(item["obligation_id"]) for item in snapshot.required_state_obligations),
    )
    runner._prepared_campaign_unit = prepared
    return snapshot


@_measured("paired_execution")
def run_mproj_verification_unit_case(
    *,
    runner: MprojUnicornBoundaryRunner,
    unit: MprojVerificationUnit,
    state: MprojConcreteState,
    deterministic_seed: int,
    entry_anchor: MprojBlockAnchor | None = None,
    state_obligation_id: str | None = None,
    fault_obligation_id: str | None = None,
    recipe_id: str | None = None,
    fault_scenario: MprojFaultScenario | None = None,
    exclusive_monitor_outcome: str = "natural",
    instruction_limit: int = 10_000,
) -> MprojVerificationUnitCaseExecution:
    """Execute one unit witness through independent cache/source exits."""

    prepared = getattr(runner, "_prepared_campaign_unit", None)
    if prepared is None or prepared.unit is not unit:
        unit.validate_identity()
        prepared = None
    if exclusive_monitor_outcome not in {"natural", "success", "failure"}:
        raise MprojCacheError("MPROJ_UNIT_CASE: invalid exclusive monitor outcome")
    if (
        state_obligation_id is not None and fault_obligation_id is not None
    ) or (
        (state_obligation_id is not None or fault_obligation_id is not None)
        and recipe_id is None
    ):
        raise MprojCacheError(
            "MPROJ_UNIT_CASE: state obligation and recipe must be paired"
        )
    if recipe_id is not None:
        _sha256("state recipe", str(recipe_id))
    if state_obligation_id is not None:
        _sha256("state obligation", state_obligation_id)
        _sha256("state recipe", str(recipe_id))
        declared_state_ids = prepared.state_obligation_ids if prepared else {
            str(item["obligation_id"])
            for item in unit.required_state_obligations
        }
        if state_obligation_id not in declared_state_ids:
            raise MprojCacheError("MPROJ_UNIT_CASE: state obligation is undeclared")
    if fault_obligation_id is not None:
        _sha256("fault obligation", fault_obligation_id)
        if fault_obligation_id not in unit.required_fault_ids:
            raise MprojCacheError("MPROJ_UNIT_CASE: fault obligation is undeclared")
        if fault_scenario is None or fault_scenario.fault_id != fault_obligation_id:
            raise MprojCacheError("MPROJ_UNIT_CASE: fault scenario is missing")
    elif fault_scenario is not None:
        raise MprojCacheError("MPROJ_UNIT_CASE: unexpected fault scenario")
    entry_keys = prepared.entry_keys if prepared else {item.key for item in unit.entry_cutpoints}
    if len(entry_keys) != 1 or state.boundary.key not in entry_keys:
        raise MprojCacheError("MPROJ_UNIT_CASE: state does not match unit entry")
    if (
        unit.cache_sha256 != runner.cache.sha256
        or unit.source_sha256 != runner.source_sha256
        or unit.runtime_sha256 != runner.runtime_sha256
    ):
        raise MprojCacheError("MPROJ_UNIT_CASE: unit artifacts are stale")
    anchor_ids = {item.entry_anchor_id for item in unit.entry_cutpoints}
    if anchor_ids == {None}:
        if entry_anchor is not None:
            raise MprojCacheError("MPROJ_UNIT_CASE: unexpected entry anchor")
        target = runner.dispatcher.require(state.boundary.key)
    else:
        if (
            len(anchor_ids) != 1
            or None in anchor_ids
            or entry_anchor is None
            or entry_anchor.anchor_id not in anchor_ids
        ):
            raise MprojCacheError("MPROJ_UNIT_CASE: internal entry anchor is missing")
        target = runner._fragment_owner_targets.get(unit.owner_fragment_index)
        if target is None:
            raise MprojCacheError("MPROJ_UNIT_CASE: unit owner is not active")
    if target.fragment_index != unit.owner_fragment_index:
        raise MprojCacheError("MPROJ_UNIT_CASE: unit owner differs from dispatcher")
    automaton = prepared.automaton if prepared else MprojPairedExitAutomaton(unit)
    harness = prepared.harness if prepared else MprojDifferentialHarness(
        MprojRuntimeStateContract(runner.dispatcher)
    )
    source_end = prepared.source_end if prepared else max(
        item.guest_pc + item.size for item in unit.source_instructions
    )
    case = harness.make_case(
        target=target,
        initial_state=state.boundary,
        source_end_guest_pc=source_end,
        deterministic_seed=deterministic_seed,
        entry_contract_id=(entry_anchor.anchor_id if entry_anchor is not None else None),
        expected_exit_reasons=tuple(
            value for value in MprojExitReason if value is not MprojExitReason.PROCESS_EXIT
        ),
    )
    source_run = runner.run_arm(
        target=target,
        state=state,
        paired_exit_automaton=automaton,
        entry_anchor=entry_anchor,
        fault_scenario=fault_scenario,
        exclusive_monitor_outcome=exclusive_monitor_outcome,
        instruction_limit=instruction_limit,
    )
    source_fault_address = None
    if fault_scenario is not None:
        source_fault = source_run.fault
        if isinstance(source_fault, dict) and source_fault.get("address") is not None:
            source_fault_address = int(str(source_fault["address"]), 0)
    cache_run = runner.run_cache(
        target=target,
        state=state,
        paired_exit_automaton=automaton,
        entry_anchor=entry_anchor,
        fault_scenario=fault_scenario,
        semantic_fault_address_override=source_fault_address,
        exclusive_monitor_outcome=exclusive_monitor_outcome,
        instruction_limit=instruction_limit,
    )
    if isinstance(cache_run, bool):  # pragma: no cover - probe-only return is disabled
        raise MprojCacheError("MPROJ_UNIT_CASE: cache execution returned a probe")
    _validate_fault_observation(
        unit=unit,
        fault_obligation_id=fault_obligation_id,
        cache_run=cache_run,
        source_run=source_run,
    )
    _validate_exclusive_monitor_observation(
        unit=unit,
        cache_run=cache_run,
        source_run=source_run,
        requested_outcome=exclusive_monitor_outcome,
    )
    paired_result = automaton.compare(
        cache_token=automaton.token_from_id(
            str(cache_run.typed_exit["paired_exit_token_id"])
        ),
        source_token=automaton.token_from_id(
            str(source_run.typed_exit["paired_exit_token_id"])
        ),
    )
    if paired_result.matched:
        cache_run = runner.project_reordered_fault_memory_run(
            target=target,
            initial=state,
            unit=unit,
            cache_run=cache_run,
            source_run=source_run,
            fault_id=fault_obligation_id,
        ) if fault_obligation_id is not None else cache_run
        source_run = runner.project_independently_paired_source_run(
            target=target,
            initial=state,
            cache_run=cache_run,
            source_run=source_run,
            paired_exit_result=paired_result,
        )
    cache_observation = observation_from_emulator_run(
        case=case,
        run=cache_run,
        source_sha256=runner.source_sha256,
        cache_sha256=runner.cache.sha256,
    )
    source_observation = observation_from_emulator_run(
        case=case,
        run=source_run,
        source_sha256=runner.source_sha256,
        cache_sha256=runner.cache.sha256,
    )
    result = harness.compare(
        case=case,
        source=source_observation,
        cache=cache_observation,
        paired_exit_result=paired_result,
    )
    return MprojVerificationUnitCaseExecution(
        unit_id=unit.unit_id,
        automaton_id=automaton.automaton_id,
        state_obligation_id=state_obligation_id,
        fault_obligation_id=fault_obligation_id,
        recipe_id=recipe_id,
        case=case,
        cache_run=cache_run,
        source_run=source_run,
        cache_observation=cache_observation,
        source_observation=source_observation,
        paired_exit_result=paired_result,
        differential_result=result,
    )


def _validate_fault_observation(
    *,
    unit: MprojVerificationUnit,
    fault_obligation_id: str | None,
    cache_run: MprojEmulatorRun,
    source_run: MprojEmulatorRun,
) -> None:
    """Never label a normal execution as satisfying a focused fault."""

    if fault_obligation_id is None:
        return
    expected_ordinal = next(
        (
            int(item.get("access_event_ordinal", -1))
            for item in unit.memory_accesses
            if str(item.get("fault_id")) == fault_obligation_id
        ),
        -1,
    )
    for side, run in (("cache", cache_run), ("source", source_run)):
        if (
            run.exit_reason is not MprojExitReason.FAULT_RESTART
            or run.fault is None
            or str(run.typed_exit.get("edge_id")) != fault_obligation_id
        ):
            observed_edge = str(run.typed_exit.get("edge_id"))
            observed_ordinal = next(
                (
                    int(item.get("access_event_ordinal", -1))
                    for item in unit.memory_accesses
                    if str(item.get("fault_id")) == observed_edge
                ),
                -1,
            )
            if observed_ordinal < 0:
                observed_offset = run.typed_exit.get("cache_instruction_offset")
                observed_guest_pc = run.typed_exit.get("guest_pc")
                fallback = {
                    int(item.get("access_event_ordinal", -1))
                    for item in unit.memory_accesses
                    if (
                        observed_offset is not None
                        and int(item.get("cache_instruction_offset", -1))
                        == int(observed_offset)
                    )
                    or (
                        observed_guest_pc is not None
                        and int(str(item.get("source_guest_pc")), 0)
                        == int(str(observed_guest_pc), 0)
                    )
                }
                if len(fallback) == 1:
                    observed_ordinal = next(iter(fallback))
            projection = run.typed_exit.get("paired_access_live_in") or {}
            raise MprojCacheError(
                "MPROJ_UNIT_CASE_FAULT: requested restart edge was not observed "
                f"side={side} exit={run.exit_reason.value} "
                f"fault={run.fault is not None} "
                "edge_match="
                f"{observed_edge == fault_obligation_id} "
                f"expected_access={expected_ordinal} "
                f"observed_access={observed_ordinal} "
                f"address={run.fault.get('address') if run.fault else None} "
                f"emulator={run.typed_exit.get('emulator_fault_address')} "
                f"decoded={run.typed_exit.get('decoded_fault_address')} "
                "projection_offset="
                f"{projection.get('cache_instruction_offset')} "
                f"semantic={projection.get('semantic_address')} "
                f"materialized={projection.get('materialized_value')}"
            )


def _validate_exclusive_monitor_observation(
    *,
    unit: MprojVerificationUnit,
    cache_run: MprojEmulatorRun,
    source_run: MprojEmulatorRun,
    requested_outcome: str,
) -> None:
    """Require monitor recipes to observe the requested architectural status."""

    if requested_outcome == "natural":
        return
    expected = 0 if requested_outcome == "success" else 1
    registers = {
        str(item.get("source_status_result_register") or "").lower()
        for item in unit.memory_accesses
        if item.get("semantic_kind") == "exclusive-write"
    }
    if not registers:
        raise MprojCacheError(
            "MPROJ_UNIT_CASE_EXCLUSIVE: monitor recipe has no status register"
        )
    for name in registers:
        if not name.startswith("r") or not name[1:].isdigit():
            raise MprojCacheError(
                "MPROJ_UNIT_CASE_EXCLUSIVE: status register is not architectural"
            )
        index = int(name[1:])
        if not 0 <= index < 15:
            raise MprojCacheError(
                "MPROJ_UNIT_CASE_EXCLUSIVE: status register is outside r0-r14"
            )
        source_value = source_run.final_state.boundary.gpr_r0_r14[index]
        cache_value = cache_run.final_state.boundary.gpr_r0_r14[index]
        if source_value != expected or cache_value != expected:
            raise MprojCacheError(
                "MPROJ_UNIT_CASE_EXCLUSIVE: requested monitor outcome was not observed"
            )


def merge_mproj_differential_campaigns(
    shards: Iterable[tuple[dict[str, Any], Iterable[dict[str, Any]]]],
) -> MprojDifferentialCampaign:
    """Validate and merge disjoint retained campaign promotion shards."""

    values = []
    common: dict[str, Any] | None = None
    seen_campaigns: set[str] = set()
    seen_records: set[tuple[str, int]] = set()
    for report, promotion_values in shards:
        report_body = {key: value for key, value in report.items() if key != "report_id"}
        if report.get("report_id") != stable_digest(report_body):
            raise MprojCacheError("MPROJ_CAMPAIGN_MERGE: shard report identity is invalid")
        campaign_body = {
            key: report.get(key)
            for key in (
                "schema_version",
                "campaign_version",
                "cache_sha256",
                "source_sha256",
                "runtime_sha256",
                "backend_id",
                "boundary_projection_manifest_id",
                "closure_id",
                "master_seed",
                "recipe_ids_digest",
                "selected_decision_ids_digest",
                "selection_manifest_id",
                "fault_scenario_suite_id",
                "required_fault_scenario_ids_digest",
                "fault_scenario_planning_failures",
                "instruction_limit",
            )
        }
        if (
            report.get("campaign_version") != MPROJ_CAMPAIGN_VERSION
            or report.get("campaign_id") != stable_digest(campaign_body)
        ):
            raise MprojCacheError("MPROJ_CAMPAIGN_MERGE: shard campaign is invalid")
        campaign_id = str(report["campaign_id"])
        if campaign_id in seen_campaigns:
            raise MprojCacheError("MPROJ_CAMPAIGN_MERGE: duplicate shard campaign")
        seen_campaigns.add(campaign_id)
        identity = {
            key: report.get(key)
            for key in (
                "schema_version",
                "cache_sha256",
                "source_sha256",
                "runtime_sha256",
                "backend_id",
                "boundary_projection_manifest_id",
                "fault_scenario_suite_id",
                "closure_id",
                "master_seed",
                "instruction_limit",
            )
        }
        if common is None:
            common = identity
        elif common != identity:
            raise MprojCacheError("MPROJ_CAMPAIGN_MERGE: shard identities differ")
        promotions = tuple(promotion_values)
        if (
            report.get("selected_fragment_records") != len(promotions)
            or report.get("promotion_ids_digest")
            != stable_digest([item.get("promotion_id") for item in promotions])
        ):
            raise MprojCacheError("MPROJ_CAMPAIGN_MERGE: shard accounting differs")
        for promotion in promotions:
            body = {
                key: value for key, value in promotion.items() if key != "promotion_id"
            }
            if (
                promotion.get("promotion_id") != stable_digest(body)
                or promotion.get("campaign_id") != campaign_id
            ):
                raise MprojCacheError(
                    "MPROJ_CAMPAIGN_MERGE: shard promotion identity is invalid"
                )
            record_identity = (
                str(promotion.get("record_kind")),
                int(promotion.get("record_index", -1)),
            )
            if record_identity in seen_records:
                raise MprojCacheError("MPROJ_CAMPAIGN_MERGE: record appears in two shards")
            seen_records.add(record_identity)
            values.append((campaign_id, promotion))
    if common is None or not values:
        raise MprojCacheError("MPROJ_CAMPAIGN_MERGE: no promotion shards supplied")
    shard_ids = sorted(seen_campaigns)
    merge_identity = {
        **common,
        "campaign_version": MPROJ_CAMPAIGN_MERGE_VERSION,
        "shard_campaign_ids_digest": stable_digest(shard_ids),
        "shard_campaigns": len(shard_ids),
    }
    campaign_id = stable_digest(merge_identity)
    merged = []
    for shard_campaign_id, promotion in sorted(
        values, key=lambda item: (str(item[1]["record_kind"]), int(item[1]["record_index"]))
    ):
        body = {
            **{
                key: value
                for key, value in promotion.items()
                if key not in {"campaign_id", "promotion_id"}
            },
            "campaign_id": campaign_id,
            "shard_campaign_id": shard_campaign_id,
            "shard_promotion_id": promotion["promotion_id"],
        }
        merged.append({**body, "promotion_id": stable_digest(body)})
    e3_records = sum(bool(item["promoted"]) for item in merged)
    reason_counts = Counter(str(item["reason_code"]) for item in merged)
    report_body = {
        **merge_identity,
        "campaign_id": campaign_id,
        "status": "complete" if e3_records == len(merged) else "partial",
        "shard_campaign_ids": shard_ids,
        "selected_fragment_records": len(merged),
        "e3_fragment_records": e3_records,
        "lower_tier_fragment_records": len(merged) - e3_records,
        "promotion_reason_counts": dict(sorted(reason_counts.items())),
        "promotion_ids_digest": stable_digest(
            [item["promotion_id"] for item in merged]
        ),
        "policy": {
            "all_shard_reports_and_promotions_identity_validated": True,
            "duplicate_fragment_records_rejected": True,
            "per_fragment_completeness_proofs_preserved": True,
            "android_or_device_evidence_claimed": False,
        },
    }
    report = {**report_body, "report_id": stable_digest(report_body)}
    return MprojDifferentialCampaign((), (), (), tuple(merged), report)


def generate_mproj_state_recipes(
    master_seed: int,
) -> tuple[MprojGeneratedStateRecipe, ...]:
    """Generate a compact orthogonal suite covering architectural edge classes."""

    if master_seed < 0:
        raise MprojCacheError("MPROJ_CAMPAIGN_SEED: seed must be non-negative")
    specifications: list[tuple[str, str, str, int, int, str, str]] = []
    for pattern in (
        "zero",
        "one",
        "all_ones",
        "sign_boundary",
        "lane",
        "reverse_lane",
        "guest_data_pointers",
    ):
        specifications.append(
            (f"scalar:{pattern}", pattern, "none", 0, 0, "zero", "incrementing")
        )
    for path in ("cached", "uncached"):
        specifications.append(
            (
                f"runtime_resolver:{path}",
                "guest_data_pointers",
                "none",
                0,
                0,
                "zero",
                "incrementing",
            )
        )
    # Small comparison boundaries occur frequently in translated switch,
    # loop, and clamp paths.  Uniform values make every guest GPR take each
    # boundary without adding record-specific register guesses.
    for value in (2, 5, 8, 9, 10, 15, 16, 31):
        pattern = f"branch_{value}"
        specifications.append(
            (f"path:{pattern}", pattern, "none", 0, 0, "lane", "incrementing")
        )
    # Pairwise register images cover common packed-u16 arithmetic followed by
    # a small selector.  The four values straddle sum/high-half comparisons
    # without making the campaign depend on a particular fragment index.
    for pattern in (
        "packed_sum_17_selector_1",
        "packed_high_16_selector_1",
        "packed_high_16_selector_5",
        "packed_15_2_selector_5",
    ):
        specifications.append(
            (f"path:{pattern}", pattern, "none", 0, 0, "lane", "incrementing")
        )
    for pattern in (
        "guest_data_aligned",
        "guest_data_misaligned",
        "guest_stack_aligned",
        "guest_stack_misaligned",
    ):
        specifications.append(
            (f"pointer:{pattern}", "lane", pattern, 0, 0, "lane", "incrementing")
        )
    for nzcv in range(16):
        specifications.append(
            (f"nzcv:{nzcv:x}", "lane", "none", nzcv, 0, "lane", "incrementing")
        )
    fpscr_modes = (
        ("nearest", 0),
        ("plus_infinity", 1 << 22),
        ("minus_infinity", 2 << 22),
        ("toward_zero", 3 << 22),
        ("flush_to_zero", 1 << 24),
        ("default_nan", 1 << 25),
        ("exception_masks", 0x1F00),
    )
    for name, fpscr in fpscr_modes:
        specifications.append(
            (f"fpscr:{name}", "lane", "none", 0, fpscr, "lane", "incrementing")
        )
    for pattern in (
        "zero",
        "signed_zero",
        "infinity",
        "nan",
        "denormal",
        "lane",
        "random",
    ):
        specifications.append(
            (f"vector:{pattern}", "lane", "none", 0, 0, pattern, "incrementing")
        )
    specifications.append(
        (
            "path:finite_branch_threshold",
            "lane",
            "none",
            0,
            0,
            "finite_branch_threshold",
            "incrementing",
        )
    )
    specifications.append(
        (
            "path:finite_branch_threshold_zero",
            "zero",
            "none",
            0,
            0,
            "finite_branch_threshold",
            "incrementing",
        )
    )
    for value in (8, 9, 10):
        specifications.append(
            (
                f"path:bounded_table_byte_{value}",
                "bounded_table_base",
                "none",
                0,
                0,
                "lane",
                f"byte_{value}",
            )
        )
    specifications.append(
        (
            "path:writable_global_object",
            "bounded_table_base",
            "none",
            0,
            0,
            "lane",
            "byte_9_split_word_1",
        )
    )
    for pattern in ("zero", "ones", "incrementing", "random"):
        specifications.append(
            (f"memory:{pattern}", "lane", "none", 0, 0, "lane", pattern)
        )
    for family in (
        "atomic:monitor_success",
        "atomic:monitor_failure",
        "atomic:rmw",
    ):
        specifications.append(
            (family, "lane", "none", 0, 0, "lane", "incrementing")
        )
    for family in ("cpsr_q:clear", "cpsr_q:set"):
        specifications.append(
            (family, "lane", "none", 0, 0, "lane", "incrementing")
        )
    for family in ("runtime_ras:empty", "runtime_ras:nonempty"):
        specifications.append(
            (family, "lane", "none", 0, 0, "lane", "incrementing")
        )
    # Append new families so existing recipe ordinals and cache keys remain
    # unchanged.
    for ge in (0x0, 0x5, 0xA, 0xF):
        specifications.append(
            (f"cpsr_ge:{ge:x}", "lane", "none", 0, 0, "lane", "incrementing")
        )
    return tuple(
        MprojGeneratedStateRecipe(
            ordinal=ordinal,
            seed=_derived_seed(master_seed, family),
            family=family,
            scalar_pattern=scalar,
            pointer_pattern=pointer,
            nzcv=nzcv,
            fpscr=fpscr,
            vector_pattern=vector,
            memory_pattern=memory,
            elf_memory_pattern=(
                "bss_pointer_roots_to_guest_data"
                if memory == "byte_9_split_word_1"
                else "original"
            ),
        )
        for ordinal, (
            family,
            scalar,
            pointer,
            nzcv,
            fpscr,
            vector,
            memory,
        ) in enumerate(specifications)
    )


def mproj_state_recipe_from_record(
    record: dict[str, Any],
) -> MprojGeneratedStateRecipe:
    """Strictly reconstruct and identity-check one persisted generator recipe."""

    try:
        recipe = MprojGeneratedStateRecipe(
            ordinal=int(record["ordinal"]),
            seed=int(record["seed"]),
            family=str(record["family"]),
            scalar_pattern=str(record["scalar_pattern"]),
            pointer_pattern=str(record["pointer_pattern"]),
            nzcv=int(record["nzcv"]),
            fpscr=_integer(record["fpscr"]),
            vector_pattern=str(record["vector_pattern"]),
            memory_pattern=str(record["memory_pattern"]),
            elf_memory_pattern=str(record["elf_memory_pattern"]),
        )
    except (KeyError, TypeError, ValueError) as error:
        raise MprojCacheError("MPROJ_CAMPAIGN_RECIPE: invalid record") from error
    if (
        record.get("schema_version") != MPROJ_CAMPAIGN_SCHEMA_VERSION
        or record.get("recipe_id") != recipe.recipe_id
    ):
        raise MprojCacheError("MPROJ_CAMPAIGN_RECIPE: stale recipe identity")
    return recipe


def materialize_mproj_generated_state(
    *, key: MprojDispatchKey, recipe: MprojGeneratedStateRecipe
) -> MprojConcreteState:
    """Replay a recipe into exact guest registers, vector bytes, and memory."""
    return _materialize_mproj_generated_state(key=key, recipe=recipe)


def _materialize_mproj_generated_state(
    *, key, recipe, state_factory=MprojConcreteState,
):

    vector_image = _vector_image(recipe)
    data = _memory_image(recipe, "guest_data")
    stack_data = _memory_image(recipe, "guest_stack")
    memory = (
        MprojConcreteMemoryRegion("guest_data", GUEST_DATA_BASE, data),
        MprojConcreteMemoryRegion("guest_stack", GUEST_STACK_BASE, stack_data),
    )
    registers = _scalar_registers(recipe.scalar_pattern)
    stack_pointer = GUEST_STACK_BASE + GUEST_REGION_SIZE // 2
    registers[13] = stack_pointer
    registers[14] = 0x2000_0000 | int(key.isa_state is MprojIsaState.THUMB)
    pointer = {
        "none": None,
        "guest_data_aligned": GUEST_DATA_BASE + 0x100,
        "guest_data_misaligned": GUEST_DATA_BASE + 0x103,
        "guest_stack_aligned": stack_pointer + 0x100,
        "guest_stack_misaligned": stack_pointer + 0x103,
    }[recipe.pointer_pattern]
    if pointer is not None:
        registers[0] = pointer
        registers[1] = pointer + (16 if pointer % 4 == 0 else 5)
    cpsr = (
        0x10
        | (recipe.nzcv << 28)
        | (1 << 5 if key.isa_state is MprojIsaState.THUMB else 0)
    )
    boundary = MprojBoundaryState(
        key=key,
        gpr_r0_r14=tuple(registers),
        cpsr=cpsr,
        fpscr=recipe.fpscr,
        vector_registers_sha256=hashlib.sha256(vector_image).hexdigest(),
        guest_stack=MprojGuestStack(
            stack_pointer,
            GUEST_STACK_BASE,
            GUEST_STACK_BASE + GUEST_REGION_SIZE,
        ),
        ras=(),
        memory=tuple(item.state_record() for item in memory),
        thread=MprojThreadState(
            thread_token=f"mproj-campaign-{recipe.seed:016x}",
            generation=0,
            guest_tls=GUEST_DATA_BASE + 0x80,
            signal_mask=0,
        ),
    )
    return state_factory(boundary, vector_image, memory)


def _materialize_campaign_state(
    *,
    runner: MprojUnicornBoundaryRunner,
    key: MprojDispatchKey,
    recipe: MprojGeneratedStateRecipe,
) -> MprojConcreteState:
    state = materialize_mproj_generated_state(key=key, recipe=recipe)
    return runner.materialize_writable_elf_state(
        state, pattern=recipe.elf_memory_pattern
    )


def _materialize_fault_scenario_state(
    *,
    key: MprojDispatchKey,
    recipe: MprojGeneratedStateRecipe,
    scenario: MprojFaultScenario,
    runner: MprojUnicornBoundaryRunner | None = None,
) -> MprojConcreteState:
    state = (
        materialize_mproj_generated_state(key=key, recipe=recipe)
        if runner is None
        else _materialize_campaign_state(runner=runner, key=key, recipe=recipe)
    )
    return _materialize_fault_scenario_from_base(state=state, scenario=scenario)


def _fault_materialization_registers(
    state: MprojConcreteState, scenario: MprojFaultScenario
) -> tuple[int, ...]:
    registers = list(state.boundary.gpr_r0_r14)
    if scenario.materialization_mode == "uniform_bounded":
        for index in range(13):
            registers[index] = GUEST_DATA_BASE + 0x100 + index * 4
    elif scenario.materialization_mode == "single_bounded_pointer":
        for index in range(13):
            registers[index] = 0
        assert scenario.materialization_pointer_register is not None
        registers[scenario.materialization_pointer_register] = (
            scenario.materialization_register_value
        )
    elif scenario.materialization_mode == "single_scalar":
        for index in range(13):
            registers[index] = 0
        assert scenario.materialization_pointer_register is not None
        registers[scenario.materialization_pointer_register] = (
            scenario.materialization_register_value
        )
    elif scenario.materialization_mode == "generated":
        pass
    else:  # pragma: no cover - validated by MprojFaultScenario
        raise MprojCacheError(
            "MPROJ_FAULT_SCENARIO_MATERIALIZATION: unknown mode"
        )
    return tuple(registers)


def _materialize_fault_scenario_from_base(
    *, state: MprojConcreteState, scenario: MprojFaultScenario
) -> MprojConcreteState:
    registers = _fault_materialization_registers(state, scenario)
    memory = tuple(
        replace(
            region,
            data=(
                scenario.materialization_memory_word.to_bytes(4, "little")
                * (len(region.data) // 4)
                + scenario.materialization_memory_word.to_bytes(4, "little")[
                    : len(region.data) % 4
                ]
            ),
        )
        if region.name == "guest_data"
        else region
        for region in state.memory
    )
    return replace(
        state,
        boundary=replace(
            state.boundary,
            gpr_r0_r14=registers,
            memory=tuple(
                item.state_record()
                for item in sorted(memory, key=lambda value: value.start)
            ),
        ),
        memory=memory,
    )


def _fault_materialization_candidates(
    scenario: MprojFaultScenario,
    *,
    recipe_id: str,
    words: tuple[int, ...],
) -> Iterable[MprojFaultScenario]:
    for word in words:
        yield scenario.with_materialization(
            mode="generated",
            pointer_register=None,
            register_value=0,
            memory_word=word,
            recipe_id=recipe_id,
        )
    for word in words:
        yield scenario.with_materialization(
            mode="uniform_bounded",
            pointer_register=None,
            register_value=0,
            memory_word=word,
            recipe_id=recipe_id,
        )
    for register in range(13):
        for word in words:
            yield scenario.with_materialization(
                mode="single_bounded_pointer",
                pointer_register=register,
                register_value=GUEST_DATA_BASE + 0x100,
                memory_word=word,
                recipe_id=recipe_id,
            )


def _fault_scalar_materialization_candidates(
    scenario: MprojFaultScenario,
    *,
    recipe_id: str,
) -> Iterable[MprojFaultScenario]:
    values = tuple(
        value
        for shift in range(32)
        for value in (
            (1 << shift) & 0xFFFF_FFFF,
            (-(1 << shift)) & 0xFFFF_FFFF,
        )
    )
    # Callee-saved r4 is the most common surviving arithmetic base after the
    # generated bounded-pointer profiles have failed.  This is only ordering;
    # every general-purpose guest register remains in the bounded search.
    for register in (4, 0, 1, 2, 3, 5, 6, 7, 8, 9, 10, 11, 12):
        for value in values:
            yield scenario.with_materialization(
                mode="single_scalar",
                pointer_register=register,
                register_value=value,
                memory_word=0,
                recipe_id=recipe_id,
            )


def _select_fault_scenario_materialization(
    *,
    runner: MprojUnicornBoundaryRunner,
    target: MprojDispatchTarget,
    key: MprojDispatchKey,
    recipes: tuple[MprojGeneratedStateRecipe, ...],
    scenario: MprojFaultScenario,
    instruction_limit: int,
    ras_depth: int = 0,
) -> MprojFaultScenario:
    if not recipes:
        raise MprojCacheError("MPROJ_FAULT_SCENARIO_RECIPE: state suite is empty")
    probe_limit = 2_048
    probes = 0
    all_words = (0, 1, 9, 10, 0xFFFF_FFFF, GUEST_DATA_BASE + 0x100)
    def try_candidates(
        base_recipe: MprojGeneratedStateRecipe,
        candidates: Iterable[MprojFaultScenario],
    ) -> MprojFaultScenario | None:
        nonlocal probes
        recipe = replace(
            base_recipe,
            seed=scenario.deterministic_seed,
            family=f"fault:{scenario.fault_id}",
        )
        base_state = _materialize_campaign_state(
            runner=runner, key=key, recipe=recipe
        )
        if ras_depth:
            base_state = runner.materialize_ras_state(base_state, depth=ras_depth)
        memory_templates: dict[int, MprojConcreteState] = {}
        for candidate in candidates:
            if probes >= probe_limit:
                return None
            probes += 1
            template = memory_templates.get(candidate.materialization_memory_word)
            if template is None:
                template = _materialize_fault_scenario_from_base(
                    state=base_state, scenario=candidate
                )
                memory_templates[candidate.materialization_memory_word] = template
            state = replace(
                template,
                boundary=replace(
                    template.boundary,
                    gpr_r0_r14=_fault_materialization_registers(
                        base_state, candidate
                    ),
                ),
            )
            reached = runner.probe_cache_fault_scenario(
                target=target,
                state=state,
                instruction_limit=instruction_limit,
                fault_scenario=candidate,
            )
            if reached:
                return candidate
        return None

    first_recipe = recipes[0]
    selected = try_candidates(
        first_recipe,
        _fault_materialization_candidates(
            scenario,
            recipe_id=first_recipe.recipe_id,
            words=all_words,
        ),
    )
    if selected is not None:
        return selected
    for base_recipe in recipes[1:]:
        selected = try_candidates(
            base_recipe,
            _fault_materialization_candidates(
                scenario,
                recipe_id=base_recipe.recipe_id,
                words=(0,),
            ),
        )
        if selected is not None:
            return selected
    # Scalar fallback often exists to steer arithmetic fed by live vector
    # state.  Try vector-bearing recipes before redundant all-zero vector
    # recipes, while retaining every recipe in deterministic order.
    scalar_recipes = sorted(
        recipes, key=lambda item: item.vector_pattern == "zero"
    )
    for base_recipe in scalar_recipes:
        selected = try_candidates(
            base_recipe,
            _fault_scalar_materialization_candidates(
                scenario, recipe_id=base_recipe.recipe_id
            ),
        )
        if selected is not None:
            return selected
    for base_recipe in recipes[1:]:
        selected = try_candidates(
            base_recipe,
            _fault_materialization_candidates(
                scenario,
                recipe_id=base_recipe.recipe_id,
                words=all_words[1:],
            ),
        )
        if selected is not None:
            return selected
    raise MprojCacheError(
        "MPROJ_FAULT_SCENARIO_UNREACHABLE: no bounded materialization reached "
        f"cache instruction {scenario.cache_instruction_offset} after "
        f"{probes} probes"
    )


def run_mproj_differential_campaign(
    *,
    runner: MprojUnicornBoundaryRunner,
    static_closure_report: dict[str, Any],
    static_closure_records: Iterable[dict[str, Any]],
    master_seed: int,
    recipes: Iterable[MprojGeneratedStateRecipe] | None = None,
    fragment_indices: Iterable[int] | None = None,
    instruction_limit: int = 1_000,
    progress_callback: Callable[[dict[str, Any]], None] | None = None,
    selection_manifest_id: str | None = None,
) -> MprojDifferentialCampaign:
    """Run cache first, replay ARM to its boundary, and decide complete E3."""

    if instruction_limit <= 0:
        raise MprojCacheError("MPROJ_CAMPAIGN_LIMIT: limit must be positive")
    decisions = _validated_closure_records(
        runner=runner,
        report=static_closure_report,
        records=static_closure_records,
    )
    recipe_values = tuple(
        generate_mproj_state_recipes(master_seed) if recipes is None else recipes
    )
    if not recipe_values:
        raise MprojCacheError("MPROJ_CAMPAIGN_RECIPE: state suite is empty")
    recipe_ids = [item.recipe_id for item in recipe_values]
    if len(set(recipe_ids)) != len(recipe_ids):
        raise MprojCacheError("MPROJ_CAMPAIGN_RECIPE: duplicate recipe identity")
    requested = None if fragment_indices is None else tuple(fragment_indices)
    if requested is not None and (
        len(set(requested)) != len(requested) or any(value < 0 for value in requested)
    ):
        raise MprojCacheError("MPROJ_CAMPAIGN_SELECTION: invalid fragment selection")
    by_index = {
        int(item["record_index"]): item
        for item in decisions
        if item["record_kind"] == "fragment"
    }
    selected_indices = (
        sorted(
            index
            for index, item in by_index.items()
            if bool(item["promoted"])
        )
        if requested is None
        else list(requested)
    )
    if any(index not in by_index for index in selected_indices):
        raise MprojCacheError(
            "MPROJ_CAMPAIGN_SELECTION: fragment lacks a closure decision"
        )
    selected = [by_index[index] for index in selected_indices]
    effective_selection_manifest_id = selection_manifest_id or stable_digest(
        {
            "kind": "explicit_or_all_promoted_indices",
            "record_indices": selected_indices,
            "decision_ids": [item["decision_id"] for item in selected],
        }
    )
    planning_next_percent = 10

    def emit_planning_progress(
        *, completed: int, record_index: int | None = None
    ) -> None:
        nonlocal planning_next_percent
        if progress_callback is None:
            return
        total = len(selected)
        if completed:
            reached = 100 if not total else completed * 100 // total
            if reached < planning_next_percent:
                return
            while planning_next_percent <= reached:
                planning_next_percent += 10
        progress_callback(
            {
                "schema_version": MPROJ_CAMPAIGN_SCHEMA_VERSION,
                "campaign_id": None,
                "phase": "planning_fault_scenarios",
                "completed_fragment_records": completed,
                "total_fragment_records": total,
                "actual_percent": (
                    100.0 if not total else round(completed * 100 / total, 6)
                ),
                "last_record_index": record_index,
                "cases": 0,
                "observations": 0,
                "results": 0,
                "case_status_counts": {},
            }
        )

    emit_planning_progress(completed=0)
    fault_scenarios_by_index: dict[int, tuple[MprojFaultScenario, ...]] = {}
    fault_planning_failures: dict[int, str] = {}
    for planned, decision in enumerate(selected, 1):
        index = int(decision["record_index"])
        required_faults = _required_fault_outcomes(decision)
        typed_boundary_requirements = _typed_boundary_requirements(decision)
        if not required_faults:
            fault_scenarios_by_index[index] = ()
            emit_planning_progress(completed=planned, record_index=index)
            continue
        fragment = runner.cache.fragments[index]
        scenarios = build_mproj_fault_scenarios(
            fragment_index=index,
            decision_id=str(decision["decision_id"]),
            key=_key_from_record(decision["key"]),
            metadata=fragment.metadata,
            events=runner._fragment_metadata_events(index),
            required_faults=required_faults,
            access_classes=runner.fault_access_classes(index),
            master_seed=master_seed,
        )
        key = _key_from_record(decision["key"])
        target = runner.dispatcher.require(key)
        try:
            ras_required = _decision_requires_ras(decision)
            fault_scenarios_by_index[index] = tuple(
                _select_fault_scenario_materialization(
                    runner=runner,
                    target=target,
                    key=key,
                    recipes=recipe_values,
                    scenario=scenario,
                    instruction_limit=instruction_limit,
                    ras_depth=NATIVE_RAS_MAX_ENTRIES if ras_required else 0,
                )
                for scenario in scenarios
            )
        except MprojCacheError as error:
            if not str(error).startswith("MPROJ_FAULT_SCENARIO_UNREACHABLE:"):
                raise
            fault_scenarios_by_index[index] = ()
            fault_planning_failures[index] = str(error)
        emit_planning_progress(completed=planned, record_index=index)
    all_fault_scenarios = tuple(
        scenario
        for index in selected_indices
        for scenario in fault_scenarios_by_index.get(index, ())
    )
    campaign_body = {
        "schema_version": MPROJ_CAMPAIGN_SCHEMA_VERSION,
        "campaign_version": MPROJ_CAMPAIGN_VERSION,
        "cache_sha256": runner.cache.sha256,
        "source_sha256": runner.source_sha256,
        "runtime_sha256": runner.runtime_sha256,
        "backend_id": runner.backend_id,
        "boundary_projection_manifest_id": runner.projection_manifest_id,
        "closure_id": static_closure_report["closure_id"],
        "master_seed": master_seed,
        "recipe_ids_digest": stable_digest(recipe_ids),
        "selected_decision_ids_digest": stable_digest(
            [item["decision_id"] for item in selected]
        ),
        "selection_manifest_id": effective_selection_manifest_id,
        "fault_scenario_suite_id": mproj_fault_scenario_suite_id(
            all_fault_scenarios
        ),
        "required_fault_scenario_ids_digest": stable_digest(
            [item.scenario_id for item in all_fault_scenarios]
        ),
        "fault_scenario_planning_failures": [
            {
                "record_index": index,
                "decision_id": by_index[index]["decision_id"],
                "reason": reason,
            }
            for index, reason in sorted(fault_planning_failures.items())
        ],
        "instruction_limit": instruction_limit,
    }
    campaign_id = stable_digest(campaign_body)
    harness = MprojDifferentialHarness(MprojRuntimeStateContract(runner.dispatcher))
    case_records: list[dict[str, Any]] = []
    observation_records: list[dict[str, Any]] = []
    result_records: list[dict[str, Any]] = []
    promotion_records: list[dict[str, Any]] = []
    case_statuses: Counter[str] = Counter()
    passing: dict[int, list[dict[str, Any]]] = {
        index: [] for index in selected_indices
    }
    passing_fault_scenarios: dict[int, set[str]] = {
        index: set() for index in selected_indices
    }

    next_progress_percent = 10

    def emit_progress(
        *, completed: int, phase: str, record_index: int | None = None
    ) -> None:
        nonlocal next_progress_percent
        if progress_callback is None:
            return
        total = len(selected)
        if phase == "running" and completed:
            reached = 100 if not total else completed * 100 // total
            if reached < next_progress_percent:
                return
            while next_progress_percent <= reached:
                next_progress_percent += 10
        progress_callback(
            {
                "schema_version": MPROJ_CAMPAIGN_SCHEMA_VERSION,
                "campaign_id": campaign_id,
                "phase": phase,
                "completed_fragment_records": completed,
                "total_fragment_records": total,
                "actual_percent": (
                    100.0 if not total else round(completed * 100 / total, 6)
                ),
                "last_record_index": record_index,
                "cases": len(case_records),
                "observations": len(observation_records),
                "results": len(result_records),
                "case_status_counts": dict(sorted(case_statuses.items())),
            }
        )

    emit_progress(completed=0, phase="running")

    for completed, decision in enumerate(selected, 1):
        fragment_index = int(decision["record_index"])
        eligible, eligibility_reason = _campaign_eligibility(decision)
        if not eligible:
            emit_progress(
                completed=completed,
                phase="running",
                record_index=fragment_index,
            )
            continue
        key = _key_from_record(decision["key"])
        target = runner.dispatcher.require(key)
        if target.fragment_index != fragment_index:
            raise MprojCacheError("MPROJ_CAMPAIGN_SELECTION: dispatcher target is stale")
        required_outcomes = {
            str(item["outcome_id"])
            for item in decision["dependencies"]["cfg"][
                "required_path_outcomes"
            ]
        }
        required_exits = {
            str(item["exit_id"])
            for item in decision["dependencies"]["cfg"]["required_exits"]
        }
        required_faults = _required_fault_outcomes(decision)
        for recipe in recipe_values:
            state = _materialize_campaign_state(
                runner=runner, key=key, recipe=recipe
            )
            if _decision_requires_ras(decision):
                state = runner.materialize_ras_state(
                    state, depth=recipe.ordinal % (NATIVE_RAS_MAX_ENTRIES + 1)
                )
            case = harness.make_case(
                target=target,
                initial_state=state.boundary,
                source_end_guest_pc=key.guest_pc
                + (4 if key.isa_state is MprojIsaState.ARM else 2),
                deterministic_seed=recipe.seed,
                expected_exit_reasons=tuple(
                    value
                    for value in MprojExitReason
                    if value is not MprojExitReason.PROCESS_EXIT
                ),
            )
            case_record = _campaign_case_record(
                campaign_id=campaign_id,
                decision=decision,
                recipe=recipe,
                state=state,
                case=case,
            )
            case_records.append(case_record)
            try:
                cache_run = runner.run_cache(
                    target=target,
                    state=state,
                    instruction_limit=instruction_limit,
                    typed_boundary_requirements=typed_boundary_requirements,
                )
                cache_observation = observation_from_emulator_run(
                    case=case,
                    run=cache_run,
                    source_sha256=runner.source_sha256,
                    cache_sha256=runner.cache.sha256,
                )
                observation_records.append(
                    _campaign_observation_record(
                        campaign_id=campaign_id,
                        campaign_case_id=case_record["campaign_case_id"],
                        observation=cache_observation,
                        run=cache_run,
                    )
                )
                if not _cache_exit_is_comparable(cache_run):
                    reason = _excluded_cache_exit_reason(cache_run)
                    result_records.append(
                        _noncomparison_result(
                            campaign_id=campaign_id,
                            campaign_case_id=case_record["campaign_case_id"],
                            case=case,
                            cache_run=cache_run,
                            status="excluded",
                            reason_code=reason,
                        )
                    )
                    case_statuses["excluded"] += 1
                    continue
                stop_pcs = (
                    frozenset({cache_run.next_key.guest_pc})
                    if cache_run.exit_reason
                    in {
                        MprojExitReason.FRAGMENT_EXIT,
                        MprojExitReason.FUTURE,
                        MprojExitReason.RUNTIME_HELPER,
                    }
                    and cache_run.next_key is not None
                    else frozenset()
                )
                source_run = runner.run_arm(
                    target=target,
                    state=state,
                    stop_guest_pcs=stop_pcs,
                    exit_bindings_index=(
                        cache_run.next_key.bindings_index
                        if cache_run.next_key is not None
                        else key.bindings_index
                    ),
                    boundary_projection=cache_run.boundary_projection,
                    typed_boundary=(
                        cache_run.typed_exit
                        if cache_run.typed_exit.get("boundary_id") is not None
                        else None
                    ),
                    instruction_limit=instruction_limit,
                )
                source_observation = observation_from_emulator_run(
                    case=case,
                    run=source_run,
                    source_sha256=runner.source_sha256,
                    cache_sha256=runner.cache.sha256,
                )
                observation_records.append(
                    _campaign_observation_record(
                        campaign_id=campaign_id,
                        campaign_case_id=case_record["campaign_case_id"],
                        observation=source_observation,
                        run=source_run,
                    )
                )
                result = harness.compare(
                    case=case,
                    source=source_observation,
                    cache=cache_observation,
                )
                covered_outcomes = sorted(
                    required_outcomes
                    & {
                        str(item["outcome_id"])
                        for item in cache_run.branch_trace
                        if item.get("outcome_id") is not None
                    }
                )
                covered_exits = sorted(
                    _observed_exit_ids(
                        cache_run=cache_run,
                        requirements=decision["dependencies"]["cfg"][
                            "required_exits"
                        ],
                    )
                )
                covered_faults = sorted(
                    _observed_fault_ids(
                        cache_run=cache_run,
                        requirements=required_faults,
                    )
                )
                minimization = (
                    None
                    if result.passed
                    else minimize_mproj_differential_failure(
                        result=result,
                        source=source_observation,
                        cache=cache_observation,
                    )
                )
                result_record = _comparison_result_record(
                    campaign_id=campaign_id,
                    campaign_case_id=case_record["campaign_case_id"],
                    recipe_id=recipe.recipe_id,
                    result=result.as_record(),
                    source_run=source_run,
                    cache_run=cache_run,
                    covered_outcomes=covered_outcomes,
                    covered_exits=covered_exits,
                    covered_faults=covered_faults,
                    minimization=minimization,
                )
                result_records.append(result_record)
                case_statuses["passed" if result.passed else "failed"] += 1
                if result.passed:
                    passing[fragment_index].append(
                        {
                            "recipe_id": recipe.recipe_id,
                            "covered_outcomes": covered_outcomes,
                            "covered_exits": covered_exits,
                            "covered_faults": covered_faults,
                            "case": case,
                            "source": source_observation,
                            "cache": cache_observation,
                            "result_id": result.result_id,
                        }
                    )
            except MprojCacheError as error:
                result_records.append(
                    _execution_error_result(
                        campaign_id=campaign_id,
                        campaign_case_id=case_record["campaign_case_id"],
                        case=case,
                        error=error,
                    )
                )
                case_statuses["error"] += 1
        for scenario in fault_scenarios_by_index.get(fragment_index, ()):
            base_recipe = next(
                item
                for item in recipe_values
                if item.recipe_id == scenario.materialization_recipe_id
            )
            recipe = replace(
                base_recipe,
                ordinal=len(recipe_values),
                seed=scenario.deterministic_seed,
                family=f"fault:{scenario.fault_id}",
            )
            state = _materialize_fault_scenario_state(
                key=key,
                recipe=recipe,
                scenario=scenario,
                runner=runner,
            )
            if _decision_requires_ras(decision):
                state = runner.materialize_ras_state(
                    state, depth=NATIVE_RAS_MAX_ENTRIES
                )
            case = harness.make_case(
                target=target,
                initial_state=state.boundary,
                source_end_guest_pc=key.guest_pc
                + (4 if key.isa_state is MprojIsaState.ARM else 2),
                deterministic_seed=scenario.deterministic_seed,
                expected_exit_reasons=(MprojExitReason.FAULT_RESTART,),
            )
            case_record = _campaign_case_record(
                campaign_id=campaign_id,
                decision=decision,
                recipe=recipe,
                state=state,
                case=case,
                fault_scenario=scenario,
            )
            case_records.append(case_record)
            try:
                cache_run = runner.run_cache(
                    target=target,
                    state=state,
                    instruction_limit=instruction_limit,
                    fault_scenario=scenario,
                )
                source_run = runner.run_arm(
                    target=target,
                    state=state,
                    exit_bindings_index=(
                        cache_run.next_key.bindings_index
                        if cache_run.next_key is not None
                        else key.bindings_index
                    ),
                    instruction_limit=instruction_limit,
                    boundary_projection=cache_run.boundary_projection,
                    fault_scenario=scenario,
                )
                cache_observation = observation_from_emulator_run(
                    case=case,
                    run=cache_run,
                    source_sha256=runner.source_sha256,
                    cache_sha256=runner.cache.sha256,
                )
                source_observation = observation_from_emulator_run(
                    case=case,
                    run=source_run,
                    source_sha256=runner.source_sha256,
                    cache_sha256=runner.cache.sha256,
                )
                for observation, run in (
                    (cache_observation, cache_run),
                    (source_observation, source_run),
                ):
                    observation_records.append(
                        _campaign_observation_record(
                            campaign_id=campaign_id,
                            campaign_case_id=case_record["campaign_case_id"],
                            observation=observation,
                            run=run,
                        )
                    )
                result = harness.compare(
                    case=case,
                    source=source_observation,
                    cache=cache_observation,
                )
                covered_faults = sorted(
                    _observed_fault_ids(
                        cache_run=cache_run,
                        requirements=required_faults,
                    )
                )
                result_records.append(
                    _comparison_result_record(
                        campaign_id=campaign_id,
                        campaign_case_id=case_record["campaign_case_id"],
                        recipe_id=recipe.recipe_id,
                        result=result.as_record(),
                        source_run=source_run,
                        cache_run=cache_run,
                        covered_outcomes=[],
                        covered_exits=[],
                        covered_faults=covered_faults,
                        minimization=(
                            None
                            if result.passed
                            else minimize_mproj_differential_failure(
                                result=result,
                                source=source_observation,
                                cache=cache_observation,
                            )
                        ),
                    )
                )
                case_statuses["passed" if result.passed else "failed"] += 1
                if result.passed and scenario.fault_id in covered_faults:
                    passing_fault_scenarios[fragment_index].add(
                        scenario.scenario_id
                    )
                    passing[fragment_index].append(
                        {
                            "recipe_id": None,
                            "covered_outcomes": [],
                            "covered_exits": [],
                            "covered_faults": covered_faults,
                            "case": case,
                            "source": source_observation,
                            "cache": cache_observation,
                            "result_id": result.result_id,
                        }
                    )
            except MprojCacheError as error:
                result_records.append(
                    _execution_error_result(
                        campaign_id=campaign_id,
                        campaign_case_id=case_record["campaign_case_id"],
                        case=case,
                        error=error,
                    )
                )
                case_statuses["error"] += 1
        # Hook callbacks are removed by each runner invocation.  A collection
        # per fragment releases any remaining callback cycles without scanning
        # the corpus-scale closure object after every generated recipe.
        gc.collect()
        emit_progress(
            completed=completed,
            phase="running",
            record_index=fragment_index,
        )

    emit_progress(
        completed=len(selected),
        phase="finalizing",
        record_index=(selected_indices[-1] if selected_indices else None),
    )

    mutation_proofs: dict[tuple[str, int], dict[str, Any]] = {}
    preliminary: dict[int, bool] = {}
    for decision in selected:
        index = int(decision["record_index"])
        eligible, _ = _campaign_eligibility(decision)
        evidence = passing[index]
        required_outcomes = {
            str(item["outcome_id"])
            for item in decision["dependencies"].get("cfg", {}).get(
                "required_path_outcomes", []
            )
        }
        required_exits = {
            str(item["exit_id"])
            for item in decision["dependencies"].get("cfg", {}).get(
                "required_exits", []
            )
        }
        required_faults = set(_required_fault_outcomes(decision))
        passed_recipes = {
            str(item["recipe_id"])
            for item in evidence
            if item["recipe_id"] is not None
        }
        visited_outcomes = {
            value for item in evidence for value in item["covered_outcomes"]
        }
        visited_exits = {
            value for item in evidence for value in item["covered_exits"]
        }
        visited_faults = {
            value for item in evidence for value in item["covered_faults"]
        }
        complete = (
            eligible
            and index not in fault_planning_failures
            and passed_recipes == set(recipe_ids)
            and required_outcomes <= visited_outcomes
            and required_exits <= visited_exits
            and required_faults <= visited_faults
            and passing_fault_scenarios[index]
            == {
                item.scenario_id
                for item in fault_scenarios_by_index.get(index, ())
            }
        )
        preliminary[index] = complete
        if complete and evidence:
            key = _key_from_record(decision["key"])
            stratum = (key.isa_state.value, key.bindings_index)
            mutation_proofs.setdefault(
                stratum,
                _prove_comparator_mutations(
                    campaign_id=campaign_id,
                    stratum=stratum,
                    harness=harness,
                    evidence=evidence[0],
                ),
            )

    for decision in selected:
        index = int(decision["record_index"])
        key = _key_from_record(decision["key"])
        stratum = (key.isa_state.value, key.bindings_index)
        evidence = passing[index]
        passed_recipes = {
            str(item["recipe_id"])
            for item in evidence
            if item["recipe_id"] is not None
        }
        visited_outcomes = {
            value for item in evidence for value in item["covered_outcomes"]
        }
        visited_exits = {
            value for item in evidence for value in item["covered_exits"]
        }
        visited_faults = {
            value for item in evidence for value in item["covered_faults"]
        }
        required_outcomes = {
            str(item["outcome_id"])
            for item in decision["dependencies"].get("cfg", {}).get(
                "required_path_outcomes", []
            )
        }
        required_exits = {
            str(item["exit_id"])
            for item in decision["dependencies"].get("cfg", {}).get(
                "required_exits", []
            )
        }
        required_faults = set(_required_fault_outcomes(decision))
        required_fault_scenario_ids = {
            item.scenario_id
            for item in fault_scenarios_by_index.get(index, ())
        }
        passed_fault_scenario_ids = passing_fault_scenarios[index]
        eligible, eligibility_reason = _campaign_eligibility(decision)
        proof = mutation_proofs.get(stratum)
        mutation_complete = bool(proof and proof["all_mutations_detected"])
        promoted = preliminary[index] and mutation_complete
        if promoted:
            reason = "MPROJ_E3_ALL_GENERATED_STATES_PATHS_AND_MUTATIONS_PASS"
        elif index in fault_planning_failures:
            reason = "MPROJ_E3_FAULT_SCENARIO_UNMATERIALIZED"
        elif not eligible:
            reason = eligibility_reason
        elif passed_recipes != set(recipe_ids):
            reason = "MPROJ_E3_GENERATED_STATE_SUITE_INCOMPLETE"
        elif not required_outcomes <= visited_outcomes:
            reason = "MPROJ_E3_REQUIRED_PATH_OUTCOME_UNVISITED"
        elif not required_exits <= visited_exits:
            reason = "MPROJ_E3_REQUIRED_EXIT_UNVISITED"
        elif not required_faults <= visited_faults:
            reason = "MPROJ_E3_REQUIRED_FAULT_OUTCOME_UNVISITED"
        elif required_fault_scenario_ids != passed_fault_scenario_ids:
            reason = "MPROJ_E3_REQUIRED_FAULT_SCENARIO_INCOMPLETE"
        else:
            reason = "MPROJ_E3_COMPARATOR_MUTATION_PROOF_INCOMPLETE"
        body = {
            "schema_version": MPROJ_CAMPAIGN_SCHEMA_VERSION,
            "campaign_id": campaign_id,
            "closure_id": static_closure_report["closure_id"],
            "record_id": decision["record_id"],
            "record_kind": "fragment",
            "record_index": index,
            "decision_id": decision["decision_id"],
            "key": decision["key"],
            "cache_sha256": runner.cache.sha256,
            "source_sha256": runner.source_sha256,
            "runtime_sha256": runner.runtime_sha256,
            "backend_id": runner.backend_id,
            "boundary_projection_manifest_id": runner.projection_manifest_id,
            "fault_scenario_suite_id": campaign_body[
                "fault_scenario_suite_id"
            ],
            "evidence_tier": (
                "E3" if promoted else str(decision["evidence_tier"])
            ),
            "promoted": promoted,
            "reason_code": reason,
            "required_recipe_ids": recipe_ids,
            "passing_recipe_ids": sorted(passed_recipes),
            "required_outcome_ids": sorted(required_outcomes),
            "visited_outcome_ids": sorted(visited_outcomes),
            "unvisited_outcome_ids": sorted(required_outcomes - visited_outcomes),
            "required_exit_ids": sorted(required_exits),
            "visited_exit_ids": sorted(visited_exits),
            "unvisited_exit_ids": sorted(required_exits - visited_exits),
            "required_fault_ids": sorted(required_faults),
            "visited_fault_ids": sorted(visited_faults),
            "unvisited_fault_ids": sorted(required_faults - visited_faults),
            "required_fault_scenario_ids": sorted(required_fault_scenario_ids),
            "passing_fault_scenario_ids": sorted(passed_fault_scenario_ids),
            "unvisited_fault_scenario_ids": sorted(
                required_fault_scenario_ids - passed_fault_scenario_ids
            ),
            "fault_scenario_planning_failure": fault_planning_failures.get(index),
            "mutation_proof": proof,
        }
        promotion_records.append({**body, "promotion_id": stable_digest(body)})

    reason_counts = Counter(item["reason_code"] for item in promotion_records)
    e3_records = sum(bool(item["promoted"]) for item in promotion_records)
    report_body = {
        **campaign_body,
        "campaign_id": campaign_id,
        "status": (
            "complete" if promotion_records and e3_records == len(promotion_records)
            else "partial"
        ),
        "selected_fragment_records": len(selected),
        "eligible_fragment_records": sum(
            _campaign_eligibility(item)[0] for item in selected
        ),
        "e3_fragment_records": e3_records,
        "lower_tier_fragment_records": len(selected) - e3_records,
        "recipes": len(recipe_values),
        "fault_scenarios": len(all_fault_scenarios),
        "recipe_families": dict(
            sorted(Counter(item.family.split(":", 1)[0] for item in recipe_values).items())
        ),
        "cases": len(case_records),
        "observations": len(observation_records),
        "results": len(result_records),
        "case_status_counts": dict(sorted(case_statuses.items())),
        "promotion_reason_counts": dict(sorted(reason_counts.items())),
        "case_ids_digest": stable_digest(
            [item["campaign_case_id"] for item in case_records]
        ),
        "observation_ids_digest": stable_digest(
            [item["evidence_id"] for item in observation_records]
        ),
        "result_ids_digest": stable_digest(
            [item["campaign_result_id"] for item in result_records]
        ),
        "promotion_ids_digest": stable_digest(
            [item["promotion_id"] for item in promotion_records]
        ),
        "policy": {
            "cache_executed_before_source_boundary_selection": True,
            "source_adopts_only_exit_binding_identity": True,
            "all_generated_recipes_required": True,
            "all_static_conditional_outcomes_required": True,
            "all_static_exits_required": True,
            "all_decoded_fault_outcomes_required": True,
            "negative_mutation_proof_required": True,
            "runtime_private_paths_promoted": False,
            "unknown_fault_paths_promoted": False,
            "android_or_device_evidence_claimed": False,
        },
    }
    report = {**report_body, "report_id": stable_digest(report_body)}
    return MprojDifferentialCampaign(
        cases=tuple(case_records),
        observations=tuple(observation_records),
        results=tuple(result_records),
        promotions=tuple(promotion_records),
        report=report,
    )


def _validated_closure_records(
    *,
    runner: MprojUnicornBoundaryRunner,
    report: dict[str, Any],
    records: Iterable[dict[str, Any]],
) -> tuple[dict[str, Any], ...]:
    report_body = {key: value for key, value in report.items() if key != "closure_id"}
    if report.get("closure_id") != stable_digest(report_body):
        raise MprojCacheError("MPROJ_CAMPAIGN_CLOSURE: report identity is invalid")
    if (
        report.get("cache_sha256") != runner.cache.sha256
        or report.get("source_sha256") != runner.source_sha256
        or report.get("runtime_sha256") != runner.runtime_sha256
    ):
        raise MprojCacheError("MPROJ_CAMPAIGN_CLOSURE: report is stale")
    values = tuple(records)
    ids: list[str] = []
    identities: set[tuple[str, int]] = set()
    for record in values:
        body = {key: value for key, value in record.items() if key != "decision_id"}
        decision_id = str(record.get("decision_id", ""))
        if decision_id != stable_digest(body):
            raise MprojCacheError(
                "MPROJ_CAMPAIGN_CLOSURE: decision identity is invalid"
            )
        identity = (str(record.get("record_kind")), int(record.get("record_index", -1)))
        if identity in identities:
            raise MprojCacheError("MPROJ_CAMPAIGN_CLOSURE: duplicate decision")
        if (
            record.get("cache_sha256") != runner.cache.sha256
            or record.get("source_sha256") != runner.source_sha256
            or record.get("runtime_sha256") != runner.runtime_sha256
            or record.get("graph_id") != report.get("graph_id")
        ):
            raise MprojCacheError("MPROJ_CAMPAIGN_CLOSURE: decision is stale")
        if bool(record.get("promoted")) != (record.get("evidence_tier") == "E2"):
            raise MprojCacheError("MPROJ_CAMPAIGN_CLOSURE: decision tier differs")
        identities.add(identity)
        ids.append(decision_id)
    if (
        report.get("records") != len(values)
        or report.get("decision_ids_digest") != stable_digest(ids)
    ):
        raise MprojCacheError("MPROJ_CAMPAIGN_CLOSURE: accounting differs")
    return values


def _campaign_eligibility(decision: dict[str, Any]) -> tuple[bool, str]:
    if not bool(decision.get("promoted")):
        return False, "MPROJ_E3_REQUIRES_E2_STATIC_CLOSURE"
    dependencies = decision.get("dependencies") or {}
    memory = dependencies.get("memory_effects") or {}
    fault_metadata = dependencies.get("fault_metadata") or {}
    if memory.get("faultable_instructions") and fault_metadata.get("status") != "decoded":
        return False, "MPROJ_E3_FAULT_RESTART_REPLAY_UNAVAILABLE"
    entry_sources = set((dependencies.get("entry_register_sources") or {}).values())
    unsupported_sources = entry_sources & {
        "thread_tls_context",
        "bounded_native_context",
        "undeclared",
    }
    if unsupported_sources:
        return False, "MPROJ_E3_RUNTIME_PRIVATE_ENTRY_STATE_UNAVAILABLE"
    memory_classes = set((memory.get("classes") or {}).keys())
    if memory_classes & {
        "bounded_native_context",
        "bounded_thread_tls_context",
        "unclassified",
    }:
        return False, "MPROJ_E3_RUNTIME_PRIVATE_MEMORY_STATE_UNAVAILABLE"
    cfg = dependencies.get("cfg") or {}
    required_exits = cfg.get("required_exits") or []
    if not required_exits:
        return False, "MPROJ_E3_NO_STATIC_BOUNDARY_EXIT"
    supported_targets = {
        "validated_fragment_entry",
        "runtime_native_return_boundary",
        "validated_future_entry",
        "validated_runtime_prefix_boundary",
        "declared_cache_runtime_helper",
    }
    target_kinds = {str(item.get("target_kind")) for item in required_exits}
    if not target_kinds <= supported_targets:
        return False, "MPROJ_E3_TYPED_RUNTIME_OR_DYNAMIC_EXIT_DEFERRED"
    return True, "MPROJ_E3_CAMPAIGN_ELIGIBLE"


def _decision_requires_ras(decision: dict[str, Any]) -> bool:
    dependencies = decision.get("dependencies") or {}
    entry_sources = set(
        (dependencies.get("entry_register_sources") or {}).values()
    )
    memory_classes = set(
        ((dependencies.get("memory_effects") or {}).get("classes") or {}).keys()
    )
    return "runtime_ras" in entry_sources or "bounded_ras" in memory_classes


def _campaign_case_record(
    *,
    campaign_id: str,
    decision: dict[str, Any],
    recipe: MprojGeneratedStateRecipe,
    state: MprojConcreteState,
    case: MprojDifferentialCase,
    fault_scenario: MprojFaultScenario | None = None,
) -> dict[str, Any]:
    body = {
        "schema_version": MPROJ_CAMPAIGN_SCHEMA_VERSION,
        "campaign_id": campaign_id,
        "record_id": decision["record_id"],
        "record_index": decision["record_index"],
        "decision_id": decision["decision_id"],
        "recipe": recipe.as_record(),
        "fault_scenario": (
            fault_scenario.as_record() if fault_scenario is not None else None
        ),
        "initial_concrete_state_id": state.concrete_state_id,
        "differential_case": case.as_record(),
    }
    return {**body, "campaign_case_id": stable_digest(body)}


def _campaign_observation_record(
    *,
    campaign_id: str,
    campaign_case_id: str,
    observation: MprojDifferentialObservation,
    run: MprojEmulatorRun,
) -> dict[str, Any]:
    body = {
        "schema_version": MPROJ_CAMPAIGN_SCHEMA_VERSION,
        "campaign_id": campaign_id,
        "campaign_case_id": campaign_case_id,
        "differential_observation": observation.as_record(),
        "emulator_run": {
            "run_id": run.run_id,
            "architecture": run.architecture,
            "backend_id": run.backend_id,
            "initial_concrete_state_id": run.initial_concrete_state_id,
            "initial_boundary_state_id": run.initial_boundary_state_id,
            "instruction_count": run.instruction_count,
            "exit_reason": run.exit_reason.value,
            "trace_offsets": list(run.trace),
            "trace_sha256": run.trace_sha256,
            "branch_trace": list(run.branch_trace),
            "fault": run.fault,
            "typed_exit": run.typed_exit,
            "writable_region_digests_before": list(
                run.writable_region_digests_before
            ),
            "writable_region_digests_after": list(
                run.writable_region_digests_after
            ),
        },
    }
    return {**body, "evidence_id": stable_digest(body)}


def _comparison_result_record(
    *,
    campaign_id: str,
    campaign_case_id: str,
    recipe_id: str,
    result: dict[str, Any],
    source_run: MprojEmulatorRun,
    cache_run: MprojEmulatorRun,
    covered_outcomes: list[str],
    covered_exits: list[str],
    covered_faults: list[str],
    minimization: dict[str, Any] | None,
) -> dict[str, Any]:
    body = {
        "schema_version": MPROJ_CAMPAIGN_SCHEMA_VERSION,
        "campaign_id": campaign_id,
        "campaign_case_id": campaign_case_id,
        "case_id": result["case_id"],
        "recipe_id": recipe_id,
        "status": result["status"],
        "reason_code": (
            "MPROJ_E3_BOUNDARY_STATES_MATCH"
            if result["status"] == "passed"
            else "MPROJ_E3_BOUNDARY_STATE_MISMATCH"
        ),
        "differential_result": result,
        "source_run_id": source_run.run_id,
        "cache_run_id": cache_run.run_id,
        "covered_outcome_ids": covered_outcomes,
        "covered_exit_ids": covered_exits,
        "covered_fault_ids": covered_faults,
        "minimization": minimization,
    }
    return {**body, "campaign_result_id": stable_digest(body)}


def _noncomparison_result(
    *,
    campaign_id: str,
    campaign_case_id: str,
    case: MprojDifferentialCase,
    cache_run: MprojEmulatorRun,
    status: str,
    reason_code: str,
) -> dict[str, Any]:
    body = {
        "schema_version": MPROJ_CAMPAIGN_SCHEMA_VERSION,
        "campaign_id": campaign_id,
        "campaign_case_id": campaign_case_id,
        "case_id": case.case_id,
        "status": status,
        "reason_code": reason_code,
        "cache_run_id": cache_run.run_id,
        "cache_exit_reason": cache_run.exit_reason.value,
        "covered_outcome_ids": [],
        "covered_exit_ids": [],
        "covered_fault_ids": [],
        "minimization": None,
    }
    return {**body, "campaign_result_id": stable_digest(body)}


def _execution_error_result(
    *,
    campaign_id: str,
    campaign_case_id: str,
    case: MprojDifferentialCase,
    error: MprojCacheError,
) -> dict[str, Any]:
    body = {
        "schema_version": MPROJ_CAMPAIGN_SCHEMA_VERSION,
        "campaign_id": campaign_id,
        "campaign_case_id": campaign_case_id,
        "case_id": case.case_id,
        "status": "error",
        "reason_code": "MPROJ_E3_CAMPAIGN_EXECUTION_ERROR",
        "error": str(error),
        "covered_outcome_ids": [],
        "covered_exit_ids": [],
        "covered_fault_ids": [],
        "minimization": None,
    }
    return {**body, "campaign_result_id": stable_digest(body)}


def _excluded_cache_exit_reason(run: MprojEmulatorRun) -> str:
    return {
        MprojExitReason.FUTURE: "MPROJ_E3_FUTURE_RESOLUTION_DEFERRED",
        MprojExitReason.RUNTIME_HELPER: "MPROJ_E3_RUNTIME_PRIVATE_EXIT_DEFERRED",
        MprojExitReason.SYSCALL: "MPROJ_E3_SYSCALL_BOUNDARY_DEFERRED",
        MprojExitReason.SIGNAL: "MPROJ_E3_SIGNAL_BOUNDARY_DEFERRED",
        MprojExitReason.FAULT_RESTART: "MPROJ_E3_FAULT_RESTART_REPLAY_UNAVAILABLE",
        MprojExitReason.BOUNDED_FAULT: "MPROJ_E3_BOUNDED_FAULT_NOT_REPLAYED",
        MprojExitReason.INSTRUCTION_LIMIT: "MPROJ_E3_INSTRUCTION_LIMIT",
    }.get(run.exit_reason, "MPROJ_E3_UNSUPPORTED_TYPED_EXIT")


def _cache_exit_is_comparable(run: MprojEmulatorRun) -> bool:
    if run.exit_reason not in _COMPARABLE_CACHE_EXITS:
        return False
    if run.exit_reason in {MprojExitReason.FUTURE, MprojExitReason.RUNTIME_HELPER}:
        return run.typed_exit.get("boundary_id") is not None
    return True


def _typed_boundary_requirements(
    decision: dict[str, Any],
) -> tuple[dict[str, Any], ...]:
    cfg = ((decision.get("dependencies") or {}).get("cfg") or {})
    edges = {
        str(item.get("edge_id")): item for item in cfg.get("edges") or ()
    }
    result = []
    for required in cfg.get("required_exits") or ():
        if required.get("target_kind") not in {
            "validated_future_entry",
            "validated_runtime_prefix_boundary",
            "declared_cache_runtime_helper",
        }:
            continue
        edge = edges.get(str(required.get("edge_id")))
        if edge is None:
            raise MprojCacheError("MPROJ_TYPED_BOUNDARY: required edge is missing")
        result.append({**edge, **required})
    return tuple(result)


def _observed_exit_ids(
    *, cache_run: MprojEmulatorRun, requirements: Iterable[dict[str, Any]]
) -> set[str]:
    observed: set[str] = set()
    cache_offset = cache_run.typed_exit.get("cache_offset")
    for item in requirements:
        kind = str(item.get("target_kind"))
        if (
            cache_run.exit_reason is MprojExitReason.FRAGMENT_EXIT
            and kind == "validated_fragment_entry"
            and cache_offset == item.get("target_code_offset")
        ) or (
            cache_run.exit_reason is MprojExitReason.RETURN
            and kind == "runtime_native_return_boundary"
        ) or (
            kind
            in {
                "validated_future_entry",
                "validated_runtime_prefix_boundary",
                "declared_cache_runtime_helper",
            }
            and cache_run.typed_exit.get("boundary_id") is not None
            and cache_run.typed_exit.get("edge_id") == item.get("edge_id")
            and cache_run.typed_exit.get("exit_kind") == kind
        ):
            observed.add(str(item["exit_id"]))
    return observed


def _required_fault_outcomes(
    decision: dict[str, Any],
) -> dict[str, dict[str, Any]]:
    decode = (decision.get("dependencies") or {}).get("decode") or {}
    code_offset = int(decode.get("code_offset", 0))
    offsets = (
        ((decision.get("dependencies") or {}).get("memory_effects") or {}).get(
            "faultable_instructions", []
        )
    )
    result: dict[str, dict[str, Any]] = {}
    for offset in offsets:
        body = {
            "record_id": decision["record_id"],
            "instruction_offset": int(offset),
            "cache_instruction_offset": code_offset + int(offset),
            "outcome": "decoded_fault_restart",
        }
        fault_id = stable_digest(body)
        result[fault_id] = {**body, "fault_id": fault_id}
    return result


def _observed_fault_ids(
    *,
    cache_run: MprojEmulatorRun,
    requirements: dict[str, dict[str, Any]],
) -> set[str]:
    if cache_run.exit_reason is not MprojExitReason.FAULT_RESTART:
        return set()
    offset = cache_run.typed_exit.get("cache_instruction_offset")
    return {
        fault_id
        for fault_id, item in requirements.items()
        if item["cache_instruction_offset"] == offset
    }


def _prove_comparator_mutations(
    *,
    campaign_id: str,
    stratum: tuple[str, int],
    harness: MprojDifferentialHarness,
    evidence: dict[str, Any],
) -> dict[str, Any]:
    case = evidence["case"]
    source = evidence["source"]
    cache = evidence["cache"]
    mutation_records = []
    for component, expected_code in _MUTATION_EXPECTATIONS.items():
        mutated = _mutate_observation(cache, component)
        result = harness.compare(case=case, source=source, cache=mutated)
        codes = [item.code for item in result.mismatches]
        body = {
            "component": component,
            "expected_mismatch_code": expected_code,
            "detected": expected_code in codes and not result.passed,
            "mismatch_codes": codes,
            "mutated_observation_id": mutated.observation_id,
            "result_id": result.result_id,
        }
        mutation_records.append({**body, "mutation_id": stable_digest(body)})
    body = {
        "schema_version": MPROJ_CAMPAIGN_SCHEMA_VERSION,
        "campaign_id": campaign_id,
        "stratum": {"isa_state": stratum[0], "bindings_index": stratum[1]},
        "source_case_id": case.case_id,
        "source_result_id": evidence["result_id"],
        "mutations": mutation_records,
        "all_mutations_detected": all(item["detected"] for item in mutation_records),
    }
    return {**body, "mutation_proof_id": stable_digest(body)}


def _mutate_observation(
    observation: MprojDifferentialObservation, component: str
) -> MprojDifferentialObservation:
    state = observation.exit_state
    if component == "register":
        registers = list(state.gpr_r0_r14)
        registers[0] ^= 1
        state = replace(state, gpr_r0_r14=tuple(registers))
    elif component == "nzcv":
        state = replace(state, cpsr=state.cpsr ^ 0x8000_0000)
    elif component == "vector":
        state = replace(
            state,
            vector_registers_sha256=stable_digest(
                {"mutated": state.vector_registers_sha256}
            ),
        )
    elif component == "memory":
        if not state.memory:
            raise MprojCacheError("MPROJ_CAMPAIGN_MUTATION: no bounded memory")
        memory = list(state.memory)
        memory[0] = replace(
            memory[0],
            content_sha256=stable_digest(
                {"mutated": memory[0].content_sha256}
            ),
        )
        state = replace(state, memory=tuple(memory))
    else:  # pragma: no cover - internal fixed table
        raise MprojCacheError("MPROJ_CAMPAIGN_MUTATION: unknown component")
    return replace(observation, exit_state=state)


def _scalar_registers(pattern: str) -> list[int]:
    if pattern == "zero":
        return [0] * 15
    if pattern == "one":
        return [1] * 15
    if pattern == "all_ones":
        return [0xFFFF_FFFF] * 15
    if pattern == "sign_boundary":
        return [0x7FFF_FFFF if index % 2 == 0 else 0x8000_0000 for index in range(15)]
    if pattern == "reverse_lane":
        return [((15 - index) * 0x1111_1111) & 0xFFFF_FFFF for index in range(15)]
    if pattern == "guest_data_pointers":
        return [GUEST_DATA_BASE + 0x100 + index * 0x400 for index in range(15)]
    if pattern.startswith("branch_"):
        value = int(pattern.removeprefix("branch_"))
        return [value] * 15
    packed_pairs = {
        "packed_sum_17_selector_1": (0x0000_0011, 1),
        "packed_high_16_selector_1": (0x0010_0000, 1),
        "packed_high_16_selector_5": (0x0010_0000, 5),
        "packed_15_2_selector_5": (0x000F_0002, 5),
    }
    if pattern in packed_pairs:
        registers = [0] * 15
        registers[2], registers[3] = packed_pairs[pattern]
        return registers
    if pattern == "bounded_table_base":
        registers = [0] * 15
        registers[2] = GUEST_DATA_BASE
        return registers
    return [((index + 1) * 0x1111_1111) & 0xFFFF_FFFF for index in range(15)]


def _vector_image(recipe: MprojGeneratedStateRecipe) -> bytes:
    pattern = recipe.vector_pattern
    if pattern == "zero":
        return bytes(256)
    if pattern == "lane":
        return bytes(range(256))
    if pattern == "finite_branch_threshold":
        # 744.0f crosses common x/24 -> integer clamp boundaries while
        # remaining finite and exactly representable in both ISAs.
        return (0x443A_0000).to_bytes(4, "little") * 64
    lanes: list[int]
    if pattern == "signed_zero":
        lanes = [0x0000_0000, 0x8000_0000]
    elif pattern == "infinity":
        lanes = [0x7F80_0000, 0xFF80_0000]
    elif pattern == "nan":
        lanes = [0x7FC0_0001, 0xFFC0_0042]
    elif pattern == "denormal":
        lanes = [0x0000_0001, 0x8000_0001]
    else:
        return _xorshift_bytes(recipe.seed ^ 0x5645_4354_4F52, 256)
    return b"".join(lanes[index % len(lanes)].to_bytes(4, "little") for index in range(64))


def _memory_image(recipe: MprojGeneratedStateRecipe, label: str) -> bytes:
    pattern = recipe.memory_pattern
    # Only random images consume the recipe seed. Entries own immutable bytes;
    # materializers apply writes to their own buffers. At 64 KiB this is 8 MiB.
    seed = recipe.seed if pattern == "random" else 0
    return _recipe_memory_image(pattern, GUEST_REGION_SIZE, label, seed)


@lru_cache(maxsize=128)
@_measured("generated_memory", byte_result=True)
def _recipe_memory_image(pattern: str, size: int, label: str, seed: int) -> bytes:
    if pattern == "zero":
        return bytes(size)
    if pattern == "ones":
        return b"\xff" * size
    if pattern == "incrementing":
        shift = 0 if label == "guest_data" else 97
        tile = bytes((index + shift) & 0xFF for index in range(256))
        repeats, tail = divmod(size, 256)
        return tile * repeats + tile[:tail]
    if pattern.startswith("byte_"):
        if pattern == "byte_9_split_word_1":
            split = size // 2
            return b"\x09" * split + (1).to_bytes(4, "little") * (
                (size - split) // 4
            )
        return bytes([int(pattern.removeprefix("byte_"))]) * size
    salt = 0x4441_5441 if label == "guest_data" else 0x5354_4143_4B
    return _xorshift_bytes(seed ^ salt, size)


def _xorshift_bytes(seed: int, size: int) -> bytes:
    state = (seed & 0xFFFF_FFFF_FFFF_FFFF) or 0x9E37_79B9_7F4A_7C15
    output = bytearray(size)
    for position in range(size):
        state ^= (state << 13) & 0xFFFF_FFFF_FFFF_FFFF
        state ^= state >> 7
        state ^= (state << 17) & 0xFFFF_FFFF_FFFF_FFFF
        output[position] = state & 0xFF
    return bytes(output)


def _derived_seed(master_seed: int, family: str) -> int:
    digest = hashlib.sha256(f"{master_seed}:{family}".encode("utf-8")).digest()
    return int.from_bytes(digest[:8], "big")


def _key_from_record(record: dict[str, Any]) -> MprojDispatchKey:
    try:
        return MprojDispatchKey.create(
            guest_pc=_integer(record["guest_pc"]),
            isa_state=str(record["isa_state"]),
            bindings_index=int(record["bindings_index"]),
        )
    except (KeyError, TypeError, ValueError) as error:
        raise MprojCacheError("MPROJ_CAMPAIGN_KEY: invalid dispatch key") from error


def _integer(value: Any) -> int:
    if isinstance(value, bool):
        raise ValueError("boolean is not an integer")
    if isinstance(value, int):
        return value
    return int(str(value), 0)


def _sha256(name: str, value: str) -> None:
    if len(value) != 64:
        raise MprojCacheError(f"MPROJ_CAMPAIGN_IDENTITY: invalid {name} digest")
    try:
        int(value, 16)
    except ValueError as error:
        raise MprojCacheError(
            f"MPROJ_CAMPAIGN_IDENTITY: invalid {name} digest"
        ) from error

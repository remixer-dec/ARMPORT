"""Deterministic, replayable E3 campaigns for Mproj boundary execution."""

from __future__ import annotations

import hashlib
import gc
from collections import Counter
from collections.abc import Iterable
from dataclasses import dataclass, replace
from typing import Any

from .io import stable_digest
from .mproj_bridge import MprojCacheError
from .mproj_differential import (
    MprojDifferentialCase,
    MprojDifferentialHarness,
    MprojDifferentialObservation,
    minimize_mproj_differential_failure,
    observation_from_emulator_run,
)
from .mproj_dispatcher import MprojDispatchKey, MprojDispatchTarget, MprojIsaState
from .mproj_emulator import (
    GUEST_DATA_BASE,
    GUEST_REGION_SIZE,
    GUEST_STACK_BASE,
    MprojConcreteMemoryRegion,
    MprojConcreteState,
    MprojEmulatorRun,
    MprojUnicornBoundaryRunner,
)
from .mproj_runtime_state import (
    MprojBoundaryState,
    MprojExitReason,
    MprojGuestStack,
    MprojMemoryRegionState,
    MprojRuntimeStateContract,
    MprojThreadState,
)

MPROJ_CAMPAIGN_SCHEMA_VERSION = 1
MPROJ_CAMPAIGN_VERSION = "generated-path-differential-v2"
MPROJ_CAMPAIGN_MERGE_VERSION = "generated-path-differential-merge-v2"

_SCALAR_PATTERNS = {
    "zero",
    "one",
    "all_ones",
    "sign_boundary",
    "lane",
    "reverse_lane",
    "guest_data_pointers",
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
}
_MEMORY_PATTERNS = {"zero", "ones", "incrementing", "random"}
_COMPARABLE_CACHE_EXITS = {
    MprojExitReason.FRAGMENT_EXIT,
    MprojExitReason.RETURN,
    MprojExitReason.FAULT_RESTART,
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
        }


@dataclass(frozen=True, slots=True)
class MprojDifferentialCampaign:
    cases: tuple[dict[str, Any], ...]
    observations: tuple[dict[str, Any], ...]
    results: tuple[dict[str, Any], ...]
    promotions: tuple[dict[str, Any], ...]
    report: dict[str, Any]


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
                "closure_id",
                "master_seed",
                "recipe_ids_digest",
                "selected_decision_ids_digest",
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
    for pattern in ("zero", "ones", "incrementing", "random"):
        specifications.append(
            (f"memory:{pattern}", "lane", "none", 0, 0, "lane", pattern)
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
    return MprojConcreteState(boundary, vector_image, memory)


def run_mproj_differential_campaign(
    *,
    runner: MprojUnicornBoundaryRunner,
    static_closure_report: dict[str, Any],
    static_closure_records: Iterable[dict[str, Any]],
    master_seed: int,
    recipes: Iterable[MprojGeneratedStateRecipe] | None = None,
    fragment_indices: Iterable[int] | None = None,
    instruction_limit: int = 1_000,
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
    campaign_body = {
        "schema_version": MPROJ_CAMPAIGN_SCHEMA_VERSION,
        "campaign_version": MPROJ_CAMPAIGN_VERSION,
        "cache_sha256": runner.cache.sha256,
        "source_sha256": runner.source_sha256,
        "runtime_sha256": runner.runtime_sha256,
        "backend_id": runner.backend_id,
        "closure_id": static_closure_report["closure_id"],
        "master_seed": master_seed,
        "recipe_ids_digest": stable_digest(recipe_ids),
        "selected_decision_ids_digest": stable_digest(
            [item["decision_id"] for item in selected]
        ),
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

    for decision in selected:
        fragment_index = int(decision["record_index"])
        eligible, eligibility_reason = _campaign_eligibility(decision)
        if not eligible:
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
            state = materialize_mproj_generated_state(key=key, recipe=recipe)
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
                if cache_run.exit_reason not in _COMPARABLE_CACHE_EXITS:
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
                    if cache_run.exit_reason is MprojExitReason.FRAGMENT_EXIT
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
            finally:
                # Unicorn hook callbacks form short-lived reference cycles
                # with each engine.  Collect between cases so corpus shards do
                # not retain one full ELF mapping per generated recipe.
                gc.collect()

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
        passed_recipes = {str(item["recipe_id"]) for item in evidence}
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
            and passed_recipes == set(recipe_ids)
            and required_outcomes <= visited_outcomes
            and required_exits <= visited_exits
            and required_faults <= visited_faults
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
        passed_recipes = {str(item["recipe_id"]) for item in evidence}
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
        eligible, eligibility_reason = _campaign_eligibility(decision)
        proof = mutation_proofs.get(stratum)
        mutation_complete = bool(proof and proof["all_mutations_detected"])
        promoted = preliminary[index] and mutation_complete
        if promoted:
            reason = "MPROJ_E3_ALL_GENERATED_STATES_PATHS_AND_MUTATIONS_PASS"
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
        "runtime_ras",
        "thread_tls_context",
        "bounded_native_context",
        "undeclared",
    }
    if unsupported_sources:
        return False, "MPROJ_E3_RUNTIME_PRIVATE_ENTRY_STATE_UNAVAILABLE"
    memory_classes = set((memory.get("classes") or {}).keys())
    if memory_classes & {
        "bounded_native_context",
        "bounded_ras",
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
    }
    target_kinds = {str(item.get("target_kind")) for item in required_exits}
    if not target_kinds <= supported_targets:
        return False, "MPROJ_E3_TYPED_RUNTIME_OR_DYNAMIC_EXIT_DEFERRED"
    return True, "MPROJ_E3_CAMPAIGN_ELIGIBLE"


def _campaign_case_record(
    *,
    campaign_id: str,
    decision: dict[str, Any],
    recipe: MprojGeneratedStateRecipe,
    state: MprojConcreteState,
    case: MprojDifferentialCase,
) -> dict[str, Any]:
    body = {
        "schema_version": MPROJ_CAMPAIGN_SCHEMA_VERSION,
        "campaign_id": campaign_id,
        "record_id": decision["record_id"],
        "record_index": decision["record_index"],
        "decision_id": decision["decision_id"],
        "recipe": recipe.as_record(),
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
    return [((index + 1) * 0x1111_1111) & 0xFFFF_FFFF for index in range(15)]


def _vector_image(recipe: MprojGeneratedStateRecipe) -> bytes:
    pattern = recipe.vector_pattern
    if pattern == "zero":
        return bytes(256)
    if pattern == "lane":
        return bytes(range(256))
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
    if pattern == "zero":
        return bytes(GUEST_REGION_SIZE)
    if pattern == "ones":
        return b"\xff" * GUEST_REGION_SIZE
    if pattern == "incrementing":
        shift = 0 if label == "guest_data" else 97
        return bytes((index + shift) & 0xFF for index in range(GUEST_REGION_SIZE))
    salt = 0x4441_5441 if label == "guest_data" else 0x5354_4143_4B
    return _xorshift_bytes(recipe.seed ^ salt, GUEST_REGION_SIZE)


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

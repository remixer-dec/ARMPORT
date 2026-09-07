"""Bottleneck-aware ordering by exact marginal uncovered source PCs."""

from __future__ import annotations

import heapq
from collections import defaultdict
from collections.abc import Callable, Iterable, Mapping
from fractions import Fraction
from multiprocessing import TimeoutError as ProcessTimeoutError, get_context
from typing import Any

from .io import stable_digest
from .mproj_bridge import MprojCacheError
from .mproj_address_equations import source_entry_address_equation
from .mproj_cfg import (
    MPROJ_DIRECTED_RECIPE_VERSION,
    build_directed_path_recipes,
    source_directed_path_recipe_work_required,
)
from .mproj_flag_ownership import (
    MPROJ_FP_FLAG_OWNERSHIP_VERSION,
    MPROJ_PATHWISE_FP_FLAG_OWNERSHIP_VERSION,
    source_fp_compare_transfer_plan,
)
from .mproj_fp_semantics import (
    mproj_fp_semantics_version,
    mproj_fp_unit_source_opcodes,
    mproj_unit_has_future_exit,
)
from .mproj_semantic_repair import plan_mproj_nzcv_repair
from .mproj_verification_ir import (
    MprojSourceInstruction, MprojVerificationUnit,
    _parallel_unit_identity_checks,
)


MPROJ_UNIT_PRIORITY_SCHEMA_VERSION = 2
MPROJ_UNIT_PRIORITY_VERSION = (
    "exact-eligible-marginal-pcs-per-estimated-minute-v2"
)
MPROJ_UNIT_ADMISSION_SCHEMA_VERSION = 1
MPROJ_UNIT_ADMISSION_VERSION = "single-fp-transfer-quality-cohort-v1"
MPROJ_UNIT_PATHWISE_ADMISSION_VERSION = "pathwise-fp-transfer-quality-cohort-v1"
MPROJ_UNIT_FP_SEMANTICS_ADMISSION_VERSION = (
    "vfp-neon-operand-and-lowering-quality-cohort-v2"
)
MPROJ_UNIT_GPR_LOAD_BRANCH_ADMISSION_VERSION = (
    "pathwise-gpr-load-branch-quality-cohort-v1"
)
MPROJ_UNIT_PREFIX_LOAD_BRANCH_ADMISSION_VERSION = (
    "prefix-load-branch-quality-cohort-v1"
)
MPROJ_UNIT_PRE_HELPER_ADMISSION_VERSION = (
    "exact-pre-helper-subfragment-quality-cohort-v1"
)
MPROJ_UNIT_PRE_HELPER_LEVEL1_ADMISSION_VERSION = (
    "exact-pre-helper-level1-affine-single-access-quality-cohort-v1"
)
_PRE_HELPER_SUBFRAGMENT_ATTRIBUTIONS = frozenset(
    {
        "entry_to_exact_helper_call_v2_declared_early_exits",
        "anchored_entry_to_exact_helper_call_v1",
    }
)
InstructionKey = tuple[int, str, int]


def _validate_unit_identities(
    units: tuple[MprojVerificationUnit, ...], *, workers: int,
    phase: str,
    progress_callback: Callable[[str, int, int], None] | None,
) -> None:
    if workers < 1:
        raise ValueError("validation_workers must be positive")
    if progress_callback is not None:
        progress_callback(phase, 0, len(units))
    if workers == 1:
        for completed, unit in enumerate(units, 1):
            unit.validate_identity()
            if progress_callback is not None:
                progress_callback(phase, completed, len(units))
        return
    _parallel_unit_identity_checks(
        units,
        workers=workers,
        progress_callback=(
            None
            if progress_callback is None
            else lambda _phase, completed, total: progress_callback(
                phase, completed, total)
        ),
    )


def _classify_pre_helper_candidate(
    task: tuple[MprojVerificationUnit, bool],
) -> tuple[str | None, dict[str, Any] | None, tuple[InstructionKey, ...]]:
    unit, level1 = task
    source_effects = tuple(
        item
        for item in unit.normalized_effects
        if item.get("side") == "arm32_source"
    )
    if (
        unit.pairing_proof.get("method")
        != "paired_cfg_identity_effect_and_endpoint_contracts_v2"
    ):
        return "pairing_method", None, ()
    attribution = str(unit.pairing_proof.get("subfragment_attribution", ""))
    if attribution not in _PRE_HELPER_SUBFRAGMENT_ATTRIBUTIONS:
        return "subfragment_attribution", None, ()
    if level1 and attribution != "entry_to_exact_helper_call_v2_declared_early_exits":
        return "level1_fragment_entry_required", None, ()
    if level1 and any(_effect_is_predicated(item) for item in source_effects):
        return "level1_predicated_effect", None, ()
    if level1 and len(unit.memory_accesses) > 1:
        return "level1_multiple_memory_accesses", None, ()
    if level1 and any(
        source_entry_address_equation(
            effects=source_effects,
            source_effect_id=str(access.get("source_effect_id", "")),
            address=access.get("source_address") or {},
        )
        is None
        for access in unit.memory_accesses
    ):
        return "level1_non_affine_memory_access", None, ()
    helper_exits = tuple(
        item for item in unit.paired_exits if item.exit_kind.value == "pre_helper"
    )
    if len(helper_exits) != 1:
        return "unique_pre_helper_exit", None, ()
    if unit.opaque_dependencies:
        return "opaque_dependency", None, ()
    if source_directed_path_recipe_work_required(
        source_instructions=unit.source_instructions,
        effects=source_effects,
    ):
        recipes, recipe_rejections = build_directed_path_recipes(
            source_instructions=unit.source_instructions,
            effects=unit.normalized_effects,
        )
    else:
        recipes, recipe_rejections = (), ()
    if recipe_rejections:
        return "directed_recipe_incomplete", None, ()
    return (
        None,
        {
            "unit_id": unit.unit_id,
            "owner_fragment_index": unit.owner_fragment_index,
            "source_effects": len(source_effects),
            "source_directed_recipes": len(recipes),
            "memory_accesses": len(unit.memory_accesses),
            "subfragment_attribution": attribution,
        },
        tuple(item.identity for item in unit.source_instructions),
    )


def _classify_indexed_pre_helper_candidate(
    task: tuple[int, MprojVerificationUnit, bool],
) -> tuple[
    int,
    tuple[str | None, dict[str, Any] | None, tuple[InstructionKey, ...]],
]:
    ordinal, unit, level1 = task
    return ordinal, _classify_pre_helper_candidate((unit, level1))


def validate_mproj_unit_priority_plan(plan: Mapping[str, Any]) -> None:
    """Reject a mutated or internally inconsistent execution plan."""

    body = dict(plan)
    priority_plan_id = str(body.pop("priority_plan_id", ""))
    if not priority_plan_id or stable_digest(body) != priority_plan_id:
        raise MprojCacheError("MPROJ_UNIT_PRIORITY: plan identity is stale")
    selected_ids = tuple(
        str(item.get("unit_id", "")) for item in plan.get("selections", ())
    )
    if (
        len(set(selected_ids)) != len(selected_ids)
        or len(selected_ids) != int(plan.get("selected_units", -1))
        or stable_digest(list(selected_ids)) != plan.get("selected_unit_ids_digest")
    ):
        raise MprojCacheError("MPROJ_UNIT_PRIORITY: selection identity is stale")


def admit_mproj_single_fp_transfer_units(
    *,
    units: Iterable[MprojVerificationUnit],
    candidate_priority_plan: Mapping[str, Any],
    max_source_effects: int = 8,
) -> dict[str, Any]:
    """Bind the exact V9 single-FP-transfer quality cohort to its inputs."""

    return _admit_mproj_fp_transfer_units(
        units=units,
        candidate_priority_plan=candidate_priority_plan,
        max_source_effects=max_source_effects,
        transfer_selection="source_ordinal",
        conditional_direct_branch_allowed=False,
    )


def admit_mproj_pathwise_fp_transfer_units(
    *,
    units: Iterable[MprojVerificationUnit],
    candidate_priority_plan: Mapping[str, Any],
    max_source_effects: int = 12,
) -> dict[str, Any]:
    """Bind paired compare/VMRS units using the last executed cache compare."""

    return _admit_mproj_fp_transfer_units(
        units=units,
        candidate_priority_plan=candidate_priority_plan,
        max_source_effects=max_source_effects,
        transfer_selection="last_executed",
        conditional_direct_branch_allowed=True,
    )


def admit_mproj_fp_semantics_units(
    *,
    units: Iterable[MprojVerificationUnit],
    candidate_priority_plan: Mapping[str, Any],
    allow_future_exits: bool = False,
    cache: Any | None = None,
) -> dict[str, Any]:
    """Freeze the complete supported VFP/NEON source family before execution."""

    try:
        validate_mproj_unit_priority_plan(candidate_priority_plan)
    except MprojCacheError as exc:
        raise MprojCacheError(
            "MPROJ_UNIT_ADMISSION: priority plan identity is stale"
        ) from exc
    candidate_ids = tuple(
        str(item.get("unit_id", ""))
        for item in candidate_priority_plan.get("selections", ())
    )
    if (
        len(set(candidate_ids)) != len(candidate_ids)
        or stable_digest(list(candidate_ids))
        != candidate_priority_plan.get("selected_unit_ids_digest")
    ):
        raise MprojCacheError("MPROJ_UNIT_ADMISSION: candidate selection is stale")
    candidate_id_set = set(candidate_ids)
    all_unit_ids: list[str] = []
    seen_unit_ids: set[str] = set()
    by_id: dict[str, MprojVerificationUnit] = {}
    for unit in units:
        unit.validate_identity()
        if unit.unit_id in seen_unit_ids:
            raise MprojCacheError("MPROJ_UNIT_ADMISSION: duplicate unit")
        seen_unit_ids.add(unit.unit_id)
        all_unit_ids.append(unit.unit_id)
        if unit.unit_id in candidate_id_set:
            by_id[unit.unit_id] = unit
    manifest_digest = stable_digest(sorted(all_unit_ids))
    if candidate_priority_plan.get("unit_ids_digest") != manifest_digest:
        raise MprojCacheError("MPROJ_UNIT_ADMISSION: unit manifest identity differs")
    if any(unit_id not in by_id for unit_id in candidate_ids):
        raise MprojCacheError("MPROJ_UNIT_ADMISSION: candidate unit is unknown")

    from .mproj_emulator import validate_mproj_fp_unit_execution_shape
    from .mproj_fp_semantics import validate_mproj_fp_source_shapes

    selections: list[dict[str, Any]] = []
    rejection_counts: dict[str, int] = defaultdict(int)
    source_instruction_keys: set[InstructionKey] = set()
    family_counts: dict[str, int] = defaultdict(int)
    for unit_id in candidate_ids:
        unit = by_id[unit_id]
        opcodes = mproj_fp_unit_source_opcodes(unit.normalized_effects)
        if opcodes is None:
            rejection_counts["unsupported_vfp_neon_opcode"] += 1
            continue
        if not opcodes:
            rejection_counts["no_vfp_neon_opcode"] += 1
            continue
        if mproj_unit_has_future_exit(unit) and not allow_future_exits:
            rejection_counts["future_exit"] += 1
            continue
        try:
            validate_mproj_fp_source_shapes(unit.normalized_effects)
        except MprojCacheError:
            rejection_counts["unsupported_fp_source_shape"] += 1
            continue
        if cache is None:
            rejection_counts["missing_fp_lowering_contract"] += 1
            continue
        try:
            validate_mproj_fp_unit_execution_shape(
                unit=unit,
                cache=cache,
            )
        except MprojCacheError:
            rejection_counts["unsupported_fp_lowering_shape"] += 1
            continue
        families = tuple(sorted({opcode.family for opcode in opcodes}))
        for family in families:
            family_counts[family] += 1
        source_instruction_keys.update(
            instruction.identity for instruction in unit.source_instructions
        )
        selections.append(
            {
                "ordinal": len(selections),
                "unit_id": unit.unit_id,
                "owner_fragment_index": unit.owner_fragment_index,
                "source_effects": sum(
                    effect.get("side") == "arm32_source"
                    for effect in unit.normalized_effects
                ),
                "fp_opcode_count": len(opcodes),
                "fp_families": list(families),
            }
        )
    canonical_source = sorted(source_instruction_keys)
    body = {
        "schema_version": MPROJ_UNIT_ADMISSION_SCHEMA_VERSION,
        "priority_version": MPROJ_UNIT_FP_SEMANTICS_ADMISSION_VERSION,
        "plan_kind": "predeclared_quality_admission_cohort",
        "unit_ids_digest": manifest_digest,
        "candidate_priority_plan_id": candidate_priority_plan["priority_plan_id"],
        "candidate_selected_unit_ids_digest": stable_digest(list(candidate_ids)),
        "candidate_units": len(candidate_ids),
        "selected_units": len(selections),
        "selected_unit_ids_digest": stable_digest(
            [item["unit_id"] for item in selections]
        ),
        "predeclared_e2_source_pcs": len(canonical_source),
        "predeclared_e2_source_instructions_digest": stable_digest(canonical_source),
        "policy": {
            "fp_semantics_version": mproj_fp_semantics_version(
                effect for unit in by_id.values() for effect in unit.normalized_effects
            ),
            "future_exits_allowed": allow_future_exits,
            "supported_families": sorted(family_counts),
            "minimum_promotion_percent": 97,
            "post_execution_failure_filtering_allowed": False,
        },
        "fp_family_unit_counts": dict(sorted(family_counts.items())),
        "rejection_counts": dict(sorted(rejection_counts.items())),
        "selections": selections,
    }
    return {**body, "priority_plan_id": stable_digest(body)}


def admit_mproj_gpr_load_branch_units(
    *,
    units: Iterable[MprojVerificationUnit],
    candidate_priority_plan: Mapping[str, Any],
) -> dict[str, Any]:
    """Bind the repeated two-branch scalar-load template before execution."""

    validate_mproj_unit_priority_plan(candidate_priority_plan)
    candidate_ids = tuple(
        str(item.get("unit_id", ""))
        for item in candidate_priority_plan.get("selections", ())
    )
    candidate_id_set = set(candidate_ids)
    if (
        len(candidate_id_set) != len(candidate_ids)
        or stable_digest(list(candidate_ids))
        != candidate_priority_plan.get("selected_unit_ids_digest")
    ):
        raise MprojCacheError("MPROJ_UNIT_ADMISSION: candidate selection is stale")
    all_unit_ids: list[str] = []
    seen_unit_ids: set[str] = set()
    by_id: dict[str, MprojVerificationUnit] = {}
    for unit in units:
        unit.validate_identity()
        if unit.unit_id in seen_unit_ids:
            raise MprojCacheError("MPROJ_UNIT_ADMISSION: duplicate unit")
        seen_unit_ids.add(unit.unit_id)
        all_unit_ids.append(unit.unit_id)
        if unit.unit_id in candidate_id_set:
            by_id[unit.unit_id] = unit
    manifest_digest = stable_digest(sorted(all_unit_ids))
    if candidate_priority_plan.get("unit_ids_digest") != manifest_digest:
        raise MprojCacheError("MPROJ_UNIT_ADMISSION: unit manifest identity differs")
    if any(unit_id not in by_id for unit_id in candidate_ids):
        raise MprojCacheError("MPROJ_UNIT_ADMISSION: candidate unit is unknown")

    required_mnemonics = (
        "movw", "cmp", "bhi", "add", "ldr", "cmp", "beq",
    )
    selections: list[dict[str, Any]] = []
    rejection_counts: dict[str, int] = defaultdict(int)
    for unit_id in candidate_ids:
        unit = by_id[unit_id]
        source_effects = tuple(
            item
            for item in unit.normalized_effects
            if item.get("side") == "arm32_source"
        )
        if (
            unit.pairing_proof.get("method")
            != "paired_cfg_identity_effect_and_endpoint_contracts_v2"
        ):
            rejection_counts["pairing_method"] += 1
            continue
        if unit.opaque_dependencies:
            rejection_counts["opaque_dependency"] += 1
            continue
        if tuple(
            str(item.get("mnemonic", "")).lower() for item in source_effects
        ) != required_mnemonics:
            rejection_counts["normalized_template"] += 1
            continue
        if len(unit.memory_accesses) != 1:
            rejection_counts["single_memory_access"] += 1
            continue
        recipes, rejections = build_directed_path_recipes(
            source_instructions=unit.source_instructions,
            effects=unit.normalized_effects,
        )
        if rejections:
            rejection_counts["directed_recipe_incomplete"] += 1
            continue
        if not any(
            item.derivation.startswith("backward_cmp_live_inputs")
            and item.guest_data_u32_overrides
            for item in recipes
        ):
            rejection_counts["gpr_load_recipe_missing"] += 1
            continue
        selections.append(
            {
                "ordinal": len(selections),
                "unit_id": unit.unit_id,
                "owner_fragment_index": unit.owner_fragment_index,
                "source_effects": len(source_effects),
                "directed_recipes": len(recipes),
                "memory_accesses": len(unit.memory_accesses),
            }
        )
    body = {
        "schema_version": MPROJ_UNIT_ADMISSION_SCHEMA_VERSION,
        "priority_version": MPROJ_UNIT_GPR_LOAD_BRANCH_ADMISSION_VERSION,
        "plan_kind": "predeclared_quality_admission_cohort",
        "unit_ids_digest": manifest_digest,
        "candidate_priority_plan_id": str(
            candidate_priority_plan["priority_plan_id"]
        ),
        "candidate_selected_unit_ids_digest": stable_digest(list(candidate_ids)),
        "candidate_units": len(candidate_ids),
        "selected_units": len(selections),
        "selected_unit_ids_digest": stable_digest(
            [item["unit_id"] for item in selections]
        ),
        "policy": {
            "pairing_method": "paired_cfg_identity_effect_and_endpoint_contracts_v2",
            "normalized_source_mnemonics": list(required_mnemonics),
            "directed_recipe_version": MPROJ_DIRECTED_RECIPE_VERSION,
            "exactly_one_memory_access": True,
            "opaque_dependencies_allowed": False,
            "minimum_promotion_percent": 97,
            "post_execution_failure_filtering_allowed": False,
        },
        "rejection_counts": dict(sorted(rejection_counts.items())),
        "selections": selections,
    }
    return {**body, "priority_plan_id": stable_digest(body)}


def admit_mproj_prefix_load_branch_units(
    *,
    units: Iterable[MprojVerificationUnit],
    candidate_priority_plan: Mapping[str, Any],
) -> dict[str, Any]:
    """Bind the complete repeated prefix-constrained scalar-load cohort."""

    validate_mproj_unit_priority_plan(candidate_priority_plan)
    candidate_ids = tuple(
        str(item.get("unit_id", ""))
        for item in candidate_priority_plan.get("selections", ())
    )
    candidate_id_set = set(candidate_ids)
    if (
        len(candidate_id_set) != len(candidate_ids)
        or stable_digest(list(candidate_ids))
        != candidate_priority_plan.get("selected_unit_ids_digest")
    ):
        raise MprojCacheError("MPROJ_UNIT_ADMISSION: candidate selection is stale")
    all_unit_ids: list[str] = []
    seen_unit_ids: set[str] = set()
    by_id: dict[str, MprojVerificationUnit] = {}
    for unit in units:
        unit.validate_identity()
        if unit.unit_id in seen_unit_ids:
            raise MprojCacheError("MPROJ_UNIT_ADMISSION: duplicate unit")
        seen_unit_ids.add(unit.unit_id)
        all_unit_ids.append(unit.unit_id)
        if unit.unit_id in candidate_id_set:
            by_id[unit.unit_id] = unit
    manifest_digest = stable_digest(sorted(all_unit_ids))
    if candidate_priority_plan.get("unit_ids_digest") != manifest_digest:
        raise MprojCacheError("MPROJ_UNIT_ADMISSION: unit manifest identity differs")
    if any(unit_id not in by_id for unit_id in candidate_ids):
        raise MprojCacheError("MPROJ_UNIT_ADMISSION: candidate unit is unknown")

    required_mnemonics = ("cmp", "beq", "ldr", "cmp", "bls")
    selections: list[dict[str, Any]] = []
    selected_source_instructions: set[InstructionKey] = set()
    rejection_counts: dict[str, int] = defaultdict(int)
    for unit_id in candidate_ids:
        unit = by_id[unit_id]
        source_effects = tuple(
            item
            for item in unit.normalized_effects
            if item.get("side") == "arm32_source"
        )
        if (
            unit.pairing_proof.get("method")
            != "paired_cfg_identity_effect_and_endpoint_contracts_v2"
        ):
            rejection_counts["pairing_method"] += 1
            continue
        if unit.opaque_dependencies:
            rejection_counts["opaque_dependency"] += 1
            continue
        if tuple(
            str(item.get("mnemonic", "")).lower() for item in source_effects
        ) != required_mnemonics:
            rejection_counts["normalized_template"] += 1
            continue
        if len(unit.memory_accesses) != 1:
            rejection_counts["single_memory_access"] += 1
            continue
        recipes, rejections = build_directed_path_recipes(
            source_instructions=unit.source_instructions,
            effects=unit.normalized_effects,
        )
        if rejections or len(recipes) != 4:
            rejection_counts["directed_recipe_incomplete"] += 1
            continue
        prefix_recipes = tuple(
            item
            for item in recipes
            if item.derivation.endswith(":with_1_prefix_edges")
        )
        if len(prefix_recipes) != 2 or not any(
            item.guest_data_u32_overrides for item in prefix_recipes
        ):
            rejection_counts["prefix_load_recipe_missing"] += 1
            continue
        selections.append(
            {
                "ordinal": len(selections),
                "unit_id": unit.unit_id,
                "owner_fragment_index": unit.owner_fragment_index,
                "source_effects": len(source_effects),
                "directed_recipes": len(recipes),
                "memory_accesses": len(unit.memory_accesses),
            }
        )
        selected_source_instructions.update(
            (item.guest_pc, item.isa_state.value, item.size)
            for item in unit.source_instructions
        )
    source_instruction_keys = sorted(selected_source_instructions)
    body = {
        "schema_version": MPROJ_UNIT_ADMISSION_SCHEMA_VERSION,
        "priority_version": MPROJ_UNIT_PREFIX_LOAD_BRANCH_ADMISSION_VERSION,
        "plan_kind": "predeclared_quality_admission_cohort",
        "unit_ids_digest": manifest_digest,
        "candidate_priority_plan_id": str(
            candidate_priority_plan["priority_plan_id"]
        ),
        "candidate_selected_unit_ids_digest": stable_digest(list(candidate_ids)),
        "candidate_units": len(candidate_ids),
        "selected_units": len(selections),
        "selected_unit_ids_digest": stable_digest(
            [item["unit_id"] for item in selections]
        ),
        "predeclared_e2_source_pcs": len(source_instruction_keys),
        "predeclared_e2_source_instructions_digest": stable_digest(
            source_instruction_keys
        ),
        "policy": {
            "pairing_method": "paired_cfg_identity_effect_and_endpoint_contracts_v2",
            "normalized_source_mnemonics": list(required_mnemonics),
            "directed_recipe_version": MPROJ_DIRECTED_RECIPE_VERSION,
            "required_source_directed_recipes_per_unit": 4,
            "required_cache_retargeted_recipes_per_unit": 4,
            "exactly_one_memory_access": True,
            "opaque_dependencies_allowed": False,
            "promotion_denominator": "exact_predeclared_e2_source_pc_union",
            "minimum_promotion_percent": 97,
            "post_execution_failure_filtering_allowed": False,
        },
        "rejection_counts": dict(sorted(rejection_counts.items())),
        "selections": selections,
    }
    return {**body, "priority_plan_id": stable_digest(body)}


def admit_mproj_pre_helper_units(
    *,
    units: Iterable[MprojVerificationUnit],
    candidate_priority_plan: Mapping[str, Any],
    level1: bool = False,
    progress_callback: Callable[[str, int, int], None] | None = None,
    rejection_callback: Callable[[str, str], None] | None = None,
    validation_workers: int = 1,
) -> dict[str, Any]:
    """Bind every marginal exact pre-helper region before execution."""

    validate_mproj_unit_priority_plan(candidate_priority_plan)
    candidate_ids = tuple(
        str(item.get("unit_id", ""))
        for item in candidate_priority_plan.get("selections", ())
    )
    if (
        len(set(candidate_ids)) != len(candidate_ids)
        or stable_digest(list(candidate_ids))
        != candidate_priority_plan.get("selected_unit_ids_digest")
    ):
        raise MprojCacheError("MPROJ_UNIT_ADMISSION: candidate selection is stale")
    candidate_id_set = set(candidate_ids)
    unit_values = tuple(units)
    _validate_unit_identities(
        unit_values,
        workers=validation_workers,
        phase="admission-unit-identities",
        progress_callback=progress_callback,
    )
    all_unit_ids: list[str] = []
    seen_unit_ids: set[str] = set()
    by_id: dict[str, MprojVerificationUnit] = {}
    for unit in unit_values:
        if unit.unit_id in seen_unit_ids:
            raise MprojCacheError("MPROJ_UNIT_ADMISSION: duplicate unit")
        seen_unit_ids.add(unit.unit_id)
        all_unit_ids.append(unit.unit_id)
        if unit.unit_id in candidate_id_set:
            by_id[unit.unit_id] = unit
    manifest_digest = stable_digest(sorted(all_unit_ids))
    if candidate_priority_plan.get("unit_ids_digest") != manifest_digest:
        raise MprojCacheError("MPROJ_UNIT_ADMISSION: unit manifest identity differs")
    if any(unit_id not in by_id for unit_id in candidate_ids):
        raise MprojCacheError("MPROJ_UNIT_ADMISSION: candidate unit is unknown")

    selections: list[dict[str, Any]] = []
    selected_source_instructions: set[InstructionKey] = set()
    rejection_counts: dict[str, int] = defaultdict(int)
    results_by_ordinal: list[
        tuple[str | None, dict[str, Any] | None, tuple[InstructionKey, ...]] | None
    ] = [None] * len(candidate_ids)
    solver_tasks: list[tuple[int, MprojVerificationUnit, bool]] = []
    if progress_callback is not None:
        progress_callback("admission-precheck", 0, len(candidate_ids))
    for ordinal, unit_id in enumerate(candidate_ids):
        unit = by_id[unit_id]
        if source_directed_path_recipe_work_required(
            source_instructions=unit.source_instructions,
            effects=unit.normalized_effects,
        ):
            solver_tasks.append((ordinal, unit, level1))
        else:
            results_by_ordinal[ordinal] = _classify_pre_helper_candidate(
                (unit, level1)
            )
        if progress_callback is not None:
            progress_callback("admission-precheck", ordinal + 1, len(candidate_ids))
    # Longest-first dynamic scheduling keeps all workers useful near the tail.
    # The original ordinal travels with each task, so completion order cannot
    # affect rejection counts, selection order, or the artifact identity.
    solver_tasks.sort(
        key=lambda item: (-len(item[1].source_instructions), item[0])
    )
    pool = None
    completed_all = False
    try:
        if progress_callback is not None:
            progress_callback("admission-candidates", 0, len(solver_tasks))
        if validation_workers == 1:
            for completed, task in enumerate(solver_tasks, 1):
                ordinal, result = _classify_indexed_pre_helper_candidate(task)
                results_by_ordinal[ordinal] = result
                if progress_callback is not None:
                    progress_callback(
                        "admission-candidates", completed, len(solver_tasks)
                    )
        elif solver_tasks:
            pool = get_context("spawn").Pool(processes=validation_workers)
            pending = pool.imap_unordered(
                _classify_indexed_pre_helper_candidate,
                solver_tasks,
                chunksize=1,
            )
            completed = 0
            while completed < len(solver_tasks):
                try:
                    ordinal, result = pending.next(timeout=1.0)
                except ProcessTimeoutError:
                    if progress_callback is not None:
                        progress_callback(
                            "admission-candidates", completed, len(solver_tasks)
                        )
                    continue
                results_by_ordinal[ordinal] = result
                completed += 1
                if progress_callback is not None:
                    progress_callback(
                        "admission-candidates", completed, len(solver_tasks)
                    )
        for ordinal, result in enumerate(results_by_ordinal):
            if result is None:
                raise RuntimeError("MPROJ_UNIT_ADMISSION: missing candidate result")
            reason, selection, source_keys = result
            if reason is not None:
                rejection_counts[reason] += 1
                if rejection_callback is not None:
                    # Diagnostics stay outside the identity-bearing admission
                    # plan.  Canonical reduction order makes callback output
                    # deterministic even when classifiers finish out of order.
                    rejection_callback(candidate_ids[ordinal], reason)
            else:
                if selection is None:
                    raise RuntimeError(
                        "MPROJ_UNIT_ADMISSION: accepted result lacks selection"
                    )
                selection["ordinal"] = len(selections)
                selections.append(selection)
                selected_source_instructions.update(source_keys)
        completed_all = True
    finally:
        if pool is not None:
            if completed_all:
                pool.close()
            else:
                pool.terminate()
            pool.join()
    source_instruction_keys = sorted(selected_source_instructions)
    body = {
        "schema_version": MPROJ_UNIT_ADMISSION_SCHEMA_VERSION,
        "priority_version": (
            MPROJ_UNIT_PRE_HELPER_LEVEL1_ADMISSION_VERSION
            if level1
            else MPROJ_UNIT_PRE_HELPER_ADMISSION_VERSION
        ),
        "plan_kind": "predeclared_quality_admission_cohort",
        "unit_ids_digest": manifest_digest,
        "candidate_priority_plan_id": str(
            candidate_priority_plan["priority_plan_id"]
        ),
        "candidate_selected_unit_ids_digest": stable_digest(list(candidate_ids)),
        "candidate_units": len(candidate_ids),
        "selected_units": len(selections),
        "selected_unit_ids_digest": stable_digest(
            [item["unit_id"] for item in selections]
        ),
        "predeclared_e2_source_pcs": len(source_instruction_keys),
        "predeclared_e2_source_instructions_digest": stable_digest(
            source_instruction_keys
        ),
        "policy": {
            "pairing_method": "paired_cfg_identity_effect_and_endpoint_contracts_v2",
            "subfragment_attribution": sorted(
                _PRE_HELPER_SUBFRAGMENT_ATTRIBUTIONS
            ),
            "level1_fragment_entry_only": level1,
            "level1_predicated_effects_allowed": not level1,
            "level1_maximum_memory_accesses": 1 if level1 else None,
            "level1_memory_address_projection": (
                "exact_affine_entry_equation" if level1 else None
            ),
            "exactly_one_pre_helper_exit": True,
            "helper_behavior_claimed": False,
            "directed_recipe_version": MPROJ_DIRECTED_RECIPE_VERSION,
            "opaque_dependencies_allowed": False,
            "promotion_denominator": "exact_predeclared_e2_source_pc_union",
            "minimum_promotion_percent": 97,
            "post_execution_failure_filtering_allowed": False,
        },
        "rejection_counts": dict(sorted(rejection_counts.items())),
        "selections": selections,
    }
    return {**body, "priority_plan_id": stable_digest(body)}


def _effect_is_predicated(effect: Mapping[str, Any]) -> bool:
    mnemonic = str(effect.get("mnemonic", "")).lower()
    conditions = {
        "eq", "ne", "cs", "hs", "cc", "lo", "mi", "pl",
        "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le",
    }
    return (
        len(mnemonic) > 2
        and not mnemonic.startswith("b")
        and mnemonic[-2:] in conditions
    )


def _admit_mproj_fp_transfer_units(
    *,
    units: Iterable[MprojVerificationUnit],
    candidate_priority_plan: Mapping[str, Any],
    max_source_effects: int,
    transfer_selection: str,
    conditional_direct_branch_allowed: bool,
) -> dict[str, Any]:
    """Stream one manifest into an exact FP-transfer admission plan."""

    if max_source_effects <= 0:
        raise MprojCacheError("MPROJ_UNIT_ADMISSION: effect limit must be positive")
    try:
        validate_mproj_unit_priority_plan(candidate_priority_plan)
    except MprojCacheError as exc:
        raise MprojCacheError(
            "MPROJ_UNIT_ADMISSION: priority plan identity is stale"
        ) from exc
    priority_plan_id = str(candidate_priority_plan["priority_plan_id"])
    candidate_ids = tuple(
        str(item.get("unit_id", ""))
        for item in candidate_priority_plan.get("selections", ())
    )
    if (
        len(set(candidate_ids)) != len(candidate_ids)
        or stable_digest(list(candidate_ids))
        != candidate_priority_plan.get("selected_unit_ids_digest")
    ):
        raise MprojCacheError("MPROJ_UNIT_ADMISSION: candidate selection is stale")
    candidate_id_set = set(candidate_ids)
    all_unit_ids: list[str] = []
    seen_unit_ids: set[str] = set()
    by_id: dict[str, MprojVerificationUnit] = {}
    for unit in units:
        unit.validate_identity()
        if unit.unit_id in seen_unit_ids:
            raise MprojCacheError("MPROJ_UNIT_ADMISSION: duplicate unit")
        seen_unit_ids.add(unit.unit_id)
        all_unit_ids.append(unit.unit_id)
        if unit.unit_id in candidate_id_set:
            by_id[unit.unit_id] = unit
    manifest_digest = stable_digest(sorted(all_unit_ids))
    if candidate_priority_plan.get("unit_ids_digest") != manifest_digest:
        raise MprojCacheError("MPROJ_UNIT_ADMISSION: unit manifest identity differs")
    if any(unit_id not in by_id for unit_id in candidate_ids):
        raise MprojCacheError("MPROJ_UNIT_ADMISSION: candidate unit is unknown")

    selections: list[dict[str, Any]] = []
    rejection_counts: dict[str, int] = defaultdict(int)
    for unit_id in candidate_ids:
        unit = by_id[unit_id]
        source_effects = tuple(
            item
            for item in unit.normalized_effects
            if item.get("side") == "arm32_source"
        )
        if (
            unit.pairing_proof.get("method")
            != "paired_cfg_identity_effect_and_endpoint_contracts_v2"
        ):
            rejection_counts["pairing_method"] += 1
            continue
        transfer_plan = source_fp_compare_transfer_plan(unit.normalized_effects)
        if transfer_plan is None or transfer_plan.selection != transfer_selection:
            rejection_counts[f"{transfer_selection}_fp_transfer"] += 1
            continue
        has_conditional_direct_branch = any(
            (item.get("control_flow") or {}).get("kind")
            == "conditional_direct_branch"
            for item in source_effects
        )
        if not conditional_direct_branch_allowed and has_conditional_direct_branch:
            rejection_counts["conditional_direct_branch"] += 1
            continue
        if len(source_effects) > max_source_effects:
            rejection_counts["source_effect_limit"] += 1
            continue
        selections.append(
            {
                "ordinal": len(selections),
                "unit_id": unit.unit_id,
                "owner_fragment_index": unit.owner_fragment_index,
                "source_effects": len(source_effects),
                "source_fp_compare_count": transfer_plan.source_compare_count,
                "source_fp_compare_ordinal": transfer_plan.source_compare_ordinal,
                "transfer_selection": transfer_plan.selection,
            }
        )
    pathwise = transfer_selection == "last_executed"
    body = {
        "schema_version": MPROJ_UNIT_ADMISSION_SCHEMA_VERSION,
        "priority_version": (
            MPROJ_UNIT_PATHWISE_ADMISSION_VERSION
            if pathwise
            else MPROJ_UNIT_ADMISSION_VERSION
        ),
        "plan_kind": "predeclared_quality_admission_cohort",
        "unit_ids_digest": manifest_digest,
        "candidate_priority_plan_id": priority_plan_id,
        "candidate_selected_unit_ids_digest": stable_digest(list(candidate_ids)),
        "candidate_units": len(candidate_ids),
        "selected_units": len(selections),
        "selected_unit_ids_digest": stable_digest(
            [item["unit_id"] for item in selections]
        ),
        "policy": {
            "pairing_method": "paired_cfg_identity_effect_and_endpoint_contracts_v2",
            "fp_flag_ownership_version": (
                MPROJ_PATHWISE_FP_FLAG_OWNERSHIP_VERSION
                if pathwise
                else MPROJ_FP_FLAG_OWNERSHIP_VERSION
            ),
            "transfer_selection": transfer_selection,
            "every_source_fp_compare_immediately_transferred_by_vmrs": pathwise,
            "other_guest_nzcv_writers_allowed": not pathwise,
            "conditional_direct_branch_allowed": conditional_direct_branch_allowed,
            "max_arm32_source_effects": max_source_effects,
            "minimum_promotion_percent": 97,
            "post_execution_failure_filtering_allowed": False,
        },
        "rejection_counts": dict(sorted(rejection_counts.items())),
        "selections": selections,
    }
    return {**body, "priority_plan_id": stable_digest(body)}


def prioritize_mproj_verification_units(
    *,
    units: Iterable[MprojVerificationUnit],
    covered_source_instructions: Iterable[MprojSourceInstruction | InstructionKey] = (),
    eligible_source_instructions: (
        Iterable[MprojSourceInstruction | InstructionKey] | None
    ) = None,
    estimated_milliseconds_per_obligation: Mapping[str, int] | None = None,
    unit_limit: int | None = None,
    include_zero_marginal: bool = False,
    progress_callback: Callable[[str, int, int], None] | None = None,
    validation_workers: int = 1,
) -> dict[str, Any]:
    """Return a deterministic lazy-greedy marginal-PC execution schedule.

    The heap is updated only for candidates sharing newly covered PCs.  This
    avoids rescanning every unit after every choice while preserving the exact
    greedy result and stable identity tie-break.
    """

    values = tuple(sorted(units, key=lambda item: item.unit_id))
    units_by_id = {item.unit_id: item for item in values}
    initial_values = tuple(covered_source_instructions)
    eligible_values = (
        None
        if eligible_source_instructions is None
        else tuple(eligible_source_instructions)
    )
    if len({item.unit_id for item in values}) != len(values):
        raise MprojCacheError("MPROJ_UNIT_PRIORITY: duplicate unit")
    if unit_limit is not None and unit_limit <= 0:
        raise MprojCacheError("MPROJ_UNIT_PRIORITY: unit limit must be positive")
    _validate_unit_identities(
        values,
        workers=validation_workers,
        phase="priority-unit-identities",
        progress_callback=progress_callback,
    )
    timings = {
        "state": 1000,
        "fault": 1500,
        "nzcv": 250,
        **{
            str(key): int(value)
            for key, value in (estimated_milliseconds_per_obligation or {}).items()
        },
    }
    if any(value <= 0 for value in timings.values()):
        raise MprojCacheError("MPROJ_UNIT_PRIORITY: timing estimate is invalid")
    covered: set[InstructionKey] = {
        item.identity if isinstance(item, MprojSourceInstruction) else tuple(item)
        for item in initial_values
    }
    eligible = (
        None
        if eligible_values is None
        else {
            item.identity
            if isinstance(item, MprojSourceInstruction)
            else tuple(item)
            for item in eligible_values
        }
    )
    remaining: dict[str, set[InstructionKey]] = {}
    if progress_callback is not None:
        progress_callback("priority-index", 0, len(values))
    for completed, unit in enumerate(values, 1):
        source_keys = {item.identity for item in unit.source_instructions}
        if eligible is not None:
            source_keys.intersection_update(eligible)
        remaining[unit.unit_id] = source_keys - covered
        if progress_callback is not None:
            progress_callback("priority-index", completed, len(values))
    by_pc: dict[InstructionKey, set[str]] = defaultdict(set)
    for unit_id, pcs in remaining.items():
        for pc in pcs:
            by_pc[pc].add(unit_id)
    cost = {unit.unit_id: _estimated_cost_ms(unit, timings) for unit in values}
    generation = {unit.unit_id: 0 for unit in values}
    heap: list[tuple[Fraction, int, str, int]] = []

    def push(unit_id: str) -> None:
        marginal = len(remaining[unit_id])
        # heapq is a min heap; negative exact Fraction is the score.  The
        # secondary keys prefer more PCs then stable unit identity.
        heapq.heappush(
            heap,
            (-Fraction(marginal * 60_000, cost[unit_id]), -marginal, unit_id, generation[unit_id]),
        )

    for unit in values:
        push(unit.unit_id)
    selected: list[dict[str, Any]] = []
    selected_ids: set[str] = set()
    cumulative = 0
    desired = len(values) if unit_limit is None else min(unit_limit, len(values))
    if progress_callback is not None:
        progress_callback("priority-selection", 0, desired)
    while heap and len(selected) < desired:
        _, _, unit_id, stamp = heapq.heappop(heap)
        if unit_id in selected_ids or stamp != generation[unit_id]:
            continue
        marginal_pcs = sorted(remaining[unit_id])
        if not marginal_pcs and not include_zero_marginal:
            break
        selected_ids.add(unit_id)
        cumulative += len(marginal_pcs)
        unit = units_by_id[unit_id]
        repair = plan_mproj_nzcv_repair(unit)
        selected.append(
            {
                "ordinal": len(selected),
                "unit_id": unit_id,
                "owner_fragment_index": unit.owner_fragment_index,
                "marginal_unique_pcs": len(marginal_pcs),
                "marginal_source_instructions_digest": stable_digest(marginal_pcs),
                "estimated_milliseconds": cost[unit_id],
                "marginal_pcs_per_estimated_minute": {
                    "numerator": len(marginal_pcs) * 60_000,
                    "denominator": cost[unit_id],
                },
                "state_obligations": len(unit.required_state_obligations),
                "fault_obligations": len(unit.required_fault_ids),
                "repair_family": repair.family if repair is not None else "none",
                "cumulative_marginal_unique_pcs": cumulative,
            }
        )
        affected: set[str] = set()
        for pc in marginal_pcs:
            affected.update(by_pc.pop(pc, ()))
        covered.update(marginal_pcs)
        for affected_id in affected - selected_ids:
            remaining[affected_id].difference_update(marginal_pcs)
            generation[affected_id] += 1
            push(affected_id)
        if progress_callback is not None:
            progress_callback("priority-selection", len(selected), desired)
    body = {
        "schema_version": MPROJ_UNIT_PRIORITY_SCHEMA_VERSION,
        "priority_version": MPROJ_UNIT_PRIORITY_VERSION,
        "unit_ids_digest": stable_digest([item.unit_id for item in values]),
        "initially_covered_instructions_digest": "",
        "eligible_source_instructions_digest": (
            "unrestricted" if eligible is None else stable_digest(sorted(eligible))
        ),
        "eligible_source_instructions": (
            None if eligible is None else len(eligible)
        ),
        "timing_model_ms": dict(sorted(timings.items())),
        "candidate_units": len(values),
        "selected_units": len(selected),
        "selected_unit_ids_digest": stable_digest([item["unit_id"] for item in selected]),
        "cumulative_marginal_unique_pcs": cumulative,
        "selections": selected,
    }
    if include_zero_marginal:
        body["include_zero_marginal_units"] = True
    # Bind the actual initial set, rather than the mutated working coverage.
    initial_keys = sorted({
        item.identity if isinstance(item, MprojSourceInstruction) else tuple(item)
        for item in initial_values
    })
    body["initially_covered_instructions_digest"] = stable_digest(initial_keys)
    return {**body, "priority_plan_id": stable_digest(body)}


def _estimated_cost_ms(unit: MprojVerificationUnit, timings: Mapping[str, int]) -> int:
    cost = len(unit.required_state_obligations) * timings["state"]
    cost += len(unit.required_fault_ids) * timings["fault"]
    repair = plan_mproj_nzcv_repair(unit)
    if repair is not None:
        cost += len(unit.required_state_obligations) * timings["nzcv"]
    return max(cost, timings["state"])

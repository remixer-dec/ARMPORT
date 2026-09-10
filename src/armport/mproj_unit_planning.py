"""Identity-bound execution-plan construction for Mproj verification units."""

from __future__ import annotations

import copy
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from .io import stable_digest
from .mproj_block_anchors import MprojBlockAnchor
from .mproj_bridge import MprojCacheError
from .mproj_campaign import (
    MprojGeneratedStateRecipe,
    generate_mproj_state_recipes,
)
from .mproj_cfg import (
    MprojDirectedPathRecipe,
    _arm_branch_condition,
    _predicated_effect_condition,
    build_cache_cfg_region,
    build_directed_path_recipes,
    build_source_cfg_region,
    pair_cfg_edge_identities,
)
from .mproj_emulator import MprojUnicornBoundaryRunner
from .mproj_memory_events import arm_condition_holds
from .mproj_semantic_repair import (
    arm32_integer_flag_writer_mnemonic,
    mproj_semantic_repair_manifest,
)
from .mproj_unicorn_resources import _measured
from .mproj_verification_ir import (
    MprojVerificationUnit,
    mproj_cache_path_outcome,
    mproj_source_path_outcome,
)


MPROJ_UNIT_EXECUTION_PLAN_VERSION = "complete-unit-execution-plan-v1"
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

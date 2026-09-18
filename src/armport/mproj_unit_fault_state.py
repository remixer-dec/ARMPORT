"""Focused fault-state materialization for Mproj verification units."""

from __future__ import annotations

import copy
from collections.abc import Iterable, Mapping
from dataclasses import replace
from typing import Any

from .mproj_address_equations import source_entry_address_equation
from .mproj_block_anchors import MprojBlockAnchor
from .mproj_bridge import MprojCacheError
from .mproj_campaign import (
    MprojVerificationUnitCaseExecution,
    run_mproj_verification_unit_case,
)
from .mproj_cfg import (
    MprojDirectedPathRecipe,
    _arm_branch_condition,
    _nzcv_for_compare,
)
from .mproj_emulator import (
    GUEST_DATA_BASE,
    PAGE_SIZE,
    MprojConcreteMemoryRegion,
    MprojConcreteState,
    MprojUnicornBoundaryRunner,
)
from .mproj_runtime_state import MprojExitReason
from .mproj_unicorn_resources import checked_memory_interval
from .mproj_unit_state import (
    _collect_entry_load_dependencies,
    _evaluate_access_address,
    _evaluate_entry_address_equation,
    _guest_gpr_index,
    _materialize_directed_path_state,
    _materialize_entry_load_dependencies,
    _materialize_memory_access_state,
    _materialize_solved_access_pages,
    _plan_entry_load_values,
)
from .mproj_memory_events import arm_condition_holds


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
        if raw_address is None:
            continue
        try:
            width = int(run.fault.get("size", 1))
            address = int(str(raw_address), 0)
            interval = checked_memory_interval(
                address, width, alignment=PAGE_SIZE,
                upper_bound=0x1_0000_0000,
            )
        except (ValueError, OverflowError):
            return None
        requested.append((interval.mapping_start, interval.mapping_end))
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

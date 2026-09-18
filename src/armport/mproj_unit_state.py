"""Boundary, memory, and entry-state materialization for Mproj units."""

from __future__ import annotations

import hashlib
from collections.abc import Iterable, Mapping
from dataclasses import replace
from typing import Any

from .mproj_bridge import MprojCacheError
from .mproj_campaign import _materialize_mproj_generated_state
from .mproj_emulator import (
    GUEST_DATA_BASE,
    GUEST_STACK_BASE,
    PAGE_SIZE,
    MprojConcreteMemoryPatch,
    MprojConcreteMemoryRegion,
    MprojConcreteState,
    MprojUnicornBoundaryRunner,
    _MprojConcreteStateDraft,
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
    unit_allows_recovered_entry_equations as _unit_allows_recovered_equations,
)
from .mproj_memory_events import arm_condition_holds
from .mproj_unicorn_resources import _measured, checked_memory_interval
from .mproj_verification_ir import MprojCutpointKind, MprojVerificationUnit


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
        try:
            interval = checked_memory_interval(
                address, width, alignment=PAGE_SIZE,
                upper_bound=0x1_0000_0000,
            )
        except (ValueError, OverflowError) as error:
            raise MprojCacheError(
                "MPROJ_UNIT_MEMORY_STATE: solved address is outside ARM32"
            ) from error
        if any(
            region.start <= address
            and interval.logical_end <= region.start + len(region.data)
            for region in memory
        ):
            continue
        start, end = interval.mapping_start, interval.mapping_end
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

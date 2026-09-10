"""Fault address projection and completed-event materialization helpers."""

from __future__ import annotations

from collections.abc import Mapping
from typing import TYPE_CHECKING, Any

from .mproj_address_equations import source_entry_address_equation
from .mproj_bridge import MprojCacheError
from .mproj_entry_contracts import (
    MprojEntryContractError,
    entry_register_materialization_plan,
    entry_register_materializations_match,
    entry_state_materialization_plan,
    entry_state_materializations_match,
    unit_allows_recovered_entry_equations as _unit_allows_recovered_equations,
)
from .mproj_execution_flags import _arm_gpr_index

if TYPE_CHECKING:
    from .mproj_emulator import MprojConcreteState

def _unit_source_fault_address(
    state: MprojConcreteState,
    unit: Any,
    fault_id: str,
    *,
    access_override: Mapping[str, Any] | None = None,
    effects_override: tuple[Mapping[str, Any], ...] | None = None,
    equation_is_persisted: bool | None = None,
) -> int:
    """Evaluate the identity-bound paired source access from shared input."""

    access = access_override or next(
        (
            item
            for item in unit.memory_accesses
            if str(item.get("fault_id")) == fault_id
        ),
        None,
    )
    if access is None:
        raise MprojCacheError(
            "MPROJ_FAULT_SCENARIO_ADDRESS: paired access is missing"
        )
    address = access.get("source_address")
    if not isinstance(address, dict):
        raise MprojCacheError(
            "MPROJ_FAULT_SCENARIO_ADDRESS: paired source address is missing"
        )
    entry_equation = access.get("source_entry_address_equation")
    persisted_equation = (
        isinstance(entry_equation, Mapping)
        if equation_is_persisted is None
        else equation_is_persisted
    )
    if not persisted_equation and _unit_allows_recovered_equations(unit):
        entry_equation = source_entry_address_equation(
            effects=(effects_override or unit.normalized_effects),
            source_effect_id=str(access.get("source_effect_id", "")),
            address=address,
        )
    if isinstance(entry_equation, Mapping):
        try:
            _validate_entry_register_materializations(state, entry_equation)
            load_values = _validate_entry_load_materializations(
                state, entry_equation
            )
            return _unit_entry_equation_address(
                state, entry_equation, load_values
            )
        except _MprojEntryLoadAlias:
            # A non-alias check is an applicability condition, not proof that
            # the legacy architectural address is invalid.
            pass
        except MprojCacheError:
            if persisted_equation:
                raise
    absolute = address.get("absolute")
    if absolute is not None:
        if not isinstance(absolute, int) or not 0 <= absolute <= 0xFFFF_FFFF:
            raise MprojCacheError(
                "MPROJ_FAULT_SCENARIO_ADDRESS: paired absolute address is invalid"
            )
        return absolute
    base = _arm_gpr_index(str(address.get("base", "")))
    index_name = address.get("index")
    index = _arm_gpr_index(str(index_name)) if index_name is not None else None
    if base is None or (index_name is not None and index is None):
        raise MprojCacheError(
            "MPROJ_FAULT_SCENARIO_ADDRESS: paired source register is unsupported"
        )
    registers = state.boundary.gpr_r0_r14
    value = registers[base] + int(address.get("displacement", 0))
    if index is not None:
        indexed = registers[index] * int(address.get("scale", 1))
        shift = int(address.get("shift_value", 0))
        shift_type = int(address.get("shift_type", 0))
        if shift:
            if shift_type not in {0, 2}:
                raise MprojCacheError(
                    "MPROJ_FAULT_SCENARIO_ADDRESS: paired source shift is unsupported"
                )
            indexed <<= shift
        value += indexed
    return value & 0xFFFF_FFFF


def _unit_entry_equation_address(
    state: MprojConcreteState,
    equation: Mapping[str, Any],
    load_values: Mapping[int, int] | None = None,
) -> int:
    value = int(equation.get("constant", 0))
    for name, coefficient in (equation.get("coefficients") or {}).items():
        register_name, separator, mask_text = str(name).partition("&")
        index = _arm_gpr_index(register_name)
        if index is None:
            raise MprojCacheError(
                "MPROJ_FAULT_SCENARIO_ADDRESS: entry equation register is unsupported"
            )
        register_value = state.boundary.gpr_r0_r14[index]
        if separator:
            try:
                mask = int(mask_text, 0)
            except ValueError as error:
                raise MprojCacheError(
                    "MPROJ_FAULT_SCENARIO_ADDRESS: entry equation mask is invalid"
                ) from error
            if mask != 0xFFFF:
                raise MprojCacheError(
                    "MPROJ_FAULT_SCENARIO_ADDRESS: entry equation mask is unsupported"
                )
            register_value &= mask
        value += register_value * int(coefficient)
    for ordinal, coefficient in (equation.get("load_coefficients") or {}).items():
        key = int(ordinal)
        if load_values is None or key not in load_values:
            raise MprojCacheError(
                "MPROJ_FAULT_SCENARIO_ADDRESS: load SSA value is unavailable"
            )
        value += load_values[key] * int(coefficient)
    return value & 0xFFFF_FFFF


class _MprojEntryLoadAlias(MprojCacheError):
    """A recovered load equation is inapplicable after an earlier store."""


def _validate_entry_load_materializations(
    state: MprojConcreteState,
    equation: Mapping[str, Any],
) -> dict[int, int]:
    """Check each load-derived affine substitution against entry memory."""

    dependencies: dict[int, Mapping[str, Any]] = {}
    for dependency in equation.get("load_materializations") or ():
        if not isinstance(dependency, Mapping):
            raise MprojCacheError(
                "MPROJ_FAULT_SCENARIO_ADDRESS: load dependency is invalid"
            )
        ordinal = int(dependency.get("ordinal", -1))
        prior = dependencies.setdefault(ordinal, dependency)
        if ordinal < 0 or prior != dependency:
            raise MprojCacheError(
                "MPROJ_FAULT_SCENARIO_ADDRESS: load dependencies conflict"
            )
    load_values: dict[int, int] = {}
    ssa_mode = equation.get("load_value_model") == "per-load-ssa-v1"
    for ordinal, dependency in sorted(dependencies.items()):
        address_equation = dependency.get("address_equation")
        width = int(dependency.get("width", 0))
        if not isinstance(address_equation, Mapping) or width != 4:
            raise MprojCacheError(
                "MPROJ_FAULT_SCENARIO_ADDRESS: load dependency is unsupported"
            )
        referenced = {
            int(value)
            for value in (address_equation.get("load_coefficients") or {})
        }
        if any(value >= ordinal for value in referenced):
            raise MprojCacheError(
                "MPROJ_FAULT_SCENARIO_ADDRESS: load SSA dependency is not ordered"
            )
        address = _unit_entry_equation_address(
            state, address_equation, load_values
        )
        matches = tuple(
            region
            for region in state.memory
            if region.start <= address
            and address + width <= region.start + len(region.data)
        )
        if len(matches) != 1:
            raise MprojCacheError(
                "MPROJ_FAULT_SCENARIO_ADDRESS: load dependency is unbounded"
            )
        region = matches[0]
        offset = address - region.start
        observed = int.from_bytes(region.data[offset:offset + width], "little")
        load_values[ordinal] = observed
        if not ssa_mode:
            destination = _arm_gpr_index(
                str(dependency.get("destination_register", ""))
            )
            if destination is None:
                raise MprojCacheError(
                    "MPROJ_FAULT_SCENARIO_ADDRESS: load dependency is unsupported"
                )
            expected = state.boundary.gpr_r0_r14[destination] & 0xFFFF_FFFF
            if observed != expected:
                raise MprojCacheError(
                    "MPROJ_FAULT_SCENARIO_ADDRESS: load dependency value differs"
                )
    for check in equation.get("load_nonalias_checks") or ():
        if not isinstance(check, Mapping):
            raise MprojCacheError(
                "MPROJ_FAULT_SCENARIO_ADDRESS: load nonalias check is invalid"
            )
        ordinal = int(check.get("load_ordinal", -1))
        write_equation = check.get("write_address_equation")
        write_width = int(check.get("write_width", 0))
        dependency = dependencies.get(ordinal)
        if (
            dependency is None
            or not isinstance(write_equation, Mapping)
            or write_width <= 0
        ):
            raise MprojCacheError(
                "MPROJ_FAULT_SCENARIO_ADDRESS: load nonalias check is unsupported"
            )
        load_address = _unit_entry_equation_address(
            state, dependency["address_equation"], load_values
        )
        write_address = _unit_entry_equation_address(
            state, write_equation, load_values
        )
        load_width = int(dependency.get("width", 0))
        if (
            load_address + load_width > 0x1_0000_0000
            or write_address + write_width > 0x1_0000_0000
            or (
                write_address < load_address + load_width
                and load_address < write_address + write_width
            )
        ):
            raise _MprojEntryLoadAlias(
                "MPROJ_FAULT_SCENARIO_ADDRESS: prior store aliases load dependency"
            )
    return load_values


def _validate_entry_register_materializations(
    state: MprojConcreteState,
    equation: Mapping[str, Any],
) -> None:
    """Check bounded arithmetic substitutions against the entry GPR image."""

    try:
        plan = entry_register_materialization_plan(equation)
        state_plan = entry_state_materialization_plan(equation)
    except MprojEntryContractError as error:
        detail = (
            "unsupported"
            if error.reason in {"record_invalid", "reason_unsupported"}
            else "invalid"
        )
        raise MprojCacheError(
            f"MPROJ_FAULT_SCENARIO_ADDRESS: register materialization is {detail}"
        ) from error
    if not entry_register_materializations_match(
        state.boundary.gpr_r0_r14,
        plan,
    ):
        raise MprojCacheError(
            "MPROJ_FAULT_SCENARIO_ADDRESS: register materialization value differs"
        )
    if not entry_state_materializations_match(
        fpscr=state.boundary.fpscr,
        vector_image=state.vector_image,
        plan=state_plan,
    ):
        raise MprojCacheError(
            "MPROJ_FAULT_SCENARIO_ADDRESS: FP state materialization value differs"
        )


def _paired_fault_adjustment_required(
    *,
    paired_exit_automaton: Any | None,
    typed_exit: Mapping[str, Any] | None,
) -> bool:
    """Retain recovery adjustment only when an isolated access writes back.

    A standalone paired-unit run seeds x0-x14 with architectural entry values.
    Non-writeback source/cache accesses therefore have no cache-internal biased
    GPR to recover at their fault cutpoint.  Applying persistent fragment
    metadata adjustment in that case mutates an already architectural value.
    """

    if paired_exit_automaton is None or not isinstance(typed_exit, Mapping):
        return True
    fault_id = typed_exit.get("edge_id")
    if fault_id is None:
        return False
    matches = tuple(
        item
        for item in paired_exit_automaton.unit.memory_accesses
        if str(item.get("fault_id")) == str(fault_id)
    )
    if len(matches) != 1:
        return False
    access = matches[0]
    if not (access.get("source_writeback") or access.get("cache_writeback")):
        return False
    address = access.get("source_address")
    if not isinstance(address, Mapping):
        return False
    # Persistent fragment metadata commonly records the inverse displacement
    # needed to recover an architectural base from a cache effective-address
    # temporary.  It is valid only when the selected access has that exact
    # relation.  Applying the fragment-wide adjustment to another access, or
    # to a zero-displacement access, mutates an already architectural GPR.
    return (
        int(address.get("displacement", 0))
        + int(access.get("fault_adjust_offset", 0))
        == 0
    )


def _project_completed_compound_loads(
    *,
    engine: Any,
    initial: MprojConcreteState,
    unit: Any,
    fault_id: str,
    fault_address: int | None,
    gprs: list[int],
) -> None:
    """Commit source load events preceding a selected compound fault.

    ARM LDM/LDRD can commit earlier register loads before a later event faults,
    while one AArch64 LDP can leave both destinations unchanged.  The unit's
    ordered event contract identifies the source events that completed.  Read
    their values from the independently executed cache memory image and place
    them in the architectural guest registers before boundary comparison.
    """

    selected = next(
        (
            item
            for item in unit.memory_accesses
            if str(item.get("fault_id")) == str(fault_id)
        ),
        None,
    )
    if selected is None:
        return
    effect_id = str(selected.get("source_effect_id", ""))
    effect = next(
        (
            item
            for item in unit.normalized_effects
            if item.get("side") == "arm32_source"
            and str(item.get("effect_id")) == effect_id
        ),
        None,
    )
    if effect is None:
        return
    mnemonic = str(effect.get("mnemonic", "")).lower()
    operands = tuple(effect.get("operands") or ())
    register_names = [
        str(item.get("name", "")).lower()
        for item in operands
        if isinstance(item, Mapping) and item.get("type") == "register"
    ]
    if mnemonic.startswith("ldm") or mnemonic == "pop":
        destinations = register_names[1:] if mnemonic.startswith("ldm") else register_names
    elif mnemonic == "ldrd":
        destinations = register_names[:2]
    else:
        return
    selected_subordinal = int(selected.get("source_event_subordinal", 0))
    earlier = sorted(
        (
            item
            for item in unit.memory_accesses
            if str(item.get("source_effect_id", "")) == effect_id
            and int(item.get("source_event_subordinal", 0)) < selected_subordinal
        ),
        key=lambda item: int(item.get("source_event_subordinal", 0)),
    )
    for access in earlier:
        subordinal = int(access.get("source_event_subordinal", 0))
        if subordinal >= len(destinations):
            return
        register = _arm_gpr_index(destinations[subordinal])
        width = int(access.get("access_size", 0))
        if register is None or width not in {1, 2, 4}:
            return
        address = (
            (
                int(fault_address)
                + (subordinal - selected_subordinal) * width
            )
            & 0xFFFF_FFFF
            if fault_address is not None
            else _unit_source_fault_address(
                initial, unit, str(access.get("fault_id"))
            )
        )
        gprs[register] = int.from_bytes(engine.mem_read(address, width), "little")

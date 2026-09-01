"""Shared admission rules for recovered Mproj entry-state equations."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from typing import Any


_ARM_GPR_ALIASES = {
    "sb": "r9",
    "sl": "r10",
    "fp": "r11",
    "ip": "r12",
    "sp": "r13",
    "lr": "r14",
}
_ENTRY_REGISTER_MATERIALIZATION_REASONS = {
    "mla_zero_multiplicand",
    "predicated_move_fallthrough",
    "shift_zero_source",
}
_ENTRY_STATE_MATERIALIZATION_REASONS = {"predicated_move_fallthrough"}


class MprojEntryContractError(ValueError):
    """A recovered equation requests an invalid entry-state write."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def arm_gpr_index(name: str) -> int | None:
    """Resolve an ARM32 GPR name, including the architectural aliases."""

    normalized = _ARM_GPR_ALIASES.get(name.lower(), name.lower())
    if normalized.startswith("r") and normalized[1:].isdigit():
        index = int(normalized[1:])
        return index if 0 <= index <= 14 else None
    return None


def unit_allows_recovered_entry_equations(unit: Any) -> bool:
    """Allow ordinary units to use equations recovered from source effects."""

    return not unit.pairing_proof.get("loop_backedge")


def source_access_entry_equation(
    unit: Any,
    access: Mapping[str, Any],
) -> Mapping[str, Any] | None:
    """Return a persisted or contract-admissible recovered entry equation.

    Older verification-unit identities predate persisted entry equations.
    Preserve those identities while applying the same fail-closed recovery
    boundary used by fault replay: ordinary units may recover an exact source
    equation, while loop units require the bounded loop proof.
    """

    persisted = access.get("source_entry_address_equation")
    if isinstance(persisted, Mapping):
        return persisted
    address = access.get("source_address")
    if not isinstance(address, Mapping):
        return None
    from .mproj_address_equations import source_entry_address_equation

    recovered = source_entry_address_equation(
        effects=unit.normalized_effects,
        source_effect_id=str(access.get("source_effect_id", "")),
        address=address,
    )
    if not isinstance(recovered, Mapping):
        return None
    if unit_allows_recovered_entry_equations(unit):
        return recovered
    return (
        recovered
        if recovered_loop_entry_equation_is_proven(unit, recovered)
        else None
    )


def source_access_has_linear_entry_prefix(
    unit: Any,
    access: Mapping[str, Any],
) -> bool:
    """Admit a first-pass access before any in-unit control transfer."""

    source_effect_id = str(access.get("source_effect_id", ""))
    prefix: list[Mapping[str, Any]] = []
    found = False
    for effect in unit.normalized_effects:
        if effect.get("side") != "arm32_source":
            continue
        if str(effect.get("effect_id", "")) == source_effect_id:
            found = True
            break
        prefix.append(effect)
    return found and not any(effect.get("control_flow") for effect in prefix)


def entry_equation_registers_are_unit_invariant(
    unit: Any,
    equation: Mapping[str, Any],
) -> bool:
    """Check that every equation GPR is known and unwritten by the unit."""

    used = {
        arm_gpr_index(str(name).partition("&")[0])
        for name in (equation.get("coefficients") or {})
    }
    written = {
        arm_gpr_index(str(name))
        for effect in unit.normalized_effects
        if effect.get("side") == "arm32_source"
        for name in effect.get("register_writes") or ()
    }
    return None not in used and not (used & written)


def entry_equation_is_unit_invariant(
    unit: Any,
    equation: Mapping[str, Any],
) -> bool:
    """Admit a loop equation that depends only on invariant entry GPRs."""

    if (
        equation.get("load_coefficients")
        or equation.get("load_materializations")
        or equation.get("state_materializations")
    ):
        return False
    return entry_equation_registers_are_unit_invariant(unit, equation)


def recovered_loop_entry_equation_is_proven(
    unit: Any,
    equation: Mapping[str, Any],
) -> bool:
    """Admit invariant or bounded one-load SSA equations in loop units."""

    if (
        equation.get("register_materializations")
        or equation.get("state_materializations")
        or not entry_equation_registers_are_unit_invariant(unit, equation)
    ):
        return False
    dependencies = tuple(equation.get("load_materializations") or ())
    if not dependencies:
        return not equation.get("load_coefficients")
    if (
        len(dependencies) != 1
        or equation.get("load_value_model") != "per-load-ssa-v1"
        or not isinstance(dependencies[0], Mapping)
    ):
        return False
    try:
        ordinal = int(dependencies[0].get("ordinal", -1))
        referenced = {
            int(value) for value in (equation.get("load_coefficients") or {})
        }
    except (TypeError, ValueError):
        return False
    if ordinal < 0 or referenced - {ordinal}:
        return False
    address_equation = dependencies[0].get("address_equation")
    return (
        isinstance(address_equation, Mapping)
        and not address_equation.get("load_coefficients")
        and not address_equation.get("load_materializations")
        and not address_equation.get("register_materializations")
        and entry_equation_registers_are_unit_invariant(unit, address_equation)
    )


def entry_register_materialization_plan(
    equation: Mapping[str, Any],
) -> tuple[tuple[int, int], ...]:
    """Validate and return the bounded GPR writes requested by an equation."""

    plan: list[tuple[int, int]] = []
    seen: dict[int, int] = {}
    for materialization in equation.get("register_materializations") or ():
        if not isinstance(materialization, Mapping):
            raise MprojEntryContractError("record_invalid")
        if materialization.get("reason") not in (
            _ENTRY_REGISTER_MATERIALIZATION_REASONS
        ):
            raise MprojEntryContractError("reason_unsupported")
        register = arm_gpr_index(str(materialization.get("register", "")))
        try:
            value = int(materialization.get("value", -1))
        except (TypeError, ValueError) as error:
            raise MprojEntryContractError("value_invalid") from error
        if register is None or register == 13 or value != 0:
            raise MprojEntryContractError("write_unsupported")
        prior = seen.setdefault(register, value)
        if prior != value:
            raise MprojEntryContractError("write_conflict")
        if (register, value) not in plan:
            plan.append((register, value))
    return tuple(plan)


def entry_register_materializations_match(
    registers: Sequence[int],
    plan: Sequence[tuple[int, int]],
) -> bool:
    """Check a validated materialization plan against one entry GPR image."""

    return all(
        0 <= register < len(registers)
        and (int(registers[register]) & 0xFFFF_FFFF) == value
        for register, value in plan
    )


def entry_state_materialization_plan(
    equation: Mapping[str, Any],
) -> tuple[int | None, tuple[tuple[int, int], ...]]:
    """Validate exact FPSCR-NZCV and scalar-vector entry requirements."""

    fpscr_nzcv: int | None = None
    vector: dict[int, int] = {}
    seen_ordinals: set[int] = set()
    for expected_ordinal, materialization in enumerate(
        equation.get("state_materializations") or ()
    ):
        if not isinstance(materialization, Mapping):
            raise MprojEntryContractError("state_record_invalid")
        if materialization.get("reason") not in _ENTRY_STATE_MATERIALIZATION_REASONS:
            raise MprojEntryContractError("state_reason_unsupported")
        try:
            ordinal = int(materialization.get("ordinal", -1))
            value = int(materialization.get("value", -1))
        except (TypeError, ValueError) as error:
            raise MprojEntryContractError("state_value_invalid") from error
        if ordinal != expected_ordinal or ordinal in seen_ordinals:
            raise MprojEntryContractError("state_ordinal_invalid")
        seen_ordinals.add(ordinal)
        kind = str(materialization.get("kind", ""))
        if kind == "fpscr_nzcv":
            if not 0 <= value <= 0xF:
                raise MprojEntryContractError("state_value_invalid")
            if fpscr_nzcv is not None and fpscr_nzcv != value:
                raise MprojEntryContractError("state_write_conflict")
            fpscr_nzcv = value
        elif kind == "vector_u32":
            try:
                index = int(materialization.get("index", -1))
            except (TypeError, ValueError) as error:
                raise MprojEntryContractError("state_index_invalid") from error
            if not 0 <= index < 64 or not 0 <= value <= 0xFFFF_FFFF:
                raise MprojEntryContractError("state_write_unsupported")
            prior = vector.setdefault(index, value)
            if prior != value:
                raise MprojEntryContractError("state_write_conflict")
        else:
            raise MprojEntryContractError("state_kind_unsupported")
    return fpscr_nzcv, tuple(sorted(vector.items()))


def entry_state_materializations_match(
    *,
    fpscr: int,
    vector_image: bytes,
    plan: tuple[int | None, tuple[tuple[int, int], ...]],
) -> bool:
    """Check validated FP entry requirements against a concrete state image."""

    fpscr_nzcv, vector = plan
    return (
        len(vector_image) == 256
        and (
            fpscr_nzcv is None
            or ((int(fpscr) >> 28) & 0xF) == fpscr_nzcv
        )
        and all(
            int.from_bytes(vector_image[index * 4:(index + 1) * 4], "little")
            == value
            for index, value in vector
        )
    )

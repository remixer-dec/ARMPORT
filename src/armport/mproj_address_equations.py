"""Affine ARM entry-state address projection shared by build and replay."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any


_Expression = tuple[
    dict[str, int],
    dict[int, int],
    int,
    frozenset[int],
    frozenset[int],
]


def source_entry_address_equation(
    *,
    effects: Iterable[Mapping[str, Any]],
    source_effect_id: str,
    address: Mapping[str, Any],
) -> dict[str, Any] | None:
    """Rewrite an event-time address as an affine entry-state equation."""

    if "absolute" in address:
        return {"coefficients": {}, "constant": int(address["absolute"])}
    values = tuple(effects)
    aliases = {
        "sb": "r9", "sl": "r10", "fp": "r11", "ip": "r12",
        "sp": "r13", "lr": "r14",
    }

    def canonical(name: str) -> str:
        return aliases.get(name.lower(), name.lower())

    literal_values: dict[tuple[int, str], int] = {}
    for item in values:
        if (
            item.get("side") != "architectural_contract"
            or item.get("kind") != "immutable_literal_address_materialization"
        ):
            continue
        raw_bytes = item.get("literal_bytes")
        destination = canonical(str(item.get("destination_register", "")))
        guest_pc = item.get("guest_pc")
        if not isinstance(raw_bytes, str) or not destination or guest_pc is None:
            continue
        try:
            literal = bytes.fromhex(raw_bytes)
        except ValueError:
            continue
        if literal:
            literal_values[(int(str(guest_pc), 0), destination)] = int.from_bytes(
                literal, "little"
            )
    expressions: dict[str, _Expression | None] = {
        f"r{index}": ({f"r{index}": 1}, {}, 0, frozenset(), frozenset())
        for index in range(15)
    }
    load_materializations: list[dict[str, Any]] = []
    register_materializations: list[dict[str, Any]] = []
    memory_writes: list[tuple[_Expression | None, int]] = []

    def combine(
        left: _Expression,
        right: _Expression,
        sign: int,
    ) -> _Expression:
        coefficients = dict(left[0])
        for register, coefficient in right[0].items():
            coefficients[register] = coefficients.get(register, 0) + sign * coefficient
        load_coefficients = dict(left[1])
        for ordinal, coefficient in right[1].items():
            load_coefficients[ordinal] = (
                load_coefficients.get(ordinal, 0) + sign * coefficient
            )
        return (
            {key: value for key, value in coefficients.items() if value},
            {key: value for key, value in load_coefficients.items() if value},
            left[2] + sign * right[2],
            left[3] | right[3],
            left[4] | right[4],
        )

    def scale(
        expression: _Expression,
        multiplier: int,
        fixed: _Expression,
    ) -> _Expression:
        return (
            {
                key: coefficient * multiplier
                for key, coefficient in expression[0].items()
                if coefficient * multiplier
            },
            {
                key: coefficient * multiplier
                for key, coefficient in expression[1].items()
                if coefficient * multiplier
            },
            expression[2] * multiplier,
            expression[3] | fixed[3],
            expression[4] | fixed[4],
        )

    def address_expression(
        value: Mapping[str, Any],
        *,
        architectural_pc: int,
    ) -> _Expression | None:
        base_name = canonical(str(value.get("base", "")))
        base = (
            ({}, {}, architectural_pc, frozenset(), frozenset())
            if base_name == "pc"
            else expressions.get(base_name)
        )
        if base is None:
            return None
        result: _Expression = (
            dict(base[0]),
            dict(base[1]),
            base[2] + int(value.get("displacement", 0)),
            base[3],
            base[4],
        )
        if value.get("index") is None:
            return result
        index = expressions.get(canonical(str(value["index"])))
        if index is None:
            return None
        shift_value = int(value.get("shift_value", 0))
        shift_type = int(value.get("shift_type", 0))
        if shift_value and shift_type != 2:
            return None
        multiplier = int(value.get("scale", 1)) << shift_value
        return combine(
            result,
            (
                {
                    key: coefficient * multiplier
                    for key, coefficient in index[0].items()
                },
                {
                    key: coefficient * multiplier
                    for key, coefficient in index[1].items()
                },
                index[2] * multiplier,
                index[3],
                index[4],
            ),
            1,
        )

    def basic_equation(expression: _Expression) -> dict[str, Any]:
        result: dict[str, Any] = {
            "coefficients": dict(sorted(expression[0].items())),
            "constant": expression[2],
        }
        if expression[1]:
            result["load_coefficients"] = {
                str(ordinal): coefficient
                for ordinal, coefficient in sorted(expression[1].items())
            }
        return result

    def public_equation(expression: _Expression) -> dict[str, Any] | None:
        result = basic_equation(expression)
        dependency_ordinals = set(expression[3])
        nonalias_checks: list[dict[str, Any]] = []
        for ordinal in sorted(expression[3]):
            materialization = load_materializations[ordinal]
            for write_expression, write_width in memory_writes[
                :int(materialization.get("prior_write_count", 0))
            ]:
                if write_expression is None:
                    return None
                dependency_ordinals.update(write_expression[3])
                nonalias_checks.append(
                    {
                        "load_ordinal": ordinal,
                        "write_address_equation": basic_equation(write_expression),
                        "write_width": write_width,
                    }
                )
        if dependency_ordinals:
            result["load_value_model"] = "per-load-ssa-v1"
            result["load_materializations"] = [
                load_materializations[ordinal]
                for ordinal in sorted(dependency_ordinals)
            ]
        if nonalias_checks:
            result["load_nonalias_checks"] = nonalias_checks
        if expression[4]:
            result["register_materializations"] = [
                register_materializations[ordinal]
                for ordinal in sorted(expression[4])
            ]
        return result

    for effect in values:
        if effect.get("side") != "arm32_source":
            continue
        effect_pc = int(str(effect.get("guest_pc", 0)), 0)
        isa_state = str(effect.get("isa_state", "arm"))
        architectural_pc = (
            effect_pc + 8
            if isa_state == "arm"
            else (effect_pc + 4) & ~3
        ) & 0xFFFF_FFFF

        def operand_expression(
            operand: Mapping[str, Any],
        ) -> _Expression | None:
            if operand.get("type") == "immediate":
                return {}, {}, int(operand.get("value", 0)), frozenset(), frozenset()
            if operand.get("type") != "register":
                return None
            name = canonical(str(operand.get("name", "")))
            if name == "pc":
                return {}, {}, architectural_pc, frozenset(), frozenset()
            return expressions.get(name)

        if str(effect.get("effect_id")) == source_effect_id:
            result = address_expression(
                address,
                architectural_pc=architectural_pc,
            )
            if result is None:
                return None
            return public_equation(result)
        mnemonic = str(effect.get("mnemonic", "")).lower()
        operands = tuple(effect.get("operands") or ())
        writes_memory = mnemonic == "push" or mnemonic.startswith(
            ("str", "stm", "vstr", "vstm", "swp", "strex")
        )
        if writes_memory:
            memory_operands = tuple(
                operand
                for operand in operands
                if isinstance(operand, Mapping)
                and operand.get("type") == "memory"
            )
            width = (
                1
                if mnemonic.startswith("strb")
                else 2
                if mnemonic.startswith("strh")
                else 8
                if mnemonic.startswith("strd")
                else 4
                if mnemonic.startswith("str")
                else 4
                if mnemonic.startswith("vstr")
                and operands
                and str(operands[0].get("name", "")).lower().startswith("s")
                else 8
                if mnemonic.startswith("vstr")
                and operands
                and str(operands[0].get("name", "")).lower().startswith("d")
                else 0
            )
            if (mnemonic.startswith("stm") or mnemonic == "push") and operands:
                base_operand = operands[0]
                base_name = (
                    "r13"
                    if mnemonic == "push"
                    else canonical(str(base_operand.get("name", "")))
                    if isinstance(base_operand, Mapping)
                    and base_operand.get("type") == "register"
                    else ""
                )
                base_expression = expressions.get(base_name)
                transfer_count = sum(
                    1
                    for operand in (
                        operands if mnemonic == "push" else operands[1:]
                    )
                    if isinstance(operand, Mapping)
                    and operand.get("type") == "register"
                )
                mode = "db" if mnemonic == "push" else mnemonic[3:5]
                first_offset = (
                    4
                    if mode == "ib"
                    else -4 * (transfer_count - 1)
                    if mode == "da"
                    else -4 * transfer_count
                    if mode == "db"
                    else 0
                )
                if base_expression is None or transfer_count <= 0:
                    memory_writes.append((None, 0))
                else:
                    for transfer_index in range(transfer_count):
                        memory_writes.append(
                            (
                                (
                                    dict(base_expression[0]),
                                    dict(base_expression[1]),
                                    base_expression[2]
                                    + first_offset
                                    + transfer_index * 4,
                                    base_expression[3],
                                    base_expression[4],
                                ),
                                4,
                            )
                        )
            else:
                memory_writes.append(
                    (
                        address_expression(
                            memory_operands[0], architectural_pc=architectural_pc
                        )
                        if len(memory_operands) == 1 and width
                        else None,
                        width,
                    )
                )
        writes = [canonical(str(item)) for item in effect.get("register_writes", ())]
        destination = (
            canonical(str(operands[0].get("name", "")))
            if operands
            and isinstance(operands[0], Mapping)
            and operands[0].get("type") == "register"
            and canonical(str(operands[0].get("name", ""))) in writes
            else None
        )
        if (
            mnemonic in {"push", "pop"}
            or bool(effect.get("writeback"))
            and mnemonic.startswith(("stm", "ldm"))
        ):
            base_name = (
                "r13"
                if mnemonic in {"push", "pop"}
                else canonical(str(operands[0].get("name", "")))
                if operands
                and isinstance(operands[0], Mapping)
                and operands[0].get("type") == "register"
                else ""
            )
            transfer_operands = (
                operands
                if mnemonic in {"push", "pop"}
                else operands[1:]
            )
            transfer_count = sum(
                1
                for operand in transfer_operands
                if isinstance(operand, Mapping)
                and operand.get("type") == "register"
            )
            base_expression = expressions.get(base_name)
            if not base_name or transfer_count <= 0 or base_expression is None:
                if base_name in expressions:
                    expressions[base_name] = None
            else:
                mode = (
                    "db"
                    if mnemonic == "push"
                    else "ia"
                    if mnemonic == "pop"
                    else mnemonic[3:5]
                )
                delta = 4 * transfer_count
                if mode in {"da", "db"}:
                    delta = -delta
                expressions[base_name] = (
                    dict(base_expression[0]),
                    dict(base_expression[1]),
                    base_expression[2] + delta,
                    base_expression[3],
                    base_expression[4],
                )
            for register in writes:
                if register in expressions and register != base_name:
                    expressions[register] = None
            continue
        if destination is None or destination not in expressions:
            for register in writes:
                if register in expressions:
                    expressions[register] = None
            continue
        resolved: _Expression | None = None
        writeback_register: str | None = None
        writeback_expression: _Expression | None = None
        if mnemonic == "movt" and len(operands) >= 2:
            prior = expressions.get(destination)
            upper = operand_expression(operands[1])
            if (
                prior is not None
                and upper is not None
                and not prior[0]
                and not prior[1]
                and not upper[0]
                and not upper[1]
            ):
                resolved = (
                    {},
                    {},
                    (prior[2] & 0xFFFF) | ((upper[2] & 0xFFFF) << 16),
                    prior[3] | upper[3],
                    prior[4] | upper[4],
                )
            elif (
                prior is not None
                and upper is not None
                and prior[0] == {destination: 1}
                and not prior[1]
                and prior[2] == 0
                and not upper[0]
                and not upper[1]
            ):
                resolved = (
                    {f"{destination}&0xffff": 1},
                    {},
                    (upper[2] & 0xFFFF) << 16,
                    prior[3] | upper[3],
                    prior[4] | upper[4],
                )
        elif mnemonic.startswith("mov") and len(operands) >= 2:
            resolved = operand_expression(operands[1])
        elif mnemonic.startswith(("add", "sub")) and len(operands) >= 2:
            left_operand, right_operand = (
                (operands[1], operands[2])
                if len(operands) >= 3
                else (operands[0], operands[1])
            )
            left = operand_expression(left_operand)
            right = operand_expression(right_operand)
            if left is not None and right is not None:
                shift_value = int(right_operand.get("shift_value", 0))
                shift_type = int(right_operand.get("shift_type", 0))
                if shift_value and shift_type != 2:
                    expressions[destination] = None
                    continue
                if shift_value:
                    right = (
                        {
                            key: value << shift_value
                            for key, value in right[0].items()
                        },
                        {
                            key: value << shift_value
                            for key, value in right[1].items()
                        },
                        right[2] << shift_value,
                        right[3],
                        right[4],
                    )
                resolved = combine(
                    left,
                    right,
                    -1 if mnemonic.startswith("sub") else 1,
                )
        elif mnemonic.startswith("rsb") and len(operands) >= 3:
            left = operand_expression(operands[1])
            right = operand_expression(operands[2])
            if left is not None and right is not None:
                resolved = combine(right, left, -1)
        elif mnemonic.startswith("lsl") and len(operands) >= 2:
            source = operand_expression(operands[1])
            shift_value = int(
                operands[2].get("value", 0)
                if len(operands) >= 3
                else operands[1].get("shift_value", 0)
            )
            if source is not None and 0 <= shift_value < 32:
                resolved = (
                    {
                        key: value << shift_value
                        for key, value in source[0].items()
                    },
                    {
                        key: value << shift_value
                        for key, value in source[1].items()
                    },
                    source[2] << shift_value,
                    source[3],
                    source[4],
                )
        elif mnemonic.startswith(("asr", "lsr", "ror")) and len(operands) >= 2:
            source = operand_expression(operands[1])
            zero_register = next(
                (
                    register
                    for register, coefficient in (source[0] if source else {}).items()
                    if source is not None
                    and not source[1]
                    and source[2] == 0
                    and not source[3]
                    and not source[4]
                    and len(source[0]) == 1
                    and coefficient == 1
                ),
                None,
            )
            if zero_register is not None:
                ordinal = len(register_materializations)
                register_materializations.append(
                    {
                        "ordinal": ordinal,
                        "register": zero_register,
                        "value": 0,
                        "reason": "shift_zero_source",
                    }
                )
                resolved = (
                    {},
                    {},
                    0,
                    frozenset(),
                    frozenset((ordinal,)),
                )
        elif mnemonic.startswith("mla") and len(operands) >= 4:
            multiplicands = (
                operand_expression(operands[1]),
                operand_expression(operands[2]),
            )
            accumulator = operand_expression(operands[3])
            fixed_index = next(
                (
                    index
                    for index, expression in enumerate(multiplicands)
                    if expression is not None
                    and not expression[0]
                    and not expression[1]
                ),
                None,
            )
            if fixed_index is not None and accumulator is not None:
                fixed = multiplicands[fixed_index]
                variable = multiplicands[1 - fixed_index]
                if fixed is not None and variable is not None:
                    resolved = combine(
                        scale(variable, fixed[2], fixed),
                        accumulator,
                        1,
                    )
            zero_register = next(
                (
                    register
                    for expression in multiplicands
                    if expression is not None
                    and not expression[1]
                    and expression[2] == 0
                    and not expression[3]
                    and not expression[4]
                    and len(expression[0]) == 1
                    for register, coefficient in expression[0].items()
                    if coefficient == 1
                ),
                None,
            )
            if (
                resolved is None
                and zero_register is not None
                and accumulator is not None
            ):
                ordinal = len(register_materializations)
                register_materializations.append(
                    {
                        "ordinal": ordinal,
                        "register": zero_register,
                        "value": 0,
                        "reason": "mla_zero_multiplicand",
                    }
                )
                resolved = (
                    accumulator[0],
                    accumulator[1],
                    accumulator[2],
                    accumulator[3],
                    accumulator[4] | frozenset((ordinal,)),
                )
        literal_value = literal_values.get((effect_pc, destination))
        if mnemonic.startswith("ldr") and literal_value is not None:
            resolved = ({}, {}, literal_value, frozenset(), frozenset())
        elif (
            mnemonic == "ldr"
            and all(item[0] is not None for item in memory_writes)
            and len(operands) >= 2
            and isinstance(operands[1], Mapping)
            and operands[1].get("type") == "memory"
        ):
            load_address = address_expression(
                operands[1],
                architectural_pc=architectural_pc,
            )
            if load_address is not None:
                memory_base = canonical(str(operands[1].get("base", "")))
                if (
                    effect.get("writeback") is True
                    and len(operands) == 2
                    and memory_base != destination
                    and memory_base in writes
                ):
                    writeback_register = memory_base
                    writeback_expression = load_address
                ordinal = len(load_materializations)
                load_materializations.append(
                    {
                        "ordinal": ordinal,
                        "destination_register": destination,
                        "width": 4,
                        "address_equation": basic_equation(load_address),
                        "prior_write_count": len(memory_writes),
                    }
                )
                # Each dynamic load owns one SSA value. Reusing the architectural
                # destination register here conflates repeated loads and mutates
                # unrelated entry state during campaign materialization.
                resolved = (
                    {},
                    {ordinal: 1},
                    0,
                    load_address[3] | frozenset((ordinal,)),
                    load_address[4],
                )
        expressions[destination] = resolved
        for register in writes:
            if register in expressions and register != destination:
                expressions[register] = (
                    writeback_expression
                    if register == writeback_register
                    else None
                )
    return None

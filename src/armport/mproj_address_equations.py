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
    frozenset[int],
]


_ARM_CONDITIONS = {
    "eq", "ne", "cs", "hs", "cc", "lo", "mi", "pl", "vs", "vc",
    "hi", "ls", "ge", "lt", "gt", "le",
}


def _predicated_mnemonic_condition(mnemonic: str) -> str | None:
    """Return a canonical condition suffix without misreading flag opcodes."""

    excluded = {
        "adcs", "adds", "ands", "asrs", "bics", "ble", "blt", "bgt", "bge",
        "bhi", "bls", "beq", "bne", "eors", "lsls", "lsrs", "movs", "muls",
        "mvns", "orrs", "rors", "rrxs", "rsbs", "rscs", "sbcs", "subs", "teq",
    }
    stem = mnemonic.split(".", 1)[0]
    suffix = stem[-2:]
    if len(stem) <= 2 or stem in excluded or suffix not in _ARM_CONDITIONS:
        return None
    return {"hs": "cs", "lo": "cc"}.get(suffix, suffix)


def _condition_holds(condition: str, nzcv: int) -> bool:
    n, z, c, v = ((nzcv >> shift) & 1 for shift in (3, 2, 1, 0))
    return {
        "eq": z == 1, "ne": z == 0,
        "cs": c == 1, "cc": c == 0,
        "mi": n == 1, "pl": n == 0,
        "vs": v == 1, "vc": v == 0,
        "hi": c == 1 and z == 0, "ls": c == 0 or z == 1,
        "ge": n == v, "lt": n != v,
        "gt": z == 0 and n == v, "le": z == 1 or n != v,
    }[condition]


def _s_lane_range(name: str) -> frozenset[int] | None:
    normalized = name.lower()
    for prefix, width in (("s", 1), ("d", 2), ("q", 4)):
        if normalized.startswith(prefix) and normalized[1:].isdigit():
            index = int(normalized[1:]) * width
            if 0 <= index and index + width <= 64:
                return frozenset(range(index, index + width))
    return None


def _predicate_fallthrough_materializations(
    values: tuple[Mapping[str, Any], ...],
    *,
    before: int,
    condition: str,
) -> tuple[dict[str, Any], ...] | None:
    """Bind entry FP state so a VMRS-selected instruction is suppressed."""

    source_before = [
        (index, item)
        for index, item in enumerate(values[:before])
        if item.get("side") == "arm32_source"
    ]
    vmrs = next(
        (
            (index, item)
            for index, item in reversed(source_before)
            if "cpsr" in {str(name).lower() for name in item.get("register_writes", ())}
        ),
        None,
    )
    if (
        vmrs is None
        or str(vmrs[1].get("mnemonic", "")).lower() != "vmrs"
        or "fpscr_nzcv" not in {
            str(name).lower() for name in vmrs[1].get("register_reads", ())
        }
    ):
        return None
    vmrs_index = vmrs[0]
    fpscr_writer = next(
        (
            (index, item)
            for index, item in reversed(source_before)
            if index < vmrs_index
            and "fpscr_nzcv" in {
                str(name).lower() for name in item.get("register_writes", ())
            }
        ),
        None,
    )
    if fpscr_writer is None:
        value = next(
            (candidate for candidate in range(16) if not _condition_holds(condition, candidate)),
            None,
        )
        return (
            {
                "kind": "fpscr_nzcv",
                "value": value,
                "reason": "predicated_move_fallthrough",
            },
        ) if value is not None else None

    compare_index, compare = fpscr_writer
    mnemonic = str(compare.get("mnemonic", "")).lower()
    operands = tuple(compare.get("operands") or ())
    registers = tuple(
        str(item.get("name", "")).lower()
        for item in operands
        if isinstance(item, Mapping) and item.get("type") == "register"
    )
    if (
        mnemonic not in {"vcmp.f32", "vcmpe.f32"}
        or len(registers) != 2
        or any(_s_lane_range(name) is None or not name.startswith("s") for name in registers)
    ):
        return None
    lanes = tuple(next(iter(_s_lane_range(name) or ())) for name in registers)
    written_lanes = {
        lane
        for index, item in source_before
        if index < compare_index
        for name in item.get("register_writes", ())
        for lane in (_s_lane_range(str(name)) or ())
    }
    if any(lane in written_lanes for lane in lanes):
        return None
    relations = (
        (8, (0x0000_0000, 0x3F80_0000)),
        (6, (0x0000_0000, 0x0000_0000)),
        (2, (0x3F80_0000, 0x0000_0000)),
    )
    selected = next(
        (
            pair
            for nzcv, pair in relations
            if not _condition_holds(condition, nzcv)
            and (lanes[0] != lanes[1] or pair[0] == pair[1])
        ),
        None,
    )
    if selected is None:
        return None
    return tuple(
        {
            "kind": "vector_u32",
            "index": lane,
            "value": value,
            "reason": "predicated_move_fallthrough",
        }
        for lane, value in zip(lanes, selected, strict=True)
    )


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
        f"r{index}": (
            {f"r{index}": 1}, {}, 0, frozenset(), frozenset(), frozenset()
        )
        for index in range(15)
    }
    load_materializations: list[dict[str, Any]] = []
    register_materializations: list[dict[str, Any]] = []
    state_materializations: list[dict[str, Any]] = []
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
            left[5] | right[5],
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
            expression[5] | fixed[5],
        )

    def address_expression(
        value: Mapping[str, Any],
        *,
        architectural_pc: int,
    ) -> _Expression | None:
        base_name = canonical(str(value.get("base", "")))
        base = (
            ({}, {}, architectural_pc, frozenset(), frozenset(), frozenset())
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
            base[5],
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
                index[5],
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
        if expression[5]:
            result["state_materializations"] = [
                state_materializations[ordinal]
                for ordinal in sorted(expression[5])
            ]
        return result

    for effect_index, effect in enumerate(values):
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
                return (
                    {}, {}, int(operand.get("value", 0)),
                    frozenset(), frozenset(), frozenset(),
                )
            if operand.get("type") != "register":
                return None
            name = canonical(str(operand.get("name", "")))
            if name == "pc":
                return (
                    {}, {}, architectural_pc,
                    frozenset(), frozenset(), frozenset(),
                )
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
                                    base_expression[5],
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
        scalar_writeback_register: str | None = None
        scalar_writeback_expression: _Expression | None = None
        memory_operands = tuple(
            operand
            for operand in operands
            if isinstance(operand, Mapping)
            and operand.get("type") == "memory"
        )
        if bool(effect.get("writeback")) and len(memory_operands) == 1:
            candidate_base = canonical(str(memory_operands[0].get("base", "")))
            if candidate_base in writes and candidate_base != destination:
                scalar_writeback_register = candidate_base
                scalar_writeback_expression = address_expression(
                    memory_operands[0], architectural_pc=architectural_pc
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
                    base_expression[5],
                )
            for register in writes:
                if register in expressions and register != base_name:
                    expressions[register] = None
            continue
        if destination is None or destination not in expressions:
            for register in writes:
                if register in expressions:
                    expressions[register] = (
                        scalar_writeback_expression
                        if register == scalar_writeback_register
                        else None
                    )
            continue
        resolved: _Expression | None = None
        writeback_register: str | None = None
        writeback_expression: _Expression | None = None
        condition = _predicated_mnemonic_condition(mnemonic)
        operation = (
            mnemonic.split(".", 1)[0][:-2]
            + ("." + mnemonic.split(".", 1)[1] if "." in mnemonic else "")
            if condition is not None
            else mnemonic
        )
        if condition is not None and operation == "mov" and len(operands) >= 2:
            prior = expressions.get(destination)
            requirements = _predicate_fallthrough_materializations(
                values,
                before=effect_index,
                condition=condition,
            )
            register_ordinals = prior[4] if prior is not None else frozenset()
            if (
                prior is not None
                and requirements is not None
                and not prior[0]
                and not prior[1]
                and prior[2] == 0
            ):
                pass
            elif (
                prior is not None
                and requirements is not None
                and prior[0] == {destination: 1}
                and not prior[1]
                and prior[2] == 0
                and not prior[3]
                and not prior[4]
                and not prior[5]
                and destination != "r13"
            ):
                ordinal = len(register_materializations)
                register_materializations.append(
                    {
                        "ordinal": ordinal,
                        "register": destination,
                        "value": 0,
                        "reason": "predicated_move_fallthrough",
                    }
                )
                register_ordinals = frozenset((ordinal,))
            else:
                requirements = None
            if prior is not None and requirements is not None:
                state_ordinals = []
                for requirement in requirements:
                    ordinal = len(state_materializations)
                    state_materializations.append({"ordinal": ordinal, **requirement})
                    state_ordinals.append(ordinal)
                resolved = (
                    {}, {}, 0,
                    prior[3],
                    register_ordinals,
                    prior[5] | frozenset(state_ordinals),
                )
        elif mnemonic == "movt" and len(operands) >= 2:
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
                    prior[5] | upper[5],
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
                    prior[5] | upper[5],
                )
        elif mnemonic.startswith("mov") and len(operands) >= 2:
            resolved = operand_expression(operands[1])
        elif mnemonic in {"orr", "orrs"} and len(operands) >= 3:
            left = operand_expression(operands[1])
            right = operand_expression(operands[2])
            shift_value = int(operands[2].get("shift_value", 0))
            shift_type = int(operands[2].get("shift_type", 0))
            if (
                left is not None
                and right is not None
                and not right[0]
                and not right[1]
                and right[2] == 0
                and 0 <= shift_value < 32
                and (shift_value == 0 or shift_type == 2)
            ):
                # The shifted operand is zero under explicit entry-state
                # requirements, making this bitwise operation exactly affine.
                resolved = combine(left, right, 1)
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
                        right[5],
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
                    source[5],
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
                    frozenset(),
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
                    accumulator[5],
                )
        literal_value = literal_values.get((effect_pc, destination))
        if mnemonic.startswith("ldr") and literal_value is not None:
            resolved = (
                {}, {}, literal_value, frozenset(), frozenset(), frozenset()
            )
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
                    load_address[5],
                )
        expressions[destination] = resolved
        for register in writes:
            if register in expressions and register != destination:
                expressions[register] = (
                    writeback_expression
                    if register == writeback_register
                    else scalar_writeback_expression
                    if register == scalar_writeback_register
                    else None
                )
    return None

"""Scalar translation families and exact A32-to-A64 lowering helpers."""

from __future__ import annotations

from typing import Any

from .rule_operands import (
    _CONDITIONS,
    _RuleContext,
    _conditional_lr_return_condition,
    _conditional_pop_condition,
    _decline,
    _immediate,
    _mnemonic,
    _operand_shape,
    _operands,
    _register,
    _split_predicated_mnemonic,
)

_SCRATCH = "w13"

_SHIFT_MASK_SCRATCH = "w17"

_SHIFT_VALUE_SCRATCH = "w14"

_SHIFT_AUX_SCRATCH = "w12"

_SHIFT_SIGN_SCRATCH = "w15"

_SHIFT_TYPES = {1: "asr", 2: "lsl", 3: "lsr", 4: "ror"}

_REGISTER_SHIFT_TYPES = {6: "asr", 7: "lsl", 8: "lsr", 9: "ror"}

_DEAD_FLAG_FORMS = {
    "adds": "add",
    "ands": "and",
    "asrs": "asr",
    "bics": "bic",
    "eors": "eor",
    "lsls": "lsl",
    "lsrs": "lsr",
    "movs": "mov",
    "muls": "mul",
    "negs": "neg",
    "orrs": "orr",
    "rors": "ror",
    "rsbs": "rsb",
    "subs": "sub",
}

def _translate_scalar(
    instruction: dict[str, Any], context: _RuleContext
) -> tuple[str, list[str]]:
    mnemonic = _mnemonic(instruction)
    operands = _operands(instruction)
    offset = int(instruction.get("offset", 0))
    if mnemonic in _DEAD_FLAG_FORMS:
        if not context.flags_unobservable:
            if mnemonic in {"adds", "subs"}:
                return _translate_flag_setting_add_sub(
                    mnemonic, operands, offset, context
                )
            if mnemonic in {"ands", "movs", "orrs", "rsbs"}:
                return _translate_observed_flag_form(
                    mnemonic, operands, offset, context
                )
            _decline(
                "RULE_FLAG_PROVENANCE_UNSUPPORTED",
                f"flags written by {mnemonic} at source offset {offset} may be observed",
            )
        replacement = dict(instruction)
        replacement["mnemonic"] = _DEAD_FLAG_FORMS[mnemonic]
        rule_id, emitted = _translate_scalar(replacement, context)
        return f"{rule_id}.dead_flags", emitted
    if instruction.get("writeback"):
        _decline("RULE_WRITEBACK_UNSUPPORTED", f"writeback at source offset {offset}")
    if mnemonic in {"mov", "movw", "movt", "mvn"}:
        return _translate_move(mnemonic, operands, offset, context)
    if mnemonic in {"add", "sub", "and", "orr", "eor", "bic", "rsb"}:
        return _translate_binary(mnemonic, operands, offset, context)
    if mnemonic in {"adc", "rsc"}:
        return _translate_carry_arithmetic(
            mnemonic, operands, offset, context
        )
    if mnemonic in {"lsl", "lsr", "asr", "ror"}:
        return _translate_shift(mnemonic, operands, offset, context)
    if mnemonic in {"cmp", "cmn", "tst"}:
        return _translate_compare(mnemonic, operands, offset, context)
    if mnemonic in {"mul", "sdiv", "udiv"}:
        return _translate_multiply(mnemonic, operands, offset, context)
    if mnemonic in {"mla", "mls"}:
        return _translate_multiply_accumulate(mnemonic, operands, offset, context)
    if mnemonic in {"clz", "rbit", "rev", "rev16", "revsh", "uxtb", "uxth", "sxtb", "sxth", "neg"}:
        return _translate_unary(mnemonic, operands, offset, context)
    if mnemonic in {"ubfx", "sbfx", "bfi", "bfc"}:
        return _translate_bitfield(mnemonic, operands, offset, context)
    if mnemonic == "nop" and not operands:
        return "scalar.nop", ["nop"]
    _decline(
        "RULE_INSTRUCTION_UNSUPPORTED",
        f"{mnemonic!r} at source offset {offset} has no exact rule",
    )

def _translate_observed_flag_form(
    mnemonic: str,
    operands: list[dict[str, Any]],
    offset: int,
    context: _RuleContext,
) -> tuple[str, list[str]]:
    consumers = context.flag_consumers.get(offset, frozenset())
    condition_consumers = {
        item
        for item in consumers
        if item not in {"adc", "rsc"}
    }
    conditions = {
        (
            _CONDITIONS[item]
            if item in _CONDITIONS
            else _conditional_suffix(item)
        )
        for item in condition_consumers
    }
    required = set().union(*(_condition_flags(item) for item in conditions))
    if mnemonic in {"ands", "movs", "orrs"} and not required <= {"n", "z"}:
        _decline(
            "RULE_FLAG_PROVENANCE_UNSUPPORTED",
            f"{mnemonic} at source offset {offset} cannot preserve the observed {sorted(required)} flags",
        )
    if mnemonic == "rsbs":
        if len(operands) == 2:
            operands = [operands[0], operands[0], operands[1]]
        if len(operands) != 3 or _immediate(operands[2]) != 0:
            _decline(
                "RULE_FLAG_PROVENANCE_UNSUPPORTED",
                f"rsbs at source offset {offset} is not exact 32-bit negation",
            )
        destination = _work_register(
            operands[0], mnemonic, offset, context, allow_pointer_write=True
        )
        source = _work_register(operands[1], mnemonic, offset, context)
        return "flags.rsbs.zero", [f"negs {destination}, {source}"]
    if mnemonic == "movs":
        if len(operands) != 2:
            _operand_shape(mnemonic, offset)
        destination = _work_register(
            operands[0], mnemonic, offset, context, allow_pointer_write=True
        )
        source = _optional_shifted_register(
            operands[1], mnemonic, offset, context
        )
        if source is None or source[1] is not None:
            _decline(
                "RULE_FLAG_PROVENANCE_UNSUPPORTED",
                f"movs at source offset {offset} needs an unshifted register source",
            )
        return "flags.movs.register.nz", [
            f"mov {destination}, {source[0]}",
            f"tst {destination}, {destination}",
        ]
    if len(operands) == 2:
        operands = [operands[0], operands[0], operands[1]]
    if len(operands) != 3:
        _operand_shape(mnemonic, offset)
    destination = _work_register(
        operands[0], mnemonic, offset, context, allow_pointer_write=True
    )
    left = _work_register(operands[1], mnemonic, offset, context)
    right = _optional_shifted_register(operands[2], mnemonic, offset, context)
    target = "and" if mnemonic == "ands" else "orr"
    emitted: list[str]
    if right is not None:
        register, shift = right
        if shift is None:
            emitted = [f"{target} {destination}, {left}, {register}"]
        elif isinstance(shift[1], int):
            emitted = [
                f"{target} {destination}, {left}, {register}, {shift[0]} #{shift[1]}"
            ]
        else:
            emitted = [
                *_exact_variable_shift(
                    shift[0],
                    _SHIFT_VALUE_SCRATCH,
                    register,
                    _raw_work_register(shift[1], mnemonic, offset),
                ),
                f"{target} {destination}, {left}, {_SHIFT_VALUE_SCRATCH}",
            ]
    else:
        immediate = _require_32_bit_immediate(operands[2], mnemonic, offset)
        emitted = [
            *_constant_load(_SHIFT_VALUE_SCRATCH, immediate),
            f"{target} {destination}, {left}, {_SHIFT_VALUE_SCRATCH}",
        ]
    if mnemonic == "orrs" and {"adc", "rsc"} & consumers:
        shifted = right[1] if right is not None else None
        if (
            shifted is None
            or not isinstance(shifted[1], int)
            or shifted[0] not in {"lsl", "lsr", "asr", "ror"}
            or shifted[1] == 0
        ):
            _decline(
                "RULE_FLAG_PROVENANCE_UNSUPPORTED",
                f"orrs carry at source offset {offset} lacks an exact immediate shifter source",
            )
        shift_name, amount = shifted
        carry_shift = {
            "lsl": 32 - amount,
            "lsr": amount - 1,
            "asr": amount - 1,
            "ror": amount - 1,
        }[shift_name]
        emitted.insert(0, f"lsr {_SHIFT_MASK_SCRATCH}, {right[0]}, #{carry_shift}")
        emitted.insert(1, f"and {_SHIFT_MASK_SCRATCH}, {_SHIFT_MASK_SCRATCH}, #1")
    emitted.append(f"tst {destination}, {destination}")
    return f"flags.{mnemonic}.observed", emitted

def _translate_carry_arithmetic(
    mnemonic: str,
    operands: list[dict[str, Any]],
    offset: int,
    context: _RuleContext,
) -> tuple[str, list[str]]:
    if len(operands) == 2:
        operands = [operands[0], operands[0], operands[1]]
    if len(operands) != 3:
        _operand_shape(mnemonic, offset)
    destination = _work_register(
        operands[0], mnemonic, offset, context, allow_pointer_write=True
    )
    left = _work_register(operands[1], mnemonic, offset, context)
    right = _optional_shifted_register(operands[2], mnemonic, offset, context)
    producer_offset = context.carry_producers.get(offset)
    if producer_offset is None:
        _decline(
            "RULE_FLAG_PROVENANCE_UNSUPPORTED",
            f"{mnemonic} at source offset {offset} has no exact carry producer",
        )
    emitted: list[str] = []
    if right is None:
        immediate = _require_32_bit_immediate(operands[2], mnemonic, offset)
        emitted.extend(_constant_load(_SHIFT_VALUE_SCRATCH, immediate))
        right_register = _SHIFT_VALUE_SCRATCH
    else:
        right_register, shift = right
        if shift is not None:
            if isinstance(shift[1], int):
                emitted.append(
                    f"{shift[0]} {_SHIFT_VALUE_SCRATCH}, {right_register}, #{shift[1]}"
                )
            else:
                emitted.extend(
                    _exact_variable_shift(
                        shift[0],
                        _SHIFT_VALUE_SCRATCH,
                        right_register,
                        _raw_work_register(shift[1], mnemonic, offset),
                        mask_scratch=(
                            _SHIFT_AUX_SCRATCH
                            if producer_offset
                            in context.recorded_shifter_carry_producers
                            else _SHIFT_MASK_SCRATCH
                        ),
                    )
                )
            right_register = _SHIFT_VALUE_SCRATCH
    if mnemonic == "adc" and producer_offset in context.recorded_shifter_carry_producers:
        # Logical-S lowering records its source carry in w17 because TST is
        # used independently to preserve the observed N/Z result.
        emitted.extend(
            [
                f"add {destination}, {left}, {right_register}",
                f"add {destination}, {destination}, {_SHIFT_MASK_SCRATCH}",
            ]
        )
        return "scalar.adc.recorded_shifter_carry", emitted
    target = "adc" if mnemonic == "adc" else "sbc"
    if mnemonic == "rsc":
        emitted.append(f"{target} {destination}, {right_register}, {left}")
    else:
        emitted.append(f"{target} {destination}, {left}, {right_register}")
    return f"scalar.{mnemonic}.carry", emitted

def _conditional_suffix(mnemonic: str) -> str:
    conditional_return = _conditional_lr_return_condition(
        {"mnemonic": mnemonic, "operands": [{"type": "register", "name": "lr"}]}
    )
    if conditional_return is not None:
        return conditional_return
    split = _split_predicated_mnemonic(mnemonic)
    if split is not None:
        return split[1]
    conditional_pop = _conditional_pop_condition(mnemonic)
    if conditional_pop is not None:
        return conditional_pop
    return ""

def _condition_flags(condition: str) -> set[str]:
    return {
        "eq": {"z"}, "ne": {"z"},
        "mi": {"n"}, "pl": {"n"},
        "hs": {"c"}, "lo": {"c"},
        "vs": {"v"}, "vc": {"v"},
        "hi": {"c", "z"}, "ls": {"c", "z"},
        "ge": {"n", "v"}, "lt": {"n", "v"},
        "gt": {"n", "v", "z"}, "le": {"n", "v", "z"},
    }.get(condition, set())

def _translate_flag_setting_add_sub(
    mnemonic: str,
    operands: list[dict[str, Any]],
    offset: int,
    context: _RuleContext,
) -> tuple[str, list[str]]:
    """Preserve all A32 NZCV results for ordinary 32-bit ADD/SUB-S."""

    if len(operands) == 2:
        operands = [operands[0], operands[0], operands[1]]
    if len(operands) != 3:
        _operand_shape(mnemonic, offset)
    destination = _work_register(
        operands[0], mnemonic, offset, context, allow_pointer_write=True
    )
    left = _work_register(operands[1], mnemonic, offset, context)
    right = _optional_shifted_register(operands[2], mnemonic, offset, context)
    if right is not None:
        register, shift = right
        if shift and isinstance(shift[1], str):
            amount = _raw_work_register(shift[1], mnemonic, offset)
            setup = _exact_variable_shift(
                shift[0], _SHIFT_VALUE_SCRATCH, register, amount
            )
            target = _DEAD_FLAG_FORMS.get(mnemonic, mnemonic)
            if target == "rsb":
                return "scalar.rsb.register_shift", [
                    *setup,
                    f"sub {destination}, {_SHIFT_VALUE_SCRATCH}, {left}",
                ]
            return f"scalar.{target}.register_shift", [
                *setup,
                f"{target} {destination}, {left}, {_SHIFT_VALUE_SCRATCH}",
            ]
        if shift and shift[0] == "ror":
            _decline(
                "RULE_SHIFTED_OPERAND_UNSUPPORTED",
                f"{mnemonic} does not accept ror at source offset {offset}",
            )
        suffix = f", {shift[0]} #{shift[1]}" if shift else ""
        return f"scalar.{mnemonic}.register", [
            f"{mnemonic} {destination}, {left}, {register}{suffix}"
        ]
    immediate = _require_32_bit_immediate(operands[2], mnemonic, offset)
    if immediate <= 4095:
        return f"scalar.{mnemonic}.immediate", [
            f"{mnemonic} {destination}, {left}, #{immediate}"
        ]
    return f"scalar.{mnemonic}.materialized_immediate", [
        *_constant_load(_SCRATCH, immediate),
        f"{mnemonic} {destination}, {left}, {_SCRATCH}",
    ]

def _translate_move(
    mnemonic: str,
    operands: list[dict[str, Any]],
    offset: int,
    context: _RuleContext,
) -> tuple[str, list[str]]:
    if len(operands) != 2:
        _operand_shape(mnemonic, offset)
    destination = _work_register(
        operands[0], mnemonic, offset, context, allow_pointer_write=True
    )
    source = _optional_shifted_register(operands[1], mnemonic, offset, context)
    if source is not None:
        source_register, shift = source
        if mnemonic == "mov":
            if shift:
                shift_name, amount = shift
                if isinstance(amount, str):
                    return f"scalar.mov.{shift_name}.register", _exact_variable_shift(
                        shift_name,
                        destination,
                        source_register,
                        _raw_work_register(amount, mnemonic, offset),
                    )
                return f"scalar.mov.{shift_name}", [
                    f"{shift_name} {destination}, {source_register}, #{amount}"
                ]
            return "scalar.mov.register", [f"mov {destination}, {source_register}"]
        if mnemonic == "mvn":
            suffix = f", {shift[0]} #{shift[1]}" if shift else ""
            return "scalar.mvn.register", [
                f"mvn {destination}, {source_register}{suffix}"
            ]
        _operand_shape(mnemonic, offset)
    immediate = _require_32_bit_immediate(operands[1], mnemonic, offset)
    if mnemonic == "mov":
        return "scalar.mov.constant", _constant_load(destination, immediate)
    if mnemonic in {"movw", "movt"} and immediate > 0xFFFF:
        _decline(
            "RULE_IMMEDIATE_RANGE",
            f"{mnemonic} immediate at source offset {offset} exceeds 16 bits",
        )
    if mnemonic == "movw":
        return "scalar.movw", [f"movz {destination}, #{immediate}"]
    if mnemonic == "movt":
        return "scalar.movt", [f"movk {destination}, #{immediate}, lsl #16"]
    if mnemonic == "mvn":
        return "scalar.mvn.constant", _constant_load(
            destination, (~immediate) & 0xFFFFFFFF
        )
    _operand_shape(mnemonic, offset)

def _translate_binary(
    mnemonic: str,
    operands: list[dict[str, Any]],
    offset: int,
    context: _RuleContext,
) -> tuple[str, list[str]]:
    if len(operands) == 2:
        operands = [operands[0], operands[0], operands[1]]
    if len(operands) != 3:
        _operand_shape(mnemonic, offset)
    destination = _work_register(
        operands[0], mnemonic, offset, context, allow_pointer_write=True
    )
    left = _work_register(operands[1], mnemonic, offset, context)
    right = _optional_shifted_register(operands[2], mnemonic, offset, context)
    if right is not None:
        register, shift = right
        if shift and isinstance(shift[1], str):
            amount = _raw_work_register(shift[1], mnemonic, offset)
            setup = _exact_variable_shift(
                shift[0], _SHIFT_VALUE_SCRATCH, register, amount
            )
            if mnemonic == "rsb":
                return "scalar.rsb.register_shift", [
                    *setup,
                    f"sub {destination}, {_SHIFT_VALUE_SCRATCH}, {left}",
                ]
            return f"scalar.{mnemonic}.register_shift", [
                *setup,
                f"{mnemonic} {destination}, {left}, {_SHIFT_VALUE_SCRATCH}",
            ]
        if mnemonic == "rsb":
            if shift:
                _decline(
                    "RULE_SHIFTED_OPERAND_UNSUPPORTED",
                    f"shifted rsb at source offset {offset} needs a dedicated proof",
                )
            return "scalar.rsb.register", [f"sub {destination}, {register}, {left}"]
        if shift and mnemonic in {"add", "sub"} and shift[0] == "ror":
            _decline(
                "RULE_SHIFTED_OPERAND_UNSUPPORTED",
                f"{mnemonic} does not accept ror at source offset {offset}",
            )
        suffix = f", {shift[0]} #{shift[1]}" if shift else ""
        return f"scalar.{mnemonic}.register", [
            f"{mnemonic} {destination}, {left}, {register}{suffix}"
        ]
    immediate = _require_32_bit_immediate(operands[2], mnemonic, offset)
    if mnemonic == "rsb":
        return "scalar.rsb.immediate", [
            *_constant_load(_SCRATCH, immediate),
            f"sub {destination}, {_SCRATCH}, {left}",
        ]
    if mnemonic in {"add", "sub"} and 0 <= immediate <= 4095:
        return f"scalar.{mnemonic}.immediate", [
            f"{mnemonic} {destination}, {left}, #{immediate}"
        ]
    return f"scalar.{mnemonic}.materialized_immediate", [
        *_constant_load(_SCRATCH, immediate),
        f"{mnemonic} {destination}, {left}, {_SCRATCH}",
    ]

def _translate_shift(
    mnemonic: str,
    operands: list[dict[str, Any]],
    offset: int,
    context: _RuleContext,
) -> tuple[str, list[str]]:
    if len(operands) == 2:
        operands = [operands[0], operands[0], operands[1]]
    if len(operands) != 3:
        _operand_shape(mnemonic, offset)
    destination = _work_register(
        operands[0], mnemonic, offset, context, allow_pointer_write=True
    )
    source = _work_register(operands[1], mnemonic, offset, context)
    amount = _immediate(operands[2])
    if amount is None:
        amount_name = _register(operands[2])
        if amount_name is None:
            _operand_shape(mnemonic, offset)
        amount_register = _work_register(
            {"type": "register", "name": amount_name},
            mnemonic,
            offset,
            context,
        )
        return f"scalar.{mnemonic}.register_exact", _exact_variable_shift(
            mnemonic, destination, source, amount_register
        )
    if not 0 <= amount <= 31:
        _decline(
            "RULE_SHIFT_RANGE",
            f"shift at source offset {offset} is outside 0..31",
        )
    return f"scalar.{mnemonic}.immediate", [
        f"{mnemonic} {destination}, {source}, #{amount}"
    ]

def _translate_compare(
    mnemonic: str,
    operands: list[dict[str, Any]],
    offset: int,
    context: _RuleContext,
) -> tuple[str, list[str]]:
    if len(operands) != 2:
        _operand_shape(mnemonic, offset)
    left = _work_register(operands[0], mnemonic, offset, context)
    right = _optional_shifted_register(operands[1], mnemonic, offset, context)
    if right is not None:
        register, shift = right
        if shift and isinstance(shift[1], str):
            amount = _raw_work_register(shift[1], mnemonic, offset)
            setup = _exact_variable_shift(
                shift[0], _SHIFT_VALUE_SCRATCH, register, amount
            )
            return f"flags.{mnemonic}.register_shift", [
                *setup,
                f"{mnemonic} {left}, {_SHIFT_VALUE_SCRATCH}",
            ]
        if shift and mnemonic in {"cmp", "cmn"} and shift[0] == "ror":
            _decline(
                "RULE_SHIFTED_OPERAND_UNSUPPORTED",
                f"{mnemonic} does not accept ror at source offset {offset}",
            )
        suffix = f", {shift[0]} #{shift[1]}" if shift else ""
        return f"flags.{mnemonic}.register", [f"{mnemonic} {left}, {register}{suffix}"]
    immediate = _require_32_bit_immediate(operands[1], mnemonic, offset)
    if mnemonic in {"cmp", "cmn"} and 0 <= immediate <= 4095:
        return f"flags.{mnemonic}.immediate", [f"{mnemonic} {left}, #{immediate}"]
    return f"flags.{mnemonic}.materialized_immediate", [
        *_constant_load(_SCRATCH, immediate),
        f"{mnemonic} {left}, {_SCRATCH}",
    ]

def _translate_multiply(
    mnemonic: str,
    operands: list[dict[str, Any]],
    offset: int,
    context: _RuleContext,
) -> tuple[str, list[str]]:
    if len(operands) == 2 and mnemonic == "mul":
        operands = [operands[0], operands[0], operands[1]]
    if len(operands) != 3:
        _operand_shape(mnemonic, offset)
    registers = [
        _work_register(
            operand,
            mnemonic,
            offset,
            context,
            allow_pointer_write=index == 0,
        )
        for index, operand in enumerate(operands)
    ]
    return f"scalar.{mnemonic}", [f"{mnemonic} " + ", ".join(registers)]

def _translate_multiply_accumulate(
    mnemonic: str,
    operands: list[dict[str, Any]],
    offset: int,
    context: _RuleContext,
) -> tuple[str, list[str]]:
    if len(operands) != 4:
        _operand_shape(mnemonic, offset)
    registers = [
        _work_register(
            operand,
            mnemonic,
            offset,
            context,
            allow_pointer_write=index == 0,
        )
        for index, operand in enumerate(operands)
    ]
    target = "madd" if mnemonic == "mla" else "msub"
    return f"scalar.{mnemonic}", [f"{target} " + ", ".join(registers)]

def _translate_unary(
    mnemonic: str,
    operands: list[dict[str, Any]],
    offset: int,
    context: _RuleContext,
) -> tuple[str, list[str]]:
    if len(operands) != 2:
        _operand_shape(mnemonic, offset)
    destination = _work_register(
        operands[0], mnemonic, offset, context, allow_pointer_write=True
    )
    source = _work_register(operands[1], mnemonic, offset, context)
    if mnemonic == "revsh":
        return "scalar.revsh", [
            f"rev16 {_SCRATCH}, {source}",
            f"sxth {destination}, {_SCRATCH}",
        ]
    return f"scalar.{mnemonic}", [f"{mnemonic} {destination}, {source}"]

def _translate_bitfield(
    mnemonic: str,
    operands: list[dict[str, Any]],
    offset: int,
    context: _RuleContext,
) -> tuple[str, list[str]]:
    expected = 3 if mnemonic == "bfc" else 4
    if len(operands) != expected:
        _operand_shape(mnemonic, offset)
    destination = _work_register(
        operands[0], mnemonic, offset, context, allow_pointer_write=True
    )
    emitted_operands = [destination]
    immediate_start = 1
    if mnemonic != "bfc":
        emitted_operands.append(_work_register(operands[1], mnemonic, offset, context))
        immediate_start = 2
    lsb = _immediate(operands[immediate_start])
    width = _immediate(operands[immediate_start + 1])
    if lsb is None or width is None:
        _operand_shape(mnemonic, offset)
    if not 0 <= lsb <= 31 or not 1 <= width <= 32 - lsb:
        _decline(
            "RULE_BITFIELD_RANGE",
            f"{mnemonic} range at source offset {offset} is outside 32 bits",
        )
    emitted_operands.extend((f"#{lsb}", f"#{width}"))
    return f"scalar.{mnemonic}", [f"{mnemonic} " + ", ".join(emitted_operands)]

def _constant_load(register: str, value: int) -> list[str]:
    value &= 0xFFFFFFFF
    low = value & 0xFFFF
    high = (value >> 16) & 0xFFFF
    if value == 0:
        return [f"mov {register}, wzr"]
    if high == 0:
        return [f"movz {register}, #{low}"]
    if low == 0:
        return [f"movz {register}, #{high}, lsl #16"]
    return [f"movz {register}, #{low}", f"movk {register}, #{high}, lsl #16"]

def _work_register(
    operand: dict[str, Any],
    mnemonic: str,
    offset: int,
    context: _RuleContext,
    *,
    allow_pointer_write: bool = False,
) -> str:
    name = _register(operand)
    if name is None or _shift(operand, mnemonic, offset) is not None:
        _operand_shape(mnemonic, offset)
    if (
        not allow_pointer_write
        and name in context.pointer_registers_at_offset.get(offset, frozenset())
    ):
        _decline(
            "RULE_POINTER_OPERATION_UNSUPPORTED",
            f"32-bit {mnemonic} would truncate proven pointer register {name}",
        )
    return _raw_work_register(name, mnemonic, offset)

def _raw_work_register(name: str, mnemonic: str, offset: int) -> str:
    if name == "ip":
        return "w16"
    if name.startswith("r") and name[1:].isdigit():
        number = int(name[1:])
        if 0 <= number <= 3 or number == 12:
            return f"w{number}"
        if 4 <= number <= 11:
            return f"w{number + 15}"
    _decline(
        "RULE_REGISTER_UNSUPPORTED",
        f"register {name!r} in {mnemonic} at source offset {offset} is outside the proven set",
    )

def _optional_shifted_register(
    operand: dict[str, Any],
    mnemonic: str,
    offset: int,
    context: _RuleContext,
) -> tuple[str, tuple[str, int | str] | None] | None:
    name = _register(operand)
    if name is None:
        return None
    register = _work_register(
        {"type": "register", "name": name}, mnemonic, offset, context
    )
    return register, _shift(operand, mnemonic, offset)

def _shift(
    operand: dict[str, Any], mnemonic: str, offset: int
) -> tuple[str, int | str] | None:
    shift_type = int(operand.get("shift_type", 0))
    shift_value = operand.get("shift_value")
    shift_register = operand.get("shift_register")
    if not shift_type and shift_value is None and shift_register is None:
        return None
    if shift_type in _REGISTER_SHIFT_TYPES:
        if (
            not isinstance(shift_register, str)
            or not shift_register
            or shift_value is not None
        ):
            _decline(
                "RULE_SHIFTED_OPERAND_UNSUPPORTED",
                f"register shift in {mnemonic} at source offset {offset} lacks a canonical shift register",
            )
        return _REGISTER_SHIFT_TYPES[shift_type], shift_register.lower()
    name = _SHIFT_TYPES.get(shift_type)
    if (
        name is None
        or not isinstance(shift_value, int)
        or shift_register is not None
        or not 0 <= shift_value <= 31
    ):
        _decline(
            "RULE_SHIFTED_OPERAND_UNSUPPORTED",
            f"shifted register in {mnemonic} at source offset {offset} is not an exact 32-bit immediate shift",
        )
    return name, shift_value

def _exact_variable_shift(
    kind: str,
    destination: str,
    source: str,
    amount: str,
    *,
    mask_scratch: str = _SHIFT_MASK_SCRATCH,
) -> list[str]:
    """Lower A32 register shifts, whose low-byte saturation differs from A64."""

    if kind == "ror":
        return [f"rorv {destination}, {source}, {amount}"]
    if kind not in {"lsl", "lsr", "asr"}:
        _decline(
            "RULE_VARIABLE_SHIFT_UNSUPPORTED",
            f"ARM register shift {kind!r} has no exact lowering",
        )
    # ARM uses Rs[7:0]. For LSL/LSR, any of bits 5..7 makes the result zero;
    # A64 instead masks the count modulo 32. Build an all-ones/all-zero mask
    # with flag-neutral operations so source NZCV remains intact.
    lines = [
        f"and {mask_scratch}, {amount}, #0xe0",
        f"sub {mask_scratch}, {mask_scratch}, #1",
        f"asr {mask_scratch}, {mask_scratch}, #31",
    ]
    target = {"lsl": "lslv", "lsr": "lsrv", "asr": "asrv"}[kind]
    lines.append(f"{target} {destination}, {source}, {amount}")
    if kind in {"lsl", "lsr"}:
        lines.append(
            f"and {destination}, {destination}, {mask_scratch}"
        )
        return lines
    # ASR counts >=32 produce the source sign word rather than zero.
    lines.extend(
        [
            f"asr {_SHIFT_SIGN_SCRATCH}, {source}, #31",
            f"eor {destination}, {destination}, {_SHIFT_SIGN_SCRATCH}",
            f"and {destination}, {destination}, {mask_scratch}",
            f"eor {destination}, {destination}, {_SHIFT_SIGN_SCRATCH}",
        ]
    )
    return lines

def _require_32_bit_immediate(
    operand: dict[str, Any], mnemonic: str, offset: int
) -> int:
    immediate = _immediate(operand)
    if immediate is None:
        _operand_shape(mnemonic, offset)
    if not -(1 << 31) <= immediate <= 0xFFFFFFFF:
        _decline(
            "RULE_IMMEDIATE_RANGE",
            f"{mnemonic} immediate at source offset {offset} is not a 32-bit value",
        )
    return immediate & 0xFFFFFFFF

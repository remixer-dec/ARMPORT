"""ARM32 CPSR flag pairing and projection helpers."""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

from .mproj_bridge import MprojCacheError

_ARM_CPSR_Q = 1 << 27
_ARM_CPSR_GE_MASK = 0x000F_0000


def mproj_cpsr_with_q(cpsr: int, *, set_q: bool) -> int:
    """Set the architectural ARM CPSR.Q bit without disturbing other state."""

    value = int(cpsr) & 0xFFFF_FFFF
    return (value | _ARM_CPSR_Q) if set_q else (value & ~_ARM_CPSR_Q)


def mproj_cpsr_with_ge(cpsr: int, ge: int) -> int:
    """Replace the architectural ARM CPSR.GE[3:0] field."""

    if not 0 <= int(ge) <= 0xF:
        raise MprojCacheError("MPROJ_CPSR_GE: value is outside four bits")
    return (int(cpsr) & ~_ARM_CPSR_GE_MASK) | (int(ge) << 16)


def _pair_cache_integer_flag_effects(
    *,
    unit: Any,
    decoded: Mapping[int, Any],
    source_effects: tuple[Mapping[str, Any], ...] | None = None,
) -> dict[int, Mapping[str, Any]]:
    """Pair exact fixed-GPR ARM flag writers with their cache operations."""

    import capstone
    from .mproj_semantic_repair import (
        arm32_integer_flag_writer_mnemonic,
        arm32_integer_flag_writer_predicate,
        arm32_shifted_operand_spec,
        canonical_arm32_integer_flag_operands,
    )

    cache_mnemonics = {
        "movs": {"mov"},
        "lsls": {"lsl", "lslv"},
        "lsrs": {"lsr", "lsrv"},
        "asrs": {"asr", "asrv"},
        "adds": {"add", "adds"},
        "adcs": {"adc", "adcs"},
        "ands": {"and", "ands"},
        "bics": {"bic", "bics"},
        "cmn": {"cmn"},
        "subs": {"sub", "subs"},
        "eors": {"eor", "eors"},
        "mvns": {"mvn"},
        "orrs": {"orr"},
        "rors": {"ror", "rorv"},
        "rrxs": {"extr", "rrx"},
        "rsbs": {"neg", "negs", "sub", "subs"},
        "rscs": {"sbc", "sbcs"},
        "sbcs": {"sbc", "sbcs"},
        "cmp": {"cmp"},
        "teq": {"eor", "eors"},
        "tst": {"tst", "and", "ands"},
    }
    architectural_writers = {
        "adcs", "adds", "ands", "asrs", "bics", "cmn", "cmp", "eors",
        "lsls", "lsrs", "movs", "muls", "mvns", "orrs", "rors", "rrxs",
        "rsbs", "rscs", "sbcs", "subs", "teq", "tst",
    }

    def source_operand(value: Mapping[str, Any]) -> tuple[Any, ...] | None:
        try:
            shift = arm32_shifted_operand_spec(value)
        except (TypeError, ValueError):
            return None
        if value.get("type") == "immediate":
            return "imm", int(value.get("value", 0)) & 0xFFFF_FFFF
        if value.get("type") != "register":
            return None
        index = _arm_gpr_index(str(value.get("name", "")))
        if index is None:
            return None
        return ("reg", index, *shift) if shift is not None else ("reg", index)

    def cache_operands(instruction: Any) -> tuple[tuple[Any, ...], ...] | None:
        result = []
        for operand in instruction.operands:
            if operand.type == capstone.CS_OP_IMM:
                immediate = int(operand.imm)
                cache_shift = getattr(operand, "shift", None)
                shift_type = int(getattr(cache_shift, "type", 0))
                shift_value = int(getattr(cache_shift, "value", 0))
                if shift_type:
                    if shift_type != 1 or shift_value != 12:
                        return None
                    immediate <<= shift_value
                result.append(("imm", immediate & 0xFFFF_FFFF))
                continue
            if operand.type != capstone.CS_OP_REG:
                return None
            name = instruction.reg_name(operand.reg).lower()
            if name in {"wzr", "xzr"}:
                result.append(("imm", 0))
                continue
            index = (
                int(name[1:])
                if len(name) > 1
                and name[0] in {"w", "x"}
                and name[1:].isdigit()
                and 0 <= int(name[1:]) <= 20
                else None
            )
            if index is None:
                return None
            cache_shift = getattr(operand, "shift", None)
            shift_type = int(getattr(cache_shift, "type", 0))
            shift_value = int(getattr(cache_shift, "value", 0))
            if shift_type:
                shift_name = {
                    1: "lsl",
                    2: "ror",
                    3: "lsr",
                    4: "asr",
                }.get(shift_type)
                if shift_name is None:
                    return None
                result.append(
                    ("reg", index, shift_name, "immediate", shift_value)
                )
            else:
                result.append(("reg", index))
        return tuple(result)

    def cache_condition(instruction: Any) -> str | None:
        from capstone import arm64_const as capstone_arm64

        return {
            capstone_arm64.ARM64_CC_EQ: "eq",
            capstone_arm64.ARM64_CC_NE: "ne",
            capstone_arm64.ARM64_CC_HS: "cs",
            capstone_arm64.ARM64_CC_LO: "cc",
            capstone_arm64.ARM64_CC_MI: "mi",
            capstone_arm64.ARM64_CC_PL: "pl",
            capstone_arm64.ARM64_CC_VS: "vs",
            capstone_arm64.ARM64_CC_VC: "vc",
            capstone_arm64.ARM64_CC_HI: "hi",
            capstone_arm64.ARM64_CC_LS: "ls",
            capstone_arm64.ARM64_CC_GE: "ge",
            capstone_arm64.ARM64_CC_LT: "lt",
            capstone_arm64.ARM64_CC_GT: "gt",
            capstone_arm64.ARM64_CC_LE: "le",
            capstone_arm64.ARM64_CC_AL: "al",
        }.get(int(instruction.cc))

    candidates = tuple(
        (offset, instruction)
        for offset, instruction in sorted(decoded.items())
        if unit.cache_start <= offset < unit.cache_end
    )
    effects = (
        tuple(source_effects)
        if source_effects is not None
        else tuple(unit.normalized_effects)
    )
    writer_effects = tuple(
        effect
        for effect in effects
        if effect.get("side") == "arm32_source"
        and arm32_integer_flag_writer_mnemonic(
            str(effect.get("mnemonic", ""))
        ) in architectural_writers
    )
    if any(
        arm32_integer_flag_writer_mnemonic(
            str(effect.get("mnemonic", ""))
        ) not in cache_mnemonics
        for effect in writer_effects
    ):
        return {}
    cursor = 0
    result: dict[int, Mapping[str, Any]] = {}
    for effect in effects:
        if effect.get("side") != "arm32_source":
            continue
        mnemonic = arm32_integer_flag_writer_mnemonic(
            str(effect.get("mnemonic", ""))
        )
        if mnemonic is None or mnemonic not in cache_mnemonics:
            continue
        source_operands = tuple(
            dict(item)
            for item in effect.get("operands", ())
            if isinstance(item, Mapping)
        )
        try:
            source_operands = canonical_arm32_integer_flag_operands(
                mnemonic, source_operands
            )
        except ValueError:
            continue
        expected = tuple(
            source_operand(item)
            for item in source_operands
        )
        if not expected or any(item is None for item in expected):
            continue
        expected_values = tuple(item for item in expected if item is not None)
        if mnemonic in {
            "adds", "adcs", "ands", "bics", "eors", "orrs",
            "sbcs", "subs",
        } and len(expected_values) == 2:
            expected_values = (
                expected_values[0],
                expected_values[0],
                expected_values[1],
            )
        if mnemonic in {"asrs", "lsls", "lsrs", "rors"} and len(
            expected_values
        ) == 2:
            expected_values = (
                expected_values[0],
                expected_values[0],
                expected_values[1],
            )
        if mnemonic in {"ands", "bics", "eors", "mvns", "orrs", "teq", "tst"} and any(
            item[0] == "imm" for item in expected_values
        ):
            if effect.get("logical_immediate_carry") not in {"preserve", 0, 1}:
                # The normalized expanded immediate does not retain whether
                # the ARM encoding rotated it. That encoding detail owns C.
                continue
        if mnemonic == "rscs":
            if len(expected_values) == 2:
                expected_values = (
                    expected_values[0],
                    expected_values[1],
                    expected_values[0],
                )
            elif len(expected_values) == 3:
                expected_values = (
                    expected_values[0],
                    expected_values[2],
                    expected_values[1],
                )
        for position in range(cursor, len(candidates)):
            offset, instruction = candidates[position]
            cache_mnemonic = instruction.mnemonic.lower()
            conditional_cache_mnemonic = {
                "cmp": "ccmp",
                "cmn": "ccmn",
            }.get(mnemonic)
            if (
                cache_mnemonic not in cache_mnemonics[mnemonic]
                and cache_mnemonic != conditional_cache_mnemonic
            ):
                continue
            observed = cache_operands(instruction)
            source_predicate = arm32_integer_flag_writer_predicate(
                str(effect.get("mnemonic", ""))
            )
            if cache_mnemonic == conditional_cache_mnemonic:
                if (
                    source_predicate not in {None, "al"}
                    and observed is not None
                    and len(observed) == len(expected_values) + 1
                    and observed[:-1] == expected_values
                    and observed[-1][0] == "imm"
                    and cache_condition(instruction) == source_predicate
                ):
                    result[offset] = effect
                    cursor = position + 1
                    break
                continue
            if (
                expected_values[-1][0] == "imm"
                and observed is not None
                and len(observed) == len(expected_values)
                and observed[:-1] == expected_values[:-1]
                and observed[-1][0] == "reg"
                and observed[-1][1] >= 16
                and position > 0
            ):
                previous_offset, previous_instruction = candidates[position - 1]
                if (
                    previous_offset + previous_instruction.size == offset
                    and previous_instruction.mnemonic.lower() == "mov"
                    and cache_operands(previous_instruction)
                    == (observed[-1], expected_values[-1])
                ):
                    result[offset] = effect
                    cursor = position + 1
                    break
            if observed == expected_values:
                result[offset] = effect
                cursor = position + 1
                break
            if (
                mnemonic in {"teq", "tst"}
                and instruction.mnemonic.lower()
                in ({"eor", "eors"} if mnemonic == "teq" else {"and", "ands"})
                and len(expected_values) == 2
                and observed is not None
                and len(observed) == 3
                and observed[1:] == expected_values
                and observed[0][0] == "reg"
                and observed[0][1] >= 16
                and position + 1 < len(candidates)
            ):
                next_offset, next_instruction = candidates[position + 1]
                next_observed = cache_operands(next_instruction)
                if (
                    next_offset == offset + instruction.size
                    and next_instruction.mnemonic.lower() == "cmp"
                    and next_observed == (observed[0], ("imm", 0))
                ):
                    result[next_offset] = effect
                    cursor = position + 2
                    break
            if (
                mnemonic == "rsbs"
                and instruction.mnemonic.lower() in {"sub", "subs"}
                and len(expected_values) == 3
                and expected_values[2][0] == "imm"
                and observed is not None
                and len(observed) == 3
                and observed[0] == expected_values[0]
                and observed[2] == expected_values[1]
                and observed[1][0] == "reg"
                and observed[1][1] >= 16
                and position > 0
            ):
                previous_offset, previous_instruction = candidates[position - 1]
                if (
                    previous_offset + previous_instruction.size == offset
                    and previous_instruction.mnemonic.lower() == "mov"
                    and cache_operands(previous_instruction)
                    == (observed[1], expected_values[2])
                ):
                    result[offset] = effect
                    cursor = position + 1
                    break
            if (
                mnemonic == "rrxs"
                and instruction.mnemonic.lower() == "extr"
                and len(expected_values) == 2
                and observed
                == (
                    expected_values[0],
                    expected_values[1],
                    expected_values[1],
                    ("imm", 1),
                )
            ):
                result[offset] = effect
                cursor = position + 1
                break
            if (
                mnemonic == "rsbs"
                and instruction.mnemonic.lower() in {"neg", "negs"}
                and len(expected_values) == 3
                and expected_values[2] == ("imm", 0)
                and observed == expected_values[:2]
            ):
                result[offset] = effect
                cursor = position + 1
                break
    return result if len(result) == len(writer_effects) else {}


def _project_arm32_integer_nzcv(
    *,
    engine: Any,
    effect: Mapping[str, Any],
    prior_nzcv: int,
) -> int | None:
    """Evaluate one paired ARM32 flag writer from executed cache operands."""

    from unicorn import arm64_const
    from .mproj_semantic_repair import (
        arm32_integer_flag_writer_mnemonic,
        arm32_shifted_operand_spec,
    )

    def value(operand: Mapping[str, Any]) -> int | None:
        if operand.get("type") == "immediate":
            return int(operand.get("value", 0)) & 0xFFFF_FFFF
        index = _arm_gpr_index(str(operand.get("name", "")))
        if index is None:
            return None
        return int(
            engine.reg_read(getattr(arm64_const, f"UC_ARM64_REG_W{index}"))
        ) & 0xFFFF_FFFF

    operands = tuple(effect.get("operands") or ())
    mnemonic = arm32_integer_flag_writer_mnemonic(
        str(effect.get("mnemonic", ""))
    )
    if mnemonic is None:
        return None
    values = tuple(value(item) for item in operands)
    if any(item is None for item in values):
        return None
    words = tuple(int(item) for item in values if item is not None)

    def nz(result: int) -> int:
        result &= 0xFFFF_FFFF
        return (0x8000_0000 if result & 0x8000_0000 else 0) | (
            0x4000_0000 if result == 0 else 0
        )

    if mnemonic == "movs" and len(words) == 2:
        return nz(words[1]) | (prior_nzcv & 0x3000_0000)
    if mnemonic in {"lsls", "lsrs", "asrs", "rors"} and len(words) in {2, 3}:
        if len(words) == 2:
            source, amount_operand = words[0], operands[1]
        else:
            source, amount_operand = words[1], operands[2]
        amount = words[-1]
        register_amount = amount_operand.get("type") == "register"
        shift = amount & 0xFF if register_amount else amount
        if shift == 0:
            return nz(source) | (prior_nzcv & 0x3000_0000)
        if mnemonic == "lsls":
            if shift > 32:
                result, carry = 0, 0
            else:
                result = (source << shift) & 0xFFFF_FFFF
                carry = (source >> (32 - shift)) & 1
        elif mnemonic == "lsrs":
            if shift > 32:
                result, carry = 0, 0
            else:
                result = source >> shift if shift < 32 else 0
                carry = (source >> (shift - 1)) & 1
        elif mnemonic == "asrs":
            signed = source if source < 0x8000_0000 else source - 0x1_0000_0000
            if shift >= 32:
                result = 0xFFFF_FFFF if signed < 0 else 0
                carry = int(signed < 0)
            else:
                result = (signed >> shift) & 0xFFFF_FFFF
                carry = (source >> (shift - 1)) & 1
        else:
            rotation = shift & 31
            if rotation == 0:
                result, carry = source, (source >> 31) & 1
            else:
                result = (
                    (source >> rotation) | (source << (32 - rotation))
                ) & 0xFFFF_FFFF
                carry = (source >> (rotation - 1)) & 1
        return nz(result) | (carry << 29) | (prior_nzcv & 0x1000_0000)
    if mnemonic == "rrxs" and len(words) == 2:
        source = words[1]
        carry_in = int(bool(prior_nzcv & 0x2000_0000))
        result = (carry_in << 31) | (source >> 1)
        carry = source & 1
        return nz(result) | (carry << 29) | (prior_nzcv & 0x1000_0000)

    carry_in = int(bool(prior_nzcv & 0x2000_0000))
    if mnemonic in {
        "ands", "bics", "eors", "mvns", "orrs", "teq", "tst",
    }:
        if mnemonic in {"tst", "teq"} and len(words) == 2:
            left, right = words
        elif mnemonic == "mvns" and len(words) == 2:
            left, right = 0, words[1]
        elif len(words) == 2:
            left, right = words[0], words[1]
        elif len(words) == 3:
            left, right = words[1], words[2]
        else:
            return None
        try:
            shift = arm32_shifted_operand_spec(operands[-1])
        except (TypeError, ValueError):
            return None
        shifter_carry = None
        if shift is not None:
            shift_name, amount_kind, amount_value = shift
            if amount_kind == "register":
                count_index = _arm_gpr_index(str(amount_value))
                if count_index is None:
                    return None
                amount = int(
                    engine.reg_read(
                        getattr(
                            arm64_const, f"UC_ARM64_REG_W{count_index}"
                        )
                    )
                ) & 0xFF
            else:
                amount = int(amount_value)
            shifted = _arm32_shifted_value_and_carry(
                value=right,
                shift_name=shift_name,
                amount=amount,
                register_amount=amount_kind == "register",
                prior_nzcv=prior_nzcv,
            )
            if shifted is None:
                return None
            right, shifter_carry = shifted
        if mnemonic in {"ands", "tst"}:
            result = left & right
        elif mnemonic == "bics":
            result = left & ~right
        elif mnemonic in {"eors", "teq"}:
            result = left ^ right
        elif mnemonic == "mvns":
            result = ~right
        else:
            result = left | right
        immediate_carry = effect.get("logical_immediate_carry")
        if shifter_carry is not None:
            carry = shifter_carry << 29
        elif operands[-1].get("type") == "immediate" and immediate_carry in {0, 1}:
            carry = int(immediate_carry) << 29
        elif operands[-1].get("type") != "immediate" or immediate_carry == "preserve":
            carry = prior_nzcv & 0x2000_0000
        else:
            return None
        return nz(result) | carry | (prior_nzcv & 0x1000_0000)

    if mnemonic in {"adds", "adcs", "cmn", "subs", "rsbs", "rscs", "sbcs"}:
        if len(words) == 2:
            left, right = words[0], words[1]
        elif len(words) == 3:
            left, right = words[1], words[2]
        else:
            return None
        if mnemonic in {"adds", "adcs", "cmn"}:
            extra = carry_in if mnemonic == "adcs" else 0
            wide = left + right + extra
            result = wide & 0xFFFF_FFFF
            carry = int(wide > 0xFFFF_FFFF)
            signed_left = left if left < 0x8000_0000 else left - 0x1_0000_0000
            signed_right = (
                right if right < 0x8000_0000 else right - 0x1_0000_0000
            )
            signed_sum = signed_left + signed_right + extra
            overflow = int(not -0x8000_0000 <= signed_sum <= 0x7FFF_FFFF)
        else:
            reverse = mnemonic in {"rsbs", "rscs"}
            minuend, subtrahend = (right, left) if reverse else (left, right)
            borrow = 1 - carry_in if mnemonic in {"rscs", "sbcs"} else 0
            subtrahend_with_borrow = subtrahend + borrow
            result = (minuend - subtrahend_with_borrow) & 0xFFFF_FFFF
            carry = int(minuend >= subtrahend_with_borrow)
            signed_minuend = (
                minuend if minuend < 0x8000_0000 else minuend - 0x1_0000_0000
            )
            signed_subtrahend = (
                subtrahend
                if subtrahend < 0x8000_0000
                else subtrahend - 0x1_0000_0000
            )
            signed_difference = signed_minuend - signed_subtrahend - borrow
            overflow = int(
                not -0x8000_0000 <= signed_difference <= 0x7FFF_FFFF
            )
        return nz(result) | (carry << 29) | (overflow << 28)
    if mnemonic == "cmp" and len(words) == 2:
        left, right = words
        result = (left - right) & 0xFFFF_FFFF
        carry = int(left >= right)
        overflow = int(
            bool(((left ^ right) & (left ^ result)) & 0x8000_0000)
        )
        return nz(result) | (carry << 29) | (overflow << 28)
    return None


def _arm32_shifted_value_and_carry(
    *,
    value: int,
    shift_name: str,
    amount: int,
    register_amount: bool,
    prior_nzcv: int,
) -> tuple[int, int] | None:
    """Evaluate an ARM data-processing shifter operand exactly."""

    value &= 0xFFFF_FFFF
    if register_amount and amount == 0:
        return value, int(bool(prior_nzcv & 0x2000_0000))
    if shift_name == "lsl":
        if not register_amount or amount < 32:
            return (
                (value << amount) & 0xFFFF_FFFF,
                (value >> (32 - amount)) & 1,
            )
        if amount == 32:
            return 0, value & 1
        return 0, 0
    if shift_name == "lsr":
        if not register_amount or amount < 32:
            return value >> amount, (value >> (amount - 1)) & 1
        if amount == 32:
            return 0, (value >> 31) & 1
        return 0, 0
    if shift_name == "asr":
        signed = value if value < 0x8000_0000 else value - 0x1_0000_0000
        if amount >= 32:
            return (
                0xFFFF_FFFF if signed < 0 else 0,
                int(signed < 0),
            )
        return (
            (signed >> amount) & 0xFFFF_FFFF,
            (value >> (amount - 1)) & 1,
        )
    if shift_name == "ror":
        rotation = amount & 31
        if rotation == 0:
            return value, (value >> 31) & 1
        result = (
            (value >> rotation) | (value << (32 - rotation))
        ) & 0xFFFF_FFFF
        return result, (result >> 31) & 1
    if shift_name == "rrx" and not register_amount:
        carry_in = int(bool(prior_nzcv & 0x2000_0000))
        return (carry_in << 31) | (value >> 1), value & 1
    return None


def _project_arm32_q_ge_unit(
    *,
    unit: Any,
    initial_cpsr: int,
    initial_gprs: tuple[int, ...],
) -> int | None:
    """Evaluate one unconditional Q/GE writer whose inputs are unit live-ins."""

    q_writers = {"qadd", "qsub", "qdadd", "qdsub", "ssat", "usat"}
    ge_writers = {
        "sadd8", "ssub8", "uadd8", "usub8",
        "sadd16", "ssub16", "uadd16", "usub16",
        "sasx", "ssax", "uasx", "usax",
    }
    effects = tuple(
        item
        for item in unit.normalized_effects
        if item.get("side") == "arm32_source"
    )
    writers = tuple(
        (index, effect)
        for index, effect in enumerate(effects)
        if str(effect.get("mnemonic", "")).lower() in q_writers | ge_writers
    )
    if len(writers) != 1:
        return None
    writer_index, effect = writers[0]
    if str(effect.get("condition", "al")).lower() not in {"", "al"}:
        return None
    operands = tuple(effect.get("operands") or ())
    if any(
        not isinstance(item, Mapping)
        or item.get("shift")
        or int(item.get("shift_type") or 0)
        or item.get("shift_value") is not None
        or item.get("shift_register") is not None
        for item in operands
    ):
        return None

    def register_value(item: Mapping[str, Any]) -> int | None:
        if item.get("type") != "register":
            return None
        index = _arm_gpr_index(str(item.get("name", "")))
        if index is None or index >= len(initial_gprs):
            return None
        return int(initial_gprs[index]) & 0xFFFF_FFFF

    input_names = {
        str(item.get("name", "")).lower()
        for item in operands[1:]
        if isinstance(item, Mapping) and item.get("type") == "register"
    }
    for earlier in effects[:writer_index]:
        flow = earlier.get("control_flow") or {}
        if flow and str(flow.get("kind", "fallthrough")) != "fallthrough":
            return None
        writes = {
            str(item).lower() for item in earlier.get("register_writes", ())
        }
        if writes & input_names:
            return None

    mnemonic = str(effect.get("mnemonic", "")).lower()

    def signed(value: int, bits: int) -> int:
        mask = (1 << bits) - 1
        value &= mask
        sign = 1 << (bits - 1)
        return value - (1 << bits) if value & sign else value

    def signed_saturate(value: int, bits: int) -> tuple[int, bool]:
        low, high = -(1 << (bits - 1)), (1 << (bits - 1)) - 1
        return min(max(value, low), high), not low <= value <= high

    def unsigned_saturate(value: int, bits: int) -> tuple[int, bool]:
        high = (1 << bits) - 1 if bits else 0
        return min(max(value, 0), high), not 0 <= value <= high

    if mnemonic in q_writers:
        saturated = False
        if mnemonic in {"qadd", "qsub", "qdadd", "qdsub"}:
            if len(operands) != 3:
                return None
            left = register_value(operands[1])
            right = register_value(operands[2])
            if left is None or right is None:
                return None
            left_signed, right_signed = signed(left, 32), signed(right, 32)
            if mnemonic in {"qdadd", "qdsub"}:
                doubled, first = signed_saturate(right_signed * 2, 32)
                value = left_signed + doubled if mnemonic == "qdadd" else left_signed - doubled
                _, second = signed_saturate(value, 32)
                saturated = first or second
            else:
                value = left_signed + right_signed if mnemonic == "qadd" else left_signed - right_signed
                _, saturated = signed_saturate(value, 32)
        else:
            if len(operands) != 3 or operands[1].get("type") != "immediate":
                return None
            bits = int(operands[1].get("value", -1))
            source = register_value(operands[2])
            if source is None:
                return None
            source_signed = signed(source, 32)
            if mnemonic == "ssat" and 1 <= bits <= 32:
                _, saturated = signed_saturate(source_signed, bits)
            elif mnemonic == "usat" and 0 <= bits <= 31:
                _, saturated = unsigned_saturate(source_signed, bits)
            else:
                return None
        return mproj_cpsr_with_q(
            initial_cpsr,
            set_q=bool(initial_cpsr & _ARM_CPSR_Q) or saturated,
        )

    if len(operands) != 3:
        return None
    left = register_value(operands[1])
    right = register_value(operands[2])
    if left is None or right is None:
        return None

    ge = 0
    if mnemonic.endswith("8"):
        for lane in range(4):
            left_lane = (left >> (lane * 8)) & 0xFF
            right_lane = (right >> (lane * 8)) & 0xFF
            if mnemonic.startswith("s"):
                result = signed(left_lane, 8) + (
                    signed(right_lane, 8) if "add" in mnemonic else -signed(right_lane, 8)
                )
                passed = result >= 0
            elif "add" in mnemonic:
                passed = left_lane + right_lane > 0xFF
            else:
                passed = left_lane >= right_lane
            ge |= int(passed) << lane
        return mproj_cpsr_with_ge(initial_cpsr, ge)

    lane_operations = (
        (0, "sub" if mnemonic.endswith("asx") else "add", 16 if mnemonic.endswith("asx") else 0),
        (16, "add" if mnemonic.endswith("asx") else "sub", 0 if mnemonic.endswith("asx") else 16),
    ) if mnemonic.endswith(("asx", "sax")) else (
        (0, "add" if "add" in mnemonic else "sub", 0),
        (16, "add" if "add" in mnemonic else "sub", 16),
    )
    for destination_shift, operation, right_shift in lane_operations:
        left_lane = (left >> destination_shift) & 0xFFFF
        right_lane = (right >> right_shift) & 0xFFFF
        if mnemonic.startswith("s"):
            result = signed(left_lane, 16) + (
                signed(right_lane, 16) if operation == "add" else -signed(right_lane, 16)
            )
            passed = result >= 0
        elif operation == "add":
            passed = left_lane + right_lane > 0xFFFF
        else:
            passed = left_lane >= right_lane
        pair = 0b11 if passed else 0
        ge |= pair << (0 if destination_shift == 0 else 2)
    return mproj_cpsr_with_ge(initial_cpsr, ge)


def _project_arm32_sel_unit(
    *,
    unit: Any,
    initial_cpsr: int,
    initial_gprs: tuple[int, ...],
) -> tuple[int, int] | None:
    """Evaluate one unconditional SEL whose inputs and GE bits are live-ins."""

    effects = tuple(
        item
        for item in unit.normalized_effects
        if item.get("side") == "arm32_source"
    )
    matches = tuple(
        (index, effect)
        for index, effect in enumerate(effects)
        if str(effect.get("mnemonic", "")).lower() == "sel"
    )
    if len(matches) != 1:
        return None
    effect_index, effect = matches[0]
    if str(effect.get("condition", "al")).lower() not in {"", "al"}:
        return None
    operands = tuple(effect.get("operands") or ())
    if len(operands) != 3 or any(
        not isinstance(item, Mapping)
        or item.get("type") != "register"
        or item.get("shift")
        or int(item.get("shift_type") or 0)
        or item.get("shift_value") is not None
        or item.get("shift_register") is not None
        for item in operands
    ):
        return None
    indexes = tuple(
        _arm_gpr_index(str(item.get("name", ""))) for item in operands
    )
    if any(index is None or index >= len(initial_gprs) for index in indexes):
        return None
    destination, left_index, right_index = (int(index) for index in indexes)
    input_names = {
        str(operands[1].get("name", "")).lower(),
        str(operands[2].get("name", "")).lower(),
    }
    for earlier in effects[:effect_index]:
        flow = earlier.get("control_flow") or {}
        if flow and str(flow.get("kind", "fallthrough")) != "fallthrough":
            return None
        writes = {
            str(item).lower() for item in earlier.get("register_writes", ())
        }
        if writes & input_names or "cpsr" in writes:
            return None
    left = int(initial_gprs[left_index]) & 0xFFFF_FFFF
    right = int(initial_gprs[right_index]) & 0xFFFF_FFFF
    ge = (int(initial_cpsr) >> 16) & 0xF
    result = 0
    for lane in range(4):
        source = left if ge & (1 << lane) else right
        result |= ((source >> (lane * 8)) & 0xFF) << (lane * 8)
    return destination, result


def _arm_gpr_index(name: str) -> int | None:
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
        return index if 0 <= index <= 14 else None
    return None

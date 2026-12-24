"""Integer templates for the FASTPATH static recompiler.

This module lowers instruction-local A32 and Thumb integer operations to the
frozen SR AArch64 register convention.  Decoding is deliberately repeated
from the exact census bytes: form keys select a generator family, but never
stand in for value-bearing instruction fields.
"""

from __future__ import annotations

import re

import threading
from dataclasses import dataclass
from types import SimpleNamespace
from typing import Any

from capstone import CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN, CS_MODE_THUMB, Cs, CsError
from capstone import arm_const

from .sr_decode import Imm, Reg, UnsupportedEncoding
from .sr_template_core import (
    TemplateContext,
    TemplateInstance,
    TemplateRegistry,
    TemplateResult,
    emit_template_error,
    emit_unsupported_trap,
    wrap_condition_csel,
    wrap_condition_skip,
)


_CONDITION_NAMES = (
    "eq", "ne", "cs", "cc", "mi", "pl", "vs", "vc",
    "hi", "ls", "ge", "lt", "gt", "le", "al", "nv",
)
_CONDITION_BY_CAPSTONE = {
    int(getattr(arm_const, "ARM_CC_EQ")): "eq",
    int(getattr(arm_const, "ARM_CC_NE")): "ne",
    int(getattr(arm_const, "ARM_CC_HS")): "cs",
    int(getattr(arm_const, "ARM_CC_LO")): "cc",
    int(getattr(arm_const, "ARM_CC_MI")): "mi",
    int(getattr(arm_const, "ARM_CC_PL")): "pl",
    int(getattr(arm_const, "ARM_CC_VS")): "vs",
    int(getattr(arm_const, "ARM_CC_VC")): "vc",
    int(getattr(arm_const, "ARM_CC_HI")): "hi",
    int(getattr(arm_const, "ARM_CC_LS")): "ls",
    int(getattr(arm_const, "ARM_CC_GE")): "ge",
    int(getattr(arm_const, "ARM_CC_LT")): "lt",
    int(getattr(arm_const, "ARM_CC_GT")): "gt",
    int(getattr(arm_const, "ARM_CC_LE")): "le",
}
_CONDITION_SUFFIXES = {
    int(getattr(arm_const, "ARM_CC_EQ")): ("eq",),
    int(getattr(arm_const, "ARM_CC_NE")): ("ne",),
    int(getattr(arm_const, "ARM_CC_HS")): ("hs", "cs"),
    int(getattr(arm_const, "ARM_CC_LO")): ("lo", "cc"),
    int(getattr(arm_const, "ARM_CC_MI")): ("mi",),
    int(getattr(arm_const, "ARM_CC_PL")): ("pl",),
    int(getattr(arm_const, "ARM_CC_VS")): ("vs",),
    int(getattr(arm_const, "ARM_CC_VC")): ("vc",),
    int(getattr(arm_const, "ARM_CC_HI")): ("hi",),
    int(getattr(arm_const, "ARM_CC_LS")): ("ls",),
    int(getattr(arm_const, "ARM_CC_GE")): ("ge",),
    int(getattr(arm_const, "ARM_CC_LT")): ("lt",),
    int(getattr(arm_const, "ARM_CC_GT")): ("gt",),
    int(getattr(arm_const, "ARM_CC_LE")): ("le",),
}
_GUEST_REGISTER_ALIASES = {
    "sb": "r9", "sl": "r10", "fp": "r11", "ip": "r12",
    "sp": "r13", "lr": "r14", "pc": "r15",
}

_ARITHMETIC = frozenset({"add", "adc", "sub", "sbc", "rsb", "rsc", "cmp", "cmn"})
# Capstone's Thumb names for ADR and the plain 12-bit immediate ADD and SUB.
_PLAIN_IMMEDIATE = frozenset({"adr", "addw", "subw"})
_LOGICAL = frozenset({"and", "eor", "orr", "orn", "bic", "mov", "mvn", "tst", "teq"})
_SHIFT_ALIASES = frozenset({"lsl", "lsr", "asr", "ror", "rrx"})
_MOV_HALF = frozenset({"movw", "movt"})
_BITFIELD = frozenset({"ubfx", "sbfx", "bfi", "bfc"})
_REVERSE = frozenset({"clz", "rev", "rev16", "revsh", "rbit"})
_EXTEND = frozenset({
    "uxtb", "uxth", "uxtb16", "sxtb", "sxth",
    "uxtab", "uxtah", "sxtab", "sxtah",
})
_MULTIPLY = frozenset({
    "mul", "mla", "mls", "umull", "smull", "umlal", "smlal",
    "smlabb", "smlabt", "smlatb", "smlatt",
    "smulbb", "smulbt", "smultb", "smultt", "smmul", "smmla",
})
_DIVIDE = frozenset({"sdiv", "udiv"})
INTEGER_MNEMONICS = tuple(sorted(
    _ARITHMETIC | _PLAIN_IMMEDIATE | _LOGICAL | _SHIFT_ALIASES | _MOV_HALF | _BITFIELD |
    _REVERSE | _EXTEND | _MULTIPLY | _DIVIDE
))


@dataclass(frozen=True, slots=True)
class _Decoded:
    instruction: Any
    mnemonic: str
    condition: str | None


_DECODER_LOCAL = threading.local()


def _decoder(thumb: bool) -> Cs:
    """Return an ISA decoder owned by the calling thread.

    Capstone handles and the instruction-detail objects they produce are not a
    cross-thread replay boundary.  Qualification shards decode concurrently,
    and a process-global cached handle allowed one shard's ``disasm`` call to
    disturb another shard while it was still consuming operand details.
    """

    decoders = getattr(_DECODER_LOCAL, "decoders", None)
    if decoders is None:
        decoders = {}
        _DECODER_LOCAL.decoders = decoders
    cached = decoders.get(thumb)
    if cached is not None:
        return cached
    decoder = Cs(
        CS_ARCH_ARM,
        (CS_MODE_THUMB if thumb else CS_MODE_ARM) | CS_MODE_LITTLE_ENDIAN,
    )
    decoder.detail = True
    decoders[thumb] = decoder
    return decoder


def register_integer_generators(registry: TemplateRegistry) -> None:
    """Register the currently implemented SR-A5 integer families."""

    for mnemonic in INTEGER_MNEMONICS:
        registry.register(mnemonic, emit_integer)


def integer_template_registry() -> TemplateRegistry:
    registry = TemplateRegistry()
    register_integer_generators(registry)
    return registry


def emit_integer(instance: TemplateInstance, context: TemplateContext) -> TemplateResult:
    """Lower one supported integer instance, trapping every unsupported shape."""

    family = str(instance.form_key.get("base_mnemonic", "")).lower()
    if instance.isa in {"A32", "T32"} and family in _MOV_HALF:
        try:
            decoded = context.decode(instance)
        except UnsupportedEncoding:
            return emit_unsupported_trap(instance, context)
        if (decoded.mnemonic != family or decoded.unpredictable is not None
                or len(decoded.operands) != 2):
            return emit_unsupported_trap(instance, context)
        dest, immediate = decoded.operands
        if not isinstance(dest, Reg) or not isinstance(immediate, Imm) or dest.n == 15:
            return emit_unsupported_trap(instance, context)
        mapped = context.contract["register_map"]["guest_core"].get(f"r{dest.n}")
        if mapped is None:
            return emit_unsupported_trap(instance, context)
        return _mov_half(family, decoded.cond, mapped, immediate.value)
    if family in _PLAIN_IMMEDIATE:
        return _emit_plain_immediate(instance, context)

    decoded = _decode(instance, context)
    if decoded is None or decoded.mnemonic != family:
        return emit_unsupported_trap(instance, context)
    try:
        if decoded.mnemonic in _ARITHMETIC:
            result = _emit_arithmetic(decoded, instance, context)
        elif decoded.mnemonic in _LOGICAL:
            result = _emit_logical(decoded, instance, context)
        elif decoded.mnemonic in _SHIFT_ALIASES:
            result = _emit_shift_alias(decoded, instance, context)
        elif decoded.mnemonic in _MOV_HALF:
            result = _emit_mov_half(decoded, context)
        elif decoded.mnemonic in _BITFIELD:
            result = _emit_bitfield(decoded, instance, context)
        elif decoded.mnemonic in _REVERSE:
            result = _emit_reverse(decoded, instance, context)
        elif decoded.mnemonic in _EXTEND:
            result = _emit_extend(decoded, instance, context)
        elif decoded.mnemonic in _MULTIPLY:
            result = _emit_multiply(decoded, instance, context)
        elif decoded.mnemonic in _DIVIDE:
            result = _emit_divide(decoded, instance, context)
        else:
            return emit_unsupported_trap(instance, context)
    except (AttributeError, IndexError, KeyError, TypeError, ValueError, CsError) as error:
        return emit_template_error(instance, context, error)
    return result if result is not None else emit_unsupported_trap(instance, context)


def _decode(instance: TemplateInstance, context: TemplateContext) -> _Decoded | None:
    if instance.isa not in {"A32", "T16", "T32"}:
        return None
    thumb = instance.isa != "A32"
    code = instance.encoding
    address = context.guest_pc
    if thumb and instance.it_cond is not None:
        try:
            condition = _CONDITION_NAMES.index(instance.it_cond)
        except ValueError:
            return None
        prefix = (0xBF00 | (condition << 4) | 0x8).to_bytes(2, "little")
        code = prefix + code
        address -= 2
    decoder = _decoder(thumb)
    decoded = list(decoder.disasm(code, address))
    if len(decoded) != (2 if thumb and instance.it_cond is not None else 1):
        return None
    instruction = decoded[-1]
    if int(instruction.size) != len(instance.encoding):
        return None
    condition = instance.it_cond
    if condition is None:
        condition = _CONDITION_BY_CAPSTONE.get(int(instruction.cc))
    decoder_name = decoder.insn_name(instruction.id).lower()
    stem = str(instruction.mnemonic).lower().split(".", 1)[0]
    for suffix in _CONDITION_SUFFIXES.get(int(instruction.cc), ()):
        if stem.endswith(suffix):
            stem = stem[:-len(suffix)]
            break
    if bool(instruction.update_flags) and stem.endswith("s") and decoder_name == stem[:-1]:
        stem = stem[:-1]
    return _Decoded(instruction, stem, condition)


def _updates_flags(decoded: _Decoded, instance: TemplateInstance) -> bool:
    """Return the architectural flag-write bit for the supported integer form.

    Capstone 5 reports ``update_flags`` for some A32 carry-consuming
    instructions even when their encoded S bit is clear (notably ADC).  Every
    A32 family that calls this helper encodes S in bit 20, so the exact source
    word is the authority.  T32 has the same S bit and the same ADC and SBC
    defect.  T16 flag behavior remains decoder-derived because compact encodings
    and IT context jointly determine it.
    """

    if instance.isa == "A32":
        if len(instance.encoding) != 4:
            raise ValueError("A32 integer instruction must be exactly four bytes")
        word = int.from_bytes(instance.encoding, "little")
        return bool(word & (1 << 20))
    if instance.isa == "T32":
        return bool(instance.encoding[0] & (1 << 4))
    return bool(decoded.instruction.update_flags)


def _emit_arithmetic(
    decoded: _Decoded,
    instance: TemplateInstance,
    context: TemplateContext,
) -> TemplateResult | None:
    instruction = decoded.instruction
    operands = _data_operands(instruction, instance)
    comparison = decoded.mnemonic in {"cmp", "cmn"}
    if comparison:
        if len(operands) != 2:
            return None
        destination = None
        left_operand, right_operand = operands
    else:
        if len(operands) == 2:
            destination_operand, right_operand = operands
            left_operand = destination_operand
        elif len(operands) == 3:
            destination_operand, left_operand, right_operand = operands
        else:
            return None
        destination = _destination_register(instruction, destination_operand, context)
        if destination is None:
            return None

    left_lines, left = _plain_operand(
        instruction, left_operand, context, "w6", isa=instance.isa
    )
    if left is None:
        return None
    shifted = _operand2(instruction, right_operand, instance, context)
    if shifted is None:
        return None

    set_flags = comparison or _updates_flags(decoded, instance)
    reads_carry = decoded.mnemonic in {"adc", "sbc", "rsc"}
    lines: list[str] = ["mrs x14, nzcv", *left_lines, *shifted.lines]
    if reads_carry:
        lines.append("msr nzcv, x14")

    operation = {
        "add": "adds" if set_flags else "add",
        "cmn": "adds",
        "adc": "adcs" if set_flags else "adc",
        "sub": "subs" if set_flags else "sub",
        "cmp": "subs",
        "sbc": "sbcs" if set_flags else "sbc",
        "rsb": "subs" if set_flags else "sub",
        "rsc": "sbcs" if set_flags else "sbc",
    }[decoded.mnemonic]
    left, right = (
        (shifted.value, left)
        if decoded.mnemonic in {"rsb", "rsc"}
        else (left, shifted.value)
    )
    output = "wzr" if comparison else "w4"
    lines.append(f"{operation} {output}, {left}, {right}")
    if not set_flags:
        lines.append("msr nzcv, x14")

    result = TemplateResult(
        lines=tuple(lines),
        reads=frozenset(_read_names(instruction) | ({"nzcv"} if reads_carry else set())),
        writes=frozenset({"nzcv"} if set_flags else ({destination} if destination else set())),
    )
    if comparison:
        return wrap_condition_skip(result, decoded.condition, context)
    assert destination is not None
    if set_flags:
        result = TemplateResult(
            lines=(*result.lines, f"mov {destination}, w4"),
            reads=result.reads,
            writes=result.writes | {destination},
        )
        return wrap_condition_skip(result, decoded.condition, context)
    return wrap_condition_csel(
        result, decoded.condition, destination=destination, computed="w4"
    )


def _emit_logical(
    decoded: _Decoded,
    instance: TemplateInstance,
    context: TemplateContext,
) -> TemplateResult | None:
    instruction = decoded.instruction
    operands = _data_operands(instruction, instance)
    test = decoded.mnemonic in {"tst", "teq"}
    unary = decoded.mnemonic in {"mov", "mvn"}
    if test:
        if len(operands) != 2:
            return None
        destination = None
        left_operand, right_operand = operands
    elif unary:
        if len(operands) != 2:
            return None
        destination_operand, right_operand = operands
        left_operand = None
        destination = _destination_register(instruction, destination_operand, context)
        if destination is None:
            return None
    else:
        if len(operands) == 2:
            destination_operand, right_operand = operands
            left_operand = destination_operand
        elif len(operands) == 3:
            destination_operand, left_operand, right_operand = operands
        else:
            return None
        destination = _destination_register(instruction, destination_operand, context)
        if destination is None:
            return None

    left_lines: tuple[str, ...] = ()
    left: str | None = None
    if left_operand is not None:
        left_lines, left = _plain_operand(
            instruction, left_operand, context, "w6", isa=instance.isa
        )
        if left is None:
            return None
    shifted = _operand2(instruction, right_operand, instance, context)
    if shifted is None:
        return None
    operation = {
        "and": "and", "tst": "and", "eor": "eor", "teq": "eor",
        "orr": "orr", "orn": "orn", "bic": "bic", "mov": "mov", "mvn": "mvn",
    }[decoded.mnemonic]
    if unary:
        calculate = f"{operation} w4, {shifted.value}"
    else:
        calculate = f"{operation} w4, {left}, {shifted.value}"

    set_flags = test or _updates_flags(decoded, instance)
    lines: list[str] = ["mrs x14, nzcv", *left_lines, *shifted.lines, calculate]
    if set_flags:
        lines = _logical_flag_lines(lines, shifted.carry, "w4", context)
    else:
        lines.append("msr nzcv, x14")

    result = TemplateResult(
        lines=tuple(lines),
        reads=frozenset(_read_names(instruction) | ({"nzcv"} if set_flags else set())),
        writes=frozenset({"nzcv"} if set_flags else ()),
    )
    if test:
        return wrap_condition_skip(result, decoded.condition, context)
    assert destination is not None
    if set_flags:
        result = TemplateResult(
            lines=(*result.lines, f"mov {destination}, w4"),
            reads=result.reads,
            writes=result.writes | {destination},
        )
        return wrap_condition_skip(result, decoded.condition, context)
    return wrap_condition_csel(
        result, decoded.condition, destination=destination, computed="w4"
    )


def _emit_shift_alias(
    decoded: _Decoded,
    instance: TemplateInstance,
    context: TemplateContext,
) -> TemplateResult | None:
    instruction = decoded.instruction
    operands = list(instruction.operands)
    if len(operands) not in {2, 3}:
        return None
    destination = _destination_register(instruction, operands[0], context)
    if destination is None:
        return None
    source = operands[1]
    if len(operands) == 3:
        amount = operands[2]
    elif decoded.mnemonic == "rrx":
        amount = None
    elif instance.isa == "T16" and _is_register(operands[1]):
        # Compact Thumb register shifts are encoded as ``Rd = Rd shift Rs``.
        source = operands[0]
        amount = operands[1]
    else:
        # A32 aliases carry their shift in the source operand detail.
        amount = None

    source_lines, source_register = _plain_operand(
        instruction, source, context, "w6", isa=instance.isa
    )
    if source_register is None:
        return None
    shift_kind = decoded.mnemonic
    shift_amount: int | str | None
    if amount is None:
        shift_amount = None
    elif _is_immediate(amount):
        shift_amount = int(amount.imm)
    elif _is_register(amount):
        amount_lines, amount_register = _plain_operand(
            instruction, amount, context, "w7", isa=instance.isa
        )
        if amount_register is None:
            return None
        source_lines = (*source_lines, *amount_lines)
        shift_amount = amount_register
    else:
        return None
    if amount is None and decoded.mnemonic != "rrx":
        shift_type = int(getattr(source.shift, "type", 0))
        shift_kind = _shift_name(shift_type) or decoded.mnemonic
        shift_amount = int(getattr(source.shift, "value", 0))

    shifted = _shift_value(
        source_register, shift_kind, shift_amount, context, result="w4"
    )
    if shifted is None:
        return None
    set_flags = _updates_flags(decoded, instance)
    lines = ["mrs x14, nzcv", *source_lines, *shifted.lines]
    if set_flags:
        lines = _logical_flag_lines(lines, shifted.carry, "w4", context)
    else:
        lines.append("msr nzcv, x14")
    result = TemplateResult(
        lines=tuple(lines),
        reads=frozenset(_read_names(instruction) | ({"nzcv"} if set_flags else set())),
        writes=frozenset({"nzcv"} if set_flags else ()),
    )
    if set_flags:
        result = TemplateResult(
            lines=(*result.lines, f"mov {destination}, w4"),
            reads=result.reads,
            writes=result.writes | {destination},
        )
        return wrap_condition_skip(result, decoded.condition, context)
    return wrap_condition_csel(
        result, decoded.condition, destination=destination, computed="w4"
    )


def _emit_mov_half(decoded: _Decoded, context: TemplateContext) -> TemplateResult | None:
    instruction = decoded.instruction
    operands = list(instruction.operands)
    if len(operands) != 2 or not _is_immediate(operands[1]):
        return None
    destination = _destination_register(instruction, operands[0], context)
    if destination is None:
        return None
    return _mov_half(decoded.mnemonic, decoded.condition, destination, int(operands[1].imm))


def _mov_half(mnemonic, condition, destination, immediate):
    immediate &= 0xffff
    if mnemonic == "movw":
        lines = (f"movz w4, #{immediate}",)
    else:
        if condition in (None, "al"):
            return TemplateResult(
                lines=(f"movk {destination}, #{immediate}, lsl #16",),
                reads=frozenset({destination}), writes=frozenset({destination}),
            )
        lines = (f"mov w4, {destination}", f"movk w4, #{immediate}, lsl #16")
    result = TemplateResult(
        lines=lines,
        reads=frozenset({destination} if mnemonic == "movt" else ()),
    )
    return wrap_condition_csel(result, condition, destination=destination, computed="w4")


def _emit_plain_immediate(instance: TemplateInstance, context: TemplateContext) -> TemplateResult:
    try:
        decoded = context.decode(instance)
    except UnsupportedEncoding:
        return emit_unsupported_trap(instance, context)
    if (instance.isa == "A32" or decoded.mnemonic not in {"add", "sub"} or decoded.setflags
            or decoded.variant not in {"adr", "plain-imm"} or decoded.unpredictable is not None):
        return emit_unsupported_trap(instance, context)
    destination, source, immediate = decoded.operands
    registers = context.contract["register_map"]["guest_core"]
    mapped = registers.get(f"r{destination.n}")
    if mapped is None or destination.n == 15:
        return emit_unsupported_trap(instance, context)
    if source.n == 15:
        # ADR reads the PC rounded down to a word.
        offset = immediate.value if decoded.mnemonic == "add" else -immediate.value
        lines = _load_u32("w4", (((context.guest_pc + 4) & ~3) + offset) & 0xFFFF_FFFF)
        reads = frozenset()
    else:
        value = str(registers[f"r{source.n}"])
        lines = (f"{decoded.mnemonic} w4, {value}, #{immediate.value}",)
        reads = frozenset({value})
    return wrap_condition_csel(TemplateResult(lines=lines, reads=reads), decoded.cond,
                               destination=mapped, computed="w4")


def _emit_divide(
    decoded: _Decoded,
    instance: TemplateInstance,
    context: TemplateContext,
) -> TemplateResult | None:
    # Division by zero gives 0 and INT_MIN / -1 gives INT_MIN on both sides.
    instruction = decoded.instruction
    operands = list(instruction.operands)
    if len(operands) != 3:
        return None
    destination = _destination_register(instruction, operands[0], context)
    sources = _materialize_sources(instruction, operands[1:], instance, context)
    if destination is None or sources is None:
        return None
    source_lines, registers = sources
    result = TemplateResult(
        lines=(*source_lines, f"{decoded.mnemonic} w4, {registers[0]}, {registers[1]}"),
        reads=frozenset(_read_names(instruction)),
    )
    return wrap_condition_csel(
        result, decoded.condition, destination=destination, computed="w4"
    )


def _emit_bitfield(
    decoded: _Decoded,
    instance: TemplateInstance,
    context: TemplateContext,
) -> TemplateResult | None:
    instruction = decoded.instruction
    operands = list(instruction.operands)
    expected = 3 if decoded.mnemonic == "bfc" else 4
    if len(operands) != expected:
        return None
    destination = _destination_register(instruction, operands[0], context)
    if destination is None:
        return None
    if decoded.mnemonic == "bfc":
        source = None
        lsb_operand, width_operand = operands[1:]
    else:
        source_lines, source = _plain_operand(
            instruction, operands[1], context, "w6", isa=instance.isa
        )
        if source is None:
            return None
        lsb_operand, width_operand = operands[2:]
    if not _is_immediate(lsb_operand) or not _is_immediate(width_operand):
        return None
    lsb, width = int(lsb_operand.imm), int(width_operand.imm)
    if not 0 <= lsb < 32 or not 1 <= width <= 32 - lsb:
        return None
    lines: list[str] = []
    if decoded.mnemonic in {"bfi", "bfc"}:
        lines.append(f"mov w4, {destination}")
        if decoded.mnemonic == "bfi":
            lines.extend(source_lines)
            lines.append(f"bfi w4, {source}, #{lsb}, #{width}")
        else:
            lines.append(f"bfc w4, #{lsb}, #{width}")
    else:
        lines.extend(source_lines)
        lines.append(f"{decoded.mnemonic} w4, {source}, #{lsb}, #{width}")
    result = TemplateResult(lines=tuple(lines), reads=frozenset(_read_names(instruction)))
    return wrap_condition_csel(
        result, decoded.condition, destination=destination, computed="w4"
    )


def _emit_reverse(
    decoded: _Decoded,
    instance: TemplateInstance,
    context: TemplateContext,
) -> TemplateResult | None:
    instruction = decoded.instruction
    operands = list(instruction.operands)
    if len(operands) != 2:
        return None
    destination = _destination_register(instruction, operands[0], context)
    source_lines, source = _plain_operand(
        instruction, operands[1], context, "w6", isa=instance.isa
    )
    if destination is None or source is None:
        return None
    if decoded.mnemonic == "revsh":
        operation = (f"rev16 w4, {source}", "sxth w4, w4")
    else:
        operation = (f"{decoded.mnemonic} w4, {source}",)
    result = TemplateResult(
        lines=(*source_lines, *operation), reads=frozenset(_read_names(instruction))
    )
    return wrap_condition_csel(
        result, decoded.condition, destination=destination, computed="w4"
    )


def _emit_extend(
    decoded: _Decoded,
    instance: TemplateInstance,
    context: TemplateContext,
) -> TemplateResult | None:
    instruction = decoded.instruction
    operands = list(instruction.operands)
    accumulate = decoded.mnemonic in {"uxtab", "uxtah", "sxtab", "sxtah"}
    if len(operands) != (3 if accumulate else 2):
        return None
    destination = _destination_register(instruction, operands[0], context)
    if destination is None:
        return None
    if accumulate:
        add_lines, addend = _plain_operand(
            instruction, operands[1], context, "w7", isa=instance.isa
        )
        source_operand = operands[2]
    else:
        add_lines, addend = (), None
        source_operand = operands[1]
    source_lines, source = _plain_operand(
        instruction, source_operand, context, "w6", isa=instance.isa
    )
    if source is None or (accumulate and addend is None):
        return None
    rotate = 0
    shift_type = int(getattr(source_operand.shift, "type", 0))
    if shift_type:
        if _shift_name(shift_type) != "ror":
            return None
        rotate = int(getattr(source_operand.shift, "value", 0))
        if rotate not in {8, 16, 24}:
            return None
    lines = ["mrs x14, nzcv", *add_lines, *source_lines]
    if rotate:
        lines.append(f"ror w6, {source}, #{rotate}")
        source = "w6"
    operation = {
        "uxtb": "uxtb", "uxth": "uxth", "sxtb": "sxtb", "sxth": "sxth",
        "uxtab": "uxtb", "uxtah": "uxth", "sxtab": "sxtb", "sxtah": "sxth",
    }.get(decoded.mnemonic)
    if decoded.mnemonic == "uxtb16":
        lines.append(f"and w4, {source}, #0x00ff00ff")
    elif operation is not None:
        lines.append(f"{operation} w4, {source}")
        if accumulate:
            lines.append(f"add w4, {addend}, w4")
    else:
        return None
    lines.append("msr nzcv, x14")
    result = TemplateResult(lines=tuple(lines), reads=frozenset(_read_names(instruction)))
    return wrap_condition_csel(
        result, decoded.condition, destination=destination, computed="w4"
    )


def _emit_multiply(
    decoded: _Decoded,
    instance: TemplateInstance,
    context: TemplateContext,
) -> TemplateResult | None:
    instruction = decoded.instruction
    operands = list(instruction.operands)
    mnemonic = decoded.mnemonic
    if mnemonic in {"mul", "mla", "mls"}:
        expected = {"mul": 3, "mla": 4, "mls": 4}[mnemonic]
        if len(operands) != expected:
            return None
        destination = _destination_register(instruction, operands[0], context)
        if destination is None:
            return None
        sources = _materialize_sources(instruction, operands[1:], instance, context)
        if sources is None:
            return None
        source_lines, registers = sources
        if mnemonic == "mul":
            calculate = f"mul w4, {registers[0]}, {registers[1]}"
        elif mnemonic == "mla":
            calculate = f"madd w4, {registers[0]}, {registers[1]}, {registers[2]}"
        else:
            calculate = f"msub w4, {registers[0]}, {registers[1]}, {registers[2]}"
        set_flags = _updates_flags(decoded, instance)
        lines = ["mrs x14, nzcv", *source_lines, calculate]
        if set_flags:
            lines = _multiply_flag_lines(lines, "w4", context)
        else:
            lines.append("msr nzcv, x14")
        result = TemplateResult(lines=tuple(lines), reads=frozenset(_read_names(instruction)))
        if set_flags:
            result = TemplateResult(
                lines=(*result.lines, f"mov {destination}, w4"),
                reads=result.reads,
                writes=frozenset({destination, "nzcv"}),
            )
            return wrap_condition_skip(result, decoded.condition, context)
        return wrap_condition_csel(
            result, decoded.condition, destination=destination, computed="w4"
        )

    if mnemonic in {"umull", "smull", "umlal", "smlal"}:
        if len(operands) != 4:
            return None
        low = _destination_register(instruction, operands[0], context)
        high = _destination_register(instruction, operands[1], context)
        if low is None or high is None or low == high:
            return None
        sources = _materialize_sources(instruction, operands[2:], instance, context)
        if sources is None:
            return None
        source_lines, registers = sources
        signed = mnemonic.startswith("s")
        accumulate = mnemonic.endswith("lal")
        lines = ["mrs x14, nzcv", *source_lines]
        if accumulate:
            lines.extend((f"mov w4, {low}", f"mov w5, {high}", "orr x4, x4, x5, lsl #32"))
            lines.append(
                f"{'smull' if signed else 'umull'} x6, {registers[0]}, {registers[1]}"
            )
            lines.append("add x4, x4, x6")
        else:
            lines.append(
                f"{'smull' if signed else 'umull'} x4, {registers[0]}, {registers[1]}"
            )
        set_flags = _updates_flags(decoded, instance)
        if set_flags:
            lines = _multiply_flag_lines(lines, "x4", context)
        else:
            lines.append("msr nzcv, x14")
        lines.extend((f"mov {low}, w4", "lsr x5, x4, #32", f"mov {high}, w5"))
        result = TemplateResult(
            lines=tuple(lines), reads=frozenset(_read_names(instruction)),
            writes=frozenset({low, high} | ({"nzcv"} if set_flags else set())),
        )
        return wrap_condition_skip(result, decoded.condition, context)

    if mnemonic.startswith("smul") and len(mnemonic) == 6:
        if len(operands) != 3:
            return None
        destination = _destination_register(instruction, operands[0], context)
        sources = _materialize_sources(instruction, operands[1:], instance, context)
        if destination is None or sources is None:
            return None
        source_lines, registers = sources
        first, second = mnemonic[-2:]
        lines = ["mrs x14, nzcv", *source_lines]
        lines.extend(_signed_halfword_lines(registers[0], "w5", first))
        lines.extend(_signed_halfword_lines(registers[1], "w6", second))
        lines.extend(("mul w4, w5, w6", "msr nzcv, x14"))
        result = TemplateResult(lines=tuple(lines), reads=frozenset(_read_names(instruction)))
        return wrap_condition_csel(
            result, decoded.condition, destination=destination, computed="w4"
        )

    if mnemonic.startswith("smla") and len(mnemonic) == 6:
        if len(operands) != 4:
            return None
        destination = _destination_register(instruction, operands[0], context)
        sources = _materialize_sources(instruction, operands[1:], instance, context)
        if destination is None or sources is None:
            return None
        source_lines, registers = sources
        first, second = mnemonic[-2:]
        # The exact 64-bit sum differs from its sign-extended low word only
        # on 32-bit signed overflow, which sets sticky Q. No flag is written.
        done = f".Lsr_q_ok_{context.instance_id:08x}_{context.guest_pc:08x}"
        lines = [*source_lines]
        lines.extend(_signed_halfword_lines(registers[0], "w5", first))
        lines.extend(_signed_halfword_lines(registers[1], "w6", second))
        lines.extend((
            "smull x4, w5, w6",
            f"sxtw x5, {registers[2]}",
            "add x4, x4, x5",
            "sub x5, x4, w4, sxtw",
            f"cbz x5, {done}",
            "ldr w6, [x15, #4]",
            "orr w6, w6, #1",
            "str w6, [x15, #4]",
            f"{done}:",
            f"mov {destination}, w4",
        ))
        result = TemplateResult(
            lines=tuple(lines), reads=frozenset(_read_names(instruction)),
            writes=frozenset({destination}),
        )
        return wrap_condition_skip(result, decoded.condition, context)

    if mnemonic in {"smmul", "smmla"}:
        expected = 3 if mnemonic == "smmul" else 4
        if len(operands) != expected:
            return None
        destination = _destination_register(instruction, operands[0], context)
        sources = _materialize_sources(instruction, operands[1:], instance, context)
        if destination is None or sources is None:
            return None
        source_lines, registers = sources
        lines = ["mrs x14, nzcv", *source_lines]
        if mnemonic == "smmul":
            lines.append(f"smull x4, {registers[0]}, {registers[1]}")
        else:
            lines.extend((
                f"sxtw x4, {registers[2]}",
                "lsl x4, x4, #32",
                f"smaddl x4, {registers[0]}, {registers[1]}, x4",
            ))
        lines.extend(("lsr x4, x4, #32", "msr nzcv, x14"))
        result = TemplateResult(lines=tuple(lines), reads=frozenset(_read_names(instruction)))
        return wrap_condition_csel(
            result, decoded.condition, destination=destination, computed="w4"
        )
    return None


def _materialize_sources(
    instruction: Any,
    operands: list[Any],
    instance: TemplateInstance,
    context: TemplateContext,
) -> tuple[tuple[str, ...], tuple[str, ...]] | None:
    scratch = ("w5", "w6", "w7", "w8")
    lines: list[str] = []
    registers: list[str] = []
    if len(operands) > len(scratch):
        return None
    for index, operand in enumerate(operands):
        temporary = scratch[index]
        operand_lines, register = _plain_operand(
            instruction, operand, context, temporary, isa=instance.isa
        )
        if register is None:
            return None
        lines.extend(operand_lines)
        registers.append(register)
    return tuple(lines), tuple(registers)


def _signed_halfword_lines(source: str, destination: str, half: str) -> tuple[str, ...]:
    if half == "b":
        return (f"sxth {destination}, {source}",)
    if half == "t":
        return (f"asr {destination}, {source}, #16",)
    raise ValueError("invalid signed halfword selector")


def _carry_overflow_dead(context: TemplateContext) -> bool:
    return not context.guest_nzcv_live & 0b0011


def _without_unused_flag_save(lines: list[str]) -> list[str]:
    """Drop the leading NZCV save once nothing else names x14."""
    if lines[:1] == ["mrs x14, nzcv"] and not any(
            re.search(r"\b[wx]14\b", line) for line in lines[1:]):
        return lines[1:]
    return lines


def _logical_flag_lines(lines: list[str], carry: str, value: str,
                        context: TemplateContext) -> list[str]:
    """N and Z from the result; C and V merged only while live."""
    if _carry_overflow_dead(context):
        return _without_unused_flag_save([*lines, f"tst {value}, {value}"])
    return [*lines, *_rebuild_logical_flags(carry, value=value)]


def _multiply_flag_lines(lines: list[str], value: str,
                         context: TemplateContext) -> list[str]:
    if _carry_overflow_dead(context):
        return _without_unused_flag_save([*lines, f"tst {value}, {value}"])
    return [*lines, *_rebuild_multiply_flags(value)]


def _rebuild_multiply_flags(value: str) -> tuple[str, ...]:
    # x14 holds the entry NZCV; its bits 27:0 read as zero. BFXIL keeps the
    # new N and Z (bits 31:30) and restores C and V (bits 29:28).
    return (
        f"tst {value}, {value}",
        "mrs x13, nzcv",
        "bfxil x13, x14, #0, #30",
        "msr nzcv, x13",
    )


@dataclass(frozen=True, slots=True)
class _ShiftedOperand:
    lines: tuple[str, ...]
    value: str
    carry: str


def _operand2(
    instruction: Any,
    operand: Any,
    instance: TemplateInstance,
    context: TemplateContext,
) -> _ShiftedOperand | None:
    if _is_immediate(operand):
        value = int(operand.imm) & 0xFFFF_FFFF
        lines = _load_u32("w5", value)
        carry = "old"
        if _modified_immediate_updates_carry(instance):
            lines = (*lines, "lsr w12, w5, #31")
            carry = "w12"
        return _ShiftedOperand(lines, "w5", carry)
    if not _is_register(operand):
        return None
    source_lines, source = _plain_operand(
        instruction, operand, context, "w6", isa=instance.isa
    )
    if source is None:
        return None
    shift_type = int(getattr(operand.shift, "type", 0))
    if not shift_type:
        return _ShiftedOperand(source_lines, source, "old")
    kind = _shift_name(shift_type)
    if kind is None:
        return None
    amount_value = int(getattr(operand.shift, "value", 0))
    register_shift = shift_type in {
        int(getattr(arm_const, "ARM_SFT_ASR_REG")),
        int(getattr(arm_const, "ARM_SFT_LSL_REG")),
        int(getattr(arm_const, "ARM_SFT_LSR_REG")),
        int(getattr(arm_const, "ARM_SFT_ROR_REG")),
        int(getattr(arm_const, "ARM_SFT_RRX_REG")),
    }
    if register_shift:
        amount_name = instruction.reg_name(amount_value)
        amount_lines, amount = _guest_source(
            amount_name, context, "w7", isa=instance.isa
        )
        if amount is None:
            return None
        shifted = _shift_value(source, kind, amount, context)
        if shifted is None:
            return None
        return _ShiftedOperand(
            (*source_lines, *amount_lines, *shifted.lines), shifted.value, shifted.carry
        )
    shifted = _shift_value(source, kind, amount_value, context)
    if shifted is None:
        return None
    return _ShiftedOperand((*source_lines, *shifted.lines), shifted.value, shifted.carry)


def _shift_value(
    source: str,
    kind: str,
    amount: int | str | None,
    context: TemplateContext,
    *,
    result: str = "w5",
) -> _ShiftedOperand | None:
    if kind == "rrx":
        if amount not in {None, 0, 1}:
            return None
        return _ShiftedOperand(
            (
                "ubfx x12, x14, #29, #1",
                f"extr {result}, w12, {source}, #1",
                f"and w12, {source}, #1",
            ),
            result,
            "w12",
        )
    if kind not in {"lsl", "lsr", "asr", "ror"} or amount is None:
        return None
    if isinstance(amount, int):
        return _shift_immediate(source, kind, amount, result)
    return _shift_register(source, kind, amount, context, result)


def _shift_immediate(
    source: str, kind: str, amount: int, result: str
) -> _ShiftedOperand | None:
    if kind == "lsl" and amount == 0:
        return _ShiftedOperand((f"mov {result}, {source}",), result, "old")
    if kind == "lsl" and 1 <= amount <= 31:
        return _ShiftedOperand(
            (f"lsl {result}, {source}, #{amount}",
             f"ubfx w12, {source}, #{32 - amount}, #1"),
            result,
            "w12",
        )
    if kind in {"lsr", "asr"} and 1 <= amount <= 32:
        effective = min(amount, 31)
        operation = kind
        value_line = (
            f"mov {result}, wzr"
            if kind == "lsr" and amount == 32
            else f"{operation} {result}, {source}, #{effective}"
        )
        return _ShiftedOperand(
            (value_line, f"ubfx w12, {source}, #{amount - 1}, #1"),
            result,
            "w12",
        )
    if kind == "ror" and 1 <= amount <= 31:
        return _ShiftedOperand(
            (f"ror {result}, {source}, #{amount}", f"lsr w12, {result}, #31"),
            result,
            "w12",
        )
    return None


def _shift_register(
    source: str,
    kind: str,
    amount: str,
    context: TemplateContext,
    result: str,
) -> _ShiftedOperand:
    tag = f"{context.instance_id:08x}_{kind}"
    zero = f".Lsr_shift_zero_{tag}"
    done = f".Lsr_shift_done_{tag}"
    lines: list[str] = [
        "ubfx x12, x14, #29, #1",
        f"and w11, {amount}, #0xff",
        f"cbz w11, {zero}",
    ]
    if kind == "ror":
        lines.extend(
            (
                f"rorv {result}, {source}, w11",
                f"lsr w12, {result}, #31",
                f"b {done}",
            )
        )
    elif kind == "asr":
        large = f".Lsr_shift_large_{tag}"
        lines.extend(
            (
                "cmp w11, #32",
                f"b.hs {large}",
                f"asrv {result}, {source}, w11",
                "sub w12, w11, #1",
                f"lsrv w12, {source}, w12",
                "and w12, w12, #1",
                f"b {done}",
                f"{large}:",
                f"asr {result}, {source}, #31",
                f"lsr w12, {source}, #31",
                f"b {done}",
            )
        )
    else:
        equal = f".Lsr_shift_equal_{tag}"
        large = f".Lsr_shift_large_{tag}"
        operation = "lslv" if kind == "lsl" else "lsrv"
        lines.extend(
            (
                "cmp w11, #32",
                f"b.eq {equal}",
                f"b.hi {large}",
                f"{operation} {result}, {source}, w11",
                "mov w12, #32" if kind == "lsl" else "sub w12, w11, #1",
                "sub w12, w12, w11" if kind == "lsl" else f"lsrv w12, {source}, w12",
                f"lsrv w12, {source}, w12" if kind == "lsl" else "and w12, w12, #1",
                "and w12, w12, #1" if kind == "lsl" else f"b {done}",
                f"b {done}" if kind == "lsl" else f"{equal}:",
            )
        )
        if kind == "lsl":
            lines.extend((f"{equal}:", f"mov {result}, wzr", f"and w12, {source}, #1"))
        else:
            lines.extend((f"mov {result}, wzr", f"lsr w12, {source}, #31"))
        lines.extend((f"b {done}", f"{large}:", f"mov {result}, wzr", "mov w12, wzr", f"b {done}"))
    lines.extend((f"{zero}:", f"mov {result}, {source}", f"{done}:"))
    return _ShiftedOperand(tuple(lines), result, "w12")


def _rebuild_logical_flags(carry: str, *, value: str = "w4") -> tuple[str, ...]:
    # N and Z come from the result (TST clears C and V); x14 holds the entry
    # NZCV with bits 27:0 zero. An unchanged carry keeps C and V from x14;
    # a shifter carry keeps only V and inserts the 0/1 carry at bit 29.
    if carry == "old":
        return (
            f"tst {value}, {value}",
            "mrs x13, nzcv",
            "bfxil x13, x14, #0, #30",
            "msr nzcv, x13",
        )
    return (
        *(() if carry == "w12" else (f"mov w12, {carry}",)),
        f"tst {value}, {value}",
        "mrs x13, nzcv",
        "bfxil x13, x14, #0, #29",
        "orr x13, x13, x12, lsl #29",
        "msr nzcv, x13",
    )


def _plain_operand(
    instruction: Any,
    operand: Any,
    context: TemplateContext,
    scratch: str,
    *,
    isa: str,
) -> tuple[tuple[str, ...], str | None]:
    if _is_register(operand):
        return _guest_source(
            instruction.reg_name(operand.reg), context, scratch, isa=isa
        )
    if _is_immediate(operand):
        return _load_u32(scratch, int(operand.imm)), scratch
    return (), None


def _guest_source(
    name: str, context: TemplateContext, scratch: str, *, isa: str
) -> tuple[tuple[str, ...], str | None]:
    normalized = _GUEST_REGISTER_ALIASES.get(name.lower(), name.lower())
    if normalized == "r15":
        pc = context.guest_pc + (8 if isa == "A32" else 4)
        return _load_u32(scratch, pc), scratch
    mapped = context.contract["register_map"]["guest_core"].get(normalized)
    return ((), str(mapped)) if mapped is not None else ((), None)


def _destination_register(
    instruction: Any, operand: Any, context: TemplateContext
) -> str | None:
    if not _is_register(operand):
        return None
    normalized = _GUEST_REGISTER_ALIASES.get(
        instruction.reg_name(operand.reg).lower(), instruction.reg_name(operand.reg).lower()
    )
    if normalized == "r15":
        return None
    return context.contract["register_map"]["guest_core"].get(normalized)


def _load_u32(register: str, value: int) -> tuple[str, ...]:
    value &= 0xFFFF_FFFF
    return (
        f"movz {register}, #{value & 0xffff}",
        f"movk {register}, #{value >> 16}, lsl #16",
    )


def _data_operands(instruction: Any, instance: TemplateInstance) -> list[Any]:
    """The operands of a data-processing instruction.

    Capstone reports an A32 constant whose rotation is not the smallest one
    (as Mono's compiler writes them) as two immediates, value and rotation.
    """
    operands = list(instruction.operands)
    if (instance.isa == "A32" and (instance.encoding[3] >> 1) & 7 == 1
            and len(operands) > 2 and all(map(_is_immediate, operands[-2:]))):
        value, rotation = (int(operand.imm) for operand in operands[-2:])
        rotated = (value >> rotation | value << (32 - rotation)) & 0xFFFF_FFFF
        operands[-2:] = [SimpleNamespace(type=arm_const.ARM_OP_IMM, imm=rotated)]
    return operands


def _modified_immediate_updates_carry(instance: TemplateInstance) -> bool:
    if instance.isa == "A32":
        word = int.from_bytes(instance.encoding, "little")
        return bool((word >> 8) & 0xF)
    if instance.isa == "T32":
        first = int.from_bytes(instance.encoding[:2], "little")
        second = int.from_bytes(instance.encoding[2:], "little")
        imm12 = (((first >> 10) & 1) << 11) | (((second >> 12) & 7) << 8) | (second & 0xFF)
        return (imm12 >> 10) != 0
    return False


def _shift_name(value: int) -> str | None:
    names = {
        int(getattr(arm_const, "ARM_SFT_LSL")): "lsl",
        int(getattr(arm_const, "ARM_SFT_LSL_REG")): "lsl",
        int(getattr(arm_const, "ARM_SFT_LSR")): "lsr",
        int(getattr(arm_const, "ARM_SFT_LSR_REG")): "lsr",
        int(getattr(arm_const, "ARM_SFT_ASR")): "asr",
        int(getattr(arm_const, "ARM_SFT_ASR_REG")): "asr",
        int(getattr(arm_const, "ARM_SFT_ROR")): "ror",
        int(getattr(arm_const, "ARM_SFT_ROR_REG")): "ror",
        int(getattr(arm_const, "ARM_SFT_RRX")): "rrx",
        int(getattr(arm_const, "ARM_SFT_RRX_REG")): "rrx",
    }
    return names.get(value)


def _read_names(instruction: Any) -> set[str]:
    reads, _ = instruction.regs_access()
    return {instruction.reg_name(value).lower() for value in reads}


def _is_register(operand: Any) -> bool:
    return int(operand.type) == int(arm_const.ARM_OP_REG)


def _is_immediate(operand: Any) -> bool:
    return int(operand.type) == int(arm_const.ARM_OP_IMM)

"""Operand parsing and classification shared by exact rule families."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

_CONDITIONS = {
    "beq": "eq",
    "bne": "ne",
    "bhs": "hs",
    "bcs": "hs",
    "blo": "lo",
    "bcc": "lo",
    "bmi": "mi",
    "bpl": "pl",
    "bvs": "vs",
    "bvc": "vc",
    "bhi": "hi",
    "bls": "ls",
    "bge": "ge",
    "blt": "lt",
    "bgt": "gt",
    "ble": "le",
}
_INVERSE_CONDITION = {
    "eq": "ne", "ne": "eq", "hs": "lo", "lo": "hs",
    "mi": "pl", "pl": "mi", "vs": "vc", "vc": "vs",
    "hi": "ls", "ls": "hi", "ge": "lt", "lt": "ge",
    "gt": "le", "le": "gt",
}
_PREDICATE_CONDITIONS = {
    "eq": "eq", "ne": "ne", "cs": "hs", "hs": "hs",
    "cc": "lo", "lo": "lo", "mi": "mi", "pl": "pl",
    "vs": "vs", "vc": "vc", "hi": "hi", "ls": "ls",
    "ge": "ge", "lt": "lt", "gt": "gt", "le": "le",
}
_PREDICATED_BASES = {
    "add", "and", "asr", "bfc", "bfi", "bic", "clz", "eor",
    "ldr", "ldrb", "ldrh", "ldrsb", "ldrsh", "lsl", "lsr",
    "mla", "mls", "mov", "movt", "movw", "mul", "mvn", "neg", "orr", "rbit",
    "rev", "rev16", "revsh", "ror", "rsb", "sbfx", "str", "strb",
    "strh", "sub", "sxtb", "sxth", "ubfx", "uxtb", "uxth",
}


@dataclass(frozen=True, slots=True)
class _RuleDecline(Exception):
    code: str
    message: str


@dataclass(frozen=True, slots=True)
class _RuleContext:
    instruction_offsets: frozenset[int]
    local_labels: dict[int, str]
    pointer_registers_at_offset: dict[int, frozenset[str]]
    memory_evidence: dict[int, dict[str, Any]]
    flags_unobservable: bool
    call_targets: frozenset[str]
    call_lowerings: dict[str, dict[str, str]]
    direct_call_rules: dict[int, tuple[str, list[str]]]
    stack_rules: dict[int, tuple[str, list[str]]]
    global_rules: dict[int, tuple[str, list[str]]]
    jump_rules: dict[int, tuple[str, list[str]]]
    shared_tail_rules: dict[int, tuple[str, list[str]]]
    synthesized_tail: tuple[str, list[str]] | None
    skipped_offsets: frozenset[int]
    emission_owners: dict[int, int]
    flag_consumers: dict[int, frozenset[str]]
    carry_producers: dict[int, int]
    recorded_shifter_carry_producers: frozenset[int]


def _written_registers(instruction: dict[str, Any]) -> set[str]:
    result = {
        str(item).lower() for item in instruction.get("registers_written", [])
    }
    mnemonic = _mnemonic(instruction)
    non_writing = {
        "b", "bl", "blx", "bx", "cbz", "cbnz", "cmp", "cmn", "nop",
        "push", "str", "strb", "strh", "tst",
        *_CONDITIONS,
    }
    operands = _operands(instruction)
    if mnemonic not in non_writing and operands:
        destination = _register(operands[0])
        if destination is not None:
            result.add(destination)
    return result


def _operands(instruction: dict[str, Any]) -> list[dict[str, Any]]:
    value = instruction.get("operands")
    if not isinstance(value, list) or not all(isinstance(item, dict) for item in value):
        _decline(
            "RULE_OPERAND_SHAPE",
            f"invalid operands at source offset {instruction.get('offset', 0)}",
        )
    return value


def _mnemonic(instruction: dict[str, Any]) -> str:
    return normalize_rule_mnemonic(str(instruction.get("mnemonic", "")))


def normalize_rule_mnemonic(value: str) -> str:
    """Normalize width suffixes for coverage tools and exact dispatch."""

    lowered = value.lower()
    return lowered[:-2] if lowered.endswith((".w", ".n")) else lowered


def _split_predicated_mnemonic(mnemonic: str) -> tuple[str, str] | None:
    if len(mnemonic) <= 2:
        return None
    suffix = mnemonic[-2:]
    base = mnemonic[:-2]
    condition = _PREDICATE_CONDITIONS.get(suffix)
    if condition is None or base not in _PREDICATED_BASES:
        return None
    return base, condition


def _conditional_pop_condition(mnemonic: str) -> str | None:
    if not mnemonic.startswith("pop") or mnemonic == "pop":
        return None
    return _PREDICATE_CONDITIONS.get(mnemonic[3:])


def _conditional_lr_return_condition(instruction: dict[str, Any]) -> str | None:
    mnemonic = _mnemonic(instruction)
    if not mnemonic.startswith("bx") or mnemonic == "bx":
        return None
    condition = _PREDICATE_CONDITIONS.get(mnemonic[2:])
    operands = instruction.get("operands", [])
    if (
        condition is None
        or len(operands) != 1
        or _register(operands[0]) != "lr"
        or instruction.get("writeback")
    ):
        return None
    return condition


def _is_return(instruction: dict[str, Any]) -> bool:
    mnemonic = _mnemonic(instruction)
    operands = instruction.get("operands", [])
    return bool(
        (mnemonic == "bx" and operands and _register(operands[0]) == "lr")
        or (
            mnemonic == "pop"
            and any(_register(operand) == "pc" for operand in operands)
        )
        or (
            mnemonic == "mov"
            and len(operands) == 2
            and _register(operands[0]) == "pc"
            and _register(operands[1]) == "lr"
        )
    )


def _is_branch_mnemonic(mnemonic: str) -> bool:
    return mnemonic == "b" or mnemonic in _CONDITIONS or mnemonic in {"cbz", "cbnz"}


def _is_call_mnemonic(mnemonic: str) -> bool:
    return mnemonic in {"bl", "blx"}


def _register(operand: Any) -> str | None:
    if not isinstance(operand, dict) or operand.get("type") != "register":
        return None
    return str(operand.get("name", "")).lower()


def _immediate(operand: dict[str, Any]) -> int | None:
    if operand.get("type") != "immediate":
        return None
    value = operand.get("value")
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _operand_shape(mnemonic: str, offset: int) -> None:
    _decline(
        "RULE_OPERAND_SHAPE",
        f"{mnemonic} operands at source offset {offset} do not match an exact rule",
    )


def _local_target_offset(label: str) -> int | None:
    if not label.startswith(".Lsrc_"):
        return None
    try:
        return int(label[6:], 16)
    except ValueError:
        return None


def _decline(code: str, message: str) -> None:
    raise _RuleDecline(code, message)

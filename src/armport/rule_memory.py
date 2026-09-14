"""Memory and relocation-backed global rule planning."""

from __future__ import annotations

from typing import Any

from .rule_operands import (
    _RuleContext,
    _decline,
    _mnemonic,
    _operand_shape,
    _operands,
    _register,
)
from .rule_scalar import _raw_work_register

def _translate_memory(
    instruction: dict[str, Any], context: _RuleContext
) -> tuple[str, list[str]]:
    mnemonic = _mnemonic(instruction)
    operands = _operands(instruction)
    offset = int(instruction.get("offset", 0))
    if len(operands) != 2 or instruction.get("writeback"):
        _decline(
            "RULE_MEMORY_SHAPE_UNSUPPORTED",
            f"{mnemonic} at source offset {offset} is not a base-plus-constant access",
        )
    data_name = _register(operands[0])
    memory = operands[1]
    if data_name is None or memory.get("type") != "memory":
        _operand_shape(mnemonic, offset)
    base = str(memory.get("base", "")).lower()
    if base not in context.pointer_registers_at_offset.get(offset, frozenset()):
        _decline(
            "RULE_MEMORY_BASE_UNPROVEN",
            f"memory base {base!r} at source offset {offset} is not an unchanged proven pointer",
        )
    if memory.get("index") or int(memory.get("shift_type", 0)) or int(memory.get("shift_value", 0)):
        _decline(
            "RULE_MEMORY_INDEX_UNSUPPORTED",
            f"indexed memory at source offset {offset} needs pointer-width dataflow",
        )
    displacement = int(memory.get("displacement", 0))
    widths = {
        "ldr": (4, "read"),
        "str": (4, "write"),
        "ldrb": (1, "read"),
        "strb": (1, "write"),
        "ldrh": (2, "read"),
        "strh": (2, "write"),
        "ldrsb": (1, "read"),
        "ldrsh": (2, "read"),
    }
    width, direction = widths[mnemonic]
    if (
        direction == "write"
        and data_name in context.pointer_registers_at_offset.get(offset, frozenset())
    ):
        _decline(
            "RULE_POINTER_OPERATION_UNSUPPORTED",
            f"32-bit {mnemonic} would truncate proven pointer register {data_name}",
        )
    evidence = context.memory_evidence.get(offset)
    if not evidence or any(
        (
            str(evidence.get("base", "")).lower() != base,
            int(evidence.get("offset", 0)) != displacement,
            int(evidence.get("width", 0)) != width,
            str(evidence.get("direction", "")) != direction,
            bool(evidence.get("writeback")),
        )
    ):
        _decline(
            "RULE_MEMORY_EVIDENCE_MISMATCH",
            f"canonical operands and memory evidence disagree at source offset {offset}",
        )
    data = _raw_work_register(data_name, mnemonic, offset)
    address = f"[x{int(base[1:])}" + (f", #{displacement}" if displacement else "") + "]"
    target_mnemonic = mnemonic
    if displacement < 0 or displacement % width or displacement > 4095 * width:
        if not -256 <= displacement <= 255:
            _decline(
                "RULE_MEMORY_OFFSET_RANGE",
                f"memory displacement at source offset {offset} is not encodable",
            )
        target_mnemonic = {
            "ldr": "ldur",
            "str": "stur",
            "ldrb": "ldurb",
            "strb": "sturb",
            "ldrh": "ldurh",
            "strh": "sturh",
            "ldrsb": "ldursb",
            "ldrsh": "ldursh",
        }[mnemonic]
    return f"memory.{mnemonic}.proven_pointer", [
        f"{target_mnemonic} {data}, {address}"
    ]

def _plan_global_rules(
    packet: dict[str, Any], instructions: list[dict[str, Any]]
) -> tuple[
    dict[int, tuple[str, list[str]]],
    frozenset[int],
    dict[int, str],
    dict[int, int],
]:
    globals_expected = {
        str(item) for item in packet.get("global_references", [])
    }
    if not globals_expected:
        return {}, frozenset(), {}, {}
    rules: dict[int, tuple[str, list[str]]] = {}
    skipped: set[int] = set()
    pointer_writes: dict[int, str] = {}
    emission_owners: dict[int, int] = {}
    used: set[str] = set()
    for left, right in zip(instructions, instructions[1:]):
        if _mnemonic(left) != "movw" or _mnemonic(right) != "movt":
            continue
        symbol = left.get("relocation")
        if not isinstance(symbol, str) or right.get("relocation") != symbol:
            continue
        left_operands = _operands(left)
        right_operands = _operands(right)
        if (
            len(left_operands) != 2
            or len(right_operands) != 2
            or _register(left_operands[0]) != _register(right_operands[0])
        ):
            continue
        destination = _address_register(
            _register(left_operands[0]), "global address", int(left["offset"])
        )
        rules[int(left["offset"])] = (
            "global.movw_movt.address",
            [f"adrp {destination}, {symbol}", f"add {destination}, {destination}, :lo12:{symbol}"],
        )
        skipped.add(int(right["offset"]))
        emission_owners[int(right["offset"])] = int(left["offset"])
        pointer_writes[int(left["offset"])] = str(_register(left_operands[0]))
        used.add(symbol)

    by_offset = {int(item.get("offset", -1)): item for item in instructions}
    references = packet.get("extraction_evidence", {}).get(
        "pic_global_references", []
    )
    if not isinstance(references, list):
        _decline(
            "RULE_PIC_GOT_EVIDENCE_INVALID",
            "PIC/GOT extraction evidence is malformed",
        )
    for reference in references:
        if not isinstance(reference, dict):
            _decline(
                "RULE_PIC_GOT_EVIDENCE_INVALID",
                "PIC/GOT extraction evidence is malformed",
            )
        producer_offset = int(reference.get("producer_instruction_offset", -1))
        consumer_offset = int(reference.get("consumer_instruction_offset", -1))
        producer = by_offset.get(producer_offset)
        consumer = by_offset.get(consumer_offset)
        symbol = reference.get("symbol")
        if (
            producer is None
            or consumer is None
            or not isinstance(symbol, str)
            or not symbol
            or reference.get("kind") != "pc_indexed_got_address"
            or reference.get("proof")
            != "fallthrough_literal_offset_and_exact_elf_relocation"
            or reference.get("relocation_type")
            not in {
                "R_ARM_ABS32",
                "R_ARM_GLOB_DAT",
                "R_ARM_JUMP_SLOT",
                "R_ARM_RELATIVE",
                "R_ARM_TARGET1",
            }
            or reference.get("slot_section") not in {".got", ".got.plt"}
        ):
            _decline(
                "RULE_PIC_GOT_EVIDENCE_INVALID",
                "PIC/GOT reference lacks its exact relocation proof",
            )
        producer_operands = _operands(producer)
        consumer_operands = _operands(consumer)
        producer_memory = (
            producer_operands[1] if len(producer_operands) == 2 else {}
        )
        consumer_memory = (
            consumer_operands[1] if len(consumer_operands) == 2 else {}
        )
        index_register = str(reference.get("index_register", "")).lower()
        destination_register = str(
            reference.get("destination_register", "")
        ).lower()
        temporary_is_private = _pic_offset_temporary_is_private(
            instructions,
            producer_offset=producer_offset,
            consumer_offset=consumer_offset,
            index_register=index_register,
            destination_register=destination_register,
        )
        if (
            len(producer_operands) != 2
            or len(consumer_operands) != 2
            or _mnemonic(producer) != "ldr"
            or _mnemonic(consumer) != "ldr"
            or _register(producer_operands[0]) != index_register
            or producer_memory.get("type") != "memory"
            or producer_memory.get("base") != "pc"
            or producer_memory.get("index")
            or _register(consumer_operands[0]) != destination_register
            or consumer_memory.get("type") != "memory"
            or consumer_memory.get("base") != "pc"
            or consumer_memory.get("index") != index_register
            or producer.get("writeback")
            or consumer.get("writeback")
            or not temporary_is_private
        ):
            _decline(
                "RULE_PIC_GOT_EVIDENCE_MISMATCH",
                "canonical instructions do not match PIC/GOT extraction evidence",
            )
        target = _address_register(
            destination_register, "PIC/GOT address", consumer_offset
        )
        rules[consumer_offset] = (
            "global.pic_got.address",
            [
                f"adrp {target}, {symbol}",
                f"add {target}, {target}, :lo12:{symbol}",
            ],
        )
        skipped.add(producer_offset)
        emission_owners[producer_offset] = consumer_offset
        pointer_writes[consumer_offset] = destination_register
        used.add(symbol)
    if used != globals_expected:
        missing = ", ".join(sorted(globals_expected - used))
        _decline(
            "RULE_GLOBALS_UNSUPPORTED",
            f"global references lack a complete relocation-backed address pair: {missing}",
        )
    return rules, frozenset(skipped), pointer_writes, emission_owners

def _pic_offset_temporary_is_private(
    instructions: list[dict[str, Any]],
    *,
    producer_offset: int,
    consumer_offset: int,
    index_register: str,
    destination_register: str,
) -> bool:
    positions = {
        int(item.get("offset", -1)): index
        for index, item in enumerate(instructions)
    }
    producer_index = positions.get(producer_offset)
    consumer_index = positions.get(consumer_offset)
    if (
        producer_index is None
        or consumer_index is None
        or producer_index >= consumer_index
    ):
        return False
    for item in instructions[producer_index + 1 : consumer_index]:
        if index_register in {
            str(register).lower()
            for register in item.get("registers_read", [])
        }:
            return False
    if destination_register == index_register:
        return True
    for item in instructions[consumer_index + 1 :]:
        reads = {
            str(register).lower()
            for register in item.get("registers_read", [])
        }
        if index_register in reads:
            return False
        writes = {
            str(register).lower()
            for register in item.get("registers_written", [])
        }
        if index_register in writes:
            return True
    return True

def _address_register(name: str | None, mnemonic: str, offset: int) -> str:
    if name is None:
        _operand_shape(mnemonic, offset)
    if name == "ip":
        return "x16"
    if name.startswith("r") and name[1:].isdigit():
        number = int(name[1:])
        if 0 <= number <= 3:
            return f"x{number}"
        if 4 <= number <= 11:
            return f"x{number + 15}"
        if number == 12:
            return "x16"
    _decline(
        "RULE_REGISTER_UNSUPPORTED",
        f"register {name!r} in {mnemonic} at source offset {offset} is outside the proven set",
    )

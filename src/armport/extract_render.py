"""Canonical rendering and instruction records for ARM extraction."""

from __future__ import annotations

from typing import Any

from .extract_instructions import _memory_width
from .extract_models import _Entry, _Symbol

def _instruction_details(
    *,
    instruction: Any,
    function_start: int,
    relocation: str | None,
    direct_label: str | None,
    arm_const: Any,
) -> tuple[dict[str, Any], list[dict[str, Any]], bool]:
    try:
        raw_reads, raw_writes = instruction.regs_access()
    except Exception:
        raw_reads, raw_writes = (), ()
    reads = [instruction.reg_name(item) for item in raw_reads]
    writes = [instruction.reg_name(item) for item in raw_writes]
    operands: list[dict[str, Any]] = []
    accesses: list[dict[str, Any]] = []
    simd = bool(
        instruction.group(getattr(arm_const, "ARM_GRP_NEON", -1))
        or instruction.group(getattr(arm_const, "ARM_GRP_CRYPTO", -1))
    )

    for operand_index, operand in enumerate(instruction.operands):
        if operand.type == arm_const.ARM_OP_REG:
            name = instruction.reg_name(operand.reg)
            register = {"type": "register", "name": name}
            shift_type = int(getattr(operand.shift, "type", 0))
            shift_value = int(getattr(operand.shift, "value", 0))
            if shift_type or shift_value:
                register["shift_type"] = shift_type
                register_shift_types = {
                    int(getattr(arm_const, name, -1))
                    for name in (
                        "ARM_SFT_ASR_REG",
                        "ARM_SFT_LSL_REG",
                        "ARM_SFT_LSR_REG",
                        "ARM_SFT_ROR_REG",
                        "ARM_SFT_RRX_REG",
                    )
                }
                if shift_type in register_shift_types:
                    shift_register = instruction.reg_name(shift_value)
                    if not shift_register:
                        raise ValueError(
                            "Capstone returned an invalid ARM shift register"
                        )
                    register["shift_register"] = shift_register
                else:
                    register["shift_value"] = shift_value
            operands.append(register)
        elif operand.type == arm_const.ARM_OP_IMM:
            if direct_label and operand_index == len(instruction.operands) - 1:
                operands.append({"type": "target", "label": direct_label})
            else:
                operands.append({"type": "immediate", "value": int(operand.imm)})
        elif operand.type == arm_const.ARM_OP_MEM:
            base = instruction.reg_name(operand.mem.base) if operand.mem.base else None
            index = (
                instruction.reg_name(operand.mem.index) if operand.mem.index else None
            )
            shift_type = int(getattr(operand.shift, "type", 0))
            shift_value = int(getattr(operand.shift, "value", 0))
            memory = {
                "type": "memory",
                "base": base,
                "index": index,
                "displacement": int(operand.mem.disp),
                "scale": (
                    -1 if bool(getattr(operand, "subtracted", False)) else 1
                ) * int(getattr(operand.mem, "scale", 1) or 1),
                "shift_type": shift_type,
                "shift_value": shift_value,
            }
            operands.append(memory)
            accesses.append(
                {
                    "instruction_offset": int(instruction.address) - function_start,
                    "mnemonic": instruction.mnemonic.lower(),
                    "base": base,
                    "index": index,
                    "offset": int(operand.mem.disp),
                    "width": _memory_width(instruction),
                    "direction": (
                        "read"
                        if instruction.mnemonic.lower().startswith(("ldr", "ldm", "vldr"))
                        else "write"
                    ),
                    "writeback": bool(instruction.writeback),
                    "index_shift": shift_value if index else 0,
                }
            )
        elif operand.type == getattr(arm_const, "ARM_OP_FP", -1):
            operands.append({"type": "floating_point", "value": float(operand.fp)})
        else:
            operands.append(_stable_arm_operand(operand, arm_const))

    record = {
        "offset": int(instruction.address) - function_start,
        "size": int(instruction.size),
        "mnemonic": instruction.mnemonic.lower(),
        "operands": operands,
        "registers_read": reads,
        "registers_written": writes,
        "writeback": bool(instruction.writeback),
    }
    if relocation:
        record["relocation"] = relocation
    return record, accesses, simd


def _stable_arm_operand(operand: Any, arm_const: Any) -> dict[str, Any]:
    """Serialize uncommon Capstone ARM operands without object identities.

    Capstone's default ``str(ArmOp)`` is inherited from ``object`` and embeds a
    process address.  Coprocessor instructions such as the WMMX unwind helpers
    therefore made otherwise identical scan packets differ between workers.
    Preserve the bounded architectural value for known uncommon operand kinds
    and retain only the numeric Capstone kind for a future unknown kind.
    """

    operand_type = int(operand.type)
    typed_values = (
        ("ARM_OP_CIMM", "coprocessor_register", "imm"),
        ("ARM_OP_PIMM", "coprocessor", "imm"),
        ("ARM_OP_SETEND", "setend", "setend"),
        ("ARM_OP_SYSREG", "system_register", "reg"),
    )
    for constant_name, type_name, value_name in typed_values:
        if operand_type == int(getattr(arm_const, constant_name, -1)):
            return {
                "type": type_name,
                "value": int(getattr(operand, value_name)),
            }
    return {
        "type": "other",
        "capstone_operand_type": operand_type,
    }


def _render_canonical(
    *,
    symbol: _Symbol,
    entries: list[_Entry],
    local_labels: set[int],
    function_start: int,
) -> str:
    lines = [".syntax unified", f"{symbol.name}:"]
    previous_mode: str | None = None
    for entry in entries:
        relative = entry.address - function_start
        if entry.address in local_labels:
            lines.append(f"{_local_label(relative)}:")
        if entry.kind == "data":
            lines.append(f"{_data_label(relative)}:")
            raw = entry.data or b""
            cursor = 0
            while cursor < len(raw):
                absolute = entry.address + cursor
                relocation = (entry.data_relocations or {}).get(absolute)
                if cursor % 4 == 0 and len(raw) - cursor >= 4:
                    value = (
                        relocation
                        if relocation
                        else f"0x{int.from_bytes(raw[cursor:cursor + 4], 'little'):08x}"
                    )
                    lines.append(f"    .word {value}")
                    cursor += 4
                else:
                    lines.append(f"    .byte 0x{raw[cursor]:02x}")
                    cursor += 1
            continue
        if entry.kind == "padding":
            lines.append(
                f"    @ {entry.evidence or 'padding'}: {entry.size} bytes omitted"
            )
            continue
        if entry.mode != previous_mode:
            lines.append(f"    .{entry.mode}")
            previous_mode = entry.mode
        instruction = entry.instruction
        operands = instruction.op_str
        if entry.target_label:
            operands = _replace_structured_target(
                operands, instruction, entry.target_label
            )
        comments: list[str] = []
        if entry.relocation and entry.relocation != entry.target_label:
            comments.append(f"relocation={entry.relocation}")
        if entry.literal_label:
            comments.append(f"literal={entry.literal_label}")
        line = f"    {instruction.mnemonic}"
        if operands:
            line += f" {operands}"
        if comments:
            line += "  @ " + ", ".join(comments)
        lines.append(line)
    return "\n".join(lines) + "\n"


def _replace_structured_target(operands: str, instruction: Any, label: str) -> str:
    immediate: int | None = None
    for operand in reversed(instruction.operands):
        if hasattr(operand, "imm"):
            try:
                immediate = int(operand.imm)
            except (TypeError, ValueError):
                pass
            if immediate is not None:
                break
    if immediate is None:
        return operands
    candidates = [
        f"#0x{immediate:x}",
        f"0x{immediate:x}",
        f"#{immediate}",
        str(immediate),
    ]
    if immediate < 0:
        candidates.insert(0, f"#-0x{-immediate:x}")
    for candidate in candidates:
        if candidate in operands:
            return operands.replace(candidate, label, 1)
    # Branch instructions place the target last. Preserving earlier operands
    # keeps CBZ-style forms canonical even if Capstone changes number formatting.
    prefix, separator, _ = operands.rpartition(",")
    return f"{prefix}{separator} {label}".strip() if separator else label


def _local_label(offset: int) -> str:
    return f".Lsrc_{offset:04x}"


def _data_label(offset: int) -> str:
    return f".Ldata_{offset:04x}"


def _rejection(
    module_id: str,
    symbol: str | None,
    status: str,
    reason: str,
    *,
    entry_evidence: dict[str, Any] | None = None,
) -> dict[str, Any]:
    result = {
        "schema_version": 1,
        "module_id": module_id,
        "function_id": f"{module_id}:{symbol}" if symbol else None,
        "symbol": symbol,
        "status": status,
        "reason": reason,
    }
    if entry_evidence is not None:
        result["entry_evidence"] = entry_evidence
    return result


def _deduplicate_rejections(
    rejected: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    seen: set[tuple[Any, ...]] = set()
    result: list[dict[str, Any]] = []
    for item in rejected:
        key = (
            item.get("function_id"),
            item.get("symbol"),
            item.get("status"),
            item.get("reason"),
        )
        if key in seen:
            continue
        seen.add(key)
        result.append(item)
    return result

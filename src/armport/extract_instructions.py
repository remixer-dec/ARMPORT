"""Facts about one decoded ARM/Thumb instruction."""

from __future__ import annotations

from typing import Any

from .extract_elf import _base_symbol_name
from .extract_models import _Entry
from .extract_mono_aot import is_throw_helper


_KNOWN_NORETURN_CALLS = {
    "__assert",
    "__assert2",
    "__cxa_call_unexpected",
    "__cxa_rethrow",
    "__cxa_throw",
    "_Exit",
    "_ZSt9terminatev",
    "_ZSt10unexpectedv",
    "_ZN10__cxxabiv111__terminateEPFvvE",
    "_ZN10__cxxabiv112__unexpectedEPFvvE",
    "__stack_chk_fail",
    "_exit",
    "abort",
    "exit",
    "longjmp",
    "mono_raise_exception",
    "pthread_exit",
    "quick_exit",
    "siglongjmp",
    "_Unwind_Resume",
    "_Unwind_Resume_or_Rethrow",
}


_ARM_V8_ARCH_VALUES = {14, 15, 16, 17, 18, 19, 20, 21, 22}


def known_noreturn_call(target_name: str | None) -> bool:
    """Return whether an exact ABI/runtime call contract does not return."""

    return bool(
        target_name
        and (
            _base_symbol_name(str(target_name)) in _KNOWN_NORETURN_CALLS
            or is_throw_helper(str(target_name))
        )
    )


def _single_architecture_attribute(
    architecture: dict[str, Any] | None, tag: str
) -> int | str | None:
    value = (architecture or {}).get("attributes", {}).get(tag)
    return None if isinstance(value, list) else value


def _capstone_arm_mode(
    capstone: Any,
    *,
    path_mode: str,
    architecture: dict[str, Any] | None,
) -> tuple[int, list[str]]:
    """Select Capstone flags only from explicit ELF architecture evidence."""

    mode = (
        capstone.CS_MODE_THUMB if path_mode == "thumb" else capstone.CS_MODE_ARM
    ) | capstone.CS_MODE_LITTLE_ENDIAN
    features: list[str] = []
    profile = _single_architecture_attribute(
        architecture, "TAG_CPU_ARCH_PROFILE"
    )
    cpu_arch = _single_architecture_attribute(architecture, "TAG_CPU_ARCH")
    if profile == 77:
        mode |= capstone.CS_MODE_MCLASS
        features.append("mclass")
    if isinstance(cpu_arch, int) and cpu_arch in _ARM_V8_ARCH_VALUES:
        mode |= capstone.CS_MODE_V8
        features.append("armv8")
    return mode, features


def _instruction_register_access(instruction: Any) -> tuple[set[str], set[str]]:
    try:
        raw_read, raw_written = instruction.regs_access()
    except Exception:
        return set(), set()
    return (
        {instruction.reg_name(register) for register in raw_read},
        {instruction.reg_name(register) for register in raw_written},
    )


def _control_target_mode(
    current_mode: str, mnemonic: str, raw_target: int | None
) -> str:
    if raw_target is not None and raw_target & 1:
        return "thumb"
    base = mnemonic.lower().replace(".w", "")
    if base.startswith("blx"):
        return "arm" if current_mode == "thumb" else "thumb"
    return current_mode


def _instruction_is_conditional(instruction: Any, arm_const: Any) -> bool:
    condition = int(getattr(instruction, "cc", 0))
    invalid = int(getattr(arm_const, "ARM_CC_INVALID", 0))
    always = int(getattr(arm_const, "ARM_CC_AL", 15))
    if condition not in {invalid, always}:
        return True
    return _is_conditional_branch(instruction.mnemonic)


def _is_it_instruction(mnemonic: str) -> bool:
    base = mnemonic.lower().replace(".w", "")
    return (
        2 <= len(base) <= 5
        and base.startswith("it")
        and all(character in {"t", "e"} for character in base[1:])
    )


def _relocation_for_instruction(
    relocations: dict[int, str], address: int, size: int
) -> str | None:
    for offset in range(address, address + size):
        if offset in relocations:
            return relocations[offset]
    return None


def _direct_control_target(
    instruction: Any, capstone: Any, arm_const: Any
) -> int | None:
    if not (
        instruction.group(capstone.CS_GRP_CALL)
        or instruction.group(capstone.CS_GRP_JUMP)
    ):
        return None
    for operand in reversed(instruction.operands):
        if operand.type == arm_const.ARM_OP_IMM:
            return int(operand.imm)
    return None


def _pc_literal_address(
    instruction: Any, mode: str | None, arm_const: Any
) -> int | None:
    for operand in instruction.operands:
        if operand.type != arm_const.ARM_OP_MEM or not operand.mem.base:
            continue
        if instruction.reg_name(operand.mem.base) != "pc":
            continue
        # A literal load has PC plus a constant displacement.  Register-indexed
        # PC addressing is a PIC/GOT or dispatch idiom whose effective address
        # depends on runtime state; treating pipeline-PC alone as its address
        # falsely claims reachable instructions as embedded data.
        if operand.mem.index:
            continue
        pipeline_pc = (
            (int(instruction.address) + 4) & ~3
            if mode == "thumb"
            else int(instruction.address) + 8
        )
        return pipeline_pc + int(operand.mem.disp)
    return None


def _stack_return_details(
    instruction: Any, arm_const: Any
) -> dict[str, Any] | None:
    """Prove bounded A32 loads that restore the PC from the active stack."""

    result: dict[str, Any] | None = None
    if (
        instruction.id == getattr(arm_const, "ARM_INS_LDR", -1)
        and instruction.writeback
        and len(instruction.operands) == 3
    ):
        destination, memory, update = instruction.operands
        if (
            destination.type == arm_const.ARM_OP_REG
            and instruction.reg_name(destination.reg) == "pc"
            and memory.type == arm_const.ARM_OP_MEM
            and instruction.reg_name(memory.mem.base) == "sp"
            and not memory.mem.index
            and int(memory.mem.disp) == 0
            and update.type == arm_const.ARM_OP_IMM
        ):
            stack_delta = int(update.imm)
            if stack_delta > 0 and stack_delta % 4 == 0:
                result = {
                    "kind": "post_indexed_stack_return",
                    "stack_delta": stack_delta,
                    "source_load_width": 4,
                    "return_address_source": "stack_pointer",
                }
    elif (
        instruction.id == getattr(arm_const, "ARM_INS_LDM", -1)
        and instruction.writeback
        and len(instruction.operands) == 2
    ):
        base, destination = instruction.operands
        if (
            base.type == arm_const.ARM_OP_REG
            and instruction.reg_name(base.reg) == "sp"
            and destination.type == arm_const.ARM_OP_REG
            and instruction.reg_name(destination.reg) == "pc"
        ):
            # LDMIA sp!, {pc} is exactly one ascending word load followed by a
            # four-byte SP update.  Multi-register/context restores remain
            # indirect control flow until their full runtime contract is known.
            result = {
                "kind": "load_multiple_stack_return",
                "stack_delta": 4,
                "source_load_width": 4,
                "return_address_source": "stack_pointer",
                "registers_restored": ["pc"],
                "addressing_mode": "increment_after",
            }
    elif (
        instruction.id == getattr(arm_const, "ARM_INS_LDM", -1)
        and len(instruction.operands) > 2
        and all(operand.type == arm_const.ARM_OP_REG for operand in instruction.operands)
    ):
        names = [instruction.reg_name(operand.reg) for operand in instruction.operands]
        if names[0] == "sp" and names[-2:] == ["sp", "pc"]:
            # The APCS epilogue of MOV ip,sp / PUSH {.., ip, lr}: the caller's SP
            # and the return address come from the frame the prologue stored.
            result = {
                "kind": "apcs_frame_return",
                "source_load_width": 4,
                "return_address_source": "stack_pointer",
                "registers_restored": names[1:],
                "addressing_mode": "increment_after",
            }
    if result is None:
        return None
    condition = _arm_condition_name(instruction, arm_const)
    if condition not in {None, "al"}:
        result["condition"] = condition
        result["fallthrough_preserves_stack"] = True
    return result


def _arm_condition_name(instruction: Any, arm_const: Any) -> str | None:
    condition = int(getattr(instruction, "cc", 0))
    invalid = int(getattr(arm_const, "ARM_CC_INVALID", 0))
    if condition == invalid:
        return None
    for name in (
        "EQ", "NE", "HS", "LO", "MI", "PL", "VS", "VC",
        "HI", "LS", "GE", "LT", "GT", "LE", "AL",
    ):
        if condition == int(getattr(arm_const, f"ARM_CC_{name}", -1)):
            return name.lower()
    return None


def _is_return_instruction(instruction: Any, arm_const: Any) -> bool:
    mnemonic = instruction.mnemonic.lower().replace(".w", "")
    operands = instruction.op_str.lower().replace(" ", "")
    return (
        (mnemonic.startswith("bx") and operands == "lr")
        or (mnemonic.startswith("mov") and operands.startswith("pc,lr"))
        or (mnemonic.startswith("pop") and "pc" in operands)
        or _stack_return_details(instruction, arm_const) is not None
    )


def _writes_pc_indirectly(instruction: Any, arm_const: Any) -> bool:
    mnemonic = instruction.mnemonic.lower()
    if _is_return_instruction(instruction, arm_const):
        return False
    if mnemonic in {"tbb", "tbh"}:
        return True
    # Capstone reports the architectural PC as written by every direct
    # conditional branch.  That is a control-flow write, but it is not an
    # indirect edge: the immediate target was already recovered above.  Keep
    # this predicate for register/memory-to-PC forms only so an ordinary BNE
    # loop does not poison the function's target-set proof.
    base = mnemonic.replace(".w", "")
    if base in {"b", "bl", "cbz", "cbnz"} or _is_conditional_branch(base):
        return False
    if base == "blx" and any(
        operand.type == getattr(arm_const, "ARM_OP_IMM", -1)
        for operand in instruction.operands
    ):
        return False
    try:
        _, written = instruction.regs_access()
        if getattr(arm_const, "ARM_REG_PC", -1) in written:
            return True
    except Exception:
        pass
    if not instruction.operands:
        return False
    first = instruction.operands[0]
    return (
        first.type == arm_const.ARM_OP_REG
        and instruction.reg_name(first.reg) == "pc"
        and mnemonic not in {"b", "bl", "blx"}
    )


def _is_unconditional_branch(mnemonic: str) -> bool:
    return mnemonic.lower().replace(".w", "") in {"b", "bal"}


def _is_conditional_branch(mnemonic: str) -> bool:
    lowered = mnemonic.lower().replace(".w", "")
    if lowered in {"cbz", "cbnz"}:
        return True
    return lowered.startswith("b") and lowered not in {"b", "bal", "bl", "blx", "bx"}


def _memory_width(instruction: Any) -> int:
    lowered = instruction.mnemonic.lower()
    if lowered.startswith(("ldrb", "strb")):
        return 1
    if lowered.startswith(("ldrh", "strh")):
        return 2
    if lowered.startswith(("ldrd", "strd")):
        return 8
    if lowered.startswith(("vldr", "vstr")) and instruction.operands:
        first = instruction.operands[0]
        try:
            name = instruction.reg_name(first.reg)
        except (AttributeError, TypeError):
            name = ""
        if name.startswith("s"):
            return 4
        if name.startswith("q"):
            return 16
        return 8
    return 4


def _multi_stack_registers(
    entry: _Entry,
    *,
    store: bool,
) -> list[str] | None:
    instruction = entry.instruction
    if instruction is None or _instruction_is_conditional(instruction, None):
        return None
    mnemonic = instruction.mnemonic.lower().replace(".w", "")
    expected = {"push", "stmdb"} if store else {"pop", "ldm", "ldmia"}
    if mnemonic not in expected:
        return None
    names: list[str] = []
    for operand in instruction.operands:
        try:
            name = str(instruction.reg_name(operand.reg)).lower()
        except (AttributeError, TypeError):
            continue
        if name == "sp":
            continue
        names.append({"sb": "r9", "sl": "r10", "fp": "r11"}.get(name, name))
    return names or None


def _stack_adjustment(entry: _Entry, *, subtract: bool) -> int | None:
    instruction = entry.instruction
    if instruction is None or _instruction_is_conditional(instruction, None):
        return None
    mnemonic = instruction.mnemonic.lower().replace(".w", "")
    if mnemonic != ("sub" if subtract else "add") or len(instruction.operands) != 3:
        return None
    destination, source, amount = instruction.operands
    try:
        if (
            instruction.reg_name(destination.reg) != "sp"
            or instruction.reg_name(source.reg) != "sp"
        ):
            return None
        value = int(amount.imm)
    except (AttributeError, TypeError):
        return None
    return value if value > 0 and value % 4 == 0 else None


def _sign_extend(value: int, bits: int) -> int:
    sign = 1 << (bits-1)
    return value-(1 << bits) if value & sign else value


def _a32_immediate_control_target(
    raw: bytes, address: int
) -> tuple[int, bool] | None:
    if len(raw) != 4:
        return None
    word = int.from_bytes(raw, "little")
    condition = word >> 28
    if condition != 0xF and (word >> 25) & 7 == 5:
        displacement = _sign_extend((word & 0xFFFFFF) << 2, 26)
        return address+8+displacement, False
    if word & 0xFE000000 == 0xFA000000:
        displacement = _sign_extend(
            ((word & 0xFFFFFF) << 2) | ((word >> 23) & 2),
            26,
        )
        return address+8+displacement, True
    return None


def _thumb_immediate_control_target(
    raw: bytes, address: int
) -> tuple[int, bool] | None:
    if len(raw) != 4:
        return None
    first = int.from_bytes(raw[:2], "little")
    second = int.from_bytes(raw[2:], "little")
    if first & 0xF800 != 0xF000:
        return None
    sign = (first >> 10) & 1
    j1, j2 = (second >> 13) & 1, (second >> 11) & 1
    i1, i2 = 1 ^ (j1 ^ sign), 1 ^ (j2 ^ sign)
    high = (
        (sign << 24)
        | (i1 << 23)
        | (i2 << 22)
        | ((first & 0x3FF) << 12)
    )
    if second & 0xD000 == 0xD000:
        displacement = _sign_extend(high | ((second & 0x7FF) << 1), 25)
        return address+4+displacement, True
    if second & 0xD001 == 0xC000:
        displacement = _sign_extend(high | ((second & 0x7FE) << 1), 25)
        return (address+4 & ~3)+displacement, False
    return None

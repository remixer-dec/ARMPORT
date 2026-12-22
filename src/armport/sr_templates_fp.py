"""VFP and NEON templates for the FASTPATH static recompiler.

Every value-bearing field is decoded from the exact AArch32 instruction.
The census form key selects only this family; malformed or unsupported shapes
fail closed through the universal SR trap.
"""

from __future__ import annotations

import struct
from dataclasses import replace
from typing import Any

from capstone import arm_const

from .sr_template_core import (
    TemplateContext,
    TemplateInstance,
    TemplateRegistry,
    TemplateResult,
    emit_template_error,
    emit_unsupported_trap,
    fp_lane_extract,
    fp_lane_insert,
    wrap_condition_skip,
)
from .sr_templates_int import _decode
from .sr_decode import Mem, Reg, SysReg, UnsupportedEncoding
from .sr_decode_types import VReg
from .sr_fp_status_asm import fp_status_lines, restore_guest_fpscr
from .sr_memory_alignment import memory_alignment_guard, structure_memory_alignment
from .sr_templates_mem import (
    _add_signed,
    _guest_destination_name,
    _guest_source,
    _is_imm,
    _is_mem,
    _is_reg,
    _load_u32,
    _semantic_address,
)


_SCALAR_ARITHMETIC = frozenset({
    "vabs", "vadd", "vdiv", "vmul", "vneg", "vnmul", "vsqrt", "vsub",
})
_ACCUMULATE = frozenset({"vmla", "vmls", "vnmla", "vnmls", "vfma", "vfms"})
_COMPARE = frozenset({"vcmp", "vcmpe"})
_SCALAR_MEMORY = frozenset({"vldr", "vstr"})
_MULTI_MEMORY = frozenset({"vldmia", "vldmdb", "vstmia", "vstmdb", "vpush", "vpop"})
_STRUCTURE_MEMORY = frozenset({"vld1", "vld2", "vst1", "vst2"})
_NEON_SIMPLE = frozenset({
    "vand", "vbic", "vceq", "vclt", "vext", "vmovl", "vmovn", "vmvn",
    "vorr", "vrev64", "vshr",
})

FP_MNEMONICS = tuple(sorted(
    _SCALAR_ARITHMETIC | _ACCUMULATE | _COMPARE | _SCALAR_MEMORY |
    _MULTI_MEMORY | _STRUCTURE_MEMORY | _NEON_SIMPLE |
    {"vcvt", "vcvtr", "vdup", "vmov", "vmrs", "vmsr"}
))


def register_fp_generators(registry: TemplateRegistry) -> None:
    for mnemonic in FP_MNEMONICS:
        registry.register(mnemonic, emit_fp)


def fp_template_registry() -> TemplateRegistry:
    registry = TemplateRegistry()
    register_fp_generators(registry)
    return registry


def emit_fp(instance: TemplateInstance, context: TemplateContext) -> TemplateResult:
    """Lower one supported VFP/NEON instance and trap every near miss."""

    family = str(instance.form_key.get("base_mnemonic", "")).lower()
    if family in {"vmrs", "vmsr"}:
        return _emit_status(instance, context, family)
    if family in _SCALAR_MEMORY:
        operands = _scalar_memory_operands(instance, context, family)
        if operands is None:
            return emit_unsupported_trap(instance, context)
        register, memory, condition = operands
        result = _emit_scalar_memory(register, memory, family == "vldr", instance, context)
        if result is None:
            return emit_unsupported_trap(instance, context)
        return wrap_condition_skip(result, condition, context)
    if family in _SCALAR_ARITHMETIC:
        try:
            semantic = context.decode(instance)
        except UnsupportedEncoding:
            semantic = None
        if (semantic is not None and semantic.mnemonic == family
                and semantic.datatypes in {("f32",), ("f64",)}
                and all(isinstance(item, VReg) and item.kind in {"s", "d"}
                        for item in semantic.operands)):
            names = [f"{item.kind}{item.n}" for item in semantic.operands]
            result = _emit_scalar_arithmetic(family, names, semantic.datatypes[0])
            if result is None or semantic.unpredictable is not None:
                return emit_unsupported_trap(instance, context)
            if semantic.cond in {None, "al"}:
                result = replace(result, fp_status_commit=fp_status_lines())
            return wrap_condition_skip(result, semantic.cond, context)
    decoded = _decode(instance, context)
    if decoded is None or decoded.mnemonic != family or family not in FP_MNEMONICS:
        return emit_unsupported_trap(instance, context)
    try:
        if family in _SCALAR_ARITHMETIC:
            result = _emit_arithmetic(decoded, instance)
        elif family in _ACCUMULATE:
            result = _emit_accumulate(decoded, instance)
        elif family in _COMPARE:
            result = _emit_compare(decoded)
        elif family == "vcvt" or family == "vcvtr":
            result = _emit_convert(decoded, context)
        elif family == "vmov":
            result = _emit_move(decoded, instance, context)
        elif family == "vdup":
            result = _emit_duplicate(decoded, instance, context)
        elif family in _MULTI_MEMORY:
            result = _emit_multi_memory(decoded, instance, context)
        elif family in _STRUCTURE_MEMORY:
            result = _emit_structure_memory(decoded, instance, context)
        elif family in _NEON_SIMPLE:
            result = _emit_neon(decoded, instance, context)
        else:
            result = None
    except (AttributeError, IndexError, KeyError, TypeError, ValueError) as error:
        return emit_template_error(instance, context, error)
    if result is None:
        return emit_unsupported_trap(instance, context)
    # Only unconditional scalar arithmetic has this deferrable effect. Memory,
    # compares, control transfers, conversions and NEON keep their exact path.
    # The function pass separately proves the intervening execution and its
    # terminal commit; an instruction template by itself never drops status.
    if (family in _SCALAR_ARITHMETIC | _ACCUMULATE
            and decoded.condition in {None, "al"}
            and _suffix(decoded) in {"f32", "f64"}
            and all(_is_reg(item) and _scalar_shape(_reg_name(decoded.instruction, item) or "")
                    is not None for item in decoded.instruction.operands)
            and result.lines[-len(fp_status_lines()):] == fp_status_lines()):
        result = replace(result, fp_status_commit=fp_status_lines())
    return wrap_condition_skip(result, decoded.condition, context)


def _scalar_memory_operands(instance, context, family):
    if family not in _SCALAR_MEMORY:
        return None
    try:
        decoded = context.decode(instance)
    except UnsupportedEncoding:
        return None
    if (decoded.mnemonic != family or decoded.unpredictable is not None
            or len(decoded.operands) != 2 or decoded.writeback):
        return None
    register, memory = decoded.operands
    if (not isinstance(register, VReg) or register.kind not in {"s", "d"}
            or not 0 <= register.n < 32 or not isinstance(memory, Mem)
            or memory.reg is not None or memory.imm is None
            or not memory.index or memory.wback):
        return None
    return register, memory, decoded.cond


def fp_literal_guest_address(
    instance: TemplateInstance, context: TemplateContext
) -> int | None:
    """Return the exact guest address of a scalar VFP literal load/store."""

    family = str(instance.form_key.get("base_mnemonic", "")).lower()
    operands = _scalar_memory_operands(instance, context, family)
    if operands is None:
        return None
    _, memory, _ = operands
    if memory.base != 15:
        return None
    pc = context.guest_pc + (8 if instance.isa == "A32" else 4)
    if instance.isa != "A32":
        pc &= ~3
    displacement = memory.imm if memory.add else -memory.imm
    return (pc + displacement) & 0xFFFF_FFFF


def _suffix(decoded: Any) -> str:
    return str(decoded.instruction.mnemonic).lower().partition(".")[2]


def _reg_name(ins: Any, operand: Any) -> str | None:
    return ins.reg_name(operand.reg).lower() if _is_reg(operand) else None


def _scalar_shape(name: str) -> tuple[str, int] | None:
    if len(name) < 2 or name[0] not in {"s", "d"} or not name[1:].isdigit():
        return None
    number = int(name[1:])
    return (name[0], number) if 0 <= number < 32 else None


def _vector_shape(name: str) -> tuple[str, int] | None:
    if len(name) < 2 or name[0] not in {"d", "q"} or not name[1:].isdigit():
        return None
    number = int(name[1:])
    limit = 32 if name[0] == "d" else 16
    return (name[0], number) if 0 <= number < limit else None


def _a32_word(instance: TemplateInstance) -> int | None:
    if instance.isa != "A32" or len(instance.encoding) != 4:
        return None
    return int.from_bytes(instance.encoding, "little")


def _a32_core_name(number: int) -> str | None:
    if 0 <= number <= 12:
        return f"r{number}"
    return {13: "sp", 14: "lr"}.get(number)


def _decode_neon_scalar_f32_lane(
    instance: TemplateInstance,
) -> tuple[str, str, str, int] | None:
    """Decode Qd, Qn, Dm[x] without Capstone's vector-index metadata."""

    word = _a32_word(instance)
    if word is None or word & 0xFE00_0050 != 0xF200_0040:
        return None
    destination = (((word >> 22) & 1) << 4) | ((word >> 12) & 0xF)
    left = (((word >> 7) & 1) << 4) | ((word >> 16) & 0xF)
    if destination & 1 or left & 1:
        return None
    return f"q{destination // 2}", f"q{left // 2}", f"d{word & 0xF}", (word >> 5) & 1


def _decode_vmov_element_lane(
    instance: TemplateInstance,
) -> tuple[bool, int, int, str, str, str] | None:
    """Decode an A32 VMOV core/element transfer directly from its encoding."""

    word = _a32_word(instance)
    if word is None or word & 0x0F00_0F1F != 0x0E00_0B10:
        return None
    to_core = bool(word & (1 << 20))
    if word & (1 << 22):
        bits = 8
        lane = (((word >> 21) & 1) << 2) | ((word >> 5) & 3)
    elif word & (1 << 5):
        bits = 16
        lane = (((word >> 21) & 1) << 1) | ((word >> 6) & 1)
    else:
        bits = 32
        lane = (word >> 21) & 1
    core = _a32_core_name((word >> 12) & 0xF)
    if core is None:
        return None
    vector_number = (((word >> 7) & 1) << 4) | ((word >> 16) & 0xF)
    signedness = ""
    if bits < 32:
        signedness = "u" if word & (1 << 23) else "s"
    elif word & (1 << 23):
        return None
    if not to_core and word & (1 << 23):
        return None
    return to_core, bits, lane, f"d{vector_number}", core, signedness


def _decode_vdup_element_lane(
    instance: TemplateInstance,
) -> tuple[int, int, str, str] | None:
    """Decode VDUP's imm4 lane selector and encoded vector registers."""

    word = _a32_word(instance)
    if word is None or word & 0xFFB0_0F90 != 0xF3B0_0C00:
        return None
    immediate = (word >> 16) & 0xF
    marker = immediate & -immediate
    if marker not in {1, 2, 4}:
        return None
    bits = marker * 8
    lane = immediate // (marker * 2)
    source = (((word >> 5) & 1) << 4) | (word & 0xF)
    destination = (((word >> 22) & 1) << 4) | ((word >> 12) & 0xF)
    if word & (1 << 6):
        if destination & 1:
            return None
        destination_name = f"q{destination // 2}"
    else:
        destination_name = f"d{destination}"
    return bits, lane, destination_name, f"d{source}"


def _is_structure_lane_encoding(instance: TemplateInstance) -> bool:
    word = _a32_word(instance)
    return word is not None and word & 0xFF90_0000 == 0xF480_0000


def _decode_structure_lane(
    instance: TemplateInstance, mnemonic: str,
) -> tuple[int, int, tuple[str, ...]] | None:
    """Decode VLD/VST one-lane structure forms, including encoded alignment."""

    word = _a32_word(instance)
    if word is None or word & 0xFF90_0000 != 0xF480_0000:
        return None
    load = bool(word & (1 << 21))
    if load != mnemonic.startswith("vld"):
        return None
    structure = (word >> 8) & 3
    expected_structure = {"vld1": 0, "vst1": 0, "vld2": 1, "vst2": 1}.get(mnemonic)
    if expected_structure is None or structure != expected_structure:
        return None
    size = (word >> 10) & 3
    if size == 3:
        return None
    bits = 8 << size
    selector = (word >> 4) & 0xF
    lane_shift = {8: 1, 16: 2, 32: 3}[bits]
    lane = selector >> lane_shift
    alignment = selector & ((1 << lane_shift) - 1)
    allowed_alignment = {
        (0, 8): {0}, (0, 16): {0, 1}, (0, 32): {0, 3},
        (1, 8): {0, 1}, (1, 16): {0, 1}, (1, 32): {0, 1},
    }
    if alignment not in allowed_alignment[(structure, bits)]:
        return None
    first = (((word >> 22) & 1) << 4) | ((word >> 12) & 0xF)
    count = structure + 1
    if first + count > 32:
        return None
    return bits, lane, tuple(f"d{first + offset}" for offset in range(count))


def _extract_scalar(name: str, scratch: int) -> tuple[str, ...]:
    return fp_lane_extract(name, f"v{scratch}")


def _insert_scalar(name: str, scratch: int) -> tuple[str, ...]:
    return fp_lane_insert(name, f"v{scratch}")


def _extract_vector(name: str, scratch: int) -> tuple[tuple[str, ...], str, str] | None:
    shape = _vector_shape(name)
    if shape is None:
        return None
    kind, number = shape
    if kind == "q":
        return ((f"mov v{scratch}.16b, v{number}.16b",), f"v{scratch}", "q")
    vector, lane = divmod(number, 2)
    return ((f"mov d{scratch}, v{vector}.d[{lane}]",), f"v{scratch}", "d")


def _insert_vector(name: str, scratch: int) -> tuple[str, ...] | None:
    shape = _vector_shape(name)
    if shape is None:
        return None
    kind, number = shape
    if kind == "q":
        return (f"mov v{number}.16b, v{scratch}.16b",)
    vector, lane = divmod(number, 2)
    return (f"mov v{vector}.d[{lane}], v{scratch}.d[0]",)


def _movi_lines(pattern: int, register: str) -> tuple[str, ...] | None:
    """MOVI/MVNI writing a whole Q register with a replicated 64-bit pattern.

    Only the architecturally encodable byte-mask, byte, shifted-halfword and
    shifted-word forms are used; other values return None.
    """
    pattern &= (1 << 64) - 1
    data = pattern.to_bytes(8, "little")
    if all(byte in (0, 0xFF) for byte in data):
        return (f"movi {register}.2d, #0x{pattern:x}" if pattern else f"movi {register}.2d, #0",)
    if len(set(data)) == 1:
        return (f"movi {register}.16b, #{data[0]}",)
    for bits, arrangement, shifts in ((32, "4s", (0, 8, 16, 24)), (16, "8h", (0, 8))):
        mask = (1 << bits) - 1
        element = pattern & mask
        if any((pattern >> offset) & mask != element for offset in range(0, 64, bits)):
            continue
        for opcode, value in (("movi", element), ("mvni", ~element & mask)):
            for shift in shifts:
                if value & ~(0xFF << shift) == 0:
                    suffix = f", lsl #{shift}" if shift else ""
                    return (f"{opcode} {register}.{arrangement}, #{value >> shift}{suffix}",)
        literal = _fmov_literal(element, 32) if bits == 32 else None
        if literal is not None:
            return (f"fmov {register}.4s, #{literal}",)
    return None


def _fmov_literal(value: int, bits: int) -> str | None:
    """Exact decimal for an FMOV 8-bit float immediate (VFP VMOV's form).

    The encoding keeps the sign, a 3-bit exponent whose top bit is inverted
    and replicated, and four fraction bits; all other bits must be zero.
    """
    fraction, exponent_bits = (19, 5) if bits == 32 else (48, 8)
    exponent = (value >> (bits - 2 - exponent_bits)) & ((1 << exponent_bits) - 1)
    if (value & ((1 << fraction) - 1) or exponent not in (0, (1 << exponent_bits) - 1)
            or (value >> (bits - 2)) & 1 == exponent & 1 or value >> bits):
        return None
    number = struct.unpack("<f" if bits == 32 else "<d", value.to_bytes(bits // 8, "little"))[0]
    return repr(number)


def _vector_immediate(destination: str, bits: int, value: int) -> tuple[str, ...] | None:
    """Write a replicated element immediate to a D or Q guest register."""
    shape = _vector_shape(destination)
    if shape is None or bits not in {8, 16, 32}:
        return None
    element = value & ((1 << bits) - 1)
    pattern = 0
    for offset in range(0, 64, bits):
        pattern |= element << offset
    if shape[0] == "q":
        return _movi_lines(pattern, f"v{shape[1]}")
    lines = _movi_lines(pattern, "v16")
    return None if lines is None else (*lines, *(_insert_vector(destination, 16) or ()))


def _arrangement(name: str, bits: int) -> str | None:
    shape = _vector_shape(name)
    if shape is None or bits not in {8, 16, 32, 64}:
        return None
    width = 128 if shape[0] == "q" else 64
    lanes = width // bits
    suffix = {8: "b", 16: "h", 32: "s", 64: "d"}[bits]
    return f"{lanes}{suffix}"




def _result(lines: list[str], *, reads: set[str] | None = None,
            writes: set[str] | None = None, memory: str = "none") -> TemplateResult:
    return TemplateResult(
        lines=tuple(lines), reads=frozenset(reads or ()), writes=frozenset(writes or ()),
        memory_effects=frozenset({memory}),
    )


def _emit_arithmetic(
    decoded: Any, instance: TemplateInstance,
) -> TemplateResult | None:
    ins = decoded.instruction
    operands = list(ins.operands)
    unary = decoded.mnemonic in {"vabs", "vneg", "vsqrt"}
    if len(operands) != (2 if unary else 3) or not all(_is_reg(item) for item in operands):
        return None
    names = [_reg_name(ins, item) for item in operands]
    if any(name is None for name in names):
        return None
    names = [str(name) for name in names]
    suffix = _suffix(decoded)

    if all(_scalar_shape(name) is not None for name in names) and suffix in {"f32", "f64"}:
        return _emit_scalar_arithmetic(decoded.mnemonic, names, suffix)

    if decoded.mnemonic in {"vadd", "vsub", "vmul"} and suffix == "f32" and all(
        name.startswith("q") for name in names[:2]
    ):
        if names[2].startswith("d"):
            encoded = _decode_neon_scalar_f32_lane(instance)
            if encoded is None or tuple(names) != encoded[:3]:
                return None
        right_lines, right = _neon_f32_operand(instance, names[2], 17)
        if right is None:
            return None
        operation = {"vadd": "fadd", "vsub": "fsub", "vmul": "fmul"}[decoded.mnemonic]
        lines = [*_neon_fpcr_enter(), *right_lines,
                 f"{operation} v18.4s, v{names[1][1:]}.4s, {right}"]
        lines.extend(_insert_vector(names[0], 18) or ())
        lines.extend(fp_status_lines())
        lines.extend(_neon_fpcr_leave())
        return _result(lines, reads=set(names[1:]), writes={names[0], "fpscr"})

    if decoded.mnemonic == "vadd" and suffix == "i32":
        return _emit_vector_binary(names, "add", 32)
    return None


def _emit_scalar_arithmetic(mnemonic, names, suffix):
    unary = mnemonic in {"vabs", "vneg", "vsqrt"}
    if len(names) != (2 if unary else 3):
        return None
    kind = "s" if suffix == "f32" else "d"
    if any(name[0] != kind for name in names):
        return None
    lines = [*_extract_scalar(names[1], 16)]
    if not unary:
        lines.extend(_extract_scalar(names[2], 17))
    operation = {
        "vabs": "fabs", "vadd": "fadd", "vdiv": "fdiv", "vmul": "fmul",
        "vneg": "fneg", "vsqrt": "fsqrt", "vsub": "fsub",
    }.get(mnemonic)
    if mnemonic == "vnmul":
        lines.extend((f"fmul {kind}18, {kind}16, {kind}17", f"fneg {kind}18, {kind}18"))
    elif operation is not None:
        sources = f"{kind}16" if unary else f"{kind}16, {kind}17"
        lines.append(f"{operation} {kind}18, {sources}")
    else:
        return None
    lines.extend(_insert_scalar(names[0], 18))
    lines.extend(fp_status_lines())
    return _result(lines, reads=set(names[1:]), writes={names[0], "fpscr"})


def _neon_fpcr_enter() -> tuple[str, ...]:
    return (
        "mrs x14, fpcr",
        "movz w11, #0",
        "movk w11, #0x03c0, lsl #16",
        "bic w12, w14, w11",
        "movz w13, #0",
        "movk w13, #0x0300, lsl #16",
        "orr w12, w12, w13",
        "msr fpcr, x12",
    )


def _neon_fpcr_leave() -> tuple[str, ...]:
    return ("msr fpcr, x14",)


def _emit_accumulate(
    decoded: Any, instance: TemplateInstance,
) -> TemplateResult | None:
    ins = decoded.instruction
    operands = list(ins.operands)
    if len(operands) != 3 or not all(_is_reg(item) for item in operands) or _suffix(decoded) not in {"f32", "f64"}:
        return None
    names = [str(_reg_name(ins, item)) for item in operands]
    kind = "s" if _suffix(decoded) == "f32" else "d"
    if _suffix(decoded) == "f32" and names[0].startswith("q") and names[1].startswith("q"):
        if names[2].startswith("d"):
            encoded = _decode_neon_scalar_f32_lane(instance)
            if encoded is None or tuple(names) != encoded[:3]:
                return None
        right_lines, right = _neon_f32_operand(instance, names[2], 18)
        if right is None:
            return None
        lines = [*_neon_fpcr_enter(), f"mov v16.16b, v{names[0][1:]}.16b",
                 f"mov v17.16b, v{names[1][1:]}.16b", *right_lines]
        if decoded.mnemonic in {"vfma", "vfms"}:
            operation = "fmla" if decoded.mnemonic == "vfma" else "fmls"
            lines.extend(("mov v20.16b, v16.16b", f"{operation} v20.4s, v17.4s, {right}"))
        else:
            if decoded.mnemonic in {"vnmla", "vnmls"}:
                lines.append("fneg v16.4s, v16.4s")
            product = "fnmul" if decoded.mnemonic in {"vmls", "vnmla"} else "fmul"
            lines.extend((f"{product} v19.4s, v17.4s, {right}",
                          "fadd v20.4s, v16.4s, v19.4s"))
        lines.extend((_insert_vector(names[0], 20) or ()))
        lines.extend(fp_status_lines())
        lines.extend(_neon_fpcr_leave())
        return _result(lines, reads=set(names), writes={names[0], "fpscr"})
    if any(_scalar_shape(name) is None or name[0] != kind for name in names):
        return None
    lines = [*_extract_scalar(names[0], 16), *_extract_scalar(names[1], 17), *_extract_scalar(names[2], 18)]
    if decoded.mnemonic in {"vfma", "vfms"}:
        operation = "fmadd" if decoded.mnemonic == "vfma" else "fmsub"
        lines.append(f"{operation} {kind}20, {kind}17, {kind}18, {kind}16")
    else:
        if decoded.mnemonic in {"vnmla", "vnmls"}:
            lines.append(f"fneg {kind}16, {kind}16")
        product = "fnmul" if decoded.mnemonic in {"vmls", "vnmla"} else "fmul"
        lines.extend((f"{product} {kind}19, {kind}17, {kind}18",
                      f"fadd {kind}20, {kind}16, {kind}19"))
    lines.extend(_insert_scalar(names[0], 20))
    lines.extend(fp_status_lines())
    return _result(lines, reads=set(names), writes={names[0], "fpscr"})


def _neon_f32_operand(
    instance: TemplateInstance, name: str, scratch: int
) -> tuple[tuple[str, ...], str | None]:
    if name.startswith("q") and _vector_shape(name) is not None:
        return ((), f"v{name[1:]}.4s")
    encoded = _decode_neon_scalar_f32_lane(instance)
    if encoded is None:
        return ((), None)
    _, _, source, lane = encoded
    if name != source:
        return ((), None)
    selected = _vector_lane(name, lane, 32)
    if selected is None:
        return ((), None)
    width, vector, index = selected
    if width != "s":
        return ((), None)
    return ((f"dup v{scratch}.4s, v{vector}.s[{index}]",), f"v{scratch}.4s")


def _emit_compare(decoded: Any) -> TemplateResult | None:
    ins = decoded.instruction
    operands = list(ins.operands)
    if len(operands) != 2 or not _is_reg(operands[0]) or _suffix(decoded) not in {"f32", "f64"}:
        return None
    left = _reg_name(ins, operands[0])
    if left is None or _scalar_shape(left) is None:
        return None
    kind = "s" if _suffix(decoded) == "f32" else "d"
    if left[0] != kind:
        return None
    lines = ["mrs x14, nzcv", *_extract_scalar(left, 16)]
    reads = {left}
    if _is_reg(operands[1]):
        right = _reg_name(ins, operands[1])
        if right is None or _scalar_shape(right) is None or right[0] != kind:
            return None
        lines.extend(_extract_scalar(right, 17))
        source = f"{kind}17"
        reads.add(right)
    elif _is_imm(operands[1]) and int(operands[1].imm) == 0:
        source = "#0.0"
    else:
        return None
    operation = "fcmpe" if decoded.mnemonic == "vcmpe" else "fcmp"
    lines.extend((
        f"{operation} {kind}16, {source}",
        "mrs x11, nzcv",
        "ldr w12, [x15, #0]",
        "movz w13, #0",
        "movk w13, #0xf000, lsl #16",
        "bic w12, w12, w13",
        "orr w12, w12, w11",
        "str w12, [x15, #0]",
        *fp_status_lines(),
        "msr nzcv, x14",
    ))
    return _result(lines, reads=reads | {"nzcv"}, writes={"fpscr", "nzcv"})


def _emit_convert(decoded: Any, context: TemplateContext) -> TemplateResult | None:
    ins = decoded.instruction
    operands = list(ins.operands)
    pieces = _suffix(decoded).split(".")
    if len(operands) != 2 or len(pieces) != 2 or not all(_is_reg(item) for item in operands):
        return None
    destination = _reg_name(ins, operands[0])
    source = _reg_name(ins, operands[1])
    if destination is None or source is None:
        return None
    destination_type, source_type = pieces

    if destination.startswith("q") and source.startswith("q") and (destination_type, source_type) in {
        ("f32", "s32"), ("f32", "u32"),
    }:
        operation = "scvtf" if source_type == "s32" else "ucvtf"
        lines = [*_neon_fpcr_enter(), f"{operation} v18.4s, v{source[1:]}.4s"]
        lines.extend(_insert_vector(destination, 18) or ())
        lines.extend(fp_status_lines())
        lines.extend(_neon_fpcr_leave())
        return _result(lines, reads={source}, writes={destination, "fpscr"})

    if _scalar_shape(destination) is None or _scalar_shape(source) is None:
        return None
    expected_destination = "d" if destination_type == "f64" else "s"
    expected_source = "d" if source_type == "f64" else "s"
    if destination[0] != expected_destination or source[0] != expected_source:
        return None
    lines = [*_extract_scalar(source, 16)]
    bridge_to_f64 = destination_type == "f64" and source_type in {"s32", "u32"}
    bridge_from_f64 = destination_type in {"s32", "u32"} and source_type == "f64"
    if destination_type in {"f32", "f64"} and source_type in {"f32", "f64"}:
        operation = "fcvt"
    elif destination_type in {"f32", "f64"} and source_type in {"s32", "u32"}:
        operation = "scvtf" if source_type == "s32" else "ucvtf"
    elif destination_type in {"s32", "u32"} and source_type in {"f32", "f64"}:
        if decoded.mnemonic == "vcvtr":
            # ARM VCVTR uses FPSCR.RMode, including ties-to-even, and the
            # destination's signedness. A64 FCVTAS is signed ties-away and
            # cannot implement it. Choose one direct conversion: rounding to
            # an FP temporary first would change IXC on invalid inputs.
            label = f".Lsr_vcvtr_{context.instance_id:08x}"
            signed = "s" if destination_type == "s32" else "u"
            lines.extend(("mrs x11, fpcr", "ubfx w11, w11, #22, #2",
                f"cbz w11, {label}_nearest", f"tbz w11, #1, {label}_plus",
                f"tbz w11, #0, {label}_minus",
                f"fcvtz{signed} w11, {expected_source}16", f"b {label}_done",
                f"{label}_nearest:", f"fcvtn{signed} w11, {expected_source}16", f"b {label}_done",
                f"{label}_plus:", f"fcvtp{signed} w11, {expected_source}16", f"b {label}_done",
                f"{label}_minus:", f"fcvtm{signed} w11, {expected_source}16",
                f"{label}_done:", "fmov s18, w11", *_insert_scalar(destination, 18),
                *fp_status_lines()))
            return _result(lines, reads={source}, writes={destination, "fpscr"})
        else:
            operation = "fcvtzs" if destination_type == "s32" else "fcvtzu"
    else:
        return None
    if bridge_to_f64:
        lines.extend(("fmov w11, s16", f"{operation} d18, w11"))
    elif bridge_from_f64:
        lines.extend((f"{operation} w11, d16", "fmov s18, w11"))
    else:
        lines.append(f"{operation} {expected_destination}18, {expected_source}16")
    lines.extend(_insert_scalar(destination, 18))
    lines.extend(fp_status_lines())
    return _result(lines, reads={source}, writes={destination, "fpscr"})


def _emit_move(decoded: Any, instance: TemplateInstance, context: TemplateContext) -> TemplateResult | None:
    ins = decoded.instruction
    operands = list(ins.operands)
    names = [_reg_name(ins, operand) if _is_reg(operand) else None for operand in operands]
    suffix = _suffix(decoded)

    element = _decode_vmov_element_lane(instance)
    if element is not None:
        to_core, bits, lane, vector_name, core_name, signedness = element
        expected_suffix = f"{signedness}{bits}" if to_core and bits < 32 else str(bits)
        if len(operands) != 2 or suffix != expected_suffix:
            return None
        selected = _vector_lane(vector_name, lane, bits)
        if selected is None:
            return None
        width, vector, index = selected
        if to_core:
            destination = _core_destination(core_name, context)
            if destination is None:
                return None
            operation = "smov" if signedness == "s" else "umov" if signedness == "u" else "mov"
            return _result(
                [f"{operation} w11, v{vector}.{width}[{index}]", f"mov {destination}, w11"],
                reads={vector_name}, writes={core_name},
            )
        source_lines, source = _core_source(core_name, instance, context, "w11")
        if source is None:
            return None
        return _result(
            [*source_lines, f"mov v{vector}.{width}[{index}], {source}"],
            reads={core_name}, writes={vector_name},
        )

    if len(operands) == 2 and names[0] and _scalar_shape(names[0]) is not None and _is_fp(operands[1]):
        bits = 32 if names[0].startswith("s") else 64
        value = struct.unpack("<I" if bits == 32 else "<Q", struct.pack("<f" if bits == 32 else "<d", float(operands[1].fp)))[0]
        scratch = 's16' if bits == 32 else 'd16'
        literal = _fmov_literal(value, bits)
        lines = ([f"fmov {scratch}, #{literal}"] if literal is not None else
                 [*_load_integer("w11" if bits == 32 else "x11", value),
                  f"fmov {scratch}, {'w11' if bits == 32 else 'x11'}"])
        lines.extend(_insert_scalar(names[0], 16))
        return _result(lines, writes={names[0]})

    if len(operands) == 2 and names[0] and names[1] and _scalar_shape(names[0]) and _scalar_shape(names[1]):
        if names[0][0] != names[1][0]:
            return None
        return _result([*_extract_scalar(names[1], 16), *_insert_scalar(names[0], 16)], reads={names[1]}, writes={names[0]})

    if len(operands) == 2 and names[0] and names[1]:
        destination_core = _core_destination(names[0], context)
        source_lines, source_core = _core_source(names[1], instance, context, "w11")
        if _scalar_shape(names[0]) and source_core is not None:
            lines = [*source_lines, f"fmov s16, {source_core}", *_insert_scalar(names[0], 16)]
            return _result(lines, reads={names[1]}, writes={names[0]})
        if destination_core is not None and _scalar_shape(names[1]):
            lines = [*_extract_scalar(names[1], 16), f"fmov w11, s16", f"mov {destination_core}, w11"]
            return _result(lines, reads={names[1]}, writes={names[0]})

    if len(operands) == 3 and names[0] and names[1] and names[2]:
        if _scalar_shape(names[0]) and names[0].startswith("d"):
            first_lines, first = _core_source(names[1], instance, context, "w11")
            second_lines, second = _core_source(names[2], instance, context, "w12")
            if first is None or second is None:
                return None
            lines = [*first_lines, *second_lines]
            if first != "w11":
                lines.append(f"mov w11, {first}")
            if second != "w12":
                lines.append(f"mov w12, {second}")
            lines.extend(("mov x13, x11", "orr x13, x13, x12, lsl #32", "fmov d16, x13", *_insert_scalar(names[0], 16)))
            return _result(lines, reads={names[1], names[2]}, writes={names[0]})
        first = _core_destination(names[0], context)
        second = _core_destination(names[1], context)
        if first is not None and second is not None and _scalar_shape(names[2]) and names[2].startswith("d"):
            lines = [*_extract_scalar(names[2], 16), "fmov x11, d16", f"mov {first}, w11", "lsr x11, x11, #32", f"mov {second}, w11"]
            return _result(lines, reads={names[2]}, writes={names[0], names[1]})

    if len(operands) == 2 and names[0] and _vector_shape(names[0]) and (_is_imm(operands[1]) or _is_fp(operands[1])):
        bits = _datatype_bits(decoded, default=32)
        value = int(operands[1].imm) if _is_imm(operands[1]) else struct.unpack("<I", struct.pack("<f", float(operands[1].fp)))[0]
        arrangement = _arrangement(names[0], bits)
        if arrangement is None:
            return None
        direct = _vector_immediate(names[0], bits, value)
        if direct is not None:
            return _result(list(direct), writes={names[0]})
        lines = [*_load_u32("w11", value), f"dup v16.{arrangement}, w11"]
        lines.extend(_insert_vector(names[0], 16) or ())
        return _result(lines, writes={names[0]})
    return None


def _emit_duplicate(decoded: Any, instance: TemplateInstance, context: TemplateContext) -> TemplateResult | None:
    ins = decoded.instruction
    operands = list(ins.operands)
    if len(operands) != 2 or not all(_is_reg(item) for item in operands):
        return None
    bits = _datatype_bits(decoded)
    element = _decode_vdup_element_lane(instance)
    if element is not None:
        encoded_bits, lane_index, destination, source = element
        if bits != encoded_bits:
            return None
    else:
        destination = str(_reg_name(ins, operands[0]))
        source = str(_reg_name(ins, operands[1]))
    arrangement = _arrangement(destination, bits)
    if arrangement is None:
        return None
    source_lines, core = _core_source(source, instance, context, "w11")
    if core is not None:
        lines = [*source_lines, f"dup v16.{arrangement}, {core}"]
    else:
        if element is None:
            return None
        lane = _vector_lane(source, lane_index, bits)
        if lane is None:
            return None
        width, vector, index = lane
        lines = [f"dup v16.{arrangement}, v{vector}.{width}[{index}]"]
    lines.extend(_insert_vector(destination, 16) or ())
    return _result(lines, reads={source}, writes={destination})


def _emit_status(instance, context, family):
    try:
        decoded = context.decode(instance)
    except UnsupportedEncoding:
        return emit_unsupported_trap(instance, context)
    if (decoded.mnemonic != family or decoded.unpredictable is not None
            or len(decoded.operands) != 2):
        return emit_unsupported_trap(instance, context)

    def name(operand):
        if isinstance(operand, Reg):
            return f"r{operand.n}"
        return operand.name if isinstance(operand, SysReg) else ""

    destination, source = map(name, decoded.operands)
    if family == "vmrs":
        result = _vmrs(destination, source, context)
    else:
        result = _vmsr(destination, source, instance, context)
    if result is None:
        return emit_unsupported_trap(instance, context)
    return wrap_condition_skip(result, decoded.cond, context)


def _vmrs(destination, source, context):
    if destination == "apsr_nzcv" and source == "fpscr":
        return _result(["ldr w11, [x15, #0]", "msr nzcv, x11"], reads={"fpscr"}, writes={"nzcv"})
    mapped = _core_destination(destination, context)
    if mapped is not None and source == "fpscr":
        return _result(["ldr w11, [x15, #0]", f"mov {mapped}, w11"], reads={"fpscr"}, writes={destination})
    return None


def _vmsr(destination, source_name, instance, context):
    source_lines, source = _core_source(source_name, instance, context, "w11")
    if destination != "fpscr" or source is None:
        return None
    lines = [*source_lines, f"str {source}, [x15, #0]", *restore_guest_fpscr(source)]
    return _result(lines, reads={source_name}, writes={"fpscr"})


def _emit_scalar_memory(register: VReg, memory: Mem, load: bool,
                        instance: TemplateInstance, context: TemplateContext) -> TemplateResult | None:
    name = f"{register.kind}{register.n}"
    address = _semantic_address(memory, instance, context)
    if address is None:
        return None
    lines = [*address.lines, *memory_alignment_guard(4, context)]
    if load:
        lines.extend((f"ldr {register.kind}16, [{address.host}]", *_insert_scalar(name, 16)))
    else:
        lines.extend((*_extract_scalar(name, 16), f"str {register.kind}16, [{address.host}]"))
    reads = set(address.reads)
    writes: set[str] = set()
    if load:
        writes.add(name)
    else:
        reads.add(name)
    return _result(lines, reads=reads, writes=writes, memory="read" if load else "write")


def _emit_multi_memory(decoded: Any, instance: TemplateInstance, context: TemplateContext) -> TemplateResult | None:
    ins = decoded.instruction
    operands = list(ins.operands)
    load = decoded.mnemonic in {"vldmia", "vldmdb", "vpop"}
    alias = decoded.mnemonic in {"vpush", "vpop"}
    if alias:
        base_name = "sp"
        registers = operands
        mode = "db" if decoded.mnemonic == "vpush" else "ia"
        writeback = True
    else:
        if len(operands) < 2 or not _is_reg(operands[0]):
            return None
        base_name = str(_reg_name(ins, operands[0]))
        registers = operands[1:]
        mode = "db" if decoded.mnemonic.endswith("db") else "ia"
        writeback = bool(ins.writeback)
    names = [str(_reg_name(ins, item)) for item in registers if _is_reg(item)]
    if len(names) != len(registers) or not names or any(_scalar_shape(name) is None for name in names):
        return None
    widths = [4 if name.startswith("s") else 8 for name in names]
    if len(set(widths)) != 1:
        return None
    total = sum(widths)
    base_lines, base = _core_source(base_name, instance, context, "w6")
    destination = _guest_destination_name(base_name, context)
    if base is None or writeback and destination is None:
        return None
    delta = -total if mode == "db" else 0
    lines = [*base_lines, *_add_signed("w8", base, delta), "add x12, x28, w8, uxtw",
             *memory_alignment_guard(4, context)]
    for index, name in enumerate(names):
        offset = index * widths[0]
        if load:
            lines.extend((f"ldr {name[0]}16, [x12, #{offset}]", *_insert_scalar(name, 16)))
        else:
            lines.extend((*_extract_scalar(name, 16), f"str {name[0]}16, [x12, #{offset}]"))
    if writeback:
        lines.extend(_add_signed(str(destination), base, -total if mode == "db" else total))
    reads = {base_name}
    writes = set(names) if load else set()
    if not load:
        reads.update(names)
    if writeback:
        writes.add(base_name)
    return _result(lines, reads=reads, writes=writes, memory="read" if load else "write")


def _emit_structure_memory(decoded: Any, instance: TemplateInstance, context: TemplateContext) -> TemplateResult | None:
    ins = decoded.instruction
    operands = list(ins.operands)
    memory_index = next((i for i, item in enumerate(operands) if _is_mem(item)), -1)
    if memory_index <= 0 or memory_index != len(operands) - 1:
        return None
    registers = operands[:memory_index]
    capstone_names = [str(_reg_name(ins, item)) for item in registers if _is_reg(item)]
    if len(capstone_names) != len(registers) or any(not name.startswith("d") for name in capstone_names):
        return None
    memory = operands[memory_index]
    base_name = ins.reg_name(memory.mem.base).lower()
    base_lines, base = _core_source(base_name, instance, context, "w6")
    base_destination = _guest_destination_name(base_name, context)
    if base is None or bool(ins.writeback) and base_destination is None:
        return None
    lane_form = _is_structure_lane_encoding(instance)
    lane_descriptor = _decode_structure_lane(instance, decoded.mnemonic) if lane_form else None
    if lane_form and lane_descriptor is None:
        return None
    if lane_descriptor is not None:
        element_bits, lane, names_tuple = lane_descriptor
        names = list(names_tuple)
        if capstone_names != names:
            return None
    else:
        element_bits = _datatype_bits(decoded)
        lane = -1
        names = capstone_names
    if decoded.mnemonic in {"vld2", "vst2"} and lane < 0 and (element_bits != 32 or len(names) != 4):
        return None
    transfer = len(names) * (element_bits // 8) if lane >= 0 else len(names) * 8
    load = decoded.mnemonic.startswith("vld")
    try:
        if lane_descriptor is not None:
            # The lane descriptor above independently validates all selector
            # bits, including the supported vld2/vst2 lane forms not admitted
            # by the AD-1 general decoder. A nonzero hint aligns the complete
            # single-lane structure, not each individual element.
            word = _a32_word(instance)
            assert word is not None
            lane_shift = {8: 1, 16: 2, 32: 3}[element_bits]
            hint = (word >> 4) & ((1 << lane_shift) - 1)
            alignment = transfer if hint else 1
        else:
            alignment = structure_memory_alignment(instance.encoding, instance.isa, decoded.mnemonic)
    except (UnsupportedEncoding, ValueError):
        return None
    lines = [*base_lines, "add x12, x28, " + base + ", uxtw",
             *memory_alignment_guard(alignment, context)]
    if lane >= 0:
        scalar = {8: "b", 16: "h", 32: "s", 64: "d"}[element_bits]
        for offset, name in enumerate(names):
            vector_lane = _vector_lane(name, lane, element_bits)
            if vector_lane is None:
                return None
            width, vector, index = vector_lane
            address = f"[x12, #{offset * (element_bits // 8)}]"
            if load:
                lines.extend((f"ldr {scalar}16, {address}", f"mov v{vector}.{width}[{index}], v16.{width}[0]"))
            else:
                lines.extend((f"mov v16.{width}[0], v{vector}.{width}[{index}]", f"str {scalar}16, {address}"))
    elif decoded.mnemonic in {"vld1", "vst1"}:
        for index, name in enumerate(names):
            if load:
                lines.extend((f"ldr d16, [x12, #{index * 8}]", *(_insert_vector(name, 16) or ())))
            else:
                extracted = _extract_vector(name, 16)
                if extracted is None:
                    return None
                lines.extend((*extracted[0], f"str d16, [x12, #{index * 8}]"))
    else:
        first_pair = names[:2]
        second_pair = names[2:]
        if any(int(pair[1:]) + 1 != int(group[1][1:]) for pair, group in ((first_pair[0], first_pair), (second_pair[0], second_pair))):
            return None
        if load:
            lines.append("ld2 {v16.4s, v17.4s}, [x12]")
            for name, scratch in zip(names, (16, 16, 17, 17), strict=True):
                half = int(name[1:]) & 1
                vector, lane_index = divmod(int(name[1:]), 2)
                lines.append(f"mov v{vector}.d[{lane_index}], v{scratch}.d[{half}]")
        else:
            for name, scratch in zip(names, (16, 16, 17, 17), strict=True):
                vector, lane_index = divmod(int(name[1:]), 2)
                half = int(name[1:]) & 1
                lines.append(f"mov v{scratch}.d[{half}], v{vector}.d[{lane_index}]")
            lines.append("st2 {v16.4s, v17.4s}, [x12]")
    if bool(ins.writeback):
        lines.extend(_add_signed(str(base_destination), base, transfer))
    reads = {base_name}
    writes = set(names) if load else set()
    if not load:
        reads.update(names)
    if bool(ins.writeback):
        writes.add(base_name)
    return _result(lines, reads=reads, writes=writes, memory="read" if load else "write")


def _emit_neon(decoded: Any, instance: TemplateInstance, context: TemplateContext) -> TemplateResult | None:
    del instance, context
    ins = decoded.instruction
    operands = list(ins.operands)
    names = [_reg_name(ins, item) if _is_reg(item) else None for item in operands]
    bits = _datatype_bits(decoded, default=8)

    if decoded.mnemonic in {"vand", "vorr"} and len(names) == 3 and all(names):
        return _emit_vector_binary([str(item) for item in names], "and" if decoded.mnemonic == "vand" else "orr", 8)
    if decoded.mnemonic == "vceq" and len(names) == 3 and all(names):
        return _emit_vector_binary([str(item) for item in names], "cmeq", bits)
    if decoded.mnemonic == "vclt" and len(operands) == 3 and names[0] and names[1] and _is_imm(operands[2]) and int(operands[2].imm) == 0:
        return _emit_vector_unary(str(names[0]), str(names[1]), "cmlt", bits, immediate_zero=True)
    if decoded.mnemonic == "vmvn" and len(operands) == 2 and names[0]:
        if names[1]:
            return _emit_vector_unary(str(names[0]), str(names[1]), "not", 8)
        if _is_imm(operands[1]):
            arrangement = _arrangement(str(names[0]), bits)
            if arrangement is None:
                return None
            direct = _vector_immediate(str(names[0]), bits, ~int(operands[1].imm))
            if direct is not None:
                return _result(list(direct), writes={str(names[0])})
            lines = [*_load_u32("w11", int(operands[1].imm)), f"dup v16.{arrangement}, w11", "not v16.16b, v16.16b"]
            lines.extend(_insert_vector(str(names[0]), 16) or ())
            return _result(lines, writes={str(names[0])})
    if decoded.mnemonic == "vbic" and len(operands) == 3 and all(names):
        return _emit_vector_binary([str(item) for item in names], "bic", 8)
    if decoded.mnemonic == "vbic" and len(operands) == 2 and names[0] and _is_imm(operands[1]):
        destination = str(names[0]); arrangement = _arrangement(destination, bits)
        extracted = _extract_vector(destination, 16)
        if arrangement is None or extracted is None:
            return None
        lines = [*extracted[0], *_load_u32("w11", int(operands[1].imm)), f"dup v17.{arrangement}, w11", "bic v16.16b, v16.16b, v17.16b"]
        lines.extend(_insert_vector(destination, 16) or ())
        return _result(lines, reads={destination}, writes={destination})
    if decoded.mnemonic == "vext" and len(operands) == 4 and all(names[:3]) and _is_imm(operands[3]):
        destination, left, right = (str(item) for item in names[:3])
        a = _extract_vector(left, 16); b = _extract_vector(right, 17)
        if a is None or b is None or _vector_shape(destination) is None or _vector_shape(left)[0] != _vector_shape(destination)[0] or _vector_shape(right)[0] != _vector_shape(destination)[0]:
            return None
        width = "16b" if destination.startswith("q") else "8b"
        amount = int(operands[3].imm) * (bits // 8)
        lines = [*a[0], *b[0], f"ext v18.{width}, v16.{width}, v17.{width}, #{amount}"]
        lines.extend(_insert_vector(destination, 18) or ())
        return _result(lines, reads={left, right}, writes={destination})
    if decoded.mnemonic == "vrev64" and len(names) == 2 and all(names):
        return _emit_vector_unary(str(names[0]), str(names[1]), "rev64", bits)
    if decoded.mnemonic == "vshr" and len(operands) == 3 and names[0] and names[1] and _is_imm(operands[2]):
        return _emit_vector_unary(str(names[0]), str(names[1]), "ushr", bits, immediate=int(operands[2].imm))
    if decoded.mnemonic == "vmovl" and len(names) == 2 and all(names):
        destination, source = str(names[0]), str(names[1]); extracted = _extract_vector(source, 17)
        if not destination.startswith("q") or extracted is None or source.startswith("q"):
            return None
        signed = _suffix(decoded).startswith("s")
        output_bits = bits * 2
        output_arrangement = _arrangement(destination, output_bits)
        input_arrangement = _arrangement(source, bits)
        if output_arrangement is None or input_arrangement is None:
            return None
        operation = "sxtl" if signed else "uxtl"
        lines = [*extracted[0], f"{operation} v18.{output_arrangement}, v17.{input_arrangement}"]
        lines.extend(_insert_vector(destination, 18) or ())
        return _result(lines, reads={source}, writes={destination})
    if decoded.mnemonic == "vmovn" and len(names) == 2 and all(names):
        destination, source = str(names[0]), str(names[1]); extracted = _extract_vector(source, 17)
        if not destination.startswith("d") or extracted is None or not source.startswith("q"):
            return None
        output_bits = bits // 2
        output_arrangement = _arrangement(destination, output_bits)
        input_arrangement = _arrangement(source, bits)
        if output_arrangement is None or input_arrangement is None:
            return None
        lines = [*extracted[0], f"xtn v18.{output_arrangement}, v17.{input_arrangement}"]
        lines.extend(_insert_vector(destination, 18) or ())
        return _result(lines, reads={source}, writes={destination})
    return None


def _emit_vector_binary(names: list[str], operation: str, bits: int) -> TemplateResult | None:
    if len(names) != 3:
        return None
    destination, left, right = names
    left_value = _extract_vector(left, 16); right_value = _extract_vector(right, 17)
    arrangement = _arrangement(destination, bits)
    if left_value is None or right_value is None or arrangement is None:
        return None
    if _arrangement(left, bits) != arrangement or _arrangement(right, bits) != arrangement:
        return None
    lines = [*left_value[0], *right_value[0], f"{operation} v18.{arrangement}, v16.{arrangement}, v17.{arrangement}"]
    lines.extend(_insert_vector(destination, 18) or ())
    return _result(lines, reads={left, right}, writes={destination})


def _emit_vector_unary(destination: str, source: str, operation: str, bits: int,
                       *, immediate: int | None = None, immediate_zero: bool = False) -> TemplateResult | None:
    value = _extract_vector(source, 16); arrangement = _arrangement(destination, bits)
    if value is None or arrangement is None or _arrangement(source, bits) != arrangement:
        return None
    tail = ", #0" if immediate_zero else (f", #{immediate}" if immediate is not None else "")
    lines = [*value[0], f"{operation} v18.{arrangement}, v16.{arrangement}{tail}"]
    lines.extend(_insert_vector(destination, 18) or ())
    return _result(lines, reads={source}, writes={destination})


def _datatype_bits(decoded: Any, *, default: int | None = None) -> int:
    suffix = _suffix(decoded)
    digits = "".join(character for character in suffix if character.isdigit())
    if digits:
        value = int(digits)
        if value in {8, 16, 32, 64}:
            return value
    if default is not None:
        return default
    raise ValueError("instruction has no supported datatype width")


def _vector_lane(name: str, lane: int, bits: int) -> tuple[str, int, int] | None:
    shape = _vector_shape(name)
    if shape is None or lane < 0 or bits not in {8, 16, 32, 64}:
        return None
    kind, number = shape
    byte_offset = (number * (16 if kind == "q" else 8)) + lane * (bits // 8)
    if byte_offset < 0 or byte_offset + bits // 8 > 256:
        return None
    vector, within = divmod(byte_offset, 16)
    if within % (bits // 8):
        return None
    return ({8: "b", 16: "h", 32: "s", 64: "d"}[bits], vector, within // (bits // 8))


def _core_source(name: str, instance: TemplateInstance, context: TemplateContext,
                 scratch: str) -> tuple[tuple[str, ...], str | None]:
    return _guest_source(name, instance, context, scratch)


def _core_destination(name: str, context: TemplateContext) -> str | None:
    return _guest_destination_name(name, context)


def _load_integer(register: str, value: int) -> tuple[str, ...]:
    bits = 32 if register.startswith("w") else 64
    value &= (1 << bits) - 1
    lines = [f"movz {register}, #{value & 0xffff}"]
    for shift in range(16, bits, 16):
        lines.append(f"movk {register}, #{(value >> shift) & 0xffff}, lsl #{shift}")
    return tuple(lines)


def _is_fp(operand: Any) -> bool:
    return int(operand.type) == int(arm_const.ARM_OP_FP)

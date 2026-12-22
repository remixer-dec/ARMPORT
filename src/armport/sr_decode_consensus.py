"""Field-level consensus between the SR decoder and Capstone detail.

Older SR templates (A5-A7) read Capstone's structured detail.  This module
converts exactly the Capstone fields those templates consume into the SR
decoder's record and compares them field by field.  A disagreement names the
field class (for example ``setflags`` or ``operand[0].lane``) so the gate can
prove whether a template depends on the wrong value.

The SR decoder itself is independently checked against GNU objdump
(:mod:`armport.sr_decode_gnu`); Capstone text is never used as evidence here.
"""

from __future__ import annotations

import struct
from collections.abc import Mapping
from dataclasses import dataclass, fields, replace
from functools import lru_cache
from typing import Any

from capstone import CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_LITTLE_ENDIAN, CS_MODE_THUMB, Cs
from capstone import arm_const as A

from .sr_decode import (
    CONDITIONS, Coproc, Decoded, Imm, Mem, Reg, RegList, Shifted, SysReg, Target,
    UnsupportedEncoding, decode, thumb_it_prefix,
)
from .sr_decode_types import ElementList, Scalar, VReg, VRegList


SR_DECODE_CONSENSUS_SCHEMA_VERSION = 1

_CC = {
    int(A.ARM_CC_EQ): "eq", int(A.ARM_CC_NE): "ne", int(A.ARM_CC_HS): "cs",
    int(A.ARM_CC_LO): "cc", int(A.ARM_CC_MI): "mi", int(A.ARM_CC_PL): "pl",
    int(A.ARM_CC_VS): "vs", int(A.ARM_CC_VC): "vc", int(A.ARM_CC_HI): "hi",
    int(A.ARM_CC_LS): "ls", int(A.ARM_CC_GE): "ge", int(A.ARM_CC_LT): "lt",
    int(A.ARM_CC_GT): "gt", int(A.ARM_CC_LE): "le",
}
_SHIFT = {
    int(A.ARM_SFT_LSL): ("lsl", False), int(A.ARM_SFT_LSR): ("lsr", False),
    int(A.ARM_SFT_ASR): ("asr", False), int(A.ARM_SFT_ROR): ("ror", False),
    int(A.ARM_SFT_RRX): ("rrx", False), int(A.ARM_SFT_LSL_REG): ("lsl", True),
    int(A.ARM_SFT_LSR_REG): ("lsr", True), int(A.ARM_SFT_ASR_REG): ("asr", True),
    int(A.ARM_SFT_ROR_REG): ("ror", True), int(A.ARM_SFT_RRX_REG): ("rrx", True),
}
_CORE = {f"r{index}": index for index in range(16)}
_CORE.update({"sb": 9, "sl": 10, "fp": 11, "ip": 12, "sp": 13, "lr": 14, "pc": 15})
_DP = frozenset({
    "and", "eor", "sub", "rsb", "add", "adc", "sbc", "rsc", "orr", "bic",
})


class CapstoneUnmapped(ValueError):
    """Capstone's detail uses a shape this adapter does not model."""


@dataclass(frozen=True, slots=True)
class FieldDisagreement:
    field: str
    sr: object
    capstone: object


@dataclass(frozen=True, slots=True)
class ConsensusResult:
    status: str  # agree, disagree, capstone_unmapped, sr_unsupported, capstone_undecodable
    family: str
    disagreements: tuple[FieldDisagreement, ...] = ()
    detail: str | None = None


@lru_cache(maxsize=2)
def _capstone(thumb: bool) -> Cs:
    decoder = Cs(CS_ARCH_ARM, (CS_MODE_THUMB if thumb else CS_MODE_ARM) | CS_MODE_LITTLE_ENDIAN)
    decoder.detail = True
    return decoder


def capstone_instruction(isa: str, encoding: bytes, address: int,
                         it_cond: str | None = None) -> Any:
    prefix = thumb_it_prefix(it_cond) if isa != "A32" and it_cond is not None else b""
    decoded = list(_capstone(isa != "A32").disasm(prefix + encoding, address - len(prefix)))
    if len(decoded) != (2 if prefix else 1) or int(decoded[-1].size) != len(encoding):
        return None
    return decoded[-1]


# --------------------------------------------------------------------------
# Capstone detail -> SR record (only template-consumed fields)
# --------------------------------------------------------------------------


def _core(ins: Any, register: int) -> int:
    name = ins.reg_name(register).lower()
    if name not in _CORE:
        raise CapstoneUnmapped(f"not a core register: {name}")
    return _CORE[name]


def _vreg(ins: Any, register: int) -> VReg:
    name = ins.reg_name(register).lower()
    if name[:1] in {"s", "d", "q"} and name[1:].isdigit():
        return VReg(name[0], int(name[1:]))
    raise CapstoneUnmapped(f"not an extension register: {name}")


def _is(operand: Any, kind: str) -> bool:
    return int(operand.type) == int(getattr(A, f"ARM_OP_{kind}"))


def _mnemonic_parts(ins: Any) -> tuple[str, str | None, bool, tuple[str, ...]]:
    text = str(ins.mnemonic).lower()
    stem, _, suffix = text.partition(".")
    datatypes = tuple(value for value in suffix.split(".") if value and value not in {"w", "n"})
    cond = _CC.get(int(ins.cc))
    if cond and stem.endswith(cond):
        stem = stem[: -len(cond)]
    elif cond == "cs" and stem.endswith("hs"):
        stem = stem[:-2]
    elif cond == "cc" and stem.endswith("lo"):
        stem = stem[:-2]
    setflags = bool(ins.update_flags)
    return stem, cond, setflags, datatypes


def capstone_record(isa: str, encoding: bytes, address: int,
                    it_cond: str | None = None) -> Decoded:
    """Rebuild an SR-shaped record from the Capstone fields templates consume."""

    ins = capstone_instruction(isa, encoding, address, it_cond)
    if ins is None:
        raise CapstoneUnmapped("capstone did not decode exactly one instruction")
    stem, cond, setflags, datatypes = _mnemonic_parts(ins)
    ops = list(ins.operands)
    word = int.from_bytes(encoding, "little")
    base = stem
    if setflags and stem.endswith("s") and stem[:-1] in _DP | {
            "mov", "mvn", "orn", "mul", "mla", "lsl", "lsr", "asr", "ror", "rrx", "umull",
            "smull", "umlal", "smlal", "neg"}:
        base = stem[:-1]
    if base == "neg":
        base = "rsb"
    if isa == "T16" and stem.startswith("it") and len(stem) <= 5 and set(stem[2:]) <= {"t", "e"}:
        if cond is None and ins.op_str != "al":
            raise CapstoneUnmapped("invalid Capstone IT condition")
        first = CONDITIONS.index(cond or "al")
        suffix = stem[2:]
        mask = 1 << (3 - len(suffix))
        for slot, letter in enumerate(suffix, 1):
            mask |= ((first & 1) ^ (letter == "e")) << (4 - slot)
        base, cond, operands = "it", None, [Imm(first), Imm(mask)]
    else:
        operands = _convert_operands(ins, base, ops, isa)
        if isa != "A32" and base in {"adr", "addw", "subw"}:
            if base == "adr":
                operands.insert(1, Reg(15))
            base = "sub" if base == "subw" else "add"
    writeback = bool(ins.writeback)
    if base in {"push", "pop"}:
        writeback = True
    return Decoded(isa=isa, address=address, size=len(encoding), raw=word, mnemonic=base,
                   cond=cond, setflags=setflags, operands=tuple(operands),
                   datatypes=datatypes, writeback=writeback)


def _convert_operands(ins: Any, base: str, ops: list[Any], isa: str) -> list[Any]:
    result: list[Any] = []
    index = 0
    while index < len(ops):
        operand = ops[index]
        if _is(operand, "MEM"):
            trailing = ops[index + 1:]
            result.append(_memory(ins, operand, trailing))
            break
        result.append(_single_operand(ins, operand, base, isa))
        index += 1
    return result


def _single_operand(ins: Any, operand: Any, base: str, isa: str) -> Any:
    if _is(operand, "REG"):
        name = ins.reg_name(operand.reg).lower()
        if name in {"apsr_nzcv", "fpscr", "fpexc", "fpsid", "mvfr0", "mvfr1", "mvfr2"}:
            return SysReg(name)
        if name in _CORE:
            number = _CORE[name]
            shift_type = int(operand.shift.type)
            if shift_type:
                kind, by_register = _SHIFT[shift_type]
                if by_register:
                    return Shifted(number, kind,
                                   amount_reg=_core(ins, int(operand.shift.value)))
                if kind == "rrx":
                    return Shifted(number, "rrx", 1)
                return Shifted(number, kind, int(operand.shift.value))
            return Reg(number)
        vector = _vreg(ins, operand.reg)
        lane = int(operand.vector_index)
        if lane >= 0:
            if vector.kind != "d":
                raise CapstoneUnmapped("lane on non-D register")
            return Scalar(vector.n, lane)
        return vector
    if _is(operand, "IMM") or _is(operand, "PIMM") or _is(operand, "CIMM"):
        return Imm(int(operand.imm) & 0xFFFF_FFFF if int(operand.imm) >= 0 else int(operand.imm))
    if _is(operand, "FP"):
        return ("fp", float(operand.fp))
    if _is(operand, "SYSREG"):
        tokens = [value.strip().lower() for value in str(ins.op_str).split(",")]
        known = [value for value in tokens if value in {"fpscr", "fpexc", "fpsid", "mvfr0",
                                                          "mvfr1", "mvfr2", "apsr_nzcv"}]
        if not known:
            raise CapstoneUnmapped("unnamed system register")
        return SysReg(known[-1] if base == "vmrs" else known[0])
    raise CapstoneUnmapped(f"operand type {int(operand.type)}")


def _memory(ins: Any, operand: Any, trailing: list[Any]) -> Mem:
    mem = operand.mem
    base = _core(ins, mem.base)
    subtracted = bool(getattr(operand, "subtracted", False))
    shift_type = int(operand.shift.type)
    shift_kind = None
    shift_amount = 0
    if shift_type:
        shift_kind, by_register = _SHIFT[shift_type]
        if by_register:
            raise CapstoneUnmapped("register-shifted memory index")
        shift_amount = int(operand.shift.value)
    writeback = bool(ins.writeback)
    if trailing:
        if len(trailing) != 1:
            raise CapstoneUnmapped("multiple post-index operands")
        post = trailing[0]
        if _is(post, "IMM"):
            raw = int(post.imm)
            add = not (bool(getattr(post, "subtracted", False)) or raw < 0)
            return Mem(base, imm=abs(raw), add=add, index=False, wback=True)
        if _is(post, "REG"):
            post_shift = int(post.shift.type)
            kind = None
            amount = 0
            if post_shift:
                kind, by_register = _SHIFT[post_shift]
                if by_register:
                    raise CapstoneUnmapped("register-shifted post index")
                amount = int(post.shift.value)
            return Mem(base, reg=_core(ins, post.reg), shift_kind=kind, shift_amount=amount,
                       add=not bool(getattr(post, "subtracted", False)), index=False,
                       wback=True)
        raise CapstoneUnmapped("post-index operand type")
    if mem.index:
        return Mem(base, reg=_core(ins, mem.index), shift_kind=shift_kind,
                   shift_amount=shift_amount, add=not subtracted, index=True, wback=writeback)
    disp = int(mem.disp)
    return Mem(base, imm=abs(disp), add=disp >= 0 and not subtracted, index=True,
               wback=writeback)


# --------------------------------------------------------------------------
# Normalization of representational (not semantic) differences
# --------------------------------------------------------------------------


def _flatten(decoded: Decoded, operands: list[Any]) -> list[Any]:
    flat: list[Any] = []
    for operand in operands:
        if isinstance(operand, RegList):
            flat.extend(Reg(value) for value in operand.regs)
        elif isinstance(operand, VRegList):
            count = operand.count
            if decoded.variant == "fldmx":
                count = operand.count
            flat.extend(VReg(operand.kind, operand.first + index) for index in range(count))
        elif isinstance(operand, ElementList):
            # Capstone gives all-lanes lists as plain registers.
            if operand.lane is None or operand.lane < 0:
                flat.extend(VReg("d", value) for value in operand.regs)
            else:
                flat.extend(Scalar(value, operand.lane) for value in operand.regs)
        elif isinstance(operand, Coproc):
            fields_map = dict(operand.fields)
            name = decoded.mnemonic
            if name.startswith(("mrc", "mcr")):
                flat.extend((Imm(fields_map["coproc"]), Imm(fields_map["opc1"]),
                             Reg(fields_map["rt"]), Imm(fields_map["crn"]),
                             Imm(fields_map["crm"]), Imm(fields_map["opc2"])))
            elif name.startswith("cdp"):
                flat.extend((Imm(fields_map["coproc"]), Imm(fields_map["opc1"]),
                             Imm(fields_map["crd"]), Imm(fields_map["crn"]),
                             Imm(fields_map["crm"]), Imm(fields_map["opc2"])))
            elif "coproc" in fields_map:
                flat.extend((Imm(fields_map["coproc"]), Imm(fields_map["crd"])))
            else:
                flat.append(operand)
        else:
            flat.append(operand)
    return flat


def _normalize_sr(decoded: Decoded, capstone: Decoded) -> Decoded:
    """Project the SR record onto the shapes Capstone can express."""

    operands = list(decoded.operands)
    mnemonic = decoded.mnemonic
    if decoded.isa == "T16":
        if mnemonic in {"and", "eor", "adc", "sbc", "orr", "bic", "lsl", "lsr", "asr",
                        "ror"} and len(operands) == 3 and isinstance(operands[2], Reg):
            operands = [operands[0], operands[2]]
        elif mnemonic in {"add", "sub"} and decoded.variant in {"imm8"}:
            operands = [operands[0], operands[2]]
        elif mnemonic == "add" and decoded.variant == "t16_hi" and operands[2] != Reg(13):
            operands = [operands[0], operands[2]]
        elif mnemonic == "add" and decoded.variant == "t16_hi":
            operands = [operands[0], Reg(13), operands[0]]
        elif mnemonic in {"add", "sub"} and decoded.variant == "sp" and operands[0] == Reg(13) \
                and operands[1] == Reg(13):
            operands = [operands[0], operands[2]]
    if mnemonic in {"push", "pop"} and capstone.mnemonic in {"str", "ldr"}:
        (register,) = operands[0].regs
        mnemonic = capstone.mnemonic
        if mnemonic == "str":
            operands = [Reg(register), Mem(13, imm=4, add=False, index=True, wback=True)]
        else:
            operands = [Reg(register), Mem(13, imm=4, add=True, index=False, wback=True)]
    if mnemonic in {"dmb", "dsb", "isb"}:
        operands = []
    if mnemonic == "vmov" and decoded.variant == "imm":
        imm8 = operands[1].value
        if decoded.datatypes == ("f64",):
            from .sr_decode_simd import vfp_expand_imm64

            value = struct.unpack("<d", vfp_expand_imm64(imm8).to_bytes(8, "little"))[0]
        else:
            from .sr_decode_simd import vfp_expand_imm32

            value = struct.unpack("<f", vfp_expand_imm32(imm8).to_bytes(4, "little"))[0]
        operands[1] = ("fp", float(value))
    if mnemonic in {"vcmp", "vcmpe"} and decoded.variant == "zero":
        operands[1] = ("fp", 0.0)
    setflags = decoded.setflags
    if mnemonic == "vmrs" and operands and operands[0] == SysReg("apsr_nzcv"):
        # Capstone's update_flags marks the NZCV write of VMRS APSR_nzcv.
        setflags = True
    if decoded.variant.startswith("cmode"):
        value = operands[1].value
        dt = decoded.datatypes[0]
        if dt == "f32":
            operands[1] = ("fp", float(struct.unpack("<f", (value & 0xFFFF_FFFF).to_bytes(4, "little"))[0]))
        elif dt == "i8":
            operands[1] = Imm(value & 0xFF)
        elif dt == "i16":
            operands[1] = Imm(value & 0xFFFF)
        elif dt == "i32":
            operands[1] = Imm(value & 0xFFFF_FFFF)
    operands = _flatten(decoded, operands)
    normalized_memory: list[Any] = []
    for operand in operands:
        if isinstance(operand, Mem) and operand.reg is None and operand.imm is None \
                and operand.align is None:
            operand = replace(operand, imm=0)
        if isinstance(operand, Mem) and operand.imm == 0 and operand.reg is None:
            operand = replace(operand, add=True)
        if isinstance(operand, Mem) and operand.reg is not None and any(
                isinstance(value, ElementList) for value in decoded.operands):
            # Capstone gives the register post-increment as a post-index operand.
            operand = replace(operand, index=False)
        normalized_memory.append(operand)
    return replace(decoded, mnemonic=mnemonic, operands=tuple(normalized_memory), variant="",
                   cond=None if decoded.cond == "al" else decoded.cond,
                   control=None, unpredictable=None, setflags=setflags,
                   datatypes=_sr_datatypes(decoded))


def _sr_datatypes(decoded: Decoded) -> tuple[str, ...]:
    """Datatype suffixes as Capstone spells them in the mnemonic."""

    if decoded.mnemonic in {"vldr", "vstr"}:
        return ()
    if decoded.mnemonic in {"vld1", "vst1", "vld2", "vst2", "vrev64"}:
        return decoded.datatypes
    return decoded.datatypes


def _normalize_capstone(record: Decoded, sr: Decoded) -> Decoded:
    operands = list(record.operands)
    # Capstone spells MOV-with-shift as the shift alias with a shifted source.
    if record.mnemonic in {"lsl", "lsr", "asr", "ror", "rrx"} and len(operands) == 2 \
            and isinstance(operands[1], Shifted):
        shifted = operands[1]
        if shifted.kind == "rrx":
            operands = [operands[0], Reg(shifted.reg)]
        elif shifted.amount_reg is not None:
            operands = [operands[0], Reg(shifted.reg), Reg(shifted.amount_reg)]
        else:
            operands = [operands[0], Reg(shifted.reg), Imm(int(shifted.amount or 0))]
    # Non-canonical rotated immediates are printed as (imm8, rotation).
    if len(operands) >= 2 and all(isinstance(value, Imm) for value in operands[-2:]) \
            and record.mnemonic in _DP | {"mov", "mvn", "tst", "teq", "cmp", "cmn"}:
        value, rotation = operands[-2].value, operands[-1].value
        rotated = ((value >> rotation) | (value << (32 - rotation))) & 0xFFFF_FFFF
        operands = operands[:-2] + [Imm(rotated)]
    # Branch targets are IMM operands in Capstone.
    if sr.operands and isinstance(sr.operands[0], Target) and operands \
            and isinstance(operands[0], Imm):
        operands = [Target(operands[0].value & 0xFFFF_FFFF, sr.operands[0].isa)]
    # VEXT: Capstone may choose a wider element; compare byte offsets.
    if record.mnemonic == "vext" and operands and isinstance(operands[-1], Imm):
        element = int(record.datatypes[0]) if record.datatypes else 8
        operands[-1] = Imm(operands[-1].value * element // 8)
    if record.mnemonic in {"vcmp", "vcmpe"} and len(operands) == 2 and operands[1] == Imm(0):
        operands[1] = ("fp", 0.0)
    normalized: list[Any] = []
    for operand in operands:
        if isinstance(operand, Imm):
            normalized.append(Imm(operand.value & 0xFFFF_FFFF))
        elif isinstance(operand, Mem) and operand.imm == 0 and operand.reg is None:
            normalized.append(replace(operand, add=True))
        else:
            normalized.append(operand)
    datatypes = record.datatypes
    if record.mnemonic == "vext":
        datatypes = ("8",)
    return replace(record, operands=tuple(normalized), datatypes=datatypes)


def _imm_value(operand: Any) -> Any:
    if isinstance(operand, Imm):
        return Imm(operand.value & 0xFFFF_FFFF)
    return operand


def compare_fields(sr: Decoded, capstone: Decoded) -> tuple[FieldDisagreement, ...]:
    differences: list[FieldDisagreement] = []
    if sr.mnemonic != capstone.mnemonic:
        differences.append(FieldDisagreement("mnemonic", sr.mnemonic, capstone.mnemonic))
    if (sr.cond or None) != (capstone.cond or None):
        differences.append(FieldDisagreement("cond", sr.cond, capstone.cond))
    if sr.setflags != capstone.setflags:
        differences.append(FieldDisagreement("setflags", sr.setflags, capstone.setflags))
    if sr.datatypes != capstone.datatypes:
        differences.append(FieldDisagreement("datatypes", sr.datatypes, capstone.datatypes))
    memory_family = any(isinstance(value, Mem) for value in sr.operands)
    if memory_family and sr.writeback != capstone.writeback and not any(
            isinstance(value, Mem) and not value.index for value in sr.operands):
        differences.append(FieldDisagreement("writeback", sr.writeback, capstone.writeback))
    left = [_imm_value(value) for value in sr.operands]
    right = [_imm_value(value) for value in capstone.operands]
    if len(left) != len(right):
        differences.append(FieldDisagreement("operand_count", len(left), len(right)))
        return tuple(differences)
    for position, (expected, actual) in enumerate(zip(left, right)):
        differences.extend(_operand_differences(f"operand[{position}]", expected, actual))
    return tuple(differences)


def _operand_differences(path: str, expected: Any, actual: Any) -> list[FieldDisagreement]:
    if expected == actual:
        return []
    if isinstance(expected, Imm) and isinstance(actual, Imm):
        return [FieldDisagreement(f"{path}.imm", expected.value, actual.value)]
    if type(expected) is not type(actual):
        kind = f"{path}.kind:{type(expected).__name__}->{type(actual).__name__}"
        return [FieldDisagreement(kind, _brief(expected), _brief(actual))]
    result = []
    for field in fields(expected):
        left = getattr(expected, field.name)
        right = getattr(actual, field.name)
        if field.name == "carry_from_rotation":
            continue
        if left != right:
            result.append(FieldDisagreement(f"{path}.{field.name}", left, right))
    return result


def _brief(value: Any) -> str:
    return repr(value)[:80]


# --------------------------------------------------------------------------
# One-instance entry point
# --------------------------------------------------------------------------


def consensus_for_instance(isa: str, encoding: bytes, address: int,
                           it_cond: str | None = None) -> ConsensusResult:
    try:
        sr = decode(isa, encoding, address, it_cond)
    except UnsupportedEncoding as error:
        return ConsensusResult("sr_unsupported", "", detail=str(error))
    try:
        capstone = capstone_record(isa, encoding, address, it_cond)
    except CapstoneUnmapped as error:
        return ConsensusResult("capstone_unmapped", sr.mnemonic, detail=str(error))
    left = _normalize_sr(sr, capstone)
    right = _normalize_capstone(capstone, left)
    if left.mnemonic in {"dmb", "dsb", "isb"}:
        option = sr.operands[0].name if sr.operands else "sy"  # type: ignore[union-attr]
        ins = capstone_instruction(isa, encoding, address, it_cond)
        text = str(ins.op_str).strip().lower() or "sy"
        if text != option:
            return ConsensusResult("disagree", sr.mnemonic,
                                   (FieldDisagreement("barrier_option", option, text),))
    differences = compare_fields(left, right)
    if differences:
        return ConsensusResult("disagree", sr.mnemonic, differences)
    return ConsensusResult("agree", sr.mnemonic)


__all__ = [
    "CapstoneUnmapped",
    "ConsensusResult",
    "FieldDisagreement",
    "capstone_instruction",
    "capstone_record",
    "compare_fields",
    "consensus_for_instance",
]


# --------------------------------------------------------------------------
# Counterfactual template proof
# --------------------------------------------------------------------------


class _OperandProxy:
    """A Capstone operand with selected fields replaced by SR truth."""

    def __init__(self, operand: Any, overrides: Mapping[str, Any]):
        self._operand = operand
        self._overrides = dict(overrides)

    def __getattr__(self, name: str) -> Any:
        if name in self._overrides:
            return self._overrides[name]
        return getattr(self._operand, name)


class _MemProxy:
    def __init__(self, mem: Any, disp: int):
        self._mem = mem
        self.disp = disp

    def __getattr__(self, name: str) -> Any:
        return getattr(self._mem, name)


class _InstructionProxy:
    def __init__(self, instruction: Any, overrides: Mapping[str, Any],
                 operand_overrides: Mapping[int, Mapping[str, Any]]):
        self._instruction = instruction
        self._overrides = dict(overrides)
        self._operand_overrides = {key: dict(value) for key, value in operand_overrides.items()}

    @property
    def operands(self) -> list[Any]:
        values = list(self._instruction.operands)
        return [
            _OperandProxy(value, self._operand_overrides[index])
            if index in self._operand_overrides else value
            for index, value in enumerate(values)
        ]

    def __getattr__(self, name: str) -> Any:
        if name in self._overrides:
            return self._overrides[name]
        return getattr(self._instruction, name)


class _DecoderProxy:
    def __init__(self, decoder: Any, overrides: Mapping[str, Any],
                 operand_overrides: Mapping[int, Mapping[str, Any]]):
        self._decoder = decoder
        self._overrides = overrides
        self._operand_overrides = operand_overrides

    def disasm(self, code: bytes, address: int) -> list[Any]:
        values = list(self._decoder.disasm(code, address))
        if values:
            values[-1] = _InstructionProxy(values[-1], self._overrides, self._operand_overrides)
        return values

    def insn_name(self, identifier: int) -> str:
        return self._decoder.insn_name(identifier)


def corrected_capstone_fields(
    isa: str, encoding: bytes, address: int, disagreements: tuple[FieldDisagreement, ...],
    it_cond: str | None = None,
) -> tuple[dict[str, Any], dict[int, dict[str, Any]]] | None:
    """Return Capstone field overrides that carry SR truth, or None if unmodeled."""

    sr = decode(isa, encoding, address, it_cond)
    ins = capstone_instruction(isa, encoding, address, it_cond)
    overrides: dict[str, Any] = {}
    operand_overrides: dict[int, dict[str, Any]] = {}
    for item in disagreements:
        field = item.field
        if field == "setflags":
            overrides["update_flags"] = sr.setflags
            continue
        if not field.startswith("operand["):
            return None
        index = int(field[len("operand["):field.index("]")])
        rest = field[field.index("]") + 1:]
        operand = list(ins.operands)[index]
        if rest in {".imm", ".align"} and _is(operand, "MEM") and any(
                isinstance(value, Mem) and value.align is not None for value in sr.operands):
            operand_overrides.setdefault(index, {})["mem"] = _MemProxy(operand.mem, 0)
            continue
        if rest.startswith(".kind:Scalar->VReg"):
            lane = next(value.lane for value in sr.operands if isinstance(value, ElementList))
            operand_overrides.setdefault(index, {})["vector_index"] = lane
            continue
        return None
    return overrides, operand_overrides


def template_depends_on_disagreement(
    registry: Any,
    instance: Any,
    context: Any,
    disagreements: tuple[FieldDisagreement, ...],
) -> bool | None:
    """Emit with Capstone's detail and with SR-corrected detail; compare text.

    Returns True when the emitted template changes (the template consumed a
    defective Capstone field), False when it is byte-identical, and None when
    the disagreement has no modeled correction.
    """

    from . import sr_templates_int

    corrections = corrected_capstone_fields(
        instance.isa, instance.encoding, context.guest_pc, disagreements, instance.it_cond)
    if corrections is None:
        return None
    overrides, operand_overrides = corrections
    original = registry.emit(instance, context)
    real = sr_templates_int._decoder

    def patched(thumb: bool) -> Any:
        return _DecoderProxy(real(thumb), overrides, operand_overrides)

    sr_templates_int._decoder = patched  # type: ignore[assignment]
    try:
        corrected = registry.emit(instance, context)
    finally:
        sr_templates_int._decoder = real  # type: ignore[assignment]
    if original.internal_error or corrected.internal_error:
        return None
    return original.lines != corrected.lines

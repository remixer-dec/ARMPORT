"""Bit-exact ARMv7 instruction decoding for the FASTPATH static recompiler.

Capstone remains ARMport's disassembler for discovery and family naming, but
its structured detail fields are not a reliable semantic source (for example
``update_flags`` on non-S A32 ADC and ``vector_index`` on lane-form VLD1).
This module decodes the exact instruction word according to the ARMv7-A
architecture and returns a small semantic record.  It is the authority for
every value-bearing field used by new SR generators and by the function
emitter.

The decoder is deliberately fail-closed: an encoding outside the implemented
tables raises :class:`UnsupportedEncoding` instead of guessing.  Its output is
cross-checked against GNU objdump text for the complete census
(``sr_decode_gnu``) and against the Capstone fields that older templates
consume (``sr_decode_consensus``).
"""

from __future__ import annotations

from dataclasses import dataclass, replace
from functools import lru_cache
from typing import Final, Union


SR_DECODE_SCHEMA_VERSION: Final = 1

CONDITIONS: Final = (
    "eq", "ne", "cs", "cc", "mi", "pl", "vs", "vc",
    "hi", "ls", "ge", "lt", "gt", "le", "al",
)
_DP_OPCODES: Final = (
    "and", "eor", "sub", "rsb", "add", "adc", "sbc", "rsc",
    "tst", "teq", "cmp", "cmn", "orr", "mov", "bic", "mvn",
)
_SHIFT_KINDS: Final = ("lsl", "lsr", "asr", "ror")


class UnsupportedEncoding(ValueError):
    """The word is outside the implemented, verified decode tables."""


# --------------------------------------------------------------------------
# Operands
# --------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Reg:
    """A core register r0-r15."""

    n: int


@dataclass(frozen=True, slots=True)
class Imm:
    """An immediate value exactly as the instruction uses it."""

    value: int
    # A32/T32 modified immediates whose rotation is nonzero update the
    # shifter carry-out in logical flag-setting forms.
    carry_from_rotation: bool = False


@dataclass(frozen=True, slots=True)
class Shifted:
    """A register shifted by an immediate (architectural amount) or register."""

    reg: int
    kind: str  # lsl, lsr, asr, ror, rrx
    amount: int | None = None
    amount_reg: int | None = None


@dataclass(frozen=True, slots=True)
class Mem:
    """A memory operand with ARM P/U/W semantics."""

    base: int
    imm: int | None = None
    reg: int | None = None
    shift_kind: str | None = None
    shift_amount: int = 0
    add: bool = True
    index: bool = True  # pre-indexed (P=1); False means post-indexed
    wback: bool = False
    align: int | None = None  # NEON alignment in bytes


@dataclass(frozen=True, slots=True)
class RegList:
    regs: tuple[int, ...]


@dataclass(frozen=True, slots=True)
class VReg:
    """An extension register: kind s/d/q."""

    kind: str
    n: int


@dataclass(frozen=True, slots=True)
class VRegList:
    """A consecutive extension-register list (VLDM/VSTM/VPUSH/VPOP)."""

    kind: str
    first: int
    count: int


@dataclass(frozen=True, slots=True)
class Scalar:
    """A D-register element ``d<n>[index]``."""

    d: int
    index: int


@dataclass(frozen=True, slots=True)
class ElementList:
    """A NEON structure list.

    ``lane`` is None for whole registers, an int for one lane, and -1 for
    all-lanes replication.
    """

    regs: tuple[int, ...]
    lane: int | None = None


@dataclass(frozen=True, slots=True)
class SysReg:
    name: str


@dataclass(frozen=True, slots=True)
class Target:
    """An immediate control target (absolute guest address, no ISA bit)."""

    address: int
    isa: str  # "arm" or "thumb"


@dataclass(frozen=True, slots=True)
class Coproc:
    """Raw coprocessor fields for the rare generic coprocessor forms."""

    fields: tuple[tuple[str, int], ...]


Operand = Union[
    Reg, Imm, Shifted, Mem, RegList, VReg, VRegList, Scalar, ElementList,
    SysReg, Target, Coproc,
]


# --------------------------------------------------------------------------
# Control metadata
# --------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class Control:
    """Architectural PC-write behavior of one instruction.

    ``pc_write`` names the ARM pseudocode helper:

    * ``branch``: BranchWritePC, ISA unchanged, bit 0 ignored (Thumb) /
      bits 1:0 ignored (ARM).
    * ``bx``: BXWritePC, ISA selected by bit 0 of the value.
    * ``load``: LoadWritePC, same as BXWritePC on ARMv7.
    * ``alu``: ALUWritePC, BXWritePC in ARM state, BranchWritePC in Thumb.
    """

    kind: str  # branch, compare_branch, table_branch, call, indirect_branch,
               # indirect_call, pc_load, pc_alu
    pc_write: str
    link: bool = False
    target: Target | None = None
    target_register: int | None = None
    return_address: int | None = None  # guest LR value written by a link


@dataclass(frozen=True, slots=True)
class Decoded:
    isa: str  # A32, T16, T32
    address: int
    size: int
    raw: int
    mnemonic: str
    cond: str | None
    setflags: bool
    operands: tuple[Operand, ...]
    datatypes: tuple[str, ...] = ()
    writeback: bool = False
    control: Control | None = None
    variant: str = ""
    unpredictable: str | None = None

    @property
    def conditional(self) -> bool:
        return (self.cond not in (None, "al")
                or (self.control is not None and self.control.kind == "compare_branch"))


# --------------------------------------------------------------------------
# Bit helpers
# --------------------------------------------------------------------------


def _bits(value: int, high: int, low: int) -> int:
    return (value >> low) & ((1 << (high - low + 1)) - 1)


def _bit(value: int, index: int) -> int:
    return (value >> index) & 1


def _sext(value: int, bits: int) -> int:
    sign = 1 << (bits - 1)
    return (value & (sign - 1)) - (value & sign)


def _ror32(value: int, amount: int) -> int:
    amount %= 32
    value &= 0xFFFF_FFFF
    return ((value >> amount) | (value << (32 - amount))) & 0xFFFF_FFFF


def _cond(value: int) -> str | None:
    if value == 14:
        return None
    if value == 15:
        raise UnsupportedEncoding("condition field 0b1111 outside unconditional space")
    return CONDITIONS[value]


def decode_shift(kind: int, imm5: int) -> tuple[str, int | None]:
    """DecodeImmShift from the ARM ARM."""

    if kind == 0:
        return "lsl", imm5
    if kind == 1:
        return "lsr", 32 if imm5 == 0 else imm5
    if kind == 2:
        return "asr", 32 if imm5 == 0 else imm5
    if imm5 == 0:
        return "rrx", 1
    return "ror", imm5


def _shifted(reg: int, kind: int, imm5: int) -> Reg | Shifted:
    name, amount = decode_shift(kind, imm5)
    if name == "lsl" and amount == 0:
        return Reg(reg)
    if name == "rrx":
        return Shifted(reg, "rrx", 1)
    return Shifted(reg, name, amount)


# --------------------------------------------------------------------------
# Public entry points
# --------------------------------------------------------------------------


def decode(isa: str, encoding: bytes, address: int = 0,
           it_cond: str | None = None) -> Decoded:
    """Decode exact little-endian bytes in their architectural context."""
    result = _cached_decode(isa, bytes(encoding), address, it_cond)
    if isinstance(result, str):
        raise UnsupportedEncoding(result)
    return result


def thumb_it_prefix(condition: str) -> bytes:
    """Encode a one-slot IT prefix for an independently decoded Thumb slot."""
    try:
        index = CONDITIONS.index(condition)
    except ValueError as failure:
        raise UnsupportedEncoding("invalid Thumb IT context") from failure
    return (0xBF08 | (index << 4)).to_bytes(2, "little")


@lru_cache(maxsize=1 << 15)
def _cached_decode(isa: str, encoding: bytes, address: int,
                   it_cond: str | None) -> Decoded | str:
    # Cache failures as messages so no traceback or frame stays alive.
    try:
        return _decode_exact(isa, encoding, address, it_cond)
    except UnsupportedEncoding as failure:
        return str(failure)


def _decode_exact(isa: str, encoding: bytes, address: int,
                  it_cond: str | None) -> Decoded:
    if it_cond is not None and (isa == "A32" or it_cond not in CONDITIONS):
        raise UnsupportedEncoding("invalid Thumb IT context")

    if isa == "A32":
        if len(encoding) != 4:
            raise UnsupportedEncoding("A32 encodings are four bytes")
        return decode_a32(int.from_bytes(encoding, "little"), address)
    if isa == "T16":
        if len(encoding) != 2:
            raise UnsupportedEncoding("T16 encodings are two bytes")
        return decode_t16(int.from_bytes(encoding, "little"), address, it_cond)
    if isa == "T32":
        if len(encoding) != 4:
            raise UnsupportedEncoding("T32 encodings are four bytes")
        first = int.from_bytes(encoding[:2], "little")
        second = int.from_bytes(encoding[2:], "little")
        return decode_t32(first, second, address, it_cond)
    raise UnsupportedEncoding(f"unknown ISA {isa!r}")


# --------------------------------------------------------------------------
# A32
# --------------------------------------------------------------------------


def decode_a32(word: int, address: int = 0) -> Decoded:
    word &= 0xFFFF_FFFF
    cond_field = _bits(word, 31, 28)
    if cond_field == 0xF:
        return _a32_unconditional(word, address)
    group = _bits(word, 27, 25)
    if group in (0, 1):
        return _a32_dp_and_misc(word, address)
    if group == 2 or (group == 3 and not _bit(word, 4)):
        return _a32_load_store(word, address)
    if group == 3:
        return _a32_media(word, address)
    if group == 4:
        return _a32_block(word, address)
    if group == 5:
        return _a32_branch(word, address)
    return _a32_coprocessor(word, address)


def _make(
    word: int,
    address: int,
    mnemonic: str,
    operands: tuple[Operand, ...],
    *,
    cond: str | None = None,
    setflags: bool = False,
    datatypes: tuple[str, ...] = (),
    writeback: bool = False,
    control: Control | None = None,
    variant: str = "",
    unpredictable: str | None = None,
    isa: str = "A32",
    size: int = 4,
) -> Decoded:
    return Decoded(
        isa=isa, address=address, size=size, raw=word, mnemonic=mnemonic,
        cond=cond, setflags=setflags, operands=operands, datatypes=datatypes,
        writeback=writeback, control=control, variant=variant,
        unpredictable=unpredictable,
    )


def _pc_alu_control(isa: str, operands: tuple[Operand, ...]) -> Control:
    del operands
    return Control(kind="pc_alu", pc_write="alu" if isa == "A32" else "branch")


def _a32_dp_and_misc(word: int, address: int) -> Decoded:
    cond = _cond(_bits(word, 31, 28))
    immediate = _bit(word, 25)
    op1 = _bits(word, 24, 20)
    if not immediate:
        bit4 = _bit(word, 4)
        bit7 = _bit(word, 7)
        if bit4 and bit7:
            op = _bits(word, 6, 5)
            if op == 0:
                if _bit(word, 24) == 0:
                    return _a32_multiply(word, address, cond)
                return _a32_synchronization(word, address, cond)
            return _a32_extra_load_store(word, address, cond)
        if (op1 & 0b11001) == 0b10000:
            if bit4 == 0 or bit7 == 0:
                if bit7 and not bit4:
                    return _a32_halfword_multiply(word, address, cond)
                return _a32_misc(word, address, cond)
        return _a32_data_processing(word, address, cond)
    if op1 == 0b10000:
        rd = _bits(word, 15, 12)
        value = (_bits(word, 19, 16) << 12) | _bits(word, 11, 0)
        return _make(word, address, "movw", (Reg(rd), Imm(value)), cond=cond,
                     unpredictable="pc destination" if rd == 15 else None)
    if op1 == 0b10100:
        rd = _bits(word, 15, 12)
        value = (_bits(word, 19, 16) << 12) | _bits(word, 11, 0)
        return _make(word, address, "movt", (Reg(rd), Imm(value)), cond=cond,
                     unpredictable="pc destination" if rd == 15 else None)
    if (op1 & 0b11011) == 0b10010:
        return _a32_msr_immediate_and_hints(word, address, cond)
    return _a32_data_processing(word, address, cond)


def _a32_data_processing(word: int, address: int, cond: str | None) -> Decoded:
    opcode = _bits(word, 24, 21)
    setflags = bool(_bit(word, 20))
    rn = _bits(word, 19, 16)
    rd = _bits(word, 15, 12)
    name = _DP_OPCODES[opcode]
    if _bit(word, 25):
        rotation = _bits(word, 11, 8) * 2
        value = _ror32(_bits(word, 7, 0), rotation)
        operand2: Operand = Imm(value, carry_from_rotation=rotation != 0)
        variant = "imm"
    elif not _bit(word, 4):
        operand2 = _shifted(_bits(word, 3, 0), _bits(word, 6, 5), _bits(word, 11, 7))
        variant = "reg"
    else:
        operand2 = Shifted(
            _bits(word, 3, 0), _SHIFT_KINDS[_bits(word, 6, 5)],
            amount_reg=_bits(word, 11, 8),
        )
        variant = "regshift"
    compare = name in {"tst", "teq", "cmp", "cmn"}
    if compare:
        if not setflags:
            raise UnsupportedEncoding("compare without S is a misc encoding")
        return _make(word, address, name, (Reg(rn), operand2), cond=cond,
                     setflags=True, variant=variant)
    if name in {"mov", "mvn"}:
        operands: tuple[Operand, ...] = (Reg(rd), operand2)
        mnemonic = name
        if name == "mov" and isinstance(operand2, Shifted):
            # UAL shift aliases: MOV Rd, Rm, <shift> is LSL/LSR/ASR/ROR/RRX.
            mnemonic = operand2.kind
            if operand2.kind == "rrx":
                operands = (Reg(rd), Reg(operand2.reg))
            elif operand2.amount_reg is not None:
                operands = (Reg(rd), Reg(operand2.reg), Reg(operand2.amount_reg))
            else:
                operands = (Reg(rd), Reg(operand2.reg), Imm(int(operand2.amount or 0)))
    else:
        operands = (Reg(rd), Reg(rn), operand2)
        mnemonic = name
    control = None
    unpredictable = None
    if rd == 15:
        control = _pc_alu_control("A32", operands)
        if setflags:
            unpredictable = "S form writing pc returns from exception"
    if variant == "regshift" and 15 in _registers_in(operands):
        unpredictable = "register-shifted register with pc"
    return _make(word, address, mnemonic, operands, cond=cond, setflags=setflags,
                 control=control, variant=variant, unpredictable=unpredictable)


def _registers_in(operands: tuple[Operand, ...]) -> set[int]:
    values: set[int] = set()
    for operand in operands:
        if isinstance(operand, Reg):
            values.add(operand.n)
        elif isinstance(operand, Shifted):
            values.add(operand.reg)
            if operand.amount_reg is not None:
                values.add(operand.amount_reg)
    return values


def _a32_multiply(word: int, address: int, cond: str | None) -> Decoded:
    op = _bits(word, 23, 20)
    setflags = bool(_bit(word, 20))
    rd_hi = _bits(word, 19, 16)
    ra_lo = _bits(word, 15, 12)
    rm = _bits(word, 11, 8)
    rn = _bits(word, 3, 0)
    base = op >> 1
    if base == 0b000:
        return _make(word, address, "mul", (Reg(rd_hi), Reg(rn), Reg(rm)),
                     cond=cond, setflags=setflags)
    if base == 0b001:
        return _make(word, address, "mla", (Reg(rd_hi), Reg(rn), Reg(rm), Reg(ra_lo)),
                     cond=cond, setflags=setflags)
    if op == 0b0100:
        return _make(word, address, "umaal", (Reg(ra_lo), Reg(rd_hi), Reg(rn), Reg(rm)),
                     cond=cond)
    if op == 0b0110:
        return _make(word, address, "mls", (Reg(rd_hi), Reg(rn), Reg(rm), Reg(ra_lo)),
                     cond=cond)
    names = {0b100: "umull", 0b101: "umlal", 0b110: "smull", 0b111: "smlal"}
    if base in names:
        return _make(word, address, names[base],
                     (Reg(ra_lo), Reg(rd_hi), Reg(rn), Reg(rm)),
                     cond=cond, setflags=setflags)
    raise UnsupportedEncoding("multiply opcode")


def _a32_synchronization(word: int, address: int, cond: str | None) -> Decoded:
    op = _bits(word, 23, 20)
    rn = _bits(word, 19, 16)
    rt = _bits(word, 15, 12)
    rt2 = _bits(word, 3, 0)
    if op in (0b0000, 0b0100):
        if _bits(word, 11, 4) != 0b00001001:
            raise UnsupportedEncoding("swp")
        return _make(word, address, "swpb" if op else "swp",
                     (Reg(rt), Reg(rt2), Mem(rn)), cond=cond)
    names = {
        0b1000: ("strex", False), 0b1001: ("ldrex", True),
        0b1010: ("strexd", False), 0b1011: ("ldrexd", True),
        0b1100: ("strexb", False), 0b1101: ("ldrexb", True),
        0b1110: ("strexh", False), 0b1111: ("ldrexh", True),
    }
    if op not in names:
        raise UnsupportedEncoding("synchronization opcode")
    name, load = names[op]
    if load:
        if _bits(word, 11, 0) != 0xF9F:
            raise UnsupportedEncoding("ldrex should-be-one bits")
        if name == "ldrexd":
            return _make(word, address, name, (Reg(rt), Reg(rt + 1), Mem(rn)), cond=cond)
        return _make(word, address, name, (Reg(rt), Mem(rn)), cond=cond)
    if _bits(word, 11, 4) != 0xF9:
        raise UnsupportedEncoding("strex should-be-one bits")
    if name == "strexd":
        return _make(word, address, name,
                     (Reg(rt), Reg(rt2), Reg(rt2 + 1), Mem(rn)), cond=cond)
    return _make(word, address, name, (Reg(rt), Reg(rt2), Mem(rn)), cond=cond)


def _a32_extra_load_store(word: int, address: int, cond: str | None) -> Decoded:
    op2 = _bits(word, 6, 5)
    pre = bool(_bit(word, 24))
    add = bool(_bit(word, 23))
    immediate = bool(_bit(word, 22))
    wbit = bool(_bit(word, 21))
    load = bool(_bit(word, 20))
    rn = _bits(word, 19, 16)
    rt = _bits(word, 15, 12)
    if not pre and wbit:
        raise UnsupportedEncoding("unprivileged extra load/store")
    names = {
        (1, False): "strh", (1, True): "ldrh",
        (2, False): "ldrd", (2, True): "ldrsb",
        (3, False): "strd", (3, True): "ldrsh",
    }
    name = names[(op2, load)]
    if immediate:
        offset = (_bits(word, 11, 8) << 4) | _bits(word, 3, 0)
        memory = Mem(rn, imm=offset, add=add, index=pre, wback=(not pre) or wbit)
    else:
        if _bits(word, 11, 8) != 0:
            raise UnsupportedEncoding("extra load/store register should-be-zero")
        memory = Mem(rn, reg=_bits(word, 3, 0), add=add, index=pre,
                     wback=(not pre) or wbit)
    if name in {"ldrd", "strd"}:
        if rt & 1:
            raise UnsupportedEncoding("doubleword transfer with odd Rt")
        operands: tuple[Operand, ...] = (Reg(rt), Reg(rt + 1), memory)
    else:
        operands = (Reg(rt), memory)
    return _make(word, address, name, operands, cond=cond, writeback=memory.wback,
                 variant="imm" if immediate else "reg")


def _a32_misc(word: int, address: int, cond: str | None) -> Decoded:
    op = _bits(word, 22, 21)
    op2 = _bits(word, 6, 4)
    rm = _bits(word, 3, 0)
    if op2 == 0b001 and op == 0b01:
        if _bits(word, 19, 8) != 0xFFF:
            raise UnsupportedEncoding("bx should-be-one bits")
        return _make(word, address, "bx", (Reg(rm),), cond=cond,
                     control=Control("indirect_branch", "bx", target_register=rm))
    if op2 == 0b011 and op == 0b01:
        if _bits(word, 19, 8) != 0xFFF:
            raise UnsupportedEncoding("blx should-be-one bits")
        return _make(
            word, address, "blx", (Reg(rm),), cond=cond,
            control=Control("indirect_call", "bx", link=True, target_register=rm,
                            return_address=(address + 4) & 0xFFFF_FFFF),
            unpredictable="blx pc" if rm == 15 else None,
        )
    if op2 == 0b001 and op == 0b11:
        return _make(word, address, "clz", (Reg(_bits(word, 15, 12)), Reg(rm)), cond=cond)
    if op2 == 0b000 and op in (0b00, 0b10):
        name = "apsr" if op == 0 else "spsr"
        return _make(word, address, "mrs", (Reg(_bits(word, 15, 12)), SysReg(name)), cond=cond)
    if op2 == 0b000 and op in (0b01, 0b11):
        mask = _bits(word, 19, 16)
        return _make(word, address, "msr",
                     (SysReg(f"{'cpsr' if op == 1 else 'spsr'}_{mask}"), Reg(rm)), cond=cond)
    if op2 == 0b101:
        names = ("qadd", "qsub", "qdadd", "qdsub")
        return _make(word, address, names[op],
                     (Reg(_bits(word, 15, 12)), Reg(rm), Reg(_bits(word, 19, 16))), cond=cond)
    if op2 == 0b111 and op == 0b01:
        value = (_bits(word, 19, 8) << 4) | rm
        return _make(word, address, "bkpt", (Imm(value),), cond=cond)
    raise UnsupportedEncoding("misc instruction")


def _a32_halfword_multiply(word: int, address: int, cond: str | None) -> Decoded:
    op = _bits(word, 22, 21)
    rd = _bits(word, 19, 16)
    ra = _bits(word, 15, 12)
    rm = _bits(word, 11, 8)
    rn = _bits(word, 3, 0)
    n_high = "t" if _bit(word, 5) else "b"
    m_high = "t" if _bit(word, 6) else "b"
    if op == 0:
        return _make(word, address, f"smla{n_high}{m_high}",
                     (Reg(rd), Reg(rn), Reg(rm), Reg(ra)), cond=cond)
    if op == 1:
        if _bit(word, 5):
            return _make(word, address, f"smulw{m_high}", (Reg(rd), Reg(rn), Reg(rm)), cond=cond)
        return _make(word, address, f"smlaw{m_high}",
                     (Reg(rd), Reg(rn), Reg(rm), Reg(ra)), cond=cond)
    if op == 2:
        return _make(word, address, f"smlal{n_high}{m_high}",
                     (Reg(ra), Reg(rd), Reg(rn), Reg(rm)), cond=cond)
    return _make(word, address, f"smul{n_high}{m_high}", (Reg(rd), Reg(rn), Reg(rm)), cond=cond)


def _a32_msr_immediate_and_hints(word: int, address: int, cond: str | None) -> Decoded:
    op = _bit(word, 22)
    op1 = _bits(word, 19, 16)
    op2 = _bits(word, 7, 0)
    if op == 0 and op1 == 0:
        hints = {0: "nop", 1: "yield", 2: "wfe", 3: "wfi", 4: "sev"}
        if op2 in hints:
            return _make(word, address, hints[op2], (), cond=cond)
        if (op2 & 0xF0) == 0xF0:
            return _make(word, address, "dbg", (Imm(op2 & 0xF),), cond=cond)
        raise UnsupportedEncoding("hint")
    rotation = _bits(word, 11, 8) * 2
    value = _ror32(_bits(word, 7, 0), rotation)
    return _make(word, address, "msr",
                 (SysReg(f"{'spsr' if op else 'cpsr'}_{op1}"), Imm(value)), cond=cond)


def _a32_load_store(word: int, address: int) -> Decoded:
    cond = _cond(_bits(word, 31, 28))
    register = bool(_bit(word, 25))
    pre = bool(_bit(word, 24))
    add = bool(_bit(word, 23))
    byte = bool(_bit(word, 22))
    wbit = bool(_bit(word, 21))
    load = bool(_bit(word, 20))
    rn = _bits(word, 19, 16)
    rt = _bits(word, 15, 12)
    name = ("ldr" if load else "str") + ("b" if byte else "")
    unprivileged = not pre and wbit
    if unprivileged:
        name += "t"
    if register:
        kind, amount = decode_shift(_bits(word, 6, 5), _bits(word, 11, 7))
        rm = _bits(word, 3, 0)
        if kind == "lsl" and amount == 0:
            memory = Mem(rn, reg=rm, add=add, index=pre, wback=(not pre) or wbit)
        else:
            memory = Mem(rn, reg=rm, shift_kind=kind, shift_amount=int(amount or 0),
                         add=add, index=pre, wback=(not pre) or wbit)
    else:
        memory = Mem(rn, imm=_bits(word, 11, 0), add=add, index=pre,
                     wback=(not pre) or wbit)
    mnemonic = name
    operands: tuple[Operand, ...] = (Reg(rt), memory)
    # UAL single-register PUSH/POP aliases.
    if not register and rn == 13 and not byte and not unprivileged:
        if load and not pre and add and memory.imm == 4:
            mnemonic = "pop"
            operands = (RegList((rt,)),)
        elif not load and pre and not add and wbit and memory.imm == 4:
            mnemonic = "push"
            operands = (RegList((rt,)),)
    control = None
    if load and rt == 15:
        control = Control("pc_load", "load")
    return _make(word, address, mnemonic, operands, cond=cond, writeback=memory.wback,
                 control=control, variant="reg" if register else "imm")


def _a32_media(word: int, address: int) -> Decoded:
    cond = _cond(_bits(word, 31, 28))
    op1 = _bits(word, 24, 20)
    op2 = _bits(word, 7, 5)
    rd = _bits(word, 15, 12)
    rn = _bits(word, 19, 16)
    rm = _bits(word, 3, 0)
    if op1 == 0b11111 and op2 == 0b111:
        value = (_bits(word, 19, 8) << 4) | rm
        return _make(word, address, "udf", (Imm(value),), cond=cond)
    group = _bits(word, 24, 23)
    if group == 0b01:
        return _a32_pack_unpack(word, address, cond)
    if group == 0b10:
        return _a32_signed_multiply(word, address, cond)
    if group == 0b11:
        lsb = _bits(word, 11, 7)
        high = _bits(word, 20, 16)
        if (op1 & 0b11110) == 0b11010 and (op2 & 0b011) == 0b010:
            return _make(word, address, "sbfx",
                         (Reg(rd), Reg(rm), Imm(lsb), Imm(high + 1)), cond=cond)
        if (op1 & 0b11110) == 0b11110 and (op2 & 0b011) == 0b010:
            return _make(word, address, "ubfx",
                         (Reg(rd), Reg(rm), Imm(lsb), Imm(high + 1)), cond=cond)
        if (op1 & 0b11110) == 0b11100 and (op2 & 0b011) == 0b000:
            if high < lsb:
                raise UnsupportedEncoding("bitfield msb below lsb")
            width = high - lsb + 1
            if rm == 15:
                return _make(word, address, "bfc", (Reg(rd), Imm(lsb), Imm(width)), cond=cond)
            return _make(word, address, "bfi",
                         (Reg(rd), Reg(rm), Imm(lsb), Imm(width)), cond=cond)
        if op1 == 0b11000 and op2 == 0b000:
            ra = _bits(word, 15, 12)
            rd2 = _bits(word, 19, 16)
            ra2 = _bits(word, 11, 8)
            if ra == 15:
                return _make(word, address, "usad8", (Reg(rd2), Reg(rm), Reg(ra2)), cond=cond)
            return _make(word, address, "usada8",
                         (Reg(rd2), Reg(rm), Reg(ra2), Reg(ra)), cond=cond)
    raise UnsupportedEncoding("media instruction")


def _a32_pack_unpack(word: int, address: int, cond: str | None) -> Decoded:
    op1 = _bits(word, 22, 20)
    op2 = _bits(word, 7, 5)
    rn = _bits(word, 19, 16)
    rd = _bits(word, 15, 12)
    rm = _bits(word, 3, 0)
    rotation = _bits(word, 11, 10) * 8
    extends = {
        (0b000, 0b011): ("sxtab16", "sxtb16"),
        (0b010, 0b011): ("sxtab", "sxtb"),
        (0b011, 0b011): ("sxtah", "sxth"),
        (0b100, 0b011): ("uxtab16", "uxtb16"),
        (0b110, 0b011): ("uxtab", "uxtb"),
        (0b111, 0b011): ("uxtah", "uxth"),
    }
    if (op1, op2) in extends:
        if _bits(word, 9, 8) != 0:
            raise UnsupportedEncoding("extend should-be-zero bits")
        accumulate, plain = extends[(op1, op2)]
        source: Operand = Reg(rm) if rotation == 0 else Shifted(rm, "ror", rotation)
        if rn == 15:
            return _make(word, address, plain, (Reg(rd), source), cond=cond)
        return _make(word, address, accumulate, (Reg(rd), Reg(rn), source), cond=cond)
    reverses = {(0b011, 0b001): "rev", (0b011, 0b101): "rev16",
                (0b111, 0b001): "rbit", (0b111, 0b101): "revsh"}
    if (op1, op2) in reverses:
        if rn != 15 or _bits(word, 11, 8) != 15:
            raise UnsupportedEncoding("reverse should-be-one bits")
        return _make(word, address, reverses[(op1, op2)], (Reg(rd), Reg(rm)), cond=cond)
    if op1 == 0b000 and (op2 & 1) == 0:
        shift_imm = _bits(word, 11, 7)
        tb = _bit(word, 6)
        if tb:
            amount = 32 if shift_imm == 0 else shift_imm
            second: Operand = Shifted(rm, "asr", amount)
            return _make(word, address, "pkhtb", (Reg(rd), Reg(rn), second), cond=cond)
        second = Reg(rm) if shift_imm == 0 else Shifted(rm, "lsl", shift_imm)
        return _make(word, address, "pkhbt", (Reg(rd), Reg(rn), second), cond=cond)
    if (op1 & 0b010) == 0b010 and (op2 & 1) == 0:
        saturate = _bits(word, 20, 16)
        shift = _shifted(rm, _bit(word, 6) << 1, _bits(word, 11, 7))
        if op1 & 0b100:
            return _make(word, address, "usat", (Reg(rd), Imm(saturate), shift), cond=cond)
        return _make(word, address, "ssat", (Reg(rd), Imm(saturate + 1), shift), cond=cond)
    if op1 == 0b000 and op2 == 0b101:
        return _make(word, address, "sel", (Reg(rd), Reg(rn), Reg(rm)), cond=cond)
    raise UnsupportedEncoding("pack/unpack instruction")


def _a32_signed_multiply(word: int, address: int, cond: str | None) -> Decoded:
    op1 = _bits(word, 22, 20)
    op2 = _bits(word, 7, 5)
    rd = _bits(word, 19, 16)
    ra = _bits(word, 15, 12)
    rm = _bits(word, 11, 8)
    rn = _bits(word, 3, 0)
    rounding = "r" if _bit(word, 5) else ""
    if op1 == 0b101 and (op2 & 0b110) == 0b000:
        if ra == 15:
            return _make(word, address, "smmul" + rounding, (Reg(rd), Reg(rn), Reg(rm)), cond=cond)
        return _make(word, address, "smmla" + rounding,
                     (Reg(rd), Reg(rn), Reg(rm), Reg(ra)), cond=cond)
    if op1 == 0b101 and (op2 & 0b110) == 0b110:
        return _make(word, address, "smmls" + rounding,
                     (Reg(rd), Reg(rn), Reg(rm), Reg(ra)), cond=cond)
    if op1 == 0b000 and (op2 & 0b110) in (0b000, 0b010):
        exchange = "x" if _bit(word, 5) else ""
        subtract = (op2 & 0b010) != 0
        if ra == 15:
            name = ("smusd" if subtract else "smuad") + exchange
            return _make(word, address, name, (Reg(rd), Reg(rn), Reg(rm)), cond=cond)
        name = ("smlsd" if subtract else "smlad") + exchange
        return _make(word, address, name, (Reg(rd), Reg(rn), Reg(rm), Reg(ra)), cond=cond)
    if op1 == 0b100 and (op2 & 0b110) in (0b000, 0b010):
        exchange = "x" if _bit(word, 5) else ""
        name = ("smlsld" if op2 & 0b010 else "smlald") + exchange
        return _make(word, address, name, (Reg(ra), Reg(rd), Reg(rn), Reg(rm)), cond=cond)
    if op2 == 0b000 and op1 in (0b001, 0b011):
        return _make(word, address, "sdiv" if op1 == 0b001 else "udiv",
                     (Reg(rd), Reg(rn), Reg(rm)), cond=cond)
    raise UnsupportedEncoding("signed multiply")


def _a32_block(word: int, address: int) -> Decoded:
    cond = _cond(_bits(word, 31, 28))
    pre = bool(_bit(word, 24))
    increment = bool(_bit(word, 23))
    user = bool(_bit(word, 22))
    wback = bool(_bit(word, 21))
    load = bool(_bit(word, 20))
    rn = _bits(word, 19, 16)
    registers = tuple(index for index in range(16) if _bit(word, index))
    if user:
        raise UnsupportedEncoding("user-bank or exception-return LDM/STM")
    if not registers:
        raise UnsupportedEncoding("empty register list")
    mode = {(False, True): "ia", (True, True): "ib",
            (False, False): "da", (True, False): "db"}[(pre, increment)]
    base = "ldm" if load else "stm"
    mnemonic = base if mode == "ia" else base + mode
    operands: tuple[Operand, ...] = (Reg(rn), RegList(registers))
    if rn == 13 and wback and len(registers) >= 2:
        if load and mode == "ia":
            mnemonic, operands = "pop", (RegList(registers),)
        elif not load and mode == "db":
            mnemonic, operands = "push", (RegList(registers),)
    control = None
    if load and 15 in registers:
        control = Control("pc_load", "load")
    unpredictable = None
    if wback and rn in registers and (load or rn != registers[0]):
        unpredictable = "writeback base in register list"
    return _make(word, address, mnemonic, operands, cond=cond, writeback=wback,
                 control=control, variant=mode, unpredictable=unpredictable)


def _a32_branch(word: int, address: int) -> Decoded:
    cond = _cond(_bits(word, 31, 28))
    link = bool(_bit(word, 24))
    offset = _sext(_bits(word, 23, 0) << 2, 26)
    target = (address + 8 + offset) & 0xFFFF_FFFF
    if link:
        control = Control("call", "branch", link=True, target=Target(target, "arm"),
                          return_address=(address + 4) & 0xFFFF_FFFF)
        return _make(word, address, "bl", (Target(target, "arm"),), cond=cond, control=control)
    control = Control("branch", "branch", target=Target(target, "arm"))
    return _make(word, address, "b", (Target(target, "arm"),), cond=cond, control=control)


def _a32_unconditional(word: int, address: int) -> Decoded:
    if _bits(word, 27, 25) == 0b101:
        offset = _sext((_bits(word, 23, 0) << 2) | (_bit(word, 24) << 1), 26)
        target = (address + 8 + offset) & 0xFFFF_FFFF
        control = Control("call", "bx", link=True, target=Target(target, "thumb"),
                          return_address=(address + 4) & 0xFFFF_FFFF)
        return _make(word, address, "blx", (Target(target, "thumb"),), control=control)
    if _bits(word, 27, 25) == 0b001:
        from .sr_decode_simd import decode_neon_data_processing

        return decode_neon_data_processing(word, address, "A32")
    if _bits(word, 27, 24) == 0b0100 and not _bit(word, 20):
        from .sr_decode_simd import decode_neon_load_store

        return decode_neon_load_store(word, address, "A32")
    if (word & 0xFFFFFFF0) == 0xF57FF050:
        return _make(word, address, "dmb", (SysReg(_barrier_option(word & 0xF)),))
    if (word & 0xFFFFFFF0) == 0xF57FF040:
        return _make(word, address, "dsb", (SysReg(_barrier_option(word & 0xF)),))
    if (word & 0xFFFFFFF0) == 0xF57FF060:
        return _make(word, address, "isb", (SysReg(_barrier_option(word & 0xF)),))
    if word == 0xF57FF01F:
        return _make(word, address, "clrex", ())
    if (word & 0xFF30F000) == 0xF510F000:
        add = bool(_bit(word, 23))
        rn = _bits(word, 19, 16)
        name = "pld" if _bit(word, 22) else "pldw"
        return _make(word, address, name, (Mem(rn, imm=_bits(word, 11, 0), add=add),))
    if (word & 0xFF30F010) == 0xF710F000:
        add = bool(_bit(word, 23))
        rn = _bits(word, 19, 16)
        kind, amount = decode_shift(_bits(word, 6, 5), _bits(word, 11, 7))
        memory = Mem(rn, reg=word & 0xF, add=add) if kind == "lsl" and amount == 0 else Mem(
            rn, reg=word & 0xF, shift_kind=kind, shift_amount=int(amount or 0), add=add)
        return _make(word, address, "pld" if _bit(word, 22) else "pldw", (memory,))
    if _bits(word, 27, 25) in (0b110, 0b111):
        return _coprocessor_generic(word, address, None, unconditional=True)
    raise UnsupportedEncoding("unconditional instruction")


def _barrier_option(value: int) -> str:
    names = {
        15: "sy", 14: "st", 13: "ld", 11: "ish", 10: "ishst", 9: "ishld",
        7: "nsh", 6: "nshst", 5: "nshld", 3: "osh", 2: "oshst", 1: "oshld",
    }
    return names.get(value, f"#{value}")


def _a32_coprocessor(word: int, address: int) -> Decoded:
    cond = _cond(_bits(word, 31, 28))
    coproc = _bits(word, 11, 8)
    if _bits(word, 27, 24) == 0b1111:
        return _make(word, address, "svc", (Imm(_bits(word, 23, 0)),), cond=cond,
                     control=None)
    if coproc in (10, 11):
        from .sr_decode_simd import decode_vfp

        return decode_vfp(word, address, cond, "A32")
    if coproc in (8, 9):
        # Reserved for the (post-ARMv7) half-precision extension.
        raise UnsupportedEncoding("reserved floating-point coprocessor 8/9")
    return _coprocessor_generic(word, address, cond, unconditional=False)


def _coprocessor_generic(
    word: int, address: int, cond: str | None, *, unconditional: bool
) -> Decoded:
    suffix = "2" if unconditional else ""
    coproc = _bits(word, 11, 8)
    crd = _bits(word, 15, 12)
    rn = _bits(word, 19, 16)
    if _bits(word, 27, 25) == 0b110:
        if _bits(word, 24, 21) == 0b0010:
            name = ("mrrc" if _bit(word, 20) else "mcrr") + suffix
            return _make(word, address, name, (Coproc((
                ("coproc", coproc), ("opc1", _bits(word, 7, 4)),
                ("rt", crd), ("rt2", rn), ("crm", _bits(word, 3, 0)))),), cond=cond)
        pre = bool(_bit(word, 24))
        add = bool(_bit(word, 23))
        long_form = bool(_bit(word, 22))
        wbit = bool(_bit(word, 21))
        load = bool(_bit(word, 20))
        if not pre and not wbit and not add:
            raise UnsupportedEncoding("coprocessor load/store undefined mode")
        name = ("ldc" if load else "stc") + suffix + ("l" if long_form else "")
        imm8 = _bits(word, 7, 0)
        if not pre and not wbit:
            memory: Operand = Coproc((("base", rn), ("option", imm8)))
        else:
            memory = Mem(rn, imm=imm8 * 4, add=add, index=pre, wback=wbit)
        return _make(word, address, name,
                     (Coproc((("coproc", coproc), ("crd", crd))), memory), cond=cond,
                     writeback=wbit)
    if _bit(word, 4) == 0:
        name = "cdp" + suffix
        return _make(word, address, name, (Coproc((
            ("coproc", coproc), ("opc1", _bits(word, 23, 20)), ("crd", crd),
            ("crn", rn), ("crm", _bits(word, 3, 0)), ("opc2", _bits(word, 7, 5)))),),
            cond=cond)
    name = ("mrc" if _bit(word, 20) else "mcr") + suffix
    return _make(word, address, name, (Coproc((
        ("coproc", coproc), ("opc1", _bits(word, 23, 21)), ("rt", crd),
        ("crn", rn), ("crm", _bits(word, 3, 0)), ("opc2", _bits(word, 7, 5)))),),
        cond=cond)


# --------------------------------------------------------------------------
# T16
# --------------------------------------------------------------------------


def decode_t16(half: int, address: int = 0, it_cond: str | None = None) -> Decoded:
    """Decode a 16-bit Thumb instruction.

    ``it_cond`` is the IT-imposed condition, if any.  Inside an IT block the
    arithmetic forms do not set flags; outside they do.
    """

    half &= 0xFFFF
    in_it = it_cond is not None
    opcode = _bits(half, 15, 10)

    def make(mnemonic: str, operands: tuple[Operand, ...], **kwargs: object) -> Decoded:
        cond = kwargs.pop("cond", it_cond)
        return _make(half, address, mnemonic, operands, isa="T16", size=2,
                     cond=cond, **kwargs)  # type: ignore[arg-type]

    top5 = _bits(half, 15, 11)
    if (opcode & 0b110000) == 0:
        group = _bits(half, 13, 11)
        rd = _bits(half, 2, 0)
        rm = _bits(half, 5, 3)
        if group < 3:
            imm5 = _bits(half, 10, 6)
            if group == 0 and imm5 == 0:
                return make("mov", (Reg(rd), Reg(rm)), setflags=True, variant="t16_lsl0")
            name, amount = decode_shift(group, imm5)
            return make(name, (Reg(rd), Reg(rm), Imm(int(amount or 0))), setflags=not in_it)
        if group == 3:
            op = _bits(half, 10, 9)
            rn = _bits(half, 8, 6)
            if op == 0b00:
                return make("add", (Reg(rd), Reg(rm), Reg(rn)), setflags=not in_it)
            if op == 0b01:
                return make("sub", (Reg(rd), Reg(rm), Reg(rn)), setflags=not in_it)
            if op == 0b10:
                return make("add", (Reg(rd), Reg(rm), Imm(rn)), setflags=not in_it,
                            variant="imm3")
            return make("sub", (Reg(rd), Reg(rm), Imm(rn)), setflags=not in_it,
                        variant="imm3")
        rdn = _bits(half, 10, 8)
        imm8 = _bits(half, 7, 0)
        if group == 4:
            return make("mov", (Reg(rdn), Imm(imm8)), setflags=not in_it)
        if group == 5:
            return make("cmp", (Reg(rdn), Imm(imm8)), setflags=True)
        name = "add" if group == 6 else "sub"
        return make(name, (Reg(rdn), Reg(rdn), Imm(imm8)), setflags=not in_it,
                    variant="imm8")
    if opcode == 0b010000:
        op = _bits(half, 9, 6)
        rdn = _bits(half, 2, 0)
        rm = _bits(half, 5, 3)
        names = ("and", "eor", "lsl", "lsr", "asr", "adc", "sbc", "ror",
                 "tst", "rsb", "cmp", "cmn", "orr", "mul", "bic", "mvn")
        name = names[op]
        if name in {"tst", "cmp", "cmn"}:
            return make(name, (Reg(rdn), Reg(rm)), setflags=True)
        if name in {"lsl", "lsr", "asr", "ror"}:
            return make(name, (Reg(rdn), Reg(rdn), Reg(rm)), setflags=not in_it)
        if name == "rsb":
            return make("rsb", (Reg(rdn), Reg(rm), Imm(0)), setflags=not in_it)
        if name == "mul":
            return make("mul", (Reg(rdn), Reg(rm), Reg(rdn)), setflags=not in_it)
        if name == "mvn":
            return make("mvn", (Reg(rdn), Reg(rm)), setflags=not in_it)
        return make(name, (Reg(rdn), Reg(rdn), Reg(rm)), setflags=not in_it)
    if opcode == 0b010001:
        op = _bits(half, 9, 8)
        rdn = (_bit(half, 7) << 3) | _bits(half, 2, 0)
        rm = _bits(half, 6, 3)
        if op == 0b00:
            control = _pc_alu_control("T16", ()) if rdn == 15 else None
            return make("add", (Reg(rdn), Reg(rdn), Reg(rm)), control=control, variant="t16_hi")
        if op == 0b01:
            return make("cmp", (Reg(rdn), Reg(rm)), setflags=True, variant="t16_hi")
        if op == 0b10:
            control = _pc_alu_control("T16", ()) if rdn == 15 else None
            return make("mov", (Reg(rdn), Reg(rm)), control=control, variant="t16_hi")
        if _bits(half, 2, 0) != 0:
            raise UnsupportedEncoding("bx/blx should-be-zero bits")
        if _bit(half, 7):
            return make("blx", (Reg(rm),), control=Control(
                "indirect_call", "bx", link=True, target_register=rm,
                return_address=((address + 2) | 1) & 0xFFFF_FFFF))
        return make("bx", (Reg(rm),), control=Control("indirect_branch", "bx", target_register=rm))
    if top5 == 0b01001:
        rt = _bits(half, 10, 8)
        return make("ldr", (Reg(rt), Mem(15, imm=_bits(half, 7, 0) * 4)), variant="literal")
    if (opcode & 0b111100) == 0b010100:
        op = _bits(half, 11, 9)
        names = ("str", "strh", "strb", "ldrsb", "ldr", "ldrh", "ldrb", "ldrsh")
        return make(names[op], (Reg(_bits(half, 2, 0)),
                                Mem(_bits(half, 5, 3), reg=_bits(half, 8, 6))), variant="reg")
    if top5 in (0b01100, 0b01101, 0b01110, 0b01111):
        byte = bool(_bit(half, 12))
        load = bool(_bit(half, 11))
        imm5 = _bits(half, 10, 6)
        name = ("ldr" if load else "str") + ("b" if byte else "")
        scale = 1 if byte else 4
        return make(name, (Reg(_bits(half, 2, 0)), Mem(_bits(half, 5, 3), imm=imm5 * scale)),
                    variant="imm")
    if top5 in (0b10000, 0b10001):
        load = bool(_bit(half, 11))
        return make("ldrh" if load else "strh",
                    (Reg(_bits(half, 2, 0)), Mem(_bits(half, 5, 3), imm=_bits(half, 10, 6) * 2)),
                    variant="imm")
    if top5 in (0b10010, 0b10011):
        load = bool(_bit(half, 11))
        return make("ldr" if load else "str",
                    (Reg(_bits(half, 10, 8)), Mem(13, imm=_bits(half, 7, 0) * 4)),
                    variant="sp")
    if top5 == 0b10100:
        rd = _bits(half, 10, 8)
        return make("add", (Reg(rd), Reg(15), Imm(_bits(half, 7, 0) * 4)), variant="adr")
    if top5 == 0b10101:
        rd = _bits(half, 10, 8)
        return make("add", (Reg(rd), Reg(13), Imm(_bits(half, 7, 0) * 4)), variant="sp")
    if (opcode & 0b111100) == 0b101100:
        return _t16_misc(half, address, it_cond)
    if top5 in (0b11000, 0b11001):
        load = bool(_bit(half, 11))
        rn = _bits(half, 10, 8)
        registers = tuple(index for index in range(8) if _bit(half, index))
        if not registers:
            raise UnsupportedEncoding("empty T16 register list")
        wback = not load or rn not in registers
        return make("ldm" if load else "stm", (Reg(rn), RegList(registers)),
                    writeback=wback, variant="ia")
    if (opcode & 0b111100) == 0b110100:
        cond_field = _bits(half, 11, 8)
        if cond_field == 0b1111:
            return make("svc", (Imm(_bits(half, 7, 0)),))
        if cond_field == 0b1110:
            return make("udf", (Imm(_bits(half, 7, 0)),))
        if in_it:
            raise UnsupportedEncoding("conditional branch inside IT block")
        target = (address + 4 + _sext(_bits(half, 7, 0) << 1, 9)) & 0xFFFF_FFFF
        return make("b", (Target(target, "thumb"),), cond=CONDITIONS[cond_field],
                    control=Control("branch", "branch", target=Target(target, "thumb")),
                    variant="t1")
    if top5 == 0b11100:
        target = (address + 4 + _sext(_bits(half, 10, 0) << 1, 12)) & 0xFFFF_FFFF
        return make("b", (Target(target, "thumb"),),
                    control=Control("branch", "branch", target=Target(target, "thumb")),
                    variant="t2")
    raise UnsupportedEncoding("T16 encoding")


def _t16_misc(half: int, address: int, it_cond: str | None) -> Decoded:
    def make(mnemonic: str, operands: tuple[Operand, ...], **kwargs: object) -> Decoded:
        cond = kwargs.pop("cond", it_cond)
        return _make(half, address, mnemonic, operands, isa="T16", size=2,
                     cond=cond, **kwargs)  # type: ignore[arg-type]

    op = _bits(half, 11, 5)
    if (op & 0b1111100) == 0b0000000:
        return make("add", (Reg(13), Reg(13), Imm(_bits(half, 6, 0) * 4)), variant="sp")
    if (op & 0b1111100) == 0b0000100:
        return make("sub", (Reg(13), Reg(13), Imm(_bits(half, 6, 0) * 4)), variant="sp")
    if (op & 0b1111000) == 0b0010000:
        names = ("sxth", "sxtb", "uxth", "uxtb")
        return make(names[_bits(half, 7, 6)], (Reg(_bits(half, 2, 0)), Reg(_bits(half, 5, 3))))
    if (op & 0b0101000) == 0b0001000:
        if it_cond is not None:
            raise UnsupportedEncoding("CBZ or CBNZ inside IT block")
        nonzero = bool(_bit(half, 11))
        rn = _bits(half, 2, 0)
        imm = (_bit(half, 9) << 6) | (_bits(half, 7, 3) << 1)
        target = (address + 4 + imm) & 0xFFFF_FFFF
        return make("cbnz" if nonzero else "cbz", (Reg(rn), Target(target, "thumb")),
                    control=Control("compare_branch", "branch", target=Target(target, "thumb")))
    if (op & 0b1110000) == 0b0100000:
        registers = tuple(index for index in range(8) if _bit(half, index))
        if _bit(half, 8):
            registers = registers + (14,)
        return make("push", (RegList(registers),), writeback=True)
    if (op & 0b1110000) == 0b1100000:
        registers = tuple(index for index in range(8) if _bit(half, index))
        if _bit(half, 8):
            registers = registers + (15,)
        control = Control("pc_load", "load") if 15 in registers else None
        return make("pop", (RegList(registers),), writeback=True, control=control)
    if (op & 0b1111000) == 0b1010000:
        names = {0: "rev", 1: "rev16", 3: "revsh"}
        selector = _bits(half, 7, 6)
        if selector in names:
            return make(names[selector], (Reg(_bits(half, 2, 0)), Reg(_bits(half, 5, 3))))
    if (op & 0b1111000) == 0b1110000:
        return make("bkpt", (Imm(_bits(half, 7, 0)),))
    if (op & 0b1111000) == 0b1111000:
        mask = _bits(half, 3, 0)
        if mask == 0:
            hints = {0: "nop", 1: "yield", 2: "wfe", 3: "wfi", 4: "sev"}
            value = _bits(half, 7, 4)
            if value in hints:
                return make(hints[value], ())
            raise UnsupportedEncoding("T16 hint")
        condition = _bits(half, 7, 4)
        if it_cond is not None or condition == 15 or (condition == 14 and mask.bit_count() != 1):
            raise UnsupportedEncoding("invalid IT instruction")
        return make("it", (Imm(condition), Imm(mask)))
    raise UnsupportedEncoding("T16 miscellaneous")


# --------------------------------------------------------------------------
# T32
# --------------------------------------------------------------------------

_THUMB_DP = {
    0: "and", 1: "bic", 2: "orr", 3: "orn", 4: "eor", 8: "add",
    10: "adc", 11: "sbc", 13: "sub", 14: "rsb",
}
_THUMB_TEST = {"and": "tst", "eor": "teq", "add": "cmn", "sub": "cmp"}
_THUMB_MOVE_HALF = {0xF240: "movw", 0xF2C0: "movt"}
_THUMB_PLAIN_IMM = {0xF200: "add", 0xF2A0: "sub"}
_THUMB_BITFIELD_EXTRACT = {0xF340: "sbfx", 0xF3C0: "ubfx"}
_THUMB_EXTEND = {
    0xFA00: ("sxth", "sxtah"), 0xFA10: ("uxth", "uxtah"),
    0xFA20: ("sxtb16", "sxtab16"), 0xFA30: ("uxtb16", "uxtab16"),
    0xFA40: ("sxtb", "sxtab"), 0xFA50: ("uxtb", "uxtab"),
}
_THUMB_REVERSE = {0xF080: "rev", 0xF090: "rev16", 0xF0A0: "rbit", 0xF0B0: "revsh"}
_THUMB_EXCLUSIVE_WIDTH = {4: "b", 5: "h", 7: "d"}
_THUMB_LONG_MULTIPLY = {
    (0xFB80, 0): "smull", (0xFBA0, 0): "umull", (0xFBC0, 0): "smlal",
    (0xFBE0, 0): "umlal", (0xFBE0, 6): "umaal",
}
_THUMB_SINGLE_TRANSFER = {
    0xF800: "strb", 0xF810: "ldrb", 0xF820: "strh", 0xF830: "ldrh",
    0xF840: "str", 0xF850: "ldr", 0xF910: "ldrsb", 0xF930: "ldrsh",
}


def decode_t32(first: int, second: int, address: int = 0,
               it_cond: str | None = None) -> Decoded:
    first &= 0xFFFF
    second &= 0xFFFF
    raw = (first << 16) | second
    if _bits(first, 15, 11) not in (0b11101, 0b11110, 0b11111):
        raise UnsupportedEncoding("not a 32-bit Thumb encoding")
    # VFP shares the A32 fields in the conditional coprocessor space.
    if (first & 0xFE00 == 0xEC00 or first & 0xFF00 == 0xEE00) and second & 0x0E00 == 0x0A00:
        from .sr_decode_simd import decode_vfp

        return decode_vfp(raw, address, it_cond, "T32")
    if first & 0xEF00 == 0xEF00:
        from .sr_decode_simd import decode_neon_data_processing

        # Thumb puts U at bit 28. The remaining operand fields are shared.
        shared = 0xF2000000 | (_bit(raw, 28) << 24) | (raw & 0x00FFFFFF)
        decoded = decode_neon_data_processing(shared, address, "T32")
        return replace(decoded, raw=raw, cond=it_cond)
    if first & 0xFF10 == 0xF900:
        from .sr_decode_simd import decode_neon_load_store

        shared = 0xF4000000 | (raw & 0x00FFFFFF)
        decoded = decode_neon_load_store(shared, address, "T32")
        return replace(decoded, raw=raw, cond=it_cond)
    if not _bit(second, 15):
        half_move = _THUMB_MOVE_HALF.get(first & 0xFBF0)
        if half_move is not None:
            dest = _bits(second, 11, 8)
            if dest in (13, 15):
                raise UnsupportedEncoding("invalid wide immediate move destination")
            immediate = (_bits(first, 3, 0) << 12) | _t32_immediate(first, second)
            return _make(raw, address, half_move, (Reg(dest), Imm(immediate)),
                         isa="T32", cond=it_cond)
        plain = _THUMB_PLAIN_IMM.get(first & 0xFBF0)
        if plain is not None:
            source = _bits(first, 3, 0)
            dest = _bits(second, 11, 8)
            # With the PC as source this is ADR, which reads Align(PC, 4).
            if dest == 15 or (dest == 13 and source != 13):
                raise UnsupportedEncoding("unsupported wide plain immediate registers")
            operands = (Reg(dest), Reg(source), Imm(_t32_immediate(first, second)))
            return _make(raw, address, plain, operands, isa="T32",
                         cond=it_cond, variant="plain-imm")
        if first & 0xFA00 == 0xF000:
            operand = _thumb_expand_imm(_t32_immediate(first, second))
            return _t32_data_processing(first, second, address, it_cond, operand, "modified-imm")
        if first & 0xFE00 == 0xEA00:
            register = _bits(second, 3, 0)
            if register in (13, 15):
                raise UnsupportedEncoding("unsupported wide shifted operand register")
            amount = (_bits(second, 14, 12) << 2) | _bits(second, 7, 6)
            operand = _shifted(register, _bits(second, 5, 4), amount)
            return _t32_data_processing(first, second, address, it_cond, operand, "shifted-reg")
        extract = _THUMB_BITFIELD_EXTRACT.get(first & 0xFFF0)
        if extract is not None and not _bit(second, 5):
            source, dest = _bits(first, 3, 0), _bits(second, 11, 8)
            lsb = (_bits(second, 14, 12) << 2) | _bits(second, 7, 6)
            width = _bits(second, 4, 0) + 1
            if source in (13, 15) or dest in (13, 15) or lsb + width > 32:
                raise UnsupportedEncoding("invalid wide bitfield extract")
            return _make(raw, address, extract, (Reg(dest), Reg(source), Imm(lsb), Imm(width)),
                         isa="T32", cond=it_cond)
        if first & 0xFFF0 == 0xF360 and not _bit(second, 5):
            source, dest = _bits(first, 3, 0), _bits(second, 11, 8)
            lsb = (_bits(second, 14, 12) << 2) | _bits(second, 7, 6)
            width = _bits(second, 4, 0) + 1 - lsb
            if source == 13 or dest in (13, 15) or width < 1:
                raise UnsupportedEncoding("invalid wide bitfield insert")
            if source == 15:
                return _make(raw, address, "bfc", (Reg(dest), Imm(lsb), Imm(width)),
                             isa="T32", cond=it_cond)
            return _make(raw, address, "bfi", (Reg(dest), Reg(source), Imm(lsb), Imm(width)),
                         isa="T32", cond=it_cond)
    if first & 0xFFF0 == 0xFAB0 and second & 0xF0F0 == 0xF080:
        source, dest = _bits(first, 3, 0), _bits(second, 11, 8)
        if source != _bits(second, 3, 0) or source in (13, 15) or dest in (13, 15):
            raise UnsupportedEncoding("invalid wide count-leading-zeros registers")
        return _make(raw, address, "clz", (Reg(dest), Reg(source)), isa="T32", cond=it_cond)
    reverse = _THUMB_REVERSE.get(second & 0xF0F0)
    if first & 0xFFF0 == 0xFA90 and reverse is not None:
        source, dest = _bits(first, 3, 0), _bits(second, 11, 8)
        if source != _bits(second, 3, 0) or source in (13, 15) or dest in (13, 15):
            raise UnsupportedEncoding("invalid wide reverse registers")
        return _make(raw, address, reverse, (Reg(dest), Reg(source)), isa="T32", cond=it_cond)
    if first & 0xFF80 == 0xFA00 and second & 0xF0F0 == 0xF000:
        source, dest, amount = _bits(first, 3, 0), _bits(second, 11, 8), _bits(second, 3, 0)
        if any(register in (13, 15) for register in (source, dest, amount)):
            raise UnsupportedEncoding("invalid wide register shift")
        return _make(raw, address, _SHIFT_KINDS[_bits(first, 6, 5)],
                     (Reg(dest), Reg(source), Reg(amount)), isa="T32", cond=it_cond,
                     setflags=bool(_bit(first, 4)), variant="register-shift")
    extend = _THUMB_EXTEND.get(first & 0xFFF0)
    if extend is not None and second & 0xF0C0 == 0xF080:
        base, dest, source = first & 15, _bits(second, 11, 8), second & 15
        if base == 13 or any(register in (13, 15) for register in (dest, source)):
            raise UnsupportedEncoding("invalid wide extend registers")
        rotation = _bits(second, 5, 4) * 8
        operand = Shifted(source, "ror", rotation) if rotation else Reg(source)
        plain, accumulate = extend
        if base == 15:
            return _make(raw, address, plain, (Reg(dest), operand), isa="T32", cond=it_cond)
        return _make(raw, address, accumulate,
                     (Reg(dest), Reg(base), operand), isa="T32", cond=it_cond)
    if first & 0xFF00 == 0xFB00:
        return _t32_multiply(first, second, address, it_cond)
    if first == 0xF3BF:
        if second == 0x8F2F:
            return _make(raw, address, "clrex", (), isa="T32", cond=it_cond)
        barrier = {0x8F40: "dsb", 0x8F50: "dmb", 0x8F60: "isb"}.get(second & 0xFFF0)
        if barrier is not None:
            return _make(raw, address, barrier, (SysReg(_barrier_option(second & 15)),),
                         isa="T32", cond=it_cond)
    if _bits(first, 15, 11) == 0b11110 and _bit(second, 15):
        op = second & 0xD000
        sign = _bit(first, 10)
        j1 = _bit(second, 13)
        j2 = _bit(second, 11)
        i1 = 1 - (j1 ^ sign)
        i2 = 1 - (j2 ^ sign)
        imm10 = _bits(first, 9, 0)
        if op == 0x8000:
            condition = _bits(first, 9, 6)
            if condition < 14:
                if it_cond is not None:
                    raise UnsupportedEncoding("conditional wide branch inside IT block")
                offset = _sext(
                    (sign << 20) | (j2 << 19) | (j1 << 18)
                    | (_bits(first, 5, 0) << 12) | (_bits(second, 10, 0) << 1), 21
                )
                target = Target((address + 4 + offset) & 0xFFFF_FFFF, "thumb")
                return _make(raw, address, "b", (target,), isa="T32",
                             cond=CONDITIONS[condition],
                             control=Control("branch", "branch", target=target),
                             variant="t3")
        if op in (0x9000, 0xD000):
            imm11 = _bits(second, 10, 0)
            offset = _sext(
                (sign << 24) | (i1 << 23) | (i2 << 22) | (imm10 << 12) | (imm11 << 1), 25
            )
            target = (address + 4 + offset) & 0xFFFF_FFFF
            if op == 0xD000:
                return _make(raw, address, "bl", (Target(target, "thumb"),), isa="T32",
                             cond=it_cond, control=Control(
                                 "call", "branch", link=True, target=Target(target, "thumb"),
                                 return_address=((address + 4) | 1) & 0xFFFF_FFFF))
            return _make(raw, address, "b", (Target(target, "thumb"),), isa="T32",
                         cond=it_cond, control=Control(
                             "branch", "branch", target=Target(target, "thumb")),
                         variant="t4")
        if op == 0xC000:
            if _bit(second, 0):
                raise UnsupportedEncoding("blx immediate with H=1")
            imm10l = _bits(second, 10, 1)
            offset = _sext(
                (sign << 24) | (i1 << 23) | (i2 << 22) | (imm10 << 12) | (imm10l << 2), 25
            )
            target = (((address + 4) & ~3) + offset) & 0xFFFF_FFFF
            return _make(raw, address, "blx", (Target(target, "arm"),), isa="T32",
                         cond=it_cond, control=Control(
                             "call", "bx", link=True, target=Target(target, "arm"),
                             return_address=((address + 4) | 1) & 0xFFFF_FFFF))
    if first & 0xFFF0 == 0xE8D0 and second & 0xFFE0 == 0xF000:
        base, index = _bits(first, 3, 0), _bits(second, 3, 0)
        if base == 13 or index in (13, 15):
            raise UnsupportedEncoding("invalid table branch registers")
        halfword = bool(_bit(second, 4))
        memory = Mem(base, reg=index, shift_kind="lsl" if halfword else None,
                     shift_amount=int(halfword))
        return _make(raw, address, "tbh" if halfword else "tbb", (memory,),
                     isa="T32", cond=it_cond, control=Control("table_branch", "branch"))
    transfer = _THUMB_SINGLE_TRANSFER.get(first & 0xFF70)
    if transfer is not None:
        return _t32_single_transfer(first, second, address, it_cond, transfer)
    if first & 0xFFE0 == 0xE840 or first & 0xFFE0 == 0xE8C0:
        return _t32_exclusive(first, second, address, it_cond)
    if first & 0xFE40 == 0xE840 and first & 0x0120:
        return _t32_double_transfer(first, second, address, it_cond)
    if _bits(first, 15, 9) == 0b1110100 and _bits(first, 8, 6) in (0b100, 0b010):
        # Load/store multiple (T2): STMDB/LDMIA with optional writeback.
        load = bool(_bit(first, 4))
        wback = bool(_bit(first, 5))
        rn = _bits(first, 3, 0)
        registers = tuple(index for index in range(16) if _bit(second, index))
        if (len(registers) < 2 or rn == 15 or 13 in registers
                or (15 in registers and (not load or 14 in registers))
                or (wback and rn in registers)):
            raise UnsupportedEncoding("invalid wide multiple-transfer registers")
        increment = _bits(first, 8, 7) == 0b01
        if increment:
            name = "ldm" if load else "stm"
        else:
            name = "ldmdb" if load else "stmdb"
        operands: tuple[Operand, ...] = (Reg(rn), RegList(registers))
        if rn == 13 and wback and len(registers) >= 2:
            if load and increment:
                name, operands = "pop", (RegList(registers),)
            elif not load and not increment:
                name, operands = "push", (RegList(registers),)
        control = Control("pc_load", "load") if load and 15 in registers else None
        return _make(raw, address, name, operands, isa="T32", cond=it_cond,
                     writeback=wback, control=control, variant="t2")
    raise UnsupportedEncoding("T32 encoding outside the implemented tables")


def _t32_multiply(first: int, second: int, address: int, it_cond: str | None) -> Decoded:
    group, opcode = first & 0xFFF0, _bits(second, 7, 4)
    left, right = first & 15, second & 15
    upper, lower = _bits(second, 15, 12), _bits(second, 11, 8)
    if any(register in (13, 15) for register in (left, right, lower)) or upper == 13:
        raise UnsupportedEncoding("invalid wide multiply registers")
    if group == 0xFB00 and opcode == 0 and upper == 15:
        name, operands = "mul", (Reg(lower), Reg(left), Reg(right))
    elif group == 0xFB00 and opcode in (0, 1) and upper != 15:
        name = "mla" if opcode == 0 else "mls"
        operands = (Reg(lower), Reg(left), Reg(right), Reg(upper))
    elif (group == 0xFB10 and opcode < 4) or (group == 0xFB50 and opcode == 0):
        halves = "m" if group == 0xFB50 else "bt"[opcode >> 1] + "bt"[opcode & 1]
        accumulate = upper != 15
        name = ("smmla" if accumulate else "smmul") if halves == "m" else (
            ("smla" if accumulate else "smul") + halves)
        operands = (Reg(lower), Reg(left), Reg(right))
        if accumulate:
            operands += (Reg(upper),)
    elif group in (0xFB90, 0xFBB0) and opcode == 15 and upper == 15:
        name = "sdiv" if group == 0xFB90 else "udiv"
        operands = (Reg(lower), Reg(left), Reg(right))
    else:
        name = _THUMB_LONG_MULTIPLY.get((group, opcode))
        if name is None or upper in (lower, 15):
            raise UnsupportedEncoding("unsupported wide multiply form or register pair")
        operands = (Reg(upper), Reg(lower), Reg(left), Reg(right))
    return _make((first << 16) | second, address, name, operands, isa="T32", cond=it_cond)


def _t32_immediate(first: int, second: int) -> int:
    return (_bit(first, 10) << 11) | (_bits(second, 14, 12) << 8) | _bits(second, 7, 0)


def _thumb_expand_imm(immediate: int) -> Imm:
    pattern, byte = immediate >> 8, immediate & 255
    if pattern < 4:
        if pattern and not byte:
            raise UnsupportedEncoding("zero replicated Thumb immediate")
        return Imm(byte * (1, 0x00010001, 0x01000100, 0x01010101)[pattern])
    rotation = immediate >> 7
    value = 0x80 | (immediate & 127)
    return Imm(_ror32(value, rotation), carry_from_rotation=True)


def _t32_data_processing(first, second, address, it_cond, operand, variant):
    name = _THUMB_DP.get(_bits(first, 8, 5))
    if name is None:
        raise UnsupportedEncoding("unallocated wide data processing opcode")
    flags = bool(_bit(first, 4))
    source, dest = _bits(first, 3, 0), _bits(second, 11, 8)
    if source == 15 and name in {"orr", "orn"} and dest not in (13, 15):
        name = "mov" if name == "orr" else "mvn"
        operands = (Reg(dest), operand)
        if name == "mov" and isinstance(operand, Shifted):
            name = operand.kind
            operands = (Reg(dest), Reg(operand.reg))
            if name != "rrx":
                operands += (Imm(operand.amount),)
    elif dest == 15 and flags and name in _THUMB_TEST and source != 15:
        if source == 13 and name not in {"add", "sub"}:
            raise UnsupportedEncoding("invalid wide test source register")
        name, operands = _THUMB_TEST[name], (Reg(source), operand)
    else:
        if (source == 15 or dest == 15
                or (source == 13 and name not in {"add", "sub"})
                or (dest == 13 and source != 13)
                or (dest == 13 and isinstance(operand, Shifted)
                    and (operand.kind != "lsl" or operand.amount > 3))):
            raise UnsupportedEncoding("invalid wide data processing registers")
        operands = (Reg(dest), Reg(source), operand)
    return _make((first << 16) | second, address, name, operands, isa="T32",
                 cond=it_cond, setflags=flags, variant=variant)


def _t32_double_transfer(first: int, second: int, address: int,
                         it_cond: str | None) -> Decoded:
    base = _bits(first, 3, 0)
    left, right = _bits(second, 15, 12), _bits(second, 11, 8)
    load = bool(_bit(first, 4))
    pre, add, writeback = (bool(_bit(first, bit)) for bit in (8, 7, 5))
    if (left in (13, 15) or right in (13, 15) or (load and left == right)
            or (base == 15 and (not load or writeback))
            or (writeback and base in (left, right))):
        raise UnsupportedEncoding("invalid wide doubleword transfer registers")
    memory = Mem(base, imm=4 * _bits(second, 7, 0), add=add, index=pre, wback=writeback)
    return _make((first << 16) | second, address, "ldrd" if load else "strd",
                 (Reg(left), Reg(right), memory), isa="T32", cond=it_cond, writeback=writeback)


def _t32_exclusive(first: int, second: int, address: int, it_cond: str | None) -> Decoded:
    load = bool(_bit(first, 4))
    base, value = _bits(first, 3, 0), _bits(second, 15, 12)
    if first & 0xFFE0 == 0xE840:
        suffix, status = "", _bits(second, 11, 8)
        memory = Mem(base, imm=4 * _bits(second, 7, 0))
        reserved = not load or status == 15
    else:
        suffix, status = _THUMB_EXCLUSIVE_WIDTH.get(_bits(second, 7, 4)), _bits(second, 3, 0)
        memory = Mem(base)
        reserved = (not load or status == 15) and (suffix == "d" or _bits(second, 11, 8) == 15)
    if suffix is None or not reserved:
        raise UnsupportedEncoding("unallocated wide exclusive transfer")
    values = (value, _bits(second, 11, 8)) if suffix == "d" else (value,)
    if (base == 15 or any(register in (13, 15) for register in values)
            or (load and suffix == "d" and value == values[1])
            or (not load and (status in (13, 15) or status in (base, *values)))):
        raise UnsupportedEncoding("invalid wide exclusive registers")
    operands: tuple[Operand, ...] = (*map(Reg, values), memory)
    if not load:
        operands = (Reg(status), *operands)
    return _make((first << 16) | second, address, ("ldrex" if load else "strex") + suffix,
                 operands, isa="T32", cond=it_cond)


def _t32_single_transfer(first: int, second: int, address: int,
                         it_cond: str | None, mnemonic: str) -> Decoded:
    load = mnemonic.startswith("ldr")
    word = mnemonic in {"ldr", "str"}
    base, register = _bits(first, 3, 0), _bits(second, 15, 12)
    if not word and register in (13, 15):
        raise UnsupportedEncoding("unsupported wide narrow transfer register or hint")
    imm12 = _bits(second, 11, 0)
    if base == 15:
        if not load:
            raise UnsupportedEncoding("wide store with PC base")
        memory = Mem(base, imm=imm12, add=bool(_bit(first, 7)))
    elif _bit(first, 7):
        memory = Mem(base, imm=imm12)
    elif _bit(second, 11):
        index, add, writeback = (bool(_bit(second, bit)) for bit in (10, 9, 8))
        if (not index and not writeback) or (index and add and not writeback):
            raise UnsupportedEncoding("unallocated or unprivileged wide word transfer")
        if writeback and base == register:
            raise UnsupportedEncoding("wide word transfer writes back to its value register")
        memory = Mem(base, imm=imm12 & 0xFF, add=add, index=index, wback=writeback)
    elif second & 0xFC0 == 0:
        offset = _bits(second, 3, 0)
        if offset in (13, 15):
            raise UnsupportedEncoding("invalid wide word transfer index")
        shift = _bits(second, 5, 4)
        memory = Mem(base, reg=offset, shift_kind="lsl" if shift else None,
                     shift_amount=shift)
    else:
        raise UnsupportedEncoding("unallocated wide word transfer")
    if not load and register == 15:
        raise UnsupportedEncoding("wide store with PC value")
    operands: tuple[Operand, ...] = (Reg(register), memory)
    if word and base == 13 and memory.imm == 4 and memory.wback:
        if load and not memory.index and memory.add:
            mnemonic, operands = "pop", (RegList((register,)),)
        elif not load and memory.index and not memory.add:
            mnemonic, operands = "push", (RegList((register,)),)
    control = Control("pc_load", "load") if load and register == 15 else None
    return _make((first << 16) | second, address, mnemonic, operands, isa="T32",
                 cond=it_cond, writeback=memory.wback, control=control)

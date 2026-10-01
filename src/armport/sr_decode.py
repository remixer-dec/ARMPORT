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

from dataclasses import dataclass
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

    kind: str  # branch, call, indirect_branch, indirect_call, pc_load, pc_alu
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
        return self.cond not in (None, "al")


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


def decode(isa: str, encoding: bytes, address: int = 0) -> Decoded:
    """Decode one instance from its exact little-endian bytes."""

    if isa == "A32":
        if len(encoding) != 4:
            raise UnsupportedEncoding("A32 encodings are four bytes")
        return decode_a32(int.from_bytes(encoding, "little"), address)
    if isa == "T16":
        if len(encoding) != 2:
            raise UnsupportedEncoding("T16 encodings are two bytes")
        return decode_t16(int.from_bytes(encoding, "little"), address)
    if isa == "T32":
        if len(encoding) != 4:
            raise UnsupportedEncoding("T32 encodings are four bytes")
        first = int.from_bytes(encoding[:2], "little")
        second = int.from_bytes(encoding[2:], "little")
        return decode_t32(first, second, address)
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
        nonzero = bool(_bit(half, 11))
        rn = _bits(half, 2, 0)
        imm = (_bit(half, 9) << 6) | (_bits(half, 7, 3) << 1)
        target = (address + 4 + imm) & 0xFFFF_FFFF
        return make("cbnz" if nonzero else "cbz", (Reg(rn), Target(target, "thumb")),
                    control=Control("branch", "branch", target=Target(target, "thumb")))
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
        return make("it", (Imm(_bits(half, 7, 4)), Imm(mask)))
    raise UnsupportedEncoding("T16 miscellaneous")


# --------------------------------------------------------------------------
# T32 (only the forms present in Thumb-1 style code are admitted)
# --------------------------------------------------------------------------


def decode_t32(first: int, second: int, address: int = 0,
               it_cond: str | None = None) -> Decoded:
    first &= 0xFFFF
    second &= 0xFFFF
    raw = (first << 16) | second
    if _bits(first, 15, 11) not in (0b11101, 0b11110, 0b11111):
        raise UnsupportedEncoding("not a 32-bit Thumb encoding")
    if _bits(first, 15, 11) == 0b11110 and _bit(second, 15):
        op = _bits(second, 14, 12)
        sign = _bit(first, 10)
        j1 = _bit(second, 13)
        j2 = _bit(second, 11)
        i1 = 1 - (j1 ^ sign)
        i2 = 1 - (j2 ^ sign)
        imm10 = _bits(first, 9, 0)
        if op in (0b101, 0b111):
            imm11 = _bits(second, 10, 0)
            offset = _sext(
                (sign << 24) | (i1 << 23) | (i2 << 22) | (imm10 << 12) | (imm11 << 1), 25
            )
            target = (address + 4 + offset) & 0xFFFF_FFFF
            if op == 0b111:
                return _make(raw, address, "bl", (Target(target, "thumb"),), isa="T32",
                             cond=it_cond, control=Control(
                                 "call", "branch", link=True, target=Target(target, "thumb"),
                                 return_address=((address + 4) | 1) & 0xFFFF_FFFF))
            return _make(raw, address, "b", (Target(target, "thumb"),), isa="T32",
                         cond=it_cond, control=Control(
                             "branch", "branch", target=Target(target, "thumb")),
                         variant="t4")
        if op in (0b100, 0b110):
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
    if _bits(first, 15, 9) == 0b1110100 and _bits(first, 8, 6) in (0b100, 0b010):
        # Load/store multiple (T2): STMDB/LDMIA with optional writeback.
        load = bool(_bit(first, 4))
        wback = bool(_bit(first, 5))
        rn = _bits(first, 3, 0)
        registers = tuple(index for index in range(16) if _bit(second, index))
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
    raise UnsupportedEncoding("T32 encoding outside the admitted Thumb-1 subset")

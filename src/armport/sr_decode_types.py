"""Operand and instruction records shared by the integer and SIMD decoders."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Final, Union


CONDITIONS: Final = (
    "eq", "ne", "cs", "cc", "mi", "pl", "vs", "vc",
    "hi", "ls", "ge", "lt", "gt", "le", "al",
)


class UnsupportedEncoding(ValueError):
    """The word is outside the implemented, verified decode tables."""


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

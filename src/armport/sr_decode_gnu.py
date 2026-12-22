"""Independent GNU objdump cross-check for :mod:`armport.sr_decode`.

The SR decoder is authoritative for semantics, so it must itself be checked by
an independent implementation.  GNU binutils' ARM disassembler shares no code
with the SR decoder or with Capstone.  This module renders a decoded record in
objdump's ``reg-names-raw`` dialect and compares it with objdump's own text for
every instance.  Rendering exists only for this comparison; nothing downstream
consumes text.
"""

from __future__ import annotations

import re
import shutil
import struct
import subprocess
import tempfile
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path

from .errors import ToolchainError
from .sr_decode import (
    Coproc, Decoded, Imm, Mem, Reg, RegList, Shifted, SysReg, Target, UnsupportedEncoding,
    CONDITIONS, decode, thumb_it_prefix,
)
from .sr_decode_types import ElementList, Scalar, VReg, VRegList
from .sr_decode_simd import vfp_expand_imm32


OBJDUMP: str = "arm-linux-gnueabihf-objdump"
_DP_NAMES = frozenset({
    "and", "eor", "sub", "rsb", "add", "adc", "sbc", "rsc", "tst", "teq",
    "cmp", "cmn", "orr", "mov", "bic", "mvn",
})
_LINE = re.compile(r"^\s*([0-9a-f]+):\s+((?:[0-9a-f]{4,8}\s)+)\s*(\S+)?\s*(.*)$")


@dataclass(frozen=True, slots=True)
class GnuInstance:
    isa: str
    encoding: bytes
    slot_address: int


@dataclass(frozen=True, slots=True)
class GnuComparison:
    isa: str
    encoding: bytes
    status: str  # match, mismatch, sr_unsupported
    gnu: str
    sr: str | None
    reason: str | None = None
    it_cond: str | None = None


# --------------------------------------------------------------------------
# objdump execution
# --------------------------------------------------------------------------


def gnu_disassemble(instances: Sequence[GnuInstance]) -> dict[int, str]:
    """Disassemble instances placed at their slot addresses.

    Instances of one ISA are packed back to back (slot addresses must be
    consecutive and naturally aligned).  Returns ``slot_address -> text``.
    """

    executable = shutil.which(OBJDUMP)
    if executable is None:
        raise ToolchainError(f"SR_DECODE_GNU_MISSING: {OBJDUMP}")
    if not instances:
        return {}
    isas = {item.isa for item in instances}
    thumb = bool(isas & {"T16", "T32"})
    if thumb and "A32" in isas:
        raise ValueError("one objdump batch must not mix ARM and Thumb")
    ordered = sorted(instances, key=lambda item: item.slot_address)
    base = ordered[0].slot_address
    blob = bytearray()
    for item in ordered:
        if item.slot_address - base != len(blob):
            raise ValueError("objdump slots must be contiguous")
        blob.extend(item.encoding)
    options = "reg-names-raw" + (",force-thumb" if thumb else "")
    with tempfile.TemporaryDirectory(prefix="armport-sr-gnu-") as temporary:
        path = Path(temporary) / "blob.bin"
        path.write_bytes(bytes(blob))
        completed = subprocess.run(
            [executable, "-D", "-b", "binary", "-m", "arm", "-M", options,
             f"--adjust-vma=0x{base:x}", str(path)],
            check=False, capture_output=True, text=True,
        )
    if completed.returncode:
        raise ToolchainError(f"SR_DECODE_GNU_FAILED: {completed.stderr.strip()[:200]}")
    result: dict[int, str] = {}
    for line in completed.stdout.splitlines():
        match = _LINE.match(line)
        if not match:
            continue
        address = int(match.group(1), 16)
        mnemonic = match.group(3) or ""
        operands = match.group(4) or ""
        result[address] = normalize_gnu_text(mnemonic, operands)
    return result


def normalize_gnu_text(mnemonic: str, operands: str) -> str:
    operands = re.sub(r"\s*[@;].*$", "", operands).strip()
    operands = re.sub(r"\s+", " ", operands)
    return f"{mnemonic.strip()} {operands}".strip()


# --------------------------------------------------------------------------
# Rendering in objdump's dialect
# --------------------------------------------------------------------------


def _r(n: int) -> str:
    return f"r{n}"


def _imm(value: int) -> str:
    return f"#{value}"


def _shift_text(kind: str, amount: int | None, amount_reg: int | None) -> str:
    if kind == "rrx":
        return "rrx"
    if amount_reg is not None:
        return f"{kind} {_r(amount_reg)}"
    return f"{kind} #{amount}"


def _operand(decoded: Decoded, operand: object) -> str:
    if isinstance(operand, Reg):
        return _r(operand.n)
    if isinstance(operand, Imm):
        if decoded.mnemonic == "svc":
            return f"0x{operand.value:08x}"
        value = operand.value
        if decoded.isa == "A32" and value >= 0x8000_0000 and decoded.mnemonic in {
            "and", "eor", "sub", "rsb", "add", "adc", "sbc", "rsc", "tst", "teq",
            "cmp", "cmn", "orr", "mov", "bic", "mvn",
        }:
            value -= 1 << 32
        return _imm(value)
    if isinstance(operand, Shifted):
        return f"{_r(operand.reg)}, " + _shift_text(
            operand.kind, operand.amount, operand.amount_reg)
    if isinstance(operand, Mem):
        return _memory(decoded, operand)
    if isinstance(operand, RegList):
        return "{" + ", ".join(_r(value) for value in operand.regs) + "}"
    if isinstance(operand, VReg):
        return f"{operand.kind}{operand.n}"
    if isinstance(operand, VRegList):
        first = f"{operand.kind}{operand.first}"
        if operand.count == 1:
            return "{" + first + "}"
        return "{" + f"{first}-{operand.kind}{operand.first + operand.count - 1}" + "}"
    if isinstance(operand, Scalar):
        return f"d{operand.d}[{operand.index}]"
    if isinstance(operand, ElementList):
        return _element_list(operand)
    if isinstance(operand, SysReg):
        return {"apsr_nzcv": "APSR_nzcv"}.get(operand.name, operand.name)
    if isinstance(operand, Target):
        return f"0x{operand.address:x}"
    if isinstance(operand, Coproc):
        return _coproc(decoded, operand)
    raise TypeError(f"unrenderable operand {operand!r}")


def _element_list(operand: ElementList) -> str:
    regs = operand.regs
    lane = "" if operand.lane is None else ("[]" if operand.lane < 0 else f"[{operand.lane}]")
    consecutive = all(regs[index + 1] == regs[index] + 1 for index in range(len(regs) - 1))
    if len(regs) > 1 and consecutive and (operand.lane is None or operand.lane < 0):
        return "{" + f"d{regs[0]}{lane}-d{regs[-1]}{lane}" + "}"
    if lane:
        return "{" + ",".join(f"d{value}{lane}" for value in regs) + "}"
    return "{" + ", ".join(f"d{value}" for value in regs) + "}"


def _memory(decoded: Decoded, memory: Mem) -> str:
    base = _r(memory.base)
    if decoded.isa != "T32" and memory.base == 15 and memory.imm is not None and decoded.mnemonic in {
            "ldr", "ldrb"} and memory.index and not memory.wback:
        base = "pc"
    if decoded.isa == "T16" and memory.imm is not None:
        if memory.base == 13:
            base = "sp"
        return f"[{base}, #{memory.imm}]"
    if memory.align is not None or decoded.mnemonic.startswith(("vld1", "vld2", "vld3", "vld4", "vst1", "vst2", "vst3", "vst4")):
        text = f"[{base}" + (f" :{memory.align * 8}" if memory.align else "") + "]"
        if memory.reg is not None:
            return f"{text}, {_r(memory.reg)}"
        return text + ("!" if memory.wback else "")
    sign = "" if memory.add else "-"
    if memory.reg is not None:
        offset = f"{sign}{_r(memory.reg)}"
        if memory.shift_kind is not None:
            offset += ", " + _shift_text(memory.shift_kind, memory.shift_amount, None)
    else:
        value = memory.imm or 0
        if memory.index and value == 0 and memory.add:
            offset = ""
        else:
            offset = f"#{sign}{value}"
    if not memory.index:
        return f"[{base}], {offset}"
    if offset:
        return f"[{base}, {offset}]" + ("!" if memory.wback else "")
    return f"[{base}]" + ("!" if memory.wback else "")


def _coproc(decoded: Decoded, operand: Coproc) -> str:
    fields = dict(operand.fields)
    name = decoded.mnemonic
    if name.startswith(("mcr", "mrc")):
        return (f"{fields['coproc']}, {fields['opc1']}, {_r(fields['rt'])}, "
                f"cr{fields['crn']}, cr{fields['crm']}, {{{fields['opc2']}}}")
    if name.startswith("cdp"):
        return (f"{fields['coproc']}, {fields['opc1']}, cr{fields['crd']}, "
                f"cr{fields['crn']}, cr{fields['crm']}, {{{fields['opc2']}}}")
    if name.startswith(("mcrr", "mrrc")):
        return (f"{fields['coproc']}, {fields['opc1']}, {_r(fields['rt'])}, "
                f"{_r(fields['rt2'])}, cr{fields['crm']}")
    if "coproc" in fields:
        return f"{fields['coproc']}, cr{fields['crd']}"
    return f"[{_r(fields['base'])}], {{{fields['option']}}}"


def render_gnu(decoded: Decoded) -> str:
    """Render the semantic record as objdump would print it."""

    mnemonic = decoded.mnemonic
    cond = decoded.cond or ""
    if (decoded.isa, decoded.raw) in {("A32", 0xE1A00000), ("T16", 0x46C0)}:
        return f"nop{cond}"
    if decoded.isa == "A32" and mnemonic == "nop":
        return f"nop{cond} {{0}}"
    if decoded.isa == "A32" and decoded.variant == "imm" and mnemonic in _DP_NAMES:
        rotation = ((decoded.raw >> 8) & 0xF) * 2
        immediate = decoded.raw & 0xFF
        value = decoded.operands[-1].value  # type: ignore[union-attr]
        for canonical in range(0, 32, 2):
            if ((value << canonical) | (value >> ((32 - canonical) & 31))) & 0xFFFF_FFFF <= 0xFF:
                break
        if canonical != rotation:
            flag_text = "s" if decoded.setflags and mnemonic not in {"tst", "teq", "cmp", "cmn"} else ""
            head = ", ".join(_operand(decoded, value) for value in decoded.operands[:-1])
            return f"{mnemonic}{flag_text}{cond} {head}, #{immediate}, {rotation}"
    flag = "s" if decoded.setflags and mnemonic not in {"tst", "teq", "cmp", "cmn"} else ""
    operands = list(decoded.operands)
    dts = "".join("." + value for value in decoded.datatypes)
    isa = decoded.isa

    if mnemonic in {"vldr", "vstr"}:
        dts = ""
    if mnemonic == "vshl" and isinstance(operands[-1], Imm):
        # objdump prints the signed type for the sign-agnostic immediate form.
        dts = ".s" + decoded.datatypes[0][1:]
    if mnemonic == "vmov" and decoded.variant == "imm":
        operands = [operands[0], Imm(operands[1].value)]  # type: ignore[union-attr]
    if mnemonic in {"vcmp", "vcmpe"} and decoded.variant == "zero":
        return f"{mnemonic}{cond}{dts} {_operand(decoded, operands[0])}, #0.0"
    if mnemonic in {"vmov", "vorr", "vbic", "vmvn"} and decoded.variant.startswith("cmode"):
        return _render_neon_immediate(decoded, cond)
    if isa == "A32" and mnemonic in {"ldrd", "strd"} and len(operands) == 3:
        operands = [operands[0], operands[2]]
    if isa == "A32" and mnemonic in {"ldrexd", "strexd"}:
        operands = [value for index, value in enumerate(operands)
                    if not (mnemonic == "ldrexd" and index == 1)
                    and not (mnemonic == "strexd" and index == 2)]
    if isa == "T16":
        return _render_t16(decoded, flag, cond, operands)
    if isa == "T32":
        if (mnemonic in {"b", "ldr", "str", "ldrb", "strb", "ldrh", "strh", "ldrsb", "ldrsh",
                         "mul", "sxth", "sxtb", "uxth", "uxtb", "rev", "rev16", "revsh"}
                or decoded.variant in {"modified-imm", "shifted-reg", "register-shift"}):
            dts = ".w"
        if decoded.variant == "plain-imm":
            mnemonic += "w"
        if decoded.variant in {"modified-imm", "shifted-reg"} and mnemonic in {"orn", "rsb", "teq"}:
            dts = ""
        if decoded.variant == "shifted-reg" and mnemonic in {"lsl", "lsr", "asr", "ror", "rrx"}:
            shift = None if mnemonic == "rrx" else operands[2].value
            operands = [operands[0], Shifted(operands[1].n, mnemonic, shift)]
            mnemonic = "mov"
        if mnemonic in {"ldm", "stm"}:
            mnemonic, dts = mnemonic + "ia", ".w"
        if mnemonic == "pop":
            registers = operands[0].regs  # type: ignore[union-attr]
            if len(registers) == 1:
                operands = [Reg(registers[0]), Mem(13, imm=4, index=False, wback=True)]
                mnemonic, dts = "ldr", ".w"
            else:
                operands.insert(0, Reg(13))
                mnemonic, dts = "ldmia", ".w"
        if mnemonic == "push":
            registers = operands[0].regs  # type: ignore[union-attr]
            if len(registers) == 1:
                operands = [Reg(registers[0]), Mem(13, imm=4, add=False, wback=True)]
                mnemonic, dts = "str", ".w"
            else:
                operands.insert(0, Reg(13))
                mnemonic, dts = "stmdb", ""
    text = [_operand(decoded, value) for value in operands]
    if mnemonic in {"vldmia", "vstmia", "vldmdb", "vstmdb", "fldmiax", "fstmiax",
                    "fldmdbx", "fstmdbx"} and decoded.writeback:
        text[0] += "!"
    if mnemonic in {"ldm", "stm", "ldmia", "ldmib", "ldmda", "ldmdb", "stmia", "stmib", "stmda", "stmdb"}:
        if decoded.writeback:
            text[0] += "!"
        if mnemonic == "stm" and decoded.writeback:
            mnemonic = "stmia"
        if mnemonic == "ldm" and decoded.operands[0] == Reg(13) and decoded.writeback:
            mnemonic = "ldmfd"
    if mnemonic in {"mrc", "mrc2"} and dict(decoded.operands[0].fields).get("rt") == 15:  # type: ignore[union-attr]
        parts = text[0].split(", ")
        parts[2] = "APSR_nzcv"
        text[0] = ", ".join(parts)
    body = ", ".join(text)
    full = f"{mnemonic}{flag}{cond}{dts}"
    return f"{full} {body}".strip()


def _render_neon_immediate(decoded: Decoded, cond: str) -> str:
    destination = _operand(decoded, decoded.operands[0])
    dt = decoded.datatypes[0]
    value = decoded.operands[1].value  # type: ignore[union-attr]
    if dt == "f32":
        element = value & 0xFFFF_FFFF
        number = struct.unpack("<f", element.to_bytes(4, "little"))[0]
        text = f"#{number:g}" if number != int(number) else f"#{int(number)}"
    elif dt == "i64":
        text = f"#0x{value:016x}"
    elif dt == "i8":
        text = f"#{value & 0xFF}"
    elif dt == "i16":
        text = f"#{value & 0xFFFF}"
    else:
        # objdump prints a 32-bit element as a signed number.
        element = value & 0xFFFF_FFFF
        text = f"#{element - (element >> 31 << 32)}"
    if decoded.mnemonic in {"vmvn"} and dt == "i32":
        pass
    return f"{decoded.mnemonic}{cond}.{dt} {destination}, {text}"


def _render_t16(decoded: Decoded, flag: str, cond: str, operands: list[object]) -> str:
    mnemonic = decoded.mnemonic
    if mnemonic == "it":
        first, mask = (operand.value for operand in operands)
        state = first << 4 | mask
        suffix = ""
        while state & 7:
            state = (state & 0xE0) | ((state << 1) & 0x1F)
            suffix += "t" if state >> 4 == first else "e"
        return f"it{suffix} {CONDITIONS[first]}"
    text = [_operand(decoded, value) for value in operands]
    if mnemonic in {"b"}:
        return f"b{cond}.n {text[0]}"
    if mnemonic == "mul":
        return f"mul{flag}{cond} {text[0]}, {text[1]}"
    if mnemonic == "add" and decoded.variant == "sp" and operands[1] == Reg(13) \
            and operands[0] != Reg(13):
        return f"add{cond} {text[0]}, sp, {text[2]}"
    if mnemonic == "add" and decoded.variant == "adr":
        return f"add{cond} {text[0]}, pc, {text[2]}"
    if mnemonic in {"add", "sub"} and decoded.variant == "sp" and operands[0] == Reg(13):
        return f"{mnemonic}{cond} sp, {text[2]}"
    if mnemonic in {"and", "eor", "adc", "sbc", "orr", "bic"} and len(text) == 3:
        return f"{mnemonic}{flag}{cond} {text[0]}, {text[2]}"
    if mnemonic in {"lsl", "lsr", "asr", "ror"} and len(text) == 3 and isinstance(
            operands[2], Reg):
        return f"{mnemonic}{flag}{cond} {text[0]}, {text[2]}"
    if mnemonic == "rsb" and operands[-1] == Imm(0):
        return f"neg{flag}{cond} {text[0]}, {text[1]}"
    if mnemonic in {"add", "sub"} and decoded.variant == "imm8":
        return f"{mnemonic}{flag}{cond} {text[0]}, {text[2]}"
    if mnemonic == "add" and decoded.variant == "t16_hi":
        return f"add{cond} {text[0]}, {text[2]}"
    if mnemonic in {"add", "sub"} and decoded.variant == "sp" and operands[0] == Reg(13) \
            and operands[1] == Reg(13):
        return f"{mnemonic}{cond} r13, {text[2]}"
    if mnemonic in {"ldm", "stm"}:
        wb = "!" if decoded.writeback else ""
        return f"{mnemonic}ia{cond} {text[0]}{wb}, {text[1]}"
    body = ", ".join(text)
    return f"{mnemonic}{flag}{cond} {body}".strip()


# --------------------------------------------------------------------------
# Comparison
# --------------------------------------------------------------------------


def compare_with_gnu(
    items: Iterable[tuple[str, bytes] | tuple[str, bytes, str | None]],
    *,
    batch: int = 20000,
) -> list[GnuComparison]:
    """Compare each distinct encoding and IT context with objdump."""

    unique = sorted({(item[0], item[1], item[2] if len(item) == 3 else None)
                     for item in items}, key=lambda value: (value[0], value[1], value[2] or ""))
    results: list[GnuComparison] = []
    arm = [value for value in unique if value[0] == "A32"]
    thumb16 = [value for value in unique if value[0] == "T16"]
    thumb32 = [value for value in unique if value[0] == "T32"]
    for group in (arm, thumb16, thumb32):
        for start in range(0, len(group), batch):
            chunk = group[start:start + batch]
            slots: list[GnuInstance] = []
            subjects: list[tuple[GnuInstance, str | None]] = []
            address = 0x1000_0000
            for isa, encoding, it_cond in chunk:
                if (len(encoding) != (2 if isa == "T16" else 4)
                        or (isa != "A32" and (encoding[1] >> 3 >= 0x1D) != (isa == "T32"))):
                    results.append(GnuComparison(isa, encoding, "sr_unsupported", "<missing>",
                                                 None, "encoding width differs from ISA", it_cond))
                    continue
                if isa != "A32" and it_cond is not None:
                    try:
                        prefix = thumb_it_prefix(it_cond)
                    except UnsupportedEncoding as error:
                        results.append(GnuComparison(isa, encoding, "sr_unsupported",
                                                     "<missing>", None, str(error), it_cond))
                        continue
                    slots.append(GnuInstance("T16", prefix, address))
                    address += len(prefix)
                slot = GnuInstance(isa, encoding, address)
                slots.append(slot)
                subjects.append((slot, it_cond))
                address += len(encoding)
                if isa == "T16" and encoding[1] == 0xBF and (mask := encoding[0] & 15):
                    # Consume the full IT block so its state cannot reach the
                    # next encoding in this batch.
                    for _ in range(5 - (mask & -mask).bit_length()):
                        slots.append(GnuInstance("T16", b"\x00\xbf", address))
                        address += 2
            texts = gnu_disassemble(slots)
            for slot, it_cond in subjects:
                gnu = texts.get(slot.slot_address, "<missing>")
                try:
                    decoded = decode(slot.isa, slot.encoding, slot.slot_address, it_cond)
                except UnsupportedEncoding as error:
                    results.append(GnuComparison(slot.isa, slot.encoding, "sr_unsupported",
                                                 gnu, None, str(error), it_cond))
                    continue
                rendered = render_gnu(decoded)
                status = "match" if _equivalent(rendered, gnu) else "mismatch"
                results.append(GnuComparison(slot.isa, slot.encoding, status, gnu, rendered,
                                             it_cond=it_cond))
    return results


def _equivalent(sr_text: str, gnu_text: str) -> bool:
    return _canonical(sr_text) == _canonical(gnu_text)


def _canonical(text: str) -> str:
    text = text.replace("\t", " ")
    text = re.sub(r"\s+", " ", text).strip().replace(", ", ",")
    mnemonic, separator, operands = text.partition(" ")
    # Some GNU versions print the stack addressing alias for single-register
    # STMDB. Both names specify decrement-before, with the same writeback bit.
    if mnemonic.startswith("stmfd") and mnemonic[5:] in ("", *CONDITIONS):
        return "stmdb" + mnemonic[5:] + separator + operands
    return text


__all__ = [
    "GnuComparison",
    "GnuInstance",
    "compare_with_gnu",
    "gnu_disassemble",
    "render_gnu",
    "vfp_expand_imm32",
]

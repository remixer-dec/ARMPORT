"""Advanced SIMD templates driven by the semantic decoder.

Covers structure loads and stores, and the data-processing forms that
:mod:`sr_templates_fp` does not lower. Guest q(n) is host v(n), and guest d(n)
is half n%2 of v(n/2). A low half is read in place, because a 64-bit
arrangement ignores the rest of the vector. A 64-bit result goes through a
scratch vector, because writing one clears the upper half.

ARMv7 Advanced SIMD arithmetic uses the standard FPSCR value: flush to zero,
default NaN, round to nearest. Cumulative status, including QC, is shared.
"""

from __future__ import annotations

from .sr_decode import Imm, Mem, UnsupportedEncoding
from .sr_decode_types import Decoded, ElementList, Scalar, VReg, VRegList
from .sr_fp_status_asm import fp_status_lines, neon_fpcr_enter, neon_fpcr_leave
from .sr_memory_alignment import memory_alignment_guard
from .sr_template_core import (
    TemplateContext, TemplateInstance, TemplateResult, wrap_condition_skip,
)
from .sr_templates_mem import _add_signed, _guest_destination_name, _guest_source


STRUCTURE_MEMORY = frozenset(f"v{kind}{count}" for kind in ("ld", "st") for count in range(1, 5))

# Same-width operations by mnemonic and datatype letter ("" without a type).
_PLAIN = {
    "vadd": {"i": "add", "f": "fadd"}, "vsub": {"i": "sub", "f": "fsub"},
    "vmul": {"i": "mul", "p": "pmul", "f": "fmul"},
    "vhadd": {"s": "shadd", "u": "uhadd"}, "vhsub": {"s": "shsub", "u": "uhsub"},
    "vqsub": {"s": "sqsub", "u": "uqsub"}, "vqrdmulh": {"s": "sqrdmulh"},
    "vmin": {"s": "smin", "u": "umin", "f": "fmin"},
    "vpmax": {"s": "smaxp", "u": "umaxp", "f": "fmaxp"},
    "vpadd": {"i": "addp", "f": "faddp"},
    "vshl": {"s": "sshl", "u": "ushl", "i": "shl"}, "vshr": {"s": "sshr", "u": "ushr"},
    "vceq": {"i": "cmeq", "f": "fcmeq"}, "vcge": {"s": "cmge", "f": "fcmge"},
    "vcgt": {"s": "cmgt", "f": "fcmgt"}, "vcle": {"s": "cmle", "f": "fcmle"},
    "vclt": {"s": "cmlt", "f": "fcmlt"},
    "vabs": {"s": "abs", "f": "fabs"}, "vneg": {"s": "neg", "f": "fneg"}, "vclz": {"i": "clz"},
    "vrev16": {"": "rev16"}, "vrev32": {"": "rev32"}, "veor": {"": "eor"},
}
# These also read their destination.
_MERGING = {
    "vmla": {"i": "mla"}, "vmls": {"i": "mls"}, "vsli": {"": "sli"}, "vsri": {"": "sri"},
    "vbit": {"": "bit"}, "vbif": {"": "bif"},
}
_WIDENING = {
    "vmull": {"s": "smull", "u": "umull", "p": "pmull"}, "vaddw": {"s": "saddw", "u": "uaddw"},
}
_WIDENING_MERGING = {"vmlal": {"s": "smlal", "u": "umlal"}, "vmlsl": {"s": "smlsl", "u": "umlsl"}}
# The datatype names the wide source.
_NARROWING = {
    "vaddhn": {"i": "addhn"}, "vsubhn": {"i": "subhn"}, "vshrn": {"i": "shrn"},
    "vqshrn": {"s": "sqshrn", "u": "uqshrn"}, "vqshrun": {"s": "sqshrun"},
    "vqmovn": {"s": "sqxtn", "u": "uqxtn"}, "vqmovun": {"s": "sqxtun"},
}
_PERMUTE = {"vtrn": ("trn1", "trn2"), "vzip": ("zip1", "zip2")}
_SATURATING = frozenset({"vqsub", "vqrdmulh", "vqshrn", "vqshrun", "vqmovn", "vqmovun"})
_COMPARE_ZERO = frozenset({"vceq", "vcge", "vcgt", "vcle", "vclt"})
# Sign operations raise no exceptions and never flush.
_SIGN_ONLY = frozenset({"vabs", "vneg"})

NEON_MNEMONICS = STRUCTURE_MEMORY.union(
    _PLAIN, _MERGING, _WIDENING, _WIDENING_MERGING, _NARROWING, _PERMUTE,
    ("vswp", "vtbl", "vdup", "vcvt", "vmov"))

_ELEMENT = {8: "b", 16: "h", 32: "s", 64: "d"}


def emit_neon(instance: TemplateInstance, context: TemplateContext) -> TemplateResult | None:
    """Lower one Advanced SIMD instruction, or return None outside the tables."""

    try:
        decoded = context.decode(instance)
    except UnsupportedEncoding:
        return None
    if decoded.mnemonic not in NEON_MNEMONICS or decoded.unpredictable is not None:
        return None
    if decoded.mnemonic in STRUCTURE_MEMORY:
        result = _structure_memory(decoded, instance, context)
    else:
        result = _data_processing(decoded)
    return None if result is None else wrap_condition_skip(result, decoded.cond, context)


# ---- register views ----------------------------------------------------------

def _half(number: int) -> str:
    return f"v{number // 2}.d[{number % 2}]"


def _view(vector: int, bits: int, quad: bool) -> str:
    """One operand; a single 64-bit element is spelled as a scalar register."""
    if bits == 64 and not quad:
        return f"d{vector}"
    return f"v{vector}.{(128 if quad else 64) // bits}{_ELEMENT[bits]}"


def _read(lines: list[str], register: VReg, scratch: int) -> int:
    """The host vector whose low bits hold ``register``."""
    if register.kind == "q":
        return register.n
    if register.n % 2 == 0:
        return register.n // 2
    lines.append(f"mov d{scratch}, {_half(register.n)}")
    return scratch


def _lane(scalar: Scalar, bits: int) -> str:
    index = scalar.index + scalar.d % 2 * (64 // bits)
    return f"v{scalar.d // 2}.{_ELEMENT[bits]}[{index}]"


def _name(operand: object) -> set[str]:
    if isinstance(operand, VReg):
        return {f"{operand.kind}{operand.n}"}
    if isinstance(operand, Scalar):
        return {f"d{operand.d}"}
    if isinstance(operand, VRegList):
        return {f"d{operand.first + index}" for index in range(operand.count)}
    return set()


# ---- data processing ---------------------------------------------------------

def _data_processing(decoded: Decoded) -> TemplateResult | None:
    mnemonic, operands = decoded.mnemonic, decoded.operands
    if any(not isinstance(item, (VReg, VRegList, Scalar, Imm)) for item in operands) or any(
            isinstance(item, VReg) and item.kind == "s" for item in operands):
        return None
    datatype = decoded.datatypes[-1] if decoded.datatypes else "8"
    kind = datatype.rstrip("0123456789")
    bits = int(datatype[len(kind):])
    if datatype == "f64":
        return None
    lines: list[str] = []
    status = mnemonic in _SATURATING
    standard_fpscr = False
    if mnemonic == "vswp" or mnemonic in _PERMUTE:
        _permute(lines, mnemonic, operands, bits)
        return _result(lines, operands, written=2, merging=True)
    destination = operands[0]
    assert isinstance(destination, VReg)
    quad = destination.kind == "q"
    target = destination.n if quad else 18
    if mnemonic == "vtbl":
        _table_lookup(lines, operands)
    elif mnemonic == "vdup":
        if not isinstance(operands[1], Scalar):
            return None
        lines.append(f"dup {_view(target, bits, quad)}, {_lane(operands[1], bits)}")
    elif mnemonic == "vmov":
        # A byte mask is the only 64-bit immediate; sr_templates_fp has the rest.
        if datatype != "i64" or not isinstance(operands[1], Imm):
            return None
        lines.append(f"movi {f'v{target}.2d' if quad else f'd{target}'}, #0x{operands[1].value:x}")
    elif mnemonic == "vcvt":
        standard_fpscr = True
        into_float = decoded.datatypes[0] == "f32"
        integer = decoded.datatypes[1 if into_float else 0]
        operation = {"s32": "scvtf" if into_float else "fcvtzs",
                     "u32": "ucvtf" if into_float else "fcvtzu"}.get(integer)
        if operation is None or {integer, "f32"} != set(decoded.datatypes):
            return None
        _apply(lines, operation, target, operands[1:], (32, quad), (32, quad))
    elif mnemonic in {"vmla", "vmls"} and kind == "f":
        # ARMv7 rounds the product before the addition.
        standard_fpscr = True
        shape = (32, quad)
        _apply(lines, "fmul", 19, operands[1:], shape, shape)
        accumulator = _read(lines, destination, 18)
        lines.append(f"{'fadd' if mnemonic == 'vmla' else 'fsub'} {_view(target, *shape)}, "
                     f"{_view(accumulator, *shape)}, {_view(19, *shape)}")
    else:
        table = next((table for table in (_PLAIN, _MERGING, _WIDENING, _WIDENING_MERGING, _NARROWING)
                      if kind in table.get(mnemonic, ())), None)
        if table is None:
            return None
        if (table is _MERGING or table is _WIDENING_MERGING) and not quad:
            lines.append(f"mov d18, {_half(destination.n)}")
        shape = source = (bits, quad)
        if table in (_WIDENING, _WIDENING_MERGING):
            shape, source = (2 * bits, True), (bits, False)
        elif table is _NARROWING:
            shape, source = (bits // 2, False), (bits, True)
        standard_fpscr = kind == "f" and mnemonic not in _SIGN_ONLY
        _apply(lines, table[mnemonic][kind], target, operands[1:], shape, source,
               zero="#0.0" if kind == "f" and mnemonic in _COMPARE_ZERO else None)
    if not quad:
        lines.append(f"mov {_half(destination.n)}, v18.d[0]")
    if status or standard_fpscr:
        lines.extend(fp_status_lines())
    if standard_fpscr:
        lines = [*neon_fpcr_enter(), *lines, *neon_fpcr_leave()]
    merging = mnemonic in _MERGING or mnemonic in _WIDENING_MERGING
    return _result(lines, operands, written=1, merging=merging, fpscr=status or standard_fpscr)


def _apply(lines: list[str], operation: str, target: int, sources: tuple,
           shape: tuple[int, bool], source: tuple[int, bool], *, zero: str | None = None) -> None:
    """Append ``operation target, sources``; a Q source of a long form stays wide."""
    text = [_view(target, *shape)]
    for scratch, operand in enumerate(sources, 16):
        if isinstance(operand, Imm):
            text.append(zero or f"#{operand.value}")
        elif isinstance(operand, Scalar):
            text.append(_lane(operand, source[0]))
        else:
            wide = operand.kind == "q"
            text.append(_view(_read(lines, operand, scratch), *(shape if wide and not source[1] else source)))
    lines.append(f"{operation} " + ", ".join(text))


def _permute(lines: list[str], mnemonic: str, operands: tuple, bits: int) -> None:
    first, second = operands
    quad = first.kind == "q"
    if mnemonic == "vswp":
        if quad:
            lines.extend((f"mov v18.16b, v{second.n}.16b", f"mov v19.16b, v{first.n}.16b"))
        else:
            lines.extend((f"mov d18, {_half(second.n)}", f"mov d19, {_half(first.n)}"))
    else:
        sources = ", ".join(_view(_read(lines, register, scratch), bits, quad)
                            for scratch, register in ((16, first), (17, second)))
        for scratch, operation in zip((18, 19), _PERMUTE[mnemonic]):
            lines.append(f"{operation} {_view(scratch, bits, quad)}, {sources}")
    for scratch, register in ((18, first), (19, second)):
        lines.append(f"mov v{register.n}.16b, v{scratch}.16b" if quad else
                     f"mov {_half(register.n)}, v{scratch}.d[0]")


def _table_lookup(lines: list[str], operands: tuple) -> None:
    _, table, indexes = operands
    if table.first % 2 == 0 and table.count % 2 == 0:
        vectors = [table.first // 2 + index for index in range(table.count // 2)]
    else:
        # A scalar move clears the upper half, so an index past an odd-length
        # table reads zero, as VTBL requires.
        vectors = [16 + index for index in range((table.count + 1) // 2)]
        for index in range(table.count):
            into = f"v{16 + index // 2}.d[1]" if index % 2 else f"d{16 + index // 2}"
            lines.append(f"mov {into}, {_half(table.first + index)}")
    index = _read(lines, indexes, 19)
    lines.append(f"tbl v18.8b, {{{', '.join(f'v{vector}.16b' for vector in vectors)}}}, v{index}.8b")


def _result(lines: list[str], operands: tuple, *, written: int, merging: bool,
            fpscr: bool = False) -> TemplateResult:
    reads = set().union(*(_name(item) for item in operands[0 if merging else written:]))
    writes = set().union(*(_name(item) for item in operands[:written]))
    return TemplateResult(lines=tuple(lines), reads=frozenset(reads),
                          writes=frozenset(writes | ({"fpscr"} if fpscr else set())),
                          memory_effects=frozenset({"none"}))


# ---- structure loads and stores ----------------------------------------------

def _structure_memory(decoded: Decoded, instance: TemplateInstance,
                      context: TemplateContext) -> TemplateResult | None:
    elements, memory = decoded.operands
    assert isinstance(elements, ElementList) and isinstance(memory, Mem)
    if memory.base == 15:
        return None
    registers, bits = elements.regs, int(decoded.datatypes[0])
    load, structure = decoded.mnemonic.startswith("vld"), int(decoded.mnemonic[3:])
    base_name = f"r{memory.base}"
    base_lines, base = _guest_source(base_name, instance, context, "w6")
    destination = _guest_destination_name(base_name, context)
    if base is None or destination is None:
        return None
    if elements.lane is None:
        transfer = 8 * len(registers)
        body = (_contiguous if structure == 1 else _interleaved)(registers, bits, structure, load)
    elif elements.lane < 0:
        transfer = structure * bits // 8
        body = _all_lanes(registers, bits, structure)
    else:
        transfer = structure * bits // 8
        body = _one_lane(registers, bits, elements.lane, load)
    lines = [*base_lines, f"add x12, x28, {base}, uxtw",
             *memory_alignment_guard(memory.align or 1, context), *body]
    names = {f"d{register}" for register in registers}
    reads = {base_name} | (set() if load else names)
    writes = names if load else set()
    if memory.wback:
        writes = writes | {base_name}
        if memory.reg is None:
            lines.extend(_add_signed(destination, base, transfer))
        else:
            index_name = f"r{memory.reg}"
            index_lines, index = _guest_source(index_name, instance, context, "w7")
            if index is None:
                return None
            lines.extend((*index_lines, f"add {destination}, {base}, {index}"))
            reads.add(index_name)
    return TemplateResult(lines=tuple(lines), reads=frozenset(reads), writes=frozenset(writes),
                          memory_effects=frozenset({"read" if load else "write"}))


def _contiguous(registers: tuple[int, ...], bits: int, structure: int, load: bool) -> list[str]:
    lines = []
    for index, register in enumerate(registers):
        address = f"[x12, #{8 * index}]"
        if load:
            lines += [f"ldr d16, {address}", f"mov {_half(register)}, v16.d[0]"]
        else:
            lines += [f"mov d16, {_half(register)}", f"str d16, {address}"]
    return lines


def _interleaved(registers: tuple[int, ...], bits: int, structure: int, load: bool) -> list[str]:
    """Two-register VLD2/VST2, VLD3 and VLD4 fill one D per structure element."""
    halves = len(registers) // structure
    lines = [f"{'ld' if load else 'st'}{structure} "
             f"{{{', '.join(_view(16 + index, bits, halves == 2) for index in range(structure))}}}, [x12]"]
    moves = []
    for index, register in enumerate(registers):
        scratch = f"v{16 + index // halves}.d[{index % halves}]"
        moves.append(f"mov {_half(register)}, {scratch}" if load else f"mov {scratch}, {_half(register)}")
    return lines + moves if load else moves + lines


def _one_lane(registers: tuple[int, ...], bits: int, lane: int, load: bool) -> list[str]:
    kind, lines = _ELEMENT[bits], []
    for index, register in enumerate(registers):
        address = f"[x12, #{index * bits // 8}]"
        home = _lane(Scalar(register, lane), bits)
        if load:
            lines += [f"ldr {kind}16, {address}", f"mov {home}, v16.{kind}[0]"]
        else:
            lines += [f"mov v16.{kind}[0], {home}", f"str {kind}16, {address}"]
    return lines


def _all_lanes(registers: tuple[int, ...], bits: int, structure: int) -> list[str]:
    vectors = ", ".join(_view(16 + index, bits, False) for index in range(structure))
    return [f"ld{structure}r {{{vectors}}}, [x12]",
            *(f"mov {_half(register)}, v{16 + (index if structure > 1 else 0)}.d[0]"
              for index, register in enumerate(registers))]

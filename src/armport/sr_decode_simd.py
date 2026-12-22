"""VFP and Advanced SIMD decoding for :mod:`armport.sr_decode`.

Only encodings whose semantics are fully specified here are admitted; the
rest raise :class:`UnsupportedEncoding`.  Register numbers, lanes, element
sizes, alignment and writeback all come from the exact instruction bits.
"""

from __future__ import annotations

from .sr_decode_types import (
    Decoded, ElementList, Imm, Mem, Reg, Scalar, SysReg, UnsupportedEncoding, VReg, VRegList,
    _bit, _bits, _make,
)


# --------------------------------------------------------------------------
# Register field helpers
# --------------------------------------------------------------------------


def _single(high4: int, low1: int) -> int:
    """S register numbering: Vx:bit."""

    return (high4 << 1) | low1


def _double(high1: int, low4: int) -> int:
    """D register numbering: bit:Vx."""

    return (high1 << 4) | low4


def vfp_expand_imm32(imm8: int) -> int:
    sign = (imm8 >> 7) & 1
    b6 = (imm8 >> 6) & 1
    exponent = ((1 - b6) << 7) | ((0b11111 if b6 else 0) << 2) | ((imm8 >> 4) & 3)
    fraction = (imm8 & 0xF) << 19
    return (sign << 31) | (exponent << 23) | fraction


def vfp_expand_imm64(imm8: int) -> int:
    sign = (imm8 >> 7) & 1
    b6 = (imm8 >> 6) & 1
    exponent = ((1 - b6) << 10) | ((0xFF if b6 else 0) << 2) | ((imm8 >> 4) & 3)
    fraction = (imm8 & 0xF) << 48
    return (sign << 63) | (exponent << 52) | fraction


def advsimd_expand_imm(op: int, cmode: int, imm8: int) -> tuple[int, str]:
    """Return ``(64-bit replicated value, element datatype)``."""

    if cmode >> 1 == 0b000:
        element, dt = imm8, "i32"
        value = element | (element << 32)
    elif cmode >> 1 == 0b001:
        element, dt = imm8 << 8, "i32"
        value = element | (element << 32)
    elif cmode >> 1 == 0b010:
        element, dt = imm8 << 16, "i32"
        value = element | (element << 32)
    elif cmode >> 1 == 0b011:
        element, dt = imm8 << 24, "i32"
        value = element | (element << 32)
    elif cmode >> 1 == 0b100:
        element, dt = imm8, "i16"
        value = element * 0x0001_0001_0001_0001
    elif cmode >> 1 == 0b101:
        element, dt = imm8 << 8, "i16"
        value = element * 0x0001_0001_0001_0001
    elif cmode == 0b1100:
        element, dt = (imm8 << 8) | 0xFF, "i32"
        value = element | (element << 32)
    elif cmode == 0b1101:
        element, dt = (imm8 << 16) | 0xFFFF, "i32"
        value = element | (element << 32)
    elif cmode == 0b1110 and op == 0:
        value, dt = imm8 * 0x0101_0101_0101_0101, "i8"
    elif cmode == 0b1110 and op == 1:
        value = 0
        for index in range(8):
            if (imm8 >> index) & 1:
                value |= 0xFF << (8 * index)
        dt = "i64"
    elif cmode == 0b1111 and op == 0:
        element = vfp_expand_imm32(imm8)
        value, dt = element | (element << 32), "f32"
    else:
        raise UnsupportedEncoding("reserved AdvSIMD modified immediate")
    return value & 0xFFFF_FFFF_FFFF_FFFF, dt


# --------------------------------------------------------------------------
# VFP (coprocessor 10/11)
# --------------------------------------------------------------------------


def decode_vfp(word: int, address: int, cond: str | None, isa: str) -> Decoded:
    group = _bits(word, 27, 25)
    if group == 0b110:
        return _vfp_load_store(word, address, cond, isa)
    if _bit(word, 24):
        raise UnsupportedEncoding("VFP group 111 with bit 24 is SVC")
    if _bit(word, 4):
        return _vfp_core_transfer(word, address, cond, isa)
    return _vfp_data_processing(word, address, cond, isa)


def _vfp_load_store(word: int, address: int, cond: str | None, isa: str) -> Decoded:
    double = bool(_bit(word, 8))
    opcode = _bits(word, 24, 20)
    rn = _bits(word, 19, 16)
    d_bit = _bit(word, 22)
    vd = _bits(word, 15, 12)
    imm8 = _bits(word, 7, 0)
    if (opcode & 0b11110) == 0b00100:
        return _vfp_64bit_transfer(word, address, cond, isa)
    pre = bool(_bit(word, 24))
    add = bool(_bit(word, 23))
    wback = bool(_bit(word, 21))
    load = bool(_bit(word, 20))
    first = _double(d_bit, vd) if double else _single(vd, d_bit)
    kind = "d" if double else "s"
    if pre and not wback:
        memory = Mem(rn, imm=imm8 * 4, add=add)
        return _make(word, address, "vldr" if load else "vstr",
                     (VReg(kind, first), memory), cond=cond, isa=isa,
                     datatypes=("64" if double else "32",))
    if pre == add:
        raise UnsupportedEncoding("VFP load/store multiple with P == U")
    if pre and not wback:
        raise UnsupportedEncoding("decrement-before without writeback")
    if double and imm8 & 1:
        # FLDMX/FSTMX: legacy, imm8 is 2*count+1 words.
        count = imm8 // 2
        name = ("fldm" if load else "fstm") + ("ia" if add else "db") + "x"
        return _make(word, address, name, (Reg(rn), VRegList("d", first, count)),
                     cond=cond, isa=isa, writeback=wback, variant="fldmx")
    count = imm8 // 2 if double else imm8
    if count == 0:
        raise UnsupportedEncoding("empty VFP register list")
    if double and (first + count > 32 or count > 16):
        raise UnsupportedEncoding("VFP D list out of range")
    if not double and first + count > 32:
        raise UnsupportedEncoding("VFP S list out of range")
    registers = VRegList(kind, first, count)
    if rn == 13 and wback:
        if load and add:
            return _make(word, address, "vpop", (registers,), cond=cond, isa=isa,
                         writeback=True)
        if not load and not add:
            return _make(word, address, "vpush", (registers,), cond=cond, isa=isa,
                         writeback=True)
    name = ("vldm" if load else "vstm") + ("ia" if add else "db")
    return _make(word, address, name, (Reg(rn), registers), cond=cond, isa=isa,
                 writeback=wback)


def _vfp_64bit_transfer(word: int, address: int, cond: str | None, isa: str) -> Decoded:
    if _bits(word, 7, 6) != 0 or not _bit(word, 4):
        raise UnsupportedEncoding("64-bit transfer should-be bits")
    to_core = bool(_bit(word, 20))
    rt2 = _bits(word, 19, 16)
    rt = _bits(word, 15, 12)
    vm = _bits(word, 3, 0)
    m_bit = _bit(word, 5)
    if _bit(word, 8):
        register: tuple = (VReg("d", _double(m_bit, vm)),)
        variant = "d"
    else:
        first = _single(vm, m_bit)
        if first == 31:
            raise UnsupportedEncoding("S pair beyond s31")
        register = (VReg("s", first), VReg("s", first + 1))
        variant = "s2"
    if to_core:
        operands = (Reg(rt), Reg(rt2), *register)
    else:
        operands = (*register, Reg(rt), Reg(rt2))
    return _make(word, address, "vmov", tuple(operands), cond=cond, isa=isa,
                 variant="to_core_" + variant if to_core else "from_core_" + variant)


def _vfp_data_processing(word: int, address: int, cond: str | None, isa: str) -> Decoded:
    double = bool(_bit(word, 8))
    t = (_bit(word, 23) << 2) | (_bit(word, 21) << 1) | _bit(word, 20)
    op = _bit(word, 6)
    vd, vn, vm = _bits(word, 15, 12), _bits(word, 19, 16), _bits(word, 3, 0)
    d_bit, n_bit, m_bit = _bit(word, 22), _bit(word, 7), _bit(word, 5)
    kind = "d" if double else "s"
    dt = "f64" if double else "f32"

    def reg(high: int, low: int, bit: int) -> VReg:
        del low
        return VReg(kind, _double(bit, high) if double else _single(high, bit))

    dest = reg(vd, 0, d_bit)
    first = reg(vn, 0, n_bit)
    second = reg(vm, 0, m_bit)
    three = {
        (0b000, 0): "vmla", (0b000, 1): "vmls",
        (0b001, 0): "vnmls", (0b001, 1): "vnmla",
        (0b010, 0): "vmul", (0b010, 1): "vnmul",
        (0b011, 0): "vadd", (0b011, 1): "vsub",
        (0b100, 0): "vdiv",
        (0b110, 0): "vfma", (0b110, 1): "vfms",
        (0b101, 0): "vfnms", (0b101, 1): "vfnma",
    }
    if (t, op) in three:
        return _make(word, address, three[(t, op)], (dest, first, second), cond=cond,
                     isa=isa, datatypes=(dt,))
    if t != 0b111:
        raise UnsupportedEncoding("VFP data-processing opcode")
    opc2 = vn
    opc3 = _bits(word, 7, 6)
    if opc3 & 1 == 0:
        imm8 = (_bits(word, 19, 16) << 4) | _bits(word, 3, 0)
        return _make(word, address, "vmov", (dest, Imm(imm8)), cond=cond, isa=isa,
                     datatypes=(dt,), variant="imm")
    simple = {
        (0b0000, 0b01): "vmov", (0b0000, 0b11): "vabs",
        (0b0001, 0b01): "vneg", (0b0001, 0b11): "vsqrt",
    }
    if (opc2, opc3) in simple:
        name = simple[(opc2, opc3)]
        return _make(word, address, name, (dest, second), cond=cond, isa=isa,
                     datatypes=(dt,), variant="reg" if name == "vmov" else "")
    if opc2 in (0b0100, 0b0101):
        name = "vcmpe" if _bit(word, 7) else "vcmp"
        if opc2 == 0b0101:
            if _bits(word, 5, 0) != 0:
                raise UnsupportedEncoding("vcmp #0 should-be-zero bits")
            return _make(word, address, name, (dest, Imm(0)), cond=cond, isa=isa,
                         datatypes=(dt,), variant="zero")
        return _make(word, address, name, (dest, second), cond=cond, isa=isa,
                     datatypes=(dt,))
    if opc2 == 0b0111 and opc3 == 0b11:
        if double:
            return _make(word, address, "vcvt",
                         (VReg("s", _single(vd, d_bit)), VReg("d", _double(m_bit, vm))),
                         cond=cond, isa=isa, datatypes=("f32", "f64"))
        return _make(word, address, "vcvt",
                     (VReg("d", _double(d_bit, vd)), VReg("s", _single(vm, m_bit))),
                     cond=cond, isa=isa, datatypes=("f64", "f32"))
    if opc2 == 0b1000:
        source_dt = "s32" if _bit(word, 7) else "u32"
        return _make(word, address, "vcvt", (dest, VReg("s", _single(vm, m_bit))),
                     cond=cond, isa=isa, datatypes=(dt, source_dt), variant="int_to_fp")
    if opc2 in (0b1100, 0b1101):
        target_dt = "s32" if opc2 & 1 else "u32"
        name = "vcvt" if _bit(word, 7) else "vcvtr"
        return _make(word, address, name, (VReg("s", _single(vd, d_bit)), second),
                     cond=cond, isa=isa, datatypes=(target_dt, dt), variant="fp_to_int")
    if opc2 in (0b1010, 0b1011, 0b1110, 0b1111):
        to_fixed = bool(_bit(word, 18))
        unsigned = bool(_bit(word, 16))
        size = 32 if _bit(word, 7) else 16
        imm = (_bits(word, 3, 0) << 1) | _bit(word, 5)
        fraction_bits = size - imm
        if fraction_bits < 0:
            raise UnsupportedEncoding("VFP fixed-point fraction bits")
        fixed_dt = ("u" if unsigned else "s") + str(size)
        datatypes = (fixed_dt, dt) if to_fixed else (dt, fixed_dt)
        return _make(word, address, "vcvt", (dest, dest, Imm(fraction_bits)), cond=cond,
                     isa=isa, datatypes=datatypes, variant="fixed")
    if opc2 in (0b0010, 0b0011) and opc3 & 1:
        name = "vcvtt" if _bit(word, 7) else "vcvtb"
        if opc2 & 1:
            datatypes = ("f16", "f32")
        else:
            datatypes = ("f32", "f16")
        return _make(word, address, name,
                     (VReg("s", _single(vd, d_bit)), VReg("s", _single(vm, m_bit))),
                     cond=cond, isa=isa, datatypes=datatypes)
    raise UnsupportedEncoding("VFP other data-processing")


def _vfp_core_transfer(word: int, address: int, cond: str | None, isa: str) -> Decoded:
    a = _bits(word, 23, 21)
    load = bool(_bit(word, 20))
    c = _bit(word, 8)
    rt = _bits(word, 15, 12)
    vn = _bits(word, 19, 16)
    n_bit = _bit(word, 7)
    if c == 0:
        if _bits(word, 6, 5) != 0 or _bits(word, 3, 0) != 0:
            raise UnsupportedEncoding("VFP core transfer should-be-zero")
        if a == 0b000:
            sreg = VReg("s", _single(vn, n_bit))
            if load:
                return _make(word, address, "vmov", (Reg(rt), sreg), cond=cond, isa=isa,
                             variant="to_core")
            return _make(word, address, "vmov", (sreg, Reg(rt)), cond=cond, isa=isa,
                         variant="from_core")
        if a == 0b111:
            names = {0b0000: "fpsid", 0b0001: "fpscr", 0b0101: "mvfr2", 0b0110: "mvfr1",
                     0b0111: "mvfr0", 0b1000: "fpexc"}
            if vn not in names:
                raise UnsupportedEncoding("VFP system register")
            if load:
                destination = SysReg("apsr_nzcv") if rt == 15 else Reg(rt)
                return _make(word, address, "vmrs", (destination, SysReg(names[vn])),
                             cond=cond, isa=isa)
            return _make(word, address, "vmsr", (SysReg(names[vn]), Reg(rt)), cond=cond,
                         isa=isa)
        raise UnsupportedEncoding("VFP core transfer opcode")
    dreg = _double(n_bit, vn)
    if not load:
        if _bit(word, 23) == 0:
            opc1 = _bits(word, 22, 21)
            opc2 = _bits(word, 6, 5)
            size, index = _scalar_size_index(opc1, opc2)
            return _make(word, address, "vmov", (Scalar(dreg, index), Reg(rt)), cond=cond,
                         isa=isa, datatypes=(str(size),), variant="to_scalar")
        if _bit(word, 6):
            raise UnsupportedEncoding("VDUP core should-be-zero")
        b = _bit(word, 22)
        e = _bit(word, 5)
        size = {(0, 0): 32, (0, 1): 16, (1, 0): 8}.get((b, e))
        if size is None:
            raise UnsupportedEncoding("VDUP reserved size")
        quad = bool(_bit(word, 21))
        if quad and dreg & 1:
            raise UnsupportedEncoding("VDUP odd Q register")
        destination = VReg("q", dreg >> 1) if quad else VReg("d", dreg)
        return _make(word, address, "vdup", (destination, Reg(rt)), cond=cond, isa=isa,
                     datatypes=(str(size),), variant="core")
    opc1 = _bits(word, 22, 21)
    opc2 = _bits(word, 6, 5)
    size, index = _scalar_size_index(opc1, opc2)
    unsigned = bool(_bit(word, 23))
    if size == 32:
        if unsigned:
            raise UnsupportedEncoding("vmov.u32 scalar")
        dt = "32"
    else:
        dt = ("u" if unsigned else "s") + str(size)
    return _make(word, address, "vmov", (Reg(rt), Scalar(dreg, index)), cond=cond,
                 isa=isa, datatypes=(dt,), variant="from_scalar")


def _scalar_size_index(opc1: int, opc2: int) -> tuple[int, int]:
    if opc1 & 0b10:
        return 8, ((opc1 & 1) << 2) | opc2
    if opc2 & 0b01:
        return 16, ((opc1 & 1) << 1) | (opc2 >> 1)
    if opc2 == 0:
        return 32, opc1 & 1
    raise UnsupportedEncoding("reserved scalar transfer")


# --------------------------------------------------------------------------
# Advanced SIMD data processing
# --------------------------------------------------------------------------


def _q_or_d(quad: bool, number: int) -> VReg:
    if quad:
        if number & 1:
            raise UnsupportedEncoding("odd Q register encoding")
        return VReg("q", number >> 1)
    return VReg("d", number)


def decode_neon_data_processing(word: int, address: int, isa: str) -> Decoded:
    """Route by the ARM ARM Advanced SIMD data-processing class table."""

    unsigned = _bit(word, 24)
    d = _double(_bit(word, 22), _bits(word, 15, 12))
    n = _double(_bit(word, 7), _bits(word, 19, 16))
    m = _double(_bit(word, 5), _bits(word, 3, 0))
    quad = bool(_bit(word, 6))
    a = _bits(word, 23, 19)
    b = _bits(word, 11, 8)
    c = _bits(word, 7, 4)
    if not _bit(word, 23):
        return _neon_three_same(word, address, isa, unsigned, d, n, m, quad)
    if c & 0b0001:
        if (a & 0b10111) == 0b10000 and not c & 0b1000:
            return _neon_modified_immediate(word, address, isa, d, quad)
        return _neon_shift(word, address, isa, unsigned, d, m, quad)
    if (a & 0b00110) == 0b00110:
        if not unsigned:
            imm4 = _bits(word, 11, 8)
            if not quad and imm4 & 0b1000:
                raise UnsupportedEncoding("vext D index")
            return _make(word, address, "vext",
                         (_q_or_d(quad, d), _q_or_d(quad, n), _q_or_d(quad, m), Imm(imm4)),
                         isa=isa, datatypes=("8",))
        if b >> 3 == 0:
            return _neon_two_misc(word, address, isa, d, m, quad)
        if b == 0b1100 and not c & 0b1000:
            imm4 = _bits(word, 19, 16)
            if imm4 & 1:
                size, index = 8, imm4 >> 1
            elif imm4 & 2:
                size, index = 16, imm4 >> 2
            elif imm4 & 4:
                size, index = 32, imm4 >> 3
            else:
                raise UnsupportedEncoding("vdup scalar size")
            return _make(word, address, "vdup", (_q_or_d(quad, d), Scalar(m, index)),
                         isa=isa, datatypes=(str(size),), variant="scalar")
        if b >> 2 == 0b10 and not c & 0b0100:
            count = (b & 0b11) + 1
            if n + count > 32:
                raise UnsupportedEncoding("vtbl list beyond d31")
            return _make(word, address, "vtbl", (VReg("d", d), VRegList("d", n, count), VReg("d", m)),
                         isa=isa, datatypes=("8",))
        raise UnsupportedEncoding("AdvSIMD table extension or reserved")
    if c & 0b0100:
        return _neon_scalar(word, address, isa, d, n)
    return _neon_different_lengths(word, address, isa, unsigned, d, n, m)


def _neon_different_lengths(
    word: int, address: int, isa: str, unsigned: int, d: int, n: int, m: int
) -> Decoded:
    a = _bits(word, 11, 8)
    size = _bits(word, 21, 20)
    signed_dt = ("u" if unsigned else "s") + str(8 << size)
    if a in (0b0100, 0b0110) and not unsigned:
        return _make(word, address, "vsubhn" if a & 0b0010 else "vaddhn",
                     (VReg("d", d), _q_or_d(True, n), _q_or_d(True, m)), isa=isa,
                     datatypes=("i" + str(16 << size),))
    if a == 0b0001:
        return _make(word, address, "vaddw", (_q_or_d(True, d), _q_or_d(True, n), VReg("d", m)),
                     isa=isa, datatypes=(signed_dt,))
    long = (_q_or_d(True, d), VReg("d", n), VReg("d", m))
    names = {0b1000: "vmlal", 0b1010: "vmlsl", 0b1100: "vmull"}
    if a in names:
        return _make(word, address, names[a], long, isa=isa, datatypes=(signed_dt,))
    if a == 0b1110 and not unsigned and size == 0:
        return _make(word, address, "vmull", long, isa=isa, datatypes=("p8",))
    raise UnsupportedEncoding("AdvSIMD three registers of different lengths")


def _neon_three_same(
    word: int, address: int, isa: str, unsigned: int, d: int, n: int, m: int, quad: bool
) -> Decoded:
    a = _bits(word, 11, 8)
    b = _bit(word, 4)
    size = _bits(word, 21, 20)
    operands = (_q_or_d(quad, d), _q_or_d(quad, n), _q_or_d(quad, m))
    if a == 0b0001 and b:
        if unsigned:
            names = ("veor", "vbsl", "vbit", "vbif")
        else:
            names = ("vand", "vbic", "vorr", "vorn")
        name = names[size]
        # VORR with Vn == Vm is the UAL VMOV register alias; keep one spelling.
        return _make(word, address, name, operands, isa=isa,
                     variant="move" if name == "vorr" and n == m else "")
    integer_size = str(8 << size)
    signed_dt = ("u" if unsigned else "s") + integer_size
    if (a, b) in ((0b0000, 0), (0b0010, 0), (0b0110, 1), (0b1010, 0), (0b1011, 1)):
        if size == 3:
            raise UnsupportedEncoding("AdvSIMD 64-bit element")
        if a >= 0b1010 and quad:
            raise UnsupportedEncoding("AdvSIMD pairwise Q register")
        if a == 0b1011:
            if unsigned:
                raise UnsupportedEncoding("AdvSIMD 1011 U=1")
            return _make(word, address, "vpadd", operands, isa=isa, datatypes=("i" + integer_size,))
        name = {0b0000: "vhadd", 0b0010: "vhsub", 0b0110: "vmin", 0b1010: "vpmax"}[a]
        return _make(word, address, name, operands, isa=isa, datatypes=(signed_dt,))
    if a == 0b0010 and b:
        return _make(word, address, "vqsub", operands, isa=isa, datatypes=(signed_dt,))
    if a == 0b1011 and not b and unsigned:
        if size not in (1, 2):
            raise UnsupportedEncoding("vqrdmulh element size")
        return _make(word, address, "vqrdmulh", operands, isa=isa, datatypes=("s" + integer_size,))
    if a in (0b0100, 0b0101):
        name = (("vshl", "vqshl"), ("vrshl", "vqrshl"))[a - 4][b]
        return _make(word, address, name, (operands[0], operands[2], operands[1]),
                     isa=isa, datatypes=(signed_dt,))
    if size == 3 and (a, b) in ((0b1000, 1), (0b1001, 0), (0b1001, 1)):
        raise UnsupportedEncoding("AdvSIMD 64-bit element")
    if a == 0b1000 and not b:
        return _make(word, address, "vsub" if unsigned else "vadd", operands, isa=isa,
                     datatypes=("i" + integer_size,))
    if a == 0b1000 and b:
        if unsigned:
            return _make(word, address, "vceq", operands, isa=isa,
                         datatypes=("i" + integer_size,))
        return _make(word, address, "vtst", operands, isa=isa, datatypes=(integer_size,))
    if a == 0b1001 and not b:
        return _make(word, address, "vmls" if unsigned else "vmla", operands, isa=isa,
                     datatypes=("i" + integer_size,))
    if a == 0b1001 and b:
        if unsigned and size:
            raise UnsupportedEncoding("vmul polynomial size")
        return _make(word, address, "vmul", operands, isa=isa,
                     datatypes=(("p" if unsigned else "i") + integer_size,))
    if size & 1:
        raise UnsupportedEncoding("AdvSIMD float size")
    high = bool(_bit(word, 21))
    if a == 0b1101 and not b:
        if unsigned:
            if high:
                return _make(word, address, "vabd", operands, isa=isa, datatypes=("f32",))
            if quad:
                raise UnsupportedEncoding("AdvSIMD pairwise Q register")
            return _make(word, address, "vpadd", operands, isa=isa, datatypes=("f32",))
        return _make(word, address, "vsub" if high else "vadd", operands, isa=isa,
                     datatypes=("f32",))
    if a == 0b1101 and b:
        if unsigned:
            if high:
                raise UnsupportedEncoding("AdvSIMD float 1101 U=1 high")
            return _make(word, address, "vmul", operands, isa=isa, datatypes=("f32",))
        return _make(word, address, "vmls" if high else "vmla", operands, isa=isa,
                     datatypes=("f32",))
    if a == 0b1110 and not b:
        if not unsigned and not high:
            return _make(word, address, "vceq", operands, isa=isa, datatypes=("f32",))
        if unsigned and not high:
            return _make(word, address, "vcge", operands, isa=isa, datatypes=("f32",))
        if unsigned and high:
            return _make(word, address, "vcgt", operands, isa=isa, datatypes=("f32",))
    if a == 0b1111 and not b:
        if unsigned and quad:
            raise UnsupportedEncoding("AdvSIMD pairwise Q register")
        name = ("vmin" if high else "vmax") if not unsigned else ("vpmin" if high else "vpmax")
        return _make(word, address, name, operands, isa=isa, datatypes=("f32",))
    raise UnsupportedEncoding("AdvSIMD three registers same length")


def _neon_modified_immediate(word: int, address: int, isa: str, d: int, quad: bool) -> Decoded:
    op = _bit(word, 5)
    cmode = _bits(word, 11, 8)
    imm8 = (_bit(word, 24) << 7) | (_bits(word, 18, 16) << 4) | _bits(word, 3, 0)
    value, dt = advsimd_expand_imm(op, cmode, imm8)
    if op == 0:
        if cmode & 1 and cmode < 0b1100:
            name = "vorr"
        else:
            name = "vmov"
    else:
        if cmode & 1 and cmode < 0b1100:
            name = "vbic"
        elif cmode == 0b1110:
            name = "vmov"
        else:
            name = "vmvn"
    return _make(word, address, name, (_q_or_d(quad, d), Imm(value)), isa=isa,
                 datatypes=(dt,), variant=f"cmode{cmode:04b}:imm8={imm8}")


def _neon_shift(
    word: int, address: int, isa: str, unsigned: int, d: int, m: int, quad: bool
) -> Decoded:
    a = _bits(word, 11, 8)
    long_bit = _bit(word, 7)
    imm6 = _bits(word, 21, 16)
    if long_bit:
        size = 64
    elif imm6 & 0b100000:
        size = 32
    elif imm6 & 0b010000:
        size = 16
    elif imm6 & 0b001000:
        size = 8
    else:
        raise UnsupportedEncoding("AdvSIMD shift size")
    signed_dt = ("u" if unsigned else "s") + str(size)
    if a == 0b0000:
        amount = 64 - imm6 if size == 64 else 2 * size - imm6
        return _make(word, address, "vshr",
                     (_q_or_d(quad, d), _q_or_d(quad, m), Imm(amount)), isa=isa,
                     datatypes=(signed_dt,))
    if a == 0b0101 and not unsigned:
        amount = imm6 if size == 64 else imm6 - size
        return _make(word, address, "vshl",
                     (_q_or_d(quad, d), _q_or_d(quad, m), Imm(amount)), isa=isa,
                     datatypes=("i" + str(size),))
    if a in (0b0100, 0b0101) and unsigned:
        inserted = imm6 if size == 64 else imm6 - size
        amount = inserted if a & 1 else size - inserted
        return _make(word, address, "vsli" if a & 1 else "vsri",
                     (_q_or_d(quad, d), _q_or_d(quad, m), Imm(amount)), isa=isa,
                     datatypes=(str(size),))
    if a in (0b1000, 0b1001) and not long_bit and not quad:
        if a == 0b1001:
            name, dt = "vqshrn", ("u" if unsigned else "s") + str(2 * size)
        elif unsigned:
            name, dt = "vqshrun", "s" + str(2 * size)
        else:
            name, dt = "vshrn", "i" + str(2 * size)
        return _make(word, address, name, (VReg("d", d), _q_or_d(True, m), Imm(2 * size - imm6)),
                     isa=isa, datatypes=(dt,))
    if a in (0b1110, 0b1111) and not long_bit:
        if size != 32:
            raise UnsupportedEncoding("AdvSIMD fixed-point size")
        fixed_dt = "u32" if unsigned else "s32"
        return _make(word, address, "vcvt",
                     (_q_or_d(quad, d), _q_or_d(quad, m), Imm(64 - imm6)), isa=isa,
                     datatypes=(fixed_dt, "f32") if a & 1 else ("f32", fixed_dt), variant="fixed")
    if a == 0b1010 and not long_bit and not quad:
        shift = imm6 - size
        if shift == 0:
            return _make(word, address, "vmovl", (_q_or_d(True, d), VReg("d", m)),
                         isa=isa, datatypes=(signed_dt,))
        return _make(word, address, "vshll", (_q_or_d(True, d), VReg("d", m), Imm(shift)),
                     isa=isa, datatypes=(signed_dt,))
    raise UnsupportedEncoding("AdvSIMD shift opcode")


def _neon_two_misc(word: int, address: int, isa: str, d: int, m: int, quad: bool) -> Decoded:
    size = _bits(word, 19, 18)
    a = _bits(word, 17, 16)
    b = _bits(word, 10, 6)
    element = 8 << size
    if a == 0b00:
        if (b >> 1) <= 0b0010:
            reverse = b >> 1
            if reverse + size >= 3:
                raise UnsupportedEncoding("vrev element size")
            return _make(word, address, ("vrev64", "vrev32", "vrev16")[reverse],
                         (_q_or_d(quad, d), _q_or_d(quad, m)),
                         isa=isa, datatypes=(str(element),))
        if (b >> 1) == 0b1001:
            if size == 3:
                raise UnsupportedEncoding("AdvSIMD 64-bit element")
            return _make(word, address, "vclz", (_q_or_d(quad, d), _q_or_d(quad, m)),
                         isa=isa, datatypes=("i" + str(element),))
        if (b >> 1) == 0b1011:
            if size:
                raise UnsupportedEncoding("vmvn size")
            return _make(word, address, "vmvn", (_q_or_d(quad, d), _q_or_d(quad, m)),
                         isa=isa, variant="reg")
    if a == 0b01:
        float_form = bool(b >> 4)
        opcode = (b >> 1) & 0b111
        names = {0b000: "vcgt", 0b001: "vcge", 0b010: "vceq", 0b011: "vcle",
                 0b100: "vclt", 0b110: "vabs", 0b111: "vneg"}
        if opcode in names:
            if size == 3 or float_form and size != 2:
                raise UnsupportedEncoding("AdvSIMD two-register element size")
            name = names[opcode]
            dt = ("f32" if float_form else ("s" + str(element)))
            if name == "vceq" and not float_form:
                dt = "i" + str(element)
            if name in {"vabs", "vneg"}:
                return _make(word, address, name, (_q_or_d(quad, d), _q_or_d(quad, m)),
                             isa=isa, datatypes=(dt,))
            return _make(word, address, name,
                         (_q_or_d(quad, d), _q_or_d(quad, m), Imm(0)), isa=isa,
                         datatypes=(dt,), variant="zero")
    if a == 0b10:
        permute = {0b0000: "vswp", 0b0001: "vtrn", 0b0011: "vzip"}.get(b >> 1)
        if permute is not None:
            if (size if permute == "vswp" else size == 3 or permute == "vzip" and size == 2 and not quad):
                raise UnsupportedEncoding("AdvSIMD permute size")
            return _make(word, address, permute, (_q_or_d(quad, d), _q_or_d(quad, m)), isa=isa,
                         datatypes=() if permute == "vswp" else (str(element),),
                         unpredictable="permute with itself" if d == m else None)
        if b >> 2 == 0b010 and size == 3:
            raise UnsupportedEncoding("AdvSIMD narrowing size")
        if b in (0b01001, 0b01010, 0b01011):
            return _make(word, address, "vqmovun" if b == 0b01001 else "vqmovn",
                         (VReg("d", d), _q_or_d(True, m)), isa=isa,
                         datatypes=(("u" if b == 0b01011 else "s") + str(element * 2),))
        if b == 0b01000:
            return _make(word, address, "vmovn", (VReg("d", d), _q_or_d(True, m)), isa=isa,
                         datatypes=("i" + str(element * 2),))
    if a == 0b11 and (b >> 3) == 0b11:
        op = (b >> 1) & 0b11
        datatypes = {0: ("f32", "s32"), 1: ("f32", "u32"),
                     2: ("s32", "f32"), 3: ("u32", "f32")}[op]
        if size != 0b10:
            raise UnsupportedEncoding("AdvSIMD vcvt size")
        return _make(word, address, "vcvt", (_q_or_d(quad, d), _q_or_d(quad, m)), isa=isa,
                     datatypes=datatypes)
    raise UnsupportedEncoding("AdvSIMD two registers miscellaneous")


def _neon_scalar(word: int, address: int, isa: str, d: int, n: int) -> Decoded:
    quad = bool(_bit(word, 24))
    size = _bits(word, 21, 20)
    a = _bits(word, 11, 8)
    vm = _bits(word, 3, 0)
    m_bit = _bit(word, 5)
    if size == 0b01:
        scalar = Scalar(vm & 0b111, (m_bit << 1) | (vm >> 3))
        element = 16
    elif size == 0b10:
        scalar = Scalar(vm, m_bit)
        element = 32
    else:
        raise UnsupportedEncoding("AdvSIMD scalar size")
    unsigned = quad
    if a in (0b0010, 0b0110, 0b1010):
        return _make(word, address, {0b0010: "vmlal", 0b0110: "vmlsl", 0b1010: "vmull"}[a],
                     (_q_or_d(True, d), VReg("d", n), scalar), isa=isa,
                     datatypes=(("u" if unsigned else "s") + str(element),), variant="scalar")
    names = {0b1101: ("vqrdmulh", "s"), 0b0000: ("vmla", "i"), 0b0001: ("vmla", "f"), 0b0100: ("vmls", "i"),
             0b0101: ("vmls", "f"), 0b1000: ("vmul", "i"), 0b1001: ("vmul", "f")}
    if a not in names:
        raise UnsupportedEncoding("AdvSIMD scalar opcode")
    name, kind = names[a]
    if kind == "f" and element != 32:
        raise UnsupportedEncoding("AdvSIMD float scalar size")
    return _make(word, address, name,
                 (_q_or_d(quad, d), _q_or_d(quad, n), scalar), isa=isa,
                 datatypes=(kind + str(element),), variant="scalar")


# --------------------------------------------------------------------------
# Advanced SIMD element and structure load/store
# --------------------------------------------------------------------------


def decode_neon_load_store(word: int, address: int, isa: str) -> Decoded:
    single = bool(_bit(word, 23))
    load = bool(_bit(word, 21))
    rn = _bits(word, 19, 16)
    d = _double(_bit(word, 22), _bits(word, 15, 12))
    rm = _bits(word, 3, 0)
    if rm == 15:
        memory_kwargs = {"wback": False}
    elif rm == 13:
        memory_kwargs = {"wback": True}
    else:
        memory_kwargs = {"wback": True, "reg": rm}
    if not single:
        kind = _bits(word, 11, 8)
        size = _bits(word, 7, 6)
        align_field = _bits(word, 5, 4)
        layouts = {
            0b0111: ("1", 1, 1), 0b1010: ("1", 2, 1), 0b0110: ("1", 3, 1),
            0b0010: ("1", 4, 1), 0b1000: ("2", 2, 1), 0b1001: ("2", 2, 2),
            0b0011: ("2", 4, 1), 0b0100: ("3", 3, 1), 0b0101: ("3", 3, 2),
            0b0000: ("4", 4, 1), 0b0001: ("4", 4, 2),
        }
        if kind not in layouts:
            raise UnsupportedEncoding("AdvSIMD structure type")
        structure, count, spacing = layouts[kind]
        if structure != "1" and size == 0b11:
            raise UnsupportedEncoding("structure of 64-bit elements")
        if structure == "1" and count == 1 and align_field & 0b10:
            raise UnsupportedEncoding("vld1 one register alignment")
        if count == 3 and align_field & 0b10:
            raise UnsupportedEncoding("three register alignment")
        if count == 2 and align_field == 0b11:
            raise UnsupportedEncoding("two register alignment")
        align = None if align_field == 0 else 4 << align_field
        registers = tuple(d + index * spacing for index in range(count))
        if registers[-1] > 31:
            raise UnsupportedEncoding("structure list beyond d31")
        memory = Mem(rn, align=align, index=True, **memory_kwargs)  # type: ignore[arg-type]
        name = ("vld" if load else "vst") + structure
        return _make(word, address, name, (ElementList(registers), memory), isa=isa,
                     datatypes=(str(8 << size),), writeback=memory.wback,
                     variant=f"multiple:{count}x{spacing}")
    size = _bits(word, 11, 10)
    structure = _bits(word, 9, 8) + 1
    selector = _bits(word, 7, 4)
    if size == 0b11:
        if not load:
            raise UnsupportedEncoding("all-lanes store")
        size, count, spacing, align = _all_lanes_layout(structure, selector)
        lane = -1
    else:
        lane, spacing, align = _one_lane_layout(structure, size, selector)
        count = structure
    registers = tuple(d + index * spacing for index in range(count))
    if registers[-1] > 31:
        raise UnsupportedEncoding("structure list beyond d31")
    memory = Mem(rn, align=align, index=True, **memory_kwargs)  # type: ignore[arg-type]
    return _make(word, address, ("vld" if load else "vst") + str(structure),
                 (ElementList(registers, lane=lane), memory), isa=isa,
                 datatypes=(str(8 << size),), writeback=memory.wback,
                 variant="lane" if lane >= 0 else "all-lanes")


def _one_lane_layout(structure: int, size: int, selector: int) -> tuple[int, int, int | None]:
    """Return ``(lane, register spacing, alignment in bytes)`` of index_align."""

    lane = selector >> (size + 1)
    spaced = size > 0 and bool(selector >> size & 1)
    hint = selector & ((1 << size) - 1 if size else 1)
    if structure == 1:
        if spaced or hint not in (0, (1 << size) - 1 if size else 0):
            raise UnsupportedEncoding("vld1 lane alignment")
        return lane, 1, 1 << size if hint else None
    if structure == 3:
        if hint:
            raise UnsupportedEncoding("vld3 lane alignment")
        align = None
    elif structure == 2:
        if hint > 1:
            raise UnsupportedEncoding("vld2 lane alignment")
        align = 2 << size if hint else None
    else:
        if hint == 3:
            raise UnsupportedEncoding("vld4 lane alignment")
        # Only the word form has a second hint, for 128 bits.
        align = (4 << hint if size == 2 else 4 << size) if hint else None
    return lane, 2 if spaced else 1, align


def _all_lanes_layout(structure: int, selector: int) -> tuple[int, int, int, int | None]:
    """Return ``(size, registers, register spacing, alignment in bytes)``."""

    size = selector >> 2
    wide = bool(selector & 0b10)
    hint = bool(selector & 1)
    if structure == 4 and size == 0b11 and hint:
        return 2, 4, 2 if wide else 1, 16
    if size == 0b11 or structure == 3 and hint or structure == 1 and size == 0 and hint:
        raise UnsupportedEncoding("all-lanes size or alignment")
    if structure == 1:
        return size, 2 if wide else 1, 1, 1 << size if hint else None
    align = {2: 2 << size, 3: None, 4: 8 if size == 2 else 4 << size}[structure]
    return size, structure, 2 if wide else 1, align if hint else None

"""Small synthetic execution boundaries for scalar half/fixed/fused VFP."""

from types import SimpleNamespace
import struct
import unittest

import capstone

from armport.mproj_bridge import MprojCacheError
from armport.mproj_emulator import _materialize_cache_unit_vector_live_ins
from armport.mproj_fp_semantics import (
    MPROJ_FP_CONVERSIONS_FUSED_VERSION,
    MPROJ_FP_F64_ACCUMULATES_VERSION,
    MPROJ_FP_SEMANTICS_VERSION,
    mproj_fp_semantics_version,
    validate_mproj_fp_source_shapes,
)
from tests import test_milestone_r as fixtures


# Native allocations differ from guest allocations. The RN scope preserves the
# caller's FPCR while executing fixed->F32 at the architecturally required mode.
RN_SAVE = "10443bd511f6689211441bd5"
RN_RESTORE = "10441bd5"
HALF = (
    ("vcvtb.f16.f32", "474ab3ee", "d8c2231e0407026e", ("s8", "s14")),
    ("vcvtt.f16.f32", "c74ab3ee", "d8c2231e0407066e", ("s8", "s14")),
    ("vcvtb.f32.f16", "474ab2ee", "c443e21e", ("s8", "s14")),
    ("vcvtt.f32.f16", "c74ab2ee", "d806065e0443e21e", ("s8", "s14")),
)
FIXED = (
    ("vcvt.f32.s32", "cc4abaee", RN_SAVE + "c4e6385f" + RN_RESTORE, "s8"),
    ("vcvt.f32.u32", "cc4abbee", RN_SAVE + "c4e6387f" + RN_RESTORE, "s8"),
    ("vcvt.s32.f32", "cc4abeee", "c4fe385f", "s8"),
    ("vcvt.u32.f32", "cc4abfee", "c4fe387f", "s8"),
    ("vcvt.f64.s32", "cc8bbaee", "d002261e04e2421e", "d8"),
    ("vcvt.f64.u32", "cc8bbbee", "d002261e04e2431e", "d8"),
    ("vcvt.s32.f64", "cc8bbeee", "d0e2581e107e40930402679e", "d8"),
    ("vcvt.u32.f64", "cc8bbfee", "d0e2591e0402679e", "d8"),
    ("vcvt.f32.s16", "444abaee", "d002261e103e001304e2021e", "s8"),
    ("vcvt.f32.u16", "444abbee", "d002261e103e005304e2031e", "s8"),
    ("vcvt.f64.s16", "448bbaee", "d002261e103e001304e2421e", "d8"),
    ("vcvt.f64.u16", "448bbbee", "d002261e103e005304e2431e", "d8"),
)
FUSED = (
    ("vfma", "084aa7ee", "0c8baaee", "c452171f"),
    ("vfms", "484aa7ee", "4c8baaee", "c4d2171f"),
    ("vfnma", "484a97ee", "4c8b9aee", "c452371f"),
    ("vfnms", "084a97ee", "0c8b9aee", "c4d2371f"),
)


class MprojFpExtensionTests(unittest.TestCase):
    @staticmethod
    def effect(mnemonic, names, scale=None):
        operands = [{"type": "register", "name": n} for n in names]
        if scale is not None:
            operands.append({"type": "immediate", "value": scale})
        return {"side": "arm32_source", "mnemonic": mnemonic,
                "register_reads": names, "register_writes": names[:1], "operands": operands}

    def run_case(self, mnemonic, arm, native, names, values, *, fpscr=0, scale=None):
        vector = bytearray(bytes(range(256)))
        for name, value in zip(names, values, strict=True):
            width = 8 if name[0] == "d" else 4
            start = int(name[1:]) * width
            vector[start:start + width] = value.to_bytes(width, "little")
        source, cache = fixtures.MilestoneRTests()._run_synthetic_fp_unit(
            source_code=bytes.fromhex(arm + "1eff2fe1"),
            cache_code=bytes.fromhex(native + "c0035fd6"),
            effects=(self.effect(mnemonic, names, scale),), vector_image=bytes(vector),
            cpsr=0xA0000010, fpscr=fpscr | 0x50000002, validate_admission=True,
        )
        self.assertEqual(source.boundary.fpscr, cache.boundary.fpscr)
        self.assertEqual(source.vector_image, cache.vector_image)
        self.assertTrue(source.boundary == cache.boundary, "architectural boundary differs")
        self.assertEqual(source.boundary.cpsr, 0xA0000010)
        self.assertEqual(source.boundary.fpscr & 0xF7C00002, fpscr | 0x50000002)
        width = 8 if names[0][0] == "d" else 4
        start = int(names[0][1:]) * width
        return int.from_bytes(source.vector_image[start:start + width], "little"), source.boundary.fpscr

    @staticmethod
    def mapping(effect, native):
        code = bytes.fromhex(native)
        decoder = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
        decoder.detail = True
        return _materialize_cache_unit_vector_live_ins(
            engine=None,
            unit=SimpleNamespace(cache_start=0, cache_end=len(code), normalized_effects=(effect,)),
            decoded={i.address: i for i in decoder.disasm(code, 0)}, vector_image=bytes(range(256)),
        )

    def test_half_preserves_packed_lane_and_fp_controls(self):
        for mnemonic, arm, native, names in HALF:
            narrow = mnemonic.split(".")[1] == "f16"
            top = mnemonic.startswith("vcvtt")
            wide64 = "f64" in mnemonic
            edges = ((0, 0x8000000000000000, 0x3FF8000000000000, 0x7FF0000000000000,
                      0x7FF8000000001234, 0x7FF0000000000001, 1, 0x40F0000000000000)
                     if narrow and wide64 else
                     (0, 0x80000000, 0x3FC00000, 0x7F800000, 0x7FC01234, 0x7F800001, 1, 0x47800000)
                     if narrow else (0, 0x8000, 0x3E00, 0x7C00, 0x7E12, 0x7C01, 1, 0x7BFF))
            for control in (0, 1 << 22, 2 << 22, 3 << 22, 1 << 24, 1 << 25, 1 << 26):
                for ordinal, value in enumerate(edges):
                    with self.subTest(mnemonic=mnemonic, control=control, edge=ordinal):
                        if not narrow:
                            value = (value << 16 | 0xA5A5) if top else (0xA5A50000 | value)
                        result, _ = self.run_case(mnemonic, arm, native, names,
                                                  (0xA5A5C3C3, value), fpscr=control)
                        if narrow:
                            mask = 0xFFFF if top else 0xFFFF0000
                            self.assertEqual(result & mask, 0xA5A5C3C3 & mask)

    def test_fixed_width_scale_rounding_and_saturation(self):
        for mnemonic, arm, native, name in FIXED:
            to_float = mnemonic.split(".")[1].startswith("f")
            wide64 = name.startswith("d")
            edges = ((0, 1, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF, 0xA5A58101)
                     if to_float else
                     (0, 0x8000000000000000, 0xBFF8000000000000, 0x7FF0000000000000,
                      0x7FF8000000001234, 1) if wide64 else
                     (0, 0x80000000, 0xBFC00000, 0x7F800000, 0x7FC01234, 1))
            for mode in range(4):
                for ordinal, value in enumerate(edges):
                    with self.subTest(mnemonic=mnemonic, mode=mode, edge=ordinal):
                        result, _ = self.run_case(mnemonic, arm, native, (name, name), (value, value),
                                                  fpscr=mode << 22, scale=8)
                        if to_float:
                            kind = mnemonic.split(".")[2]
                            bits = int(kind[1:])
                            integer = value & ((1 << bits) - 1)
                            if kind[0] == "s" and integer & (1 << (bits - 1)):
                                integer -= 1 << bits
                            expected = struct.pack("<d" if wide64 else "<f", integer / 256)
                            self.assertEqual(result, int.from_bytes(expected, "little"))

    def test_fused_single_rounding_signs_aliases_and_exceptions(self):
        for base, arm32, arm64, native32 in FUSED:
            for width in (4, 8):
                one = 0x3F800000 if width == 4 else 0x3FF0000000000000
                sign = 1 << (width * 8 - 1)
                infinity = 0x7F800000 if width == 4 else 0x7FF0000000000000
                nan = infinity | (1 << (22 if width == 4 else 51)) | 0x1234
                native = (int.from_bytes(bytes.fromhex(native32), "little")
                          | ((1 << 22) if width == 8 else 0)).to_bytes(4, "little").hex()
                names = ("s8", "s14", "s16") if width == 4 else ("d8", "d10", "d12")
                for mode in range(4):
                    cases = (
                        (one | (sign if base in {"vfma", "vfnma"} else 0), one + 1, one - 2),
                        (sign, 0, one), (one, 0, infinity), (nan, nan + 1, one),
                        (one, infinity | 1, one), (0, 1, one),
                    )
                    for ordinal, values in enumerate(cases):
                        with self.subTest(base=base, width=width, mode=mode, edge=ordinal):
                            result, _ = self.run_case(base + (".f32" if width == 4 else ".f64"),
                                                      arm32 if width == 4 else arm64,
                                                      native, names, values, fpscr=mode << 22)
                            if ordinal == 0:
                                self.assertNotEqual(result & ~sign, 0)  # Non-fused returns zero.
                item = self.effect(base + (".f32" if width == 4 else ".f64"), names)
                for alias in ((names[0], names[0], names[2]), (names[0], names[1], names[0]),
                              (names[0],) * 3):
                    self.mapping(self.effect(item["mnemonic"], alias), native)

    def test_extension_near_misses_and_legacy_identity_scope(self):
        for base in ("vcvtb", "vcvtt"):
            for suffix, names in (("f16.f64", ("s8", "d10")), ("f64.f16", ("d8", "s14"))):
                with self.assertRaisesRegex(MprojCacheError, "MPROJ_FP_SHAPE"):
                    validate_mproj_fp_source_shapes((self.effect(base + "." + suffix, names),))
        for mnemonic, _, native, names in HALF:
            item = self.effect(mnemonic, names)
            validate_mproj_fp_source_shapes((item,))
            for bad_native in (native[:-8], "c4c2221e"):
                with self.assertRaisesRegex(MprojCacheError, "half conversion"):
                    self.mapping(item, bad_native)
            for bad in (self.effect(mnemonic, names[:1]),
                        self.effect(mnemonic.replace(".", "ne.", 1), names)):
                with self.assertRaises(MprojCacheError):
                    validate_mproj_fp_source_shapes((bad,))
        for mnemonic, _, native, name in FIXED:
            for scale in (0, -1, 33, 8.0, True):
                with self.assertRaises(MprojCacheError):
                    self.mapping(self.effect(mnemonic, (name, name), scale), native)
            with self.assertRaisesRegex(MprojCacheError, "fixed conversion"):
                self.mapping(self.effect(mnemonic, (name, name), 7), native)
        for mnemonic, native in (("vcvt.f32.s32", "c4e6385f"),
                                 ("vcvt.f32.u32", "c4e6387f"),
                                 ("vcvt.s16.f32", "c4fe385f")):
            with self.assertRaisesRegex(MprojCacheError, "fixed conversion"):
                self.mapping(self.effect(mnemonic, ("s8", "s8"), 8), native)
        for base, _, _, native in FUSED:
            with self.assertRaises(MprojCacheError):
                self.mapping(self.effect(base + ".f32", ("s8", "s14", "s16")), "d80a371e842a381e")
            with self.assertRaises(MprojCacheError):
                self.mapping(self.effect(base + ".f64", ("d8", "d10", "d12")), native)
        legacy = self.effect("vmla.f32", ("s8", "s14", "s16"))
        prior = self.effect("vmla.f64", ("d8", "d10", "d12"))
        extension = self.effect("vcvt.f32.s32", ("s8", "s8"), 8)
        self.assertEqual(mproj_fp_semantics_version((legacy,)), MPROJ_FP_SEMANTICS_VERSION)
        self.assertEqual(mproj_fp_semantics_version((prior,)), MPROJ_FP_F64_ACCUMULATES_VERSION)
        for effects in ((prior, extension), (extension, prior)):
            self.assertEqual(mproj_fp_semantics_version(iter(effects)), MPROJ_FP_CONVERSIONS_FUSED_VERSION)

from __future__ import annotations

import unittest

from armport.mproj_bridge import MprojCacheError
from armport.mproj_emulator import GUEST_DATA_BASE
from .mproj_support.execution import _run_synthetic_fp_unit


class MprojFpExecutionTests(unittest.TestCase):
    def test_conversion_edge_domain_executes_arm32_against_aarch64(self) -> None:
        def effect(
            mnemonic: str, destination: str, source: str
        ) -> dict[str, object]:
            return {
                "side": "arm32_source",
                "mnemonic": mnemonic,
                "register_reads": [source],
                "register_writes": [destination],
                "operands": [
                    {"type": "register", "name": destination},
                    {"type": "register", "name": source},
                ],
            }

        f32_domain = (
            ("zero", 0x0000_0000),
            ("signed_zero", 0x8000_0000),
            ("fractional", 0x3FC0_0000),
            ("negative_fractional", 0xBFC0_0000),
            ("finite_extreme", 0x7F7F_FFFF),
            ("infinity", 0x7F80_0000),
            ("quiet_nan", 0x7FC1_2345),
            ("signaling_nan", 0x7F80_0001),
        )
        f64_domain = (
            ("zero", 0x0000_0000_0000_0000),
            ("signed_zero", 0x8000_0000_0000_0000),
            ("fractional", 0x3FF8_0000_0000_0000),
            ("negative_fractional", 0xBFF8_0000_0000_0000),
            ("finite_extreme", 0x7FEF_FFFF_FFFF_FFFF),
            ("infinity", 0x7FF0_0000_0000_0000),
            ("quiet_nan", 0x7FF8_0000_0000_1234),
            ("signaling_nan", 0x7FF0_0000_0000_0001),
        )
        signed_domain = (
            ("zero", 0),
            ("signed_min", 0x8000_0000),
            ("signed_max", 0x7FFF_FFFF),
        )
        unsigned_domain = (
            ("zero", 0),
            ("unsigned_max", 0xFFFF_FFFF),
        )
        cases = (
            (
                "vcvt.f32.f64", "s8", "d10", "ca4bb7ee",
                "c442621e", f64_domain,
            ),
            (
                "vcvt.f64.f32", "d8", "s14", "c78ab7ee",
                "c4c2221e", f32_domain,
            ),
            (
                "vcvt.f32.s32", "s8", "s14", "c74ab8ee",
                "c4da215e", signed_domain,
            ),
            (
                "vcvt.f32.u32", "s8", "s14", "474ab8ee",
                "c4da217e", unsigned_domain,
            ),
            (
                "vcvt.f64.s32", "d8", "s14", "c78bb8ee",
                "d002261e0402621e", signed_domain,
            ),
            (
                "vcvt.s32.f32", "s8", "s14", "c74abdee",
                "c4baa15e", f32_domain,
            ),
            (
                "vcvt.s32.f64", "s8", "d10", "ca4bbdee",
                "d002781e0402271e", f64_domain,
            ),
            (
                "vcvt.u32.f32", "s8", "s14", "c74abcee",
                "c4baa17e", f32_domain,
            ),
            (
                "vcvt.u32.f64", "s8", "d10", "ca4bbcee",
                "d002791e0402271e", f64_domain,
            ),
        )
        for mnemonic, destination, source, arm, native, domain in cases:
            source_width = 8 if source.startswith("d") else 4
            source_offset = int(source[1:]) * source_width
            destination_width = 8 if destination.startswith("d") else 4
            destination_offset = int(destination[1:]) * destination_width
            for label, value in domain:
                with self.subTest(mnemonic=mnemonic, domain=label):
                    vector = bytearray(256)
                    vector[
                        source_offset:source_offset + source_width
                    ] = int(value).to_bytes(source_width, "little")
                    vector[
                        destination_offset:destination_offset + destination_width
                    ] = bytes([0xA5]) * destination_width
                    source_state, cache_state = _run_synthetic_fp_unit(self,
                        source_code=bytes.fromhex(arm + "1eff2fe1"),
                        cache_code=bytes.fromhex(native + "c0035fd6"),
                        effects=(effect(mnemonic, destination, source),),
                        vector_image=bytes(vector),
                    )
                    self.assertEqual(source_state.boundary, cache_state.boundary)
                    self.assertEqual(source_state.vector_image, cache_state.vector_image)

    def test_move_shapes_execute_arm32_against_aarch64(self) -> None:
        def effect(
            mnemonic: str,
            operands: tuple[tuple[str, object], ...],
            reads: tuple[str, ...],
            writes: tuple[str, ...],
        ) -> dict[str, object]:
            return {
                "side": "arm32_source",
                "mnemonic": mnemonic,
                "register_reads": list(reads),
                "register_writes": list(writes),
                "operands": [
                    {
                        "type": kind,
                        "name" if kind == "register" else "value": value,
                    }
                    for kind, value in operands
                ],
            }

        register = lambda name: ("register", name)
        floating = lambda value: ("floating_point", value)
        immediate = lambda value: ("immediate", value)

        cases = (
            (
                "register_f32",
                "474ab0ee", "c442201e",
                effect(
                    "vmov.f32",
                    (register("s8"), register("s14")),
                    ("s14",), ("s8",),
                ),
                {"s14": 0x7FC1_2345, "s8": 0xA5A5_A5A5}, {}, 0x10,
            ),
            (
                "register_f64",
                "4a8bb0ee", "c442601e",
                effect(
                    "vmov.f64",
                    (register("d8"), register("d10")),
                    ("d10",), ("d8",),
                ),
                {"d10": 0x8000_0000_0000_0000, "d8": 0xA5A5_A5A5_A5A5_A5A5},
                {}, 0x10,
            ),
            (
                "immediate_f32",
                "004ab7ee", "04102e1e",
                effect(
                    "vmov.f32", (register("s8"), floating(1.0)), (), ("s8",)
                ),
                {"s8": 0xA5A5_A5A5}, {}, 0x10,
            ),
            (
                "immediate_f64",
                "008bb0ee", "0410601e",
                effect(
                    "vmov.f64", (register("d8"), floating(2.0)), (), ("d8",)
                ),
                {"d8": 0xA5A5_A5A5_A5A5_A5A5}, {}, 0x10,
            ),
            (
                "immediate_i32_d",
                "108080f2", "04e4002f",
                effect(
                    "vmov.i32", (register("d8"), immediate(0)), (), ("d8",)
                ),
                {"d8": 0xA5A5_A5A5_A5A5_A5A5}, {}, 0x10,
            ),
            (
                "immediate_i32_q",
                "5000c0f2", "04e4006f",
                effect(
                    "vmov.i32", (register("q8"), immediate(0)), (), ("q8",)
                ),
                {
                    "q8": 0xA5A5_A5A5_A5A5_A5A5_A5A5_A5A5_A5A5_A5A5,
                },
                {}, 0x10,
            ),
            (
                "gpr_to_s",
                "107a04ee", "e400271e",
                effect(
                    "vmov", (register("s8"), register("r7")),
                    ("r7",), ("s8",),
                ),
                {"s8": 0xA5A5_A5A5}, {7: 0x7F80_0001}, 0x10,
            ),
            (
                "s_to_gpr",
                "107a17ee", "c702261e",
                effect(
                    "vmov", (register("r7"), register("s14")),
                    ("s14",), ("r7",),
                ),
                {"s14": 0x8000_0000}, {7: 0xA5A5_A5A5}, 0x10,
            ),
            (
                "two_gprs_to_d",
                "180b41ec", "108001aa0402679e",
                effect(
                    "vmov",
                    (register("d8"), register("r0"), register("r1")),
                    ("r0", "r1"), ("d8",),
                ),
                {"d8": 0xA5A5_A5A5_A5A5_A5A5},
                {0: 0x0123_4567, 1: 0x89AB_CDEF}, 0x10,
            ),
            (
                "d_to_two_gprs",
                "1a0b51ec", "c002261ec13e0c0e",
                effect(
                    "vmov",
                    (register("r0"), register("r1"), register("d10")),
                    ("d10",), ("r0", "r1"),
                ),
                {"d10": 0x89AB_CDEF_0123_4567},
                {0: 0xA5A5_A5A5, 1: 0x5A5A_5A5A}, 0x10,
            ),
            (
                "vdup_d",
                "100b88ee", "040c040e",
                effect(
                    "vdup.32", (register("d8"), register("r0")),
                    ("r0",), ("d8",),
                ),
                {"d8": 0xA5A5_A5A5_A5A5_A5A5}, {0: 0x8123_4567}, 0x10,
            ),
            (
                "vdup_q",
                "900ba0ee", "040c044e",
                effect(
                    "vdup.32", (register("q8"), register("r0")),
                    ("r0",), ("q8",),
                ),
                {
                    "q8": 0xA5A5_A5A5_A5A5_A5A5_A5A5_A5A5_A5A5_A5A5,
                },
                {0: 0x8123_4567}, 0x10,
            ),
            (
                "predicated_taken",
                "474ab0ae", "c4ae241e",
                effect(
                    "vmovge.f32",
                    (register("s8"), register("s14")),
                    ("s14",), ("s8",),
                ),
                {"s8": 0x3F80_0000, "s14": 0xC020_0000}, {}, 0x10,
            ),
            (
                "predicated_suppressed",
                "474ab0ae", "c4ae241e",
                effect(
                    "vmovge.f32",
                    (register("s8"), register("s14")),
                    ("s14",), ("s8",),
                ),
                {"s8": 0x3F80_0000, "s14": 0xC020_0000}, {}, 0x8000_0010,
            ),
        )
        for label, arm, native, source_effect, vector_values, gprs, cpsr in cases:
            with self.subTest(shape=label):
                vector = bytearray(256)
                for name, value in vector_values.items():
                    width = {"s": 4, "d": 8, "q": 16}[name[0]]
                    offset = int(name[1:]) * width
                    vector[offset:offset + width] = int(value).to_bytes(
                        width, "little"
                    )
                source_state, cache_state = _run_synthetic_fp_unit(self,
                    source_code=bytes.fromhex(arm + "1eff2fe1"),
                    cache_code=bytes.fromhex(native + "c0035fd6"),
                    effects=(source_effect,),
                    vector_image=bytes(vector),
                    gprs=gprs,
                    cpsr=cpsr,
                )
                self.assertEqual(source_state.boundary, cache_state.boundary)
                self.assertEqual(source_state.vector_image, cache_state.vector_image)

        structure = {
            "side": "arm32_source",
            "mnemonic": "vld1.32",
            "register_reads": ["r2"],
            "register_writes": ["d16", "d17"],
            "operands": [
                {"type": "register", "name": "d16"},
                {"type": "register", "name": "d17"},
                {"type": "memory", "base": "r2"},
            ],
        }
        lane_move = effect(
            "vmov.32",
            (register("r0"), register("d17")),
            ("d17",), ("r0",),
        )
        payload = bytes.fromhex("00112233445566778899aabbccddeeff")
        source_state, cache_state = _run_synthetic_fp_unit(self,
            source_code=bytes.fromhex("8f0a62f4900b11ee1eff2fe1"),
            cache_code=bytes.fromhex("5078404c003e140ec0035fd6"),
            effects=(structure, lane_move),
            gprs={2: GUEST_DATA_BASE + 0x80},
            guest_data_patches=((0x80, payload),),
        )
        self.assertEqual(source_state.boundary, cache_state.boundary)
        self.assertEqual(source_state.vector_image, cache_state.vector_image)
        self.assertEqual(source_state.boundary.gpr_r0_r14[0], 0xBBAA_9988)

        wrong_gpr_effect = effect(
            "vmov", (register("s8"), register("r7")),
            ("r7",), ("s8",),
        )
        with self.assertRaisesRegex(MprojCacheError, "GPR-to-scalar VMOV differs"):
            _run_synthetic_fp_unit(self,
                source_code=bytes.fromhex("107a04ee1eff2fe1"),
                cache_code=bytes.fromhex("c400271ec0035fd6"),
                effects=(wrong_gpr_effect,),
                gprs={7: 0x1234_5678},
            )
        vdup_d = effect(
            "vdup.32", (register("d8"), register("r0")),
            ("r0",), ("d8",),
        )
        for label, native in (
            ("wrong_gpr", "240c040e"),
            ("wrong_width", "040c044e"),
        ):
            with self.subTest(near_miss=label):
                with self.assertRaisesRegex(
                    MprojCacheError, "VDUP.32 operands differ"
                ):
                    _run_synthetic_fp_unit(self,
                        source_code=bytes.fromhex("100b88ee1eff2fe1"),
                        cache_code=bytes.fromhex(native + "c0035fd6"),
                        effects=(vdup_d,),
                        gprs={0: 0x1234_5678},
                    )

    def test_fp_extended_precisions_execute_and_preserve_architectural_state(self) -> None:
        # Destination and source allocations deliberately differ across ISAs.
        cases = (
            ("vabs.f64", "ca8bb0ee", "c4c2601e", ("d8", "d10"), 8),
            ("vneg.f64", "4a8bb1ee", "c442611e", ("d8", "d10"), 8),
            ("vnmul.f64", "4c8b2aee", "c48a771e", ("d8", "d10", "d12"), 8),
            ("vsqrt.f32", "c74ab1ee", "c4c2211e", ("s8", "s14"), 4),
        )
        for mnemonic, arm, native, names, width in cases:
            edges = ((0x80000000, 0x40800000, 0xBF800000, 0x7F800000,
                      0x7FC01234, 0x7F800001, 1) if width == 4 else
                     (0x8000000000000000, 0x4010000000000000, 0xBFF0000000000000,
                      0x7FF0000000000000, 0x7FF8000000001234, 0x7FF0000000000001, 1))
            effect = {
                "side": "arm32_source", "mnemonic": mnemonic,
                "register_reads": names[1:], "register_writes": names[:1],
                "operands": [{"type": "register", "name": name} for name in names],
            }
            for bits in edges:
                with self.subTest(mnemonic=mnemonic, edge=edges.index(bits)):
                    image = bytearray(bytes(range(256)))
                    start = int(names[1][1:]) * width
                    image[start:start + width] = bits.to_bytes(width, "little")
                    if len(names) == 3:
                        image[96:104] = (0x4000000000000000).to_bytes(8, "little")
                    source, cache = _run_synthetic_fp_unit(self,
                        source_code=bytes.fromhex(arm + "1eff2fe1"),
                        cache_code=bytes.fromhex(native + "c0035fd6"),
                        effects=(effect,), vector_image=bytes(image),
                        cpsr=0xA0000010, fpscr=0x50000002,
                        validate_admission=True,
                    )
                    self.assertEqual(source.boundary, cache.boundary)
                    self.assertEqual(source.vector_image, cache.vector_image)
                    self.assertEqual(source.boundary.cpsr, 0xA0000010)
                    self.assertEqual(source.boundary.fpscr & 0xF0000002, 0x50000002)
                    destination = int(names[0][1:]) * width
                    result = int.from_bytes(source.vector_image[destination:destination + width], "little")
                    if mnemonic in {"vabs.f64", "vneg.f64"}:
                        expected = (bits & 0x7FFFFFFFFFFFFFFF if mnemonic == "vabs.f64"
                                    else bits ^ 0x8000000000000000)
                        self.assertEqual(result, expected)
                        self.assertEqual(source.boundary.fpscr, 0x50000002)
                    if bits == edges[1]:
                        self.assertEqual(result, {
                            "vabs.f64": 0x4010000000000000,
                            "vneg.f64": 0xC010000000000000,
                            "vnmul.f64": 0xC020000000000000,
                            "vsqrt.f32": 0x40000000,
                        }[mnemonic])

    def test_expanded_accumulates_execute_arm32_against_aarch64(self) -> None:
        def effect(
            mnemonic: str,
            destination: str = "s8",
            left: str = "s14",
            right: str = "s16",
        ) -> dict[str, object]:
            return {
                "side": "arm32_source",
                "mnemonic": mnemonic,
                "register_reads": [destination, left, right],
                "register_writes": [destination],
                "operands": [
                    {"type": "register", "name": name}
                    for name in (destination, left, right)
                ],
            }

        cases = (
            (
                "vmla.f32", "084a07ee",
                "d80a371e842a381e", "s14", "s16",
            ),
            (
                "vmls.f32", "484a07ee",
                "d88a371e842a381e", "s14", "s16",
            ),
            (
                "vnmla.f32", "484a17ee",
                "9842211ec48a371e042b241e", "s14", "s16",
            ),
            (
                "vnmls.f32", "084a17ee",
                "9842211ec40a371e042b241e", "s14", "s16",
            ),
        )
        for mnemonic, arm, native, left, right in cases:
            with self.subTest(mnemonic=mnemonic):
                vector = bytearray(256)
                vector[32:36] = (0x3FC0_0000).to_bytes(4, "little")
                vector[56:60] = (0x4000_0000).to_bytes(4, "little")
                vector[64:68] = (0x4040_0000).to_bytes(4, "little")
                source, cache = _run_synthetic_fp_unit(self,
                    source_code=bytes.fromhex(arm + "1eff2fe1"),
                    cache_code=bytes.fromhex(native + "c0035fd6"),
                    effects=(effect(mnemonic, left=left, right=right),),
                    vector_image=bytes(vector),
                )
                self.assertEqual(source.boundary, cache.boundary)
                self.assertEqual(source.vector_image, cache.vector_image)

    def test_f64_accumulates_execute_rounding_and_exception_edges(self) -> None:
        cases = (
            ("vmla.f64", "0c8b0aee", "d80a771e842a781e", 0x401E000000000000),
            ("vmls.f64", "4c8b0aee", "d88a771e842a781e", 0xC012000000000000),
            ("vnmla.f64", "4c8b1aee", "9842611ec48a771e042b641e", 0xC01E000000000000),
            ("vnmls.f64", "0c8b1aee", "9842611ec40a771e042b641e", 0x4012000000000000),
        )
        one = 0x3FF0000000000000
        scenarios = [
            ("finite", (0x3FF8000000000000, 0x4000000000000000, 0x4008000000000000), 0),
            ("signed_zero", (0x8000000000000000, 0, one), 0),
            ("invalid_product", (one, 0, 0x7FF0000000000000), 0),
            ("qnan_priority", (0x7FF8000000001234, 0x7FF8000000005678, one), 0),
            ("snan", (one, 0x7FF0000000000001, one), 0),
            ("default_nan", (0x7FF8000000001234, one, one), 1 << 25),
            ("subnormal", (0, 1, one), 0),
            ("flush_to_zero", (0, 1, one), 1 << 24),
            ("underflow", (0, 0x0010000000000000, 0x3CA0000000000000), 0),
            ("overflow", (0, 0x7FEFFFFFFFFFFFFF, 0x4000000000000000), 0),
        ]
        # Product rounds to 1 before cancellation (a fused operation differs).
        scenarios.extend(
            (f"rounding_{mode}", (one, one + 1, one - 2), mode << 22)
            for mode in range(4)
        )
        for mnemonic, arm, native, finite_expected in cases:
            effect = {
                "side": "arm32_source", "mnemonic": mnemonic,
                "register_reads": ["d8", "d10", "d12"], "register_writes": ["d8"],
                "operands": [{"type": "register", "name": n} for n in ("d8", "d10", "d12")],
            }
            for label, values, controls in scenarios:
                with self.subTest(mnemonic=mnemonic, case=label):
                    if label.startswith("rounding") and mnemonic in {"vmla.f64", "vnmla.f64"}:
                        values = (values[0] | (1 << 63), *values[1:])
                    vector = bytearray(bytes(range(256)))
                    for register, value in zip((8, 10, 12), values, strict=True):
                        vector[register * 8:register * 8 + 8] = value.to_bytes(8, "little")
                    source, cache = _run_synthetic_fp_unit(self,
                        source_code=bytes.fromhex(arm + "1eff2fe1"),
                        cache_code=bytes.fromhex(native + "c0035fd6"),
                        effects=(effect,), vector_image=bytes(vector),
                        cpsr=0xA0000010, fpscr=controls | 0x50000002,
                        validate_admission=True,
                    )
                    self.assertEqual(source.boundary, cache.boundary)
                    self.assertEqual(source.vector_image, cache.vector_image)
                    self.assertEqual(source.boundary.cpsr, 0xA0000010)
                    self.assertEqual(source.boundary.fpscr & 0xF3C00002, controls | 0x50000002)
                    result = int.from_bytes(source.vector_image[64:72], "little")
                    if label == "finite":
                        self.assertEqual(result, finite_expected)
                    elif label == "rounding_0":
                        self.assertEqual(result, 0)
                        self.assertTrue(source.boundary.fpscr & (1 << 4))
                    elif label in {"invalid_product", "snan"}:
                        self.assertTrue(source.boundary.fpscr & 1)
                    elif label == "flush_to_zero":
                        self.assertTrue(source.boundary.fpscr & (1 << 7))

    def test_fp_memory_success_writeback_and_predication_match(self) -> None:
        def scalar_effect(
            mnemonic: str, register: str, *, load: bool
        ) -> dict[str, object]:
            return {
                "side": "arm32_source",
                "mnemonic": mnemonic,
                "register_reads": ["r1", *(() if load else (register,))],
                "register_writes": [register] if load else [],
                "operands": [
                    {"type": "register", "name": register},
                    {
                        "type": "memory", "base": "r1", "index": None,
                        "displacement": 0, "scale": 1,
                        "shift_type": 0, "shift_value": 0,
                    },
                ],
                "writeback": False,
            }

        scalar_cases = (
            ("vldr", "s8", True, "004a91ed", "240040bd", 4, 0x80),
            ("vstr", "s8", False, "004a81ed", "240000bd", 4, 0x80),
            ("vldr", "s8", True, "004a91ed", "240040bc", 4, 0x88),
            ("vstr", "s8", False, "004a81ed", "240000bc", 4, 0x88),
            # Four-byte alignment is admitted for the ARM D-register transfer;
            # this address deliberately is not eight-byte aligned.
            ("vldr", "d8", True, "008b91ed", "240040fd", 8, 0x84),
            ("vstr", "d8", False, "008b81ed", "240000fd", 8, 0x84),
            ("vldr", "d8", True, "008b91ed", "240040fc", 8, 0x8C),
            ("vstr", "d8", False, "008b81ed", "240000fc", 8, 0x8C),
        )
        for mnemonic, register, load, arm, native, width, offset in scalar_cases:
            with self.subTest(mnemonic=mnemonic, register=register):
                payload = bytes(range(0x31, 0x31 + width))
                vector = bytearray(256)
                vector_offset = int(register[1:]) * width
                if not load:
                    vector[vector_offset:vector_offset + width] = payload
                source, cache = _run_synthetic_fp_unit(self,
                    source_code=bytes.fromhex(arm + "1eff2fe1"),
                    cache_code=bytes.fromhex(native + "c0035fd6"),
                    effects=(scalar_effect(mnemonic, register, load=load),),
                    vector_image=bytes(vector),
                    gprs={1: GUEST_DATA_BASE + offset},
                    guest_data_patches=(
                        ((offset, payload),) if load else ()
                    ),
                )
                self.assertEqual(source.boundary, cache.boundary)
                self.assertEqual(source.vector_image, cache.vector_image)
                self.assertEqual(source.memory, cache.memory)
                if load:
                    self.assertEqual(
                        source.vector_image[vector_offset:vector_offset + width],
                        payload,
                    )
                else:
                    self.assertEqual(
                        source.memory[0].data[offset:offset + width], payload
                    )

        with self.assertRaisesRegex(MprojCacheError, "MPROJ_VECTOR_MAPPING"):
            _run_synthetic_fp_unit(self,
                source_code=bytes.fromhex("004a91ed1eff2fe1"),
                # LDUR Q4,[X1] is not a scalar-S lowering.
                cache_code=bytes.fromhex("2400c03cc0035fd6"),
                effects=(scalar_effect("vldr", "s8", load=True),),
                vector_image=bytes(256),
                gprs={1: GUEST_DATA_BASE + 0x80},
                guest_data_patches=((0x80, bytes(16)),),
            )

        def structure_effect(
            mnemonic: str,
            registers: tuple[str, ...],
            *,
            load: bool,
            writeback: bool,
        ) -> dict[str, object]:
            return {
                "side": "arm32_source",
                "mnemonic": mnemonic,
                "register_reads": ["r2", *(() if load else registers)],
                "register_writes": [*registers, *(("r2",) if writeback else ())]
                if load
                else (["r2"] if writeback else []),
                "operands": [
                    *(
                        {"type": "register", "name": register}
                        for register in registers
                    ),
                    {
                        "type": "memory", "base": "r2", "index": None,
                        "displacement": 0, "scale": 1,
                        "shift_type": 0, "shift_value": 0,
                    },
                ],
                "writeback": writeback,
            }

        structure_cases = (
            (
                "one_d_load", "vld1.8", ("d16",), True, False,
                "0f0762f4", "5070400c", 8,
            ),
            (
                "one_d_store", "vst1.8", ("d16",), False, False,
                "0f0742f4", "5070000c", 8,
            ),
            (
                "two_d_load", "vld1.32", ("d16", "d17"), True, False,
                "8f0a62f4", "5078404c", 16,
            ),
            (
                "two_d_store", "vst1.32", ("d16", "d17"), False, False,
                "8f0a42f4", "5078004c", 16,
            ),
            (
                "writeback_load", "vld1.64", ("d16", "d17"), True, True,
                "cd0a62f4", "507cdf4c", 16,
            ),
            (
                "writeback_store", "vst1.64", ("d16", "d17"), False, True,
                "cd0a42f4", "507c9f4c", 16,
            ),
        )
        for label, mnemonic, registers, load, writeback, arm, native, width in (
            structure_cases
        ):
            with self.subTest(structure=label):
                offset = 0xA0
                payload = bytes(range(0x41, 0x41 + width))
                vector = bytearray(256)
                if not load:
                    vector[128:128 + width] = payload
                source, cache = _run_synthetic_fp_unit(self,
                    source_code=bytes.fromhex(arm + "1eff2fe1"),
                    cache_code=bytes.fromhex(native + "c0035fd6"),
                    effects=(
                        structure_effect(
                            mnemonic,
                            registers,
                            load=load,
                            writeback=writeback,
                        ),
                    ),
                    vector_image=bytes(vector),
                    gprs={2: GUEST_DATA_BASE + offset},
                    guest_data_patches=(
                        ((offset, payload),) if load else ()
                    ),
                )
                self.assertEqual(source.boundary, cache.boundary)
                self.assertEqual(source.vector_image, cache.vector_image)
                self.assertEqual(source.memory, cache.memory)
                self.assertEqual(
                    source.boundary.gpr_r0_r14[2],
                    GUEST_DATA_BASE + offset + (width if writeback else 0),
                )

        for load, arm, native in (
            (True, "004a910d", "41000054240040bd"),
            (False, "004a810d", "41000054240000bd"),
        ):
            source_effect = scalar_effect(
                "vldreq" if load else "vstreq", "s8", load=load
            )
            for taken in (True, False):
                with self.subTest(
                    predicate="taken" if taken else "suppressed", load=load
                ):
                    offset = 0xC0
                    payload = bytes.fromhex("67452381")
                    vector = bytearray(256)
                    vector[32:36] = (
                        bytes.fromhex("a5a5a5a5") if load else payload
                    )
                    address = (
                        GUEST_DATA_BASE + offset if taken else 0xDEAD_0000
                    )
                    source, cache = _run_synthetic_fp_unit(self,
                        source_code=bytes.fromhex(arm + "1eff2fe1"),
                        cache_code=bytes.fromhex(native + "c0035fd6"),
                        effects=(source_effect,),
                        vector_image=bytes(vector),
                        gprs={1: address},
                        cpsr=0x4000_0010 if taken else 0x10,
                        guest_data_patches=(
                            ((offset, payload),) if load and taken else ()
                        ),
                    )
                    self.assertEqual(source.boundary, cache.boundary)
                    self.assertEqual(source.vector_image, cache.vector_image)
                    self.assertEqual(source.memory, cache.memory)
                    if not taken:
                        self.assertEqual(source.vector_image[32:36], vector[32:36])
                        self.assertEqual(source.boundary.fpscr, 0)

    def test_fp_vector_projection_preserves_definitions_skipped_by_integer_branch(self) -> None:
        register = lambda name: {"type": "register", "name": name}
        effects = (
            {"side": "arm32_source", "mnemonic": "cmp",
             "register_reads": ["r0"], "register_writes": ["cpsr"],
             "operands": [register("r0"), {"type": "immediate", "value": 0}]},
            {"side": "arm32_source", "mnemonic": "beq",
             "register_reads": ["cpsr"], "register_writes": ["pc"],
             "operands": [], "control_flow": {"kind": "conditional_direct_branch"}},
            {"side": "arm32_source", "mnemonic": "vmov.f32",
             "register_reads": [], "register_writes": ["s0"],
             "operands": [register("s0"), {"type": "floating_point", "value": 0.5}]},
        )
        initial = bytes(range(256))
        for value in (0, 1):
            with self.subTest(branch_input=value):
                source, cache = _run_synthetic_fp_unit(self,
                    source_code=bytes.fromhex("000050e30000000a000ab6ee1eff2fe1"),
                    cache_code=bytes.fromhex("1f0000714000005410102c1ec0035fd6"),
                    effects=effects, vector_image=initial, gprs={0: value},
                )
                self.assertEqual(source.vector_image, cache.vector_image)
                self.assertEqual(cache.vector_image[:4],
                                 initial[:4] if value == 0 else bytes.fromhex("0000003f"))
                self.assertEqual(cache.vector_image[4:], initial[4:])

        # An earlier definition in a different cache register must survive
        # when the later write is skipped, including after scratch allocation.
        first = {**effects[2], "operands": [register("s0"),
                                          {"type": "floating_point", "value": 1.0}]}
        for value in (0, 1):
            with self.subTest(redefinition_input=value):
                source, cache = _run_synthetic_fp_unit(self,
                    source_code=bytes.fromhex("000ab7ee000050e30000000a000ab6ee1eff2fe1"),
                    cache_code=bytes.fromhex("11102e1e1f0000714000005410102c1ec0035fd6"),
                    effects=(first, *effects), vector_image=initial, gprs={0: value},
                )
                self.assertEqual(source.vector_image, cache.vector_image)
                self.assertEqual(cache.vector_image[:4],
                                 bytes.fromhex("0000803f") if value == 0 else bytes.fromhex("0000003f"))
        with self.assertRaisesRegex(MprojCacheError, "MPROJ_VECTOR_MAPPING"):
            _run_synthetic_fp_unit(self,
                source_code=bytes.fromhex("000050e30000000a000ab6ee1eff2fe1"),
                cache_code=bytes.fromhex("1f0000714000005410106c1ec0035fd6"),
                effects=effects, vector_image=initial, gprs={0: 0},
            )

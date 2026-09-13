from __future__ import annotations

import hashlib
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

from armport.mproj_bridge import (
    MprojBindingProfile,
    MprojCacheError,
    parse_mproj_cache,
)
from armport.mproj_dispatcher import MprojDispatchKey, MprojIsaState
from armport.mproj_emulator import (
    MprojConcreteState,
    MprojUnicornBoundaryRunner,
    _cache_nzcv_after_fp_shadow_write,
    _source_fp_compare_transfer_index,
    _validate_fp_transfer_cache_shape,
)
from armport.mproj_exit_automaton import MprojPairedExitAutomaton
from armport.mproj_flag_ownership import (
    MPROJ_FP_FLAG_OWNERSHIP_VERSION,
    source_fp_compare_transfer_plan,
)
from armport.mproj_semantic_repair import mproj_semantic_repair_manifest
from armport.mproj_verification_builder import _relevant_state_obligations
from .helpers import write_arm_elf
from .mproj_support.execution import _run_synthetic_fp_unit
from .mproj_support.states import _concrete_state
from .mproj_support.units import _verification_unit
from .test_milestone_k import _write_portable_cache


class MprojFpscrTests(unittest.TestCase):
    def test_fp_extended_precision_rounding_and_controls(self) -> None:
        def run(mnemonic, arm, native, names, values, fpscr):
            width = 4 if mnemonic.endswith(".f32") else 8
            vector = bytearray(256)
            for name, value in zip(names[1:], values, strict=True):
                offset = int(name[1:]) * width
                vector[offset:offset + width] = value.to_bytes(width, "little")
            effect = {
                "side": "arm32_source", "mnemonic": mnemonic,
                "register_reads": names[1:], "register_writes": names[:1],
                "operands": [{"type": "register", "name": name} for name in names],
            }
            source, cache = _run_synthetic_fp_unit(self,
                source_code=bytes.fromhex(arm + "1eff2fe1"),
                cache_code=bytes.fromhex(native + "c0035fd6"),
                effects=(effect,), vector_image=bytes(vector), fpscr=fpscr,
            )
            self.assertEqual(source.boundary, cache.boundary)
            self.assertEqual(source.vector_image, cache.vector_image)
            self.assertEqual(source.boundary.fpscr & 0x03C00000, fpscr & 0x03C00000)
            start = int(names[0][1:]) * width
            return int.from_bytes(source.vector_image[start:start + width], "little"), source.boundary.fpscr

        for mode in range(4):
            with self.subTest(rounding=mode):
                bits, status = run("vsqrt.f32", "c74ab1ee", "c4c2211e", ("s8", "s14"),
                                   (0x40000000,), mode << 22)
                self.assertEqual(bits, 0x3FB504F4 if mode == 1 else 0x3FB504F3)
                self.assertTrue(status & (1 << 4))
                _, status = run("vnmul.f64", "4c8b2aee", "c48a771e", ("d8", "d10", "d12"),
                                (0x3FF0000000000001, 0x3FF0000000000001), mode << 22)
                self.assertTrue(status & (1 << 4))
        for mnemonic, arm, native, names, nan, zero in (
            ("vsqrt.f32", "c74ab1ee", "c4c2211e", ("s8", "s14"), (0x7FC01234,), (1,)),
            ("vnmul.f64", "4c8b2aee", "c48a771e", ("d8", "d10", "d12"),
             (0x7FF8000000001234, 0x3FF0000000000000), (1, 0x3FF0000000000000)),
        ):
            with self.subTest(mnemonic=mnemonic, control="DN"):
                _, status = run(mnemonic, arm, native, names, nan, (1 << 25) | 1)
                self.assertTrue(status & 1)  # Preexisting IOC stays sticky.
            with self.subTest(mnemonic=mnemonic, control="FZ"):
                _, status = run(mnemonic, arm, native, names, zero, 1 << 24)
                self.assertTrue(status & (1 << 7))

    def test_fp_compare_f64_register_zero_signaling_and_transfer(self) -> None:
        transfer = {
            "side": "arm32_source", "mnemonic": "vmrs",
            "register_reads": ["fpscr_nzcv"], "register_writes": ["cpsr"],
            "operands": [{"type": "register", "name": name}
                         for name in ("apsr_nzcv", "fpscr")],
        }
        edges = ((0, 6, False), (0x8000000000000000, 6, False),
                 (0x3FF0000000000000, 2, False), (0xBFF0000000000000, 8, False),
                 (0x7FF0000000000000, 2, False),
                 (0x7FF8000000001234, 3, False), (0x7FF0000000000001, 3, True))
        for signaling in (False, True):
            for zero in (False, True):
                mnemonic = "vcmpe.f64" if signaling else "vcmp.f64"
                arm = ("c0abb5ee" if signaling else "40abb5ee") if zero else (
                    "ccabb4ee" if signaling else "4cabb4ee")
                native = ("d822601e" if signaling else "c822601e") if zero else (
                    "d022771e" if signaling else "c022771e")
                effect = {
                    "side": "arm32_source", "mnemonic": mnemonic,
                    "register_reads": ["d10"] if zero else ["d10", "d12"],
                    "register_writes": ["fpscr_nzcv"],
                    "operands": [{"type": "register", "name": "d10"},
                                 {"type": "floating_point", "value": 0.0} if zero else
                                 {"type": "register", "name": "d12"}],
                }
                for bits, nzcv, snan in edges:
                    with self.subTest(mnemonic=mnemonic, zero=zero, outcome=nzcv, snan=snan):
                        vector = bytearray(256)
                        vector[80:88] = bits.to_bytes(8, "little")
                        # Both folded VMRS and independent FPSCR ownership.
                        for vmrs in (False, True):
                            source, cache = _run_synthetic_fp_unit(self,
                                source_code=bytes.fromhex(arm + ("10faf1ee" if vmrs else "") + "1eff2fe1"),
                                cache_code=bytes.fromhex(native + "c0035fd6"),
                                effects=(effect, transfer) if vmrs else (effect,),
                                vector_image=bytes(vector), cpsr=0xA0000010, fpscr=2,
                                validate_admission=True,
                            )
                            self.assertEqual(source.boundary, cache.boundary)
                            self.assertEqual(source.vector_image, cache.vector_image)
                            self.assertEqual(source.boundary.fpscr, (nzcv << 28) | 2 | int(snan or (signaling and nzcv == 3)))
                            self.assertEqual(source.boundary.cpsr >> 28, nzcv if vmrs else 0xA)

    def test_fpscr_exception_stickiness_controls_and_edges_match(self) -> None:
        def binary_effect(mnemonic: str) -> dict[str, object]:
            precision = mnemonic.rpartition(".")[2]
            destination, left, right = (
                ("d8", "d10", "d12")
                if precision == "f64"
                else ("s8", "s14", "s16")
            )
            return {
                "side": "arm32_source",
                "mnemonic": mnemonic,
                "register_reads": [left, right],
                "register_writes": [destination],
                "operands": [
                    {"type": "register", "name": destination},
                    {"type": "register", "name": left},
                    {"type": "register", "name": right},
                ],
            }

        def unary_effect(mnemonic: str) -> dict[str, object]:
            return {
                "side": "arm32_source",
                "mnemonic": mnemonic,
                "register_reads": ["d10"],
                "register_writes": ["d8"],
                "operands": [
                    {"type": "register", "name": "d8"},
                    {"type": "register", "name": "d10"},
                ],
            }

        def run_binary(
            mnemonic: str,
            arm: str,
            native: str,
            left: int,
            right: int,
            *,
            fpscr: int = 0,
            cpsr: int = 0x10,
        ) -> MprojConcreteState:
            width = 8 if mnemonic.endswith(".f64") else 4
            left_index, right_index = ((10, 12) if width == 8 else (14, 16))
            vector = bytearray(256)
            vector[left_index * width:(left_index + 1) * width] = left.to_bytes(
                width, "little"
            )
            vector[right_index * width:(right_index + 1) * width] = right.to_bytes(
                width, "little"
            )
            source_state, cache_state = _run_synthetic_fp_unit(self,
                source_code=bytes.fromhex(arm + "1eff2fe1"),
                cache_code=bytes.fromhex(native + "c0035fd6"),
                effects=(binary_effect(mnemonic),),
                vector_image=bytes(vector),
                fpscr=fpscr,
                cpsr=cpsr,
            )
            self.assertEqual(source_state.boundary, cache_state.boundary)
            self.assertEqual(source_state.vector_image, cache_state.vector_image)
            return source_state

        def run_sqrt(value: int, *, fpscr: int = 0) -> MprojConcreteState:
            vector = bytearray(256)
            vector[80:88] = value.to_bytes(8, "little")
            source_state, cache_state = _run_synthetic_fp_unit(self,
                source_code=bytes.fromhex("ca8bb1ee1eff2fe1"),
                cache_code=bytes.fromhex("c4c2611ec0035fd6"),
                effects=(unary_effect("vsqrt.f64"),),
                vector_image=bytes(vector),
                fpscr=fpscr,
            )
            self.assertEqual(source_state.boundary, cache_state.boundary)
            self.assertEqual(source_state.vector_image, cache_state.vector_image)
            return source_state

        status_cases = (
            (
                "invalid_sqrt", run_sqrt,
                (0xBFF0_0000_0000_0000,), {}, 1 << 0,
            ),
            (
                "divide_by_zero", run_binary,
                ("vdiv.f32", "084a87ee", "c41a371e", 0x3F80_0000, 0),
                {}, 1 << 1,
            ),
            (
                "overflow", run_binary,
                (
                    "vmul.f32", "084a27ee", "c40a371e",
                    0x7F7F_FFFF, 0x4000_0000,
                ),
                {}, (1 << 2) | (1 << 4),
            ),
            (
                "underflow", run_binary,
                (
                    "vmul.f32", "084a27ee", "c40a371e",
                    0x0080_0000, 0x3DCC_CCCD,
                ),
                {}, (1 << 3) | (1 << 4),
            ),
            (
                "input_denormal", run_binary,
                ("vadd.f32", "084a37ee", "c42a371e", 1, 0),
                {"fpscr": 1 << 24}, (1 << 7),
            ),
        )
        for label, operation, arguments, keywords, expected in status_cases:
            with self.subTest(status=label):
                result = operation(*arguments, **keywords)
                self.assertEqual(result.boundary.fpscr & expected, expected)

        sqrt_edges = (
            ("positive_infinity", 0x7FF0_0000_0000_0000, 0),
            ("negative_zero", 0x8000_0000_0000_0000, 0),
            ("quiet_nan", 0x7FF8_0000_0000_1234, 0),
            ("signaling_nan", 0x7FF0_0000_0000_0001, 1),
        )
        for label, value, expected_ioc in sqrt_edges:
            with self.subTest(sqrt_edge=label):
                result = run_sqrt(value)
                self.assertEqual(result.boundary.fpscr & 1, expected_ioc)
                if label == "negative_zero":
                    self.assertEqual(
                        int.from_bytes(result.vector_image[64:72], "little"),
                        0x8000_0000_0000_0000,
                    )

        status_bits = (1 << 0, 1 << 1, 1 << 2, 1 << 3, 1 << 4, 1 << 7)
        for bit in status_bits:
            with self.subTest(sticky=bit, operation="exact"):
                exact = run_binary(
                    "vadd.f32", "084a37ee", "c42a371e",
                    0x3F80_0000, 0x3F80_0000, fpscr=bit,
                )
                self.assertEqual(exact.boundary.fpscr & bit, bit)
            with self.subTest(sticky=bit, operation="exceptional"):
                exceptional = run_binary(
                    "vdiv.f32", "084a87ee", "c41a371e",
                    0x3F80_0000, 0, fpscr=bit,
                )
                self.assertEqual(
                    exceptional.boundary.fpscr & (bit | (1 << 1)),
                    bit | (1 << 1),
                )

        control_mask = 0b111 << 24
        exact_controls = run_binary(
            "vadd.f32", "084a37ee", "c42a371e",
            0x3F80_0000, 0x3F80_0000, fpscr=control_mask,
        )
        self.assertEqual(exact_controls.boundary.fpscr & control_mask, control_mask)
        default_nan = run_binary(
            "vadd.f32", "084a37ee", "c42a371e",
            0x7FC1_2345, 0x3F80_0000, fpscr=1 << 25,
        )
        self.assertEqual(
            int.from_bytes(default_nan.vector_image[32:36], "little"),
            0x7FC0_0000,
        )
        separated = run_binary(
            "vadd.f32", "084a37ee", "c42a371e",
            0x3F80_0000, 0x3F80_0000,
            fpscr=0x5000_0000,
            cpsr=0xA000_0010,
        )
        self.assertEqual(separated.boundary.cpsr & 0xF000_0000, 0xA000_0000)
        self.assertEqual(separated.boundary.fpscr & 0xF000_0000, 0x5000_0000)
        f64 = run_binary(
            "vadd.f64", "0c8b3aee", "c42a771e",
            0x3FF8_0000_0000_0000,
            0xBFE0_0000_0000_0000,
        )
        self.assertEqual(
            int.from_bytes(f64.vector_image[64:72], "little"),
            0x3FF0_0000_0000_0000,
        )

    def test_fpscr_rounding_modes_apply_to_arithmetic_and_conversion(self) -> None:
        add_effect = {
            "side": "arm32_source",
            "mnemonic": "vadd.f32",
            "register_reads": ["s14", "s16"],
            "register_writes": ["s8"],
            "operands": [
                {"type": "register", "name": "s8"},
                {"type": "register", "name": "s14"},
                {"type": "register", "name": "s16"},
            ],
        }
        conversion_effect = {
            "side": "arm32_source",
            "mnemonic": "vcvt.f32.s32",
            "register_reads": ["s14"],
            "register_writes": ["s8"],
            "operands": [
                {"type": "register", "name": "s8"},
                {"type": "register", "name": "s14"},
            ],
        }
        expected_add = (
            0x3F80_0000,
            0x3F80_0001,
            0x3F80_0000,
            0x3F80_0000,
        )
        expected_conversion = (
            0x4F00_0000,
            0x4F00_0000,
            0x4EFF_FFFF,
            0x4EFF_FFFF,
        )
        for mode in range(4):
            with self.subTest(rounding_mode=mode, operation="arithmetic"):
                vector = bytearray(256)
                vector[56:60] = (0x3F80_0000).to_bytes(4, "little")
                vector[64:68] = (0x3380_0000).to_bytes(4, "little")
                source, cache = _run_synthetic_fp_unit(self,
                    source_code=bytes.fromhex("084a37ee1eff2fe1"),
                    cache_code=bytes.fromhex("c42a371ec0035fd6"),
                    effects=(add_effect,),
                    vector_image=bytes(vector),
                    fpscr=mode << 22,
                )
                self.assertEqual(source.boundary, cache.boundary)
                self.assertEqual(source.vector_image, cache.vector_image)
                self.assertEqual(
                    int.from_bytes(source.vector_image[32:36], "little"),
                    expected_add[mode],
                )
            with self.subTest(rounding_mode=mode, operation="conversion"):
                vector = bytearray(256)
                vector[56:60] = (0x7FFF_FFFF).to_bytes(4, "little")
                source, cache = _run_synthetic_fp_unit(self,
                    source_code=bytes.fromhex("c74ab8ee1eff2fe1"),
                    cache_code=bytes.fromhex("c4da215ec0035fd6"),
                    effects=(conversion_effect,),
                    vector_image=bytes(vector),
                    fpscr=mode << 22,
                )
                self.assertEqual(source.boundary, cache.boundary)
                self.assertEqual(source.vector_image, cache.vector_image)
                self.assertEqual(
                    int.from_bytes(source.vector_image[32:36], "little"),
                    expected_conversion[mode],
                )
                self.assertTrue(source.boundary.fpscr & (1 << 4))

    def test_source_fp_compare_transfer_tracks_final_cpsr_writer(self) -> None:
        compare = {
            "side": "arm32_source",
            "mnemonic": "vcmpe.f32",
            "register_writes": ["fpscr_nzcv"],
            "operands": [],
        }
        transfer = {
            "side": "arm32_source",
            "mnemonic": "vmrs",
            "register_reads": ["fpscr_nzcv"],
            "register_writes": ["cpsr"],
            "operands": [
                {"type": "register", "name": "apsr_nzcv"},
                {"type": "register", "name": "fpscr"},
            ],
        }
        self.assertEqual(
            _source_fp_compare_transfer_index((compare, transfer)), 0
        )
        neutral = {
            "side": "arm32_source",
            "mnemonic": "mov",
            "register_writes": ["r0"],
        }
        self.assertIsNone(
            _source_fp_compare_transfer_index((compare, neutral, transfer))
        )
        self.assertIsNone(_source_fp_compare_transfer_index((compare,)))
        self.assertIsNone(
            _source_fp_compare_transfer_index(
                (
                    compare,
                    transfer,
                    {
                        "side": "arm32_source",
                        "mnemonic": "cmp",
                        "register_writes": ["cpsr"],
                        "operands": [],
                    },
                )
            )
        )
        fpscr_clobber = {
            "side": "arm32_source",
            "mnemonic": "vmsr",
            "register_reads": ["r0"],
            "register_writes": ["fpscr_nzcv"],
            "operands": [
                {"type": "register", "name": "fpscr"},
                {"type": "register", "name": "r0"},
            ],
        }
        self.assertIsNone(
            source_fp_compare_transfer_plan(
                (compare, fpscr_clobber, transfer)
            )
        )
        imprecise_transfer = {
            **transfer,
            "register_reads": [],
            "operands": [{"type": "register", "name": "fpscr"}],
        }
        self.assertIsNone(
            source_fp_compare_transfer_plan((compare, imprecise_transfer))
        )

        adjacent_manifest = mproj_semantic_repair_manifest(
            SimpleNamespace(
                unit_id="1" * 64,
                normalized_effects=(compare, transfer),
            )
        )
        self.assertEqual(
            adjacent_manifest["fp_flag_ownership_version"],
            MPROJ_FP_FLAG_OWNERSHIP_VERSION,
        )
        self.assertIn(
            "adjacent_vcmp_vmrs_transfer",
            adjacent_manifest["semantic_features"],
        )
        clobbered_manifest = mproj_semantic_repair_manifest(
            SimpleNamespace(
                unit_id="2" * 64,
                normalized_effects=(compare, fpscr_clobber, transfer),
            )
        )
        self.assertNotIn(
            "source_vmrs_ownership",
            clobbered_manifest.get("semantic_features", ()),
        )

        import capstone

        decoder = capstone.Cs(
            capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN
        )
        decoder.detail = True

        def decoded(code: bytes) -> dict[int, object]:
            return {item.address: item for item in decoder.disasm(code, 4)}

        exact_plan = source_fp_compare_transfer_plan((compare, transfer))
        self.assertIsNotNone(exact_plan)
        shape_unit = SimpleNamespace(
            cache_start=4,
            cache_end=8,
            normalized_effects=(compare, transfer),
        )
        _validate_fp_transfer_cache_shape(
            shape_unit,
            decoded(bytes.fromhex("1020211e")),  # fcmpe s0,s1
            exact_plan,
        )
        with self.assertRaisesRegex(
            MprojCacheError, "compare signaling or precision differs"
        ):
            _validate_fp_transfer_cache_shape(
                shape_unit,
                decoded(bytes.fromhex("0020211e")),  # fcmp s0,s1
                exact_plan,
            )

    def test_pathwise_fp_compare_transfer_uses_last_executed_pair(self) -> None:
        compare = {
            "side": "arm32_source",
            "mnemonic": "vcmpe.f32",
            "register_writes": ["fpscr_nzcv"],
        }
        transfer = {
            "side": "arm32_source",
            "mnemonic": "vmrs",
            "register_reads": ["fpscr_nzcv"],
            "register_writes": ["cpsr"],
            "operands": [
                {"type": "register", "name": "apsr_nzcv"},
                {"type": "register", "name": "fpscr"},
            ],
        }
        branch = {
            "side": "arm32_source",
            "mnemonic": "ble",
            "control_flow": {"kind": "conditional_direct_branch"},
        }
        plan = source_fp_compare_transfer_plan(
            (compare, transfer, branch, compare, transfer)
        )
        self.assertIsNotNone(plan)
        assert plan is not None
        self.assertEqual(plan.selection, "last_executed")
        self.assertEqual(plan.source_compare_count, 2)
        self.assertIsNone(plan.source_compare_ordinal)
        self.assertIsNone(
            source_fp_compare_transfer_plan(
                (compare, transfer, branch, compare, transfer, {
                    "side": "arm32_source",
                    "mnemonic": "ands",
                    "register_writes": ["cpsr"],
                })
            )
        )
        self.assertIsNone(
            _source_fp_compare_transfer_index(
                (
                    compare,
                    transfer,
                    compare,
                    transfer,
                )
            )
        )

    def test_vmrs_owned_fp_flags_remain_live_for_cache_branch(self) -> None:
        compare = {
            "side": "arm32_source",
            "mnemonic": "vcmpe.f32",
            "register_writes": ["fpscr_nzcv"],
            "operands": [
                {"type": "register", "name": "s0"},
                {"type": "immediate", "value": 0},
            ],
        }
        transfer = {
            "side": "arm32_source",
            "mnemonic": "vmrs",
            "register_reads": ["fpscr_nzcv"],
            "register_writes": ["cpsr"],
            "operands": [
                {"type": "register", "name": "apsr_nzcv"},
                {"type": "register", "name": "fpscr"},
            ],
        }
        plan = source_fp_compare_transfer_plan((compare, transfer))
        self.assertIsNotNone(plan)
        self.assertEqual(
            _cache_nzcv_after_fp_shadow_write(
                plan, guest_nzcv=0x4000_0000, fp_nzcv=0x8000_0000
            ),
            0x8000_0000,
        )
        self.assertEqual(
            _cache_nzcv_after_fp_shadow_write(
                None, guest_nzcv=0x4000_0000, fp_nzcv=0x8000_0000
            ),
            0x4000_0000,
        )
        self.assertIsNone(
            _source_fp_compare_transfer_index(
                (
                    compare,
                    transfer,
                    {
                        "side": "arm32_source",
                        "mnemonic": "ands",
                        "register_writes": ["r0"],
                        "operands": [],
                    },
                )
            )
        )

    def test_state_obligations_separate_guest_and_cache_temporary_nzcv(self) -> None:
        fp_effects = (
            {
                "side": "arm32_source",
                "mnemonic": "vcmpe.f64",
                "register_reads": ("d0", "d1"),
                "register_writes": ("fpscr",),
            },
            {
                "side": "aarch64_cache",
                "register_reads": ("d0", "d1"),
                "register_writes": ("nzcv", "x21"),
                "flags": {"reads_nzcv": True, "writes_nzcv": True},
            },
        )
        fp_obligations = _relevant_state_obligations(fp_effects)
        fp_classes = set(fp_obligations[0]["relevance_classes"])
        fp_families = {item["recipe_family"] for item in fp_obligations}
        integer_effects = (
            {
                "side": "arm32_source",
                "mnemonic": "cmp",
                "register_reads": ("r0", "r1"),
                "register_writes": ("cpsr",),
            },
            fp_effects[1],
        )
        integer_classes = set(
            _relevant_state_obligations(integer_effects)[0]["relevance_classes"]
        )

        self.assertIn("cache_temporary_nzcv_noninterference", fp_classes)
        self.assertIn("fpscr_control_status_nzcv_live", fp_classes)
        self.assertNotIn("guest_cpsr_nzcv_live", fp_classes)
        self.assertTrue({"nzcv:0", "nzcv:f"} <= fp_families)
        self.assertIn("guest_cpsr_nzcv_live", integer_classes)
        self.assertNotIn("cache_temporary_nzcv_noninterference", integer_classes)

    def test_cache_fp_compare_publishes_fpscr_without_leaking_cpsr(self) -> None:
        # fcmp d0, d0; nop; mrs x21, nzcv; ret.  The neutral instruction
        # represents real compare consumers/materialization between the
        # temporary PSTATE write and publication to the FPSCR shadow.
        cache_code = bytes.fromhex("0020601e1f2003d515423bd5c0035fd6")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "fp-compare.o"
            cache_path = root / "fp-compare.mproj"
            write_arm_elf(source, text=bytes.fromhex("1eff2fe1"))
            _write_portable_cache(cache_path, source, native_code=cache_code)
            cache = parse_mproj_cache(cache_path)
            raw = bytearray(48)
            raw[32:36] = (1).to_bytes(4, "little")
            cache = replace(
                cache,
                fragments=(replace(cache.fragments[0], code=cache_code),),
                binding_profiles=(MprojBindingProfile(bytes(raw)),),
            )
            runner = MprojUnicornBoundaryRunner(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
            )
            key = MprojDispatchKey(0, MprojIsaState.ARM, 0)
            base = _concrete_state(key, r0=0, guest_lr=0x2000)
            initial_cpsr = 0xA000_0010
            state = replace(
                base,
                boundary=replace(base.boundary, cpsr=initial_cpsr),
            )
            run = runner.run_cache(
                target=runner.dispatcher.require(key),
                state=state,
            )

        self.assertEqual(run.final_state.boundary.cpsr, initial_cpsr)
        self.assertEqual(
            run.final_state.boundary.fpscr & 0xF000_0000,
            0x6000_0000,
        )
        self.assertEqual(
            [item["kind"] for item in run.boundary_projection.flag_provenance],
            ["fp_compare", "nzcv_read_x21", "cache_fp_nzcv_restored"],
        )

    def test_folded_single_fp_compare_transfers_to_fpscr_and_guest_cpsr(self) -> None:
        # fcmp d0,d0; nop; ret.  There is no materialized x21 publication or
        # PSTATE restore: the unit's exact source effects prove that VMRS made
        # this one compare the final guest CPSR writer.
        cache_code = bytes.fromhex("1020601e1f2003d5c0035fd6")
        effects = (
            {
                "side": "arm32_source",
                "mnemonic": "vcmpe.f64",
                "register_reads": ["d0"],
                "register_writes": ["fpscr_nzcv"],
                "operands": [
                    {"type": "register", "name": "d0"},
                    {"type": "register", "name": "d0"},
                ],
            },
            {
                "side": "arm32_source",
                "mnemonic": "vmrs",
                "register_reads": ["fpscr_nzcv"],
                "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "apsr_nzcv"},
                    {"type": "register", "name": "fpscr"},
                ],
            },
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "folded-fp-compare.o"
            cache_path = root / "folded-fp-compare.mproj"
            write_arm_elf(source, text=bytes.fromhex("1eff2fe1"))
            _write_portable_cache(cache_path, source, native_code=cache_code)
            cache = parse_mproj_cache(cache_path)
            raw = bytearray(48)
            raw[32:36] = (1).to_bytes(4, "little")
            cache = replace(
                cache,
                fragments=(replace(cache.fragments[0], code=cache_code),),
                binding_profiles=(MprojBindingProfile(bytes(raw)),),
            )
            runner = MprojUnicornBoundaryRunner(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
            )
            unit = _verification_unit(
                source_pc=0,
                cache_start=4,
                exit_pc=4,
                cache_sha256=cache.sha256,
                source_sha256=runner.source_sha256,
                cache_size=8,
                cache_exit_offset=12,
                normalized_effects=effects,
            )
            key = MprojDispatchKey(0, MprojIsaState.ARM, 0)
            base = _concrete_state(key, r0=0, guest_lr=4)
            state = replace(
                base,
                boundary=replace(base.boundary, cpsr=0xA000_0010),
            )
            run = runner.run_cache(
                target=runner.dispatcher.require(key),
                state=state,
                paired_exit_automaton=MprojPairedExitAutomaton(unit),
            )

        self.assertEqual(run.final_state.boundary.cpsr, 0x6000_0010)
        self.assertEqual(
            run.final_state.boundary.fpscr & 0xF000_0000,
            0x6000_0000,
        )
        self.assertEqual(
            [item["kind"] for item in run.boundary_projection.flag_provenance],
            [
                "fp_compare",
                "cache_temporary_fp_compare",
                "cache_executed_guest_nzcv_projection",
            ],
        )

    def test_final_vmrs_transfer_wins_over_earlier_integer_flag_repair(self) -> None:
        # cmp w0,#0; fcmp d0,d0; nop; ret.  The source's final VMRS owns
        # boundary NZCV even though an earlier integer writer used a sidecar.
        cache_code = bytes.fromhex(
            "1f0000711020601e1f2003d5c0035fd6"
        )
        effects = (
            {
                "side": "arm32_source",
                "guest_pc": "0x0",
                "isa_state": "arm",
                "size": 4,
                "effect_id": "1" * 64,
                "mnemonic": "cmp",
                "register_reads": ["r0"],
                "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r0"},
                    {"type": "immediate", "value": 0},
                ],
            },
            {
                "side": "arm32_source",
                "guest_pc": "0x4",
                "isa_state": "arm",
                "size": 4,
                "mnemonic": "vcmpe.f64",
                "register_reads": ["d0"],
                "register_writes": ["fpscr_nzcv"],
                "operands": [
                    {"type": "register", "name": "d0"},
                    {"type": "register", "name": "d0"},
                ],
            },
            {
                "side": "arm32_source",
                "guest_pc": "0x8",
                "isa_state": "arm",
                "size": 4,
                "mnemonic": "vmrs",
                "register_reads": ["fpscr_nzcv"],
                "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "apsr_nzcv"},
                    {"type": "register", "name": "fpscr"},
                ],
            },
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "integer-then-fp.o"
            cache_path = root / "integer-then-fp.mproj"
            write_arm_elf(source, text=bytes.fromhex("1eff2fe1"))
            _write_portable_cache(cache_path, source, native_code=cache_code)
            cache = parse_mproj_cache(cache_path)
            raw = bytearray(48)
            raw[32:36] = (1).to_bytes(4, "little")
            cache = replace(
                cache,
                fragments=(replace(cache.fragments[0], code=cache_code),),
                binding_profiles=(MprojBindingProfile(bytes(raw)),),
            )
            runner = MprojUnicornBoundaryRunner(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
            )
            unit = _verification_unit(
                source_pc=0,
                cache_start=4,
                exit_pc=4,
                cache_sha256=cache.sha256,
                source_sha256=runner.source_sha256,
                cache_size=12,
                cache_exit_offset=16,
                normalized_effects=effects,
            )
            key = MprojDispatchKey(0, MprojIsaState.ARM, 0)
            state = _concrete_state(key, r0=1, guest_lr=4)
            run = runner.run_cache(
                target=runner.dispatcher.require(key),
                state=state,
                paired_exit_automaton=MprojPairedExitAutomaton(unit),
            )

        self.assertEqual(run.final_state.boundary.cpsr, 0x6000_0010)
        provenance = tuple(
            item["kind"] for item in run.boundary_projection.flag_provenance
        )
        self.assertIn("arm32_integer_flag_step_executable_repair", provenance)
        self.assertEqual(provenance[-1], "cache_executed_guest_nzcv_projection")
        self.assertNotIn(
            "cache_executed_arm32_integer_nzcv_projection", provenance
        )

    def test_vcmpe_vmrs_nan_unordered_and_cumulative_status_match(self) -> None:
        # ARM: vcmpe.f32 s0,s1; vmrs APSR_nzcv,FPSCR; bx lr.
        source_code = bytes.fromhex("e00ab4ee10faf1ee1eff2fe1")
        # AArch64: fcmpe s0,s1; ret.  VMRS is folded into the unit contract.
        cache_code = bytes.fromhex("1020211ec0035fd6")
        effects = (
            {
                "side": "arm32_source",
                "mnemonic": "vcmpe.f32",
                "register_reads": ["s0", "s1"],
                "register_writes": ["fpscr_nzcv"],
                "operands": [
                    {"type": "register", "name": "s0"},
                    {"type": "register", "name": "s1"},
                ],
            },
            {
                "side": "arm32_source",
                "mnemonic": "vmrs",
                "register_reads": ["fpscr_nzcv"],
                "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "apsr_nzcv"},
                    {"type": "register", "name": "fpscr"},
                ],
            },
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "nan-compare.o"
            cache_path = root / "nan-compare.mproj"
            write_arm_elf(source, text=source_code)
            _write_portable_cache(cache_path, source, native_code=cache_code)
            cache = parse_mproj_cache(cache_path)
            raw = bytearray(48)
            raw[0] = 0x20  # host s0 owns guest s0
            raw[1] = 0x21  # host s1 owns guest s1
            raw[32:36] = (1).to_bytes(4, "little")
            cache = replace(
                cache,
                fragments=(replace(cache.fragments[0], code=cache_code),),
                binding_profiles=(MprojBindingProfile(bytes(raw)),),
            )
            runner = MprojUnicornBoundaryRunner(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
            )
            unit = _verification_unit(
                source_pc=0,
                cache_start=4,
                exit_pc=12,
                cache_sha256=cache.sha256,
                source_sha256=runner.source_sha256,
                cache_size=4,
                cache_exit_offset=8,
                normalized_effects=effects,
            )
            automaton = MprojPairedExitAutomaton(unit)
            key = MprojDispatchKey(0, MprojIsaState.ARM, 0)
            cases = (
                ("finite_equal", 0x3F80_0000, 0x3F80_0000, 0, 0x6000_0000, 0),
                ("quiet_nan", 0x7FC0_0000, 0x3F80_0000, 0, 0x3000_0000, 1),
                ("signaling_nan", 0x7F80_0001, 0x3F80_0000, 0, 0x3000_0000, 1),
                ("sticky_ioc", 0x3F80_0000, 0x3F80_0000, 1, 0x6000_0000, 1),
            )
            runs = []
            for name, left, right, initial_ioc, expected_nzcv, expected_ioc in cases:
                vector = bytearray(256)
                vector[0:4] = left.to_bytes(4, "little")
                vector[4:8] = right.to_bytes(4, "little")
                base = _concrete_state(key, r0=0, guest_lr=12)
                state = replace(
                    base,
                    boundary=replace(
                        base.boundary,
                        fpscr=initial_ioc,
                        vector_registers_sha256=hashlib.sha256(vector).hexdigest(),
                    ),
                    vector_image=bytes(vector),
                )
                source_run = runner.run_arm(
                    target=runner.dispatcher.require(key),
                    state=state,
                    paired_exit_automaton=automaton,
                )
                cache_run = runner.run_cache(
                    target=runner.dispatcher.require(key),
                    state=state,
                    paired_exit_automaton=automaton,
                )
                runs.append(
                    (
                        name,
                        source_run.final_state.boundary,
                        cache_run.final_state.boundary,
                        expected_nzcv,
                        expected_ioc,
                    )
                )

        for name, source_boundary, cache_boundary, expected_nzcv, expected_ioc in runs:
            with self.subTest(name=name):
                self.assertEqual(source_boundary, cache_boundary)
                self.assertEqual(source_boundary.cpsr & 0xF000_0000, expected_nzcv)
                self.assertEqual(source_boundary.fpscr & 0xF000_0000, expected_nzcv)
                self.assertEqual(source_boundary.fpscr & 1, expected_ioc)

    def test_vfp_rounding_denormal_and_default_nan_match_fpcr_fpsr(self) -> None:
        # ARM: vadd.f32 s0,s0,s1; bx lr. AArch64: fadd s0,s0,s1; ret.
        source_code = bytes.fromhex("200a30ee1eff2fe1")
        cache_code = bytes.fromhex("0028211ec0035fd6")
        effects = (
            {
                "side": "arm32_source",
                "mnemonic": "vadd.f32",
                "register_reads": ["s0", "s1"],
                "register_writes": ["s0"],
                "operands": [
                    {"type": "register", "name": "s0"},
                    {"type": "register", "name": "s0"},
                    {"type": "register", "name": "s1"},
                ],
            },
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "fp-controls.o"
            cache_path = root / "fp-controls.mproj"
            write_arm_elf(source, text=source_code)
            _write_portable_cache(cache_path, source, native_code=cache_code)
            cache = parse_mproj_cache(cache_path)
            raw = bytearray(48)
            raw[0] = 0xA0  # dirty host s0 owns guest s0
            raw[1] = 0x21  # clean host s1 owns guest s1
            raw[32:36] = (1).to_bytes(4, "little")
            cache = replace(
                cache,
                fragments=(replace(cache.fragments[0], code=cache_code),),
                binding_profiles=(MprojBindingProfile(bytes(raw)),),
            )
            runner = MprojUnicornBoundaryRunner(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
            )
            unit = _verification_unit(
                source_pc=0,
                cache_start=4,
                exit_pc=8,
                cache_sha256=cache.sha256,
                source_sha256=runner.source_sha256,
                cache_size=4,
                cache_exit_offset=8,
                normalized_effects=effects,
            )
            automaton = MprojPairedExitAutomaton(unit)
            key = MprojDispatchKey(0, MprojIsaState.ARM, 0)
            cases = (
                ("nearest", 0, 0x3F80_0000, 0x3380_0000, 0x3F80_0000),
                ("plus_inf", 1 << 22, 0x3F80_0000, 0x3380_0000, 0x3F80_0001),
                ("minus_inf", 2 << 22, 0x3F80_0000, 0x3380_0000, 0x3F80_0000),
                ("toward_zero", 3 << 22, 0x3F80_0000, 0x3380_0000, 0x3F80_0000),
                ("default_nan", 1 << 25, 0x7FC1_2345, 0x3F80_0000, 0x7FC0_0000),
                ("flush_to_zero", 1 << 24, 0x0000_0001, 0, 0),
                ("preserve_denormal", 0, 0x0000_0001, 0, 0x0000_0001),
            )
            runs = []
            for name, fpscr, left, right, expected in cases:
                vector = bytearray(256)
                vector[0:4] = left.to_bytes(4, "little")
                vector[4:8] = right.to_bytes(4, "little")
                base = _concrete_state(key, r0=0, guest_lr=8)
                state = replace(
                    base,
                    boundary=replace(
                        base.boundary,
                        fpscr=fpscr,
                        vector_registers_sha256=hashlib.sha256(vector).hexdigest(),
                    ),
                    vector_image=bytes(vector),
                )
                source_run = runner.run_arm(
                    target=runner.dispatcher.require(key),
                    state=state,
                    paired_exit_automaton=automaton,
                )
                cache_run = runner.run_cache(
                    target=runner.dispatcher.require(key),
                    state=state,
                    paired_exit_automaton=automaton,
                )
                runs.append((name, source_run.final_state, cache_run.final_state, expected))

        for name, source_state, cache_state, expected in runs:
            with self.subTest(name=name):
                self.assertEqual(source_state.boundary, cache_state.boundary)
                self.assertEqual(source_state.vector_image, cache_state.vector_image)
                self.assertEqual(
                    int.from_bytes(source_state.vector_image[0:4], "little"),
                    expected,
                )
                if name in {"nearest", "plus_inf", "minus_inf", "toward_zero"}:
                    self.assertTrue(source_state.boundary.fpscr & (1 << 4))
                if name == "flush_to_zero":
                    self.assertTrue(source_state.boundary.fpscr & (1 << 7))

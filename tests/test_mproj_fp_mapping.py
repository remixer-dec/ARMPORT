from __future__ import annotations

import unittest
from types import SimpleNamespace

from armport.io import stable_digest
from armport.mproj_bridge import MprojCacheError
from armport.mproj_execution_vectors import _materialize_cache_unit_vector_live_ins
from armport.mproj_fp_semantics import (
    MPROJ_FP_EXTENDED_PRECISIONS_VERSION,
    MPROJ_FP_F64_ACCUMULATES_VERSION,
    MPROJ_FP_ORDERED_ACCUMULATES_VERSION,
    MPROJ_FP_SEMANTICS_VERSION,
    mproj_fp_semantics_version,
    normalize_mproj_fp_mnemonic,
)
from armport.mproj_memory_events import predicated_memory_outcomes
from armport.mproj_runtime_contracts import MprojImmutableLiteralContract
from armport.mproj_unit_prioritization import (
    admit_mproj_fp_semantics_units,
    admit_mproj_pathwise_fp_transfer_units,
    admit_mproj_single_fp_transfer_units,
    prioritize_mproj_verification_units,
)
from armport.mproj_verification_ir import MprojCutpointKind
from armport.mproj_emulator import GUEST_DATA_BASE
from .mproj_support.execution import _run_synthetic_fp_unit
from .mproj_support.units import _verification_unit


class MprojFpMappingTests(unittest.TestCase):
    def test_single_fp_transfer_admission_plan_is_identity_bound(self) -> None:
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
        cache = {"side": "aarch64_cache"}
        admitted = _verification_unit(
            source_pc=0x1000,
            cache_start=0,
            exit_pc=0x1004,
            normalized_effects=(compare, transfer, cache),
            pairing_method="paired_cfg_identity_effect_and_endpoint_contracts_v2",
        )
        branched = _verification_unit(
            source_pc=0x2000,
            cache_start=4,
            exit_pc=0x2004,
            owner_fragment_index=1,
            owner_record_id="1" * 64,
            normalized_effects=(
                compare,
                transfer,
                {
                    "side": "arm32_source",
                    "control_flow": {"kind": "conditional_direct_branch"},
                },
                cache,
            ),
            pairing_method="paired_cfg_identity_effect_and_endpoint_contracts_v2",
        )
        units = (branched, admitted)
        candidate = prioritize_mproj_verification_units(units=units)
        plan = admit_mproj_single_fp_transfer_units(
            units=units,
            candidate_priority_plan=candidate,
        )
        self.assertEqual(plan["selected_units"], 1)
        self.assertEqual(plan["selections"][0]["unit_id"], admitted.unit_id)
        self.assertEqual(plan["policy"]["minimum_promotion_percent"], 97)
        self.assertEqual(
            plan["rejection_counts"], {"conditional_direct_branch": 1}
        )
        stale = {**candidate, "selected_units": 99}
        with self.assertRaisesRegex(MprojCacheError, "identity is stale"):
            admit_mproj_single_fp_transfer_units(
                units=units,
                candidate_priority_plan=stale,
            )

    def test_pathwise_fp_transfer_admission_is_predeclared(self) -> None:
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
        unit = _verification_unit(
            source_pc=0x1000,
            cache_start=0,
            exit_pc=0x1004,
            normalized_effects=(
                compare, transfer, branch, compare, transfer,
                {"side": "aarch64_cache"},
            ),
            pairing_method="paired_cfg_identity_effect_and_endpoint_contracts_v2",
        )
        candidate = prioritize_mproj_verification_units(units=(unit,))
        plan = admit_mproj_pathwise_fp_transfer_units(
            units=(unit,), candidate_priority_plan=candidate
        )
        self.assertEqual(plan["selected_units"], 1)
        self.assertEqual(
            plan["selections"][0]["transfer_selection"], "last_executed"
        )
        self.assertEqual(plan["policy"]["minimum_promotion_percent"], 97)

    def test_fp_semantics_admission_normalizes_the_observed_opcode_table(self) -> None:
        observed = (
            "vadd.f32", "vadd.f64", "vsub.f32", "vsub.f64",
            "vmul.f32", "vmul.f64", "vnmul.f32", "vdiv.f32",
            "vdiv.f64", "vabs.f32", "vneg.f32", "vsqrt.f64",
            "vmla.f32", "vmls.f32", "vnmla.f32", "vnmls.f32",
            "vcmp.f32", "vcmpe.f32", "vmrs", "vcvt.f32.f64",
            "vcvt.f64.f32", "vcvt.f32.s32", "vcvt.f32.u32",
            "vcvt.f64.s32", "vcvt.s32.f32", "vcvt.s32.f64",
            "vcvt.u32.f32", "vcvt.u32.f64", "vmov", "vmov.f32",
            "vmov.f64", "vmov.i32", "vmov.32", "vdup.32", "vldr",
            "vstr", "vld1.8", "vld1.32", "vld1.64", "vst1.8",
            "vst1.32", "vst1.64",
        )
        conditions = ("eq", "ne", "hs", "lo", "mi", "pl", "hi", "ls",
                      "ge", "lt", "gt", "le")

        def conditioned(mnemonic: str, condition: str) -> str:
            stem, separator, suffix = mnemonic.partition(".")
            return f"{stem}{condition}{separator}{suffix}"

        effects = []
        for mnemonic in observed:
            for condition in (None, *conditions):
                rendered = mnemonic if condition is None else conditioned(
                    mnemonic, condition
                )
                base, parsed_condition, type_suffix = (
                    normalize_mproj_fp_mnemonic(rendered)
                )
                self.assertEqual(parsed_condition, condition, rendered)
                self.assertEqual(base, mnemonic.partition(".")[0], rendered)
                self.assertEqual(
                    type_suffix, mnemonic.partition(".")[2] or None, rendered
                )
                effect = {"side": "arm32_source", "mnemonic": rendered}
                if base == "vmrs":
                    effect.update({
                        "register_reads": ["fpscr_nzcv"],
                        "register_writes": ["cpsr"],
                        "operands": [
                            {"type": "register", "name": "apsr_nzcv"},
                            {"type": "register", "name": "fpscr"},
                        ],
                    })
                effects.append(effect)
        unit = _verification_unit(
            source_pc=0x3000,
            cache_start=0,
            exit_pc=0x3004,
            normalized_effects=tuple(effects),
        )
        candidate = prioritize_mproj_verification_units(units=(unit,))
        plan = admit_mproj_fp_semantics_units(
            units=(unit,), candidate_priority_plan=candidate
        )
        # Mnemonic normalization is not executable-shape admission. These
        # synthetic effects have no operand or lowering contracts.
        self.assertEqual(plan["selected_units"], 0)

    def test_fp_semantics_admission_rejects_near_misses_and_futures(self) -> None:
        vmrs = {
            "side": "arm32_source",
            "mnemonic": "vmrs",
            "register_reads": ["fpscr"],
            "register_writes": ["r0"],
            "operands": [
                {"type": "register", "name": "r0"},
                {"type": "register", "name": "fpscr"},
            ],
        }
        cases = (
            ("vfoo.f32", False),
            ("vadd.f16", False),
            ("vcvt.f64.u64", False),
            (vmrs, False),
            ("vadd.f32", True),
        )
        units = tuple(
            _verification_unit(
                source_pc=0x4000 + ordinal * 0x10,
                cache_start=ordinal * 4,
                exit_pc=0x4004 + ordinal * 0x10,
                owner_fragment_index=ordinal,
                owner_record_id=f"{ordinal + 1:x}" * 64,
                normalized_effects=(
                    item if isinstance(item, dict) else {
                        "side": "arm32_source", "mnemonic": item
                    },
                ),
                exit_kind=(
                    MprojCutpointKind.FUTURE_ENTRY
                    if future else MprojCutpointKind.FRAGMENT_EXIT
                ),
            )
            for ordinal, (item, future) in enumerate(cases)
        )
        candidate = prioritize_mproj_verification_units(units=units)
        plan = admit_mproj_fp_semantics_units(
            units=units, candidate_priority_plan=candidate
        )
        self.assertEqual(plan["selected_units"], 0)
        self.assertEqual(
            plan["rejection_counts"],
            {"future_exit": 1, "unsupported_vfp_neon_opcode": 4},
        )

    def test_neon_structure_mapping_uses_exact_host_byte_slices(self) -> None:
        import capstone

        decoder = capstone.Cs(
            capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN
        )
        decoder.detail = True

        class Engine:
            def __init__(self) -> None:
                self.registers = {}

            def reg_read(self, register: int) -> int:
                return self.registers.get(register, 0)

            def reg_write(self, register: int, value: int) -> None:
                self.registers[register] = value

            def mem_write(self, address: int, value: bytes) -> None:
                raise AssertionError((address, value))

        vector = bytes(range(256))
        cases = (
            ("vld1.64", ("d16",), bytes.fromhex("107c400c")),
            ("vld1.64", ("d16", "d17"), bytes.fromhex("107c404c")),
            ("vst1.64", ("d16",), bytes.fromhex("107c000c")),
            ("vst1.64", ("d16", "d17"), bytes.fromhex("107c004c")),
        )
        for mnemonic, registers, code in cases:
            with self.subTest(mnemonic=mnemonic, registers=registers):
                effect = {
                    "side": "arm32_source",
                    "mnemonic": mnemonic,
                    "register_reads": (
                        list(registers) if mnemonic == "vst1.64" else []
                    ),
                    "register_writes": (
                        list(registers) if mnemonic == "vld1.64" else []
                    ),
                    "operands": [
                        *(
                            {"type": "register", "name": register}
                            for register in registers
                        ),
                        {"type": "memory", "base": "r0"},
                    ],
                }
                decoded = {
                    instruction.address: instruction
                    for instruction in decoder.disasm(code, 0)
                }
                mappings = _materialize_cache_unit_vector_live_ins(
                    engine=Engine(),
                    unit=SimpleNamespace(
                        cache_start=0,
                        cache_end=4,
                        normalized_effects=(effect,),
                    ),
                    decoded=decoded,
                    vector_image=vector,
                )
                self.assertEqual(set(mappings), set(registers))
                self.assertEqual(
                    [mappings[name].host_register for name in registers],
                    [16] * len(registers),
                )
                self.assertEqual(
                    [mappings[name].byte_offset for name in registers],
                    [0, 8][:len(registers)],
                )
                self.assertEqual(
                    [mappings[name].width for name in registers],
                    [8] * len(registers),
                )

    def test_neon_structure_mapping_rejects_a_list_wider_than_host_view(self) -> None:
        import capstone

        decoder = capstone.Cs(
            capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN
        )
        decoder.detail = True
        decoded = {
            instruction.address: instruction
            for instruction in decoder.disasm(
                bytes.fromhex("107c404c"), 0  # ld1 {v16.2d}, [x0]
            )
        }
        registers = ("d16", "d17", "d18")
        effect = {
            "side": "arm32_source",
            "mnemonic": "vld1.64",
            "register_writes": list(registers),
            "operands": [
                *(
                    {"type": "register", "name": register}
                    for register in registers
                ),
                {"type": "memory", "base": "r0"},
            ],
        }
        engine = SimpleNamespace(
            reg_read=lambda register: 0,
            reg_write=lambda register, value: None,
            mem_write=lambda address, value: None,
        )
        with self.assertRaisesRegex(
            MprojCacheError, "structure slices overlap or exceed view"
        ):
            _materialize_cache_unit_vector_live_ins(
                engine=engine,
                unit=SimpleNamespace(
                    cache_start=0,
                    cache_end=4,
                    normalized_effects=(effect,),
                ),
                decoded=decoded,
                vector_image=bytes(256),
            )

        overlapping_effects = tuple(
            {
                "side": "arm32_source",
                "mnemonic": "vst1.64",
                "register_reads": [register],
                "operands": [
                    {"type": "register", "name": register},
                    {"type": "memory", "base": "r0"},
                ],
            }
            for register in ("d16", "d17")
        )
        overlapping_cache = {
            instruction.address: instruction
            for instruction in decoder.disasm(
                bytes.fromhex("107c000c107c000c"), 0
            )
        }
        with self.assertRaisesRegex(
            MprojCacheError, "structure slices overlap or exceed view"
        ):
            _materialize_cache_unit_vector_live_ins(
                engine=engine,
                unit=SimpleNamespace(
                    cache_start=0,
                    cache_end=8,
                    normalized_effects=overlapping_effects,
                ),
                decoded=overlapping_cache,
                vector_image=bytes(256),
            )

        with self.assertRaisesRegex(
            MprojCacheError, "structure register view is unsupported"
        ):
            _materialize_cache_unit_vector_live_ins(
                engine=engine,
                unit=SimpleNamespace(
                    cache_start=0,
                    cache_end=4,
                    normalized_effects=({
                        "side": "arm32_source",
                        "mnemonic": "vld1.64",
                        "register_writes": ["v16"],
                        "operands": [
                            {"type": "register", "name": "v16"},
                            {"type": "memory", "base": "r0"},
                        ],
                    },),
                ),
                decoded=decoded,
                vector_image=bytes(256),
            )

    def test_vmov_lane_requires_matching_earlier_packed_slice(self) -> None:
        import capstone

        decoder = capstone.Cs(
            capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN
        )
        decoder.detail = True
        load = {
            "side": "arm32_source",
            "mnemonic": "vld1.32",
            "register_reads": ["r3"],
            "register_writes": ["d18", "d19"],
            "operands": [
                {"type": "register", "name": "d18"},
                {"type": "register", "name": "d19"},
                {"type": "memory", "base": "r3"},
            ],
        }
        lane = {
            "side": "arm32_source",
            "mnemonic": "vmov.32",
            "register_reads": ["d19"],
            "register_writes": ["r0"],
            "operands": [
                {"type": "register", "name": "r0"},
                {"type": "register", "name": "d19"},
            ],
        }
        engine = SimpleNamespace(
            reg_read=lambda register: 0,
            reg_write=lambda register, value: None,
            mem_write=lambda address, value: None,
        )

        def decoded(code: bytes) -> dict[int, object]:
            return {
                instruction.address: instruction
                for instruction in decoder.disasm(code, 0)
            }

        mappings = _materialize_cache_unit_vector_live_ins(
            engine=engine,
            unit=SimpleNamespace(
                cache_start=0,
                cache_end=8,
                normalized_effects=(load, lane),
            ),
            # ld1 {v18.4s},[x3]; mov w0,v18.s[3]
            decoded=decoded(bytes.fromhex("7278404c403e1c0e")),
            vector_image=bytes(256),
        )
        self.assertEqual(mappings["d19"].byte_offset, 8)

        with self.assertRaisesRegex(
            MprojCacheError, "VMOV.32 lane provenance is missing"
        ):
            _materialize_cache_unit_vector_live_ins(
                engine=engine,
                unit=SimpleNamespace(
                    cache_start=0,
                    cache_end=4,
                    normalized_effects=(lane,),
                ),
                decoded=decoded(bytes.fromhex("403e1c0e")),
                vector_image=bytes(256),
            )
        with self.assertRaisesRegex(
            MprojCacheError, "VMOV.32 lane provenance is missing"
        ):
            _materialize_cache_unit_vector_live_ins(
                engine=engine,
                unit=SimpleNamespace(
                    cache_start=0,
                    cache_end=8,
                    normalized_effects=(load, lane),
                ),
                # The cache lane belongs to low d18, not source d19.
                decoded=decoded(bytes.fromhex("7278404c403e0c0e")),
                vector_image=bytes(256),
            )

    def test_expanded_accumulates_map_ssa_live_ins_and_reject_near_misses(
        self,
    ) -> None:
        import capstone
        from unicorn import arm64_const

        decoder = capstone.Cs(
            capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN
        )
        decoder.detail = True

        class Engine:
            def __init__(self) -> None:
                self.registers = {}

            def reg_read(self, register: int) -> int:
                return self.registers.get(register, 0)

            def reg_write(self, register: int, value: int) -> None:
                self.registers[register] = value

            def mem_write(self, address: int, value: bytes) -> None:
                raise AssertionError((address, value))

        sequences = {
            "vmla.f32": bytes.fromhex("c008271ec42a201e"),
            "vmls.f32": bytes.fromhex("c088271ec42a201e"),
            "vnmla.f32": bytes.fromhex("c042211ec188271e0428211e"),
            "vnmls.f32": bytes.fromhex("c042211ec108271e0428211e"),
        }
        vector = bytearray(256)
        for register, value in ((8, 0x11111111), (12, 0x22222222), (14, 0x33333333)):
            vector[register * 4:register * 4 + 4] = value.to_bytes(4, "little")

        def effect(mnemonic: str, operands: tuple[str, str, str]) -> dict:
            return {
                "side": "arm32_source",
                "mnemonic": mnemonic,
                "register_reads": list(operands),
                "register_writes": [operands[0]],
                "operands": [
                    {"type": "register", "name": name} for name in operands
                ],
            }

        def decoded(code: bytes) -> dict[int, object]:
            return {
                instruction.address: instruction
                for instruction in decoder.disasm(code, 0)
            }

        for mnemonic, code in sequences.items():
            for operands in (
                ("s8", "s12", "s14"),
                ("s8", "s8", "s14"),
                ("s8", "s12", "s8"),
            ):
                with self.subTest(mnemonic=mnemonic, operands=operands):
                    engine = Engine()
                    mappings = _materialize_cache_unit_vector_live_ins(
                        engine=engine,
                        unit=SimpleNamespace(
                            cache_start=0,
                            cache_end=len(code),
                            normalized_effects=(effect(mnemonic, operands),),
                        ),
                        decoded=decoded(code),
                        vector_image=bytes(vector),
                    )
                    self.assertEqual(mappings["s8"].host_name, "s4")
                    self.assertEqual(
                        engine.registers[arm64_const.UC_ARM64_REG_Q22]
                        & 0xFFFF_FFFF,
                        0x11111111,
                    )

        folded_move = {
            "side": "arm32_source",
            "mnemonic": "vmov.f32",
            "register_reads": ["s15"],
            "register_writes": ["s13"],
            "operands": [
                {"type": "register", "name": "s13"},
                {"type": "register", "name": "s15"},
            ],
        }
        integer_bookkeeping = {
            "side": "arm32_source",
            "mnemonic": "add",
            "register_reads": ["r1", "r10"],
            "register_writes": ["r10"],
            "operands": [],
        }
        folded = _materialize_cache_unit_vector_live_ins(
            engine=Engine(),
            unit=SimpleNamespace(
                cache_start=0,
                cache_end=len(sequences["vnmls.f32"]),
                normalized_effects=(
                    folded_move,
                    integer_bookkeeping,
                    effect("vnmls.f32", ("s13", "s11", "s14")),
                ),
            ),
            decoded=decoded(sequences["vnmls.f32"]),
            vector_image=bytes(vector),
        )
        self.assertEqual(folded["s13"].host_name, "s4")

        # The expanded sequence is owned by VMLA as a whole.  Its temporary
        # FMUL must not be reused as the match for a following scalar VMUL.
        following_scalar = effect("vmul.f32", ("s9", "s9", "s16"))
        expanded_then_scalar_code = (
            sequences["vmla.f32"] + bytes.fromhex("940a281e")
        )
        expanded_then_scalar = _materialize_cache_unit_vector_live_ins(
            engine=Engine(),
            unit=SimpleNamespace(
                cache_start=0,
                cache_end=len(expanded_then_scalar_code),
                normalized_effects=(
                    effect("vmla.f32", ("s8", "s12", "s14")),
                    following_scalar,
                ),
            ),
            decoded=decoded(expanded_then_scalar_code),
            vector_image=bytes(vector),
        )
        self.assertEqual(expanded_then_scalar["s9"].host_name, "s20")

        vector_barrier = {
            "side": "arm32_source",
            "mnemonic": "vabs.f32",
            "register_reads": ["s15"],
            "register_writes": ["s15"],
            "operands": [
                {"type": "register", "name": "s15"},
                {"type": "register", "name": "s15"},
            ],
        }
        with self.assertRaisesRegex(MprojCacheError, "unexplained intervening FP definition"):
            _materialize_cache_unit_vector_live_ins(
                engine=Engine(),
                unit=SimpleNamespace(
                    cache_start=0,
                    cache_end=len(sequences["vnmls.f32"]),
                    normalized_effects=(
                        folded_move,
                        vector_barrier,
                        effect("vnmls.f32", ("s13", "s11", "s14")),
                    ),
                ),
                decoded=decoded(sequences["vnmls.f32"]),
                vector_image=bytes(vector),
            )

        near_misses = {
            "vmla.f32": bytes.fromhex("c42a201ec008271e"),
            "vmls.f32": sequences["vmla.f32"],
            "vnmla.f32": bytes.fromhex("c188271ec042211e0428211e"),
            "vnmls.f32": bytes.fromhex("c042211ec188271e0428211e"),
        }
        for mnemonic, code in near_misses.items():
            with self.subTest(near_miss=mnemonic):
                with self.assertRaisesRegex(
                    MprojCacheError, "expanded accumulate sequence differs"
                ):
                    _materialize_cache_unit_vector_live_ins(
                        engine=Engine(),
                        unit=SimpleNamespace(
                            cache_start=0,
                            cache_end=len(code),
                            normalized_effects=(
                                effect(mnemonic, ("s8", "s12", "s14")),
                            ),
                        ),
                        decoded=decoded(code),
                        vector_image=bytes(vector),
                    )
        with self.assertRaisesRegex(
            MprojCacheError, "expanded accumulate sequence differs"
        ):
            _materialize_cache_unit_vector_live_ins(
                engine=Engine(),
                unit=SimpleNamespace(
                    cache_start=0,
                    cache_end=4,
                    normalized_effects=(
                        effect("vmla.f32", ("s8", "s12", "s14")),
                    ),
                ),
                decoded=decoded(bytes.fromhex("c458071f")),  # fused FMADD
                vector_image=bytes(vector),
            )

    def test_scalar_fp_mapping_covers_exact_precision_and_ssa_aliases(self) -> None:
        import capstone
        from unicorn import arm64_const

        decoder = capstone.Cs(
            capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN
        )
        decoder.detail = True

        class Engine:
            def __init__(self) -> None:
                self.registers = {}

            def reg_read(self, register: int) -> int:
                return self.registers.get(register, 0)

            def reg_write(self, register: int, value: int) -> None:
                self.registers[register] = value

            def mem_write(self, address: int, value: bytes) -> None:
                raise AssertionError((address, value))

        cases = (
            ("vadd.f32", "c42a201e", ("s8", "s8", "s14"), 4),
            ("vsub.f32", "c43a201e", ("s8", "s8", "s14"), 4),
            ("vmul.f32", "c40a201e", ("s8", "s8", "s14"), 4),
            ("vnmul.f32", "c48a201e", ("s8", "s8", "s14"), 4),
            ("vdiv.f32", "c41a201e", ("s8", "s8", "s14"), 4),
            ("vabs.f32", "c4c2201e", ("s8", "s8"), 4),
            ("vneg.f32", "c442211e", ("s8", "s8"), 4),
            ("vadd.f64", "c42a601e", ("d8", "d8", "d14"), 8),
            ("vsub.f64", "c43a601e", ("d8", "d8", "d14"), 8),
            ("vmul.f64", "c40a601e", ("d8", "d8", "d14"), 8),
            ("vdiv.f64", "c41a601e", ("d8", "d8", "d14"), 8),
            ("vsqrt.f64", "c4c2611e", ("d8", "d8"), 8),
        )
        vector = bytearray(256)
        vector[8 * 4:8 * 4 + 4] = (0x11223344).to_bytes(4, "little")
        vector[8 * 8:8 * 8 + 8] = (0x1122334455667788).to_bytes(8, "little")

        def decoded(code: bytes) -> dict[int, object]:
            return {
                instruction.address: instruction
                for instruction in decoder.disasm(code, 0)
            }

        for mnemonic, code_hex, operands, width in cases:
            with self.subTest(mnemonic=mnemonic):
                effect = {
                    "side": "arm32_source",
                    "mnemonic": mnemonic,
                    "register_reads": list(operands[1:]),
                    "register_writes": [operands[0]],
                    "operands": [
                        {"type": "register", "name": name}
                        for name in operands
                    ],
                }
                engine = Engine()
                mappings = _materialize_cache_unit_vector_live_ins(
                    engine=engine,
                    unit=SimpleNamespace(
                        cache_start=0,
                        cache_end=4,
                        normalized_effects=(effect,),
                    ),
                    decoded=decoded(bytes.fromhex(code_hex)),
                    vector_image=bytes(vector),
                )
                self.assertEqual(mappings[operands[0]].host_register, 4)
                expected = int.from_bytes(
                    vector[
                        int(operands[0][1:]) * width:
                        int(operands[0][1:]) * width + width
                    ],
                    "little",
                )
                self.assertEqual(
                    engine.registers[arm64_const.UC_ARM64_REG_Q22]
                    & ((1 << (width * 8)) - 1),
                    expected,
                )

        def scalar_effect(
            mnemonic: str, destination: str, *sources: str
        ) -> dict[str, object]:
            return {
                "side": "arm32_source",
                "mnemonic": mnemonic,
                "register_reads": list(sources),
                "register_writes": [destination],
                "operands": [
                    {"type": "register", "name": name}
                    for name in (destination, *sources)
                ],
            }

        redefined = _materialize_cache_unit_vector_live_ins(
            engine=Engine(),
            unit=SimpleNamespace(
                cache_start=0,
                cache_end=8,
                normalized_effects=(
                    scalar_effect("vmul.f32", "s9", "s9", "s8"),
                    scalar_effect("vmul.f32", "s9", "s9", "s17"),
                ),
            ),
            decoded=decoded(bytes.fromhex("940a281e890a311e")),
            vector_image=bytes(vector),
        )
        self.assertEqual(redefined["s9"].host_name, "s9")

        with self.assertRaisesRegex(
            MprojCacheError, "scalar FP output conflicts"
        ):
            _materialize_cache_unit_vector_live_ins(
                engine=Engine(),
                unit=SimpleNamespace(
                    cache_start=0,
                    cache_end=8,
                    normalized_effects=(
                        scalar_effect("vabs.f32", "s8", "s10"),
                        scalar_effect("vabs.f32", "s9", "s11"),
                    ),
                ),
                decoded=decoded(bytes.fromhex("c4c2201ec4c2201e")),
                vector_image=bytes(vector),
            )

        bad_precision = {
            "side": "arm32_source",
            "mnemonic": "vadd.f32",
            "register_reads": ["d8", "d14"],
            "register_writes": ["d8"],
            "operands": [
                {"type": "register", "name": name}
                for name in ("d8", "d8", "d14")
            ],
        }
        with self.assertRaisesRegex(
            MprojCacheError, "unsupported source operands or predication"
        ):
            _materialize_cache_unit_vector_live_ins(
                engine=Engine(),
                unit=SimpleNamespace(
                    cache_start=0,
                    cache_end=4,
                    normalized_effects=(bad_precision,),
                ),
                decoded=decoded(bytes.fromhex("c42a601e")),
                vector_image=bytes(vector),
            )

    def test_conversion_mapping_covers_direct_bridged_and_folded_shapes(
        self,
    ) -> None:
        import capstone
        from unicorn import arm64_const

        decoder = capstone.Cs(
            capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN
        )
        decoder.detail = True

        class Engine:
            def __init__(self) -> None:
                self.registers = {}

            def reg_read(self, register: int) -> int:
                return self.registers.get(register, 0)

            def reg_write(self, register: int, value: int) -> None:
                self.registers[register] = value

            def mem_write(self, address: int, value: bytes) -> None:
                raise AssertionError((address, value))

        def decoded(code: bytes) -> dict[int, object]:
            return {
                instruction.address: instruction
                for instruction in decoder.disasm(code, 0)
            }

        def conversion(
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

        cases = (
            ("vcvt.f32.f64", "s8", "d10", "c442621e", 8),
            ("vcvt.f64.f32", "d8", "s14", "c4c2221e", 4),
            ("vcvt.f32.s32", "s8", "s14", "c4da215e", 4),
            ("vcvt.f32.u32", "s8", "s14", "c4da217e", 4),
            (
                "vcvt.f64.s32",
                "d8",
                "s14",
                "d002261e0402621e",
                4,
            ),
            ("vcvt.s32.f32", "s8", "s14", "c4baa15e", 4),
            ("vcvt.u32.f32", "s8", "s14", "c4baa17e", 4),
            (
                "vcvt.s32.f64",
                "s8",
                "d10",
                "d002781e0402271e",
                8,
            ),
            (
                "vcvt.u32.f64",
                "s8",
                "d10",
                "d002791e0402271e",
                8,
            ),
        )
        vector = bytearray(256)
        vector[14 * 4:14 * 4 + 4] = (0x11223344).to_bytes(4, "little")
        vector[10 * 8:10 * 8 + 8] = (
            0x1122334455667788
        ).to_bytes(8, "little")
        for mnemonic, destination, source, code_hex, source_width in cases:
            with self.subTest(mnemonic=mnemonic):
                engine = Engine()
                code = bytes.fromhex(code_hex)
                mappings = _materialize_cache_unit_vector_live_ins(
                    engine=engine,
                    unit=SimpleNamespace(
                        cache_start=0,
                        cache_end=len(code),
                        normalized_effects=(
                            conversion(mnemonic, destination, source),
                        ),
                    ),
                    decoded=decoded(code),
                    vector_image=bytes(vector),
                )
                self.assertEqual(mappings[destination].host_register, 4)
                source_offset = int(source[1:]) * source_width
                source_value = int.from_bytes(
                    vector[source_offset:source_offset + source_width],
                    "little",
                )
                self.assertEqual(
                    engine.registers[arm64_const.UC_ARM64_REG_Q22]
                    & ((1 << (source_width * 8)) - 1),
                    source_value,
                )

        move_into_scalar = {
            "side": "arm32_source",
            "mnemonic": "vmov",
            "register_reads": ["r3"],
            "register_writes": ["s14"],
            "operands": [
                {"type": "register", "name": "s14"},
                {"type": "register", "name": "r3"},
            ],
        }
        folded_input_code = bytes.fromhex("6400221e")  # scvtf s4,w3
        folded_input = _materialize_cache_unit_vector_live_ins(
            engine=Engine(),
            unit=SimpleNamespace(
                cache_start=0,
                cache_end=len(folded_input_code),
                normalized_effects=(
                    move_into_scalar,
                    conversion("vcvt.f32.s32", "s8", "s14"),
                ),
            ),
            decoded=decoded(folded_input_code),
            vector_image=bytes(vector),
        )
        self.assertEqual(folded_input["s8"].host_name, "s4")

        move_from_scalar = {
            "side": "arm32_source",
            "mnemonic": "vmov",
            "register_reads": ["s8"],
            "register_writes": ["r0"],
            "operands": [
                {"type": "register", "name": "r0"},
                {"type": "register", "name": "s8"},
            ],
        }
        folded_output_code = bytes.fromhex("c002381e")  # fcvtzs w0,s22
        folded_output_engine = Engine()
        folded_output = _materialize_cache_unit_vector_live_ins(
            engine=folded_output_engine,
            unit=SimpleNamespace(
                cache_start=0,
                cache_end=len(folded_output_code),
                normalized_effects=(
                    conversion("vcvt.s32.f32", "s8", "s14"),
                    move_from_scalar,
                ),
            ),
            decoded=decoded(folded_output_code),
            vector_image=bytes(vector),
        )
        self.assertNotIn("s8", folded_output)
        self.assertEqual(
            folded_output_engine.registers[arm64_const.UC_ARM64_REG_Q22]
            & 0xFFFF_FFFF,
            0x11223344,
        )

        near_misses = (
            (
                conversion("vcvt.f32.u32", "s8", "s14"),
                bytes.fromhex("c4da215e"),
                "conversion precision or operands differ",
            ),
            (
                conversion("vcvt.f64.s32", "d8", "s14"),
                bytes.fromhex("0402621e"),
                "conversion input bridge is missing",
            ),
            (
                conversion("vcvt.s32.f64", "s8", "d10"),
                bytes.fromhex("d002781e"),
                "conversion output bridge is missing",
            ),
        )
        for effect, code, reason in near_misses:
            with self.subTest(near_miss=reason):
                with self.assertRaisesRegex(MprojCacheError, reason):
                    _materialize_cache_unit_vector_live_ins(
                        engine=Engine(),
                        unit=SimpleNamespace(
                            cache_start=0,
                            cache_end=len(code),
                            normalized_effects=(effect,),
                        ),
                        decoded=decoded(code),
                        vector_image=bytes(vector),
                    )

        predicated = conversion("vcvtlo.f32.u32", "s8", "s14")
        guarded_code = bytes.fromhex("42000054c4da217e")
        guarded = _materialize_cache_unit_vector_live_ins(
            engine=Engine(),
            unit=SimpleNamespace(
                cache_start=0,
                cache_end=len(guarded_code),
                normalized_effects=(predicated,),
            ),
            decoded=decoded(guarded_code),
            vector_image=bytes(vector),
        )
        self.assertEqual(guarded["s8"].host_register, 4)
        for code in (
            bytes.fromhex("43000054c4da217e"),  # same, not inverse condition
            bytes.fromhex("22000054c4da217e"),  # branch does not span conversion
        ):
            with self.subTest(predicated_near_miss=code[:4].hex()):
                with self.assertRaisesRegex(
                    MprojCacheError, "predicated FP inverse guard differs"
                ):
                    _materialize_cache_unit_vector_live_ins(
                        engine=Engine(),
                        unit=SimpleNamespace(
                            cache_start=0,
                            cache_end=len(code),
                            normalized_effects=(predicated,),
                        ),
                        decoded=decoded(code),
                        vector_image=bytes(vector),
                    )

    def test_vmov_mapping_covers_views_immediates_splits_and_predicates(
        self,
    ) -> None:
        import capstone
        from unicorn import arm64_const

        decoder = capstone.Cs(
            capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN
        )
        decoder.detail = True

        class Engine:
            def __init__(self) -> None:
                self.registers = {}

            def reg_read(self, register: int) -> int:
                return self.registers.get(register, 0)

            def reg_write(self, register: int, value: int) -> None:
                self.registers[register] = value

            def mem_write(self, address: int, value: bytes) -> None:
                raise AssertionError((address, value))

        def decoded(code: bytes) -> dict[int, object]:
            return {
                instruction.address: instruction
                for instruction in decoder.disasm(code, 0)
            }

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
                    {"type": kind, "name" if kind == "register" else "value": value}
                    for kind, value in operands
                ],
            }

        register = lambda name: ("register", name)
        floating = lambda value: ("floating_point", value)
        immediate = lambda value: ("immediate", value)
        cases = (
            (
                effect(
                    "vmov.f32",
                    (register("s8"), register("s14")),
                    ("s14",),
                    ("s8",),
                ),
                "c442201e",
                "s8",
                4,
                22,
            ),
            (
                effect(
                    "vmov.f64",
                    (register("d8"), register("d10")),
                    ("d10",),
                    ("d8",),
                ),
                "c442601e",
                "d8",
                8,
                22,
            ),
            (
                effect("vmov.f32", (register("s8"), floating(1.0)), (), ("s8",)),
                "04102e1e",
                "s8",
                4,
                None,
            ),
            (
                effect("vmov.f64", (register("d8"), floating(2.0)), (), ("d8",)),
                "0410601e",
                "d8",
                8,
                None,
            ),
            (
                effect("vmov.i32", (register("d8"), immediate(0)), (), ("d8",)),
                "0404000f",
                "d8",
                8,
                None,
            ),
            (
                effect("vmov.i32", (register("q8"), immediate(0)), (), ("q8",)),
                "0404004f",
                "q8",
                16,
                None,
            ),
            (
                effect("vmov", (register("s8"), register("r7")), ("r7",), ("s8",)),
                "e400271e",
                "s8",
                4,
                None,
            ),
            (
                effect("vmov", (register("r7"), register("s14")), ("s14",), ("r7",)),
                "c702261e",
                None,
                4,
                22,
            ),
            (
                effect(
                    "vmov",
                    (register("d8"), register("r0"), register("r1")),
                    ("r0", "r1"),
                    ("d8",),
                ),
                "108001aa0402679e",
                "d8",
                8,
                None,
            ),
            (
                effect(
                    "vmov",
                    (register("r0"), register("r1"), register("d10")),
                    ("d10",),
                    ("r0", "r1"),
                ),
                "c002261ec13e0c0e",
                None,
                8,
                22,
            ),
            (
                effect(
                    "vmovge.f32",
                    (register("s8"), register("s14")),
                    ("s14",),
                    ("s8",),
                ),
                "c4ae241e",
                "s8",
                4,
                22,
            ),
            (
                effect(
                    "vmovge.f32",
                    (register("s8"), register("s14")),
                    ("s14",),
                    ("s8",),
                ),
                "84bc361e",
                "s8",
                4,
                22,
            ),
        )
        vector = bytearray(256)
        vector[8 * 4:8 * 4 + 4] = (0x88776655).to_bytes(4, "little")
        vector[14 * 4:14 * 4 + 4] = (0x11223344).to_bytes(4, "little")
        vector[10 * 8:10 * 8 + 8] = (
            0x1122334455667788
        ).to_bytes(8, "little")
        for source_effect, code_hex, output, width, live_host in cases:
            with self.subTest(mnemonic=source_effect["mnemonic"], code=code_hex):
                engine = Engine()
                code = bytes.fromhex(code_hex)
                mappings = _materialize_cache_unit_vector_live_ins(
                    engine=engine,
                    unit=SimpleNamespace(
                        cache_start=0,
                        cache_end=len(code),
                        normalized_effects=(source_effect,),
                    ),
                    decoded=decoded(code),
                    vector_image=bytes(vector),
                )
                if output is not None:
                    self.assertEqual(mappings[output].host_register, 4)
                    self.assertEqual(mappings[output].width, width)
                if live_host is not None:
                    self.assertIn(
                        getattr(arm64_const, f"UC_ARM64_REG_Q{live_host}"),
                        engine.registers,
                    )

        redefinitions = (
            effect(
                "vmov.f32",
                (register("s8"), register("s10")),
                ("s10",),
                ("s8",),
            ),
            effect(
                "vmov.f32",
                (register("s8"), register("s12")),
                ("s12",),
                ("s8",),
            ),
        )
        redefinition_code = bytes.fromhex("8442201ec542201e")
        redefined = _materialize_cache_unit_vector_live_ins(
            engine=Engine(),
            unit=SimpleNamespace(
                cache_start=0,
                cache_end=len(redefinition_code),
                normalized_effects=redefinitions,
            ),
            decoded=decoded(redefinition_code),
            vector_image=bytes(vector),
        )
        self.assertEqual(redefined["s8"].host_name, "s5")

        near_misses = (
            (
                effect(
                    "vmov.f32",
                    (register("s8"), register("s14")),
                    ("s14",),
                    ("s8",),
                ),
                "c442601e",
                "VMOV precision differs",
            ),
            (
                effect(
                    "vmovge.f32",
                    (register("s8"), register("s14")),
                    ("s14",),
                    ("s8",),
                ),
                "c4bc241e",
                "predicated VMOV condition differs",
            ),
            (
                effect(
                    "vmov",
                    (register("r0"), register("r1"), register("d10")),
                    ("d10",),
                    ("r0", "r1"),
                ),
                "c702261ec83e040e",
                "split 64-bit VMOV differs",
            ),
            (
                effect("vmov.i32", (register("d8"), immediate(0)), (), ("d8",)),
                "0404004f",
                "immediate VMOV differs",
            ),
            (
                effect(
                    "vmov",
                    (register("d8"), register("r0"), register("r1")),
                    ("r0", "r1"),
                    ("d8",),
                ),
                "100002aa0402679e",
                "joined 64-bit VMOV differs",
            ),
        )
        for source_effect, code_hex, reason in near_misses:
            with self.subTest(near_miss=reason):
                code = bytes.fromhex(code_hex)
                with self.assertRaisesRegex(MprojCacheError, reason):
                    _materialize_cache_unit_vector_live_ins(
                        engine=Engine(),
                        unit=SimpleNamespace(
                            cache_start=0,
                            cache_end=len(code),
                            normalized_effects=(source_effect,),
                        ),
                        decoded=decoded(code),
                        vector_image=bytes(vector),
                    )

    def test_f64_accumulates_mapping_boundary_aliases_and_identity_scope(self) -> None:
        import capstone
        from armport.mproj_fp_semantics import (
            MPROJ_FP_SEMANTICS_VERSION, MPROJ_FP_EXTENDED_PRECISIONS_VERSION,
            MPROJ_FP_F64_ACCUMULATES_VERSION, MPROJ_FP_ORDERED_ACCUMULATES_VERSION,
            mproj_fp_semantics_version,
        )

        decoder = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
        decoder.detail = True

        def effect(mnemonic, names):
            return {"side": "arm32_source", "mnemonic": mnemonic,
                    "register_reads": names, "register_writes": names[:1],
                    "operands": [{"type": "register", "name": n} for n in names]}

        def mapping(item, code):
            return _materialize_cache_unit_vector_live_ins(
                engine=None,
                unit=SimpleNamespace(cache_start=0, cache_end=len(code), normalized_effects=(item,)),
                decoded={i.address: i for i in decoder.disasm(code, 0)},
                vector_image=bytes(range(256)),
            )

        for base, native in (
            ("vmla", "d80a771e842a781e"), ("vmls", "d88a771e842a781e"),
            ("vnmla", "9842611ec48a771e042b641e"),
            ("vnmls", "9842611ec40a771e042b641e"),
        ):
            code = bytes.fromhex(native)
            for names in (("d8", "d10", "d12"), ("d31", "d18", "d23"),
                          ("d8", "d8", "d12"), ("d8", "d10", "d8"),
                          ("d8", "d10", "d10"), ("d8", "d8", "d8")):
                with self.subTest(base=base, names=names):
                    item = effect(base + ".f64", names)
                    self.assertEqual(mapping(item, code)[names[0]].host_name, "d4")
            item = effect(base + ".f64", ("d8", "d10", "d12"))
            extended = effect("vabs.f64", ("d8", "d10"))
            self.assertEqual(mproj_fp_semantics_version((extended,)), MPROJ_FP_EXTENDED_PRECISIONS_VERSION)
            for effects in ((item, extended), (extended, item)):
                self.assertEqual(
                    mproj_fp_semantics_version(iter(effects)),
                    MPROJ_FP_ORDERED_ACCUMULATES_VERSION
                    if effects[0] is extended else MPROJ_FP_F64_ACCUMULATES_VERSION,
                )
            self.assertEqual(mproj_fp_semantics_version((effect(base + ".f32", ("s8", "s10", "s12")),)), MPROJ_FP_SEMANTICS_VERSION)
            for bad in (
                effect(base + "ne.f64", ("d8", "d10", "d12")),
                effect(base + ".f16", ("s8", "s10", "s12")),
                effect(base + ".f64", ("d8", "s10", "d12")),
                effect(base + ".f64", ("d8", "d10")),
                {**item, "operands": [dict(o, vector_index=0) for o in item["operands"]]},
            ):
                with self.subTest(base=base, boundary="source"):
                    with self.assertRaisesRegex(MprojCacheError, "MPROJ_FP_SHAPE"):
                        mapping(bad, code)
            # Fused operations, wrong width/sign, reversed order, and a
            # temporary clobbering a still-live input must all fail closed.
            wrong_sign = bytearray(code)
            multiply_offset = 4 if base.startswith("vn") else 0
            wrong_sign[multiply_offset + 1] ^= 0x80
            clobbered = bytearray(code)
            # The second operation reads the temporary before its intended use:
            # FN* reads the negated destination, or FADD reads the product twice.
            clobbered[4:8] = (
                (int.from_bytes(code[4:8], "little") & ~(31 << 5)) | (24 << 5)
            ).to_bytes(4, "little")
            wrong_width = b"".join(
                (int.from_bytes(code[i:i + 4], "little") & ~(1 << 22)).to_bytes(4, "little")
                for i in range(0, len(code), 4)
            )
            for bad_code in (bytes.fromhex("c458471f"), wrong_width, bytes(wrong_sign),
                             code[4:] + code[:4], bytes(clobbered)):
                with self.subTest(base=base, boundary="lowering"):
                    with self.assertRaisesRegex(MprojCacheError, "expanded accumulate sequence differs"):
                        mapping(item, bad_code)

    def test_fp_canonical_vector_stack_and_folded_literal_contracts(self) -> None:
        def register(name: str) -> dict[str, object]:
            return {"type": "register", "name": name}

        def arithmetic(
            mnemonic: str, destination: str, left: str, right: str
        ) -> dict[str, object]:
            return {
                "side": "arm32_source", "guest_pc": "0x0",
                "isa_state": "arm", "size": 4, "mnemonic": mnemonic,
                "register_reads": [left, right],
                "register_writes": [destination],
                "operands": [register(destination), register(left), register(right)],
            }

        cases = (
            (
                "scaled_s", bytes.fromhex("064a35ee1eff2fe1"),
                bytes.fromhex("eb3300bde92b40bd20292b1ec0035fd6"),
                arithmetic("vadd.f32", "s8", "s10", "s12"),
            ),
            (
                "unscaled_d", bytes.fromhex("0c8b3aee1eff2fe1"),
                bytes.fromhex("ea0306fce90345fc20296a1ec0035fd6"),
                arithmetic("vadd.f64", "d8", "d10", "d12"),
            ),
            (
                "q_alias", bytes.fromhex("484ab0ee1eff2fe1"),
                bytes.fromhex("ea17803de913c03d2041201ec0035fd6"),
                {
                    "side": "arm32_source", "guest_pc": "0x0",
                    "isa_state": "arm", "size": 4, "mnemonic": "vmov.f32",
                    "register_reads": ["s16"], "register_writes": ["s8"],
                    "operands": [register("s8"), register("s16")],
                },
            ),
        )
        image = bytes((index * 37 + 11) & 0xff for index in range(256))
        for label, arm, native, effect in cases:
            with self.subTest(label=label):
                source, cache = _run_synthetic_fp_unit(self,
                    source_code=arm, cache_code=native, effects=(effect,),
                    vector_image=image, validate_admission=True,
                )
                self.assertEqual(source.boundary, cache.boundary)
                self.assertEqual(source.vector_image, cache.vector_image)

        literal_body = {
            "side": "arm32_source", "guest_pc": "0x0", "isa_state": "arm",
            "size": 4, "mnemonic": "vldr", "register_reads": ["pc"],
            "register_writes": ["s8"],
            "operands": [
                register("s8"),
                {"type": "memory", "base": "pc", "index": None,
                 "displacement": 0, "scale": 1,
                 "shift_type": 0, "shift_value": 0},
            ],
            "writeback": False,
        }
        literal = {**literal_body, "effect_id": stable_digest(literal_body)}
        source, cache = _run_synthetic_fp_unit(self,
            source_code=bytes.fromhex("004a9fed1eff2fe100000000"),
            source_exit_pc=12,
            cache_code=bytes.fromhex("e003271ec0035fd6"),
            effects=(literal,), attach_literal_contracts=True,
        )
        self.assertEqual(source.vector_image, cache.vector_image)

        predicated_literal = {
            **literal,
            "mnemonic": "vldrlo",
        }
        for cpsr in (0x10, 0x2000_0010):
            with self.subTest(
                predicated_literal="loaded" if cpsr == 0x10 else "suppressed"
            ):
                source, cache = _run_synthetic_fp_unit(self,
                    source_code=bytes.fromhex("004a9f3d1eff2fe100000000"),
                    cache_code=bytes.fromhex(
                        "42000054e003271ec0035fd6"
                    ),
                    effects=(predicated_literal,),
                    vector_image=bytes(range(256)),
                    cpsr=cpsr,
                    attach_literal_contracts=True,
                )
                self.assertEqual(source.vector_image, cache.vector_image)
        with self.assertRaisesRegex(
            MprojCacheError, "predicated FP inverse guard differs"
        ):
            _run_synthetic_fp_unit(self,
                source_code=bytes.fromhex("004a9f3d1eff2fe100000000"),
                cache_code=bytes.fromhex("43000054e003271ec0035fd6"),
                effects=(predicated_literal,),
                attach_literal_contracts=True,
            )

        near_misses = (
            bytes.fromhex("293840bd20292b1ec0035fd6"),  # non-SP load
            bytes.fromhex("e953407d20292b1ec0035fd6"),  # H-width load
            bytes.fromhex("20292b1ee02700bdc0035fd6"),  # wrong store provenance
            bytes.fromhex("20292b1e4128231ec0035fd6"),  # trailing arithmetic
        )
        s_effect = arithmetic("vadd.f32", "s8", "s10", "s12")
        for native in near_misses:
            with self.subTest(near_miss=native[:4].hex()):
                with self.assertRaisesRegex(MprojCacheError, "MPROJ_VECTOR_MAPPING"):
                    _run_synthetic_fp_unit(self,
                        source_code=bytes.fromhex("064a35ee1eff2fe1"),
                        cache_code=native, effects=(s_effect,), vector_image=image,
                    )

        for attach in (False,):
            with self.assertRaisesRegex(MprojCacheError, "MPROJ_VECTOR_MAPPING"):
                _run_synthetic_fp_unit(self,
                    source_code=bytes.fromhex("004a9fed1eff2fe100000000"),
                    source_exit_pc=12,
                    cache_code=bytes.fromhex("e003271ec0035fd6"),
                    effects=(literal,), attach_literal_contracts=attach,
                )

        contract = MprojImmutableLiteralContract.create(
            source_sha256="a" * 64, source_effect_id="b" * 64,
            guest_pc=0, isa_state="arm", architectural_pc=8,
            literal_address=8, literal_bytes=bytes(4),
            relocation_interpretation={"type": "none", "symbol": None,
                                       "symbol_value": None, "addend": None,
                                       "section": None},
            destination_register="s8", materialization_kind="literal_value",
            addend=0, resulting_guest_value=0,
        )
        legacy = contract.as_record()
        legacy["contract_version"] = "typed-hash-bound-runtime-contract-v3-literals"
        legacy["contract_id"] = stable_digest({
            key: value for key, value in legacy.items()
            if key not in {"side", "contract_id"}
        })
        self.assertEqual(
            MprojImmutableLiteralContract.from_record(legacy).as_record(), legacy
        )
        stale = dict(legacy, resulting_guest_value="0x1")
        with self.assertRaisesRegex(MprojCacheError, "identity is stale"):
            MprojImmutableLiteralContract.from_record(stale)

    def test_fp_compare_transfer_drives_predicated_memory_guard(self) -> None:
        compare = {
            "side": "arm32_source",
            "guest_pc": "0x0",
            "isa_state": "arm",
            "size": 4,
            "mnemonic": "vcmpe.f32",
            "register_reads": ["s0", "s1"],
            "register_writes": ["fpscr_nzcv"],
            "operands": [
                {"type": "register", "name": "s0"},
                {"type": "register", "name": "s1"},
            ],
        }
        transfer = {
            "side": "arm32_source",
            "guest_pc": "0x4",
            "isa_state": "arm",
            "size": 4,
            "mnemonic": "vmrs",
            "register_reads": ["fpscr_nzcv"],
            "register_writes": ["cpsr"],
            "operands": [
                {"type": "register", "name": "apsr_nzcv"},
                {"type": "register", "name": "fpscr"},
            ],
        }
        binding_raw = bytearray(48)
        binding_raw[0] = 0x20
        binding_raw[1] = 0x21
        binding_raw[4] = 0xA8
        binding_raw[32:36] = (1).to_bytes(4, "little")
        offset = 0xC0
        payload = bytes.fromhex("67452381")

        for label, arm_companion, cache_companion, companion_effect in (
            (
                "add",
                "01208202",
                "42040011",
                {
                    "mnemonic": "addeq",
                    "register_reads": ["r2"],
                    "register_writes": ["r2"],
                    "operands": [
                        {"type": "register", "name": "r2"},
                        {"type": "register", "name": "r2"},
                        {"type": "immediate", "value": 1},
                    ],
                },
            ),
            (
                "mov",
                "0220a001",
                "e203022a",
                {
                    "mnemonic": "moveq",
                    "register_reads": ["r2"],
                    "register_writes": ["r2"],
                    "operands": [
                        {"type": "register", "name": "r2"},
                        {"type": "register", "name": "r2"},
                    ],
                },
            ),
        ):
            companion = {
                "side": "arm32_source",
                "guest_pc": "0x8",
                "isa_state": "arm",
                "size": 4,
                **companion_effect,
            }
            companion["effect_id"] = stable_digest(companion)
            memory_body = {
                "side": "arm32_source",
                "guest_pc": "0xc",
                "isa_state": "arm",
                "size": 4,
                "mnemonic": "vldreq",
                "register_reads": ["r1", "cpsr"],
                "register_writes": ["s8"],
                "operands": [
                    {"type": "register", "name": "s8"},
                    {
                        "type": "memory",
                        "base": "r1",
                        "index": None,
                        "displacement": 0,
                        "scale": 1,
                        "shift_type": 0,
                        "shift_value": 0,
                    },
                ],
                "writeback": False,
            }
            memory_effect = {
                **memory_body,
                "effect_id": stable_digest(memory_body),
            }
            predicate_outcomes = predicated_memory_outcomes(
                effect_id=memory_effect["effect_id"],
                condition="eq",
            )
            access = {
                "source_effect_id": memory_effect["effect_id"],
                "source_guest_pc": "0xc",
                "cache_instruction_offset": 16,
                "source_event_subordinal": 0,
                "source_event_count": 1,
                "cache_event_subordinal": 0,
                "source_condition": "eq",
                "predicate_outcomes": predicate_outcomes,
                "access_size": 4,
                "access_class": "read",
                "fault_granularity": None,
                "fault_id": stable_digest(
                    {"kind": "guarded-read", "companion": label}
                ),
            }

            for taken in (True, False):
                with self.subTest(companion=label, taken=taken):
                    vector = bytearray(256)
                    vector[0:4] = (0x3F800000).to_bytes(4, "little")
                    vector[4:8] = (
                        0x3F800000 if taken else 0x40000000
                    ).to_bytes(4, "little")
                    vector[32:36] = bytes.fromhex("a5a5a5a5")
                    address = (
                        GUEST_DATA_BASE + offset if taken else 0xDEAD_0000
                    )
                    source, cache = _run_synthetic_fp_unit(self,
                        source_code=bytes.fromhex(
                            "e00ab4ee10faf1ee"
                            + arm_companion
                            + "004a910d1eff2fe1"
                        ),
                        cache_code=bytes.fromhex(
                            "1020211e"
                            + "61000054"
                            + cache_companion
                            + "240040bdc0035fd6"
                        ),
                        effects=(compare, transfer, companion, memory_effect),
                        memory_accesses=(access,),
                        binding_profile_raw=bytes(binding_raw),
                        vector_image=bytes(vector),
                        gprs={1: address, 2: 0},
                        guest_data_patches=(
                            ((offset, payload),) if taken else ()
                        ),
                        validate_admission=True,
                    )
                    self.assertEqual(source.boundary, cache.boundary)
                    self.assertEqual(source.vector_image, cache.vector_image)
                    self.assertEqual(source.memory, cache.memory)
                    self.assertEqual(
                        source.vector_image[32:36],
                        payload if taken else bytes.fromhex("a5a5a5a5"),
                    )
                    self.assertEqual(
                        source.boundary.gpr_r0_r14[2],
                        1 if label == "add" and taken else 0,
                    )

        near_misses = (
            ("condition", "01208212", "42040011", "addne", 1, False),
            ("flags", "01209202", "42040031", "addseq", 1, True),
            ("operand", "02208202", "42040011", "addeq", 2, False),
        )
        vector = bytearray(256)
        vector[0:8] = (0x3F800000).to_bytes(4, "little") * 2
        for label, arm_code, cache_code, mnemonic, immediate, writes_flags in near_misses:
            bad_companion = {
                "side": "arm32_source",
                "guest_pc": "0x8",
                "isa_state": "arm",
                "size": 4,
                "mnemonic": mnemonic,
                "register_reads": ["r2"],
                "register_writes": ["r2"],
                "flags": {"writes_nzcv": writes_flags},
                "operands": [
                    {"type": "register", "name": "r2"},
                    {"type": "register", "name": "r2"},
                    {"type": "immediate", "value": immediate},
                ],
            }
            bad_companion["effect_id"] = stable_digest(bad_companion)
            with self.subTest(near_miss=label):
                with self.assertRaisesRegex(
                    MprojCacheError,
                    "MPROJ_MEMORY_PREDICATE: native guard is not proved",
                ):
                    _run_synthetic_fp_unit(self,
                        source_code=bytes.fromhex(
                            "e00ab4ee10faf1ee" + arm_code
                            + "004a910d1eff2fe1"
                        ),
                        cache_code=bytes.fromhex(
                            "1020211e61000054" + cache_code
                            + "240040bdc0035fd6"
                        ),
                        effects=(
                            compare,
                            transfer,
                            bad_companion,
                            memory_effect,
                        ),
                        memory_accesses=(access,),
                        binding_profile_raw=bytes(binding_raw),
                        vector_image=bytes(vector),
                        gprs={1: GUEST_DATA_BASE + offset, 2: 0},
                        guest_data_patches=((offset, payload),),
                    )

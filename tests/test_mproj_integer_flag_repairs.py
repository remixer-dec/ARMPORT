from __future__ import annotations

import unittest
from types import SimpleNamespace

from armport.mproj_bridge import MprojCacheError
from armport.mproj_emulator import (
    _pair_cache_integer_flag_effects,
    _project_arm32_integer_nzcv,
    _project_arm32_q_ge_unit,
    _project_arm32_sel_unit,
    mproj_cpsr_with_ge,
)
from armport.mproj_semantic_repair import (
    build_mproj_executable_integer_flag_step_repair,
    build_mproj_executable_nzcv_repair,
    plan_mproj_nzcv_repair,
)
from armport.mproj_verification_builder import _relevant_state_obligations


class MprojIntegerFlagRepairTests(unittest.TestCase):
    def test_nzcv_repair_matches_semantics_and_rejects_near_misses(self) -> None:
        neutral = SimpleNamespace(
            unit_id="1" * 64,
            normalized_effects=(
                {"side": "arm32_source", "mnemonic": "vldr", "effect_id": "0" * 64},
                {"side": "arm32_source", "mnemonic": "vld1.32", "effect_id": "1" * 64},
                {"side": "arm32_source", "mnemonic": "smlabb", "effect_id": "2" * 64},
            ),
        )
        vmrs = SimpleNamespace(
            unit_id="f" * 64,
            normalized_effects=(
                {"side": "arm32_source", "mnemonic": "vmrs", "effect_id": "e" * 64},
                {"side": "arm32_source", "mnemonic": "smlabb", "effect_id": "d" * 64},
            ),
        )
        movs = SimpleNamespace(
            unit_id="3" * 64,
            normalized_effects=(
                {
                    "side": "arm32_source",
                    "mnemonic": "movs",
                    "effect_id": "4" * 64,
                    "isa_state": "thumb",
                    "size": 2,
                    "operands": (
                        {"type": "register", "name": "r2"},
                        {"type": "immediate", "value": 0},
                    ),
                },
            ),
        )
        near_miss = SimpleNamespace(
            unit_id="5" * 64,
            normalized_effects=(
                {
                    **movs.normalized_effects[0],
                    "operands": (
                        {"type": "register", "name": "r2"},
                        {
                            "type": "register",
                            "name": "r3",
                            "shift": {"type": "lsl", "value": 1},
                        },
                    ),
                },
            ),
        )
        consumed_before_boundary = SimpleNamespace(
            unit_id="6" * 64,
            normalized_effects=(
                {
                    "side": "arm32_source",
                    "mnemonic": "adds",
                    "effect_id": "7" * 64,
                    "operands": (
                        {"type": "register", "name": "r0"},
                        {"type": "register", "name": "r0"},
                        {"type": "immediate", "value": 1},
                    ),
                    "register_writes": ("r0",),
                },
                {
                    "side": "arm32_source",
                    "mnemonic": "movne",
                    "effect_id": "8" * 64,
                    "operands": (
                        {"type": "register", "name": "r1"},
                        {"type": "register", "name": "r2"},
                    ),
                    "register_writes": ("r1",),
                },
            ),
        )
        compare_chain = SimpleNamespace(
            unit_id="a" * 64,
            normalized_effects=(
                {
                    "side": "arm32_source",
                    "mnemonic": "add",
                    "effect_id": "b" * 64,
                    "operands": (
                        {"type": "register", "name": "r0"},
                        {"type": "register", "name": "r0"},
                        {"type": "immediate", "value": 1},
                    ),
                    "register_writes": ("r0",),
                },
                {
                    "side": "arm32_source",
                    "mnemonic": "cmp",
                    "effect_id": "c" * 64,
                    "operands": (
                        {"type": "register", "name": "r0"},
                        {"type": "immediate", "value": 0x8000_0000},
                    ),
                    "register_writes": ("cpsr",),
                },
            ),
        )
        neutral_plan = plan_mproj_nzcv_repair(neutral)
        movs_plan = plan_mproj_nzcv_repair(movs)
        registers = (0, 0, 0, *([0] * 12))

        self.assertIsNotNone(neutral_plan)
        self.assertIsNone(plan_mproj_nzcv_repair(vmrs))
        self.assertEqual(
            neutral_plan.apply(
                initial_cpsr=0xB0000010,
                cache_cpsr=0x40000010,
                final_gprs=registers,
            ),
            0xB0000010,
        )
        self.assertIsNotNone(movs_plan)
        self.assertEqual(
            movs_plan.apply(
                initial_cpsr=0x30000010,
                cache_cpsr=0x00000010,
                final_gprs=registers,
            ),
            0x70000010,
        )
        self.assertIsNone(plan_mproj_nzcv_repair(near_miss))
        self.assertIsNone(plan_mproj_nzcv_repair(consumed_before_boundary))
        compare_plan = plan_mproj_nzcv_repair(compare_chain)
        self.assertIsNotNone(compare_plan)
        self.assertEqual(compare_plan.family, "cmp")
        self.assertEqual(
            compare_plan.apply(
                initial_cpsr=0xF000_0010,
                cache_cpsr=0x10,
                final_gprs=(0x7FFF_FFFF, *([0] * 14)),
            ),
            0x9000_0010,
        )

    def test_cache_operand_integer_flags_preserve_logical_carry_and_borrow(self) -> None:
        import capstone
        import unicorn
        from unicorn import arm64_const

        def register(index: int) -> SimpleNamespace:
            return SimpleNamespace(type=capstone.CS_OP_REG, reg=index)

        immediate = SimpleNamespace(type=capstone.CS_OP_IMM, imm=8)
        shift = SimpleNamespace(
            mnemonic="lsl",
            operands=(register(6), register(6), immediate),
            reg_name=lambda value: f"w{value}",
        )
        logical = SimpleNamespace(
            mnemonic="orr",
            operands=(register(5), register(5), register(6)),
            reg_name=lambda value: f"w{value}",
        )
        source_effects = (
            {
                "side": "arm32_source",
                "mnemonic": "lsls",
                "operands": (
                    {"type": "register", "name": "r6"},
                    {"type": "register", "name": "r6"},
                    {"type": "immediate", "value": 8},
                ),
            },
            {
                "side": "arm32_source",
                "mnemonic": "orrs",
                "operands": (
                    {"type": "register", "name": "r5"},
                    {"type": "register", "name": "r6"},
                ),
            },
        )
        paired = _pair_cache_integer_flag_effects(
            unit=SimpleNamespace(
                cache_start=0x1000,
                cache_end=0x1008,
                normalized_effects=source_effects,
            ),
            decoded={0x1000: shift, 0x1004: logical},
        )
        self.assertEqual(tuple(paired), (0x1000, 0x1004))

        shifted_source = {
            "side": "arm32_source",
            "mnemonic": "orrs",
            "operands": (
                {"type": "register", "name": "r0"},
                {"type": "register", "name": "r1"},
                {
                    "type": "register",
                    "name": "r2",
                    "shift_type": 2,
                    "shift_value": 12,
                },
            ),
        }
        shifted_cache = SimpleNamespace(
            mnemonic="orr",
            operands=(
                register(0),
                register(1),
                SimpleNamespace(
                    type=capstone.CS_OP_REG,
                    reg=2,
                    shift=SimpleNamespace(type=1, value=12),
                ),
            ),
            reg_name=lambda value: f"w{value}",
        )
        shifted_paired = _pair_cache_integer_flag_effects(
            unit=SimpleNamespace(
                cache_start=0x1100,
                cache_end=0x1104,
                normalized_effects=(shifted_source,),
            ),
            decoded={0x1100: shifted_cache},
        )
        self.assertEqual(tuple(shifted_paired), (0x1100,))
        shifted_mismatch = {
            **shifted_source,
            "operands": (
                *shifted_source["operands"][:-1],
                {**shifted_source["operands"][-1], "shift_value": 11},
            ),
        }
        self.assertEqual(
            _pair_cache_integer_flag_effects(
                unit=SimpleNamespace(
                    cache_start=0x1100,
                    cache_end=0x1104,
                    normalized_effects=(shifted_mismatch,),
                ),
                decoded={0x1100: shifted_cache},
            ),
            {},
        )

        engine = unicorn.Uc(unicorn.UC_ARCH_ARM64, unicorn.UC_MODE_ARM)
        engine.reg_write(arm64_const.UC_ARM64_REG_W6, 0x0180_0000)
        shifted = _project_arm32_integer_nzcv(
            engine=engine,
            effect={
                "mnemonic": "lsls",
                "operands": (
                    {"type": "register", "name": "r6"},
                    {"type": "register", "name": "r6"},
                    {"type": "immediate", "value": 8},
                ),
            },
            prior_nzcv=0x1000_0000,
        )
        self.assertEqual(shifted, 0xB000_0000)

        engine.reg_write(arm64_const.UC_ARM64_REG_W5, 0)
        engine.reg_write(arm64_const.UC_ARM64_REG_W6, 0x8000_0000)
        combined = _project_arm32_integer_nzcv(
            engine=engine,
            effect={
                "mnemonic": "orrs",
                "operands": (
                    {"type": "register", "name": "r5"},
                    {"type": "register", "name": "r6"},
                ),
            },
            prior_nzcv=shifted,
        )
        self.assertEqual(combined, 0xB000_0000)

        engine.reg_write(arm64_const.UC_ARM64_REG_W0, 0)
        engine.reg_write(arm64_const.UC_ARM64_REG_W1, 0)
        subtracted = _project_arm32_integer_nzcv(
            engine=engine,
            effect={
                "mnemonic": "sbcs",
                "operands": (
                    {"type": "register", "name": "r0"},
                    {"type": "register", "name": "r0"},
                    {"type": "register", "name": "r1"},
                ),
            },
            prior_nzcv=0,
        )
        self.assertEqual(subtracted, 0x8000_0000)

    def test_cache_operand_shift_flags_cover_arm32_register_count_edges(self) -> None:
        import capstone
        import unicorn
        from unicorn import arm64_const

        def register(index: int) -> SimpleNamespace:
            return SimpleNamespace(type=capstone.CS_OP_REG, reg=index)

        def instruction(mnemonic: str) -> SimpleNamespace:
            return SimpleNamespace(
                mnemonic=mnemonic,
                operands=(register(0), register(1), register(2)),
                reg_name=lambda value: f"w{value}",
            )

        def effect(mnemonic: str) -> dict[str, object]:
            return {
                "side": "arm32_source",
                "mnemonic": mnemonic,
                "operands": (
                    {"type": "register", "name": "r0"},
                    {"type": "register", "name": "r1"},
                    {"type": "register", "name": "r2"},
                ),
            }

        effects = tuple(
            effect(mnemonic) for mnemonic in ("lsls", "lsrs", "asrs", "rors")
        )
        paired = _pair_cache_integer_flag_effects(
            unit=SimpleNamespace(
                cache_start=0x1000,
                cache_end=0x1010,
                normalized_effects=effects,
            ),
            decoded={
                0x1000: instruction("lsl"),
                0x1004: instruction("lsr"),
                0x1008: instruction("asr"),
                0x100C: instruction("ror"),
            },
        )
        self.assertEqual(tuple(paired), (0x1000, 0x1004, 0x1008, 0x100C))

        two_operand = {
            "side": "arm32_source",
            "mnemonic": "rors",
            "operands": (
                {"type": "register", "name": "r1"},
                {"type": "register", "name": "r2"},
            ),
        }
        paired_two_operand = _pair_cache_integer_flag_effects(
            unit=SimpleNamespace(
                cache_start=0x1100,
                cache_end=0x1104,
                normalized_effects=(two_operand,),
            ),
            decoded={
                0x1100: SimpleNamespace(
                    mnemonic="rorv",
                    operands=(register(1), register(1), register(2)),
                    reg_name=lambda value: f"w{value}",
                )
            },
        )
        self.assertEqual(tuple(paired_two_operand), (0x1100,))

        engine = unicorn.Uc(unicorn.UC_ARCH_ARM64, unicorn.UC_MODE_ARM)
        cases = (
            ("lsls", 0x0000_0001, 0, 0x3000_0000),
            ("lsls", 0x0000_0001, 32, 0x7000_0000),
            ("lsls", 0x0000_0001, 33, 0x5000_0000),
            ("lsls", 0x0000_0001, 256, 0x3000_0000),
            ("lsrs", 0x8000_0000, 0, 0xB000_0000),
            ("lsrs", 0x8000_0000, 32, 0x7000_0000),
            ("lsrs", 0x8000_0000, 33, 0x5000_0000),
            ("lsrs", 0x8000_0000, 256, 0xB000_0000),
            ("asrs", 0x8000_0000, 0, 0xB000_0000),
            ("asrs", 0x8000_0000, 32, 0xB000_0000),
            ("asrs", 0x8000_0000, 33, 0xB000_0000),
            ("asrs", 0x8000_0000, 256, 0xB000_0000),
            ("rors", 0x0000_0001, 0, 0x3000_0000),
            ("rors", 0x0000_0001, 32, 0x1000_0000),
            ("rors", 0x0000_0001, 33, 0xB000_0000),
            ("rors", 0x0000_0001, 64, 0x1000_0000),
            ("rors", 0x0000_0001, 256, 0x3000_0000),
        )
        for mnemonic, source, count, expected in cases:
            with self.subTest(mnemonic=mnemonic, count=count):
                engine.reg_write(arm64_const.UC_ARM64_REG_W1, source)
                engine.reg_write(arm64_const.UC_ARM64_REG_W2, count)
                projected = _project_arm32_integer_nzcv(
                    engine=engine,
                    effect=effect(mnemonic),
                    prior_nzcv=0x3000_0000,
                )
                self.assertEqual(projected, expected)

    def test_cache_operand_rrx_flags_and_shift_pairing_fail_closed(self) -> None:
        import capstone
        import unicorn
        from unicorn import arm64_const

        def register(index: int) -> SimpleNamespace:
            return SimpleNamespace(type=capstone.CS_OP_REG, reg=index)

        immediate = SimpleNamespace(type=capstone.CS_OP_IMM, imm=1)
        cache_rrx = SimpleNamespace(
            mnemonic="extr",
            operands=(register(0), register(1), register(1), immediate),
            reg_name=lambda value: f"w{value}",
        )
        source_rrx = {
            "side": "arm32_source",
            "mnemonic": "rrxs",
            "operands": (
                {"type": "register", "name": "r0"},
                {"type": "register", "name": "r1"},
            ),
        }
        paired = _pair_cache_integer_flag_effects(
            unit=SimpleNamespace(
                cache_start=0x2000,
                cache_end=0x2004,
                normalized_effects=(source_rrx,),
            ),
            decoded={0x2000: cache_rrx},
        )
        self.assertEqual(tuple(paired), (0x2000,))

        shifted_source = {
            **source_rrx,
            "operands": (
                {"type": "register", "name": "r0"},
                {
                    "type": "register",
                    "name": "r1",
                    "shift_type": 7,
                    "shift_register": "r2",
                },
            ),
        }
        rejected = _pair_cache_integer_flag_effects(
            unit=SimpleNamespace(
                cache_start=0x2000,
                cache_end=0x2004,
                normalized_effects=(shifted_source,),
            ),
            decoded={0x2000: cache_rrx},
        )
        self.assertEqual(rejected, {})

        engine = unicorn.Uc(unicorn.UC_ARCH_ARM64, unicorn.UC_MODE_ARM)
        engine.reg_write(arm64_const.UC_ARM64_REG_W1, 1)
        self.assertEqual(
            _project_arm32_integer_nzcv(
                engine=engine,
                effect=source_rrx,
                prior_nzcv=0x3000_0000,
            ),
            0xB000_0000,
        )
        self.assertEqual(
            _project_arm32_integer_nzcv(
                engine=engine,
                effect=source_rrx,
                prior_nzcv=0x1000_0000,
            ),
            0x7000_0000,
        )

    def test_arm32_q_and_ge_projection_covers_saturation_and_lane_edges(self) -> None:
        def reg(name: str) -> dict[str, object]:
            return {"type": "register", "name": name}

        def imm(value: int) -> dict[str, object]:
            return {"type": "immediate", "value": value}

        def project(
            mnemonic: str,
            operands: tuple[dict[str, object], ...],
            *,
            r1: int,
            r2: int = 0,
            cpsr: int = 0xA000_0010,
        ) -> int | None:
            gprs = [0] * 15
            gprs[1], gprs[2] = r1, r2
            return _project_arm32_q_ge_unit(
                unit=SimpleNamespace(
                    normalized_effects=(
                        {
                            "side": "arm32_source",
                            "mnemonic": mnemonic,
                            "condition": "al",
                            "operands": operands,
                        },
                    )
                ),
                initial_cpsr=cpsr,
                initial_gprs=tuple(gprs),
            )

        three_registers = (reg("r0"), reg("r1"), reg("r2"))
        self.assertEqual(
            project("qadd", three_registers, r1=0x7FFF_FFFF, r2=1),
            0xA800_0010,
        )
        self.assertEqual(
            project("qadd", three_registers, r1=1, r2=1, cpsr=0xA800_0010),
            0xA800_0010,
        )
        self.assertEqual(
            project("qdadd", three_registers, r1=0, r2=0x4000_0000),
            0xA800_0010,
        )
        self.assertEqual(
            project("ssat", (reg("r0"), imm(8), reg("r1")), r1=128),
            0xA800_0010,
        )
        self.assertEqual(
            project("usat", (reg("r0"), imm(8), reg("r1")), r1=0xFFFF_FFFF),
            0xA800_0010,
        )

        self.assertEqual(
            project("sadd8", three_registers, r1=0x0180_FF7F, r2=0xFFFF_0001),
            0xA009_0010,
        )
        self.assertEqual(
            project("uadd8", three_registers, r1=0x00FF_00FF, r2=0x0100_FF01),
            0xA001_0010,
        )
        self.assertEqual(
            project("sasx", three_registers, r1=0xFFFF_0001, r2=0x0002_0001),
            0xA00C_0010,
        )
        self.assertEqual(
            project("usax", three_registers, r1=0xFFFF_0001, r2=0x0002_0001),
            0xA00C_0010,
        )
        self.assertEqual(mproj_cpsr_with_ge(0xF80F_0010, 5), 0xF805_0010)
        with self.assertRaises(MprojCacheError):
            mproj_cpsr_with_ge(0, 16)

    def test_arm32_q_ge_projection_and_recipes_fail_closed_and_track_liveness(self) -> None:
        operands = (
            {"type": "register", "name": "r0"},
            {"type": "register", "name": "r1"},
            {"type": "register", "name": "r2"},
        )
        rejected = _project_arm32_q_ge_unit(
            unit=SimpleNamespace(
                normalized_effects=(
                    {
                        "side": "arm32_source",
                        "mnemonic": "mov",
                        "register_writes": ("r1",),
                    },
                    {
                        "side": "arm32_source",
                        "mnemonic": "qadd",
                        "operands": operands,
                    },
                )
            ),
            initial_cpsr=0,
            initial_gprs=(0,) * 15,
        )
        conditional = _project_arm32_q_ge_unit(
            unit=SimpleNamespace(
                normalized_effects=(
                    {
                        "side": "arm32_source",
                        "mnemonic": "qadd",
                        "condition": "ne",
                        "operands": operands,
                    },
                )
            ),
            initial_cpsr=0,
            initial_gprs=(0,) * 15,
        )
        self.assertIsNone(rejected)
        self.assertIsNone(conditional)

        selected = _project_arm32_sel_unit(
            unit=SimpleNamespace(
                normalized_effects=(
                    {
                        "side": "arm32_source",
                        "mnemonic": "sel",
                        "operands": operands,
                    },
                )
            ),
            initial_cpsr=mproj_cpsr_with_ge(0, 0b0101),
            initial_gprs=(0, 0x1122_3344, 0xAABB_CCDD, *([0] * 12)),
        )
        self.assertEqual(selected, (0, 0xAA22_CC44))

        rejected_sel = _project_arm32_sel_unit(
            unit=SimpleNamespace(
                normalized_effects=(
                    {
                        "side": "arm32_source",
                        "mnemonic": "msr",
                        "register_writes": ("cpsr",),
                    },
                    {
                        "side": "arm32_source",
                        "mnemonic": "sel",
                        "operands": operands,
                    },
                )
            ),
            initial_cpsr=0,
            initial_gprs=(0,) * 15,
        )
        self.assertIsNone(rejected_sel)

        obligations = _relevant_state_obligations(
            (
                {
                    "side": "arm32_source",
                    "mnemonic": "sel",
                    "register_reads": ("cpsr", "r1", "r2"),
                    "register_writes": ("r0",),
                },
            )
        )
        families = {item["recipe_family"] for item in obligations}
        classes = set(obligations[0]["relevance_classes"])
        self.assertTrue({"cpsr_ge:0", "cpsr_ge:5", "cpsr_ge:a", "cpsr_ge:f"} <= families)
        self.assertIn("guest_cpsr_ge_lane_live", classes)

    def test_executable_integer_flag_steps_run_arm32_edge_semantics(self) -> None:
        import unicorn
        from unicorn import arm64_const, arm_const

        code = 0x10_0000
        done = code + 0x1000
        state_address = 0x20_0000
        cases = (
            ("adds", (0, 0xFFFF_FFFF, 1), 0, 0x6000_0000, False),
            ("subs", (0, 0, 1), 0, 0x8000_0000, False),
            ("orrs", (0, 0, 0), 0x3000_0000, 0x7000_0000, False),
            ("lsls", (0, 1, 32), 0x1000_0000, 0x7000_0000, False),
            ("asrs", (0, 0x8000_0000, 32), 0x1000_0000, 0xB000_0000, False),
            ("rrxs", (0, 1), 0x3000_0000, 0xB000_0000, False),
            ("lsls", (0, 0x8000_0001, 0), 0x3000_0000, 0xB000_0000, True),
            ("lsls", (0, 1, 32), 0x1000_0000, 0x7000_0000, True),
            ("lsls", (0, 1, 33), 0x3000_0000, 0x5000_0000, True),
            ("lsrs", (0, 0x8000_0000, 32), 0x1000_0000, 0x7000_0000, True),
            ("lsrs", (0, 0x8000_0000, 33), 0x3000_0000, 0x5000_0000, True),
            ("asrs", (0, 0x8000_0000, 33), 0x1000_0000, 0xB000_0000, True),
            ("rors", (0, 0x8000_0001, 32), 0x1000_0000, 0xB000_0000, True),
            ("rors", (0, 0x8000_0001, 0x100), 0x3000_0000, 0xB000_0000, True),
        )
        for index, (mnemonic, values, prior, expected, register_amount) in enumerate(cases):
            operands = tuple(
                {"type": "register", "name": f"r{operand_index}"}
                for operand_index in range(len(values))
            )
            if mnemonic in {"lsls", "lsrs", "asrs", "rors"} and not register_amount:
                operands = (
                    {"type": "register", "name": "r0"},
                    {"type": "register", "name": "r1"},
                    {"type": "immediate", "value": values[2]},
                )
            artifact = build_mproj_executable_integer_flag_step_repair(
                effect={
                    "effect_id": str(index),
                    "mnemonic": mnemonic,
                    "operands": operands,
                },
                original_cache_bytes=bytes.fromhex("1f2003d5"),
                sidecar_address=code,
                state_address=state_address,
            )
            self.assertIsNotNone(artifact)
            self.assertLessEqual(len(artifact.sidecar_bytes), 0x100)
            engine = unicorn.Uc(unicorn.UC_ARCH_ARM64, unicorn.UC_MODE_ARM)
            engine.mem_map(code, 0x2000)
            engine.mem_map(state_address, 0x1000)
            engine.mem_write(code, artifact.sidecar_bytes)
            image = bytearray(0x40)
            image[:8] = prior.to_bytes(8, "little")
            for operand_index, value in enumerate(values):
                start = 8 * (operand_index + 1)
                image[start:start + 8] = value.to_bytes(8, "little")
            engine.mem_write(state_address, bytes(image))
            engine.reg_write(arm64_const.UC_ARM64_REG_X19, done)
            engine.emu_start(
                code, done, count=artifact.instruction_count + 1
            )
            self.assertEqual(
                engine.reg_read(arm64_const.UC_ARM64_REG_NZCV) & 0xF000_0000,
                expected,
                (mnemonic, values, register_amount),
            )

        rejected = build_mproj_executable_integer_flag_step_repair(
            effect={
                "effect_id": "near-miss",
                "mnemonic": "orrs",
                "operands": (
                    {
                        "type": "register", "name": "r0",
                        "shift_type": 1,
                        "shift_value": 3,
                    },
                    {"type": "register", "name": "r1"},
                ),
            },
            original_cache_bytes=bytes.fromhex("1f2003d5"),
            sidecar_address=code,
            state_address=state_address,
        )
        self.assertIsNone(rejected)

        opcodes = {
            "ands": 0,
            "eors": 1,
            "tst": 8,
            "teq": 9,
            "cmp": 10,
            "orrs": 12,
            "bics": 14,
            "mvns": 15,
        }
        immediate_shift_bits = {1: 2, 2: 0, 3: 1, 4: 3, 5: 3}
        register_shift_bits = {6: 2, 7: 0, 8: 1, 9: 3}

        def arm_writer_bytes(
            mnemonic: str,
            operands: tuple[dict[str, object], ...],
        ) -> bytes:
            destination = int(str(operands[0]["name"])[1:])
            right = operands[-1]
            right_register = int(str(right["name"])[1:])
            if mnemonic in {"tst", "teq", "cmp"}:
                left = destination
                destination = 0
            elif mnemonic == "mvns":
                left = 0
            else:
                left_operand = operands[0] if len(operands) == 2 else operands[1]
                left = int(str(left_operand["name"])[1:])
            shift_type = int(right["shift_type"])
            if shift_type in register_shift_bits:
                count = int(str(right["shift_register"])[1:])
                operand2 = (
                    (count << 8)
                    | (register_shift_bits[shift_type] << 5)
                    | (1 << 4)
                    | right_register
                )
            else:
                amount = int(right["shift_value"])
                encoded_amount = (
                    0 if shift_type in {1, 3, 5} and amount in {0, 32}
                    else amount
                )
                operand2 = (
                    (encoded_amount << 7)
                    | (immediate_shift_bits[shift_type] << 5)
                    | right_register
                )
            word = (
                0xE000_0000
                | (opcodes[mnemonic] << 21)
                | (1 << 20)
                | (left << 16)
                | (destination << 12)
                | operand2
            )
            return word.to_bytes(4, "little")

        shifted_cases = (
            ("ands", 2, 1, None, (0, 0xFFFF_FFFF, 0x8000_0000), 0x1000_0000),
            ("bics", 3, 32, None, (0, 0xFFFF_FFFF, 0x8000_0000), 0x1000_0000),
            ("eors", 1, 32, None, (0, 0, 0x8000_0000), 0x1000_0000),
            ("orrs", 4, 1, None, (0, 0, 1), 0x1000_0000),
            ("mvns", 5, 0, None, (0, 1), 0x3000_0000),
            ("tst", 7, None, 0, (0xFFFF_FFFF, 1), 0x3000_0000),
            ("teq", 8, None, 32, (0, 0x8000_0000), 0x1000_0000),
            ("cmp", 3, 1, None, (0x7FFF_FFFF, 0xFFFF_FFFE), 0),
            ("orrs", 6, None, 33, (0, 0, 0x8000_0000), 0x1000_0000),
            ("orrs", 9, None, 256, (0, 0, 1), 0x3000_0000),
        )
        arm_code = 0x30_0000
        for case_index, (
            mnemonic,
            shift_type,
            shift_value,
            register_count,
            values,
            prior,
        ) in enumerate(shifted_cases):
            with self.subTest(shifted_logical=mnemonic, count=register_count):
                operands = tuple(
                    {"type": "register", "name": f"r{operand_index}"}
                    for operand_index in range(len(values))
                )
                shifted_right = {**operands[-1], "shift_type": shift_type}
                if register_count is None:
                    shifted_right["shift_value"] = shift_value
                else:
                    shifted_right["shift_register"] = "r3"
                operands = (*operands[:-1], shifted_right)

                arm = unicorn.Uc(unicorn.UC_ARCH_ARM, unicorn.UC_MODE_ARM)
                arm.mem_map(arm_code, 0x1000)
                arm.mem_write(arm_code, arm_writer_bytes(mnemonic, operands))
                for operand_index, value in enumerate(values):
                    arm.reg_write(
                        getattr(
                            arm_const,
                            f"UC_ARM_REG_R{operand_index}",
                        ),
                        value,
                    )
                if register_count is not None:
                    arm.reg_write(arm_const.UC_ARM_REG_R3, register_count)
                arm.reg_write(arm_const.UC_ARM_REG_CPSR, prior | 0x10)
                arm.emu_start(arm_code, arm_code + 4, count=1)
                arm_nzcv = (
                    arm.reg_read(arm_const.UC_ARM_REG_CPSR)
                    & 0xF000_0000
                )

                artifact = build_mproj_executable_integer_flag_step_repair(
                    effect={
                        "effect_id": f"shifted-{case_index}",
                        "mnemonic": mnemonic,
                        "operands": operands,
                    },
                    original_cache_bytes=bytes.fromhex("1f2003d5"),
                    sidecar_address=code,
                    state_address=state_address,
                )
                self.assertIsNotNone(artifact)
                self.assertLessEqual(len(artifact.sidecar_bytes), 0x100)
                native = unicorn.Uc(
                    unicorn.UC_ARCH_ARM64, unicorn.UC_MODE_ARM
                )
                native.mem_map(code, 0x2000)
                native.mem_map(state_address, 0x1000)
                native.mem_write(code, artifact.sidecar_bytes)
                image = bytearray(0x40)
                image[:8] = prior.to_bytes(8, "little")
                for operand_index, value in enumerate(values):
                    start = 8 * (operand_index + 1)
                    image[start:start + 8] = value.to_bytes(8, "little")
                if register_count is not None:
                    start = 8 * (len(values) + 1)
                    image[start:start + 8] = register_count.to_bytes(8, "little")
                native.mem_write(state_address, bytes(image))
                native.reg_write(arm64_const.UC_ARM64_REG_X19, done)
                native.emu_start(
                    code, done, count=artifact.instruction_count + 1
                )
                self.assertEqual(
                    native.reg_read(arm64_const.UC_ARM64_REG_NZCV)
                    & 0xF000_0000,
                    arm_nzcv,
                )

        immediate_cases = (
            ("tst", (0xFFFF_FFFF, 1), 0, 1, "preserve", 0x3000_0000),
            ("ands", (0, 0xFFFF_FFFF, 0x8000_0000), 1, 2, 1, 0),
        )
        for case_index, (
            mnemonic,
            values,
            rotate,
            immediate_byte,
            carry_owner,
            prior,
        ) in enumerate(immediate_cases):
            with self.subTest(logical_immediate=mnemonic, rotate=rotate):
                operands = tuple(
                    {"type": "register", "name": f"r{operand_index}"}
                    for operand_index in range(len(values) - 1)
                ) + ({"type": "immediate", "value": values[-1]},)
                destination = 0
                left = 0 if mnemonic == "tst" else 1
                word = (
                    0xE000_0000
                    | (1 << 25)
                    | (opcodes[mnemonic] << 21)
                    | (1 << 20)
                    | (left << 16)
                    | (destination << 12)
                    | (rotate << 8)
                    | immediate_byte
                )
                arm = unicorn.Uc(unicorn.UC_ARCH_ARM, unicorn.UC_MODE_ARM)
                arm.mem_map(arm_code, 0x1000)
                arm.mem_write(arm_code, word.to_bytes(4, "little"))
                for operand_index, value in enumerate(values[:-1]):
                    arm.reg_write(
                        getattr(arm_const, f"UC_ARM_REG_R{operand_index}"),
                        value,
                    )
                arm.reg_write(arm_const.UC_ARM_REG_CPSR, prior | 0x10)
                arm.emu_start(arm_code, arm_code + 4, count=1)
                arm_nzcv = (
                    arm.reg_read(arm_const.UC_ARM_REG_CPSR) & 0xF000_0000
                )

                artifact = build_mproj_executable_integer_flag_step_repair(
                    effect={
                        "effect_id": f"immediate-{case_index}",
                        "mnemonic": mnemonic,
                        "operands": operands,
                        "logical_immediate_carry": carry_owner,
                    },
                    original_cache_bytes=bytes.fromhex("1f2003d5"),
                    sidecar_address=code,
                    state_address=state_address,
                )
                self.assertIsNotNone(artifact)
                native = unicorn.Uc(
                    unicorn.UC_ARCH_ARM64, unicorn.UC_MODE_ARM
                )
                native.mem_map(code, 0x2000)
                native.mem_map(state_address, 0x1000)
                native.mem_write(code, artifact.sidecar_bytes)
                image = bytearray(0x40)
                image[:8] = prior.to_bytes(8, "little")
                for operand_index, value in enumerate(values):
                    start = 8 * (operand_index + 1)
                    image[start:start + 8] = value.to_bytes(8, "little")
                native.mem_write(state_address, bytes(image))
                native.reg_write(arm64_const.UC_ARM64_REG_X19, done)
                native.emu_start(
                    code, done, count=artifact.instruction_count + 1
                )
                self.assertEqual(
                    native.reg_read(arm64_const.UC_ARM64_REG_NZCV)
                    & 0xF000_0000,
                    arm_nzcv,
                )

    def test_executable_nzcv_chain_sidecar_matches_reference_semantics(self) -> None:
        import unicorn
        from unicorn import arm64_const

        effects = (
            {
                "side": "arm32_source",
                "mnemonic": "movs",
                "effect_id": "6" * 64,
                "isa_state": "thumb",
                "size": 2,
                "operands": (
                    {"type": "register", "name": "r3"},
                    {"type": "immediate", "value": 0x80},
                ),
            },
            {
                "side": "arm32_source",
                "mnemonic": "lsls",
                "effect_id": "7" * 64,
                "isa_state": "thumb",
                "size": 2,
                "operands": (
                    {"type": "register", "name": "r3"},
                    {"type": "register", "name": "r3"},
                    {"type": "immediate", "value": 2},
                ),
            },
            {
                "side": "arm32_source",
                "mnemonic": "movs",
                "effect_id": "8" * 64,
                "isa_state": "thumb",
                "size": 2,
                "operands": (
                    {"type": "register", "name": "r2"},
                    {"type": "immediate", "value": 0},
                ),
            },
        )
        unit = SimpleNamespace(unit_id="9" * 64, normalized_effects=effects)
        prelude = 0x10_0000
        postlude = prelude + 0x1000
        done = prelude + 0x2000
        state_address = 0x20_0000
        original_entry = 0x30_0000
        artifact = build_mproj_executable_nzcv_repair(
            unit=unit,
            original_cache_bytes=bytes.fromhex("1f2003d5"),
            prelude_address=prelude,
            postlude_address=postlude,
            state_address=state_address,
            original_entry_address=original_entry,
        )
        self.assertIsNotNone(artifact)
        engine = unicorn.Uc(unicorn.UC_ARCH_ARM64, unicorn.UC_MODE_ARM)
        for address in (prelude, state_address, original_entry):
            engine.mem_map(address, 0x1000, unicorn.UC_PROT_ALL)
        engine.mem_map(postlude, 0x2000, unicorn.UC_PROT_ALL)
        engine.mem_write(postlude, artifact.postlude_bytes)
        engine.mem_write(original_entry, bytes.fromhex("1f2003d5"))
        initial = 0x3000_0000
        engine.mem_write(state_address, initial.to_bytes(8, "little"))
        engine.reg_write(arm64_const.UC_ARM64_REG_NZCV, initial)
        self.assertEqual(
            int.from_bytes(engine.mem_read(state_address, 8), "little")
            & 0xF000_0000,
            initial,
        )
        engine.reg_write(arm64_const.UC_ARM64_REG_NZCV, 0xA000_0000)
        engine.reg_write(arm64_const.UC_ARM64_REG_X19, done)
        engine.emu_start(postlude, done, count=artifact.instruction_count + 1)
        expected = artifact.plan.apply(
            initial_cpsr=initial,
            cache_cpsr=0x10,
            final_gprs=(0,) * 15,
        )
        self.assertEqual(
            engine.reg_read(arm64_const.UC_ARM64_REG_NZCV) & 0xF000_0000,
            expected & 0xF000_0000,
        )
        record = artifact.as_record()
        self.assertEqual(record["original_cache_bytes"], "1f2003d5")
        self.assertNotEqual(record["rewritten_bytes"], record["original_cache_bytes"])

        compare_unit = SimpleNamespace(
            unit_id="a" * 64,
            normalized_effects=(
                {
                    "side": "arm32_source",
                    "mnemonic": "cmp",
                    "effect_id": "b" * 64,
                    "operands": (
                        {"type": "register", "name": "r0"},
                        {"type": "immediate", "value": 0x8000_0000},
                    ),
                    "register_writes": ("cpsr",),
                },
            ),
        )
        compare_artifact = build_mproj_executable_nzcv_repair(
            unit=compare_unit,
            original_cache_bytes=bytes.fromhex("1f2003d5"),
            prelude_address=prelude,
            postlude_address=postlude,
            state_address=state_address,
            original_entry_address=original_entry,
        )
        self.assertIsNotNone(compare_artifact)
        compare_engine = unicorn.Uc(unicorn.UC_ARCH_ARM64, unicorn.UC_MODE_ARM)
        compare_engine.mem_map(postlude, 0x2000, unicorn.UC_PROT_ALL)
        compare_engine.mem_write(postlude, compare_artifact.postlude_bytes)
        compare_engine.reg_write(arm64_const.UC_ARM64_REG_X0, 0x7FFF_FFFF)
        compare_engine.reg_write(arm64_const.UC_ARM64_REG_NZCV, 0)
        compare_engine.reg_write(arm64_const.UC_ARM64_REG_X19, done)
        compare_engine.emu_start(
            postlude,
            done,
            count=compare_artifact.instruction_count + 1,
        )
        self.assertEqual(
            compare_engine.reg_read(arm64_const.UC_ARM64_REG_NZCV)
            & 0xF000_0000,
            0x9000_0000,
        )

from __future__ import annotations

import unittest
from types import SimpleNamespace

from armport.mproj_campaign import (
    generate_mproj_state_recipes,
    materialize_mproj_generated_state,
)
from armport.mproj_cfg import build_directed_path_recipes
from armport.mproj_dispatcher import MprojDispatchKey, MprojIsaState
from armport.mproj_emulator import (
    GUEST_DATA_BASE,
    GUEST_REGION_SIZE,
    GUEST_STACK_BASE,
)
from armport.mproj_bridge import MprojCacheError
from armport.mproj_unit_campaign import (
    _materialize_bounded_stack_state,
    _materialize_directed_path_state,
    _materialize_memory_access_state,
    _materialize_unit_campaign_state,
)
from armport.mproj_verification_ir import MprojSourceInstruction


class MprojDirectedCfgMemoryTests(unittest.TestCase):
    def test_directed_memory_planner_honors_fixed_recipe_registers(self) -> None:
        base_recipe = generate_mproj_state_recipes(0x4E5334)[0]
        load_address = {
            "coefficients": {"r1": 1},
            "constant": 568,
        }
        load = {
            "access_engine_version": "paired-ordered-events-v3-per-event-restart",
            "access_event_ordinal": 0,
            "access_size": 4,
            "source_address": {
                "base": "r1", "index": None, "displacement": 568,
                "scale": 1, "shift_type": 0, "shift_value": 0,
            },
            "source_entry_address_equation": load_address,
            "fault_id": "a" * 64,
            "source_condition": "al",
        }
        derived = {
            **load,
            "access_event_ordinal": 1,
            "access_size": 16,
            "source_address": {
                "base": "r3", "index": None, "displacement": 0,
                "scale": 1, "shift_type": 0, "shift_value": 0,
            },
            "source_entry_address_equation": {
                "coefficients": {"r2": 32},
                "constant": 0,
                "load_coefficients": {"0": 1},
                "load_materializations": [{
                    "ordinal": 0,
                    "destination_register": "r2",
                    "width": 4,
                    "address_equation": load_address,
                }],
                "load_value_model": "per-load-ssa-v1",
            },
            "fault_id": "b" * 64,
        }

        class Runner:
            elf_regions = ()

            @staticmethod
            def materialize_writable_elf_state(state, *, pattern):
                return state

            @staticmethod
            def prepared_source_accesses(_unit):
                return (load, derived)

        fixed = {1: GUEST_DATA_BASE + 0xEC8, 2: 0}
        state = _materialize_unit_campaign_state(
            runner=Runner(),
            unit=SimpleNamespace(
                memory_accesses=(load, derived),
                normalized_effects=(),
                pairing_proof={},
            ),
            entry_key=MprojDispatchKey(0x1000, MprojIsaState.ARM, 0),
            recipe=base_recipe,
            fixed_gpr_overrides=fixed,
        )
        self.assertEqual(state.boundary.gpr_r0_r14[1], fixed[1])
        self.assertEqual(state.boundary.gpr_r0_r14[2], fixed[2])
        guest_data = next(item for item in state.memory if item.name == "guest_data")
        offset = fixed[1] + 568 - guest_data.start
        loaded = int.from_bytes(guest_data.data[offset:offset + 4], "little")
        derived_address = (fixed[2] * 32 + loaded) & 0xFFFF_FFFF
        self.assertTrue(
            any(
                item.start <= derived_address
                and derived_address + 16 <= item.start + len(item.data)
                for item in state.memory
            )
        )

        conflicting = {
            **load,
            "source_entry_address_equation": {
                **load_address,
                "register_materializations": [{
                    "ordinal": 0,
                    "register": "r1",
                    "value": 0,
                    "reason": "shift_zero_source",
                }],
            },
        }
        with self.assertRaisesRegex(
            MprojCacheError, "register materialization values conflict"
        ):
            _materialize_memory_access_state(
                state=materialize_mproj_generated_state(
                    key=MprojDispatchKey(0x1000, MprojIsaState.ARM, 0),
                    recipe=base_recipe,
                ),
                accesses=(conflicting,),
                fixed_gpr_overrides=fixed,
            )

    def test_directed_cfg_recipe_patches_dynamic_ldr_for_compare(self) -> None:
        instructions = tuple(
            MprojSourceInstruction(0x1B00 + ordinal * 4, MprojIsaState.ARM, 4)
            for ordinal in range(3)
        )
        effects = (
            {
                "side": "arm32_source", "mnemonic": "ldr",
                "register_reads": ["r4"], "register_writes": ["r0"],
                "operands": [
                    {"type": "register", "name": "r0"},
                    {
                        "type": "memory", "base": "r4", "index": None,
                        "displacement": 20, "scale": 1,
                        "shift_type": 0, "shift_value": 0,
                    },
                ],
                "writeback": False,
            },
            {
                "side": "arm32_source", "mnemonic": "cmp",
                "register_reads": ["r0"], "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r0"},
                    {"type": "immediate", "value": 8},
                ],
                "flags": {"writes_nzcv": True},
            },
            {
                "side": "arm32_source", "mnemonic": "beq",
                "register_reads": ["cpsr"], "register_writes": ["pc"],
                "operands": [],
                "control_flow": {
                    "kind": "conditional_direct_branch", "mnemonic": "beq",
                    "target_guest_pc": 0x1C00,
                },
            },
        )
        recipes, rejected = build_directed_path_recipes(
            source_instructions=instructions, effects=effects
        )
        self.assertEqual(rejected, ())
        taken = next(item for item in recipes if item.desired_outcome == "taken")
        base_offset = 5 * 0x1000
        self.assertEqual(
            dict(taken.gpr_overrides)[4],
            GUEST_DATA_BASE + base_offset,
        )
        self.assertEqual(
            dict(taken.guest_data_u32_overrides)[base_offset + 20],
            8,
        )

    def test_directed_cfg_recipe_uses_constant_shifted_load_index(self) -> None:
        def solve(
            *, base_register: str, index_register: str,
            shift: str, seed: int, amount: int,
        ):
            instructions = tuple(
                MprojSourceInstruction(
                    0x1C80 + ordinal * 4, MprojIsaState.ARM, 4
                )
                for ordinal in range(5)
            )
            effects = (
                {
                    "side": "arm32_source", "mnemonic": "movs",
                    "register_reads": [],
                    "register_writes": [index_register, "cpsr"],
                    "operands": [
                        {"type": "register", "name": index_register},
                        {"type": "immediate", "value": seed},
                    ],
                },
                {
                    "side": "arm32_source", "mnemonic": shift,
                    "register_reads": [index_register],
                    "register_writes": [index_register, "cpsr"],
                    "operands": [
                        {"type": "register", "name": index_register},
                        {"type": "register", "name": index_register},
                        {"type": "immediate", "value": amount},
                    ],
                },
                {
                    "side": "arm32_source", "mnemonic": "ldr",
                    "register_reads": [base_register, index_register],
                    "register_writes": ["r0"],
                    "operands": [
                        {"type": "register", "name": "r0"},
                        {
                            "type": "memory", "base": base_register,
                            "index": index_register, "displacement": 0,
                            "scale": 1, "shift_type": 0, "shift_value": 0,
                        },
                    ],
                    "writeback": False,
                },
                {
                    "side": "arm32_source", "mnemonic": "cmp",
                    "register_reads": ["r0"], "register_writes": ["cpsr"],
                    "operands": [
                        {"type": "register", "name": "r0"},
                        {"type": "immediate", "value": 0},
                    ],
                    "flags": {"writes_nzcv": True},
                },
                {
                    "side": "arm32_source", "mnemonic": "beq",
                    "register_reads": ["cpsr"], "register_writes": ["pc"],
                    "operands": [],
                    "control_flow": {
                        "kind": "conditional_direct_branch",
                        "mnemonic": "beq", "target_guest_pc": 0x1D80,
                    },
                },
            )
            return instructions, effects, build_directed_path_recipes(
                source_instructions=instructions, effects=effects
            )

        for case in (
            {"base_register": "r5", "index_register": "r4",
             "shift": "lsls", "seed": 234, "amount": 1},
            {"base_register": "r7", "index_register": "r2",
             "shift": "lsrs", "seed": 288, "amount": 2},
        ):
            with self.subTest(case=case):
                _, _, (recipes, rejected) = solve(**case)
                self.assertEqual(rejected, ())
                self.assertEqual(
                    {item.desired_outcome for item in recipes},
                    {"taken", "fallthrough"},
                )
                taken = next(
                    item for item in recipes
                    if item.desired_outcome == "taken"
                )
                self.assertIn(
                    0, dict(taken.guest_data_u32_overrides).values()
                )

        instructions, effects, _ = solve(
            base_register="r5", index_register="r4",
            shift="lsls", seed=234, amount=1,
        )
        dynamic_shift = list(effects)
        dynamic_shift[1] = {
            **dynamic_shift[1],
            "mnemonic": "lsl",
            "register_reads": ["r4", "r3"],
            "register_writes": ["r4"],
            "operands": [
                {"type": "register", "name": "r4"},
                {"type": "register", "name": "r4"},
                {"type": "register", "name": "r3"},
            ],
        }
        near_miss, near_miss_rejected = build_directed_path_recipes(
            source_instructions=instructions, effects=tuple(dynamic_shift)
        )
        self.assertEqual(near_miss, ())
        self.assertEqual(len(near_miss_rejected), 2)

    def test_directed_cfg_recipe_accounts_for_push_stack_prefix(self) -> None:
        instructions = tuple(
            MprojSourceInstruction(0x1D00 + ordinal * 4, MprojIsaState.ARM, 4)
            for ordinal in range(4)
        )
        effects = (
            {
                "effect_id": "a" * 64,
                "side": "arm32_source", "guest_pc": "0x1d00",
                "isa_state": "arm", "mnemonic": "push",
                "register_reads": ["sp", "r4", "r5"],
                "register_writes": ["sp"],
                "operands": [
                    {"type": "register", "name": "r4"},
                    {"type": "register", "name": "r5"},
                ],
                "writeback": True,
            },
            {
                "effect_id": "b" * 64,
                "side": "arm32_source", "guest_pc": "0x1d04",
                "isa_state": "arm", "mnemonic": "ldr",
                "register_reads": ["sp"], "register_writes": ["r0"],
                "operands": [
                    {"type": "register", "name": "r0"},
                    {
                        "type": "memory", "base": "sp", "index": None,
                        "displacement": 8, "scale": 1,
                        "shift_type": 0, "shift_value": 0,
                    },
                ],
                "writeback": False,
            },
            {
                "effect_id": "c" * 64,
                "side": "arm32_source", "guest_pc": "0x1d08",
                "isa_state": "arm", "mnemonic": "cmp",
                "register_reads": ["r0"], "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r0"},
                    {"type": "immediate", "value": 0},
                ],
                "flags": {"writes_nzcv": True},
            },
            {
                "effect_id": "d" * 64,
                "side": "arm32_source", "guest_pc": "0x1d0c",
                "isa_state": "arm", "mnemonic": "beq",
                "register_reads": ["cpsr"], "register_writes": ["pc"],
                "operands": [],
                "control_flow": {
                    "kind": "conditional_direct_branch", "mnemonic": "beq",
                    "target_guest_pc": 0x1E00,
                },
            },
        )
        recipes, rejected = build_directed_path_recipes(
            source_instructions=instructions, effects=effects
        )
        self.assertEqual(rejected, ())
        taken = next(item for item in recipes if item.desired_outcome == "taken")
        self.assertEqual(dict(taken.guest_stack_u32_overrides), {0x8000: 0})

    def test_directed_cfg_recipe_patches_exact_writable_elf_load(self) -> None:
        instructions = tuple(
            MprojSourceInstruction(0x2400 + ordinal * 4, MprojIsaState.ARM, 4)
            for ordinal in range(5)
        )
        literal_effect_id = "a" * 64
        effects = (
            {
                "side": "arm32_source", "effect_id": literal_effect_id,
                "guest_pc": "0x2400", "isa_state": "arm", "mnemonic": "ldr",
                "register_reads": ["pc"], "register_writes": ["r3"],
                "operands": [
                    {"type": "register", "name": "r3"},
                    {
                        "type": "memory", "base": "pc", "index": None,
                        "displacement": 0, "scale": 1,
                        "shift_type": 0, "shift_value": 0,
                    },
                ],
            },
            {
                "side": "arm32_source", "guest_pc": "0x2404",
                "isa_state": "arm", "mnemonic": "add",
                "register_reads": ["pc", "r3"], "register_writes": ["r3"],
                "operands": [
                    {"type": "register", "name": "r3"},
                    {"type": "register", "name": "pc"},
                    {"type": "register", "name": "r3"},
                ],
            },
            {
                "side": "arm32_source", "guest_pc": "0x2408",
                "isa_state": "arm", "mnemonic": "ldr",
                "register_reads": ["r3"], "register_writes": ["r0"],
                "operands": [
                    {"type": "register", "name": "r0"},
                    {
                        "type": "memory", "base": "r3", "index": None,
                        "displacement": 0, "scale": 1,
                        "shift_type": 0, "shift_value": 0,
                    },
                ],
            },
            {
                "side": "arm32_source", "guest_pc": "0x240c",
                "isa_state": "arm", "mnemonic": "cmp",
                "register_reads": ["r0"], "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r0"},
                    {"type": "immediate", "value": 8},
                ],
            },
            {
                "side": "arm32_source", "guest_pc": "0x2410",
                "isa_state": "arm", "mnemonic": "beq",
                "register_reads": ["cpsr"], "register_writes": ["pc"],
                "operands": [],
                "control_flow": {
                    "kind": "conditional_direct_branch", "mnemonic": "beq",
                    "target_guest_pc": 0x2500,
                },
            },
            {
                "side": "architectural_contract",
                "kind": "immutable_literal_address_materialization",
                "materialization_kind": "literal_value",
                "source_effect_id": literal_effect_id,
                "literal_bytes": "f40f0000",
            },
        )
        recipes, rejected = build_directed_path_recipes(
            source_instructions=instructions,
            effects=effects,
            writable_elf_ranges=((0x3400, 0x3500),),
        )
        self.assertEqual(rejected, ())
        taken = next(item for item in recipes if item.desired_outcome == "taken")
        self.assertEqual(dict(taken.elf_memory_u32_overrides), {0x3400: 8})
        state = materialize_mproj_generated_state(
            key=MprojDispatchKey(0x2400, MprojIsaState.ARM, 0),
            recipe=generate_mproj_state_recipes(0x4E5334)[0],
        )
        materialized = _materialize_directed_path_state(
            state=state, recipe=taken
        )
        self.assertEqual(
            {item.address: item.data for item in materialized.elf_memory_patches},
            {0x3400: (8).to_bytes(4, "little")},
        )
        near_miss, near_miss_rejected = build_directed_path_recipes(
            source_instructions=instructions,
            effects=effects,
            writable_elf_ranges=((0x3500, 0x3600),),
        )
        self.assertEqual(near_miss, ())
        self.assertEqual(len(near_miss_rejected), 2)

    def test_directed_cfg_recipe_resolves_pc_relative_elf_chain(self) -> None:
        instructions = tuple(
            MprojSourceInstruction(0x3000 + ordinal * 4, MprojIsaState.ARM, 4)
            for ordinal in range(5)
        )
        literal_value = 0x1FF4
        effects = (
            {
                "side": "arm32_source", "guest_pc": "0x3000",
                "isa_state": "arm", "mnemonic": "ldr",
                "register_reads": ["pc"], "register_writes": ["r3"],
                "operands": [
                    {"type": "register", "name": "r3"},
                    {
                        "type": "memory", "base": "pc", "index": None,
                        "displacement": 0x100, "scale": 1,
                        "shift_type": 0, "shift_value": 0,
                    },
                ],
                "writeback": False,
            },
            {
                "side": "arm32_source", "guest_pc": "0x3004",
                "isa_state": "arm", "mnemonic": "add",
                "register_reads": ["pc", "r3"], "register_writes": ["r3"],
                "operands": [
                    {"type": "register", "name": "r3"},
                    {"type": "register", "name": "pc"},
                    {"type": "register", "name": "r3"},
                ],
                "writeback": False,
            },
            {
                "side": "arm32_source", "guest_pc": "0x3008",
                "isa_state": "arm", "mnemonic": "ldr",
                "register_reads": ["r3"], "register_writes": ["r0"],
                "operands": [
                    {"type": "register", "name": "r0"},
                    {
                        "type": "memory", "base": "r3", "index": None,
                        "displacement": 0, "scale": 1,
                        "shift_type": 0, "shift_value": 0,
                    },
                ],
                "writeback": False,
            },
            {
                "side": "arm32_source", "guest_pc": "0x300c",
                "isa_state": "arm", "mnemonic": "cmp",
                "register_reads": ["r0"], "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r0"},
                    {"type": "immediate", "value": 8},
                ],
            },
            {
                "side": "arm32_source", "guest_pc": "0x3010",
                "isa_state": "arm", "mnemonic": "beq",
                "register_reads": ["cpsr"], "register_writes": ["pc"],
                "operands": [],
                "control_flow": {
                    "kind": "conditional_direct_branch", "mnemonic": "beq",
                    "target_guest_pc": 0x3100,
                },
            },
        )
        immutable = ((0x3108, literal_value.to_bytes(4, "little")),)
        recipes, rejected = build_directed_path_recipes(
            source_instructions=instructions,
            effects=effects,
            writable_elf_ranges=((0x5000, 0x5100),),
            immutable_elf_regions=immutable,
        )
        self.assertEqual(rejected, ())
        self.assertEqual(
            {
                item.desired_outcome
                for item in recipes
                if item.branch_guest_pc == 0x3010
            },
            {"taken", "fallthrough"},
        )
        for item in recipes:
            self.assertEqual(
                dict(item.elf_memory_u32_overrides),
                {0x5000: 8 if item.desired_outcome == "taken" else 7},
            )

        near_miss, near_miss_rejected = build_directed_path_recipes(
            source_instructions=instructions,
            effects=effects,
            writable_elf_ranges=((0x5004, 0x5100),),
            immutable_elf_regions=immutable,
        )
        self.assertEqual(near_miss, ())
        self.assertEqual(len(near_miss_rejected), 2)

    def test_directed_cfg_recipe_handles_predicated_comparison_and_shared_index(self) -> None:
        def load(destination: str, base: str) -> dict[str, object]:
            return {
                "side": "arm32_source", "mnemonic": "ldrb",
                "register_reads": [base, "r3"],
                "register_writes": [destination],
                "operands": [
                    {"type": "register", "name": destination},
                    {
                        "type": "memory", "base": base, "index": "r3",
                        "displacement": 0, "scale": 1,
                        "shift_type": 0, "shift_value": 0,
                    },
                ],
                "writeback": False,
            }

        instructions = tuple(
            MprojSourceInstruction(0x3500 + ordinal * 4, MprojIsaState.ARM, 4)
            for ordinal in range(4)
        )
        effects = (
            load("ip", "r0"),
            load("r4", "r1"),
            {
                "side": "arm32_source", "mnemonic": "cmp",
                "register_reads": ["ip", "r4"], "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "ip"},
                    {"type": "register", "name": "r4"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "bne",
                "register_reads": ["cpsr"], "register_writes": ["pc"],
                "operands": [],
                "control_flow": {
                    "kind": "conditional_direct_branch", "mnemonic": "bne",
                    "target_guest_pc": 0x3600,
                },
            },
        )
        recipes, rejected = build_directed_path_recipes(
            source_instructions=instructions, effects=effects
        )
        self.assertEqual(rejected, ())
        branch_recipes = [
            item for item in recipes if item.branch_guest_pc == 0x350C
        ]
        self.assertEqual(
            {item.desired_outcome for item in branch_recipes},
            {"taken", "fallthrough"},
        )
        self.assertTrue(all(len(item.guest_data_u32_overrides) == 2 for item in branch_recipes))
        self.assertTrue(all(dict(item.gpr_overrides)[3] == 0 for item in branch_recipes))

        predicated_instructions = tuple(
            MprojSourceInstruction(0x3600 + ordinal * 4, MprojIsaState.ARM, 4)
            for ordinal in range(3)
        )
        predicated_effects = (
            {
                "side": "arm32_source", "mnemonic": "cmp",
                "register_reads": ["r3"], "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r3"},
                    {"type": "immediate", "value": 32},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "cmpne",
                "register_reads": ["r3"], "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r3"},
                    {"type": "immediate", "value": 9},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "bne",
                "register_reads": ["cpsr"], "register_writes": ["pc"],
                "operands": [],
                "control_flow": {
                    "kind": "conditional_direct_branch", "mnemonic": "bne",
                    "target_guest_pc": 0x3700,
                },
            },
        )
        predicated_recipes, predicated_rejected = build_directed_path_recipes(
            source_instructions=predicated_instructions,
            effects=predicated_effects,
        )
        self.assertEqual(predicated_rejected, ())
        self.assertEqual(
            {
                item.desired_outcome
                for item in predicated_recipes
                if item.branch_guest_pc == 0x3608
            },
            {"taken", "fallthrough"},
        )

        near_miss_effects = (
            load("ip", "r0"),
            {
                "side": "arm32_source", "mnemonic": "ldr",
                "register_reads": ["r3"], "register_writes": ["r6"],
                "operands": [
                    {"type": "register", "name": "r6"},
                    {
                        "type": "memory", "base": "r3", "index": None,
                        "displacement": 0, "scale": 1,
                        "shift_type": 0, "shift_value": 0,
                    },
                ],
                "writeback": False,
            },
            load("r4", "r1"),
            effects[2],
            effects[3],
        )
        near_miss, near_miss_rejected = build_directed_path_recipes(
            source_instructions=instructions, effects=near_miss_effects
        )
        self.assertEqual(near_miss, ())
        self.assertTrue(near_miss_rejected)

    def test_directed_cfg_recipe_handles_narrow_sign_extension_boundaries(self) -> None:
        instructions = tuple(
            MprojSourceInstruction(0x3800 + ordinal * 4, MprojIsaState.ARM, 4)
            for ordinal in range(5)
        )
        effects = (
            {
                "side": "arm32_source", "mnemonic": "add",
                "register_reads": ["r3", "r0"], "register_writes": ["r3"],
                "operands": [
                    {"type": "register", "name": "r3"},
                    {"type": "register", "name": "r3"},
                    {"type": "register", "name": "r0"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "uxth",
                "register_reads": ["r3"], "register_writes": ["r0"],
                "operands": [
                    {"type": "register", "name": "r0"},
                    {"type": "register", "name": "r3"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "sxth",
                "register_reads": ["r0"], "register_writes": ["ip"],
                "operands": [
                    {"type": "register", "name": "ip"},
                    {"type": "register", "name": "r0"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "cmp",
                "register_reads": ["r3", "ip"], "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r3"},
                    {"type": "register", "name": "ip"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "bne",
                "register_reads": ["cpsr"], "register_writes": ["pc"],
                "operands": [],
                "control_flow": {
                    "kind": "conditional_direct_branch", "mnemonic": "bne",
                    "target_guest_pc": 0x3900,
                },
            },
        )
        recipes, rejected = build_directed_path_recipes(
            source_instructions=instructions, effects=effects
        )
        self.assertEqual(rejected, ())
        self.assertEqual(
            {
                item.desired_outcome
                for item in recipes
                if item.branch_guest_pc == 0x3810
            },
            {"taken", "fallthrough"},
        )

        near_miss_effects = (
            *effects[:2],
            {**effects[2], "mnemonic": "sxtw"},
            *effects[3:],
        )
        near_miss, near_miss_rejected = build_directed_path_recipes(
            source_instructions=instructions, effects=near_miss_effects
        )
        self.assertEqual(near_miss, ())
        self.assertTrue(near_miss_rejected)

    def test_directed_cfg_recipe_keeps_adjacent_narrow_loads_independent(self) -> None:
        def branch(mnemonic: str, target: int) -> dict[str, object]:
            return {
                "side": "arm32_source", "mnemonic": mnemonic,
                "register_reads": ["cpsr"], "register_writes": ["pc"],
                "operands": [],
                "control_flow": {
                    "kind": "conditional_direct_branch", "mnemonic": mnemonic,
                    "target_guest_pc": target,
                },
            }

        effects = (
            {
                "side": "arm32_source", "mnemonic": "ldrh",
                "register_reads": ["ip", "r3"], "register_writes": ["r6"],
                "operands": [
                    {"type": "register", "name": "r6"},
                    {
                        "type": "memory", "base": "ip", "index": "r3",
                        "displacement": 0, "scale": 1,
                        "shift_type": 0, "shift_value": 0,
                    },
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "add",
                "register_reads": ["ip", "r3"], "register_writes": ["r8"],
                "operands": [
                    {"type": "register", "name": "r8"},
                    {"type": "register", "name": "ip"},
                    {"type": "register", "name": "r3"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "add",
                "register_reads": ["r0"], "register_writes": ["r0"],
                "operands": [
                    {"type": "register", "name": "r0"},
                    {"type": "register", "name": "r0"},
                    {"type": "immediate", "value": 1},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "cmp",
                "register_reads": ["r6", "r1"], "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r6"},
                    {"type": "register", "name": "r1"},
                ],
            },
            branch("bgt", 0x5A894),
            {
                "side": "arm32_source", "mnemonic": "ldrh",
                "register_reads": ["r8"], "register_writes": ["r6"],
                "operands": [
                    {"type": "register", "name": "r6"},
                    {
                        "type": "memory", "base": "r8", "index": None,
                        "displacement": 2, "scale": 1,
                        "shift_type": 0, "shift_value": 0,
                    },
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "cmp",
                "register_reads": ["r1", "r6"], "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r1"},
                    {"type": "register", "name": "r6"},
                ],
            },
            branch("ble", 0x5A8A0),
        )
        instructions = tuple(
            MprojSourceInstruction(0x5A874 + ordinal * 4, MprojIsaState.ARM, 4)
            for ordinal in range(len(effects))
        )
        recipes, rejected = build_directed_path_recipes(
            source_instructions=instructions,
            effects=effects,
        )
        self.assertEqual(rejected, ())
        self.assertEqual(
            {
                (item.branch_guest_pc, item.desired_outcome)
                for item in recipes
            },
            {
                (0x5A884, "taken"), (0x5A884, "fallthrough"),
                (0x5A890, "taken"), (0x5A890, "fallthrough"),
            },
        )

        near_miss_effects = (
            *effects[:5],
            {
                **effects[5],
                "operands": [
                    effects[5]["operands"][0],
                    {**effects[5]["operands"][1], "shift_type": 7},
                ],
            },
            *effects[6:],
        )
        near_miss, near_miss_rejected = build_directed_path_recipes(
            source_instructions=instructions,
            effects=near_miss_effects,
        )
        self.assertFalse(any(item.branch_guest_pc == 0x5A890 for item in near_miss))
        self.assertTrue(
            any(item.get("guest_pc") == 0x5A890 for item in near_miss_rejected)
        )

    def test_directed_cfg_recipe_merges_adjacent_narrow_prefix_bytes(self) -> None:
        def branch(mnemonic: str, target: int) -> dict[str, object]:
            return {
                "side": "arm32_source", "mnemonic": mnemonic,
                "register_reads": ["cpsr"], "register_writes": ["pc"],
                "operands": [],
                "control_flow": {
                    "kind": "conditional_direct_branch", "mnemonic": mnemonic,
                    "target_guest_pc": target,
                },
            }

        effects: list[dict[str, object]] = []
        for displacement, mnemonic, target in (
            (0, "ldrb", None), (0, "cmp", None), (0, "bne", 0x6010),
            (1, "ldrb", None), (0, "cmp", None), (0, "beq", 0x6014),
            (2, "ldrb", None), (0, "cmp", None), (0, "beq", 0x6018),
        ):
            if mnemonic == "ldrb":
                effects.append(
                    {
                        "side": "arm32_source", "mnemonic": "ldrb",
                        "register_reads": ["r0"], "register_writes": ["r3"],
                        "operands": [
                            {"type": "register", "name": "r3"},
                            {
                                "type": "memory", "base": "r0", "index": None,
                                "displacement": displacement, "scale": 1,
                                "shift_type": 0, "shift_value": 0,
                            },
                        ],
                    }
                )
            elif mnemonic == "cmp":
                effects.append(
                    {
                        "side": "arm32_source", "mnemonic": "cmp",
                        "register_reads": ["r3"], "register_writes": ["cpsr"],
                        "operands": [
                            {"type": "register", "name": "r3"},
                            {"type": "immediate", "value": 0},
                        ],
                    }
                )
            else:
                effects.append(branch(mnemonic, int(target)))
        instructions = tuple(
            MprojSourceInstruction(0x6000 + ordinal * 4, MprojIsaState.ARM, 4)
            for ordinal in range(len(effects))
        )
        recipes, rejected = build_directed_path_recipes(
            source_instructions=instructions,
            effects=tuple(effects),
        )
        self.assertEqual(rejected, ())
        self.assertEqual(
            {
                (item.branch_guest_pc, item.desired_outcome)
                for item in recipes
            },
            {
                (0x6008, "taken"), (0x6008, "fallthrough"),
                (0x6014, "taken"), (0x6014, "fallthrough"),
                (0x6020, "taken"), (0x6020, "fallthrough"),
            },
        )

    def test_directed_cfg_recipe_patches_preindexed_writeback_ldr(self) -> None:
        instructions = tuple(
            MprojSourceInstruction(0x1B80 + ordinal * 4, MprojIsaState.ARM, 4)
            for ordinal in range(3)
        )
        effects = (
            {
                "side": "arm32_source", "mnemonic": "ldr",
                "register_reads": ["r7"], "register_writes": ["r4", "r7"],
                "operands": [
                    {"type": "register", "name": "r4"},
                    {
                        "type": "memory", "base": "r7", "index": None,
                        "displacement": 44, "scale": 1,
                        "shift_type": 0, "shift_value": 0,
                    },
                ],
                "writeback": True,
                "post_index": False,
            },
            {
                "side": "arm32_source", "mnemonic": "cmp",
                "register_reads": ["r4"], "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r4"},
                    {"type": "immediate", "value": 8},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "beq",
                "register_reads": ["cpsr"], "register_writes": ["pc"],
                "operands": [],
                "control_flow": {
                    "kind": "conditional_direct_branch", "mnemonic": "beq",
                    "target_guest_pc": 0x1C80,
                },
            },
        )
        recipes, rejected = build_directed_path_recipes(
            source_instructions=instructions, effects=effects
        )
        self.assertEqual(rejected, ())
        taken = next(item for item in recipes if item.desired_outcome == "taken")
        base_offset = 8 * 0x1000
        self.assertEqual(
            dict(taken.gpr_overrides)[7],
            GUEST_DATA_BASE + base_offset - 44,
        )
        self.assertEqual(
            dict(taken.guest_data_u32_overrides)[base_offset],
            8,
        )

    def test_directed_cfg_recipe_solves_writeback_load_base_alias(self) -> None:
        instructions = tuple(
            MprojSourceInstruction(0x1BC0 + ordinal * 4, MprojIsaState.ARM, 4)
            for ordinal in range(3)
        )
        effects = (
            {
                "side": "arm32_source", "mnemonic": "ldr",
                "register_reads": ["r5"], "register_writes": ["r4", "r5"],
                "operands": [
                    {"type": "register", "name": "r4"},
                    {
                        "type": "memory", "base": "r5", "index": None,
                        "displacement": 44, "scale": 1,
                        "shift_type": 0, "shift_value": 0,
                    },
                ],
                "writeback": True,
                "post_index": False,
            },
            {
                "side": "arm32_source", "mnemonic": "cmp",
                "register_reads": ["r4", "r5"],
                "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r4"},
                    {"type": "register", "name": "r5"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "beq",
                "register_reads": ["cpsr"], "register_writes": ["pc"],
                "operands": [],
                "control_flow": {
                    "kind": "conditional_direct_branch", "mnemonic": "beq",
                    "target_guest_pc": 0x1CC0,
                },
            },
        )
        recipes, rejected = build_directed_path_recipes(
            source_instructions=instructions, effects=effects
        )
        self.assertEqual(rejected, ())
        self.assertEqual(len(recipes), 2)
        taken = next(item for item in recipes if item.desired_outcome == "taken")
        updated_base = (dict(taken.gpr_overrides)[5] + 44) & 0xFFFF_FFFF
        load_offset = updated_base - GUEST_DATA_BASE
        memory = dict(taken.guest_data_u32_overrides)
        loaded = sum(
            (
                memory[(load_offset + ordinal) & ~3]
                >> (((load_offset + ordinal) & 3) * 8)
                & 0xFF
            ) << (ordinal * 8)
            for ordinal in range(4)
        )
        self.assertEqual(loaded, updated_base)

        self_indexed_load = dict(effects[0])
        self_indexed_operands = [dict(item) for item in effects[0]["operands"]]
        self_indexed_operands[1]["index"] = "r5"
        self_indexed_load["operands"] = self_indexed_operands
        near_miss, near_miss_rejected = build_directed_path_recipes(
            source_instructions=instructions,
            effects=(self_indexed_load, *effects[1:]),
        )
        self.assertLess(len(near_miss), 2)
        self.assertTrue(near_miss_rejected)

    def test_directed_cfg_recipe_composes_ldr_address_with_prior_edge(self) -> None:
        instructions = tuple(
            MprojSourceInstruction(0x1C00 + ordinal * 4, MprojIsaState.ARM, 4)
            for ordinal in range(7)
        )
        effects = (
            {
                "side": "arm32_source", "mnemonic": "movw",
                "register_reads": [], "register_writes": ["r0"],
                "operands": [
                    {"type": "register", "name": "r0"},
                    {"type": "immediate", "value": 10006},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "cmp",
                "register_reads": ["r8", "r0"], "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r8"},
                    {"type": "register", "name": "r0"},
                ],
                "flags": {"writes_nzcv": True},
            },
            {
                "side": "arm32_source", "mnemonic": "bhi",
                "register_reads": ["cpsr"], "register_writes": ["pc"],
                "operands": [],
                "control_flow": {
                    "kind": "conditional_direct_branch", "mnemonic": "bhi",
                    "target_guest_pc": 0x1D00,
                },
            },
            {
                "side": "arm32_source", "mnemonic": "add",
                "register_reads": ["r5", "r8"], "register_writes": ["r0"],
                "operands": [
                    {"type": "register", "name": "r0"},
                    {"type": "register", "name": "r5"},
                    {
                        "type": "register", "name": "r8",
                        "shift_type": 2, "shift_value": 3,
                    },
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "ldr",
                "register_reads": ["r0"], "register_writes": ["r1"],
                "operands": [
                    {"type": "register", "name": "r1"},
                    {
                        "type": "memory", "base": "r0", "index": None,
                        "displacement": 2000, "scale": 1,
                        "shift_type": 0, "shift_value": 0,
                    },
                ],
                "writeback": False,
            },
            {
                "side": "arm32_source", "mnemonic": "cmp",
                "register_reads": ["r1", "r8"], "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r1"},
                    {"type": "register", "name": "r8"},
                ],
                "flags": {"writes_nzcv": True},
            },
            {
                "side": "arm32_source", "mnemonic": "beq",
                "register_reads": ["cpsr"], "register_writes": ["pc"],
                "operands": [],
                "control_flow": {
                    "kind": "conditional_direct_branch", "mnemonic": "beq",
                    "target_guest_pc": 0x1E00,
                },
            },
        )
        recipes, rejected = build_directed_path_recipes(
            source_instructions=instructions, effects=effects
        )
        self.assertEqual(rejected, ())
        final = next(
            item
            for item in recipes
            if item.branch_guest_pc == 0x1C18
            and item.desired_outcome == "taken"
        )
        registers = dict(final.gpr_overrides)
        self.assertLessEqual(registers[8], 10006)
        expected_base = GUEST_DATA_BASE + 0x1000
        self.assertEqual(registers[5] + (registers[8] << 3), expected_base)
        self.assertEqual(
            dict(final.guest_data_u32_overrides)[0x1000 + 2000],
            registers[8],
        )

    def test_directed_cfg_recipe_preserves_future_load_base_across_prefix(self) -> None:
        instructions = tuple(
            MprojSourceInstruction(0x1F00 + ordinal * 4, MprojIsaState.ARM, 4)
            for ordinal in range(5)
        )
        effects = (
            {
                "side": "arm32_source", "mnemonic": "cmp",
                "register_reads": ["r1", "r5"], "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r1"},
                    {"type": "register", "name": "r5"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "beq",
                "register_reads": ["cpsr"], "register_writes": ["pc"],
                "operands": [],
                "control_flow": {
                    "kind": "conditional_direct_branch", "mnemonic": "beq",
                    "target_guest_pc": 0x2000,
                },
            },
            {
                "side": "arm32_source", "mnemonic": "ldr",
                "register_reads": ["r1"], "register_writes": ["r2"],
                "operands": [
                    {"type": "register", "name": "r2"},
                    {
                        "type": "memory", "base": "r1", "index": None,
                        "displacement": 16, "scale": 1,
                        "shift_type": 0, "shift_value": 0,
                    },
                ],
                "writeback": False,
            },
            {
                "side": "arm32_source", "mnemonic": "cmp",
                "register_reads": ["r2", "r0"], "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r2"},
                    {"type": "register", "name": "r0"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "bls",
                "register_reads": ["cpsr"], "register_writes": ["pc"],
                "operands": [],
                "control_flow": {
                    "kind": "conditional_direct_branch", "mnemonic": "bls",
                    "target_guest_pc": 0x2100,
                },
            },
        )
        recipes, rejected = build_directed_path_recipes(
            source_instructions=instructions, effects=effects
        )
        self.assertEqual(rejected, ())
        final = next(
            item
            for item in recipes
            if item.branch_guest_pc == 0x1F10
            and item.desired_outcome == "taken"
        )
        registers = dict(final.gpr_overrides)
        base_offset = 2 * 0x1000
        self.assertEqual(
            registers[1], GUEST_DATA_BASE + base_offset
        )
        self.assertIn(
            base_offset + 16, dict(final.guest_data_u32_overrides)
        )

    def test_directed_cfg_recipe_reuses_indexed_narrow_load_across_edges(self) -> None:
        instructions = tuple(
            MprojSourceInstruction(0x3200 + ordinal * 4, MprojIsaState.ARM, 4)
            for ordinal in range(6)
        )
        load = {
            "side": "arm32_source", "mnemonic": "ldrh",
            "register_reads": ["r0", "r8"], "register_writes": ["r0"],
            "operands": [
                {"type": "register", "name": "r0"},
                {
                    "type": "memory", "base": "r0", "index": "r8",
                    "displacement": 0, "scale": 1,
                    "shift_type": 0, "shift_value": 0,
                },
            ],
            "writeback": False,
        }
        effects = (
            {
                "side": "arm32_source", "mnemonic": "movw",
                "register_reads": [], "register_writes": ["r8"],
                "operands": [
                    {"type": "register", "name": "r8"},
                    {"type": "immediate", "value": 0x120},
                ],
            },
            load,
            {
                "side": "arm32_source", "mnemonic": "tst",
                "register_reads": ["r0"], "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r0"},
                    {"type": "immediate", "value": 0xFF},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "beq",
                "register_reads": ["cpsr"], "register_writes": ["pc"],
                "operands": [],
                "control_flow": {
                    "kind": "conditional_direct_branch", "mnemonic": "beq",
                    "target_guest_pc": 0x3300,
                },
            },
            {
                "side": "arm32_source", "mnemonic": "cmp",
                "register_reads": ["r0"], "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r0"},
                    {"type": "immediate", "value": 0xFF},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "bhi",
                "register_reads": ["cpsr"], "register_writes": ["pc"],
                "operands": [],
                "control_flow": {
                    "kind": "conditional_direct_branch", "mnemonic": "bhi",
                    "target_guest_pc": 0x3400,
                },
            },
        )
        recipes, rejected = build_directed_path_recipes(
            source_instructions=instructions, effects=effects
        )
        self.assertEqual(rejected, ())
        self.assertEqual(
            {
                item.desired_outcome
                for item in recipes
                if item.branch_guest_pc == 0x3214
            },
            {"taken", "fallthrough"},
        )

        malformed_load = {
            **load,
            "operands": [
                load["operands"][0],
                {**load["operands"][1], "shift_type": 7},
            ],
        }
        near_miss, near_miss_rejected = build_directed_path_recipes(
            source_instructions=instructions,
            effects=(effects[0], malformed_load, *effects[2:]),
        )
        self.assertFalse(
            any(item.branch_guest_pc == 0x3214 for item in near_miss)
        )
        self.assertTrue(
            any(item.get("guest_pc") == 0x3214 for item in near_miss_rejected)
        )

    def test_directed_cfg_recipe_separates_loaded_pointer_lifetimes(self) -> None:
        mnemonics = (
            "ldr", "ldr", "ands", "beq", "ldr", "cmp", "beq",
            "ldr", "cmp", "beq", "ldr", "ands", "beq",
        )
        instructions = tuple(
            MprojSourceInstruction(0x2200 + ordinal * 4, MprojIsaState.ARM, 4)
            for ordinal in range(len(mnemonics))
        )
        load = lambda base, displacement: {
            "side": "arm32_source", "mnemonic": "ldr",
            "register_reads": [base], "register_writes": ["r3"],
            "operands": [
                {"type": "register", "name": "r3"},
                {
                    "type": "memory", "base": base, "index": None,
                    "displacement": displacement, "scale": 1,
                    "shift_type": 0, "shift_value": 0,
                },
            ],
            "writeback": False,
        }
        compare = {
            "side": "arm32_source", "mnemonic": "cmp",
            "register_reads": ["r3"], "register_writes": ["cpsr"],
            "operands": [
                {"type": "register", "name": "r3"},
                {"type": "immediate", "value": 0},
            ],
            "flags": {"writes_nzcv": True},
        }
        ands = {
            "side": "arm32_source", "mnemonic": "ands",
            "register_reads": ["r3"], "register_writes": ["r3", "cpsr"],
            "operands": [
                {"type": "register", "name": "r3"},
                {"type": "register", "name": "r3"},
                {"type": "immediate", "value": 2},
            ],
            "flags": {"writes_nzcv": True},
        }
        def branch(ordinal: int) -> dict:
            return {
                "side": "arm32_source", "mnemonic": "beq",
                "register_reads": ["cpsr"], "register_writes": ["pc"],
                "operands": [],
                "control_flow": {
                    "kind": "conditional_direct_branch", "mnemonic": "beq",
                    "target_guest_pc": 0x2300 + ordinal * 4,
                },
            }
        effects = (
            load("r0", 92), load("r3", 276), ands, branch(0),
            load("r0", 28), compare, branch(1), load("r0", 392),
            compare, branch(2), load("r3", 276), ands, branch(3),
        )
        recipes, rejected = build_directed_path_recipes(
            source_instructions=instructions, effects=effects
        )
        self.assertEqual(rejected, ())
        final = next(
            item for item in recipes
            if item.branch_guest_pc == 0x2230
            and item.desired_outcome == "taken"
        )
        memory = dict(final.guest_data_u32_overrides)
        first_pointer = memory[0x1000 + 92]
        second_pointer = memory[0x1000 + 392]
        self.assertNotEqual(first_pointer, second_pointer)
        self.assertEqual(memory[first_pointer - GUEST_DATA_BASE + 276], 2)
        self.assertEqual(memory[second_pointer - GUEST_DATA_BASE + 276], 0)

    def test_unit_derived_stack_state_bounds_dynamic_and_large_adjustments(self) -> None:
        recipe = next(
            item
            for item in generate_mproj_state_recipes(master_seed=0x4E5334)
            if item.family == "scalar:guest_data_pointers"
        )
        key = MprojDispatchKey(0x1000, MprojIsaState.ARM, 0)
        state = materialize_mproj_generated_state(key=key, recipe=recipe)
        unit = SimpleNamespace(
            normalized_effects=(
                {
                    "side": "arm32_source",
                    "mnemonic": "sub",
                    "operands": (
                        {"type": "register", "name": "sp"},
                        {"type": "register", "name": "sp"},
                        {"type": "register", "name": "r3"},
                    ),
                },
                {
                    "side": "arm32_source",
                    "mnemonic": "add",
                    "operands": (
                        {"type": "register", "name": "sp"},
                        {"type": "register", "name": "sp"},
                        {"type": "immediate", "value": 32768},
                    ),
                },
            )
        )
        bounded = _materialize_bounded_stack_state(state=state, unit=unit)
        pointer = bounded.boundary.guest_stack.pointer
        self.assertEqual(bounded.boundary.gpr_r0_r14[3], 1)
        self.assertEqual(bounded.boundary.gpr_r0_r14[13], pointer)
        self.assertGreaterEqual(pointer - 1, GUEST_STACK_BASE)
        self.assertLessEqual(
            pointer - 1 + 32768,
            GUEST_STACK_BASE + GUEST_REGION_SIZE,
        )

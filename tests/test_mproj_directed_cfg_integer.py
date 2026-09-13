from __future__ import annotations

import unittest

from armport.mproj_cfg import build_directed_path_recipes
from armport.mproj_dispatcher import MprojIsaState
from armport.mproj_verification_ir import MprojSourceInstruction


class MprojDirectedCfgIntegerTests(unittest.TestCase):
    def test_directed_cfg_recipe_backsolves_cmp_live_register(self) -> None:
        instructions = tuple(
            MprojSourceInstruction(pc, MprojIsaState.ARM, 4)
            for pc in (0x1000, 0x1004, 0x1008)
        )
        effects = (
            {
                "side": "arm32_source",
                "mnemonic": "add",
                "register_reads": ["r1"],
                "register_writes": ["r0"],
                "operands": [
                    {"type": "register", "name": "r0"},
                    {"type": "register", "name": "r1"},
                    {"type": "immediate", "value": 3},
                ],
            },
            {
                "side": "arm32_source",
                "mnemonic": "cmp",
                "register_reads": ["r0"],
                "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r0"},
                    {"type": "immediate", "value": 8},
                ],
                "flags": {"writes_nzcv": True},
            },
            {
                "side": "arm32_source",
                "mnemonic": "beq",
                "register_reads": ["cpsr"],
                "register_writes": ["pc"],
                "operands": [],
                "control_flow": {
                    "kind": "conditional_direct_branch",
                    "mnemonic": "beq",
                    "target_guest_pc": 0x1010,
                },
            },
        )
        recipes, rejected = build_directed_path_recipes(
            source_instructions=instructions,
            effects=effects,
        )
        self.assertEqual(rejected, ())
        self.assertEqual(len(recipes), 2)
        taken = next(item for item in recipes if item.desired_outcome == "taken")
        self.assertEqual(dict(taken.gpr_overrides)[1], 5)
        self.assertEqual(taken.derivation, "backward_cmp_live_inputs")

    def test_directed_cfg_recipe_backsolves_integer_flag_writers(self) -> None:
        instructions = tuple(
            MprojSourceInstruction(0x1400 + ordinal * 4, MprojIsaState.ARM, 4)
            for ordinal in range(2)
        )
        cases = (
            (
                "orrs",
                [
                    {"type": "register", "name": "r0"},
                    {"type": "register", "name": "r1"},
                    {
                        "type": "register",
                        "name": "r2",
                        "shift_type": 2,
                        "shift_value": 31,
                    },
                ],
            ),
            (
                "lsls",
                [
                    {"type": "register", "name": "r0"},
                    {
                        "type": "register",
                        "name": "r1",
                        "shift_type": 2,
                        "shift_value": 9,
                    },
                ],
            ),
        )
        for mnemonic, operands in cases:
            with self.subTest(mnemonic=mnemonic):
                effects = (
                    {
                        "side": "arm32_source",
                        "mnemonic": mnemonic,
                        "register_reads": ["r1", "r2"],
                        "register_writes": ["r0"],
                        "operands": operands,
                    },
                    {
                        "side": "arm32_source",
                        "mnemonic": "bne",
                        "register_reads": ["cpsr"],
                        "register_writes": ["pc"],
                        "operands": [],
                        "control_flow": {
                            "kind": "conditional_direct_branch",
                            "mnemonic": "bne",
                            "target_guest_pc": 0x1410,
                        },
                    },
                )
                recipes, rejected = build_directed_path_recipes(
                    source_instructions=instructions,
                    effects=effects,
                )
                self.assertEqual(rejected, ())
                self.assertEqual(
                    {item.desired_outcome for item in recipes},
                    {"taken", "fallthrough"},
                )
                self.assertTrue(
                    all("exact_flag_inputs" in item.derivation for item in recipes)
                )

    def test_directed_cfg_recipe_backsolves_cmn_modular_zero(self) -> None:
        def branch(start: int) -> dict[str, object]:
            return {
                "side": "arm32_source",
                "mnemonic": "beq",
                "register_reads": ["cpsr"],
                "register_writes": ["pc"],
                "operands": [],
                "control_flow": {
                    "kind": "conditional_direct_branch",
                    "mnemonic": "beq",
                    "target_guest_pc": start + 0x10,
                },
            }

        for start, immediate in ((0x3F63C, 2), (0xC344C, 139)):
            with self.subTest(immediate=immediate):
                instructions = tuple(
                    MprojSourceInstruction(
                        start + ordinal * 4, MprojIsaState.ARM, 4
                    )
                    for ordinal in range(2)
                )
                effects = (
                    {
                        "side": "arm32_source",
                        "mnemonic": "cmn",
                        "register_reads": ["r0"],
                        "register_writes": ["cpsr"],
                        "operands": [
                            {"type": "register", "name": "r0"},
                            {"type": "immediate", "value": immediate},
                        ],
                    },
                    branch(start),
                )
                recipes, rejected = build_directed_path_recipes(
                    source_instructions=instructions,
                    effects=effects,
                )
                self.assertEqual(rejected, ())
                self.assertEqual(
                    {item.desired_outcome for item in recipes},
                    {"taken", "fallthrough"},
                )
                taken = next(
                    item for item in recipes if item.desired_outcome == "taken"
                )
                self.assertEqual(
                    dict(taken.gpr_overrides)[0],
                    (-immediate) & 0xFFFF_FFFF,
                )

        prefixed_effects = (
            {
                "side": "arm32_source",
                "mnemonic": "mov",
                "register_reads": [],
                "register_writes": ["r4"],
                "operands": [
                    {"type": "register", "name": "r4"},
                    {"type": "immediate", "value": 7},
                ],
            },
            {
                "side": "arm32_source",
                "mnemonic": "cmn",
                "register_reads": ["r0"],
                "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r0"},
                    {"type": "immediate", "value": 17},
                ],
            },
            branch(0x7004),
        )
        prefixed_recipes, prefixed_rejected = build_directed_path_recipes(
            source_instructions=tuple(
                MprojSourceInstruction(
                    0x7000 + ordinal * 4, MprojIsaState.ARM, 4
                )
                for ordinal in range(3)
            ),
            effects=prefixed_effects,
        )
        self.assertEqual(prefixed_rejected, ())
        prefixed_taken = next(
            item for item in prefixed_recipes
            if item.branch_guest_pc == 0x7008
            and item.desired_outcome == "taken"
        )
        self.assertEqual(
            dict(prefixed_taken.gpr_overrides)[0],
            (-17) & 0xFFFF_FFFF,
        )

        near_miss_effects = (
            {
                "side": "arm32_source",
                "mnemonic": "cmn",
                "register_reads": ["r0"],
                "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r0"},
                    {
                        "type": "immediate",
                        "value": 2,
                        "shift_type": 7,
                        "shift_value": 1,
                    },
                ],
            },
            branch(0x3F63C),
        )
        near_miss, near_miss_rejected = build_directed_path_recipes(
            source_instructions=(
                MprojSourceInstruction(0x3F63C, MprojIsaState.ARM, 4),
                MprojSourceInstruction(0x3F640, MprojIsaState.ARM, 4),
            ),
            effects=near_miss_effects,
        )
        self.assertEqual(near_miss, ())
        self.assertEqual(len(near_miss_rejected), 2)

    def test_directed_cfg_recipe_preserves_local_tst_for_predicated_moves(self) -> None:
        effects = (
            {
                "side": "arm32_source",
                "mnemonic": "tst",
                "register_reads": ["r3"],
                "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r3"},
                    {"type": "immediate", "value": 2},
                ],
            },
            {
                "side": "arm32_source",
                "mnemonic": "movne",
                "register_reads": [],
                "register_writes": ["r3"],
                "operands": [
                    {"type": "register", "name": "r3"},
                    {"type": "immediate", "value": 3},
                ],
            },
            {
                "side": "arm32_source",
                "mnemonic": "moveq",
                "register_reads": [],
                "register_writes": ["r3"],
                "operands": [
                    {"type": "register", "name": "r3"},
                    {"type": "immediate", "value": 9},
                ],
            },
            {
                "side": "arm32_source",
                "mnemonic": "cmp",
                "register_reads": ["r3", "r0"],
                "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r3"},
                    {"type": "register", "name": "r0"},
                ],
            },
            {
                "side": "arm32_source",
                "mnemonic": "movhs",
                "register_reads": ["r0"],
                "register_writes": ["r3"],
                "operands": [
                    {"type": "register", "name": "r3"},
                    {"type": "register", "name": "r0"},
                ],
            },
        )
        instructions = tuple(
            MprojSourceInstruction(0x6200 + ordinal * 4, MprojIsaState.ARM, 4)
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
                (0x6204, "fallthrough"), (0x6204, "taken"),
                (0x6208, "fallthrough"), (0x6208, "taken"),
                (0x6210, "fallthrough"), (0x6210, "taken"),
            },
        )

        entry_v_effects = (
            {
                "side": "arm32_source", "mnemonic": "tst",
                "register_reads": ["r2"], "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r2"},
                    {"type": "immediate", "value": 1},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "movvs",
                "register_reads": [], "register_writes": ["r1"],
                "operands": [
                    {"type": "register", "name": "r1"},
                    {"type": "immediate", "value": 1},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "cmp",
                "register_reads": ["r1"], "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r1"},
                    {"type": "immediate", "value": 1},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "beq",
                "register_reads": ["cpsr"], "register_writes": ["pc"],
                "operands": [],
                "control_flow": {
                    "kind": "conditional_direct_branch",
                    "mnemonic": "beq", "target_guest_pc": 0x6320,
                },
            },
        )
        entry_v_recipes, entry_v_rejected = build_directed_path_recipes(
            source_instructions=tuple(
                MprojSourceInstruction(
                    0x6300 + ordinal * 4, MprojIsaState.ARM, 4
                )
                for ordinal in range(len(entry_v_effects))
            ),
            effects=entry_v_effects,
        )
        self.assertEqual(entry_v_rejected, ())
        self.assertEqual(
            {
                (item.desired_outcome, item.nzcv_override)
                for item in entry_v_recipes
                if item.branch_guest_pc == 0x630C
            },
            {("fallthrough", 0), ("taken", 1)},
        )

        predicated_writer_effects = (
            {
                **entry_v_effects[0],
                "mnemonic": "tstne",
                "register_reads": ["cpsr", "r2"],
            },
            *entry_v_effects[1:],
        )
        _, predicated_writer_rejected = build_directed_path_recipes(
            source_instructions=tuple(
                MprojSourceInstruction(
                    0x6300 + ordinal * 4, MprojIsaState.ARM, 4
                )
                for ordinal in range(len(predicated_writer_effects))
            ),
            effects=predicated_writer_effects,
        )
        self.assertTrue(
            any(item["guest_pc"] == 0x630C for item in predicated_writer_rejected)
        )

    def test_directed_cfg_recipe_handles_multiword_carry_borrow_and_ldmib(self) -> None:
        def branch_effect(mnemonic: str = "bne") -> dict[str, object]:
            return {
                "side": "arm32_source", "mnemonic": mnemonic,
                "register_reads": ["cpsr"], "register_writes": ["pc"],
                "operands": [],
                "control_flow": {
                    "kind": "conditional_direct_branch", "mnemonic": mnemonic,
                    "target_guest_pc": 0x3A00,
                },
            }

        def recipes_for(effects: tuple[dict[str, object], ...], start: int) -> tuple:
            instructions = tuple(
                MprojSourceInstruction(start + ordinal * 4, MprojIsaState.ARM, 4)
                for ordinal in range(len(effects))
            )
            return build_directed_path_recipes(
                source_instructions=instructions, effects=effects
            )

        pair_load = {
            "side": "arm32_source", "mnemonic": "ldrd",
            "register_reads": ["sp"], "register_writes": ["r0", "r1"],
            "operands": [
                {"type": "register", "name": "r0"},
                {"type": "register", "name": "r1"},
                {
                    "type": "memory", "base": "sp", "index": None,
                    "displacement": 16, "scale": 1,
                    "shift_type": 0, "shift_value": 0,
                },
            ],
        }
        carry_effects = (
            pair_load,
            {
                "side": "arm32_source", "mnemonic": "adds",
                "register_reads": ["r0", "r6"], "register_writes": ["r0"],
                "operands": [
                    {"type": "register", "name": "r0"},
                    {"type": "register", "name": "r0"},
                    {"type": "register", "name": "r6"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "adc",
                "register_reads": ["cpsr", "r1", "r7"],
                "register_writes": ["cpsr", "r1"],
                "operands": [
                    {"type": "register", "name": "r1"},
                    {"type": "register", "name": "r1"},
                    {"type": "register", "name": "r7"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "cmp",
                "register_reads": ["r1", "r2"], "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r1"},
                    {"type": "register", "name": "r2"},
                ],
            },
            branch_effect(),
        )
        recipes, rejected = recipes_for(carry_effects, 0x3A20)
        self.assertEqual(rejected, ())
        self.assertEqual(
            {item.desired_outcome for item in recipes if item.branch_guest_pc == 0x3A30},
            {"taken", "fallthrough"},
        )

        borrow_effects = (
            pair_load,
            {
                **carry_effects[1], "mnemonic": "subs",
            },
            {
                **carry_effects[2], "mnemonic": "sbc",
            },
            carry_effects[3],
            branch_effect(),
        )
        borrow_recipes, borrow_rejected = recipes_for(borrow_effects, 0x3C00)
        self.assertEqual(borrow_rejected, ())
        self.assertEqual(
            {item.desired_outcome for item in borrow_recipes if item.branch_guest_pc == 0x3C10},
            {"taken", "fallthrough"},
        )

        ldmib_effects = (
            {
                "side": "arm32_source", "mnemonic": "ldmib",
                "register_reads": ["r5"], "register_writes": ["r1", "lr"],
                "operands": [
                    {"type": "register", "name": "r5"},
                    {"type": "register", "name": "r1"},
                    {"type": "register", "name": "lr"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "add",
                "register_reads": ["r8", "lr"], "register_writes": ["r2"],
                "operands": [
                    {"type": "register", "name": "r2"},
                    {"type": "register", "name": "r8"},
                    {"type": "register", "name": "lr"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "cmp",
                "register_reads": ["r1", "r2"], "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r1"},
                    {"type": "register", "name": "r2"},
                ],
            },
            branch_effect(),
        )
        ldmib_recipes, ldmib_rejected = recipes_for(ldmib_effects, 0x3D00)
        self.assertEqual(ldmib_rejected, ())
        self.assertEqual(
            {item.desired_outcome for item in ldmib_recipes if item.branch_guest_pc == 0x3D0C},
            {"taken", "fallthrough"},
        )

        near_miss, near_miss_rejected = recipes_for(
            ({**carry_effects[0]}, {**carry_effects[1], "mnemonic": "add"}, *carry_effects[2:]),
            0x3E00,
        )
        self.assertEqual(near_miss, ())
        self.assertTrue(near_miss_rejected)

    def test_directed_cfg_recipe_handles_shifted_logical_flag_chains(self) -> None:
        def instructions(start: int, count: int) -> tuple[MprojSourceInstruction, ...]:
            return tuple(
                MprojSourceInstruction(start + ordinal * 4, MprojIsaState.ARM, 4)
                for ordinal in range(count)
            )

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

        shifted_effects = (
            {
                "side": "arm32_source", "mnemonic": "lsrs",
                "register_reads": ["r1"], "register_writes": ["r2"],
                "operands": [
                    {"type": "register", "name": "r2"},
                    {
                        "type": "register", "name": "r1",
                        "shift_type": 3, "shift_value": 8,
                    },
                ],
            },
            branch("beq", 0x4050),
            {
                "side": "arm32_source", "mnemonic": "cmp",
                "register_reads": ["r2"], "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r2"},
                    {"type": "immediate", "value": 0x10000},
                ],
            },
            branch("blo", 0x4060),
        )
        shifted_recipes, shifted_rejected = build_directed_path_recipes(
            source_instructions=instructions(0x4000, len(shifted_effects)),
            effects=shifted_effects,
        )
        self.assertEqual(shifted_rejected, ())
        self.assertEqual(
            {
                (item.branch_guest_pc, item.desired_outcome)
                for item in shifted_recipes
            },
            {
                (0x4004, "taken"), (0x4004, "fallthrough"),
                (0x400C, "taken"), (0x400C, "fallthrough"),
            },
        )

        logical_effects = (
            {
                "side": "arm32_source", "mnemonic": "lsl",
                "register_reads": ["r1"], "register_writes": ["ip"],
                "operands": [
                    {"type": "register", "name": "ip"},
                    {
                        "type": "register", "name": "r1",
                        "shift_type": 2, "shift_value": 1,
                    },
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "mvns",
                "register_reads": ["ip"], "register_writes": ["ip"],
                "operands": [
                    {"type": "register", "name": "ip"},
                    {
                        "type": "register", "name": "ip",
                        "shift_type": 1, "shift_value": 21,
                    },
                ],
            },
            branch("bne", 0x4120),
            {
                "side": "arm32_source", "mnemonic": "orrs",
                "register_reads": ["r0", "r1"], "register_writes": ["ip"],
                "operands": [
                    {"type": "register", "name": "ip"},
                    {"type": "register", "name": "r0"},
                    {
                        "type": "register", "name": "r1",
                        "shift_type": 2, "shift_value": 12,
                    },
                ],
            },
            branch("bne", 0x4130),
        )
        logical_recipes, logical_rejected = build_directed_path_recipes(
            source_instructions=instructions(0x4100, len(logical_effects)),
            effects=logical_effects,
        )
        self.assertEqual(logical_rejected, ())
        self.assertEqual(
            {
                (item.branch_guest_pc, item.desired_outcome)
                for item in logical_recipes
            },
            {
                (0x4108, "taken"), (0x4108, "fallthrough"),
                (0x4110, "taken"), (0x4110, "fallthrough"),
            },
        )

        near_miss_effects = (
            logical_effects[0],
            {
                **logical_effects[1],
                "operands": [
                    logical_effects[1]["operands"][0],
                    {**logical_effects[1]["operands"][1], "shift_type": 7},
                ],
            },
            *logical_effects[2:],
        )
        near_miss, near_miss_rejected = build_directed_path_recipes(
            source_instructions=instructions(0x4100, len(near_miss_effects)),
            effects=near_miss_effects,
        )
        self.assertFalse(any(item.branch_guest_pc == 0x4108 for item in near_miss))
        self.assertTrue(
            any(
                item.get("guest_pc") == 0x4108
                or item.get("guest_pc") == "0x4108"
                for item in near_miss_rejected
            )
        )

    def test_directed_cfg_recipe_recovers_rotated_immediate_carry(self) -> None:
        cases = (
            (
                "tst", "bne", 0x100,
                [
                    {"type": "register", "name": "r3"},
                    {"type": "immediate", "value": 0x100},
                ],
            ),
            (
                "ands", "rsbmi", -0x8000_0000,
                [
                    {"type": "register", "name": "r3"},
                    {"type": "register", "name": "r0"},
                    {"type": "immediate", "value": -0x8000_0000},
                ],
            ),
        )
        for ordinal, (writer, consumer, _immediate, operands) in enumerate(cases):
            base = 0x2900 + ordinal * 0x100
            instructions = tuple(
                MprojSourceInstruction(
                    base + index * 4, MprojIsaState.ARM, 4
                )
                for index in range(2)
            )
            effects = (
                {
                    "side": "arm32_source", "mnemonic": writer,
                    "register_reads": ["r3"] if writer == "tst" else ["r0"],
                    "register_writes": ["cpsr"] if writer == "tst" else ["r3"],
                    "operands": operands,
                },
                {
                    "side": "arm32_source", "mnemonic": consumer,
                    "register_reads": ["cpsr"],
                    "register_writes": ["pc"] if consumer.startswith("b") else ["r0"],
                    "operands": (
                        []
                        if consumer.startswith("b")
                        else [
                            {"type": "register", "name": "r0"},
                            {"type": "register", "name": "r0"},
                            {"type": "immediate", "value": 0},
                        ]
                    ),
                    **(
                        {
                            "control_flow": {
                                "kind": "conditional_direct_branch",
                                "mnemonic": consumer,
                                "target_guest_pc": base + 0x40,
                            }
                        }
                        if consumer.startswith("b")
                        else {}
                    ),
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
                    if item.branch_guest_pc == base + 4
                },
                {"taken", "fallthrough"},
            )

        malformed = list(effects)
        malformed[0] = {
            **malformed[0],
            "mnemonic": "tst",
            "register_reads": ["r3"],
            "register_writes": ["cpsr"],
            "operands": [
                {"type": "register", "name": "r3"},
                {"type": "immediate", "value": 0x1234_5678},
            ],
        }
        malformed[1] = {
            **malformed[1],
            "mnemonic": "bne",
            "register_writes": ["pc"],
            "operands": [],
            "control_flow": {
                "kind": "conditional_direct_branch", "mnemonic": "bne",
                "target_guest_pc": 0x2B40,
            },
        }
        recipes, rejected = build_directed_path_recipes(
            source_instructions=instructions, effects=tuple(malformed)
        )
        self.assertFalse(
            any(item.branch_guest_pc == 0x2A04 for item in recipes)
        )
        self.assertEqual(len(rejected), 2)

    def test_directed_cfg_recipe_keeps_predicated_addend_nzcv(self) -> None:
        instructions = tuple(
            MprojSourceInstruction(0x2C00 + index * 4, MprojIsaState.ARM, 4)
            for index in range(4)
        )
        effects = (
            {
                "side": "arm32_source", "mnemonic": "rsbeq",
                "register_reads": ["r5"], "register_writes": ["r5"],
                "operands": [
                    {"type": "register", "name": "r5"},
                    {"type": "register", "name": "r5"},
                    {"type": "immediate", "value": 0},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "add",
                "register_reads": ["r2", "r5"], "register_writes": ["r2"],
                "operands": [
                    {"type": "register", "name": "r2"},
                    {"type": "register", "name": "r5"},
                    {"type": "register", "name": "r2"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "cmp",
                "register_reads": ["r2"], "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r2"},
                    {"type": "immediate", "value": 0},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "movle",
                "register_reads": ["cpsr"], "register_writes": ["r2"],
                "operands": [
                    {"type": "register", "name": "r2"},
                    {"type": "immediate", "value": 0},
                ],
            },
        )
        recipes, rejected = build_directed_path_recipes(
            source_instructions=instructions, effects=effects
        )
        self.assertEqual(rejected, ())
        final = [item for item in recipes if item.branch_guest_pc == 0x2C0C]
        self.assertEqual(
            {item.desired_outcome for item in final}, {"taken", "fallthrough"}
        )
        self.assertTrue(all(item.nzcv_override is not None for item in final))

        unsupported = list(effects)
        unsupported[0] = {
            **unsupported[0],
            "mnemonic": "muleq",
            "register_reads": ["r5", "r6"],
            "operands": [
                {"type": "register", "name": "r5"},
                {"type": "register", "name": "r5"},
                {"type": "register", "name": "r6"},
            ],
        }
        near_miss, near_miss_rejected = build_directed_path_recipes(
            source_instructions=instructions, effects=tuple(unsupported)
        )
        self.assertFalse(
            any(item.branch_guest_pc == 0x2C0C for item in near_miss)
        )
        self.assertEqual(
            sum(
                item.get("guest_pc") == 0x2C0C
                for item in near_miss_rejected
            ),
            2,
        )

    def test_directed_cfg_recipe_uses_movw_register_constant(self) -> None:
        instructions = tuple(
            MprojSourceInstruction(0x3000 + ordinal * 4, MprojIsaState.ARM, 4)
            for ordinal in range(3)
        )
        effects = (
            {
                "side": "arm32_source", "mnemonic": "movw",
                "register_reads": [], "register_writes": ["r1"],
                "operands": [
                    {"type": "register", "name": "r1"},
                    {"type": "immediate", "value": 0x1234},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "cmp",
                "register_reads": ["r0", "r1"], "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r0"},
                    {"type": "register", "name": "r1"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "bhi",
                "register_reads": ["cpsr"], "register_writes": ["pc"],
                "operands": [],
                "control_flow": {
                    "kind": "conditional_direct_branch",
                    "mnemonic": "bhi", "target_guest_pc": 0x3100,
                },
            },
        )
        recipes, rejected = build_directed_path_recipes(
            source_instructions=instructions, effects=effects
        )
        self.assertEqual(rejected, ())
        taken = next(item for item in recipes if item.desired_outcome == "taken")
        self.assertEqual(dict(taken.gpr_overrides), {0: 0x1235})

    def test_directed_cfg_recipe_uses_movw_movt_register_constant(self) -> None:
        instructions = tuple(
            MprojSourceInstruction(0x4000 + ordinal * 4, MprojIsaState.ARM, 4)
            for ordinal in range(4)
        )
        effects = (
            {
                "side": "arm32_source", "mnemonic": "movw",
                "register_reads": [], "register_writes": ["r2"],
                "operands": [
                    {"type": "register", "name": "r2"},
                    {"type": "immediate", "value": 0x5678},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "movt",
                "register_reads": ["r2"], "register_writes": ["r2"],
                "operands": [
                    {"type": "register", "name": "r2"},
                    {"type": "immediate", "value": 0x1234},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "cmp",
                "register_reads": ["r0", "r2"], "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r0"},
                    {"type": "register", "name": "r2"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "beq",
                "register_reads": ["cpsr"], "register_writes": ["pc"],
                "operands": [],
                "control_flow": {
                    "kind": "conditional_direct_branch",
                    "mnemonic": "beq", "target_guest_pc": 0x4100,
                },
            },
        )
        recipes, rejected = build_directed_path_recipes(
            source_instructions=instructions, effects=effects
        )
        self.assertEqual(rejected, ())
        taken = next(item for item in recipes if item.desired_outcome == "taken")
        self.assertEqual(dict(taken.gpr_overrides), {0: 0x12345678})

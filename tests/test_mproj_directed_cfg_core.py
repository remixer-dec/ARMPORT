from __future__ import annotations

import unittest
from types import SimpleNamespace

from armport.mproj_cfg import (
    MprojDirectedPathRecipe,
    build_cache_cfg_region,
    build_directed_path_recipes,
    build_source_cfg_region,
    normalized_cfg_effect_digest,
    pair_cfg_regions,
    source_control_descriptor,
    source_path_infeasibility_certificates,
)
from armport.mproj_dispatcher import MprojDispatchKey, MprojIsaState
from armport.mproj_unit_campaign import _retarget_predicated_source_to_cache_branch
from armport.mproj_verification_builder import (
    _cache_control_flow_region,
    _source_control_flow_region,
)
from armport.mproj_verification_ir import MprojSourceInstruction
from .mproj_support.cache import _cache


class MprojDirectedCfgCoreTests(unittest.TestCase):
    def test_acyclic_direct_cfg_requires_every_source_and_cache_path(self) -> None:
        instructions = tuple(
            MprojSourceInstruction(pc, MprojIsaState.ARM, 4)
            for pc in (0x1000, 0x1004, 0x1008)
        )
        effects = (
            {
                "mnemonic": "beq",
                "register_writes": ["pc"],
                "control_flow": {
                    "kind": "conditional_direct_branch",
                    "mnemonic": "beq",
                    "target_guest_pc": 0x1008,
                },
            },
            {"mnemonic": "add", "register_writes": ["r0"]},
            {"mnemonic": "add", "register_writes": ["r1"]},
        )
        source_cfg = _source_control_flow_region(
            instructions=instructions,
            effects=effects,
            exit_guest_pc=0x100C,
        )
        cache_cfg = _cache_control_flow_region(
            # b.eq +8; add w0,w0,#1; add w1,w1,#1
            cache_code=bytes.fromhex("400000540004001121040011"),
            cache_start=0,
            cache_end=12,
        )
        self.assertIsNotNone(source_cfg)
        self.assertIsNotNone(cache_cfg)
        self.assertFalse(source_cfg["linear"])
        self.assertFalse(cache_cfg["linear"])
        self.assertEqual(len(source_cfg["required_path_outcome_ids"]), 2)
        self.assertEqual(len(cache_cfg["required_path_outcome_ids"]), 2)

        cyclic_effects = (
            {
                **effects[0],
                "control_flow": {
                    **effects[0]["control_flow"],
                    "target_guest_pc": 0x1000,
                },
            },
            *effects[1:],
        )
        self.assertIsNone(
            _source_control_flow_region(
                instructions=instructions,
                effects=cyclic_effects,
                exit_guest_pc=0x100C,
            )
        )

    def test_predicate_cache_retarget_matches_exact_compare_guards(self) -> None:
        def recipe(pc: int, outcome: str, tag: str) -> MprojDirectedPathRecipe:
            return MprojDirectedPathRecipe.create(
                target_outcome_id=tag * 64,
                branch_guest_pc=pc,
                desired_outcome=outcome,
                gpr_overrides={},
                vector_u32_overrides={},
                guest_data_u32_overrides={},
                nzcv_override=None,
                derivation="test_compare_guard",
            )

        def edges(origin: int, condition: str) -> tuple[SimpleNamespace, ...]:
            return (
                SimpleNamespace(
                    origin=origin,
                    outcome="fallthrough",
                    destination=origin + 4,
                    condition=condition,
                ),
                SimpleNamespace(
                    origin=origin,
                    outcome="taken",
                    destination=origin + 8,
                    condition=condition,
                ),
            )

        source_effects = (
            {
                "side": "arm32_source", "guest_pc": "0x2000",
                "mnemonic": "cmp", "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r1"},
                    {"type": "register", "name": "r3"},
                ],
            },
            {
                "side": "arm32_source", "guest_pc": "0x2004",
                "mnemonic": "movgt",
            },
            {
                "side": "arm32_source", "guest_pc": "0x2008",
                "mnemonic": "cmp", "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r1"},
                    {"type": "immediate", "value": 10},
                ],
            },
            {
                "side": "arm32_source", "guest_pc": "0x200c",
                "mnemonic": "movgt",
            },
        )
        source_recipes = tuple(
            recipe(pc, outcome, tag)
            for pc, base in ((0x2004, "a"), (0x200C, "c"))
            for outcome, tag in (("fallthrough", base), ("taken", chr(ord(base) + 1)))
        )
        cache_edges = edges(0x1004, "b.le")
        result = _retarget_predicated_source_to_cache_branch(
            unit=SimpleNamespace(),
            source_effects=source_effects,
            source_recipes=source_recipes,
            cache_region=SimpleNamespace(edges=cache_edges),
            cache_code=bytes.fromhex("3f2800714d0000541f2003d5"),
            cache_start=0x1000,
            cache_instruction_base=0x1000,
            cache_scope_end=0x1100,
        )
        self.assertEqual(
            {(item.branch_guest_pc, item.desired_outcome) for item in result},
            {(0x200C, "taken"), (0x200C, "fallthrough")},
        )
        self.assertTrue(
            all(
                item.derivation.endswith(
                    ":predicated_source_cache_branch_exact_compare"
                )
                for item in result
            )
        )

        unsupported = _retarget_predicated_source_to_cache_branch(
            unit=SimpleNamespace(),
            source_effects=source_effects,
            source_recipes=source_recipes,
            cache_region=SimpleNamespace(edges=cache_edges),
            cache_code=bytes.fromhex("5f2800714d0000541f2003d5"),
            cache_start=0x1000,
            cache_instruction_base=0x1000,
            cache_scope_end=0x1100,
        )
        self.assertEqual(unsupported, ())

        shared_effects = (
            {
                "side": "arm32_source", "guest_pc": "0x3000",
                "mnemonic": "cmp", "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r3"},
                    {"type": "immediate", "value": 255},
                ],
            },
            {
                "side": "arm32_source", "guest_pc": "0x3004",
                "mnemonic": "movhs",
            },
            {
                "side": "arm32_source", "guest_pc": "0x3008",
                "mnemonic": "movths",
            },
        )
        shared_recipes = tuple(
            recipe(pc, outcome, tag)
            for pc, base in ((0x3004, "e"), (0x3008, "g"))
            for outcome, tag in (("fallthrough", base), ("taken", chr(ord(base) + 1)))
        )
        shared_edges = (*edges(0x4004, "b.lo"), *edges(0x4010, "b.lo"))
        shared = _retarget_predicated_source_to_cache_branch(
            unit=SimpleNamespace(),
            source_effects=shared_effects,
            source_recipes=shared_recipes,
            cache_region=SimpleNamespace(edges=shared_edges),
            cache_code=bytes.fromhex(
                "7ffc037143000054e21f805203e09f52430000541f2003d5"
            ),
            cache_start=0x4000,
            cache_instruction_base=0x4000,
            cache_scope_end=0x4100,
        )
        self.assertEqual(
            {(item.branch_guest_pc, item.desired_outcome) for item in shared},
            {
                (0x3004, "taken"), (0x3004, "fallthrough"),
                (0x3008, "taken"), (0x3008, "fallthrough"),
            },
        )

    def test_directed_cfg_recipe_certifies_infeasible_sequential_branch_outcome(
        self,
    ) -> None:
        def compare(immediate: int) -> dict[str, object]:
            return {
                "side": "arm32_source",
                "mnemonic": "cmp",
                "register_reads": ["r7"],
                "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r7"},
                    {"type": "immediate", "value": immediate},
                ],
            }

        def branch(mnemonic: str, target: int) -> dict[str, object]:
            return {
                "side": "arm32_source",
                "mnemonic": mnemonic,
                "register_reads": ["cpsr"],
                "register_writes": ["pc"],
                "operands": [],
                "control_flow": {
                    "kind": "conditional_direct_branch",
                    "mnemonic": mnemonic,
                    "target_guest_pc": target,
                },
            }

        instructions = tuple(
            MprojSourceInstruction(0x8CDD8 + ordinal * 4, MprojIsaState.ARM, 4)
            for ordinal in range(3)
        )
        effects = (
            compare(0),
            branch("bhi", 0x8D228),
            branch("beq", 0x8D258),
        )
        certificates = source_path_infeasibility_certificates(
            instructions=instructions,
            effects=effects,
        )
        self.assertEqual(len(certificates), 1)
        self.assertEqual(
            (certificates[0]["branch_guest_pc"], certificates[0]["outcome"]),
            ("0x8cde0", "fallthrough"),
        )
        self.assertEqual(certificates[0]["reachable_nzcv"], [6])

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
                (0x8CDDC, "fallthrough"),
                (0x8CDDC, "taken"),
                (0x8CDE0, "taken"),
            },
        )

        near_miss = (compare(1), effects[1], effects[2])
        self.assertEqual(
            source_path_infeasibility_certificates(
                instructions=instructions,
                effects=near_miss,
            ),
            (),
        )
        predicated_compare = (
            {**compare(0), "mnemonic": "cmpne"},
            effects[1],
            effects[2],
        )
        self.assertEqual(
            source_path_infeasibility_certificates(
                instructions=instructions,
                effects=predicated_compare,
            ),
            (),
        )

        interrupted_instructions = tuple(
            MprojSourceInstruction(0x8CDD8 + ordinal * 4, MprojIsaState.ARM, 4)
            for ordinal in range(4)
        )
        unconditional = {
            "side": "arm32_source",
            "mnemonic": "b",
            "register_reads": [],
            "register_writes": [],
            "operands": [],
            "control_flow": {
                "kind": "unconditional_direct_branch",
                "target_guest_pc": 0x8D300,
            },
        }
        self.assertEqual(
            source_path_infeasibility_certificates(
                instructions=interrupted_instructions,
                effects=(compare(0), effects[1], unconditional, effects[2]),
            ),
            (),
        )
        self.assertEqual(
            source_path_infeasibility_certificates(
                instructions=interrupted_instructions,
                effects=(
                    *effects,
                    {
                        "side": "arm32_source",
                        "mnemonic": "nop",
                        "register_reads": [],
                        "register_writes": [],
                        "operands": [],
                    },
                ),
            ),
            (),
        )

    def test_directed_cfg_recipe_propagates_entry_nzcv_through_predicated_load(
        self,
    ) -> None:
        def load(*, writeback: bool = False) -> dict[str, object]:
            return {
                "side": "arm32_source",
                "mnemonic": "ldrbne",
                "register_reads": ["sp"],
                "register_writes": ["r3"],
                "operands": [
                    {"type": "register", "name": "r3"},
                    {
                        "type": "memory",
                        "base": "sp",
                        "displacement": 748,
                        "index": None,
                        "scale": 1,
                        "shift_type": 0,
                        "shift_value": 0,
                    },
                ],
                "writeback": writeback,
            }

        effects = (
            load(),
            {
                "side": "arm32_source",
                "mnemonic": "tst",
                "register_reads": ["r3"],
                "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r3"},
                    {"type": "immediate", "value": 32},
                ],
            },
            {
                "side": "arm32_source",
                "mnemonic": "moveq",
                "register_reads": [],
                "register_writes": ["r1"],
                "operands": [
                    {"type": "register", "name": "r1"},
                    {"type": "immediate", "value": 1},
                ],
            },
            {
                "side": "arm32_source",
                "mnemonic": "movne",
                "register_reads": [],
                "register_writes": ["r1"],
                "operands": [
                    {"type": "register", "name": "r1"},
                    {"type": "immediate", "value": 2},
                ],
            },
            {
                "side": "arm32_source",
                "mnemonic": "ands",
                "register_reads": ["r3", "r7"],
                "register_writes": ["r3", "cpsr"],
                "operands": [
                    {"type": "register", "name": "r3"},
                    {"type": "register", "name": "r7"},
                    {"type": "immediate", "value": 6},
                ],
            },
        )
        instructions = tuple(
            MprojSourceInstruction(0x6400 + ordinal * 4, MprojIsaState.ARM, 4)
            for ordinal in range(len(effects))
        )
        recipes, rejected = build_directed_path_recipes(
            source_instructions=instructions,
            effects=effects,
        )
        self.assertEqual(rejected, ())
        by_outcome = {
            (item.branch_guest_pc, item.desired_outcome): item
            for item in recipes
        }
        self.assertEqual(
            set(by_outcome),
            {
                (0x6400, "fallthrough"), (0x6400, "taken"),
                (0x6408, "fallthrough"), (0x6408, "taken"),
                (0x640C, "fallthrough"), (0x640C, "taken"),
            },
        )
        stack_offset = 0x8000 + 748
        loaded_values = {
            key: dict(recipe.guest_stack_u32_overrides)[stack_offset]
            for key, recipe in by_outcome.items()
            if key[0] in {0x6408, 0x640C}
        }
        self.assertFalse(loaded_values[(0x6408, "taken")] & 32)
        self.assertFalse(loaded_values[(0x640C, "fallthrough")] & 32)
        self.assertTrue(loaded_values[(0x6408, "fallthrough")] & 32)
        self.assertTrue(loaded_values[(0x640C, "taken")] & 32)

        near_miss, near_miss_rejected = build_directed_path_recipes(
            source_instructions=instructions,
            effects=(load(writeback=True), *effects[1:]),
        )
        self.assertFalse(
            any(item.branch_guest_pc in {0x6408, 0x640C} for item in near_miss)
        )
        self.assertEqual(
            {item["guest_pc"] for item in near_miss_rejected},
            {0x6408, 0x640C},
        )

    def test_directed_cfg_recipe_includes_prior_edge_reachability(self) -> None:
        instructions = tuple(
            MprojSourceInstruction(0x2000 + ordinal * 4, MprojIsaState.ARM, 4)
            for ordinal in range(4)
        )
        effects = (
            {
                "side": "arm32_source", "mnemonic": "cmp",
                "register_reads": ["r0"], "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r0"},
                    {"type": "immediate", "value": 0},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "bne",
                "register_reads": ["cpsr"], "register_writes": ["pc"],
                "operands": [],
                "control_flow": {
                    "kind": "conditional_direct_branch",
                    "mnemonic": "bne", "target_guest_pc": 0x2100,
                },
            },
            {
                "side": "arm32_source", "mnemonic": "cmp",
                "register_reads": ["r1"], "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r1"},
                    {"type": "immediate", "value": 4},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "bhi",
                "register_reads": ["cpsr"], "register_writes": ["pc"],
                "operands": [],
                "control_flow": {
                    "kind": "conditional_direct_branch",
                    "mnemonic": "bhi", "target_guest_pc": 0x2200,
                },
            },
        )
        recipes, rejected = build_directed_path_recipes(
            source_instructions=instructions, effects=effects
        )
        self.assertEqual(rejected, ())
        later = next(
            item
            for item in recipes
            if item.branch_guest_pc == 0x200C
            and item.desired_outcome == "taken"
        )
        self.assertEqual(dict(later.gpr_overrides)[0], 0)
        self.assertGreater(dict(later.gpr_overrides)[1], 4)
        self.assertIn("prefix_edges", later.derivation)

    def test_cfg_direct_call_stops_before_opaque_helper(self) -> None:
        instructions = tuple(
            MprojSourceInstruction(pc, MprojIsaState.ARM, 4)
            for pc in (0x1000, 0x1004)
        )
        region, rejection = build_source_cfg_region(
            instructions=instructions,
            effects=(
                {"mnemonic": "mov", "register_writes": ["r0"]},
                {
                    "mnemonic": "bl",
                    "register_writes": ["lr", "pc"],
                    "control_flow": {
                        "kind": "direct_call",
                        "mnemonic": "bl",
                        "target_guest_pc": 0x2000,
                    },
                },
            ),
            entry_guest_pc=0x1000,
            materialized_boundaries=(),
            declared_exit_guest_pcs=(0x2000,),
        )
        self.assertIsNone(rejection)
        self.assertIsNotNone(region)
        self.assertEqual(region.exits[0].kind, "direct_call")
        self.assertEqual(region.exits[0].destination, 0x2000)

    def test_cfg_return_requires_unique_architectural_key(self) -> None:
        instructions = (MprojSourceInstruction(0x1000, MprojIsaState.ARM, 4),)
        effects = (
            {
                "mnemonic": "bx",
                "register_writes": ["pc"],
                "control_flow": {
                    "kind": "indirect_return",
                    "mnemonic": "bx",
                    "target_guest_pc": None,
                },
            },
        )
        _, rejection = build_source_cfg_region(
            instructions=instructions,
            effects=effects,
            entry_guest_pc=0x1000,
            materialized_boundaries=(),
            declared_exit_guest_pcs=(0x2000, 0x3000),
            return_targets={0x1000: (0x2000, 0x3000)},
        )
        self.assertEqual(rejection, "RETURN_ARCHITECTURAL_KEY_AMBIGUOUS")
        region, rejection = build_source_cfg_region(
            instructions=instructions,
            effects=effects,
            entry_guest_pc=0x1000,
            materialized_boundaries=(),
            declared_exit_guest_pcs=(0x2000,),
            return_targets={0x1000: (0x2000,)},
        )
        self.assertIsNone(rejection)
        self.assertEqual(region.exits[0].kind, "return")

    def test_source_control_descriptor_recognizes_predicated_returns(self) -> None:
        for label, code in (
            ("popne_pc", bytes.fromhex("7080bd18")),
            ("bxne_lr", bytes.fromhex("1eff2f11")),
        ):
            with self.subTest(shape=label):
                control = source_control_descriptor(
                    regions=(SimpleNamespace(start=0x1000, data=code),),
                    guest_pc=0x1000,
                    isa_state=MprojIsaState.ARM,
                    size=4,
                )
                self.assertEqual(control["kind"], "indirect_return")
                self.assertEqual(control["mnemonic"][-2:], "ne")

        no_pc = source_control_descriptor(
            regions=(SimpleNamespace(
                start=0x1000, data=bytes.fromhex("3000bd18")
            ),),
            guest_pc=0x1000,
            isa_state=MprojIsaState.ARM,
            size=4,
        )
        self.assertNotEqual(no_pc["kind"], "indirect_return")
        bx_register = source_control_descriptor(
            regions=(SimpleNamespace(
                start=0x1000, data=bytes.fromhex("13ff2f11")
            ),),
            guest_pc=0x1000,
            isa_state=MprojIsaState.ARM,
            size=4,
        )
        self.assertEqual(bx_register["kind"], "indirect_branch")

    def test_cfg_backedge_splits_only_at_materializable_header(self) -> None:
        instructions = tuple(
            MprojSourceInstruction(pc, MprojIsaState.ARM, 4)
            for pc in (0x1000, 0x1004)
        )
        effects = (
            {"mnemonic": "add", "register_writes": ["r0"]},
            {
                "mnemonic": "b",
                "register_writes": ["pc"],
                "control_flow": {
                    "kind": "unconditional_direct_branch",
                    "mnemonic": "b",
                    "target_guest_pc": 0x1000,
                },
            },
        )
        _, rejection = build_source_cfg_region(
            instructions=instructions,
            effects=effects,
            entry_guest_pc=0x1000,
            materialized_boundaries=(),
            declared_exit_guest_pcs=(),
        )
        self.assertEqual(rejection, "LOOP_ENTRY_UNMATERIALIZED")
        region, rejection = build_source_cfg_region(
            instructions=instructions,
            effects=effects,
            entry_guest_pc=0x1000,
            materialized_boundaries=(0x1000,),
            declared_exit_guest_pcs=(),
        )
        self.assertIsNone(rejection)
        self.assertEqual(region.exits[0].kind, "backedge")

    def test_cfg_unknown_indirect_target_rejects(self) -> None:
        _, rejection = build_source_cfg_region(
            instructions=(MprojSourceInstruction(0x1000, MprojIsaState.ARM, 4),),
            effects=(
                {
                    "mnemonic": "bx",
                    "register_writes": ["pc"],
                    "control_flow": {
                        "kind": "indirect_branch",
                        "target_guest_pc": None,
                    },
                },
            ),
            entry_guest_pc=0x1000,
            materialized_boundaries=(),
            declared_exit_guest_pcs=(),
        )
        self.assertEqual(rejection, "INDIRECT_TARGET_OPAQUE")

    def test_cfg_unvisited_sibling_cannot_promote(self) -> None:
        instructions = tuple(
            MprojSourceInstruction(pc, MprojIsaState.ARM, 4)
            for pc in (0x1000, 0x1004, 0x1008)
        )
        _, rejection = build_source_cfg_region(
            instructions=instructions,
            effects=(
                {
                    "mnemonic": "b",
                    "register_writes": ["pc"],
                    "control_flow": {
                        "kind": "unconditional_direct_branch",
                        "target_guest_pc": 0x1008,
                    },
                },
                {"mnemonic": "add", "register_writes": ["r0"]},
                {"mnemonic": "add", "register_writes": ["r1"]},
            ),
            entry_guest_pc=0x1000,
            materialized_boundaries=(),
            declared_exit_guest_pcs=(0x100C,),
        )
        self.assertEqual(rejection, "SOURCE_CREDITED_NODE_UNREACHABLE")

    def test_cfg_pairing_collapses_isa_specific_linear_lowering(self) -> None:
        source, source_rejection = build_source_cfg_region(
            instructions=(
                MprojSourceInstruction(0x1000, MprojIsaState.ARM, 4),
                MprojSourceInstruction(0x1004, MprojIsaState.ARM, 4),
            ),
            effects=(
                {"mnemonic": "mov", "register_writes": ["r0"]},
                {
                    "mnemonic": "b",
                    "register_writes": ["pc"],
                    "control_flow": {
                        "kind": "unconditional_direct_branch",
                        "target_guest_pc": 0x1008,
                    },
                },
            ),
            entry_guest_pc=0x1000,
            materialized_boundaries=(),
            declared_exit_guest_pcs=(0x1008,),
        )
        cache, cache_rejection = build_cache_cfg_region(
            cache_code=bytes.fromhex(
                "1f2003d51f2003d51f2003d501000014"
            ),
            cache_start=0,
            entry_code_offset=0,
            materialized_boundaries=(),
            declared_exit_code_offsets=(16,),
        )
        self.assertIsNone(source_rejection)
        self.assertIsNone(cache_rejection)
        source_digest = normalized_cfg_effect_digest(source)
        cache_digest = normalized_cfg_effect_digest(cache)
        self.assertEqual(source_digest, cache_digest)
        proof = pair_cfg_regions(
            source_region=source,
            cache_region=cache,
            entry_key=MprojDispatchKey(
                0x1000, MprojIsaState.ARM, 0
            ).as_record(),
            binding_identity=0,
            source_effects_digest=source_digest,
            cache_effects_digest=cache_digest,
            endpoint_identity_pairs=(("a" * 64, "a" * 64),),
        )
        self.assertIsNotNone(proof)
        self.assertEqual(len(proof.edge_pairs), 1)

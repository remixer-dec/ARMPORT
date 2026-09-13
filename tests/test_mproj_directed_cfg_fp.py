from __future__ import annotations

import unittest
from types import SimpleNamespace

from armport.mproj_bridge import MprojCacheError
from armport.mproj_campaign import (
    generate_mproj_state_recipes,
    materialize_mproj_generated_state,
)
from armport.mproj_cfg import (
    _register_is_scalar_f32_integer_result,
    _solve_f64_compare_input,
    build_directed_path_recipes,
)
from armport.mproj_dispatcher import MprojDispatchKey, MprojIsaState
from armport.mproj_emulator import (
    GUEST_DATA_BASE,
    _materialize_cache_unit_vector_live_ins,
    _validate_fp_transfer_cache_shape,
)
from armport.mproj_fp_semantics import (
    MPROJ_FP_EXTENDED_PRECISIONS_VERSION,
    MPROJ_FP_SEMANTICS_VERSION,
    classify_mproj_fp_source_mnemonic,
    mproj_fp_semantics_version,
    validate_mproj_fp_source_shapes,
)
from armport.mproj_unit_campaign import _materialize_directed_path_state
from armport.mproj_verification_ir import MprojSourceInstruction


class MprojDirectedCfgFpTests(unittest.TestCase):
    def test_fp_extended_precision_boundaries_and_f64_directed_inputs(self) -> None:
        import capstone
        import math
        import struct
        from armport.mproj_cfg import _solve_f64_compare_input
        from armport.mproj_fp_semantics import (
            MPROJ_FP_SEMANTICS_VERSION, MPROJ_FP_EXTENDED_PRECISIONS_VERSION,
            classify_mproj_fp_source_mnemonic, mproj_fp_semantics_version,
            validate_mproj_fp_source_shapes,
        )

        def effect(mnemonic, names, *, compare=False):
            return {"side": "arm32_source", "mnemonic": mnemonic,
                    "register_reads": names if compare else names[1:],
                    "register_writes": ["fpscr_nzcv"] if compare else names[:1],
                    "operands": [{"type": "register", "name": name} for name in names]}

        decoder = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
        decoder.detail = True
        for mnemonic, names in (
            ("vabs.f64", ("d8", "d10")), ("vneg.f64", ("d8", "d10")),
            ("vnmul.f64", ("d8", "d10", "d12")), ("vsqrt.f32", ("s8", "s14")),
            ("vcmp.f64", ("d10", "d12")), ("vcmpe.f64", ("d10", "d12")),
        ):
            compare = mnemonic.startswith("vcmp")
            item = effect(mnemonic, names, compare=compare)
            validate_mproj_fp_source_shapes((item,))
            self.assertEqual(mproj_fp_semantics_version((item,)), MPROJ_FP_EXTENDED_PRECISIONS_VERSION)
            self.assertIsNotNone(classify_mproj_fp_source_mnemonic(mnemonic))
            for bad in (
                {**item, "mnemonic": mnemonic.replace(".", "ne.", 1)},
                effect(mnemonic, tuple(("s" if n[0] == "d" else "d") + n[1:] for n in names), compare=compare),
                {**item, "operands": item["operands"][:-1]},
            ):
                with self.assertRaises(MprojCacheError):
                    validate_mproj_fp_source_shapes((bad,))
        self.assertEqual(mproj_fp_semantics_version((effect("vabs.f32", ("s8", "s10")),)), MPROJ_FP_SEMANTICS_VERSION)
        for mnemonic in ("vabs.f16", "vneg.f16", "vnmul.f16", "vsqrt.f16", "vcmp.f16", "vcmpe.f16"):
            self.assertIsNone(classify_mproj_fp_source_mnemonic(mnemonic))

        compare = effect("vcmpe.f64", ("d10", "d12"), compare=True)
        unit = SimpleNamespace(cache_start=0, cache_end=4, normalized_effects=(compare,))
        for code in ("c022771e", "d022371e", "d822601e"):
            decoded = {i.address: i for i in decoder.disasm(bytes.fromhex(code), 0)}
            with self.assertRaises(MprojCacheError):
                # Wrong signaling/width, or register replaced with zero.
                _validate_fp_transfer_cache_shape(unit, decoded, None)
                _materialize_cache_unit_vector_live_ins(engine=None, unit=unit, decoded=decoded, vector_image=bytes(256))

        for left, right in ((0, 3), (17, 31)):
            compare = effect("vcmp.f64", (f"d{left}", f"d{right}"), compare=True)
            # Exact sign producers generalize independently of the D allocation.
            prefix = (effect("vneg.f64", (f"d{left}", f"d{left}")),)
            for condition in ("eq", "gt", "lt", "vs"):
                for taken in (False, True):
                    solved = _solve_f64_compare_input(effects=(*prefix, compare), compare_index=1,
                        condition=condition, desired_taken=taken)
                    self.assertIsNotNone(solved)
                    self.assertEqual(set(solved), {2 * left, 2 * left + 1, 2 * right, 2 * right + 1})
                    def value(index):
                        bits = solved[2 * index] | (solved[2 * index + 1] << 32)
                        return struct.unpack("<d", bits.to_bytes(8, "little"))[0]
                    a, b = -value(left), value(right)
                    holds = {"eq": a == b, "gt": a > b, "lt": a < b or math.isnan(a) or math.isnan(b),
                             "vs": math.isnan(a) or math.isnan(b)}[condition]
                    self.assertEqual(holds, taken)
            for clobber in (f"s{left * 2 + 1}", f"d{left}", f"q{left // 2}"):
                bad = effect("vldr", (clobber,))
                self.assertIsNone(_solve_f64_compare_input(effects=(bad, compare), compare_index=1,
                    condition="gt", desired_taken=True))
        compare = effect("vcmp.f64", ("d0", "d1"), compare=True)
        self.assertIsNone(_solve_f64_compare_input(effects=(compare,), compare_index=0,
            condition="gt", desired_taken=True, initial_vector_overrides={0: 0, 1: 0, 2: 0, 3: 0}))
        self.assertIsNone(_solve_f64_compare_input(effects=(compare,), compare_index=0,
            condition="gt", desired_taken=True, initial_vector_overrides={0: 1, 1: 0, 2: 0, 3: 0}))
        transfer = {"side": "arm32_source", "mnemonic": "vmrs",
                    "register_reads": ["fpscr_nzcv"], "register_writes": ["cpsr"],
                    "operands": [{"type": "register", "name": name} for name in ("apsr_nzcv", "fpscr")]}
        branch = {"side": "arm32_source", "mnemonic": "bgt",
                  "register_reads": ["cpsr"], "register_writes": ["pc"], "operands": [],
                  "control_flow": {"kind": "conditional_direct_branch", "mnemonic": "bgt", "target_guest_pc": 0x1900}}
        for zero in (False, True):
            item = compare if not zero else {**compare, "register_reads": ["d0"],
                "operands": [compare["operands"][0], {"type": "immediate", "value": 0}]}
            recipes, rejected = build_directed_path_recipes(
                source_instructions=tuple(MprojSourceInstruction(0x1800 + i * 4, MprojIsaState.ARM, 4) for i in range(3)),
                effects=(item, transfer, branch),
            )
            self.assertEqual(rejected, ())
            self.assertEqual({r.desired_outcome for r in recipes}, {"taken", "fallthrough"})
            self.assertTrue(all(r.derivation == "backward_exact_f64_compare_inputs" for r in recipes))

    def test_directed_predicate_recipe_drives_vmrs_from_fpscr_nzcv(self) -> None:
        instructions = tuple(
            MprojSourceInstruction(pc, MprojIsaState.ARM, 4)
            for pc in (0x1000, 0x1004, 0x1008)
        )
        effects = (
            {
                "side": "arm32_source",
                "effect_id": "1" * 64,
                "mnemonic": "vldr",
                "register_reads": ["sp"],
                "register_writes": ["s0"],
                "operands": [],
            },
            {
                "side": "arm32_source",
                "effect_id": "2" * 64,
                "mnemonic": "vmrs",
                "register_reads": ["fpscr"],
                "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "apsr_nzcv"},
                    {"type": "register", "name": "fpscr"},
                ],
            },
            {
                "side": "arm32_source",
                "effect_id": "3" * 64,
                "mnemonic": "movgt",
                "register_reads": ["cpsr"],
                "register_writes": ["r6"],
                "operands": [
                    {"type": "register", "name": "r6"},
                    {"type": "immediate", "value": 2},
                ],
            },
        )
        recipes, rejected = build_directed_path_recipes(
            source_instructions=instructions,
            effects=effects,
        )
        self.assertEqual(rejected, ())
        self.assertEqual(len(recipes), 2)
        executed = next(item for item in recipes if item.desired_outcome == "taken")
        self.assertIsNone(executed.nzcv_override)
        self.assertIsNotNone(executed.fpscr_nzcv_override)
        self.assertEqual(executed.derivation, "direct_fpscr_nzcv_via_vmrs")

    def test_directed_cfg_recipe_solves_live_f32_compare_inputs(self) -> None:
        instructions = tuple(
            MprojSourceInstruction(0x1800 + ordinal * 4, MprojIsaState.ARM, 4)
            for ordinal in range(3)
        )
        effects = (
            {
                "side": "arm32_source",
                "mnemonic": "vcmpe.f32",
                "register_reads": ["s0", "s2"],
                "register_writes": ["fpscr_nzcv"],
                "operands": [
                    {"type": "register", "name": "s0"},
                    {"type": "register", "name": "s2"},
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
            {
                "side": "arm32_source",
                "mnemonic": "bgt",
                "register_reads": ["cpsr"],
                "register_writes": ["pc"],
                "operands": [],
                "control_flow": {
                    "kind": "conditional_direct_branch",
                    "mnemonic": "bgt",
                    "target_guest_pc": 0x1900,
                },
            },
        )
        recipes, rejected = build_directed_path_recipes(
            source_instructions=instructions, effects=effects
        )
        self.assertEqual(rejected, ())
        self.assertEqual(len(recipes), 2)
        taken = next(item for item in recipes if item.desired_outcome == "taken")
        self.assertEqual(
            set(dict(taken.vector_u32_overrides)), {0, 2}
        )
        self.assertIsNone(taken.fpscr_nzcv_override)
        self.assertEqual(taken.derivation, "forward_exact_f32_path_inputs")

    def test_directed_cfg_recipe_patches_dynamic_vldr_in_guest_data(self) -> None:
        instructions = tuple(
            MprojSourceInstruction(0x1A00 + ordinal * 4, MprojIsaState.ARM, 4)
            for ordinal in range(4)
        )
        effects = (
            {
                "side": "arm32_source", "mnemonic": "vldr",
                "register_reads": ["sl"], "register_writes": ["s0"],
                "operands": [
                    {"type": "register", "name": "s0"},
                    {
                        "type": "memory", "base": "sl", "index": None,
                        "displacement": 540, "scale": 1,
                        "shift_type": 0, "shift_value": 0,
                    },
                ],
                "writeback": False,
            },
            {
                "side": "arm32_source", "mnemonic": "vcmpe.f32",
                "register_reads": ["s0"], "register_writes": ["fpscr_nzcv"],
                "operands": [
                    {"type": "register", "name": "s0"},
                    {"type": "immediate", "value": 0},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "vmrs",
                "register_reads": ["fpscr_nzcv"], "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "apsr_nzcv"},
                    {"type": "register", "name": "fpscr"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "bgt",
                "register_reads": ["cpsr"], "register_writes": ["pc"],
                "operands": [],
                "control_flow": {
                    "kind": "conditional_direct_branch", "mnemonic": "bgt",
                    "target_guest_pc": 0x1B00,
                },
            },
        )
        recipes, rejected = build_directed_path_recipes(
            source_instructions=instructions, effects=effects
        )
        self.assertEqual(rejected, ())
        taken = next(item for item in recipes if item.desired_outcome == "taken")
        self.assertEqual(dict(taken.gpr_overrides)[10], GUEST_DATA_BASE + 0x2000)
        offset = 0x2000 + 540
        self.assertIn(offset, dict(taken.guest_data_u32_overrides))
        key = MprojDispatchKey(0x1A00, MprojIsaState.ARM, 0)
        state = materialize_mproj_generated_state(
            key=key, recipe=generate_mproj_state_recipes(0x4E5334)[0]
        )
        materialized = _materialize_directed_path_state(
            state=state, recipe=taken
        )
        guest_data = next(item for item in materialized.memory if item.name == "guest_data")
        self.assertEqual(
            int.from_bytes(guest_data.data[offset:offset + 4], "little"),
            dict(taken.guest_data_u32_overrides)[offset],
        )
        self.assertEqual(
            materialized.boundary.memory,
            tuple(item.state_record() for item in materialized.memory),
        )

    def test_directed_cfg_recipe_uses_immutable_f32_vldr_literal(self) -> None:
        instructions = tuple(
            MprojSourceInstruction(0x1A80 + ordinal * 4, MprojIsaState.ARM, 4)
            for ordinal in range(8)
        )
        literal_effect_id = "1" * 64
        source_effects = (
            {
                "side": "arm32_source", "mnemonic": "ldr",
                "register_reads": ["sl"], "register_writes": ["r0"],
                "operands": [
                    {"type": "register", "name": "r0"},
                    {
                        "type": "memory", "base": "sl", "index": None,
                        "displacement": 532, "scale": 1,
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
                    {"type": "immediate", "value": 124},
                ],
                "flags": {"writes_nzcv": True},
            },
            {
                "side": "arm32_source", "mnemonic": "bne",
                "register_reads": ["cpsr"], "register_writes": ["pc"],
                "operands": [],
                "control_flow": {
                    "kind": "conditional_direct_branch", "mnemonic": "bne",
                    "target_guest_pc": 0x1B40,
                },
            },
            {
                "side": "arm32_source", "effect_id": literal_effect_id,
                "mnemonic": "vldr",
                "register_reads": ["pc"], "register_writes": ["s0"],
                "operands": [
                    {"type": "register", "name": "s0"},
                    {
                        "type": "memory", "base": "pc", "index": None,
                        "displacement": 32, "scale": 1,
                        "shift_type": 0, "shift_value": 0,
                    },
                ],
                "writeback": False,
            },
            {
                "side": "arm32_source", "mnemonic": "vldr",
                "register_reads": ["sl"], "register_writes": ["s2"],
                "operands": [
                    {"type": "register", "name": "s2"},
                    {
                        "type": "memory", "base": "sl", "index": None,
                        "displacement": 544, "scale": 1,
                        "shift_type": 0, "shift_value": 0,
                    },
                ],
                "writeback": False,
            },
            {
                "side": "arm32_source", "mnemonic": "vcmpe.f32",
                "register_reads": ["s0", "s2"],
                "register_writes": ["fpscr_nzcv"],
                "operands": [
                    {"type": "register", "name": "s0"},
                    {"type": "register", "name": "s2"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "vmrs",
                "register_reads": ["fpscr_nzcv"], "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "apsr_nzcv"},
                    {"type": "register", "name": "fpscr"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "bgt",
                "register_reads": ["cpsr"], "register_writes": ["pc"],
                "operands": [],
                "control_flow": {
                    "kind": "conditional_direct_branch", "mnemonic": "bgt",
                    "target_guest_pc": 0x1B80,
                },
            },
        )
        literal_contract = {
            "side": "architectural_contract",
            "kind": "immutable_literal_address_materialization",
            "materialization_kind": "literal_value",
            "source_effect_id": literal_effect_id,
            "literal_bytes": "a4707d3f",
        }
        recipes, rejected = build_directed_path_recipes(
            source_instructions=instructions,
            effects=(*source_effects, literal_contract),
        )
        self.assertEqual(rejected, ())
        fp_branch_pc = 0x1A9C
        fp_recipes = [item for item in recipes if item.branch_guest_pc == fp_branch_pc]
        self.assertEqual(
            {item.desired_outcome for item in fp_recipes},
            {"taken", "fallthrough"},
        )
        self.assertTrue(
            all(
                item.derivation.startswith("backward_vcmpe_exact_f32_inputs")
                for item in fp_recipes
            )
        )
        prior_fallthrough = next(
            item
            for item in recipes
            if item.branch_guest_pc == 0x1A88
            and item.desired_outcome == "fallthrough"
        )
        shared_base = dict(prior_fallthrough.gpr_overrides)[10]
        self.assertTrue(
            all(0 not in dict(item.vector_u32_overrides) for item in fp_recipes)
        )
        self.assertTrue(
            all(dict(item.gpr_overrides)[10] == shared_base for item in fp_recipes)
        )
        dynamic_offset = shared_base - GUEST_DATA_BASE + 544
        self.assertTrue(
            all(
                dynamic_offset in dict(item.guest_data_u32_overrides)
                for item in fp_recipes
            )
        )

        unsupported_contract = {
            **literal_contract,
            "materialization_kind": "literal_address",
        }
        unsupported_recipes, unsupported_rejected = build_directed_path_recipes(
            source_instructions=instructions,
            effects=(*source_effects, unsupported_contract),
        )
        self.assertFalse(
            any(item.branch_guest_pc == fp_branch_pc for item in unsupported_recipes)
        )
        self.assertEqual(len(unsupported_rejected), 2)

    def test_directed_cfg_recipe_jointly_solves_prior_fp_branches_and_vadd(self) -> None:
        mnemonics = (
            "vcmpe.f32", "vmrs", "ble", "vcmpe.f32", "vmrs", "bhi",
            "vadd.f32", "vcmpe.f32", "vmrs", "bmi",
        )
        instructions = tuple(
            MprojSourceInstruction(0x1C00 + ordinal * 4, MprojIsaState.ARM, 4)
            for ordinal in range(len(mnemonics))
        )
        compare = lambda left, right: {
            "side": "arm32_source", "mnemonic": "vcmpe.f32",
            "register_reads": [left] + ([] if isinstance(right, int) else [right]),
            "register_writes": ["fpscr_nzcv"],
            "operands": [
                {"type": "register", "name": left},
                ({"type": "immediate", "value": right} if isinstance(right, int)
                 else {"type": "register", "name": right}),
            ],
        }
        vmrs = {
            "side": "arm32_source", "mnemonic": "vmrs",
            "register_reads": ["fpscr_nzcv"], "register_writes": ["cpsr"],
            "operands": [
                {"type": "register", "name": "apsr_nzcv"},
                {"type": "register", "name": "fpscr"},
            ],
        }
        def branch(index: int, mnemonic: str) -> dict:
            return {
                "side": "arm32_source", "mnemonic": mnemonic,
                "register_reads": ["cpsr"], "register_writes": ["pc"],
                "operands": [],
                "control_flow": {
                    "kind": "conditional_direct_branch", "mnemonic": mnemonic,
                    "target_guest_pc": 0x1D00 + index * 4,
                },
            }
        effects = (
            compare("s0", 0), vmrs, branch(0, "ble"),
            compare("s2", "s1"), vmrs, branch(1, "bhi"),
            {
                "side": "arm32_source", "mnemonic": "vadd.f32",
                "register_reads": ["s2", "s0"], "register_writes": ["s0"],
                "operands": [
                    {"type": "register", "name": "s0"},
                    {"type": "register", "name": "s2"},
                    {"type": "register", "name": "s0"},
                ],
            },
            compare("s1", "s0"), vmrs, branch(2, "bmi"),
        )
        recipes, rejected = build_directed_path_recipes(
            source_instructions=instructions, effects=effects
        )
        self.assertEqual(rejected, ())
        final = [item for item in recipes if item.branch_guest_pc == 0x1C24]
        self.assertEqual({item.desired_outcome for item in final}, {"taken", "fallthrough"})
        self.assertTrue(all(item.derivation.startswith("forward_exact_f32") for item in final))

    def test_directed_cfg_recipe_solves_f32_to_gpr_conversion_chain(self) -> None:
        instructions = tuple(
            MprojSourceInstruction(0x2700 + ordinal * 4, MprojIsaState.ARM, 4)
            for ordinal in range(11)
        )
        effects = (
            {
                "side": "arm32_source", "mnemonic": "vcvt.f32.u32",
                "register_reads": ["s13"], "register_writes": ["s15"],
                "operands": [
                    {"type": "register", "name": "s15"},
                    {"type": "register", "name": "s13"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "vmov",
                "register_reads": ["r2"], "register_writes": ["s13"],
                "operands": [
                    {"type": "register", "name": "s13"},
                    {"type": "register", "name": "r2"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "vsub.f32",
                "register_reads": ["s15", "s14"], "register_writes": ["s14"],
                "operands": [
                    {"type": "register", "name": "s14"},
                    {"type": "register", "name": "s15"},
                    {"type": "register", "name": "s14"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "vcvt.f32.u32",
                "register_reads": ["s13"], "register_writes": ["s15"],
                "operands": [
                    {"type": "register", "name": "s15"},
                    {"type": "register", "name": "s13"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "vdiv.f32",
                "register_reads": ["s14", "s15"], "register_writes": ["s15"],
                "operands": [
                    {"type": "register", "name": "s15"},
                    {"type": "register", "name": "s14"},
                    {"type": "register", "name": "s15"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "vmul.f32",
                "register_reads": ["s15", "s16"], "register_writes": ["s15"],
                "operands": [
                    {"type": "register", "name": "s15"},
                    {"type": "register", "name": "s15"},
                    {"type": "register", "name": "s16"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "vcvt.s32.f32",
                "register_reads": ["s15"], "register_writes": ["s15"],
                "operands": [
                    {"type": "register", "name": "s15"},
                    {"type": "register", "name": "s15"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "vmov",
                "register_reads": ["s15"], "register_writes": ["r3"],
                "operands": [
                    {"type": "register", "name": "r3"},
                    {"type": "register", "name": "s15"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "cmp",
                "register_reads": ["r3"], "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "r3"},
                    {"type": "immediate", "value": 0},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "movlt",
                "register_reads": ["cpsr", "r7"], "register_writes": ["r3"],
                "operands": [
                    {"type": "register", "name": "r3"},
                    {"type": "register", "name": "r7"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "nop",
                "register_reads": [], "register_writes": [], "operands": [],
            },
        )
        recipes, rejected = build_directed_path_recipes(
            source_instructions=instructions, effects=effects
        )
        self.assertEqual(rejected, ())
        final = [item for item in recipes if item.branch_guest_pc == 0x2724]
        self.assertEqual(
            {item.desired_outcome for item in final}, {"taken", "fallthrough"}
        )
        self.assertTrue(all(item.vector_u32_overrides for item in final))
        self.assertTrue(all(dict(item.gpr_overrides).get(2) == 1 for item in final))

        unsupported = list(effects)
        unsupported[4] = {**unsupported[4], "mnemonic": "vrecpe.f32"}
        _, unsupported_rejected = build_directed_path_recipes(
            source_instructions=instructions, effects=unsupported
        )
        self.assertEqual(
            [item["reason"] for item in unsupported_rejected],
            ["comparison_expression_unsupported", "comparison_expression_unsupported"],
        )

        alias_clobber = {
            "side": "arm32_source", "mnemonic": "veor",
            "register_reads": ["d8"], "register_writes": ["d7"],
            "operands": [
                {"type": "register", "name": "d7"},
                {"type": "register", "name": "d8"},
                {"type": "register", "name": "d8"},
            ],
        }
        aliased_effects = (*effects[:2], alias_clobber, *effects[2:])
        aliased_instructions = tuple(
            MprojSourceInstruction(0x2700 + ordinal * 4, MprojIsaState.ARM, 4)
            for ordinal in range(len(aliased_effects))
        )
        _, aliased_rejected = build_directed_path_recipes(
            source_instructions=aliased_instructions, effects=aliased_effects
        )
        self.assertEqual(
            [item["reason"] for item in aliased_rejected],
            ["comparison_expression_unsupported", "comparison_expression_unsupported"],
        )

    def test_directed_cfg_recipe_solves_signed_gpr_to_f32_conversion(self) -> None:
        instructions = tuple(
            MprojSourceInstruction(0x27C0 + ordinal * 4, MprojIsaState.ARM, 4)
            for ordinal in range(7)
        )
        effects = (
            {
                "side": "arm32_source", "mnemonic": "add",
                "register_reads": ["r1", "r2"], "register_writes": ["r4"],
                "operands": [
                    {"type": "register", "name": "r4"},
                    {"type": "register", "name": "r1"},
                    {"type": "register", "name": "r2"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "add",
                "register_reads": ["r4"], "register_writes": ["r4"],
                "operands": [
                    {"type": "register", "name": "r4"},
                    {"type": "register", "name": "r4"},
                    {"type": "immediate", "value": 7},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "vmov",
                "register_reads": ["r4"], "register_writes": ["s5"],
                "operands": [
                    {"type": "register", "name": "s5"},
                    {"type": "register", "name": "r4"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "vcvt.f32.s32",
                "register_reads": ["s5"], "register_writes": ["s6"],
                "operands": [
                    {"type": "register", "name": "s6"},
                    {"type": "register", "name": "s5"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "vcmpe.f32",
                "register_reads": ["s6"], "register_writes": ["fpscr_nzcv"],
                "operands": [
                    {"type": "register", "name": "s6"},
                    {"type": "floating_point", "value": 0.0},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "vmrs",
                "register_reads": ["fpscr_nzcv"], "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "apsr_nzcv"},
                    {"type": "register", "name": "fpscr"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "vstrgt",
                "register_reads": ["cpsr", "s6", "r8"], "register_writes": [],
                "operands": [
                    {"type": "register", "name": "s6"},
                    {
                        "type": "memory", "base": "r8", "index": None,
                        "displacement": 0, "scale": 1,
                        "shift_type": 0, "shift_value": 0,
                    },
                ],
                "writeback": False,
            },
        )
        recipes, rejected = build_directed_path_recipes(
            source_instructions=instructions, effects=effects
        )
        self.assertEqual(rejected, ())
        final = [item for item in recipes if item.branch_guest_pc == 0x27D8]
        self.assertEqual(
            {item.desired_outcome for item in final}, {"taken", "fallthrough"}
        )
        for recipe in final:
            gpr = dict(recipe.gpr_overrides)
            raw = (gpr[1] + gpr[2] + 7) & 0xFFFF_FFFF
            signed = raw if raw < 0x8000_0000 else raw - 0x1_0000_0000
            self.assertEqual(signed > 0, recipe.desired_outcome == "taken")
            self.assertNotIn(5, dict(recipe.vector_u32_overrides))
            self.assertNotIn(6, dict(recipe.vector_u32_overrides))

        malformed = list(effects)
        malformed[2] = {**malformed[2], "register_reads": ["r3"]}
        malformed_recipes, malformed_rejected = build_directed_path_recipes(
            source_instructions=instructions, effects=tuple(malformed)
        )
        self.assertFalse(
            any(item.branch_guest_pc == 0x27D8 for item in malformed_recipes)
        )
        self.assertEqual(len(malformed_rejected), 2)

        predicated = list(effects)
        predicated[3] = {**predicated[3], "mnemonic": "vcvtne.f32.s32"}
        predicated_recipes, predicated_rejected = build_directed_path_recipes(
            source_instructions=instructions, effects=tuple(predicated)
        )
        self.assertFalse(
            any(item.branch_guest_pc == 0x27D8 for item in predicated_recipes)
        )
        self.assertEqual(len(predicated_rejected), 2)

    def test_directed_cfg_recipe_preserves_suppressed_predicated_vmov_lane(self) -> None:
        instructions = tuple(
            MprojSourceInstruction(0x2600 + ordinal * 4, MprojIsaState.ARM, 4)
            for ordinal in range(5)
        )
        effects = (
            {
                "side": "arm32_source", "mnemonic": "vmrs",
                "register_reads": ["fpscr_nzcv"], "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "apsr_nzcv"},
                    {"type": "register", "name": "fpscr"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "vmovls.f32",
                "register_reads": ["s9"], "register_writes": ["s15"],
                "operands": [
                    {"type": "register", "name": "s15"},
                    {"type": "register", "name": "s9"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "vcmpe.f32",
                "register_reads": ["s14", "s15"],
                "register_writes": ["fpscr_nzcv"],
                "operands": [
                    {"type": "register", "name": "s15"},
                    {"type": "register", "name": "s14"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "vmrs",
                "register_reads": ["fpscr_nzcv"], "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "apsr_nzcv"},
                    {"type": "register", "name": "fpscr"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "vmovlt.f32",
                "register_reads": ["s1"], "register_writes": ["s0"],
                "operands": [
                    {"type": "register", "name": "s0"},
                    {"type": "register", "name": "s1"},
                ],
            },
        )
        recipes, rejected = build_directed_path_recipes(
            source_instructions=instructions, effects=effects
        )
        self.assertEqual(rejected, ())
        final = [item for item in recipes if item.branch_guest_pc == 0x2610]
        self.assertEqual(
            {item.desired_outcome for item in final}, {"taken", "fallthrough"}
        )
        self.assertTrue(all(item.vector_u32_overrides for item in final))

    def test_directed_cfg_recipe_interprets_f32_f64_sqrt_chain(self) -> None:
        mnemonics = (
            "vldr", "vmla.f32", "vcvt.f64.f32", "vsqrt.f64",
            "vcvt.f32.f64", "vmul.f32", "vcmpe.f32", "vmrs",
            "vmovhi.f32",
        )
        instructions = tuple(
            MprojSourceInstruction(0x2D00 + index * 4, MprojIsaState.ARM, 4)
            for index in range(len(mnemonics))
        )
        effects = (
            {
                "side": "arm32_source", "mnemonic": "vldr",
                "register_reads": ["r4"], "register_writes": ["s14"],
                "operands": [
                    {"type": "register", "name": "s14"},
                    {
                        "type": "memory", "base": "r4", "index": None,
                        "displacement": 4, "scale": 1,
                        "shift_type": 0, "shift_value": 0,
                    },
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "vmla.f32",
                "register_reads": ["s14", "s15"],
                "register_writes": ["s15"],
                "operands": [
                    {"type": "register", "name": "s15"},
                    {"type": "register", "name": "s14"},
                    {"type": "register", "name": "s14"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "vcvt.f64.f32",
                "register_reads": ["s15"], "register_writes": ["d7"],
                "operands": [
                    {"type": "register", "name": "d7"},
                    {"type": "register", "name": "s15"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "vsqrt.f64",
                "register_reads": ["d7"], "register_writes": ["d7"],
                "operands": [
                    {"type": "register", "name": "d7"},
                    {"type": "register", "name": "d7"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "vcvt.f32.f64",
                "register_reads": ["d7"], "register_writes": ["s15"],
                "operands": [
                    {"type": "register", "name": "s15"},
                    {"type": "register", "name": "d7"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "vmul.f32",
                "register_reads": ["s12", "s15"],
                "register_writes": ["s15"],
                "operands": [
                    {"type": "register", "name": "s15"},
                    {"type": "register", "name": "s15"},
                    {"type": "register", "name": "s12"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "vcmpe.f32",
                "register_reads": ["s13", "s15"],
                "register_writes": ["fpscr_nzcv"],
                "operands": [
                    {"type": "register", "name": "s15"},
                    {"type": "register", "name": "s13"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "vmrs",
                "register_reads": ["fpscr_nzcv"],
                "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "apsr_nzcv"},
                    {"type": "register", "name": "fpscr"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "vmovhi.f32",
                "register_reads": ["s13"], "register_writes": ["s15"],
                "operands": [
                    {"type": "register", "name": "s15"},
                    {"type": "register", "name": "s13"},
                ],
            },
        )
        recipes, rejected = build_directed_path_recipes(
            source_instructions=instructions, effects=effects
        )
        self.assertEqual(rejected, ())
        final = [item for item in recipes if item.branch_guest_pc == 0x2D20]
        self.assertEqual(
            {item.desired_outcome for item in final}, {"taken", "fallthrough"}
        )
        self.assertTrue(
            all(item.derivation == "forward_exact_f32_path_inputs" for item in final)
        )

        unsupported = list(effects)
        unsupported[3] = {
            **unsupported[3],
            "mnemonic": "vdiv.f64",
            "register_reads": ["d6", "d7"],
            "operands": [
                {"type": "register", "name": "d7"},
                {"type": "register", "name": "d7"},
                {"type": "register", "name": "d6"},
            ],
        }
        near_miss, near_miss_rejected = build_directed_path_recipes(
            source_instructions=instructions, effects=tuple(unsupported)
        )
        self.assertFalse(
            any(item.branch_guest_pc == 0x2D20 for item in near_miss)
        )
        self.assertEqual(
            sum(
                item.get("guest_pc") == 0x2D20
                for item in near_miss_rejected
            ),
            2,
        )

    def test_directed_cfg_recipe_keeps_loaded_vldr_bases_and_values_distinct(
        self,
    ) -> None:
        instructions = tuple(
            MprojSourceInstruction(0x2A00 + ordinal * 4, MprojIsaState.ARM, 4)
            for ordinal in range(9)
        )
        effects = (
            {
                "side": "arm32_source", "mnemonic": "ldr",
                "register_reads": ["r0"], "register_writes": ["r1"],
                "operands": [
                    {"type": "register", "name": "r1"},
                    {"type": "memory", "base": "r0", "index": None,
                     "displacement": 0, "scale": 1,
                     "shift_type": 0, "shift_value": 0},
                ],
                "writeback": False,
            },
            {
                "side": "arm32_source", "mnemonic": "add",
                "register_reads": ["r1"], "register_writes": ["r2"],
                "operands": [
                    {"type": "register", "name": "r2"},
                    {"type": "register", "name": "r1"},
                    {"type": "immediate", "value": 64},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "vldr",
                "register_reads": ["r2"], "register_writes": ["s2"],
                "operands": [
                    {"type": "register", "name": "s2"},
                    {"type": "memory", "base": "r2", "index": None,
                     "displacement": 0, "scale": 1,
                     "shift_type": 0, "shift_value": 0},
                ],
                "writeback": False,
            },
            {
                "side": "arm32_source", "mnemonic": "vcvt.f32.s32",
                "register_reads": ["s2"], "register_writes": ["s2"],
                "operands": [
                    {"type": "register", "name": "s2"},
                    {"type": "register", "name": "s2"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "add",
                "register_reads": ["r1"], "register_writes": ["r2"],
                "operands": [
                    {"type": "register", "name": "r2"},
                    {"type": "register", "name": "r1"},
                    {"type": "immediate", "value": 128},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "vldr",
                "register_reads": ["r2"], "register_writes": ["s4"],
                "operands": [
                    {"type": "register", "name": "s4"},
                    {"type": "memory", "base": "r2", "index": None,
                     "displacement": 0, "scale": 1,
                     "shift_type": 0, "shift_value": 0},
                ],
                "writeback": False,
            },
            {
                "side": "arm32_source", "mnemonic": "vcmpe.f32",
                "register_reads": ["s2", "s4"],
                "register_writes": ["fpscr_nzcv"],
                "operands": [
                    {"type": "register", "name": "s2"},
                    {"type": "register", "name": "s4"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "vmrs",
                "register_reads": ["fpscr_nzcv"], "register_writes": ["cpsr"],
                "operands": [
                    {"type": "register", "name": "apsr_nzcv"},
                    {"type": "register", "name": "fpscr"},
                ],
            },
            {
                "side": "arm32_source", "mnemonic": "vmovmi.f32",
                "register_reads": ["s4"], "register_writes": ["s2"],
                "operands": [
                    {"type": "register", "name": "s2"},
                    {"type": "register", "name": "s4"},
                ],
            },
        )
        recipes, rejected = build_directed_path_recipes(
            source_instructions=instructions, effects=effects
        )
        self.assertEqual(rejected, ())
        self.assertEqual(
            {item.desired_outcome for item in recipes},
            {"taken", "fallthrough"},
        )
        self.assertTrue(
            all(len(item.guest_data_u32_overrides) == 3 for item in recipes)
        )

        indexed = list(effects)
        indexed_address = dict(indexed[5]["operands"][1])
        indexed_address["index"] = "r3"
        indexed[5] = {
            **indexed[5],
            "register_reads": ["r2", "r3"],
            "operands": [indexed[5]["operands"][0], indexed_address],
        }
        near_miss, near_miss_rejected = build_directed_path_recipes(
            source_instructions=instructions, effects=tuple(indexed)
        )
        self.assertEqual(near_miss, ())
        self.assertEqual(len(near_miss_rejected), 2)

    def test_directed_cfg_recipe_jointly_solves_fp_selected_orrs_inputs(
        self,
    ) -> None:
        instructions = tuple(
            MprojSourceInstruction(0x2B00 + ordinal * 4, MprojIsaState.ARM, 4)
            for ordinal in range(12)
        )
        effects = (
            {
                "side": "arm32_source", "mnemonic": "vldr",
                "register_reads": ["r8"], "register_writes": ["s0"],
                "operands": [
                    {"type": "register", "name": "s0"},
                    {"type": "memory", "base": "r8", "index": None,
                     "displacement": 0, "scale": 1,
                     "shift_type": 0, "shift_value": 0},
                ],
                "writeback": False,
            },
            {"side": "arm32_source", "mnemonic": "mov",
             "register_reads": [], "register_writes": ["r0"],
             "operands": [{"type": "register", "name": "r0"},
                          {"type": "immediate", "value": 0}]},
            {
                "side": "arm32_source", "guest_pc": "0x2b08",
                "isa_state": "arm", "mnemonic": "vldr",
                "register_reads": ["pc"], "register_writes": ["s4"],
                "operands": [
                    {"type": "register", "name": "s4"},
                    {"type": "memory", "base": "pc", "index": None,
                     "displacement": 0x100, "scale": 1,
                     "shift_type": 0, "shift_value": 0},
                ],
                "writeback": False,
            },
            {"side": "arm32_source", "mnemonic": "mov",
             "register_reads": [], "register_writes": ["r1"],
             "operands": [{"type": "register", "name": "r1"},
                          {"type": "immediate", "value": 0}]},
            {"side": "arm32_source", "mnemonic": "vcmpe.f32",
             "register_reads": ["s0", "s4"],
             "register_writes": ["fpscr_nzcv"],
             "operands": [{"type": "register", "name": "s0"},
                          {"type": "register", "name": "s4"}]},
            {"side": "arm32_source", "mnemonic": "vmrs",
             "register_reads": ["fpscr_nzcv"], "register_writes": ["cpsr"],
             "operands": [{"type": "register", "name": "apsr_nzcv"},
                          {"type": "register", "name": "fpscr"}]},
            {"side": "arm32_source", "mnemonic": "vcmpe.f32",
             "register_reads": ["s0"], "register_writes": ["fpscr_nzcv"],
             "operands": [{"type": "register", "name": "s0"},
                          {"type": "immediate", "value": 0}]},
            {"side": "arm32_source", "mnemonic": "movmi",
             "register_reads": [], "register_writes": ["r0"],
             "operands": [{"type": "register", "name": "r0"},
                          {"type": "immediate", "value": 1}]},
            {"side": "arm32_source", "mnemonic": "vmrs",
             "register_reads": ["fpscr_nzcv"], "register_writes": ["cpsr"],
             "operands": [{"type": "register", "name": "apsr_nzcv"},
                          {"type": "register", "name": "fpscr"}]},
            {"side": "arm32_source", "mnemonic": "movmi",
             "register_reads": [], "register_writes": ["r1"],
             "operands": [{"type": "register", "name": "r1"},
                          {"type": "immediate", "value": 1}]},
            {"side": "arm32_source", "mnemonic": "orrs",
             "register_reads": ["r0", "r1"],
             "register_writes": ["r0", "cpsr"],
             "operands": [{"type": "register", "name": "r0"},
                          {"type": "register", "name": "r1"},
                          {"type": "register", "name": "r0"}]},
            {"side": "arm32_source", "mnemonic": "vmovne.f32",
             "register_reads": ["s2"], "register_writes": ["s0"],
             "operands": [{"type": "register", "name": "s0"},
                          {"type": "register", "name": "s2"}]},
        )
        literal_address = 0x2B08 + 8 + 0x100
        recipes, rejected = build_directed_path_recipes(
            source_instructions=instructions,
            effects=effects,
            immutable_elf_regions=(
                (literal_address, (0xC2C8_0000).to_bytes(4, "little")),
            ),
        )
        self.assertEqual(rejected, ())
        final = [item for item in recipes if item.branch_guest_pc == 0x2B2C]
        self.assertEqual(
            {item.desired_outcome for item in final},
            {"taken", "fallthrough"},
        )

        unsupported = list(effects)
        unsupported[10] = {**unsupported[10], "mnemonic": "orns"}
        near_miss, near_miss_rejected = build_directed_path_recipes(
            source_instructions=instructions,
            effects=tuple(unsupported),
            immutable_elf_regions=(
                (literal_address, (0xC2C8_0000).to_bytes(4, "little")),
            ),
        )
        self.assertFalse(
            any(item.branch_guest_pc == 0x2B2C for item in near_miss)
        )
        self.assertEqual(len(near_miss_rejected), 2)

    def test_directed_cfg_prefers_exact_zero_through_f32_integer_result(self) -> None:
        mnemonics = (
            "vmov", "vcvt.f32.u32", "vmov.f32", "vdiv.f32", "vmul.f32",
            "vmov.f32", "vmul.f32", "vcvt.u32.f32", "vmov", "cmp", "movlo",
        )
        instructions = tuple(
            MprojSourceInstruction(0x2740 + index * 4, MprojIsaState.ARM, 4)
            for index in range(len(mnemonics))
        )
        reg = lambda name: {"type": "register", "name": name}
        effects = (
            {"side": "arm32_source", "mnemonic": "vmov",
             "register_reads": ["r0"], "register_writes": ["s0"],
             "operands": [reg("s0"), reg("r0")]},
            {"side": "arm32_source", "mnemonic": "vcvt.f32.u32",
             "register_reads": ["s0"], "register_writes": ["s0"],
             "operands": [reg("s0"), reg("s0")]},
            {"side": "arm32_source", "mnemonic": "vmov.f32",
             "register_reads": [], "register_writes": ["s2"],
             "operands": [reg("s2"), {"type": "floating_point", "value": 255.0}]},
            {"side": "arm32_source", "mnemonic": "vdiv.f32",
             "register_reads": ["s0", "s2"], "register_writes": ["s0"],
             "operands": [reg("s0"), reg("s0"), reg("s2")]},
            {"side": "arm32_source", "mnemonic": "vmul.f32",
             "register_reads": ["s0"], "register_writes": ["s0"],
             "operands": [reg("s0"), reg("s0"), reg("s0")]},
            {"side": "arm32_source", "mnemonic": "vmov.f32",
             "register_reads": [], "register_writes": ["s2"],
             "operands": [reg("s2"), {"type": "floating_point", "value": 256.0}]},
            {"side": "arm32_source", "mnemonic": "vmul.f32",
             "register_reads": ["s0", "s2"], "register_writes": ["s0"],
             "operands": [reg("s0"), reg("s0"), reg("s2")]},
            {"side": "arm32_source", "mnemonic": "vcvt.u32.f32",
             "register_reads": ["s0"], "register_writes": ["s0"],
             "operands": [reg("s0"), reg("s0")]},
            {"side": "arm32_source", "mnemonic": "vmov",
             "register_reads": ["s0"], "register_writes": ["r1"],
             "operands": [reg("r1"), reg("s0")]},
            {"side": "arm32_source", "mnemonic": "cmp",
             "register_reads": ["r1"], "register_writes": ["cpsr"],
             "operands": [reg("r1"), {"type": "immediate", "value": 255}]},
            {"side": "arm32_source", "mnemonic": "movlo",
             "register_reads": ["cpsr"], "register_writes": ["r2"],
             "operands": [reg("r2"), {"type": "immediate", "value": 1}]},
        )
        self.assertTrue(
            _register_is_scalar_f32_integer_result(effects, 9, "r1")
        )
        near_miss = list(effects)
        near_miss[7] = {**near_miss[7], "mnemonic": "vcvt.f32.u32"}
        self.assertFalse(
            _register_is_scalar_f32_integer_result(tuple(near_miss), 9, "r1")
        )

        recipes, rejected = build_directed_path_recipes(
            source_instructions=instructions, effects=effects
        )
        self.assertEqual(rejected, ())
        taken = next(
            item for item in recipes
            if item.branch_guest_pc == 0x2768 and item.desired_outcome == "taken"
        )
        self.assertEqual(dict(taken.gpr_overrides)[0], 0)

    def test_f32_path_solver_brackets_immutable_literal_threshold(self) -> None:
        import struct

        instructions = tuple(
            MprojSourceInstruction(0x1C00 + ordinal * 4, MprojIsaState.ARM, 4)
            for ordinal in range(4)
        )
        literal_effect_id = "2" * 64
        effects = (
            {
                "side": "arm32_source",
                "effect_id": literal_effect_id,
                "mnemonic": "vldr",
                "register_reads": ["pc"],
                "register_writes": ["s2"],
                "operands": [
                    {"type": "register", "name": "s2"},
                    {
                        "type": "memory",
                        "base": "pc",
                        "index": None,
                        "displacement": 92,
                        "scale": 1,
                        "shift_type": 0,
                        "shift_value": 0,
                    },
                ],
            },
            {
                "side": "arm32_source",
                "mnemonic": "vcmpe.f32",
                "register_reads": ["s0", "s2"],
                "register_writes": ["fpscr_nzcv"],
                "operands": [
                    {"type": "register", "name": "s0"},
                    {"type": "register", "name": "s2"},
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
            {
                "side": "arm32_source",
                "mnemonic": "bgt",
                "register_reads": ["cpsr"],
                "register_writes": ["pc"],
                "operands": [],
                "control_flow": {
                    "kind": "conditional_direct_branch",
                    "mnemonic": "bgt",
                    "target_guest_pc": 0x1D00,
                },
            },
        )
        literal_contract = {
            "side": "architectural_contract",
            "kind": "immutable_literal_address_materialization",
            "materialization_kind": "literal_value",
            "source_effect_id": literal_effect_id,
            "literal_bytes": "00005c42",
        }

        recipes, rejected = build_directed_path_recipes(
            source_instructions=instructions,
            effects=(*effects, literal_contract),
        )

        self.assertEqual(rejected, ())
        self.assertEqual(
            {item.desired_outcome for item in recipes},
            {"taken", "fallthrough"},
        )
        taken = next(item for item in recipes if item.desired_outcome == "taken")
        self.assertEqual(dict(taken.vector_u32_overrides)[0], 0x425C_0001)

        # An independent integer guard forces the backward FP solver while
        # retaining the state needed to reach the later comparison.
        prefix = (
            {
                "side": "arm32_source", "mnemonic": "cmp",
                "register_reads": ["r1"], "register_writes": ["cpsr"],
                "operands": [{"type": "register", "name": "r1"},
                             {"type": "immediate", "value": 74}],
            },
            {
                "side": "arm32_source", "mnemonic": "bne",
                "register_reads": ["cpsr"], "register_writes": ["pc"],
                "operands": [],
                "control_flow": {"kind": "conditional_direct_branch",
                                 "mnemonic": "bne", "target_guest_pc": 0x1E00},
            },
        )
        guarded_instructions = tuple(
            MprojSourceInstruction(0x1BF8 + ordinal * 4, MprojIsaState.ARM, 4)
            for ordinal in range(6)
        )
        for threshold in (55.0, 137.5, -55.0):
            with self.subTest(threshold=threshold):
                contract = {**literal_contract,
                            "literal_bytes": struct.pack("<f", threshold).hex()}
                guarded, failures = build_directed_path_recipes(
                    source_instructions=guarded_instructions,
                    effects=(*prefix, *effects, contract),
                )
                self.assertEqual(failures, ())
                self.assertEqual(len(guarded), 4)
                taken = next(item for item in guarded
                             if item.branch_guest_pc == 0x1C0C
                             and item.desired_outcome == "taken")
                self.assertEqual(dict(taken.gpr_overrides)[1], 74)
                value = struct.unpack("<f", dict(taken.vector_u32_overrides)[0].to_bytes(4, "little"))[0]
                self.assertGreater(value, threshold)
        guarded, failures = build_directed_path_recipes(
            source_instructions=guarded_instructions,
            effects=(*prefix, *effects,
                     {**literal_contract, "materialization_kind": "literal_address"}),
        )
        self.assertEqual(len(failures), 2)
        self.assertTrue(all(item.branch_guest_pc == 0x1BFC for item in guarded))

        unsupported_recipes, unsupported_rejected = build_directed_path_recipes(
            source_instructions=instructions,
            effects=(
                *effects,
                {**literal_contract, "materialization_kind": "literal_address"},
            ),
        )
        self.assertEqual(unsupported_recipes, ())
        self.assertEqual(len(unsupported_rejected), 2)

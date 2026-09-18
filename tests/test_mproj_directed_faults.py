from __future__ import annotations

import unittest
from dataclasses import replace
import tempfile
from pathlib import Path
from types import SimpleNamespace

from armport.mproj_bridge import (
    MprojBindingProfile,
    MprojCacheError,
    parse_mproj_cache,
)
from armport.mproj_campaign import (
    _validate_fault_observation,
    generate_mproj_state_recipes,
    materialize_mproj_generated_state,
)
from armport.mproj_cfg import MprojDirectedPathRecipe
from armport.mproj_dispatcher import MprojDispatchKey, MprojIsaState
from armport.mproj_address_equations import source_entry_address_equation
from armport.mproj_emulator import (
    GUEST_DATA_BASE,
    _architectural_unit_fault_address,
    _source_fault_has_explicit_memory_operand,
    MprojUnicornBoundaryRunner,
)
from armport.mproj_execution_faults import (
    _paired_fault_adjustment_required,
    _validate_entry_load_materializations,
    _validate_entry_register_materializations,
)
from armport.mproj_runtime_state import MprojExitReason
from armport.mproj_unit_campaign import (
    _directed_loaded_compare_accepts_value,
    _fault_reachability_recipe,
    _materialize_directed_fault_state,
    _materialize_matching_runtime_fault_page,
    _materialize_memory_access_state,
    _relaxable_directed_fault_address_overrides,
)
from armport.mproj_unit_state import _plan_entry_load_values
from armport.mproj_verification_builder import _source_entry_address_equation
from .helpers import write_arm_elf
from .mproj_support.states import _concrete_state
from .mproj_support.units import _verification_unit
from .test_milestone_k import _write_portable_cache


class MprojDirectedFaultTests(unittest.TestCase):
    def test_directed_fault_state_preserves_prior_vldr_fallthrough_value(self) -> None:
        base_recipe = generate_mproj_state_recipes(0x4E5334)[0]
        state = materialize_mproj_generated_state(
            key=MprojDispatchKey(0x1A00, MprojIsaState.ARM, 0),
            recipe=base_recipe,
        )
        branch_guest_pc = 0x1A08
        first_fault_id = "a" * 64
        second_fault_id = "b" * 64
        first = {
            "access_engine_version": "paired-ordered-events-v3-per-event-restart",
            "access_event_ordinal": 0,
            "access_size": 4,
            "source_guest_pc": "0x1a00",
            "source_address": {
                "base": "sl", "index": None, "displacement": 540,
                "scale": 1, "shift_type": 0, "shift_value": 0,
            },
            "fault_id": first_fault_id,
            "source_condition": "al",
        }
        second = {
            **first,
            "access_event_ordinal": 1,
            "source_guest_pc": "0x1a0c",
            "source_address": {**first["source_address"], "displacement": 544},
            "fault_id": second_fault_id,
        }
        directed = MprojDirectedPathRecipe.create(
            target_outcome_id="c" * 64,
            branch_guest_pc=branch_guest_pc,
            desired_outcome="fallthrough",
            gpr_overrides={10: GUEST_DATA_BASE + 0x2000},
            vector_u32_overrides={},
            guest_data_u32_overrides={0x2000 + 540: 0x3F800000},
            nzcv_override=None,
            derivation="test_prior_vldr",
        )
        selected = _fault_reachability_recipe(
            access=second,
            source_effects=(
                {
                    "side": "arm32_source",
                    "guest_pc": hex(branch_guest_pc),
                    "control_flow": {
                        "kind": "conditional_direct_branch",
                        "target_guest_pc": 0x1A20,
                    },
                },
            ),
            directed_recipes=(directed,),
        )
        self.assertEqual(selected, directed)
        focused = _materialize_memory_access_state(
            state=state,
            accesses=(first, second),
            focus_fault_id=second_fault_id,
        )
        combined = _materialize_directed_fault_state(
            state=focused,
            recipe=directed,
            accesses=(first, second),
            focus_fault_id=second_fault_id,
        )
        registers = combined.boundary.gpr_r0_r14
        first_address = registers[10] + 540
        second_address = registers[10] + 544
        self.assertEqual(first_address & -0x1000, second_address & -0x1000)
        region = next(
            item
            for item in combined.memory
            if item.start <= first_address < item.start + len(item.data)
        )
        offset = first_address - region.start
        self.assertEqual(
            int.from_bytes(region.data[offset:offset + 4], "little"),
            0x3F800000,
        )
        self.assertEqual(
            combined.boundary.memory,
            tuple(item.state_record() for item in combined.memory),
        )

    def test_directed_fault_loaded_compare_replacement_preserves_named_edge(
        self,
    ) -> None:
        branch_guest_pc = 0x1A08
        effects = (
            {
                "side": "arm32_source",
                "guest_pc": "0x1a00",
                "mnemonic": "ldr",
                "register_writes": ["r1"],
            },
            {
                "side": "arm32_source",
                "guest_pc": "0x1a04",
                "mnemonic": "cmp",
                "operands": [
                    {"type": "register", "name": "r1"},
                    {"type": "immediate", "value": 0},
                ],
            },
            {
                "side": "arm32_source",
                "guest_pc": hex(branch_guest_pc),
                "mnemonic": "beq",
                "control_flow": {
                    "kind": "conditional_direct_branch",
                    "mnemonic": "beq",
                    "target_guest_pc": 0x1A20,
                },
            },
        )
        fallthrough = MprojDirectedPathRecipe.create(
            target_outcome_id="d" * 64,
            branch_guest_pc=branch_guest_pc,
            desired_outcome="fallthrough",
            gpr_overrides={},
            vector_u32_overrides={},
            guest_data_u32_overrides={},
            nzcv_override=None,
            derivation="test_loaded_compare",
        )
        self.assertTrue(
            _directed_loaded_compare_accepts_value(
                recipe=fallthrough,
                effects=effects,
                destination_register="r1",
                value=1,
            )
        )
        self.assertFalse(
            _directed_loaded_compare_accepts_value(
                recipe=fallthrough,
                effects=effects,
                destination_register="r1",
                value=0,
            )
        )
        register_compare = (
            effects[0],
            {
                **effects[1],
                "operands": [
                    {"type": "register", "name": "r1"},
                    {"type": "register", "name": "r2"},
                ],
            },
            effects[2],
        )
        self.assertFalse(
            _directed_loaded_compare_accepts_value(
                recipe=fallthrough,
                effects=register_compare,
                destination_register="r1",
                value=1,
            )
        )

    def test_runtime_fault_pages_materialize_both_paired_addresses(self) -> None:
        state = materialize_mproj_generated_state(
            key=MprojDispatchKey(0x1A00, MprojIsaState.ARM, 0),
            recipe=generate_mproj_state_recipes(0x4E5334)[0],
        )
        execution = SimpleNamespace(
            source_run=SimpleNamespace(
                exit_reason=MprojExitReason.FAULT_RESTART,
                fault={"address": "0x31000100", "size": 4},
            ),
            cache_run=SimpleNamespace(
                exit_reason=MprojExitReason.FAULT_RESTART,
                fault={"address": "0x32000200", "size": 8},
            ),
        )
        expanded = _materialize_matching_runtime_fault_page(state, execution)
        self.assertIsNotNone(expanded)
        starts = {item.start for item in expanded.memory}
        self.assertIn(0x31000000, starts)
        self.assertIn(0x32000000, starts)
        self.assertIsNone(
            _materialize_matching_runtime_fault_page(expanded, execution)
        )
        one_sided = SimpleNamespace(
            source_run=SimpleNamespace(
                exit_reason=MprojExitReason.RUNTIME_HELPER,
                fault=None,
            ),
            cache_run=SimpleNamespace(
                exit_reason=MprojExitReason.FAULT_RESTART,
                fault={"address": "0x33000300", "size": 4},
            ),
        )
        expanded = _materialize_matching_runtime_fault_page(state, one_sided)
        self.assertIsNotNone(expanded)
        self.assertIn(0x33000000, {item.start for item in expanded.memory})

        same_host_page = SimpleNamespace(
            source_run=SimpleNamespace(
                exit_reason=MprojExitReason.FAULT_RESTART,
                fault={"address": "0x34000100", "size": 4},
            ),
            cache_run=SimpleNamespace(
                exit_reason=MprojExitReason.FAULT_RESTART,
                fault={"address": "0x34002100", "size": 4},
            ),
        )
        expanded = _materialize_matching_runtime_fault_page(state, same_host_page)
        self.assertIsNotNone(expanded)
        for start in (0x34000000, 0x34002000):
            matches = [item for item in expanded.memory if item.start == start]
            self.assertEqual(len(matches), 1)
            self.assertEqual(len(matches[0].data), 4096)
        overflow = SimpleNamespace(
            source_run=SimpleNamespace(
                exit_reason=MprojExitReason.FAULT_RESTART,
                fault={"address": "0xfffffffe", "size": 4},
            ),
            cache_run=SimpleNamespace(
                exit_reason=MprojExitReason.FAULT_RESTART,
                fault={"address": "0x34002100", "size": 4},
            ),
        )
        self.assertIsNone(_materialize_matching_runtime_fault_page(state, overflow))

    def test_focused_fault_label_requires_observed_restart_edge(self) -> None:
        fault_id = "d" * 64
        unit = _verification_unit(
            source_pc=0x1000,
            cache_start=0x2000,
            exit_pc=0x1004,
        )
        normal = SimpleNamespace(
            exit_reason=MprojExitReason.FRAGMENT_EXIT,
            fault=None,
            typed_exit={"edge_id": fault_id},
        )
        with self.assertRaisesRegex(
            MprojCacheError, "MPROJ_UNIT_CASE_FAULT"
        ):
            _validate_fault_observation(
                unit=unit,
                fault_obligation_id=fault_id,
                cache_run=normal,
                source_run=normal,
            )
        restarted = SimpleNamespace(
            exit_reason=MprojExitReason.FAULT_RESTART,
            fault={"address": "0x30001000"},
            typed_exit={"edge_id": fault_id},
        )
        _validate_fault_observation(
            unit=unit,
            fault_obligation_id=fault_id,
            cache_run=restarted,
            source_run=restarted,
        )
        self.assertEqual(
            _architectural_unit_fault_address(
                0xFFFF_FFFF_E222_2220,
                observed_fault_id=fault_id,
            ),
            0xE222_2220,
        )
        self.assertEqual(
            _architectural_unit_fault_address(
                0xFFFF_FFFF_E222_2220,
                observed_fault_id=None,
            ),
            0xFFFF_FFFF_E222_2220,
        )

    def test_directed_fault_address_relocation_requires_exact_cmp_branch(self) -> None:
        register = lambda name: {"type": "register", "name": name}
        immediate = lambda value: {"type": "immediate", "value": value}
        compare = {
            "side": "arm32_source",
            "guest_pc": "0x1000",
            "mnemonic": "cmp",
            "operands": [register("r3"), immediate(0)],
        }
        branch = {
            "side": "arm32_source",
            "guest_pc": "0x1004",
            "mnemonic": "bhs",
            "control_flow": {
                "kind": "conditional_direct_branch",
                "mnemonic": "bhs",
            },
        }
        recipe = MprojDirectedPathRecipe.create(
            target_outcome_id="a" * 64,
            branch_guest_pc=0x1004,
            desired_outcome="taken",
            gpr_overrides={3: 1},
            vector_u32_overrides={},
            guest_data_u32_overrides={},
            nzcv_override=None,
            derivation="test",
        )
        access = {
            "source_address": {
                "base": "r3",
                "index": None,
                "displacement": 8,
            },
        }
        self.assertEqual(
            _relaxable_directed_fault_address_overrides(
                recipe=recipe,
                effects=(compare, branch),
                accesses=(access,),
            ),
            frozenset({3}),
        )
        for effects, changed_access in (
            (({**compare, "mnemonic": "tst"}, branch), access),
            ((compare, {"side": "arm32_source", "mnemonic": "mov"}, branch), access),
            ((compare, branch), {"source_address": {"base": "r2"}}),
        ):
            with self.subTest(near_miss=(effects, changed_access)):
                self.assertFalse(
                    _relaxable_directed_fault_address_overrides(
                        recipe=recipe,
                        effects=effects,
                        accesses=(changed_access,),
                    )
                )

    def test_joint_fault_solver_handles_base_index_alias_and_event_ordinal(self) -> None:
        recipe = generate_mproj_state_recipes(0x4E5334)[0]
        state = materialize_mproj_generated_state(
            key=MprojDispatchKey(0x1000, MprojIsaState.ARM, 0),
            recipe=recipe,
        )
        first = {
            "access_engine_version": "paired-ordered-events-v3-per-event-restart",
            "access_event_ordinal": 0,
            "access_size": 4,
            "source_address": {
                "base": "r0",
                "index": "r1",
                "displacement": 0,
                "scale": 1,
                "shift_type": 0,
                "shift_value": 0,
            },
            "fault_id": "1" * 64,
            "source_condition": "al",
        }
        second = {
            **first,
            "access_event_ordinal": 1,
            "source_address": {
                "base": "r1",
                "index": None,
                "displacement": 4,
                "scale": 1,
                "shift_type": 0,
                "shift_value": 0,
            },
            "fault_id": "2" * 64,
        }
        solved = _materialize_memory_access_state(
            state=state,
            accesses=(first, second),
            focus_fault_id=second["fault_id"],
        )
        registers = solved.boundary.gpr_r0_r14
        first_address = (registers[0] + registers[1]) & 0xFFFF_FFFF
        second_address = (registers[1] + 4) & 0xFFFF_FFFF
        self.assertEqual(first_address & -0x1000, second_address & -0x1000)
        self.assertGreaterEqual(first_address, GUEST_DATA_BASE)
        self.assertGreaterEqual(second_address, GUEST_DATA_BASE)

    def test_joint_fault_solver_materializes_every_free_address_register(self) -> None:
        recipe = generate_mproj_state_recipes(0x4E5334)[0]
        state = materialize_mproj_generated_state(
            key=MprojDispatchKey(0x1000, MprojIsaState.ARM, 0),
            recipe=recipe,
        )
        registers = list(state.boundary.gpr_r0_r14)
        registers[1] = 0xFFFF_FFFF
        state = replace(
            state,
            boundary=replace(
                state.boundary,
                gpr_r0_r14=tuple(registers),
            ),
        )
        access = {
            "access_engine_version": "paired-ordered-events-v3-per-event-restart",
            "access_event_ordinal": 0,
            "access_size": 4,
            "source_address": {
                "base": "r0",
                "index": "r1",
                "displacement": 0,
                "scale": 1,
                "shift_type": 0,
                "shift_value": 0,
            },
            "fault_id": "3" * 64,
            "source_condition": "al",
        }
        solved = _materialize_memory_access_state(
            state=state,
            accesses=(access,),
            focus_fault_id=access["fault_id"],
        )
        solved_registers = solved.boundary.gpr_r0_r14
        self.assertEqual(solved_registers[1], 0)
        self.assertEqual(
            (solved_registers[0] + solved_registers[1]) & 0xFFF,
            0,
        )

    def test_joint_fault_solver_materializes_constant_entry_address(self) -> None:
        state = materialize_mproj_generated_state(
            key=MprojDispatchKey(0x1000, MprojIsaState.ARM, 0),
            recipe=generate_mproj_state_recipes(0x4E5334)[0],
        )
        address = GUEST_DATA_BASE + 0x1234
        access = {
            "access_engine_version": "paired-ordered-events-v3-per-event-restart",
            "access_event_ordinal": 0,
            "access_size": 4,
            "source_address": {"absolute": address},
            "source_entry_address_equation": {
                "coefficients": {}, "constant": address,
            },
            "fault_id": "7" * 64,
            "source_condition": "al",
        }
        solved = _materialize_memory_access_state(
            state=state,
            accesses=(access,),
        )
        self.assertTrue(
            any(
                region.start <= address
                and address + 4 <= region.start + len(region.data)
                for region in solved.memory
            )
        )

    def test_joint_fault_solver_coalesces_aliased_load_values(self) -> None:
        state = materialize_mproj_generated_state(
            key=MprojDispatchKey(0x1000, MprojIsaState.ARM, 0),
            recipe=generate_mproj_state_recipes(0x4E5334)[0],
        )
        common = {
            "access_engine_version": "paired-ordered-events-v3-per-event-restart",
            "access_size": 4,
            "source_condition": "al",
            "source_address": {"base": "r0", "displacement": 0},
        }
        dependency_address = {"coefficients": {"r0": 1}, "constant": 0}
        dependencies = [
            {
                "ordinal": ordinal,
                "destination_register": register,
                "width": 4,
                "address_equation": dependency_address,
            }
            for ordinal, register in enumerate(("r1", "r2"))
        ]
        accesses = (
            {
                **common,
                "access_event_ordinal": 0,
                "source_entry_address_equation": dependency_address,
                "fault_id": "8" * 64,
            },
            {
                **common,
                "access_event_ordinal": 1,
                "source_entry_address_equation": {
                    "coefficients": {}, "constant": 0,
                    "load_coefficients": {"0": 1},
                    "load_value_model": "per-load-ssa-v1",
                    "load_materializations": dependencies,
                },
                "fault_id": "9" * 64,
            },
            {
                **common,
                "access_event_ordinal": 2,
                "source_entry_address_equation": {
                    "coefficients": {}, "constant": 0,
                    "load_coefficients": {"1": 1},
                    "load_value_model": "per-load-ssa-v1",
                    "load_materializations": dependencies,
                },
                "fault_id": "a" * 64,
            },
        )
        solved = _materialize_memory_access_state(
            state=state,
            accesses=accesses,
        )
        registers = solved.boundary.gpr_r0_r14
        planned = _plan_entry_load_values(
            accesses=accesses,
            registers=registers,
            memory=solved.memory,
        )
        self.assertEqual(planned[0], planned[1])
        self.assertEqual(
            registers[1:3], state.boundary.gpr_r0_r14[1:3]
        )
        load_address = registers[0]
        region = next(
            item
            for item in solved.memory
            if item.start <= load_address
            and load_address + 4 <= item.start + len(item.data)
        )
        offset = load_address - region.start
        self.assertEqual(
            int.from_bytes(region.data[offset:offset + 4], "little"),
            planned[0],
        )

    def test_joint_fault_solver_accepts_wrapped_shared_register_equation(self) -> None:
        recipe = generate_mproj_state_recipes(0x4E5334)[0]
        state = materialize_mproj_generated_state(
            key=MprojDispatchKey(0x1000, MprojIsaState.ARM, 0),
            recipe=recipe,
        )
        common = {
            "access_engine_version": "paired-ordered-events-v3-per-event-restart",
            "access_size": 4,
            "source_condition": "al",
        }
        accesses = (
            {
                **common,
                "access_event_ordinal": 0,
                "source_address": {
                    "base": "r1", "index": None, "displacement": 0,
                    "scale": 1, "shift_type": 0, "shift_value": 0,
                },
                "fault_id": "4" * 64,
            },
            {
                **common,
                "access_event_ordinal": 1,
                "source_address": {
                    "base": "r0", "index": None, "displacement": 4,
                    "scale": 1, "shift_type": 0, "shift_value": 0,
                },
                "fault_id": "5" * 64,
            },
            {
                **common,
                "access_event_ordinal": 2,
                "source_address": {
                    "base": "r0", "index": "r1", "displacement": 0,
                    "scale": 1, "shift_type": 0, "shift_value": 3,
                },
                "fault_id": "6" * 64,
            },
        )
        solved = _materialize_memory_access_state(
            state=state,
            accesses=accesses,
            focus_fault_id=accesses[-1]["fault_id"],
        )
        registers = solved.boundary.gpr_r0_r14
        wrapped = (registers[0] + (registers[1] << 3)) & 0xFFFF_FFFF
        self.assertTrue(
            any(
                region.start <= wrapped
                and wrapped + 4 <= region.start + len(region.data)
                for region in solved.memory
            )
        )

    def test_implicit_multi_access_fault_uses_typed_event_address(self) -> None:
        self.assertFalse(
            _source_fault_has_explicit_memory_operand(
                {"source_mnemonic": "ldmiaeq"}
            )
        )
        self.assertFalse(
            _source_fault_has_explicit_memory_operand(
                {"source_mnemonic": "push"}
            )
        )
        self.assertTrue(
            _source_fault_has_explicit_memory_operand(
                {"source_mnemonic": "ldr"}
            )
        )

    def test_isolated_nonwriteback_fault_does_not_reapply_metadata_adjustment(self) -> None:
        access = {
            "fault_id": "a" * 64,
            "cache_instruction_offset": 0x1234,
            "source_address": {"base": "r0", "displacement": 0},
            "fault_adjust_offset": 0,
            "source_writeback": False,
            "cache_writeback": False,
        }
        automaton = SimpleNamespace(
            unit=SimpleNamespace(memory_accesses=(access,))
        )
        self.assertFalse(
            _paired_fault_adjustment_required(
                paired_exit_automaton=automaton,
                typed_exit={"edge_id": "a" * 64},
            )
        )
        access["source_writeback"] = True
        access["source_address"]["displacement"] = 16
        access["fault_adjust_offset"] = -16
        self.assertTrue(
            _paired_fault_adjustment_required(
                paired_exit_automaton=automaton,
                typed_exit={"edge_id": "a" * 64},
            )
        )
        access["source_address"]["displacement"] = 0
        self.assertFalse(
            _paired_fault_adjustment_required(
                paired_exit_automaton=automaton,
                typed_exit={"edge_id": "a" * 64},
            )
        )

    def test_fault_address_equation_projects_dynamic_stack_to_entry_state(self) -> None:
        adjust = {
            "effect_id": "a" * 64,
            "side": "arm32_source",
            "mnemonic": "sub",
            "register_reads": ["sp", "r3"],
            "register_writes": ["sp"],
            "operands": [
                {"type": "register", "name": "sp"},
                {"type": "register", "name": "sp"},
                {"type": "register", "name": "r3"},
            ],
        }
        memory = {
            "effect_id": "b" * 64,
            "side": "arm32_source",
            "mnemonic": "ldr",
            "register_reads": ["sp"],
            "register_writes": ["r0"],
            "operands": [],
        }
        equation = _source_entry_address_equation(
            effects=(adjust, memory),
            source_effect_id=memory["effect_id"],
            address={
                "base": "sp",
                "index": None,
                "displacement": 12,
                "scale": 1,
                "shift_type": 0,
                "shift_value": 0,
            },
        )
        self.assertEqual(
            equation,
            {"coefficients": {"r13": 1, "r3": -1}, "constant": 12},
        )

    def test_shared_address_equation_uses_literal_and_arm_pc_contract(self) -> None:
        effects = (
            {
                "effect_id": "a" * 64,
                "side": "arm32_source",
                "guest_pc": "0x1000",
                "isa_state": "arm",
                "mnemonic": "ldr",
                "register_writes": ["r1"],
                "operands": [
                    {"type": "register", "name": "r1"},
                    {"type": "memory", "base": "pc", "displacement": 16},
                ],
            },
            {
                "effect_id": "b" * 64,
                "side": "arm32_source",
                "guest_pc": "0x1004",
                "isa_state": "arm",
                "mnemonic": "add",
                "register_writes": ["r1"],
                "operands": [
                    {"type": "register", "name": "r1"},
                    {"type": "register", "name": "pc"},
                    {"type": "register", "name": "r1"},
                ],
            },
            {
                "effect_id": "c" * 64,
                "side": "arm32_source",
                "guest_pc": "0x1008",
                "isa_state": "arm",
                "mnemonic": "ldr",
                "register_writes": ["r0"],
                "operands": [],
            },
            {
                "side": "architectural_contract",
                "kind": "immutable_literal_address_materialization",
                "guest_pc": "0x1000",
                "destination_register": "r1",
                "literal_bytes": "34120000",
            },
        )
        self.assertEqual(
            source_entry_address_equation(
                effects=effects,
                source_effect_id="c" * 64,
                address={
                    "base": "r5",
                    "index": "r1",
                    "displacement": 4,
                    "scale": 1,
                    "shift_type": 0,
                    "shift_value": 0,
                },
            ),
            {
                "coefficients": {"r5": 1},
                "constant": 0x1234 + 0x100C + 4,
            },
        )

        alias_effect = {
            "effect_id": "d" * 64,
            "side": "arm32_source",
            "guest_pc": "0x2000",
            "isa_state": "arm",
            "size": 4,
            "mnemonic": "ldr",
            "register_writes": ["fp"],
            "operands": [
                {"type": "register", "name": "fp"},
                {"type": "memory", "base": "pc", "displacement": 8},
            ],
        }
        alias_target = {
            "effect_id": "e" * 64,
            "side": "arm32_source",
            "guest_pc": "0x2004",
            "isa_state": "arm",
            "size": 4,
            "mnemonic": "ldr",
            "register_writes": ["r0"],
            "operands": [],
        }
        alias_contract = {
            "side": "architectural_contract",
            "kind": "immutable_literal_address_materialization",
            "guest_pc": "0x2000",
            "destination_register": "fp",
            "literal_bytes": "78563412",
        }
        self.assertEqual(
            source_entry_address_equation(
                effects=(alias_effect, alias_target, alias_contract),
                source_effect_id=alias_target["effect_id"],
                address={"base": "fp", "index": None, "displacement": 4},
            ),
            {"coefficients": {}, "constant": 0x1234567C},
        )

    def test_shared_address_equation_materializes_word_load_dependency(self) -> None:
        first_effect = {
            "effect_id": "a" * 64,
            "side": "arm32_source",
            "guest_pc": "0x2000",
            "isa_state": "arm",
            "size": 4,
            "mnemonic": "ldr",
            "register_reads": ["r0"],
            "register_writes": ["r2"],
            "operands": [
                {"type": "register", "name": "r2"},
                {
                    "type": "memory", "base": "r0", "index": None,
                    "displacement": 0, "scale": 1,
                    "shift_type": 0, "shift_value": 0,
                },
            ],
            "writeback": False,
        }
        second_effect = {
            "effect_id": "b" * 64,
            "side": "arm32_source",
            "guest_pc": "0x2004",
            "isa_state": "arm",
            "size": 4,
            "mnemonic": "ldr",
            "register_reads": ["r2"],
            "register_writes": ["r1"],
            "operands": [
                {"type": "register", "name": "r1"},
                {
                    "type": "memory", "base": "r2", "index": None,
                    "displacement": 12, "scale": 1,
                    "shift_type": 0, "shift_value": 0,
                },
            ],
            "writeback": False,
        }
        equation = source_entry_address_equation(
            effects=(first_effect, second_effect),
            source_effect_id=second_effect["effect_id"],
            address=second_effect["operands"][1],
        )
        self.assertEqual(
            equation,
            {
                "coefficients": {},
                "constant": 12,
                "load_coefficients": {"0": 1},
                "load_value_model": "per-load-ssa-v1",
                "load_materializations": [
                    {
                        "ordinal": 0,
                        "destination_register": "r2",
                        "width": 4,
                        "address_equation": {
                            "coefficients": {"r0": 1},
                            "constant": 0,
                        },
                        "prior_write_count": 0,
                    }
                ],
            },
        )

        state = materialize_mproj_generated_state(
            key=MprojDispatchKey(0x2000, MprojIsaState.ARM, 0),
            recipe=generate_mproj_state_recipes(0x4E5334)[0],
        )
        common = {
            "access_engine_version": "paired-ordered-events-v3-per-event-restart",
            "access_size": 4,
            "source_condition": "al",
        }
        accesses = (
            {
                **common,
                "access_event_ordinal": 0,
                "source_address": first_effect["operands"][1],
                "source_entry_address_equation": {
                    "coefficients": {"r0": 1}, "constant": 0,
                },
                "fault_id": "1" * 64,
            },
            {
                **common,
                "access_event_ordinal": 1,
                "source_address": second_effect["operands"][1],
                "source_entry_address_equation": equation,
                "fault_id": "2" * 64,
            },
        )
        solved = _materialize_memory_access_state(
            state=state,
            accesses=accesses,
        )
        registers = solved.boundary.gpr_r0_r14
        load_address = registers[0]
        region = next(
            item
            for item in solved.memory
            if item.start <= load_address
            and load_address + 4 <= item.start + len(item.data)
        )
        offset = load_address - region.start
        observed = int.from_bytes(
            region.data[offset:offset + 4], "little"
        )
        self.assertEqual(
            _validate_entry_load_materializations(solved, equation),
            {0: observed},
        )
        damaged = bytearray(region.data)
        damaged[offset:offset + 4] = (observed ^ 1).to_bytes(4, "little")
        damaged_memory = tuple(
            replace(item, data=bytes(damaged)) if item is region else item
            for item in solved.memory
        )
        damaged_state = replace(
            solved,
            memory=damaged_memory,
            boundary=replace(
                solved.boundary,
                memory=tuple(item.state_record() for item in damaged_memory),
            ),
        )
        self.assertEqual(
            _validate_entry_load_materializations(damaged_state, equation),
            {0: observed ^ 1},
        )
    def test_immutable_elf_load_ssa_recovers_real_bytes_and_rejects_ambiguous_overlap(
        self,
    ) -> None:
        literal_address = 0x20
        text = bytearray(0x1000)
        text[0:4] = bytes.fromhex("1eff2fe1")
        text[literal_address:literal_address + 4] = literal_address.to_bytes(
            4, "little"
        )

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "immutable-load-load.o"
            cache_path = root / "immutable-load.mproj"
            write_arm_elf(source, text=bytes(text))
            _write_portable_cache(cache_path, source)
            parsed = parse_mproj_cache(cache_path)
            raw_profile = bytearray(48)
            raw_profile[32:36] = (1).to_bytes(4, "little")
            cache = replace(
                parsed,
                binding_profiles=(MprojBindingProfile(bytes(raw_profile)),),
            )
            runner = MprojUnicornBoundaryRunner(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
            )
            access = {
                "access_engine_version": (
                    "paired-ordered-events-v3-per-event-restart"
                ),
                "access_event_ordinal": 1,
                "access_size": 4,
                "source_condition": "al",
                "source_address": {
                    "base": "r2",
                    "index": None,
                    "displacement": 12,
                    "scale": 1,
                    "shift_type": 0,
                    "shift_value": 0,
                },
                "source_entry_address_equation": {
                    "coefficients": {},
                    "constant": 12,
                    "load_coefficients": {"0": 1},
                    "load_value_model": "per-load-ssa-v1",
                    "load_materializations": [
                        {
                            "ordinal": 0,
                            "destination_register": "r2",
                            "width": 4,
                            "address_equation": {
                                "coefficients": {"r0": 1},
                                "constant": 0,
                            },
                            "prior_write_count": 0,
                        }
                    ],
                },
                "fault_id": "1" * 64,
            }
            state = _concrete_state(
                MprojDispatchKey(0, MprojIsaState.ARM, 0),
                r0=literal_address,
                guest_lr=4,
            )
            registers = list(state.boundary.gpr_r0_r14)
            immutable = tuple(
                region
                for region in runner.elf_regions
                if "w" not in region.permissions
            )
            planned = _plan_entry_load_values(
                accesses=(access,),
                registers=registers,
                memory=state.memory,
                immutable_memory=immutable,
            )
            self.assertEqual(planned, {0: literal_address})
            self.assertEqual(registers[0], literal_address)

            solved = _materialize_memory_access_state(
                state=state,
                accesses=(access,),
                elf_regions=runner.elf_regions,
            )
            self.assertEqual(
                solved.boundary.gpr_r0_r14[0], literal_address
            )
            equation = access["source_entry_address_equation"]
            self.assertEqual(
                _validate_entry_load_materializations(solved, equation),
                {0: literal_address},
            )
            region = next(
                item
                for item in solved.memory
                if item.start <= literal_address
                < item.start + len(item.data)
            )
            offset = literal_address - region.start
            self.assertNotIn("w", region.permissions)
            self.assertEqual(
                region.data[offset:offset + 4],
                literal_address.to_bytes(4, "little"),
            )
            self.assertEqual(
                solved.boundary.memory,
                tuple(item.state_record() for item in solved.memory),
            )

            with self.assertRaisesRegex(
                MprojCacheError, "load SSA source is ambiguous"
            ):
                _plan_entry_load_values(
                    accesses=(access,),
                    registers=registers,
                    memory=state.memory,
                    immutable_memory=immutable + (immutable[0],),
                )
    def test_shared_address_equation_handles_thumb_load_and_writeback_base(self) -> None:
        thumb_load = {
            "effect_id": "a" * 64,
            "side": "arm32_source",
            "guest_pc": "0x3000",
            "isa_state": "thumb",
            "size": 2,
            "mnemonic": "ldr",
            "register_reads": ["r0"],
            "register_writes": ["r2"],
            "operands": [
                {"type": "register", "name": "r2"},
                {
                    "type": "memory", "base": "r0", "index": None,
                    "displacement": 0, "scale": 1,
                    "shift_type": 0, "shift_value": 0,
                },
            ],
            "writeback": False,
        }
        thumb_target = {
            "effect_id": "b" * 64,
            "side": "arm32_source",
            "guest_pc": "0x3002",
            "isa_state": "thumb",
            "size": 2,
            "mnemonic": "ldr",
            "register_reads": ["r2"],
            "register_writes": ["r3"],
            "operands": [],
        }
        thumb_equation = source_entry_address_equation(
            effects=(thumb_load, thumb_target),
            source_effect_id=thumb_target["effect_id"],
            address={"base": "r2", "index": None, "displacement": 4},
        )
        self.assertEqual(thumb_equation["coefficients"], {})
        self.assertEqual(thumb_equation["constant"], 4)
        self.assertEqual(thumb_equation["load_coefficients"], {"0": 1})
        self.assertEqual(thumb_equation["load_value_model"], "per-load-ssa-v1")
        self.assertEqual(len(thumb_equation["load_materializations"]), 1)

        writeback_load = {
            "effect_id": "c" * 64,
            "side": "arm32_source",
            "guest_pc": "0x4000",
            "isa_state": "arm",
            "size": 4,
            "mnemonic": "ldr",
            "register_reads": ["r1", "r2"],
            "register_writes": ["r2", "r3"],
            "operands": [
                {"type": "register", "name": "r3"},
                {
                    "type": "memory", "base": "r2", "index": "r1",
                    "displacement": 0, "scale": 1,
                    "shift_type": 2, "shift_value": 3,
                },
            ],
            "writeback": True,
        }
        writeback_target = {
            "effect_id": "d" * 64,
            "side": "arm32_source",
            "guest_pc": "0x4004",
            "isa_state": "arm",
            "size": 4,
            "mnemonic": "ldr",
            "register_reads": ["r2"],
            "register_writes": ["r0"],
            "operands": [],
        }
        self.assertEqual(
            source_entry_address_equation(
                effects=(writeback_load, writeback_target),
                source_effect_id=writeback_target["effect_id"],
                address={"base": "r2", "index": None, "displacement": 4},
            ),
            {
                "coefficients": {"r1": 8, "r2": 1},
                "constant": 4,
            },
        )

    def test_shared_address_equation_materializes_mla_zero_operand(self) -> None:
        multiply = {
            "effect_id": "a" * 64,
            "side": "arm32_source",
            "guest_pc": "0x5000",
            "isa_state": "arm",
            "size": 4,
            "mnemonic": "mla",
            "register_reads": ["r0", "r1", "fp"],
            "register_writes": ["r7"],
            "operands": [
                {"type": "register", "name": "r7"},
                {"type": "register", "name": "r1"},
                {"type": "register", "name": "r0"},
                {"type": "register", "name": "fp"},
            ],
        }
        target = {
            "effect_id": "b" * 64,
            "side": "arm32_source",
            "guest_pc": "0x5004",
            "isa_state": "arm",
            "size": 4,
            "mnemonic": "ldr",
            "register_reads": ["r7"],
            "register_writes": ["r2"],
            "operands": [],
        }
        equation = source_entry_address_equation(
            effects=(multiply, target),
            source_effect_id=target["effect_id"],
            address={"base": "r7", "index": None, "displacement": 8},
        )
        self.assertEqual(
            equation,
            {
                "coefficients": {"r11": 1},
                "constant": 8,
                "register_materializations": [
                    {
                        "ordinal": 0,
                        "register": "r1",
                        "value": 0,
                        "reason": "mla_zero_multiplicand",
                    }
                ],
            },
        )
        state = materialize_mproj_generated_state(
            key=MprojDispatchKey(0x5000, MprojIsaState.ARM, 0),
            recipe=generate_mproj_state_recipes(0x4E5334)[0],
        )
        access = {
            "access_engine_version": "paired-ordered-events-v3-per-event-restart",
            "access_event_ordinal": 0,
            "access_size": 4,
            "source_address": {"base": "r7", "displacement": 8},
            "source_entry_address_equation": equation,
            "fault_id": "8" * 64,
            "source_condition": "al",
        }
        solved = _materialize_memory_access_state(
            state=state,
            accesses=(access,),
        )
        self.assertEqual(solved.boundary.gpr_r0_r14[1], 0)
        _validate_entry_register_materializations(solved, equation)
        registers = list(solved.boundary.gpr_r0_r14)
        registers[1] = 1
        damaged = replace(
            solved,
            boundary=replace(
                solved.boundary,
                gpr_r0_r14=tuple(registers),
            ),
        )
        with self.assertRaisesRegex(
            MprojCacheError, "register materialization value differs"
        ):
            _validate_entry_register_materializations(damaged, equation)

    def test_shared_address_equation_handles_remaining_affine_arithmetic(self) -> None:
        target = {
            "effect_id": "f" * 64,
            "side": "arm32_source",
            "guest_pc": "0x6004",
            "isa_state": "arm",
            "size": 4,
            "mnemonic": "ldr",
            "register_writes": ["r0"],
            "operands": [],
        }

        def equation(effect: dict[str, object], register: str) -> dict[str, object]:
            result = source_entry_address_equation(
                effects=(effect, target),
                source_effect_id=target["effect_id"],
                address={"base": register, "index": None, "displacement": 0},
            )
            self.assertIsNotNone(result)
            return result

        common = {
            "effect_id": "e" * 64,
            "side": "arm32_source",
            "guest_pc": "0x6000",
            "isa_state": "arm",
            "size": 4,
        }
        reverse_subtract = {
            **common,
            "mnemonic": "rsb",
            "register_writes": ["r1"],
            "operands": [
                {"type": "register", "name": "r1"},
                {"type": "register", "name": "r1"},
                {"type": "immediate", "value": 1},
            ],
        }
        self.assertEqual(
            equation(reverse_subtract, "r1"),
            {"coefficients": {"r1": -1}, "constant": 1},
        )

        thumb_add = {
            **common,
            "isa_state": "thumb",
            "size": 2,
            "mnemonic": "add",
            "register_writes": ["r2"],
            "operands": [
                {"type": "register", "name": "r2"},
                {"type": "register", "name": "ip"},
            ],
        }
        self.assertEqual(
            equation(thumb_add, "r2"),
            {"coefficients": {"r12": 1, "r2": 1}, "constant": 0},
        )

        left_shift = {
            **common,
            "mnemonic": "lsls",
            "register_writes": ["r3"],
            "operands": [
                {"type": "register", "name": "r3"},
                {"type": "register", "name": "r3"},
                {"type": "immediate", "value": 1},
            ],
        }
        self.assertEqual(
            equation(left_shift, "r3"),
            {"coefficients": {"r3": 2}, "constant": 0},
        )

        arithmetic_shift = {
            **common,
            "mnemonic": "asr",
            "register_writes": ["r4"],
            "operands": [
                {"type": "register", "name": "r4"},
                {
                    "type": "register", "name": "r6",
                    "shift_type": 1, "shift_value": 4,
                },
            ],
        }
        self.assertEqual(
            equation(arithmetic_shift, "r4"),
            {
                "coefficients": {},
                "constant": 0,
                "register_materializations": [
                    {
                        "ordinal": 0,
                        "register": "r6",
                        "value": 0,
                        "reason": "shift_zero_source",
                    }
                ],
            },
        )

    def test_fault_address_equation_preserves_compare_inputs_and_shifted_add(self) -> None:
        compare = {
            "effect_id": "a" * 64,
            "side": "arm32_source",
            "mnemonic": "cmp",
            "register_reads": ["r0", "r6"],
            "register_writes": ["cpsr"],
            "operands": [
                {"type": "register", "name": "r6"},
                {"type": "register", "name": "r0"},
            ],
        }
        address = {
            "effect_id": "b" * 64,
            "side": "arm32_source",
            "mnemonic": "add",
            "register_reads": ["r4", "r6"],
            "register_writes": ["r0"],
            "operands": [
                {"type": "register", "name": "r0"},
                {"type": "register", "name": "r4"},
                {
                    "type": "register",
                    "name": "r6",
                    "shift_type": 2,
                    "shift_value": 3,
                },
            ],
        }
        memory = {
            "effect_id": "c" * 64,
            "side": "arm32_source",
            "mnemonic": "ldr",
            "register_reads": ["r0"],
            "register_writes": ["r1"],
            "operands": [],
        }
        equation = _source_entry_address_equation(
            effects=(compare, address, memory),
            source_effect_id=memory["effect_id"],
            address={
                "base": "r0",
                "index": None,
                "displacement": 2000,
                "scale": 1,
                "shift_type": 0,
                "shift_value": 0,
            },
        )
        self.assertEqual(
            equation,
            {"coefficients": {"r4": 1, "r6": 8}, "constant": 2000},
        )

    def test_fault_address_equation_proves_predicated_zero_shifted_orr(self) -> None:
        def effect(
            tag: str,
            pc: int,
            mnemonic: str,
            *,
            reads: list[str] | None = None,
            writes: list[str] | None = None,
            operands: list[dict[str, object]] | None = None,
        ) -> dict[str, object]:
            return {
                "effect_id": tag * 64,
                "side": "arm32_source",
                "guest_pc": f"0x{pc:x}",
                "isa_state": "arm",
                "size": 4,
                "mnemonic": mnemonic,
                "register_reads": reads or [],
                "register_writes": writes or [],
                "operands": operands or [],
            }

        vmrs = effect(
            "a", 0x7000, "vmrs",
            reads=["fpscr_nzcv"], writes=["cpsr"],
        )
        selector = effect(
            "b", 0x7004, "movgt", writes=["r6"],
            operands=[
                {"type": "register", "name": "r6"},
                {"type": "immediate", "value": 1},
            ],
        )
        combine = effect(
            "c", 0x7008, "orr", reads=["r1", "r6"], writes=["r0"],
            operands=[
                {"type": "register", "name": "r0"},
                {"type": "register", "name": "r1"},
                {
                    "type": "register", "name": "r6",
                    "shift_type": 2, "shift_value": 2,
                },
            ],
        )
        target = effect("d", 0x700C, "ldr", reads=["r0"], writes=["r2"])
        equation = source_entry_address_equation(
            effects=(vmrs, selector, combine, target),
            source_effect_id=target["effect_id"],
            address={"base": "r0", "index": None, "displacement": 0},
        )
        self.assertEqual(
            equation,
            {
                "coefficients": {"r1": 1},
                "constant": 0,
                "register_materializations": [{
                    "ordinal": 0, "register": "r6", "value": 0,
                    "reason": "predicated_move_fallthrough",
                }],
                "state_materializations": [{
                    "ordinal": 0, "kind": "fpscr_nzcv", "value": 1,
                    "reason": "predicated_move_fallthrough",
                }],
            },
        )
        state = materialize_mproj_generated_state(
            key=MprojDispatchKey(0x7000, MprojIsaState.ARM, 0),
            recipe=generate_mproj_state_recipes(0x4E5334)[0],
        )
        access = {
            "access_engine_version": "paired-ordered-events-v3-per-event-restart",
            "access_event_ordinal": 0,
            "access_size": 4,
            "source_address": {"base": "r0", "displacement": 0},
            "source_entry_address_equation": equation,
            "fault_id": "e" * 64,
            "source_condition": "al",
        }
        solved = _materialize_memory_access_state(state=state, accesses=(access,))
        self.assertEqual(solved.boundary.gpr_r0_r14[6], 0)
        self.assertEqual((solved.boundary.fpscr >> 28) & 0xF, 1)
        _validate_entry_register_materializations(solved, equation)

        compare = effect(
            "1", 0x7100, "vcmpe.f32",
            reads=["s4", "s6"], writes=["fpscr_nzcv"],
            operands=[
                {"type": "register", "name": "s4"},
                {"type": "register", "name": "s6"},
            ],
        )
        clear = effect(
            "2", 0x7104, "mov", writes=["r0"],
            operands=[
                {"type": "register", "name": "r0"},
                {"type": "immediate", "value": 0},
            ],
        )
        local_vmrs = effect(
            "3", 0x7108, "vmrs", reads=["fpscr_nzcv"], writes=["cpsr"]
        )
        local_selector = effect(
            "4", 0x710C, "movpl", writes=["r0"],
            operands=[
                {"type": "register", "name": "r0"},
                {"type": "immediate", "value": 1},
            ],
        )
        local_combine = {
            **combine,
            "effect_id": "5" * 64,
            "guest_pc": "0x7110",
            "register_reads": ["r7", "r0"],
            "register_writes": ["r2"],
            "operands": [
                {"type": "register", "name": "r2"},
                {"type": "register", "name": "r7"},
                {
                    "type": "register", "name": "r0",
                    "shift_type": 2, "shift_value": 2,
                },
            ],
        }
        local_target = effect("6", 0x7114, "ldr", reads=["r2"], writes=["r3"])
        local_effects = (
            compare, clear, local_vmrs, local_selector, local_combine, local_target
        )
        local_equation = source_entry_address_equation(
            effects=local_effects,
            source_effect_id=local_target["effect_id"],
            address={"base": "r2", "index": None, "displacement": 0},
        )
        self.assertEqual(local_equation["coefficients"], {"r7": 1})
        self.assertEqual(
            [(item["index"], item["value"]) for item in local_equation["state_materializations"]],
            [(4, 0), (6, 0x3F80_0000)],
        )
        local_access = {
            **access,
            "source_address": {"base": "r2", "displacement": 0},
            "source_entry_address_equation": local_equation,
        }
        local_solved = _materialize_memory_access_state(
            state=state, accesses=(local_access,)
        )
        self.assertEqual(
            int.from_bytes(local_solved.vector_image[16:20], "little"), 0
        )
        self.assertEqual(
            int.from_bytes(local_solved.vector_image[24:28], "little"),
            0x3F80_0000,
        )
        _validate_entry_register_materializations(local_solved, local_equation)

        unsupported_orns = {**combine, "mnemonic": "orns"}
        self.assertIsNone(
            source_entry_address_equation(
                effects=(vmrs, selector, unsupported_orns, target),
                source_effect_id=target["effect_id"],
                address={"base": "r0", "index": None, "displacement": 0},
            )
        )
        clobber = effect("7", 0x70FC, "vmov", writes=["d2"])
        self.assertIsNone(
            source_entry_address_equation(
                effects=(clobber, *local_effects),
                source_effect_id=local_target["effect_id"],
                address={"base": "r2", "index": None, "displacement": 0},
            )
        )

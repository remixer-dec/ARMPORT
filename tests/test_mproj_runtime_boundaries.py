from __future__ import annotations

import hashlib
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

from armport.io import sha256_file
from armport.mproj_bridge import (
    MprojBindingProfile,
    MprojCacheError,
    parse_mproj_cache,
)
from armport.mproj_campaign import (
    generate_mproj_state_recipes,
    materialize_mproj_generated_state,
)
from armport.mproj_differential import (
    MprojDifferentialArchitecture,
    MprojDifferentialHarness,
    MprojDifferentialObservation,
    boundary_state_from_record,
    minimize_mproj_differential_failure,
    observation_from_emulator_run,
)
from armport.mproj_dispatcher import (
    MprojDispatchError,
    MprojDispatchKey,
    MprojDispatcher,
    MprojIsaState,
)
from armport.mproj_emulator import (
    GUEST_DATA_BASE,
    GUEST_STACK_BASE,
    MprojUnicornBoundaryRunner,
    _guest_q_contract_for_unit,
    _readonly_runtime_slot_offsets_for_unit,
    mproj_cpsr_with_q,
)
from armport.mproj_cfg import (
    build_cache_cfg_region,
    build_source_cfg_region,
    normalized_cfg_effect_digest,
    pair_cfg_regions,
)
from armport.mproj_exit_automaton import MprojPairedExitAutomaton
from armport.mproj_runtime_contracts import (
    build_mproj_exit_contract,
    build_mproj_readonly_runtime_slot_records,
    MprojHelperEntryContract,
    MprojRuntimeContractRegistry,
    MprojRuntimeRegisterContract,
    MprojRuntimeSlotContract,
)
from armport.mproj_runtime_state import (
    MprojBoundaryState,
    MprojExitReason,
    MprojGuestStack,
    MprojMemoryRegionState,
    MprojRuntimeStateContract,
    MprojThreadState,
)
from armport.mproj_selection import (
    _decision_stratum_components,
    _normalize_selection_stratum,
)
from armport.mproj_unit_campaign import (
    _deterministic_guest_sp_delta,
    _materialize_unit_campaign_state,
    _materialize_state_bound_return_state,
)
from armport.mproj_unit_prioritization import (
    admit_mproj_pre_helper_units,
    prioritize_mproj_verification_units,
)
from armport.mproj_verification_builder import (
    _build_general_cfg_whole_fragment_unit,
    _entry_to_helper_subfragments,
    _recover_entry_to_first_direct_call,
    _relevant_state_obligations,
)
from armport.mproj_verification_ir import (
    MprojCutpoint,
    MprojCutpointKind,
    MprojCutpointSide,
    MprojPairedExit,
    MprojSourceInstruction,
)
from .helpers import write_arm_elf
from .mproj_support.artifacts import REAL_CACHES, REAL_SOURCES, RUNTIME
from .mproj_support.cache import _cache
from .mproj_support.states import _boundary_state, _concrete_state
from .mproj_support.units import _verification_unit
from .test_milestone_k import _write_portable_cache


class MprojRuntimeBoundaryTests(unittest.TestCase):
    def test_exact_runtime_boundary_strata_are_composable(self) -> None:
        decision = {
            "dependencies": {
                "entry_register_sources": {"x29": "runtime_ras"},
                "memory_effects": {"classes": {"bounded_ras": 1}},
                "cfg": {
                    "required_exits": [
                        {"target_kind": "validated_future_entry"},
                        {"target_kind": "validated_fragment_entry"},
                    ]
                },
            }
        }
        expected = frozenset({"runtime_ras", "validated_future_entry"})
        self.assertEqual(_decision_stratum_components(decision), expected)
        self.assertEqual(
            _normalize_selection_stratum(
                "runtime_ras_only+validated_future_entry"
            ),
            expected,
        )
        with self.assertRaisesRegex(MprojCacheError, "unknown exact component"):
            _normalize_selection_stratum("runtime_ras+unknown_helper")

    def test_runtime_boundary_state_is_hash_bound_to_dispatch(self) -> None:
        dispatcher = MprojDispatcher(
            cache=_cache(), source_sha256="b" * 64, runtime_sha256="c" * 64
        )
        key = MprojDispatchKey(0x1000, MprojIsaState.ARM, 0)
        registers = [0] * 15
        registers[13] = 0x8000
        state = MprojBoundaryState(
            key=key,
            gpr_r0_r14=tuple(registers),
            cpsr=0,
            fpscr=0,
            vector_registers_sha256="1" * 64,
            guest_stack=MprojGuestStack(0x8000, 0x7000, 0x9000),
            ras=(),
            memory=(MprojMemoryRegionState(0x7000, 0x2000, "rw", "2" * 64),),
            thread=MprojThreadState("thread-0", 0, 0x1234, 0),
        )
        contract = MprojRuntimeStateContract(dispatcher)

        ticket = contract.enter(target=dispatcher.require(key), state=state)
        transition = contract.exit(
            ticket=ticket,
            state=state,
            reason=MprojExitReason.SYSCALL,
            next_key=key,
        )

        self.assertEqual(transition.entry_state_id, state.state_id)
        self.assertEqual(transition.exit_state_id, state.state_id)
        self.assertEqual(len(transition.transition_id), 64)
        self.assertTrue(contract.manifest()["implementation_status"]["boundary_schema_enforced"])

    def test_runtime_boundary_rejects_cpsr_state_disagreement(self) -> None:
        key = MprojDispatchKey(0x1000, MprojIsaState.ARM, 0)
        registers = [0] * 15
        registers[13] = 0x8000
        with self.assertRaisesRegex(MprojDispatchError, "CPSR T bit"):
            MprojBoundaryState(
                key=key,
                gpr_r0_r14=tuple(registers),
                cpsr=1 << 5,
                fpscr=0,
                vector_registers_sha256="1" * 64,
                guest_stack=MprojGuestStack(0x8000, 0x7000, 0x9000),
                ras=(),
                memory=(),
                thread=MprojThreadState("thread-0", 0, 0, 0),
            )

    def test_boundary_differential_passes_exact_state_and_detects_mutation(self) -> None:
        dispatcher = MprojDispatcher(
            cache=_cache(), source_sha256="b" * 64, runtime_sha256="c" * 64
        )
        state = _boundary_state()
        target = dispatcher.require(state.key)
        harness = MprojDifferentialHarness(MprojRuntimeStateContract(dispatcher))
        case = harness.make_case(
            target=target,
            initial_state=state,
            source_end_guest_pc=0x1004,
            deterministic_seed=17,
            expected_exit_reasons=(MprojExitReason.RETURN,),
        )

        def observation(architecture, exit_state):
            return MprojDifferentialObservation(
                case_id=case.case_id,
                architecture=architecture,
                artifact_sha256=(
                    dispatcher.source_sha256
                    if architecture is MprojDifferentialArchitecture.ARM32_SOURCE
                    else dispatcher.cache.sha256
                ),
                backend_name="fixture-emulator",
                backend_sha256="3" * 64,
                deterministic_seed=17,
                initial_state_id=state.state_id,
                target_validation_id=target.validation_id,
                executed=True,
                exit_reason=MprojExitReason.RETURN,
                next_key=exit_state.key,
                boundary_projection_id="5" * 64,
                exit_state=exit_state,
                trace_sha256="4" * 64,
                fault=None,
            )

        source = observation(MprojDifferentialArchitecture.ARM32_SOURCE, state)
        matched = observation(MprojDifferentialArchitecture.AARCH64_CACHE, state)
        mutated = observation(
            MprojDifferentialArchitecture.AARCH64_CACHE,
            _boundary_state(r0=1),
        )

        passed = harness.compare(case=case, source=source, cache=matched)
        failed = harness.compare(case=case, source=source, cache=mutated)

        self.assertTrue(passed.passed)
        self.assertEqual(passed.as_record()["case_evidence_tier"], "E3")
        self.assertFalse(failed.passed)
        self.assertEqual(failed.mismatches[0].code, "MPROJ_DIFF_GPR_R0")
        minimized = minimize_mproj_differential_failure(
            result=failed, source=source, cache=mutated
        )
        self.assertEqual(
            [item["register"] for item in minimized["changed_registers"]],
            ["r0"],
        )
        self.assertEqual(minimized["unchanged_registers_removed"], 14)
        self.assertEqual(boundary_state_from_record(state.as_record()), state)
        self.assertTrue(
            harness.manifest()["implementation_status"]["arm_emulator_runner"]
        )

    def test_real_unicorn_arm_thumb_and_cached_aarch64_boundaries(self) -> None:
        scenarios = (
            {
                "thumb": False,
                "source_code": None,
                "native_code": bytes.fromhex("00040011c0035fd6"),
                "guest_id": 0,
                "r0": 41,
                "expected_r0": 42,
                "source_end": 8,
                "guest_lr": 0x2000,
            },
            {
                "thumb": True,
                "source_code": bytes.fromhex("00bf7047"),
                "native_code": bytes.fromhex("0000002ac0035fd6"),
                "guest_id": 1,
                "r0": 41,
                "expected_r0": 41,
                "source_end": 4,
                "guest_lr": 0x2001,
            },
        )
        for scenario in scenarios:
            with self.subTest(thumb=scenario["thumb"]), tempfile.TemporaryDirectory() as temporary:
                root = Path(temporary)
                source = root / "source.o"
                cache_path = root / "source.mproj"
                write_arm_elf(
                    source,
                    text=scenario["source_code"],
                    thumb=bool(scenario["thumb"]),
                )
                _write_portable_cache(
                    cache_path,
                    source,
                    native_code=scenario["native_code"],
                    guest_id=int(scenario["guest_id"]),
                )
                cache = parse_mproj_cache(cache_path)
                raw_profile = bytearray(48)
                raw_profile[32:36] = (1).to_bytes(4, "little")
                cache = replace(
                    cache,
                    binding_profiles=(MprojBindingProfile(bytes(raw_profile)),),
                )
                runner = MprojUnicornBoundaryRunner(
                    cache=cache,
                    source_path=source,
                    runtime_sha256="c" * 64,
                )
                key = MprojDispatchKey.from_guest_id(
                    int(scenario["guest_id"]), 0
                )
                state = _concrete_state(
                    key,
                    r0=int(scenario["r0"]),
                    guest_lr=int(scenario["guest_lr"]),
                )
                target = runner.dispatcher.require(key)
                cache_run = runner.run_cache(target=target, state=state)
                source_run = runner.run_arm(
                    target=target,
                    state=state,
                    boundary_projection=cache_run.boundary_projection,
                )
                harness = MprojDifferentialHarness(
                    MprojRuntimeStateContract(runner.dispatcher)
                )
                case = harness.make_case(
                    target=target,
                    initial_state=state.boundary,
                    source_end_guest_pc=int(scenario["source_end"]),
                    deterministic_seed=23,
                    expected_exit_reasons=(MprojExitReason.RETURN,),
                )
                result = harness.compare(
                    case=case,
                    source=observation_from_emulator_run(
                        case=case,
                        run=source_run,
                        source_sha256=runner.source_sha256,
                        cache_sha256=cache.sha256,
                    ),
                    cache=observation_from_emulator_run(
                        case=case,
                        run=cache_run,
                        source_sha256=runner.source_sha256,
                        cache_sha256=cache.sha256,
                    ),
                )

                self.assertTrue(result.passed, result.mismatches)
                self.assertEqual(
                    source_run.final_state.boundary.gpr_r0_r14[0],
                    scenario["expected_r0"],
                )
                self.assertEqual(source_run.next_key, cache_run.next_key)
                self.assertEqual(
                    runner.backend["shared_library"]["sha256"],
                    sha256_file(Path(runner.backend["shared_library"]["path"])),
                )

    def test_unicorn_bounded_runtime_ras_materialization_and_guards(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "ras.o"
            cache_path = root / "ras.mproj"
            write_arm_elf(source)
            _write_portable_cache(cache_path, source)
            parsed = parse_mproj_cache(cache_path)
            raw_profile = bytearray(48)
            raw_profile[32:36] = (1).to_bytes(4, "little")
            push_code = bytes.fromhex("ae7b81a8c0035fd6")
            push_image = bytes(4) + push_code
            push_cache = replace(
                parsed,
                fragments=(replace(parsed.fragments[0], code=push_code),),
                binding_profiles=(MprojBindingProfile(bytes(raw_profile)),),
                code_size=len(push_image),
                code_image_size=len(push_image),
                code=push_image,
                code_image=push_image,
            )
            push_runner = MprojUnicornBoundaryRunner(
                cache=push_cache,
                source_path=source,
                runtime_sha256="c" * 64,
            )
            key = MprojDispatchKey(0, MprojIsaState.ARM, 0)
            target = push_runner.dispatcher.require(key)
            base = _concrete_state(key, r0=0, guest_lr=0x2000)
            empty = push_runner.materialize_ras_state(base, depth=0)
            one = push_runner.materialize_ras_state(base, depth=1)
            two = push_runner.materialize_ras_state(base, depth=2)
            empty_run = push_runner.run_cache(target=target, state=empty)
            one_run = push_runner.run_cache(target=target, state=one)
            repeated_empty = push_runner.run_cache(target=target, state=empty)
            overflow = push_runner.run_cache(target=target, state=two)

            pop_code = bytes.fromhex("b07bffa9c0035fd6")
            pop_image = bytes(4) + pop_code
            pop_cache = replace(
                parsed,
                fragments=(replace(parsed.fragments[0], code=pop_code),),
                binding_profiles=(MprojBindingProfile(bytes(raw_profile)),),
                code_size=len(pop_image),
                code_image_size=len(pop_image),
                code=pop_image,
                code_image=pop_image,
            )
            pop_runner = MprojUnicornBoundaryRunner(
                cache=pop_cache,
                source_path=source,
                runtime_sha256="c" * 64,
            )
            pop_target = pop_runner.dispatcher.require(key)
            pop_entry = pop_runner.make_ras_entry(
                pop_target, target_code_offset=8
            )
            pop_one = replace(
                base,
                boundary=replace(base.boundary, ras=(pop_entry,)),
            )
            pop_two = replace(
                base,
                boundary=replace(base.boundary, ras=(pop_entry, pop_entry)),
            )
            underflow = pop_runner.run_cache(target=pop_target, state=base)
            pop_one_run = pop_runner.run_cache(
                target=pop_target, state=pop_one, instruction_limit=1
            )
            pop_two_run = pop_runner.run_cache(
                target=pop_target, state=pop_two, instruction_limit=1
            )
            stale = replace(pop_entry, target_validation_id="0" * 64)
            with self.assertRaisesRegex(MprojCacheError, "entry identity is stale"):
                pop_runner.run_cache(
                    target=pop_target,
                    state=replace(
                        base,
                        boundary=replace(base.boundary, ras=(stale,)),
                    ),
                )

        self.assertEqual(empty_run.typed_exit["ras_entry_depth"], 0)
        self.assertEqual(empty_run.typed_exit["ras_exit_depth"], 1)
        self.assertEqual(one_run.typed_exit["ras_exit_depth"], 2)
        self.assertEqual(empty_run.run_id, repeated_empty.run_id)
        self.assertEqual(overflow.exit_reason, MprojExitReason.BOUNDED_FAULT)
        self.assertEqual(
            overflow.typed_exit["kind"], "bounded_ras_access_rejected"
        )
        self.assertEqual(underflow.exit_reason, MprojExitReason.BOUNDED_FAULT)
        self.assertEqual(pop_one_run.typed_exit["ras_exit_depth"], 0)
        self.assertEqual(pop_two_run.typed_exit["ras_exit_depth"], 1)

    def test_state_bound_return_materializes_exact_pop_slot_and_ras_key(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "return-state.o"
            cache_path = root / "return-state.mproj"
            write_arm_elf(source)
            _write_portable_cache(cache_path, source)
            parsed = parse_mproj_cache(cache_path)
            raw_profile = bytearray(48)
            raw_profile[32:36] = (1).to_bytes(4, "little")
            entry_fragment = replace(
                parsed.fragments[0],
                guest_id=0,
                bindings_index=0,
                code_offset_instructions=1,
                code=bytes.fromhex("c0035fd6"),
            )
            return_fragment = replace(
                parsed.fragments[0],
                guest_id=4,
                bindings_index=1,
                code_offset_instructions=2,
                code=bytes.fromhex("c0035fd6"),
            )
            image = bytes(4) + entry_fragment.code + return_fragment.code
            cache = replace(
                parsed,
                fragment_hash_slots=(0, 1),
                fragments=(entry_fragment, return_fragment),
                futures=(),
                binding_profiles=(
                    MprojBindingProfile(bytes(raw_profile)),
                    MprojBindingProfile(bytes(raw_profile)),
                ),
                code_size=len(image),
                code_image_size=len(image),
                code=image,
                code_image=image,
            )
            runner = MprojUnicornBoundaryRunner(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
            )
            selected = MprojDispatchKey(4, MprojIsaState.ARM, 1)
            shared_source = MprojCutpoint.create(
                side=MprojCutpointSide.SOURCE,
                kind=MprojCutpointKind.FRAGMENT_EXIT,
                key=selected,
                live_state=("pc", "sp", "r0-r14"),
                edge_id="d" * 64,
                boundary_contract_id="e" * 64,
            )
            paired_exits = tuple(
                MprojPairedExit.create(
                    exit_kind=kind,
                    cache_cutpoint=MprojCutpoint.create(
                        side=MprojCutpointSide.CACHE,
                        kind=kind,
                        key=selected,
                        live_state=("pc", "sp", "r0-r14"),
                        edge_id=edge,
                        boundary_contract_id=contract,
                        cache_code_offset=offset,
                    ),
                    source_cutpoints=(shared_source,),
                )
                for kind, edge, contract, offset in (
                    (MprojCutpointKind.NATIVE_RETURN, "a" * 64, "b" * 64, 8),
                    (MprojCutpointKind.RUNTIME_PREFIX, "f" * 64, "1" * 64, 12),
                )
            )
            pop_effects = (
                {
                    "side": "arm32_source",
                    "mnemonic": "add",
                    "register_writes": ("sp",),
                    "operands": (
                        {"type": "register", "name": "sp"},
                        {"type": "register", "name": "sp"},
                        {"type": "immediate", "value": 16},
                    ),
                },
                {
                    "side": "arm32_source",
                    "mnemonic": "vpop",
                    "register_writes": ("sp", "d8", "d9"),
                    "operands": (
                        {"type": "register", "name": "d8"},
                        {"type": "register", "name": "d9"},
                    ),
                },
                {
                    "side": "arm32_source",
                    "mnemonic": "pop",
                    "register_writes": ("r4", "r5", "fp", "pc", "sp"),
                    "operands": tuple(
                        {"type": "register", "name": name}
                        for name in ("r4", "r5", "fp", "pc")
                    ),
                    "control_flow": {
                        "kind": "indirect_return",
                        "mnemonic": "pop",
                        "target_guest_pc": None,
                    },
                },
            )
            unit = SimpleNamespace(
                paired_exits=paired_exits,
                normalized_effects=pop_effects,
            )
            recipe = next(
                item
                for item in generate_mproj_state_recipes(0x4E5334)
                if item.family == "runtime_ras:nonempty"
            )
            state = materialize_mproj_generated_state(
                key=MprojDispatchKey(0, MprojIsaState.ARM, 0), recipe=recipe
            )
            materialized = _materialize_state_bound_return_state(
                runner=runner,
                unit=unit,
                state=state,
                ras_nonempty=True,
            )
            self.assertEqual(_deterministic_guest_sp_delta(pop_effects[:-1]), 32)
            self.assertEqual(materialized.boundary.ras[-1].guest_pc, 4)
            self.assertEqual(materialized.boundary.ras[-1].bindings_index, 1)
            slot_address = state.boundary.gpr_r0_r14[13] + 32 + 12
            stack = next(
                item for item in materialized.memory if item.name == "guest_stack"
            )
            offset = slot_address - stack.start
            self.assertEqual(
                int.from_bytes(stack.data[offset:offset + 4], "little"), 4
            )
            empty = _materialize_state_bound_return_state(
                runner=runner,
                unit=unit,
                state=state,
                ras_nonempty=False,
            )
            self.assertEqual(empty.boundary.ras, ())
            with self.assertRaisesRegex(MprojCacheError, "dynamic SP"):
                _deterministic_guest_sp_delta(
                    (
                        {
                            "mnemonic": "sub",
                            "register_writes": ("sp",),
                            "operands": (
                                {"type": "register", "name": "sp"},
                                {"type": "register", "name": "sp"},
                                {"type": "register", "name": "r0"},
                            ),
                        },
                    )
                )

        obligations = _relevant_state_obligations(
            ({"side": "arm32_source", "mnemonic": "bx"},),
            state_bound_return=True,
        )
        self.assertTrue(
            {"runtime_ras:empty", "runtime_ras:nonempty"}
            <= {item["recipe_family"] for item in obligations}
        )

    def test_unicorn_guest_memory_nzcv_and_fpscr_round_trip(self) -> None:
        source_code = bytes.fromhex("001080e5000051e31eff2fe1")
        cache_code = bytes.fromhex("010000b93f000071c0035fd6")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "memory.o"
            cache_path = root / "memory.mproj"
            write_arm_elf(source, text=source_code)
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
            registers = list(base.boundary.gpr_r0_r14)
            registers[0] = GUEST_DATA_BASE + 0x40
            registers[1] = 0x1234_5678
            boundary = replace(
                base.boundary,
                gpr_r0_r14=tuple(registers),
                fpscr=(3 << 22) | (1 << 24) | 0x1F00,
            )
            state = replace(base, boundary=boundary)
            target = runner.dispatcher.require(key)
            source_run = runner.run_arm(target=target, state=state)
            cache_run = runner.run_cache(target=target, state=state)
            second_registers = list(base.boundary.gpr_r0_r14)
            second_registers[0] = GUEST_STACK_BASE + 0x40
            second_registers[1] = 0xAABB_CCDD
            second_state = replace(
                base,
                boundary=replace(
                    base.boundary,
                    gpr_r0_r14=tuple(second_registers),
                ),
            )
            second_source_run = runner.run_arm(target=target, state=second_state)
            second_cache_run = runner.run_cache(target=target, state=second_state)

        self.assertEqual(source_run.final_state.boundary, cache_run.final_state.boundary)
        self.assertEqual(
            source_run.final_state.boundary.fpscr,
            (3 << 22) | (1 << 24),
        )
        self.assertEqual(
            source_run.final_state.memory[0].data[0x40:0x44],
            bytes.fromhex("78563412"),
        )
        self.assertTrue(source_run.final_state.boundary.cpsr & (1 << 29))
        self.assertEqual(
            second_source_run.final_state.boundary,
            second_cache_run.final_state.boundary,
        )
        self.assertEqual(
            second_source_run.final_state.memory[0].data[0x40:0x44],
            bytes(4),
        )
        self.assertEqual(
            second_cache_run.final_state.memory[0].data[0x40:0x44],
            bytes(4),
        )
        self.assertEqual(
            second_source_run.final_state.memory[1].data[0x40:0x44],
            bytes.fromhex("ddccbbaa"),
        )
        self.assertEqual(
            second_cache_run.final_state.memory[1].data[0x40:0x44],
            bytes.fromhex("ddccbbaa"),
        )
        empty_data_digest = hashlib.sha256(bytes(0x1000)).hexdigest()
        for run in (second_source_run, second_cache_run):
            before = {
                item["name"]: item["sha256"]
                for item in run.writable_region_digests_before
            }
            after = {
                item["name"]: item["sha256"]
                for item in run.writable_region_digests_after
            }
            self.assertEqual(before["guest_data"], empty_data_digest)
            self.assertEqual(after["guest_data"], empty_data_digest)

    def test_real_unicorn_vfp_and_metadata_pc_anchor_materialization(self) -> None:
        if not all(path.is_file() for path in (*REAL_CACHES, *REAL_SOURCES, RUNTIME)):
            self.skipTest("retained Mproj runtime and corpora are unavailable")
        recipe = generate_mproj_state_recipes(0x4D414E474F)[0]
        scenarios = (
            # The FMOD fragment starts at an internal loop entry.  Its first
            # call materializes guest LR from w28; persistent return-target
            # metadata proves that the required entry anchor is 0x78800.
            (0, 5_839, 0x78800),
            # This sibling materializes LR through a MOV-immediate followed by
            # ADD w14,w28,w14.  The affine anchor must compose both operands.
            (0, 10_386, 0x78800),
            # This MBExp child inherits the exact two-instruction w28 anchor
            # materialized by metadata-owner fragment 485.
            (1, 486, 0x1E5000),
            # This MBExp alternate-binding fragment is a VFP literal result.
            # It proves ARM VFP is enabled in the source Unicorn instance.
            (1, 30_148, None),
        )
        for corpus_index, fragment_index, expected_anchor in scenarios:
            cache = parse_mproj_cache(REAL_CACHES[corpus_index])
            runner = MprojUnicornBoundaryRunner(
                cache=cache,
                source_path=REAL_SOURCES[corpus_index],
                runtime_sha256=sha256_file(RUNTIME),
            )
            fragment = cache.fragments[fragment_index]
            key = MprojDispatchKey.from_guest_id(
                fragment.guest_id, fragment.bindings_index
            )
            target = runner.dispatcher.require(key)
            state = materialize_mproj_generated_state(key=key, recipe=recipe)
            cache_run = runner.run_cache(target=target, state=state)
            self.assertEqual(cache_run.exit_reason, MprojExitReason.FRAGMENT_EXIT)
            self.assertIsNotNone(cache_run.next_key)
            source_run = runner.run_arm(
                target=target,
                state=state,
                stop_guest_pcs=frozenset({cache_run.next_key.guest_pc}),
                exit_bindings_index=cache_run.next_key.bindings_index,
            )
            self.assertEqual(source_run.exit_reason, MprojExitReason.FRAGMENT_EXIT)
            self.assertEqual(source_run.final_state, cache_run.final_state)
            if expected_anchor is not None:
                self.assertEqual(
                    runner._entry_pc_bookkeeping(fragment_index),
                    expected_anchor,
                )

    def test_real_unicorn_writable_global_path_state(self) -> None:
        if not all(path.is_file() for path in (REAL_CACHES[1], REAL_SOURCES[1], RUNTIME)):
            self.skipTest("retained MBExp Mproj corpus is unavailable")
        cache = parse_mproj_cache(REAL_CACHES[1])
        runner = MprojUnicornBoundaryRunner(
            cache=cache,
            source_path=REAL_SOURCES[1],
            runtime_sha256=sha256_file(RUNTIME),
        )
        fragment_index = 486
        fragment = cache.fragments[fragment_index]
        key = MprojDispatchKey.from_guest_id(
            fragment.guest_id, fragment.bindings_index
        )
        recipe = next(
            item
            for item in generate_mproj_state_recipes(0x4D414E474F)
            if item.family == "path:writable_global_object"
        )
        state = runner.materialize_writable_elf_state(
            materialize_mproj_generated_state(key=key, recipe=recipe),
            pattern=recipe.elf_memory_pattern,
        )
        patches = {item.address: item.data for item in state.elf_memory_patches}
        self.assertEqual(patches[0x7B9440], GUEST_DATA_BASE.to_bytes(4, "little"))
        target = runner.dispatcher.require(key)
        cache_run = runner.run_cache(target=target, state=state)
        self.assertIn(
            (100, "fallthrough"),
            {
                (item["instruction_offset"], item["outcome"])
                for item in cache_run.branch_trace
                if item.get("outcome") is not None
            },
        )
        source_run = runner.run_arm(
            target=target,
            state=state,
            stop_guest_pcs=frozenset({cache_run.next_key.guest_pc}),
            exit_bindings_index=cache_run.next_key.bindings_index,
            boundary_projection=cache_run.boundary_projection,
        )
        self.assertEqual(source_run.final_state, cache_run.final_state)

    def test_runtime_slot_contract_recovers_exact_read_and_rejects_near_misses(
        self,
    ) -> None:
        cache = SimpleNamespace(
            sha256="a" * 64,
            fragments=(
                SimpleNamespace(
                    code_offset_instructions=0,
                    # ldr x16, [x20, #8]
                    code=bytes.fromhex("900640f9"),
                ),
            ),
        )
        records = build_mproj_readonly_runtime_slot_records(
            cache=cache,
            fragment_index=0,
            runtime_sha256="c" * 64,
            cache_start=0,
            cache_end=4,
        )
        self.assertEqual(len(records), 1)
        contract = MprojRuntimeSlotContract.from_record(records[0])
        self.assertEqual(contract.base_register_role, "x20_context")
        self.assertEqual(contract.offset, 8)
        self.assertEqual(contract.width, 8)
        self.assertEqual(contract.access_class, "read")
        self.assertEqual(contract.semantic_source, "opaque_runtime_token")
        self.assertEqual(records[0]["cache_instruction_offsets"], [0])

        unit = _verification_unit(
            source_pc=0x1000,
            cache_start=0,
            exit_pc=0x1004,
            normalized_effects=records,
        )
        self.assertEqual(
            _readonly_runtime_slot_offsets_for_unit(unit, cache),
            frozenset({0}),
        )

        generalized = SimpleNamespace(
            sha256="a" * 64,
            fragments=(
                SimpleNamespace(
                    code_offset_instructions=0,
                    # ldr x17, [x24, #16]
                    code=bytes.fromhex("110b40f9"),
                ),
            ),
        )
        generalized_records = build_mproj_readonly_runtime_slot_records(
            cache=generalized,
            fragment_index=0,
            runtime_sha256="c" * 64,
            cache_start=0,
            cache_end=4,
        )
        generalized_contract = MprojRuntimeSlotContract.from_record(
            generalized_records[0]
        )
        self.assertEqual(
            (generalized_contract.base_register_role, generalized_contract.offset),
            ("x24_context", 16),
        )

        cursor_cache = SimpleNamespace(
            sha256="a" * 64,
            fragments=(
                SimpleNamespace(
                    code_offset_instructions=0,
                    # ldp w16, w17, [x24], #8
                    code=bytes.fromhex("1047c128"),
                ),
            ),
        )
        cursor_records = build_mproj_readonly_runtime_slot_records(
            cache=cursor_cache,
            fragment_index=0,
            runtime_sha256="c" * 64,
            cache_start=0,
            cache_end=4,
        )
        self.assertEqual(
            [(item["offset"], item["width"]) for item in cursor_records],
            [(0, 4), (4, 4)],
        )
        self.assertTrue(
            all(
                "private_base_writeback:x24:+8" in item["effects"]
                for item in cursor_records
            )
        )
        repeated_cursor_cache = SimpleNamespace(
            sha256="a" * 64,
            fragments=(
                SimpleNamespace(
                    code_offset_instructions=0,
                    code=bytes.fromhex("1047c1281047c128"),
                ),
            ),
        )
        repeated_cursor_records = build_mproj_readonly_runtime_slot_records(
            cache=repeated_cursor_cache,
            fragment_index=0,
            runtime_sha256="c" * 64,
            cache_start=0,
            cache_end=8,
        )
        self.assertEqual(
            [item["offset"] for item in repeated_cursor_records],
            [0, 4, 8, 12],
        )

        consumer_cache = SimpleNamespace(
            sha256="a" * 64,
            fragments=(
                SimpleNamespace(
                    code_offset_instructions=0,
                    # ldr x16, [x20, #8]; add x16, x16, #1
                    code=bytes.fromhex("900640f910060091"),
                ),
            ),
        )
        consumer_record = build_mproj_readonly_runtime_slot_records(
            cache=consumer_cache,
            fragment_index=0,
            runtime_sha256="c" * 64,
            cache_start=0,
            cache_end=8,
        )[0]
        self.assertNotEqual(
            consumer_record["use_chain_digest"], records[0]["use_chain_digest"]
        )

        for code in (
            bytes.fromhex("900600f9"),  # str x16, [x20, #8]
            bytes.fromhex("f00640f9"),  # ldr x16, [x23, #8]
            bytes.fromhex("800640f9"),  # ldr x0, [x20, #8]
            bytes.fromhex("1047c228"),  # unsupported x24 cursor step of 16
        ):
            near_miss = SimpleNamespace(
                sha256="a" * 64,
                fragments=(
                    SimpleNamespace(code_offset_instructions=0, code=code),
                ),
            )
            self.assertEqual(
                build_mproj_readonly_runtime_slot_records(
                    cache=near_miss,
                    fragment_index=0,
                    runtime_sha256="c" * 64,
                    cache_start=0,
                    cache_end=4,
                ),
                (),
            )

    def test_runtime_slot_contract_gates_exact_cache_execution(self) -> None:
        native_code = bytes.fromhex("900640f9c0035fd6")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "runtime-slot.o"
            cache_path = root / "runtime-slot.mproj"
            write_arm_elf(source)
            _write_portable_cache(cache_path, source, native_code=native_code)
            cache = parse_mproj_cache(cache_path)
            raw_profile = bytearray(48)
            raw_profile[32:36] = (1).to_bytes(4, "little")
            cache = replace(
                cache,
                fragments=(replace(cache.fragments[0], code=native_code),),
                binding_profiles=(MprojBindingProfile(bytes(raw_profile)),),
            )
            runner = MprojUnicornBoundaryRunner(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
            )
            fragment = cache.fragments[0]
            cache_start = fragment.code_offset_instructions * 4
            records = build_mproj_readonly_runtime_slot_records(
                cache=cache,
                fragment_index=0,
                runtime_sha256="c" * 64,
                cache_start=cache_start,
                cache_end=cache_start + 4,
            )
            contracted = _verification_unit(
                source_pc=0,
                cache_start=cache_start,
                exit_pc=4,
                cache_sha256=cache.sha256,
                source_sha256=runner.source_sha256,
                cache_size=4,
                cache_exit_offset=cache_start + 4,
                normalized_effects=records,
            )
            key = MprojDispatchKey(0, MprojIsaState.ARM, 0)
            state = _concrete_state(key, r0=0, guest_lr=4)
            plain_run = runner.run_cache(
                target=runner.dispatcher.require(key),
                state=state,
            )
            contracted_run = runner.run_cache(
                target=runner.dispatcher.require(key),
                state=state,
                paired_exit_automaton=MprojPairedExitAutomaton(contracted),
            )

        self.assertEqual(plain_run.exit_reason, MprojExitReason.RUNTIME_HELPER)
        self.assertEqual(
            contracted_run.exit_reason, MprojExitReason.FRAGMENT_EXIT
        )
        self.assertEqual(contracted_run.instruction_count, 1)

    def test_guest_q_register_contract_is_exact_and_fail_closed(self) -> None:
        cache_sha256 = "a" * 64
        runtime_sha256 = "c" * 64
        decision = {
            "key": {
                "guest_pc": "0x1000",
                "isa_state": "arm",
                "bindings_index": 0,
            },
            "dependencies": {
                "entry_register_sources": {
                    "x19": "bounded_native_context",
                },
                "cfg": {"required_exits": []},
            },
        }

        def registry(code: bytes, mnemonic: str = "smlabb"):
            return MprojRuntimeContractRegistry.build_for_units(
                cache=SimpleNamespace(
                    sha256=cache_sha256,
                    fragments=(
                        SimpleNamespace(
                            code_offset_instructions=4,
                            code=code,
                        ),
                    ),
                ),
                source_sha256="b" * 64,
                runtime_sha256=runtime_sha256,
                decisions_by_fragment={0: decision},
                source_effects_by_fragment={
                    0: ({"mnemonic": mnemonic, "effect_id": "d" * 64},)
                },
            )

        exact = registry(bytes.fromhex("0000002b73769f1a"))
        contract = exact.register_contracts_by_fragment[0][0]
        self.assertEqual(contract.instruction_offsets, (20,))
        self.assertEqual(
            MprojRuntimeRegisterContract.from_record(contract.as_record()),
            contract,
        )
        self.assertEqual(
            registry(bytes.fromhex("1f2003d573769f1a"))
            .register_contracts_by_fragment,
            {},
        )
        self.assertEqual(
            registry(bytes.fromhex("0000002b600240f9"))
            .register_contracts_by_fragment,
            {},
        )
        self.assertEqual(
            registry(bytes.fromhex("0000002b73769f1a"), "mul")
            .register_contracts_by_fragment,
            {},
        )

        legacy_cache = SimpleNamespace(
            sha256=cache_sha256,
            fragments=(SimpleNamespace(
                code_offset_instructions=1,
                code=bytes.fromhex("0000002b73769f1a"),
            ),),
        )
        legacy_unit = SimpleNamespace(
            cache_sha256=cache_sha256,
            runtime_sha256=runtime_sha256,
            owner_fragment_index=0,
            cache_start=4,
            cache_end=12,
            normalized_effects=(
                {"side": "arm32_source", "mnemonic": "smlabb"},
            ),
        )
        recovered = _guest_q_contract_for_unit(legacy_unit, cache=legacy_cache)
        self.assertIsNotNone(recovered)
        self.assertEqual(recovered.instruction_offsets, (8,))
        self.assertIsNone(_guest_q_contract_for_unit(
            SimpleNamespace(**{
                **vars(legacy_unit),
                "normalized_effects": (
                {"side": "arm32_source", "mnemonic": "smlabb"},
                {"side": "arm32_source", "mnemonic": "smlabb"},
                ),
            }),
            cache=legacy_cache,
        ))

    def test_guest_q_recipe_materialization_and_unit_contract_validation(self) -> None:
        recipes = {
            item.family: item for item in generate_mproj_state_recipes(0x4E5334)
        }
        self.assertIn("cpsr_q:clear", recipes)
        self.assertIn("cpsr_q:set", recipes)
        self.assertIn("cpsr_ge:a", recipes)
        contract = MprojRuntimeRegisterContract.create(
            cache_sha256="a" * 64,
            runtime_sha256="c" * 64,
            owner_fragment_index=0,
            register_name="x19",
            semantic_source="guest_cpsr_q_sticky",
            materialization="cpsr_q_to_boolean",
            dematerialization="boolean_to_cpsr_q",
            use_chain_digest="d" * 64,
            instruction_offsets=(0,),
        )
        unit = _verification_unit(
            source_pc=0x1000,
            cache_start=0,
            exit_pc=0x1004,
            normalized_effects=(contract.as_record(),),
        )
        self.assertEqual(_guest_q_contract_for_unit(unit), contract)
        runner = SimpleNamespace(
            materialize_writable_elf_state=lambda state, pattern: state
        )
        clear = _materialize_unit_campaign_state(
            runner=runner,
            unit=unit,
            entry_key=unit.entry_cutpoints[0].key,
            recipe=recipes["cpsr_q:clear"],
        )
        set_state = _materialize_unit_campaign_state(
            runner=runner,
            unit=unit,
            entry_key=unit.entry_cutpoints[0].key,
            recipe=recipes["cpsr_q:set"],
        )
        ge_state = _materialize_unit_campaign_state(
            runner=runner,
            unit=unit,
            entry_key=unit.entry_cutpoints[0].key,
            recipe=recipes["cpsr_ge:a"],
        )
        self.assertFalse(clear.boundary.cpsr & (1 << 27))
        self.assertTrue(set_state.boundary.cpsr & (1 << 27))
        self.assertEqual((ge_state.boundary.cpsr >> 16) & 0xF, 0xA)
        self.assertEqual(mproj_cpsr_with_q(0xF000_0010, set_q=True), 0xF800_0010)
        self.assertEqual(mproj_cpsr_with_q(0xF800_0010, set_q=False), 0xF000_0010)

    def test_pre_helper_contract_credits_only_the_caller(self) -> None:
        key = MprojDispatchKey(0x2000, MprojIsaState.ARM, 0)
        helper = MprojHelperEntryContract.create(
            cache_sha256="a" * 64,
            source_sha256="b" * 64,
            runtime_sha256="c" * 64,
            edge_id="d" * 64,
            key=key,
            target_code_offset=0x40,
            target_code_sha256="e" * 64,
            source_control_effect_id="1" * 64,
            source_exit_set_digest="2" * 64,
        )
        registry = MprojRuntimeContractRegistry(
            "a" * 64,
            "b" * 64,
            "c" * 64,
            {"d" * 64: helper},
            {},
            {},
            {},
            {},
            "f" * 64,
        )
        contract = build_mproj_exit_contract(
            required_exit={
                "edge_id": "d" * 64,
                "target_kind": "declared_cache_runtime_helper",
                "target_code_offset": 0x40,
                "target_code_sha256": "e" * 64,
            },
            graph_record={},
            dispatcher_index=SimpleNamespace(sha256="a" * 64),
            metadata_index=None,
            runtime_contract_registry=registry,
        )
        self.assertEqual(contract.cutpoint_kind, MprojCutpointKind.PRE_HELPER)
        self.assertEqual(contract.key, key)
        self.assertIsNone(
            build_mproj_exit_contract(
                required_exit={
                    "edge_id": "1" * 64,
                    "target_kind": "declared_cache_runtime_helper",
                    "target_code_offset": 0x40,
                },
                graph_record={},
                dispatcher_index=SimpleNamespace(sha256="a" * 64),
                metadata_index=None,
                runtime_contract_registry=registry,
            )
        )

    def test_pre_helper_registry_pairs_one_helper_among_multiple_exits(self) -> None:
        helper_exit = {
            "edge_id": "d" * 64,
            "target_kind": "declared_cache_runtime_helper",
            "target_code_offset": 0x40,
            "target_code_sha256": "e" * 64,
        }
        fragment_exit = {
            "edge_id": "4" * 64,
            "target_kind": "validated_fragment_entry",
            "target_code_offset": 0x80,
            "target_code_sha256": "5" * 64,
        }
        decision = {
            "key": {"guest_pc": "0x1000", "isa_state": "arm", "bindings_index": 3},
            "dependencies": {"cfg": {"required_exits": [helper_exit, fragment_exit]}},
        }
        branch = {
            "effect_id": "6" * 64,
            "control_flow": {
                "kind": "conditional_direct_branch",
                "target_guest_pc": 0x1800,
            },
        }
        call = {
            "effect_id": "7" * 64,
            "control_flow": {"kind": "direct_call", "target_guest_pc": 0x2000},
        }
        registry = MprojRuntimeContractRegistry.build_for_units(
            cache=SimpleNamespace(sha256="a" * 64),
            source_sha256="b" * 64,
            runtime_sha256="c" * 64,
            decisions_by_fragment={9: decision},
            source_effects_by_fragment={9: (branch, call)},
        )
        helper = registry.helper_entries_by_edge["d" * 64]
        self.assertEqual(helper.key.guest_pc, 0x2000)
        self.assertEqual(helper.source_control_effect_id, "7" * 64)
        self.assertEqual(
            helper.pairing_rule,
            "unique_declared_helper_edge_and_unique_source_direct_call",
        )

        ambiguous = MprojRuntimeContractRegistry.build_for_units(
            cache=SimpleNamespace(sha256="a" * 64),
            source_sha256="b" * 64,
            runtime_sha256="c" * 64,
            decisions_by_fragment={9: decision},
            source_effects_by_fragment={
                9: (
                    call,
                    {
                        "effect_id": "8" * 64,
                        "control_flow": {
                            "kind": "direct_call",
                            "target_guest_pc": 0x3000,
                        },
                    },
                )
            },
        )
        self.assertEqual(ambiguous.helper_entries_by_edge, {})

    def test_recovers_exact_entry_prefix_to_first_direct_call(self) -> None:
        decision = {
            "key": {
                "guest_pc": "0x1000",
                "isa_state": "arm",
                "bindings_index": 0,
            }
        }
        graph_record = {
            "source_span": {
                "start_guest_pc": "0x1000",
                "end_guest_pc_exclusive": "0x1010",
            }
        }
        ownership = SimpleNamespace(
            graph_by_dispatch_key={
                (0x1000, MprojIsaState.ARM, 0): (0,)
            }
        )
        recovered = _recover_entry_to_first_direct_call(
            source_regions=(
                SimpleNamespace(
                    start=0x1000,
                    # ADD r0, r0, #1; BL 0x100c; MOV r0, r0.
                    data=bytes.fromhex("010080e2000000eb0000a0e1"),
                ),
            ),
            fragment_index=0,
            graph_record=graph_record,
            decision=decision,
            ownership_index=ownership,
        )
        self.assertIsNotNone(recovered)
        instructions, effects = recovered
        self.assertEqual(
            tuple(item.guest_pc for item in instructions),
            (0x1000, 0x1004),
        )
        self.assertEqual(
            (effects[-1].get("control_flow") or {}).get("kind"),
            "direct_call",
        )
        self.assertEqual(
            effects[-1]["cache_candidate_fragment_indices"],
            [0],
        )

        ownership.graph_by_dispatch_key[
            (0x1000, MprojIsaState.ARM, 0)
        ] = (0, 1)
        self.assertIsNone(
            _recover_entry_to_first_direct_call(
                source_regions=(
                    SimpleNamespace(
                        start=0x1000,
                        data=bytes.fromhex("010080e2000000eb"),
                    ),
                ),
                fragment_index=0,
                graph_record=graph_record,
                decision=decision,
                ownership_index=ownership,
            )
        )

    def test_entry_to_helper_subfragment_excludes_post_helper_code(self) -> None:
        helper_exit = {
            "edge_id": "d" * 64,
            "target_kind": "declared_cache_runtime_helper",
            "instruction_offset": 4,
            "target_code_offset": 16,
            "target_code_sha256": "e" * 64,
        }
        early_exit = {
            "edge_id": "4" * 64,
            "target_kind": "validated_fragment_entry",
            "instruction_offset": 0,
            "target_code_offset": 8,
            "target_code_sha256": "5" * 64,
        }
        key = MprojDispatchKey(0x2000, MprojIsaState.ARM, 0)
        helper = MprojHelperEntryContract.create(
            cache_sha256="a" * 64,
            source_sha256="b" * 64,
            runtime_sha256="c" * 64,
            edge_id="d" * 64,
            key=key,
            target_code_offset=16,
            target_code_sha256="e" * 64,
            source_control_effect_id="7" * 64,
            source_exit_set_digest="8" * 64,
        )
        registry = MprojRuntimeContractRegistry(
            "a" * 64,
            "b" * 64,
            "c" * 64,
            {"d" * 64: helper},
            {},
            {},
            {},
            {},
            "f" * 64,
        )
        instructions = tuple(
            MprojSourceInstruction(pc, MprojIsaState.ARM, 4)
            for pc in (0x1000, 0x1004, 0x1008)
        )
        effects = (
            {
                "effect_id": "6" * 64,
                "side": "arm32_source",
                "guest_pc": "0x1000",
                "mnemonic": "beq",
                "control_flow": {
                    "kind": "conditional_direct_branch",
                    "target_guest_pc": 0x1008,
                    "mnemonic": "beq",
                },
            },
            {
                "effect_id": "7" * 64,
                "side": "arm32_source",
                "guest_pc": "0x1004",
                "mnemonic": "bl",
                "control_flow": {
                    "kind": "direct_call",
                    "target_guest_pc": 0x2000,
                },
            },
            {
                "effect_id": "9" * 64,
                "side": "arm32_source",
                "guest_pc": "0x1008",
                "mnemonic": "mov",
                "control_flow": {"kind": "fallthrough"},
            },
        )
        # B.EQ 0x8; BL 0x10; NOP.  The branch is an independently declared
        # early exit and the final NOP is post-helper.
        cache_code = bytes.fromhex("40000054030000941f2003d5")
        cache = SimpleNamespace(
            fragments=(
                SimpleNamespace(
                    code_offset_instructions=0,
                    code=cache_code,
                    metadata_owner_index=None,
                ),
            )
        )
        candidates = _entry_to_helper_subfragments(
            cache=cache,
            fragment_index=0,
            decision={
                "key": {
                    "guest_pc": "0x1000",
                    "isa_state": "arm",
                    "bindings_index": 0,
                },
                "dependencies": {
                    "cfg": {"required_exits": [helper_exit, early_exit]}
                },
            },
            source_instructions=instructions,
            source_effects=effects,
            runtime_contract_registry=registry,
            anchors=(
                SimpleNamespace(
                    owner_fragment_index=0,
                    key=MprojDispatchKey(0x1004, MprojIsaState.ARM, 0),
                    cache_code_offset=4,
                    anchor_id="a" * 64,
                    binding_profile_id="b" * 64,
                ),
            ),
        )
        self.assertEqual(len(candidates), 2)
        selected = candidates[0]
        self.assertEqual(selected.source_instructions, instructions[:2])
        self.assertEqual(selected.source_effects, effects[:2])
        self.assertEqual(selected.cache_code, cache_code[:8])
        self.assertEqual((selected.cache_start, selected.cache_end), (0, 8))
        self.assertEqual(
            {item["edge_id"] for item in selected.required_exits},
            {"4" * 64, "d" * 64},
        )
        anchored = candidates[1]
        self.assertEqual(anchored.source_instructions, instructions[1:2])
        self.assertEqual(anchored.cache_code, cache_code[4:8])
        self.assertEqual((anchored.cache_start, anchored.cache_end), (4, 8))
        self.assertEqual(
            [item["edge_id"] for item in anchored.required_exits], ["d" * 64]
        )
        self.assertIsNotNone(anchored.entry_anchor)

        source_region, source_rejection = build_source_cfg_region(
            instructions=selected.source_instructions,
            effects=selected.source_effects,
            entry_guest_pc=0x1000,
            materialized_boundaries=(0x1000,),
            declared_exit_guest_pcs=(0x1008, 0x2000),
        )
        cache_region, cache_rejection = build_cache_cfg_region(
            cache_code=selected.cache_code,
            cache_start=selected.cache_start,
            entry_code_offset=selected.cache_start,
            materialized_boundaries=(selected.cache_start,),
            declared_exit_code_offsets=(8, 16),
        )
        self.assertIsNone(source_rejection)
        self.assertIsNone(cache_rejection)
        self.assertIsNotNone(source_region)
        self.assertIsNotNone(cache_region)
        assert source_region is not None and cache_region is not None
        self.assertIsNotNone(
            pair_cfg_regions(
                source_region=source_region,
                cache_region=cache_region,
                entry_key={
                    "guest_pc": "0x1000",
                    "isa_state": "arm",
                    "bindings_index": 0,
                },
                binding_identity=0,
                source_effects_digest=normalized_cfg_effect_digest(source_region),
                cache_effects_digest=normalized_cfg_effect_digest(cache_region),
                endpoint_identity_pairs=(
                    (helper.contract_id, helper.contract_id),
                    ("4" * 64, "4" * 64),
                ),
            )
        )

        anchored_unit = _build_general_cfg_whole_fragment_unit(
            cache=SimpleNamespace(sha256="a" * 64, fragments=cache.fragments),
            source_path=Path("/dev/null"),
            source_sha256="b" * 64,
            runtime_sha256="c" * 64,
            graph_record={
                "record_index": 0,
                "record_id": "9" * 64,
                "aarch64_semantics": anchored.cache_semantics,
            },
            decision={
                "key": {
                    "guest_pc": "0x1000",
                    "isa_state": "arm",
                    "bindings_index": 0,
                },
                "dependencies": {
                    "cfg": {"required_exits": [helper_exit, early_exit]},
                    "binding_profile": {"profile_id": "b" * 64},
                },
            },
            source_instructions=anchored.source_instructions,
            source_effects=anchored.source_effects,
            ownership_proof={"proof_id": "3" * 64},
            all_source_boundaries=frozenset(),
            runtime_contract_registry=registry,
            metadata_events=(),
            required_exits_override=anchored.required_exits,
            cache_start_override=anchored.cache_start,
            cache_end_override=anchored.cache_end,
            cache_semantics_override=anchored.cache_semantics,
            entry_key_override=anchored.entry_key,
            entry_anchor=anchored.entry_anchor,
            attribution_method="anchored_entry_to_exact_helper_call_v1",
        )
        self.assertIsNotNone(anchored_unit)
        assert anchored_unit is not None
        self.assertEqual((anchored_unit.cache_start, anchored_unit.cache_end), (4, 8))
        self.assertEqual(
            {item.guest_pc for item in anchored_unit.source_instructions},
            {0x1004},
        )
        self.assertEqual(
            {
                item.kind
                for item in anchored_unit.entry_cutpoints
            },
            {MprojCutpointKind.UNIT_ENTRY},
        )
        candidate_plan = prioritize_mproj_verification_units(
            units=(anchored_unit,)
        )
        admission = admit_mproj_pre_helper_units(
            units=(anchored_unit,),
            candidate_priority_plan=candidate_plan,
        )
        self.assertEqual(admission["selected_units"], 1)
        self.assertEqual(admission["predeclared_e2_source_pcs"], 1)
        self.assertEqual(
            admission["policy"]["promotion_denominator"],
            "exact_predeclared_e2_source_pc_union",
        )
        rejection_diagnostics = []
        level1_admission = admit_mproj_pre_helper_units(
            units=(anchored_unit,),
            candidate_priority_plan=candidate_plan,
            level1=True,
            rejection_callback=lambda unit_id, reason: rejection_diagnostics.append(
                (unit_id, reason)
            ),
        )
        self.assertEqual(level1_admission["selected_units"], 0)
        self.assertEqual(
            level1_admission["rejection_counts"],
            {"level1_fragment_entry_required": 1},
        )
        self.assertEqual(
            rejection_diagnostics,
            [(anchored_unit.unit_id, "level1_fragment_entry_required")],
        )

from __future__ import annotations

import hashlib
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from armport.extract import scan_elf
from armport.io import read_jsonl, sha256_file, stable_digest
from armport.mproj_bindings import MprojBindingProfile
from armport.mproj_bridge import MprojCacheError, parse_mproj_cache
from armport.mproj_campaign import (
    _key_from_record,
    _materialize_fault_scenario_state,
    _required_fault_outcomes,
    _select_fault_scenario_materialization,
    generate_mproj_state_recipes,
    materialize_mproj_generated_state,
    run_mproj_verification_unit_case,
)
from armport.mproj_dispatcher import MprojDispatchKey, MprojIsaState
from armport.mproj_emulator import (
    GUEST_DATA_BASE,
    MprojUnicornBoundaryRunner,
)
from armport.mproj_unicorn_resources import ExecutionPageGeometry
from armport.mproj_execution_cache import MprojExecutionCache
from armport.mproj_exit_automaton import MprojPairedExitAutomaton
from armport.mproj_fault_scenarios import MprojFaultScenario, build_mproj_fault_scenarios
from armport.mproj_fragment_ir import build_mproj_fragment_graph
from armport.mproj_runtime_state import MprojExitReason
from armport.mproj_static_closure import analyze_mproj_static_closure
from armport.mproj_verification_builder import (
    _analyze_ordered_memory_access_contracts,
    _single_memory_access_contract,
    _typed_memory_access_descriptors,
    build_mproj_verification_units,
)
from armport.mproj_unit_campaign import (
    execute_mproj_verification_unit_campaign,
    mproj_verification_unit_execution_record,
)
from armport.mproj_verification_ir import MprojCutpointKind
from .helpers import write_arm_elf
from .mproj_support.artifacts import PROJECT_ROOT, REAL_CACHES, REAL_SOURCES, RUNTIME
from .mproj_support.states import _concrete_state
from .mproj_support.units import _verification_unit
from .test_milestone_k import _write_portable_cache


class MprojMemoryFaultTests(unittest.TestCase):
    def test_verification_unit_single_memory_fault_executes_both_boundaries(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "memory.o"
            cache_path = root / "memory.mproj"
            # add r0, r0, #1; ldr r0, [r1]; bx lr
            write_arm_elf(
                source,
                text=bytes.fromhex("010080e2000091e51eff2fe1"),
            )
            _write_portable_cache(cache_path, source)
            parsed = parse_mproj_cache(cache_path)
            raw_profile = bytearray(48)
            raw_profile[32:36] = (1).to_bytes(4, "little")
            # add w0, w0, #1; ldr w0, [x1]; ret
            code = bytes.fromhex("00040011200040b9c0035fd6")
            fragment = replace(
                parsed.fragments[0],
                bindings_index=0,
                code_offset_instructions=1,
                metadata_owner_index=0,
                # Fault anchor at cache +4 / guest +4, then a return-target
                # endpoint at cache +8 / guest +8.
                # The r1/-4 adjustment describes native state accumulated
                # before a whole-fragment fault.  Direct entry at this unit
                # starts from architectural registers, so it must not be
                # applied again when projecting the unit fault boundary.
                metadata=bytes.fromhex("61fcc0818401818400"),
                code=code,
            )
            code_image = bytes(4) + code
            cache = replace(
                parsed,
                fragment_hash_slots=(0,),
                fragments=(fragment,),
                futures=(),
                binding_profiles=(MprojBindingProfile(bytes(raw_profile)),),
                code_size=len(code_image),
                code_image_size=len(code_image),
                code=code_image,
                code_image=code_image,
            )
            graph = build_mproj_fragment_graph(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
                baseline_id="d" * 64,
            )
            graph_records = tuple(item.as_record() for item in graph.records)
            closure = analyze_mproj_static_closure(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
                graph_report=graph.report,
                graph_records=graph_records,
            )
            packets, rejected = scan_elf(source)
            construction = build_mproj_verification_units(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
                graph_report=graph.report,
                graph_records=graph_records,
                static_closure_report=closure.report,
                static_closure_records=tuple(
                    item.as_record() for item in closure.decisions
                ),
                packets=packets,
            )
            memory_unit = next(
                item for item in construction.units if item.memory_accesses
            )
            automaton = MprojPairedExitAutomaton(memory_unit)
            campaign = execute_mproj_verification_unit_campaign(
                runner=MprojUnicornBoundaryRunner(
                    cache=cache,
                    source_path=source,
                    runtime_sha256="c" * 64,
                ),
                units=construction.units,
                anchors=construction.anchors,
                master_seed=89,
            )
            replay = execute_mproj_verification_unit_campaign(
                runner=MprojUnicornBoundaryRunner(
                    cache=cache,
                    source_path=source,
                    runtime_sha256="c" * 64,
                ),
                units=reversed(construction.units),
                anchors=reversed(construction.anchors),
                master_seed=89,
            )
            cache_directory = root / "execution-cache"
            first_cache = MprojExecutionCache(cache_directory)
            first_records = []
            cached_first = execute_mproj_verification_unit_campaign(
                runner=MprojUnicornBoundaryRunner(
                    cache=cache,
                    source_path=source,
                    runtime_sha256="c" * 64,
                ),
                units=construction.units,
                anchors=construction.anchors,
                master_seed=89,
                retain_executions=False,
                execution_sink=lambda item: first_records.append(
                    dict(item)
                    if isinstance(item, dict)
                    else mproj_verification_unit_execution_record(item)
                ),
                execution_cache=first_cache,
            )
            second_cache = MprojExecutionCache(cache_directory)
            second_records = []
            cached_second = execute_mproj_verification_unit_campaign(
                runner=MprojUnicornBoundaryRunner(
                    cache=cache,
                    source_path=source,
                    runtime_sha256="c" * 64,
                ),
                units=reversed(construction.units),
                anchors=reversed(construction.anchors),
                master_seed=89,
                retain_executions=False,
                execution_sink=lambda item: second_records.append(
                    dict(item)
                    if isinstance(item, dict)
                    else mproj_verification_unit_execution_record(item)
                ),
                execution_cache=second_cache,
            )

        self.assertEqual(rejected, [])
        self.assertEqual(memory_unit.cache_start, 8)
        self.assertEqual(memory_unit.cache_end, 12)
        self.assertEqual(memory_unit.memory_accesses[0]["access_class"], "read")
        self.assertEqual(memory_unit.memory_accesses[0]["access_size"], 4)
        self.assertEqual(len(memory_unit.required_fault_ids), 1)
        self.assertEqual(
            {item.exit_kind for item in memory_unit.paired_exits},
            {MprojCutpointKind.UNIT_SUCCESSOR, MprojCutpointKind.FAULT_RESTART},
        )
        self.assertNotIn(memory_unit.cache_start, automaton.cache_stop_code_offsets)
        self.assertNotIn(
            memory_unit.source_instructions[0].guest_pc,
            automaton.source_stop_guest_pcs,
        )
        memory_executions = tuple(
            item for item in campaign.executions if item.unit_id == memory_unit.unit_id
        )
        self.assertTrue(memory_executions)
        self.assertTrue(all(item.cache_run.executed for item in memory_executions))
        self.assertTrue(all(item.source_run.executed for item in memory_executions))
        self.assertTrue(
            all(item.differential_result.passed for item in memory_executions),
            [
                (
                    item.fault_obligation_id is not None,
                    [
                        (
                            mismatch.code,
                            mismatch.source_value,
                            mismatch.cache_value,
                        )
                        for mismatch in item.differential_result.mismatches
                    ],
                )
                for item in memory_executions
                if not item.differential_result.passed
            ],
        )
        self.assertEqual(
            sum(item.fault_obligation_id is not None for item in memory_executions),
            1,
        )
        self.assertEqual(campaign.report["status"], "complete")
        self.assertEqual(replay.report, campaign.report)
        self.assertEqual(
            [item.as_record() for item in replay.executions],
            [item.as_record() for item in campaign.executions],
        )
        self.assertEqual(replay.witnesses, campaign.witnesses)
        self.assertEqual(replay.mutation_proofs, campaign.mutation_proofs)
        self.assertEqual(replay.evidence, campaign.evidence)
        self.assertEqual(cached_first.report, cached_second.report)
        self.assertEqual(
            sorted(first_records, key=lambda item: item["execution_id"]),
            sorted(second_records, key=lambda item: item["execution_id"]),
        )
        self.assertGreater(first_cache.summary()["writes"], 0)
        self.assertEqual(
            second_cache.summary()["hits"],
            len(second_records),
        )
        self.assertTrue(
            construction.report["policy"][
                "single_event_memory_fault_contract_admitted"
            ]
        )
        source_effect = {
            "mnemonic": "ldr",
            "operands": ({"type": "memory"},),
            "writeback": False,
        }
        self.assertIsNone(
            _single_memory_access_contract(
                cache_code=bytes.fromhex("40044029"),  # ldp w0, w1, [x2]
                cache_start=8,
                source_effect=source_effect,
            )
        )

    def test_neon_multi_register_fault_restart_preserves_partial_completion(
        self,
    ) -> None:
        self._check_neon_multi_register_fault_restart(None)

    def test_neon_multi_register_fault_restart_on_synthetic_16k_host(self) -> None:
        self._check_neon_multi_register_fault_restart(
            ExecutionPageGeometry(host_page_size=16384)
        )

    def _check_neon_multi_register_fault_restart(
        self, page_geometry: ExecutionPageGeometry | None
    ) -> None:
        cases = (
            (
                "load",
                "vld1.64",
                bytes.fromhex("cd0a62f4"),
                bytes.fromhex("507cdf4c"),
                True,
            ),
            (
                "store",
                "vst1.64",
                bytes.fromhex("cd0a42f4"),
                bytes.fromhex("507c9f4c"),
                False,
            ),
        )
        for label, mnemonic, arm_memory, cache_memory, load in cases:
            with self.subTest(access=label):
                with tempfile.TemporaryDirectory() as temporary:
                    root = Path(temporary)
                    source = root / f"neon-{label}-fault.o"
                    cache_path = root / f"neon-{label}-fault.mproj"
                    write_arm_elf(
                        source,
                        text=arm_memory + bytes.fromhex("1eff2fe1"),
                    )
                    _write_portable_cache(cache_path, source)
                    parsed = parse_mproj_cache(cache_path)
                    raw_profile = bytearray(48)
                    raw_profile[32:36] = (1).to_bytes(4, "little")
                    code = cache_memory + bytes.fromhex("c0035fd6")
                    fragment = replace(
                        parsed.fragments[0],
                        bindings_index=0,
                        code_offset_instructions=1,
                        metadata_owner_index=0,
                        metadata=bytes.fromhex("c0808001818400"),
                        code=code,
                    )
                    code_image = bytes(4) + code
                    cache = replace(
                        parsed,
                        fragment_hash_slots=(0,),
                        fragments=(fragment,),
                        futures=(),
                        binding_profiles=(
                            MprojBindingProfile(bytes(raw_profile)),
                        ),
                        code_size=len(code_image),
                        code_image_size=len(code_image),
                        code=code_image,
                        code_image=code_image,
                    )
                    runner = MprojUnicornBoundaryRunner(
                        cache=cache,
                        source_path=source,
                        runtime_sha256="c" * 64,
                        page_geometry=page_geometry,
                    )
                    effect_body = {
                        "side": "arm32_source",
                        "guest_pc": "0x0",
                        "isa_state": "arm",
                        "size": 4,
                        "mnemonic": mnemonic,
                        "register_reads": [
                            "r2",
                            *(() if load else ("d16", "d17")),
                        ],
                        "register_writes": [
                            *(("d16", "d17") if load else ()),
                            "r2",
                        ],
                        "operands": [
                            {"type": "register", "name": "d16"},
                            {"type": "register", "name": "d17"},
                            {
                                "type": "memory",
                                "base": "r2",
                                "index": None,
                                "displacement": 0,
                                "scale": 1,
                                "shift_type": 0,
                                "shift_value": 0,
                            },
                        ],
                        "writeback": True,
                    }
                    effect = {
                        **effect_body,
                        "effect_id": stable_digest(effect_body),
                    }
                    metadata_events = runner._fragment_metadata_events(0)
                    contracts, reason = _analyze_ordered_memory_access_contracts(
                        cache_code=cache_memory,
                        cache_start=4,
                        source_effects=(effect,),
                        metadata_events=metadata_events,
                    )
                    self.assertIsNone(reason)
                    self.assertEqual(
                        [item["access_size"] for item in contracts],
                        [8, 8],
                    )
                    accesses = _typed_memory_access_descriptors(
                        contracts=contracts,
                        source_effects=(effect,),
                        metadata_events=metadata_events,
                        metadata_sha256=hashlib.sha256(
                            fragment.metadata
                        ).hexdigest(),
                        cache_semantics_digest=stable_digest(
                            {"code": cache_memory.hex()}
                        ),
                    )
                    self.assertIsNotNone(accesses)
                    unit = _verification_unit(
                        source_pc=0,
                        cache_start=4,
                        exit_pc=4,
                        cache_sha256=cache.sha256,
                        source_sha256=runner.source_sha256,
                        cache_size=4,
                        cache_exit_offset=8,
                        normalized_effects=(effect,),
                        memory_accesses=accesses,
                    )
                    self.assertEqual(len(unit.required_fault_ids), 2)

                    key = MprojDispatchKey(0, MprojIsaState.ARM, 0)
                    state = _concrete_state(key, r0=0, guest_lr=4)
                    base = GUEST_DATA_BASE + 0x100
                    registers = list(state.boundary.gpr_r0_r14)
                    registers[2] = base
                    vector = bytearray([0xA5] * 256)
                    payload = bytes(range(0x31, 0x41))
                    memory = list(state.memory)
                    data = bytearray(memory[0].data)
                    data[0x100:0x110] = payload if load else bytes([0xCC] * 16)
                    if not load:
                        vector[128:144] = payload
                    memory[0] = replace(memory[0], data=bytes(data))
                    state = replace(
                        state,
                        boundary=replace(
                            state.boundary,
                            gpr_r0_r14=tuple(registers),
                            vector_registers_sha256=hashlib.sha256(
                                vector
                            ).hexdigest(),
                            memory=tuple(
                                item.state_record() for item in memory
                            ),
                        ),
                        vector_image=bytes(vector),
                        memory=tuple(memory),
                    )

                    executions = []
                    for access in accesses:
                        candidate = MprojFaultScenario(
                            fragment_index=0,
                            decision_id=unit.owner_record_id,
                            key=key,
                            fault_id=str(access["fault_id"]),
                            guest_pc=0,
                            cache_instruction_offset=4,
                            access_class=str(access["access_class"]),
                            denial_mode=(
                                "deny_read_at_exact_access"
                                if load
                                else "deny_write_at_exact_access"
                            ),
                            adjust_register=None,
                            adjust_offset=0,
                            restart_sequence_length=0,
                            metadata_sha256=str(access["metadata_sha256"]),
                            deterministic_seed=7,
                            materialization_recipe_id="1" * 64,
                            materialization_mode="generated",
                            materialization_pointer_register=None,
                            materialization_register_value=0,
                            materialization_memory_word=0,
                            scenario_id="0" * 64,
                        )
                        scenario = replace(
                            candidate,
                            scenario_id=stable_digest(
                                candidate._identity_body()
                            ),
                        )
                        executions.append(
                            run_mproj_verification_unit_case(
                                runner=runner,
                                unit=unit,
                                state=state,
                                deterministic_seed=7,
                                fault_obligation_id=str(access["fault_id"]),
                                recipe_id="1" * 64,
                                fault_scenario=scenario,
                            )
                        )

                self.assertTrue(
                    all(
                        execution.differential_result.passed
                        for execution in executions
                    )
                )
                self.assertEqual(
                    [
                        int(execution.source_run.fault["address"], 0)
                        for execution in executions
                    ],
                    [base, base + 8],
                )
                for execution in executions:
                    self.assertEqual(
                        execution.source_run.final_state.boundary.fault_restart,
                        execution.cache_run.final_state.boundary.fault_restart,
                    )
                    self.assertEqual(
                        execution.source_run.final_state.boundary.gpr_r0_r14[2],
                        base,
                    )
                    self.assertEqual(
                        execution.cache_run.final_state.boundary.gpr_r0_r14[2],
                        base,
                    )

                first, second = executions
                if load:
                    self.assertEqual(
                        first.source_run.final_state.vector_image[128:144],
                        bytes([0xA5] * 16),
                    )
                    self.assertEqual(
                        second.source_run.final_state.vector_image[128:144],
                        payload[:8] + bytes([0xA5] * 8),
                    )
                else:
                    first_data = first.source_run.final_state.memory[0].data
                    second_data = second.source_run.final_state.memory[0].data
                    self.assertEqual(
                        first_data[0x100:0x110], bytes([0xCC] * 16)
                    )
                    self.assertEqual(
                        second_data[0x100:0x110],
                        payload[:8] + bytes([0xCC] * 8),
                    )

    def test_scalar_vldr_fault_restart_executes_both_boundaries(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "vldr-fault.o"
            cache_path = root / "vldr-fault.mproj"
            # add r0,r0,#1; vldr s8,[r1]; bx lr
            write_arm_elf(
                source,
                text=bytes.fromhex("010080e2004a91ed1eff2fe1"),
            )
            _write_portable_cache(cache_path, source)
            parsed = parse_mproj_cache(cache_path)
            raw_profile = bytearray(48)
            raw_profile[32:36] = (1).to_bytes(4, "little")
            code = bytes.fromhex("00040011240040bdc0035fd6")
            fragment = replace(
                parsed.fragments[0],
                bindings_index=0,
                code_offset_instructions=1,
                metadata_owner_index=0,
                metadata=bytes.fromhex("61fcc0818401818400"),
                code=code,
            )
            code_image = bytes(4) + code
            cache = replace(
                parsed,
                fragment_hash_slots=(0,),
                fragments=(fragment,),
                futures=(),
                binding_profiles=(MprojBindingProfile(bytes(raw_profile)),),
                code_size=len(code_image),
                code_image_size=len(code_image),
                code=code_image,
                code_image=code_image,
            )
            graph = build_mproj_fragment_graph(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
                baseline_id="d" * 64,
            )
            graph_records = tuple(item.as_record() for item in graph.records)
            closure = analyze_mproj_static_closure(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
                graph_report=graph.report,
                graph_records=graph_records,
            )
            packets, rejected = scan_elf(source)
            construction = build_mproj_verification_units(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
                graph_report=graph.report,
                graph_records=graph_records,
                static_closure_report=closure.report,
                static_closure_records=tuple(
                    item.as_record() for item in closure.decisions
                ),
                packets=packets,
            )
            memory_unit = next(
                unit
                for unit in construction.units
                if any(
                    str(effect.get("mnemonic", "")).lower().startswith("vldr")
                    for effect in unit.normalized_effects
                )
            )
            campaign = execute_mproj_verification_unit_campaign(
                runner=MprojUnicornBoundaryRunner(
                    cache=cache,
                    source_path=source,
                    runtime_sha256="c" * 64,
                ),
                units=construction.units,
                anchors=construction.anchors,
                master_seed=0x46505F4D454D,
            )

        self.assertEqual(rejected, [])
        self.assertEqual(len(memory_unit.memory_accesses), 1)
        self.assertEqual(memory_unit.memory_accesses[0]["access_size"], 4)
        self.assertEqual(memory_unit.memory_accesses[0]["access_class"], "read")
        executions = tuple(
            item
            for item in campaign.executions
            if item.unit_id == memory_unit.unit_id
        )
        self.assertTrue(executions)
        self.assertTrue(all(item.differential_result.passed for item in executions))
        fault = next(item for item in executions if item.fault_obligation_id)
        self.assertEqual(
            fault.source_run.fault["address"],
            fault.cache_run.fault["address"],
        )
        self.assertEqual(
            fault.source_run.final_state.boundary.fault_restart,
            fault.cache_run.final_state.boundary.fault_restart,
        )

    def test_exclusive_atomic_and_fault_semantics_execute_end_to_end(self) -> None:
        def build_fixture(root: Path, source_code: bytes, cache_code: bytes, metadata: bytes):
            source = root / "atomic.o"
            cache_path = root / "atomic.mproj"
            write_arm_elf(source, text=source_code)
            _write_portable_cache(cache_path, source)
            parsed = parse_mproj_cache(cache_path)
            profile = bytearray(48)
            profile[32:36] = (1).to_bytes(4, "little")
            fragment = replace(
                parsed.fragments[0],
                bindings_index=0,
                code_offset_instructions=1,
                metadata_owner_index=0,
                metadata=metadata,
                code=cache_code,
            )
            image = bytes(4) + cache_code
            cache = replace(
                parsed,
                fragment_hash_slots=(0,),
                fragments=(fragment,),
                futures=(),
                binding_profiles=(MprojBindingProfile(bytes(profile)),),
                code_size=len(image),
                code_image_size=len(image),
                code=image,
                code_image=image,
            )
            graph = build_mproj_fragment_graph(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
                baseline_id="d" * 64,
            )
            graph_records = tuple(item.as_record() for item in graph.records)
            closure = analyze_mproj_static_closure(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
                graph_report=graph.report,
                graph_records=graph_records,
            )
            packets, _ = scan_elf(source)
            construction = build_mproj_verification_units(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
                graph_report=graph.report,
                graph_records=graph_records,
                static_closure_report=closure.report,
                static_closure_records=tuple(
                    item.as_record() for item in closure.decisions
                ),
                packets=packets,
            )
            matching_units = tuple(
                item
                for item in construction.units
                if any(
                    access.get("semantic_kind") != "ordinary"
                    for access in item.memory_accesses
                )
            )
            self.assertTrue(matching_units, construction.report)
            unit = matching_units[0]
            return source, cache, unit

        def state_for(key: MprojDispatchKey, *, value: int, initial: int):
            state = _concrete_state(key, r0=0, guest_lr=0x2000)
            registers = list(state.boundary.gpr_r0_r14)
            registers[1] = GUEST_DATA_BASE + 0x40
            registers[3] = value
            data = bytearray(state.memory[0].data)
            data[0x40:0x44] = initial.to_bytes(4, "little")
            memory = (replace(state.memory[0], data=bytes(data)), *state.memory[1:])
            return replace(
                state,
                boundary=replace(
                    state.boundary,
                    gpr_r0_r14=tuple(registers),
                    memory=tuple(item.state_record() for item in memory),
                ),
                memory=memory,
            )

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source, cache, exclusive = build_fixture(
                root,
                # ldrex r0,[r1]; strex r2,r3,[r1]; bx lr
                bytes.fromhex("9f0f91e1932f81e11eff2fe1"),
                # ldxr w0,[x1]; stxr w2,w3,[x1]; ret
                bytes.fromhex("207c5f88237c0288c0035fd6"),
                # Both faults plus the exact post-STXR endpoint.
                bytes.fromhex("c08080c0818401818400"),
            )
            self.assertEqual(
                [item["semantic_kind"] for item in exclusive.memory_accesses],
                ["exclusive-read", "exclusive-write"],
            )
            runner = MprojUnicornBoundaryRunner(
                cache=cache, source_path=source, runtime_sha256="c" * 64
            )
            key = MprojDispatchKey(0, MprojIsaState.ARM, 0)
            success = run_mproj_verification_unit_case(
                runner=runner,
                unit=exclusive,
                state=state_for(key, value=0xA1B2C3D4, initial=0x11223344),
                deterministic_seed=101,
                exclusive_monitor_outcome="success",
            )
            failure = run_mproj_verification_unit_case(
                runner=runner,
                unit=exclusive,
                state=state_for(key, value=0xA1B2C3D4, initial=0x11223344),
                deterministic_seed=103,
                exclusive_monitor_outcome="failure",
            )
            self.assertTrue(success.differential_result.passed)
            self.assertTrue(failure.differential_result.passed)
            self.assertEqual(success.source_run.final_state.boundary.gpr_r0_r14[2], 0)
            self.assertEqual(failure.source_run.final_state.boundary.gpr_r0_r14[2], 1)
            self.assertEqual(
                success.source_run.final_state.memory[0].data[0x40:0x44],
                bytes.fromhex("d4c3b2a1"),
            )
            self.assertEqual(
                failure.source_run.final_state.memory[0].data[0x40:0x44],
                bytes.fromhex("44332211"),
            )

            scenarios = build_mproj_fault_scenarios(
                fragment_index=0,
                decision_id="f" * 64,
                key=key,
                metadata=cache.fragments[0].metadata,
                events=runner._fragment_metadata_events(0),
                required_faults=exclusive.memory_accesses,
                access_classes={
                    int(item["cache_instruction_offset"]): str(item["access_class"])
                    for item in exclusive.memory_accesses
                },
                master_seed=107,
            )
            fault = run_mproj_verification_unit_case(
                runner=runner,
                unit=exclusive,
                state=state_for(key, value=0xA1B2C3D4, initial=0x11223344),
                deterministic_seed=109,
                fault_obligation_id=scenarios[0].fault_id,
                recipe_id=stable_digest({"atomic_fault": 0}),
                fault_scenario=scenarios[0],
            )
            self.assertTrue(fault.differential_result.passed)
            self.assertEqual(
                fault.cache_run.typed_exit["exclusive_monitor_state"], "cleared"
            )
            self.assertEqual(
                fault.source_run.typed_exit["exclusive_monitor_state"], "cleared"
            )

            rmw_root = root / "rmw"
            rmw_root.mkdir()
            rmw_source, rmw_cache, rmw = build_fixture(
                rmw_root,
                # swp r0,r3,[r1]; bx lr
                bytes.fromhex("930001e11eff2fe1"),
                # swp w3,w0,[x1]; ret
                bytes.fromhex("208023b8c0035fd6"),
                bytes.fromhex("c0808001818400"),
            )
            self.assertEqual(
                [item["semantic_kind"] for item in rmw.memory_accesses],
                ["atomic-rmw"],
            )
            rmw_execution = run_mproj_verification_unit_case(
                runner=MprojUnicornBoundaryRunner(
                    cache=rmw_cache,
                    source_path=rmw_source,
                    runtime_sha256="c" * 64,
                ),
                unit=rmw,
                state=state_for(key, value=0x55667788, initial=0x11223344),
                deterministic_seed=113,
            )
            self.assertTrue(rmw_execution.differential_result.passed)
            self.assertEqual(
                rmw_execution.source_run.final_state.boundary.gpr_r0_r14[0],
                0x11223344,
            )
            self.assertEqual(
                rmw_execution.source_run.final_state.memory[0].data[0x40:0x44],
                bytes.fromhex("88776655"),
            )

    def test_real_unicorn_decoded_fault_restart_parity(self) -> None:
        if not all(path.is_file() for path in (REAL_CACHES[0], REAL_SOURCES[0], RUNTIME)):
            self.skipTest("retained FMOD Mproj corpus is unavailable")
        cache = parse_mproj_cache(REAL_CACHES[0])
        runner = MprojUnicornBoundaryRunner(
            cache=cache,
            source_path=REAL_SOURCES[0],
            runtime_sha256=sha256_file(RUNTIME),
        )
        fragment_index = 11_765
        fragment = cache.fragments[fragment_index]
        key = MprojDispatchKey.from_guest_id(
            fragment.guest_id, fragment.bindings_index
        )
        recipe = next(
            item
            for item in generate_mproj_state_recipes(0x4D414E474F)
            if item.family == "scalar:zero"
        )
        state = materialize_mproj_generated_state(key=key, recipe=recipe)
        target = runner.dispatcher.require(key)
        cache_run = runner.run_cache(target=target, state=state)
        source_run = runner.run_arm(
            target=target,
            state=state,
            exit_bindings_index=cache_run.next_key.bindings_index,
        )

        self.assertEqual(cache_run.exit_reason, MprojExitReason.FAULT_RESTART)
        self.assertEqual(source_run.exit_reason, MprojExitReason.FAULT_RESTART)
        self.assertEqual(source_run.next_key, cache_run.next_key)
        self.assertEqual(source_run.final_state, cache_run.final_state)
        self.assertEqual(source_run.fault, cache_run.fault)
        self.assertTrue(
            runner.manifest()["implementation_status"][
                "fault_restart_metadata_replay"
            ]
        )

    def test_real_targeted_fault_sites_are_order_independent_and_restore_pages(
        self,
    ) -> None:
        closure_records = (
            PROJECT_ROOT
            / "armport-workspace/runs/milestone-r-e3-20260810/"
            "libMBExpMobile.so/closure-v2.jsonl"
        )
        if not all(
            path.is_file()
            for path in (REAL_CACHES[1], REAL_SOURCES[1], RUNTIME, closure_records)
        ):
            self.skipTest("retained MBExp fault corpus is unavailable")
        cache = parse_mproj_cache(REAL_CACHES[1])
        runner = MprojUnicornBoundaryRunner(
            cache=cache,
            source_path=REAL_SOURCES[1],
            runtime_sha256=sha256_file(RUNTIME),
        )
        fragment_index = 486
        decision = next(
            item
            for item in read_jsonl(closure_records)
            if item.get("record_index") == fragment_index
        )
        key = _key_from_record(decision["key"])
        fragment = cache.fragments[fragment_index]
        target = runner.dispatcher.require(key)
        base_recipe = generate_mproj_state_recipes(0x4D414E474F)[0]
        scenarios = build_mproj_fault_scenarios(
            fragment_index=fragment_index,
            decision_id=decision["decision_id"],
            key=key,
            metadata=fragment.metadata,
            events=runner._fragment_metadata_events(fragment_index),
            required_faults=_required_fault_outcomes(decision),
            access_classes=runner.fault_access_classes(fragment_index),
            master_seed=0x4D414E474F,
        )
        scenarios = tuple(
            _select_fault_scenario_materialization(
                runner=runner,
                target=target,
                key=key,
                recipes=generate_mproj_state_recipes(0x4D414E474F),
                scenario=scenario,
                instruction_limit=1_000,
            )
            for scenario in scenarios
        )

        ordinary_state = materialize_mproj_generated_state(
            key=key, recipe=base_recipe
        )
        normal_before = runner.run_cache(target=target, state=ordinary_state)

        def execute(scenario):
            recipe = replace(
                base_recipe,
                seed=scenario.deterministic_seed,
                family=f"fault:{scenario.fault_id}",
            )
            state = _materialize_fault_scenario_state(
                key=key, recipe=recipe, scenario=scenario
            )
            cache_run = runner.run_cache(
                target=target, state=state, fault_scenario=scenario
            )
            self.assertTrue(
                runner.probe_cache_fault_scenario(
                    target=target,
                    state=state,
                    fault_scenario=scenario,
                )
            )
            source_run = runner.run_arm(
                target=target,
                state=state,
                exit_bindings_index=cache_run.next_key.bindings_index,
                boundary_projection=cache_run.boundary_projection,
                fault_scenario=scenario,
            )
            self.assertEqual(cache_run.exit_reason, MprojExitReason.FAULT_RESTART)
            self.assertEqual(source_run.exit_reason, MprojExitReason.FAULT_RESTART)
            self.assertEqual(cache_run.fault, source_run.fault)
            self.assertEqual(cache_run.final_state, source_run.final_state)
            return cache_run, source_run

        forward = {item.scenario_id: execute(item) for item in scenarios}
        reverse = {
            item.scenario_id: execute(item) for item in reversed(scenarios)
        }
        self.assertEqual(
            {
                key: (cache_run.run_id, source_run.run_id)
                for key, (cache_run, source_run) in forward.items()
            },
            {
                key: (cache_run.run_id, source_run.run_id)
                for key, (cache_run, source_run) in reverse.items()
            },
        )

        first, second = scenarios[:2]
        first_address = int(forward[first.scenario_id][0].fault["address"], 0)
        second_address = int(forward[second.scenario_id][0].fault["address"], 0)
        self.assertNotEqual(
            first.cache_instruction_offset, second.cache_instruction_offset
        )
        self.assertEqual(first_address & -0x1000, second_address & -0x1000)

        normal_after = runner.run_cache(target=target, state=ordinary_state)
        self.assertEqual(normal_before.run_id, normal_after.run_id)
        self.assertEqual(normal_before.final_state, normal_after.final_state)

        state = _materialize_fault_scenario_state(
            key=key,
            recipe=replace(
                base_recipe,
                seed=first.deterministic_seed,
                family=f"fault:{first.fault_id}",
            ),
            scenario=first,
        )
        mutations = (
            replace(first, guest_pc=first.guest_pc + 4),
            replace(first, denial_mode="deny_write_at_target_page"),
            replace(first, adjust_offset=first.adjust_offset + 4),
            replace(
                first,
                restart_sequence_length=first.restart_sequence_length + 1,
            ),
        )
        for mutation in mutations:
            with self.subTest(mutation=mutation):
                with self.assertRaisesRegex(
                    MprojCacheError, "MPROJ_FAULT_SCENARIO_IDENTITY"
                ):
                    runner.run_cache(
                        target=target,
                        state=state,
                        fault_scenario=mutation,
                    )

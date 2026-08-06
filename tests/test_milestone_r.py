from __future__ import annotations

import hashlib
import platform
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from armport.io import sha256_file, stable_digest
from armport.extract import scan_elf
from armport.mproj_bridge import (
    MprojBindingProfile,
    MprojCache,
    MprojCacheError,
    MprojFragment,
    MprojFuture,
    parse_mproj_cache,
    run_mproj_pretranslator,
)
from armport.mproj_bindings import (
    MprojVectorView,
    binding_decoder_manifest,
    collect_mproj_binding_offset_evidence,
    decode_all_mproj_binding_profiles,
    decode_mproj_binding_profile,
)
from armport.mproj_campaign import (
    MprojGeneratedStateRecipe,
    generate_mproj_state_recipes,
    mproj_state_recipe_from_record,
    materialize_mproj_generated_state,
    merge_mproj_differential_campaigns,
    run_mproj_differential_campaign,
)
from armport.mproj_dispatcher import (
    MprojDispatchError,
    MprojDispatchKey,
    MprojDispatcher,
    MprojExecutionKind,
    MprojFallbackTarget,
    MprojIsaState,
)
from armport.mproj_differential import (
    MprojDifferentialArchitecture,
    MprojDifferentialHarness,
    MprojDifferentialObservation,
    boundary_state_from_record,
    minimize_mproj_differential_failure,
    observation_from_emulator_run,
)
from armport.mproj_emulator import (
    GUEST_DATA_BASE,
    GUEST_REGION_SIZE,
    GUEST_STACK_BASE,
    MprojConcreteMemoryRegion,
    MprojConcreteState,
    MprojUnicornBoundaryRunner,
)
from armport.mproj_fragment_ir import (
    build_mproj_fragment_graph,
    measure_mproj_source_coverage,
)
from armport.mproj_fault_metadata import (
    analyze_mproj_fault_metadata,
    decode_mproj_metadata_stream,
)
from armport.mproj_static_closure import analyze_mproj_static_closure
from armport.mproj_runtime import (
    ORACLE_STDOUT,
    establish_mproj_runtime_baseline,
    read_cache_name,
    write_mproj_runtime_oracle,
)
from armport.mproj_runtime_state import (
    MprojBoundaryState,
    MprojExitReason,
    MprojGuestStack,
    MprojMemoryRegionState,
    MprojRuntimeStateContract,
    MprojThreadState,
)
from .helpers import write_arm_elf
from .test_milestone_k import _write_portable_cache


PROJECT_ROOT = Path(__file__).resolve().parents[1]
RUNTIME = PROJECT_ROOT / "mproj/integration-package/linux/files/mproj_translator"
PRETRANSLATOR = (
    PROJECT_ROOT / "mproj/integration-package/linux/files/mproj_pretranslator"
)
CACHE_NAME = PROJECT_ROOT / "cachename.txt"
REAL_CACHES = (
    PROJECT_ROOT
    / "armport-workspace/runs/milestone-t-mproj-state-20260809/libfmodex.so/mproj-cache/libfmodex.so.mproj",
    PROJECT_ROOT
    / "armport-workspace/runs/milestone-t-mproj-state-20260809/libMBExpMobile.so/mproj-cache/libMBExpMobile.so.mproj",
)
REAL_SOURCES = (
    PROJECT_ROOT
    / "armport-workspace/runs/milestone-t-apk-20260801/source-libraries/armeabi-v7a/libfmodex.so",
    PROJECT_ROOT
    / "armport-workspace/runs/milestone-t-apk-20260801/source-libraries/armeabi-v7a/libMBExpMobile.so",
)
_VECTOR_PATTERNS_FOR_TEST = {
    "zero",
    "signed_zero",
    "infinity",
    "nan",
    "denormal",
    "lane",
    "random",
}


def _cache() -> MprojCache:
    fragments = (
        MprojFragment(0x1000, 0, 1, 0, 0, code=b"\x00" * 4),
        MprojFragment(0x1001, 1, 1, 1, 0, code=b"\x01" * 4),
    )
    return MprojCache(
        path=Path("fixture.cache"),
        sha256="a" * 64,
        size=8,
        signature_version=3,
        source_inode=0,
        source_device=0,
        source_mtime_seconds=0,
        source_mtime_nanoseconds=0,
        source_size=0,
        source_mapping_base=0,
        source_mapping_size=0,
        recorded_source_path="fixture",
        fragment_hash_slots=(0, 1),
        fragments=fragments,
        futures=(MprojFuture(0x2000, 0, 2),),
        binding_profiles=(
            MprojBindingProfile(b"\x00" * 48),
            MprojBindingProfile(b"\x01" * 48),
        ),
        metadata_size=0,
        code_offset=0,
        code_size=8,
        code_image_size=12,
        code=b"\x00" * 8,
        code_image=b"\x00" * 12,
        source_signature_kind="filesystem_identity",
        source_signature_offset=0,
        source_signature_size=0,
        source_crc32=None,
        source_build_id="",
        producer_build_id="b" * 40,
    )


class MilestoneRTests(unittest.TestCase):
    @staticmethod
    def _boundary_state(*, r0: int = 0) -> MprojBoundaryState:
        key = MprojDispatchKey(0x1000, MprojIsaState.ARM, 0)
        registers = [0] * 15
        registers[0] = r0
        registers[13] = 0x8000
        return MprojBoundaryState(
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

    @staticmethod
    def _concrete_state(
        key: MprojDispatchKey, *, r0: int, guest_lr: int
    ) -> MprojConcreteState:
        vector_image = bytes(256)
        memory = (
            MprojConcreteMemoryRegion(
                "guest_data", GUEST_DATA_BASE, bytes(0x1000)
            ),
            MprojConcreteMemoryRegion(
                "guest_stack", GUEST_STACK_BASE, bytes(GUEST_REGION_SIZE)
            ),
        )
        registers = [0] * 15
        registers[0] = r0
        registers[13] = GUEST_STACK_BASE + GUEST_REGION_SIZE // 2
        registers[14] = guest_lr
        boundary = MprojBoundaryState(
            key=key,
            gpr_r0_r14=tuple(registers),
            cpsr=0x10 | (1 << 5 if key.isa_state is MprojIsaState.THUMB else 0),
            fpscr=0,
            vector_registers_sha256=hashlib.sha256(vector_image).hexdigest(),
            guest_stack=MprojGuestStack(
                registers[13],
                GUEST_STACK_BASE,
                GUEST_STACK_BASE + GUEST_REGION_SIZE,
            ),
            ras=(),
            memory=tuple(item.state_record() for item in memory),
            thread=MprojThreadState("unicorn-test", 0, 0, 0),
        )
        return MprojConcreteState(boundary, vector_image, memory)

    def test_dispatch_key_keeps_pc_state_and_binding_independent(self) -> None:
        dispatcher = MprojDispatcher(
            cache=_cache(), source_sha256="b" * 64, runtime_sha256="c" * 64
        )
        arm = MprojDispatchKey(0x1000, MprojIsaState.ARM, 0)
        thumb = MprojDispatchKey(0x1000, MprojIsaState.THUMB, 1)

        self.assertEqual(dispatcher.require(arm).fragment_index, 0)
        self.assertEqual(dispatcher.require(thumb).fragment_index, 1)
        self.assertIsNone(
            dispatcher.lookup(MprojDispatchKey(0x1000, MprojIsaState.ARM, 1))
        )
        with self.assertRaisesRegex(MprojDispatchError, "misaligned"):
            MprojDispatchKey(0x1002, MprojIsaState.ARM, 0)

    def test_binding_profile_materializes_and_captures_dirty_vector_views(self) -> None:
        raw = bytearray(48)
        raw[3] = 0xA5  # dirty guest S5 in host V3
        raw[7] = 0x42  # clean guest D2 in host V7
        raw[9] = 0xE4  # dirty guest Q4 in host V9
        raw[32:36] = (1).to_bytes(4, "little")
        profile = decode_mproj_binding_profile(
            MprojBindingProfile(bytes(raw)), index=4
        )
        image = bytes(range(256))

        host = profile.materialize_vectors(image)

        self.assertEqual(
            [(item.guest_view, item.guest_index, item.dirty) for item in profile.vector_bindings],
            [
                (MprojVectorView.S, 5, True),
                (MprojVectorView.D, 2, False),
                (MprojVectorView.Q, 4, True),
            ],
        )
        self.assertEqual(host[3], int.from_bytes(image[20:24], "little"))
        self.assertEqual(host[7], int.from_bytes(image[16:24], "little"))
        self.assertEqual(host[9], int.from_bytes(image[64:80], "little"))
        changed = list(host)
        changed[3] = 0xAABBCCDD
        changed[7] = 0
        changed[9] = int.from_bytes(b"Q" * 16, "little")
        captured = profile.capture_vectors(image, changed)
        self.assertEqual(captured[20:24], bytes.fromhex("ddccbbaa"))
        self.assertEqual(captured[16:20], image[16:20])
        self.assertEqual(captured[64:80], b"Q" * 16)

    def test_real_binding_corpora_decode_round_trip_and_match_spill_offsets(self) -> None:
        if not all(path.is_file() for path in REAL_CACHES):
            self.skipTest("retained FMOD and MBExp Mproj caches are unavailable")
        observed_views: set[MprojVectorView] = set()
        observed_mnemonics: set[str] = set()
        evidence_count = 0
        for cache_path in REAL_CACHES:
            cache = parse_mproj_cache(cache_path)
            profiles = decode_all_mproj_binding_profiles(cache.binding_profiles)
            manifest = binding_decoder_manifest(profiles)
            raw_hashes = [
                hashlib.sha256(profile.raw).hexdigest()
                for profile in cache.binding_profiles
            ]

            self.assertEqual(len(profiles), len(cache.binding_profiles))
            self.assertEqual(
                manifest["ordered_raw_profile_sha256s_digest"],
                stable_digest(raw_hashes),
            )
            for profile, raw_hash in zip(profiles, raw_hashes):
                self.assertEqual(profile.raw_sha256, raw_hash)
                written: list[tuple[int, int]] = []
                for binding in profile.vector_bindings:
                    observed_views.add(binding.guest_view)
                    if not binding.dirty:
                        continue
                    interval = (
                        binding.guest_byte_offset,
                        binding.guest_byte_offset + binding.byte_size,
                    )
                    self.assertTrue(
                        all(
                            interval[1] <= left or right <= interval[0]
                            for left, right in written
                        )
                    )
                    written.append(interval)
                image = bytes(
                    ((position * 131 + profile.index * 17) & 0xFF)
                    for position in range(256)
                )
                self.assertEqual(
                    profile.capture_vectors(
                        image, profile.materialize_vectors(image)
                    ),
                    image,
                )

            evidence = collect_mproj_binding_offset_evidence(cache)
            evidence_count += len(evidence)
            observed_mnemonics.update(item.mnemonic for item in evidence)
            for item in evidence:
                self.assertEqual(item.observed_byte_offset, item.expected_byte_offset)
                self.assertEqual(
                    item.expected_byte_offset,
                    item.guest_index * item.byte_size,
                )

        self.assertEqual(observed_views, set(MprojVectorView))
        self.assertGreater(evidence_count, 10_000)
        self.assertGreaterEqual(len(observed_mnemonics), 3)

    def test_fault_metadata_decoder_and_real_owner_stream_accounting(self) -> None:
        events = decode_mproj_metadata_stream(
            bytes.fromhex("c58280c1878c488100"),
            initial_cache_instruction_offset=92,
            initial_guest_pc=0x11A30,
            initial_state_code=1,
            initial_state_aux=0,
            initial_return_state=bytes(34),
        )
        self.assertEqual(
            [(item.kind, item.cache_instruction_offset, item.guest_pc) for item in events],
            [
                ("fault_point", 100, 0x11A30),
                ("fault_point", 128, 0x11A3C),
                ("restart_sequence", 132, 0x11A3C),
            ],
        )
        self.assertEqual(events[-1].restart_sequence_length, 32)
        with self.assertRaisesRegex(MprojCacheError, "terminator|TRAILING"):
            decode_mproj_metadata_stream(
                b"\0\0",
                initial_cache_instruction_offset=0,
                initial_guest_pc=0,
                initial_state_code=0,
                initial_state_aux=0,
                initial_return_state=bytes(34),
            )

        if not all(path.is_file() for path in (*REAL_CACHES, *REAL_SOURCES)):
            self.skipTest("retained FMOD and MBExp Mproj corpora are unavailable")
        expected = ((16_782, 9_105, 64_960), (48_358, 18_220, 233_101))
        for source, cache_path, counts in zip(REAL_SOURCES, REAL_CACHES, expected):
            evidence = analyze_mproj_fault_metadata(
                cache=parse_mproj_cache(cache_path), source_path=source
            )
            self.assertEqual(len(evidence.records), counts[0])
            self.assertEqual(evidence.report["metadata_owner_streams"], counts[1])
            self.assertEqual(evidence.report["event_counts"]["fault_point"], counts[2])
            self.assertTrue(evidence.report["all_active_fragments_accounted"])
            self.assertTrue(
                evidence.report["policy"][
                    "guest_pcs_are_executable_source_addresses"
                ]
            )

    def test_future_prefers_exact_cached_fragment(self) -> None:
        dispatcher = MprojDispatcher(
            cache=_cache(), source_sha256="b" * 64, runtime_sha256="c" * 64
        )
        future = MprojDispatchKey(0x2000, MprojIsaState.ARM, 0)
        target = MprojDispatchKey(0x1000, MprojIsaState.THUMB, 1)

        result = dispatcher.resolve_future(future_key=future, target_key=target)

        self.assertEqual(result.resolution_path, "existing_cached_fragment")
        self.assertEqual(result.target.fragment_index, 1)
        self.assertFalse(result.target.as_record()["contains_native_address"])

    def test_future_fallback_is_identity_bound_and_cached(self) -> None:
        dispatcher = MprojDispatcher(
            cache=_cache(), source_sha256="b" * 64, runtime_sha256="c" * 64
        )
        future = MprojDispatchKey(0x2000, MprojIsaState.ARM, 0)
        target = MprojDispatchKey(0x3000, MprojIsaState.ARM, 0)
        calls = 0

        def fallback(request):
            nonlocal calls
            calls += 1
            return MprojFallbackTarget(
                request_id=request.request_id,
                key=request.target_key,
                execution_kind=MprojExecutionKind.EMULATOR,
                artifact_sha256="d" * 64,
                code_offset=4,
                code_size=8,
                code_sha256="e" * 64,
                evidence_tier="E1",
                validation_id="f" * 64,
            )

        first = dispatcher.resolve_future(
            future_key=future, target_key=target, fallback=fallback
        )
        second = dispatcher.resolve_future(
            future_key=future, target_key=target, fallback=fallback
        )

        self.assertEqual(calls, 1)
        self.assertEqual(first.resolution_path, "emulator_fallback")
        self.assertEqual(second.resolution_path, "dynamic_identity_cache")
        self.assertTrue(second.dynamic_cache_hit)
        self.assertEqual(dispatcher.manifest()["dynamic_targets"], 1)

    def test_future_rejects_unbound_fallback_result(self) -> None:
        dispatcher = MprojDispatcher(
            cache=_cache(), source_sha256="b" * 64, runtime_sha256="c" * 64
        )
        future = MprojDispatchKey(0x2000, MprojIsaState.ARM, 0)
        target = MprojDispatchKey(0x3000, MprojIsaState.ARM, 0)

        def fallback(request):
            return MprojFallbackTarget(
                request_id="0" * 64,
                key=request.target_key,
                execution_kind=MprojExecutionKind.TRANSLATOR,
                artifact_sha256="d" * 64,
                code_offset=0,
                code_size=4,
                code_sha256="e" * 64,
                evidence_tier="E2",
                validation_id="f" * 64,
            )

        with self.assertRaisesRegex(MprojDispatchError, "not bound"):
            dispatcher.resolve_future(
                future_key=future, target_key=target, fallback=fallback
            )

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
        state = self._boundary_state()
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
                exit_state=exit_state,
                trace_sha256="4" * 64,
            )

        source = observation(MprojDifferentialArchitecture.ARM32_SOURCE, state)
        matched = observation(MprojDifferentialArchitecture.AARCH64_CACHE, state)
        mutated = observation(
            MprojDifferentialArchitecture.AARCH64_CACHE,
            self._boundary_state(r0=1),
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
                state = self._concrete_state(
                    key,
                    r0=int(scenario["r0"]),
                    guest_lr=int(scenario["guest_lr"]),
                )
                target = runner.dispatcher.require(key)
                source_run = runner.run_arm(target=target, state=state)
                cache_run = runner.run_cache(target=target, state=state)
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

    def test_generated_campaign_requires_both_paths_and_replays_deterministically(
        self,
    ) -> None:
        source_code = bytes.fromhex("000050e3010080121eff2fe1")
        cache_code = bytes.fromhex("1f0000714000005400040011c0035fd6")
        recipes = (
            MprojGeneratedStateRecipe(
                0,
                101,
                "test:zero",
                "zero",
                "none",
                0,
                0,
                "lane",
                "incrementing",
            ),
            MprojGeneratedStateRecipe(
                1,
                202,
                "test:one",
                "one",
                "none",
                0,
                0,
                "lane",
                "incrementing",
            ),
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "conditional.o"
            cache_path = root / "conditional.mproj"
            write_arm_elf(source, text=source_code)
            _write_portable_cache(cache_path, source, native_code=cache_code)
            parsed = parse_mproj_cache(cache_path)
            raw_profile = bytearray(48)
            raw_profile[32:36] = (1).to_bytes(4, "little")
            fragment = replace(parsed.fragments[0], code=cache_code)
            cache = replace(
                parsed,
                fragments=(fragment,),
                binding_profiles=(MprojBindingProfile(bytes(raw_profile)),),
                code_size=4 + len(cache_code),
                code_image_size=4 + len(cache_code),
                code=bytes(4) + cache_code,
                code_image=bytes(4) + cache_code,
            )
            graph = build_mproj_fragment_graph(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
                baseline_id="d" * 64,
            )
            closure = analyze_mproj_static_closure(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
                graph_report=graph.report,
                graph_records=(item.as_record() for item in graph.records),
            )
            runner = MprojUnicornBoundaryRunner(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
            )

            first = run_mproj_differential_campaign(
                runner=runner,
                static_closure_report=closure.report,
                static_closure_records=(
                    item.as_record() for item in closure.decisions
                ),
                master_seed=77,
                recipes=recipes,
            )
            second = run_mproj_differential_campaign(
                runner=runner,
                static_closure_report=closure.report,
                static_closure_records=(
                    item.as_record() for item in closure.decisions
                ),
                master_seed=77,
                recipes=recipes,
            )
            incomplete = run_mproj_differential_campaign(
                runner=runner,
                static_closure_report=closure.report,
                static_closure_records=(
                    item.as_record() for item in closure.decisions
                ),
                master_seed=77,
                recipes=recipes[:1],
            )
            merged = merge_mproj_differential_campaigns(
                ((first.report, first.promotions),)
            )
            packets, rejected = scan_elf(source)
            coverage, _ = measure_mproj_source_coverage(
                cache=cache,
                source_path=source,
                graph_report=graph.report,
                graph_records=(item.as_record() for item in graph.records),
                packets=packets,
                static_closure_report=closure.report,
                static_closure_records=(
                    item.as_record() for item in closure.decisions
                ),
                e3_campaign_report=merged.report,
                e3_promotion_records=merged.promotions,
            )
            stale_body = {
                **{
                    key: value
                    for key, value in first.report.items()
                    if key != "report_id"
                },
                "backend_id": "e" * 64,
            }
            stale_report = {
                **stale_body,
                "report_id": stable_digest(stale_body),
            }
            with self.assertRaisesRegex(MprojCacheError, "campaign|stale"):
                measure_mproj_source_coverage(
                    cache=cache,
                    source_path=source,
                    graph_report=graph.report,
                    graph_records=(item.as_record() for item in graph.records),
                    packets=packets,
                    static_closure_report=closure.report,
                    static_closure_records=(
                        item.as_record() for item in closure.decisions
                    ),
                    e3_campaign_report=stale_report,
                    e3_promotion_records=first.promotions,
                )

        promotion = first.promotions[0]
        self.assertTrue(promotion["promoted"])
        self.assertEqual(len(promotion["required_outcome_ids"]), 2)
        self.assertEqual(
            promotion["required_outcome_ids"], promotion["visited_outcome_ids"]
        )
        self.assertTrue(promotion["mutation_proof"]["all_mutations_detected"])
        self.assertEqual(rejected, [])
        self.assertEqual(
            coverage["certainty_cumulative"]["E3_or_stronger_instructions"],
            coverage["denominator"]["instructions"],
        )
        self.assertEqual(
            coverage["exact_instruction_status"]["E3"],
            coverage["denominator"]["instructions"],
        )
        self.assertFalse(incomplete.promotions[0]["promoted"])
        self.assertEqual(
            incomplete.promotions[0]["reason_code"],
            "MPROJ_E3_REQUIRED_PATH_OUTCOME_UNVISITED",
        )
        self.assertEqual(first.report, second.report)
        self.assertEqual(first.cases, second.cases)
        self.assertEqual(first.observations, second.observations)
        self.assertEqual(first.results, second.results)
        self.assertEqual(merged.report["shard_campaigns"], 1)
        self.assertEqual(merged.report["e3_fragment_records"], 1)
        with self.assertRaisesRegex(MprojCacheError, "duplicate"):
            merge_mproj_differential_campaigns(
                (
                    (first.report, first.promotions),
                    (first.report, first.promotions),
                )
            )
        self.assertEqual(
            mproj_state_recipe_from_record(recipes[0].as_record()), recipes[0]
        )
        stale = {**recipes[0].as_record(), "seed": 303}
        with self.assertRaisesRegex(MprojCacheError, "stale"):
            mproj_state_recipe_from_record(stale)
        generated = generate_mproj_state_recipes(9)
        self.assertEqual({item.nzcv for item in generated}, set(range(16)))
        self.assertTrue(
            _VECTOR_PATTERNS_FOR_TEST
            <= {item.vector_pattern for item in generated}
        )

    def test_unicorn_cross_fragment_alternate_binding_and_typed_exits(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "cross.o"
            cache_path = root / "cross.mproj"
            write_arm_elf(source)
            _write_portable_cache(cache_path, source)
            parsed = parse_mproj_cache(cache_path)
            raw = bytearray(48)
            raw[32:36] = (1).to_bytes(4, "little")
            profiles = (
                MprojBindingProfile(bytes(raw)),
                MprojBindingProfile(bytes(raw)),
            )
            add_and_branch = bytes.fromhex("0004001101000014")
            native_return = bytes.fromhex("c0035fd6")
            first_fragment = replace(
                parsed.fragments[0],
                bindings_index=0,
                code_offset_instructions=1,
                code=add_and_branch,
            )
            second_fragment = replace(
                parsed.fragments[0],
                guest_id=4,
                bindings_index=1,
                prefix_len_instructions=0,
                code_offset_instructions=3,
                code=native_return,
            )
            image = bytes(4) + add_and_branch + native_return
            cache = replace(
                parsed,
                fragment_hash_slots=(0, 1),
                fragments=(first_fragment, second_fragment),
                futures=(),
                binding_profiles=profiles,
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
            key = MprojDispatchKey(0, MprojIsaState.ARM, 0)
            state = self._concrete_state(key, r0=41, guest_lr=0x2000)
            target = runner.dispatcher.require(key)
            cache_run = runner.run_cache(target=target, state=state)
            source_run = runner.run_arm(
                target=target,
                state=state,
                stop_guest_pcs=frozenset({4}),
                exit_bindings_index=1,
            )
            same_pc_source_run = runner.run_arm(
                target=target,
                state=state,
                stop_guest_pcs=frozenset({0}),
                exit_bindings_index=1,
            )

            future_cache = replace(
                cache,
                fragment_hash_slots=(0,),
                fragments=(first_fragment,),
                futures=(MprojFuture(4, 1, 3),),
            )
            future_runner = MprojUnicornBoundaryRunner(
                cache=future_cache,
                source_path=source,
                runtime_sha256="c" * 64,
            )
            future_run = future_runner.run_cache(
                target=future_runner.dispatcher.require(key), state=state
            )
            future_manifest = future_runner.future_resolver_manifest()
            future_key = MprojDispatchKey(4, MprojIsaState.ARM, 1)
            fallback_target = future_runner.source_fallback_target(future_key)
            fallback_state = self._concrete_state(
                future_key, r0=7, guest_lr=0x2000
            )
            fallback_run = future_runner.run_arm(
                target=fallback_target, state=fallback_state
            )
            future_graph = build_mproj_fragment_graph(
                cache=future_cache,
                source_path=source,
                runtime_sha256="c" * 64,
                baseline_id="d" * 64,
            )
            future_closure = analyze_mproj_static_closure(
                cache=future_cache,
                source_path=source,
                runtime_sha256="c" * 64,
                graph_report=future_graph.report,
                graph_records=(
                    item.as_record() for item in future_graph.records
                ),
                future_resolver_manifest=future_manifest,
            )

            runtime_branch = bytes.fromhex("ffffff17")
            runtime_image = bytes(4) + runtime_branch
            runtime_cache = replace(
                parsed,
                fragments=(replace(first_fragment, code=runtime_branch),),
                fragment_hash_slots=(0,),
                futures=(),
                binding_profiles=(profiles[0],),
                code_size=len(runtime_image),
                code_image_size=len(runtime_image),
                code=runtime_image,
                code_image=runtime_image,
            )
            runtime_runner = MprojUnicornBoundaryRunner(
                cache=runtime_cache,
                source_path=source,
                runtime_sha256="c" * 64,
            )
            runtime_run = runtime_runner.run_cache(
                target=runtime_runner.dispatcher.require(key), state=state
            )

        self.assertEqual(cache_run.exit_reason, MprojExitReason.FRAGMENT_EXIT)
        self.assertEqual(cache_run.next_key, MprojDispatchKey(4, MprojIsaState.ARM, 1))
        self.assertEqual(cache_run.final_state.boundary, source_run.final_state.boundary)
        self.assertEqual(cache_run.final_state.boundary.gpr_r0_r14[0], 42)
        self.assertEqual(same_pc_source_run.instruction_count, 0)
        self.assertEqual(
            same_pc_source_run.next_key,
            MprojDispatchKey(0, MprojIsaState.ARM, 1),
        )
        self.assertEqual(
            same_pc_source_run.exit_reason,
            MprojExitReason.FRAGMENT_EXIT,
        )
        self.assertEqual(future_run.exit_reason, MprojExitReason.FUTURE)
        self.assertEqual(future_run.typed_exit["future_index"], 0)
        self.assertEqual(future_manifest["resolved_future_indices"], [0])
        self.assertEqual(future_manifest["rejected_futures"], [])
        self.assertEqual(fallback_target.execution_kind, MprojExecutionKind.EMULATOR)
        self.assertEqual(fallback_run.exit_reason, MprojExitReason.RETURN)
        self.assertEqual(future_closure.report["e2_records"], 2)
        self.assertEqual(runtime_run.exit_reason, MprojExitReason.RUNTIME_HELPER)
        self.assertEqual(runtime_run.typed_exit["kind"], "hash_bound_runtime_boundary")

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
            base = self._concrete_state(key, r0=0, guest_lr=0x2000)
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

    def test_real_unicorn_vfp_and_metadata_pc_anchor_materialization(self) -> None:
        if not all(path.is_file() for path in (*REAL_CACHES, *REAL_SOURCES, RUNTIME)):
            self.skipTest("retained Mproj runtime and corpora are unavailable")
        recipe = generate_mproj_state_recipes(0x4D414E474F)[0]
        scenarios = (
            # The FMOD fragment starts at an internal loop entry.  Its first
            # call materializes guest LR from w28; persistent return-target
            # metadata proves that the required entry anchor is 0x78800.
            (0, 5_839, 0x78800),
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

    def test_fragment_ir_accounts_for_fragments_futures_and_backend_gaps(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / "source.o"
            write_arm_elf(source)
            source_stat = source.stat()
            cache = replace(
                _cache(),
                source_size=source_stat.st_size,
                source_inode=source_stat.st_ino,
                source_device=source_stat.st_dev,
                source_mtime_seconds=source_stat.st_mtime_ns // 1_000_000_000,
                source_mtime_nanoseconds=source_stat.st_mtime_ns % 1_000_000_000,
                fragments=(
                    MprojFragment(
                        0x1000,
                        0,
                        1,
                        0,
                        0,
                        code=bytes.fromhex("c0035fd6"),
                    ),
                    MprojFragment(0x1001, 1, 1, 1, 0, code=b"\xff" * 4),
                ),
            )
            graph = build_mproj_fragment_graph(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
                baseline_id="d" * 64,
            )

        self.assertEqual(len(graph.records), 3)
        self.assertTrue(graph.report["all_records_accounted"])
        self.assertEqual(graph.report["tier_counts"], {"E0": 1, "E1": 2})
        self.assertIn("MPROJ_A64_DECODE_INCOMPLETE", graph.report["backend_defect_counts"])
        self.assertTrue(
            graph.report["coverage"]["attribution_alone_does_not_count"]
        )
        self.assertTrue(
            all(
                item.body["frequency"]["graph_fan_in"] is not None
                for item in graph.records
            )
        )

    def test_fragment_ir_coverage_counts_only_executable_evidence(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source.o"
            cache_path = root / "source.mproj"
            write_arm_elf(source)
            _write_portable_cache(cache_path, source)
            cache = parse_mproj_cache(cache_path)
            packets, rejected = scan_elf(source)
            graph = build_mproj_fragment_graph(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
                baseline_id="d" * 64,
            )

            report, frequencies = measure_mproj_source_coverage(
                cache=cache,
                source_path=source,
                graph_report=graph.report,
                graph_records=(item.as_record() for item in graph.records),
                packets=packets,
            )

        self.assertEqual(rejected, [])
        self.assertEqual(report["denominator"]["instructions"], 2)
        self.assertEqual(report["executable"]["instructions"], 2)
        self.assertEqual(report["status"], "target_met_at_e1")
        self.assertTrue(report["target"]["met_at_e1"])
        self.assertTrue(report["accounting_complete"])
        self.assertEqual(len(frequencies), 1)
        self.assertEqual(frequencies[0]["static_source_instruction_mass"], 2)

    def test_static_closure_promotes_unique_overlapping_source_mass(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source.o"
            cache_path = root / "source.mproj"
            write_arm_elf(source)
            _write_portable_cache(cache_path, source)
            base_cache = parse_mproj_cache(cache_path)
            raw_profile = bytearray(48)
            raw_profile[32:36] = (1).to_bytes(4, "little")
            cache = replace(
                base_cache,
                fragment_hash_slots=(0, 1),
                fragments=(
                    MprojFragment(
                        base_cache.fragments[0].guest_id,
                        0,
                        0,
                        0,
                        0,
                        code=bytes.fromhex("c0035fd6"),
                    ),
                    MprojFragment(
                        base_cache.fragments[0].guest_id,
                        1,
                        0,
                        1,
                        0,
                        code=b"\xff" * 4,
                    ),
                ),
                futures=(),
                binding_profiles=(
                    MprojBindingProfile(bytes(raw_profile)),
                    MprojBindingProfile(bytes(raw_profile)),
                ),
                code_size=8,
                code_image_size=8,
                code=bytes.fromhex("c0035fd6") + b"\xff" * 4,
                code_image=bytes.fromhex("c0035fd6") + b"\xff" * 4,
            )
            graph = build_mproj_fragment_graph(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
                baseline_id="d" * 64,
            )
            closure = analyze_mproj_static_closure(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
                graph_report=graph.report,
                graph_records=(item.as_record() for item in graph.records),
            )
            packets, rejected = scan_elf(source)
            report, _ = measure_mproj_source_coverage(
                cache=cache,
                source_path=source,
                graph_report=graph.report,
                graph_records=(item.as_record() for item in graph.records),
                packets=packets,
                static_closure_report=closure.report,
                static_closure_records=(
                    item.as_record() for item in closure.decisions
                ),
            )
            stale = {**graph.report, "runtime_sha256": "e" * 64}
            with self.assertRaisesRegex(MprojCacheError, "identity|stale"):
                analyze_mproj_static_closure(
                    cache=cache,
                    source_path=source,
                    runtime_sha256="c" * 64,
                    graph_report=stale,
                    graph_records=(
                        item.as_record() for item in graph.records
                    ),
                )

        self.assertEqual(rejected, [])
        self.assertEqual(closure.report["e2_records"], 1)
        self.assertEqual(report["denominator"]["instructions"], 2)
        self.assertEqual(
            report["certainty_cumulative"]["E2_or_stronger_instructions"], 2
        )
        self.assertEqual(report["exact_instruction_status"]["E2"], 2)

    def test_static_closure_uses_reachable_code_and_corrected_a64_access(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source.o"
            cache_path = root / "source.mproj"
            write_arm_elf(source)
            _write_portable_cache(cache_path, source)
            parsed = parse_mproj_cache(cache_path)
            # FMOV (immediate) writes S23; RET ends the reachable CFG.  The
            # trailing LDR is valid A64 data but must not create a fault need.
            raw_profile = bytearray(48)
            raw_profile[32:36] = (1).to_bytes(4, "little")
            native = bytes.fromhex("17102e1ec0035fd6000040f9")
            fragment = replace(parsed.fragments[0], code=native)
            cache = replace(
                parsed,
                fragments=(fragment,),
                binding_profiles=(MprojBindingProfile(bytes(raw_profile)),),
                code_size=4 + len(native),
                code_image_size=4 + len(native),
                code=bytes(4) + native,
                code_image=bytes(4) + native,
            )
            graph = build_mproj_fragment_graph(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
                baseline_id="d" * 64,
            )
            closure = analyze_mproj_static_closure(
                cache=cache,
                source_path=source,
                runtime_sha256="c" * 64,
                graph_report=graph.report,
                graph_records=(item.as_record() for item in graph.records),
            )

        decision = closure.decisions[0]
        self.assertTrue(decision.promoted)
        self.assertEqual(decision.blockers, ())
        self.assertEqual(decision.dependencies["decode"]["instruction_count"], 3)
        self.assertEqual(
            decision.dependencies["decode"]["reachable_instruction_count"], 2
        )
        self.assertFalse(decision.dependencies["fault_metadata"]["faultable"])

    def test_pinned_runtime_loads_matching_cache_and_runs_oracle(self) -> None:
        if (
            platform.machine().lower() not in {"aarch64", "arm64"}
            or not RUNTIME.is_file()
            or not PRETRANSLATOR.is_file()
        ):
            self.skipTest("pinned ARM64 Mproj runtime is unavailable")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "oracle"
            write_mproj_runtime_oracle(source)
            cache = Path(f"{source}{read_cache_name(CACHE_NAME)}")
            producer = run_mproj_pretranslator(
                binary=PRETRANSLATOR, source_path=source, output_path=cache
            )
            report_path = root / "baseline.json"
            report = establish_mproj_runtime_baseline(
                runtime_binary=RUNTIME,
                source_path=source,
                cache_path=cache,
                cache_name_path=CACHE_NAME,
                expected_stdout=ORACLE_STDOUT,
                producer_execution=producer,
                output_path=report_path,
            )

        self.assertEqual(report["status"], "passed")
        self.assertTrue(report["cache"]["loaded_by_runtime"])
        self.assertTrue(report["scenario"]["behavior_matched"])
        self.assertTrue(report["claims"]["functional_cache_baseline"])
        self.assertEqual(report["runtime"]["sha256"], sha256_file(RUNTIME))
        self.assertEqual(len(report["baseline_id"]), 64)
        self.assertEqual(
            report["scenario"]["expected_stdout_sha256"],
            hashlib.sha256(ORACLE_STDOUT).hexdigest(),
        )


if __name__ == "__main__":
    unittest.main()

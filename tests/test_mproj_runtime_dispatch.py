from __future__ import annotations

import hashlib
import platform
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path

from armport.io import sha256_file, stable_digest
from armport.mproj_bindings import (
    MprojVectorView,
    binding_decoder_manifest,
    collect_mproj_binding_offset_evidence,
    decode_all_mproj_binding_profiles,
    decode_mproj_binding_profile,
)
from armport.mproj_bridge import (
    MprojBindingProfile,
    MprojCacheError,
    MprojFuture,
    parse_mproj_cache,
    run_mproj_pretranslator,
)
from armport.mproj_campaign import run_mproj_verification_unit_case
from armport.mproj_differential import MprojDifferentialHarness, observation_from_emulator_run
from armport.mproj_dispatcher import (
    MprojDispatchError,
    MprojDispatchKey,
    MprojDispatcher,
    MprojExecutionKind,
    MprojFallbackTarget,
    MprojIsaState,
)
from armport.mproj_emulator import MprojUnicornBoundaryRunner
from armport.mproj_exit_automaton import MprojPairedExitAutomaton
from armport.mproj_fragment_ir import build_mproj_fragment_graph
from armport.mproj_runtime import (
    ORACLE_STDOUT,
    establish_mproj_runtime_baseline,
    read_cache_name,
    write_mproj_runtime_oracle,
)
from armport.mproj_runtime_state import MprojExitReason, MprojRuntimeStateContract
from armport.mproj_static_closure import analyze_mproj_static_closure
from .helpers import write_arm_elf
from .mproj_support.artifacts import (
    CACHE_NAME,
    PRETRANSLATOR,
    REAL_CACHES,
    RUNTIME,
)
from .mproj_support.cache import _cache
from .mproj_support.states import _concrete_state
from .mproj_support.units import _verification_unit
from .test_milestone_k import _write_portable_cache


class MprojRuntimeDispatchTests(unittest.TestCase):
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
            state = _concrete_state(key, r0=41, guest_lr=0x2000)
            target = runner.dispatcher.require(key)
            cache_run = runner.run_cache(target=target, state=state)
            unit = _verification_unit(
                source_pc=0,
                cache_start=first_fragment.code_offset_instructions * 4,
                exit_pc=4,
                cache_sha256=runner.cache.sha256,
                source_sha256=runner.source_sha256,
                runtime_sha256=runner.runtime_sha256,
                owner_fragment_index=0,
                exit_bindings_index=1,
                cache_size=len(first_fragment.code),
                cache_exit_offset=(
                    second_fragment.code_offset_instructions * 4
                ),
            )
            exit_automaton = MprojPairedExitAutomaton(unit)
            unit_execution = run_mproj_verification_unit_case(
                runner=runner,
                unit=unit,
                state=state,
                deterministic_seed=71,
            )
            automaton_cache_run = runner.run_cache(
                target=target,
                state=state,
                paired_exit_automaton=exit_automaton,
            )
            automaton_source_run = runner.run_arm(
                target=target,
                state=state,
                paired_exit_automaton=exit_automaton,
            )
            paired_exit_result = exit_automaton.compare(
                cache_token=exit_automaton.token_from_id(
                    automaton_cache_run.typed_exit["paired_exit_token_id"]
                ),
                source_token=exit_automaton.token_from_id(
                    automaton_source_run.typed_exit["paired_exit_token_id"]
                ),
            )
            projected_automaton_source_run = (
                runner.project_independently_paired_source_run(
                    target=target,
                    initial=state,
                    cache_run=automaton_cache_run,
                    source_run=automaton_source_run,
                    paired_exit_result=paired_exit_result,
                )
            )
            automaton_harness = MprojDifferentialHarness(
                MprojRuntimeStateContract(runner.dispatcher)
            )
            automaton_case = automaton_harness.make_case(
                target=target,
                initial_state=state.boundary,
                source_end_guest_pc=4,
                deterministic_seed=71,
                expected_exit_reasons=(MprojExitReason.FRAGMENT_EXIT,),
            )
            automaton_result = automaton_harness.compare(
                case=automaton_case,
                source=observation_from_emulator_run(
                    case=automaton_case,
                    run=projected_automaton_source_run,
                    source_sha256=runner.source_sha256,
                    cache_sha256=runner.cache.sha256,
                ),
                cache=observation_from_emulator_run(
                    case=automaton_case,
                    run=automaton_cache_run,
                    source_sha256=runner.source_sha256,
                    cache_sha256=runner.cache.sha256,
                ),
                paired_exit_result=paired_exit_result,
            )
            stale_projection_run = runner.run_arm(
                target=target,
                state=state,
                stop_guest_pcs=frozenset({4}),
                exit_bindings_index=1,
                boundary_projection=replace(
                    cache_run.boundary_projection,
                    next_key=key,
                ),
            )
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

            future_fragment_code = bytes.fromhex(
                "000400118f00805201000014"
            )
            future_image = bytes(4) + future_fragment_code + native_return
            future_cache = replace(
                cache,
                fragment_hash_slots=(0,),
                fragments=(replace(first_fragment, code=future_fragment_code),),
                futures=(MprojFuture(4, 1, 4),),
                code_size=len(future_image),
                code_image_size=len(future_image),
                code=future_image,
                code_image=future_image,
            )
            future_runner = MprojUnicornBoundaryRunner(
                cache=future_cache,
                source_path=source,
                runtime_sha256="c" * 64,
            )
            future_run = future_runner.run_cache(
                target=future_runner.dispatcher.require(key), state=state
            )
            future_requirement = {
                "edge_id": "e" * 64,
                "instruction_offset": 8,
                "target_code_offset": 16,
                "target_code_sha256": hashlib.sha256(native_return).hexdigest(),
                "target_future_index": 0,
                "target_kind": "validated_future_entry",
            }
            typed_future_run = future_runner.run_cache(
                target=future_runner.dispatcher.require(key),
                state=state,
                typed_boundary_requirements=(future_requirement,),
            )
            typed_future_source = future_runner.run_arm(
                target=future_runner.dispatcher.require(key),
                state=state,
                stop_guest_pcs=frozenset({4}),
                exit_bindings_index=1,
                typed_boundary=typed_future_run.typed_exit,
            )
            future_manifest = future_runner.future_resolver_manifest()
            future_key = MprojDispatchKey(4, MprojIsaState.ARM, 1)
            fallback_target = future_runner.source_fallback_target(future_key)
            fallback_state = _concrete_state(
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
            runtime_requirement = {
                "edge_id": "f" * 64,
                "instruction_offset": 0,
                "target_code_offset": 0,
                "target_code_sha256": hashlib.sha256(bytes(4)).hexdigest(),
                "target_kind": "validated_runtime_prefix_boundary",
            }
            typed_runtime_run = runtime_runner.run_cache(
                target=runtime_runner.dispatcher.require(key),
                state=state,
                typed_boundary_requirements=(runtime_requirement,),
            )
            with self.assertRaisesRegex(MprojCacheError, "target code differs"):
                runtime_runner.run_cache(
                    target=runtime_runner.dispatcher.require(key),
                    state=state,
                    typed_boundary_requirements=(
                        {**runtime_requirement, "target_code_sha256": "0" * 64},
                    ),
                )

            helper_branch = bytes.fromhex("01000014")
            helper_entry = bytes.fromhex("1f2003d5")
            helper_image = bytes(4) + helper_branch + helper_entry
            helper_cache = replace(
                parsed,
                fragments=(replace(first_fragment, code=helper_branch),),
                fragment_hash_slots=(0,),
                futures=(),
                binding_profiles=(profiles[0],),
                code_size=len(helper_image),
                code_image_size=len(helper_image),
                code=helper_image,
                code_image=helper_image,
            )
            helper_runner = MprojUnicornBoundaryRunner(
                cache=helper_cache,
                source_path=source,
                runtime_sha256="c" * 64,
            )
            helper_requirement = {
                "edge_id": "a" * 64,
                "instruction_offset": 0,
                "target_code_offset": 8,
                "target_code_sha256": hashlib.sha256(helper_entry).hexdigest(),
                "target_kind": "declared_cache_runtime_helper",
            }
            typed_helper_run = helper_runner.run_cache(
                target=helper_runner.dispatcher.require(key),
                state=state,
                typed_boundary_requirements=(helper_requirement,),
            )
            typed_helper_source = helper_runner.run_arm(
                target=helper_runner.dispatcher.require(key),
                state=state,
                stop_guest_pcs=frozenset({0}),
                exit_bindings_index=0,
                boundary_projection=typed_helper_run.boundary_projection,
                typed_boundary=typed_helper_run.typed_exit,
            )

        self.assertEqual(cache_run.exit_reason, MprojExitReason.FRAGMENT_EXIT)
        self.assertTrue(paired_exit_result.matched)
        self.assertTrue(automaton_result.passed)
        self.assertTrue(unit_execution.differential_result.passed)
        self.assertEqual(unit_execution.as_record()["status"], "passed")
        self.assertTrue(
            stale_projection_run.typed_exit["independent_source_projection"]
        )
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
        self.assertEqual(
            typed_future_run.typed_exit["exit_kind"],
            "validated_future_entry",
        )
        self.assertEqual(typed_future_source.exit_reason, MprojExitReason.FUTURE)
        self.assertEqual(
            typed_future_source.typed_exit["boundary_id"],
            typed_future_run.typed_exit["boundary_id"],
        )
        self.assertEqual(runtime_run.exit_reason, MprojExitReason.RUNTIME_HELPER)
        self.assertEqual(runtime_run.typed_exit["kind"], "hash_bound_runtime_boundary")
        self.assertEqual(
            typed_runtime_run.typed_exit["exit_kind"],
            "validated_runtime_prefix_boundary",
        )
        self.assertEqual(
            typed_helper_run.typed_exit["exit_kind"],
            "declared_cache_runtime_helper",
        )
        self.assertEqual(
            typed_helper_run.typed_exit["validation_kind"],
            "exact_hash_bound_helper_entry",
        )
        self.assertEqual(
            typed_helper_source.typed_exit["boundary_id"],
            typed_helper_run.typed_exit["boundary_id"],
        )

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

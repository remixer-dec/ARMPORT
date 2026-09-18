from __future__ import annotations

import json
import threading
import unittest
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from armport.execution_provider import (
    DirectRuleExecutionCaseCodec,
    DirectRuleRawObservationCodec,
    ExecutionCapabilityRequirement,
    ExecutionDisagreementReport,
    ExecutionArtifactReference,
    ExecutionJobRequest,
    ExecutionJobResult,
    ExecutionLifecycleEvent,
    ExecutionLifecycleState,
    ExecutionObservationCapability,
    ExecutionProviderCapabilities,
    ExecutionProviderError,
    ExecutionProviderPolicy,
    ExecutionProviderSelection,
    ExecutionResourceLimits,
    ExecutionSideCapability,
    analyze_execution_disagreements,
    execution_engine_manifest_bytes,
    execution_job_request_from_case,
    format_execution_disagreement,
    format_execution_provider_selection,
    freeze_execution_request_provider_bindings,
    resolve_execution_provider,
    validate_capability_match,
    validate_job_result_binding,
    validate_provider_selection_snapshot,
    transition_execution_lifecycle,
    _requirements_from_request,
)
from armport.remote_executor import (
    ConfiguredExecutionTransport,
    FakeExecutionBehavior,
    FakeExecutionTransport,
    FakeExecutionWorker,
    RemoteExecutionExecutor,
    create_execution_worker_server,
    wait_for_execution_result,
)
from armport.translation_engine import TranslationRegion
from armport.verification_boundary import (
    AbiDeclaration,
    BoundaryObservation,
    BoundaryMismatch,
    ByteRange,
    FrozenTarget,
    MappedImageRegion,
    ProjectedState,
    ProjectedStateComponent,
    RegionMapping,
    SourceImage,
    SourceInstructionRange,
    SourceRegion,
    StateComponentClass,
    StateComponentDeclaration,
    StateProjectionDeclaration,
    TargetEntry,
    TypedExit,
    ExecutionRequest,
    VerificationCaseResult,
)
from armport.rule_verification_adapter import (
    DIRECT_RULE_SOURCE_EXECUTOR_VERSION,
    DirectRuleInitialState,
    RuleAssemblerConfiguration,
    RuleVerificationBoundary,
)
from armport.rule_verification_execution import DirectRuleExecutors, DirectRuleRawObservation
from armport.io import write_json


LIMITS = ExecutionResourceLimits(
    max_artifact_bytes=1 << 20,
    max_request_bytes=1 << 20,
    max_response_bytes=1 << 20,
    max_memory_bytes=1 << 20,
    max_instructions=1000,
    max_wall_time_ms=5000,
    max_concurrency=2,
    retained_job_lifetime_s=60,
)


def _request(
    *,
    recipe: str = "case-0",
    side: str = "source",
    source_executor_identity: str = "test-source-executor",
    target_executor_identity: str = "test-target-executor",
    full_projection: bool = False,
) -> ExecutionRequest:
    source_image = SourceImage(
        "source-artifact",
        "armv7-little-endian",
        (MappedImageRegion("text", 0, b"\x1e\xff\x2f\xe1", ("read", "execute")),),
    )
    source_region = SourceRegion(
        TranslationRegion(
            "region-0", "instruction_run", ("instruction-0",), 0, 4,
            "entry-state", "exit-state", ("test-boundary",),
        ),
        (SourceInstructionRange("instruction-0", ByteRange(0, 4), 4, "arm"),),
    )
    projection_names = ("value",)
    if full_projection:
        projection_names = (
            *(f"guest_r{index}" for index in range(13)),
            "nzcv", "stack_contract", "callee_saved", "memory",
            "completed_memory_effects", "outcome",
        )
    projection = StateProjectionDeclaration(tuple(
        StateComponentDeclaration(name, StateComponentClass.ARCHITECTURAL)
        for name in projection_names
    ))
    target = FrozenTarget.create(
        source_artifact_identity="source-artifact",
        source_region_id="region-0",
        source_instruction_ids=("instruction-0",),
        backend_label="test-target",
        compatibility_labels=("aarch64", "little-endian"),
        target_bytes=b"\xc0\x03\x5f\xd6" if full_projection else b"\x00\x00\x00\x00",
        executable_ranges=(ByteRange(0, 4),),
        region_mappings=(RegionMapping("map-0", ("instruction-0",), ByteRange(0, 4)),),
        entries=(TargetEntry("entry", 0),),
        exits=(TypedExit("return", "function_return", 4),),
        abi=AbiDeclaration("AAPCS64", 16, "entry-state", "exit-state"),
        state_projection=projection,
        executor_identity=target_executor_identity,
        artifact_identity="target-artifact",
        validation_identity="target-validation",
    )
    state = DirectRuleInitialState(
        registers=tuple(range(13)),
        nzcv=0,
        stack_pointer=0x2000,
        stack_bytes=b"\x00" * (4096 if full_projection else 16),
        memory_regions=(),
        instruction_limit=100,
        recipe_label=recipe,
    )
    initial_projection = ProjectedState((
        ProjectedStateComponent("value", StateComponentClass.ARCHITECTURAL, 1),
    ))
    if full_projection:
        values = (*state.registers, state.nzcv, 0, True, (), (), ("entry", "entry"))
        initial_projection = ProjectedState(tuple(
            ProjectedStateComponent(name, StateComponentClass.ARCHITECTURAL, value)
            for name, value in zip(projection_names, values, strict=True)
        ))
    return ExecutionRequest(
        source_image=source_image,
        source_region=source_region,
        target=target,
        entry_id="entry",
        initial_state=state,
        initial_projection=initial_projection,
        runtime_bindings=(),
        source_executor_identity=source_executor_identity,
    )


def _capabilities(
    *,
    source: bool = True,
    target: bool = True,
    profile: str = "test-profile",
    source_executor: str = "test-source-executor",
    target_executor: str = "test-target-executor",
) -> ExecutionProviderCapabilities:
    observation = ExecutionObservationCapability(
        projected_components=(("value", "architectural"),),
        registers=True,
        typed_exits=True,
    )
    sides = []
    if source:
        sides.append(ExecutionSideCapability(
            "source", "armv7", "little", ("arm", "thumb"), "AAPCS32", True,
            4096, 0, 0xFFFFFFFF, observation, source_executor,
        ))
    if target:
        sides.append(ExecutionSideCapability(
            "target", "aarch64", "little", ("aarch64",), "AAPCS64", True,
            4096, 0, 0xFFFFFFFFFFFFFFFF, observation, target_executor,
        ))
    return ExecutionProviderCapabilities.create(
        provider_profile=profile,
        provider_identity=("fake-provider" if profile == "test-profile" else f"fake-provider-{profile}"),
        engine_name="fake-engine",
        engine_version="1",
        engine_build="test-build",
        runner_version="runner-1",
        operating_system="test-os",
        host_architecture="aarch64",
        sides=tuple(sides),
        limits=LIMITS,
    )


def _android_fixture_capabilities() -> ExecutionProviderCapabilities:
    names = tuple((f"guest_r{index}", "architectural") for index in range(13)) + tuple(
        (name, "architectural") for name in (
            "nzcv", "stack_contract", "callee_saved", "memory",
            "completed_memory_effects", "outcome",
        )
    )
    observation = ExecutionObservationCapability(
        projected_components=names,
        registers=True,
        integer_flags=True,
        ordered_completed_effects=True,
        typed_exits=True,
        restart_metadata=True,
    )
    source = ExecutionSideCapability(
        "source", "armv7", "little", ("arm",), "AAPCS32", True,
        4096, 0, 0xFFFFFFFF, observation, "android-arm32-source-v1",
    )
    return ExecutionProviderCapabilities.create(
        provider_profile="android-arm32-source",
        provider_identity="armport-android-worker-test",
        engine_name="android-arm32-native",
        engine_version="1",
        engine_build="fixture-test-build",
        runner_version="android-worker-control-v1",
        operating_system="Android test",
        host_architecture="armeabi-v7a/32-bit",
        sides=(source,),
        limits=LIMITS,
    )


def _requirement(side: str = "source") -> ExecutionCapabilityRequirement:
    capabilities = _capabilities()
    side_capability = next(item for item in capabilities.sides if item.side == side)
    return ExecutionCapabilityRequirement(
        side=side,  # type: ignore[arg-type]
        isa=side_capability.isa,
        mode="arm" if side == "source" else "aarch64",
        address_range=ByteRange(0, 4),
        executable_memory=True,
        observations=side_capability.observations,
        limits=LIMITS,
        page_size=4096,
    )


def _job(*, capabilities: ExecutionProviderCapabilities | None = None, recipe: str = "case-0", side: str = "source", full_projection: bool = False) -> ExecutionJobRequest:
    capabilities = capabilities or _capabilities()
    codec = DirectRuleExecutionCaseCodec()
    return execution_job_request_from_case(
        _request(
            recipe=recipe,
            side=side,
            source_executor_identity=next(
                item.executor_identity for item in capabilities.sides if item.side == "source"
            ),
            target_executor_identity=next(
                item.executor_identity for item in capabilities.sides if item.side == "target"
            ),
            full_projection=full_projection,
        ),
        provider_profile=capabilities.provider_profile,
        capabilities=capabilities,
        side=side,  # type: ignore[arg-type]
        codec=codec,
        limits=LIMITS,
    )


def _result(request: ExecutionJobRequest, job_id: str, *, outcome: str = "returned") -> ExecutionJobResult:
    capabilities = _capabilities()
    return ExecutionJobResult(
        request_identity=request.request_identity,
        job_id=job_id,
        provider_identity=request.provider_identity,
        capability_identity=request.capability_identity,
        side=request.side,
        case_codec=request.case_envelope.codec_label,
        case_codec_version=request.case_envelope.codec_version,
        source_artifact_identity=request.case_envelope.source_artifact.identity,
        frozen_target_identity=request.case_envelope.frozen_target_identity,
        target_artifact_identity=request.case_envelope.target_artifact.identity,
        target_validation_identity=request.case_envelope.target_validation_identity,
        terminal_outcome=outcome,
        actual_engine_manifest=execution_engine_manifest_bytes(capabilities),
        raw_observation=b"{}",
        instruction_count=1,
        wall_time_ms=1,
        peak_memory_bytes=64,
        response_bytes=0,
        reason_code=None if outcome == "returned" else "GUEST_FAULT",
        short_label=None if outcome == "returned" else "guest fault",
    )


def _qualification_boundary(request: ExecutionRequest) -> RuleVerificationBoundary:
    return RuleVerificationBoundary(
        source_image=request.source_image,
        source_region=request.source_region,
        target=request.target,
        assembler_configuration=RuleAssemblerConfiguration(
            arguments=("qualification-reference",),
            kind="qualification-reference",
            resolved_executable="qualification-reference",
            target="qualification-reference",
            sysroot=None,
            version_label="qualification-reference-v1",
        ),
        packet_record=b"{}",
        plan_record=b"{}",
        result_record=b"{}",
        manifest_record=b"{}",
        object_report_record=b"{}",
    )


class OptionalExecutionContractTests(unittest.TestCase):
    def test_direct_codec_round_trip_is_canonical_and_reconstructs_boundary(self) -> None:
        request = _request()
        codec = DirectRuleExecutionCaseCodec()
        payload = codec.encode(request)
        self.assertEqual(payload, codec.encode(codec.decode(payload)))
        restored = codec.decode(payload)
        self.assertEqual(restored.source_image, request.source_image)
        self.assertEqual(restored.source_region, request.source_region)
        self.assertEqual(restored.target, request.target)
        self.assertEqual(restored.initial_state, request.initial_state)
        self.assertEqual(restored.initial_projection, request.initial_projection)

    def test_case_decoder_rejects_missing_unknown_duplicate_and_coerced_fields(self) -> None:
        codec = DirectRuleExecutionCaseCodec()
        record = json.loads(codec.encode(_request()))
        for mutation in (
            lambda value: value.pop("target"),
            lambda value: value.__setitem__("unknown", 1),
            lambda value: value.__setitem__("schema_version", True),
        ):
            value = json.loads(json.dumps(record))
            mutation(value)
            with self.subTest(keys=sorted(value)):
                with self.assertRaises(ExecutionProviderError):
                    codec.decode(json.dumps(value, sort_keys=True, separators=(",", ":")).encode())
        duplicate = b'{"entry_id":"entry","entry_id":"other"}'
        with self.assertRaisesRegex(ExecutionProviderError, "PROTOCOL_MALFORMED_JSON"):
            codec.decode(duplicate)

    def test_direct_raw_observation_codec_is_explicit_and_rejects_shape_drift(self) -> None:
        codec = DirectRuleRawObservationCodec()
        observation = DirectRuleRawObservation(
            side="source",
            executor_identity="source-executor",
            entry_address=0x100000,
            exit_address=0x300000,
            registers=tuple(range(13)),
            nzcv=0,
            initial_stack_pointer=0x2000,
            final_stack_pointer=0x2000,
            stack_bytes=b"\x00" * 16,
            callee_saved=(4, 5, 6),
            initial_callee_saved=(4, 5, 6),
            memory=(("data", 0x4000, b"\x01\x02"),),
            completed_effects=(("load", "read", 0x4000, 2, 0x10),),
            fault=None,
            instruction_count=1,
        )
        payload = codec.encode(observation)
        self.assertEqual(codec.encode(codec.decode(payload)), payload)
        record = json.loads(payload)
        record["registers"][0] = True
        with self.assertRaises(ExecutionProviderError):
            codec.decode(json.dumps(record, sort_keys=True, separators=(",", ":")).encode())

    def test_return_only_outcome_does_not_require_fault_capture(self) -> None:
        requirements = _requirements_from_request(_request(full_projection=True))
        self.assertFalse(requirements.fault_detail)
        self.assertFalse(requirements.capability.fault_kind_address_pc)
        self.assertFalse(requirements.capability.partial_fault_state)

    def test_job_identity_is_over_complete_canonical_request(self) -> None:
        capabilities = _capabilities()
        first = _job(capabilities=capabilities)
        second = _job(capabilities=capabilities)
        self.assertEqual(first.request_identity, second.request_identity)
        changed = _job(capabilities=capabilities, recipe="case-1")
        self.assertNotEqual(first.request_identity, changed.request_identity)
        record = first.as_record()
        record["request_identity"] = "a" * 64
        with self.assertRaisesRegex(ExecutionProviderError, "REQUEST_IDENTITY_MISMATCH"):
            ExecutionJobRequest.from_record(record, max_bytes=LIMITS.max_request_bytes)

    def test_dict_decoders_enforce_request_and_result_byte_limits(self) -> None:
        request = _job()
        with self.assertRaisesRegex(ExecutionProviderError, "TRANSPORT_REQUEST_OVERSIZE"):
            ExecutionJobRequest.from_record(request.as_record(), max_bytes=1)
        result = _result(request, "job-00000001")
        with self.assertRaisesRegex(ExecutionProviderError, "TRANSPORT_RESPONSE_OVERSIZE"):
            ExecutionJobResult.from_record(result.as_record(), max_bytes=1)

    def test_capability_matching_is_exact_and_reason_coded(self) -> None:
        capabilities = _capabilities(source=True, target=False)
        observation = ExecutionObservationCapability(
            projected_components=(("value", "architectural"),),
            registers=True,
            typed_exits=True,
        )
        validate_capability_match(
            capabilities,
            side="source",
            isa="armv7",
            mode="arm",
            address_range=ByteRange(0, 4),
            executable_memory=True,
            observations=observation,
            limits=LIMITS,
        )
        checks = (
            ("target", "armv7", "arm", "UNSUPPORTED_SIDE"),
            ("source", "aarch64", "arm", "UNSUPPORTED_ISA"),
            ("source", "armv7", "aarch64", "UNSUPPORTED_MODE"),
            ("source", "armv7", "arm", "UNSUPPORTED_ADDRESS_RANGE"),
        )
        for side, isa, mode, code in checks:
            address = ByteRange(0, 4) if code != "UNSUPPORTED_ADDRESS_RANGE" else ByteRange(0x1_0000_0000, 0x1_0000_0004)
            with self.subTest(code=code):
                with self.assertRaisesRegex(ExecutionProviderError, code):
                    validate_capability_match(
                        capabilities,
                        side=side,  # type: ignore[arg-type]
                        isa=isa,
                        mode=mode,
                        address_range=address,
                        executable_memory=True,
                        observations=observation,
                        limits=LIMITS,
                    )

        with self.assertRaisesRegex(ExecutionProviderError, "MISSING_OBSERVATION"):
            validate_capability_match(
                capabilities,
                side="source",
                isa="armv7",
                mode="arm",
                address_range=ByteRange(0, 4),
                executable_memory=True,
                observations=replace(observation, vector_state=True),
                limits=LIMITS,
            )

        with self.assertRaisesRegex(ExecutionProviderError, "UNSUPPORTED_PAGE_SIZE"):
            validate_capability_match(
                capabilities,
                side="source",
                isa="armv7",
                mode="arm",
                address_range=ByteRange(0, 4),
                executable_memory=True,
                observations=observation,
                limits=LIMITS,
                page_size=16384,
            )

    def test_disabled_policy_never_discovers_and_preserves_default_bindings(self) -> None:
        calls: list[str] = []

        def discover(profile: str) -> ExecutionProviderCapabilities:
            calls.append(profile)
            raise AssertionError("disabled policy must not discover providers")

        selection = resolve_execution_provider(
            ExecutionProviderPolicy.DISABLED,
            requirement=_requirement(),
            provider_profiles=("configured-but-disabled",),
            discover=discover,
            baseline_profile="local-baseline",
            baseline_source_executor_identity="test-source-executor",
            baseline_target_executor_identity="test-target-executor",
        )
        self.assertEqual(calls, [])
        self.assertFalse(selection.selected)
        self.assertEqual(
            ExecutionProviderSelection.from_record(selection.as_record()),
            selection,
        )
        request = _request()
        self.assertIs(
            freeze_execution_request_provider_bindings(
                request,
                source_selection=selection,
            ),
            request,
        )

    def test_optional_policy_uses_only_explicit_order_and_freezes_executor(self) -> None:
        calls: list[str] = []

        def discover(profile: str) -> ExecutionProviderCapabilities:
            calls.append(profile)
            if profile == "offline":
                raise ExecutionProviderError("UNAVAILABLE", "provider is offline")
            if profile == "target-only":
                return _capabilities(source=False, profile=profile)
            return _capabilities(profile=profile, source_executor="remote-source-v1")

        selection = resolve_execution_provider(
            ExecutionProviderPolicy.OPTIONAL,
            requirement=_requirement(),
            provider_profiles=("offline", "target-only", "selected"),
            discover=discover,
            baseline_profile="local-baseline",
            baseline_source_executor_identity="test-source-executor",
            baseline_target_executor_identity="test-target-executor",
        )
        self.assertEqual(calls, ["offline", "target-only", "selected"])
        self.assertTrue(selection.selected)
        self.assertEqual(
            [item.disposition for item in selection.attempts],
            ["unavailable", "unsupported", "selected"],
        )
        self.assertEqual(selection.source_executor_identity, "remote-source-v1")
        self.assertNotIn("capability_identity", format_execution_provider_selection(selection))
        selected_capabilities = discover("selected")
        validate_provider_selection_snapshot(selection, selected_capabilities)

        changed = _capabilities(
            profile="selected",
            source_executor="remote-source-v2",
        )
        with self.assertRaisesRegex(ExecutionProviderError, "CAPABILITY_CHANGED"):
            validate_provider_selection_snapshot(selection, changed)

    def test_required_policy_stops_on_named_profile_failure(self) -> None:
        with self.assertRaisesRegex(ExecutionProviderError, "SELECTION_PROFILE_REQUIRED"):
            resolve_execution_provider(
                ExecutionProviderPolicy.REQUIRED,
                requirement=_requirement(),
                provider_profiles=("one", "two"),
                discover=lambda profile: _capabilities(profile=profile),
                baseline_profile="local-baseline",
                baseline_source_executor_identity="test-source-executor",
                baseline_target_executor_identity="test-target-executor",
            )
        with self.assertRaisesRegex(ExecutionProviderError, "UNAVAILABLE"):
            resolve_execution_provider(
                ExecutionProviderPolicy.REQUIRED,
                requirement=_requirement(),
                provider_profiles=("required",),
                discover=lambda _profile: (_ for _ in ()).throw(
                    ExecutionProviderError("UNAVAILABLE", "required endpoint is offline")
                ),
                baseline_profile="local-baseline",
                baseline_source_executor_identity="test-source-executor",
                baseline_target_executor_identity="test-target-executor",
            )

    def test_provider_bindings_refreeze_source_and_target_without_mutation(self) -> None:
        request = _request()
        capabilities = _capabilities(
            profile="remote",
            source_executor="remote-source-v1",
            target_executor="remote-target-v1",
        )
        discover = lambda _profile: capabilities
        source = resolve_execution_provider(
            ExecutionProviderPolicy.REQUIRED,
            requirement=_requirement("source"),
            provider_profiles=("remote",),
            discover=discover,
            baseline_profile="local-baseline",
            baseline_source_executor_identity=request.source_executor_identity,
            baseline_target_executor_identity=request.target.executor_identity,
        )
        target = resolve_execution_provider(
            ExecutionProviderPolicy.REQUIRED,
            requirement=_requirement("target"),
            provider_profiles=("remote",),
            discover=discover,
            baseline_profile="local-baseline",
            baseline_source_executor_identity=request.source_executor_identity,
            baseline_target_executor_identity=request.target.executor_identity,
        )
        rebound = freeze_execution_request_provider_bindings(
            request,
            source_selection=source,
            target_selection=target,
        )
        self.assertEqual(rebound.source_executor_identity, "remote-source-v1")
        self.assertEqual(rebound.target.executor_identity, "remote-target-v1")
        self.assertNotEqual(rebound.target.target_identity, request.target.target_identity)
        self.assertEqual(request.source_executor_identity, "test-source-executor")
        self.assertEqual(request.target.executor_identity, "test-target-executor")

    def test_selected_remote_executor_runs_only_the_rebound_side(self) -> None:
        capabilities = _capabilities(
            profile="remote",
            source_executor="remote-source-v1",
        )
        selection = resolve_execution_provider(
            ExecutionProviderPolicy.REQUIRED,
            requirement=_requirement("source"),
            provider_profiles=("remote",),
            discover=lambda _profile: capabilities,
            baseline_profile="local-baseline",
            baseline_source_executor_identity="test-source-executor",
            baseline_target_executor_identity="test-target-executor",
        )
        request = freeze_execution_request_provider_bindings(
            _request(),
            source_selection=selection,
        )
        raw = DirectRuleRawObservation(
            side="source",
            executor_identity="remote-source-v1",
            entry_address=0x100000,
            exit_address=0x300000,
            registers=tuple(range(13)),
            nzcv=0,
            initial_stack_pointer=0x2000,
            final_stack_pointer=0x2000,
            stack_bytes=b"\x00" * 16,
            callee_saved=(4, 5, 6),
            initial_callee_saved=(4, 5, 6),
            memory=(),
            completed_effects=(),
            fault=None,
            instruction_count=1,
        )
        raw_bytes = DirectRuleRawObservationCodec().encode(raw)

        def handler(job: ExecutionJobRequest, _case: object) -> ExecutionJobResult:
            return replace(
                _result(job, "job-00000001"),
                actual_engine_manifest=execution_engine_manifest_bytes(capabilities),
                raw_observation=raw_bytes,
            )

        worker = FakeExecutionWorker(capabilities=capabilities, handler=handler)
        transport = FakeExecutionTransport(worker, profile="remote")
        executor = RemoteExecutionExecutor(
            transport=transport,
            capabilities=capabilities,
            profile="remote",
        )
        self.assertEqual(executor.execute_source(request), raw)
        with self.assertRaisesRegex(ExecutionProviderError, "OBSERVATION_WRONG_BINDING"):
            executor.execute_source(_request())

    def test_disagreement_analysis_is_bounded_deterministic_and_value_free(self) -> None:
        state = ProjectedState((
            ProjectedStateComponent("value", StateComponentClass.ARCHITECTURAL, 1),
        ))
        source = BoundaryObservation("source", "source", "entry", "return", state)
        target = BoundaryObservation("target", "target", "entry", "return", state)

        def result(*mismatches: BoundaryMismatch) -> VerificationCaseResult:
            return VerificationCaseResult(source, target, tuple(mismatches))

        cases = (
            ("case-c", result(BoundaryMismatch("BOUNDARY_EXIT_MISMATCH", "exit_id", "return", "fault"))),
            ("case-a", result(BoundaryMismatch("BOUNDARY_COMPONENT_VALUE", "state.value", 1, 2))),
            ("case-b", result(BoundaryMismatch("BOUNDARY_COMPONENT_VALUE", "state.value", 1, 3))),
            ("case-ok", result()),
        )
        forward = analyze_execution_disagreements(cases)
        reverse = analyze_execution_disagreements(reversed(cases))
        self.assertEqual(forward, reverse)
        self.assertFalse(forward.matched)
        self.assertEqual(forward.reproducer_case_label, "case-a")
        self.assertEqual(forward.reason_code, "BOUNDARY_COMPONENT_VALUE")
        self.assertEqual(forward.state_component, "state.value")
        self.assertEqual(forward.affected_case_count, 2)
        self.assertNotIn("source_value", forward.as_record())
        matched = analyze_execution_disagreements((("only", result()),))
        self.assertIsInstance(matched, ExecutionDisagreementReport)
        self.assertTrue(matched.matched)

    def test_disagreement_report_strict_persistence_round_trip(self) -> None:
        state = ProjectedState((
            ProjectedStateComponent("value", StateComponentClass.ARCHITECTURAL, 1),
        ))
        observation = BoundaryObservation("source", "source", "entry", "return", state)
        result = VerificationCaseResult(
            observation,
            BoundaryObservation("target", "target", "entry", "return", state),
            (BoundaryMismatch("BOUNDARY_EXIT_MISMATCH", "exit_id", "return", "fault"),),
        )
        report = analyze_execution_disagreements((("case", result),))
        self.assertEqual(ExecutionDisagreementReport.from_record(report.as_record()), report)
        self.assertEqual(ExecutionDisagreementReport.from_bytes(report.as_bytes()), report)
        with self.assertRaisesRegex(ExecutionProviderError, "PROTOCOL_MALFORMED_JSON"):
            ExecutionDisagreementReport.from_bytes(
                b'{"matched":false,"matched":false}'
            )
        malformed = report.as_record()
        malformed["reason_counts"][0]["case_count"] = True
        with self.assertRaisesRegex(ExecutionProviderError, "COERCED_SCALAR|DISAGREEMENT_REPORT_INVALID"):
            ExecutionDisagreementReport.from_record(malformed)
        with self.assertRaisesRegex(ExecutionProviderError, "DISAGREEMENT_CASE_INVALID"):
            analyze_execution_disagreements((("bad", object()),))  # type: ignore[arg-type]
        self.assertNotIn("capability_identity", format_execution_disagreement(report))

    def test_worker_rejects_undeclared_network_and_side_effects(self) -> None:
        capabilities = _capabilities()
        codec = DirectRuleExecutionCaseCodec()
        worker = FakeExecutionWorker(
            capabilities=capabilities,
            handler=lambda job, _case: _result(job, "job-00000001"),
        )
        for request in (
            execution_job_request_from_case(
                _request(),
                provider_profile=capabilities.provider_profile,
                capabilities=capabilities,
                side="source",
                codec=codec,
                limits=LIMITS,
                network_access=True,
            ),
            execution_job_request_from_case(
                _request(),
                provider_profile=capabilities.provider_profile,
                capabilities=capabilities,
                side="source",
                codec=codec,
                limits=LIMITS,
                side_effect_classes=("filesystem",),
            ),
        ):
            with self.subTest(network=request.network_access):
                with self.assertRaises(ExecutionProviderError):
                    worker.submit(request)

    def test_lifecycle_transition_table_is_closed(self) -> None:
        self.assertEqual(
            transition_execution_lifecycle(ExecutionLifecycleState.QUEUED, ExecutionLifecycleEvent.START),
            ExecutionLifecycleState.RUNNING,
        )
        self.assertEqual(
            transition_execution_lifecycle(ExecutionLifecycleState.RUNNING, ExecutionLifecycleEvent.CANCEL),
            ExecutionLifecycleState.CANCEL_REQUESTED,
        )
        self.assertEqual(
            transition_execution_lifecycle(ExecutionLifecycleState.CANCEL_REQUESTED, ExecutionLifecycleEvent.CANCEL),
            ExecutionLifecycleState.CANCELLED,
        )
        self.assertEqual(
            transition_execution_lifecycle(ExecutionLifecycleState.COMPLETED, ExecutionLifecycleEvent.CANCEL),
            ExecutionLifecycleState.COMPLETED,
        )
        with self.assertRaisesRegex(ExecutionProviderError, "ILLEGAL_LIFECYCLE_TRANSITION"):
            transition_execution_lifecycle(ExecutionLifecycleState.COMPLETED, ExecutionLifecycleEvent.COMPLETE)

    def test_timeout_attempts_one_cancel_without_claiming_remote_cancellation(self) -> None:
        request = _job()
        worker = FakeExecutionWorker(
            capabilities=_capabilities(),
            handler=lambda job, _case: _result(job, "job-00000001"),
            behavior_factory=lambda _job: FakeExecutionBehavior(running_polls=100),
        )
        transport = FakeExecutionTransport(worker, profile="test-profile")
        submission = transport.submit(request)
        with self.assertRaisesRegex(ExecutionProviderError, "EXECUTION_TIMEOUT"):
            wait_for_execution_result(
                transport,
                submission.job_id,
                timeout_seconds=0.001,
                poll_seconds=0.001,
            )
        self.assertEqual(
            transport.status(submission.job_id).state,
            ExecutionLifecycleState.CANCELLED,
        )

    def test_result_binding_rejects_wrong_job_provider_side_and_oversize(self) -> None:
        request = _job()
        result = _result(request, "job-00000001")
        validate_job_result_binding(
            request,
            result,
            job_id="job-00000001",
            max_response_bytes=LIMITS.max_response_bytes,
            capabilities=_capabilities(),
        )
        for bad in (
            replace(result, job_id="job-00000002"),
            replace(result, provider_identity="other-provider"),
            replace(result, side="target"),
            replace(result, actual_engine_manifest=b"{}"),
            replace(result, raw_observation=b"x" * (LIMITS.max_response_bytes + 1)),
        ):
            with self.subTest(field=bad):
                with self.assertRaises(ExecutionProviderError):
                    validate_job_result_binding(
                        request,
                        bad,
                        job_id="job-00000001",
                        max_response_bytes=LIMITS.max_response_bytes,
                        capabilities=_capabilities(),
                    )

    def test_fake_worker_lifecycle_duplicate_conflict_and_lost_submit_lookup(self) -> None:
        request = _job()

        def handler(job: ExecutionJobRequest, _case: object) -> ExecutionJobResult:
            return _result(job, "job-00000001")

        worker = FakeExecutionWorker(capabilities=_capabilities(), handler=handler)
        transport = FakeExecutionTransport(worker, profile="test-profile")
        first = transport.submit(request)
        duplicate = transport.submit(request)
        self.assertEqual(first.job_id, duplicate.job_id)
        self.assertEqual(transport.status(first.job_id).state, ExecutionLifecycleState.RUNNING)
        self.assertEqual(transport.status(first.job_id).state, ExecutionLifecycleState.COMPLETED)
        self.assertIsNotNone(transport.result(first.job_id))
        self.assertIsNone(worker.rejected_result_bytes(first.job_id))
        transport.lose_next_submit_reply()
        next_request = _job(recipe="case-1")
        with self.assertRaisesRegex(ExecutionProviderError, "TRANSPORT_SUBMIT_REPLY_LOST"):
            transport.submit(next_request)
        self.assertEqual(transport.status(next_request.request_identity).state, ExecutionLifecycleState.RUNNING)
        # A same identity with different canonical content is rejected before
        # the request decoder can relabel it as a new job.
        conflict = next_request.as_record()
        conflict["case_envelope"]["entry_id"] = "other-entry"
        with self.assertRaisesRegex(ExecutionProviderError, "REQUEST_IDENTITY_CONFLICT"):
            worker.submit_record(conflict)

    def test_fake_worker_completes_declared_guest_fault_and_target_side(self) -> None:
        request = _job(side="target")
        worker = FakeExecutionWorker(
            capabilities=_capabilities(),
            handler=lambda job, _case: _result(job, "job-00000001", outcome="guest_fault"),
        )
        transport = FakeExecutionTransport(worker, profile="test-profile")
        submission = transport.submit(request)
        transport.status(submission.job_id)
        lifecycle = transport.status(submission.job_id)
        self.assertEqual(lifecycle.state, ExecutionLifecycleState.COMPLETED)
        result = transport.result(submission.job_id)
        self.assertIsNotNone(result)
        self.assertEqual(result.side, "target")  # type: ignore[union-attr]
        self.assertEqual(result.terminal_outcome, "guest_fault")  # type: ignore[union-attr]

    def test_fake_worker_rejects_stale_profile_capability_and_case_artifact_binding(self) -> None:
        capabilities = _capabilities()
        request = _job(capabilities=capabilities)
        worker = FakeExecutionWorker(capabilities=capabilities, handler=lambda job, _case: _result(job, "job-00000001"))
        stale_profile = ExecutionJobRequest.create(
            provider_profile="other-profile",
            provider_identity=request.provider_identity,
            capability_identity=request.capability_identity,
            side=request.side,
            case_envelope=request.case_envelope,
            limits=LIMITS,
        )
        with self.assertRaisesRegex(ExecutionProviderError, "STALE_PROVIDER_PROFILE"):
            worker.submit(stale_profile)
        changed_capabilities = ExecutionProviderCapabilities.create(
            provider_profile="test-profile",
            provider_identity="fake-provider",
            engine_name="fake-engine",
            engine_version="1",
            engine_build="different-build",
            runner_version="runner-1",
            operating_system="test-os",
            host_architecture="aarch64",
            sides=capabilities.sides,
            limits=LIMITS,
        )
        changed_request = _job(capabilities=changed_capabilities)
        with self.assertRaisesRegex(ExecutionProviderError, "CAPABILITY_CHANGED"):
            worker.submit(changed_request)

        bad_envelope = replace(
            request.case_envelope,
            target_artifact=replace(request.case_envelope.target_artifact, identity="stale-target"),
        )
        stale_case = ExecutionJobRequest.create(
            provider_profile=request.provider_profile,
            provider_identity=request.provider_identity,
            capability_identity=request.capability_identity,
            side=request.side,
            case_envelope=bad_envelope,
            limits=LIMITS,
        )
        with self.assertRaisesRegex(ExecutionProviderError, "STALE_ARTIFACT_BINDING"):
            worker.submit(stale_case)

    def test_artifact_identity_is_typed_bounded_and_conflict_safe(self) -> None:
        worker = FakeExecutionWorker(capabilities=_capabilities(), handler=lambda job, _case: _result(job, "job-00000001"))
        reference = ExecutionArtifactReference("runtime_artifact", "runtime-v1", 4)
        self.assertEqual(worker.ensure_artifact(reference, b"1234")["status"], "present")
        self.assertEqual(worker.ensure_artifact(reference, b"1234")["status"], "present")
        with self.assertRaisesRegex(ExecutionProviderError, "ARTIFACT_IDENTITY_CONFLICT"):
            worker.ensure_artifact(reference, b"5678")
        with self.assertRaisesRegex(ExecutionProviderError, "ARTIFACT_OVERSIZE"):
            worker.ensure_artifact(ExecutionArtifactReference("runtime_artifact", "runtime-v2", 4), b"12345")
        with self.assertRaises(ExecutionProviderError):
            ExecutionArtifactReference("runtime_artifact", "file:///host/path", 1)
        bounded_worker = FakeExecutionWorker(
            capabilities=_capabilities(),
            handler=lambda job, _case: _result(job, "job-00000001"),
            max_retained_jobs=1,
            max_retained_artifacts=1,
        )
        bounded_worker.ensure_artifact(reference, b"1234")
        with self.assertRaisesRegex(ExecutionProviderError, "ARTIFACT_RETENTION_LIMIT"):
            bounded_worker.ensure_artifact(ExecutionArtifactReference("runtime_artifact", "runtime-v2", 4), b"5678")

    def test_frozen_request_and_result_limits_are_enforced(self) -> None:
        capabilities = _capabilities()
        request = _request()
        envelope = DirectRuleExecutionCaseCodec().envelope(request)
        small_request = ExecutionJobRequest.create(
            provider_profile=capabilities.provider_profile,
            provider_identity=capabilities.provider_identity,
            capability_identity=capabilities.capability_identity,
            side="source",
            case_envelope=envelope,
            limits=replace(LIMITS, max_request_bytes=1),
        )
        worker = FakeExecutionWorker(capabilities=capabilities, handler=lambda job, _case: _result(job, "job-00000001"))
        with self.assertRaisesRegex(ExecutionProviderError, "TRANSPORT_REQUEST_OVERSIZE"):
            worker.submit(small_request)

        result_worker = FakeExecutionWorker(
            capabilities=capabilities,
            handler=lambda job, _case: replace(_result(job, "job-00000001"), instruction_count=LIMITS.max_instructions + 1),
        )
        submission = result_worker.submit(_job(capabilities=capabilities))
        result_worker.status(submission.job_id)
        lifecycle = result_worker.status(submission.job_id)
        self.assertEqual(lifecycle.state, ExecutionLifecycleState.FAILED)
        self.assertEqual(lifecycle.reason_code, "RESOURCE_LIMIT")

    def test_fake_worker_legal_cancellation_and_retention_expiry(self) -> None:
        request = _job()
        worker = FakeExecutionWorker(
            capabilities=_capabilities(),
            handler=lambda job, _case: _result(job, "never"),
            behavior_factory=lambda _job: FakeExecutionBehavior(running_polls=2),
        )
        transport = FakeExecutionTransport(worker, profile="test-profile")
        submission = transport.submit(request)
        self.assertEqual(transport.cancel(submission.job_id).state, ExecutionLifecycleState.CANCELLED)
        self.assertEqual(transport.cancel(submission.job_id).state, ExecutionLifecycleState.CANCELLED)
        worker.expire(submission.job_id)
        with self.assertRaisesRegex(ExecutionProviderError, "REQUEST_RETENTION_EXPIRED"):
            transport.status(submission.job_id)

    def test_fake_worker_applies_automatic_wall_clock_retention(self) -> None:
        now = [100.0]
        limits = replace(LIMITS, retained_job_lifetime_s=2)
        original = _job()
        request = ExecutionJobRequest.create(
            provider_profile=original.provider_profile,
            provider_identity=original.provider_identity,
            capability_identity=original.capability_identity,
            side=original.side,
            case_envelope=original.case_envelope,
            limits=limits,
            network_access=original.network_access,
            side_effect_classes=original.side_effect_classes,
        )
        worker = FakeExecutionWorker(
            capabilities=_capabilities(),
            handler=lambda job, _case: _result(job, "job-00000001"),
            clock=lambda: now[0],
        )
        submission = worker.submit(request)
        self.assertEqual(worker.status(submission.job_id).state, ExecutionLifecycleState.RUNNING)
        now[0] = 102.0
        with self.assertRaisesRegex(ExecutionProviderError, "REQUEST_RETENTION_EXPIRED"):
            worker.status(submission.job_id)
        with self.assertRaisesRegex(ExecutionProviderError, "REQUEST_RETENTION_EXPIRED"):
            worker.submit(request)

    def test_fake_worker_running_cancel_is_not_claimed_until_terminal(self) -> None:
        request = _job()
        worker = FakeExecutionWorker(
            capabilities=_capabilities(),
            handler=lambda job, _case: _result(job, "never"),
            behavior_factory=lambda _job: FakeExecutionBehavior(running_polls=4),
        )
        transport = FakeExecutionTransport(worker, profile="test-profile")
        submission = transport.submit(request)
        self.assertEqual(transport.status(submission.job_id).state, ExecutionLifecycleState.RUNNING)
        self.assertEqual(transport.cancel(submission.job_id).state, ExecutionLifecycleState.CANCEL_REQUESTED)
        self.assertEqual(transport.status(submission.job_id).state, ExecutionLifecycleState.CANCELLED)
        self.assertIsNone(transport.result(submission.job_id))

    def test_fake_worker_failed_response_is_not_success(self) -> None:
        request = _job()
        bad_result = replace(_result(request, "job-00000001"), provider_identity="foreign")
        worker = FakeExecutionWorker(
            capabilities=_capabilities(),
            handler=lambda _job, _case: bad_result,
        )
        transport = FakeExecutionTransport(worker, profile="test-profile")
        submission = transport.submit(request)
        transport.status(submission.job_id)
        lifecycle = transport.status(submission.job_id)
        self.assertEqual(lifecycle.state, ExecutionLifecycleState.FAILED)
        self.assertEqual(lifecycle.reason_code, "OBSERVATION_WRONG_BINDING")
        self.assertIsNone(transport.result(submission.job_id))
        self.assertIsNotNone(worker.rejected_result_bytes(submission.job_id))

        reported = FakeExecutionWorker(
            capabilities=_capabilities(),
            handler=lambda job, _case: _result(
                job,
                "job-00000001",
                outcome="provider_failed",
            ),
        )
        reported_submission = reported.submit(request)
        reported.status(reported_submission.job_id)
        self.assertEqual(
            reported.status(reported_submission.job_id).state,
            ExecutionLifecycleState.FAILED,
        )
        self.assertIsNotNone(reported.rejected_result_bytes(reported_submission.job_id))

    def test_fake_worker_decodes_each_case_with_clean_fixture(self) -> None:
        seen: list[str] = []

        def handler(job: ExecutionJobRequest, case: object) -> ExecutionJobResult:
            self.assertIsInstance(case, ExecutionRequest)
            self.assertIsInstance(case.initial_state, DirectRuleInitialState)
            seen.append(case.initial_state.recipe_label)
            return _result(job, "job-00000001" if len(seen) == 1 else "job-00000002")

        worker = FakeExecutionWorker(capabilities=_capabilities(), handler=handler)
        transport = FakeExecutionTransport(worker, profile="test-profile")
        for recipe in ("first", "second"):
            request = _job(recipe=recipe)
            submission = transport.submit(request)
            transport.status(submission.job_id)
            transport.status(submission.job_id)
        self.assertEqual(seen, ["first", "second"])

    def test_fake_worker_offline_and_authentication_are_explicit(self) -> None:
        worker = FakeExecutionWorker(capabilities=_capabilities(), handler=lambda job, _case: _result(job, "job-00000001"))
        transport = FakeExecutionTransport(worker, profile="test-profile", expected_auth_token="secret", auth_token="wrong")
        with self.assertRaisesRegex(ExecutionProviderError, "TRANSPORT_AUTHENTICATION_FAILED"):
            transport.capabilities()
        transport.auth_token = "secret"
        transport.online = False
        with self.assertRaisesRegex(ExecutionProviderError, "TRANSPORT_UNAVAILABLE"):
            transport.capabilities()

    def test_worker_restart_is_reported_without_changing_provider_identity(self) -> None:
        request = _job()
        worker = FakeExecutionWorker(capabilities=_capabilities(), handler=lambda job, _case: _result(job, "job-00000001"))
        submission = worker.submit(request)
        worker.restart()
        lifecycle = worker.status(submission.job_id)
        self.assertEqual(lifecycle.state, ExecutionLifecycleState.RUNNING)
        self.assertEqual(lifecycle.restart_generation, 1)
        self.assertEqual(worker.capabilities().provider_identity, "fake-provider")

    def test_http_transport_uses_fixed_paths_auth_and_duplicate_semantics(self) -> None:
        worker = FakeExecutionWorker(
            capabilities=_capabilities(),
            handler=lambda job, _case: _result(job, "job-00000001"),
        )
        server = create_execution_worker_server(worker, auth_token="secret")
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            host, port = server.server_address
            client = ConfiguredExecutionTransport(
                f"http://{host}:{port}", profile="test-profile", auth_token="secret",
            )
            self.assertEqual(client.capabilities().provider_identity, "fake-provider")
            request = _job()
            submission = client.submit(request)
            duplicate = client.submit(request)
            self.assertEqual(submission.job_id, duplicate.job_id)
            self.assertEqual(client.status(submission.job_id).state, ExecutionLifecycleState.RUNNING)
            self.assertEqual(client.status(submission.job_id).state, ExecutionLifecycleState.COMPLETED)
            result = client.result(submission.job_id)
            self.assertIsNotNone(result)
            validate_job_result_binding(
                request,
                result,  # type: ignore[arg-type]
                job_id=submission.job_id,
                max_response_bytes=LIMITS.max_response_bytes,
                capabilities=_capabilities(),
            )
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_scripted_endpoint_check_requires_an_explicit_endpoint(self) -> None:
        from tools.armport_execution_endpoint_check import main as endpoint_check

        worker = FakeExecutionWorker(
            capabilities=_capabilities(),
            handler=lambda job, _case: _result(job, "job-00000001"),
        )
        server = create_execution_worker_server(worker)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            host, port = server.server_address
            with TemporaryDirectory() as temporary:
                request_path = Path(temporary) / "request.json"
                write_json(request_path, _job().as_record())
                status = endpoint_check([
                    "--endpoint", f"http://{host}:{port}",
                    "--profile", "test-profile",
                    "--request", str(request_path),
                    "--timeout", "5",
                ])
                self.assertEqual(status, 0)
                request = _job()
                for reference in (
                    request.case_envelope.source_artifact,
                    request.case_envelope.target_artifact,
                ):
                    self.assertEqual(worker.ensure_artifact(reference)["status"], "present")
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_real_http_endpoint_multi_case_qualification_writes_report(self) -> None:
        capabilities = _capabilities(
            profile="qualification",
            source_executor=DIRECT_RULE_SOURCE_EXECUTOR_VERSION,
            target_executor="qualification-target-v1",
        )

        def handler(job: ExecutionJobRequest, case: object) -> ExecutionJobResult:
            self.assertIsInstance(case, ExecutionRequest)
            raw = DirectRuleExecutors(_qualification_boundary(case)).execute_target(case)
            raw = replace(raw, executor_identity="qualification-target-v1")
            return replace(
                _result(job, "worker-assigned-at-submit"),
                actual_engine_manifest=execution_engine_manifest_bytes(capabilities),
                raw_observation=DirectRuleRawObservationCodec().encode(raw),
            )

        worker = FakeExecutionWorker(capabilities=capabilities, handler=handler)
        server = create_execution_worker_server(worker)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            host, port = server.server_address
            from tools.armport_execution_endpoint_check import main as endpoint_check

            with TemporaryDirectory() as temporary:
                root = Path(temporary)
                requests = []
                for recipe in ("qualification-a", "qualification-b"):
                    path = root / f"{recipe}.json"
                    write_json(
                        path,
                        _job(
                            capabilities=capabilities,
                            recipe=recipe,
                            side="target",
                            full_projection=True,
                        ).as_record(),
                    )
                    requests.append(path)
                report_path = root / "qualification-report.json"
                status = endpoint_check([
                    "--endpoint", f"http://{host}:{port}",
                    "--profile", "qualification",
                    "--qualification-request", str(requests[0]),
                    "--qualification-request", str(requests[1]),
                    "--output", str(report_path),
                    "--timeout", "5",
                ])
                self.assertEqual(status, 0)
                report = json.loads(report_path.read_text(encoding="utf-8"))
                self.assertEqual(report["status"], "QUALIFIED")
                self.assertEqual(report["case_count"], 2)
                self.assertEqual(report["artifact_binding_check"], "passed")
                self.assertTrue(report["disagreement"]["matched"])
                self.assertTrue(
                    ExecutionDisagreementReport.from_record(report["disagreement"]).matched
                )
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_source_side_qualification_rebinds_only_source_executor(self) -> None:
        base = _capabilities(profile="source-qualification")
        names = tuple((f"guest_r{index}", "architectural") for index in range(13)) + (
            ("nzcv", "architectural"),
            ("stack_contract", "architectural"),
            ("callee_saved", "architectural"),
            ("memory", "architectural"),
            ("completed_memory_effects", "architectural"),
            ("outcome", "architectural"),
        )
        source_capability = ExecutionSideCapability(
            "source", "armv7", "little", ("arm",), "AAPCS32", True,
            4096, 0, 0xFFFFFFFF,
            ExecutionObservationCapability(
                projected_components=names,
                registers=True,
                integer_flags=True,
                memory_before_after=True,
                ordered_completed_effects=True,
                typed_exits=True,
                restart_metadata=True,
            ),
            "remote-source-v1",
        )
        capabilities = ExecutionProviderCapabilities.create(
            provider_profile=base.provider_profile,
            provider_identity=base.provider_identity,
            engine_name=base.engine_name,
            engine_version=base.engine_version,
            engine_build=base.engine_build,
            runner_version=base.runner_version,
            operating_system=base.operating_system,
            host_architecture=base.host_architecture,
            sides=(source_capability, base.sides[1]),
            limits=base.limits,
        )

        def handler(job: ExecutionJobRequest, case: object) -> ExecutionJobResult:
            self.assertIsInstance(case, ExecutionRequest)
            local_case = replace(case, source_executor_identity=DIRECT_RULE_SOURCE_EXECUTOR_VERSION)
            raw = DirectRuleExecutors(_qualification_boundary(local_case)).execute_source(local_case)
            raw = replace(raw, executor_identity="remote-source-v1")
            return replace(
                _result(job, "worker-assigned-at-submit"),
                actual_engine_manifest=execution_engine_manifest_bytes(capabilities),
                raw_observation=DirectRuleRawObservationCodec().encode(raw),
            )

        worker = FakeExecutionWorker(capabilities=capabilities, handler=handler)
        server = create_execution_worker_server(worker)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            host, port = server.server_address
            from tools.armport_execution_endpoint_check import main as endpoint_check

            with TemporaryDirectory() as temporary:
                root = Path(temporary)
                request = execution_job_request_from_case(
                    _request(
                        recipe="source-qualification",
                        side="source",
                        source_executor_identity=DIRECT_RULE_SOURCE_EXECUTOR_VERSION,
                        full_projection=True,
                    ),
                    provider_profile=capabilities.provider_profile,
                    capabilities=capabilities,
                    side="source",
                    codec=DirectRuleExecutionCaseCodec(),
                    limits=capabilities.limits,
                )
                request_path = root / "source.json"
                write_json(request_path, request.as_record())
                report_path = root / "source-report.json"
                status = endpoint_check([
                    "--endpoint", f"http://{host}:{port}",
                    "--profile", capabilities.provider_profile,
                    "--qualification-side", "source",
                    "--qualification-request", str(request_path),
                    "--output", str(report_path),
                    "--timeout", "5",
                ])
                self.assertEqual(status, 0)
                report = json.loads(report_path.read_text(encoding="utf-8"))
                self.assertEqual(report["qualification_side"], "source")
                self.assertEqual(report["tested_sides"], ["source"])
                self.assertEqual(report["status"], "QUALIFIED")
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_android_fixture_generator_and_manifest_qualify_full_local_cohort(self) -> None:
        capabilities = _android_fixture_capabilities()

        def handler(job: ExecutionJobRequest, case: object) -> ExecutionJobResult:
            self.assertIsInstance(case, ExecutionRequest)
            local_case = replace(case, source_executor_identity=DIRECT_RULE_SOURCE_EXECUTOR_VERSION)
            raw = DirectRuleExecutors(_qualification_boundary(local_case)).execute_source(local_case)
            raw = replace(raw, executor_identity="android-arm32-source-v1")
            return replace(
                _result(job, "worker-assigned-at-submit"),
                actual_engine_manifest=execution_engine_manifest_bytes(capabilities),
                raw_observation=DirectRuleRawObservationCodec().encode(raw),
            )

        worker = FakeExecutionWorker(capabilities=capabilities, handler=handler)
        server = create_execution_worker_server(worker, auth_token="secret")
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            host, port = server.server_address
            from tools.armport_android_fixture_cases import main as freeze_fixture_cases
            from tools.armport_execution_endpoint_check import main as endpoint_check

            with TemporaryDirectory() as temporary:
                root = Path(temporary)
                capabilities_path = root / "capabilities.json"
                write_json(capabilities_path, capabilities.as_record())
                cases = root / "cases"
                self.assertEqual(freeze_fixture_cases([
                    "--capabilities", str(capabilities_path),
                    "--output-dir", str(cases),
                ]), 0)
                report_path = root / "source-report.json"
                with patch.dict("os.environ", {"ARMPORT_TEST_TOKEN": "secret"}):
                    self.assertEqual(endpoint_check([
                        "--endpoint", f"http://{host}:{port}",
                        "--profile", capabilities.provider_profile,
                        "--auth-token-env", "ARMPORT_TEST_TOKEN",
                        "--qualification-side", "source",
                        "--qualification-manifest", str(cases / "qualification-manifest.json"),
                        "--output", str(report_path),
                        "--timeout", "5",
                    ]), 0)
                report = json.loads(report_path.read_text(encoding="utf-8"))
                self.assertEqual(report["status"], "QUALIFIED")
                self.assertEqual(report["case_count"], 6)
                self.assertEqual(report["local_reference"]["status"], "READY")
                self.assertEqual(report["local_reference"]["case_count"], 6)
                self.assertTrue(all(item["duplicate_submission"] for item in report["cases"]))
                self.assertEqual(report["protocol_contract"]["status"], "passed")
                self.assertEqual(report["protocol_contract"]["probe_count"], 8)
                self.assertEqual(report["lifecycle_contract"], {
                    "status": "passed", "completed_jobs_checked": 6,
                })
                self.assertTrue(all(
                    item["terminal_contract"]["result_immutable"]
                    and item["terminal_contract"]["terminal_cancel_idempotent"]
                    and len(item["terminal_contract"]["result_identity"]) == 64
                    for item in report["cases"]
                ))
                self.assertEqual(report["job_sequence"], {
                    "status": "passed", "unique_job_count": 6,
                })
                self.assertEqual(len({item["job_id"] for item in report["cases"]}), 6)
                self.assertEqual(
                    [item["label"] for item in report["cases"]],
                    [
                        "baseline-forward", "varied-state", "baseline-after-varied",
                        "wraparound-state", "varied-reverse", "baseline-after-reverse",
                    ],
                )
                worker.restart()
                recovery_path = root / "recovery-report.json"
                tampered = json.loads(json.dumps(report))
                tampered["cases"][0]["terminal_contract"]["result_identity"] = "0" * 64
                tampered_path = root / "tampered-report.json"
                write_json(tampered_path, tampered)
                with patch.dict("os.environ", {"ARMPORT_TEST_TOKEN": "secret"}):
                    self.assertEqual(endpoint_check([
                        "--endpoint", f"http://{host}:{port}",
                        "--profile", capabilities.provider_profile,
                        "--auth-token-env", "ARMPORT_TEST_TOKEN",
                        "--qualification-side", "source",
                        "--qualification-manifest", str(cases / "qualification-manifest.json"),
                        "--recovery-report", str(tampered_path),
                        "--timeout", "5",
                    ]), 2)
                    self.assertEqual(endpoint_check([
                        "--endpoint", f"http://{host}:{port}",
                        "--profile", capabilities.provider_profile,
                        "--auth-token-env", "ARMPORT_TEST_TOKEN",
                        "--qualification-side", "source",
                        "--qualification-manifest", str(cases / "qualification-manifest.json"),
                        "--recovery-report", str(report_path),
                        "--output", str(recovery_path),
                        "--timeout", "5",
                    ]), 0)
                recovery = json.loads(recovery_path.read_text(encoding="utf-8"))
                self.assertEqual(recovery["status"], "PASSED")
                self.assertEqual(recovery["recovered_case_count"], 6)
                self.assertEqual(
                    recovery["post_restart_sentinel"]["label"], "post-restart-sentinel",
                )
                self.assertGreater(
                    recovery["post_restart_sentinel"]["terminal_contract"]["restart_generation"],
                    max(item["terminal_contract"]["restart_generation"] for item in report["cases"]),
                )
                with patch.dict("os.environ", {"ARMPORT_TEST_TOKEN": "secret"}):
                    self.assertEqual(endpoint_check([
                        "--endpoint", f"http://{host}:{port}",
                        "--profile", capabilities.provider_profile,
                        "--auth-token-env", "ARMPORT_TEST_TOKEN",
                        "--qualification-side", "source",
                        "--qualification-manifest", str(cases / "qualification-manifest.json"),
                        "--recovery-report", str(report_path),
                        "--timeout", "5",
                    ]), 2)
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)

    def test_android_fixture_cohort_tag_freezes_distinct_replay_requests(self) -> None:
        from tools.armport_android_fixture_cases import (
            freeze_fixture_requests,
            freeze_recovery_request,
        )

        capabilities = _android_fixture_capabilities()
        cohorts = (
            freeze_fixture_requests(capabilities),
            freeze_fixture_requests(capabilities, cohort_tag="recovery-a"),
            freeze_fixture_requests(capabilities, cohort_tag="recovery-b"),
        )
        sentinels = (
            freeze_recovery_request(capabilities),
            freeze_recovery_request(capabilities, cohort_tag="recovery-a"),
            freeze_recovery_request(capabilities, cohort_tag="recovery-b"),
        )
        identities = [
            request.request_identity
            for cohort, sentinel in zip(cohorts, sentinels, strict=True)
            for _, request in (*cohort, sentinel)
        ]
        self.assertEqual(len(identities), 21)
        self.assertEqual(len(set(identities)), len(identities))

    def test_android_cd2_isolation_cohort_is_predeclared_and_unique(self) -> None:
        from tools.armport_android_cd2_isolation_check import (
            FORWARD_OUTCOMES,
            REVERSE_OUTCOMES,
            _freeze_cohort,
        )

        capabilities = _android_fixture_capabilities()
        baselines, cases = _freeze_cohort(capabilities, "cd2-test")
        self.assertEqual(tuple(baselines), ("forward", "reverse"))
        self.assertEqual(len(cases), 8)
        self.assertEqual(
            tuple(item.outcome for item in cases if item.direction == "forward"),
            FORWARD_OUTCOMES,
        )
        self.assertEqual(
            tuple(item.outcome for item in cases if item.direction == "reverse"),
            REVERSE_OUTCOMES,
        )
        requests = tuple(baselines.values()) + tuple(
            item.a_request for item in cases
        ) + tuple(item.b_request for item in cases)
        identities = [item.request_identity for item in requests]
        self.assertEqual(len(identities), 18)
        self.assertEqual(len(set(identities)), len(identities))

    def test_android_cd0_admission_matrix_is_canonical_and_complete(self) -> None:
        from armport.android_cd0_admission import (
            build_android_cd0_admission_probes,
            endpoint_bound_android_cd0_baseline,
        )
        from tools.armport_android_fixture_cases import freeze_fixture_requests

        capabilities = _android_fixture_capabilities()
        _, frozen = freeze_fixture_requests(capabilities)[0]
        baseline = endpoint_bound_android_cd0_baseline(frozen, capabilities)
        probes = build_android_cd0_admission_probes(baseline, capabilities)

        self.assertEqual(len(probes), 32)
        self.assertEqual(
            {item.category for item in probes},
            {"source", "permissions", "stack_state", "abi_state"},
        )
        self.assertEqual(
            {item.label for item in probes if item.construction == "raw_boundary"},
            {
                "register-count", "register-width", "nzcv-range",
                "standalone-target-entry-state", "standalone-target-exit-state",
            },
        )
        identities = [item.request.request_identity for item in probes]
        self.assertEqual(len(identities), len(set(identities)))
        for probe in probes:
            restored = ExecutionJobRequest.from_record(
                probe.request.as_record(),
                max_bytes=capabilities.limits.max_request_bytes,
            )
            self.assertEqual(restored, probe.request)

    def test_http_transport_rejects_embedded_credentials_and_bad_auth(self) -> None:
        with self.assertRaises(ValueError):
            ConfiguredExecutionTransport("http://user:pass@example.invalid", profile="test-profile")
        worker = FakeExecutionWorker(capabilities=_capabilities(), handler=lambda job, _case: _result(job, "job-00000001"))
        server = create_execution_worker_server(worker, auth_token="secret")
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            host, port = server.server_address
            client = ConfiguredExecutionTransport(f"http://{host}:{port}", profile="test-profile", auth_token="wrong")
            with self.assertRaisesRegex(ExecutionProviderError, "TRANSPORT_HTTP_ERROR|TRANSPORT_AUTHENTICATION_FAILED"):
                client.capabilities()
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)


if __name__ == "__main__":
    unittest.main()

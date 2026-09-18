from __future__ import annotations

import json
import unittest
from dataclasses import replace

from armport.compatibility import build_wide_capability_report
from armport.io import stable_digest
from armport.mproj_unicorn_resources import checked_memory_interval
from armport.translation_engine import TranslationRegion
from armport.verification_dispatch import validate_verification_evidence
from armport.verification_boundary import (
    AbiDeclaration,
    BoundaryObservation,
    BoundaryObservationValidator,
    ByteRange,
    ExecutionRequest,
    FrozenTarget,
    MappedImageRegion,
    MemoryRequirement,
    ProjectedState,
    ProjectedStateComponent,
    RegionMapping,
    RelocationRequirement,
    RuntimeBinding,
    RuntimeRequirement,
    SourceImage,
    SourceInstructionRange,
    SourceRegion,
    StateComponentClass,
    StateComponentDeclaration,
    StateProjectionDeclaration,
    TargetEntry,
    TypedExit,
    VerificationBoundaryError,
    compare_projected_states,
    execute_verification_case,
    validate_verification_boundary,
)
from armport.wide_projection import (
    LogicalObjectId,
    LogicalPointer,
    WideField,
    WideFamily,
    WideObjectExtent,
    WideProjectionMap,
)
from armport.wide_verification import (
    WideCaseEvidence,
    WideCaseSpecification,
    WideExtensionCaseSpecification,
    WideExtensionCaseEvidence,
    WideExtensionPlacement,
    WideExtensionRawObservation,
    WideInitialState,
    WideMutationEvidence,
    WideMutationSpecification,
    WideObjectImage,
    WideQualificationEvidence,
    WideQualificationSpecification,
    WideResourceObservation,
    execute_wide_extension_case,
    merge_wide_evidence,
    validate_wide_evidence,
    WIDE_MUTATION_REASON_CODES,
    wide_evidence_bytes,
    wide_evidence_from_bytes,
    wide_qualification_decision,
    wide_state_projection,
)

from .w40_logical_fixture import W40_LOGICAL_FIXTURE, W40_OWNER_HELPER_INVENTORY
from .w41_domain_fixture import (
    W41_COMMON_DOMAIN_CASES,
    W41_COMMON_LABELS,
    W41_EXTENSION_DOMAIN_CASES,
    W41_EXTENSION_LABELS,
    probe_w41_local_capabilities,
)


def _w40_projection_fixture() -> tuple[
    WideProjectionMap,
    LogicalObjectId,
    LogicalObjectId,
    LogicalObjectId,
    bytes,
    bytes,
    bytes,
    bytes,
]:
    record_id = LogicalObjectId("record-site", 0, "record")
    distinct_id = LogicalObjectId("record-site", 1, "record")
    payload_id = LogicalObjectId("payload-site", 0, "payload")
    record_family = WideFamily(
        "record", 8, 16,
        (
            WideField(0, 0, 4, 4, "signed_integer"),
            WideField(4, 8, 4, 8, "pointer"),
        ),
    )
    payload_family = WideFamily("payload", 16, 16, (), opaque=True)
    projection = WideProjectionMap(
        "wide_data64", "target-identity", "wide-contract", "layout-digest",
        "runtime-contract", ("adapter-symbol",),
        (record_family, payload_family),
        (
            WideObjectExtent(record_id, 0x10000, 0x1_0001_0000, 1),
            WideObjectExtent(distinct_id, 0x12000, 0x2_0001_0000, 1),
            WideObjectExtent(payload_id, 0x11000, 0x1_0001_1000, 1),
        ),
        (0,), (0,),
    )
    source_record = (
        (7).to_bytes(4, "little")
        + (0x11000).to_bytes(4, "little")
    )
    target_record = (
        (7).to_bytes(4, "little")
        + b"\xCC" * 4
        + (0x1_0001_1000).to_bytes(8, "little")
    )
    source_distinct = (9).to_bytes(4, "little") + b"\x00" * 4
    target_distinct = (9).to_bytes(4, "little") + b"\xDD" * 4 + b"\x00" * 8
    payload = b"opaque-payload!!"
    return (
        projection, record_id, distinct_id, payload_id,
        source_record, target_record, source_distinct, target_distinct,
    )


def _source_region(*, end_offset: int = 8) -> SourceRegion:
    return SourceRegion(
        translation_region=TranslationRegion(
            region_id="region-two-instructions",
            kind="instruction_run",
            instruction_ids=("instruction-0", "instruction-1"),
            start_offset=0,
            end_offset=end_offset,
            entry_state="source-entry",
            exit_state="source-exit",
            safe_boundary_evidence=("test-boundary",),
        ),
        instructions=(
            SourceInstructionRange(
                "instruction-0", ByteRange(0, 4), 4, "arm"
            ),
            SourceInstructionRange(
                "instruction-1", ByteRange(4, 8), 4, "arm"
            ),
        ),
    )


def _source_image() -> SourceImage:
    return SourceImage(
        artifact_identity="source-artifact",
        architecture="armv7",
        regions=(
            MappedImageRegion(
                "source-text",
                0,
                b"\x00\x00\xa0\xe1\x01\x00\x80\xe2",
                ("read", "execute"),
            ),
        ),
    )


def _projection() -> StateProjectionDeclaration:
    return StateProjectionDeclaration(
        (
            StateComponentDeclaration(
                "r0", StateComponentClass.ARCHITECTURAL
            ),
            StateComponentDeclaration(
                "ras", StateComponentClass.RUNTIME_CONTRACT
            ),
        )
    )


def _state(*, r0: int = 7) -> ProjectedState:
    return ProjectedState(
        (
            ProjectedStateComponent(
                "r0", StateComponentClass.ARCHITECTURAL, r0
            ),
            ProjectedStateComponent(
                "ras", StateComponentClass.RUNTIME_CONTRACT, ("return",)
            ),
        )
    )


def _target(
    *,
    mappings: tuple[RegionMapping, ...] | None = None,
    runtime_requirements: tuple[RuntimeRequirement, ...] = (),
) -> FrozenTarget:
    return FrozenTarget.create(
        source_artifact_identity="source-artifact",
        source_region_id="region-two-instructions",
        source_instruction_ids=("instruction-0", "instruction-1"),
        backend_label="synthetic-aarch64",
        compatibility_labels=("aarch64", "little-endian"),
        target_bytes=(
            b"\xe0\x03\x00\x2a\x00\x04\x00\x11\xc0\x03\x5f\xd6"
        ),
        executable_ranges=(ByteRange(0, 12),),
        region_mappings=(
            RegionMapping(
                "combined-lowering",
                ("instruction-0", "instruction-1"),
                ByteRange(0, 12),
            ),
        )
        if mappings is None
        else mappings,
        entries=(TargetEntry("entry", 0),),
        exits=(TypedExit("return", "function_return", 12),),
        abi=AbiDeclaration(
            "AAPCS64", 16, "source-entry", "source-exit"
        ),
        state_projection=_projection(),
        memory_requirements=(
            MemoryRequirement(
                "guest-stack", ("read", "write"), ByteRange(0x2000, 0x2100)
            ),
        ),
        relocation_requirements=(
            RelocationRequirement(4, "R_AARCH64_CALL26", "helper"),
        ),
        runtime_requirements=runtime_requirements,
        executor_identity="synthetic-target-executor",
        artifact_identity="existing-object-artifact",
        validation_identity="existing-object-validation",
    )


class _SyntheticSourceExecutor:
    def __init__(self, state: ProjectedState, calls: list[str]) -> None:
        self.state = state
        self.calls = calls

    def execute_source(self, request: ExecutionRequest) -> object:
        self.calls.append("source")
        return self.state


class _SyntheticTargetExecutor:
    def __init__(self, state: ProjectedState, calls: list[str]) -> None:
        self.state = state
        self.calls = calls

    def execute_target(self, request: ExecutionRequest) -> object:
        self.calls.append("target")
        return self.state


class _SyntheticObservationConverter:
    def convert_observation(
        self,
        raw_observation: object,
        *,
        request: ExecutionRequest,
        side: str,
    ) -> BoundaryObservation:
        if not isinstance(raw_observation, ProjectedState):
            raise AssertionError("synthetic executor returned the wrong value")
        return BoundaryObservation(
            side=side,  # type: ignore[arg-type]
            executor_identity=(
                request.source_executor_identity
                if side == "source"
                else request.target.executor_identity
            ),
            entry_id=request.entry_id,
            exit_id="return",
            projected_state=raw_observation,
            memory_effects=("guest-stack",),
        )


class _SyntheticWideExtensionExecutor:
    def __init__(self, observation: WideExtensionRawObservation) -> None:
        self.observation = observation

    def execute_extension(
        self, specification: WideExtensionCaseSpecification
    ) -> WideExtensionRawObservation:
        return self.observation


class VerificationBoundaryTests(unittest.TestCase):
    def test_wide_projection_rejects_code_pointer_fields(self) -> None:
        with self.assertRaisesRegex(VerificationBoundaryError, "WIDE_LAYOUT_INVALID"):
            WideField(0, 0, 4, 8, "code_pointer")
        with self.assertRaisesRegex(VerificationBoundaryError, "WIDE_LAYOUT_INVALID"):
            WideFamily.from_frozen({
                "object_family": "callbacks",
                "armv7_size": 4,
                "aarch64_size": 8,
                "outcome": "wide_data64",
                "fields": [{
                    "armv7_offset": 0,
                    "aarch64_offset": 0,
                    "armv7_width": 4,
                    "aarch64_width": 8,
                    "role": "code_pointer",
                }],
            })

    def test_w41_evidence_keeps_extension_decisions_separate_from_common(self) -> None:
        (
            projection, record_id, distinct_id, payload_id,
            source_record, target_record, source_distinct, target_distinct,
        ) = _w40_projection_fixture()
        payload = b"opaque-payload!!"
        initial_state = WideInitialState(
            (0,) * 13,
            (0,) * 13,
            0,
            0x800000,
            b"\x00" * 4096,
            (
                WideObjectImage(record_id, source_record, target_record),
                WideObjectImage(distinct_id, source_distinct, target_distinct),
                WideObjectImage(payload_id, payload, payload),
            ),
            32,
            "common-case",
        )
        common = WideCaseSpecification(
            "common-case", initial_state, projection, ("logical_equivalence",)
        )
        extension = WideExtensionCaseSpecification(
            "extension-case",
            "target-identity",
            "target-artifact-identity",
            "native-aarch64-diagnostic-v1",
            "runtime-identity",
            ("payload-0", "payload-1", "payload-2"),
            "payload",
            1,
            (0, 15),
            ("aggregate_over_u32", "bounded_touches"),
            8 * 4096,
            "large",
            minimum_live_objects=3,
            require_aggregate_over_u32=True,
        )
        mutation = WideMutationSpecification(
            "truncate-pointer", "pointer-truncation", "common-case",
            "WIDE_POINTER_UNRESOLVED",
        )
        specification = WideQualificationSpecification(
            "direct_rule_wide_data64",
            "source-artifact",
            "target-identity",
            "wide-contract",
            "wide-layouts-" + stable_digest({
                "ledger_version": 3,
                "selected_families": ["record"],
                "object_families": [{
                    "object_family": "record",
                    "outcome": "wide_data64",
                    "fields": [],
                    "stride_facts": [],
                    "allocation_facts": [],
                    "copy_facts": [],
                }],
            }),
            "runtime-contract",
            "native-aarch64-common-v1",
            ("instruction-0",),
            ("instruction-0",),
            (common,),
            (mutation,),
            (),
            (extension,),
        )
        projected = ProjectedState(tuple(
            ProjectedStateComponent(
                item.name, item.classification, 0
            )
            for item in wide_state_projection().components
        ))
        common_evidence = WideCaseEvidence(
            "common-case",
            True,
            common.required_obligations,
            projected,
            projected,
        )
        extension_evidence = WideExtensionCaseEvidence(
            "extension-case",
            "target-identity",
            "target-artifact-identity",
            "native-aarch64-diagnostic-v1",
            "runtime-identity",
            "VERIFIED",
            None,
            None,
            extension.source_object_ids,
            extension.required_logical_effects,
            WideResourceObservation(
                3 * 0x7000_0000,
                3 * 0x7000_0000 + 3 * 4096,
                6,
                6 * 4096,
            ),
            True,
        )
        mutation_evidence = WideMutationEvidence(
            "truncate-pointer", "pointer-truncation", True,
            "WIDE_POINTER_UNRESOLVED",
        )

        def evidence(order: str, extension_case: WideExtensionCaseEvidence):
            return WideQualificationEvidence(
                specification.backend,
                specification,
                (common_evidence,),
                (mutation_evidence,),
                (order,),
                False,
                (extension_case,),
            )

        reverse_extension = replace(
            extension_evidence,
            resources=replace(
                extension_evidence.resources,
                resident_bytes=5 * 4096,
            ),
        )
        merged = merge_wide_evidence(
            evidence("forward", extension_evidence),
            evidence("reverse", reverse_extension),
        )
        promoted = validate_verification_evidence(
            backend="direct_rule_wide_data64",
            records=(merged,),
            wide_specifications=(specification,),
        )
        self.assertEqual(set(promoted), {"target-identity"})
        self.assertEqual(wide_qualification_decision(merged)["status"], "VERIFIED")
        with self.assertRaisesRegex(
            VerificationBoundaryError, "WIDE_ADMITTED_COHORT_MISMATCH"
        ):
            validate_wide_evidence(
                specifications=(replace(
                    specification,
                    admitted_source_instruction_ids=(
                        "instruction-0", "unexecuted-instruction",
                    ),
                ),),
                evidence=(merged,),
            )

        unavailable = replace(
            extension_evidence,
            status="UNAVAILABLE",
            reason_code="WIDE_FIXED_PLACEMENT_UNAVAILABLE",
            short_label="non-replacing fixed placement is unavailable",
            satisfied_logical_effects=(),
            resources=None,
        )
        unavailable_merged = merge_wide_evidence(
            evidence("forward", unavailable),
            evidence("reverse", unavailable),
        )
        self.assertEqual(
            validate_wide_evidence(
                specifications=(specification,), evidence=(unavailable_merged,)
            ),
            {},
        )
        self.assertEqual(
            wide_qualification_decision(unavailable_merged)["status"],
            "UNAVAILABLE",
        )
        report_layouts = {
            "ledger_version": 3,
            "selected_families": ["record"],
            "object_families": [{
                "object_family": "record",
                "outcome": "wide_data64",
                "fields": [],
                "stride_facts": [],
                "allocation_facts": [],
                "copy_facts": [],
            }],
        }
        unavailable_report = build_wide_capability_report(
            wide_plan={
                "address_profile": "wide_data64",
                "status": "frozen",
                "contract_id": "wide-contract",
                "approved_layouts_identity": (
                    "wide-layouts-" + stable_digest(report_layouts)
                ),
                "admitted_instruction_ids": ["instruction-0"],
                "selected_families": ["record"],
                "wide_runtime": {"contract_id": "runtime-contract"},
                "rejected_shapes": [],
                "family_references": [{
                    "object_family": "record", "ledger_version": 3,
                }],
                "functions": [{
                    "function_id": "fixture:function", "status": "admitted",
                }],
                "sites": [],
                "call_edges": [],
                "unresolved": [],
                "admission": {"decision": "ADMIT", "reason_counts": {}},
            },
            layouts=report_layouts,
            runtime_report={
                "status": "passed",
                "contract_id": "runtime-contract",
                "object_sha256": "runtime-identity",
            },
            producer="rules",
            wide_specifications=(specification,),
            wide_evidence=(unavailable_merged,),
        )
        self.assertEqual(unavailable_report["status"], "UNAVAILABLE")
        self.assertEqual(
            unavailable_report["selection"]["address_profile"], "wide_data64"
        )
        self.assertEqual(
            unavailable_report["reason_code"],
            "WIDE_FIXED_PLACEMENT_UNAVAILABLE",
        )
        self.assertEqual(
            unavailable_report["coverage"]["wide_data64"],
            {
                "status": "measured",
                "exact_pcs": 0,
                "predeclared_exact_pcs": 1,
                "promoted_exact_pcs": 0,
            },
        )
        self.assertEqual(
            unavailable_report["runtime"]["high_address_result"],
            "unavailable",
        )

        failed = replace(
            unavailable,
            status="FAILED",
            reason_code="WIDE_POINTER_FLOW_FAILED",
            short_label="high pointer flow failed",
        )
        failed_merged = merge_wide_evidence(
            evidence("forward", failed), evidence("reverse", failed)
        )
        self.assertEqual(wide_qualification_decision(failed_merged)["status"], "FAILED")
        self.assertEqual(
            validate_wide_evidence(
                specifications=(specification,), evidence=(failed_merged,)
            ),
            {},
        )
        failed_report = build_wide_capability_report(
            wide_plan={
                "address_profile": "wide_data64",
                "status": "frozen",
                "contract_id": "wide-contract",
                "approved_layouts_identity": (
                    "wide-layouts-" + stable_digest(report_layouts)
                ),
                "admitted_instruction_ids": ["instruction-0"],
                "selected_families": ["record"],
                "wide_runtime": {"contract_id": "runtime-contract"},
                "rejected_shapes": [],
                "family_references": [{
                    "object_family": "record", "ledger_version": 3,
                }],
                "functions": [{
                    "function_id": "fixture:function", "status": "admitted",
                }],
                "sites": [],
                "call_edges": [],
                "unresolved": [],
                "admission": {"decision": "ADMIT", "reason_counts": {}},
            },
            layouts=report_layouts,
            runtime_report={
                "status": "passed",
                "contract_id": "runtime-contract",
                "object_sha256": "runtime-identity",
            },
            producer="rules",
            wide_specifications=(specification,),
            wide_evidence=(failed_merged,),
        )
        self.assertEqual(failed_report["status"], "FAILED")
        self.assertEqual(
            failed_report["reason_code"], "WIDE_POINTER_FLOW_FAILED"
        )
        self.assertEqual(
            failed_report["coverage"]["wide_data64"]["promoted_exact_pcs"], 0
        )

    def test_w41_extension_observation_is_validated_then_normalized(self) -> None:
        effects = (
            "bounded_samples_are_valid",
            "equal_low_bits_do_not_alias",
            "high_pointer_roundtrip",
        )
        specification = WideExtensionCaseSpecification(
            case_name="extension-contract",
            target_identity="target-identity",
            target_artifact_identity="target-artifact-identity",
            executor_identity="native-aarch64-diagnostic-v1",
            runtime_identity="runtime-identity",
            source_object_ids=("payload-0", "payload-1", "payload-2"),
            family="opaque_payload",
            count=1,
            offsets=(0, 0x6FFF_FFFF),
            required_logical_effects=effects,
            resident_budget_bytes=8 * 4096,
            placement_group="large",
            minimum_live_objects=3,
            require_equal_low_bits=True,
            require_aggregate_over_u32=True,
        )
        placements = tuple(
            WideExtensionPlacement(
                f"payload-{index}", "opaque_payload", 1,
                0x1_1000_0000 + index * 0x1_0000_0000,
                0x7000_0000,
            )
            for index in range(3)
        )
        raw = WideExtensionRawObservation(
            "extension-contract",
            "target-identity",
            "target-artifact-identity",
            "native-aarch64-diagnostic-v1",
            "runtime-identity",
            "VERIFIED",
            None,
            None,
            placements,
            effects,
            WideResourceObservation(
                3 * 0x7000_0000,
                3 * 0x7000_0000 + 3 * 4096,
                6,
                6 * 4096,
            ),
            True,
        )

        evidence = execute_wide_extension_case(
            specification, _SyntheticWideExtensionExecutor(raw)
        )

        self.assertEqual(evidence.status, "VERIFIED")
        self.assertEqual(evidence.source_object_ids, specification.source_object_ids)
        self.assertEqual(evidence.satisfied_logical_effects, effects)
        self.assertFalse(hasattr(evidence, "placements"))
        self.assertFalse(hasattr(evidence, "address"))

    def test_w41_extension_observation_mutations_fail_closed(self) -> None:
        effects = ("equal_low_bits_do_not_alias",)
        specification = WideExtensionCaseSpecification(
            "equal-low-bits",
            "target-identity",
            "target-artifact-identity",
            "native-aarch64-diagnostic-v1",
            "runtime-identity",
            ("record-0", "record-1"),
            "mixed_record",
            1,
            (0, 8),
            effects,
            4 * 4096,
            "fixed",
            require_equal_low_bits=True,
        )
        base = WideExtensionRawObservation(
            "equal-low-bits",
            "target-identity",
            "target-artifact-identity",
            "native-aarch64-diagnostic-v1",
            "runtime-identity",
            "VERIFIED",
            None,
            None,
            (
                WideExtensionPlacement(
                    "record-0", "mixed_record", 1, 0x1_1000_0000, 16
                ),
                WideExtensionPlacement(
                    "record-1", "mixed_record", 1, 0x2_1000_0000, 16
                ),
            ),
            effects,
            WideResourceObservation(32, 8192, 2, 8192),
            True,
        )
        mutations = (
            (
                "wrong executor",
                replace(base, executor_identity="foreign-executor"),
                "WIDE_EXTENSION_BINDING_MISMATCH",
            ),
            (
                "different low bits",
                replace(
                    base,
                    placements=(
                        base.placements[0],
                        replace(base.placements[1], address=0x2_1000_1000),
                    ),
                ),
                "WIDE_EXTENSION_LOW_BITS_DISTINCT_MISSING",
            ),
            (
                "resident budget",
                replace(
                    base,
                    resources=WideResourceObservation(32, 20_480, 2, 20_480),
                ),
                "WIDE_EXTENSION_CONTRACT_FAILED",
            ),
            (
                "incomplete cleanup",
                replace(base, cleanup_complete=False),
                "WIDE_EXTENSION_CONTRACT_FAILED",
            ),
        )
        for label, observation, reason in mutations:
            with self.subTest(mutation=label):
                with self.assertRaisesRegex(VerificationBoundaryError, reason):
                    execute_wide_extension_case(
                        specification,
                        _SyntheticWideExtensionExecutor(observation),
                    )

    def test_w41_unavailable_extension_has_a_reason_and_no_machine_state(self) -> None:
        specification = WideExtensionCaseSpecification(
            "high-dereference",
            "target-identity",
            "target-artifact-identity",
            "native-aarch64-diagnostic-v1",
            "runtime-identity",
            ("payload-0",),
            "opaque_payload",
            1,
            (0,),
            ("high_dereference",),
            4096,
            "small",
        )
        raw = WideExtensionRawObservation(
            "high-dereference",
            "target-identity",
            "target-artifact-identity",
            "native-aarch64-diagnostic-v1",
            "runtime-identity",
            "UNAVAILABLE",
            "WIDE_FIXED_PLACEMENT_UNAVAILABLE",
            "non-replacing fixed placement is unavailable",
            (),
            (),
            None,
            True,
        )

        evidence = execute_wide_extension_case(
            specification, _SyntheticWideExtensionExecutor(raw)
        )

        self.assertEqual(evidence.status, "UNAVAILABLE")
        self.assertEqual(
            evidence.reason_code, "WIDE_FIXED_PLACEMENT_UNAVAILABLE"
        )
        self.assertIsNone(evidence.resources)

    def test_w41_domain_fixture_declares_the_complete_case_matrix(self) -> None:
        self.assertEqual(
            tuple(item.label for item in W41_COMMON_DOMAIN_CASES),
            W41_COMMON_LABELS,
        )
        self.assertEqual(
            tuple(item.label for item in W41_EXTENSION_DOMAIN_CASES),
            W41_EXTENSION_LABELS,
        )
        for case in (*W41_COMMON_DOMAIN_CASES, *W41_EXTENSION_DOMAIN_CASES):
            with self.subTest(case=case.label):
                self.assertTrue(case.source_object_ids)
                self.assertTrue(case.family)
                self.assertGreaterEqual(case.count, 1)
                self.assertTrue(case.source_offsets)
                self.assertEqual(len(case.source_offsets), len(case.target_offsets))
                self.assertTrue(case.expected_logical_effects)
        aggregate = next(
            item for item in W41_EXTENSION_DOMAIN_CASES
            if item.label == "aggregate-reservation-over-u32"
        )
        self.assertGreater(aggregate.logical_bytes, 0xFFFF_FFFF)

    def test_w41_capability_probe_reports_labels_without_mapping(self) -> None:
        capabilities = probe_w41_local_capabilities()
        self.assertEqual(
            tuple(item.name for item in capabilities),
            ("aarch64_runner", "mapping_api"),
        )
        for item in capabilities:
            with self.subTest(capability=item.name):
                self.assertIn(item.availability, {"available", "unavailable"})
                self.assertRegex(item.reason, r"^[A-Z][A-Z0-9_]+$")

    def test_w41_wide_evidence_serialization_is_canonical_and_bound(self) -> None:
        (
            projection, record_id, distinct_id, payload_id,
            source_record, target_record, source_distinct, target_distinct,
        ) = _w40_projection_fixture()
        initial_state = WideInitialState(
            (0,) * 13,
            (0,) * 13,
            0,
            0x800000,
            b"\0" * 4096,
            (
                WideObjectImage(record_id, source_record, target_record),
                WideObjectImage(
                    distinct_id, source_distinct, target_distinct
                ),
                WideObjectImage(
                    payload_id, b"opaque-payload!!", b"opaque-payload!!"
                ),
            ),
            32,
            "serializable",
        )
        case = WideCaseSpecification(
            "serializable", initial_state, projection, ("logical_equivalence",)
        )
        mutation_class, reason_code = WIDE_MUTATION_REASON_CODES[0]
        mutation = WideMutationSpecification(
            "serializable-mutation", mutation_class, "serializable", reason_code
        )
        specification = WideQualificationSpecification(
            "direct_rule_wide_data64",
            "source-artifact",
            "target-identity",
            "wide-contract",
            "wide-layouts-contract",
            "runtime-contract",
            "native-aarch64-common-v1",
            ("instruction-0",),
            ("instruction-0",),
            (case,),
            (mutation,),
            (),
        )
        projected = ProjectedState(tuple(
            ProjectedStateComponent(
                item.name, item.classification, 0
            )
            for item in wide_state_projection().components
        ))
        evidence = WideQualificationEvidence(
            specification.backend,
            specification,
            (WideCaseEvidence(
                "serializable", True, ("logical_equivalence",), projected, projected
            ),),
            (WideMutationEvidence(
                "serializable-mutation", mutation_class, True, reason_code
            ),),
            ("forward", "reverse"),
            False,
        )
        payload = wide_evidence_bytes(evidence)
        restored = wide_evidence_from_bytes(
            payload, expected_specification=specification
        )
        self.assertEqual(restored, evidence)
        self.assertEqual(wide_evidence_bytes(restored), payload)

        with self.assertRaisesRegex(VerificationBoundaryError, "WIDE_EVIDENCE_INVALID"):
            wide_evidence_from_bytes(
                payload + b" ", expected_specification=specification
            )
        record = json.loads(payload.decode("ascii"))
        record["specification"]["target_identity"] = "foreign-target"
        foreign_payload = json.dumps(
            record, sort_keys=True, separators=(",", ":")
        ).encode("ascii")
        with self.assertRaisesRegex(VerificationBoundaryError, "WIDE_EVIDENCE_INVALID"):
            wide_evidence_from_bytes(
                foreign_payload, expected_specification=specification
            )
        promoted_record = json.loads(payload.decode("ascii"))
        promoted_record["claimed_promoted"] = True
        promoted_payload = json.dumps(
            promoted_record, sort_keys=True, separators=(",", ":")
        ).encode("ascii")
        promoted = wide_evidence_from_bytes(
            promoted_payload, expected_specification=specification
        )
        with self.assertRaisesRegex(
            VerificationBoundaryError, "WIDE_PROMOTION_INCOMPLETE"
        ):
            validate_wide_evidence(
                specifications=(specification,), evidence=(promoted,)
            )

    def test_w40_fixture_is_declarative_and_keeps_logical_ids_explicit(self) -> None:
        fixture = W40_LOGICAL_FIXTURE

        self.assertEqual(fixture.pointer_field.source_offset, 4)
        self.assertEqual(fixture.pointer_field.target_offset, 8)
        self.assertEqual(
            tuple(item.object_id for item in fixture.aliases),
            ("payload-0", "payload-0"),
        )
        self.assertEqual(fixture.null_pointer.object_id, None)
        self.assertEqual(fixture.opaque_bytes, b"w40-opaque-payload")
        self.assertEqual(fixture.end_of_object_access.expected, "bounds")
        self.assertEqual(
            tuple(item[0] for item in W40_OWNER_HELPER_INVENTORY),
            (
                "tests.test_verification_boundary",
                "tests.test_rule_verification_adapter",
            ),
        )

    def test_memory_requirement_remains_exact_under_host_rounding(self) -> None:
        logical = ByteRange(0x1800, 0x1C00)
        requirement = MemoryRequirement("data", ("read",), logical)
        mapping = checked_memory_interval(
            logical.start, logical.end - logical.start,
            alignment=16384, upper_bound=0x1_0000_0000,
        )
        self.assertLess(mapping.mapping_start, logical.start)
        self.assertGreater(mapping.mapping_end, logical.end)
        self.assertTrue(requirement.byte_range.contains_range(ByteRange(0x1804, 0x1808)))
        self.assertFalse(requirement.byte_range.contains_range(ByteRange(0x1000, 0x1004)))

    def test_w40_logical_projection_positive_cases(self) -> None:
        (
            projection, record_id, distinct_id, payload_id,
            source_record, target_record, source_distinct, target_distinct,
        ) = _w40_projection_fixture()
        source_payload = b"opaque-payload!!"
        source_images = (
            (record_id, source_record),
            (distinct_id, source_distinct),
            (payload_id, source_payload),
        )
        target_images = (
            (record_id, target_record),
            (distinct_id, target_distinct),
            (payload_id, source_payload),
        )
        source_snapshot = projection.snapshot(
            "source", record_id, source_record,
        )
        target_snapshot = projection.snapshot(
            "target", record_id, target_record,
        )
        source_pointer_field = next(
            item for item in source_snapshot.fields if item.role == "pointer"
        )
        target_pointer_field = next(
            item for item in target_snapshot.fields if item.role == "pointer"
        )

        cases = (
            (
                "same logical pointer at different addresses",
                lambda: self.assertEqual(
                    projection.pointer("source", 0x11000),
                    projection.pointer("target", 0x1_0001_1000),
                ),
            ),
            (
                "offset four to eight field mapping",
                lambda: self.assertEqual(source_snapshot, target_snapshot),
            ),
            (
                "preserved aliases",
                lambda: self.assertEqual(
                    source_pointer_field.value, target_pointer_field.value,
                ),
            ),
            (
                "distinct equal low bits remain distinct",
                lambda: self.assertNotEqual(
                    projection.pointer("target", 0x1_0001_0000),
                    projection.pointer("target", 0x2_0001_0000),
                ),
            ),
            (
                "null pointer",
                lambda: self.assertEqual(
                    projection.pointer("source", 0), LogicalPointer(None),
                ),
            ),
            (
                "opaque bytes",
                lambda: self.assertEqual(
                    projection.snapshots("source", source_images),
                    projection.snapshots("target", target_images),
                ),
            ),
            (
                "end pointer",
                lambda: self.assertEqual(
                    projection.pointer("source", 0x10008, allow_end=True),
                    LogicalPointer(record_id, 8),
                ),
            ),
            (
                "same object pointer difference",
                lambda: self.assertEqual(
                    projection.pointer_difference(
                        "source", 0x10008, 0x10000, element_stride=8,
                    ),
                    8,
                ),
            ),
        )
        for label, assertion in cases:
            with self.subTest(case=label):
                assertion()

    def test_w40_logical_projection_mutations_fail_with_stable_codes(self) -> None:
        (
            projection, record_id, distinct_id, payload_id,
            source_record, target_record, source_distinct, target_distinct,
        ) = _w40_projection_fixture()
        payload = b"opaque-payload!!"

        wrong_field_family = WideFamily(
                "record", 8, 16,
            (
                WideField(0, 0, 4, 4, "signed_integer"),
                WideField(4, 7, 4, 8, "pointer"),
            ),
        )
        wrong_field_projection = replace(
            projection,
            families=(wrong_field_family, projection.family("payload")),
        )
        missing_object_images = (
            (record_id, source_record), (payload_id, payload),
        )
        dead_projection = replace(
            projection,
            objects=tuple(
                replace(item, live=False)
                if item.object_id == record_id else item
                for item in projection.objects
            ),
        )
        wrong_ordinal_id = LogicalObjectId("record-site", 2, "record")
        stale_family_id = LogicalObjectId("record-site", 0, "stale")
        masked_pointer_target = (
            target_record[:8] + (0x11000).to_bytes(8, "little")
        )
        mutations = (
            (
                "wrong field offset",
                lambda: wrong_field_projection.pointer(
                    "target", 0x1_0001_0008,
                ),
                "WIDE_POINTER_INTERIOR",
            ),
            (
                "missing object",
                lambda: projection.snapshots("source", missing_object_images),
                "WIDE_OBJECT_MISSING",
            ),
            (
                "dead object reference",
                lambda: dead_projection.pointer("source", 0x10000),
                "WIDE_POINTER_DEAD",
            ),
            (
                "wrong allocation ordinal",
                lambda: replace(
                    projection,
                    objects=tuple(
                        replace(item, object_id=wrong_ordinal_id)
                        if item.object_id == record_id else item
                        for item in projection.objects
                    ),
                ),
                "WIDE_OBJECT_ORDINAL_INVALID",
            ),
            (
                "stale family",
                lambda: replace(
                    projection,
                    objects=tuple(
                        replace(item, object_id=stale_family_id)
                        if item.object_id == record_id else item
                        for item in projection.objects
                    ),
                ),
                "WIDE_FAMILY_MISMATCH",
            ),
            (
                "masked target pointer",
                lambda: projection.snapshot(
                    "target", record_id, masked_pointer_target,
                ),
                "WIDE_POINTER_UNRESOLVED",
            ),
        )
        for label, operation, code in mutations:
            with self.subTest(mutation=label):
                with self.assertRaisesRegex(
                    VerificationBoundaryError, code,
                ):
                    operation()

    def test_valid_target_mapping_may_cover_multiple_source_instructions(
        self,
    ) -> None:
        target = _target()

        validate_verification_boundary(_source_image(), _source_region(), target)

        self.assertEqual(len(target.region_mappings), 1)
        self.assertEqual(
            target.region_mappings[0].source_instruction_ids,
            ("instruction-0", "instruction-1"),
        )
        self.assertEqual(len(target.target_identity), 64)

    def test_source_instruction_outside_declared_bounds_fails_closed(self) -> None:
        with self.assertRaisesRegex(
            VerificationBoundaryError, "BOUNDARY_SOURCE_BOUNDS"
        ):
            _source_region(end_offset=4)

    def test_absent_target_mapping_fails_closed(self) -> None:
        target = _target(
            mappings=(
                RegionMapping(
                    "partial-lowering",
                    ("instruction-0",),
                    ByteRange(0, 4),
                ),
            )
        )

        with self.assertRaisesRegex(
            VerificationBoundaryError, "BOUNDARY_TARGET_MAPPING_MISSING"
        ):
            validate_verification_boundary(
                _source_image(), _source_region(), target
            )

    def test_runtime_bindings_must_exactly_match_declared_requirements(self) -> None:
        target = _target(
            runtime_requirements=(
                RuntimeRequirement("helper", "helper-contract-v1"),
            )
        )
        base = {
            "source_image": _source_image(),
            "source_region": _source_region(),
            "target": target,
            "entry_id": "entry",
            "initial_state": _state(),
            "initial_projection": _state(),
            "source_executor_identity": "synthetic-source-executor",
        }

        for bindings in (
            (),
            (
                RuntimeBinding("helper", object()),
                RuntimeBinding("undeclared", object()),
            ),
        ):
            with self.subTest(bindings=tuple(item.name for item in bindings)):
                with self.assertRaisesRegex(
                    VerificationBoundaryError,
                    "BOUNDARY_RUNTIME_BINDING_MISMATCH",
                ):
                    ExecutionRequest(runtime_bindings=bindings, **base)

    def test_projected_state_comparison_reports_every_structural_class(self) -> None:
        declaration = StateProjectionDeclaration(
            (
                StateComponentDeclaration(
                    "pc", StateComponentClass.ARCHITECTURAL
                ),
                StateComponentDeclaration(
                    "ras", StateComponentClass.RUNTIME_CONTRACT
                ),
                StateComponentDeclaration(
                    "thread", StateComponentClass.RUNTIME_CONTRACT
                ),
                StateComponentDeclaration(
                    "memory", StateComponentClass.ARCHITECTURAL
                ),
            )
        )
        source = ProjectedState(
            (
                ProjectedStateComponent(
                    "pc", StateComponentClass.ARCHITECTURAL, 4
                ),
                ProjectedStateComponent(
                    "ras", StateComponentClass.ARCHITECTURAL, ("return",)
                ),
                ProjectedStateComponent(
                    "thread", StateComponentClass.RUNTIME_CONTRACT, "tls"
                ),
                ProjectedStateComponent(
                    "source-only", StateComponentClass.ARCHITECTURAL, 1
                ),
            )
        )
        target = ProjectedState(
            (
                ProjectedStateComponent(
                    "pc", StateComponentClass.ARCHITECTURAL, 8
                ),
                ProjectedStateComponent(
                    "ras", StateComponentClass.RUNTIME_CONTRACT, ("return",)
                ),
                ProjectedStateComponent(
                    "memory", StateComponentClass.ARCHITECTURAL, (0, 1)
                ),
                ProjectedStateComponent(
                    "target-only", StateComponentClass.ARCHITECTURAL, 2
                ),
            )
        )

        mismatches = compare_projected_states(
            source, target, declaration=declaration
        )

        self.assertEqual(
            [item.code for item in mismatches],
            [
                "BOUNDARY_COMPONENT_VALUE",
                "BOUNDARY_SOURCE_COMPONENT_CLASSIFICATION",
                "BOUNDARY_TARGET_COMPONENT_MISSING",
                "BOUNDARY_SOURCE_COMPONENT_MISSING",
                "BOUNDARY_SOURCE_COMPONENT_EXTRA",
                "BOUNDARY_TARGET_COMPONENT_EXTRA",
            ],
        )

    def test_synthetic_execution_and_comparison_need_no_cache_or_runtime(self) -> None:
        request = ExecutionRequest(
            source_image=_source_image(),
            source_region=_source_region(),
            target=_target(),
            entry_id="entry",
            initial_state=_state(),
            initial_projection=_state(),
            runtime_bindings=(),
            source_executor_identity="synthetic-source-executor",
        )
        calls: list[str] = []

        result = execute_verification_case(
            request,
            source_executor=_SyntheticSourceExecutor(_state(), calls),
            target_executor=_SyntheticTargetExecutor(_state(), calls),
            observation_converter=_SyntheticObservationConverter(),
            observation_validator=BoundaryObservationValidator(),
        )

        self.assertTrue(result.passed)
        self.assertEqual(calls, ["source", "target"])


if __name__ == "__main__":
    unittest.main()

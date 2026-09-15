from __future__ import annotations

import unittest

from armport.translation_engine import TranslationRegion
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


class VerificationBoundaryTests(unittest.TestCase):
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

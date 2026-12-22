"""Execute one verification case and compare both sides at the frozen boundary."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from .verification_boundary import (
    ExecutionSide, FrozenTarget, ProjectedState, SourceImage, SourceRegion,
    StateProjectionDeclaration, VerificationBoundaryError, _is_immutable_value,
    validate_verification_boundary,
)
from .wide_projection import WideProjectionMap


@dataclass(frozen=True, slots=True)
class RuntimeBinding:
    name: str
    value: object

    def __post_init__(self) -> None:
        if not self.name:
            raise VerificationBoundaryError(
                "BOUNDARY_RUNTIME_BINDING_INVALID", "runtime binding needs a name"
            )


@dataclass(frozen=True, slots=True)
class ExecutionRequest:
    """Complete source/target replay input, including owned initial state."""

    source_image: SourceImage
    source_region: SourceRegion
    target: FrozenTarget
    entry_id: str
    initial_state: object
    initial_projection: ProjectedState
    runtime_bindings: tuple[RuntimeBinding, ...]
    source_executor_identity: str
    wide_projection_map: WideProjectionMap | None = None

    def __post_init__(self) -> None:
        validate_verification_boundary(
            self.source_image, self.source_region, self.target
        )
        if self.wide_projection_map is not None:
            if not isinstance(self.wide_projection_map, WideProjectionMap):
                raise VerificationBoundaryError(
                    "WIDE_PROJECTION_MAP_INVALID", "wide projection map is malformed"
                )
            self.wide_projection_map.validate_target(self.target)
        elif self.target.backend_label == "direct_rule_wide_data64":
            raise VerificationBoundaryError(
                "WIDE_PROJECTION_MAP_MISSING", "wide execution has no logical map"
            )
        if not _is_immutable_value(self.initial_state):
            raise VerificationBoundaryError(
                "BOUNDARY_EXECUTION_STATE_INVALID",
                "initial execution state must be immutable",
            )
        if (
            not self.source_executor_identity
            or self.entry_id not in {item.entry_id for item in self.target.entries}
        ):
            raise VerificationBoundaryError(
                "BOUNDARY_EXECUTION_ENTRY_INVALID",
                "execution entry or source executor is invalid",
            )
        _raise_for_projection_mismatches(
            compare_projected_states(
                self.initial_projection,
                self.initial_projection,
                declaration=self.target.state_projection,
            )
        )
        binding_names = tuple(item.name for item in self.runtime_bindings)
        if (
            not isinstance(self.runtime_bindings, tuple)
            or len(binding_names) != len(set(binding_names))
        ):
            raise VerificationBoundaryError(
                "BOUNDARY_RUNTIME_BINDING_MISMATCH",
                "runtime bindings must be unique",
            )
        required_names = tuple(item.name for item in self.target.runtime_requirements)
        if set(binding_names) != set(required_names):
            raise VerificationBoundaryError(
                "BOUNDARY_RUNTIME_BINDING_MISMATCH",
                "runtime bindings do not match declared requirements",
            )


@dataclass(frozen=True, slots=True)
class BoundaryObservation:
    side: ExecutionSide
    executor_identity: str
    entry_id: str
    exit_id: str
    projected_state: ProjectedState
    memory_effects: tuple[str, ...] = ()
    runtime_effects: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class BoundaryMismatch:
    code: str
    path: str
    source_value: object
    target_value: object


@dataclass(frozen=True, slots=True)
class VerificationCaseResult:
    source_observation: BoundaryObservation
    target_observation: BoundaryObservation
    mismatches: tuple[BoundaryMismatch, ...]

    @property
    def passed(self) -> bool:
        return not self.mismatches


class SourceExecutor(Protocol):
    def execute_source(self, request: ExecutionRequest) -> object:
        """Execute the declared source region from the request's initial state."""


class TargetExecutor(Protocol):
    def execute_target(self, request: ExecutionRequest) -> object:
        """Execute the frozen target from the request's initial state."""


class ObservationConverter(Protocol):
    def convert_observation(
        self,
        raw_observation: object,
        *,
        request: ExecutionRequest,
        side: ExecutionSide,
    ) -> BoundaryObservation:
        """Convert an executor-specific result into the shared observation."""


class ObservationValidator(Protocol):
    def validate_observation(
        self,
        observation: BoundaryObservation,
        *,
        request: ExecutionRequest,
        side: ExecutionSide,
    ) -> None:
        """Fail closed unless one converted observation matches its declaration."""


class BoundaryObservationValidator:
    """Cache/runtime-free validation for shared boundary observations."""

    def validate_observation(
        self,
        observation: BoundaryObservation,
        *,
        request: ExecutionRequest,
        side: ExecutionSide,
    ) -> None:
        if observation.side != side:
            raise VerificationBoundaryError(
                "BOUNDARY_OBSERVATION_SIDE_MISMATCH",
                "observation side disagrees with execution route",
            )
        expected_executor = (
            request.source_executor_identity
            if side == "source"
            else request.target.executor_identity
        )
        if observation.executor_identity != expected_executor:
            raise VerificationBoundaryError(
                "BOUNDARY_OBSERVATION_EXECUTOR_MISMATCH",
                "observation executor is not the declared executor",
            )
        if observation.entry_id != request.entry_id:
            raise VerificationBoundaryError(
                "BOUNDARY_OBSERVATION_ENTRY_MISMATCH",
                "observation entry is not the requested entry",
            )
        if observation.exit_id not in {item.exit_id for item in request.target.exits}:
            raise VerificationBoundaryError(
                "BOUNDARY_OBSERVATION_EXIT_UNDECLARED",
                "observation exit is not declared by the target",
            )
        _raise_for_projection_mismatches(
            compare_projected_states(
                observation.projected_state,
                observation.projected_state,
                declaration=request.target.state_projection,
            )
        )
        memory_names = {item.requirement_id for item in request.target.memory_requirements}
        runtime_names = {item.name for item in request.target.runtime_requirements}
        if (
            len(set(observation.memory_effects)) != len(observation.memory_effects)
            or not set(observation.memory_effects).issubset(memory_names)
        ):
            raise VerificationBoundaryError(
                "BOUNDARY_OBSERVATION_MEMORY_UNDECLARED",
                "observation contains an undeclared memory effect",
            )
        if (
            len(set(observation.runtime_effects)) != len(observation.runtime_effects)
            or not set(observation.runtime_effects).issubset(runtime_names)
        ):
            raise VerificationBoundaryError(
                "BOUNDARY_OBSERVATION_RUNTIME_UNDECLARED",
                "observation contains an undeclared runtime effect",
            )


def compare_projected_states(
    source: ProjectedState,
    target: ProjectedState,
    *,
    declaration: StateProjectionDeclaration,
) -> tuple[BoundaryMismatch, ...]:
    """Compare every declared component and reject structural drift."""

    mismatches: list[BoundaryMismatch] = []
    source_by_name = {item.name: item for item in source.components}
    target_by_name = {item.name: item for item in target.components}
    declaration_by_name = {item.name: item for item in declaration.components}
    for declared in declaration.components:
        source_item = source_by_name.get(declared.name)
        target_item = target_by_name.get(declared.name)
        if source_item is None:
            mismatches.append(
                BoundaryMismatch(
                    "BOUNDARY_SOURCE_COMPONENT_MISSING",
                    f"state.{declared.name}",
                    None,
                    target_item.value if target_item else None,
                )
            )
            continue
        if target_item is None:
            mismatches.append(
                BoundaryMismatch(
                    "BOUNDARY_TARGET_COMPONENT_MISSING",
                    f"state.{declared.name}",
                    source_item.value,
                    None,
                )
            )
            continue
        if source_item.classification is not declared.classification:
            mismatches.append(
                BoundaryMismatch(
                    "BOUNDARY_SOURCE_COMPONENT_CLASSIFICATION",
                    f"state.{declared.name}",
                    source_item.classification.value,
                    declared.classification.value,
                )
            )
        if target_item.classification is not declared.classification:
            mismatches.append(
                BoundaryMismatch(
                    "BOUNDARY_TARGET_COMPONENT_CLASSIFICATION",
                    f"state.{declared.name}",
                    declared.classification.value,
                    target_item.classification.value,
                )
            )
        if (
            source_item.classification is declared.classification
            and target_item.classification is declared.classification
            and source_item.value != target_item.value
        ):
            mismatches.append(
                BoundaryMismatch(
                    "BOUNDARY_COMPONENT_VALUE",
                    f"state.{declared.name}",
                    source_item.value,
                    target_item.value,
                )
            )
    for name in sorted(set(source_by_name) - set(declaration_by_name)):
        mismatches.append(
            BoundaryMismatch(
                "BOUNDARY_SOURCE_COMPONENT_EXTRA",
                f"state.{name}",
                source_by_name[name].value,
                None,
            )
        )
    for name in sorted(set(target_by_name) - set(declaration_by_name)):
        mismatches.append(
            BoundaryMismatch(
                "BOUNDARY_TARGET_COMPONENT_EXTRA",
                f"state.{name}",
                None,
                target_by_name[name].value,
            )
        )
    return tuple(mismatches)


def execute_verification_case(
    request: ExecutionRequest,
    *,
    source_executor: SourceExecutor,
    target_executor: TargetExecutor,
    observation_converter: ObservationConverter,
    observation_validator: ObservationValidator,
) -> VerificationCaseResult:
    """Execute, independently validate, and compare one source/target case."""

    raw_source = source_executor.execute_source(request)
    source_observation = observation_converter.convert_observation(
        raw_source, request=request, side="source"
    )
    observation_validator.validate_observation(
        source_observation, request=request, side="source"
    )
    raw_target = target_executor.execute_target(request)
    target_observation = observation_converter.convert_observation(
        raw_target, request=request, side="target"
    )
    observation_validator.validate_observation(
        target_observation, request=request, side="target"
    )
    mismatches: list[BoundaryMismatch] = []
    if source_observation.exit_id != target_observation.exit_id:
        mismatches.append(
            BoundaryMismatch(
                "BOUNDARY_EXIT_MISMATCH",
                "exit_id",
                source_observation.exit_id,
                target_observation.exit_id,
            )
        )
    mismatches.extend(
        compare_projected_states(
            source_observation.projected_state,
            target_observation.projected_state,
            declaration=request.target.state_projection,
        )
    )
    return VerificationCaseResult(
        source_observation, target_observation, tuple(mismatches)
    )


def _raise_for_projection_mismatches(
    mismatches: tuple[BoundaryMismatch, ...]
) -> None:
    if mismatches:
        raise VerificationBoundaryError(
            "BOUNDARY_STATE_PROJECTION_MISMATCH",
            "projected state does not match its declaration",
        )

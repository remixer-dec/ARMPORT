"""Mproj-free executable boundary contracts for differential verification."""

from __future__ import annotations

from dataclasses import dataclass, fields, is_dataclass
from enum import Enum
from typing import Any, Literal

from .io import stable_digest
from .translation_engine import TranslationRegion


VERIFICATION_BOUNDARY_SCHEMA_VERSION = 1
VERIFICATION_BOUNDARY_CONTRACT_VERSION = "frozen-executable-boundary-v1"

ExecutionSide = Literal["source", "target"]


class VerificationBoundaryError(ValueError):
    """A fail-closed boundary validation error with a stable reason code."""

    def __init__(self, code: str, label: str) -> None:
        self.code = code
        self.label = label
        super().__init__(f"{code}: {label}")


@dataclass(frozen=True, slots=True)
class ByteRange:
    """One nonempty half-open byte range."""

    start: int
    end: int

    def __post_init__(self) -> None:
        if self.start < 0 or self.end <= self.start:
            raise VerificationBoundaryError(
                "BOUNDARY_RANGE_INVALID", "byte range must be nonempty"
            )

    def contains_range(self, value: "ByteRange") -> bool:
        return self.start <= value.start and value.end <= self.end

    def contains_offset(self, value: int) -> bool:
        return self.start <= value < self.end


@dataclass(frozen=True, slots=True)
class MappedImageRegion:
    """Immutable bytes mapped into a source executor address space."""

    name: str
    start: int
    data: bytes
    permissions: tuple[Literal["read", "write", "execute"], ...]
    memory_size: int | None = None

    def __post_init__(self) -> None:
        if (
            not self.name
            or self.start < 0
            or not isinstance(self.data, bytes)
            or not isinstance(self.permissions, tuple)
        ):
            raise VerificationBoundaryError(
                "BOUNDARY_SOURCE_IMAGE_INVALID", "mapped region is incomplete"
            )
        if (
            len(set(self.permissions)) != len(self.permissions)
            or not self.permissions
            or any(
                value not in {"read", "write", "execute"}
                for value in self.permissions
            )
        ):
            raise VerificationBoundaryError(
                "BOUNDARY_SOURCE_IMAGE_INVALID", "mapped permissions are invalid"
            )
        memory_size = len(self.data) if self.memory_size is None else self.memory_size
        if memory_size <= 0 or memory_size < len(self.data):
            raise VerificationBoundaryError(
                "BOUNDARY_SOURCE_IMAGE_INVALID", "mapped extent is invalid"
            )
        object.__setattr__(self, "memory_size", memory_size)
    @property
    def byte_range(self) -> ByteRange:
        assert self.memory_size is not None
        return ByteRange(self.start, self.start + self.memory_size)

    @property
    def data_range(self) -> ByteRange | None:
        if not self.data:
            return None
        return ByteRange(self.start, self.start + len(self.data))


@dataclass(frozen=True, slots=True)
class SourceImage:
    """The immutable source artifact and regions observed by an executor."""

    artifact_identity: str
    architecture: str
    regions: tuple[MappedImageRegion, ...]

    def __post_init__(self) -> None:
        if (
            not self.artifact_identity
            or not self.architecture
            or not isinstance(self.regions, tuple)
            or not self.regions
        ):
            raise VerificationBoundaryError(
                "BOUNDARY_SOURCE_IMAGE_INVALID", "source image is incomplete"
            )
        names = [item.name for item in self.regions]
        if len(names) != len(set(names)):
            raise VerificationBoundaryError(
                "BOUNDARY_SOURCE_IMAGE_INVALID", "mapped region names must be unique"
            )
        _require_nonoverlapping_ranges(
            tuple(item.byte_range for item in self.regions),
            code="BOUNDARY_SOURCE_IMAGE_OVERLAP",
            label="mapped source regions overlap",
        )


@dataclass(frozen=True, slots=True)
class SourceInstructionRange:
    """The exact source bytes owned by one typed source instruction."""

    instruction_id: str
    byte_range: ByteRange
    alignment: int
    isa_mode: str

    def __post_init__(self) -> None:
        size = self.byte_range.end - self.byte_range.start
        if (
            not self.instruction_id
            or not self.isa_mode
            or self.alignment <= 0
            or self.alignment & (self.alignment - 1)
            or self.byte_range.start % self.alignment
            or size % self.alignment
        ):
            raise VerificationBoundaryError(
                "BOUNDARY_SOURCE_INSTRUCTION_INVALID",
                "source instruction range or alignment is invalid",
            )


@dataclass(frozen=True, slots=True)
class SourceRegion:
    """A planned region paired with exact, typed source instruction ranges."""

    translation_region: TranslationRegion
    instructions: tuple[SourceInstructionRange, ...]

    def __post_init__(self) -> None:
        region = self.translation_region
        if (
            not isinstance(self.instructions, tuple)
            or not self.instructions
            or not region.instruction_ids
            or region.start_offset is None
            or region.end_offset is None
            or region.start_offset < 0
            or region.end_offset <= region.start_offset
        ):
            raise VerificationBoundaryError(
                "BOUNDARY_SOURCE_REGION_INVALID", "source region is incomplete"
            )
        instruction_ids = tuple(item.instruction_id for item in self.instructions)
        if (
            len(set(instruction_ids)) != len(instruction_ids)
            or instruction_ids != region.instruction_ids
        ):
            raise VerificationBoundaryError(
                "BOUNDARY_SOURCE_SET_MISMATCH",
                "typed instruction set disagrees with translation region",
            )
        outer = ByteRange(region.start_offset, region.end_offset)
        if any(not outer.contains_range(item.byte_range) for item in self.instructions):
            raise VerificationBoundaryError(
                "BOUNDARY_SOURCE_BOUNDS",
                "source instruction falls outside its translation region",
            )
        ordered_ranges = tuple(item.byte_range for item in self.instructions)
        _require_strictly_ordered_ranges(
            ordered_ranges,
            code="BOUNDARY_SOURCE_BOUNDS",
            label="source instruction ranges overlap or are unordered",
        )
        if (
            ordered_ranges[0].start != outer.start
            or ordered_ranges[-1].end != outer.end
        ):
            raise VerificationBoundaryError(
                "BOUNDARY_SOURCE_BOUNDS",
                "typed instructions do not match the declared outer bounds",
            )


@dataclass(frozen=True, slots=True)
class RegionMapping:
    """Map one or more source instructions onto one target byte range."""

    mapping_id: str
    source_instruction_ids: tuple[str, ...]
    target_range: ByteRange

    def __post_init__(self) -> None:
        if (
            not self.mapping_id
            or not isinstance(self.source_instruction_ids, tuple)
            or not self.source_instruction_ids
            or len(set(self.source_instruction_ids))
            != len(self.source_instruction_ids)
        ):
            raise VerificationBoundaryError(
                "BOUNDARY_TARGET_MAPPING_INVALID", "target mapping is incomplete"
            )


@dataclass(frozen=True, slots=True)
class TargetEntry:
    entry_id: str
    offset: int

    def __post_init__(self) -> None:
        if not self.entry_id or self.offset < 0:
            raise VerificationBoundaryError(
                "BOUNDARY_TARGET_ENTRY_INVALID", "target entry is invalid"
            )


@dataclass(frozen=True, slots=True)
class TypedExit:
    exit_id: str
    kind: str
    offset: int

    def __post_init__(self) -> None:
        if not self.exit_id or not self.kind or self.offset < 0:
            raise VerificationBoundaryError(
                "BOUNDARY_TARGET_EXIT_INVALID", "typed target exit is invalid"
            )


@dataclass(frozen=True, slots=True)
class AbiDeclaration:
    name: str
    stack_alignment: int
    entry_state: str
    exit_state: str

    def __post_init__(self) -> None:
        if (
            not self.name
            or self.stack_alignment <= 0
            or self.stack_alignment & (self.stack_alignment - 1)
            or not self.entry_state
            or not self.exit_state
        ):
            raise VerificationBoundaryError(
                "BOUNDARY_ABI_INVALID", "ABI declaration is incomplete"
            )


class StateComponentClass(str, Enum):
    ARCHITECTURAL = "architectural"
    RUNTIME_CONTRACT = "runtime_contract"


@dataclass(frozen=True, slots=True)
class StateComponentDeclaration:
    name: str
    classification: StateComponentClass

    def __post_init__(self) -> None:
        if not self.name or not isinstance(
            self.classification, StateComponentClass
        ):
            raise VerificationBoundaryError(
                "BOUNDARY_STATE_DECLARATION_INVALID",
                "state component name is required",
            )


@dataclass(frozen=True, slots=True)
class StateProjectionDeclaration:
    components: tuple[StateComponentDeclaration, ...]

    def __post_init__(self) -> None:
        names = [item.name for item in self.components]
        if (
            not isinstance(self.components, tuple)
            or not names
            or len(names) != len(set(names))
        ):
            raise VerificationBoundaryError(
                "BOUNDARY_STATE_DECLARATION_INVALID",
                "state component declarations must be nonempty and unique",
            )


@dataclass(frozen=True, slots=True)
class ProjectedStateComponent:
    name: str
    classification: StateComponentClass
    value: object

    def __post_init__(self) -> None:
        if (
            not self.name
            or not isinstance(self.classification, StateComponentClass)
            or not _is_immutable_value(self.value)
        ):
            raise VerificationBoundaryError(
                "BOUNDARY_PROJECTED_STATE_INVALID",
                "projected state components must be named and immutable",
            )


@dataclass(frozen=True, slots=True)
class ProjectedState:
    components: tuple[ProjectedStateComponent, ...]

    def __post_init__(self) -> None:
        names = [item.name for item in self.components]
        if not isinstance(self.components, tuple) or len(names) != len(set(names)):
            raise VerificationBoundaryError(
                "BOUNDARY_PROJECTED_STATE_INVALID",
                "projected state component names must be unique",
            )


@dataclass(frozen=True, slots=True)
class MemoryRequirement:
    requirement_id: str
    permissions: tuple[Literal["read", "write", "execute"], ...]
    byte_range: ByteRange | None = None
    contract_label: str = "exact-range"

    def __post_init__(self) -> None:
        if (
            not self.requirement_id
            or not isinstance(self.permissions, tuple)
            or not self.permissions
            or not self.contract_label
            or len(set(self.permissions)) != len(self.permissions)
            or any(
                value not in {"read", "write", "execute"}
                for value in self.permissions
            )
        ):
            raise VerificationBoundaryError(
                "BOUNDARY_MEMORY_REQUIREMENT_INVALID",
                "memory requirement is incomplete",
            )


@dataclass(frozen=True, slots=True)
class LogicalMemoryRequirement(MemoryRequirement):
    """Wide-only logical access; physical extents live in WideProjectionMap."""

    logical_family: str = ""
    logical_range: ByteRange | None = None

    def __post_init__(self) -> None:
        super(LogicalMemoryRequirement, self).__post_init__()
        if self.byte_range is not None or not self.logical_family or self.logical_range is None:
            raise VerificationBoundaryError(
                "WIDE_MEMORY_REQUIREMENT_INVALID",
                "logical memory requirement needs a family and exact bounds",
            )


@dataclass(frozen=True, slots=True)
class RelocationRequirement:
    offset: int
    kind: str
    symbol: str | None

    def __post_init__(self) -> None:
        if self.offset < 0 or not self.kind or self.symbol == "":
            raise VerificationBoundaryError(
                "BOUNDARY_RELOCATION_INVALID", "relocation requirement is invalid"
            )


@dataclass(frozen=True, slots=True)
class RuntimeRequirement:
    name: str
    contract_label: str

    def __post_init__(self) -> None:
        if not self.name or not self.contract_label:
            raise VerificationBoundaryError(
                "BOUNDARY_RUNTIME_REQUIREMENT_INVALID",
                "runtime requirement is incomplete",
            )


@dataclass(frozen=True, slots=True)
class FrozenTarget:
    """One artifact-level executable target and its replay requirements."""

    source_artifact_identity: str
    source_region_id: str
    source_instruction_ids: tuple[str, ...]
    backend_label: str
    compatibility_labels: tuple[str, ...]
    target_bytes: bytes
    executable_ranges: tuple[ByteRange, ...]
    region_mappings: tuple[RegionMapping, ...]
    entries: tuple[TargetEntry, ...]
    exits: tuple[TypedExit, ...]
    abi: AbiDeclaration
    state_projection: StateProjectionDeclaration
    memory_requirements: tuple[MemoryRequirement, ...]
    relocation_requirements: tuple[RelocationRequirement, ...]
    runtime_requirements: tuple[RuntimeRequirement, ...]
    executor_identity: str
    artifact_identity: str
    validation_identity: str
    target_identity: str

    @classmethod
    def create(
        cls,
        *,
        source_artifact_identity: str,
        source_region_id: str,
        source_instruction_ids: tuple[str, ...],
        backend_label: str,
        compatibility_labels: tuple[str, ...],
        target_bytes: bytes,
        executable_ranges: tuple[ByteRange, ...],
        region_mappings: tuple[RegionMapping, ...],
        entries: tuple[TargetEntry, ...],
        exits: tuple[TypedExit, ...],
        abi: AbiDeclaration,
        state_projection: StateProjectionDeclaration,
        memory_requirements: tuple[MemoryRequirement, ...] = (),
        relocation_requirements: tuple[RelocationRequirement, ...] = (),
        runtime_requirements: tuple[RuntimeRequirement, ...] = (),
        executor_identity: str,
        artifact_identity: str,
        validation_identity: str,
    ) -> "FrozenTarget":
        values = {
            "source_artifact_identity": source_artifact_identity,
            "source_region_id": source_region_id,
            "source_instruction_ids": source_instruction_ids,
            "backend_label": backend_label,
            "compatibility_labels": compatibility_labels,
            "target_bytes": bytes(target_bytes),
            "executable_ranges": executable_ranges,
            "region_mappings": region_mappings,
            "entries": entries,
            "exits": exits,
            "abi": abi,
            "state_projection": state_projection,
            "memory_requirements": memory_requirements,
            "relocation_requirements": relocation_requirements,
            "runtime_requirements": runtime_requirements,
            "executor_identity": executor_identity,
            "artifact_identity": artifact_identity,
            "validation_identity": validation_identity,
        }
        identity = stable_digest(_frozen_target_identity_body(values))
        return cls(**values, target_identity=identity)

    def __post_init__(self) -> None:
        if (
            not self.source_artifact_identity
            or not self.source_region_id
            or not self.source_instruction_ids
            or not isinstance(self.source_instruction_ids, tuple)
            or len(set(self.source_instruction_ids))
            != len(self.source_instruction_ids)
            or not self.backend_label
            or not self.compatibility_labels
            or not isinstance(self.compatibility_labels, tuple)
            or len(set(self.compatibility_labels))
            != len(self.compatibility_labels)
            or not self.target_bytes
            or not isinstance(self.target_bytes, bytes)
            or not self.executable_ranges
            or not isinstance(self.executable_ranges, tuple)
            or not self.region_mappings
            or not isinstance(self.region_mappings, tuple)
            or not self.entries
            or not isinstance(self.entries, tuple)
            or not self.exits
            or not isinstance(self.exits, tuple)
            or not isinstance(self.memory_requirements, tuple)
            or not isinstance(self.relocation_requirements, tuple)
            or not isinstance(self.runtime_requirements, tuple)
            or not self.executor_identity
            or not self.artifact_identity
            or not self.validation_identity
        ):
            raise VerificationBoundaryError(
                "BOUNDARY_TARGET_INVALID", "frozen target is incomplete"
            )
        target_extent = ByteRange(0, len(self.target_bytes))
        if any(
            not target_extent.contains_range(value)
            for value in self.executable_ranges
        ):
            raise VerificationBoundaryError(
                "BOUNDARY_TARGET_RANGE_INVALID",
                "executable range falls outside target bytes",
            )
        _require_nonoverlapping_ranges(
            self.executable_ranges,
            code="BOUNDARY_TARGET_RANGE_INVALID",
            label="executable ranges overlap",
        )
        _require_unique_names(
            tuple(item.mapping_id for item in self.region_mappings),
            "BOUNDARY_TARGET_MAPPING_INVALID",
            "mapping identifiers must be unique",
        )
        _require_unique_names(
            tuple(item.entry_id for item in self.entries),
            "BOUNDARY_TARGET_ENTRY_INVALID",
            "entry identifiers must be unique",
        )
        _require_unique_names(
            tuple(item.exit_id for item in self.exits),
            "BOUNDARY_TARGET_EXIT_INVALID",
            "exit identifiers must be unique",
        )
        _require_unique_names(
            tuple(item.requirement_id for item in self.memory_requirements),
            "BOUNDARY_MEMORY_REQUIREMENT_INVALID",
            "memory requirement identifiers must be unique",
        )
        _require_unique_names(
            tuple(item.name for item in self.runtime_requirements),
            "BOUNDARY_RUNTIME_REQUIREMENT_INVALID",
            "runtime requirement names must be unique",
        )
        if any(
            not _range_in_ranges(item.target_range, self.executable_ranges)
            for item in self.region_mappings
        ):
            raise VerificationBoundaryError(
                "BOUNDARY_TARGET_MAPPING_INVALID",
                "target mapping is not executable",
            )
        _require_nonoverlapping_ranges(
            tuple(item.target_range for item in self.region_mappings),
            code="BOUNDARY_TARGET_MAPPING_INVALID",
            label="target mappings overlap",
        )
        if any(
            not _offset_in_ranges(item.offset, self.executable_ranges)
            for item in self.entries
        ):
            raise VerificationBoundaryError(
                "BOUNDARY_TARGET_ENTRY_INVALID", "target entry is not executable"
            )
        if any(
            not _offset_in_or_at_end(item.offset, self.executable_ranges)
            for item in self.exits
        ):
            raise VerificationBoundaryError(
                "BOUNDARY_TARGET_EXIT_INVALID",
                "target exit is outside executable ranges",
            )
        if any(item.offset >= len(self.target_bytes) for item in self.relocation_requirements):
            raise VerificationBoundaryError(
                "BOUNDARY_RELOCATION_INVALID",
                "relocation falls outside target bytes",
            )
        expected_identity = stable_digest(
            _frozen_target_identity_body(
                {name: getattr(self, name) for name in _FROZEN_TARGET_BODY_FIELDS}
            )
        )
        if self.target_identity != expected_identity:
            raise VerificationBoundaryError(
                "BOUNDARY_TARGET_IDENTITY_MISMATCH",
                "frozen target identity does not match its contents",
            )


def validate_verification_boundary(
    source_image: SourceImage,
    source_region: SourceRegion,
    target: FrozenTarget,
) -> None:
    """Validate the source/target join without any cache or runtime object."""

    region = source_region.translation_region
    if target.source_artifact_identity != source_image.artifact_identity:
        raise VerificationBoundaryError(
            "BOUNDARY_SOURCE_IDENTITY_MISMATCH",
            "target source identity disagrees with source image",
        )
    if (
        target.source_region_id != region.region_id
        or target.source_instruction_ids != region.instruction_ids
    ):
        raise VerificationBoundaryError(
            "BOUNDARY_SOURCE_SET_MISMATCH",
            "target source set disagrees with source region",
        )
    if (
        target.abi.entry_state != region.entry_state
        or target.abi.exit_state != region.exit_state
    ):
        raise VerificationBoundaryError(
            "BOUNDARY_ABI_STATE_MISMATCH",
            "target ABI state disagrees with source region boundaries",
        )
    executable_source_ranges = tuple(
        item.data_range
        for item in source_image.regions
        if "execute" in item.permissions and item.data_range is not None
    )
    if any(
        not _range_in_ranges(item.byte_range, executable_source_ranges)
        for item in source_region.instructions
    ):
        raise VerificationBoundaryError(
            "BOUNDARY_SOURCE_BOUNDS",
            "source instruction is not inside executable source bytes",
        )
    mapped_ids = tuple(
        instruction_id
        for mapping in target.region_mappings
        for instruction_id in mapping.source_instruction_ids
    )
    if (
        len(mapped_ids) != len(set(mapped_ids))
        or mapped_ids != region.instruction_ids
    ):
        raise VerificationBoundaryError(
            "BOUNDARY_TARGET_MAPPING_MISSING",
            "target mappings do not cover the exact source instruction set",
        )


_FROZEN_TARGET_BODY_FIELDS = (
    "source_artifact_identity",
    "source_region_id",
    "source_instruction_ids",
    "backend_label",
    "compatibility_labels",
    "target_bytes",
    "executable_ranges",
    "region_mappings",
    "entries",
    "exits",
    "abi",
    "state_projection",
    "memory_requirements",
    "relocation_requirements",
    "runtime_requirements",
    "executor_identity",
    "artifact_identity",
    "validation_identity",
)


def _frozen_target_identity_body(values: dict[str, Any]) -> dict[str, Any]:
    def record(value: object) -> object:
        if isinstance(value, bytes):
            return value.hex()
        if isinstance(value, Enum):
            return value.value
        if is_dataclass(value):
            return {
                item.name: record(getattr(value, item.name))
                for item in fields(value)
            }
        if isinstance(value, tuple):
            return [record(item) for item in value]
        return value

    return {
        "schema_version": VERIFICATION_BOUNDARY_SCHEMA_VERSION,
        "contract_version": VERIFICATION_BOUNDARY_CONTRACT_VERSION,
        **{
            name: record(values[name])
            for name in _FROZEN_TARGET_BODY_FIELDS
        },
    }


def _require_nonoverlapping_ranges(
    values: tuple[ByteRange, ...], *, code: str, label: str
) -> None:
    ordered = sorted(values, key=lambda item: (item.start, item.end))
    if any(left.end > right.start for left, right in zip(ordered, ordered[1:])):
        raise VerificationBoundaryError(code, label)


def _require_strictly_ordered_ranges(
    values: tuple[ByteRange, ...], *, code: str, label: str
) -> None:
    if any(left.end > right.start for left, right in zip(values, values[1:])):
        raise VerificationBoundaryError(code, label)
    if list(values) != sorted(values, key=lambda item: (item.start, item.end)):
        raise VerificationBoundaryError(code, label)


def _require_unique_names(
    values: tuple[str, ...], code: str, label: str
) -> None:
    if any(not item for item in values) or len(values) != len(set(values)):
        raise VerificationBoundaryError(code, label)


def _range_in_ranges(value: ByteRange, ranges: tuple[ByteRange, ...]) -> bool:
    return any(item.contains_range(value) for item in ranges)


def _offset_in_ranges(value: int, ranges: tuple[ByteRange, ...]) -> bool:
    return any(item.contains_offset(value) for item in ranges)


def _offset_in_or_at_end(value: int, ranges: tuple[ByteRange, ...]) -> bool:
    return any(item.contains_offset(value) or value == item.end for item in ranges)


def _is_immutable_value(value: object) -> bool:
    if value is None or isinstance(value, (bool, int, float, str, bytes, Enum)):
        return True
    if isinstance(value, tuple):
        return all(_is_immutable_value(item) for item in value)
    if isinstance(value, frozenset):
        return all(_is_immutable_value(item) for item in value)
    if is_dataclass(value):
        parameters = getattr(type(value), "__dataclass_params__", None)
        return bool(parameters and parameters.frozen) and all(
            _is_immutable_value(getattr(value, item.name)) for item in fields(value)
        )
    return False

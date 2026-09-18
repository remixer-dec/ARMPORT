"""Declarative inputs reserved for the W40 logical-object test handoff."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class W40ObjectExtent:
    """One explicitly named logical object and its source/target extents."""

    object_id: str
    family: str
    source_base: int
    source_size: int
    target_base: int
    target_size: int


@dataclass(frozen=True, slots=True)
class W40LogicalPointer:
    """A fixture pointer with an explicit logical identity and raw addresses."""

    label: str
    object_id: str | None
    byte_offset: int
    source_address: int | None
    target_address: int | None


@dataclass(frozen=True, slots=True)
class W40FieldMapping:
    """The source and target location of one logical record field."""

    field_name: str
    role: str
    source_offset: int
    target_offset: int
    source_width: int
    target_width: int
    value_label: str


@dataclass(frozen=True, slots=True)
class W40AccessCase:
    """One declared access used later by boundary and fault cases."""

    object_id: str
    source_offset: int
    target_offset: int
    width: int
    direction: str
    expected: str


@dataclass(frozen=True, slots=True)
class W40LogicalFixture:
    """Addresses are inputs; logical object IDs are the fixture identity."""

    record: W40ObjectExtent
    payload: W40ObjectExtent
    distinct: W40ObjectExtent
    pointer_field: W40FieldMapping
    aliases: tuple[W40LogicalPointer, ...]
    distinct_pointer: W40LogicalPointer
    null_pointer: W40LogicalPointer
    opaque_bytes: bytes
    end_of_object_access: W40AccessCase


W40_LOGICAL_FIXTURE = W40LogicalFixture(
    record=W40ObjectExtent(
        object_id="record-0",
        family="mixed-record",
        source_base=0x0001_0000,
        source_size=8,
        target_base=0x1_0001_0000,
        target_size=16,
    ),
    payload=W40ObjectExtent(
        object_id="payload-0",
        family="opaque-payload",
        source_base=0x0001_1000,
        source_size=16,
        target_base=0x1_0001_1000,
        target_size=16,
    ),
    distinct=W40ObjectExtent(
        object_id="record-1",
        family="mixed-record",
        source_base=0x0001_2000,
        source_size=8,
        target_base=0x2_0001_0000,
        target_size=16,
    ),
    pointer_field=W40FieldMapping(
        field_name="record.payload",
        role="pointer",
        source_offset=4,
        target_offset=8,
        source_width=4,
        target_width=8,
        value_label="alias-a",
    ),
    aliases=(
        W40LogicalPointer(
            label="alias-a",
            object_id="payload-0",
            byte_offset=0,
            source_address=0x0001_1000,
            target_address=0x1_0001_1000,
        ),
        W40LogicalPointer(
            label="alias-b",
            object_id="payload-0",
            byte_offset=0,
            source_address=0x0001_1000,
            target_address=0x1_0001_1000,
        ),
    ),
    distinct_pointer=W40LogicalPointer(
        label="distinct-object",
        object_id="record-1",
        byte_offset=0,
        source_address=0x0001_2000,
        target_address=0x2_0001_0000,
    ),
    null_pointer=W40LogicalPointer(
        label="null",
        object_id=None,
        byte_offset=0,
        source_address=None,
        target_address=None,
    ),
    opaque_bytes=b"w40-opaque-payload",
    end_of_object_access=W40AccessCase(
        object_id="record-0",
        source_offset=8,
        target_offset=16,
        width=1,
        direction="read",
        expected="bounds",
    ),
)


# This is a review index for the existing owner helpers. It is deliberately
# descriptive data rather than a registry used by production verification.
W40_OWNER_HELPER_INVENTORY = (
    (
        "tests.test_verification_boundary",
        (
            ("projection", ("_projection", "_state", "compare_projected_states")),
            ("memory_requirement", ("_target", "MemoryRequirement", "checked_memory_interval")),
            ("fault", ()),
            ("replay", ("execute_verification_case", "_SyntheticSourceExecutor", "_SyntheticTargetExecutor")),
        ),
    ),
    (
        "tests.test_rule_verification_adapter",
        (
            ("projection", ("DirectRuleObservationConverter", "BoundaryObservationValidator")),
            ("memory_requirement", ("_memory_state", "MappedImageRegion", "DirectRuleExecutors")),
            ("fault", ("DirectRuleObservationConverter", "test_memory_semantic_mutants_and_fault_observation_mutations_are_detected")),
            ("replay", ("execute_direct_rule_evidence_shard", "merge_direct_rule_evidence", "replay_direct_rule_evidence")),
        ),
    ),
)

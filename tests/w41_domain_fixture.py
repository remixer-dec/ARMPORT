"""Declarative W41 common/extension-domain inputs and read-only probes.

These records are preparation inputs for the W41 harness. They describe
logical objects and expected effects only; they do not allocate memory or
turn host addresses into qualification evidence.
"""

from __future__ import annotations

import ctypes
import platform
from dataclasses import dataclass
from typing import Literal


W41Domain = Literal["common", "extension"]


@dataclass(frozen=True, slots=True)
class W41DomainCase:
    """One declared W41 case, independent of any executor implementation."""

    label: str
    domain: W41Domain
    source_object_ids: tuple[str, ...]
    family: str
    count: int
    source_offsets: tuple[int, ...]
    target_offsets: tuple[int, ...]
    expected_logical_effects: tuple[str, ...]
    logical_bytes: int = 0


@dataclass(frozen=True, slots=True)
class W41Capability:
    """A bounded availability label from a read-only local capability probe."""

    name: str
    availability: Literal["available", "unavailable"]
    reason: str


W41_COMMON_DOMAIN_CASES = (
    W41DomainCase(
        "mixed-scalar-pointer-record", "common", ("record-0",),
        "mixed_record", 1, (0, 4), (0, 8),
        ("scalar_preserved", "pointer_identity_preserved"), 8,
    ),
    W41DomainCase(
        "pointer-array", "common", ("pointer-table-0",),
        "pointer_table", 3, (0, 4, 8), (0, 8, 16),
        ("element_order_preserved", "each_pointer_resolved"), 12,
    ),
    W41DomainCase(
        "record-stride", "common", ("record-array-0",),
        "mixed_record", 2, (0, 4, 8, 12), (0, 8, 16, 24),
        ("element_stride_preserved", "second_record_resolved"), 16,
    ),
    W41DomainCase(
        "two-live-aliases", "common", ("payload-0",),
        "opaque_payload", 1, (0, 0), (0, 0),
        ("aliases_share_logical_object", "alias_writes_are_visible"), 16,
    ),
    W41DomainCase(
        "null-failure", "common", ("record-0",),
        "mixed_record", 1, (4,), (8,),
        ("null_remains_null", "failure_preserves_state"), 8,
    ),
    W41DomainCase(
        "high-target-pointer", "common", ("payload-0",),
        "opaque_payload", 1, (0,), (0,),
        ("source_low_pointer_maps_to_target_pointer",), 16,
    ),
    W41DomainCase(
        "field-store-reload", "common", ("record-0", "payload-0"),
        "mixed_record", 1, (4,), (8,),
        ("stored_pointer_reloads_as_same_logical_object",), 24,
    ),
    W41DomainCase(
        "direct-call-argument-return", "common", ("record-0",),
        "mixed_record", 1, (0, 4), (0, 8),
        ("argument_pointer_preserved", "return_pointer_preserved"), 8,
    ),
    W41DomainCase(
        "resize-free", "common", ("payload-0",),
        "opaque_payload", 1, (0, 16), (0, 16),
        ("prefix_contents_preserved", "object_released"), 16,
    ),
    W41DomainCase(
        "opaque-payload-bytes", "common", ("payload-0",),
        "opaque_payload", 1, (0, 16), (0, 16),
        ("opaque_bytes_preserved",), 16,
    ),
    W41DomainCase(
        "logical-bounds-faults", "common", ("record-0",),
        "mixed_record", 1, (8,), (16,),
        ("end_access_is_bounds_fault", "in_object_access_remains_valid"), 8,
    ),
)


W41_EXTENSION_DOMAIN_CASES = (
    W41DomainCase(
        "high-dereference", "extension", ("high-payload-0",),
        "opaque_payload", 1, (0,), (0,),
        ("dereference_above_u32_succeeds",), 64,
    ),
    W41DomainCase(
        "equal-low-bits-distinct-objects", "extension",
        ("high-record-0", "high-record-1"), "mixed_record", 1,
        (0, 4), (0, 8),
        ("equal_low_bits_do_not_alias", "object_ids_remain_distinct"), 16,
    ),
    W41DomainCase(
        "aggregate-reservation-over-u32", "extension",
        ("high-payload-0", "high-payload-1", "high-payload-2"),
        "opaque_payload", 1, (0, 0x6FFF_FFFF), (0, 0x6FFF_FFFF),
        ("aggregate_logical_extent_exceeds_u32", "bounded_samples_are_valid"),
        3 * 0x7000_0000,
    ),
    W41DomainCase(
        "high-pointer-through-array", "extension", ("high-table-0",),
        "pointer_table", 3, (0, 4, 8), (0, 8, 16),
        ("high_pointer_survives_array_storage", "array_order_preserved"), 24,
    ),
    W41DomainCase(
        "high-pointer-through-mixed-field", "extension",
        ("high-record-0", "high-payload-0"), "mixed_record", 1,
        (4,), (8,),
        ("high_pointer_survives_field_storage", "field_reload_preserves_identity"),
        80,
    ),
    W41DomainCase(
        "high-pointer-direct-call-return", "extension", ("high-record-0",),
        "mixed_record", 1, (0, 4), (0, 8),
        ("high_pointer_survives_call_argument", "high_pointer_survives_return"),
        16,
    ),
    W41DomainCase(
        "high-pointer-resize-free", "extension", ("high-payload-0",),
        "opaque_payload", 1, (0, 0x40), (0, 0x40),
        ("resize_preserves_prefix", "high_object_is_freed"), 64,
    ),
    W41DomainCase(
        "bounded-three-reservation-touches", "extension",
        ("high-payload-0", "high-payload-1", "high-payload-2"),
        "opaque_payload", 1, (0, 0x6FFF_FFFF), (0, 0x6FFF_FFFF),
        ("begin_samples_match", "end_samples_match", "bounds_are_enforced"),
        3 * 0x7000_0000,
    ),
    W41DomainCase(
        "resource-accounting", "extension",
        ("high-payload-0", "high-payload-1", "high-payload-2"),
        "opaque_payload", 1, (0, 0x6FFF_FFFF), (0, 0x6FFF_FFFF),
        ("requested_reserved_touched_resident_are_separate",),
        3 * 0x7000_0000,
    ),
)


W41_COMMON_LABELS = (
    "mixed-scalar-pointer-record",
    "pointer-array",
    "record-stride",
    "two-live-aliases",
    "null-failure",
    "high-target-pointer",
    "field-store-reload",
    "direct-call-argument-return",
    "resize-free",
    "opaque-payload-bytes",
    "logical-bounds-faults",
)
W41_EXTENSION_LABELS = (
    "high-dereference",
    "equal-low-bits-distinct-objects",
    "aggregate-reservation-over-u32",
    "high-pointer-through-array",
    "high-pointer-through-mixed-field",
    "high-pointer-direct-call-return",
    "high-pointer-resize-free",
    "bounded-three-reservation-touches",
    "resource-accounting",
)


def probe_w41_local_capabilities() -> tuple[W41Capability, ...]:
    """Check only local labels needed before W41 harness construction.

    Loading libc and looking up symbols is read-only. This intentionally does
    not invoke a mapping API, reserve address space, or inspect a host pointer.
    """

    machine = platform.machine().lower()
    runner = (
        W41Capability("aarch64_runner", "available", "AARCH64_HOST_RUNNER")
        if machine in {"aarch64", "arm64"}
        else W41Capability("aarch64_runner", "unavailable", "HOST_NOT_AARCH64")
    )
    if platform.system().lower() != "linux":
        mapping = W41Capability(
            "mapping_api", "unavailable", "MAPPING_API_OS_UNSUPPORTED"
        )
    else:
        libc = ctypes.CDLL(None)
        symbols = ("mmap", "munmap", "mincore")
        symbols_present = all(
            getattr(libc, name, None) is not None for name in symbols
        )
        mapping = W41Capability(
            "mapping_api",
            "available" if symbols_present else "unavailable",
            "MAPPING_API_SYMBOLS_PRESENT"
            if symbols_present else "MAPPING_API_SYMBOL_UNAVAILABLE",
        )
    return runner, mapping

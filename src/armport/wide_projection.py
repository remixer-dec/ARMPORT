"""Logical object projection for the admitted wide data profile.

This module owns representation comparison.  Raw addresses remain executor
inputs; object IDs and frozen family layouts define the comparison domain.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, replace
from typing import Literal

from .verification_boundary import (
    FrozenTarget,
    LogicalMemoryRequirement,
    VerificationBoundaryError,
)

Side = Literal["source", "target"]
_POINTER_FIELD_ROLES = {"pointer"}


def _fail(code: str, label: str) -> None:
    raise VerificationBoundaryError(code, label)


@dataclass(frozen=True, slots=True)
class LogicalObjectId:
    allocation_site: str
    allocation_ordinal: int
    family: str

    def __post_init__(self) -> None:
        if (not isinstance(self.allocation_site, str) or not self.allocation_site
                or type(self.allocation_ordinal) is not int
                or self.allocation_ordinal < 0
                or not isinstance(self.family, str) or not self.family):
            _fail("WIDE_OBJECT_ID_INVALID", "logical object identity is incomplete")


@dataclass(frozen=True, slots=True)
class LogicalPointer:
    object_id: LogicalObjectId | None
    byte_offset: int = 0

    def __post_init__(self) -> None:
        if ((self.object_id is not None and not isinstance(self.object_id, LogicalObjectId))
                or type(self.byte_offset) is not int or self.byte_offset < 0
                or (self.object_id is None and self.byte_offset)):
            _fail("WIDE_POINTER_INVALID", "logical pointer is malformed")


@dataclass(frozen=True, slots=True)
class LogicalFieldValue:
    source_field_offset: int
    role: str
    value: int | LogicalPointer

    def __post_init__(self) -> None:
        if (type(self.source_field_offset) is not int
                or self.source_field_offset < 0
                or self.role not in {
                    "pointer", "signed_integer", "unsigned_integer", "size",
                    "code_pointer",
                }
                or not isinstance(self.value, LogicalPointer)
                and (type(self.value) is not int or self.value < 0)):
            _fail("WIDE_FIELD_VALUE_INVALID", "logical field value is malformed")


@dataclass(frozen=True, slots=True)
class LogicalObjectSnapshot:
    object_id: LogicalObjectId
    family: str
    logical_length: int
    element_count: int
    fields: tuple[LogicalFieldValue, ...]
    opaque_ranges: tuple[tuple[int, bytes], ...]
    permissions: tuple[str, ...]
    live: bool

    def __post_init__(self) -> None:
        opaque_ranges: list[tuple[int, int]] = []
        opaque_valid = isinstance(self.opaque_ranges, tuple)
        if opaque_valid:
            for item in self.opaque_ranges:
                if (not isinstance(item, tuple) or len(item) != 2
                        or type(item[0]) is not int
                        or not isinstance(item[1], bytes)):
                    opaque_valid = False
                    break
                opaque_ranges.append((item[0], item[0] + len(item[1])))
        if (not isinstance(self.object_id, LogicalObjectId)
                or self.family != self.object_id.family
                or type(self.logical_length) is not int
                or self.logical_length <= 0
                or type(self.element_count) is not int
                or self.element_count <= 0
                or not isinstance(self.fields, tuple)
                or not all(isinstance(item, LogicalFieldValue)
                           for item in self.fields)
                or tuple(sorted(
                    self.fields, key=lambda item: item.source_field_offset
                )) != self.fields
                or len({item.source_field_offset for item in self.fields})
                != len(self.fields)
                or not opaque_valid
                or any(start < 0 or end > self.logical_length
                       for start, end in opaque_ranges)
                or any(left[1] > right[0]
                       for left, right in zip(opaque_ranges, opaque_ranges[1:]))
                or not isinstance(self.permissions, tuple)
                or not self.permissions
                or len(set(self.permissions)) != len(self.permissions)
                or any(item not in {"read", "write"}
                       for item in self.permissions)
                or type(self.live) is not bool):
            _fail("WIDE_SNAPSHOT_INVALID", "logical object snapshot is malformed")


@dataclass(frozen=True, slots=True)
class WideLifecycleEvent:
    """One side's observed allocator transition, in execution order."""

    operation: Literal["allocate", "resize", "free"]
    object_id: LogicalObjectId
    old_address: int | None
    new_address: int | None
    element_count: int
    success: bool

    def __post_init__(self) -> None:
        if (self.operation not in {"allocate", "resize", "free"}
                or not isinstance(self.object_id, LogicalObjectId)
                or self.old_address is not None and type(self.old_address) is not int
                or self.new_address is not None and type(self.new_address) is not int
                or type(self.element_count) is not int or self.element_count <= 0
                or type(self.success) is not bool):
            _fail("WIDE_LIFECYCLE_INVALID", "runtime event is malformed")


@dataclass(frozen=True, slots=True)
class LogicalLifecycleEvent:
    operation: str
    object_id: LogicalObjectId
    old_pointer: LogicalPointer | None
    new_pointer: LogicalPointer | None
    element_count: int
    success: bool

    def __post_init__(self) -> None:
        if (self.operation not in {"allocate", "resize", "free"}
                or not isinstance(self.object_id, LogicalObjectId)
                or self.old_pointer is not None
                and not isinstance(self.old_pointer, LogicalPointer)
                or self.new_pointer is not None
                and not isinstance(self.new_pointer, LogicalPointer)
                or type(self.element_count) is not int
                or self.element_count <= 0
                or type(self.success) is not bool):
            _fail("WIDE_LIFECYCLE_INVALID", "logical runtime event is malformed")


@dataclass(frozen=True, slots=True)
class WideField:
    source_offset: int
    target_offset: int
    source_width: int
    target_width: int
    role: str

    def __post_init__(self) -> None:
        if (type(self.source_offset) is not int or self.source_offset < 0
                or type(self.target_offset) is not int or self.target_offset < 0
                or type(self.source_width) is not int or self.source_width <= 0
                or type(self.target_width) is not int or self.target_width <= 0
                or self.role not in {"pointer", "signed_integer", "unsigned_integer", "size"}):
            _fail("WIDE_LAYOUT_INVALID", "field declaration is malformed")


@dataclass(frozen=True, slots=True)
class WideFamily:
    name: str
    source_stride: int
    target_stride: int
    fields: tuple[WideField, ...]
    opaque: bool = False

    def __post_init__(self) -> None:
        if (not isinstance(self.name, str) or not self.name
                or type(self.source_stride) is not int
                or self.source_stride <= 0 or type(self.target_stride) is not int
                or self.target_stride <= 0 or not isinstance(self.fields, tuple)
                or not all(isinstance(item, WideField) for item in self.fields)
                or type(self.opaque) is not bool
                or tuple(sorted(self.fields, key=lambda item: item.source_offset)) != self.fields):
            _fail("WIDE_LAYOUT_INVALID", "family declaration is malformed")
        source_end = target_end = 0
        for field in self.fields:
            if (field.source_offset < source_end or field.target_offset < target_end
                    or field.source_offset + field.source_width > self.source_stride
                    or field.target_offset + field.target_width > self.target_stride
                    or field.role in _POINTER_FIELD_ROLES
                    and (field.source_width, field.target_width) != (4, 8)
                    or field.role not in _POINTER_FIELD_ROLES
                    and field.source_width != field.target_width):
                _fail("WIDE_LAYOUT_INVALID", "family field map is inconsistent")
            source_end = field.source_offset + field.source_width
            target_end = field.target_offset + field.target_width
        if self.opaque and (self.fields or self.source_stride != self.target_stride):
            _fail("WIDE_LAYOUT_INVALID", "opaque family has a layout conversion")

    @classmethod
    def from_frozen(cls, value: dict[str, object]) -> "WideFamily":
        try:
            name = value["object_family"]
            source_stride = value["armv7_size"]
            target_stride = value["aarch64_size"]
            fields = tuple(
                WideField(
                    item["armv7_offset"], item["aarch64_offset"],
                    item["armv7_width"], item["aarch64_width"], item["role"],
                )
                for item in value["fields"]
            )
            opaque = value["outcome"] == "opaque"
        except (KeyError, TypeError) as error:
            raise VerificationBoundaryError(
                "WIDE_LAYOUT_INVALID", "frozen family is incomplete"
            ) from error
        if not fields and not opaque and source_stride != target_stride:
            stride_pairs = {
                (item.get("armv7_stride"), item.get("aarch64_stride"))
                for item in value.get("stride_facts", [])
                if isinstance(item, dict) and item.get("role") == "pointer_array"
            }
            if stride_pairs == {(4, 8)} and source_stride % 4 == 0 and target_stride == source_stride * 2:
                fields = tuple(WideField(index * 4, index * 8, 4, 8, "pointer")
                               for index in range(source_stride // 4))
        if (not isinstance(name, str) or not name
                or type(source_stride) is not int or source_stride <= 0
                or type(target_stride) is not int or target_stride <= 0
                or not isinstance(opaque, bool)):
            _fail("WIDE_LAYOUT_INVALID", "family geometry is malformed")
        source_end = target_end = 0
        for field in sorted(fields, key=lambda item: item.source_offset):
            if (field.role not in {"pointer", "signed_integer", "unsigned_integer", "size"}
                    or min(field.source_offset, field.target_offset) < 0
                    or min(field.source_width, field.target_width) <= 0
                    or field.source_offset < source_end
                    or field.target_offset < target_end
                    or field.source_offset + field.source_width > source_stride
                    or field.target_offset + field.target_width > target_stride
                    or (field.role in _POINTER_FIELD_ROLES
                        and (field.source_width, field.target_width) != (4, 8))
                    or (field.role not in _POINTER_FIELD_ROLES
                        and field.source_width != field.target_width)):
                _fail("WIDE_LAYOUT_INVALID", "family field map is inconsistent")
            source_end = field.source_offset + field.source_width
            target_end = field.target_offset + field.target_width
        if opaque and (fields or source_stride != target_stride):
            _fail("WIDE_LAYOUT_INVALID", "opaque family has a layout conversion")
        if not opaque and source_stride != target_stride and not fields:
            _fail("WIDE_LAYOUT_INVALID", "changed layout has no field or pointer-array map")
        return cls(name, source_stride, target_stride, tuple(sorted(fields, key=lambda item: item.source_offset)), opaque)


@dataclass(frozen=True, slots=True)
class WideObjectExtent:
    object_id: LogicalObjectId
    source_base: int
    target_base: int
    element_count: int
    permissions: tuple[str, ...] = ("read", "write")
    live: bool = True

    def __post_init__(self) -> None:
        if (not isinstance(self.object_id, LogicalObjectId)
                or type(self.source_base) is not int or type(self.target_base) is not int
                or not 0 < self.source_base < 0x1_0000_0000
                or self.target_base < 0x1_0000_0000
                or type(self.element_count) is not int or self.element_count <= 0
                or not self.permissions or len(set(self.permissions)) != len(self.permissions)
                or any(item not in {"read", "write"} for item in self.permissions)
                or type(self.live) is not bool):
            _fail("WIDE_EXTENT_INVALID", "logical extent is malformed")


@dataclass(frozen=True, slots=True)
class WideProjectionMap:
    profile: str
    target_identity: str
    wide_contract_id: str
    layout_contract_digest: str
    runtime_contract: str
    adapter_symbols: tuple[str, ...]
    families: tuple[WideFamily, ...]
    objects: tuple[WideObjectExtent, ...]
    entry_pointer_registers: tuple[int, ...] = ()
    exit_pointer_registers: tuple[int, ...] = ()

    def __post_init__(self) -> None:
        if (self.profile != "wide_data64"
                or not all(isinstance(item, str) and item for item in (
                    self.target_identity, self.wide_contract_id,
                    self.layout_contract_digest, self.runtime_contract,
                ))
                or not isinstance(self.adapter_symbols, tuple)
                or not all(isinstance(item, str) and item for item in self.adapter_symbols)
                or len(set(self.adapter_symbols)) != len(self.adapter_symbols)
                or not isinstance(self.families, tuple) or not self.families
                or not all(isinstance(item, WideFamily) for item in self.families)
                or len({item.name for item in self.families}) != len(self.families)
                or not isinstance(self.objects, tuple) or not self.objects
                or not all(isinstance(item, WideObjectExtent) for item in self.objects)
                or len({item.object_id for item in self.objects}) != len(self.objects)
                or not isinstance(self.entry_pointer_registers, tuple)
                or not isinstance(self.exit_pointer_registers, tuple)
                or len(set(self.entry_pointer_registers)) != len(self.entry_pointer_registers)
                or len(set(self.exit_pointer_registers)) != len(self.exit_pointer_registers)
                or any(type(index) is not int or not 0 <= index < 13
                       for index in (*self.entry_pointer_registers,
                                     *self.exit_pointer_registers))):
            _fail("WIDE_PROJECTION_MAP_INVALID", "projection declaration is incomplete")
        families = {item.name: item for item in self.families}
        ordinals_by_site: dict[str, list[int]] = {}
        for item in self.objects:
            ordinals_by_site.setdefault(
                item.object_id.allocation_site, []
            ).append(item.object_id.allocation_ordinal)
        if any(
            sorted(ordinals) != list(range(len(ordinals)))
            for ordinals in ordinals_by_site.values()
        ):
            _fail(
                "WIDE_OBJECT_ORDINAL_INVALID",
                "allocation ordinals are not contiguous within their site",
            )
        for side in ("source", "target"):
            intervals = []
            for item in self.objects:
                family = families.get(item.object_id.family)
                if family is None:
                    _fail("WIDE_FAMILY_MISMATCH", "object family is absent from the frozen map")
                if not item.live:
                    continue
                base = item.source_base if side == "source" else item.target_base
                size = item.element_count * (family.source_stride if side == "source" else family.target_stride)
                if side == "source" and base + size > 0x1_0000_0000:
                    _fail("WIDE_EXTENT_INVALID", "source extent exceeds ARM32 space")
                if side == "target" and base + size > 0x1_0000_0000_0000_0000:
                    _fail("WIDE_EXTENT_INVALID", "target extent exceeds AArch64 space")
                intervals.append((base, base + size))
            intervals.sort()
            if any(left[1] >= right[0] for left, right in zip(intervals, intervals[1:])):
                _fail(
                    "WIDE_EXTENT_AMBIGUOUS",
                    "logical object extents overlap or share an end pointer",
                )

    def validate_target(self, target: FrozenTarget) -> None:
        if target.backend_label != "direct_rule_wide_data64" or target.target_identity != self.target_identity:
            _fail("WIDE_PROJECTION_TARGET_MISMATCH", "map names another frozen target")
        try:
            validation = json.loads(target.validation_identity)
            plan = validation["wide_plan"]
            layout = validation["layout_facts"]
            from .io import stable_digest
            from .wide_runtime import WIDE_RUNTIME_CONTRACT_VERSION
            expected_adapters = tuple(sorted({
                str(item["target_symbol"]) for item in plan.get("call_edges", [])
                if item.get("boundary_class") in {"native_pointer_only", "native_layout_adapter", "bounded_low_copy_or_handle"}
            }))
            expected_families = tuple(sorted(
                (WideFamily.from_frozen(item) for item in layout),
                key=lambda item: item.name,
            ))
        except (KeyError, TypeError, ValueError) as error:
            raise VerificationBoundaryError(
                "WIDE_PROJECTION_TARGET_MISMATCH", "wide target validation is incomplete"
            ) from error
        if (self.wide_contract_id != validation.get("wide_contract_id")
                or self.layout_contract_digest != stable_digest(layout)
                or plan.get("wide_runtime", {}).get("contract_version")
                != WIDE_RUNTIME_CONTRACT_VERSION
                or plan.get("wide_runtime", {}).get("contract_id")
                != self.runtime_contract
                or self.adapter_symbols != expected_adapters
                or self.families != expected_families):
            _fail("WIDE_PROJECTION_TARGET_MISMATCH", "map disagrees with frozen wide contracts")
        try:
            roles = validation["pointer_registers"]
            expected_entry_registers = tuple(roles["entry"])
            expected_exit_registers = tuple(roles["exit"])
        except (KeyError, TypeError) as error:
            raise VerificationBoundaryError(
                "WIDE_PROJECTION_TARGET_MISMATCH",
                "target omits its pointer register projection",
            ) from error
        if (self.entry_pointer_registers != expected_entry_registers
                or self.exit_pointer_registers != expected_exit_registers):
            _fail("WIDE_PROJECTION_COMPONENT_MISSING", "pointer register set is incomplete")
        names = {item.name for item in self.families}
        if any(item.object_id.family not in names for item in self.objects):
            _fail("WIDE_FAMILY_MISMATCH", "object uses an undeclared family")
        for requirement in target.memory_requirements:
            if requirement.requirement_id.startswith("memory:"):
                if not isinstance(requirement, LogicalMemoryRequirement):
                    _fail("WIDE_MEMORY_REQUIREMENT_INVALID", "wide access lacks logical bounds")
                family = self.family(requirement.logical_family)
                assert requirement.logical_range is not None
                if (requirement.logical_range.start < 0
                        or requirement.logical_range.end > family.source_stride):
                    _fail("WIDE_MEMORY_REQUIREMENT_INVALID", "logical access exceeds its family")
        declared = {item.name for item in target.state_projection.components}
        required = {
            "logical_memory",
            *(f"guest_r{index}" for index in {
                *self.entry_pointer_registers, *self.exit_pointer_registers
            }),
        }
        if not required.issubset(declared):
            _fail("WIDE_PROJECTION_COMPONENT_MISSING", "pointer or memory component is undeclared")

    def family(self, name: str) -> WideFamily:
        for item in self.families:
            if item.name == name:
                return item
        _fail("WIDE_FAMILY_MISMATCH", "object family is absent")

    def pointer(self, side: Side, address: int, *, allow_end: bool = False) -> LogicalPointer:
        if side not in {"source", "target"}:
            _fail("WIDE_SIDE_INVALID", "projection side is invalid")
        if type(address) is not int or address < 0 or address > (0xFFFFFFFF if side == "source" else 0xFFFFFFFFFFFFFFFF):
            _fail("WIDE_POINTER_INVALID", "raw pointer is outside its address width")
        if address == 0:
            return LogicalPointer(None)
        interior = []
        endings = []
        for item in self.objects:
            if not item.live:
                continue
            family = self.family(item.object_id.family)
            base = item.source_base if side == "source" else item.target_base
            size = item.element_count * (family.source_stride if side == "source" else family.target_stride)
            if base <= address < base + size:
                interior.append((item, address - base))
            elif allow_end and address == base + size:
                endings.append((item, size))
        matches = interior or endings
        if len(matches) != 1:
            dead_match = any(
                not item.live
                and (item.source_base if side == "source" else item.target_base)
                <= address
                <= (item.source_base if side == "source" else item.target_base)
                + item.element_count
                * (self.family(item.object_id.family).source_stride
                   if side == "source" else self.family(item.object_id.family).target_stride)
                for item in self.objects
            )
            if dead_match:
                _fail("WIDE_POINTER_DEAD", "pointer refers to a freed object")
            _fail("WIDE_POINTER_UNRESOLVED", "pointer has no unique declared object")
        item, offset = matches[0]
        family = self.family(item.object_id.family)
        if family.source_stride != family.target_stride and side == "target":
            element, within = divmod(offset, family.target_stride)
            if offset and within == 0:
                offset = element * family.source_stride
            else:
                source_cursor = target_cursor = 0
                mapped: int | None = None
                for field in family.fields:
                    gap = field.source_offset - source_cursor
                    if target_cursor <= within < target_cursor + gap:
                        mapped = source_cursor + within - target_cursor
                        break
                    if target_cursor + gap <= within < field.target_offset:
                        _fail("WIDE_POINTER_PADDING", "pointer enters target padding")
                    if field.target_offset <= within < field.target_offset + field.target_width:
                        delta = within - field.target_offset
                        if field.role in _POINTER_FIELD_ROLES and delta:
                            _fail("WIDE_POINTER_INTERIOR", "pointer enters a widened pointer field")
                        if delta >= field.source_width:
                            _fail("WIDE_POINTER_PADDING", "pointer enters widened field padding")
                        mapped = field.source_offset + delta
                        break
                    source_cursor = field.source_offset + field.source_width
                    target_cursor = field.target_offset + field.target_width
                if mapped is None:
                    tail = family.source_stride - source_cursor
                    if target_cursor <= within < target_cursor + tail:
                        mapped = source_cursor + within - target_cursor
                    else:
                        _fail("WIDE_POINTER_PADDING", "pointer enters target tail padding")
                offset = element * family.source_stride + mapped
        return LogicalPointer(item.object_id, offset)

    def snapshot(self, side: Side, object_id: LogicalObjectId, data: bytes) -> LogicalObjectSnapshot:
        if side not in {"source", "target"}:
            _fail("WIDE_SIDE_INVALID", "projection side is invalid")
        item = next((item for item in self.objects if item.object_id == object_id), None)
        if item is None:
            _fail("WIDE_OBJECT_MISSING", "snapshot object is undeclared")
        if not item.live:
            _fail("WIDE_POINTER_DEAD", "snapshot object has been freed")
        family = self.family(object_id.family)
        stride = family.source_stride if side == "source" else family.target_stride
        if not isinstance(data, bytes) or len(data) != item.element_count * stride:
            _fail("WIDE_SNAPSHOT_LENGTH", "snapshot has the wrong physical extent")
        fields: list[LogicalFieldValue] = []
        opaque: list[tuple[int, bytes]] = []
        for element in range(item.element_count):
            source_start = element * family.source_stride
            target_start = element * stride
            source_cursor = target_cursor = 0
            for field in family.fields:
                gap = field.source_offset - source_cursor
                if field.target_offset - target_cursor < gap:
                    _fail("WIDE_LAYOUT_INVALID", "target omits logical bytes")
                if gap:
                    data_cursor = source_cursor if side == "source" else target_cursor
                    opaque.append((
                        source_start + source_cursor,
                        data[target_start + data_cursor:
                             target_start + data_cursor + gap],
                    ))
                offset = field.source_offset if side == "source" else field.target_offset
                width = field.source_width if side == "source" else field.target_width
                raw = int.from_bytes(data[target_start + offset:target_start + offset + width], "little")
                value: int | LogicalPointer = (
                    self.pointer(side, raw, allow_end=True)
                    if field.role in _POINTER_FIELD_ROLES
                    else raw & ((1 << (field.source_width * 8)) - 1)
                )
                fields.append(LogicalFieldValue(source_start + field.source_offset, field.role, value))
                source_cursor = field.source_offset + field.source_width
                target_cursor = field.target_offset + field.target_width
            tail = family.source_stride - source_cursor
            data_cursor = source_cursor if side == "source" else target_cursor
            if stride - data_cursor < tail:
                _fail("WIDE_LAYOUT_INVALID", "target omits logical tail")
            if tail:
                opaque.append((
                    source_start + source_cursor,
                    data[target_start + data_cursor:
                         target_start + data_cursor + tail],
                ))
        return LogicalObjectSnapshot(
            object_id, family.name, item.element_count * family.source_stride,
            item.element_count, tuple(fields), tuple(opaque), item.permissions, True,
        )

    def snapshots(self, side: Side, raw: tuple[tuple[LogicalObjectId, bytes], ...]) -> tuple[LogicalObjectSnapshot, ...]:
        by_id = {object_id: data for object_id, data in raw}
        if len(by_id) != len(raw) or set(by_id) != {item.object_id for item in self.objects if item.live}:
            _fail("WIDE_OBJECT_MISSING", "snapshot omits or duplicates a live object")
        return tuple(self.snapshot(side, item.object_id, by_id[item.object_id])
                     for item in self.objects if item.live)

    def pointer_difference(self, side: Side, left: int, right: int, *, element_stride: int) -> int:
        a = self.pointer(side, left, allow_end=True)
        b = self.pointer(side, right, allow_end=True)
        if a.object_id is None or a.object_id != b.object_id or element_stride <= 0:
            _fail("WIDE_POINTER_DIFFERENCE", "difference has no common object")
        difference = a.byte_offset - b.byte_offset
        if difference % element_stride:
            _fail("WIDE_POINTER_DIFFERENCE", "difference is not element aligned")
        return difference & 0xFFFFFFFF

    def is_target_padding(self, address: int, family_name: str) -> bool:
        family = self.family(family_name)
        for item in self.objects:
            if item.object_id.family != family_name or not item.live:
                continue
            size = item.element_count * family.target_stride
            if item.target_base <= address < item.target_base + size:
                within = (address - item.target_base) % family.target_stride
                source_cursor = target_cursor = 0
                for field in family.fields:
                    gap = field.source_offset - source_cursor
                    if target_cursor + gap <= within < field.target_offset:
                        return True
                    source_cursor = field.source_offset + field.source_width
                    target_cursor = field.target_offset + field.target_width
                logical_tail = family.source_stride - source_cursor
                if target_cursor + logical_tail <= within < family.target_stride:
                    return True
                return False
        return False

    def after_lifecycle(
        self, side: Side, events: tuple[WideLifecycleEvent, ...],
    ) -> tuple["WideProjectionMap", tuple[LogicalLifecycleEvent, ...]]:
        """Validate a side's lifecycle and retain allocation-site ordinals."""

        if side not in {"source", "target"} or not isinstance(events, tuple):
            _fail("WIDE_LIFECYCLE_INVALID", "runtime event stream is malformed")
        current = self
        projected: list[LogicalLifecycleEvent] = []
        for event in events:
            if not isinstance(event, WideLifecycleEvent):
                _fail("WIDE_LIFECYCLE_INVALID", "runtime event has the wrong type")
            old = next((item for item in current.objects if item.object_id == event.object_id), None)
            if old is None:
                _fail("WIDE_OBJECT_MISSING", "runtime event names an undeclared object")
            base = old.source_base if side == "source" else old.target_base
            if (event.operation == "allocate" and old.live
                    or event.operation != "allocate" and not old.live
                    or type(event.success) is not bool
                    or type(event.element_count) is not int or event.element_count <= 0
                    or event.operation == "free" and not event.success
                    or event.operation != "allocate" and event.old_address != base
                    or event.operation == "allocate" and event.old_address is not None):
                _fail("WIDE_LIFECYCLE_INVALID", "runtime transition violates object ownership")
            old_pointer = LogicalPointer(event.object_id) if old.live else None
            new_pointer: LogicalPointer | None = None
            updated = old
            if event.operation == "free":
                if event.new_address is not None or event.element_count != old.element_count:
                    _fail("WIDE_LIFECYCLE_INVALID", "free changed the object geometry")
                updated = replace(old, live=False)
            elif event.success:
                if (type(event.new_address) is not int or event.new_address == 0
                        or event.operation == "resize" and event.element_count <= 0):
                    _fail("WIDE_LIFECYCLE_INVALID", "successful allocation has no extent")
                updated = replace(
                    old, element_count=event.element_count, live=True,
                    **({"source_base": event.new_address} if side == "source"
                       else {"target_base": event.new_address}),
                )
                new_pointer = LogicalPointer(event.object_id)
            else:
                if event.new_address is not None or event.element_count != old.element_count:
                    _fail("WIDE_LIFECYCLE_INVALID", "failed allocation changed a live extent")
            current = replace(
                current,
                objects=tuple(updated if item.object_id == event.object_id else item
                              for item in current.objects),
            )
            projected.append(LogicalLifecycleEvent(
                event.operation, event.object_id, old_pointer, new_pointer,
                event.element_count, event.success,
            ))
        return current, tuple(projected)


def wide_projection_map_for_target(
    target: FrozenTarget,
    objects: tuple[WideObjectExtent, ...],
) -> WideProjectionMap:
    """Build one request map from the identity bound in a wide FrozenTarget."""

    try:
        validation = json.loads(target.validation_identity)
        plan = validation["wide_plan"]
        layout = validation["layout_facts"]
        from .io import stable_digest
        from .wide_runtime import WIDE_RUNTIME_CONTRACT_VERSION
        adapters = tuple(sorted({
            str(item["target_symbol"]) for item in plan.get("call_edges", [])
            if item.get("boundary_class") in {"native_pointer_only", "native_layout_adapter", "bounded_low_copy_or_handle"}
        }))
        result = WideProjectionMap(
            "wide_data64", target.target_identity, validation["wide_contract_id"],
            stable_digest(layout), plan["wide_runtime"]["contract_id"], adapters,
            tuple(sorted((WideFamily.from_frozen(item) for item in layout), key=lambda item: item.name)),
            objects,
            tuple(validation["pointer_registers"]["entry"]),
            tuple(validation["pointer_registers"]["exit"]),
        )
    except (KeyError, TypeError, ValueError) as error:
        raise VerificationBoundaryError(
            "WIDE_PROJECTION_TARGET_MISMATCH", "target has no complete wide contract"
        ) from error
    result.validate_target(target)
    return result

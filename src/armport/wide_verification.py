"""W40 direct-rule logical replay for a frozen wide function.

The binder shares the ordinary rule artifact construction.  Cases provide
explicit source and target object images; raw executor results are checked
before their addresses are converted to logical object references.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Literal, Protocol

from unicorn import UC_ARCH_ARM, UC_ARCH_ARM64, UC_MODE_ARM, UC_MODE_THUMB, UC_MODE_LITTLE_ENDIAN, Uc
from unicorn import arm_const, arm64_const

from .rule_verification_adapter import (
    DIRECT_RULE_SOURCE_EXECUTOR_VERSION,
    DirectRuleInitialState,
    RuleVerificationBoundary,
    RuleVerificationBoundaryAdapter,
)
from .rule_verification_execution import (
    DirectRuleRawObservation,
    _SOURCE_CODE_BASE,
    _SOURCE_SENTINEL,
    _TARGET_CODE_BASE,
    _TARGET_SENTINEL,
    _PAGE_SIZE,
    _execute_to_sentinel,
    _flags_observable,
    _map_initialized,
    _source_id_for_pc,
    _target_r12_index,
)
from .verification_boundary import (
    FrozenTarget, ProjectedState, ProjectedStateComponent, StateComponentClass,
    StateComponentDeclaration, StateProjectionDeclaration, VerificationBoundaryError,
)
from .verification_execution import (
    BoundaryObservation, BoundaryObservationValidator, ExecutionRequest, RuntimeBinding,
    execute_verification_case,
)
from .wide_projection import (
    LogicalFieldValue,
    LogicalLifecycleEvent,
    LogicalObjectId,
    LogicalObjectSnapshot,
    LogicalPointer,
    WideFamily,
    WideField,
    WideObjectExtent,
    WideLifecycleEvent,
    WideProjectionMap,
    wide_projection_map_for_target,
)
from .io import stable_digest


WIDE_SOURCE_EXECUTOR_VERSION = "direct-rule-wide-arm-v1"
WIDE_TARGET_EXECUTOR_VERSION = "direct-rule-wide-aarch64-v1"
WIDE_EXECUTOR_VERSION = "direct-rule-wide-unicorn-pair-v1"
_TRANSLATED_PILOT_EFFECTS = frozenset({
    "dereference_above_u32_succeeds",
    "high_pointer_survives_array_storage",
    "array_order_preserved",
    "high_pointer_survives_field_storage",
    "field_reload_preserves_identity",
    "high_pointer_survives_call_argument",
    "high_pointer_survives_return",
    "resize_preserves_prefix",
    "high_object_is_freed",
    "bounds_are_enforced",
})


def _fail(code: str, label: str) -> None:
    raise VerificationBoundaryError(code, label)


@dataclass(frozen=True, slots=True)
class WideObjectImage:
    object_id: LogicalObjectId
    source_bytes: bytes
    target_bytes: bytes

    def __post_init__(self) -> None:
        if (not isinstance(self.object_id, LogicalObjectId)
                or not isinstance(self.source_bytes, bytes)
                or not isinstance(self.target_bytes, bytes)):
            _fail("WIDE_OBJECT_IMAGE_INVALID", "wide object image is malformed")


@dataclass(frozen=True, slots=True)
class WideInitialState:
    source_registers: tuple[int, ...]
    target_registers: tuple[int, ...]
    nzcv: int
    stack_pointer: int
    stack_bytes: bytes
    objects: tuple[WideObjectImage, ...]
    instruction_limit: int
    recipe_label: str

    def __post_init__(self) -> None:
        if (not isinstance(self.source_registers, tuple)
                or not isinstance(self.target_registers, tuple)
                or len(self.source_registers) != 13
                or len(self.target_registers) != 13
                or any(type(value) is not int or not 0 <= value <= 0xFFFFFFFF for value in self.source_registers)
                or any(type(value) is not int or not 0 <= value <= 0xFFFFFFFFFFFFFFFF for value in self.target_registers)
                or type(self.nzcv) is not int or not 0 <= self.nzcv <= 15
                or type(self.stack_pointer) is not int or self.stack_pointer <= 0
                or not isinstance(self.stack_bytes, bytes) or len(self.stack_bytes) != _PAGE_SIZE
                or self.stack_pointer % 16 or (self.stack_pointer - _PAGE_SIZE) % _PAGE_SIZE
                or type(self.instruction_limit) is not int or self.instruction_limit <= 0
                or not self.recipe_label or not isinstance(self.objects, tuple)
                or not all(isinstance(item, WideObjectImage) for item in self.objects)
                or len({item.object_id for item in self.objects}) != len(self.objects)):
            _fail("WIDE_INITIAL_STATE_INVALID", "wide initial state is malformed")

    def as_record(self) -> dict[str, object]:
        return _wide_initial_state_record(self)

    @classmethod
    def from_record(cls, record: object) -> "WideInitialState":
        return _wide_initial_state_from_record(record)


@dataclass(frozen=True, slots=True)
class WideRuleRawObservation:
    direct: DirectRuleRawObservation
    objects: tuple[tuple[LogicalObjectId, bytes], ...]
    lifecycle_events: tuple[WideLifecycleEvent, ...] = ()

    def __post_init__(self) -> None:
        if (not isinstance(self.direct, DirectRuleRawObservation)
                or not isinstance(self.objects, tuple)
                or any(
                    not isinstance(item, tuple) or len(item) != 2
                    or not isinstance(item[0], LogicalObjectId)
                    or not isinstance(item[1], bytes)
                    for item in self.objects
                )
                or not isinstance(self.lifecycle_events, tuple)
                or not all(isinstance(item, WideLifecycleEvent)
                           for item in self.lifecycle_events)):
            _fail("WIDE_OBSERVATION_INVALID", "raw wide observation is malformed")


def wide_state_projection() -> StateProjectionDeclaration:
    names = (
        *(f"guest_r{index}" for index in range(13)),
        "nzcv", "stack_contract", "callee_saved", "logical_memory",
        "logical_lifecycle", "completed_memory_effects", "outcome",
    )
    return StateProjectionDeclaration(tuple(
        StateComponentDeclaration(name, StateComponentClass.ARCHITECTURAL)
        for name in names
    ))


def _project_registers(
    values: tuple[int, ...], side: Literal["source", "target"],
    projection: WideProjectionMap, pointer_registers: tuple[int, ...],
) -> tuple[int | LogicalPointer, ...]:
    return tuple(
        projection.pointer(side, value, allow_end=True)
        if index in pointer_registers else value & 0xFFFFFFFF
        for index, value in enumerate(values)
    )


def _initial_projection(state: WideInitialState, projection: WideProjectionMap) -> ProjectedState:
    source = projection.snapshots("source", tuple((item.object_id, item.source_bytes) for item in state.objects))
    target = projection.snapshots("target", tuple((item.object_id, item.target_bytes) for item in state.objects))
    if source != target:
        _fail("WIDE_INITIAL_OBJECT_MISMATCH", "source and target initial objects differ logically")
    source_registers = _project_registers(
        state.source_registers, "source", projection,
        projection.entry_pointer_registers,
    )
    target_registers = _project_registers(
        state.target_registers, "target", projection,
        projection.entry_pointer_registers,
    )
    if source_registers != target_registers:
        _fail("WIDE_INITIAL_REGISTER_MISMATCH", "initial register roles or values differ")
    values: tuple[object, ...] = (
        *source_registers, state.nzcv, 0, True, source, (), (),
        ("entry", "entry"),
    )
    return ProjectedState(tuple(
        ProjectedStateComponent(item.name, item.classification, value)
        for item, value in zip(wide_state_projection().components, values, strict=True)
    ))


class WideRuleBoundaryAdapter(RuleVerificationBoundaryAdapter):
    """Bind a wide backend through the existing deterministic rule binder."""

    def bind(self, **arguments: object) -> RuleVerificationBoundary:
        request = arguments.get("request")
        if getattr(request, "address_profile", None) != "wide_data64":
            _fail("WIDE_PROFILE_REQUIRED", "wide binder requires an admitted wide request")
        boundary = super().bind(**arguments)  # type: ignore[arg-type]
        target = boundary.target
        wide_target = FrozenTarget.create(
            source_artifact_identity=target.source_artifact_identity,
            source_region_id=target.source_region_id,
            source_instruction_ids=target.source_instruction_ids,
            backend_label="direct_rule_wide_data64",
            compatibility_labels=(*target.compatibility_labels, WIDE_EXECUTOR_VERSION,
                                  WIDE_SOURCE_EXECUTOR_VERSION, WIDE_TARGET_EXECUTOR_VERSION),
            target_bytes=target.target_bytes,
            executable_ranges=target.executable_ranges,
            region_mappings=target.region_mappings,
            entries=target.entries,
            exits=target.exits,
            abi=target.abi,
            state_projection=wide_state_projection(),
            memory_requirements=target.memory_requirements,
            relocation_requirements=target.relocation_requirements,
            runtime_requirements=target.runtime_requirements,
            executor_identity=WIDE_TARGET_EXECUTOR_VERSION,
            artifact_identity=target.artifact_identity,
            validation_identity=target.validation_identity,
        )
        return RuleVerificationBoundary(
            boundary.source_image, boundary.source_region, wide_target,
            boundary.assembler_configuration, boundary.packet_record,
            boundary.plan_record, boundary.result_record,
            boundary.manifest_record, boundary.object_report_record,
        )

    def execution_request(
        self, boundary: RuleVerificationBoundary, initial_state: WideInitialState,
        projection: WideProjectionMap,
    ) -> ExecutionRequest:
        if (boundary.assembler_configuration != self.assembler_configuration
                or boundary.target.backend_label != "direct_rule_wide_data64"):
            _fail("WIDE_BINDING_MISMATCH", "wide request uses another binding")
        return _wide_execution_request(boundary, initial_state, projection)

    def persist(self, artifact_dir: object, boundary: RuleVerificationBoundary):
        if boundary.target.backend_label != "direct_rule_wide_data64":
            _fail("WIDE_BINDING_MISMATCH", "persisted boundary is not wide")
        return super().persist(artifact_dir, boundary)  # type: ignore[arg-type]

    def load(self, *arguments: object, **keywords: object) -> RuleVerificationBoundary:
        boundary = super().load(*arguments, **keywords)  # type: ignore[arg-type]
        if boundary.target.backend_label != "direct_rule_wide_data64":
            _fail("WIDE_BINDING_MISMATCH", "persisted boundary is not wide")
        return boundary


def _wide_execution_request(
    boundary: RuleVerificationBoundary, initial_state: WideInitialState,
    projection: WideProjectionMap,
) -> ExecutionRequest:
    if boundary.target.backend_label != "direct_rule_wide_data64":
        _fail("WIDE_BINDING_MISMATCH", "wide request uses another binding")
    projection.validate_target(boundary.target)
    _validate_initial_images(initial_state, projection)
    return ExecutionRequest(
        source_image=boundary.source_image,
        source_region=boundary.source_region,
        target=boundary.target,
        entry_id="entry",
        initial_state=initial_state,
        initial_projection=_initial_projection(initial_state, projection),
        runtime_bindings=_wide_runtime_bindings(boundary),
        source_executor_identity=WIDE_SOURCE_EXECUTOR_VERSION,
        wide_projection_map=projection,
    )


def _wide_runtime_bindings(
    boundary: RuleVerificationBoundary,
) -> tuple[RuntimeBinding, ...]:
    """Bind each frozen runtime symbol to its exact wide contract identity."""

    return tuple(
        RuntimeBinding(item.name, item.contract_label)
        for item in boundary.target.runtime_requirements
    )


def _validate_initial_images(state: WideInitialState, projection: WideProjectionMap) -> None:
    images = {item.object_id: item for item in state.objects}
    if len(images) != len(state.objects) or set(images) != {item.object_id for item in projection.objects if item.live}:
        _fail("WIDE_OBJECT_MISSING", "initial images omit or duplicate an object")
    for extent in projection.objects:
        if not extent.live:
            continue
        family = projection.family(extent.object_id.family)
        image = images[extent.object_id]
        if (len(image.source_bytes) != extent.element_count * family.source_stride
                or len(image.target_bytes) != extent.element_count * family.target_stride):
            _fail("WIDE_SNAPSHOT_LENGTH", "initial image disagrees with frozen extent")
    if any(item.object_id.family not in {family.name for family in projection.families}
           for item in state.objects):
        _fail("WIDE_FAMILY_MISMATCH", "initial image names an unknown family")


class WideRuleExecutors:
    """Fresh ARM32 and AArch64 Unicorn engines for each logical replay."""

    def __init__(self, boundary: RuleVerificationBoundary) -> None:
        if boundary.target.backend_label != "direct_rule_wide_data64":
            _fail("WIDE_BINDING_MISMATCH", "executor requires a wide frozen target")
        self.boundary = boundary

    def _validate(self, request: ExecutionRequest) -> tuple[WideInitialState, WideProjectionMap]:
        if (request.source_image != self.boundary.source_image
                or request.source_region != self.boundary.source_region
                or request.target != self.boundary.target
                or request.entry_id != "entry"
                or request.runtime_bindings != _wide_runtime_bindings(self.boundary)
                or request.source_executor_identity != WIDE_SOURCE_EXECUTOR_VERSION
                or not isinstance(request.initial_state, WideInitialState)
                or not isinstance(request.wide_projection_map, WideProjectionMap)):
            _fail("WIDE_EXECUTION_REQUEST", "executor request is not bound")
        projection = request.wide_projection_map
        projection.validate_target(request.target)
        if request.target.relocation_requirements or request.target.runtime_requirements:
            _fail("WIDE_EXECUTION_UNRESOLVED_CALL", "direct wide function requires linked call providers")
        return request.initial_state, projection

    def execute_source(self, request: ExecutionRequest) -> WideRuleRawObservation:
        state, projection = self._validate(request)
        return _run_wide(self.boundary, state, projection, "source")

    def execute_target(self, request: ExecutionRequest) -> WideRuleRawObservation:
        state, projection = self._validate(request)
        return _run_wide(self.boundary, state, projection, "target")


def _map_objects(engine: Uc, state: WideInitialState, projection: WideProjectionMap, side: Literal["source", "target"], *, code_size: int) -> None:
    images = {item.object_id: item for item in state.objects}
    pages: dict[int, bytearray] = {}
    permissions: dict[int, set[str]] = {}
    total = 0
    for extent in projection.objects:
        if not extent.live:
            continue
        image = images[extent.object_id]
        data = image.source_bytes if side == "source" else image.target_bytes
        base = extent.source_base if side == "source" else extent.target_base
        total += len(data)
        if total > 16 * 1024 * 1024:
            _fail("WIDE_EXECUTION_BUDGET", "W40 direct replay exceeds its bounded image budget")
        for offset, value in enumerate(data):
            address = base + offset
            page = address & ~(_PAGE_SIZE - 1)
            block = pages.setdefault(page, bytearray(_PAGE_SIZE))
            block[address - page] = value
            permissions.setdefault(page, set()).update(extent.permissions)
    stack_base = state.stack_pointer - len(state.stack_bytes)
    code_base = _SOURCE_CODE_BASE if side == "source" else _TARGET_CODE_BASE
    sentinel = _SOURCE_SENTINEL if side == "source" else _TARGET_SENTINEL
    code_end = code_base + ((code_size + _PAGE_SIZE - 1) // _PAGE_SIZE) * _PAGE_SIZE
    reserved = ((code_base, code_end), (sentinel, sentinel + _PAGE_SIZE),
                (stack_base, state.stack_pointer))
    if any(any(start < page + _PAGE_SIZE and page < end
               for start, end in reserved) for page in pages):
        _fail("WIDE_EXECUTION_MAPPING", "object overlaps code, sentinel, or stack")
    for page in sorted(pages):
        _map_initialized(engine, page, bytes(pages[page]), tuple(sorted(permissions[page])))


def _logical_access(projection: WideProjectionMap, side: Literal["source", "target"], direction: str, address: int, width: int, *, stack_range: tuple[int, int] | None = None) -> str | None:
    if stack_range is not None and stack_range[0] <= address and address + width <= stack_range[1]:
        return "__ignore__"
    for extent in projection.objects:
        family = projection.family(extent.object_id.family)
        base = extent.source_base if side == "source" else extent.target_base
        length = extent.element_count * (family.source_stride if side == "source" else family.target_stride)
        if base <= address < base + length:
            if not extent.live or address + width > base + length:
                return "bounds"
            return None if direction in extent.permissions else "permission"
    if any(
        address == (extent.source_base if side == "source" else extent.target_base)
        + extent.element_count
        * (projection.family(extent.object_id.family).source_stride
           if side == "source" else projection.family(extent.object_id.family).target_stride)
        for extent in projection.objects
    ):
        return "bounds"
    return "unmapped"


def _run_wide(
    boundary: RuleVerificationBoundary, state: WideInitialState,
    projection: WideProjectionMap, side: Literal["source", "target"],
) -> WideRuleRawObservation:
    source = side == "source"
    source_isa = boundary.source_region.instructions[0].isa_mode
    mode = (UC_MODE_ARM if source_isa == "arm" else UC_MODE_THUMB) | UC_MODE_LITTLE_ENDIAN
    engine = Uc(UC_ARCH_ARM if source else UC_ARCH_ARM64,
                mode if source else UC_MODE_LITTLE_ENDIAN)
    code_base = _SOURCE_CODE_BASE if source else _TARGET_CODE_BASE
    sentinel = _SOURCE_SENTINEL if source else _TARGET_SENTINEL
    code = boundary.source_image.regions[0].data if source else boundary.target.target_bytes
    _map_initialized(engine, code_base, code, ("read", "execute"))
    _map_initialized(engine, sentinel, b"\x00" * 4, ("read", "execute"))
    stack_base = state.stack_pointer - len(state.stack_bytes)
    _map_initialized(engine, stack_base, state.stack_bytes, ("read", "write"))
    _map_objects(engine, state, projection, side, code_size=len(code))
    registers = state.source_registers if source else state.target_registers
    if source:
        for index, value in enumerate(registers):
            engine.reg_write(getattr(arm_const, f"UC_ARM_REG_R{index}"), value)
        engine.reg_write(arm_const.UC_ARM_REG_SP, state.stack_pointer)
        engine.reg_write(arm_const.UC_ARM_REG_LR, sentinel | (source_isa != "arm"))
        cpsr = int(engine.reg_read(arm_const.UC_ARM_REG_CPSR))
        engine.reg_write(arm_const.UC_ARM_REG_CPSR, (cpsr & 0x0FFFFFFF) | (state.nzcv << 28))
        callee_before = tuple(registers[4:12])
    else:
        for index in range(4):
            engine.reg_write(getattr(arm64_const, f"UC_ARM64_REG_X{index}"), registers[index])
        callee_before = tuple(registers[4:12]) + tuple(0xA500000000000000 | index for index in range(27, 30))
        for index, value in zip(range(19, 30), callee_before, strict=True):
            engine.reg_write(getattr(arm64_const, f"UC_ARM64_REG_X{index}"), value)
        engine.reg_write(getattr(arm64_const, f"UC_ARM64_REG_X{_target_r12_index(boundary)}"), registers[12])
        engine.reg_write(arm64_const.UC_ARM64_REG_SP, state.stack_pointer)
        engine.reg_write(arm64_const.UC_ARM64_REG_X30, sentinel)
        engine.reg_write(arm64_const.UC_ARM64_REG_NZCV, state.nzcv << 28)
    entry, exit_address, count, effects, fault = _execute_to_sentinel(
        engine, start=code_base | (1 if source and source_isa != "arm" else 0),
        sentinel=sentinel, instruction_limit=state.instruction_limit,
        boundary=boundary, side=side,
        access_validator=lambda direction, address, width: _logical_access(
            projection, side, direction, address, width,
            stack_range=(stack_base, state.stack_pointer),
        ),
    )
    if source:
        final_regs = tuple(int(engine.reg_read(getattr(arm_const, f"UC_ARM_REG_R{index}"))) & 0xFFFFFFFF for index in range(13))
        final_callee = final_regs[4:12]
        final_sp = int(engine.reg_read(arm_const.UC_ARM_REG_SP))
        flags = (int(engine.reg_read(arm_const.UC_ARM_REG_CPSR)) >> 28) & 15
    else:
        r12 = _target_r12_index(boundary)
        final_regs = tuple(int(engine.reg_read(getattr(arm64_const, f"UC_ARM64_REG_X{index}"))) for index in range(4)) + tuple(int(engine.reg_read(getattr(arm64_const, f"UC_ARM64_REG_X{index}"))) for index in range(19, 27)) + (int(engine.reg_read(getattr(arm64_const, f"UC_ARM64_REG_X{r12}"))),)
        final_callee = tuple(int(engine.reg_read(getattr(arm64_const, f"UC_ARM64_REG_X{index}"))) for index in range(19, 30))
        final_sp = int(engine.reg_read(arm64_const.UC_ARM64_REG_SP))
        flags = (int(engine.reg_read(arm64_const.UC_ARM64_REG_NZCV)) >> 28) & 15
    snapshots = tuple((extent.object_id, bytes(engine.mem_read(
        extent.source_base if source else extent.target_base,
        extent.element_count * (projection.family(extent.object_id.family).source_stride if source else projection.family(extent.object_id.family).target_stride),
    ))) for extent in projection.objects if extent.live)
    raw = DirectRuleRawObservation(
        side=side,
        executor_identity=WIDE_SOURCE_EXECUTOR_VERSION if source else WIDE_TARGET_EXECUTOR_VERSION,
        entry_address=entry, exit_address=exit_address, registers=final_regs,
        nzcv=flags, initial_stack_pointer=state.stack_pointer,
        final_stack_pointer=final_sp,
        stack_bytes=bytes(engine.mem_read(stack_base, len(state.stack_bytes))),
        callee_saved=tuple(final_callee), initial_callee_saved=tuple(callee_before),
        memory=(), completed_effects=effects, fault=fault, instruction_count=count,
    )
    return WideRuleRawObservation(raw, snapshots)


class WideRuleObservationConverter:
    """Validate raw side state and compare only declared logical values."""

    def __init__(self, boundary: RuleVerificationBoundary) -> None:
        self.boundary = boundary

    def convert_observation(
        self, raw_observation: object, *, request: ExecutionRequest, side: str,
    ) -> BoundaryObservation:
        if (not isinstance(raw_observation, WideRuleRawObservation)
                or not isinstance(request.wide_projection_map, WideProjectionMap)
                or not isinstance(request.initial_state, WideInitialState)
                or request.source_image != self.boundary.source_image
                or request.source_region != self.boundary.source_region
                or request.target != self.boundary.target
                or request.entry_id != "entry"
                or request.runtime_bindings != _wide_runtime_bindings(self.boundary)
                or side not in {"source", "target"}):
            _fail("WIDE_OBSERVATION_INVALID", "raw wide observation is unbound")
        projection = request.wide_projection_map
        raw = raw_observation.direct
        state = request.initial_state
        expected_identity = WIDE_SOURCE_EXECUTOR_VERSION if side == "source" else WIDE_TARGET_EXECUTOR_VERSION
        sentinel = _SOURCE_SENTINEL if side == "source" else _TARGET_SENTINEL
        code_base = _SOURCE_CODE_BASE if side == "source" else _TARGET_CODE_BASE
        if (raw.side != side or raw.executor_identity != expected_identity
                or raw.entry_address != code_base
                or (raw.fault is None and raw.exit_address != sentinel)
                or raw.final_stack_pointer != state.stack_pointer
                or raw.stack_bytes != state.stack_bytes
                or raw.callee_saved != raw.initial_callee_saved
                or raw.memory
                or len(raw.registers) != 13):
            _fail("WIDE_RAW_STATE_INVALID", "raw executor state violates its contract")
        final_projection, lifecycle = projection.after_lifecycle(
            side, raw_observation.lifecycle_events
        )
        logical_memory = final_projection.snapshots(side, raw_observation.objects)
        logical_effects = []
        effect_names = []
        requirements = {item.requirement_id.removeprefix("memory:"): item
                        for item in self.boundary.target.memory_requirements
                        if item.requirement_id.startswith("memory:")}
        padding_requirements = {
            item.requirement_id.removeprefix("padding:"): item
            for item in self.boundary.target.memory_requirements
            if item.requirement_id.startswith("padding:")
        }
        for source_id, direction, width, address, value in raw.completed_effects:
            requirement = requirements.get(source_id)
            padding = padding_requirements.get(source_id)
            if padding is not None:
                parts = padding.contract_label.split(":")
                if (side != "target" or len(parts) != 4
                        or parts[0] != "wide-padding" or direction != "write"
                        or width != 1 or value != 0
                        or not final_projection.is_target_padding(address, parts[1])):
                    _fail("WIDE_PADDING_EFFECT", "target padding write changed")
                continue
            if requirement is None or direction not in requirement.permissions:
                _fail("WIDE_MEMORY_EFFECT", "completed access is undeclared")
            parts = requirement.contract_label.split(":")
            if len(parts) != 6 or parts[0] != "wide-layout":
                _fail("WIDE_MEMORY_EFFECT", "memory requirement has no layout rule")
            _, family_name, role, source_offset, target_offset, access_shape = parts
            pointer = final_projection.pointer(side, address)
            if pointer.object_id is None or pointer.object_id.family != family_name:
                _fail("WIDE_MEMORY_EFFECT", "access uses another object family")
            family = final_projection.family(family_name)
            logical_within = pointer.byte_offset % family.source_stride
            if access_shape == "field":
                field = next((item for item in family.fields
                              if item.source_offset == int(source_offset)
                              and item.target_offset == int(target_offset)), None)
            elif access_shape.startswith("array-"):
                field = next((item for item in family.fields
                              if item.source_offset == logical_within), None)
                try:
                    array_stride = int(access_shape.removeprefix("array-"))
                except ValueError:
                    array_stride = -1
                base = next(
                    item.source_base if side == "source" else item.target_base
                    for item in final_projection.objects
                    if item.object_id == pointer.object_id
                )
                physical_stride = array_stride if side == "target" else 4
                if array_stride <= 0 or (address - base) % physical_stride:
                    _fail("WIDE_MEMORY_EFFECT", "array access lost its frozen stride")
            else:
                field = None
            expected_width = (field.source_width if side == "source" else field.target_width) if field else width
            if (field is None or field.role != role
                    or access_shape == "field" and logical_within != int(source_offset)
                    or width != expected_width
                    or _logical_access(final_projection, side, direction, address, width) is not None):
                _fail("WIDE_MEMORY_EFFECT", "access offset, width, or bounds changed")
            logical_value: int | LogicalPointer = final_projection.pointer(side, value, allow_end=True) if role == "pointer" else value & ((1 << (expected_width if side == "source" else (field.source_width if field else width)) * 8) - 1)
            assert requirement.logical_range is not None
            logical_width = requirement.logical_range.end - requirement.logical_range.start
            logical_effects.append(
                (source_id, direction, logical_width, pointer, logical_value)
            )
            effect_names.append(requirement.requirement_id)
        if raw.fault is None and requirements and {item[0] for item in logical_effects} != set(requirements):
            _fail("WIDE_MEMORY_MISSING", "declared memory access is absent")
        fault_value: object = None
        if raw.fault is not None:
            source_id, direction, width, address, fault_class, restart = raw.fault
            requirement = requirements.get(source_id)
            if requirement is None or any(item[0] == source_id for item in logical_effects):
                _fail("WIDE_MEMORY_FAULT", "fault has no unique pending access")
            if _logical_access(final_projection, side, direction, address, width) != fault_class:
                _fail("WIDE_MEMORY_FAULT", "fault class or address disagrees with logical extent")
            pointer = final_projection.pointer(side, address, allow_end=True)
            parts = requirement.contract_label.split(":")
            if (len(parts) != 6 or pointer.object_id is None
                    or pointer.object_id.family != parts[1]
                    or direction not in requirement.permissions):
                _fail("WIDE_MEMORY_FAULT", "fault violates its logical requirement")
            family = final_projection.family(parts[1])
            if parts[5] == "field":
                field = next((item for item in family.fields
                              if item.source_offset == int(parts[3])
                              and item.target_offset == int(parts[4])), None)
            else:
                field = next((item for item in family.fields
                              if item.role == parts[2]), None)
            expected_width = (field.source_width if side == "source" else field.target_width) if field else -1
            if field is None or field.role != parts[2] or width != expected_width:
                _fail("WIDE_MEMORY_FAULT", "fault width or role changed")
            assert requirement.logical_range is not None
            logical_width = requirement.logical_range.end - requirement.logical_range.start
            fault_value = (source_id, direction, logical_width, pointer, fault_class,
                           tuple(logical_effects), source_id)
            if (raw.exit_address != restart
                    or _source_id_for_pc(self.boundary, side, restart) != source_id):
                _fail("WIDE_MEMORY_FAULT", "fault restart address changed")
        exit_id = "return" if raw.fault is None else f"fault:{raw.fault[0]}"
        values: tuple[object, ...] = (
            *_project_registers(
                raw.registers, side, final_projection,
                final_projection.exit_pointer_registers,
            ),
            raw.nzcv if _flags_observable(self.boundary) else None,
            raw.final_stack_pointer - raw.initial_stack_pointer,
            True, logical_memory, lifecycle, tuple(logical_effects),
            (exit_id, fault_value),
        )
        projected = ProjectedState(tuple(
            ProjectedStateComponent(item.name, item.classification, value)
            for item, value in zip(self.boundary.target.state_projection.components, values, strict=True)
        ))
        return BoundaryObservation(
            side=side, executor_identity=expected_identity, entry_id="entry",
            exit_id=exit_id, projected_state=projected,
            memory_effects=tuple(dict.fromkeys(effect_names)), runtime_effects=(),
        )


def wide_projection_for_boundary(
    boundary: RuleVerificationBoundary,
    objects: tuple[WideObjectExtent, ...],
) -> WideProjectionMap:
    return wide_projection_map_for_target(boundary.target, objects)


def _wide_record(
    record: object, required: set[str], code: str,
) -> dict[str, object]:
    if not isinstance(record, dict) or set(record) != required:
        _fail(code, "wide record has an unexpected shape")
    return record


def _logical_object_id_record(value: LogicalObjectId) -> dict[str, object]:
    return {
        "allocation_site": value.allocation_site,
        "allocation_ordinal": value.allocation_ordinal,
        "family": value.family,
    }


def _logical_object_id_from_record(record: object) -> LogicalObjectId:
    value = _wide_record(
        record, {"allocation_site", "allocation_ordinal", "family"},
        "WIDE_OBJECT_ID_INVALID",
    )
    return LogicalObjectId(
        value["allocation_site"], value["allocation_ordinal"], value["family"]
    )


def _wide_projection_record(value: WideProjectionMap) -> dict[str, object]:
    return {
        "profile": value.profile,
        "target_identity": value.target_identity,
        "wide_contract_id": value.wide_contract_id,
        "layout_contract_digest": value.layout_contract_digest,
        "runtime_contract": value.runtime_contract,
        "adapter_symbols": list(value.adapter_symbols),
        "families": [
            {
                "name": family.name,
                "source_stride": family.source_stride,
                "target_stride": family.target_stride,
                "opaque": family.opaque,
                "fields": [
                    {
                        "source_offset": field.source_offset,
                        "target_offset": field.target_offset,
                        "source_width": field.source_width,
                        "target_width": field.target_width,
                        "role": field.role,
                    }
                    for field in family.fields
                ],
            }
            for family in value.families
        ],
        "objects": [
            {
                "object_id": _logical_object_id_record(item.object_id),
                "source_base": item.source_base,
                "target_base": item.target_base,
                "element_count": item.element_count,
                "permissions": list(item.permissions),
                "live": item.live,
            }
            for item in value.objects
        ],
        "entry_pointer_registers": list(value.entry_pointer_registers),
        "exit_pointer_registers": list(value.exit_pointer_registers),
    }


def _wide_projection_from_record(record: object) -> WideProjectionMap:
    value = _wide_record(record, {
        "profile", "target_identity", "wide_contract_id", "layout_contract_digest",
        "runtime_contract", "adapter_symbols", "families", "objects",
        "entry_pointer_registers", "exit_pointer_registers",
    }, "WIDE_PROJECTION_MAP_INVALID")
    try:
        families = []
        for family_record in value["families"]:
            family = _wide_record(family_record, {
                "name", "source_stride", "target_stride", "opaque", "fields",
            }, "WIDE_LAYOUT_INVALID")
            fields = []
            for field_record in family["fields"]:
                field = _wide_record(field_record, {
                    "source_offset", "target_offset", "source_width",
                    "target_width", "role",
                }, "WIDE_LAYOUT_INVALID")
                fields.append(WideField(
                    field["source_offset"], field["target_offset"],
                    field["source_width"], field["target_width"], field["role"],
                ))
            families.append(WideFamily(
                family["name"], family["source_stride"], family["target_stride"],
                tuple(fields), family["opaque"],
            ))
        objects = []
        for object_record in value["objects"]:
            item = _wide_record(object_record, {
                "object_id", "source_base", "target_base", "element_count",
                "permissions", "live",
            }, "WIDE_EXTENT_INVALID")
            objects.append(WideObjectExtent(
                _logical_object_id_from_record(item["object_id"]),
                item["source_base"], item["target_base"], item["element_count"],
                tuple(item["permissions"]), item["live"],
            ))
        return WideProjectionMap(
            value["profile"], value["target_identity"], value["wide_contract_id"],
            value["layout_contract_digest"], value["runtime_contract"],
            tuple(value["adapter_symbols"]), tuple(families), tuple(objects),
            tuple(value["entry_pointer_registers"]),
            tuple(value["exit_pointer_registers"]),
        )
    except (TypeError, ValueError) as error:
        raise VerificationBoundaryError(
            "WIDE_PROJECTION_MAP_INVALID",
            "wide projection record values are malformed",
        ) from error


def _wide_initial_state_record(value: WideInitialState) -> dict[str, object]:
    return {
        "source_registers": list(value.source_registers),
        "target_registers": list(value.target_registers),
        "nzcv": value.nzcv,
        "stack_pointer": value.stack_pointer,
        "stack_bytes": value.stack_bytes.hex(),
        "objects": [
            {
                "object_id": _logical_object_id_record(item.object_id),
                "source_bytes": item.source_bytes.hex(),
                "target_bytes": item.target_bytes.hex(),
            }
            for item in value.objects
        ],
        "instruction_limit": value.instruction_limit,
        "recipe_label": value.recipe_label,
    }


def _wide_initial_state_from_record(record: object) -> WideInitialState:
    value = _wide_record(record, {
        "source_registers", "target_registers", "nzcv", "stack_pointer",
        "stack_bytes", "objects", "instruction_limit", "recipe_label",
    }, "WIDE_INITIAL_STATE_INVALID")
    try:
        objects = []
        for object_record in value["objects"]:
            item = _wide_record(object_record, {
                "object_id", "source_bytes", "target_bytes",
            }, "WIDE_OBJECT_IMAGE_INVALID")
            if not isinstance(item["source_bytes"], str) or not isinstance(
                item["target_bytes"], str
            ):
                _fail("WIDE_OBJECT_IMAGE_INVALID", "wide object bytes are malformed")
            objects.append(WideObjectImage(
                _logical_object_id_from_record(item["object_id"]),
                bytes.fromhex(item["source_bytes"]),
                bytes.fromhex(item["target_bytes"]),
            ))
        if not isinstance(value["stack_bytes"], str):
            _fail("WIDE_INITIAL_STATE_INVALID", "wide stack bytes are malformed")
        return WideInitialState(
            tuple(value["source_registers"]), tuple(value["target_registers"]),
            value["nzcv"], value["stack_pointer"],
            bytes.fromhex(value["stack_bytes"]), tuple(objects),
            value["instruction_limit"], value["recipe_label"],
        )
    except (TypeError, ValueError) as error:
        raise VerificationBoundaryError(
            "WIDE_INITIAL_STATE_INVALID",
            "wide initial state record values are malformed",
        ) from error


def _wide_value_record(value: object) -> dict[str, object]:
    if value is None:
        return {"type": "none"}
    if type(value) is bool:
        return {"type": "bool", "value": value}
    if type(value) is int:
        return {"type": "int", "value": value}
    if isinstance(value, str):
        return {"type": "str", "value": value}
    if isinstance(value, bytes):
        return {"type": "bytes", "value": value.hex()}
    if isinstance(value, tuple):
        return {"type": "tuple", "items": [_wide_value_record(item) for item in value]}
    if isinstance(value, LogicalObjectId):
        return {"type": "object_id", "value": _logical_object_id_record(value)}
    if isinstance(value, LogicalPointer):
        return {
            "type": "pointer",
            "object_id": None if value.object_id is None
            else _logical_object_id_record(value.object_id),
            "byte_offset": value.byte_offset,
        }
    if isinstance(value, LogicalFieldValue):
        return {
            "type": "field",
            "source_field_offset": value.source_field_offset,
            "role": value.role,
            "value": _wide_value_record(value.value),
        }
    if isinstance(value, LogicalObjectSnapshot):
        return {
            "type": "snapshot",
            "object_id": _logical_object_id_record(value.object_id),
            "family": value.family,
            "logical_length": value.logical_length,
            "element_count": value.element_count,
            "fields": [_wide_value_record(item) for item in value.fields],
            "opaque_ranges": [
                {"offset": offset, "bytes": data.hex()}
                for offset, data in value.opaque_ranges
            ],
            "permissions": list(value.permissions),
            "live": value.live,
        }
    if isinstance(value, LogicalLifecycleEvent):
        return {
            "type": "lifecycle",
            "operation": value.operation,
            "object_id": _logical_object_id_record(value.object_id),
            "old_pointer": _wide_value_record(value.old_pointer),
            "new_pointer": _wide_value_record(value.new_pointer),
            "element_count": value.element_count,
            "success": value.success,
        }
    _fail("WIDE_EVIDENCE_VALUE_INVALID", "wide evidence contains an unsupported value")


def _wide_value_from_record(record: object) -> object:
    if not isinstance(record, dict) or not isinstance(record.get("type"), str):
        _fail("WIDE_EVIDENCE_VALUE_INVALID", "wide evidence value is malformed")
    kind = record["type"]
    if kind == "none" and set(record) == {"type"}:
        return None
    if kind in {"bool", "int", "str", "bytes"} and set(record) == {"type", "value"}:
        raw = record["value"]
        if kind == "bool" and type(raw) is bool:
            return raw
        if kind == "int" and type(raw) is int:
            return raw
        if kind == "str" and isinstance(raw, str):
            return raw
        if kind == "bytes" and isinstance(raw, str):
            try:
                return bytes.fromhex(raw)
            except ValueError as error:
                raise VerificationBoundaryError(
                    "WIDE_EVIDENCE_VALUE_INVALID", "wide byte value is malformed"
                ) from error
    if kind == "tuple" and set(record) == {"type", "items"}:
        try:
            return tuple(_wide_value_from_record(item) for item in record["items"])
        except TypeError as error:
            raise VerificationBoundaryError(
                "WIDE_EVIDENCE_VALUE_INVALID", "wide tuple value is malformed"
            ) from error
    if kind == "object_id" and set(record) == {"type", "value"}:
        return _logical_object_id_from_record(record["value"])
    if kind == "pointer" and set(record) == {"type", "object_id", "byte_offset"}:
        object_id = record["object_id"]
        return LogicalPointer(
            None if object_id is None else _logical_object_id_from_record(object_id),
            record["byte_offset"],
        )
    if kind == "field" and set(record) == {
        "type", "source_field_offset", "role", "value",
    }:
        return LogicalFieldValue(
            record["source_field_offset"], record["role"],
            _wide_value_from_record(record["value"]),
        )
    if kind == "snapshot" and set(record) == {
        "type", "object_id", "family", "logical_length", "element_count",
        "fields", "opaque_ranges", "permissions", "live",
    }:
        try:
            opaque = tuple(
                (
                    _wide_record(item, {"offset", "bytes"},
                                 "WIDE_EVIDENCE_VALUE_INVALID")["offset"],
                    bytes.fromhex(item["bytes"]),
                )
                for item in record["opaque_ranges"]
            )
            return LogicalObjectSnapshot(
                _logical_object_id_from_record(record["object_id"]),
                record["family"], record["logical_length"], record["element_count"],
                tuple(_wide_value_from_record(item) for item in record["fields"]),
                opaque, tuple(record["permissions"]), record["live"],
            )
        except (KeyError, TypeError, ValueError) as error:
            raise VerificationBoundaryError(
                "WIDE_EVIDENCE_VALUE_INVALID", "wide snapshot value is malformed"
            ) from error
    if kind == "lifecycle" and set(record) == {
        "type", "operation", "object_id", "old_pointer", "new_pointer",
        "element_count", "success",
    }:
        return LogicalLifecycleEvent(
            record["operation"], _logical_object_id_from_record(record["object_id"]),
            _wide_value_from_record(record["old_pointer"]),
            _wide_value_from_record(record["new_pointer"]),
            record["element_count"], record["success"],
        )
    _fail("WIDE_EVIDENCE_VALUE_INVALID", "wide evidence value has an unknown type")


def _projected_state_record(value: ProjectedState) -> dict[str, object]:
    return {"components": [
        {
            "name": item.name,
            "classification": item.classification.value,
            "value": _wide_value_record(item.value),
        }
        for item in value.components
    ]}


def _projected_state_from_record(record: object) -> ProjectedState:
    value = _wide_record(record, {"components"}, "WIDE_CASE_EVIDENCE_INVALID")
    try:
        components = []
        for component_record in value["components"]:
            component = _wide_record(component_record, {
                "name", "classification", "value",
            }, "WIDE_CASE_EVIDENCE_INVALID")
            components.append(ProjectedStateComponent(
                component["name"], StateComponentClass(component["classification"]),
                _wide_value_from_record(component["value"]),
            ))
        return ProjectedState(tuple(components))
    except (TypeError, ValueError) as error:
        raise VerificationBoundaryError(
            "WIDE_CASE_EVIDENCE_INVALID",
            "projected state record values are malformed",
        ) from error


WideExtensionStatus = Literal["VERIFIED", "UNAVAILABLE", "FAILED"]
_WIDE_REASON_CODE = re.compile(r"[A-Z][A-Z0-9_]{2,63}")
WIDE_MUTATION_REASON_CODES = (
    ("pointer-truncation", "WIDE_POINTER_UNRESOLVED"),
    ("pointer-register-width", "WIDE_TARGET_POINTER_FLOW_FAILED"),
    ("field-offset", "WIDE_MEMORY_EFFECT"),
    ("layout-stride", "WIDE_MEMORY_EFFECT"),
    ("allocation-size", "WIDE_SNAPSHOT_LENGTH"),
    ("equal-low-bits-alias", "WIDE_EXTENSION_OBJECT_ALIAS"),
    ("numeric-address-comparison", "WIDE_NUMERIC_ADDRESS_COMPARISON"),
    ("projection-omission", "WIDE_PROJECTION_COMPONENT_MISSING"),
    ("call-conversion", "WIDE_EXECUTION_UNRESOLVED_CALL"),
    ("ownership-pointer", "WIDE_BOUNDS_ENFORCEMENT_FAILED"),
    ("partial-publication", "WIDE_OBJECT_MISSING"),
)
_WIDE_MUTATION_REASON_BY_CLASS = dict(WIDE_MUTATION_REASON_CODES)


@dataclass(frozen=True, slots=True)
class WideResourceObservation:
    """Normalized extension resource counts; raw mappings stay executor-local."""

    requested_bytes: int
    reserved_bytes: int
    touched_bytes: int
    resident_bytes: int

    def __post_init__(self) -> None:
        if (
            any(
                type(value) is not int or value < 0
                for value in (
                    self.requested_bytes,
                    self.reserved_bytes,
                    self.touched_bytes,
                    self.resident_bytes,
                )
            )
            or self.reserved_bytes < self.requested_bytes
            or self.touched_bytes > self.reserved_bytes
            or self.resident_bytes > self.reserved_bytes
        ):
            _fail(
                "WIDE_EXTENSION_RESOURCE_INVALID",
                "extension resource counts are inconsistent",
            )

    def as_record(self) -> dict[str, int]:
        return {
            "requested_bytes": self.requested_bytes,
            "reserved_bytes": self.reserved_bytes,
            "touched_bytes": self.touched_bytes,
            "resident_bytes": self.resident_bytes,
        }

    @classmethod
    def from_record(cls, record: object) -> "WideResourceObservation":
        value = _wide_record(
            record,
            {"requested_bytes", "reserved_bytes", "touched_bytes", "resident_bytes"},
            "WIDE_EXTENSION_RESOURCE_INVALID",
        )
        return cls(
            value["requested_bytes"], value["reserved_bytes"],
            value["touched_bytes"], value["resident_bytes"],
        )


@dataclass(frozen=True, slots=True)
class WideExtensionPlacement:
    """Raw executor placement used only while validating one observation."""

    source_object_id: str
    family: str
    count: int
    address: int
    logical_bytes: int

    def __post_init__(self) -> None:
        if (
            not isinstance(self.source_object_id, str)
            or not self.source_object_id
            or not isinstance(self.family, str)
            or not self.family
            or type(self.count) is not int
            or self.count <= 0
            or type(self.address) is not int
            or not 0 < self.address <= 0xFFFF_FFFF_FFFF_FFFF
            or type(self.logical_bytes) is not int
            or self.logical_bytes <= 0
            or self.address + self.logical_bytes > 0x1_0000_0000_0000_0000
        ):
            _fail(
                "WIDE_EXTENSION_PLACEMENT_INVALID",
                "extension placement is malformed",
            )


@dataclass(frozen=True, slots=True)
class WideExtensionCaseSpecification:
    """Predeclared target-only case bound to one frozen target and executor."""

    case_name: str
    target_identity: str
    target_artifact_identity: str
    executor_identity: str
    runtime_identity: str
    source_object_ids: tuple[str, ...]
    family: str
    count: int
    offsets: tuple[int, ...]
    required_logical_effects: tuple[str, ...]
    resident_budget_bytes: int
    placement_group: Literal[
        "small", "resized", "pointer_table", "mixed_record", "fixed", "large",
    ]
    minimum_live_objects: int = 1
    require_high_address: bool = True
    require_equal_low_bits: bool = False
    require_aggregate_over_u32: bool = False
    case_kind: Literal["extension"] = "extension"

    def __post_init__(self) -> None:
        if (
            not isinstance(self.case_name, str)
            or not self.case_name
            or not isinstance(self.target_identity, str)
            or not self.target_identity
            or not isinstance(self.target_artifact_identity, str)
            or not self.target_artifact_identity
            or not isinstance(self.executor_identity, str)
            or not self.executor_identity
            or not isinstance(self.runtime_identity, str)
            or not self.runtime_identity
            or not isinstance(self.source_object_ids, tuple)
            or not self.source_object_ids
            or any(not isinstance(item, str) or not item
                   for item in self.source_object_ids)
            or len(set(self.source_object_ids)) != len(self.source_object_ids)
            or not isinstance(self.family, str)
            or not self.family
            or type(self.count) is not int
            or self.count <= 0
            or not isinstance(self.offsets, tuple)
            or not self.offsets
            or any(type(item) is not int or item < 0 for item in self.offsets)
            or tuple(sorted(set(self.offsets))) != self.offsets
            or not isinstance(self.required_logical_effects, tuple)
            or not self.required_logical_effects
            or any(not isinstance(item, str) or not item
                   for item in self.required_logical_effects)
            or tuple(sorted(set(self.required_logical_effects)))
            != self.required_logical_effects
            or type(self.resident_budget_bytes) is not int
            or self.resident_budget_bytes <= 0
            or type(self.minimum_live_objects) is not int
            or not 1 <= self.minimum_live_objects <= len(self.source_object_ids)
            or type(self.require_high_address) is not bool
            or type(self.require_equal_low_bits) is not bool
            or type(self.require_aggregate_over_u32) is not bool
            or self.placement_group not in {
                "small", "resized", "pointer_table", "mixed_record", "fixed",
                "large",
            }
            or self.case_kind != "extension"
            or self.require_equal_low_bits and len(self.source_object_ids) < 2
            or self.require_aggregate_over_u32 and self.minimum_live_objects < 3
        ):
            _fail(
                "WIDE_EXTENSION_SPECIFICATION_INVALID",
                "extension case declaration is malformed",
            )

    def as_record(self) -> dict[str, object]:
        return {
            "case_name": self.case_name,
            "target_identity": self.target_identity,
            "target_artifact_identity": self.target_artifact_identity,
            "executor_identity": self.executor_identity,
            "runtime_identity": self.runtime_identity,
            "source_object_ids": list(self.source_object_ids),
            "family": self.family,
            "count": self.count,
            "offsets": list(self.offsets),
            "required_logical_effects": list(self.required_logical_effects),
            "resident_budget_bytes": self.resident_budget_bytes,
            "placement_group": self.placement_group,
            "minimum_live_objects": self.minimum_live_objects,
            "require_high_address": self.require_high_address,
            "require_equal_low_bits": self.require_equal_low_bits,
            "require_aggregate_over_u32": self.require_aggregate_over_u32,
            "case_kind": self.case_kind,
        }

    @classmethod
    def from_record(cls, record: object) -> "WideExtensionCaseSpecification":
        value = _wide_record(record, {
            "case_name", "target_identity", "target_artifact_identity",
            "executor_identity", "runtime_identity", "source_object_ids",
            "family", "count", "offsets", "required_logical_effects",
            "resident_budget_bytes", "placement_group", "minimum_live_objects",
            "require_high_address", "require_equal_low_bits",
            "require_aggregate_over_u32", "case_kind",
        }, "WIDE_EXTENSION_SPECIFICATION_INVALID")
        try:
            return cls(
                value["case_name"], value["target_identity"],
                value["target_artifact_identity"], value["executor_identity"],
                value["runtime_identity"], tuple(value["source_object_ids"]),
                value["family"], value["count"], tuple(value["offsets"]),
                tuple(value["required_logical_effects"]),
                value["resident_budget_bytes"], value["placement_group"],
                value["minimum_live_objects"], value["require_high_address"],
                value["require_equal_low_bits"],
                value["require_aggregate_over_u32"], value["case_kind"],
            )
        except (TypeError, ValueError) as error:
            raise VerificationBoundaryError(
                "WIDE_EXTENSION_SPECIFICATION_INVALID",
                "extension case record values are malformed",
            ) from error


@dataclass(frozen=True, slots=True)
class WideExtensionRawObservation:
    """Executor-local result; addresses are never copied into accepted evidence."""

    case_name: str
    target_identity: str
    target_artifact_identity: str
    executor_identity: str
    runtime_identity: str
    status: WideExtensionStatus
    reason_code: str | None
    short_label: str | None
    placements: tuple[WideExtensionPlacement, ...]
    logical_effects: tuple[str, ...]
    resources: WideResourceObservation | None
    cleanup_complete: bool

    def __post_init__(self) -> None:
        if (
            not isinstance(self.case_name, str)
            or not self.case_name
            or not isinstance(self.target_identity, str)
            or not self.target_identity
            or not isinstance(self.target_artifact_identity, str)
            or not self.target_artifact_identity
            or not isinstance(self.executor_identity, str)
            or not self.executor_identity
            or not isinstance(self.runtime_identity, str)
            or not self.runtime_identity
            or self.status not in {"VERIFIED", "UNAVAILABLE", "FAILED"}
            or not isinstance(self.placements, tuple)
            or not all(isinstance(item, WideExtensionPlacement)
                       for item in self.placements)
            or not isinstance(self.logical_effects, tuple)
            or any(not isinstance(item, str) or not item
                   for item in self.logical_effects)
            or tuple(sorted(set(self.logical_effects))) != self.logical_effects
            or self.resources is not None
            and not isinstance(self.resources, WideResourceObservation)
            or type(self.cleanup_complete) is not bool
        ):
            _fail(
                "WIDE_EXTENSION_OBSERVATION_INVALID",
                "extension raw observation is malformed",
            )
        has_reason = self.reason_code is not None or self.short_label is not None
        if (
            (self.reason_code is None) != (self.short_label is None)
            or self.reason_code is not None
            and _WIDE_REASON_CODE.fullmatch(self.reason_code) is None
            or self.short_label is not None
            and (not isinstance(self.short_label, str) or not self.short_label)
            or self.status == "VERIFIED" and has_reason
            or self.status != "VERIFIED" and not has_reason
            or self.status == "UNAVAILABLE"
            and (self.placements or self.logical_effects or self.resources is not None)
        ):
            _fail(
                "WIDE_EXTENSION_OBSERVATION_INVALID",
                "extension status and reason are inconsistent",
            )


@dataclass(frozen=True, slots=True)
class WideExtensionCaseEvidence:
    """Normalized target-only evidence with no raw address fields."""

    case_name: str
    target_identity: str
    target_artifact_identity: str
    executor_identity: str
    runtime_identity: str
    status: WideExtensionStatus
    reason_code: str | None
    short_label: str | None
    source_object_ids: tuple[str, ...]
    satisfied_logical_effects: tuple[str, ...]
    resources: WideResourceObservation | None
    cleanup_complete: bool
    case_kind: Literal["extension"] = "extension"

    def __post_init__(self) -> None:
        if (
            not isinstance(self.case_name, str)
            or not self.case_name
            or not isinstance(self.target_identity, str)
            or not self.target_identity
            or not isinstance(self.target_artifact_identity, str)
            or not self.target_artifact_identity
            or not isinstance(self.executor_identity, str)
            or not self.executor_identity
            or not isinstance(self.runtime_identity, str)
            or not self.runtime_identity
            or self.status not in {"VERIFIED", "UNAVAILABLE", "FAILED"}
            or not isinstance(self.source_object_ids, tuple)
            or not self.source_object_ids
            or any(not isinstance(item, str) or not item
                   for item in self.source_object_ids)
            or len(set(self.source_object_ids)) != len(self.source_object_ids)
            or not isinstance(self.satisfied_logical_effects, tuple)
            or any(not isinstance(item, str) or not item
                   for item in self.satisfied_logical_effects)
            or tuple(sorted(set(self.satisfied_logical_effects)))
            != self.satisfied_logical_effects
            or self.resources is not None
            and not isinstance(self.resources, WideResourceObservation)
            or type(self.cleanup_complete) is not bool
            or self.case_kind != "extension"
        ):
            _fail(
                "WIDE_EXTENSION_EVIDENCE_INVALID",
                "extension evidence is malformed",
            )
        has_reason = self.reason_code is not None or self.short_label is not None
        if (
            (self.reason_code is None) != (self.short_label is None)
            or self.reason_code is not None
            and _WIDE_REASON_CODE.fullmatch(self.reason_code) is None
            or self.short_label is not None
            and (not isinstance(self.short_label, str) or not self.short_label)
            or self.status == "VERIFIED"
            and (has_reason or self.resources is None
                 or not self.satisfied_logical_effects
                 or not self.cleanup_complete)
            or self.status == "UNAVAILABLE"
            and (not has_reason or self.resources is not None
                 or self.satisfied_logical_effects)
            or self.status == "FAILED" and not has_reason
        ):
            _fail(
                "WIDE_EXTENSION_EVIDENCE_INVALID",
                "extension evidence status is inconsistent",
            )

    def as_record(self) -> dict[str, object]:
        return {
            "case_name": self.case_name,
            "target_identity": self.target_identity,
            "target_artifact_identity": self.target_artifact_identity,
            "executor_identity": self.executor_identity,
            "runtime_identity": self.runtime_identity,
            "status": self.status,
            "reason_code": self.reason_code,
            "short_label": self.short_label,
            "source_object_ids": list(self.source_object_ids),
            "satisfied_logical_effects": list(self.satisfied_logical_effects),
            "resources": None if self.resources is None else self.resources.as_record(),
            "cleanup_complete": self.cleanup_complete,
            "case_kind": self.case_kind,
        }

    @classmethod
    def from_record(
        cls, record: object, *, expected: WideExtensionCaseSpecification,
    ) -> "WideExtensionCaseEvidence":
        value = _wide_record(record, {
            "case_name", "target_identity", "target_artifact_identity",
            "executor_identity", "runtime_identity", "status", "reason_code",
            "short_label", "source_object_ids", "satisfied_logical_effects",
            "resources", "cleanup_complete", "case_kind",
        }, "WIDE_EXTENSION_EVIDENCE_INVALID")
        if value["case_name"] != expected.case_name:
            _fail(
                "WIDE_EXTENSION_EVIDENCE_INVALID",
                "extension evidence names another case",
            )
        resources = (
            None if value["resources"] is None
            else WideResourceObservation.from_record(value["resources"])
        )
        try:
            return cls(
                value["case_name"], value["target_identity"],
                value["target_artifact_identity"], value["executor_identity"],
                value["runtime_identity"], value["status"], value["reason_code"],
                value["short_label"], tuple(value["source_object_ids"]),
                tuple(value["satisfied_logical_effects"]), resources,
                value["cleanup_complete"], value["case_kind"],
            )
        except (TypeError, ValueError) as error:
            raise VerificationBoundaryError(
                "WIDE_EXTENSION_EVIDENCE_INVALID",
                "extension evidence record values are malformed",
            ) from error


class WideExtensionExecutor(Protocol):
    def execute_extension(
        self, specification: WideExtensionCaseSpecification
    ) -> WideExtensionRawObservation:
        """Run one predeclared target-only case in fresh executor state."""


@dataclass(frozen=True, slots=True)
class NativeWideExtensionExecutor:
    """Fresh-process native AArch64 executor for W41 extension cases."""

    boundary: RuleVerificationBoundary
    runtime_object: Path
    target_object: Path
    target_entry_symbol: str
    resident_budget_bytes: int
    compiler_command: str | None = None
    timeout_seconds: int = 120
    linked_target_objects: tuple[Path, ...] = ()

    def __post_init__(self) -> None:
        if (
            not isinstance(self.boundary, RuleVerificationBoundary)
            or self.boundary.target.backend_label != "direct_rule_wide_data64"
            or not isinstance(self.runtime_object, Path)
            or not self.runtime_object.is_file()
            or not isinstance(self.target_object, Path)
            or not self.target_object.is_file()
            or not isinstance(self.target_entry_symbol, str)
            or not self.target_entry_symbol
            or type(self.resident_budget_bytes) is not int
            or self.resident_budget_bytes <= 0
            or self.compiler_command is not None
            and (not isinstance(self.compiler_command, str)
                 or not self.compiler_command)
            or type(self.timeout_seconds) is not int
            or self.timeout_seconds <= 0
            or not isinstance(self.linked_target_objects, tuple)
            or any(
                not isinstance(item, Path) or not item.is_file()
                for item in self.linked_target_objects
            )
            or len(set(self.linked_target_objects))
            != len(self.linked_target_objects)
        ):
            _fail(
                "WIDE_EXTENSION_EXECUTOR_INVALID",
                "native extension executor configuration is invalid",
            )

    def execute_extension(
        self, specification: WideExtensionCaseSpecification
    ) -> WideExtensionRawObservation:
        from .io import sha256_file
        from .wide_runtime import (
            WIDE_EXTENSION_EXECUTOR_VERSION,
            WIDE_RUNTIME_CONTRACT_VERSION,
            inspect_wide_runtime_object,
            run_wide_runtime_extension_probe,
        )

        runtime_identity = sha256_file(self.runtime_object)
        target_objects = (self.target_object, *self.linked_target_objects)
        target_artifact_identity = wide_target_module_identity(target_objects)
        if (
            specification.target_identity != self.boundary.target.target_identity
            or specification.target_artifact_identity
            != target_artifact_identity
            or specification.executor_identity != WIDE_EXTENSION_EXECUTOR_VERSION
            or specification.runtime_identity != runtime_identity
        ):
            _fail(
                "WIDE_EXTENSION_BINDING_MISMATCH",
                "native extension case is not bound to this target and runtime",
            )
        group_contracts = {
            "small": (1, frozenset()),
            "resized": (
                1, frozenset({"resize_preserves_prefix", "high_object_is_freed"}),
            ),
            "pointer_table": (
                1, frozenset({
                    "high_pointer_survives_array_storage", "array_order_preserved",
                }),
            ),
            "mixed_record": (
                2, frozenset({
                    "high_pointer_survives_field_storage",
                    "field_reload_preserves_identity",
                }),
            ),
            "fixed": (
                2, frozenset({
                    "equal_low_bits_do_not_alias", "object_ids_remain_distinct",
                }),
            ),
            "large": (3, frozenset()),
        }
        group_arity, group_effects = group_contracts[specification.placement_group]
        if (
            len(specification.source_object_ids) != group_arity
            or not group_effects.issubset(specification.required_logical_effects)
        ):
            _fail(
                "WIDE_EXTENSION_BINDING_MISMATCH",
                "native extension placement group disagrees with the case contract",
            )
        if _wide_target_symbol_bytes(
            self.target_object, self.target_entry_symbol
        ) != self.boundary.target.target_bytes:
            _fail(
                "WIDE_EXTENSION_TARGET_ARTIFACT_MISMATCH",
                "native target object differs from the frozen target bytes",
            )
        _validate_linked_target_graph(target_objects)
        try:
            validation = json.loads(self.boundary.target.validation_identity)
            runtime_contract = validation["wide_plan"]["wide_runtime"]
            pointer_registers = validation["pointer_registers"]
        except (KeyError, TypeError, ValueError) as error:
            raise VerificationBoundaryError(
                "WIDE_EXTENSION_BINDING_MISMATCH",
                "frozen target omits its wide runtime contract",
            ) from error
        if (
            not isinstance(runtime_contract, dict)
            or runtime_contract.get("contract_version")
            != WIDE_RUNTIME_CONTRACT_VERSION
            or not isinstance(pointer_registers, dict)
            or 0 not in pointer_registers.get("entry", ())
            or 0 not in pointer_registers.get("exit", ())
            or inspect_wide_runtime_object(self.runtime_object).get("status")
            != "passed"
        ):
            _fail(
                "WIDE_EXTENSION_RUNTIME_MISMATCH",
                "native extension runtime failed its frozen contract",
            )
        report = run_wide_runtime_extension_probe(
            runtime_object=self.runtime_object,
            target_objects=target_objects,
            target_entry_symbol=self.target_entry_symbol,
            compiler_command=self.compiler_command,
            resident_budget_bytes=min(
                self.resident_budget_bytes,
                specification.resident_budget_bytes,
            ),
            timeout_seconds=self.timeout_seconds,
        )
        status = report.get("status")
        if status not in {"VERIFIED", "UNAVAILABLE", "FAILED"}:
            _fail(
                "WIDE_EXTENSION_OBSERVATION_INVALID",
                "native extension probe returned an unknown status",
            )
        if status != "VERIFIED":
            reason_code = report.get("reason_code")
            short_label = report.get("short_label")
            if (
                not isinstance(reason_code, str)
                or _WIDE_REASON_CODE.fullmatch(reason_code) is None
                or not isinstance(short_label, str)
                or not short_label
            ):
                _fail(
                    "WIDE_EXTENSION_OBSERVATION_INVALID",
                    "native extension failure omitted its bounded reason",
                )
            return WideExtensionRawObservation(
                specification.case_name,
                specification.target_identity,
                target_artifact_identity,
                WIDE_EXTENSION_EXECUTOR_VERSION,
                runtime_identity,
                status,
                reason_code,
                short_label,
                (),
                (),
                None,
                bool(report.get("cleanup_complete")),
            )
        effects = report.get("logical_effects")
        effect_producers = report.get("effect_producers")
        resources = report.get("resources")
        placement_groups = report.get("placements")
        placement_sizes = report.get("placement_sizes")
        if (
            not isinstance(effects, tuple)
            or not set(specification.required_logical_effects) <= set(effects)
            or not isinstance(effect_producers, dict)
            or any(
                effect in _TRANSLATED_PILOT_EFFECTS
                and effect_producers.get(effect) != "translated_artifact"
                for effect in specification.required_logical_effects
            )
            or not isinstance(resources, dict)
            or not isinstance(placement_groups, dict)
            or not isinstance(placement_sizes, dict)
        ):
            return WideExtensionRawObservation(
                specification.case_name,
                specification.target_identity,
                target_artifact_identity,
                WIDE_EXTENSION_EXECUTOR_VERSION,
                runtime_identity,
                "FAILED",
                "WIDE_EXTENSION_EFFECT_UNSUPPORTED",
                "native extension probe did not cover the declared effect",
                (),
                (),
                None,
                bool(report.get("cleanup_complete")),
            )
        group = specification.placement_group
        addresses = placement_groups.get(group)
        logical_sizes = placement_sizes.get(group)
        if (
            not isinstance(addresses, tuple)
            or not isinstance(logical_sizes, tuple)
            or len(addresses) != len(logical_sizes)
            or len(addresses) != len(specification.source_object_ids)
            or any(type(item) is not int for item in addresses)
            or any(type(item) is not int or item <= 0 for item in logical_sizes)
        ):
            return WideExtensionRawObservation(
                specification.case_name,
                specification.target_identity,
                target_artifact_identity,
                WIDE_EXTENSION_EXECUTOR_VERSION,
                runtime_identity,
                "FAILED",
                "WIDE_EXTENSION_PLACEMENT_MISSING",
                "native extension probe omitted a declared object",
                (),
                (),
                None,
                bool(report.get("cleanup_complete")),
            )
        if any(
            max(specification.offsets) >= size
            for size in logical_sizes[:len(specification.source_object_ids)]
        ):
            return WideExtensionRawObservation(
                specification.case_name,
                specification.target_identity,
                target_artifact_identity,
                WIDE_EXTENSION_EXECUTOR_VERSION,
                runtime_identity,
                "FAILED",
                "WIDE_EXTENSION_OFFSET_OUT_OF_BOUNDS",
                "declared extension offset exceeds the observed object",
                (),
                (),
                None,
                bool(report.get("cleanup_complete")),
            )
        placements = tuple(
            WideExtensionPlacement(
                object_id,
                specification.family,
                specification.count,
                address,
                logical_size,
            )
            for object_id, address, logical_size in zip(
                specification.source_object_ids,
                addresses,
                logical_sizes,
                strict=False,
            )
        )
        return WideExtensionRawObservation(
            specification.case_name,
            specification.target_identity,
            target_artifact_identity,
            WIDE_EXTENSION_EXECUTOR_VERSION,
            runtime_identity,
            "VERIFIED",
            None,
            None,
            placements,
            specification.required_logical_effects,
            WideResourceObservation(
                int(resources.get("requested_bytes", -1)),
                int(resources.get("reserved_bytes", -1)),
                int(resources.get("touched_bytes", -1)),
                int(resources.get("resident_bytes", -1)),
            ),
            bool(report.get("cleanup_complete")),
        )


def wide_target_module_identity(target_objects: tuple[Path, ...]) -> str:
    """Bind an ordered linked target-object cohort at one artifact boundary."""

    from .io import sha256_file

    if (
        not isinstance(target_objects, tuple)
        or not target_objects
        or any(not isinstance(item, Path) or not item.is_file()
               for item in target_objects)
        or len(set(target_objects)) != len(target_objects)
    ):
        _fail(
            "WIDE_EXTENSION_TARGET_ARTIFACT_MISMATCH",
            "linked target object cohort is malformed",
        )
    if len(target_objects) == 1:
        return sha256_file(target_objects[0])
    return "wide-target-module-" + stable_digest(
        [sha256_file(item) for item in target_objects]
    )


def _validate_linked_target_graph(target_objects: tuple[Path, ...]) -> None:
    """Require every target relocation to resolve inside the frozen module/runtime."""

    from elftools.elf.elffile import ELFFile
    from elftools.elf.sections import SymbolTableSection
    from .wide_runtime import WIDE_RUNTIME_SYMBOLS

    defined: set[str] = set()
    undefined: set[str] = set()
    try:
        for path in target_objects:
            with path.open("rb") as stream:
                elf = ELFFile(stream)
                if (
                    elf.elfclass != 64
                    or not elf.little_endian
                    or str(elf.header["e_machine"]) != "EM_AARCH64"
                    or str(elf.header["e_type"]) != "ET_REL"
                ):
                    raise ValueError("target object identity")
                for section in elf.iter_sections():
                    if not isinstance(section, SymbolTableSection):
                        continue
                    for symbol in section.iter_symbols():
                        name = str(symbol.name)
                        if not name:
                            continue
                        if str(symbol["st_shndx"]) == "SHN_UNDEF":
                            undefined.add(name)
                        else:
                            defined.add(name)
    except (OSError, KeyError, TypeError, ValueError) as error:
        raise VerificationBoundaryError(
            "WIDE_EXTENSION_TARGET_ARTIFACT_MISMATCH",
            "linked target module could not be inspected",
        ) from error
    unresolved = undefined - defined - set(WIDE_RUNTIME_SYMBOLS)
    if unresolved:
        _fail(
            "WIDE_EXECUTION_UNRESOLVED_CALL",
            "linked target module has an unresolved call or relocation",
        )


def _wide_target_symbol_bytes(path: Path, symbol_name: str) -> bytes:
    """Extract one exact AArch64 function body from the bound target object."""

    from elftools.elf.elffile import ELFFile
    from elftools.elf.sections import SymbolTableSection

    try:
        with path.open("rb") as stream:
            elf = ELFFile(stream)
            if (
                elf.elfclass != 64
                or not elf.little_endian
                or elf["e_machine"] != "EM_AARCH64"
            ):
                _fail(
                    "WIDE_EXTENSION_TARGET_ARTIFACT_MISMATCH",
                    "native target object is not little-endian AArch64",
                )
            matches = []
            for section in elf.iter_sections():
                if not isinstance(section, SymbolTableSection):
                    continue
                for symbol in section.iter_symbols():
                    if (
                        symbol.name == symbol_name
                        and symbol["st_shndx"] != "SHN_UNDEF"
                        and str(symbol["st_info"]["type"]) == "STT_FUNC"
                        and int(symbol["st_size"]) > 0
                    ):
                        matches.append(symbol)
            if len(matches) != 1:
                _fail(
                    "WIDE_EXTENSION_TARGET_ARTIFACT_MISMATCH",
                    "native target entry is absent or ambiguous",
                )
            symbol = matches[0]
            section = elf.get_section(int(symbol["st_shndx"]))
            start = int(symbol["st_value"]) - int(section["sh_addr"])
            size = int(symbol["st_size"])
            data = section.data()
            if start < 0 or start + size > len(data):
                _fail(
                    "WIDE_EXTENSION_TARGET_ARTIFACT_MISMATCH",
                    "native target entry falls outside its section",
                )
            return bytes(data[start:start + size])
    except (OSError, KeyError, TypeError, ValueError) as error:
        raise VerificationBoundaryError(
            "WIDE_EXTENSION_TARGET_ARTIFACT_MISMATCH",
            "native target object could not be inspected",
        ) from error


def execute_wide_extension_case(
    specification: WideExtensionCaseSpecification,
    executor: WideExtensionExecutor,
) -> WideExtensionCaseEvidence:
    """Validate one target-only observation and discard all raw addresses."""

    raw = executor.execute_extension(specification)
    if not isinstance(raw, WideExtensionRawObservation):
        _fail(
            "WIDE_EXTENSION_OBSERVATION_INVALID",
            "extension executor returned another observation type",
        )
    if (
        raw.case_name != specification.case_name
        or raw.target_identity != specification.target_identity
        or raw.target_artifact_identity
        != specification.target_artifact_identity
        or raw.executor_identity != specification.executor_identity
        or raw.runtime_identity != specification.runtime_identity
    ):
        _fail(
            "WIDE_EXTENSION_BINDING_MISMATCH",
            "extension observation names another case, target, or executor",
        )
    if raw.status != "VERIFIED":
        return WideExtensionCaseEvidence(
            raw.case_name,
            raw.target_identity,
            raw.target_artifact_identity,
            raw.executor_identity,
            raw.runtime_identity,
            raw.status,
            raw.reason_code,
            raw.short_label,
            specification.source_object_ids,
            (),
            raw.resources,
            raw.cleanup_complete,
        )
    placements = {item.source_object_id: item for item in raw.placements}
    if (
        len(placements) != len(raw.placements)
        or set(placements) != set(specification.source_object_ids)
        or any(item.family != specification.family
               for item in raw.placements)
        or any(item.count != specification.count for item in raw.placements)
        or len(raw.placements) < specification.minimum_live_objects
        or raw.resources is None
        or raw.resources.requested_bytes <= 0
        or raw.resources.reserved_bytes <= 0
        or raw.resources.touched_bytes <= 0
        or raw.resources.resident_bytes <= 0
        or raw.resources.resident_bytes > specification.resident_budget_bytes
        or raw.logical_effects != specification.required_logical_effects
        or not raw.cleanup_complete
    ):
        _fail(
            "WIDE_EXTENSION_CONTRACT_FAILED",
            "extension observation violates its declared logical contract",
        )
    if any(
        max(specification.offsets) >= item.logical_bytes
        for item in raw.placements
    ):
        _fail(
            "WIDE_EXTENSION_OFFSET_OUT_OF_BOUNDS",
            "extension observation does not cover a declared offset",
        )
    if specification.require_high_address and not any(
        item.address > 0xFFFF_FFFF for item in raw.placements
    ):
        _fail(
            "WIDE_EXTENSION_HIGH_ADDRESS_MISSING",
            "extension case did not observe a high pointer",
        )
    intervals = sorted(
        (item.address, item.address + item.logical_bytes)
        for item in raw.placements
    )
    if any(left[1] > right[0] for left, right in zip(intervals, intervals[1:])):
        _fail(
            "WIDE_EXTENSION_OBJECT_ALIAS",
            "extension object placements overlap",
        )
    if specification.require_equal_low_bits:
        pairs = (
            (left, right)
            for index, left in enumerate(raw.placements)
            for right in raw.placements[index + 1:]
        )
        if not any(
            left.address != right.address
            and (left.address & 0xFFFF_FFFF) == (right.address & 0xFFFF_FFFF)
            and abs(left.address - right.address) % 0x1_0000_0000 == 0
            for left, right in pairs
        ):
            _fail(
                "WIDE_EXTENSION_LOW_BITS_DISTINCT_MISSING",
                "extension case lacks distinct equal-low-bit objects",
            )
    if (
        specification.require_aggregate_over_u32
        and (
            raw.resources.requested_bytes <= 0xFFFF_FFFF
            or sum(item.logical_bytes for item in raw.placements)
            <= 0xFFFF_FFFF
            or raw.resources.requested_bytes
            != sum(item.logical_bytes for item in raw.placements)
        )
    ):
        _fail(
            "WIDE_EXTENSION_AGGREGATE_TOO_SMALL",
            "extension reservations do not exceed the ARM32 domain",
        )
    return WideExtensionCaseEvidence(
        raw.case_name,
        raw.target_identity,
        raw.target_artifact_identity,
        raw.executor_identity,
        raw.runtime_identity,
        "VERIFIED",
        None,
        None,
        specification.source_object_ids,
        specification.required_logical_effects,
        raw.resources,
        True,
    )


@dataclass(frozen=True, slots=True)
class WideCaseSpecification:
    case_name: str
    initial_state: WideInitialState
    projection: WideProjectionMap
    required_obligations: tuple[str, ...]
    case_kind: Literal["common"] = "common"

    def __post_init__(self) -> None:
        if (not self.case_name
                or not isinstance(self.initial_state, WideInitialState)
                or self.case_name != self.initial_state.recipe_label
                or not isinstance(self.projection, WideProjectionMap)
                or not self.required_obligations
                or any(not isinstance(item, str) or not item
                       for item in self.required_obligations)
                or tuple(sorted(set(self.required_obligations))) != self.required_obligations):
            _fail("WIDE_CASE_SPECIFICATION_INVALID", "wide case declaration is malformed")
        if self.case_kind != "common":
            _fail("WIDE_CASE_SPECIFICATION_INVALID", "wide case declaration is malformed")

    def as_record(self) -> dict[str, object]:
        return {
            "case_name": self.case_name,
            "initial_state": self.initial_state.as_record(),
            "projection": _wide_projection_record(self.projection),
            "required_obligations": list(self.required_obligations),
            "case_kind": self.case_kind,
        }

    @classmethod
    def from_record(cls, record: object) -> "WideCaseSpecification":
        value = _wide_record(record, {
            "case_name", "initial_state", "projection", "required_obligations",
            "case_kind",
        }, "WIDE_CASE_SPECIFICATION_INVALID")
        try:
            return cls(
                value["case_name"],
                WideInitialState.from_record(value["initial_state"]),
                _wide_projection_from_record(value["projection"]),
                tuple(value["required_obligations"]), value["case_kind"],
            )
        except (TypeError, ValueError) as error:
            raise VerificationBoundaryError(
                "WIDE_CASE_SPECIFICATION_INVALID",
                "wide case record values are malformed",
            ) from error


@dataclass(frozen=True, slots=True)
class WideMutationSpecification:
    mutation_name: str
    mutation_class: str
    case_name: str
    expected_reason_code: str

    def __post_init__(self) -> None:
        if (not isinstance(self.mutation_name, str) or not self.mutation_name
                or not isinstance(self.mutation_class, str)
                or not self.mutation_class
                or not isinstance(self.case_name, str) or not self.case_name
                or not isinstance(self.expected_reason_code, str)
                or _WIDE_REASON_CODE.fullmatch(self.expected_reason_code) is None
                or _WIDE_MUTATION_REASON_BY_CLASS.get(self.mutation_class)
                != self.expected_reason_code):
            _fail("WIDE_MUTATION_SPECIFICATION_INVALID", "wide mutation declaration is malformed")

    def as_record(self) -> dict[str, str]:
        return {
            "mutation_name": self.mutation_name,
            "mutation_class": self.mutation_class,
            "case_name": self.case_name,
            "expected_reason_code": self.expected_reason_code,
        }

    @classmethod
    def from_record(cls, record: object) -> "WideMutationSpecification":
        value = _wide_record(record, {
            "mutation_name", "mutation_class", "case_name", "expected_reason_code",
        }, "WIDE_MUTATION_SPECIFICATION_INVALID")
        return cls(
            value["mutation_name"], value["mutation_class"], value["case_name"],
            value["expected_reason_code"],
        )


@dataclass(frozen=True, slots=True)
class WideQualificationSpecification:
    backend: str
    source_artifact_identity: str
    target_identity: str
    wide_contract_id: str
    approved_layouts_identity: str
    runtime_contract_id: str
    common_target_executor_identity: str
    source_instruction_ids: tuple[str, ...]
    admitted_source_instruction_ids: tuple[str, ...]
    cases: tuple[WideCaseSpecification, ...]
    mutations: tuple[WideMutationSpecification, ...]
    dependencies: tuple[str, ...]
    extension_cases: tuple[WideExtensionCaseSpecification, ...] = ()

    @classmethod
    def create(
        cls, boundary: RuleVerificationBoundary, *,
        cases: tuple[WideCaseSpecification, ...],
        mutations: tuple[WideMutationSpecification, ...],
        dependencies: tuple[str, ...] = (),
        extension_cases: tuple[WideExtensionCaseSpecification, ...] = (),
    ) -> "WideQualificationSpecification":
        try:
            validation = json.loads(boundary.target.validation_identity)
            wide_plan = validation["wide_plan"]
            wide_contract_id = wide_plan["contract_id"]
            approved_layouts_identity = wide_plan["approved_layouts_identity"]
            runtime_contract_id = wide_plan["wide_runtime"]["contract_id"]
            admitted_instruction_ids = tuple(
                wide_plan["admitted_instruction_ids"]
            )
        except (KeyError, TypeError, ValueError) as error:
            raise VerificationBoundaryError(
                "WIDE_SPECIFICATION_BINDING",
                "wide target omits its module/layout/runtime cohort contract",
            ) from error
        value = cls(
            "direct_rule_wide_data64", boundary.source_image.artifact_identity,
            boundary.target.target_identity, wide_contract_id,
            approved_layouts_identity, runtime_contract_id,
            boundary.target.executor_identity,
            boundary.target.source_instruction_ids, admitted_instruction_ids,
            tuple(sorted(cases, key=lambda item: item.case_name)),
            tuple(sorted(mutations, key=lambda item: item.mutation_name)),
            tuple(sorted(set(dependencies))),
            tuple(sorted(extension_cases, key=lambda item: item.case_name)),
        )
        value.validate(boundary)
        return value

    def __post_init__(self) -> None:
        typed_cases = (
            isinstance(self.cases, tuple)
            and all(isinstance(item, WideCaseSpecification)
                    for item in self.cases)
        )
        typed_mutations = (
            isinstance(self.mutations, tuple)
            and all(isinstance(item, WideMutationSpecification)
                    for item in self.mutations)
        )
        typed_extension_cases = (
            isinstance(self.extension_cases, tuple)
            and all(isinstance(item, WideExtensionCaseSpecification)
                    for item in self.extension_cases)
        )
        case_names = (
            {item.case_name for item in self.cases} if typed_cases else set()
        )
        extension_case_names = (
            {item.case_name for item in self.extension_cases}
            if typed_extension_cases else set()
        )
        all_case_names = case_names | extension_case_names
        if (self.backend != "direct_rule_wide_data64"
                or not self.source_artifact_identity or not self.target_identity
                or not self.wide_contract_id
                or not self.approved_layouts_identity
                or not self.runtime_contract_id
                or not self.common_target_executor_identity
                or not self.source_instruction_ids or not self.cases
                or not self.admitted_source_instruction_ids
                or len(set(self.admitted_source_instruction_ids))
                != len(self.admitted_source_instruction_ids)
                or not typed_cases or not typed_mutations
                or not typed_extension_cases
                or len(case_names) != len(self.cases)
                or len(extension_case_names) != len(self.extension_cases)
                or self.extension_cases and len({
                    (
                        item.target_artifact_identity,
                        item.executor_identity,
                        item.runtime_identity,
                    )
                    for item in self.extension_cases
                }) != 1
                or case_names & extension_case_names
                or len({item.mutation_name for item in self.mutations}) != len(self.mutations)
                or any(item.case_name not in all_case_names for item in self.mutations)
                or tuple(sorted(self.cases, key=lambda item: item.case_name))
                != self.cases
                or tuple(sorted(
                    self.extension_cases, key=lambda item: item.case_name
                )) != self.extension_cases
                or tuple(sorted(
                    self.mutations, key=lambda item: item.mutation_name
                )) != self.mutations
                or tuple(sorted(set(self.dependencies))) != self.dependencies):
            _fail("WIDE_SPECIFICATION_INVALID", "wide qualification is malformed")

    def validate(self, boundary: RuleVerificationBoundary) -> None:
        try:
            wide_plan = json.loads(boundary.target.validation_identity)["wide_plan"]
        except (KeyError, TypeError, ValueError) as error:
            raise VerificationBoundaryError(
                "WIDE_SPECIFICATION_BINDING",
                "wide target omits its frozen module contract",
            ) from error
        if (boundary.target.backend_label != self.backend
                or boundary.source_image.artifact_identity != self.source_artifact_identity
                or boundary.target.target_identity != self.target_identity
                or boundary.target.source_instruction_ids != self.source_instruction_ids
                or wide_plan.get("contract_id") != self.wide_contract_id
                or wide_plan.get("approved_layouts_identity")
                != self.approved_layouts_identity
                or wide_plan.get("wide_runtime", {}).get("contract_id")
                != self.runtime_contract_id
                or boundary.target.executor_identity
                != self.common_target_executor_identity
                or tuple(wide_plan.get("admitted_instruction_ids", ()))
                != self.admitted_source_instruction_ids
                or any(item.projection.target_identity != self.target_identity for item in self.cases)
                or any(item.target_identity != self.target_identity
                       for item in self.extension_cases)):
            _fail("WIDE_SPECIFICATION_BINDING", "qualification names another boundary")

    @property
    def source_instruction_keys(self) -> tuple[tuple[str, str], ...]:
        return tuple((self.source_artifact_identity, item)
                     for item in self.source_instruction_ids)

    @property
    def admitted_source_instruction_keys(self) -> tuple[tuple[str, str], ...]:
        return tuple(
            (self.source_artifact_identity, item)
            for item in self.admitted_source_instruction_ids
        )

    def as_record(self) -> dict[str, object]:
        return {
            "backend": self.backend,
            "source_artifact_identity": self.source_artifact_identity,
            "target_identity": self.target_identity,
            "wide_contract_id": self.wide_contract_id,
            "approved_layouts_identity": self.approved_layouts_identity,
            "runtime_contract_id": self.runtime_contract_id,
            "common_target_executor_identity": self.common_target_executor_identity,
            "source_instruction_ids": list(self.source_instruction_ids),
            "admitted_source_instruction_ids": list(
                self.admitted_source_instruction_ids
            ),
            "cases": [item.as_record() for item in self.cases],
            "mutations": [item.as_record() for item in self.mutations],
            "dependencies": list(self.dependencies),
            "extension_cases": [item.as_record() for item in self.extension_cases],
        }

    @classmethod
    def from_record(cls, record: object) -> "WideQualificationSpecification":
        value = _wide_record(record, {
            "backend", "source_artifact_identity", "target_identity",
            "wide_contract_id", "approved_layouts_identity",
            "runtime_contract_id", "common_target_executor_identity",
            "source_instruction_ids",
            "admitted_source_instruction_ids", "cases", "mutations",
            "dependencies", "extension_cases",
        }, "WIDE_SPECIFICATION_INVALID")
        try:
            return cls(
                value["backend"], value["source_artifact_identity"],
                value["target_identity"], value["wide_contract_id"],
                value["approved_layouts_identity"], value["runtime_contract_id"],
                value["common_target_executor_identity"],
                tuple(value["source_instruction_ids"]),
                tuple(value["admitted_source_instruction_ids"]),
                tuple(WideCaseSpecification.from_record(item)
                      for item in value["cases"]),
                tuple(WideMutationSpecification.from_record(item)
                      for item in value["mutations"]),
                tuple(value["dependencies"]),
                tuple(WideExtensionCaseSpecification.from_record(item)
                      for item in value["extension_cases"]),
            )
        except (TypeError, ValueError) as error:
            raise VerificationBoundaryError(
                "WIDE_SPECIFICATION_INVALID",
                "wide specification record values are malformed",
            ) from error


@dataclass(frozen=True, slots=True)
class WideCaseEvidence:
    case_name: str
    passed: bool
    satisfied_obligations: tuple[str, ...]
    source_state: ProjectedState
    target_state: ProjectedState
    case_kind: Literal["common"] = "common"

    def __post_init__(self) -> None:
        if (not isinstance(self.case_name, str) or not self.case_name
                or type(self.passed) is not bool
                or not isinstance(self.satisfied_obligations, tuple)
                or any(not isinstance(item, str) or not item
                       for item in self.satisfied_obligations)
                or tuple(sorted(set(self.satisfied_obligations)))
                != self.satisfied_obligations
                or not isinstance(self.source_state, ProjectedState)
                or not isinstance(self.target_state, ProjectedState)
                or self.case_kind != "common"):
            _fail("WIDE_CASE_EVIDENCE_INVALID", "wide case evidence is malformed")

    def as_record(self) -> dict[str, object]:
        return {
            "case_name": self.case_name,
            "passed": self.passed,
            "satisfied_obligations": list(self.satisfied_obligations),
            "source_state": _projected_state_record(self.source_state),
            "target_state": _projected_state_record(self.target_state),
            "case_kind": self.case_kind,
        }

    @classmethod
    def from_record(
        cls, record: object, *, expected: WideCaseSpecification,
    ) -> "WideCaseEvidence":
        value = _wide_record(record, {
            "case_name", "passed", "satisfied_obligations", "source_state",
            "target_state", "case_kind",
        }, "WIDE_CASE_EVIDENCE_INVALID")
        if value["case_name"] != expected.case_name:
            _fail("WIDE_CASE_EVIDENCE_INVALID", "wide evidence names another case")
        try:
            return cls(
                value["case_name"], value["passed"],
                tuple(value["satisfied_obligations"]),
                _projected_state_from_record(value["source_state"]),
                _projected_state_from_record(value["target_state"]),
                value["case_kind"],
            )
        except (TypeError, ValueError) as error:
            raise VerificationBoundaryError(
                "WIDE_CASE_EVIDENCE_INVALID",
                "wide case evidence record values are malformed",
            ) from error


@dataclass(frozen=True, slots=True)
class WideMutationEvidence:
    mutation_name: str
    mutation_class: str
    detected: bool
    reason_code: str | None

    def __post_init__(self) -> None:
        if (not isinstance(self.mutation_name, str) or not self.mutation_name
                or not isinstance(self.mutation_class, str)
                or not self.mutation_class
                or type(self.detected) is not bool
                or self.reason_code is not None
                and _WIDE_REASON_CODE.fullmatch(self.reason_code) is None
                or self.detected and self.reason_code is None):
            _fail("WIDE_MUTATION_EVIDENCE_INVALID", "wide mutation evidence is malformed")

    def as_record(self) -> dict[str, object]:
        return {
            "mutation_name": self.mutation_name,
            "mutation_class": self.mutation_class,
            "detected": self.detected,
            "reason_code": self.reason_code,
        }

    @classmethod
    def from_record(
        cls, record: object, *, expected: WideMutationSpecification,
    ) -> "WideMutationEvidence":
        value = _wide_record(record, {
            "mutation_name", "mutation_class", "detected", "reason_code",
        }, "WIDE_MUTATION_EVIDENCE_INVALID")
        if value["mutation_name"] != expected.mutation_name:
            _fail(
                "WIDE_MUTATION_EVIDENCE_INVALID",
                "wide mutation evidence names another mutation",
            )
        return cls(
            value["mutation_name"], value["mutation_class"], value["detected"],
            value["reason_code"],
        )


@dataclass(frozen=True, slots=True)
class WideQualificationEvidence:
    backend: str
    specification: WideQualificationSpecification
    cases: tuple[WideCaseEvidence, ...]
    mutations: tuple[WideMutationEvidence, ...]
    replay_orders: tuple[str, ...]
    claimed_promoted: bool
    extension_cases: tuple[WideExtensionCaseEvidence, ...] = ()

    def __post_init__(self) -> None:
        if (self.backend != "direct_rule_wide_data64"
                or not isinstance(self.specification,
                                  WideQualificationSpecification)
                or not isinstance(self.cases, tuple)
                or not all(isinstance(item, WideCaseEvidence)
                           for item in self.cases)
                or not isinstance(self.mutations, tuple)
                or not all(isinstance(item, WideMutationEvidence)
                           for item in self.mutations)
                or not isinstance(self.extension_cases, tuple)
                or not all(isinstance(item, WideExtensionCaseEvidence)
                           for item in self.extension_cases)
                or not isinstance(self.replay_orders, tuple)
                or tuple(sorted(set(self.replay_orders))) != self.replay_orders
                or type(self.claimed_promoted) is not bool
                or any(item not in {"forward", "reverse"} for item in self.replay_orders)
                or tuple(sorted(self.cases, key=lambda item: item.case_name)) != self.cases
                or len({item.case_name for item in self.cases}) != len(self.cases)
                or tuple(sorted(self.mutations, key=lambda item: item.mutation_name)) != self.mutations
                or len({item.mutation_name for item in self.mutations})
                != len(self.mutations)
                or tuple(sorted(
                    self.extension_cases, key=lambda item: item.case_name
                )) != self.extension_cases
                or len({item.case_name for item in self.extension_cases})
                != len(self.extension_cases)):
            _fail("WIDE_EVIDENCE_INVALID", "wide evidence is malformed")

    def as_record(self) -> dict[str, object]:
        return {
            "schema_version": 1,
            "backend": self.backend,
            "specification": self.specification.as_record(),
            "cases": [item.as_record() for item in self.cases],
            "mutations": [item.as_record() for item in self.mutations],
            "replay_orders": list(self.replay_orders),
            "claimed_promoted": self.claimed_promoted,
            "extension_cases": [item.as_record() for item in self.extension_cases],
        }

    @classmethod
    def from_record(
        cls, record: object, *, expected_specification: WideQualificationSpecification,
    ) -> "WideQualificationEvidence":
        value = _wide_record(record, {
            "schema_version", "backend", "specification", "cases", "mutations",
            "replay_orders", "claimed_promoted", "extension_cases",
        }, "WIDE_EVIDENCE_INVALID")
        if (
            value["schema_version"] != 1
            or value["specification"] != expected_specification.as_record()
        ):
            _fail(
                "WIDE_EVIDENCE_INVALID",
                "wide evidence record does not match its expected specification",
            )
        expected_cases = {
            item.case_name: item for item in expected_specification.cases
        }
        expected_mutations = {
            item.mutation_name: item for item in expected_specification.mutations
        }
        expected_extensions = {
            item.case_name: item for item in expected_specification.extension_cases
        }
        try:
            cases = tuple(
                WideCaseEvidence.from_record(
                    item, expected=expected_cases[item["case_name"]]
                )
                for item in value["cases"]
            )
            mutations = tuple(
                WideMutationEvidence.from_record(
                    item, expected=expected_mutations[item["mutation_name"]]
                )
                for item in value["mutations"]
            )
            extensions = tuple(
                WideExtensionCaseEvidence.from_record(
                    item, expected=expected_extensions[item["case_name"]]
                )
                for item in value["extension_cases"]
            )
            return cls(
                value["backend"], expected_specification, cases, mutations,
                tuple(value["replay_orders"]), value["claimed_promoted"], extensions,
            )
        except (KeyError, TypeError, ValueError) as error:
            raise VerificationBoundaryError(
                "WIDE_EVIDENCE_INVALID",
                "wide evidence record values are malformed",
            ) from error


WideMutationRunner = Callable[
    [
        RuleVerificationBoundary,
        WideCaseSpecification | WideExtensionCaseSpecification,
        WideMutationSpecification,
    ],
    str | None,
]


def execute_wide_evidence(
    boundary: RuleVerificationBoundary,
    specification: WideQualificationSpecification,
    *, order: Literal["forward", "reverse"],
    mutation_runner: WideMutationRunner,
    extension_executor: WideExtensionExecutor | None = None,
) -> WideQualificationEvidence:
    specification.validate(boundary)
    selected = specification.cases if order == "forward" else tuple(reversed(specification.cases))
    cases: list[WideCaseEvidence] = []
    for case in selected:
        request = _wide_execution_request(
            boundary, case.initial_state, case.projection
        )
        executors = WideRuleExecutors(boundary)
        result = execute_verification_case(
            request, source_executor=executors, target_executor=executors,
            observation_converter=WideRuleObservationConverter(boundary),
            observation_validator=BoundaryObservationValidator(),
        )
        satisfied = _observed_common_obligations(
            request, result, case.required_obligations
        )
        case_passed = (
            result.passed
            and satisfied == case.required_obligations
        )
        cases.append(WideCaseEvidence(
            case.case_name, case_passed,
            satisfied,
            result.source_observation.projected_state,
            result.target_observation.projected_state,
        ))
    extension_selected = (
        specification.extension_cases
        if order == "forward"
        else tuple(reversed(specification.extension_cases))
    )
    if extension_selected and extension_executor is None:
        _fail(
            "WIDE_EXTENSION_EXECUTOR_REQUIRED",
            "extension cases require a target-only executor",
        )
    extension_evidence = tuple(
        execute_wide_extension_case(item, extension_executor)
        for item in extension_selected
        if extension_executor is not None
    )
    by_case: dict[
        str, WideCaseSpecification | WideExtensionCaseSpecification
    ] = {
        item.case_name: item
        for item in (*specification.cases, *specification.extension_cases)
    }
    mutation_records: list[WideMutationEvidence] = []
    for item in specification.mutations:
        reason_code = mutation_runner(boundary, by_case[item.case_name], item)
        if reason_code is not None and (
            not isinstance(reason_code, str)
            or _WIDE_REASON_CODE.fullmatch(reason_code) is None
        ):
            _fail(
                "WIDE_MUTATION_RESULT",
                "mutation runner returned an invalid reason code",
            )
        detected = reason_code == item.expected_reason_code
        mutation_records.append(WideMutationEvidence(
            item.mutation_name, item.mutation_class, detected, reason_code,
        ))
    mutations = tuple(sorted(
        mutation_records, key=lambda item: item.mutation_name
    ))
    return WideQualificationEvidence(
        specification.backend, specification,
        tuple(sorted(cases, key=lambda item: item.case_name)), mutations,
        (order,), False,
        tuple(sorted(extension_evidence, key=lambda item: item.case_name)),
    )


def _observed_common_obligations(
    request: ExecutionRequest, result: object, required: tuple[str, ...],
) -> tuple[str, ...]:
    """Derive credit only from concrete, case-local observations."""

    source = result.source_observation
    target = result.target_observation
    if not result.passed or source.projected_state != target.projected_state:
        return ()
    observed = {
        "state:equivalent",
        f"outcome:{source.exit_id}",
        *(f"memory:{item}" for item in source.memory_effects),
        *(f"runtime:{item}" for item in source.runtime_effects),
    }
    initial = {
        item.name: item.value for item in request.initial_projection.components
    }
    for component in source.projected_state.components:
        if component.name not in initial:
            continue
        transition = (
            "preserved" if component.value == initial[component.name]
            else "changed"
        )
        observed.add(f"component:{component.name}:{transition}")
    return tuple(sorted(set(required) & observed))


def merge_wide_evidence(
    forward: WideQualificationEvidence,
    reverse: WideQualificationEvidence,
) -> WideQualificationEvidence:
    if (forward.specification != reverse.specification
            or forward.replay_orders != ("forward",)
            or reverse.replay_orders != ("reverse",)
            or forward.cases != reverse.cases
            or forward.mutations != reverse.mutations
            or not _extension_replays_match(
                forward.extension_cases,
                reverse.extension_cases,
                forward.specification.extension_cases,
            )):
        _fail("WIDE_REPLAY_MISMATCH", "forward and reverse evidence differ")
    expected_cases = {
        item.case_name: item for item in forward.specification.cases
    }
    expected_mutations = {
        item.mutation_name: item for item in forward.specification.mutations
    }
    expected_extension_cases = {
        item.case_name: item
        for item in forward.specification.extension_cases
    }
    complete = (
        _independent_common_verifier(forward.specification)
        and
        all(item.passed for item in forward.cases)
        and {item.case_name for item in forward.cases}
        == set(expected_cases)
        and all(
            item.satisfied_obligations
            == expected_cases[item.case_name].required_obligations
            and item.source_state == item.target_state
            for item in forward.cases
        )
        and {item.mutation_name for item in forward.mutations}
        == set(expected_mutations)
        and bool(expected_mutations)
        and all(
            item.detected
            and item.mutation_class
            == expected_mutations[item.mutation_name].mutation_class
            and item.reason_code
            == expected_mutations[item.mutation_name].expected_reason_code
            for item in forward.mutations
        )
        and {item.case_name for item in forward.extension_cases}
        == set(expected_extension_cases)
        and bool(expected_extension_cases)
        and all(
            item.status == "VERIFIED"
            and item.reason_code is None
            and item.short_label is None
            and item.target_identity
            == expected_extension_cases[item.case_name].target_identity
            and item.target_artifact_identity
            == expected_extension_cases[
                item.case_name
            ].target_artifact_identity
            and item.executor_identity
            == expected_extension_cases[item.case_name].executor_identity
            and item.runtime_identity
            == expected_extension_cases[item.case_name].runtime_identity
            and item.source_object_ids
            == expected_extension_cases[item.case_name].source_object_ids
            and item.satisfied_logical_effects
            == expected_extension_cases[item.case_name].required_logical_effects
            and item.resources is not None
            and item.resources.resident_bytes
            <= expected_extension_cases[item.case_name].resident_budget_bytes
            and item.cleanup_complete
            for item in forward.extension_cases
        )
    )
    return WideQualificationEvidence(
        forward.backend, forward.specification, forward.cases,
        forward.mutations, ("forward", "reverse"), complete,
        forward.extension_cases,
    )


def _extension_replays_match(
    forward: tuple[WideExtensionCaseEvidence, ...],
    reverse: tuple[WideExtensionCaseEvidence, ...],
    specifications: tuple[WideExtensionCaseSpecification, ...],
) -> bool:
    """Compare semantic evidence exactly and resident usage by frozen bound."""

    if len(forward) != len(reverse):
        return False
    limits = {item.case_name: item.resident_budget_bytes for item in specifications}
    for left, right in zip(forward, reverse, strict=True):
        if left.case_name != right.case_name:
            return False
        left_record = left.as_record()
        right_record = right.as_record()
        left_resources = left_record.pop("resources")
        right_resources = right_record.pop("resources")
        if left_record != right_record:
            return False
        if (left_resources is None) != (right_resources is None):
            return False
        if left_resources is None:
            continue
        left_resident = left_resources.pop("resident_bytes")
        right_resident = right_resources.pop("resident_bytes")
        if (
            left_resources != right_resources
            or left_resident > limits[left.case_name]
            or right_resident > limits[left.case_name]
        ):
            return False
    return True


def validate_wide_evidence(
    *, specifications: Iterable[WideQualificationSpecification],
    evidence: Iterable[WideQualificationEvidence],
    promoted_dependencies: Iterable[str] = (),
) -> dict[str, WideQualificationSpecification]:
    specs = tuple(specifications)
    records = tuple(evidence)
    by_target = {item.target_identity: item for item in specs}
    by_evidence = {item.specification.target_identity: item for item in records}
    if (not specs or len(by_target) != len(specs) or len(by_evidence) != len(records)
            or not set(by_evidence) <= set(by_target)):
        _fail("WIDE_EVIDENCE_SET", "wide evidence collection is invalid")
    cohorts: dict[tuple[str, str], list[WideQualificationSpecification]] = {}
    for item in specs:
        cohorts.setdefault(
            (item.source_artifact_identity, item.wide_contract_id), []
        ).append(item)
    for cohort in cohorts.values():
        expected_sets = {
            item.admitted_source_instruction_keys for item in cohort
        }
        identities = {
            (
                item.approved_layouts_identity,
                item.runtime_contract_id,
            )
            for item in cohort
        }
        actual = {
            key for item in cohort for key in item.source_instruction_keys
        }
        if (
            len(expected_sets) != 1
            or len(identities) != 1
            or actual != set(next(iter(expected_sets)))
        ):
            _fail(
                "WIDE_ADMITTED_COHORT_MISMATCH",
                "qualification targets do not exactly cover the frozen admitted cohort",
            )
    promoted: dict[str, WideQualificationSpecification] = {}
    external = set(promoted_dependencies)
    pending = set(by_evidence)
    while pending:
        ready = [key for key in sorted(pending)
                 if set(by_target[key].dependencies) <= external | set(promoted)]
        if not ready:
            _fail("WIDE_DEPENDENCY_UNRESOLVED", "wide dependency graph is unresolved")
        for key in ready:
            record = by_evidence[key]
            spec = by_target[key]
            expected_cases = {item.case_name: item for item in spec.cases}
            expected_extension_cases = {
                item.case_name: item for item in spec.extension_cases
            }
            expected_mutations = {
                item.mutation_name: item for item in spec.mutations
            }
            valid = (
                _independent_common_verifier(spec)
                and
                record.specification == spec
                and record.replay_orders == ("forward", "reverse")
                and {item.case_name for item in record.cases} == set(expected_cases)
                and all(item.passed and item.satisfied_obligations == expected_cases[item.case_name].required_obligations for item in record.cases)
                and all(
                    item.source_state == item.target_state
                    and tuple(component.name for component in item.source_state.components)
                    == tuple(component.name for component in wide_state_projection().components)
                    for item in record.cases
                )
                and {item.mutation_name for item in record.mutations}
                == set(expected_mutations)
                and bool(expected_mutations)
                and all(
                    item.detected
                    and item.mutation_class
                    == expected_mutations[item.mutation_name].mutation_class
                    and item.reason_code
                    == expected_mutations[item.mutation_name].expected_reason_code
                    for item in record.mutations
                )
                and {item.case_name for item in record.extension_cases}
                == set(expected_extension_cases)
                and bool(expected_extension_cases)
                and all(
                    item.status == "VERIFIED"
                    and item.reason_code is None
                    and item.short_label is None
                    and item.target_identity
                    == expected_extension_cases[item.case_name].target_identity
                    and item.target_artifact_identity
                    == expected_extension_cases[
                        item.case_name
                    ].target_artifact_identity
                    and item.executor_identity
                    == expected_extension_cases[item.case_name].executor_identity
                    and item.runtime_identity
                    == expected_extension_cases[item.case_name].runtime_identity
                    and item.source_object_ids
                    == expected_extension_cases[item.case_name].source_object_ids
                    and item.satisfied_logical_effects
                    == expected_extension_cases[
                        item.case_name
                    ].required_logical_effects
                    and item.resources is not None
                    and item.resources.resident_bytes
                    <= expected_extension_cases[
                        item.case_name
                    ].resident_budget_bytes
                    and item.cleanup_complete
                    for item in record.extension_cases
                )
            )
            if record.claimed_promoted and not valid:
                _fail("WIDE_PROMOTION_INCOMPLETE", "claimed wide proof is incomplete")
            if valid:
                promoted[key] = spec
            pending.remove(key)
    return promoted


def _independent_common_verifier(
    specification: WideQualificationSpecification,
) -> bool:
    """Unicorn-vs-Unicorn evidence remains diagnostic and non-promotable."""

    return specification.common_target_executor_identity not in {
        WIDE_TARGET_EXECUTOR_VERSION,
        WIDE_EXECUTOR_VERSION,
    }


def wide_evidence_bytes(evidence: WideQualificationEvidence) -> bytes:
    """Encode accepted-candidate evidence canonically without adding identities."""

    if not isinstance(evidence, WideQualificationEvidence):
        _fail("WIDE_EVIDENCE_INVALID", "wide evidence has the wrong type")
    return json.dumps(
        evidence.as_record(), sort_keys=True, separators=(",", ":"),
        ensure_ascii=True,
    ).encode("ascii")


def wide_evidence_from_bytes(
    payload: bytes, *, expected_specification: WideQualificationSpecification,
) -> WideQualificationEvidence:
    """Load one canonical record against its separately trusted specification."""

    if not isinstance(payload, bytes) or not payload or len(payload) > 64 * 1024 * 1024:
        _fail("WIDE_EVIDENCE_INVALID", "wide evidence payload is invalid")
    try:
        record = json.loads(payload.decode("ascii"))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise VerificationBoundaryError(
            "WIDE_EVIDENCE_INVALID", "wide evidence payload is malformed"
        ) from error
    evidence = WideQualificationEvidence.from_record(
        record, expected_specification=expected_specification,
    )
    if wide_evidence_bytes(evidence) != payload:
        _fail("WIDE_EVIDENCE_INVALID", "wide evidence payload is not canonical")
    return evidence


def wide_qualification_decision(
    evidence: WideQualificationEvidence,
) -> dict[str, object]:
    """Return the bounded W41 decision without exposing addresses or hashes."""

    failed = tuple(
        item for item in evidence.extension_cases if item.status == "FAILED"
    )
    unavailable = tuple(
        item for item in evidence.extension_cases
        if item.status == "UNAVAILABLE"
    )
    if failed:
        first = failed[0]
        return {
            "status": "FAILED",
            "reason_code": first.reason_code or "WIDE_EXTENSION_FAILED",
            "short_label": first.short_label or "extension execution failed",
            "common_cases": len(evidence.cases),
            "extension_cases": len(evidence.extension_cases),
        }
    if unavailable:
        first = unavailable[0]
        return {
            "status": "UNAVAILABLE",
            "reason_code": first.reason_code or "WIDE_EXTENSION_UNAVAILABLE",
            "short_label": first.short_label or "extension execution unavailable",
            "common_cases": len(evidence.cases),
            "extension_cases": len(evidence.extension_cases),
        }
    if evidence.claimed_promoted:
        return {
            "status": "VERIFIED",
            "reason_code": None,
            "short_label": "wide common and extension domains verified",
            "common_cases": len(evidence.cases),
            "extension_cases": len(evidence.extension_cases),
        }
    return {
        "status": "FAILED",
        "reason_code": "WIDE_EVIDENCE_INCOMPLETE",
        "short_label": "wide evidence is incomplete",
        "common_cases": len(evidence.cases),
        "extension_cases": len(evidence.extension_cases),
    }

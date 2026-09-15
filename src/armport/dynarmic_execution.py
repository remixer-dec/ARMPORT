"""Execution-only Dynarmic adapter for the frozen Task 7 scalar-F32 pilot.

This module deliberately does not expose a translation engine.  It converts a
shared verification request into one bounded ``execute_a32`` bridge request and
converts the native observation back into the existing frozen-boundary model.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping

from .dynarmic_bridge import (
    BridgeLimits,
    DynarmicBridge,
    DynarmicBridgeError,
    DynarmicRequest,
    SourceLocation,
    response_disposition,
)
from .verification_boundary import (
    BoundaryObservation,
    ExecutionRequest,
    ProjectedState,
    ProjectedStateComponent,
    VerificationBoundaryError,
)


DYNARMIC_A32_SOURCE_EXECUTOR_IDENTITY = "dynarmic-a32-v1"
_U32_MAX = (1 << 32) - 1
_SCALAR_F32_ENCODING_MASK = 0xFFB00F50
_SCALAR_F32_ENCODINGS = frozenset(
    value & _SCALAR_F32_ENCODING_MASK
    for value in (0xEE300A00, 0xEE300A40, 0xEE200A00)
)
_SUPPORTED_FPSCR_MASK = 0x03C0009F
_RAW_PAYLOAD_FIELDS = frozenset(
    {
        "executor_identity",
        "entry_pc",
        "exit_id",
        "exit_pc",
        "registers",
        "extension_registers",
        "cpsr",
        "fpscr",
        "memory_effects",
        "runtime_effects",
        "guest_ticks",
    }
)


@dataclass(frozen=True, slots=True)
class DynarmicA32InitialState:
    """Complete mutable A32 state owned by one native helper request."""

    registers: tuple[int, ...]
    extension_registers: tuple[int, ...]
    cpsr: int
    fpscr: int

    def __post_init__(self) -> None:
        if len(self.registers) != 16 or len(self.extension_registers) != 64:
            raise VerificationBoundaryError(
                "DYNARMIC_STATE_SHAPE", "A32 state needs 16 GPRs and 64 extension words"
            )
        if any(not _is_u32(value) for value in (*self.registers, *self.extension_registers)):
            raise VerificationBoundaryError(
                "DYNARMIC_STATE_VALUE", "A32 register state must contain unsigned 32-bit values"
            )
        if not _is_u32(self.cpsr) or not _is_u32(self.fpscr):
            raise VerificationBoundaryError(
                "DYNARMIC_STATE_VALUE", "CPSR and FPSCR must be unsigned 32-bit values"
            )


@dataclass(frozen=True, slots=True)
class DynarmicA32RawObservation:
    """Fully validated native observation before shared-state projection."""

    executor_identity: str
    entry_pc: int
    exit_id: str
    exit_pc: int
    registers: tuple[int, ...]
    extension_registers: tuple[int, ...]
    cpsr: int
    fpscr: int
    memory_effects: tuple[str, ...]
    runtime_effects: tuple[str, ...]
    guest_ticks: int
    fault: Mapping[str, Any] | None = None


class DynarmicA32SourceExecutor:
    """SourceExecutor-compatible owner of one explicit Dynarmic bridge."""

    def __init__(self, bridge: DynarmicBridge, *, limits: BridgeLimits | None = None) -> None:
        self.bridge = bridge
        self.limits = limits or BridgeLimits()

    def execute_source(self, request: ExecutionRequest) -> DynarmicA32RawObservation:
        if request.source_executor_identity != DYNARMIC_A32_SOURCE_EXECUTOR_IDENTITY:
            raise VerificationBoundaryError(
                "DYNARMIC_EXECUTOR_SUBSTITUTION", "request names a different source executor"
            )
        if request.runtime_bindings:
            raise VerificationBoundaryError(
                "DYNARMIC_RUNTIME_UNSUPPORTED", "the scalar-F32 pilot has no runtime bindings"
            )
        if not isinstance(request.initial_state, DynarmicA32InitialState):
            raise VerificationBoundaryError(
                "DYNARMIC_STATE_SHAPE", "request does not carry Dynarmic A32 initial state"
            )

        instruction, source_bytes = _extract_pilot_instruction(request)
        state = request.initial_state
        _admit_scalar_f32_instruction(source_bytes, state.fpscr)
        entry_pc = instruction.byte_range.start
        if state.registers[15] != entry_pc:
            raise VerificationBoundaryError(
                "DYNARMIC_ENTRY_INVALID", "initial r15 does not match the source entry"
            )
        bridge_request = DynarmicRequest(
            operation="execute_a32",
            request_label=f"execute:{instruction.instruction_id}"[:128],
            source_artifact={"artifact_identity": request.source_image.artifact_identity},
            source_bytes=source_bytes,
            source_locations=(
                SourceLocation(
                    instruction_id=instruction.instruction_id,
                    pc=entry_pc,
                    mode="arm",
                    width=32,
                ),
            ),
            pilot_profile="compat32",
            limits=self.limits,
            payload={
                "architecture_version": "v7",
                "entry_pc": entry_pc,
                "registers": list(state.registers),
                "extension_registers": list(state.extension_registers),
                "cpsr": state.cpsr,
                "fpscr": state.fpscr,
                "mapped_memory": [],
                "allowed_exit_ids": ["fallthrough"],
                "allowed_callbacks": [],
            },
        )
        response = self.bridge.request(bridge_request)
        disposition = response_disposition(response)
        if disposition == "declined":
            payload = response["payload"]
            raise DynarmicBridgeError(str(payload["reason_code"]), str(payload["label"]))
        if disposition == "failed":
            payload = response["payload"]
            raise DynarmicBridgeError(str(payload["reason_code"]), str(payload["label"]))
        return _decode_observation(response, bridge_request)


class DynarmicA32ObservationConverter:
    """Project a validated native A32 result into the shared boundary."""

    def convert_observation(
        self,
        raw_observation: object,
        *,
        request: ExecutionRequest,
        side: str,
    ) -> BoundaryObservation:
        if side != "source" or not isinstance(raw_observation, DynarmicA32RawObservation):
            raise VerificationBoundaryError(
                "DYNARMIC_OBSERVATION_INVALID", "Dynarmic can only convert typed source observations"
            )
        if raw_observation.executor_identity != DYNARMIC_A32_SOURCE_EXECUTOR_IDENTITY:
            raise VerificationBoundaryError(
                "DYNARMIC_EXECUTOR_SUBSTITUTION", "native observation names a foreign executor"
            )
        instruction, _ = _extract_pilot_instruction(request)
        if raw_observation.entry_pc != instruction.byte_range.start:
            raise VerificationBoundaryError(
                "DYNARMIC_ENTRY_INVALID", "native observation entry does not match the request"
            )

        components = tuple(
            ProjectedStateComponent(
                declaration.name,
                declaration.classification,
                _project_component(declaration.name, raw_observation),
            )
            for declaration in request.target.state_projection.components
        )
        return BoundaryObservation(
            side="source",
            executor_identity=raw_observation.executor_identity,
            entry_id=request.entry_id,
            exit_id=raw_observation.exit_id,
            projected_state=ProjectedState(components),
            memory_effects=raw_observation.memory_effects,
            runtime_effects=raw_observation.runtime_effects,
        )


def _extract_pilot_instruction(request: ExecutionRequest) -> tuple[Any, bytes]:
    if request.source_image.architecture.lower() not in {
        "arm",
        "arm32",
        "a32",
        "armv7",
        "armv7-little-endian",
        "elf32-arm-arm-little",
    }:
        raise VerificationBoundaryError(
            "DYNARMIC_SOURCE_ARCHITECTURE", "source image is not A32"
        )
    if len(request.source_region.instructions) != 1:
        raise VerificationBoundaryError(
            "DYNARMIC_SOURCE_SHAPE_UNSUPPORTED", "the pilot requires exactly one source instruction"
        )
    instruction = request.source_region.instructions[0]
    if (
        instruction.isa_mode.lower() not in {"arm", "a32"}
        or instruction.alignment != 4
        or instruction.byte_range.end - instruction.byte_range.start != 4
    ):
        raise VerificationBoundaryError(
            "DYNARMIC_SOURCE_MODE_UNSUPPORTED", "the pilot requires one aligned ARM32 instruction"
        )
    containing = [
        region
        for region in request.source_image.regions
        if region.data_range is not None
        and region.data_range.contains_range(instruction.byte_range)
        and "execute" in region.permissions
    ]
    if len(containing) != 1:
        raise VerificationBoundaryError(
            "DYNARMIC_SOURCE_MAPPING", "source instruction is not in one executable image region"
        )
    region = containing[0]
    offset = instruction.byte_range.start - region.start
    return instruction, region.data[offset : offset + 4]


def _admit_scalar_f32_instruction(source_bytes: bytes, fpscr: int) -> None:
    """Apply the frozen A3 admission rule before invoking the helper."""

    word = int.from_bytes(source_bytes, "little")
    if word & _SCALAR_F32_ENCODING_MASK not in _SCALAR_F32_ENCODINGS:
        raise VerificationBoundaryError(
            "A3_OPCODE_OUTSIDE_SLICE",
            "instruction is not an unconditional scalar vadd/vsub/vmul f32 register form",
        )
    if fpscr & ~_SUPPORTED_FPSCR_MASK:
        raise VerificationBoundaryError(
            "A3_FPSCR_MODE_UNSUPPORTED",
            "FPSCR enables, vector mode, or reserved state is outside the frozen pilot",
        )


def _decode_observation(
    response: Mapping[str, Any], request: DynarmicRequest
) -> DynarmicA32RawObservation:
    payload = response.get("payload")
    if not isinstance(payload, Mapping):
        raise DynarmicBridgeError("DYNARMIC_OBSERVATION_INVALID", "native payload is not an object")
    expected = set(_RAW_PAYLOAD_FIELDS)
    if response.get("status") == "execution_fault":
        expected.add("fault")
    if set(payload) != expected:
        raise DynarmicBridgeError(
            "DYNARMIC_OBSERVATION_INVALID", "native payload fields do not match the execution contract"
        )
    registers = _u32_tuple(payload["registers"], 16, "registers")
    extension = _u32_tuple(payload["extension_registers"], 64, "extension_registers")
    entry_pc = _u32(payload["entry_pc"], "entry_pc")
    exit_pc = _u32(payload["exit_pc"], "exit_pc")
    cpsr = _u32(payload["cpsr"], "cpsr")
    fpscr = _u32(payload["fpscr"], "fpscr")
    ticks = _unsigned(payload["guest_ticks"], "guest_ticks")
    if ticks > request.limits.guest_steps:
        raise DynarmicBridgeError("DYNARMIC_OBSERVATION_INVALID", "native guest ticks exceed the request limit")
    executor = payload["executor_identity"]
    exit_id = payload["exit_id"]
    if executor != DYNARMIC_A32_SOURCE_EXECUTOR_IDENTITY or not isinstance(exit_id, str) or not exit_id:
        raise DynarmicBridgeError("DYNARMIC_OBSERVATION_INVALID", "native identity or exit is invalid")
    memory_effects = _string_tuple(payload["memory_effects"], "memory_effects")
    runtime_effects = _string_tuple(payload["runtime_effects"], "runtime_effects")
    if memory_effects or runtime_effects:
        raise DynarmicBridgeError(
            "DYNARMIC_OBSERVATION_INVALID", "the no-memory pilot returned undeclared effects"
        )
    fault = payload.get("fault")
    if fault is not None:
        if (
            not isinstance(fault, Mapping)
            or set(fault) != {"kind", "pc"}
            or not isinstance(fault.get("kind"), str)
            or not fault["kind"]
            or _u32(fault.get("pc"), "fault.pc") != exit_pc
            or exit_id != f"fault:{fault['kind']}"
        ):
            raise DynarmicBridgeError("DYNARMIC_OBSERVATION_INVALID", "typed native fault is malformed")
    elif exit_id != "fallthrough" or exit_pc != entry_pc + len(request.source_bytes):
        raise DynarmicBridgeError("DYNARMIC_OBSERVATION_INVALID", "native fallthrough exit is invalid")
    return DynarmicA32RawObservation(
        executor_identity=executor,
        entry_pc=entry_pc,
        exit_id=exit_id,
        exit_pc=exit_pc,
        registers=registers,
        extension_registers=extension,
        cpsr=cpsr,
        fpscr=fpscr,
        memory_effects=memory_effects,
        runtime_effects=runtime_effects,
        guest_ticks=ticks,
        fault=dict(fault) if isinstance(fault, Mapping) else None,
    )


def _project_component(name: str, observation: DynarmicA32RawObservation) -> object:
    if name == "cpsr":
        return observation.cpsr
    if name == "fpscr":
        return observation.fpscr
    if name == "cpsr_nzcv":
        return observation.cpsr >> 28 & 0xF
    if name == "gpr_r0_r15":
        return observation.registers
    if name == "s0_s31":
        return observation.extension_registers[:32]
    register_name = name[5:] if name.startswith("gpr_r") else name[1:] if name.startswith("r") else ""
    if register_name.isdigit() and 0 <= int(register_name) < 16:
        return observation.registers[int(register_name)]
    if name.startswith("s") and name[1:].isdigit() and 0 <= int(name[1:]) < 64:
        return observation.extension_registers[int(name[1:])]
    raise VerificationBoundaryError(
        "DYNARMIC_PROJECTION_UNSUPPORTED", f"unsupported projected component {name}"
    )


def _is_u32(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= _U32_MAX


def _u32(value: object, location: str) -> int:
    if not _is_u32(value):
        raise DynarmicBridgeError("DYNARMIC_OBSERVATION_INVALID", f"{location} is not u32")
    return int(value)


def _unsigned(value: object, location: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise DynarmicBridgeError("DYNARMIC_OBSERVATION_INVALID", f"{location} is not unsigned")
    return value


def _u32_tuple(value: object, length: int, location: str) -> tuple[int, ...]:
    if not isinstance(value, list) or len(value) != length:
        raise DynarmicBridgeError("DYNARMIC_OBSERVATION_INVALID", f"{location} has the wrong shape")
    return tuple(_u32(item, location) for item in value)


def _string_tuple(value: object, location: str) -> tuple[str, ...]:
    if (
        not isinstance(value, list)
        or any(not isinstance(item, str) or not item for item in value)
        or len(set(value)) != len(value)
    ):
        raise DynarmicBridgeError("DYNARMIC_OBSERVATION_INVALID", f"{location} is malformed")
    return tuple(value)

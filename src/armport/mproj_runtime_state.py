"""Explicit guest boundary-state contract for cache-backed execution."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any

from .io import stable_digest
from .mproj_dispatcher import (
    MprojDispatchError,
    MprojDispatchKey,
    MprojDispatchTarget,
    MprojDispatcher,
    MprojIsaState,
)

MPROJ_RUNTIME_STATE_SCHEMA_VERSION = 1
MPROJ_RUNTIME_STATE_CONTRACT_VERSION = "boundary-state-v2-ras"


class MprojExitReason(str, Enum):
    FRAGMENT_EXIT = "fragment_exit"
    FUTURE = "future"
    INDIRECT_CALL = "indirect_call"
    INDIRECT_BRANCH = "indirect_branch"
    RETURN = "return"
    SYSCALL = "syscall"
    RUNTIME_HELPER = "runtime_helper"
    CALLBACK = "callback"
    SIGNAL = "signal"
    FAULT_RESTART = "fault_restart"
    BOUNDED_FAULT = "bounded_fault"
    INSTRUCTION_LIMIT = "instruction_limit"
    PROCESS_EXIT = "process_exit"


@dataclass(frozen=True, slots=True)
class MprojTypedBoundary:
    """One exact cache-selected stop edge, without executing its callee."""

    exit_kind: str
    edge_id: str
    instruction_code_offset: int
    target_code_offset: int
    key: MprojDispatchKey
    target_identity: str
    stop_rule: str
    validation_kind: str
    boundary_id: str

    def __post_init__(self) -> None:
        if self.exit_kind not in {
            "validated_future_entry",
            "validated_runtime_prefix_boundary",
            "declared_indirect_resolver",
            "declared_cache_runtime_helper",
        }:
            raise MprojDispatchError("MPROJ_TYPED_BOUNDARY: unknown exit kind")
        _sha256("typed boundary edge", self.edge_id)
        _sha256("typed boundary target", self.target_identity)
        _sha256("typed boundary", self.boundary_id)
        if (
            self.instruction_code_offset < 0
            or self.instruction_code_offset % 4
            or self.target_code_offset < 0
            or self.target_code_offset % 4
        ):
            raise MprojDispatchError("MPROJ_TYPED_BOUNDARY: invalid cache edge")
        if not self.stop_rule or not self.validation_kind:
            raise MprojDispatchError("MPROJ_TYPED_BOUNDARY: incomplete contract")

    def as_record(self) -> dict[str, Any]:
        return {
            "schema_version": MPROJ_RUNTIME_STATE_SCHEMA_VERSION,
            "boundary_version": "typed-runtime-boundary-v1",
            "exit_kind": self.exit_kind,
            "edge_id": self.edge_id,
            "instruction_code_offset": self.instruction_code_offset,
            "target_code_offset": self.target_code_offset,
            "key": self.key.as_record(),
            "target_identity": self.target_identity,
            "stop_rule": self.stop_rule,
            "validation_kind": self.validation_kind,
            "boundary_id": self.boundary_id,
        }


@dataclass(frozen=True, slots=True)
class MprojGuestStack:
    pointer: int
    lower_bound: int
    upper_bound: int

    def __post_init__(self) -> None:
        for value in (self.pointer, self.lower_bound, self.upper_bound):
            _u32("guest stack", value)
        if not self.lower_bound <= self.pointer <= self.upper_bound:
            raise MprojDispatchError(
                "MPROJ_STATE_STACK: stack pointer is outside its bounded mapping "
                f"pointer=0x{self.pointer:x} "
                f"bounds=0x{self.lower_bound:x}-0x{self.upper_bound:x}"
            )

    def as_record(self) -> dict[str, Any]:
        return {
            "pointer": f"0x{self.pointer:x}",
            "lower_bound": f"0x{self.lower_bound:x}",
            "upper_bound": f"0x{self.upper_bound:x}",
        }


@dataclass(frozen=True, slots=True)
class MprojRasEntry:
    guest_pc: int
    isa_state: MprojIsaState
    bindings_index: int
    target_code_offset: int
    target_code_sha256: str
    target_validation_id: str

    def __post_init__(self) -> None:
        MprojDispatchKey(self.guest_pc, self.isa_state, self.bindings_index)
        if self.target_code_offset < 0 or self.target_code_offset % 4:
            raise MprojDispatchError("MPROJ_STATE_RAS: invalid native target offset")
        _sha256("RAS target code", self.target_code_sha256)
        _sha256("RAS target", self.target_validation_id)

    def as_record(self) -> dict[str, Any]:
        return {
            "key": MprojDispatchKey(
                self.guest_pc, self.isa_state, self.bindings_index
            ).as_record(),
            "target_code_offset": self.target_code_offset,
            "target_code_sha256": self.target_code_sha256,
            "target_validation_id": self.target_validation_id,
        }


@dataclass(frozen=True, slots=True)
class MprojMemoryRegionState:
    start: int
    size: int
    permissions: str
    content_sha256: str

    def __post_init__(self) -> None:
        _u32("memory start", self.start)
        if self.size <= 0 or self.start + self.size > 0x1_0000_0000:
            raise MprojDispatchError("MPROJ_STATE_MEMORY: invalid bounded region")
        if not self.permissions or any(value not in "rwx" for value in self.permissions):
            raise MprojDispatchError("MPROJ_STATE_MEMORY: invalid permissions")
        _sha256("memory", self.content_sha256)

    def as_record(self) -> dict[str, Any]:
        return {
            "start": f"0x{self.start:x}",
            "size": self.size,
            "permissions": self.permissions,
            "content_sha256": self.content_sha256,
        }


@dataclass(frozen=True, slots=True)
class MprojFaultRestartState:
    guest_pc: int
    cache_instruction_offset: int
    adjust_register: int | None
    adjust_offset: int
    restart_sequence_length: int
    metadata_sha256: str

    def __post_init__(self) -> None:
        _u32("fault guest PC", self.guest_pc)
        if self.cache_instruction_offset < 0 or self.cache_instruction_offset % 4:
            raise MprojDispatchError("MPROJ_STATE_FAULT: invalid cache instruction")
        if self.adjust_register is not None and not 0 <= self.adjust_register <= 14:
            raise MprojDispatchError("MPROJ_STATE_FAULT: invalid adjusted register")
        if self.restart_sequence_length < 0:
            raise MprojDispatchError("MPROJ_STATE_FAULT: invalid restart length")
        _sha256("fault metadata", self.metadata_sha256)

    def as_record(self) -> dict[str, Any]:
        return {
            "guest_pc": f"0x{self.guest_pc:x}",
            "cache_instruction_offset": self.cache_instruction_offset,
            "adjust_register": self.adjust_register,
            "adjust_offset": self.adjust_offset,
            "restart_sequence_length": self.restart_sequence_length,
            "metadata_sha256": self.metadata_sha256,
        }


@dataclass(frozen=True, slots=True)
class MprojThreadState:
    thread_token: str
    generation: int
    guest_tls: int
    signal_mask: int
    pending_signals: tuple[int, ...] = ()
    callback_depth: int = 0

    def __post_init__(self) -> None:
        if not self.thread_token:
            raise MprojDispatchError("MPROJ_STATE_THREAD: thread token is empty")
        if self.generation < 0 or self.callback_depth < 0:
            raise MprojDispatchError("MPROJ_STATE_THREAD: invalid generation or depth")
        _u32("guest TLS", self.guest_tls)
        if self.signal_mask < 0:
            raise MprojDispatchError("MPROJ_STATE_THREAD: signal mask is negative")
        if any(not 1 <= value <= 64 for value in self.pending_signals):
            raise MprojDispatchError("MPROJ_STATE_THREAD: invalid pending signal")

    def as_record(self) -> dict[str, Any]:
        return {
            "thread_token": self.thread_token,
            "generation": self.generation,
            "guest_tls": f"0x{self.guest_tls:x}",
            "signal_mask": f"0x{self.signal_mask:x}",
            "pending_signals": list(self.pending_signals),
            "callback_depth": self.callback_depth,
        }


@dataclass(frozen=True, slots=True)
class MprojBoundaryState:
    key: MprojDispatchKey
    gpr_r0_r14: tuple[int, ...]
    cpsr: int
    fpscr: int
    vector_registers_sha256: str
    guest_stack: MprojGuestStack
    ras: tuple[MprojRasEntry, ...]
    memory: tuple[MprojMemoryRegionState, ...]
    thread: MprojThreadState
    fault_restart: MprojFaultRestartState | None = None

    def __post_init__(self) -> None:
        if len(self.gpr_r0_r14) != 15:
            raise MprojDispatchError("MPROJ_STATE_GPR: expected r0 through r14")
        for value in self.gpr_r0_r14:
            _u32("guest register", value)
        _u32("CPSR", self.cpsr)
        _u32("FPSCR", self.fpscr)
        thumb = bool(self.cpsr & (1 << 5))
        if thumb != (self.key.isa_state is MprojIsaState.THUMB):
            raise MprojDispatchError(
                "MPROJ_STATE_ISA: CPSR T bit disagrees with dispatch state"
            )
        if self.gpr_r0_r14[13] != self.guest_stack.pointer:
            raise MprojDispatchError(
                "MPROJ_STATE_STACK: r13 disagrees with guest stack pointer"
            )
        _sha256("vector registers", self.vector_registers_sha256)
        ordered = sorted(self.memory, key=lambda item: item.start)
        for left, right in zip(ordered, ordered[1:]):
            if left.start + left.size > right.start:
                raise MprojDispatchError("MPROJ_STATE_MEMORY: regions overlap")
        if len(self.ras) > 2:
            raise MprojDispatchError("MPROJ_STATE_RAS: bounded RAS exceeds two entries")

    @property
    def state_id(self) -> str:
        return stable_digest(self.as_record())

    def as_record(self) -> dict[str, Any]:
        return {
            "schema_version": MPROJ_RUNTIME_STATE_SCHEMA_VERSION,
            "key": self.key.as_record(),
            "gpr_r0_r14": [f"0x{value:08x}" for value in self.gpr_r0_r14],
            "cpsr": f"0x{self.cpsr:08x}",
            "fpscr": f"0x{self.fpscr:08x}",
            "vector_registers_sha256": self.vector_registers_sha256,
            "guest_stack": self.guest_stack.as_record(),
            "ras": [item.as_record() for item in self.ras],
            "memory": [item.as_record() for item in sorted(self.memory, key=lambda x: x.start)],
            "thread": self.thread.as_record(),
            "fault_restart": (
                self.fault_restart.as_record() if self.fault_restart else None
            ),
        }


@dataclass(frozen=True, slots=True)
class MprojEntryTicket:
    contract_id: str
    target_validation_id: str
    entry_state_id: str
    ticket_id: str


@dataclass(frozen=True, slots=True)
class MprojStateTransition:
    ticket_id: str
    reason: MprojExitReason
    entry_state_id: str
    exit_state_id: str
    next_key: MprojDispatchKey | None
    transition_id: str

    def as_record(self) -> dict[str, Any]:
        return {
            "ticket_id": self.ticket_id,
            "reason": self.reason.value,
            "entry_state_id": self.entry_state_id,
            "exit_state_id": self.exit_state_id,
            "next_key": self.next_key.as_record() if self.next_key else None,
            "transition_id": self.transition_id,
        }


class MprojRuntimeStateContract:
    """Hash-bound entry/exit validation for dispatcher and differential runners."""

    def __init__(self, dispatcher: MprojDispatcher) -> None:
        self.dispatcher = dispatcher
        body = {
            "schema_version": MPROJ_RUNTIME_STATE_SCHEMA_VERSION,
            "contract_version": MPROJ_RUNTIME_STATE_CONTRACT_VERSION,
            "dispatcher_contract_id": dispatcher.contract_id,
            "cache_sha256": dispatcher.cache.sha256,
            "source_sha256": dispatcher.source_sha256,
            "runtime_sha256": dispatcher.runtime_sha256,
            "state_components": [
                "r0_r14",
                "cpsr_and_arm_thumb_state",
                "fpscr_and_vector_state_digest",
                "bounded_guest_memory",
                "guest_stack",
                "return_address_stack",
                "fault_restart",
                "thread_tls",
                "callbacks",
                "signals",
            ],
            "runtime_edges": [value.value for value in MprojExitReason],
        }
        self.contract_id = stable_digest(body)

    def enter(
        self, *, target: MprojDispatchTarget, state: MprojBoundaryState
    ) -> MprojEntryTicket:
        registered = self.dispatcher.require(state.key)
        if target != registered or target.key != state.key:
            raise MprojDispatchError(
                "MPROJ_STATE_ENTRY: state and validated dispatcher target disagree"
            )
        body = {
            "contract_id": self.contract_id,
            "target_validation_id": target.validation_id,
            "entry_state_id": state.state_id,
        }
        return MprojEntryTicket(
            contract_id=self.contract_id,
            target_validation_id=target.validation_id,
            entry_state_id=state.state_id,
            ticket_id=stable_digest(body),
        )

    def exit(
        self,
        *,
        ticket: MprojEntryTicket,
        state: MprojBoundaryState,
        reason: MprojExitReason,
        next_key: MprojDispatchKey | None,
    ) -> MprojStateTransition:
        if ticket.contract_id != self.contract_id:
            raise MprojDispatchError("MPROJ_STATE_EXIT: ticket contract is stale")
        if reason is not MprojExitReason.PROCESS_EXIT and next_key is None:
            raise MprojDispatchError("MPROJ_STATE_EXIT: continuing exit needs a key")
        if reason is MprojExitReason.PROCESS_EXIT and next_key is not None:
            raise MprojDispatchError("MPROJ_STATE_EXIT: process exit cannot dispatch")
        if next_key is not None and state.key != next_key:
            raise MprojDispatchError(
                "MPROJ_STATE_EXIT: exit state key disagrees with next dispatch key"
            )
        if reason is MprojExitReason.FAULT_RESTART and state.fault_restart is None:
            raise MprojDispatchError(
                "MPROJ_STATE_EXIT: fault restart lacks recovery metadata"
            )
        body = {
            "ticket_id": ticket.ticket_id,
            "reason": reason.value,
            "entry_state_id": ticket.entry_state_id,
            "exit_state_id": state.state_id,
            "next_key": next_key.as_record() if next_key else None,
        }
        return MprojStateTransition(
            ticket_id=ticket.ticket_id,
            reason=reason,
            entry_state_id=ticket.entry_state_id,
            exit_state_id=state.state_id,
            next_key=next_key,
            transition_id=stable_digest(body),
        )

    def manifest(self) -> dict[str, Any]:
        body = {
            "schema_version": MPROJ_RUNTIME_STATE_SCHEMA_VERSION,
            "contract_version": MPROJ_RUNTIME_STATE_CONTRACT_VERSION,
            "contract_id": self.contract_id,
            "dispatcher_contract_id": self.dispatcher.contract_id,
            "cache_sha256": self.dispatcher.cache.sha256,
            "source_sha256": self.dispatcher.source_sha256,
            "runtime_sha256": self.dispatcher.runtime_sha256,
            "entry_key": ["guest_pc", "isa_state", "bindings_index"],
            "state": {
                "integer_registers": "r0-r14 as uint32",
                "flags": "CPSR including T bit; FPSCR",
                "vector_state": "hash-bound complete register image",
                "memory": "bounded non-overlapping region identities",
                "stack": "r13 plus lower/upper mapping bounds",
                "ras": "ordered guest return keys and validated targets",
                "fault_restart": "guest PC, cache offset, adjustment, sequence metadata",
                "thread": "thread token, generation, TLS, signals, callback depth",
            },
            "exit_reasons": [value.value for value in MprojExitReason],
            "implementation_status": {
                "boundary_schema_enforced": True,
                "dispatcher_entry_identity_enforced": True,
                "transition_identity_enforced": True,
                "binding_profile_bit_layout_decoded": True,
                "native_register_materialization_implemented": True,
                "fault_metadata_decoder_implemented": True,
                "signal_frame_materialization_implemented": False,
            },
        }
        return {**body, "manifest_id": stable_digest(body)}


def _u32(name: str, value: int) -> None:
    if not 0 <= value <= 0xFFFF_FFFF:
        raise MprojDispatchError(f"MPROJ_STATE_VALUE: {name} is outside uint32")


def _sha256(name: str, value: str) -> None:
    if len(value) != 64:
        raise MprojDispatchError(f"MPROJ_STATE_IDENTITY: invalid {name} SHA-256")
    try:
        int(value, 16)
    except ValueError as error:
        raise MprojDispatchError(
            f"MPROJ_STATE_IDENTITY: invalid {name} SHA-256"
        ) from error

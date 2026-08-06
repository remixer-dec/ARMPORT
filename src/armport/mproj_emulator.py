"""Hash-bound ARM32 and cached-AArch64 Unicorn boundary runners."""

from __future__ import annotations

import hashlib
import re
import subprocess
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any

from .io import sha256_file, stable_digest
from .mproj_bindings import (
    MprojDecodedBindingProfile,
    decode_all_mproj_binding_profiles,
)
from .mproj_bridge import (
    MprojCache,
    MprojCacheError,
    _validate_cache_source_identity,
)
from .mproj_dispatcher import (
    MprojDispatchKey,
    MprojDispatchTarget,
    MprojDispatcher,
    MprojExecutionKind,
    MprojIsaState,
)
from .mproj_fault_metadata import (
    MprojDecodedMetadataEvent,
    decode_mproj_metadata_stream,
)
from .mproj_runtime_state import (
    MprojBoundaryState,
    MprojExitReason,
    MprojFaultRestartState,
    MprojGuestStack,
    MprojMemoryRegionState,
)

MPROJ_EMULATOR_SCHEMA_VERSION = 1
MPROJ_EMULATOR_BACKEND_VERSION = "unicorn-boundary-v2"
PAGE_SIZE = 0x1000
GUEST_DATA_BASE = 0x3000_0000
GUEST_STACK_BASE = 0x3FF0_0000
GUEST_REGION_SIZE = 0x1_0000
CACHE_BASE = 0x0000_0100_0000_0000
NATIVE_STACK_BASE = 0x0000_0200_0000_0000
NATIVE_CONTEXT_BASE = 0x0000_0200_0010_0000
NATIVE_RAS_BASE = 0x0000_0200_0020_0000
NATIVE_RETURN_SENTINEL = 0x0000_0200_0030_0000
NATIVE_REGION_SIZE = 0x1_0000


@dataclass(frozen=True, slots=True)
class MprojConcreteMemoryRegion:
    name: str
    start: int
    data: bytes
    permissions: str = "rw"

    def __post_init__(self) -> None:
        if not self.name or not self.data:
            raise MprojCacheError("MPROJ_EMULATOR_MEMORY: named data is required")
        if self.start < 0 or self.start + len(self.data) > 0x1_0000_0000:
            raise MprojCacheError("MPROJ_EMULATOR_MEMORY: region is outside ARM32")
        if not self.permissions or any(value not in "rwx" for value in self.permissions):
            raise MprojCacheError("MPROJ_EMULATOR_MEMORY: invalid permissions")

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.data).hexdigest()

    def state_record(self) -> MprojMemoryRegionState:
        return MprojMemoryRegionState(
            self.start, len(self.data), self.permissions, self.sha256
        )

    def as_record(self, *, include_data: bool = False) -> dict[str, Any]:
        value = {
            "name": self.name,
            "start": f"0x{self.start:x}",
            "size": len(self.data),
            "permissions": self.permissions,
            "sha256": self.sha256,
        }
        if include_data:
            value["data_hex"] = self.data.hex()
        return value


@dataclass(frozen=True, slots=True)
class MprojConcreteState:
    boundary: MprojBoundaryState
    vector_image: bytes
    memory: tuple[MprojConcreteMemoryRegion, ...]

    def __post_init__(self) -> None:
        if len(self.vector_image) != 256:
            raise MprojCacheError(
                "MPROJ_EMULATOR_VECTOR: canonical image must contain 256 bytes"
            )
        if hashlib.sha256(self.vector_image).hexdigest() != (
            self.boundary.vector_registers_sha256
        ):
            raise MprojCacheError("MPROJ_EMULATOR_VECTOR: state digest is stale")
        actual = tuple(
            item.state_record()
            for item in sorted(self.memory, key=lambda value: value.start)
        )
        if actual != self.boundary.memory:
            raise MprojCacheError("MPROJ_EMULATOR_MEMORY: state digests are stale")
        ordered = sorted(self.memory, key=lambda value: value.start)
        for left, right in zip(ordered, ordered[1:]):
            if left.start + len(left.data) > right.start:
                raise MprojCacheError("MPROJ_EMULATOR_MEMORY: regions overlap")

    @property
    def concrete_state_id(self) -> str:
        return stable_digest(self.as_record())

    def as_record(self, *, include_data: bool = False) -> dict[str, Any]:
        return {
            "boundary": self.boundary.as_record(),
            "vector_image_sha256": hashlib.sha256(self.vector_image).hexdigest(),
            "vector_image_hex": self.vector_image.hex() if include_data else None,
            "memory": [
                item.as_record(include_data=include_data) for item in self.memory
            ],
        }


@dataclass(frozen=True, slots=True)
class MprojEmulatorRun:
    architecture: str
    target_validation_id: str
    backend_id: str
    initial_concrete_state_id: str
    initial_boundary_state_id: str
    executed: bool
    instruction_count: int
    exit_reason: MprojExitReason
    next_key: MprojDispatchKey | None
    final_state: MprojConcreteState
    trace: tuple[int, ...]
    branch_trace: tuple[dict[str, Any], ...]
    fault: dict[str, Any] | None
    typed_exit: dict[str, Any]
    writable_region_digests_before: tuple[dict[str, Any], ...]
    writable_region_digests_after: tuple[dict[str, Any], ...]
    run_id: str

    @property
    def trace_sha256(self) -> str:
        return stable_digest(list(self.trace))

    def as_record(self, *, include_final_data: bool = False) -> dict[str, Any]:
        return {
            "schema_version": MPROJ_EMULATOR_SCHEMA_VERSION,
            "architecture": self.architecture,
            "target_validation_id": self.target_validation_id,
            "backend_id": self.backend_id,
            "initial_concrete_state_id": self.initial_concrete_state_id,
            "initial_boundary_state_id": self.initial_boundary_state_id,
            "executed": self.executed,
            "instruction_count": self.instruction_count,
            "exit_reason": self.exit_reason.value,
            "next_key": self.next_key.as_record() if self.next_key else None,
            "final_state": self.final_state.as_record(
                include_data=include_final_data
            ),
            "trace": {
                "instruction_offsets": list(self.trace),
                "sha256": self.trace_sha256,
                "branches": list(self.branch_trace),
            },
            "fault": self.fault,
            "typed_exit": self.typed_exit,
            "writable_region_digests_before": list(
                self.writable_region_digests_before
            ),
            "writable_region_digests_after": list(
                self.writable_region_digests_after
            ),
            "run_id": self.run_id,
        }


@dataclass(frozen=True, slots=True)
class _ElfImageRegion:
    name: str
    start: int
    data: bytes
    memory_size: int
    permissions: str


class MprojUnicornBoundaryRunner:
    """Execute source ARM and cached AArch64 under one bounded memory model."""

    def __init__(
        self,
        *,
        cache: MprojCache,
        source_path: Path,
        runtime_sha256: str,
    ) -> None:
        source = source_path.resolve()
        _validate_cache_source_identity(cache, source)
        _sha256("runtime", runtime_sha256)
        self.cache = cache
        self.source_path = source
        self.source_sha256 = sha256_file(source)
        self.runtime_sha256 = runtime_sha256
        self.dispatcher = MprojDispatcher(
            cache=cache,
            source_sha256=self.source_sha256,
            runtime_sha256=runtime_sha256,
        )
        self.profiles = decode_all_mproj_binding_profiles(cache.binding_profiles)
        self.elf_regions = _load_elf_regions(source, cache.source_mapping_base)
        self.backend = unicorn_backend_manifest()
        self.backend_id = str(self.backend["backend_id"])
        self._targets_by_offset: dict[int, list[MprojDispatchTarget]] = {}
        for key in self.dispatcher.fragment_keys:
            target = self.dispatcher.require(key)
            self._targets_by_offset.setdefault(target.code_offset, []).append(target)
        self._futures_by_offset: dict[int, list[tuple[int, MprojDispatchKey]]] = {}
        self._metadata_events_by_owner: dict[
            int, tuple[MprojDecodedMetadataEvent, ...]
        ] = {}
        for index, future in enumerate(cache.futures):
            key = MprojDispatchKey.from_guest_id(
                future.guest_id, future.bindings_index
            )
            self._futures_by_offset.setdefault(
                future.code_offset_instructions * 4, []
            ).append((index, key))

    def manifest(self) -> dict[str, Any]:
        body = {
            "schema_version": MPROJ_EMULATOR_SCHEMA_VERSION,
            "backend_version": MPROJ_EMULATOR_BACKEND_VERSION,
            "backend_id": self.backend_id,
            "cache_sha256": self.cache.sha256,
            "source_sha256": self.source_sha256,
            "runtime_sha256": self.runtime_sha256,
            "fixed_addresses": {
                "cache": f"0x{CACHE_BASE:x}",
                "native_stack": f"0x{NATIVE_STACK_BASE:x}",
                "native_context": f"0x{NATIVE_CONTEXT_BASE:x}",
                "native_ras": f"0x{NATIVE_RAS_BASE:x}",
                "native_return_sentinel": f"0x{NATIVE_RETURN_SENTINEL:x}",
            },
            "memory_policy": {
                "elf32_pt_load_mapped_in_both_engines": True,
                "guest_addresses_below_4g": True,
                "arbitrary_host_memory_mapped": False,
                "host_addresses_exposed_as_targets": False,
                "tracked_writable_regions_hashed_before_and_after": True,
            },
            "implementation_status": {
                "arm_and_thumb_state_materialization": True,
                "aarch64_binding_materialization": True,
                "direct_fragment_boundary_stop": True,
                "future_and_runtime_typed_stop": True,
                "dirty_vector_capture": True,
                "nzcv_and_fpscr_round_trip": True,
                "fault_restart_metadata_replay": True,
                "signal_frame_materialization": False,
            },
        }
        return {**body, "manifest_id": stable_digest(body)}

    def source_fallback_target(
        self, key: MprojDispatchKey
    ) -> MprojDispatchTarget:
        """Build an exact E2 source-emulation target for an uncached key."""

        import capstone

        if not 0 <= key.bindings_index < len(self.profiles):
            raise MprojCacheError("MPROJ_FUTURE_FALLBACK: binding is out of range")
        region = next(
            (
                item
                for item in self.elf_regions
                if "x" in item.permissions
                and item.start <= key.guest_pc < item.start + len(item.data)
            ),
            None,
        )
        if region is None:
            raise MprojCacheError(
                "MPROJ_FUTURE_FALLBACK: key is outside file-backed executable source"
            )
        offset = key.guest_pc - region.start
        mode = (
            capstone.CS_MODE_THUMB
            if key.isa_state is MprojIsaState.THUMB
            else capstone.CS_MODE_ARM
        ) | capstone.CS_MODE_LITTLE_ENDIAN
        decoder = capstone.Cs(capstone.CS_ARCH_ARM, mode)
        instruction = next(
            decoder.disasm(region.data[offset:offset + 4], key.guest_pc), None
        )
        if instruction is None or instruction.address != key.guest_pc:
            raise MprojCacheError(
                "MPROJ_FUTURE_FALLBACK: key is not a source instruction boundary"
            )
        code = region.data[offset:offset + instruction.size]
        binding_sha256 = self.profiles[key.bindings_index].raw_sha256
        body = {
            "schema_version": MPROJ_EMULATOR_SCHEMA_VERSION,
            "resolver_version": "unicorn-source-future-v2",
            "key": key.as_record(),
            "cache_sha256": self.cache.sha256,
            "source_sha256": self.source_sha256,
            "runtime_sha256": self.runtime_sha256,
            "backend_id": self.backend_id,
            "code_offset": key.guest_pc,
            "code_size": len(code),
            "code_sha256": hashlib.sha256(code).hexdigest(),
            "binding_profile_sha256": binding_sha256,
        }
        return MprojDispatchTarget(
            key=key,
            execution_kind=MprojExecutionKind.EMULATOR,
            artifact_sha256=self.source_sha256,
            code_offset=key.guest_pc,
            code_size=len(code),
            code_sha256=body["code_sha256"],
            binding_profile_sha256=binding_sha256,
            evidence_tier="E2",
            validation_id=stable_digest(body),
        )

    def future_resolver_manifest(self) -> dict[str, Any]:
        entries = []
        rejected = []
        for index, future in enumerate(self.cache.futures):
            key = MprojDispatchKey.from_guest_id(
                future.guest_id, future.bindings_index
            )
            try:
                target = self.source_fallback_target(key)
            except MprojCacheError as error:
                rejected.append(
                    {
                        "future_index": index,
                        "key": key.as_record(),
                        "reason_code": str(error).partition(":")[0],
                    }
                )
                continue
            entries.append(
                {
                    "future_index": index,
                    "key": key.as_record(),
                    "target_validation_id": target.validation_id,
                }
            )
        body = {
            "schema_version": MPROJ_EMULATOR_SCHEMA_VERSION,
            "resolver_version": "unicorn-source-future-v2",
            "cache_sha256": self.cache.sha256,
            "source_sha256": self.source_sha256,
            "runtime_sha256": self.runtime_sha256,
            "backend_id": self.backend_id,
            "dispatcher_contract_id": self.dispatcher.contract_id,
            "future_records": len(self.cache.futures),
            "future_keys_digest": stable_digest(
                [
                    MprojDispatchKey.from_guest_id(
                        item.guest_id, item.bindings_index
                    ).as_record()
                    for item in self.cache.futures
                ]
            ),
            "resolved_future_indices": [
                item["future_index"] for item in entries
            ],
            "rejected_futures": rejected,
            "future_targets_digest": stable_digest(entries),
            "all_future_records_accounted": (
                len(entries) + len(rejected) == len(self.cache.futures)
            ),
            "policy": {
                "existing_exact_fragment_checked_first": True,
                "uncached_target_executes_arm_source": True,
                "exact_arm_or_thumb_boundary_required": True,
                "exact_binding_profile_preserved": True,
                "bounded_unicorn_runner": True,
                "raw_native_address_exposed": False,
            },
        }
        return {**body, "resolver_id": stable_digest(body)}

    def run_arm(
        self,
        *,
        target: MprojDispatchTarget,
        state: MprojConcreteState,
        stop_guest_pcs: frozenset[int] = frozenset(),
        exit_bindings_index: int | None = None,
        instruction_limit: int = 10_000,
    ) -> MprojEmulatorRun:
        import unicorn
        from unicorn import arm_const

        self._validate_entry(target, state)
        if instruction_limit <= 0:
            raise MprojCacheError("MPROJ_EMULATOR_LIMIT: limit must be positive")
        mode = (
            unicorn.UC_MODE_THUMB
            if state.boundary.key.isa_state is MprojIsaState.THUMB
            else unicorn.UC_MODE_ARM
        ) | unicorn.UC_MODE_LITTLE_ENDIAN
        engine = unicorn.Uc(unicorn.UC_ARCH_ARM, mode)
        tracked = self._map_shared_memory(engine, state)
        register_ids = [
            arm_const.UC_ARM_REG_R0,
            arm_const.UC_ARM_REG_R1,
            arm_const.UC_ARM_REG_R2,
            arm_const.UC_ARM_REG_R3,
            arm_const.UC_ARM_REG_R4,
            arm_const.UC_ARM_REG_R5,
            arm_const.UC_ARM_REG_R6,
            arm_const.UC_ARM_REG_R7,
            arm_const.UC_ARM_REG_R8,
            arm_const.UC_ARM_REG_R9,
            arm_const.UC_ARM_REG_R10,
            arm_const.UC_ARM_REG_R11,
            arm_const.UC_ARM_REG_R12,
            arm_const.UC_ARM_REG_SP,
            arm_const.UC_ARM_REG_LR,
        ]
        engine.reg_write(arm_const.UC_ARM_REG_CPSR, state.boundary.cpsr)
        # Unicorn models VFP/NEON behind the architectural coprocessor enable
        # controls.  Real ARMv7 process entry has these available when the
        # kernel exposes VFP; leaving the reset values here makes otherwise
        # valid VFP instructions fail with UC_ERR_INSN_INVALID.
        engine.reg_write(arm_const.UC_ARM_REG_C1_C0_2, 0xF << 20)
        engine.reg_write(arm_const.UC_ARM_REG_FPEXC, 1 << 30)
        for register, value in zip(
            register_ids, state.boundary.gpr_r0_r14, strict=True
        ):
            engine.reg_write(register, value)
        engine.reg_write(arm_const.UC_ARM_REG_FPSCR, state.boundary.fpscr)
        for index in range(32):
            value = int.from_bytes(
                state.vector_image[index * 8:(index + 1) * 8], "little"
            )
            engine.reg_write(getattr(arm_const, f"UC_ARM_REG_D{index}"), value)

        trace: list[int] = []
        branches: list[dict[str, Any]] = []
        event: dict[str, Any] = {}
        start_pc = state.boundary.key.guest_pc
        previous: list[tuple[int, int]] = []

        def code_hook(uc: Any, address: int, size: int, _: Any) -> None:
            canonical = address & ~1
            # A cache fragment may perform only a binding transition and hand
            # control back at the same architectural guest PC.  In that case
            # the source-side comparison boundary is before the first guest
            # instruction, so requiring a non-empty trace would incorrectly
            # execute beyond the matched boundary.
            if canonical in stop_guest_pcs:
                event.update(
                    reason=MprojExitReason.FRAGMENT_EXIT,
                    guest_id=canonical
                    | int(bool(uc.reg_read(arm_const.UC_ARM_REG_CPSR) & (1 << 5))),
                    typed_exit={
                        "kind": "matched_guest_boundary",
                        "guest_pc": f"0x{canonical:x}",
                    },
                )
                uc.emu_stop()
                return
            if len(trace) >= instruction_limit:
                event.update(
                    reason=MprojExitReason.INSTRUCTION_LIMIT,
                    guest_id=canonical,
                    typed_exit={"kind": "instruction_limit"},
                )
                uc.emu_stop()
                return
            if previous and canonical != previous[0][0] + previous[0][1]:
                branches.append(
                    {
                        "from_guest_pc": f"0x{previous[0][0]:x}",
                        "to_guest_pc": f"0x{canonical:x}",
                        "kind": "nonsequential_control_flow",
                    }
                )
            trace.append(canonical - start_pc)
            previous[:] = [(canonical, size)]

        def invalid_memory_hook(
            uc: Any,
            access: int,
            address: int,
            size: int,
            value: int,
            _: Any,
        ) -> bool:
            lr = int(uc.reg_read(arm_const.UC_ARM_REG_LR)) & 0xFFFF_FFFF
            cpsr = int(uc.reg_read(arm_const.UC_ARM_REG_CPSR))
            pc = int(uc.reg_read(arm_const.UC_ARM_REG_PC)) & ~1
            metadata_event = self._fault_event_for_guest_pc(
                target.fragment_index,
                pc | int(bool(cpsr & (1 << 5))),
            )
            if metadata_event is not None:
                event.update(
                    reason=MprojExitReason.FAULT_RESTART,
                    guest_id=metadata_event.guest_pc,
                    fault={
                        "access": int(access),
                        "address": f"0x{address:x}",
                        "size": size,
                        "value": value,
                    },
                    typed_exit={
                        "kind": "decoded_guest_fault_boundary",
                        "guest_pc": f"0x{metadata_event.guest_pc:x}",
                        "cache_instruction_offset": (
                            metadata_event.cache_instruction_offset
                        ),
                    },
                    _fault_restart=self._fault_restart_state(
                        target.fragment_index, metadata_event
                    ),
                )
            elif (address & ~1) == (lr & ~1):
                event.update(
                    reason=MprojExitReason.RETURN,
                    guest_id=lr,
                    typed_exit={"kind": "guest_return", "guest_lr": f"0x{lr:x}"},
                )
            else:
                event.update(
                    reason=MprojExitReason.BOUNDED_FAULT,
                    guest_id=pc | int(bool(cpsr & (1 << 5))),
                    fault={
                        "access": int(access),
                        "address": f"0x{address:x}",
                        "size": size,
                        "value": value,
                    },
                    typed_exit={"kind": "bounded_memory_fault"},
                )
            return False

        def interrupt_hook(uc: Any, interrupt: int, _: Any) -> None:
            cpsr = int(uc.reg_read(arm_const.UC_ARM_REG_CPSR))
            pc = int(uc.reg_read(arm_const.UC_ARM_REG_PC)) & ~1
            event.update(
                reason=MprojExitReason.SYSCALL,
                guest_id=pc | int(bool(cpsr & (1 << 5))),
                typed_exit={"kind": "typed_syscall_or_trap", "interrupt": interrupt},
            )
            uc.emu_stop()

        hook_handles = (
            engine.hook_add(unicorn.UC_HOOK_CODE, code_hook),
            engine.hook_add(unicorn.UC_HOOK_MEM_INVALID, invalid_memory_hook),
            engine.hook_add(unicorn.UC_HOOK_INTR, interrupt_hook),
        )
        before = _tracked_digests(engine, tracked)
        begin = start_pc | int(state.boundary.key.isa_state is MprojIsaState.THUMB)
        try:
            engine.emu_start(begin, 0xFFFF_FFFF, count=instruction_limit + 1)
        except unicorn.UcError as error:
            if not event:
                cpsr = int(engine.reg_read(arm_const.UC_ARM_REG_CPSR))
                pc = int(engine.reg_read(arm_const.UC_ARM_REG_PC)) & ~1
                event.update(
                    reason=MprojExitReason.BOUNDED_FAULT,
                    guest_id=pc | int(bool(cpsr & (1 << 5))),
                    fault={"unicorn_error": str(error), "address": f"0x{pc:x}"},
                    typed_exit={"kind": "bounded_emulator_fault"},
                )
        if not event:
            cpsr = int(engine.reg_read(arm_const.UC_ARM_REG_CPSR))
            pc = int(engine.reg_read(arm_const.UC_ARM_REG_PC)) & ~1
            event.update(
                reason=MprojExitReason.INSTRUCTION_LIMIT,
                guest_id=pc | int(bool(cpsr & (1 << 5))),
                typed_exit={"kind": "instruction_limit"},
            )
        next_key = self._next_key(
            int(event["guest_id"]),
            (
                state.boundary.key.bindings_index
                if exit_bindings_index is None
                else exit_bindings_index
            ),
        )
        vector_image = b"".join(
            int(engine.reg_read(getattr(arm_const, f"UC_ARM_REG_D{index}"))).to_bytes(
                8, "little"
            )
            for index in range(32)
        )
        final = self._capture_arm_state(
            engine=engine,
            initial=state,
            next_key=next_key,
            vector_image=vector_image,
            register_ids=register_ids,
            fault_restart=event.get("_fault_restart"),
        )
        after = _tracked_digests(engine, tracked)
        run = self._make_run(
            architecture="arm32_source",
            target=target,
            initial=state,
            final=final,
            trace=trace,
            branches=branches,
            event=event,
            before=before,
            after=after,
            next_key=next_key,
        )
        for handle in hook_handles:
            engine.hook_del(handle)
        return run

    def run_cache(
        self,
        *,
        target: MprojDispatchTarget,
        state: MprojConcreteState,
        instruction_limit: int = 10_000,
    ) -> MprojEmulatorRun:
        import capstone
        import unicorn
        from unicorn import arm64_const

        self._validate_entry(target, state)
        if target.fragment_index is None:
            raise MprojCacheError("MPROJ_EMULATOR_TARGET: cached fragment required")
        if instruction_limit <= 0:
            raise MprojCacheError("MPROJ_EMULATOR_LIMIT: limit must be positive")
        engine = unicorn.Uc(
            unicorn.UC_ARCH_ARM64,
            unicorn.UC_MODE_ARM | unicorn.UC_MODE_LITTLE_ENDIAN,
        )
        tracked = self._map_shared_memory(engine, state)
        cache_size = _align(max(self.cache.code_image_size, 1), PAGE_SIZE)
        engine.mem_map(CACHE_BASE, cache_size, unicorn.UC_PROT_ALL)
        engine.mem_write(CACHE_BASE, self.cache.code_image)
        engine.mem_protect(CACHE_BASE, cache_size, unicorn.UC_PROT_READ | unicorn.UC_PROT_EXEC)
        for address in (
            NATIVE_STACK_BASE,
            NATIVE_CONTEXT_BASE,
            NATIVE_RAS_BASE,
            NATIVE_RETURN_SENTINEL,
        ):
            engine.mem_map(address, NATIVE_REGION_SIZE, unicorn.UC_PROT_ALL)
        tracked = (
            *tracked,
            {
                "name": "native_stack_and_vector_image",
                "start": NATIVE_STACK_BASE,
                "size": NATIVE_REGION_SIZE,
            },
            {
                "name": "native_runtime_context",
                "start": NATIVE_CONTEXT_BASE,
                "size": NATIVE_REGION_SIZE,
            },
            {
                "name": "native_ras",
                "start": NATIVE_RAS_BASE,
                "size": NATIVE_REGION_SIZE,
            },
        )
        native_sp = NATIVE_STACK_BASE + NATIVE_REGION_SIZE // 2
        engine.mem_write(native_sp, state.vector_image)
        engine.mem_write(
            NATIVE_CONTEXT_BASE,
            bytes((position * 37 + 11) & 0xFF for position in range(NATIVE_REGION_SIZE)),
        )
        engine.mem_write(NATIVE_RETURN_SENTINEL, bytes.fromhex("000020d4"))
        engine.mem_protect(
            NATIVE_RETURN_SENTINEL,
            NATIVE_REGION_SIZE,
            unicorn.UC_PROT_READ | unicorn.UC_PROT_EXEC,
        )
        gprs = state.boundary.gpr_r0_r14
        for index in range(13):
            engine.reg_write(getattr(arm64_const, f"UC_ARM64_REG_X{index}"), gprs[index])
        engine.reg_write(arm64_const.UC_ARM64_REG_X13, gprs[13])
        engine.reg_write(arm64_const.UC_ARM64_REG_X14, gprs[14])
        engine.reg_write(arm64_const.UC_ARM64_REG_X15, state.boundary.key.guest_id)
        engine.reg_write(arm64_const.UC_ARM64_REG_X20, NATIVE_CONTEXT_BASE)
        # Mproj keeps ARM FPSCR.NZCV in x21 while AArch64 PSTATE.NZCV is used
        # for ordinary guest integer flags.  FCMPE/FCMP sequences explicitly
        # move their result through x21 before restoring integer PSTATE.
        engine.reg_write(
            arm64_const.UC_ARM64_REG_X21,
            state.boundary.fpscr & 0xF000_0000,
        )
        engine.reg_write(arm64_const.UC_ARM64_REG_X24, NATIVE_CONTEXT_BASE + 0x1000)
        engine.reg_write(arm64_const.UC_ARM64_REG_X25, NATIVE_CONTEXT_BASE + 0x2000)
        engine.reg_write(arm64_const.UC_ARM64_REG_X26, NATIVE_CONTEXT_BASE + 0x3000)
        engine.reg_write(arm64_const.UC_ARM64_REG_X27, NATIVE_CONTEXT_BASE + 0x4000)
        engine.reg_write(
            arm64_const.UC_ARM64_REG_X28,
            self._entry_pc_bookkeeping(target.fragment_index),
        )
        engine.reg_write(arm64_const.UC_ARM64_REG_X29, NATIVE_RAS_BASE + 0x8000)
        engine.reg_write(arm64_const.UC_ARM64_REG_X30, NATIVE_RETURN_SENTINEL)
        engine.reg_write(arm64_const.UC_ARM64_REG_SP, native_sp)
        engine.reg_write(
            arm64_const.UC_ARM64_REG_NZCV, state.boundary.cpsr & 0xF000_0000
        )
        fpcr, fpsr = guest_fpscr_to_aarch64(state.boundary.fpscr)
        engine.reg_write(arm64_const.UC_ARM64_REG_FPCR, fpcr)
        engine.reg_write(arm64_const.UC_ARM64_REG_FPSR, fpsr)
        profile = self.profiles[state.boundary.key.bindings_index]
        host_vectors = profile.materialize_vectors(state.vector_image)
        for index, value in enumerate(host_vectors):
            engine.reg_write(getattr(arm64_const, f"UC_ARM64_REG_Q{index}"), value)

        fragment = self.cache.fragments[target.fragment_index]
        start_offset = fragment.code_offset_instructions * 4
        end_offset = start_offset + len(fragment.code)
        decoder = capstone.Cs(
            capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN
        )
        decoder.detail = True
        decoded = {
            instruction.address: instruction
            for instruction in decoder.disasm(fragment.code, start_offset)
        }
        trace: list[int] = []
        branches: list[dict[str, Any]] = []
        event: dict[str, Any] = {}
        pending_branch: list[dict[str, Any]] = []

        def resolve_pending(
            target_code_offset: int | None, target_kind: str
        ) -> None:
            if not pending_branch:
                return
            branch = pending_branch.pop()
            branch["target_code_offset"] = target_code_offset
            branch["target_kind"] = target_kind
            branch["taken"] = (
                target_code_offset is not None
                and target_code_offset
                != branch["instruction_code_offset"] + 4
            )
            if branch.pop("conditional") and target_code_offset is not None:
                outcome = {
                    "instruction_offset": branch["instruction_offset"],
                    "outcome": "taken" if branch["taken"] else "fallthrough",
                    "target_code_offset": target_code_offset,
                    "target_scope": (
                        "local"
                        if start_offset <= target_code_offset < end_offset
                        else "boundary"
                    ),
                }
                branch["outcome_id"] = stable_digest(outcome)
                branch["outcome"] = outcome["outcome"]
            branches.append(branch)

        def stop_at_boundary(uc: Any, offset: int) -> None:
            guest_id = int(uc.reg_read(arm64_const.UC_ARM64_REG_X15)) & 0xFFFF_FFFF
            selected_guest_id, selected_binding, reason, detail = self._select_cache_exit(
                offset=offset,
                guest_id=guest_id,
                current_binding=state.boundary.key.bindings_index,
            )
            event.update(
                reason=reason,
                guest_id=selected_guest_id,
                target_binding=selected_binding,
                typed_exit=detail,
            )
            uc.emu_stop()

        def code_hook(uc: Any, address: int, size: int, _: Any) -> None:
            if address == NATIVE_RETURN_SENTINEL:
                resolve_pending(None, "native_return_sentinel")
                guest_id = int(uc.reg_read(arm64_const.UC_ARM64_REG_X14)) & 0xFFFF_FFFF
                event.update(
                    reason=MprojExitReason.RETURN,
                    guest_id=guest_id,
                    target_binding=state.boundary.key.bindings_index,
                    typed_exit={"kind": "native_return_sentinel"},
                )
                uc.emu_stop()
                return
            if not CACHE_BASE <= address < CACHE_BASE + self.cache.code_image_size:
                event.update(
                    reason=MprojExitReason.BOUNDED_FAULT,
                    guest_id=state.boundary.key.guest_id,
                    target_binding=state.boundary.key.bindings_index,
                    fault={"address": f"0x{address:x}", "kind": "execute_outside_cache"},
                    typed_exit={"kind": "bounded_execute_fault"},
                )
                uc.emu_stop()
                return
            offset = address - CACHE_BASE
            if not start_offset <= offset < end_offset:
                resolve_pending(offset, "external_boundary")
                stop_at_boundary(uc, offset)
                return
            resolve_pending(offset, "local_instruction")
            instruction = decoded.get(offset)
            if instruction is None:
                event.update(
                    reason=MprojExitReason.BOUNDED_FAULT,
                    guest_id=state.boundary.key.guest_id,
                    target_binding=state.boundary.key.bindings_index,
                    fault={"address": f"0x{offset:x}", "kind": "noninstruction"},
                    typed_exit={"kind": "cache_decode_fault"},
                )
                uc.emu_stop()
                return
            if _requires_private_runtime_context(instruction):
                guest_id = int(uc.reg_read(arm64_const.UC_ARM64_REG_X15)) & 0xFFFF_FFFF
                event.update(
                    reason=MprojExitReason.RUNTIME_HELPER,
                    guest_id=guest_id,
                    target_binding=state.boundary.key.bindings_index,
                    typed_exit={
                        "kind": "runtime_private_context",
                        "cache_instruction_offset": offset,
                    },
                )
                uc.emu_stop()
                return
            if len(trace) >= instruction_limit:
                guest_id = int(uc.reg_read(arm64_const.UC_ARM64_REG_X15)) & 0xFFFF_FFFF
                event.update(
                    reason=MprojExitReason.INSTRUCTION_LIMIT,
                    guest_id=guest_id,
                    target_binding=state.boundary.key.bindings_index,
                    typed_exit={"kind": "instruction_limit"},
                )
                uc.emu_stop()
                return
            trace.append(offset - start_offset)
            if any(
                instruction.group_name(group) in {"jump", "call", "ret", "return"}
                for group in instruction.groups
            ):
                pending_branch.append(
                    {
                        "instruction_offset": offset - start_offset,
                        "instruction_code_offset": offset,
                        "mnemonic": instruction.mnemonic.lower(),
                        "conditional": _is_conditional_direct_jump(instruction),
                    }
                )

        def invalid_memory_hook(
            uc: Any,
            access: int,
            address: int,
            size: int,
            value: int,
            _: Any,
        ) -> bool:
            if pending_branch:
                target_offset = (
                    address - CACHE_BASE
                    if CACHE_BASE <= address < CACHE_BASE + self.cache.code_image_size
                    else None
                )
                resolve_pending(target_offset, "bounded_memory_fault")
            cache_offset = int(uc.reg_read(arm64_const.UC_ARM64_REG_PC)) - CACHE_BASE
            metadata_event = self._fault_event_for_cache_offset(
                target.fragment_index, cache_offset
            )
            guest_id = int(uc.reg_read(arm64_const.UC_ARM64_REG_X15)) & 0xFFFF_FFFF
            if metadata_event is not None:
                guest_id = metadata_event.guest_pc
                binding = self._binding_for_guest_id(
                    guest_id, state.boundary.key.bindings_index
                )
                event.update(
                    reason=MprojExitReason.FAULT_RESTART,
                    guest_id=guest_id,
                    target_binding=binding,
                    fault={
                        "access": int(access),
                        "address": f"0x{address:x}",
                        "size": size,
                        "value": value,
                    },
                    typed_exit={
                        "kind": "decoded_cache_fault_boundary",
                        "guest_pc": f"0x{guest_id:x}",
                        "cache_instruction_offset": cache_offset,
                    },
                    _fault_restart=self._fault_restart_state(
                        target.fragment_index, metadata_event
                    ),
                )
            else:
                event.update(
                    reason=MprojExitReason.BOUNDED_FAULT,
                    guest_id=guest_id,
                    target_binding=state.boundary.key.bindings_index,
                    fault={
                        "access": int(access),
                        "address": f"0x{address:x}",
                        "size": size,
                        "value": value,
                    },
                    typed_exit={"kind": "bounded_memory_fault"},
                )
            return False

        def interrupt_hook(uc: Any, interrupt: int, _: Any) -> None:
            guest_id = int(uc.reg_read(arm64_const.UC_ARM64_REG_X15)) & 0xFFFF_FFFF
            event.update(
                reason=MprojExitReason.SYSCALL,
                guest_id=guest_id,
                target_binding=state.boundary.key.bindings_index,
                typed_exit={"kind": "typed_syscall_or_trap", "interrupt": interrupt},
            )
            uc.emu_stop()

        hook_handles = (
            engine.hook_add(unicorn.UC_HOOK_CODE, code_hook),
            engine.hook_add(unicorn.UC_HOOK_MEM_INVALID, invalid_memory_hook),
            engine.hook_add(unicorn.UC_HOOK_INTR, interrupt_hook),
        )
        before = _tracked_digests(engine, tracked)
        try:
            engine.emu_start(
                CACHE_BASE + start_offset,
                NATIVE_RETURN_SENTINEL + 4,
                count=instruction_limit + 1,
            )
        except unicorn.UcError as error:
            resolve_pending(None, "bounded_emulator_fault")
            if not event:
                guest_id = int(engine.reg_read(arm64_const.UC_ARM64_REG_X15)) & 0xFFFF_FFFF
                event.update(
                    reason=MprojExitReason.BOUNDED_FAULT,
                    guest_id=guest_id,
                    target_binding=state.boundary.key.bindings_index,
                    fault={"unicorn_error": str(error)},
                    typed_exit={"kind": "bounded_emulator_fault"},
                )
        if not event:
            resolve_pending(None, "instruction_limit")
            guest_id = int(engine.reg_read(arm64_const.UC_ARM64_REG_X15)) & 0xFFFF_FFFF
            event.update(
                reason=MprojExitReason.INSTRUCTION_LIMIT,
                guest_id=guest_id,
                target_binding=state.boundary.key.bindings_index,
                typed_exit={"kind": "instruction_limit"},
            )
        next_key = self._next_key(
            int(event["guest_id"]), int(event["target_binding"])
        )
        target_profile = self.profiles[next_key.bindings_index]
        final = self._capture_cache_state(
            engine=engine,
            initial=state,
            next_key=next_key,
            profile=target_profile,
            native_sp=native_sp,
            fault_restart=event.get("_fault_restart"),
        )
        after = _tracked_digests(engine, tracked)
        run = self._make_run(
            architecture="aarch64_cache",
            target=target,
            initial=state,
            final=final,
            trace=trace,
            branches=branches,
            event=event,
            before=before,
            after=after,
            next_key=next_key,
        )
        for handle in hook_handles:
            engine.hook_del(handle)
        return run

    def _map_shared_memory(
        self, engine: Any, state: MprojConcreteState
    ) -> tuple[dict[str, Any], ...]:
        import unicorn

        page_images: dict[int, bytearray] = {}
        page_permissions: dict[int, int] = {}
        tracked: list[dict[str, Any]] = []
        for region in self.elf_regions:
            _add_page_region(
                page_images,
                page_permissions,
                start=region.start,
                data=region.data,
                memory_size=region.memory_size,
                permissions=region.permissions,
            )
            if "w" in region.permissions:
                tracked.append(
                    {"name": region.name, "start": region.start, "size": region.memory_size}
                )
        for region in state.memory:
            _add_page_region(
                page_images,
                page_permissions,
                start=region.start,
                data=region.data,
                memory_size=len(region.data),
                permissions=region.permissions,
            )
            tracked.append(
                {"name": region.name, "start": region.start, "size": len(region.data)}
            )
        pages = sorted(page_images)
        position = 0
        while position < len(pages):
            start = pages[position]
            end_position = position + 1
            while (
                end_position < len(pages)
                and pages[end_position] == pages[end_position - 1] + PAGE_SIZE
            ):
                end_position += 1
            run = pages[position:end_position]
            engine.mem_map(start, len(run) * PAGE_SIZE, unicorn.UC_PROT_ALL)
            engine.mem_write(start, b"".join(bytes(page_images[item]) for item in run))
            position = end_position
        position = 0
        while position < len(pages):
            start = pages[position]
            permissions = page_permissions[start]
            end_position = position + 1
            while (
                end_position < len(pages)
                and pages[end_position] == pages[end_position - 1] + PAGE_SIZE
                and page_permissions[pages[end_position]] == permissions
            ):
                end_position += 1
            engine.mem_protect(
                start, (end_position - position) * PAGE_SIZE, permissions
            )
            position = end_position
        return tuple(tracked)

    def _entry_pc_bookkeeping(self, fragment_index: int) -> int:
        """Recover Mproj's internal w28 anchor for an arbitrary cache entry.

        w28 is not itself architectural guest state.  Fragments entered in the
        middle of a translated region can carry it as an affine PC anchor and
        use it to materialize guest LR before a call.  Persistent return-target
        metadata names both the native continuation and its exact guest PC, so
        it provides a hash-bound equation for the entry value.  If no such
        equation exists before w28 is overwritten, the canonical guest PC is
        the deterministic scratch value used by leaf fragments.
        """

        import capstone
        from capstone import arm64_const

        fragment = self.cache.fragments[fragment_index]
        start = fragment.code_offset_instructions * 4
        end = start + len(fragment.code)
        return_targets = {
            event.cache_instruction_offset: event.guest_pc
            for event in self._fragment_metadata_events(fragment_index)
            if event.kind == "return_target"
            and start < event.cache_instruction_offset <= end
        }
        if not return_targets:
            return fragment.guest_address
        decoder = capstone.Cs(
            capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN
        )
        decoder.detail = True
        instructions = tuple(decoder.disasm(fragment.code, start))
        # An affine pair is coefficient * entry_w28 + constant, modulo 2^32.
        affine: dict[int, tuple[int, int] | None] = {
            arm64_const.ARM64_REG_W14: (0, 0),
            arm64_const.ARM64_REG_W28: (1, 0),
        }
        tracked = set(affine)
        for instruction in instructions:
            continuation = instruction.address + instruction.size
            if (
                continuation in return_targets
                and instruction.mnemonic.lower() in {"bl", "blr"}
            ):
                guest_lr = return_targets[continuation]
                value = affine[arm64_const.ARM64_REG_W14]
                if value is not None and value[0] == 1:
                    return (guest_lr - value[1]) & 0xFFFF_FFFF
            operands = instruction.operands
            destination = (
                operands[0].reg
                if operands and operands[0].type == capstone.CS_OP_REG
                else 0
            )
            if destination not in tracked:
                continue
            value: tuple[int, int] | None = None
            mnemonic = instruction.mnemonic.lower()
            if (
                mnemonic in {"add", "sub"}
                and len(operands) >= 3
                and operands[1].type == capstone.CS_OP_REG
                and operands[1].reg in tracked
                and operands[2].type == capstone.CS_OP_IMM
            ):
                source = affine[operands[1].reg]
                if source is not None:
                    immediate = int(operands[2].imm)
                    shift = getattr(operands[2], "shift", None)
                    if shift is not None and shift.type == arm64_const.ARM64_SFT_LSL:
                        immediate <<= int(shift.value)
                    if mnemonic == "sub":
                        immediate = -immediate
                    value = (source[0], (source[1] + immediate) & 0xFFFF_FFFF)
            elif (
                mnemonic == "mov"
                and len(operands) >= 2
                and operands[1].type == capstone.CS_OP_REG
                and operands[1].reg in tracked
            ):
                value = affine[operands[1].reg]
            affine[destination] = value
        return fragment.guest_address

    def _fragment_metadata_events(
        self, fragment_index: int
    ) -> tuple[MprojDecodedMetadataEvent, ...]:
        fragment = self.cache.fragments[fragment_index]
        owner_index = fragment.metadata_owner_index
        if owner_index is None:
            return ()
        cached = self._metadata_events_by_owner.get(owner_index)
        if cached is not None:
            return cached
        owner = self.cache.fragments[owner_index]
        events = decode_mproj_metadata_stream(
            owner.metadata,
            initial_cache_instruction_offset=owner.code_offset_instructions * 4,
            initial_guest_pc=owner.guest_id,
            initial_state_code=owner.metadata_initial_state_code,
            initial_state_aux=owner.metadata_initial_aux,
            initial_return_state=self.cache.binding_profiles[
                owner.bindings_index
            ].raw[:34],
        )
        self._metadata_events_by_owner[owner_index] = events
        return events

    def _fault_event_for_cache_offset(
        self, fragment_index: int | None, cache_offset: int
    ) -> MprojDecodedMetadataEvent | None:
        if fragment_index is None:
            return None
        return next(
            (
                event
                for event in self._fragment_metadata_events(fragment_index)
                if event.kind == "fault_point"
                and event.cache_instruction_offset == cache_offset
            ),
            None,
        )

    def _fault_event_for_guest_pc(
        self, fragment_index: int | None, guest_id: int
    ) -> MprojDecodedMetadataEvent | None:
        if fragment_index is None:
            return None
        fragment = self.cache.fragments[fragment_index]
        start = fragment.code_offset_instructions * 4
        end = start + len(fragment.code)
        return next(
            (
                event
                for event in self._fragment_metadata_events(fragment_index)
                if event.kind == "fault_point"
                and start <= event.cache_instruction_offset < end
                and event.guest_pc == guest_id
            ),
            None,
        )

    def _fault_restart_state(
        self,
        fragment_index: int,
        event: MprojDecodedMetadataEvent,
    ) -> MprojFaultRestartState:
        fragment = self.cache.fragments[fragment_index]
        restart_length = next(
            (
                candidate.restart_sequence_length
                for candidate in self._fragment_metadata_events(fragment_index)
                if candidate.kind == "restart_sequence"
                and candidate.cache_instruction_offset
                == event.cache_instruction_offset
            ),
            0,
        )
        return MprojFaultRestartState(
            guest_pc=event.guest_pc,
            cache_instruction_offset=event.cache_instruction_offset,
            adjust_register=event.adjust_register,
            adjust_offset=event.adjust_offset,
            restart_sequence_length=restart_length,
            metadata_sha256=hashlib.sha256(fragment.metadata).hexdigest(),
        )

    def _capture_arm_state(
        self,
        *,
        engine: Any,
        initial: MprojConcreteState,
        next_key: MprojDispatchKey,
        vector_image: bytes,
        register_ids: list[int],
        fault_restart: MprojFaultRestartState | None,
    ) -> MprojConcreteState:
        from unicorn import arm_const

        gprs = tuple(int(engine.reg_read(register)) & 0xFFFF_FFFF for register in register_ids)
        cpsr = int(engine.reg_read(arm_const.UC_ARM_REG_CPSR)) & 0xFFFF_FFFF
        fpscr = int(engine.reg_read(arm_const.UC_ARM_REG_FPSCR)) & 0xFFFF_FFFF
        return self._concrete_exit_state(
            engine=engine,
            initial=initial,
            next_key=next_key,
            gprs=gprs,
            cpsr=cpsr,
            fpscr=fpscr,
            vector_image=vector_image,
            fault_restart=fault_restart,
        )

    def _capture_cache_state(
        self,
        *,
        engine: Any,
        initial: MprojConcreteState,
        next_key: MprojDispatchKey,
        profile: MprojDecodedBindingProfile,
        native_sp: int,
        fault_restart: MprojFaultRestartState | None,
    ) -> MprojConcreteState:
        from unicorn import arm64_const

        gprs = [
            int(engine.reg_read(getattr(arm64_const, f"UC_ARM64_REG_X{index}")))
            & 0xFFFF_FFFF
            for index in range(15)
        ]
        if fault_restart is not None and fault_restart.adjust_register is not None:
            register = fault_restart.adjust_register
            gprs[register] = (
                gprs[register] + fault_restart.adjust_offset
            ) & 0xFFFF_FFFF
        nzcv = int(engine.reg_read(arm64_const.UC_ARM64_REG_NZCV)) & 0xF000_0000
        cpsr = (initial.boundary.cpsr & ~0xF000_0020) | nzcv
        if next_key.isa_state is MprojIsaState.THUMB:
            cpsr |= 1 << 5
        fpcr = int(engine.reg_read(arm64_const.UC_ARM64_REG_FPCR))
        fpsr = int(engine.reg_read(arm64_const.UC_ARM64_REG_FPSR))
        fpscr = aarch64_to_guest_fpscr(
            fpcr=fpcr,
            fpsr=fpsr,
            nzcv=int(engine.reg_read(arm64_const.UC_ARM64_REG_X21)),
            original=initial.boundary.fpscr,
        )
        stack_image = bytes(engine.mem_read(native_sp, 256))
        host_vectors = [
            int(engine.reg_read(getattr(arm64_const, f"UC_ARM64_REG_Q{index}")))
            for index in range(32)
        ]
        for binding in profile.vector_bindings:
            mask = (1 << (binding.byte_size * 8)) - 1
            host_vectors[binding.host_register] &= mask
        vector_image = profile.capture_vectors(stack_image, host_vectors)
        return self._concrete_exit_state(
            engine=engine,
            initial=initial,
            next_key=next_key,
            gprs=tuple(gprs),
            cpsr=cpsr,
            fpscr=fpscr,
            vector_image=vector_image,
            fault_restart=fault_restart,
        )

    def _concrete_exit_state(
        self,
        *,
        engine: Any,
        initial: MprojConcreteState,
        next_key: MprojDispatchKey,
        gprs: tuple[int, ...],
        cpsr: int,
        fpscr: int,
        vector_image: bytes,
        fault_restart: MprojFaultRestartState | None,
    ) -> MprojConcreteState:
        memory = tuple(
            replace(region, data=bytes(engine.mem_read(region.start, len(region.data))))
            for region in initial.memory
        )
        stack = MprojGuestStack(
            pointer=gprs[13],
            lower_bound=initial.boundary.guest_stack.lower_bound,
            upper_bound=initial.boundary.guest_stack.upper_bound,
        )
        boundary = MprojBoundaryState(
            key=next_key,
            gpr_r0_r14=gprs,
            cpsr=cpsr,
            fpscr=fpscr,
            vector_registers_sha256=hashlib.sha256(vector_image).hexdigest(),
            guest_stack=stack,
            ras=initial.boundary.ras,
            memory=tuple(item.state_record() for item in memory),
            thread=initial.boundary.thread,
            fault_restart=fault_restart,
        )
        return MprojConcreteState(boundary, vector_image, memory)

    def _select_cache_exit(
        self, *, offset: int, guest_id: int, current_binding: int
    ) -> tuple[int, int, MprojExitReason, dict[str, Any]]:
        targets = self._targets_by_offset.get(offset, [])
        if targets:
            matching = [item for item in targets if item.key.guest_id == guest_id]
            selected = matching[0] if len(matching) == 1 else targets[0] if len(targets) == 1 else None
            if selected is not None:
                return (
                    selected.key.guest_id,
                    selected.key.bindings_index,
                    MprojExitReason.FRAGMENT_EXIT,
                    {
                        "kind": "validated_fragment_boundary",
                        "cache_offset": offset,
                        "target_validation_id": selected.validation_id,
                    },
                )
        futures = self._futures_by_offset.get(offset, [])
        if futures:
            matching_futures = [item for item in futures if item[1].guest_id == guest_id]
            selected_future = (
                matching_futures[0]
                if len(matching_futures) == 1
                else futures[0]
            )
            return (
                selected_future[1].guest_id,
                selected_future[1].bindings_index,
                MprojExitReason.FUTURE,
                {
                    "kind": "validated_future_boundary",
                    "cache_offset": offset,
                    "future_index": selected_future[0],
                },
            )
        return (
            guest_id,
            self._binding_for_guest_id(guest_id, current_binding),
            MprojExitReason.RUNTIME_HELPER,
            {
                "kind": "hash_bound_runtime_boundary",
                "cache_offset": offset,
                "cache_instruction_sha256": hashlib.sha256(
                    self.cache.code_image[offset:offset + 4]
                ).hexdigest()
                if 0 <= offset + 4 <= len(self.cache.code_image)
                else None,
            },
        )

    def _binding_for_guest_id(self, guest_id: int, fallback: int) -> int:
        matches = [
            key.bindings_index
            for key in self.dispatcher.fragment_keys
            if key.guest_id == guest_id
        ]
        return fallback if fallback in matches or not matches else min(matches)

    def _next_key(self, guest_id: int, binding: int) -> MprojDispatchKey:
        try:
            return MprojDispatchKey.from_guest_id(guest_id & 0xFFFF_FFFF, binding)
        except MprojCacheError as error:
            raise MprojCacheError(
                "MPROJ_EMULATOR_EXIT: guest target is not a valid dispatch key"
            ) from error

    def _validate_entry(
        self, target: MprojDispatchTarget, state: MprojConcreteState
    ) -> None:
        if target.key != state.boundary.key:
            raise MprojCacheError("MPROJ_EMULATOR_ENTRY: target and state disagree")
        if target.execution_kind is MprojExecutionKind.EMULATOR:
            if target != self.source_fallback_target(target.key):
                raise MprojCacheError(
                    "MPROJ_EMULATOR_ENTRY: source fallback identity is stale"
                )
            return
        registered = self.dispatcher.require(state.boundary.key)
        if target != registered:
            raise MprojCacheError("MPROJ_EMULATOR_ENTRY: target is not registered")

    def _make_run(
        self,
        *,
        architecture: str,
        target: MprojDispatchTarget,
        initial: MprojConcreteState,
        final: MprojConcreteState,
        trace: list[int],
        branches: list[dict[str, Any]],
        event: dict[str, Any],
        before: tuple[dict[str, Any], ...],
        after: tuple[dict[str, Any], ...],
        next_key: MprojDispatchKey,
    ) -> MprojEmulatorRun:
        body = {
            "schema_version": MPROJ_EMULATOR_SCHEMA_VERSION,
            "architecture": architecture,
            "target_validation_id": target.validation_id,
            "backend_id": self.backend_id,
            "initial_concrete_state_id": initial.concrete_state_id,
            "initial_boundary_state_id": initial.boundary.state_id,
            "executed": bool(trace),
            "instruction_count": len(trace),
            "exit_reason": event["reason"].value,
            "next_key": next_key.as_record(),
            "final_concrete_state_id": final.concrete_state_id,
            "trace_sha256": stable_digest(trace),
            "branch_trace": branches,
            "fault": event.get("fault"),
            "typed_exit": event["typed_exit"],
            "writable_region_digests_before": before,
            "writable_region_digests_after": after,
        }
        return MprojEmulatorRun(
            architecture=architecture,
            target_validation_id=target.validation_id,
            backend_id=self.backend_id,
            initial_concrete_state_id=initial.concrete_state_id,
            initial_boundary_state_id=initial.boundary.state_id,
            executed=bool(trace),
            instruction_count=len(trace),
            exit_reason=event["reason"],
            next_key=next_key,
            final_state=final,
            trace=tuple(trace),
            branch_trace=tuple(branches),
            fault=event.get("fault"),
            typed_exit=event["typed_exit"],
            writable_region_digests_before=before,
            writable_region_digests_after=after,
            run_id=stable_digest(body),
        )


def guest_fpscr_to_aarch64(fpscr: int) -> tuple[int, int]:
    """Split shared ARM FPSCR control/status bits into AArch64 registers."""

    control_mask = (0b11 << 22) | (0b111 << 24) | (0xFF << 8)
    status_mask = 0x0800_009F
    return fpscr & control_mask, fpscr & status_mask


def aarch64_to_guest_fpscr(
    *, fpcr: int, fpsr: int, nzcv: int, original: int
) -> int:
    control_mask = (0b11 << 22) | (0b111 << 24) | (0xFF << 8)
    status_mask = 0x0800_009F
    nzcv_mask = 0xF000_0000
    shared_mask = control_mask | status_mask | nzcv_mask
    return (
        (original & ~shared_mask)
        | (fpcr & control_mask)
        | (fpsr & status_mask)
        | (nzcv & nzcv_mask)
    ) & 0xFFFF_FFFF


def unicorn_backend_manifest() -> dict[str, Any]:
    try:
        import unicorn
    except ImportError as error:  # pragma: no cover - project dependency
        raise MprojCacheError("MPROJ_EMULATOR_BACKEND: unicorn is required") from error

    library = _find_unicorn_library()
    body = {
        "schema_version": MPROJ_EMULATOR_SCHEMA_VERSION,
        "backend": "unicorn",
        "backend_version": MPROJ_EMULATOR_BACKEND_VERSION,
        "python_package_version": unicorn.__version__,
        "api_version": list(unicorn.uc_version()),
        "shared_library": {
            "path": str(library),
            "sha256": sha256_file(library),
            "bytes": library.stat().st_size,
        },
    }
    return {**body, "backend_id": stable_digest(body)}


def _find_unicorn_library() -> Path:
    try:
        completed = subprocess.run(
            ["ldconfig", "-p"],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
    except (OSError, subprocess.CalledProcessError) as error:
        raise MprojCacheError(
            "MPROJ_EMULATOR_BACKEND: ldconfig could not resolve libunicorn"
        ) from error
    candidates: list[Path] = []
    for line in completed.stdout.splitlines():
        if not re.search(r"\blibunicorn\.so(?:\.2)?\b", line):
            continue
        _, separator, value = line.partition("=>")
        if separator:
            candidates.append(Path(value.strip()))
    for path in candidates:
        if path.is_file():
            return path.resolve()
    raise MprojCacheError(
        "MPROJ_EMULATOR_BACKEND: actual libunicorn shared library was not found"
    )


def _load_elf_regions(source: Path, mapping_base: int) -> tuple[_ElfImageRegion, ...]:
    try:
        from elftools.elf.elffile import ELFFile
    except ImportError as error:  # pragma: no cover - project dependency
        raise MprojCacheError("MPROJ_EMULATOR_ELF: pyelftools is required") from error

    result: list[_ElfImageRegion] = []
    with source.open("rb") as handle:
        elf = ELFFile(handle)
        if elf.elfclass != 32 or elf.header["e_machine"] != "EM_ARM":
            raise MprojCacheError("MPROJ_EMULATOR_ELF: expected ELF32 ARM")
        bias = mapping_base if elf.header["e_type"] == "ET_DYN" else 0
        loads = [
            segment for segment in elf.iter_segments() if segment["p_type"] == "PT_LOAD"
        ]
        for index, segment in enumerate(loads):
            flags = int(segment["p_flags"])
            result.append(
                _ElfImageRegion(
                    name=f"elf_pt_load_{index}",
                    start=bias + int(segment["p_vaddr"]),
                    data=segment.data(),
                    memory_size=int(segment["p_memsz"]),
                    permissions=(
                        ("r" if flags & 4 else "")
                        + ("w" if flags & 2 else "")
                        + ("x" if flags & 1 else "")
                    ),
                )
            )
        if not loads:
            for index, section in enumerate(elf.iter_sections()):
                flags = int(section["sh_flags"])
                if not flags & 0x2 or not int(section["sh_size"]):
                    continue
                result.append(
                    _ElfImageRegion(
                        name=f"elf_section_{index}_{section.name}",
                        start=bias + int(section["sh_addr"]),
                        data=section.data(),
                        memory_size=int(section["sh_size"]),
                        permissions=(
                            "r"
                            + ("w" if flags & 0x1 else "")
                            + ("x" if flags & 0x4 else "")
                        ),
                    )
                )
    if not result:
        raise MprojCacheError("MPROJ_EMULATOR_ELF: source has no loadable image")
    return tuple(result)


def _add_page_region(
    page_images: dict[int, bytearray],
    page_permissions: dict[int, int],
    *,
    start: int,
    data: bytes,
    memory_size: int,
    permissions: str,
) -> None:
    import unicorn

    if memory_size < len(data) or memory_size <= 0:
        raise MprojCacheError("MPROJ_EMULATOR_MEMORY: invalid mapped extent")
    protection = (
        (unicorn.UC_PROT_READ if "r" in permissions else 0)
        | (unicorn.UC_PROT_WRITE if "w" in permissions else 0)
        | (unicorn.UC_PROT_EXEC if "x" in permissions else 0)
    )
    first = start & -PAGE_SIZE
    limit = _align(start + memory_size, PAGE_SIZE)
    for page in range(first, limit, PAGE_SIZE):
        page_images.setdefault(page, bytearray(PAGE_SIZE))
        page_permissions[page] = page_permissions.get(page, 0) | protection
    position = 0
    while position < len(data):
        address = start + position
        page = address & -PAGE_SIZE
        offset = address - page
        count = min(PAGE_SIZE - offset, len(data) - position)
        page_images[page][offset:offset + count] = data[position:position + count]
        position += count


def _tracked_digests(
    engine: Any, tracked: tuple[dict[str, Any], ...]
) -> tuple[dict[str, Any], ...]:
    result = []
    for region in tracked:
        data = bytes(engine.mem_read(int(region["start"]), int(region["size"])))
        result.append({**region, "sha256": hashlib.sha256(data).hexdigest()})
    return tuple(result)


def _requires_private_runtime_context(instruction: Any) -> bool:
    try:
        import capstone

        reads, _ = instruction.regs_access()
        names = {instruction.reg_name(value) for value in reads}
        if names & {"x20", "w20", "x26", "w26", "x27", "w27"}:
            return True
        for operand in instruction.operands:
            if operand.type == capstone.CS_OP_MEM and instruction.reg_name(
                operand.mem.base
            ) in {"x20", "x26", "x27"}:
                return True
    except (AttributeError, capstone.CsError):
        return True
    return False


def _is_conditional_direct_jump(instruction: Any) -> bool:
    """Match the static closure's generic conditional-jump definition."""

    try:
        import capstone

        groups = {
            instruction.group_name(group)
            for group in instruction.groups
            if instruction.group_name(group)
        }
        has_immediate = any(
            operand.type == capstone.CS_OP_IMM
            for operand in instruction.operands
        )
    except (AttributeError, capstone.CsError):
        return False
    return (
        has_immediate
        and "jump" in groups
        and "call" not in groups
        and instruction.mnemonic.lower() != "b"
    )


def _align(value: int, alignment: int) -> int:
    return (value + alignment - 1) & -alignment


def _sha256(name: str, value: str) -> None:
    if len(value) != 64:
        raise MprojCacheError(f"MPROJ_EMULATOR_IDENTITY: invalid {name} SHA-256")
    try:
        int(value, 16)
    except ValueError as error:
        raise MprojCacheError(
            f"MPROJ_EMULATOR_IDENTITY: invalid {name} SHA-256"
        ) from error

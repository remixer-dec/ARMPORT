"""Hash-bound ARM32 and cached-AArch64 Unicorn boundary runners."""

from __future__ import annotations

import hashlib
import re
import subprocess
from collections.abc import Mapping
from dataclasses import dataclass, replace
from pathlib import Path
from typing import TYPE_CHECKING, Any

from .io import sha256_file, stable_digest
from .mproj_bindings import (
    MprojDecodedBindingProfile,
    decode_all_mproj_binding_profiles,
)
from .mproj_boundary_projection import (
    MprojBoundaryProjection,
    boundary_projection_manifest,
    build_mproj_boundary_projection,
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
from .mproj_fault_scenarios import MprojFaultScenario
from .mproj_runtime_state import (
    MPROJ_RUNTIME_STATE_SCHEMA_VERSION,
    MprojBoundaryState,
    MprojExitReason,
    MprojFaultRestartState,
    MprojGuestStack,
    MprojMemoryRegionState,
    MprojRasEntry,
    MprojTypedBoundary,
)
from .mproj_verification_ir import (
    mproj_cache_path_outcome,
    mproj_source_path_outcome,
)

if TYPE_CHECKING:
    from .mproj_block_anchors import MprojBlockAnchor
    from .mproj_exit_automaton import MprojPairedExitAutomaton, MprojPairedExitResult

MPROJ_EMULATOR_SCHEMA_VERSION = 1
# This identifies the execution core, not optional semantic repair families.
# Repair plans are hash-bound to each run and to the execution-cache key.  Keeping
# the identities separate lets an NZCV-only repair change invalidate NZCV users
# without needlessly invalidating units which never install that sidecar.
MPROJ_EMULATOR_BACKEND_VERSION = (
    "unicorn-boundary-core-v6-fault-predicate-literal"
)
MPROJ_RAS_CONTRACT_VERSION = "native-ras-16-byte-upward-v1"
PAGE_SIZE = 0x1000
GUEST_DATA_BASE = 0x3000_0000
GUEST_STACK_BASE = 0x3FF0_0000
GUEST_REGION_SIZE = 0x1_0000
CACHE_BASE = 0x0000_0100_0000_0000
NATIVE_STACK_BASE = 0x0000_0200_0000_0000
NATIVE_CONTEXT_BASE = 0x0000_0200_0010_0000
NATIVE_RAS_BASE = 0x0000_0200_0020_0000
NATIVE_RETURN_SENTINEL = 0x0000_0200_0030_0000
NATIVE_REPAIR_BASE = 0x0000_0200_0040_0000
NATIVE_REPAIR_POSTLUDE = NATIVE_REPAIR_BASE + 0x1000
NATIVE_REPAIR_DONE = NATIVE_REPAIR_BASE + 0x2000
NATIVE_REPAIR_STATE_BASE = 0x0000_0200_0050_0000
NATIVE_REGION_SIZE = 0x1_0000
NATIVE_RAS_ENTRY_SIZE = 16
NATIVE_RAS_MAX_ENTRIES = 2
NATIVE_RAS_LIMIT = NATIVE_RAS_BASE + NATIVE_RAS_ENTRY_SIZE * NATIVE_RAS_MAX_ENTRIES
_ZERO_NATIVE_REGION = bytes(NATIVE_REGION_SIZE)
_NATIVE_CONTEXT_IMAGE = bytes(
    (position * 37 + 11) & 0xFF for position in range(NATIVE_REGION_SIZE)
)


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
class MprojConcreteMemoryPatch:
    """Sparse replayable initialization over an ELF-backed writable region."""

    name: str
    address: int
    data: bytes

    def __post_init__(self) -> None:
        if not self.name or not self.data:
            raise MprojCacheError("MPROJ_EMULATOR_MEMORY_PATCH: named data is required")
        if self.address < 0 or self.address + len(self.data) > 0x1_0000_0000:
            raise MprojCacheError("MPROJ_EMULATOR_MEMORY_PATCH: patch is outside ARM32")

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.data).hexdigest()

    def as_record(self, *, include_data: bool = False) -> dict[str, Any]:
        value = {
            "name": self.name,
            "address": f"0x{self.address:x}",
            "size": len(self.data),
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
    elf_memory_patches: tuple[MprojConcreteMemoryPatch, ...] = ()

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
        patches = sorted(self.elf_memory_patches, key=lambda item: item.address)
        for left, right in zip(patches, patches[1:]):
            if left.address + len(left.data) > right.address:
                raise MprojCacheError("MPROJ_EMULATOR_MEMORY_PATCH: patches overlap")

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
            "elf_memory_patches": [
                item.as_record(include_data=include_data)
                for item in self.elf_memory_patches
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
    boundary_projection: MprojBoundaryProjection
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
            "boundary_projection": self.boundary_projection.as_record(),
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
        self._elf_writable_digests = {
            region.name: hashlib.sha256(
                region.data + bytes(region.memory_size - len(region.data))
            ).hexdigest()
            for region in self.elf_regions
            if "w" in region.permissions
        }
        self._elf_overlay_digests: dict[
            tuple[str, tuple[tuple[int, bytes], ...]], str
        ] = {}
        self._elf_memory_patch_templates: dict[
            str, tuple[MprojConcreteMemoryPatch, ...]
        ] = {}
        self.backend = unicorn_backend_manifest()
        self.backend_id = str(self.backend["backend_id"])
        self.projection_manifest = boundary_projection_manifest()
        self.projection_manifest_id = str(self.projection_manifest["manifest_id"])
        self._targets_by_offset: dict[int, list[MprojDispatchTarget]] = {}
        for key in self.dispatcher.fragment_keys:
            target = self.dispatcher.require(key)
            self._targets_by_offset.setdefault(target.code_offset, []).append(target)
        self._futures_by_offset: dict[int, list[tuple[int, MprojDispatchKey]]] = {}
        self._metadata_events_by_owner: dict[
            int, tuple[MprojDecodedMetadataEvent, ...]
        ] = {}
        self._arm_engines: dict[
            MprojIsaState,
            tuple[Any, tuple[dict[str, Any], ...], tuple[tuple[Any, ...], ...]],
        ] = {}
        self._arm_dirty_regions: dict[MprojIsaState, set[str]] = {}
        self._arm_overlay_regions: dict[MprojIsaState, set[str]] = {}
        self._cache_engine: tuple[
            Any, tuple[dict[str, Any], ...], tuple[tuple[Any, ...], ...]
        ] | None = None
        self._cache_dirty_regions: set[str] = set()
        self._cache_overlay_regions: set[str] = set()
        self._cache_decoded: dict[
            int, tuple[Any, dict[int, Any], frozenset[int]]
        ] = {}
        self._entry_pc_anchors: dict[int, int] = {}
        for index, future in enumerate(cache.futures):
            key = MprojDispatchKey.from_guest_id(
                future.guest_id, future.bindings_index
            )
            self._futures_by_offset.setdefault(
                future.code_offset_instructions * 4, []
            ).append((index, key))
        self.ras_manifest = self._build_ras_manifest()
        self.ras_manifest_id = str(self.ras_manifest["manifest_id"])

    def manifest(self) -> dict[str, Any]:
        body = {
            "schema_version": MPROJ_EMULATOR_SCHEMA_VERSION,
            "backend_version": MPROJ_EMULATOR_BACKEND_VERSION,
            "backend_id": self.backend_id,
            "cache_sha256": self.cache.sha256,
            "source_sha256": self.source_sha256,
            "runtime_sha256": self.runtime_sha256,
            "boundary_projection_manifest_id": self.projection_manifest_id,
            "ras_manifest_id": self.ras_manifest_id,
            "fixed_addresses": {
                "cache": f"0x{CACHE_BASE:x}",
                "native_stack": f"0x{NATIVE_STACK_BASE:x}",
                "native_context": f"0x{NATIVE_CONTEXT_BASE:x}",
                "native_ras": f"0x{NATIVE_RAS_BASE:x}",
                "native_return_sentinel": f"0x{NATIVE_RETURN_SENTINEL:x}",
                "native_repair_sidecar": f"0x{NATIVE_REPAIR_BASE:x}",
                "native_repair_state": f"0x{NATIVE_REPAIR_STATE_BASE:x}",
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
                "declared_helper_typed_stop": True,
                "dirty_vector_capture": True,
                "nzcv_and_fpscr_round_trip": True,
                "path_aware_flag_projection": True,
                "live_vector_projection": True,
                "fault_restart_metadata_replay": True,
                "bounded_runtime_ras_materialization": True,
                "metadata_bound_internal_unit_entry_materialization": True,
                "executable_hash_bound_nzcv_sidecars": True,
                "cache_derived_semantic_fault_address": True,
                "unit_derived_bounded_stack_state": True,
                "typed_exclusive_monitor_success_failure": True,
                "atomic_read_modify_write_projection": True,
                "fault_clears_exclusive_monitor": True,
                "edge_aware_same_key_exit_selection": True,
                "typed_fault_restart_projection": True,
                "predicated_memory_taken_suppressed_tracing": True,
                "source_cache_fault_address_precheck": True,
                "signal_frame_materialization": False,
            },
        }
        return {**body, "manifest_id": stable_digest(body)}

    def make_ras_entry(
        self,
        target: MprojDispatchTarget,
        *,
        target_code_offset: int | None = None,
    ) -> MprojRasEntry:
        """Create one cache/runtime-bound exact native RAS entry identity."""

        if target.execution_kind is not MprojExecutionKind.CACHED_FRAGMENT:
            raise MprojCacheError("MPROJ_RAS_TARGET: cached target required")
        code_offset = (
            target.code_offset
            if target_code_offset is None
            else int(target_code_offset)
        )
        if code_offset < 0 or code_offset % 4:
            raise MprojCacheError("MPROJ_RAS_TARGET: target offset is invalid")
        code = self.cache.code_image[code_offset:code_offset + 4]
        if len(code) != 4:
            raise MprojCacheError("MPROJ_RAS_TARGET: target instruction is truncated")
        code_sha256 = hashlib.sha256(code).hexdigest()
        body = {
            "ras_contract_version": MPROJ_RAS_CONTRACT_VERSION,
            "cache_sha256": self.cache.sha256,
            "source_sha256": self.source_sha256,
            "runtime_sha256": self.runtime_sha256,
            "key": target.key.as_record(),
            "target_code_offset": code_offset,
            "target_code_sha256": code_sha256,
        }
        return MprojRasEntry(
            guest_pc=target.key.guest_pc,
            isa_state=target.key.isa_state,
            bindings_index=target.key.bindings_index,
            target_code_offset=code_offset,
            target_code_sha256=code_sha256,
            target_validation_id=stable_digest(body),
        )

    def materialize_ras_state(
        self, state: MprojConcreteState, *, depth: int
    ) -> MprojConcreteState:
        """Add a deterministic valid 0/1/2-entry RAS to a generated state."""

        if not 0 <= depth <= NATIVE_RAS_MAX_ENTRIES:
            raise MprojCacheError("MPROJ_RAS_DEPTH: depth is outside bounded contract")
        if depth == 0:
            return replace(state, boundary=replace(state.boundary, ras=()))
        targets = [
            self.dispatcher.require(key)
            for key in sorted(
                self.dispatcher.fragment_keys,
                key=lambda item: (item.guest_pc, item.isa_state.value, item.bindings_index),
            )
        ]
        if not targets:
            raise MprojCacheError("MPROJ_RAS_TARGET: dispatcher has no cached targets")
        entries = tuple(
            self.make_ras_entry(targets[index % len(targets)])
            for index in range(depth)
        )
        registers = list(state.boundary.gpr_r0_r14)
        registers[14] = entries[-1].guest_pc | int(
            entries[-1].isa_state is MprojIsaState.THUMB
        )
        return replace(
            state,
            boundary=replace(
                state.boundary,
                gpr_r0_r14=tuple(registers),
                ras=entries,
            ),
        )

    def materialize_writable_elf_state(
        self, state: MprojConcreteState, *, pattern: str
    ) -> MprojConcreteState:
        """Apply one source-derived sparse writable-global initialization.

        The pointer-root pattern finds aligned file-backed words that point to
        zero-fill storage in a writable PT_LOAD and initializes those roots to
        the bounded guest-data object.  This models loader/application-owned
        globals without guessing record indices or mutating executable bytes.
        """

        if pattern == "original":
            return state
        if pattern != "bss_pointer_roots_to_guest_data":
            raise MprojCacheError("MPROJ_EMULATOR_MEMORY_PATCH: unknown pattern")
        cached = self._elf_memory_patch_templates.get(pattern)
        if cached is not None:
            return replace(state, elf_memory_patches=cached)
        zero_fill_ranges = tuple(
            (region.start + len(region.data), region.start + region.memory_size)
            for region in self.elf_regions
            if "w" in region.permissions and region.memory_size > len(region.data)
        )
        roots: set[int] = set()
        bias = int(self.cache.source_mapping_base)
        for region in self.elf_regions:
            first = (-region.start) % 4
            for offset in range(first, len(region.data) - 3, 4):
                raw = int.from_bytes(region.data[offset:offset + 4], "little")
                for candidate in (raw, raw + bias) if bias else (raw,):
                    if candidate % 4:
                        continue
                    if any(lower <= candidate <= upper - 4 for lower, upper in zero_fill_ranges):
                        roots.add(candidate)
                        break
        patches = tuple(
            MprojConcreteMemoryPatch(
                name=f"elf_bss_pointer_root_{address:08x}",
                address=address,
                data=GUEST_DATA_BASE.to_bytes(4, "little"),
            )
            for address in sorted(roots)
        )
        if not patches:
            raise MprojCacheError(
                "MPROJ_EMULATOR_MEMORY_PATCH: source has no BSS pointer roots"
            )
        self._elf_memory_patch_templates[pattern] = patches
        result = replace(state, elf_memory_patches=patches)
        self._validate_elf_memory_patches(result)
        return result

    def _build_ras_manifest(self) -> dict[str, Any]:
        opcodes = {
            "push": bytes.fromhex("ae7b81a8"),
            "pop_compare_x16": bytes.fromhex("b07bffa9"),
            "pop_resolver_x17": bytes.fromhex("b17bffa9"),
            "restore_after_miss": bytes.fromhex("bd430091"),
        }
        evidence = []
        for name, opcode in opcodes.items():
            offsets = [
                offset
                for offset in range(0, len(self.cache.code_image) - 3, 4)
                if self.cache.code_image[offset:offset + 4] == opcode
            ]
            evidence.append(
                {
                    "operation": name,
                    "instruction_bytes": opcode.hex(),
                    "cache_offsets": offsets,
                    "cache_offsets_digest": stable_digest(offsets),
                }
            )
        body = {
            "schema_version": MPROJ_EMULATOR_SCHEMA_VERSION,
            "contract_version": MPROJ_RAS_CONTRACT_VERSION,
            "cache_sha256": self.cache.sha256,
            "runtime_sha256": self.runtime_sha256,
            "entry_layout": ["uint64_guest_dispatch_key", "uint64_native_target"],
            "entry_size": NATIVE_RAS_ENTRY_SIZE,
            "pointer_register": "x29",
            "pointer_direction": "postincrement_push_predecrement_pop",
            "maximum_entries": NATIVE_RAS_MAX_ENTRIES,
            "empty_pointer": f"0x{NATIVE_RAS_BASE:x}",
            "limit_pointer": f"0x{NATIVE_RAS_LIMIT:x}",
            "underflow": "unmapped_below_base_fail_closed",
            "overflow": "pre_access_bounds_check_fail_closed",
            "private_bytes_compared": False,
            "architectural_consequences_compared": [
                "guest_dispatch_key",
                "guest_lr",
                "next_key",
                "guest_architectural_state",
            ],
            "translated_use_chain_evidence": evidence,
            "record_specific_exceptions": False,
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
        boundary_projection: MprojBoundaryProjection | None = None,
        fault_scenario: MprojFaultScenario | None = None,
        exclusive_monitor_outcome: str = "natural",
        typed_boundary: dict[str, Any] | None = None,
        paired_exit_automaton: "MprojPairedExitAutomaton | None" = None,
        entry_anchor: "MprojBlockAnchor | None" = None,
        instruction_limit: int = 10_000,
    ) -> MprojEmulatorRun:
        import capstone
        import unicorn
        from unicorn import arm_const

        self._validate_entry(target, state, entry_anchor=entry_anchor)
        if exclusive_monitor_outcome not in {"natural", "success", "failure"}:
            raise MprojCacheError("MPROJ_EMULATOR_EXCLUSIVE: invalid outcome")
        if fault_scenario is not None:
            fault_scenario.validate_identity()
        if instruction_limit <= 0:
            raise MprojCacheError("MPROJ_EMULATOR_LIMIT: limit must be positive")
        if paired_exit_automaton is not None:
            if paired_exit_automaton.unit.cache_sha256 != self.cache.sha256 or (
                paired_exit_automaton.unit.source_sha256 != self.source_sha256
                or paired_exit_automaton.unit.runtime_sha256 != self.runtime_sha256
                or paired_exit_automaton.unit.owner_fragment_index
                != target.fragment_index
            ):
                raise MprojCacheError(
                    "MPROJ_EXIT_AUTOMATON: source runner identity is stale"
                )
            self._validate_unit_entry_anchor(
                paired_exit_automaton=paired_exit_automaton,
                entry_anchor=entry_anchor,
            )
            if stop_guest_pcs or typed_boundary is not None:
                raise MprojCacheError(
                    "MPROJ_EXIT_AUTOMATON: legacy source projection cannot be combined"
                )
            stop_guest_pcs = paired_exit_automaton.source_stop_guest_pcs
        validated_typed_boundary = (
            self._typed_boundary_from_record(typed_boundary)
            if typed_boundary is not None
            else None
        )
        mode = (
            unicorn.UC_MODE_THUMB
            if state.boundary.key.isa_state is MprojIsaState.THUMB
            else unicorn.UC_MODE_ARM
        ) | unicorn.UC_MODE_LITTLE_ENDIAN
        layout = _concrete_memory_layout(state)
        cached_engine = self._arm_engines.get(state.boundary.key.isa_state)
        if cached_engine is None:
            engine = unicorn.Uc(unicorn.UC_ARCH_ARM, mode)
            tracked = self._map_shared_memory(engine, state)
            self._arm_engines[state.boundary.key.isa_state] = (
                engine,
                tracked,
                layout,
            )
        else:
            engine, tracked, cached_layout = cached_engine
            if cached_layout != layout:
                raise MprojCacheError(
                    "MPROJ_EMULATOR_MEMORY: reusable ARM layout differs"
                )
            self._restore_shared_memory(
                engine,
                state,
                dirty=self._arm_dirty_regions.get(
                    state.boundary.key.isa_state, set()
                ),
                prior_overlays=self._arm_overlay_regions.get(
                    state.boundary.key.isa_state, set()
                ),
            )
        self._arm_overlay_regions[state.boundary.key.isa_state] = (
            self._elf_patch_region_names(state)
        )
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

        entry_profile = (
            entry_anchor.decoded_binding_profile()
            if entry_anchor is not None
            else self.profiles[state.boundary.key.bindings_index]
        )

        trace: list[int] = []
        branches: list[dict[str, Any]] = []
        observed_predicated_memory: set[str] = set()
        event: dict[str, Any] = {}
        start_pc = state.boundary.key.guest_pc
        previous: list[tuple[int, int]] = []
        pending_source_branch: list[dict[str, Any]] = []
        source_path_tracking = bool(
            paired_exit_automaton is not None
            and paired_exit_automaton.unit.required_path_outcome_ids
        )
        source_instruction_pcs = (
            frozenset(
                item.guest_pc
                for item in paired_exit_automaton.unit.source_instructions
            )
            if source_path_tracking
            else frozenset()
        )
        source_decoder = capstone.Cs(
            capstone.CS_ARCH_ARM,
            (
                capstone.CS_MODE_THUMB
                if state.boundary.key.isa_state is MprojIsaState.THUMB
                else capstone.CS_MODE_ARM
            )
            | capstone.CS_MODE_LITTLE_ENDIAN,
        )
        source_decoder.detail = True
        protected_pages: set[int] = set()
        semantic_fault_address: int | None = None

        def resolve_pending_source_branch(target_guest_pc: int) -> None:
            if not pending_source_branch:
                return
            branch = pending_source_branch.pop()
            outcome = (
                "fallthrough"
                if target_guest_pc == branch["fallthrough_guest_pc"]
                else "taken"
            )
            branches.append(
                mproj_source_path_outcome(
                    instruction_guest_pc=branch["instruction_guest_pc"],
                    outcome=outcome,
                    target_guest_pc=target_guest_pc,
                    target_scope=(
                        "local"
                        if target_guest_pc in source_instruction_pcs
                        else "boundary"
                    ),
                )
            )

        def code_hook(uc: Any, address: int, size: int, _: Any) -> None:
            nonlocal semantic_fault_address
            canonical = address & ~1
            if paired_exit_automaton is not None:
                for access_descriptor in paired_exit_automaton.unit.memory_accesses:
                    if (
                        str(access_descriptor.get("source_condition", "al")) != "al"
                        and int(str(access_descriptor["source_guest_pc"]), 0) == canonical
                    ):
                        effect_id = str(access_descriptor["source_effect_id"])
                        if effect_id not in observed_predicated_memory:
                            cpsr = int(uc.reg_read(arm_const.UC_ARM_REG_CPSR))
                            condition = str(access_descriptor["source_condition"])
                            from .mproj_memory_events import arm_condition_holds

                            branches.append(
                                _predicated_memory_trace_record(
                                    access_descriptor,
                                    taken=arm_condition_holds(
                                        condition, (cpsr >> 28) & 0xF
                                    ),
                                    architecture="arm32_source",
                                )
                            )
                            observed_predicated_memory.add(effect_id)
            resolve_pending_source_branch(canonical)
            # A cache fragment may perform only a binding transition and hand
            # control back at the same architectural guest PC.  In that case
            # the source-side comparison boundary is before the first guest
            # instruction, so requiring a non-empty trace would incorrectly
            # execute beyond the matched boundary.
            if canonical in stop_guest_pcs and (
                not (
                    paired_exit_automaton is not None
                    and paired_exit_automaton.unit.pairing_proof.get(
                        "loop_backedge"
                    )
                )
                or trace
            ):
                independent_token = (
                    paired_exit_automaton.source_token_at(
                        guest_pc=canonical,
                        isa_state=(
                            MprojIsaState.THUMB
                            if uc.reg_read(arm_const.UC_ARM_REG_CPSR) & (1 << 5)
                            else MprojIsaState.ARM
                        ),
                        observed_edge_id=next(
                            (
                                str(item["outcome_id"])
                                for item in reversed(branches)
                                if item.get("outcome_id") is not None
                            ),
                            None,
                        ),
                    )
                    if paired_exit_automaton is not None
                    else None
                )
                if (
                    validated_typed_boundary is not None
                    and validated_typed_boundary.key.guest_pc != canonical
                ):
                    raise MprojCacheError(
                        "MPROJ_TYPED_BOUNDARY: source stop PC disagrees"
                    )
                typed_reason = (
                    _exit_reason_for_cutpoint(independent_token.kind)
                    if independent_token is not None
                    else MprojExitReason.FUTURE
                    if validated_typed_boundary is not None
                    and validated_typed_boundary.exit_kind
                    == "validated_future_entry"
                    else MprojExitReason.RUNTIME_HELPER
                    if validated_typed_boundary is not None
                    else MprojExitReason.FRAGMENT_EXIT
                )
                event.update(
                    reason=typed_reason,
                    guest_id=(
                        independent_token.key.guest_id
                        if independent_token is not None
                        else canonical
                        | int(bool(uc.reg_read(arm_const.UC_ARM_REG_CPSR) & (1 << 5)))
                    ),
                    target_binding=(
                        independent_token.key.bindings_index
                        if independent_token is not None
                        else None
                    ),
                    typed_exit=(
                        {
                            "kind": _typed_kind_for_cutpoint(independent_token.kind),
                            "exit_kind": _typed_kind_for_cutpoint(
                                independent_token.kind
                            ),
                            "edge_id": independent_token.edge_id,
                            "paired_exit_automaton_id": (
                                paired_exit_automaton.automaton_id
                            ),
                            "paired_exit_token_id": independent_token.token_id,
                        }
                        if independent_token is not None
                        else
                        validated_typed_boundary.as_record()
                        if validated_typed_boundary is not None
                        else {
                            "kind": "matched_guest_boundary",
                            "guest_pc": f"0x{canonical:x}",
                        }
                    ),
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
            if fault_scenario is not None and canonical == (fault_scenario.guest_pc & ~1):
                fault_address = (
                    _unit_source_fault_address(
                        state,
                        paired_exit_automaton.unit,
                        fault_scenario.fault_id,
                    )
                    if paired_exit_automaton is not None
                    else _arm_memory_effective_address(uc, canonical, size)
                )
                if paired_exit_automaton is not None:
                    descriptor = next(
                        item
                        for item in paired_exit_automaton.unit.memory_accesses
                        if str(item.get("fault_id")) == fault_scenario.fault_id
                    )
                    decoded_address = _arm_memory_effective_address(
                        uc, canonical, size
                    ) + int(descriptor.get("source_event_subordinal", 0)) * int(
                        descriptor.get("access_size", 0)
                    )
                    decoded_address &= 0xFFFF_FFFF
                    if decoded_address != fault_address:
                        raise MprojCacheError(
                            "MPROJ_FAULT_SCENARIO_ADDRESS: source effective address differs from paired semantic access"
                        )
                page = fault_address & -PAGE_SIZE
                semantic_fault_address = fault_address
                uc.mem_protect(
                    page,
                    PAGE_SIZE,
                    self._fault_page_permissions(state, page, fault_scenario),
                )
                protected_pages.add(page)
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
            if (
                exclusive_monitor_outcome == "failure"
                and paired_exit_automaton is not None
            ):
                access = next(
                    (
                        item
                        for item in paired_exit_automaton.unit.memory_accesses
                        if item.get("semantic_kind") == "exclusive-write"
                        and int(str(item.get("source_guest_pc")), 0) == canonical
                    ),
                    None,
                )
                status = (
                    str(access.get("source_status_result_register") or "").lower()
                    if access is not None
                    else ""
                )
                if status.startswith("r") and status[1:].isdigit():
                    register = getattr(arm_const, f"UC_ARM_REG_R{int(status[1:])}")
                    uc.reg_write(register, 1)
                    uc.reg_write(arm_const.UC_ARM_REG_PC, canonical + size)
            if source_path_tracking:
                decoded = next(
                    source_decoder.disasm(
                        bytes(uc.mem_read(canonical, size)), canonical
                    ),
                    None,
                )
                if decoded is not None and _is_conditional_direct_jump(decoded):
                    pending_source_branch.append(
                        {
                            "instruction_guest_pc": canonical,
                            "fallthrough_guest_pc": canonical + size,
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
            lr = int(uc.reg_read(arm_const.UC_ARM_REG_LR)) & 0xFFFF_FFFF
            cpsr = int(uc.reg_read(arm_const.UC_ARM_REG_CPSR))
            pc = int(uc.reg_read(arm_const.UC_ARM_REG_PC)) & ~1
            metadata_event = (
                self._fault_event_for_cache_offset(
                    target.fragment_index,
                    fault_scenario.cache_instruction_offset,
                )
                if fault_scenario is not None
                else self._fault_event_for_guest_pc(
                    target.fragment_index,
                    pc | int(bool(cpsr & (1 << 5))),
                )
            )
            if (
                metadata_event is not None
                and metadata_event.guest_pc
                != pc | int(bool(cpsr & (1 << 5)))
            ):
                raise MprojCacheError(
                    "MPROJ_FAULT_SCENARIO_ADDRESS: source restart PC differs"
                )
            if metadata_event is not None:
                event.update(
                    reason=MprojExitReason.FAULT_RESTART,
                    guest_id=metadata_event.guest_pc,
                    fault={
                        "access": int(access),
                        # Compound ARM operations may report the first transfer
                        # address even when a later, independently selected
                        # event crossed into the denied page.  The exact event
                        # address was decoded and checked before protection.
                        "address": f"0x{(semantic_fault_address if semantic_fault_address is not None else address):x}",
                        "size": size,
                        "value": value,
                    },
                    typed_exit={
                        "kind": "decoded_guest_fault_boundary",
                        "edge_id": (
                            fault_scenario.fault_id
                            if fault_scenario is not None
                            else None
                        ),
                        "guest_pc": f"0x{metadata_event.guest_pc:x}",
                        "cache_instruction_offset": (
                            metadata_event.cache_instruction_offset
                        ),
                        **(
                            {"exclusive_monitor_state": "cleared"}
                            if paired_exit_automaton is not None
                            and fault_scenario is not None
                            and _unit_fault_is_atomic(
                                paired_exit_automaton.unit,
                                fault_scenario.fault_id,
                            )
                            else {}
                        ),
                        **(
                            {
                                "fault_projection": _typed_unit_fault_projection(
                                    paired_exit_automaton.unit,
                                    fault_scenario.fault_id,
                                )
                            }
                            if paired_exit_automaton is not None
                            and fault_scenario is not None
                            else {}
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
        dirty_regions: set[str] = set()
        hook_handles = (
            *hook_handles,
            engine.hook_add(
                unicorn.UC_HOOK_MEM_WRITE,
                _tracked_write_hook,
                (tracked, dirty_regions),
            ),
        )
        cleaned_up = False

        def cleanup_run() -> None:
            nonlocal cleaned_up
            if cleaned_up:
                return
            for page in protected_pages:
                engine.mem_protect(
                    page, PAGE_SIZE, self._permissions_for_address(state, page)
                )
            self._arm_dirty_regions[state.boundary.key.isa_state] = dirty_regions
            for handle in hook_handles:
                engine.hook_del(handle)
            cleaned_up = True

        before = self._expected_tracked_digests(state, tracked)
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
        except Exception:
            cleanup_run()
            raise
        if not event:
            cpsr = int(engine.reg_read(arm_const.UC_ARM_REG_CPSR))
            pc = int(engine.reg_read(arm_const.UC_ARM_REG_PC)) & ~1
            event.update(
                reason=MprojExitReason.INSTRUCTION_LIMIT,
                guest_id=pc | int(bool(cpsr & (1 << 5))),
                typed_exit={"kind": "instruction_limit"},
            )
        cleanup_run()
        next_key = self._next_key(
            int(event["guest_id"]),
            (
                int(event["target_binding"])
                if event.get("target_binding") is not None
                else state.boundary.key.bindings_index
                if exit_bindings_index is None
                else exit_bindings_index
            ),
        )
        if paired_exit_automaton is not None:
            token = paired_exit_automaton.capture_source(
                next_key=next_key,
                exit_reason=event["reason"],
                typed_exit=event["typed_exit"],
            )
            recorded_token = event["typed_exit"].get("paired_exit_token_id")
            if recorded_token is not None and token.token_id != recorded_token:
                raise MprojCacheError(
                    "MPROJ_EXIT_AUTOMATON: independently captured source token differs"
                )
            event["typed_exit"] = {
                **event["typed_exit"],
                "paired_exit_automaton_id": paired_exit_automaton.automaton_id,
                "paired_exit_token_id": token.token_id,
            }
        vector_image = b"".join(
            int(engine.reg_read(getattr(arm_const, f"UC_ARM_REG_D{index}"))).to_bytes(
                8, "little"
            )
            for index in range(32)
        )
        exit_profile = self.profiles[next_key.bindings_index]
        if boundary_projection is None:
            boundary_projection = build_mproj_boundary_projection(
                entry_profile=entry_profile,
                exit_profile=exit_profile,
                next_key=next_key,
                canonical_spill_ranges=((0, len(vector_image)),),
                flag_provenance=(),
            )
        elif (
            boundary_projection.next_key != next_key
            or boundary_projection.exit_profile_id != exit_profile.profile_id
        ):
            stale_projection_id = boundary_projection.projection_id
            boundary_projection = build_mproj_boundary_projection(
                entry_profile=entry_profile,
                exit_profile=exit_profile,
                next_key=next_key,
                canonical_spill_ranges=((0, len(vector_image)),),
                flag_provenance=(),
            )
            event["typed_exit"] = {
                **event["typed_exit"],
                "independent_source_projection": True,
                "cache_selected_projection_id": stale_projection_id,
            }
        vector_image = boundary_projection.project_vector_image(
            initial=state.vector_image,
            executed=vector_image,
        )
        final = self._capture_arm_state(
            engine=engine,
            initial=state,
            next_key=next_key,
            vector_image=vector_image,
            register_ids=register_ids,
            fault_restart=event.get("_fault_restart"),
        )
        after = _tracked_digests_after(engine, tracked, before, dirty_regions)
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
            projection=boundary_projection,
        )
        return run

    def run_cache(
        self,
        *,
        target: MprojDispatchTarget,
        state: MprojConcreteState,
        instruction_limit: int = 10_000,
        fault_scenario: MprojFaultScenario | None = None,
        exclusive_monitor_outcome: str = "natural",
        typed_boundary_requirements: tuple[dict[str, Any], ...] = (),
        paired_exit_automaton: "MprojPairedExitAutomaton | None" = None,
        entry_anchor: "MprojBlockAnchor | None" = None,
        _reachability_probe: bool = False,
    ) -> MprojEmulatorRun | bool:
        import capstone
        import unicorn
        from unicorn import arm64_const

        self._validate_entry(target, state, entry_anchor=entry_anchor)
        if exclusive_monitor_outcome not in {"natural", "success", "failure"}:
            raise MprojCacheError("MPROJ_EMULATOR_EXCLUSIVE: invalid outcome")
        if _reachability_probe and fault_scenario is None:
            raise MprojCacheError(
                "MPROJ_FAULT_SCENARIO_PROBE: fault scenario required"
            )
        if fault_scenario is not None:
            fault_scenario.validate_identity()
        if target.fragment_index is None:
            raise MprojCacheError("MPROJ_EMULATOR_TARGET: cached fragment required")
        if instruction_limit <= 0:
            raise MprojCacheError("MPROJ_EMULATOR_LIMIT: limit must be positive")
        if paired_exit_automaton is not None and (
            paired_exit_automaton.unit.cache_sha256 != self.cache.sha256
            or paired_exit_automaton.unit.source_sha256 != self.source_sha256
            or paired_exit_automaton.unit.runtime_sha256 != self.runtime_sha256
            or paired_exit_automaton.unit.owner_fragment_index != target.fragment_index
        ):
            raise MprojCacheError("MPROJ_EXIT_AUTOMATON: cache runner identity is stale")
        if paired_exit_automaton is not None:
            self._validate_unit_entry_anchor(
                paired_exit_automaton=paired_exit_automaton,
                entry_anchor=entry_anchor,
            )
        layout = _concrete_memory_layout(state)
        if self._cache_engine is None:
            engine = unicorn.Uc(
                unicorn.UC_ARCH_ARM64,
                unicorn.UC_MODE_ARM | unicorn.UC_MODE_LITTLE_ENDIAN,
            )
            tracked = self._map_shared_memory(engine, state)
            cache_size = _align(max(self.cache.code_image_size, 1), PAGE_SIZE)
            engine.mem_map(CACHE_BASE, cache_size, unicorn.UC_PROT_ALL)
            engine.mem_write(CACHE_BASE, self.cache.code_image)
            engine.mem_protect(
                CACHE_BASE,
                cache_size,
                unicorn.UC_PROT_READ | unicorn.UC_PROT_EXEC,
            )
            for address in (
                NATIVE_STACK_BASE,
                NATIVE_CONTEXT_BASE,
                NATIVE_RAS_BASE,
                NATIVE_RETURN_SENTINEL,
                NATIVE_REPAIR_BASE,
                NATIVE_REPAIR_STATE_BASE,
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
            engine.mem_write(NATIVE_RETURN_SENTINEL, bytes.fromhex("000020d4"))
            engine.mem_protect(
                NATIVE_RETURN_SENTINEL,
                NATIVE_REGION_SIZE,
                unicorn.UC_PROT_READ | unicorn.UC_PROT_EXEC,
            )
            self._cache_engine = (engine, tracked, layout)
        else:
            engine, tracked, cached_layout = self._cache_engine
            if cached_layout != layout:
                raise MprojCacheError(
                    "MPROJ_EMULATOR_MEMORY: reusable cache layout differs"
                )
            self._restore_shared_memory(
                engine,
                state,
                dirty=self._cache_dirty_regions,
                prior_overlays=self._cache_overlay_regions,
            )
        self._cache_overlay_regions = self._elf_patch_region_names(state)
        native_sp = NATIVE_STACK_BASE + NATIVE_REGION_SIZE // 2
        engine.mem_write(NATIVE_STACK_BASE, _ZERO_NATIVE_REGION)
        native_ras_image, native_ras_pointer = self._native_ras_region_image(
            state.boundary.ras
        )
        engine.mem_write(NATIVE_RAS_BASE, native_ras_image)
        engine.mem_write(native_sp, state.vector_image)
        engine.mem_write(NATIVE_CONTEXT_BASE, _NATIVE_CONTEXT_IMAGE)
        for index in range(31):
            engine.reg_write(getattr(arm64_const, f"UC_ARM64_REG_X{index}"), 0)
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
            (
                entry_anchor.guest_pc_bookkeeping
                if entry_anchor is not None
                else self._entry_pc_bookkeeping(target.fragment_index)
            ),
        )
        engine.reg_write(arm64_const.UC_ARM64_REG_X29, native_ras_pointer)
        engine.reg_write(arm64_const.UC_ARM64_REG_X30, NATIVE_RETURN_SENTINEL)
        engine.reg_write(arm64_const.UC_ARM64_REG_SP, native_sp)
        engine.reg_write(
            arm64_const.UC_ARM64_REG_NZCV, state.boundary.cpsr & 0xF000_0000
        )
        fpcr, fpsr = guest_fpscr_to_aarch64(state.boundary.fpscr)
        engine.reg_write(arm64_const.UC_ARM64_REG_FPCR, fpcr)
        engine.reg_write(arm64_const.UC_ARM64_REG_FPSR, fpsr)
        profile = (
            entry_anchor.decoded_binding_profile()
            if entry_anchor is not None
            else self.profiles[state.boundary.key.bindings_index]
        )
        host_vectors = profile.materialize_vectors(state.vector_image)
        for index, value in enumerate(host_vectors):
            engine.reg_write(getattr(arm64_const, f"UC_ARM64_REG_Q{index}"), value)

        fragment = self.cache.fragments[target.fragment_index]
        start_offset = fragment.code_offset_instructions * 4
        end_offset = start_offset + len(fragment.code)
        if paired_exit_automaton is not None and (
            paired_exit_automaton.unit.cache_start < start_offset
            or paired_exit_automaton.unit.cache_end > end_offset
        ):
            raise MprojCacheError("MPROJ_EXIT_AUTOMATON: unit cache range is invalid")
        nzcv_repair = None
        if paired_exit_automaton is not None:
            from .mproj_semantic_repair import build_mproj_executable_nzcv_repair

            unit = paired_exit_automaton.unit
            relative_start = unit.cache_start - start_offset
            relative_end = unit.cache_end - start_offset
            nzcv_repair = build_mproj_executable_nzcv_repair(
                unit=unit,
                original_cache_bytes=fragment.code[relative_start:relative_end],
                prelude_address=NATIVE_REPAIR_BASE,
                postlude_address=NATIVE_REPAIR_POSTLUDE,
                state_address=NATIVE_REPAIR_STATE_BASE,
                original_entry_address=CACHE_BASE + unit.cache_start,
            )
            if nzcv_repair is not None:
                engine.mem_protect(
                    NATIVE_REPAIR_BASE, NATIVE_REGION_SIZE, unicorn.UC_PROT_ALL
                )
                if nzcv_repair.prelude_bytes:
                    engine.mem_write(NATIVE_REPAIR_BASE, nzcv_repair.prelude_bytes)
                engine.mem_write(
                    NATIVE_REPAIR_POSTLUDE, nzcv_repair.postlude_bytes
                )
                engine.mem_protect(
                    NATIVE_REPAIR_BASE,
                    NATIVE_REGION_SIZE,
                    unicorn.UC_PROT_READ | unicorn.UC_PROT_EXEC,
                )
                engine.mem_write(
                    NATIVE_REPAIR_STATE_BASE,
                    (state.boundary.cpsr & 0xF000_0000).to_bytes(8, "little"),
                )
        prepared = self._cache_decoded.get(target.fragment_index)
        if prepared is None:
            decoder = capstone.Cs(
                capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN
            )
            decoder.detail = True
            decoded = {
                instruction.address: instruction
                for instruction in decoder.disasm(fragment.code, start_offset)
            }
            private_context_offsets = frozenset(
                offset
                for offset, instruction in decoded.items()
                if _requires_private_runtime_context(instruction)
            )
            prepared = (decoder, decoded, private_context_offsets)
            self._cache_decoded[target.fragment_index] = prepared
        _, decoded, private_context_offsets = prepared
        paired_access_live_in: dict[str, Any] | None = None
        if paired_exit_automaton is not None and paired_exit_automaton.unit.memory_accesses:
            first_access = next(
                (
                    item
                    for item in paired_exit_automaton.unit.memory_accesses
                    if int(item["cache_instruction_offset"])
                    == paired_exit_automaton.unit.cache_start
                    and int(str(item["source_guest_pc"]), 0)
                    == paired_exit_automaton.unit.source_instructions[0].guest_pc
                ),
                None,
            )
            first_instruction = decoded.get(paired_exit_automaton.unit.cache_start)
            if first_access is not None and first_instruction is not None:
                semantic_address = _unit_source_fault_address(
                    state,
                    paired_exit_automaton.unit,
                    str(first_access["fault_id"]),
                )
                paired_access_live_in = _materialize_cache_access_live_in(
                    engine,
                    first_instruction,
                    semantic_address=semantic_address,
                )
        trace: list[int] = []
        branches: list[dict[str, Any]] = []
        suppressed_predicated_cache_effects: set[str] = set()
        event: dict[str, Any] = {}
        pending_branch: list[dict[str, Any]] = []
        pending_flag_write: list[tuple[dict[str, Any], int]] = []
        pending_guest_nzcv_restore: tuple[int, int, int] | None = None
        active_fp_compare: tuple[int, int, int] | None = None
        flag_provenance: list[dict[str, Any]] = []
        fp_compare_nzcv: list[int] = []
        canonical_vector_writes: list[tuple[int, int]] = []
        protected_pages: set[int] = set()
        semantic_fault_address: int | None = None
        expected_fault_address = (
            _unit_source_fault_address(
                state,
                paired_exit_automaton.unit,
                fault_scenario.fault_id,
            )
            if paired_exit_automaton is not None and fault_scenario is not None
            else None
        )
        repair_in_progress = False
        repair_executed = False

        def restore_guest_nzcv(uc: Any) -> None:
            nonlocal pending_guest_nzcv_restore
            if pending_guest_nzcv_restore is None:
                return
            guest_nzcv, compare_offset, transfer_offset = pending_guest_nzcv_restore
            uc.reg_write(arm64_const.UC_ARM64_REG_NZCV, guest_nzcv)
            flag_provenance.append(
                {
                    "kind": "cache_fp_nzcv_restored",
                    "instruction_offset": compare_offset,
                    "transfer_instruction_offset": transfer_offset,
                }
            )
            pending_guest_nzcv_restore = None

        def resolve_pending_flag(
            uc: Any, *, next_instruction: Any | None = None
        ) -> None:
            nonlocal active_fp_compare, pending_guest_nzcv_restore
            if not pending_flag_write:
                return
            item, guest_nzcv = pending_flag_write.pop()
            nzcv = int(uc.reg_read(arm64_const.UC_ARM64_REG_NZCV)) & 0xF000_0000
            if item["kind"] == "fp_compare":
                if _is_nzcv_read_to_x21(next_instruction):
                    flag_provenance.append(item)
                    fp_compare_nzcv.append(nzcv)
                    pending_guest_nzcv_restore = (
                        guest_nzcv,
                        int(item["instruction_offset"]),
                        int(next_instruction.address) - start_offset,
                    )
                elif next_instruction is None:
                    uc.reg_write(arm64_const.UC_ARM64_REG_NZCV, guest_nzcv)
                    flag_provenance.append(
                        {
                            "kind": "cache_temporary_fp_compare",
                            "instruction_offset": item["instruction_offset"],
                        }
                    )
                else:
                    active_fp_compare = (
                        guest_nzcv,
                        nzcv,
                        int(item["instruction_offset"]),
                    )

        def resolve_active_fp_compare(
            uc: Any, *, next_instruction: Any | None
        ) -> None:
            """Keep compare flags live for FCSEL/branches until publication."""

            nonlocal active_fp_compare, pending_guest_nzcv_restore
            if active_fp_compare is None:
                return
            guest_nzcv, fp_nzcv, compare_offset = active_fp_compare
            if _is_nzcv_read_to_x21(next_instruction):
                flag_provenance.append(
                    {"kind": "fp_compare", "instruction_offset": compare_offset}
                )
                fp_compare_nzcv.append(fp_nzcv)
                pending_guest_nzcv_restore = (
                    guest_nzcv,
                    compare_offset,
                    int(next_instruction.address) - start_offset,
                )
                active_fp_compare = None
            elif next_instruction is None or _instruction_writes_nzcv(
                next_instruction
            ):
                uc.reg_write(arm64_const.UC_ARM64_REG_NZCV, guest_nzcv)
                flag_provenance.append(
                    {
                        "kind": "cache_temporary_fp_compare",
                        "instruction_offset": compare_offset,
                    }
                )
                active_fp_compare = None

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
                outcome = mproj_cache_path_outcome(
                    instruction_offset=branch["instruction_offset"],
                    outcome="taken" if branch["taken"] else "fallthrough",
                    target_code_offset=target_code_offset,
                    target_scope=(
                        "local"
                        if start_offset <= target_code_offset < end_offset
                        else "boundary"
                    ),
                )
                branch["outcome_id"] = outcome["outcome_id"]
                branch["outcome"] = outcome["outcome"]
            branches.append(branch)

        def stop_at_boundary(uc: Any, offset: int) -> None:
            guest_id = int(uc.reg_read(arm64_const.UC_ARM64_REG_X15)) & 0xFFFF_FFFF
            selected_guest_id, selected_binding, reason, detail = self._select_cache_exit(
                offset=offset,
                guest_id=guest_id,
                current_binding=state.boundary.key.bindings_index,
            )
            typed_boundary = self._match_typed_boundary(
                requirements=typed_boundary_requirements,
                branches=branches,
                target_code_offset=offset,
                guest_id=selected_guest_id,
                binding=selected_binding,
            )
            if typed_boundary is not None:
                detail = typed_boundary.as_record()
            event.update(
                reason=reason,
                guest_id=selected_guest_id,
                target_binding=selected_binding,
                typed_exit=detail,
            )
            uc.emu_stop()

        def code_hook(uc: Any, address: int, size: int, _: Any) -> None:
            nonlocal semantic_fault_address, repair_in_progress, repair_executed
            if nzcv_repair is not None and (
                NATIVE_REPAIR_BASE <= address < NATIVE_REPAIR_BASE + NATIVE_REGION_SIZE
            ):
                if address == NATIVE_REPAIR_DONE:
                    uc.emu_stop()
                return
            # FCMP/FCMPE uses PSTATE as a translator temporary.  Let a directly
            # following `mrs x21, nzcv` publish that result to the FPSCR shadow,
            # then restore the guest integer flags before any later cache
            # instruction or boundary can observe the temporary value.
            restore_guest_nzcv(uc)
            candidate_offset = address - CACHE_BASE
            declared_boundary = (
                paired_exit_automaton is not None
                and candidate_offset
                in paired_exit_automaton.cache_stop_code_offsets
                and (
                    not paired_exit_automaton.unit.pairing_proof.get(
                        "loop_backedge"
                    )
                    or trace
                )
            )
            next_instruction = (
                decoded.get(candidate_offset)
                if not declared_boundary
                and start_offset <= candidate_offset < end_offset
                and (
                    paired_exit_automaton is None
                    or paired_exit_automaton.unit.cache_start
                    <= candidate_offset
                    < paired_exit_automaton.unit.cache_end
                )
                else None
            )
            if pending_flag_write:
                resolve_pending_flag(uc, next_instruction=next_instruction)
            else:
                resolve_active_fp_compare(
                    uc, next_instruction=next_instruction
                )
            ras_pointer = int(uc.reg_read(arm64_const.UC_ARM64_REG_X29))
            if not NATIVE_RAS_BASE <= ras_pointer <= NATIVE_RAS_LIMIT:
                event.update(
                    reason=MprojExitReason.BOUNDED_FAULT,
                    guest_id=int(uc.reg_read(arm64_const.UC_ARM64_REG_X15))
                    & 0xFFFF_FFFF,
                    target_binding=state.boundary.key.bindings_index,
                    fault={
                        "address": f"0x{ras_pointer:x}",
                        "kind": "bounded_ras_pointer",
                    },
                    typed_exit={"kind": "bounded_ras_overflow_or_underflow"},
                )
                uc.emu_stop()
                return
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
            if (
                paired_exit_automaton is not None
                and offset in paired_exit_automaton.cache_stop_code_offsets
                and (
                    not paired_exit_automaton.unit.pairing_proof.get(
                        "loop_backedge"
                    )
                    or trace
                )
            ):
                resolve_pending(offset, "declared_unit_boundary")
                if nzcv_repair is not None and not repair_in_progress:
                    uc.reg_write(arm64_const.UC_ARM64_REG_X19, address)
                    uc.reg_write(
                        arm64_const.UC_ARM64_REG_PC, NATIVE_REPAIR_POSTLUDE
                    )
                    repair_in_progress = True
                    return
                if repair_in_progress:
                    repair_in_progress = False
                    repair_executed = True
                token = paired_exit_automaton.cache_token_at_code_offset(
                    offset,
                    observed_edge_id=next(
                        (
                            str(item["outcome_id"])
                            for item in reversed(branches)
                            if item.get("outcome_id") is not None
                        ),
                        None,
                    ),
                )
                event.update(
                    reason=_exit_reason_for_cutpoint(token.kind),
                    guest_id=token.key.guest_id,
                    target_binding=token.key.bindings_index,
                    typed_exit={
                        "kind": _typed_kind_for_cutpoint(token.kind),
                        "exit_kind": _typed_kind_for_cutpoint(token.kind),
                        "edge_id": token.edge_id,
                        "cache_code_offset": offset,
                        "paired_exit_automaton_id": (
                            paired_exit_automaton.automaton_id
                        ),
                        "paired_exit_token_id": token.token_id,
                    },
                )
                uc.emu_stop()
                return
            if paired_exit_automaton is not None and not (
                paired_exit_automaton.unit.cache_start
                <= offset
                < paired_exit_automaton.unit.cache_end
            ):
                raise MprojCacheError(
                    "MPROJ_EXIT_AUTOMATON: execution escaped the unit cache range"
                )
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
            if paired_exit_automaton is not None:
                predicated_access = next(
                    (
                        item
                        for item in paired_exit_automaton.unit.memory_accesses
                        if int(item.get("cache_instruction_offset", -1)) == offset
                        and str(item.get("source_condition", "al")) != "al"
                    ),
                    None,
                )
                if predicated_access is not None:
                    from .mproj_memory_events import arm_condition_holds

                    condition = str(predicated_access["source_condition"])
                    guest_taken = arm_condition_holds(
                        condition, (state.boundary.cpsr >> 28) & 0xF
                    )
                    if not guest_taken:
                        trace.append(offset - start_offset)
                        suppressed_predicated_cache_effects.add(
                            str(predicated_access["source_effect_id"])
                        )
                        uc.reg_write(
                            arm64_const.UC_ARM64_REG_PC, address + instruction.size
                        )
                        return
            ras_access = _native_ras_access(instruction, uc)
            if ras_access is not None:
                ras_address, ras_size, supported = ras_access
                if (
                    not supported
                    or ras_address < NATIVE_RAS_BASE
                    or ras_address + ras_size > NATIVE_RAS_LIMIT
                ):
                    event.update(
                        reason=MprojExitReason.BOUNDED_FAULT,
                        guest_id=int(uc.reg_read(arm64_const.UC_ARM64_REG_X15))
                        & 0xFFFF_FFFF,
                        target_binding=state.boundary.key.bindings_index,
                        fault={
                            "address": f"0x{ras_address:x}",
                            "size": ras_size,
                            "kind": "bounded_ras_access",
                        },
                        typed_exit={"kind": "bounded_ras_access_rejected"},
                    )
                    uc.emu_stop()
                    return
            if (
                fault_scenario is not None
                and offset == fault_scenario.cache_instruction_offset
            ):
                fault_address = _arm64_memory_effective_address(uc, instruction)
                if paired_exit_automaton is not None:
                    access_descriptor = next(
                        item
                        for item in paired_exit_automaton.unit.memory_accesses
                        if str(item.get("fault_id")) == fault_scenario.fault_id
                    )
                    fault_address += int(
                        access_descriptor.get("cache_event_subordinal", 0)
                    ) * int(access_descriptor.get("access_size", 0))
                if (
                    expected_fault_address is not None
                    and fault_address != expected_fault_address
                ):
                    raise MprojCacheError(
                        "MPROJ_FAULT_SCENARIO_ADDRESS: cache effective address differs from paired semantic access"
                    )
                semantic_fault_address = (
                    expected_fault_address
                    if expected_fault_address is not None
                    else fault_address
                )
                page = fault_address & -PAGE_SIZE
                try:
                    permissions = self._fault_page_permissions(
                        state, page, fault_scenario
                    )
                except MprojCacheError:
                    if not _reachability_probe:
                        raise
                    event.update(
                        reason=MprojExitReason.BOUNDED_FAULT,
                        guest_id=state.boundary.key.guest_id,
                        target_binding=state.boundary.key.bindings_index,
                        typed_exit={
                            "kind": "fault_probe_unmapped_target",
                            "cache_instruction_offset": offset,
                        },
                    )
                    uc.emu_stop()
                    return
                uc.mem_protect(
                    page,
                    PAGE_SIZE,
                    permissions,
                )
                protected_pages.add(page)
            if offset in private_context_offsets:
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
            if _reachability_probe:
                return
            mnemonic = instruction.mnemonic.lower()
            if (
                fault_scenario is None
                and paired_exit_automaton is not None
                and any(
                    item.get("semantic_kind") == "atomic-rmw"
                    and int(item.get("cache_instruction_offset", -1)) == offset
                    for item in paired_exit_automaton.unit.memory_accesses
                )
                and _emulate_a64_atomic_rmw(uc, instruction)
            ):
                return
            if (
                exclusive_monitor_outcome == "failure"
                and paired_exit_automaton is not None
            ):
                access = next(
                    (
                        item
                        for item in paired_exit_automaton.unit.memory_accesses
                        if item.get("semantic_kind") == "exclusive-write"
                        and int(item.get("cache_instruction_offset", -1)) == offset
                    ),
                    None,
                )
                status = (
                    str(access.get("cache_status_result_register") or "").lower()
                    if access is not None
                    else ""
                )
                if status.startswith(("w", "x")) and status[1:].isdigit():
                    width = "W" if status.startswith("w") else "X"
                    register = getattr(
                        arm64_const,
                        f"UC_ARM64_REG_{width}{int(status[1:])}",
                    )
                    uc.reg_write(register, 1)
                    uc.reg_write(arm64_const.UC_ARM64_REG_PC, address + size)
            if mnemonic in {"fcmp", "fcmpe"}:
                pending_flag_write.append(
                    (
                        {
                            "kind": "fp_compare",
                            "instruction_offset": offset - start_offset,
                        },
                        int(uc.reg_read(arm64_const.UC_ARM64_REG_NZCV))
                        & 0xF000_0000,
                    )
                )
            elif _is_nzcv_read_to_x21(instruction):
                flag_provenance.append(
                    {"kind": "nzcv_read_x21", "instruction_offset": offset - start_offset}
                )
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
                        # Unicorn reports zero for some AArch64 protection
                        # faults.  The effective address was independently
                        # decoded from the cache instruction and cache engine
                        # registers immediately before permission denial.
                        "address": f"0x{(semantic_fault_address if semantic_fault_address is not None else address):x}",
                        "size": size,
                        "value": value,
                    },
                    typed_exit={
                        "kind": "decoded_cache_fault_boundary",
                        "edge_id": (
                            fault_scenario.fault_id
                            if fault_scenario is not None
                            else None
                        ),
                        "guest_pc": f"0x{guest_id:x}",
                        "cache_instruction_offset": cache_offset,
                        **(
                            {"exclusive_monitor_state": "cleared"}
                            if paired_exit_automaton is not None
                            and fault_scenario is not None
                            and _unit_fault_is_atomic(
                                paired_exit_automaton.unit,
                                fault_scenario.fault_id,
                            )
                            else {}
                        ),
                        **(
                            {
                                "fault_projection": _typed_unit_fault_projection(
                                    paired_exit_automaton.unit,
                                    fault_scenario.fault_id,
                                )
                            }
                            if paired_exit_automaton is not None
                            and fault_scenario is not None
                            else {}
                        ),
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
        dirty_regions: set[str] = set()

        def canonical_vector_write_hook(
            _uc: Any,
            _access: int,
            address: int,
            size: int,
            _value: int,
            _data: Any,
        ) -> None:
            left = max(address, native_sp)
            right = min(address + size, native_sp + 256)
            if left < right:
                canonical_vector_writes.append((left - native_sp, right - left))

        hook_handles = (
            *hook_handles,
            engine.hook_add(
                unicorn.UC_HOOK_MEM_WRITE,
                _tracked_write_hook,
                (tracked, dirty_regions),
            ),
            engine.hook_add(
                unicorn.UC_HOOK_MEM_WRITE,
                canonical_vector_write_hook,
            ),
        )
        cleaned_up = False

        def cleanup_run() -> None:
            nonlocal cleaned_up
            if cleaned_up:
                return
            for page in protected_pages:
                engine.mem_protect(
                    page, PAGE_SIZE, self._permissions_for_address(state, page)
                )
            self._cache_dirty_regions = dirty_regions
            for handle in hook_handles:
                engine.hook_del(handle)
            cleaned_up = True

        before = (
            {}
            if _reachability_probe
            else self._expected_tracked_digests(state, tracked)
        )
        execution_start = CACHE_BASE + (
            paired_exit_automaton.unit.cache_start
            if paired_exit_automaton is not None
            else start_offset
        )
        if nzcv_repair is not None and nzcv_repair.prelude_bytes:
            execution_start = NATIVE_REPAIR_BASE
        try:
            engine.emu_start(
                execution_start,
                NATIVE_RETURN_SENTINEL + 4,
                count=(
                    instruction_limit
                    + (nzcv_repair.instruction_count if nzcv_repair else 0)
                    + 1
                ),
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
        except Exception:
            cleanup_run()
            raise
        if (
            nzcv_repair is not None
            and not repair_executed
            and event.get("reason") is MprojExitReason.FAULT_RESTART
            and nzcv_repair.plan.family == "preserve"
        ):
            # A flag-neutral source prefix must preserve input NZCV even when
            # the selected memory instruction faults.  Execute the same
            # sidecar before capturing the already-recorded restart boundary.
            engine.reg_write(arm64_const.UC_ARM64_REG_X19, NATIVE_REPAIR_DONE)
            engine.emu_start(
                NATIVE_REPAIR_POSTLUDE,
                NATIVE_REPAIR_DONE + 4,
                count=nzcv_repair.instruction_count + 1,
            )
            repair_executed = True
        if not event:
            resolve_pending(None, "instruction_limit")
            guest_id = int(engine.reg_read(arm64_const.UC_ARM64_REG_X15)) & 0xFFFF_FFFF
            event.update(
                reason=MprojExitReason.INSTRUCTION_LIMIT,
                guest_id=guest_id,
                target_binding=state.boundary.key.bindings_index,
                typed_exit={"kind": "instruction_limit"},
            )
        if paired_exit_automaton is not None:
            emitted_predicates: set[str] = set()
            executed_offsets = {
                start_offset + int(relative) for relative in trace
            }
            for access_descriptor in paired_exit_automaton.unit.memory_accesses:
                if str(access_descriptor.get("source_condition", "al")) == "al":
                    continue
                effect_id = str(access_descriptor["source_effect_id"])
                if effect_id in emitted_predicates:
                    continue
                branches.append(
                    _predicated_memory_trace_record(
                        access_descriptor,
                        taken=(
                            int(access_descriptor["cache_instruction_offset"])
                            in executed_offsets
                            and effect_id
                            not in suppressed_predicated_cache_effects
                        ),
                        architecture="aarch64_cache",
                    )
                )
                emitted_predicates.add(effect_id)
        final_ras_pointer = int(engine.reg_read(arm64_const.UC_ARM64_REG_X29))
        if (
            NATIVE_RAS_BASE <= final_ras_pointer <= NATIVE_RAS_LIMIT
            and (final_ras_pointer - NATIVE_RAS_BASE) % NATIVE_RAS_ENTRY_SIZE == 0
        ):
            event["typed_exit"] = {
                **event["typed_exit"],
                "ras_contract_id": self.ras_manifest_id,
                "ras_entry_depth": len(state.boundary.ras),
                "ras_exit_depth": (
                    final_ras_pointer - NATIVE_RAS_BASE
                )
                // NATIVE_RAS_ENTRY_SIZE,
            }
        cleanup_run()
        if _reachability_probe:
            reached = (
                event.get("reason") is MprojExitReason.FAULT_RESTART
                and event.get("typed_exit", {}).get("cache_instruction_offset")
                == fault_scenario.cache_instruction_offset
            )
            return reached
        resolve_pending_flag(engine)
        resolve_active_fp_compare(engine, next_instruction=None)
        restore_guest_nzcv(engine)
        next_key = self._next_key(
            int(event["guest_id"]), int(event["target_binding"])
        )
        if paired_exit_automaton is not None:
            token = paired_exit_automaton.capture_cache(
                next_key=next_key,
                exit_reason=event["reason"],
                typed_exit=event["typed_exit"],
            )
            event["typed_exit"] = {
                **event["typed_exit"],
                "paired_exit_automaton_id": paired_exit_automaton.automaton_id,
                "paired_exit_token_id": token.token_id,
            }
            if paired_access_live_in is not None:
                event["typed_exit"]["paired_access_live_in"] = paired_access_live_in
        target_profile = self.profiles[next_key.bindings_index]
        if nzcv_repair is not None and repair_executed:
            flag_provenance.append(
                {"kind": "arm32_nzcv_executable_repair", **nzcv_repair.as_record()}
            )
        projection = build_mproj_boundary_projection(
            entry_profile=profile,
            exit_profile=target_profile,
            next_key=next_key,
            canonical_spill_ranges=canonical_vector_writes,
            flag_provenance=flag_provenance,
        )
        final = self._capture_cache_state(
            engine=engine,
            initial=state,
            next_key=next_key,
            profile=target_profile,
            native_sp=native_sp,
            fault_restart=event.get("_fault_restart"),
            apply_fault_adjustment=entry_anchor is None,
            projection=projection,
            fpscr_nzcv=(
                fp_compare_nzcv[-1]
                if fp_compare_nzcv
                else state.boundary.fpscr & 0xF000_0000
            ),
        )
        after = _tracked_digests_after(engine, tracked, before, dirty_regions)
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
            projection=projection,
        )
        return run

    def probe_cache_fault_scenario(
        self,
        *,
        target: MprojDispatchTarget,
        state: MprojConcreteState,
        fault_scenario: MprojFaultScenario,
        instruction_limit: int = 10_000,
    ) -> bool:
        """Test exact cache fault-site reachability without evidence capture."""

        result = self.run_cache(
            target=target,
            state=state,
            instruction_limit=instruction_limit,
            fault_scenario=fault_scenario,
            _reachability_probe=True,
        )
        assert isinstance(result, bool)
        return result

    def project_independently_paired_source_run(
        self,
        *,
        target: MprojDispatchTarget,
        initial: MprojConcreteState,
        cache_run: MprojEmulatorRun,
        source_run: MprojEmulatorRun,
        paired_exit_result: "MprojPairedExitResult",
    ) -> MprojEmulatorRun:
        """Select the output projection only after both exit tokens match."""

        if (
            not paired_exit_result.matched
            or cache_run.architecture != "aarch64_cache"
            or source_run.architecture != "arm32_source"
            or cache_run.next_key != source_run.next_key
            or cache_run.initial_concrete_state_id != initial.concrete_state_id
            or source_run.initial_concrete_state_id != initial.concrete_state_id
            or cache_run.target_validation_id != target.validation_id
            or source_run.target_validation_id != target.validation_id
            or cache_run.typed_exit.get("paired_exit_token_id")
            != paired_exit_result.cache_token_id
            or source_run.typed_exit.get("paired_exit_token_id")
            != paired_exit_result.source_token_id
            or cache_run.typed_exit.get("paired_exit_automaton_id")
            != paired_exit_result.automaton_id
            or source_run.typed_exit.get("paired_exit_automaton_id")
            != paired_exit_result.automaton_id
        ):
            raise MprojCacheError(
                "MPROJ_EXIT_AUTOMATON: paired projection evidence is stale"
            )
        projection = cache_run.boundary_projection
        vector_image = projection.project_vector_image(
            initial=initial.vector_image,
            executed=source_run.final_state.vector_image,
        )
        boundary = replace(
            source_run.final_state.boundary,
            vector_registers_sha256=hashlib.sha256(vector_image).hexdigest(),
        )
        final = replace(
            source_run.final_state,
            boundary=boundary,
            vector_image=vector_image,
        )
        event = {
            "reason": source_run.exit_reason,
            "fault": source_run.fault,
            "typed_exit": {
                **source_run.typed_exit,
                "paired_exit_result_id": paired_exit_result.result_id,
                "projection_selected_after_pairing": True,
            },
        }
        return self._make_run(
            architecture=source_run.architecture,
            target=target,
            initial=initial,
            final=final,
            trace=list(source_run.trace),
            branches=list(source_run.branch_trace),
            event=event,
            before=source_run.writable_region_digests_before,
            after=source_run.writable_region_digests_after,
            next_key=source_run.next_key,
            projection=projection,
        )

    def _map_shared_memory(
        self, engine: Any, state: MprojConcreteState
    ) -> tuple[dict[str, Any], ...]:
        import unicorn

        self._validate_elf_memory_patches(state)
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
        for patch in state.elf_memory_patches:
            engine.mem_write(patch.address, patch.data)
        return tuple(tracked)

    def _restore_shared_memory(
        self,
        engine: Any,
        state: MprojConcreteState,
        *,
        dirty: set[str],
        prior_overlays: set[str],
    ) -> None:
        self._validate_elf_memory_patches(state)
        current_overlays = self._elf_patch_region_names(state)
        for region in self.elf_regions:
            if "w" not in region.permissions or region.name not in (
                dirty | prior_overlays | current_overlays
            ):
                continue
            engine.mem_write(
                region.start,
                region.data + bytes(region.memory_size - len(region.data)),
            )
        for region in state.memory:
            engine.mem_write(region.start, region.data)
        for patch in state.elf_memory_patches:
            engine.mem_write(patch.address, patch.data)

    def _validate_elf_memory_patches(self, state: MprojConcreteState) -> None:
        for patch in state.elf_memory_patches:
            region = next(
                (
                    item
                    for item in self.elf_regions
                    if "w" in item.permissions
                    and item.start <= patch.address
                    and patch.address + len(patch.data)
                    <= item.start + item.memory_size
                ),
                None,
            )
            if region is None:
                raise MprojCacheError(
                    "MPROJ_EMULATOR_MEMORY_PATCH: patch is outside writable ELF"
                )

    def _elf_patch_region_names(self, state: MprojConcreteState) -> set[str]:
        return {
            region.name
            for region in self.elf_regions
            if any(
                region.start <= patch.address
                and patch.address + len(patch.data)
                <= region.start + region.memory_size
                for patch in state.elf_memory_patches
            )
        }

    def _elf_writable_digest(
        self, state: MprojConcreteState, region: _ElfImageRegion
    ) -> str:
        patches = tuple(
            (patch.address, patch.data)
            for patch in state.elf_memory_patches
            if region.start <= patch.address
            and patch.address + len(patch.data) <= region.start + region.memory_size
        )
        if not patches:
            return self._elf_writable_digests[region.name]
        key = (region.name, patches)
        cached = self._elf_overlay_digests.get(key)
        if cached is not None:
            return cached
        image = bytearray(region.data)
        image.extend(bytes(region.memory_size - len(image)))
        for address, data in patches:
            offset = address - region.start
            image[offset:offset + len(data)] = data
        digest = hashlib.sha256(image).hexdigest()
        self._elf_overlay_digests[key] = digest
        return digest

    def _permissions_for_address(
        self, state: MprojConcreteState, address: int
    ) -> int:
        import unicorn

        for region in (*self.elf_regions, *state.memory):
            size = region.memory_size if isinstance(region, _ElfImageRegion) else len(region.data)
            if region.start <= address < region.start + size:
                result = 0
                result |= unicorn.UC_PROT_READ if "r" in region.permissions else 0
                result |= unicorn.UC_PROT_WRITE if "w" in region.permissions else 0
                result |= unicorn.UC_PROT_EXEC if "x" in region.permissions else 0
                return result
        raise MprojCacheError(
            "MPROJ_FAULT_SCENARIO_ADDRESS: target page is not mapped"
        )

    def _fault_page_permissions(
        self,
        state: MprojConcreteState,
        address: int,
        scenario: MprojFaultScenario,
    ) -> int:
        import unicorn

        permissions = self._permissions_for_address(state, address)
        if scenario.access_class in {"read", "read_write"}:
            permissions &= ~unicorn.UC_PROT_READ
        if scenario.access_class in {"write", "read_write"}:
            permissions &= ~unicorn.UC_PROT_WRITE
        return permissions

    def fault_access_classes(
        self, fragment_index: int
    ) -> dict[int, str]:
        """Classify decoded fault-site memory direction from cache code."""

        import capstone

        fragment = self.cache.fragments[fragment_index]
        start = fragment.code_offset_instructions * 4
        decoder = capstone.Cs(
            capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN
        )
        instructions = decoder.disasm(fragment.code, start)
        result: dict[int, str] = {}
        read_write_prefixes = (
            "cas",
            "swp",
            "ldadd",
            "ldclr",
            "ldeor",
            "ldset",
            "ldsmax",
            "ldsmin",
            "ldumax",
            "ldumin",
        )
        for instruction in instructions:
            mnemonic = instruction.mnemonic.lower()
            if mnemonic.startswith(read_write_prefixes):
                access_class = "read_write"
            elif mnemonic.startswith("st"):
                access_class = "write"
            elif mnemonic.startswith("ld"):
                access_class = "read"
            else:
                continue
            result[int(instruction.address)] = access_class
        return result

    def _expected_tracked_digests(
        self,
        state: MprojConcreteState,
        tracked: tuple[dict[str, Any], ...],
    ) -> tuple[dict[str, Any], ...]:
        memory_digests = {
            item.name: hashlib.sha256(item.data).hexdigest()
            for item in state.memory
        }
        native_stack = bytearray(NATIVE_REGION_SIZE)
        native_stack[NATIVE_REGION_SIZE // 2:NATIVE_REGION_SIZE // 2 + 256] = (
            state.vector_image
        )
        native_digests = {
            "native_stack_and_vector_image": hashlib.sha256(
                native_stack
            ).hexdigest(),
                "native_runtime_context": hashlib.sha256(
                    _NATIVE_CONTEXT_IMAGE
                ).hexdigest(),
                "native_ras": hashlib.sha256(
                    self._native_ras_region_image(state.boundary.ras)[0]
                ).hexdigest(),
        }
        known = {
            **{
                region.name: self._elf_writable_digest(state, region)
                for region in self.elf_regions
                if "w" in region.permissions
            },
            **memory_digests,
            **native_digests,
        }
        try:
            return tuple(
                {**item, "sha256": known[item["name"]]} for item in tracked
            )
        except KeyError as error:  # pragma: no cover - internal tracked table
            raise MprojCacheError(
                "MPROJ_EMULATOR_MEMORY: tracked region lacks initial digest"
            ) from error

    def _entry_pc_bookkeeping(self, fragment_index: int) -> int:
        cached = self._entry_pc_anchors.get(fragment_index)
        if cached is not None:
            return cached
        value = self._compute_entry_pc_bookkeeping(fragment_index)
        self._entry_pc_anchors[fragment_index] = value
        return value

    def _compute_entry_pc_bookkeeping(self, fragment_index: int) -> int:
        """Recover Mproj's internal w28 anchor for an arbitrary cache entry.

        w28 is not itself architectural guest state.  Fragments entered in the
        middle of a translated region can carry it as an affine PC anchor and
        use it to materialize guest LR before a call.  The metadata owner's
        translated entry prefix is the strongest source: it directly rebuilds
        w28 from w15 and the owner's guest PC.  When that prefix is absent,
        persistent return-target metadata supplies a hash-bound equation.  If
        neither exists before w28 is overwritten, the canonical guest PC is
        the deterministic scratch value used by leaf fragments.
        """

        import capstone
        from capstone import arm64_const

        fragment = self.cache.fragments[fragment_index]
        start = fragment.code_offset_instructions * 4
        end = start + len(fragment.code)
        owner = self.cache.fragments[
            fragment.metadata_owner_index
            if fragment.metadata_owner_index is not None
            else fragment_index
        ]
        owner_start = owner.code_offset_instructions * 4
        decoder = capstone.Cs(
            capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN
        )
        decoder.detail = True
        owner_instructions = tuple(decoder.disasm(owner.code, owner_start))

        def shifted_immediate(operand: Any) -> int:
            result = int(operand.imm)
            shift = getattr(operand, "shift", None)
            if shift is not None and shift.type == arm64_const.ARM64_SFT_LSL:
                result <<= int(shift.value)
            return result

        if owner_instructions:
            first = owner_instructions[0]
            operands = first.operands
            if (
                first.mnemonic.lower() in {"add", "sub"}
                and len(operands) >= 3
                and operands[0].type == capstone.CS_OP_REG
                and first.reg_name(operands[0].reg) == "w28"
                and operands[1].type == capstone.CS_OP_REG
                and first.reg_name(operands[1].reg) == "w15"
                and operands[2].type == capstone.CS_OP_IMM
            ):
                delta = shifted_immediate(operands[2])
                value = (
                    owner.guest_address + delta
                    if first.mnemonic.lower() == "add"
                    else owner.guest_address - delta
                ) & 0xFFFF_FFFF
                if len(owner_instructions) > 1:
                    second = owner_instructions[1]
                    second_operands = second.operands
                    if (
                        second.mnemonic.lower() in {"add", "sub"}
                        and len(second_operands) >= 3
                        and second_operands[0].type == capstone.CS_OP_REG
                        and second.reg_name(second_operands[0].reg) == "w28"
                        and second_operands[1].type == capstone.CS_OP_REG
                        and second.reg_name(second_operands[1].reg) == "w28"
                        and second_operands[2].type == capstone.CS_OP_IMM
                    ):
                        delta = shifted_immediate(second_operands[2])
                        value = (
                            value + delta
                            if second.mnemonic.lower() == "add"
                            else value - delta
                        ) & 0xFFFF_FFFF
                return value
            if len(owner_instructions) > 1:
                second = owner_instructions[1]
                second_operands = second.operands
                if (
                    first.mnemonic.lower() == "mov"
                    and len(operands) >= 2
                    and operands[0].type == capstone.CS_OP_REG
                    and first.reg_name(operands[0].reg) == "w28"
                    and operands[1].type == capstone.CS_OP_IMM
                    and second.mnemonic.lower() == "add"
                    and len(second_operands) >= 3
                    and second_operands[0].type == capstone.CS_OP_REG
                    and second.reg_name(second_operands[0].reg) == "w28"
                    and second_operands[1].type == capstone.CS_OP_REG
                    and second.reg_name(second_operands[1].reg) == "w15"
                    and second_operands[2].type == capstone.CS_OP_REG
                    and second.reg_name(second_operands[2].reg) == "w28"
                ):
                    return (
                        owner.guest_address + shifted_immediate(operands[1])
                    ) & 0xFFFF_FFFF

        return_targets = {
            event.cache_instruction_offset: event.guest_pc
            for event in self._fragment_metadata_events(fragment_index)
            if event.kind == "return_target"
            and start < event.cache_instruction_offset <= end
        }
        if not return_targets:
            return fragment.guest_address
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
                mnemonic in {"add", "sub"}
                and len(operands) >= 3
                and operands[1].type == capstone.CS_OP_REG
                and operands[1].reg in tracked
                and operands[2].type == capstone.CS_OP_REG
                and operands[2].reg in tracked
            ):
                left = affine[operands[1].reg]
                right = affine[operands[2].reg]
                if left is not None and right is not None:
                    sign = -1 if mnemonic == "sub" else 1
                    value = (
                        left[0] + sign * right[0],
                        (left[1] + sign * right[1]) & 0xFFFF_FFFF,
                    )
            elif (
                mnemonic == "mov"
                and len(operands) >= 2
                and operands[1].type == capstone.CS_OP_REG
                and operands[1].reg in tracked
            ):
                value = affine[operands[1].reg]
            elif (
                mnemonic == "mov"
                and len(operands) >= 2
                and operands[1].type == capstone.CS_OP_IMM
            ):
                value = (0, int(operands[1].imm) & 0xFFFF_FFFF)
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

    def metadata_block_anchors(
        self, *, owner_record_id: str, fragment_index: int
    ) -> tuple["MprojBlockAnchor", ...]:
        """Build the currently admissible complete internal metadata anchors.

        State codes other than zero are retained by the metadata decoder but
        rejected here until their lazy-condition materialization is modeled.
        Restart-sequence records are recovery recipes rather than independent
        architectural entrances and are likewise not anchors.
        """

        from .mproj_block_anchors import MprojBlockAnchor, metadata_event_identity

        if len(owner_record_id) != 64:
            raise MprojCacheError("MPROJ_BLOCK_ANCHOR_OWNER: invalid record identity")
        try:
            int(owner_record_id, 16)
        except ValueError as error:
            raise MprojCacheError(
                "MPROJ_BLOCK_ANCHOR_OWNER: invalid record identity"
            ) from error
        if not 0 <= fragment_index < len(self.cache.fragments):
            raise MprojCacheError("MPROJ_BLOCK_ANCHOR_OWNER: invalid fragment index")
        fragment = self.cache.fragments[fragment_index]
        owner_index = fragment.metadata_owner_index
        if owner_index is None:
            return ()
        start = fragment.code_offset_instructions * 4
        end = start + len(fragment.code)
        metadata_sha256 = hashlib.sha256(fragment.metadata).hexdigest()
        base_profile = self.cache.binding_profiles[fragment.bindings_index].raw
        anchors: dict[str, MprojBlockAnchor] = {}
        for event in self._fragment_metadata_events(fragment_index):
            if (
                event.kind not in {"fault_point", "return_target"}
                or not start < event.cache_instruction_offset < end
                or event.instruction_state_bit != 0
                or event.instruction_state_code != 0
                or event.instruction_state_aux != 0
            ):
                continue
            try:
                key = MprojDispatchKey.from_guest_id(
                    event.guest_pc, fragment.bindings_index
                )
                event_record = event.as_record()
                anchor = MprojBlockAnchor.create(
                    cache_sha256=self.cache.sha256,
                    source_sha256=self.source_sha256,
                    runtime_sha256=self.runtime_sha256,
                    owner_record_id=owner_record_id,
                    owner_fragment_index=fragment_index,
                    key=key,
                    cache_code_offset=event.cache_instruction_offset,
                    cache_instruction_sha256=hashlib.sha256(
                        self.cache.code_image[
                            event.cache_instruction_offset:
                            event.cache_instruction_offset + 4
                        ]
                    ).hexdigest(),
                    metadata_owner_fragment_index=owner_index,
                    metadata_sha256=metadata_sha256,
                    metadata_event_id=metadata_event_identity(
                        metadata_sha256=metadata_sha256,
                        event_record=event_record,
                    ),
                    metadata_event_kind=event.kind,
                    metadata_return_state=event.return_state,
                    entry_binding_profile=event.return_state + base_profile[34:],
                    guest_pc_bookkeeping=self._entry_pc_bookkeeping(fragment_index),
                )
                anchor.validate_cache(self.cache)
            except MprojCacheError:
                continue
            anchors[anchor.anchor_id] = anchor
        return tuple(
            sorted(
                anchors.values(),
                key=lambda item: (
                    item.cache_code_offset,
                    item.key.guest_pc,
                    item.anchor_id,
                ),
            )
        )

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
        apply_fault_adjustment: bool,
        projection: MprojBoundaryProjection,
        fpscr_nzcv: int,
    ) -> MprojConcreteState:
        from unicorn import arm64_const

        gprs = [
            int(engine.reg_read(getattr(arm64_const, f"UC_ARM64_REG_X{index}")))
            & 0xFFFF_FFFF
            for index in range(15)
        ]
        if (
            apply_fault_adjustment
            and fault_restart is not None
            and fault_restart.adjust_register is not None
        ):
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
            nzcv=fpscr_nzcv,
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
        vector_image = projection.project_vector_image(
            initial=initial.vector_image,
            executed=vector_image,
        )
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
        elf_memory_patches = tuple(
            replace(
                patch,
                data=bytes(engine.mem_read(patch.address, len(patch.data))),
            )
            for patch in initial.elf_memory_patches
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
        return MprojConcreteState(
            boundary, vector_image, memory, elf_memory_patches
        )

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
                if len(futures) == 1
                else None
            )
            if selected_future is None:
                raise MprojCacheError(
                    "MPROJ_TYPED_BOUNDARY: Future dispatcher key is ambiguous"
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
        self,
        target: MprojDispatchTarget,
        state: MprojConcreteState,
        *,
        entry_anchor: "MprojBlockAnchor | None" = None,
    ) -> None:
        if entry_anchor is not None:
            entry_anchor.validate_cache(self.cache)
            if (
                entry_anchor.source_sha256 != self.source_sha256
                or entry_anchor.runtime_sha256 != self.runtime_sha256
                or entry_anchor.owner_fragment_index != target.fragment_index
                or entry_anchor.key != state.boundary.key
                or target.execution_kind is not MprojExecutionKind.CACHED_FRAGMENT
                or target != self.dispatcher.require(target.key)
            ):
                raise MprojCacheError(
                    "MPROJ_BLOCK_ANCHOR_ENTRY: target, state, or artifacts differ"
                )
            for entry in state.boundary.ras:
                self._validate_ras_entry(entry)
            return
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
        for entry in state.boundary.ras:
            self._validate_ras_entry(entry)

    def _validate_unit_entry_anchor(
        self,
        *,
        paired_exit_automaton: "MprojPairedExitAutomaton",
        entry_anchor: "MprojBlockAnchor | None",
    ) -> None:
        unit = paired_exit_automaton.unit
        anchor_ids = {item.entry_anchor_id for item in unit.entry_cutpoints}
        if anchor_ids == {None}:
            if entry_anchor is not None:
                raise MprojCacheError(
                    "MPROJ_BLOCK_ANCHOR_ENTRY: fragment-entry unit supplied an anchor"
                )
            return
        if (
            len(anchor_ids) != 1
            or None in anchor_ids
            or entry_anchor is None
            or entry_anchor.anchor_id not in anchor_ids
            or entry_anchor.owner_record_id != unit.owner_record_id
            or entry_anchor.owner_fragment_index != unit.owner_fragment_index
            or entry_anchor.cache_code_offset != unit.cache_start
            or entry_anchor.binding_profile_id != unit.binding_profile_id
            or entry_anchor.live_state != unit.live_in
            or {item.key for item in unit.entry_cutpoints} != {entry_anchor.key}
        ):
            raise MprojCacheError(
                "MPROJ_BLOCK_ANCHOR_ENTRY: unit materialization identity differs"
            )

    def _validate_ras_entry(self, entry: MprojRasEntry) -> None:
        key = MprojDispatchKey(
            entry.guest_pc, entry.isa_state, entry.bindings_index
        )
        self.dispatcher.require(key)
        code = self.cache.code_image[
            entry.target_code_offset:entry.target_code_offset + 4
        ]
        code_sha256 = hashlib.sha256(code).hexdigest()
        body = {
            "ras_contract_version": MPROJ_RAS_CONTRACT_VERSION,
            "cache_sha256": self.cache.sha256,
            "source_sha256": self.source_sha256,
            "runtime_sha256": self.runtime_sha256,
            "key": key.as_record(),
            "target_code_offset": entry.target_code_offset,
            "target_code_sha256": code_sha256,
        }
        if (
            len(code) != 4
            or code_sha256 != entry.target_code_sha256
            or stable_digest(body) != entry.target_validation_id
        ):
            raise MprojCacheError("MPROJ_RAS_TARGET: entry identity is stale")

    def _native_ras_region_image(
        self, entries: tuple[MprojRasEntry, ...]
    ) -> tuple[bytes, int]:
        if len(entries) > NATIVE_RAS_MAX_ENTRIES:
            raise MprojCacheError("MPROJ_RAS_DEPTH: too many native entries")
        image = bytearray(NATIVE_REGION_SIZE)
        for index, entry in enumerate(entries):
            self._validate_ras_entry(entry)
            offset = index * NATIVE_RAS_ENTRY_SIZE
            image[offset:offset + 8] = entry.guest_pc.to_bytes(8, "little")
            image[offset + 8:offset + 16] = (
                CACHE_BASE + entry.target_code_offset
            ).to_bytes(8, "little")
        return bytes(image), NATIVE_RAS_BASE + len(entries) * NATIVE_RAS_ENTRY_SIZE

    def _match_typed_boundary(
        self,
        *,
        requirements: tuple[dict[str, Any], ...],
        branches: list[dict[str, Any]],
        target_code_offset: int,
        guest_id: int,
        binding: int,
    ) -> MprojTypedBoundary | None:
        if not requirements or not branches:
            return None
        branch = branches[-1]
        matches = [
            item
            for item in requirements
            if int(item.get("target_code_offset", -1)) == target_code_offset
            and int(item.get("instruction_offset", -1))
            == int(branch.get("instruction_offset", -2))
            and item.get("target_kind")
            in {
                "validated_future_entry",
                "validated_runtime_prefix_boundary",
                "declared_cache_runtime_helper",
            }
        ]
        if not matches:
            return None
        if len(matches) != 1:
            raise MprojCacheError("MPROJ_TYPED_BOUNDARY: ambiguous stop edge")
        requirement = matches[0]
        edge_id = str(requirement.get("edge_id", ""))
        if len(edge_id) != 64:
            raise MprojCacheError("MPROJ_TYPED_BOUNDARY: edge identity is missing")
        kind = str(requirement["target_kind"])
        target_code = self.cache.code_image[
            target_code_offset:target_code_offset + 4
        ]
        target_code_sha256 = hashlib.sha256(target_code).hexdigest()
        expected_sha256 = requirement.get("target_code_sha256")
        if (
            len(target_code) != 4
            or expected_sha256 is not None
            and str(expected_sha256) != target_code_sha256
        ):
            raise MprojCacheError("MPROJ_TYPED_BOUNDARY: target code differs")
        key = self._next_key(guest_id, binding)
        validation_kind = "hash_bound_side_effect_free_prefix"
        target_evidence: dict[str, Any] = {
            "target_code_sha256": target_code_sha256,
        }
        if kind == "validated_future_entry":
            future_index = requirement.get("target_future_index")
            futures = self._futures_by_offset.get(target_code_offset, [])
            candidates = [
                (index, future_key)
                for index, future_key in futures
                if future_key == key
                and (future_index is None or index == int(future_index))
            ]
            if len(candidates) != 1:
                raise MprojCacheError(
                    "MPROJ_TYPED_BOUNDARY: Future key or identity differs"
                )
            fallback = self.source_fallback_target(key)
            validation_kind = "exact_future_dispatcher_key"
            target_evidence.update(
                future_index=candidates[0][0],
                future_target_validation_id=fallback.validation_id,
            )
        elif kind == "declared_cache_runtime_helper":
            validation_kind = "exact_hash_bound_helper_entry"
        target_body = {
            "cache_sha256": self.cache.sha256,
            "source_sha256": self.source_sha256,
            "runtime_sha256": self.runtime_sha256,
            "exit_kind": kind,
            "edge_id": edge_id,
            "key": key.as_record(),
            "instruction_code_offset": int(branch["instruction_code_offset"]),
            "target_code_offset": target_code_offset,
            **target_evidence,
        }
        target_identity = stable_digest(target_body)
        boundary_body = {
            "schema_version": MPROJ_RUNTIME_STATE_SCHEMA_VERSION,
            "boundary_version": "typed-runtime-boundary-v1",
            "exit_kind": kind,
            "edge_id": edge_id,
            "instruction_code_offset": int(branch["instruction_code_offset"]),
            "target_code_offset": target_code_offset,
            "key": key.as_record(),
            "target_identity": target_identity,
            "stop_rule": "after_decoded_edge_before_target_instruction",
            "validation_kind": validation_kind,
        }
        return MprojTypedBoundary(
            exit_kind=kind,
            edge_id=edge_id,
            instruction_code_offset=int(branch["instruction_code_offset"]),
            target_code_offset=target_code_offset,
            key=key,
            target_identity=target_identity,
            stop_rule="after_decoded_edge_before_target_instruction",
            validation_kind=validation_kind,
            boundary_id=stable_digest(boundary_body),
        )

    def _typed_boundary_from_record(
        self, record: dict[str, Any]
    ) -> MprojTypedBoundary:
        try:
            key_value = record["key"]
            key = MprojDispatchKey(
                int(str(key_value["guest_pc"]), 0),
                MprojIsaState(str(key_value["isa_state"])),
                int(key_value["bindings_index"]),
            )
            boundary = MprojTypedBoundary(
                exit_kind=str(record["exit_kind"]),
                edge_id=str(record["edge_id"]),
                instruction_code_offset=int(record["instruction_code_offset"]),
                target_code_offset=int(record["target_code_offset"]),
                key=key,
                target_identity=str(record["target_identity"]),
                stop_rule=str(record["stop_rule"]),
                validation_kind=str(record["validation_kind"]),
                boundary_id=str(record["boundary_id"]),
            )
        except (KeyError, TypeError, ValueError) as error:
            raise MprojCacheError("MPROJ_TYPED_BOUNDARY: invalid record") from error
        body = {key: value for key, value in boundary.as_record().items() if key != "boundary_id"}
        if stable_digest(body) != boundary.boundary_id:
            raise MprojCacheError("MPROJ_TYPED_BOUNDARY: stale boundary identity")
        return boundary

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
        projection: MprojBoundaryProjection,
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
            "boundary_projection": projection.as_record(),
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
            boundary_projection=projection,
            final_state=final,
            trace=tuple(trace),
            branch_trace=tuple(branches),
            fault=event.get("fault"),
            typed_exit=event["typed_exit"],
            writable_region_digests_before=before,
            writable_region_digests_after=after,
            run_id=stable_digest(body),
        )


def _typed_kind_for_cutpoint(kind: Any) -> str:
    value = str(getattr(kind, "value", kind))
    return {
        "pre_helper": "declared_cache_runtime_helper",
        "future_entry": "validated_future_entry",
        "runtime_prefix": "validated_runtime_prefix_boundary",
        "fault_restart": "decoded_guest_fault_boundary",
        "fragment_exit": "matched_guest_boundary",
        "unit_successor": "unit_successor",
        "native_return": "native_return_sentinel",
        "syscall": "typed_syscall_or_trap",
    }.get(value, value)


def _is_nzcv_read_to_x21(instruction: Any | None) -> bool:
    """Recognize the translator's FPSCR.NZCV publication instruction."""

    return bool(
        instruction is not None
        and instruction.mnemonic.lower() == "mrs"
        and instruction.op_str.replace(" ", "").lower() == "x21,nzcv"
    )


def _instruction_writes_nzcv(instruction: Any) -> bool:
    """Return whether one decoded A64 instruction replaces PSTATE.NZCV."""

    mnemonic = instruction.mnemonic.lower()
    operands = instruction.op_str.replace(" ", "").lower()
    return bool(
        getattr(instruction, "update_flags", False)
        or mnemonic in {"ccmn", "ccmp", "cmn", "cmp", "fcmp", "fcmpe", "tst"}
        or (mnemonic == "msr" and operands.startswith("nzcv,"))
    )


def _exit_reason_for_cutpoint(kind: Any) -> MprojExitReason:
    value = str(getattr(kind, "value", kind))
    if value == "pre_helper" or value == "runtime_prefix":
        return MprojExitReason.RUNTIME_HELPER
    if value == "future_entry":
        return MprojExitReason.FUTURE
    if value == "fault_restart":
        return MprojExitReason.FAULT_RESTART
    if value == "native_return":
        return MprojExitReason.RETURN
    if value == "syscall":
        return MprojExitReason.SYSCALL
    return MprojExitReason.FRAGMENT_EXIT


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


def _tracked_write_hook(
    _engine: Any,
    _access: int,
    address: int,
    size: int,
    _value: int,
    user_data: tuple[tuple[dict[str, Any], ...], set[str]],
) -> None:
    tracked, dirty = user_data
    end = address + size
    for region in tracked:
        region_start = int(region["start"])
        region_end = region_start + int(region["size"])
        if address < region_end and region_start < end:
            dirty.add(str(region["name"]))


def _tracked_digests_after(
    engine: Any,
    tracked: tuple[dict[str, Any], ...],
    before: tuple[dict[str, Any], ...],
    dirty: set[str],
) -> tuple[dict[str, Any], ...]:
    known = {str(item["name"]): str(item["sha256"]) for item in before}
    result = []
    for region in tracked:
        name = str(region["name"])
        digest = known[name]
        if name in dirty:
            data = bytes(engine.mem_read(int(region["start"]), int(region["size"])))
            digest = hashlib.sha256(data).hexdigest()
        result.append({**region, "sha256": digest})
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


def _native_ras_access(
    instruction: Any, engine: Any
) -> tuple[int, int, bool] | None:
    """Decode the pinned 16-byte x29 RAS load/store use chain."""

    try:
        import capstone

        memory_operands = [
            operand
            for operand in instruction.operands
            if operand.type == capstone.CS_OP_MEM
            and instruction.reg_name(operand.mem.base) in {"x29", "fp"}
        ]
    except (AttributeError, capstone.CsError):
        return None
    if not memory_operands:
        return None
    supported = bytes(instruction.bytes) in {
        bytes.fromhex("ae7b81a8"),
        bytes.fromhex("b07bffa9"),
        bytes.fromhex("b17bffa9"),
    }
    return _arm64_memory_effective_address(engine, instruction), 16, supported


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


def _concrete_memory_layout(
    state: MprojConcreteState,
) -> tuple[tuple[Any, ...], ...]:
    return tuple(
        (region.name, region.start, len(region.data), region.permissions)
        for region in state.memory
    )


def _arm_memory_effective_address(engine: Any, address: int, size: int) -> int:
    import capstone
    from unicorn import arm_const

    cpsr = int(engine.reg_read(arm_const.UC_ARM_REG_CPSR))
    mode = (
        capstone.CS_MODE_THUMB if cpsr & (1 << 5) else capstone.CS_MODE_ARM
    ) | capstone.CS_MODE_LITTLE_ENDIAN
    decoder = capstone.Cs(capstone.CS_ARCH_ARM, mode)
    decoder.detail = True
    instruction = next(
        decoder.disasm(bytes(engine.mem_read(address, size)), address), None
    )
    if instruction is None:
        raise MprojCacheError(
            "MPROJ_FAULT_SCENARIO_DECODE: guest instruction is not decoded"
        )
    return _decoded_memory_effective_address(
        engine, instruction, architecture="arm32"
    )


def _arm64_memory_effective_address(engine: Any, instruction: Any) -> int:
    return _decoded_memory_effective_address(
        engine, instruction, architecture="aarch64"
    )


def _unit_source_fault_address(
    state: MprojConcreteState,
    unit: Any,
    fault_id: str,
) -> int:
    """Evaluate the identity-bound paired source access from shared input."""

    access = next(
        (
            item
            for item in unit.memory_accesses
            if str(item.get("fault_id")) == fault_id
        ),
        None,
    )
    if access is None:
        raise MprojCacheError(
            "MPROJ_FAULT_SCENARIO_ADDRESS: paired access is missing"
        )
    address = access.get("source_address")
    if not isinstance(address, dict):
        raise MprojCacheError(
            "MPROJ_FAULT_SCENARIO_ADDRESS: paired source address is missing"
        )
    entry_equation = access.get("source_entry_address_equation")
    if isinstance(entry_equation, Mapping):
        value = int(entry_equation.get("constant", 0))
        for name, coefficient in (
            entry_equation.get("coefficients") or {}
        ).items():
            index = _arm_gpr_index(str(name))
            if index is None:
                raise MprojCacheError(
                    "MPROJ_FAULT_SCENARIO_ADDRESS: entry equation register is unsupported"
                )
            value += state.boundary.gpr_r0_r14[index] * int(coefficient)
        return value & 0xFFFF_FFFF
    absolute = address.get("absolute")
    if absolute is not None:
        if not isinstance(absolute, int) or not 0 <= absolute <= 0xFFFF_FFFF:
            raise MprojCacheError(
                "MPROJ_FAULT_SCENARIO_ADDRESS: paired absolute address is invalid"
            )
        return absolute
    base = _arm_gpr_index(str(address.get("base", "")))
    index_name = address.get("index")
    index = _arm_gpr_index(str(index_name)) if index_name is not None else None
    if base is None or (index_name is not None and index is None):
        raise MprojCacheError(
            "MPROJ_FAULT_SCENARIO_ADDRESS: paired source register is unsupported"
        )
    registers = state.boundary.gpr_r0_r14
    value = registers[base] + int(address.get("displacement", 0))
    if index is not None:
        indexed = registers[index] * int(address.get("scale", 1))
        shift = int(address.get("shift_value", 0))
        shift_type = int(address.get("shift_type", 0))
        if shift:
            if shift_type not in {0, 2}:
                raise MprojCacheError(
                    "MPROJ_FAULT_SCENARIO_ADDRESS: paired source shift is unsupported"
                )
            indexed <<= shift
        value += indexed
    return value & 0xFFFF_FFFF


def _unit_fault_is_atomic(unit: Any, fault_id: str) -> bool:
    """Return whether a declared fault clears architectural exclusivity."""

    return any(
        str(item.get("fault_id")) == fault_id
        and str(item.get("semantic_kind", "ordinary"))
        in {"exclusive-read", "exclusive-write", "atomic-rmw"}
        for item in unit.memory_accesses
    )


def _typed_unit_fault_projection(unit: Any, fault_id: str) -> dict[str, Any]:
    """Project restart, earlier events, writeback, and monitor as one result."""

    selected = next(
        (
            item
            for item in unit.memory_accesses
            if str(item.get("fault_id")) == fault_id
        ),
        None,
    )
    if selected is None:
        raise MprojCacheError("MPROJ_FAULT_PROJECTION: selected event is missing")
    ordinal = int(selected.get("access_event_ordinal", -1))
    earlier = tuple(
        str(item["access_id"])
        for item in unit.memory_accesses
        if int(item.get("access_event_ordinal", -1)) < ordinal
    )
    body = {
        "projection_version": "typed-fault-restart-v1",
        "fault_id": fault_id,
        "selected_event_ordinal": ordinal,
        "restart_guest_pc": str(selected["source_guest_pc"]),
        "restart_sequence_length": int(
            selected.get("fault_restart_sequence_length", 0)
        ),
        "earlier_legal_event_ids": list(earlier),
        "memory_effect_policy": "preserve_completed_events_only",
        "writeback_policy": (
            "architectural_partial_completion"
            if selected.get("source_writeback")
            else "none"
        ),
        "exclusive_monitor_state": (
            "cleared"
            if str(selected.get("semantic_kind", "ordinary"))
            in {"exclusive-read", "exclusive-write", "atomic-rmw"}
            else "unchanged"
        ),
    }
    return {**body, "projection_id": stable_digest(body)}


def _predicated_memory_trace_record(
    access: Mapping[str, Any], *, taken: bool, architecture: str
) -> dict[str, Any]:
    desired = "taken" if taken else "not_taken"
    outcome = next(
        (
            item
            for item in access.get("predicate_outcomes", ())
            if str(item.get("outcome")) == desired
        ),
        None,
    )
    if outcome is None:
        raise MprojCacheError("MPROJ_MEMORY_PREDICATE: outcome contract is missing")
    return {
        "kind": "predicated_memory_outcome",
        "architecture": architecture,
        "source_guest_pc": str(access["source_guest_pc"]),
        "cache_instruction_offset": int(access["cache_instruction_offset"]),
        "condition": str(access["source_condition"]),
        "outcome": desired,
        "outcome_id": str(outcome["outcome_id"]),
    }


def _emulate_a64_atomic_rmw(engine: Any, instruction: Any) -> bool:
    """Execute the admitted A64 CAS/SWP subset when Unicorn lacks LSE.

    The verification builder has already paired this instruction with one
    typed ARM atomic-RMW event.  This helper implements only the architectural
    scalar register forms decoded by that contract; vector, pair, malformed,
    or writeback forms remain unsupported and execute fail-closed in Unicorn.
    """

    import capstone
    from unicorn import arm64_const

    mnemonic = instruction.mnemonic.lower()
    if not mnemonic.startswith(("cas", "swp")):
        return False
    registers = [
        operand
        for operand in instruction.operands
        if operand.type == capstone.CS_OP_REG
    ]
    memory = [
        operand
        for operand in instruction.operands
        if operand.type == capstone.CS_OP_MEM
    ]
    if len(registers) != 2 or len(memory) != 1 or getattr(instruction, "writeback", False):
        return False
    names = [instruction.reg_name(item.reg).lower() for item in registers]
    if any(not name.startswith(("w", "x")) or not name[1:].isdigit() for name in names):
        return False
    width = (
        1
        if mnemonic.endswith("b")
        else 2
        if mnemonic.endswith("h")
        else 8
        if names[0].startswith("x")
        else 4
    )
    if any(name.startswith("x") != (width == 8) for name in names):
        return False

    def register_id(name: str) -> int:
        prefix = "X" if name.startswith("x") else "W"
        return getattr(arm64_const, f"UC_ARM64_REG_{prefix}{int(name[1:])}")

    address = _arm64_memory_effective_address(engine, instruction)
    old = int.from_bytes(bytes(engine.mem_read(address, width)), "little")
    first = int(engine.reg_read(register_id(names[0]))) & ((1 << (width * 8)) - 1)
    second = int(engine.reg_read(register_id(names[1]))) & ((1 << (width * 8)) - 1)
    if mnemonic.startswith("swp"):
        engine.mem_write(address, first.to_bytes(width, "little"))
        engine.reg_write(register_id(names[1]), old)
    else:
        if old == first:
            engine.mem_write(address, second.to_bytes(width, "little"))
        engine.reg_write(register_id(names[0]), old)
    engine.reg_write(
        arm64_const.UC_ARM64_REG_PC,
        CACHE_BASE + instruction.address + instruction.size,
    )
    return True


def _materialize_cache_access_live_in(
    engine: Any,
    instruction: Any,
    *,
    semantic_address: int,
) -> dict[str, Any] | None:
    """Materialize a proved cache scratch address at an internal unit entry."""

    import capstone

    operands = [
        item for item in instruction.operands if item.type == capstone.CS_OP_MEM
    ]
    if len(operands) != 1:
        return None
    memory = operands[0].mem
    base_name = instruction.reg_name(memory.base).lower() if memory.base else ""
    # x0-x15 are architectural guest bindings and may not be overwritten.
    # Only translator scratch registers with a simple base+displacement shape
    # are reconstructible at this cutpoint.
    if base_name not in {"x16", "x17", "x18", "x19"} or memory.index:
        return None
    value = (semantic_address - int(memory.disp)) & 0xFFFF_FFFF_FFFF_FFFF
    from unicorn import arm64_const

    register = getattr(arm64_const, f"UC_ARM64_REG_{base_name.upper()}")
    prior = int(engine.reg_read(register))
    engine.reg_write(register, value)
    observed = _arm64_memory_effective_address(engine, instruction)
    if observed != semantic_address:
        raise MprojCacheError(
            "MPROJ_UNIT_CACHE_LIVE_IN: reconstructed access address differs"
        )
    body = {
        "method": "paired_first_access_scratch_reconstruction_v1",
        "cache_instruction_offset": instruction.address,
        "cache_base_register": base_name,
        "prior_value": f"0x{prior:x}",
        "materialized_value": f"0x{value:x}",
        "semantic_address": f"0x{semantic_address:x}",
    }
    return {**body, "materialization_id": stable_digest(body)}


def _arm_gpr_index(name: str) -> int | None:
    normalized = {
        "sb": "r9",
        "sl": "r10",
        "fp": "r11",
        "ip": "r12",
        "sp": "r13",
        "lr": "r14",
    }.get(name.lower(), name.lower())
    if normalized.startswith("r") and normalized[1:].isdigit():
        index = int(normalized[1:])
        return index if 0 <= index <= 14 else None
    return None


def _decoded_memory_effective_address(
    engine: Any, instruction: Any, *, architecture: str
) -> int:
    import capstone

    operands = [
        item for item in instruction.operands if item.type == capstone.CS_OP_MEM
    ]
    if len(operands) != 1:
        raise MprojCacheError(
            "MPROJ_FAULT_SCENARIO_ADDRESS: expected one memory operand"
        )
    memory = operands[0].mem
    value = int(memory.disp)
    if memory.base:
        value += _read_named_unicorn_register(
            engine, instruction.reg_name(memory.base), architecture=architecture
        )
    if memory.index:
        index = _read_named_unicorn_register(
            engine, instruction.reg_name(memory.index), architecture=architecture
        )
        shift = getattr(operands[0], "shift", None)
        if shift is not None and int(getattr(shift, "value", 0)):
            index <<= int(shift.value)
        value += index
    mask = 0xFFFF_FFFF if architecture == "arm32" else 0xFFFF_FFFF_FFFF_FFFF
    return value & mask


def _read_named_unicorn_register(
    engine: Any, name: str, *, architecture: str
) -> int:
    normalized = name.upper()
    if architecture == "aarch64":
        from unicorn import arm64_const

        aliases = {"FP": "X29", "LR": "X30", "WSP": "SP"}
        normalized = aliases.get(normalized, normalized)
        register = getattr(arm64_const, f"UC_ARM64_REG_{normalized}", None)
    else:
        from unicorn import arm_const

        aliases = {"SB": "R9", "SL": "R10", "FP": "R11", "IP": "R12"}
        normalized = aliases.get(normalized, normalized)
        register = getattr(arm_const, f"UC_ARM_REG_{normalized}", None)
    if register is None:
        raise MprojCacheError(
            "MPROJ_FAULT_SCENARIO_ADDRESS: unsupported address register"
        )
    return int(engine.reg_read(register))


def _sha256(name: str, value: str) -> None:
    if len(value) != 64:
        raise MprojCacheError(f"MPROJ_EMULATOR_IDENTITY: invalid {name} SHA-256")
    try:
        int(value, 16)
    except ValueError as error:
        raise MprojCacheError(
            f"MPROJ_EMULATOR_IDENTITY: invalid {name} SHA-256"
        ) from error
        if paired_exit_automaton is not None and (
            paired_exit_automaton.unit.cache_sha256 != self.cache.sha256
            or paired_exit_automaton.unit.source_sha256 != self.source_sha256
            or paired_exit_automaton.unit.runtime_sha256 != self.runtime_sha256
            or paired_exit_automaton.unit.owner_fragment_index != target.fragment_index
        ):
            raise MprojCacheError("MPROJ_EXIT_AUTOMATON: cache runner identity is stale")

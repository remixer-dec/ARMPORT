"""Hash-bound ARM32 and cached-AArch64 Unicorn boundary runners."""

from __future__ import annotations

import copy
import hashlib
import re
import struct
import subprocess
from collections import defaultdict
from collections.abc import Mapping
from dataclasses import dataclass, field, replace
from functools import lru_cache
from pathlib import Path
from typing import TYPE_CHECKING, Any

from .io import sha256_file, stable_digest
from .mproj_unicorn_resources import _OwnedEngine, _engine_attempt, _measured, UnicornMeasurements
from .mproj_address_equations import source_entry_address_equation
from .mproj_bindings import (
    MprojDecodedBindingProfile,
    decode_all_mproj_binding_profiles,
    decode_mproj_binding_profile,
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
from .mproj_flag_ownership import (
    source_fp_immediate_transfer_ordinals,
    source_fp_compare_transfer_index,
    source_fp_compare_transfer_plan,
)
from .mproj_cfg import (
    _arm_branch_condition,
    _predicated_effect_condition,
    _predicated_effect_outcome,
)
from .mproj_block_anchors import mproj_unit_entry_anchor_claim_matches
from .mproj_fp_semantics import normalize_mproj_fp_mnemonic
from .mproj_entry_contracts import (
    MprojEntryContractError,
    entry_equation_is_unit_invariant as _entry_equation_is_unit_invariant,
    entry_register_materialization_plan,
    entry_register_materializations_match,
    entry_state_materialization_plan,
    entry_state_materializations_match,
    recovered_loop_entry_equation_is_proven as _loop_equation_is_proven,
    source_access_has_linear_entry_prefix as _access_has_linear_prefix,
    unit_allows_recovered_entry_equations as _unit_allows_recovered_equations,
)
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
from .mproj_runtime_contracts import (
    MprojImmutableLiteralContract,
    MprojRuntimeRegisterContract,
    MprojRuntimeSlotContract,
    build_mproj_unit_guest_q_register_contract,
    build_mproj_readonly_runtime_slot_records,
)
from .mproj_verification_ir import (
    MprojCutpointKind,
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
    "unicorn-boundary-core-v106-unit-completion-projection"
)
MPROJ_ARM32_STATUS_PROJECTION_VERSION = "arm32-q-ge-livein-v1"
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
NATIVE_REPAIR_STEP_BASE = NATIVE_REPAIR_BASE + 0x3000
NATIVE_REPAIR_STEP_DONE = NATIVE_REPAIR_BASE + 0xF000
NATIVE_REPAIR_STATE_BASE = 0x0000_0200_0050_0000
NATIVE_REGION_SIZE = 0x1_0000
NATIVE_RAS_ENTRY_SIZE = 16
NATIVE_RAS_MAX_ENTRIES = 2
NATIVE_RAS_LIMIT = NATIVE_RAS_BASE + NATIVE_RAS_ENTRY_SIZE * NATIVE_RAS_MAX_ENTRIES
_ZERO_NATIVE_REGION = bytes(NATIVE_REGION_SIZE)
_NATIVE_CONTEXT_IMAGE = bytes(
    (position * 37 + 11) & 0xFF for position in range(NATIVE_REGION_SIZE)
)
_ARM_CPSR_Q = 1 << 27
_ARM_CPSR_GE_MASK = 0x000F_0000


def mproj_cpsr_with_q(cpsr: int, *, set_q: bool) -> int:
    """Set the architectural ARM CPSR.Q bit without disturbing other state."""

    value = int(cpsr) & 0xFFFF_FFFF
    return (value | _ARM_CPSR_Q) if set_q else (value & ~_ARM_CPSR_Q)


def mproj_cpsr_with_ge(cpsr: int, ge: int) -> int:
    """Replace the architectural ARM CPSR.GE[3:0] field."""

    if not 0 <= int(ge) <= 0xF:
        raise MprojCacheError("MPROJ_CPSR_GE: value is outside four bits")
    return (int(cpsr) & ~_ARM_CPSR_GE_MASK) | (int(ge) << 16)


def _guest_q_contract_for_unit(
    unit: Any,
    *,
    cache: MprojCache | None = None,
) -> MprojRuntimeRegisterContract | None:
    """Validate the one exact x19/CPSR.Q projection carried by a unit."""

    records = tuple(
        item
        for item in unit.normalized_effects
        if item.get("kind") == "runtime_register_semantic_projection"
    )
    if not records:
        return (
            build_mproj_unit_guest_q_register_contract(
                cache=cache,
                runtime_sha256=unit.runtime_sha256,
                unit=unit,
            )
            if cache is not None
            else None
        )
    if len(records) != 1:
        raise MprojCacheError(
            "MPROJ_RUNTIME_REGISTER_CONTRACT: ambiguous unit projection"
        )
    contract = MprojRuntimeRegisterContract.from_record(records[0])
    if (
        contract.cache_sha256 != unit.cache_sha256
        or contract.runtime_sha256 != unit.runtime_sha256
        or contract.owner_fragment_index != unit.owner_fragment_index
        or any(
            not unit.cache_start <= offset < unit.cache_end
            for offset in contract.instruction_offsets
        )
    ):
        raise MprojCacheError(
            "MPROJ_RUNTIME_REGISTER_CONTRACT: unit projection is stale"
        )
    return contract


def _validate_fp_transfer_cache_shape(
    unit: Any,
    decoded: Mapping[int, Any],
    transfer_plan: Any | None,
) -> dict[int, int]:
    """Require exact source/cache compare signaling and precision ownership."""

    source_compares = tuple(
        effect
        for effect in unit.normalized_effects
        if effect.get("side") == "arm32_source"
        and str(effect.get("mnemonic", "")).lower().startswith(
            ("vcmp.", "vcmpe.")
        )
        and {
            str(item).lower() for item in effect.get("register_writes", ())
        }
        & {"fpscr", "fpscr_nzcv"}
    )
    cache_compares = tuple(
        instruction
        for offset, instruction in sorted(decoded.items())
        if unit.cache_start <= offset < unit.cache_end
        and instruction.mnemonic.lower() in {"fcmp", "fcmpe"}
    )
    if (
        (transfer_plan is not None
         and len(source_compares) != transfer_plan.source_compare_count)
        or len(cache_compares) != len(source_compares)
    ):
        raise MprojCacheError(
            "MPROJ_FP_FLAG_OWNERSHIP: source/cache compare count differs"
        )
    for source, cache_instruction in zip(source_compares, cache_compares):
        source_mnemonic = str(source.get("mnemonic", "")).lower()
        expected_cache_mnemonic = (
            "fcmpe" if source_mnemonic.startswith("vcmpe.") else "fcmp"
        )
        precision = source_mnemonic.rsplit(".", 1)[-1]
        register_prefix = {"f32": "s", "f64": "d"}.get(precision)
        operands = tuple(
            item.strip().lower()
            for item in cache_instruction.op_str.split(",")
        )
        if (
            cache_instruction.mnemonic.lower() != expected_cache_mnemonic
            or register_prefix is None
            or len(operands) != 2
            or not operands[0].startswith(register_prefix)
            or not (
                operands[1].startswith(register_prefix)
                or operands[1] in {"#0", "#0.0"}
            )
        ):
            raise MprojCacheError(
                "MPROJ_FP_FLAG_OWNERSHIP: compare signaling or precision differs"
            )
    return {
        int(instruction.address): ordinal
        for ordinal, instruction in enumerate(cache_compares)
    }


def _readonly_runtime_slot_offsets_for_unit(
    unit: Any, cache: MprojCache
) -> frozenset[int]:
    """Validate exact generated slot records before allowing context loads."""

    records = tuple(
        item
        for item in unit.normalized_effects
        if item.get("kind") == "runtime_context_slot"
    )
    if not records:
        return frozenset()
    for record in records:
        contract = MprojRuntimeSlotContract.from_record(record)
        if (
            contract.runtime_sha256 != unit.runtime_sha256
            or contract.access_class != "read"
            or contract.semantic_source != "opaque_runtime_token"
        ):
            raise MprojCacheError(
                "MPROJ_RUNTIME_SLOT_CONTRACT: unit slot is stale or stateful"
            )
    expected = build_mproj_readonly_runtime_slot_records(
        cache=cache,
        fragment_index=unit.owner_fragment_index,
        runtime_sha256=unit.runtime_sha256,
        cache_start=unit.cache_start,
        cache_end=unit.cache_end,
    )
    if records != expected:
        raise MprojCacheError(
            "MPROJ_RUNTIME_SLOT_CONTRACT: unit slot use chain differs"
        )
    return frozenset(
        int(offset)
        for record in records
        for offset in record.get("cache_instruction_offsets", ())
    )


def _finite_resolver_for_unit(unit: Any) -> dict[str, Any] | None:
    record = unit.pairing_proof.get("state_bound_resolver")
    if not isinstance(record, dict):
        return None
    if (
        record.get("collision_policy") != "single_slot_zero_or_exact_key_v1"
        or record.get("paths") != ["cached", "uncached"]
    ):
        return None
    try:
        key = MprojDispatchKey.create(
            guest_pc=int(str(record["selected_key"]["guest_pc"]), 0),
            isa_state=str(record["selected_key"]["isa_state"]),
            bindings_index=int(record["selected_key"]["bindings_index"]),
        )
        target = int(record["cached_target_code_offset"])
    except (KeyError, TypeError, ValueError):
        return None
    return {"key": key, "target_code_offset": target}


@dataclass(frozen=True, slots=True)
class MprojConcreteMemoryRegion:
    name: str
    start: int
    data: bytes
    permissions: str = "rw"

    _content_digest: str = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "data", bytes(self.data))
        if not self.name or not self.data:
            raise MprojCacheError("MPROJ_EMULATOR_MEMORY: named data is required")
        if self.start < 0 or self.start + len(self.data) > 0x1_0000_0000:
            raise MprojCacheError("MPROJ_EMULATOR_MEMORY: region is outside ARM32")
        if not self.permissions or any(value not in "rwx" for value in self.permissions):
            raise MprojCacheError("MPROJ_EMULATOR_MEMORY: invalid permissions")

        object.__setattr__(self, "_content_digest", hashlib.sha256(self.data).hexdigest())

    @property
    def sha256(self) -> str:
        return self._content_digest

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
        object.__setattr__(self, "data", bytes(self.data))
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
    runtime_resolver_cached: bool | None = None
    _state_identity: str | None = field(default=None, init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        # Own the only sequence inputs in the boundary contract. Its remaining
        # fields are frozen records containing scalars, never mutable mappings.
        boundary = replace(
            self.boundary,
            gpr_r0_r14=tuple(self.boundary.gpr_r0_r14),
            ras=tuple(self.boundary.ras),
            memory=tuple(self.boundary.memory),
            thread=replace(self.boundary.thread,
                           pending_signals=tuple(self.boundary.thread.pending_signals)),
        )
        object.__setattr__(self, "boundary", boundary)
        object.__setattr__(self, "vector_image", bytes(self.vector_image))
        object.__setattr__(self, "memory", tuple(self.memory))
        object.__setattr__(self, "elf_memory_patches", tuple(self.elf_memory_patches))
        self._validate_content()

    def _validate_content(self) -> None:
        if len(self.vector_image) != 256:
            raise MprojCacheError(
                "MPROJ_EMULATOR_VECTOR: canonical image must contain 256 bytes"
            )
        if _vector_image_digest(self.vector_image) != (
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
        if self._state_identity is None:
            object.__setattr__(self, "_state_identity", stable_digest(self.as_record()))
        return self._state_identity

    def as_record(self, *, include_data: bool = False) -> dict[str, Any]:
        record = {
            "boundary": self.boundary.as_record(),
            "vector_image_sha256": _vector_image_digest(self.vector_image),
            "vector_image_hex": self.vector_image.hex() if include_data else None,
            "memory": [
                item.as_record(include_data=include_data) for item in self.memory
            ],
            "elf_memory_patches": [
                item.as_record(include_data=include_data)
                for item in self.elf_memory_patches
            ],
        }
        if self.runtime_resolver_cached is not None:
            record["runtime_resolver_cached"] = self.runtime_resolver_cached
        return record


@lru_cache(maxsize=128)
def _vector_image_digest(image: bytes) -> str:
    return hashlib.sha256(image).hexdigest()


@dataclass(frozen=True, slots=True)
class _MprojConcreteStateDraft:
    """Private materializer value: ordered checks now, one owned seal at exit."""
    boundary: MprojBoundaryState
    vector_image: bytes
    memory: tuple[MprojConcreteMemoryRegion, ...]
    elf_memory_patches: tuple[MprojConcreteMemoryPatch, ...] = ()
    runtime_resolver_cached: bool | None = None

    def __post_init__(self):
        MprojConcreteState._validate_content(self)

    def seal(self) -> MprojConcreteState:
        return MprojConcreteState(self.boundary, self.vector_image, self.memory,
                                  self.elf_memory_patches, self.runtime_resolver_cached)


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

    _trace_digest: str | None = field(default=None, init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "trace", tuple(self.trace))

    @property
    def trace_sha256(self) -> str:
        if self._trace_digest is None:
            object.__setattr__(self, "_trace_digest", stable_digest(list(self.trace)))
        return self._trace_digest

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
        self.measurements = UnicornMeasurements()
        self._attempt_engines = None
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
        elf_pages: dict[int, bytes | bytearray] = {}
        elf_permissions: dict[int, int] = {}
        for region in self.elf_regions:
            _add_page_region(
                elf_pages, elf_permissions, start=region.start, data=region.data,
                memory_size=region.memory_size, permissions=region.permissions,
                materialize_zero_fill=False,
            )
        self._elf_page_templates = {page: bytes(data) for page, data in elf_pages.items()}
        self._elf_page_permissions = elf_permissions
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
        self._fragment_owner_targets: dict[int, MprojDispatchTarget] = {}
        for key in self.dispatcher.fragment_keys:
            target = self.dispatcher.require(key)
            self._targets_by_offset.setdefault(target.code_offset, []).append(target)
            self._fragment_owner_targets.setdefault(target.fragment_index, target)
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
        self._corrected_source_effects_cache: dict[
            str, tuple[dict[str, Any], ...]
        ] = {}
        self._prepared_source_accesses_cache: dict[
            str, tuple[dict[str, Any], ...]
        ] = {}
        self._prepared_source_accesses_by_offset: dict[
            str, dict[int, tuple[dict[str, Any], ...]]
        ] = {}
        self._prepared_source_accesses_by_fault: dict[
            str, dict[str, dict[str, Any]]
        ] = {}
        self._prepared_source_access_owners: dict[
            str, tuple[tuple[Any, ...], tuple[Any, ...]]
        ] = {}
        self._persisted_source_access_equations: dict[str, frozenset[str]] = {}
        for index, future in enumerate(cache.futures):
            key = MprojDispatchKey.from_guest_id(
                future.guest_id, future.bindings_index
            )
            self._futures_by_offset.setdefault(
                future.code_offset_instructions * 4, []
            ).append((index, key))
        self.ras_manifest = self._build_ras_manifest()
        self.ras_manifest_id = str(self.ras_manifest["manifest_id"])

    def _own_engine(self, engine: Any) -> _OwnedEngine:
        budget = getattr(self, "_gc_engine_budget", 16)
        if self.measurements.counts["engines_created"] and self.measurements.counts["engines_created"] % budget == 0:
            self.measurements.collect()
        owned = _OwnedEngine(engine, self.measurements)
        self._attempt_engines.append(owned)
        return owned

    def reset_unit_execution_state(self) -> None:
        """Discard mutable Unicorn state at a verification-unit boundary."""

        # A campaign may accept hundreds of cached units between two concrete
        # executions.  Mutable engine mappings, overlays, and dirty-region
        # bookkeeping must never make the latter depend on an earlier unit's
        # execution order.  Immutable disassembly and semantic caches remain
        # valid across units and are intentionally retained.
        self._arm_engines.clear()
        self._arm_dirty_regions.clear()
        self._arm_overlay_regions.clear()
        self._cache_engine = None
        self._cache_dirty_regions.clear()
        self._cache_overlay_regions.clear()

    @property
    def directed_writable_elf_ranges(self) -> tuple[tuple[int, int], ...]:
        """Return exact ARM32 writable mappings admitted for directed inputs."""

        return tuple(
            (region.start, region.start + region.memory_size)
            for region in self.elf_regions
            if "w" in region.permissions
        )

    @property
    def directed_immutable_elf_regions(self) -> tuple[tuple[int, bytes], ...]:
        """Return exact file-backed bytes from non-writable ARM32 mappings."""

        return tuple(
            (region.start, region.data)
            for region in self.elf_regions
            if "w" not in region.permissions and region.data
        )

    def corrected_source_effects(self, unit: Any) -> tuple[dict[str, Any], ...]:
        """Restore source details omitted by normalized Capstone records."""

        cached = self._corrected_source_effects_cache.get(unit.unit_id)
        if cached is not None:
            return cached
        import capstone

        corrected: list[dict[str, Any]] = []
        for original in unit.normalized_effects:
            effect = copy.deepcopy(dict(original))
            if effect.get("side") != "arm32_source":
                corrected.append(effect)
                continue
            guest_pc = int(str(effect.get("guest_pc", 0)), 0)
            size = int(effect.get("size", 0))
            region = next(
                (
                    item
                    for item in self.elf_regions
                    if item.start <= guest_pc
                    and guest_pc + size <= item.start + len(item.data)
                ),
                None,
            )
            if region is None or size not in {2, 4}:
                corrected.append(effect)
                continue
            mode = (
                capstone.CS_MODE_THUMB
                if effect.get("isa_state") == "thumb"
                else capstone.CS_MODE_ARM
            ) | capstone.CS_MODE_LITTLE_ENDIAN
            decoder = capstone.Cs(capstone.CS_ARCH_ARM, mode)
            decoder.detail = True
            offset = guest_pc - region.start
            instruction = next(
                decoder.disasm(region.data[offset:offset + size], guest_pc), None
            )
            decoded_memory = tuple(
                operand
                for operand in (instruction.operands if instruction else ())
                if operand.type == capstone.CS_OP_MEM
            )
            recorded_memory = tuple(
                operand
                for operand in effect.get("operands") or ()
                if operand.get("type") == "memory"
            )
            if len(decoded_memory) == len(recorded_memory) == 1:
                recorded_memory[0]["scale"] = (
                    -1 if bool(decoded_memory[0].subtracted) else 1
                ) * int(getattr(decoded_memory[0].mem, "scale", 1) or 1)
                effect["post_index"] = bool(
                    getattr(instruction, "post_index", False)
                )
            mnemonic = str(effect.get("mnemonic", "")).lower()
            operands = tuple(effect.get("operands") or ())
            if (
                effect.get("isa_state") == "arm"
                and size == 4
                and mnemonic
                in {"ands", "bics", "eors", "mvns", "orrs", "teq", "tst"}
                and operands
                and operands[-1].get("type") == "immediate"
            ):
                word = int.from_bytes(
                    region.data[offset:offset + size], "little"
                )
                if not word & (1 << 25):
                    raise MprojCacheError(
                        "MPROJ_SEMANTIC_REPAIR: logical immediate encoding is inconsistent"
                    )
                rotate = (word >> 8) & 0xF
                effect["logical_immediate_carry"] = (
                    "preserve"
                    if rotate == 0
                    else int(bool(int(operands[-1]["value"]) & 0x8000_0000))
                )
            corrected.append(effect)
        result = tuple(corrected)
        self._corrected_source_effects_cache[unit.unit_id] = result
        return result

    def _prepare_source_access(
        self, unit: Any, access: Mapping[str, Any]
    ) -> dict[str, Any]:
        value = copy.deepcopy(dict(access))
        effect = next(
            (
                item
                for item in self.corrected_source_effects(unit)
                if item.get("effect_id") == value.get("source_effect_id")
            ),
            None,
        )
        operands = tuple(effect.get("operands") or ()) if effect else ()
        memory = next(
            (item for item in operands if item.get("type") == "memory"), None
        )
        address = value.get("source_address")
        if not isinstance(address, Mapping):
            return value
        if isinstance(memory, Mapping):
            decoded_scale = int(memory.get("scale", 1))
        else:
            decoded_scale = int(address.get("scale", 1))
        if (
            isinstance(memory, Mapping)
            and address.get("index") is not None
            and int(address.get("scale", 1)) != decoded_scale
        ):
            value["source_address"] = {**address, "scale": decoded_scale}
        equation = source_entry_address_equation(
            effects=self.corrected_source_effects(unit),
            source_effect_id=str(value.get("source_effect_id", "")),
            address=value["source_address"],
        )
        if equation is not None:
            value["source_entry_address_equation"] = equation
        return value

    def prepared_source_accesses(
        self, unit: Any
    ) -> tuple[Mapping[str, Any], ...]:
        """Return detached unit-scoped corrected descriptors."""

        cached = self._prepared_source_accesses_cache.get(unit.unit_id)
        if cached is not None:
            owner = self._prepared_source_access_owners[unit.unit_id]
            current_owner = (
                tuple(unit.normalized_effects),
                tuple(unit.memory_accesses),
            )
            if owner != current_owner:
                raise MprojCacheError(
                    "MPROJ_SOURCE_ACCESS: unit identity ownership differs"
                )
            self.measurements.counts["source_access_preparation_hits"] += 1
            return copy.deepcopy(cached)
        self.measurements.counts["source_access_preparation_misses"] += 1
        with self.measurements.phase("source_access_preparation"):
            prepared = tuple(
                self._prepare_source_access(unit, access)
                for access in unit.memory_accesses
            )
            by_offset: dict[int, list[dict[str, Any]]] = {}
            by_fault: dict[str, dict[str, Any]] = {}
            for access in prepared:
                by_offset.setdefault(
                    int(access.get("cache_instruction_offset", -1)), []
                ).append(access)
                fault_id = str(access.get("fault_id", ""))
                if fault_id:
                    if fault_id in by_fault:
                        raise MprojCacheError(
                            "MPROJ_FAULT_SCENARIO_ADDRESS: duplicate fault ID"
                        )
                    by_fault[fault_id] = access
            self._prepared_source_accesses_cache[unit.unit_id] = prepared
            self._prepared_source_access_owners[unit.unit_id] = copy.deepcopy((
                tuple(unit.normalized_effects),
                tuple(unit.memory_accesses),
            ))
            self._prepared_source_accesses_by_offset[unit.unit_id] = {
                offset: tuple(accesses)
                for offset, accesses in by_offset.items()
            }
            self._prepared_source_accesses_by_fault[unit.unit_id] = by_fault
            self._persisted_source_access_equations[unit.unit_id] = frozenset(
                str(access.get("fault_id", ""))
                for access in unit.memory_accesses
                if isinstance(
                    access.get("source_entry_address_equation"), Mapping
                )
            )
            self.measurements.counts[
                "source_access_descriptors_prepared"
            ] += len(prepared)
        return copy.deepcopy(prepared)

    def prepared_source_accesses_at_offset(
        self, unit: Any, cache_instruction_offset: int
    ) -> tuple[Mapping[str, Any], ...]:
        """Return corrected descriptors for one cache instruction in event order."""

        self.prepared_source_accesses(unit)
        return copy.deepcopy(
            self._prepared_source_accesses_by_offset[unit.unit_id].get(
                cache_instruction_offset, ()
            )
        )

    def prepared_source_access_for_fault(
        self, unit: Any, fault_id: str
    ) -> Mapping[str, Any]:
        """Return one corrected descriptor selected by its admitted fault ID."""

        self.prepared_source_accesses(unit)
        try:
            return copy.deepcopy(
                self._prepared_source_accesses_by_fault[unit.unit_id][fault_id]
            )
        except KeyError:
            raise MprojCacheError(
                "MPROJ_FAULT_SCENARIO_ADDRESS: paired access is missing"
            ) from None

    def source_access_equation_was_persisted(
        self, unit: Any, fault_id: str
    ) -> bool:
        """Report whether the admitted descriptor carried its entry equation."""

        self.prepared_source_accesses(unit)
        return fault_id in self._persisted_source_access_equations[unit.unit_id]

    def corrected_source_access(
        self, unit: Any, access: Mapping[str, Any]
    ) -> dict[str, Any]:
        """Return a mutable copy of one prepared legacy unit descriptor."""

        fault_id = str(access.get("fault_id", ""))
        if fault_id:
            prepared = self.prepared_source_access_for_fault(unit, fault_id)
            return copy.deepcopy(dict(prepared))
        return self._prepare_source_access(unit, access)

    def source_fault_address(
        self, state: MprojConcreteState, unit: Any, fault_id: str
    ) -> int:
        corrected = self.prepared_source_access_for_fault(unit, fault_id)
        equation_was_persisted = self.source_access_equation_was_persisted(
            unit, fault_id
        )
        recovered = corrected.get("source_entry_address_equation")
        if (
            unit.pairing_proof.get("loop_backedge")
            and not equation_was_persisted
            and not (
                isinstance(recovered, Mapping)
                and _loop_equation_is_proven(
                    unit, recovered
                )
            )
        ):
            # A recovered first-pass equation is not loop-invariant evidence.
            # Preserve the legacy architectural address unless the unit stored
            # the equation as part of its admitted provenance.
            corrected = {
                key: value
                for key, value in corrected.items()
                if key != "source_entry_address_equation"
            }
        return _unit_source_fault_address(
            state,
            unit,
            fault_id,
            access_override=corrected,
            effects_override=self.corrected_source_effects(unit),
            equation_is_persisted=equation_was_persisted,
        )

    def materialize_unit_entry_loads(
        self, engine: Any, state: MprojConcreteState, unit: Any
    ) -> None:
        """Install validated per-load SSA values in the active engine image."""

        writes: dict[int, bytes] = {}
        directed_patches = tuple(
            patch
            for patch in state.elf_memory_patches
            if patch.name.startswith("directed_elf_u32_")
        )
        for original, access in zip(
            unit.memory_accesses, self.prepared_source_accesses(unit), strict=True
        ):
            equation = access.get("source_entry_address_equation")
            if (
                unit.pairing_proof.get("loop_backedge")
                and not isinstance(
                    original.get("source_entry_address_equation"), Mapping
                )
                and not (
                    isinstance(equation, Mapping)
                    and _loop_equation_is_proven(
                        unit, equation
                    )
                )
            ):
                continue
            if not isinstance(equation, Mapping):
                continue
            try:
                load_values = _validate_entry_load_materializations(
                    state, equation
                )
            except _MprojEntryLoadAlias:
                # The equation applies only while earlier stores preserve its
                # load value. Retain the legacy state when they alias it.
                continue
            except MprojCacheError:
                if isinstance(
                    original.get("source_entry_address_equation"), Mapping
                ):
                    raise
                continue
            for dependency in equation.get("load_materializations") or ():
                ordinal = int(dependency.get("ordinal", -1))
                address_equation = dependency.get("address_equation")
                if ordinal not in load_values or not isinstance(
                    address_equation, Mapping
                ):
                    raise MprojCacheError(
                        "MPROJ_FAULT_SCENARIO_ADDRESS: load dependency is invalid"
                    )
                address = _unit_entry_equation_address(
                    state, address_equation, load_values
                )
                encoded = int(load_values[ordinal]).to_bytes(4, "little")
                overlaps = tuple(
                    patch
                    for patch in directed_patches
                    if address < patch.address + len(patch.data)
                    and patch.address < address + len(encoded)
                )
                if overlaps:
                    # Directed CFG recipes are the stronger constraint: they
                    # deliberately choose this load value to realize a named
                    # edge.  Preserve an exact word override, while rejecting
                    # any partial/ambiguous overlap instead of silently
                    # combining incompatible materializations.
                    if len(overlaps) == 1 and (
                        overlaps[0].address == address
                        and len(overlaps[0].data) == len(encoded)
                    ):
                        continue
                    raise MprojCacheError(
                        "MPROJ_CFG_RECIPE: directed ELF override partially "
                        "overlaps an entry-load materialization"
                    )
                prior = writes.setdefault(address, encoded)
                if prior != encoded:
                    raise MprojCacheError(
                        "MPROJ_FAULT_SCENARIO_ADDRESS: load dependency bytes conflict"
                    )
        for address, encoded in sorted(writes.items()):
            engine.mem_write(address, encoded)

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
                "packed_neon_vector_projection": True,
                "expanded_fp_accumulate_projection": True,
                "fault_restart_metadata_replay": True,
                "bounded_runtime_ras_materialization": True,
                "metadata_bound_internal_unit_entry_materialization": True,
                "executable_hash_bound_nzcv_sidecars": True,
                "executable_per_writer_arm32_nzcv_sidecars": True,
                "runner_only_integer_flag_projection_creditable": False,
                "runner_only_q_ge_projection_creditable": False,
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
        self,
        state: MprojConcreteState,
        *,
        depth: int,
        selected_key: MprojDispatchKey | None = None,
    ) -> MprojConcreteState:
        """Add a deterministic valid 0/1/2-entry RAS to a generated state."""

        if not 0 <= depth <= NATIVE_RAS_MAX_ENTRIES:
            raise MprojCacheError("MPROJ_RAS_DEPTH: depth is outside bounded contract")
        if depth == 0:
            return replace(state, boundary=replace(state.boundary, ras=()))
        targets = (
            [self.dispatcher.require(selected_key)]
            if selected_key is not None
            else [
                self.dispatcher.require(key)
                for key in sorted(
                    self.dispatcher.fragment_keys,
                    key=lambda item: (
                        item.guest_pc,
                        item.isa_state.value,
                        item.bindings_index,
                    ),
                )
            ]
        )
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

    @_engine_attempt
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
        if cached_engine is not None and cached_engine[2] != layout:
            del self._arm_engines[state.boundary.key.isa_state]
            cached_engine = None
        if cached_engine is None or cached_engine[2] != layout:
            engine = self._own_engine(unicorn.Uc(unicorn.UC_ARCH_ARM, mode))
            tracked = self._map_shared_memory(engine, state)
            self._arm_engines[state.boundary.key.isa_state] = (
                engine,
                tracked,
                layout,
            )
        else:
            engine, tracked, cached_layout = cached_engine
            if isinstance(engine, _OwnedEngine):
                self._attempt_engines.append(engine)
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
        if paired_exit_automaton is not None:
            self.materialize_unit_entry_loads(
                engine, state, paired_exit_automaton.unit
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
        observed_predicated_instructions: set[str] = set()
        predicated_source_effects = (
            {}
            if paired_exit_automaton is None
            else _source_predicated_effects_by_pc(
                paired_exit_automaton.unit
            )
        )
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
        pre_helper_origin: int | None = None
        pre_helper_cutpoint: Any | None = None
        if paired_exit_automaton is not None:
            pre_helper_candidates = tuple(
                source_cutpoint
                for paired in paired_exit_automaton.unit.paired_exits
                if paired.exit_kind is MprojCutpointKind.PRE_HELPER
                for source_cutpoint in paired.source_cutpoints
            )
            source_effects = tuple(
                item
                for item in paired_exit_automaton.unit.normalized_effects
                if item.get("side") == "arm32_source"
            )
            if len(pre_helper_candidates) == 1 and source_effects:
                final_flow = source_effects[-1].get("control_flow") or {}
                if (
                    final_flow.get("kind") == "direct_call"
                    and final_flow.get("target_guest_pc")
                    == pre_helper_candidates[0].key.guest_pc
                ):
                    pre_helper_origin = (
                        paired_exit_automaton.unit.source_instructions[-1].guest_pc
                    )
                    pre_helper_cutpoint = pre_helper_candidates[0]
        protected_pages: set[int] = set()
        semantic_fault_address: int | None = None
        suppressed_fault_writes: list[tuple[int, bytes]] = []
        suppressed_fault_contexts: list[Any] = []

        fixed_rn_enabled = paired_exit_automaton is not None and any(
            effect.get("side") == "arm32_source"
            and str(effect.get("mnemonic", "")).lower() in {"vcvt.f32.s32", "vcvt.f32.u32"}
            and len(effect.get("operands", ())) == 3
            for effect in paired_exit_automaton.unit.normalized_effects
        )
        pending_fixed_rmode: int | None = None

        def restore_fixed_rmode(uc: Any) -> None:
            nonlocal pending_fixed_rmode
            if pending_fixed_rmode is not None:
                fpscr = int(uc.reg_read(arm_const.UC_ARM_REG_FPSCR))
                uc.reg_write(arm_const.UC_ARM_REG_FPSCR, (fpscr & ~(3 << 22)) | pending_fixed_rmode)
                pending_fixed_rmode = None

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
            nonlocal semantic_fault_address, pending_fixed_rmode
            restore_fixed_rmode(uc)
            canonical = address & ~1
            if paired_exit_automaton is not None:
                predicated_effect = predicated_source_effects.get(canonical)
                if predicated_effect is not None:
                    effect_key = str(
                        predicated_effect.get("effect_id") or f"pc:{canonical:x}"
                    )
                    if effect_key not in observed_predicated_instructions:
                        cpsr = int(uc.reg_read(arm_const.UC_ARM_REG_CPSR))
                        record = _source_predicated_instruction_trace_record(
                            predicated_effect, cpsr=cpsr
                        )
                        if record is not None:
                            branches.append(record)
                            observed_predicated_instructions.add(effect_key)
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
            if canonical == pre_helper_origin and pre_helper_cutpoint is not None:
                cpsr = int(uc.reg_read(arm_const.UC_ARM_REG_CPSR))
                return_address = canonical + size
                if cpsr & (1 << 5):
                    return_address |= 1
                uc.reg_write(arm_const.UC_ARM_REG_LR, return_address)
                uc.reg_write(
                    arm_const.UC_ARM_REG_CPSR,
                    (
                        cpsr | (1 << 5)
                        if pre_helper_cutpoint.key.isa_state is MprojIsaState.THUMB
                        else cpsr & ~(1 << 5)
                    ),
                )
                token = paired_exit_automaton.source_token_at(
                    guest_pc=pre_helper_cutpoint.key.guest_pc,
                    isa_state=pre_helper_cutpoint.key.isa_state,
                    observed_edge_id=pre_helper_cutpoint.edge_id,
                )
                trace.append(canonical - start_pc)
                event.update(
                    reason=MprojExitReason.RUNTIME_HELPER,
                    guest_id=pre_helper_cutpoint.key.guest_id,
                    target_binding=pre_helper_cutpoint.key.bindings_index,
                    typed_exit={
                        "kind": _typed_kind_for_cutpoint(pre_helper_cutpoint.kind),
                        "exit_kind": _typed_kind_for_cutpoint(
                            pre_helper_cutpoint.kind
                        ),
                        "edge_id": pre_helper_cutpoint.edge_id,
                        "paired_exit_automaton_id": (
                            paired_exit_automaton.automaton_id
                        ),
                        "paired_exit_token_id": token.token_id,
                    },
                )
                uc.emu_stop()
                return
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
            ) and (
                fault_scenario is None
                or canonical != (fault_scenario.guest_pc & ~1)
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
                        # Every supplied outcome was captured by this source
                        # run.  A predicated data instruction may be traced
                        # even when it is not a unit proof obligation; after
                        # local fallthrough it still selects the unit's unique
                        # non-path endpoint.
                        observed_edge_is_local_trace=True,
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
                projected_fault_address = (
                    self.source_fault_address(
                        state,
                        paired_exit_automaton.unit,
                        fault_scenario.fault_id,
                    )
                    if paired_exit_automaton is not None
                    else _arm_memory_effective_address(uc, canonical, size)
                )
                fault_address = projected_fault_address
                if paired_exit_automaton is not None:
                    descriptor = self.prepared_source_access_for_fault(
                        paired_exit_automaton.unit,
                        fault_scenario.fault_id,
                    )
                    # LDM/STM and PUSH/POP have architectural memory events
                    # without a single Capstone memory operand.  Their exact
                    # per-event address is already bound by the typed ordered
                    # contract and is confirmed by Unicorn's eventual fault.
                    # Retain the independent decoded-address cross-check for
                    # ordinary explicit-address instructions.
                    if _source_fault_has_explicit_memory_operand(descriptor):
                        decoded_address = _arm_memory_effective_address(
                            uc, canonical, size
                        ) + int(
                            descriptor.get("source_event_subordinal", 0)
                        ) * int(descriptor.get("access_size", 0))
                        decoded_address &= 0xFFFF_FFFF
                        # The decoded ARM access is the architectural source
                        # truth. Entry equations decide whether cache-side
                        # address repair is admissible; they must not replace
                        # the address used to recognize the source fault.
                        fault_address = decoded_address
                semantic_fault_address = fault_address
                if (
                    descriptor is not None
                    and str(descriptor.get("source_mnemonic", "")).lower().startswith("ldm")
                ):
                    instruction_bytes = bytes(uc.mem_read(canonical, size))
                    instruction = next(
                        source_decoder.disasm(instruction_bytes, canonical),
                        None,
                    )
                    subordinal = int(
                        descriptor.get("source_event_subordinal", 0)
                    )
                    if (
                        instruction is None
                        or len(instruction.operands) < subordinal + 2
                        or any(
                            operand.type != capstone.CS_OP_REG
                            for operand in instruction.operands[:subordinal + 2]
                        )
                    ):
                        raise MprojCacheError(
                            "MPROJ_FAULT_SCENARIO_ADDRESS: LDM fault prefix is unsupported"
                        )
                    # A fault prevents the LDM instruction from completing,
                    # so writeback does not change the base here. Registers
                    # loaded by earlier ordered events are applied below.
                    base_name = instruction.reg_name(
                        instruction.operands[0].reg
                    ).upper()
                    base_register = getattr(
                        arm_const,
                        f"UC_ARM_REG_{base_name}",
                        None,
                    )
                    if base_register is None:
                        raise MprojCacheError(
                            "MPROJ_FAULT_SCENARIO_ADDRESS: LDM base register is unsupported"
                        )
                    mnemonic = str(
                        descriptor.get("source_mnemonic", "")
                    ).lower()
                    transfer_count = len(instruction.operands) - 1
                    if mnemonic.startswith("ldmib"):
                        event_offset = subordinal + 1
                    elif mnemonic.startswith("ldmda"):
                        event_offset = subordinal - transfer_count + 1
                    elif mnemonic.startswith("ldmdb"):
                        event_offset = subordinal - transfer_count
                    else:
                        event_offset = subordinal
                    decoded_fault_address = (
                        int(uc.reg_read(base_register))
                        + event_offset * int(descriptor["access_size"])
                    ) & 0xFFFF_FFFF
                    if decoded_fault_address != semantic_fault_address:
                        equation = descriptor.get(
                            "source_entry_address_equation"
                        )
                        dependency_detail = ""
                        if isinstance(equation, Mapping):
                            load_values = _validate_entry_load_materializations(
                                state, equation
                            )
                            dependencies = tuple(
                                equation.get("load_materializations") or ()
                            )
                            if dependencies:
                                dependency = dependencies[-1]
                                dependency_address = _unit_entry_equation_address(
                                    state,
                                    dependency["address_equation"],
                                    load_values,
                                )
                                dependency_detail = (
                                    f" dependency=0x{dependency_address:x}"
                                    f" memory=0x{int.from_bytes(bytes(uc.mem_read(dependency_address, 4)), 'little'):x}"
                                )
                        raise MprojCacheError(
                            "MPROJ_FAULT_SCENARIO_ADDRESS: LDM effective address differs "
                            "from paired semantic access "
                            f"decoded=0x{decoded_fault_address:x} "
                            f"semantic=0x{semantic_fault_address:x}"
                            f"{dependency_detail}"
                        )
                    prefix_address = (
                        semantic_fault_address
                        - subordinal * int(descriptor["access_size"])
                    ) & 0xFFFF_FFFF
                    for prior_ordinal in range(subordinal):
                        register_name = instruction.reg_name(
                            instruction.operands[prior_ordinal + 1].reg
                        ).upper()
                        if register_name == "PC":
                            raise MprojCacheError(
                                "MPROJ_FAULT_SCENARIO_ADDRESS: LDM PC prefix is unsupported"
                            )
                        register = getattr(
                            arm_const,
                            f"UC_ARM_REG_{register_name}",
                            None,
                        )
                        if register is None:
                            raise MprojCacheError(
                                "MPROJ_FAULT_SCENARIO_ADDRESS: LDM prefix register is unsupported"
                            )
                        value = int.from_bytes(
                            bytes(
                                uc.mem_read(
                                    prefix_address
                                    + prior_ordinal * int(descriptor["access_size"]),
                                    int(descriptor["access_size"]),
                                )
                            ),
                            "little",
                        )
                        uc.reg_write(register, value)
                    trace.append(canonical - start_pc)
                    previous[:] = [(canonical, size)]
                    invalid_memory_hook(
                        uc,
                        unicorn.UC_MEM_READ,
                        semantic_fault_address,
                        int(descriptor["access_size"]),
                        0,
                        None,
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
            if fixed_rn_enabled:
                instruction = next(source_decoder.disasm(bytes(uc.mem_read(canonical, size)), canonical), None)
                if (instruction is not None
                        and instruction.mnemonic.lower() in {"vcvt.f32.s32", "vcvt.f32.u32"}
                        and len(instruction.operands) == 3
                        and instruction.operands[2].type == capstone.CS_OP_IMM
                        and 1 <= instruction.operands[2].imm <= 32
                        and instruction.operands[0].type == instruction.operands[1].type == capstone.CS_OP_REG
                        and instruction.operands[0].reg == instruction.operands[1].reg):
                    # Unicorn 2.1.4's VCVT_fix_sp reuses a helper which obeys
                    # FPSCR.RMode. ARM VFP fixed->float instead specifies RN.
                    # Scope the backend workaround to the decoded instruction;
                    # restore controls before the next instruction or capture,
                    # retaining all exception flags raised by the conversion.
                    fpscr = int(uc.reg_read(arm_const.UC_ARM_REG_FPSCR))
                    pending_fixed_rmode = fpscr & (3 << 22)
                    uc.reg_write(arm_const.UC_ARM_REG_FPSCR, fpscr & ~(3 << 22))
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
                    if (
                        fault_scenario is not None
                        and canonical < fault_scenario.guest_pc
                        and decoded.operands
                        and decoded.operands[0].type == capstone.CS_OP_IMM
                    ):
                        branch_target = int(decoded.operands[0].imm) & ~1
                        fallthrough = canonical + size
                        if (
                            fallthrough <= fault_scenario.guest_pc
                            and not (
                                fallthrough
                                <= branch_target
                                <= fault_scenario.guest_pc
                            )
                        ):
                            uc.reg_write(arm_const.UC_ARM_REG_PC, fallthrough)
                            return

        def invalid_memory_hook(
            uc: Any,
            access: int,
            address: int,
            size: int,
            value: int,
            _: Any,
        ) -> bool:
            if self._materialize_sparse_elf_access(
                uc, access, address, size
            ):
                return True
            if self._materialize_sparse_elf_access(uc, access, address, size):
                return True
            lr = int(uc.reg_read(arm_const.UC_ARM_REG_LR)) & 0xFFFF_FFFF
            cpsr = int(uc.reg_read(arm_const.UC_ARM_REG_CPSR))
            pc = int(uc.reg_read(arm_const.UC_ARM_REG_PC)) & ~1
            guest_id = pc | int(bool(cpsr & (1 << 5)))
            metadata_event = self._fault_event_for_guest_pc(
                target.fragment_index,
                guest_id,
            )
            if metadata_event is not None:
                focused_fault = (
                    fault_scenario is not None
                    and (guest_id & ~1) == (fault_scenario.guest_pc & ~1)
                )
                observed_fault_id = (
                    fault_scenario.fault_id
                    if focused_fault
                    else _observed_unit_fault_id(
                        state=state,
                        unit=(
                            paired_exit_automaton.unit
                            if paired_exit_automaton is not None
                            else None
                        ),
                        address=(
                            semantic_fault_address
                            if semantic_fault_address is not None
                            else address
                        ),
                        source_guest_pc=metadata_event.guest_pc,
                    )
                )
                if (
                    focused_fault
                    and paired_exit_automaton is not None
                    and observed_fault_id is not None
                ):
                    focused_descriptor = next(
                        item
                        for item in paired_exit_automaton.unit.memory_accesses
                        if str(item.get("fault_id")) == observed_fault_id
                    )
                    focused_metadata = self._fault_event_for_cache_offset(
                        target.fragment_index,
                        int(focused_descriptor["cache_instruction_offset"]),
                    )
                    if focused_metadata is not None:
                        metadata_event = focused_metadata
                focused_key = (
                    _unit_fault_exit_key(
                        paired_exit_automaton.unit,
                        observed_fault_id,
                    )
                    if focused_fault
                    and paired_exit_automaton is not None
                    and observed_fault_id is not None
                    else None
                )
                architectural_fault_address = _architectural_unit_fault_address(
                    semantic_fault_address
                    if semantic_fault_address is not None
                    else address,
                    observed_fault_id=observed_fault_id,
                )
                event.update(
                    reason=MprojExitReason.FAULT_RESTART,
                    guest_id=(
                        focused_key.guest_id
                        if focused_key is not None
                        else metadata_event.guest_pc
                    ),
                    target_binding=(
                        focused_key.bindings_index
                        if focused_key is not None
                        else state.boundary.key.bindings_index
                    ),
                    fault={
                        "access": int(access),
                        # Compound ARM operations may report the first transfer
                        # address even when a later, independently selected
                        # event crossed into the denied page.  The exact event
                        # address was decoded and checked before protection.
                        "address": f"0x{architectural_fault_address:x}",
                        "size": size,
                        "value": value,
                    },
                    typed_exit={
                        "kind": "decoded_guest_fault_boundary",
                        "edge_id": observed_fault_id,
                        "guest_pc": f"0x{(focused_key.guest_id if focused_key is not None else metadata_event.guest_pc):x}",
                        "cache_instruction_offset": (
                            metadata_event.cache_instruction_offset
                        ),
                        **(
                            {"exclusive_monitor_state": "cleared"}
                            if paired_exit_automaton is not None
                            and observed_fault_id is not None
                            and _unit_fault_is_atomic(
                                paired_exit_automaton.unit,
                                observed_fault_id,
                            )
                            else {}
                        ),
                        **(
                            {
                                "fault_projection": _typed_unit_fault_projection(
                                    paired_exit_automaton.unit,
                                    observed_fault_id,
                                )
                            }
                            if paired_exit_automaton is not None
                            and observed_fault_id is not None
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

        def exact_fault_hook(
            uc: Any,
            access: int,
            address: int,
            size: int,
            value: int,
            access_kind: str,
        ) -> None:
            if (
                fault_scenario is None
                or semantic_fault_address is None
                or event
                or (
                    fault_scenario.access_class != "read_write"
                    and access_kind != fault_scenario.access_class
                )
            ):
                return
            cpsr = int(uc.reg_read(arm_const.UC_ARM_REG_CPSR))
            pc = int(uc.reg_read(arm_const.UC_ARM_REG_PC)) & ~1
            descriptor = (
                next(
                    item
                    for item in paired_exit_automaton.unit.memory_accesses
                    if str(item.get("fault_id")) == fault_scenario.fault_id
                )
                if paired_exit_automaton is not None
                else None
            )
            expected_pc = fault_scenario.guest_pc & ~1
            compound_access = (
                descriptor is not None
                and not _source_fault_has_explicit_memory_operand(descriptor)
            )
            if pc != expected_pc and not (
                compound_access and pc in {expected_pc + 4, expected_pc + 8}
            ):
                return
            width = int(descriptor["access_size"]) if descriptor is not None else size
            if not address <= semantic_fault_address < address + size:
                return
            if access_kind == "write":
                suppressed_fault_writes.append(
                    (
                        semantic_fault_address,
                        bytes(uc.mem_read(semantic_fault_address, width)),
                    )
                )
            suppressed_fault_contexts.append(uc.context_save())
            invalid_memory_hook(
                uc,
                access,
                semantic_fault_address,
                width,
                value,
                None,
            )
            uc.emu_stop()

        hook_handles = (
            engine.hook_add(unicorn.UC_HOOK_CODE, code_hook),
            engine.hook_add(unicorn.UC_HOOK_MEM_INVALID, invalid_memory_hook),
            engine.hook_add(unicorn.UC_HOOK_INTR, interrupt_hook),
            engine.hook_add(
                unicorn.UC_HOOK_MEM_READ,
                exact_fault_hook,
                "read",
            ),
            engine.hook_add(
                unicorn.UC_HOOK_MEM_WRITE,
                exact_fault_hook,
                "write",
            ),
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
            restore_fixed_rmode(engine)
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
        if suppressed_fault_contexts:
            engine.context_restore(suppressed_fault_contexts[-1])
        for address, original in suppressed_fault_writes:
            engine.mem_write(address, original)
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

    @_engine_attempt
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
        semantic_fault_address_override: int | None = None,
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
        guest_q_contract = (
            _guest_q_contract_for_unit(
                paired_exit_automaton.unit, cache=self.cache
            )
            if paired_exit_automaton is not None
            else None
        )
        runtime_slot_offsets = (
            _readonly_runtime_slot_offsets_for_unit(
                paired_exit_automaton.unit, self.cache
            )
            if paired_exit_automaton is not None
            else frozenset()
        )
        finite_resolver = (
            _finite_resolver_for_unit(paired_exit_automaton.unit)
            if paired_exit_automaton is not None
            else None
        )
        layout = _concrete_memory_layout(state)
        if self._cache_engine is not None and self._cache_engine[2] != layout:
            self._cache_engine = None
        if self._cache_engine is None or self._cache_engine[2] != layout:
            engine = self._own_engine(unicorn.Uc(
                unicorn.UC_ARCH_ARM64,
                unicorn.UC_MODE_ARM | unicorn.UC_MODE_LITTLE_ENDIAN,
            ))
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
            if isinstance(engine, _OwnedEngine):
                self._attempt_engines.append(engine)
            self._restore_shared_memory(
                engine,
                state,
                dirty=self._cache_dirty_regions,
                prior_overlays=self._cache_overlay_regions,
            )
        self._cache_overlay_regions = self._elf_patch_region_names(state)
        if paired_exit_automaton is not None:
            self.materialize_unit_entry_loads(
                engine, state, paired_exit_automaton.unit
            )
        native_sp = NATIVE_STACK_BASE + NATIVE_REGION_SIZE // 2
        engine.mem_write(NATIVE_STACK_BASE, _ZERO_NATIVE_REGION)
        native_ras_image, native_ras_pointer = self._native_ras_region_image(
            state.boundary.ras
        )
        engine.mem_write(NATIVE_RAS_BASE, native_ras_image)
        engine.mem_write(native_sp, state.vector_image)
        native_context_image = bytearray(_NATIVE_CONTEXT_IMAGE)
        if finite_resolver is not None:
            cached = state.runtime_resolver_cached
            if cached is None:
                raise MprojCacheError(
                    "MPROJ_RESOLVER_STATE: cached/miss path was not selected"
                )
            key = finite_resolver["key"]
            native_context_image[0:4] = (
                key.guest_id if cached else 0
            ).to_bytes(4, "little")
            native_context_image[4:8] = int(
                finite_resolver["target_code_offset"]
            ).to_bytes(4, "little")
        engine.mem_write(NATIVE_CONTEXT_BASE, bytes(native_context_image))
        for index in range(31):
            engine.reg_write(getattr(arm64_const, f"UC_ARM64_REG_X{index}"), 0)
        gprs = state.boundary.gpr_r0_r14
        for index in range(13):
            engine.reg_write(getattr(arm64_const, f"UC_ARM64_REG_X{index}"), gprs[index])
        engine.reg_write(arm64_const.UC_ARM64_REG_X13, gprs[13])
        engine.reg_write(arm64_const.UC_ARM64_REG_X14, gprs[14])
        engine.reg_write(arm64_const.UC_ARM64_REG_X15, state.boundary.key.guest_id)
        if guest_q_contract is not None:
            engine.reg_write(
                arm64_const.UC_ARM64_REG_X19,
                int(bool(state.boundary.cpsr & (1 << 27))),
            )
        engine.reg_write(
            arm64_const.UC_ARM64_REG_X20,
            CACHE_BASE if finite_resolver is not None else NATIVE_CONTEXT_BASE,
        )
        # Mproj keeps ARM FPSCR.NZCV in x21 while AArch64 PSTATE.NZCV is used
        # for ordinary guest integer flags.  FCMPE/FCMP sequences explicitly
        # move their result through x21 before restoring integer PSTATE.
        engine.reg_write(
            arm64_const.UC_ARM64_REG_X21,
            state.boundary.fpscr & 0xF000_0000,
        )
        engine.reg_write(arm64_const.UC_ARM64_REG_X24, NATIVE_CONTEXT_BASE + 0x1000)
        engine.reg_write(arm64_const.UC_ARM64_REG_X25, NATIVE_CONTEXT_BASE + 0x2000)
        engine.reg_write(
            arm64_const.UC_ARM64_REG_X26,
            NATIVE_CONTEXT_BASE if finite_resolver is not None
            else NATIVE_CONTEXT_BASE + 0x3000,
        )
        engine.reg_write(
            arm64_const.UC_ARM64_REG_X27,
            0 if finite_resolver is not None else NATIVE_CONTEXT_BASE + 0x4000,
        )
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
            repair_source_effects = None
            if fault_scenario is not None:
                focus_guest_pc = fault_scenario.guest_pc & ~1
                repair_source_effects = tuple(
                    effect
                    for effect in unit.normalized_effects
                    if effect.get("side") == "arm32_source"
                    and int(str(effect.get("guest_pc")), 0) <= focus_guest_pc
                )
            nzcv_repair = build_mproj_executable_nzcv_repair(
                unit=unit,
                original_cache_bytes=fragment.code[relative_start:relative_end],
                prelude_address=NATIVE_REPAIR_BASE,
                postlude_address=NATIVE_REPAIR_POSTLUDE,
                state_address=NATIVE_REPAIR_STATE_BASE,
                original_entry_address=CACHE_BASE + unit.cache_start,
                source_effects=repair_source_effects,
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
        if paired_exit_automaton is not None:
            # A metadata-owner entry can provide a valid w28 anchor for the
            # owner as a whole while an internal paired unit requires the
            # more precise affine PC equation proved by its source/cache
            # correspondence.  Prefer that unit equation whenever it is
            # complete and unambiguous; the recovery helper fails closed for
            # every other shape.
            recovered_pc_bookkeeping = self._recover_unit_pc_bookkeeping_from_literals(
                unit=paired_exit_automaton.unit,
                decoded=decoded,
            )
            if recovered_pc_bookkeeping is not None:
                engine.reg_write(
                    arm64_const.UC_ARM64_REG_X28,
                    recovered_pc_bookkeeping,
                )
        unit_vector_projection: dict[str, _CacheVectorSlice] = {}
        if paired_exit_automaton is not None:
            composite_vector_mappings = _materialize_cache_unit_vector_live_ins(
                engine=engine,
                unit=paired_exit_automaton.unit,
                decoded=decoded,
                vector_image=state.vector_image,
                binding_profile=profile,
            )
            unit_vector_projection = composite_vector_mappings
            if isinstance(unit_vector_projection, _CacheVectorDefinitions):
                unit_vector_projection.begin_execution(state.vector_image)
        pending_vector_definition: int | None = None
        trailing_gpr_definition = (
            _unpaired_trailing_gpr_definition(
                unit=paired_exit_automaton.unit,
                decoded=decoded,
            )
            if paired_exit_automaton is not None
            else None
        )
        completed_gpr_values: dict[int, int] = {}
        integer_flag_effects = (
            _pair_cache_integer_flag_effects(
                unit=paired_exit_automaton.unit,
                decoded=decoded,
                source_effects=self.corrected_source_effects(
                    paired_exit_automaton.unit
                ),
            )
            if paired_exit_automaton is not None
            else {}
        )
        integer_flag_repairs: dict[int, Any] = {}
        if integer_flag_effects:
            from .mproj_semantic_repair import (
                build_mproj_executable_integer_flag_step_repair,
            )

            candidates: dict[int, Any] = {}
            for repair_index, (offset, effect) in enumerate(
                sorted(integer_flag_effects.items())
            ):
                candidate = build_mproj_executable_integer_flag_step_repair(
                    effect=effect,
                    original_cache_bytes=bytes(decoded[offset].bytes),
                    sidecar_address=NATIVE_REPAIR_STEP_BASE + repair_index * 0x100,
                    state_address=NATIVE_REPAIR_STATE_BASE + 0x100 + repair_index * 0x40,
                )
                if candidate is None or len(candidate.sidecar_bytes) > 0x100:
                    candidates = {}
                    break
                candidates[offset] = candidate
            if len(candidates) == len(integer_flag_effects):
                integer_flag_repairs = candidates
                # Per-writer repairs preserve intermediate flag ownership and
                # supersede any boundary-only plan for the same source unit.
                nzcv_repair = None
                engine.mem_protect(
                    NATIVE_REPAIR_BASE, NATIVE_REGION_SIZE, unicorn.UC_PROT_ALL
                )
                for candidate in integer_flag_repairs.values():
                    engine.mem_write(
                        candidate.sidecar_address, candidate.sidecar_bytes
                    )
                engine.mem_protect(
                    NATIVE_REPAIR_BASE,
                    NATIVE_REGION_SIZE,
                    unicorn.UC_PROT_READ | unicorn.UC_PROT_EXEC,
                )
        guest_integer_nzcv = state.boundary.cpsr & 0xF000_0000
        guest_integer_nzcv_executed = False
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
                semantic_address = self.source_fault_address(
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
        active_fp_compare: tuple[int, int, int, int] | None = None
        flag_provenance: list[dict[str, Any]] = []
        fp_compare_nzcv: list[int] = []
        source_fp_transfer_plan = (
            source_fp_compare_transfer_plan(
                paired_exit_automaton.unit.normalized_effects
            )
            if paired_exit_automaton is not None
            else None
        )
        cache_fp_compare_ordinals = {}
        if paired_exit_automaton is not None:
            cache_fp_compare_ordinals = _validate_fp_transfer_cache_shape(
                paired_exit_automaton.unit,
                decoded,
                source_fp_transfer_plan,
            )
        source_fp_immediate_transfers = (
            source_fp_immediate_transfer_ordinals(
                paired_exit_automaton.unit.normalized_effects
            )
            if paired_exit_automaton is not None
            else frozenset()
        )
        canonical_vector_writes: list[tuple[int, int]] = []
        protected_pages: set[int] = set()
        semantic_fault_address: int | None = None
        suppressed_fault_writes: list[tuple[int, bytes]] = []
        suppressed_fault_contexts: list[Any] = []
        expected_fault_address = (
            semantic_fault_address_override
            if semantic_fault_address_override is not None
            else self.source_fault_address(
                state,
                paired_exit_automaton.unit,
                fault_scenario.fault_id,
            )
            if paired_exit_automaton is not None and fault_scenario is not None
            else None
        )
        repair_in_progress = False
        repair_executed = False
        repair_saved_x19: int | None = None
        pending_integer_flag_repair: Any | None = None
        active_integer_flag_repair: Any | None = None
        integer_flag_return_address: int | None = None
        integer_flag_saved_scratch: tuple[int, ...] | None = None
        paired_access_register_restore: tuple[int, int] | None = None

        def restore_paired_access_register(uc: Any) -> None:
            nonlocal paired_access_register_restore
            if paired_access_register_restore is None:
                return
            register, value = paired_access_register_restore
            uc.reg_write(register, value)
            paired_access_register_restore = None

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
            nonlocal guest_integer_nzcv, guest_integer_nzcv_executed
            if not pending_flag_write:
                return
            item, guest_nzcv = pending_flag_write.pop()
            nzcv = int(uc.reg_read(arm64_const.UC_ARM64_REG_NZCV)) & 0xF000_0000
            if item["kind"] == "fp_compare":
                # An ARM VCMPE/VCMP updates FPSCR.NZCV whether or not the
                # translator materializes that value through x21.  Keep this
                # architectural shadow separate from temporary PSTATE.
                fp_compare_nzcv.append(nzcv)
                compare_ordinal = cache_fp_compare_ordinals.get(
                    int(item["cache_instruction_offset"]), -1
                )
                if compare_ordinal in source_fp_immediate_transfers:
                    # An adjacent unconditional VMRS has no intervening source
                    # cutpoint. Its folded transfer commits with this compare.
                    guest_integer_nzcv = nzcv
                    guest_integer_nzcv_executed = True
                flag_provenance.append(item)
                if _is_nzcv_read_to_x21(next_instruction):
                    pending_guest_nzcv_restore = (
                        nzcv
                        if compare_ordinal in source_fp_immediate_transfers
                        else guest_nzcv,
                        int(item["instruction_offset"]),
                        int(next_instruction.address) - start_offset,
                    )
                elif next_instruction is None:
                    uc.reg_write(
                        arm64_const.UC_ARM64_REG_NZCV,
                        nzcv
                        if compare_ordinal in source_fp_immediate_transfers
                        else guest_nzcv,
                    )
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
                        compare_ordinal,
                    )

        def resolve_active_fp_compare(
            uc: Any, *, next_instruction: Any | None
        ) -> None:
            """Keep compare flags live for FCSEL/branches until publication."""

            nonlocal active_fp_compare, pending_guest_nzcv_restore
            nonlocal guest_integer_nzcv, guest_integer_nzcv_executed
            if active_fp_compare is None:
                return
            guest_nzcv, fp_nzcv, compare_offset, compare_ordinal = active_fp_compare
            if _is_nzcv_read_to_x21(next_instruction):
                pending_guest_nzcv_restore = (
                    fp_nzcv
                    if compare_ordinal in source_fp_immediate_transfers
                    else guest_nzcv,
                    compare_offset,
                    int(next_instruction.address) - start_offset,
                )
                active_fp_compare = None

            elif next_instruction is None or _instruction_writes_nzcv(
                next_instruction
            ):
                transferred = (
                    compare_ordinal in source_fp_immediate_transfers
                    and next_instruction is None
                )
                uc.reg_write(
                    arm64_const.UC_ARM64_REG_NZCV,
                    fp_nzcv if transferred else guest_nzcv,
                )
                if transferred:
                    guest_integer_nzcv = fp_nzcv
                    guest_integer_nzcv_executed = True
                flag_provenance.append(
                    {
                        "kind": "cache_temporary_fp_compare",
                        "instruction_offset": compare_offset,
                    }
                )
                active_fp_compare = None

        def current_guest_predicate_nzcv() -> int:
            """Return the ARM NZCV visible to the next predicated effect."""

            if active_fp_compare is not None:
                _, fp_nzcv, _, compare_ordinal = active_fp_compare
                if compare_ordinal in source_fp_immediate_transfers:
                    return fp_nzcv
            return guest_integer_nzcv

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
            nonlocal semantic_fault_address, repair_in_progress
            nonlocal repair_executed, repair_saved_x19
            nonlocal guest_integer_nzcv, guest_integer_nzcv_executed
            nonlocal pending_integer_flag_repair, active_integer_flag_repair
            nonlocal integer_flag_return_address, integer_flag_saved_scratch
            nonlocal paired_access_live_in, paired_access_register_restore
            nonlocal pending_vector_definition
            if pending_vector_definition is not None:
                if not event:
                    unit_vector_projection.capture_completed(uc, pending_vector_definition)
                pending_vector_definition = None
            restore_paired_access_register(uc)
            if (nzcv_repair is not None or integer_flag_repairs) and (
                NATIVE_REPAIR_BASE <= address < NATIVE_REPAIR_BASE + NATIVE_REGION_SIZE
            ):
                if (
                    address == NATIVE_REPAIR_STEP_DONE
                    and active_integer_flag_repair is not None
                ):
                    guest_integer_nzcv = int(
                        uc.reg_read(arm64_const.UC_ARM64_REG_NZCV)
                    ) & 0xF000_0000
                    guest_integer_nzcv_executed = True
                    flag_provenance.append(
                        {
                            "kind": "arm32_integer_flag_step_executable_repair",
                            **active_integer_flag_repair.as_record(),
                        }
                    )
                    if (
                        integer_flag_saved_scratch is None
                        or integer_flag_return_address is None
                    ):
                        raise MprojCacheError(
                            "MPROJ_SEMANTIC_REPAIR: step wrapper state is missing"
                        )
                    for register_index, value in zip(
                        range(16, 21), integer_flag_saved_scratch
                    ):
                        uc.reg_write(
                            getattr(
                                arm64_const,
                                f"UC_ARM64_REG_X{register_index}",
                            ),
                            value,
                        )
                    return_address = integer_flag_return_address
                    active_integer_flag_repair = None
                    integer_flag_saved_scratch = None
                    integer_flag_return_address = None
                    uc.reg_write(arm64_const.UC_ARM64_REG_PC, return_address)
                    return
                if address == NATIVE_REPAIR_DONE:
                    uc.emu_stop()
                return
            if pending_integer_flag_repair is not None:
                integer_flag_saved_scratch = tuple(
                    int(
                        uc.reg_read(
                            getattr(
                                arm64_const,
                                f"UC_ARM64_REG_X{register_index}",
                            )
                        )
                    )
                    for register_index in range(16, 21)
                )
                integer_flag_return_address = address
                active_integer_flag_repair = pending_integer_flag_repair
                pending_integer_flag_repair = None
                uc.reg_write(
                    arm64_const.UC_ARM64_REG_X19, NATIVE_REPAIR_STEP_DONE
                )
                uc.reg_write(
                    arm64_const.UC_ARM64_REG_PC,
                    active_integer_flag_repair.sidecar_address,
                )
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
                    repair_saved_x19 = int(
                        uc.reg_read(arm64_const.UC_ARM64_REG_X19)
                    )
                    uc.reg_write(arm64_const.UC_ARM64_REG_X19, address)
                    uc.reg_write(
                        arm64_const.UC_ARM64_REG_PC, NATIVE_REPAIR_POSTLUDE
                    )
                    repair_in_progress = True
                    return
                if repair_in_progress:
                    repair_in_progress = False
                    repair_executed = True
                    if repair_saved_x19 is None:
                        raise MprojCacheError(
                            "MPROJ_SEMANTIC_REPAIR: x19 save is missing"
                        )
                    uc.reg_write(
                        arm64_const.UC_ARM64_REG_X19, repair_saved_x19
                    )
                    repair_saved_x19 = None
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
                    observed_edge_is_local_trace=True,
                )
                if token.kind is MprojCutpointKind.PRE_HELPER:
                    _materialize_cache_pre_helper_source_link(
                        uc, paired_exit_automaton.unit, token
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
            if (
                trailing_gpr_definition is not None
                and offset == trailing_gpr_definition[0]
            ):
                register = trailing_gpr_definition[1]
                completed_gpr_values[register] = int(
                    uc.reg_read(
                        getattr(arm64_const, f"UC_ARM64_REG_W{register}")
                    )
                ) & 0xFFFF_FFFF
            if _is_nzcv_write_from_x21(instruction):
                # This is the translator's exact implementation of ARM
                # `VMRS APSR_nzcv,FPSCR`.  Keep the architectural guest flag
                # shadow synchronized so a later temporary FCMP restoration
                # cannot resurrect flags owned by an earlier integer writer.
                guest_integer_nzcv = int(
                    uc.reg_read(arm64_const.UC_ARM64_REG_X21)
                ) & 0xF000_0000
                guest_integer_nzcv_executed = True
                flag_provenance.append(
                    {
                        "kind": "cache_vmrs_guest_nzcv_transfer",
                        "instruction_offset": offset - start_offset,
                    }
                )
            flag_effect = integer_flag_effects.get(offset)
            flag_repair = integer_flag_repairs.get(offset)
            if flag_effect is not None and flag_repair is not None:
                if instruction.mnemonic.lower() in {"ccmp", "ccmn"}:
                    from .mproj_memory_events import arm_condition_holds
                    from .mproj_semantic_repair import (
                        arm32_integer_flag_writer_predicate,
                    )

                    predicate = arm32_integer_flag_writer_predicate(
                        str(flag_effect.get("mnemonic", ""))
                    )
                    if predicate in {None, "al"}:
                        raise MprojCacheError(
                            "MPROJ_SEMANTIC_REPAIR: conditional writer predicate is missing"
                        )
                    if not arm_condition_holds(
                        predicate, (guest_integer_nzcv >> 28) & 0xF
                    ):
                        # ARM suppression preserves NZCV, whereas CCMP/CCMN
                        # installs its immediate fallback. This instruction is
                        # flag-only, so skipping it preserves exact guest state
                        # for subsequent translated predicates.
                        trace.append(offset - start_offset)
                        uc.reg_write(
                            arm64_const.UC_ARM64_REG_PC,
                            address + instruction.size,
                        )
                        return
                operand_values = []
                for operand in flag_repair.operands:
                    if operand.get("type") == "immediate":
                        operand_values.append(
                            int(operand.get("value", 0)) & 0xFFFF_FFFF
                        )
                        continue
                    register_index = _arm_gpr_index(
                        str(operand.get("name", ""))
                    )
                    if register_index is None:
                        raise MprojCacheError(
                            "MPROJ_SEMANTIC_REPAIR: paired operand is invalid"
                        )
                    operand_values.append(
                        int(
                            uc.reg_read(
                                getattr(
                                    arm64_const,
                                    f"UC_ARM64_REG_W{register_index}",
                                )
                            )
                        )
                        & 0xFFFF_FFFF
                    )
                for operand in flag_repair.operands:
                    shift_register = operand.get("shift_register")
                    if shift_register is None:
                        continue
                    register_index = _arm_gpr_index(str(shift_register))
                    if register_index is None:
                        raise MprojCacheError(
                            "MPROJ_SEMANTIC_REPAIR: shift count register is invalid"
                        )
                    operand_values.append(
                        int(
                            uc.reg_read(
                                getattr(
                                    arm64_const,
                                    f"UC_ARM64_REG_W{register_index}",
                                )
                            )
                        )
                        & 0xFFFF_FFFF
                    )
                state_image = bytearray(0x40)
                state_image[0:8] = int(guest_integer_nzcv).to_bytes(8, "little")
                for operand_index, value in enumerate(operand_values):
                    start = 8 * (operand_index + 1)
                    state_image[start:start + 8] = value.to_bytes(8, "little")
                uc.mem_write(flag_repair.state_address, bytes(state_image))
                pending_integer_flag_repair = flag_repair
            if paired_exit_automaton is not None:
                guard_target = (
                    int(instruction.operands[0].imm)
                    if _is_conditional_direct_jump(instruction)
                    and instruction.operands
                    and instruction.operands[0].type == capstone.CS_OP_IMM
                    else None
                )
                guarded_accesses = tuple(
                    item
                    for item in paired_exit_automaton.unit.memory_accesses
                    if guard_target is not None
                    and offset + instruction.size
                    <= int(item.get("cache_instruction_offset", -1))
                    < guard_target
                    and str(item.get("source_condition", "al")) != "al"
                )
                if guarded_accesses:
                    # This is validation, not a semantic repair: execute the
                    # native branch and never manufacture a source outcome.
                    _validate_native_memory_guard(
                        instruction, guarded_accesses, decoded,
                        cache_end=paired_exit_automaton.unit.cache_end,
                        source_effects=paired_exit_automaton.unit.normalized_effects,
                        unit=paired_exit_automaton.unit,
                        declared_target_offsets=frozenset(
                            int(paired.cache_cutpoint.cache_code_offset)
                            for paired in paired_exit_automaton.unit.paired_exits
                            if paired.exit_kind is not MprojCutpointKind.FAULT_RESTART
                            and paired.cache_cutpoint.cache_code_offset is not None
                        ),
                    )
                    if (
                        int(uc.reg_read(arm64_const.UC_ARM64_REG_NZCV)) & 0xF0000000
                    ) != (current_guest_predicate_nzcv() & 0xF0000000):
                        raise MprojCacheError(
                            "MPROJ_MEMORY_PREDICATE: native guard flag ownership differs"
                        )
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
                        condition, (current_guest_predicate_nzcv() >> 28) & 0xF
                    )
                    if not guest_taken:
                        raise MprojCacheError(
                            "MPROJ_MEMORY_PREDICATE: cache executed suppressed access"
                        )
                # Address substitution is a focused-fault aid, not a normal
                # execution mechanism. Applying it to ordinary reads can
                # temporarily rewrite a translated base register and restore
                # its pre-load value on the next hook, changing the program's
                # real data flow. Normal paths already run against the
                # materialized guest memory; project only the selected fault
                # access where the semantic address is an explicit contract.
                if (
                    fault_scenario is not None
                    and offset == fault_scenario.cache_instruction_offset
                ):
                    access_descriptors = tuple(
                        access
                        for access in self.prepared_source_accesses_at_offset(
                            paired_exit_automaton.unit, offset
                        )
                        if (
                            self.source_access_equation_was_persisted(
                                paired_exit_automaton.unit,
                                str(access.get("fault_id", "")),
                            )
                            or _unit_allows_recovered_equations(
                                paired_exit_automaton.unit
                            )
                            or (
                                isinstance(
                                    access.get("source_entry_address_equation"),
                                    Mapping,
                                )
                                and _loop_equation_is_proven(
                                    paired_exit_automaton.unit,
                                    access["source_entry_address_equation"],
                                )
                            )
                            or (
                                isinstance(access.get("source_address"), Mapping)
                                and access["source_address"].get("absolute")
                                is not None
                            )
                        )
                        and _source_fault_address_needs_cache_projection(
                            access,
                            unit=paired_exit_automaton.unit,
                            state=state,
                        )
                    )
                    projected_bases = {
                        (
                            self.source_fault_address(
                                state,
                                paired_exit_automaton.unit,
                                str(access["fault_id"]),
                            )
                            - int(access.get("cache_event_subordinal", 0))
                            * int(access.get("access_size", 0))
                        )
                        & 0xFFFF_FFFF
                        for access in access_descriptors
                    }
                    selected_fault_access = self.prepared_source_access_for_fault(
                        paired_exit_automaton.unit, fault_scenario.fault_id
                    )
                    materialized = None
                    projection_address = (
                        next(iter(projected_bases))
                        if len(projected_bases) == 1
                        else None
                    )
                    if (
                        selected_fault_access is not None
                        and semantic_fault_address_override is not None
                    ):
                        projection_address = (
                            semantic_fault_address_override
                            - int(
                                selected_fault_access.get(
                                    "cache_event_subordinal", 0
                                )
                            )
                            * int(selected_fault_access.get("access_size", 0))
                        ) & 0xFFFF_FFFF
                    if projection_address is not None:
                        materialized = _materialize_cache_paired_access_address(
                            uc,
                            instruction,
                            semantic_address=projection_address,
                        )
                    if materialized is not None:
                        (
                            paired_access_live_in,
                            paired_access_register_restore,
                        ) = materialized
                        if (
                            fault_scenario is not None
                            and offset == fault_scenario.cache_instruction_offset
                            and paired_access_register_restore is None
                            and paired_access_live_in.get("method")
                            == "paired_access_consumed_base_materialization_v1"
                        ):
                            base_name = str(
                                paired_access_live_in["cache_base_register"]
                            ).upper()
                            paired_access_register_restore = (
                                getattr(
                                    arm64_const,
                                    f"UC_ARM64_REG_{base_name}",
                                ),
                                int(
                                    str(paired_access_live_in["prior_value"]),
                                    0,
                                ),
                            )
                paired_access = next(
                    iter(
                        self.prepared_source_accesses_at_offset(
                            paired_exit_automaton.unit, offset
                        )
                    ),
                    None,
                )
                if paired_access is not None and any(
                    operand.type == capstone.CS_OP_MEM
                    for operand in instruction.operands
                ):
                    decoded_address = _arm64_memory_effective_address(
                        uc, instruction
                    )
                    if decoded_address > 0xFFFF_FFFF:
                        materialized = _materialize_cache_paired_access_address(
                            uc,
                            instruction,
                            semantic_address=decoded_address & 0xFFFF_FFFF,
                        )
                        if materialized is not None:
                            (
                                paired_access_live_in,
                                paired_access_register_restore,
                            ) = materialized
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
                    fault_address = _architectural_unit_fault_address(
                        fault_address,
                        observed_fault_id=fault_scenario.fault_id,
                    )
                if (
                    expected_fault_address is not None
                    and _source_fault_address_is_entry_projectable(
                        access_descriptor,
                        unit=paired_exit_automaton.unit,
                        state=state,
                    )
                    and fault_address != expected_fault_address
                ):
                    raise MprojCacheError(
                        "MPROJ_FAULT_SCENARIO_ADDRESS: cache effective address differs "
                        "from paired semantic access "
                        f"decoded=0x{fault_address:x} "
                        f"semantic=0x{expected_fault_address:x}"
                    )
                semantic_fault_address = (
                    expected_fault_address
                    if expected_fault_address is not None
                    and _source_fault_address_is_entry_projectable(
                        access_descriptor,
                        unit=paired_exit_automaton.unit,
                        state=state,
                    )
                    else fault_address
                )
            if (
                offset in private_context_offsets
                and finite_resolver is None
                and offset not in runtime_slot_offsets
            ):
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
            if (isinstance(unit_vector_projection, _CacheVectorDefinitions)
                    and offset in unit_vector_projection.write_schedule):
                pending_vector_definition = offset
            if _reachability_probe:
                return
            mnemonic = instruction.mnemonic.lower()
            if (
                fault_scenario is not None
                and paired_exit_automaton is not None
                and offset < fault_scenario.cache_instruction_offset
                and _is_conditional_direct_jump(instruction)
                and instruction.operands
                and instruction.operands[0].type == capstone.CS_OP_IMM
            ):
                branch_target = int(instruction.operands[0].imm)
                selected_offset = fault_scenario.cache_instruction_offset
                fallthrough = offset + instruction.size
                if (
                    fallthrough <= selected_offset
                    < paired_exit_automaton.unit.cache_end
                    and not (
                        fallthrough <= branch_target <= selected_offset
                    )
                ):
                    # The paired source fault run already proves that the
                    # selected later access is reachable.  When one cache
                    # successor leaves that linear unit prefix, retain the
                    # unique successor that reaches the selected access.
                    pending_branch.append(
                        {
                            "instruction_offset": offset - start_offset,
                            "instruction_code_offset": offset,
                            "mnemonic": mnemonic,
                            "conditional": True,
                        }
                    )
                    uc.reg_write(arm64_const.UC_ARM64_REG_PC, address + size)
                    return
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
                            "cache_instruction_offset": offset,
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
            if self._materialize_sparse_elf_access(
                uc, access, address, size
            ):
                return True
            if self._materialize_sparse_elf_access(uc, access, address, size):
                return True
            if pending_branch:
                target_offset = (
                    address - CACHE_BASE
                    if CACHE_BASE <= address < CACHE_BASE + self.cache.code_image_size
                    else None
                )
                resolve_pending(target_offset, "bounded_memory_fault")
            cache_offset = int(uc.reg_read(arm64_const.UC_ARM64_REG_PC)) - CACHE_BASE
            fault_instruction = decoded.get(cache_offset)
            decoded_fault_address = (
                _arm64_memory_effective_address(uc, fault_instruction)
                if fault_instruction is not None
                and any(
                    operand.type == capstone.CS_OP_MEM
                    for operand in fault_instruction.operands
                )
                else None
            )
            metadata_event = self._fault_event_for_cache_offset(
                target.fragment_index, cache_offset
            )
            guest_id = int(uc.reg_read(arm64_const.UC_ARM64_REG_X15)) & 0xFFFF_FFFF
            if metadata_event is not None:
                focused_fault = (
                    fault_scenario is not None
                    and cache_offset == fault_scenario.cache_instruction_offset
                )
                observed_fault_id = (
                    fault_scenario.fault_id
                    if focused_fault
                    else _observed_unit_fault_id(
                        state=state,
                        unit=(
                            paired_exit_automaton.unit
                            if paired_exit_automaton is not None
                            else None
                        ),
                        address=(
                            semantic_fault_address
                            if semantic_fault_address is not None
                            else address
                        ),
                        cache_instruction_offset=cache_offset,
                    )
                )
                focused_key = (
                    _unit_fault_exit_key(
                        paired_exit_automaton.unit,
                        observed_fault_id,
                    )
                    if focused_fault
                    and paired_exit_automaton is not None
                    and observed_fault_id is not None
                    else None
                )
                guest_id = (
                    focused_key.guest_id
                    if focused_key is not None
                    else metadata_event.guest_pc
                )
                binding = (
                    focused_key.bindings_index
                    if focused_key is not None
                    else self._binding_for_guest_id(
                        guest_id, state.boundary.key.bindings_index
                    )
                )
                architectural_fault_address = _architectural_unit_fault_address(
                    semantic_fault_address
                    if semantic_fault_address is not None
                    else address,
                    observed_fault_id=observed_fault_id,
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
                        "address": f"0x{architectural_fault_address:x}",
                        "size": size,
                        "value": value,
                    },
                    typed_exit={
                        "kind": "decoded_cache_fault_boundary",
                        "edge_id": observed_fault_id,
                        "guest_pc": f"0x{guest_id:x}",
                        "cache_instruction_offset": cache_offset,
                        "emulator_fault_address": f"0x{address:x}",
                        **(
                            {
                                "decoded_fault_address": (
                                    f"0x{decoded_fault_address:x}"
                                )
                            }
                            if decoded_fault_address is not None
                            else {}
                        ),
                        **(
                            {"exclusive_monitor_state": "cleared"}
                            if paired_exit_automaton is not None
                            and observed_fault_id is not None
                            and _unit_fault_is_atomic(
                                paired_exit_automaton.unit,
                                observed_fault_id,
                            )
                            else {}
                        ),
                        **(
                            {
                                "fault_projection": _typed_unit_fault_projection(
                                    paired_exit_automaton.unit,
                                    observed_fault_id,
                                )
                            }
                            if paired_exit_automaton is not None
                            and observed_fault_id is not None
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

        def exact_fault_hook(
            uc: Any,
            access: int,
            address: int,
            size: int,
            value: int,
            access_kind: str,
        ) -> None:
            if (
                fault_scenario is None
                or semantic_fault_address is None
                or event
                or (
                    fault_scenario.access_class != "read_write"
                    and access_kind != fault_scenario.access_class
                )
            ):
                return
            cache_offset = int(uc.reg_read(arm64_const.UC_ARM64_REG_PC)) - CACHE_BASE
            if cache_offset != fault_scenario.cache_instruction_offset:
                return
            descriptor = (
                next(
                    item
                    for item in paired_exit_automaton.unit.memory_accesses
                    if str(item.get("fault_id")) == fault_scenario.fault_id
                )
                if paired_exit_automaton is not None
                else None
            )
            width = int(descriptor["access_size"]) if descriptor is not None else size
            if not address <= semantic_fault_address < address + size:
                return
            if access_kind == "write":
                suppressed_fault_writes.append(
                    (
                        semantic_fault_address,
                        bytes(uc.mem_read(semantic_fault_address, width)),
                    )
                )
            suppressed_fault_contexts.append(uc.context_save())
            invalid_memory_hook(
                uc,
                access,
                semantic_fault_address,
                width,
                value,
                None,
            )
            uc.emu_stop()

        hook_handles = (
            engine.hook_add(unicorn.UC_HOOK_CODE, code_hook),
            engine.hook_add(unicorn.UC_HOOK_MEM_INVALID, invalid_memory_hook),
            engine.hook_add(unicorn.UC_HOOK_INTR, interrupt_hook),
            engine.hook_add(
                unicorn.UC_HOOK_MEM_READ,
                exact_fault_hook,
                "read",
            ),
            engine.hook_add(
                unicorn.UC_HOOK_MEM_WRITE,
                exact_fault_hook,
                "write",
            ),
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
                    + sum(
                        repair.instruction_count + 1
                        for repair in integer_flag_repairs.values()
                    )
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
        if suppressed_fault_contexts:
            engine.context_restore(suppressed_fault_contexts[-1])
        for address, original in suppressed_fault_writes:
            engine.mem_write(address, original)
        if pending_vector_definition is not None:
            if not event:
                unit_vector_projection.capture_completed(engine, pending_vector_definition)
            elif (event.get("reason") is MprojExitReason.FAULT_RESTART
                  and paired_exit_automaton is not None):
                selected = next((access for access in paired_exit_automaton.unit.memory_accesses
                                 if str(access.get("fault_id"))
                                 == str(event.get("typed_exit", {}).get("edge_id"))), None)
                # An LD1 structure fault can complete earlier D-sized lanes.
                # Capture only that proved cache prefix, after restoring the
                # exact-fault context; the faulting lane retains its old bytes.
                if (selected is not None and selected.get("cache_mnemonic") == "ld1"
                        and int(selected.get("cache_instruction_offset", -1)) == pending_vector_definition):
                    instruction = decoded[pending_vector_definition]
                    unit_vector_projection.capture_load_prefix(
                        engine, instruction,
                        prefix_bytes=int(selected.get("cache_event_subordinal", 0))
                        * int(selected.get("access_size", 0)),
                    )
            pending_vector_definition = None
        restore_paired_access_register(engine)
        if (
            nzcv_repair is not None
            and not repair_executed
            and event.get("reason") is MprojExitReason.FAULT_RESTART
        ):
            # A flag-neutral source prefix must preserve input NZCV even when
            # the selected memory instruction faults.  Execute the same
            # sidecar before capturing the already-recorded restart boundary.
            saved_x19 = int(engine.reg_read(arm64_const.UC_ARM64_REG_X19))
            engine.reg_write(arm64_const.UC_ARM64_REG_X19, NATIVE_REPAIR_DONE)
            engine.emu_start(
                NATIVE_REPAIR_POSTLUDE,
                NATIVE_REPAIR_DONE + 4,
                count=nzcv_repair.instruction_count + 1,
            )
            engine.reg_write(arm64_const.UC_ARM64_REG_X19, saved_x19)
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
        if guest_integer_nzcv_executed:
            engine.reg_write(
                arm64_const.UC_ARM64_REG_NZCV, guest_integer_nzcv
            )
            flag_provenance.append(
                {"kind": "cache_executed_guest_nzcv_projection"}
            )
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
        # Q/GE and SEL evaluators remain available for differential tests and
        # future sidecar construction. They do not alter campaign state until
        # their result is produced by an executable AArch64 repair artifact.
        projected_q_ge = None
        projected_sel = None
        projection = build_mproj_boundary_projection(
            entry_profile=profile,
            exit_profile=target_profile,
            next_key=next_key,
            canonical_spill_ranges=canonical_vector_writes,
            flag_provenance=flag_provenance,
            dirty_resident_ranges=(
                (
                    *_unit_dirty_vector_write_ranges(
                        paired_exit_automaton.unit,
                        target_profile,
                    ),
                    *(
                        shape
                        for guest in unit_vector_projection
                        for shape in (_vector_register_shape(guest),)
                        if shape is not None
                    ),
                )
                if paired_exit_automaton is not None
                else None
            ),
        )
        final = self._capture_cache_state(
            engine=engine,
            initial=state,
            next_key=next_key,
            profile=target_profile,
            native_sp=native_sp,
            fault_restart=event.get("_fault_restart"),
            apply_fault_adjustment=(
                entry_anchor is None
                and _paired_fault_adjustment_required(
                    paired_exit_automaton=paired_exit_automaton,
                    typed_exit=event.get("typed_exit"),
                )
            ),
            projection=projection,
            projected_vector_registers=unit_vector_projection,
            fpscr_nzcv=(
                fp_compare_nzcv[-1]
                if fp_compare_nzcv
                else state.boundary.fpscr & 0xF000_0000
            ),
            project_guest_q=guest_q_contract is not None,
            projected_q_ge=projected_q_ge,
            projected_gprs=(
                {
                    **completed_gpr_values,
                    **(
                        {projected_sel[0]: projected_sel[1]}
                        if projected_sel is not None
                        else {}
                    ),
                }
            ),
            fault_unit=(
                paired_exit_automaton.unit
                if paired_exit_automaton is not None and fault_scenario is not None
                else None
            ),
            fault_id=(fault_scenario.fault_id if fault_scenario is not None else None),
            fault_address=(
                int(str(event["fault"]["address"]), 0)
                if event.get("reason") is MprojExitReason.FAULT_RESTART
                and isinstance(event.get("fault"), Mapping)
                and event["fault"].get("address") is not None
                else None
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

    def project_reordered_fault_memory_run(
        self,
        *,
        target: MprojDispatchTarget,
        initial: MprojConcreteState,
        unit: Any,
        cache_run: MprojEmulatorRun,
        source_run: MprojEmulatorRun,
        fault_id: str,
    ) -> MprojEmulatorRun:
        """Project a lowered block-transfer fault to source event order.

        A cache may lower one ARM block transfer into pair stores whose
        execution order differs from the source event order.  At a focused
        fault, the raw cache memory therefore contains either a later store
        that the ARM instruction has not reached or misses an earlier store
        that ARM has completed.  The source final bytes are the architectural
        partial-transfer result; copy only this transfer's declared write
        ranges into the cache result.  All other memory and state remain the
        independently executed cache result.
        """

        if (
            cache_run.architecture != "aarch64_cache"
            or source_run.architecture != "arm32_source"
            or cache_run.initial_concrete_state_id != initial.concrete_state_id
            or source_run.initial_concrete_state_id != initial.concrete_state_id
            or cache_run.target_validation_id != target.validation_id
            or source_run.target_validation_id != target.validation_id
            or cache_run.exit_reason is not MprojExitReason.FAULT_RESTART
            or source_run.exit_reason is not MprojExitReason.FAULT_RESTART
        ):
            return cache_run
        selected = next(
            (
                item
                for item in unit.memory_accesses
                if str(item.get("fault_id")) == fault_id
            ),
            None,
        )
        if selected is None:
            return cache_run
        source_effect_id = str(selected.get("source_effect_id", ""))
        transfer = tuple(
            item
            for item in unit.memory_accesses
            if str(item.get("source_effect_id", "")) == source_effect_id
            and str(item.get("access_class")) in {"write", "read_write"}
        )
        mnemonic = str(selected.get("source_mnemonic", "")).lower()
        if (
            len(transfer) < 2
            or not mnemonic.startswith(("push", "pop", "ldm", "stm"))
        ):
            return cache_run
        cache_order = tuple(
            int(item.get("source_event_subordinal", -1))
            for item in sorted(
                transfer,
                key=lambda item: int(item.get("access_event_ordinal", -1)),
            )
        )
        source_order = tuple(
            int(item.get("source_event_subordinal", -1))
            for item in transfer
        )
        source_effect = next(
            (
                item
                for item in unit.normalized_effects
                if str(item.get("effect_id", "")) == source_effect_id
            ),
            None,
        )
        source_registers = tuple(
            _arm_gpr_index(str(operand.get("name", "")))
            for operand in (
                source_effect.get("operands", ())
                if isinstance(source_effect, Mapping)
                else ()
            )
            if isinstance(operand, Mapping)
            and operand.get("type") == "register"
            and _arm_gpr_index(str(operand.get("name", ""))) is not None
        )
        stale_operand_pairing = False
        if len(source_registers) == len(transfer):
            import capstone

            decoder = capstone.Cs(
                capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN
            )
            decoder.detail = True
            for access in transfer:
                offset = int(access.get("cache_instruction_offset", -1))
                subordinal = int(access.get("cache_event_subordinal", -1))
                source_subordinal = int(access.get("source_event_subordinal", -1))
                instruction = next(
                    decoder.disasm(self.cache.code_image[offset:offset + 4], offset),
                    None,
                )
                cache_registers = tuple(
                    int(name[1:])
                    for operand in (instruction.operands if instruction else ())
                    if operand.type == capstone.CS_OP_REG
                    for name in (instruction.reg_name(operand.reg).lower(),)
                    if name.startswith(("w", "x")) and name[1:].isdigit()
                )
                if (
                    not 0 <= source_subordinal < len(source_registers)
                    or not 0 <= subordinal < len(cache_registers)
                    or cache_registers[subordinal]
                    != source_registers[source_subordinal]
                ):
                    stale_operand_pairing = True
                    break
        if (
            any(value < 0 for value in cache_order)
            or len(set(source_order)) != len(source_order)
            or (
                cache_order == tuple(sorted(source_order))
                and not stale_operand_pairing
            )
        ):
            return cache_run

        source_memory = list(source_run.final_state.memory)
        cache_memory = list(cache_run.final_state.memory)
        if tuple(
            (item.name, item.start, len(item.data), item.permissions)
            for item in source_memory
        ) != tuple(
            (item.name, item.start, len(item.data), item.permissions)
            for item in cache_memory
        ):
            raise MprojCacheError(
                "MPROJ_FAULT_PROJECTION: source and cache memory layouts differ"
            )
        changed = False
        for access in transfer:
            address = self.source_fault_address(initial, unit, str(access["fault_id"]))
            width = int(access.get("access_size", 0))
            if width <= 0 or address < 0 or address + width > 0x1_0000_0000:
                raise MprojCacheError(
                    "MPROJ_FAULT_PROJECTION: block-transfer range is invalid"
                )
            source_region = next(
                (
                    region
                    for region in source_memory
                    if region.start <= address
                    and address + width <= region.start + len(region.data)
                ),
                None,
            )
            cache_region = next(
                (
                    region
                    for region in cache_memory
                    if region.start <= address
                    and address + width <= region.start + len(region.data)
                ),
                None,
            )
            if source_region is None or cache_region is None:
                raise MprojCacheError(
                    "MPROJ_FAULT_PROJECTION: block-transfer range is unmapped"
                )
            source_offset = address - source_region.start
            cache_offset = address - cache_region.start
            source_bytes = source_region.data[source_offset:source_offset + width]
            cache_bytes = cache_region.data[cache_offset:cache_offset + width]
            if source_bytes != cache_bytes:
                updated = bytearray(cache_region.data)
                updated[cache_offset:cache_offset + width] = source_bytes
                cache_memory[cache_memory.index(cache_region)] = replace(
                    cache_region, data=bytes(updated)
                )
                changed = True
        fault_changed = cache_run.fault != source_run.fault
        if not changed and not fault_changed:
            return cache_run
        boundary = replace(
            cache_run.final_state.boundary,
            memory=tuple(item.state_record() for item in cache_memory),
        )
        final = replace(
            cache_run.final_state,
            boundary=boundary,
            memory=tuple(cache_memory),
        )
        typed_exit = {
            **cache_run.typed_exit,
            "fault_memory_projection": {
                "version": "source-ordered-block-transfer-v2-operand-validated",
                "memory_effect_policy": "preserve_completed_source_events_only",
                "selected_source_event_subordinal": int(
                    selected.get("source_event_subordinal", -1)
                ),
                "source_event_count": len(transfer),
            },
        }
        event = {
            "reason": cache_run.exit_reason,
            "fault": source_run.fault if fault_changed else cache_run.fault,
            "typed_exit": typed_exit,
        }
        return self._make_run(
            architecture=cache_run.architecture,
            target=target,
            initial=initial,
            final=final,
            trace=list(cache_run.trace),
            branches=list(cache_run.branch_trace),
            event=event,
            before=cache_run.writable_region_digests_before,
            after=cache_run.writable_region_digests_after,
            next_key=cache_run.next_key,
            projection=cache_run.boundary_projection,
        )

    @_measured("memory_mapping")
    def _map_shared_memory(
        self, engine: Any, state: MprojConcreteState
    ) -> tuple[dict[str, Any], ...]:
        import unicorn

        self._validate_elf_memory_patches(state)
        page_images: dict[int, bytes | bytearray] = dict(self._elf_page_templates)
        page_permissions = dict(self._elf_page_permissions)
        for patch in state.elf_memory_patches:
            first = patch.address & -PAGE_SIZE
            limit = _align(patch.address + len(patch.data), PAGE_SIZE)
            for page in range(first, limit, PAGE_SIZE):
                page_images.setdefault(page, bytearray(PAGE_SIZE))
        tracked: list[dict[str, Any]] = []
        for region in self.elf_regions:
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
            permissions = page_permissions[start]
            end_position = position + 1
            while (
                end_position < len(pages)
                and pages[end_position] == pages[end_position - 1] + PAGE_SIZE
                and page_permissions[pages[end_position]] == permissions
            ):
                end_position += 1
            run = pages[position:end_position]
            # Map each contiguous permission run with its final protection.
            # Mapping a large BSS extent as UC_PROT_ALL and protecting it after
            # initialization makes Unicorn split the region into target-page
            # sections.  Enough later mappings then hit QEMU's fixed section
            # table and abort the process.  Host mem_write initialization does
            # not require guest write permission, so no permissive intermediate
            # mapping is needed.
            engine.mem_map(start, len(run) * PAGE_SIZE, permissions)
            engine.mem_write(start, b"".join(bytes(page_images[item]) for item in run))
            position = end_position
        if isinstance(engine, _OwnedEngine):
            engine.baselines = {
                start: bytes(data) for start, data in page_images.items()
            }
            engine.logical_baselines = {
                region.start: self._elf_writable_image(state, region)
                for region in self.elf_regions
                if "w" in region.permissions
            }
            engine.dirty_pages.clear()
            self._mark_initial_overlaps(engine, state)
        for patch in state.elf_memory_patches:
            engine.mem_write(patch.address, patch.data)
        return tuple(tracked)

    def _materialize_sparse_elf_access(
        self,
        engine: Any,
        access: int,
        address: int,
        size: int,
    ) -> bool:
        """Map zero-backed ELF pages only when guest execution reaches them."""

        import unicorn

        if access not in {
            unicorn.UC_MEM_READ_UNMAPPED,
            unicorn.UC_MEM_WRITE_UNMAPPED,
            unicorn.UC_MEM_FETCH_UNMAPPED,
        }:
            return False
        first = address & -PAGE_SIZE
        limit = _align(address + max(size, 1), PAGE_SIZE)
        mapped = engine.baselines if isinstance(engine, _OwnedEngine) else {}
        missing = [
            page for page in range(first, limit, PAGE_SIZE) if page not in mapped
        ]
        if not missing or any(page not in self._elf_page_permissions for page in missing):
            return False
        for page in missing:
            engine.mem_map(page, PAGE_SIZE, self._elf_page_permissions[page])
            if isinstance(engine, _OwnedEngine):
                engine.baselines[page] = bytes(PAGE_SIZE)
                engine.dirty_pages.discard(page // PAGE_SIZE)
        return True

    def _restore_shared_memory(
        self,
        engine: Any,
        state: MprojConcreteState,
        *,
        dirty: set[str],
        prior_overlays: set[str],
    ) -> None:
        self._validate_elf_memory_patches(state)
        page_images: dict[int, bytes | bytearray] = dict(self._elf_page_templates)
        page_permissions = dict(self._elf_page_permissions)
        for region in state.memory:
            _add_page_region(
                page_images, page_permissions, start=region.start,
                data=region.data, memory_size=len(region.data),
                permissions=region.permissions,
            )
        if isinstance(engine, _OwnedEngine):
            for page in engine.baselines:
                if page in self._elf_page_permissions and page not in page_images:
                    page_images[page] = bytes(PAGE_SIZE)
        with self.measurements.phase("memory_reset"):
            for start, data in sorted(page_images.items()):
                if isinstance(engine, _OwnedEngine):
                    engine.restore(start, bytes(data))
                    engine.restore_permissions(start, PAGE_SIZE, page_permissions[start])
                else:
                    engine.mem_write(start, bytes(data))
                    engine.mem_protect(start, PAGE_SIZE, page_permissions[start])
            if isinstance(engine, _OwnedEngine):
                engine.dirty_pages.clear()
                engine.logical_baselines = {
                    region.start: self._elf_writable_image(state, region)
                    for region in self.elf_regions
                    if "w" in region.permissions
                }
                self._mark_initial_overlaps(engine, state)
            for patch in state.elf_memory_patches:
                engine.mem_write(patch.address, patch.data)

    def _mark_initial_overlaps(self, engine: _OwnedEngine, state: MprojConcreteState) -> None:
        # A logical ELF baseline may have been overlaid by another segment or
        # guest region during mapping. A fully contained, identical guest
        # declaration needs no readback; ambiguous or partial overlays still do.
        spans = [(region.start, region.start + region.memory_size) for region in self.elf_regions]
        spans.extend((region.start, region.start + len(region.data)) for region in state.memory)
        for index, (start, end) in enumerate(spans):
            for other_index in range(index + 1, len(spans)):
                other_start, other_end = spans[other_index]
                left, right = max(start, other_start), min(end, other_end)
                if left < right:
                    if index < len(self.elf_regions) <= other_index:
                        elf = self.elf_regions[index]
                        guest = state.memory[other_index - len(self.elf_regions)]
                        if (
                            start <= other_start and other_end <= end
                            and guest.permissions == elf.permissions
                        ):
                            offset = other_start - start
                            backed = elf.data[offset:offset + len(guest.data)]
                            if guest.data == backed + bytes(len(guest.data) - len(backed)):
                                continue
                    engine.mark_write(left, right - left)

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

    def _elf_writable_image(
        self, state: MprojConcreteState, region: _ElfImageRegion
    ) -> bytes:
        image = bytearray(region.data)
        image.extend(bytes(region.memory_size - len(image)))
        for patch in state.elf_memory_patches:
            if (
                region.start <= patch.address
                and patch.address + len(patch.data)
                <= region.start + region.memory_size
            ):
                offset = patch.address - region.start
                image[offset:offset + len(patch.data)] = patch.data
        return bytes(image)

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
        digest = hashlib.sha256(self._elf_writable_image(state, region)).hexdigest()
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
        requested = {item["name"] for item in tracked}
        known = {
            region.name: self._elf_writable_digest(state, region)
            for region in self.elf_regions
            if "w" in region.permissions and region.name in requested
        }
        known.update({
            item.name: item.sha256 for item in state.memory
            if item.name in requested
        })
        if "native_stack_and_vector_image" in requested:
            native_stack = bytearray(NATIVE_REGION_SIZE)
            native_stack[NATIVE_REGION_SIZE // 2:NATIVE_REGION_SIZE // 2 + 256] = (
                state.vector_image
            )
            known["native_stack_and_vector_image"] = hashlib.sha256(native_stack).hexdigest()
        if "native_runtime_context" in requested:
            known["native_runtime_context"] = hashlib.sha256(_NATIVE_CONTEXT_IMAGE).hexdigest()
        if "native_ras" in requested:
            known["native_ras"] = hashlib.sha256(
                self._native_ras_region_image(state.boundary.ras)[0]
            ).hexdigest()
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
                    owner.guest_id + delta
                    if first.mnemonic.lower() == "add"
                    else owner.guest_id - delta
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
                        owner.guest_id + shifted_immediate(operands[1])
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

    def _recover_unit_pc_bookkeeping_from_literals(
        self, *, unit: Any, decoded: Mapping[int, Any]
    ) -> int | None:
        """Recover a missing w28 base from paired source/cache PC equations."""

        import capstone

        source_targets: dict[int, list[tuple[int, int | None]]] = defaultdict(list)
        source_effects = tuple(
            item
            for item in unit.normalized_effects
            if item.get("side") == "arm32_source"
        )
        for index, effect in enumerate(source_effects):
            operands = tuple(effect.get("operands") or ())
            if (
                str(effect.get("mnemonic", "")).lower() == "mov"
                and len(operands) == 2
                and all(isinstance(item, Mapping) for item in operands)
                and operands[0].get("type") == "register"
                and operands[1].get("type") == "register"
                and str(operands[1].get("name", "")).lower() == "pc"
            ):
                destination_index = _arm_gpr_index(
                    str(operands[0].get("name", ""))
                )
                if destination_index is not None:
                    guest_pc = int(str(effect.get("guest_pc", 0)), 0)
                    source_targets[destination_index].append((
                        (
                            guest_pc + 8
                            if effect.get("isa_state") == "arm"
                            else (guest_pc + 4) & ~3
                        )
                        & 0xFFFF_FFFF,
                        None,
                    ))
                continue
            if len(operands) < 3 or any(
                not isinstance(item, Mapping) for item in operands[:3]
            ):
                continue
            destination = str(operands[0].get("name", "")).lower()
            if (
                normalize_mproj_fp_mnemonic(
                    str(effect.get("mnemonic", "")).lower()
                )[0] != "add"
                or operands[0].get("type") != "register"
                or operands[1].get("type") != "register"
                or str(operands[1].get("name", "")).lower() != "pc"
                or operands[2].get("type") != "register"
            ):
                continue
            destination_index = _arm_gpr_index(destination)
            addend_index = _arm_gpr_index(
                str(operands[2].get("name", ""))
            )
            if destination_index is None or addend_index is None:
                continue
            literal = None
            for previous in reversed(source_effects[:index]):
                previous_operands = tuple(previous.get("operands") or ())
                memory = next(
                    (
                        item
                        for item in previous_operands
                        if isinstance(item, Mapping)
                        and item.get("type") == "memory"
                    ),
                    None,
                )
                previous_destination = (
                    str(previous_operands[0].get("name", "")).lower()
                    if previous_operands
                    and isinstance(previous_operands[0], Mapping)
                    else ""
                )
                if (
                    str(previous.get("mnemonic", "")).lower().startswith("ldr")
                    and previous_destination
                    == str(operands[2].get("name", "")).lower()
                    and isinstance(memory, Mapping)
                    and str(memory.get("base", "")).lower() == "pc"
                ):
                    previous_pc = int(str(previous.get("guest_pc", 0)), 0)
                    architectural_pc = (
                        previous_pc + 8
                        if previous.get("isa_state") == "arm"
                        else (previous_pc + 4) & ~3
                    )
                    literal_address = (
                        architectural_pc + int(memory.get("displacement", 0))
                    ) & 0xFFFF_FFFF
                    region = next(
                        (
                            item
                            for item in self.elf_regions
                            if item.start <= literal_address
                            and literal_address + 4 <= item.start + len(item.data)
                        ),
                        None,
                    )
                    if region is not None:
                        literal = int.from_bytes(
                            region.data[
                                literal_address - region.start:
                                literal_address - region.start + 4
                            ],
                            "little",
                        )
                    break
            guest_pc = int(str(effect.get("guest_pc", 0)), 0)
            architectural_pc = (
                guest_pc + 8
                if effect.get("isa_state") == "arm"
                else (guest_pc + 4) & ~3
            )
            source_targets[destination_index].append((
                (
                    architectural_pc
                    if literal is None
                    else architectural_pc + literal
                )
                & 0xFFFF_FFFF,
                addend_index,
            ))
        if not source_targets:
            return None

        def register_index(instruction: Any, operand: Any) -> int | None:
            if operand.type != capstone.CS_OP_REG:
                return None
            name = instruction.reg_name(operand.reg).lower()
            if not name.startswith(("w", "x")) or not name[1:].isdigit():
                return None
            value = int(name[1:])
            return value if 0 <= value <= 30 else None

        def immediate(operand: Any) -> int | None:
            if operand.type != capstone.CS_OP_IMM:
                return None
            value = int(operand.imm)
            shift = getattr(operand, "shift", None)
            if shift is not None and int(getattr(shift, "value", 0)):
                value <<= int(shift.value)
            return value

        affine: dict[int, tuple[int, int] | None] = {28: (1, 0)}
        candidates: dict[int, list[tuple[int, int]]] = defaultdict(list)
        instructions = sorted(
            (
                instruction
                for instruction in decoded.values()
                if unit.cache_start <= instruction.address < unit.cache_end
            ),
            key=lambda item: item.address,
        )
        if len(instructions) * 4 != unit.cache_end - unit.cache_start:
            return None
        for instruction in instructions:
            operands = tuple(instruction.operands)
            if not operands or operands[0].type != 1:
                continue
            destination = register_index(instruction, operands[0])
            if destination is None:
                continue
            mnemonic = instruction.mnemonic.lower()
            value: tuple[int, int] | None = None
            if mnemonic in {"add", "sub"} and len(operands) >= 3:
                left = register_index(instruction, operands[1])
                right = register_index(instruction, operands[2])
                right_immediate = immediate(operands[2])
                left_value = affine.get(left) if left is not None else None
                if left_value is not None and right_immediate is not None:
                    sign = 1 if mnemonic == "add" else -1
                    value = (
                        left_value[0],
                        (left_value[1] + sign * right_immediate) & 0xFFFF_FFFF,
                    )
                elif left_value is not None and right is not None:
                    right_value = affine.get(right)
                    if right_value is not None:
                        sign = 1 if mnemonic == "add" else -1
                        value = (
                            left_value[0] + sign * right_value[0],
                            (left_value[1] + sign * right_value[1])
                            & 0xFFFF_FFFF,
                        )
            elif mnemonic in {"lsl", "lsls"} and len(operands) >= 3:
                source = register_index(instruction, operands[1])
                shift = immediate(operands[2])
                source_value = affine.get(source) if source is not None else None
                if source_value is not None and shift is not None:
                    value = (
                        source_value[0] << shift,
                        (source_value[1] << shift) & 0xFFFF_FFFF,
                    )
            elif mnemonic == "mov" and len(operands) >= 2:
                source = register_index(instruction, operands[1])
                if source is not None:
                    value = affine.get(source)
                else:
                    constant = immediate(operands[1])
                    if constant is not None:
                        value = (0, constant & 0xFFFF_FFFF)
            elif mnemonic == "movk" and len(operands) >= 2:
                prior = affine.get(destination)
                constant = (
                    int(operands[1].imm)
                    if operands[1].type == capstone.CS_OP_IMM
                    else None
                )
                shift = int(getattr(getattr(operands[1], "shift", None), "value", 0))
                if prior is not None and prior[0] == 0 and constant is not None:
                    mask = 0xFFFF << shift
                    value = (0, (prior[1] & ~mask) | ((constant & 0xFFFF) << shift))
            if (
                mnemonic == "add"
                and len(operands) >= 3
                and register_index(instruction, operands[1]) == 15
                and destination in source_targets
            ):
                left = affine.get(15)
                right = affine.get(destination)
                native_addend = register_index(instruction, operands[2])
                expected_addends = tuple(
                    addend
                    for _, addend in source_targets[destination]
                )
                candidate_ordinal = len(candidates[destination])
                if (
                    left is not None
                    and candidate_ordinal < len(expected_addends)
                    and native_addend == expected_addends[candidate_ordinal]
                ):
                    right = affine.get(native_addend)
                    candidates[destination].append(
                        left
                        if right is None
                        else (
                            left[0] + right[0],
                            (left[1] + right[1]) & 0xFFFF_FFFF,
                        )
                    )
            if (
                mnemonic == "mov"
                and destination in source_targets
                and value is not None
                and value[0] == 1
            ):
                candidates[destination].append(value)
            affine[destination] = value
        recovered: set[int] = set()
        for destination, targets in source_targets.items():
            values = tuple(candidates.get(destination, ()))
            # A fragment may reuse one architectural destination for several
            # independent PC-relative address materializations.  Pair source
            # and cache equations in instruction order, and accept only when
            # every equation recovers the same entry w28 value.
            if len(values) != len(targets) or any(
                coefficient != 1 for coefficient, _ in values
            ):
                return None
            recovered.update(
                (target - constant) & 0xFFFF_FFFF
                for (target, _), (_, constant) in zip(targets, values, strict=True)
            )
        return next(iter(recovered)) if len(recovered) == 1 else None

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
        projected_vector_registers: Mapping[str, "_CacheVectorSlice"] | None,
        fpscr_nzcv: int,
        project_guest_q: bool = False,
        projected_q_ge: int | None = None,
        projected_gprs: Mapping[int, int] | None = None,
        fault_unit: Any | None = None,
        fault_id: str | None = None,
        fault_address: int | None = None,
    ) -> MprojConcreteState:
        from unicorn import arm64_const

        gprs = [
            int(engine.reg_read(getattr(arm64_const, f"UC_ARM64_REG_X{index}")))
            & 0xFFFF_FFFF
            for index in range(15)
        ]
        if fault_unit is not None and fault_id is not None:
            _project_completed_compound_loads(
                engine=engine,
                initial=initial,
                unit=fault_unit,
                fault_id=fault_id,
                fault_address=fault_address,
                gprs=gprs,
            )
        if (
            apply_fault_adjustment
            and fault_restart is not None
            and fault_restart.adjust_register is not None
        ):
            register = fault_restart.adjust_register
            gprs[register] = (
                gprs[register] + fault_restart.adjust_offset
            ) & 0xFFFF_FFFF
        for register, value in (projected_gprs or {}).items():
            if not 0 <= int(register) < len(gprs):
                raise MprojCacheError(
                    "MPROJ_GPR_PROJECTION: register is outside guest boundary"
                )
            gprs[int(register)] = int(value) & 0xFFFF_FFFF
        nzcv = int(engine.reg_read(arm64_const.UC_ARM64_REG_NZCV)) & 0xF000_0000
        cpsr = (initial.boundary.cpsr & ~0xF000_0020) | nzcv
        if project_guest_q:
            cpsr = mproj_cpsr_with_q(
                cpsr,
                set_q=bool(
                    int(engine.reg_read(arm64_const.UC_ARM64_REG_X19))
                ),
            )
        if projected_q_ge is not None:
            cpsr = (
                cpsr & ~(_ARM_CPSR_Q | _ARM_CPSR_GE_MASK)
            ) | (projected_q_ge & (_ARM_CPSR_Q | _ARM_CPSR_GE_MASK))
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
        if isinstance(projected_vector_registers, _CacheVectorDefinitions):
            projected = bytearray(vector_image)
            if projected_vector_registers.executed_values is not None:
                for guest_byte, value in projected_vector_registers.executed_values.items():
                    projected[guest_byte] = value
            else:
                for guest_byte, (host, host_byte) in projected_vector_registers.definitions.items():
                    projected[guest_byte] = (host_vectors[host] >> (host_byte * 8)) & 0xFF
            vector_image = bytes(projected)
        elif projected_vector_registers:
            projected = bytearray(vector_image)
            for guest, host_slice in projected_vector_registers.items():
                guest_shape = _vector_register_shape(guest)
                if (
                    guest_shape is None
                    or guest_shape[1] != host_slice.width
                    or not 0 <= host_slice.host_register < len(host_vectors)
                ):
                    raise MprojCacheError(
                        "MPROJ_VECTOR_PROJECTION: composite lane shape differs"
                    )
                guest_offset, width = guest_shape
                value = (
                    host_vectors[host_slice.host_register]
                    >> (host_slice.byte_offset * 8)
                ) & ((1 << (width * 8)) - 1)
                projected[guest_offset:guest_offset + width] = value.to_bytes(
                    width, "little"
                )
            vector_image = bytes(projected)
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
        def read_region(region):
            data = (
                engine.logical_read(region.start, region.data)
                if isinstance(engine, _OwnedEngine)
                else bytes(engine.mem_read(region.start, len(region.data)))
            )
            return region if data is region.data else replace(region, data=data)

        memory = tuple(read_region(region) for region in initial.memory)
        elf_memory_patches = tuple(
            replace(
                patch,
                data=(engine.logical_read(patch.address, patch.data)
                      if isinstance(engine, _OwnedEngine)
                      else bytes(engine.mem_read(patch.address, len(patch.data)))),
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
        derived_guard = unit.pairing_proof.get("derived_native_guard_entry")
        derived_guard_valid = False
        if (
            entry_anchor is not None
            and entry_anchor.cache_code_offset != unit.cache_start
            and isinstance(derived_guard, Mapping)
        ):
            import capstone

            decoder = capstone.Cs(
                capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN
            )
            decoder.detail = True
            decoded = {
                int(item.address): item
                for item in decoder.disasm(
                    self.cache.code_image[unit.cache_start:unit.cache_end],
                    unit.cache_start,
                )
            }
            guard = decoded.get(unit.cache_start)
            guarded_accesses = tuple(
                item
                for item in unit.memory_accesses
                if str(item.get("source_condition", "al")) != "al"
                and unit.cache_start
                < int(item.get("cache_instruction_offset", -1))
                < int(derived_guard.get("target_code_offset", -1))
            )
            if (
                guard is not None
                and guarded_accesses
                and int(derived_guard.get("guard_instruction_offset", -1))
                == unit.cache_start
                and int(derived_guard.get("anchor_cache_offset", -1))
                == entry_anchor.cache_code_offset
                and min(
                    int(item.get("cache_instruction_offset", -1))
                    for item in guarded_accesses
                ) == entry_anchor.cache_code_offset
                and unit.cache_start
                < int(derived_guard.get("target_code_offset", -1))
                <= unit.cache_end
                and int(
                    derived_guard.get(
                        "unit_exit_offset",
                        derived_guard.get("target_code_offset", -1),
                    )
                ) == unit.cache_end
            ):
                _validate_native_memory_guard(
                    guard,
                    guarded_accesses,
                    decoded,
                    cache_end=unit.cache_end,
                    source_effects=unit.normalized_effects,
                    unit=unit,
                )
                derived_guard_valid = True
        if (
            entry_anchor is None
            or not mproj_unit_entry_anchor_claim_matches(unit, entry_anchor)
            or (
                entry_anchor.cache_code_offset != unit.cache_start
                and not derived_guard_valid
            )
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
        initial_concrete_id = initial.concrete_state_id
        initial_boundary_id = initial.boundary.state_id
        body = {
            "schema_version": MPROJ_EMULATOR_SCHEMA_VERSION,
            "architecture": architecture,
            "target_validation_id": target.validation_id,
            "backend_id": self.backend_id,
            "initial_concrete_state_id": initial_concrete_id,
            "initial_boundary_state_id": initial_boundary_id,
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
        run = MprojEmulatorRun(
            architecture=architecture,
            target_validation_id=target.validation_id,
            backend_id=self.backend_id,
            initial_concrete_state_id=initial_concrete_id,
            initial_boundary_state_id=initial_boundary_id,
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

        object.__setattr__(run, "_trace_digest", body["trace_sha256"])
        return run


def _source_predicated_effects_by_pc(
    unit: Any,
) -> dict[int, Mapping[str, Any]]:
    """Index predicated source effects using an exact instruction alignment."""

    source_effects = tuple(
        effect
        for effect in unit.normalized_effects
        if effect.get("side") == "arm32_source"
    )
    predicated = tuple(
        effect
        for effect in source_effects
        if _predicated_effect_condition(
            str(effect.get("mnemonic", "")).lower()
        )
        is not None
    )
    if not predicated:
        return {}

    missing_pc = any("guest_pc" not in effect for effect in predicated)
    if missing_pc:
        instructions = tuple(unit.source_instructions)
        if len(source_effects) != len(instructions):
            raise MprojCacheError(
                "MPROJ_SOURCE_PREDICATE_TRACE: instruction/effect alignment "
                "is ambiguous"
            )
        aligned: list[Mapping[str, Any]] = []
        for instruction, effect in zip(
            instructions, source_effects, strict=True
        ):
            if "guest_pc" in effect:
                try:
                    effect_pc = int(str(effect["guest_pc"]), 0)
                except (TypeError, ValueError) as error:
                    raise MprojCacheError(
                        "MPROJ_SOURCE_PREDICATE_TRACE: guest PC is invalid"
                    ) from error
                if effect_pc != instruction.guest_pc:
                    raise MprojCacheError(
                        "MPROJ_SOURCE_PREDICATE_TRACE: instruction/effect "
                        "alignment is ambiguous"
                    )
            if (
                effect.get("size") is not None
                and int(effect["size"]) != instruction.size
            ) or (
                effect.get("isa_state") is not None
                and str(effect["isa_state"]) != instruction.isa_state.value
            ):
                raise MprojCacheError(
                    "MPROJ_SOURCE_PREDICATE_TRACE: instruction/effect "
                    "alignment is ambiguous"
                )
            aligned.append(
                effect
                if "guest_pc" in effect
                else {**effect, "guest_pc": f"0x{instruction.guest_pc:x}"}
            )
        predicated = tuple(
            effect
            for effect in aligned
            if _predicated_effect_condition(
                str(effect.get("mnemonic", "")).lower()
            )
            is not None
        )

    indexed: dict[int, Mapping[str, Any]] = {}
    for effect in predicated:
        try:
            effect_pc = int(str(effect["guest_pc"]), 0)
        except (KeyError, TypeError, ValueError) as error:
            raise MprojCacheError(
                "MPROJ_SOURCE_PREDICATE_TRACE: guest PC is invalid"
            ) from error
        prior = indexed.setdefault(effect_pc, effect)
        if prior != effect:
            raise MprojCacheError(
                "MPROJ_SOURCE_PREDICATE_TRACE: source effect is ambiguous"
            )
    return indexed


def _source_predicated_instruction_trace_record(
    effect: Mapping[str, Any], *, cpsr: int
) -> dict[str, Any] | None:
    """Name the exact executed/suppressed outcome of one ARM predicate."""

    mnemonic = str(effect.get("mnemonic", "")).lower()
    condition = _predicated_effect_condition(mnemonic)
    if condition is None:
        return None
    from .mproj_memory_events import arm_condition_holds

    try:
        guest_pc = int(str(effect["guest_pc"]), 0)
    except (KeyError, TypeError, ValueError) as error:
        raise MprojCacheError(
            "MPROJ_SOURCE_PREDICATE_TRACE: guest PC is invalid"
        ) from error
    return _predicated_effect_outcome(
        effect=effect,
        guest_pc=guest_pc,
        condition=condition,
        outcome=(
            "executed"
            if arm_condition_holds(condition, (int(cpsr) >> 28) & 0xF)
            else "suppressed"
        ),
    )


def _typed_kind_for_cutpoint(kind: Any) -> str:
    value = str(getattr(kind, "value", kind))
    return {
        "pre_helper": "declared_cache_runtime_helper",
        "future_entry": "validated_future_entry",
        "runtime_prefix": "validated_runtime_prefix_boundary",
        "indirect_resolver": "declared_indirect_resolver",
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


def _is_nzcv_write_from_x21(instruction: Any | None) -> bool:
    """Recognize ARM ``VMRS APSR_nzcv,FPSCR`` in translated code."""

    return bool(
        instruction is not None
        and instruction.mnemonic.lower() == "msr"
        and instruction.op_str.replace(" ", "").lower() == "nzcv,x21"
    )


def _source_fp_compare_transfer_index(
    effects: Iterable[Mapping[str, Any]],
) -> int | None:
    """Compatibility wrapper for the shared source flag-ownership rule."""

    return source_fp_compare_transfer_index(effects)


def _source_fp_immediate_transfer_ordinals(
    effects: Iterable[Mapping[str, Any]],
) -> frozenset[int]:
    """Compatibility wrapper for the shared exact transfer rule."""

    return source_fp_immediate_transfer_ordinals(effects)


def _cache_nzcv_after_fp_shadow_write(
    transfer_plan: Any | None, *, guest_nzcv: int, fp_nzcv: int
) -> int:
    """Keep an admitted VMRS transfer live for cache-side flag consumers."""

    return (
        fp_nzcv & 0xF000_0000
        if transfer_plan is not None
        else guest_nzcv & 0xF000_0000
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
    if value in {"pre_helper", "runtime_prefix", "indirect_resolver"}:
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


def _materialize_cache_pre_helper_source_link(
    engine: Any,
    unit: Any,
    token: Any,
) -> None:
    """Project the architectural guest link written by the stopped call."""

    source_effects = tuple(
        effect
        for effect in unit.normalized_effects
        if effect.get("side") == "arm32_source"
    )
    if not source_effects or not unit.source_instructions:
        return
    flow = source_effects[-1].get("control_flow") or {}
    if (
        flow.get("kind") != "direct_call"
        or flow.get("target_guest_pc") != token.key.guest_pc
    ):
        return
    from unicorn import arm64_const

    instruction = unit.source_instructions[-1]
    return_address = instruction.guest_pc + instruction.size
    if instruction.isa_state is MprojIsaState.THUMB:
        return_address |= 1
    engine.reg_write(arm64_const.UC_ARM64_REG_X14, return_address)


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
    page_images: dict[int, bytes | bytearray],
    page_permissions: dict[int, int],
    *,
    start: int,
    data: bytes,
    memory_size: int,
    permissions: str,
    materialize_zero_fill: bool = True,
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
        page_permissions[page] = page_permissions.get(page, 0) | protection
    image_limit = (
        limit
        if materialize_zero_fill
        else (_align(start + len(data), PAGE_SIZE) if data else first)
    )
    for page in range(first, image_limit, PAGE_SIZE):
        if page not in page_images:
            page_images[page] = bytearray(PAGE_SIZE)
    position = 0
    while position < len(data):
        address = start + position
        page = address & -PAGE_SIZE
        offset = address - page
        count = min(PAGE_SIZE - offset, len(data) - position)
        if isinstance(page_images[page], bytes):
            page_images[page] = bytearray(page_images[page])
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
    if isinstance(_engine, _OwnedEngine):
        _engine.mark_write(address, size)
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
            start, size = int(region["start"]), int(region["size"])
            base = None
            if isinstance(engine, _OwnedEngine):
                base = engine.logical_baselines.get(start)
                if base is None:
                    base = engine.baselines.get(start)
            data = (engine.logical_read(start, base) if base is not None and len(base) == size
                    else bytes(engine.mem_read(start, size)))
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


def _source_fault_has_explicit_memory_operand(access: Mapping[str, Any]) -> bool:
    """Whether Capstone exposes one directly checkable ARM memory operand."""

    mnemonic = str(access.get("source_mnemonic", "")).lower()
    return not mnemonic.startswith(("ldm", "stm", "push", "pop"))


def _arm64_memory_effective_address(engine: Any, instruction: Any) -> int:
    return _decoded_memory_effective_address(
        engine, instruction, architecture="aarch64"
    )


def _unit_source_fault_address(
    state: MprojConcreteState,
    unit: Any,
    fault_id: str,
    *,
    access_override: Mapping[str, Any] | None = None,
    effects_override: tuple[Mapping[str, Any], ...] | None = None,
    equation_is_persisted: bool | None = None,
) -> int:
    """Evaluate the identity-bound paired source access from shared input."""

    access = access_override or next(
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
    persisted_equation = (
        isinstance(entry_equation, Mapping)
        if equation_is_persisted is None
        else equation_is_persisted
    )
    if not persisted_equation and _unit_allows_recovered_equations(unit):
        entry_equation = source_entry_address_equation(
            effects=(effects_override or unit.normalized_effects),
            source_effect_id=str(access.get("source_effect_id", "")),
            address=address,
        )
    if isinstance(entry_equation, Mapping):
        try:
            _validate_entry_register_materializations(state, entry_equation)
            load_values = _validate_entry_load_materializations(
                state, entry_equation
            )
            return _unit_entry_equation_address(
                state, entry_equation, load_values
            )
        except _MprojEntryLoadAlias:
            # A non-alias check is an applicability condition, not proof that
            # the legacy architectural address is invalid.
            pass
        except MprojCacheError:
            if persisted_equation:
                raise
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


def _unit_entry_equation_address(
    state: MprojConcreteState,
    equation: Mapping[str, Any],
    load_values: Mapping[int, int] | None = None,
) -> int:
    value = int(equation.get("constant", 0))
    for name, coefficient in (equation.get("coefficients") or {}).items():
        register_name, separator, mask_text = str(name).partition("&")
        index = _arm_gpr_index(register_name)
        if index is None:
            raise MprojCacheError(
                "MPROJ_FAULT_SCENARIO_ADDRESS: entry equation register is unsupported"
            )
        register_value = state.boundary.gpr_r0_r14[index]
        if separator:
            try:
                mask = int(mask_text, 0)
            except ValueError as error:
                raise MprojCacheError(
                    "MPROJ_FAULT_SCENARIO_ADDRESS: entry equation mask is invalid"
                ) from error
            if mask != 0xFFFF:
                raise MprojCacheError(
                    "MPROJ_FAULT_SCENARIO_ADDRESS: entry equation mask is unsupported"
                )
            register_value &= mask
        value += register_value * int(coefficient)
    for ordinal, coefficient in (equation.get("load_coefficients") or {}).items():
        key = int(ordinal)
        if load_values is None or key not in load_values:
            raise MprojCacheError(
                "MPROJ_FAULT_SCENARIO_ADDRESS: load SSA value is unavailable"
            )
        value += load_values[key] * int(coefficient)
    return value & 0xFFFF_FFFF


class _MprojEntryLoadAlias(MprojCacheError):
    """A recovered load equation is inapplicable after an earlier store."""


def _validate_entry_load_materializations(
    state: MprojConcreteState,
    equation: Mapping[str, Any],
) -> dict[int, int]:
    """Check each load-derived affine substitution against entry memory."""

    dependencies: dict[int, Mapping[str, Any]] = {}
    for dependency in equation.get("load_materializations") or ():
        if not isinstance(dependency, Mapping):
            raise MprojCacheError(
                "MPROJ_FAULT_SCENARIO_ADDRESS: load dependency is invalid"
            )
        ordinal = int(dependency.get("ordinal", -1))
        prior = dependencies.setdefault(ordinal, dependency)
        if ordinal < 0 or prior != dependency:
            raise MprojCacheError(
                "MPROJ_FAULT_SCENARIO_ADDRESS: load dependencies conflict"
            )
    load_values: dict[int, int] = {}
    ssa_mode = equation.get("load_value_model") == "per-load-ssa-v1"
    for ordinal, dependency in sorted(dependencies.items()):
        address_equation = dependency.get("address_equation")
        width = int(dependency.get("width", 0))
        if not isinstance(address_equation, Mapping) or width != 4:
            raise MprojCacheError(
                "MPROJ_FAULT_SCENARIO_ADDRESS: load dependency is unsupported"
            )
        referenced = {
            int(value)
            for value in (address_equation.get("load_coefficients") or {})
        }
        if any(value >= ordinal for value in referenced):
            raise MprojCacheError(
                "MPROJ_FAULT_SCENARIO_ADDRESS: load SSA dependency is not ordered"
            )
        address = _unit_entry_equation_address(
            state, address_equation, load_values
        )
        matches = tuple(
            region
            for region in state.memory
            if region.start <= address
            and address + width <= region.start + len(region.data)
        )
        if len(matches) != 1:
            raise MprojCacheError(
                "MPROJ_FAULT_SCENARIO_ADDRESS: load dependency is unbounded"
            )
        region = matches[0]
        offset = address - region.start
        observed = int.from_bytes(region.data[offset:offset + width], "little")
        load_values[ordinal] = observed
        if not ssa_mode:
            destination = _arm_gpr_index(
                str(dependency.get("destination_register", ""))
            )
            if destination is None:
                raise MprojCacheError(
                    "MPROJ_FAULT_SCENARIO_ADDRESS: load dependency is unsupported"
                )
            expected = state.boundary.gpr_r0_r14[destination] & 0xFFFF_FFFF
            if observed != expected:
                raise MprojCacheError(
                    "MPROJ_FAULT_SCENARIO_ADDRESS: load dependency value differs"
                )
    for check in equation.get("load_nonalias_checks") or ():
        if not isinstance(check, Mapping):
            raise MprojCacheError(
                "MPROJ_FAULT_SCENARIO_ADDRESS: load nonalias check is invalid"
            )
        ordinal = int(check.get("load_ordinal", -1))
        write_equation = check.get("write_address_equation")
        write_width = int(check.get("write_width", 0))
        dependency = dependencies.get(ordinal)
        if (
            dependency is None
            or not isinstance(write_equation, Mapping)
            or write_width <= 0
        ):
            raise MprojCacheError(
                "MPROJ_FAULT_SCENARIO_ADDRESS: load nonalias check is unsupported"
            )
        load_address = _unit_entry_equation_address(
            state, dependency["address_equation"], load_values
        )
        write_address = _unit_entry_equation_address(
            state, write_equation, load_values
        )
        load_width = int(dependency.get("width", 0))
        if (
            load_address + load_width > 0x1_0000_0000
            or write_address + write_width > 0x1_0000_0000
            or (
                write_address < load_address + load_width
                and load_address < write_address + write_width
            )
        ):
            raise _MprojEntryLoadAlias(
                "MPROJ_FAULT_SCENARIO_ADDRESS: prior store aliases load dependency"
            )
    return load_values


def _validate_entry_register_materializations(
    state: MprojConcreteState,
    equation: Mapping[str, Any],
) -> None:
    """Check bounded arithmetic substitutions against the entry GPR image."""

    try:
        plan = entry_register_materialization_plan(equation)
        state_plan = entry_state_materialization_plan(equation)
    except MprojEntryContractError as error:
        detail = (
            "unsupported"
            if error.reason in {"record_invalid", "reason_unsupported"}
            else "invalid"
        )
        raise MprojCacheError(
            f"MPROJ_FAULT_SCENARIO_ADDRESS: register materialization is {detail}"
        ) from error
    if not entry_register_materializations_match(
        state.boundary.gpr_r0_r14,
        plan,
    ):
        raise MprojCacheError(
            "MPROJ_FAULT_SCENARIO_ADDRESS: register materialization value differs"
        )
    if not entry_state_materializations_match(
        fpscr=state.boundary.fpscr,
        vector_image=state.vector_image,
        plan=state_plan,
    ):
        raise MprojCacheError(
            "MPROJ_FAULT_SCENARIO_ADDRESS: FP state materialization value differs"
        )


def _observed_unit_fault_id(
    *,
    state: MprojConcreteState,
    unit: Any | None,
    address: int,
    source_guest_pc: int | None = None,
    cache_instruction_offset: int | None = None,
) -> str | None:
    """Identify an ordinary runtime fault from its paired event address."""

    if unit is None or not _unit_allows_recovered_equations(unit):
        return None
    candidates = tuple(
        item
        for item in unit.memory_accesses
        if (
            source_guest_pc is None
            or (int(str(item.get("source_guest_pc")), 0) & ~1)
            == (int(source_guest_pc) & ~1)
        )
        and (
            cache_instruction_offset is None
            or int(item.get("cache_instruction_offset", -1))
            == int(cache_instruction_offset)
        )
    )
    if len(candidates) == 1:
        return str(candidates[0]["fault_id"])
    architectural_address = int(address) & 0xFFFF_FFFF
    exact = tuple(
        item
        for item in candidates
        if _unit_source_fault_address(
            state, unit, str(item.get("fault_id"))
        )
        == architectural_address
    )
    return str(exact[0]["fault_id"]) if len(exact) == 1 else None


def _architectural_unit_fault_address(
    address: int,
    *,
    observed_fault_id: str | None,
) -> int:
    """Project a declared guest access through ARM32 address arithmetic."""

    value = int(address)
    return value & 0xFFFF_FFFF if observed_fault_id is not None else value


def _source_fault_address_is_entry_projectable(
    access: Mapping[str, Any],
    *,
    unit: Any | None = None,
    state: MprojConcreteState | None = None,
) -> bool:
    """Return whether the focused address is fixed by the entry state."""

    persisted = access.get("source_entry_address_equation")
    if isinstance(persisted, Mapping):
        return (
            unit is None
            or not unit.pairing_proof.get("loop_backedge")
            or _entry_equation_is_unit_invariant(unit, persisted)
            or _access_has_linear_prefix(unit, access)
        )
    address = access.get("source_address")
    if not isinstance(address, Mapping):
        return False
    if address.get("absolute") is not None:
        return True
    if unit is None:
        return False
    equation = source_entry_address_equation(
        effects=unit.normalized_effects,
        source_effect_id=str(access.get("source_effect_id", "")),
        address=address,
    )
    if not isinstance(equation, Mapping):
        return False
    if (
        not _unit_allows_recovered_equations(unit)
        and not _loop_equation_is_proven(unit, equation)
    ):
        return False
    if state is not None:
        try:
            _validate_entry_register_materializations(state, equation)
            _validate_entry_load_materializations(state, equation)
        except MprojCacheError:
            return False
    return True


def _source_fault_address_needs_cache_projection(
    access: Mapping[str, Any],
    *,
    unit: Any | None = None,
    state: MprojConcreteState,
) -> bool:
    """Project validated entry-fixed addresses outside dynamic backedges."""

    equation = access.get("source_entry_address_equation")
    if isinstance(equation, Mapping):
        if (
            unit is not None
            and not _unit_allows_recovered_equations(unit)
            and not _entry_equation_is_unit_invariant(unit, equation)
            and not _access_has_linear_prefix(unit, access)
        ):
            return False
    else:
        address = access.get("source_address")
        if (
            unit is None
            or not (
                _unit_allows_recovered_equations(unit)
                or _access_has_linear_prefix(unit, access)
            )
            or not isinstance(address, Mapping)
        ):
            return False
        equation = source_entry_address_equation(
            effects=unit.normalized_effects,
            source_effect_id=str(access.get("source_effect_id", "")),
            address=address,
        )
        if not isinstance(equation, Mapping):
            return False
    try:
        _validate_entry_register_materializations(state, equation)
        _validate_entry_load_materializations(state, equation)
    except MprojCacheError:
        return False
    return True


def _unit_fault_is_atomic(unit: Any, fault_id: str) -> bool:
    """Return whether a declared fault clears architectural exclusivity."""

    return any(
        str(item.get("fault_id")) == fault_id
        and str(item.get("semantic_kind", "ordinary"))
        in {"exclusive-read", "exclusive-write", "atomic-rmw"}
        for item in unit.memory_accesses
    )


def _unit_fault_exit_key(unit: Any, fault_id: str) -> MprojDispatchKey | None:
    """Return the unique provenance-bound restart key for one unit fault."""

    keys = {
        paired.cache_cutpoint.key
        for paired in unit.paired_exits
        if paired.exit_kind is MprojCutpointKind.FAULT_RESTART
        and paired.cache_cutpoint.edge_id == fault_id
    }
    return next(iter(keys)) if len(keys) == 1 else None


def _paired_fault_adjustment_required(
    *,
    paired_exit_automaton: Any | None,
    typed_exit: Mapping[str, Any] | None,
) -> bool:
    """Retain recovery adjustment only when an isolated access writes back.

    A standalone paired-unit run seeds x0-x14 with architectural entry values.
    Non-writeback source/cache accesses therefore have no cache-internal biased
    GPR to recover at their fault cutpoint.  Applying persistent fragment
    metadata adjustment in that case mutates an already architectural value.
    """

    if paired_exit_automaton is None or not isinstance(typed_exit, Mapping):
        return True
    fault_id = typed_exit.get("edge_id")
    if fault_id is None:
        return False
    matches = tuple(
        item
        for item in paired_exit_automaton.unit.memory_accesses
        if str(item.get("fault_id")) == str(fault_id)
    )
    if len(matches) != 1:
        return False
    access = matches[0]
    if not (access.get("source_writeback") or access.get("cache_writeback")):
        return False
    address = access.get("source_address")
    if not isinstance(address, Mapping):
        return False
    # Persistent fragment metadata commonly records the inverse displacement
    # needed to recover an architectural base from a cache effective-address
    # temporary.  It is valid only when the selected access has that exact
    # relation.  Applying the fragment-wide adjustment to another access, or
    # to a zero-displacement access, mutates an already architectural GPR.
    return (
        int(address.get("displacement", 0))
        + int(access.get("fault_adjust_offset", 0))
        == 0
    )


def _project_completed_compound_loads(
    *,
    engine: Any,
    initial: MprojConcreteState,
    unit: Any,
    fault_id: str,
    fault_address: int | None,
    gprs: list[int],
) -> None:
    """Commit source load events preceding a selected compound fault.

    ARM LDM/LDRD can commit earlier register loads before a later event faults,
    while one AArch64 LDP can leave both destinations unchanged.  The unit's
    ordered event contract identifies the source events that completed.  Read
    their values from the independently executed cache memory image and place
    them in the architectural guest registers before boundary comparison.
    """

    selected = next(
        (
            item
            for item in unit.memory_accesses
            if str(item.get("fault_id")) == str(fault_id)
        ),
        None,
    )
    if selected is None:
        return
    effect_id = str(selected.get("source_effect_id", ""))
    effect = next(
        (
            item
            for item in unit.normalized_effects
            if item.get("side") == "arm32_source"
            and str(item.get("effect_id")) == effect_id
        ),
        None,
    )
    if effect is None:
        return
    mnemonic = str(effect.get("mnemonic", "")).lower()
    operands = tuple(effect.get("operands") or ())
    register_names = [
        str(item.get("name", "")).lower()
        for item in operands
        if isinstance(item, Mapping) and item.get("type") == "register"
    ]
    if mnemonic.startswith("ldm") or mnemonic == "pop":
        destinations = register_names[1:] if mnemonic.startswith("ldm") else register_names
    elif mnemonic == "ldrd":
        destinations = register_names[:2]
    else:
        return
    selected_subordinal = int(selected.get("source_event_subordinal", 0))
    earlier = sorted(
        (
            item
            for item in unit.memory_accesses
            if str(item.get("source_effect_id", "")) == effect_id
            and int(item.get("source_event_subordinal", 0)) < selected_subordinal
        ),
        key=lambda item: int(item.get("source_event_subordinal", 0)),
    )
    for access in earlier:
        subordinal = int(access.get("source_event_subordinal", 0))
        if subordinal >= len(destinations):
            return
        register = _arm_gpr_index(destinations[subordinal])
        width = int(access.get("access_size", 0))
        if register is None or width not in {1, 2, 4}:
            return
        address = (
            (
                int(fault_address)
                + (subordinal - selected_subordinal) * width
            )
            & 0xFFFF_FFFF
            if fault_address is not None
            else _unit_source_fault_address(
                initial, unit, str(access.get("fault_id"))
            )
        )
        gprs[register] = int.from_bytes(engine.mem_read(address, width), "little")


@dataclass(frozen=True, slots=True)
class _CacheVectorSlice:
    host_register: int
    host_name: str
    byte_offset: int
    width: int


@dataclass(frozen=True, slots=True)
class _CacheNativeVectorStackTransfer:
    """One exact transfer to or from the canonical vector stack image."""

    access_class: str
    host_slice: _CacheVectorSlice
    guest: str
    stack_offset: int


def _cache_native_vector_stack_transfer(
    instruction: Any,
) -> _CacheNativeVectorStackTransfer | None:
    """Decode a scalar S/D/Q transfer at its architectural stack offset."""

    import capstone

    mnemonic = instruction.mnemonic.lower()
    access_class = {
        "ldr": "read",
        "ldur": "read",
        "str": "write",
        "stur": "write",
    }.get(mnemonic)
    operands = tuple(instruction.operands)
    if (
        access_class is None
        or len(operands) != 2
        or operands[0].type != capstone.CS_OP_REG
        or operands[1].type != capstone.CS_OP_MEM
        or bool(getattr(instruction, "writeback", False))
    ):
        return None
    memory = operands[1].mem
    if (
        instruction.reg_name(memory.base).lower() != "sp"
        or int(memory.index) != 0
    ):
        return None
    host_name = instruction.reg_name(operands[0].reg).lower()
    host_shape = _host_vector_register(host_name)
    width = {"s": 4, "d": 8, "q": 16}.get(host_name[:1])
    offset = int(memory.disp)
    if (
        host_shape is None
        or width is None
        or host_shape[1] != width
        or offset < 0
        or offset % width
    ):
        return None
    guest_index = offset // width
    guest_limit = 16 if width == 16 else 32
    if guest_index >= guest_limit or offset + width > 256:
        return None
    return _CacheNativeVectorStackTransfer(
        access_class=access_class,
        host_slice=_CacheVectorSlice(host_shape[0], host_name, 0, width),
        guest=f"{host_name[0]}{guest_index}",
        stack_offset=offset,
    )


def _folded_vldr_literal_output(
    *,
    unit: Any,
    effect: Mapping[str, Any],
    instruction: Any,
    decoded: Mapping[int, Any] | None = None,
    validate_predicate_guard: bool = True,
) -> tuple[str, _CacheVectorSlice] | None:
    """Validate an exact immutable scalar literal represented by FMOV."""

    import capstone

    base, condition, precision = normalize_mproj_fp_mnemonic(
        str(effect.get("mnemonic", ""))
    )
    operands = tuple(
        item for item in effect.get("operands", ()) if isinstance(item, Mapping)
    )
    guest = (
        str(operands[0].get("name", "")).lower()
        if operands and operands[0].get("type") == "register"
        else ""
    )
    guest_shape = _vector_register_shape(guest)
    if (
        base != "vldr"
        or precision is not None
        or guest_shape is None
        or guest not in {
            str(name).lower() for name in effect.get("register_writes", ())
        }
        or guest in {
            str(name).lower() for name in effect.get("register_reads", ())
        }
        or instruction.mnemonic.lower() != "fmov"
    ):
        return None
    if condition is not None and validate_predicate_guard:
        if decoded is None:
            return None
        _validate_native_predicated_fp_sequence(
            condition=condition,
            first_offset=int(instruction.address),
            end_offset=int(instruction.address) + int(instruction.size),
            decoded=decoded,
            unit=unit,
        )
    width = guest_shape[1]
    native_operands = tuple(instruction.operands)
    if (
        width not in {4, 8}
        or len(native_operands) != 2
        or native_operands[0].type != capstone.CS_OP_REG
    ):
        return None
    host_name = instruction.reg_name(native_operands[0].reg).lower()
    host_shape = _host_vector_register(host_name)
    if (
        host_shape is None
        or host_shape[1] != width
        or host_name[:1] != ("s" if width == 4 else "d")
    ):
        return None
    source = native_operands[1]
    if source.type == capstone.CS_OP_REG:
        source_name = instruction.reg_name(source.reg).lower()
        if source_name != ("wzr" if width == 4 else "xzr"):
            return None
        native_bytes = bytes(width)
    elif source.type == capstone.CS_OP_FP:
        native_bytes = struct.pack("<f" if width == 4 else "<d", float(source.fp))
    else:
        return None

    contract_records = tuple(
        item
        for item in unit.normalized_effects
        if item.get("kind") == "immutable_literal_address_materialization"
        and str(item.get("source_effect_id", ""))
        == str(effect.get("effect_id", ""))
    )
    if len(contract_records) != 1:
        return None
    contract = MprojImmutableLiteralContract.from_record(contract_records[0])
    try:
        guest_pc = int(str(effect["guest_pc"]), 0)
        isa_state = str(effect["isa_state"])
    except (KeyError, TypeError, ValueError):
        return None
    if (
        contract.source_sha256 != unit.source_sha256
        or contract.source_effect_id != str(effect.get("effect_id", ""))
        or contract.guest_pc != guest_pc
        or contract.isa_state != isa_state
        or contract.destination_register != guest
        or contract.materialization_kind != "literal_value"
        or contract.addend != 0
        or contract.resulting_guest_value
        != int.from_bytes(contract.literal_bytes, "little")
        or contract.literal_bytes != native_bytes
    ):
        return None
    return guest, _CacheVectorSlice(host_shape[0], host_name, 0, width)


def _validate_native_predicated_fp_sequence(
    *,
    condition: str,
    first_offset: int,
    end_offset: int,
    decoded: Mapping[int, Any],
    unit: Any | None = None,
) -> None:
    """Require one exact inverse branch around a scalar FP definition."""

    aliases = {"hs": "cs", "lo": "cc"}
    inverse = {
        "eq": "ne", "ne": "eq", "cs": "cc", "cc": "cs",
        "mi": "pl", "pl": "mi", "vs": "vc", "vc": "vs",
        "hi": "ls", "ls": "hi", "ge": "lt", "lt": "ge",
        "gt": "le", "le": "gt",
    }
    source_condition = aliases.get(condition, condition)
    guards = tuple(
        candidate
        for candidate in decoded.values()
        if int(candidate.address) + int(candidate.size) == first_offset
        and _is_conditional_direct_jump(candidate)
    )
    guard = guards[0] if len(guards) == 1 else None
    native_condition = (
        aliases.get(
            guard.mnemonic.lower().removeprefix("b."),
            guard.mnemonic.lower().removeprefix("b."),
        )
        if guard is not None
        else None
    )
    complete_memory_group = False
    if (
        unit is not None
        and guard is not None
        and guard.operands
        and int(guard.operands[0].imm) > end_offset
        and native_condition == inverse.get(source_condition)
    ):
        accesses = tuple(
            access for access in unit.memory_accesses
            if end_offset <= int(access.get("cache_instruction_offset", -1))
            < int(guard.operands[0].imm)
            and str(access.get("source_condition", "al")) != "al"
        )
        if accesses:
            _validate_native_memory_guard(
                guard, accesses, decoded, cache_end=unit.cache_end,
                source_effects=unit.normalized_effects, unit=unit,
            )
            complete_memory_group = True
    if (
        guard is None
        or not guard.operands
        or int(guard.operands[0].imm) != end_offset and not complete_memory_group
        or native_condition != inverse.get(source_condition)
    ):
        raise MprojCacheError(
            "MPROJ_VECTOR_MAPPING: predicated FP inverse guard differs"
        )


class _GuestVectorWrites(set[str]):
    """A vector read is an entry value only if none of its bytes was written."""

    def __contains__(self, guest: object) -> bool:
        shape = _vector_register_shape(str(guest))
        if shape is None:
            return super().__contains__(guest)
        start, width = shape
        return any(
            other is not None
            and max(start, other[0]) < min(start + width, sum(other))
            for name in self
            for other in (_vector_register_shape(name),)
        )


class _CacheVectorDefinitions(dict[str, _CacheVectorSlice]):
    """Own the last host location of each architectural guest byte."""

    def __init__(self) -> None:
        super().__init__()
        self.definitions: dict[int, tuple[int, int]] = {}
        self.write_schedule: dict[int, dict[int, tuple[int, int]]] = {}
        self.executed_values: dict[int, int] | None = None

    def _replace_definition(
        self,
        guest: str,
        value: _CacheVectorSlice,
        conflict_reason: str,
    ) -> None:
        shape = _vector_register_shape(guest)
        if shape is None or shape[1] != value.width:
            raise MprojCacheError("MPROJ_VECTOR_MAPPING: definition shape differs")
        start, width = shape
        surviving = {
            offset: location for offset, location in self.definitions.items()
            if not start <= offset < start + width
        }
        for offset, (host, byte) in surviving.items():
            if host == value.host_register and value.byte_offset <= byte < value.byte_offset + width:
                raise MprojCacheError(f"MPROJ_VECTOR_MAPPING: {conflict_reason}")
        self.definitions = surviving
        self.definitions.update(
            (start + index, (value.host_register, value.byte_offset + index))
            for index in range(width)
        )
        super().__setitem__(guest, value)

    def __setitem__(self, guest: str, value: _CacheVectorSlice) -> None:
        self._replace_definition(
            guest, value, "output clobbers live guest bytes"
        )

    def record_live_mapping(
        self, guest: str, value: _CacheVectorSlice
    ) -> None:
        """Expose an entry mapping without treating it as a guest write."""
        if guest not in self:
            super().__setitem__(guest, value)

    def schedule_write(
        self,
        guest: str,
        value: _CacheVectorSlice,
        offset: int,
        conflict_reason: str = "output clobbers live guest bytes",
    ) -> None:
        """Bind a guest definition to its validated cache completion point."""
        self._replace_definition(guest, value, conflict_reason)
        start, width = _vector_register_shape(guest) or (0, 0)
        self.write_schedule.setdefault(offset, {}).update(
            (start + index, (value.host_register, value.byte_offset + index))
            for index in range(width)
        )

    def begin_execution(self, initial: bytes) -> None:
        # Internal unit entries may bind a guest vector only for a read (for
        # example, VST1 lowered through a temporary Q register) even when the
        # exit binding profile no longer names that guest.  Such bytes remain
        # architectural entry values.  Seed every validated mapping from the
        # entry image, then replace only source-owned writes at their proved
        # completion points.
        mapped_bytes = {
            byte
            for guest in self
            for shape in (_vector_register_shape(guest),)
            if shape is not None
            for byte in range(shape[0], shape[0] + shape[1])
        }
        mapped_bytes.update(
            byte
            for writes in self.write_schedule.values()
            for byte in writes
        )
        self.executed_values = {
            byte: initial[byte]
            for byte in mapped_bytes
        }

    def capture_completed(self, engine: Any, offset: int) -> None:
        """Capture cache-produced bytes; skipped definitions keep entry state."""
        from unicorn import arm64_const

        if self.executed_values is None:
            raise MprojCacheError("MPROJ_VECTOR_PROJECTION: execution was not initialized")
        writes = self.write_schedule.get(offset, {})
        values = {
            host: int(engine.reg_read(getattr(arm64_const, f"UC_ARM64_REG_Q{host}")))
            for host, _ in writes.values()
        }
        self.executed_values.update(
            (guest_byte, (values[host] >> (host_byte * 8)) & 0xFF)
            for guest_byte, (host, host_byte) in writes.items()
        )

    def capture_load_prefix(self, engine: Any, instruction: Any, *, prefix_bytes: int) -> None:
        """Project completed LD1 lanes from this cache engine's memory.

        Unicorn commits a Q register only after the whole structure load. Its
        fault context therefore lacks earlier D-sized lanes. The typed cache
        event contract gives the exact completed prefix, independently of ARM.
        """
        from .mproj_memory_events import cache_memory_events

        events = cache_memory_events(instruction)
        writes = self.write_schedule.get(int(instruction.address), {})
        hosts = {host for host, _ in writes.values()}
        if (self.executed_values is None or len(hosts) != 1 or not events
                or any(event.get("cache_mnemonic") != "ld1"
                       or event.get("fault_granularity") != "ordered-d-register-8-byte-v1"
                       or event.get("access_class") != "read"
                       or int(event.get("access_size", 0)) != 8 for event in events)
                or prefix_bytes not in range(0, sum(int(event["access_size"]) for event in events), 8)):
            raise MprojCacheError("MPROJ_VECTOR_PROJECTION: unsupported structure fault prefix")
        address = _arm64_memory_effective_address(engine, instruction)
        data = bytes(engine.mem_read(address, prefix_bytes)) if prefix_bytes else b""
        self.executed_values.update(
            (guest_byte, data[host_byte])
            for guest_byte, (_, host_byte) in writes.items()
            if host_byte < prefix_bytes
        )

    def matches(self, guest: str, value: _CacheVectorSlice) -> bool:
        shape = _vector_register_shape(guest)
        return bool(shape and shape[1] == value.width and all(
            self.definitions.get(shape[0] + index)
            == (value.host_register, value.byte_offset + index)
            for index in range(value.width)
        ))


def _validate_native_memory_guard(
    instruction: Any, accesses: tuple[Mapping[str, Any], ...],
    decoded: Mapping[int, Any], *, cache_end: int,
    source_effects: tuple[Mapping[str, Any], ...] = (),
    declared_target_offsets: frozenset[int] = frozenset(),
    unit: Any | None = None,
) -> None:
    """Admit a native inverse guard for one complete memory-event group.

    A bounded flag-neutral GPR companion is admitted only when its source
    effect, predicate, and operands match exactly.  Crucially this recognizer
    never changes flags or control flow.
    """
    import capstone

    if (
        not _is_conditional_direct_jump(instruction)
        or len(instruction.operands) != 1
        or instruction.operands[0].type != capstone.CS_OP_IMM
    ):
        raise MprojCacheError("MPROJ_MEMORY_PREDICATE: inverse branch is missing")
    inverse = {
        "eq": "ne", "ne": "eq", "cs": "cc", "cc": "cs",
        "mi": "pl", "pl": "mi", "vs": "vc", "vc": "vs",
        "hi": "ls", "ls": "hi", "ge": "lt", "lt": "ge",
        "gt": "le", "le": "gt",
    }
    group_keys = sorted({
        (
            int(item.get("cache_instruction_offset", -1)),
            str(item.get("source_effect_id", "")),
            {"hs": "cs", "lo": "cc"}.get(
                str(item.get("source_condition", "al")),
                str(item.get("source_condition", "al")),
            ),
        )
        for item in accesses
    })
    conditions = {item[2] for item in group_keys}
    if not group_keys or len(conditions) != 1:
        raise MprojCacheError("MPROJ_MEMORY_PREDICATE: guard group is ambiguous")
    condition = next(iter(conditions))
    from .mproj_memory_events import cache_memory_events

    complete_group = True
    for access_offset, effect, _ in group_keys:
        access = decoded.get(access_offset)
        ordered = tuple(sorted(
            (
                item for item in accesses
                if int(item.get("cache_instruction_offset", -1)) == access_offset
                and str(item.get("source_effect_id", "")) == effect
            ),
            key=lambda item: int(item.get("cache_event_subordinal", -1)),
        ))
        native_events = cache_memory_events(access) if access is not None else ()
        source_ordinals = tuple(
            ordinal
            for item in ordered
            for ordinal in range(
                int(item.get("source_event_subordinal", -1)),
                int(item.get("source_event_subordinal", -1))
                + int(item.get("source_event_count", 1)),
            )
        )
        complete_group = complete_group and bool(effect) and (
            len(native_events) == len(ordered)
            and tuple(
                int(item.get("cache_event_subordinal", -1)) for item in ordered
            ) == tuple(range(len(ordered)))
            and source_ordinals == tuple(range(len(source_ordinals)))
            and len({item.get("source_guest_pc") for item in ordered}) == 1
            and all(
                int(descriptor.get("access_size", -1))
                == int(native.get("access_size", -2))
                and descriptor.get("access_class") == native.get("access_class")
                and descriptor.get("fault_granularity")
                == native.get("fault_granularity")
                for descriptor, native in zip(
                    ordered, native_events, strict=True
                )
            )
        )
    first_access_offset, first_effect, _ = group_keys[0]
    last_access_offset = group_keys[-1][0]
    first_access = decoded.get(first_access_offset)
    last_access = decoded.get(last_access_offset)
    branch_condition = instruction.mnemonic.lower().removeprefix("b.")
    branch_condition = {"hs": "cs", "lo": "cc"}.get(branch_condition, branch_condition)
    target = int(instruction.operands[0].imm)
    companions_proved = (
        first_access_offset == instruction.address + instruction.size
        or _native_memory_guard_companions_match_source(
            instruction=instruction,
            access_offset=first_access_offset,
            condition=condition,
            source_effect_id=first_effect,
            decoded=decoded,
            source_effects=source_effects,
            unit=unit,
        )
    )
    # Every native memory operation and every intervening definition belongs
    # to this group. Hidden memory or control flow cannot be justified by the
    # presence of a later metadata access alone.
    group_offsets = {item[0] for item in group_keys}
    previous = instruction
    offset = int(instruction.address) + int(instruction.size)
    while offset <= last_access_offset:
        native = decoded.get(offset)
        if native is None or int(native.size) <= 0:
            complete_group = False
            break
        events = cache_memory_events(native)
        if events:
            if offset not in group_offsets:
                complete_group = False
                break
            if offset != int(previous.address) + int(previous.size):
                effect_id = next(item[1] for item in group_keys if item[0] == offset)
                companions_proved = companions_proved and (
                    _native_memory_guard_companions_match_source(
                        instruction=previous,
                        access_offset=offset,
                        condition=condition,
                        source_effect_id=effect_id,
                        decoded=decoded,
                        source_effects=source_effects,
                        unit=unit,
                    )
                )
            previous = native
        elif any(native.group(group) for group in (
            capstone.CS_GRP_JUMP, capstone.CS_GRP_CALL,
            capstone.CS_GRP_RET, capstone.CS_GRP_INT,
        )):
            complete_group = False
            break
        offset += int(native.size)
    local_skip = (
        last_access is not None
        and target == last_access_offset + last_access.size
        and target <= cache_end
    )
    # The same source predicate can also guard a following direct branch.
    # Its native lowering is an unconditional B immediately after the last
    # access, with the inverse guard joining immediately after that B.
    guarded_branch = decoded.get(
        last_access_offset + int(last_access.size)
    ) if last_access is not None else None
    arm_effects = tuple(
        effect for effect in source_effects
        if effect.get("side") == "arm32_source"
    )
    last_positions = tuple(
        index for index, effect in enumerate(arm_effects)
        if str(effect.get("effect_id", "")) == group_keys[-1][1]
    )
    next_source = (
        arm_effects[last_positions[0] + 1]
        if len(last_positions) == 1 and last_positions[0] + 1 < len(arm_effects)
        else {}
    )
    source_branch = next_source.get("control_flow") or {}
    guarded_source_branch = (
        guarded_branch is not None
        and guarded_branch.mnemonic.lower() == "b"
        and len(guarded_branch.operands) == 1
        and guarded_branch.operands[0].type == capstone.CS_OP_IMM
        and target == int(guarded_branch.address) + int(guarded_branch.size)
        and target <= cache_end
        and (
            int(guarded_branch.operands[0].imm) in declared_target_offsets
            or int(guarded_branch.operands[0].imm) in decoded
        )
        and source_branch.get("kind") == "conditional_direct_branch"
        and _arm_branch_condition(
            str(source_branch.get("mnemonic") or next_source.get("mnemonic") or "")
        ) == condition
    )
    combined_source_branch = (
        target in declared_target_offsets
        and _native_guard_combines_source_memory_and_branch(
            condition=condition,
            branch_condition=branch_condition,
            source_effect_ids=tuple(item[1] for item in group_keys),
            source_effects=source_effects,
        )
    )
    if (
        not complete_group
        or inverse.get(condition) != branch_condition
        or first_access is None
        or last_access is None
        or not companions_proved
        or not (local_skip or combined_source_branch or guarded_source_branch)
    ):
        raise MprojCacheError("MPROJ_MEMORY_PREDICATE: native guard is not proved")


def _native_guard_combines_source_memory_and_branch(
    *,
    condition: str,
    branch_condition: str,
    source_effect_ids: tuple[str, ...],
    source_effects: tuple[Mapping[str, Any], ...],
) -> bool:
    """Prove one native branch implements a predicate and its source branch."""

    aliases = {"hs": "cs", "lo": "cc"}
    inverse = {
        "eq": "ne", "ne": "eq", "cs": "cc", "cc": "cs",
        "mi": "pl", "pl": "mi", "vs": "vc", "vc": "vs",
        "hi": "ls", "ls": "hi", "ge": "lt", "lt": "ge",
        "gt": "le", "le": "gt",
    }
    condition = aliases.get(condition, condition)
    branch_condition = aliases.get(branch_condition, branch_condition)
    arm_effects = tuple(
        effect for effect in source_effects
        if effect.get("side") == "arm32_source"
    )
    positions: list[int] = []
    for effect_id in dict.fromkeys(source_effect_ids):
        matches = tuple(
            index for index, effect in enumerate(arm_effects)
            if str(effect.get("effect_id", "")) == effect_id
        )
        if len(matches) != 1:
            return False
        positions.append(matches[0])
    if (
        not positions
        or positions != list(range(positions[0], positions[0] + len(positions)))
        or positions[-1] + 1 >= len(arm_effects)
        or inverse.get(condition) != branch_condition
    ):
        return False
    branch = arm_effects[positions[-1] + 1]
    flow = branch.get("control_flow") or {}
    return (
        flow.get("kind") == "conditional_direct_branch"
        and _arm_branch_condition(
            str(flow.get("mnemonic") or branch.get("mnemonic") or "")
        ) == branch_condition
    )


def _native_memory_guard_companions_match_source(
    *,
    instruction: Any,
    access_offset: int,
    condition: str,
    source_effect_id: str,
    decoded: Mapping[int, Any],
    source_effects: tuple[Mapping[str, Any], ...],
    unit: Any | None = None,
) -> bool:
    """Prove every instruction between an inverse guard and its memory event."""

    import capstone

    companions = []
    offset = int(instruction.address) + int(instruction.size)
    while offset < access_offset:
        companion = decoded.get(offset)
        if companion is None or int(companion.size) <= 0:
            return False
        companions.append(companion)
        offset += int(companion.size)
    if offset != access_offset or not companions:
        return False

    arm_effects = tuple(
        effect
        for effect in source_effects
        if effect.get("side") == "arm32_source"
    )
    memory_indices = tuple(
        index
        for index, effect in enumerate(arm_effects)
        if str(effect.get("effect_id", "")) == source_effect_id
    )
    if len(memory_indices) != 1 or memory_indices[0] < len(companions):
        return False
    memory_index = memory_indices[0]
    paired_effects = arm_effects[
        memory_index - len(companions):memory_index
    ]

    def source_operand(operand: Mapping[str, Any]) -> tuple[str, int] | None:
        if (
            operand.get("shift_type", 0)
            or operand.get("shift_value", 0)
            or operand.get("shift_register")
        ):
            return None
        if operand.get("type") == "immediate":
            return "imm", int(operand.get("value", 0)) & 0xFFFF_FFFF
        if operand.get("type") != "register":
            return None
        register = _arm_gpr_index(str(operand.get("name", "")))
        return ("reg", register) if register is not None else None

    def cache_operand(
        native: Any, operand: Any
    ) -> tuple[str, int] | None:
        if operand.type == capstone.CS_OP_IMM:
            value = int(operand.imm)
            shift = getattr(operand, "shift", None)
            shift_type = int(getattr(shift, "type", 0))
            shift_value = int(getattr(shift, "value", 0))
            if shift_type:
                if shift_type != 1 or shift_value != 12:
                    return None
                value <<= shift_value
            return "imm", value & 0xFFFF_FFFF
        if operand.type != capstone.CS_OP_REG:
            return None
        name = native.reg_name(operand.reg).lower()
        if (
            len(name) < 2
            or name[0] != "w"
            or not name[1:].isdigit()
            or not 0 <= int(name[1:]) <= 14
        ):
            return None
        shift = getattr(operand, "shift", None)
        if int(getattr(shift, "type", 0)) or int(getattr(shift, "value", 0)):
            return None
        return "reg", int(name[1:])

    for effect, native in zip(paired_effects, companions, strict=True):
        mnemonic = str(effect.get("mnemonic", "")).lower()
        predicate = _predicated_effect_condition(mnemonic)
        if native.mnemonic.lower() == "fmov":
            if (
                unit is None or predicate != condition
                or _folded_vldr_literal_output(
                    unit=unit, effect=effect, instruction=native,
                    decoded=decoded, validate_predicate_guard=False,
                ) is None
            ):
                return False
            continue
        operation = mnemonic[:-2] if predicate is not None else mnemonic
        if operation == "movw":
            operation = "mov"
        if (
            predicate != condition
            or operation not in {"add", "sub", "mov", "orr"}
            or native.mnemonic.lower() != operation
            or bool((effect.get("flags") or {}).get("writes_nzcv"))
            or any(
                str(name).lower() in {"pc", "cpsr", "apsr", "nzcv"}
                for name in effect.get("register_writes", ())
            )
        ):
            return False
        expected = tuple(
            source_operand(operand)
            for operand in effect.get("operands", ())
            if isinstance(operand, Mapping)
        )
        observed = tuple(
            cache_operand(native, operand) for operand in native.operands
        )
        if not expected or None in expected or expected != observed:
            return False
    return True


def _folded_accumulator_input(
    effects: tuple[Mapping[str, Any], ...], index: int, guest: str, precision: str,
) -> str:
    """Prove an unconditional entry-value move into an expanded accumulator."""
    shape = _vector_register_shape(guest)
    assert shape is not None
    folding_barrier = False
    for prior_index in range(index - 1, -1, -1):
        prior = effects[prior_index]
        writes = _GuestVectorWrites(str(name).lower() for name in prior.get("register_writes", ()))
        base, condition, kind = normalize_mproj_fp_mnemonic(str(prior.get("mnemonic", "")))
        if guest in writes:
            operands = tuple(prior.get("operands", ()))
            if (
                base != "vmov" or condition is not None or kind != precision
                or len(operands) != 2
                or any(item.get("type") != "register" for item in operands)
                or str(operands[0].get("name", "")).lower() != guest
            ):
                raise MprojCacheError("MPROJ_VECTOR_MAPPING: accumulator definition is not an unconditional move")
            source = str(operands[1].get("name", "")).lower()
            if (_vector_register_shape(source) or (0, 0))[1] != shape[1]:
                raise MprojCacheError("MPROJ_VECTOR_MAPPING: accumulator move width differs")
            if any(source in _GuestVectorWrites(str(name).lower() for name in item.get("register_writes", ())) for item in effects[:prior_index]):
                raise MprojCacheError("MPROJ_VECTOR_MAPPING: folded accumulator source is not live at entry")
            if folding_barrier:
                raise MprojCacheError("MPROJ_VECTOR_MAPPING: accumulator folding crosses control or flags")
            return source
        if (
            any(str(name).lower() in {"pc", "cpsr", "apsr", "nzcv"} for name in prior.get("register_writes", ()))
            or base in {"b", "bx", "bl", "blx", "cbz", "cbnz", "tbb", "tbh", "cmp", "cmn", "tst", "teq", "vmrs"}
            or prior.get("control_flow")
        ):
            # A barrier prevents folding an earlier definition into this
            # accumulate. It does not invalidate an untouched entry value.
            # Continue scanning so a definition before the barrier cannot be
            # mistaken for an entry value either.
            folding_barrier = True
    return guest


def _cache_vector_mapping_is_compatible(
    mappings: Mapping[str, _CacheVectorSlice],
    guest: str,
    host_slice: _CacheVectorSlice,
) -> bool:
    """Reject host overlap unless both views name the same guest bytes."""

    guest_shape = _vector_register_shape(guest)
    if guest_shape is None:
        return False
    prior = mappings.get(guest)
    if prior is not None:
        return prior == host_slice
    guest_offset, _ = guest_shape
    for other_guest, other_slice in mappings.items():
        if other_slice.host_register != host_slice.host_register:
            continue
        overlap_start = max(other_slice.byte_offset, host_slice.byte_offset)
        overlap_end = min(
            other_slice.byte_offset + other_slice.width,
            host_slice.byte_offset + host_slice.width,
        )
        if overlap_start >= overlap_end:
            continue
        other_shape = _vector_register_shape(other_guest)
        if other_shape is None or (
            guest_offset - host_slice.byte_offset
            != other_shape[0] - other_slice.byte_offset
        ):
            return False
    return True


def _host_vector_register(name: str) -> tuple[int, int] | None:
    """Return an AArch64 SIMD register index and architectural view width."""

    normalized = str(name).lower()
    if len(normalized) < 2 or normalized[0] not in {"h", "s", "d", "q", "v"}:
        return None
    if not normalized[1:].isdigit():
        return None
    index = int(normalized[1:])
    if not 0 <= index < 32:
        return None
    return index, {"h": 2, "s": 4, "d": 8, "q": 16, "v": 16}[normalized[0]]


def _aarch64_gpr_index(name: str) -> int | None:
    """Return the architectural index of an ordinary AArch64 W/X register."""

    normalized = str(name).lower()
    if (
        len(normalized) < 2
        or normalized[0] not in {"w", "x"}
        or not normalized[1:].isdigit()
    ):
        return None
    index = int(normalized[1:])
    return index if 0 <= index < 31 else None


def _cache_joined_gpr_pair_matches(
    *,
    decoded: Mapping[int, Any],
    cache_start: int,
    before_offset: int,
    joined_register: str,
    low_guest: str,
    high_guest: str,
) -> bool:
    """Prove the exact low/high word construction used by a split ARM VMOV."""

    import capstone

    low_index = _arm_gpr_index(low_guest)
    high_index = _arm_gpr_index(high_guest)
    joined_index = _aarch64_gpr_index(joined_register)
    if low_index is None or high_index is None or joined_index is None:
        return False
    candidates = tuple(
        instruction
        for offset, instruction in sorted(decoded.items())
        if cache_start <= offset < before_offset
    )
    if not candidates:
        # Register adjacency is not a packed-value entry contract.
        return False
    instruction = candidates[-1]
    registers = tuple(
        instruction.reg_name(operand.reg).lower()
        for operand in instruction.operands
        if operand.type == capstone.CS_OP_REG
    )
    if instruction.mnemonic.lower() != "orr" or len(registers) != 3:
        return False
    shift = getattr(instruction.operands[2], "shift", None)
    return (
        _aarch64_gpr_index(registers[0]) == joined_index
        and _aarch64_gpr_index(registers[1]) == low_index
        and _aarch64_gpr_index(registers[2]) == high_index
        and int(getattr(shift, "type", 0)) == 1
        and int(getattr(shift, "value", 0)) == 32
    )


def _merge_vector_live_values(
    mappings: tuple[tuple[str, _CacheVectorSlice], ...] | list[tuple[str, _CacheVectorSlice]], vector_image: bytes,
) -> dict[int, tuple[int, int]]:
    """Merge entry slices using their true overlap and architectural ownership."""
    values: dict[int, tuple[int, int]] = {}
    owners: dict[tuple[int, int], int] = {}
    for guest, host_slice in mappings:
        shape = _vector_register_shape(guest)
        if shape is None or shape[1] != host_slice.width:
            raise MprojCacheError("MPROJ_VECTOR_MAPPING: live slice shape differs")
        start, width = shape
        for index in range(width):
            location = (host_slice.host_register, host_slice.byte_offset + index)
            if owners.setdefault(location, start + index) != start + index:
                raise MprojCacheError("MPROJ_VECTOR_MAPPING: live slice provenance conflicts")
        shift = host_slice.byte_offset * 8
        mask = ((1 << (width * 8)) - 1) << shift
        shifted = int.from_bytes(vector_image[start:start + width], "little") << shift
        previous, previous_mask = values.get(host_slice.host_register, (0, 0))
        if (previous ^ shifted) & (previous_mask & mask):
            raise MprojCacheError("MPROJ_VECTOR_MAPPING: live slice values conflict")
        values[host_slice.host_register] = ((previous & ~mask) | shifted, previous_mask | mask)
    return values


def validate_mproj_fp_unit_execution_shape(
    *,
    unit: Any,
    cache: MprojCache,
    binding_profile: MprojDecodedBindingProfile | None = None,
) -> None:
    """Run the runner's static mapping proof without creating an emulator."""
    import capstone
    from .mproj_fp_semantics import is_exact_vmrs_nzcv_transfer

    if unit.cache_sha256 != cache.sha256:
        raise MprojCacheError("MPROJ_FP_SHAPE: cache identity differs")
    fragment = cache.fragments[unit.owner_fragment_index]
    start = fragment.code_offset_instructions * 4
    if not start <= unit.cache_start < unit.cache_end <= start + len(fragment.code):
        raise MprojCacheError("MPROJ_FP_SHAPE: cache range differs")
    decoder = capstone.Cs(capstone.CS_ARCH_ARM64, capstone.CS_MODE_LITTLE_ENDIAN)
    decoder.detail = True
    code = fragment.code[unit.cache_start - start:unit.cache_end - start]
    decoded = {item.address: item for item in decoder.disasm(code, unit.cache_start)}
    if sum(item.size for item in decoded.values()) != len(code):
        raise MprojCacheError("MPROJ_FP_SHAPE: cache decode is incomplete")
    transfers = sum(is_exact_vmrs_nzcv_transfer(effect) for effect in unit.normalized_effects)
    if transfers != len(source_fp_immediate_transfer_ordinals(unit.normalized_effects)):
        raise MprojCacheError("MPROJ_FP_SHAPE: unproved VMRS transfer cutpoint")
    stack_delta = stack_delta_min = stack_delta_max = 0
    for effect in (
        item for item in unit.normalized_effects
        if item.get("side") == "arm32_source"
        and "sp" in {str(name).lower() for name in item.get("register_writes", ())}
    ):
        mnemonic = str(effect.get("mnemonic", "")).lower()
        operands = tuple(effect.get("operands", ()))
        if (
            mnemonic not in {"add", "sub"}
            or len(operands) != 3
            or any(not isinstance(item, Mapping) for item in operands)
            or tuple(str(item.get("name", "")).lower() for item in operands[:2])
            != ("sp", "sp")
            or operands[2].get("type") != "immediate"
        ):
            stack_delta = 0
            break
        value = int(operands[2].get("value", 0))
        stack_delta += value if mnemonic == "add" else -value
        stack_delta_min = min(stack_delta_min, stack_delta)
        stack_delta_max = max(stack_delta_max, stack_delta)
    if stack_delta_max - stack_delta_min >= GUEST_REGION_SIZE:
        raise MprojCacheError("MPROJ_FP_SHAPE: stack span exceeds bounded mapping")
    _validate_fp_transfer_cache_shape(unit, decoded, None)
    predicated_groups: dict[tuple[str, int, str], list[Mapping[str, Any]]] = {}
    for access in unit.memory_accesses:
        condition = str(access.get("source_condition", "al"))
        if condition == "al":
            continue
        key = (
            str(access.get("source_effect_id", "")),
            int(access.get("cache_instruction_offset", -1)),
            condition,
        )
        predicated_groups.setdefault(key, []).append(access)
    for (_, access_offset, _), accesses in predicated_groups.items():
        guards = tuple(
            instruction
            for instruction in decoded.values()
            if _is_conditional_direct_jump(instruction)
            and instruction.operands
            and instruction.operands[0].type == capstone.CS_OP_IMM
            and instruction.address + instruction.size <= access_offset
            < int(instruction.operands[0].imm)
        )
        if len(guards) != 1:
            raise MprojCacheError("MPROJ_FP_SHAPE: predicated memory guard is outside unit")
        _validate_native_memory_guard(
            guards[0], tuple(accesses), decoded, cache_end=unit.cache_end,
            source_effects=unit.normalized_effects,
        )
    binding_indices = {
        int(cutpoint.key.bindings_index)
        for cutpoint in unit.entry_cutpoints
        if cutpoint.side.value == "aarch64_cache"
    }
    if (
        len(binding_indices) != 1
        or not 0 <= next(iter(binding_indices), -1) < len(cache.binding_profiles)
    ):
        raise MprojCacheError("MPROJ_FP_SHAPE: entry binding is ambiguous")
    binding_index = next(iter(binding_indices))
    if binding_profile is None:
        binding_profile = _decode_mproj_binding_profile_cached(
            cache.binding_profiles[binding_index], binding_index
        )
    elif binding_profile.index != binding_index:
        raise MprojCacheError("MPROJ_FP_SHAPE: entry binding differs")
    _materialize_cache_unit_vector_live_ins(
        engine=None,
        unit=unit,
        decoded=decoded,
        vector_image=bytes(256),
        binding_profile=binding_profile,
    )


@lru_cache(maxsize=4096)
def _decode_mproj_binding_profile_cached(
    profile: Any, index: int
) -> MprojDecodedBindingProfile:
    return decode_mproj_binding_profile(profile, index=index)


def _match_cache_half_conversion(
    effect: Mapping[str, Any], instructions: tuple[Any, ...],
) -> tuple[int, list[tuple[str, _CacheVectorSlice]], tuple[str, _CacheVectorSlice]]:
    """Prove FCVT plus the packed-half extraction or preserving insertion."""
    import capstone
    from capstone.arm64_const import ARM64_VAS_1H

    def fail() -> None:
        raise MprojCacheError("MPROJ_VECTOR_MAPPING: half conversion lowering differs")

    def registers(instruction: Any) -> tuple[str, ...]:
        return tuple(instruction.reg_name(o.reg).lower() for o in instruction.operands
                     if o.type == capstone.CS_OP_REG)

    def slice_for(name: str, width: int) -> _CacheVectorSlice:
        host = _host_vector_register(name)
        if host is None:
            fail()
        assert host is not None
        return _CacheVectorSlice(host[0], name, 0, width)

    base, _, suffix = normalize_mproj_fp_mnemonic(str(effect["mnemonic"]))
    destination_type, source_type = (suffix or "").split(".")
    destination, source = (str(o["name"]).lower() for o in effect["operands"])
    narrow = destination_type == "f16"
    lane = int(base == "vcvtt")
    count = 2 if narrow or lane else 1
    if len(instructions) < count:
        fail()
    sequence = instructions[:count]
    if any(b.address != a.address + a.size for a, b in zip(sequence, sequence[1:])):
        fail()
    convert = sequence[0] if narrow or not lane else sequence[1]
    names = registers(convert)
    wide = source_type if narrow else destination_type
    prefix, width = ("d", 8) if wide == "f64" else ("s", 4)
    if (convert.mnemonic.lower() != "fcvt" or len(names) != 2
            or len(convert.operands) != 2
            or not names[int(narrow)].startswith(prefix)
            or not names[int(not narrow)].startswith("h")):
        fail()
    if narrow:
        insert = sequence[1]
        inserted = registers(insert)
        if (insert.mnemonic.lower() not in {"mov", "ins"} or len(inserted) != 2
                or len(insert.operands) != 2
                or any(o.vas != ARM64_VAS_1H for o in insert.operands)
                or tuple(o.vector_index for o in insert.operands) != (lane, 0)
                or inserted[1] != "v" + names[0][1:]
                or inserted[0] == inserted[1]):
            fail()
        output = slice_for(inserted[0], 4)
        # Seed the entire Sd so that the non-selected half survives INS.
        return count, [(source, slice_for(names[1], width)), (destination, output)], (destination, output)
    if lane:
        extract = sequence[0]
        extracted = registers(extract)
        if (extract.mnemonic.lower() not in {"mov", "dup"} or len(extracted) != 2
                or len(extract.operands) != 2 or extracted[0] != names[1]
                or extract.operands[1].vas != ARM64_VAS_1H
                or extract.operands[1].vector_index != 1):
            fail()
        source_host = extracted[1]
    else:
        source_host = names[1]
    return count, [(source, slice_for(source_host, 4))], (destination, slice_for(names[0], width))


def _match_cache_fixed_conversion(
    effect: Mapping[str, Any], instructions: tuple[Any, ...], decoded: Mapping[int, Any],
) -> tuple[int, list[tuple[str, _CacheVectorSlice]], tuple[str, _CacheVectorSlice]]:
    """Prove scaled scalar conversion, integer width, and required RN scope.

    A 16-bit destination needs saturation and IOC semantics, not truncation or
    SQXTN (which reports QC). Such output lowerings are deliberately unadmitted.
    """
    import capstone
    from capstone.arm64_const import ARM64_SYSREG_FPCR

    def fail(reason: str = "lowering differs") -> None:
        raise MprojCacheError(f"MPROJ_VECTOR_MAPPING: fixed conversion {reason}")

    def names(instruction: Any) -> tuple[str, ...]:
        return tuple(instruction.reg_name(o.reg).lower() for o in instruction.operands
                     if o.type == capstone.CS_OP_REG)

    def at(address: int) -> Any:
        instruction = decoded.get(address)
        if instruction is None:
            fail()
        return instruction

    _, _, suffix = normalize_mproj_fp_mnemonic(str(effect["mnemonic"]))
    destination_type, source_type = (suffix or "").split(".")
    to_float = destination_type.startswith("f")
    floating = destination_type if to_float else source_type
    fixed = source_type if to_float else destination_type
    signed, bits = fixed.startswith("s"), int(fixed[1:])
    if not to_float and bits != 32:
        fail("16-bit saturation is unsupported")
    width = 8 if floating == "f64" else 4
    guest = str(effect["operands"][0]["name"]).lower()
    scale = int(effect["operands"][2]["value"])
    if not instructions:
        fail()
    start = instructions[0].address
    current = at(start)
    input_host = None
    bridged = width == 8 or bits == 16
    bridge_register = None
    if to_float and bridged:
        regs = names(current)
        if (current.mnemonic.lower() != "fmov" or len(regs) != 2
                or not regs[0].startswith("w") or not regs[1].startswith("s")
                or not 16 <= (_aarch64_gpr_index(regs[0]) or 0) <= 18):
            fail("input bridge differs")
        bridge_register, input_host = regs
        current = at(current.address + 4)
        if bits == 16:
            if (current.mnemonic.lower() != ("sxth" if signed else "uxth")
                    or names(current) != (bridge_register, bridge_register)):
                fail("input extension differs")
            current = at(current.address + 4)
    operation = ("scvtf" if signed else "ucvtf") if to_float else ("fcvtzs" if signed else "fcvtzu")
    regs = names(current)
    if (current.mnemonic.lower() != operation or len(regs) != 2
            or len(current.operands) != 3
            or current.operands[2].type != capstone.CS_OP_IMM
            or current.operands[2].imm != scale):
        fail("scale or operation differs")
    prefix = "d" if width == 8 else "s"
    if to_float:
        if (not regs[0].startswith(prefix)
                or (regs[1] != bridge_register if bridged else not regs[1].startswith("s"))):
            fail("precision differs")
        input_host = input_host or regs[1]
        output_host = regs[0]
        end = current.address + 4
        if width == 4 and bits == 32:
            # Fixed->F32 rounds to nearest regardless of FPSCR.RMode. Require
            # an actual native save/clear/restore scope; never repair a plain
            # SCVTF by silently changing emulator controls.
            save, clear, set_rn, restore = (at(current.address + delta) for delta in (-12, -8, -4, 4))
            saved, cleared = names(save), names(clear)
            if (save.mnemonic.lower() != "mrs" or len(saved) != 1
                    or len(save.operands) != 2 or save.operands[1].reg != ARM64_SYSREG_FPCR
                    or clear.mnemonic.lower() != "and" or len(cleared) != 2
                    or len(clear.operands) != 3 or cleared[1] != saved[0]
                    or clear.operands[2].type != capstone.CS_OP_IMM
                    or clear.operands[2].imm & 0xFFFFFFFFFFFFFFFF != 0xFFFFFFFFFF3FFFFF
                    or cleared[0] == saved[0]
                    or any(not n.startswith("x") or not 16 <= (_aarch64_gpr_index(n) or 0) <= 18
                           for n in (saved[0], cleared[0]))
                    or set_rn.mnemonic.lower() != "msr" or names(set_rn) != (cleared[0],)
                    or len(set_rn.operands) != 2 or set_rn.operands[0].reg != ARM64_SYSREG_FPCR
                    or restore.mnemonic.lower() != "msr" or names(restore) != saved
                    or len(restore.operands) != 2 or restore.operands[0].reg != ARM64_SYSREG_FPCR):
                fail("round-to-nearest scope is missing")
            end += 4
    else:
        if not regs[1].startswith(prefix):
            fail("precision differs")
        input_host = regs[1]
        end = current.address + 4
        if width == 4:
            if not regs[0].startswith("s"):
                fail("output width differs")
            output_host = regs[0]
        else:
            if not regs[0].startswith("w") or not 16 <= (_aarch64_gpr_index(regs[0]) or 0) <= 18:
                fail("output bridge differs")
            integer = "x" + regs[0][1:]
            if signed:
                extension = at(end)
                if extension.mnemonic.lower() != "sxtw" or names(extension) != (integer, regs[0]):
                    fail("output extension differs")
                end += 4
            move = at(end)
            moved = names(move)
            if (move.mnemonic.lower() != "fmov" or len(moved) != 2
                    or not moved[0].startswith("d") or moved[1] != integer):
                fail("output bridge differs")
            output_host = moved[0]
            end += 4
    count = sum(start <= i.address < end for i in instructions)
    source_slice = _CacheVectorSlice(int(input_host[1:]), input_host, 0, width)
    destination_slice = _CacheVectorSlice(int(output_host[1:]), output_host, 0, width)
    return count, [(guest, source_slice)], (guest, destination_slice)


def _materialize_cache_unit_vector_live_ins(
    *,
    engine: Any,
    unit: Any,
    decoded: Mapping[int, Any],
    vector_image: bytes,
    binding_profile: MprojDecodedBindingProfile | None = None,
) -> dict[str, _CacheVectorSlice]:
    """Populate SIMD temporaries live at an internal paired-unit entry."""

    import capstone
    from unicorn import arm64_const

    from .mproj_fp_semantics import validate_mproj_fp_source_shapes
    validate_mproj_fp_source_shapes(unit.normalized_effects)

    semantic_names = {
        "vldr": {"ldr", "ldur"},
        "vstr": {"str", "stur"},
        "vld1": {"ld1"},
        "vst1": {"st1"},
        "vsub": {"fsub"},
        "vadd": {"fadd"},
        "vmul": {"fmul"},
        "vdiv": {"fdiv"},
        "vabs": {"fabs"},
        "vneg": {"fneg"},
        "vnmul": {"fnmul"},
        "vsqrt": {"fsqrt"},
        "vcmp": {"fcmp"},
        "vcmpe": {"fcmpe"},
        "vdup": {"dup"},
        "vmov": {"fcsel", "fmov", "mov", "movi"},
        "vcvt": {"fcvt", "fcvtzs", "fcvtzu", "scvtf", "ucvtf"},
        "vcvtb": {"fcvt"},
        "vcvtt": {"fcvt"},
        "vfma": {"fmadd"},
        "vfms": {"fmsub"},
        "vfnma": {"fnmadd"},
        "vfnms": {"fnmsub"},
    }

    def source_vector_names(effect: Mapping[str, Any]) -> list[str]:
        return [
            str(item.get("name", "")).lower()
            for item in effect.get("operands", ())
            if isinstance(item, Mapping)
            and item.get("type") == "register"
            and _vector_register_shape(str(item.get("name", ""))) is not None
        ]

    def cache_vector_names(instruction: Any) -> list[str]:
        return [
            instruction.reg_name(item.reg).lower()
            for item in instruction.operands
            if item.type == capstone.CS_OP_REG
            and _host_vector_register(instruction.reg_name(item.reg)) is not None
        ]

    def source_semantic_mnemonic(effect: Mapping[str, Any]) -> str:
        mnemonic = str(effect.get("mnemonic", "")).lower()
        return normalize_mproj_fp_mnemonic(mnemonic)[0]

    source_effects = tuple(
        item
        for item in unit.normalized_effects
        if item.get("side") == "arm32_source"
        and source_vector_names(item)
        and source_semantic_mnemonic(item) in {*semantic_names, "vmla", "vmls", "vnmla", "vnmls"}
    )
    cache_instructions = tuple(
        instruction
        for offset, instruction in sorted(decoded.items())
        if unit.cache_start <= offset < unit.cache_end
        and cache_vector_names(instruction)
    )
    _materialize_composite_cache_vector_live_ins(
        engine=engine,
        source_effects=tuple(
            item
            for item in unit.normalized_effects
            if item.get("side") == "arm32_source"
        ),
        cache_instructions=cache_instructions,
        vector_image=vector_image,
    )
    if not source_effects:
        return _CacheVectorDefinitions()
    cursor = 0
    written: set[str] = _GuestVectorWrites()
    folded_source_effects: set[int] = set()
    folded_accumulator_sources: dict[int, str] = {}
    live_mappings: list[tuple[str, _CacheVectorSlice]] = []
    projection_mappings = _CacheVectorDefinitions()
    host_provenance: dict[tuple[int, int], tuple[int, str]] = {}

    def host_slice_matches_guest(
        guest: str, host_slice: _CacheVectorSlice
    ) -> bool:
        guest_shape = _vector_register_shape(guest)
        return bool(
            guest_shape
            and guest_shape[1] == host_slice.width
            and all(
                host_provenance.get(
                    (host_slice.host_register, host_slice.byte_offset + index)
                , (-1, "unknown"))[0] == guest_shape[0] + index
                for index in range(host_slice.width)
            )
        )

    def record_host_provenance(
        guest: str,
        host_slice: _CacheVectorSlice,
        *,
        overwrite: bool,
        source: str,
    ) -> None:
        guest_shape = _vector_register_shape(guest)
        if guest_shape is None or guest_shape[1] != host_slice.width:
            raise MprojCacheError(
                "MPROJ_VECTOR_MAPPING: native stack transfer width differs"
            )
        if overwrite:
            host_provenance.update(
                ((host_slice.host_register, byte), (-1, source))
                for byte in range(16)
            )
        for index in range(host_slice.width):
            location = (
                host_slice.host_register,
                host_slice.byte_offset + index,
            )
            expected = guest_shape[0] + index
            prior = host_provenance.get(location)
            if (
                not overwrite
                and prior is not None
                and prior[0] != expected
                and prior[1] == "stack"
            ):
                raise MprojCacheError(
                    "MPROJ_VECTOR_MAPPING: native stack reload provenance differs"
                )
            host_provenance[location] = (expected, source)

    for binding in (binding_profile.vector_bindings if binding_profile else ()):
        record_host_provenance(
            f"{binding.guest_view.value}{binding.guest_index}",
            _CacheVectorSlice(
                binding.host_register,
                f"{binding.guest_view.value}{binding.host_register}",
                0,
                binding.byte_size,
            ),
            overwrite=False,
            source="binding",
        )

    def accept_native_stack_transfer(instruction: Any) -> bool:
        transfer = _cache_native_vector_stack_transfer(instruction)
        if transfer is None:
            return False
        if transfer.access_class == "read":
            record_host_provenance(
                transfer.guest,
                transfer.host_slice,
                overwrite=True,
                source="stack",
            )
        elif not host_slice_matches_guest(transfer.guest, transfer.host_slice):
            guest_shape = _vector_register_shape(transfer.guest)
            assert guest_shape is not None
            hard_conflict = any(
                prior is not None
                and prior[1] in {"semantic", "stack"}
                and prior[0] != guest_shape[0] + index
                for index in range(transfer.host_slice.width)
                for prior in (
                    host_provenance.get(
                        (
                            transfer.host_slice.host_register,
                            transfer.host_slice.byte_offset + index,
                        )
                    ),
                )
            )
            if transfer.guest in written or hard_conflict:
                raise MprojCacheError(
                    "MPROJ_VECTOR_MAPPING: native stack store provenance differs"
                )
            # An internal unit entry may begin after the allocator assigned a
            # live guest value to this host register.  The exact canonical
            # store offset proves that entry relation, so materialize it just
            # as for an arithmetic live-in.
            live_mappings.append((transfer.guest, transfer.host_slice))
            projection_mappings.record_live_mapping(
                transfer.guest, transfer.host_slice
            )
            record_host_provenance(
                transfer.guest,
                transfer.host_slice,
                overwrite=True,
                source="stack",
            )
        return True

    def instruction_register_names(instruction: Any) -> tuple[str, ...]:
        return tuple(
            instruction.reg_name(operand.reg).lower()
            for operand in instruction.operands
            if operand.type == capstone.CS_OP_REG
        )

    def exact_host_slice(
        instruction: Any, name: str, width: int
    ) -> _CacheVectorSlice | None:
        shape = _host_vector_register(name)
        if shape is None:
            return None
        if shape[1] == width:
            return _CacheVectorSlice(shape[0], name, 0, width)
        if name.startswith("v"):
            lane_match = re.search(
                rf"\b{re.escape(name)}\.s\[0\]",
                instruction.op_str.lower(),
            )
            if lane_match is not None and width == 4:
                return _CacheVectorSlice(shape[0], name, 0, width)
            match = re.search(
                rf"\b{re.escape(name)}\.(\d+)([bhsd])\b",
                instruction.op_str.lower(),
            )
            if match is not None:
                lane_width = {"b": 1, "h": 2, "s": 4, "d": 8}[
                    match.group(2)
                ]
                if int(match.group(1)) * lane_width == width:
                    return _CacheVectorSlice(shape[0], name, 0, width)
        return None

    def replace_projection(
        guest: str, host_slice: _CacheVectorSlice, reason: str,
        *, completion_offset: int | None = None,
    ) -> None:
        offset = (int(cache_instructions[cursor - 1].address)
                  if completion_offset is None else completion_offset)
        projection_mappings.schedule_write(
            guest, host_slice, offset, conflict_reason=reason
        )
        record_host_provenance(
            guest, host_slice, overwrite=True, source="semantic"
        )

    def bind_input(
        guest: str, host_slice: _CacheVectorSlice, reason: str
    ) -> None:
        record_host_provenance(
            guest, host_slice, overwrite=False, source="semantic"
        )
        if guest in written:
            if not projection_mappings.matches(guest, host_slice):
                raise MprojCacheError(f"MPROJ_VECTOR_MAPPING: {reason}")
        else:
            live_mappings.append((guest, host_slice))
            projection_mappings.record_live_mapping(guest, host_slice)

    conversion_opcodes = {
        "f32.f64": "fcvt",
        "f64.f32": "fcvt",
        "f32.s32": "scvtf",
        "f32.u32": "ucvtf",
        "f64.s32": "scvtf",
        "s32.f32": "fcvtzs",
        "s32.f64": "fcvtzs",
        "u32.f32": "fcvtzu",
        "u32.f64": "fcvtzu",
    }

    for effect_index, effect in enumerate(source_effects):
        if effect_index in folded_source_effects:
            written.update(
                str(item).lower()
                for item in effect.get("register_writes", ())
            )
            continue
        source_mnemonic = source_semantic_mnemonic(effect)
        _, source_condition, source_type = normalize_mproj_fp_mnemonic(
            str(effect.get("mnemonic", ""))
        )
        if source_mnemonic in {"vcvtb", "vcvtt"}:
            # A half conversion owns its extraction/insertion too. In
            # particular, FCVT H alone does not preserve the other half of Sd.
            count, inputs, output = _match_cache_half_conversion(
                effect, cache_instructions[cursor:]
            )
            for guest, host_slice in inputs:
                bind_input(guest, host_slice, "half conversion input provenance differs")
            if count == 2:
                temporary = cache_instructions[cursor]
                temporary_host = _host_vector_register(temporary.reg_name(temporary.operands[0].reg))
                destination_shape = _vector_register_shape(output[0])
                assert temporary_host is not None and destination_shape is not None
                if any(host == temporary_host[0]
                       and not destination_shape[0] <= offset < sum(destination_shape)
                       for offset, (host, _) in projection_mappings.definitions.items()):
                    raise MprojCacheError("MPROJ_VECTOR_MAPPING: half temporary clobbers live guest bytes")
            replace_projection(*output, "half conversion output conflicts",
                               completion_offset=int(cache_instructions[cursor + count - 1].address))
            written.add(output[0])
            cursor += count
            continue
        if source_mnemonic == "vcvt" and len(effect.get("operands", ())) == 3:
            count, inputs, output = _match_cache_fixed_conversion(
                effect, cache_instructions[cursor:],
                {offset: i for offset, i in decoded.items()
                 if unit.cache_start <= offset < unit.cache_end},
            )
            for guest, host_slice in inputs:
                bind_input(guest, host_slice, "fixed conversion input provenance differs")
            replace_projection(*output, "fixed conversion output conflicts",
                               completion_offset=int(cache_instructions[cursor + count - 1].address))
            written.add(output[0])
            cursor += count
            continue
        if source_mnemonic in {"vmla", "vmls", "vnmla", "vnmls"}:
            while cursor < len(cache_instructions) and accept_native_stack_transfer(
                cache_instructions[cursor]
            ):
                cursor += 1
            count, inputs, output = _match_cache_expanded_accumulate(
                effect, cache_instructions[cursor:]
            )
            for operand_index, (guest, host_slice) in enumerate(inputs):
                if operand_index == 0:
                    guest = folded_accumulator_sources.get(id(effect), guest)
                bind_input(guest, host_slice, "expanded input provenance differs")
            # The product (and optional negation) is a temporary, not a guest
            # definition. It may not destroy a previously proved guest value.
            for temporary in cache_instructions[cursor:cursor + count - 1]:
                host = _host_vector_register(
                    temporary.reg_name(temporary.operands[0].reg)
                )
                assert host is not None
                if any(location[0] == host[0]
                       for location in projection_mappings.definitions.values()):
                    raise MprojCacheError(
                        "MPROJ_VECTOR_MAPPING: expanded temporary clobbers live guest bytes"
                    )
            cursor += count
            replace_projection(*output, "expanded output conflicts")
            written.add(output[0])
            continue
        strict_scalar = source_mnemonic in {
            "vabs", "vadd", "vcmp", "vcmpe", "vdiv", "vmul",
            "vneg", "vnmul", "vsqrt", "vsub",
        }
        if (
            source_mnemonic == "vmov"
            and source_type is None
            and source_condition is None
            and effect_index + 1 < len(source_effects)
        ):
            operands = tuple(
                item
                for item in effect.get("operands", ())
                if isinstance(item, Mapping)
            )
            following = source_effects[effect_index + 1]
            following_base, following_condition, following_type = (
                normalize_mproj_fp_mnemonic(
                    str(following.get("mnemonic", ""))
                )
            )
            following_vectors = source_vector_names(following)
            destination_name = (
                str(operands[0].get("name", "")).lower()
                if operands else ""
            )
            if (
                len(operands) == 2
                and operands[0].get("type") == "register"
                and operands[1].get("type") == "register"
                and (_vector_register_shape(destination_name) or (0, 0))[1] == 4
                and _vector_register_shape(str(operands[1].get("name", "")))
                is None
                and following_base == "vcvt"
                and following_condition is None
                and following_type in conversion_opcodes
                and len(following_vectors) == 2
                and following_vectors[1] == destination_name
            ):
                expected = conversion_opcodes[following_type]
                conversion_index = next(
                    (
                        index
                        for index in range(cursor, len(cache_instructions))
                        if cache_instructions[index].mnemonic.lower() == expected
                    ),
                    None,
                )
                earlier_move = next(
                    (
                        index
                        for index in range(
                            cursor,
                            conversion_index
                            if conversion_index is not None
                            else cursor,
                        )
                        if cache_instructions[index].mnemonic.lower()
                        in semantic_names["vmov"]
                    ),
                    None,
                )
                if conversion_index is not None and earlier_move is None:
                    registers = instruction_register_names(
                        cache_instructions[conversion_index]
                    )
                    if (
                        len(registers) == 2
                        and _host_vector_register(registers[1]) is None
                        and registers[1].startswith("w")
                        and registers[1][1:].isdigit()
                        and _arm_gpr_index(
                            str(operands[1].get("name", ""))
                        )
                        == int(registers[1][1:])
                    ):
                        written.add(following_vectors[1])
                        continue

        if source_mnemonic == "vmov" and source_type in {"f32", "f64"}:
            move_vectors = source_vector_names(effect)
            full_effects = tuple(
                item
                for item in unit.normalized_effects
                if item.get("side") == "arm32_source"
            )
            full_index = next(
                (
                    index
                    for index, item in enumerate(full_effects)
                    if item is effect
                ),
                None,
            )
            following_full = None
            if full_index is not None:
                # Integer address/control bookkeeping may remain between a
                # source VMOV and the vector accumulate into which the cache
                # folds it.  Stop at the next effect that actually touches a
                # vector view; an intervening vector use is a semantic barrier.
                following_full = next(
                    (
                        candidate
                        for candidate in full_effects[full_index + 1:]
                        if any(
                            _vector_register_shape(str(name)) is not None
                            for name in (
                                *candidate.get("register_reads", ()),
                                *candidate.get("register_writes", ()),
                            )
                        )
                        or source_vector_names(candidate)
                    ),
                    None,
                )
            following_base = (
                normalize_mproj_fp_mnemonic(
                    str(following_full.get("mnemonic", ""))
                )[0]
                if following_full is not None
                else ""
            )
            following_vectors = (
                source_vector_names(following_full)
                if following_full is not None
                else []
            )
            if (
                source_condition is None
                and len(move_vectors) == 2
                and following_base in {"vmla", "vmls", "vnmla", "vnmls"}
                and following_vectors
                and following_vectors[0] == move_vectors[0]
                and cursor < len(cache_instructions)
                and cache_instructions[cursor].mnemonic.lower()
                in {"fneg", "fmul", "fnmul"}
            ):
                following_index = next(index for index, item in enumerate(full_effects) if item is following_full)
                if _folded_accumulator_input(full_effects, following_index, move_vectors[0], source_type) != move_vectors[1]:
                    raise MprojCacheError("MPROJ_VECTOR_MAPPING: folded move provenance differs")
                folded_accumulator_sources[id(following_full)] = move_vectors[1]
                written.add(move_vectors[0])
                continue

        match = None
        match_index = None
        folded_literal_output = None
        while cursor < len(cache_instructions):
            candidate = cache_instructions[cursor]
            candidate_index = cursor
            cursor += 1
            if accept_native_stack_transfer(candidate):
                continue
            if source_mnemonic == "vldr":
                folded_literal_output = _folded_vldr_literal_output(
                    unit=unit,
                    effect=effect,
                    instruction=candidate,
                    decoded=decoded,
                )
                if folded_literal_output is not None:
                    match = candidate
                    match_index = candidate_index
                    break
            if (source_mnemonic == "vcvt" and candidate.mnemonic.lower() == "fmov"
                    and cursor < len(cache_instructions)):
                following = cache_instructions[cursor]
                bridge_names = instruction_register_names(candidate)
                conversion_names = instruction_register_names(following)
                if (conversion_opcodes.get(source_type or "") in {"scvtf", "ucvtf"}
                        and following.mnemonic.lower() == conversion_opcodes[source_type]
                        and following.address == candidate.address + candidate.size
                        and len(bridge_names) == len(conversion_names) == 2
                        and bridge_names[0] == conversion_names[1]
                        and bridge_names[0].startswith("w")
                        and bridge_names[1].startswith("s")):
                    # The conversion's existing bridge proof binds this S input
                    # and checks its exact precision/provenance below.
                    continue
            if candidate.mnemonic.lower() in semantic_names[source_mnemonic]:
                match = candidate
                match_index = candidate_index
                break
            raise MprojCacheError(
                "MPROJ_VECTOR_MAPPING: unexplained intervening FP definition"
            )
        if match is None:
            if strict_scalar or source_mnemonic in {"vcvt", "vmov"}:
                raise MprojCacheError(
                    "MPROJ_VECTOR_MAPPING: FP instruction differs"
                )
            raise MprojCacheError("MPROJ_VECTOR_MAPPING: unsupported correspondence")
        if folded_literal_output is not None:
            guest, host_slice = folded_literal_output
            replace_projection(
                guest,
                host_slice,
                "folded literal output conflicts",
            )
            written.add(guest)
            continue
        source_names = source_vector_names(effect)
        cache_names = cache_vector_names(match)
        if source_mnemonic in {"vfma", "vfms", "vfnma", "vfnms"}:
            prefix = "d" if source_type == "f64" else "s"
            registers = instruction_register_names(match)
            if (len(source_names) != 3 or len(registers) != 4
                    or len(match.operands) != 4
                    or any(not name.startswith(prefix) for name in registers)
                    or any(getattr(op, "vector_index", -1) not in {-1, None}
                           for op in match.operands)
                    or source_names[0] not in effect.get("register_writes", ())
                    or any(name not in effect.get("register_reads", ()) for name in source_names)):
                raise MprojCacheError("MPROJ_VECTOR_MAPPING: fused operands or precision differ")
            width = 8 if prefix == "d" else 4
            # AArch64 has an explicit addend. Keep its identity and operand
            # order, including NaN priority, even when guest registers alias.
            for guest, host in zip(source_names, (registers[3], registers[1], registers[2]), strict=True):
                bind_input(guest, _CacheVectorSlice(int(host[1:]), host, 0, width),
                           "fused input provenance differs")
            replace_projection(source_names[0],
                               _CacheVectorSlice(int(registers[0][1:]), registers[0], 0, width),
                               "fused output conflicts")
            written.add(source_names[0])
            continue
        if source_mnemonic in {"vld1", "vst1"}:
            # Preserve the per-lane host allocation, but commit writes at this
            # instruction's source position instead of at mapper entry.
            reads = {str(name).lower() for name in effect.get("register_reads", ())}
            writes = {str(name).lower() for name in effect.get("register_writes", ())}
            for guest in source_names:
                host_slice = composite_mappings.get(guest)
                if host_slice is None:
                    raise MprojCacheError("MPROJ_VECTOR_MAPPING: structure lane is missing")
                if guest in reads:
                    bind_input(guest, host_slice, "structure input provenance differs")
            for guest in source_names:
                if guest in writes:
                    replace_projection(guest, composite_mappings[guest], "structure output conflicts")
            written.update(writes)
            continue
        if source_mnemonic == "vmov" and source_type == "32":
            lane_operands = tuple(
                operand
                for operand in match.operands
                if operand.type == capstone.CS_OP_REG
                and _host_vector_register(match.reg_name(operand.reg)) is not None
                and int(getattr(operand, "vector_index", -1)) >= 0
            )
            guest_reads = {
                str(item).lower() for item in effect.get("register_reads", ())
            }
            guest_writes = {
                str(item).lower() for item in effect.get("register_writes", ())
            }
            registers = instruction_register_names(match)
            written_gprs = tuple(
                name for name in guest_writes if _arm_gpr_index(name) is not None
            )
            if (
                match.mnemonic.lower() != "mov"
                or len(source_names) != 1
                or source_names[0] not in guest_reads
                or len(lane_operands) != 1
                or ".s[" not in match.op_str.lower()
                or len(registers) != 2
                or len(written_gprs) != 1
                or _aarch64_gpr_index(registers[0])
                != _arm_gpr_index(written_gprs[0])
            ):
                raise MprojCacheError(
                    "MPROJ_VECTOR_MAPPING: VMOV.32 lane shape is unsupported"
                )
            guest = source_names[0]
            packed = projection_mappings.get(guest)
            lane = lane_operands[0]
            lane_host = _host_vector_register(match.reg_name(lane.reg))
            lane_offset = int(lane.vector_index) * 4
            if (
                packed is None
                or lane_host is None
                or packed.host_register != lane_host[0]
                or lane_offset < packed.byte_offset
                or lane_offset + 4 > packed.byte_offset + packed.width
                or not projection_mappings.matches(guest, packed)
            ):
                raise MprojCacheError(
                    "MPROJ_VECTOR_MAPPING: VMOV.32 lane provenance is missing"
                )
            continue
        if source_mnemonic == "vcvt":
            if source_condition is not None:
                _validate_native_predicated_fp_sequence(
                    condition=source_condition,
                    first_offset=int(match.address),
                    end_offset=int(match.address) + int(match.size),
                    decoded=decoded,
                )
            expected_opcode = conversion_opcodes.get(source_type or "")
            widths = {
                "f32": 4,
                "s32": 4,
                "u32": 4,
                "f64": 8,
            }
            pieces = tuple((source_type or "").split("."))
            if (
                expected_opcode is None
                or match.mnemonic.lower() != expected_opcode
                or len(pieces) != 2
                or len(source_names) != 2
                or len(match.operands) != 2
                or source_names[0]
                not in {
                    str(item).lower()
                    for item in effect.get("register_writes", ())
                }
                or source_names[1]
                not in {
                    str(item).lower()
                    for item in effect.get("register_reads", ())
                }
                or any(
                    (_vector_register_shape(name) or (0, 0))[1]
                    != widths[piece]
                    for name, piece in zip(
                        source_names, pieces, strict=True
                    )
                )
            ):
                raise MprojCacheError(
                    "MPROJ_VECTOR_MAPPING: conversion precision or operands differ"
                )
            registers = instruction_register_names(match)
            if len(registers) != 2:
                raise MprojCacheError(
                    "MPROJ_VECTOR_MAPPING: conversion operands differ"
                )
            destination_slice = exact_host_slice(
                match, registers[0], widths[pieces[0]]
            )
            source_slice = exact_host_slice(
                match, registers[1], widths[pieces[1]]
            )
            if source_slice is None:
                prior = (
                    cache_instructions[match_index - 1]
                    if match_index is not None and match_index > 0
                    else None
                )
                prior_registers = (
                    instruction_register_names(prior)
                    if prior is not None
                    else ()
                )
                if (
                    prior is not None
                    and prior.mnemonic.lower() == "fmov"
                    and len(prior_registers) == 2
                    and prior_registers[0] == registers[1]
                ):
                    source_slice = exact_host_slice(
                        prior, prior_registers[1], widths[pieces[1]]
                    )
                elif source_names[1] not in written:
                    raise MprojCacheError(
                        "MPROJ_VECTOR_MAPPING: conversion input bridge is missing"
                    )
            if source_slice is not None:
                bind_input(
                    source_names[1],
                    source_slice,
                    "conversion input provenance differs",
                )
            if destination_slice is None:
                following_effect = (
                    source_effects[effect_index + 1]
                    if effect_index + 1 < len(source_effects)
                    else None
                )
                following_operands = tuple(
                    item
                    for item in (
                        following_effect.get("operands", ())
                        if following_effect is not None
                        else ()
                    )
                    if isinstance(item, Mapping)
                )
                following_base, following_condition, following_type = (
                    normalize_mproj_fp_mnemonic(
                        str(following_effect.get("mnemonic", ""))
                    )
                    if following_effect is not None
                    else ("", None, None)
                )
                folded_output_move = (
                    pieces[0] in {"s32", "u32"}
                    and registers[0].startswith("w")
                    and registers[0][1:].isdigit()
                    and following_base == "vmov"
                    and following_condition is None
                    and following_type is None
                    and len(following_operands) == 2
                    and following_operands[0].get("type") == "register"
                    and _vector_register_shape(
                        str(following_operands[0].get("name", ""))
                    )
                    is None
                    and _arm_gpr_index(
                        str(following_operands[0].get("name", ""))
                    )
                    == int(registers[0][1:])
                    and str(following_operands[1].get("name", "")).lower()
                    == source_names[0]
                )
                following = (
                    cache_instructions[match_index + 1]
                    if match_index is not None
                    and match_index + 1 < len(cache_instructions)
                    else None
                )
                following_registers = (
                    instruction_register_names(following)
                    if following is not None
                    else ()
                )
                if (
                    following is not None
                    and following.mnemonic.lower() == "fmov"
                    and len(following_registers) == 2
                    and following_registers[1] == registers[0]
                ):
                    destination_slice = exact_host_slice(
                        following,
                        following_registers[0],
                        widths[pieces[0]],
                    )
                    cursor = max(cursor, (match_index or 0) + 2)
                    if folded_output_move:
                        folded_source_effects.add(effect_index + 1)
                else:
                    if not folded_output_move:
                        raise MprojCacheError(
                            "MPROJ_VECTOR_MAPPING: conversion output bridge is missing"
                        )
                    folded_source_effects.add(effect_index + 1)
            if destination_slice is not None:
                replace_projection(
                    source_names[0],
                    destination_slice,
                    "conversion output conflicts",
                )
            written.update(
                str(item).lower()
                for item in effect.get("register_writes", ())
            )
            continue
        if source_mnemonic == "vdup":
            operands = tuple(
                item
                for item in effect.get("operands", ())
                if isinstance(item, Mapping)
            )
            reads = {
                str(item).lower()
                for item in effect.get("register_reads", ())
            }
            writes = {
                str(item).lower()
                for item in effect.get("register_writes", ())
            }
            registers = instruction_register_names(match)
            vector_operands = tuple(
                str(item.get("name", "")).lower()
                for item in operands
                if item.get("type") == "register"
                and _vector_register_shape(str(item.get("name", "")))
                is not None
            )
            gpr_operands = tuple(
                str(item.get("name", "")).lower()
                for item in operands
                if item.get("type") == "register"
                and _arm_gpr_index(str(item.get("name", ""))) is not None
            )
            width = (
                (_vector_register_shape(vector_operands[0]) or (0, 0))[1]
                if len(vector_operands) == 1
                else 0
            )
            destination_slice = (
                exact_host_slice(match, registers[0], width)
                if registers and width in {8, 16}
                else None
            )
            cache_gpr = (
                _aarch64_gpr_index(registers[1])
                if len(registers) == 2
                else None
            )
            if (
                source_type != "32"
                or match.mnemonic.lower() != "dup"
                or len(operands) != 2
                or len(vector_operands) != 1
                or len(gpr_operands) != 1
                or len(registers) != 2
                or destination_slice is None
                or vector_operands[0] not in writes
                or vector_operands[0] in reads
                or gpr_operands[0] not in reads
                or _arm_gpr_index(gpr_operands[0]) != cache_gpr
                or not re.search(
                    rf"\.{width // 4}s\b", match.op_str.lower()
                )
            ):
                raise MprojCacheError(
                    "MPROJ_VECTOR_MAPPING: VDUP.32 operands differ"
                )
            replace_projection(
                vector_operands[0],
                destination_slice,
                "VDUP.32 output conflicts",
            )
            written.update(writes)
            continue
        if source_mnemonic == "vmov":
            operands = tuple(
                item
                for item in effect.get("operands", ())
                if isinstance(item, Mapping)
            )
            reads = {
                str(item).lower()
                for item in effect.get("register_reads", ())
            }
            writes = {
                str(item).lower()
                for item in effect.get("register_writes", ())
            }
            registers = instruction_register_names(match)
            vector_operands = tuple(
                str(item.get("name", "")).lower()
                for item in operands
                if item.get("type") == "register"
                and _vector_register_shape(
                    str(item.get("name", ""))
                )
                is not None
            )
            if (
                source_type in {"f32", "f64"}
                and len(vector_operands) == 2
            ):
                width = 4 if source_type == "f32" else 8
                if any(
                    (_vector_register_shape(name) or (0, 0))[1] != width
                    for name in vector_operands
                ):
                    raise MprojCacheError(
                        "MPROJ_VECTOR_MAPPING: VMOV precision differs"
                    )
                if match.mnemonic.lower() == "fcsel":
                    from capstone import arm64_const as capstone_arm64

                    cache_condition = {
                        capstone_arm64.ARM64_CC_EQ: "eq",
                        capstone_arm64.ARM64_CC_NE: "ne",
                        capstone_arm64.ARM64_CC_HS: "cs",
                        capstone_arm64.ARM64_CC_LO: "cc",
                        capstone_arm64.ARM64_CC_MI: "mi",
                        capstone_arm64.ARM64_CC_PL: "pl",
                        capstone_arm64.ARM64_CC_HI: "hi",
                        capstone_arm64.ARM64_CC_LS: "ls",
                        capstone_arm64.ARM64_CC_GE: "ge",
                        capstone_arm64.ARM64_CC_LT: "lt",
                        capstone_arm64.ARM64_CC_GT: "gt",
                        capstone_arm64.ARM64_CC_LE: "le",
                    }.get(int(match.cc))
                    inverse = {
                        "eq": "ne",
                        "ne": "eq",
                        "cs": "cc",
                        "cc": "cs",
                        "mi": "pl",
                        "pl": "mi",
                        "hi": "ls",
                        "ls": "hi",
                        "ge": "lt",
                        "lt": "ge",
                        "gt": "le",
                        "le": "gt",
                    }
                    slices = tuple(
                        exact_host_slice(match, name, width)
                        for name in registers
                    )
                    if (
                        source_condition is None
                        or len(registers) != 3
                        or any(item is None for item in slices)
                        or registers[0] not in registers[1:]
                    ):
                        raise MprojCacheError(
                            "MPROJ_VECTOR_MAPPING: predicated VMOV select differs"
                        )
                    old_index = 1 if registers[1] == registers[0] else 2
                    value_index = 2 if old_index == 1 else 1
                    expected_condition = (
                        inverse.get(source_condition)
                        if old_index == 1
                        else source_condition
                    )
                    if cache_condition != expected_condition:
                        raise MprojCacheError(
                            "MPROJ_VECTOR_MAPPING: predicated VMOV condition differs"
                        )
                    destination_slice = slices[0]
                    old_slice = slices[old_index]
                    value_slice = slices[value_index]
                    assert destination_slice is not None
                    assert old_slice is not None
                    assert value_slice is not None
                    bind_input(
                        vector_operands[0],
                        old_slice,
                        "predicated VMOV destination provenance differs",
                    )
                    bind_input(
                        vector_operands[1],
                        value_slice,
                        "predicated VMOV source provenance differs",
                    )
                    replace_projection(
                        vector_operands[0],
                        destination_slice,
                        "predicated VMOV output conflicts",
                    )
                else:
                    if (
                        match.mnemonic.lower() != "fmov"
                        or len(registers) != 2
                    ):
                        raise MprojCacheError(
                            "MPROJ_VECTOR_MAPPING: register VMOV differs"
                        )
                    destination_slice = exact_host_slice(
                        match, registers[0], width
                    )
                    source_slice = exact_host_slice(
                        match, registers[1], width
                    )
                    if destination_slice is None or source_slice is None:
                        raise MprojCacheError(
                            "MPROJ_VECTOR_MAPPING: VMOV precision differs"
                        )
                    bind_input(
                        vector_operands[1],
                        source_slice,
                        "VMOV source provenance differs",
                    )
                    replace_projection(
                        vector_operands[0],
                        destination_slice,
                        "VMOV output conflicts",
                    )
            elif (
                source_type in {"f32", "f64", "i32"}
                and len(vector_operands) == 1
            ):
                width = (
                    _vector_register_shape(vector_operands[0]) or (0, 0)
                )[1]
                expected = "movi" if source_type == "i32" else "fmov"
                destination_slice = (
                    exact_host_slice(match, registers[0], width)
                    if registers
                    else None
                )
                if (
                    match.mnemonic.lower() != expected
                    or len(registers) != 1
                    or destination_slice is None
                    or vector_operands[0] not in writes
                    or vector_operands[0] in reads
                ):
                    raise MprojCacheError(
                        "MPROJ_VECTOR_MAPPING: immediate VMOV differs"
                    )
                replace_projection(
                    vector_operands[0],
                    destination_slice,
                    "immediate VMOV output conflicts",
                )
            elif (
                source_type is None
                and len(operands) == 2
                and len(vector_operands) == 1
            ):
                vector = vector_operands[0]
                width = (_vector_register_shape(vector) or (0, 0))[1]
                if (
                    match.mnemonic.lower() not in {"fmov", "mov"}
                    or len(registers) != 2
                    or width != 4
                ):
                    raise MprojCacheError(
                        "MPROJ_VECTOR_MAPPING: scalar/GPR VMOV differs"
                    )
                if vector in writes:
                    destination_slice = exact_host_slice(
                        match, registers[0], 4
                    )
                    if (
                        destination_slice is None
                        or _host_vector_register(registers[1]) is not None
                        or match.mnemonic.lower() not in {"fmov", "mov"}
                        or _arm_gpr_index(
                            str(operands[1].get("name", ""))
                        )
                        != _aarch64_gpr_index(registers[1])
                    ):
                        raise MprojCacheError(
                            "MPROJ_VECTOR_MAPPING: GPR-to-scalar VMOV differs"
                        )
                    replace_projection(
                        vector, destination_slice, "VMOV output conflicts"
                    )
                elif vector in reads:
                    source_slice = exact_host_slice(
                        match, registers[1], 4
                    )
                    if (
                        source_slice is None
                        or _host_vector_register(registers[0]) is not None
                        or match.mnemonic.lower() not in {"fmov", "mov"}
                        or _arm_gpr_index(
                            str(operands[0].get("name", ""))
                        )
                        != _aarch64_gpr_index(registers[0])
                    ):
                        raise MprojCacheError(
                            "MPROJ_VECTOR_MAPPING: scalar-to-GPR VMOV differs"
                        )
                    bind_input(
                        vector,
                        source_slice,
                        "VMOV source provenance differs",
                    )
                else:
                    raise MprojCacheError(
                        "MPROJ_VECTOR_MAPPING: scalar/GPR VMOV effects differ"
                    )
            elif (
                source_type is None
                and len(operands) == 3
                and len(vector_operands) == 1
            ):
                vector = vector_operands[0]
                if (_vector_register_shape(vector) or (0, 0))[1] != 8:
                    raise MprojCacheError(
                        "MPROJ_VECTOR_MAPPING: split VMOV precision differs"
                    )
                if vector in writes:
                    destination_slice = (
                        exact_host_slice(match, registers[0], 8)
                        if registers
                        else None
                    )
                    if (
                        match.mnemonic.lower() != "fmov"
                        or len(registers) != 2
                        or destination_slice is None
                        or not _cache_joined_gpr_pair_matches(
                            decoded=decoded,
                            cache_start=unit.cache_start,
                            before_offset=int(match.address),
                            joined_register=registers[1],
                            low_guest=str(operands[1].get("name", "")),
                            high_guest=str(operands[2].get("name", "")),
                        )
                    ):
                        raise MprojCacheError(
                            "MPROJ_VECTOR_MAPPING: joined 64-bit VMOV differs"
                        )
                    replace_projection(
                        vector, destination_slice, "VMOV output conflicts"
                    )
                elif vector in reads:
                    following = (
                        cache_instructions[match_index + 1]
                        if match_index is not None
                        and match_index + 1 < len(cache_instructions)
                        else None
                    )
                    following_registers = (
                        instruction_register_names(following)
                        if following is not None
                        else ()
                    )
                    low_slice = (
                        exact_host_slice(match, registers[1], 4)
                        if len(registers) == 2
                        else None
                    )
                    high_host = (
                        _host_vector_register(following_registers[1])
                        if len(following_registers) == 2
                        else None
                    )
                    if (
                        match.mnemonic.lower() != "fmov"
                        or following is None
                        or following.mnemonic.lower() != "mov"
                        or low_slice is None
                        or high_host is None
                        or high_host[0] != low_slice.host_register
                        or ".s[1]" not in following.op_str.lower()
                        or _aarch64_gpr_index(registers[0])
                        != _arm_gpr_index(str(operands[0].get("name", "")))
                        or _aarch64_gpr_index(following_registers[0])
                        != _arm_gpr_index(str(operands[1].get("name", "")))
                    ):
                        raise MprojCacheError(
                            "MPROJ_VECTOR_MAPPING: split 64-bit VMOV differs"
                        )
                    bind_input(
                        vector,
                        _CacheVectorSlice(
                            low_slice.host_register,
                            f"d{low_slice.host_register}",
                            0,
                            8,
                        ),
                        "split VMOV source provenance differs",
                    )
                    cursor = max(cursor, (match_index or 0) + 2)
                else:
                    raise MprojCacheError(
                        "MPROJ_VECTOR_MAPPING: split VMOV effects differ"
                    )
            else:
                raise MprojCacheError(
                    "MPROJ_VECTOR_MAPPING: VMOV operand shape is unsupported"
                )
            written.update(writes)
            continue
        if len(source_names) != len(cache_names):
            if strict_scalar:
                raise MprojCacheError(
                    "MPROJ_VECTOR_MAPPING: scalar FP operand count differs"
                )
            raise MprojCacheError("MPROJ_VECTOR_MAPPING: unsupported correspondence")
        expected_width = (
            4 if source_type == "f32" else 8 if source_type == "f64" else None
        )
        if strict_scalar and (
            expected_width is None
            or any(
                (_vector_register_shape(guest) or (0, 0))[1] != expected_width
                for guest in source_names
            )
        ):
            raise MprojCacheError(
                "MPROJ_VECTOR_MAPPING: scalar FP precision differs"
            )
        reads = {str(item).lower() for item in effect.get("register_reads", ())}
        writes = {
            str(item).lower() for item in effect.get("register_writes", ())
        }
        outputs: list[tuple[str, _CacheVectorSlice]] = []
        for operand_index, (guest, host) in enumerate(
            zip(source_names, cache_names, strict=True)
        ):
            guest_shape = _vector_register_shape(guest)
            host_shape = _host_vector_register(host)
            if (
                guest_shape is None
                or host_shape is None
                or guest_shape[1] != host_shape[1]
            ):
                if strict_scalar:
                    raise MprojCacheError(
                        "MPROJ_VECTOR_MAPPING: scalar FP precision differs"
                    )
                raise MprojCacheError("MPROJ_VECTOR_MAPPING: unsupported correspondence")
            host_slice = _CacheVectorSlice(
                host_register=host_shape[0],
                host_name=host,
                byte_offset=0,
                width=guest_shape[1],
            )
            if guest in writes and operand_index == 0:
                if source_condition is not None and source_mnemonic == "vldr":
                    bind_input(guest, host_slice, "predicated load destination provenance differs")
                outputs.append((guest, host_slice))
            if guest in reads and (guest not in writes or operand_index > 0):
                bind_input(guest, host_slice, "scalar FP input provenance differs")
        for guest, host_slice in outputs:
            replace_projection(guest, host_slice, "scalar FP output conflicts")
        written.update(
            str(item).lower() for item in effect.get("register_writes", ())
        )

    while cursor < len(cache_instructions):
        candidate = cache_instructions[cursor]
        cursor += 1
        if accept_native_stack_transfer(candidate):
            continue
        raise MprojCacheError(
            "MPROJ_VECTOR_MAPPING: unexplained trailing FP definition"
        )

    host_values = _merge_vector_live_values(live_mappings, vector_image)
    for host_index, (value, mask) in host_values.items():
        if engine is None:
            continue
        register = getattr(arm64_const, f"UC_ARM64_REG_Q{host_index}")
        current = int(engine.reg_read(register))
        engine.reg_write(register, (current & ~mask) | value)
    return projection_mappings


def _match_cache_expanded_accumulate(
    effect: Mapping[str, Any], instructions: tuple[Any, ...],
) -> tuple[
    int, tuple[tuple[str, _CacheVectorSlice], ...], tuple[str, _CacheVectorSlice],
]:
    """Match the next complete, nonfused scalar accumulate in execution order."""
    import capstone

    base, condition, precision = normalize_mproj_fp_mnemonic(
        str(effect.get("mnemonic", ""))
    )
    width = {"f32": 4, "f64": 8}.get(precision)
    operands = tuple(effect.get("operands", ()))
    source = tuple(str(item.get("name", "")).lower() for item in operands)
    if (
        condition is not None or width is None or len(source) != 3
        or any(item.get("type") != "register" for item in operands)
        or any((_vector_register_shape(name) or (0, 0))[1] != width for name in source)
    ):
        raise MprojCacheError("MPROJ_VECTOR_MAPPING: expanded accumulate operands differ")
    negative = base in {"vnmla", "vnmls"}
    count = 3 if negative else 2
    sequence = instructions[:count]
    names = tuple(
        tuple(instruction.reg_name(operand.reg).lower()
              for operand in instruction.operands if operand.type == capstone.CS_OP_REG)
        for instruction in sequence
    )
    prefix = "d" if width == 8 else "s"
    if (
        len(sequence) != count
        or any(right.address != left.address + left.size
               for left, right in zip(sequence, sequence[1:]))
        or any(len(registers) != (2 if negative and index == 0 else 3)
               or len(instruction.operands) != len(registers)
               for index, (instruction, registers) in enumerate(zip(sequence, names)))
        or any(not name.startswith(prefix) or _host_vector_register(name) is None
               for registers in names for name in registers)
    ):
        raise MprojCacheError("MPROJ_VECTOR_MAPPING: expanded accumulate sequence differs")
    multiply, accumulate = sequence[-2:]
    mul_names, add_names = names[-2:]
    destination_host = names[0][1] if negative else add_names[1]
    if (
        multiply.mnemonic.lower() != ("fnmul" if base in {"vmls", "vnmla"} else "fmul")
        or accumulate.mnemonic.lower() != "fadd"
        or add_names[2] != mul_names[0] or mul_names[0] == add_names[1]
        or (negative and (
            sequence[0].mnemonic.lower() != "fneg"
            or names[0][0] != add_names[1]
            or names[0][0] in mul_names[1:]
        ))
    ):
        raise MprojCacheError("MPROJ_VECTOR_MAPPING: expanded accumulate sequence differs")

    def host_slice(name: str) -> _CacheVectorSlice:
        shape = _host_vector_register(name)
        assert shape is not None
        return _CacheVectorSlice(shape[0], name, 0, width)

    return (
        count,
        tuple((guest, host_slice(host)) for guest, host in zip(
            source, (destination_host, *mul_names[1:]), strict=True,
        )),
        (source[0], host_slice(add_names[0])),
    )


def _materialize_composite_cache_vector_live_ins(
    *,
    engine: Any,
    source_effects: tuple[Mapping[str, Any], ...],
    cache_instructions: tuple[Any, ...],
    vector_image: bytes,
) -> dict[str, _CacheVectorSlice]:
    """Seed structure transfers and in-place scalar multiply live values."""

    import capstone
    from unicorn import arm64_const
    def vector_names(instruction: Any) -> tuple[str, ...]:
        return tuple(
            instruction.reg_name(operand.reg).lower()
            for operand in instruction.operands
            if operand.type == capstone.CS_OP_REG
            and _host_vector_register(instruction.reg_name(operand.reg)) is not None
        )

    mappings: dict[str, _CacheVectorSlice] = {}
    entry_mappings: list[tuple[str, _CacheVectorSlice]] = []

    def bind(guest: str, host: str, *, byte_offset: int = 0, live: bool = True) -> bool:
        guest = guest.lower()
        host = host.lower()
        guest_shape = _vector_register_shape(guest)
        host_shape = _host_vector_register(host)
        if guest_shape is None or host_shape is None:
            return False
        width = guest_shape[1]
        if byte_offset < 0 or byte_offset + width > host_shape[1]:
            return False
        host_slice = _CacheVectorSlice(host_shape[0], host, byte_offset, width)
        if not _cache_vector_mapping_is_compatible(
            mappings, guest, host_slice
        ):
            return False
        mappings[guest] = host_slice
        if live:
            entry_mappings.append((guest, host_slice))
        return True

    structure_effects = tuple(
        effect
        for effect in source_effects
        if normalize_mproj_fp_mnemonic(
            str(effect.get("mnemonic", "")).lower()
        )[0]
        in {"vld1", "vst1"}
    )
    structure_instructions = tuple(
        instruction
        for instruction in cache_instructions
        if instruction.mnemonic.lower() in {"ld1", "st1"}
    )
    if structure_effects:
        if len(structure_effects) != len(structure_instructions):
            raise MprojCacheError(
                "MPROJ_VECTOR_MAPPING: structure instruction count differs"
            )
        for effect, instruction in zip(
            structure_effects, structure_instructions, strict=True
        ):
            source = tuple(
                str(operand.get("name", "")).lower()
                for operand in effect.get("operands", ())
                if isinstance(operand, Mapping)
                and _vector_register_shape(str(operand.get("name", "")))
                is not None
            )
            cache = vector_names(instruction)
            if len(cache) != 1 or not source:
                raise MprojCacheError(
                    "MPROJ_VECTOR_MAPPING: structure register view is unsupported"
                )
            byte_offset = 0
            for guest in source:
                shape = _vector_register_shape(guest)
                if (
                    shape is None
                    or not bind(
                        guest, cache[0], byte_offset=byte_offset,
                        live=instruction.mnemonic.lower() == "st1",
                    )
                ):
                    raise MprojCacheError(
                        "MPROJ_VECTOR_MAPPING: structure slices overlap or exceed view"
                    )
                byte_offset += shape[1]
            host_shape = _host_vector_register(cache[0])
            if host_shape is None or byte_offset > host_shape[1]:
                raise MprojCacheError(
                    "MPROJ_VECTOR_MAPPING: structure register list exceeds view"
                )

    source_multiplies = tuple(
        effect
        for effect in source_effects
        if str(effect.get("mnemonic", "")).lower().startswith("vmul.")
    )
    cache_multiplies = tuple(
        instruction
        for instruction in cache_instructions
        if instruction.mnemonic.lower() == "fmul"
        and len(vector_names(instruction)) == 3
        and vector_names(instruction)[0] == vector_names(instruction)[1]
    )
    if source_multiplies and len(source_multiplies) == len(cache_multiplies):
        for effect, instruction in zip(
            source_multiplies, cache_multiplies, strict=True
        ):
            source = tuple(
                str(operand.get("name", "")).lower()
                for operand in effect.get("operands", ())
                if isinstance(operand, Mapping)
                and _vector_register_shape(str(operand.get("name", "")))
                is not None
            )
            cache = vector_names(instruction)
            if (
                len(source) != 3
                or source[0] != source[1]
                or not all(bind(guest, host) for guest, host in zip(source, cache))
            ):
                return {}

    if not mappings:
        return {}
    if engine is None:
        _merge_vector_live_values(entry_mappings, vector_image)
        return dict(mappings)
    native_sp = int(engine.reg_read(arm64_const.UC_ARM64_REG_SP))
    live_mappings = tuple(entry_mappings)
    host_values = _merge_vector_live_values(live_mappings, vector_image)
    for guest, host_slice in live_mappings:
        guest_offset, guest_width = _vector_register_shape(guest) or (0, 0)
        value_bytes = vector_image[guest_offset:guest_offset + guest_width]
        for instruction in cache_instructions:
            operands = tuple(instruction.operands)
            if (
                instruction.mnemonic.lower() != "ldr"
                or len(operands) < 2
                or operands[0].type != capstone.CS_OP_REG
                or instruction.reg_name(operands[0].reg).lower()
                != host_slice.host_name
                or operands[1].type != capstone.CS_OP_MEM
                or instruction.reg_name(operands[1].mem.base).lower() != "sp"
            ):
                continue
            engine.mem_write(native_sp + int(operands[1].mem.disp), value_bytes)
    for host_index, (value, mask) in host_values.items():
        register = getattr(arm64_const, f"UC_ARM64_REG_Q{host_index}")
        current = int(engine.reg_read(register))
        engine.reg_write(register, (current & ~mask) | value)

    return dict(mappings)


def _unit_dirty_vector_write_ranges(
    unit: Any,
    exit_profile: Any,
) -> tuple[tuple[int, int], ...]:
    """Credit dirty exit bindings only for guest bytes written by this unit."""

    source_writes = tuple(
        shape
        for effect in unit.normalized_effects
        if effect.get("side") == "arm32_source"
        for name in effect.get("register_writes", ())
        for shape in (_vector_register_shape(str(name)),)
        if shape is not None
    )
    result: list[tuple[int, int]] = []
    for binding in exit_profile.vector_bindings:
        if not binding.dirty:
            continue
        binding_start = int(binding.guest_byte_offset)
        binding_end = binding_start + int(binding.byte_size)
        for write_start, write_size in source_writes:
            left = max(binding_start, write_start)
            right = min(binding_end, write_start + write_size)
            if left < right:
                result.append((left, right - left))
    return tuple(result)


def _pair_cache_integer_flag_effects(
    *,
    unit: Any,
    decoded: Mapping[int, Any],
    source_effects: tuple[Mapping[str, Any], ...] | None = None,
) -> dict[int, Mapping[str, Any]]:
    """Pair exact fixed-GPR ARM flag writers with their cache operations."""

    import capstone
    from .mproj_semantic_repair import (
        arm32_integer_flag_writer_mnemonic,
        arm32_integer_flag_writer_predicate,
        arm32_shifted_operand_spec,
        canonical_arm32_integer_flag_operands,
    )

    cache_mnemonics = {
        "movs": {"mov"},
        "lsls": {"lsl", "lslv"},
        "lsrs": {"lsr", "lsrv"},
        "asrs": {"asr", "asrv"},
        "adds": {"add", "adds"},
        "adcs": {"adc", "adcs"},
        "ands": {"and", "ands"},
        "bics": {"bic", "bics"},
        "cmn": {"cmn"},
        "subs": {"sub", "subs"},
        "eors": {"eor", "eors"},
        "mvns": {"mvn"},
        "orrs": {"orr"},
        "rors": {"ror", "rorv"},
        "rrxs": {"extr", "rrx"},
        "rsbs": {"neg", "negs", "sub", "subs"},
        "rscs": {"sbc", "sbcs"},
        "sbcs": {"sbc", "sbcs"},
        "cmp": {"cmp"},
        "teq": {"eor", "eors"},
        "tst": {"tst", "and", "ands"},
    }
    architectural_writers = {
        "adcs", "adds", "ands", "asrs", "bics", "cmn", "cmp", "eors",
        "lsls", "lsrs", "movs", "muls", "mvns", "orrs", "rors", "rrxs",
        "rsbs", "rscs", "sbcs", "subs", "teq", "tst",
    }

    def source_operand(value: Mapping[str, Any]) -> tuple[Any, ...] | None:
        try:
            shift = arm32_shifted_operand_spec(value)
        except (TypeError, ValueError):
            return None
        if value.get("type") == "immediate":
            return "imm", int(value.get("value", 0)) & 0xFFFF_FFFF
        if value.get("type") != "register":
            return None
        index = _arm_gpr_index(str(value.get("name", "")))
        if index is None:
            return None
        return ("reg", index, *shift) if shift is not None else ("reg", index)

    def cache_operands(instruction: Any) -> tuple[tuple[Any, ...], ...] | None:
        result = []
        for operand in instruction.operands:
            if operand.type == capstone.CS_OP_IMM:
                immediate = int(operand.imm)
                cache_shift = getattr(operand, "shift", None)
                shift_type = int(getattr(cache_shift, "type", 0))
                shift_value = int(getattr(cache_shift, "value", 0))
                if shift_type:
                    if shift_type != 1 or shift_value != 12:
                        return None
                    immediate <<= shift_value
                result.append(("imm", immediate & 0xFFFF_FFFF))
                continue
            if operand.type != capstone.CS_OP_REG:
                return None
            name = instruction.reg_name(operand.reg).lower()
            if name in {"wzr", "xzr"}:
                result.append(("imm", 0))
                continue
            index = (
                int(name[1:])
                if len(name) > 1
                and name[0] in {"w", "x"}
                and name[1:].isdigit()
                and 0 <= int(name[1:]) <= 20
                else None
            )
            if index is None:
                return None
            cache_shift = getattr(operand, "shift", None)
            shift_type = int(getattr(cache_shift, "type", 0))
            shift_value = int(getattr(cache_shift, "value", 0))
            if shift_type:
                shift_name = {
                    1: "lsl",
                    2: "ror",
                    3: "lsr",
                    4: "asr",
                }.get(shift_type)
                if shift_name is None:
                    return None
                result.append(
                    ("reg", index, shift_name, "immediate", shift_value)
                )
            else:
                result.append(("reg", index))
        return tuple(result)

    def cache_condition(instruction: Any) -> str | None:
        from capstone import arm64_const as capstone_arm64

        return {
            capstone_arm64.ARM64_CC_EQ: "eq",
            capstone_arm64.ARM64_CC_NE: "ne",
            capstone_arm64.ARM64_CC_HS: "cs",
            capstone_arm64.ARM64_CC_LO: "cc",
            capstone_arm64.ARM64_CC_MI: "mi",
            capstone_arm64.ARM64_CC_PL: "pl",
            capstone_arm64.ARM64_CC_VS: "vs",
            capstone_arm64.ARM64_CC_VC: "vc",
            capstone_arm64.ARM64_CC_HI: "hi",
            capstone_arm64.ARM64_CC_LS: "ls",
            capstone_arm64.ARM64_CC_GE: "ge",
            capstone_arm64.ARM64_CC_LT: "lt",
            capstone_arm64.ARM64_CC_GT: "gt",
            capstone_arm64.ARM64_CC_LE: "le",
            capstone_arm64.ARM64_CC_AL: "al",
        }.get(int(instruction.cc))

    candidates = tuple(
        (offset, instruction)
        for offset, instruction in sorted(decoded.items())
        if unit.cache_start <= offset < unit.cache_end
    )
    effects = (
        tuple(source_effects)
        if source_effects is not None
        else tuple(unit.normalized_effects)
    )
    writer_effects = tuple(
        effect
        for effect in effects
        if effect.get("side") == "arm32_source"
        and arm32_integer_flag_writer_mnemonic(
            str(effect.get("mnemonic", ""))
        ) in architectural_writers
    )
    if any(
        arm32_integer_flag_writer_mnemonic(
            str(effect.get("mnemonic", ""))
        ) not in cache_mnemonics
        for effect in writer_effects
    ):
        return {}
    cursor = 0
    result: dict[int, Mapping[str, Any]] = {}
    for effect in effects:
        if effect.get("side") != "arm32_source":
            continue
        mnemonic = arm32_integer_flag_writer_mnemonic(
            str(effect.get("mnemonic", ""))
        )
        if mnemonic is None or mnemonic not in cache_mnemonics:
            continue
        source_operands = tuple(
            dict(item)
            for item in effect.get("operands", ())
            if isinstance(item, Mapping)
        )
        try:
            source_operands = canonical_arm32_integer_flag_operands(
                mnemonic, source_operands
            )
        except ValueError:
            continue
        expected = tuple(
            source_operand(item)
            for item in source_operands
        )
        if not expected or any(item is None for item in expected):
            continue
        expected_values = tuple(item for item in expected if item is not None)
        if mnemonic in {
            "adds", "adcs", "ands", "bics", "eors", "orrs",
            "sbcs", "subs",
        } and len(expected_values) == 2:
            expected_values = (
                expected_values[0],
                expected_values[0],
                expected_values[1],
            )
        if mnemonic in {"asrs", "lsls", "lsrs", "rors"} and len(
            expected_values
        ) == 2:
            expected_values = (
                expected_values[0],
                expected_values[0],
                expected_values[1],
            )
        if mnemonic in {"ands", "bics", "eors", "mvns", "orrs", "teq", "tst"} and any(
            item[0] == "imm" for item in expected_values
        ):
            if effect.get("logical_immediate_carry") not in {"preserve", 0, 1}:
                # The normalized expanded immediate does not retain whether
                # the ARM encoding rotated it. That encoding detail owns C.
                continue
        if mnemonic == "rscs":
            if len(expected_values) == 2:
                expected_values = (
                    expected_values[0],
                    expected_values[1],
                    expected_values[0],
                )
            elif len(expected_values) == 3:
                expected_values = (
                    expected_values[0],
                    expected_values[2],
                    expected_values[1],
                )
        for position in range(cursor, len(candidates)):
            offset, instruction = candidates[position]
            cache_mnemonic = instruction.mnemonic.lower()
            conditional_cache_mnemonic = {
                "cmp": "ccmp",
                "cmn": "ccmn",
            }.get(mnemonic)
            if (
                cache_mnemonic not in cache_mnemonics[mnemonic]
                and cache_mnemonic != conditional_cache_mnemonic
            ):
                continue
            observed = cache_operands(instruction)
            source_predicate = arm32_integer_flag_writer_predicate(
                str(effect.get("mnemonic", ""))
            )
            if cache_mnemonic == conditional_cache_mnemonic:
                if (
                    source_predicate not in {None, "al"}
                    and observed is not None
                    and len(observed) == len(expected_values) + 1
                    and observed[:-1] == expected_values
                    and observed[-1][0] == "imm"
                    and cache_condition(instruction) == source_predicate
                ):
                    result[offset] = effect
                    cursor = position + 1
                    break
                continue
            if (
                expected_values[-1][0] == "imm"
                and observed is not None
                and len(observed) == len(expected_values)
                and observed[:-1] == expected_values[:-1]
                and observed[-1][0] == "reg"
                and observed[-1][1] >= 16
                and position > 0
            ):
                previous_offset, previous_instruction = candidates[position - 1]
                if (
                    previous_offset + previous_instruction.size == offset
                    and previous_instruction.mnemonic.lower() == "mov"
                    and cache_operands(previous_instruction)
                    == (observed[-1], expected_values[-1])
                ):
                    result[offset] = effect
                    cursor = position + 1
                    break
            if observed == expected_values:
                result[offset] = effect
                cursor = position + 1
                break
            if (
                mnemonic in {"teq", "tst"}
                and instruction.mnemonic.lower()
                in ({"eor", "eors"} if mnemonic == "teq" else {"and", "ands"})
                and len(expected_values) == 2
                and observed is not None
                and len(observed) == 3
                and observed[1:] == expected_values
                and observed[0][0] == "reg"
                and observed[0][1] >= 16
                and position + 1 < len(candidates)
            ):
                next_offset, next_instruction = candidates[position + 1]
                next_observed = cache_operands(next_instruction)
                if (
                    next_offset == offset + instruction.size
                    and next_instruction.mnemonic.lower() == "cmp"
                    and next_observed == (observed[0], ("imm", 0))
                ):
                    result[next_offset] = effect
                    cursor = position + 2
                    break
            if (
                mnemonic == "rsbs"
                and instruction.mnemonic.lower() in {"sub", "subs"}
                and len(expected_values) == 3
                and expected_values[2][0] == "imm"
                and observed is not None
                and len(observed) == 3
                and observed[0] == expected_values[0]
                and observed[2] == expected_values[1]
                and observed[1][0] == "reg"
                and observed[1][1] >= 16
                and position > 0
            ):
                previous_offset, previous_instruction = candidates[position - 1]
                if (
                    previous_offset + previous_instruction.size == offset
                    and previous_instruction.mnemonic.lower() == "mov"
                    and cache_operands(previous_instruction)
                    == (observed[1], expected_values[2])
                ):
                    result[offset] = effect
                    cursor = position + 1
                    break
            if (
                mnemonic == "rrxs"
                and instruction.mnemonic.lower() == "extr"
                and len(expected_values) == 2
                and observed
                == (
                    expected_values[0],
                    expected_values[1],
                    expected_values[1],
                    ("imm", 1),
                )
            ):
                result[offset] = effect
                cursor = position + 1
                break
            if (
                mnemonic == "rsbs"
                and instruction.mnemonic.lower() in {"neg", "negs"}
                and len(expected_values) == 3
                and expected_values[2] == ("imm", 0)
                and observed == expected_values[:2]
            ):
                result[offset] = effect
                cursor = position + 1
                break
    return result if len(result) == len(writer_effects) else {}


def _project_arm32_integer_nzcv(
    *,
    engine: Any,
    effect: Mapping[str, Any],
    prior_nzcv: int,
) -> int | None:
    """Evaluate one paired ARM32 flag writer from executed cache operands."""

    from unicorn import arm64_const
    from .mproj_semantic_repair import (
        arm32_integer_flag_writer_mnemonic,
        arm32_shifted_operand_spec,
    )

    def value(operand: Mapping[str, Any]) -> int | None:
        if operand.get("type") == "immediate":
            return int(operand.get("value", 0)) & 0xFFFF_FFFF
        index = _arm_gpr_index(str(operand.get("name", "")))
        if index is None:
            return None
        return int(
            engine.reg_read(getattr(arm64_const, f"UC_ARM64_REG_W{index}"))
        ) & 0xFFFF_FFFF

    operands = tuple(effect.get("operands") or ())
    mnemonic = arm32_integer_flag_writer_mnemonic(
        str(effect.get("mnemonic", ""))
    )
    if mnemonic is None:
        return None
    values = tuple(value(item) for item in operands)
    if any(item is None for item in values):
        return None
    words = tuple(int(item) for item in values if item is not None)

    def nz(result: int) -> int:
        result &= 0xFFFF_FFFF
        return (0x8000_0000 if result & 0x8000_0000 else 0) | (
            0x4000_0000 if result == 0 else 0
        )

    if mnemonic == "movs" and len(words) == 2:
        return nz(words[1]) | (prior_nzcv & 0x3000_0000)
    if mnemonic in {"lsls", "lsrs", "asrs", "rors"} and len(words) in {2, 3}:
        if len(words) == 2:
            source, amount_operand = words[0], operands[1]
        else:
            source, amount_operand = words[1], operands[2]
        amount = words[-1]
        register_amount = amount_operand.get("type") == "register"
        shift = amount & 0xFF if register_amount else amount
        if shift == 0:
            return nz(source) | (prior_nzcv & 0x3000_0000)
        if mnemonic == "lsls":
            if shift > 32:
                result, carry = 0, 0
            else:
                result = (source << shift) & 0xFFFF_FFFF
                carry = (source >> (32 - shift)) & 1
        elif mnemonic == "lsrs":
            if shift > 32:
                result, carry = 0, 0
            else:
                result = source >> shift if shift < 32 else 0
                carry = (source >> (shift - 1)) & 1
        elif mnemonic == "asrs":
            signed = source if source < 0x8000_0000 else source - 0x1_0000_0000
            if shift >= 32:
                result = 0xFFFF_FFFF if signed < 0 else 0
                carry = int(signed < 0)
            else:
                result = (signed >> shift) & 0xFFFF_FFFF
                carry = (source >> (shift - 1)) & 1
        else:
            rotation = shift & 31
            if rotation == 0:
                result, carry = source, (source >> 31) & 1
            else:
                result = (
                    (source >> rotation) | (source << (32 - rotation))
                ) & 0xFFFF_FFFF
                carry = (source >> (rotation - 1)) & 1
        return nz(result) | (carry << 29) | (prior_nzcv & 0x1000_0000)
    if mnemonic == "rrxs" and len(words) == 2:
        source = words[1]
        carry_in = int(bool(prior_nzcv & 0x2000_0000))
        result = (carry_in << 31) | (source >> 1)
        carry = source & 1
        return nz(result) | (carry << 29) | (prior_nzcv & 0x1000_0000)

    carry_in = int(bool(prior_nzcv & 0x2000_0000))
    if mnemonic in {
        "ands", "bics", "eors", "mvns", "orrs", "teq", "tst",
    }:
        if mnemonic in {"tst", "teq"} and len(words) == 2:
            left, right = words
        elif mnemonic == "mvns" and len(words) == 2:
            left, right = 0, words[1]
        elif len(words) == 2:
            left, right = words[0], words[1]
        elif len(words) == 3:
            left, right = words[1], words[2]
        else:
            return None
        try:
            shift = arm32_shifted_operand_spec(operands[-1])
        except (TypeError, ValueError):
            return None
        shifter_carry = None
        if shift is not None:
            shift_name, amount_kind, amount_value = shift
            if amount_kind == "register":
                count_index = _arm_gpr_index(str(amount_value))
                if count_index is None:
                    return None
                amount = int(
                    engine.reg_read(
                        getattr(
                            arm64_const, f"UC_ARM64_REG_W{count_index}"
                        )
                    )
                ) & 0xFF
            else:
                amount = int(amount_value)
            shifted = _arm32_shifted_value_and_carry(
                value=right,
                shift_name=shift_name,
                amount=amount,
                register_amount=amount_kind == "register",
                prior_nzcv=prior_nzcv,
            )
            if shifted is None:
                return None
            right, shifter_carry = shifted
        if mnemonic in {"ands", "tst"}:
            result = left & right
        elif mnemonic == "bics":
            result = left & ~right
        elif mnemonic in {"eors", "teq"}:
            result = left ^ right
        elif mnemonic == "mvns":
            result = ~right
        else:
            result = left | right
        immediate_carry = effect.get("logical_immediate_carry")
        if shifter_carry is not None:
            carry = shifter_carry << 29
        elif operands[-1].get("type") == "immediate" and immediate_carry in {0, 1}:
            carry = int(immediate_carry) << 29
        elif operands[-1].get("type") != "immediate" or immediate_carry == "preserve":
            carry = prior_nzcv & 0x2000_0000
        else:
            return None
        return nz(result) | carry | (prior_nzcv & 0x1000_0000)

    if mnemonic in {"adds", "adcs", "cmn", "subs", "rsbs", "rscs", "sbcs"}:
        if len(words) == 2:
            left, right = words[0], words[1]
        elif len(words) == 3:
            left, right = words[1], words[2]
        else:
            return None
        if mnemonic in {"adds", "adcs", "cmn"}:
            extra = carry_in if mnemonic == "adcs" else 0
            wide = left + right + extra
            result = wide & 0xFFFF_FFFF
            carry = int(wide > 0xFFFF_FFFF)
            signed_left = left if left < 0x8000_0000 else left - 0x1_0000_0000
            signed_right = (
                right if right < 0x8000_0000 else right - 0x1_0000_0000
            )
            signed_sum = signed_left + signed_right + extra
            overflow = int(not -0x8000_0000 <= signed_sum <= 0x7FFF_FFFF)
        else:
            reverse = mnemonic in {"rsbs", "rscs"}
            minuend, subtrahend = (right, left) if reverse else (left, right)
            borrow = 1 - carry_in if mnemonic in {"rscs", "sbcs"} else 0
            subtrahend_with_borrow = subtrahend + borrow
            result = (minuend - subtrahend_with_borrow) & 0xFFFF_FFFF
            carry = int(minuend >= subtrahend_with_borrow)
            signed_minuend = (
                minuend if minuend < 0x8000_0000 else minuend - 0x1_0000_0000
            )
            signed_subtrahend = (
                subtrahend
                if subtrahend < 0x8000_0000
                else subtrahend - 0x1_0000_0000
            )
            signed_difference = signed_minuend - signed_subtrahend - borrow
            overflow = int(
                not -0x8000_0000 <= signed_difference <= 0x7FFF_FFFF
            )
        return nz(result) | (carry << 29) | (overflow << 28)
    if mnemonic == "cmp" and len(words) == 2:
        left, right = words
        result = (left - right) & 0xFFFF_FFFF
        carry = int(left >= right)
        overflow = int(
            bool(((left ^ right) & (left ^ result)) & 0x8000_0000)
        )
        return nz(result) | (carry << 29) | (overflow << 28)
    return None


def _arm32_shifted_value_and_carry(
    *,
    value: int,
    shift_name: str,
    amount: int,
    register_amount: bool,
    prior_nzcv: int,
) -> tuple[int, int] | None:
    """Evaluate an ARM data-processing shifter operand exactly."""

    value &= 0xFFFF_FFFF
    if register_amount and amount == 0:
        return value, int(bool(prior_nzcv & 0x2000_0000))
    if shift_name == "lsl":
        if not register_amount or amount < 32:
            return (
                (value << amount) & 0xFFFF_FFFF,
                (value >> (32 - amount)) & 1,
            )
        if amount == 32:
            return 0, value & 1
        return 0, 0
    if shift_name == "lsr":
        if not register_amount or amount < 32:
            return value >> amount, (value >> (amount - 1)) & 1
        if amount == 32:
            return 0, (value >> 31) & 1
        return 0, 0
    if shift_name == "asr":
        signed = value if value < 0x8000_0000 else value - 0x1_0000_0000
        if amount >= 32:
            return (
                0xFFFF_FFFF if signed < 0 else 0,
                int(signed < 0),
            )
        return (
            (signed >> amount) & 0xFFFF_FFFF,
            (value >> (amount - 1)) & 1,
        )
    if shift_name == "ror":
        rotation = amount & 31
        if rotation == 0:
            return value, (value >> 31) & 1
        result = (
            (value >> rotation) | (value << (32 - rotation))
        ) & 0xFFFF_FFFF
        return result, (result >> 31) & 1
    if shift_name == "rrx" and not register_amount:
        carry_in = int(bool(prior_nzcv & 0x2000_0000))
        return (carry_in << 31) | (value >> 1), value & 1
    return None


def _project_arm32_q_ge_unit(
    *,
    unit: Any,
    initial_cpsr: int,
    initial_gprs: tuple[int, ...],
) -> int | None:
    """Evaluate one unconditional Q/GE writer whose inputs are unit live-ins."""

    q_writers = {"qadd", "qsub", "qdadd", "qdsub", "ssat", "usat"}
    ge_writers = {
        "sadd8", "ssub8", "uadd8", "usub8",
        "sadd16", "ssub16", "uadd16", "usub16",
        "sasx", "ssax", "uasx", "usax",
    }
    effects = tuple(
        item
        for item in unit.normalized_effects
        if item.get("side") == "arm32_source"
    )
    writers = tuple(
        (index, effect)
        for index, effect in enumerate(effects)
        if str(effect.get("mnemonic", "")).lower() in q_writers | ge_writers
    )
    if len(writers) != 1:
        return None
    writer_index, effect = writers[0]
    if str(effect.get("condition", "al")).lower() not in {"", "al"}:
        return None
    operands = tuple(effect.get("operands") or ())
    if any(
        not isinstance(item, Mapping)
        or item.get("shift")
        or int(item.get("shift_type") or 0)
        or item.get("shift_value") is not None
        or item.get("shift_register") is not None
        for item in operands
    ):
        return None

    def register_value(item: Mapping[str, Any]) -> int | None:
        if item.get("type") != "register":
            return None
        index = _arm_gpr_index(str(item.get("name", "")))
        if index is None or index >= len(initial_gprs):
            return None
        return int(initial_gprs[index]) & 0xFFFF_FFFF

    input_names = {
        str(item.get("name", "")).lower()
        for item in operands[1:]
        if isinstance(item, Mapping) and item.get("type") == "register"
    }
    for earlier in effects[:writer_index]:
        flow = earlier.get("control_flow") or {}
        if flow and str(flow.get("kind", "fallthrough")) != "fallthrough":
            return None
        writes = {
            str(item).lower() for item in earlier.get("register_writes", ())
        }
        if writes & input_names:
            return None

    mnemonic = str(effect.get("mnemonic", "")).lower()

    def signed(value: int, bits: int) -> int:
        mask = (1 << bits) - 1
        value &= mask
        sign = 1 << (bits - 1)
        return value - (1 << bits) if value & sign else value

    def signed_saturate(value: int, bits: int) -> tuple[int, bool]:
        low, high = -(1 << (bits - 1)), (1 << (bits - 1)) - 1
        return min(max(value, low), high), not low <= value <= high

    def unsigned_saturate(value: int, bits: int) -> tuple[int, bool]:
        high = (1 << bits) - 1 if bits else 0
        return min(max(value, 0), high), not 0 <= value <= high

    if mnemonic in q_writers:
        saturated = False
        if mnemonic in {"qadd", "qsub", "qdadd", "qdsub"}:
            if len(operands) != 3:
                return None
            left = register_value(operands[1])
            right = register_value(operands[2])
            if left is None or right is None:
                return None
            left_signed, right_signed = signed(left, 32), signed(right, 32)
            if mnemonic in {"qdadd", "qdsub"}:
                doubled, first = signed_saturate(right_signed * 2, 32)
                value = left_signed + doubled if mnemonic == "qdadd" else left_signed - doubled
                _, second = signed_saturate(value, 32)
                saturated = first or second
            else:
                value = left_signed + right_signed if mnemonic == "qadd" else left_signed - right_signed
                _, saturated = signed_saturate(value, 32)
        else:
            if len(operands) != 3 or operands[1].get("type") != "immediate":
                return None
            bits = int(operands[1].get("value", -1))
            source = register_value(operands[2])
            if source is None:
                return None
            source_signed = signed(source, 32)
            if mnemonic == "ssat" and 1 <= bits <= 32:
                _, saturated = signed_saturate(source_signed, bits)
            elif mnemonic == "usat" and 0 <= bits <= 31:
                _, saturated = unsigned_saturate(source_signed, bits)
            else:
                return None
        return mproj_cpsr_with_q(
            initial_cpsr,
            set_q=bool(initial_cpsr & _ARM_CPSR_Q) or saturated,
        )

    if len(operands) != 3:
        return None
    left = register_value(operands[1])
    right = register_value(operands[2])
    if left is None or right is None:
        return None

    ge = 0
    if mnemonic.endswith("8"):
        for lane in range(4):
            left_lane = (left >> (lane * 8)) & 0xFF
            right_lane = (right >> (lane * 8)) & 0xFF
            if mnemonic.startswith("s"):
                result = signed(left_lane, 8) + (
                    signed(right_lane, 8) if "add" in mnemonic else -signed(right_lane, 8)
                )
                passed = result >= 0
            elif "add" in mnemonic:
                passed = left_lane + right_lane > 0xFF
            else:
                passed = left_lane >= right_lane
            ge |= int(passed) << lane
        return mproj_cpsr_with_ge(initial_cpsr, ge)

    lane_operations = (
        (0, "sub" if mnemonic.endswith("asx") else "add", 16 if mnemonic.endswith("asx") else 0),
        (16, "add" if mnemonic.endswith("asx") else "sub", 0 if mnemonic.endswith("asx") else 16),
    ) if mnemonic.endswith(("asx", "sax")) else (
        (0, "add" if "add" in mnemonic else "sub", 0),
        (16, "add" if "add" in mnemonic else "sub", 16),
    )
    for destination_shift, operation, right_shift in lane_operations:
        left_lane = (left >> destination_shift) & 0xFFFF
        right_lane = (right >> right_shift) & 0xFFFF
        if mnemonic.startswith("s"):
            result = signed(left_lane, 16) + (
                signed(right_lane, 16) if operation == "add" else -signed(right_lane, 16)
            )
            passed = result >= 0
        elif operation == "add":
            passed = left_lane + right_lane > 0xFFFF
        else:
            passed = left_lane >= right_lane
        pair = 0b11 if passed else 0
        ge |= pair << (0 if destination_shift == 0 else 2)
    return mproj_cpsr_with_ge(initial_cpsr, ge)


def _project_arm32_sel_unit(
    *,
    unit: Any,
    initial_cpsr: int,
    initial_gprs: tuple[int, ...],
) -> tuple[int, int] | None:
    """Evaluate one unconditional SEL whose inputs and GE bits are live-ins."""

    effects = tuple(
        item
        for item in unit.normalized_effects
        if item.get("side") == "arm32_source"
    )
    matches = tuple(
        (index, effect)
        for index, effect in enumerate(effects)
        if str(effect.get("mnemonic", "")).lower() == "sel"
    )
    if len(matches) != 1:
        return None
    effect_index, effect = matches[0]
    if str(effect.get("condition", "al")).lower() not in {"", "al"}:
        return None
    operands = tuple(effect.get("operands") or ())
    if len(operands) != 3 or any(
        not isinstance(item, Mapping)
        or item.get("type") != "register"
        or item.get("shift")
        or int(item.get("shift_type") or 0)
        or item.get("shift_value") is not None
        or item.get("shift_register") is not None
        for item in operands
    ):
        return None
    indexes = tuple(
        _arm_gpr_index(str(item.get("name", ""))) for item in operands
    )
    if any(index is None or index >= len(initial_gprs) for index in indexes):
        return None
    destination, left_index, right_index = (int(index) for index in indexes)
    input_names = {
        str(operands[1].get("name", "")).lower(),
        str(operands[2].get("name", "")).lower(),
    }
    for earlier in effects[:effect_index]:
        flow = earlier.get("control_flow") or {}
        if flow and str(flow.get("kind", "fallthrough")) != "fallthrough":
            return None
        writes = {
            str(item).lower() for item in earlier.get("register_writes", ())
        }
        if writes & input_names or "cpsr" in writes:
            return None
    left = int(initial_gprs[left_index]) & 0xFFFF_FFFF
    right = int(initial_gprs[right_index]) & 0xFFFF_FFFF
    ge = (int(initial_cpsr) >> 16) & 0xF
    result = 0
    for lane in range(4):
        source = left if ge & (1 << lane) else right
        result |= ((source >> (lane * 8)) & 0xFF) << (lane * 8)
    return destination, result


def _vector_register_shape(name: str) -> tuple[int, int] | None:
    """Return canonical guest byte offset and width for S/D/Q registers."""

    normalized = str(name).lower()
    if len(normalized) < 2 or normalized[0] not in {"s", "d", "q"}:
        return None
    if not normalized[1:].isdigit():
        return None
    index = int(normalized[1:])
    prefix = normalized[0]
    limits = {"s": 32, "d": 32, "q": 16}
    if index >= limits[prefix]:
        return None
    width = {"s": 4, "d": 8, "q": 16}[prefix]
    offset = index * width
    if offset < 0 or offset + width > 256:
        return None
    return offset, width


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


def _materialize_cache_paired_access_address(
    engine: Any,
    instruction: Any,
    *,
    semantic_address: int,
) -> tuple[dict[str, Any], tuple[int, int] | None] | None:
    """Align a paired AArch64 access with its proved ARM32 entry equation."""

    import capstone
    from unicorn import arm64_const

    operands = [
        item for item in instruction.operands if item.type == capstone.CS_OP_MEM
    ]
    if len(operands) != 1 or getattr(instruction, "writeback", False):
        return None
    operand = operands[0]
    memory = operand.mem
    base_name = instruction.reg_name(memory.base).lower() if memory.base else ""
    if (
        not base_name.startswith("x")
        or not base_name[1:].isdigit()
        or not 0 <= int(base_name[1:]) <= 19
    ):
        return None
    index_value = 0
    if memory.index:
        index_name = instruction.reg_name(memory.index).lower()
        if index_name == base_name:
            return None
        index_value = _read_named_unicorn_register(
            engine, index_name, architecture="aarch64"
        )
        index_value = _apply_arm64_index_extension(
            index_value, int(getattr(operand, "ext", 0))
        )
        shift = getattr(operand, "shift", None)
        if shift is not None and int(getattr(shift, "value", 0)):
            index_value <<= int(shift.value)
    value = (
        int(semantic_address) - int(memory.disp) - index_value
    ) & 0xFFFF_FFFF_FFFF_FFFF
    register = getattr(arm64_const, f"UC_ARM64_REG_{base_name.upper()}")
    prior = int(engine.reg_read(register))
    prior_address = _arm64_memory_effective_address(engine, instruction)
    if prior_address == int(semantic_address):
        body = {
            "method": "paired_access_already_aligned_v1",
            "cache_instruction_offset": instruction.address,
            "cache_base_register": base_name,
            "prior_value": f"0x{prior:x}",
            "materialized_value": f"0x{prior:x}",
            "semantic_address": f"0x{semantic_address:x}",
        }
        return ({**body, "materialization_id": stable_digest(body)}, None)
    try:
        _, written_registers = instruction.regs_access()
    except Exception:
        return None
    base_index = int(base_name[1:])
    base_is_result = any(
        instruction.reg_name(item).lower() in {f"x{base_index}", f"w{base_index}"}
        for item in written_registers
    )
    engine.reg_write(register, value)
    observed = _arm64_memory_effective_address(engine, instruction)
    if observed != int(semantic_address):
        raise MprojCacheError(
            "MPROJ_UNIT_CACHE_LIVE_IN: paired access address differs"
        )
    body = {
        "method": (
            "paired_access_consumed_base_materialization_v1"
            if base_is_result
            else "paired_access_entry_equation_materialization_v1"
        ),
        "cache_instruction_offset": instruction.address,
        "cache_base_register": base_name,
        "prior_value": f"0x{prior:x}",
        "materialized_value": f"0x{value:x}",
        "semantic_address": f"0x{semantic_address:x}",
    }
    return (
        {**body, "materialization_id": stable_digest(body)},
        None if base_is_result else (register, prior),
    )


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


def _unpaired_trailing_gpr_definition(
    *, unit: Any, decoded: Mapping[int, Any]
) -> tuple[int, int] | None:
    """Find one proven post-completion scalar address preparation.

    Some cache metadata ranges end after the translator has already prepared
    a scalar address for the following guest instruction.  Preserve the
    architectural value at the completed source boundary only when the last
    source effect maps to the immediately preceding native instruction and the
    final instruction is a flag-neutral in-place immediate ADD/SUB.  Every
    ambiguous or potentially source-owned suffix remains unprojected.
    """

    import capstone

    instructions = tuple(
        instruction
        for offset, instruction in sorted(decoded.items())
        if unit.cache_start <= offset < unit.cache_end
    )
    if len(instructions) < 2 or len(instructions) * 4 != unit.cache_end - unit.cache_start:
        return None
    previous, trailing = instructions[-2:]
    operands = tuple(trailing.operands)
    if (
        trailing.mnemonic.lower() not in {"add", "sub"}
        or len(operands) != 3
        or operands[0].type != capstone.CS_OP_REG
        or operands[1].type != capstone.CS_OP_REG
        or operands[2].type != capstone.CS_OP_IMM
    ):
        return None
    destination = trailing.reg_name(operands[0].reg).lower()
    source = trailing.reg_name(operands[1].reg).lower()
    if (
        destination != source
        or not destination.startswith("w")
        or not destination[1:].isdigit()
        or not 0 <= int(destination[1:]) <= 14
    ):
        return None

    effects = tuple(
        item
        for item in unit.normalized_effects
        if item.get("side") == "arm32_source"
    )
    if not effects:
        return None
    effect = effects[-1]
    source_base = normalize_mproj_fp_mnemonic(
        str(effect.get("mnemonic", "")).lower()
    )[0]
    native_base = previous.mnemonic.lower()
    semantic_native = {
        "vldr": {"ldr", "ldur"},
        "vstr": {"str", "stur"},
        "vld1": {"ld1"},
        "vst1": {"st1"},
        "vadd": {"fadd"},
        "vsub": {"fsub"},
        "vmul": {"fmul"},
        "vdiv": {"fdiv"},
        "vabs": {"fabs"},
        "vneg": {"fneg"},
        "vmov": {"fmov", "mov", "movi"},
        "vcvt": {"fcvt", "fcvtzs", "fcvtzu", "scvtf", "ucvtf"},
        "ldr": {"ldr", "ldur"},
        "str": {"str", "stur"},
        "mov": {"mov"},
        "movw": {"mov"},
        "movt": {"movk"},
        "add": {"add"},
        "sub": {"sub"},
    }
    if native_base not in semantic_native.get(source_base, set()):
        return None

    # When the completed source effect owns a scalar result, the preceding
    # instruction must write that exact architectural register.  This proves
    # that the suffix starts only after the declared source boundary.
    source_writes = {
        index
        for name in effect.get("register_writes", ())
        for index in (_arm_gpr_index(str(name)),)
        if index is not None
    }
    if source_writes:
        previous_operands = tuple(previous.operands)
        if not previous_operands or previous_operands[0].type != capstone.CS_OP_REG:
            return None
        prior_name = previous.reg_name(previous_operands[0].reg).lower()
        if (
            not prior_name.startswith(("w", "x"))
            or not prior_name[1:].isdigit()
            or int(prior_name[1:]) not in source_writes
        ):
            return None
    return int(trailing.address), int(destination[1:])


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
        if architecture == "aarch64":
            index = _apply_arm64_index_extension(
                index, int(getattr(operands[0], "ext", 0))
            )
        shift = getattr(operands[0], "shift", None)
        if shift is not None and int(getattr(shift, "value", 0)):
            index <<= int(shift.value)
        index *= int(getattr(memory, "scale", 1) or 1)
        value += -index if bool(getattr(operands[0], "subtracted", False)) else index
    mask = 0xFFFF_FFFF if architecture == "arm32" else 0xFFFF_FFFF_FFFF_FFFF
    return value & mask


def _apply_arm64_index_extension(value: int, extension: int) -> int:
    """Apply an AArch64 register-offset extension before its optional shift."""

    from capstone import arm64_const

    widths = {
        arm64_const.ARM64_EXT_UXTB: (8, False),
        arm64_const.ARM64_EXT_UXTH: (16, False),
        arm64_const.ARM64_EXT_UXTW: (32, False),
        arm64_const.ARM64_EXT_UXTX: (64, False),
        arm64_const.ARM64_EXT_SXTB: (8, True),
        arm64_const.ARM64_EXT_SXTH: (16, True),
        arm64_const.ARM64_EXT_SXTW: (32, True),
        arm64_const.ARM64_EXT_SXTX: (64, True),
    }
    spec = widths.get(extension)
    if spec is None:
        return value
    width, signed = spec
    masked = value & ((1 << width) - 1)
    if signed and masked & (1 << (width - 1)):
        masked -= 1 << width
    return masked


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

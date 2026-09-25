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
from .mproj_unicorn_resources import (
    ExecutionPageGeometry,
    LogicalGuestMemoryIndex,
    checked_memory_interval,
    _OwnedEngine,
    _engine_attempt,
    _measured,
    UnicornMeasurements,
)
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
from .mproj_execution_fpscr import (
    aarch64_to_guest_fpscr,
    guest_fpscr_to_aarch64,
)
from .mproj_execution_flags import (
    _ARM_CPSR_GE_MASK,
    _ARM_CPSR_Q,
    _arm32_shifted_value_and_carry,
    _arm_gpr_index,
    _pair_cache_integer_flag_effects,
    _project_arm32_integer_nzcv,
    _project_arm32_q_ge_unit,
    _project_arm32_sel_unit,
    mproj_cpsr_with_ge,
    mproj_cpsr_with_q,
)
from .mproj_execution_vectors import (
    GUEST_REGION_SIZE,
    _CacheNativeVectorStackTransfer,
    _CacheVectorDefinitions,
    _CacheVectorSlice,
    _GuestVectorWrites,
    _aarch64_gpr_index,
    _apply_arm64_index_extension,
    _arm64_memory_effective_address,
    _cache_joined_gpr_pair_matches,
    _cache_native_vector_stack_transfer,
    _cache_vector_mapping_is_compatible,
    _decode_mproj_binding_profile_cached,
    _decoded_memory_effective_address,
    _folded_accumulator_input,
    _folded_vldr_literal_output,
    _host_vector_register,
    _is_conditional_direct_jump,
    _materialize_cache_unit_vector_live_ins,
    _materialize_composite_cache_vector_live_ins,
    _match_cache_expanded_accumulate,
    _match_cache_fixed_conversion,
    _match_cache_half_conversion,
    _merge_vector_live_values,
    _native_guard_combines_source_memory_and_branch,
    _native_memory_guard_companions_match_source,
    _read_named_unicorn_register,
    _validate_fp_transfer_cache_shape,
    _validate_native_memory_guard,
    _validate_native_predicated_fp_sequence,
    _vector_register_shape,
    validate_mproj_fp_unit_execution_shape,
)
from .mproj_execution_images import (
    PAGE_SIZE,
    _ElfImageRegion,
    _add_page_region,
    _align,
    _load_elf_regions,
)
from .mproj_execution_faults import (
    _MprojEntryLoadAlias,
    _paired_fault_adjustment_required,
    _project_completed_compound_loads,
    _unit_entry_equation_address,
    _unit_source_fault_address,
    _validate_entry_load_materializations,
    _validate_entry_register_materializations,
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
GUEST_DATA_BASE = 0x3000_0000
GUEST_STACK_BASE = 0x3FF0_0000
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




class MprojUnicornBoundaryRunner:
    """Execute source ARM and cached AArch64 under one bounded memory model."""

    def __init__(
        self,
        *,
        cache: MprojCache,
        source_path: Path,
        runtime_sha256: str,
        page_geometry: ExecutionPageGeometry | None = None,
    ) -> None:
        self.page_geometry = page_geometry or ExecutionPageGeometry.from_runtime()
        if (
            self.page_geometry.mapping_granule != PAGE_SIZE
            or self.page_geometry.guest_page_size != PAGE_SIZE
            or self.page_geometry.tracking_granule != PAGE_SIZE
        ):
            raise MprojCacheError(
                "MPROJ_EMULATOR_PAGE_GEOMETRY: current Unicorn contract "
                "requires 4 KiB mapping, guest, and tracking granules"
            )
        self.measurements = UnicornMeasurements(page_geometry=self.page_geometry)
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
                page_size=self.page_geometry.guest_page_size,
            )
        self._elf_page_templates = {page: bytes(data) for page, data in elf_pages.items()}
        self._elf_page_permissions = elf_permissions
        self._logical_guest_index_state = None
        self._logical_guest_index = None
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
        geometry = getattr(
            self, "page_geometry", getattr(self.measurements, "page_geometry", None)
        )
        owned = _OwnedEngine(engine, self.measurements, geometry=geometry)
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

        page_size = getattr(
            getattr(self, "page_geometry", None), "guest_page_size", PAGE_SIZE
        )
        self._validate_elf_memory_patches(state)
        page_images: dict[int, bytes | bytearray] = dict(self._elf_page_templates)
        page_permissions = dict(self._elf_page_permissions)
        for patch in state.elf_memory_patches:
            first = patch.address & -page_size
            limit = _align(patch.address + len(patch.data), page_size)
            for page in range(first, limit, page_size):
                page_images.setdefault(page, bytearray(page_size))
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
                page_size=page_size,
            )
            tracked.append(
                {"name": region.name, "start": region.start, "size": len(region.data)}
            )
        guest_index = self._set_logical_guest_index(state, page_permissions, page_size)
        pages = sorted(page_images)
        position = 0
        while position < len(pages):
            start = pages[position]
            permissions = guest_index.permissions_at(start)
            if permissions is None:
                raise MprojCacheError("MPROJ_EMULATOR_MEMORY: mapped page is undeclared")
            end_position = position + 1
            while (
                end_position < len(pages)
                and pages[end_position] == pages[end_position - 1] + page_size
                and guest_index.permissions_at(pages[end_position]) == permissions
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
            engine.mem_map(start, len(run) * page_size, permissions)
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
            engine.logical_baseline_overlay_key = tuple(
                (patch.address, patch.data) for patch in state.elf_memory_patches
            )
            engine.dirty_pages.clear()
            engine.permission_dirty_pages.clear()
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

        page_size = getattr(
            getattr(self, "page_geometry", None), "guest_page_size", PAGE_SIZE
        )
        if access not in {
            unicorn.UC_MEM_READ_UNMAPPED,
            unicorn.UC_MEM_WRITE_UNMAPPED,
            unicorn.UC_MEM_FETCH_UNMAPPED,
        }:
            return False
        if type(size) is not int or size < 0:
            return False
        access_size = size or 1
        required_permission = {
            unicorn.UC_MEM_READ_UNMAPPED: unicorn.UC_PROT_READ,
            unicorn.UC_MEM_WRITE_UNMAPPED: unicorn.UC_PROT_WRITE,
            unicorn.UC_MEM_FETCH_UNMAPPED: unicorn.UC_PROT_EXEC,
        }[access]
        index = getattr(self, "_logical_guest_index", None)
        if index is None:
            index = LogicalGuestMemoryIndex.from_pages(
                self._elf_page_permissions, page_size=page_size
            )
        try:
            denied = index.first_denied(address, access_size, required_permission)
            interval = checked_memory_interval(
                address, access_size, alignment=page_size,
                upper_bound=0x1_0000_0000,
            )
        except (ValueError, OverflowError):
            return False
        if denied is not None:
            return False
        first, limit = interval.mapping_start, interval.mapping_end
        mapped = engine.baselines if isinstance(engine, _OwnedEngine) else {}
        missing = [
            page for page in range(first, limit, page_size) if page not in mapped
        ]
        if not missing or any(page not in self._elf_page_permissions for page in missing):
            return False
        for page in missing:
            permissions = index.permissions_at(page)
            if permissions is None:
                return False
            engine.mem_map(page, page_size, permissions)
            if isinstance(engine, _OwnedEngine):
                engine.baselines[page] = bytes(page_size)
                engine.dirty_pages.discard(
                    page // getattr(engine, "tracking_granule", page_size)
                )
        return True

    def _restore_shared_memory(
        self,
        engine: Any,
        state: MprojConcreteState,
        *,
        dirty: set[str],
        prior_overlays: set[str],
    ) -> None:
        page_size = getattr(
            getattr(self, "page_geometry", None), "guest_page_size", PAGE_SIZE
        )
        self._validate_elf_memory_patches(state)
        page_images: dict[int, bytes | bytearray] = dict(self._elf_page_templates)
        page_permissions = dict(self._elf_page_permissions)
        variable_pages: set[int] = set()
        for region in state.memory:
            _add_page_region(
                page_images, page_permissions, start=region.start,
                data=region.data, memory_size=len(region.data),
                permissions=region.permissions,
                page_size=page_size,
            )
            variable_pages.update(
                range(
                    region.start & -page_size,
                    _align(region.start + len(region.data), page_size),
                    page_size,
                )
            )
        guest_index = self._set_logical_guest_index(state, page_permissions, page_size)
        if isinstance(engine, _OwnedEngine):
            for page in engine.baselines:
                if page in self._elf_page_permissions and page not in page_images:
                    page_images[page] = bytes(page_size)
            reset_pages = variable_pages | {
                page * engine.tracking_granule
                for page in engine.dirty_pages | engine.permission_dirty_pages
            }
            reset_pages.intersection_update(page_images)
            self.measurements.counts["memory_reset_candidate_pages"] += len(
                reset_pages
            )
            self.measurements.counts["memory_reset_skipped_pages"] += (
                len(page_images) - len(reset_pages)
            )
        else:
            reset_pages = set(page_images)
        with self.measurements.phase("memory_reset"):
            for start in sorted(reset_pages):
                data = page_images[start]
                permissions = guest_index.permissions_at(start)
                if permissions is None:
                    raise MprojCacheError(
                        "MPROJ_EMULATOR_MEMORY: restored page is undeclared"
                    )
                if isinstance(engine, _OwnedEngine):
                    engine.restore(start, bytes(data))
                    engine.restore_permissions(start, page_size, permissions)
                else:
                    engine.mem_write(start, bytes(data))
                    engine.mem_protect(start, page_size, permissions)
            if isinstance(engine, _OwnedEngine):
                engine.dirty_pages.clear()
                engine.permission_dirty_pages.clear()
                overlay_key = tuple(
                    (patch.address, patch.data)
                    for patch in state.elf_memory_patches
                )
                if engine.logical_baseline_overlay_key != overlay_key:
                    engine.logical_baselines = {
                        region.start: self._elf_writable_image(state, region)
                        for region in self.elf_regions
                        if "w" in region.permissions
                    }
                    engine.logical_baseline_overlay_key = overlay_key
                    self.measurements.counts[
                        "memory_logical_baseline_rebuilds"
                    ] += 1
                else:
                    self.measurements.counts[
                        "memory_logical_baseline_reuses"
                    ] += 1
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

    def _set_logical_guest_index(
        self,
        state: MprojConcreteState,
        page_permissions: dict[int, int],
        page_size: int,
    ) -> LogicalGuestMemoryIndex:
        if (
            getattr(self, "_logical_guest_index_state", None) is state
            and getattr(self, "_logical_guest_index", None) is not None
        ):
            return self._logical_guest_index
        try:
            index = LogicalGuestMemoryIndex.from_pages(
                page_permissions, page_size=page_size
            )
        except ValueError as error:
            raise MprojCacheError(
                f"MPROJ_EMULATOR_MEMORY: invalid logical guest pages: {error}"
            ) from error
        self._logical_guest_index_state = state
        self._logical_guest_index = index
        return index

    def _guest_index_for_state(
        self, state: MprojConcreteState
    ) -> LogicalGuestMemoryIndex:
        if (
            getattr(self, "_logical_guest_index_state", None) is state
            and getattr(self, "_logical_guest_index", None) is not None
        ):
            return self._logical_guest_index
        page_size = getattr(
            getattr(self, "page_geometry", None), "guest_page_size", PAGE_SIZE
        )
        permissions = dict(self._elf_page_permissions)
        for region in state.memory:
            _add_page_region(
                {}, permissions, start=region.start, data=b"",
                memory_size=len(region.data), permissions=region.permissions,
                materialize_zero_fill=False, page_size=page_size,
            )
        return self._set_logical_guest_index(state, permissions, page_size)

    def _permissions_for_address(
        self, state: MprojConcreteState, address: int
    ) -> int:
        permissions = self._guest_index_for_state(state).permissions_at(address)
        if permissions is not None:
            return permissions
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

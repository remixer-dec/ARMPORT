"""Mproj ownership adapter for the shared executable verification boundary."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from .mproj_bridge import MprojCache, MprojCacheError
from .mproj_dispatcher import (
    MprojDispatchTarget,
    MprojExecutionKind,
)
from .mproj_verification_ir import (
    MprojCutpointKind,
    MprojCutpointSide,
    MprojPairedExit,
    MprojVerificationUnit,
)
from .translation_engine import TranslationRegion
from .verification_boundary import (
    AbiDeclaration,
    ByteRange,
    ExecutionRequest,
    FrozenTarget,
    MappedImageRegion,
    MemoryRequirement,
    ProjectedState,
    ProjectedStateComponent,
    RegionMapping,
    RuntimeBinding,
    RuntimeRequirement,
    SourceImage,
    SourceInstructionRange,
    SourceRegion,
    StateComponentClass,
    StateComponentDeclaration,
    StateProjectionDeclaration,
    TargetEntry,
    TypedExit,
    validate_verification_boundary,
)

if TYPE_CHECKING:
    from .mproj_block_anchors import MprojBlockAnchor
    from .mproj_differential import (
        MprojDifferentialCase,
        MprojDifferentialObservation,
    )
    from .mproj_emulator import (
        MprojConcreteState,
        MprojEmulatorRun,
        MprojUnicornBoundaryRunner,
    )
    from .mproj_exit_automaton import MprojPairedExitAutomaton
    from .mproj_fault_scenarios import MprojFaultScenario
    from .mproj_runtime_state import MprojBoundaryState


MPROJ_SHARED_BOUNDARY_ADAPTER_VERSION = (
    "mproj-shared-boundary-v2-contracted-external-fragment-exits"
)


@dataclass(frozen=True, slots=True)
class MprojVerificationBoundary:
    """Validated shared views over one unchanged Mproj unit and target."""

    source_image: SourceImage
    source_region: SourceRegion
    target: FrozenTarget


class MprojVerificationBoundaryAdapter:
    """Bind existing Mproj records without taking runner engine ownership."""

    def __init__(self, runner: "MprojUnicornBoundaryRunner") -> None:
        self.runner = runner
        self.source_image = mproj_source_image_from_runner(runner)

    def bind(
        self,
        *,
        unit: MprojVerificationUnit,
        target: MprojDispatchTarget,
    ) -> MprojVerificationBoundary:
        registered = self.runner.dispatcher.require(target.key)
        if registered != target:
            raise MprojCacheError(
                "MPROJ_BOUNDARY_TARGET_VALIDATION: dispatcher target is stale"
            )
        source_region = mproj_source_region(unit)
        frozen_target = mproj_frozen_target(
            cache=self.runner.cache,
            source_image=self.source_image,
            unit=unit,
            target=target,
            runtime_sha256=self.runner.runtime_sha256,
            executor_identity=self.runner.backend_id,
        )
        validate_verification_boundary(
            self.source_image, source_region, frozen_target
        )
        return MprojVerificationBoundary(
            self.source_image, source_region, frozen_target
        )

    def bind_constructed_unit(
        self,
        unit: MprojVerificationUnit,
    ) -> MprojVerificationBoundary:
        """Resolve and validate a newly constructed unit's executable owner."""

        anchor_ids = {item.entry_anchor_id for item in unit.entry_cutpoints}
        if anchor_ids == {None}:
            target = self.runner.dispatcher.require(unit.entry_cutpoints[0].key)
        else:
            if len(anchor_ids) != 1 or None in anchor_ids:
                raise MprojCacheError(
                    "MPROJ_BOUNDARY_ENTRY: constructed entry anchors disagree"
                )
            target = self.runner._fragment_owner_targets.get(
                unit.owner_fragment_index
            )
            if target is None:
                raise MprojCacheError(
                    "MPROJ_BOUNDARY_OWNER_MISMATCH: constructed owner is inactive"
                )
        return self.bind(unit=unit, target=target)

    def execution_request(
        self,
        *,
        boundary: MprojVerificationBoundary,
        unit: MprojVerificationUnit,
        state: "MprojConcreteState",
    ) -> ExecutionRequest:
        """Bind the concrete initial state and declared Mproj runtime inputs."""

        projected = mproj_projected_state(state.boundary)
        return ExecutionRequest(
            source_image=boundary.source_image,
            source_region=boundary.source_region,
            target=boundary.target,
            entry_id=boundary.target.entries[0].entry_id,
            initial_state=state,
            initial_projection=projected,
            runtime_bindings=(
                RuntimeBinding("mproj-runtime", self.runner.runtime_sha256),
                RuntimeBinding("mproj-binding-profile", unit.binding_profile_id),
            ),
            source_executor_identity=self.runner.backend_id,
        )

    def observation_from_run(
        self,
        *,
        case: "MprojDifferentialCase",
        run: "MprojEmulatorRun",
    ) -> "MprojDifferentialObservation":
        """Delegate legacy Mproj observation construction without changing it."""

        from .mproj_differential import observation_from_emulator_run

        return observation_from_emulator_run(
            case=case,
            run=run,
            source_sha256=self.runner.source_sha256,
            cache_sha256=self.runner.cache.sha256,
        )


class MprojUnitExecutors:
    """Per-case protocol implementations delegating to one existing runner."""

    def __init__(
        self,
        *,
        runner: "MprojUnicornBoundaryRunner",
        target: MprojDispatchTarget,
        paired_exit_automaton: "MprojPairedExitAutomaton",
        entry_anchor: "MprojBlockAnchor | None",
        fault_scenario: "MprojFaultScenario | None",
        exclusive_monitor_outcome: str,
        instruction_limit: int,
    ) -> None:
        self.runner = runner
        self.target = target
        self.paired_exit_automaton = paired_exit_automaton
        self.entry_anchor = entry_anchor
        self.fault_scenario = fault_scenario
        self.exclusive_monitor_outcome = exclusive_monitor_outcome
        self.instruction_limit = instruction_limit
        self._source_run: MprojEmulatorRun | None = None

    def execute_source(self, request: ExecutionRequest) -> "MprojEmulatorRun":
        self._validate_request(request)
        run = self.runner.run_arm(
            target=self.target,
            state=request.initial_state,
            paired_exit_automaton=self.paired_exit_automaton,
            entry_anchor=self.entry_anchor,
            fault_scenario=self.fault_scenario,
            exclusive_monitor_outcome=self.exclusive_monitor_outcome,
            instruction_limit=self.instruction_limit,
        )
        self._source_run = run
        return run

    def execute_target(self, request: ExecutionRequest) -> "MprojEmulatorRun | bool":
        self._validate_request(request)
        if self._source_run is None:
            raise MprojCacheError(
                "MPROJ_BOUNDARY_EXECUTION_ORDER: source execution is required first"
            )
        source_fault_address = None
        if self.fault_scenario is not None:
            fault = self._source_run.fault
            if isinstance(fault, dict) and fault.get("address") is not None:
                source_fault_address = int(str(fault["address"]), 0)
        return self.runner.run_cache(
            target=self.target,
            state=request.initial_state,
            paired_exit_automaton=self.paired_exit_automaton,
            entry_anchor=self.entry_anchor,
            fault_scenario=self.fault_scenario,
            semantic_fault_address_override=source_fault_address,
            exclusive_monitor_outcome=self.exclusive_monitor_outcome,
            instruction_limit=self.instruction_limit,
        )

    def _validate_request(self, request: ExecutionRequest) -> None:
        if (
            request.target.validation_identity != self.target.validation_id
            or request.source_image.artifact_identity != self.runner.source_sha256
            or request.target.artifact_identity != self.runner.cache.sha256
        ):
            raise MprojCacheError(
                "MPROJ_BOUNDARY_EXECUTION_IDENTITY: execution request is stale"
            )


def reset_mproj_unit_execution_state(
    runner: "MprojUnicornBoundaryRunner",
) -> None:
    """Delegate a unit-boundary reset to the runner that owns the engines."""

    runner.reset_unit_execution_state()


def mproj_source_image_from_runner(
    runner: "MprojUnicornBoundaryRunner",
) -> SourceImage:
    """Expose the runner's already loaded source image without rebuilding it."""

    regions = tuple(
        MappedImageRegion(
            name=str(item.name),
            start=int(item.start),
            data=bytes(item.data),
            permissions=_shared_permissions(str(item.permissions)),
            memory_size=int(item.memory_size),
        )
        for item in runner.elf_regions
    )
    return SourceImage(
        artifact_identity=str(runner.source_sha256),
        architecture="armv7-little-endian",
        regions=regions,
    )


def mproj_source_region(unit: MprojVerificationUnit) -> SourceRegion:
    """Project an identity-validated Mproj unit into exact source ranges."""

    unit.validate_identity()
    instructions = tuple(
        SourceInstructionRange(
            instruction_id=_source_instruction_label(item),
            byte_range=ByteRange(item.guest_pc, item.guest_pc + item.size),
            alignment=4 if item.isa_state.value == "arm" else 2,
            isa_mode=item.isa_state.value,
        )
        for item in unit.source_instructions
    )
    instruction_ids = tuple(item.instruction_id for item in instructions)
    return SourceRegion(
        translation_region=TranslationRegion(
            region_id=unit.unit_id,
            kind="instruction_run",
            instruction_ids=instruction_ids,
            start_offset=min(item.byte_range.start for item in instructions),
            end_offset=max(item.byte_range.end for item in instructions),
            entry_state="mproj_boundary_state",
            exit_state="mproj_boundary_state",
            safe_boundary_evidence=(
                "mproj_verification_unit",
                str(unit.dominance_proof.get("method", "typed_dominance")),
                str(unit.pairing_proof.get("method", "typed_pairing")),
            ),
        ),
        instructions=instructions,
    )


def mproj_frozen_target(
    *,
    cache: MprojCache,
    source_image: SourceImage,
    unit: MprojVerificationUnit,
    target: MprojDispatchTarget,
    runtime_sha256: str,
    executor_identity: str,
) -> FrozenTarget:
    """Freeze one validated Mproj unit range under existing Mproj identities."""

    unit.validate_identity()
    if (
        unit.cache_sha256 != cache.sha256
        or unit.source_sha256 != source_image.artifact_identity
        or unit.runtime_sha256 != runtime_sha256
    ):
        raise MprojCacheError(
            "MPROJ_BOUNDARY_ARTIFACT_MISMATCH: unit artifacts are stale"
        )
    if (
        target.execution_kind is not MprojExecutionKind.CACHED_FRAGMENT
        or target.artifact_sha256 != cache.sha256
        or target.fragment_index != unit.owner_fragment_index
    ):
        raise MprojCacheError(
            "MPROJ_BOUNDARY_OWNER_MISMATCH: target does not own the unit"
        )
    if not 0 <= unit.owner_fragment_index < len(cache.fragments):
        raise MprojCacheError(
            "MPROJ_BOUNDARY_OWNER_MISMATCH: owner fragment is outside the cache"
        )
    if not (
        0 <= unit.cache_start < unit.cache_end <= len(cache.code_image)
        and target.code_offset <= unit.cache_start
        and unit.cache_end <= target.code_offset + target.code_size
    ):
        raise MprojCacheError(
            "MPROJ_BOUNDARY_TARGET_RANGE: unit is outside its target fragment"
        )
    owner = cache.fragments[unit.owner_fragment_index]
    owner_offset = owner.code_offset_instructions * 4
    if (
        owner_offset != target.code_offset
        or len(owner.code) != target.code_size
        or owner.code != cache.code_image[owner_offset:owner_offset + len(owner.code)]
        or hashlib.sha256(owner.code).hexdigest() != target.code_sha256
    ):
        raise MprojCacheError(
            "MPROJ_BOUNDARY_TARGET_BYTES: target bytes do not match the cache"
        )
    entry_keys = {item.key for item in unit.entry_cutpoints}
    if len(entry_keys) != 1:
        raise MprojCacheError(
            "MPROJ_BOUNDARY_ENTRY: paired Mproj entries disagree"
        )
    cache_entries = tuple(
        item
        for item in unit.entry_cutpoints
        if item.side is MprojCutpointSide.CACHE
    )
    if not cache_entries or any(
        item.cache_code_offset is None
        or not unit.cache_start <= item.cache_code_offset < unit.cache_end
        for item in cache_entries
    ):
        raise MprojCacheError(
            "MPROJ_BOUNDARY_ENTRY: cache entry is outside the unit"
        )
    exit_offsets = tuple(
        _mproj_frozen_target_exit_offset(cache=cache, unit=unit, paired=item)
        for item in unit.paired_exits
    )

    source_region = mproj_source_region(unit)
    source_ids = source_region.translation_region.instruction_ids
    target_bytes = cache.code_image[unit.cache_start:unit.cache_end]
    target_extent = ByteRange(0, len(target_bytes))
    return FrozenTarget.create(
        source_artifact_identity=unit.source_sha256,
        source_region_id=unit.unit_id,
        source_instruction_ids=source_ids,
        backend_label="mproj-cache-aarch64",
        compatibility_labels=(
            MPROJ_SHARED_BOUNDARY_ADAPTER_VERSION,
            f"mproj-cache-signature-v{cache.signature_version}",
            target.execution_kind.value,
        ),
        target_bytes=target_bytes,
        executable_ranges=(target_extent,),
        region_mappings=(
            RegionMapping(
                "mproj-unit-lowering",
                source_ids,
                target_extent,
            ),
        ),
        entries=tuple(
            TargetEntry(
                str(item.cutpoint_id),
                int(item.cache_code_offset) - unit.cache_start,
            )
            for item in cache_entries
        ),
        exits=tuple(
            TypedExit(
                item.paired_exit_id,
                item.exit_kind.value,
                offset,
            )
            for item, offset in zip(unit.paired_exits, exit_offsets, strict=True)
        ),
        abi=AbiDeclaration(
            "mproj-internal-aarch64",
            16,
            "mproj_boundary_state",
            "mproj_boundary_state",
        ),
        state_projection=mproj_state_projection_declaration(),
        memory_requirements=_mproj_memory_requirements(unit),
        relocation_requirements=(),
        runtime_requirements=(
            RuntimeRequirement("mproj-runtime", unit.runtime_sha256),
            RuntimeRequirement(
                "mproj-binding-profile", unit.binding_profile_id
            ),
        ),
        executor_identity=executor_identity,
        artifact_identity=target.artifact_sha256,
        validation_identity=target.validation_id,
    )


def _mproj_frozen_target_exit_offset(
    *,
    cache: MprojCache,
    unit: MprojVerificationUnit,
    paired: MprojPairedExit,
) -> int:
    """Project an exact Mproj exit onto the owned frozen-target boundary.

    Unit-local exits retain their exact relative offset.  A fragment exit may
    transfer directly to a different registered fragment or Future entry.  It
    leaves the owned unit before that destination executes, so the shared
    target represents the transfer at its closed end boundary; the paired-exit
    identity and boundary contract continue to bind the exact destination.
    """

    absolute = paired.cache_cutpoint.cache_code_offset
    if absolute is None:
        raise MprojCacheError("MPROJ_BOUNDARY_EXIT: typed exit has no cache offset")
    if unit.cache_start <= absolute <= unit.cache_end:
        return absolute - unit.cache_start
    registered_entries = {
        item.code_offset_instructions * 4
        for item in (*cache.fragments, *cache.futures)
    }
    if (
        paired.exit_kind is not MprojCutpointKind.FRAGMENT_EXIT
        or paired.cache_cutpoint.boundary_contract_id is None
        or paired.successor_unit_ids
        or absolute not in registered_entries
    ):
        raise MprojCacheError(
            "MPROJ_BOUNDARY_EXIT: external typed exit is not a contracted code entry"
        )
    return unit.cache_end - unit.cache_start


def mproj_state_projection_declaration() -> StateProjectionDeclaration:
    """Declare every state component in the historical Mproj comparison."""

    return StateProjectionDeclaration(
        (
            StateComponentDeclaration(
                "dispatch_key", StateComponentClass.ARCHITECTURAL
            ),
            *tuple(
                StateComponentDeclaration(
                    f"gpr_r{index}", StateComponentClass.ARCHITECTURAL
                )
                for index in range(15)
            ),
            StateComponentDeclaration("cpsr", StateComponentClass.ARCHITECTURAL),
            StateComponentDeclaration("fpscr", StateComponentClass.ARCHITECTURAL),
            StateComponentDeclaration(
                "vector_state", StateComponentClass.ARCHITECTURAL
            ),
            StateComponentDeclaration(
                "guest_stack", StateComponentClass.ARCHITECTURAL
            ),
            StateComponentDeclaration(
                "ras", StateComponentClass.RUNTIME_CONTRACT
            ),
            StateComponentDeclaration(
                "memory", StateComponentClass.ARCHITECTURAL
            ),
            StateComponentDeclaration(
                "thread", StateComponentClass.RUNTIME_CONTRACT
            ),
            StateComponentDeclaration(
                "fault_restart", StateComponentClass.ARCHITECTURAL
            ),
        )
    )


def mproj_projected_state(state: "MprojBoundaryState") -> ProjectedState:
    """Convert every historically compared Mproj state component."""

    values: list[ProjectedStateComponent] = [
        ProjectedStateComponent(
            "dispatch_key", StateComponentClass.ARCHITECTURAL, state.key
        )
    ]
    values.extend(
        ProjectedStateComponent(
            f"gpr_r{index}", StateComponentClass.ARCHITECTURAL, value
        )
        for index, value in enumerate(state.gpr_r0_r14)
    )
    values.extend(
        (
            ProjectedStateComponent(
                "cpsr", StateComponentClass.ARCHITECTURAL, state.cpsr
            ),
            ProjectedStateComponent(
                "fpscr", StateComponentClass.ARCHITECTURAL, state.fpscr
            ),
            ProjectedStateComponent(
                "vector_state",
                StateComponentClass.ARCHITECTURAL,
                state.vector_registers_sha256,
            ),
            ProjectedStateComponent(
                "guest_stack",
                StateComponentClass.ARCHITECTURAL,
                state.guest_stack,
            ),
            ProjectedStateComponent(
                "ras", StateComponentClass.RUNTIME_CONTRACT, tuple(state.ras)
            ),
            ProjectedStateComponent(
                "memory",
                StateComponentClass.ARCHITECTURAL,
                tuple(sorted(state.memory, key=lambda item: item.start)),
            ),
            ProjectedStateComponent(
                "thread", StateComponentClass.RUNTIME_CONTRACT, state.thread
            ),
            ProjectedStateComponent(
                "fault_restart",
                StateComponentClass.ARCHITECTURAL,
                state.fault_restart,
            ),
        )
    )
    return ProjectedState(tuple(values))


def _mproj_memory_requirements(
    unit: MprojVerificationUnit,
) -> tuple[MemoryRequirement, ...]:
    result: list[MemoryRequirement] = []
    for item in unit.memory_accesses:
        access_class = str(item.get("access_class", ""))
        permissions = {
            "read": ("read",),
            "write": ("write",),
            "read_write": ("read", "write"),
        }.get(access_class)
        access_id = item.get("access_id")
        contract_label = item.get("access_engine_version")
        if permissions is None or not access_id or not contract_label:
            raise MprojCacheError(
                "MPROJ_BOUNDARY_MEMORY: unit memory requirement is incomplete"
            )
        result.append(
            MemoryRequirement(
                requirement_id=str(access_id),
                permissions=permissions,  # type: ignore[arg-type]
                contract_label=str(contract_label),
            )
        )
    return tuple(result)


def _source_instruction_label(item: Any) -> str:
    return f"{item.isa_state.value}:0x{item.guest_pc:x}:{item.size}"


def _shared_permissions(
    value: str,
) -> tuple[str, ...]:
    if not value or any(item not in "rwx" for item in value):
        raise MprojCacheError(
            "MPROJ_BOUNDARY_SOURCE_IMAGE: source permissions are invalid"
        )
    names = {"r": "read", "w": "write", "x": "execute"}
    return tuple(names[item] for item in "rwx" if item in value)

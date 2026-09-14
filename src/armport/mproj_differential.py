"""Replayable boundary-state differential contract for Mproj fragments."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import TYPE_CHECKING, Any

from .io import stable_digest
from .mproj_unicorn_resources import _measured
from .mproj_dispatcher import (
    MprojDispatchError,
    MprojDispatchKey,
    MprojDispatchTarget,
    MprojIsaState,
)
from .mproj_runtime_state import (
    MprojBoundaryState,
    MprojExitReason,
    MprojFaultRestartState,
    MprojGuestStack,
    MprojMemoryRegionState,
    MprojRasEntry,
    MprojRuntimeStateContract,
    MprojThreadState,
)
from .mproj_verification_adapter import (
    mproj_projected_state,
    mproj_state_projection_declaration,
)
from .verification_boundary import compare_projected_states

MPROJ_DIFFERENTIAL_SCHEMA_VERSION = 2
MPROJ_DIFFERENTIAL_CONTRACT_VERSION = "matched-independent-exit-boundary-state-v5-internal-entry"

if TYPE_CHECKING:
    from .mproj_emulator import MprojEmulatorRun
    from .mproj_exit_automaton import MprojPairedExitResult


class MprojDifferentialArchitecture(str, Enum):
    ARM32_SOURCE = "arm32_source"
    AARCH64_CACHE = "aarch64_cache"


@dataclass(frozen=True, slots=True)
class MprojDifferentialCase:
    contract_id: str
    target: MprojDispatchTarget
    initial_state: MprojBoundaryState
    source_end_guest_pc: int
    deterministic_seed: int
    expected_exit_reasons: tuple[MprojExitReason, ...]
    entry_contract_id: str | None
    case_id: str

    def as_record(self) -> dict[str, Any]:
        return {
            "schema_version": MPROJ_DIFFERENTIAL_SCHEMA_VERSION,
            "contract_id": self.contract_id,
            "target": self.target.as_record(),
            "source_span": {
                "start_guest_pc": f"0x{self.initial_state.key.guest_pc:x}",
                "end_guest_pc_exclusive": f"0x{self.source_end_guest_pc:x}",
                "isa_state": self.initial_state.key.isa_state.value,
            },
            "initial_state": self.initial_state.as_record(),
            "deterministic_seed": self.deterministic_seed,
            "expected_exit_reasons": [
                value.value for value in self.expected_exit_reasons
            ],
            "entry_contract_id": self.entry_contract_id,
            "case_id": self.case_id,
        }


@dataclass(frozen=True, slots=True)
class MprojDifferentialObservation:
    case_id: str
    architecture: MprojDifferentialArchitecture
    artifact_sha256: str
    backend_name: str
    backend_sha256: str
    deterministic_seed: int
    initial_state_id: str
    target_validation_id: str
    executed: bool
    exit_reason: MprojExitReason
    next_key: MprojDispatchKey | None
    boundary_projection_id: str
    exit_state: MprojBoundaryState
    trace_sha256: str
    fault: dict[str, Any] | None
    paired_exit_automaton_id: str | None = None
    paired_exit_token_id: str | None = None

    def __post_init__(self) -> None:
        if not self.case_id or not self.backend_name:
            raise MprojDispatchError(
                "MPROJ_DIFF_EVIDENCE: case and backend names are required"
            )
        if self.deterministic_seed < 0:
            raise MprojDispatchError("MPROJ_DIFF_SEED: seed must be non-negative")
        for name, value in (
            ("artifact", self.artifact_sha256),
            ("backend", self.backend_sha256),
            ("initial state", self.initial_state_id),
            ("target validation", self.target_validation_id),
            ("trace", self.trace_sha256),
            ("boundary projection", self.boundary_projection_id),
        ):
            _sha256(name, value)
        if (self.paired_exit_automaton_id is None) != (
            self.paired_exit_token_id is None
        ):
            raise MprojDispatchError(
                "MPROJ_DIFF_EXIT: automaton and token identities must be paired"
            )
        if self.paired_exit_automaton_id is not None:
            _sha256("paired exit automaton", self.paired_exit_automaton_id)
            _sha256("paired exit token", str(self.paired_exit_token_id))
        if self.exit_reason is not MprojExitReason.PROCESS_EXIT and self.next_key is None:
            raise MprojDispatchError(
                "MPROJ_DIFF_EXIT: continuing observation needs a next key"
            )
        if self.exit_reason is MprojExitReason.PROCESS_EXIT and self.next_key is not None:
            raise MprojDispatchError(
                "MPROJ_DIFF_EXIT: process-exit observation cannot dispatch"
            )
        if self.next_key is not None and self.exit_state.key != self.next_key:
            raise MprojDispatchError(
                "MPROJ_DIFF_EXIT: state key disagrees with the observed next key"
            )

    @property
    def observation_id(self) -> str:
        return stable_digest(self._identity_body())

    def as_record(self) -> dict[str, Any]:
        return {**self._identity_body(), "observation_id": self.observation_id}

    def _identity_body(self) -> dict[str, Any]:
        return {
            "schema_version": MPROJ_DIFFERENTIAL_SCHEMA_VERSION,
            "case_id": self.case_id,
            "architecture": self.architecture.value,
            "artifact_sha256": self.artifact_sha256,
            "backend": {
                "name": self.backend_name,
                "sha256": self.backend_sha256,
            },
            "deterministic_seed": self.deterministic_seed,
            "initial_state_id": self.initial_state_id,
            "target_validation_id": self.target_validation_id,
            "executed": self.executed,
            "exit_reason": self.exit_reason.value,
            "next_key": self.next_key.as_record() if self.next_key else None,
            "boundary_projection_id": self.boundary_projection_id,
            "exit_state": self.exit_state.as_record(),
            "trace_sha256": self.trace_sha256,
            "fault": self.fault,
            "paired_exit_automaton_id": self.paired_exit_automaton_id,
            "paired_exit_token_id": self.paired_exit_token_id,
        }


@dataclass(frozen=True, slots=True)
class MprojDifferentialMismatch:
    code: str
    path: str
    source_value: Any
    cache_value: Any

    def as_record(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "path": self.path,
            "source_value": self.source_value,
            "cache_value": self.cache_value,
        }


@dataclass(frozen=True, slots=True)
class MprojDifferentialResult:
    case_id: str
    source_observation_id: str
    cache_observation_id: str
    mismatches: tuple[MprojDifferentialMismatch, ...]
    paired_exit_result_id: str | None
    result_id: str

    @property
    def passed(self) -> bool:
        return not self.mismatches

    def as_record(self) -> dict[str, Any]:
        return {
            "schema_version": MPROJ_DIFFERENTIAL_SCHEMA_VERSION,
            "case_id": self.case_id,
            "status": "passed" if self.passed else "failed",
            "source_observation_id": self.source_observation_id,
            "cache_observation_id": self.cache_observation_id,
            "mismatches": [item.as_record() for item in self.mismatches],
            "paired_exit_result_id": self.paired_exit_result_id,
            "case_evidence_tier": "E3" if self.passed else "E1",
            "fragment_promoted": False,
            "fragment_promotion_reason": (
                "requires_complete_required-path evidence"
            ),
            "result_id": self.result_id,
        }


class MprojDifferentialHarness:
    """Create identity-bound cases and compare two executed boundary states."""

    def __init__(self, state_contract: MprojRuntimeStateContract) -> None:
        self.state_contract = state_contract
        dispatcher = state_contract.dispatcher
        body = {
            "schema_version": MPROJ_DIFFERENTIAL_SCHEMA_VERSION,
            "contract_version": MPROJ_DIFFERENTIAL_CONTRACT_VERSION,
            "state_contract_id": state_contract.contract_id,
            "dispatcher_contract_id": dispatcher.contract_id,
            "source_sha256": dispatcher.source_sha256,
            "cache_sha256": dispatcher.cache.sha256,
            "runtime_sha256": dispatcher.runtime_sha256,
            "comparison_components": _COMPARISON_COMPONENTS,
        }
        self.contract_id = stable_digest(body)

    def make_case(
        self,
        *,
        target: MprojDispatchTarget,
        initial_state: MprojBoundaryState,
        source_end_guest_pc: int,
        deterministic_seed: int,
        expected_exit_reasons: tuple[MprojExitReason, ...],
        entry_contract_id: str | None = None,
    ) -> MprojDifferentialCase:
        if entry_contract_id is None:
            self.state_contract.enter(target=target, state=initial_state)
        else:
            _sha256("entry contract", entry_contract_id)
            if self.state_contract.dispatcher.require(target.key) != target:
                raise MprojDispatchError(
                    "MPROJ_DIFF_ENTRY: internal owner target is stale"
                )
        if source_end_guest_pc <= initial_state.key.guest_pc:
            raise MprojDispatchError("MPROJ_DIFF_SPAN: source span is empty")
        if source_end_guest_pc > 0x1_0000_0000:
            raise MprojDispatchError("MPROJ_DIFF_SPAN: source span exceeds ARM32")
        alignment = 4 if initial_state.key.isa_state is MprojIsaState.ARM else 2
        if source_end_guest_pc % alignment:
            raise MprojDispatchError("MPROJ_DIFF_SPAN: source end is misaligned")
        if deterministic_seed < 0:
            raise MprojDispatchError("MPROJ_DIFF_SEED: seed must be non-negative")
        if not expected_exit_reasons or len(set(expected_exit_reasons)) != len(
            expected_exit_reasons
        ):
            raise MprojDispatchError(
                "MPROJ_DIFF_EXIT: expected exits must be nonempty and unique"
            )
        body = {
            "schema_version": MPROJ_DIFFERENTIAL_SCHEMA_VERSION,
            "contract_id": self.contract_id,
            "target_validation_id": target.validation_id,
            "source_span": {
                "start_guest_pc": initial_state.key.guest_pc,
                "end_guest_pc_exclusive": source_end_guest_pc,
                "isa_state": initial_state.key.isa_state.value,
            },
            "initial_state_id": initial_state.state_id,
            "deterministic_seed": deterministic_seed,
            "expected_exit_reasons": [
                value.value for value in expected_exit_reasons
            ],
            "entry_contract_id": entry_contract_id,
        }
        return MprojDifferentialCase(
            contract_id=self.contract_id,
            target=target,
            initial_state=initial_state,
            source_end_guest_pc=source_end_guest_pc,
            deterministic_seed=deterministic_seed,
            expected_exit_reasons=expected_exit_reasons,
            entry_contract_id=entry_contract_id,
            case_id=stable_digest(body),
        )

    @_measured("comparison")
    def compare(
        self,
        *,
        case: MprojDifferentialCase,
        source: MprojDifferentialObservation,
        cache: MprojDifferentialObservation,
        paired_exit_result: "MprojPairedExitResult | None" = None,
    ) -> MprojDifferentialResult:
        self.validate_case_binding(case)
        self.validate_observation(
            case, source, architecture=MprojDifferentialArchitecture.ARM32_SOURCE
        )
        self.validate_observation(
            case, cache, architecture=MprojDifferentialArchitecture.AARCH64_CACHE
        )
        mismatches: list[MprojDifferentialMismatch] = []
        tokenized = source.paired_exit_token_id is not None or (
            cache.paired_exit_token_id is not None
        )
        if tokenized:
            if paired_exit_result is None:
                raise MprojDispatchError(
                    "MPROJ_DIFF_EXIT: paired token comparison result is required"
                )
            if (
                source.paired_exit_automaton_id
                != cache.paired_exit_automaton_id
                or paired_exit_result.automaton_id
                != source.paired_exit_automaton_id
                or paired_exit_result.source_token_id
                != source.paired_exit_token_id
                or paired_exit_result.cache_token_id != cache.paired_exit_token_id
            ):
                raise MprojDispatchError(
                    "MPROJ_DIFF_EXIT: paired token evidence is stale"
                )
            for mismatch in paired_exit_result.mismatches:
                _append_mismatch(
                    mismatches,
                    str(mismatch["code"]),
                    str(mismatch["path"]),
                    mismatch.get("source_value"),
                    mismatch.get("cache_value"),
                )
        elif paired_exit_result is not None:
            raise MprojDispatchError(
                "MPROJ_DIFF_EXIT: token comparison lacks tokenized observations"
            )
        _difference(
            mismatches,
            "MPROJ_DIFF_EXECUTION",
            "executed",
            source.executed,
            cache.executed,
        )
        if not source.executed or not cache.executed:
            _append_mismatch(
                mismatches,
                "MPROJ_DIFF_EXECUTION_INCOMPLETE",
                "executed",
                source.executed,
                cache.executed,
            )
        _difference(
            mismatches,
            "MPROJ_DIFF_EXIT_REASON",
            "exit.reason",
            source.exit_reason.value,
            cache.exit_reason.value,
        )
        _difference(
            mismatches,
            "MPROJ_DIFF_NEXT_KEY",
            "exit.next_key",
            source.next_key.as_record() if source.next_key else None,
            cache.next_key.as_record() if cache.next_key else None,
        )
        _difference(
            mismatches,
            "MPROJ_DIFF_BOUNDARY_PROJECTION",
            "exit.boundary_projection_id",
            source.boundary_projection_id,
            cache.boundary_projection_id,
        )
        _difference(
            mismatches,
            "MPROJ_DIFF_FAULT",
            "exit.fault",
            source.fault,
            cache.fault,
        )
        _compare_boundary_states(mismatches, source.exit_state, cache.exit_state)
        identity = {
            "schema_version": MPROJ_DIFFERENTIAL_SCHEMA_VERSION,
            "contract_id": self.contract_id,
            "case_id": case.case_id,
            "source_observation_id": source.observation_id,
            "cache_observation_id": cache.observation_id,
            "mismatches": [item.as_record() for item in mismatches],
            "paired_exit_result_id": (
                paired_exit_result.result_id if paired_exit_result is not None else None
            ),
        }
        return MprojDifferentialResult(
            case_id=case.case_id,
            source_observation_id=source.observation_id,
            cache_observation_id=cache.observation_id,
            mismatches=tuple(mismatches),
            paired_exit_result_id=(
                paired_exit_result.result_id if paired_exit_result is not None else None
            ),
            result_id=stable_digest(identity),
        )

    def manifest(self) -> dict[str, Any]:
        dispatcher = self.state_contract.dispatcher
        body = {
            "schema_version": MPROJ_DIFFERENTIAL_SCHEMA_VERSION,
            "contract_version": MPROJ_DIFFERENTIAL_CONTRACT_VERSION,
            "contract_id": self.contract_id,
            "state_contract_id": self.state_contract.contract_id,
            "dispatcher_contract_id": dispatcher.contract_id,
            "source_sha256": dispatcher.source_sha256,
            "cache_sha256": dispatcher.cache.sha256,
            "runtime_sha256": dispatcher.runtime_sha256,
            "comparison_components": _COMPARISON_COMPONENTS,
            "implementation_status": {
                "case_identity_and_replay_schema": True,
                "exact_boundary_comparator": True,
                "negative_mutation_detection": True,
                "arm_emulator_runner": True,
                "aarch64_emulator_runner": True,
                "generated_state_campaign": True,
                "recorded_trace_campaign": True,
                "path_exploration": True,
            },
        }
        return {**body, "manifest_id": stable_digest(body)}

    def validate_case_binding(self, case: MprojDifferentialCase) -> None:
        """Validate target/case binding independently of observations."""

        if case.contract_id != self.contract_id:
            raise MprojDispatchError("MPROJ_DIFF_CASE: case contract is stale")
        rebuilt = self.make_case(
            target=case.target,
            initial_state=case.initial_state,
            source_end_guest_pc=case.source_end_guest_pc,
            deterministic_seed=case.deterministic_seed,
            expected_exit_reasons=case.expected_exit_reasons,
            entry_contract_id=case.entry_contract_id,
        )
        if rebuilt.case_id != case.case_id:
            raise MprojDispatchError("MPROJ_DIFF_CASE: case identity is invalid")

    def _validate_case(self, case: MprojDifferentialCase) -> None:
        self.validate_case_binding(case)

    def validate_observation(
        self,
        case: MprojDifferentialCase,
        observation: MprojDifferentialObservation,
        *,
        architecture: MprojDifferentialArchitecture,
    ) -> None:
        dispatcher = self.state_contract.dispatcher
        expected_artifact = (
            dispatcher.source_sha256
            if architecture is MprojDifferentialArchitecture.ARM32_SOURCE
            else dispatcher.cache.sha256
        )
        if observation.case_id != case.case_id:
            raise MprojDispatchError("MPROJ_DIFF_EVIDENCE: observation case is stale")
        if observation.architecture is not architecture:
            raise MprojDispatchError(
                "MPROJ_DIFF_EVIDENCE: observation architecture is wrong"
            )
        if observation.artifact_sha256 != expected_artifact:
            raise MprojDispatchError(
                "MPROJ_DIFF_EVIDENCE: observation artifact is stale"
            )
        if observation.deterministic_seed != case.deterministic_seed:
            raise MprojDispatchError("MPROJ_DIFF_EVIDENCE: seed is stale")
        if observation.initial_state_id != case.initial_state.state_id:
            raise MprojDispatchError("MPROJ_DIFF_EVIDENCE: initial state is stale")
        if observation.target_validation_id != case.target.validation_id:
            raise MprojDispatchError("MPROJ_DIFF_EVIDENCE: target is stale")
        if observation.exit_reason not in case.expected_exit_reasons:
            raise MprojDispatchError(
                "MPROJ_DIFF_EVIDENCE: exit reason was not declared by the case"
            )

    def _validate_observation(
        self,
        case: MprojDifferentialCase,
        observation: MprojDifferentialObservation,
        *,
        architecture: MprojDifferentialArchitecture,
    ) -> None:
        self.validate_observation(
            case, observation, architecture=architecture
        )


def observation_from_emulator_run(
    *,
    case: MprojDifferentialCase,
    run: "MprojEmulatorRun",
    source_sha256: str,
    cache_sha256: str,
) -> MprojDifferentialObservation:
    """Bind a concrete Unicorn run to the replayable comparison contract."""

    # Import lazily to avoid a module cycle while keeping the human-readable
    # backend name coupled to the same version that determines run.backend_id.
    from .mproj_emulator import MPROJ_EMULATOR_BACKEND_VERSION

    if run.architecture == MprojDifferentialArchitecture.ARM32_SOURCE.value:
        architecture = MprojDifferentialArchitecture.ARM32_SOURCE
        artifact_sha256 = source_sha256
    elif run.architecture == MprojDifferentialArchitecture.AARCH64_CACHE.value:
        architecture = MprojDifferentialArchitecture.AARCH64_CACHE
        artifact_sha256 = cache_sha256
    else:
        raise MprojDispatchError("MPROJ_DIFF_EVIDENCE: unknown emulator architecture")
    if (
        run.initial_concrete_state_id == ""
        or run.initial_boundary_state_id != case.initial_state.state_id
        or run.target_validation_id != case.target.validation_id
    ):
        raise MprojDispatchError("MPROJ_DIFF_EVIDENCE: concrete run is stale")
    return MprojDifferentialObservation(
        case_id=case.case_id,
        architecture=architecture,
        artifact_sha256=artifact_sha256,
        backend_name=MPROJ_EMULATOR_BACKEND_VERSION,
        backend_sha256=run.backend_id,
        deterministic_seed=case.deterministic_seed,
        initial_state_id=case.initial_state.state_id,
        target_validation_id=case.target.validation_id,
        executed=run.executed,
        exit_reason=run.exit_reason,
        next_key=run.next_key,
        boundary_projection_id=run.boundary_projection.projection_id,
        exit_state=run.final_state.boundary,
        trace_sha256=run.trace_sha256,
        fault=run.fault,
        paired_exit_automaton_id=run.typed_exit.get(
            "paired_exit_automaton_id"
        ),
        paired_exit_token_id=run.typed_exit.get("paired_exit_token_id"),
    )


def minimize_mproj_differential_failure(
    *,
    result: MprojDifferentialResult,
    source: MprojDifferentialObservation,
    cache: MprojDifferentialObservation,
) -> dict[str, Any]:
    """Reduce a failed comparison to exact changed architectural components."""

    if result.passed:
        raise MprojDispatchError("MPROJ_DIFF_MINIMIZE: passing result has no delta")
    if (
        result.source_observation_id != source.observation_id
        or result.cache_observation_id != cache.observation_id
        or result.case_id != source.case_id
        or result.case_id != cache.case_id
    ):
        raise MprojDispatchError(
            "MPROJ_DIFF_MINIMIZE: observations do not reproduce the result"
        )
    source_state = source.exit_state
    cache_state = cache.exit_state
    changed_registers = [
        {
            "register": f"r{index}",
            "source": f"0x{source_value:08x}",
            "cache": f"0x{cache_value:08x}",
        }
        for index, (source_value, cache_value) in enumerate(
            zip(source_state.gpr_r0_r14, cache_state.gpr_r0_r14, strict=True)
        )
        if source_value != cache_value
    ]
    source_memory = {
        (item.start, item.size, item.permissions): item.content_sha256
        for item in source_state.memory
    }
    cache_memory = {
        (item.start, item.size, item.permissions): item.content_sha256
        for item in cache_state.memory
    }
    changed_memory = [
        {
            "start": f"0x{identity[0]:x}",
            "size": identity[1],
            "permissions": identity[2],
            "source_sha256": source_memory.get(identity),
            "cache_sha256": cache_memory.get(identity),
        }
        for identity in sorted(set(source_memory) | set(cache_memory))
        if source_memory.get(identity) != cache_memory.get(identity)
    ]
    body = {
        "schema_version": MPROJ_DIFFERENTIAL_SCHEMA_VERSION,
        "result_id": result.result_id,
        "case_id": result.case_id,
        "source_observation_id": source.observation_id,
        "cache_observation_id": cache.observation_id,
        "changed_registers": changed_registers,
        "changed_memory_regions": changed_memory,
        "changed_components": [item.as_record() for item in result.mismatches],
        "unchanged_registers_removed": 15 - len(changed_registers),
        "unchanged_memory_regions_removed": (
            len(set(source_memory) & set(cache_memory))
            - sum(
                source_memory[identity] != cache_memory[identity]
                for identity in set(source_memory) & set(cache_memory)
            )
        ),
        "replay": {
            "source_observation_id": source.observation_id,
            "cache_observation_id": cache.observation_id,
            "expected_result_id": result.result_id,
        },
    }
    return {**body, "minimization_id": stable_digest(body)}


_COMPARISON_COMPONENTS = [
    "exit_reason_and_next_key",
    "dispatch_key",
    "r0_r14",
    "cpsr",
    "fpscr",
    "vector_register_image_digest",
    "guest_stack",
    "return_address_stack",
    "bounded_guest_memory",
    "thread_tls_callbacks_signals",
    "fault_restart",
]


def _compare_boundary_states(
    mismatches: list[MprojDifferentialMismatch],
    source: MprojBoundaryState,
    cache: MprojBoundaryState,
) -> None:
    shared_mismatches = compare_projected_states(
        mproj_projected_state(source),
        mproj_projected_state(cache),
        declaration=mproj_state_projection_declaration(),
    )
    for mismatch in shared_mismatches:
        component = mismatch.path.removeprefix("state.")
        detail = _MPROJ_COMPONENT_OUTPUT.get(component)
        if mismatch.code != "BOUNDARY_COMPONENT_VALUE" or detail is None:
            raise MprojDispatchError(
                "MPROJ_DIFF_STATE: projected state contract is incomplete"
            )
        code, path = detail
        _append_mismatch(
            mismatches,
            code,
            path,
            _mproj_component_value(component, mismatch.source_value),
            _mproj_component_value(component, mismatch.target_value),
        )


_MPROJ_COMPONENT_OUTPUT = {
    "dispatch_key": ("MPROJ_DIFF_DISPATCH_KEY", "state.key"),
    **{
        f"gpr_r{index}": (
            f"MPROJ_DIFF_GPR_R{index}",
            f"state.gpr_r0_r14[{index}]",
        )
        for index in range(15)
    },
    "cpsr": ("MPROJ_DIFF_CPSR", "state.cpsr"),
    "fpscr": ("MPROJ_DIFF_FPSCR", "state.fpscr"),
    "vector_state": (
        "MPROJ_DIFF_VECTOR_STATE",
        "state.vector_registers_sha256",
    ),
    "guest_stack": ("MPROJ_DIFF_GUEST_STACK", "state.guest_stack"),
    "ras": ("MPROJ_DIFF_RAS", "state.ras"),
    "memory": ("MPROJ_DIFF_MEMORY", "state.memory"),
    "thread": ("MPROJ_DIFF_THREAD", "state.thread"),
    "fault_restart": (
        "MPROJ_DIFF_FAULT_RESTART",
        "state.fault_restart",
    ),
}


def _mproj_component_value(component: str, value: object) -> Any:
    if component == "dispatch_key":
        return value.as_record()  # type: ignore[union-attr]
    if component.startswith("gpr_r") or component in {"cpsr", "fpscr"}:
        return f"0x{int(value):08x}"  # type: ignore[arg-type]
    if component in {"guest_stack", "thread", "fault_restart"}:
        return value.as_record() if value is not None else None  # type: ignore[union-attr]
    if component in {"ras", "memory"}:
        return [item.as_record() for item in value]  # type: ignore[union-attr]
    return value


def _difference(
    mismatches: list[MprojDifferentialMismatch],
    code: str,
    path: str,
    source_value: Any,
    cache_value: Any,
) -> None:
    if source_value != cache_value:
        _append_mismatch(mismatches, code, path, source_value, cache_value)


def _append_mismatch(
    mismatches: list[MprojDifferentialMismatch],
    code: str,
    path: str,
    source_value: Any,
    cache_value: Any,
) -> None:
    item = MprojDifferentialMismatch(code, path, source_value, cache_value)
    if item not in mismatches:
        mismatches.append(item)


def boundary_state_from_record(record: dict[str, Any]) -> MprojBoundaryState:
    """Parse a strict boundary-state record emitted by an external runner."""

    try:
        key = _key_from_record(record["key"])
        stack_value = record["guest_stack"]
        thread_value = record["thread"]
        fault_value = record.get("fault_restart")
        return MprojBoundaryState(
            key=key,
            gpr_r0_r14=tuple(_integer(value) for value in record["gpr_r0_r14"]),
            cpsr=_integer(record["cpsr"]),
            fpscr=_integer(record["fpscr"]),
            vector_registers_sha256=str(record["vector_registers_sha256"]),
            guest_stack=MprojGuestStack(
                _integer(stack_value["pointer"]),
                _integer(stack_value["lower_bound"]),
                _integer(stack_value["upper_bound"]),
            ),
            ras=tuple(
                MprojRasEntry(
                    guest_pc=_key_from_record(value["key"]).guest_pc,
                    isa_state=_key_from_record(value["key"]).isa_state,
                    bindings_index=_key_from_record(value["key"]).bindings_index,
                    target_code_offset=_integer(value["target_code_offset"]),
                    target_code_sha256=str(value["target_code_sha256"]),
                    target_validation_id=str(value["target_validation_id"]),
                )
                for value in record["ras"]
            ),
            memory=tuple(
                MprojMemoryRegionState(
                    start=_integer(value["start"]),
                    size=_integer(value["size"]),
                    permissions=str(value["permissions"]),
                    content_sha256=str(value["content_sha256"]),
                )
                for value in record["memory"]
            ),
            thread=MprojThreadState(
                thread_token=str(thread_value["thread_token"]),
                generation=_integer(thread_value["generation"]),
                guest_tls=_integer(thread_value["guest_tls"]),
                signal_mask=_integer(thread_value["signal_mask"]),
                pending_signals=tuple(
                    _integer(value) for value in thread_value["pending_signals"]
                ),
                callback_depth=_integer(thread_value["callback_depth"]),
            ),
            fault_restart=(
                MprojFaultRestartState(
                    guest_pc=_integer(fault_value["guest_pc"]),
                    cache_instruction_offset=_integer(
                        fault_value["cache_instruction_offset"]
                    ),
                    adjust_register=(
                        _integer(fault_value["adjust_register"])
                        if fault_value["adjust_register"] is not None
                        else None
                    ),
                    adjust_offset=_integer(fault_value["adjust_offset"], signed=True),
                    restart_sequence_length=_integer(
                        fault_value["restart_sequence_length"]
                    ),
                    metadata_sha256=str(fault_value["metadata_sha256"]),
                )
                if fault_value is not None
                else None
            ),
        )
    except (KeyError, TypeError, ValueError) as error:
        raise MprojDispatchError(
            "MPROJ_DIFF_STATE: invalid serialized boundary state"
        ) from error


def _key_from_record(record: dict[str, Any]) -> MprojDispatchKey:
    key = MprojDispatchKey.create(
        guest_pc=_integer(record["guest_pc"]),
        isa_state=str(record["isa_state"]),
        bindings_index=_integer(record["bindings_index"]),
    )
    if "guest_id" in record and _integer(record["guest_id"]) != key.guest_id:
        raise MprojDispatchError("MPROJ_DIFF_KEY: serialized guest ID disagrees")
    return key


def _integer(value: Any, *, signed: bool = False) -> int:
    if isinstance(value, bool):
        raise ValueError("boolean is not an integer")
    if isinstance(value, int):
        result = value
    elif isinstance(value, str):
        result = int(value, 0)
    else:
        raise TypeError("value is not an integer")
    if not signed and result < 0:
        raise ValueError("integer is negative")
    return result


def _sha256(name: str, value: str) -> None:
    if len(value) != 64:
        raise MprojDispatchError(f"MPROJ_DIFF_IDENTITY: invalid {name} SHA-256")
    try:
        int(value, 16)
    except ValueError as error:
        raise MprojDispatchError(
            f"MPROJ_DIFF_IDENTITY: invalid {name} SHA-256"
        ) from error

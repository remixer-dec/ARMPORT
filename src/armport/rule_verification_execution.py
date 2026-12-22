"""Independent Unicorn execution for frozen direct-rule boundaries."""

from __future__ import annotations

import json
from dataclasses import dataclass, replace
from collections.abc import Callable, Iterable
from typing import Any, Literal

from unicorn import (
    UC_ARCH_ARM,
    UC_ARCH_ARM64,
    UC_HOOK_CODE,
    UC_HOOK_MEM_READ,
    UC_HOOK_MEM_READ_PROT,
    UC_HOOK_MEM_READ_UNMAPPED,
    UC_HOOK_MEM_WRITE,
    UC_HOOK_MEM_WRITE_PROT,
    UC_HOOK_MEM_WRITE_UNMAPPED,
    UC_MEM_READ,
    UC_MEM_READ_PROT,
    UC_MEM_READ_UNMAPPED,
    UC_MEM_WRITE,
    UC_MEM_WRITE_PROT,
    UC_MEM_WRITE_UNMAPPED,
    UC_MODE_ARM,
    UC_MODE_LITTLE_ENDIAN,
    UC_MODE_THUMB,
    UC_PROT_EXEC,
    UC_PROT_READ,
    UC_PROT_WRITE,
    Uc,
    UcError,
)
from unicorn import arm64_const, arm_const

from .emulator_resources import ExecutionPageGeometry
from .rule_verification_adapter import (
    DIRECT_RULE_SOURCE_EXECUTOR_VERSION,
    DIRECT_RULE_TARGET_EXECUTOR_VERSION,
    DirectRuleInitialState,
    DirectRuleCaseEvidence,
    DirectRuleMutationEvidence,
    DirectRuleMutationSpecification,
    DirectRuleQualificationEvidence,
    DirectRuleQualificationSpecification,
    RuleVerificationBoundary,
    RuleVerificationBoundaryAdapter,
)
from .verification_boundary import (
    ProjectedState, ProjectedStateComponent, StateComponentClass, VerificationBoundaryError,
)
from .verification_execution import BoundaryObservation, ExecutionRequest, execute_verification_case
from .verification_evidence import promotion_proof_is_complete


_PAGE_SIZE = 0x1000
_SOURCE_CODE_BASE = 0x100000
_TARGET_CODE_BASE = 0x200000
_SOURCE_SENTINEL = 0x300000
_TARGET_SENTINEL = 0x310000


@dataclass(frozen=True, slots=True)
class DirectRuleRawObservation:
    side: Literal["source", "target"]
    executor_identity: str
    entry_address: int
    exit_address: int
    registers: tuple[int, ...]
    nzcv: int
    initial_stack_pointer: int
    final_stack_pointer: int
    stack_bytes: bytes
    callee_saved: tuple[int, ...]
    initial_callee_saved: tuple[int, ...]
    memory: tuple[tuple[str, int, bytes], ...]
    completed_effects: tuple[tuple[str, str, int, int, int], ...]
    fault: tuple[str, str, int, int, str, int] | None
    instruction_count: int


@dataclass(slots=True)
class _ExecutionTrace:
    boundary: RuleVerificationBoundary
    side: Literal["source", "target"]
    current_pc: int | None = None
    pending_effects: list[tuple[str, str, int, int, int]] | None = None
    completed_effects: list[tuple[str, str, int, int, int]] | None = None
    fault: tuple[str, str, int, int, str, int] | None = None

    def __post_init__(self) -> None:
        self.pending_effects = []
        self.completed_effects = []


class DirectRuleExecutors:
    """Create a fresh architecture-specific engine for every execution."""

    def __init__(
        self,
        boundary: RuleVerificationBoundary,
        *,
        page_geometry: ExecutionPageGeometry | None = None,
    ) -> None:
        geometry = page_geometry or ExecutionPageGeometry.from_runtime()
        if geometry.mapping_granule != _PAGE_SIZE or geometry.guest_page_size != _PAGE_SIZE:
            raise VerificationBoundaryError(
                "DIRECT_PAGE_GEOMETRY_UNSUPPORTED",
                "direct Unicorn execution requires 4 KiB mapping and guest pages",
            )
        self.boundary = boundary
        self.page_geometry = geometry

    def execute_source(self, request: ExecutionRequest) -> DirectRuleRawObservation:
        self._validate_request(request)
        return _run_source(self.boundary, request.initial_state)

    def execute_target(self, request: ExecutionRequest) -> DirectRuleRawObservation:
        self._validate_request(request)
        return _run_target(self.boundary, request.initial_state)

    def _validate_request(self, request: ExecutionRequest) -> None:
        if (
            request.source_image != self.boundary.source_image
            or request.source_region != self.boundary.source_region
            or request.target != self.boundary.target
            or request.entry_id != "entry"
            or not isinstance(request.initial_state, DirectRuleInitialState)
            or request.runtime_bindings
            or request.source_executor_identity
            != DIRECT_RULE_SOURCE_EXECUTOR_VERSION
        ):
            raise VerificationBoundaryError(
                "DIRECT_EXECUTION_REQUEST", "execution request is not bound"
            )


class DirectRuleObservationConverter:
    """Validate each raw side and project the shared architectural contract."""

    def __init__(
        self,
        boundary: RuleVerificationBoundary,
        *,
        source_executor_identity: str = DIRECT_RULE_SOURCE_EXECUTOR_VERSION,
        target_executor_identity: str = DIRECT_RULE_TARGET_EXECUTOR_VERSION,
    ) -> None:
        if not source_executor_identity or not target_executor_identity:
            raise VerificationBoundaryError(
                "DIRECT_EXECUTOR_IDENTITY_INVALID",
                "provider executor identities must be nonempty",
            )
        self.boundary = boundary
        self.source_executor_identity = source_executor_identity
        self.target_executor_identity = target_executor_identity

    def convert_observation(
        self,
        raw_observation: object,
        *,
        request: ExecutionRequest,
        side: str,
    ) -> BoundaryObservation:
        if (
            not isinstance(raw_observation, DirectRuleRawObservation)
            or raw_observation.side != side
            or not isinstance(request.initial_state, DirectRuleInitialState)
            or request.source_executor_identity != self.source_executor_identity
            or request.target.executor_identity != self.target_executor_identity
        ):
            raise VerificationBoundaryError(
                "DIRECT_OBSERVATION_INVALID", "raw observation side is invalid"
            )
        expected_executor = (
            self.source_executor_identity
            if side == "source"
            else self.target_executor_identity
        )
        if raw_observation.executor_identity != expected_executor:
            raise VerificationBoundaryError(
                "DIRECT_EXECUTOR_SUBSTITUTION", "raw executor identity is foreign"
            )
        state = request.initial_state
        expected_entry = _SOURCE_CODE_BASE if side == "source" else _TARGET_CODE_BASE
        expected_exit = _SOURCE_SENTINEL if side == "source" else _TARGET_SENTINEL
        fault = raw_observation.fault
        exit_id = "return" if fault is None else f"fault:{fault[0]}"
        if (
            raw_observation.entry_address != expected_entry
            or fault is None
            and raw_observation.exit_address != expected_exit
            or raw_observation.final_stack_pointer != state.stack_pointer
            or raw_observation.stack_bytes != state.stack_bytes
            or side == "source"
            and raw_observation.final_stack_pointer % 8
            or side == "target"
            and raw_observation.final_stack_pointer % 16
        ):
            raise VerificationBoundaryError(
                "DIRECT_RETURN_CONTRACT", "entry, return, or stack contract failed"
            )
        if raw_observation.callee_saved != raw_observation.initial_callee_saved:
            raise VerificationBoundaryError(
                "DIRECT_CALLEE_SAVED_CORRUPTION", "callee-saved state changed"
            )
        memory_effect_names = _validate_memory_observation(
            self.boundary,
            state,
            raw_observation,
            side=side,
        )
        normalized_fault = (
            None
            if fault is None
            else (
                fault[0],
                fault[1],
                fault[2],
                fault[3],
                fault[4],
                raw_observation.completed_effects,
                fault[0],
            )
        )
        memory = tuple(
            (name, address, data) for name, address, data in raw_observation.memory
        )
        values: tuple[object, ...] = (
            *raw_observation.registers,
            raw_observation.nzcv if _flags_observable(self.boundary) else None,
            raw_observation.final_stack_pointer - raw_observation.initial_stack_pointer,
            True,
            memory,
            raw_observation.completed_effects,
            (
                exit_id,
                normalized_fault,
            ),
        )
        projection = ProjectedState(
            tuple(
                ProjectedStateComponent(
                    declaration.name,
                    StateComponentClass.ARCHITECTURAL,
                    value,
                )
                for declaration, value in zip(
                    self.boundary.target.state_projection.components,
                    values,
                    strict=True,
                )
            )
        )
        return BoundaryObservation(
            side=side,  # type: ignore[arg-type]
            executor_identity=raw_observation.executor_identity,
            entry_id="entry",
            exit_id=exit_id,
            projected_state=projection,
            memory_effects=memory_effect_names,
            runtime_effects=(),
        )


DirectRuleMutationRunner = Callable[
    [RuleVerificationBoundary, DirectRuleInitialState, DirectRuleMutationSpecification],
    bool,
]


def execute_direct_rule_evidence_shard(
    *,
    boundary: RuleVerificationBoundary,
    adapter: RuleVerificationBoundaryAdapter,
    specification: DirectRuleQualificationSpecification,
    case_names: Iterable[str],
    mutation_names: Iterable[str],
    mutation_runner: DirectRuleMutationRunner,
) -> DirectRuleQualificationEvidence:
    """Execute one nonoverlapping shard of a predeclared direct specification."""

    specification.validate(boundary)
    requested_cases = tuple(case_names)
    requested_mutations = tuple(mutation_names)
    if (
        len(set(requested_cases)) != len(requested_cases)
        or len(set(requested_mutations)) != len(requested_mutations)
    ):
        raise VerificationBoundaryError(
            "DIRECT_SHARD_DUPLICATE", "shard contains duplicate case or mutation names"
        )
    case_by_name = {item.case_name: item for item in specification.cases}
    mutation_by_name = {
        item.mutation_name: item for item in specification.mutations
    }
    if not set(requested_cases) <= set(case_by_name) or not set(
        requested_mutations
    ) <= set(mutation_by_name):
        raise VerificationBoundaryError(
            "DIRECT_SHARD_FOREIGN", "shard names are outside the specification"
        )
    case_evidence: list[DirectRuleCaseEvidence] = []
    for name in requested_cases:
        case = case_by_name[name]
        request = adapter.execution_request(boundary, case.initial_state)
        executors = DirectRuleExecutors(boundary)
        result = execute_verification_case(
            request,
            source_executor=executors,
            target_executor=executors,
            observation_converter=DirectRuleObservationConverter(boundary),
            observation_validator=_new_observation_validator(),
        )
        case_evidence.append(
            DirectRuleCaseEvidence(
                backend="direct_rule",
                case_name=name,
                initial_state=case.initial_state,
                satisfied_obligations=(
                    case.required_obligations if result.passed else ()
                ),
                passed=result.passed,
                source_observation=_canonical_observation(result.source_observation),
                target_observation=_canonical_observation(result.target_observation),
            )
        )
    mutation_evidence: list[DirectRuleMutationEvidence] = []
    for name in requested_mutations:
        mutation = mutation_by_name[name]
        case = case_by_name[mutation.recipe_name]
        detected = mutation_runner(boundary, case.initial_state, mutation)
        if not isinstance(detected, bool):
            raise VerificationBoundaryError(
                "DIRECT_MUTATION_RESULT", "mutation runner returned a non-boolean"
            )
        mutation_evidence.append(
            DirectRuleMutationEvidence(
                backend="direct_rule",
                mutation_name=name,
                mutation_class=mutation.mutation_class,
                recipe_name=mutation.recipe_name,
                detected=detected,
            )
        )
    return DirectRuleQualificationEvidence(
        backend="direct_rule",
        specification=specification,
        cases=tuple(sorted(case_evidence, key=lambda item: item.case_name)),
        mutations=tuple(
            sorted(mutation_evidence, key=lambda item: item.mutation_name)
        ),
        replay_orders=(),
        claimed_promoted=False,
    )


def merge_direct_rule_evidence(
    *,
    specification: DirectRuleQualificationSpecification,
    shards: Iterable[DirectRuleQualificationEvidence],
    promoted_dependencies: Iterable[str] = (),
) -> DirectRuleQualificationEvidence:
    """Merge disjoint shards without selecting among duplicate results."""

    values = tuple(shards)
    if not values or any(
        item.backend != "direct_rule" or item.specification != specification
        for item in values
    ):
        raise VerificationBoundaryError(
            "DIRECT_MERGE_BINDING", "shards do not share one exact specification"
        )
    cases = tuple(item for shard in values for item in shard.cases)
    mutations = tuple(item for shard in values for item in shard.mutations)
    if (
        len({item.case_name for item in cases}) != len(cases)
        or len({item.mutation_name for item in mutations}) != len(mutations)
    ):
        raise VerificationBoundaryError(
            "DIRECT_MERGE_CONFLICT", "shards overlap on a case or mutation"
        )
    expected_cases = {item.case_name for item in specification.cases}
    expected_mutations = {item.mutation_name for item in specification.mutations}
    if (
        {item.case_name for item in cases} != expected_cases
        or {item.mutation_name for item in mutations} != expected_mutations
    ):
        raise VerificationBoundaryError(
            "DIRECT_MERGE_INCOMPLETE", "merged shards do not cover the specification"
        )
    merged = DirectRuleQualificationEvidence(
        backend="direct_rule",
        specification=specification,
        cases=tuple(sorted(cases, key=lambda item: item.case_name)),
        mutations=tuple(sorted(mutations, key=lambda item: item.mutation_name)),
        replay_orders=(),
        claimed_promoted=False,
    )
    _validate_merged_direct_evidence(
        merged, promoted_dependencies=promoted_dependencies
    )
    return merged


def replay_direct_rule_evidence(
    *,
    boundary: RuleVerificationBoundary,
    adapter: RuleVerificationBoundaryAdapter,
    specification: DirectRuleQualificationSpecification,
    evidence: DirectRuleQualificationEvidence,
    mutation_runner: DirectRuleMutationRunner,
    reverse: bool,
) -> DirectRuleQualificationEvidence:
    """Re-execute every case and mutation in the requested order."""

    case_names = [item.case_name for item in specification.cases]
    mutation_names = [item.mutation_name for item in specification.mutations]
    if reverse:
        case_names.reverse()
        mutation_names.reverse()
    replayed_shard = execute_direct_rule_evidence_shard(
        boundary=boundary,
        adapter=adapter,
        specification=specification,
        case_names=case_names,
        mutation_names=mutation_names,
        mutation_runner=mutation_runner,
    )
    replayed = merge_direct_rule_evidence(
        specification=specification,
        shards=(replayed_shard,),
        promoted_dependencies=specification.dependencies,
    )
    if _direct_rule_execution_bytes(replayed) != _direct_rule_execution_bytes(evidence):
        raise VerificationBoundaryError(
            "DIRECT_REPLAY_MISMATCH", "fresh replay differs from canonical evidence"
        )
    replay_order = "reverse" if reverse else "forward"
    orders = tuple(sorted({*evidence.replay_orders, replay_order}))
    return replace(
        evidence,
        replay_orders=orders,
        claimed_promoted=orders == ("forward", "reverse"),
    )


def validate_direct_rule_evidence(
    *,
    specifications: Iterable[DirectRuleQualificationSpecification],
    evidence: Iterable[DirectRuleQualificationEvidence],
    promoted_dependencies: Iterable[str] = (),
) -> dict[str, DirectRuleQualificationSpecification]:
    """Validate direct promotion against independently supplied specifications."""

    specification_values = tuple(specifications)
    evidence_values = tuple(evidence)
    by_target = {item.target_identity: item for item in specification_values}
    evidence_by_target = {
        item.specification.target_identity: item for item in evidence_values
    }
    if (
        not specification_values
        or len(by_target) != len(specification_values)
        or len(evidence_by_target) != len(evidence_values)
        or not set(evidence_by_target) <= set(by_target)
    ):
        raise VerificationBoundaryError(
            "DIRECT_EVIDENCE_SET", "direct evidence collection is invalid"
        )
    promoted: dict[str, DirectRuleQualificationSpecification] = {}
    external_dependencies = set(promoted_dependencies)
    unknown_dependencies = {
        dependency
        for item in specification_values
        for dependency in item.dependencies
        if dependency not in by_target and dependency not in external_dependencies
    }
    if unknown_dependencies:
        raise VerificationBoundaryError(
            "DIRECT_DEPENDENCY_UNSUPPORTED", "direct dependency is not predeclared"
        )
    pending = set(evidence_by_target)
    processed = set(external_dependencies)
    while pending:
        ready = [
            target_identity
            for target_identity in sorted(pending)
            if set(by_target[target_identity].dependencies) <= processed
        ]
        if not ready:
            raise VerificationBoundaryError(
                "DIRECT_DEPENDENCY_CYCLE", "direct dependency cycle"
            )
        for target_identity in ready:
            item = evidence_by_target[target_identity]
            expected = by_target[target_identity]
            if item.specification != expected:
                raise VerificationBoundaryError(
                    "DIRECT_EVIDENCE_SPECIFICATION",
                    "evidence does not match the independent specification",
                )
            valid = _validate_merged_direct_evidence(
                item,
                promoted_dependencies=external_dependencies | set(promoted),
            )
            if item.claimed_promoted and not valid:
                raise VerificationBoundaryError(
                    "DIRECT_PROMOTION_INCOMPLETE", "claimed direct proof is incomplete"
                )
            if valid:
                promoted[target_identity] = expected
            pending.remove(target_identity)
            processed.add(target_identity)
    return promoted


def _validate_merged_direct_evidence(
    evidence: DirectRuleQualificationEvidence,
    *,
    promoted_dependencies: Iterable[str],
) -> bool:
    specification = evidence.specification
    if evidence.replay_orders != ("forward", "reverse"):
        return False
    cases = {item.case_name: item for item in evidence.cases}
    mutations = {item.mutation_name: item for item in evidence.mutations}
    expected_cases = {item.case_name: item for item in specification.cases}
    expected_mutations = {
        item.mutation_name: item for item in specification.mutations
    }
    if set(cases) != set(expected_cases) or set(mutations) != set(expected_mutations):
        return False
    for name, expected in expected_cases.items():
        actual = cases[name]
        if (
            actual.backend != "direct_rule"
            or actual.initial_state != expected.initial_state
            or actual.satisfied_obligations != expected.required_obligations
            or not actual.passed
            or not _case_observation_pair_is_valid(actual, specification)
        ):
            return False
    for name, expected in expected_mutations.items():
        actual = mutations[name]
        if (
            actual.backend != "direct_rule"
            or actual.mutation_class != expected.mutation_class
            or actual.recipe_name != expected.recipe_name
            or not actual.detected
        ):
            return False
    required_obligations = {
        (case.case_name, obligation)
        for case in specification.cases
        for obligation in case.required_obligations
    }
    satisfied_obligations = {
        (case.case_name, obligation)
        for case in evidence.cases
        for obligation in case.satisfied_obligations
    }
    return promotion_proof_is_complete(
        passing_witnesses=(item.case_name for item in evidence.cases if item.passed),
        satisfied_obligations=satisfied_obligations,
        required_obligations=required_obligations,
        detected_mutation_classes=(
            item.mutation_class for item in evidence.mutations if item.detected
        ),
        required_mutation_classes=(
            item.mutation_class for item in specification.mutations
        ),
        opaque_dependencies=(),
        dependencies=specification.dependencies,
        promoted_dependencies=promoted_dependencies,
    )


def _case_observation_pair_is_valid(
    evidence: DirectRuleCaseEvidence,
    specification: DirectRuleQualificationSpecification,
) -> bool:
    try:
        source = json.loads(evidence.source_observation.decode("ascii"))
        target = json.loads(evidence.target_observation.decode("ascii"))
        source_canonical = json.dumps(
            source, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode("ascii")
        target_canonical = json.dumps(
            target, sort_keys=True, separators=(",", ":"), ensure_ascii=True
        ).encode("ascii")
    except (UnicodeDecodeError, json.JSONDecodeError, TypeError, ValueError):
        return False
    if (
        source_canonical != evidence.source_observation
        or target_canonical != evidence.target_observation
        or not isinstance(source, dict)
        or not isinstance(target, dict)
        or source.get("side") != "source"
        or target.get("side") != "target"
        or source.get("executor_identity") != specification.source_executor_identity
        or target.get("executor_identity") != specification.target_executor_identity
    ):
        return False
    comparable_fields = (
        "entry_id", "exit_id", "projected_state", "memory_effects", "runtime_effects"
    )
    return all(source.get(name) == target.get(name) for name in comparable_fields)


def direct_rule_evidence_bytes(evidence: DirectRuleQualificationEvidence) -> bytes:
    return json.dumps(
        _evidence_json_value(evidence),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("ascii")


def _direct_rule_execution_bytes(
    evidence: DirectRuleQualificationEvidence,
) -> bytes:
    return direct_rule_evidence_bytes(
        replace(evidence, replay_orders=(), claimed_promoted=False)
    )


def _new_observation_validator() -> Any:
    from .verification_execution import BoundaryObservationValidator

    return BoundaryObservationValidator()


def _canonical_observation(observation: BoundaryObservation) -> bytes:
    return json.dumps(
        _evidence_json_value(observation),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("ascii")


def _evidence_json_value(value: Any) -> Any:
    if isinstance(value, bytes):
        return {"bytes": value.hex()}
    if hasattr(value, "__dataclass_fields__"):
        return {
            name: _evidence_json_value(getattr(value, name))
            for name in value.__dataclass_fields__
        }
    if isinstance(value, tuple):
        return [_evidence_json_value(item) for item in value]
    if isinstance(value, dict):
        return {
            str(key): _evidence_json_value(item)
            for key, item in sorted(value.items(), key=lambda pair: str(pair[0]))
        }
    if hasattr(value, "value") and isinstance(value.value, str):
        return value.value
    if value is None or isinstance(value, (str, int, bool)):
        return value
    raise VerificationBoundaryError(
        "DIRECT_EVIDENCE_SERIALIZATION", "evidence contains an unsupported value"
    )


def _run_source(
    boundary: RuleVerificationBoundary,
    state: DirectRuleInitialState,
) -> DirectRuleRawObservation:
    source_isa = boundary.source_region.instructions[0].isa_mode
    mode = UC_MODE_LITTLE_ENDIAN | (
        UC_MODE_ARM if source_isa == "arm" else UC_MODE_THUMB
    )
    engine = Uc(UC_ARCH_ARM, mode)
    code = boundary.source_image.regions[0].data
    _map_initialized(engine, _SOURCE_CODE_BASE, code, ("read", "execute"))
    _map_initialized(engine, _SOURCE_SENTINEL, b"\x00" * 4, ("read", "execute"))
    stack_base = _map_stack_and_data(engine, state)
    registers = [getattr(arm_const, f"UC_ARM_REG_R{index}") for index in range(13)]
    for register, value in zip(registers, state.registers, strict=True):
        engine.reg_write(register, value)
    engine.reg_write(arm_const.UC_ARM_REG_SP, state.stack_pointer)
    engine.reg_write(
        arm_const.UC_ARM_REG_LR,
        _SOURCE_SENTINEL | (1 if source_isa != "arm" else 0),
    )
    cpsr = int(engine.reg_read(arm_const.UC_ARM_REG_CPSR))
    engine.reg_write(
        arm_const.UC_ARM_REG_CPSR,
        (cpsr & 0x0FFFFFFF) | (state.nzcv << 28),
    )
    initial_callee = tuple(state.registers[4:12])
    entry, exit_address, count, effects, fault = _execute_to_sentinel(
        engine,
        start=_SOURCE_CODE_BASE | (1 if source_isa != "arm" else 0),
        sentinel=_SOURCE_SENTINEL,
        instruction_limit=state.instruction_limit,
        boundary=boundary,
        side="source",
    )
    final_registers = tuple(
        int(engine.reg_read(register)) & 0xFFFFFFFF for register in registers
    )
    final_sp = int(engine.reg_read(arm_const.UC_ARM_REG_SP))
    return DirectRuleRawObservation(
        side="source",
        executor_identity=DIRECT_RULE_SOURCE_EXECUTOR_VERSION,
        entry_address=entry,
        exit_address=exit_address,
        registers=final_registers,
        nzcv=(int(engine.reg_read(arm_const.UC_ARM_REG_CPSR)) >> 28) & 0xF,
        initial_stack_pointer=state.stack_pointer,
        final_stack_pointer=final_sp,
        stack_bytes=bytes(engine.mem_read(stack_base, len(state.stack_bytes))),
        callee_saved=tuple(final_registers[4:12]),
        initial_callee_saved=initial_callee,
        memory=_capture_memory(engine, state),
        completed_effects=effects,
        fault=fault,
        instruction_count=count,
    )


def _run_target(
    boundary: RuleVerificationBoundary,
    state: DirectRuleInitialState,
) -> DirectRuleRawObservation:
    engine = Uc(UC_ARCH_ARM64, UC_MODE_LITTLE_ENDIAN)
    _map_initialized(
        engine,
        _TARGET_CODE_BASE,
        boundary.target.target_bytes,
        ("read", "execute"),
    )
    _map_initialized(engine, _TARGET_SENTINEL, b"\x00" * 4, ("read", "execute"))
    stack_base = _map_stack_and_data(engine, state)
    for index in range(4):
        engine.reg_write(
            getattr(arm64_const, f"UC_ARM64_REG_W{index}"),
            state.registers[index],
        )
    initial_callee = tuple(
        ((0xA5000000 + index) << 32) | state.registers[index - 15]
        for index in range(19, 27)
    ) + tuple((0xA5000000 + index) << 32 | index for index in range(27, 30))
    for index, value in zip(range(19, 30), initial_callee, strict=True):
        engine.reg_write(getattr(arm64_const, f"UC_ARM64_REG_X{index}"), value)
    r12_index = _target_r12_index(boundary)
    engine.reg_write(
        getattr(arm64_const, f"UC_ARM64_REG_W{r12_index}"),
        state.registers[12],
    )
    engine.reg_write(arm64_const.UC_ARM64_REG_SP, state.stack_pointer)
    engine.reg_write(arm64_const.UC_ARM64_REG_X30, _TARGET_SENTINEL)
    engine.reg_write(arm64_const.UC_ARM64_REG_NZCV, state.nzcv << 28)
    entry, exit_address, count, effects, fault = _execute_to_sentinel(
        engine,
        start=_TARGET_CODE_BASE,
        sentinel=_TARGET_SENTINEL,
        instruction_limit=state.instruction_limit,
        boundary=boundary,
        side="target",
    )
    final_registers = tuple(
        int(engine.reg_read(getattr(arm64_const, f"UC_ARM64_REG_W{index}")))
        & 0xFFFFFFFF
        for index in range(4)
    ) + tuple(
        int(engine.reg_read(getattr(arm64_const, f"UC_ARM64_REG_W{index}")))
        & 0xFFFFFFFF
        for index in range(19, 27)
    ) + (
        int(
            engine.reg_read(
                getattr(arm64_const, f"UC_ARM64_REG_W{r12_index}")
            )
        )
        & 0xFFFFFFFF,
    )
    final_callee = tuple(
        int(engine.reg_read(getattr(arm64_const, f"UC_ARM64_REG_X{index}")))
        for index in range(19, 30)
    )
    final_sp = int(engine.reg_read(arm64_const.UC_ARM64_REG_SP))
    return DirectRuleRawObservation(
        side="target",
        executor_identity=DIRECT_RULE_TARGET_EXECUTOR_VERSION,
        entry_address=entry,
        exit_address=exit_address,
        registers=final_registers,
        nzcv=(int(engine.reg_read(arm64_const.UC_ARM64_REG_NZCV)) >> 28) & 0xF,
        initial_stack_pointer=state.stack_pointer,
        final_stack_pointer=final_sp,
        stack_bytes=bytes(engine.mem_read(stack_base, len(state.stack_bytes))),
        callee_saved=final_callee,
        initial_callee_saved=initial_callee,
        memory=_capture_memory(engine, state),
        completed_effects=effects,
        fault=fault,
        instruction_count=count,
    )


def _execute_to_sentinel(
    engine: Uc,
    *,
    start: int,
    sentinel: int,
    instruction_limit: int,
    boundary: RuleVerificationBoundary,
    side: Literal["source", "target"],
    access_validator: Callable[[str, int, int], str | None] | None = None,
) -> tuple[
    int,
    int,
    int,
    tuple[tuple[str, str, int, int, int], ...],
    tuple[str, str, int, int, str, int] | None,
]:
    observed_entry: int | None = None
    observed_exit: int | None = None
    instruction_count = 0
    limit_reached = False
    trace = _ExecutionTrace(boundary, side)

    def on_code(uc: Uc, address: int, size: int, user_data: object) -> None:
        nonlocal observed_entry, observed_exit, instruction_count, limit_reached
        del size, user_data
        normalized = address & ~1
        if trace.pending_effects:
            trace.completed_effects.extend(trace.pending_effects)
            trace.pending_effects.clear()
        if normalized == sentinel:
            observed_exit = sentinel
            uc.emu_stop()
            return
        if observed_entry is None:
            observed_entry = normalized
        trace.current_pc = normalized
        instruction_count += 1
        if instruction_count > instruction_limit:
            limit_reached = True
            uc.emu_stop()

    def on_memory(
        uc: Uc,
        access: int,
        address: int,
        size: int,
        value: int,
        user_data: object,
    ) -> None:
        del user_data
        direction = "write" if access == UC_MEM_WRITE else "read"
        if access_validator is not None:
            fault_class = access_validator(direction, address, size)
            if fault_class == "__ignore__":
                return
        source_id = _source_id_for_pc(boundary, side, trace.current_pc)
        if access_validator is not None:
            if fault_class is not None:
                trace.fault = (
                    source_id, direction, size, address, fault_class,
                    int(trace.current_pc or 0),
                )
                uc.emu_stop()
                return
        observed_value = (
            value & ((1 << (size * 8)) - 1)
            if direction == "write"
            else int.from_bytes(bytes(uc.mem_read(address, size)), "little")
        )
        trace.pending_effects.append(
            (source_id, direction, size, address, observed_value)
        )

    def on_fault(
        uc: Uc,
        access: int,
        address: int,
        size: int,
        value: int,
        user_data: object,
    ) -> bool:
        del uc, value, user_data
        source_id = _source_id_for_pc(boundary, side, trace.current_pc)
        direction = (
            "read"
            if access in {UC_MEM_READ_UNMAPPED, UC_MEM_READ_PROT}
            else "write"
        )
        physical_class = (
            "unmapped"
            if access in {UC_MEM_READ_UNMAPPED, UC_MEM_WRITE_UNMAPPED}
            else "permission"
        )
        declared_class = (
            access_validator(direction, address, size)
            if access_validator is not None else None
        )
        fault_class = (
            declared_class
            if declared_class not in {None, "__ignore__"}
            else physical_class
        )
        trace.fault = (
            source_id,
            direction,
            size,
            address,
            fault_class,
            int(trace.current_pc or 0),
        )
        return False

    engine.hook_add(UC_HOOK_CODE, on_code)
    engine.hook_add(UC_HOOK_MEM_READ, on_memory)
    engine.hook_add(UC_HOOK_MEM_WRITE, on_memory)
    engine.hook_add(
        UC_HOOK_MEM_READ_UNMAPPED
        | UC_HOOK_MEM_WRITE_UNMAPPED
        | UC_HOOK_MEM_READ_PROT
        | UC_HOOK_MEM_WRITE_PROT,
        on_fault,
    )
    try:
        engine.emu_start(start, 0)
    except UcError as error:
        if trace.fault is None:
            raise VerificationBoundaryError(
                "DIRECT_UNEXPECTED_EXIT", "Unicorn stopped before the return sentinel"
            ) from error
        observed_exit = int(trace.current_pc or 0)
    if limit_reached:
        raise VerificationBoundaryError(
            "DIRECT_INSTRUCTION_LIMIT", "instruction limit was reached"
        )
    if trace.fault is not None and observed_exit is None:
        observed_exit = int(trace.current_pc or 0)
    if observed_entry is None or observed_exit is None:
        raise VerificationBoundaryError(
            "DIRECT_UNEXPECTED_EXIT", "execution did not reach its return sentinel"
        )
    return (
        observed_entry,
        observed_exit,
        instruction_count,
        tuple(trace.completed_effects),
        trace.fault,
    )


def _map_stack_and_data(engine: Uc, state: DirectRuleInitialState) -> int:
    if len(state.stack_bytes) % _PAGE_SIZE:
        raise VerificationBoundaryError(
            "DIRECT_STACK_MAPPING", "stack bytes must cover complete pages"
        )
    stack_base = state.stack_pointer - len(state.stack_bytes)
    if stack_base < 0 or stack_base % _PAGE_SIZE:
        raise VerificationBoundaryError(
            "DIRECT_STACK_MAPPING", "stack range is not page aligned"
        )
    ranges = [
        (_SOURCE_CODE_BASE, _SOURCE_CODE_BASE + _PAGE_SIZE),
        (_TARGET_CODE_BASE, _TARGET_CODE_BASE + _PAGE_SIZE),
        (_SOURCE_SENTINEL, _SOURCE_SENTINEL + _PAGE_SIZE),
        (_TARGET_SENTINEL, _TARGET_SENTINEL + _PAGE_SIZE),
        (stack_base, state.stack_pointer),
        *(
            (item.start, item.start + int(item.memory_size or 0))
            for item in state.memory_regions
        ),
    ]
    ordered = sorted(ranges)
    if any(left[1] > right[0] for left, right in zip(ordered, ordered[1:])):
        raise VerificationBoundaryError(
            "DIRECT_MAPPING_OVERLAP", "code, stack, sentinel, or data maps overlap"
        )
    _map_initialized(
        engine,
        stack_base,
        state.stack_bytes,
        ("read", "write"),
        memory_size=len(state.stack_bytes),
    )
    for item in state.memory_regions:
        if item.start % _PAGE_SIZE or int(item.memory_size or 0) % _PAGE_SIZE:
            raise VerificationBoundaryError(
                "DIRECT_DATA_MAPPING", "data maps must cover complete pages"
            )
        _map_initialized(
            engine,
            item.start,
            item.data,
            item.permissions,
            memory_size=int(item.memory_size or 0),
        )
    return stack_base


def _source_id_for_pc(
    boundary: RuleVerificationBoundary,
    side: Literal["source", "target"],
    pc: int | None,
) -> str:
    if pc is None:
        raise VerificationBoundaryError(
            "DIRECT_MEMORY_OWNER", "memory access occurred before an instruction"
        )
    if side == "source":
        offset = pc - _SOURCE_CODE_BASE
        owners = [
            item.instruction_id
            for item in boundary.source_region.instructions
            if item.byte_range.contains_offset(offset)
        ]
    else:
        offset = pc - _TARGET_CODE_BASE
        memory_ids = {
            item.requirement_id.split(":", 1)[1]
            for item in boundary.target.memory_requirements
            if item.requirement_id.startswith(("memory:", "padding:"))
        }
        owners = [
            source_id
            for mapping in boundary.target.region_mappings
            if mapping.target_range.contains_offset(offset)
            for source_id in mapping.source_instruction_ids
            if source_id in memory_ids
        ]
    if len(owners) != 1:
        raise VerificationBoundaryError(
            "DIRECT_MEMORY_OWNER", "memory access does not have one source owner"
        )
    return owners[0]


def _memory_access_contracts(
    boundary: RuleVerificationBoundary,
) -> dict[str, dict[str, Any]]:
    packet = json.loads(boundary.packet_record.decode("ascii"))
    plan = json.loads(boundary.plan_record.decode("ascii"))
    instructions = {
        int(item["offset"]): item for item in packet.get("instructions", [])
    }
    source_ids = {
        int(item["offset"]): str(item["instruction_id"])
        for item in plan.get("instructions", [])
    }
    result: dict[str, dict[str, Any]] = {}
    for evidence in packet.get("memory_accesses", []):
        offset = int(evidence.get("instruction_offset", -1))
        source_id = source_ids.get(offset)
        instruction = instructions.get(offset)
        base = str(evidence.get("base", "")).lower()
        index = evidence.get("index")
        displacement = evidence.get("offset")
        width = evidence.get("width")
        direction = evidence.get("direction")
        if (
            source_id is None
            or not isinstance(instruction, dict)
            or source_id in result
            or base not in {f"r{index}" for index in range(13)}
            or index is not None
            or not isinstance(displacement, int)
            or not isinstance(width, int)
            or width not in {1, 2, 4}
            or direction not in {"read", "write"}
            or evidence.get("writeback") is not False
        ):
            raise VerificationBoundaryError(
                "DIRECT_MEMORY_CONTRACT", "memory evidence is outside the direct contract"
            )
        result[source_id] = {
            "base_index": int(base[1:]),
            "displacement": displacement,
            "width": width,
            "direction": direction,
            "instruction": instruction,
        }
    if set(result) != {
        item.requirement_id.removeprefix("memory:")
        for item in boundary.target.memory_requirements
    }:
        raise VerificationBoundaryError(
            "DIRECT_MEMORY_CONTRACT", "memory requirements disagree with packet evidence"
        )
    return result


def _region_for_access(
    state: DirectRuleInitialState, address: int, width: int
) -> Any | None:
    matches = [
        item
        for item in state.memory_regions
        if item.start <= address
        and address + width <= item.start + int(item.memory_size or 0)
    ]
    if len(matches) > 1:
        raise VerificationBoundaryError(
            "DIRECT_DATA_MAPPING", "data mappings overlap at an observed access"
        )
    return matches[0] if matches else None


def _initial_read_value(
    state: DirectRuleInitialState, address: int, width: int
) -> int:
    region = _region_for_access(state, address, width)
    if region is None:
        raise VerificationBoundaryError(
            "DIRECT_MEMORY_VALUE", "completed read has no initial data"
        )
    offset = address - region.start
    padded = region.data + b"\x00" * (int(region.memory_size or 0) - len(region.data))
    return int.from_bytes(padded[offset : offset + width], "little")


def _stored_register_value(contract: dict[str, Any], state: DirectRuleInitialState) -> int:
    operands = contract["instruction"].get("operands", [])
    if (
        not operands
        or not isinstance(operands[0], dict)
        or operands[0].get("type") != "register"
        or str(operands[0].get("name", "")).lower()
        not in {f"r{index}" for index in range(13)}
    ):
        raise VerificationBoundaryError(
            "DIRECT_MEMORY_VALUE", "store value register is not canonical"
        )
    register_index = int(str(operands[0]["name"])[1:])
    mask = (1 << (int(contract["width"]) * 8)) - 1
    return state.registers[register_index] & mask


def _validate_memory_observation(
    boundary: RuleVerificationBoundary,
    state: DirectRuleInitialState,
    raw: DirectRuleRawObservation,
    *,
    side: str,
) -> tuple[str, ...]:
    contracts = _memory_access_contracts(boundary)
    if raw.fault is not None and any(
        effect[0] == raw.fault[0] for effect in raw.completed_effects
    ):
        raise VerificationBoundaryError(
            "DIRECT_MEMORY_FAULT", "faulting access was reported as completed"
        )
    effect_names: list[str] = []
    completed_ids: list[str] = []
    for source_id, direction, width, address, value in raw.completed_effects:
        contract = contracts.get(source_id)
        if contract is None:
            raise VerificationBoundaryError(
                "DIRECT_MEMORY_UNDECLARED", "completed data access is undeclared"
            )
        expected_address = (
            state.registers[int(contract["base_index"])]
            + int(contract["displacement"])
        ) & 0xFFFFFFFF
        region = _region_for_access(state, address, width)
        expected_value = (
            _initial_read_value(state, address, width)
            if direction == "read"
            else _stored_register_value(contract, state)
        )
        if (
            direction != contract["direction"]
            or width != contract["width"]
            or address != expected_address
            or address % width
            or address // _PAGE_SIZE != (address + width - 1) // _PAGE_SIZE
            or region is None
            or direction not in region.permissions
            or value != expected_value
        ):
            raise VerificationBoundaryError(
                "DIRECT_MEMORY_EFFECT", "completed data access violates its contract"
            )
        completed_ids.append(source_id)
        effect_names.append(f"memory:{source_id}")

    if raw.fault is None:
        if set(completed_ids) != set(contracts):
            raise VerificationBoundaryError(
                "DIRECT_MEMORY_MISSING", "a declared data access did not complete"
            )
    else:
        source_id, direction, width, address, fault_class, restart_pc = raw.fault
        contract = contracts.get(source_id)
        if contract is None or source_id in completed_ids:
            raise VerificationBoundaryError(
                "DIRECT_MEMORY_FAULT", "fault does not belong to one pending access"
            )
        expected_address = (
            state.registers[int(contract["base_index"])]
            + int(contract["displacement"])
        ) & 0xFFFFFFFF
        region = _region_for_access(state, address, width)
        expected_class = (
            "unmapped"
            if region is None
            else "permission"
            if direction not in region.permissions
            else "none"
        )
        owner = _source_id_for_pc(
            boundary,
            "source" if side == "source" else "target",
            restart_pc,
        )
        if (
            direction != contract["direction"]
            or width != contract["width"]
            or address != expected_address
            or address % width
            or address // _PAGE_SIZE != (address + width - 1) // _PAGE_SIZE
            or fault_class != expected_class
            or owner != source_id
            or raw.exit_address != restart_pc
        ):
            raise VerificationBoundaryError(
                "DIRECT_MEMORY_FAULT", "fault attempt violates its contract"
            )
    return tuple(dict.fromkeys(effect_names))


def _map_initialized(
    engine: Uc,
    address: int,
    data: bytes,
    permissions: tuple[str, ...],
    *,
    memory_size: int | None = None,
) -> None:
    size = memory_size or ((len(data) + _PAGE_SIZE - 1) // _PAGE_SIZE) * _PAGE_SIZE
    if address % _PAGE_SIZE or size <= 0 or size % _PAGE_SIZE:
        raise VerificationBoundaryError(
            "DIRECT_MAPPING_ALIGNMENT", "mapped range is not page aligned"
        )
    engine.mem_map(address, size, UC_PROT_READ | UC_PROT_WRITE)
    engine.mem_write(address, data)
    engine.mem_protect(address, size, _unicorn_permissions(permissions))


def _unicorn_permissions(values: tuple[str, ...]) -> int:
    result = 0
    if "read" in values:
        result |= UC_PROT_READ
    if "write" in values:
        result |= UC_PROT_WRITE
    if "execute" in values:
        result |= UC_PROT_EXEC
    return result


def _capture_memory(
    engine: Uc, state: DirectRuleInitialState
) -> tuple[tuple[str, int, bytes], ...]:
    return tuple(
        (
            item.name,
            item.start,
            bytes(engine.mem_read(item.start, int(item.memory_size or 0))),
        )
        for item in state.memory_regions
    )


def _target_r12_index(boundary: RuleVerificationBoundary) -> int:
    packet = json.loads(boundary.packet_record.decode("ascii"))
    aliases = {
        str(operand.get("name", "")).lower()
        for item in packet.get("instructions", [])
        for operand in item.get("operands", [])
        if isinstance(operand, dict)
        and operand.get("type") == "register"
        and str(operand.get("name", "")).lower() in {"ip", "r12"}
    }
    if aliases == {"ip"}:
        return 16
    if aliases in (set(), {"r12"}):
        return 12
    raise VerificationBoundaryError(
        "DIRECT_R12_ALIAS_CONFLICT", "canonical r12 aliases conflict"
    )


def _flags_observable(boundary: RuleVerificationBoundary) -> bool:
    result = json.loads(boundary.result_record.decode("ascii"))
    rules = result.get("metadata", {}).get("matched_rules", [])
    return not any(
        isinstance(item, dict)
        and str(item.get("rule_id", "")).endswith(".dead_flags")
        for item in rules
    )

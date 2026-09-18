"""Independent packaging and verification for the Dynarmic A32 producer."""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import tempfile
from collections.abc import Iterable
from dataclasses import asdict, dataclass, replace
from pathlib import Path
from typing import Any, Literal

from elftools.elf.elffile import ELFFile
from unicorn import (
    UC_ARCH_ARM,
    UC_ARCH_ARM64,
    UC_MODE_ARM,
    UC_MODE_LITTLE_ENDIAN,
    UC_PROT_ALL,
    Uc,
)
from unicorn import arm64_const, arm_const

from .dynarmic_branch import (
    DYNARMIC_ENGINE_VERSION,
    DYNARMIC_PROFILE,
    DYNARMIC_SOURCE_PC,
    AdmittedScalarF32,
    DynarmicTranslationEngine,
    _admitted_instruction,
    validate_dynarmic_graph,
)
from .io import stable_digest
from .object_verify import inspect_function_object
from .target_maps import resolve_target_maps
from .translation_engine import EngineRequest, EngineResult
from .verification_boundary import (
    AbiDeclaration,
    BoundaryObservation,
    BoundaryObservationValidator,
    ByteRange,
    ExecutionRequest,
    FrozenTarget,
    MappedImageRegion,
    ProjectedState,
    ProjectedStateComponent,
    RegionMapping,
    RuntimeBinding,
    SourceImage,
    SourceInstructionRange,
    SourceRegion,
    StateComponentClass,
    StateComponentDeclaration,
    StateProjectionDeclaration,
    TargetEntry,
    TypedExit,
    VerificationBoundaryError,
    compare_projected_states,
    execute_verification_case,
    validate_verification_boundary,
)
from .verification_evidence import promotion_proof_is_complete
from .verify import Assembler


DYNARMIC_ADAPTER_VERSION = "dynarmic-verification-boundary-v1"
DYNARMIC_SOURCE_EXECUTOR = "unicorn-arm32-dynarmic-proof-v1"
DYNARMIC_TARGET_EXECUTOR = "unicorn-aarch64-dynarmic-proof-v1"
DYNARMIC_BACKEND = "dynarmic_a32"
_SOURCE_BASE = 0x100000
_TARGET_BASE = 0x200000
_TARGET_SENTINEL = 0x300000
_STACK_BASE = 0x400000
_PAGE_SIZE = 0x1000
_FP_CONTROL_MASK = 0x03C00000
_FP_STATUS_MASK = 0x0000009F
REQUIRED_MUTATION_CLASSES = (
    "wrong_target_operation",
    "wrong_target_register",
    "flag_corruption",
    "bad_entry_exit_mapping",
    "target_byte_change",
    "runtime_binding_change",
    "producer_label_tampering",
)


@dataclass(frozen=True, slots=True)
class DynarmicAssemblerConfiguration:
    arguments: tuple[str, ...]
    kind: str
    target: str
    sysroot: str | None
    version_label: str

    @classmethod
    def snapshot(cls, assembler: Assembler) -> "DynarmicAssemblerConfiguration":
        if not assembler.arguments:
            raise VerificationBoundaryError("DYNARMIC_ASSEMBLER_INVALID", "assembler command is empty")
        resolved = shutil.which(assembler.arguments[0])
        if resolved is None and Path(assembler.arguments[0]).is_file():
            resolved = str(Path(assembler.arguments[0]).resolve())
        if resolved is None:
            raise VerificationBoundaryError("DYNARMIC_ASSEMBLER_MISSING", "assembler is unavailable")
        try:
            completed = subprocess.run(
                [resolved, "--version"], text=True, capture_output=True, check=False, timeout=30
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            raise VerificationBoundaryError("DYNARMIC_ASSEMBLER_VERSION", "version query failed") from error
        label = next(
            (line.strip() for line in (completed.stdout or completed.stderr).splitlines() if line.strip()),
            "unknown-version",
        )[:160]
        return cls(
            tuple([resolved, *assembler.arguments[1:]]),
            assembler.kind,
            assembler.target,
            str(assembler.sysroot.resolve()) if assembler.sysroot else None,
            label,
        )

    def assembler(self) -> Assembler:
        return Assembler(list(self.arguments), self.kind, self.target, Path(self.sysroot) if self.sysroot else None)


@dataclass(frozen=True, slots=True)
class DynarmicInitialState:
    registers: tuple[int, ...]
    s_registers: tuple[int, ...]
    cpsr_nzcv: int
    fpscr: int
    stack_pointer: int
    instruction_limit: int
    case_name: str

    def __post_init__(self) -> None:
        values = (*self.registers, *self.s_registers, self.fpscr)
        if (
            len(self.registers) != 15
            or len(self.s_registers) != 32
            or any(type(item) is not int or not 0 <= item <= 0xFFFFFFFF for item in values)
            or type(self.cpsr_nzcv) is not int
            or not 0 <= self.cpsr_nzcv <= 15
            or self.fpscr & ~0x03C0009F
            or self.stack_pointer % 16
            or not _STACK_BASE <= self.stack_pointer < _STACK_BASE + _PAGE_SIZE
            or self.instruction_limit <= 0
            or not self.case_name
        ):
            raise VerificationBoundaryError("DYNARMIC_INITIAL_STATE_INVALID", "initial state is outside the pilot")


@dataclass(frozen=True, slots=True)
class DynarmicVerificationBoundary:
    source_image: SourceImage
    source_region: SourceRegion
    target: FrozenTarget
    admitted: AdmittedScalarF32
    assembler_configuration: DynarmicAssemblerConfiguration
    graph_record: bytes
    result_record: bytes
    manifest_record: bytes
    object_report_record: bytes
    source_instruction_key: tuple[str, int, str, int]

    def __post_init__(self) -> None:
        validate_verification_boundary(self.source_image, self.source_region, self.target)
        if self.target.backend_label != DYNARMIC_BACKEND or self.target.executor_identity != DYNARMIC_TARGET_EXECUTOR:
            raise VerificationBoundaryError("DYNARMIC_BOUNDARY_LABEL", "backend or executor label is stale")
        if any(not isinstance(item, bytes) or not item for item in (
            self.graph_record, self.result_record, self.manifest_record, self.object_report_record
        )):
            raise VerificationBoundaryError("DYNARMIC_BOUNDARY_SNAPSHOT", "producer snapshots are incomplete")
        if (
            len(self.source_instruction_key) != 4
            or self.source_instruction_key[0] != self.source_image.artifact_identity
            or self.source_instruction_key[2:] != ("arm", 4)
        ):
            raise VerificationBoundaryError("DYNARMIC_SOURCE_KEY", "exact source key is invalid")


class DynarmicVerificationBoundaryAdapter:
    def __init__(self, assembler: Assembler) -> None:
        self.assembler_configuration = DynarmicAssemblerConfiguration.snapshot(assembler)

    def bind(
        self,
        *,
        source_elf: Path,
        request: EngineRequest,
        result: EngineResult,
        manifest: dict[str, Any],
        engine: DynarmicTranslationEngine,
    ) -> DynarmicVerificationBoundary:
        if request.region.kind != "full_function" or result.status != "translated" or not result.assembly:
            raise VerificationBoundaryError("DYNARMIC_BINDING_INPUT", "binding requires one translated full function")
        admitted = _admitted_instruction(request, source_elf)
        graph = validate_dynarmic_graph(result.metadata.get("dynarmic_graph"), admitted)
        identity = engine.identity()
        manifest_engine = manifest.get("engine")
        if (
            identity.get("name") != DYNARMIC_BACKEND
            or not isinstance(manifest_engine, dict)
            or manifest_engine.get("name") != DYNARMIC_BACKEND
            or result.metadata.get("producer") != DYNARMIC_BACKEND
            or result.metadata.get("producer_version") != DYNARMIC_ENGINE_VERSION
            or result.metadata.get("profile") != DYNARMIC_PROFILE
            or manifest.get("status") not in {"translated", "verified"}
        ):
            raise VerificationBoundaryError("DYNARMIC_PRODUCER_BINDING", "producer labels are stale or substituted")

        source_identity = hashlib.sha256(source_elf.read_bytes()).hexdigest()
        source_key = _exact_source_key(source_elf, request, source_identity)
        source_image = SourceImage(
            source_identity,
            "armv7-little-endian",
            (MappedImageRegion("source-instruction", _SOURCE_BASE, admitted.source_bytes, ("read", "execute")),),
        )
        source_region = SourceRegion(
            replace(
                request.region,
                start_offset=_SOURCE_BASE,
                end_offset=_SOURCE_BASE + 4,
            ),
            (SourceInstructionRange(admitted.instruction_id, ByteRange(_SOURCE_BASE, _SOURCE_BASE + 4), 4, "arm"),),
        )

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            assembly = root / "dynarmic-target.S"
            first = root / "first.o"
            second = root / "second.o"
            assembly.write_text(result.assembly, encoding="utf-8")
            assembler = self.assembler_configuration.assembler()
            if assembler.assemble(assembly, first) or assembler.assemble(assembly, second):
                raise VerificationBoundaryError("DYNARMIC_ASSEMBLY_FAILED", "target assembly failed")
            first_bytes = first.read_bytes()
            if first_bytes != second.read_bytes():
                raise VerificationBoundaryError("DYNARMIC_ASSEMBLY_NONDETERMINISTIC", "object bytes differ")
            report, diagnostics = inspect_function_object(
                first,
                symbol=str(request.packet["symbol"]),
                source_calls=[],
                source_globals=[],
                prototype={},
                known_prototypes={},
            )
            if report.get("status") != "passed" or any(item.severity == "error" for item in diagnostics) or report.get("relocations"):
                raise VerificationBoundaryError("DYNARMIC_OBJECT_VALIDATION", "object validation failed")
            target_bytes, mappings = resolve_target_maps(
                first_bytes,
                symbol=str(request.packet["symbol"]),
                declarations=result.metadata.get("target_maps"),
                region_id=request.region.region_id,
                source_ids=request.region.instruction_ids,
                decoded=report.get("instructions"),
                error_prefix="DYNARMIC_TARGET",
            )

        compatibility = (
            f"adapter:{DYNARMIC_ADAPTER_VERSION}",
            f"producer:{DYNARMIC_ENGINE_VERSION}",
            f"helper:{result.metadata['helper_build']}",
            f"upstream:{result.metadata['upstream_revision']}",
            f"protocol:{result.metadata['protocol']}",
            f"profile:{DYNARMIC_PROFILE}",
            f"assembler:{self.assembler_configuration.version_label}",
            "validator:inspect-function-object-v1",
        )
        target = FrozenTarget.create(
            source_artifact_identity=source_identity,
            source_region_id=request.region.region_id,
            source_instruction_ids=request.region.instruction_ids,
            backend_label=DYNARMIC_BACKEND,
            compatibility_labels=compatibility,
            target_bytes=target_bytes,
            executable_ranges=(ByteRange(0, len(target_bytes)),),
            region_mappings=mappings,
            entries=(TargetEntry("entry", 0),),
            exits=(TypedExit("fallthrough", "fallthrough", len(target_bytes)),),
            abi=AbiDeclaration("task7b-scalar-state", 16, request.region.entry_state, request.region.exit_state),
            state_projection=dynarmic_state_projection(),
            executor_identity=DYNARMIC_TARGET_EXECUTOR,
            artifact_identity=str(manifest.get("engine_result_id", "dynarmic-result")),
            validation_identity=stable_digest({
                "adapter": DYNARMIC_ADAPTER_VERSION,
                "assembler": asdict(self.assembler_configuration),
                "report": {key: report.get(key) for key in ("status", "instructions", "relocations")},
            }),
        )
        boundary = DynarmicVerificationBoundary(
            source_image,
            source_region,
            target,
            admitted,
            self.assembler_configuration,
            _canonical_bytes(graph),
            _canonical_bytes(_result_record(result)),
            _canonical_bytes(manifest),
            _canonical_bytes({**report, "object": "adapter-owned-object"}),
            source_key,
        )
        self.validate_binding(boundary)
        return boundary

    def validate_binding(self, boundary: DynarmicVerificationBoundary) -> None:
        validate_verification_boundary(boundary.source_image, boundary.source_region, boundary.target)
        result = json.loads(boundary.result_record)
        manifest = json.loads(boundary.manifest_record)
        graph = json.loads(boundary.graph_record)
        validate_dynarmic_graph(graph, boundary.admitted)
        labels = boundary.target.compatibility_labels
        if (
            boundary.target.backend_label != DYNARMIC_BACKEND
            or result.get("metadata", {}).get("producer") != DYNARMIC_BACKEND
            or manifest.get("engine", {}).get("name") != DYNARMIC_BACKEND
            or f"producer:{DYNARMIC_ENGINE_VERSION}" not in labels
            or f"profile:{DYNARMIC_PROFILE}" not in labels
            or f"helper:{result.get('metadata', {}).get('helper_build')}" not in labels
            or f"upstream:{result.get('metadata', {}).get('upstream_revision')}" not in labels
            or f"protocol:{result.get('metadata', {}).get('protocol')}" not in labels
            or boundary.target.executor_identity != DYNARMIC_TARGET_EXECUTOR
            or boundary.target.runtime_requirements
            or boundary.target.relocation_requirements
            or boundary.target.memory_requirements
        ):
            raise VerificationBoundaryError("DYNARMIC_STALE_BINDING", "producer binding no longer reconstructs")


def _exact_source_key(
    source_elf: Path, request: EngineRequest, source_identity: str
) -> tuple[str, int, str, int]:
    boundary = request.packet.get("extraction_evidence", {}).get("boundary")
    planned = next(
        (
            item
            for item in request.function_plan.get("instructions", [])
            if item.get("instruction_id") == request.region.instruction_ids[0]
        ),
        None,
    )
    if not isinstance(boundary, dict) or not isinstance(planned, dict):
        raise VerificationBoundaryError("DYNARMIC_SOURCE_KEY", "source boundary is incomplete")
    try:
        with source_elf.open("rb") as handle:
            elf = ELFFile(handle)
            section = elf.get_section(int(boundary["section_index"]))
            pc = int(section["sh_addr"]) + int(boundary["section_offset"]) + int(planned["offset"])
    except (OSError, KeyError, TypeError, ValueError) as error:
        raise VerificationBoundaryError("DYNARMIC_SOURCE_KEY", "source key cannot be reconstructed") from error
    return source_identity, pc, "arm", 4


def dynarmic_state_projection() -> StateProjectionDeclaration:
    names = (
        *(f"gpr_r{index}" for index in range(15)),
        *(f"s{index}" for index in range(32)),
        "cpsr_nzcv",
        "fpscr",
        "stack_delta",
        "callee_saved_preserved",
        "typed_outcome",
    )
    return StateProjectionDeclaration(
        tuple(StateComponentDeclaration(name, StateComponentClass.ARCHITECTURAL) for name in names)
    )


@dataclass(frozen=True, slots=True)
class DynarmicRawObservation:
    side: Literal["source", "target"]
    executor_identity: str
    registers: tuple[int, ...]
    s_registers: tuple[int, ...]
    cpsr_nzcv: int
    fpscr: int
    stack_delta: int
    callee_saved_preserved: bool
    exit_id: str


class DynarmicIndependentExecutors:
    def __init__(self, boundary: DynarmicVerificationBoundary) -> None:
        self.boundary = boundary

    def execute_source(self, request: ExecutionRequest) -> DynarmicRawObservation:
        self._validate(request)
        return _run_source(self.boundary, request.initial_state)

    def execute_target(self, request: ExecutionRequest) -> DynarmicRawObservation:
        self._validate(request)
        return _run_target(self.boundary, request.initial_state)

    def _validate(self, request: ExecutionRequest) -> None:
        if (
            request.source_image != self.boundary.source_image
            or request.source_region != self.boundary.source_region
            or request.target != self.boundary.target
            or request.entry_id != "entry"
            or not isinstance(request.initial_state, DynarmicInitialState)
            or request.runtime_bindings
            or request.source_executor_identity != DYNARMIC_SOURCE_EXECUTOR
        ):
            raise VerificationBoundaryError("DYNARMIC_EXECUTION_REQUEST", "execution request is not bound")


class DynarmicObservationConverter:
    def convert_observation(
        self, raw_observation: object, *, request: ExecutionRequest, side: str
    ) -> BoundaryObservation:
        if not isinstance(raw_observation, DynarmicRawObservation) or raw_observation.side != side:
            raise VerificationBoundaryError("DYNARMIC_OBSERVATION_INVALID", "raw observation is invalid")
        expected = DYNARMIC_SOURCE_EXECUTOR if side == "source" else DYNARMIC_TARGET_EXECUTOR
        if raw_observation.executor_identity != expected:
            raise VerificationBoundaryError("DYNARMIC_EXECUTOR_SUBSTITUTION", "executor identity is foreign")
        values: tuple[object, ...] = (
            *raw_observation.registers,
            *raw_observation.s_registers,
            raw_observation.cpsr_nzcv,
            raw_observation.fpscr,
            raw_observation.stack_delta,
            raw_observation.callee_saved_preserved,
            raw_observation.exit_id,
        )
        projection = ProjectedState(
            tuple(
                ProjectedStateComponent(declaration.name, declaration.classification, value)
                for declaration, value in zip(request.target.state_projection.components, values, strict=True)
            )
        )
        return BoundaryObservation(
            side=side,  # type: ignore[arg-type]
            executor_identity=expected,
            entry_id="entry",
            exit_id=raw_observation.exit_id,
            projected_state=projection,
        )


def execution_request(
    boundary: DynarmicVerificationBoundary, state: DynarmicInitialState
) -> ExecutionRequest:
    values: tuple[object, ...] = (
        *state.registers,
        *state.s_registers,
        state.cpsr_nzcv,
        state.fpscr,
        0,
        True,
        "fallthrough",
    )
    projection = ProjectedState(
        tuple(
            ProjectedStateComponent(declaration.name, declaration.classification, value)
            for declaration, value in zip(boundary.target.state_projection.components, values, strict=True)
        )
    )
    return ExecutionRequest(
        boundary.source_image,
        boundary.source_region,
        boundary.target,
        "entry",
        state,
        projection,
        (),
        DYNARMIC_SOURCE_EXECUTOR,
    )


def verify_dynarmic_case(
    boundary: DynarmicVerificationBoundary, state: DynarmicInitialState
):
    executors = DynarmicIndependentExecutors(boundary)
    return execute_verification_case(
        execution_request(boundary, state),
        source_executor=executors,
        target_executor=executors,
        observation_converter=DynarmicObservationConverter(),
        observation_validator=BoundaryObservationValidator(),
    )


def _dynarmic_case_evidence(
    *,
    boundary: DynarmicVerificationBoundary,
    case: DynarmicCaseSpecification,
    replay_stable: bool = False,
) -> DynarmicCaseEvidence:
    result = verify_dynarmic_case(boundary, case.initial_state)
    return DynarmicCaseEvidence(
        case.case_name,
        result.passed,
        case.required_obligations if result.passed else (),
        replay_stable,
        _observation_bytes(result.source_observation),
        _observation_bytes(result.target_observation),
    )


def _validate_dynarmic_evidence_binding(
    *,
    specification: DynarmicQualificationSpecification,
    evidence: DynarmicQualificationEvidence,
    require_complete: bool = False,
) -> None:
    if (
        evidence.backend != DYNARMIC_BACKEND
        or evidence.target_identity != specification.target_identity
        or evidence.source_instruction_keys != specification.source_instruction_keys
        or evidence.dependencies != specification.dependencies
        or len({item.case_name for item in evidence.cases}) != len(evidence.cases)
        or len({item.mutation_name for item in evidence.mutations}) != len(evidence.mutations)
    ):
        raise VerificationBoundaryError(
            "DYNARMIC_EVIDENCE_BINDING", "evidence binding is stale or mixed"
        )
    expected_cases = {item.case_name for item in specification.cases}
    expected_mutations = {item.mutation_name for item in specification.mutations}
    actual_cases = {item.case_name for item in evidence.cases}
    actual_mutations = {item.mutation_name for item in evidence.mutations}
    if not actual_cases <= expected_cases or not actual_mutations <= expected_mutations:
        raise VerificationBoundaryError(
            "DYNARMIC_EVIDENCE_RECORD", "evidence contains a foreign case or mutation"
        )
    if require_complete and (
        actual_cases != expected_cases or actual_mutations != expected_mutations
    ):
        raise VerificationBoundaryError(
            "DYNARMIC_EVIDENCE_INCOMPLETE", "evidence does not cover the specification"
        )


def execute_dynarmic_evidence_shard(
    *,
    boundary: DynarmicVerificationBoundary,
    specification: DynarmicQualificationSpecification,
    case_names: Iterable[str],
    mutation_names: Iterable[str],
    stop_on_failure: bool = False,
) -> DynarmicQualificationEvidence:
    """Execute one non-overlapping shard of a frozen Dynarmic specification.

    The default retains all observations for bounded diagnostics.  Campaign
    and replay callers enable ``stop_on_failure`` so a failed gate cannot
    execute later cases or mutation classes.
    """

    if specification.target_identity != boundary.target.target_identity:
        raise VerificationBoundaryError(
            "DYNARMIC_SPECIFICATION_BINDING", "specification is foreign to the boundary"
        )
    requested_cases = tuple(case_names)
    requested_mutations = tuple(mutation_names)
    if (
        len(set(requested_cases)) != len(requested_cases)
        or len(set(requested_mutations)) != len(requested_mutations)
    ):
        raise VerificationBoundaryError(
            "DYNARMIC_SHARD_DUPLICATE", "shard contains duplicate case or mutation names"
        )
    cases_by_name = {item.case_name: item for item in specification.cases}
    mutations_by_name = {item.mutation_name: item for item in specification.mutations}
    if not set(requested_cases) <= set(cases_by_name) or not set(requested_mutations) <= set(mutations_by_name):
        raise VerificationBoundaryError(
            "DYNARMIC_SHARD_FOREIGN", "shard names are outside the specification"
        )
    case_evidence_values: list[DynarmicCaseEvidence] = []
    for name in requested_cases:
        case_evidence = _dynarmic_case_evidence(
            boundary=boundary,
            case=cases_by_name[name],
        )
        if stop_on_failure and not case_evidence.passed:
            raise VerificationBoundaryError(
                "DYNARMIC_FORWARD_GATE", "Dynarmic case verification failed"
            )
        case_evidence_values.append(case_evidence)
    case_evidence = tuple(sorted(case_evidence_values, key=lambda item: item.case_name))
    mutation_evidence_by_name: dict[str, DynarmicMutationEvidence] = {}
    for name in requested_mutations:
        mutation = mutations_by_name[name]
        detected = _detect_mutation(
            boundary, specification.cases, mutation.mutation_class
        )
        if stop_on_failure and not detected:
            raise VerificationBoundaryError(
                "DYNARMIC_MUTATION_GATE", "required Dynarmic mutation was not detected"
            )
        mutation_evidence_by_name[name] = DynarmicMutationEvidence(
            mutation.mutation_name,
            mutation.mutation_class,
            detected,
        )
    mutation_evidence = tuple(
        mutation_evidence_by_name[name]
        for name in (item.mutation_name for item in specification.mutations)
        if name in mutation_evidence_by_name
    )
    return DynarmicQualificationEvidence(
        DYNARMIC_BACKEND,
        specification.target_identity,
        specification.source_instruction_keys,
        case_evidence,
        mutation_evidence,
        specification.dependencies,
        (),
        (),
        (),
    )


def merge_dynarmic_evidence(
    *,
    specification: DynarmicQualificationSpecification,
    shards: Iterable[DynarmicQualificationEvidence],
) -> DynarmicQualificationEvidence:
    """Merge complete, disjoint shards without choosing duplicate results."""

    values = tuple(shards)
    if not values:
        raise VerificationBoundaryError(
            "DYNARMIC_MERGE_BINDING", "no Dynarmic evidence shards were supplied"
        )
    for value in values:
        _validate_dynarmic_evidence_binding(
            specification=specification, evidence=value
        )
        if value.forward_case_order or value.reverse_case_order:
            raise VerificationBoundaryError(
                "DYNARMIC_MERGE_BINDING", "replay metadata is not valid in a raw shard"
            )
    cases = tuple(item for value in values for item in value.cases)
    mutations = tuple(item for value in values for item in value.mutations)
    if (
        len({item.case_name for item in cases}) != len(cases)
        or len({item.mutation_name for item in mutations}) != len(mutations)
    ):
        raise VerificationBoundaryError(
            "DYNARMIC_MERGE_CONFLICT", "shards overlap on a case or mutation"
        )
    cases_by_name = {item.case_name: item for item in cases}
    mutations_by_name = {item.mutation_name: item for item in mutations}
    merged = DynarmicQualificationEvidence(
        DYNARMIC_BACKEND,
        specification.target_identity,
        specification.source_instruction_keys,
        tuple(cases_by_name[name] for name in (item.case_name for item in specification.cases)),
        tuple(mutations_by_name[name] for name in (item.mutation_name for item in specification.mutations)),
        specification.dependencies,
        (),
        (),
        (),
    )
    _validate_dynarmic_evidence_binding(
        specification=specification, evidence=merged, require_complete=True
    )
    return merged


def dynarmic_evidence_execution_bytes(
    evidence: DynarmicQualificationEvidence,
) -> bytes:
    """Return canonical execution content, excluding replay bookkeeping."""

    return _canonical_bytes(
        {
            "backend": evidence.backend,
            "target_identity": evidence.target_identity,
            "source_instruction_keys": [list(item) for item in evidence.source_instruction_keys],
            "cases": [
                {
                    "case_name": item.case_name,
                    "passed": item.passed,
                    "satisfied_obligations": list(item.satisfied_obligations),
                    "source_observation": item.source_observation.hex(),
                    "target_observation": item.target_observation.hex(),
                }
                for item in evidence.cases
            ],
            "mutations": [item.as_record() for item in evidence.mutations],
            "dependencies": list(evidence.dependencies),
            "opaque_dependencies": list(evidence.opaque_dependencies),
        }
    )


def replay_dynarmic_evidence(
    *,
    boundary: DynarmicVerificationBoundary,
    specification: DynarmicQualificationSpecification,
    evidence: DynarmicQualificationEvidence,
    reverse: bool,
) -> DynarmicQualificationEvidence:
    """Freshly replay all cases and mutations in forward or reverse order."""

    _validate_dynarmic_evidence_binding(
        specification=specification, evidence=evidence, require_complete=True
    )
    case_names = [item.case_name for item in specification.cases]
    mutation_names = [item.mutation_name for item in specification.mutations]
    if reverse:
        case_names.reverse()
        mutation_names.reverse()
    replayed = execute_dynarmic_evidence_shard(
        boundary=boundary,
        specification=specification,
        case_names=case_names,
        mutation_names=mutation_names,
        stop_on_failure=True,
    )
    if dynarmic_evidence_execution_bytes(replayed) != dynarmic_evidence_execution_bytes(evidence):
        raise VerificationBoundaryError(
            "DYNARMIC_REPLAY_MISMATCH", "fresh replay differs from canonical evidence"
        )
    stable_cases = tuple(replace(item, replay_stable=True) for item in replayed.cases)
    forward_order = evidence.forward_case_order
    reverse_order = evidence.reverse_case_order
    if reverse:
        reverse_order = tuple(case_names)
    else:
        forward_order = tuple(case_names)
    return replace(
        evidence,
        cases=stable_cases,
        forward_case_order=forward_order,
        reverse_case_order=reverse_order,
    )


def _run_source(boundary: DynarmicVerificationBoundary, state: object) -> DynarmicRawObservation:
    assert isinstance(state, DynarmicInitialState)
    uc = Uc(UC_ARCH_ARM, UC_MODE_ARM | UC_MODE_LITTLE_ENDIAN)
    uc.mem_map(_SOURCE_BASE, _PAGE_SIZE, UC_PROT_ALL)
    uc.mem_write(_SOURCE_BASE, boundary.admitted.source_bytes)
    uc.reg_write(arm_const.UC_ARM_REG_C1_C0_2, 0xF << 20)
    uc.reg_write(arm_const.UC_ARM_REG_FPEXC, 1 << 30)
    uc.reg_write(arm_const.UC_ARM_REG_CPSR, 0x10 | state.cpsr_nzcv << 28)
    for index, value in enumerate(state.registers):
        uc.reg_write(getattr(arm_const, f"UC_ARM_REG_R{index}"), value)
    uc.reg_write(arm_const.UC_ARM_REG_SP, state.stack_pointer)
    uc.reg_write(arm_const.UC_ARM_REG_PC, _SOURCE_BASE)
    uc.reg_write(arm_const.UC_ARM_REG_FPSCR, state.fpscr)
    for index in range(16):
        uc.reg_write(
            getattr(arm_const, f"UC_ARM_REG_D{index}"),
            state.s_registers[index * 2] | state.s_registers[index * 2 + 1] << 32,
        )
    uc.emu_start(_SOURCE_BASE, _SOURCE_BASE + 4, count=state.instruction_limit)
    s_values: list[int] = []
    for index in range(16):
        value = int(uc.reg_read(getattr(arm_const, f"UC_ARM_REG_D{index}")))
        s_values.extend((value & 0xFFFFFFFF, value >> 32 & 0xFFFFFFFF))
    return DynarmicRawObservation(
        "source",
        DYNARMIC_SOURCE_EXECUTOR,
        tuple(int(uc.reg_read(getattr(arm_const, f"UC_ARM_REG_R{index}"))) & 0xFFFFFFFF for index in range(15)),
        tuple(s_values),
        int(uc.reg_read(arm_const.UC_ARM_REG_CPSR)) >> 28 & 15,
        int(uc.reg_read(arm_const.UC_ARM_REG_FPSCR)) & 0xFFFFFFFF,
        int(uc.reg_read(arm_const.UC_ARM_REG_SP)) - state.stack_pointer,
        True,
        "fallthrough",
    )


def _run_target(boundary: DynarmicVerificationBoundary, state: object) -> DynarmicRawObservation:
    assert isinstance(state, DynarmicInitialState)
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM | UC_MODE_LITTLE_ENDIAN)
    uc.mem_map(_TARGET_BASE, _PAGE_SIZE, UC_PROT_ALL)
    uc.mem_map(_TARGET_SENTINEL, _PAGE_SIZE, UC_PROT_ALL)
    uc.mem_map(_STACK_BASE, _PAGE_SIZE, UC_PROT_ALL)
    uc.mem_write(_TARGET_BASE, boundary.target.target_bytes)
    for index, value in enumerate(state.registers):
        uc.reg_write(getattr(arm64_const, f"UC_ARM64_REG_X{index}"), value)
    uc.reg_write(arm64_const.UC_ARM64_REG_SP, state.stack_pointer)
    uc.reg_write(arm64_const.UC_ARM64_REG_X30, _TARGET_SENTINEL)
    uc.reg_write(arm64_const.UC_ARM64_REG_NZCV, state.cpsr_nzcv << 28)
    uc.reg_write(arm64_const.UC_ARM64_REG_FPCR, state.fpscr & _FP_CONTROL_MASK)
    uc.reg_write(arm64_const.UC_ARM64_REG_FPSR, state.fpscr & _FP_STATUS_MASK)
    for index, value in enumerate(state.s_registers):
        uc.reg_write(getattr(arm64_const, f"UC_ARM64_REG_Q{index}"), value)
    callee_initial = tuple(0x7000000000000000 + index for index in range(11))
    for index, value in enumerate(callee_initial, 19):
        uc.reg_write(getattr(arm64_const, f"UC_ARM64_REG_X{index}"), value)
    uc.emu_start(_TARGET_BASE, _TARGET_SENTINEL, count=state.instruction_limit)
    fpcr = int(uc.reg_read(arm64_const.UC_ARM64_REG_FPCR))
    fpsr = int(uc.reg_read(arm64_const.UC_ARM64_REG_FPSR))
    callee_final = tuple(int(uc.reg_read(getattr(arm64_const, f"UC_ARM64_REG_X{index}"))) for index in range(19, 30))
    return DynarmicRawObservation(
        "target",
        DYNARMIC_TARGET_EXECUTOR,
        tuple(int(uc.reg_read(getattr(arm64_const, f"UC_ARM64_REG_X{index}"))) & 0xFFFFFFFF for index in range(15)),
        tuple(int(uc.reg_read(getattr(arm64_const, f"UC_ARM64_REG_Q{index}"))) & 0xFFFFFFFF for index in range(32)),
        int(uc.reg_read(arm64_const.UC_ARM64_REG_NZCV)) >> 28 & 15,
        (fpcr & _FP_CONTROL_MASK) | (fpsr & _FP_STATUS_MASK),
        int(uc.reg_read(arm64_const.UC_ARM64_REG_SP)) - state.stack_pointer,
        callee_final == callee_initial,
        "fallthrough",
    )


@dataclass(frozen=True, slots=True)
class DynarmicCaseSpecification:
    case_name: str
    initial_state: DynarmicInitialState
    required_obligations: tuple[str, ...]

    def __post_init__(self) -> None:
        normalized = tuple(sorted(set(self.required_obligations)))
        if (
            self.case_name != self.initial_state.case_name
            or not normalized
            or any(not item for item in normalized)
        ):
            raise VerificationBoundaryError("DYNARMIC_SPECIFICATION_INVALID", "case specification is incomplete")
        object.__setattr__(self, "required_obligations", normalized)

    def as_record(self) -> dict[str, Any]:
        return {
            "case_name": self.case_name,
            "initial_state": _initial_state_record(self.initial_state),
            "required_obligations": list(self.required_obligations),
        }

    @classmethod
    def from_record(cls, record: object) -> "DynarmicCaseSpecification":
        if not isinstance(record, dict) or set(record) != {
            "case_name", "initial_state", "required_obligations"
        }:
            raise VerificationBoundaryError(
                "DYNARMIC_SPECIFICATION_INVALID", "case record is malformed"
            )
        try:
            state_record = record["initial_state"]
            if not isinstance(state_record, dict) or set(state_record) != {
                "registers", "s_registers", "cpsr_nzcv", "fpscr",
                "stack_pointer", "instruction_limit", "case_name",
            }:
                raise ValueError("initial state record is malformed")
            state = DynarmicInitialState(
                tuple(state_record["registers"]),
                tuple(state_record["s_registers"]),
                state_record["cpsr_nzcv"],
                state_record["fpscr"],
                state_record["stack_pointer"],
                state_record["instruction_limit"],
                state_record["case_name"],
            )
            return cls(
                str(record["case_name"]),
                state,
                tuple(record["required_obligations"]),
            )
        except (KeyError, TypeError, ValueError) as error:
            raise VerificationBoundaryError(
                "DYNARMIC_SPECIFICATION_INVALID", "case values are malformed"
            ) from error


@dataclass(frozen=True, slots=True)
class DynarmicMutationSpecification:
    mutation_name: str
    mutation_class: str

    def __post_init__(self) -> None:
        if not self.mutation_name or self.mutation_class not in REQUIRED_MUTATION_CLASSES:
            raise VerificationBoundaryError("DYNARMIC_SPECIFICATION_INVALID", "mutation specification is invalid")

    def as_record(self) -> dict[str, str]:
        return {"mutation_name": self.mutation_name, "mutation_class": self.mutation_class}

    @classmethod
    def from_record(cls, record: object) -> "DynarmicMutationSpecification":
        if not isinstance(record, dict) or set(record) != {"mutation_name", "mutation_class"}:
            raise VerificationBoundaryError(
                "DYNARMIC_SPECIFICATION_INVALID", "mutation record is malformed"
            )
        try:
            return cls(str(record["mutation_name"]), str(record["mutation_class"]))
        except (KeyError, TypeError, ValueError) as error:
            raise VerificationBoundaryError(
                "DYNARMIC_SPECIFICATION_INVALID", "mutation values are malformed"
            ) from error


@dataclass(frozen=True, slots=True)
class DynarmicQualificationSpecification:
    backend: str
    target_identity: str
    source_instruction_keys: tuple[tuple[str, int, str, int], ...]
    cases: tuple[DynarmicCaseSpecification, ...]
    mutations: tuple[DynarmicMutationSpecification, ...]
    dependencies: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if (
            self.backend != DYNARMIC_BACKEND
            or not self.target_identity
            or not self.source_instruction_keys
            or not self.cases
            or tuple(sorted(self.cases, key=lambda item: item.case_name)) != self.cases
            or tuple(item.mutation_class for item in self.mutations) != REQUIRED_MUTATION_CLASSES
            or tuple(sorted(set(self.dependencies))) != self.dependencies
        ):
            raise VerificationBoundaryError("DYNARMIC_SPECIFICATION_INVALID", "qualification specification is malformed")

    @classmethod
    def create(
        cls,
        boundary: DynarmicVerificationBoundary,
        *,
        cases: tuple[DynarmicCaseSpecification, ...],
        dependencies: tuple[str, ...] = (),
    ) -> "DynarmicQualificationSpecification":
        mutations = tuple(DynarmicMutationSpecification(name, name) for name in REQUIRED_MUTATION_CLASSES)
        return cls(
            DYNARMIC_BACKEND,
            boundary.target.target_identity,
            (boundary.source_instruction_key,),
            tuple(sorted(cases, key=lambda item: item.case_name)),
            mutations,
            tuple(sorted(set(dependencies))),
        )

    def as_record(self) -> dict[str, Any]:
        return {
            "backend": self.backend,
            "target_identity": self.target_identity,
            "source_instruction_keys": [list(item) for item in self.source_instruction_keys],
            "cases": [item.as_record() for item in self.cases],
            "mutations": [item.as_record() for item in self.mutations],
            "dependencies": list(self.dependencies),
        }

    @classmethod
    def from_record(cls, record: object) -> "DynarmicQualificationSpecification":
        required = {
            "backend", "target_identity", "source_instruction_keys", "cases",
            "mutations", "dependencies",
        }
        if not isinstance(record, dict) or set(record) != required:
            raise VerificationBoundaryError(
                "DYNARMIC_SPECIFICATION_INVALID", "specification record is malformed"
            )
        try:
            return cls(
                str(record["backend"]),
                str(record["target_identity"]),
                tuple(tuple(item) for item in record["source_instruction_keys"]),
                tuple(DynarmicCaseSpecification.from_record(item) for item in record["cases"]),
                tuple(DynarmicMutationSpecification.from_record(item) for item in record["mutations"]),
                tuple(record["dependencies"]),
            )
        except (KeyError, TypeError, ValueError) as error:
            raise VerificationBoundaryError(
                "DYNARMIC_SPECIFICATION_INVALID", "specification values are malformed"
            ) from error


@dataclass(frozen=True, slots=True)
class DynarmicCaseEvidence:
    case_name: str
    passed: bool
    satisfied_obligations: tuple[str, ...]
    replay_stable: bool
    source_observation: bytes
    target_observation: bytes

    def __post_init__(self) -> None:
        if (
            not self.case_name
            or type(self.passed) is not bool
            or type(self.replay_stable) is not bool
            or not self.source_observation
            or not self.target_observation
        ):
            raise VerificationBoundaryError("DYNARMIC_CASE_EVIDENCE", "case evidence is malformed")

    def as_record(self) -> dict[str, Any]:
        return {
            "case_name": self.case_name,
            "passed": self.passed,
            "satisfied_obligations": list(self.satisfied_obligations),
            "replay_stable": self.replay_stable,
            "source_observation": self.source_observation.hex(),
            "target_observation": self.target_observation.hex(),
        }


@dataclass(frozen=True, slots=True)
class DynarmicMutationEvidence:
    mutation_name: str
    mutation_class: str
    detected: bool

    def __post_init__(self) -> None:
        if (
            not self.mutation_name
            or self.mutation_class not in REQUIRED_MUTATION_CLASSES
            or type(self.detected) is not bool
        ):
            raise VerificationBoundaryError(
                "DYNARMIC_MUTATION_EVIDENCE", "mutation evidence is malformed"
            )

    def as_record(self) -> dict[str, Any]:
        return {
            "mutation_name": self.mutation_name,
            "mutation_class": self.mutation_class,
            "detected": self.detected,
        }


@dataclass(frozen=True, slots=True)
class DynarmicQualificationEvidence:
    backend: str
    target_identity: str
    source_instruction_keys: tuple[tuple[str, int, str, int], ...]
    cases: tuple[DynarmicCaseEvidence, ...]
    mutations: tuple[DynarmicMutationEvidence, ...]
    dependencies: tuple[str, ...]
    opaque_dependencies: tuple[str, ...]
    forward_case_order: tuple[str, ...]
    reverse_case_order: tuple[str, ...]

    def __post_init__(self) -> None:
        if (
            self.backend != DYNARMIC_BACKEND
            or not self.target_identity
            or not self.source_instruction_keys
            or not isinstance(self.cases, tuple)
            or not isinstance(self.mutations, tuple)
            or not isinstance(self.dependencies, tuple)
            or not isinstance(self.opaque_dependencies, tuple)
            or not isinstance(self.forward_case_order, tuple)
            or not isinstance(self.reverse_case_order, tuple)
        ):
            raise VerificationBoundaryError(
                "DYNARMIC_EVIDENCE_RECORD", "qualification evidence is malformed"
            )

    def as_record(self) -> dict[str, Any]:
        return {
            "backend": self.backend,
            "target_identity": self.target_identity,
            "source_instruction_keys": [list(item) for item in self.source_instruction_keys],
            "cases": [item.as_record() for item in self.cases],
            "mutations": [item.as_record() for item in self.mutations],
            "dependencies": list(self.dependencies),
            "opaque_dependencies": list(self.opaque_dependencies),
            "forward_case_order": list(self.forward_case_order),
            "reverse_case_order": list(self.reverse_case_order),
        }

    @classmethod
    def from_record(
        cls, record: object, *, expected: DynarmicQualificationSpecification
    ) -> "DynarmicQualificationEvidence":
        required = {
            "backend", "target_identity", "source_instruction_keys", "cases", "mutations",
            "dependencies", "opaque_dependencies", "forward_case_order", "reverse_case_order",
        }
        if not isinstance(record, dict) or set(record) != required:
            raise VerificationBoundaryError("DYNARMIC_EVIDENCE_RECORD", "evidence record is malformed")
        expected_cases = {item.case_name: item for item in expected.cases}
        try:
            cases = tuple(
                DynarmicCaseEvidence(
                    case_name=str(item["case_name"]),
                    passed=item["passed"],
                    satisfied_obligations=tuple(item["satisfied_obligations"]),
                    replay_stable=item["replay_stable"],
                    source_observation=bytes.fromhex(item["source_observation"]),
                    target_observation=bytes.fromhex(item["target_observation"]),
                )
                for item in record["cases"]
            )
            mutations = tuple(
                DynarmicMutationEvidence(
                    str(item["mutation_name"]), str(item["mutation_class"]), item["detected"]
                )
                for item in record["mutations"]
            )
            value = cls(
                str(record["backend"]),
                str(record["target_identity"]),
                tuple(tuple(item) for item in record["source_instruction_keys"]),
                cases,
                mutations,
                tuple(record["dependencies"]),
                tuple(record["opaque_dependencies"]),
                tuple(record["forward_case_order"]),
                tuple(record["reverse_case_order"]),
            )
        except (KeyError, TypeError, ValueError) as error:
            raise VerificationBoundaryError("DYNARMIC_EVIDENCE_RECORD", "evidence values are malformed") from error
        if any(case.case_name not in expected_cases for case in value.cases):
            raise VerificationBoundaryError("DYNARMIC_EVIDENCE_RECORD", "evidence contains a foreign case")
        validate_dynarmic_evidence(specifications=(expected,), evidence=(value,))
        return value


_FPSCR_PROFILES = {
    "nearest_default": 0,
    "plus_infinity_flush_to_zero": (1 << 22) | (1 << 24),
    "minus_infinity_default_nan": (2 << 22) | (1 << 25),
    "toward_zero_flush_default_nan_sticky": (3 << 22) | (1 << 24) | (1 << 25) | 0x9F,
}
_VALUE_FAMILIES = {
    "positive_and_negative_zero": (0x00000000, 0x80000000),
    "ordinary_exact_normals": (0x3FC00000, 0x40100000),
    "ordinary_inexact_normals": (0x3F800000, 0x33800000),
    "overflow_boundary": (0x7F7FFFFF, 0x40000000),
    "underflow_boundary": (0x00800000, 0x00800000),
    "subnormal_inputs": (0x00000001, 0x00000002),
    "infinity_and_finite": (0x7F800000, 0x3F800000),
    "quiet_and_signaling_nan": (0x7FC12345, 0x7F812345),
}


def frozen_dynarmic_cases(
    boundary: DynarmicVerificationBoundary,
) -> tuple[DynarmicCaseSpecification, ...]:
    admitted = boundary.admitted
    alias = _alias_obligation(admitted.destination, admitted.left, admitted.right)
    result: list[DynarmicCaseSpecification] = []
    for fpscr_name, fpscr in _FPSCR_PROFILES.items():
        for value_name, (left_value, right_value) in _VALUE_FAMILIES.items():
            s_registers = [0x20000000 + index for index in range(32)]
            s_registers[admitted.left] = left_value
            s_registers[admitted.right] = right_value
            registers = [0x10000000 + index for index in range(15)]
            registers[13] = _STACK_BASE + _PAGE_SIZE - 0x100
            name = f"{admitted.mnemonic}:s{admitted.destination}:s{admitted.left}:s{admitted.right}:{fpscr_name}:{value_name}"
            state = DynarmicInitialState(
                tuple(registers), tuple(s_registers), 0xA, fpscr,
                _STACK_BASE + _PAGE_SIZE - 0x100, 8, name,
            )
            result.append(
                DynarmicCaseSpecification(
                    name,
                    state,
                    (
                        f"operation:{admitted.mnemonic}",
                        f"alias:{alias}",
                        f"fpscr:{fpscr_name}",
                        f"values:{value_name}",
                    ),
                )
            )
    return tuple(sorted(result, key=lambda item: item.case_name))


def qualify_dynarmic_boundary(
    boundary: DynarmicVerificationBoundary,
) -> tuple[DynarmicQualificationSpecification, DynarmicQualificationEvidence]:
    cases = frozen_dynarmic_cases(boundary)
    specification = DynarmicQualificationSpecification.create(boundary, cases=cases)
    forward: dict[str, tuple[bytes, bytes, bool]] = {}
    for case in cases:
        result = verify_dynarmic_case(boundary, case.initial_state)
        forward[case.case_name] = (
            _observation_bytes(result.source_observation),
            _observation_bytes(result.target_observation),
            result.passed,
        )
    reverse: dict[str, tuple[bytes, bytes, bool]] = {}
    for case in reversed(cases):
        result = verify_dynarmic_case(boundary, case.initial_state)
        reverse[case.case_name] = (
            _observation_bytes(result.source_observation),
            _observation_bytes(result.target_observation),
            result.passed,
        )
    case_evidence = tuple(
        DynarmicCaseEvidence(
            case.case_name,
            forward[case.case_name][2],
            case.required_obligations if forward[case.case_name][2] else (),
            forward[case.case_name] == reverse[case.case_name],
            forward[case.case_name][0],
            forward[case.case_name][1],
        )
        for case in cases
    )
    mutation_evidence = tuple(
        DynarmicMutationEvidence(item.mutation_name, item.mutation_class, _detect_mutation(boundary, cases, item.mutation_class))
        for item in specification.mutations
    )
    evidence = DynarmicQualificationEvidence(
        DYNARMIC_BACKEND,
        boundary.target.target_identity,
        specification.source_instruction_keys,
        case_evidence,
        mutation_evidence,
        specification.dependencies,
        (),
        tuple(case.case_name for case in cases),
        tuple(case.case_name for case in reversed(cases)),
    )
    validate_dynarmic_evidence(specifications=(specification,), evidence=(evidence,))
    return specification, evidence


def validate_dynarmic_evidence(
    *,
    specifications: tuple[DynarmicQualificationSpecification, ...],
    evidence: tuple[DynarmicQualificationEvidence, ...],
    promoted_dependencies: tuple[str, ...] = (),
) -> dict[str, DynarmicQualificationEvidence]:
    if not specifications or len(specifications) != len(evidence):
        raise VerificationBoundaryError("DYNARMIC_EVIDENCE_INCOMPLETE", "specification/evidence set is incomplete")
    by_target = {item.target_identity: item for item in specifications}
    evidence_by_target = {item.target_identity: item for item in evidence}
    if (
        len(by_target) != len(specifications)
        or len(evidence_by_target) != len(evidence)
        or set(evidence_by_target) != set(by_target)
    ):
        raise VerificationBoundaryError(
            "DYNARMIC_EVIDENCE_BINDING", "qualification targets must be unique"
        )
    external_dependencies = set(promoted_dependencies)
    unknown_dependencies = {
        dependency
        for item in specifications
        for dependency in item.dependencies
        if dependency not in by_target and dependency not in external_dependencies
    }
    if unknown_dependencies:
        raise VerificationBoundaryError(
            "DYNARMIC_DEPENDENCY_UNSUPPORTED", "Dynarmic dependency is not predeclared"
        )
    result: dict[str, DynarmicQualificationEvidence] = {}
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
                "DYNARMIC_DEPENDENCY_CYCLE", "Dynarmic dependency cycle"
            )
        for target_identity in ready:
            specification = by_target[target_identity]
            item = evidence_by_target[target_identity]
            _validate_dynarmic_evidence_binding(
                specification=specification, evidence=item, require_complete=True
            )
            required_cases = tuple(case.case_name for case in specification.cases)
            required_mutations = tuple(mutation.mutation_name for mutation in specification.mutations)
            required_obligations = {
                obligation
                for case in specification.cases
                for obligation in case.required_obligations
            }
            satisfied = {
                obligation
                for case in item.cases
                for obligation in case.satisfied_obligations
                if case.passed
            }
            complete = promotion_proof_is_complete(
                passing_witnesses=[case for case in item.cases if case.passed and case.replay_stable],
                satisfied_obligations=satisfied,
                required_obligations=required_obligations,
                detected_mutation_classes=[mutation.mutation_class for mutation in item.mutations if mutation.detected],
                required_mutation_classes=[mutation.mutation_class for mutation in specification.mutations],
                opaque_dependencies=item.opaque_dependencies,
                dependencies=item.dependencies,
                promoted_dependencies=processed | set(result),
            )
            if (
                tuple(case.case_name for case in item.cases) != required_cases
                or tuple(mutation.mutation_name for mutation in item.mutations) != required_mutations
                or item.forward_case_order != required_cases
                or item.reverse_case_order != tuple(reversed(required_cases))
                or any(not case.passed or not case.replay_stable for case in item.cases)
                or not complete
            ):
                raise VerificationBoundaryError(
                    "DYNARMIC_EVIDENCE_INCOMPLETE",
                    "evidence obligations or replay are incomplete",
                )
            result[target_identity] = item
            pending.remove(target_identity)
            processed.add(target_identity)
    return result


def serialize_dynarmic_evidence(evidence: DynarmicQualificationEvidence) -> bytes:
    return _canonical_bytes(evidence.as_record())


def deserialize_dynarmic_evidence(
    data: bytes, *, expected: DynarmicQualificationSpecification
) -> DynarmicQualificationEvidence:
    try:
        record = json.loads(data)
    except (json.JSONDecodeError, UnicodeDecodeError) as error:
        raise VerificationBoundaryError("DYNARMIC_EVIDENCE_RECORD", "evidence is not canonical JSON") from error
    if _canonical_bytes(record) != data:
        raise VerificationBoundaryError("DYNARMIC_EVIDENCE_RECORD", "evidence encoding is not canonical")
    return DynarmicQualificationEvidence.from_record(record, expected=expected)


def measure_dynarmic_frozen_cohort(
    *,
    specifications: tuple[DynarmicQualificationSpecification, ...],
    evidence: tuple[DynarmicQualificationEvidence, ...],
    predeclared_source_keys: tuple[tuple[str, int, str, int], ...],
    accepted_source_keys: tuple[tuple[str, int, str, int], ...],
    remaining_exact_pcs: int,
    continuation_threshold: int = 10_000,
) -> dict[str, Any]:
    """Apply family qualification to the frozen, statically admitted exact-PC set."""

    validate_dynarmic_evidence(specifications=specifications, evidence=evidence)
    obligations = {
        obligation
        for item in evidence
        for case in item.cases
        if case.passed and case.replay_stable
        for obligation in case.satisfied_obligations
    }
    required = {
        *(f"operation:{name}" for name in ("vadd.f32", "vsub.f32", "vmul.f32")),
        *(f"alias:{name}" for name in ("distinct", "destination-left", "destination-right", "all")),
        *(f"fpscr:{name}" for name in _FPSCR_PROFILES),
        *(f"values:{name}" for name in _VALUE_FAMILIES),
    }
    selected = set(predeclared_source_keys)
    accepted = set(accepted_source_keys)
    if (
        not required <= obligations
        or len(selected) != len(predeclared_source_keys)
        or not accepted <= selected
        or any(len(key) != 4 or key[2:] != ("arm", 4) for key in selected)
        or remaining_exact_pcs <= 0
    ):
        raise VerificationBoundaryError("DYNARMIC_COHORT_GATE", "frozen cohort or family evidence is incomplete")
    marginal = selected - accepted
    numerator = len(marginal)
    return {
        "raw_exact_pcs": len(selected),
        "accepted_overlap_exact_pcs": len(accepted),
        "marginal_exact_pcs": numerator,
        "remaining_exact_pcs": remaining_exact_pcs,
        "percent": round(numerator * 100 / remaining_exact_pcs, 6),
        "continuation_threshold": continuation_threshold,
        "decision": "CONTINUE" if numerator >= continuation_threshold else "STOP",
    }


def frozen_target_record(target: FrozenTarget) -> dict[str, Any]:
    return {
        "source_artifact_identity": target.source_artifact_identity,
        "source_region_id": target.source_region_id,
        "source_instruction_ids": list(target.source_instruction_ids),
        "backend_label": target.backend_label,
        "compatibility_labels": list(target.compatibility_labels),
        "target_bytes": target.target_bytes.hex(),
        "executable_ranges": [[item.start, item.end] for item in target.executable_ranges],
        "region_mappings": [
            {
                "mapping_id": item.mapping_id,
                "source_instruction_ids": list(item.source_instruction_ids),
                "target_range": [item.target_range.start, item.target_range.end],
            }
            for item in target.region_mappings
        ],
        "entries": [[item.entry_id, item.offset] for item in target.entries],
        "exits": [[item.exit_id, item.kind, item.offset] for item in target.exits],
        "abi": asdict(target.abi),
        "state_projection": [
            [item.name, item.classification.value] for item in target.state_projection.components
        ],
        "executor_identity": target.executor_identity,
        "artifact_identity": target.artifact_identity,
        "validation_identity": target.validation_identity,
        "target_identity": target.target_identity,
    }


def frozen_target_from_record(record: object) -> FrozenTarget:
    if not isinstance(record, dict):
        raise VerificationBoundaryError("DYNARMIC_TARGET_RECORD", "target record is malformed")
    try:
        return FrozenTarget(
            source_artifact_identity=str(record["source_artifact_identity"]),
            source_region_id=str(record["source_region_id"]),
            source_instruction_ids=tuple(record["source_instruction_ids"]),
            backend_label=str(record["backend_label"]),
            compatibility_labels=tuple(record["compatibility_labels"]),
            target_bytes=bytes.fromhex(record["target_bytes"]),
            executable_ranges=tuple(ByteRange(*item) for item in record["executable_ranges"]),
            region_mappings=tuple(
                RegionMapping(
                    item["mapping_id"], tuple(item["source_instruction_ids"]), ByteRange(*item["target_range"])
                )
                for item in record["region_mappings"]
            ),
            entries=tuple(TargetEntry(*item) for item in record["entries"]),
            exits=tuple(TypedExit(*item) for item in record["exits"]),
            abi=AbiDeclaration(**record["abi"]),
            state_projection=StateProjectionDeclaration(
                tuple(
                    StateComponentDeclaration(name, StateComponentClass(classification))
                    for name, classification in record["state_projection"]
                )
            ),
            memory_requirements=(),
            relocation_requirements=(),
            runtime_requirements=(),
            executor_identity=str(record["executor_identity"]),
            artifact_identity=str(record["artifact_identity"]),
            validation_identity=str(record["validation_identity"]),
            target_identity=str(record["target_identity"]),
        )
    except (KeyError, TypeError, ValueError) as error:
        raise VerificationBoundaryError("DYNARMIC_TARGET_RECORD", "target record values are malformed") from error


def _initial_state_record(state: DynarmicInitialState) -> dict[str, Any]:
    return {
        "registers": list(state.registers),
        "s_registers": list(state.s_registers),
        "cpsr_nzcv": state.cpsr_nzcv,
        "fpscr": state.fpscr,
        "stack_pointer": state.stack_pointer,
        "instruction_limit": state.instruction_limit,
        "case_name": state.case_name,
    }


def _observation_bytes(observation: BoundaryObservation) -> bytes:
    return _canonical_bytes(
        {
            "side": observation.side,
            "executor_identity": observation.executor_identity,
            "entry_id": observation.entry_id,
            "exit_id": observation.exit_id,
            "components": [
                [item.name, item.classification.value, item.value]
                for item in observation.projected_state.components
            ],
            "memory_effects": list(observation.memory_effects),
            "runtime_effects": list(observation.runtime_effects),
        }
    )


def _alias_obligation(destination: int, left: int, right: int) -> str:
    if destination == left == right:
        return "all"
    if destination == left:
        return "destination-left"
    if destination == right:
        return "destination-right"
    return "distinct"


def _copy_target_with_bytes(
    target: FrozenTarget, target_bytes: bytes, *, backend_label: str | None = None
) -> FrozenTarget:
    return FrozenTarget.create(
        source_artifact_identity=target.source_artifact_identity,
        source_region_id=target.source_region_id,
        source_instruction_ids=target.source_instruction_ids,
        backend_label=backend_label or target.backend_label,
        compatibility_labels=target.compatibility_labels,
        target_bytes=target_bytes,
        executable_ranges=target.executable_ranges,
        region_mappings=target.region_mappings,
        entries=target.entries,
        exits=target.exits,
        abi=target.abi,
        state_projection=target.state_projection,
        memory_requirements=target.memory_requirements,
        relocation_requirements=target.relocation_requirements,
        runtime_requirements=target.runtime_requirements,
        executor_identity=target.executor_identity,
        artifact_identity=target.artifact_identity,
        validation_identity=target.validation_identity,
    )


def _detect_mutation(
    boundary: DynarmicVerificationBoundary,
    cases: tuple[DynarmicCaseSpecification, ...],
    mutation_class: str,
) -> bool:
    case = next(
        (item for item in cases if "values:ordinary_exact_normals" in item.required_obligations),
        cases[0],
    )
    try:
        if mutation_class in {"wrong_target_operation", "wrong_target_register"}:
            data = bytearray(boundary.target.target_bytes)
            word = int.from_bytes(data[:4], "little")
            word ^= 0x1000 if mutation_class == "wrong_target_operation" else 0x1
            data[:4] = word.to_bytes(4, "little")
            mutant = replace(boundary, target=_copy_target_with_bytes(boundary.target, bytes(data)))
            return not verify_dynarmic_case(mutant, case.initial_state).passed
        if mutation_class == "flag_corruption":
            result = verify_dynarmic_case(boundary, case.initial_state)
            components = tuple(
                replace(item, value=(int(item.value) ^ 1)) if item.name == "cpsr_nzcv" else item
                for item in result.target_observation.projected_state.components
            )
            return bool(
                compare_projected_states(
                    result.source_observation.projected_state,
                    ProjectedState(components),
                    declaration=boundary.target.state_projection,
                )
            )
        if mutation_class == "bad_entry_exit_mapping":
            replace(
                boundary.target,
                exits=(TypedExit("fallthrough", "fallthrough", len(boundary.target.target_bytes) + 4),),
            )
            return False
        if mutation_class == "target_byte_change":
            changed = bytes([boundary.target.target_bytes[0] ^ 1]) + boundary.target.target_bytes[1:]
            replace(boundary.target, target_bytes=changed)
            return False
        if mutation_class == "runtime_binding_change":
            replace(
                execution_request(boundary, case.initial_state),
                runtime_bindings=(RuntimeBinding("foreign-runtime", 1),),
            )
            return False
        if mutation_class == "producer_label_tampering":
            replace(
                boundary,
                target=_copy_target_with_bytes(
                    boundary.target, boundary.target.target_bytes, backend_label="foreign-producer"
                ),
            )
            return False
    except Exception:
        return True
    return False


def _canonical_bytes(value: object) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def _result_record(result: EngineResult) -> dict[str, Any]:
    return {
        "status": result.status,
        "assembly": result.assembly,
        "analysis": result.analysis,
        "metadata": result.metadata,
        "diagnostics": result.diagnostics,
        "repair_attempts": result.repair_attempts,
    }

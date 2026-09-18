"""Owned direct-rule bindings for the shared verification boundary."""

from __future__ import annotations

import hashlib
import io
import json
import shutil
import subprocess
import tempfile
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from elftools.elf.elffile import ELFFile

from .address_profile import plan_address_profile
from .contracts import TRANSLATION_CACHE_CONTRACT_VERSION
from .extract import scan_elf
from .io import stable_digest
from .object_verify import inspect_function_object
from .rule_engine import RULE_ENGINE_VERSION, RuleTranslationEngine
from .rule_operands import normalize_rule_mnemonic
from .translation_artifacts import (
    read_rule_verification_binding,
    write_rule_verification_binding,
)
from .translation_engine import (
    EngineRequest,
    EngineResult,
    TranslationRegion,
    build_function_plan,
    region_from_plan,
)
from .target_maps import resolve_target_maps
from .verification_boundary import (
    AbiDeclaration,
    ByteRange,
    FrozenTarget,
    MappedImageRegion,
    LogicalMemoryRequirement,
    MemoryRequirement,
    ProjectedState,
    ProjectedStateComponent,
    RelocationRequirement,
    RegionMapping,
    RuntimeRequirement,
    SourceImage,
    SourceInstructionRange,
    SourceRegion,
    StateComponentClass,
    StateComponentDeclaration,
    StateProjectionDeclaration,
    TargetEntry,
    TypedExit,
    VerificationBoundaryError,
    validate_verification_boundary,
    ExecutionRequest,
)
from .verify import Assembler


DIRECT_RULE_ADAPTER_VERSION = "direct-rule-boundary-v1"
DIRECT_RULE_EXECUTOR_VERSION = "direct-rule-unicorn-pair-v1"
DIRECT_RULE_SOURCE_EXECUTOR_VERSION = "direct-rule-unicorn-arm-v1"
DIRECT_RULE_TARGET_EXECUTOR_VERSION = "direct-rule-unicorn-aarch64-v1"


@dataclass(frozen=True, slots=True)
class RuleAssemblerConfiguration:
    arguments: tuple[str, ...]
    kind: str
    resolved_executable: str
    target: str
    sysroot: str | None
    version_label: str

    @classmethod
    def snapshot(cls, assembler: Assembler) -> "RuleAssemblerConfiguration":
        arguments = tuple(str(item) for item in assembler.arguments)
        if not arguments:
            raise VerificationBoundaryError(
                "DIRECT_ASSEMBLER_INVALID", "assembler arguments are empty"
            )
        resolved = shutil.which(arguments[0])
        if resolved is None and Path(arguments[0]).is_file():
            resolved = str(Path(arguments[0]).resolve())
        if resolved is None:
            raise VerificationBoundaryError(
                "DIRECT_ASSEMBLER_MISSING", "assembler executable is unavailable"
            )
        try:
            completed = subprocess.run(
                [resolved, "--version"],
                text=True,
                capture_output=True,
                check=False,
                timeout=30,
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            raise VerificationBoundaryError(
                "DIRECT_ASSEMBLER_VERSION", "assembler version query failed"
            ) from error
        label = next(
            (
                line.strip()
                for line in (completed.stdout or completed.stderr).splitlines()
                if line.strip()
            ),
            "unknown-version",
        )[:160]
        return cls(
            arguments=arguments,
            kind=str(assembler.kind),
            resolved_executable=str(Path(resolved).resolve()),
            target=str(assembler.target),
            sysroot=(str(Path(assembler.sysroot).resolve()) if assembler.sysroot else None),
            version_label=label,
        )

    def private_assembler(self) -> Assembler:
        return Assembler(
            [self.resolved_executable, *self.arguments[1:]],
            self.kind,
            self.target,
            Path(self.sysroot) if self.sysroot else None,
        )

    def as_record(self) -> dict[str, Any]:
        value = asdict(self)
        value["arguments"] = list(self.arguments)
        return value

    @classmethod
    def from_record(cls, value: object) -> "RuleAssemblerConfiguration":
        if not isinstance(value, dict) or set(value) != {
            "arguments",
            "kind",
            "resolved_executable",
            "target",
            "sysroot",
            "version_label",
        }:
            raise VerificationBoundaryError(
                "DIRECT_BINDING_RECORD_INVALID", "assembler record is malformed"
            )
        arguments = value.get("arguments")
        if (
            not isinstance(arguments, list)
            or not arguments
            or not all(isinstance(item, str) for item in arguments)
            or not all(
                isinstance(value.get(key), str) and value.get(key)
                for key in (
                    "kind",
                    "resolved_executable",
                    "target",
                    "version_label",
                )
            )
            or value.get("sysroot") is not None
            and not isinstance(value.get("sysroot"), str)
        ):
            raise VerificationBoundaryError(
                "DIRECT_BINDING_RECORD_INVALID", "assembler values are malformed"
            )
        return cls(
            tuple(arguments),
            str(value["kind"]),
            str(value["resolved_executable"]),
            str(value["target"]),
            value.get("sysroot"),
            str(value["version_label"]),
        )


@dataclass(frozen=True, slots=True)
class DirectRuleInitialState:
    registers: tuple[int, ...]
    nzcv: int
    stack_pointer: int
    stack_bytes: bytes
    memory_regions: tuple[MappedImageRegion, ...]
    instruction_limit: int
    recipe_label: str

    def __post_init__(self) -> None:
        if (
            len(self.registers) != 13
            or any(not isinstance(item, int) or not 0 <= item <= 0xFFFFFFFF for item in self.registers)
            or not isinstance(self.nzcv, int)
            or not 0 <= self.nzcv <= 0xF
            or not isinstance(self.stack_pointer, int)
            or self.stack_pointer <= 0
            or not isinstance(self.stack_bytes, bytes)
            or not self.stack_bytes
            or not isinstance(self.memory_regions, tuple)
            or any("execute" in item.permissions for item in self.memory_regions)
            or not isinstance(self.instruction_limit, int)
            or self.instruction_limit <= 0
            or not self.recipe_label
        ):
            raise VerificationBoundaryError(
                "DIRECT_INITIAL_STATE_INVALID", "direct initial state is malformed"
            )


def direct_rule_initial_state_record(state: DirectRuleInitialState) -> dict[str, Any]:
    return {
        "registers": list(state.registers),
        "nzcv": state.nzcv,
        "stack_pointer": state.stack_pointer,
        "stack_bytes": state.stack_bytes.hex(),
        "memory_regions": [
            {
                "name": item.name,
                "start": item.start,
                "data": item.data.hex(),
                "permissions": list(item.permissions),
                "memory_size": item.memory_size,
            }
            for item in state.memory_regions
        ],
        "instruction_limit": state.instruction_limit,
        "recipe_label": state.recipe_label,
    }


def direct_rule_initial_state_from_record(record: object) -> DirectRuleInitialState:
    required = {
        "registers", "nzcv", "stack_pointer", "stack_bytes", "memory_regions",
        "instruction_limit", "recipe_label",
    }
    if (
        not isinstance(record, dict)
        or set(record) != required
        or not isinstance(record["registers"], list)
        or not all(type(item) is int for item in record["registers"])
        or type(record["nzcv"]) is not int
        or type(record["stack_pointer"]) is not int
        or type(record["instruction_limit"]) is not int
        or not isinstance(record["stack_bytes"], str)
        or not isinstance(record["memory_regions"], list)
        or not isinstance(record["recipe_label"], str)
    ):
        raise VerificationBoundaryError(
            "DIRECT_INITIAL_STATE_INVALID", "initial-state record is malformed"
        )
    regions: list[MappedImageRegion] = []
    try:
        for item in record["memory_regions"]:
            if not isinstance(item, dict) or set(item) != {
                "name", "start", "data", "permissions", "memory_size"
            } or type(item["start"]) is not int or type(item["memory_size"]) is not int:
                raise VerificationBoundaryError(
                    "DIRECT_INITIAL_STATE_INVALID", "memory recipe is malformed"
                )
            regions.append(
                MappedImageRegion(
                    item["name"],
                    item["start"],
                    bytes.fromhex(item["data"]),
                    tuple(item["permissions"]),
                    item["memory_size"],
                )
            )
        return DirectRuleInitialState(
            registers=tuple(record["registers"]),
            nzcv=record["nzcv"],
            stack_pointer=record["stack_pointer"],
            stack_bytes=bytes.fromhex(record["stack_bytes"]),
            memory_regions=tuple(regions),
            instruction_limit=record["instruction_limit"],
            recipe_label=record["recipe_label"],
        )
    except (TypeError, ValueError) as error:
        raise VerificationBoundaryError(
            "DIRECT_INITIAL_STATE_INVALID", "initial-state values are malformed"
        ) from error


@dataclass(frozen=True, slots=True)
class RuleVerificationBoundary:
    source_image: SourceImage
    source_region: SourceRegion
    target: FrozenTarget
    assembler_configuration: RuleAssemblerConfiguration
    packet_record: bytes
    plan_record: bytes
    result_record: bytes
    manifest_record: bytes
    object_report_record: bytes

    def __post_init__(self) -> None:
        validate_verification_boundary(
            self.source_image, self.source_region, self.target
        )
        if any(
            not isinstance(value, bytes) or not value
            for value in (
                self.packet_record,
                self.plan_record,
                self.result_record,
                self.manifest_record,
                self.object_report_record,
            )
        ):
            raise VerificationBoundaryError(
                "DIRECT_BINDING_INVALID", "producer snapshots are incomplete"
            )
        plan = _json_value(self.plan_record)
        if not isinstance(plan, dict):
            raise VerificationBoundaryError(
                "DIRECT_BINDING_INVALID", "stored function plan is malformed"
            )
        # Qualification-only reference boundaries predate persisted function
        # plans and deliberately bind the historical ``{}`` snapshot.  Keep
        # those bytes (and therefore their replay identities) stable while
        # retaining strict schema validation for every producer-backed plan.
        qualification_placeholder = (
            plan == {}
            and self.assembler_configuration.kind == "qualification-reference"
        )
        profile = (
            "compat32" if qualification_placeholder else plan_address_profile(plan)
        )
        expected_labels = (
            ()
            if qualification_placeholder
            else (profile,) if "address_profile" in plan else ()
        )
        actual_labels = tuple(
            label for label in self.target.compatibility_labels
            if label in {"compat32", "wide_data64"}
        )
        if actual_labels != expected_labels:
            raise VerificationBoundaryError(
                "DIRECT_ADDRESS_PROFILE_MISMATCH",
                "target profile label disagrees with the stored function plan",
            )
        if profile == "wide_data64":
            try:
                validation = json.loads(self.target.validation_identity)
                result = _json_value(self.result_record)
                layout_facts = validation["layout_facts"]
                wide_plan = validation["wide_plan"]
            except (ValueError, KeyError, TypeError) as error:
                raise VerificationBoundaryError(
                    "DIRECT_WIDE_CONTRACT_MISMATCH", "wide target validation is incomplete"
                ) from error
            if (
                not isinstance(validation, dict)
                or not isinstance(layout_facts, list)
                or not isinstance(wide_plan, dict)
                or not isinstance(result, dict)
                or not isinstance(result.get("metadata"), dict)
                or validation.get("wide_contract_id") != plan.get("wide_contract_id")
                or wide_plan.get("contract_id") != plan.get("wide_contract_id")
                or wide_plan.get("function_id") != _json_value(self.packet_record).get("function_id")
                or stable_digest(layout_facts) != plan.get("layout_contract", {}).get("digest")
                or validation.get("site_maps") != result.get("metadata", {}).get("wide_site_maps")
                or validation.get("frame_contract") != result.get("metadata", {}).get("wide_frame_contract")
                or result["metadata"].get("wide_contract_id") != plan["wide_contract_id"]
            ):
                raise VerificationBoundaryError(
                    "DIRECT_WIDE_CONTRACT_MISMATCH", "wide target and producer layout disagree"
                )
            manifest = _json_value(self.manifest_record)
            report = _json_value(self.object_report_record)
            if (manifest.get("address_profile") != "wide_data64"
                    or report.get("address_profile") != "wide_data64"
                    or manifest.get("wide_contract_id") != plan["wide_contract_id"]
                    or report.get("wide_contract_id") != plan["wide_contract_id"]):
                raise VerificationBoundaryError(
                    "DIRECT_WIDE_CONTRACT_MISMATCH", "wide manifest or object lost its module reference"
                )


@dataclass(frozen=True, slots=True)
class DirectRuleCaseSpecification:
    case_name: str
    initial_state: DirectRuleInitialState
    required_obligations: tuple[str, ...]

    def __post_init__(self) -> None:
        obligations = tuple(sorted(set(self.required_obligations)))
        if (
            not self.case_name
            or self.case_name != self.initial_state.recipe_label
            or not obligations
            or any(not isinstance(item, str) or not item for item in obligations)
        ):
            raise VerificationBoundaryError(
                "DIRECT_SPECIFICATION_INVALID", "case specification is incomplete"
            )
        object.__setattr__(self, "required_obligations", obligations)

    def as_record(self) -> dict[str, Any]:
        return {
            "case_name": self.case_name,
            "initial_state": direct_rule_initial_state_record(self.initial_state),
            "required_obligations": list(self.required_obligations),
        }

    @classmethod
    def from_record(cls, record: object) -> "DirectRuleCaseSpecification":
        if not isinstance(record, dict) or set(record) != {
            "case_name", "initial_state", "required_obligations"
        }:
            raise VerificationBoundaryError(
                "DIRECT_SPECIFICATION_INVALID", "case record is malformed"
            )
        return cls(
            str(record["case_name"]),
            direct_rule_initial_state_from_record(record["initial_state"]),
            tuple(record["required_obligations"]),
        )


@dataclass(frozen=True, slots=True)
class DirectRuleMutationSpecification:
    mutation_name: str
    mutation_class: str
    recipe_name: str

    def __post_init__(self) -> None:
        if not self.mutation_name or not self.mutation_class or not self.recipe_name:
            raise VerificationBoundaryError(
                "DIRECT_SPECIFICATION_INVALID", "mutation specification is incomplete"
            )

    def as_record(self) -> dict[str, str]:
        return {
            "mutation_name": self.mutation_name,
            "mutation_class": self.mutation_class,
            "recipe_name": self.recipe_name,
        }

    @classmethod
    def from_record(cls, record: object) -> "DirectRuleMutationSpecification":
        if not isinstance(record, dict) or set(record) != {
            "mutation_name", "mutation_class", "recipe_name"
        }:
            raise VerificationBoundaryError(
                "DIRECT_SPECIFICATION_INVALID", "mutation record is malformed"
            )
        return cls(
            str(record["mutation_name"]),
            str(record["mutation_class"]),
            str(record["recipe_name"]),
        )


@dataclass(frozen=True, slots=True)
class DirectRuleQualificationSpecification:
    backend: str
    source_artifact_identity: str
    plan_id: str
    region_id: str
    result_id: str
    route: tuple[str, ...]
    target_identity: str
    source_instruction_ids: tuple[str, ...]
    source_executor_identity: str
    target_executor_identity: str
    cases: tuple[DirectRuleCaseSpecification, ...]
    mutations: tuple[DirectRuleMutationSpecification, ...]
    dependencies: tuple[str, ...]

    @classmethod
    def create(
        cls,
        boundary: RuleVerificationBoundary,
        *,
        cases: tuple[DirectRuleCaseSpecification, ...],
        mutations: tuple[DirectRuleMutationSpecification, ...],
        dependencies: tuple[str, ...] = (),
    ) -> "DirectRuleQualificationSpecification":
        plan = _json_value(boundary.plan_record)
        manifest = _json_value(boundary.manifest_record)
        result = _json_value(boundary.result_record)
        specification = cls(
            backend="direct_rule",
            source_artifact_identity=boundary.source_image.artifact_identity,
            plan_id=str(plan["plan_id"]),
            region_id=boundary.source_region.translation_region.region_id,
            result_id=str(manifest["engine_result_id"]),
            route=tuple(plan["route"]),
            target_identity=boundary.target.target_identity,
            source_instruction_ids=boundary.target.source_instruction_ids,
            source_executor_identity=DIRECT_RULE_SOURCE_EXECUTOR_VERSION,
            target_executor_identity=DIRECT_RULE_TARGET_EXECUTOR_VERSION,
            cases=tuple(sorted(cases, key=lambda item: item.case_name)),
            mutations=tuple(sorted(mutations, key=lambda item: item.mutation_name)),
            dependencies=tuple(sorted(set(dependencies))),
        )
        if result.get("status") != "translated":
            raise VerificationBoundaryError(
                "DIRECT_SPECIFICATION_INVALID", "specification result is not translated"
            )
        specification.validate(boundary)
        return specification

    def __post_init__(self) -> None:
        if (
            self.backend != "direct_rule"
            or not all(
                isinstance(item, str) and item
                for item in (
                    self.source_artifact_identity,
                    self.plan_id,
                    self.region_id,
                    self.result_id,
                    self.target_identity,
                    self.source_executor_identity,
                    self.target_executor_identity,
                )
            )
            or not self.route
            or not self.source_instruction_ids
            or len(set(self.source_instruction_ids)) != len(self.source_instruction_ids)
            or not self.cases
            or not self.mutations
            or tuple(sorted(self.cases, key=lambda item: item.case_name)) != self.cases
            or tuple(sorted(self.mutations, key=lambda item: item.mutation_name))
            != self.mutations
            or len({item.case_name for item in self.cases}) != len(self.cases)
            or len({item.mutation_name for item in self.mutations})
            != len(self.mutations)
            or any(
                item.recipe_name not in {case.case_name for case in self.cases}
                for item in self.mutations
            )
            or tuple(sorted(set(self.dependencies))) != self.dependencies
        ):
            raise VerificationBoundaryError(
                "DIRECT_SPECIFICATION_INVALID", "qualification specification is malformed"
            )

    def validate(self, boundary: RuleVerificationBoundary) -> None:
        plan = _json_value(boundary.plan_record)
        manifest = _json_value(boundary.manifest_record)
        actual = (
            boundary.source_image.artifact_identity,
            str(plan.get("plan_id", "")),
            boundary.source_region.translation_region.region_id,
            str(manifest.get("engine_result_id", "")),
            tuple(plan.get("route", ())),
            boundary.target.target_identity,
            boundary.target.source_instruction_ids,
            DIRECT_RULE_SOURCE_EXECUTOR_VERSION,
            DIRECT_RULE_TARGET_EXECUTOR_VERSION,
        )
        expected = (
            self.source_artifact_identity,
            self.plan_id,
            self.region_id,
            self.result_id,
            self.route,
            self.target_identity,
            self.source_instruction_ids,
            self.source_executor_identity,
            self.target_executor_identity,
        )
        if actual != expected:
            raise VerificationBoundaryError(
                "DIRECT_SPECIFICATION_BINDING", "specification is foreign to the binding"
            )

    @property
    def source_instruction_keys(self) -> tuple[tuple[str, str], ...]:
        return tuple(
            (self.source_artifact_identity, instruction_id)
            for instruction_id in self.source_instruction_ids
        )

    def as_record(self) -> dict[str, Any]:
        return {
            "backend": self.backend,
            "source_artifact_identity": self.source_artifact_identity,
            "plan_id": self.plan_id,
            "region_id": self.region_id,
            "result_id": self.result_id,
            "route": list(self.route),
            "target_identity": self.target_identity,
            "source_instruction_ids": list(self.source_instruction_ids),
            "source_executor_identity": self.source_executor_identity,
            "target_executor_identity": self.target_executor_identity,
            "cases": [item.as_record() for item in self.cases],
            "mutations": [item.as_record() for item in self.mutations],
            "dependencies": list(self.dependencies),
        }

    @classmethod
    def from_record(cls, record: object) -> "DirectRuleQualificationSpecification":
        required = {
            "backend", "source_artifact_identity", "plan_id", "region_id",
            "result_id", "route", "target_identity", "source_instruction_ids",
            "source_executor_identity", "target_executor_identity", "cases",
            "mutations", "dependencies",
        }
        if not isinstance(record, dict) or set(record) != required:
            raise VerificationBoundaryError(
                "DIRECT_SPECIFICATION_INVALID", "specification record is malformed"
            )
        try:
            return cls(
                backend=record["backend"],
                source_artifact_identity=record["source_artifact_identity"],
                plan_id=record["plan_id"],
                region_id=record["region_id"],
                result_id=record["result_id"],
                route=tuple(record["route"]),
                target_identity=record["target_identity"],
                source_instruction_ids=tuple(record["source_instruction_ids"]),
                source_executor_identity=record["source_executor_identity"],
                target_executor_identity=record["target_executor_identity"],
                cases=tuple(
                    DirectRuleCaseSpecification.from_record(item)
                    for item in record["cases"]
                ),
                mutations=tuple(
                    DirectRuleMutationSpecification.from_record(item)
                    for item in record["mutations"]
                ),
                dependencies=tuple(record["dependencies"]),
            )
        except (KeyError, TypeError, ValueError) as error:
            raise VerificationBoundaryError(
                "DIRECT_SPECIFICATION_INVALID", "specification values are malformed"
            ) from error


@dataclass(frozen=True, slots=True)
class DirectRuleCaseEvidence:
    backend: str
    case_name: str
    initial_state: DirectRuleInitialState
    satisfied_obligations: tuple[str, ...]
    passed: bool
    source_observation: bytes
    target_observation: bytes

    def __post_init__(self) -> None:
        if (
            self.backend != "direct_rule"
            or not self.case_name
            or not isinstance(self.passed, bool)
            or tuple(sorted(set(self.satisfied_obligations)))
            != self.satisfied_obligations
            or not isinstance(self.source_observation, bytes)
            or not self.source_observation
            or not isinstance(self.target_observation, bytes)
            or not self.target_observation
        ):
            raise VerificationBoundaryError(
                "DIRECT_CASE_EVIDENCE_INVALID", "case evidence is malformed"
            )

    def as_record(self) -> dict[str, Any]:
        return {
            "backend": self.backend,
            "case_name": self.case_name,
            "initial_state": direct_rule_initial_state_record(self.initial_state),
            "satisfied_obligations": list(self.satisfied_obligations),
            "passed": self.passed,
            "source_observation": self.source_observation.hex(),
            "target_observation": self.target_observation.hex(),
        }


@dataclass(frozen=True, slots=True)
class DirectRuleMutationEvidence:
    backend: str
    mutation_name: str
    mutation_class: str
    recipe_name: str
    detected: bool

    def __post_init__(self) -> None:
        if (
            self.backend != "direct_rule"
            or not self.mutation_name
            or not self.mutation_class
            or not self.recipe_name
            or not isinstance(self.detected, bool)
        ):
            raise VerificationBoundaryError(
                "DIRECT_MUTATION_EVIDENCE_INVALID", "mutation evidence is malformed"
            )

    def as_record(self) -> dict[str, Any]:
        return {
            "backend": self.backend,
            "mutation_name": self.mutation_name,
            "mutation_class": self.mutation_class,
            "recipe_name": self.recipe_name,
            "detected": self.detected,
        }


@dataclass(frozen=True, slots=True)
class DirectRuleQualificationEvidence:
    backend: str
    specification: DirectRuleQualificationSpecification
    cases: tuple[DirectRuleCaseEvidence, ...]
    mutations: tuple[DirectRuleMutationEvidence, ...]
    replay_orders: tuple[str, ...]
    claimed_promoted: bool

    def __post_init__(self) -> None:
        if (
            self.backend != "direct_rule"
            or not isinstance(self.claimed_promoted, bool)
            or tuple(sorted(set(self.replay_orders))) != self.replay_orders
            or any(item not in {"forward", "reverse"} for item in self.replay_orders)
            or tuple(sorted(self.cases, key=lambda item: item.case_name)) != self.cases
            or tuple(sorted(self.mutations, key=lambda item: item.mutation_name))
            != self.mutations
            or len({item.case_name for item in self.cases}) != len(self.cases)
            or len({item.mutation_name for item in self.mutations})
            != len(self.mutations)
        ):
            raise VerificationBoundaryError(
                "DIRECT_QUALIFICATION_EVIDENCE_INVALID",
                "qualification evidence is malformed",
            )

    def as_record(self) -> dict[str, Any]:
        return {
            "backend": self.backend,
            "specification": self.specification.as_record(),
            "cases": [item.as_record() for item in self.cases],
            "mutations": [item.as_record() for item in self.mutations],
            "replay_orders": list(self.replay_orders),
            "claimed_promoted": self.claimed_promoted,
        }

    @classmethod
    def from_record(
        cls,
        record: object,
        *,
        expected_specification: DirectRuleQualificationSpecification,
    ) -> "DirectRuleQualificationEvidence":
        if (
            not isinstance(record, dict)
            or set(record) != {
                "backend", "specification", "cases", "mutations",
                "replay_orders", "claimed_promoted",
            }
            or record["specification"] != expected_specification.as_record()
            or type(record["claimed_promoted"]) is not bool
            or not isinstance(record["cases"], list)
            or not isinstance(record["mutations"], list)
            or not isinstance(record["replay_orders"], list)
        ):
            raise VerificationBoundaryError(
                "DIRECT_QUALIFICATION_EVIDENCE_INVALID",
                "evidence record does not match its expected specification",
            )
        expected_cases = {
            item.case_name: item for item in expected_specification.cases
        }
        expected_mutations = {
            item.mutation_name: item for item in expected_specification.mutations
        }
        cases: list[DirectRuleCaseEvidence] = []
        for item in record["cases"]:
            if not isinstance(item, dict) or set(item) != {
                "backend", "case_name", "initial_state", "satisfied_obligations",
                "passed", "source_observation", "target_observation",
            } or type(item["passed"]) is not bool:
                raise VerificationBoundaryError(
                    "DIRECT_CASE_EVIDENCE_INVALID", "case evidence record is malformed"
                )
            expected = expected_cases.get(item["case_name"])
            state = direct_rule_initial_state_from_record(item["initial_state"])
            if expected is None or state != expected.initial_state:
                raise VerificationBoundaryError(
                    "DIRECT_CASE_EVIDENCE_INVALID", "case recipe changed"
                )
            try:
                cases.append(
                    DirectRuleCaseEvidence(
                        backend=item["backend"],
                        case_name=item["case_name"],
                        initial_state=state,
                        satisfied_obligations=tuple(item["satisfied_obligations"]),
                        passed=item["passed"],
                        source_observation=bytes.fromhex(item["source_observation"]),
                        target_observation=bytes.fromhex(item["target_observation"]),
                    )
                )
            except (TypeError, ValueError) as error:
                raise VerificationBoundaryError(
                    "DIRECT_CASE_EVIDENCE_INVALID", "case evidence values are malformed"
                ) from error
        mutations: list[DirectRuleMutationEvidence] = []
        for item in record["mutations"]:
            if not isinstance(item, dict) or set(item) != {
                "backend", "mutation_name", "mutation_class", "recipe_name", "detected"
            } or type(item["detected"]) is not bool:
                raise VerificationBoundaryError(
                    "DIRECT_MUTATION_EVIDENCE_INVALID",
                    "mutation evidence record is malformed",
                )
            expected = expected_mutations.get(item["mutation_name"])
            if expected is None:
                raise VerificationBoundaryError(
                    "DIRECT_MUTATION_EVIDENCE_INVALID", "mutation is unexpected"
                )
            mutations.append(
                DirectRuleMutationEvidence(
                    backend=item["backend"],
                    mutation_name=item["mutation_name"],
                    mutation_class=item["mutation_class"],
                    recipe_name=item["recipe_name"],
                    detected=item["detected"],
                )
            )
        return cls(
            backend=record["backend"],
            specification=expected_specification,
            cases=tuple(cases),
            mutations=tuple(mutations),
            replay_orders=tuple(record["replay_orders"]),
            claimed_promoted=record["claimed_promoted"],
        )

@dataclass(frozen=True, slots=True)
class RuleVerificationBindingRecord:
    boundary: RuleVerificationBoundary

    def as_record(self) -> dict[str, Any]:
        boundary = self.boundary
        return {
            "schema_version": 1,
            "kind": "direct_rule_verification_binding",
            "source_image": _source_image_record(boundary.source_image),
            "source_region": _source_region_record(boundary.source_region),
            "target": _target_record(boundary.target),
            "assembler_configuration": boundary.assembler_configuration.as_record(),
            "producer": {
                "packet": _json_value(boundary.packet_record),
                "plan": _json_value(boundary.plan_record),
                "result": _json_value(boundary.result_record),
                "manifest": _json_value(boundary.manifest_record),
            },
            "object_report": _json_value(boundary.object_report_record),
        }

    @classmethod
    def from_record(cls, value: object) -> "RuleVerificationBindingRecord":
        if not isinstance(value, dict) or set(value) != {
            "schema_version",
            "kind",
            "source_image",
            "source_region",
            "target",
            "assembler_configuration",
            "producer",
            "object_report",
        }:
            raise VerificationBoundaryError(
                "DIRECT_BINDING_RECORD_INVALID", "binding record shape is invalid"
            )
        if (
            value.get("schema_version") != 1
            or value.get("kind") != "direct_rule_verification_binding"
            or not isinstance(value.get("producer"), dict)
        ):
            raise VerificationBoundaryError(
                "DIRECT_BINDING_RECORD_INVALID", "binding record header is invalid"
            )
        producer = value["producer"]
        if set(producer) != {"packet", "plan", "result", "manifest"}:
            raise VerificationBoundaryError(
                "DIRECT_BINDING_RECORD_INVALID", "producer record is incomplete"
            )
        boundary = RuleVerificationBoundary(
            source_image=_source_image_from_record(value["source_image"]),
            source_region=_source_region_from_record(value["source_region"]),
            target=_target_from_record(value["target"]),
            assembler_configuration=RuleAssemblerConfiguration.from_record(
                value["assembler_configuration"]
            ),
            packet_record=_canonical_bytes(producer["packet"]),
            plan_record=_canonical_bytes(producer["plan"]),
            result_record=_canonical_bytes(producer["result"]),
            manifest_record=_canonical_bytes(producer["manifest"]),
            object_report_record=_canonical_bytes(value["object_report"]),
        )
        report = _json_value(boundary.object_report_record)
        if not isinstance(report, dict) or report.get("status") != "passed":
            raise VerificationBoundaryError(
                "DIRECT_OBJECT_RECORD_INVALID", "stored object facts did not pass"
            )
        return cls(boundary)


class RuleVerificationBoundaryAdapter:
    """Own assembly, object inspection, and one immutable direct-rule snapshot."""

    def __init__(self, assembler: Assembler) -> None:
        self.assembler_configuration = RuleAssemblerConfiguration.snapshot(assembler)

    def bind(
        self,
        *,
        source_elf: Path,
        request: EngineRequest,
        result: EngineResult,
        manifest: dict[str, Any],
        engine: RuleTranslationEngine,
    ) -> RuleVerificationBoundary:
        packet = _json_snapshot(request.packet)
        plan = _json_snapshot(request.function_plan)
        module_context = _json_snapshot(request.module_context)
        layout_facts = _json_snapshot(request.layout_facts)
        manifest_snapshot = _json_snapshot(manifest)
        result_snapshot = _result_from_record(_result_record(result))
        engine_identity = _json_snapshot(engine.identity())
        if not engine.retain_target_maps or engine.version != RULE_ENGINE_VERSION:
            raise VerificationBoundaryError(
                "DIRECT_ENGINE_CONFIGURATION", "mapped current rule engine is required"
            )
        if engine_identity.get("configuration") != {"retain_target_maps": True}:
            raise VerificationBoundaryError(
                "DIRECT_ENGINE_CONFIGURATION", "map configuration is not identity-bound"
            )
        source_bytes = source_elf.read_bytes()
        source_identity = hashlib.sha256(source_bytes).hexdigest()

        rebuilt_plan = build_function_plan(
            packet=packet,
            related_prototypes=module_context.get("known_prototypes", {}),
            layout_facts=layout_facts,
            target_style=str(request.target_style),
            target=str(request.target),
            route=[str(item) for item in plan.get("route", [])],
            native_ownership=plan.get("native_ownership_contract") or None,
            address_profile=plan.get("address_profile"),
            wide_contract_id=plan.get("wide_contract_id"),
        )
        if (
            rebuilt_plan != plan
            or region_from_plan(plan) != request.region
            or request.address_profile != plan_address_profile(plan)
        ):
            raise VerificationBoundaryError(
                "DIRECT_PLAN_MISMATCH", "function plan does not reconstruct exactly"
            )
        if request.address_profile == "wide_data64" and (
            not isinstance(request.wide_plan, dict)
            or request.wide_plan.get("contract_id") != plan.get("wide_contract_id")
            or request.wide_plan.get("function_id") != packet.get("function_id")
        ):
            raise VerificationBoundaryError(
                "DIRECT_WIDE_CONTRACT_MISMATCH", "wide function lacks its module contract"
            )
        if request.address_profile == "wide_data64" and (
            manifest_snapshot.get("address_profile") != "wide_data64"
            or manifest_snapshot.get("wide_contract_id") != plan.get("wide_contract_id")
        ):
            raise VerificationBoundaryError(
                "DIRECT_WIDE_CONTRACT_MISMATCH", "wide manifest names another module contract"
            )
        frozen_request = EngineRequest(
            packet=packet,
            function_plan=plan,
            region=request.region,
            module_context=module_context,
            layout_facts=layout_facts,
            target_style=str(request.target_style),
            target=str(request.target),
            address_profile=request.address_profile,
            wide_plan=_json_snapshot(request.wide_plan) if request.wide_plan is not None else None,
            prior_attempts=tuple(_json_snapshot(list(request.prior_attempts))),
            verifier_diagnostics=tuple(
                _json_snapshot(list(request.verifier_diagnostics))
            ),
        )
        reproduced = RuleTranslationEngine(retain_target_maps=True).translate(
            frozen_request
        )
        if _result_record(reproduced) != _result_record(result_snapshot):
            raise VerificationBoundaryError(
                "DIRECT_RESULT_MISMATCH", "rule result does not reproduce"
            )
        _validate_producer_contract(
            frozen_request,
            result_snapshot,
            manifest_snapshot,
            engine_identity,
        )
        _validate_direct_admission(packet, plan, result_snapshot)
        wide = request.address_profile == "wide_data64"

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source_snapshot = root / source_elf.name
            source_snapshot.write_bytes(source_bytes)
            extracted, rejected = scan_elf(source_snapshot)
            selected = [item for item in extracted
                        if item.get("function_id") == packet.get("function_id")]
            if rejected or len(selected) != 1 or (not wide and len(extracted) != 1):
                raise VerificationBoundaryError(
                    "DIRECT_SOURCE_RECONSTRUCTION", "source function does not extract exactly"
                )
            _validate_source_packet(packet, selected[0])
            source_image, source_region = _build_source_boundary(
                source_bytes, source_identity, packet, request.region
            )

            assembly_path = root / "translated.S"
            first_object = root / "translated-first.o"
            second_object = root / "translated-second.o"
            assembly_path.write_text(result_snapshot.assembly or "", encoding="utf-8")
            private_assembler = self.assembler_configuration.private_assembler()
            first_errors = private_assembler.assemble(assembly_path, first_object)
            second_errors = private_assembler.assemble(assembly_path, second_object)
            if first_errors or second_errors:
                raise VerificationBoundaryError(
                    "DIRECT_ASSEMBLY_FAILED", "adapter-owned assembly failed"
                )
            first_bytes = first_object.read_bytes()
            if first_bytes != second_object.read_bytes():
                raise VerificationBoundaryError(
                    "DIRECT_ASSEMBLY_NONDETERMINISTIC", "repeated object bytes differ"
                )
            prototype = module_context.get("known_prototypes", {}).get(
                str(packet["symbol"]).split("@", 1)[0], {}
            )
            report, diagnostics = inspect_function_object(
                first_object,
                symbol=str(packet["symbol"]),
                source_calls=list(packet.get("calls", [])),
                source_globals=list(packet.get("global_references", [])),
                prototype=prototype,
                known_prototypes=module_context.get("known_prototypes", {}),
                wide_contract={
                    "site_maps": result_snapshot.metadata.get("wide_site_maps"),
                    "frame_contract": result_snapshot.metadata.get("wide_frame_contract"),
                    "packet": packet,
                    "layouts": {"ledger_version": 3, "object_families": layout_facts},
                    "call_edges": request.wide_plan.get("call_edges", []),
                } if wide else None,
            )
            if (
                report.get("status") != "passed"
                or any(item.severity == "error" for item in diagnostics)
                or (report.get("relocations") and not wide)
                or first_object.read_bytes() != first_bytes
            ):
                raise VerificationBoundaryError(
                    "DIRECT_OBJECT_VALIDATION", "adapter-owned object did not pass"
                )
            report = {
                **report, "object": "adapter-owned-object",
                **({"address_profile": "wide_data64",
                    "wide_contract_id": plan["wide_contract_id"]} if wide else {}),
            }
            target_bytes, mappings = _resolve_target_maps(
                first_bytes,
                symbol=str(packet["symbol"]),
                declarations=result_snapshot.metadata.get("target_maps"),
                region_id=request.region.region_id,
                source_ids=request.region.instruction_ids,
                decoded=report.get("instructions"),
            )

        memory_requirements, fault_exits = (
            _wide_memory_contract(packet, plan, mappings,
                                  result_snapshot.metadata["wide_site_maps"])
            if wide else _memory_contract(
                packet, plan, mappings,
                request.module_context.get("known_prototypes", {}),
            )
        )
        if wide and any(item.get("addend", 0) != 0
                        for item in report.get("relocations", [])):
            raise VerificationBoundaryError(
                "DIRECT_WIDE_RELOCATION_UNSUPPORTED", "wide relocation has an addend"
            )
        relocation_requirements = tuple(
            RelocationRequirement(
                int(item["function_offset"]), str(item["type"]), item.get("symbol")
            )
            for item in report.get("relocations", [])
        ) if wide else ()
        runtime_requirements = tuple(
            RuntimeRequirement(
                str(item["runtime_symbol"]), str(item["runtime_contract_id"])
            )
            for item in sorted(request.wide_plan.get("call_adapters", []),
                               key=lambda item: str(item["target"]))
            if "runtime_symbol" in item and "runtime_contract_id" in item
        ) if wide else ()
        wide_pointer_registers = (
            _wide_pointer_registers(
                packet, request.wide_plan, layout_facts,
                module_context.get("known_prototypes", {}),
            ) if wide else ()
        )
        config_label = _canonical_text(self.assembler_configuration.as_record())
        validation_label = _canonical_text(
            {
                "adapter": DIRECT_RULE_ADAPTER_VERSION,
                "assembler": self.assembler_configuration.as_record(),
                "function": packet["function_id"],
                "instructions": report.get("instructions", []),
                "relocations": report.get("relocations", []),
                "calls": report.get("calls", []),
                "globals": report.get("global_references", []),
                **({
                    "wide_contract_id": plan["wide_contract_id"],
                    "layout_facts": layout_facts,
                    "site_maps": result_snapshot.metadata["wide_site_maps"],
                    "frame_contract": result_snapshot.metadata["wide_frame_contract"],
                    "wide_plan": request.wide_plan,
                    "pointer_registers": wide_pointer_registers,
                } if wide else {}),
            }
        )
        target = FrozenTarget.create(
            source_artifact_identity=source_identity,
            source_region_id=request.region.region_id,
            source_instruction_ids=request.region.instruction_ids,
            backend_label="direct-rule-aarch64",
            compatibility_labels=(
                DIRECT_RULE_ADAPTER_VERSION,
                DIRECT_RULE_EXECUTOR_VERSION,
                DIRECT_RULE_SOURCE_EXECUTOR_VERSION,
                DIRECT_RULE_TARGET_EXECUTOR_VERSION,
                config_label,
                *((plan_address_profile(plan),) if "address_profile" in plan else ()),
            ),
            target_bytes=target_bytes,
            executable_ranges=(ByteRange(0, len(target_bytes)),),
            region_mappings=mappings,
            entries=(TargetEntry("entry", 0),),
            exits=(TypedExit("return", "function_return", len(target_bytes)), *fault_exits),
            abi=AbiDeclaration(
                "AAPCS64",
                16,
                request.region.entry_state,
                request.region.exit_state,
            ),
            state_projection=direct_rule_state_projection(),
            memory_requirements=memory_requirements,
            relocation_requirements=relocation_requirements,
            runtime_requirements=runtime_requirements,
            executor_identity=DIRECT_RULE_TARGET_EXECUTOR_VERSION,
            artifact_identity=str(manifest_snapshot["engine_result_id"]),
            validation_identity=validation_label,
        )
        validate_verification_boundary(source_image, source_region, target)
        return RuleVerificationBoundary(
            source_image=source_image,
            source_region=source_region,
            target=target,
            assembler_configuration=self.assembler_configuration,
            packet_record=_canonical_bytes(packet),
            plan_record=_canonical_bytes(plan),
            result_record=_canonical_bytes(_result_record(result_snapshot)),
            manifest_record=_canonical_bytes(manifest_snapshot),
            object_report_record=_canonical_bytes(report),
        )

    def persist(
        self, artifact_dir: Path, boundary: RuleVerificationBoundary
    ) -> Path:
        if boundary.assembler_configuration != self.assembler_configuration:
            raise VerificationBoundaryError(
                "DIRECT_ASSEMBLER_MISMATCH", "binding uses another assembler"
            )
        packet = _json_value(boundary.packet_record)
        return write_rule_verification_binding(
            artifact_dir,
            function_id=str(packet["function_id"]),
            record=RuleVerificationBindingRecord(boundary).as_record(),
        )

    def execution_request(
        self,
        boundary: RuleVerificationBoundary,
        initial_state: DirectRuleInitialState,
    ) -> ExecutionRequest:
        if boundary.assembler_configuration != self.assembler_configuration:
            raise VerificationBoundaryError(
                "DIRECT_ASSEMBLER_MISMATCH", "binding uses another assembler"
            )
        if "wide_data64" in boundary.target.compatibility_labels:
            raise VerificationBoundaryError(
                "DIRECT_WIDE_EXECUTION_UNAVAILABLE",
                "wide logical state and runtime replay are not yet bound",
            )
        _validate_initial_memory_shape(boundary, initial_state)
        return ExecutionRequest(
            source_image=boundary.source_image,
            source_region=boundary.source_region,
            target=boundary.target,
            entry_id="entry",
            initial_state=initial_state,
            initial_projection=direct_rule_initial_projection(
                boundary, initial_state
            ),
            runtime_bindings=(),
            source_executor_identity=DIRECT_RULE_SOURCE_EXECUTOR_VERSION,
        )

    def load(
        self,
        path: Path,
        *,
        source_elf: Path,
        request: EngineRequest,
        result: EngineResult,
        manifest: dict[str, Any],
        engine: RuleTranslationEngine,
        reproduce: bool = False,
    ) -> RuleVerificationBoundary:
        record = RuleVerificationBindingRecord.from_record(
            read_rule_verification_binding(path)
        )
        boundary = record.boundary
        if (
            boundary.assembler_configuration != self.assembler_configuration
            or boundary.source_image.artifact_identity
            != hashlib.sha256(source_elf.read_bytes()).hexdigest()
            or boundary.packet_record != _canonical_bytes(request.packet)
            or boundary.plan_record != _canonical_bytes(request.function_plan)
            or boundary.result_record != _canonical_bytes(_result_record(result))
            or boundary.manifest_record != _canonical_bytes(manifest)
            or (
                request.address_profile == "wide_data64"
                and (
                    json.loads(boundary.target.validation_identity).get("wide_plan")
                    != request.wide_plan
                    or json.loads(boundary.target.validation_identity).get("layout_facts")
                    != request.layout_facts
                )
            )
            or engine.identity().get("configuration")
            != {"retain_target_maps": True}
        ):
            raise VerificationBoundaryError(
                "DIRECT_BINDING_EXPECTATION_MISMATCH",
                "persisted binding disagrees with expected inputs",
            )
        if reproduce:
            rebuilt = self.bind(
                source_elf=source_elf,
                request=request,
                result=result,
                manifest=manifest,
                engine=engine,
            )
            if RuleVerificationBindingRecord(rebuilt).as_record() != record.as_record():
                raise VerificationBoundaryError(
                    "DIRECT_BINDING_REPRODUCTION", "reassembled binding differs"
                )
        return boundary


def direct_rule_state_projection() -> StateProjectionDeclaration:
    names = (
        *(f"guest_r{index}" for index in range(13)),
        "nzcv",
        "stack_contract",
        "callee_saved",
        "memory",
        "completed_memory_effects",
        "outcome",
    )
    return StateProjectionDeclaration(
        tuple(
            StateComponentDeclaration(name, StateComponentClass.ARCHITECTURAL)
            for name in names
        )
    )


def direct_rule_initial_projection(
    boundary: RuleVerificationBoundary,
    state: DirectRuleInitialState,
) -> ProjectedState:
    memory = tuple(
        (item.name, item.start, item.data, item.permissions, item.memory_size)
        for item in state.memory_regions
    )
    values: tuple[object, ...] = (
        *state.registers,
        state.nzcv,
        0,
        True,
        memory,
        (),
        ("entry", boundary.target.entries[0].entry_id),
    )
    return ProjectedState(
        tuple(
            ProjectedStateComponent(
                declaration.name,
                declaration.classification,
                value,
            )
            for declaration, value in zip(
                boundary.target.state_projection.components,
                values,
                strict=True,
            )
        )
    )


def _validate_initial_memory_shape(
    boundary: RuleVerificationBoundary,
    state: DirectRuleInitialState,
) -> None:
    ranges = sorted(
        (
            item.start,
            item.start + int(item.memory_size or 0),
        )
        for item in state.memory_regions
    )
    if any(
        start % 0x1000 or end % 0x1000
        for start, end in ranges
    ) or any(left[1] > right[0] for left, right in zip(ranges, ranges[1:])):
        raise VerificationBoundaryError(
            "DIRECT_MEMORY_RECIPE_UNSUPPORTED",
            "data mappings must be aligned and nonoverlapping",
        )
    for requirement in boundary.target.memory_requirements:
        parts = requirement.contract_label.split(":")
        if (
            len(parts) != 4
            or parts[0] != "source-base-plus-constant"
            or parts[1] not in {f"r{index}" for index in range(13)}
        ):
            raise VerificationBoundaryError(
                "DIRECT_MEMORY_RECIPE_UNSUPPORTED",
                "memory requirement has an unsupported address equation",
            )
        try:
            displacement = int(parts[2])
            width = int(parts[3])
        except ValueError as error:
            raise VerificationBoundaryError(
                "DIRECT_MEMORY_RECIPE_UNSUPPORTED",
                "memory requirement address values are malformed",
            ) from error
        address = (state.registers[int(parts[1][1:])] + displacement) & 0xFFFFFFFF
        if (
            width not in {1, 2, 4}
            or address % width
            or address // 0x1000 != (address + width - 1) // 0x1000
        ):
            raise VerificationBoundaryError(
                "DIRECT_MEMORY_RECIPE_UNSUPPORTED",
                "memory recipe is unaligned or crosses a page",
            )


def _validate_producer_contract(
    request: EngineRequest,
    result: EngineResult,
    manifest: dict[str, Any],
    engine_identity: dict[str, Any],
) -> None:
    prototypes = request.module_context.get("known_prototypes", {})
    related_prototypes = {
        normalized: prototypes[normalized]
        for name in [request.packet["symbol"], *request.packet.get("calls", [])]
        if (normalized := str(name).split("@", 1)[0]) in prototypes
    }
    lowerings = request.module_context.get("import_lowerings", {})
    related_lowerings = {
        normalized: lowerings[normalized]
        for name in request.packet.get("calls", [])
        if (normalized := str(name).split("@", 1)[0]) in lowerings
    }
    function_id = str(request.packet["function_id"])
    function_evidence = lambda value: (
        value[function_id]
        if isinstance(value, dict) and function_id in value
        else value
    )
    source_body = {
            "packet": request.packet,
            "function_plan": request.function_plan,
            "layout_facts": request.layout_facts,
            "known_prototypes": related_prototypes,
            "import_lowerings": related_lowerings,
            "behavior_differences": function_evidence(
                request.module_context.get("behavior_differences")
            ),
            "mproj_evidence": function_evidence(
                request.module_context.get("mproj_evidence")
            ),
            "target_style": request.target_style,
            "target": request.target,
            "translation_route": request.function_plan.get("route"),
            "engines": [engine_identity],
            "cache_contract_version": TRANSLATION_CACHE_CONTRACT_VERSION,
        }
    if "address_profile" in request.function_plan:
        source_body["address_profile"] = plan_address_profile(request.function_plan)
    expected_source_digest = stable_digest(source_body)
    output_digest = stable_digest(
        {
            "status": result.status,
            "assembly": result.assembly,
            "analysis": result.analysis,
            "metadata": result.metadata,
            "diagnostics": result.diagnostics,
        }
    )
    attempts = manifest.get("engine_attempts")
    matches = (
        [
            item
            for item in attempts
            if isinstance(item, dict)
            and item.get("output_digest") == output_digest
            and item.get("region_id") == request.region.region_id
            and item.get("engine") == "rules"
            and item.get("status") == "translated"
        ]
        if isinstance(attempts, list)
        else []
    )
    if len(matches) != 1:
        raise VerificationBoundaryError(
            "DIRECT_RESULT_IDENTITY", "manifest has no unique matching rule attempt"
        )
    attempt = matches[0]
    attempt_id = attempt.get("attempt_id")
    expected_result_id = (
        "result-"
        + stable_digest({"attempt_id": attempt_id, "output_digest": output_digest})[:20]
        if isinstance(attempt_id, str)
        else None
    )
    if (
        result.status != "translated"
        or result.assembly is None
        or manifest.get("status") not in {"translated", "verified"}
        or manifest.get("function_id") != request.packet.get("function_id")
        or manifest.get("source_digest") != expected_source_digest
        or manifest.get("function_plan_id") != request.function_plan.get("plan_id")
        or manifest.get("region_ids") != [request.region.region_id]
        or manifest.get("engine") != engine_identity
        or manifest.get("engine_route") != request.function_plan.get("route")
        or manifest.get("target") != request.function_plan.get("target")
        and manifest.get("target")
        != {
            "triple": request.target,
            "style": request.target_style,
        }
        or manifest.get("model_metadata") != result.metadata
        or manifest.get("analysis") != result.analysis
        or manifest.get("engine_result_id") != expected_result_id
        or attempt.get("result_id") != expected_result_id
        or attempt.get("engine_version") != RULE_ENGINE_VERSION
        or attempt.get("kind") != "whole_function"
    ):
        raise VerificationBoundaryError(
            "DIRECT_PRODUCER_MISMATCH", "producer records do not bind one rule result"
        )


def _validate_direct_admission(
    packet: dict[str, Any], plan: dict[str, Any], result: EngineResult
) -> None:
    ownership = plan.get("native_ownership_contract") or {}
    rules = result.metadata.get("matched_rules")
    wide = plan_address_profile(plan) == "wide_data64"
    allowed_prefixes = (
        "scalar.",
        "flags.",
        "control.",
        "predicate.",
        "memory.",
        "return.",
        *(("wide.",) if wide else ()),
    )
    if wide and (
        not isinstance(plan.get("wide_contract_id"), str)
        or not plan["wide_contract_id"]
        or not isinstance(result.metadata.get("wide_site_maps"), list)
        or result.metadata.get("wide_contract_id") != plan["wide_contract_id"]
        or len(result.metadata["wide_site_maps"]) != len(packet.get("instructions", []))
        or not isinstance(result.metadata.get("wide_frame_contract"), dict)
    ):
        raise VerificationBoundaryError(
            "DIRECT_WIDE_CONTRACT_MISMATCH", "wide target site or frame contract is missing"
        )
    if (
        result.metadata.get("rule_set") != RULE_ENGINE_VERSION
        or result.metadata.get("deterministic") is not True
        or result.metadata.get("assembly_kind") != "complete_function"
        or result.metadata.get("boundary_contract")
        != {
            "entry_state": region_from_plan(plan).entry_state,
            "exit_state": region_from_plan(plan).exit_state,
        }
        or not isinstance(rules, list)
        or len(rules) != len(plan.get("instructions", []))
        or not all(
            isinstance(item, dict)
            and str(item.get("rule_id", "")).startswith(allowed_prefixes)
            for item in rules
        )
        or not isinstance(result.metadata.get("target_maps"), list)
        or not result.metadata["target_maps"]
        or (packet.get("calls") and not wide)
        or (packet.get("global_references") and not wide)
        or packet.get("has_indirect_control_flow")
        or packet.get("has_switch")
        or packet.get("has_simd")
        or ownership
        or any(
            normalize_rule_mnemonic(str(item.get("mnemonic", "")))
            in {"push", "pop"}
            or any(
                isinstance(operand, dict)
                and operand.get("type") == "memory"
                and str(operand.get("base", "")).lower() == "sp"
                for operand in item.get("operands", [])
            )
            for item in packet.get("instructions", [])
        )
    ):
        raise VerificationBoundaryError(
            "DIRECT_ADMISSION_UNSUPPORTED", "function is outside direct pilot admission"
        )
    expected_matches = [
        {
            "instruction_id": plan_item.get("instruction_id"),
            "source_offset": plan_item.get("offset"),
            "source_mnemonic": normalize_rule_mnemonic(
                str(source_item.get("mnemonic", ""))
            ),
        }
        for plan_item, source_item in zip(
            plan.get("instructions", []),
            packet.get("instructions", []),
            strict=True,
        )
    ]
    actual_matches = [
        {
            key: item.get(key)
            for key in ("instruction_id", "source_offset", "source_mnemonic")
        }
        for item in rules
    ]
    if actual_matches != expected_matches:
        raise VerificationBoundaryError(
            "DIRECT_MATCHED_RULE_MISMATCH",
            "matched rules changed source IDs, order, offsets, or mnemonics",
        )
    entries = packet.get("extraction_evidence", {}).get("ownership", {}).get(
        "entries", []
    )
    if (
        not isinstance(entries, list)
        or len(entries) != 1
        or entries[0].get("offset") != 0
        or entries[0].get("kind") != "primary_function_entry"
    ):
        raise VerificationBoundaryError(
            "DIRECT_ENTRY_UNSUPPORTED", "function lacks one ordinary source entry"
        )
    for instruction in packet.get("instructions", []):
        mnemonic = normalize_rule_mnemonic(str(instruction.get("mnemonic", "")))
        if mnemonic in {"b", "bx", "cbz", "cbnz"} or mnemonic.startswith("b"):
            continue
        if any(
            isinstance(operand, dict)
            and operand.get("type") == "register"
            and str(operand.get("name", "")).lower() == "pc"
            for operand in instruction.get("operands", [])
        ):
            raise VerificationBoundaryError(
                "DIRECT_PC_AS_DATA", "source uses PC as architectural data"
            )


def _validate_source_packet(expected: dict[str, Any], actual: dict[str, Any]) -> None:
    ignored = {"classification", "has_variadic_call"}
    expected_view = {key: value for key, value in expected.items() if key not in ignored}
    actual_view = {key: value for key, value in actual.items() if key not in ignored}
    if expected_view != actual_view:
        raise VerificationBoundaryError(
            "DIRECT_SOURCE_RECONSTRUCTION", "canonical packet disagrees with source bytes"
        )


def _build_source_boundary(
    source_bytes: bytes,
    source_identity: str,
    packet: dict[str, Any],
    region: TranslationRegion,
) -> tuple[SourceImage, SourceRegion]:
    with io.BytesIO(source_bytes) as stream:
        elf = ELFFile(stream)
        if (
            elf.elfclass != 32
            or not elf.little_endian
            or str(elf.header["e_machine"]) != "EM_ARM"
            or str(elf.header["e_type"]) != "ET_REL"
        ):
            raise VerificationBoundaryError(
                "DIRECT_SOURCE_ELF_INVALID", "source must be little-endian ELF32 ARM ET_REL"
            )
        boundary = packet.get("extraction_evidence", {}).get("boundary")
        if not isinstance(boundary, dict):
            raise VerificationBoundaryError(
                "DIRECT_SOURCE_BOUNDARY", "extraction boundary is missing"
            )
        section_index = boundary.get("section_index")
        section_offset = boundary.get("section_offset")
        size = boundary.get("size")
        if not all(isinstance(item, int) for item in (section_index, section_offset, size)):
            raise VerificationBoundaryError(
                "DIRECT_SOURCE_BOUNDARY", "extraction boundary values are malformed"
            )
        section = elf.get_section(section_index)
        assert isinstance(section_offset, int) and isinstance(size, int)
        if (
            section is None
            or section.name != packet.get("section")
            or section_offset < 0
            or size <= 0
            or section_offset + size > int(section["sh_size"])
            or region.start_offset != 0
            or region.end_offset != size
            or packet.get("code_size") != size
        ):
            raise VerificationBoundaryError(
                "DIRECT_SOURCE_BOUNDARY", "extraction boundary contradicts source ELF"
            )
        code = section.data()[section_offset : section_offset + size]

    decoder = packet.get("extraction_evidence", {}).get("decoder_contract")
    proof = packet.get("extraction_evidence", {}).get("entry_mode_proof")
    source_isa = str(packet.get("source_isa", ""))
    expected_mode = "arm" if source_isa == "arm" else "thumb"
    if (
        source_isa not in {"arm", "thumb1", "thumb2"}
        or not isinstance(decoder, dict)
        or decoder.get("admitted") is not True
        or decoder.get("isa_state") != expected_mode
        or not isinstance(proof, dict)
        or proof.get("method") != "independent_isa_state_evidence_v3"
        or proof.get("selected_mode") != expected_mode
        or proof.get("decoder_used_to_choose_mode") is not False
    ):
        raise VerificationBoundaryError(
            "DIRECT_SOURCE_ISA_PROOF", "source ISA state lacks independent proof"
        )
    alignment = 4 if source_isa == "arm" else 2
    instructions = tuple(
        SourceInstructionRange(
            str(instruction_id),
            ByteRange(int(item["offset"]), int(item["offset"]) + int(item["size"])),
            alignment,
            source_isa,
        )
        for instruction_id, item in zip(
            region.instruction_ids, packet.get("instructions", []), strict=True
        )
    )
    cursor = 0
    for item in instructions:
        if item.byte_range.start != cursor:
            raise VerificationBoundaryError(
                "DIRECT_SOURCE_COVER", "source instructions are not contiguous"
            )
        cursor = item.byte_range.end
    if cursor != size:
        raise VerificationBoundaryError(
            "DIRECT_SOURCE_COVER", "source instructions do not cover the function"
        )
    source_image = SourceImage(
        artifact_identity=source_identity,
        architecture=f"elf32-arm-{source_isa}-little",
        regions=(
            MappedImageRegion(
                "source-function",
                0,
                bytes(code),
                ("read", "execute"),
            ),
        ),
    )
    return source_image, SourceRegion(region, instructions)


def _resolve_target_maps(
    object_bytes: bytes,
    *,
    symbol: str,
    declarations: object,
    region_id: str,
    source_ids: tuple[str, ...],
    decoded: object,
) -> tuple[bytes, tuple[RegionMapping, ...]]:
    """Compatibility wrapper around the backend-neutral map resolver."""

    return resolve_target_maps(
        object_bytes,
        symbol=symbol,
        declarations=declarations,
        region_id=region_id,
        source_ids=source_ids,
        decoded=decoded,
        error_prefix="DIRECT_TARGET",
    )


def _wide_memory_contract(
    packet: dict[str, Any],
    plan: dict[str, Any],
    mappings: tuple[RegionMapping, ...],
    site_maps: list[dict[str, Any]],
) -> tuple[tuple[MemoryRequirement, ...], tuple[TypedExit, ...]]:
    ids = {
        int(item["offset"]): str(item["instruction_id"])
        for item in plan["instructions"]
    }
    mapping_by_id = {
        source_id: mapping
        for mapping in mappings
        for source_id in mapping.source_instruction_ids
    }
    instruction_by_offset = {
        item["offset"]: item for item in packet["instructions"]
    }
    requirements: list[MemoryRequirement] = []
    exits: list[TypedExit] = []
    for site in site_maps:
        source_id = ids.get(site.get("source_offset"))
        mapping = mapping_by_id.get(source_id or "")
        padding = site.get("padding_contract")
        if padding is not None:
            if (not isinstance(padding, dict) or mapping is None
                    or not isinstance(padding.get("object_family"), str)
                    or type(padding.get("element_count")) is not int
                    or type(padding.get("target_stride")) is not int):
                raise VerificationBoundaryError(
                    "DIRECT_WIDE_MEMORY_CONTRACT", "padding has no mapped allocation owner"
                )
            requirements.append(MemoryRequirement(
                f"padding:{source_id}", ("write",), None,
                f"wide-padding:{padding['object_family']}:"
                f"{padding['element_count']}:{padding['target_stride']}",
            ))
            exits.append(TypedExit(
                f"fault:padding:{source_id}", "memory_fault",
                mapping.target_range.start,
            ))
        memory = site.get("memory_contract")
        if memory is None:
            continue
        family = site.get("object_families")
        instruction = instruction_by_offset.get(site.get("source_offset"))
        if (not isinstance(memory, dict) or mapping is None
                or not isinstance(family, list)
                or memory.get("object_family") not in family
                or instruction is None
                or instruction.get("mnemonic") not in {"ldr", "str"}
                or memory.get("role") not in {"pointer", "signed_integer",
                                               "unsigned_integer", "size"}
                or type(memory.get("source_layout_offset")) is not int
                or type(memory.get("target_offset")) is not int):
            raise VerificationBoundaryError(
                "DIRECT_WIDE_MEMORY_CONTRACT", "wide memory site has no exact layout owner"
            )
        direction = "read" if instruction["mnemonic"] == "ldr" else "write"
        requirements.append(LogicalMemoryRequirement(
            requirement_id=f"memory:{source_id}", permissions=(direction,),
            byte_range=None,
            contract_label=(f"wide-layout:{memory['object_family']}:"
                            f"{memory['role']}:{memory['source_layout_offset']}:"
                            f"{memory['target_offset']}:"
                            f"{('field' if memory.get('target_stride') is None else 'array-' + str(memory['target_stride']))}"),
            logical_family=str(memory["object_family"]),
            logical_range=ByteRange(
                int(memory["source_layout_offset"]),
                int(memory["source_layout_offset"]) + 4,
            ),
        ))
        exits.append(TypedExit(
            f"fault:{source_id}", "memory_fault", mapping.target_range.start,
        ))
    return tuple(requirements), tuple(exits)


def _wide_pointer_registers(
    packet: dict[str, Any], wide_plan: object, layout_facts: list[dict[str, Any]],
    prototypes: object,
) -> dict[str, list[int]]:
    """Freeze exact entry and return roles from deterministic wide dataflow."""

    if not isinstance(wide_plan, dict) or not isinstance(prototypes, dict):
        raise VerificationBoundaryError(
            "DIRECT_WIDE_CONTRACT_MISMATCH", "pointer role inputs are malformed"
        )
    from .rule_wide import _prototype, _role_states, _site_index

    instructions = packet.get("instructions", [])
    if not isinstance(instructions, list) or not instructions:
        raise VerificationBoundaryError(
            "DIRECT_WIDE_CONTRACT_MISMATCH", "wide function has no role states"
        )
    by_offset = {int(item["offset"]): item for item in instructions}
    sites = _site_index(wide_plan, packet, by_offset)
    layouts = {str(item["object_family"]): item for item in layout_facts}
    own = _prototype(prototypes, str(packet["symbol"]).split("@", 1)[0])
    states = _role_states(instructions, sites, layouts, prototypes, own)

    def pointer_indexes(state: dict[str, str]) -> list[int]:
        return sorted(
            int(name[1:]) for name, role in state.items()
            if role == "pointer" and name in {f"r{index}" for index in range(13)}
        )

    entry = pointer_indexes(states[min(states)])
    returns = [
        pointer_indexes(states[int(item["offset"])])
        for item in instructions
        if normalize_rule_mnemonic(str(item.get("mnemonic", ""))) == "bx"
    ]
    if not returns or any(value != returns[0] for value in returns[1:]):
        raise VerificationBoundaryError(
            "DIRECT_WIDE_CONTRACT_MISMATCH", "return pointer roles are ambiguous"
        )
    return {"entry": entry, "exit": returns[0]}


def _memory_contract(
    packet: dict[str, Any],
    plan: dict[str, Any],
    mappings: tuple[RegionMapping, ...],
    known_prototypes: object,
) -> tuple[tuple[MemoryRequirement, ...], tuple[TypedExit, ...]]:
    id_by_offset = {
        int(item["offset"]): str(item["instruction_id"])
        for item in plan.get("instructions", [])
    }
    map_by_source = {
        source_id: mapping
        for mapping in mappings
        for source_id in mapping.source_instruction_ids
    }
    requirements: list[MemoryRequirement] = []
    exits: list[TypedExit] = []
    symbol = str(packet.get("symbol", "")).split("@", 1)[0]
    prototype = (
        known_prototypes.get(symbol)
        if isinstance(known_prototypes, dict)
        else None
    )
    arguments = prototype.get("arguments") if isinstance(prototype, dict) else None
    for item in packet.get("memory_accesses", []):
        if not isinstance(item, dict):
            raise VerificationBoundaryError(
                "DIRECT_MEMORY_EVIDENCE", "memory evidence is malformed"
            )
        source_id = id_by_offset.get(int(item.get("instruction_offset", -1)))
        direction = item.get("direction")
        mapping = map_by_source.get(source_id or "")
        base = str(item.get("base", "")).lower()
        base_index = int(base[1:]) if base in {f"r{index}" for index in range(4)} else -1
        displacement = item.get("offset")
        width = item.get("width")
        pointer_role = (
            arguments[base_index].get("role")
            if isinstance(arguments, list)
            and 0 <= base_index < len(arguments)
            and isinstance(arguments[base_index], dict)
            else None
        )
        if (
            source_id is None
            or direction not in {"read", "write"}
            or mapping is None
            or pointer_role != "pointer"
            or item.get("index") is not None
            or item.get("writeback") is not False
            or not isinstance(displacement, int)
            or not isinstance(width, int)
            or width not in {1, 2, 4}
        ):
            raise VerificationBoundaryError(
                "DIRECT_MEMORY_EVIDENCE", "memory evidence lacks one mapped owner"
            )
        requirements.append(
            MemoryRequirement(
                f"memory:{source_id}",
                (str(direction),),  # type: ignore[arg-type]
                None,
                f"source-base-plus-constant:{base}:{displacement}:{width}",
            )
        )
        exits.append(
            TypedExit(
                f"fault:{source_id}",
                "memory_fault",
                mapping.target_range.start,
            )
        )
    return tuple(requirements), tuple(exits)


def _result_record(result: EngineResult) -> dict[str, Any]:
    return {
        "status": result.status,
        "assembly": result.assembly,
        "analysis": _json_snapshot(result.analysis),
        "metadata": _json_snapshot(result.metadata),
        "diagnostics": list(result.diagnostics),
        "repair_attempts": result.repair_attempts,
    }


def _result_from_record(value: dict[str, Any]) -> EngineResult:
    return EngineResult(
        status=value["status"],
        assembly=value.get("assembly"),
        analysis=_json_snapshot(value.get("analysis", {})),
        metadata=_json_snapshot(value.get("metadata", {})),
        diagnostics=[str(item) for item in value.get("diagnostics", [])],
        repair_attempts=int(value.get("repair_attempts", 0)),
    )


def _source_image_record(value: SourceImage) -> dict[str, Any]:
    return {
        "artifact_identity": value.artifact_identity,
        "architecture": value.architecture,
        "regions": [
            {
                "name": item.name,
                "start": item.start,
                "data": item.data.hex(),
                "permissions": list(item.permissions),
                "memory_size": item.memory_size,
            }
            for item in value.regions
        ],
    }


def _source_image_from_record(value: object) -> SourceImage:
    if not isinstance(value, dict) or not isinstance(value.get("regions"), list):
        raise VerificationBoundaryError(
            "DIRECT_BINDING_RECORD_INVALID", "source image record is malformed"
        )
    try:
        regions = tuple(
            MappedImageRegion(
                str(item["name"]),
                int(item["start"]),
                bytes.fromhex(item["data"]),
                tuple(item["permissions"]),
                int(item["memory_size"]),
            )
            for item in value["regions"]
        )
        return SourceImage(
            str(value["artifact_identity"]), str(value["architecture"]), regions
        )
    except (KeyError, TypeError, ValueError) as error:
        raise VerificationBoundaryError(
            "DIRECT_BINDING_RECORD_INVALID", "source image values are malformed"
        ) from error


def _source_region_record(value: SourceRegion) -> dict[str, Any]:
    return {
        "translation_region": value.translation_region.to_dict(),
        "instructions": [
            {
                "instruction_id": item.instruction_id,
                "start": item.byte_range.start,
                "end": item.byte_range.end,
                "alignment": item.alignment,
                "isa_mode": item.isa_mode,
            }
            for item in value.instructions
        ],
    }


def _translation_region_from_record(value: object) -> TranslationRegion:
    if not isinstance(value, dict):
        raise VerificationBoundaryError(
            "DIRECT_BINDING_RECORD_INVALID", "translation region is malformed"
        )
    try:
        return TranslationRegion(
            region_id=str(value["region_id"]),
            kind=str(value["kind"]),  # type: ignore[arg-type]
            instruction_ids=tuple(value["instruction_ids"]),
            start_offset=value["start_offset"],
            end_offset=value["end_offset"],
            entry_state=str(value["entry_state"]),
            exit_state=str(value["exit_state"]),
            safe_boundary_evidence=tuple(value["safe_boundary_evidence"]),
        )
    except (KeyError, TypeError, ValueError) as error:
        raise VerificationBoundaryError(
            "DIRECT_BINDING_RECORD_INVALID", "translation region values are malformed"
        ) from error


def _source_region_from_record(value: object) -> SourceRegion:
    if not isinstance(value, dict) or not isinstance(value.get("instructions"), list):
        raise VerificationBoundaryError(
            "DIRECT_BINDING_RECORD_INVALID", "source region is malformed"
        )
    try:
        return SourceRegion(
            _translation_region_from_record(value["translation_region"]),
            tuple(
                SourceInstructionRange(
                    str(item["instruction_id"]),
                    ByteRange(int(item["start"]), int(item["end"])),
                    int(item["alignment"]),
                    str(item["isa_mode"]),
                )
                for item in value["instructions"]
            ),
        )
    except (KeyError, TypeError, ValueError) as error:
        raise VerificationBoundaryError(
            "DIRECT_BINDING_RECORD_INVALID", "source region values are malformed"
        ) from error


def _target_record(value: FrozenTarget) -> dict[str, Any]:
    return {
        "source_artifact_identity": value.source_artifact_identity,
        "source_region_id": value.source_region_id,
        "source_instruction_ids": list(value.source_instruction_ids),
        "backend_label": value.backend_label,
        "compatibility_labels": list(value.compatibility_labels),
        "target_bytes": value.target_bytes.hex(),
        "executable_ranges": [asdict(item) for item in value.executable_ranges],
        "region_mappings": [
            {
                "mapping_id": item.mapping_id,
                "source_instruction_ids": list(item.source_instruction_ids),
                "target_range": asdict(item.target_range),
            }
            for item in value.region_mappings
        ],
        "entries": [asdict(item) for item in value.entries],
        "exits": [asdict(item) for item in value.exits],
        "abi": asdict(value.abi),
        "state_projection": [
            {"name": item.name, "classification": item.classification.value}
            for item in value.state_projection.components
        ],
        "memory_requirements": [
            {
                "requirement_id": item.requirement_id,
                "permissions": list(item.permissions),
                "byte_range": asdict(item.byte_range) if item.byte_range else None,
                "contract_label": item.contract_label,
                **({
                    "logical_family": item.logical_family,
                    "logical_range": asdict(item.logical_range),
                } if isinstance(item, LogicalMemoryRequirement) else {}),
            }
            for item in value.memory_requirements
        ],
        "relocation_requirements": [asdict(item) for item in value.relocation_requirements],
        "runtime_requirements": [asdict(item) for item in value.runtime_requirements],
        "executor_identity": value.executor_identity,
        "artifact_identity": value.artifact_identity,
        "validation_identity": value.validation_identity,
        "target_identity": value.target_identity,
    }


def _target_from_record(value: object) -> FrozenTarget:
    if not isinstance(value, dict):
        raise VerificationBoundaryError(
            "DIRECT_BINDING_RECORD_INVALID", "target record is malformed"
        )
    try:
        target = FrozenTarget(
            source_artifact_identity=str(value["source_artifact_identity"]),
            source_region_id=str(value["source_region_id"]),
            source_instruction_ids=tuple(value["source_instruction_ids"]),
            backend_label=str(value["backend_label"]),
            compatibility_labels=tuple(value["compatibility_labels"]),
            target_bytes=bytes.fromhex(value["target_bytes"]),
            executable_ranges=tuple(ByteRange(**item) for item in value["executable_ranges"]),
            region_mappings=tuple(
                RegionMapping(
                    item["mapping_id"],
                    tuple(item["source_instruction_ids"]),
                    ByteRange(**item["target_range"]),
                )
                for item in value["region_mappings"]
            ),
            entries=tuple(TargetEntry(**item) for item in value["entries"]),
            exits=tuple(TypedExit(**item) for item in value["exits"]),
            abi=AbiDeclaration(**value["abi"]),
            state_projection=StateProjectionDeclaration(
                tuple(
                    StateComponentDeclaration(
                        item["name"], StateComponentClass(item["classification"])
                    )
                    for item in value["state_projection"]
                )
            ),
            memory_requirements=tuple(
                (LogicalMemoryRequirement(
                    requirement_id=item["requirement_id"],
                    permissions=tuple(item["permissions"]),
                    byte_range=None,
                    contract_label=item["contract_label"],
                    logical_family=item["logical_family"],
                    logical_range=ByteRange(**item["logical_range"]),
                ) if "logical_family" in item else MemoryRequirement(
                    item["requirement_id"], tuple(item["permissions"]),
                    ByteRange(**item["byte_range"]) if item["byte_range"] else None,
                    item["contract_label"],
                ))
                for item in value["memory_requirements"]
            ),
            relocation_requirements=tuple(
                RelocationRequirement(**item)
                for item in value["relocation_requirements"]
            ),
            runtime_requirements=tuple(
                RuntimeRequirement(**item)
                for item in value["runtime_requirements"]
            ),
            executor_identity=str(value["executor_identity"]),
            artifact_identity=str(value["artifact_identity"]),
            validation_identity=str(value["validation_identity"]),
            target_identity=str(value["target_identity"]),
        )
    except VerificationBoundaryError:
        raise
    except (KeyError, TypeError, ValueError) as error:
        raise VerificationBoundaryError(
            "DIRECT_BINDING_RECORD_INVALID", "target values are malformed"
        ) from error
    return target


def _canonical_text(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _canonical_bytes(value: object) -> bytes:
    return _canonical_text(value).encode("ascii")


def _json_snapshot(value: Any) -> Any:
    return json.loads(_canonical_text(value))


def _json_value(value: bytes) -> Any:
    return json.loads(value.decode("ascii"))

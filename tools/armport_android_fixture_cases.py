"""Freeze the deterministic ARM32 Android fixture qualification cases.

The output is bound to one already-fetched capability snapshot.  This tool
does not submit jobs: all local reference cases are constructed and validated
before their request records are written for endpoint qualification.
"""

from __future__ import annotations

import argparse
from dataclasses import replace
import os
import re
from pathlib import Path

from armport.execution_provider import (
    DirectRuleExecutionCaseCodec,
    ExecutionJobRequest,
    ExecutionProviderCapabilities,
    ExecutionProviderError,
    execution_job_request_from_case,
)
from armport.io import read_json, write_json
from armport.remote_executor import ConfiguredExecutionTransport
from armport.rule_verification_adapter import (
    DIRECT_RULE_SOURCE_EXECUTOR_VERSION,
    DirectRuleInitialState,
    RuleAssemblerConfiguration,
    RuleVerificationBoundary,
)
from armport.rule_verification_execution import (
    DirectRuleExecutors,
    DirectRuleObservationConverter,
)
from armport.translation_engine import TranslationRegion
from armport.verification_boundary import (
    AbiDeclaration,
    BoundaryObservationValidator,
    ByteRange,
    ExecutionRequest,
    FrozenTarget,
    MappedImageRegion,
    ProjectedState,
    ProjectedStateComponent,
    RegionMapping,
    SourceImage,
    SourceInstructionRange,
    SourceRegion,
    StateComponentClass,
    StateComponentDeclaration,
    StateProjectionDeclaration,
    TargetEntry,
    TypedExit,
)


PROFILE = "android-arm32-source"
EXECUTOR = "android-arm32-source-v1"
SOURCE_ARCHITECTURE = "elf32-arm-arm-little"
SOURCE_BYTES = bytes.fromhex("010080e21eff2fe1")
SOURCE_ARTIFACT = "android-arm32-fixture-source-v1"
TARGET_ARTIFACT = "android-arm32-fixture-target-binding-v1"
TARGET_VALIDATION = "android-arm32-fixture-target-validation-v1"
TARGET_EXECUTOR = "android-arm32-fixture-nonexecuted-target-v1"
STACK_POINTER = 0x401000
QUALIFICATION_RECIPE_PREFIX = "armport-worker-qualification-v1"

PROJECTION_NAMES = tuple(f"guest_r{index}" for index in range(13)) + (
    "nzcv",
    "stack_contract",
    "callee_saved",
    "memory",
    "completed_memory_effects",
    "outcome",
)


def _boundary(case: ExecutionRequest) -> RuleVerificationBoundary:
    return RuleVerificationBoundary(
        source_image=case.source_image,
        source_region=case.source_region,
        target=case.target,
        assembler_configuration=RuleAssemblerConfiguration(
            arguments=("android-fixture-qualification-reference",),
            kind="qualification-reference",
            resolved_executable="android-fixture-qualification-reference",
            target="qualification-reference",
            sysroot=None,
            version_label="qualification-reference-v1",
        ),
        packet_record=b"{}",
        plan_record=b"{}",
        result_record=b"{}",
        manifest_record=b"{}",
        object_report_record=b"{}",
    )


def _common_boundary() -> tuple[SourceImage, SourceRegion, FrozenTarget]:
    instruction_ids = ("instruction-0", "instruction-1")
    source_image = SourceImage(
        SOURCE_ARTIFACT,
        SOURCE_ARCHITECTURE,
        (MappedImageRegion(
            "source-function", 0, SOURCE_BYTES, ("read", "execute"),
        ),),
    )
    source_region = SourceRegion(
        TranslationRegion(
            "android-arm32-fixture-region-v1",
            "full_function",
            instruction_ids,
            0,
            len(SOURCE_BYTES),
            "arm32-entry-state-v1",
            "arm32-return-state-v1",
            ("trusted-fixture-exact-span-v1",),
        ),
        (
            SourceInstructionRange("instruction-0", ByteRange(0, 4), 4, "arm"),
            SourceInstructionRange("instruction-1", ByteRange(4, 8), 4, "arm"),
        ),
    )
    projection = StateProjectionDeclaration(tuple(
        StateComponentDeclaration(name, StateComponentClass.ARCHITECTURAL)
        for name in PROJECTION_NAMES
    ))
    # The target is bound protocol data for source qualification and is never
    # executed by the Android worker.  A valid AArch64 RET keeps the canonical
    # boundary independently reconstructable without inventing another format.
    target = FrozenTarget.create(
        source_artifact_identity=SOURCE_ARTIFACT,
        source_region_id=source_region.translation_region.region_id,
        source_instruction_ids=instruction_ids,
        backend_label="android-arm32-source-qualification-binding",
        compatibility_labels=("aarch64", "little-endian", "nonexecuted"),
        target_bytes=bytes.fromhex("c0035fd6"),
        executable_ranges=(ByteRange(0, 4),),
        region_mappings=(RegionMapping("fixture-map", instruction_ids, ByteRange(0, 4)),),
        entries=(TargetEntry("entry", 0),),
        exits=(TypedExit("return", "function_return", 4),),
        abi=AbiDeclaration(
            "AAPCS64", 16, "arm32-entry-state-v1", "arm32-return-state-v1",
        ),
        state_projection=projection,
        executor_identity=TARGET_EXECUTOR,
        artifact_identity=TARGET_ARTIFACT,
        validation_identity=TARGET_VALIDATION,
    )
    return source_image, source_region, target


def _pattern(multiplier: int, addend: int) -> bytes:
    return bytes((index * multiplier + addend) & 0xFF for index in range(4096))


def _case(
    label: str,
    registers: tuple[int, ...],
    nzcv: int,
    stack: bytes,
    common: tuple[SourceImage, SourceRegion, FrozenTarget],
    *,
    recipe_label: str | None = None,
) -> ExecutionRequest:
    source_image, source_region, target = common
    state = DirectRuleInitialState(
        registers=registers,
        nzcv=nzcv,
        stack_pointer=STACK_POINTER,
        stack_bytes=stack,
        memory_regions=(),
        instruction_limit=64,
        recipe_label=label if recipe_label is None else recipe_label,
    )
    values = (*registers, nzcv, 0, True, (), (), ("entry", "entry"))
    initial_projection = ProjectedState(tuple(
        ProjectedStateComponent(name, StateComponentClass.ARCHITECTURAL, value)
        for name, value in zip(PROJECTION_NAMES, values, strict=True)
    ))
    return ExecutionRequest(
        source_image=source_image,
        source_region=source_region,
        target=target,
        entry_id="entry",
        initial_state=state,
        initial_projection=initial_projection,
        runtime_bindings=(),
        source_executor_identity=DIRECT_RULE_SOURCE_EXECUTOR_VERSION,
    )


def build_fixture_cases(*, cohort_tag: str | None = None) -> tuple[tuple[str, ExecutionRequest], ...]:
    """Return the fixed, ordered qualification cohort before provider rebinding."""

    common = _common_boundary()
    ascending = tuple(range(13))
    varied = tuple((0x10203040 + index * 0x01010101) & 0xFFFFFFFF for index in range(13))
    edges = (
        0xFFFFFFFF, 0, 1, 0x7FFFFFFF, 0x80000000, 0xAAAAAAAA, 0x55555555,
        0x01020304, 0xF0E0D0C0, 0xDEADBEEF, 0xC001D00D, 0x13579BDF, 0x2468ACE0,
    )
    # Distinct request identities force separate endpoint jobs.  The repeated
    # baseline shapes make state leakage visible after both varied and wrapping
    # executions while retaining deterministic forward/reverse ordering.
    specifications = (
        ("baseline-forward", ascending, 0x0, bytes(4096)),
        ("varied-state", varied, 0xA, _pattern(17, 3)),
        ("baseline-after-varied", ascending, 0x0, bytes(4096)),
        ("wraparound-state", edges, 0xF, _pattern(251, 127)),
        ("varied-reverse", tuple(reversed(varied)), 0x5, _pattern(29, 11)),
        ("baseline-after-reverse", ascending, 0x0, bytes(4096)),
    )
    return tuple(
        (label, _case(
            label, registers, nzcv, stack, common,
            recipe_label=f"{cohort_tag}:{label}" if cohort_tag is not None else None,
        ))
        for label, registers, nzcv, stack in specifications
    )


def build_recovery_case(*, cohort_tag: str | None = None) -> tuple[str, ExecutionRequest]:
    """Return one pre-frozen case reserved for post-restart recovery proof."""

    label = "post-restart-sentinel"
    registers = tuple((0x76543210 ^ (index * 0x11111111)) & 0xFFFFFFFF for index in range(13))
    return label, _case(
        label, registers, 0x6, _pattern(43, 19), _common_boundary(),
        recipe_label=f"{cohort_tag}:{label}" if cohort_tag is not None else None,
    )


def build_worker_failure_case(mode: str, *, cohort_tag: str) -> tuple[str, ExecutionRequest]:
    """Build one source-valid case selecting a trusted debug qualification helper mode."""

    if mode not in {"timeout", "crash", "restart-hold", "failure", "isolation-success"}:
        raise ValueError("worker qualification mode is unsupported")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,39}", cohort_tag):
        raise ValueError("worker failure cohort tag is invalid")
    registers = tuple((0x31415926 + index * 0x1020304) & 0xFFFFFFFF for index in range(13))
    return f"{mode}-job", _case(
        f"{mode}-job", registers, 0x9, _pattern(37, 23), _common_boundary(),
        recipe_label=f"{QUALIFICATION_RECIPE_PREFIX}:{mode}:{cohort_tag}",
    )


def _freeze_requests(
    capabilities: ExecutionProviderCapabilities,
    cases: tuple[tuple[str, ExecutionRequest], ...],
    *,
    limits=None,
) -> tuple[tuple[str, ExecutionJobRequest], ...]:
    if capabilities.provider_profile != PROFILE:
        raise ExecutionProviderError(
            "STALE_PROVIDER_PROFILE", "capability snapshot is not the Android ARM32 fixture profile",
        )
    source = next((item for item in capabilities.sides if item.side == "source"), None)
    capability_gaps: list[str] = []
    if source is None:
        capability_gaps.append("source-side-missing")
    else:
        if source.executor_identity != EXECUTOR:
            capability_gaps.append("executor")
        if source.isa != "armv7":
            capability_gaps.append("isa")
        if source.byte_order != "little":
            capability_gaps.append("byte-order")
        if source.modes != ("arm",):
            capability_gaps.append("arm-mode")
        if source.abi_profile != "AAPCS32":
            capability_gaps.append("abi")
        if not source.executable_memory:
            capability_gaps.append("execution-readiness")
    if capabilities.limits.max_memory_bytes < 4096:
        capability_gaps.append("memory-limit")
    if capabilities.limits.max_instructions < 64:
        capability_gaps.append("instruction-limit")
    if capability_gaps:
        raise ExecutionProviderError(
            "UNSUPPORTED_CAPABILITY",
            "capability snapshot cannot run the frozen ARM32 fixture cohort: "
            + ",".join(capability_gaps),
        )

    codec = DirectRuleExecutionCaseCodec()
    request_limits = capabilities.limits if limits is None else limits
    frozen: list[tuple[str, ExecutionJobRequest]] = []
    validator = BoundaryObservationValidator()
    for label, case in cases:
        boundary = _boundary(case)
        raw = DirectRuleExecutors(boundary).execute_source(case)
        observation = DirectRuleObservationConverter(
            boundary,
            source_executor_identity=DIRECT_RULE_SOURCE_EXECUTOR_VERSION,
            target_executor_identity=case.target.executor_identity,
        ).convert_observation(raw, request=case, side="source")
        validator.validate_observation(observation, request=case, side="source")
        frozen.append((label, execution_job_request_from_case(
            case,
            provider_profile=capabilities.provider_profile,
            capabilities=capabilities,
            side="source",
            codec=codec,
            limits=request_limits,
        )))
    identities = [request.request_identity for _, request in frozen]
    if len(identities) != len(set(identities)):
        raise ExecutionProviderError(
            "QUALIFICATION_CASE_INVALID", "fixture cohort did not produce unique request identities",
        )
    return tuple(frozen)


def freeze_fixture_requests(
    capabilities: ExecutionProviderCapabilities,
    *,
    cohort_tag: str | None = None,
    limits=None,
) -> tuple[tuple[str, ExecutionJobRequest], ...]:
    return _freeze_requests(
        capabilities,
        build_fixture_cases(cohort_tag=cohort_tag),
        limits=limits,
    )


def freeze_recovery_request(
    capabilities: ExecutionProviderCapabilities,
    *,
    cohort_tag: str | None = None,
) -> tuple[str, ExecutionJobRequest]:
    return _freeze_requests(capabilities, (build_recovery_case(cohort_tag=cohort_tag),))[0]


def freeze_worker_failure_request(
    capabilities: ExecutionProviderCapabilities,
    mode: str,
    *,
    cohort_tag: str,
    max_wall_time_ms: int,
) -> tuple[str, ExecutionJobRequest]:
    if max_wall_time_ms <= 0 or max_wall_time_ms > capabilities.limits.max_wall_time_ms:
        raise ValueError("worker failure wall-time limit is invalid")
    limits = replace(capabilities.limits, max_wall_time_ms=max_wall_time_ms)
    return _freeze_requests(
        capabilities,
        (build_worker_failure_case(mode, cohort_tag=cohort_tag),),
        limits=limits,
    )[0]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--capabilities", type=Path, help="previously fetched capability snapshot")
    source.add_argument("--endpoint", help="explicit endpoint used only to fetch capabilities")
    parser.add_argument("--profile", default=PROFILE)
    parser.add_argument("--auth-token-env")
    parser.add_argument("--output-dir", type=Path, required=True)
    parser.add_argument(
        "--cohort-tag",
        help="bounded caller-chosen tag for a fresh predeclared request cohort",
    )
    args = parser.parse_args(argv)
    if args.cohort_tag is not None and not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,39}", args.cohort_tag):
        parser.error("--cohort-tag must be 1-40 ASCII letters, digits, dots, underscores, or hyphens")
    if args.output_dir.exists() and any(args.output_dir.iterdir()):
        raise ExecutionProviderError(
            "QUALIFICATION_OUTPUT_EXISTS", "refusing to overwrite a frozen fixture directory",
        )

    if args.capabilities is not None:
        capabilities = ExecutionProviderCapabilities.from_record(read_json(args.capabilities))
    else:
        token = os.environ.get(args.auth_token_env) if args.auth_token_env else None
        capabilities = ConfiguredExecutionTransport(
            args.endpoint, profile=args.profile, auth_token=token,
        ).capabilities()
    if capabilities.provider_profile != args.profile:
        raise ExecutionProviderError(
            "STALE_PROVIDER_PROFILE", "capability snapshot does not match --profile",
        )

    requests = freeze_fixture_requests(capabilities, cohort_tag=args.cohort_tag)
    recovery_label, recovery_request = freeze_recovery_request(capabilities, cohort_tag=args.cohort_tag)
    args.output_dir.mkdir(parents=True, exist_ok=True)
    filenames: list[str] = []
    for label, request in requests:
        filename = f"{label}.json"
        write_json(args.output_dir / filename, request.as_record())
        filenames.append(filename)
    recovery_filename = f"{recovery_label}.json"
    write_json(args.output_dir / recovery_filename, recovery_request.as_record())
    write_json(args.output_dir / "qualification-manifest.json", {
        "schema": "armport_android_fixture_qualification_cases",
        "schema_version": 2,
        "provider_profile": capabilities.provider_profile,
        "provider_identity": capabilities.provider_identity,
        "capability_identity": capabilities.capability_identity,
        "qualification_side": "source",
        "cases": filenames,
        "recovery_case": recovery_filename,
    })
    print(
        "fixture_cases=READY "
        f"cases={len(requests)} recovery=reserved "
        f"provider={capabilities.provider_identity} output={args.output_dir}"
    )
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except ExecutionProviderError as error:
        print(f"fixture_cases=FAILED reason={error.reason_code} label={error.short_label}")
        raise SystemExit(2)

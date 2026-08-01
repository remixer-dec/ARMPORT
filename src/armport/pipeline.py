"""One-command, checkpointed ARMport pipeline."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from .analyze import analyze_functions, load_prototypes
from .application import application_failure, run_application_integration
from .compatibility import build_compatibility_report
from .elf_audit import audit_linked_elf, elf_audit_failure
from .errors import InputError, ToolchainError
from .extract import scan_elf
from .io import (
    read_json,
    read_jsonl,
    safe_name,
    sha256_file,
    stable_digest,
    write_json,
    write_jsonl,
)
from .inventory import (
    assess_module_eligibility,
    inventory_elf,
    module_failure,
)
from .layout import plan_layouts, validate_and_freeze_layouts
from .link import link_shared_library
from .loader import loader_failure, run_loader_validation
from .module_builder import (
    module_link_metadata,
    plan_module_reconstruction,
    write_module_support,
)
from .provider import ModelProvider
from .release import StageRecorder, build_run_manifest
from .reproduce import compare_relinked_outputs, reproducibility_failure
from .translate import translate_functions
from .validate import run_validation_suite, validation_failure
from .verify import resolve_assembler, verify_translations

Progress = Callable[[str, dict[str, Any]], None]


@dataclass(slots=True)
class RunOptions:
    input_elf: Path
    output_dir: Path
    provider: ModelProvider
    prototypes_path: Path | None = None
    approved_layouts_path: Path | None = None
    target_style: str = "unknown_production"
    jobs: int = 1
    max_instructions: int = 1500
    assembler_command: str | None = None
    linker_command: str | None = None
    target: str = "aarch64-linux-android21"
    sysroot: Path | None = None
    allow_non_android_toolchain: bool = False
    allow_partial: bool = False
    force: bool = False
    library_paths: list[Path] = field(default_factory=list)
    libraries: list[str] = field(default_factory=list)
    linker_arguments: list[str] = field(default_factory=list)
    validation_suite: Path | None = None
    validation_command: str | None = None
    validation_timeout: int = 120
    loader_command: str | None = None
    loader_timeout: int = 120
    application_suite: Path | None = None
    application_command: str | None = None
    application_timeout: int = 120
    reproducibility_runs: int = 2
    config_path: Path | None = None
    config_sha256: str | None = None
    config_overrides: list[str] = field(default_factory=list)
    provider_identity: dict[str, Any] = field(default_factory=dict)


def run_pipeline(
    options: RunOptions, *, progress: Progress | None = None
) -> dict[str, Any]:
    """Execute all six passes and link only mechanically accepted output."""

    if bool(options.validation_suite) != bool(options.validation_command):
        raise InputError(
            "validation_suite and validation_command must be provided together"
        )
    if bool(options.application_suite) != bool(options.application_command):
        raise InputError(
            "application_suite and application_command must be provided together"
        )
    if options.reproducibility_runs < 2:
        raise InputError("reproducibility_runs must be at least 2")
    timings = StageRecorder(progress)
    emit = timings.emit
    root = options.output_dir
    root.mkdir(parents=True, exist_ok=True)
    paths = {
        "functions": root / "functions.jsonl",
        "rejected_decode": root / "rejected_decode.jsonl",
        "module_inventory": root / "module_inventory.json",
        "module_plan": root / "module_plan.json",
        "module_assembly": root / "module-support.S",
        "module_object": root / "module-support.o",
        "version_script": root / "exports.map",
        "analyzed_functions": root / "analyzed_functions.jsonl",
        "module_context": root / "module_context.json",
        "layout_candidates": root / "layout_candidates.json",
        "approved_layouts": root / "approved_layouts.json",
        "generated": root / "generated",
        "manifests": root / "manifests",
        "objects": root / "objects",
        "object_reports": root / "object-reports",
        "elf_audit": root / "elf-audit.json",
        "loader_validation": root / "loader-validation.json",
        "application_validation": root / "application-validation.json",
        "reproducibility": root / "reproducibility.json",
        "compatibility": root / "compatibility-report.json",
        "run_manifest": root / "run-manifest.json",
        "failures": root / "failures.jsonl",
        "summary": root / "summary.json",
        "validation": root / "validation.json",
        "state": root / "run-state.json",
    }
    linked_output_path = root / f"{options.input_elf.stem}_arm64.so"
    linked_output_path.unlink(missing_ok=True)
    paths["validation"].unlink(missing_ok=True)
    paths["elf_audit"].unlink(missing_ok=True)
    paths["loader_validation"].unlink(missing_ok=True)
    paths["application_validation"].unlink(missing_ok=True)
    paths["reproducibility"].unlink(missing_ok=True)
    paths["compatibility"].unlink(missing_ok=True)
    paths["run_manifest"].unlink(missing_ok=True)
    input_digest = sha256_file(options.input_elf)
    state_key = stable_digest(
        {
            "input": input_digest,
            "input_path": str(options.input_elf.resolve()),
            "schema": 6,
            "target_style": options.target_style,
            "max_instructions": options.max_instructions,
            "prototype_digest": (
                sha256_file(options.prototypes_path)
                if options.prototypes_path
                else None
            ),
        }
    )
    previous_state = (
        read_json(paths["state"]) if paths["state"].is_file() else {}
    )
    reuse_scan = (
        not options.force
        and previous_state.get("state_key") == state_key
        and paths["functions"].is_file()
        and paths["rejected_decode"].is_file()
        and paths["module_inventory"].is_file()
    )

    emit("inventory", {"cached": reuse_scan})
    inventory = (
        read_json(paths["module_inventory"])
        if reuse_scan
        else inventory_elf(options.input_elf)
    )
    emit("scan", {"cached": reuse_scan})
    if reuse_scan:
        functions = list(read_jsonl(paths["functions"]))
        rejected_decode = list(read_jsonl(paths["rejected_decode"]))
    else:
        functions, rejected_decode = scan_elf(options.input_elf)
        write_jsonl(paths["functions"], functions)
        write_jsonl(paths["rejected_decode"], rejected_decode)

    module_plan = plan_module_reconstruction(
        options.input_elf, inventory, functions
    )
    write_json(paths["module_plan"], module_plan)
    inventory["eligibility"] = assess_module_eligibility(
        inventory, functions, rejected_decode, module_plan
    )
    write_json(paths["module_inventory"], inventory)
    emit(
        "eligibility",
        {
            "status": inventory["eligibility"]["status"],
            "blockers": inventory["eligibility"]["counts"]["blockers"],
        },
    )
    module_blocked = not inventory["eligibility"]["can_translate"]
    if module_blocked and not options.allow_partial:
        failure = module_failure(inventory)
        write_jsonl(paths["failures"], [failure])
        configuration_digest = _configuration_digest(
            options=options,
            input_digest=input_digest,
            state_key=state_key,
            module_plan=module_plan,
            frozen_layouts={},
            manifests=[],
        )
        summary = _blocked_module_summary(
            options=options,
            paths=paths,
            input_digest=input_digest,
            configuration_digest=configuration_digest,
            functions=functions,
            rejected_decode=rejected_decode,
            inventory=inventory,
        )
        compatibility = build_compatibility_report(
            input_path=options.input_elf,
            input_digest=input_digest,
            output_path=None,
            inventory=inventory,
            functions=functions,
            rejected_decode=rejected_decode,
            failures=[failure],
            layouts={},
            module_plan=module_plan,
            release_gates=summary["release_gates"],
            loader={"status": "not_run"},
            validation={"status": "not_run"},
            application={"status": "not_run"},
            reproducibility={"status": "not_run"},
        )
        write_json(paths["compatibility"], compatibility)
        summary["compatibility"] = {
            "status": compatibility["status"],
            "release_ready": False,
        }
        emit("publish", {"status": summary["status"]})
        stage_timings = timings.finish()
        run_manifest = build_run_manifest(
            input_path=options.input_elf,
            input_sha256=input_digest,
            output_path=None,
            configuration_digest=configuration_digest,
            config_path=options.config_path,
            config_sha256=options.config_sha256,
            config_overrides=options.config_overrides,
            provider_identity=options.provider_identity,
            target=options.target,
            assembler_command=options.assembler_command,
            linker_command=options.linker_command,
            runner_commands=_runner_commands(options),
            stage_timings=stage_timings,
            status=summary["status"],
            release_gates=summary["release_gates"],
            artifact_paths=paths,
        )
        write_json(paths["run_manifest"], run_manifest)
        summary["stage_timings"] = stage_timings
        summary["run_manifest"] = {
            "status": "published",
            "armport_version": run_manifest["armport"]["version"],
            "profile_sha256": options.config_sha256,
        }
        write_json(paths["summary"], summary)
        write_json(
            paths["state"],
            {
                "schema_version": 3,
                "state_key": state_key,
                "input_sha256": input_digest,
                "summary": str(paths["summary"]),
            },
        )
        (progress or (lambda _stage, _detail: None))("complete", summary)
        return summary

    emit("analyze", {"functions": len(functions)})
    prototypes = load_prototypes(options.prototypes_path)
    analyzed, context, candidates = analyze_functions(
        functions,
        prototypes=prototypes,
        inventory=inventory,
        max_instructions=options.max_instructions,
    )
    context["import_lowerings"] = module_plan.get("import_lowerings", {})
    write_jsonl(paths["analyzed_functions"], analyzed)
    write_json(paths["module_context"], context)
    write_json(paths["layout_candidates"], candidates)

    candidate_digest = stable_digest(candidates)
    planning_digest = stable_digest(
        {
            "layout_candidates": candidates,
            "module_context": context,
            "contract_version": 2,
        }
    )
    layouts_reusable = (
        not options.force
        and options.approved_layouts_path is None
        and paths["approved_layouts"].is_file()
    )
    if layouts_reusable:
        cached_layouts = read_json(paths["approved_layouts"])
        layouts_reusable = (
            cached_layouts.get("planning_digest") == planning_digest
            and cached_layouts.get("ledger_version") == 2
            and cached_layouts.get("status") == "frozen"
        )
    emit(
        "layout",
        {
            "candidates": len(candidates.get("object_candidates", [])),
            "cached": layouts_reusable,
        },
    )
    if options.approved_layouts_path:
        frozen = validate_and_freeze_layouts(
            read_json(options.approved_layouts_path), candidates
        )
    elif layouts_reusable:
        frozen = read_json(paths["approved_layouts"])
    else:
        frozen = plan_layouts(
            provider=options.provider,
            candidates=candidates,
            module_context=context,
            functions=analyzed,
        )
    frozen["candidate_digest"] = candidate_digest
    frozen["planning_digest"] = planning_digest
    write_json(paths["approved_layouts"], frozen)

    emit("translate", {"jobs": options.jobs})
    manifests, translation_failures = translate_functions(
        analyzed,
        provider=options.provider,
        module_context=context,
        layout_candidates=candidates,
        frozen_layouts=frozen,
        generated_dir=paths["generated"],
        manifest_dir=paths["manifests"],
        target_style=options.target_style,
        jobs=options.jobs,
        force=options.force,
    )

    emit("verify", {"translations": len(manifests)})
    assembler = resolve_assembler(
        options.assembler_command,
        target=options.target,
        sysroot=options.sysroot,
        allow_gnu_as=options.allow_non_android_toolchain,
    )
    verified_manifests, verification_failures = verify_translations(
        analyzed,
        manifests,
        assembler=assembler,
        object_dir=paths["objects"],
        manifest_dir=paths["manifests"],
        module_context=context,
        layout_candidates=candidates,
        frozen_layouts=frozen,
        provider=options.provider,
        object_report_dir=paths["object_reports"],
    )

    failures = [
        *([module_failure(inventory)] if module_blocked else []),
        *rejected_decode,
        *translation_failures,
        *verification_failures,
    ]
    failures = _unique_failures(failures)
    had_prelink_failures = bool(failures)
    linked_library: Path | None = None
    validation: dict[str, Any] = {"status": "not_configured"}
    application_validation: dict[str, Any] = {"status": "not_configured"}
    reproducibility: dict[str, Any] = {"status": "not_run"}
    elf_audit: dict[str, Any] = {"status": "not_run"}
    loader_validation: dict[str, Any] = {"status": "not_configured"}
    configuration_digest = _configuration_digest(
        options=options,
        input_digest=input_digest,
        state_key=state_key,
        module_plan=module_plan,
        frozen_layouts=frozen,
        manifests=verified_manifests,
    )
    link_succeeded = False
    audit_failed = False
    can_link = not failures or options.allow_partial
    if can_link:
        support_objects: list[Path] = []
        version_script: Path | None = None
        module_metadata: dict[str, Any] = {}
        if module_plan.get("status") == "supported":
            support_objects = write_module_support(
                options.input_elf,
                module_plan,
                source_path=paths["module_assembly"],
                object_path=paths["module_object"],
                version_script_path=paths["version_script"],
                assembler=assembler,
            )
            version_script = paths["version_script"]
            module_metadata = module_link_metadata(module_plan)
        emit(
            "link",
            {
                "verified": sum(
                    item.get("status") == "verified"
                    for item in verified_manifests
                )
            },
        )
        linked_library = link_shared_library(
            verified_manifests,
            object_dir=paths["objects"],
            output=linked_output_path,
            linker_command=options.linker_command,
            target=options.target,
            sysroot=options.sysroot,
            allow_gnu_ld=options.allow_non_android_toolchain,
            library_paths=options.library_paths,
            libraries=options.libraries,
            extra_arguments=options.linker_arguments,
            extra_objects=support_objects,
            version_script=version_script,
            module_metadata=module_metadata,
        )
        link_succeeded = True
        emit("elf_audit", {"strict_module": not had_prelink_failures})
        elf_audit = audit_linked_elf(
            linked_library,
            module_plan=module_plan,
            translated_symbols={
                str(item["symbol"])
                for item in analyzed
                if any(
                    manifest.get("function_id") == item["function_id"]
                    and manifest.get("status") == "verified"
                    for manifest in verified_manifests
                )
            },
            strict_module=(
                not had_prelink_failures
                and module_plan.get("status") == "supported"
            ),
        )
        write_json(paths["elf_audit"], elf_audit)
        if elf_audit["status"] != "passed":
            failures.append(elf_audit_failure(elf_audit))
            audit_failed = True
            linked_library.unlink(missing_ok=True)
            linked_library = None
        else:
            emit(
                "loader_validate",
                {"configured": bool(options.loader_command)},
            )
            loader_validation = run_loader_validation(
                library=linked_library,
                expected_exports=module_plan.get("exports", []),
                runner_command=options.loader_command,
                timeout_seconds=options.loader_timeout,
            )
            write_json(paths["loader_validation"], loader_validation)
            if (
                loader_validation["status"] == "failed"
                or loader_validation["status"] == "passed"
                and not loader_validation.get("execution_evidence_complete")
            ):
                failed_loader = dict(loader_validation)
                if loader_validation["status"] == "passed":
                    failed_loader["reason"] = (
                        "loader runner did not prove execution of the requested "
                        "AArch64 library hash"
                    )
                failures.append(loader_failure(failed_loader))
        if (
            linked_library
            and loader_validation.get("status") != "failed"
            and options.validation_suite
            and options.validation_command
        ):
            emit(
                "validate",
                {"suite": str(options.validation_suite)},
            )
            validation = run_validation_suite(
                original_library=options.input_elf,
                translated_library=linked_library,
                suite_path=options.validation_suite,
                runner_command=options.validation_command,
                expected_exports=module_plan.get("exports", []),
                timeout_seconds=options.validation_timeout,
            )
            write_json(paths["validation"], validation)
            if (
                validation.get("status") != "passed"
                or not validation.get("execution_evidence_complete")
            ):
                failed_validation = dict(validation)
                if validation.get("status") == "passed":
                    failed_validation["reason"] = (
                        "behavioral runner did not prove execution of both "
                        "requested library hashes"
                    )
                failures.append(validation_failure(failed_validation))
        if (
            linked_library
            and loader_validation.get("status") != "failed"
            and options.application_suite
            and options.application_command
        ):
            emit(
                "application_validate",
                {"suite": str(options.application_suite)},
            )
            application_validation = run_application_integration(
                library=linked_library,
                suite_path=options.application_suite,
                runner_command=options.application_command,
                expected_exports=module_plan.get("exports", []),
                timeout_seconds=options.application_timeout,
            )
            write_json(
                paths["application_validation"], application_validation
            )
            if (
                application_validation.get("status") != "passed"
                or not application_validation.get(
                    "execution_evidence_complete"
                )
            ):
                failed_application = dict(application_validation)
                if application_validation.get("status") == "passed":
                    failed_application["reason"] = (
                        "application runner did not prove execution of the "
                        "requested AArch64 library hash"
                    )
                failures.append(application_failure(failed_application))
        runtime_ladder_passed = bool(
            loader_validation.get("status") == "passed"
            and loader_validation.get("execution_evidence_complete")
            and validation.get("status") == "passed"
            and validation.get("execution_evidence_complete")
            and application_validation.get("status") == "passed"
            and application_validation.get("execution_evidence_complete")
        )
        if linked_library and runtime_ladder_passed:
            emit(
                "reproduce",
                {"runs": options.reproducibility_runs},
            )
            replay_paths: list[Path] = []
            try:
                for ordinal in range(2, options.reproducibility_runs + 1):
                    replay = root / f".replay-{ordinal}-{linked_output_path.name}"
                    replay.unlink(missing_ok=True)
                    replay_paths.append(
                        link_shared_library(
                            verified_manifests,
                            object_dir=paths["objects"],
                            output=replay,
                            linker_command=options.linker_command,
                            target=options.target,
                            sysroot=options.sysroot,
                            allow_gnu_ld=options.allow_non_android_toolchain,
                            library_paths=options.library_paths,
                            libraries=options.libraries,
                            extra_arguments=options.linker_arguments,
                            extra_objects=support_objects,
                            version_script=version_script,
                            module_metadata=module_metadata,
                        )
                    )
                reproducibility = compare_relinked_outputs(
                    reference=linked_library,
                    replays=replay_paths,
                    configuration_digest=configuration_digest,
                )
            except ToolchainError as error:
                reproducibility = {
                    "schema_version": 1,
                    "status": "failed",
                    "configuration_digest": configuration_digest,
                    "runs": 1 + len(replay_paths),
                    "identical_output_sha256": False,
                    "reason": f"replay link failed: {error}",
                }
            finally:
                for replay in replay_paths:
                    replay.unlink(missing_ok=True)
            write_json(paths["reproducibility"], reproducibility)
            if reproducibility.get("status") != "passed":
                failures.append(reproducibility_failure(reproducibility))

    emit("publish", {"linked": bool(linked_library)})
    failures = _unique_failures(failures)
    write_jsonl(paths["failures"], failures)
    manifest_statuses = Counter(
        str(item.get("status")) for item in verified_manifests
    )
    layout_outcomes = Counter(
        str(item.get("outcome")) for item in frozen.get("object_families", [])
    )
    run_status = "linked" if linked_library else "incomplete"
    if audit_failed:
        run_status = "elf_audit_failed"
    if linked_library and had_prelink_failures:
        run_status = "partial_linked"
    if (
        loader_validation.get("status") == "failed"
        or loader_validation.get("status") == "passed"
        and not loader_validation.get("execution_evidence_complete")
    ):
        run_status = "loader_validation_failed"
    if (
        validation.get("status") == "failed"
        or validation.get("status") == "passed"
        and not validation.get("execution_evidence_complete")
    ):
        run_status = "validation_failed"
    if (
        application_validation.get("status") == "failed"
        or application_validation.get("status") == "passed"
        and not application_validation.get("execution_evidence_complete")
    ):
        run_status = "application_integration_failed"
    if reproducibility.get("status") == "failed":
        run_status = "reproducibility_failed"
    verified_function_ids = {
        str(item["function_id"])
        for item in verified_manifests
        if item.get("status") == "verified"
    }
    object_verification = bool(verified_function_ids) and all(
        (report := paths["object_reports"] / f"{safe_name(function_id)}.json").is_file()
        and read_json(report).get("status") == "passed"
        for function_id in verified_function_ids
    )
    release_gates = {
        "complete_native_link": bool(
            link_succeeded and not had_prelink_failures and not audit_failed
        ),
        "eligible_shared_object": bool(
            inventory["eligibility"]["pre_release_candidate"]
        ),
        "android_toolchain": not options.allow_non_android_toolchain,
        "object_verification": object_verification,
        "module_reconstruction": module_plan.get("status") == "supported",
        "post_link_elf_audit": elf_audit.get("status") == "passed",
        "loader_validation": bool(
            loader_validation.get("status") == "passed"
            and loader_validation.get("execution_evidence_complete")
        ),
        "behavioral_validation": bool(
            validation.get("status") == "passed"
            and validation.get("execution_evidence_complete")
        ),
        "application_integration": bool(
            application_validation.get("status") == "passed"
            and application_validation.get("execution_evidence_complete")
        ),
        "reproducibility": reproducibility.get("status") == "passed",
        "compatibility_report": True,
        "release_profile": _release_profile_complete(options),
        "release_manifest": True,
    }
    compatibility = build_compatibility_report(
        input_path=options.input_elf,
        input_digest=input_digest,
        output_path=linked_library,
        inventory=inventory,
        functions=functions,
        rejected_decode=rejected_decode,
        failures=failures,
        layouts=frozen,
        module_plan=module_plan,
        release_gates=release_gates,
        loader=loader_validation,
        validation=validation,
        application=application_validation,
        reproducibility=reproducibility,
    )
    write_json(paths["compatibility"], compatibility)
    stage_timings = timings.finish()
    run_manifest = build_run_manifest(
        input_path=options.input_elf,
        input_sha256=input_digest,
        output_path=linked_library,
        configuration_digest=configuration_digest,
        config_path=options.config_path,
        config_sha256=options.config_sha256,
        config_overrides=options.config_overrides,
        provider_identity=options.provider_identity,
        target=options.target,
        assembler_command=options.assembler_command,
        linker_command=options.linker_command,
        runner_commands=_runner_commands(options),
        stage_timings=stage_timings,
        status=run_status,
        release_gates=release_gates,
        artifact_paths=paths,
    )
    write_json(paths["run_manifest"], run_manifest)
    summary = {
        "schema_version": 4,
        "status": run_status,
        "input": str(options.input_elf),
        "input_sha256": input_digest,
        "configuration_digest": configuration_digest,
        "output_library": str(linked_library) if linked_library else None,
        "counts": {
            "extracted": len(functions),
            "rejected_decode": len(rejected_decode),
            "lanes": context.get("lane_counts", {}),
            "manifests": dict(sorted(manifest_statuses.items())),
            "failures": len(failures),
            "layout_outcomes": dict(sorted(layout_outcomes.items())),
            "module_blockers": inventory["eligibility"]["counts"]["blockers"],
        },
        "partial_output": bool(linked_library and had_prelink_failures),
        "pre_release": bool(
            not options.allow_partial and all(release_gates.values())
        ),
        "release_gates": release_gates,
        "module_eligibility": inventory["eligibility"],
        "module_reconstruction": {
            "status": module_plan.get("status"),
            "sections": len(module_plan.get("sections", [])),
            "import_lowerings": len(
                module_plan.get("import_lowering_records", [])
            ),
        },
        "elf_audit": {
            "status": elf_audit.get("status"),
            "diagnostics": len(elf_audit.get("diagnostics", [])),
        },
        "loader_validation": loader_validation,
        "validation": {
            key: value
            for key, value in validation.items()
            if key != "results"
        },
        "application_validation": {
            key: value
            for key, value in application_validation.items()
            if key not in {"executed_paths", "logs"}
        },
        "reproducibility": reproducibility,
        "compatibility": {
            "status": compatibility["status"],
            "release_ready": compatibility["release_ready"],
        },
        "stage_timings": stage_timings,
        "run_manifest": {
            "status": "published",
            "armport_version": run_manifest["armport"]["version"],
            "profile_sha256": options.config_sha256,
        },
        "artifacts": {key: str(value) for key, value in paths.items()},
    }
    write_json(paths["summary"], summary)
    write_json(
        paths["state"],
        {
            "schema_version": 3,
            "state_key": state_key,
            "input_sha256": input_digest,
            "summary": str(paths["summary"]),
        },
    )
    (progress or (lambda _stage, _detail: None))("complete", summary)
    return summary


def _blocked_module_summary(
    *,
    options: RunOptions,
    paths: dict[str, Path],
    input_digest: str,
    configuration_digest: str,
    functions: list[dict[str, Any]],
    rejected_decode: list[dict[str, Any]],
    inventory: dict[str, Any],
) -> dict[str, Any]:
    """Build the normal summary shape without invoking analysis or the model."""

    return {
        "schema_version": 4,
        "status": "unsupported_module",
        "input": str(options.input_elf),
        "input_sha256": input_digest,
        "configuration_digest": configuration_digest,
        "output_library": None,
        "counts": {
            "extracted": len(functions),
            "rejected_decode": len(rejected_decode),
            "lanes": {},
            "manifests": {},
            "failures": 1,
            "layout_outcomes": {},
            "module_blockers": inventory["eligibility"]["counts"]["blockers"],
        },
        "partial_output": False,
        "pre_release": False,
        "release_gates": {
            "complete_native_link": False,
            "eligible_shared_object": False,
            "android_toolchain": not options.allow_non_android_toolchain,
            "object_verification": False,
            "module_reconstruction": False,
            "post_link_elf_audit": False,
            "loader_validation": False,
            "behavioral_validation": False,
            "application_integration": False,
            "reproducibility": False,
            "compatibility_report": True,
            "release_profile": _release_profile_complete(options),
            "release_manifest": True,
        },
        "module_eligibility": inventory["eligibility"],
        "validation": {"status": "not_run"},
        "application_validation": {"status": "not_run"},
        "reproducibility": {"status": "not_run"},
        "artifacts": {key: str(value) for key, value in paths.items()},
    }


def _unique_failures(failures: list[dict[str, Any]]) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    seen: set[tuple[Any, Any, Any]] = set()
    for failure in failures:
        key = (
            failure.get("function_id"),
            failure.get("status"),
            str(failure.get("reasons", failure.get("reason"))),
        )
        if key not in seen:
            seen.add(key)
            result.append(failure)
    return sorted(
        result,
        key=lambda item: (
            str(item.get("function_id")),
            str(item.get("status")),
        ),
    )


def _configuration_digest(
    *,
    options: RunOptions,
    input_digest: str,
    state_key: str,
    module_plan: dict[str, Any],
    frozen_layouts: dict[str, Any],
    manifests: list[dict[str, Any]],
) -> str:
    """Hash effective release inputs without recording command-line secrets."""

    return stable_digest(
        {
            "input_sha256": input_digest,
            "scan_state": state_key,
            "target": options.target,
            "target_style": options.target_style,
            "jobs": options.jobs,
            "max_instructions": options.max_instructions,
            "android_toolchain": not options.allow_non_android_toolchain,
            "allow_partial": options.allow_partial,
            "sysroot": str(options.sysroot.resolve()) if options.sysroot else None,
            "library_paths": [
                str(path.resolve()) for path in options.library_paths
            ],
            "libraries": options.libraries,
            "linker_arguments": options.linker_arguments,
            "assembler_command_digest": stable_digest(
                options.assembler_command or "auto"
            ),
            "linker_command_digest": stable_digest(
                options.linker_command or "auto"
            ),
            "loader_command_digest": stable_digest(
                options.loader_command or "not_configured"
            ),
            "validation_command_digest": stable_digest(
                options.validation_command or "not_configured"
            ),
            "application_command_digest": stable_digest(
                options.application_command or "not_configured"
            ),
            "provider": options.provider_identity,
            "profile_sha256": options.config_sha256,
            "loader_timeout": options.loader_timeout,
            "validation_timeout": options.validation_timeout,
            "application_timeout": options.application_timeout,
            "prototype_sha256": _optional_file_digest(
                options.prototypes_path
            ),
            "approved_layouts_sha256": _optional_file_digest(
                options.approved_layouts_path
            ),
            "validation_suite_sha256": _optional_file_digest(
                options.validation_suite
            ),
            "application_suite_sha256": _optional_file_digest(
                options.application_suite
            ),
            "module_plan": module_plan,
            "frozen_layouts": frozen_layouts,
            "verified_manifests": manifests,
            "reproducibility_runs": options.reproducibility_runs,
        }
    )


def _optional_file_digest(path: Path | None) -> str | None:
    return sha256_file(path) if path else None


def _runner_commands(options: RunOptions) -> dict[str, str | None]:
    return {
        "application": options.application_command,
        "differential": options.validation_command,
        "loader": options.loader_command,
    }


def _release_profile_complete(options: RunOptions) -> bool:
    return bool(
        options.config_path
        and options.config_sha256
        and not options.config_overrides
    )

"""One-command, checkpointed ARMport pipeline."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path
import time
from typing import Any, Callable

from .analyze import (
    ANALYSIS_CONTRACT_VERSION,
    analyze_functions,
    load_prototypes,
)
from .address_profile import resolve_address_profile
from .application import application_failure, run_application_integration
from .compatibility import (
    build_compatibility_report,
    publish_wide_capability_report,
)
from .elf_audit import audit_linked_elf, elf_audit_failure
from .errors import InputError, ToolchainError
from .extract import scan_elf
from .function_production import (
    build_function_production_jobs,
    run_function_production_jobs,
)
from .io import (
    IndexedJsonl,
    build_jsonl_index,
    read_json,
    read_jsonl,
    safe_name,
    sha256_file,
    stable_digest,
    write_json,
    write_indexed_jsonl,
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
from .mproj_bridge import (
    build_mproj_guest_isa_state_evidence,
    parse_mproj_cache,
    prepare_mproj_bridge,
    run_mproj_pretranslator,
)
from .ownership import (
    build_executable_ownership,
    plan_native_ownership_lowering,
)
from .provider import ModelProvider
from .release import StageRecorder, build_run_manifest, build_runtime_identity
from .reproduce import compare_relinked_outputs, reproducibility_failure
from .sharding import (
    publish_function_shard_summary,
    publish_indexed_function_shards,
    publish_translation_function_shards,
)
from .target_profile import (
    DEPENDENCY_RESOLUTION_SCHEMA_VERSION,
    bind_runtime_symbols,
    load_target_profile,
    resolve_target_dependencies,
    target_profile_import_lowerings,
)
from .translation_artifacts import publish_translation_artifacts
from .validate import run_validation_suite, validation_failure
from .verify import resolve_assembler

Progress = Callable[[str, dict[str, Any]], None]


@dataclass(slots=True)
class RunOptions:
    input_elf: Path
    output_dir: Path
    provider: ModelProvider | None
    prototypes_path: Path | None = None
    approved_layouts_path: Path | None = None
    target_style: str = "unknown_production"
    address_profile: str | None = None
    translation_route: list[str] = field(default_factory=lambda: ["llm"])
    mproj_cache: Path | None = None
    mproj_pretranslator: Path | None = None
    dynarmic_helper: Path | None = None
    dynarmic_lock: Path | None = None
    dynarmic_limits: Path | None = None
    target_profile_path: Path | None = None
    target_reference_elf: Path | None = None
    jobs: int = 1
    model_jobs: int = 1
    model_request_limit: int | None = None
    translation_resource_budget: dict[str, Any] | None = None
    max_instructions: int = 1500
    assembler_command: str | None = None
    runtime_compiler_command: str | None = None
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

    selected_address_profile = resolve_address_profile(options.address_profile)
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
    if options.target_reference_elf is not None and options.target_profile_path is None:
        raise InputError("target_reference_elf requires a target profile")
    timings = StageRecorder(progress)
    emit = timings.emit
    root = options.output_dir
    root.mkdir(parents=True, exist_ok=True)
    runtime_identity = build_runtime_identity()
    paths = {
        "functions": root / "functions.jsonl",
        "functions_index": root / "functions.index.json",
        "rejected_decode": root / "rejected_decode.jsonl",
        "entry_evidence": root / "entry-evidence.jsonl",
        "executable_ownership": root / "executable-ownership.json",
        "module_inventory": root / "module_inventory.json",
        "module_plan": root / "module_plan.json",
        "dependency_resolution": root / "dependency-resolution.json",
        "module_assembly": root / "module-support.S",
        "module_object": root / "module-support.o",
        "wide_runtime_source": root / "generated" / "wide-runtime.c",
        "wide_runtime_object": root / "wide-runtime.o",
        "wide_runtime_report": root / "wide-runtime-report.json",
        "version_script": root / "exports.map",
        "analyzed_functions": root / "analyzed_functions.jsonl",
        "analyzed_functions_index": root / "analyzed_functions.index.json",
        "analysis_checkpoint": root / "analysis-checkpoint.json",
        "module_context": root / "module_context.json",
        "layout_candidates": root / "layout_candidates.json",
        "approved_layouts": root / "approved_layouts.json",
        "translation_plan": root / "translation-plan.json",
        "translation_coverage": root / "translation-coverage.jsonl",
        "translation_events": root / "translation-events.jsonl",
        "engine_summary": root / "engine-summary.json",
        "function_production_report": root / "function-production-report.json",
        "pipeline_scalability": root / "pipeline-scalability.json",
        "function_shards": root / "function-shards.json",
        "function_shard_root": root / "function-shards",
        "partial_translation_report": root / "partial-translation-report.json",
        "mproj_import": root / "mproj-import.json",
        "mproj_isa_state": root / "mproj-isa-state.json",
        "mproj_generated_cache": root / "mproj-cache" / f"{options.input_elf.name}.mproj",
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
    if selected_address_profile == "wide_data64":
        paths["wide_capability_report"] = root / "wide-capability-report.json"
    linked_output_path = root / f"{options.input_elf.stem}_arm64.so"
    linked_output_path.unlink(missing_ok=True)
    paths["validation"].unlink(missing_ok=True)
    paths["elf_audit"].unlink(missing_ok=True)
    paths["loader_validation"].unlink(missing_ok=True)
    paths["application_validation"].unlink(missing_ok=True)
    paths["reproducibility"].unlink(missing_ok=True)
    paths["compatibility"].unlink(missing_ok=True)
    paths["run_manifest"].unlink(missing_ok=True)
    paths["partial_translation_report"].unlink(missing_ok=True)
    paths["function_production_report"].unlink(missing_ok=True)
    paths["pipeline_scalability"].unlink(missing_ok=True)
    paths["mproj_import"].unlink(missing_ok=True)
    paths["mproj_isa_state"].unlink(missing_ok=True)
    if "wide_capability_report" in paths:
        paths["wide_capability_report"].unlink(missing_ok=True)
    input_digest = sha256_file(options.input_elf)
    if options.mproj_cache and options.mproj_pretranslator:
        raise InputError(
            "choose either an existing Mproj cache or a pretranslator, not both"
        )
    mproj_execution: dict[str, Any] | None = None
    effective_mproj_cache = options.mproj_cache
    if (
        options.mproj_pretranslator is not None
        and selected_address_profile != "wide_data64"
    ):
        mproj_execution = run_mproj_pretranslator(
            binary=options.mproj_pretranslator,
            source_path=options.input_elf,
            output_path=paths["mproj_generated_cache"],
        )
        effective_mproj_cache = paths["mproj_generated_cache"]
    mproj_isa_state: dict[str, Any] | None = None
    if effective_mproj_cache is not None:
        mproj_isa_state = build_mproj_guest_isa_state_evidence(
            cache=parse_mproj_cache(effective_mproj_cache),
            source_path=options.input_elf,
        )
        write_json(paths["mproj_isa_state"], mproj_isa_state)
    state_key = stable_digest(
        {
            "input": input_digest,
            "input_path": str(options.input_elf.resolve()),
            "schema": 20,
            "runtime_identity_id": runtime_identity["identity_id"],
            "mproj_isa_state_evidence_id": (
                mproj_isa_state.get("evidence_id") if mproj_isa_state else None
            ),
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
        and paths["entry_evidence"].is_file()
        and paths["executable_ownership"].is_file()
        and paths["module_inventory"].is_file()
    )

    emit("inventory", {"cached": reuse_scan})
    inventory = (
        read_json(paths["module_inventory"])
        if reuse_scan
        else inventory_elf(options.input_elf)
    )
    target_profile = (
        load_target_profile(options.target_profile_path)
        if options.target_profile_path
        else None
    )
    page_compatibility = (
        target_profile.get("page_compatibility", {
            "required_elf_load_alignment": 4096,
        })
        if target_profile is not None
        else {"required_elf_load_alignment": 4096}
    )
    required_elf_load_alignment = int(
        page_compatibility["required_elf_load_alignment"]
    )
    dependency_resolution = (
        resolve_target_dependencies(
            source_inventory=inventory,
            profile=target_profile,
            target_reference_elf=options.target_reference_elf,
        )
        if target_profile is not None
        else {
            "schema_version": DEPENDENCY_RESOLUTION_SCHEMA_VERSION,
            "status": "not_configured",
            "reason_code": "TARGET_PROFILE_NOT_CONFIGURED",
            "unresolved_imports_fail_closed": True,
        }
    )
    write_json(paths["dependency_resolution"], dependency_resolution)
    emit(
        "target_resolve",
        {
            "configured": target_profile is not None,
            "status": dependency_resolution["status"],
        },
    )
    emit("scan", {"cached": reuse_scan})
    if reuse_scan:
        if not paths["functions_index"].is_file():
            build_jsonl_index(
                paths["functions"], index_path=paths["functions_index"]
            )
        functions = IndexedJsonl.open(
            paths["functions"],
            index_path=paths["functions_index"],
            verify_content=True,
        )
        rejected_decode = list(read_jsonl(paths["rejected_decode"]))
    else:
        functions, rejected_decode = scan_elf(
            options.input_elf,
            isa_state_evidence=mproj_isa_state,
            progress=timings.update,
        )
        functions.sort(key=lambda item: str(item["function_id"]))
        write_indexed_jsonl(
            paths["functions"],
            functions,
            index_path=paths["functions_index"],
        )
        write_jsonl(paths["rejected_decode"], rejected_decode)
    write_jsonl(
        paths["entry_evidence"],
        _entry_evidence_records(functions, rejected_decode),
    )
    executable_ownership = build_executable_ownership(
        inventory,
        functions,
        rejected_decode,
        image=Path(options.input_elf).read_bytes(),
    )
    native_ownership_plan = plan_native_ownership_lowering(
        executable_ownership, functions, inventory
    )
    write_json(paths["executable_ownership"], executable_ownership)
    inventory["executable_ownership"] = {
        "schema_version": executable_ownership["schema_version"],
        "ledger_id": executable_ownership["ledger_id"],
        "denominator": executable_ownership["denominator"],
    }

    module_plan = plan_module_reconstruction(
        options.input_elf,
        inventory,
        functions,
        native_ownership_plan=native_ownership_plan,
    )
    _apply_target_resolution(module_plan, dependency_resolution)
    write_json(paths["module_plan"], module_plan)
    inventory["eligibility"] = assess_module_eligibility(
        inventory,
        functions,
        rejected_decode,
        module_plan,
        executable_ownership,
        native_ownership_plan,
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
    dependency_blocked = bool(
        target_profile is not None
        and dependency_resolution.get("status") != "resolved"
    )
    if not isinstance(functions, IndexedJsonl):
        # Scan necessarily discovers packets in memory. Once module admission
        # has consumed that list, the immutable indexed artifact becomes the
        # only packet source for every later stage.
        functions = IndexedJsonl.open(
            paths["functions"], index_path=paths["functions_index"]
        )
    shard_publications: list[Any] = []
    scan_shards = publish_indexed_function_shards(
        store=functions,
        stage="scan",
        root=paths["function_shard_root"],
        input_identity=state_key,
    )
    shard_publications.append(scan_shards)
    write_json(
        paths["state"],
        {
            "schema_version": 6,
            "state_key": state_key,
            "input_sha256": input_digest,
            "phase": "scan_complete",
            "functions_index_id": functions.index_id,
            "scan_shard_manifest_id": scan_shards.manifest["manifest_id"],
        },
    )
    prototypes = load_prototypes(options.prototypes_path)
    analysis_key_body = {
            "contract_version": ANALYSIS_CONTRACT_VERSION,
            "runtime_identity_id": runtime_identity["identity_id"],
            "functions_index_id": functions.index_id,
            "inventory": inventory,
            "prototypes": prototypes,
            "max_instructions": options.max_instructions,
        }
    if selected_address_profile == "wide_data64":
        analysis_key_body["address_profile"] = "wide_data64"
    analysis_key = stable_digest(analysis_key_body)
    reuse_analysis = _analysis_checkpoint_reusable(
        paths=paths,
        analysis_key=analysis_key,
        force=options.force,
    )
    emit(
        "analyze",
        {"functions": len(functions), "cached": reuse_analysis, "progress": 0.0},
    )
    if reuse_analysis:
        analyzed = IndexedJsonl.open(
            paths["analyzed_functions"],
            index_path=paths["analyzed_functions_index"],
            verify_content=True,
        )
        context = read_json(paths["module_context"])
        candidates = read_json(paths["layout_candidates"])
    else:
        def analysis_progress(percent: float) -> None:
            timings.update(
                "analyze",
                {
                    "functions": len(functions),
                    "cached": False,
                    "progress": min(100.0, max(0.0, float(percent))),
                },
            )

        analyzed_packets, context, candidates = analyze_functions(
            functions,
            prototypes=prototypes,
            inventory=inventory,
            max_instructions=options.max_instructions,
            address_profile=options.address_profile,
            progress=analysis_progress,
        )
        analyzed_packets.sort(key=lambda item: str(item["function_id"]))
        write_indexed_jsonl(
            paths["analyzed_functions"],
            analyzed_packets,
            index_path=paths["analyzed_functions_index"],
        )
        analyzed = IndexedJsonl.open(
            paths["analyzed_functions"],
            index_path=paths["analyzed_functions_index"],
        )
    timings.update(
        "analyze",
        {"functions": len(functions), "cached": reuse_analysis, "progress": 100.0},
    )
    analysis_shards = publish_indexed_function_shards(
        store=analyzed,
        stage="analysis",
        root=paths["function_shard_root"],
        input_identity=analysis_key,
    )
    shard_publications.append(analysis_shards)
    context["import_lowerings"] = module_plan.get("import_lowerings", {})
    context["native_ownership_plan"] = native_ownership_plan
    context["target_profile"] = _target_profile_context(target_profile)
    context["dependency_resolution"] = dependency_resolution
    context.pop("mproj_evidence", None)
    mproj_engine = None
    if (
        "mproj" in options.translation_route
        and selected_address_profile != "wide_data64"
    ):
        mproj_engine = prepare_mproj_bridge(
            source_path=options.input_elf,
            packets=analyzed,
            cache_path=effective_mproj_cache,
            pretranslator_path=None,
            generated_cache_path=paths["mproj_generated_cache"],
            report_path=paths["mproj_import"],
            target_profile=target_profile,
            producer_execution=mproj_execution,
        )
    if mproj_engine is not None:
        context["mproj_evidence"] = mproj_engine.evidence()
    dynarmic_engine = None
    if (
        "dynarmic_a32" in options.translation_route
        and selected_address_profile != "wide_data64"
    ):
        if options.dynarmic_helper is None or options.dynarmic_lock is None:
            raise InputError(
                "dynarmic_a32 route requires explicit dynarmic_helper and dynarmic_lock"
            )
        from .dynarmic_branch import DynarmicTranslationEngine
        from .dynarmic_bridge import BridgeLimits

        dynarmic_engine = DynarmicTranslationEngine(
            helper_command=options.dynarmic_helper,
            source_elf=options.input_elf,
            build_metadata=options.dynarmic_lock,
            limits=(
                BridgeLimits.from_mapping(read_json(options.dynarmic_limits))
                if options.dynarmic_limits
                else None
            ),
        )
    write_json(paths["module_context"], context)
    write_json(paths["layout_candidates"], candidates)

    candidate_digest = stable_digest(candidates)
    planning_digest = stable_digest(
        {
            "layout_candidates": candidates,
            "module_context": context,
            "contract_version": (
                3 if selected_address_profile == "wide_data64" else 2
            ),
        }
    )
    write_json(
        paths["analysis_checkpoint"],
        _analysis_checkpoint(
            paths=paths,
            analysis_key=analysis_key,
            functions_index_id=functions.index_id,
            analyzed_index_id=analyzed.index_id,
            candidate_digest=candidate_digest,
            context_digest=stable_digest(context),
        ),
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
            and cached_layouts.get("ledger_version") == (
                3 if selected_address_profile == "wide_data64" else 2
            )
            and cached_layouts.get("status") == "frozen"
        )
    emit(
        "layout",
        {
            "candidates": len(candidates.get("object_candidates", [])),
            "cached": layouts_reusable,
            "progress": 0.0,
        },
    )
    if options.approved_layouts_path:
        frozen = validate_and_freeze_layouts(
            read_json(options.approved_layouts_path), candidates
        )
        if selected_address_profile == "wide_data64" and frozen["ledger_version"] != 3:
            raise InputError("wide_data64 requires a version-3 approved layout ledger")
        timings.update(
            "layout",
            {
                "candidates": len(candidates.get("object_candidates", [])),
                "cached": True,
                "progress": 100.0,
            },
        )
    elif layouts_reusable:
        frozen = read_json(paths["approved_layouts"])
        timings.update(
            "layout",
            {
                "candidates": len(candidates.get("object_candidates", [])),
                "cached": True,
                "progress": 100.0,
            },
        )
    else:
        timings.update(
            "layout",
            {
                "candidates": len(candidates.get("object_candidates", [])),
                "cached": False,
                "progress": 50.0,
            },
        )
        frozen = plan_layouts(
            provider=options.provider,
            candidates=candidates,
            module_context=context,
            functions=analyzed,
            address_profile=selected_address_profile,
        )
        timings.update(
            "layout",
            {
                "candidates": len(candidates.get("object_candidates", [])),
                "cached": False,
                "progress": 100.0,
            },
        )
    frozen["candidate_digest"] = candidate_digest
    frozen["planning_digest"] = planning_digest
    write_json(paths["approved_layouts"], frozen)

    if selected_address_profile == "wide_data64":
        module_plan = plan_module_reconstruction(
            options.input_elf, inventory, functions,
            native_ownership_plan=native_ownership_plan,
            address_profile="wide_data64", frozen_layouts=frozen,
        )
        _apply_target_resolution(module_plan, dependency_resolution)
        write_json(paths["module_plan"], module_plan)
        inventory["eligibility"] = assess_module_eligibility(
            inventory, functions, rejected_decode, module_plan,
            executable_ownership, native_ownership_plan,
        )
        write_json(paths["module_inventory"], inventory)
        module_blocked = not inventory["eligibility"]["can_translate"]
        context["import_lowerings"] = module_plan.get("import_lowerings", {})
        write_json(paths["module_context"], context)

    assembler = resolve_assembler(
        options.assembler_command,
        target=options.target,
        sysroot=options.sysroot,
        allow_gnu_as=options.allow_non_android_toolchain,
    )

    progress_started = time.monotonic()
    progress_last_sent = -1.0
    progress_last_sent_at = progress_started

    def function_production_progress(phase: str, percent: float) -> None:
        nonlocal progress_last_sent, progress_last_sent_at
        now = time.monotonic()
        bounded = min(100.0, max(0.0, float(percent)))
        if (
            bounded < 100.0
            and progress_last_sent >= 0.0
            and now - progress_last_sent_at < 1.0
            and bounded - progress_last_sent < 1.0
        ):
            return
        progress_last_sent = bounded
        progress_last_sent_at = now
        elapsed = max(0.0, now - progress_started)
        eta = (
            round(elapsed * (100.0 - bounded) / bounded, 1)
            if bounded > 0.0 and bounded < 100.0 and elapsed > 0.0
            else 0.0
            if bounded >= 100.0
            else None
        )
        timings.update(
            "function_production",
            {
                "phase": phase,
                "progress": bounded,
                "eta": eta,
                "jobs": options.jobs,
                "route": list(options.translation_route),
            },
        )

    emit(
        "function_production",
        {
            "jobs": options.jobs,
            "model_jobs": options.model_jobs,
            "route": list(options.translation_route),
        },
    )
    function_production_started = time.monotonic()
    production_batch = build_function_production_jobs(
        analyzed,
        provider=options.provider,
        module_context=context,
        layout_candidates=candidates,
        frozen_layouts=frozen,
        generated_dir=paths["generated"],
        manifest_dir=paths["manifests"],
        artifact_dir=root,
        target_style=options.target_style,
        target=options.target,
        translation_route=options.translation_route,
        address_profile=options.address_profile,
        jobs=options.jobs,
        model_jobs=options.model_jobs,
        model_request_limit=options.model_request_limit,
        resource_policy=options.translation_resource_budget,
        force=options.force,
        engines={
            **({"mproj": mproj_engine} if mproj_engine is not None else {}),
            **(
                {"dynarmic_a32": dynarmic_engine}
                if dynarmic_engine is not None
                else {}
            ),
        }
        or None,
        progress=function_production_progress,
    )
    production = run_function_production_jobs(
        production_batch,
        assembler=assembler,
        object_dir=paths["objects"],
        object_report_dir=paths["object_reports"],
        generated_dir=paths["generated"],
        manifest_dir=paths["manifests"],
        progress=function_production_progress,
    )
    production.report["timing_seconds"]["function_production_wall"] = round(
        time.monotonic() - function_production_started,
        6,
    )
    write_json(paths["function_production_report"], production.report)
    emit(
        "function_publication",
        {
            "completed": production.report["counts"]["completed"],
            "object_validated": production.report["counts"]["object_validated"],
        },
    )
    verified_manifests = production.manifests
    translation_failures = production.failures
    verification_failures: list[dict[str, Any]] = []
    translation_shards = publish_translation_function_shards(
        manifests=verified_manifests,
        root=paths["function_shard_root"],
        input_identity=str(read_json(paths["translation_plan"])["plan_digest"]),
    )
    shard_publications.append(translation_shards)
    publish_function_shard_summary(
        paths["function_shards"],
        stages=[item.manifest for item in shard_publications],
    )
    translation_coverage, engine_summary = publish_translation_artifacts(
        root,
        packets=analyzed,
        manifests=verified_manifests,
        outcomes=production.outcomes,
    )

    wide_runtime_report: dict[str, Any] = {"status": "not_applicable"}
    wide_runtime_object: Path | None = None
    wide_runtime_failures: list[dict[str, Any]] = []
    if (
        selected_address_profile == "wide_data64"
        and production.report.get("status") == "complete"
    ):
        try:
            if not options.runtime_compiler_command:
                raise ToolchainError(
                    "wide runtime requires an explicit C compiler command"
                )
            wide_plan = read_json(root / "wide-data-plan.json")
            if (
                wide_plan.get("status") != "frozen"
                or wide_plan.get("admission", {}).get("decision") != "ADMIT"
            ):
                raise ToolchainError("wide runtime requires an admitted wide-data plan")
            families = [
                str(item) for item in frozen.get("selected_families", [])
            ]
            if not families:
                raise ToolchainError(
                    "wide runtime requires an explicit selected-family cohort"
                )
            wide_runtime_report = _build_wide_runtime(
                source_path=paths["wide_runtime_source"],
                object_path=paths["wide_runtime_object"],
                compiler_command=options.runtime_compiler_command,
                target=options.target,
                sysroot=options.sysroot,
                families=families,
                allow_non_android_toolchain=options.allow_non_android_toolchain,
            )
            if wide_runtime_report.get("contract_id") != wide_plan.get(
                "wide_runtime", {}
            ).get("contract_id"):
                raise ToolchainError("built wide runtime differs from the frozen call plan")
            target_binding = bind_runtime_symbols(
                dependency_resolution,
                runtime_name="armport-wide-runtime",
                symbols=list(wide_runtime_report.get("imports", [])),
            )
            wide_runtime_report["target_binding"] = target_binding
            if target_profile is not None and target_binding["status"] != "resolved":
                wide_runtime_report["status"] = "failed"
                wide_runtime_report["reason_code"] = "WIDE_RUNTIME_TARGET_UNRESOLVED"
                wide_runtime_failures.append({
                    "function_id": None,
                    "status": "wide_runtime_failed",
                    "reason": "WIDE_RUNTIME_TARGET_UNRESOLVED",
                    "diagnostics": [],
                })
            else:
                wide_runtime_object = paths["wide_runtime_object"]
        except (OSError, ValueError, KeyError, ToolchainError) as error:
            wide_runtime_report = {
                "schema_version": 1,
                "status": "failed",
                "reason_code": "WIDE_RUNTIME_CONSTRUCTION_FAILED",
                "reason": str(error),
            }
            wide_runtime_failures.append({
                "function_id": None,
                "status": "wide_runtime_failed",
                "reason": "WIDE_RUNTIME_CONSTRUCTION_FAILED",
                "diagnostics": [],
            })
    elif selected_address_profile == "wide_data64":
        wide_runtime_report = {
            "schema_version": 1,
            "status": "not_run",
            "reason_code": "FUNCTION_PRODUCTION_INCOMPLETE",
        }
    write_json(paths["wide_runtime_report"], wide_runtime_report)

    failures = [
        *([module_failure(inventory)] if module_blocked else []),
        *rejected_decode,
        *translation_failures,
        *verification_failures,
        *wide_runtime_failures,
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
        target_profile=target_profile,
        dependency_resolution=dependency_resolution,
        wide_runtime=wide_runtime_report,
    )
    link_succeeded = False
    audit_failed = False
    # Translation admission is per function, but a shared object is admitted
    # only when every function, module, and target dependency fact is complete.
    # Diagnostic/partial modes therefore publish native objects, never a
    # misleading partial shared library.
    can_link = not failures and not module_blocked and not dependency_blocked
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
        if wide_runtime_object is not None:
            support_objects.append(wide_runtime_object)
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
            library_paths=_link_library_paths(options, dependency_resolution),
            libraries=options.libraries,
            extra_arguments=options.linker_arguments,
            extra_objects=support_objects,
            version_script=version_script,
            module_metadata=module_metadata,
            required_elf_load_alignment=required_elf_load_alignment,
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
            runtime_contract=(
                wide_runtime_report
                if wide_runtime_report.get("status") == "passed"
                else None
            ),
            required_elf_load_alignment=required_elf_load_alignment,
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
                target_profile=target_profile,
                runtime_dependencies=dependency_resolution.get(
                    "runtime_libraries", []
                ),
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
                            library_paths=_link_library_paths(
                                options, dependency_resolution
                            ),
                            libraries=options.libraries,
                            extra_arguments=options.linker_arguments,
                            extra_objects=support_objects,
                            version_script=version_script,
                            module_metadata=module_metadata,
                            required_elf_load_alignment=required_elf_load_alignment,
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
    verified_function_ids = {
        str(item["function_id"])
        for item in verified_manifests
        if item.get("status") == "verified"
    }
    run_status = "linked" if linked_library else "incomplete"
    if not linked_library and verified_function_ids:
        run_status = "partial_translation"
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
        "target_dependency_resolution": bool(
            target_profile is not None
            and dependency_resolution.get("status") == "resolved"
        ),
        "release_manifest": True,
    }
    if selected_address_profile == "wide_data64":
        release_gates["wide_runtime"] = (
            wide_runtime_report.get("status") == "passed"
            and elf_audit.get("runtime_contract", {}).get("status") == "passed"
        )
    if run_status == "partial_translation":
        write_json(
            paths["partial_translation_report"],
            _partial_translation_report(
                input_path=options.input_elf,
                input_digest=input_digest,
                paths=paths,
                functions=functions,
                analyzed=analyzed,
                rejected_decode=rejected_decode,
                verified_manifests=verified_manifests,
                engine_summary=engine_summary,
                inventory=inventory,
                module_plan=module_plan,
                dependency_resolution=dependency_resolution,
                release_gates=release_gates,
            ),
        )
    wide_capability: dict[str, Any] | None = None
    if selected_address_profile == "wide_data64":
        producer_names = sorted({
            str(engine["name"])
            for manifest in verified_manifests
            if isinstance(manifest, dict)
            for engine in (manifest.get("engine"),)
            if isinstance(engine, dict) and engine.get("name")
        })
        wide_capability = publish_wide_capability_report(
            paths["wide_capability_report"],
            wide_plan=(
                read_json(root / "wide-data-plan.json")
                if (root / "wide-data-plan.json").is_file()
                else None
            ),
            layouts=frozen,
            runtime_report=wide_runtime_report,
            producer=(
                producer_names[0]
                if len(producer_names) == 1
                else "mixed" if producer_names
                else "no_verified_translation"
            ),
        )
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
        translation_coverage=translation_coverage,
        engine_summary=engine_summary,
        target_profile=target_profile,
    )
    write_json(paths["compatibility"], compatibility)
    production.report["product"] = {
        "link": "linked" if linked_library else "not_linked",
        "loader": str(loader_validation.get("status", "not_run")),
        "behavior": str(validation.get("status", "not_run")),
        "application": str(application_validation.get("status", "not_run")),
        "reproducibility": str(reproducibility.get("status", "not_run")),
    }
    write_json(paths["function_production_report"], production.report)
    stage_timings = timings.finish()
    write_json(
        paths["pipeline_scalability"],
        _pipeline_scalability_report(
            input_digest=input_digest,
            paths=paths,
            stage_timings=stage_timings,
            workers=options.jobs,
            scan_reused=reuse_scan,
            analysis_reused=reuse_analysis,
            layout_reused=layouts_reusable,
            layout_candidate_count=len(candidates.get("object_candidates", [])),
            candidate_digest=candidate_digest,
            planning_digest=planning_digest,
            engine_summary=engine_summary,
            shard_publications=shard_publications,
            function_production=production.report,
        ),
    )
    run_manifest = build_run_manifest(
        input_path=options.input_elf,
        input_sha256=input_digest,
        output_path=linked_library,
        configuration_digest=configuration_digest,
        config_path=options.config_path,
        config_sha256=options.config_sha256,
        config_overrides=options.config_overrides,
        provider_identity=options.provider_identity,
        translation_route=options.translation_route,
        target=options.target,
        assembler_command=options.assembler_command,
        linker_command=options.linker_command,
        runner_commands=_runner_commands(options),
        stage_timings=stage_timings,
        status=run_status,
        release_gates=release_gates,
        artifact_paths=paths,
        runtime_identity=runtime_identity,
        target_profile=target_profile,
        dependency_resolution=dependency_resolution,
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
        "partial_output": bool(not linked_library and verified_function_ids),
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
        "target_profile": _target_profile_context(target_profile),
        "dependency_resolution": {
            "status": dependency_resolution.get("status"),
            "resolution_id": dependency_resolution.get("resolution_id"),
            "counts": dependency_resolution.get("counts", {}),
        },
        "elf_audit": {
            "status": elf_audit.get("status"),
            "diagnostics": len(elf_audit.get("diagnostics", [])),
        },
        "wide_runtime": {
            "status": wide_runtime_report.get("status"),
            "contract_id": wide_runtime_report.get("contract_id"),
            "object_audit": wide_runtime_report.get("object_audit", {}).get("status"),
        },
        **(
            {
                "wide_capability": {
                    "status": wide_capability["status"],
                    "reason_code": wide_capability["reason_code"],
                }
            }
            if wide_capability is not None else {}
        ),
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
        "translation": engine_summary,
        "function_production": {
            "status": production.report["status"],
            "counts": production.report["counts"],
            "report": str(paths["function_production_report"]),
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
            "schema_version": 6,
            "state_key": state_key,
            "input_sha256": input_digest,
            "phase": "complete",
            "summary": str(paths["summary"]),
        },
    )
    (progress or (lambda _stage, _detail: None))("complete", summary)
    return summary


def _build_wide_runtime(**arguments: Any) -> dict[str, Any]:
    """Load the wide-only runtime builder only for a selected wide run."""

    from .wide_runtime import build_wide_runtime

    return build_wide_runtime(**arguments)


def _entry_evidence_records(
    functions: Any,
    rejected_decode: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Publish one canonical entry-proof record for every decoded candidate."""

    records: dict[str, dict[str, Any]] = {}
    for function in functions:
        evidence = function.get("extraction_evidence", {})
        function_id = str(function["function_id"])
        body = {
            "schema_version": 6,
            "function_id": function_id,
            "symbol": function.get("symbol"),
            "status": "accepted",
            "section": function.get("section"),
            "identity": evidence.get("identity", {}),
            "boundary": evidence.get("boundary", {}),
            "entry_mode": evidence.get("entry_mode", "unknown"),
            "entry_mode_proof": evidence.get("entry_mode_proof"),
            "decoder_contract": evidence.get("decoder_contract"),
            "ownership": evidence.get("ownership"),
        }
        records[function_id] = {**body, "entry_id": stable_digest(body)}
    for rejection in rejected_decode:
        evidence = rejection.get("entry_evidence")
        function_id = rejection.get("function_id")
        if not isinstance(evidence, dict) or not isinstance(function_id, str):
            continue
        existing = records.get(function_id)
        if existing is not None and existing.get("status") == "accepted":
            continue
        reasons = sorted(
            {
                *(existing.get("reasons", []) if existing else []),
                str(rejection.get("reason", "unsupported decode")),
            }
        )
        body = {
            "schema_version": 6,
            "function_id": function_id,
            "symbol": rejection.get("symbol"),
            "status": "rejected",
            "identity": evidence.get("identity", {}),
            "boundary": evidence.get("boundary", {}),
            "entry_mode": evidence.get("entry_mode", "unknown"),
            "entry_mode_proof": evidence.get("entry_mode_proof"),
            "decoder_contract": evidence.get("decoder_contract"),
            "ownership": evidence.get("ownership"),
            "reasons": reasons,
        }
        records[function_id] = {**body, "entry_id": stable_digest(body)}
    return [records[key] for key in sorted(records)]


def _partial_translation_report(
    *,
    input_path: Path,
    input_digest: str,
    paths: dict[str, Path],
    functions: list[dict[str, Any]],
    analyzed: list[dict[str, Any]],
    rejected_decode: list[dict[str, Any]],
    verified_manifests: list[dict[str, Any]],
    engine_summary: dict[str, Any],
    inventory: dict[str, Any],
    module_plan: dict[str, Any],
    dependency_resolution: dict[str, Any],
    release_gates: dict[str, bool],
) -> dict[str, Any]:
    """Describe useful native work without representing it as a library."""

    verified = [
        item for item in verified_manifests if item.get("status") == "verified"
    ]
    manifest_statuses = Counter(
        str(item.get("status")) for item in verified_manifests
    )
    assemblies = sorted(
        str(path.resolve())
        for path in paths["generated"].rglob("*")
        if path.is_file() and path.suffix.lower() == ".s"
    )
    objects = sorted(
        str(path.resolve())
        for path in paths["objects"].rglob("*.o")
        if path.is_file()
    )
    translation_counts = engine_summary.get("counts", {})
    return {
        "schema_version": 1,
        "status": "partial_translation",
        "input": {"path": str(input_path.resolve()), "sha256": input_digest},
        "translation_admission": {
            "status": "completed",
            "functions_extracted": len(functions),
            "functions_analyzed": len(analyzed),
            "functions_verified": len(verified),
            "decode_rejections": len(rejected_decode),
            "manifest_statuses": dict(sorted(manifest_statuses.items())),
            "source_instructions": int(
                translation_counts.get("source_instructions", 0)
            ),
            "verified_source_instructions": int(
                translation_counts.get("verified_source_instructions", 0)
            ),
        },
        "complete_module_link_admission": {
            "status": "blocked",
            "module_status": module_plan.get("status"),
            "module_blockers": inventory["eligibility"].get("blockers", []),
            "target_dependencies": {
                "status": dependency_resolution.get("status"),
                "counts": dependency_resolution.get("counts", {}),
            },
        },
        "release_admission": {
            "status": "blocked",
            "pre_release": False,
            "apk_eligible": False,
            "gates": release_gates,
        },
        "outputs": {
            "assemblies": assemblies,
            "objects": objects,
            "manifests": str(paths["manifests"].resolve()),
            "translation_coverage": str(paths["translation_coverage"].resolve()),
            "shared_library": None,
            "apk": None,
        },
    }


def _analysis_checkpoint(
    *,
    paths: dict[str, Path],
    analysis_key: str,
    functions_index_id: str,
    analyzed_index_id: str,
    candidate_digest: str,
    context_digest: str,
) -> dict[str, Any]:
    body = {
        "schema_version": 1,
        "analysis_key": analysis_key,
        "functions_index_id": functions_index_id,
        "analyzed_index_id": analyzed_index_id,
        "candidate_digest": candidate_digest,
        "context_digest": context_digest,
        "artifacts": {
            name: {
                "bytes": paths[name].stat().st_size,
                "sha256": sha256_file(paths[name]),
            }
            for name in (
                "analyzed_functions",
                "analyzed_functions_index",
                "module_context",
                "layout_candidates",
            )
        },
    }
    return {**body, "checkpoint_id": stable_digest(body)}


def _analysis_checkpoint_reusable(
    *, paths: dict[str, Path], analysis_key: str, force: bool
) -> bool:
    if force or not paths["analysis_checkpoint"].is_file():
        return False
    required = (
        "analyzed_functions",
        "analyzed_functions_index",
        "module_context",
        "layout_candidates",
    )
    if any(not paths[name].is_file() for name in required):
        return False
    try:
        checkpoint = read_json(paths["analysis_checkpoint"])
        body = {
            key: value
            for key, value in checkpoint.items()
            if key != "checkpoint_id"
        }
        if (
            checkpoint.get("schema_version") != 1
            or checkpoint.get("analysis_key") != analysis_key
            or checkpoint.get("checkpoint_id") != stable_digest(body)
        ):
            return False
        artifacts = checkpoint.get("artifacts", {})
        for name in required:
            identity = artifacts.get(name, {})
            if (
                identity.get("bytes") != paths[name].stat().st_size
                or identity.get("sha256") != sha256_file(paths[name])
            ):
                return False
        store = IndexedJsonl.open(
            paths["analyzed_functions"],
            index_path=paths["analyzed_functions_index"],
        )
        return store.index_id == checkpoint.get("analyzed_index_id")
    except (OSError, TypeError, ValueError):
        return False


def _pipeline_scalability_report(
    *,
    input_digest: str,
    paths: dict[str, Path],
    stage_timings: list[dict[str, Any]],
    workers: int,
    scan_reused: bool,
    analysis_reused: bool,
    layout_reused: bool,
    layout_candidate_count: int,
    candidate_digest: str,
    planning_digest: str,
    engine_summary: dict[str, Any],
    shard_publications: list[Any],
    function_production: dict[str, Any],
) -> dict[str, Any]:
    """Publish resource and determinism evidence for one complete pipeline run."""

    packet_stores: dict[str, Any] = {}
    for name, source_key, index_key in (
        ("extracted", "functions", "functions_index"),
        ("analyzed", "analyzed_functions", "analyzed_functions_index"),
    ):
        index = read_json(paths[index_key])
        source = index.get("source", {})
        packet_stores[name] = {
            "path": str(paths[source_key].resolve()),
            "index_path": str(paths[index_key].resolve()),
            "index_id": index.get("index_id"),
            "packet_count": len(index.get("records", [])),
            "bytes": source.get("bytes"),
            "sha256": source.get("sha256"),
            "access": "lazy_indexed_jsonl",
        }

    semantic_artifacts: dict[str, Any] = {}
    for name in (
        "module_context",
        "layout_candidates",
        "approved_layouts",
        "translation_plan",
        "translation_coverage",
        "engine_summary",
    ):
        path = paths[name]
        if path.is_file():
            semantic_artifacts[name] = {
                "bytes": path.stat().st_size,
                "sha256": sha256_file(path),
            }

    cache_hits = sum(
        int(values.get("cache_hits", 0))
        for values in engine_summary.get("session", {}).get("engines", {}).values()
        if isinstance(values, dict)
    )
    peak_values = [
        int(item["process_peak_rss_bytes"])
        for item in stage_timings
        if isinstance(item.get("process_peak_rss_bytes"), int)
    ]
    body = {
        "schema_version": 1,
        "input_sha256": input_digest,
        "execution": {
            "workers": workers,
            "packet_window_per_parallel_stage": max(workers * 2, 1),
            "stage_count": len(stage_timings),
        },
        "resources": {
            "measurement_scope": "host_process_lifetime_high_watermark",
            "process_peak_rss_bytes": max(peak_values, default=None),
            "cpu_duration_ms": round(
                sum(float(item.get("cpu_duration_ms", 0.0)) for item in stage_timings),
                3,
            ),
            "wall_duration_ms": round(
                sum(float(item.get("duration_ms", 0.0)) for item in stage_timings),
                3,
            ),
        },
        "stages": stage_timings,
        "function_production": {
            "report": str(paths["function_production_report"].resolve()),
            "status": function_production.get("status"),
            "counts": function_production.get("counts", {}),
            "workers": function_production.get("workers", {}),
            "model": function_production.get("model", {}),
            "timing_seconds": function_production.get("timing_seconds", {}),
        },
        "packet_stores": packet_stores,
        "cache_reuse": {
            "scan_reused": scan_reused,
            "scan_packets_reused": (
                packet_stores["extracted"]["packet_count"] if scan_reused else 0
            ),
            "analysis_reused": analysis_reused,
            "analysis_packets_reused": (
                packet_stores["analyzed"]["packet_count"]
                if analysis_reused
                else 0
            ),
            "layout_reused": layout_reused,
            "layout_candidates_reused": (
                layout_candidate_count if layout_reused else 0
            ),
            "translation_cache_hits": cache_hits,
            "function_shards": {
                item.manifest["stage"]: {
                    "reused": item.reused_shards,
                    "rebuilt": item.rebuilt_shards,
                }
                for item in shard_publications
            },
        },
        "function_shards": {
            "policy": "sha256_function_id_mod_16_v1",
            "shard_count": 16,
            "worker_count_is_not_identity_input": True,
            "stages": {
                item.manifest["stage"]: {
                    "manifest_id": item.manifest["manifest_id"],
                    "record_count": item.manifest["record_count"],
                    "canonical_record_digest": item.manifest[
                        "canonical_record_digest"
                    ],
                }
                for item in shard_publications
            },
        },
        "semantic_digests": {
            "layout_candidates": candidate_digest,
            "layout_planning": planning_digest,
            "artifacts": semantic_artifacts,
        },
    }
    return {**body, "report_id": stable_digest(body)}


def _blocked_module_summary(
    *,
    options: RunOptions,
    paths: dict[str, Path],
    input_digest: str,
    configuration_digest: str,
    functions: list[dict[str, Any]],
    rejected_decode: list[dict[str, Any]],
    inventory: dict[str, Any],
    dependency_resolution: dict[str, Any],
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
            "target_dependency_resolution": (
                dependency_resolution.get("status") == "resolved"
            ),
            "release_manifest": True,
        },
        "module_eligibility": inventory["eligibility"],
        "target_profile": (
            {
                "path": str(options.target_profile_path.resolve()),
                "configured": True,
            }
            if options.target_profile_path
            else {"configured": False}
        ),
        "dependency_resolution": {
            "status": dependency_resolution.get("status"),
            "resolution_id": dependency_resolution.get("resolution_id"),
            "counts": dependency_resolution.get("counts", {}),
        },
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
    target_profile: dict[str, Any] | None,
    dependency_resolution: dict[str, Any],
    wide_runtime: dict[str, Any] | None = None,
) -> str:
    """Hash effective release inputs without recording command-line secrets."""

    body = {
            "input_sha256": input_digest,
            "scan_state": state_key,
            "target": options.target,
            "target_style": options.target_style,
            "translation_route": options.translation_route,
            "mproj_cache_sha256": _optional_file_digest(options.mproj_cache),
            "mproj_pretranslator_sha256": _optional_file_digest(
                options.mproj_pretranslator
            ),
            # Helper bytes and approved build metadata belong to the optional
            # engine identity, not the shared scan/extract configuration. This
            # keeps changes confined to Dynarmic translation results.
            "dynarmic_selected": "dynarmic_a32" in options.translation_route,
            "model_request_limit": options.model_request_limit,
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
            "runtime_compiler_command_digest": stable_digest(
                options.runtime_compiler_command or "auto"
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
            "target_profile": _target_profile_context(target_profile),
            "target_reference_sha256": _optional_file_digest(
                options.target_reference_elf
            ),
            "dependency_resolution": dependency_resolution,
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
    if options.address_profile is not None:
        body["address_profile"] = resolve_address_profile(options.address_profile)
    if wide_runtime and wide_runtime.get("status") != "not_applicable":
        body["wide_runtime"] = {
            "status": wide_runtime.get("status"),
            "contract_id": wide_runtime.get("contract_id"),
            "object_sha256": wide_runtime.get("object_sha256"),
            "target_binding": wide_runtime.get("target_binding"),
        }
    return stable_digest(body)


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


def _apply_target_resolution(
    module_plan: dict[str, Any], resolution: dict[str, Any]
) -> None:
    """Bind module metadata and engine import names to one resolved profile."""

    if resolution.get("status") == "not_configured":
        return
    module_plan["dependency_resolution_id"] = resolution.get("resolution_id")
    dynamic = module_plan.setdefault("dynamic", {})
    dynamic["source_needed"] = list(dynamic.get("needed", []))
    if resolution.get("status") != "resolved":
        module_plan["status"] = "unsupported"
        module_plan.setdefault("diagnostics", []).append(
            {
                "code": "TARGET_DEPENDENCY_RESOLUTION_FAILED",
                "message": (
                    "the selected target profile leaves a dependency, runtime "
                    "counterpart, symbol, or calling contract unresolved"
                ),
                "resolution_id": resolution.get("resolution_id"),
                "counts": resolution.get("counts", {}),
            }
        )
        return

    dynamic["needed"] = list(resolution.get("direct_target_sonames", []))
    profile_lowerings = target_profile_import_lowerings(resolution)
    lowerings = module_plan.setdefault("import_lowerings", {})
    lowerings.update(profile_lowerings)
    allowed = set(module_plan.get("allowed_imports", []))
    allowed.update(
        str(item.get("target_symbol"))
        for item in resolution.get("symbols", [])
        if item.get("status") in {"resolved", "adapter"}
        and item.get("target_symbol")
    )
    module_plan["allowed_imports"] = sorted(allowed)
    module_plan["target_profile_import_lowerings"] = profile_lowerings


def _target_profile_context(
    profile: dict[str, Any] | None,
) -> dict[str, Any]:
    if profile is None:
        return {"configured": False}
    return {
        "configured": True,
        "name": profile["name"],
        "profile_id": profile["profile_id"],
        "profile_sha256": profile["profile_sha256"],
        "source_abi": profile["source_abi"],
        "target_abi": profile["target_abi"],
        "android_api_level": profile["android_api_level"],
        "page_compatibility": dict(profile.get("page_compatibility", {
            "supported_host_page_sizes": [4096],
            "required_elf_load_alignment": 4096,
            "required_apk_native_entry_alignment": 4096,
            "apk_native_libraries_uncompressed": False,
        })),
        "validation_identity": profile["device_runtime_validation_identity"],
    }


def _link_library_paths(
    options: RunOptions, resolution: dict[str, Any]
) -> list[Path]:
    values = [
        *(Path(item) for item in resolution.get("selected_library_roots", [])),
        *options.library_paths,
    ]
    result: list[Path] = []
    seen: set[Path] = set()
    for value in values:
        resolved = value.resolve()
        if resolved not in seen:
            seen.add(resolved)
            result.append(resolved)
    return result

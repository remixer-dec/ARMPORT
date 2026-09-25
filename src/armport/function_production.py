"""Bounded whole-function translation, assembly, and object production."""

from __future__ import annotations

import os
import shutil
import statistics
import tempfile
import threading
import time
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from .address_profile import resolve_address_profile
from .edge_engine import EdgeTranslationEngine
from .errors import InputError
from .io import read_json, safe_name, stable_digest, write_json
from .mproj_integration_scheduler import (
    DEFAULT_ESTIMATED_WORKER_BYTES,
    InsufficientIntegrationMemory,
    ResourceBudget,
    integration_resource_budget,
)
from .models import SCHEMA_VERSION, TranslationManifest
from .provider import BoundedModelProvider, ModelProvider
from .rule_engine import RuleTranslationEngine
from .target_profile import wide_call_adapters_for_resolution
from .translate import (
    LlmTranslationEngine,
    _UnavailableWideEngine,
    _layout_state_for_packet,
    _related_prototypes,
    _translate_one,
    _translation_source_digest,
    _wide_layout_facts,
)
from .translation_artifacts import (
    TranslationEventLog,
    update_region_fragment_verification,
    write_translation_plan,
)
from .translation_engine import TranslationEngine, build_function_plan
from .verify import Assembler, _verify_one_translation


@dataclass(frozen=True, slots=True)
class FunctionProductionJob:
    """One immutable, statically ready function-production job."""

    function_id: str
    source_digest: str
    staging_key: str
    packet: dict[str, Any]
    function_plan: dict[str, Any]
    route: tuple[str, ...]
    engines: Mapping[str, TranslationEngine]
    module_context: dict[str, Any]
    layout_candidates: dict[str, Any]
    frozen_layouts: dict[str, Any]
    wide_plan: dict[str, Any] | None
    canonical_generated_dir: Path
    canonical_manifest_dir: Path
    target_style: str
    target: str
    force: bool
    required_checks: tuple[str, ...]


@dataclass(slots=True)
class FunctionProductionResult:
    """One final function result retained for deterministic publication."""

    function_id: str
    phase_status: str
    manifest: dict[str, Any]
    failure: dict[str, Any] | None
    outcome: dict[str, Any]
    staging_root: Path | None = None
    source_path: Path | None = None
    manifest_path: Path | None = None
    object_path: Path | None = None
    object_report_path: Path | None = None
    fragment_verification_status: str | None = None
    translation_seconds: float = 0.0
    verification_seconds: float = 0.0
    terminal_failure: bool = False
    events: list[tuple[str, dict[str, Any]]] = field(default_factory=list)


@dataclass(slots=True)
class FunctionProductionBatch:
    """Frozen jobs, unresolved inputs, and one run-wide resource allowance."""

    jobs: list[FunctionProductionJob]
    unresolved: list[FunctionProductionResult]
    plans: list[dict[str, Any]]
    resource_budget: ResourceBudget
    configured_workers: int
    effective_workers: int
    configured_model_workers: int
    model_request_limit: int | None
    provider: BoundedModelProvider | None
    artifact_dir: Path
    aggregate_plan: dict[str, Any]


@dataclass(slots=True)
class FunctionProductionRun:
    manifests: list[dict[str, Any]]
    failures: list[dict[str, Any]]
    outcomes: list[dict[str, Any]]
    results: list[FunctionProductionResult]
    report: dict[str, Any]


class _BufferedEventLog:
    """Collect one worker's translation events for ordered coordinator replay."""

    def __init__(self) -> None:
        self.events: list[tuple[str, dict[str, Any]]] = []

    def emit(self, event_type: str, **detail: Any) -> dict[str, Any]:
        self.events.append((event_type, dict(detail)))
        return {"type": event_type, **detail}


class _TrackedAssembler:
    """Measure actual overlapping assembler subprocess calls."""

    def __init__(self, assembler: Assembler) -> None:
        self.assembler = assembler
        self._lock = threading.Lock()
        self._active = 0
        self.peak_active = 0

    def assemble(self, source: Path, output: Path) -> Any:
        with self._lock:
            self._active += 1
            self.peak_active = max(self.peak_active, self._active)
        try:
            return self.assembler.assemble(source, output)
        finally:
            with self._lock:
                self._active -= 1


def build_function_production_jobs(
    packets: Sequence[dict[str, Any]],
    *,
    provider: ModelProvider | None,
    module_context: dict[str, Any],
    layout_candidates: dict[str, Any],
    frozen_layouts: dict[str, Any],
    generated_dir: Path,
    manifest_dir: Path,
    artifact_dir: Path,
    target_style: str = "unknown_production",
    target: str = "aarch64-linux-android21",
    translation_route: list[str] | None = None,
    address_profile: str | None = None,
    jobs: int = 1,
    model_jobs: int = 1,
    model_request_limit: int | None = None,
    resource_policy: dict[str, Any] | None = None,
    force: bool = False,
    engines: dict[str, TranslationEngine] | None = None,
    progress: Callable[[str, float], None] | None = None,
) -> FunctionProductionBatch:
    """Freeze all function jobs before any producer or compiler is invoked."""

    if jobs <= 0:
        raise InputError("function-production jobs must be positive")
    if model_jobs <= 0:
        raise InputError("model_jobs must be positive")
    if model_request_limit is not None and model_request_limit <= 0:
        raise InputError("model_request_limit must be positive")

    report = progress or (lambda _phase, _percent: None)
    packet_list = sorted(list(packets), key=lambda item: str(item["function_id"]))
    report("prepare", 0.0)
    function_ids = [str(packet["function_id"]) for packet in packet_list]
    duplicate = next(
        (item for index, item in enumerate(function_ids[1:], 1)
         if item == function_ids[index - 1]),
        None,
    )
    if duplicate is not None:
        raise InputError(f"duplicate function_id before production: {duplicate}")

    policy = dict(resource_policy or {})
    try:
        budget = integration_resource_budget(
            configured_maximum_workers=jobs,
            estimated_worker_bytes=int(
                policy.get("estimated_worker_bytes", DEFAULT_ESTIMATED_WORKER_BYTES)
            ),
            memory_reserve_bytes=int(
                policy.get("memory_reserve_bytes", 2 * 1024**3)
            ),
            memory_headroom_percent=float(
                policy.get("memory_headroom_percent", 15.0)
            ),
            configured_memory_limit_bytes=(
                int(policy["memory_limit_bytes"])
                if policy.get("memory_limit_bytes") is not None
                else None
            ),
        )
    except (InsufficientIntegrationMemory, ValueError) as error:
        raise InputError(f"function-production resource budget failed: {error}") from error
    preliminary_workers = max(
        1, min(jobs, budget.worker_limit, max(len(packet_list), 1))
    )
    bounded_provider = (
        BoundedModelProvider(
            provider,
            model_jobs=model_jobs,
            request_limit=model_request_limit,
        )
        if provider is not None
        else None
    )

    selected_profile = resolve_address_profile(address_profile)
    route = list(translation_route or ["llm"])
    if not route:
        raise InputError("translation route must contain at least one engine")
    if len(route) != len(set(route)):
        raise InputError("translation route cannot contain duplicate engines")
    registry: dict[str, TranslationEngine] = {"rules": RuleTranslationEngine()}
    if bounded_provider is not None:
        registry["llm"] = LlmTranslationEngine(bounded_provider)
        registry["edge"] = EdgeTranslationEngine(bounded_provider)
    if engines:
        registry.update(engines)
    if selected_profile == "wide_data64":
        for name in ("mproj", "dynarmic_a32"):
            registry.setdefault(name, _UnavailableWideEngine(name))
    missing = [name for name in route if name not in registry]
    if missing:
        raise InputError("translation engine is not available: " + missing[0])

    wide_plans_by_id: dict[str, dict[str, Any]] = {}
    if selected_profile == "wide_data64" and frozen_layouts.get("ledger_version") == 3:
        from .wide_data import build_wide_data_plan, wide_plan_for_function

        selected_families = frozen_layouts.get("selected_families")
        if not isinstance(selected_families, list) or not selected_families:
            raise InputError(
                "wide_data64 requires selected_families in the frozen layouts"
            )
        module_wide_plan = build_wide_data_plan(
            selected_families=selected_families,
            layout_candidates=layout_candidates,
            approved_layouts=frozen_layouts,
            module_context=module_context,
            functions=packet_list,
            call_adapters=wide_call_adapters_for_resolution(
                module_context.get("dependency_resolution", {})
            ),
        )
        wide_plans_by_id = {
            function_id: view
            for function_id in function_ids
            if (view := wide_plan_for_function(function_id, module_wide_plan))
            is not None
        }
        write_json(artifact_dir / "wide-data-plan.json", module_wide_plan)

    plans: list[dict[str, Any]] = []
    unresolved: list[FunctionProductionResult] = []
    ready: list[FunctionProductionJob] = []
    total_packets = len(packet_list)
    for index, packet in enumerate(packet_list, 1):
        if index == total_packets or index % 128 == 0:
            report("prepare", 40.0 * index / max(total_packets, 1))
        function_id = str(packet["function_id"])
        layout_facts, missing_layouts = _layout_state_for_packet(
            packet, layout_candidates, frozen_layouts
        )
        wide_plan = wide_plans_by_id.get(function_id)
        if wide_plan is not None:
            layout_facts = _wide_layout_facts(
                layout_facts, wide_plan, frozen_layouts
            )
        if wide_plan is not None and frozen_layouts.get("ledger_version") == 3:
            admitted_opaque = {
                str(candidate_id)
                for family in layout_facts
                if family.get("outcome") == "opaque"
                for candidate_id in family.get("source_candidates", [])
                if any(
                    reference.get("object_family") == family.get("object_family")
                    for reference in wide_plan.get("family_references", [])
                )
            }
            missing_layouts = sorted(set(missing_layouts) - admitted_opaque)
        native_ownership = (
            module_context.get("native_ownership_plan", {})
            .get("functions", {})
            .get(function_id)
        )
        plan = build_function_plan(
            packet=packet,
            related_prototypes=_related_prototypes(packet, module_context),
            layout_facts=layout_facts,
            target_style=target_style,
            target=target,
            route=route,
            address_profile=address_profile,
            wide_contract_id=(wide_plan["contract_id"] if wide_plan else None),
            native_ownership=(
                native_ownership if isinstance(native_ownership, dict) else None
            ),
        )
        plans.append(plan)
        source_digest = _translation_source_digest(
            packet=packet,
            function_plan=plan,
            route=route,
            engines=registry,
            module_context=module_context,
            layout_facts=layout_facts,
            target_style=target_style,
            target=target,
        )
        reasons = _static_unresolved_reasons(
            packet=packet,
            route=route,
            registry=registry,
            missing_layouts=missing_layouts,
        )
        if reasons:
            unresolved.append(
                _nonexecuted_result(
                    function_id=function_id,
                    source_digest=source_digest,
                    plan=plan,
                    route=route,
                    target=target,
                    phase_status="unresolved",
                    reason_code="FUNCTION_PRODUCTION_INPUT_UNRESOLVED",
                    reasons=reasons,
                )
            )
            continue
        ready.append(
            FunctionProductionJob(
                function_id=function_id,
                source_digest=source_digest,
                staging_key=safe_name(function_id),
                packet=packet,
                function_plan=plan,
                route=tuple(route),
                engines=registry,
                module_context=module_context,
                layout_candidates=layout_candidates,
                frozen_layouts=frozen_layouts,
                wide_plan=wide_plan,
                canonical_generated_dir=generated_dir,
                canonical_manifest_dir=manifest_dir,
                target_style=target_style,
                target=target,
                force=force,
                required_checks=(
                    "assembly_policy",
                    "assembler",
                    "object_identity",
                    "relocations_cfg",
                    "aapcs64",
                    "structure",
                    "layout",
                    "ownership",
                    *(("wide_contract",) if wide_plan is not None else ()),
                ),
            )
        )

    if len(ready) + len(unresolved) != len(packet_list):
        raise RuntimeError("function-production predispatch accounting is incomplete")
    effective_workers = min(jobs, budget.worker_limit, len(ready)) if ready else 0
    if bounded_provider is not None:
        bounded_provider.set_effective_jobs(effective_workers)
    artifact_dir.mkdir(parents=True, exist_ok=True)
    aggregate_plan = write_translation_plan(
        artifact_dir,
        plans=plans,
        route=route,
        target=target,
        target_style=target_style,
        engines=[registry[name].identity() for name in route],
        address_profile=address_profile,
    )
    report("prepare", 45.0)
    return FunctionProductionBatch(
        jobs=ready,
        unresolved=unresolved,
        plans=plans,
        resource_budget=budget,
        configured_workers=jobs,
        effective_workers=effective_workers,
        configured_model_workers=model_jobs,
        model_request_limit=model_request_limit,
        provider=bounded_provider,
        artifact_dir=artifact_dir,
        aggregate_plan=aggregate_plan,
    )


def run_function_production_jobs(
    batch: FunctionProductionBatch,
    *,
    assembler: Assembler,
    object_dir: Path,
    object_report_dir: Path,
    generated_dir: Path,
    manifest_dir: Path,
    progress: Callable[[str, float], None] | None = None,
) -> FunctionProductionRun:
    """Run ready jobs under one pool, then publish in canonical order."""

    progress_report = progress or (lambda _phase, _percent: None)
    started = time.monotonic()
    total_results = len(batch.jobs) + len(batch.unresolved)
    progress_report("execute", 45.0)
    event_log = TranslationEventLog(
        batch.artifact_dir / "translation-events.jsonl"
    )
    event_log.emit(
        "function_production_started",
        plan_digest=batch.aggregate_plan["plan_digest"],
        functions=len(batch.jobs) + len(batch.unresolved),
        ready=len(batch.jobs),
        effective_workers=batch.effective_workers,
    )
    staging_root = Path(
        tempfile.mkdtemp(prefix=".function-production-", dir=batch.artifact_dir)
    )
    tracked_assembler = _TrackedAssembler(assembler)
    completed: list[FunctionProductionResult] = []
    not_dispatched: list[FunctionProductionJob] = []
    try:
        if batch.effective_workers == 0:
            not_dispatched = list(batch.jobs)
        elif batch.effective_workers == 1:
            for index, job in enumerate(batch.jobs):
                try:
                    result = _execute_job(
                        job,
                        staging_root=staging_root,
                        assembler=tracked_assembler,
                        provider=batch.provider,
                    )
                    _validate_worker_result(job, result)
                except Exception as error:  # same boundary as the pooled path
                    result = _exception_result(job, error)
                completed.append(result)
                progress_report(
                    "execute",
                    45.0 + 55.0 * (len(batch.unresolved) + len(completed))
                    / max(total_results, 1),
                )
                if result.terminal_failure:
                    not_dispatched.extend(batch.jobs[index + 1 :])
                    break
        else:
                completed, not_dispatched = _run_bounded_pool(
                    batch.jobs,
                    workers=batch.effective_workers,
                    staging_root=staging_root,
                    assembler=tracked_assembler,
                    provider=batch.provider,
                    completed_callback=lambda count: progress_report(
                        "execute",
                        45.0 + 55.0 * (len(batch.unresolved) + count)
                        / max(total_results, 1),
                    ),
                )
        all_results = [*batch.unresolved, *completed]
        all_results.extend(
            _nonexecuted_result(
                function_id=job.function_id,
                source_digest=job.source_digest,
                plan=job.function_plan,
                route=list(job.route),
                target=job.target,
                phase_status="not_dispatched",
                reason_code="FUNCTION_PRODUCTION_STOPPED",
                reasons=["job was not dispatched after a terminal function failure"],
            )
            for job in not_dispatched
        )
        _validate_complete_results(batch, all_results)
        progress_report("publish", 98.0)
        publication_started = time.monotonic()
        _publish_results(
            all_results,
            generated_dir=generated_dir,
            manifest_dir=manifest_dir,
            object_dir=object_dir,
            object_report_dir=object_report_dir,
        )
        publication_seconds = time.monotonic() - publication_started
        all_results.sort(key=lambda item: item.function_id)
        manifests = [item.manifest for item in all_results]
        failures = [
            item.failure for item in all_results if item.failure is not None
        ]
        outcomes = [item.outcome for item in all_results]
        report = _production_report(
            batch=batch,
            results=all_results,
            wall_seconds=time.monotonic() - started,
            publication_seconds=publication_seconds,
            compiler_process_peak=tracked_assembler.peak_active,
        )
        write_json(batch.artifact_dir / "function-production-report.json", report)
        for result in sorted(all_results, key=lambda item: item.function_id):
            for event_type, detail in result.events:
                event_log.emit(event_type, **detail)
        event_log.emit(
            "function_production_completed",
            plan_digest=batch.aggregate_plan["plan_digest"],
            functions=len(all_results),
            failures=len(failures),
            effective_workers=batch.effective_workers,
        )
        progress_report("complete", 100.0)
        return FunctionProductionRun(
            manifests=manifests,
            failures=failures,
            outcomes=outcomes,
            results=all_results,
            report=report,
        )
    finally:
        shutil.rmtree(staging_root, ignore_errors=True)


def _run_bounded_pool(
    jobs: list[FunctionProductionJob],
    *,
    workers: int,
    staging_root: Path,
    assembler: Assembler,
    provider: BoundedModelProvider | None,
    completed_callback: Callable[[int], None] | None = None,
) -> tuple[list[FunctionProductionResult], list[FunctionProductionJob]]:
    iterator = iter(jobs)
    completed: list[FunctionProductionResult] = []
    undispatched: list[FunctionProductionJob] = []
    stop = False
    submitted: set[str] = set()
    with ThreadPoolExecutor(max_workers=workers) as executor:
        pending: dict[Future[FunctionProductionResult], FunctionProductionJob] = {}

        def submit_one() -> bool:
            try:
                job = next(iterator)
            except StopIteration:
                return False
            submitted.add(job.function_id)
            future = executor.submit(
                _execute_job,
                job,
                staging_root=staging_root,
                assembler=assembler,
                provider=provider,
            )
            pending[future] = job
            return True

        for _ in range(max(1, workers * 2)):
            if not submit_one():
                break
        while pending:
            done, _ = wait(set(pending), return_when=FIRST_COMPLETED)
            for future in done:
                job = pending.pop(future)
                if future.cancelled():
                    undispatched.append(job)
                    continue
                try:
                    result = future.result()
                    _validate_worker_result(job, result)
                except Exception as error:  # defensive worker boundary
                    result = _exception_result(job, error)
                completed.append(result)
                if completed_callback is not None:
                    completed_callback(len(completed))
                stop = stop or result.terminal_failure
            if stop:
                for future, job in list(pending.items()):
                    if future.cancel():
                        undispatched.append(job)
                        pending.pop(future)
                continue
            while len(pending) < max(1, workers * 2) and submit_one():
                pass
        if stop:
            undispatched.extend(job for job in jobs if job.function_id not in submitted)
    return completed, undispatched


def _execute_job(
    job: FunctionProductionJob,
    *,
    staging_root: Path,
    assembler: Assembler,
    provider: BoundedModelProvider | None,
) -> FunctionProductionResult:
    root = staging_root / job.staging_key
    generated = root / "generated"
    manifests = root / "manifests"
    objects = root / "objects"
    reports = root / "object-reports"
    for path in (generated, manifests, objects, reports):
        path.mkdir(parents=True, exist_ok=True)
    if not job.force:
        _seed_staging(job, generated=generated, manifests=manifests)

    translated_started = time.monotonic()
    event_buffer = _BufferedEventLog()
    manifest, failure, outcome = _translate_one(
        packet=job.packet,
        function_plan=job.function_plan,
        route=list(job.route),
        engines=dict(job.engines),
        module_context=job.module_context,
        layout_candidates=job.layout_candidates,
        frozen_layouts=job.frozen_layouts,
        generated_dir=generated,
        manifest_dir=manifests,
        cache_manifest_dir=job.canonical_manifest_dir,
        target_style=job.target_style,
        target=job.target,
        force=job.force,
        event_log=event_buffer,  # type: ignore[arg-type]
        wide_plan=job.wide_plan,
    )
    translation_seconds = time.monotonic() - translated_started
    source = generated / f"{safe_name(job.function_id)}.S"
    manifest_path = manifests / f"{safe_name(job.function_id)}.json"
    object_path = objects / f"{safe_name(job.function_id)}.o"
    object_report = reports / f"{safe_name(job.function_id)}.json"
    if manifest.get("status") not in {"translated", "verified"}:
        terminal = not _route_exhausted_without_terminal_failure(manifest)
        return FunctionProductionResult(
            function_id=job.function_id,
            phase_status="terminal_failed" if terminal else "translation_failed",
            manifest=manifest,
            failure=failure,
            outcome=outcome,
            staging_root=root,
            source_path=source if source.is_file() else None,
            manifest_path=manifest_path,
            translation_seconds=translation_seconds,
            terminal_failure=terminal,
            events=event_buffer.events,
        )

    verification_started = time.monotonic()
    verified = _verify_one_translation(
        packet=job.packet,
        manifest=manifest,
        assembler=assembler,
        object_path=object_path,
        manifest_path=manifest_path,
        module_context=job.module_context,
        layout_candidates=job.layout_candidates,
        frozen_layouts=job.frozen_layouts,
        provider=provider,
        object_report_path=object_report,
    )
    verification_seconds = time.monotonic() - verification_started
    return FunctionProductionResult(
        function_id=job.function_id,
        phase_status=(
            "object_validated"
            if verified.manifest.get("status") == "verified"
            else "terminal_failed"
        ),
        manifest=verified.manifest,
        failure=verified.failure,
        outcome=outcome,
        staging_root=root,
        source_path=source,
        manifest_path=manifest_path,
        object_path=object_path if object_path.is_file() else None,
        object_report_path=object_report if object_report.is_file() else None,
        fragment_verification_status=verified.fragment_verification_status,
        translation_seconds=translation_seconds,
        verification_seconds=verification_seconds,
        terminal_failure=verified.failure is not None,
        events=event_buffer.events,
    )


def _seed_staging(
    job: FunctionProductionJob, *, generated: Path, manifests: Path
) -> None:
    stem = safe_name(job.function_id)
    canonical_manifest = job.canonical_manifest_dir / f"{stem}.json"
    canonical_source = job.canonical_generated_dir / f"{stem}.S"
    if canonical_manifest.is_file() and canonical_source.is_file():
        staged_source = generated / f"{stem}.S"
        shutil.copy2(canonical_source, staged_source)
        manifest = read_json(canonical_manifest)
        manifest["output_file"] = str(staged_source)
        write_json(manifests / f"{stem}.json", manifest)


def _publish_results(
    results: list[FunctionProductionResult],
    *,
    generated_dir: Path,
    manifest_dir: Path,
    object_dir: Path,
    object_report_dir: Path,
) -> None:
    for directory in (generated_dir, manifest_dir, object_dir, object_report_dir):
        directory.mkdir(parents=True, exist_ok=True)
    for result in sorted(results, key=lambda item: item.function_id):
        stem = safe_name(result.function_id)
        canonical_source = generated_dir / f"{stem}.S"
        canonical_object = object_dir / f"{stem}.o"
        canonical_report = object_report_dir / f"{stem}.json"
        if result.source_path is not None and result.source_path.is_file():
            _atomic_publish(result.source_path, canonical_source)
            result.manifest["output_file"] = str(canonical_source)
        else:
            result.manifest["output_file"] = None
        if result.object_path is not None and result.object_path.is_file():
            _atomic_publish(result.object_path, canonical_object)
        if result.object_report_path is not None and result.object_report_path.is_file():
            report = _rewrite_staged_paths(
                read_json(result.object_report_path),
                result.staging_root,
                {
                    result.object_path: canonical_object,
                    result.source_path: canonical_source,
                },
            )
            write_json(canonical_report, report)
        if result.staging_root is not None:
            _publish_region_artifacts(
                result,
                staged_manifest_dir=result.staging_root / "manifests",
                canonical_manifest_dir=manifest_dir,
            )
        for attempt in result.manifest.get("engine_attempts", []):
            if isinstance(attempt, dict):
                attempt.pop("duration_ms", None)
        for attempt in result.outcome.get("engine_attempts", []):
            if isinstance(attempt, dict):
                attempt.pop("duration_ms", None)
        result.manifest = _rewrite_staged_paths(
            result.manifest,
            result.staging_root,
            {
                result.object_path: canonical_object,
                result.source_path: canonical_source,
            },
        )
        write_json(manifest_dir / f"{stem}.json", result.manifest)
        if result.fragment_verification_status is not None:
            update_region_fragment_verification(
                manifest_dir,
                manifest=result.manifest,
                status=result.fragment_verification_status,
            )


def _publish_region_artifacts(
    result: FunctionProductionResult,
    *,
    staged_manifest_dir: Path,
    canonical_manifest_dir: Path,
) -> None:
    region_root = staged_manifest_dir / "regions" / safe_name(result.function_id)
    if not region_root.is_dir():
        return
    rewrites: dict[str, str] = {}
    for source in sorted(region_root.rglob("*.json")):
        artifact = read_json(source)
        attempt = artifact.get("attempt")
        if isinstance(attempt, dict):
            attempt.pop("duration_ms", None)
            write_json(source, artifact)
        relative = source.relative_to(staged_manifest_dir)
        destination = canonical_manifest_dir / relative
        if destination.is_file():
            if source.read_bytes() == destination.read_bytes():
                continue
            if _same_region_result(source, destination):
                continue
            matching_attempt = next(
                (
                    item
                    for item in result.manifest.get("engine_attempts", [])
                    if isinstance(item, dict)
                    and item.get("fragment_artifact") == relative.as_posix()
                    and item.get("result_id")
                ),
                None,
            )
            if matching_attempt is None:
                continue
            destination = (
                destination.parent
                / "candidates"
                / f"{destination.stem}-{safe_name(str(matching_attempt['result_id']))}.json"
            )
            rewrites[relative.as_posix()] = destination.relative_to(
                canonical_manifest_dir
            ).as_posix()
            if destination.is_file():
                if _same_region_result(source, destination):
                    continue
                raise RuntimeError("region cache candidate identity collision")
        _atomic_publish(source, destination)
    if rewrites:
        for attempt in result.manifest.get("engine_attempts", []):
            if not isinstance(attempt, dict):
                continue
            reference = attempt.get("fragment_artifact")
            if reference in rewrites:
                attempt["fragment_artifact"] = rewrites[reference]


def _same_region_result(first: Path, second: Path) -> bool:
    try:
        left = read_json(first)
        right = read_json(second)
    except (OSError, ValueError):
        return False
    left_attempt = left.get("attempt", {})
    right_attempt = right.get("attempt", {})
    return (
        left.get("kind") == right.get("kind") == "region_attempt"
        and left.get("function_id") == right.get("function_id")
        and left.get("plan_id") == right.get("plan_id")
        and isinstance(left_attempt, dict)
        and isinstance(right_attempt, dict)
        and left_attempt.get("result_id") == right_attempt.get("result_id")
        and left.get("result") == right.get("result")
        and left.get("verification_status")
        == right.get("verification_status")
        and left.get("verification_status") not in {"failed", "superseded"}
    )


def _atomic_publish(source: Path, destination: Path) -> None:
    destination.parent.mkdir(parents=True, exist_ok=True)
    temporary = destination.with_name(destination.name + ".function-production.tmp")
    shutil.copy2(source, temporary)
    os.replace(temporary, destination)


def _rewrite_staged_paths(
    value: Any,
    staging_root: Path | None,
    replacements: dict[Path | None, Path],
) -> Any:
    if isinstance(value, dict):
        return {
            key: _rewrite_staged_paths(item, staging_root, replacements)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [
            _rewrite_staged_paths(item, staging_root, replacements)
            for item in value
        ]
    if isinstance(value, str):
        for source, destination in replacements.items():
            if source is not None and value == str(source):
                return str(destination)
        if staging_root is not None and value.startswith(str(staging_root)):
            raise RuntimeError("staged path would leak into a canonical artifact")
    return value


def _static_unresolved_reasons(
    *,
    packet: dict[str, Any],
    route: list[str],
    registry: dict[str, TranslationEngine],
    missing_layouts: list[str],
) -> list[str]:
    reasons: list[str] = []
    classification = packet.get("classification") or {}
    lane = classification.get("lane")
    unsupported_capable = any(
        "classified_unsupported_full_function" in registry[name].capabilities
        for name in route
    )
    if lane == "unsupported" and not unsupported_capable:
        reasons.extend(
            str(item)
            for item in classification.get("reasons", ["unsupported function"])
        )
    elif lane not in {"direct", "context_sensitive", "unsupported"}:
        reasons.append("function has not been classified")
    if missing_layouts:
        reasons.append(
            "layout planning left unresolved candidates: "
            + ", ".join(sorted(missing_layouts))
        )
    return reasons


def _nonexecuted_result(
    *,
    function_id: str,
    source_digest: str,
    plan: dict[str, Any],
    route: list[str],
    target: str,
    phase_status: str,
    reason_code: str,
    reasons: list[str],
) -> FunctionProductionResult:
    diagnostics = [
        {
            "checker": "function_production",
            "code": reason_code,
            "message": reason,
            "severity": "error",
            "line": None,
        }
        for reason in reasons
    ]
    status = "unresolved" if phase_status == "unresolved" else "not_dispatched"
    manifest = TranslationManifest(
        function_id=function_id,
        source_digest=source_digest,
        status=status,
        output_file=None,
        analysis={},
        assumptions=[],
        diagnostics=diagnostics,
        engine_route=route,
        function_plan_id=str(plan.get("plan_id")),
        region_ids=[
            str(item["region_id"])
            for item in plan.get("regions", [])
            if isinstance(item, dict) and item.get("region_id")
        ],
        target={"triple": target},
    ).to_dict()
    failure = {
        "schema_version": SCHEMA_VERSION,
        "function_id": function_id,
        "status": status,
        "reason_code": reason_code,
        "reasons": reasons,
    }
    return FunctionProductionResult(
        function_id=function_id,
        phase_status=phase_status,
        manifest=manifest,
        failure=failure,
        outcome={
            "function_id": function_id,
            "cached": False,
            "engine": None,
            "phase_status": phase_status,
        },
    )


def _exception_result(
    job: FunctionProductionJob, error: Exception
) -> FunctionProductionResult:
    result = _nonexecuted_result(
        function_id=job.function_id,
        source_digest=job.source_digest,
        plan=job.function_plan,
        route=list(job.route),
        target=job.target,
        phase_status="terminal_failed",
        reason_code="FUNCTION_PRODUCTION_WORKER_EXCEPTION",
        reasons=[f"{type(error).__name__}: {error}"],
    )
    result.manifest["status"] = "translation_failed"
    if result.failure is not None:
        result.failure["status"] = "translation_failed"
    result.terminal_failure = True
    return result


def _validate_worker_result(
    job: FunctionProductionJob,
    result: FunctionProductionResult,
) -> None:
    if result.function_id != job.function_id:
        raise RuntimeError("function-production worker changed function identity")


def _validate_complete_results(
    batch: FunctionProductionBatch,
    results: list[FunctionProductionResult],
) -> None:
    expected = {
        item.function_id for item in batch.jobs
    } | {item.function_id for item in batch.unresolved}
    identifiers = [item.function_id for item in results]
    if len(identifiers) != len(set(identifiers)):
        raise RuntimeError("function-production returned a duplicate function")
    if set(identifiers) != expected:
        raise RuntimeError("function-production result accounting is incomplete")
    for result in results:
        if result.manifest.get("function_id") != result.function_id:
            raise RuntimeError("function-production manifest changed function identity")
        if result.outcome.get("function_id") != result.function_id:
            raise RuntimeError("function-production outcome changed function identity")
        if (
            result.failure is not None
            and result.failure.get("function_id") != result.function_id
        ):
            raise RuntimeError("function-production failure changed function identity")


def _route_exhausted_without_terminal_failure(
    manifest: dict[str, Any],
) -> bool:
    """Distinguish fail-closed route exhaustion from an admitted hard failure."""

    attempts = [
        item
        for item in manifest.get("engine_attempts", [])
        if isinstance(item, dict)
    ]
    return bool(attempts) and all(
        item.get("status") in {"translated", "declined", "unavailable"}
        for item in attempts
    )


def _production_report(
    *,
    batch: FunctionProductionBatch,
    results: list[FunctionProductionResult],
    wall_seconds: float,
    publication_seconds: float,
    compiler_process_peak: int,
) -> dict[str, Any]:
    counts: dict[str, int] = {
        name: sum(item.phase_status == name for item in results)
        for name in (
            "unresolved",
            "translation_failed",
            "object_validated",
            "terminal_failed",
            "not_dispatched",
        )
    }
    counts.update(
        {
            "total": len(results),
            "ready": len(batch.jobs),
            "dispatched": sum(
                item.phase_status not in {"unresolved", "not_dispatched"}
                for item in results
            ),
            "completed": sum(
                item.phase_status not in {"unresolved", "not_dispatched"}
                for item in results
            ),
            "translated": sum(
                item.source_path is not None
                for item in results
            ),
            "assembled": sum(item.object_path is not None for item in results),
            "repaired": sum(
                int(item.manifest.get("attempt", 0)) > 0 for item in results
            ),
            "cache_hits": sum(bool(item.outcome.get("cached")) for item in results),
            "plan_matches": sum(
                bool(item.outcome.get("plan_matched")) for item in results
            ),
        }
    )
    terminal_reasons: dict[str, int] = {}
    for result in results:
        if result.failure is None:
            continue
        codes = {
            str(code)
            for attempt in result.manifest.get("engine_attempts", [])
            if isinstance(attempt, dict)
            for code in attempt.get("reason_codes", [])
        }
        if not codes:
            codes = {
                str(
                    result.failure.get(
                        "reason_code", result.failure.get("status", "unknown")
                    )
                )
            }
        for reason in codes:
            terminal_reasons[reason] = terminal_reasons.get(reason, 0) + 1
    terminal_results = sorted(
        (item for item in results if item.phase_status == "terminal_failed"),
        key=lambda item: item.function_id,
    )
    status = (
        "failed"
        if counts["terminal_failed"]
        else "incomplete"
        if (
            counts["unresolved"]
            or counts["translation_failed"]
            or counts["not_dispatched"]
        )
        else "complete"
    )
    model = (
        batch.provider.snapshot()
        if batch.provider is not None
        else {
            "configured_jobs": batch.configured_model_workers,
            "effective_jobs": 0,
            "request_count": 0,
            "request_limit": batch.model_request_limit,
            "limit_rejections": 0,
            "peak_active": 0,
            "reported_usage": {},
            "reported_cost": {},
        }
    )
    model["request_throughput_per_second"] = round(
        int(model.get("request_count", 0)) / wall_seconds,
        6,
    ) if wall_seconds > 0 else None
    model["newly_object_validated"] = sum(
        item.phase_status == "object_validated"
        and not bool(item.outcome.get("cached"))
        for item in results
    )
    return {
        "schema_version": 1,
        "status": status,
        "counts": counts,
        "reason_counts": dict(sorted(terminal_reasons.items())),
        "canonical_stop": (
            {
                "function_id": terminal_results[0].function_id,
                "reason_code": str(
                    (terminal_results[0].failure or {}).get(
                        "reason_code",
                        (terminal_results[0].failure or {}).get(
                            "status", "terminal_failed"
                        ),
                    )
                ),
            }
            if terminal_results
            else None
        ),
        "workers": {
            "configured": batch.configured_workers,
            "effective": batch.effective_workers,
            "compiler_process_peak": compiler_process_peak,
            "compiler_process_peak_bound": batch.effective_workers,
        },
        "model": model,
        "resources": {
            "effective_cores": batch.resource_budget.effective_cores,
            "memory_limit_bytes": batch.resource_budget.memory_limit_bytes,
            "usable_memory_bytes": batch.resource_budget.usable_memory_bytes,
            "worker_limit": batch.resource_budget.worker_limit,
        },
        "timing_seconds": {
            "function_production_wall": round(wall_seconds, 6),
            "serial_publication": round(publication_seconds, 6),
            "translation_work": _duration_summary(
                [item.translation_seconds for item in results if item.translation_seconds]
            ),
            "assembly_object_work": _duration_summary(
                [item.verification_seconds for item in results if item.verification_seconds]
            ),
        },
        "product": {
            "link": "pending",
            "loader": "pending",
            "behavior": "pending",
            "application": "pending",
            "reproducibility": "pending",
        },
    }


def _duration_summary(values: list[float]) -> dict[str, float | None]:
    if not values:
        return {"minimum": None, "median": None, "maximum": None}
    return {
        "minimum": round(min(values), 6),
        "median": round(statistics.median(values), 6),
        "maximum": round(max(values), 6),
    }

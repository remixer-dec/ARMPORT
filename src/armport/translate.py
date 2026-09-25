"""Pluggable translation orchestration with the LLM compatibility engine."""

from __future__ import annotations

import re
import time
from collections.abc import Sequence
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from pathlib import Path
from typing import Any

from .address_profile import plan_address_profile, resolve_address_profile
from .contracts import (
    TRANSLATION_CACHE_CONTRACT_VERSION,
    TRANSLATION_CONTRACT_VERSION,
)
from .edge_engine import EdgeTranslationEngine
from .errors import InputError, ModelRequestLimitError, ProviderError
from .io import read_json, safe_name, stable_digest, write_json
from .layout import layouts_for_function
from .models import SCHEMA_VERSION, TranslationManifest
from .provider import ModelProvider
from .region_composer import (
    REGION_COMPOSER_VERSION,
    CompositionError,
    RegionFragment,
    compose_function,
)
from .rule_engine import RuleTranslationEngine
from .translation_artifacts import (
    TranslationEventLog,
    publish_translation_artifacts,
    write_translation_plan,
)
from .translation_engine import (
    ENGINE_CONTRACT_VERSION,
    LLM_ENGINE_VERSION,
    EngineCapability,
    EngineRequest,
    EngineResult,
    TranslationEngine,
    TranslationRegion,
    build_function_plan,
    address_profile_capability,
    address_profile_decline_result,
    composition_regions_from_plan,
    region_from_plan,
)
from .target_profile import wide_call_adapters_for_resolution

_FORBIDDEN_DIRECTIVES = {
    ".abort",
    ".include",
    ".incbin",
    ".macro",
    ".irp",
    ".irpc",
    ".rept",
    ".org",
}
_RAW_CONTROL_TARGET = re.compile(
    r"^\s*(?:b(?:\.[a-z]+)?|bl|br|blr|adr|adrp)\s+[^\n]*"
    r"(?:#?0x[0-9a-fA-F]{5,})",
    re.MULTILINE,
)
_FUNCTION_LEVEL_DIRECTIVES = {
    ".text",
    ".section",
    ".global",
    ".globl",
    ".hidden",
    ".type",
    ".size",
}


class LlmTranslationEngine(TranslationEngine):
    """Model-backed engine for whole functions and proven regions."""

    name = "llm"
    version = LLM_ENGINE_VERSION
    capabilities = ("full_function", "instruction_run")

    def __init__(self, provider: ModelProvider):
        self.provider = provider

    def translate(self, engine_request: EngineRequest) -> EngineResult:
        decline = address_profile_decline_result(engine_request, self)
        if decline is not None:
            return decline
        is_region = engine_request.region.kind != "full_function"
        request = build_translation_request(
            packet=engine_request.packet,
            module_context=engine_request.module_context,
            layout_facts=engine_request.layout_facts,
            target_style=engine_request.target_style,
            target=engine_request.target,
            function_plan=engine_request.function_plan,
            region=engine_request.region,
        )
        try:
            response = self.provider.invoke(request)
            if response.get("status") in {"declined", "unsupported"}:
                return EngineResult(
                    status="declined",
                    diagnostics=[
                        str(response.get("reason", "model declined translation"))
                    ],
                )
            assembly, analysis, metadata = _validate_translation_response(response)
            _validate_layout_acknowledgement(
                analysis, engine_request.layout_facts
            )
        except ProviderError as error:
            return EngineResult(
                status="failed",
                diagnostics=[str(error)],
                metadata=(
                    {"reason_codes": [error.reason_code]}
                    if isinstance(error, ModelRequestLimitError)
                    else {}
                ),
            )

        if is_region:
            metadata = {
                **metadata,
                "assembly_kind": "region_body",
                "boundary_contract": {
                    "entry_state": engine_request.region.entry_state,
                    "exit_state": engine_request.region.exit_state,
                },
            }
        assembly_errors = (
            _validate_region_assembly_text(assembly)
            if is_region
            else validate_model_assembly(
                assembly, engine_request.packet["symbol"]
            )
        )
        repair_attempts = 0
        if assembly_errors:
            repair_attempts = 1
            repair_request = {
                "contract_version": TRANSLATION_CONTRACT_VERSION,
                "task": "repair_translation",
                "instructions": [
                    "Repair the assembly policy defects without changing behavior.",
                    (
                        "Return one complete replacement region body; this is the "
                        "only retry."
                        if is_region
                        else "Return one complete replacement function; this is "
                        "the only retry."
                    ),
                ],
                "response_schema": request["response_schema"],
                "original_function": request["function"],
                "function_plan": engine_request.function_plan,
                "region": engine_request.region.to_dict(),
                "previous_translation": assembly,
                "previous_analysis": analysis,
                "frozen_layout_facts": engine_request.layout_facts,
                "diagnostics": [
                    {
                        "checker": "assembly_policy",
                        "code": "invalid_model_assembly",
                        "message": message,
                        "severity": "error",
                    }
                    for message in assembly_errors
                ],
                "required_corrections": assembly_errors,
            }
            try:
                repaired = self.provider.invoke(repair_request)
                assembly, analysis, metadata = _validate_translation_response(
                    repaired
                )
                _validate_layout_acknowledgement(
                    analysis, engine_request.layout_facts
                )
                if is_region:
                    metadata = {
                        **metadata,
                        "assembly_kind": "region_body",
                        "boundary_contract": {
                            "entry_state": engine_request.region.entry_state,
                            "exit_state": engine_request.region.exit_state,
                        },
                    }
                assembly_errors = (
                    _validate_region_assembly_text(assembly)
                    if is_region
                    else validate_model_assembly(
                        assembly, engine_request.packet["symbol"]
                    )
                )
                if assembly_errors:
                    raise ProviderError("; ".join(assembly_errors))
            except ProviderError as error:
                return EngineResult(
                    status="failed",
                    diagnostics=[str(error)],
                    repair_attempts=repair_attempts,
                    metadata=(
                        {"reason_codes": [error.reason_code]}
                        if isinstance(error, ModelRequestLimitError)
                        else {}
                    ),
                )
        return EngineResult(
            status="translated",
            assembly=assembly,
            analysis=analysis,
            metadata=metadata,
            repair_attempts=repair_attempts,
        )


class _UnavailableWideEngine(TranslationEngine):
    """Represent an optional producer without loading its compat32 helper."""

    version = "address-profile-decline-v1"
    capabilities: tuple[str, ...] = ()

    def __init__(self, name: str) -> None:
        self.name = name

    def translate(self, request: EngineRequest) -> EngineResult:
        raise AssertionError("unsupported address profile reached an engine")


def translate_functions(
    packets: Sequence[dict[str, Any]],
    *,
    provider: ModelProvider | None,
    module_context: dict[str, Any],
    layout_candidates: dict[str, Any],
    frozen_layouts: dict[str, Any],
    generated_dir: Path,
    manifest_dir: Path,
    target_style: str = "unknown_production",
    target: str = "aarch64-linux-android21",
    translation_route: list[str] | None = None,
    address_profile: str | None = None,
    jobs: int = 1,
    force: bool = False,
    artifact_dir: Path | None = None,
    engines: dict[str, TranslationEngine] | None = None,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Translate every supported function, returning manifests and failures."""

    selected_address_profile = resolve_address_profile(address_profile)
    generated_dir.mkdir(parents=True, exist_ok=True)
    manifest_dir.mkdir(parents=True, exist_ok=True)
    route = list(translation_route or ["llm"])
    if not route:
        raise InputError("translation route must contain at least one engine")
    if len(route) != len(set(route)):
        raise InputError("translation route cannot contain duplicate engines")
    registry: dict[str, TranslationEngine] = {
        "rules": RuleTranslationEngine(),
    }
    if provider is not None:
        registry["llm"] = LlmTranslationEngine(provider)
        registry["edge"] = EdgeTranslationEngine(provider)
    if engines:
        registry.update(engines)
    if selected_address_profile == "wide_data64":
        for name in ("mproj", "dynarmic_a32"):
            registry.setdefault(name, _UnavailableWideEngine(name))
    missing_engines = [name for name in route if name not in registry]
    if missing_engines:
        raise InputError(
            "translation engine is not available: " + missing_engines[0]
        )

    module_wide_plan: dict[str, Any] | None = None
    wide_plans_by_id: dict[str, dict[str, Any]] = {}
    if selected_address_profile == "wide_data64" and frozen_layouts.get("ledger_version") == 3:
        from .wide_data import build_wide_data_plan, wide_plan_for_function

        selected_families = frozen_layouts.get("selected_families")
        if not isinstance(selected_families, list) or not selected_families:
            raise InputError(
                "wide_data64 requires an explicit selected_families set in the frozen layout ledger"
            )
        if selected_families:
            module_wide_plan = build_wide_data_plan(
                selected_families=selected_families,
                layout_candidates=layout_candidates,
                approved_layouts=frozen_layouts,
                module_context=module_context,
                functions=list(packets),
                call_adapters=wide_call_adapters_for_resolution(
                    module_context.get("dependency_resolution", {})
                ),
            )
            wide_plans_by_id = {
                str(packet["function_id"]): view
                for packet in packets
                if (view := wide_plan_for_function(
                    str(packet["function_id"]), module_wide_plan
                )) is not None
            }
            if artifact_dir is not None:
                artifact_dir.mkdir(parents=True, exist_ok=True)
                write_json(artifact_dir / "wide-data-plan.json", module_wide_plan)

    plans: list[dict[str, Any]] = []
    for packet in packets:
        layout_facts, _ = _layout_state_for_packet(
            packet, layout_candidates, frozen_layouts
        )
        view = wide_plans_by_id.get(str(packet["function_id"]))
        if view is not None:
            layout_facts = _wide_layout_facts(layout_facts, view, frozen_layouts)
        native_ownership = (
            module_context.get("native_ownership_plan", {})
            .get("functions", {})
            .get(str(packet["function_id"]))
        )
        plans.append(
            build_function_plan(
                packet=packet,
                related_prototypes=_related_prototypes(packet, module_context),
                layout_facts=layout_facts,
                target_style=target_style,
                target=target,
                route=route,
                address_profile=address_profile,
                wide_contract_id=(
                    wide_plans_by_id[str(packet["function_id"])]["contract_id"]
                    if str(packet["function_id"]) in wide_plans_by_id else None
                ),
                native_ownership=(
                    native_ownership
                    if isinstance(native_ownership, dict)
                    else None
                ),
            )
        )
    plans_by_id = {str(item["function_id"]): item for item in plans}
    event_log: TranslationEventLog | None = None
    aggregate_plan: dict[str, Any] | None = None
    if artifact_dir is not None:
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
        event_log = TranslationEventLog(
            artifact_dir / "translation-events.jsonl"
        )
        event_log.emit(
            "translation_session_started",
            plan_digest=aggregate_plan["plan_digest"],
            route=route,
            target=target,
            functions=len(packets),
            force=force,
        )

    def process(
        packet: dict[str, Any],
    ) -> tuple[
        dict[str, Any], dict[str, Any] | None, dict[str, Any]
    ]:
        return _translate_one(
            packet=packet,
            function_plan=plans_by_id[str(packet["function_id"])],
            route=route,
            engines=registry,
            module_context=module_context,
            layout_candidates=layout_candidates,
            frozen_layouts=frozen_layouts,
            generated_dir=generated_dir,
            manifest_dir=manifest_dir,
            target_style=target_style,
            target=target,
            force=force,
            event_log=event_log,
            wide_plan=wide_plans_by_id.get(str(packet["function_id"])),
        )

    results: list[
        tuple[dict[str, Any], dict[str, Any] | None, dict[str, Any]]
    ] = []
    if jobs <= 1:
        results = [process(packet) for packet in packets]
    else:
        results = _bounded_parallel_map(packets, process, jobs=jobs)

    manifests = sorted(
        (item[0] for item in results), key=lambda item: item["function_id"]
    )
    failures = sorted(
        (item[1] for item in results if item[1] is not None),
        key=lambda item: item["function_id"],
    )
    outcomes = sorted(
        (item[2] for item in results), key=lambda item: item["function_id"]
    )
    if artifact_dir is not None:
        _, engine_summary = publish_translation_artifacts(
            artifact_dir,
            packets=packets,
            manifests=manifests,
            outcomes=outcomes,
        )
        if event_log is not None:
            event_log.emit(
                "translation_session_completed",
                plan_digest=(
                    aggregate_plan.get("plan_digest") if aggregate_plan else None
                ),
                manifests=len(manifests),
                failures=len(failures),
                engine_counts=engine_summary.get("engines", {}),
            )
    return manifests, failures


def _bounded_parallel_map(
    packets: Sequence[dict[str, Any]],
    process: Any,
    *,
    jobs: int,
) -> list[tuple[dict[str, Any], dict[str, Any] | None, dict[str, Any]]]:
    """Keep only a small packet window in memory while workers are active."""

    iterator = iter(packets)
    results: list[
        tuple[dict[str, Any], dict[str, Any] | None, dict[str, Any]]
    ] = []
    with ThreadPoolExecutor(max_workers=jobs) as executor:
        pending: set[Any] = set()
        for _ in range(max(jobs * 2, 1)):
            try:
                pending.add(executor.submit(process, next(iterator)))
            except StopIteration:
                break
        while pending:
            completed, pending = wait(pending, return_when=FIRST_COMPLETED)
            for future in completed:
                results.append(future.result())
                try:
                    pending.add(executor.submit(process, next(iterator)))
                except StopIteration:
                    pass
    return results


def build_translation_request(
    *,
    packet: dict[str, Any],
    module_context: dict[str, Any],
    layout_facts: list[dict[str, Any]],
    target_style: str,
    target: str = "aarch64-linux-android21",
    function_plan: dict[str, Any] | None = None,
    region: TranslationRegion | None = None,
) -> dict[str, Any]:
    related_prototypes = _related_prototypes(packet, module_context)
    related_lowerings = _related_import_lowerings(packet, module_context)
    is_region = region is not None and region.kind != "full_function"
    task_instructions = (
        [
            "Translate only the requested proven region into AArch64 body lines.",
            "Honor its entry and exit state exactly; do not create a new ABI frame.",
            "Keep planned source labels exactly so other regions can branch to them.",
            "Emit no function, visibility, size, section, or include directives.",
        ]
        if is_region
        else [
            "Recompile the complete ARMv7 function as native AArch64 assembly.",
            "Preserve observable behavior; regenerate control flow and stack frames.",
        ]
    )
    return {
        "contract_version": TRANSLATION_CONTRACT_VERSION,
        "task": "translate_region" if is_region else "translate_function",
        "instructions": [
            *task_instructions,
            "Use AAPCS64 and symbolic ELF references suitable for Android linking.",
            "Use the provided deterministic ARM-only import lowerings when relevant.",
            "Use frozen layout facts exactly. Do not independently move fields.",
            "Use frozen allocation, copy-size, and stride facts exactly.",
            "Keep 32-bit serialized/data fields 32-bit; widen only recorded roles.",
            (
                "Keep the requested symbol globally linkable but hidden because "
                "it is internal to the module."
                if not packet["exported"]
                else "Keep the requested exported symbol globally visible."
            ),
            "Emit no fixed source addresses, markdown, explanation, or include files.",
            "Return concise structured analysis plus complete assembly.",
        ],
        "response_schema": {
            "status": "translated",
            "analysis": {
                "function_kind": "string",
                "argument_roles": {},
                "control_flow_changes": [],
                "layout_facts_used": [],
                "assumptions": [],
            },
            "assembly": (
                "AArch64 body lines only; local labels are allowed"
                if is_region
                else (
                    ".text\\n.p2align 2\\n.global SYMBOL\\n"
                    + ("" if packet["exported"] else ".hidden SYMBOL\\n")
                    + ".type SYMBOL, %function\\n"
                    "SYMBOL:\\n    ...\\n.size SYMBOL, .-SYMBOL\\n"
                )
            ),
            "model_metadata": {},
        },
        "target": {
            "isa": "aarch64",
            "abi": "AAPCS64",
            "platform": "android",
            "style": target_style,
            "triple": target,
        },
        "function": {
            key: packet[key]
            for key in (
                "function_id",
                "source_isa",
                "symbol",
                "exported",
                "assembly",
                "calls",
                "global_references",
                "basic_blocks",
                "has_simd",
                "has_switch",
                "memory_accesses",
                "classification",
            )
        },
        "known_prototypes": related_prototypes,
        "import_lowerings": related_lowerings,
        "frozen_layout_facts": layout_facts,
        "function_plan": function_plan,
        "region": region.to_dict() if region is not None else None,
        "region_source_instructions": (
            _source_instructions_for_region(packet, function_plan, region)
            if is_region and function_plan is not None and region is not None
            else []
        ),
        "explicit_uncertainties": [
            field
            for family in layout_facts
            for field in family.get("fields", [])
            if field.get("role") == "unknown"
        ],
    }


def validate_model_assembly(assembly: str, symbol: str) -> list[str]:
    """Reject unsafe or structurally malformed assembly before invoking tools."""

    errors: list[str] = []
    if not assembly.strip():
        errors.append("assembly is empty")
        return errors
    if "```" in assembly:
        errors.append("assembly contains a Markdown code fence")
    lowered_lines = [line.strip().lower() for line in assembly.splitlines()]
    for line_number, line in enumerate(lowered_lines, 1):
        directive = line.split(None, 1)[0] if line else ""
        if directive in _FORBIDDEN_DIRECTIVES:
            errors.append(f"line {line_number}: forbidden directive {directive}")
    labels = {
        line.split(":", 1)[0].strip()
        for line in assembly.splitlines()
        if ":" in line and not line.lstrip().startswith(("//", "/*"))
    }
    if symbol not in labels:
        errors.append(f"assembly does not define the requested symbol {symbol!r}")
    if _RAW_CONTROL_TARGET.search(assembly):
        errors.append("assembly contains a raw absolute control-flow/address target")
    return errors


def _validate_region_assembly_text(assembly: str) -> list[str]:
    errors: list[str] = []
    if not assembly.strip():
        return ["region assembly is empty"]
    if "```" in assembly:
        errors.append("region assembly contains a Markdown code fence")
    for line_number, line in enumerate(assembly.splitlines(), 1):
        stripped = line.strip().lower()
        directive = stripped.split(None, 1)[0] if stripped else ""
        if directive in _FORBIDDEN_DIRECTIVES | _FUNCTION_LEVEL_DIRECTIVES:
            errors.append(
                f"line {line_number}: region contains forbidden directive {directive}"
            )
    if _RAW_CONTROL_TARGET.search(assembly):
        errors.append("region assembly contains a raw absolute target")
    return errors


def _source_instructions_for_region(
    packet: dict[str, Any],
    function_plan: dict[str, Any],
    region: TranslationRegion,
) -> list[dict[str, Any]]:
    planned = function_plan.get("instructions", [])
    source = packet.get("instructions", [])
    if not isinstance(planned, list) or not isinstance(source, list):
        return []
    by_id = {
        str(plan_item["instruction_id"]): source_item
        for plan_item, source_item in zip(planned, source)
        if isinstance(plan_item, dict)
        and plan_item.get("instruction_id")
        and isinstance(source_item, dict)
    }
    return [
        {"instruction_id": instruction_id, **by_id[instruction_id]}
        for instruction_id in region.instruction_ids
        if instruction_id in by_id
    ]


def _translate_one(
    *,
    packet: dict[str, Any],
    function_plan: dict[str, Any],
    route: list[str],
    engines: dict[str, TranslationEngine],
    module_context: dict[str, Any],
    layout_candidates: dict[str, Any],
    frozen_layouts: dict[str, Any],
    generated_dir: Path,
    manifest_dir: Path,
    cache_manifest_dir: Path | None = None,
    target_style: str,
    target: str,
    force: bool,
    event_log: TranslationEventLog | None,
    wide_plan: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], dict[str, Any] | None, dict[str, Any]]:
    function_id = packet["function_id"]
    file_stem = safe_name(function_id)
    source_path = generated_dir / f"{file_stem}.S"
    manifest_path = manifest_dir / f"{file_stem}.json"
    classification = packet.get("classification") or {}
    lane = classification.get("lane")

    layout_facts, unresolved = _layout_state_for_packet(
        packet, layout_candidates, frozen_layouts
    )
    if wide_plan is not None:
        layout_facts = _wide_layout_facts(layout_facts, wide_plan, frozen_layouts)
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
        unresolved = sorted(set(unresolved) - admitted_opaque)
    source_digest = _translation_source_digest(
        packet=packet,
        function_plan=function_plan,
        route=route,
        engines=engines,
        module_context=module_context,
        layout_facts=layout_facts,
        target_style=target_style,
        target=target,
    )
    outcome: dict[str, Any] = {
        "function_id": function_id,
        "cached": False,
        "plan_matched": False,
        "engine": None,
        "engine_attempts": [],
    }

    verifier_diagnostics: list[dict[str, Any]] = []
    if not force and manifest_path.exists():
        cached = read_json(manifest_path)
        cache_matches = cached.get("source_digest") == source_digest
        outcome["plan_matched"] = cache_matches
        if cache_matches:
            verifier_diagnostics = [
                dict(item)
                for item in cached.get("diagnostics", [])
                if isinstance(item, dict)
            ]
        if (
            source_path.exists()
            and cache_matches
            and _cached_route_dispositions_are_valid(cached)
            and cached.get("status") in {"translated", "verified"}
        ):
            identity = cached.get("engine")
            outcome["cached"] = True
            outcome["engine"] = (
                identity.get("name") if isinstance(identity, dict) else None
            )
            if event_log is not None:
                event_log.emit(
                    "function_cache_hit",
                    function_id=function_id,
                    plan_id=function_plan["plan_id"],
                    source_digest=source_digest,
                    engine=outcome["engine"],
                )
            return cached, None, outcome
        cached_failure = (
            _cached_terminal_failure(cached, route=route)
            if cache_matches
            else None
        )
        if cached_failure is not None:
            attempts = cached.get("engine_attempts", [])
            last_attempt = next(
                (
                    item
                    for item in reversed(attempts)
                    if isinstance(item, dict) and item.get("engine")
                ),
                None,
            ) if isinstance(attempts, list) else None
            outcome["cached"] = True
            outcome["engine"] = (
                str(last_attempt["engine"])
                if isinstance(last_attempt, dict)
                else None
            )
            if event_log is not None:
                event_log.emit(
                    "function_terminal_cache_hit",
                    function_id=function_id,
                    plan_id=function_plan["plan_id"],
                    source_digest=source_digest,
                    status=cached.get("status"),
                    engine=outcome["engine"],
                )
            return cached, cached_failure, outcome

    unsupported_capable_route = any(
        "classified_unsupported_full_function" in engines[name].capabilities
        for name in route
    )
    if lane == "unsupported" and not unsupported_capable_route:
        reasons = classification.get("reasons", ["unsupported function"])
        manifest, failure = _write_failure_manifest(
            manifest_path=manifest_path,
            function_id=function_id,
            source_digest=source_digest,
            status="unsupported",
            reasons=[str(item) for item in reasons],
            engine_route=route,
            function_plan=function_plan,
            target=target,
        )
        _emit_function_completion(event_log, manifest)
        return manifest, failure, outcome
    if lane not in {"direct", "context_sensitive"} and not (
        lane == "unsupported" and unsupported_capable_route
    ):
        manifest, failure = _write_failure_manifest(
            manifest_path=manifest_path,
            function_id=function_id,
            source_digest=source_digest,
            status="translation_failed",
            reasons=["function has not been classified"],
            engine_route=route,
            function_plan=function_plan,
            target=target,
        )
        _emit_function_completion(event_log, manifest)
        return manifest, failure, outcome
    if unresolved:
        manifest, failure = _write_failure_manifest(
            manifest_path=manifest_path,
            function_id=function_id,
            source_digest=source_digest,
            status="unsupported_layout",
            reasons=[
                "layout planning left unresolved candidates: "
                + ", ".join(sorted(unresolved))
            ],
            engine_route=route,
            function_plan=function_plan,
            target=target,
        )
        _emit_function_completion(event_log, manifest)
        return manifest, failure, outcome

    failure_reasons: list[str] = []
    attempts: list[dict[str, Any]] = []

    composition, region_attempts, region_reasons, region_failed = (
        _try_region_composition(
            packet=packet,
            function_plan=function_plan,
            route=route,
            engines=engines,
            module_context=module_context,
            layout_facts=layout_facts,
            manifest_dir=manifest_dir,
            cache_manifest_dir=cache_manifest_dir,
            target_style=target_style,
            target=target,
            source_digest=source_digest,
            force=force,
            event_log=event_log,
            verifier_diagnostics=verifier_diagnostics,
            wide_plan=wide_plan,
        )
    )
    attempts.extend(region_attempts)
    outcome["engine_attempts"] = attempts
    if composition is not None:
        assembly, analysis, metadata, result_id, engine_identity, region_ids = (
            composition
        )
        source_path.write_text(assembly.rstrip() + "\n", encoding="utf-8")
        manifest = TranslationManifest(
            function_id=function_id,
            source_digest=source_digest,
            status="translated",
            output_file=str(source_path),
            analysis=analysis,
            assumptions=[
                str(item) for item in analysis.get("assumptions", [])
            ],
            attempt=max(
                (
                    int(item.get("repair_attempts", 0))
                    for item in attempts
                    if item.get("selected_for_composition")
                ),
                default=0,
            ),
            model_metadata=metadata,
            engine=engine_identity,
            engine_route=route,
            function_plan_id=str(function_plan["plan_id"]),
            region_ids=region_ids,
            engine_result_id=result_id,
            engine_attempts=attempts,
            target={"triple": target, "style": target_style},
        ).to_dict()
        if plan_address_profile(function_plan) == "wide_data64":
            manifest["address_profile"] = "wide_data64"
            manifest["wide_contract_id"] = function_plan["wide_contract_id"]
        write_json(manifest_path, manifest)
        outcome["engine"] = "composed"
        outcome["composition"] = True
        _emit_function_completion(event_log, manifest)
        return manifest, None, outcome

    failure_reasons.extend(region_reasons)
    if region_failed:
        manifest, failure = _write_failure_manifest(
            manifest_path=manifest_path,
            function_id=function_id,
            source_digest=source_digest,
            status="translation_failed",
            reasons=failure_reasons or ["region translation failed after admission"],
            attempt=max(
                (int(item.get("repair_attempts", 0)) for item in attempts),
                default=0,
            ),
            engine_route=route,
            function_plan=function_plan,
            engine_attempts=attempts,
            target=target,
        )
        _emit_function_completion(event_log, manifest)
        return manifest, failure, outcome

    region = region_from_plan(function_plan)
    for route_index, engine_name in enumerate(route):
        if (
            lane == "unsupported"
            and "classified_unsupported_full_function"
            not in engines[engine_name].capabilities
        ):
            failure_reasons.append(
                f"{engine_name}: engine does not prove classified-unsupported functions"
            )
            continue
        result, attempt_record = _run_engine_attempt(
            packet=packet,
            function_plan=function_plan,
            region=region,
            engine_name=engine_name,
            engine=engines[engine_name],
            route_index=route_index,
            module_context=module_context,
            layout_facts=layout_facts,
            target_style=target_style,
            target=target,
            source_digest=source_digest,
            event_log=event_log,
            prior_attempts=attempts,
            verifier_diagnostics=verifier_diagnostics,
            wide_plan=wide_plan,
        )
        attempts.append(attempt_record)
        outcome["engine_attempts"] = attempts
        if result.status != "translated":
            reasons = result.diagnostics or [
                f"{engine_name} returned {result.status} for the region"
            ]
            failure_reasons.extend(
                f"{engine_name}: {reason}" for reason in reasons
            )
            if result.status == "failed":
                break
            continue

        assert result.assembly is not None
        source_path.write_text(
            result.assembly.rstrip() + "\n", encoding="utf-8"
        )
        manifest = TranslationManifest(
            function_id=function_id,
            source_digest=source_digest,
            status="translated",
            output_file=str(source_path),
            analysis=result.analysis,
            assumptions=[
                str(item) for item in result.analysis.get("assumptions", [])
            ],
            attempt=result.repair_attempts,
            model_metadata=result.metadata,
            engine=engines[engine_name].identity(),
            engine_route=route,
            function_plan_id=str(function_plan["plan_id"]),
            region_ids=[region.region_id],
            engine_result_id=str(attempt_record["result_id"]),
            engine_attempts=attempts,
            target={"triple": target, "style": target_style},
        ).to_dict()
        if plan_address_profile(function_plan) == "wide_data64":
            manifest["address_profile"] = "wide_data64"
            manifest["wide_contract_id"] = function_plan["wide_contract_id"]
        write_json(manifest_path, manifest)
        outcome["engine"] = engine_name
        _emit_function_completion(event_log, manifest)
        return manifest, None, outcome

    manifest, failure = _write_failure_manifest(
        manifest_path=manifest_path,
        function_id=function_id,
        source_digest=source_digest,
        status="translation_failed",
        reasons=failure_reasons or ["translation route produced no result"],
        attempt=max(
            (int(item.get("repair_attempts", 0)) for item in attempts),
            default=0,
        ),
        engine_route=route,
        function_plan=function_plan,
        engine_attempts=attempts,
        target=target,
    )
    _emit_function_completion(event_log, manifest)
    return manifest, failure, outcome


def _translation_source_digest(
    *,
    packet: dict[str, Any],
    function_plan: dict[str, Any],
    route: list[str],
    engines: dict[str, TranslationEngine],
    module_context: dict[str, Any],
    layout_facts: list[dict[str, Any]],
    target_style: str,
    target: str,
) -> str:
    body = {
        "packet": packet,
        "function_plan": function_plan,
        "layout_facts": layout_facts,
        "known_prototypes": _related_prototypes(packet, module_context),
        "import_lowerings": _related_import_lowerings(packet, module_context),
        "behavior_differences": _function_evidence(
            module_context.get("behavior_differences"), str(packet["function_id"])
        ),
        "mproj_evidence": _function_evidence(
            module_context.get("mproj_evidence"), str(packet["function_id"])
        ),
        "target_style": target_style,
        "target": target,
        "translation_route": route,
        "engines": [engines[name].identity() for name in route],
        "cache_contract_version": TRANSLATION_CACHE_CONTRACT_VERSION,
    }
    if "address_profile" in function_plan:
        body["address_profile"] = plan_address_profile(function_plan)
    return stable_digest(body)


def _try_region_composition(
    *,
    packet: dict[str, Any],
    function_plan: dict[str, Any],
    route: list[str],
    engines: dict[str, TranslationEngine],
    module_context: dict[str, Any],
    layout_facts: list[dict[str, Any]],
    manifest_dir: Path,
    cache_manifest_dir: Path | None,
    target_style: str,
    target: str,
    source_digest: str,
    force: bool,
    event_log: TranslationEventLog | None,
    verifier_diagnostics: list[dict[str, Any]],
    wide_plan: dict[str, Any] | None = None,
) -> tuple[
    tuple[
        str,
        dict[str, Any],
        dict[str, Any],
        str,
        dict[str, Any],
        list[str],
    ]
    | None,
    list[dict[str, Any]],
    list[str],
    bool,
]:
    """Try an exact region cover before the safe whole-function fallback."""

    regions = composition_regions_from_plan(function_plan)
    if not regions:
        return None, [], [], False

    attempts: list[dict[str, Any]] = []
    failure_reasons: list[str] = []
    selected: list[
        tuple[TranslationRegion, EngineResult, dict[str, Any]]
    ] = []
    fragment_root = (
        manifest_dir / "regions" / safe_name(str(packet["function_id"]))
    )
    cache_fragment_root = (
        (cache_manifest_dir or manifest_dir)
        / "regions"
        / safe_name(str(packet["function_id"]))
    )
    for region in regions:
        accepted: tuple[EngineResult, dict[str, Any]] | None = None
        for route_index, engine_name in enumerate(route):
            artifact_path = fragment_root / (
                f"{region.region_id}-{safe_name(engine_name)}.json"
            )
            cache_path = cache_fragment_root / artifact_path.name
            result, record = _run_engine_attempt(
                packet=packet,
                function_plan=function_plan,
                region=region,
                engine_name=engine_name,
                engine=engines[engine_name],
                route_index=route_index,
                module_context=module_context,
                layout_facts=layout_facts,
                target_style=target_style,
                target=target,
                source_digest=source_digest,
                event_log=event_log,
                fragment_artifact_path=artifact_path,
                fragment_cache_path=cache_path,
                fragment_artifact=str(artifact_path.relative_to(manifest_dir)),
                force=force,
                prior_attempts=attempts,
                verifier_diagnostics=verifier_diagnostics,
                wide_plan=wide_plan,
            )
            attempts.append(record)
            if result.status == "translated":
                accepted = result, record
                break
            reasons = result.diagnostics or [
                f"{engine_name} declined region {region.region_id}"
            ]
            failure_reasons.extend(
                f"{engine_name}/{region.region_id}: {reason}"
                for reason in reasons
            )
            if result.status == "failed":
                return None, attempts, failure_reasons, True
        if accepted is None:
            if event_log is not None:
                event_log.emit(
                    "function_composition_abandoned",
                    function_id=packet["function_id"],
                    plan_id=function_plan["plan_id"],
                    uncovered_region_id=region.region_id,
                    reason="route left the region uncovered",
                )
            return None, attempts, failure_reasons, False
        selected.append((region, *accepted))

    fragments = [
        RegionFragment(
            region_id=region.region_id,
            engine=str(record["engine"]),
            engine_result_id=str(record["result_id"]),
            instruction_ids=region.instruction_ids,
            entry_state=region.entry_state,
            exit_state=region.exit_state,
            assembly_body=result.assembly or "",
        )
        for region, result, record in selected
    ]
    try:
        target_maps = _aggregate_composed_target_maps(selected)
        assembly, composition = compose_function(
            packet=packet,
            function_plan=function_plan,
            fragments=fragments,
        )
    except CompositionError as error:
        failure_reasons.append(f"composer: {error}")
        if event_log is not None:
            event_log.emit(
                "function_composition_abandoned",
                function_id=packet["function_id"],
                plan_id=function_plan["plan_id"],
                reason=str(error),
            )
        return None, attempts, failure_reasons, True

    assembly_errors = validate_model_assembly(
        assembly, str(packet["symbol"])
    )
    if assembly_errors:
        failure_reasons.extend(
            f"composer: {message}" for message in assembly_errors
        )
        if event_log is not None:
            event_log.emit(
                "function_composition_abandoned",
                function_id=packet["function_id"],
                plan_id=function_plan["plan_id"],
                reason="; ".join(assembly_errors),
            )
        return None, attempts, failure_reasons, True

    result_id = "result-" + stable_digest(
        {
            "composer": REGION_COMPOSER_VERSION,
            "plan_id": function_plan["plan_id"],
            "fragment_result_ids": [
                record["result_id"] for _, _, record in selected
            ],
            "assembly": assembly,
        }
    )[:20]
    matched_rules = [
        rule
        for _, result, _ in selected
        for rule in result.metadata.get("matched_rules", [])
        if isinstance(rule, dict)
    ]
    for _, _, record in selected:
        record["selected_for_composition"] = True
        record["composition_result_id"] = result_id
    analysis = {
        "function_kind": "verified_region_composition",
        "argument_roles": {},
        "control_flow_changes": [],
        "layout_facts_used": [
            str(item["object_family"])
            for item in layout_facts
            if item.get("object_family")
        ],
        "assumptions": [],
    }
    metadata = {
        "assembly_kind": "complete_function",
        "composition": composition,
        "matched_rules": matched_rules,
    }
    if target_maps is not None:
        metadata["target_maps"] = target_maps
    identity = {
        "contract_version": ENGINE_CONTRACT_VERSION,
        "name": "composed",
        "version": REGION_COMPOSER_VERSION,
        "capabilities": ["mixed_regions", "whole_function"],
    }
    if event_log is not None:
        event_log.emit(
            "function_composition_completed",
            function_id=packet["function_id"],
            plan_id=function_plan["plan_id"],
            result_id=result_id,
            region_ids=[region.region_id for region in regions],
            engines=[record["engine"] for _, _, record in selected],
        )
    return (
        assembly,
        analysis,
        metadata,
        result_id,
        identity,
        [region.region_id for region in regions],
    ), attempts, failure_reasons, False


def _aggregate_composed_target_maps(
    selected: list[tuple[TranslationRegion, EngineResult, dict[str, Any]]],
) -> list[dict[str, Any]] | None:
    """Aggregate a complete mapped fragment cover without changing mixed routes."""

    declared = [result.metadata.get("target_maps") for _, result, _ in selected]
    if not any(item is not None for item in declared):
        return None
    if not all(isinstance(item, list) and item for item in declared):
        return None
    result: list[dict[str, Any]] = []
    names: set[str] = set()
    for (region, _, _), raw_maps in zip(selected, declared, strict=True):
        assert isinstance(raw_maps, list)
        source_ids: list[str] = []
        for raw_map in raw_maps:
            if not isinstance(raw_map, dict):
                raise CompositionError("mapped fragment declaration is malformed")
            required = {
                "mapping_id",
                "region_id",
                "source_instruction_ids",
                "start_label",
                "end_label",
                "includes_synthesized_tail",
            }
            if set(raw_map) != required or raw_map.get("region_id") != region.region_id:
                raise CompositionError("mapped fragment changed its region contract")
            identifiers = {
                str(raw_map.get("mapping_id", "")),
                str(raw_map.get("start_label", "")),
                str(raw_map.get("end_label", "")),
            }
            if "" in identifiers or len(identifiers) != 3 or names & identifiers:
                raise CompositionError("mapped fragment labels or names collide")
            raw_source_ids = raw_map.get("source_instruction_ids")
            if (
                not isinstance(raw_source_ids, list)
                or not raw_source_ids
                or not all(isinstance(item, str) for item in raw_source_ids)
                or not isinstance(raw_map.get("includes_synthesized_tail"), bool)
            ):
                raise CompositionError("mapped fragment source cover is malformed")
            names.update(identifiers)
            source_ids.extend(raw_source_ids)
            result.append(dict(raw_map))
        if source_ids != list(region.instruction_ids):
            raise CompositionError("mapped fragment is not an exact source cover")
    return result


def _run_engine_attempt(
    *,
    packet: dict[str, Any],
    function_plan: dict[str, Any],
    region: TranslationRegion,
    engine_name: str,
    engine: TranslationEngine,
    route_index: int,
    module_context: dict[str, Any],
    layout_facts: list[dict[str, Any]],
    target_style: str,
    target: str,
    source_digest: str,
    event_log: TranslationEventLog | None,
    fragment_artifact_path: Path | None = None,
    fragment_cache_path: Path | None = None,
    fragment_artifact: str | None = None,
    force: bool = False,
    prior_attempts: list[dict[str, Any]] | None = None,
    verifier_diagnostics: list[dict[str, Any]] | None = None,
    wide_plan: dict[str, Any] | None = None,
) -> tuple[EngineResult, dict[str, Any]]:
    prior_attempts = list(prior_attempts or [])
    verifier_diagnostics = list(verifier_diagnostics or [])
    if (
        region.kind == "full_function"
        and fragment_artifact_path is None
        and fragment_cache_path is None
    ):
        # Full-function attempts have no independently reusable fragment
        # artifact.  Their existing source digest already binds the packet,
        # plan, relevant module facts, layouts, route, engines, and target.
        # Re-serializing the complete module context here made each function
        # hash gigabytes of shared data while producing no stronger cache key.
        digest_input = {
            "source_digest": source_digest,
            "engine": engine.identity(),
            "region": region.to_dict(),
            **({"wide_plan": wide_plan} if wide_plan is not None else {}),
            "prior_attempts": [
                _stable_attempt_context(item) for item in prior_attempts
            ],
            "verifier_diagnostics": verifier_diagnostics,
        }
    else:
        # Preserve the established identity for reusable region artifacts.
        digest_input = {
            "packet": packet,
            "engine": engine.identity(),
            "function_plan": function_plan,
            "region": region.to_dict(),
            "module_context": module_context,
            "layout_facts": layout_facts,
            **({"wide_plan": wide_plan} if wide_plan is not None else {}),
            "target_style": target_style,
            "target": target,
            "prior_attempts": [
                _stable_attempt_context(item) for item in prior_attempts
            ],
            "verifier_diagnostics": verifier_diagnostics,
        }
    engine_input_digest = stable_digest(digest_input)
    attempt_id = "attempt-" + stable_digest(
        {
            "source_digest": source_digest,
            "engine": engine.identity(),
            "route_index": route_index,
            "region_id": region.region_id,
        }
    )[:20]
    cache_path = fragment_cache_path or fragment_artifact_path
    if cache_path is not None and not force:
        cached = _load_region_fragment(
            cache_path,
            function_id=str(packet["function_id"]),
            plan_id=str(function_plan["plan_id"]),
            region=region,
            engine=engine,
            engine_name=engine_name,
            input_digest=engine_input_digest,
            layout_facts=layout_facts,
        )
        if cached is not None:
            result, record = cached
            record["cached"] = True
            record["duration_ms"] = 0.0
            record["fragment_artifact"] = fragment_artifact
            if event_log is not None:
                event_log.emit(
                    "region_fragment_cache_hit",
                    function_id=packet["function_id"],
                    plan_id=function_plan["plan_id"],
                    region_id=region.region_id,
                    attempt_id=record["attempt_id"],
                    result_id=record["result_id"],
                    engine=engine_name,
                    input_digest=engine_input_digest,
                )
            return result, record

    if event_log is not None:
        event_log.emit(
            "engine_attempt_started",
            function_id=packet["function_id"],
            plan_id=function_plan["plan_id"],
            region_id=region.region_id,
            attempt_id=attempt_id,
            engine=engine.identity(),
            input_digest=engine_input_digest,
        )
    request = EngineRequest(
        packet=packet,
        function_plan=function_plan,
        region=region,
        module_context=module_context,
        layout_facts=layout_facts,
        target_style=target_style,
        target=target,
        address_profile=plan_address_profile(function_plan),
        prior_attempts=tuple(prior_attempts),
        verifier_diagnostics=tuple(verifier_diagnostics),
        wide_plan=wide_plan,
    )
    started = time.perf_counter_ns()
    try:
        capability = address_profile_capability(request, engine)
        if capability is None:
            capability = engine.check_capability(request)
    except Exception as error:  # Engine extensions must fail as records.
        result = EngineResult(status="failed", diagnostics=[str(error)])
    else:
        result = _capability_result(capability)
        if result is None:
            try:
                result = engine.translate(request)
            except Exception as error:  # Engine extensions must fail as records.
                result = EngineResult(status="failed", diagnostics=[str(error)])
    result = _normalize_engine_result(result)
    duration_ms = round((time.perf_counter_ns() - started) / 1_000_000, 3)
    if result.status == "translated":
        result = (
            _validate_engine_result(result, packet, layout_facts)
            if region.kind == "full_function"
            else _validate_region_engine_result(result, region, layout_facts)
        )
    output_digest = stable_digest(
        {
            "status": result.status,
            "assembly": result.assembly,
            "analysis": result.analysis,
            "metadata": result.metadata,
            "diagnostics": result.diagnostics,
        }
    )
    result_id = "result-" + stable_digest(
        {"attempt_id": attempt_id, "output_digest": output_digest}
    )[:20]
    record = {
        "attempt_id": attempt_id,
        "result_id": result_id,
        "engine": engine_name,
        "engine_version": engine.version,
        "engine_contract_version": engine.identity()["contract_version"],
        "region_id": region.region_id,
        "kind": "whole_function" if region.kind == "full_function" else "region",
        "input_digest": engine_input_digest,
        "output_digest": output_digest,
        "status": result.status,
        "duration_ms": duration_ms,
        "repair_attempts": result.repair_attempts,
        "diagnostics": list(result.diagnostics),
        "reason_codes": _reason_codes(result.metadata),
        "case_id": result.metadata.get("case_id"),
        "case_digest": result.metadata.get("case_digest"),
        "proposal_kind": result.metadata.get("proposal_kind"),
        "reported_usage": _reported_metadata(result.metadata, "usage"),
        "reported_cost": _reported_metadata(result.metadata, "cost"),
    }
    if fragment_artifact is not None:
        record["fragment_artifact"] = fragment_artifact
    if fragment_artifact_path is not None:
        write_json(
            fragment_artifact_path,
            {
                "schema_version": 1,
                "kind": "region_attempt",
                "function_id": packet["function_id"],
                "plan_id": function_plan["plan_id"],
                "region": region.to_dict(),
                "engine": engine.identity(),
                "input_digest": engine_input_digest,
                "attempt": record,
                "result": _engine_result_to_dict(result),
                "validation_status": (
                    "passed" if result.status == "translated" else "not_translated"
                ),
                "verification_status": "pending",
            },
        )
    if event_log is not None:
        event_log.emit(
            "engine_attempt_completed",
            function_id=packet["function_id"],
            plan_id=function_plan["plan_id"],
            region_id=region.region_id,
            attempt_id=attempt_id,
            result_id=result_id,
            engine=engine_name,
            status=result.status,
            duration_ms=duration_ms,
            diagnostics=list(result.diagnostics),
        )
    return result, record


def _stable_attempt_context(value: dict[str, Any]) -> dict[str, Any]:
    return {
        key: value.get(key)
        for key in (
            "attempt_id",
            "result_id",
            "engine",
            "engine_version",
            "region_id",
            "kind",
            "status",
            "diagnostics",
            "reason_codes",
            "verification_status",
        )
    }


def _normalize_engine_result(value: Any) -> EngineResult:
    if not isinstance(value, EngineResult):
        return EngineResult(
            status="failed",
            diagnostics=["translation engine returned an invalid result"],
        )
    if value.status not in {"translated", "declined", "unavailable", "failed"}:
        return EngineResult(
            status="failed",
            diagnostics=[
                f"translation engine returned invalid status {value.status!r}"
            ],
        )
    if not isinstance(value.metadata, dict):
        return EngineResult(
            status="failed",
            diagnostics=["translation engine metadata must be an object"],
        )
    if not isinstance(value.diagnostics, list):
        return EngineResult(
            status="failed",
            diagnostics=["translation engine diagnostics must be an array"],
        )
    return value


def _capability_result(value: Any) -> EngineResult | None:
    if not isinstance(value, EngineCapability):
        return EngineResult(
            status="failed",
            diagnostics=["translation engine returned an invalid capability result"],
        )
    if value.status == "supported":
        if value.reason_code is not None or value.label is not None:
            return EngineResult(
                status="failed",
                diagnostics=["supported capability must not include a reason"],
            )
        return None
    if value.status not in {"declined", "unavailable"}:
        return EngineResult(
            status="failed",
            diagnostics=[
                f"translation engine returned invalid capability status {value.status!r}"
            ],
        )
    if not isinstance(value.reason_code, str) or not value.reason_code:
        return EngineResult(
            status="failed",
            diagnostics=["capability decline requires a stable reason code"],
        )
    if not isinstance(value.label, str) or not value.label:
        return EngineResult(
            status="failed",
            diagnostics=["capability decline requires a bounded label"],
        )
    return EngineResult(
        status=value.status,
        diagnostics=[value.label],
        metadata={
            "capability_decision": True,
            "reason_codes": [value.reason_code],
        },
    )


def _validate_region_engine_result(
    result: EngineResult,
    region: TranslationRegion,
    layout_facts: list[dict[str, Any]],
) -> EngineResult:
    if not isinstance(result.assembly, str) or not result.assembly.strip():
        return EngineResult(
            status="failed",
            diagnostics=["translated region assembly must be a non-empty string"],
        )
    if not isinstance(result.analysis, dict):
        return EngineResult(
            status="failed",
            diagnostics=["translated region analysis must be an object"],
        )
    try:
        _validate_layout_acknowledgement(result.analysis, layout_facts)
    except ProviderError as error:
        return EngineResult(status="failed", diagnostics=[str(error)])
    errors = _validate_region_assembly_text(result.assembly)
    if result.metadata.get("assembly_kind") != "region_body":
        errors.append("region result does not declare assembly_kind=region_body")
    boundary = result.metadata.get("boundary_contract")
    if not isinstance(boundary, dict) or boundary != {
        "entry_state": region.entry_state,
        "exit_state": region.exit_state,
    }:
        errors.append("region result changed its boundary-state contract")
    if errors:
        return EngineResult(status="failed", diagnostics=errors)
    return result


def _engine_result_to_dict(result: EngineResult) -> dict[str, Any]:
    return {
        "status": result.status,
        "assembly": result.assembly,
        "analysis": result.analysis,
        "metadata": result.metadata,
        "diagnostics": result.diagnostics,
        "repair_attempts": result.repair_attempts,
    }


def _load_region_fragment(
    path: Path,
    *,
    function_id: str,
    plan_id: str,
    region: TranslationRegion,
    engine: TranslationEngine,
    engine_name: str,
    input_digest: str,
    layout_facts: list[dict[str, Any]],
) -> tuple[EngineResult, dict[str, Any]] | None:
    if not path.is_file():
        return None
    try:
        value = read_json(path)
        if (
            value.get("schema_version") != 1
            or value.get("kind") != "region_attempt"
            or value.get("function_id") != function_id
            or value.get("plan_id") != plan_id
            or value.get("region") != region.to_dict()
            or value.get("engine") != engine.identity()
            or value.get("input_digest") != input_digest
            or value.get("validation_status") != "passed"
            or value.get("verification_status") in {"failed", "superseded"}
        ):
            return None
        raw_result = value.get("result")
        raw_attempt = value.get("attempt")
        if not isinstance(raw_result, dict) or not isinstance(raw_attempt, dict):
            return None
        result = EngineResult(
            status=raw_result.get("status"),
            assembly=raw_result.get("assembly"),
            analysis=raw_result.get("analysis", {}),
            metadata=raw_result.get("metadata", {}),
            diagnostics=raw_result.get("diagnostics", []),
            repair_attempts=int(raw_result.get("repair_attempts", 0)),
        )
        result = _normalize_engine_result(result)
        result = _validate_region_engine_result(result, region, layout_facts)
        if result.status != "translated":
            return None
        output_digest = stable_digest(
            {
                "status": result.status,
                "assembly": result.assembly,
                "analysis": result.analysis,
                "metadata": result.metadata,
                "diagnostics": result.diagnostics,
            }
        )
        attempt_id = raw_attempt.get("attempt_id")
        if (
            not isinstance(attempt_id, str)
            or raw_attempt.get("input_digest") != input_digest
            or raw_attempt.get("region_id") != region.region_id
            or raw_attempt.get("engine") != engine_name
            or raw_attempt.get("engine_version") != engine.version
            or raw_attempt.get("status") != "translated"
            or raw_attempt.get("output_digest") != output_digest
            or raw_attempt.get("result_id")
            != "result-"
            + stable_digest(
                {"attempt_id": attempt_id, "output_digest": output_digest}
            )[:20]
        ):
            return None
        return result, dict(raw_attempt)
    except (OSError, TypeError, ValueError):
        return None


def _validate_engine_result(
    result: EngineResult,
    packet: dict[str, Any],
    layout_facts: list[dict[str, Any]],
) -> EngineResult:
    if not isinstance(result.assembly, str):
        return EngineResult(
            status="failed",
            diagnostics=["translated engine result assembly must be a string"],
            repair_attempts=result.repair_attempts,
        )
    if not isinstance(result.analysis, dict):
        return EngineResult(
            status="failed",
            diagnostics=["translated engine result analysis must be an object"],
            repair_attempts=result.repair_attempts,
        )
    try:
        _validate_layout_acknowledgement(result.analysis, layout_facts)
    except ProviderError as error:
        return EngineResult(
            status="failed",
            diagnostics=[str(error)],
            repair_attempts=result.repair_attempts,
        )
    errors = validate_model_assembly(result.assembly, str(packet["symbol"]))
    if errors:
        return EngineResult(
            status="failed",
            diagnostics=errors,
            repair_attempts=result.repair_attempts,
        )
    return result


def _layout_state_for_packet(
    packet: dict[str, Any],
    layout_candidates: dict[str, Any],
    frozen_layouts: dict[str, Any],
) -> tuple[list[dict[str, Any]], list[str]]:
    classification = packet.get("classification") or {}
    if classification.get("lane") != "context_sensitive":
        return [], []
    return layouts_for_function(
        str(packet["function_id"]), layout_candidates, frozen_layouts
    )


def _wide_layout_facts(
    local_facts: list[dict[str, Any]],
    wide_plan: dict[str, Any],
    frozen_layouts: dict[str, Any],
) -> list[dict[str, Any]]:
    if wide_plan.get("approved_layouts_identity") != (
        "wide-layouts-" + stable_digest(frozen_layouts)
    ):
        raise InputError(
            "wide function plan names another approved layout ledger"
        )
    by_name = {
        str(family["object_family"]): family
        for family in frozen_layouts.get("object_families", [])
    }
    names = {
        str(family["object_family"])
        for family in local_facts
    } | {
        str(reference["object_family"])
        for reference in wide_plan.get("family_references", [])
    }
    missing = names - set(by_name)
    if missing:
        raise InputError("wide plan references an absent frozen layout family")
    return [by_name[name] for name in sorted(names)]


def _reported_metadata(metadata: dict[str, Any], key: str) -> Any:
    value = metadata.get(key)
    if isinstance(value, (dict, int, float)) and not isinstance(value, bool):
        return value
    return None


def _reason_codes(metadata: dict[str, Any]) -> list[str]:
    value = metadata.get("reason_codes", [])
    if not isinstance(value, list):
        return []
    return [str(item) for item in value if isinstance(item, str) and item]


def _emit_function_completion(
    event_log: TranslationEventLog | None, manifest: dict[str, Any]
) -> None:
    if event_log is None:
        return
    engine = manifest.get("engine")
    event_log.emit(
        "function_translation_completed",
        function_id=manifest["function_id"],
        plan_id=manifest.get("function_plan_id"),
        status=manifest.get("status"),
        engine=(engine.get("name") if isinstance(engine, dict) else None),
        result_id=manifest.get("engine_result_id"),
    )


def _validate_translation_response(
    response: dict[str, Any],
) -> tuple[str, dict[str, Any], dict[str, Any]]:
    if response.get("status") != "translated":
        reason = response.get("reason", "model declined translation")
        raise ProviderError(f"model status was not translated: {reason}")
    assembly = response.get("assembly")
    analysis = response.get("analysis")
    metadata = response.get("model_metadata", {})
    if not isinstance(assembly, str):
        raise ProviderError("translation response assembly must be a string")
    if not isinstance(analysis, dict):
        raise ProviderError("translation response analysis must be an object")
    if not isinstance(metadata, dict):
        raise ProviderError("translation response model_metadata must be an object")
    assumptions = analysis.get("assumptions", [])
    if not isinstance(assumptions, list):
        raise ProviderError("translation analysis assumptions must be an array")
    return assembly, analysis, metadata


def _validate_layout_acknowledgement(
    analysis: dict[str, Any], layout_facts: list[dict[str, Any]]
) -> None:
    used = analysis.get("layout_facts_used", [])
    if not isinstance(used, list):
        raise ProviderError(
            "translation analysis layout_facts_used must be an array"
        )
    acknowledged = {
        str(item.get("object_family"))
        if isinstance(item, dict)
        else str(item)
        for item in used
    }
    required = {
        str(item["object_family"])
        for item in layout_facts
        if item.get("object_family")
    }
    missing = required - acknowledged
    extra = acknowledged - required
    if missing:
        raise ProviderError(
            "translation did not acknowledge frozen layout families: "
            + ", ".join(sorted(missing))
        )
    if extra:
        raise ProviderError(
            "translation acknowledged layout families that were not supplied: "
            + ", ".join(sorted(extra))
        )


def _related_prototypes(
    packet: dict[str, Any], module_context: dict[str, Any]
) -> dict[str, Any]:
    prototypes = module_context.get("known_prototypes", {})
    return {
        normalized: prototypes[normalized]
        for name in [packet["symbol"], *packet.get("calls", [])]
        if (normalized := name.split("@", 1)[0]) in prototypes
    }


def _related_import_lowerings(
    packet: dict[str, Any], module_context: dict[str, Any]
) -> dict[str, Any]:
    lowerings = module_context.get("import_lowerings", {})
    return {
        normalized: lowerings[normalized]
        for name in packet.get("calls", [])
        if (normalized := name.split("@", 1)[0]) in lowerings
    }


def _function_evidence(value: Any, function_id: str) -> Any:
    if isinstance(value, dict) and function_id in value:
        return value[function_id]
    return value


def _cached_terminal_failure(
    manifest: dict[str, Any], *, route: list[str]
) -> dict[str, Any] | None:
    """Rebuild one exact deterministic failure without rerunning its route."""

    status = manifest.get("status")
    cacheable = status in {"unsupported", "unsupported_layout"} or (
        status == "translation_failed" and route == ["rules"]
    )
    if (
        not cacheable
        or manifest.get("output_file") is not None
        or manifest.get("engine_route") != route
        or not isinstance(manifest.get("function_id"), str)
    ):
        return None
    diagnostics = manifest.get("diagnostics")
    if not isinstance(diagnostics, list) or not diagnostics:
        return None
    reasons = [
        str(item["message"])
        for item in diagnostics
        if isinstance(item, dict)
        and item.get("checker") == "orchestrator"
        and isinstance(item.get("message"), str)
        and item["message"]
    ]
    if not reasons:
        return None
    return {
        "schema_version": SCHEMA_VERSION,
        "function_id": manifest["function_id"],
        "status": status,
        "reasons": reasons,
    }


def _cached_route_dispositions_are_valid(manifest: dict[str, Any]) -> bool:
    """Reject legacy successes that fell through after a failed attempt."""

    attempts = manifest.get("engine_attempts", [])
    if not isinstance(attempts, list):
        return False
    for attempt in attempts:
        if not isinstance(attempt, dict):
            return False
        status = attempt.get("status")
        if status not in {"translated", "declined", "unavailable", "failed"}:
            return False
        if status == "failed":
            return False
    return True


def _write_failure_manifest(
    *,
    manifest_path: Path,
    function_id: str,
    source_digest: str,
    status: str,
    reasons: list[str],
    attempt: int = 0,
    engine_route: list[str] | None = None,
    function_plan: dict[str, Any] | None = None,
    engine_attempts: list[dict[str, Any]] | None = None,
    target: str | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    diagnostics = [
        {
            "checker": "orchestrator",
            "code": status,
            "message": reason,
            "severity": "error",
            "line": None,
        }
        for reason in reasons
    ]
    manifest = TranslationManifest(
        function_id=function_id,
        source_digest=source_digest,
        status=status,
        output_file=None,
        analysis={},
        assumptions=[],
        attempt=attempt,
        diagnostics=diagnostics,
        engine_route=list(engine_route or []),
        function_plan_id=(
            str(function_plan["plan_id"]) if function_plan else None
        ),
        region_ids=(
            [str(item["region_id"]) for item in function_plan.get("regions", [])]
            if function_plan
            else []
        ),
        engine_attempts=list(engine_attempts or []),
        target={"triple": target} if target else {},
    ).to_dict()
    write_json(manifest_path, manifest)
    failure = {
        "schema_version": SCHEMA_VERSION,
        "function_id": function_id,
        "status": status,
        "reasons": reasons,
    }
    return manifest, failure

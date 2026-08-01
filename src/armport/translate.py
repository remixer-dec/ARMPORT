"""Whole-function model translation orchestration."""

from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any

from .errors import ProviderError
from .io import read_json, safe_name, stable_digest, write_json
from .layout import layouts_for_function
from .models import SCHEMA_VERSION, TranslationManifest
from .provider import ModelProvider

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


def translate_functions(
    packets: list[dict[str, Any]],
    *,
    provider: ModelProvider,
    module_context: dict[str, Any],
    layout_candidates: dict[str, Any],
    frozen_layouts: dict[str, Any],
    generated_dir: Path,
    manifest_dir: Path,
    target_style: str = "unknown_production",
    jobs: int = 1,
    force: bool = False,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Translate every supported function, returning manifests and failures."""

    generated_dir.mkdir(parents=True, exist_ok=True)
    manifest_dir.mkdir(parents=True, exist_ok=True)

    def process(packet: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any] | None]:
        return _translate_one(
            packet=packet,
            provider=provider,
            module_context=module_context,
            layout_candidates=layout_candidates,
            frozen_layouts=frozen_layouts,
            generated_dir=generated_dir,
            manifest_dir=manifest_dir,
            target_style=target_style,
            force=force,
        )

    results: list[tuple[dict[str, Any], dict[str, Any] | None]] = []
    if jobs <= 1:
        results = [process(packet) for packet in packets]
    else:
        with ThreadPoolExecutor(max_workers=jobs) as executor:
            futures = {executor.submit(process, packet): packet for packet in packets}
            for future in as_completed(futures):
                results.append(future.result())

    manifests = sorted((item[0] for item in results), key=lambda item: item["function_id"])
    failures = sorted(
        (item[1] for item in results if item[1] is not None),
        key=lambda item: item["function_id"],
    )
    return manifests, failures


def build_translation_request(
    *,
    packet: dict[str, Any],
    module_context: dict[str, Any],
    layout_facts: list[dict[str, Any]],
    target_style: str,
) -> dict[str, Any]:
    related_prototypes = _related_prototypes(packet, module_context)
    related_lowerings = _related_import_lowerings(packet, module_context)
    return {
        "contract_version": 2,
        "task": "translate_function",
        "instructions": [
            "Recompile the complete ARMv7 function as native AArch64 assembly.",
            "Preserve observable behavior; regenerate control flow and stack frames.",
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
                ".text\\n.p2align 2\\n.global SYMBOL\\n"
                + ("" if packet["exported"] else ".hidden SYMBOL\\n")
                + ".type SYMBOL, %function\\n"
                "SYMBOL:\\n    ...\\n.size SYMBOL, .-SYMBOL\\n"
            ),
            "model_metadata": {},
        },
        "target": {
            "isa": "aarch64",
            "abi": "AAPCS64",
            "platform": "android",
            "style": target_style,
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


def _translate_one(
    *,
    packet: dict[str, Any],
    provider: ModelProvider,
    module_context: dict[str, Any],
    layout_candidates: dict[str, Any],
    frozen_layouts: dict[str, Any],
    generated_dir: Path,
    manifest_dir: Path,
    target_style: str,
    force: bool,
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    function_id = packet["function_id"]
    file_stem = safe_name(function_id)
    source_path = generated_dir / f"{file_stem}.S"
    manifest_path = manifest_dir / f"{file_stem}.json"
    classification = packet.get("classification") or {}
    lane = classification.get("lane")

    layout_facts: list[dict[str, Any]] = []
    unresolved: list[str] = []
    if lane == "context_sensitive":
        layout_facts, unresolved = layouts_for_function(
            function_id, layout_candidates, frozen_layouts
        )
    source_digest = stable_digest(
        {
            "packet": packet,
            "layout_facts": layout_facts,
            "known_prototypes": _related_prototypes(packet, module_context),
            "import_lowerings": _related_import_lowerings(packet, module_context),
            "target_style": target_style,
            "cache_contract_version": 4,
        }
    )

    if not force and source_path.exists() and manifest_path.exists():
        cached = read_json(manifest_path)
        if (
            cached.get("source_digest") == source_digest
            and cached.get("status") in {"translated", "verified"}
        ):
            return cached, None

    if lane == "unsupported":
        reasons = classification.get("reasons", ["unsupported function"])
        return _write_failure_manifest(
            manifest_path=manifest_path,
            function_id=function_id,
            source_digest=source_digest,
            status="unsupported",
            reasons=[str(item) for item in reasons],
        )
    if lane not in {"direct", "context_sensitive"}:
        return _write_failure_manifest(
            manifest_path=manifest_path,
            function_id=function_id,
            source_digest=source_digest,
            status="translation_failed",
            reasons=["function has not been classified"],
        )
    if unresolved:
        return _write_failure_manifest(
            manifest_path=manifest_path,
            function_id=function_id,
            source_digest=source_digest,
            status="unsupported_layout",
            reasons=[
                "layout planning left unresolved candidates: "
                + ", ".join(sorted(unresolved))
            ],
        )

    request = build_translation_request(
        packet=packet,
        module_context=module_context,
        layout_facts=layout_facts,
        target_style=target_style,
    )
    try:
        response = provider.invoke(request)
        assembly, analysis, metadata = _validate_translation_response(response)
        _validate_layout_acknowledgement(analysis, layout_facts)
    except ProviderError as error:
        return _write_failure_manifest(
            manifest_path=manifest_path,
            function_id=function_id,
            source_digest=source_digest,
            status="translation_failed",
            reasons=[str(error)],
        )

    assembly_errors = validate_model_assembly(assembly, packet["symbol"])
    attempt = 0
    if assembly_errors:
        attempt = 1
        repair_request = {
            "contract_version": 2,
            "task": "repair_translation",
            "instructions": [
                "Repair the assembly policy defects without changing behavior.",
                "Return one complete replacement function; this is the only retry.",
            ],
            "response_schema": request["response_schema"],
            "original_function": request["function"],
            "previous_translation": assembly,
            "previous_analysis": analysis,
            "frozen_layout_facts": layout_facts,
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
            repaired = provider.invoke(repair_request)
            assembly, analysis, metadata = _validate_translation_response(repaired)
            _validate_layout_acknowledgement(analysis, layout_facts)
            assembly_errors = validate_model_assembly(assembly, packet["symbol"])
            if assembly_errors:
                raise ProviderError("; ".join(assembly_errors))
        except ProviderError as error:
            return _write_failure_manifest(
                manifest_path=manifest_path,
                function_id=function_id,
                source_digest=source_digest,
                status="translation_failed",
                reasons=[str(error)],
                attempt=attempt,
            )

    source_path.write_text(assembly.rstrip() + "\n", encoding="utf-8")
    manifest = TranslationManifest(
        function_id=function_id,
        source_digest=source_digest,
        status="translated",
        output_file=str(source_path),
        analysis=analysis,
        assumptions=[str(item) for item in analysis.get("assumptions", [])],
        attempt=attempt,
        model_metadata=metadata,
    ).to_dict()
    write_json(manifest_path, manifest)
    return manifest, None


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


def _write_failure_manifest(
    *,
    manifest_path: Path,
    function_id: str,
    source_digest: str,
    status: str,
    reasons: list[str],
    attempt: int = 0,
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
    ).to_dict()
    write_json(manifest_path, manifest)
    failure = {
        "schema_version": SCHEMA_VERSION,
        "function_id": function_id,
        "status": status,
        "reasons": reasons,
    }
    return manifest, failure

"""Focused, bounded model solver for cases left by ordinary engines."""

from __future__ import annotations

import re
from typing import Any

from .errors import ModelRequestLimitError, ProviderError
from .io import stable_digest
from .provider import ModelProvider
from .translation_engine import (
    EngineRequest,
    EngineResult,
    TranslationEngine,
    address_profile_decline_result,
)

EDGE_ENGINE_VERSION = "focused-case-v1"
_FORBIDDEN = {
    ".abort", ".include", ".incbin", ".macro", ".irp", ".irpc",
    ".rept", ".org",
}
_FUNCTION_DIRECTIVES = {
    ".text", ".section", ".global", ".globl", ".hidden", ".type", ".size",
}
_RAW_TARGET = re.compile(
    r"^\s*(?:b(?:\.[a-z]+)?|bl|br|blr|adr|adrp)\s+[^\n]*"
    r"(?:#?0x[0-9a-fA-F]{5,})",
    re.MULTILINE,
)
_DIRECT_BRANCH = re.compile(
    r"^\s*(?:bl|b(?:\.[a-z]+)?)\s+([A-Za-z_.$][A-Za-z0-9_.$@]*)\s*$",
    re.MULTILINE,
)


class EdgeTranslationEngine(TranslationEngine):
    """Ask one focused question, with at most one policy-repair round."""

    name = "edge"
    version = EDGE_ENGINE_VERSION
    capabilities = (
        "full_function",
        "instruction_run",
        "focused_case_file",
        "one_repair_round",
    )

    def __init__(self, provider: ModelProvider):
        self.provider = provider

    def translate(self, request: EngineRequest) -> EngineResult:
        profile_decline = address_profile_decline_result(request, self)
        if profile_decline is not None:
            return profile_decline
        case_file = build_edge_case_file(request)
        prompt = _solver_request(case_file)
        try:
            response = self.provider.invoke(prompt)
            result = _parse_solver_response(response, request, case_file)
        except ProviderError as error:
            return EngineResult(
                status="failed",
                diagnostics=[str(error)],
                metadata=_case_metadata(
                    case_file,
                    (
                        error.reason_code
                        if isinstance(error, ModelRequestLimitError)
                        else "EDGE_PROVIDER_FAILED"
                    ),
                ),
            )
        if result.status != "translated":
            return result

        errors = _edge_policy_errors(result.assembly or "", request)
        if not errors:
            return result
        repair = {
            "contract_version": 1,
            "task": "repair_edge_case",
            "instructions": [
                "Repair only the listed policy defects.",
                "Keep the same proposal kind and frozen case-file facts.",
                "Do not relax a verifier or add a new external symbol.",
                "This is the only repair round.",
            ],
            "case_file": case_file,
            "proposal_kind": result.metadata["proposal_kind"],
            "previous_assembly": result.assembly,
            "previous_analysis": result.analysis,
            "diagnostics": [
                {
                    "checker": "edge_policy",
                    "code": "invalid_edge_output",
                    "message": item,
                }
                for item in errors
            ],
            "response_schema": _response_schema(request),
        }
        try:
            repaired = self.provider.invoke(repair)
            result = _parse_solver_response(repaired, request, case_file)
        except ProviderError as error:
            return EngineResult(
                status="failed",
                diagnostics=[str(error)],
                repair_attempts=1,
                metadata=_case_metadata(
                    case_file,
                    (
                        error.reason_code
                        if isinstance(error, ModelRequestLimitError)
                        else "EDGE_REPAIR_FAILED"
                    ),
                ),
            )
        if result.status != "translated":
            result.repair_attempts = 1
            return result
        errors = _edge_policy_errors(result.assembly or "", request)
        if errors:
            return EngineResult(
                status="failed",
                diagnostics=errors,
                repair_attempts=1,
                metadata=_case_metadata(case_file, "EDGE_POLICY_FAILED"),
            )
        result.repair_attempts = 1
        return result


def build_edge_case_file(request: EngineRequest) -> dict[str, Any]:
    """Build the compact, stable evidence packet given to the solver."""

    packet = request.packet
    plan = request.function_plan
    region_ids = set(request.region.instruction_ids)
    planned = {
        str(item["instruction_id"]): item
        for item in plan.get("instructions", [])
        if isinstance(item, dict) and item.get("instruction_id")
    }
    source_instructions = [
        {
            "instruction_id": instruction_id,
            **planned.get(instruction_id, {}),
            "canonical": source,
        }
        for instruction_id, source in zip(
            (str(item.get("instruction_id")) for item in plan.get("instructions", [])),
            packet.get("instructions", []),
        )
        if instruction_id in region_ids and isinstance(source, dict)
    ]
    function_id = str(packet["function_id"])
    prototypes = request.module_context.get("known_prototypes", {})
    relevant_names = {
        str(packet["symbol"]).split("@", 1)[0],
        *(str(item).split("@", 1)[0] for item in packet.get("calls", [])),
    }
    relevant_prototypes = {
        name: prototypes[name]
        for name in sorted(relevant_names)
        if isinstance(prototypes, dict) and name in prototypes
    }
    case = {
        "schema_version": 1,
        "function": {
            key: packet.get(key)
            for key in (
                "function_id", "source_isa", "symbol", "exported", "assembly",
                "calls", "global_references", "basic_blocks", "has_switch",
                "has_indirect_control_flow", "memory_accesses", "classification",
            )
        },
        "uncovered_region": request.region.to_dict(),
        "region_source_instructions": source_instructions,
        "failed_attempts": [
            _compact_attempt(item)
            for item in request.prior_attempts
            if item.get("status") != "translated"
        ],
        "verifier_diagnostics": [dict(item) for item in request.verifier_diagnostics],
        "known_prototypes": relevant_prototypes,
        "control_flow": {
            "basic_blocks": packet.get("basic_blocks"),
            "has_switch": packet.get("has_switch"),
            "has_indirect_control_flow": packet.get("has_indirect_control_flow"),
        },
        "frozen_layout_facts": request.layout_facts,
        "import_lowerings": _relevant_lowerings(request),
        "target": {
            "triple": request.target,
            "style": request.target_style,
            "isa": "aarch64",
            "abi": "AAPCS64",
        },
        "behavior_differences": _scoped_evidence(
            request.module_context.get("behavior_differences"), function_id
        ),
        "mproj_evidence": _scoped_evidence(
            request.module_context.get("mproj_evidence"), function_id
        ),
    }
    return {**case, "case_id": "edge-case-" + stable_digest(case)[:20]}


def _solver_request(case_file: dict[str, Any]) -> dict[str, Any]:
    region = case_file["uncovered_region"]
    return {
        "contract_version": 1,
        "task": "solve_edge_case",
        "instructions": [
            "Solve only the supplied case using its frozen facts.",
            "Prefer the exact uncovered region when its boundary is sufficient.",
            "A whole-function or local-helper proposal must be explicit.",
            "Do not weaken a verifier, invent an import, or change a layout fact.",
            "Return unsupported when behavior cannot be justified.",
        ],
        "case_file": case_file,
        "allowed_proposals": (
            ["region_replacement", "unsupported"]
            if region.get("kind") != "full_function"
            else ["function_replacement", "helper", "unsupported"]
        ),
        "response_schema": _response_schema_from_region(region),
    }


def _response_schema(request: EngineRequest) -> dict[str, Any]:
    return _response_schema_from_region(request.region.to_dict())


def _response_schema_from_region(region: dict[str, Any]) -> dict[str, Any]:
    return {
        "status": "proposed | unsupported",
        "proposal_kind": (
            "region_replacement"
            if region.get("kind") != "full_function"
            else "function_replacement | helper"
        ),
        "analysis": {
            "function_kind": "string",
            "layout_facts_used": [],
            "assumptions": [],
            "evidence": [],
        },
        "assembly": "replacement assembly or exact region body",
        "reason": "required when unsupported",
        "model_metadata": {},
    }


def _parse_solver_response(
    response: dict[str, Any],
    request: EngineRequest,
    case_file: dict[str, Any],
) -> EngineResult:
    status = response.get("status")
    if status in {"unsupported", "declined"}:
        reason = str(response.get("reason", "focused solver declined the case"))
        return EngineResult(
            status="declined",
            diagnostics=[reason],
            metadata={
                "reason_codes": ["EDGE_UNSUPPORTED"],
                "case_id": case_file["case_id"],
                "case_digest": stable_digest(case_file),
            },
        )
    if status not in {"proposed", "translated"}:
        raise ProviderError("edge solver status must be proposed or unsupported")
    proposal_kind = response.get("proposal_kind")
    allowed = (
        {"region_replacement"}
        if request.region.kind != "full_function"
        else {"function_replacement", "helper"}
    )
    if proposal_kind not in allowed:
        raise ProviderError(
            f"edge solver proposal kind {proposal_kind!r} is not valid for this region"
        )
    assembly = response.get("assembly")
    analysis = response.get("analysis")
    metadata = response.get("model_metadata", {})
    if not isinstance(assembly, str) or not assembly.strip():
        raise ProviderError("edge solver assembly must be a non-empty string")
    if not isinstance(analysis, dict):
        raise ProviderError("edge solver analysis must be an object")
    if not isinstance(metadata, dict):
        raise ProviderError("edge solver model_metadata must be an object")
    if not isinstance(analysis.get("assumptions", []), list):
        raise ProviderError("edge solver assumptions must be an array")
    if not isinstance(analysis.get("layout_facts_used", []), list):
        raise ProviderError("edge solver layout_facts_used must be an array")
    result_metadata = {
        **metadata,
        "solver": EDGE_ENGINE_VERSION,
        "case_id": case_file["case_id"],
        "case_digest": stable_digest(case_file),
        "proposal_kind": proposal_kind,
        "assembly_kind": (
            "region_body"
            if request.region.kind != "full_function"
            else "complete_function"
        ),
    }
    if request.region.kind != "full_function":
        result_metadata["boundary_contract"] = {
            "entry_state": request.region.entry_state,
            "exit_state": request.region.exit_state,
        }
    return EngineResult(
        status="translated",
        assembly=assembly,
        analysis=analysis,
        metadata=result_metadata,
    )


def _edge_policy_errors(assembly: str, request: EngineRequest) -> list[str]:
    if not assembly.strip():
        return ["assembly is empty"]
    errors: list[str] = []
    if "```" in assembly:
        errors.append("assembly contains a Markdown code fence")
    region = request.region.kind != "full_function"
    for line_number, line in enumerate(assembly.splitlines(), 1):
        stripped = line.strip().lower()
        directive = stripped.split(None, 1)[0] if stripped else ""
        if directive in _FORBIDDEN or region and directive in _FUNCTION_DIRECTIVES:
            errors.append(f"line {line_number}: forbidden directive {directive}")
    if _RAW_TARGET.search(assembly):
        errors.append("assembly contains a raw absolute control-flow/address target")
    labels = {
        line.split(":", 1)[0].strip()
        for line in assembly.splitlines()
        if ":" in line
    }
    allowed_external = {str(item) for item in request.packet.get("calls", [])}
    lowerings = request.module_context.get("import_lowerings", {})
    if isinstance(lowerings, dict):
        allowed_external.update(
            str(item.get("target"))
            for item in lowerings.values()
            if isinstance(item, dict) and item.get("target")
        )
    for target in _DIRECT_BRANCH.findall(assembly):
        if (
            target not in labels
            and not target.startswith(".L")
            and target not in allowed_external
        ):
            errors.append(f"assembly invents external branch target {target!r}")
    if not region:
        symbol = str(request.packet["symbol"])
        if symbol not in labels:
            errors.append(f"assembly does not define requested symbol {symbol!r}")
    return errors


def _compact_attempt(value: dict[str, Any]) -> dict[str, Any]:
    return {
        key: value.get(key)
        for key in (
            "attempt_id", "result_id", "engine", "engine_version", "region_id",
            "kind", "status", "diagnostics", "reason_codes", "verification_status",
        )
    }


def _scoped_evidence(value: Any, function_id: str) -> Any:
    if isinstance(value, dict) and function_id in value:
        return value[function_id]
    return value


def _relevant_lowerings(request: EngineRequest) -> dict[str, Any]:
    values = request.module_context.get("import_lowerings", {})
    if not isinstance(values, dict):
        return {}
    calls = {str(item) for item in request.packet.get("calls", [])}
    return {
        name: values[name]
        for name in sorted(calls)
        if name in values
    }


def _case_metadata(case_file: dict[str, Any], reason: str) -> dict[str, Any]:
    return {
        "case_id": case_file["case_id"],
        "case_digest": stable_digest(case_file),
        "reason_codes": [reason],
    }

"""Canonical packet models.

The on-disk format intentionally stays plain JSON. Dataclasses provide validation
without making every pipeline consumer depend on a schema framework.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass, field, fields
from typing import Any, Literal

from .contracts import FUNCTION_PACKET_SCHEMA_VERSION

SCHEMA_VERSION = FUNCTION_PACKET_SCHEMA_VERSION

SourceISA = Literal["arm", "thumb1", "thumb2"]
Lane = Literal["direct", "context_sensitive", "unsupported"]


@dataclass(slots=True)
class FunctionPacket:
    function_id: str
    module_id: str
    source_isa: SourceISA
    symbol: str
    exported: bool
    assembly: str
    calls: list[str]
    global_references: list[str]
    basic_blocks: int
    has_simd: bool
    has_switch: bool
    has_indirect_control_flow: bool
    has_variadic_call: bool
    decode_confidence: float
    section: str
    code_size: int
    instructions: list[dict[str, Any]] = field(default_factory=list)
    memory_accesses: list[dict[str, Any]] = field(default_factory=list)
    embedded_data: list[dict[str, Any]] = field(default_factory=list)
    extraction_evidence: dict[str, Any] = field(default_factory=dict)
    classification: dict[str, Any] | None = None
    schema_version: int = SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        # Packet instruction trees are immutable pipeline evidence.  asdict()
        # recursively copied every instruction and briefly doubled large APK
        # corpora during analysis; a shallow field projection preserves the
        # exact JSON contract without duplicating the evidence graph.
        return {item.name: getattr(self, item.name) for item in fields(self)}

    @classmethod
    def from_dict(cls, value: dict[str, Any]) -> "FunctionPacket":
        if value.get("schema_version", SCHEMA_VERSION) != SCHEMA_VERSION:
            raise ValueError(
                f"unsupported function schema {value.get('schema_version')}"
            )
        required = {
            "function_id",
            "module_id",
            "source_isa",
            "symbol",
            "assembly",
        }
        missing = sorted(required - value.keys())
        if missing:
            raise ValueError(f"function packet is missing: {', '.join(missing)}")
        return cls(**value)


@dataclass(slots=True)
class CheckDiagnostic:
    checker: str
    code: str
    message: str
    severity: Literal["error", "warning"] = "error"
    line: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(slots=True)
class TranslationManifest:
    function_id: str
    source_digest: str
    status: str
    output_file: str | None
    analysis: dict[str, Any]
    assumptions: list[str]
    attempt: int = 0
    diagnostics: list[dict[str, Any]] = field(default_factory=list)
    model_metadata: dict[str, Any] = field(default_factory=dict)
    engine: dict[str, Any] = field(default_factory=dict)
    engine_route: list[str] = field(default_factory=list)
    function_plan_id: str | None = None
    region_ids: list[str] = field(default_factory=list)
    engine_result_id: str | None = None
    engine_attempts: list[dict[str, Any]] = field(default_factory=list)
    target: dict[str, Any] = field(default_factory=dict)
    schema_version: int = SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

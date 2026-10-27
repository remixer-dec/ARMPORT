"""Records and errors used by strict ARM ELF extraction."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any
from .extract_runtime import RuntimeLayoutRegion, RuntimeStateProof


@dataclass(slots=True, frozen=True)
class _IsaStateProof:
    method: str
    mode: str
    section_index: int
    section_offset: int
    source_sha256: str
    cache_sha256: str
    evidence_id: str
    entry_digest: str
    guest_ids: tuple[str, ...]
    fragment_indices: tuple[int, ...]
    bindings_indices: tuple[int, ...]

    @property
    def sort_key(self):
        return self.entry_digest

    def to_dict(self) -> dict[str, Any]:
        return {
            "method": self.method,
            "mode": self.mode,
            "section_index": self.section_index,
            "section_offset": self.section_offset,
            "source_sha256": self.source_sha256,
            "cache_sha256": self.cache_sha256,
            "evidence_id": self.evidence_id,
            "entry_digest": self.entry_digest,
            "guest_ids": list(self.guest_ids),
            "fragment_indices": list(self.fragment_indices),
            "bindings_indices": list(self.bindings_indices),
        }


@dataclass(slots=True, frozen=True)
class _EntryPoint:
    """One exact additional entry into an executable ownership group."""

    address: int
    thumb: bool | None
    name: str
    exported: bool
    seed_sources: tuple[str, ...]
    kind: str
    isa_state_proofs: tuple[_IsaStateProof | RuntimeStateProof, ...] = ()


@dataclass(slots=True)
class _Symbol:
    name: str
    section_index: int
    address: int
    size: int
    thumb: bool | None
    exported: bool
    identity_source: str = "symbol"
    boundary_source: str = "sized_symbol"
    seed_sources: tuple[str, ...] = ("symbol",)
    unwind: dict[str, Any] | None = None
    state_conflicts: tuple[str, ...] = ()
    section_offset: int | None = None
    alternate_entries: tuple[_EntryPoint, ...] = ()
    isa_state_proofs: tuple[_IsaStateProof | RuntimeStateProof, ...] = ()
    runtime_layout: tuple[RuntimeLayoutRegion, ...] = ()
    interior_entries: tuple[_EntryPoint, ...] = ()


@dataclass(slots=True)
class _Mapping:
    address: int
    kind: str


@dataclass(slots=True)
class _Entry:
    address: int
    size: int
    kind: str
    mode: str | None = None
    instruction: Any | None = None
    data: bytes | None = None
    target_label: str | None = None
    relocation: str | None = None
    literal_label: str | None = None
    data_relocations: dict[int, str] | None = None
    evidence: str | None = None


@dataclass(slots=True)
class _Seed:
    section_index: int
    address: int
    thumb: bool | None
    source: str
    unwind: dict[str, Any] | None = None


@dataclass(slots=True, frozen=True)
class _DiscoveredTarget:
    section_index: int
    address: int
    thumb: bool
    source: str
    target_kind: str = "function_entry"


@dataclass(slots=True)
class _DecodedFunction:
    entries: list[_Entry]
    targets: set[_DiscoveredTarget]
    evidence: dict[str, Any]
    error: str | None


@dataclass(slots=True, frozen=True)
class _RelocationEvidence:
    address: int
    type_number: int
    type_name: str
    symbol: str | None
    symbol_value: int | None
    symbol_type: str | None
    addend: int | None
    target_section_index: int
    target_section: str
    target_section_offset: int


class _DecodeRejected(Exception):
    pass

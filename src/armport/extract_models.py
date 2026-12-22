"""Records and errors used by strict ARM ELF extraction."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass(frozen=True, slots=True)
class RuntimeLayoutRegion:
    """One compiler mapping-symbol span in an exact runtime function match."""

    offset: int
    size: int
    kind: str


@dataclass(frozen=True, slots=True)
class RuntimeStateProof:
    mode: str
    section_index: int
    section_offset: int
    archive_sha256: str
    member: str
    reference_section: int
    reference_offset: int
    symbol: str
    size: int
    method: str = "runtime_object_link_replay_v1"
    # Layout is decode metadata, not part of the established serialized state
    # proof.  Keeping it out of equality and to_dict preserves existing packet
    # and cache identities while allowing a validated object correspondence to
    # classify otherwise unreachable bytes.
    layout_regions: tuple[RuntimeLayoutRegion, ...] = field(
        default=(), compare=False, hash=False, repr=False
    )

    @property
    def sort_key(self):
        return (self.archive_sha256, self.member, self.reference_section, self.reference_offset, self.symbol)

    def to_dict(self):
        return {
            "mode": self.mode,
            "section_index": self.section_index,
            "section_offset": self.section_offset,
            "archive_sha256": self.archive_sha256,
            "member": self.member,
            "reference_section": self.reference_section,
            "reference_offset": self.reference_offset,
            "symbol": self.symbol,
            "size": self.size,
            "method": self.method,
        }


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


def _inferred_zero_sized_symbol_extent(symbol: _Symbol) -> bool:
    return (
        symbol.identity_source == "symbol"
        and symbol.boundary_source == "next_entry_point"
        and "zero_sized_symbol" in symbol.seed_sources
    )

"""Identity-bound verification units for Mproj differential evidence.

The fragment IR attributes source instructions to cache records.  This module
adds the smaller proof object used by E3: an exact cache region paired with an
exact set of source instructions and bounded by independently named
cutpoints.  Construction is intentionally explicit.  Address proximity or a
passing fragment is never sufficient to manufacture a unit.
"""

from __future__ import annotations

import copy
import heapq
from multiprocessing import get_context
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from enum import Enum
from typing import Any

from .io import stable_digest
from .mproj_bridge import MprojCacheError
from .mproj_dispatcher import MprojDispatchKey, MprojIsaState
from .verification_evidence import (
    measure_exact_source_gate,
    promotion_proof_is_complete,
)


MPROJ_VERIFICATION_IR_SCHEMA_VERSION = 4
MPROJ_VERIFICATION_IR_VERSION = (
    "paired-cfg-unit-v6-literal-predicate-fault-obligations"
)
MPROJ_UNIT_EVIDENCE_VERSION = "complete-unit-obligations-v1"


def require_mproj_source_boundary(
    units: Iterable["MprojVerificationUnit"], *, source_sha256: str
) -> None:
    """Check source ownership before combining exact PCs from separate ledgers.

    Historical cache and runtime revisions are deliberately independent of this
    source boundary; their evidence remains validated against their own units.
    """
    for unit in units:
        if unit.source_sha256 != source_sha256:
            raise MprojCacheError("MPROJ_SOURCE_BOUNDARY: incompatible source artifact")


def mproj_cache_path_outcome(
    *,
    instruction_offset: int,
    outcome: str,
    target_code_offset: int,
    target_scope: str,
) -> dict[str, Any]:
    """Return the canonical identity used by cache CFG planning and replay."""

    if (
        instruction_offset < 0
        or target_code_offset < 0
        or outcome not in {"taken", "fallthrough"}
        or target_scope not in {"local", "boundary"}
    ):
        raise MprojCacheError("MPROJ_UNIT_PATH: invalid cache path outcome")
    body = {
        "instruction_offset": instruction_offset,
        "outcome": outcome,
        "target_code_offset": target_code_offset,
        "target_scope": target_scope,
    }
    return {**body, "outcome_id": stable_digest(body)}


def mproj_source_path_outcome(
    *,
    instruction_guest_pc: int,
    outcome: str,
    target_guest_pc: int,
    target_scope: str,
) -> dict[str, Any]:
    """Return an architecture-specific source CFG edge identity."""

    if (
        not 0 <= instruction_guest_pc < 0x1_0000_0000
        or not 0 <= target_guest_pc < 0x1_0000_0000
        or outcome not in {"taken", "fallthrough"}
        or target_scope not in {"local", "boundary"}
    ):
        raise MprojCacheError("MPROJ_UNIT_PATH: invalid source path outcome")
    body = {
        "architecture": "arm32_source",
        "instruction_guest_pc": f"0x{instruction_guest_pc:x}",
        "outcome": outcome,
        "target_guest_pc": f"0x{target_guest_pc:x}",
        "target_scope": target_scope,
    }
    return {**body, "outcome_id": stable_digest(body)}


class MprojCutpointSide(str, Enum):
    SOURCE = "arm32_source"
    CACHE = "aarch64_cache"


class MprojCutpointKind(str, Enum):
    UNIT_ENTRY = "unit_entry"
    UNIT_SUCCESSOR = "unit_successor"
    FRAGMENT_ENTRY = "fragment_entry"
    FRAGMENT_EXIT = "fragment_exit"
    FUTURE_ENTRY = "future_entry"
    RUNTIME_PREFIX = "runtime_prefix"
    PRE_HELPER = "pre_helper"
    INDIRECT_RESOLVER = "indirect_resolver"
    NATIVE_RETURN = "native_return"
    FAULT_RESTART = "fault_restart"
    SYSCALL = "syscall"
    SIGNAL = "signal"


@dataclass(frozen=True, slots=True)
class MprojSourceInstruction:
    guest_pc: int
    isa_state: MprojIsaState
    size: int

    def __post_init__(self) -> None:
        alignment = 4 if self.isa_state is MprojIsaState.ARM else 2
        if not 0 <= self.guest_pc < 0x1_0000_0000:
            raise MprojCacheError("MPROJ_UNIT_SOURCE_PC: PC is outside ARM32")
        if self.guest_pc % alignment or self.size not in {2, 4}:
            raise MprojCacheError("MPROJ_UNIT_SOURCE_PC: instruction is misaligned")

    def as_record(self) -> dict[str, Any]:
        return {
            "guest_pc": f"0x{self.guest_pc:x}",
            "isa_state": self.isa_state.value,
            "size": self.size,
        }

    @property
    def identity(self) -> tuple[int, str, int]:
        return (self.guest_pc, self.isa_state.value, self.size)

    @classmethod
    def from_record(cls, record: Mapping[str, Any]) -> "MprojSourceInstruction":
        try:
            return cls(
                guest_pc=int(str(record["guest_pc"]), 0),
                isa_state=MprojIsaState(str(record["isa_state"])),
                size=int(record["size"]),
            )
        except (KeyError, TypeError, ValueError) as error:
            raise MprojCacheError("MPROJ_UNIT_SOURCE_PC: invalid record") from error


@dataclass(frozen=True, slots=True)
class MprojCutpoint:
    side: MprojCutpointSide
    kind: MprojCutpointKind
    key: MprojDispatchKey
    live_state: tuple[str, ...]
    edge_id: str | None
    path_predicate_id: str | None
    boundary_contract_id: str | None
    entry_anchor_id: str | None
    cache_code_offset: int | None
    cutpoint_id: str

    @classmethod
    def create(
        cls,
        *,
        side: MprojCutpointSide,
        kind: MprojCutpointKind,
        key: MprojDispatchKey,
        live_state: Iterable[str],
        edge_id: str | None = None,
        path_predicate_id: str | None = None,
        boundary_contract_id: str | None = None,
        entry_anchor_id: str | None = None,
        cache_code_offset: int | None = None,
    ) -> "MprojCutpoint":
        values = tuple(sorted(set(str(value) for value in live_state)))
        if not values or any(not value for value in values):
            raise MprojCacheError("MPROJ_UNIT_CUTPOINT: complete live state is required")
        for name, value in (
            ("edge", edge_id),
            ("path predicate", path_predicate_id),
            ("boundary contract", boundary_contract_id),
            ("entry anchor", entry_anchor_id),
        ):
            if value is not None:
                _sha256(name, value)
        if side is MprojCutpointSide.CACHE:
            if cache_code_offset is None or cache_code_offset < 0 or cache_code_offset % 4:
                raise MprojCacheError(
                    "MPROJ_UNIT_CUTPOINT: cache code offset is required"
                )
        elif cache_code_offset is not None:
            raise MprojCacheError(
                "MPROJ_UNIT_CUTPOINT: source cutpoint cannot name cache code"
            )
        body = _cutpoint_body(
            side=side,
            kind=kind,
            key=key,
            live_state=values,
            edge_id=edge_id,
            path_predicate_id=path_predicate_id,
            boundary_contract_id=boundary_contract_id,
            entry_anchor_id=entry_anchor_id,
            cache_code_offset=cache_code_offset,
        )
        return cls(
            side=side,
            kind=kind,
            key=key,
            live_state=values,
            edge_id=edge_id,
            path_predicate_id=path_predicate_id,
            boundary_contract_id=boundary_contract_id,
            entry_anchor_id=entry_anchor_id,
            cache_code_offset=cache_code_offset,
            cutpoint_id=stable_digest(body),
        )

    def validate_identity(self) -> None:
        rebuilt = self.create(
            side=self.side,
            kind=self.kind,
            key=self.key,
            live_state=self.live_state,
            edge_id=self.edge_id,
            path_predicate_id=self.path_predicate_id,
            boundary_contract_id=self.boundary_contract_id,
            entry_anchor_id=self.entry_anchor_id,
            cache_code_offset=self.cache_code_offset,
        )
        if rebuilt.cutpoint_id != self.cutpoint_id:
            raise MprojCacheError("MPROJ_UNIT_CUTPOINT_IDENTITY: cutpoint is stale")

    @classmethod
    def from_record(cls, record: Mapping[str, Any]) -> "MprojCutpoint":
        try:
            value = cls.create(
                side=MprojCutpointSide(str(record["side"])),
                kind=MprojCutpointKind(str(record["kind"])),
                key=_key_from_record(record["key"]),
                live_state=record["live_state"],
                edge_id=record.get("edge_id"),
                path_predicate_id=record.get("path_predicate_id"),
                boundary_contract_id=record.get("boundary_contract_id"),
                entry_anchor_id=record.get("entry_anchor_id"),
                cache_code_offset=(
                    int(record["cache_code_offset"])
                    if record.get("cache_code_offset") is not None
                    else None
                ),
            )
        except (KeyError, TypeError, ValueError) as error:
            raise MprojCacheError("MPROJ_UNIT_CUTPOINT: invalid record") from error
        if value.cutpoint_id != record.get("cutpoint_id"):
            raise MprojCacheError("MPROJ_UNIT_CUTPOINT_IDENTITY: cutpoint is stale")
        return value

    def as_record(self) -> dict[str, Any]:
        return {
            **_cutpoint_body(
                side=self.side,
                kind=self.kind,
                key=self.key,
                live_state=self.live_state,
                edge_id=self.edge_id,
                path_predicate_id=self.path_predicate_id,
                boundary_contract_id=self.boundary_contract_id,
                entry_anchor_id=self.entry_anchor_id,
                cache_code_offset=self.cache_code_offset,
            ),
            "cutpoint_id": self.cutpoint_id,
        }


@dataclass(frozen=True, slots=True)
class MprojPairedExit:
    exit_kind: MprojCutpointKind
    cache_cutpoint: MprojCutpoint
    source_cutpoints: tuple[MprojCutpoint, ...]
    successor_unit_ids: tuple[str, ...]
    paired_exit_id: str

    @classmethod
    def create(
        cls,
        *,
        exit_kind: MprojCutpointKind,
        cache_cutpoint: MprojCutpoint,
        source_cutpoints: Iterable[MprojCutpoint],
        successor_unit_ids: Iterable[str] = (),
    ) -> "MprojPairedExit":
        cache_cutpoint.validate_identity()
        sources = tuple(source_cutpoints)
        if cache_cutpoint.side is not MprojCutpointSide.CACHE:
            raise MprojCacheError("MPROJ_UNIT_EXIT: cache cutpoint has wrong side")
        if not sources or any(
            item.side is not MprojCutpointSide.SOURCE for item in sources
        ):
            raise MprojCacheError("MPROJ_UNIT_EXIT: source cutpoints are required")
        for item in sources:
            item.validate_identity()
        if any(item.key != cache_cutpoint.key for item in sources):
            raise MprojCacheError(
                "MPROJ_UNIT_EXIT: paired cutpoints disagree on architectural key"
            )
        if len({item.cutpoint_id for item in sources}) != len(sources):
            raise MprojCacheError("MPROJ_UNIT_EXIT: duplicate source cutpoint")
        successors = tuple(sorted(set(str(value) for value in successor_unit_ids)))
        for value in successors:
            _sha256("successor unit", value)
        body = _paired_exit_body(
            exit_kind=exit_kind,
            cache_cutpoint=cache_cutpoint,
            source_cutpoints=sources,
            successor_unit_ids=successors,
        )
        return cls(
            exit_kind=exit_kind,
            cache_cutpoint=cache_cutpoint,
            source_cutpoints=sources,
            successor_unit_ids=successors,
            paired_exit_id=stable_digest(body),
        )

    def validate_identity(self) -> None:
        rebuilt = self.create(
            exit_kind=self.exit_kind,
            cache_cutpoint=self.cache_cutpoint,
            source_cutpoints=self.source_cutpoints,
            successor_unit_ids=self.successor_unit_ids,
        )
        if rebuilt.paired_exit_id != self.paired_exit_id:
            raise MprojCacheError("MPROJ_UNIT_EXIT_IDENTITY: paired exit is stale")

    @classmethod
    def from_record(cls, record: Mapping[str, Any]) -> "MprojPairedExit":
        try:
            value = cls.create(
                exit_kind=MprojCutpointKind(str(record["exit_kind"])),
                cache_cutpoint=MprojCutpoint.from_record(record["cache_cutpoint"]),
                source_cutpoints=(
                    MprojCutpoint.from_record(item)
                    for item in record["source_cutpoints"]
                ),
                successor_unit_ids=record.get("successor_unit_ids", ()),
            )
        except (KeyError, TypeError, ValueError) as error:
            raise MprojCacheError("MPROJ_UNIT_EXIT: invalid record") from error
        if value.paired_exit_id != record.get("paired_exit_id"):
            raise MprojCacheError("MPROJ_UNIT_EXIT_IDENTITY: paired exit is stale")
        return value

    def as_record(self) -> dict[str, Any]:
        return {
            **_paired_exit_body(
                exit_kind=self.exit_kind,
                cache_cutpoint=self.cache_cutpoint,
                source_cutpoints=self.source_cutpoints,
                successor_unit_ids=self.successor_unit_ids,
            ),
            "paired_exit_id": self.paired_exit_id,
        }


@dataclass(frozen=True, slots=True)
class MprojVerificationUnit:
    cache_sha256: str
    source_sha256: str
    runtime_sha256: str
    binding_profile_id: str
    owner_record_id: str
    owner_fragment_index: int
    cache_start: int
    cache_end: int
    source_instructions: tuple[MprojSourceInstruction, ...]
    entry_cutpoints: tuple[MprojCutpoint, ...]
    paired_exits: tuple[MprojPairedExit, ...]
    live_in: tuple[str, ...]
    normalized_effects: tuple[dict[str, Any], ...]
    memory_accesses: tuple[dict[str, Any], ...]
    required_path_outcome_ids: tuple[str, ...]
    required_fault_ids: tuple[str, ...]
    required_state_obligations: tuple[dict[str, Any], ...]
    entry_dependency_unit_ids: tuple[str, ...]
    dominance_proof: dict[str, Any]
    pairing_proof: dict[str, Any]
    opaque_dependencies: tuple[str, ...]
    unit_id: str

    @classmethod
    def create(
        cls,
        *,
        cache_sha256: str,
        source_sha256: str,
        runtime_sha256: str,
        binding_profile_id: str,
        owner_record_id: str,
        owner_fragment_index: int,
        cache_start: int,
        cache_end: int,
        source_instructions: Iterable[MprojSourceInstruction],
        entry_cutpoints: Iterable[MprojCutpoint],
        paired_exits: Iterable[MprojPairedExit],
        live_in: Iterable[str],
        normalized_effects: Iterable[Mapping[str, Any]] = (),
        memory_accesses: Iterable[Mapping[str, Any]] = (),
        required_path_outcome_ids: Iterable[str] = (),
        required_fault_ids: Iterable[str] = (),
        required_state_obligations: Iterable[Mapping[str, Any]] = (),
        entry_dependency_unit_ids: Iterable[str] = (),
        dominance_proof: Mapping[str, Any],
        pairing_proof: Mapping[str, Any],
        opaque_dependencies: Iterable[str] = (),
    ) -> "MprojVerificationUnit":
        for name, value in (
            ("cache", cache_sha256),
            ("source", source_sha256),
            ("runtime", runtime_sha256),
            ("binding profile", binding_profile_id),
            ("owner record", owner_record_id),
        ):
            _sha256(name, value)
        if owner_fragment_index < 0:
            raise MprojCacheError("MPROJ_UNIT_OWNER: fragment index is invalid")
        if cache_start < 0 or cache_end <= cache_start or cache_start % 4 or cache_end % 4:
            raise MprojCacheError("MPROJ_UNIT_CACHE_RANGE: exact aligned range required")
        source_values = tuple(sorted(source_instructions, key=lambda item: item.identity))
        if not source_values or len({item.identity for item in source_values}) != len(source_values):
            raise MprojCacheError("MPROJ_UNIT_SOURCE_SET: exact unique PCs are required")
        entries = tuple(entry_cutpoints)
        exits = tuple(paired_exits)
        if not entries or not exits:
            raise MprojCacheError("MPROJ_UNIT_BOUNDARY: entries and exits are required")
        for item in entries:
            item.validate_identity()
        for item in exits:
            item.validate_identity()
        if not {item.side for item in entries} == {
            MprojCutpointSide.SOURCE,
            MprojCutpointSide.CACHE,
        }:
            raise MprojCacheError("MPROJ_UNIT_ENTRY: paired source/cache entries required")
        anchor_ids = {item.entry_anchor_id for item in entries}
        if len(anchor_ids) != 1:
            raise MprojCacheError(
                "MPROJ_UNIT_ENTRY: paired entries disagree on materialization anchor"
            )
        live_values = tuple(sorted(set(str(value) for value in live_in)))
        if not live_values or any(tuple(item.live_state) != live_values for item in entries):
            raise MprojCacheError("MPROJ_UNIT_LIVE_IN: entry live state is incomplete")
        paths = _digest_set("path outcome", required_path_outcome_ids)
        faults = _digest_set("fault", required_fault_ids)
        state_obligations = _state_obligations(required_state_obligations)
        dependencies = _digest_set("entry dependency", entry_dependency_unit_ids)
        dominance = copy.deepcopy(dict(dominance_proof))
        pairing = copy.deepcopy(dict(pairing_proof))
        _validate_dominance_proof(dominance)
        _validate_pairing_proof(pairing)
        _validate_internal_predicate_join_boundary(
            pairing=pairing,
            entries=entries,
            exits=exits,
            cache_start=cache_start,
            cache_end=cache_end,
            source_instructions=source_values,
        )
        opaque = tuple(sorted(set(str(value) for value in opaque_dependencies)))
        effects = tuple(copy.deepcopy(dict(item)) for item in normalized_effects)
        accesses = tuple(copy.deepcopy(dict(item)) for item in memory_accesses)
        body = _unit_body(
            cache_sha256=cache_sha256,
            source_sha256=source_sha256,
            runtime_sha256=runtime_sha256,
            binding_profile_id=binding_profile_id,
            owner_record_id=owner_record_id,
            owner_fragment_index=owner_fragment_index,
            cache_start=cache_start,
            cache_end=cache_end,
            source_instructions=source_values,
            entry_cutpoints=entries,
            paired_exits=exits,
            live_in=live_values,
            normalized_effects=effects,
            memory_accesses=accesses,
            required_path_outcome_ids=paths,
            required_fault_ids=faults,
            required_state_obligations=state_obligations,
            entry_dependency_unit_ids=dependencies,
            dominance_proof=dominance,
            pairing_proof=pairing,
            opaque_dependencies=opaque,
        )
        return cls(
            cache_sha256=cache_sha256,
            source_sha256=source_sha256,
            runtime_sha256=runtime_sha256,
            binding_profile_id=binding_profile_id,
            owner_record_id=owner_record_id,
            owner_fragment_index=owner_fragment_index,
            cache_start=cache_start,
            cache_end=cache_end,
            source_instructions=source_values,
            entry_cutpoints=entries,
            paired_exits=exits,
            live_in=live_values,
            normalized_effects=effects,
            memory_accesses=accesses,
            required_path_outcome_ids=paths,
            required_fault_ids=faults,
            required_state_obligations=state_obligations,
            entry_dependency_unit_ids=dependencies,
            dominance_proof=dominance,
            pairing_proof=pairing,
            opaque_dependencies=opaque,
            unit_id=stable_digest(body),
        )

    @property
    def required_obligation_ids(self) -> tuple[str, ...]:
        return tuple(sorted({
            *(item.paired_exit_id for item in self.paired_exits),
            *self.required_path_outcome_ids,
            *self.required_fault_ids,
            *(item["obligation_id"] for item in self.required_state_obligations),
        }))

    def validate_identity(self) -> None:
        rebuilt = self.create(
            cache_sha256=self.cache_sha256,
            source_sha256=self.source_sha256,
            runtime_sha256=self.runtime_sha256,
            binding_profile_id=self.binding_profile_id,
            owner_record_id=self.owner_record_id,
            owner_fragment_index=self.owner_fragment_index,
            cache_start=self.cache_start,
            cache_end=self.cache_end,
            source_instructions=self.source_instructions,
            entry_cutpoints=self.entry_cutpoints,
            paired_exits=self.paired_exits,
            live_in=self.live_in,
            normalized_effects=self.normalized_effects,
            memory_accesses=self.memory_accesses,
            required_path_outcome_ids=self.required_path_outcome_ids,
            required_fault_ids=self.required_fault_ids,
            required_state_obligations=self.required_state_obligations,
            entry_dependency_unit_ids=self.entry_dependency_unit_ids,
            dominance_proof=self.dominance_proof,
            pairing_proof=self.pairing_proof,
            opaque_dependencies=self.opaque_dependencies,
        )
        if rebuilt.unit_id != self.unit_id:
            raise MprojCacheError("MPROJ_UNIT_IDENTITY: verification unit is stale")

    @classmethod
    def from_record(cls, record: Mapping[str, Any]) -> "MprojVerificationUnit":
        try:
            cache_range = record["cache_range"]
            value = cls.create(
                cache_sha256=str(record["cache_sha256"]),
                source_sha256=str(record["source_sha256"]),
                runtime_sha256=str(record["runtime_sha256"]),
                binding_profile_id=str(record["binding_profile_id"]),
                owner_record_id=str(record["owner_record_id"]),
                owner_fragment_index=int(record["owner_fragment_index"]),
                cache_start=int(cache_range["start"]),
                cache_end=int(cache_range["end"]),
                source_instructions=(
                    MprojSourceInstruction.from_record(item)
                    for item in record["source_instructions"]
                ),
                entry_cutpoints=(
                    MprojCutpoint.from_record(item)
                    for item in record["entry_cutpoints"]
                ),
                paired_exits=(
                    MprojPairedExit.from_record(item)
                    for item in record["paired_exits"]
                ),
                live_in=record["live_in"],
                normalized_effects=record.get("normalized_effects", ()),
                memory_accesses=record.get("memory_accesses", ()),
                required_path_outcome_ids=record.get(
                    "required_path_outcome_ids", ()
                ),
                required_fault_ids=record.get("required_fault_ids", ()),
                required_state_obligations=record.get(
                    "required_state_obligations", ()
                ),
                entry_dependency_unit_ids=record.get(
                    "entry_dependency_unit_ids", ()
                ),
                dominance_proof=record["dominance_proof"],
                pairing_proof=record["pairing_proof"],
                opaque_dependencies=record.get("opaque_dependencies", ()),
            )
        except (KeyError, TypeError, ValueError) as error:
            raise MprojCacheError("MPROJ_UNIT_RECORD: invalid record") from error
        if value.unit_id != record.get("unit_id"):
            raise MprojCacheError("MPROJ_UNIT_IDENTITY: verification unit is stale")
        return value

    def as_record(self) -> dict[str, Any]:
        return {
            **_unit_body(
                cache_sha256=self.cache_sha256,
                source_sha256=self.source_sha256,
                runtime_sha256=self.runtime_sha256,
                binding_profile_id=self.binding_profile_id,
                owner_record_id=self.owner_record_id,
                owner_fragment_index=self.owner_fragment_index,
                cache_start=self.cache_start,
                cache_end=self.cache_end,
                source_instructions=self.source_instructions,
                entry_cutpoints=self.entry_cutpoints,
                paired_exits=self.paired_exits,
                live_in=self.live_in,
                normalized_effects=self.normalized_effects,
                memory_accesses=self.memory_accesses,
                required_path_outcome_ids=self.required_path_outcome_ids,
                required_fault_ids=self.required_fault_ids,
                required_state_obligations=self.required_state_obligations,
                entry_dependency_unit_ids=self.entry_dependency_unit_ids,
                dominance_proof=self.dominance_proof,
                pairing_proof=self.pairing_proof,
                opaque_dependencies=self.opaque_dependencies,
            ),
            "unit_id": self.unit_id,
        }


@dataclass(frozen=True, slots=True)
class MprojVerificationUnitEvidence:
    campaign_id: str
    backend_id: str
    differential_contract_id: str
    exit_automaton_id: str
    unit_id: str
    passing_witness_ids: tuple[str, ...]
    satisfied_obligation_ids: tuple[str, ...]
    negative_mutation_ids: dict[str, str]
    claimed_promoted: bool
    evidence_id: str

    @classmethod
    def create(
        cls,
        *,
        campaign_id: str,
        backend_id: str,
        differential_contract_id: str,
        exit_automaton_id: str,
        unit_id: str,
        passing_witness_ids: Iterable[str],
        satisfied_obligation_ids: Iterable[str],
        negative_mutation_ids: Mapping[str, str],
        claimed_promoted: bool,
    ) -> "MprojVerificationUnitEvidence":
        _sha256("campaign", campaign_id)
        _sha256("backend", backend_id)
        _sha256("differential contract", differential_contract_id)
        _sha256("exit automaton", exit_automaton_id)
        _sha256("unit", unit_id)
        witnesses = _digest_set("witness", passing_witness_ids)
        obligations = _digest_set("obligation", satisfied_obligation_ids)
        mutations = dict(sorted((str(key), str(value)) for key, value in negative_mutation_ids.items()))
        for value in mutations.values():
            _sha256("negative mutation", value)
        body = _unit_evidence_body(
            campaign_id=campaign_id,
            backend_id=backend_id,
            differential_contract_id=differential_contract_id,
            exit_automaton_id=exit_automaton_id,
            unit_id=unit_id,
            passing_witness_ids=witnesses,
            satisfied_obligation_ids=obligations,
            negative_mutation_ids=mutations,
            claimed_promoted=claimed_promoted,
        )
        return cls(
            campaign_id=campaign_id,
            backend_id=backend_id,
            differential_contract_id=differential_contract_id,
            exit_automaton_id=exit_automaton_id,
            unit_id=unit_id,
            passing_witness_ids=witnesses,
            satisfied_obligation_ids=obligations,
            negative_mutation_ids=mutations,
            claimed_promoted=claimed_promoted,
            evidence_id=stable_digest(body),
        )

    def validate_identity(self) -> None:
        rebuilt = self.create(
            campaign_id=self.campaign_id,
            backend_id=self.backend_id,
            differential_contract_id=self.differential_contract_id,
            exit_automaton_id=self.exit_automaton_id,
            unit_id=self.unit_id,
            passing_witness_ids=self.passing_witness_ids,
            satisfied_obligation_ids=self.satisfied_obligation_ids,
            negative_mutation_ids=self.negative_mutation_ids,
            claimed_promoted=self.claimed_promoted,
        )
        if rebuilt.evidence_id != self.evidence_id:
            raise MprojCacheError("MPROJ_UNIT_EVIDENCE_IDENTITY: evidence is stale")

    @classmethod
    def from_record(
        cls, record: Mapping[str, Any]
    ) -> "MprojVerificationUnitEvidence":
        try:
            value = cls.create(
                campaign_id=str(record["campaign_id"]),
                backend_id=str(record["backend_id"]),
                differential_contract_id=str(record["differential_contract_id"]),
                exit_automaton_id=str(record["exit_automaton_id"]),
                unit_id=str(record["unit_id"]),
                passing_witness_ids=record["passing_witness_ids"],
                satisfied_obligation_ids=record["satisfied_obligation_ids"],
                negative_mutation_ids=record["negative_mutation_ids"],
                claimed_promoted=bool(record["claimed_promoted"]),
            )
        except (KeyError, TypeError, ValueError) as error:
            raise MprojCacheError("MPROJ_UNIT_EVIDENCE: invalid record") from error
        if value.evidence_id != record.get("evidence_id"):
            raise MprojCacheError("MPROJ_UNIT_EVIDENCE_IDENTITY: evidence is stale")
        return value

    def as_record(self) -> dict[str, Any]:
        return {
            **_unit_evidence_body(
                campaign_id=self.campaign_id,
                backend_id=self.backend_id,
                differential_contract_id=self.differential_contract_id,
                exit_automaton_id=self.exit_automaton_id,
                unit_id=self.unit_id,
                passing_witness_ids=self.passing_witness_ids,
                satisfied_obligation_ids=self.satisfied_obligation_ids,
                negative_mutation_ids=self.negative_mutation_ids,
                claimed_promoted=self.claimed_promoted,
            ),
            "evidence_id": self.evidence_id,
        }


def validate_mproj_verification_unit_evidence(
    *,
    units: Iterable[MprojVerificationUnit],
    evidence: Iterable[MprojVerificationUnitEvidence],
) -> dict[str, MprojVerificationUnit]:
    """Return promoted units after checking obligations and dependencies."""

    return _validate_mproj_verification_unit_evidence(
        units=units,
        evidence=evidence,
        require_single_campaign_contract=True,
    )


def validate_mproj_accepted_verification_unit_evidence(
    *,
    units: Iterable[MprojVerificationUnit],
    evidence: Iterable[MprojVerificationUnitEvidence],
    progress_callback: Callable[[str, int, int], None] | None = None,
    validation_workers: int = 1,
) -> dict[str, MprojVerificationUnit]:
    """Validate a cumulative ledger containing independently accepted campaigns."""

    return _validate_mproj_verification_unit_evidence(
        units=units,
        evidence=evidence,
        require_single_campaign_contract=False,
        progress_callback=progress_callback,
        validation_workers=validation_workers,
    )


def _validate_unit_identity_item(item: MprojVerificationUnit) -> None:
    item.validate_identity()


def _validate_evidence_identity_item(
    pair: tuple[MprojVerificationUnitEvidence, MprojVerificationUnit],
) -> None:
    item, unit = pair
    item.validate_identity()
    from .mproj_exit_automaton import MprojPairedExitAutomaton

    if item.exit_automaton_id != MprojPairedExitAutomaton(unit).automaton_id:
        raise MprojCacheError(
            "MPROJ_UNIT_EVIDENCE: exit automaton identity is stale"
        )


def _parallel_unit_identity_checks(
    unit_values: tuple[MprojVerificationUnit, ...], *, workers: int,
    progress_callback: Callable[[str, int, int], None] | None,
) -> None:
    # A clean spawned process does not inherit the potentially multi-gigabyte
    # accepted ledger. Passing bounded tasks costs some IPC, but avoids fork
    # copy-on-write amplification when identity rebuilding touches nested data.
    with get_context("spawn").Pool(processes=workers) as pool:
        for completed, _ in enumerate(
            pool.imap_unordered(
                _validate_unit_identity_item, unit_values, chunksize=16
            ),
            1,
        ):
            if progress_callback is not None:
                progress_callback("validate-unit-identities", completed, len(unit_values))


def _parallel_evidence_identity_checks(
    evidence_values: tuple[MprojVerificationUnitEvidence, ...], *,
    by_id: dict[str, MprojVerificationUnit], workers: int,
    progress_callback: Callable[[str, int, int], None] | None,
) -> None:
    pairs = ((item, by_id[item.unit_id]) for item in evidence_values)
    with get_context("spawn").Pool(processes=workers) as pool:
        for completed, _ in enumerate(
            pool.imap_unordered(
                _validate_evidence_identity_item, pairs, chunksize=16
            ),
            1,
        ):
            if progress_callback is not None:
                progress_callback("validate-evidence", completed, len(evidence_values))


def _validate_mproj_verification_unit_evidence(
    *,
    units: Iterable[MprojVerificationUnit],
    evidence: Iterable[MprojVerificationUnitEvidence],
    require_single_campaign_contract: bool,
    progress_callback: Callable[[str, int, int], None] | None = None,
    validation_workers: int = 1,
) -> dict[str, MprojVerificationUnit]:
    """Validate exact evidence under either a campaign or accepted-ledger scope."""

    unit_values = tuple(units)
    by_id = {item.unit_id: item for item in unit_values}
    if len(by_id) != len(unit_values):
        raise MprojCacheError("MPROJ_UNIT_SET: duplicate unit identity")
    if validation_workers < 1:
        raise ValueError("validation_workers must be positive")
    if progress_callback is not None:
        progress_callback("validate-unit-identities", 0, len(unit_values))
    if validation_workers == 1:
        for completed, unit in enumerate(unit_values, 1):
            unit.validate_identity()
            if progress_callback is not None:
                progress_callback("validate-unit-identities", completed, len(unit_values))
    else:
        _parallel_unit_identity_checks(
            unit_values, workers=validation_workers,
            progress_callback=progress_callback,
        )
    if unit_values:
        require_mproj_source_boundary(
            unit_values, source_sha256=unit_values[0].source_sha256
        )
    evidence_values = tuple(evidence)
    evidence_by_unit = {item.unit_id: item for item in evidence_values}
    if len(evidence_by_unit) != len(evidence_values):
        raise MprojCacheError("MPROJ_UNIT_EVIDENCE: duplicate unit evidence")
    if not set(evidence_by_unit) <= set(by_id):
        raise MprojCacheError("MPROJ_UNIT_EVIDENCE: evidence names an unknown unit")
    if progress_callback is not None:
        progress_callback("validate-evidence", 0, len(evidence_values))
    if validation_workers == 1:
        for completed, item in enumerate(evidence_values, 1):
            item.validate_identity()
            from .mproj_exit_automaton import MprojPairedExitAutomaton

            if item.exit_automaton_id != MprojPairedExitAutomaton(
                by_id[item.unit_id]
            ).automaton_id:
                raise MprojCacheError(
                    "MPROJ_UNIT_EVIDENCE: exit automaton identity is stale"
                )
            if progress_callback is not None:
                progress_callback("validate-evidence", completed, len(evidence_values))
    else:
        _parallel_evidence_identity_checks(
            evidence_values,
            by_id=by_id,
            workers=validation_workers,
            progress_callback=progress_callback,
        )
    if require_single_campaign_contract and len({
        (item.campaign_id, item.backend_id, item.differential_contract_id)
        for item in evidence_values
    }) > 1:
        raise MprojCacheError("MPROJ_UNIT_EVIDENCE: mixed evidence identities")

    promoted: dict[str, MprojVerificationUnit] = {}
    if progress_callback is not None:
        progress_callback("index-dependencies", 0, len(unit_values))
    inferred_predecessors: dict[str, set[str]] = {unit_id: set() for unit_id in by_id}
    for completed, predecessor in enumerate(unit_values, 1):
        for paired in predecessor.paired_exits:
            for successor_id in paired.successor_unit_ids:
                inferred_predecessors[successor_id].add(predecessor.unit_id)
        if progress_callback is not None:
            progress_callback("index-dependencies", completed, len(unit_values))
    dependencies = {
        unit_id: set(by_id[unit_id].entry_dependency_unit_ids)
        | inferred_predecessors[unit_id]
        for unit_id in evidence_by_unit
    }
    dependents: dict[str, list[str]] = {unit_id: [] for unit_id in evidence_by_unit}
    indegree = dict.fromkeys(evidence_by_unit, 0)
    for unit_id, required in dependencies.items():
        for dependency in required:
            if dependency in evidence_by_unit:
                dependents[dependency].append(unit_id)
                indegree[unit_id] += 1
    # Preserve the old sorted-pass evaluation order (including the first
    # failure), without rescanning blocked units or copying promoted IDs.
    # A newly ready lower ID would have been visited on the next sorted pass.
    ready = [(0, unit_id) for unit_id, count in indegree.items() if count == 0]
    heapq.heapify(ready)
    required_mutations = {
        "cutpoint", "source_pc_set", "live_in", "dominance", "comparator"
    }
    visited = 0
    if progress_callback is not None:
        progress_callback("validate-promotion", 0, len(evidence_values))
    while ready:
        pass_number, unit_id = heapq.heappop(ready)
        unit = by_id[unit_id]
        item = evidence_by_unit[unit_id]
        valid = item.claimed_promoted and promotion_proof_is_complete(
            passing_witnesses=item.passing_witness_ids,
            satisfied_obligations=item.satisfied_obligation_ids,
            required_obligations=unit.required_obligation_ids,
            detected_mutation_classes=item.negative_mutation_ids,
            required_mutation_classes=required_mutations,
            opaque_dependencies=unit.opaque_dependencies,
            dependencies=dependencies[unit_id],
            promoted_dependencies=promoted,
        )
        if item.claimed_promoted and not valid:
            raise MprojCacheError(
                "MPROJ_UNIT_PROMOTION: claimed E3 unit has incomplete proof"
            )
        if valid:
            promoted[unit_id] = unit
        visited += 1
        if progress_callback is not None:
            progress_callback("validate-promotion", visited, len(evidence_values))
        for dependent in dependents[unit_id]:
            indegree[dependent] -= 1
            if indegree[dependent] == 0:
                heapq.heappush(
                    ready, (pass_number + int(dependent < unit_id), dependent)
                )
    if visited != len(evidence_by_unit):
        raise MprojCacheError("MPROJ_UNIT_DEPENDENCY: unit dependency cycle")
    return promoted


def measure_mproj_verification_unit_exact_pc_gate(
    *,
    units: Iterable[MprojVerificationUnit],
    evidence: Iterable[MprojVerificationUnitEvidence],
) -> dict[str, int | float]:
    """Measure promotion from validated claimed evidence, never record presence."""

    unit_values = tuple(units)
    evidence_values = tuple(evidence)
    promoted = validate_mproj_verification_unit_evidence(
        units=unit_values,
        evidence=evidence_values,
    )
    promoted_exact_pcs, exact_pcs = measure_exact_source_gate(
        predeclared_source_sets=(
            (instruction.identity for instruction in unit.source_instructions)
            for unit in unit_values
        ),
        promoted_source_sets=(
            (instruction.identity for instruction in unit.source_instructions)
            for unit in promoted.values()
        ),
    )
    percent = promoted_exact_pcs * 100 / exact_pcs if exact_pcs else 100.0
    return {
        "units": len(unit_values),
        "promoted_units": len(promoted),
        "exact_pcs": exact_pcs,
        "promoted_exact_pcs": promoted_exact_pcs,
        "forward_percent": round(percent, 6),
    }


def mproj_verification_unit_manifest(
    units: Iterable[MprojVerificationUnit],
) -> dict[str, Any]:
    values = tuple(units)
    for item in values:
        item.validate_identity()
    unit_ids = {item.unit_id for item in values}
    for item in values:
        unknown = set(item.entry_dependency_unit_ids) - unit_ids
        unknown.update(
            successor
            for paired in item.paired_exits
            for successor in paired.successor_unit_ids
            if successor not in unit_ids
        )
        if unknown:
            raise MprojCacheError("MPROJ_UNIT_SET: dependency names an unknown unit")
    ordered = sorted(
        values,
        key=lambda item: (
            item.owner_fragment_index,
            item.cache_start,
            item.cache_end,
            item.unit_id,
        ),
    )
    for left, right in zip(ordered, ordered[1:]):
        if (
            left.owner_fragment_index == right.owner_fragment_index
            and left.cache_end > right.cache_start
        ):
            raise MprojCacheError("MPROJ_UNIT_SET: cache unit ranges overlap")
    body = {
        "schema_version": MPROJ_VERIFICATION_IR_SCHEMA_VERSION,
        "ir_version": MPROJ_VERIFICATION_IR_VERSION,
        "units": len(values),
        "unit_ids_digest": stable_digest([item.unit_id for item in ordered]),
        "source_instruction_occurrences": sum(len(item.source_instructions) for item in values),
        "unique_source_instructions": len({
            instruction.identity
            for item in values
            for instruction in item.source_instructions
        }),
        "policy": {
            "address_proximity_pairing_allowed": False,
            "opaque_dependencies_promotable": False,
            "entry_dependency_closure_required": True,
            "overlap_counted_as_exact_union": True,
        },
    }
    return {**body, "manifest_id": stable_digest(body)}


def _cutpoint_body(**values: Any) -> dict[str, Any]:
    return {
        "schema_version": MPROJ_VERIFICATION_IR_SCHEMA_VERSION,
        "ir_version": MPROJ_VERIFICATION_IR_VERSION,
        "side": values["side"].value,
        "kind": values["kind"].value,
        "key": values["key"].as_record(),
        "live_state": list(values["live_state"]),
        "edge_id": values["edge_id"],
        "path_predicate_id": values["path_predicate_id"],
        "boundary_contract_id": values["boundary_contract_id"],
        "entry_anchor_id": values["entry_anchor_id"],
        "cache_code_offset": values["cache_code_offset"],
    }


def _paired_exit_body(**values: Any) -> dict[str, Any]:
    return {
        "schema_version": MPROJ_VERIFICATION_IR_SCHEMA_VERSION,
        "ir_version": MPROJ_VERIFICATION_IR_VERSION,
        "exit_kind": values["exit_kind"].value,
        "cache_cutpoint": values["cache_cutpoint"].as_record(),
        "source_cutpoints": [item.as_record() for item in values["source_cutpoints"]],
        "successor_unit_ids": list(values["successor_unit_ids"]),
    }


def _unit_body(**values: Any) -> dict[str, Any]:
    return {
        "schema_version": MPROJ_VERIFICATION_IR_SCHEMA_VERSION,
        "ir_version": MPROJ_VERIFICATION_IR_VERSION,
        "cache_sha256": values["cache_sha256"],
        "source_sha256": values["source_sha256"],
        "runtime_sha256": values["runtime_sha256"],
        "binding_profile_id": values["binding_profile_id"],
        "owner_record_id": values["owner_record_id"],
        "owner_fragment_index": values["owner_fragment_index"],
        "cache_range": {"start": values["cache_start"], "end": values["cache_end"]},
        "source_instructions": [item.as_record() for item in values["source_instructions"]],
        "entry_cutpoints": [item.as_record() for item in values["entry_cutpoints"]],
        "paired_exits": [item.as_record() for item in values["paired_exits"]],
        "live_in": list(values["live_in"]),
        "normalized_effects": copy.deepcopy(list(values["normalized_effects"])),
        "memory_accesses": copy.deepcopy(list(values["memory_accesses"])),
        "required_path_outcome_ids": list(values["required_path_outcome_ids"]),
        "required_fault_ids": list(values["required_fault_ids"]),
        "required_state_obligations": copy.deepcopy(
            list(values["required_state_obligations"])
        ),
        "entry_dependency_unit_ids": list(values["entry_dependency_unit_ids"]),
        "dominance_proof": copy.deepcopy(values["dominance_proof"]),
        "pairing_proof": copy.deepcopy(values["pairing_proof"]),
        "opaque_dependencies": list(values["opaque_dependencies"]),
    }


def _unit_evidence_body(**values: Any) -> dict[str, Any]:
    return {
        "schema_version": MPROJ_VERIFICATION_IR_SCHEMA_VERSION,
        "evidence_version": MPROJ_UNIT_EVIDENCE_VERSION,
        "campaign_id": values["campaign_id"],
        "backend_id": values["backend_id"],
        "differential_contract_id": values["differential_contract_id"],
        "exit_automaton_id": values["exit_automaton_id"],
        "unit_id": values["unit_id"],
        "passing_witness_ids": list(values["passing_witness_ids"]),
        "satisfied_obligation_ids": list(values["satisfied_obligation_ids"]),
        "negative_mutation_ids": dict(values["negative_mutation_ids"]),
        "claimed_promoted": values["claimed_promoted"],
    }


def _validate_dominance_proof(value: dict[str, Any]) -> None:
    required = {
        "entry_dominates_all_source_pcs": True,
        "exits_postdominate_credited_paths": True,
        "sibling_units_disjoint_by_predicate": True,
    }
    if any(value.get(key) is not expected for key, expected in required.items()):
        raise MprojCacheError("MPROJ_UNIT_DOMINANCE: complete dominance proof required")
    _embedded_digest("dominance", value)


def _validate_pairing_proof(value: dict[str, Any]) -> None:
    if (
        value.get("method") not in {
            "guest_pc_metadata_and_normalized_effects",
            "exact_whole_fragment_identity",
            "exact_metadata_endpoints_unique_source_ownership",
            "exact_metadata_endpoints_contextual_unique_source_ownership",
            "exact_metadata_endpoints_contextual_unique_source_ownership_cfg",
            "exact_metadata_entry_declared_exit_native_guard_group",
            "exact_metadata_entry_internal_predicate_join",
            "paired_cfg_identity_effect_and_endpoint_contracts_v2",
        }
        or int(value.get("candidate_pairs", 0)) != 1
        or value.get("address_proximity_only") is not False
    ):
        raise MprojCacheError("MPROJ_UNIT_PAIRING: exact unambiguous pairing required")
    join = value.get("internal_predicate_join_boundary")
    if (
        value.get("method") == "exact_metadata_entry_internal_predicate_join"
        and join is None
    ):
        raise MprojCacheError(
            "MPROJ_UNIT_PAIRING: internal predicate join is missing"
        )
    if join is not None:
        if not isinstance(join, dict):
            raise MprojCacheError(
                "MPROJ_UNIT_PAIRING: internal predicate join is invalid"
            )
        contract_id = str(join.get("contract_id", ""))
        body = {key: item for key, item in join.items() if key != "contract_id"}
        if (
            value.get("method") != "exact_metadata_entry_internal_predicate_join"
            or join.get("method") not in {
                "inverse_guard_target_source_branch_boundary_v1",
                "inverse_guard_target_source_boundary_v2",
            }
            or join.get("boundary_scope") != "end_only"
            or contract_id != stable_digest(body)
        ):
            raise MprojCacheError(
                "MPROJ_UNIT_PAIRING: internal predicate join differs"
            )
    _embedded_digest("pairing", value)


def _validate_internal_predicate_join_boundary(
    *,
    pairing: dict[str, Any],
    entries: tuple[MprojCutpoint, ...],
    exits: tuple[MprojPairedExit, ...],
    cache_start: int,
    cache_end: int,
    source_instructions: tuple[MprojSourceInstruction, ...],
) -> None:
    """Bind an end-only predicate join to the exact paired unit boundary."""

    join = pairing.get("internal_predicate_join_boundary")
    if join is None:
        return
    try:
        contract_id = str(join["contract_id"])
        target = int(join["cache_code_offset"])
        guard = int(join["guard_instruction_offset"])
        key = _key_from_record(join["key"])
    except (KeyError, TypeError, ValueError) as error:
        raise MprojCacheError(
            "MPROJ_UNIT_PAIRING: internal predicate join is invalid"
        ) from error
    derived = pairing.get("derived_native_guard_entry") or {}
    guard_owned = (
        guard in pairing.get("owned_native_memory_guard_offsets", ())
        or int(derived.get("guard_instruction_offset", -1)) == guard
        and int(derived.get("target_code_offset", -1)) == target
        and int(derived.get("unit_exit_offset", -1)) == target
    )
    matched = tuple(
        paired
        for paired in exits
        if paired.cache_cutpoint.boundary_contract_id == contract_id
    )
    if (
        target != cache_end
        or not cache_start <= guard < target
        or not guard_owned
        or contract_id in {item.entry_anchor_id for item in entries}
        or len(matched) != 1
        or matched[0].exit_kind is not MprojCutpointKind.UNIT_SUCCESSOR
        or matched[0].cache_cutpoint.cache_code_offset != target
        or matched[0].cache_cutpoint.key != key
        or len(matched[0].source_cutpoints) != 1
        or matched[0].source_cutpoints[0].key != key
        or source_instructions[-1].guest_pc + source_instructions[-1].size
        != key.guest_pc
        or source_instructions[-1].isa_state is not key.isa_state
    ):
        raise MprojCacheError(
            "MPROJ_UNIT_PAIRING: internal predicate join boundary differs"
        )


def _embedded_digest(name: str, value: dict[str, Any]) -> None:
    digest = value.get("proof_digest")
    _sha256(f"{name} proof", str(digest))
    body = {key: item for key, item in value.items() if key != "proof_digest"}
    if digest != stable_digest(body):
        raise MprojCacheError(f"MPROJ_UNIT_{name.upper()}: proof identity is stale")


def _digest_set(name: str, values: Iterable[str]) -> tuple[str, ...]:
    result = tuple(sorted(set(str(value) for value in values)))
    for value in result:
        _sha256(name, value)
    return result


def _state_obligations(
    values: Iterable[Mapping[str, Any]],
) -> tuple[dict[str, Any], ...]:
    result: list[dict[str, Any]] = []
    for raw in values:
        value = copy.deepcopy(dict(raw))
        obligation_id = str(value.pop("obligation_id", ""))
        if (
            not str(value.get("basis_version", ""))
            or not str(value.get("recipe_family", ""))
        ):
            raise MprojCacheError(
                "MPROJ_UNIT_STATE_OBLIGATION: incomplete relevance basis"
            )
        _sha256("state relevance", str(value.get("relevance_digest", "")))
        _sha256("state obligation", obligation_id)
        if obligation_id != stable_digest(value):
            raise MprojCacheError(
                "MPROJ_UNIT_STATE_OBLIGATION: identity is stale"
            )
        result.append({**value, "obligation_id": obligation_id})
    ordered = tuple(sorted(result, key=lambda item: item["obligation_id"]))
    if len({item["obligation_id"] for item in ordered}) != len(ordered):
        raise MprojCacheError("MPROJ_UNIT_STATE_OBLIGATION: duplicate obligation")
    return ordered


def _sha256(name: str, value: str) -> None:
    if len(value) != 64:
        raise MprojCacheError(f"MPROJ_UNIT_IDENTITY: invalid {name} digest")
    try:
        int(value, 16)
    except ValueError as error:
        raise MprojCacheError(f"MPROJ_UNIT_IDENTITY: invalid {name} digest") from error


def _key_from_record(record: Mapping[str, Any]) -> MprojDispatchKey:
    return MprojDispatchKey(
        int(str(record["guest_pc"]), 0),
        MprojIsaState(str(record["isa_state"])),
        int(record["bindings_index"]),
    )

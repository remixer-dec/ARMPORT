"""Canonical CFG and directed-path model records.

The records in this module are intentionally independent of the CFG builders
and directed solver.  The facade re-exports them for compatibility while the
graph and solver leaves consume the same object definitions.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from .io import stable_digest
from .mproj_bridge import MprojCacheError


MPROJ_CFG_SCHEMA_VERSION = 1
MPROJ_CFG_VERSION = "paired-exact-cfg-v2-directed-predicates"
MPROJ_DIRECTED_RECIPE_VERSION = (
    "exact-backward-solver-v15-complete-comparison-expressions"
)
_DIRECTED_GUEST_DATA_SIZE = 0x1_0000


@dataclass(frozen=True, slots=True)
class MprojDirectedPathRecipe:
    target_outcome_id: str
    branch_guest_pc: int
    desired_outcome: str
    gpr_overrides: tuple[tuple[int, int], ...]
    vector_u32_overrides: tuple[tuple[int, int], ...]
    guest_data_u32_overrides: tuple[tuple[int, int], ...]
    guest_stack_u32_overrides: tuple[tuple[int, int], ...]
    elf_memory_u32_overrides: tuple[tuple[int, int], ...]
    nzcv_override: int | None
    fpscr_nzcv_override: int | None
    derivation: str
    recipe_id: str

    @classmethod
    def create(
        cls,
        *,
        target_outcome_id: str,
        branch_guest_pc: int,
        desired_outcome: str,
        gpr_overrides: Mapping[int, int],
        vector_u32_overrides: Mapping[int, int],
        guest_data_u32_overrides: Mapping[int, int],
        nzcv_override: int | None,
        fpscr_nzcv_override: int | None = None,
        derivation: str,
        guest_stack_u32_overrides: Mapping[int, int] | None = None,
        elf_memory_u32_overrides: Mapping[int, int] | None = None,
    ) -> "MprojDirectedPathRecipe":
        overrides = tuple(
            sorted((int(index), int(value) & 0xFFFF_FFFF) for index, value in gpr_overrides.items())
        )
        vector_overrides = tuple(
            sorted(
                (int(index), int(value) & 0xFFFF_FFFF)
                for index, value in vector_u32_overrides.items()
            )
        )
        memory_overrides = tuple(
            sorted(
                (int(offset), int(value) & 0xFFFF_FFFF)
                for offset, value in guest_data_u32_overrides.items()
            )
        )
        stack_overrides = tuple(
            sorted(
                (int(offset), int(value) & 0xFFFF_FFFF)
                for offset, value in (guest_stack_u32_overrides or {}).items()
            )
        )
        elf_overrides = tuple(
            sorted(
                (int(address), int(value) & 0xFFFF_FFFF)
                for address, value in (elf_memory_u32_overrides or {}).items()
            )
        )
        if (
            len(target_outcome_id) != 64
            or desired_outcome not in {"taken", "fallthrough"}
            or any(not 0 <= index <= 14 or index == 13 for index, _ in overrides)
            or any(not 0 <= index < 64 for index, _ in vector_overrides)
            or any(
                offset < 0
                or offset + 4 > _DIRECTED_GUEST_DATA_SIZE
                or offset % 4
                for offset, _ in memory_overrides
            )
            or any(
                offset < 0
                or offset + 4 > _DIRECTED_GUEST_DATA_SIZE
                or offset % 4
                for offset, _ in stack_overrides
            )
            or any(
                address < 0
                or address + 4 > 0x1_0000_0000
                or address % 4
                for address, _ in elf_overrides
            )
            or nzcv_override is not None and not 0 <= nzcv_override <= 0xF
            or fpscr_nzcv_override is not None
            and not 0 <= fpscr_nzcv_override <= 0xF
        ):
            raise MprojCacheError("MPROJ_CFG_RECIPE: invalid directed path recipe")
        body = {
            "cfg_version": MPROJ_CFG_VERSION,
            "directed_recipe_version": MPROJ_DIRECTED_RECIPE_VERSION,
            "target_outcome_id": target_outcome_id,
            "branch_guest_pc": f"0x{branch_guest_pc:x}",
            "desired_outcome": desired_outcome,
            "gpr_overrides": [[index, value] for index, value in overrides],
            "vector_u32_overrides": [
                [index, value] for index, value in vector_overrides
            ],
            "guest_data_u32_overrides": [
                [offset, value] for offset, value in memory_overrides
            ],
            "guest_stack_u32_overrides": [
                [offset, value] for offset, value in stack_overrides
            ],
            "elf_memory_u32_overrides": [
                [address, value] for address, value in elf_overrides
            ],
            "nzcv_override": nzcv_override,
            "fpscr_nzcv_override": fpscr_nzcv_override,
            "derivation": derivation,
        }
        return cls(
            target_outcome_id,
            branch_guest_pc,
            desired_outcome,
            overrides,
            vector_overrides,
            memory_overrides,
            stack_overrides,
            elf_overrides,
            nzcv_override,
            fpscr_nzcv_override,
            derivation,
            stable_digest(body),
        )


@dataclass(frozen=True, slots=True)
class MprojCfgNode:
    side: str
    origin: int
    size: int
    instruction_kind: str
    node_id: str

    @classmethod
    def create(
        cls, *, side: str, origin: int, size: int, instruction_kind: str
    ) -> "MprojCfgNode":
        body = {
            "schema_version": MPROJ_CFG_SCHEMA_VERSION,
            "cfg_version": MPROJ_CFG_VERSION,
            "side": side,
            "origin": origin,
            "size": size,
            "instruction_kind": instruction_kind,
        }
        return cls(side, origin, size, instruction_kind, stable_digest(body))

    def as_record(self) -> dict[str, Any]:
        return {
            "side": self.side,
            "origin": self.origin,
            "size": self.size,
            "instruction_kind": self.instruction_kind,
            "node_id": self.node_id,
        }


@dataclass(frozen=True, slots=True)
class MprojCfgEdge:
    side: str
    origin: int
    destination: int | None
    kind: str
    condition: str | None
    outcome: str | None
    target_scope: str
    target_kind: str | None
    edge_id: str

    @classmethod
    def create(
        cls,
        *,
        side: str,
        origin: int,
        destination: int | None,
        kind: str,
        condition: str | None = None,
        outcome: str | None = None,
        target_scope: str,
        target_kind: str | None = None,
    ) -> "MprojCfgEdge":
        if target_scope not in {"local", "boundary", "unknown"}:
            raise MprojCacheError("MPROJ_CFG_EDGE: invalid target scope")
        body = {
            "schema_version": MPROJ_CFG_SCHEMA_VERSION,
            "cfg_version": MPROJ_CFG_VERSION,
            "side": side,
            "origin": origin,
            "destination": destination,
            "kind": kind,
            "condition": condition,
            "outcome": outcome,
            "target_scope": target_scope,
            "target_kind": target_kind,
        }
        return cls(
            side,
            origin,
            destination,
            kind,
            condition,
            outcome,
            target_scope,
            target_kind,
            stable_digest(body),
        )

    def as_record(self) -> dict[str, Any]:
        return {
            "side": self.side,
            "origin": self.origin,
            "destination": self.destination,
            "kind": self.kind,
            "condition": self.condition,
            "outcome": self.outcome,
            "target_scope": self.target_scope,
            "target_kind": self.target_kind,
            "edge_id": self.edge_id,
        }


@dataclass(frozen=True, slots=True)
class MprojCfgRegion:
    side: str
    entry: int
    nodes: tuple[MprojCfgNode, ...]
    edges: tuple[MprojCfgEdge, ...]
    exits: tuple[MprojCfgEdge, ...]
    boundary_values: tuple[int, ...]
    region_id: str

    @classmethod
    def create(
        cls,
        *,
        side: str,
        entry: int,
        nodes: Iterable[MprojCfgNode],
        edges: Iterable[MprojCfgEdge],
        boundary_values: Iterable[int] = (),
    ) -> "MprojCfgRegion":
        node_values = tuple(sorted(nodes, key=lambda item: item.origin))
        edge_values = tuple(
            sorted(edges, key=lambda item: (item.origin, item.kind, item.edge_id))
        )
        exits = tuple(item for item in edge_values if item.target_scope != "local")
        boundaries = tuple(sorted(set(int(value) for value in boundary_values)))
        body = {
            "schema_version": MPROJ_CFG_SCHEMA_VERSION,
            "cfg_version": MPROJ_CFG_VERSION,
            "side": side,
            "entry": entry,
            "node_ids": [item.node_id for item in node_values],
            "edge_ids": [item.edge_id for item in edge_values],
            "boundary_values": list(boundaries),
        }
        return cls(
            side,
            entry,
            node_values,
            edge_values,
            exits,
            boundaries,
            stable_digest(body),
        )


@dataclass(frozen=True, slots=True)
class MprojPairedCfgProof:
    source_region_id: str
    cache_region_id: str
    entry_key: dict[str, Any]
    binding_identity: int
    edge_pairs: tuple[tuple[str, str], ...]
    endpoint_identity_ids: tuple[str, ...]
    proof_id: str

    @classmethod
    def create(
        cls,
        *,
        source_region: MprojCfgRegion,
        cache_region: MprojCfgRegion,
        entry_key: Mapping[str, Any],
        binding_identity: int,
        edge_pairs: Iterable[tuple[str, str]],
        endpoint_identity_ids: Iterable[str] = (),
    ) -> "MprojPairedCfgProof":
        pairs = tuple(sorted((str(left), str(right)) for left, right in edge_pairs))
        endpoints = tuple(sorted(set(str(value) for value in endpoint_identity_ids)))
        body = {
            "schema_version": MPROJ_CFG_SCHEMA_VERSION,
            "cfg_version": MPROJ_CFG_VERSION,
            "source_region_id": source_region.region_id,
            "cache_region_id": cache_region.region_id,
            "entry_key": dict(entry_key),
            "binding_identity": binding_identity,
            "edge_pairs": [list(item) for item in pairs],
            "endpoint_identity_ids": list(endpoints),
        }
        return cls(
            source_region.region_id,
            cache_region.region_id,
            dict(entry_key),
            binding_identity,
            pairs,
            endpoints,
            stable_digest(body),
        )

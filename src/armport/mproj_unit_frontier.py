"""Canonical marginal-PC frontier records and exact union accounting."""

from __future__ import annotations

import heapq
from collections import defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from .io import stable_digest


MPROJ_UNIT_FRONTIER_SCHEMA_VERSION = 1
MPROJ_UNIT_FRONTIER_VERSION = "exact-uncovered-pc-unions-v2-residual"
FRONTIER_FAMILIES = (
    "residual_subfragment",
    "source_cfg",
    "cache_cfg",
    "ownership_missing",
    "ownership_ambiguous",
    "helper_return_endpoints",
    "atomic_exclusive_memory",
    "remaining_memory",
)


@dataclass(frozen=True, slots=True)
class MprojUnitFrontierRecord:
    family: str
    owner_fragment_index: int
    source_pcs: tuple[int, ...]
    source_pc_digest: str
    cache_start: int
    cache_end: int
    candidate_owner_indices: tuple[int, ...]
    target_kind: str | None
    estimated_obligations: int
    details: dict[str, Any]
    frontier_id: str

    @classmethod
    def create(
        cls,
        *,
        family: str,
        owner_fragment_index: int,
        source_pcs: Iterable[int],
        cache_start: int,
        cache_end: int,
        candidate_owner_indices: Iterable[int] = (),
        target_kind: str | None = None,
        estimated_obligations: int = 1,
        details: Mapping[str, Any] | None = None,
    ) -> "MprojUnitFrontierRecord":
        if family not in FRONTIER_FAMILIES:
            raise ValueError(f"unsupported Mproj frontier family: {family}")
        pcs = tuple(sorted(set(int(value) for value in source_pcs)))
        candidates = tuple(sorted(set(int(value) for value in candidate_owner_indices)))
        if (
            owner_fragment_index < 0
            or cache_start < 0
            or cache_end < cache_start
            or estimated_obligations <= 0
            or any(not 0 <= value < 0x1_0000_0000 for value in pcs)
        ):
            raise ValueError("invalid Mproj frontier record")
        pc_digest = stable_digest(list(pcs))
        detail_values = dict(details or {})
        body = {
            "schema_version": MPROJ_UNIT_FRONTIER_SCHEMA_VERSION,
            "frontier_version": MPROJ_UNIT_FRONTIER_VERSION,
            "family": family,
            "owner_fragment_index": owner_fragment_index,
            "source_pcs": [f"0x{value:x}" for value in pcs],
            "source_pc_digest": pc_digest,
            "cache_range": {"start": cache_start, "end": cache_end},
            "candidate_owner_indices": list(candidates),
            "target_kind": target_kind,
            "estimated_obligations": estimated_obligations,
            "details": detail_values,
        }
        return cls(
            family,
            owner_fragment_index,
            pcs,
            pc_digest,
            cache_start,
            cache_end,
            candidates,
            target_kind,
            estimated_obligations,
            detail_values,
            stable_digest(body),
        )

    @classmethod
    def from_record(cls, record: Mapping[str, Any]) -> "MprojUnitFrontierRecord":
        cache_range = record.get("cache_range") or {}
        value = cls.create(
            family=str(record["family"]),
            owner_fragment_index=int(record["owner_fragment_index"]),
            source_pcs=(int(str(item), 0) for item in record.get("source_pcs", ())),
            cache_start=int(cache_range.get("start", 0)),
            cache_end=int(cache_range.get("end", 0)),
            candidate_owner_indices=record.get("candidate_owner_indices", ()),
            target_kind=(
                str(record["target_kind"])
                if record.get("target_kind") is not None
                else None
            ),
            estimated_obligations=int(record.get("estimated_obligations", 1)),
            details=record.get("details") or {},
        )
        if record.get("frontier_id") not in {None, value.frontier_id}:
            raise ValueError("stale Mproj frontier identity")
        return value

    def as_record(self) -> dict[str, Any]:
        return {
            "schema_version": MPROJ_UNIT_FRONTIER_SCHEMA_VERSION,
            "frontier_version": MPROJ_UNIT_FRONTIER_VERSION,
            "family": self.family,
            "owner_fragment_index": self.owner_fragment_index,
            "source_pcs": [f"0x{value:x}" for value in self.source_pcs],
            "source_pc_digest": self.source_pc_digest,
            "cache_range": {"start": self.cache_start, "end": self.cache_end},
            "candidate_owner_indices": list(self.candidate_owner_indices),
            "target_kind": self.target_kind,
            "estimated_obligations": self.estimated_obligations,
            "details": self.details,
            "frontier_id": self.frontier_id,
        }


def summarize_mproj_unit_frontier(
    records: Iterable[MprojUnitFrontierRecord | Mapping[str, Any]],
    *,
    covered_source_pcs: Iterable[int] = (),
) -> dict[str, Any]:
    """Report exact uncovered unions and cross-family overlap, never sums."""

    values = tuple(
        item
        if isinstance(item, MprojUnitFrontierRecord)
        else MprojUnitFrontierRecord.from_record(item)
        for item in records
    )
    covered = set(int(value) for value in covered_source_pcs)
    by_family: defaultdict[str, set[int]] = defaultdict(set)
    records_by_family: defaultdict[str, int] = defaultdict(int)
    obligations_by_family: defaultdict[str, int] = defaultdict(int)
    for item in values:
        by_family[item.family].update(set(item.source_pcs) - covered)
        records_by_family[item.family] += 1
        obligations_by_family[item.family] += item.estimated_obligations
    union = set().union(*(by_family.values())) if by_family else set()
    families = [family for family in FRONTIER_FAMILIES if family in by_family]
    overlaps = []
    for left_index, left in enumerate(families):
        for right in families[left_index + 1:]:
            shared = by_family[left] & by_family[right]
            overlaps.append(
                {
                    "left_family": left,
                    "right_family": right,
                    "unique_uncovered_source_pcs": len(shared),
                    "source_pc_digest": stable_digest(sorted(shared)),
                }
            )
    body = {
        "schema_version": MPROJ_UNIT_FRONTIER_SCHEMA_VERSION,
        "frontier_version": MPROJ_UNIT_FRONTIER_VERSION,
        "records": len(values),
        "frontier_ids_digest": stable_digest(
            sorted(item.frontier_id for item in values)
        ),
        "covered_source_pcs": len(covered),
        "exact_uncovered_source_pc_union": len(union),
        "exact_uncovered_source_pc_union_digest": stable_digest(sorted(union)),
        "families": [
            {
                "family": family,
                "records": records_by_family[family],
                "estimated_obligations": obligations_by_family[family],
                "unique_uncovered_source_pcs": len(by_family[family]),
                "source_pc_digest": stable_digest(sorted(by_family[family])),
            }
            for family in FRONTIER_FAMILIES
        ],
        "pairwise_overlaps": overlaps,
        "policy": {
            "interval_sizes_summed": False,
            "covered_pcs_removed_before_union": True,
            "cross_family_overlap_reported": True,
        },
    }
    return {**body, "frontier_summary_id": stable_digest(body)}


def prioritize_mproj_unit_frontier(
    records: Iterable[MprojUnitFrontierRecord],
    *,
    covered_source_pcs: Iterable[int] = (),
) -> tuple[MprojUnitFrontierRecord, ...]:
    """Greedily rank exact marginal PCs without rescanning every record.

    The inverted PC index touches only records whose marginal count changes.
    Lazy heap generations discard superseded priorities, making the work
    O(total PC incidences * log(records)) instead of O(records**2).
    """

    values = tuple(records)
    claimed = set(int(value) for value in covered_source_pcs)
    marginal = [len(set(item.source_pcs) - claimed) for item in values]
    generations = [0] * len(values)
    active = [True] * len(values)
    by_pc: defaultdict[int, list[int]] = defaultdict(list)
    for index, item in enumerate(values):
        for pc in item.source_pcs:
            if pc not in claimed:
                by_pc[pc].append(index)

    def priority(index: int) -> tuple[float, int, int, str, int, int]:
        item = values[index]
        count = marginal[index]
        return (
            -count / item.estimated_obligations,
            -count,
            item.estimated_obligations,
            item.frontier_id,
            generations[index],
            index,
        )

    heap = [priority(index) for index in range(len(values))]
    heapq.heapify(heap)
    ordered: list[MprojUnitFrontierRecord] = []
    while heap:
        *_, generation, index = heapq.heappop(heap)
        if not active[index] or generation != generations[index]:
            continue
        selected = values[index]
        active[index] = False
        ordered.append(selected)
        for pc in selected.source_pcs:
            if pc in claimed:
                continue
            claimed.add(pc)
            for affected in by_pc.get(pc, ()):
                if active[affected]:
                    marginal[affected] -= 1
                    generations[affected] += 1
                    heapq.heappush(heap, priority(affected))
    return tuple(ordered)

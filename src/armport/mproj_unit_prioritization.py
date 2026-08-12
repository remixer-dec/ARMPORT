"""Bottleneck-aware ordering by exact marginal uncovered source PCs."""

from __future__ import annotations

import heapq
from collections import defaultdict
from collections.abc import Iterable, Mapping
from fractions import Fraction
from typing import Any

from .io import stable_digest
from .mproj_bridge import MprojCacheError
from .mproj_semantic_repair import plan_mproj_nzcv_repair
from .mproj_verification_ir import MprojSourceInstruction, MprojVerificationUnit


MPROJ_UNIT_PRIORITY_SCHEMA_VERSION = 1
MPROJ_UNIT_PRIORITY_VERSION = "exact-marginal-pcs-per-estimated-minute-v1"
InstructionKey = tuple[int, str, int]


def prioritize_mproj_verification_units(
    *,
    units: Iterable[MprojVerificationUnit],
    covered_source_instructions: Iterable[MprojSourceInstruction | InstructionKey] = (),
    estimated_milliseconds_per_obligation: Mapping[str, int] | None = None,
    unit_limit: int | None = None,
) -> dict[str, Any]:
    """Return a deterministic lazy-greedy marginal-PC execution schedule.

    The heap is updated only for candidates sharing newly covered PCs.  This
    avoids rescanning every unit after every choice while preserving the exact
    greedy result and stable identity tie-break.
    """

    values = tuple(sorted(units, key=lambda item: item.unit_id))
    units_by_id = {item.unit_id: item for item in values}
    initial_values = tuple(covered_source_instructions)
    if len({item.unit_id for item in values}) != len(values):
        raise MprojCacheError("MPROJ_UNIT_PRIORITY: duplicate unit")
    if unit_limit is not None and unit_limit <= 0:
        raise MprojCacheError("MPROJ_UNIT_PRIORITY: unit limit must be positive")
    for unit in values:
        unit.validate_identity()
    timings = {
        "state": 1000,
        "fault": 1500,
        "nzcv": 250,
        **{
            str(key): int(value)
            for key, value in (estimated_milliseconds_per_obligation or {}).items()
        },
    }
    if any(value <= 0 for value in timings.values()):
        raise MprojCacheError("MPROJ_UNIT_PRIORITY: timing estimate is invalid")
    covered: set[InstructionKey] = {
        item.identity if isinstance(item, MprojSourceInstruction) else tuple(item)
        for item in initial_values
    }
    remaining = {
        unit.unit_id: {item.identity for item in unit.source_instructions} - covered
        for unit in values
    }
    by_pc: dict[InstructionKey, set[str]] = defaultdict(set)
    for unit_id, pcs in remaining.items():
        for pc in pcs:
            by_pc[pc].add(unit_id)
    cost = {unit.unit_id: _estimated_cost_ms(unit, timings) for unit in values}
    generation = {unit.unit_id: 0 for unit in values}
    heap: list[tuple[Fraction, int, str, int]] = []

    def push(unit_id: str) -> None:
        marginal = len(remaining[unit_id])
        # heapq is a min heap; negative exact Fraction is the score.  The
        # secondary keys prefer more PCs then stable unit identity.
        heapq.heappush(
            heap,
            (-Fraction(marginal * 60_000, cost[unit_id]), -marginal, unit_id, generation[unit_id]),
        )

    for unit in values:
        push(unit.unit_id)
    selected: list[dict[str, Any]] = []
    selected_ids: set[str] = set()
    cumulative = 0
    desired = len(values) if unit_limit is None else min(unit_limit, len(values))
    while heap and len(selected) < desired:
        _, _, unit_id, stamp = heapq.heappop(heap)
        if unit_id in selected_ids or stamp != generation[unit_id]:
            continue
        marginal_pcs = sorted(remaining[unit_id])
        if not marginal_pcs:
            break
        selected_ids.add(unit_id)
        cumulative += len(marginal_pcs)
        unit = units_by_id[unit_id]
        repair = plan_mproj_nzcv_repair(unit)
        selected.append(
            {
                "ordinal": len(selected),
                "unit_id": unit_id,
                "owner_fragment_index": unit.owner_fragment_index,
                "marginal_unique_pcs": len(marginal_pcs),
                "marginal_source_instructions_digest": stable_digest(marginal_pcs),
                "estimated_milliseconds": cost[unit_id],
                "marginal_pcs_per_estimated_minute": {
                    "numerator": len(marginal_pcs) * 60_000,
                    "denominator": cost[unit_id],
                },
                "state_obligations": len(unit.required_state_obligations),
                "fault_obligations": len(unit.required_fault_ids),
                "repair_family": repair.family if repair is not None else "none",
                "cumulative_marginal_unique_pcs": cumulative,
            }
        )
        affected: set[str] = set()
        for pc in marginal_pcs:
            affected.update(by_pc.pop(pc, ()))
        covered.update(marginal_pcs)
        for affected_id in affected - selected_ids:
            remaining[affected_id].difference_update(marginal_pcs)
            generation[affected_id] += 1
            push(affected_id)
    body = {
        "schema_version": MPROJ_UNIT_PRIORITY_SCHEMA_VERSION,
        "priority_version": MPROJ_UNIT_PRIORITY_VERSION,
        "unit_ids_digest": stable_digest([item.unit_id for item in values]),
        "initially_covered_instructions_digest": "",
        "timing_model_ms": dict(sorted(timings.items())),
        "candidate_units": len(values),
        "selected_units": len(selected),
        "selected_unit_ids_digest": stable_digest([item["unit_id"] for item in selected]),
        "cumulative_marginal_unique_pcs": cumulative,
        "selections": selected,
    }
    # Bind the actual initial set, rather than the mutated working coverage.
    initial_keys = sorted({
        item.identity if isinstance(item, MprojSourceInstruction) else tuple(item)
        for item in initial_values
    })
    body["initially_covered_instructions_digest"] = stable_digest(initial_keys)
    return {**body, "priority_plan_id": stable_digest(body)}


def _estimated_cost_ms(unit: MprojVerificationUnit, timings: Mapping[str, int]) -> int:
    cost = len(unit.required_state_obligations) * timings["state"]
    cost += len(unit.required_fault_ids) * timings["fault"]
    repair = plan_mproj_nzcv_repair(unit)
    if repair is not None:
        cost += len(unit.required_state_obligations) * timings["nzcv"]
    return max(cost, timings["state"])

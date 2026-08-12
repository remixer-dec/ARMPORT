"""Memory-aware operational sharding for Mproj unit campaigns."""

from __future__ import annotations

import math
from collections.abc import Iterable
from typing import Any

from .io import stable_digest


MPROJ_UNIT_SHARD_PLAN_SCHEMA_VERSION = 1
MPROJ_UNIT_SHARD_PLAN_VERSION = "memory-aware-obligation-shards-v1"


def plan_mproj_unit_shards(
    units: Iterable[tuple[str, int]],
    *,
    available_memory_mib: int,
    cpu_count: int,
    runner_rss_mib: int = 1100,
    reserve_percent: int = 30,
    target_obligations_per_shard: int = 2000,
) -> dict[str, Any]:
    """Choose concurrency from RSS and logical shards from obligation mass.

    Worker count is deliberately operational metadata, never campaign
    identity. Logical membership remains the existing unit-id modulo rule.
    """

    values = tuple((str(unit_id), int(weight)) for unit_id, weight in units)
    if (
        available_memory_mib <= 0
        or cpu_count <= 0
        or runner_rss_mib <= 0
        or not 0 <= reserve_percent < 100
        or target_obligations_per_shard <= 0
        or any(weight <= 0 for _, weight in values)
    ):
        raise ValueError("invalid Mproj shard-planning input")
    usable_memory_mib = available_memory_mib * (100 - reserve_percent) // 100
    memory_workers = max(1, usable_memory_mib // runner_rss_mib)
    workers = max(1, min(cpu_count, memory_workers, len(values) or 1))
    obligations = sum(weight for _, weight in values)
    shard_count = max(
        1,
        workers * 2,
        math.ceil(obligations / target_obligations_per_shard),
    )
    shard_units = [0] * shard_count
    shard_obligations = [0] * shard_count
    for unit_id, weight in values:
        shard = int(unit_id, 16) % shard_count
        shard_units[shard] += 1
        shard_obligations[shard] += weight
    body = {
        "schema_version": MPROJ_UNIT_SHARD_PLAN_SCHEMA_VERSION,
        "planner_version": MPROJ_UNIT_SHARD_PLAN_VERSION,
        "available_memory_mib": available_memory_mib,
        "reserve_percent": reserve_percent,
        "usable_memory_mib": usable_memory_mib,
        "runner_rss_mib": runner_rss_mib,
        "cpu_count": cpu_count,
        "recommended_workers": workers,
        "logical_shard_count": shard_count,
        "units": len(values),
        "obligations": obligations,
        "target_obligations_per_shard": target_obligations_per_shard,
        "shards": [
            {
                "shard_index": index,
                "units": shard_units[index],
                "obligations": shard_obligations[index],
            }
            for index in range(shard_count)
        ],
        "peak_concurrent_runner_budget_mib": workers * runner_rss_mib,
        "memory_headroom_mib": available_memory_mib - workers * runner_rss_mib,
        "membership": "int(unit_id,16) modulo logical_shard_count",
        "worker_count_is_not_identity_input": True,
    }
    return {**body, "plan_id": stable_digest(body)}

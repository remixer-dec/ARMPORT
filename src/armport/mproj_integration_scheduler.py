"""Deterministic CPU/memory budgeting for Mproj integration workers."""

from __future__ import annotations

import math
import os
import resource
import signal
from dataclasses import dataclass
from pathlib import Path


DEFAULT_CGROUP_ROOT = Path("/sys/fs/cgroup")
DEFAULT_ESTIMATED_WORKER_BYTES = 2 * 1024**3
STRUCTURED_OOM_REASONS = frozenset({"OOMKilled", "OutOfMemory"})


class InsufficientIntegrationMemory(RuntimeError):
    """The configured budget cannot safely start one integration worker."""


def _read_text(path: Path) -> str | None:
    try:
        return path.read_text(encoding="utf-8").strip()
    except OSError:
        return None


def parse_cpu_set(value: str) -> int:
    """Return the number of unique CPUs in a Linux cpuset expression."""

    cpus: set[int] = set()
    if not value.strip():
        return 0
    for raw_part in value.split(","):
        part = raw_part.strip()
        if not part:
            raise ValueError("CPU set contains an empty range")
        if "-" not in part:
            if not part.isdigit():
                raise ValueError("CPU set contains a nonnumeric CPU")
            cpus.add(int(part))
            continue
        fields = part.split("-")
        if len(fields) != 2 or not all(field.isdigit() for field in fields):
            raise ValueError("CPU set range is invalid")
        first, last = (int(field) for field in fields)
        if last < first:
            raise ValueError("CPU set range is descending")
        cpus.update(range(first, last + 1))
    return len(cpus)


def _affinity_cpu_count() -> int | None:
    getter = getattr(os, "sched_getaffinity", None)
    if getter is None:
        return None
    try:
        return len(getter(0))
    except OSError:
        return None


def _cgroup_cpuset_count(root: Path) -> int | None:
    for name in ("cpuset.cpus.effective", "cpuset.cpus"):
        value = _read_text(root / name)
        if value:
            try:
                count = parse_cpu_set(value)
            except ValueError:
                return None
            if count:
                return count
    return None


def _cgroup_quota_cpu_count(root: Path) -> int | None:
    value = _read_text(root / "cpu.max")
    if not value:
        return None
    fields = value.split()
    if len(fields) != 2 or fields[0] == "max":
        return None
    if not all(field.isdigit() for field in fields):
        return None
    quota, period = (int(field) for field in fields)
    if quota <= 0 or period <= 0:
        return None
    return max(1, math.floor(quota / period))


def effective_cpu_limit(
    *,
    configured_maximum: int | None = None,
    cgroup_root: Path = DEFAULT_CGROUP_ROOT,
    host_cpu_count: int | None = None,
    affinity_cpu_count: int | None = None,
) -> int:
    """Return the conservative integer worker allowance for this process."""

    if configured_maximum is not None and configured_maximum <= 0:
        raise ValueError("configured maximum workers must be positive")
    host = host_cpu_count if host_cpu_count is not None else os.cpu_count()
    limits = [max(1, host or 1)]
    affinity = (
        affinity_cpu_count
        if affinity_cpu_count is not None
        else _affinity_cpu_count()
    )
    if affinity is not None and affinity > 0:
        limits.append(affinity)
    cpuset = _cgroup_cpuset_count(cgroup_root)
    if cpuset is not None:
        limits.append(cpuset)
    quota = _cgroup_quota_cpu_count(cgroup_root)
    if quota is not None:
        limits.append(quota)
    if configured_maximum is not None:
        limits.append(configured_maximum)
    return max(1, min(limits))


def _positive_limit(value: int) -> int | None:
    if value in (-1, resource.RLIM_INFINITY) or value <= 0:
        return None
    return value


def _process_memory_limit() -> int | None:
    try:
        soft, _ = resource.getrlimit(resource.RLIMIT_AS)
    except (OSError, ValueError):
        return None
    return _positive_limit(soft)


def _physical_memory_bytes() -> int | None:
    try:
        pages = os.sysconf("SC_PHYS_PAGES")
        page_size = os.sysconf("SC_PAGE_SIZE")
    except (OSError, ValueError):
        return None
    if pages <= 0 or page_size <= 0:
        return None
    return pages * page_size


def _cgroup_memory_limit(root: Path) -> int | None:
    value = _read_text(root / "memory.max")
    if value is None or value == "max" or not value.isdigit():
        return None
    return _positive_limit(int(value))


def effective_memory_limit(
    *,
    configured_limit_bytes: int | None = None,
    cgroup_root: Path = DEFAULT_CGROUP_ROOT,
    process_limit_bytes: int | None = None,
    physical_memory_bytes: int | None = None,
) -> int | None:
    """Return the smallest known finite memory limit."""

    if configured_limit_bytes is not None and configured_limit_bytes <= 0:
        raise ValueError("configured memory limit must be positive")
    limits = []
    for value in (
        configured_limit_bytes,
        _cgroup_memory_limit(cgroup_root),
        process_limit_bytes
        if process_limit_bytes is not None
        else _process_memory_limit(),
        physical_memory_bytes
        if physical_memory_bytes is not None
        else _physical_memory_bytes(),
    ):
        if value is not None and value > 0:
            limits.append(value)
    return min(limits) if limits else None


@dataclass(frozen=True, slots=True)
class ResourceBudget:
    """Frozen worker budget for one intense integration stage."""

    effective_cores: int
    memory_limit_bytes: int | None
    usable_memory_bytes: int | None
    worker_limit: int


def integration_resource_budget(
    *,
    configured_maximum_workers: int,
    estimated_worker_bytes: int | None,
    memory_reserve_bytes: int,
    memory_headroom_percent: float,
    configured_memory_limit_bytes: int | None = None,
    cgroup_root: Path = DEFAULT_CGROUP_ROOT,
    host_cpu_count: int | None = None,
    affinity_cpu_count: int | None = None,
    process_limit_bytes: int | None = None,
    physical_memory_bytes: int | None = None,
) -> ResourceBudget:
    """Calculate a fail-closed initial worker budget from frozen inputs."""

    if configured_maximum_workers <= 0:
        raise ValueError("configured maximum workers must be positive")
    if estimated_worker_bytes is not None and estimated_worker_bytes <= 0:
        raise ValueError("estimated worker memory must be positive")
    worker_bytes = (
        estimated_worker_bytes
        if estimated_worker_bytes is not None
        else DEFAULT_ESTIMATED_WORKER_BYTES
    )
    if memory_reserve_bytes < 0:
        raise ValueError("memory reserve must be nonnegative")
    if not 0 <= memory_headroom_percent < 100:
        raise ValueError("memory headroom percent must be in [0, 100)")
    cores = effective_cpu_limit(
        configured_maximum=configured_maximum_workers,
        cgroup_root=cgroup_root,
        host_cpu_count=host_cpu_count,
        affinity_cpu_count=affinity_cpu_count,
    )
    memory_limit = effective_memory_limit(
        configured_limit_bytes=configured_memory_limit_bytes,
        cgroup_root=cgroup_root,
        process_limit_bytes=process_limit_bytes,
        physical_memory_bytes=physical_memory_bytes,
    )
    usable_memory = None
    memory_workers = cores
    if memory_limit is not None:
        headroom = math.ceil(memory_limit * memory_headroom_percent / 100.0)
        usable_memory = max(0, memory_limit - headroom - memory_reserve_bytes)
        memory_workers = usable_memory // worker_bytes
        if memory_workers < 1:
            raise InsufficientIntegrationMemory(
                "memory budget cannot safely support one worker"
            )
    return ResourceBudget(
        effective_cores=cores,
        memory_limit_bytes=memory_limit,
        usable_memory_bytes=usable_memory,
        worker_limit=max(1, min(cores, memory_workers)),
    )


def confirmed_worker_oom(
    *,
    returncode: int,
    oom_kills_before: int | None,
    oom_kills_after: int | None,
    structured_reason: str | None = None,
) -> bool:
    """Classify only a killed worker with a correlated, explicit OOM signal."""

    killed = returncode in (-signal.SIGKILL, 128 + signal.SIGKILL)
    if not killed:
        return False
    if structured_reason in STRUCTURED_OOM_REASONS:
        return True
    return (
        oom_kills_before is not None
        and oom_kills_after is not None
        and oom_kills_after > oom_kills_before
    )


def reduced_worker_limit(current_workers: int) -> int:
    """Deterministically lower pressure after a confirmed OOM."""

    if current_workers <= 0:
        raise ValueError("current workers must be positive")
    return max(1, current_workers // 2)

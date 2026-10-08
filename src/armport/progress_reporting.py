"""Best-effort remote reporting for long-running progress updates.

Remote reporting is deliberately outside the execution contract.  A missing,
unhealthy, or disappearing log server must never change the local progress
output or the result of the task being reported.
"""

from __future__ import annotations

import math
import os
import re
import sys
import time
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit
from urllib.request import Request, urlopen


_DEFAULT_TIMEOUT_SECONDS = 0.5
_HEALTH_RETRY_SECONDS = 30.0
_DEFAULT_LOG_SERVERS = (
    "http://192.168.64.1:8765",
    "http://host.docker.internal:8765",
)


def _default_script_name() -> str:
    value = Path(sys.argv[0] or "progress").stem
    return value or "progress"


def _finite_number(value: Any, *, default: float = 0.0) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return default
    return number if math.isfinite(number) else default


def _bounded_percent(value: Any) -> float:
    return min(100.0, max(0.0, _finite_number(value)))


def _nonnegative_number(value: Any, *, default: float = 0.0) -> float:
    return max(0.0, _finite_number(value, default=default))


def _integer(value: Any, *, default: int = 0) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError, OverflowError):
        return default
    return max(0, number)


def _text(value: Any, *, default: str = "0") -> str:
    if value is None:
        return default
    result = str(value).strip()
    return result or default


def _value(values: Mapping[str, Any], *names: str) -> Any:
    for name in names:
        if name in values and values[name] is not None:
            return values[name]
    return None


def _progress_from_values(values: Mapping[str, Any]) -> float:
    direct = _value(values, "progress", "actual_percent")
    if direct is not None:
        return _bounded_percent(direct)
    completed = _value(
        values,
        "items_completed",
        "completed",
        "completed_fragment_records",
        "work_completed",
    )
    total = _value(
        values,
        "items_total",
        "total",
        "total_fragment_records",
        "work_total",
    )
    total_number = _finite_number(total, default=0.0)
    if completed is None or total_number <= 0:
        return 0.0
    return _bounded_percent(
        _finite_number(completed) * 100.0 / total_number
    )


def _cache_hit_percent(values: Mapping[str, Any]) -> float:
    direct = _value(values, "cache_hit_percent")
    if direct is not None:
        return _bounded_percent(direct)
    hits = _nonnegative_number(_value(values, "cache_hits", "hits"))
    misses = _nonnegative_number(_value(values, "cache_misses", "misses"))
    total = hits + misses
    return _bounded_percent(hits * 100.0 / total) if total else 0.0


def _ratio_percent(completed: Any, total: Any, *, default: float = 0.0) -> float:
    total_number = _finite_number(total, default=0.0)
    if total_number <= 0:
        return default
    return _bounded_percent(_finite_number(completed) * 100.0 / total_number)


def make_progress_payload(
    values: Mapping[str, Any] | None = None,
    *,
    script_name: Any = None,
    stage: Any = None,
    phase: Any = None,
    progress: Any = None,
    uptime: Any = None,
    eta: Any = None,
    cpus_active: Any = None,
    cpus_total: Any = None,
    cache_hit_percent: Any = None,
    total_progress_all_tasks: Any = None,
    started_at: float | None = None,
    now: float | None = None,
) -> dict[str, Any]:
    """Normalize one progress event to the remote schema.

    The mapping form accepts the field names used by the existing Mproj
    progress events.  Unknown numeric values become zero.  ``cpus_total`` is
    the one exception required by the supplied schema: an unknown total uses
    its smallest valid value, one, while ``cpus_active`` remains zero.
    """

    source = dict(values or {})
    explicit = {
        "script_name": script_name,
        "stage": stage,
        "phase": phase,
        "progress": progress,
        "uptime": uptime,
        "eta": eta,
        "cpus_active": cpus_active,
        "cpus_total": cpus_total,
        "cache_hit_percent": cache_hit_percent,
        "total_progress_all_tasks": total_progress_all_tasks,
    }
    for name, value in explicit.items():
        if value is not None:
            source[name] = value

    script = _text(_value(source, "script_name"), default=_default_script_name())
    raw_stage = _text(_value(source, "stage"))
    raw_phase = _value(source, "phase")
    if raw_phase is None and "." in raw_stage:
        raw_stage, raw_phase = raw_stage.split(".", 1)
    # Keep machine stages unchanged in their owners. The remote title prefers
    # the outer function/cohort position over inner vector or batch counters.
    if re.match(r"(?i)^sr-[a-z][0-9]+[a-z]?(?:-|\s|$)", raw_stage):
        current_item = _value(source, "stage_current", "items_completed", "completed")
        total_items = _value(source, "stage_total", "items_total", "total")
        if total_items is None and raw_phase == "planning":
            current_item, total_items = 0, 1
        if total_items is not None and not re.search(r"\[\d+/\d+\]$", raw_stage):
            raw_stage += f" [{_integer(current_item)}/{_integer(total_items)}]"
    elapsed = _value(source, "uptime", "uptime_seconds", "elapsed_seconds")
    if elapsed is None and started_at is not None and now is not None:
        elapsed = now - started_at
    eta_value = _value(
        source,
        "eta",
        "eta_seconds",
        "estimated_remaining_seconds",
    )
    active = _value(source, "cpus_active", "active_workers")
    total = _value(
        source,
        "cpus_total",
        "cpus_ttal",
        "effective_cores",
        "cpu_limit",
    )
    if total is None:
        # cpus_total has minimum=1 in the remote contract.
        total = 1

    all_tasks = _value(
        source, "total_progress_all_tasks", "overall_progress"
    )
    if all_tasks is None:
        # A standalone sender has no external stage graph.  In that case the
        # current measured task is the complete workload known to this
        # process; orchestration callers pass the broader workload explicitly.
        all_tasks = _progress_from_values(source)

    return {
        "script_name": script,
        "stage": _text(raw_stage),
        "phase": _text(raw_phase),
        "progress": _bounded_percent(
            _value(source, "progress", "actual_percent")
            if _value(source, "progress", "actual_percent") is not None
            else _progress_from_values(source)
        ),
        "uptime": _nonnegative_number(elapsed),
        "eta": _nonnegative_number(eta_value),
        "cpus_active": _integer(active),
        "cpus_total": max(1, _integer(total, default=1)),
        "cache_hit_percent": _cache_hit_percent(source),
        "total_progress_all_tasks": _bounded_percent(all_tasks),
    }


class ProgressReporter:
    """Send progress to the configured/default log server best-effort.

    The first report performs one ``GET /health`` probe.  If that probe fails,
    the sender tries the next default address, if any.  Failed probes and
    requests are retried after a bounded cooldown so a transient logger outage
    cannot freeze the remote bar for the rest of a long run.
    """

    def __init__(
        self,
        *,
        script_name: str | None = None,
        server: str | None = None,
        timeout_seconds: float = _DEFAULT_TIMEOUT_SECONDS,
        clock: Callable[[], float] = time.monotonic,
        started_at: float | None = None,
        opener: Callable[..., Any] | None = None,
    ) -> None:
        if timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")
        self.script_name = _text(script_name, default=_default_script_name())
        if server is None:
            configured_server = os.environ.get("LOG_SERVER")
            configured_servers = (
                (configured_server,)
                if configured_server and configured_server.strip()
                else _DEFAULT_LOG_SERVERS
            )
        else:
            configured_servers = (server,)
        self._server_candidates = tuple(
            candidate
            for candidate in (
                self._normalize_server(value) for value in configured_servers
            )
            if candidate is not None
        )
        self.server: str | None = None
        self.timeout_seconds = float(timeout_seconds)
        self.clock = clock
        self.started_at = clock() if started_at is None else started_at
        self.opener = opener
        self._health_checked = False
        self._available = False
        self._last_health_check_at: float | None = None

    @staticmethod
    def _normalize_server(value: str | None) -> str | None:
        if not isinstance(value, str) or not value.strip():
            return None
        candidate = value.strip().rstrip("/")
        parsed = urlsplit(candidate)
        if parsed.scheme not in {"http", "https"} or not parsed.netloc:
            return None
        if parsed.query or parsed.fragment:
            return None
        return candidate

    def _request(self, path: str, *, method: str, payload: Mapping[str, Any] | None = None) -> bool:
        if self.server is None:
            return False
        data = None
        headers = {"Accept": "application/json"}
        if payload is not None:
            import json

            data = json.dumps(payload, allow_nan=False, separators=(",", ":")).encode(
                "utf-8"
            )
            headers["Content-Type"] = "application/json"
        request = Request(
            f"{self.server}/{path.lstrip('/')}",
            data=data,
            headers=headers,
            method=method,
        )
        opener = self.opener or urlopen
        response = opener(request, timeout=self.timeout_seconds)
        try:
            status = getattr(response, "status", None)
            if status is None:
                status = response.getcode()
            return 200 <= int(status) < 300
        finally:
            close = getattr(response, "close", None)
            if close is not None:
                close()

    def _check_health(self) -> bool:
        now = self.clock()
        if self._available:
            return True
        if (
            self._last_health_check_at is not None
            and now - self._last_health_check_at < _HEALTH_RETRY_SECONDS
        ):
            return False
        self._last_health_check_at = now
        self._health_checked = True
        if not self._server_candidates:
            return False
        for candidate in self._server_candidates:
            self.server = candidate
            try:
                if self._request("/health", method="GET"):
                    self._available = True
                    return True
            except Exception:
                pass
        self.server = None
        self._available = False
        return self._available

    def report(self, event: Mapping[str, Any] | None = None, **values: Any) -> bool:
        """Normalize and best-effort POST one progress event to ``/progress``."""

        if not self._check_health():
            return False
        try:
            payload_values = dict(event or {})
            payload_values.update(values)
            context_path = os.environ.get("ARMPORT_PROGRESS_CONTEXT")
            if context_path:
                import json
                context = json.loads(Path(context_path).read_text())
                if context.get("event_path") and not payload_values.pop("_heartbeat", False):
                    snapshot = Path(context["event_path"])
                    temporary = snapshot.with_name(snapshot.name + f".{os.getpid()}.tmp")
                    temporary.write_text(json.dumps({"completed_stages":context["completed_stages"],
                        "at":self.clock(), "event":payload_values}))
                    temporary.replace(snapshot)
                completed = int(context["completed_stages"])
                count = int(context["total_stages"])
                if count <= 0 or not 0 <= completed <= count:
                    raise ValueError("invalid orchestration progress counts")
                current = _progress_from_values(payload_values)
                phase = _text(payload_values.get("phase"), default="running")
                phase_key = (context["campaign"], completed, context["task"], phase)
                if getattr(self, "_campaign_phase", None) != phase_key:
                    first = not hasattr(self, "_campaign_phase")
                    self._campaign_phase = phase_key
                    self._campaign_phase_started = float(context["stage_started_at"]) if first else self.clock()
                fraction = current / 100.0
                if "phase_ranges" in context:
                    base, span = context["phase_ranges"].get(phase, (0, 0))
                    if not 0 <= base <= base + span <= 1:
                        raise ValueError("invalid orchestration phase interval")
                    fraction = base + span * fraction
                units_done = _value(payload_values, "items_completed", "completed")
                units_total = _value(payload_values, "items_total", "total")
                if units_total is not None and _finite_number(units_total) > 0:
                    phase += f" [{_integer(units_done)}/{_integer(units_total)} items]"
                elapsed = max(0.0, self.clock() - self._campaign_phase_started)
                eta = _value(payload_values, "eta", "eta_seconds", "estimated_remaining_seconds")
                if eta is None:
                    eta = elapsed * (100.0 - current) / current if current > 0 else None
                if current >= 100:
                    eta = 0.0
                eta_label = "current task ETA pending" if eta is None else "current task ETA estimate"
                remaining = _nonnegative_number(context.get("remaining_stages_seconds"))
                payload_values.update(
                    script_name=context["campaign"],
                    stage=f"{context['campaign']} [{completed}/{count} stages complete]",
                    phase=f"{context['task']}: {phase}; {eta_label}",
                    progress=current,
                    uptime=elapsed,
                    eta=0.0 if eta is None else _nonnegative_number(eta) + remaining,
                    total_progress_all_tasks=100.0 * (completed + fraction) / count,
                )
            payload = make_progress_payload(
                payload_values,
                script_name=payload_values.get("script_name", self.script_name),
                started_at=self.started_at,
                now=self.clock(),
            )
            sent = self._request("/progress", method="POST", payload=payload)
        except Exception:
            self._available = False
            return False
        if not sent:
            self._available = False
        return sent

    def report_state(
        self,
        state: Any,
        *,
        progress: Any = None,
        total_progress_all_tasks: Any = None,
        stage: Any = None,
        phase: Any = None,
    ) -> bool:
        """Report an IntegrationState-like object through the same API."""

        progress_snapshot = getattr(state, "progress", None)
        resources = getattr(state, "resources", None)
        cache = getattr(state, "cache", None)
        work_completed = getattr(progress_snapshot, "work_completed", 0)
        work_total = getattr(progress_snapshot, "work_total", 0)
        items_completed = getattr(progress_snapshot, "items_completed", 0)
        items_total = getattr(progress_snapshot, "items_total", 0)
        if total_progress_all_tasks is None:
            total_progress_all_tasks = _ratio_percent(
                work_completed,
                work_total,
                default=_ratio_percent(
                    items_completed,
                    items_total,
                    default=(
                        100.0
                        if getattr(state, "status", None) == "passed"
                        else 0.0
                    ),
                ),
            )
        return self.report(
            script_name=self.script_name,
            stage=(stage if stage is not None else getattr(state, "stage", None)),
            phase=(phase if phase is not None else getattr(state, "phase", None)),
            progress=(
                progress
                if progress is not None
                else
                100.0
                if getattr(state, "status", None) == "passed"
                and getattr(progress_snapshot, "items_total", 0) == 0
                else None
            ),
            items_completed=items_completed,
            items_total=items_total,
            work_completed=work_completed,
            work_total=work_total,
            uptime=getattr(state, "uptime_seconds", None),
            eta=getattr(state, "eta_seconds", None),
            cpus_active=getattr(resources, "active_workers", None),
            cpus_total=getattr(resources, "effective_cores", None),
            cache_hits=getattr(cache, "hits", None),
            cache_misses=getattr(cache, "misses", None),
            total_progress_all_tasks=total_progress_all_tasks,
        )


# Explicit alias for callers that want to emphasize that this sender is
# remote while sharing the same implementation and normalization contract.
RemoteProgressReporter = ProgressReporter

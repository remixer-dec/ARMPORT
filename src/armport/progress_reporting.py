"""Best-effort remote reporting for long-running progress updates.

Remote reporting is deliberately outside the execution contract.  A missing,
unhealthy, or disappearing log server must never change the local progress
output or the result of the task being reported.
"""

from __future__ import annotations

import json
import math
import os
import re
import sys
import tempfile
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


def _write_progress_snapshot(path: Path, value: Mapping[str, Any]) -> None:
    """Atomically publish a snapshot, including concurrent same-process writers."""

    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=path.parent
    )
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            json.dump(value, handle, separators=(",", ":"))
            handle.flush()
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
        raise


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


def _display_title(value: Any) -> str:
    """Strip counters and diagnostic suffixes from a remote phase title."""
    title = _text(value, default="")
    title = title.split(";", 1)[0].strip()
    title = re.sub(r"\s+\[\d+/\d+\s+[^]]+\]$", "", title)
    return re.sub(r"\s+", " ", title)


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
    raw_stage = _display_title(raw_stage)
    raw_phase = _display_title(raw_phase)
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
        # A child may know its cumulative parent fraction even when it is not
        # running beneath an in-process WorkflowProgress context. Preserve
        # that distinct value; only standalone leaf work falls back to itself.
        all_tasks = _value(source, "task_progress")
    if all_tasks is None:
        all_tasks = _progress_from_values(source)

    return {
        "script_name": script,
        "stage": _text(raw_stage),
        "phase": raw_phase,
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

        try:
            payload_values = dict(event or {})
            payload_values.update(values)
            context_path = payload_values.pop("_context_path", None) or os.environ.get("ARMPORT_PROGRESS_CONTEXT")
            if context_path:
                context = json.loads(Path(context_path).read_text())
            else:
                context = None
            heartbeat = payload_values.pop("_heartbeat", False)
            depth = 0
            display_stage = payload_values.get("stage")
            # A leaf that names its own stage owns the visible label, so the
            # current bar must be that leaf's progress, not a parent fraction.
            # Heartbeats re-send mapped snapshots whose stage the context filled
            # in; the flag travels with the event so they keep the parent bar.
            leaf_named = payload_values.pop("_leaf_named", display_stage is not None)
            display_phase = _display_title(payload_values.get("phase"))
            leaf_progress = payload_values.get("_active_task_progress")
            if leaf_progress is None:
                # `progress` describes the visible phase. `task_progress` is a
                # child workflow's cumulative fraction, used to map its parent
                # interval below. Prefer measured phase fields so a caller
                # passing both values cannot make the current and overall bars
                # identical by accident.
                has_phase_measurement = any(payload_values.get(name) is not None
                    for name in ("progress", "actual_percent", "items_completed", "completed",
                                 "completed_fragment_records", "work_completed"))
                leaf_progress = (_progress_from_values(payload_values)
                    if has_phase_measurement else payload_values.get("task_progress"))
            if leaf_progress is None:
                leaf_progress = _progress_from_values(payload_values)
            leaf_progress = _bounded_percent(leaf_progress)
            if context is not None:
                # Preserve the visible leaf task's progress in parent heartbeat
                # snapshots while task_progress carries each mapped parent bar.
                payload_values["_active_task_progress"] = leaf_progress
                payload_values["_leaf_named"] = leaf_named
            mapped_depth = 0
            phase_eta = (payload_values.get('eta_scope') or
                         (context or {}).get('eta_scope')) == 'phase'
            if phase_eta:
                payload_values['eta_scope'] = 'phase'
            while context is not None:
                depth += 1
                mapped_depth = depth
                if depth > 16:
                    raise ValueError("progress context nesting exceeds limit")
                if context.get("event_path") and not heartbeat:
                    snapshot = Path(context["event_path"])
                    _write_progress_snapshot(snapshot, {
                        "completed_stages": context["completed_stages"],
                        "stage_started_at": context["stage_started_at"],
                        "at": self.clock(),
                        "event": payload_values,
                    })
                completed = int(context["completed_stages"])
                count = int(context["total_stages"])
                if count <= 0 or not 0 <= completed <= count:
                    raise ValueError("invalid orchestration progress counts")
                if display_stage is None:
                    display_stage = _display_title(context.get("task"))
                task_progress = payload_values.get("task_progress")
                current = (_bounded_percent(task_progress) if task_progress is not None
                           else _progress_from_values(payload_values))
                phase = _text(payload_values.get("phase"), default="running")
                fraction = current / 100.0
                if "phase_ranges" in context and task_progress is None:
                    base, span = context["phase_ranges"].get(phase, (0, 0))
                    if not 0 <= base <= base + span <= 1:
                        raise ValueError("invalid orchestration phase interval")
                    fraction = base + span * fraction
                units_done = _value(payload_values, "items_completed", "completed")
                units_total = _value(payload_values, "items_total", "total")
                if units_total is not None and _finite_number(units_total) > 0:
                    phase += f" [{_integer(units_done)}/{_integer(units_total)} items]"
                # Worker counts and phase descriptions change on every tick.
                # All senders must use the orchestration clock, not treat those
                # changes as a newly started task.
                task_elapsed = max(0.0, self.clock() - float(context["stage_started_at"]))
                elapsed = max(0.0, self.clock() - float(context.get(
                    "campaign_started_at", context["stage_started_at"])))
                eta = _value(payload_values, "eta", "eta_seconds", "estimated_remaining_seconds")
                if eta is None and not phase_eta:
                    eta = task_elapsed * (1.0 - fraction) / fraction if fraction > 0 else None
                if fraction >= 1 and not phase_eta:
                    eta = 0.0
                eta_label = "current task ETA pending" if eta is None else "current task ETA estimate"
                remaining = _nonnegative_number(context.get("remaining_stages_seconds"))
                base = float(context.get("progress_base", completed / count))
                span = float(context.get("progress_span", 1 / count if completed < count else 0))
                if not 0 <= base <= base + span <= 1.000000001:
                    raise ValueError("invalid parent progress interval")
                overall = min(100.0, 100.0 * (base + span * fraction))
                stopped = bool(re.search(r"(?:^|[:;]\s*)(?:STOP|FAILED|FAIL)(?:\b|:)", phase))
                aggregate = context.get("aggregate_progress", False)
                if aggregate and not phase_eta:
                    # Estimate the remaining declared work from work measured
                    # in this session. Child ETAs only cover that child, not
                    # later links/replay/audits. Never extrapolate resumed work
                    # using time that was not measured by this process.
                    initial = float(context.get("initial_progress", 0))
                    measured = overall / 100 - initial
                    eta = elapsed * (1 - overall / 100) / measured if measured > 0 and elapsed > 0 else None
                    eta_label = "parent ETA pending" if eta is None else "parent ETA estimate (work-weighted)"
                if stopped:
                    eta = 0
                    remaining = 0
                    eta_label = "stopped; ETA unavailable"
                # Keep the current bar at the leaf for a single non-aggregate
                # workflow, and for any leaf that names its own stage (its
                # label is shown, so its number must be too). Otherwise nested
                # workflows show the innermost mapped parent percentage; the
                # root mapping remains the all-tasks percentage.
                if leaf_named:
                    current_progress = leaf_progress
                    if aggregate and depth == 1 and count > 1:
                        display_phase = f"{display_phase or 'running'} · step {min(completed + 1, count)}/{count}"
                elif aggregate:
                    current_progress = overall
                elif depth == 1 and not (heartbeat and task_progress is not None):
                    current_progress = leaf_progress
                else:
                    current_progress = current
                payload_values.update(
                    script_name=context["campaign"],
                    stage=display_stage or _display_title(context.get("task")) or context["campaign"],
                    phase=display_phase,
                    progress=current_progress,
                    # The enclosing context must consume this workflow's
                    # mapped fraction, including when this context is not an
                    # aggregate workflow. Propagating `current` here lets a
                    # nested replay jump over its parent's stage interval.
                    task_progress=overall,
                    uptime=elapsed,
                    eta=0.0 if eta is None else _nonnegative_number(eta) + (0 if phase_eta else remaining),
                    total_progress_all_tasks=overall,
                )
                # Publish the mapped event to the enclosing phase too, so its
                # heartbeat cannot overwrite a live child's measured progress.
                context = context.get("parent_context")
                heartbeat = False
            if mapped_depth == 0:
                payload_values["progress"] = leaf_progress
            if not self._check_health():
                return False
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

    def report_work(self, *, phase, completed, total, unit="items", **values):
        """Report measured work and its rate; an unknown rate stays pending."""
        elapsed = max(0, self.clock() - self.started_at)
        measured = completed > 0 and elapsed > 0
        eta = elapsed * max(0, total-completed) / completed if measured else 0
        return self.report(values, phase=(f"{phase} [{completed}/{total} {unit}]; " +
            ("ETA estimate" if measured else "ETA pending")),
            items_completed=completed, items_total=total, eta=eta)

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
def run_progress_child(command, *, log, context_path, reporter=None, heartbeat_seconds=10):
    """Forward a child's telemetry and publish its terminal state on one row.

    Heartbeats read only the telemetry snapshot. They do not query execution
    status or alter qualification evidence or cache contracts.
    """
    import subprocess

    if heartbeat_seconds <= 0:
        raise ValueError('heartbeat interval must be positive')
    context_path = Path(context_path).resolve()
    context = json.loads(context_path.read_text())
    reporter = reporter or ProgressReporter(script_name=context['campaign'])
    snapshot = None

    def publish(terminal=None):
        nonlocal snapshot
        try:
            latest = json.loads(Path(context['event_path']).read_text())
            if (latest.get('completed_stages') == context['completed_stages']
                    and latest.get('stage_started_at') == context.get('stage_started_at')
                    and isinstance(latest.get('event'), dict)):
                snapshot = latest['event']
        except (OSError, ValueError, TypeError, KeyError):
            pass
        if snapshot is None and terminal is None:
            return
        event = dict(snapshot or {})
        if terminal is not None:
            event.update(phase=terminal, cpus_active=0, eta=0,
                         progress=100 if terminal == 'complete' else event.get('progress', 0))
        reporter.report(event, _heartbeat=True, _context_path=str(context_path))

    environment = dict(os.environ, ARMPORT_PROGRESS_CONTEXT=str(context_path))
    try:
        child = subprocess.Popen(command, stdout=log, stderr=subprocess.STDOUT, env=environment)
        while True:
            try:
                code = child.wait(timeout=heartbeat_seconds)
                break
            except subprocess.TimeoutExpired:
                publish()
        publish('STOP: child exit %d; retained failure details in run' % code if code else 'complete')
        if code:
            raise subprocess.CalledProcessError(code, command)
    except Exception:
        publish('STOP: preflight child failed; retained failure details in run')
        raise


RemoteProgressReporter = ProgressReporter

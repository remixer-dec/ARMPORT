"""Bounded, token-efficient status reporting for Mproj integration."""

from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from armport.io import read_json, write_json
from armport.mproj_integration_contracts import (
    IntegrationState,
    TERMINAL_STAGE_STATUSES,
)
from armport.progress_reporting import ProgressReporter


def _print_flushed(value: str) -> None:
    """Emit live model status through redirected stdout immediately."""

    print(value, flush=True)


def load_integration_state(path: Path) -> IntegrationState:
    """Read one bounded state record without scanning campaign artifacts."""

    return IntegrationState.from_record(read_json(path))


def publish_integration_state(path: Path, state: IntegrationState) -> None:
    """Atomically replace the live status record."""

    write_json(path, state.to_record())


def _percent(completed: int, total: int, *, passed: bool) -> str:
    if total == 0:
        return "100.0%" if passed else "?"
    return f"{completed * 100.0 / total:.1f}%"


def _gibibytes(value: int) -> str:
    return f"{value / (1024**3):.1f}GiB"


def _duration(seconds: int) -> str:
    if seconds < 60:
        return f"{seconds}s"
    minutes, remaining_seconds = divmod(seconds, 60)
    if minutes < 60:
        return f"{minutes}m{remaining_seconds:02d}s"
    hours, remaining_minutes = divmod(minutes, 60)
    return f"{hours}h{remaining_minutes:02d}m"


def render_model_status(state: IntegrationState, *, reason_limit: int = 5) -> str:
    """Render one stable compact line without identities or per-item details."""

    if reason_limit < 0:
        raise ValueError("reason_limit must be nonnegative")
    passed = state.status == "passed"
    progress = state.progress
    resources = state.resources
    cache = state.cache
    from armport.mproj_unit_integration import RUN_STAGES

    stage_number = (
        f"{RUN_STAGES.index(state.stage) + 1}/{len(RUN_STAGES)}"
        if state.stage in RUN_STAGES
        else "outside-run"
    )
    fields = [
        f"stage={state.stage}",
        f"stage_number={stage_number}",
        f"status={state.status}",
        f"items={progress.items_completed}/"
        + (str(progress.items_total) if progress.items_total or passed else "?"),
        "progress="
        + _percent(
            progress.items_completed,
            progress.items_total,
            passed=passed,
        ),
        "work="
        + _percent(
            progress.work_completed,
            progress.work_total,
            passed=passed,
        ),
        f"cores={resources.active_workers}/{resources.effective_cores}",
    ]
    if resources.cpu_cores is not None:
        fields.append(f"cpu={resources.cpu_cores:.1f}")
    fields.extend(
        (
            f"cache_hits={cache.hits}",
            f"cache_misses={cache.misses}",
            f"cache_rejected={cache.rejected_entries}",
        )
    )
    if resources.rss_bytes is not None:
        rss = _gibibytes(resources.rss_bytes)
        if resources.memory_limit_bytes is not None:
            rss += "/" + _gibibytes(resources.memory_limit_bytes)
        fields.append(f"rss={rss}")
    if state.status == "running":
        fields.append("eta=" + (
            _duration(state.eta_seconds) if state.eta_seconds is not None else "?"
        ))
    fields.append("uptime=" + (
        _duration(state.uptime_seconds) if state.uptime_seconds is not None else "?"
    ))
    fields.append(f"retries={state.retries}")
    if state.phase is not None:
        fields.append(f"phase={state.phase}")
    reasons = sorted(state.reasons, key=lambda item: (-item[1], item[0]))
    if reasons and reason_limit:
        fields.append(
            "reasons="
            + ",".join(
                f"{name}:{count}" for name, count in reasons[:reason_limit]
            )
        )
    if state.status in TERMINAL_STAGE_STATUSES:
        fields.append("decision=" + ("CONTINUE" if passed else "STOP"))
    return " ".join(fields)


def integration_total_progress(
    state: IntegrationState, *, task_count: int
) -> float:
    """Return progress across the selected ordered integration workload."""

    if task_count <= 0:
        return 0.0
    from armport.mproj_unit_integration import RUN_STAGES

    if state.stage not in RUN_STAGES:
        return 0.0
    stage_index = RUN_STAGES.index(state.stage)
    if stage_index >= task_count:
        return 0.0
    progress = state.progress
    if progress.work_total > 0:
        stage_fraction = progress.work_completed / progress.work_total
    elif progress.items_total > 0:
        stage_fraction = progress.items_completed / progress.items_total
    elif state.status == "passed":
        stage_fraction = 1.0
    else:
        stage_fraction = 0.0
    stage_fraction = min(1.0, max(0.0, stage_fraction))
    return min(
        100.0,
        max(0.0, 100.0 * (stage_index + stage_fraction) / task_count),
    )


@dataclass(slots=True)
class ModelStatusReporter:
    """Publish all state changes while rate-limiting model-facing text."""

    state_path: Path
    interval_seconds: float = 60.0
    reason_limit: int = 5
    clock: Callable[[], float] = time.monotonic
    output: Callable[[str], None] = _print_flushed
    started_at: float | None = None
    remote: ProgressReporter | None = None
    total_progress: Callable[[IntegrationState], Any] | None = None
    _last_output: float | None = field(default=None, init=False, repr=False)
    _last_stage: str | None = field(default=None, init=False, repr=False)
    _last_status: str | None = field(default=None, init=False, repr=False)
    _last_phase: str | None = field(default=None, init=False, repr=False)

    def __post_init__(self) -> None:
        if self.interval_seconds < 0:
            raise ValueError("interval_seconds must be nonnegative")
        if self.reason_limit < 0:
            raise ValueError("reason_limit must be nonnegative")

    def publish(self, state: IntegrationState, *, force: bool = False) -> bool:
        """Persist state and return whether one compact line was emitted."""

        now = self.clock()
        if self.started_at is None:
            self.started_at = now
        state = replace(state, uptime_seconds=max(0, int(now - self.started_at)))
        publish_integration_state(self.state_path, state)
        if self.remote is None:
            self.remote = ProgressReporter(
                script_name="mproj-unit-integrate",
                clock=self.clock,
                started_at=self.started_at,
            )
        transitioned = (
            state.stage != self._last_stage
            or state.status != self._last_status
            or state.phase != self._last_phase
        )
        due = (
            self._last_output is None
            or now - self._last_output >= self.interval_seconds
        )
        emit = (
            force
            or transitioned
            or due
            or state.status in TERMINAL_STAGE_STATUSES
        )
        self._last_stage = state.stage
        self._last_status = state.status
        self._last_phase = state.phase

        def report_remote() -> None:
            try:
                if self.total_progress is None:
                    self.remote.report_state(state)
                else:
                    self.remote.report_state(
                        state,
                        total_progress_all_tasks=self.total_progress(state),
                    )
            except Exception:
                pass

        if not emit:
            # Remote reporting is intentionally not rate-limited with the
            # console.  A dashboard can consume every state update while the
            # existing human-facing output remains bounded.
            report_remote()
            return False
        self.output(render_model_status(state, reason_limit=self.reason_limit))
        self._last_output = now
        report_remote()
        return True

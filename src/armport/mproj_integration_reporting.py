"""Bounded, token-efficient status reporting for Mproj integration."""

from __future__ import annotations

import time
import re
import math
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from armport.io import read_json, write_json
from armport.mproj_integration_contracts import (
    IntegrationState,
    ProgressSnapshot,
    TERMINAL_STAGE_STATUSES,
)
from armport.progress_reporting import ProgressReporter


_PLAN_VALIDATION_PHASES = (
    "validate-unit-identities",
    "validate-evidence",
    "index-dependencies",
    "validate-promotion",
)
_PLAN_PHASES = ("validate-frozen-inputs", *_PLAN_VALIDATION_PHASES)


_STAGE_PHASES = {
    "static-plan": ("build",),
    "prioritize": (
        "covered-validate-unit-identities", "covered-validate-evidence",
        "covered-index-dependencies", "covered-validate-promotion",
        "priority-unit-identities", "priority-index", "priority-selection",
    ),
    "canary-freeze": (
        "load-cohort-bytes", "load-affected-bytes", "load-prior-units-bytes",
        "load-prior-evidence-bytes", "source-boundary",
        "validate-unit-identities", "validate-evidence", "index-dependencies",
        "validate-promotion", "classify-strata",
        "select-representatives-controls", "dependency-closure", "write-units",
        "write-anchors", "measure-exact-pcs", "publish-artifacts",
    ),
    "canary-campaign": ("forward", "reverse", "forward-replay"),
    "full-campaign": ("forward", "reverse", "forward-replay"),
}
_SEMANTIC_SETUP_PHASES = ("setup", "static-scan", "cache-scan", "source-recipes")
_RUN_PHASES = ("forward", "reverse", "forward-replay")
_SEMANTIC_RUN_PHASES = (
    ("production-shape", "forward"),
    ("production-shape", "reverse"),
    ("cached-order", "forward"),
)


@dataclass(slots=True)
class StableStageProgress:
    """Compose local child progress into one fixed-denominator stage bar.

    Adapters are allowed to expose useful local denominators, but those
    denominators must not become the integration UI's current-task bar.  This
    compositor assigns every known phase a stable work slot and keeps the
    denominator unchanged across phase transitions and resource retries.
    """

    stage: str
    scale: int = 1000
    _last: ProgressSnapshot | None = field(default=None, init=False, repr=False)

    def _layout(self, phase: str) -> tuple[int, int]:
        label = phase.removeprefix(self.stage + ".")
        if self.stage == "semantic-preflight":
            slots = len(_SEMANTIC_SETUP_PHASES) + len(_SEMANTIC_RUN_PHASES)
            match = re.search(
                r"run-(\d+)-of-(\d+)\.([^.]+)\.([^.]+)$", label
            )
            if match:
                key = (match.group(3), match.group(4))
                if key in _SEMANTIC_RUN_PHASES:
                    return (
                        len(_SEMANTIC_SETUP_PHASES)
                        + _SEMANTIC_RUN_PHASES.index(key),
                        slots,
                    )
            name = label.rsplit(".", 1)[-1]
            if name in _SEMANTIC_SETUP_PHASES:
                return _SEMANTIC_SETUP_PHASES.index(name), slots
            if label in _SEMANTIC_SETUP_PHASES:
                return _SEMANTIC_SETUP_PHASES.index(label), slots
            return 0, slots
        phases = _STAGE_PHASES.get(self.stage, ())
        if label in phases:
            return phases.index(label), len(phases)
        if label.rsplit(".", 1)[-1] in phases:
            return phases.index(label.rsplit(".", 1)[-1]), len(phases)
        return 0, max(1, len(phases))

    def update(self, event: Mapping[str, Any]) -> ProgressSnapshot:
        phase = str(event.get("stage", event.get("phase", self.stage)))
        slot, slots = self._layout(phase)
        raw_total = max(0, int(event.get("work_total", event.get("items_total", 0))))
        raw_completed = max(0, int(event.get("work_completed", event.get("items_completed", 0))))
        fraction = 1.0 if raw_total == 0 else min(1.0, raw_completed / raw_total)
        work_total = slots * self.scale
        work_completed = min(work_total, int((slot + fraction) * self.scale))
        item_total = work_total
        item_completed = work_completed
        if self._last is not None:
            # A resource retry can recreate a child attempt at zero.  The UI
            # must remain a high-water mark even while the retry is active.
            work_completed = max(work_completed, self._last.work_completed)
            item_completed = max(item_completed, self._last.items_completed)
        self._last = ProgressSnapshot(
            items_completed=min(item_completed, item_total), items_total=item_total,
            work_completed=min(work_completed, work_total), work_total=work_total,
        )
        return self._last

    @property
    def last(self) -> ProgressSnapshot | None:
        return self._last


def plan_validation_progress_callback(
    reporter: ProgressReporter,
    *,
    interval_seconds: float,
    report_overall: bool = True,
    stable_progress: bool = False,
    overall_offset: float = 0.0,
    overall_span: float = 100.0,
    stage_number: str = "1/1",
) -> Callable[[str, int, int], None]:
    """Report bounded accepted-ledger validation without per-record requests."""

    if interval_seconds < 0:
        raise ValueError("interval_seconds must be nonnegative")
    phase_index = {phase: index for index, phase in enumerate(_PLAN_VALIDATION_PHASES)}
    last_phase: str | None = None
    last_reported_at: float | None = None
    last_fraction: float | None = None
    last_fraction_at: float | None = None

    def report(phase: str, completed: int, total: int) -> None:
        nonlocal last_phase, last_reported_at, last_fraction, last_fraction_at
        now = reporter.clock()
        transitioned = phase != last_phase
        complete = total == 0 or completed >= total
        due = last_reported_at is None or now - last_reported_at >= interval_seconds
        if not (transitioned or complete or due):
            return
        fraction = 1.0 if total == 0 else min(1.0, completed / total)
        index = phase_index.get(phase, 0)
        overall = 100.0 * (index + fraction) / len(_PLAN_VALIDATION_PHASES)
        stable = (index + fraction) / len(_PLAN_VALIDATION_PHASES)
        eta_seconds = None
        if last_fraction is not None and last_fraction_at is not None:
            elapsed = now - last_fraction_at
            delta = stable - last_fraction
            if elapsed > 0 and delta > 0 and stable < 1:
                eta_seconds = math.ceil((1 - stable) * elapsed / delta)
        reporter.report(
            stage=f"plan[{stage_number}]",
            phase=f"{phase}[{phase_number_for('plan', phase)}]",
            progress=100.0 * stable if stable_progress else 100.0 * fraction,
            items_completed=(int(stable * 4000) if stable_progress else completed),
            items_total=(4000 if stable_progress else total),
            cpus_active=1,
            cpus_total=1,
            total_progress_all_tasks=(
                overall_offset + overall_span * stable
                if report_overall else 0
            ),
            eta=eta_seconds,
        )
        last_phase = phase
        last_reported_at = now
        if last_fraction is None or stable > last_fraction:
            last_fraction = stable
            last_fraction_at = now

    return report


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


def phase_number_for(stage: str, phase: str | None) -> str:
    """Return a stable ``current/total`` counter for one phase label."""

    if not phase:
        return "?/?"
    label = str(phase)
    if label.startswith(stage + "."):
        label = label[len(stage) + 1:]
    if stage in {"canary-campaign", "full-campaign"}:
        label = label.removeprefix("campaign.")
    if stage == "plan" and label in _PLAN_PHASES:
        return f"{_PLAN_PHASES.index(label) + 1}/{len(_PLAN_PHASES)}"
    phases = _STAGE_PHASES.get(stage, ())
    if label in phases:
        return f"{phases.index(label) + 1}/{len(phases)}"
    if stage == "semantic-preflight":
        total = len(_SEMANTIC_SETUP_PHASES) + len(_SEMANTIC_RUN_PHASES)
        if label in _SEMANTIC_SETUP_PHASES:
            return f"{_SEMANTIC_SETUP_PHASES.index(label) + 1}/{total}"
        match = re.search(
            r"run-(\d+)-of-(\d+)\.([^.]+)\.([^.]+)$", label
        )
        if match:
            key = (match.group(3), match.group(4))
            if key in _SEMANTIC_RUN_PHASES:
                slot = len(_SEMANTIC_SETUP_PHASES)
                slot += _SEMANTIC_RUN_PHASES.index(key)
                return f"{slot + 1}/{total}"
    return "?/?"


def stage_label(stage: str, *, target: str = "canary") -> str:
    """Render a stage with its target-aware counter inline."""

    number = stage_number_for(stage, target=target)
    return stage if number == "outside-run" else f"{stage}[{number}]"


def phase_label(stage: str, phase: str | None) -> str | None:
    """Render a phase with a stable counter when its phase set is known."""

    if phase is None:
        return None
    return f"{phase}[{phase_number_for(stage, phase)}]"


def render_model_status(
    state: IntegrationState, *, reason_limit: int = 5, target: str = "canary"
) -> str:
    """Render one stable compact line without identities or per-item details."""

    if reason_limit < 0:
        raise ValueError("reason_limit must be nonnegative")
    passed = state.status == "passed"
    progress = state.progress
    resources = state.resources
    cache = state.cache
    from armport.mproj_unit_integration import RUN_STAGES

    stage_number = stage_number_for(state.stage, target=target)
    fields = [
        f"stage={stage_label(state.stage, target=target)}",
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
        fields.append(f"phase={phase_label(state.stage, state.phase)}")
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


def stage_number_for(stage: str, *, target: str = "canary") -> str:
    """Return target-aware numbering, including frozen-input planning."""

    from armport.mproj_unit_integration import RUN_STAGES

    # A persisted terminal full-campaign state carries enough information to
    # infer its target even when rendered by the standalone status command.
    if stage == "full-campaign":
        target = "campaign"
    if target not in {"canary", "campaign"}:
        target = "campaign"
    final = "canary-campaign" if target == "canary" else "full-campaign"
    ordered = ("plan",) + RUN_STAGES[: RUN_STAGES.index(final) + 1]
    if stage in ordered:
        return f"{ordered.index(stage) + 1}/{len(ordered)}"
    # Orchestrated child phases are normalized to their parent before they
    # reach this renderer.  Keep arbitrary standalone labels visibly outside
    # the run rather than inventing a stage number for them.
    return "outside-run"


def integration_total_progress(
    state: IntegrationState, *, task_count: int, target: str = "campaign"
) -> float:
    """Return progress across the selected ordered integration workload."""

    if task_count <= 0:
        return 0.0
    from armport.mproj_unit_integration import RUN_STAGES

    final = "canary-campaign" if target == "canary" else "full-campaign"
    ordered = ("plan",) + RUN_STAGES[: RUN_STAGES.index(final) + 1]
    if state.stage not in ordered:
        return 0.0
    stage_index = ordered.index(state.stage)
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
    target: str = "canary"
    _last_output: float | None = field(default=None, init=False, repr=False)
    _last_stage: str | None = field(default=None, init=False, repr=False)
    _last_status: str | None = field(default=None, init=False, repr=False)
    _last_phase: str | None = field(default=None, init=False, repr=False)
    _last_remote_progress: float = field(default=0.0, init=False, repr=False)
    _last_remote_total: float = field(default=0.0, init=False, repr=False)
    _eta_stage: str | None = field(default=None, init=False, repr=False)
    _eta_last_fraction: float | None = field(default=None, init=False, repr=False)
    _eta_last_at: float | None = field(default=None, init=False, repr=False)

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
        fraction = (
            state.progress.work_completed / state.progress.work_total
            if state.progress.work_total
            else state.progress.items_completed / state.progress.items_total
            if state.progress.items_total
            else 0.0
        )
        if state.stage != self._eta_stage:
            self._eta_stage = state.stage
            self._eta_last_fraction = fraction
            self._eta_last_at = now
        elif (
            state.status == "running"
            and state.eta_seconds is None
            and self._eta_last_fraction is not None
            and self._eta_last_at is not None
            and fraction > self._eta_last_fraction
            and now > self._eta_last_at
            and fraction < 1.0
        ):
            delta = fraction - self._eta_last_fraction
            eta_seconds = math.ceil((1.0 - fraction) * (now - self._eta_last_at) / delta)
            state = replace(state, eta_seconds=max(1, eta_seconds))
            self._eta_last_fraction = fraction
            self._eta_last_at = now
        elif self._eta_last_fraction is None or fraction > self._eta_last_fraction:
            self._eta_last_fraction = fraction
            self._eta_last_at = now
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
                progress = state.progress
                current = (
                    100.0 if state.status == "passed" else
                    100.0 * (
                        progress.work_completed / progress.work_total
                        if progress.work_total else
                        progress.items_completed / progress.items_total
                        if progress.items_total else 0.0
                    )
                )
                current = max(self._last_remote_progress, min(100.0, current))
                self._last_remote_progress = current
                overall = (
                    self.total_progress(state)
                    if self.total_progress is not None else current
                )
                overall = max(self._last_remote_total, min(100.0, float(overall)))
                self._last_remote_total = overall
                self.remote.report_state(
                    state,
                    progress=current,
                    total_progress_all_tasks=overall,
                    stage=stage_label(state.stage, target=self.target),
                    phase=phase_label(state.stage, state.phase),
                )
            except Exception:
                pass

        if not emit:
            # Remote reporting is intentionally not rate-limited with the
            # console.  A dashboard can consume every state update while the
            # existing human-facing output remains bounded.
            report_remote()
            return False
        self.output(
            render_model_status(
                state, reason_limit=self.reason_limit, target=self.target
            )
        )
        self._last_output = now
        report_remote()
        return True

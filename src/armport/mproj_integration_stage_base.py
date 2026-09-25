"""Shared base contracts and process launcher for Mproj integration stages."""

from __future__ import annotations

import os
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping

from armport.mproj_integration_artifacts import artifact_reference
from armport.mproj_integration_contracts import (
    ArtifactCatalog,
    ArtifactReference,
    GateResult,
    MprojIntegrationContractError,
    StageContext,
    StageDescription,
)
from armport.mproj_integration_scheduler import (
    InsufficientIntegrationMemory,
    ResourceBudget,
    confirmed_worker_oom,
    integration_resource_budget,
    reduced_worker_limit,
)
from armport.mproj_unit_integration import FreezePlan, IntegrationConfig


REPO_ROOT = Path(__file__).resolve().parents[2]
TOOLS_ROOT = REPO_ROOT / "tools"


class IntegrationToolFailure(RuntimeError):
    def __init__(self, reason: str, returncode: int) -> None:
        super().__init__(reason)
        self.reason = reason
        self.returncode = returncode


def _oom_kills() -> int | None:
    try:
        for line in Path("/sys/fs/cgroup/memory.events").read_text().splitlines():
            name, value = line.split()
            if name == "oom_kill":
                return int(value)
    except (OSError, ValueError):
        return None
    return None


@dataclass(frozen=True, slots=True)
class CommandResult:
    returncode: int
    attempts: int
    workers: int


class ProcessLauncher:
    """Argument-array launcher with strict, bounded resource-only retry."""

    def __init__(self, config: IntegrationConfig) -> None:
        self.config = config

    def environment(self) -> dict[str, str]:
        result = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "PYTHONPATH": str(REPO_ROOT / "src"),
            "PYTHONHASHSEED": "0",
            "LC_ALL": "C.UTF-8",
            "LANG": "C.UTF-8",
            # Child campaign tools may still emit stdout progress for the
            # supervising sink, but only the integration parent publishes to
            # the remote dashboard.  Standalone invocations do not receive
            # this marker and retain their own remote reporting.
            "MPROJ_INTEGRATION_CHILD": "1",
        }
        for name in ("TMPDIR", "LD_LIBRARY_PATH"):
            if name in os.environ:
                result[name] = os.environ[name]
        if os.environ.get("MPROJ_INFRASTRUCTURE_REASON") in {
            "PREEMPTED",
            "NODE_LOST",
            "EVICTED",
        }:
            result["MPROJ_INFRASTRUCTURE_REASON"] = os.environ[
                "MPROJ_INFRASTRUCTURE_REASON"
            ]
        return result

    def resource_budget(self) -> ResourceBudget:
        resources = self.config.group("resources")
        return integration_resource_budget(
            configured_maximum_workers=int(resources["maximum_workers"]),
            estimated_worker_bytes=(
                int(resources["estimated_worker_bytes"])
                if resources.get("estimated_worker_bytes") is not None
                else None
            ),
            memory_reserve_bytes=int(resources["memory_reserve_bytes"]),
            memory_headroom_percent=float(resources["memory_headroom_percent"]),
            configured_memory_limit_bytes=(
                int(resources["memory_limit_bytes"])
                if resources.get("memory_limit_bytes") is not None
                else None
            ),
        )

    def run(
        self,
        argv: list[str],
        *,
        attempt_root: Path,
        workers_argument: int | None = None,
        progress_callback: Callable[[Mapping[str, Any]], None] | None = None,
        isolate_output_namespace: bool = False,
    ) -> CommandResult:
        if not argv or not all(isinstance(value, str) and value for value in argv):
            raise ValueError("subprocess argv must contain nonempty strings")
        max_attempts = int(self.config.group("orchestration")["max_resource_attempts"])
        current_workers = workers_argument
        for attempt in range(1, max_attempts + 1):
            root = attempt_root / f"attempt-{attempt}"
            root.mkdir(parents=True, exist_ok=False)
            command = list(argv)
            desired_output: Path | None = None
            attempt_output: Path | None = None
            if isolate_output_namespace:
                if "--output" not in command:
                    raise ValueError("isolated command has no --output namespace")
                output_index = command.index("--output") + 1
                desired_output = Path(command[output_index])
                desired_output.parent.mkdir(parents=True, exist_ok=True)
                attempt_output = desired_output.parent / (
                    f".{desired_output.name}.resource-attempt-{attempt}"
                )
                if desired_output.exists() or attempt_output.exists():
                    raise MprojIntegrationContractError(
                        "campaign output namespace already exists"
                    )
                command[output_index] = str(attempt_output)
            if current_workers is not None:
                index = command.index("--workers") + 1
                command[index] = str(current_workers)
            before = _oom_kills()
            attempt_started = time.monotonic()
            with (root / "stdout.log").open("wb") as stdout, (root / "stderr.log").open("wb") as stderr:
                if progress_callback is None:
                    result = subprocess.run(
                        command,
                        stdin=subprocess.DEVNULL,
                        stdout=stdout,
                        stderr=stderr,
                        shell=False,
                        env=self.environment(),
                        cwd=REPO_ROOT,
                        start_new_session=True,
                        check=False,
                    )
                    returncode = result.returncode
                else:
                    process = subprocess.Popen(
                        command,
                        stdin=subprocess.DEVNULL,
                        stdout=subprocess.PIPE,
                        stderr=stderr,
                        shell=False,
                        env=self.environment(),
                        cwd=REPO_ROOT,
                        start_new_session=True,
                    )
                    assert process.stdout is not None
                    for line in process.stdout:
                        stdout.write(line)
                        event = _campaign_progress_event(
                            line.decode("utf-8", "replace")
                        )
                        if event is not None:
                            progress_callback(event)
                    returncode = process.wait()
                elapsed_seconds = time.monotonic() - attempt_started
                command_name = (
                    Path(command[1]).name
                    if len(command) > 1
                    else Path(command[0]).name
                )
                stdout.write(
                    (
                        "timing command="
                        + command_name
                        + f" attempt={attempt} elapsed_seconds={elapsed_seconds:.3f}"
                        + f" returncode={returncode}\n"
                    ).encode("utf-8")
                )
                stdout.flush()
            if returncode == 0:
                if isolate_output_namespace:
                    assert desired_output is not None and attempt_output is not None
                    if not attempt_output.is_dir() or desired_output.exists():
                        raise MprojIntegrationContractError(
                            "successful campaign did not produce an isolated namespace"
                        )
                    os.rename(attempt_output, desired_output)
                return CommandResult(returncode, attempt, current_workers or 1)
            if os.environ.get("MPROJ_INFRASTRUCTURE_REASON") in {
                "PREEMPTED",
                "NODE_LOST",
                "EVICTED",
            }:
                raise IntegrationToolFailure(
                    "INFRASTRUCTURE_INTERRUPTED", returncode
                )
            if returncode == 73:
                raise InsufficientIntegrationMemory(
                    "campaign reported insufficient memory for one worker"
                )
            after = _oom_kills()
            if not confirmed_worker_oom(
                returncode=returncode,
                oom_kills_before=before,
                oom_kills_after=after,
            ):
                reason = "PROCESS_KILLED" if returncode in {-9, 137} else "TOOL_FAILED"
                raise IntegrationToolFailure(reason, returncode)
            if current_workers is None or attempt == max_attempts:
                raise IntegrationToolFailure("CONFIRMED_OOM", returncode)
            reduced = reduced_worker_limit(current_workers)
            if reduced == current_workers:
                raise InsufficientIntegrationMemory(
                    "one integration worker was killed by confirmed OOM"
                )
            current_workers = reduced
        raise AssertionError("unreachable resource retry state")


def _campaign_progress_event(line: str) -> dict[str, Any] | None:
    if not line.startswith("stage=") or " status=running " not in line:
        return None
    fields = {}
    for value in line.strip().split():
        if "=" in value:
            name, content = value.split("=", 1)
            fields[name] = content
    try:
        items_completed, items_total = (
            int(value) for value in fields["items"].split("/")
        )
        work_completed, work_total = (
            int(value) for value in fields["work_items"].split("/")
        )
        active_workers, effective_cores = (
            int(value) for value in fields["cores"].split("/")
        )
        retries = int(fields.get("retries", "0"))
        cache_hits = int(fields.get("cache_hits", "0"))
        cache_misses = int(fields.get("cache_misses", "0"))
        cache_rejected = int(fields.get("cache_rejected", "0"))
        cpu_cores = (
            float(fields["cpu"]) if fields.get("cpu") is not None else None
        )
        eta_seconds = (
            int(fields["eta"][:-1])
            if fields.get("eta", "").endswith("s")
            else None
        )
    except (KeyError, TypeError, ValueError):
        return None
    return {
        "kind": "progress",
        "stage": fields["stage"],
        "status": "running",
        "items_completed": items_completed,
        "items_total": items_total,
        "work_completed": work_completed,
        "work_total": work_total,
        "active_workers": active_workers,
        "effective_cores": effective_cores,
        "cpu_cores": cpu_cores,
        "retries": retries,
        "cache_hits": cache_hits,
        "cache_misses": cache_misses,
        "cache_rejected": cache_rejected,
        "eta_seconds": eta_seconds,
    }


@dataclass(frozen=True, slots=True)
class StageCandidate:
    gate: GateResult
    artifacts: tuple[ArtifactReference, ...]
    retries: int = 0


class BaseAdapter:
    name = ""
    adapter_id = ""
    required_roles: tuple[str, ...] = ()
    produced_roles: tuple[str, ...] = ()
    resource_class = "small"
    retry_class = "never"

    def __init__(
        self,
        config: IntegrationConfig,
        *,
        launcher: ProcessLauncher | None = None,
        freeze_plan: FreezePlan | None = None,
    ) -> None:
        self.config = config
        self.launcher = launcher or ProcessLauncher(config)
        self.freeze_plan = freeze_plan

    def describe(self, _config: Mapping[str, Any]) -> StageDescription:
        return StageDescription(
            name=self.name,
            adapter_id=self.adapter_id,
            required_artifact_roles=tuple(sorted(self.required_roles)),
            produced_artifact_roles=tuple(sorted(self.produced_roles)),
            resource_class=self.resource_class,
            retry_class=self.retry_class,
        )

    def validate_inputs(self, catalog: ArtifactCatalog) -> GateResult:
        missing = [role for role in self.required_roles if role not in {item.role for item in catalog.artifacts}]
        return GateResult(
            status="passed" if not missing else "blocked",
            decision="CONTINUE" if not missing else "STOP",
            metrics=(),
            reasons=(("MISSING_ARTIFACT_ROLE", len(missing)),) if missing else (),
        )

    def validate_result(
        self,
        candidate: Mapping[str, Any] | StageCandidate,
        _output_catalog: ArtifactCatalog,
    ) -> GateResult:
        if not isinstance(candidate, StageCandidate):
            raise MprojIntegrationContractError("adapter candidate has wrong type")
        roles = tuple(sorted(artifact.role for artifact in candidate.artifacts))
        if roles != tuple(sorted(self.produced_roles)):
            raise MprojIntegrationContractError("adapter produced artifact roles differ")
        return candidate.gate

    def summarize(self, gate: GateResult) -> str:
        metrics = " ".join(
            f"{metric.name}={metric.completed}/{metric.total}" for metric in gate.metrics
        )
        reasons = ",".join(f"{name}:{count}" for name, count in gate.reasons)
        fields = [f"stage={self.name}", f"status={gate.status}"]
        if metrics:
            fields.append(metrics)
        if reasons:
            fields.append(f"reasons={reasons}")
        fields.append(f"decision={gate.decision}")
        return " ".join(fields)

    def _artifact(self, context: StageContext, role: str, path: Path) -> ArtifactReference:
        return artifact_reference(run_root=context.run_root, role=role, path=path)

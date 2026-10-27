"""Safe, artifact-backed job lifecycle for the ARMport dashboard."""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import threading
from collections.abc import Callable, Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, TextIO

from .contracts import PROJECT_JOB_SCHEMA_VERSION
from .io import read_json, read_jsonl, sha256_file, stable_digest, write_json

JOB_SCHEMA_VERSION = PROJECT_JOB_SCHEMA_VERSION
JOB_EVENT_SCHEMA_VERSION = 1
JOB_FILENAME = "armport-job.json"
JOB_EVENTS_FILENAME = "project-events.jsonl"

_ACTIVE_STATUSES = {"queued", "running", "cancel_requested"}
_TERMINAL_STATUSES = {"succeeded", "incomplete", "failed", "cancelled"}

CommandFactory = Callable[[Path, Path | None, Path], Sequence[str]]


class ProjectJobError(ValueError):
    """A safe lifecycle action could not be performed."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


class ProjectJobController:
    """Launch and observe constrained pipeline processes without a state DB."""

    def __init__(
        self,
        root: Path,
        *,
        command_factory: CommandFactory | None = None,
    ):
        self.root = root.resolve()
        self._command_factory = command_factory or _armport_command
        self._child_environment = _child_environment()
        self._lock = threading.RLock()
        self._processes: dict[str, subprocess.Popen[str]] = {}
        self._threads: dict[str, threading.Thread] = {}
        self._event_locks: dict[Path, threading.Lock] = {}
        self._closed = False
        self._recover_interrupted_jobs()

    def jobs_snapshot(self) -> dict[str, Any]:
        jobs = []
        for path in self._job_paths():
            try:
                jobs.append(read_json(path))
            except (OSError, ValueError, json.JSONDecodeError):
                continue
        jobs.sort(
            key=lambda item: str(item.get("updated_at", "")), reverse=True
        )
        return {
            "schema_version": JOB_SCHEMA_VERSION,
            "jobs": jobs,
            "active": sum(item.get("status") in _ACTIVE_STATUSES for item in jobs),
        }

    def job(self, job_id: str) -> dict[str, Any]:
        for path in self._job_paths():
            try:
                value = read_json(path)
            except (OSError, ValueError, json.JSONDecodeError):
                continue
            if value.get("job_id") == job_id:
                return value
        raise KeyError(job_id)

    def job_for_run(self, run_path: Path) -> dict[str, Any] | None:
        path = run_path / JOB_FILENAME
        if not path.is_file():
            return None
        try:
            return read_json(path)
        except (OSError, ValueError, json.JSONDecodeError):
            return None

    def start(
        self,
        *,
        input_path: str,
        output_path: str | None = None,
        config_path: str | None = None,
    ) -> dict[str, Any]:
        source = self._workspace_file(input_path, label="input")
        config = (
            self._workspace_file(config_path, label="config")
            if config_path
            else None
        )
        if source.suffix.casefold() == ".apk" and config is None:
            raise ProjectJobError(
                "APK_CONFIG_REQUIRED", "APK jobs require a release config"
            )
        output = (
            self._workspace_output(output_path)
            if output_path
            else self._next_run_output(source)
        )
        if output.exists() and any(output.iterdir()):
            raise ProjectJobError(
                "OUTPUT_NOT_EMPTY",
                "a new job requires an absent or empty output directory",
            )
        return self._launch(source, config, output, action="start")

    def _next_run_output(self, source: Path) -> Path:
        runs = self.root / "runs"
        runs.mkdir(parents=True, exist_ok=True)
        stem = "".join(
            character if character.isalnum() or character in {"-", "_"} else "-"
            for character in source.stem
        ).strip("-_") or "input"
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        base = f"{stem}-{stamp}"
        for ordinal in range(1, 10_000):
            suffix = "" if ordinal == 1 else f"-{ordinal}"
            candidate = (runs / f"{base}{suffix}").resolve()
            if not candidate.exists():
                return candidate
        raise ProjectJobError("RUN_NAME_EXHAUSTED", "could not allocate a run directory")

    def resume(self, run_path: Path) -> dict[str, Any]:
        resolved_run = run_path.resolve()
        self._assert_contained(resolved_run, label="run")
        eligibility = self.resume_eligibility(resolved_run)
        if not eligibility["eligible"]:
            raise ProjectJobError(
                str(eligibility["reason_code"]), str(eligibility["reason"])
            )
        launch = eligibility["launch"]
        source = self.root / str(launch["input"])
        config_value = launch.get("config")
        config = self.root / str(config_value) if config_value else None
        return self._launch(source, config, resolved_run, action="resume")

    def resume_eligibility(self, run_path: Path) -> dict[str, Any]:
        resolved_run = run_path.resolve()
        try:
            self._assert_contained(resolved_run, label="run")
        except ProjectJobError as error:
            return _ineligible(error.code, str(error))

        record = self.job_for_run(resolved_run)
        if record and record.get("status") in _ACTIVE_STATUSES:
            return _ineligible("JOB_ALREADY_ACTIVE", "this run already has an active job")

        summary = _optional_json(resolved_run / "summary.json")
        if summary.get("pre_release") is True:
            return _ineligible("RUN_ALREADY_RELEASE_READY", "the run is already release-ready")

        launch = record.get("launch") if record else None
        if not isinstance(launch, dict):
            manifest = _optional_json(resolved_run / "run-manifest.json")
            overrides = (
                manifest.get("configuration", {}).get("material_cli_overrides", [])
                if isinstance(manifest.get("configuration"), dict)
                else []
            )
            if overrides:
                return _ineligible(
                    "RESUME_OVERRIDES_NOT_RECONSTRUCTABLE",
                    "the original run used CLI overrides that the UI will not guess",
                )
            input_value = summary.get("input") or (
                manifest.get("input", {}).get("path")
                if isinstance(manifest.get("input"), dict)
                else None
            )
            configuration = manifest.get("configuration", {})
            config_value = (
                configuration.get("profile_path")
                if isinstance(configuration, dict)
                else None
            )
            if not input_value:
                return _ineligible(
                    "RESUME_INPUT_NOT_RECORDED", "the original input path was not recorded"
                )
            if not config_value:
                return _ineligible(
                    "RESUME_CONFIG_NOT_RECORDED",
                    "safe resume requires the original release config or a UI-created job",
                )
            source = self._recorded_file(input_value)
            config = self._recorded_file(config_value)
            if source is None or config is None:
                return _ineligible(
                    "RESUME_PATH_OUTSIDE_WORKSPACE",
                    "the recorded input or config is missing or outside the workspace",
                )
            expected_input = summary.get("input_sha256") or (
                manifest.get("input", {}).get("sha256")
                if isinstance(manifest.get("input"), dict)
                else None
            )
            expected_config = (
                configuration.get("profile_sha256")
                if isinstance(configuration, dict)
                else None
            )
            launch = {
                "input": self._relative(source),
                "input_sha256": expected_input,
                "config": self._relative(config),
                "config_sha256": expected_config,
                "output": self._relative(resolved_run),
            }

        validation = self._validate_launch(launch, expected_output=resolved_run)
        if validation is not None:
            return validation
        return {
            "eligible": True,
            "reason_code": None,
            "reason": "recorded inputs and configuration still match",
            "launch": launch,
        }

    def cancel(self, job_id: str) -> dict[str, Any]:
        with self._lock:
            process = self._processes.get(job_id)
            if process is None or process.poll() is not None:
                raise ProjectJobError(
                    "JOB_NOT_ACTIVE", "the requested job is not active in this service"
                )
            record, run_path = self._record_and_path(job_id)
            record.update(
                {
                    "status": "cancel_requested",
                    "updated_at": _now(),
                    "cancel_requested_at": _now(),
                }
            )
            write_json(run_path / JOB_FILENAME, record)
            self._append_event(
                run_path,
                "job_cancel_requested",
                job_id=job_id,
                attempt=record.get("attempt"),
            )
            _signal_process_group(process, signal.SIGTERM)
            killer = threading.Thread(
                target=self._kill_after_grace,
                args=(job_id, process),
                name=f"armport-cancel-{job_id[-8:]}",
                daemon=True,
            )
            killer.start()
            return record

    def shutdown(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            active = list(self._processes.items())
        for _, process in active:
            if process.poll() is None:
                _signal_process_group(process, signal.SIGTERM)
        for _, process in active:
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                _signal_process_group(process, signal.SIGKILL)
        for thread in list(self._threads.values()):
            thread.join(timeout=3)

    def _launch(
        self,
        source: Path,
        config: Path | None,
        output: Path,
        *,
        action: str,
    ) -> dict[str, Any]:
        if self._closed:
            raise ProjectJobError("SERVICE_CLOSED", "the project service is closing")
        source = source.resolve()
        config = config.resolve() if config else None
        output = output.resolve()
        self._assert_contained(source, label="input")
        if config:
            self._assert_contained(config, label="config")
        self._assert_contained(output, label="output")
        output.mkdir(parents=True, exist_ok=True)
        job_id = "job-" + stable_digest(self._relative(output))[:20]
        with self._lock:
            if job_id in self._processes:
                raise ProjectJobError("JOB_ALREADY_ACTIVE", "this output already has an active job")
            old = _optional_json(output / JOB_FILENAME)
            attempt = int(old.get("attempt", 0)) + 1
            created_at = str(old.get("created_at") or _now())
            launch = {
                "input": self._relative(source),
                "input_sha256": sha256_file(source),
                "config": self._relative(config) if config else None,
                "config_sha256": sha256_file(config) if config else None,
                "output": self._relative(output),
            }
            record = {
                "schema_version": JOB_SCHEMA_VERSION,
                "job_id": job_id,
                "status": "queued",
                "action": action,
                "attempt": attempt,
                "created_at": created_at,
                "updated_at": _now(),
                "launch": launch,
                "current_stage": None,
                "completed_stages": [],
                "pid": None,
                "exit_code": None,
            }
            write_json(output / JOB_FILENAME, record)
            self._append_event(
                output, "job_queued", job_id=job_id, action=action, attempt=attempt
            )
            command = list(self._command_factory(source, config, output))
            try:
                process = subprocess.Popen(
                    command,
                    cwd=self.root,
                    env=self._child_environment,
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.PIPE,
                    text=True,
                    start_new_session=True,
                )
            except OSError as error:
                record.update(
                    {
                        "status": "failed",
                        "updated_at": _now(),
                        "finished_at": _now(),
                        "failure_code": "JOB_PROCESS_START_FAILED",
                    }
                )
                write_json(output / JOB_FILENAME, record)
                self._append_event(
                    output,
                    "job_failed",
                    job_id=job_id,
                    failure_code="JOB_PROCESS_START_FAILED",
                )
                raise ProjectJobError(
                    "JOB_PROCESS_START_FAILED", "could not start the ARMport process"
                ) from error
            self._processes[job_id] = process
            record.update(
                {
                    "status": "running",
                    "updated_at": _now(),
                    "started_at": _now(),
                    "pid": process.pid,
                }
            )
            write_json(output / JOB_FILENAME, record)
            self._append_event(
                output, "job_started", job_id=job_id, attempt=attempt
            )
            thread = threading.Thread(
                target=self._monitor,
                args=(job_id, output, process),
                name=f"armport-job-{job_id[-8:]}",
                daemon=True,
            )
            self._threads[job_id] = thread
            thread.start()
            return record

    def _monitor(
        self, job_id: str, run_path: Path, process: subprocess.Popen[str]
    ) -> None:
        stderr: TextIO | None = process.stderr
        if stderr is not None:
            for line in stderr:
                self._record_progress_line(job_id, run_path, line)
            stderr.close()
        exit_code = process.wait()
        with self._lock:
            record = _optional_json(run_path / JOB_FILENAME)
            cancel_requested = record.get("status") == "cancel_requested"
            completed_stages = [
                str(item) for item in record.get("completed_stages", [])
            ]
            current_stage = record.get("current_stage")
            if current_stage and current_stage not in completed_stages:
                completed_stages.append(str(current_stage))
            status = (
                "cancelled"
                if cancel_requested
                else "succeeded"
                if exit_code == 0
                else "incomplete"
                if exit_code == 2
                else "failed"
            )
            record.update(
                {
                    "status": status,
                    "updated_at": _now(),
                    "finished_at": _now(),
                    "pid": None,
                    "exit_code": exit_code,
                    "current_stage": None,
                    "completed_stages": completed_stages,
                }
            )
            write_json(run_path / JOB_FILENAME, record)
            self._append_event(
                run_path,
                "job_completed",
                job_id=job_id,
                status=status,
                exit_code=exit_code,
                attempt=record.get("attempt"),
            )
            self._processes.pop(job_id, None)
            self._threads.pop(job_id, None)

    def _record_progress_line(self, job_id: str, run_path: Path, line: str) -> None:
        try:
            value = json.loads(line)
        except json.JSONDecodeError:
            self._record_diagnostic(job_id, run_path, line)
            return
        if not isinstance(value, dict) or not isinstance(value.get("stage"), str):
            return
        stage = str(value["stage"])
        detail = _safe_progress_detail(value)
        with self._lock:
            record = _optional_json(run_path / JOB_FILENAME)
            completed = [str(item) for item in record.get("completed_stages", [])]
            previous = record.get("current_stage")
            if previous and previous not in completed:
                completed.append(str(previous))
            record.update(
                {
                    "current_stage": stage,
                    "completed_stages": completed,
                    "updated_at": _now(),
                }
            )
            write_json(run_path / JOB_FILENAME, record)
            self._append_event(
                run_path,
                "pipeline_stage",
                job_id=job_id,
                stage=stage,
                detail=detail,
            )

    def _record_diagnostic(self, job_id: str, run_path: Path, line: str) -> None:
        message = line.strip().replace(str(self.root), ".")[:1000]
        if not message:
            return
        with self._lock:
            record = _optional_json(run_path / JOB_FILENAME)
            diagnostics = [str(item) for item in record.get("diagnostics", [])]
            diagnostics.append(message)
            record["diagnostics"] = diagnostics[-20:]
            record["updated_at"] = _now()
            write_json(run_path / JOB_FILENAME, record)
            self._append_event(
                run_path,
                "job_diagnostic",
                job_id=job_id,
                message=message,
            )

    def _kill_after_grace(
        self, job_id: str, process: subprocess.Popen[str]
    ) -> None:
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            with self._lock:
                if self._processes.get(job_id) is process:
                    _signal_process_group(process, signal.SIGKILL)

    def _recover_interrupted_jobs(self) -> None:
        for path in self._job_paths():
            try:
                record = read_json(path)
            except (OSError, ValueError, json.JSONDecodeError):
                continue
            if record.get("status") not in _ACTIVE_STATUSES:
                continue
            record.update(
                {
                    "status": "interrupted",
                    "updated_at": _now(),
                    "finished_at": _now(),
                    "pid": None,
                    "failure_code": "SERVICE_RESTARTED",
                }
            )
            write_json(path, record)
            self._append_event(
                path.parent,
                "job_interrupted",
                job_id=record.get("job_id"),
                failure_code="SERVICE_RESTARTED",
            )

    def _validate_launch(
        self, launch: dict[str, Any], *, expected_output: Path
    ) -> dict[str, Any] | None:
        source = self._recorded_file(launch.get("input"))
        config_value = launch.get("config")
        config = self._recorded_file(config_value) if config_value else None
        output = self._recorded_directory(launch.get("output"))
        if source is None or (config_value and config is None) or output is None:
            return _ineligible(
                "RESUME_PATH_OUTSIDE_WORKSPACE",
                "a recorded input, config, or output is missing or outside the workspace",
            )
        if output != expected_output:
            return _ineligible(
                "RESUME_OUTPUT_MISMATCH", "the recorded output does not match this run"
            )
        expected_input = launch.get("input_sha256")
        if not isinstance(expected_input, str) or sha256_file(source) != expected_input:
            return _ineligible(
                "RESUME_INPUT_CHANGED", "the input hash no longer matches the recorded run"
            )
        expected_config = launch.get("config_sha256")
        if config is not None and (
            not isinstance(expected_config, str) or sha256_file(config) != expected_config
        ):
            return _ineligible(
                "RESUME_CONFIG_CHANGED", "the config hash no longer matches the recorded run"
            )
        return None

    def _workspace_file(self, value: str, *, label: str) -> Path:
        candidate = self._workspace_path(value, label=label)
        if not candidate.is_file():
            raise ProjectJobError(
                f"{label.upper()}_NOT_FOUND", f"{label} must name an existing file"
            )
        return candidate

    def _workspace_output(self, value: str) -> Path:
        candidate = self._workspace_path(value, label="output")
        if candidate == self.root:
            raise ProjectJobError("OUTPUT_IS_WORKSPACE", "output cannot be the workspace root")
        if candidate.exists() and not candidate.is_dir():
            raise ProjectJobError("OUTPUT_NOT_DIRECTORY", "output must be a directory")
        return candidate

    def _workspace_path(self, value: str, *, label: str) -> Path:
        if not isinstance(value, str) or not value.strip():
            raise ProjectJobError(f"{label.upper()}_REQUIRED", f"{label} is required")
        requested = Path(value)
        if requested.is_absolute():
            raise ProjectJobError(
                f"{label.upper()}_MUST_BE_RELATIVE",
                f"{label} must be workspace-relative",
            )
        candidate = (self.root / requested).resolve()
        self._assert_contained(candidate, label=label)
        return candidate

    def _recorded_file(self, value: Any) -> Path | None:
        candidate = self._recorded_path(value)
        return candidate if candidate is not None and candidate.is_file() else None

    def _recorded_directory(self, value: Any) -> Path | None:
        candidate = self._recorded_path(value)
        return candidate if candidate is not None and candidate.is_dir() else None

    def _recorded_path(self, value: Any) -> Path | None:
        if not isinstance(value, str) or not value:
            return None
        requested = Path(value)
        candidate = requested.resolve() if requested.is_absolute() else (self.root / requested).resolve()
        try:
            candidate.relative_to(self.root)
        except ValueError:
            return None
        return candidate

    def _assert_contained(self, path: Path, *, label: str) -> None:
        try:
            path.relative_to(self.root)
        except ValueError as error:
            raise ProjectJobError(
                f"{label.upper()}_OUTSIDE_WORKSPACE",
                f"{label} must stay inside the workspace",
            ) from error

    def _relative(self, path: Path) -> str:
        return str(path.resolve().relative_to(self.root))

    def _job_paths(self) -> list[Path]:
        paths = []
        for current, directories, files in os.walk(self.root):
            root = Path(current)
            directories[:] = [name for name in directories if not name.startswith('.')]
            if root == self.root:
                # The shared content-addressed cache contains cache records,
                # never dashboard jobs. Its payloads need no job discovery.
                directories[:] = [name for name in directories if name != 'cache']
            if 'emit-summary.json' in files:
                # An emission's functions/ is generated assembly and objects.
                # Preserve arbitrary nested job directories elsewhere.
                directories[:] = [name for name in directories if name != 'functions']
            if JOB_FILENAME in files:
                paths.append(root / JOB_FILENAME)
        return sorted(paths)

    def _record_and_path(self, job_id: str) -> tuple[dict[str, Any], Path]:
        for path in self._job_paths():
            record = _optional_json(path)
            if record.get("job_id") == job_id:
                return record, path.parent
        raise KeyError(job_id)

    def _append_event(self, run_path: Path, event_type: str, **detail: Any) -> None:
        path = run_path / JOB_EVENTS_FILENAME
        with self._event_locks.setdefault(path, threading.Lock()):
            last = 0
            if path.is_file():
                for event in read_jsonl(path):
                    event_id = event.get("event_id")
                    if isinstance(event_id, int):
                        last = max(last, event_id)
            event = {
                "schema_version": JOB_EVENT_SCHEMA_VERSION,
                "event_id": last + 1,
                "recorded_at": _now(),
                "type": event_type,
                **detail,
            }
            encoded = json.dumps(event, sort_keys=True, separators=(",", ":"))
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("a", encoding="utf-8") as handle:
                handle.write(encoded + "\n")
                handle.flush()
                os.fsync(handle.fileno())


def _armport_command(source: Path, config: Path | None, output: Path) -> Sequence[str]:
    if source.suffix.casefold() == ".apk":
        command = [
            sys.executable,
            "-m",
            "armport",
            "apk",
            str(source),
            "--output",
            str(output / f"{source.stem}-arm64.apk"),
            "--work-dir",
            str(output),
        ]
        if config is not None:
            command.extend(["--config", str(config)])
        return command
    command = [
        sys.executable,
        "-m",
        "armport",
        "run",
        str(source),
        "--output-dir",
        str(output),
    ]
    if config is not None:
        command.extend(["--config", str(config)])
    return command


def _child_environment() -> dict[str, str]:
    """Make inherited Python import paths independent of the job working dir."""

    environment = dict(os.environ)
    launch_directory = Path.cwd()
    package_root = Path(__file__).resolve().parents[1]
    entries: list[str] = [str(package_root)]
    for value in environment.get("PYTHONPATH", "").split(os.pathsep):
        if not value:
            continue
        path = Path(value)
        resolved = path.resolve() if path.is_absolute() else (launch_directory / path).resolve()
        if str(resolved) not in entries:
            entries.append(str(resolved))
    environment["PYTHONPATH"] = os.pathsep.join(entries)
    return environment


def _optional_json(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {}
    try:
        return read_json(path)
    except (OSError, ValueError, json.JSONDecodeError):
        return {}


def _ineligible(code: str, reason: str) -> dict[str, Any]:
    return {
        "eligible": False,
        "reason_code": code,
        "reason": reason,
        "launch": None,
    }


def _safe_progress_detail(value: dict[str, Any]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, item in value.items():
        if key == "stage" or any(
            secret in key.casefold()
            for secret in ("token", "secret", "password", "credential", "authorization")
        ):
            continue
        if isinstance(item, (str, int, float, bool)) or item is None:
            result[str(key)] = item
        elif isinstance(item, list) and all(
            isinstance(part, (str, int, float, bool)) or part is None for part in item
        ):
            result[str(key)] = item
    return result


def _signal_process_group(process: subprocess.Popen[str], signal_number: int) -> None:
    if process.poll() is not None:
        return
    try:
        os.killpg(process.pid, signal_number)
    except (AttributeError, OSError):
        if signal_number == signal.SIGKILL:
            process.kill()
        else:
            process.terminate()


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()

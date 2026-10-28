"""Chained SR stage execution with gates, versioned outputs and manual restarts.

A pipeline directory holds ``pipeline.json`` (a product configuration, usually
naming a shared stage graph) and ``state.json`` (what ran). Shared graphs live
in ``sr_pipeline_graphs/``; a product supplies only its variables (libraries,
profile, worker endpoint, opt-in options) and its skipped/blocked stages, so
every product runs the same chain. One detached supervisor per pipeline runs
ready stages into fresh versioned run directories, checks gates and advances.
The first failed gate stops the pipeline. ``restart`` re-queues a stage and its
dependents into new versions; earlier attempts and their outputs are retained.
Stages that share a resource (``device:<endpoint>``) never run concurrently
across pipelines, and a pipeline may hold a resource class until another
pipeline has finished. The supervisor orchestrates existing stage tools; it
never relaxes their gates, reads their caches or rewrites their evidence.
"""
from __future__ import annotations

import copy
import fcntl
import json
import os
import re
import signal
import socket
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator, Mapping, Sequence

from .errors import InputError
from .progress_reporting import ProgressReporter

PIPELINE_SCHEMA = "sr_pipeline_v1"
GRAPH_SCHEMA = "sr_pipeline_graph_v1"
STATE_SCHEMA = "sr_pipeline_state_v1"
REPO_ROOT = Path(__file__).resolve().parents[2]
GRAPHS_ROOT = Path(__file__).resolve().with_name("sr_pipeline_graphs")
DEFAULT_PIPELINES_ROOT = Path("armport-workspace/pipelines")
STAGE_STATUSES = ("pending", "running", "passed", "failed", "interrupted")
SATISFIED = ("passed", "skipped")
HOLD_SUCCESS = ("complete", "blocked")
_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.+-]*")
_PLACEHOLDER = re.compile(r"\{([A-Za-z_][A-Za-z0-9_]*)(?::([A-Za-z0-9][A-Za-z0-9_.+-]*))?\}")
_ITEM = re.compile(r"\{(item|each)\.([A-Za-z_][A-Za-z0-9_]*)\}")
_BUILTIN = {"dir", "repo", "runs"}
_LONG_HEX = re.compile(r"\b[0-9a-fA-F]{32,}\b")
_LOG_TAIL_BYTES = 16384
_WAIT_SECONDS = 15
_STORAGE_SECONDS = 3 * 3600  # Hashing a large frozen history is slow on the host mount.


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _read_json(path: Path) -> dict[str, Any]:
    value = json.loads(path.read_text())
    if not isinstance(value, dict):
        raise InputError(f"SR_PIPELINE: {path.name} is not a JSON object")
    return value


def _write_json(path: Path, value: Mapping[str, Any]) -> None:
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    temporary.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")
    os.replace(temporary, path)


def _pid_alive(pid: Any) -> bool:
    if type(pid) is not int or pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    try:  # A reaped-but-unwaited child is a zombie, not a live stage.
        return Path(f"/proc/{pid}/stat").read_text().split(")")[-1].split()[0] != "Z"
    except (OSError, IndexError):
        return True


def reserve_run_directory(runs_root: Path, family: str, *, now: datetime | None = None) -> Path:
    """Atomically reserve ``FAMILY-YYYYMMDD-vN`` (QUICK_GUIDE ``next_run``).

    Every existing directory of the family and date consumes its version,
    including suffixed (``-workers4``), failed and interrupted runs.
    """
    if not _ID.fullmatch(family):
        raise InputError("SR_PIPELINE: invalid run family")
    runs_root.mkdir(parents=True, exist_ok=True)
    prefix = f"{family}-{(now or datetime.now(timezone.utc)).strftime('%Y%m%d')}-v"
    pattern = re.compile(re.escape(prefix) + r"(\d+)(?:[-.].*)?")
    versions = [int(m[1]) for p in runs_root.iterdir() if (m := pattern.fullmatch(p.name))]
    version = max(versions, default=0) + 1
    while True:
        candidate = runs_root / f"{prefix}{version}"
        try:
            candidate.mkdir()
            return candidate
        except FileExistsError:
            version += 1


def _substitute_items(value: Any, kind: str, item: Mapping[str, Any]) -> Any:
    """Replace ``{item.FIELD}`` (stage expansion) or ``{each.FIELD}`` (argument groups)."""
    if isinstance(value, str):
        def replace(match: re.Match[str]) -> str:
            if match.group(1) != kind:
                return match.group(0)
            field = match.group(2)
            if not isinstance(item.get(field), str):
                raise InputError(f"SR_PIPELINE: record {item.get('key')} has no field {field}")
            return item[field]
        return _ITEM.sub(replace, value)
    if isinstance(value, list):
        return [_substitute_items(child, kind, item) for child in value]
    if isinstance(value, dict):
        return {key: _substitute_items(child, kind, item) for key, child in value.items()}
    return value


def _strings(value: Any) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, list):
        for child in value:
            yield from _strings(child)
    elif isinstance(value, dict):
        for key, child in value.items():
            yield from _strings(key)
            yield from _strings(child)


def _instruction_campaigns_only(stages: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Make full instruction campaigns own their directories and dependencies."""
    stages = copy.deepcopy(stages)
    by_id = {stage["id"]: stage for stage in stages}
    removed = {}
    for card in ("a5", "a6", "a7", "a8"):
        canary, campaign = f"{card}-canary", f"{card}-campaign"
        if canary not in by_id:
            continue
        owner, full = by_id[canary], by_id.get(campaign)
        if (full is None or full.get("dir_of") != canary
                or full.get("after") != [canary] or not owner.get("family")):
            raise InputError(f"SR_PIPELINE: cannot remove instruction canary {canary}")
        full.pop("dir_of")
        full["family"] = owner["family"]
        full["after"] = owner.get("after", [])
        removed[canary] = campaign

    def rewrite(value):
        if isinstance(value, str):
            for canary, campaign in removed.items():
                value = value.replace(f"{{dir:{canary}}}", f"{{dir:{campaign}}}")
            return value
        if isinstance(value, list):
            return [rewrite(child) for child in value]
        if isinstance(value, dict):
            return {key: rewrite(child) for key, child in value.items()}
        return value

    return rewrite([stage for stage in stages if stage["id"] not in removed])


class Pipeline:
    """A validated product pipeline (shared graph + configuration) and its state."""

    def __init__(self, directory: Path, *, repo: Path | None = None):
        self.directory = directory.resolve()
        self.definition = _read_json(self.directory / "pipeline.json")
        if self.definition.get("schema") != PIPELINE_SCHEMA:
            raise InputError("SR_PIPELINE: unsupported pipeline schema")
        self.id = str(self.definition.get("id", ""))
        if not _ID.fullmatch(self.id) or self.id != self.directory.name:
            raise InputError("SR_PIPELINE: pipeline id must match its directory name")
        self.repo = (repo or Path(self.definition.get("repo") or REPO_ROOT)).resolve()
        self.runs_root = self._path(self.definition.get("runs_root"), "runs_root")
        graph = self._graph(self.definition.get("graph"))
        self.graph_id = graph.get("id")
        variables = {**graph.get("vars", {}), **self.definition.get("vars", {})}
        if not all(_ID.fullmatch(k) and k not in _BUILTIN for k in variables):
            raise InputError("SR_PIPELINE: invalid variable name")
        # Machine-local values (builder hosts) come from the environment or env_file
        # when no pipeline sets them, so one .env entry serves every pipeline.
        fallbacks = {**graph.get("env_vars", {}), **self.definition.get("env_vars", {})}
        if not all(k in variables and _ID.fullmatch(str(v)) for k, v in fallbacks.items()):
            raise InputError("SR_PIPELINE: env_vars maps declared variables to environment names")
        if any(variables[k] == "" for k in fallbacks):
            environment = {**self.env_file_values(), **os.environ}
            for name, env_name in fallbacks.items():
                if variables[name] == "":
                    variables[name] = environment.get(env_name, "")
        self.variables = variables
        self.environment = self.definition.get("environment", {})
        if (not isinstance(self.environment, dict) or any(
                not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key)
                or not isinstance(value, str) or "\0" in value
                for key, value in self.environment.items())):
            raise InputError("SR_PIPELINE: environment must map valid names to string values")
        self.skip = self._reasons("skip")
        self.blocked = self._reasons("blocked")
        self.hold = self.definition.get("hold", {})
        if not isinstance(self.hold, dict) or not all(
                isinstance(v, dict) and _ID.fullmatch(str(v.get("pipeline", ""))) for v in self.hold.values()):
            raise InputError("SR_PIPELINE: hold maps a resource class to {pipeline, until}")
        self.aliases = self.definition.get("state_aliases", {})
        # Declared outcomes survive a running supervisor rewriting state.json.
        self.adopted = self.definition.get("adopted", {})
        self.approved = self._reasons("approved")
        if not isinstance(self.adopted, dict) or not all(
                isinstance(v, str) and v for v in self.adopted.values()):
            raise InputError("SR_PIPELINE: adopted maps stage ids to run directories")
        raw = [*graph.get("stages", []), *self.definition.get("stages", [])]
        instruction_canaries = self.definition.get("instruction_canaries", True)
        if type(instruction_canaries) is not bool:
            raise InputError("SR_PIPELINE: instruction_canaries must be boolean")
        if not instruction_canaries:
            raw = _instruction_campaigns_only(raw)
        self.stages = self._stages(raw)
        self.by_id = {stage["id"]: stage for stage in self.stages}
        for name in (*self.skip, *self.blocked):
            if name not in self.by_id and name not in self._bases:
                raise InputError(f"SR_PIPELINE: skip/blocked names unknown stage {name}")
        for name in (*self.adopted, *self.approved):
            if name not in self.by_id:
                raise InputError(f"SR_PIPELINE: adopted/approved names unknown stage {name}")
            if name in self.approved and self.by_id[name].get("manual") is None:
                raise InputError(f"SR_PIPELINE: {name} is not a manual stage")

    # -- definition -----------------------------------------------------------------
    def _path(self, value: Any, label: str) -> Path:
        if not isinstance(value, str) or not value:
            raise InputError(f"SR_PIPELINE: {label} is required")
        path = Path(value)
        return (path if path.is_absolute() else self.repo / path).resolve()

    def env_file_values(self) -> dict[str, str]:
        """``NAME=value`` lines of the declared env_file; never logged."""
        env_file = self.definition.get("env_file")
        if not env_file:
            return {}
        values: dict[str, str] = {}
        for line in self._path(env_file, "env_file").read_text().splitlines():
            name, separator, value = line.strip().partition("=")
            if separator and _ID.fullmatch(name) and not name.startswith("#"):
                values.setdefault(name, value.strip().strip("'\""))
        return values

    def _graph(self, name: Any) -> dict[str, Any]:
        if name is None:
            return {}
        if not isinstance(name, str) or not name:
            raise InputError("SR_PIPELINE: graph must name a shared stage graph")
        path = GRAPHS_ROOT / f"{name}.json" if _ID.fullmatch(name) else self._path(name, "graph")
        graph = _read_json(path)
        if graph.get("schema") != GRAPH_SCHEMA:
            raise InputError("SR_PIPELINE: unsupported graph schema")
        return graph

    def _reasons(self, key: str) -> dict[str, str]:
        value = self.definition.get(key, {})
        if not isinstance(value, dict) or not all(isinstance(v, str) and v for v in value.values()):
            raise InputError(f"SR_PIPELINE: {key} maps stage ids to reasons")
        return dict(value)

    def records(self, name: str, where: Mapping[str, Any] | None = None) -> list[dict[str, Any]]:
        value = self.variables.get(name)
        if not isinstance(value, list) or not all(
                isinstance(r, dict) and _ID.fullmatch(str(r.get("key", ""))) for r in value):
            raise InputError(f"SR_PIPELINE: {name} must be a list of records with keys")
        keys = [r["key"] for r in value]
        if len(set(keys)) != len(keys):
            raise InputError(f"SR_PIPELINE: {name} has duplicate record keys")
        where = where or {}
        # A list in ``where`` admits any of its values.
        return [r for r in value if all(
            r.get(k) in v if isinstance(v, list) else r.get(k) == v for k, v in where.items())]

    def expand_vars(self, text: str, depth: int = 0) -> str:
        """Substitute string variables recursively; leaves dir/repo/runs."""
        if depth > 8:
            raise InputError("SR_PIPELINE: variable expansion is cyclic")

        def replace(match: re.Match[str]) -> str:
            name = match.group(1)
            if name in _BUILTIN:
                return match.group(0)
            if name not in self.variables:
                raise InputError(f"SR_PIPELINE: undefined variable {name}")
            value = self.variables[name]
            if isinstance(value, bool) or not isinstance(value, (str, int)):
                raise InputError(f"SR_PIPELINE: variable {name} is not a scalar")
            return self.expand_vars(str(value), depth + 1)
        return _PLACEHOLDER.sub(replace, text)

    def _arguments(self, command: Sequence[Any]) -> list[str]:
        """Command templates with ``{"each": VAR, "args": [...]}`` groups expanded."""
        result: list[str] = []
        for element in command:
            if isinstance(element, str):
                result.append(element)
                continue
            if not isinstance(element, dict) or not isinstance(element.get("args"), list):
                raise InputError("SR_PIPELINE: command elements are strings or each-groups")
            for record in self.records(element.get("each", ""), element.get("where")):
                if element.get("when") and not record.get(element["when"]):
                    continue
                result.extend(_substitute_items(element["args"], "each", record))
        return result

    def _stages(self, raw: Any) -> list[dict[str, Any]]:
        if not isinstance(raw, list) or not raw:
            raise InputError("SR_PIPELINE: stages must be a non-empty list")
        expanded: list[dict[str, Any]] = []
        self._bases: dict[str, list[str]] = {}
        for template in raw:
            if not isinstance(template, dict) or not _ID.fullmatch(str(template.get("id", ""))):
                raise InputError("SR_PIPELINE: every stage needs a valid id")
            body = {k: v for k, v in template.items() if k not in {"each", "where"}}
            if "each" in template:
                items = [(f"{template['id']}.{record['key']}", _substitute_items(body, "item", record))
                         for record in self.records(template["each"], template.get("where"))]
            else:
                items = [(template["id"], copy.deepcopy(body))]
            self._bases.setdefault(template["id"], [])
            for sid, stage in items:
                stage.update(id=sid, base=template["id"])
                self._bases[template["id"]].append(sid)
                expanded.append(stage)
        ids = [stage["id"] for stage in expanded]
        if len(set(ids)) != len(ids):
            raise InputError("SR_PIPELINE: duplicate stage id")
        known = set(ids)
        for stage in expanded:
            sid = stage["id"]
            after: list[str] = []
            for name in stage.get("after", []):
                if name in known:
                    after.append(name)
                elif self._bases.get(name):
                    after.extend(self._bases[name])
                elif name not in self._bases:  # An empty expansion satisfies trivially.
                    raise InputError(f"SR_PIPELINE: {sid} follows unknown stage {name}")
            manual = stage.get("manual")
            command = stage.get("command")
            if manual is not None:
                if not isinstance(manual, str) or command is not None:
                    raise InputError(f"SR_PIPELINE: manual stage {sid} has instructions, no command")
                stage["argv"] = []
            elif not isinstance(command, list) or not command:
                raise InputError(f"SR_PIPELINE: {sid} command must be a non-empty list")
            else:
                stage["argv"] = self._arguments(command)
            owner = stage.get("dir_of")
            if owner is not None and owner not in after:
                raise InputError(f"SR_PIPELINE: {sid} dir_of must be a dependency")
            if owner is None and manual is None and not _ID.fullmatch(str(stage.get("family", ""))):
                raise InputError(f"SR_PIPELINE: {sid} needs a run family or dir_of")
            gate = stage.get("gate", {})
            if not isinstance(gate, dict):
                raise InputError(f"SR_PIPELINE: {sid} gate must be an object")
            codes = gate.get("exit_codes", [0])
            if not isinstance(codes, list) or not all(type(c) is int for c in codes):
                raise InputError(f"SR_PIPELINE: {sid} exit_codes must be integers")
            for check in gate.get("json", []):
                if (not isinstance(check, dict) or not isinstance(check.get("file"), str)
                        or not isinstance(check.get("field"), str)
                        or not isinstance(check.get("in"), list)):
                    raise InputError(f"SR_PIPELINE: {sid} json gate needs file, field and in")
            files = stage.get("files", {})
            if not isinstance(files, dict):
                raise InputError(f"SR_PIPELINE: {sid} files maps paths to JSON templates")
            resources = stage.get("resources", [])
            if not isinstance(resources, list) or not all(isinstance(r, str) for r in resources):
                raise InputError(f"SR_PIPELINE: {sid} resources must be strings")
            texts = [*stage["argv"], *(c["file"] for c in gate.get("json", [])),
                     *_strings(files), *resources]
            needs: set[str] = set()
            for text in texts:
                for name, _ in _PLACEHOLDER.findall(text):
                    if name not in _BUILTIN and self.variables.get(name) == "":
                        needs.add(name)
                for name, ref in _PLACEHOLDER.findall(self._expand_for_check(text, files)):
                    if name == "dir" and ref and ref != sid:
                        if ref not in known:
                            raise InputError(f"SR_PIPELINE: {sid} references unknown stage {ref}")
                        if ref not in after:
                            after.append(ref)  # Reading a stage's output depends on it.
            stage["after"] = after
            stage["needs"] = sorted(needs)
        self._check_acyclic(expanded)
        return expanded

    def _expand_for_check(self, text: str, files: Mapping[str, Any]) -> str:
        # Non-scalar variables appear only as whole-string JSON values in files.
        match = _PLACEHOLDER.fullmatch(text)
        if match and match.group(1) not in _BUILTIN and not isinstance(
                self.variables.get(match.group(1)), (str, int)):
            if match.group(1) not in self.variables:
                raise InputError(f"SR_PIPELINE: undefined variable {match.group(1)}")
            return " ".join(_strings(self.variables[match.group(1)]))
        return self.expand_vars(text)

    @staticmethod
    def _check_acyclic(stages: list[dict[str, Any]]) -> None:
        state: dict[str, int] = {}
        by_id = {stage["id"]: stage for stage in stages}

        def visit(sid: str) -> None:
            if state.get(sid) == 2:
                return
            if state.get(sid) == 1:
                raise InputError(f"SR_PIPELINE: dependency cycle through {sid}")
            state[sid] = 1
            for dep in by_id[sid]["after"]:
                visit(dep)
            state[sid] = 2
        for stage in stages:
            visit(stage["id"])

    def dependents(self, stage_id: str) -> list[str]:
        """``stage_id`` and every stage that transitively follows it."""
        affected = {stage_id}
        changed = True
        while changed:
            changed = False
            for stage in self.stages:
                if stage["id"] not in affected and (
                        affected.intersection(stage["after"]) or stage.get("dir_of") in affected):
                    affected.add(stage["id"])
                    changed = True
        return [stage["id"] for stage in self.stages if stage["id"] in affected]

    def dir_owner(self, stage_id: str) -> str:
        while self.by_id[stage_id].get("dir_of"):
            stage_id = self.by_id[stage_id]["dir_of"]
        return stage_id

    def render(self, text: str, state: Mapping[str, Any], stage_id: str,
               directory: Path | None) -> str:
        def replace(match: re.Match[str]) -> str:
            name, ref = match.group(1), match.group(2)
            if name == "repo":
                return str(self.repo)
            if name == "runs":
                return str(self.runs_root)
            if name == "dir":
                if not ref or ref == stage_id:
                    if directory is None:
                        raise InputError(f"SR_PIPELINE: {stage_id} has no run directory")
                    return str(directory)
                record = state["stages"].get(ref, {})
                if record.get("status") != "passed" or not record.get("dir"):
                    raise InputError(f"SR_PIPELINE: {stage_id} needs passed stage {ref}")
                return record["dir"]
            return match.group(0)
        return _PLACEHOLDER.sub(replace, self.expand_vars(text))

    def render_json(self, value: Any, state: Mapping[str, Any], stage_id: str,
                    directory: Path) -> Any:
        """Render a ``files`` template: ``$each``/``$item``, ``$int``, ``$merge``."""
        if isinstance(value, str):
            match = _PLACEHOLDER.fullmatch(value)
            if match and match.group(1) not in _BUILTIN and not isinstance(
                    self.variables.get(match.group(1)), str):
                return self.render_json(copy.deepcopy(self.variables[match.group(1)]),
                                        state, stage_id, directory)
            return self.render(value, state, stage_id, directory)
        if isinstance(value, list):
            return [self.render_json(item, state, stage_id, directory) for item in value]
        if not isinstance(value, dict):
            return value
        if "$each" in value:
            records = self.records(value["$each"], value.get("$where"))
            if "$key" in value:  # An object keyed per record instead of a list.
                return {self.render(_substitute_items(value["$key"], "each", record), state, stage_id, directory):
                        self.render_json(_substitute_items(value["$item"], "each", record),
                                         state, stage_id, directory)
                        for record in records}
            return [self.render_json(_substitute_items(value["$item"], "each", record),
                                     state, stage_id, directory)
                    for record in records]
        if "$int" in value:
            return int(self.render(value["$int"], state, stage_id, directory), 0)
        if "$merge" in value:
            merged: dict[str, Any] = {}
            for part in value["$merge"]:
                rendered = self.render_json(part, state, stage_id, directory)
                if not isinstance(rendered, dict):
                    raise InputError(f"SR_PIPELINE: {stage_id} $merge needs objects")
                merged.update(rendered)
            return merged
        return {key: self.render_json(child, state, stage_id, directory) for key, child in value.items()}

    # -- state ----------------------------------------------------------------------
    @property
    def state_path(self) -> Path:
        return self.directory / "state.json"

    def load_state(self) -> dict[str, Any]:
        state = _read_json(self.state_path) if self.state_path.exists() else {
            "schema": STATE_SCHEMA, "pipeline": self.id, "status": "idle", "stages": {}}
        for new, old in self.aliases.items():  # Renamed stages keep their history.
            if new not in state["stages"] and old in state["stages"]:
                state["stages"][new] = copy.deepcopy(state["stages"][old])
        for stage in self.stages:
            record = state["stages"].setdefault(stage["id"], {"status": "pending", "attempts": []})
            record.setdefault("attempts", [])
            if record.get("status") not in STAGE_STATUSES:
                record["status"] = "pending"
            sid = stage["id"]
            if record["status"] == "pending" and not record["attempts"]:
                if sid in self.adopted:  # The gate is re-checked before the supervisor relies on it.
                    run = self._path(self.adopted[sid], f"adopted {sid}")
                    record.update(status="passed", dir=str(run), attempts=[{
                        "attempt": 1, "dir": str(run), "adopted": True, "declared": True,
                        "gate": {"decision": "PASS", "detail": "declared adoption"}, "result": ""}])
                elif sid in self.approved:
                    record.update(status="passed", attempts=[{
                        "attempt": 1, "approved": True, "declared": True, "result": self.approved[sid],
                        "gate": {"decision": "PASS", "detail": "approved"}}])
        return state

    def verify_declared(self, state: dict[str, Any]) -> None:
        """Declared adoptions must still pass their gates."""
        for sid in self.adopted:
            record = state["stages"][sid]
            last = record["attempts"][-1] if record["attempts"] else {}
            if record["status"] == "passed" and last.get("declared") and not last.get("verified"):
                gate = evaluate_gate(self, self.by_id[sid], state, Path(record["dir"]), None)
                if gate["decision"] != "PASS":
                    record["status"] = "failed"
                last.update(gate=gate, verified=True)

    def save_state(self, state: dict[str, Any]) -> None:
        state["updated_at"] = _now()
        _write_json(self.state_path, state)

    def lock(self, *, blocking: bool = False):
        handle = open(self.directory / "supervisor.lock", "a+")
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | (0 if blocking else fcntl.LOCK_NB))
        except BlockingIOError:
            handle.close()
            raise InputError(f"SR_PIPELINE: {self.id} supervisor is running") from None
        return handle

    def supervisor_running(self) -> bool:
        try:
            self.lock().close()
            return False
        except InputError:
            return True

    def queued_pid(self) -> int | None:
        path = self.directory / "queued.json"
        try:
            pid = _read_json(path).get("pid")
        except (OSError, ValueError, InputError):
            return None
        return pid if _pid_alive(pid) else None

    def effective(self, state: Mapping[str, Any]) -> dict[str, tuple[str, str]]:
        """Display status and reason per stage, including skipped/blocked/manual."""
        result: dict[str, tuple[str, str]] = {}
        root: dict[str, str] = {}
        for stage in self._ordered():
            sid, base = stage["id"], stage["base"]
            status = state["stages"][sid]["status"]
            reason = ""
            declared_skip = self.skip.get(sid) or self.skip.get(base)
            declared_block = (self.blocked.get(sid) or self.blocked.get(base) or stage.get("blocked")
                              or (f"needs {', '.join(stage['needs'])}" if stage["needs"] else ""))
            if status in {"running", "failed"}:
                pass
            elif declared_skip:
                status, reason = "skipped", declared_skip
            elif status == "passed":
                pass
            elif declared_block:
                status, reason = "blocked", declared_block
            else:
                upstream = [dep for dep in stage["after"] if result[dep][0] in {"blocked", "manual"}]
                if upstream:  # Name the root blocker, not the nearest blocked stage.
                    root[sid] = root.get(upstream[0], upstream[0])
                    status, reason = "blocked", f"waits on {root[sid]}: {result[root[sid]][1]}"
                elif stage.get("manual") is not None:
                    status, reason = "manual", stage["manual"]
            result[sid] = (status, reason)
        return result

    def _ordered(self, later: set[str] | frozenset[str] = frozenset()) -> list[dict[str, Any]]:
        """Dependency order; stages in ``later`` sink as far as their dependents allow."""
        order: list[dict[str, Any]] = []
        placed: set[str] = set()
        pending = list(self.stages)
        while pending:
            ready = [stage for stage in pending if all(dep in placed for dep in stage["after"])]
            stage = next((item for item in ready if item["id"] not in later), ready[0])
            order.append(stage)
            placed.add(stage["id"])
            pending.remove(stage)
        return order

    def display_order(self, effective: Mapping[str, tuple[str, str]]) -> list[dict[str, Any]]:
        """Runnable work first; blocked/skipped branches after it."""
        return self._ordered({sid for sid, (status, _) in effective.items()
                              if status in {"blocked", "skipped"}})

    def ready_stages(self, state: Mapping[str, Any]) -> list[dict[str, Any]]:
        statuses = self.effective(state)
        if any(status == "failed" for status, _ in statuses.values()):
            return []
        return [stage for stage in self._ordered()
                if statuses[stage["id"]][0] in {"pending", "interrupted"}
                and stage.get("manual") is None
                and all(statuses[dep][0] in SATISFIED for dep in stage["after"])]

    def summary_status(self, state: Mapping[str, Any]) -> str:
        statuses = [status for status, _ in self.effective(state).values()]
        if "failed" in statuses:
            return "failed"
        if all(status in SATISFIED for status in statuses):
            return "complete"
        if all(status in {*SATISFIED, "blocked", "manual"} for status in statuses):
            return "blocked"
        recorded = state.get("status", "idle")  # A definition may have grown since.
        return "idle" if recorded in {"complete", "blocked"} else recorded


# -- gate -------------------------------------------------------------------------------
def _field(document: Any, dotted: str) -> Any:
    for part in dotted.split("."):
        if not isinstance(document, dict) or part not in document:
            return None
        document = document[part]
    return document


def evaluate_gate(pipeline: Pipeline, stage: Mapping[str, Any], state: Mapping[str, Any],
                  directory: Path, exit_code: int | None) -> dict[str, Any]:
    """Exit code plus declared JSON decisions; any missing fact fails closed."""
    gate = stage.get("gate", {})
    codes = gate.get("exit_codes", [0])
    if exit_code is not None and exit_code not in codes:
        return {"decision": "FAIL", "detail": f"exit code {exit_code}"}
    checks = []
    for check in gate.get("json", []):
        path = Path(pipeline.render(check["file"], state, stage["id"], directory))
        try:
            value = _field(_read_json(path), check["field"])
        except (OSError, ValueError, InputError):
            if not path.exists():
                from .sr_pipeline_recovery import canonical_gate_fallback
                recovered = canonical_gate_fallback(stage, directory, path)
                if recovered is not None:
                    checks.append(recovered['detail'])
                    continue
            return {"decision": "FAIL", "detail": f"{path.name} is missing or invalid"}
        if value not in check["in"]:
            return {"decision": "FAIL", "detail": f"{check['field']}={value}"}
        checks.append(f"{check['field']}={value}")
    return {"decision": "PASS", "detail": ", ".join(checks) or f"exit code {exit_code}"}


def log_tail(path: Path | None, lines: int = 6) -> list[str]:
    """Last log lines for display; long hex identities are elided."""
    if path is None or not path.is_file():
        return []
    with path.open("rb") as handle:
        handle.seek(max(0, path.stat().st_size - _LOG_TAIL_BYTES))
        text = handle.read().decode("utf-8", "replace")
    text = text.replace("\r", "\n")
    rows = [_LONG_HEX.sub("…", row.strip())[:400] for row in text.splitlines() if row.strip()]
    return rows[-lines:]


# -- resources and holds ----------------------------------------------------------------
def _resource_path(pipeline: Pipeline, name: str) -> Path:
    directory = pipeline.directory.parent / ".locks"
    directory.mkdir(exist_ok=True)
    return directory / (re.sub(r"[^A-Za-z0-9_.-]+", "_", name) + ".lock")


def _acquire(pipeline: Pipeline, names: Sequence[str], stage_id: str) -> list[Any] | str:
    """Take every resource lock or none; returns the handles or the busy resource."""
    handles = []
    for name in names:
        path = _resource_path(pipeline, name)
        handle = open(path, "a+")
        try:
            fcntl.flock(handle, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            handle.seek(0)
            holder = handle.read().strip() or "another pipeline"
            handle.close()
            for held in handles:
                held.close()
            return f"{name} is in use by {holder}"
        handle.seek(0)
        handle.truncate()
        handle.write(f"{pipeline.id}/{stage_id}")
        handle.flush()
        handles.append(handle)
    return handles


def _release(handles: Sequence[Any]) -> None:
    for handle in handles:
        handle.seek(0)
        handle.truncate()
        handle.close()


def hold_state(pipeline: Pipeline, resource_class: str) -> tuple[str, str]:
    """Live state of one hold rule: ``released``, ``wait`` or ``held``."""
    rule = pipeline.hold[resource_class]
    other_id = rule["pipeline"]
    until = rule.get("until", list(HOLD_SUCCESS))
    try:
        other = Pipeline(pipeline.directory.parent / other_id)
        other_state = other.load_state()
        status = other.summary_status(other_state)
        active = other.supervisor_running() or other.queued_pid() is not None
    except (InputError, OSError, ValueError) as error:
        return "held", f"{other_id} is unreadable: {error}"
    if status in until:
        return "released", f"{other_id} finished ({status})"
    if active:
        current = other_state.get("current_stage")
        return "wait", f"waiting for {other_id} to finish" + (f" (now at {current})" if current else "")
    failed = [item["stage"] for item in blockers(other, other_state) if item["status"] == "failed"]
    if failed:
        return "held", f"{other_id} stopped: its stage {failed[0]} failed (restart it in {other_id})"
    return "held", f"{other_id} is not running and has not finished ({status}); start it to release this hold"


def _hold(pipeline: Pipeline, stage: Mapping[str, Any]) -> tuple[str, str]:
    """``ok``, ``wait`` (awaited pipeline still active) or ``held`` (it did not succeed)."""
    for resource in stage.get("resources", []):
        resource_class = pipeline.expand_vars(resource).split(":", 1)[0]
        if resource_class not in pipeline.hold:
            continue
        state, detail = hold_state(pipeline, resource_class)
        if state != "released":
            return state, detail
    return "ok", ""


# -- supervisor -------------------------------------------------------------------------
class _StopRequest:
    """Set by SIGTERM/SIGINT; the running stage's process group is signalled once."""

    def __init__(self) -> None:
        self.requested = False
        self.forwarded = False

    def __call__(self, _signal: int, _frame: Any) -> None:
        self.requested = True

    def sleep(self, seconds: float) -> None:
        end = time.monotonic() + seconds
        while not self.requested and time.monotonic() < end:
            time.sleep(0.5)


def _child_environment(pipeline: Pipeline) -> dict[str, str]:
    environment = dict(os.environ)
    environment.setdefault("PYTHONPATH", str(pipeline.repo / "src"))
    environment.setdefault("PYTHONUNBUFFERED", "1")  # Live log tails.
    for name, value in pipeline.env_file_values().items():  # Children only; never logged.
        environment.setdefault(name, value)
    # Explicit pipeline settings outrank stale values inherited by the WebUI
    # or agent session, especially another campaign's temporary directory.
    environment.update(pipeline.environment)
    return environment


def _progress_context(pipeline: Pipeline, stage_index: int, title: str) -> Path:
    context = pipeline.directory / "progress-context.json"
    _write_json(context, {
        "campaign": f"sr-pipeline-{pipeline.id}", "task": title,
        "completed_stages": stage_index, "total_stages": len(pipeline.stages),
        "stage_started_at": time.monotonic(),
        "event_path": str(pipeline.directory / "progress-event.json"),
    })
    return context


def _run_stage(pipeline: Pipeline, state: dict[str, Any], stage: Mapping[str, Any],
               reporter: ProgressReporter | None, stopping: _StopRequest) -> str:
    sid = stage["id"]
    record = state["stages"][sid]
    if stage.get("dir_of"):
        directory = Path(state["stages"][pipeline.dir_owner(sid)]["dir"])
    else:
        directory = reserve_run_directory(pipeline.runs_root, pipeline.expand_vars(stage["family"]))
    log = directory.parent / f"{directory.name}.{sid}.log"
    command = [pipeline.render(item, state, sid, directory) for item in stage["argv"]]
    for target, template in stage.get("files", {}).items():
        path = Path(pipeline.render(target, state, sid, directory))
        path.parent.mkdir(parents=True, exist_ok=True)
        _write_json(path, pipeline.render_json(template, state, sid, directory))
    attempt = {"attempt": len(record["attempts"]) + 1, "dir": str(directory),
               "log": str(log), "started_at": _now()}
    index = sum(1 for status, _ in pipeline.effective(state).values() if status in SATISFIED)
    title = stage.get("title", sid)
    context = _progress_context(pipeline, index, title)
    environment = _child_environment(pipeline)
    environment["ARMPORT_PROGRESS_CONTEXT"] = str(context)
    with log.open("ab") as output:
        child = subprocess.Popen(command, cwd=pipeline.repo, env=environment, stdout=output,
                                 stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                                 start_new_session=True)
    attempt["pid"] = child.pid
    record.update(status="running", dir=str(directory), current=attempt)
    state.update(status="running", current_stage=sid)
    state.pop("waiting", None)
    pipeline.save_state(state)
    if reporter:
        reporter.report(stage=f"{pipeline.id}: {title}", phase="running",
                        progress=0, total_progress_all_tasks=100 * index / len(pipeline.stages))
    while True:
        try:
            code = child.wait(timeout=1)
            break
        except subprocess.TimeoutExpired:
            if stopping.requested and not stopping.forwarded:
                stopping.forwarded = True
                try:
                    os.killpg(child.pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
    attempt.update(ended_at=_now(), exit_code=code)
    attempt.pop("pid", None)
    if stopping.requested:
        attempt["gate"] = {"decision": "INTERRUPTED", "detail": "stopped by request"}
        status = "interrupted"
    else:
        attempt["gate"] = evaluate_gate(pipeline, stage, state, directory, code)
        status = "passed" if attempt["gate"]["decision"] == "PASS" else "failed"
    attempt["result"] = (log_tail(log, 1) or [""])[0]
    record["attempts"].append(attempt)
    record.pop("current", None)
    record["status"] = status
    pipeline.save_state(state)
    if reporter:
        phase = "complete" if status == "passed" else f"STOP: {attempt['gate']['detail']}"
        values = {"stage": f"{pipeline.id}: {title}", "phase": phase,
                  "total_progress_all_tasks": 100 * (index + (status == "passed")) / len(pipeline.stages)}
        if status == "passed":
            values["progress"] = 100
        reporter.report(**values)
    return status


def _wait_and_take_over(pipeline: Pipeline, stopping: _StopRequest, arguments: list[str]) -> None:
    """Queued start: wait for the current supervisor to exit, then re-execute.

    The fresh interpreter runs the current code and definition; the queue
    marker (same pid) stays until it owns the lock, so holds never observe a gap.
    """
    marker = pipeline.directory / "queued.json"
    _write_json(marker, {"pid": os.getpid(), "since": _now()})
    while pipeline.supervisor_running():
        if stopping.requested:
            marker.unlink(missing_ok=True)
            return
        stopping.sleep(2)
    os.execv(sys.executable, [sys.executable, "-m", "armport.sr_pipeline", "supervise",
                              str(pipeline.directory), *arguments])


def supervise(directory: Path, *, through: str | None = None, progress: bool = True,
              queue: bool = False) -> str:
    """Run ready stages until complete, failed, held, stopped or past ``through``."""
    pipeline = Pipeline(directory)
    if through is not None and through not in pipeline.by_id:
        raise InputError(f"SR_PIPELINE: unknown stage {through}")
    stopping = _StopRequest()
    previous = {s: signal.signal(s, stopping) for s in (signal.SIGTERM, signal.SIGINT)}
    handle = None
    try:
        if queue:
            arguments = (["--through", through] if through else []) + ([] if progress else ["--no-progress"])
            _wait_and_take_over(pipeline, stopping, arguments)
            return "stopped"
        handle = pipeline.lock()
        marker = pipeline.directory / "queued.json"
        if pipeline.queued_pid() == os.getpid():
            marker.unlink(missing_ok=True)
        reporter = ProgressReporter(script_name=f"sr-pipeline-{pipeline.id}",
                                    server=pipeline.definition.get("progress_server")) if progress else None
        state = pipeline.load_state()
        if state.get('qualification_attachment', {}).get('active'):
            from .sr_pipeline_recovery import supervise_attachment
            state['supervisor'] = dict(pid=os.getpid(), host=socket.gethostname(), started_at=_now(), through=through)
            return supervise_attachment(pipeline, state, reporter, stopping)
        for record in state["stages"].values():  # A previous supervisor died mid-stage.
            if record["status"] == "running":
                current = record.pop("current", {})
                current.update(ended_at=_now(), gate={
                    "decision": "INTERRUPTED", "detail": "supervisor exited during stage"})
                record["attempts"].append(current)
                record["status"] = "interrupted"
        for stage in pipeline.stages:
            record = state["stages"][stage["id"]]
            if stage.get("dir_of") and record["status"] == "interrupted":
                from .sr_pipeline_recovery import qualification_command
                _requeue(pipeline, state, stage["id"], keep_owner=qualification_command(stage))
        pipeline.verify_declared(state)
        state["supervisor"] = {"pid": os.getpid(), "host": socket.gethostname(),
                               "started_at": _now(), "through": through}
        state.pop("stop_reason", None)
        state.pop("waiting", None)
        pipeline.save_state(state)
        while True:
            if stopping.requested:
                state.update(status="stopped", stop_reason="stopped by request")
                break
            ready = pipeline.ready_stages(state)
            if not ready:
                status = pipeline.summary_status(state)
                failed = [sid for sid, (s, _) in pipeline.effective(state).items() if s == "failed"]
                if failed:
                    state.update(status="failed", stop_reason=f"gate failed: {failed[0]}")
                elif status in {"complete", "blocked"}:
                    state.update(status=status, stop_reason=None if status == "complete"
                                 else "remaining stages are blocked or need approval")
                else:
                    state.update(status="idle", stop_reason="no stage is ready")
                break
            chosen, handles, waiting, held = None, [], {}, {}
            for stage in ready:
                decision, reason = _hold(pipeline, stage)
                if decision != "ok":
                    (waiting if decision == "wait" else held)[stage["id"]] = reason
                    continue
                taken = _acquire(pipeline, [pipeline.expand_vars(r) for r in stage.get("resources", [])],
                                 stage["id"])
                if isinstance(taken, str):
                    waiting[stage["id"]] = taken
                    continue
                chosen, handles = stage, taken
                break
            if chosen is None:
                if waiting:
                    if state.get("waiting") != waiting or state.get("status") != "waiting":
                        state.update(status="waiting", waiting=waiting, held=held)
                        pipeline.save_state(state)
                    stopping.sleep(_WAIT_SECONDS)
                    continue
                first = next(iter(held))
                state.update(status="held", held=held, stop_reason=f"{first}: {held[first]}")
                break
            state.pop("held", None)
            if chosen.get("dir_of") and state["stages"][pipeline.dir_owner(chosen["id"])]["status"] != "passed":
                _release(handles)
                raise InputError(f"SR_PIPELINE: {chosen['id']} owner has not passed")
            try:
                status = _run_stage(pipeline, state, chosen, reporter, stopping)
            finally:
                _release(handles)
            if status == "interrupted":
                state.update(status="stopped", stop_reason=f"stopped during {chosen['id']}")
                break
            if status == "failed":
                state.update(status="failed", stop_reason=f"gate failed: {chosen['id']}")
                break
            if chosen["id"] == through:
                state.update(status="idle", stop_reason=f"stopped after --through {through}")
                break
        state.pop("current_stage", None)
        state.pop("waiting", None)
        state["supervisor"]["ended_at"] = _now()
        pipeline.save_state(state)
        if not stopping.requested:
            _consolidate_storage(pipeline, state)
        return state["status"]
    finally:
        for number, previous_handler in previous.items():
            signal.signal(number, previous_handler)
        if handle is not None:
            handle.close()


def frozen_run_directories(pipeline: Pipeline, state: Mapping[str, Any]) -> list[Path]:
    """Recorded run directories that no unfinished stage can write again.

    A stage that has not passed may still resume in its own directory, and a
    ``dir_of`` stage writes into its owner's, even after passing (keep-owner
    retries); those stay open. Superseded versions and passed private
    namespaces are frozen.
    """
    effective = pipeline.effective(state)
    recorded: set[Path] = set()
    open_dirs: set[Path] = set()
    for stage in pipeline.stages:
        record = state["stages"].get(stage["id"], {})
        for attempt in record.get("attempts", []):
            if attempt.get("dir"):
                recorded.add(Path(attempt["dir"]).resolve())
        if stage.get("dir_of"):
            directory = state["stages"].get(pipeline.dir_owner(stage["id"]), {}).get("dir")
            if directory:
                open_dirs.add(Path(directory).resolve())
        if effective[stage["id"]][0] in SATISFIED:
            continue
        for sid in (stage["id"], pipeline.dir_owner(stage["id"])):
            directory = state["stages"].get(sid, {}).get("dir")
            if directory:
                open_dirs.add(Path(directory).resolve())
        for attempt in record.get("attempts", [])[-1:]:
            if attempt.get("dir"):
                open_dirs.add(Path(attempt["dir"]).resolve())
    frozen = sorted(path for path in recorded - open_dirs if path.is_dir())
    blocked = [path for path in frozen
               if any(other == path or other in path.parents or path in other.parents
                      for other in open_dirs)]
    frozen = [path for path in frozen if path not in blocked]
    return [path for path in frozen if not any(other in path.parents for other in frozen)]


def _consolidate_storage(pipeline: Pipeline, state: Mapping[str, Any]) -> None:
    """Share identical bytes across this pipeline's frozen run directories.

    Runs only between stages (nothing of this pipeline is executing), so no
    stage can observe the inode swap. Paths and bytes never change; failures
    are reported and never alter the pipeline status.
    """
    if pipeline.definition.get("consolidate_storage", True) is False:
        return
    roots = frozen_run_directories(pipeline, state)
    if not roots:
        return
    command = [sys.executable, str(REPO_ROOT / "tools" / "sr_storage_consolidate.py"),
               "--minimum-bytes", "1", "--apply"]
    for root in roots:
        command += ["--frozen-root", str(root)]
    try:
        result = subprocess.run(command, cwd=pipeline.repo, capture_output=True, text=True,
                                timeout=_STORAGE_SECONDS, check=False)
    except subprocess.TimeoutExpired:
        print(f"sr-pipeline storage=TIMEOUT roots={len(roots)}", flush=True)
        return
    summary = (result.stdout.strip().splitlines() or [""])[-1]
    if result.returncode:
        error = (result.stderr.strip().splitlines() or ["unknown error"])[-1]
        print(f"sr-pipeline storage=SKIPPED roots={len(roots)} error={error}", flush=True)
    else:
        print(f"sr-pipeline storage=PASS roots={len(roots)} {summary}", flush=True)


def blockers(pipeline: Pipeline, state: Mapping[str, Any]) -> list[dict[str, str]]:
    """Root causes when nothing can run: failed gates, blocked or manual stages."""
    effective = pipeline.effective(state)
    result = [{"stage": sid, "status": status, "reason": reason or "gate failed; restart it"}
              for sid, (status, reason) in effective.items()
              if status == "failed" or status == "manual"
              or (status == "blocked" and not reason.startswith("waits on "))]
    return sorted(result, key=lambda item: item["status"] != "failed")  # Failures first.


# -- operator commands ------------------------------------------------------------------
def start(directory: Path, *, through: str | None = None, queue: bool = False) -> int:
    """Launch a detached supervisor; returns its pid.

    With ``queue`` the supervisor waits for the running one to exit and then
    continues under the (possibly updated) definition.
    """
    pipeline = Pipeline(directory)
    running = pipeline.supervisor_running()
    if running and not queue:
        raise InputError(f"SR_PIPELINE: {pipeline.id} supervisor is running")
    if pipeline.queued_pid() is not None:
        raise InputError(f"SR_PIPELINE: {pipeline.id} already has a queued supervisor")
    if through is not None and through not in pipeline.by_id:
        raise InputError(f"SR_PIPELINE: unknown stage {through}")
    if not running:
        state = pipeline.load_state()
        if not pipeline.ready_stages(state) and not state.get('qualification_attachment', {}).get('active'):
            causes = blockers(pipeline, state)
            detail = "; ".join(f"{c['stage']} ({c['reason']})" for c in causes[:3]) or "everything passed"
            raise InputError(f"SR_PIPELINE: nothing to run in {pipeline.id}: {detail}")
    command = [sys.executable, "-m", "armport.sr_pipeline", "supervise", str(pipeline.directory)]
    if through:
        command += ["--through", through]
    if queue and running:
        command.append("--queue")
    environment = dict(os.environ)
    environment["PYTHONPATH"] = os.pathsep.join(
        filter(None, [str(REPO_ROOT / "src"), environment.get("PYTHONPATH")]))
    log = pipeline.directory / "supervisor.log"
    # The launcher spawns the supervisor in its own session and exits, so the
    # supervisor is never a child (or zombie) of a long-lived caller.
    launcher = subprocess.run(
        [sys.executable, "-c", _LAUNCHER, str(log), str(pipeline.repo), *command],
        env=environment, capture_output=True, text=True, timeout=30, check=False)
    if launcher.returncode or not launcher.stdout.strip().isdigit():
        raise InputError(f"SR_PIPELINE: supervisor launch failed; see {pipeline.id}/supervisor.log")
    pid = int(launcher.stdout.strip())
    for _ in range(50):  # Wait until the supervisor owns the lock or its queue slot.
        if (pipeline.queued_pid() == pid if queue and running else pipeline.supervisor_running()) \
                or not _pid_alive(pid):
            break
        time.sleep(0.1)
    return pid


_LAUNCHER = """import subprocess, sys
with open(sys.argv[1], 'ab') as log:
    child = subprocess.Popen(sys.argv[3:], cwd=sys.argv[2], stdout=log, stderr=subprocess.STDOUT,
                             stdin=subprocess.DEVNULL, start_new_session=True)
print(child.pid)
"""


def stop(directory: Path) -> bool:
    """Stop the running supervisor and any queued one."""
    pipeline = Pipeline(directory)
    state = pipeline.load_state()
    stopped = False
    queued = pipeline.queued_pid()
    if queued is not None:
        os.kill(queued, signal.SIGTERM)
        stopped = True
    pid = (state.get("supervisor") or {}).get("pid")
    if pipeline.supervisor_running() and _pid_alive(pid):
        os.kill(pid, signal.SIGTERM)
        stopped = True
    return stopped


def _requeue(pipeline: Pipeline, state: dict[str, Any], stage_id: str, *,
             keep_owner: bool = False) -> list[str]:
    affected = pipeline.dependents(stage_id if keep_owner else pipeline.dir_owner(stage_id))
    for sid in affected:
        record = state["stages"][sid]
        record["status"] = "pending"
        record.pop("dir", None)
        record.pop("current", None)
    return affected


def restart(directory: Path, stage_id: str, *, keep_owner: bool = False) -> list[str]:
    """Re-queue a stage (from its directory owner) and every dependent stage.

    ``keep_owner`` retries a shared-namespace stage inside its passed owner's
    directory; the owner's own run record is untouched. The stage's tool must
    accept a retry there (failed artifacts moved aside by the operator).
    Canonical qualification stages retain their passed construction by default;
    their executor checks completed gates and exact checkpoints in that run.
    """
    pipeline = Pipeline(directory)
    if stage_id not in pipeline.by_id:
        raise InputError(f"SR_PIPELINE: unknown stage {stage_id}")
    with pipeline.lock():
        state = pipeline.load_state()
        from .sr_pipeline_recovery import qualification_command
        owner = pipeline.dir_owner(stage_id)
        if (owner != stage_id and qualification_command(pipeline.by_id[stage_id])
                and state['stages'][owner]['status'] == 'passed'):
            keep_owner = True
        if keep_owner:
            owner = pipeline.dir_owner(stage_id)
            if owner == stage_id:
                raise InputError(f"SR_PIPELINE: {stage_id} owns its directory; nothing to keep")
            if state["stages"][owner]["status"] != "passed":
                raise InputError(f"SR_PIPELINE: {stage_id} owner {owner} has not passed")
        affected = _requeue(pipeline, state, stage_id, keep_owner=keep_owner)
        state.update(status="idle", stop_reason=f"restart requested from {affected[0]}")
        pipeline.save_state(state)
    return affected


def _satisfied_dependencies(pipeline: Pipeline, state: Mapping[str, Any], stage: Mapping[str, Any]) -> bool:
    statuses = pipeline.effective(state)
    return all(statuses[dep][0] in SATISFIED for dep in stage["after"])


def adopt(directory: Path, stage_id: str, run: Path, *, log: Path | None = None,
          source_run: Path | None = None) -> dict[str, Any]:
    """Record an existing run as a stage result after its declared gate passes."""
    pipeline = Pipeline(directory)
    stage = pipeline.by_id.get(stage_id)
    if stage is None:
        raise InputError(f"SR_PIPELINE: unknown stage {stage_id}")
    with pipeline.lock():
        state = pipeline.load_state()
        if not _satisfied_dependencies(pipeline, state, stage):
            raise InputError(f"SR_PIPELINE: {stage_id} dependencies have not passed")
        run = run.resolve()
        if stage.get("dir_of"):
            owner = state["stages"][pipeline.dir_owner(stage_id)].get("dir")
            if owner != str(run):
                raise InputError(f"SR_PIPELINE: {stage_id} must adopt its owner's directory")
        if not run.is_dir():
            raise InputError(f"SR_PIPELINE: {run} is not a run directory")
        gate = evaluate_gate(pipeline, stage, state, run, None)
        if gate["decision"] != "PASS":
            raise InputError(f"SR_PIPELINE: adopted run fails its gate: {gate['detail']}")
        record = state["stages"][stage_id]
        attempt = {"attempt": len(record["attempts"]) + 1, "dir": str(run), "adopted": True,
                   "ended_at": _now(), "gate": gate, "log": str(log) if log else None,
                   "result": (log_tail(log, 1) or [""])[0] if log else ""}
        if source_run is not None:
            attempt["source_run"] = str(source_run.resolve())
        record["attempts"].append(attempt)
        record.update(status="passed", dir=str(run))
        pipeline.save_state(state)
        return attempt


def approve(directory: Path, stage_id: str, note: str) -> dict[str, Any]:
    """Record the operator's confirmation for a manual stage."""
    pipeline = Pipeline(directory)
    stage = pipeline.by_id.get(stage_id)
    if stage is None or stage.get("manual") is None:
        raise InputError(f"SR_PIPELINE: {stage_id} is not a manual stage")
    if not note.strip():
        raise InputError("SR_PIPELINE: approval needs a note")
    with pipeline.lock():
        state = pipeline.load_state()
        if not _satisfied_dependencies(pipeline, state, stage):
            raise InputError(f"SR_PIPELINE: {stage_id} dependencies have not passed")
        record = state["stages"][stage_id]
        attempt = {"attempt": len(record["attempts"]) + 1, "approved": True, "ended_at": _now(),
                   "gate": {"decision": "PASS", "detail": "approved"}, "result": note.strip()[:400]}
        record["attempts"].append(attempt)
        record["status"] = "passed"
        pipeline.save_state(state)
        return attempt


def _reused_timing(record: Mapping[str, Any], attempt: Mapping[str, Any] | None,
                   sources: dict[str, str | None]) -> Mapping[str, Any] | None:
    """Resolve measured timing only through explicit reuse provenance.

    Unknown external adoptions stay untimed. Never borrow a different run's
    duration just because it is the most recent success for the same stage.
    """
    seen = set()
    while attempt and attempt.get("adopted"):
        run = attempt.get("dir")
        if not run or run in seen:
            return None
        seen.add(run)
        source = attempt.get("source_run")
        if not source:
            if run not in sources:
                try:
                    value = _read_json(Path(run) / "execution-resume.json").get("source")
                    sources[run] = value if isinstance(value, str) else None
                except (OSError, ValueError, InputError):
                    sources[run] = None
            source = sources[run]
        if not source:
            return None
        attempt = next((item for item in reversed(record["attempts"])
                        if item.get("dir") == source
                        and (item.get("gate") or {}).get("decision") == "PASS"), None)
    if (attempt and not attempt.get("approved") and attempt.get("started_at")
            and attempt.get("ended_at")):
        return attempt
    return None


def snapshot(directory: Path, *, log_lines: int = 6) -> dict[str, Any]:
    """Display document for status/UI. Omits environment values and hashes."""
    pipeline = Pipeline(directory)
    state = pipeline.load_state()
    running = pipeline.supervisor_running()
    queued = pipeline.queued_pid() is not None
    status = state.get("status", "idle")
    if running:
        status = status if status in {"running", "waiting"} else "running"
    else:
        status = pipeline.summary_status(state)
        if status in {"running", "waiting"}:
            status = "interrupted"
    event = None
    event_path = pipeline.directory / "progress-event.json"
    if running and event_path.is_file():
        try:
            event = _read_json(event_path).get("event")
        except (OSError, ValueError, InputError):
            event = None
    effective = pipeline.effective(state)
    waiting = (state.get("waiting") or {}) if running else {}
    held = state.get("held") or {}
    stages = []
    reuse_sources: dict[str, str | None] = {}
    for index, stage in enumerate(pipeline.display_order(effective)):
        record = state["stages"][stage["id"]]
        last = (record.get("current") or (record["attempts"][-1] if record["attempts"] else None))
        if record.get("status") == "passed" and not record.get("current"):
            # Show the attempt that produced the result, not a later
            # interrupted retry or a re-attachment of the same directory.
            produced = [item for item in record["attempts"] if item.get("dir") == record.get("dir")
                        and (item.get("gate") or {}).get("decision") == "PASS"]
            last = next((item for item in produced if not item.get("adopted")),
                        produced[-1] if produced else last)
        log = Path(last["log"]) if last and last.get("log") else None
        stage_status, reason = effective[stage["id"]]
        if stage_status == "running" and not running:
            stage_status = "interrupted"
        if stage["id"] in waiting:
            stage_status, reason = "waiting", waiting[stage["id"]]
        elif stage["id"] in held and stage_status == "pending":
            stage_status, reason = "held", held[stage["id"]]
        # Adoption time is not execution time. Known reused artifacts retain
        # the measured source attempt's timestamps; external ones stay untimed.
        reused = _reused_timing(record, last, reuse_sources) if last and last.get("adopted") else None
        timed = bool(last) and not last.get("adopted") and not last.get("approved")
        timing = reused or (last if timed else None)
        started_at = timing.get("started_at") if timing else None
        ended_at = timing.get("ended_at") if timing else None
        stages.append({
            "id": stage["id"], "title": stage.get("title", stage["id"]),
            "description": stage.get("description", ""),
            "group": stage.get("group", ""), "after": stage["after"],
            "status": stage_status, "reason": reason, "attempts": len(record["attempts"]),
            "manual": stage.get("manual") is not None,
            "resources": [pipeline.expand_vars(r) for r in stage.get("resources", [])],
            "dir": record.get("dir"), "run": Path(record["dir"]).name if record.get("dir") else None,
            "started_at": started_at, "ended_at": ended_at,
            "timing_source_run": Path(reused["dir"]).name if reused else None,
            "approved": bool(last and last.get("approved")),
            "exit_code": last.get("exit_code") if last else None,
            "gate": last.get("gate") if last and stage_status != "running" else None,
            "adopted": bool(last and last.get("adopted")),
            "recovered": bool(last and last.get("recovered")),
            "timing_observed": bool(last and last.get("timing_observed")),
            "result": last.get("result") if last else None,
            "log_tail": log_tail(log, log_lines) if stage_status in {"running", "failed", "interrupted"} else [],
            "progress": _event_progress(event) if stage_status == "running" else None,
            "index": index,
        })
    count = lambda *names: sum(1 for item in stages if item["status"] in names)  # noqa: E731
    return {
        "id": pipeline.id, "title": pipeline.definition.get("title", pipeline.id),
        "project": pipeline.definition.get("project"), "graph": pipeline.graph_id,
        "status": status, "supervisor_running": running, "queued": queued,
        "stop_reason": state.get("stop_reason"),
        "current_stage": state.get("current_stage") if running else None,
        "updated_at": state.get("updated_at"), "passed": count("passed", "skipped"),
        "skipped": count("skipped"), "blocked": count("blocked", "manual"), "total": len(stages),
        "holds": [{"resource": name, "pipeline": rule.get("pipeline"),
                   **dict(zip(("state", "detail"), hold_state(pipeline, name)))}
                  for name, rule in pipeline.hold.items()],
        "runnable": bool(pipeline.ready_stages(state)),
        "blockers": blockers(pipeline, state),
        "stages": stages,
    }


def _event_progress(event: Any) -> dict[str, Any] | None:
    if not isinstance(event, dict):
        return None
    keep = ("phase", "progress", "items_completed", "items_total", "completed", "total",
            "eta", "cpus_active", "cpus_total")
    return {key: event[key] for key in keep if isinstance(event.get(key), (int, float, str))}


def discover(root: Path) -> Iterator[Path]:
    if root.is_dir():
        for child in sorted(root.iterdir()):
            if (child / "pipeline.json").is_file():
                yield child


# -- CLI ----------------------------------------------------------------------------------
def _status_lines(document: Mapping[str, Any]) -> list[str]:
    lines = [f"pipeline={document['id']} status={document['status']} "
             f"passed={document['passed']}/{document['total']}"
             + (" queued" if document.get("queued") else "")
             + (f" reason={document['stop_reason']}" if document.get("stop_reason") else "")]
    for stage in document["stages"]:
        gate = stage.get("gate") or {}
        detail = stage.get("reason") or gate.get("detail")
        lines.append(f"  {stage['status']:<11} {stage['id']:<26} {stage.get('run') or '-'}"
                     + (f"  [{detail}]" if detail else ""))
    return lines


def main(argv: Sequence[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(prog="sr_pipeline", description=__doc__.splitlines()[0])
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("plan", "status", "stop"):
        commands.add_parser(name).add_argument("pipeline", type=Path)
    for name in ("start", "supervise"):
        item = commands.add_parser(name)
        item.add_argument("pipeline", type=Path)
        item.add_argument("--through", help="stop after this stage passes")
        item.add_argument("--queue", action="store_true",
                          help="wait for the running supervisor to exit, then continue")
        if name == "supervise":
            item.add_argument("--no-progress", action="store_true")
    item = commands.add_parser("restart", help="re-queue a stage and its dependents, then start")
    item.add_argument("pipeline", type=Path)
    item.add_argument("stage")
    item.add_argument("--no-start", action="store_true")
    item.add_argument("--through")
    item.add_argument("--keep-owner", action="store_true",
                      help="retry a dir_of stage in its passed owner's directory")
    item = commands.add_parser("adopt", help="record an existing passed run for a stage")
    item.add_argument("pipeline", type=Path)
    item.add_argument("stage")
    item.add_argument("run", type=Path)
    item.add_argument("--log", type=Path)
    item.add_argument("--source-run", type=Path, help="original run whose artifacts are reused")
    item = commands.add_parser('recover-qualification', help='recover an active canonical run into its pipeline stages')
    item.add_argument('pipeline', type=Path)
    item.add_argument('--run', type=Path, required=True)
    item.add_argument('--pid', type=int, required=True)
    item = commands.add_parser("approve", help="confirm a manual stage")
    item.add_argument("pipeline", type=Path)
    item.add_argument("stage")
    item.add_argument("--note", required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "supervise":
            result = supervise(args.pipeline, through=args.through,
                               progress=not args.no_progress, queue=args.queue)
            print(f"sr-pipeline supervise={result}")
        elif args.command == "start":
            pid = start(args.pipeline, through=args.through, queue=args.queue)
            print(f"sr-pipeline started pid={pid}")
        elif args.command == "restart":
            affected = restart(args.pipeline, args.stage, keep_owner=args.keep_owner)
            print(f"sr-pipeline requeued={','.join(affected)}")
            if not args.no_start:
                print(f"sr-pipeline started pid={start(args.pipeline, through=args.through)}")
        elif args.command == "stop":
            print("sr-pipeline stop=" + ("requested" if stop(args.pipeline) else "not-running"))
        elif args.command == "adopt":
            attempt = adopt(args.pipeline, args.stage, args.run, log=args.log, source_run=args.source_run)
            print(f"sr-pipeline adopted={args.stage} gate={attempt['gate']['detail']}")
        elif args.command == 'recover-qualification':
            from .sr_pipeline_recovery import attach
            attach(args.pipeline, args.run, args.pid)
            print(f'sr-pipeline recovered active qualification; supervisor pid={start(args.pipeline)}')
        elif args.command == "approve":
            approve(args.pipeline, args.stage, args.note)
            print(f"sr-pipeline approved={args.stage}")
        elif args.command == "plan":
            pipeline = Pipeline(args.pipeline)
            state = pipeline.load_state()
            effective = pipeline.effective(state)
            for stage in pipeline.display_order(effective):
                status, reason = effective[stage["id"]]
                print(f"{status:<11} {stage['id']:<26} after={','.join(stage['after']) or '-'}"
                      + (f"  [{reason}]" if reason else ""))
            print(f"sr-pipeline plan=VALID stages={len(pipeline.stages)}")
        else:
            print("\n".join(_status_lines(snapshot(args.pipeline))))
    except (InputError, OSError, ValueError) as error:
        print(f"sr-pipeline error: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

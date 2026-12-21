"""Chained SR stage execution with gates, versioned outputs and manual restarts.

A pipeline directory holds ``pipeline.json`` (a product configuration, usually
naming a shared stage graph) and ``state.json`` (what ran). Shared graphs live
in ``sr_pipeline_graphs/``; a product supplies only its variables (libraries,
profile, worker endpoint, opt-in options) and its skipped/blocked stages, so
every product runs the same chain. One detached supervisor per pipeline runs
ready stages into fresh versioned run directories, checks gates and advances.
A failed gate blocks its dependent stages. ``restart`` re-queues a stage and its
dependents into new versions; earlier attempts and their outputs are retained.
Stages that share a resource (``device:<endpoint>``) never run concurrently
across pipelines, and a pipeline may hold a resource class until another
pipeline has finished. The supervisor orchestrates existing stage tools; it
never relaxes their gates, reads their caches or rewrites their evidence.
"""

from __future__ import annotations

import copy
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping, Sequence
from urllib.parse import quote

from .errors import InputError
from .locks import acquire_lock, lock_file, process_start
from .progress_reporting import ProgressReporter
from .sr_http_transport import WORKER_TEMPFAIL, worker_ready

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
_PLACEHOLDER = re.compile(
    r"\{([A-Za-z_][A-Za-z0-9_]*)(?::([A-Za-z0-9][A-Za-z0-9_.+-]*))?\}"
)
_ITEM = re.compile(r"\{(item|each)\.([A-Za-z_][A-Za-z0-9_]*)\}")
_BUILTIN = {"dir", "repo", "runs", "python", "nproc", "half_cpus"}
_LONG_HEX = re.compile(r"\b[0-9a-fA-F]{32,}\b")
_LOG_TAIL_BYTES = 16384
_WAIT_SECONDS = 15
_STORAGE_SECONDS = 3 * 3600  # Hashing a large frozen history is slow on the host mount.
_TEMP_MIN_BYTES = 16 * 1024 * 1024
# One emission writes ~1.4 GiB of run tree and the supervisor must still save
# state.json afterwards. Below this free space on the runs-root filesystem,
# ready stages are held instead of launched; running stages finish normally.
# A pipeline or graph may set "min_free_gib" (0 disables the floor).
_RUNS_MIN_FREE_GIB = 2


class SupervisorBusy(InputError):
    """A supervisor already owns the pipeline."""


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


def reserve_run_directory(
    runs_root: Path,
    family: str,
    *,
    now: datetime | None = None,
    prepare: Callable[[Path], None] | None = None,
) -> Path:
    """Atomically reserve ``FAMILY-YYYYMMDD-vN`` (QUICK_GUIDE ``next_run``).

    Every existing directory of the family and date consumes its version,
    including suffixed (``-workers4``), failed and interrupted runs.
    """
    if not _ID.fullmatch(family):
        raise InputError("SR_PIPELINE: invalid run family")
    runs_root.mkdir(parents=True, exist_ok=True)
    prefix = f"{family}-{(now or datetime.now(timezone.utc)).strftime('%Y%m%d')}-v"
    pattern = re.compile(re.escape(prefix) + r"(\d+)(?:[-.].*)?")
    versions = [
        int(m[1]) for p in runs_root.iterdir() if (m := pattern.fullmatch(p.name))
    ]
    version = max(versions, default=0) + 1
    while True:
        candidate = runs_root / f"{prefix}{version}"
        if prepare is not None:
            prepare(candidate)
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
                raise InputError(
                    f"SR_PIPELINE: record {item.get('key')} has no field {field}"
                )
            return item[field]

        return _ITEM.sub(replace, value)
    if isinstance(value, list):
        return [_substitute_items(child, kind, item) for child in value]
    if isinstance(value, dict):
        return {
            key: _substitute_items(child, kind, item) for key, child in value.items()
        }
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


def _apply_optional_stages(stages, definition):
    """Transfer ownership and dependencies when a graph option is disabled."""
    by_id = {stage["id"]: stage for stage in stages}
    removed = {}
    for stage in stages:
        option = stage.get("optional")
        if option is None:
            continue
        if (
            not isinstance(option, dict)
            or not isinstance(option.get("setting"), str)
            or not isinstance(option.get("replace_with"), str)
        ):
            raise InputError(
                "SR_PIPELINE: optional stage needs a setting and replacement"
            )
        enabled = definition.get(option["setting"], True)
        if type(enabled) is not bool:
            raise InputError(f"SR_PIPELINE: {option['setting']} must be boolean")
        if enabled:
            continue
        sid, replacement = stage["id"], option["replace_with"]
        successor = by_id.get(replacement)
        if (
            successor is None
            or successor.get("dir_of") != sid
            or successor.get("after") != [sid]
            or not stage.get("family")
        ):
            raise InputError(
                f"SR_PIPELINE: cannot transfer directory ownership from {sid}"
            )
        successor.pop("dir_of")
        successor["family"] = stage["family"]
        successor["after"] = stage.get("after", [])
        removed[sid] = replacement

    def rewrite(value):
        if isinstance(value, str):
            for sid, replacement in removed.items():
                value = value.replace(f"{{dir:{sid}}}", f"{{dir:{replacement}}}")
            return value
        if isinstance(value, list):
            return [rewrite(child) for child in value]
        if isinstance(value, dict):
            return {key: rewrite(child) for key, child in value.items()}
        return value

    for stage in stages:
        if "after" in stage:
            stage["after"] = [removed.get(sid, sid) for sid in stage["after"]]
    return rewrite([stage for stage in stages if stage["id"] not in removed])


def _stage_templates(definition, graph):
    templates = {**graph.get("templates", {}), **definition.get("templates", {})}
    stages = []
    for specification in [*graph.get("stages", []), *definition.get("stages", [])]:
        if not isinstance(specification, dict):
            raise InputError("SR_PIPELINE: every stage must be an object")
        stage = copy.deepcopy(specification)
        extends = stage.pop("extends", None)
        variables = stage.pop("template_vars", {})
        if extends is not None:
            if not isinstance(extends, str) or not isinstance(
                templates.get(extends), dict
            ):
                raise InputError(f"SR_PIPELINE: unknown stage template {extends}")
            stage = {**copy.deepcopy(templates[extends]), **stage}
        if not isinstance(variables, dict) or any(
            not isinstance(value, str) for value in variables.values()
        ):
            raise InputError("SR_PIPELINE: template_vars must map names to strings")
        if variables:
            stage = _substitute_template_vars(stage, variables)
        if not _ID.fullmatch(str(stage.get("id", ""))):
            raise InputError("SR_PIPELINE: every stage needs a valid id")
        if stage.get("host", "aarch64") != "aarch64":
            raise InputError(f"SR_PIPELINE: {stage['id']} host must be aarch64")
        stages.append(stage)
    return _apply_optional_stages(stages, definition)


def _substitute_template_vars(value, variables):
    if isinstance(value, str):
        return _PLACEHOLDER.sub(
            lambda match: (
                variables.get(match.group(1), match.group(0))
                if match.group(2) is None
                else match.group(0)
            ),
            value,
        )
    if isinstance(value, list):
        return [_substitute_template_vars(item, variables) for item in value]
    if isinstance(value, dict):
        return {
            key: _substitute_template_vars(item, variables)
            for key, item in value.items()
        }
    return value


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
        if not self.repo.is_dir():
            raise InputError(f"SR_PIPELINE: {self.id} repo checkout is missing: {self.repo}")
        # The supervisor and its stages import armport from the pipeline's
        # checkout, the tree their tools/ scripts run from (cwd), never from
        # the checkout that launched them. A repo without its own package
        # (a bare test namespace) keeps the launcher's.
        source = self.repo / "src"
        self.source_root = source if (source / "armport").is_dir() else REPO_ROOT / "src"
        self.runs_root = self._path(self.definition.get("runs_root"), "runs_root")
        graph = self._graph(self.definition.get("graph"))
        self.graph_id = graph.get("id")
        self.host_cpus = len(os.sched_getaffinity(0))
        self.cpu_budget = self.definition.get(
            "cpu_budget", graph.get("cpu_budget", self.host_cpus)
        )
        if type(self.cpu_budget) is not int or self.cpu_budget < 1:
            raise InputError("SR_PIPELINE: cpu_budget must be a positive integer")
        min_free_gib = self.definition.get(
            "min_free_gib", graph.get("min_free_gib", _RUNS_MIN_FREE_GIB)
        )
        if type(min_free_gib) is not int or min_free_gib < 0:
            raise InputError("SR_PIPELINE: min_free_gib must be a non-negative integer")
        self.min_free_bytes = min_free_gib * 1024**3
        variables = {**graph.get("vars", {}), **self.definition.get("vars", {})}
        if not all(_ID.fullmatch(k) and k not in _BUILTIN for k in variables):
            raise InputError("SR_PIPELINE: invalid variable name")
        # Machine-local values (builder hosts) come from the environment or env_file
        # when no pipeline sets them, so one .env entry serves every pipeline.
        fallbacks = {**graph.get("env_vars", {}), **self.definition.get("env_vars", {})}
        if not all(
            k in variables and _ID.fullmatch(str(v)) for k, v in fallbacks.items()
        ):
            raise InputError(
                "SR_PIPELINE: env_vars maps declared variables to environment names"
            )
        if any(variables[k] == "" for k in fallbacks):
            environment = {**self.env_file_values(), **os.environ}
            for name, env_name in fallbacks.items():
                if variables[name] == "":
                    variables[name] = environment.get(env_name, "")
        self.variables = variables
        self.record_defaults = graph.get("record_defaults", {})
        if not isinstance(self.record_defaults, dict) or any(
            key not in variables or not isinstance(fields, dict)
            for key, fields in self.record_defaults.items()
        ):
            raise InputError(
                "SR_PIPELINE: record_defaults must bind fields of declared record lists"
            )
        self.environment = self.definition.get("environment", {})
        if not isinstance(self.environment, dict) or any(
            not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key)
            or not isinstance(value, str)
            or "\0" in value
            for key, value in self.environment.items()
        ):
            raise InputError(
                "SR_PIPELINE: environment must map valid names to string values"
            )
        self.skip = self._reasons("skip")
        self.blocked = self._reasons("blocked")
        self.hold = self.definition.get("hold", {})
        if not isinstance(self.hold, dict) or not all(
            isinstance(v, dict) and _ID.fullmatch(str(v.get("pipeline", "")))
            for v in self.hold.values()
        ):
            raise InputError(
                "SR_PIPELINE: hold maps a resource class to {pipeline, until}"
            )
        self.aliases = self.definition.get("state_aliases", {})
        # Declared outcomes survive a running supervisor rewriting state.json.
        self.adopted = self.definition.get("adopted", {})
        self.imports = self.definition.get("imports", {})
        self.approved = self._reasons("approved")
        if not isinstance(self.adopted, dict) or not all(
            isinstance(v, str) and v for v in self.adopted.values()
        ):
            raise InputError("SR_PIPELINE: adopted maps stage ids to run directories")
        if (
            not isinstance(self.imports, dict)
            or any(
                not isinstance(value, str) or not value
                for value in self.imports.values()
            )
            or self.imports.keys() & self.adopted.keys()
        ):
            raise InputError(
                "SR_PIPELINE: imports maps distinct stage ids to upstream stages or run directories"
            )
        raw = _stage_templates(self.definition, graph)
        disabled = self.definition.get(
            "disabled_groups", graph.get("disabled_groups", [])
        )
        if not isinstance(disabled, list) or any(
            not isinstance(group, str) for group in disabled
        ):
            raise InputError(
                "SR_PIPELINE: disabled_groups must be a list of stage groups"
            )
        known_groups = {
            stage.get("optional_group") for stage in raw if stage.get("optional_group")
        }
        if set(disabled) - known_groups:
            raise InputError(
                "SR_PIPELINE: disabled_groups names an unknown optional group"
            )
        for stage in raw:
            group = stage.get("optional_group")
            if group in disabled:
                self.skip.setdefault(stage["id"], f"optional group {group} disabled")
        self.stages = self._stages(raw)
        self.by_id = {stage["id"]: stage for stage in self.stages}
        for name in (*self.skip, *self.blocked):
            if name not in self.by_id and name not in self._bases:
                raise InputError(
                    f"SR_PIPELINE: skip/blocked names unknown stage {name}"
                )
        for name in (*self.adopted, *self.approved, *self.imports):
            if name not in self.by_id:
                raise InputError(
                    f"SR_PIPELINE: adopted/approved names unknown stage {name}"
                )
            if name in self.approved and self.by_id[name].get("manual") is None:
                raise InputError(f"SR_PIPELINE: {name} is not a manual stage")
            if name in self.imports and not self.by_id[name].get("gate", {}).get(
                "json"
            ):
                raise InputError(
                    f"SR_PIPELINE: {name} needs an artifact gate to import a run"
                )
        for stage in self.stages:
            sid = stage["id"]
            if (
                sid not in self.imports
                and sid not in self.skip
                and stage["base"] not in self.skip
                and self.dir_owner(sid) in self.imports
            ):
                raise InputError(
                    f"SR_PIPELINE: {sid} cannot write an imported namespace"
                )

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

    def _graph(
        self, name: Any, ancestors: frozenset[Path] = frozenset()
    ) -> dict[str, Any]:
        if name is None:
            return {}
        if not isinstance(name, str) or not name:
            raise InputError("SR_PIPELINE: graph must name a shared stage graph")
        path = (
            GRAPHS_ROOT / f"{name}.json"
            if _ID.fullmatch(name)
            else self._path(name, "graph")
        )
        path = path.resolve()
        if path in ancestors:
            raise InputError("SR_PIPELINE: shared graph inheritance cycle")
        graph = _read_json(path)
        if graph.get("schema") != GRAPH_SCHEMA:
            raise InputError("SR_PIPELINE: unsupported graph schema")
        if "base" in graph:
            base = self._graph(graph["base"], ancestors | {path})
            result = {**base, **graph}
            for key in ("vars", "env_vars", "templates", "record_defaults"):
                result[key] = {**base.get(key, {}), **graph.get(key, {})}
            result["stages"] = [*base.get("stages", []), *graph.get("stages", [])]
            return result
        return graph

    def _reasons(self, key: str) -> dict[str, str]:
        value = self.definition.get(key, {})
        if not isinstance(value, dict) or not all(
            isinstance(v, str) and v for v in value.values()
        ):
            raise InputError(f"SR_PIPELINE: {key} maps stage ids to reasons")
        return dict(value)

    def records(
        self, name: str, where: Mapping[str, Any] | None = None
    ) -> list[dict[str, Any]]:
        value = self.variables.get(name)
        if not isinstance(value, list) or not all(
            isinstance(r, dict) and _ID.fullmatch(str(r.get("key", ""))) for r in value
        ):
            raise InputError(f"SR_PIPELINE: {name} must be a list of records with keys")
        keys = [r["key"] for r in value]
        if len(set(keys)) != len(keys):
            raise InputError(f"SR_PIPELINE: {name} has duplicate record keys")
        where = where or {}
        defaults = self.record_defaults.get(name, {})
        records = (
            [{**_substitute_items(defaults, "item", row), **row} for row in value]
            if defaults
            else value
        )
        # A list in ``where`` admits any of its values.
        return [
            r
            for r in records
            if all(
                r.get(k) in v if isinstance(v, list) else r.get(k) == v
                for k, v in where.items()
            )
        ]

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
            if not isinstance(element, dict) or not isinstance(
                element.get("args"), list
            ):
                raise InputError(
                    "SR_PIPELINE: command elements are strings or each-groups"
                )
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
            if not isinstance(template, dict) or not _ID.fullmatch(
                str(template.get("id", ""))
            ):
                raise InputError("SR_PIPELINE: every stage needs a valid id")
            body = {k: v for k, v in template.items() if k not in {"each", "where"}}
            if "each" in template:
                items = [
                    (
                        f"{template['id']}.{record['key']}",
                        _substitute_items(body, "item", record),
                    )
                    for record in self.records(template["each"], template.get("where"))
                ]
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
        skipped = {
            stage["id"]
            for stage in expanded
            if stage["id"] in self.skip or stage["base"] in self.skip
        }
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
                    raise InputError(
                        f"SR_PIPELINE: manual stage {sid} has instructions, no command"
                    )
                stage["argv"] = []
            elif not isinstance(command, list) or not command:
                raise InputError(f"SR_PIPELINE: {sid} command must be a non-empty list")
            else:
                stage["argv"] = self._arguments(command)
            if "timeout_seconds" in stage:
                limit = stage["timeout_seconds"]
                if manual is not None or type(limit) is not int or limit < 1:
                    raise InputError(
                        f"SR_PIPELINE: {sid} timeout_seconds requires a command and a positive integer"
                    )
            owner = stage.get("dir_of")
            if owner is not None and owner not in after:
                raise InputError(f"SR_PIPELINE: {sid} dir_of must be a dependency")
            if (
                owner is None
                and manual is None
                and not _ID.fullmatch(str(stage.get("family", "")))
            ):
                raise InputError(f"SR_PIPELINE: {sid} needs a run family or dir_of")
            cpu = stage.get("cpu", 1)
            if isinstance(cpu, str):
                cpu = self.render(cpu, {}, sid, None)
            if isinstance(cpu, str) and cpu.isdecimal():
                cpu = int(cpu)
            if type(cpu) is not int or cpu < 1:
                raise InputError(f"SR_PIPELINE: {sid} cpu must be a positive integer")
            stage["cpu"] = min(cpu, self.cpu_budget)
            gate = stage.get("gate", {})
            if not isinstance(gate, dict):
                raise InputError(f"SR_PIPELINE: {sid} gate must be an object")
            codes = gate.get("exit_codes", [0])
            if not isinstance(codes, list) or not all(type(c) is int for c in codes):
                raise InputError(f"SR_PIPELINE: {sid} exit_codes must be integers")
            for check in gate.get("json", []):
                if (
                    not isinstance(check, dict)
                    or not isinstance(check.get("file"), str)
                    or not isinstance(check.get("field"), str)
                    or not isinstance(check.get("in"), list)
                ):
                    raise InputError(
                        f"SR_PIPELINE: {sid} json gate needs file, field and in"
                    )
                counts = check.get("counts", {})
                if not isinstance(counts, dict) or any(
                    not isinstance(label, str) or not isinstance(field, str)
                    for label, field in counts.items()
                ):
                    raise InputError(
                        f"SR_PIPELINE: {sid} json gate counts map labels to fields"
                    )
            files = stage.get("files", {})
            if not isinstance(files, dict):
                raise InputError(
                    f"SR_PIPELINE: {sid} files maps paths to JSON templates"
                )
            resources = stage.get("resources", [])
            if not isinstance(resources, list) or not all(
                isinstance(r, str) for r in resources
            ):
                raise InputError(f"SR_PIPELINE: {sid} resources must be strings")
            gate_paths = [check["file"] for check in gate.get("json", [])]
            texts = [*stage["argv"], *gate_paths, *_strings(files), *resources]
            needs: set[str] = set()
            for text in texts:
                for name, _ in _PLACEHOLDER.findall(text):
                    if (
                        name not in _BUILTIN
                        and self.variables.get(name) == ""
                        and (sid not in self.imports or text in gate_paths)
                    ):
                        needs.add(name)
                for name, ref in _PLACEHOLDER.findall(
                    self._expand_for_check(text, files)
                ):
                    if name == "dir" and ref and ref != sid:
                        if ref not in known:
                            raise InputError(
                                f"SR_PIPELINE: {sid} references unknown stage {ref}"
                            )
                        if ref not in after:
                            after.append(ref)  # Reading a stage's output depends on it.
                        if ref in skipped and sid not in skipped:
                            raise InputError(
                                f"SR_PIPELINE: {sid} references skipped stage {ref}"
                            )
            if owner in skipped and sid not in skipped:
                raise InputError(
                    f"SR_PIPELINE: {sid} shares a directory with skipped stage {owner}"
                )
            stage["after"] = after
            stage["needs"] = sorted(needs)
        self._check_acyclic(expanded)
        consumers = {sid: set() for sid in known}
        for stage in expanded:
            for dep in stage["after"]:
                consumers[dep].add(stage["id"])
        for stage in reversed(self._ordered_stages(expanded)):
            sid = stage["id"]
            if (
                sid not in skipped
                and not stage.get("terminal")
                and sid not in self.adopted
                and sid not in self.imports
                and consumers[sid]
                and consumers[sid] <= skipped
            ):
                self.skip[sid] = "no consumers"
                skipped.add(sid)
        return expanded

    def _expand_for_check(self, text: str, files: Mapping[str, Any]) -> str:
        # Non-scalar variables appear only as whole-string JSON values in files.
        match = _PLACEHOLDER.fullmatch(text)
        if (
            match
            and match.group(1) not in _BUILTIN
            and not isinstance(self.variables.get(match.group(1)), (str, int))
        ):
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
                    affected.intersection(stage["after"])
                    or stage.get("dir_of") in affected
                ):
                    affected.add(stage["id"])
                    changed = True
        return [stage["id"] for stage in self.stages if stage["id"] in affected]

    def dir_owner(self, stage_id: str) -> str:
        while self.by_id[stage_id].get("dir_of"):
            stage_id = self.by_id[stage_id]["dir_of"]
        return stage_id

    def python_for(self, stage_id: str) -> str:
        """Interpreter for a stage's ``{python}``.

        Stages marked ``"host": "aarch64"`` execute or build AArch64 code; on other
        hosts ``ARMPORT_AARCH64_PYTHON`` runs them elsewhere (docker/stage-python).
        """
        routed = os.environ.get("ARMPORT_AARCH64_PYTHON")
        if routed and self.by_id.get(stage_id, {}).get("host") == "aarch64":
            return routed
        return sys.executable

    def render(
        self, text: str, state: Mapping[str, Any], stage_id: str, directory: Path | None
    ) -> str:
        def replace(match: re.Match[str]) -> str:
            name, ref = match.group(1), match.group(2)
            if name == "repo":
                return str(self.repo)
            if name == "runs":
                return str(self.runs_root)
            if name == "python":
                return self.python_for(stage_id)
            if name == "nproc":
                return str(min(self.host_cpus, self.cpu_budget))
            if name == "half_cpus":
                return str(max(1, min(self.host_cpus, self.cpu_budget) // 2))
            if name == "dir":
                if not ref or ref == stage_id:
                    if directory is None:
                        raise InputError(
                            f"SR_PIPELINE: {stage_id} has no run directory"
                        )
                    return str(directory)
                record = state["stages"].get(ref, {})
                if record.get("status") != "passed" or not record.get("dir"):
                    raise InputError(
                        f"SR_PIPELINE: {stage_id} needs passed stage {ref}"
                    )
                return record["dir"]
            return match.group(0)

        return _PLACEHOLDER.sub(replace, self.expand_vars(text))

    def render_json(
        self, value: Any, state: Mapping[str, Any], stage_id: str, directory: Path
    ) -> Any:
        """Render a ``files`` template: ``$each``/``$item``, ``$int``, ``$merge``."""
        if isinstance(value, str):
            match = _PLACEHOLDER.fullmatch(value)
            if (
                match
                and match.group(1) not in _BUILTIN
                and not isinstance(self.variables.get(match.group(1)), str)
            ):
                return self.render_json(
                    copy.deepcopy(self.variables[match.group(1)]),
                    state,
                    stage_id,
                    directory,
                )
            return self.render(value, state, stage_id, directory)
        if isinstance(value, list):
            return [
                self.render_json(item, state, stage_id, directory) for item in value
            ]
        if not isinstance(value, dict):
            return value
        if "$each" in value:
            records = self.records(value["$each"], value.get("$where"))
            if "$key" in value:  # An object keyed per record instead of a list.
                return {
                    self.render(
                        _substitute_items(value["$key"], "each", record),
                        state,
                        stage_id,
                        directory,
                    ): self.render_json(
                        _substitute_items(value["$item"], "each", record),
                        state,
                        stage_id,
                        directory,
                    )
                    for record in records
                }
            return [
                self.render_json(
                    _substitute_items(value["$item"], "each", record),
                    state,
                    stage_id,
                    directory,
                )
                for record in records
            ]
        if "$int" in value:
            text = self.render(value["$int"], state, stage_id, directory)
            try:
                return int(text, 0)
            except ValueError as error:
                raise InputError(
                    f"SR_PIPELINE: {stage_id} $int requires an integer"
                ) from error
        if "$merge" in value:
            merged: dict[str, Any] = {}
            for part in value["$merge"]:
                rendered = self.render_json(part, state, stage_id, directory)
                if not isinstance(rendered, dict):
                    raise InputError(f"SR_PIPELINE: {stage_id} $merge needs objects")
                merged.update(rendered)
            return merged
        return {
            key: self.render_json(child, state, stage_id, directory)
            for key, child in value.items()
        }

    # -- state ----------------------------------------------------------------------
    @property
    def state_path(self) -> Path:
        return self.directory / "state.json"

    def load_state(self) -> dict[str, Any]:
        state = (
            _read_json(self.state_path)
            if self.state_path.exists()
            else {
                "schema": STATE_SCHEMA,
                "pipeline": self.id,
                "status": "idle",
                "stages": {},
            }
        )
        for new, old in self.aliases.items():  # Renamed stages keep their history.
            if new not in state["stages"] and old in state["stages"]:
                state["stages"][new] = copy.deepcopy(state["stages"][old])
        for stage in self.stages:
            record = state["stages"].setdefault(
                stage["id"], {"status": "pending", "attempts": []}
            )
            record.setdefault("attempts", [])
            if record.get("status") not in STAGE_STATUSES:
                record["status"] = "pending"
            sid = stage["id"]
            if record["status"] == "pending" and not record["attempts"]:
                if (
                    sid in self.adopted
                ):  # The gate is re-checked before the supervisor relies on it.
                    run = self._path(self.adopted[sid], f"adopted {sid}")
                    record.update(
                        status="passed",
                        dir=str(run),
                        attempts=[
                            {
                                "attempt": 1,
                                "dir": str(run),
                                "adopted": True,
                                "declared": True,
                                "gate": {
                                    "decision": "PASS",
                                    "detail": "declared adoption",
                                },
                                "result": "",
                            }
                        ],
                    )
                elif sid in self.approved:
                    record.update(
                        status="passed",
                        attempts=[
                            {
                                "attempt": 1,
                                "approved": True,
                                "declared": True,
                                "result": self.approved[sid],
                                "gate": {"decision": "PASS", "detail": "approved"},
                            }
                        ],
                    )
        return state

    def verify_declared(self, state: dict[str, Any]) -> None:
        """Declared adoptions must still pass their gates."""
        for sid in self.adopted:
            record = state["stages"][sid]
            last = record["attempts"][-1] if record["attempts"] else {}
            if (
                record["status"] == "passed"
                and last.get("declared")
                and not last.get("verified")
            ):
                gate = evaluate_gate(
                    self, self.by_id[sid], state, Path(record["dir"]), None
                )
                if gate["decision"] != "PASS":
                    record["status"] = "failed"
                last.update(gate=gate, verified=True)
        for stage in self._ordered():
            sid = stage["id"]
            record = state["stages"][sid]
            if sid not in self.imports or record["status"] != "passed":
                continue
            try:
                directory, gate = _evaluate_import(self, stage, state)
                if Path(record["dir"]) != directory:
                    raise InputError(
                        "SR_PIPELINE: imported run has changed; restart to bind the new run"
                    )
                if record["attempts"]:
                    record["attempts"][-1]["gate"] = gate
            except SupervisorBusy:
                raise
            except (OSError, InputError, ValueError) as error:
                _complete_stage(
                    self,
                    state,
                    stage,
                    {
                        "attempt": len(record["attempts"]) + 1,
                        "started_at": _now(),
                        "dir": record["dir"],
                        "imported": True,
                    },
                    {"decision": "FAIL", "detail": str(error)},
                    None,
                )

    def save_state(self, state: dict[str, Any]) -> None:
        state["updated_at"] = _now()
        _write_json(self.state_path, state)

    def lock(self, *, blocking: bool = False):
        try:
            return acquire_lock(self.directory / "supervisor.lock", blocking=blocking)
        except BlockingIOError:
            raise SupervisorBusy(
                f"SR_PIPELINE: {self.id} supervisor is running"
            ) from None

    def supervisor_running(self) -> bool:
        try:
            self.lock().close()
            return False
        except SupervisorBusy:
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
            declared_block = (
                self.blocked.get(sid)
                or self.blocked.get(base)
                or stage.get("blocked")
                or (f"needs {', '.join(stage['needs'])}" if stage["needs"] else "")
            )
            if status == "running":
                pass
            elif declared_skip:
                status, reason = "skipped", declared_skip
            elif status in {"passed", "failed"}:
                pass
            elif declared_block:
                status, reason = "blocked", declared_block
            else:
                upstream = [
                    dep
                    for dep in stage["after"]
                    if result[dep][0] in {"blocked", "manual", "failed"}
                ]
                if upstream:  # Name the root blocker, not the nearest blocked stage.
                    root[sid] = root.get(upstream[0], upstream[0])
                    cause = result[root[sid]][1] or "gate failed"
                    status, reason = "blocked", f"waits on {root[sid]}: {cause}"
                elif stage.get("manual") is not None:
                    status, reason = "manual", stage["manual"]
            result[sid] = (status, reason)
        return result

    def _ordered(
        self, later: set[str] | frozenset[str] = frozenset()
    ) -> list[dict[str, Any]]:
        return self._ordered_stages(self.stages, later)

    @staticmethod
    def _ordered_stages(stages, later=frozenset()):
        """Dependency order; stages in ``later`` sink as far as their dependents allow."""
        order: list[dict[str, Any]] = []
        placed: set[str] = set()
        pending = list(stages)
        while pending:
            ready = [
                stage
                for stage in pending
                if all(dep in placed for dep in stage["after"])
            ]
            stage = next((item for item in ready if item["id"] not in later), ready[0])
            order.append(stage)
            placed.add(stage["id"])
            pending.remove(stage)
        return order

    def display_order(
        self, effective: Mapping[str, tuple[str, str]]
    ) -> list[dict[str, Any]]:
        """Runnable work first; blocked/skipped branches after it."""
        return self._ordered(
            {
                sid
                for sid, (status, _) in effective.items()
                if status in {"blocked", "skipped"}
            }
        )

    def execution_scope(self, through: str | None) -> set[str]:
        if through is None:
            return set(self.by_id)
        if through not in self.by_id:
            raise InputError(f"SR_PIPELINE: unknown stage {through}")
        allowed: set[str] = set()
        pending = [through]
        while pending:
            sid = pending.pop()
            if sid not in allowed:
                allowed.add(sid)
                pending.extend(self.by_id[sid]["after"])
        return allowed

    def ready_stages(
        self, state: Mapping[str, Any], allowed: set[str] | None = None
    ) -> list[dict[str, Any]]:
        statuses = self.effective(state)
        return [
            stage
            for stage in self._ordered()
            if (allowed is None or stage["id"] in allowed)
            and statuses[stage["id"]][0] in {"pending", "interrupted"}
            and stage.get("manual") is None
            and all(statuses[dep][0] in SATISFIED for dep in stage["after"])
        ]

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


def evaluate_gate(
    pipeline: Pipeline,
    stage: Mapping[str, Any],
    state: Mapping[str, Any],
    directory: Path,
    exit_code: int | None,
) -> dict[str, Any]:
    """Exit code plus declared JSON decisions; any missing fact fails closed."""
    gate = stage.get("gate", {})
    codes = gate.get("exit_codes", [0])
    if exit_code is not None and exit_code not in codes:
        return {"decision": "FAIL", "detail": f"exit code {exit_code}"}
    checks = []
    counts = {}
    for check in gate.get("json", []):
        path = Path(pipeline.render(check["file"], state, stage["id"], directory))
        try:
            document = _read_json(path)
            value = _field(document, check["field"])
        except (OSError, ValueError, InputError):
            return {"decision": "FAIL", "detail": f"{path.name} is missing or invalid"}
        if value not in check["in"]:
            return {"decision": "FAIL", "detail": f"{check['field']}={value}"}
        checks.append(f"{check['field']}={value}")
        for label, field in check.get("counts", {}).items():
            count = _field(document, field)
            if type(count) is int and count >= 0:
                counts[label] = count
    result = {
        "decision": "PASS",
        "detail": ", ".join(checks) or f"exit code {exit_code}",
    }
    if counts:
        result["counts"] = counts
    return result


def log_tail(path: Path | None, lines: int = 6) -> list[str]:
    """Last log lines for display; long hex identities are elided."""
    if path is None or not path.is_file():
        return []
    with path.open("rb") as handle:
        handle.seek(max(0, path.stat().st_size - _LOG_TAIL_BYTES))
        text = handle.read().decode("utf-8", "replace")
    text = text.replace("\r", "\n")
    rows = [
        _LONG_HEX.sub("…", row.strip())[:400]
        for row in text.splitlines()
        if row.strip()
    ]
    return rows[-lines:]


# -- resources and holds ----------------------------------------------------------------
def _resource_path(pipeline: Pipeline, name: str) -> Path:
    return pipeline.directory.parent / ".locks" / f"{quote(name, safe='')}.lock"


def _acquire(
    pipeline: Pipeline, names: Sequence[str], stage_id: str
) -> list[Any] | str:
    """Take every resource lock or none; returns the handles or the busy resource."""
    handles = []
    for name in sorted(set(names)):
        path = _resource_path(pipeline, name)
        try:
            handle = acquire_lock(path, blocking=False)
        except BlockingIOError:
            for held in handles:
                held.close()
            holder = lock_file(path).read_text().strip() or "another pipeline"
            return f"{name} is in use by {holder}"
        except BaseException:
            for held in handles:
                held.close()
            raise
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
        return "wait", f"waiting for {other_id} to finish" + (
            f" (now at {current})" if current else ""
        )
    failed = [
        item["stage"]
        for item in blockers(other, other_state)
        if item["status"] == "failed"
    ]
    if failed:
        return (
            "held",
            f"{other_id} stopped: its stage {failed[0]} failed (restart it in {other_id})",
        )
    return (
        "held",
        f"{other_id} is not running and has not finished ({status}); start it to release this hold",
    )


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

    def __call__(self, _signal: int, _frame: Any) -> None:
        self.requested = True

    def sleep(self, seconds: float) -> None:
        end = time.monotonic() + seconds
        while not self.requested and time.monotonic() < end:
            time.sleep(0.5)


def _child_environment(pipeline: Pipeline) -> dict[str, str]:
    environment = dict(os.environ)
    environment["PYTHONPATH"] = os.pathsep.join(
        filter(None, [str(pipeline.source_root), environment.get("PYTHONPATH")])
    )
    environment.setdefault("PYTHONUNBUFFERED", "1")  # Live log tails.
    for (
        name,
        value,
    ) in pipeline.env_file_values().items():  # Children only; never logged.
        environment.setdefault(name, value)
    # Explicit pipeline settings outrank stale values inherited by the WebUI
    # or agent session, especially another campaign's temporary directory.
    environment.update(pipeline.environment)
    progress_server = pipeline.definition.get(
        "progress_server"
    ) or pipeline.variables.get("PROGRESS")
    if progress_server:
        environment.setdefault("LOG_SERVER", str(progress_server))
    # The container's root filesystem (/tmp) is small. Keep the default short:
    # stages bind Unix sockets below it (108-byte path limit).
    environment["TMPDIR"] = pipeline.environment.get("TMPDIR") or str(_default_temporary())
    return environment


def _default_temporary() -> Path:
    path = REPO_ROOT / "armport-workspace" / "tmp"
    path.mkdir(parents=True, exist_ok=True)
    return path


def _low_disk_reason(pipeline: Pipeline) -> str | None:
    """Hold reason when the runs-root filesystem is below the free-space floor."""
    root = pipeline.runs_root
    while not root.exists() and root != root.parent:
        root = root.parent
    free = shutil.disk_usage(root).free
    if free >= pipeline.min_free_bytes:
        return None
    return (
        f"SR_PIPELINE_DISK_LOW: {free // 2**20} MiB free for runs, "
        f"{pipeline.min_free_bytes // 2**20} MiB required"
    )


def _check_temporary_directory(path: Path) -> None:
    if not path.is_absolute():
        raise InputError("SR_PIPELINE: TMPDIR must be absolute")
    try:
        if shutil.disk_usage(path).free < _TEMP_MIN_BYTES:
            raise InputError(
                f"SR_PIPELINE: TMPDIR has less than 16 MiB available: {path}"
            )
        with tempfile.TemporaryDirectory(prefix="sr-ipc-", dir=path) as probe:
            with socket.socket(socket.AF_UNIX) as listener:
                listener.bind(str(Path(probe) / "socket"))
    except OSError as error:
        raise InputError(
            f"SR_PIPELINE: TMPDIR cannot host Unix sockets: {path}: {error}"
        ) from error


def _progress_context(
    pipeline: Pipeline, sid: str, stage_index: int, title: str
) -> Path:
    context = pipeline.directory / f"progress-context-{sid}.json"
    _write_json(
        context,
        {
            "campaign": f"sr-pipeline-{pipeline.id}",
            "task": title,
            "completed_stages": stage_index,
            "total_stages": len(pipeline.stages),
            "stage_started_at": time.monotonic(),
            "event_path": str(pipeline.directory / f"progress-event-{sid}.json"),
        },
    )
    return context


@dataclass
class _ActiveStage:
    stage: Mapping[str, Any]
    child: subprocess.Popen
    handles: list[Any]
    signalled_at: float | None = None
    deadline: float | None = None
    timed_out: bool = False

    def stop(self) -> None:
        if self.child.poll() is not None:
            return
        now = time.monotonic()
        try:
            if self.signalled_at is None:
                os.killpg(self.child.pid, signal.SIGTERM)
                self.signalled_at = now
            elif now - self.signalled_at >= 10:
                os.killpg(self.child.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass

    def finish_timeout(self) -> None:
        # The stage leader can exit on TERM while a descendant still owns a lock.
        try:
            os.killpg(self.child.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass


def _complete_stage(pipeline, state, stage, attempt, gate, reporter):
    sid = stage["id"]
    record = state["stages"][sid]
    status = {"PASS": "passed", "INTERRUPTED": "interrupted", "WORKER_LOST": "interrupted"}.get(
        gate["decision"], "failed"
    )
    attempt.update(ended_at=_now(), gate=gate)
    attempt.pop("pid", None)
    if attempt.get("log"):
        attempt["result"] = (log_tail(Path(attempt["log"]), 1) or [""])[0]
    record["attempts"].append(attempt)
    record.pop("current", None)
    record["status"] = status
    running = [
        key for key, item in state["stages"].items() if item["status"] == "running"
    ]
    state["current_stage"] = next(iter(running), None)
    pipeline.save_state(state)
    if reporter:
        completed = sum(
            status in SATISFIED for status, _ in pipeline.effective(state).values()
        )
        failure = (gate["detail"] if gate.get("reason_code") == "SR_PIPELINE_STAGE_TIMEOUT"
                   else attempt.get("result") or gate["detail"])
        reporter.report(
            stage=f"{pipeline.id}: {stage.get('title', sid)}",
            phase=("complete" if status == "passed" else
                   "waiting for worker" if gate["decision"] == "WORKER_LOST" else
                   f"STOP: {failure[:300]}"),
            progress=100 if status == "passed" else 0,
            total_progress_all_tasks=100 * completed / len(pipeline.stages),
        )
    return status


def _evaluate_import(pipeline, stage, state):
    sid = stage["id"]
    value = pipeline.imports[sid]
    pipeline_id, separator, upstream_stage = value.partition("/")
    upstream = pipeline.directory.parent / pipeline_id
    if (
        separator
        and _ID.fullmatch(pipeline_id)
        and _ID.fullmatch(upstream_stage)
        and (upstream / "pipeline.json").is_file()
    ):
        if upstream == pipeline.directory:
            raise InputError(
                "SR_PIPELINE: an upstream import must name a different pipeline"
            )
        source = Pipeline(upstream)
        with source.lock():
            source_state = source.load_state()
            row = source_state["stages"].get(upstream_stage) or {}
            if row.get("status") != "passed" or not row.get("dir"):
                raise InputError(
                    f"SR_PIPELINE: upstream stage {value} has no passed run"
                )
            directory = Path(row["dir"]).resolve(strict=True)
            upstream_gate = evaluate_gate(
                source, source.by_id[upstream_stage], source_state, directory, None
            )
            if upstream_gate["decision"] != "PASS":
                raise InputError(
                    f"SR_PIPELINE: upstream gate failed for {value}: {upstream_gate['detail']}"
                )
    else:
        directory = pipeline._path(value, f"imported {sid}")
    if not directory.is_dir():
        raise InputError(f"SR_PIPELINE: imported run for {sid} is missing")
    if stage.get("dir_of") and directory != Path(
        state["stages"][pipeline.dir_owner(sid)]["dir"]
    ):
        raise InputError(
            "SR_PIPELINE: imported stages disagree on their shared namespace"
        )
    gate = evaluate_gate(pipeline, stage, state, directory, None)
    if gate["decision"] != "PASS":
        raise InputError(f"SR_PIPELINE: import gate failed for {sid}: {gate['detail']}")
    return directory, gate


def _record_import(pipeline, stage, state, reporter):
    sid = stage["id"]
    record = state["stages"][sid]
    attempt = {
        "attempt": len(record["attempts"]) + 1,
        "imported": True,
        "adopted": True,
    }
    try:
        resolved, gate = _evaluate_import(pipeline, stage, state)
        directory = str(resolved)
        attempt["dir"] = record["dir"] = directory
        gate["detail"] = "verified upstream import: " + gate["detail"]
    except SupervisorBusy:
        return False
    except (OSError, InputError, ValueError) as error:
        gate = {"decision": "FAIL", "detail": str(error)}
    _complete_stage(pipeline, state, stage, attempt, gate, reporter)
    return True


def _launch_stage(pipeline, state, stage, reporter, handles) -> _ActiveStage | None:
    sid = stage["id"]
    record = state["stages"][sid]
    attempt = {"attempt": len(record["attempts"]) + 1, "started_at": _now()}

    def prepare(directory: Path) -> None:
        nonlocal command, files
        command = [
            pipeline.render(item, state, sid, directory) for item in stage["argv"]
        ]
        if not command or any("\0" in item for item in command):
            raise InputError(
                f"SR_PIPELINE: {sid} has an empty command or null argument"
            )
        files = {
            Path(pipeline.render(target, state, sid, directory)): pipeline.render_json(
                template, state, sid, directory
            )
            for target, template in stage.get("files", {}).items()
        }
        # Render gate paths too so unresolved directories fail before launch.
        for check in stage.get("gate", {}).get("json", []):
            pipeline.render(check["file"], state, sid, directory)

    command, files = [], {}
    try:
        environment = _child_environment(pipeline)
        _check_temporary_directory(Path(environment["TMPDIR"]))
        if stage.get("dir_of"):
            owner = state["stages"][pipeline.dir_owner(sid)]
            if owner["status"] != "passed" or not owner.get("dir"):
                raise InputError(f"SR_PIPELINE: {sid} owner has not passed")
            directory = Path(owner["dir"])
            prepare(directory)
        else:
            directory = reserve_run_directory(
                pipeline.runs_root,
                pipeline.expand_vars(stage["family"]),
                prepare=prepare,
            )
        log = directory.parent / f"{directory.name}.{sid}.log"
        attempt.update(dir=str(directory), log=str(log))
        for path, value in files.items():
            path.parent.mkdir(parents=True, exist_ok=True)
            _write_json(path, value)
        index = sum(
            status in SATISFIED for status, _ in pipeline.effective(state).values()
        )
        title = stage.get("title", sid)
        context = _progress_context(pipeline, sid, index, title)
        environment["ARMPORT_PROGRESS_CONTEXT"] = str(context)
        record.update(status="running", dir=str(directory), current=attempt)
        state.update(status="running", current_stage=sid)
        state.pop("waiting", None)
        pipeline.save_state(state)
        started = time.monotonic()
        with log.open("ab") as output:
            child = subprocess.Popen(
                command,
                cwd=pipeline.repo,
                env=environment,
                stdout=output,
                stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL,
                start_new_session=True,
                pass_fds=tuple(h.fileno() for h in handles),
            )
    except (InputError, ValueError, OSError) as error:
        _complete_stage(
            pipeline,
            state,
            stage,
            attempt,
            {"decision": "FAIL", "detail": _LONG_HEX.sub("<identity>", str(error))},
            reporter,
        )
        return None
    attempt["pid"] = child.pid
    if reporter:
        reporter.report(
            stage=f"{pipeline.id}: {title}",
            phase="running",
            progress=0,
            total_progress_all_tasks=100 * index / len(pipeline.stages),
        )
    limit = stage.get("timeout_seconds")
    return _ActiveStage(stage, child, handles, deadline=started + limit if limit else None)


def _wait_and_take_over(
    pipeline: Pipeline, stopping: _StopRequest, arguments: list[str]
) -> None:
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
    os.execv(
        sys.executable,
        [
            sys.executable,
            "-m",
            "armport.sr_pipeline",
            "supervise",
            str(pipeline.directory),
            *arguments,
        ],
    )


def supervise(
    directory: Path,
    *,
    through: str | None = None,
    progress: bool = True,
    queue: bool = False,
) -> str:
    """Run ready stages until complete, failed, held, stopped or past ``through``."""
    pipeline = Pipeline(directory)
    allowed = pipeline.execution_scope(through)
    active: dict[str, _ActiveStage] = {}
    stopping = _StopRequest()
    previous = {s: signal.signal(s, stopping) for s in (signal.SIGTERM, signal.SIGINT)}
    handle = None
    try:
        if queue:
            arguments = (["--through", through] if through else []) + (
                [] if progress else ["--no-progress"]
            )
            _wait_and_take_over(pipeline, stopping, arguments)
            return "stopped"
        handle = pipeline.lock()
        marker = pipeline.directory / "queued.json"
        if pipeline.queued_pid() == os.getpid():
            marker.unlink(missing_ok=True)
        reporter = (
            ProgressReporter(
                script_name=f"sr-pipeline-{pipeline.id}",
                server=pipeline.definition.get("progress_server"),
            )
            if progress
            else None
        )
        state = pipeline.load_state()
        supervisor = {
            "pid": os.getpid(),
            "host": socket.gethostname(),
            "started_at": _now(),
            "process_start": process_start(os.getpid()),
            "through": through,
        }
        if state.get("qualification_attachment", {}).get("active"):
            raise InputError(
                "SR_PIPELINE: finish the legacy qualification attachment before resuming"
            )
        for record in state["stages"].values():  # A previous supervisor died mid-stage.
            if record["status"] == "running":
                current = record.pop("current", {})
                current.update(
                    ended_at=_now(),
                    gate={
                        "decision": "INTERRUPTED",
                        "detail": "supervisor exited during stage",
                    },
                )
                record["attempts"].append(current)
                record["status"] = "interrupted"
        for stage in pipeline.stages:
            record = state["stages"][stage["id"]]
            if (stage.get("dir_of") and record["status"] == "interrupted"
                    and not record.get("worker_reconnect")):
                _requeue(
                    pipeline,
                    state,
                    stage["id"],
                    keep_owner=stage.get("keep_owner_on_retry", False),
                )
        pipeline.verify_declared(state)
        state["supervisor"] = supervisor
        state.pop("stop_reason", None)
        state.pop("waiting", None)
        pipeline.save_state(state)
        _schedule_stages(pipeline, state, allowed, through, reporter, stopping, active)
        state.pop("current_stage", None)
        state.pop("waiting", None)
        state["supervisor"]["ended_at"] = _now()
        pipeline.save_state(state)
        if not stopping.requested:
            _consolidate_storage(pipeline, state, reporter)
        return state["status"]
    finally:
        for item in active.values():
            item.stop()
        for item in active.values():
            try:
                item.child.wait(timeout=10)
            except subprocess.TimeoutExpired:
                item.stop()
                item.child.wait()
            finally:
                _release(item.handles)
        for number, previous_handler in previous.items():
            signal.signal(number, previous_handler)
        if handle is not None:
            handle.close()


def _device_endpoints(pipeline, stage):
    resources = (pipeline.expand_vars(value) for value in stage.get("resources", ()))
    return tuple(dict.fromkeys(value.removeprefix("device:") for value in resources
                               if value.startswith(("device:http://", "device:https://"))))


def _recover_worker_stages(pipeline, state, allowed, active, next_probe, waiting):
    deferred = set()
    for sid in sorted(allowed):
        record = state["stages"][sid]
        if not record.get("worker_reconnect"):
            continue
        stage = pipeline.by_id[sid]
        keep_owner = stage.get("keep_owner_on_retry", False)
        owner = sid if keep_owner else pipeline.dir_owner(sid)
        affected = pipeline.dependents(owner)
        endpoints = _device_endpoints(pipeline, stage)
        now = time.monotonic()
        if not endpoints or any(active_sid in active for active_sid in affected):
            waiting[sid] = "waiting to retry worker stage"
        elif any(now < next_probe.get(endpoint, 0) for endpoint in endpoints):
            waiting[sid] = "waiting for worker to reconnect"
        else:
            environment = _child_environment(pipeline)
            offline = [endpoint for endpoint in endpoints if not worker_ready(endpoint, environment)]
            if not offline:
                # Only reuse a shared directory when its stage can preserve
                # partial output and resume from validated checkpoints.
                _requeue(pipeline, state, sid, keep_owner=keep_owner)
                pipeline.save_state(state)
                continue
            next_probe.update(dict.fromkeys(offline, time.monotonic() + _WAIT_SECONDS))
            waiting[sid] = "waiting for worker to reconnect"
        deferred.update(affected)
    return deferred


def _schedule_stages(pipeline, state, allowed, through, reporter, stopping, active):
    next_probe = {}
    while True:
        for sid, item in list(active.items()):
            if stopping.requested:
                item.stop()
            code = item.child.poll()
            if code is None:
                if item.deadline is not None and time.monotonic() >= item.deadline:
                    item.timed_out = True
                    item.stop()
                continue
            attempt = state["stages"][sid]["current"]
            attempt["exit_code"] = code
            if item.timed_out:
                item.finish_timeout()
                gate = {
                    "decision": "FAIL",
                    "reason_code": "SR_PIPELINE_STAGE_TIMEOUT",
                    "detail": f"stage timed out after {item.stage['timeout_seconds']}s",
                }
            elif stopping.requested:
                gate = {"decision": "INTERRUPTED", "detail": "stopped by request"}
            elif code == WORKER_TEMPFAIL and _device_endpoints(pipeline, item.stage):
                gate = {"decision": "WORKER_LOST", "detail": "waiting for worker to reconnect"}
                state["stages"][sid]["worker_reconnect"] = True
            else:
                gate = evaluate_gate(
                    pipeline, item.stage, state, Path(attempt["dir"]), code
                )
            _complete_stage(pipeline, state, item.stage, attempt, gate, reporter)
            _release(item.handles)
            del active[sid]

        if stopping.requested:
            if active:
                time.sleep(0.1)
                continue
            state.update(status="stopped", stop_reason="stopped by request")
            return

        waiting, held = {}, {}
        deferred = _recover_worker_stages(pipeline, state, allowed, active, next_probe, waiting)
        imported = False
        budget = pipeline.cpu_budget - sum(
            item.stage["cpu"] for item in active.values()
        )
        low_disk = _low_disk_reason(pipeline)
        for stage in pipeline.ready_stages(state, allowed):
            if stopping.requested:
                break
            sid = stage["id"]
            if sid in deferred:
                continue
            if sid in pipeline.imports:
                if _record_import(pipeline, stage, state, reporter):
                    imported = True
                else:
                    waiting[sid] = "waiting for upstream supervisor"
                continue
            if low_disk:
                held[sid] = low_disk
                continue
            if stage["cpu"] > budget:
                waiting[sid] = "waiting for CPU budget"
                continue
            decision, reason = _hold(pipeline, stage)
            if decision != "ok":
                (waiting if decision == "wait" else held)[sid] = reason
                continue
            names = [pipeline.expand_vars(r) for r in stage.get("resources", [])]
            names.append(f"namespace:{pipeline.id}/{pipeline.dir_owner(sid)}")
            taken = _acquire(pipeline, names, sid)
            if isinstance(taken, str):
                waiting[sid] = taken
                continue
            launched = None
            try:
                launched = _launch_stage(pipeline, state, stage, reporter, taken)
                if launched:
                    active[sid] = launched
                    budget -= stage["cpu"]
                    pipeline.save_state(state)
            finally:
                if launched is None:
                    _release(taken)
        if stopping.requested:
            continue
        if imported:
            continue

        if active or waiting:
            status = "running" if active else "waiting"
            if (state.get("status"), state.get("waiting"), state.get("held")) != (
                status,
                waiting,
                held,
            ):
                state.update(status=status, waiting=waiting, held=held)
                pipeline.save_state(state)
            if active:
                time.sleep(0.1)
            else:
                stopping.sleep(_WAIT_SECONDS)
            continue

        state["held"] = held
        effective = pipeline.effective(state)
        failed = [sid for sid, (status, _) in effective.items() if status == "failed"]
        status = pipeline.summary_status(state)
        if failed:
            state.update(status="failed", stop_reason=f"gate failed: {failed[0]}")
        elif through is not None and effective[through][0] in SATISFIED:
            state.update(
                status="idle", stop_reason=f"stopped after --through {through}"
            )
        elif held:
            first = next(iter(held))
            state.update(status="held", stop_reason=f"{first}: {held[first]}")
        elif status in {"complete", "blocked"}:
            state.update(
                status=status,
                stop_reason=None
                if status == "complete"
                else "remaining stages are blocked or need approval",
            )
        else:
            state.update(status="idle", stop_reason="no stage is ready")
        return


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
            if attempt.get("dir") and not attempt.get("imported"):
                recorded.add(Path(attempt["dir"]).resolve())
        if stage.get("dir_of"):
            directory = (
                state["stages"].get(pipeline.dir_owner(stage["id"]), {}).get("dir")
            )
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
    blocked = [
        path
        for path in frozen
        if any(
            other == path or other in path.parents or path in other.parents
            for other in open_dirs
        )
    ]
    frozen = [path for path in frozen if path not in blocked]
    return [
        path for path in frozen if not any(other in path.parents for other in frozen)
    ]


def _consolidate_storage(
    pipeline: Pipeline, state: dict[str, Any], reporter: ProgressReporter | None = None
) -> None:
    """Share identical bytes across this pipeline's frozen run directories.

    Runs only between stages (nothing of this pipeline is executing), so no
    stage can observe the inode swap. Paths and bytes never change; failures
    are reported and never alter the pipeline status.
    """
    if pipeline.definition.get("consolidate_storage", True) is False:
        return
    roots = frozen_run_directories(pipeline, state)
    root_paths = [str(root) for root in roots]
    if not roots or set(root_paths) <= set(state.get("consolidated_roots", [])):
        return
    cache = pipeline.render(
        str(pipeline.variables.get("CACHE", "armport-workspace/cache")),
        state,
        "storage",
        None,
    )
    index = pipeline.repo / cache / "sr-storage-inodes.sqlite3"
    command = [
        sys.executable,
        str(REPO_ROOT / "tools" / "sr_storage_consolidate.py"),
        "--minimum-bytes",
        "1",
        "--apply",
        "--index",
        str(index),
    ]
    for root in roots:
        command += ["--frozen-root", str(root)]
    if reporter:
        reporter.report(
            stage="storage consolidation", phase="checking frozen runs", progress=0
        )
    try:
        result = subprocess.run(
            command,
            cwd=pipeline.repo,
            env=_child_environment(pipeline),
            capture_output=True,
            text=True,
            timeout=_STORAGE_SECONDS,
            check=False,
        )
    except subprocess.TimeoutExpired:
        print(f"sr-pipeline storage=TIMEOUT roots={len(roots)}", flush=True)
        return
    summary = (result.stdout.strip().splitlines() or [""])[-1]
    if result.returncode:
        error = _LONG_HEX.sub(
            "<identity>",
            (result.stderr.strip().splitlines() or [summary or "unknown error"])[-1],
        )
        print(
            f"sr-pipeline storage=SKIPPED roots={len(roots)} error={error}", flush=True
        )
    else:
        print(f"sr-pipeline storage=PASS roots={len(roots)} {summary}", flush=True)
        state["consolidated_roots"] = root_paths
        pipeline.save_state(state)
    if reporter:
        reporter.report(
            stage="storage consolidation",
            phase="complete" if result.returncode == 0 else "failed",
            progress=100,
        )


def blockers(pipeline: Pipeline, state: Mapping[str, Any]) -> list[dict[str, str]]:
    """Root causes when nothing can run: failed gates, blocked or manual stages."""
    effective = pipeline.effective(state)
    result = [
        {"stage": sid, "status": status, "reason": reason or "gate failed; restart it"}
        for sid, (status, reason) in effective.items()
        if status == "failed"
        or status == "manual"
        or (status == "blocked" and not reason.startswith("waits on "))
    ]
    return sorted(
        result, key=lambda item: item["status"] != "failed"
    )  # Failures first.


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
    allowed = pipeline.execution_scope(through)
    if not running:
        state = pipeline.load_state()
        if not pipeline.ready_stages(state, allowed) and not state.get(
            "qualification_attachment", {}
        ).get("active"):
            causes = blockers(pipeline, state)
            detail = (
                "; ".join(f"{c['stage']} ({c['reason']})" for c in causes[:3])
                or "everything passed"
            )
            raise InputError(f"SR_PIPELINE: nothing to run in {pipeline.id}: {detail}")
    command = [
        sys.executable,
        "-m",
        "armport.sr_pipeline",
        "supervise",
        str(pipeline.directory),
    ]
    if through:
        command += ["--through", through]
    if queue and running:
        command.append("--queue")
    environment = dict(os.environ)
    environment["PYTHONPATH"] = os.pathsep.join(
        filter(None, [str(pipeline.source_root), environment.get("PYTHONPATH")])
    )
    log = pipeline.directory / "supervisor.log"
    # The launcher spawns the supervisor in its own session and exits, so the
    # supervisor is never a child (or zombie) of a long-lived caller.
    launcher = subprocess.run(
        [sys.executable, "-c", _LAUNCHER, str(log), str(pipeline.repo), *command],
        env=environment,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if launcher.returncode or not launcher.stdout.strip().isdigit():
        raise InputError(
            f"SR_PIPELINE: supervisor launch failed; see {pipeline.id}/supervisor.log"
        )
    pid = int(launcher.stdout.strip())
    for _ in range(50):  # Wait until the supervisor owns the lock or its queue slot.
        if (
            pipeline.queued_pid() == pid
            if queue and running
            else pipeline.supervisor_running()
        ) or not _pid_alive(pid):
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
    supervisor = state.get("supervisor") or {}
    pid, started = supervisor.get("pid"), supervisor.get("process_start")
    if (
        not supervisor.get("ended_at")
        and supervisor.get("host") == socket.gethostname()
        and started is not None
        and process_start(pid) == started
    ):
        try:
            # Pin the process before rechecking its start time to prevent PID-reuse races.
            descriptor = os.pidfd_open(pid)
            try:
                if process_start(pid) == started:
                    signal.pidfd_send_signal(descriptor, signal.SIGTERM)
                    stopped = True
            finally:
                os.close(descriptor)
        except ProcessLookupError:
            pass
    return stopped


def _requeue(
    pipeline: Pipeline,
    state: dict[str, Any],
    stage_id: str,
    *,
    keep_owner: bool = False,
) -> list[str]:
    affected = pipeline.dependents(
        stage_id if keep_owner else pipeline.dir_owner(stage_id)
    )
    for sid in affected:
        record = state["stages"][sid]
        record["status"] = "pending"
        record.pop("dir", None)
        record.pop("current", None)
        record.pop("worker_reconnect", None)
    return affected


def restart(directory: Path, stage_id: str, *, keep_owner: bool = False) -> list[str]:
    """Re-queue a stage (from its directory owner) and every dependent stage.

    ``keep_owner`` retries a shared-namespace stage inside its passed owner's
    directory; the owner's own run record is untouched. The stage's tool must
    accept a retry there (failed artifacts moved aside by the operator).
    A graph may opt stages into retaining a passed owner on retry.
    """
    pipeline = Pipeline(directory)
    if stage_id not in pipeline.by_id:
        raise InputError(f"SR_PIPELINE: unknown stage {stage_id}")
    with pipeline.lock():
        state = pipeline.load_state()
        owner = pipeline.dir_owner(stage_id)
        if (
            owner != stage_id
            and pipeline.by_id[stage_id].get("keep_owner_on_retry")
            and state["stages"][owner]["status"] == "passed"
        ):
            keep_owner = True
        if keep_owner:
            owner = pipeline.dir_owner(stage_id)
            if owner == stage_id:
                raise InputError(
                    f"SR_PIPELINE: {stage_id} owns its directory; nothing to keep"
                )
            if state["stages"][owner]["status"] != "passed":
                raise InputError(
                    f"SR_PIPELINE: {stage_id} owner {owner} has not passed"
                )
        affected = _requeue(pipeline, state, stage_id, keep_owner=keep_owner)
        state.update(status="idle", stop_reason=f"restart requested from {affected[0]}")
        pipeline.save_state(state)
    return affected


def _satisfied_dependencies(
    pipeline: Pipeline, state: Mapping[str, Any], stage: Mapping[str, Any]
) -> bool:
    statuses = pipeline.effective(state)
    return all(statuses[dep][0] in SATISFIED for dep in stage["after"])


def adopt(
    directory: Path,
    stage_id: str,
    run: Path,
    *,
    log: Path | None = None,
    source_run: Path | None = None,
) -> dict[str, Any]:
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
                raise InputError(
                    f"SR_PIPELINE: {stage_id} must adopt its owner's directory"
                )
        if not run.is_dir():
            raise InputError(f"SR_PIPELINE: {run} is not a run directory")
        gate = evaluate_gate(pipeline, stage, state, run, None)
        if gate["decision"] != "PASS":
            raise InputError(
                f"SR_PIPELINE: adopted run fails its gate: {gate['detail']}"
            )
        record = state["stages"][stage_id]
        attempt = {
            "attempt": len(record["attempts"]) + 1,
            "dir": str(run),
            "adopted": True,
            "ended_at": _now(),
            "gate": gate,
            "log": str(log) if log else None,
            "result": (log_tail(log, 1) or [""])[0] if log else "",
        }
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
        attempt = {
            "attempt": len(record["attempts"]) + 1,
            "approved": True,
            "ended_at": _now(),
            "gate": {"decision": "PASS", "detail": "approved"},
            "result": note.strip()[:400],
        }
        record["attempts"].append(attempt)
        record["status"] = "passed"
        pipeline.save_state(state)
        return attempt


def _reused_timing(
    record: Mapping[str, Any],
    attempt: Mapping[str, Any] | None,
    sources: dict[str, str | None],
) -> Mapping[str, Any] | None:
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
                    value = _read_json(Path(run) / "execution-resume.json").get(
                        "source"
                    )
                    sources[run] = value if isinstance(value, str) else None
                except (OSError, ValueError, InputError):
                    sources[run] = None
            source = sources[run]
        if not source:
            return None
        attempt = next(
            (
                item
                for item in reversed(record["attempts"])
                if item.get("dir") == source
                and (item.get("gate") or {}).get("decision") == "PASS"
            ),
            None,
        )
    if (
        attempt
        and not attempt.get("approved")
        and attempt.get("started_at")
        and attempt.get("ended_at")
    ):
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
        last = record.get("current") or (
            record["attempts"][-1] if record["attempts"] else None
        )
        if record.get("status") == "passed" and not record.get("current"):
            # Show the attempt that produced the result, not a later
            # interrupted retry or a re-attachment of the same directory.
            produced = [
                item
                for item in record["attempts"]
                if item.get("dir") == record.get("dir")
                and (item.get("gate") or {}).get("decision") == "PASS"
            ]
            last = next(
                (item for item in produced if not item.get("adopted")),
                produced[-1] if produced else last,
            )
        log = Path(last["log"]) if last and last.get("log") else None
        stage_status, reason = effective[stage["id"]]
        stage_event = event
        if stage_status == "running" and running:
            stage_event_path = pipeline.directory / f"progress-event-{stage['id']}.json"
            if stage_event_path.exists():
                try:
                    stage_event = _read_json(stage_event_path).get("event")
                except (OSError, ValueError, InputError):
                    stage_event = None
        if stage_status == "running" and not running:
            stage_status = "interrupted"
        if stage["id"] in waiting:
            stage_status, reason = "waiting", waiting[stage["id"]]
        elif stage["id"] in held and stage_status == "pending":
            stage_status, reason = "held", held[stage["id"]]
        # Adoption time is not execution time. Known reused artifacts retain
        # the measured source attempt's timestamps; external ones stay untimed.
        reused = (
            _reused_timing(record, last, reuse_sources)
            if last and last.get("adopted")
            else None
        )
        timed = bool(last) and not last.get("adopted") and not last.get("approved")
        timing = reused or (last if timed else None)
        started_at = timing.get("started_at") if timing else None
        ended_at = timing.get("ended_at") if timing else None
        stages.append(
            {
                "id": stage["id"],
                "title": stage.get("title", stage["id"]),
                "description": stage.get("description", ""),
                "group": stage.get("group", ""),
                "after": stage["after"],
                "status": stage_status,
                "reason": reason,
                "attempts": len(record["attempts"]),
                "manual": stage.get("manual") is not None,
                "resources": [
                    pipeline.expand_vars(r) for r in stage.get("resources", [])
                ],
                "dir": record.get("dir"),
                "run": Path(record["dir"]).name if record.get("dir") else None,
                "started_at": started_at,
                "ended_at": ended_at,
                "timing_source_run": Path(reused["dir"]).name if reused else None,
                "approved": bool(last and last.get("approved")),
                "exit_code": last.get("exit_code") if last else None,
                "gate": last.get("gate")
                if last and stage_status != "running"
                else None,
                "adopted": bool(last and last.get("adopted")),
                "recovered": bool(last and last.get("recovered")),
                "timing_observed": bool(last and last.get("timing_observed")),
                "result": last.get("result") if last else None,
                "log_tail": log_tail(log, log_lines)
                if stage_status in {"running", "failed", "interrupted"}
                else [],
                "progress": _event_progress(stage_event)
                if stage_status == "running"
                else None,
                "index": index,
            }
        )
    count = lambda *names: sum(1 for item in stages if item["status"] in names)  # noqa: E731
    return {
        "id": pipeline.id,
        "title": pipeline.definition.get("title", pipeline.id),
        "project": pipeline.definition.get("project"),
        "graph": pipeline.graph_id,
        "status": status,
        "supervisor_running": running,
        "queued": queued,
        "stop_reason": state.get("stop_reason"),
        "current_stage": state.get("current_stage") if running else None,
        "updated_at": state.get("updated_at"),
        "passed": count("passed", "skipped"),
        "skipped": count("skipped"),
        "blocked": count("blocked", "manual"),
        "total": len(stages),
        "holds": [
            {
                "resource": name,
                "pipeline": rule.get("pipeline"),
                **dict(zip(("state", "detail"), hold_state(pipeline, name), strict=True)),
            }
            for name, rule in pipeline.hold.items()
        ],
        "runnable": bool(pipeline.ready_stages(state)),
        "blockers": blockers(pipeline, state),
        "stages": stages,
    }


def _event_progress(event: Any) -> dict[str, Any] | None:
    if not isinstance(event, dict):
        return None
    keep = (
        "phase",
        "progress",
        "items_completed",
        "items_total",
        "completed",
        "total",
        "eta",
        "cpus_active",
        "cpus_total",
    )
    return {
        key: event[key] for key in keep if isinstance(event.get(key), (int, float, str))
    }


def discover(root: Path) -> Iterator[Path]:
    if root.is_dir():
        for child in sorted(root.iterdir()):
            if (child / "pipeline.json").is_file():
                yield child


# -- CLI ----------------------------------------------------------------------------------
def _status_lines(document: Mapping[str, Any]) -> list[str]:
    lines = [
        f"pipeline={document['id']} status={document['status']} "
        f"passed={document['passed']}/{document['total']}"
        + (" queued" if document.get("queued") else "")
        + (f" reason={document['stop_reason']}" if document.get("stop_reason") else "")
    ]
    for stage in document["stages"]:
        gate = stage.get("gate") or {}
        detail = stage.get("reason") or gate.get("detail")
        lines.append(
            f"  {stage['status']:<11} {stage['id']:<26} {stage.get('run') or '-'}"
            + (f"  [{detail}]" if detail else "")
        )
    return lines


def main(argv: Sequence[str] | None = None) -> int:
    import argparse

    parser = argparse.ArgumentParser(
        prog="sr_pipeline", description=__doc__.splitlines()[0]
    )
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("plan", "status", "stop"):
        commands.add_parser(name).add_argument("pipeline", type=Path)
    for name in ("start", "supervise"):
        item = commands.add_parser(name)
        item.add_argument("pipeline", type=Path)
        item.add_argument("--through", help="stop after this stage passes")
        item.add_argument(
            "--queue",
            action="store_true",
            help="wait for the running supervisor to exit, then continue",
        )
        if name == "supervise":
            item.add_argument("--no-progress", action="store_true")
    item = commands.add_parser(
        "restart", help="re-queue a stage and its dependents, then start"
    )
    item.add_argument("pipeline", type=Path)
    item.add_argument("stage")
    item.add_argument("--no-start", action="store_true")
    item.add_argument("--through")
    item.add_argument(
        "--keep-owner",
        action="store_true",
        help="retry a dir_of stage in its passed owner's directory",
    )
    item = commands.add_parser(
        "adopt", help="record an existing passed run for a stage"
    )
    item.add_argument("pipeline", type=Path)
    item.add_argument("stage")
    item.add_argument("run", type=Path)
    item.add_argument("--log", type=Path)
    item.add_argument(
        "--source-run", type=Path, help="original run whose artifacts are reused"
    )
    item = commands.add_parser("approve", help="confirm a manual stage")
    item.add_argument("pipeline", type=Path)
    item.add_argument("stage")
    item.add_argument("--note", required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "supervise":
            result = supervise(
                args.pipeline,
                through=args.through,
                progress=not args.no_progress,
                queue=args.queue,
            )
            print(f"sr-pipeline supervise={result}")
        elif args.command == "start":
            pid = start(args.pipeline, through=args.through, queue=args.queue)
            print(f"sr-pipeline started pid={pid}")
        elif args.command == "restart":
            affected = restart(args.pipeline, args.stage, keep_owner=args.keep_owner)
            print(f"sr-pipeline requeued={','.join(affected)}")
            if not args.no_start:
                print(
                    f"sr-pipeline started pid={start(args.pipeline, through=args.through)}"
                )
        elif args.command == "stop":
            print(
                "sr-pipeline stop="
                + ("requested" if stop(args.pipeline) else "not-running")
            )
        elif args.command == "adopt":
            attempt = adopt(
                args.pipeline,
                args.stage,
                args.run,
                log=args.log,
                source_run=args.source_run,
            )
            print(f"sr-pipeline adopted={args.stage} gate={attempt['gate']['detail']}")
        elif args.command == "approve":
            approve(args.pipeline, args.stage, args.note)
            print(f"sr-pipeline approved={args.stage}")
        elif args.command == "plan":
            pipeline = Pipeline(args.pipeline)
            state = pipeline.load_state()
            effective = pipeline.effective(state)
            for stage in pipeline.display_order(effective):
                status, reason = effective[stage["id"]]
                print(
                    f"{status:<11} {stage['id']:<26} after={','.join(stage['after']) or '-'}"
                    + (f"  [{reason}]" if reason else "")
                )
            print(f"sr-pipeline plan=VALID stages={len(pipeline.stages)}")
        else:
            print("\n".join(_status_lines(snapshot(args.pipeline))))
    except (InputError, OSError, ValueError) as error:
        print(f"sr-pipeline error: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

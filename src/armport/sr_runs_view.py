"""Read-only dashboard views of SR pipeline runs: attempts, results and opcode coverage.

Every view is rebuilt from the pipeline state and the run directories; nothing is
written. Run directories are addressed by ``ref``, their path relative to the
workspace that holds ``pipelines/``, and must sit directly in a pipeline's
``runs_root``.
"""

from __future__ import annotations

import json
import os
import re
import threading
from collections import defaultdict
from pathlib import Path
from typing import Any, Iterator

from . import sr_pipeline
from .errors import InputError
from .opcode_families import arm_mnemonic_family

RESULT_MAX_BYTES = 2 * 1024 * 1024
_RESULT_SCAN_DEPTH = 3
_RESULT_SCAN_MAX_ENTRIES = 400  # Larger directories hold per-function output.
_RESULT_LIMIT = 80
_DOCUMENTS_INLINE = 6
_DOCUMENTS_INLINE_BYTES = 3 * 1024 * 1024
_LOG_TAIL_LINES = 40
_LOG_TAIL_BYTES = 64 * 1024
# Names that hold a decision or totals rank above plans, manifests and tables.
_RESULT_WORDS = (
    ("summary", 6), ("report", 5), ("gate", 5), ("status", 3), ("check", 3),
    ("decision", 3), ("ledger", -2), ("plan", -3), ("manifest", -3),
    ("config", -4), ("table", -4), ("progress", -5), ("binding", -1),
)


class RunNotFound(KeyError):
    """The ref is not a run directory of any known pipeline."""


def _pipelines(pipelines_root: Path) -> Iterator[sr_pipeline.Pipeline]:
    for directory in sr_pipeline.discover(pipelines_root):
        try:
            yield sr_pipeline.Pipeline(directory)
        except (InputError, OSError, ValueError):
            continue


def _ref(path: Path | str | None, workspace: Path) -> str | None:
    if not path:
        return None
    try:
        return str(Path(path).resolve().relative_to(workspace))
    except ValueError:
        return None


def pipeline_runs(pipelines_root: Path) -> dict[str, Any]:
    """Every pipeline with each stage's attempts and the other runs in its runs root."""

    workspace = pipelines_root.resolve().parent
    pipelines: list[dict[str, Any]] = []
    referenced: dict[Path, set[str]] = defaultdict(set)
    roots: dict[Path, list[str]] = defaultdict(list)
    for pipeline in _pipelines(pipelines_root):
        try:
            view = sr_pipeline.snapshot(pipeline.directory, log_lines=0)
            state = pipeline.load_state()
        except (InputError, OSError, ValueError) as error:
            pipelines.append({"id": pipeline.id, "status": "invalid", "error": str(error),
                              "stages": [], "other_runs": []})
            continue
        root = pipeline.runs_root
        roots[root].append(pipeline.id)
        stages = []
        for stage in view["stages"]:
            record = state["stages"].get(stage["id"], {})
            attempts = []
            for attempt in record.get("attempts", []):
                directory = attempt.get("dir")
                if directory:
                    referenced[root].add(Path(directory).name)
                attempts.append({
                    "attempt": attempt.get("attempt"),
                    "run": Path(directory).name if directory else None,
                    "ref": _ref(directory, workspace),
                    "exists": bool(directory) and Path(directory).is_dir(),
                    "decision": (attempt.get("gate") or {}).get("decision"),
                    "exit_code": attempt.get("exit_code"),
                    "result": attempt.get("result"),
                    "adopted": bool(attempt.get("adopted")),
                    "started_at": attempt.get("started_at"),
                    "ended_at": attempt.get("ended_at"),
                })
            current = record.get("dir") or stage.get("dir")
            if current:
                referenced[root].add(Path(current).name)
            stages.append({
                "id": stage["id"],
                "title": stage.get("title"),
                "description": stage.get("description"),
                "status": stage.get("status"),
                "reason": stage.get("reason"),
                "group": stage.get("group"),
                "run": stage.get("run"),
                "ref": _ref(current, workspace),
                "result": stage.get("result"),
                "gate": stage.get("gate"),
                "attempts": attempts[::-1],
            })
        pipelines.append({
            "id": view["id"],
            "title": view.get("title"),
            "project": view.get("project"),
            "graph": view.get("graph"),
            "status": view.get("status"),
            "stop_reason": view.get("stop_reason"),
            "supervisor_running": view.get("supervisor_running"),
            "passed": view.get("passed"),
            "skipped": view.get("skipped"),
            "total": view.get("total"),
            "runs_root": _ref(root, workspace),
            "stages": stages,
        })
    others = {root: _other_runs(root, referenced[root], workspace) for root in roots}
    for item in pipelines:
        root = next((root for root, ids in roots.items() if item["id"] in ids), None)
        item["other_runs"] = others.get(root, []) if root else []
    return {"pipelines": pipelines}


def _other_runs(root: Path, referenced: set[str], workspace: Path) -> list[dict[str, Any]]:
    """Run directories no pipeline attempt points at: manual and superseded runs."""

    runs = []
    try:
        entries = list(os.scandir(root))
    except OSError:
        return []
    for entry in entries:
        if entry.name in referenced or entry.name.startswith(".") or not entry.is_dir():
            continue
        try:
            modified = entry.stat().st_mtime
        except OSError:
            continue
        runs.append({"run": entry.name, "ref": _ref(entry.path, workspace), "modified": modified})
    runs.sort(key=lambda item: (-item["modified"], item["run"]))
    return runs


def _run_directory(pipelines_root: Path, ref: str) -> tuple[Path, Path]:
    workspace = pipelines_root.resolve().parent
    if not ref or "\x00" in ref or Path(ref).is_absolute():
        raise RunNotFound(ref)
    candidate = (workspace / ref).resolve()
    known = {pipeline.runs_root for pipeline in _pipelines(pipelines_root)}
    if candidate.parent not in known:
        raise RunNotFound(ref)
    return candidate, workspace


def run_detail(pipelines_root: Path, ref: str, *, stage: str | None = None) -> dict[str, Any]:
    """One run: the stages that used it, its logs and its result documents."""

    directory, workspace = _run_directory(pipelines_root, ref)
    used_by = []
    log_paths: list[Path] = []
    for pipeline in _pipelines(pipelines_root):
        if pipeline.runs_root != directory.parent:
            continue
        try:
            state = pipeline.load_state()
        except (InputError, OSError, ValueError):
            continue
        for stage_id, record in state["stages"].items():
            for attempt in record.get("attempts", []):
                if not attempt.get("dir") or Path(attempt["dir"]).resolve() != directory:
                    continue
                used_by.append({
                    "pipeline": pipeline.id,
                    "stage": stage_id,
                    "attempt": attempt.get("attempt"),
                    "current": record.get("dir") and Path(record["dir"]).resolve() == directory,
                    "decision": (attempt.get("gate") or {}).get("decision"),
                    "gate_detail": (attempt.get("gate") or {}).get("detail"),
                    "exit_code": attempt.get("exit_code"),
                    "result": attempt.get("result"),
                    "adopted": bool(attempt.get("adopted")),
                    "started_at": attempt.get("started_at"),
                    "ended_at": attempt.get("ended_at"),
                })
                if attempt.get("log") and Path(attempt["log"]) not in log_paths:
                    log_paths.append(Path(attempt["log"]))
    for path in sorted(directory.parent.glob(f"{glob_escape(directory.name)}.*.log")):
        if path not in log_paths:
            log_paths.append(path)
    exists = directory.is_dir()
    results = _result_files(directory, stage) if exists else []
    documents = []
    budget = _DOCUMENTS_INLINE_BYTES
    for item in results[:_DOCUMENTS_INLINE]:
        if item["size"] > budget:
            continue
        document = _read_result(directory / item["path"])
        if document is not None:
            documents.append({"path": item["path"], "document": document})
            budget -= item["size"]
    return {
        "run": directory.name,
        "ref": _ref(directory, workspace),
        "exists": exists,
        "modified": directory.stat().st_mtime if exists else None,
        "used_by": sorted(used_by, key=lambda item: (item["pipeline"], item["stage"], item["attempt"] or 0)),
        "logs": [_log_tail(path) for path in log_paths if path.is_file()],
        "results": results,
        "documents": documents,
    }


def run_result(pipelines_root: Path, ref: str, path: str) -> dict[str, Any]:
    directory, _ = _run_directory(pipelines_root, ref)
    candidate = (directory / path).resolve()
    try:
        candidate.relative_to(directory)
    except ValueError as error:
        raise RunNotFound(path) from error
    if candidate.suffix != ".json" or not candidate.is_file():
        raise RunNotFound(path)
    if candidate.stat().st_size > RESULT_MAX_BYTES:
        raise ValueError(f"{path} is larger than {RESULT_MAX_BYTES // (1024 * 1024)} MiB")
    document = _read_result(candidate)
    if document is None:
        raise ValueError(f"{path} is not valid JSON")
    return {"path": path, "document": document}


def glob_escape(value: str) -> str:
    return re.sub(r"([*?\[])", r"[\1]", value)


def _result_files(directory: Path, stage: str | None) -> list[dict[str, Any]]:
    """Small JSON results near the top of a run, best candidates first."""

    tokens = [
        token for token in re.split(r"[-._]", (stage or "").lower())
        if token and token not in {"opt", "sr"} and not token.isdigit()
    ]
    found: list[dict[str, Any]] = []

    def walk(path: Path, depth: int) -> None:
        try:
            entries = sorted(os.scandir(path), key=lambda entry: entry.name)
        except OSError:
            return
        if len(entries) > _RESULT_SCAN_MAX_ENTRIES:
            return
        for entry in entries:
            if not entry.name.endswith(".json") or not entry.is_file(follow_symlinks=False):
                continue
            size = entry.stat().st_size
            if size > RESULT_MAX_BYTES:
                continue
            relative = str(Path(entry.path).relative_to(directory))
            found.append({"path": relative, "size": size,
                          "score": _result_score(relative, depth, tokens)})
        if depth < _RESULT_SCAN_DEPTH:
            for entry in entries:
                if entry.is_dir(follow_symlinks=False):
                    walk(Path(entry.path), depth + 1)

    walk(directory, 0)
    found.sort(key=lambda item: (-item["score"], item["path"]))
    return found[:_RESULT_LIMIT]


def _result_score(relative: str, depth: int, tokens: list[str]) -> int:
    name = relative.lower()
    score = sum(weight for word, weight in _RESULT_WORDS if word in Path(name).name)
    score += 4 * sum(1 for token in tokens if token in name)
    if "/shards/" in f"/{name}":
        score -= 12  # Per-shard copies of a summary the parent already totals.
    return score - 3 * depth


def _read_result(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError):
        return None


def _log_tail(path: Path) -> dict[str, Any]:
    size = path.stat().st_size
    with path.open("rb") as handle:
        handle.seek(max(0, size - _LOG_TAIL_BYTES))
        text = handle.read().decode("utf-8", errors="replace")
    lines = text.splitlines()[-_LOG_TAIL_LINES:]
    return {"name": path.name, "size": size, "lines": lines}


# -- Opcode coverage: census exact PCs against the device-qualified form ledger ---------

_coverage_cache: dict[tuple[Any, ...], dict[str, Any]] = {}
_coverage_lock = threading.Lock()


def opcode_coverage(pipelines_root: Path, pipeline_id: str) -> dict[str, Any]:
    pipeline = next((item for item in _pipelines(pipelines_root) if item.id == pipeline_id), None)
    if pipeline is None:
        raise KeyError(pipeline_id)
    state = pipeline.load_state()
    workspace = pipelines_root.resolve().parent
    census: list[tuple[str, Path]] = []
    ledgers: list[tuple[str, Path]] = []
    for stage_id, record in sorted(state["stages"].items()):
        directory = record.get("dir")
        if not directory or record.get("status") != "passed":
            continue
        base = Path(directory)
        if stage_id.startswith("funnel."):
            forms = base / "survey" / "census" / "forms.jsonl"
            if forms.is_file():
                census.append((stage_id.split(".", 1)[1], forms))
        elif stage_id == "a9":
            ledger = base / "a9" / "form-ledger.json"
            if ledger.is_file():
                ledgers = [(stage_id, ledger)]
    if not ledgers:
        # Without the merged A9 ledger, the class campaigns are the device evidence.
        for stage_id, record in sorted(state["stages"].items()):
            if re.fullmatch(r"a[5-8]-campaign", stage_id) and record.get("status") == "passed":
                ledger = Path(record["dir"]) / "campaign" / "form-ledger.json"
                if ledger.is_file():
                    ledgers.append((stage_id, ledger))
    key = tuple((label, str(path), path.stat().st_mtime_ns, path.stat().st_size)
                for label, path in census + ledgers)
    with _coverage_lock:
        cached = _coverage_cache.get(key)
        if cached is None:
            cached = _aggregate_coverage(census, ledgers, workspace)
            _coverage_cache.clear()  # One pipeline at a time keeps memory flat.
            _coverage_cache[key] = cached
    return {"pipeline": pipeline.id, "title": pipeline.definition.get("title", pipeline.id), **cached}


def _aggregate_coverage(
    census: list[tuple[str, Path]], ledgers: list[tuple[str, Path]], workspace: Path
) -> dict[str, Any]:
    rows: dict[str, dict[str, Any]] = {}

    def row(family: str) -> dict[str, Any]:
        return rows.setdefault(family, {
            "opcode": family, "pcs": 0, "forms": 0, "instances": 0,
            "qualified_pcs": 0, "waived_pcs": 0, "other_pcs": 0, "libraries": {},
            "waived_reasons": {},
        })

    for library, path in census:
        with path.open(encoding="utf-8") as handle:
            for line in handle:
                if not line.strip():
                    continue
                record = json.loads(line)
                family = arm_mnemonic_family(record["form_key"].get("base_mnemonic"))
                if not family:
                    continue
                item = row(family)
                pcs = int(record.get("pc_count") or 0)
                item["pcs"] += pcs
                item["forms"] += 1
                item["instances"] += int(record.get("instance_count") or 0)
                item["libraries"][library] = item["libraries"].get(library, 0) + pcs
    status_totals: dict[str, int] = defaultdict(int)
    for _, path in ledgers:
        document = json.loads(path.read_text(encoding="utf-8"))
        for form in document.get("forms", []):
            family = arm_mnemonic_family(form.get("form_key", {}).get("base_mnemonic"))
            if not family:
                continue
            item = row(family)
            for instance in form.get("instances", []):
                pcs = int(instance.get("accepted_pc_count") or 0)
                status = str(instance.get("status") or "unknown")
                status_totals[status] += pcs
                if status == "qualified":
                    item["qualified_pcs"] += pcs
                elif status == "waived":
                    item["waived_pcs"] += pcs
                    reason = str(instance.get("reason") or "unspecified")
                    item["waived_reasons"][reason] = item["waived_reasons"].get(reason, 0) + pcs
                else:
                    item["other_pcs"] += pcs
        del document
    items = sorted(rows.values(), key=lambda item: (-item["pcs"], item["opcode"]))
    for item in items:
        # Census PCs the ledger does not cover were held out to fallback lookup.
        item["held_out_pcs"] = max(0, item["pcs"] - item["qualified_pcs"] - item["waived_pcs"])
        item["coverage_percent"] = (
            min(100.0, 100.0 * item["qualified_pcs"] / item["pcs"]) if item["pcs"] else None
        )
    return {
        "census": [{"library": label, "path": _ref(path, workspace)} for label, path in census],
        "ledgers": [{"stage": label, "path": _ref(path, workspace)} for label, path in ledgers],
        "total_pcs": sum(item["pcs"] for item in items),
        "qualified_pcs": sum(item["qualified_pcs"] for item in items),
        "waived_pcs": sum(item["waived_pcs"] for item in items),
        "held_out_pcs": sum(item["held_out_pcs"] for item in items),
        "status_pcs": dict(status_totals),
        "items": items,
    }


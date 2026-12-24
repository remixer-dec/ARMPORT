"""Artifact-backed project API and static dashboard service."""

from __future__ import annotations

import base64
import hashlib
import json
import mimetypes
import os
import re
import socket
import sys
import threading
import time
from bisect import bisect_right
from collections import Counter, defaultdict
from dataclasses import dataclass
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit
from urllib.request import urlopen

from .contracts import PROJECT_SERVICE_SCHEMA_VERSION
from .errors import InputError, ToolchainError
from .opcode_families import arm_mnemonic_family
from .verify import resolve_assembler
from . import sr_artifacts, sr_pipeline, sr_pipeline_create, sr_runs_view
from .io import read_json, read_jsonl, sha256_file, stable_digest, write_json
from .project_jobs import (
    JOB_EVENTS_FILENAME,
    JOB_FILENAME,
    ProjectJobController,
    ProjectJobError,
)

PROJECT_API_VERSION = 1
WORKSPACE_DIRECTORIES = ("inputs", "configs", "runs", "keys")
_INPUT_UPLOAD_SUFFIXES = {".apk", ".so"}
_CONFIG_UPLOAD_SUFFIXES = {".json"}
_MAX_INPUT_UPLOAD_BYTES = 4 * 1024 * 1024 * 1024
_MAX_APK_UPLOAD_BYTES = 1024 * 1024 * 1024  # Held in memory; larger APKs are opened by path.
_MAX_TRANSLATION_BODY_BYTES = 32 * 1024 * 1024  # A new pipeline, with its game's translations.
_MAX_CONFIG_UPLOAD_BYTES = 4 * 1024 * 1024
_AOSP_TESTKEY_REVISION = "997b896"
_AOSP_TESTKEY_FILES = {
    "testkey.pk8": {
        "sha256": "495675d32e89a149d5abe191f4e9c0e218b9068714e9b53a7c91e164a0741a23",
    },
    "testkey.x509.pem": {
        "sha256": "a4384ba815b9499a5ce349b4e33c1755278873fe2eac150a068823f526e6dbde",
    },
}
_AOSP_TESTKEY_BASE_URL = (
    "https://android.googlesource.com/platform/build/+/"
    f"{_AOSP_TESTKEY_REVISION}/target/product/security"
)
_RUN_MARKERS = (
    "summary.json",
    "run-state.json",
    "run-manifest.json",
    "translation-events.jsonl",
    "apk-report.json",
    JOB_FILENAME,
    JOB_EVENTS_FILENAME,
)
_RUN_SCAN_PRUNE_DIRECTORIES = {
    "cache",
    "configs",
    "function-shards",
    "generated",
    "inputs",
    "keys",
    "manifests",
    "object-reports",
    "objects",
}
_SNAPSHOT_ARTIFACTS = {
    "summary": "summary.json",
    "state": "run-state.json",
    "manifest": "run-manifest.json",
    "compatibility": "compatibility-report.json",
    "engine_summary": "engine-summary.json",
    "dependency_resolution": "dependency-resolution.json",
    "elf_audit": "elf-audit.json",
    "loader_validation": "loader-validation.json",
    "validation": "validation.json",
    "application_validation": "application-validation.json",
    "reproducibility": "reproducibility.json",
    "apk_inventory": "apk-inventory.json",
    "apk_plan": "apk-plan.json",
    "apk_report": "apk-report.json",
}
_DOWNLOAD_ARTIFACTS = {
    **_SNAPSHOT_ARTIFACTS,
    "translation_plan": "translation-plan.json",
    "translation_coverage": "translation-coverage.jsonl",
    "translation_events": "translation-events.jsonl",
    "failures": "failures.jsonl",
    "module_inventory": "module_inventory.json",
    "module_plan": "module_plan.json",
    "job": JOB_FILENAME,
    "project_events": JOB_EVENTS_FILENAME,
}
_SECRET_PARTS = (
    "api_key",
    "apikey",
    "authorization",
    "bearer",
    "credential",
    "password",
    "secret",
    "token",
)


@dataclass(frozen=True, slots=True)
class _EventPosition:
    event_id: int
    offset: int
    length: int


@dataclass(slots=True)
class _EventIndex:
    device: int
    inode: int
    indexed_bytes: int
    modified_ns: int
    positions: list[_EventPosition]
    event_ids: list[int]


@dataclass(frozen=True, slots=True)
class _RunFunctionData:
    signature: tuple[Any, ...]
    packets: tuple[dict[str, Any], ...]
    packets_by_id: dict[str, dict[str, Any]]
    manifests: dict[str, dict[str, Any]]
    coverage_by_function: dict[str, list[dict[str, Any]]]
    failures_by_function: dict[str, list[dict[str, Any]]]


def initialize_project_workspace(
    root: Path, *, download_test_keys: bool = False
) -> dict[str, Any]:
    """Create the fixed UI layout and optionally provision AOSP dev keys."""

    resolved = root.resolve()
    resolved.mkdir(parents=True, exist_ok=True)
    for name in WORKSPACE_DIRECTORIES:
        (resolved / name).mkdir(parents=True, exist_ok=True)
    target_profile = resolved / "configs" / "targets" / "local-android-arm64.json"
    target_profile.parent.mkdir(parents=True, exist_ok=True)
    sysroot = _discover_android_ndk_sysroot()
    ndk_identity: dict[str, Any] = {
        "name": "auto-discovered-android-ndk" if sysroot else "android-ndk-not-detected",
        "revision": "local-workspace",
    }
    if sysroot is not None:
        ndk_identity["sysroot"] = str(sysroot)
    def write_json_once(path: Path, value: dict[str, Any]) -> None:
        # Defaults are written once; later edits survive a dashboard restart.
        if not path.is_file():
            write_json(path, value)

    write_json_once(
        target_profile,
        {
            "schema_version": 1,
            "name": "local-android-arm64-api-21",
            "source_abi": "armeabi-v7a",
            "target_abi": "arm64-v8a",
            "android_api_level": 21,
            "ndk_sysroot_identity": ndk_identity,
            "link_time_library_roots": [],
            "runtime_library_roots": _configured_runtime_roots(),
            "soname_aliases": {},
            "symbol_aliases": {},
            "symbol_contracts": {},
            "approved_adapter_shims": {},
            "device_runtime_validation_identity": {
                "name": "local-arm64-device",
                "api_level": 21,
                "architecture": "aarch64",
                "fingerprint": "not-pinned-local-development",
            },
        },
    )
    default_config = resolved / "configs" / "local-rules.json"
    write_json_once(
        default_config,
        {
            "schema_version": 1,
            "target_profile": "targets/local-android-arm64.json",
            "analysis": {"max_instructions": 1500},
            "translation": {
                "route": ["rules"],
                "jobs": 4,
                "allow_partial": False,
                "force": False,
            },
            "toolchain": {"target": "aarch64-linux-android21"},
            "apk": {"preserve_existing_arm64": True},
        },
    )
    keys = resolved / "keys"
    downloaded: list[str] = []
    if download_test_keys:
        for name, identity in _AOSP_TESTKEY_FILES.items():
            target = keys / name
            if target.is_file():
                continue
            url = f"{_AOSP_TESTKEY_BASE_URL}/{name}?format=TEXT"
            try:
                with urlopen(url, timeout=20) as response:
                    encoded = response.read()
                body = base64.b64decode(encoded, validate=True)
            except Exception as error:  # urllib exposes several transport errors
                raise ValueError(f"could not download AOSP development key {name}") from error
            actual = hashlib.sha256(body).hexdigest()
            if actual != identity["sha256"]:
                raise ValueError(f"downloaded AOSP development key {name} failed SHA-256 validation")
            temporary = target.with_name(f".{target.name}.download-{os.getpid()}")
            temporary.write_bytes(body)
            os.chmod(temporary, 0o600)
            os.replace(temporary, target)
            downloaded.append(name)
    official = all(
        (keys / name).is_file()
        and sha256_file(keys / name) == str(identity["sha256"])
        for name, identity in _AOSP_TESTKEY_FILES.items()
    )
    provenance = {
        "schema_version": 1,
        "identity": "aosp-testkey" if official else "custom-or-incomplete",
        "development_only": official,
        "downloaded_now": downloaded,
        "revision": _AOSP_TESTKEY_REVISION,
        "source": _AOSP_TESTKEY_BASE_URL,
        "warning": (
            "Public AOSP test keys are for development only and must never sign a public release."
            if official
            else "The default key paths do not contain the pinned AOSP development pair."
        ),
        "files": {
            name: {
                "path": f"keys/{name}",
                "sha256": sha256_file(keys / name) if (keys / name).is_file() else None,
                "expected_sha256": identity["sha256"],
            }
            for name, identity in _AOSP_TESTKEY_FILES.items()
        },
    }
    write_json(keys / "testkey-provenance.json", provenance)
    return provenance


def _discover_android_ndk_sysroot() -> Path | None:
    ndk_roots: list[Path] = []
    for name in ("ANDROID_NDK_HOME", "ANDROID_NDK_ROOT"):
        value = os.environ.get(name)
        if value:
            ndk_roots.append(Path(value))
    ndk_roots.append(Path("/opt/android-ndk"))
    sdk_roots = [
        Path(value)
        for name in ("ANDROID_SDK_ROOT", "ANDROID_HOME")
        if (value := os.environ.get(name))
    ]
    sdk_roots.extend([Path.home() / "Android" / "Sdk", Path("/opt/android-sdk")])
    for sdk in sdk_roots:
        ndk_directory = sdk / "ndk"
        if ndk_directory.is_dir():
            ndk_roots.extend(sorted(ndk_directory.iterdir(), reverse=True))
        ndk_roots.append(sdk / "ndk-bundle")
    for ndk in ndk_roots:
        prebuilt = ndk / "toolchains" / "llvm" / "prebuilt"
        if not prebuilt.is_dir():
            continue
        for host in sorted(prebuilt.iterdir()):
            sysroot = host / "sysroot"
            if sysroot.is_dir():
                return sysroot.resolve()
    return None


def _translation_toolchain() -> dict[str, Any]:
    """Whether ``armport run`` can assemble here (the same lookup verify uses)."""

    try:
        resolve_assembler(None, target="aarch64-linux-android21", sysroot=None)
    except ToolchainError as error:
        return {"available": False, "reason": f"{error}. Rule translation jobs stop at the translate stage."}
    return {"available": True, "reason": None}


def _configured_runtime_roots() -> list[str]:
    value = os.environ.get("ARMPORT_ANDROID_RUNTIME_ROOTS", "")
    return [
        str(path.resolve())
        for item in value.split(os.pathsep)
        if item and (path := Path(item)).is_dir()
    ]


class ProjectWorkspace:
    """Reconstruct stable read-only run views directly from one workspace."""

    def __init__(
        self, root: Path, *, jobs: ProjectJobController | None = None,
        pipelines: Path | None = None,
    ):
        resolved = root.resolve()
        if not resolved.is_dir():
            raise ValueError(f"UI workspace is not a directory: {root}")
        self.root = resolved
        self.jobs = jobs
        self.pipelines_root = (pipelines or resolved / "pipelines").resolve()
        self._cache_lock = threading.RLock()
        self._run_directory_cache: tuple[Path, ...] | None = None
        self._function_data_cache: dict[Path, _RunFunctionData] = {}
        self._event_index_cache: dict[Path, _EventIndex] = {}

    def register_run(self, path: Path) -> None:
        """Add one newly allocated run without rescanning the workspace."""

        resolved = path.resolve()
        try:
            resolved.relative_to(self.root)
        except ValueError as error:
            raise ValueError("run path is outside the workspace") from error
        with self._cache_lock:
            existing = set(self._run_directories())
            existing.add(resolved)
            self._run_directory_cache = tuple(
                sorted(existing, key=lambda item: str(item.relative_to(self.root)))
            )

    # -- SR stage pipelines (``<workspace>/pipelines/<id>/pipeline.json``) ----------
    def _pipeline_directory(self, pipeline_id: str) -> Path:
        directory = self.pipelines_root / pipeline_id
        if not sr_pipeline._ID.fullmatch(pipeline_id) or not (directory / "pipeline.json").is_file():
            raise KeyError(pipeline_id)
        return directory

    def _pipeline_view(self, document: dict[str, Any]) -> dict[str, Any]:
        return _sanitize_for_browser(document, self.pipelines_root.parent)

    def sr_pipelines(self) -> dict[str, Any]:
        items = []
        for directory in sr_pipeline.discover(self.pipelines_root):
            try:
                items.append(self._pipeline_view(sr_pipeline.snapshot(directory, log_lines=3)))
            except (InputError, OSError, ValueError) as error:
                items.append({"id": directory.name, "status": "invalid", "error": str(error),
                              "stages": [], "passed": 0, "total": 0})
        return {"pipelines": items}

    def sr_pipeline(self, pipeline_id: str) -> dict[str, Any]:
        try:
            return self._pipeline_view(sr_pipeline.snapshot(self._pipeline_directory(pipeline_id), log_lines=12))
        except InputError as error:
            raise ValueError(str(error)) from error

    def sr_runs(self) -> dict[str, Any]:
        return self._pipeline_view(sr_runs_view.pipeline_runs(self.pipelines_root))

    def sr_run(self, ref: str, *, stage: str | None = None) -> dict[str, Any]:
        return self._pipeline_view(sr_runs_view.run_detail(self.pipelines_root, ref, stage=stage))

    def sr_run_result(self, ref: str, path: str) -> dict[str, Any]:
        return self._pipeline_view(sr_runs_view.run_result(self.pipelines_root, ref, path))

    def sr_opcodes(self, pipeline_id: str) -> dict[str, Any]:
        return self._pipeline_view(sr_runs_view.opcode_coverage(self.pipelines_root, pipeline_id))

    def sr_pipeline_action(self, pipeline_id: str, action: str, body: dict[str, Any]) -> dict[str, Any]:
        """Start, stop, restart or approve; the same operations as ``sr_pipeline`` CLI."""
        directory = self._pipeline_directory(pipeline_id)
        through = body.get("through") or None
        if through is not None and not isinstance(through, str):
            raise ValueError("through must be a stage id")
        if action == "start":
            sr_pipeline.start(directory, through=through, queue=bool(body.get("queue")))
        elif action == "stop":
            if not sr_pipeline.stop(directory):
                raise ValueError("pipeline supervisor is not running")
        elif action == "restart":
            stage = body.get("stage")
            if not isinstance(stage, str) or not stage:
                raise ValueError("stage is required")
            sr_pipeline.restart(directory, stage)
            if body.get("start", True):
                sr_pipeline.start(directory, through=through)
        elif action == "approve":
            stage, note = body.get("stage"), body.get("note")
            if not isinstance(stage, str) or not stage or not isinstance(note, str):
                raise ValueError("stage and note are required")
            sr_pipeline.approve(directory, stage, note)
        else:
            raise KeyError(action)
        return self._pipeline_view(sr_pipeline.snapshot(directory, log_lines=12))

    def invalidate_run_catalog(self) -> None:
        with self._cache_lock:
            self._run_directory_cache = None

    def workspace_snapshot(self) -> dict[str, Any]:
        runs = [self._run_record(path) for path in self._run_directories()]
        runs.sort(
            key=lambda item: (int(item.get("updated_ns", 0)), str(item["run_id"])),
            reverse=True,
        )
        projects: dict[str, list[str]] = defaultdict(list)
        for run in runs:
            projects[str(run["project_id"])].append(str(run["run_id"]))
        return {
            "schema_version": PROJECT_SERVICE_SCHEMA_VERSION,
            "api_version": PROJECT_API_VERSION,
            "workspace": {
                "id": "workspace-" + stable_digest(str(self.root))[:20],
                "name": self.root.name,
                "run_count": len(runs),
                "project_count": len(projects),
            },
            "projects": [
                {
                    "project_id": project_id,
                    "name": _project_name(project_id),
                    "run_ids": sorted(run_ids),
                }
                for project_id, run_ids in sorted(projects.items())
            ],
            "runs": runs,
            "source_of_truth": "workspace_artifacts",
            "persistent_service_database": False,
            "translation_toolchain": _translation_toolchain(),
            "job_lifecycle": {
                "enabled": self.jobs is not None,
                "source_of_truth": "run_directory_artifacts",
            },
            "workspace_layout": {
                "inputs_directory": "inputs",
                "configs_directory": "configs",
                "runs_directory": "runs",
                "keys_directory": "keys",
                "inputs": self._workspace_files("inputs", _INPUT_UPLOAD_SUFFIXES),
                "configs": self._workspace_files("configs", _CONFIG_UPLOAD_SUFFIXES),
                "default_signing": self._default_signing_status(),
            },
        }

    def _workspace_files(self, directory: str, suffixes: set[str]) -> list[str]:
        root = self.root / directory
        if not root.is_dir():
            return []
        return [
            str(path.relative_to(self.root))
            for path in sorted(root.iterdir())
            if path.is_file() and path.suffix.casefold() in suffixes
        ]

    def _default_signing_status(self) -> dict[str, Any]:
        provenance = _read_optional_json(self.root / "keys" / "testkey-provenance.json")
        return {
            "available": provenance.get("identity") == "aosp-testkey",
            "identity": provenance.get("identity", "unavailable"),
            "development_only": provenance.get("development_only") is True,
            "warning": provenance.get("warning"),
        }

    def run_snapshot(self, run_id: str) -> dict[str, Any]:
        path = self._resolve_run(run_id)
        artifacts = {
            name: self._safe_json(path / filename)
            for name, filename in _SNAPSHOT_ARTIFACTS.items()
            if (path / filename).is_file()
        }
        return {
            "schema_version": PROJECT_SERVICE_SCHEMA_VERSION,
            "run": self._run_record(path),
            "artifacts": artifacts,
            "event_cursor": self._last_event_id(path),
            "available_artifacts": self.available_artifacts(run_id),
        }

    def functions(
        self,
        run_id: str,
        *,
        offset: int = 0,
        limit: int = 100,
        status: str | None = None,
        engine: str | None = None,
        query: str | None = None,
    ) -> dict[str, Any]:
        path = self._resolve_run(run_id)
        data = self._function_data(path)
        rows = [
            _function_row(
                packet,
                data.manifests,
                data.coverage_by_function,
                data.failures_by_function,
            )
            for packet in data.packets
        ]
        if status:
            rows = [item for item in rows if item["status"] == status]
        if engine:
            rows = [item for item in rows if engine in item["engines"]]
        if query:
            needle = query.casefold()
            rows = [
                item
                for item in rows
                if needle in str(item["symbol"]).casefold()
                or needle in str(item["function_id"]).casefold()
            ]
        rows.sort(key=lambda item: (str(item["symbol"]), str(item["function_id"])))
        bounded_offset = max(offset, 0)
        bounded_limit = min(max(limit, 1), 500)
        selected = rows[bounded_offset : bounded_offset + bounded_limit]
        return self._sanitize(
            {
                "schema_version": PROJECT_SERVICE_SCHEMA_VERSION,
                "run_id": run_id,
                "offset": bounded_offset,
                "limit": bounded_limit,
                "total": len(rows),
                "items": selected,
            }
        )

    def opcode_coverage(self, run_id: str, *, query: str | None = None) -> dict[str, Any]:
        """Aggregate source instruction coverage by semantic ARM family."""

        path = self._resolve_run(run_id)
        data = self._function_data(path)
        aggregate: dict[str, dict[str, int]] = {}
        for packet in data.packets:
            function_id = str(packet.get("function_id"))
            coverage_by_offset = {
                int(item["source_offset"]): item
                for item in data.coverage_by_function.get(function_id, [])
                if isinstance(item.get("source_offset"), int)
            }
            for instruction in packet.get("instructions", []):
                mnemonic = arm_mnemonic_family(instruction.get("mnemonic"))
                if not mnemonic:
                    continue
                row = aggregate.setdefault(
                    mnemonic,
                    {"instructions": 0, "verified": 0, "translated": 0},
                )
                row["instructions"] += 1
                coverage = coverage_by_offset.get(instruction.get("offset"), {})
                status = coverage.get("status")
                if status == "verified":
                    row["verified"] += 1
                elif status == "translated":
                    row["translated"] += 1

        rows = []
        for opcode, counts in aggregate.items():
            if query and query.casefold() not in opcode.casefold():
                continue
            covered = counts["verified"] + counts["translated"]
            rows.append(
                {
                    "opcode": opcode,
                    "instructions": counts["instructions"],
                    "covered": covered,
                    "verified": counts["verified"],
                    "translated": counts["translated"],
                    "coverage_percent": (
                        100 * covered / counts["instructions"]
                        if counts["instructions"]
                        else 0
                    ),
                }
            )
        rows.sort(key=lambda item: str(item["opcode"]))
        return self._sanitize(
            {
                "schema_version": PROJECT_SERVICE_SCHEMA_VERSION,
                "run_id": run_id,
                "total_opcodes": len(rows),
                "total_instructions": sum(item["instructions"] for item in rows),
                "covered_instructions": sum(item["covered"] for item in rows),
                "items": rows,
            }
        )

    def function_detail(self, run_id: str, function_id: str) -> dict[str, Any]:
        path = self._resolve_run(run_id)
        data = self._function_data(path)
        packet = data.packets_by_id.get(function_id)
        if packet is None:
            raise KeyError(function_id)
        manifest = data.manifests.get(function_id)
        coverage = data.coverage_by_function.get(function_id, [])
        problems = _function_problem_blocks(packet, manifest, coverage)
        coverage_by_offset = {
            int(item["source_offset"]): item
            for item in coverage
            if isinstance(item.get("source_offset"), int)
        }
        annotated_instructions = []
        for instruction in packet.get("instructions", []):
            item = dict(instruction)
            item["coverage"] = coverage_by_offset.get(item.get("offset"))
            item["problem"] = bool(
                manifest
                and manifest.get("status") not in {"translated", "verified"}
            )
            annotated_instructions.append(item)
        packet = {**packet, "instructions": annotated_instructions}
        return self._sanitize(
            {
                "schema_version": PROJECT_SERVICE_SCHEMA_VERSION,
                "run_id": run_id,
                "packet": packet,
                "manifest": manifest,
                "coverage": coverage,
                "problems": problems,
            }
        )

    def problems(
        self,
        run_id: str,
        *,
        offset: int = 0,
        limit: int = 100,
        query: str | None = None,
        reason: str | None = None,
    ) -> dict[str, Any]:
        path = self._resolve_run(run_id)
        data = self._function_data(path)
        blocks = [
            block
            for packet in data.packets
            for block in _function_problem_blocks(
                packet,
                data.manifests.get(str(packet.get("function_id"))),
                data.coverage_by_function.get(str(packet.get("function_id")), []),
            )
        ]
        for rejected in (
            read_jsonl(path / "rejected_decode.jsonl")
            if (path / "rejected_decode.jsonl").is_file()
            else []
        ):
            blocks.append(_rejected_problem_block(rejected))
        blocks.extend(_module_problem_blocks(path))
        if query:
            needle = query.casefold()
            blocks = [
                item
                for item in blocks
                if needle in json.dumps(item, sort_keys=True).casefold()
            ]
        if reason:
            blocks = [
                item
                for item in blocks
                if reason in item.get("reason_codes", [])
            ]
        blocks.sort(
            key=lambda item: (
                -int(item.get("severity_rank", 0)),
                str(item.get("symbol", "")),
                int(item.get("start_offset") or 0),
            )
        )
        reason_counts = Counter(
            code for item in blocks for code in item.get("reason_codes", [])
        )
        bounded_offset = max(offset, 0)
        bounded_limit = min(max(limit, 1), 500)
        return self._sanitize(
            {
                "schema_version": PROJECT_SERVICE_SCHEMA_VERSION,
                "run_id": run_id,
                "offset": bounded_offset,
                "limit": bounded_limit,
                "total": len(blocks),
                "reason_counts": dict(sorted(reason_counts.items())),
                "items": blocks[
                    bounded_offset : bounded_offset + bounded_limit
                ],
            }
        )

    def dependencies(self, run_id: str) -> dict[str, Any]:
        path = self._resolve_run(run_id)
        dependency = path / "dependency-resolution.json"
        value = read_json(dependency) if dependency.is_file() else {
            "status": "not_configured",
            "dependencies": [],
        }
        return self._sanitize(
            {
                "schema_version": PROJECT_SERVICE_SCHEMA_VERSION,
                "run_id": run_id,
                "dependency_resolution": value,
            }
        )

    def events(self, run_id: str, *, after: int, limit: int = 1000) -> dict[str, Any]:
        run_path = self._resolve_run(run_id)
        project_events = run_path / JOB_EVENTS_FILENAME
        path = (
            project_events
            if project_events.is_file()
            else run_path / "translation-events.jsonl"
        )
        bounded_limit = min(max(limit, 1), 5000)
        records = self._indexed_events(path, after=max(after, 0), limit=bounded_limit)
        if any(item.get("type") == "job_completed" for item in records):
            self.invalidate_run_catalog()
        last = max(
            (int(item["event_id"]) for item in records),
            default=max(after, 0),
        )
        return self._sanitize(
            {
                "schema_version": PROJECT_SERVICE_SCHEMA_VERSION,
                "run_id": run_id,
                "after": max(after, 0),
                "last_event_id": last,
                "event_source": path.name,
                "events": records,
            }
        )

    def available_artifacts(self, run_id: str) -> list[dict[str, Any]]:
        path = self._resolve_run(run_id)
        result = []
        for name, filename in sorted(_DOWNLOAD_ARTIFACTS.items()):
            candidate = path / filename
            if candidate.is_file():
                result.append(
                    {
                        "name": name,
                        "filename": filename,
                        "size_bytes": candidate.stat().st_size,
                        "download": f"/api/v1/runs/{run_id}/artifacts/{name}",
                    }
                )
        summary_path = path / "summary.json"
        if summary_path.is_file():
            output = read_json(summary_path).get("output_library")
            candidate = self._contained_file(output)
            if candidate is not None:
                result.append(
                    {
                        "name": "output_library",
                        "filename": candidate.name,
                        "size_bytes": candidate.stat().st_size,
                        "download": f"/api/v1/runs/{run_id}/artifacts/output_library",
                    }
                )
        apk_report_path = path / "apk-report.json"
        if apk_report_path.is_file():
            output = (read_json(apk_report_path).get("output") or {}).get("path")
            candidate = self._contained_file(output)
            if candidate is not None:
                result.append(
                    {
                        "name": "output_apk",
                        "filename": candidate.name,
                        "size_bytes": candidate.stat().st_size,
                        "download": f"/api/v1/runs/{run_id}/artifacts/output_apk",
                    }
                )
        return result

    def artifact(self, run_id: str, name: str) -> tuple[str, bytes]:
        path = self._resolve_run(run_id)
        if name == "output_library":
            summary = read_json(path / "summary.json")
            candidate = self._contained_file(summary.get("output_library"))
        elif name == "output_apk":
            report = read_json(path / "apk-report.json")
            candidate = self._contained_file((report.get("output") or {}).get("path"))
        else:
            filename = _DOWNLOAD_ARTIFACTS.get(name)
            candidate = (path / filename).resolve() if filename else None
            if candidate is not None:
                try:
                    candidate.relative_to(path)
                except ValueError:
                    candidate = None
        if candidate is None or not candidate.is_file():
            raise KeyError(name)
        content_type = mimetypes.guess_type(candidate.name)[0] or "application/octet-stream"
        if candidate.suffix == ".json":
            body = json.dumps(
                self._sanitize(read_json(candidate)),
                indent=2,
                sort_keys=True,
            ).encode("utf-8") + b"\n"
            return "application/json; charset=utf-8", body
        if candidate.suffix == ".jsonl":
            body = b"".join(
                json.dumps(
                    self._sanitize(item),
                    sort_keys=True,
                    separators=(",", ":"),
                ).encode("utf-8") + b"\n"
                for item in read_jsonl(candidate)
            )
            return "application/x-ndjson; charset=utf-8", body
        return content_type, candidate.read_bytes()

    def run_path(self, run_id: str) -> Path:
        return self._resolve_run(run_id)

    def _run_directories(self) -> list[Path]:
        with self._cache_lock:
            if self._run_directory_cache is not None:
                return list(self._run_directory_cache)
            found: set[Path] = set()
            marker_names = set(_RUN_MARKERS)
            for current, directories, files in os.walk(self.root):
                current_path = Path(current)
                directories[:] = [
                    name
                    for name in directories
                    if not name.startswith(".")
                    and name not in _RUN_SCAN_PRUNE_DIRECTORIES
                ]
                if 'emit-summary.json' in files:
                    directories[:] = [name for name in directories if name != 'functions']
                if marker_names.intersection(files):
                    found.add(current_path.resolve())
            self._run_directory_cache = tuple(
                sorted(found, key=lambda item: str(item.relative_to(self.root)))
            )
            return list(self._run_directory_cache)

    def _resolve_run(self, run_id: str) -> Path:
        for path in self._run_directories():
            if _run_id(self.root, path) == run_id:
                return path
        raise KeyError(run_id)

    def _run_record(self, path: Path) -> dict[str, Any]:
        relative = path.relative_to(self.root)
        summary = _read_optional_json(path / "summary.json")
        apk_report = _read_optional_json(path / "apk-report.json")
        state = _read_optional_json(path / "run-state.json")
        manifest = _read_optional_json(path / "run-manifest.json")
        job = self.jobs.job_for_run(path) if self.jobs else _read_optional_json(
            path / JOB_FILENAME
        )
        status = str(
            summary.get("status")
            or apk_report.get("status")
            or manifest.get("status")
            or (job.get("status") if isinstance(job, dict) else None)
            or ("interrupted" if state else "discovered")
        )
        event_path = path / "translation-events.jsonl"
        if (path / JOB_EVENTS_FILENAME).is_file():
            event_path = path / JOB_EVENTS_FILENAME
        last_event = 0
        if event_path.is_file():
            last_event = self._last_event_id(path)
        project_id = _project_id(relative)
        resume = (
            self.jobs.resume_eligibility(path)
            if self.jobs
            else {
                "eligible": False,
                "reason_code": "JOB_CONTROL_NOT_AVAILABLE",
                "reason": "this workspace view is read-only",
                "launch": None,
            }
        )
        stage_timings = summary.get("stage_timings", [])
        completed_stages = [
            str(item.get("stage"))
            for item in stage_timings
            if isinstance(item, dict) and item.get("stage")
        ]
        if isinstance(job, dict):
            completed_stages = list(job.get("completed_stages", completed_stages))
        job_target_profile = _job_target_profile(self.root, job)
        return self._sanitize(
            {
                "run_id": _run_id(self.root, path),
                "project_id": project_id,
                "name": path.name if relative.parts else self.root.name,
                "relative_path": "." if not relative.parts else str(relative),
                "status": status,
                "failure": apk_report.get("failure") or summary.get("failure"),
                "input": summary.get("input") or apk_report.get("input") or manifest.get("input"),
                "input_sha256": summary.get("input_sha256")
                or (apk_report.get("input") or {}).get("sha256")
                or (manifest.get("input") or {}).get("sha256"),
                "target_profile": summary.get("target_profile")
                or (manifest.get("configuration") or {}).get("target_profile")
                or job_target_profile,
                "translation": summary.get("translation", {}),
                "release_gates": summary.get("release_gates", {}) or (
                    {
                        "apk_packaged": apk_report.get("status") == "packaged",
                        "apk_runtime_validation": apk_report.get("release_ready") is True,
                    }
                    if apk_report
                    else {}
                ),
                "counts": summary.get("counts", {}) or (
                    {"apk_libraries": (apk_report.get("libraries") or {}).get("counts", {})}
                    if apk_report
                    else {}
                ),
                "stage_timings": stage_timings,
                "progress": {
                    "current_stage": (
                        job.get("current_stage") if isinstance(job, dict) else None
                    ),
                    "completed_stages": completed_stages,
                },
                "job": job if isinstance(job, dict) and job else None,
                "resume": resume,
                "last_event_id": last_event,
                "updated_ns": max(
                    (
                        candidate.stat().st_mtime_ns
                        for candidate in path.iterdir()
                        if candidate.is_file()
                    ),
                    default=path.stat().st_mtime_ns,
                ),
            }
        )

    def _safe_json(self, path: Path) -> dict[str, Any]:
        return self._sanitize(read_json(path))

    def _function_data(self, path: Path) -> _RunFunctionData:
        packets_path = (
            path / "analyzed_functions.jsonl"
            if (path / "analyzed_functions.jsonl").is_file()
            else path / "functions.jsonl"
        )
        signature = (
            _path_identity(packets_path),
            _path_identity(path / "manifests"),
            _path_identity(path / "translation-coverage.jsonl"),
            _path_identity(path / "failures.jsonl"),
            _path_identity(path / "rejected_decode.jsonl"),
        )
        with self._cache_lock:
            cached = self._function_data_cache.get(path)
            if cached is not None and cached.signature == signature:
                return cached
            packets = (
                tuple(read_jsonl(packets_path)) if packets_path.is_file() else ()
            )
            packets_by_id = {
                str(item.get("function_id")): item
                for item in packets
                if item.get("function_id") is not None
            }
            manifests = {
                str(item.get("function_id")): item
                for item in _read_json_directory(path / "manifests")
                if item.get("function_id")
            }
            coverage_by_function: dict[str, list[dict[str, Any]]] = defaultdict(list)
            coverage_path = path / "translation-coverage.jsonl"
            if coverage_path.is_file():
                for item in read_jsonl(coverage_path):
                    coverage_by_function[str(item.get("function_id"))].append(item)
            value = _RunFunctionData(
                signature=signature,
                packets=packets,
                packets_by_id=packets_by_id,
                manifests=manifests,
                coverage_by_function=dict(coverage_by_function),
                failures_by_function=_failures_by_function(path),
            )
            self._function_data_cache[path] = value
            return value

    def _last_event_id(self, run_path: Path) -> int:
        project_events = run_path / JOB_EVENTS_FILENAME
        path = (
            project_events
            if project_events.is_file()
            else run_path / "translation-events.jsonl"
        )
        if not path.is_file():
            return 0
        with self._cache_lock:
            index = self._refresh_event_index(path)
            return index.event_ids[-1] if index.event_ids else 0

    def _indexed_events(
        self, path: Path, *, after: int, limit: int
    ) -> list[dict[str, Any]]:
        if not path.is_file():
            return []
        with self._cache_lock:
            index = self._refresh_event_index(path)
            start = bisect_right(index.event_ids, after)
            positions = tuple(index.positions[start : start + limit])
        records: list[dict[str, Any]] = []
        with path.open("rb") as handle:
            for position in positions:
                handle.seek(position.offset)
                value = json.loads(handle.read(position.length))
                if isinstance(value, dict):
                    records.append(value)
        return records

    def _refresh_event_index(self, path: Path) -> _EventIndex:
        stat = path.stat()
        index = self._event_index_cache.get(path)
        replaced = bool(
            index is None
            or index.device != stat.st_dev
            or index.inode != stat.st_ino
            or stat.st_size < index.indexed_bytes
            or (
                stat.st_size == index.indexed_bytes
                and stat.st_mtime_ns != index.modified_ns
            )
        )
        if replaced:
            index = _EventIndex(
                device=stat.st_dev,
                inode=stat.st_ino,
                indexed_bytes=0,
                modified_ns=stat.st_mtime_ns,
                positions=[],
                event_ids=[],
            )
            self._event_index_cache[path] = index
        if stat.st_size == index.indexed_bytes:
            index.modified_ns = stat.st_mtime_ns
            return index
        with path.open("rb") as handle:
            handle.seek(index.indexed_bytes)
            while handle.tell() < stat.st_size:
                offset = handle.tell()
                encoded = handle.readline(stat.st_size - offset)
                if not encoded or not encoded.endswith(b"\n"):
                    break
                index.indexed_bytes = handle.tell()
                if not encoded.strip():
                    continue
                value = json.loads(encoded)
                event_id = value.get("event_id") if isinstance(value, dict) else None
                if not isinstance(event_id, int):
                    continue
                if index.event_ids and event_id <= index.event_ids[-1]:
                    raise ValueError(f"{path} event IDs must increase")
                index.positions.append(_EventPosition(event_id, offset, len(encoded)))
                index.event_ids.append(event_id)
        index.modified_ns = stat.st_mtime_ns
        return index

    def _sanitize(self, value: Any) -> Any:
        return _sanitize_for_browser(value, self.root)

    def _contained_file(self, value: Any) -> Path | None:
        if not isinstance(value, str) or not value:
            return None
        candidate = Path(value)
        if not candidate.is_absolute():
            candidate = self.root / candidate
        candidate = candidate.resolve()
        try:
            candidate.relative_to(self.root)
        except ValueError:
            return None
        return candidate if candidate.is_file() else None


class ProjectHTTPServer(ThreadingHTTPServer):
    daemon_threads = True

    def __init__(
        self,
        address: tuple[str, int],
        workspace: ProjectWorkspace,
        static_root: Path,
        jobs: ProjectJobController,
    ):
        self.workspace = workspace
        self.static_root = static_root.resolve()
        self.jobs = jobs
        # The New pipeline page's single upload slot; a new upload replaces it.
        self.apk_upload: sr_pipeline_create.ApkUpload | None = None
        self.apk_upload_lock = threading.Lock()
        super().__init__(address, ProjectRequestHandler)

    def drop_apk_upload(self) -> None:
        """Free the slot; the caller holds ``apk_upload_lock``."""
        if self.apk_upload is not None:
            self.apk_upload.close()
            self.apk_upload = None

    def server_close(self) -> None:
        self.jobs.shutdown()
        super().server_close()


class IPv6ProjectHTTPServer(ProjectHTTPServer):
    address_family = socket.AF_INET6


class ProjectRequestHandler(BaseHTTPRequestHandler):
    server: ProjectHTTPServer

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlsplit(self.path)
        try:
            if parsed.path.startswith("/api/v1/"):
                self._get_api(parsed.path, parse_qs(parsed.query))
            else:
                self._get_static(parsed.path)
        except KeyError:
            self._json_error(HTTPStatus.NOT_FOUND, "resource_not_found")
        except ProjectJobError as error:
            self._json_error(
                HTTPStatus.CONFLICT, str(error), reason_code=error.code
            )
        except (OSError, ValueError, json.JSONDecodeError) as error:
            self._json_error(HTTPStatus.CONFLICT, str(error))

    def do_POST(self) -> None:  # noqa: N802
        parsed = urlsplit(self.path)
        try:
            if not parsed.path.startswith("/api/v1/"):
                raise KeyError(parsed.path)
            self._require_same_origin()
            if parsed.path in {"/api/v1/uploads/input", "/api/v1/uploads/config"}:
                kind = parsed.path.rsplit("/", 1)[-1]
                uploaded = self._upload_file(kind, parse_qs(parsed.query))
                self._json(uploaded, status=HTTPStatus.CREATED)
                return
            if parsed.path == "/api/v1/uploads/apk":
                self._json(self._upload_apk(parse_qs(parsed.query)), status=HTTPStatus.CREATED)
                return
            body = self._json_body(_MAX_TRANSLATION_BODY_BYTES if parsed.path in ("/api/v1/sr-new/create", "/api/v1/sr-new/text-check") else 64 * 1024)
            if parsed.path == "/api/v1/jobs":
                job = self.server.jobs.start(
                    input_path=_body_text(body, "input"),
                    output_path=_body_text(body, "output", required=False),
                    config_path=_body_text(body, "config", required=False),
                )
                launch = job.get("launch") if isinstance(job, dict) else None
                output = launch.get("output") if isinstance(launch, dict) else None
                if isinstance(output, str):
                    self.server.workspace.register_run(
                        self.server.workspace.root / output
                    )
                self._json(job, status=HTTPStatus.ACCEPTED)
                return
            if parsed.path.startswith("/api/v1/sr-new/"):
                self._sr_new(parsed.path.rsplit("/", 1)[-1], body)
                return
            parts = [unquote(item) for item in parsed.path.split("/") if item]
            if len(parts) == 5 and parts[:3] == ["api", "v1", "sr-pipelines"]:
                try:
                    document = self.server.workspace.sr_pipeline_action(parts[3], parts[4], body)
                except InputError as error:
                    self._json_error(HTTPStatus.CONFLICT, str(error))
                    return
                self._json(document, status=HTTPStatus.ACCEPTED)
                return
            if (
                len(parts) == 5
                and parts[:3] == ["api", "v1", "runs"]
                and parts[4] == "resume"
            ):
                run_path = self.server.workspace.run_path(parts[3])
                job = self.server.jobs.resume(run_path)
                self._json(job, status=HTTPStatus.ACCEPTED)
                return
            if (
                len(parts) == 5
                and parts[:3] == ["api", "v1", "jobs"]
                and parts[4] == "cancel"
            ):
                job = self.server.jobs.cancel(parts[3])
                self._json(job, status=HTTPStatus.ACCEPTED)
                return
            raise KeyError(parsed.path)
        except KeyError:
            self._json_error(HTTPStatus.NOT_FOUND, "resource_not_found")
        except ProjectJobError as error:
            self._json_error(
                HTTPStatus.CONFLICT, str(error), reason_code=error.code
            )
        except (OSError, ValueError, json.JSONDecodeError) as error:
            self._json_error(HTTPStatus.BAD_REQUEST, str(error))

    def _sr_new(self, action: str, body: dict[str, Any]) -> None:
        """New SR pipeline: inspect an APK, re-propose a selection, create."""
        root = self.server.workspace.pipelines_root
        try:
            if action == "inspect":
                with self.server.apk_upload_lock:
                    result = sr_pipeline_create.inspect_apk(root, _body_text(body, "apk"), self.server.apk_upload)
            elif action == "text":
                with self.server.apk_upload_lock:
                    result = sr_pipeline_create.game_text(root, _body_text(body, "apk"), self.server.apk_upload)
            elif action == "text-check":
                with self.server.apk_upload_lock:
                    result = sr_pipeline_create.check_text(
                        root, _body_text(body, "apk"), {"csv": _body_text(body, "csv"), "languages": body.get("languages") or []},
                        self.server.apk_upload)
            elif action == "propose":
                libraries, selected = body.get("libraries"), body.get("selected")
                if not isinstance(libraries, list) or not isinstance(selected, list):
                    raise ValueError("libraries and selected must be lists")
                result = sr_pipeline_create.propose(libraries, selected, project=_body_text(body, "project"))
            elif action == "create":
                proposal = body.get("proposal")
                if not isinstance(proposal, dict):
                    raise ValueError("proposal must be an object")
                apk = _body_text(body, "apk")
                with self.server.apk_upload_lock:
                    upload = self.server.apk_upload
                    result = sr_pipeline_create.create_pipeline(
                        root, apk, proposal, start=body.get("start") is True, upload=upload)
                    if upload is not None and apk == upload.token:
                        self.server.drop_apk_upload()  # The project has its own copy now.
            else:
                raise KeyError(action)
        except InputError as error:
            self._json_error(HTTPStatus.CONFLICT, str(error))
            return
        self._json(self.server.workspace._pipeline_view(result))

    def _get_api(self, path: str, query: dict[str, list[str]]) -> None:
        workspace = self.server.workspace
        if path == "/api/v1/workspace":
            self._json(workspace.workspace_snapshot())
            return
        if path == "/api/v1/jobs":
            self._json(self.server.jobs.jobs_snapshot())
            return
        if path == "/api/v1/sr-pipelines":
            self._json(workspace.sr_pipelines())
            return
        if path in {"/api/v1/sr-artifacts", "/api/v1/sr-artifacts/elf", "/api/v1/sr-artifacts/apk"}:
            name = "pipeline" if path == "/api/v1/sr-artifacts" else "path"
            value = _query_text(query, name)
            if not value:
                raise ValueError(f"{name} query parameter is required")
            build = {"/api/v1/sr-artifacts": sr_artifacts.pipeline_artifacts,
                     "/api/v1/sr-artifacts/elf": sr_artifacts.elf_summary,
                     "/api/v1/sr-artifacts/apk": sr_artifacts.apk_summary}[path]
            self._json(workspace._pipeline_view(build(workspace.pipelines_root, value)))
            return
        if path == "/api/v1/sr-new/options":
            self._json(workspace._pipeline_view(
                sr_pipeline_create.options(workspace.pipelines_root)))
            return
        if path == "/api/v1/sr-runs":
            self._json(workspace.sr_runs())
            return
        if path == "/api/v1/sr-runs/detail":
            ref = _query_text(query, "ref")
            if not ref:
                raise ValueError("ref query parameter is required")
            self._json(workspace.sr_run(ref, stage=_query_text(query, "stage")))
            return
        if path == "/api/v1/sr-runs/result":
            ref, result = _query_text(query, "ref"), _query_text(query, "path")
            if not ref or not result:
                raise ValueError("ref and path query parameters are required")
            self._json(workspace.sr_run_result(ref, result))
            return
        if path == "/api/v1/sr-opcodes":
            pipeline_id = _query_text(query, "pipeline")
            if not pipeline_id:
                raise ValueError("pipeline query parameter is required")
            self._json(workspace.sr_opcodes(pipeline_id))
            return
        parts = [unquote(item) for item in path.split("/") if item]
        if len(parts) == 4 and parts[:3] == ["api", "v1", "sr-pipelines"]:
            self._json(workspace.sr_pipeline(parts[3]))
            return
        if len(parts) < 4 or parts[:3] != ["api", "v1", "runs"]:
            raise KeyError(path)
        run_id = parts[3]
        if len(parts) == 4:
            self._json(workspace.run_snapshot(run_id))
            return
        resource = parts[4]
        if resource == "functions" and len(parts) == 5:
            self._json(
                workspace.functions(
                    run_id,
                    offset=_query_int(query, "offset", 0),
                    limit=_query_int(query, "limit", 100),
                    status=_query_text(query, "status"),
                    engine=_query_text(query, "engine"),
                    query=_query_text(query, "query"),
                )
            )
            return
        if resource == "opcode-coverage" and len(parts) == 5:
            self._json(
                workspace.opcode_coverage(
                    run_id,
                    query=_query_text(query, "query"),
                )
            )
            return
        if resource == "function" and len(parts) == 5:
            function_id = _query_text(query, "function_id")
            if not function_id:
                raise ValueError("function_id query parameter is required")
            self._json(workspace.function_detail(run_id, function_id))
            return
        if resource == "dependencies" and len(parts) == 5:
            self._json(workspace.dependencies(run_id))
            return
        if resource == "problems" and len(parts) == 5:
            self._json(
                workspace.problems(
                    run_id,
                    offset=_query_int(query, "offset", 0),
                    limit=_query_int(query, "limit", 100),
                    query=_query_text(query, "query"),
                    reason=_query_text(query, "reason"),
                )
            )
            return
        if resource == "events" and len(parts) == 5:
            self._json(
                workspace.events(
                    run_id,
                    after=_query_int(query, "after", 0),
                    limit=_query_int(query, "limit", 1000),
                )
            )
            return
        if resource == "events" and len(parts) == 6 and parts[5] == "stream":
            self._event_stream(run_id, query)
            return
        if resource == "artifacts" and len(parts) == 6:
            content_type, body = workspace.artifact(run_id, parts[5])
            self._bytes(body, content_type=content_type, download_name=parts[5])
            return
        raise KeyError(path)

    def _event_stream(self, run_id: str, query: dict[str, list[str]]) -> None:
        after = _query_int(query, "after", 0)
        last_header = self.headers.get("Last-Event-ID")
        if last_header:
            try:
                after = max(after, int(last_header))
            except ValueError as error:
                raise ValueError("Last-Event-ID must be an integer") from error
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache, no-transform")
        self.send_header("Connection", "keep-alive")
        self.send_header("X-Accel-Buffering", "no")
        self._security_headers()
        self.end_headers()
        cursor = max(after, 0)
        try:
            self.wfile.write(b"retry: 1000\n\n")
            self.wfile.flush()
            while True:
                result = self.server.workspace.events(
                    run_id, after=cursor, limit=1000
                )
                events = result["events"]
                if events:
                    for event in events:
                        cursor = max(cursor, int(event["event_id"]))
                        payload = json.dumps(
                            event,
                            sort_keys=True,
                            separators=(",", ":"),
                        )
                        self.wfile.write(
                            (
                                f"id: {cursor}\n"
                                f"data: {payload}\n\n"
                            ).encode("utf-8")
                        )
                    self.wfile.flush()
                else:
                    self.wfile.write(b": heartbeat\n\n")
                    self.wfile.flush()
                time.sleep(1.0)
        except (BrokenPipeError, ConnectionResetError):
            return

    def _get_static(self, request_path: str) -> None:
        relative = "index.html" if request_path in {"", "/"} else unquote(
            request_path.lstrip("/")
        )
        candidate = (self.server.static_root / relative).resolve()
        try:
            candidate.relative_to(self.server.static_root)
        except ValueError as error:
            raise KeyError(request_path) from error
        if not candidate.is_file():
            candidate = self.server.static_root / "index.html"
        content_type = mimetypes.guess_type(candidate.name)[0] or "application/octet-stream"
        self._bytes(candidate.read_bytes(), content_type=content_type)

    def _json(
        self,
        value: Any,
        status: HTTPStatus = HTTPStatus.OK,
        *,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        body = json.dumps(value, sort_keys=True, separators=(",", ":")).encode(
            "utf-8"
        )
        self._bytes(
            body,
            content_type="application/json; charset=utf-8",
            status=status,
            extra_headers=extra_headers,
        )

    def _require_same_origin(self) -> None:
        origin = self.headers.get("Origin")
        if not origin:
            return
        host = self.headers.get("Host")
        expected = f"http://{host}"
        if not host or origin != expected:
            raise ProjectJobError(
                "ORIGIN_MISMATCH", "mutating requests must be same-origin"
            )

    def _json_body(self, limit: int = 64 * 1024) -> dict[str, Any]:
        content_type = self.headers.get("Content-Type", "").split(";", 1)[0]
        if content_type != "application/json":
            raise ValueError("Content-Type must be application/json")
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError as error:
            raise ValueError("Content-Length must be an integer") from error
        if length <= 0 or length > limit:
            raise ValueError(f"JSON request body must be between 1 and {limit} bytes")
        value = json.loads(self.rfile.read(length))
        if not isinstance(value, dict):
            raise ValueError("JSON request body must be an object")
        return value

    def _upload_apk(self, query: dict[str, list[str]]) -> dict[str, Any]:
        """Receive an APK into the in-memory slot; nothing is written to disk."""
        filename = _safe_upload_name(_query_text(query, "filename") or "")
        if Path(filename).suffix.casefold() != ".apk":
            raise ValueError("upload must be an .apk file")
        remaining = int(self.headers.get("Content-Length", "0"))
        if not 0 < remaining <= _MAX_APK_UPLOAD_BYTES:
            raise ValueError("uploads are limited to 1 GiB; enter the path of a larger APK instead")
        with self.server.apk_upload_lock:
            self.server.drop_apk_upload()
            upload = sr_pipeline_create.ApkUpload(filename)
            try:
                digest = hashlib.sha256()
                with upload.path.open("wb") as handle:
                    while remaining:
                        chunk = self.rfile.read(min(1024 * 1024, remaining))
                        if not chunk:
                            raise ValueError("upload body ended before Content-Length")
                        handle.write(chunk)
                        digest.update(chunk)
                        remaining -= len(chunk)
            except BaseException:
                upload.close()
                raise
            upload.finish(digest.hexdigest())
            self.server.apk_upload = upload
            return {"schema_version": PROJECT_SERVICE_SCHEMA_VERSION, "status": "uploaded", "path": upload.token}

    def _upload_file(
        self, kind: str, query: dict[str, list[str]]
    ) -> dict[str, Any]:
        if self.headers.get("Content-Type", "").split(";", 1)[0] != "application/octet-stream":
            raise ValueError("uploads must use application/octet-stream")
        original = _query_text(query, "filename")
        if not original:
            raise ValueError("filename query parameter is required")
        safe_name = _safe_upload_name(original)
        suffix = Path(safe_name).suffix.casefold()
        if kind == "input":
            directory = "inputs"
            allowed = _INPUT_UPLOAD_SUFFIXES
            maximum = _MAX_INPUT_UPLOAD_BYTES
        elif kind == "config":
            directory = "configs"
            allowed = _CONFIG_UPLOAD_SUFFIXES
            maximum = _MAX_CONFIG_UPLOAD_BYTES
        else:
            raise KeyError(kind)
        if suffix not in allowed:
            choices = ", ".join(sorted(allowed))
            raise ValueError(f"{kind} upload must use one of: {choices}")
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError as error:
            raise ValueError("Content-Length must be an integer") from error
        if length <= 0 or length > maximum:
            raise ValueError(f"{kind} upload size is outside the allowed range")
        destination_dir = self.server.workspace.root / directory
        destination_dir.mkdir(parents=True, exist_ok=True)
        temporary = destination_dir / f".upload-{time.time_ns()}-{os.getpid()}"
        digest = hashlib.sha256()
        remaining = length
        try:
            with temporary.open("xb") as handle:
                while remaining:
                    chunk = self.rfile.read(min(1024 * 1024, remaining))
                    if not chunk:
                        raise ValueError("upload body ended before Content-Length")
                    handle.write(chunk)
                    digest.update(chunk)
                    remaining -= len(chunk)
                handle.flush()
                os.fsync(handle.fileno())
            stem = Path(safe_name).stem[:100]
            target = destination_dir / f"{stem}-{digest.hexdigest()[:12]}{suffix}"
            if target.exists():
                temporary.unlink()
            else:
                os.replace(temporary, target)
        except Exception:
            temporary.unlink(missing_ok=True)
            raise
        return {
            "schema_version": PROJECT_SERVICE_SCHEMA_VERSION,
            "status": "uploaded",
            "kind": kind,
            "original_name": original,
            "path": str(target.relative_to(self.server.workspace.root)),
            "sha256": digest.hexdigest(),
            "size_bytes": length,
        }

    def _json_error(
        self,
        status: HTTPStatus,
        message: str,
        *,
        reason_code: str | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        self._json(
            {
                "schema_version": PROJECT_SERVICE_SCHEMA_VERSION,
                "status": "error",
                "code": status.value,
                "reason_code": reason_code,
                "message": message,
            },
            status=status,
            extra_headers=extra_headers,
        )

    def _bytes(
        self,
        body: bytes,
        *,
        content_type: str,
        status: HTTPStatus = HTTPStatus.OK,
        download_name: str | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        if download_name:
            self.send_header(
                "Content-Disposition", f'attachment; filename="{download_name}"'
            )
        for name, value in (extra_headers or {}).items():
            self.send_header(name, value)
        self._security_headers()
        self.end_headers()
        self.wfile.write(body)

    def _security_headers(self) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header(
            "Content-Security-Policy",
            # The vendored Vue global build compiles the checked-in template at
            # startup and therefore requires Function(). Scripts still load
            # only from this localhost service.
            "default-src 'self'; script-src 'self' 'unsafe-eval'; style-src 'self'; "
            "img-src 'self' data:; connect-src 'self'; object-src 'none'; "
            "base-uri 'none'; frame-ancestors 'none'",
        )

    def log_message(self, _format: str, *_arguments: Any) -> None:
        return


def create_project_server(
    workspace: Path,
    *,
    host: str = "127.0.0.1",
    port: int = 8787,
    static_root: Path | None = None,
    job_command_factory: Any = None,
    allow_remote: bool = False,
    pipelines: Path | None = None,
) -> ProjectHTTPServer:
    loopback = host in {"127.0.0.1", "::1", "localhost"}
    if not loopback and not allow_remote:
        raise ValueError("non-loopback UI binding requires --allow-remote")
    if port < 0 or port > 65535:
        raise ValueError("UI port must be between 0 and 65535")
    initialize_project_workspace(workspace)
    assets = static_root or Path(__file__).with_name("webui")
    if not assets.is_dir() or not (assets / "index.html").is_file():
        raise ValueError(f"ARMport dashboard assets are missing: {assets}")
    jobs = ProjectJobController(
        workspace,
        **({"command_factory": job_command_factory} if job_command_factory else {}),
    )
    view = ProjectWorkspace(workspace, jobs=jobs, pipelines=pipelines)
    server_class = IPv6ProjectHTTPServer if host == "::1" else ProjectHTTPServer
    server = server_class(
        (host, port),
        view,
        assets,
        jobs,
    )
    return server


def serve_dashboard(
    workspace: Path,
    *,
    host: str = "127.0.0.1",
    port: int = 8787,
    allow_remote: bool = False,
    pipelines: Path | None = None,
) -> None:
    try:
        signing = initialize_project_workspace(workspace, download_test_keys=True)
    except ValueError as error:
        # Offline: serve without the AOSP development key; APK jobs need a custom one.
        print(f"armport ui: {error}", file=sys.stderr, flush=True)
        signing = initialize_project_workspace(workspace)
    server = create_project_server(
        workspace,
        host=host,
        port=port,
        allow_remote=allow_remote,
        pipelines=pipelines,
    )
    actual_host, actual_port = server.server_address[:2]
    print(
        json.dumps(
            {
                "status": "serving",
                "workspace": str(workspace.resolve()),
                "url": f"http://{actual_host}:{actual_port}/",
                "api_version": PROJECT_API_VERSION,
                "read_only": False,
                "job_controls": True,
                "localhost_only": actual_host in {"127.0.0.1", "::1", "localhost"},
                "unauthenticated_remote_access": actual_host not in {"127.0.0.1", "::1", "localhost"},
                "workspace_layout": list(WORKSPACE_DIRECTORIES),
                "default_signing": signing["identity"],
                "development_key": signing["development_only"],
            },
            sort_keys=True,
        ),
        flush=True,
    )
    try:
        server.serve_forever(poll_interval=0.25)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


def _run_id(root: Path, path: Path) -> str:
    relative = "." if path == root else str(path.relative_to(root))
    return "run-" + stable_digest(relative)[:20]


def _project_id(relative: Path) -> str:
    name = relative.parts[0] if relative.parts else "workspace-root"
    return "project-" + stable_digest(name)[:16] + ":" + name


def _project_name(project_id: str) -> str:
    return project_id.split(":", 1)[-1]


def _read_optional_json(path: Path) -> dict[str, Any]:
    return read_json(path) if path.is_file() else {}


def _job_target_profile(
    root: Path, job: dict[str, Any] | None
) -> dict[str, Any] | None:
    if not isinstance(job, dict):
        return None
    launch = job.get("launch")
    config_value = launch.get("config") if isinstance(launch, dict) else None
    if not isinstance(config_value, str):
        return None
    try:
        config_path = (root / config_value).resolve()
        config_path.relative_to(root)
        config = read_json(config_path)
        profile_value = config.get("target_profile")
        if not isinstance(profile_value, str):
            return None
        profile_path = (config_path.parent / profile_value).resolve()
        profile_path.relative_to(root)
        profile = read_json(profile_path)
    except (OSError, ValueError, json.JSONDecodeError):
        return None
    name = profile.get("name")
    if not isinstance(name, str) or not name:
        return None
    return {
        "configured": True,
        "name": name,
        "profile_sha256": sha256_file(profile_path),
    }


def _read_json_directory(path: Path) -> list[dict[str, Any]]:
    if not path.is_dir():
        return []
    return [read_json(candidate) for candidate in sorted(path.glob("*.json"))]


def _path_identity(path: Path) -> tuple[int, int, int, int] | None:
    try:
        stat = path.stat()
    except FileNotFoundError:
        return None
    return (stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns)


def _find_jsonl_record(
    path: Path, key: str, expected: str
) -> dict[str, Any] | None:
    if not path.is_file():
        return None
    return next(
        (item for item in read_jsonl(path) if str(item.get(key)) == expected),
        None,
    )


def _function_row(
    packet: dict[str, Any],
    manifests: dict[str, dict[str, Any]],
    coverage_by_function: dict[str, list[dict[str, Any]]],
    failures_by_function: dict[str, list[dict[str, Any]]],
) -> dict[str, Any]:
    function_id = str(packet.get("function_id"))
    manifest = manifests.get(function_id, {})
    coverage = coverage_by_function.get(function_id, [])
    statuses = Counter(str(item.get("status", "uncovered")) for item in coverage)
    engines = sorted(
        {str(item["engine"]) for item in coverage if item.get("engine")}
    )
    status = str(manifest.get("status") or "not_attempted")
    reasons = _manifest_reason_codes(manifest)
    failure_count = len(failures_by_function.get(function_id, []))
    return {
        "function_id": function_id,
        "symbol": packet.get("symbol"),
        "source_isa": packet.get("source_isa"),
        "lane": (packet.get("classification") or {}).get("lane"),
        "status": status,
        "engines": engines,
        "instructions": len(packet.get("instructions", [])),
        "coverage_statuses": dict(sorted(statuses.items())),
        "calls": packet.get("calls", []),
        "has_simd": bool(packet.get("has_simd")),
        "has_switch": bool(packet.get("has_switch")),
        "has_indirect_control_flow": bool(packet.get("has_indirect_control_flow")),
        "problem_count": failure_count + sum(
            item.get("status") in {"declined", "unavailable", "failed"}
            for item in manifest.get("engine_attempts", [])
            if isinstance(item, dict)
        ),
        "reason_codes": reasons,
        "top_reason": reasons[0] if reasons else None,
    }


def _function_problem_blocks(
    packet: dict[str, Any],
    manifest: dict[str, Any] | None,
    coverage: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    if not manifest:
        if (packet.get("classification") or {}).get("lane") != "unsupported":
            return []
        reasons = [
            str(item)
            for item in (packet.get("classification") or {}).get("reasons", [])
        ]
        attempts: list[dict[str, Any]] = []
        status = "unsupported"
    else:
        attempts = [
            item
            for item in manifest.get("engine_attempts", [])
            if isinstance(item, dict)
            and item.get("status") in {"declined", "unavailable", "failed"}
        ]
        status = str(manifest.get("status", "not_attempted"))
        reasons = [
            str(item)
            for item in manifest.get("reasons", [])
            if isinstance(item, str)
        ]
        reasons.extend(
            str(diagnostic)
            for attempt in attempts
            for diagnostic in attempt.get("diagnostics", [])
            if isinstance(diagnostic, str)
        )
    if status in {"translated", "verified"} and not attempts:
        return []
    instructions = [
        {
            "offset": item.get("offset"),
            "size": item.get("size"),
            "mnemonic": item.get("mnemonic"),
            "operands_text": item.get("operands_text") or item.get("op_str") or "",
        }
        for item in packet.get("instructions", [])
        if isinstance(item, dict)
    ]
    offsets = [
        int(item["offset"])
        for item in instructions
        if isinstance(item.get("offset"), int)
    ]
    end_offsets = [
        int(item["offset"]) + int(item.get("size") or 0)
        for item in instructions
        if isinstance(item.get("offset"), int)
    ]
    reason_codes = _manifest_reason_codes(manifest or {})
    if not reason_codes:
        reason_codes = _codes_from_text(reasons)
    severity = "error" if status not in {"translated", "verified"} else "warning"
    function_id = str(packet.get("function_id"))
    coverage_statuses = Counter(
        str(item.get("status", "uncovered")) for item in coverage
    )
    return [
        {
            "block_id": "problem-" + stable_digest(
                {"function_id": function_id, "status": status, "reasons": reasons}
            )[:20],
            "kind": "function_translation",
            "severity": severity,
            "severity_rank": 3 if severity == "error" else 2,
            "function_id": function_id,
            "symbol": packet.get("symbol"),
            "source_isa": packet.get("source_isa"),
            "status": status,
            "lane": (packet.get("classification") or {}).get("lane"),
            "start_offset": min(offsets) if offsets else None,
            "end_offset": max(end_offsets) if end_offsets else None,
            "instruction_count": len(instructions),
            "instructions": instructions[:200],
            "instructions_truncated": len(instructions) > 200,
            "reason_codes": reason_codes or ["TRANSLATION_UNRESOLVED"],
            "diagnostics": list(dict.fromkeys(reasons))[:40],
            "coverage_statuses": dict(sorted(coverage_statuses.items())),
            "attempts": [
                {
                    key: attempt.get(key)
                    for key in (
                        "attempt_id",
                        "engine",
                        "region_id",
                        "kind",
                        "status",
                        "duration_ms",
                        "reason_codes",
                        "diagnostics",
                    )
                    if key in attempt
                }
                for attempt in attempts
            ],
        }
    ]


def _rejected_problem_block(rejected: dict[str, Any]) -> dict[str, Any]:
    reasons = []
    for key in ("reason", "message", "error"):
        if rejected.get(key):
            reasons.append(str(rejected[key]))
    codes = [
        str(rejected[key])
        for key in ("reason_code", "code", "status")
        if rejected.get(key)
    ] or _codes_from_text(reasons)
    start = rejected.get("offset")
    if not isinstance(start, int):
        start = rejected.get("start_offset")
    return {
        "block_id": "decode-" + stable_digest(rejected)[:20],
        "kind": "rejected_decode",
        "severity": "error",
        "severity_rank": 3,
        "function_id": rejected.get("function_id"),
        "symbol": rejected.get("symbol") or "decode candidate",
        "status": "rejected_decode",
        "start_offset": start if isinstance(start, int) else None,
        "end_offset": rejected.get("end_offset"),
        "instruction_count": 0,
        "instructions": [],
        "reason_codes": codes or ["DECODE_REJECTED"],
        "diagnostics": reasons,
        "attempts": [],
    }


def _module_problem_blocks(path: Path) -> list[dict[str, Any]]:
    inventory = _read_optional_json(path / "module_inventory.json")
    blockers = (inventory.get("eligibility") or {}).get("blockers", [])
    result = []
    for ordinal, blocker in enumerate(blockers):
        item = blocker if isinstance(blocker, dict) else {"message": str(blocker)}
        code = str(item.get("code") or item.get("reason_code") or "MODULE_BLOCKER")
        result.append(
            {
                "block_id": "module-" + stable_digest({"ordinal": ordinal, **item})[:20],
                "kind": "module_blocker",
                "severity": "blocker",
                "severity_rank": 4,
                "function_id": item.get("function_id"),
                "symbol": item.get("symbol") or "module",
                "status": "blocked",
                "start_offset": item.get("offset"),
                "end_offset": None,
                "instruction_count": 0,
                "instructions": [],
                "reason_codes": [code],
                "diagnostics": [str(item.get("message") or code)],
                "attempts": [],
            }
        )
    return result


def _failures_by_function(path: Path) -> dict[str, list[dict[str, Any]]]:
    result: dict[str, list[dict[str, Any]]] = defaultdict(list)
    failures = path / "failures.jsonl"
    if not failures.is_file():
        return result
    for item in read_jsonl(failures):
        if item.get("function_id"):
            result[str(item["function_id"])].append(item)
    return result


def _manifest_reason_codes(manifest: dict[str, Any]) -> list[str]:
    result = []
    for attempt in manifest.get("engine_attempts", []):
        if not isinstance(attempt, dict):
            continue
        result.extend(
            str(item)
            for item in attempt.get("reason_codes", [])
            if isinstance(item, str) and item
        )
    return list(dict.fromkeys(result))


def _codes_from_text(values: list[str]) -> list[str]:
    result = []
    for value in values:
        prefix = value.split(":", 1)[0].split()[-1] if value.split() else ""
        if prefix and prefix.upper() == prefix and "_" in prefix:
            result.append(prefix)
    return list(dict.fromkeys(result))


def _sanitize_for_browser(value: Any, workspace: Path, key: str = "") -> Any:
    normalized_key = key.casefold().replace("-", "_")
    if any(part in normalized_key for part in _SECRET_PARTS):
        return "[redacted]"
    if isinstance(value, dict):
        return {
            str(item_key): _sanitize_for_browser(item, workspace, str(item_key))
            for item_key, item in value.items()
        }
    if isinstance(value, list):
        return [_sanitize_for_browser(item, workspace, key) for item in value]
    if isinstance(value, tuple):
        return [_sanitize_for_browser(item, workspace, key) for item in value]
    if isinstance(value, str) and Path(value).is_absolute():
        candidate = Path(value).resolve()
        try:
            return str(candidate.relative_to(workspace))
        except ValueError:
            return f"external:{candidate.name}"
    return value


def _query_int(query: dict[str, list[str]], name: str, default: int) -> int:
    raw = query.get(name, [str(default)])[0]
    try:
        return int(raw)
    except ValueError as error:
        raise ValueError(f"{name} must be an integer") from error


def _query_text(query: dict[str, list[str]], name: str) -> str | None:
    value = query.get(name, [""])[0].strip()
    return value or None


def _body_text(
    body: dict[str, Any], name: str, *, required: bool = True
) -> str | None:
    value = body.get(name)
    if value is None and not required:
        return None
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string")
    return value.strip()


def _safe_upload_name(value: str) -> str:
    if not value or value in {".", ".."} or "/" in value or "\\" in value or "\x00" in value:
        raise ValueError("upload filename must be a plain filename without directories")
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "-", value).strip(".-")
    if not cleaned or cleaned in {".", ".."}:
        raise ValueError("upload filename has no safe characters")
    return cleaned[:180]

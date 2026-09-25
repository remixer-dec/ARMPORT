"""Safe configuration and state machine for Mproj unit integration."""

from __future__ import annotations

import fcntl
import hashlib
import os
import sys
import tempfile
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from pathlib import Path, PurePath
from typing import Any, BinaryIO

from armport.io import read_json, read_jsonl, stable_digest, write_json
from armport.io import sha256_file
from armport.mproj_block_anchors import MprojBlockAnchor
from armport.mproj_integration_contracts import MprojIntegrationContractError
from armport.mproj_verification_ir import (
    MprojVerificationUnit,
    MprojVerificationUnitEvidence,
    require_mproj_source_boundary,
    mproj_verification_unit_manifest,
    validate_mproj_accepted_verification_unit_evidence,
)
from armport.mproj_unit_prioritization import validate_mproj_unit_priority_plan


INTEGRATION_CONFIG_VERSION = 1
ORCHESTRATOR_VERSION = "mproj-unit-integration-v4-durable-stage-recovery"
ADAPTER_API_VERSION = "mproj-integration-adapter-api-v2-assertion-metrics"
RUN_STAGES = (
    "freeze",
    "prioritize",
    "static-plan",
    "state-delta",
    "semantic-preflight",
    "canary-freeze",
    "canary-campaign",
    "full-campaign",
)
STAGE_TO_CHECKPOINT = {
    "freeze": "frozen",
    "prioritize": "frozen",
    "static-plan": "static_ready",
    "semantic-preflight": "audit_ready",
    "state-delta": "audit_ready",
    "canary-freeze": "audit_ready",
    "canary-campaign": "canary_passed",
    "full-campaign": "campaign_passed",
    "accept": "accepted",
    "coverage": "coverage_reported",
}


class IntegrationConfigurationError(ValueError):
    pass


class UnsafeIntegrationPath(ValueError):
    pass


class StaleIntegrationCheckpoint(ValueError):
    pass


def _object(value: Any, name: str) -> dict[str, Any]:
    if not isinstance(value, Mapping):
        raise IntegrationConfigurationError(f"{name} must be an object")
    return dict(value)


def _fields(
    value: Mapping[str, Any],
    *,
    name: str,
    required: set[str],
    optional: set[str] = frozenset(),
) -> None:
    actual = set(value)
    missing = required - actual
    unknown = actual - required - optional
    if missing or unknown:
        raise IntegrationConfigurationError(
            f"{name} fields mismatch: missing={sorted(missing)}, unknown={sorted(unknown)}"
        )


def _positive_int(value: Any, name: str, *, allow_zero: bool = False) -> int:
    minimum = 0 if allow_zero else 1
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise IntegrationConfigurationError(f"{name} must be an integer >= {minimum}")
    return value


@dataclass(frozen=True, slots=True)
class IntegrationConfig:
    path: Path
    values: Mapping[str, Any]
    input_paths: tuple[Path, ...]
    runs_root: Path

    def group(self, name: str) -> Mapping[str, Any]:
        return _object(self.values[name], name)

    def artifact_path(self, name: str) -> Path:
        value = self.group("artifacts")[name]
        if not isinstance(value, str):
            raise IntegrationConfigurationError(f"artifacts.{name} is not a path")
        if name == "unit_result_cache":
            return _resolve_mutable_directory(
                self.path.parent, value, f"artifacts.{name}"
            )
        return _resolve_input(self.path.parent, value, f"artifacts.{name}")

    def accepted_path(self, name: str) -> Path:
        value = self.group("accepted_baseline")[name]
        if not isinstance(value, str):
            raise IntegrationConfigurationError(
                f"accepted_baseline.{name} is not a path"
            )
        return _resolve_input(self.path.parent, value, f"accepted_baseline.{name}")


def _resolve_input(base: Path, value: Any, name: str) -> Path:
    if not isinstance(value, str) or not value:
        raise IntegrationConfigurationError(f"{name} must be a nonempty path")
    candidate = Path(value)
    if not candidate.is_absolute():
        candidate = base / candidate
    try:
        resolved = candidate.resolve(strict=True)
    except OSError as error:
        raise IntegrationConfigurationError(f"{name} does not exist") from error
    if not (resolved.is_file() or resolved.is_dir()):
        raise IntegrationConfigurationError(f"{name} is not a file or directory")
    return resolved


def _require_path_kind(path: Path, name: str, *, directory: bool) -> None:
    if directory and not path.is_dir():
        raise IntegrationConfigurationError(f"{name} must be a directory")
    if not directory and not path.is_file():
        raise IntegrationConfigurationError(f"{name} must be a regular file")


def _resolve_mutable_directory(base: Path, value: Any, name: str) -> Path:
    """Resolve an existing directory or one absent, non-symlinked leaf."""

    if not isinstance(value, str) or not value:
        raise IntegrationConfigurationError(f"{name} must be a nonempty path")
    candidate = Path(value)
    if not candidate.is_absolute():
        candidate = base / candidate
    if candidate.is_symlink():
        raise IntegrationConfigurationError(f"{name} may not be a symlink")
    if candidate.exists():
        resolved = candidate.resolve(strict=True)
        _require_path_kind(resolved, name, directory=True)
        return resolved
    try:
        parent = candidate.parent.resolve(strict=True)
    except OSError as error:
        raise IntegrationConfigurationError(
            f"{name} parent does not exist"
        ) from error
    if not parent.is_dir():
        raise IntegrationConfigurationError(f"{name} parent must be a directory")
    if candidate.parent.absolute() != parent:
        raise IntegrationConfigurationError(
            f"{name} parent must not use symlinks or parent traversal"
        )
    return parent / candidate.name


def _materialize_unit_result_cache(config: IntegrationConfig) -> Path:
    """Create and revalidate the configured mutable cache leaf under run locks."""

    path = config.artifact_path("unit_result_cache")
    try:
        path.mkdir()
    except FileExistsError:
        pass
    if path.is_symlink():
        raise UnsafeIntegrationPath("unit result cache may not be a symlink")
    try:
        resolved = path.resolve(strict=True)
    except OSError as error:
        raise UnsafeIntegrationPath("unit result cache is unavailable") from error
    if resolved != path or not resolved.is_dir():
        raise UnsafeIntegrationPath("unit result cache must be a real directory")
    return resolved


def _validate_selector(raw: Any, index: int) -> None:
    selector = _object(raw, f"replacement_selectors[{index}]")
    _fields(
        selector,
        name=f"replacement_selectors[{index}]",
        required={
            "owner_fragment_index",
            "source_instructions",
            "binding_profile_id",
            "expected_old_unit_id",
            "expected_new_unit_id",
            "expected_old_obligations",
            "expected_new_obligations",
            "reason",
        },
    )
    _positive_int(
        selector["owner_fragment_index"],
        "replacement owner_fragment_index",
        allow_zero=True,
    )
    if not isinstance(selector["source_instructions"], list) or not selector["source_instructions"]:
        raise IntegrationConfigurationError("replacement source_instructions must be nonempty")
    instruction_keys = []
    for instruction in selector["source_instructions"]:
        item = _object(instruction, "replacement source instruction")
        _fields(
            item,
            name="replacement source instruction",
            required={"guest_pc", "isa_state", "size"},
        )
        try:
            guest_pc = int(str(item["guest_pc"]), 0)
        except ValueError as error:
            raise IntegrationConfigurationError("replacement guest_pc is invalid") from error
        if not 0 <= guest_pc < 0x1_0000_0000 or item["isa_state"] not in {"arm", "thumb"}:
            raise IntegrationConfigurationError("replacement source identity is invalid")
        size = _positive_int(item["size"], "replacement instruction size")
        if size not in {2, 4}:
            raise IntegrationConfigurationError("replacement instruction size is invalid")
        instruction_keys.append((guest_pc, str(item["isa_state"]), size))
    if instruction_keys != sorted(set(instruction_keys)):
        raise IntegrationConfigurationError(
            "replacement source identities must be unique canonical order"
        )
    for field in ("expected_old_obligations", "expected_new_obligations"):
        counts = _object(selector[field], field)
        _fields(
            counts,
            name=field,
            required={"paired_exit", "path", "fault", "state"},
        )
        for name, count in counts.items():
            _positive_int(count, f"{field}.{name}", allow_zero=True)
    for field in (
        "binding_profile_id",
        "expected_old_unit_id",
        "expected_new_unit_id",
        "reason",
    ):
        if not isinstance(selector[field], str) or not selector[field]:
            raise IntegrationConfigurationError(f"replacement {field} must be nonempty")


def load_integration_config(path: Path) -> IntegrationConfig:
    resolved_config = path.resolve(strict=True)
    raw = read_json(resolved_config)
    required_top = {
        "schema_version",
        "campaign",
        "artifacts",
        "accepted_baseline",
        "replacement_selectors",
        "static_gate",
        "state_delta",
        "canary",
        "campaign_run",
        "orchestration",
        "resources",
        "reporting",
    }
    _fields(raw, name="configuration", required=required_top)
    if raw["schema_version"] != INTEGRATION_CONFIG_VERSION:
        raise IntegrationConfigurationError("unsupported integration config schema")

    schemas = {
        "campaign": (
            {"family", "runs_root", "expected_campaign_version", "expected_backend_id"},
            {"purpose"},
        ),
        "artifacts": (
            {
                "source", "cache", "runtime", "baseline_units",
                "baseline_priority_plan", "regenerated_units", "anchor_candidates",
                "unit_result_cache", "unit_result_cache_baseline_plans",
            },
            set(),
        ),
        "accepted_baseline": (
            {
                "units", "evidence", "coverage_scope", "library", "library_key", "denominator",
                "expected_prior_exact_pcs", "other_libraries",
            },
            set(),
        ),
        "static_gate": (
            {"expected_units", "expected_marginal_exact_pcs"},
            {"expected_raw_exact_pcs"},
        ),
        "state_delta": (
            {"baseline", "candidate", "gate", "target", "required_decision"},
            set(),
        ),
        "canary": (
            {
                "required_strata", "shard_count", "minimum_forward_percent",
                "execution_artifact_mode",
            },
            {"unit_ids", "strata"},
        ),
        "campaign_run": (
            {"shard_count", "minimum_forward_percent", "execution_artifact_mode", "result_cache_policy"},
            {"instruction_limit", "max_units_per_shard"},
        ),
        "orchestration": (
            {"adapters", "checkpoint_seconds", "max_resource_attempts", "resume_incomplete_attempts"},
            set(),
        ),
        "resources": (
            {"workers", "minimum_workers", "maximum_workers", "memory_reserve_bytes", "memory_headroom_percent"},
            {"estimated_worker_bytes", "memory_limit_bytes"},
        ),
        "reporting": (
            {"progress_seconds", "reason_limit", "console_format"},
            set(),
        ),
    }
    for name, (required, optional) in schemas.items():
        group = _object(raw[name], name)
        _fields(group, name=name, required=required, optional=optional)

    campaign = _object(raw["campaign"], "campaign")
    base = resolved_config.parent
    raw_runs_root = Path(str(campaign["runs_root"]))
    unresolved_runs_root = raw_runs_root if raw_runs_root.is_absolute() else base / raw_runs_root
    if unresolved_runs_root.is_symlink():
        raise IntegrationConfigurationError("campaign.runs_root may not be a symlink")
    runs_root = _resolve_input(base, campaign["runs_root"], "campaign.runs_root")
    if not runs_root.is_dir():
        raise IntegrationConfigurationError("campaign.runs_root must be a real directory")

    inputs: list[Path] = [resolved_config]
    artifacts = _object(raw["artifacts"], "artifacts")
    for name, value in artifacts.items():
        values = value if isinstance(value, list) else [value]
        if name in {"regenerated_units", "anchor_candidates"} and not isinstance(value, list):
            raise IntegrationConfigurationError(f"artifacts.{name} must be a list")
        for item in values:
            path_value = (
                _resolve_mutable_directory(base, item, f"artifacts.{name}")
                if name == "unit_result_cache"
                else _resolve_input(base, item, f"artifacts.{name}")
            )
            if name != "unit_result_cache":
                _require_path_kind(
                    path_value, f"artifacts.{name}", directory=False
                )
            inputs.append(path_value)
    accepted = _object(raw["accepted_baseline"], "accepted_baseline")
    for name in ("units", "evidence", "coverage_scope"):
        path_value = _resolve_input(base, accepted[name], f"accepted_baseline.{name}")
        _require_path_kind(path_value, f"accepted_baseline.{name}", directory=False)
        inputs.append(path_value)
    if not isinstance(accepted["other_libraries"], list):
        raise IntegrationConfigurationError("accepted_baseline.other_libraries must be a list")
    seen_library_keys: set[str] = set()
    for item in accepted["other_libraries"]:
        library = _object(item, "accepted_baseline.other_libraries item")
        _fields(
            library,
            name="accepted_baseline.other_libraries item",
            required={"key", "exact", "denominator"},
        )
        key = library["key"]
        if not isinstance(key, str) or not key or key in seen_library_keys:
            raise IntegrationConfigurationError("other library key is invalid or duplicated")
        seen_library_keys.add(key)
        exact = _positive_int(library["exact"], "other library exact", allow_zero=True)
        denominator = _positive_int(library["denominator"], "other library denominator")
        if exact > denominator:
            raise IntegrationConfigurationError("other library exact count exceeds denominator")
    state_delta = _object(raw["state_delta"], "state_delta")
    for name in ("baseline", "candidate"):
        path_value = _resolve_input(base, state_delta[name], f"state_delta.{name}")
        _require_path_kind(path_value, f"state_delta.{name}", directory=True)
        inputs.append(path_value)

    selectors = raw["replacement_selectors"]
    if not isinstance(selectors, list):
        raise IntegrationConfigurationError("replacement_selectors must be a list")
    for index, selector in enumerate(selectors):
        _validate_selector(selector, index)
    static = _object(raw["static_gate"], "static_gate")
    _positive_int(static["expected_units"], "static_gate.expected_units")
    _positive_int(
        static["expected_marginal_exact_pcs"],
        "static_gate.expected_marginal_exact_pcs",
        allow_zero=True,
    )
    campaign_values = _object(raw["campaign"], "campaign")
    for field in ("family", "expected_campaign_version", "expected_backend_id"):
        if not isinstance(campaign_values[field], str) or not campaign_values[field]:
            raise IntegrationConfigurationError(f"campaign.{field} must be nonempty")
    purpose = campaign_values.get("purpose", "coverage")
    if purpose not in {"coverage", "qualification"}:
        raise IntegrationConfigurationError("campaign.purpose is invalid")
    expected_marginal = int(static["expected_marginal_exact_pcs"])
    if purpose == "qualification":
        if expected_marginal != 0 or "expected_raw_exact_pcs" not in static:
            raise IntegrationConfigurationError(
                "qualification campaigns require zero marginal and an exact raw-PC gate"
            )
    elif expected_marginal == 0:
        raise IntegrationConfigurationError(
            "zero-marginal campaigns must declare qualification purpose"
        )
    denominator = _positive_int(accepted["denominator"], "accepted_baseline.denominator")
    prior_exact = _positive_int(
        accepted["expected_prior_exact_pcs"],
        "accepted_baseline.expected_prior_exact_pcs",
        allow_zero=True,
    )
    if prior_exact > denominator:
        raise IntegrationConfigurationError("prior exact-PC count exceeds denominator")
    for field in ("library", "library_key"):
        if not isinstance(accepted[field], str) or not accepted[field]:
            raise IntegrationConfigurationError(f"accepted_baseline.{field} must be nonempty")
    state_values = _object(raw["state_delta"], "state_delta")
    state_gate = _positive_int(state_values["gate"], "state_delta.gate", allow_zero=True)
    state_target = _positive_int(state_values["target"], "state_delta.target")
    if state_gate > state_target or state_values["required_decision"] != "READY":
        raise IntegrationConfigurationError("state-delta gate or decision is invalid")
    for group_name in ("canary", "campaign_run"):
        group = _object(raw[group_name], group_name)
        _positive_int(group["shard_count"], f"{group_name}.shard_count")
        percent = group["minimum_forward_percent"]
        if (
            isinstance(percent, bool)
            or not isinstance(percent, (int, float))
            or float(percent) != 100.0
        ):
            raise IntegrationConfigurationError(
                f"{group_name} minimum percent must be 100 for integration"
            )
        if group["execution_artifact_mode"] not in {"identity", "full"}:
            raise IntegrationConfigurationError(f"{group_name} artifact mode is invalid")
    canary_values = _object(raw["canary"], "canary")
    if (
        not isinstance(canary_values["required_strata"], list)
        or not all(isinstance(value, str) and value for value in canary_values["required_strata"])
        or len(set(canary_values["required_strata"])) != len(canary_values["required_strata"])
    ):
        raise IntegrationConfigurationError("canary.required_strata must contain unique names")
    if "unit_ids" in canary_values and (
        not isinstance(canary_values["unit_ids"], list)
        or not all(isinstance(value, str) and value for value in canary_values["unit_ids"])
    ):
        raise IntegrationConfigurationError("canary.unit_ids must be a list of identities")
    if "strata" in canary_values and not isinstance(canary_values["strata"], Mapping):
        raise IntegrationConfigurationError("canary.strata must be an object")
    if _object(raw["campaign_run"], "campaign_run")["result_cache_policy"] != "compatible":
        raise IntegrationConfigurationError("campaign result cache policy must be compatible")
    campaign_run = _object(raw["campaign_run"], "campaign_run")
    if campaign_run.get("instruction_limit") is not None:
        _positive_int(
            campaign_run["instruction_limit"],
            "campaign_run.instruction_limit",
        )
    if campaign_run.get("max_units_per_shard") is not None:
        _positive_int(
            campaign_run["max_units_per_shard"],
            "campaign_run.max_units_per_shard",
        )
    adapters = _object(_object(raw["orchestration"], "orchestration")["adapters"], "orchestration.adapters")
    required_adapters = {"plan", *RUN_STAGES, "accept", "coverage"}
    _fields(adapters, name="orchestration.adapters", required=required_adapters)
    known_adapters = {
        "plan": {"mproj-plan-v1"},
        "freeze": {"mproj-freeze-v1"},
        "prioritize": {"mproj-prioritize-v1"},
        "static-plan": {"mproj-static-plan-v1"},
        "semantic-preflight": {"mproj-semantic-preflight-v3-audited"},
        "state-delta": {"mproj-state-delta-v2-before-execution"},
        "canary-freeze": {"mproj-canary-freeze-v2"},
        "canary-campaign": {"mproj-campaign-v1"},
        "full-campaign": {"mproj-campaign-v1"},
        "accept": {"mproj-accept-v1"},
        "coverage": {"mproj-coverage-v1"},
    }
    for stage, adapter_id in adapters.items():
        if not isinstance(adapter_id, str) or adapter_id not in known_adapters[stage]:
            raise IntegrationConfigurationError(f"adapter {stage} is invalid")
    orchestration = _object(raw["orchestration"], "orchestration")
    _positive_int(orchestration["checkpoint_seconds"], "orchestration.checkpoint_seconds")
    _positive_int(orchestration["max_resource_attempts"], "orchestration.max_resource_attempts")
    if not isinstance(orchestration["resume_incomplete_attempts"], bool):
        raise IntegrationConfigurationError("resume_incomplete_attempts must be boolean")
    resources = _object(raw["resources"], "resources")
    minimum_workers = _positive_int(resources["minimum_workers"], "resources.minimum_workers")
    maximum_workers = _positive_int(resources["maximum_workers"], "resources.maximum_workers")
    workers = resources["workers"]
    if workers != "auto" and (
        isinstance(workers, bool) or not isinstance(workers, int) or workers <= 0
    ):
        raise IntegrationConfigurationError("resources.workers must be 'auto' or positive")
    if minimum_workers > maximum_workers or (isinstance(workers, int) and workers > maximum_workers):
        raise IntegrationConfigurationError("worker bounds are inconsistent")
    _positive_int(resources["memory_reserve_bytes"], "resources.memory_reserve_bytes", allow_zero=True)
    headroom = resources["memory_headroom_percent"]
    if isinstance(headroom, bool) or not isinstance(headroom, (int, float)) or not 0 <= headroom < 100:
        raise IntegrationConfigurationError("memory headroom percent is invalid")
    if resources.get("estimated_worker_bytes") is not None:
        _positive_int(resources["estimated_worker_bytes"], "resources.estimated_worker_bytes")
    if resources.get("memory_limit_bytes") is not None:
        _positive_int(resources["memory_limit_bytes"], "resources.memory_limit_bytes")
    reporting = _object(raw["reporting"], "reporting")
    _positive_int(reporting["progress_seconds"], "reporting.progress_seconds")
    _positive_int(reporting["reason_limit"], "reporting.reason_limit", allow_zero=True)
    if reporting["console_format"] != "model":
        raise IntegrationConfigurationError("reporting.console_format must be model")
    from armport.mproj_emulator import unicorn_backend_manifest
    from armport.mproj_unit_campaign import MPROJ_UNIT_CAMPAIGN_VERSION

    if campaign_values["expected_campaign_version"] != MPROJ_UNIT_CAMPAIGN_VERSION:
        raise IntegrationConfigurationError("configured campaign version is not current")
    if campaign_values["expected_backend_id"] != unicorn_backend_manifest()["backend_id"]:
        raise IntegrationConfigurationError("configured emulator backend is not current")
    return IntegrationConfig(
        path=resolved_config,
        values=raw,
        input_paths=tuple(sorted(set(inputs))),
        runs_root=runs_root,
    )


def validate_output_path(config: IntegrationConfig, output: Path) -> Path:
    if ".." in PurePath(output).parts:
        raise UnsafeIntegrationPath("output path may not contain '..'")
    absolute = output if output.is_absolute() else Path.cwd() / output
    if absolute.exists() or absolute.is_symlink():
        raise UnsafeIntegrationPath("output namespace already exists")
    if absolute.parent.is_symlink():
        raise UnsafeIntegrationPath("output parent may not be a symlink")
    parent = absolute.parent.resolve(strict=True)
    if parent != config.runs_root or parent.is_symlink():
        raise UnsafeIntegrationPath("output must be a direct child of runs_root")
    resolved = parent / absolute.name
    for input_path in config.input_paths:
        if resolved == input_path or resolved in input_path.parents or input_path in resolved.parents:
            raise UnsafeIntegrationPath("output overlaps an integration input")
    return resolved


@dataclass(slots=True)
class FamilyLock:
    path: Path
    handle: BinaryIO | None = None

    def __enter__(self) -> FamilyLock:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.handle = self.path.open("a+b")
        try:
            fcntl.flock(self.handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            self.handle.close()
            self.handle = None
            raise UnsafeIntegrationPath("campaign family is already running") from error
        self.handle.seek(0)
        self.handle.truncate()
        self.handle.write(f"pid={os.getpid()}\n".encode("ascii"))
        self.handle.flush()
        os.fsync(self.handle.fileno())
        return self

    def __exit__(self, *_: object) -> None:
        if self.handle is not None:
            fcntl.flock(self.handle.fileno(), fcntl.LOCK_UN)
            self.handle.close()


def family_lock(config: IntegrationConfig) -> FamilyLock:
    family = str(config.group("campaign")["family"])
    safe = "".join(character if character.isalnum() or character in "-." else "_" for character in family)
    if not safe:
        raise IntegrationConfigurationError("campaign family is invalid")
    return FamilyLock(config.runs_root / f".{safe}.integration.lock")


def destination_lock(config: IntegrationConfig, output: Path) -> FamilyLock:
    """Serialize publication to one direct run child across campaign families."""

    safe = "".join(
        character if character.isalnum() or character in "-." else "_"
        for character in output.name
    )
    if not safe:
        raise UnsafeIntegrationPath("output namespace name is invalid")
    return FamilyLock(config.runs_root / f".{safe}.destination.lock")


def staging_namespace(output: Path) -> Path:
    return Path(tempfile.mkdtemp(prefix=f".{output.name}.staging-", dir=output.parent))


def validate_resume_path(config: IntegrationConfig, output: Path) -> Path:
    if ".." in PurePath(output).parts:
        raise UnsafeIntegrationPath("resume path may not contain '..'")
    absolute = output if output.is_absolute() else Path.cwd() / output
    if absolute.is_symlink() or absolute.parent.is_symlink():
        raise UnsafeIntegrationPath("resume path may not use symlinks")
    try:
        if absolute.parent.resolve(strict=True) != config.runs_root:
            raise UnsafeIntegrationPath("resume path is not a direct run namespace")
    except OSError as error:
        raise UnsafeIntegrationPath("resume parent is unavailable") from error
    resolved = absolute.resolve(strict=True)
    if not resolved.is_dir() or resolved.parent != config.runs_root:
        raise UnsafeIntegrationPath("resume path is not a direct run namespace")
    if resolved in config.input_paths:
        raise UnsafeIntegrationPath("resume path overlaps an integration input")
    return resolved


def _state_delta_directory_boundary(path: Path) -> dict[str, Any]:
    """Bind exactly the campaign artifacts consumed by the state-delta audit."""

    patterns = (
        "inputs/shard-*/units.jsonl.gz",
        "forward/merged/report.json",
        "forward/shard-*/executions.jsonl.gz",
    )
    files = tuple(
        sorted(
            {candidate for pattern in patterns for candidate in path.glob(pattern)},
            key=lambda candidate: candidate.relative_to(path).as_posix(),
        )
    )
    if not files or not (path / "forward/merged/report.json").is_file():
        raise IntegrationConfigurationError(
            "state-delta campaign directory is missing audit inputs"
        )
    entries = [
        {
            "role": candidate.relative_to(path).as_posix(),
            "identity": sha256_file(candidate),
            "bytes": candidate.stat().st_size,
        }
        for candidate in files
    ]
    return {
        "kind": "state-delta-campaign-artifacts",
        "files": entries,
        "boundary_id": stable_digest(entries),
    }


def implementation_boundary_record(config: IntegrationConfig) -> dict[str, Any]:
    """Return current resume-relevant versions and official tool boundaries."""

    from armport.mproj_boundary_projection import MPROJ_BOUNDARY_PROJECTION_VERSION
    from armport.mproj_cfg import MPROJ_CFG_VERSION, MPROJ_DIRECTED_RECIPE_VERSION
    from armport.mproj_emulator import (
        MPROJ_EMULATOR_BACKEND_VERSION,
        unicorn_backend_manifest,
    )
    from armport.mproj_runtime_state import MPROJ_RUNTIME_STATE_CONTRACT_VERSION
    from armport.mproj_semantic_repair import MPROJ_SEMANTIC_REPAIR_VERSION
    from armport.mproj_unit_campaign import (
        MPROJ_UNIT_CAMPAIGN_VERSION,
        MPROJ_UNIT_EXECUTION_COMPONENT_VERSIONS,
        MPROJ_UNIT_EXECUTION_PLAN_VERSION,
    )
    from armport.mproj_unit_result_cache import MPROJ_UNIT_RESULT_CACHE_VERSION

    tool_names = (
        "mproj_unit_prioritize.py",
        "mproj_unit_cache_plan.py",
        "mproj_state_delta_audit.py",
        "mproj_unit_campaign_run.py",
        "mproj_unit_campaign_accept.py",
    )
    tools_root = Path(__file__).resolve().parents[2] / "tools"
    package_root = Path(__file__).resolve().parents[2]
    implementation_files = tuple(sorted(
        (
            *Path(__file__).resolve().parent.glob("mproj_*.py"),
            Path(__file__).resolve().parent / "io.py",
            *(tools_root / name for name in tool_names),
        ),
        key=lambda path: path.relative_to(package_root).as_posix(),
    ))
    package_digest = hashlib.sha256()
    for path in implementation_files:
        relative = path.relative_to(package_root).as_posix().encode("utf-8")
        content = path.read_bytes()
        package_digest.update(len(relative).to_bytes(4, "big"))
        package_digest.update(relative)
        package_digest.update(len(content).to_bytes(8, "big"))
        package_digest.update(content)
    body = {
        "schema_version": 1,
        "orchestrator_version": ORCHESTRATOR_VERSION,
        "adapter_api_version": ADAPTER_API_VERSION,
        "configured_adapters": dict(sorted(config.group("orchestration")["adapters"].items())),
        "campaign_version": MPROJ_UNIT_CAMPAIGN_VERSION,
        "execution_plan_version": MPROJ_UNIT_EXECUTION_PLAN_VERSION,
        "execution_component_versions": dict(sorted(MPROJ_UNIT_EXECUTION_COMPONENT_VERSIONS.items())),
        "cfg_version": MPROJ_CFG_VERSION,
        "directed_recipe_version": MPROJ_DIRECTED_RECIPE_VERSION,
        "emulator_backend_version": MPROJ_EMULATOR_BACKEND_VERSION,
        "emulator_backend_id": unicorn_backend_manifest()["backend_id"],
        "runtime_contract_version": MPROJ_RUNTIME_STATE_CONTRACT_VERSION,
        "semantic_repair_version": MPROJ_SEMANTIC_REPAIR_VERSION,
        "boundary_projection_version": MPROJ_BOUNDARY_PROJECTION_VERSION,
        "result_cache_version": MPROJ_UNIT_RESULT_CACHE_VERSION,
        "implementation_package_id": package_digest.hexdigest(),
    }
    return {**body, "boundary_id": stable_digest(body)}


def input_boundary_record(config: IntegrationConfig) -> dict[str, Any]:
    entries = []
    mutable_cache = config.artifact_path("unit_result_cache")
    for ordinal, path in enumerate(config.input_paths):
        if path == mutable_cache:
            entries.append(
                {"ordinal": ordinal, "kind": "mutable-content-addressed-cache"}
            )
            continue
        boundary = path
        kind = "file"
        if path.is_dir():
            entries.append({"ordinal": ordinal, **_state_delta_directory_boundary(path)})
            continue
        entries.append(
            {
                "ordinal": ordinal,
                "kind": kind,
                "identity": sha256_file(boundary),
                "bytes": boundary.stat().st_size,
            }
        )
    body = {
        "schema_version": 1,
        "implementation": implementation_boundary_record(config),
        "inputs": entries,
    }
    return {**body, "manifest_id": stable_digest(body)}


def validate_input_boundary(config: IntegrationConfig, record: Mapping[str, Any]) -> None:
    if dict(record) != input_boundary_record(config):
        raise StaleIntegrationCheckpoint("direct integration input boundary changed")


def unit_obligation_counts(unit: MprojVerificationUnit) -> dict[str, int]:
    return {
        "paired_exit": len(unit.paired_exits),
        "path": len(unit.required_path_outcome_ids),
        "fault": len(unit.required_fault_ids),
        "state": len(unit.required_state_obligations),
    }


def _selector_key(selector: Mapping[str, Any]) -> tuple[int, tuple[tuple[int, str, int], ...], str]:
    instructions = tuple(
        (
            int(str(item["guest_pc"]), 0),
            str(item["isa_state"]),
            int(item["size"]),
        )
        for item in selector["source_instructions"]
    )
    return (
        int(selector["owner_fragment_index"]),
        instructions,
        str(selector["binding_profile_id"]),
    )


def _unit_key(unit: MprojVerificationUnit) -> tuple[int, tuple[tuple[int, str, int], ...], str]:
    return (
        unit.owner_fragment_index,
        tuple(instruction.identity for instruction in unit.source_instructions),
        unit.binding_profile_id,
    )


@dataclass(frozen=True, slots=True)
class FreezePlan:
    baseline_records: tuple[dict[str, Any], ...]
    frozen_units: tuple[MprojVerificationUnit, ...]
    required_anchors: tuple[MprojBlockAnchor, ...]
    replacement_reasons: tuple[tuple[str, int], ...]
    raw_exact_pcs: int
    marginal_exact_pcs: int
    prior_exact_pcs: int


def build_freeze_plan(
    config: IntegrationConfig,
    *,
    progress_callback: Callable[[str, int, int], None] | None = None,
) -> FreezePlan:
    validate_mproj_unit_priority_plan(
        read_json(config.artifact_path("baseline_priority_plan"))
    )
    baseline_records = tuple(read_jsonl(config.artifact_path("baseline_units")))
    baseline = tuple(MprojVerificationUnit.from_record(record) for record in baseline_records)
    if len({unit.unit_id for unit in baseline}) != len(baseline):
        raise MprojIntegrationContractError("baseline contains duplicate units")
    regenerated: list[MprojVerificationUnit] = []
    for raw_path in config.group("artifacts")["regenerated_units"]:
        path = _resolve_input(config.path.parent, raw_path, "regenerated unit artifact")
        regenerated.extend(MprojVerificationUnit.from_record(record) for record in read_jsonl(path))
    baseline_by_key: dict[tuple[Any, ...], list[MprojVerificationUnit]] = {}
    regenerated_by_key: dict[tuple[Any, ...], list[MprojVerificationUnit]] = {}
    for unit in baseline:
        baseline_by_key.setdefault(_unit_key(unit), []).append(unit)
    for unit in regenerated:
        regenerated_by_key.setdefault(_unit_key(unit), []).append(unit)

    replacements: dict[str, MprojVerificationUnit] = {}
    reasons: dict[str, int] = {}
    selector_keys: set[tuple[Any, ...]] = set()
    for raw_selector in config.values["replacement_selectors"]:
        selector = _object(raw_selector, "replacement selector")
        key = _selector_key(selector)
        if key in selector_keys:
            raise MprojIntegrationContractError("duplicate semantic replacement selector")
        selector_keys.add(key)
        old_matches = baseline_by_key.get(key, [])
        new_matches = regenerated_by_key.get(key, [])
        if len(old_matches) != 1 or len(new_matches) != 1:
            raise MprojIntegrationContractError("semantic replacement must match exactly one old and new unit")
        old, new = old_matches[0], new_matches[0]
        if old.unit_id != selector["expected_old_unit_id"] or new.unit_id != selector["expected_new_unit_id"]:
            raise MprojIntegrationContractError("semantic replacement identity assertion failed")
        if unit_obligation_counts(old) != selector["expected_old_obligations"]:
            raise MprojIntegrationContractError("old semantic obligation counts drifted")
        if unit_obligation_counts(new) != selector["expected_new_obligations"]:
            raise MprojIntegrationContractError("new semantic obligation counts drifted")
        if old.unit_id in replacements:
            raise MprojIntegrationContractError("multiple selectors target one baseline unit")
        replacements[old.unit_id] = new
        reason = str(selector["reason"])
        reasons[reason] = reasons.get(reason, 0) + 1

    frozen_units = tuple(replacements.get(unit.unit_id, unit) for unit in baseline)
    if len(frozen_units) != int(config.group("static_gate")["expected_units"]):
        raise MprojIntegrationContractError("frozen unit count differs from static gate")
    if len({unit.unit_id for unit in frozen_units}) != len(frozen_units):
        raise MprojIntegrationContractError("replacement produced duplicate units")
    mproj_verification_unit_manifest(frozen_units)
    expected_boundaries = {
        "source_sha256": sha256_file(config.artifact_path("source")),
        "cache_sha256": sha256_file(config.artifact_path("cache")),
        "runtime_sha256": sha256_file(config.artifact_path("runtime")),
    }
    for unit in frozen_units:
        if any(getattr(unit, name) != identity for name, identity in expected_boundaries.items()):
            raise MprojIntegrationContractError(
                "frozen unit source/cache/runtime boundary is incompatible"
            )

    required_ids = {
        cutpoint.entry_anchor_id
        for unit in frozen_units
        for cutpoint in unit.entry_cutpoints
        if cutpoint.entry_anchor_id is not None
    }
    anchors_by_id: dict[str, MprojBlockAnchor] = {}
    conflicts: set[str] = set()
    for raw_path in config.group("artifacts")["anchor_candidates"]:
        path = _resolve_input(config.path.parent, raw_path, "anchor candidate")
        for record in read_jsonl(path):
            anchor = MprojBlockAnchor.from_record(record)
            prior = anchors_by_id.get(anchor.anchor_id)
            if prior is not None and prior != anchor:
                conflicts.add(anchor.anchor_id)
            anchors_by_id[anchor.anchor_id] = anchor
    if conflicts:
        raise MprojIntegrationContractError("anchor candidates contain conflicts")
    if required_ids - set(anchors_by_id):
        raise MprojIntegrationContractError("required anchor closure is incomplete")
    required_anchors = tuple(anchors_by_id[anchor_id] for anchor_id in sorted(required_ids))
    for anchor in required_anchors:
        if any(getattr(anchor, name) != identity for name, identity in expected_boundaries.items()):
            raise MprojIntegrationContractError(
                "required anchor source/cache/runtime boundary is incompatible"
            )

    prior_units = tuple(
        MprojVerificationUnit.from_record(record)
        for record in read_jsonl(config.accepted_path("units"))
    )
    prior_evidence = tuple(
        MprojVerificationUnitEvidence.from_record(record)
        for record in read_jsonl(config.accepted_path("evidence"))
    )
    require_mproj_source_boundary(
        prior_units, source_sha256=expected_boundaries["source_sha256"]
    )
    from .mproj_coverage_scope import validate_mproj_coverage_scope
    accepted = config.group("accepted_baseline")
    validate_mproj_coverage_scope(
        read_json(config.accepted_path("coverage_scope")),
        units=(*prior_units, *frozen_units),
        source_sha256=expected_boundaries["source_sha256"],
        library=str(accepted["library"]), library_key=str(accepted["library_key"]),
        denominator=int(accepted["denominator"]),
    )
    promoted_prior = validate_mproj_accepted_verification_unit_evidence(
        units=prior_units,
        evidence=prior_evidence,
        progress_callback=progress_callback,
    )
    prior_pcs = {
        instruction.identity
        for unit in promoted_prior.values()
        for instruction in unit.source_instructions
    }
    expected_prior = int(config.group("accepted_baseline")["expected_prior_exact_pcs"])
    if len(prior_pcs) != expected_prior:
        raise MprojIntegrationContractError("prior accepted exact-PC count drifted")
    frozen_pcs = {
        instruction.identity
        for unit in frozen_units
        for instruction in unit.source_instructions
    }
    marginal = frozen_pcs - prior_pcs
    expected_marginal = int(config.group("static_gate")["expected_marginal_exact_pcs"])
    if len(marginal) != expected_marginal:
        raise MprojIntegrationContractError("frozen marginal exact-PC gate failed")
    expected_raw = config.group("static_gate").get("expected_raw_exact_pcs")
    if expected_raw is not None and len(frozen_pcs) != int(expected_raw):
        raise MprojIntegrationContractError("frozen raw exact-PC gate failed")
    return FreezePlan(
        baseline_records=baseline_records,
        frozen_units=frozen_units,
        required_anchors=required_anchors,
        replacement_reasons=tuple(sorted(reasons.items())),
        raw_exact_pcs=len(frozen_pcs),
        marginal_exact_pcs=len(marginal),
        prior_exact_pcs=len(prior_pcs),
    )


def compact_plan(config: IntegrationConfig, freeze: FreezePlan) -> str:
    return (
        f"stage=plan status=passed units={len(freeze.frozen_units)} "
        f"replaced={sum(count for _, count in freeze.replacement_reasons)} "
        f"raw_pcs={freeze.raw_exact_pcs} marginal_pcs={freeze.marginal_exact_pcs} "
        f"canary_strata={len(config.group('canary')['required_strata'])} "
        f"stages={len(RUN_STAGES)} decision=READY_TO_RUN"
    )


def state_identity(path: Path) -> str:
    record = read_json(path)
    return stable_digest(record)


class IntegrationGateBlocked(RuntimeError):
    def __init__(self, stage: str) -> None:
        super().__init__(stage)
        self.stage = stage


@dataclass(frozen=True, slots=True)
class RunResult:
    run_root: Path
    stage: str
    state_id: str


def _resource_snapshot(config: IntegrationConfig, *, active: int = 0):
    from armport.mproj_integration_contracts import ResourceSnapshot
    from armport.mproj_integration_scheduler import integration_resource_budget

    resources = config.group("resources")
    budget = integration_resource_budget(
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
    return ResourceSnapshot(
        active_workers=min(active, budget.worker_limit),
        effective_cores=budget.effective_cores,
        cpu_cores=None,
        rss_bytes=None,
        memory_limit_bytes=budget.memory_limit_bytes,
    )


def _integration_state(
    config: IntegrationConfig,
    *,
    stage: str,
    status: str,
    completed: int,
    total: int,
    retries: int,
    infrastructure_retries: int = 0,
    sequence: int,
    checkpoint: Any,
    reasons: tuple[tuple[str, int], ...] = (),
):
    from armport.mproj_integration_contracts import (
        CacheSnapshot,
        IntegrationState,
        ProgressSnapshot,
    )

    return IntegrationState(
        stage=stage,
        status=status,
        progress=ProgressSnapshot(
            items_completed=completed,
            items_total=total,
            work_completed=completed,
            work_total=total,
        ),
        resources=_resource_snapshot(config, active=1 if status == "running" else 0),
        cache=CacheSnapshot(hits=0, misses=0, rejected_entries=0),
        retries=retries,
        last_event_sequence=sequence,
        eta_seconds=None,
        infrastructure_retries=infrastructure_retries,
        reasons=reasons,
        checkpoint=checkpoint,
    )


def execute_integration_run(
    config: IntegrationConfig,
    *,
    output: Path,
    through: str,
) -> RunResult:
    """Execute or resume ordered stages, stopping at the first failed gate."""

    run_started = time.monotonic()
    from armport.mproj_integration_artifacts import (
        EventJournal,
        load_checkpoint,
        merged_catalog,
        publish_stage_boundary,
        recover_stage_boundary,
        validate_catalog,
    )
    from armport.mproj_integration_contracts import ArtifactCatalog, StageContext
    from armport.mproj_integration_contracts import (
        CacheSnapshot,
        IntegrationState,
        ProgressSnapshot,
        ResourceSnapshot,
    )
    from armport.mproj_integration_reporting import (
        ModelStatusReporter,
        StableStageProgress,
        integration_total_progress,
        load_integration_state,
        plan_validation_progress_callback,
        render_model_status,
        phase_label,
        stage_label,
        stage_number_for,
    )
    from armport.progress_reporting import ProgressReporter
    from armport.mproj_integration_stages import (
        IntegrationToolFailure,
        StageCandidate,
        adapter_for,
    )

    if through not in {"canary", "campaign"}:
        raise IntegrationConfigurationError("run target must be canary or campaign")
    remote_progress = ProgressReporter(
        script_name="mproj-unit-integrate",
        started_at=run_started,
    )
    target = "canary-campaign" if through == "canary" else "full-campaign"
    target_index = RUN_STAGES.index(target)
    stage_order = ("plan",) + RUN_STAGES[: target_index + 1]
    total_progress = lambda state: integration_total_progress(
        state, task_count=len(stage_order), target=through
    )
    fresh = not output.exists()
    resumed_stage: str | None = None
    resumed_infrastructure_retries = 0
    # Input validation precedes namespace publication and can be expensive.
    # Announce it without creating a state file or inventing a work denominator.
    initial_state = _integration_state(
        config, stage="plan", status="running", completed=0, total=0,
        retries=0, sequence=0, checkpoint=None,
    )
    initial_state = replace(initial_state, phase="validate-frozen-inputs")
    print(
        render_model_status(initial_state, target=through),
        flush=True,
    )
    remote_progress.report(
        stage=stage_label("plan", target=through),
        phase=phase_label("plan", "validate-frozen-inputs"),
        progress=0,
        uptime=0,
        cpus_active=0,
        cpus_total=1,
        total_progress_all_tasks=0,
    )
    freeze_plan = build_freeze_plan(
        config,
        progress_callback=plan_validation_progress_callback(
            remote_progress,
            interval_seconds=float(config.group("reporting")["progress_seconds"]),
            report_overall=True,
            stable_progress=True,
            overall_span=100.0 / len(stage_order),
            stage_number=stage_number_for("plan", target=through),
        ),
    )
    if fresh:
        final_root = validate_output_path(config, output)
        active_root = staging_namespace(final_root)
        catalog = ArtifactCatalog(stage="planned", artifacts=())
        pointer = None
        sequence = 0
        start_index = 0
    else:
        final_root = validate_resume_path(config, output)
        active_root = final_root
        state = load_integration_state(active_root / "integration-state.json")
        if state.status in {"blocked", "failed"}:
            raise StaleIntegrationCheckpoint("failed or blocked namespace is terminal")
        if (
            state.status == "running"
            and not bool(config.group("orchestration")["resume_incomplete_attempts"])
        ):
            raise StaleIntegrationCheckpoint("configuration forbids incomplete-attempt resume")
        if state.checkpoint is None:
            catalog = ArtifactCatalog(stage="planned", artifacts=())
            pointer = None
            start_index = 0
        else:
            catalog, receipt = load_checkpoint(active_root, state.checkpoint)
            if receipt.gate.status != "passed":
                raise StaleIntegrationCheckpoint("last checkpoint did not pass")
            pointer = state.checkpoint
            if pointer.stage not in RUN_STAGES:
                raise StaleIntegrationCheckpoint("checkpoint stage is unknown")
            start_index = RUN_STAGES.index(pointer.stage) + 1
            manifest_ref = catalog.artifact("cohort.input_manifest")
            manifest = read_json(active_root / manifest_ref.relative_path)
            validate_input_boundary(config, manifest)
        sequence = state.last_event_sequence
        if state.status == "running":
            if start_index >= len(RUN_STAGES) or state.stage != RUN_STAGES[start_index]:
                raise StaleIntegrationCheckpoint(
                    "running state does not name the next uncheckpointed stage"
                )
            resumed_stage = state.stage
            resumed_infrastructure_retries = state.infrastructure_retries
            if resumed_infrastructure_retries >= int(
                config.group("orchestration")["max_resource_attempts"]
            ):
                raise StaleIntegrationCheckpoint(
                    "infrastructure retry allowance is exhausted"
                )
    if start_index > target_index:
        return RunResult(final_root, RUN_STAGES[start_index - 1], state_identity(final_root / "integration-state.json"))

    family_guard = family_lock(config)
    output_guard = destination_lock(config, final_root)
    with family_guard, output_guard:
        if fresh:
            if final_root.exists() or final_root.is_symlink():
                raise UnsafeIntegrationPath("output namespace already exists")
        elif validate_resume_path(config, final_root) != active_root:
            raise UnsafeIntegrationPath("resume namespace changed before lock")
        _materialize_unit_result_cache(config)
        journal = EventJournal(active_root / "events.jsonl", sequence=sequence)
        for stage in RUN_STAGES[start_index : target_index + 1]:
            stage_infrastructure_retries = (
                resumed_infrastructure_retries if stage == resumed_stage else 0
            )
            adapter = adapter_for(config, stage, freeze_plan=freeze_plan)
            description = adapter.describe(config.values)
            expected_adapter = str(config.group("orchestration")["adapters"][stage])
            if description.name != stage or description.adapter_id != expected_adapter:
                raise MprojIntegrationContractError("adapter capability mismatch")
            preflight = adapter.validate_inputs(catalog)
            if preflight.status != "passed":
                failed = _integration_state(
                    config, stage=stage, status="blocked", completed=0, total=1,
                    retries=0, sequence=journal.sequence, checkpoint=pointer,
                    infrastructure_retries=stage_infrastructure_retries,
                    reasons=preflight.reasons,
                )
                reporter = ModelStatusReporter(
                    active_root / "integration-state.json",
                    started_at=run_started,
                    interval_seconds=float(config.group("reporting")["progress_seconds"]),
                    remote=remote_progress,
                    total_progress=total_progress,
                    target=through,
                )
                reporter.publish(failed, force=True)
                raise IntegrationGateBlocked(stage)
            recovered = recover_stage_boundary(
                run_root=active_root,
                stage=stage,
                adapter_id=description.adapter_id,
                previous_catalog=catalog,
            )
            if recovered is not None:
                catalog, receipt, pointer = recovered
                journal = EventJournal(
                    active_root / "events.jsonl", sequence=sequence
                )
                journal.emit(
                    {"stage": stage, "status": "passed", "recovered": True}
                )
                sequence = journal.sequence
                reporter = ModelStatusReporter(
                    active_root / "integration-state.json",
                    started_at=run_started,
                    interval_seconds=float(
                        config.group("reporting")["progress_seconds"]
                    ),
                    remote=remote_progress,
                    total_progress=total_progress,
                    target=through,
                )
                reporter.publish(
                    _integration_state(
                        config,
                        stage=stage,
                        status="passed",
                        completed=1,
                        total=1,
                        retries=stage_infrastructure_retries,
                        infrastructure_retries=stage_infrastructure_retries,
                        sequence=sequence,
                        checkpoint=pointer,
                        reasons=receipt.gate.reasons,
                    ),
                    force=True,
                )
                continue
            journal.emit({"stage": stage, "status": "running"})
            reporter = ModelStatusReporter(
                active_root / "integration-state.json",
                started_at=run_started,
                interval_seconds=float(config.group("reporting")["progress_seconds"]),
                remote=remote_progress,
                total_progress=total_progress,
                target=through,
            )
            running = _integration_state(
                config, stage=stage, status="running", completed=0, total=0,
                retries=0, sequence=journal.sequence, checkpoint=pointer,
                infrastructure_retries=stage_infrastructure_retries,
            )
            reporter.publish(running, force=True)

            class SupervisedSink:
                def __init__(self) -> None:
                    self.last_progress: IntegrationState | None = None
                    self.composer = StableStageProgress(stage)

                def emit(self, event: Mapping[str, Any]) -> None:
                    journal.emit(event)
                    if event.get("kind") != "progress":
                        return
                    composed = self.composer.update(event)
                    progress_state = IntegrationState(
                        # The phase remains diagnostic.  The fixed-denominator
                        # compositor owns both current-stage counters.
                        stage=stage,
                        phase=str(event.get("phase", event.get("stage", stage))),
                        status="running",
                        progress=composed,
                        resources=ResourceSnapshot(
                            active_workers=int(event["active_workers"]),
                            effective_cores=int(event["effective_cores"]),
                            cpu_cores=(
                                float(event["cpu_cores"])
                                if event.get("cpu_cores") is not None
                                else None
                            ),
                            rss_bytes=(
                                int(event["rss_bytes"])
                                if event.get("rss_bytes") is not None
                                else None
                            ),
                            memory_limit_bytes=running.resources.memory_limit_bytes,
                        ),
                        cache=CacheSnapshot(
                            hits=int(event.get("cache_hits", 0)),
                            misses=int(event.get("cache_misses", 0)),
                            rejected_entries=int(event.get("cache_rejected", 0)),
                        ),
                        retries=stage_infrastructure_retries + int(event["retries"]),
                        last_event_sequence=journal.sequence,
                        eta_seconds=(
                            int(event["eta_seconds"])
                            if event.get("eta_seconds") is not None
                            else None
                        ),
                        infrastructure_retries=stage_infrastructure_retries,
                        checkpoint=pointer,
                    )
                    self.last_progress = progress_state
                    reporter.publish(progress_state)

            event_sink = SupervisedSink()
            attempt_root = active_root / "attempts" / stage / f"attempt-{journal.sequence}"
            attempt_root.mkdir(parents=True, exist_ok=False)
            context = StageContext(
                run_root=active_root,
                attempt_root=attempt_root,
                input_catalog=catalog,
            )
            stage_started = time.monotonic()
            timing_recorded = False

            def record_stage_timing(outcome: str) -> None:
                nonlocal timing_recorded
                if timing_recorded:
                    return
                elapsed_seconds = time.monotonic() - stage_started
                journal.emit({
                    "kind": "timing",
                    "stage": stage,
                    "outcome": outcome,
                    "elapsed_seconds": round(elapsed_seconds, 3),
                })
                timing_path = active_root / "timing-summary.json"
                timing_attempts: list[dict[str, Any]] = []
                if timing_path.is_file():
                    try:
                        prior_timing = read_json(timing_path)
                        raw_attempts = prior_timing.get("attempts", ())
                        if isinstance(raw_attempts, list):
                            timing_attempts.extend(
                                dict(item)
                                for item in raw_attempts
                                if isinstance(item, Mapping)
                            )
                    except (OSError, TypeError, ValueError):
                        pass
                timing_attempts.append({
                    "stage": stage,
                    "outcome": outcome,
                    "elapsed_seconds": round(elapsed_seconds, 3),
                })
                stage_totals: dict[str, dict[str, Any]] = {}
                for item in timing_attempts:
                    item_stage = str(item.get("stage", "unknown"))
                    aggregate = stage_totals.setdefault(
                        item_stage,
                        {
                            "attempts": 0,
                            "elapsed_seconds": 0.0,
                            "last_outcome": "unknown",
                        },
                    )
                    aggregate["attempts"] += 1
                    aggregate["elapsed_seconds"] += max(
                        0.0, float(item.get("elapsed_seconds", 0.0))
                    )
                    aggregate["last_outcome"] = str(
                        item.get("outcome", "unknown")
                    )
                for aggregate in stage_totals.values():
                    aggregate["elapsed_seconds"] = round(
                        float(aggregate["elapsed_seconds"]), 3
                    )
                write_json(
                    timing_path,
                    {
                        "schema_version": 1,
                        "attempts": timing_attempts,
                        "stages": dict(sorted(stage_totals.items())),
                        "total_elapsed_seconds": round(
                            sum(
                                float(item.get("elapsed_seconds", 0.0))
                                for item in timing_attempts
                            ),
                            3,
                        ),
                    },
                )
                print(
                    f"timing stage={stage} outcome={outcome} "
                    f"elapsed_seconds={elapsed_seconds:.3f}",
                    flush=True,
                )
                timing_recorded = True

            try:
                candidate = adapter.execute(context, event_sink)
                if not isinstance(candidate, StageCandidate):
                    raise MprojIntegrationContractError("adapter returned no candidate result")
                provisional = merged_catalog(
                    stage=stage, previous=catalog, produced=candidate.artifacts
                )
                validate_catalog(active_root, provisional)
                gate = adapter.validate_result(candidate, provisional)
                catalog, _receipt, pointer = publish_stage_boundary(
                    run_root=active_root,
                    stage=stage,
                    adapter_id=description.adapter_id,
                    previous_catalog=context.input_catalog,
                    produced=candidate.artifacts,
                    gate=gate,
                )
                record_stage_timing(gate.status)
                journal.emit({"stage": stage, "status": gate.status})
                if event_sink.last_progress is None:
                    terminal = _integration_state(
                        config,
                        stage=stage,
                        status=gate.status,
                        completed=1 if gate.status == "passed" else 0,
                        total=1,
                        retries=stage_infrastructure_retries + candidate.retries,
                        infrastructure_retries=stage_infrastructure_retries,
                        sequence=journal.sequence,
                        checkpoint=pointer,
                        reasons=gate.reasons,
                    )
                else:
                    last = event_sink.last_progress
                    terminal = IntegrationState(
                        stage=stage,
                        status=gate.status,
                        progress=ProgressSnapshot(
                            items_completed=(last.progress.items_total if gate.status == "passed" else last.progress.items_completed),
                            items_total=last.progress.items_total,
                            work_completed=(last.progress.work_total if gate.status == "passed" else last.progress.work_completed),
                            work_total=last.progress.work_total,
                        ),
                        resources=ResourceSnapshot(
                            active_workers=0,
                            effective_cores=last.resources.effective_cores,
                            cpu_cores=last.resources.cpu_cores,
                            rss_bytes=last.resources.rss_bytes,
                            memory_limit_bytes=last.resources.memory_limit_bytes,
                        ),
                        cache=last.cache,
                        retries=max(
                            stage_infrastructure_retries + candidate.retries,
                            last.retries,
                        ),
                        last_event_sequence=journal.sequence,
                        eta_seconds=None,
                        infrastructure_retries=stage_infrastructure_retries,
                        reasons=gate.reasons,
                        checkpoint=pointer,
                    )
                reporter.publish(terminal, force=True)
                if stage == "freeze" and fresh:
                    os.replace(active_root, final_root)
                    active_root = final_root
                    journal.path = active_root / "events.jsonl"
                    fresh = False
                if gate.status != "passed":
                    raise IntegrationGateBlocked(stage)
            except IntegrationGateBlocked:
                record_stage_timing("blocked")
                raise
            except BaseException as error:
                recoverable_adapter_exception = not isinstance(
                    error, (IntegrationToolFailure, MprojIntegrationContractError)
                )
                record_stage_timing(
                    "interrupted"
                    if (
                        isinstance(error, IntegrationToolFailure)
                        and error.reason == "INFRASTRUCTURE_INTERRUPTED"
                    )
                    or recoverable_adapter_exception
                    else "failed"
                )
                if (
                    isinstance(error, IntegrationToolFailure)
                    and error.reason == "INFRASTRUCTURE_INTERRUPTED"
                ):
                    next_infrastructure_retry = stage_infrastructure_retries + 1
                    journal.emit(
                        {
                            "stage": stage,
                            "status": "interrupted",
                            "reason": "INFRASTRUCTURE_INTERRUPTED",
                            "retry": next_infrastructure_retry,
                        }
                    )
                    exhausted = next_infrastructure_retry >= int(
                        config.group("orchestration")["max_resource_attempts"]
                    )
                    prior = event_sink.last_progress or running
                    interrupted = IntegrationState(
                        stage=stage,
                        status="failed" if exhausted else "running",
                        progress=prior.progress,
                        resources=ResourceSnapshot(
                            active_workers=0,
                            effective_cores=prior.resources.effective_cores,
                            cpu_cores=prior.resources.cpu_cores,
                            rss_bytes=prior.resources.rss_bytes,
                            memory_limit_bytes=prior.resources.memory_limit_bytes,
                        ),
                        cache=prior.cache,
                        retries=max(prior.retries, next_infrastructure_retry),
                        last_event_sequence=journal.sequence,
                        eta_seconds=None,
                        infrastructure_retries=next_infrastructure_retry,
                        reasons=((
                            "INFRASTRUCTURE_RETRY_EXHAUSTED"
                            if exhausted else "INFRASTRUCTURE_INTERRUPTED",
                            1,
                        ),),
                        checkpoint=pointer,
                    )
                    reporter.publish(interrupted, force=True)
                    if fresh:
                        os.replace(active_root, final_root)
                        active_root = final_root
                        journal.path = active_root / "events.jsonl"
                        fresh = False
                    raise
                failure_reason = (
                    error.reason
                    if isinstance(error, IntegrationToolFailure)
                    else "CONTRACT_FAILURE"
                    if isinstance(error, MprojIntegrationContractError)
                    else "ADAPTER_EXCEPTION"
                )
                journal.emit(
                    {
                        "stage": stage,
                        "status": (
                            "interrupted" if recoverable_adapter_exception else "failed"
                        ),
                        "reason": failure_reason,
                    }
                )
                failure_status = (
                    "running" if recoverable_adapter_exception else "failed"
                )
                if event_sink.last_progress is None:
                    failed = _integration_state(
                        config, stage=stage, status=failure_status, completed=0, total=0,
                        retries=stage_infrastructure_retries,
                        infrastructure_retries=stage_infrastructure_retries,
                        sequence=journal.sequence, checkpoint=pointer,
                        reasons=((failure_reason, 1),),
                    )
                else:
                    last = event_sink.last_progress
                    failed = IntegrationState(
                        stage=stage,
                        status=failure_status,
                        progress=last.progress,
                        resources=ResourceSnapshot(
                            active_workers=0,
                            effective_cores=last.resources.effective_cores,
                            cpu_cores=last.resources.cpu_cores,
                            rss_bytes=last.resources.rss_bytes,
                            memory_limit_bytes=last.resources.memory_limit_bytes,
                        ),
                        cache=last.cache,
                        retries=last.retries,
                        last_event_sequence=journal.sequence,
                        eta_seconds=None,
                        infrastructure_retries=stage_infrastructure_retries,
                        reasons=((failure_reason, 1),),
                        checkpoint=pointer,
                    )
                reporter = ModelStatusReporter(
                    active_root / "integration-state.json",
                    started_at=run_started,
                    interval_seconds=float(config.group("reporting")["progress_seconds"]),
                    remote=remote_progress,
                    total_progress=total_progress,
                    target=through,
                )
                reporter.publish(failed, force=True)
                if fresh:
                    os.replace(active_root, final_root)
                    active_root = final_root
                    journal.path = active_root / "events.jsonl"
                    fresh = False
                raise
    final_state_id = state_identity(final_root / "integration-state.json")
    if target == "full-campaign":
        identity_body = {
            "schema_version": 1,
            "role": "protected-acceptance-state",
            "integration_state_id": final_state_id,
        }
        write_json(
            final_root / "integration-state-identity.json",
            {**identity_body, "binding_id": stable_digest(identity_body)},
        )
    return RunResult(final_root, target, final_state_id)


def execute_integration_accept(
    config: IntegrationConfig,
    *,
    state_path: Path,
    expected_state_id: str,
    output: Path,
) -> RunResult:
    """Create and validate one new accepted ledger from a completed campaign."""

    from armport.mproj_integration_artifacts import (
        load_checkpoint,
        publish_stage_boundary,
    )
    from armport.mproj_integration_contracts import ArtifactCatalog, StageContext
    from armport.mproj_integration_reporting import (
        load_integration_state,
        publish_integration_state,
    )
    from armport.mproj_integration_stages import (
        ProcessLauncher,
        adapter_for,
    )

    resolved_state = state_path.resolve(strict=True)
    run_root = resolved_state.parent
    if resolved_state.name != "integration-state.json":
        raise StaleIntegrationCheckpoint("acceptance state path is not canonical")
    validate_resume_path(config, run_root)
    if state_identity(resolved_state) != expected_state_id:
        raise StaleIntegrationCheckpoint("expected integration state identity differs")
    state = load_integration_state(resolved_state)
    if state.status != "passed" or state.stage != "full-campaign" or state.checkpoint is None:
        raise StaleIntegrationCheckpoint("full campaign has not passed")
    campaign_catalog, campaign_receipt = load_checkpoint(run_root, state.checkpoint)
    if campaign_receipt.gate.status != "passed" or campaign_receipt.stage != "full-campaign":
        raise StaleIntegrationCheckpoint("campaign receipt has not passed")
    input_manifest = read_json(
        run_root / campaign_catalog.artifact("cohort.input_manifest").relative_path
    )
    validate_input_boundary(config, input_manifest)
    final_root = validate_output_path(config, output)
    if final_root == run_root or final_root in run_root.parents or run_root in final_root.parents:
        raise UnsafeIntegrationPath("acceptance output overlaps campaign run")

    staging = staging_namespace(final_root)
    candidate = staging / "ledger"
    launcher = ProcessLauncher(config)
    with family_lock(config), destination_lock(config, final_root):
        if final_root.exists() or final_root.is_symlink():
            raise UnsafeIntegrationPath("acceptance output namespace already exists")
        if validate_resume_path(config, run_root) != run_root:
            raise StaleIntegrationCheckpoint("campaign run changed before lock")
        if state_identity(resolved_state) != expected_state_id:
            raise StaleIntegrationCheckpoint(
                "campaign state changed before acceptance lock"
            )
        locked_state = load_integration_state(resolved_state)
        if locked_state != state:
            raise StaleIntegrationCheckpoint(
                "campaign state changed before acceptance lock"
            )
        locked_catalog, locked_receipt = load_checkpoint(
            run_root, locked_state.checkpoint
        )
        if (
            locked_catalog.to_record() != campaign_catalog.to_record()
            or locked_receipt.to_record() != campaign_receipt.to_record()
        ):
            raise StaleIntegrationCheckpoint(
                "campaign boundary changed before acceptance lock"
            )
        accept_adapter = adapter_for(config, "accept", launcher=launcher)
        accept_preflight = accept_adapter.validate_inputs(campaign_catalog)
        if accept_preflight.status != "passed":
            raise IntegrationGateBlocked("accept")
        accept_context = StageContext(
            run_root=candidate,
            attempt_root=staging / "operations" / "accept",
            input_catalog=campaign_catalog,
            input_root=run_root,
            invocation={
                "campaign_state_id": expected_state_id,
                "campaign_receipt_id": state.checkpoint.receipt_id,
            },
        )
        accept_candidate = accept_adapter.execute(accept_context, None)
        accept_output = ArtifactCatalog(
            stage="accept", artifacts=accept_candidate.artifacts
        )
        accept_gate = accept_adapter.validate_result(
            accept_candidate, accept_output
        )
        if accept_gate.status != "passed" or accept_gate.decision != "CONTINUE":
            raise IntegrationGateBlocked("accept")
        accepted_catalog, _receipt, accept_pointer = publish_stage_boundary(
            run_root=candidate,
            stage="accept",
            adapter_id=accept_adapter.adapter_id,
            previous_catalog=None,
            produced=accept_candidate.artifacts,
            gate=accept_gate,
        )
        coverage_adapter = adapter_for(config, "coverage", launcher=launcher)
        coverage_preflight = coverage_adapter.validate_inputs(accepted_catalog)
        if coverage_preflight.status != "passed":
            raise IntegrationGateBlocked("coverage")
        coverage_context = StageContext(
            run_root=candidate,
            attempt_root=staging / "operations" / "coverage",
            input_catalog=accepted_catalog,
        )
        coverage_candidate = coverage_adapter.execute(coverage_context, None)
        coverage_output = ArtifactCatalog(
            stage="coverage", artifacts=coverage_candidate.artifacts
        )
        coverage_gate = coverage_adapter.validate_result(
            coverage_candidate, coverage_output,
        )
        if coverage_gate.status != "passed" or coverage_gate.decision != "CONTINUE":
            raise IntegrationGateBlocked("coverage")
        _coverage_catalog, _receipt, coverage_pointer = publish_stage_boundary(
            run_root=candidate,
            stage="coverage",
            adapter_id=coverage_adapter.adapter_id,
            previous_catalog=accepted_catalog,
            produced=coverage_candidate.artifacts,
            gate=coverage_gate,
        )
        final_state = _integration_state(
            config,
            stage="coverage",
            status="passed",
            completed=1,
            total=1,
            retries=0,
            sequence=2,
            checkpoint=coverage_pointer,
        )
        publish_integration_state(candidate / "integration-state.json", final_state)
        operations = staging / "operations"
        if operations.exists():
            os.replace(operations, candidate / "operations")
        os.replace(candidate, final_root)
        os.rmdir(staging)
    return RunResult(final_root, "coverage", state_identity(final_root / "integration-state.json"))

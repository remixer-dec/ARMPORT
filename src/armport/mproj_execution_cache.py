"""Content-addressed, dependency-scoped verification-unit execution cache."""

from __future__ import annotations

import copy
import gzip
import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from .io import stable_digest
from .mproj_unicorn_resources import _measured
from .mproj_bridge import MprojCacheError
from .mproj_flag_ownership import (
    MPROJ_FP_FLAG_OWNERSHIP_VERSION,
    MPROJ_PATHWISE_FP_FLAG_OWNERSHIP_VERSION,
    source_fp_compare_transfer_plan,
)
from .mproj_fp_semantics import (
    mproj_fp_semantics_version,
    mproj_fp_unit_source_opcodes,
)
from .mproj_semantic_repair import (
    MPROJ_SEMANTIC_REPAIR_VERSION,
    mproj_unit_may_use_integer_flag_step_repair,
    plan_mproj_nzcv_repair,
)
from .mproj_verification_ir import MprojVerificationUnit


MPROJ_EXECUTION_CACHE_SCHEMA_VERSION = 1
MPROJ_EXECUTION_CACHE_VERSION = "unit-obligation-content-addressed-gzip-v3-directed-faults"
MPROJ_MEMORY_PREDICATE_GUARD_VERSION = (
    "native-inverse-guard-v5-owned-complete-memory-regions"
)


@dataclass(frozen=True, slots=True)
class MprojExecutionCacheKey:
    unit_id: str
    backend_component_id: str
    repair_family: str
    repair_component_id: str
    differential_contract_id: str
    obligation_id: str
    recipe_id: str
    deterministic_seed: int
    runner_limits: dict[str, int]
    cache_key: str

    @classmethod
    def create(
        cls,
        *,
        unit: MprojVerificationUnit,
        backend_manifest: Mapping[str, Any],
        differential_contract_id: str,
        obligation_id: str,
        recipe_id: str,
        deterministic_seed: int,
        runner_limits: Mapping[str, int],
    ) -> "MprojExecutionCacheKey":
        unit.validate_identity()
        core = {
            key: copy.deepcopy(value)
            for key, value in backend_manifest.items()
            if key != "backend_id"
        }
        backend_component_id = stable_digest(core)
        plan = plan_mproj_nzcv_repair(unit)
        integer_steps = mproj_unit_may_use_integer_flag_step_repair(unit)
        fp_transfer = source_fp_compare_transfer_plan(unit.normalized_effects)
        fp_opcodes = mproj_fp_unit_source_opcodes(unit.normalized_effects)
        memory_predicate_guard = any(
            str(access.get("source_condition", "al")) != "al"
            for access in unit.memory_accesses
        )
        repair_family = plan.family if plan is not None else "none"
        if integer_steps:
            repair_family = (
                f"{repair_family}+integer_flag_steps"
                if repair_family != "none"
                else "integer_flag_steps"
            )
        if fp_transfer is not None:
            fp_family = f"fp_flag_transfer_{fp_transfer.selection}"
            repair_family = (
                f"{repair_family}+{fp_family}"
                if repair_family != "none"
                else fp_family
            )
        if fp_opcodes:
            repair_family = (
                f"{repair_family}+fp_semantics"
                if repair_family != "none"
                else "fp_semantics"
            )
        if memory_predicate_guard:
            repair_family = (
                f"{repair_family}+memory_predicate_guard"
                if repair_family != "none"
                else "memory_predicate_guard"
            )
        repair_body = {
            "repair_version": (
                MPROJ_SEMANTIC_REPAIR_VERSION
                if plan is not None or integer_steps
                else None
            ),
            "repair_family": repair_family,
            "repair_plan_id": plan.plan_id if plan is not None else None,
        }
        if integer_steps:
            repair_body["integer_flag_steps"] = True
        if fp_transfer is not None:
            repair_body["fp_flag_transfer"] = {
                "ownership_version": (
                    MPROJ_PATHWISE_FP_FLAG_OWNERSHIP_VERSION
                    if fp_transfer.selection == "last_executed"
                    else MPROJ_FP_FLAG_OWNERSHIP_VERSION
                ),
                "selection": fp_transfer.selection,
                "source_compare_count": fp_transfer.source_compare_count,
                "source_compare_ordinal": fp_transfer.source_compare_ordinal,
            }
        if fp_opcodes:
            repair_body["fp_semantics"] = {
                "version": mproj_fp_semantics_version(unit.normalized_effects),
                "families": sorted({opcode.family for opcode in fp_opcodes}),
            }
        if memory_predicate_guard:
            repair_body["memory_predicate_guard"] = (
                MPROJ_MEMORY_PREDICATE_GUARD_VERSION
            )
        repair_component_id = stable_digest(repair_body)
        limits = dict(sorted((str(key), int(value)) for key, value in runner_limits.items()))
        if deterministic_seed < 0 or any(value <= 0 for value in limits.values()):
            raise MprojCacheError("MPROJ_EXECUTION_CACHE_KEY: invalid runner inputs")
        body = {
            "schema_version": MPROJ_EXECUTION_CACHE_SCHEMA_VERSION,
            "cache_version": MPROJ_EXECUTION_CACHE_VERSION,
            "unit_id": unit.unit_id,
            "backend_component_id": backend_component_id,
            "repair_family": repair_family,
            "repair_component_id": repair_component_id,
            "differential_contract_id": differential_contract_id,
            "obligation_id": obligation_id,
            "recipe_id": recipe_id,
            "deterministic_seed": deterministic_seed,
            "runner_limits": limits,
        }
        return cls(
            unit_id=unit.unit_id,
            backend_component_id=backend_component_id,
            repair_family=repair_family,
            repair_component_id=repair_component_id,
            differential_contract_id=differential_contract_id,
            obligation_id=obligation_id,
            recipe_id=recipe_id,
            deterministic_seed=deterministic_seed,
            runner_limits=limits,
            cache_key=stable_digest(body),
        )

    def as_record(self) -> dict[str, Any]:
        return {**self._body(), "cache_key": self.cache_key}

    def _body(self) -> dict[str, Any]:
        return {
            "schema_version": MPROJ_EXECUTION_CACHE_SCHEMA_VERSION,
            "cache_version": MPROJ_EXECUTION_CACHE_VERSION,
            "unit_id": self.unit_id,
            "backend_component_id": self.backend_component_id,
            "repair_family": self.repair_family,
            "repair_component_id": self.repair_component_id,
            "differential_contract_id": self.differential_contract_id,
            "obligation_id": self.obligation_id,
            "recipe_id": self.recipe_id,
            "deterministic_seed": self.deterministic_seed,
            "runner_limits": self.runner_limits,
        }


class MprojExecutionCache:
    """A sharding-safe directory of immutable execution result records."""

    def __init__(self, root: Path) -> None:
        self.root = root.resolve()
        self.hits = 0
        self.misses = 0
        self.writes = 0

    @_measured("execution_cache_read")
    def load(self, key: MprojExecutionCacheKey) -> dict[str, Any] | None:
        path = self._path(key.cache_key)
        try:
            record = json.loads(gzip.decompress(path.read_bytes()).decode("utf-8"))
        except FileNotFoundError:
            self.misses += 1
            return None
        except (OSError, UnicodeDecodeError, json.JSONDecodeError) as error:
            raise MprojCacheError(
                "MPROJ_EXECUTION_CACHE_READ: corrupt cache entry"
            ) from error
        body = {name: value for name, value in record.items() if name != "entry_id"}
        if (
            record.get("entry_id") != stable_digest(body)
            or record.get("key") != key.as_record()
            or not isinstance(record.get("execution"), dict)
            or not isinstance(record.get("witness"), dict)
        ):
            raise MprojCacheError("MPROJ_EXECUTION_CACHE_READ: stale cache entry")
        self.hits += 1
        return copy.deepcopy(record)

    @_measured("execution_cache_write")
    def store(
        self,
        key: MprojExecutionCacheKey,
        *,
        execution: Mapping[str, Any],
        witness: Mapping[str, Any],
        mutation_proof: Mapping[str, Any] | None,
    ) -> dict[str, Any]:
        body = {
            "schema_version": MPROJ_EXECUTION_CACHE_SCHEMA_VERSION,
            "cache_version": MPROJ_EXECUTION_CACHE_VERSION,
            "key": key.as_record(),
            "execution": copy.deepcopy(dict(execution)),
            "witness": copy.deepcopy(dict(witness)),
            "mutation_proof": (
                copy.deepcopy(dict(mutation_proof))
                if mutation_proof is not None
                else None
            ),
        }
        record = {**body, "entry_id": stable_digest(body)}
        path = self._path(key.cache_key)
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
        data = gzip.compress(
            (json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode(
                "utf-8"
            ),
            compresslevel=6,
            mtime=0,
        )
        try:
            with temporary.open("xb") as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, path)
        except FileExistsError:
            # Another shard using the same cache can win the race.  Its entry
            # is accepted only after the same identity validation as a hit.
            if temporary.exists():
                temporary.unlink()
        finally:
            if temporary.exists():
                temporary.unlink()
        self.writes += 1
        return record

    def summary(self) -> dict[str, int]:
        return {"hits": self.hits, "misses": self.misses, "writes": self.writes}

    def _path(self, cache_key: str) -> Path:
        if len(cache_key) != 64:
            raise MprojCacheError("MPROJ_EXECUTION_CACHE_KEY: invalid digest")
        return self.root / cache_key[:2] / f"{cache_key}.json.gz"

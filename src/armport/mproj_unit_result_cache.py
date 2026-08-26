"""Compact immutable results keyed by a complete Mproj unit execution plan."""

from __future__ import annotations

import copy
import gzip
import json
import os
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Mapping

from .io import stable_digest


MPROJ_UNIT_RESULT_CACHE_SCHEMA_VERSION = 2
MPROJ_UNIT_RESULT_CACHE_VERSION = "complete-unit-plan-result-v2-mutation-basis"
DEFAULT_MPROJ_UNIT_RESULT_CACHE = Path(
    __file__
).resolve().parents[2] / Path(
    "armport-workspace/cache/mproj-unit-results"
)


@dataclass(frozen=True, slots=True)
class MprojUnitResultCacheKey:
    unit_id: str
    plan_id: str

    @classmethod
    def create(cls, plan: Mapping[str, Any]) -> "MprojUnitResultCacheKey":
        body = {key: copy.deepcopy(value) for key, value in plan.items() if key != "plan_id"}
        plan_id = str(plan.get("plan_id", ""))
        unit_id = str(plan.get("unit_id", ""))
        if len(unit_id) != 64 or plan_id != stable_digest(body):
            raise ValueError("MPROJ_UNIT_RESULT_CACHE_KEY: invalid unit plan")
        return cls(unit_id=unit_id, plan_id=plan_id)

    def as_record(self) -> dict[str, str]:
        return {"unit_id": self.unit_id, "plan_id": self.plan_id}


class MprojUnitResultCache:
    """A new cache namespace which leaves legacy execution caches untouched."""

    def __init__(
        self,
        root: Path,
        *,
        compatible_plans: Iterable[Mapping[str, Any]] = (),
    ) -> None:
        self.root = root.resolve() / MPROJ_UNIT_RESULT_CACHE_VERSION
        self.hits = 0
        self.compatibility_hits = 0
        self.misses = 0
        self.rejected = 0
        self.writes = 0
        self._compatible_plans = _compatible_plan_records(compatible_plans)

    def load(self, key: MprojUnitResultCacheKey) -> dict[str, Any] | None:
        path = self._path(key)
        try:
            record = json.loads(gzip.decompress(path.read_bytes()).decode("utf-8"))
        except FileNotFoundError:
            self.misses += 1
            return None
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            self.rejected += 1
            return None
        body = {name: value for name, value in record.items() if name != "entry_id"}
        if not self._valid_record(record, body=body, key=key):
            self.rejected += 1
            return None
        self.hits += 1
        return copy.deepcopy(record)

    def load_compatible(
        self,
        key: MprojUnitResultCacheKey,
        *,
        source_guest_pcs: Iterable[int],
    ) -> dict[str, Any] | None:
        """Read one explicitly declared legacy plan without republishing it."""

        compatible = self._compatible_plans.get(key.unit_id)
        if compatible is None:
            return None
        current_pcs = tuple(sorted(set(int(value) for value in source_guest_pcs)))
        if compatible["source_guest_pcs"] != current_pcs:
            self.rejected += 1
            return None
        legacy_key = MprojUnitResultCacheKey(
            unit_id=key.unit_id,
            plan_id=compatible["plan_id"],
        )
        path = self._path(legacy_key)
        try:
            record = json.loads(gzip.decompress(path.read_bytes()).decode("utf-8"))
        except FileNotFoundError:
            return None
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            self.rejected += 1
            return None
        body = {name: value for name, value in record.items() if name != "entry_id"}
        if not self._valid_record(record, body=body, key=legacy_key):
            self.rejected += 1
            return None
        if self.misses <= 0:
            raise RuntimeError(
                "MPROJ_UNIT_RESULT_CACHE: compatibility lookup requires an exact miss"
            )
        self.misses -= 1
        self.hits += 1
        self.compatibility_hits += 1
        return copy.deepcopy(record)

    def store(
        self,
        key: MprojUnitResultCacheKey,
        *,
        execution_ids: Iterable[str],
        witnesses: Iterable[Mapping[str, Any]],
        mutation_proof: Mapping[str, Any] | None,
        mutation_basis: Iterable[Mapping[str, Any]],
        comparator_mutations: Iterable[Mapping[str, Any]],
        errors: Iterable[Mapping[str, Any]],
    ) -> dict[str, Any]:
        body = {
            "schema_version": MPROJ_UNIT_RESULT_CACHE_SCHEMA_VERSION,
            "cache_version": MPROJ_UNIT_RESULT_CACHE_VERSION,
            "key": key.as_record(),
            "execution_ids": sorted(str(value) for value in execution_ids),
            "witnesses": sorted(
                (copy.deepcopy(dict(value)) for value in witnesses),
                key=lambda value: str(value.get("witness_id", "")),
            ),
            "mutation_proof": (
                copy.deepcopy(dict(mutation_proof))
                if mutation_proof is not None
                else None
            ),
            "mutation_basis": copy.deepcopy(
                [dict(value) for value in mutation_basis]
            ),
            "comparator_mutations": sorted(
                (copy.deepcopy(dict(value)) for value in comparator_mutations),
                key=lambda value: str(value.get("source_witness_id", "")),
            ),
            "errors": sorted(
                (copy.deepcopy(dict(value)) for value in errors),
                key=lambda value: str(value.get("error_id", "")),
            ),
        }
        record = {**body, "entry_id": stable_digest(body)}
        if not self._valid_record(record, body=body, key=key):
            raise ValueError("MPROJ_UNIT_RESULT_CACHE_WRITE: invalid result")
        path = self._path(key)
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
        data = gzip.compress(
            (json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode(),
            compresslevel=6,
            mtime=0,
        )
        published = False
        try:
            with temporary.open("xb") as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            try:
                os.link(temporary, path)
                published = True
            except FileExistsError:
                pass
        finally:
            if temporary.exists():
                temporary.unlink()
        self.writes += int(published)
        return record

    def summary(self) -> dict[str, int]:
        return {
            "hits": self.hits,
            "compatibility_hits": self.compatibility_hits,
            "misses": self.misses,
            "rejected_entries": self.rejected,
            "writes": self.writes,
        }

    def reject_loaded(self) -> None:
        """Convert a structurally valid hit into a semantic rejection."""

        if self.hits <= 0:
            raise RuntimeError("MPROJ_UNIT_RESULT_CACHE: no loaded hit to reject")
        self.hits -= 1
        self.rejected += 1

    def _path(self, key: MprojUnitResultCacheKey) -> Path:
        return self.root / key.plan_id[:2] / f"{key.plan_id}.json.gz"

    @staticmethod
    def _valid_record(
        record: Mapping[str, Any],
        *,
        body: Mapping[str, Any],
        key: MprojUnitResultCacheKey,
    ) -> bool:
        execution_ids = record.get("execution_ids")
        witnesses = record.get("witnesses")
        errors = record.get("errors")
        proof = record.get("mutation_proof")
        mutation_basis = record.get("mutation_basis")
        comparator_mutations = record.get("comparator_mutations")
        return (
            record.get("schema_version") == MPROJ_UNIT_RESULT_CACHE_SCHEMA_VERSION
            and record.get("cache_version") == MPROJ_UNIT_RESULT_CACHE_VERSION
            and record.get("key") == key.as_record()
            and record.get("entry_id") == stable_digest(body)
            and isinstance(execution_ids, list)
            and execution_ids == sorted(execution_ids)
            and all(isinstance(value, str) and len(value) == 64 for value in execution_ids)
            and len(set(execution_ids)) == len(execution_ids)
            and isinstance(witnesses, list)
            and all(isinstance(value, dict) for value in witnesses)
            and isinstance(errors, list)
            and all(isinstance(value, dict) for value in errors)
            and (proof is None or isinstance(proof, dict))
            and isinstance(mutation_basis, list)
            and all(isinstance(value, dict) for value in mutation_basis)
            and isinstance(comparator_mutations, list)
            and all(isinstance(value, dict) for value in comparator_mutations)
        )


def _compatible_plan_records(
    records: Iterable[Mapping[str, Any]],
) -> dict[str, dict[str, Any]]:
    """Validate compact frozen-plan declarations used for legacy lookup."""

    result: dict[str, dict[str, Any]] = {}
    for raw in records:
        unit_id = str(raw.get("unit_id", ""))
        plan_id = str(raw.get("plan_id", ""))
        raw_pcs = raw.get("source_guest_pcs")
        try:
            source_guest_pcs = tuple(
                sorted(
                    {
                        int(str(value), 0) if isinstance(value, str) else int(value)
                        for value in raw_pcs
                    }
                )
            )
        except (TypeError, ValueError) as error:
            raise ValueError(
                "MPROJ_UNIT_RESULT_CACHE_COMPATIBILITY: invalid source PCs"
            ) from error
        if (
            len(unit_id) != 64
            or len(plan_id) != 64
            or any(value < 0 or value > 0xFFFF_FFFF for value in source_guest_pcs)
            or unit_id in result
        ):
            raise ValueError(
                "MPROJ_UNIT_RESULT_CACHE_COMPATIBILITY: invalid frozen plan"
            )
        try:
            int(unit_id, 16)
            int(plan_id, 16)
        except ValueError as error:
            raise ValueError(
                "MPROJ_UNIT_RESULT_CACHE_COMPATIBILITY: invalid identity"
            ) from error
        result[unit_id] = {
            "plan_id": plan_id,
            "source_guest_pcs": source_guest_pcs,
        }
    return result


def compare_mproj_unit_result_plans(
    *,
    current: Iterable[Mapping[str, Any]],
    baseline: Iterable[Mapping[str, Any]],
) -> dict[str, int]:
    """Report prospective hits, misses, and exact-PC unions without execution."""

    current_by_unit = _plan_records_by_unit(current)
    baseline_by_unit = _plan_records_by_unit(baseline)
    current_ids = set(current_by_unit)
    baseline_ids = set(baseline_by_unit)
    unchanged = {
        unit_id
        for unit_id in current_ids & baseline_ids
        if current_by_unit[unit_id]["plan_id"]
        == baseline_by_unit[unit_id]["plan_id"]
    }
    changed = (current_ids & baseline_ids) - unchanged
    added = current_ids - baseline_ids
    removed = baseline_ids - current_ids
    return {
        "current_units": len(current_ids),
        "baseline_units": len(baseline_ids),
        "unchanged_units": len(unchanged),
        "changed_units": len(changed),
        "added_units": len(added),
        "removed_units": len(removed),
        "prospective_hit_exact_pcs": len(
            _plan_pc_union(current_by_unit, unchanged)
        ),
        "prospective_miss_exact_pcs": len(
            _plan_pc_union(current_by_unit, changed | added)
        ),
        "removed_exact_pcs": len(_plan_pc_union(baseline_by_unit, removed)),
    }


def _plan_records_by_unit(
    records: Iterable[Mapping[str, Any]],
) -> dict[str, dict[str, Any]]:
    result: dict[str, dict[str, Any]] = {}
    for raw in records:
        record = copy.deepcopy(dict(raw))
        unit_id = str(record.get("unit_id", ""))
        plan_id = str(record.get("plan_id", ""))
        pcs = record.get("source_guest_pcs")
        if (
            len(unit_id) != 64
            or len(plan_id) != 64
            or not isinstance(pcs, list)
            or unit_id in result
        ):
            raise ValueError("MPROJ_UNIT_RESULT_PLAN_COMPARE: invalid plan record")
        record["source_guest_pcs"] = tuple(int(str(value), 0) for value in pcs)
        result[unit_id] = record
    return result


def _plan_pc_union(
    records: Mapping[str, Mapping[str, Any]], unit_ids: Iterable[str]
) -> set[int]:
    return {
        pc
        for unit_id in unit_ids
        for pc in records[unit_id]["source_guest_pcs"]
    }

"""Deterministic function-ID shards and canonical merge checkpoints."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

from .contracts import FUNCTION_SHARD_SCHEMA_VERSION
from .io import IndexedJsonl, read_json, stable_digest, write_json

FUNCTION_SHARD_COUNT = 16
FUNCTION_SHARD_POLICY = "sha256_function_id_mod_16_v1"


@dataclass(frozen=True, slots=True)
class ShardPublication:
    manifest: dict[str, Any]
    reused_shards: int
    rebuilt_shards: int


def function_shard(function_id: str, *, shard_count: int = FUNCTION_SHARD_COUNT) -> int:
    """Map one stable function identity to a worker-independent shard."""

    if shard_count <= 0:
        raise ValueError("function shard count must be positive")
    digest = hashlib.sha256(str(function_id).encode("utf-8")).digest()
    return int.from_bytes(digest[:8], "big") % shard_count


def publish_indexed_function_shards(
    *,
    store: IndexedJsonl,
    stage: str,
    root: Path,
    input_identity: str,
    shard_count: int = FUNCTION_SHARD_COUNT,
) -> ShardPublication:
    """Checkpoint index-backed packets without duplicating their large bodies."""

    source_records = store.index_document.get("records", [])
    records = [
        {
            "function_id": str(record["key"]),
            "record_sha256": str(record["sha256"]),
        }
        for record in source_records
    ]
    if [item["function_id"] for item in records] != sorted(
        item["function_id"] for item in records
    ):
        raise ValueError(f"{stage} packet stream is not in canonical function-ID order")
    return _publish_shards(
        records=records,
        stage=stage,
        root=root,
        input_identity=input_identity,
        source_identity={
            "kind": "indexed_jsonl",
            "index_id": store.index_id,
            "record_count": len(records),
        },
        shard_count=shard_count,
    )


def publish_translation_function_shards(
    *,
    manifests: Iterable[dict[str, Any]],
    root: Path,
    input_identity: str,
    shard_count: int = FUNCTION_SHARD_COUNT,
) -> ShardPublication:
    """Checkpoint final translation decisions without output-directory paths."""

    records = []
    for manifest in manifests:
        semantic = {
            "function_id": str(manifest["function_id"]),
            "source_digest": manifest.get("source_digest"),
            "status": manifest.get("status"),
            "plan_id": manifest.get("plan_id"),
            "engine": manifest.get("engine"),
            "engine_result_id": manifest.get("engine_result_id"),
            "diagnostics": manifest.get("diagnostics", []),
        }
        records.append(
            {
                "function_id": semantic["function_id"],
                "record_sha256": stable_digest(semantic),
            }
        )
    records.sort(key=lambda item: item["function_id"])
    if len({item["function_id"] for item in records}) != len(records):
        raise ValueError("translation manifests contain duplicate function IDs")
    return _publish_shards(
        records=records,
        stage="translation",
        root=root,
        input_identity=input_identity,
        source_identity={
            "kind": "verified_translation_manifests",
            "record_count": len(records),
        },
        shard_count=shard_count,
    )


def publish_function_shard_summary(
    path: Path,
    *,
    stages: Iterable[dict[str, Any]],
) -> dict[str, Any]:
    ordered = sorted(stages, key=lambda item: str(item["stage"]))
    body = {
        "schema_version": FUNCTION_SHARD_SCHEMA_VERSION,
        "policy": FUNCTION_SHARD_POLICY,
        "shard_count": FUNCTION_SHARD_COUNT,
        "worker_count_is_not_identity_input": True,
        "stages": [
            {
                "stage": item["stage"],
                "manifest_id": item["manifest_id"],
                "canonical_record_digest": item["canonical_record_digest"],
                "record_count": item["record_count"],
            }
            for item in ordered
        ],
    }
    document = {**body, "summary_id": stable_digest(body)}
    write_json(path, document)
    return document


def _publish_shards(
    *,
    records: list[dict[str, str]],
    stage: str,
    root: Path,
    input_identity: str,
    source_identity: dict[str, Any],
    shard_count: int,
) -> ShardPublication:
    if not stage or "/" in stage or ".." in stage:
        raise ValueError("invalid function shard stage")
    if shard_count != FUNCTION_SHARD_COUNT:
        raise ValueError(
            f"function shard contract requires exactly {FUNCTION_SHARD_COUNT} shards"
        )
    stage_root = root / stage
    stage_root.mkdir(parents=True, exist_ok=True)
    buckets: list[list[dict[str, str]]] = [[] for _ in range(shard_count)]
    for record in records:
        buckets[function_shard(record["function_id"], shard_count=shard_count)].append(
            record
        )
    reused = 0
    rebuilt = 0
    checkpoints: list[dict[str, Any]] = []
    for ordinal, bucket in enumerate(buckets):
        bucket.sort(key=lambda item: item["function_id"])
        body = {
            "schema_version": FUNCTION_SHARD_SCHEMA_VERSION,
            "policy": FUNCTION_SHARD_POLICY,
            "stage": stage,
            "shard": ordinal,
            "shard_count": shard_count,
            "input_identity": input_identity,
            "source_identity": source_identity,
            "records": bucket,
            "record_count": len(bucket),
            "record_digest": stable_digest(bucket),
            "complete": True,
        }
        checkpoint = {**body, "checkpoint_id": stable_digest(body)}
        checkpoint_path = stage_root / f"shard-{ordinal:02d}.checkpoint.json"
        current: dict[str, Any] | None = None
        if checkpoint_path.is_file():
            try:
                current = read_json(checkpoint_path)
            except (OSError, ValueError):
                current = None
        if current == checkpoint:
            reused += 1
        else:
            write_json(checkpoint_path, checkpoint)
            rebuilt += 1
        checkpoints.append(
            {
                "shard": ordinal,
                "checkpoint": checkpoint_path.name,
                "checkpoint_id": checkpoint["checkpoint_id"],
                "record_count": len(bucket),
                "record_digest": checkpoint["record_digest"],
            }
        )

    canonical_records = sorted(records, key=lambda item: item["function_id"])
    body = {
        "schema_version": FUNCTION_SHARD_SCHEMA_VERSION,
        "policy": FUNCTION_SHARD_POLICY,
        "stage": stage,
        "shard_count": shard_count,
        "input_identity": input_identity,
        "source_identity": source_identity,
        "record_count": len(canonical_records),
        "canonical_record_digest": stable_digest(canonical_records),
        "canonical_merge": {
            "ordering": "function_id_ascending",
            "all_shards_complete": True,
            "duplicate_function_ids": 0,
        },
        "checkpoints": checkpoints,
    }
    manifest = {**body, "manifest_id": stable_digest(body)}
    write_json(stage_root / "manifest.json", manifest)
    return ShardPublication(manifest, reused, rebuilt)

#!/usr/bin/env python3
"""Materialize unit/anchor slices so runners never rescan the full corpus."""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
import shutil
import tempfile
from pathlib import Path
from typing import Any, BinaryIO

from armport.io import read_jsonl, sha256_file, stable_digest, write_json
from armport.mproj_bridge import MprojCacheError


def _encoded(record: dict[str, Any]) -> bytes:
    return (
        json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n"
    ).encode("utf-8")


def _open_shards(root: Path, count: int, name: str):
    raw: list[BinaryIO] = []
    compressed = []
    for index in range(count):
        path = root / f"shard-{index:02d}" / name
        path.parent.mkdir(parents=True, exist_ok=True)
        handle = path.open("wb")
        raw.append(handle)
        compressed.append(
            gzip.GzipFile(
                filename="", mode="wb", compresslevel=6, fileobj=handle, mtime=0
            )
        )
    return raw, compressed


def _close_shards(raw, compressed) -> None:
    for stream in compressed:
        stream.close()
    for stream in raw:
        stream.flush()
        os.fsync(stream.fileno())
        stream.close()


class _CanonicalStringListDigest:
    """Incrementally reproduce stable_digest(list[str]) in constant memory."""

    def __init__(self) -> None:
        self._digest = hashlib.sha256()
        self._digest.update(b"[")
        self._count = 0

    def add(self, value: str) -> None:
        if self._count:
            self._digest.update(b",")
        self._digest.update(
            json.dumps(value, separators=(",", ":"), ensure_ascii=True).encode(
                "utf-8"
            )
        )
        self._count += 1

    def finish(self) -> str:
        self._digest.update(b"]")
        return self._digest.hexdigest()


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("units", type=Path)
    parser.add_argument("anchors", type=Path)
    parser.add_argument("--shard-count", type=int, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.shard_count <= 0:
        parser.error("--shard-count must be positive")
    if args.output.exists():
        raise MprojCacheError("MPROJ_UNIT_SHARD_MATERIALIZE: output already exists")

    args.output.parent.mkdir(parents=True, exist_ok=True)
    temporary = Path(
        tempfile.mkdtemp(prefix=f".{args.output.name}.", dir=args.output.parent)
    )
    counts = [0] * args.shard_count
    unit_id_digests = [
        _CanonicalStringListDigest() for _ in range(args.shard_count)
    ]
    anchor_shards: dict[str, set[int]] = {}
    try:
        raw, streams = _open_shards(temporary, args.shard_count, "units.jsonl.gz")
        try:
            for ordinal, record in enumerate(read_jsonl(args.units)):
                unit_id = str(record.get("unit_id", ""))
                if len(unit_id) != 64:
                    raise MprojCacheError(
                        "MPROJ_UNIT_SHARD_MATERIALIZE: invalid unit ID"
                    )
                shard = ordinal % args.shard_count
                streams[shard].write(_encoded(record))
                counts[shard] += 1
                unit_id_digests[shard].add(unit_id)
                for cutpoint in record.get("entry_cutpoints", ()):
                    anchor_id = cutpoint.get("entry_anchor_id")
                    if anchor_id is not None:
                        anchor_shards.setdefault(str(anchor_id), set()).add(shard)
        finally:
            _close_shards(raw, streams)

        anchor_counts = [0] * args.shard_count
        raw, streams = _open_shards(temporary, args.shard_count, "anchors.jsonl.gz")
        try:
            for record in read_jsonl(args.anchors):
                targets = anchor_shards.get(str(record.get("anchor_id", "")), ())
                data = _encoded(record)
                for shard in sorted(targets):
                    streams[shard].write(data)
                    anchor_counts[shard] += 1
        finally:
            _close_shards(raw, streams)

        shards = []
        for index in range(args.shard_count):
            shard_root = temporary / f"shard-{index:02d}"
            shards.append(
                {
                    "shard_index": index,
                    "units": counts[index],
                    "unit_ids_digest": unit_id_digests[index].finish(),
                    "anchors": anchor_counts[index],
                    "units_sha256": sha256_file(shard_root / "units.jsonl.gz"),
                    "anchors_sha256": sha256_file(shard_root / "anchors.jsonl.gz"),
                }
            )
        body = {
            "schema_version": 1,
            "materializer_version": "balanced-ordinal-prefilter-gzip-v2",
            "source_units_sha256": sha256_file(args.units),
            "source_anchors_sha256": sha256_file(args.anchors),
            "shard_count": args.shard_count,
            "units": sum(counts),
            "anchors_referenced_with_shard_duplication": sum(anchor_counts),
            "membership": "canonical input ordinal modulo shard_count",
            "shards": shards,
        }
        write_json(temporary / "manifest.json", {**body, "manifest_id": stable_digest(body)})
        os.replace(temporary, args.output)
    except BaseException:
        shutil.rmtree(temporary, ignore_errors=True)
        raise
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

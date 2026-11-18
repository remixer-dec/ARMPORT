"""Seekable storage for immutable SR JSONL artifacts.

The canonical gzip remains the evidence input. A producer can publish a
separately bound copy with independently compressed blocks for mapped reads.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import mmap
import os
import struct
import tempfile
import zlib
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from io import BytesIO
from pathlib import Path
from typing import Any

from .io import read_json, read_jsonl, sha256_file

_MAGIC = b"SRJSONL1"
_HEADER = struct.Struct("<8sQ")
_BLOCK = struct.Struct("<QQ")
_BLOCK_BYTES = 1024 * 1024


def _index_path(source: Path) -> Path:
    return source.with_name(source.name + ".sridx")


def publish_compact_index(source: Path) -> dict[str, str]:
    """Bind a mapped copy to the original file and publish it atomically."""
    target = _index_path(source)
    source_identity = sha256_file(source)
    blocks = []
    with tempfile.NamedTemporaryFile(
        dir=target.parent, prefix=".sridx-", delete=False
    ) as index:
        temporary = Path(index.name)
        try:
            index.write(_HEADER.pack(_MAGIC, 0))

            def write_block(raw: bytearray) -> None:
                compressed = zlib.compress(raw, level=1)
                blocks.append((index.tell(), len(compressed)))
                index.write(compressed)

            buffer = bytearray()
            with gzip.open(source, "rb") as stream:
                for line in stream:
                    if buffer and len(buffer) + len(line) > _BLOCK_BYTES:
                        write_block(buffer)
                        buffer.clear()
                    buffer.extend(line)
            if buffer:
                write_block(buffer)
            table = index.tell()
            for extent in blocks:
                index.write(_BLOCK.pack(*extent))
            index.seek(0)
            index.write(_HEADER.pack(_MAGIC, table))
            index.flush()
            os.fsync(index.fileno())
            if sha256_file(source) != source_identity:
                raise ValueError(
                    "SR_COMPACT_INDEX: canonical input changed during indexing"
                )
            binding = {
                "source_sha256": source_identity,
                "index_sha256": sha256_file(temporary),
            }
            index.close()
            # The stage owns the fresh namespace. A previous file is evidence.
            os.link(temporary, target)
            return binding
        finally:
            temporary.unlink(missing_ok=True)


class _MappedRecords:
    def __init__(self, data: mmap.mmap):
        self.data = data
        magic, self.table = _HEADER.unpack_from(data)
        remaining = len(data) - self.table
        if (
            magic != _MAGIC
            or self.table < _HEADER.size
            or remaining < 0
            or remaining % _BLOCK.size
        ):
            raise ValueError("SR_COMPACT_INDEX: invalid block table")
        self.count = remaining // _BLOCK.size
        end = _HEADER.size
        for offset, size in _BLOCK.iter_unpack(data[self.table :]):
            if offset != end or size <= 0:
                raise ValueError("SR_COMPACT_INDEX: invalid block extent")
            end = offset + size
        if end != self.table:
            raise ValueError("SR_COMPACT_INDEX: incomplete block coverage")

    def raw_records(self) -> Iterator[bytes]:
        for index in range(self.count):
            offset, size = _BLOCK.unpack_from(
                self.data, self.table + index * _BLOCK.size
            )
            yield from BytesIO(zlib.decompress(self.data[offset : offset + size]))


def published_index_binding(source: Path) -> Mapping[str, str] | None:
    """Use indexes declared by the producer of the complete artifact."""
    name = source.name
    parent = source.parent
    if name == "functions.jsonl.gz":
        report, member, decision = (
            parent / "funnel-report.json",
            name,
            "SURVEY_COMPLETE",
        )
    elif name == "instances.jsonl.gz" and parent.name == "census":
        report = parent.parent / "funnel-report.json"
        member, decision = f"census/{name}", "SURVEY_COMPLETE"
    elif name == "sr-map.jsonl.gz":
        report, member, decision = parent / "emit-summary.json", name, "PASS"
    else:
        return None
    if not _index_path(source).is_file() or not report.is_file():
        return None
    try:
        document = read_json(report)
        if document.get("decision") == decision:
            return document["jsonl_indexes"][member]
    except (OSError, ValueError, TypeError, KeyError):
        pass
    return None


@contextmanager
def _bound_index(source: Path, binding: Mapping[str, str] | None):
    """Fall back to the canonical file when a derived index is unavailable."""
    mapped = None
    rows = None
    try:
        if isinstance(binding, Mapping) and sha256_file(source) == binding.get(
            "source_sha256"
        ):
            with _index_path(source).open("rb") as index:
                mapped = mmap.mmap(index.fileno(), length=0, access=mmap.ACCESS_READ)
            if hashlib.sha256(mapped).hexdigest() == binding.get("index_sha256"):
                rows = _MappedRecords(mapped)
    except (OSError, ValueError, struct.error):
        pass
    try:
        yield rows
    finally:
        if mapped is not None:
            mapped.close()


def indexed_raw_records(
    source: Path, binding: Mapping[str, str] | None = None
) -> Iterator[bytes]:
    with _bound_index(source, binding) as indexed:
        if indexed is not None:
            yield from indexed.raw_records()
            return
    with source.open("rb") as raw:
        compressed = source.suffix == ".gz" or raw.read(2) == b"\x1f\x8b"
        raw.seek(0)
        with gzip.GzipFile(fileobj=raw, mode="rb") if compressed else raw as stream:
            yield from stream


def indexed_jsonl(
    source: Path, binding: Mapping[str, str] | None = None
) -> Iterator[dict[str, Any]]:
    if binding is None:
        yield from read_jsonl(source)
        return
    for line in indexed_raw_records(source, binding):
        if not line.strip():
            continue
        value = json.loads(line.decode("utf-8"))
        if not isinstance(value, dict):
            raise ValueError(f"{source} contains a non-object JSONL row")
        yield value


def read_published_jsonl(source: Path) -> Iterator[dict[str, Any]]:
    yield from indexed_jsonl(source, published_index_binding(source))

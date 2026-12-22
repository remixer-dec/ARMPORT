"""Small, deterministic filesystem helpers."""

from __future__ import annotations

import gzip
import hashlib
import heapq
import io
import json
import os
import re
import shutil
import tempfile
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO
from .emulator_resources import _measured
from .errors import InputError


JSONL_INDEX_SCHEMA_VERSION = 1


def read_json(path: Path) -> dict[str, Any]:
    with path.open("r", encoding="utf-8") as handle:
        value = json.load(handle)
    if not isinstance(value, dict):
        raise ValueError(f"{path} must contain a JSON object")
    return value


def read_env_file(path: Path) -> dict[str, str]:
    """``NAME=value`` lines of a dotenv file; the first value of a name wins."""

    values: dict[str, str] = {}
    if path.is_file():
        for line in path.read_text().splitlines():
            name, separator, value = line.strip().partition("=")
            if separator and name.isidentifier():
                values.setdefault(name, value.strip().strip("'\""))
    return values


def env_setting(name: str, env_file: Path = Path(".env")) -> str | None:
    """A machine-local setting: the environment first, then ``env_file``."""

    return os.environ.get(name) or read_env_file(env_file).get(name) or None


def required_setting(name: str, env_file: Path = Path(".env")) -> str:
    """``env_setting`` for values a command cannot run without (see .env.example)."""

    value = env_setting(name, env_file)
    if value is None:
        raise InputError(f"SR_SETTING_MISSING: set {name} in .env or the environment")
    return value


def write_json(path: Path, value: Any) -> None:
    _atomic_text(path, json.dumps(value, indent=2, sort_keys=True) + "\n")


def read_jsonl(
    path: Path,
    *,
    progress_callback: Callable[[int, int], None] | None = None,
) -> Iterator[dict[str, Any]]:
    # Content-addressed caches are sometimes deliberately stored at an opaque
    # extensionless path.  Their writer still emits a reproducible gzip member,
    # so relying on the filename alone makes the first build succeed and the
    # next cache load fail as UTF-8.  Honor the conventional suffix, but also
    # recognize the gzip magic bytes for opaque cache names.
    with path.open("rb") as raw:
        total_bytes = os.fstat(raw.fileno()).st_size
        compressed = path.suffix == ".gz" or raw.read(2) == b"\x1f\x8b"
        raw.seek(0)
        if progress_callback is not None:
            progress_callback(0, total_bytes)
        stream = gzip.GzipFile(fileobj=raw, mode="rb") if compressed else raw
        with io.TextIOWrapper(stream, encoding="utf-8") as handle:
            for line_number, line in enumerate(handle, 1):
                if not line.strip():
                    continue
                value = json.loads(line)
                if not isinstance(value, dict):
                    raise ValueError(f"{path}:{line_number} is not a JSON object")
                yield value
                if progress_callback is not None:
                    # Read-ahead can reach EOF before the final record is
                    # processed. Reserve completion for iterator exhaustion.
                    progress_callback(min(raw.tell(), max(0, total_bytes - 1)), total_bytes)
            if progress_callback is not None:
                progress_callback(total_bytes, total_bytes)


def write_jsonl(path: Path, values: Iterable[dict[str, Any]]) -> None:
    """Atomically stream canonical JSONL without materializing the corpus."""

    _write_serialized_jsonl(path, (_jsonl_record(value) for value in values), compressed=False)


def write_gzip_jsonl(path: Path, values: Iterable[dict[str, Any]]) -> None:
    """Atomically stream canonical JSONL into a reproducible gzip member."""

    _write_serialized_jsonl(path, (_jsonl_record(value) for value in values), compressed=True)


def _write_serialized_jsonl(
    path: Path, lines: Iterable[bytes], *, compressed: bool
) -> None:
    """Publish already canonical lines using the existing atomic protocol."""

    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=path.parent
    )
    try:
        with os.fdopen(descriptor, "wb") as handle:
            if compressed:
                with gzip.GzipFile(
                    filename="",
                    mode="wb",
                    compresslevel=9,
                    fileobj=handle,
                    mtime=0,
                ) as stream:
                    for line in lines:
                        stream.write(line)
            else:
                for line in lines:
                    handle.write(line)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
        raise


class CanonicalJsonlSpool:
    """Bounded-memory external sorter for deterministic JSONL artifacts.

    Records are sorted in fixed-size chunks and merged by a stable scalar key.
    The final writer is the same canonical JSONL/gzip writer used by the
    in-memory path, so changing execution order or chunk size cannot change
    artifact bytes.
    """

    def __init__(
        self,
        *,
        directory: Path,
        record_key: str,
        chunk_records: int = 256,
    ) -> None:
        if chunk_records <= 0:
            raise ValueError("chunk_records must be positive")
        directory.mkdir(parents=True, exist_ok=True)
        self.record_key = record_key
        self.chunk_records = chunk_records
        self._root = Path(tempfile.mkdtemp(prefix=".jsonl-spool-", dir=directory))
        self._buffer: list[dict[str, Any]] = []
        self._chunks: list[Path] = []
        self._closed = False

    def add(self, value: dict[str, Any]) -> None:
        if self._closed:
            raise RuntimeError("JSONL spool is closed")
        if value.get(self.record_key) is None:
            raise ValueError(f"record is missing {self.record_key!r}")
        self._buffer.append(value)
        if len(self._buffer) >= self.chunk_records:
            self._flush_chunk()

    def write(
        self,
        path: Path,
        *,
        deduplicate_identical: bool = False,
    ) -> dict[str, Any]:
        """Publish sorted records and return count plus the stable list digest."""

        if self._closed:
            raise RuntimeError("JSONL spool is closed")
        self._flush_chunk()
        digest = hashlib.sha256()
        digest.update(b"[")
        count = 0

        def lines() -> Iterator[bytes]:
            nonlocal count
            previous: str | None = None
            previous_value: dict[str, Any] | None = None
            for value in self._merged_values():
                key = str(value[self.record_key])
                if key == previous:
                    if deduplicate_identical and value == previous_value:
                        continue
                    raise ValueError(f"duplicate external-sort key {key!r}")
                previous = key
                previous_value = value
                if count:
                    digest.update(b",")
                canonical = _canonical_json(value)
                digest.update(canonical)
                count += 1
                yield canonical + b"\n"

        _write_serialized_jsonl(path, lines(), compressed=path.suffix == ".gz")
        digest.update(b"]")
        return {"records": count, "stable_digest": digest.hexdigest()}

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            shutil.rmtree(self._root, ignore_errors=True)

    def __enter__(self) -> "CanonicalJsonlSpool":
        return self

    def __exit__(self, exc_type, exc, traceback) -> None:
        self.close()

    def _flush_chunk(self) -> None:
        if not self._buffer:
            return
        values = sorted(self._buffer, key=lambda item: str(item[self.record_key]))
        path = self._root / f"chunk-{len(self._chunks):08d}.jsonl"
        write_jsonl(path, values)
        self._chunks.append(path)
        self._buffer.clear()

    def _merged_values(self) -> Iterator[dict[str, Any]]:
        iterators = [read_jsonl(path) for path in self._chunks]
        heap: list[tuple[str, int, dict[str, Any]]] = []
        for ordinal, iterator in enumerate(iterators):
            try:
                value = next(iterator)
            except StopIteration:
                continue
            heapq.heappush(
                heap, (str(value[self.record_key]), ordinal, value)
            )
        while heap:
            _, ordinal, value = heapq.heappop(heap)
            yield value
            try:
                following = next(iterators[ordinal])
            except StopIteration:
                continue
            heapq.heappush(
                heap,
                (str(following[self.record_key]), ordinal, following),
            )


def write_indexed_jsonl(
    path: Path,
    values: Iterable[dict[str, Any]],
    *,
    index_path: Path,
    record_key: str = "function_id",
) -> dict[str, Any]:
    """Write canonical JSONL plus a deterministic content-addressed index."""

    writer = IndexedJsonlWriter(
        path, index_path=index_path, record_key=record_key
    )
    with writer:
        for value in values:
            writer.write(value)
    if writer.index_document is None:  # pragma: no cover - context guarantees it
        raise RuntimeError("indexed JSONL writer did not publish an index")
    return writer.index_document


class IndexedJsonlWriter:
    """Atomic streaming writer for a packet corpus and its integrity index."""

    def __init__(
        self,
        path: Path,
        *,
        index_path: Path,
        record_key: str = "function_id",
    ):
        self.path = path
        self.index_path = index_path
        self.record_key = record_key
        self.index_document: dict[str, Any] | None = None
        self._temporary: str | None = None
        self._handle: BinaryIO | None = None
        self._records: list[dict[str, Any]] = []
        self._source_digest = hashlib.sha256()
        self._offset = 0
        self._seen: set[str] = set()

    def __enter__(self) -> "IndexedJsonlWriter":
        if self._handle is not None:
            raise RuntimeError("indexed JSONL writer is already open")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        descriptor, self._temporary = tempfile.mkstemp(
            prefix=f".{self.path.name}.", suffix=".tmp", dir=self.path.parent
        )
        self._handle = os.fdopen(descriptor, "wb")
        return self

    def write(self, value: dict[str, Any]) -> None:
        if self._handle is None:
            raise RuntimeError("indexed JSONL writer is not open")
        key = _jsonl_key(value, self.record_key, self.path)
        if key in self._seen:
            raise ValueError(
                f"{self.path} has duplicate {self.record_key} {key!r}"
            )
        self._seen.add(key)
        encoded = _jsonl_record(value)
        self._handle.write(encoded)
        self._source_digest.update(encoded)
        self._records.append(
            {
                "key": key,
                "ordinal": len(self._records),
                "offset": self._offset,
                "length": len(encoded),
                "sha256": hashlib.sha256(encoded).hexdigest(),
            }
        )
        self._offset += len(encoded)

    def close(self) -> dict[str, Any]:
        if self._handle is None or self._temporary is None:
            raise RuntimeError("indexed JSONL writer is not open")
        handle, temporary = self._handle, self._temporary
        self._handle = None
        self._temporary = None
        try:
            handle.flush()
            os.fsync(handle.fileno())
            handle.close()
            os.replace(temporary, self.path)
        except BaseException:
            handle.close()
            try:
                os.unlink(temporary)
            except FileNotFoundError:
                pass
            raise
        body = {
            "schema_version": JSONL_INDEX_SCHEMA_VERSION,
            "record_key": self.record_key,
            "source": {
                "name": self.path.name,
                "bytes": self._offset,
                "sha256": self._source_digest.hexdigest(),
            },
            "records": self._records,
        }
        self.index_document = {**body, "index_id": stable_digest(body)}
        write_json(self.index_path, self.index_document)
        return self.index_document

    def abort(self) -> None:
        if self._handle is not None:
            self._handle.close()
            self._handle = None
        if self._temporary is not None:
            try:
                os.unlink(self._temporary)
            except FileNotFoundError:
                pass
            self._temporary = None

    def __exit__(self, error_type: Any, error: Any, traceback: Any) -> None:
        if error_type is None:
            self.close()
        else:
            self.abort()


def build_jsonl_index(
    path: Path,
    *,
    index_path: Path,
    record_key: str = "function_id",
) -> dict[str, Any]:
    """Index an existing JSONL artifact without rewriting its bytes."""

    records: list[dict[str, Any]] = []
    source_digest = hashlib.sha256()
    offset = 0
    seen: set[str] = set()
    with path.open("rb") as handle:
        for line_number, encoded in enumerate(handle, 1):
            source_digest.update(encoded)
            if not encoded.strip():
                offset += len(encoded)
                continue
            try:
                value = json.loads(encoded)
            except (UnicodeDecodeError, json.JSONDecodeError) as error:
                raise ValueError(f"{path}:{line_number} is invalid JSON") from error
            if not isinstance(value, dict):
                raise ValueError(f"{path}:{line_number} is not a JSON object")
            key = _jsonl_key(value, record_key, path)
            if key in seen:
                raise ValueError(f"{path} has duplicate {record_key} {key!r}")
            seen.add(key)
            records.append(
                {
                    "key": key,
                    "ordinal": len(records),
                    "offset": offset,
                    "length": len(encoded),
                    "sha256": hashlib.sha256(encoded).hexdigest(),
                }
            )
            offset += len(encoded)
    body = {
        "schema_version": JSONL_INDEX_SCHEMA_VERSION,
        "record_key": record_key,
        "source": {
            "name": path.name,
            "bytes": offset,
            "sha256": source_digest.hexdigest(),
        },
        "records": records,
    }
    index = {**body, "index_id": stable_digest(body)}
    write_json(index_path, index)
    return index


@dataclass(frozen=True, slots=True)
class IndexedJsonl(Sequence[dict[str, Any]]):
    """A repeatable packet sequence whose records are loaded only on demand."""

    path: Path
    index_path: Path
    index_document: dict[str, Any]
    _records: tuple[dict[str, Any], ...]
    _by_key: dict[str, dict[str, Any]]

    @classmethod
    def open(
        cls,
        path: Path,
        *,
        index_path: Path,
        record_key: str = "function_id",
        verify_content: bool = False,
    ) -> "IndexedJsonl":
        index = read_json(index_path)
        if index.get("schema_version") != JSONL_INDEX_SCHEMA_VERSION:
            raise ValueError(f"{index_path} has an unsupported JSONL index schema")
        index_body = {key: value for key, value in index.items() if key != "index_id"}
        if index.get("index_id") != stable_digest(index_body):
            raise ValueError(f"{index_path} failed its index digest")
        if index.get("record_key") != record_key:
            raise ValueError(
                f"{index_path} indexes {index.get('record_key')!r}, not "
                f"{record_key!r}"
            )
        source = index.get("source", {})
        if source.get("name") != path.name or source.get("bytes") != path.stat().st_size:
            raise ValueError(f"{index_path} does not describe {path}")
        if verify_content and source.get("sha256") != sha256_file(path):
            raise ValueError(f"{index_path} content digest does not match {path}")
        raw_records = index.get("records")
        if not isinstance(raw_records, list):
            raise ValueError(f"{index_path} records must be an array")
        records = tuple(raw_records)
        source_bytes = int(source["bytes"])
        for ordinal, record in enumerate(records):
            if not isinstance(record, dict):
                raise ValueError(f"{index_path} contains a non-object record")
            try:
                record_offset = int(record["offset"])
                record_length = int(record["length"])
                record_ordinal = int(record["ordinal"])
            except (KeyError, TypeError, ValueError) as error:
                raise ValueError(f"{index_path} contains an invalid record") from error
            if (
                record_ordinal != ordinal
                or record_offset < 0
                or record_length <= 0
                or record_offset + record_length > source_bytes
                or not isinstance(record.get("sha256"), str)
            ):
                raise ValueError(f"{index_path} contains an invalid record extent")
        by_key = {str(item.get("key")): item for item in records}
        if len(by_key) != len(records):
            raise ValueError(f"{index_path} contains duplicate record keys")
        return cls(path, index_path, index, records, by_key)

    @property
    def record_key(self) -> str:
        return str(self.index_document["record_key"])

    @property
    def index_id(self) -> str:
        return str(self.index_document["index_id"])

    def __len__(self) -> int:
        return len(self._records)

    def __iter__(self) -> Iterator[dict[str, Any]]:
        return read_jsonl(self.path)

    def __getitem__(self, index: int | slice) -> Any:
        if isinstance(index, slice):
            return [self._read_record(item) for item in self._records[index]]
        return self._read_record(self._records[index])

    def get_by_id(self, key: str) -> dict[str, Any] | None:
        record = self._by_key.get(str(key))
        return self._read_record(record) if record is not None else None

    def iter_canonical(self) -> Iterator[dict[str, Any]]:
        for record in sorted(self._records, key=lambda item: str(item["key"])):
            yield self._read_record(record)

    def _read_record(self, record: dict[str, Any]) -> dict[str, Any]:
        with self.path.open("rb") as handle:
            handle.seek(int(record["offset"]))
            encoded = handle.read(int(record["length"]))
        if hashlib.sha256(encoded).hexdigest() != record.get("sha256"):
            raise ValueError(
                f"{self.path} record {record.get('key')!r} failed its digest"
            )
        value = json.loads(encoded)
        if not isinstance(value, dict):
            raise ValueError(f"{self.path} indexed record is not a JSON object")
        if str(value.get(self.record_key)) != str(record.get("key")):
            raise ValueError(f"{self.path} indexed record key does not match")
        return value


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(1024 * 1024):
            digest.update(chunk)
    return digest.hexdigest()


# Many small artifacts on a shared (virtiofs) mount are bound by per-file open
# latency, not by OpenSSL SHA-256 (ARMv8 SHA2, ~2 GB/s/core). Both the reads
# and hashlib release the GIL, so a thread window overlaps that latency.
IO_THREADS = 16
_PREFETCH_LIMIT = 4 * 1024 * 1024


def read_files_ordered(
    paths: Sequence[Path],
    *,
    progress: Callable[[int, int, int], object] | None = None,
    workers: int = IO_THREADS,
) -> Iterator[tuple[Path, bytes | None]]:
    """Yield ``(path, bytes)`` in input order with bounded parallel prefetch.

    Files larger than the prefetch limit yield ``None``: the caller streams
    them, so memory stays bounded by one window of small files.
    ``progress(completed, total, workers)`` is called as each window loads.
    """
    from concurrent.futures import ThreadPoolExecutor

    paths = list(paths)
    total = len(paths)

    def load(path: Path) -> bytes | None:
        with open(path, "rb") as handle:
            if os.fstat(handle.fileno()).st_size > _PREFETCH_LIMIT:
                return None
            return handle.read()

    window = max(1, workers) * 32
    with ThreadPoolExecutor(max(1, workers)) as executor:
        pending = executor.map(load, paths[:window])
        for start in range(0, total, window):
            loaded = list(pending)
            following = paths[start + window:start + 2 * window]
            if following:
                pending = executor.map(load, following)
            if progress is not None:
                # Count loaded files: a consumer may stop at its last item.
                progress(start + len(loaded), total, workers)
            for offset, raw in enumerate(loaded):
                yield paths[start + offset], raw


def sha256_files(
    paths: Sequence[Path],
    *,
    progress: Callable[[int, int, int], object] | None = None,
    workers: int = IO_THREADS,
) -> list[str]:
    """Return ``sha256_file`` digests for many files, in input order."""
    from concurrent.futures import ThreadPoolExecutor

    paths = list(paths)
    if not paths:
        return []
    digests: list[str] = []
    chunk = max(1, workers) * 32
    with ThreadPoolExecutor(max(1, workers)) as executor:
        for start in range(0, len(paths), chunk):
            digests.extend(executor.map(sha256_file, paths[start:start + chunk]))
            if progress is not None:
                progress(len(digests), len(paths), workers)
    return digests


@_measured("identity")
def stable_digest(value: Any) -> str:
    return hashlib.sha256(_canonical_json(value)).hexdigest()


def require_identity(record: Mapping[str, Any], field: str, label: str) -> None:
    if record.get(field) != stable_digest({k: v for k, v in record.items() if k != field}):
        raise InputError(f"SR_LEDGER_IDENTITY: {label} differs")


@_measured("serialization", byte_result=True)
def _canonical_json(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("utf-8")


def _jsonl_record(value: dict[str, Any]) -> bytes:
    if not isinstance(value, dict):
        raise ValueError("JSONL values must be objects")
    return _canonical_json(value) + b"\n"


def _jsonl_key(value: dict[str, Any], record_key: str, path: Path) -> str:
    key = value.get(record_key)
    if key is None or isinstance(key, (dict, list)):
        raise ValueError(f"{path} record is missing scalar key {record_key!r}")
    return str(key)


def safe_name(value: str, max_length: int = 72) -> str:
    normalized = re.sub(r"[^A-Za-z0-9_.-]+", "_", value).strip("._")
    normalized = normalized or "function"
    suffix = stable_digest(value)[:10]
    return f"{normalized[:max_length]}-{suffix}"


def _atomic_text(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=path.parent
    )
    try:
        with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass
        raise


def atomic_bytes_once(path: Path, data: bytes) -> bool:
    """Publish immutable bytes once without replacing an existing cache entry."""

    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=path.parent,
    )
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        try:
            os.link(temporary, path)
        except FileExistsError:
            return False
        return True
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass


def tree_identity(root: Path, *, exclude: tuple[str, ...] = ()) -> str:
    """One identity for the complete link-kit boundary, without per-file digests."""

    digest = hashlib.sha256()
    for path in sorted(item for item in root.rglob("*") if item.is_file()):
        if path.relative_to(root).as_posix() in exclude:
            continue
        relative = path.relative_to(root).as_posix().encode("utf-8")
        digest.update(len(relative).to_bytes(4, "big"))
        digest.update(relative)
        with path.open("rb") as handle:
            while chunk := handle.read(1024 * 1024):
                digest.update(chunk)
    return digest.hexdigest()

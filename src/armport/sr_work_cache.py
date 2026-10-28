"""Compressed immutable SR caches; rejected evidence is never evicted.

One initial inventory, then constant-time quota admission under a process lock.
Reservations are durable before publication: a crash may overcharge the quota,
never undercharge it. Existing accepted cache names/bytes remain unchanged.
"""
from __future__ import annotations

import fcntl
import gzip
import hashlib
import json
import math
import os
from pathlib import Path
import shutil
import struct
import tempfile
import zlib

from .errors import InputError
from .io import stable_digest

MIB = 1024**2
_FRAME = struct.Struct('<8s32s')
_BUDGET = struct.Struct('<8sQ')
_RESULT = struct.Struct('<8sQ')
_RESULT_MAGIC = b'SRZOUT1\0'
_MAX_RESULT_BYTES = 64*MIB  # Native protocol bound, not a cache capacity limit.


def read_cache_bytes(path: Path) -> bytes:
    """Read legacy raw results or the lossless compressed storage envelope.

    Cache keys still identify the original native input/contract. The envelope
    is storage only and never participates in execution or identity selection.
    """
    import io
    raw = path.read_bytes()
    if not raw.startswith(_RESULT_MAGIC):
        return raw
    try:
        magic, size = _RESULT.unpack_from(raw)
        if not 0 < size <= _MAX_RESULT_BYTES:
            raise ValueError('native result size differs')
        with gzip.GzipFile(fileobj=io.BytesIO(raw[_RESULT.size:])) as handle:
            decoded = handle.read(size+1)
        if len(decoded) != size:
            raise ValueError('native result size differs')
        return decoded
    except (ValueError, EOFError, OSError, struct.error, zlib.error) as error:
        raise InputError('SR_WORK_CACHE: rejected compressed result; bytes preserved') from error


class BoundedWorkCache:
    def __init__(self, root: Path, *, max_bytes: int | None = None, reserve_bytes: int = 1024*MIB):
        if (max_bytes is not None and (type(max_bytes) is not int or max_bytes < 0)
                or type(reserve_bytes) is not int or reserve_bytes < 0):
            raise InputError('SR_WORK_CACHE: invalid storage budget')
        self.root = root.resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        self.max_bytes, self.reserve_bytes = max_bytes, reserve_bytes
        self.writes = self.skipped = self.hits = 0
        self.raw_bytes = self.stored_bytes = 0
        with self._locked():
            if not (self.root/'.budget-v1.bin').exists():
                used = sum(path.stat().st_blocks*512 for category in ('accepted','validated-work','prepared-index')
                           for path in (self.root/category).glob('*/*') if path.is_file())
                self._write_budget(used)

    def _locked(self):
        from contextlib import contextmanager
        @contextmanager
        def locked():
            with (self.root/'.budget.lock').open('ab') as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                yield
        return locked()

    def _used(self):
        try:
            magic,used = _BUDGET.unpack((self.root/'.budget-v1.bin').read_bytes())
            if magic != b'SRBUDG1\0':
                raise ValueError('quota header differs')
            return used
        except (OSError,ValueError,struct.error) as error:
            raise InputError('SR_WORK_CACHE: quota state unreadable; bytes preserved') from error

    def _write_budget(self, used):
        descriptor,temporary = tempfile.mkstemp(prefix='.budget-',dir=self.root)
        try:
            with os.fdopen(descriptor,'wb') as handle:
                handle.write(_BUDGET.pack(b'SRBUDG1\0',used))
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(temporary,self.root/'.budget-v1.bin')
            directory = os.open(self.root,os.O_RDONLY|os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        finally:
            if os.path.exists(temporary):
                os.unlink(temporary)

    def publish(self, path: Path, data: bytes) -> str:
        from .sr_verify_fn import _atomic_bytes_once
        path = path.resolve()
        relative = path.relative_to(self.root)
        if len(relative.parts) != 3 or relative.parts[0] not in ('accepted','validated-work','prepared-index'):
            raise InputError('SR_WORK_CACHE: publication outside immutable cache boundary')
        original_size = len(data)
        if relative.parts[0] == 'accepted' and data and len(data) <= _MAX_RESULT_BYTES:
            payload = gzip.compress(data, compresslevel=1, mtime=0)
            if len(payload)+_RESULT.size < len(data):
                data = _RESULT.pack(_RESULT_MAGIC, len(data))+payload
        charge = ((len(data)+4095)//4096)*4096
        with self._locked():
            if path.is_file():
                return 'exists'
            used = self._used()
            # Headroom includes temporary publication bytes and metadata margin.
            if (self.max_bytes is not None and used+charge > self.max_bytes or
                shutil.disk_usage(self.root).free < self.reserve_bytes+charge+MIB):
                self.skipped += 1
                return 'budget'
            self._write_budget(used+charge)  # Durable reservation before creating artifact bytes.
            try:
                published = _atomic_bytes_once(path,data)
            except BaseException:
                # Keep a conservative charge if a partially published file exists.
                if not path.exists():
                    self._write_budget(used)
                raise
            if not published:
                self._write_budget(used)
                return 'exists'
            self.writes += 1
            self.raw_bytes += original_size
            self.stored_bytes += len(data)
            return 'stored'

    def path(self, binding) -> Path:
        key = stable_digest(binding)  # One immutable work/replay trust boundary.
        return self.root/'validated-work'/key[:2]/key

    def prepared_path(self, binding):
        key = stable_digest(binding)
        return self.root/'prepared-index'/key[:2]/key

    def load_prepared(self, binding):
        path = self.prepared_path(binding)
        if not path.is_file():
            return None
        try:
            import io
            if path.stat().st_size > 64*MIB:
                raise ValueError('prepared artifact exceeds bound')
            raw = path.read_bytes()
            magic,identity = _FRAME.unpack_from(raw)
            payload = raw[_FRAME.size:]
            if magic != b'SRPREP1\0' or hashlib.sha256(payload).digest() != identity:
                raise ValueError('prepared artifact identity differs')
            with gzip.GzipFile(fileobj=io.BytesIO(payload)) as handle:
                decoded = handle.read(64*MIB+1)
            if len(decoded)>64*MIB:
                raise ValueError('prepared index exceeds bound')
            record = json.loads(decoded)
            if record['binding'] != binding:
                raise ValueError('prepared source binding differs')
            return record['index']
        except (OSError,ValueError,EOFError,KeyError,TypeError,struct.error) as failure:
            raise InputError('SR_WORK_CACHE: prepared index rejected; bytes preserved') from failure

    def store_prepared(self, binding, index):
        raw = json.dumps(dict(binding=binding,index=index),sort_keys=True,separators=(',',':')).encode('utf8')
        if len(raw)>64*MIB:
            self.skipped += 1
            return 'budget'
        payload = gzip.compress(raw,compresslevel=1,mtime=0)
        return self.publish(self.prepared_path(binding),_FRAME.pack(b'SRPREP1\0',hashlib.sha256(payload).digest())+payload)

    def load(self, binding):
        path = self.path(binding)
        if not path.is_file():
            return None
        try:
            if path.stat().st_size > 5*MIB:
                raise ValueError('work artifact exceeds its bound')
            data = path.read_bytes()
            magic, identity = _FRAME.unpack_from(data)
            payload = data[_FRAME.size:]
            if magic != b'SRWORK1\0' or hashlib.sha256(payload).digest() != identity:
                raise ValueError('work artifact identity mismatch')
            # Do not permit an unbounded decompression allocation from corrupt bytes.
            import io
            with gzip.GzipFile(fileobj=io.BytesIO(payload)) as handle:
                decoded = handle.read(4*MIB+1)
            if len(decoded) > 4*MIB:
                raise ValueError('work record exceeds its bound')
            record = json.loads(decoded)
            if (record.get('binding') != binding or record.get('schema') != 'sr-validated-work-v1'
                or record.get('fresh_forward_reverse') is not True
                or record.get('evidence',{}).get('decision') != 'PASS'):
                raise ValueError('work replay binding mismatch')
            validate_reusable_evidence(record['evidence'])
        except (OSError, ValueError, struct.error, EOFError, AttributeError) as error:
            # No overwrite, silent downgrade, or deletion of rejected bytes.
            raise InputError('SR_WORK_CACHE: rejected validated work; bytes preserved') from error
        self.hits += 1
        return record['evidence']

    def store(self, binding, evidence, *, fresh_forward_reverse: bool = False):
        if fresh_forward_reverse is not True:
            raise InputError('SR_WORK_CACHE: incomplete or failed work is not reusable')
        validate_reusable_evidence(evidence)
        record = dict(schema='sr-validated-work-v1',binding=binding,evidence=evidence,fresh_forward_reverse=True)
        raw = json.dumps(record,sort_keys=True,separators=(',',':')).encode('utf8')
        if len(raw) > 4*MIB:
            self.skipped += 1
            return 'budget'
        payload = gzip.compress(raw,mtime=0)
        data = _FRAME.pack(b'SRWORK1\0',hashlib.sha256(payload).digest())+payload
        return self.publish(self.path(binding),data)

    def snapshot(self):
        with self._locked():
            used = self._used()
        return dict(max_bytes=self.max_bytes,reserve_bytes=self.reserve_bytes,
                    capacity_policy='unlimited' if self.max_bytes is None else 'explicit-limit',
                    raw_bytes_written=self.raw_bytes, stored_bytes_written=self.stored_bytes,
                    charged_bytes=used,writes=self.writes,skipped_writes=self.skipped,work_hits=self.hits)


def validate_reusable_evidence(evidence):
    vectors = evidence.get('vectors')
    coverage = evidence.get('coverage',{})
    if not isinstance(coverage,dict):
        raise InputError('SR_WORK_CACHE: incomplete comparison/coverage evidence')
    covered,total = coverage.get('covered_blocks'),coverage.get('total_blocks')
    ratio,uncovered = coverage.get('ratio'),coverage.get('uncovered_blocks')
    if (evidence.get('decision') != 'PASS' or evidence.get('event_differences') != 0
        or not evidence.get('library') or not evidence.get('function_id')
        or type(evidence.get('entry')) is not int or not 0 <= evidence['entry'] <= 0xffffffff
        or type(evidence.get('exact_pcs')) is not int or evidence['exact_pcs'] <= 0
        or type(vectors) is not int or vectors <= 0 or evidence.get('compared_vectors') != vectors
        or not isinstance(evidence.get('input_contract'),dict)
        or type(covered) is not int or type(total) is not int or not 0 <= covered <= total or total <= 0
        or type(ratio) not in (int,float) or not math.isfinite(ratio)
        or abs(ratio-covered/total)>1e-9 or not isinstance(uncovered,list)
        or any(type(pc) is not int or not 0 <= pc <= 0xffffffff for pc in uncovered)
        or len(uncovered)!=len(set(uncovered))
        or uncovered and len(uncovered)!=total-covered or ratio<0.9 and not uncovered):
        raise InputError('SR_WORK_CACHE: incomplete comparison/coverage evidence')


def work_environment_identity(paths, *, progress=None):
    """Stream one aggregate identity of the immutable inputs/implementation.

    Hash each byte once per run (not per function). Paths are logical labels,
    so relocation does not invalidate otherwise identical work.
    """
    return work_environment_identities((paths,), progress=progress)[0]


def work_environment_identities(maps, *, progress=None):
    """Return ``work_environment_identity`` of each map from one read pass.

    Each map's labels are a sorted subsequence of the sorted union, so every
    digest receives exactly its own label order; shared files are read once.
    Small files are prefetched in parallel; the digest algorithm is unchanged.
    """
    from .io import read_files_ordered
    maps = [{label: Path(path) for label, path in mapping.items()} for mapping in maps]
    digests = [hashlib.sha256() for _ in maps]
    keys = sorted({(label, path) for mapping in maps for label, path in mapping.items()})
    members = [[digests[index] for index, mapping in enumerate(maps) if mapping.get(label) == path]
               for label, path in keys]
    for (label, path), (_, raw), targets in zip(
            keys, read_files_ordered([path for _, path in keys], progress=progress), members):
        label_bytes = label.encode('utf8')
        size = len(raw) if raw is not None else path.stat().st_size
        header = struct.pack('<IQ', len(label_bytes), size) + label_bytes
        for digest in targets:
            digest.update(header)
        if raw is not None:
            for digest in targets:
                digest.update(raw)
            continue
        with path.open('rb') as handle:
            for chunk in iter(lambda: handle.read(MIB), b''):
                for digest in targets:
                    digest.update(chunk)
    return [digest.hexdigest() for digest in digests]

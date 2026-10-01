"""Storage-bounded immutable SR caches; rejected evidence is never evicted.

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

from .errors import InputError
from .io import stable_digest

MIB = 1024**2
_FRAME = struct.Struct('<8s32s')
_BUDGET = struct.Struct('<8sQ')


class BoundedWorkCache:
    def __init__(self, root: Path, *, max_bytes: int = 512*MIB, reserve_bytes: int = 1024*MIB):
        if type(max_bytes) is not int or max_bytes < 0 or type(reserve_bytes) is not int or reserve_bytes < 0:
            raise InputError('SR_WORK_CACHE: invalid storage budget')
        self.root = root.resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        self.max_bytes, self.reserve_bytes = max_bytes, reserve_bytes
        self.writes = self.skipped = self.hits = 0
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
        charge = ((len(data)+4095)//4096)*4096
        with self._locked():
            if path.is_file():
                return 'exists'
            used = self._used()
            # Headroom includes temporary publication bytes and metadata margin.
            if (used+charge > self.max_bytes or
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


def work_environment_identity(paths):
    """Stream one aggregate identity of the immutable inputs/implementation.

    Hash each byte once per run (not per function). Paths are logical labels,
    so relocation does not invalidate otherwise identical work.
    """
    digest = hashlib.sha256()
    for label,path in sorted(paths.items()):
        path = Path(path)
        label_bytes = label.encode('utf8')
        digest.update(struct.pack('<IQ',len(label_bytes),path.stat().st_size))
        digest.update(label_bytes)
        with path.open('rb') as handle:
            for chunk in iter(lambda:handle.read(MIB),b''):
                digest.update(chunk)
    return digest.hexdigest()

"""Compressed identity-bound checkpoints of completely checked SR functions."""
from __future__ import annotations

import gzip
import json
import os
from pathlib import Path
import shutil
import time
import warnings
import zlib

from .errors import InputError
from .io import atomic_bytes_once, stable_digest
from .locks import acquire_lock
from .sr_work_cache import validate_reusable_evidence


MIB = 1024**2
MAX_COMPRESSED_BYTES = 32*MIB
MAX_DECOMPRESSED_BYTES = 64*MIB


class StageCheckpointCache:
    """Read legacy terminal prefixes and append immutable progress chunks."""

    def __init__(self, root: Path, *, max_bytes: int | None = None,
                 reserve_bytes: int = 2*1024*MIB, disk_usage=None):
        if (max_bytes is not None and (type(max_bytes) is not int or max_bytes < 0)
                or type(reserve_bytes) is not int or reserve_bytes < 0):
            raise InputError('SR_STAGE_CHECKPOINT: invalid storage budget')
        self.root = root.resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        self.max_bytes = max_bytes
        self.reserve_bytes = reserve_bytes
        self.disk_usage = disk_usage
        self.hits = self.writes = self.skipped = self.rejected = 0

    def _directory(self, binding) -> Path:
        key = stable_digest(binding)
        return self.root/key[:2]/key

    def load(self, binding):
        best = None
        chunks = []
        directory = self._directory(binding)
        for path in sorted(directory.glob('*.json.gz')):
            record = self._read_record(path, binding, chunk=False)
            if record is None:
                continue
            if best is not None:
                previous, evidence = best['evidence'], record['evidence']
                overlap = min(len(previous), len(evidence))
                if previous[:overlap] != evidence[:overlap]:
                    raise InputError('SR_STAGE_CHECKPOINT: conflicting prefix evidence; bytes preserved')
            if best is None or (len(record['evidence']), bool(record.get('complete'))) > (
                    len(best['evidence']), bool(best.get('complete'))):
                best = record
        for path in sorted((directory/'chunks').glob('*.json.gz')):
            record = self._read_record(path, binding, chunk=True)
            if record is not None:
                chunks.append((record['start'], record['evidence']))
        if chunks:
            values = list(best['evidence']) if best is not None else []
            for start, additions in sorted(chunks, key=lambda item: (item[0], len(item[1]))):
                if start > len(values):
                    continue  # A missing chunk never promotes an unverified gap.
                overlap = min(len(additions), len(values)-start)
                if values[start:start+overlap] != additions[:overlap]:
                    raise InputError('SR_STAGE_CHECKPOINT: conflicting chunk evidence; bytes preserved')
                values.extend(additions[overlap:])
            if values:
                best = dict(schema='sr-stage-checkpoint-v1', binding=binding,
                            evidence=values, complete=len(values) == binding['functions'])
        if best is not None:
            self.hits += len(best['evidence'])
        return best

    def _read_record(self, path, binding, *, chunk):
        stat = None
        try:
            stat = path.stat()
            if stat.st_size > MAX_COMPRESSED_BYTES:
                raise ValueError('compressed checkpoint exceeds bound')
            with gzip.open(path, 'rb') as handle:
                stat = os.fstat(handle.fileno())
                raw = handle.read(MAX_DECOMPRESSED_BYTES+1)
            if len(raw) > MAX_DECOMPRESSED_BYTES:
                raise ValueError('expanded checkpoint exceeds bound')
            record = json.loads(raw)
            evidence = record.get('evidence')
            schema = 'sr-stage-checkpoint-chunk-v1' if chunk else 'sr-stage-checkpoint-v1'
            if (record.get('schema') != schema or record.get('binding') != binding
                    or not isinstance(evidence, list)
                    or type(binding.get('functions')) is not int
                    or len(evidence) > binding['functions']):
                raise ValueError('checkpoint binding differs')
            if chunk:
                identity = record.pop('artifact_identity', None)
                start = record.get('start')
                if (type(start) is not int or start < 0 or not evidence
                        or start+len(evidence) > binding['functions']
                        or identity != stable_digest(record)
                        or path.name != self._chunk_name(start, len(evidence), identity)):
                    raise ValueError('checkpoint chunk extent or identity differs')
            elif record.get('evidence_identity') != stable_digest({'evidence': evidence}):
                raise ValueError('checkpoint evidence identity differs')
            for item in evidence:
                validate_reusable_evidence(item)
            return record
        except FileNotFoundError:
            return None
        except (OSError, EOFError, ValueError, TypeError, KeyError, AttributeError, InputError, zlib.error) as error:
            self.rejected += 1
            self._quarantine(path, stat, type(error).__name__)
            return None

    def _quarantine(self, path, stat, reason):
        # Coordinate with publication and leave a concurrent replacement alone.
        quarantined = False
        try:
            with acquire_lock(self.root/'.stage-checkpoint.lock'):
                current = path.stat()
                if stat is not None and (current.st_dev, current.st_ino) == (stat.st_dev, stat.st_ino):
                    path.rename(path.with_name(f'{path.name}.rejected-{time.time_ns()}-{os.getpid()}'))
                    quarantined = True
        except FileNotFoundError:
            return
        except OSError:
            pass
        action = 'quarantined' if quarantined else 'skipped'
        warnings.warn(f'SR_STAGE_CHECKPOINT: {action} unreadable checkpoint ({reason})',
                      RuntimeWarning, stacklevel=2)

    @staticmethod
    def _chunk_name(start, count, identity):
        return '%08d-%08d-%s.json.gz' % (start, start+count, identity)

    def store_chunk(self, binding, start, evidence):
        values = list(evidence)
        if (type(start) is not int or start < 0 or not values
                or type(binding.get('functions')) is not int
                or start+len(values) > binding['functions']):
            raise InputError('SR_STAGE_CHECKPOINT: invalid complete-function chunk extent')
        for item in values:
            validate_reusable_evidence(item)
        record = dict(schema='sr-stage-checkpoint-chunk-v1', binding=binding,
                      start=start, evidence=values)
        identity = stable_digest(record)  # One identity at the immutable chunk boundary.
        record['artifact_identity'] = identity
        raw = json.dumps(record, sort_keys=True, separators=(',', ':')).encode('utf-8')
        if len(raw) > MAX_DECOMPRESSED_BYTES:
            raise InputError('SR_STAGE_CHECKPOINT: checkpoint exceeds expanded size bound')
        payload = gzip.compress(raw, compresslevel=1, mtime=0)
        if len(payload) > MAX_COMPRESSED_BYTES:
            raise InputError('SR_STAGE_CHECKPOINT: checkpoint exceeds compressed size bound')
        path = self._directory(binding)/'chunks'/self._chunk_name(start, len(values), identity)
        return self._publish(path, payload)

    def store(self, binding, evidence, *, complete: bool):
        values = list(evidence)
        for item in values:
            validate_reusable_evidence(item)
        identity = stable_digest({'evidence': values})
        record = dict(schema='sr-stage-checkpoint-v1', binding=binding,
                      evidence=values, evidence_identity=identity,
                      complete=bool(complete))
        raw = json.dumps(record, sort_keys=True, separators=(',', ':')).encode('utf-8')
        if len(raw) > MAX_DECOMPRESSED_BYTES:
            raise InputError('SR_STAGE_CHECKPOINT: checkpoint exceeds expanded size bound')
        payload = gzip.compress(raw, compresslevel=1, mtime=0)
        if len(payload) > MAX_COMPRESSED_BYTES:
            raise InputError('SR_STAGE_CHECKPOINT: checkpoint exceeds compressed size bound')
        directory = self._directory(binding)
        terminal = 'complete' if complete else 'prefix'
        path = directory/('%08d-%s-%s.json.gz' % (len(values), terminal, identity))
        return self._publish(path, payload)

    def _publish(self, path, payload):
        lock_path = self.root/'.stage-checkpoint.lock'
        with acquire_lock(lock_path):
            if path.exists():
                return 'exists'
            # Unlimited retention needs no repeated whole-cache inventory.
            used = (sum(item.stat().st_blocks*512 for item in self.root.glob('*/*/**/*.json.gz*'))
                    if self.max_bytes is not None else 0)
            charge = ((len(payload)+4095)//4096)*4096
            if (self.max_bytes is not None and used+charge > self.max_bytes or
                    (self.disk_usage or shutil.disk_usage)(self.root).free < self.reserve_bytes+charge+MIB):
                self.skipped += 1
                return 'budget'
            if not atomic_bytes_once(path, payload):
                return 'exists'
            directory = path.parent
            while True:
                descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.fsync(descriptor)
                finally:
                    os.close(descriptor)
                if directory == self.root:
                    break
                directory = directory.parent
            self.writes += 1
        return 'stored'

    def snapshot(self):
        return dict(policy='identity-bound-terminal-prefix-v1', hits=self.hits,
                    progress_interval_percent=10,
                    writes=self.writes, skipped_writes=self.skipped, rejected=self.rejected,
                    capacity_policy='unlimited' if self.max_bytes is None else 'explicit-limit',
                    max_bytes=self.max_bytes, reserve_bytes=self.reserve_bytes)

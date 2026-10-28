"""Compressed identity-bound checkpoints of completely checked SR functions."""
from __future__ import annotations

import fcntl
import gzip
import json
import os
from pathlib import Path
import shutil

from .errors import InputError
from .io import stable_digest
from .sr_work_cache import validate_reusable_evidence


MIB = 1024**2
MAX_COMPRESSED_BYTES = 32*MIB
MAX_DECOMPRESSED_BYTES = 64*MIB


class StageCheckpointCache:
    """Read legacy terminal prefixes and append immutable progress chunks."""

    def __init__(self, root: Path, *, max_bytes: int | None = None,
                 reserve_bytes: int = 2*1024*MIB):
        if (max_bytes is not None and (type(max_bytes) is not int or max_bytes < 0)
                or type(reserve_bytes) is not int or reserve_bytes < 0):
            raise InputError('SR_STAGE_CHECKPOINT: invalid storage budget')
        self.root = root.resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        self.max_bytes = max_bytes
        self.reserve_bytes = reserve_bytes
        self.hits = self.writes = self.skipped = 0

    def _directory(self, binding) -> Path:
        key = stable_digest(binding)
        return self.root/key[:2]/key

    def load(self, binding):
        best = None
        for path in sorted(self._directory(binding).glob('*.json.gz')):
            try:
                if path.stat().st_size > MAX_COMPRESSED_BYTES:
                    raise ValueError('compressed checkpoint exceeds bound')
                with gzip.open(path, 'rb') as handle:
                    raw = handle.read(MAX_DECOMPRESSED_BYTES+1)
                if len(raw) > MAX_DECOMPRESSED_BYTES:
                    raise ValueError('expanded checkpoint exceeds bound')
                record = json.loads(raw)
                evidence = record.get('evidence')
                if (record.get('schema') != 'sr-stage-checkpoint-v1'
                        or record.get('binding') != binding
                        or not isinstance(evidence, list)
                        or record.get('evidence_identity') != stable_digest({'evidence': evidence})):
                    raise ValueError('checkpoint binding differs')
                for item in evidence:
                    validate_reusable_evidence(item)
                if best is None or (len(evidence), bool(record.get('complete'))) > (
                        len(best['evidence']), bool(best.get('complete'))):
                    best = record
            except (OSError, EOFError, ValueError, TypeError, KeyError, AttributeError, InputError) as error:
                raise InputError('SR_STAGE_CHECKPOINT: rejected bytes preserved') from error
        chunks = []
        for path in sorted((self._directory(binding)/'chunks').glob('*.json.gz')):
            try:
                if path.stat().st_size > MAX_COMPRESSED_BYTES:
                    raise ValueError('compressed checkpoint exceeds bound')
                with gzip.open(path, 'rb') as handle:
                    raw = handle.read(MAX_DECOMPRESSED_BYTES+1)
                if len(raw) > MAX_DECOMPRESSED_BYTES:
                    raise ValueError('expanded checkpoint exceeds bound')
                record = json.loads(raw)
                identity = record.pop('artifact_identity', None)
                values, start = record.get('evidence'), record.get('start')
                if (record.get('schema') != 'sr-stage-checkpoint-chunk-v1'
                        or record.get('binding') != binding
                        or type(start) is not int or start < 0
                        or not isinstance(values, list) or not values
                        or type(binding.get('functions')) is not int
                        or start+len(values) > binding['functions']
                        or identity != stable_digest(record)
                        or path.name != self._chunk_name(start, len(values), identity)):
                    raise ValueError('checkpoint chunk binding differs')
                for item in values:
                    validate_reusable_evidence(item)
                chunks.append((start, values))
            except (OSError, EOFError, ValueError, TypeError, KeyError, AttributeError, InputError) as error:
                raise InputError('SR_STAGE_CHECKPOINT: rejected chunk bytes preserved') from error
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
        with lock_path.open('ab') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            if path.exists():
                return 'exists'
            # Unlimited retention needs no repeated whole-cache inventory.
            used = (sum(item.stat().st_blocks*512 for item in self.root.glob('*/*/**/*.json.gz'))
                    if self.max_bytes is not None else 0)
            charge = ((len(payload)+4095)//4096)*4096
            if (self.max_bytes is not None and used+charge > self.max_bytes or
                    shutil.disk_usage(self.root).free < self.reserve_bytes+charge+MIB):
                self.skipped += 1
                return 'budget'
            from .sr_verify_fn import _atomic_bytes_once
            if not _atomic_bytes_once(path, payload):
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
                    writes=self.writes, skipped_writes=self.skipped,
                    capacity_policy='unlimited' if self.max_bytes is None else 'explicit-limit',
                    max_bytes=self.max_bytes, reserve_bytes=self.reserve_bytes)

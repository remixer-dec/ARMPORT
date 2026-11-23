from __future__ import annotations

import gzip
import json
from pathlib import Path
import tempfile
import unittest

from armport.errors import InputError
from tests.sr_filesystem import ample_disk, isolate_locks
from armport.sr_stage_checkpoint import StageCheckpointCache


def evidence(ordinal):
    return dict(decision='PASS', event_differences=0, vectors=1, compared_vectors=1,
                library='fixture', function_id=f'f{ordinal}', entry=4096+ordinal*4,
                exact_pcs=2, input_contract=dict(profile='fixture'),
                coverage=dict(covered_blocks=1, total_blocks=1, ratio=1.0,
                              uncovered_blocks=[]))


class SrStageCheckpointTests(unittest.TestCase):
    def test_default_has_no_total_capacity_or_aggregate_expansion_limit(self):
        from unittest.mock import patch
        self.assertIsNone(self.cache.max_bytes)
        self.assertEqual(self.cache.snapshot()['capacity_policy'], 'unlimited')
        # Each chunk is below the parser allocation bound, while their total
        # exceeds it. Aggregate storage capacity must not limit valid recovery.
        limit = 2*len(json.dumps({'binding':self.binding,'evidence':self.values[:1]}))
        with patch('armport.sr_stage_checkpoint.MAX_DECOMPRESSED_BYTES', limit):
            for start in range(8):
                self.cache.store_chunk(self.binding, start, self.values[start:start+1])
            self.assertEqual(self.cache.load(self.binding)['evidence'], self.values[:8])

    def setUp(self):
        isolate_locks(self)
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.cache = StageCheckpointCache(Path(self.temporary.name), reserve_bytes=0, disk_usage=ample_disk)
        self.binding = dict(schema='sr-stage-checkpoint-binding-v1', environment='fixture',
                            capability='fixture', input_contract={'profile': 'fixture'},
                            plan='fixture', cohort_mode='affected', execution_pass='campaign-forward',
                            first_ordinal=0, functions=20)
        self.values = [evidence(i) for i in range(20)]

    def test_ten_percent_chunks_restore_without_terminal_summary(self):
        for start in range(0, 12, 2):
            self.assertEqual(self.cache.store_chunk(self.binding, start, self.values[start:start+2]),
                             'stored')
        restored = self.cache.load(self.binding)
        self.assertEqual(restored['evidence'], self.values[:12])
        self.assertFalse(restored['complete'])
        files = sorted(Path(self.temporary.name).glob('*/*/chunks/*.json.gz'))
        self.assertEqual(len(files), 6)
        self.assertEqual(len(list(Path(self.temporary.name).glob('*/*/*.json.gz'))), 0)
        for path in files:
            raw = gzip.decompress(path.read_bytes())
            self.assertLess(path.stat().st_size, len(raw))
            self.assertEqual(len(json.loads(raw)['evidence']), 2)

    def test_exact_binding_rejects_changed_inputs_and_separates_replay(self):
        self.cache.store_chunk(self.binding, 0, self.values[:2])
        for field in ('environment', 'capability', 'plan', 'execution_pass', 'input_contract'):
            changed = {**self.binding, field: {'profile': 'changed'} if field == 'input_contract' else 'changed'}
            self.assertIsNone(self.cache.load(changed))

    def test_gap_cannot_promote_later_completed_functions(self):
        self.cache.store_chunk(self.binding, 0, self.values[:2])
        self.cache.store_chunk(self.binding, 4, self.values[4:6])
        self.assertEqual(self.cache.load(self.binding)['evidence'], self.values[:2])
        self.cache.store_chunk(self.binding, 2, self.values[2:4])
        self.assertEqual(self.cache.load(self.binding)['evidence'], self.values[:6])

    def test_legacy_prefix_and_new_chunks_merge_without_rewriting_old_bytes(self):
        self.cache.store(self.binding, self.values[:5], complete=False)
        legacy = next(Path(self.temporary.name).glob('*/*/*.json.gz'))
        original = legacy.read_bytes()
        self.cache.store_chunk(self.binding, 0, self.values[:2])
        self.cache.store_chunk(self.binding, 5, self.values[5:20])
        restored = self.cache.load(self.binding)
        self.assertEqual(restored['evidence'], self.values)
        self.assertTrue(restored['complete'])
        self.assertEqual(legacy.read_bytes(), original)

    def test_conflicting_complete_evidence_stops_without_selecting_success_subset(self):
        self.cache.store_chunk(self.binding, 0, self.values[:4])
        altered = [{**self.values[2], 'vectors': 2, 'compared_vectors': 2}]
        self.cache.store_chunk(self.binding, 2, altered)
        originals = {p: p.read_bytes() for p in Path(self.temporary.name).glob('*/*/chunks/*.json.gz')}
        with self.assertRaisesRegex(InputError, 'conflicting chunk evidence'):
            self.cache.load(self.binding)
        self.assertTrue(all(p.read_bytes() == raw for p, raw in originals.items()))

    def test_corrupt_compressed_chunk_is_preserved_and_recomputed(self):
        self.cache.store_chunk(self.binding, 0, self.values[:1])
        self.cache.store_chunk(self.binding, 1, self.values[1:2])
        directory = self.cache._directory(self.binding)/'chunks'
        path = next(directory.glob('00000001-*.json.gz'))
        damaged = path.read_bytes()[:-5]
        path.write_bytes(damaged)
        with self.assertWarnsRegex(RuntimeWarning, 'quarantined unreadable checkpoint'):
            self.assertEqual(self.cache.load(self.binding)['evidence'], self.values[:1])
        self.assertEqual(self.cache.snapshot()['rejected'], 1)
        rejected = next(directory.glob('*.rejected-*'))
        self.assertEqual(rejected.read_bytes(), damaged)
        self.assertEqual(self.cache.store_chunk(self.binding, 1, self.values[1:2]), 'stored')
        self.assertEqual(self.cache.load(self.binding)['evidence'], self.values[:2])
        self.assertEqual(rejected.read_bytes(), damaged)

    def test_invalid_and_partial_functions_are_never_saved(self):
        for start, values in ((-1, self.values[:1]), (True, self.values[:1]),
                              (0, []), (20, self.values[:1]),
                              (0, [{**self.values[0], 'decision': 'FAIL'}]),
                              (0, [{**self.values[0], 'compared_vectors': 0}])):
            with self.assertRaises(InputError):
                self.cache.store_chunk(self.binding, start, values)
        self.assertEqual(list(Path(self.temporary.name).glob('*/*/chunks/*.json.gz')), [])

    def test_chunk_quota_includes_legacy_records_and_never_evicts(self):
        cache = StageCheckpointCache(Path(self.temporary.name), max_bytes=4096, reserve_bytes=0, disk_usage=ample_disk)
        self.assertEqual(cache.store(self.binding, self.values[:2], complete=False), 'stored')
        self.assertEqual(cache.store_chunk(self.binding, 2, self.values[2:4]), 'budget')
        self.assertEqual(cache.load(self.binding)['evidence'], self.values[:2])
        self.assertEqual(cache.snapshot()['skipped_writes'], 1)

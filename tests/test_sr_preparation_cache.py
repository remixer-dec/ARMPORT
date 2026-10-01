from __future__ import annotations

import gzip
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from armport.errors import InputError
from armport.sr_b3 import load_target_map_index
from armport.sr_preparation_cache import map_index
from armport.sr_work_cache import BoundedWorkCache


class SrPreparationCacheTests(unittest.TestCase):
    def write_map(self,path):
        with gzip.open(path,'wt') as handle:
            for offset in range(3):
                handle.write(json.dumps(dict(function='f',symbol='sr_f_1000',guest_pc=4096+offset*4,
                    size=4,host_start=offset*16,host_end=offset*16+16,
                    instruction='svc' if offset==1 else 'add',transfer='template'))+'\n')

    def test_cold_warm_and_explicit_uncached_restore_identical_validated_index(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            self.write_map(root/'sr-map.jsonl.gz')
            cache = BoundedWorkCache(root/'cache',reserve_bytes=0)
            cold,hit = map_index(root,cache,'fresh',load_target_map_index)
            self.assertFalse(hit)
            with patch('armport.sr_preparation_cache.file_identity',wraps=__import__(
                    'armport.sr_preparation_cache',fromlist=['file_identity']).file_identity):
                parse = unittest.mock.Mock(side_effect=AssertionError('unexpected parse'))
                warm,hit = map_index(root,cache,'reuse',parse)
            self.assertTrue(hit)
            self.assertEqual(cold,warm)
            self.assertEqual(warm.transfers['f'][0].transfer,'svc')
            parse = unittest.mock.Mock(wraps=load_target_map_index)
            fresh,hit = map_index(root,cache,'fresh',parse)
            self.assertFalse(hit)
            self.assertEqual(fresh,warm)
            parse.assert_called_once()

    def test_corrupt_bytes_and_changed_source_are_never_silently_reused(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            self.write_map(root/'sr-map.jsonl.gz')
            cache = BoundedWorkCache(root/'cache',reserve_bytes=0)
            map_index(root,cache,'fresh',load_target_map_index)
            path = next((root/'cache'/'prepared-index').glob('*/*'))
            damaged = path.read_bytes()[:-1]+b'x'
            path.write_bytes(damaged)
            with self.assertRaisesRegex(InputError,'bytes preserved'):
                map_index(root,cache,'reuse',load_target_map_index)
            self.assertEqual(path.read_bytes(),damaged)
            with gzip.open(root/'sr-map.jsonl.gz','wt') as handle:
                handle.write(json.dumps(dict(function='f',symbol='sr_f_1000',guest_pc=False,host_start=0,host_end=16))+'\n')
            with self.assertRaisesRegex(InputError,'guest PC is invalid'):
                map_index(root,cache,'reuse',load_target_map_index)

    def test_optional_index_write_budget_does_not_prevent_fresh_preparation(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            self.write_map(root/'sr-map.jsonl.gz')
            cache = BoundedWorkCache(root/'cache',max_bytes=0,reserve_bytes=0)
            expected = load_target_map_index(root)
            actual,hit = map_index(root,cache,'reuse',load_target_map_index)
            self.assertEqual(actual,expected)
            self.assertFalse(hit)
            self.assertEqual(list((root/'cache'/'prepared-index').glob('*/*')),[])

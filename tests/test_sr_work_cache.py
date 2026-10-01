from __future__ import annotations

import multiprocessing
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from armport.errors import InputError
from armport.sr_work_cache import BoundedWorkCache, work_environment_identity


def publish_parallel(root, ordinal):
    cache = BoundedWorkCache(Path(root),max_bytes=8192,reserve_bytes=0)
    cache.publish(Path(root)/'accepted'/'aa'/f'entry-{ordinal}',bytes(3000))


class SrWorkCacheTests(unittest.TestCase):
    def test_quota_counts_existing_entries_and_never_deletes_them(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            path = root/'accepted'/'aa'/'old'
            path.parent.mkdir(parents=True)
            path.write_bytes(b'original')
            cache = BoundedWorkCache(root,max_bytes=4096,reserve_bytes=0)
            self.assertEqual(cache.publish(path,b'replacement'),'exists')
            self.assertEqual(cache.publish(root/'accepted'/'bb'/'new',b'new'),'budget')
            self.assertEqual(path.read_bytes(),b'original')
            self.assertEqual(cache.snapshot()['skipped_writes'],1)

    def test_disk_reserve_and_disabled_writes_skip_without_failing_work(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            cache = BoundedWorkCache(root,max_bytes=8192,reserve_bytes=1024**2)
            with patch('armport.sr_work_cache.shutil.disk_usage') as usage:
                usage.return_value.free = 1024**2
                self.assertEqual(cache.publish(root/'accepted'/'aa'/'entry',b'x'),'budget')
            cache = BoundedWorkCache(root,max_bytes=0,reserve_bytes=0)
            self.assertEqual(cache.publish(root/'accepted'/'aa'/'entry',b'x'),'budget')

    def test_processes_share_one_durable_quota(self):
        with tempfile.TemporaryDirectory() as raw:
            mp = multiprocessing.get_context('fork')
            with mp.Pool(4) as pool:
                pool.starmap(publish_parallel,[(raw,i) for i in range(8)])
            cache = BoundedWorkCache(Path(raw),max_bytes=8192,reserve_bytes=0)
            self.assertEqual(len(list((Path(raw)/'accepted').glob('*/*'))),2)
            self.assertEqual(cache.snapshot()['charged_bytes'],8192)

    def test_reuse_binds_contract_and_preserves_corrupt_bytes(self):
        with tempfile.TemporaryDirectory() as raw:
            cache = BoundedWorkCache(Path(raw),reserve_bytes=0)
            binding = dict(environment='fixture',ordinal=82,contract=dict(events=32768))
            evidence = dict(decision='PASS',event_differences=0,vectors=1,compared_vectors=1,
                entry=4096,exact_pcs=2,library='fixture',function_id='f1',input_contract={},
                coverage=dict(covered_blocks=1,total_blocks=2,ratio=0.5,uncovered_blocks=[4100]))
            self.assertEqual(cache.store(binding,evidence,fresh_forward_reverse=True),'stored')
            self.assertEqual(cache.load(binding),evidence)
            self.assertIsNone(cache.load({**binding,'ordinal':83}))
            self.assertIsNone(cache.load({**binding,'contract':dict(events=8)}))
            path = cache.path(binding)
            original = path.read_bytes()
            damaged = original[:-1]+bytes([original[-1]^1])
            path.write_bytes(damaged)
            with self.assertRaisesRegex(InputError,'bytes preserved'):
                cache.load(binding)
            self.assertEqual(path.read_bytes(),damaged)
            self.assertEqual(cache.store(binding,evidence,fresh_forward_reverse=True),'exists')
            self.assertEqual(path.read_bytes(),damaged)

    def test_incomplete_work_and_path_escape_are_rejected(self):
        with tempfile.TemporaryDirectory() as raw:
            cache = BoundedWorkCache(Path(raw),reserve_bytes=0)
            for evidence in (dict(decision='FAIL',event_differences=0),dict(decision='PASS',event_differences=1)):
                with self.assertRaises(InputError):
                    cache.store({},evidence,fresh_forward_reverse=True)
            with self.assertRaises(InputError):
                cache.store({},dict(decision='PASS',event_differences=0,vectors=1),fresh_forward_reverse=True)
            with self.assertRaises(InputError):
                cache.store({},dict(decision='PASS',event_differences=0))
            with self.assertRaises(InputError):
                cache.publish(Path(raw)/'rejected'/'aa'/'entry',b'x')

    def test_environment_identity_is_relocation_stable_and_content_bound(self):
        with tempfile.TemporaryDirectory() as raw:
            first,second = Path(raw)/'first',Path(raw)/'second'
            first.write_bytes(b'product')
            second.write_bytes(b'product')
            identity = work_environment_identity({'product':first})
            self.assertEqual(identity,work_environment_identity({'product':second}))
            second.write_bytes(b'repaired')
            self.assertNotEqual(identity,work_environment_identity({'product':second}))

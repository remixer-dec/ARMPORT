from __future__ import annotations

import multiprocessing
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from armport.errors import InputError
from tests.sr_filesystem import ample_disk, isolate_locks
from armport.sr_work_cache import (BoundedWorkCache, work_environment_identities,
                                   work_environment_identity, read_cache_bytes)


def publish_parallel(root, ordinal):
    cache = BoundedWorkCache(Path(root),max_bytes=8192,reserve_bytes=0, disk_usage=ample_disk)
    cache.publish(Path(root)/'accepted'/'aa'/f'entry-{ordinal}',bytes(3000))


def serial_identity(paths):
    """The original single-threaded algorithm the prefetching pass must match."""
    import hashlib
    import struct
    digest = hashlib.sha256()
    for label, path in sorted(paths.items()):
        label_bytes = label.encode('utf8')
        digest.update(struct.pack('<IQ', len(label_bytes), Path(path).stat().st_size))
        digest.update(label_bytes)
        digest.update(Path(path).read_bytes())
    return digest.hexdigest()


class SrWorkCacheTests(unittest.TestCase):
    def setUp(self):
        isolate_locks(self)

    def test_default_unlimited_accepts_above_old_quota_and_compresses_losslessly(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            cache = BoundedWorkCache(root, reserve_bytes=0, disk_usage=ample_disk)
            # The old durable accounting is preserved, including reservations.
            cache._write_budget(512*1024**2)
            path = root/'accepted'/'aa'/'result'
            result = b'native-event-state'*8192
            self.assertEqual(cache.publish(path, result), 'stored')
            self.assertLess(path.stat().st_size, len(result)//10)
            self.assertEqual(read_cache_bytes(path), result)
            self.assertEqual(cache.snapshot()['capacity_policy'], 'unlimited')
            self.assertIsNone(cache.snapshot()['max_bytes'])
            self.assertGreater(cache.snapshot()['charged_bytes'], 512*1024**2)
            original = path.read_bytes()
            self.assertEqual(cache.publish(path, b'changed'), 'exists')
            self.assertEqual(path.read_bytes(), original)
            damaged = original[:-5]
            path.write_bytes(damaged)
            with self.assertRaisesRegex(InputError, 'bytes preserved'):
                read_cache_bytes(path)
            self.assertEqual(path.read_bytes(), damaged)

    def test_storage_envelope_reads_legacy_and_rejects_expansion_and_length_mismatch(self):
        import gzip
        import struct
        with tempfile.TemporaryDirectory() as raw:
            path = Path(raw)/'entry'
            path.write_bytes(b'legacy native result')
            self.assertEqual(read_cache_bytes(path), b'legacy native result')
            for size in (1, 100, 64*1024**2+1):
                path.write_bytes(struct.pack('<8sQ', b'SRZOUT1\0', size)+gzip.compress(b'test'))
                with self.assertRaisesRegex(InputError, 'bytes preserved'):
                    read_cache_bytes(path)

    def test_parallel_identities_match_serial_algorithm_from_one_pass(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            files = {}
            for index in range(700):  # more than one prefetch window
                files[f'input/f{index:04d}.s'] = root/f'f{index:04d}.s'
                files[f'input/f{index:04d}.s'].write_bytes(b'x' * index)
            large = root/'large.bin'  # streamed, not prefetched
            large.write_bytes(bytes(range(256)) * (5 * 4096 + 7))
            first = {**files, 'input/large': large, 'implementation/a.py': root/'f0001.s'}
            second = {**files, 'input/large': large, 'implementation/b.py': root/'f0002.s'}
            calls = []
            identities = work_environment_identities(
                (first, second), progress=lambda done, total, workers: calls.append((done, total)))
            self.assertEqual(identities, [serial_identity(first), serial_identity(second)])
            self.assertEqual(work_environment_identity(first), serial_identity(first))
            self.assertEqual(calls[-1], (703, 703))
            self.assertEqual([done for done, _ in calls], sorted(done for done, _ in calls))

    def test_quota_counts_existing_entries_and_never_deletes_them(self):
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)
            path = root/'accepted'/'aa'/'old'
            path.parent.mkdir(parents=True)
            path.write_bytes(b'original')
            cache = BoundedWorkCache(root,max_bytes=4096,reserve_bytes=0, disk_usage=ample_disk)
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
            cache = BoundedWorkCache(root,max_bytes=0,reserve_bytes=0, disk_usage=ample_disk)
            self.assertEqual(cache.publish(root/'accepted'/'aa'/'entry',b'x'),'budget')

    def test_processes_share_one_durable_quota(self):
        with tempfile.TemporaryDirectory() as raw:
            mp = multiprocessing.get_context('fork')
            with mp.Pool(4) as pool:
                pool.starmap(publish_parallel,[(raw,i) for i in range(8)])
            cache = BoundedWorkCache(Path(raw),max_bytes=8192,reserve_bytes=0, disk_usage=ample_disk)
            self.assertEqual(len(list((Path(raw)/'accepted').glob('*/*'))),2)
            self.assertEqual(cache.snapshot()['charged_bytes'],8192)

    def test_reuse_binds_contract_and_preserves_corrupt_bytes(self):
        with tempfile.TemporaryDirectory() as raw:
            cache = BoundedWorkCache(Path(raw),reserve_bytes=0, disk_usage=ample_disk)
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
            cache = BoundedWorkCache(Path(raw),reserve_bytes=0, disk_usage=ample_disk)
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

from __future__ import annotations

import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from tools.sr_storage_consolidate import deduplicate, merge_function_cache, share_bytes


class StorageConsolidationTests(unittest.TestCase):
    def test_only_identical_frozen_bytes_are_shared_and_repeat_is_idempotent(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            first, second, distinct, log = [root/name for name in ('a.so', 'b.so', 'c.so', 'mutable.log')]
            for path, data in ((first, b'a'*8192), (second, b'a'*8192),
                               (distinct, b'b'*8192), (log, b'a'*8192)):
                path.write_bytes(data)
            symlink = root/'alias.so'; symlink.symlink_to(first)
            before = {p.name: p.read_bytes() for p in (first, second, distinct, log)}
            preview = deduplicate([root], apply=False)
            self.assertEqual(preview['duplicate_files'], 1)
            self.assertNotEqual(first.stat().st_ino, second.stat().st_ino)
            applied = deduplicate([root], apply=True)
            self.assertEqual(applied['shared_files'], 1)
            self.assertGreater(applied['released_bytes'], 0)
            self.assertEqual(first.stat().st_ino, second.stat().st_ino)
            self.assertNotEqual(first.stat().st_ino, log.stat().st_ino)
            self.assertTrue(symlink.is_symlink())
            self.assertEqual(before, {p.name: p.read_bytes() for p in (first, second, distinct, log)})
            self.assertEqual(deduplicate([root], apply=True)['released_bytes'], 0)

    def test_different_bytes_metadata_or_changing_writer_fail_closed(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); a, b = root/'a.so', root/'b.so'
            a.write_bytes(b'a'*8192); b.write_bytes(b'b'*8192)
            with self.assertRaisesRegex(ValueError, 'BYTES_DIFFER'):
                share_bytes(a, b)
            b.write_bytes(a.read_bytes()); b.chmod(0o600)
            with self.assertRaisesRegex(ValueError, 'METADATA_DIFFERS'):
                share_bytes(a, b)
            b.chmod(a.stat().st_mode)
            def mutate(left, right):
                right.write_bytes(b'c'*8192)
                info = right.stat()
                os.utime(right, ns=(info.st_atime_ns, info.st_mtime_ns+2_000_000_000))
                return True
            with patch('tools.sr_storage_consolidate.same_bytes', side_effect=mutate):
                with self.assertRaisesRegex(ValueError, 'FILE_CHANGED'):
                    share_bytes(a, b)
            self.assertNotEqual(a.stat().st_ino, b.stat().st_ino)
            self.assertEqual(b.read_bytes(), b'c'*8192)

    def test_cache_merge_keeps_keys_conflicts_and_rejected_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); old, current = root/'old', root/'current'
            old.mkdir(); current.mkdir()
            key, conflict = 'a'*64, 'b'*64
            for path, data in ((old/'accepted'/key[:2]/key, b'complete'),
                               (old/'accepted'/conflict[:2]/conflict, b'old complete'),
                               (current/'accepted'/conflict[:2]/conflict, b'new complete'),
                               (old/'rejected'/'cc'/'retained.bin', b'rejected')):
                path.parent.mkdir(parents=True, exist_ok=True); path.write_bytes(data)
                if 'accepted' in path.parts and old in path.parents:
                    path.chmod(0o600)
            with (patch('armport.sr_verify_fn.parse_function_output', return_value=SimpleNamespace(status=0)),
                  patch('armport.sr_work_cache.shutil.disk_usage', return_value=SimpleNamespace(free=10*1024**3))):
                result = merge_function_cache(old, current, apply=True)
            self.assertEqual(result['merged_entries'], 1)
            self.assertEqual(result['retained_distinct_bytes'], 1)
            self.assertEqual((current/'accepted'/key[:2]/key).read_bytes(), b'complete')
            self.assertEqual((old/'accepted'/conflict[:2]/conflict).read_bytes(), b'old complete')
            self.assertEqual((current/'accepted'/conflict[:2]/conflict).read_bytes(), b'new complete')
            self.assertEqual((current/'rejected'/'cc'/'retained.bin').read_bytes(), b'rejected')
            with patch('armport.sr_verify_fn.parse_function_output', return_value=SimpleNamespace(status=1)):
                with self.assertRaisesRegex(ValueError, 'INCOMPLETE'):
                    merge_function_cache(old, current, apply=True)



if __name__ == '__main__':
    unittest.main()

import io
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
import sys
from unittest.mock import patch
from urllib.error import URLError

from tools.sr_adb_mcp_push_remote_apk import (
    RecoveringShell, append_command, source_stream, stream, validate_paths,
)


class ShellClient:
    def request(self, method, params):
        if len(params['arguments']['command'].encode()) >= 48 * 1024:
            raise ValueError('transport command budget exceeded')
        result = subprocess.run(['bash', '-c', params['arguments']['command']],
                                capture_output=True, text=True)
        return {'content':[{'type':'text','text':result.stdout}]}


class RemoteApkPushTests(unittest.TestCase):
    def test_ambiguous_timeout_before_and_after_append_and_publish_is_reconciled(self):
        for moment in ('before', 'after', 'publish'):
            with self.subTest(moment=moment), tempfile.TemporaryDirectory() as temporary:
                destination = str(Path(temporary)/'recovery.apk')
                class TimeoutClient(ShellClient):
                    failed = False
                    def request(self, method, params):
                        command = params['arguments']['command']
                        eligible = ('mv ' in command if moment == 'publish' else 'write-lock' in command)
                        if eligible and not self.failed:
                            self.failed = True
                            if moment != 'before': super().request(method, params)
                            raise URLError(TimeoutError('injected timeout'))
                        return super().request(method, params)
                payload = bytes(range(256))*300
                stats = {}
                stream(TimeoutClient(), io.BytesIO(payload), destination, len(payload),
                       client_factory=ShellClient, stats=stats)
                self.assertEqual(Path(destination).read_bytes(), payload)
                self.assertEqual(stats['recoveries'], 1)
                self.assertFalse(Path(destination+'.partial.write-lock').exists())

    def test_idempotent_append_rejects_partial_corrupt_and_locked_existing_bytes(self):
        with tempfile.TemporaryDirectory() as temporary:
            partial = Path(temporary)/'partial'
            chunk = b'new chunk'
            command = append_command(str(partial), 3, chunk)
            for suffix in (chunk[:2], b'bad chunk'):
                partial.write_bytes(b'old'+suffix)
                before = partial.read_bytes()
                self.assertNotIn('SR_APK_TRANSFER_OK', ShellClient().request('tools/call',
                    {'arguments': {'command': command}})['content'][0]['text'])
                self.assertEqual(partial.read_bytes(), before)
            partial.write_bytes(b'old')
            lock = Path(str(partial)+'.write-lock'); lock.mkdir()
            self.assertNotIn('SR_APK_TRANSFER_OK', ShellClient().request('tools/call',
                {'arguments': {'command': command}})['content'][0]['text'])
            self.assertTrue(lock.is_dir())
            self.assertEqual(partial.read_bytes(), b'old')

    def test_recovery_budget_is_global_and_session_refresh_is_bounded(self):
        class Broken:
            def request(self, *args): raise URLError('injected unavailable service')
        factories = []
        def broken_factory(): factories.append(1); return Broken()
        t = RecoveringShell(Broken(), broken_factory, budget=2)
        with self.assertRaisesRegex(ValueError, 'RECOVERY_EXHAUSTED'): t.output('true')
        self.assertEqual(len(factories), 2)
        refreshed = []
        def factory(): refreshed.append(1); return ShellClient()
        t = RecoveringShell(ShellClient(), factory, refresh_calls=2)
        for _ in range(5): self.assertEqual(t.output('echo OK'), 'OK')
        self.assertEqual(t.refreshes, 2)
        self.assertEqual(t.recoveries, 0)

    def test_canonical_source_and_private_device_destination_required(self):
        source = '/builder/apk/X0.apk'
        with patch.dict(os.environ, {'ARMPORT_WORKER_APK_DIR': '/builder/apk/'}):
            self.assertEqual(validate_paths(source, '/data/local/tmp/x0/X0.apk')[0], source)
            for origin, target in (('/tmp/X0.apk','/data/local/tmp/x0/X0.apk'),
                                   (source, '/sdcard/X0.apk'),
                                   (source, '/data/local/tmp/x0/../X0.apk')):
                with self.assertRaises(ValueError):
                    validate_paths(origin, target)

    def test_stream_preserves_arbitrary_binary_bytes_and_rejects_incomplete_input(self):
        with tempfile.TemporaryDirectory() as temporary:
            destination = str(Path(temporary)/"APK with 'quote.apk")
            payload = bytes(range(256))*400
            count, requests = stream(ShellClient(), io.BytesIO(payload), destination, len(payload))
            self.assertEqual(Path(destination).read_bytes(), payload)
            self.assertEqual(count, len(payload))
            self.assertGreater(requests, 1)
            with self.assertRaises(ValueError):
                stream(ShellClient(), io.BytesIO(payload), destination, len(payload))
            partial_target = str(Path(temporary)/'incomplete.apk')
            with self.assertRaisesRegex(ValueError, 'INCOMPLETE'):
                stream(ShellClient(), io.BytesIO(payload[:-1]), partial_target, len(payload))
            self.assertFalse(Path(partial_target).exists())
            self.assertEqual(Path(partial_target+'.partial').read_bytes(), payload[:-1])

    def test_resume_validates_prefix_including_partial_chunk_and_preserves_rejected_bytes(self):
        with tempfile.TemporaryDirectory() as temporary:
            destination = str(Path(temporary)/'resume.apk')
            partial = Path(destination+'.partial')
            payload = bytes(range(256))*5000
            partial.write_bytes(payload[:1024*1024+37])
            stream(ShellClient(), io.BytesIO(payload), destination, len(payload), resume=True)
            self.assertEqual(Path(destination).read_bytes(), payload)
            rejected = str(Path(temporary)/'rejected.apk')
            prefix = Path(rejected+'.partial')
            prefix.write_bytes(b'wrong')
            with self.assertRaisesRegex(ValueError, 'PREFIX_DIFFERS'):
                stream(ShellClient(), io.BytesIO(payload), rejected, len(payload), resume=True)
            self.assertEqual(prefix.read_bytes(), b'wrong')
            self.assertFalse(Path(rejected).exists())

    def test_source_process_is_reaped_on_transport_exception(self):
        command = [sys.executable, '-c', 'import os,time; print(os.getpid(),flush=True); time.sleep(60)']
        with self.assertRaisesRegex(ValueError, 'transport failed'):
            with source_stream(command) as reader:
                pid = int(reader.readline())
                raise ValueError('transport failed')
        self.assertFalse(Path('/proc', str(pid)).exists())


if __name__ == '__main__':
    unittest.main()

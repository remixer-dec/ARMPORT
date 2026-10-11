from pathlib import Path
import tempfile
import unittest

from tools.sr_live_regression_check import check


class LiveRegressionTests(unittest.TestCase):
    def fixture(self, root):
        rows = {
            'first-pid.txt':'91', 'observed-pid.txt':'91', 'checkpoint-pid.txt':'',
            'battle-confirmed-epoch.txt':'100', 'battle-end-epoch.txt':'161',
            'live-observation.txt':'observation=COMPLETE\nstop=DELIBERATE',
            'visual-confirmation.txt':'battle=VISUALLY_CONFIRMED\nsetup=castle_siege_25_per_side',
            'admission.txt':'primaryCpuAbi=arm64-v8a\ninstalled_apk=PASS\ninstalled_libraries=PASS',
            'logger-output.txt':'', 'timer-output.txt':'',
            'all-logcat.txt.1':'10-07 01:00:00.000 91 91 I armport-sr: NativeActivity guest onCreate returned\n',
            'all-logcat.txt':'10-07 01:00:01.000 91 94 I armport-sr: eglSwapBuffers succeeded\n',
        }
        for name, value in rows.items(): (root/name).write_text(value)
        for name in ('battle-start.png','battle-60s.png','quick-battle-2.png'):
            (root/name).write_bytes(b'\x89PNG\r\n\x1a\n')

    def test_complete_rolled_capture_and_first_process_required(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary); self.fixture(root)
            self.assertEqual(check(root)['decision'],'PASS')
            (root/'observed-pid.txt').write_text('92')
            self.assertIn('FIRST_PROCESS_EXITED',check(root)['reason_codes'])

    def test_startup_fatal_and_system_server_anr_fail(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary); self.fixture(root)
            with (root/'all-logcat.txt.1').open('a') as stream:
                stream.write('10-07 01:00:00.000 91 94 F libc: Fatal signal 7\n')
                stream.write('10-07 01:00:00.000 50 51 E ActivityManager: ANR in com.taleworlds.mbwarband\n')
            result=check(root)
            self.assertEqual(result['decision'],'FAIL')
            self.assertIn('FIRST_PID_FATAL',result['reason_codes'])
            self.assertIn('PACKAGE_ANR',result['reason_codes'])

    def test_too_short_or_exhausted_log_retention_fail(self):
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary); self.fixture(root)
            (root/'battle-end-epoch.txt').write_text('159')
            (root/'all-logcat.txt.8').write_text('')
            reasons=check(root)['reason_codes']
            self.assertIn('BATTLE_INTERVAL_TOO_SHORT',reasons)
            self.assertIn('CAPTURE_RETENTION_LIMIT',reasons)

from pathlib import Path
import tempfile
import unittest
import shlex
import subprocess
from tools.sr_live_capture import LogStream, logger_start_script


class LiveCaptureTests(unittest.TestCase):
    def test_variant_anr_is_bound_to_selected_package_and_first_pid(self):
        with tempfile.TemporaryDirectory() as d:
            c = LogStream(Path(d), 42, package='com.taleworlds.mbwarband.m1p')
            self.log(c, 'ANR in com.taleworlds.mbwarband', pid=500, tid=501, tag='ActivityManager:')
            self.log(c, 'PID: 42', pid=500, tid=501, tag='ActivityManager:')
            self.assertIsNone(c.reason)
            self.log(c, 'ANR in com.taleworlds.mbwarband.m1p', pid=500, tid=501, tag='ActivityManager:')
            self.log(c, 'PID: 42', pid=500, tid=501, tag='ActivityManager:')
            self.assertEqual(c.reason, 'FIRST_PID_ANR')
            c.finish(1)

    def test_audio_filters_are_literal_logcat_arguments_and_reject_shell_text(self):
        script=logger_start_script(1024,logcat_filters=('nv_native_app_glue:V','AudioTrack:V','*:S'))
        command=next(line for line in script.splitlines() if line.startswith('setsid '))
        outer=shlex.split(command); inner=outer[outer.index('-c')+1]
        args=shlex.split(inner.split(' > ',1)[0])
        self.assertIn('nv_native_app_glue:V',args)
        self.assertIn('AudioTrack:V',args)
        self.assertIn('*:S',args)
        for bad in ('tag:I; touch /tmp/x','$(id):I','tag:I other:V'):
            with self.assertRaisesRegex(ValueError,'INVALID_LOGCAT_FILTER'):
                logger_start_script(logcat_filters=(bad,))

    def test_generated_logger_preserves_nested_awk_program_and_real_sequence_bytes(self):
        command=next(line for line in logger_start_script().splitlines() if line.startswith('setsid '))
        args=shlex.split(command)
        inner=args[args.index('-c')+1]
        program=shlex.split(inner.split('awk ',1)[1])[4]
        result=subprocess.run(['awk','-v','limit=100',program],input=b'first\nsecond\n',capture_output=True,check=True)
        self.assertEqual(result.stdout,b'1\tfirst\n2\tsecond\n')

    def test_device_budget_retains_complete_prefix_and_explicit_loss_marker(self):
        for buffered in (False,True):
            with self.subTest(buffered=buffered), tempfile.TemporaryDirectory() as d:
                command=next(line for line in logger_start_script(20,buffered=buffered).splitlines() if line.startswith('setsid '))
                inner=shlex.split(command)[shlex.split(command).index('-c')+1]
                program=shlex.split(inner.split('awk ',1)[1])[4]
                self.assertEqual('fflush()' in program,not buffered)
                marker=Path(d)/'limit.txt'
                result=subprocess.run(['awk','-v','limit=20','-v',f'notice={marker}',program],
                                      input=b'first\nsecond\nthird\n',capture_output=True,check=True)
                self.assertEqual(result.stdout,b'1\tfirst\n2\tsecond\n')
                self.assertEqual(marker.read_text(),'CAPTURE_STORAGE_LIMIT\n')
                self.assertLessEqual(len(result.stdout),20)

    def log(self, capture, line, pid=42, tid=43, tag='armport-sr:'):
        number=capture.sequence+1
        capture.feed(f'{number}\t10-07 12:00:00.000 {pid} {tid} I {tag} {line}\n'.encode())

    def sample(self, capture, seq, ns, frames, committed=8192, high_water=8192):
        self.log(capture,f'SR-LIVE sample seq={seq} monotonic_ns={ns} committed_bytes={committed} committed_high_water_bytes={high_water} usable_bytes=4000 live_allocations=10 surfaces=1 overflow=0')
        self.log(capture,f'SR-LIVE frames seq={seq} monotonic_ns={ns} display=1 surface=2 calls={frames+1} frames={frames} failed=1')

    def test_fragmented_stream_has_exact_fps_and_preserves_full_history(self):
        with tempfile.TemporaryDirectory() as d:
            c=LogStream(Path(d),42)
            c.feed(b'1\t10-07 12:00:00.000 42 43 I armport-sr: NativeActivity guest onCreate ret')
            c.feed(b'urned\n')
            self.log(c,'eglSwapBuffers succeeded')
            self.sample(c,1,1_000_000_000,20)
            self.sample(c,2,2_000_000_000,80)
            self.sample(c,3,3_000_000_000,80,committed=4096)
            r=c.finish(2)
            self.assertEqual(r['decision'],'PASS')
            self.assertEqual(r['heap_committed_high_water_bytes'],8192)
            lines=(Path(d)/'frames.tsv').read_text().splitlines()
            self.assertTrue(lines[-2].endswith('\t60.000000'))
            self.assertTrue(lines[-1].endswith('\t0.000000'))
            self.assertEqual(len((Path(d)/'all-logcat.tsv').read_bytes().splitlines()),8)

    def test_sequence_gap_and_telemetry_reversal_fail_closed(self):
        for kind in ('collector','sample','clock','heap','missing_frames'):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as d:
                c=LogStream(Path(d),42)
                self.sample(c,1,1_000_000_000,20)
                with self.assertRaises(ValueError):
                    if kind=='collector': c.feed(b'99\tbroken\n')
                    elif kind=='sample': self.sample(c,3,2_000_000_000,30)
                    elif kind=='clock': self.sample(c,2,1_000_000_000,30)
                    elif kind=='heap': self.sample(c,2,2_000_000_000,30,high_water=4096)
                    else:
                        self.log(c,'SR-LIVE sample seq=2 monotonic_ns=2000000000 committed_bytes=8192 committed_high_water_bytes=8192 usable_bytes=4000 live_allocations=10 surfaces=1 overflow=0')
                        self.sample(c,3,3_000_000_000,40)
                c.finish(1)

    def test_anr_binding_resists_other_pids_and_interleaved_reporters(self):
        with tempfile.TemporaryDirectory() as d:
            c=LogStream(Path(d),42)
            self.log(c,'ANR in com.taleworlds.mbwarband',pid=500,tid=501,tag='ActivityManager:')
            self.log(c,'ANR in other.app',pid=500,tid=502,tag='ActivityManager:')
            self.log(c,'PID: 42',pid=500,tid=502,tag='ActivityManager:')
            self.log(c,'PID: 99',pid=500,tid=501,tag='ActivityManager:')
            self.assertIsNone(c.reason)
            self.log(c,'ANR in com.taleworlds.mbwarband',pid=500,tid=501,tag='ActivityManager:')
            self.log(c,'PID: 42',pid=500,tid=501,tag='ActivityManager:')
            self.assertEqual(c.reason,'FIRST_PID_ANR')
            c.finish(1)

    def test_fatal_is_bound_to_first_process_and_partial_tail_cannot_pass(self):
        with tempfile.TemporaryDirectory() as d:
            c=LogStream(Path(d),42)
            self.log(c,'SR-REPORT fatal code=8',pid=99)
            self.assertIsNone(c.reason)
            self.log(c,'SR-REPORT fatal code=8')
            self.assertEqual(c.reason,'FIRST_PID_FATAL')
            c.feed(b'3\tpartial')
            r=c.finish(1)
            self.assertIn('COLLECTOR_PARTIAL_RECORD',r['reason_codes'])

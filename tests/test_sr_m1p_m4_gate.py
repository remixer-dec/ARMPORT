import contextlib
from datetime import datetime, timezone
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest

from tools.sr_m1p_m4_gate import evaluate


class M1pM4ReviewTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.run = Path(self.temporary.name)
        self.capture = self.run/'hooked-m4-capture'
        self.capture.mkdir()
        self.start = datetime(2026, 10, 9, 2, 50, tzinfo=timezone.utc).timestamp()
        log = ('10-09 02:50:00.000 123 123 I armport-sr: SR-LIVE sample seq=1\n'
               '10-09 02:52:40.000 123 123 I armport-sr: SR-LIVE sample seq=161\n'
               '10-09 02:52:40.001 123 123 I SR-M1P: counters replace=3 chain=4 second=4 swap=5\n')
        (self.capture/'first-pid-logcat.txt').write_text(log)
        raw = log.encode()
        (self.capture/'all-logcat.tsv').write_bytes(raw)
        (self.capture/'log-sha256.txt').write_text(hashlib.sha256(raw).hexdigest())
        (self.capture/'first-pid.txt').write_text('123\n')
        self.report = dict(decision='PASS', metric_duration_seconds=160, first_pid=123)
        self.review = dict(battle_start_confirmed=True, battle_end_confirmed=True,
                           default_siege_25_per_side=True, battle_start_epoch=self.start+20,
                           battle_end_epoch=self.start+100, battle_seconds=80,
                           battle_start_image='start.png', battle_end_image='end.png')
        for name in ('start.png', 'end.png'):
            (self.run/name).write_bytes(b'\x89PNG\r\n\x1a\n')

    def check(self):
        (self.capture/'capture-report.json').write_text(json.dumps(self.report))
        (self.run/'m4-visual-review.json').write_text(json.dumps(self.review))
        output = self.run/'review-gate.json'
        with contextlib.redirect_stdout(io.StringIO()):
            result = evaluate(self.run, output)
        return result, json.loads(output.read_text())

    def test_late_visual_review_accepts_completed_capture_without_overwriting_failed_gate(self):
        failed = self.run/'hooked-m4-gate.json'
        failed.write_text('preserved STOP')
        result, report = self.check()
        self.assertEqual(result, 0)
        self.assertEqual(report['battle_seconds'], 80)
        self.assertEqual(failed.read_text(), 'preserved STOP')
        with self.assertRaisesRegex(ValueError, 'NEW_GATE_OUTPUT_REQUIRED'):
            evaluate(self.run, self.run/'review-gate.json')

    def test_review_after_process_capture_is_rejected(self):
        self.review.update(battle_end_epoch=self.start+200, battle_seconds=180)
        result, report = self.check()
        self.assertEqual(result, 2)
        self.assertIn('M4_SCENE_UNPROVED', report['reasons'])

    def test_claimed_duration_cannot_replace_observed_interval(self):
        self.review.update(battle_end_epoch=self.start+40, battle_seconds=80)
        result, report = self.check()
        self.assertEqual(result, 2)
        self.assertIn('M4_SCENE_UNPROVED', report['reasons'])

    def test_replaced_capture_bytes_and_wrong_first_process_fail_closed(self):
        (self.capture/'all-logcat.tsv').write_bytes(b'replaced')
        self.report['first_pid'] = 456
        result, report = self.check()
        self.assertEqual(result, 2)
        self.assertIn('M4_CAPTURE_FAILED', report['reasons'])

import hashlib
import json
from pathlib import Path
import tempfile
import unittest

from armport.sr_boundary import load_boundary_ledger
from armport.sr_framebuffer import analyze_capture, parse_call


LEDGER = Path('armport-workspace/configs/sr-boundary-ledger-v1.json')


def line(symbol, guest, *, sequence=1, host=None, result=0, status=None):
    if host is None:
        host = list(guest)
        if symbol == 'glTexImage2D' and guest[-1]:
            host[-1] += 0x100000000
    probe = symbol in {'glBindFramebuffer', 'glFramebufferTexture2D', 'glTexImage2D'}
    return ('10-07 00:00:00.000 100 101 I armport-sr: SR-GL call seq=%d image=libMBExpMobile.so window=0000000100000000 '
            'symbol=%s argc=%d guest=%s host=%s result_kind=%s result=%08x check_target=%08x check_status=%08x' % (
                sequence, symbol, len(guest), ','.join('%08x' % v for v in guest),
                ','.join('%016x' % v for v in host), 'int32' if symbol == 'eglMakeCurrent' else 'void',
                result, 0x8d40 if probe else 0, (status or 0x8cd5) if probe else 0))


class SrFramebufferTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.entries = {e['symbol']: e for e in load_boundary_ledger(LEDGER)['entries'] if e['kind'] == 'import'}

    def test_exact_native_arguments_and_pointer_relocation_reject_near_misses(self):
        guest = [0x0de1, 0xffffffff, 0x1907, 512, 256, 0, 0x1907, 0x8363, 600]
        row = parse_call(line('glTexImage2D', guest), self.entries)
        self.assertEqual(row['scalar_checks'], 8)
        self.assertEqual(row['pointer_checks'], 1)
        for index in (1, 3, 8):
            host = list(row['host']); host[index] ^= 1
            with self.assertRaisesRegex(ValueError, 'BOUNDARY_MISMATCH|RELOCATION_MISMATCH'):
                parse_call(line('glTexImage2D', guest, host=host), self.entries)
        with self.assertRaisesRegex(ValueError, 'FIELDS_DIFFER'):
            parse_call(line('glTexImage2D', guest)+' extra=0', self.entries)
        self.assertIsNone(parse_call('unrelated driver warning', self.entries))

    def test_framebuffer_file_completion_keeps_sequence_and_identity_gates(self):
        rows=[line('eglMakeCurrent',[1,2,2,3],host=[20,40,40,60],result=1),
              line('glBindTexture',[0xde1,7],sequence=2),
              line('glTexImage2D',[0xde1,0,0x1906,2048,2048,0,0x1906,0x1401,0],sequence=3),
              line('glBindFramebuffer',[0x8d40,9],sequence=4),
              line('glFramebufferTexture2D',[0x8d40,0x8ce0,0xde1,7,0],sequence=5,status=0x8cd6)]
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary); capture=root/'capture'; capture.mkdir()
            (capture/'all-logcat.tsv').write_text('')
            (capture/'log-sha256.txt').write_text(hashlib.sha256(b'').hexdigest())
            (capture/'capture-report.json').write_text(json.dumps(dict(decision='PASS',build_id='test',first_pid=100,collector_records=0)))
            def publish(lines,**changes):
                raw='\n'.join(lines)+'\n'; (capture/'gl-file.tsv').write_text(raw)
                status=dict(state='COMPLETE',reason='NONE',pid=100,rows=len(lines),attempted=len(lines),bytes=len(raw.encode()),budget=96*1024**2)
                status.update(changes)
                boundary=dict(decision='PASS',build_id='test',native_status=status,raw_bytes=len(raw.encode()),raw_sha256=hashlib.sha256(raw.encode()).hexdigest())
                (capture/'gl-file-boundary.json').write_text(json.dumps(boundary))
            publish(rows)
            report=analyze_capture(capture,LEDGER,root/'ok','test')
            self.assertEqual(report['decision'],'PASS'); self.assertEqual(report['calls'],5)
            for i,change in enumerate((dict(state='OPEN'),dict(reason='WRITE_FAILED'),dict(attempted=6),dict(pid=101))):
                publish(rows,**change)
                with self.assertRaisesRegex(ValueError,'GL_FILE_NOT_ADMITTED'):
                    analyze_capture(capture,LEDGER,root/('bad'+str(i)),'test')
            publish([*rows[:-1],rows[-1].replace('seq=5','seq=6')])
            self.assertIn('GL_SEQUENCE_GAP',analyze_capture(capture,LEDGER,root/'gap','test')['reason_counts'])
            publish(rows); (capture/'gl-file.tsv').write_text('tampered\n')
            with self.assertRaisesRegex(ValueError,'ARTIFACT_BOUNDARY_MISMATCH'):
                analyze_capture(capture,LEDGER,root/'tampered','test')

    def test_context_sequence_and_status_evidence_do_not_promote_environment_gap(self):
        rows = [line('eglMakeCurrent', [1, 2, 2, 3], host=[20, 40, 40, 60], result=1),
                line('glBindTexture', [0x0de1, 7], sequence=2),
                line('glTexImage2D', [0x0de1, 0, 0x1907, 512, 256, 0, 0x1907, 0x8363, 0], sequence=3),
                line('glBindFramebuffer', [0x8d40, 9], sequence=4, status=0x8cd7),
                line('glFramebufferTexture2D', [0x8d40, 0x8ce0, 0x0de1, 7, 0], sequence=5, status=0x8cd6)]
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary); capture = root/'capture'; capture.mkdir()
            path = capture/'all-logcat.tsv'
            def publish(lines):
                path.write_text(''.join('%d\t%s\n' % (i, v) for i, v in enumerate(lines, 1)))
                (capture/'log-sha256.txt').write_text(hashlib.sha256(path.read_bytes()).hexdigest()+'\n')
                (capture/'capture-report.json').write_text(json.dumps(dict(
                    decision='PASS', build_id='test', first_pid=100, collector_records=len(lines))))
            publish(rows)
            report = analyze_capture(capture, LEDGER, root/'ok', 'test')
            self.assertEqual(report['decision'], 'PASS')
            self.assertEqual(report['classification'], 'REFERENCE_PENDING')
            self.assertEqual(report['exact_pc_promotion'], 0)
            self.assertIsNone(report['live_pc_denominator'])
            self.assertEqual(report['first_incomplete_states'][-1]['attachments'][0]['storage']['internal_format'], 0x1907)
            for name, changed, reason in (
                    ('gap', [*rows[:-1], rows[-1].replace('seq=5', 'seq=6')], 'GL_SEQUENCE_GAP'),
                    ('context', rows[1:], 'GL_SEQUENCE_GAP'),
                    ('no_context', [rows[0].replace('result=00000001','result=00000000'), *rows[1:]], 'GL_CONTEXT_UNBOUND'),
                    ('pid', [rows[0].replace('100 101', '102 101'), *rows[1:]], 'GL_SEQUENCE_GAP')):
                publish(changed)
                rejected = analyze_capture(capture, LEDGER, root/name, 'test')
                self.assertEqual(rejected['decision'], 'FAIL')
                self.assertIn(reason, rejected['reason_counts'])
            with self.assertRaisesRegex(ValueError, 'NOT_ADMITTED'):
                analyze_capture(capture, LEDGER, root/'build', 'other')
            path.write_text(path.read_text()+'tampered\n')
            with self.assertRaisesRegex(ValueError, 'ARTIFACT_BOUNDARY_MISMATCH'):
                analyze_capture(capture, LEDGER, root/'tampered', 'test')

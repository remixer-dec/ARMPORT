import json
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

from armport.errors import InputError
from armport.sr_pipeline import Pipeline, evaluate_gate, restart
from armport.sr_pipeline_recovery import gate_evidence, synchronize


class PipelineRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.directory = self.root / 'demo'
        self.directory.mkdir()
        self.run = self.root / 'runs' / 'existing'
        self.run.mkdir(parents=True)
        stages = [dict(id='construct', family='construct', command=[sys.executable, '-c', 'pass']),
                  dict(id='plan', dir_of='construct', after=['construct'],
                       command=[sys.executable, 'tools/sr_fp_status_qualify.py', '--config',
                                '{dir}/qualification-config.json', '--gate', 'affected-plan'],
                       gate={'json': [dict(file='{dir}/gates/affected-plan.json', field='decision', **{'in': ['PASS']})]}),
                  dict(id='admission', dir_of='construct', after=['construct', 'plan'],
                       command=[sys.executable, 'tools/sr_fp_status_qualify.py', '--gate', 'static-admission'])]
        self.write(self.directory / 'pipeline.json', dict(schema='sr_pipeline_v1', id='demo',
                   repo=str(self.root), runs_root=str(self.root / 'runs'), stages=stages))
        self.pipeline = Pipeline(self.directory)
        self.state = self.pipeline.load_state()
        self.state['stages']['construct'].update(status='passed', dir=str(self.run))
        self.write(self.run / 'qualification-status.json', dict(decision='RUNNING',
                   completed=['affected-plan'], current_stage='affected-plan'))
        self.write(self.run / 'affected-plan/pilot-summary.json', dict(decision='READY'))

    def tearDown(self):
        self.temp.cleanup()

    def write(self, path, value):
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(value))

    def test_full_mode_completion_recovers_existing_gate_without_new_receipt(self):
        gate = evaluate_gate(self.pipeline, self.pipeline.by_id['plan'], self.state, self.run, 0)
        self.assertEqual(gate['decision'], 'PASS')
        self.assertFalse((self.run / 'gates').exists())
        self.write(self.run / 'affected-plan/pilot-summary.json', dict(decision='STOP'))
        self.assertEqual(evaluate_gate(self.pipeline, self.pipeline.by_id['plan'],
                                      self.state, self.run, 0)['decision'], 'FAIL')

    def test_explicit_failed_receipt_is_never_overridden_by_canonical_state(self):
        self.write(self.run / 'gates/affected-plan.json', dict(decision='FAIL'))
        self.assertEqual(evaluate_gate(self.pipeline, self.pipeline.by_id['plan'],
                                      self.state, self.run, 0)['decision'], 'FAIL')

    def test_restart_retains_constructed_namespace_and_prior_history(self):
        self.state['stages']['plan'].update(status='failed', dir=str(self.run),
            attempts=[dict(dir=str(self.run), started_at='2026-11-07T01:00:00Z', gate={'decision': 'FAIL'})])
        self.pipeline.save_state(self.state)
        self.assertEqual(restart(self.directory, 'plan'), ['plan', 'admission'])
        restored = self.pipeline.load_state()
        self.assertEqual(restored['stages']['construct']['dir'], str(self.run))
        self.assertEqual(restored['stages']['construct']['status'], 'passed')
        self.assertEqual(len(restored['stages']['plan']['attempts']), 1)
        self.assertEqual(list((self.root / 'runs').iterdir()), [self.run])

    def test_recovery_uses_current_gate_context_and_ignores_old_100_percent(self):
        import hashlib
        config = self.run / 'qualification-config.json'
        config.write_text('{}')
        self.state['qualification_attachment'] = dict(run=str(self.run), pid=123,
            process_start=44, configuration=hashlib.sha256(config.read_bytes()).hexdigest(),
            mapping={'affected-plan': 'plan', 'static-admission': 'admission'}, terminal='admission')
        self.write(self.run / 'qualification-progress-context.json', dict(completed_stages=1,
                   task='static-admission; cache stats', stage_started_at=time.monotonic()))
        self.write(self.run / 'qualification-child-progress.json', dict(completed_stages=0,
                   stage_started_at=1, event=dict(phase='old completed phase', progress=100)))
        with patch('armport.sr_pipeline_recovery.process_start', return_value=44):
            self.assertTrue(synchronize(self.pipeline, self.state))
        self.assertEqual(self.state['current_stage'], 'admission')
        self.assertEqual(self.state['stages']['plan']['status'], 'passed')
        self.assertNotIn('started_at', self.state['stages']['plan']['attempts'][-1])
        progress = json.loads((self.directory / 'progress-event.json').read_text())['event']
        self.assertEqual(progress['progress'], 0)
        self.assertNotIn('old completed', progress['phase'])

    def test_recovery_rejects_changed_configuration_and_incomplete_exact_pc(self):
        self.write(self.run / 'qualification-status.json', dict(completed=['static-admission']))
        self.write(self.run / 'static-admission.json', dict(decision='READY',
                   exact_pc=dict(numerator=8, denominator=9)))
        with self.assertRaises(InputError):
            gate_evidence(self.run, 'static-admission')
        self.write(self.run / 'qualification-config.json', {})
        self.state['qualification_attachment'] = dict(run=str(self.run), configuration='different')
        with self.assertRaisesRegex(InputError, 'configuration changed'):
            synchronize(self.pipeline, self.state)

    def test_failed_gate_stops_recovery_and_keeps_the_completed_prefix(self):
        import hashlib
        config = self.run / 'qualification-config.json'
        config.write_text('{}')
        self.state['qualification_attachment'] = dict(active=True, run=str(self.run),
            pid=123, process_start=44, configuration=hashlib.sha256(config.read_bytes()).hexdigest(),
            mapping={'affected-plan': 'plan', 'static-admission': 'admission'}, terminal='admission')
        self.write(self.run / 'qualification-status.json', dict(decision='STOP',
            completed=['affected-plan'], failed_gate='static-admission', current_stage='static-admission'))
        with patch('armport.sr_pipeline_recovery.process_start', return_value=44):
            self.assertFalse(synchronize(self.pipeline, self.state))
        self.assertEqual(self.state['status'], 'failed')
        self.assertFalse(self.state['qualification_attachment']['active'])
        self.assertEqual(self.state['stages']['plan']['status'], 'passed')
        self.assertEqual(self.state['stages']['admission']['status'], 'failed')

    def test_shared_graph_requires_own_target_and_all_coverage_before_canary(self):
        graph = json.loads((Path(__file__).resolve().parents[1] /
            'src/armport/sr_pipeline_graphs/sr-product.json').read_text())
        stages = {item['id']: item for item in graph['stages']}
        self.assertEqual(stages['opt-coverage']['after'], ['opt-construct', 'opt-target.{item.key}'])
        self.assertIn('opt-coverage', stages['opt-canary-forward']['after'])


if __name__ == '__main__':
    unittest.main()

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from armport.workflow_progress import WorkflowProgress
from armport.progress_reporting import ProgressReporter


class WorkflowProgressTests(unittest.TestCase):
    def test_phase_eta_survives_nested_workflows_and_parent_heartbeat(self):
        events = []
        class Response:
            status = 200
            def close(self): pass
        def opener(request, **kwargs):
            if request.data:
                events.append(json.loads(request.data))
            return Response()
        reporter = ProgressReporter(server='http://logger.invalid', opener=opener)
        with tempfile.TemporaryDirectory() as directory, patch.dict('os.environ', {}, clear=True):
            root = Path(directory)
            parent = WorkflowProgress(root/'parent.json', campaign='pipeline',
                stages=('survey','translation'), aggregate_progress=True, reporter=reporter)
            with parent.stage('survey'):
                child = WorkflowProgress(root/'child.json', campaign='survey',
                    stages=('decode','census'), aggregate_progress=True,
                    eta_scope='phase', reporter=reporter)
                with child.stage('decode'):
                    reporter.report(phase='discovery', progress=49.99, eta=7)
                    self.assertEqual(events[-1]['eta'], 7)
                    reporter.report(parent._latest(), _heartbeat=True,
                                    _context_path=str(parent.path))
                    self.assertLessEqual(events[-1]['eta'], 7)
                    with WorkflowProgress(root/'leaf.json', campaign='leaf',
                            stages=('work',), reporter=reporter).stage('work'):
                        reporter.report(phase='new discovery pass', progress=49.99)
                        self.assertEqual(events[-1]['eta'], 0)

    def workflow(self,directory):
        self.events=[]
        owner=self
        class Reporter:
            def report(self,**event):owner.events.append(event);return True
        return WorkflowProgress(Path(directory)/'progress.json',campaign='O2',
            stages=('build','install'),reporter=Reporter())

    def test_success_automatically_advances_and_publishes_final_completion(self):
        with tempfile.TemporaryDirectory() as directory:
            progress=self.workflow(directory)
            with progress.stage('build'):pass
            self.assertEqual(json.loads(progress.path.read_text())['completed_stages'],1)
            with progress.stage('install'):pass
            state=json.loads(progress.path.read_text())
            self.assertEqual(state['completed_stages'],state['total_stages'])
            self.assertEqual(self.events[-1]['progress'],100)
            self.assertEqual(self.events[-1]['eta'],0)

    def test_failure_stops_and_never_advances_to_later_stage(self):
        with tempfile.TemporaryDirectory() as directory:
            progress=self.workflow(directory)
            with self.assertRaises(RuntimeError):
                with progress.stage('build'):raise RuntimeError('gate failed')
            self.assertEqual(progress.completed,0)
            self.assertIn('FAILED',self.events[-1]['phase'])
            with self.assertRaises(ValueError):
                with progress.stage('install'):pass

    def test_nested_weighted_workflows_publish_one_monotonic_parent_bar(self):
        events=[]
        class Response:
            status=200
            def close(self):pass
        def opener(request,**kwargs):
            if request.data:events.append(json.loads(request.data))
            return Response()
        reporter=ProgressReporter(server='http://logger.invalid',opener=opener)
        with tempfile.TemporaryDirectory() as directory, patch.dict('os.environ',{},clear=True):
            root=Path(directory)
            parent=WorkflowProgress(root/'parent.json',campaign='APK pipeline',
                stages=('construction','qualification'),reporter=reporter,aggregate_progress=True)
            with parent.stage('construction'):
                child=WorkflowProgress(root/'child.json',campaign='construct',
                    stages=('first','second','determinism'),weights=(2,2,1),
                    reporter=reporter,aggregate_progress=True)
                for stage in child.stages:
                    with child.stage(stage):
                        reporter.report_work(phase='functions',completed=5,total=10)
                        self.assertEqual(events[-1]['stage'],stage)
                        self.assertEqual(events[-1]['phase'],'functions')
                        # The enclosing heartbeat sees the mapped child event.
                        latest=parent._latest()
                        self.assertGreater(latest['progress'],0)
                        reporter.report(latest,_heartbeat=True,_context_path=str(parent.path))
                self.assertAlmostEqual(events[-1]['progress'],50)
            with parent.stage('qualification'):
                reporter.report_work(phase='exact PCs checked',completed=3,total=10)
            percentages=[event['progress'] for event in events]
            self.assertEqual(percentages,sorted(percentages))
            self.assertEqual(set(event['script_name'] for event in events),{'APK pipeline'})
            self.assertEqual(percentages[-1],100)

    def test_failure_preserves_measured_work_without_completing_interval(self):
        with tempfile.TemporaryDirectory() as directory, patch.dict('os.environ',{},clear=True):
            reporter=ProgressReporter(server='http://offline.invalid',opener=lambda *a,**k:None)
            progress=WorkflowProgress(Path(directory)/'progress.json',campaign='build',
                stages=('compile','package'),aggregate_progress=True,reporter=reporter)
            with self.assertRaises(RuntimeError):
                with progress.stage('compile'):
                    reporter.report(progress=40,phase='objects')
                    raise RuntimeError('failed')
            event=progress._latest()
            self.assertEqual(event['progress'],40)
            self.assertIn('FAILED',event['phase'])
            self.assertEqual(progress.completed,0)

    def test_stage_runner_initializes_and_resumes_aggregate_parent(self):
        from tools.sr_live_stage_run import main
        with tempfile.TemporaryDirectory() as directory, patch.dict('os.environ',
                {'ARMPORT_PROGRESS_CONTEXT':'','LOG_SERVER':'disabled'}):
            state=Path(directory)/'progress.json'
            with patch('sys.argv',['stage','--state',str(state),'--init-campaign','APK',
                                   '--declare-stage','qualify','--declare-stage','build']):main()
            before=json.loads(state.read_text())
            self.assertTrue(before['aggregate_progress'])
            with patch('sys.argv',['stage','--state',str(state),'--stage','qualify','--','fake-build']), \
                    patch('tools.sr_live_stage_run.subprocess.run') as run:main()
            run.assert_called_once_with(['fake-build'],check=True)
            after=json.loads(state.read_text())
            self.assertEqual(after['completed_stages'],1)
            self.assertEqual(after['progress_base'],.5)
            self.assertTrue(after['aggregate_progress'])

    def test_mod_cohort_failure_retains_completed_sources_in_parent_bar(self):
        from tools.sr_mod_cohort_build import construct
        events=[]
        class Response:
            status=200
            def close(self):pass
        def opener(request,**kwargs):
            if request.data:events.append(json.loads(request.data))
            return Response()
        reporter=ProgressReporter(server='http://logger.invalid',opener=opener)
        def build(folder,source,**kwargs):
            reporter.report(phase='source lowering',progress=40)
            if source=='second.cpp':raise RuntimeError('construction rejected')
        with tempfile.TemporaryDirectory() as directory, patch.dict('os.environ',{},clear=True):
            root=Path(directory);plan=root/'plan.json';output=root/'objects'
            plan.write_text(json.dumps(dict(builtin_sources=['first.cpp','second.cpp'],required_mods=2,
                registrations=[dict(source=name,status='REQUIRED') for name in ('first.cpp','second.cpp')])))
            with patch('tools.sr_mod_cohort_build.build',side_effect=build), \
                    patch('armport.workflow_progress.ProgressReporter',return_value=reporter):
                with self.assertRaisesRegex(RuntimeError,'rejected'):construct(plan,output)
            result=json.loads((output/'construction-report.json').read_text())
            self.assertEqual(result['constructed'],['first.cpp'])
            self.assertEqual(result['decision'],'STOP')
            self.assertEqual(events[-1]['progress'],70)
            self.assertEqual(events[-1]['eta'],0)
            self.assertLess(max(e['progress'] for e in events),100)

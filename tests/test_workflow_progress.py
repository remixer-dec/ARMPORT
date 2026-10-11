import json
import tempfile
import unittest
from pathlib import Path

from armport.workflow_progress import WorkflowProgress


class WorkflowProgressTests(unittest.TestCase):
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

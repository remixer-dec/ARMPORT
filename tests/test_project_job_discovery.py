import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from armport.project_jobs import ProjectJobController
from armport.project_service import ProjectWorkspace


class ProjectJobDiscoveryTests(unittest.TestCase):
    def test_generated_function_payload_is_not_walked_but_nested_jobs_are_found(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            emission = root / 'projects/game/runs/run/emission/library'
            payload = emission / 'functions'
            payload.mkdir(parents=True)
            (emission / 'emit-summary.json').write_text('{}')
            job = root / 'custom/nested/run/armport-job.json'
            job.parent.mkdir(parents=True)
            job.write_text(json.dumps(dict(job_id='legacy', status='succeeded')))
            (job.parent / 'summary.json').write_text('{}')
            scandir = os.scandir
            visited = []
            def checked(path):
                visited.append(Path(path))
                self.assertNotEqual(Path(path), payload)
                return scandir(path)
            with patch('os.scandir', side_effect=checked):
                controller = ProjectJobController(root)
                self.assertEqual([item['job_id'] for item in controller.jobs_snapshot()['jobs']], ['legacy'])
                self.assertIn(job.parent, ProjectWorkspace(root)._run_directories())
                controller.shutdown()
            self.assertNotIn(payload, visited)

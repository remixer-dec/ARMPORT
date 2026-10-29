import json
from pathlib import Path
import tempfile
import threading
import unittest

from tools.sr_function_progress_bridge import bridge, snapshot


class ProgressBridgeTests(unittest.TestCase):
    def test_completed_shards_are_diagnostics_and_parent_failure_controls_finish(self):
        root=Path('/example/run')
        records={root/'shards/f00001/pilot-summary.json':{'decision':'PASS'},
                 root/'shards/f00002/pilot-summary.json':{'decision':'FAIL'},
                 Path('/unrelated/pilot-summary.json'):{'decision':'PASS'}}
        self.assertEqual(snapshot(root,records,300),(1,None))
        records[root/'pilot-summary.json']={'decision':'FAIL','functions_completed':0}
        self.assertEqual(snapshot(root,records,300),(0,'FAIL'))

    def test_new_run_directory_and_final_summary_arrive_without_polling(self):
        # The bridge publishes nothing before the first measured progress, so
        # the writer cannot wait for a report; it creates the run once the
        # bridge is running. A bridge that never sees the summary fails the
        # test instead of blocking the suite.
        with tempfile.TemporaryDirectory() as temporary:
            root=Path(temporary)/'run'
            events=[]
            class Reporter:
                def report(self,**event):
                    events.append(event); return True
            failures=[]
            def run_bridge():
                try: bridge([root],1,Reporter())
                except Exception as error: failures.append(error)
            watcher=threading.Thread(target=run_bridge,daemon=True); watcher.start()
            watcher.join(0.3)
            root.mkdir()
            (root/'pilot-summary.json').write_text(json.dumps(
                {'decision':'PASS','functions_completed':1,'functions_planned':1}))
            watcher.join(10)
            self.assertFalse(watcher.is_alive(), 'bridge did not observe the final summary')
            self.assertEqual(failures, [])
            self.assertEqual(events[-1]['progress'],100)
            self.assertEqual(events[-1]['phase'],'run complete; canonical gate pending')

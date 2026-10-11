"""Automatic diagnostic progress for sequential workflows and their children.

Stage counts describe workflow completion, never accepted translation evidence.
"""
import json
import os
import threading
import time
from contextlib import contextmanager
from pathlib import Path

from .progress_reporting import ProgressReporter


class WorkflowProgress:
    def __init__(self, path, *, campaign, stages, completed=0, reporter=None):
        self.path = Path(path).resolve()
        self.campaign = campaign
        self.stages = tuple(stages)
        if not self.stages or len(set(self.stages)) != len(self.stages) or not 0 <= completed <= len(self.stages):
            raise ValueError('invalid workflow stage plan')
        self.completed = completed
        self.reporter = reporter or ProgressReporter(script_name=campaign)
        self.event_path = self.path.with_name(self.path.stem + '-event.json')

    def _write(self, task):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        context = dict(campaign=self.campaign, task=task, completed_stages=self.completed,
            total_stages=len(self.stages), stage_started_at=time.monotonic(),
            stages=self.stages, event_path=str(self.event_path))
        temporary=self.path.with_suffix('.tmp')
        temporary.write_text(json.dumps(context,indent=2)+'\n')
        temporary.replace(self.path)

    @contextmanager
    def stage(self, name):
        if self.completed >= len(self.stages) or name != self.stages[self.completed]:
            raise ValueError('workflow stage is out of order')
        previous=os.environ.get('ARMPORT_PROGRESS_CONTEXT')
        os.environ['ARMPORT_PROGRESS_CONTEXT']=str(self.path)
        self._write(name)
        stop=threading.Event()
        def heartbeat():
            while not stop.wait(15):
                event=dict(phase='running',progress=0)
                try:
                    snapshot=json.loads(self.event_path.read_text())
                    if snapshot['completed_stages']==self.completed:
                        event=dict(snapshot['event'])
                        eta=event.get('eta',event.get('eta_seconds'))
                        if eta is not None:
                            event['eta']=max(0,float(eta)-(time.monotonic()-snapshot['at']))
                except (OSError,ValueError,KeyError):
                    pass
                event['_heartbeat']=True
                self.reporter.report(event)
        self.reporter.report(phase='running',progress=0)
        thread=threading.Thread(target=heartbeat,daemon=True);thread.start()
        try:
            yield
        except BaseException:
            stop.set();thread.join(timeout=2)
            self.reporter.report(phase='FAILED; workflow stopped',progress=0)
            raise
        else:
            stop.set();thread.join(timeout=2)
            self.completed+=1
            self._write('Complete' if self.completed==len(self.stages) else 'Awaiting '+self.stages[self.completed])
            self.reporter.report(phase='complete' if self.completed==len(self.stages) else 'stage complete',
                progress=100 if self.completed==len(self.stages) else 0,eta=0)
        finally:
            if previous is None:os.environ.pop('ARMPORT_PROGRESS_CONTEXT',None)
            else:os.environ['ARMPORT_PROGRESS_CONTEXT']=previous

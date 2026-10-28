"""Automatic diagnostic progress for sequential workflows and their children.

Stage counts describe workflow completion, never accepted translation evidence.
"""
import json
import math
import os
import threading
import time
from contextlib import contextmanager
from pathlib import Path

from .io import write_json
from .progress_reporting import ProgressReporter


class WorkflowProgress:
    def __init__(self, path, *, campaign, stages, completed=0, reporter=None,
                 aggregate_progress=False, weights=None, eta_scope=None):
        self.path = Path(path).resolve()
        self.campaign = campaign
        self.stages = tuple(stages)
        if not self.stages or len(set(self.stages)) != len(self.stages) or not 0 <= completed <= len(self.stages):
            raise ValueError('invalid workflow stage plan')
        self.completed = completed
        self.weights = tuple(weights) if weights is not None else (1,) * len(self.stages)
        if (len(self.weights) != len(self.stages) or
                any(not math.isfinite(w) or w <= 0 for w in self.weights)):
            raise ValueError('invalid workflow weights')
        self.aggregate_progress = aggregate_progress
        if eta_scope not in (None, 'phase', 'workflow'):
            raise ValueError('invalid ETA scope')
        self.eta_scope = eta_scope
        self.started_at = time.monotonic()
        self.initial_progress = sum(self.weights[:completed]) / sum(self.weights)
        self.parent_context = None
        self.reporter = reporter or ProgressReporter(script_name=campaign)
        self.event_path = self.path.with_name(self.path.stem + '-event.json')

    def _write(self, task):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        context = dict(campaign=self.campaign, task=task, completed_stages=self.completed,
            total_stages=len(self.stages), stage_started_at=time.monotonic(),
            campaign_started_at=self.started_at, initial_progress=self.initial_progress,
            aggregate_progress=self.aggregate_progress, weights=self.weights,
            progress_base=sum(self.weights[:self.completed]) / sum(self.weights),
            progress_span=(self.weights[self.completed] / sum(self.weights)
                           if self.completed < len(self.stages) else 0),
            stages=self.stages, event_path=str(self.event_path),
            eta_scope=self.eta_scope or (self.parent_context or {}).get('eta_scope', 'workflow'),
            parent_context=self.parent_context)
        write_json(self.path, context)

    def _latest(self, *, require_event=False):
        try:
            context = json.loads(self.path.read_text())
            snapshot = json.loads(self.event_path.read_text())
            if (snapshot['completed_stages'] == self.completed and
                    snapshot.get('stage_started_at') == context['stage_started_at']):
                event = dict(snapshot['event'])
                eta = event.get('eta', event.get('eta_seconds'))
                if eta is not None:
                    event['eta'] = max(0, float(eta) - (time.monotonic() - snapshot['at']))
                return event
        except (OSError, ValueError, KeyError, TypeError):
            pass
        if require_event:
            return None
        return dict(phase='running; rate pending', progress=0)

    @contextmanager
    def stage(self, name):
        if self.completed >= len(self.stages) or name != self.stages[self.completed]:
            raise ValueError('workflow stage is out of order')
        previous=os.environ.get('ARMPORT_PROGRESS_CONTEXT')
        if previous and Path(previous).resolve() != self.path:
            try:
                self.parent_context = json.loads(Path(previous).read_text())
            except (OSError, ValueError, TypeError):
                self.parent_context = None
        os.environ['ARMPORT_PROGRESS_CONTEXT']=str(self.path)
        self._write(name)
        stop=threading.Event()
        def heartbeat():
            while not stop.wait(15):
                event=self._latest(require_event=True)
                if event is None:
                    continue
                event['_heartbeat']=True
                self.reporter.report(event,_context_path=str(self.path))
        thread=threading.Thread(target=heartbeat,daemon=True);thread.start()
        try:
            yield
        except BaseException:
            stop.set();thread.join(timeout=2)
            event=self._latest()
            event.update(phase='FAILED; workflow stopped: '+str(event.get('phase','')),
                         cpus_active=0, eta=0)
            self.reporter.report(**event,_context_path=str(self.path))
            raise
        else:
            stop.set();thread.join(timeout=2)
            # Complete the current interval before advancing its position.
            # Publishing 100% after incrementing would double-count a stage.
            self.reporter.report(phase='complete',progress=100,eta=0,cpus_active=0,
                                 _context_path=str(self.path))
            self.completed+=1
            self._write('Complete' if self.completed==len(self.stages) else 'Awaiting '+self.stages[self.completed])
        finally:
            if previous is None:os.environ.pop('ARMPORT_PROGRESS_CONTEXT',None)
            else:os.environ['ARMPORT_PROGRESS_CONTEXT']=previous

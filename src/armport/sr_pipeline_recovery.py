"""Recover canonical qualification stages inside their existing pipeline.

The source process remains the only executor. Recovery binds that process and
its immutable configuration, checks completed gate evidence, and restores the
individual pipeline rows. It does not manufacture campaign evidence.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import signal
import time
from datetime import datetime, timezone

from .errors import InputError


def process_start(pid):
    try:
        fields = Path('/proc/%d/stat' % pid).read_text().rsplit(')', 1)[1].split()
        return None if fields[0] == 'Z' else int(fields[19])
    except (OSError, IndexError, ValueError):
        return None


def qualification_command(stage):
    return any(Path(arg).name == 'sr_fp_status_qualify.py' for arg in stage['argv'])


def stage_map(pipeline):
    stages, owners, terminal = {}, set(), None
    for stage in pipeline.stages:
        if not qualification_command(stage):
            continue
        argv = stage['argv']
        owners.add(pipeline.dir_owner(stage['id']))
        if '--gate' in argv:
            stages[pipeline.expand_vars(argv[argv.index('--gate') + 1])] = stage['id']
        elif '--through' in argv and argv[argv.index('--through') + 1] == 'campaign':
            terminal = stage['id']
    if len(owners) != 1 or not stages or terminal is None:
        raise InputError('SR_PIPELINE_RECOVERY: expected one canonical qualification family')
    return stages, owners.pop(), terminal


def gate_evidence(run, label):
    from .sr_pipeline import _read_json
    state = _read_json(run / 'qualification-status.json')
    if label not in state.get('completed', ()) or state.get('failed_gate') == label:
        raise InputError('SR_PIPELINE_RECOVERY: canonical gate is not complete: ' + label)
    if label.startswith('b2-'):
        path, accepted = run / 'b2' / label[3:] / 'sr-b2-summary.json', 'PASS'
    elif label.startswith('target-'):
        path, accepted = run / 'target' / label[7:] / 'link-summary.json', 'PASS'
    elif label.startswith('coverage-'):
        path, accepted = run / 'coverage' / label[9:] / 'coverage-summary.json', 'PASS'
    elif label == 'affected-plan':
        path, accepted = run / label / 'pilot-summary.json', 'READY'
    elif label == 'static-admission':
        path, accepted = run / 'static-admission.json', 'READY'
    elif label.endswith('-gate'):
        path, accepted = run / (label + '.json'), 'PASS'
    else:
        path, accepted = run / label / 'pilot-summary.json', 'PASS'
    evidence = _read_json(path)
    if evidence.get('decision') != accepted:
        raise InputError('SR_PIPELINE_RECOVERY: gate evidence did not pass: ' + label)
    if label.endswith('-gate') or label == 'static-admission':
        exact = evidence.get('exact_pc', {})
        if (type(exact.get('denominator')) is not int or exact['denominator'] <= 0
                or exact.get('numerator') != exact['denominator']):
            raise InputError('SR_PIPELINE_RECOVERY: exact-PC gate is incomplete: ' + label)
        if label.endswith('replay-gate') and evidence.get('fresh_replay') != 'PASS':
            raise InputError('SR_PIPELINE_RECOVERY: fresh replay did not pass: ' + label)
    return dict(decision='PASS', detail='canonical ' + label + ' PASS')


def canonical_gate_fallback(stage, directory, path):
    """Full-mode and per-gate mode publish equivalent canonical decisions."""
    if not qualification_command(stage) or '--gate' not in stage['argv']:
        return None
    label = stage['argv'][stage['argv'].index('--gate') + 1]
    if path != directory / 'gates' / (label + '.json'):
        return None
    try:
        return gate_evidence(directory, label)
    except (OSError, ValueError, InputError):
        return None


def attach(directory, run, pid):
    from .sr_pipeline import Pipeline, _now, _read_json, evaluate_gate
    pipeline = Pipeline(directory)
    run = run.resolve()
    config_path = run / 'qualification-config.json'
    config = _read_json(config_path)
    source = _read_json(run / 'qualification-status.json')
    mapping, owner, terminal = stage_map(pipeline)
    names = [item['name'] for item in config['libraries']]
    expected = {kind + name for name in names for kind in ('b2-', 'target-', 'coverage-')}
    expected |= {'affected-plan', 'static-admission'} | {
        phase + '-' + step for phase in ('canary', 'campaign')
        for step in ('forward', 'forward-gate', 'replay', 'replay-gate')}
    if set(mapping) != expected or not set(source.get('completed', ())) <= expected:
        raise InputError('SR_PIPELINE_RECOVERY: canonical stages differ from the pipeline')
    start = process_start(pid)
    command = Path('/proc/%d/cmdline' % pid).read_bytes().decode().split('\0')
    if (start is None or not any(Path(arg).name == 'sr_fp_status_qualify.py' for arg in command)
            or '--config' not in command
            or Path(command[command.index('--config') + 1]).resolve() != config_path):
        raise InputError('SR_PIPELINE_RECOVERY: process is not executing this qualification')
    group = os.getpgid(pid)
    with pipeline.lock():
        state = pipeline.load_state()
        gate = evaluate_gate(pipeline, pipeline.by_id[owner], state, run, None)
        if gate['decision'] != 'PASS':
            raise InputError('SR_PIPELINE_RECOVERY: construction has not passed')
        for label in source.get('completed', ()):
            gate_evidence(run, label)
        for sid in pipeline.dependents(owner):
            record = state['stages'][sid]
            record.update(status='pending')
            record.pop('current', None)
            record.pop('dir', None)
        record = state['stages'][owner]
        record.update(status='passed', dir=str(run))
        record['attempts'].append(dict(attempt=len(record['attempts']) + 1,
            dir=str(run), recovered=True, gate=gate,
            result='Recovered canonical construction; earlier timings unavailable'))
        state['qualification_attachment'] = dict(active=True, run=str(run), pid=pid,
            process_start=start, process_group=group, group_start=process_start(group),
            configuration=hashlib.sha256(config_path.read_bytes()).hexdigest(),
            mapping=mapping, owner=owner, terminal=terminal, attached_at=_now())
        state.update(status='idle', stop_reason=None)
        pipeline.save_state(state)


def _started_at(context):
    value = context.get('stage_started_at')
    if not isinstance(value, (int, float)) or not 0 < value <= time.monotonic():
        return None
    return datetime.fromtimestamp(time.time() - time.monotonic() + value,
                                 timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def synchronize(pipeline, state):
    from .sr_pipeline import _now, _read_json, _write_json, evaluate_gate
    binding = state['qualification_attachment']
    run = Path(binding['run'])
    if hashlib.sha256((run / 'qualification-config.json').read_bytes()).hexdigest() != binding['configuration']:
        raise InputError('SR_PIPELINE_RECOVERY: attached qualification configuration changed')
    source = _read_json(run / 'qualification-status.json')
    completed = set(source.get('completed', ()))
    mapping = binding['mapping']
    if not completed <= mapping.keys():
        raise InputError('SR_PIPELINE_RECOVERY: unexpected canonical stage')
    for label, sid in mapping.items():
        record = state['stages'][sid]
        if label not in completed:
            if record['status'] == 'passed':
                raise InputError('SR_PIPELINE_RECOVERY: completed canonical gate disappeared')
            continue
        if record['status'] == 'passed':
            continue
        gate = gate_evidence(run, label)
        attempt = record.pop('current', None) or dict(attempt=len(record['attempts']) + 1,
            dir=str(run), recovered=True, log=str(run / (label + '.log')))
        if attempt.get('started_at'):
            attempt.update(ended_at=_now(), timing_observed=True)
        attempt.update(gate=gate, result=gate['detail'])
        record['attempts'].append(attempt)
        record.update(status='passed', dir=str(run))
    try:
        context = _read_json(run / 'qualification-progress-context.json')
        snapshot = _read_json(run / 'qualification-child-progress.json')
    except (OSError, ValueError, InputError):
        context, snapshot = {}, {}
    label = source.get('current_stage')
    if context.get('completed_stages') == len(completed):
        label = str(context.get('task', '')).split(';', 1)[0] or label
    if source.get('decision') == 'STOP':
        label = source.get('failed_gate') or label
    sid = mapping.get(label)
    if source.get('decision') == 'PASS':
        if completed != mapping.keys() or source.get('through') != 'campaign':
            raise InputError('SR_PIPELINE_RECOVERY: incomplete terminal campaign result')
        record = state['stages'][binding['terminal']]
        gate = evaluate_gate(pipeline, pipeline.by_id[binding['terminal']], state, run, None)
        if gate['decision'] != 'PASS':
            raise InputError('SR_PIPELINE_RECOVERY: final qualification gate failed')
        if record['status'] != 'passed':
            record['attempts'].append(dict(attempt=len(record['attempts']) + 1,
                dir=str(run), recovered=True, gate=gate, result='Canonical campaign qualification PASS'))
        record.update(status='passed', dir=str(run))
        binding['active'] = False
        state.update(status='idle', current_stage=None, stop_reason='qualification complete; later stages pending')
        return False
    alive = process_start(binding['pid']) == binding['process_start']
    if source.get('decision') == 'STOP' or not alive:
        if sid:
            record = state['stages'][sid]
            attempt = record.pop('current', None) or dict(attempt=len(record['attempts']) + 1,
                dir=str(run), recovered=True, log=str(run / (label + '.log')))
            decision = 'FAIL' if source.get('decision') == 'STOP' else 'INTERRUPTED'
            attempt.update(ended_at=_now(), gate=dict(decision=decision,
                detail='canonical gate stopped' if decision == 'FAIL' else 'qualification process exited'))
            record['attempts'].append(attempt)
            record.update(status='failed' if decision == 'FAIL' else 'interrupted', dir=str(run))
        binding['active'] = False
        state.update(status='failed' if source.get('decision') == 'STOP' else 'stopped',
                     current_stage=None, stop_reason='qualification stopped at ' + str(label))
        return False
    state.update(status='running', current_stage=sid)
    if sid and label not in completed:
        record = state['stages'][sid]
        if record['status'] != 'running':
            attempt = dict(attempt=len(record['attempts']) + 1, dir=str(run),
                           log=str(run / (label + '.log')), recovered=True)
            started = _started_at(context)
            if started:
                attempt.update(started_at=started, timing_observed=True)
            record.update(status='running', dir=str(run), current=attempt)
        fresh = (snapshot.get('completed_stages') == len(completed)
                 and snapshot.get('stage_started_at') == context.get('stage_started_at')
                 and isinstance(snapshot.get('event'), dict))
        event = dict(snapshot['event']) if fresh else dict(
            phase='initializing; phase counter not yet reported', progress=0)
        _write_json(pipeline.directory / 'progress-event.json', dict(event=event))
    return True


def supervise_attachment(pipeline, state, reporter, stopping):
    from .sr_pipeline import _acquire, _release, _now
    binding = state['qualification_attachment']
    config = json.loads((Path(binding['run']) / 'qualification-config.json').read_text())
    resources = _acquire(pipeline, ['device:' + config['endpoint']], binding['terminal'])
    if isinstance(resources, str):
        raise InputError('SR_PIPELINE_RECOVERY: ' + resources)
    try:
        while synchronize(pipeline, state):
            pipeline.save_state(state)
            # The already running executor owns remote qualification reporting.
            # A second heartbeat using this pipeline's larger denominator makes
            # the remote overall bar alternate between incompatible scopes.
            # Keep its reporting enabled and update individual pipeline rows
            # here, without publishing a competing overall percentage.
            if stopping.requested:
                if (process_start(binding['pid']) == binding['process_start']
                        and process_start(binding['process_group']) == binding['group_start']):
                    os.killpg(binding['process_group'], signal.SIGTERM)
                # The executor owns checkpoint publication; wait for its exit.
                while process_start(binding['pid']) == binding['process_start']:
                    time.sleep(0.5)
                synchronize(pipeline, state)
                break
            stopping.sleep(1)
    except (OSError, ValueError, InputError) as error:
        binding['active'] = False
        sid = state.get('current_stage')
        if sid:
            record = state['stages'][sid]
            attempt = record.pop('current', {})
            attempt.update(ended_at=_now(), gate=dict(decision='FAIL', detail=str(error)))
            record['attempts'].append(attempt)
            record['status'] = 'failed'
        state.update(status='failed', stop_reason=str(error), current_stage=None)
        raise
    finally:
        _release(resources)
        state['supervisor']['ended_at'] = _now()
        pipeline.save_state(state)
    return state['status']

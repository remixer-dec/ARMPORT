#!/usr/bin/env python3
"""Capture one predeclared normalized route; owner testimony is independent.

The worker schedules gestures. The host freezes on a monotonic deadline and
never polls the device during the observation window. Scene attestations are
collected separately; capture integrity alone does not establish scene parity.
"""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import time

from armport.progress_reporting import ProgressReporter
from armport.sr_gl_reference import analyze_gl_resources, inspect_gl_diagnostic
from armport.sr_replay_payloads import materialize_payloads
from armport.sr_trace import inspect_trace, load_trace_plan
from sr_reference_control import Client, pull_rejected_gl, pull_trace, start_reference, stop_reference


def write(path, value):
    path.write_text(json.dumps(value, ensure_ascii=False, indent=2)+'\n')


def normalized_actions(script, display):
    width, height = display['width'], display['height']
    if type(width) is not int or type(height) is not int or min(width, height) <= 0:
        raise ValueError('INVALID_DISPLAY')
    actions = []
    duration = 0
    for source in script['actions']:
        action = dict(source)
        if action['type'] not in {'mark', 'swipe', 'tap', 'back'}:
            raise ValueError('UNSUPPORTED_ACTION')
        delay = action['delay_ms']
        if type(delay) is not int or not 0 <= delay <= 600000:
            raise ValueError('INVALID_DELAY')
        duration += delay
        if action['type'] == 'swipe':
            hold = action['duration_ms']
            if type(hold) is not int or not 1 <= hold <= 60000:
                raise ValueError('INVALID_DURATION')
            duration += hold
        for key in ('x', 'x1', 'x2', 'y', 'y1', 'y2'):
            if key in action:
                value = action[key]
                if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value) or not 0 <= value < 1:
                    raise ValueError('INVALID_NORMALIZED_COORDINATE')
                action[key] = int(value * (width if key.startswith('x') else height))
        actions.append(action)
    seconds = script['seconds']
    if isinstance(seconds, bool) or not isinstance(seconds, (int, float)) or not math.isfinite(seconds) or not 0 < seconds <= 1200:
        raise ValueError('INVALID_WINDOW')
    if duration / 1000 + 2 > seconds or len(actions) > 256:
        raise ValueError('ROUTE_EXCEEDS_WINDOW')
    return actions


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--endpoint', required=True)
    parser.add_argument('--plan', required=True, type=Path)
    parser.add_argument('--script', required=True, type=Path)
    parser.add_argument('--output-dir', required=True, type=Path)
    parser.add_argument('--gl', action='store_true')
    args = parser.parse_args()
    root = args.output_dir
    root.mkdir(parents=True, exist_ok=False)
    reporter = ProgressReporter(script_name='FASTPATH VERIFY V1')
    client = Client(args.endpoint, os.environ['ARMPORT_TOKEN'])
    session = None
    try:
        script = json.loads(args.script.read_text())
        plan = load_trace_plan(args.plan)
        caps = client.request('GET', '/v1/sr-reference/capabilities')
        write(root/'capabilities.json', caps)
        for key in ('accessibility_ready', 'post_payload_collection', 'async_session_control', 'stop_preserves_capture_and_exits_game'):
            if caps.get(key) is not True:
                raise ValueError('CAPABILITY_MISSING:'+key)
        if caps.get('game_exit_verification') != 'authenticated_pid_absence' or (args.gl and caps.get('gl_diagnostic_collection') is not True):
            raise ValueError('CAPABILITY_MISSING:capture_exit')
        actions = normalized_actions(script, caps['landscape_display'])
        write(root/'route.json', dict(script=script, rendered_actions=actions, gl_enabled=args.gl,
                                     scene_admission='PENDING_OWNER', promotion='NONE'))
        reporter.report(stage='V1 '+script['scenario'], phase='One launch; fixed automatic route', progress=5, cpus_active=1)
        session = start_reference(client, script['scenario'], gl_diagnostics=args.gl)
        write(root/'running.json', session)
        began = time.monotonic()
        print('RUNNING '+script['scenario']+' fixed_window='+str(script['seconds'])+'s', flush=True)
        try:
            trace = session.get('trace') or {}
            if trace.get('capture_errors') or trace.get('full') or trace.get('paused'):
                raise ValueError('START_CAPTURE_GATE_FAILED')
            if actions:
                replay = client.request('POST', '/v1/sr-reference/replay', dict(session_id=session['session_id'], actions=actions))
                write(root/'replay.json', replay)
            checkpoints = list(script.get('checkpoints', []))
            last_report = -15
            while True:
                elapsed = time.monotonic()-began
                while checkpoints and elapsed >= checkpoints[0]['at_seconds']:
                    print('SCENE_CHECK '+checkpoints.pop(0)['scene'], flush=True)
                if elapsed >= script['seconds']:
                    break
                if elapsed-last_report >= 15:
                    reporter.report(stage='V1 '+script['scenario'], phase='Automatic route; owner scene checks; no device polling',
                                    progress=10+65*elapsed/script['seconds'], cpus_active=1)
                    last_report = elapsed
                time.sleep(min(.2, script['seconds']-elapsed))
        finally:
            stop_sent = time.monotonic()
            stopped = stop_reference(client, session['session_id'])
            write(root/'stopped.json', stopped)
            write(root/'timing.json', dict(window_seconds=script['seconds'], elapsed_to_stop=stop_sent-began,
                                          stop_lateness_seconds=max(0,stop_sent-began-script['seconds']),
                                          owner_replies_affect_timing=False))
        trace = stopped.get('trace') or {}
        gl = stopped.get('gl_diagnostics') or {}
        if (stopped.get('game_process_ended') is not True or trace.get('capture_errors') or trace.get('full') or
                trace.get('paused') is not True or stopped.get('actions_completed', 0) != len(actions) or
                (args.gl and (gl.get('complete') is not True or gl.get('capture_errors') != 0))):
            if args.gl and stopped.get('game_process_ended') is True and (gl.get('capture_errors') or gl.get('complete') is not True):
                pull_rejected_gl(client, session['session_id'], root/'reference.rejected.gl')
            raise ValueError('CAPTURE_FINALIZATION_FAILED')
        reporter.report(stage='V1 '+script['scenario'], phase='Retaining finalized traces and payloads', progress=80, cpus_active=1)
        name = script['scenario']
        pull_trace(client, session['session_id'], root/(name+'.trace'))
        pull_trace(client, session['session_id'], root/(name+'.payloads.raw'), payloads=True)
        inspection = inspect_trace(root/(name+'.trace'), plan)
        if inspection['capture_errors']:
            raise ValueError('TRACE_CAPTURE_ERRORS')
        payload = materialize_payloads(root/(name+'.payloads.raw'), plan, root/(name+'.trace'), root/(name+'.payloads.json'))
        report = dict(decision='PASS', trace=inspection, payload=payload, scene_admission='PENDING_OWNER', promotion='NONE')
        if args.gl:
            pull_trace(client, session['session_id'], root/'reference.gl', gl_diagnostics=True)
            report['gl'] = inspect_gl_diagnostic(root/'reference.gl', plan)
            report['resources'] = analyze_gl_resources(root/'reference.gl', plan, root/'analysis', retain_calls=False)
            if report['resources']['decision'] != 'PASS':
                report['decision'] = 'STOP'
        write(root/'inspection.json', report)
        boundary = {}
        for file in (root/(name+'.trace'), root/(name+'.payloads.raw'), root/'reference.gl'):
            if file.exists():
                digest = hashlib.sha256()
                with file.open('rb') as source:
                    for chunk in iter(lambda: source.read(262144), b''):
                        digest.update(chunk)
                boundary[file.name] = dict(bytes=file.stat().st_size, sha256=digest.hexdigest())
        write(root/'artifact-boundary.json', boundary)
        reporter.report(stage='V1 '+name, phase=report['decision']+' capture integrity; scene testimony pending', progress=100, cpus_active=0)
        print('CAPTURE '+report['decision']+' calls='+str(inspection['calls'])+' errors='+str(inspection['capture_errors'])+
              ' fps='+str(round(inspection['reference_fps'],2))+' scene=PENDING_OWNER', flush=True)
        return 0 if report['decision']=='PASS' else 2
    except Exception as error:
        write(root/'stop.json', dict(decision='STOP', reason=str(error)[:700], promotion='NONE'))
        reporter.report(stage='V1 capture gate', phase='STOP '+str(error)[:180], progress=0, cpus_active=0)
        print('STOP '+str(error), flush=True)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())

#!/usr/bin/env python3
"""Bounded owner-observed ARM32 GL capture without device status polling.

The owner confirmation is supplied as a local JSON file while the game runs.
The worker performs authenticated startup/finalization; observation waits only
on the local confirmation file. No automatic navigation or second launch.
"""
import argparse
import json
import os
from pathlib import Path
import time

from armport.progress_reporting import ProgressReporter
from armport.sr_gl_reference import inspect_gl_diagnostic, analyze_gl_resources
from armport.sr_trace import inspect_trace, load_trace_plan
from armport.sr_replay_payloads import materialize_payloads
from sr_reference_control import Client, start_reference, stop_reference, pull_trace


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--endpoint', required=True)
    p.add_argument('--plan', required=True, type=Path)
    p.add_argument('--output', required=True, type=Path)
    p.add_argument('--confirmation', required=True, type=Path)
    a = p.parse_args()
    a.output.mkdir(parents=True, exist_ok=False)
    if a.confirmation.exists():
        raise ValueError('fresh owner confirmation required')
    client = Client(a.endpoint, os.environ['ARMPORT_TOKEN'])
    reporter = ProgressReporter(script_name='FASTPATH VERIFY V1')
    plan = load_trace_plan(a.plan)
    declared = dict(scenario='M3-M4-GL-owner-observed', maximum_seconds=180,
                    confirmed_battle_seconds=15, gl_budget_bytes=67108864,
                    route='owner enters default Quick Battle',
                    settings=dict(side_a='Swadia', side_b='Vaegirs', map='Крестьянский дом',
                                  type='Захват', troops_per_side=25),
                    promotion='NONE', scene_gate='owner confirms battle and defaults')
    (a.output/'plan.json').write_text(json.dumps(declared, ensure_ascii=False, indent=2)+'\n')
    session = None
    try:
        reporter.report(stage='V1 ARM32 framebuffer', phase='Launching once; owner verifies scenes', progress=10, cpus_active=1)
        session = start_reference(client, declared['scenario'], gl_diagnostics=True)
        (a.output/'running.json').write_text(json.dumps(session, indent=2)+'\n')
        print('RUNNING: enter default Quick Battle; owner scene confirmation required', flush=True)
        began = time.monotonic()
        deadline = began + declared['maximum_seconds']
        confirmation = None
        last_report = 0
        try:
            trace = session.get('trace') or {}
            if session.get('state') != 'running' or trace.get('capture_errors') or trace.get('full') or trace.get('paused'):
                raise ValueError('START_CAPTURE_GATE_FAILED')
            while time.monotonic() < deadline:
                if confirmation is None and a.confirmation.exists():
                    confirmation = json.loads(a.confirmation.read_text())
                    if confirmation.get('battle_visible') is not True or confirmation.get('defaults_confirmed') is not True:
                        break
                    # Retain owner testimony separately from GL machine evidence.
                    (a.output/'owner-scene.json').write_text(json.dumps(confirmation, ensure_ascii=False, indent=2)+'\n')
                    client.request('POST', '/v1/sr-reference/replay', dict(session_id=session['session_id'],
                                   actions=[dict(type='mark', value=4, delay_ms=0)]))
                    deadline = min(deadline, time.monotonic()+declared['confirmed_battle_seconds'])
                    print('OWNER CONFIRMED BATTLE: retaining 15 seconds before intentional stop', flush=True)
                if time.monotonic()-last_report >= 15:
                    reporter.report(stage='V1 ARM32 framebuffer', phase='Battle confirmed; bounded capture' if confirmation else 'Waiting for owner battle confirmation; no device polling',
                                    progress=min(75, 20+(time.monotonic()-began)/180*55), cpus_active=1)
                    last_report = time.monotonic()
                time.sleep(min(0.5, max(0, deadline-time.monotonic())))
        finally:
            stopped = stop_reference(client, session['session_id'])
            (a.output/'stopped.json').write_text(json.dumps(stopped, indent=2)+'\n')
        gl = stopped.get('gl_diagnostics') or {}
        trace = stopped.get('trace') or {}
        if (stopped.get('game_process_ended') is not True or trace.get('capture_errors') or trace.get('full') or
                trace.get('paused') is not True or gl.get('complete') is not True or gl.get('capture_errors') != 0):
            raise ValueError('CAPTURE_FINALIZATION_FAILED')
        reporter.report(stage='V1 ARM32 framebuffer', phase='Retaining finalized evidence', progress=80, cpus_active=1)
        sid = session['session_id']
        pull_trace(client, sid, a.output/'reference.trace')
        pull_trace(client, sid, a.output/'reference.payloads.raw', payloads=True)
        pull_trace(client, sid, a.output/'reference.gl', gl_diagnostics=True)
        inspection = inspect_trace(a.output/'reference.trace', plan)
        if inspection['capture_errors']:
            raise ValueError('TRACE_CAPTURE_ERRORS')
        payload = materialize_payloads(a.output/'reference.payloads.raw', plan, a.output/'reference.trace', a.output/'reference.payloads.json')
        gl = inspect_gl_diagnostic(a.output/'reference.gl', plan)
        (a.output/'inspection.json').write_text(json.dumps(dict(trace=inspection, payload=payload, gl=gl), indent=2)+'\n')
        resources = analyze_gl_resources(a.output/'reference.gl', plan, a.output/'analysis')
        scene = bool(confirmation and confirmation.get('battle_visible') is True and confirmation.get('defaults_confirmed') is True)
        gate = dict(decision='PASS' if scene and resources['decision']=='PASS' else 'STOP',
                    scene_confirmed=scene, resource_decision=resources['decision'], reason_counts=resources['reason_counts'],
                    asset_parity='NOT_VERIFIED', classification='REFERENCE_ONLY', promotion='NONE')
        (a.output/'capture-gate.json').write_text(json.dumps(gate, indent=2)+'\n')
        reporter.report(stage='V1 ARM32 framebuffer', phase=gate['decision']+'; owner scene='+str(scene)+'; reference only, L2 OPEN', progress=100, cpus_active=0)
        print(f"CAPTURE {gate['decision']} scene={scene} gl_calls={gl['calls']} candidates={resources['resource_candidates']} attached={resources['attached_candidates']} statuses={resources['status_counts']}", flush=True)
        return 0 if gate['decision']=='PASS' else 2
    except Exception as error:
        (a.output/'stop.json').write_text(json.dumps(dict(decision='STOP', reason=str(error)[:600], promotion='NONE'), indent=2)+'\n')
        reporter.report(stage='V1 ARM32 framebuffer', phase='STOP '+str(error)[:160], progress=0, cpus_active=0)
        print('STOP '+str(error), flush=True)
        return 2


if __name__ == '__main__':
    raise SystemExit(main())

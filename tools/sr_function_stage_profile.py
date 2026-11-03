#!/usr/bin/env python3
"""Profile a frozen pilot without changing its gates or publishing acceptance.

Input is the retained argv of sr_function_pilot_run.py. Use an existing frozen
canary plan, not a cohort selected from successful execution results.
"""
from __future__ import annotations

import argparse
import cProfile
import importlib.util
import json
import os
from pathlib import Path
import signal
import subprocess
import sys
import time

from armport.io import write_json
from armport.progress_reporting import ProgressReporter
from armport.sr_b3_pipeline import cgroup_memory

_original_pilot = None
_cpu_samples = 0


def profiled_pilot(args, state):
    # initialize_shard installs its inherited context in the actual callable's
    # globals; forward it to the original CLI module before invoking it.
    if '_inherited_pilot_context' in globals():
        _original_pilot.__globals__['_inherited_pilot_context'] = globals()['_inherited_pilot_context']
    if args.function_workers != 1 or args.start >= _cpu_samples:
        return _original_pilot(args,state)
    profile = cProfile.Profile()
    try:
        return profile.runcall(_original_pilot,args,state)
    finally:
        args.output_dir.mkdir(parents=True,exist_ok=True)
        profile.dump_stats(str(args.output_dir/'cpu-profile.pstats'))


def driver(command, samples):
    global _original_pilot, _cpu_samples
    argv = json.loads(command.read_text())
    script = Path(argv[1]).resolve()
    spec = importlib.util.spec_from_file_location('sr_profiled_pilot',script)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    _original_pilot, _cpu_samples = module.run_pilot, samples
    module.run_pilot = profiled_pilot
    sys.argv = [str(script),*argv[2:]]
    return module.main()


def process_memory(parent):
    rows = []
    try:
        children = Path(f'/proc/{parent}/task/{parent}/children').read_text().split()
    except OSError:
        children = []
    for pid in [str(parent),*children]:
        try:
            values = {}
            for line in Path(f'/proc/{pid}/smaps_rollup').read_text().splitlines():
                key = line.split(':')[0]
                if key in ('Pss','Private_Dirty'): values[key] = int(line.split()[1])*1024
            values['role'] = 'parent' if pid == str(parent) else 'worker'
            rows.append(values)
        except (OSError,ValueError):
            pass
    return rows


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--command',type=Path,required=True)
    parser.add_argument('--output',type=Path)
    parser.add_argument('--plan',type=Path)
    parser.add_argument('--function-workers',type=int,default=8)
    parser.add_argument('--remote-workers',type=int,default=8)
    parser.add_argument('--cpu-samples',type=int,default=8)
    parser.add_argument('--driver',action='store_true',help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.driver:
        return driver(args.command,args.cpu_samples)
    if args.output is None or args.plan is None:
        parser.error('--output and --plan are required')
    argv = json.loads(args.command.read_text())
    if (not isinstance(argv,list) or len(argv)<2 or Path(argv[1]).name!='sr_function_pilot_run.py'
            or any(not isinstance(value,str) for value in argv)):
        parser.error('expected retained pilot argv')
    if args.output.exists(): parser.error('output namespace must be new')
    if not 1<=args.function_workers<=64 or not 1<=args.remote_workers<=64 or not 0<=args.cpu_samples<=64:
        parser.error('worker/sample limits are invalid')
    args.output.mkdir(parents=True)
    def setting(flag,value):
        if flag in argv: argv[argv.index(flag)+1] = str(value)
        else: argv.extend((flag,str(value)))
    for flag,value in (('--pilot',args.plan.resolve()),('--cohort-mode','pilot'),
            ('--function-workers',args.function_workers),('--workers',args.remote_workers),
            ('--execution-pass','performance-canary'),('-o',args.output.resolve()/'pilot'),
            ('--cache-read-policy','fresh')):
        setting(flag,value)
    command = args.output/'command.json'
    write_json(command,argv)
    reporter = ProgressReporter(script_name='sr-function-stage-profile')
    reporter.report(phase='load frozen pilot and profile host preparation',progress=0)
    started = time.monotonic()
    samples = []
    low_memory_samples = 0
    memory_stop = False
    interrupted = False
    with (args.output/'pilot.log').open('w') as log:
        process = subprocess.Popen([sys.executable,str(Path(__file__).resolve()),
            '--driver','--command',str(command.resolve()),'--cpu-samples',str(args.cpu_samples)],
            stdout=log,stderr=subprocess.STDOUT)
        try:
            while process.poll() is None:
                memory = process_memory(process.pid)
                cgroup = cgroup_memory()
                free = None if cgroup is None else cgroup[1]-cgroup[0]
                samples.append(dict(seconds=round(time.monotonic()-started,2),
                    pss_bytes=sum(row.get('Pss',0) for row in memory),
                    parent_private_bytes=sum(row.get('Private_Dirty',0) for row in memory if row['role']=='parent'),
                    worker_private_bytes=sum(row.get('Private_Dirty',0) for row in memory if row['role']=='worker'),
                    processes=len(memory),headroom_bytes=free))
                low_memory_samples = low_memory_samples+1 if free is not None and free<2*1024**3 else 0
                if low_memory_samples>=2 and not memory_stop:
                    memory_stop = True
                    process.send_signal(signal.SIGTERM)
                time.sleep(10)
        except BaseException:
            interrupted = True
            process.send_signal(signal.SIGTERM)
            raise
        finally:
            process.wait()
            write_json(args.output/'memory-samples.json',samples)
            write_json(args.output/'profile-status.json',dict(diagnostic_only=True,
                promotion=0,exit_code=process.returncode,memory_stop=memory_stop,
                interrupted=interrupted,wall_seconds=round(time.monotonic()-started,2),
                peak_pss_bytes=max((s['pss_bytes'] for s in samples),default=0),
                minimum_headroom_bytes=min((s['headroom_bytes'] for s in samples if s['headroom_bytes'] is not None),default=None)))
    reporter.report(phase='performance sample complete' if process.returncode==0 else 'performance sample stopped',progress=100)
    print('performance_sample exit=%d seconds=%.1f memory_stop=%s promotion=0'%(
        process.returncode,time.monotonic()-started,memory_stop),flush=True)
    return process.returncode


if __name__=='__main__':
    raise SystemExit(main())

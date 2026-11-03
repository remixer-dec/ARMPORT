#!/usr/bin/env python3
"""Benchmark Android worker presets on the same frozen diagnostic slice.

Result AND complete-work cache reads are always bypassed. Static indexes are
loaded once; coverage/target/source/reverse execution is fresh in every round.
This is diagnostic timing, never a D-tier acceptance or an independent campaign.
"""
from __future__ import annotations

import copy
import json
import os
from pathlib import Path
import statistics
import time

from armport.errors import InputError
from armport.io import write_json
from armport.progress_reporting import ProgressReporter
try:
    from . import sr_function_pilot_run as pilot
except ImportError:
    import sr_function_pilot_run as pilot


def presets(raw):
    try:
        values = tuple(int(value) for value in raw.split(','))
    except ValueError as error:
        raise InputError('worker presets must be comma-separated integers') from error
    if not values or len(values) != len(set(values)) or any(value not in (1,2,4,6,8,10) for value in values):
        raise InputError('worker presets must be distinct supported counts: 1,2,4,6,8,10')
    return values


def diagnostic_pc_mass(context, ordinals):
    pcs = set()
    for ordinal in ordinals:
        record = context['pilot_records'][ordinal]
        candidate = context['candidates'][(record['library'],record['function_id'])]
        pcs.update((candidate.library,pc) for pc in candidate.exact_pc_values)
    return len(pcs)


def startup_failure(output: Path, name: str, failure: Exception):
    target = output/name
    if target.exists():
        raise InputError('terminal benchmark summary already exists; original bytes preserved')
    summary = dict(decision='FAIL',scope='diagnostic_benchmark_startup',cache_read_policy='fresh',
        rounds=[],failure=dict(stage='setup',error_type=type(failure).__name__,message=str(failure)),
        exact_pc_promotion=dict(numerator=0,denominator=None),guest_jobs_started=0)
    write_json(target,summary)
    print(f'sr-b3-benchmark=FAIL stage=setup reason={type(failure).__name__} guest_jobs=0 exact_PC_promotion=0')
    return 2


def benchmark(args):
    requested = presets(args.presets)
    if args.output_dir.exists() or not 1 <= args.repeats <= 5 or args.limit is None or not 1 <= args.limit <= 32:
        raise InputError('new namespace, 1..5 repeats and explicit diagnostic limit 1..32 required')
    if (not 0 <= args.start or (args.cache_max_mib is not None and args.cache_max_mib < 0)
            or args.cache_reserve_mib < 0):
        raise InputError('invalid sample/cache limits')
    args.cache_read_policy = 'fresh'
    args.preparation_workers = 1
    args.function_workers = max(args.function_workers,max(requested))
    args.workers = None
    cold_started = time.monotonic()
    context = pilot.load_pilot_context(args,os.environ[args.auth_token_env])
    cold_setup_seconds = time.monotonic()-cold_started
    client = context['client']
    if args.start+args.limit>len(context['pilot_records']):
        raise InputError('diagnostic benchmark slice exceeds frozen cohort')
    exact_pcs = diagnostic_pc_mass(context,range(args.start,args.start+args.limit))
    mode = getattr(args,'scheduler_mode','auto')
    if mode=='rolling' and client.capabilities.get('function_transport',{}).get('result_recovery_lease_version') != 1:
        raise InputError('rolling scheduler requires installed result-recovery leases')
    client.allow_rolling = mode!='window'
    scheduling = client._request_recoverable('GET','/v1/sr-worker/scheduling')
    original_count = scheduling['worker_count']
    rounds,excluded,restoration_error = [],[],None
    total = len(requested)*args.repeats
    started = time.monotonic()
    reporter = None if args.no_remote_progress else ProgressReporter(
        script_name='sr-function-worker-benchmark',server=args.progress_server)
    base = args.output_dir
    decision = 'PASS'
    previous_context = pilot._inherited_pilot_context
    original_reporter = pilot.ProgressReporter
    try:
        for repeat in range(args.repeats):
            # Alternate order to reduce a monotonic thermal/time bias.
            order = requested if repeat%2 == 0 else tuple(reversed(requested))
            for count in order:
                status = client._request_recoverable('GET','/v1/sr-worker/scheduling')
                if count > status['max_admissible_workers']:
                    excluded.append(dict(workers=count,repeat=repeat+1,reason='WORKER_ADMISSION_HEADROOM'))
                    continue
                applied = client._request_recoverable('POST','/v1/sr-worker/scheduling',dict(worker_count=count))
                client.capabilities = client._request_recoverable('GET','/v1/sr-function/capabilities')
                if applied['worker_count'] != count or client.max_concurrency != count:
                    raise InputError('worker scheduling/capability count binding differs')
                run_args = copy.copy(args)
                run_args.output_dir = base/f'workers-{count}-repeat-{repeat+1}'
                run_args.workers = count
                # Tag and weight nested function progress without another polling loop.
                round_index = len(rounds)+len(excluded)
                class RoundReporter:
                    def __init__(self,**kwargs):
                        pass
                    def report(self,event):
                        if reporter is not None:
                            event = dict(event)
                            event['stage'] = f'sr-b3-workers-{count} [{round_index+1}/{total}]'
                            event['total_progress_all_tasks'] = 100*(round_index+event.get('total_progress_all_tasks',0)/100)/total
                            return reporter.report(event)
                pilot.ProgressReporter = RoundReporter
                pilot._inherited_pilot_context = context
                state = dict(evidence=[],phase='setup')
                began = time.monotonic()
                if hasattr(client,'http_snapshot'):
                    client.http_snapshot(reset=True)
                code = pilot.run_pilot(run_args,state)
                summary = json.loads((run_args.output_dir/'pilot-summary.json').read_text())
                row = dict(workers=count,repeat=repeat+1,decision=summary['decision'],
                           wall_seconds=time.monotonic()-began,execution_seconds=summary['elapsed_seconds'],
                           functions=summary['functions_completed'],vectors=summary['vectors'],
                           cache_hits=summary['cache_hits'],scheduling=summary.get('scheduling',{}),
                           phase_timings=summary.get('phase_timings',{}),http_operations=summary.get('http_operations',{}))
                rounds.append(row)
                if code or summary['cache_hits'] or summary.get('cache_read_policy') != 'fresh':
                    decision = 'FAIL'
                    break
            if decision == 'FAIL':
                break  # First failed required comparison/coverage gate; no next preset.
    except (Exception,SystemExit) as failure:
        decision = 'FAIL'
        rounds.append(dict(decision='FAIL',error_type=type(failure).__name__,message=str(failure)))
    finally:
        pilot._inherited_pilot_context = previous_context
        pilot.ProgressReporter = original_reporter
        try:
            client._request_recoverable('POST','/v1/sr-worker/scheduling',dict(worker_count=original_count))
        except Exception as failure:
            restoration_error = f'{type(failure).__name__}: {failure}'
            decision = 'FAIL'
    medians = {str(count):statistics.median(row['execution_seconds'] for row in rounds
               if row.get('workers')==count and row['decision']=='PASS')
               for count in requested if any(row.get('workers')==count and row['decision']=='PASS' for row in rounds)}
    best = min(medians,key=medians.get) if medians and decision=='PASS' else None
    if not medians:
        decision = 'FAIL'
    summary = dict(scope='diagnostic_worker_timing',decision=decision,cache_read_policy='fresh',
                   requested_presets=list(requested),rounds=rounds,excluded=excluded,
                   median_execution_seconds=medians,best_workers=int(best) if best else None,
                   restore_error=restoration_error,elapsed_seconds=time.monotonic()-started,
                   exact_pc_promotion=dict(numerator=0,denominator=exact_pcs),
                   cache_storage=client.cache_store.snapshot())
    summary['cold_setup_seconds'] = cold_setup_seconds
    summary['setup_timings'] = context.get('setup_timings',{})
    summary['scheduler_mode'] = mode
    write_json(base/'worker-benchmark-summary.json',summary)
    if reporter is not None:
        reporter.report(dict(stage='sr-b3-worker-benchmark',phase='complete' if decision=='PASS' else 'failed',
                             progress=100 if decision=='PASS' else 0,cpus_active=0))
    print(f'sr-b3-workers={decision} rounds={len(rounds)} excluded={len(excluded)} '
          f'best_workers={best or "NONE"} cache_reads=0 exact_PC_promotion=0')
    return 0 if decision=='PASS' else 2


def main():
    parser = pilot.parser()
    parser.description = __doc__
    parser.add_argument('--presets',default='2,4,6,8,10')
    parser.add_argument('--repeats',type=int,default=2)
    parser.add_argument('--scheduler-mode',choices=('auto','window','rolling'),default='auto',
                        help='isolate bounded-window versus leased rolling scheduling in timing runs')
    args = parser.parse_args()
    if args.output_dir.exists():
        raise InputError('new benchmark output namespace required; existing bytes preserved')
    try:
        return benchmark(args)
    except (Exception,SystemExit) as failure:
        if any(args.output_dir.glob('workers-*/pilot-summary.json')):
            raise  # Do not mislabel an execution/reporting failure as a startup failure.
        return startup_failure(args.output_dir,'worker-benchmark-summary.json',failure)


if __name__=='__main__':
    raise SystemExit(main())

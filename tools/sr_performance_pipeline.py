#!/usr/bin/env python3
"""Explicitly opt a fresh candidate into the region performance pipeline.

Construction and qualification use their canonical drivers and stop at the
first failed gate. Ordinary emitter defaults and prior run artifacts are
unchanged. Use --prepare-only to inspect the exact configurations first.
"""
import argparse
import fcntl
import os
from pathlib import Path
import subprocess
import sys

from armport.errors import InputError
from armport.io import read_json, write_json
from armport.sr_guest_optimizations import OPTIMIZATIONS
from armport.workflow_progress import WorkflowProgress


OPTIONS = dict(engine_lowering='region-v2', fp_status_liveness='auto', vfp_alignment='host')


def prepare(source, output, through, engine_intrinsics=None):
    config = read_json(source)
    if not config.get('libraries') or config.get('emissions') != ['emission-1', 'emission-2']:
        raise InputError('SR_PERFORMANCE_PIPELINE: complete two-emission source configuration required')
    if output.exists():
        raise InputError('SR_PERFORMANCE_PIPELINE: fresh candidate namespace required')
    # A new lowering needs new source-bound construction and preparation.
    for key in ('construction_root', 'reuse_construction', 'preparation_root', 'target_runner'):
        config.pop(key, None)
    config.update(OPTIONS, progress_through=through)
    # New product candidates enable every supported source-fact rewrite.
    # Explicit lists (including []) remain useful for controlled A/B runs.
    config.setdefault('guest_optimizations', sorted(OPTIMIZATIONS))
    if 'flag-liveness' in config['guest_optimizations']:
        config.setdefault('guest_flag_boundary', 'aapcs')
    if engine_intrinsics is not None:
        if not engine_intrinsics.is_file():
            raise InputError('SR_PERFORMANCE_PIPELINE: source-bound intrinsic input is missing')
        config['engine_intrinsics']=str(engine_intrinsics.resolve())
    output.mkdir(parents=True)
    for name in ('construction-config.json', 'qualification-config.json'):
        write_json(output/name, config)
    return config


def acquire_run_lock(output):
    """Prevent two launchers from writing the same candidate at once."""
    lock = (output/'.performance-pipeline.lock').open('a+')
    try:
        fcntl.flock(lock.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError as error:
        lock.close()
        raise InputError('SR_PERFORMANCE_PIPELINE: this candidate already has an active runner') from error
    lock.seek(0)
    lock.truncate()
    lock.write(str(os.getpid()) + '\n')
    lock.flush()
    return lock


def completed_construction(output, config):
    """Accept only a fully recorded construction when resuming a candidate."""
    status_path = output/'construction-status.json'
    if not status_path.exists():
        return False
    state = read_json(status_path)
    if state.get('decision') != 'PASS':
        raise InputError('SR_PERFORMANCE_PIPELINE: construction is not PASS; preserve this evidence and use a fresh namespace')
    expected = {emission+'-'+row['name'] for emission in config['emissions']
                for row in config['libraries']}
    expected.add('determinism-size')
    if not expected.issubset(set(state.get('completed', []))):
        raise InputError('SR_PERFORMANCE_PIPELINE: construction PASS record is incomplete')
    for emission in config['emissions']:
        for row in config['libraries']:
            summary_path = output/emission/row['name']/'emit-summary.json'
            if not summary_path.is_file() or read_json(summary_path).get('decision') != 'PASS':
                raise InputError('SR_PERFORMANCE_PIPELINE: a recorded construction output is missing or failed')
    return True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--through', choices=('static', 'canary', 'campaign'), default='canary')
    parser.add_argument('--prepare-only', action='store_true')
    parser.add_argument('--run-prepared', action='store_true',
                        help='execute the existing, unchanged prepared configurations')
    parser.add_argument('--subset-plan',type=Path,
                        help='run only predeclared bounded checks; no campaign or release')
    parser.add_argument('--engine-intrinsics',type=Path,
                        help='predeclared source-bound helper/memory contracts')
    args = parser.parse_args()
    if args.run_prepared:
        if args.prepare_only or args.config or args.engine_intrinsics:
            parser.error('--run-prepared uses only the existing configurations')
        config = read_json(args.output/'construction-config.json')
        if (config != read_json(args.output/'qualification-config.json') or
                any(config.get(k) != v for k,v in OPTIONS.items()) or
                config.get('progress_through') != args.through):
            raise InputError('SR_PERFORMANCE_PIPELINE: prepared configuration/scope differs')
        construction_done = completed_construction(args.output, config)
    else:
        if args.config is None:
            parser.error('--config required when preparing a candidate')
        prepare(args.config, args.output, args.through,args.engine_intrinsics)
        construction_done = False
    scope='subset' if args.subset_plan is not None else args.through
    print('performance_pipeline=OPTED_IN engine=region-v2 fp_status=auto vfp_alignment=host scope='+scope,
          flush=True)
    if args.prepare_only:
        return 0
    run_lock = acquire_run_lock(args.output)
    drivers = (
            ('sr_fp_status_batching_construct.py', 'construction-config.json', ()),
            ('sr_fp_status_qualify.py', 'qualification-config.json', ('--through', args.through)))
    if args.subset_plan is not None:
        drivers = (('sr_engine_subset_check.py','construction-config.json',
            ('--plan',str(args.subset_plan),'--output',str(args.output/'subset'))),)
    workflow = WorkflowProgress(args.output/'pipeline-progress.json',
        campaign='SR performance candidate', stages=tuple(row[0] for row in drivers),
        completed=1 if construction_done and args.subset_plan is None else 0,
        aggregate_progress=True)
    try:
        for driver, name, extra in drivers:
            if driver == 'sr_fp_status_batching_construct.py' and construction_done:
                print('performance_pipeline=RESUME completed=construction', flush=True)
                continue
            with workflow.stage(driver):
                subprocess.run([sys.executable, str(Path(__file__).with_name(driver)),
                    '--config', str(args.output/name), *extra], check=True)
    except subprocess.CalledProcessError as error:
        print('performance_pipeline=STOP gate='+driver, flush=True)
        return error.returncode
    finally:
        run_lock.close()
    return 0


if __name__ == '__main__':
    raise SystemExit(main())

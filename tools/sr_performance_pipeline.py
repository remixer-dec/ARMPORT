#!/usr/bin/env python3
"""Explicitly opt a fresh candidate into the region performance pipeline.

Construction and qualification use their canonical drivers and stop at the
first failed gate. Ordinary emitter defaults and prior run artifacts are
unchanged. Use --prepare-only to inspect the exact configurations first.
"""
import argparse
import os
from pathlib import Path
import sys

from armport.errors import InputError
from armport.io import read_json, write_json
from armport.locks import acquire_lock
from armport.sr_guest_optimizations import OPTIMIZATIONS
from armport.sr_pipeline import Pipeline, supervise
from armport.sr_qualification_source import require_translator_digest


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
    write_json(output/'qualification-config.json', config)
    (output/'construction-config.json').symlink_to('qualification-config.json')
    return config


def acquire_run_lock(output):
    """Prevent two launchers from writing the same candidate at once."""
    try:
        lock = acquire_lock(output / '.performance-pipeline.lock', blocking=False)
    except BlockingIOError as error:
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
    require_translator_digest(state.get('translator_digest'))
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


def write_pipeline(output, through, subset_plan=None, *, construction_done=False):
    control = output / 'supervisor'
    tools = Path(__file__).resolve().parent

    def stage(sid, script, config, gate, *args, after=()):
        return dict(id=sid, family=sid, after=list(after),
                    command=['{python}', str(tools/script), '--config', str(output/config), *args],
                    gate={'json': [{'file': str(output/gate), 'field': 'decision', 'in': ['PASS']}]})

    if subset_plan is None:
        stages = [
            stage('construction', 'sr_fp_status_batching_construct.py', 'construction-config.json',
                  'construction-status.json'),
            stage('qualification', 'sr_fp_status_qualify.py', 'qualification-config.json',
                  'qualification-status.json', '--through', through, after=('construction',)),
        ]
    else:
        stages = [stage('subset', 'sr_engine_subset_check.py', 'construction-config.json',
                        'subset/subset-status.json', '--plan', str(subset_plan.resolve()),
                        '--output', str(output/'subset'))]
    definition = dict(schema='sr_pipeline_v1', id=control.name, repo=str(Path.cwd()),
                      runs_root=str(control/'runs'), stages=stages, consolidate_storage=False)
    config_path = control/'pipeline.json'
    if config_path.exists():
        existing = read_json(config_path)
        current = existing.pop('imports', {})
        if existing != definition:
            raise InputError('SR_PERFORMANCE_PIPELINE: prepared pipeline scope differs')
        if current:
            definition['imports'] = current
    elif construction_done and subset_plan is None:
        definition['imports'] = {'construction': str(output)}
    write_json(config_path, definition)
    return control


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
    args.output = args.output.resolve()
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
    with acquire_run_lock(args.output):
        control = write_pipeline(args.output, args.through, args.subset_plan,
                                 construction_done=construction_done)
        if args.prepare_only:
            return 0
        status = supervise(control)
        if status == 'complete':
            return 0
        for sid, row in Pipeline(control).load_state()['stages'].items():
            if row['status'] == 'failed':
                print(f'performance_pipeline=STOP gate={sid}', flush=True)
                return row['attempts'][-1].get('exit_code') or 1
        return 1


if __name__ == '__main__':
    raise SystemExit(main())

#!/usr/bin/env python3
"""Construct guarded FP emissions, optionally composing instruction-v2."""
import argparse
import shutil
import subprocess
import sys
import time
from pathlib import Path

from armport.errors import InputError
from armport.io import read_json, read_jsonl, sha256_file, stable_digest, write_json
from armport.progress_reporting import ProgressReporter
from armport.sr_function import EmitLibrary, emit_library
from armport.sr_range_optimizer_gate import run_range_optimizer_emission_gate


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', type=Path, required=True)
    parser.add_argument('--engine-lowering', choices=('instruction-v2', 'region-v2'))
    parser.add_argument('--library', help=argparse.SUPPRESS)
    parser.add_argument('--emission', help=argparse.SUPPRESS)
    parser.add_argument('--progress-file', type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args()
    config = read_json(args.config)
    engine_lowering = args.engine_lowering or config.get('engine_lowering')
    if engine_lowering not in {None, 'instruction-v2', 'region-v2'}:
        raise InputError('SR_FP_CONSTRUCT: unsupported composed engine lowering')
    root = args.config.parent
    reporter = ProgressReporter(script_name='sr-fp-status-construction')
    stage_count = len(config['emissions']) * len(config['libraries']) + 1

    def progress(payload, index):
        # One B1 bar covers both complete emissions and their determinism gate.
        # The parent repeats this exact snapshot during long child phases.
        percent = (index + min(100.0, max(0.0, float(payload.get('progress', 0)))) / 100) * 100 / stage_count
        detail = str(payload.get('phase', ''))
        if payload.get('items_total'):
            detail += ' [%d/%d items]' % (payload.get('items_completed', 0), payload['items_total'])
        elapsed = time.monotonic() - reporter.started_at
        detail += '; construction ETA estimate (work-weighted)' if percent > 0 else '; construction ETA pending'
        snapshot = dict(stage='sr-b1-construction', phase=detail,
                        progress=percent, total_progress_all_tasks=percent,
                        eta=elapsed*(100-percent)/percent if percent > 0 else 0,
                        items_completed=index, items_total=stage_count,
                        cpus_active=payload.get('cpus_active', 1), cpus_total=payload.get('cpus_total', 1))
        if args.progress_file:
            write_json(args.progress_file, snapshot)
        else:
            reporter.report(snapshot)
        return snapshot
    baseline = read_json(Path(config['qualification_result']))
    if (baseline.get('decision') != 'PASS'
            or baseline['exact_pc']['numerator'] != baseline['exact_pc']['denominator']):
        raise InputError('SR_FP_CONSTRUCT: qualified complete baseline required')
    if args.library:
        index = config['emissions'].index(args.emission) * len(config['libraries']) + next(
            index for index, row in enumerate(config['libraries']) if row['name'] == args.library)
        value = next(row for row in config['libraries'] if row['name'] == args.library)
        library = EmitLibrary(**{key: Path(value) if key in {
            'source', 'packets', 'census', 'executable_ownership'} else value
            for key, value in value.items()})
        def child_progress(payload):
            progress({**payload, 'phase': args.emission+' '+args.library+': '+str(payload.get('phase', ''))}, index)

        # A scope repair need only reconstruct libraries with live unwinds.
        # Unchanged library artifacts retain their existing source identities.
        reuse_root = config.get('reuse_construction')
        if reuse_root:
            previous = read_json(Path(reuse_root) / 'construction-config.json')
            if (any(config.get(key) != value for key, value in previous.items())
                    or read_json(Path(reuse_root) / 'construction-status.json').get('decision') != 'PASS'):
                raise InputError('SR_FP_CONSTRUCT: reuse construction/input contract differs')
            source = Path(reuse_root) / args.emission / library.name
            summary = read_json(source / 'emit-summary.json')
            from armport.sr_vfp_alignment import VFP_ALIGNMENT_CONTRACT
            if (summary.get('engine_lowering', {}).get('version') != engine_lowering
                    or (config.get('fp_status_liveness', 'eager') == 'auto') != ('fp_status_liveness' in summary)
                    or summary.get('vfp_alignment', {}).get('policy', 'strict') != config.get('vfp_alignment', 'strict')
                    or (config.get('vfp_alignment', 'strict') == 'host'
                        and summary.get('vfp_alignment', {}).get('contract') != VFP_ALIGNMENT_CONTRACT)):
                raise InputError('SR_FP_CONSTRUCT: reused emission policies differ')
            if (summary.get('decision') != 'PASS'
                    or summary['assembly']['assembled'] != summary['functions']
                    or summary['assembly']['failures']
                    or stable_digest({p.name: sha256_file(p) for p in
                        sorted((source / 'functions').glob('*.s'))}) != summary['source_digest']):
                raise InputError('SR_FP_CONSTRUCT: reuse source artifact differs')
            if not any(row.get('transfer') == 'resume'
                       for row in read_jsonl(source / 'sr-map.jsonl.gz')):
                shutil.copytree(source, root / args.emission / library.name)
                child_progress(dict(phase='reused immutable library', progress=100))
                print('emission_reuse=PASS library=%s qualification=REQUIRED' % library.name, flush=True)
                return 0

        intrinsic_contracts = None
        if config.get('engine_intrinsics'):
            from armport.sr_engine_intrinsics import load_intrinsic_contracts
            source_libraries = {row['name']: EmitLibrary(**{key: Path(value) if key in {
                'source','packets','census','executable_ownership'} else value
                for key,value in row.items()}) for row in config['libraries']}
            intrinsic_contracts = load_intrinsic_contracts(Path(config['engine_intrinsics']),
                                                          source_libraries).get(library.name)
        summary = emit_library(library, root / args.emission,
            workers=config['workers'], range_optimizer_version='v2',
            range_optimizer_size_gate_required=library.name in config['size_gate_libraries'],
            fp_status_batching=True, emission_workers=config.get('emission_workers', 4),
            engine_lowering_version=engine_lowering,
            engine_intrinsic_contracts=intrinsic_contracts,
            fp_status_liveness=config.get('fp_status_liveness', 'eager'),
            vfp_alignment=config.get('vfp_alignment', 'strict'),
            runtime_baseline_dir=(Path(config['runtime_baseline_emission']) / library.name
                                  if config.get('runtime_baseline_emission') else None),
            progress_callback=child_progress)
        if engine_lowering:
            counts = summary['engine_lowering']
            print('engine_emission=%s library=%s version=%s changed_pcs=%d functions=%d' % (
                summary['decision'], library.name, engine_lowering,
                counts['unique_changed_pcs'], counts['functions']), flush=True)
            return 0 if summary['decision'] == 'PASS' else 1
        counts = summary['fp_status_batching']
        print('fp_emission=%s library=%s deferred=%d runs=%d functions=%d' % (
            summary['decision'], library.name, counts['deferred_commits'],
            counts['guarded_runs'], counts['functions']), flush=True)
        return 0 if summary['decision'] == 'PASS' else 1
    status_path = root / 'construction-status.json'
    if status_path.exists() or any((root/name).exists() for name in config['emissions']):
        raise InputError('SR_FP_CONSTRUCT: fresh construction namespace required')
    state = dict(decision='RUNNING', completed=[], failed_gate=None, stage_wall_seconds={})
    child_progress_path = root/'construction-progress.json'
    snapshot = progress({'phase': 'planning'}, 0)
    started = time.monotonic()
    try:
        for emission in config['emissions']:
            for library in config['libraries']:
                label = emission + '-' + library['name']
                index = len(state['completed'])
                snapshot = progress({'phase': label+': starting'}, index)
                write_json(child_progress_path, snapshot)
                state['current_stage'] = label
                write_json(status_path, state)
                stage_started = time.monotonic()
                if shutil.disk_usage(root).free < config['disk_reserve_gib'] * 1024**3:
                    raise InputError('SR_FP_CONSTRUCT: disk reserve exhausted')
                with (root / (label + '.log')).open('w') as log:
                    command = [sys.executable, __file__, '--config', str(args.config),
                        '--library', library['name'], '--emission', emission,
                        '--progress-file', str(child_progress_path)]
                    if engine_lowering:
                        command.extend(('--engine-lowering', engine_lowering))
                    child = subprocess.Popen(command,
                        stdout=log, stderr=subprocess.STDOUT)
                    while True:
                        try:
                            code = child.wait(timeout=10)
                            break
                        except subprocess.TimeoutExpired:
                            snapshot = read_json(child_progress_path)
                            measured = snapshot['progress']
                            snapshot['eta'] = ((time.monotonic()-started)*(100-measured)/measured
                                               if measured > 0 else 0)
                            reporter.report(snapshot)
                if code:
                    raise InputError('SR_FP_CONSTRUCT: emission failed; log preserved')
                state['stage_wall_seconds'][label] = round(time.monotonic() - stage_started, 3)
                state['completed'].append(label)
                snapshot = progress({'phase': label+': complete', 'progress':100}, index)
                print('fp_construction stage=%s decision=PASS' % label, flush=True)
        state['current_stage'] = 'determinism-size'
        def gate_progress(payload):
            nonlocal snapshot
            snapshot = progress({**payload, 'phase': 'determinism-size: '+str(payload.get('phase', ''))},
                                stage_count - 1)

        gate = run_range_optimizer_emission_gate(
            root/config['emissions'][0], root/config['emissions'][1], root/'emission-gate',
            expected_libraries=tuple(row['name'] for row in config['libraries']),
            progress_callback=gate_progress)
        if gate['decision'] != 'PASS':
            raise InputError('SR_FP_CONSTRUCT: determinism/size failed')
        state['completed'].append('determinism-size')
        state['decision'] = 'PASS'
    except Exception as error:
        state.update(decision='STOP', failed_gate=state.get('current_stage'), failure=str(error))
    state['wall_seconds'] = round(time.monotonic() - started, 3)
    write_json(status_path, state)
    reporter.report({**snapshot, 'phase': state['decision'],
                     'progress': 100 if state['decision'] == 'PASS' else snapshot['progress'],
                     'total_progress_all_tasks': 100 if state['decision'] == 'PASS'
                     else snapshot['total_progress_all_tasks']})
    print('fp_construction=%s completed=%d' % (state['decision'], len(state['completed'])))
    return 0 if state['decision'] == 'PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())

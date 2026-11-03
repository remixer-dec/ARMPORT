#!/usr/bin/env python3
"""Construct guarded FP emissions, optionally composing instruction-v2."""
import argparse
import shutil
import subprocess
import sys
import time
from pathlib import Path

from armport.errors import InputError
from armport.io import read_json, sha256_file, stable_digest, write_json
from armport.progress_reporting import ProgressReporter
from armport.sr_function import EmitLibrary, emit_library, require_current_frame_policy
from armport.sr_guest_optimizations import fp_status_product
from armport.sr_range_optimizer_gate import run_range_optimizer_emission_gate
from sr_storage_consolidate import deduplicate


# emit_library reports phase-based progress (load/proofs 0-5, discover 5-19,
# flag liveness 19-20, emit 20-40, owner preservation and write 40-50,
# assemble 50-85, map 85-90, strip 90-95, map/table/coverage/source identity
# 95-100). Wall time is spent differently; measured on the DMTest UE3
# region-v2 emission (2026-11-03, 28.4 min): pre-emit ~18%, emit ~52%,
# preservation/write ~6%, assemble ~4%, map ~6%, the summary tail ~14%.
_EMISSION_TIME = ((0.0, 0.0), (0.05, 0.10), (0.19, 0.15), (0.20, 0.18), (0.40, 0.70),
                  (0.50, 0.76), (0.85, 0.80), (0.90, 0.86), (0.95, 0.94), (1.0, 1.0))


def _emission_time_fraction(progress):
    for (low, low_time), (high, high_time) in zip(_EMISSION_TIME, _EMISSION_TIME[1:]):
        if progress <= high:
            return low_time + (high_time - low_time) * (progress - low) / (high - low)
    return 1.0


def guest_optimization_settings(config, library):
    """Missing/null scope covers the product; an explicit list narrows it."""
    scope = config.get('guest_optimization_libraries')
    if scope is not None and library not in scope:
        return {}
    return dict(guest_optimizations=config.get('guest_optimizations', ()),
                guest_flag_boundary=config.get('guest_flag_boundary'))


def audit_existing_emission(source):
    """Admit a completed emission to the normal product/determinism gates."""
    summary=read_json(source/'emit-summary.json')
    require_current_frame_policy(summary)
    sources=sorted((source/'functions').glob('*.s'))
    objects=list((source/'functions').glob('*.o'))
    if (summary.get('decision')!='PASS'
            or summary['assembly']['assembled']!=summary['functions']
            or summary['assembly']['failures']
            or {p.stem for p in sources}!={p.stem for p in objects}
            or len(objects)!=summary['functions']
            or stable_digest({p.name:sha256_file(p) for p in sources})!=summary['source_digest']):
        raise InputError('SR_FP_CONSTRUCT: existing source/assembly artifact differs')
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', type=Path, required=True)
    parser.add_argument('--engine-lowering', choices=('instruction-v2', 'region-v2'))
    parser.add_argument('--finalize-existing',action='store_true',
                        help='audit completed emissions and run the normal product/determinism gates')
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
    # Work weights: a library's emission costs roughly its packet volume (a
    # five-function dependency is seconds, the game image is most of the run);
    # the determinism/size gate re-reads both emissions.
    library_weights = [max(1, Path(row['packets']).stat().st_size) for row in config['libraries']]
    stage_weights = library_weights * len(config['emissions'])
    stage_weights.append(sum(library_weights) / 4)
    stage_offsets = [sum(stage_weights[:index]) for index in range(stage_count)]

    def progress(payload, index):
        # One B1 bar covers both complete emissions and their determinism gate.
        # The parent repeats this exact snapshot during long child phases.
        fraction = min(100.0, max(0.0, float(payload.get('progress', 0)))) / 100
        if index < stage_count - 1:
            fraction = _emission_time_fraction(fraction)
        percent = (stage_offsets[index] + stage_weights[index] * fraction) * 100 / sum(stage_weights)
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
    if config.get('qualification_result'):
        baseline = read_json(Path(config['qualification_result']))
        if (baseline.get('decision') != 'PASS'
                or baseline['exact_pc']['numerator'] != baseline['exact_pc']['denominator']):
            raise InputError('SR_FP_CONSTRUCT: qualified complete baseline required')
    else:
        # Without a function-level baseline, the baseline is the A9 F-tier the
        # config names; opt-qualify then runs every changed function on the device.
        baseline = read_json(Path(config['f_tier']).parent / 'sr-a9-summary.json')
        if (baseline.get('decision') != 'PASS'
                or baseline.get('gate') != 'sr-a9-f-tier-publication'):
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

        # The reused construction is admitted only when every emission input
        # matches. F-tier publication and the reuse pointer are qualification
        # metadata, so refreshing that proof does not require re-emission.
        reuse_root = config.get('reuse_construction')
        if reuse_root:
            previous = read_json(Path(reuse_root) / 'construction-config.json')
            # F-tier publication qualifies the emitted PCs; the reuse pointer
            # and worker endpoint are qualification metadata. None changes
            # translation bytes, so keep the actual emission inputs bound
            # while allowing a refreshed proof or transport endpoint.
            reuse_only = {'f_tier', 'reuse_construction', 'endpoint'}
            if (any(config.get(key) != value for key, value in previous.items()
                    if key not in reuse_only)
                    or any(previous.get(key) != value for key, value in config.items()
                           if key not in reuse_only)
                    or read_json(Path(reuse_root) / 'construction-status.json').get('decision') != 'PASS'):
                raise InputError('SR_FP_CONSTRUCT: reuse construction/input contract differs')
            source = Path(reuse_root) / args.emission / library.name
            summary = read_json(source / 'emit-summary.json')
            require_current_frame_policy(summary)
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
            # OPTIMIZATION_REPORT T2/T3/T6 source-fact rewrites, optionally
            # only for the listed libraries (others keep their qualified code).
            **guest_optimization_settings(config, library.name),
            # Qualification freezes changes against baseline_emission and
            # rejects changed live-unwind owners: preserve them from it.
            runtime_baseline_dir=(Path(runtime_baseline) / library.name
                                  if (runtime_baseline := config.get('runtime_baseline_emission')
                                      or config.get('baseline_emission')) else None),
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
    if status_path.exists() or (not args.finalize_existing and any(
            (root/name).exists() for name in config['emissions'])):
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
                if args.finalize_existing:
                    audit_existing_emission(root/emission/library['name'])
                    state['stage_wall_seconds'][label]=round(time.monotonic()-stage_started,3)
                    state['completed'].append(label)
                    print('fp_construction stage=%s existing-artifact=PASS' % label,flush=True)
                    continue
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
                            try:
                                snapshot = read_json(child_progress_path)
                            except (OSError, ValueError):
                                # /workspace does not make replace() atomic for
                                # readers; a torn snapshot is retried next tick.
                                continue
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
        # T2 is a product claim: FPSCR is per thread, shared by every library.
        state['current_stage'] = 'fp-status-product'
        for emission in config['emissions']:
            product = fp_status_product({
                row['name']: read_json(root/emission/row['name']/'emit-summary.json')
                for row in config['libraries']})
            if product is not None:
                state['fp_status_product'] = product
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
        # The gate proved both emissions byte-identical. Share their files so
        # the determinism copy costs no second allocation; paths and bytes stay.
        try:
            shared = deduplicate([root/name for name in config['emissions'][:2]],
                                 apply=True, minimum_bytes=1)
            state['emission_storage'] = dict(shared_files=shared['shared_files'],
                                             released_bytes=shared['released_bytes'])
        except (OSError, ValueError) as error:
            state['emission_storage'] = dict(decision='SKIPPED', reason=str(error))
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

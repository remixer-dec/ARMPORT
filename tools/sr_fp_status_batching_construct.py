#!/usr/bin/env python3
"""Construct SR emissions and compare their artifacts for determinism."""
import argparse
import os
import shutil
import subprocess
import sys
import time
import traceback
from pathlib import Path

from armport.errors import InputError
from armport.io import read_json, sha256_file, stable_digest, write_json
from armport.progress_reporting import ProgressReporter
from armport.sr_emission_options import EmissionOptions
from armport.sr_function import emit_library
from armport.sr_private_frames import require_current_frame_policy
from armport.sr_program import EmitLibrary
from armport.sr_guest_optimizations import fp_status_product
from armport.sr_qualification_source import construction_config, require_current_baseline, require_translator_digest, translator_digest
from armport.sr_range_optimizer_gate import run_range_optimizer_emission_gate
from armport.sr_static_stage_cache import StaticStageCache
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


def audit_existing_emission(source, options=None):
    """Admit a completed emission to the normal product/determinism gates."""
    summary=read_json(source/'emit-summary.json')
    require_current_frame_policy(summary)
    if options is not None and not options.matches_summary(summary):
        raise InputError('SR_FP_CONSTRUCT: existing emission options differ')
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




def determinism_cache(config, root, first, source_digest, engine_lowering):
    """Bind the current first emission and its inputs to a prior two-emission gate."""
    inputs = {f'first/{path.relative_to(root / first)}': path
              for path in (root / first).rglob('*') if path.is_file()}
    libraries = {}
    path_keys = {'source', 'packets', 'census', 'executable_ownership'}
    for row in config['libraries']:
        name = row['name']
        libraries[name] = {key: value for key, value in row.items() if key not in path_keys}
        for key in path_keys:
            if row.get(key):
                inputs[f'library/{name}/{key}'] = Path(row[key])
    runtime = config.get('runtime_baseline_emission') or config.get('baseline_emission')
    if runtime:
        baseline = Path(runtime)
        for name in libraries:
            directory = baseline / name
            for path in (directory/'emit-summary.json', directory/'sr-map.jsonl.gz',
                         *(directory/'functions').glob('*.s')):
                inputs[f'baseline/{path.relative_to(baseline)}'] = path
    if config.get('engine_intrinsics'):
        inputs['engine-intrinsics'] = Path(config['engine_intrinsics'])
    for tool in ('aarch64-linux-gnu-objcopy', 'llvm-objcopy', 'objcopy'):
        if executable := shutil.which(tool):
            inputs[f'toolchain/{tool}'] = Path(executable).resolve()
    options = {name: config.get(name) for name in (
        'fp_status_liveness', 'vfp_alignment', 'guest_optimizations', 'guest_flag_boundary',
        'guest_optimization_libraries', 'size_gate_libraries', 'workers', 'emission_workers',
    )}
    options.update(engine_lowering=engine_lowering, libraries=libraries,
                   translator_digest=source_digest)
    cache_root = Path(config.get('cache_root', 'armport-workspace/cache'))/'sr-static-stages'
    report = 'sr-b4-emission-report.json'
    return StaticStageCache(
        stage='sr-emission-determinism', parameters=options, inputs=inputs, script=Path(__file__),
        files=(report,), summary=report, decision='PASS', cache_root=cache_root,
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', type=Path, required=True)
    parser.add_argument('--engine-lowering', choices=('instruction-v2', 'region-v2'))
    parser.add_argument('--finalize-existing',action='store_true',
                        help='audit completed emissions and run the normal product/determinism gates')
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--first-only', action='store_true', help='publish the first emission')
    mode.add_argument('--determinism-only', type=Path, metavar='OUTPUT',
                      help='prove the first emission deterministic in a separate namespace')
    parser.add_argument('--work-dir', type=Path, help=argparse.SUPPRESS)
    parser.add_argument('--workers', type=int, help='limit workers for this invocation')
    parser.add_argument('--library', help=argparse.SUPPRESS)
    parser.add_argument('--emission', help=argparse.SUPPRESS)
    parser.add_argument('--progress-file', type=Path, help=argparse.SUPPRESS)
    parser.add_argument('--progress-scope', choices=('first', 'second', 'all'), help=argparse.SUPPRESS)
    args = parser.parse_args()
    config = read_json(args.config)
    if (not isinstance(config.get('emissions'), list) or len(config['emissions']) != 2
            or len(set(config['emissions'])) != 2):
        raise InputError('SR_FP_CONSTRUCT: two distinct emission namespaces are required')
    engine_lowering = args.engine_lowering or config.get('engine_lowering')
    if not args.finalize_existing and not config.get('reuse_construction'):
        for library in config['libraries']:
            EmissionOptions.for_qualification(config, library['name'],
                                              engine_lowering=engine_lowering,
                                              new_emission=True).validate()
    first_root = args.config.parent
    root = args.work_dir or args.determinism_only or first_root
    if args.determinism_only and root.resolve() == first_root.resolve():
        parser.error('--determinism-only requires a separate output namespace')
    if args.work_dir and not args.library:
        parser.error('--work-dir requires --library')
    if args.workers is not None and args.workers < 1:
        parser.error('--workers must be positive')
    reporter = ProgressReporter(script_name='sr-fp-status-construction')
    stage_count = len(config['emissions']) * len(config['libraries']) + 1
    # Work weights: a library's emission costs roughly its packet volume (a
    # five-function dependency is seconds, the game image is most of the run);
    # the determinism/size gate re-reads both emissions.
    library_weights = [max(1, Path(row['packets']).stat().st_size) for row in config['libraries']]
    # Progress and ETA cover this invocation's work only: --first-only never
    # runs the second emission or the gate, --determinism-only never the first.
    scope = ('first' if args.first_only else 'second' if args.determinism_only
             else args.progress_scope or 'all')
    stage_weights = [weight if scope in ('all', emission) else 0
                     for emission in ('first', 'second') for weight in library_weights]
    stage_weights.append(sum(library_weights) / 4 if scope != 'first' else 0)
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
    require_current_baseline(config)
    source_digest = translator_digest()
    if args.library:
        index = config['emissions'].index(args.emission) * len(config['libraries']) + next(
            index for index, row in enumerate(config['libraries']) if row['name'] == args.library)
        value = next(row for row in config['libraries'] if row['name'] == args.library)
        library = EmitLibrary(**{key: Path(value) if key in {
            'source', 'packets', 'census', 'executable_ownership'} else value
            for key, value in value.items()})
        emission_dir = root / args.emission / library.name
        options = EmissionOptions.for_qualification(
            config, library.name, engine_lowering=engine_lowering,
            new_emission=not config.get('reuse_construction'),
        )
        def child_progress(payload):
            progress({**payload, 'phase': args.emission+' '+args.library+': '+str(payload.get('phase', ''))}, index)

        # The reused construction is admitted only when every emission input
        # matches. F-tier publication and the reuse pointer are qualification
        # metadata, so refreshing that proof does not require re-emission.
        reuse_root = config.get('reuse_construction')
        if reuse_root:
            previous = read_json(construction_config(Path(reuse_root)))
            # F-tier publication qualifies the emitted PCs; the reuse pointer
            # and worker endpoint are qualification metadata. None changes
            # translation bytes, so keep the actual emission inputs bound
            # while allowing a refreshed proof or transport endpoint.
            reuse_only = {'f_tier', 'reuse_construction', 'endpoint'}
            previous_status = read_json(Path(reuse_root) / 'construction-status.json')
            if (any(config.get(key) != value for key, value in previous.items()
                    if key not in reuse_only)
                    or any(previous.get(key) != value for key, value in config.items()
                           if key not in reuse_only)
                    or previous_status.get('decision') != 'PASS'
                    or previous_status.get('translator_digest') != source_digest):
                raise InputError('SR_FP_CONSTRUCT: reuse construction/input contract differs')
            source = Path(reuse_root) / args.emission / library.name
            summary = audit_existing_emission(source, options)
            from armport.sr_vfp_alignment import VFP_ALIGNMENT_CONTRACT
            if (summary.get('engine_lowering', {}).get('version') != engine_lowering
                    or (config.get('fp_status_liveness', 'eager') == 'auto') != ('fp_status_liveness' in summary)
                    or summary.get('vfp_alignment', {}).get('policy', 'strict') != config.get('vfp_alignment', 'strict')
                    or (config.get('vfp_alignment', 'strict') == 'host'
                        and summary.get('vfp_alignment', {}).get('contract') != VFP_ALIGNMENT_CONTRACT)):
                raise InputError('SR_FP_CONSTRUCT: reused emission policies differ')
            shutil.copytree(source, emission_dir)
            require_translator_digest(source_digest)
            write_json(emission_dir / 'translator-binding.json', dict(translator_digest=source_digest))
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
        # A carry-over reuses an earlier translator's functions that its change
        # cannot affect. The determinism emission re-emits the affected ones
        # and a fixed sample of the carried ones, never reading this
        # translator's own entries, so the gate compares fresh bytes.
        first = args.emission == config['emissions'][0]
        carry_over = None
        if config.get('emission_carry_over'):
            settings = config['emission_carry_over']
            carry_over = dict(
                binding=read_json(Path(settings['bindings']))[library.name],
                affected=settings['affected'],
                sample_percent=0 if first else settings.get('sample_percent', 5),
                current=first)
        summary = emit_library(library, root / args.emission,
            workers=args.workers or config['workers'], options=options,
            emission_workers=args.workers or config.get('emission_workers', 4),
            engine_intrinsic_contracts=intrinsic_contracts,
            static_cache_root=(Path(config['cache_root']) / 'sr-static-stages'
                               if 'cache_root' in config and (first or carry_over) else None),
            carry_over=carry_over,
            # Qualification freezes changes against baseline_emission and
            # rejects changed live-unwind owners: preserve them from it.
            runtime_baseline_dir=(Path(runtime_baseline) / library.name
                                  if (runtime_baseline := config.get('runtime_baseline_emission')
                                      or config.get('baseline_emission')) else None),
            progress_callback=child_progress)
        if summary['decision'] == 'PASS':
            require_translator_digest(source_digest)
            write_json(emission_dir / 'translator-binding.json', dict(translator_digest=source_digest))
        if engine_lowering:
            counts = summary['engine_lowering']
            print('engine_emission=%s library=%s version=%s changed_pcs=%d functions=%d' % (
                summary['decision'], library.name, engine_lowering,
                counts['unique_changed_pcs'], counts['functions']), flush=True)
            return 0 if summary['decision'] == 'PASS' else 1
        print('baseline_emission=%s library=%s functions=%d' % (
            summary['decision'], library.name, summary['functions']), flush=True)
        return 0 if summary['decision'] == 'PASS' else 1
    first, second = config['emissions']
    emissions = [first] if args.first_only else [second] if args.determinism_only else [first, second]
    status_path = root / ('first-construction-status.json' if args.first_only else 'construction-status.json')
    if status_path.exists() or (not args.finalize_existing and any(
            (root/name).exists() for name in emissions)):
        raise InputError('SR_FP_CONSTRUCT: fresh construction namespace required')
    state = dict(decision='RUNNING', completed=[], failed_gate=None, stage_wall_seconds={},
                 translator_digest=source_digest)
    child_progress_path = root/'construction-progress.json'
    snapshot = progress({'phase': 'planning'}, 0)
    started = time.monotonic()
    cache, cached_gate = None, None
    try:
        if args.determinism_only:
            state['current_stage'] = 'first-emission'
            receipt = read_json(first_root / 'first-construction-status.json')
            if receipt.get('decision') != 'PASS' or receipt.get('translator_digest') != source_digest:
                raise InputError('SR_FP_CONSTRUCT: first emission did not pass with this translator')
            state['completed'].extend(first + '-' + row['name'] for row in config['libraries'])
            state['first_construction'] = str(first_root.resolve())
        for emission in emissions:
            if emission == second and not args.finalize_existing:
                state['current_stage'] = 'determinism-cache'
                snapshot = progress({'phase': 'check prior determinism proof'}, len(state['completed']))
                reporter.report(snapshot)
                cache = determinism_cache(config, first_root, first, source_digest, engine_lowering)
                cached_gate = cache.restore(root/'emission-gate')
                if cached_gate is not None:
                    state['determinism_reused'] = True
                    if not args.determinism_only:
                        shutil.copytree(first_root/first, root/second, copy_function=os.link)
                        state['completed'].extend(second + '-' + row['name'] for row in config['libraries'])
                    cache.report(None, hit=True)
                    break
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
                    artifact = root / emission / library['name']
                    binding = read_json(artifact / 'translator-binding.json')
                    if binding.get('translator_digest') != source_digest:
                        raise InputError('SR_FP_CONSTRUCT: existing emission source binding differs')
                    audit_existing_emission(artifact, EmissionOptions.for_qualification(
                        config, library['name'], engine_lowering=engine_lowering))
                    state['stage_wall_seconds'][label]=round(time.monotonic()-stage_started,3)
                    state['completed'].append(label)
                    print('fp_construction stage=%s existing-artifact=PASS' % label,flush=True)
                    continue
                with (root / (label + '.log')).open('w') as log:
                    command = [sys.executable, __file__, '--config', str(args.config),
                        '--library', library['name'], '--emission', emission,
                        '--progress-file', str(child_progress_path), '--work-dir', str(root),
                        '--progress-scope', scope]
                    if engine_lowering:
                        command.extend(('--engine-lowering', engine_lowering))
                    if args.workers:
                        command.extend(('--workers', str(args.workers)))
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
                binding = read_json(root / emission / library['name'] / 'translator-binding.json')
                if binding.get('translator_digest') != source_digest:
                    raise InputError('SR_FP_CONSTRUCT: child emission source binding differs')
                state['stage_wall_seconds'][label] = round(time.monotonic() - stage_started, 3)
                state['completed'].append(label)
                snapshot = progress({'phase': label+': complete', 'progress':100}, index)
                print('fp_construction stage=%s decision=PASS' % label, flush=True)
        # T2 is a product claim: FPSCR is per thread, shared by every library.
        state['current_stage'] = 'fp-status-product'
        product_roots = [first_root / first]
        if not args.first_only and cached_gate is None:
            product_roots.append(root / second)
        for emission_dir in product_roots:
            product = fp_status_product({
                row['name']: read_json(emission_dir/row['name']/'emit-summary.json')
                for row in config['libraries']})
            if product is not None:
                state['fp_status_product'] = product
        state['current_stage'] = 'determinism-size' if not args.first_only else 'first-emission'
        def gate_progress(payload):
            nonlocal snapshot
            snapshot = progress({**payload, 'phase': 'determinism-size: '+str(payload.get('phase', ''))},
                                stage_count - 1)

        gate = cached_gate
        if not args.first_only and gate is None:
            gate = run_range_optimizer_emission_gate(
                first_root/first, root/second, root/'emission-gate',
                expected_libraries=tuple(row['name'] for row in config['libraries']),
                progress_callback=gate_progress)
        if gate is not None and gate['decision'] != 'PASS':
            raise InputError('SR_FP_CONSTRUCT: determinism/size failed')
        if cache is not None and cached_gate is None:
            require_translator_digest(source_digest)
            cache.report(None, hit=False, publication=cache.publish(root/'emission-gate'))
        if gate is not None:
            state['completed'].append('determinism-size')
        # The gate proved both emissions byte-identical. Share their files so
        # the determinism copy costs no second allocation; paths and bytes stay.
        if gate is not None and cached_gate is None and not args.determinism_only:
            try:
                shared = deduplicate([root/first, root/second], apply=True, minimum_bytes=1)
                state['emission_storage'] = dict(shared_files=shared['shared_files'],
                                                 released_bytes=shared['released_bytes'])
            except (OSError, ValueError) as error:
                state['emission_storage'] = dict(decision='SKIPPED', reason=str(error))
        require_translator_digest(source_digest)
        state['decision'] = 'PASS'
    except Exception as error:
        traceback.print_exc()
        state.update(decision='STOP', failed_gate=state.get('current_stage'), failure=str(error))
    state['wall_seconds'] = round(time.monotonic() - started, 3)
    write_json(status_path, state)
    reporter.report({**snapshot, 'phase': state['decision'],
                     'progress': 100 if state['decision'] == 'PASS' else snapshot['progress'],
                     'total_progress_all_tasks': 100 if state['decision'] == 'PASS'
                     else snapshot['total_progress_all_tasks']})
    detail = (' failed_gate=%s failure=%s' % (state['failed_gate'], ' '.join(state['failure'].split())[:300])
              if state['decision'] == 'STOP' else '')
    print('fp_construction=%s completed=%d%s' % (state['decision'], len(state['completed']), detail))
    return 0 if state['decision'] == 'PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())

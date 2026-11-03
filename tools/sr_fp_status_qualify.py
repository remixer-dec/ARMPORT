#!/usr/bin/env python3
"""Qualify guarded FP status batching; stop at the first failed gate."""
import argparse
import errno
import os
import shutil
import subprocess
import sys
import time
from collections import defaultdict
from pathlib import Path

from sr_qualification_cache_report import cache_label, cache_summary

from armport.errors import InputError
from armport.io import read_json, read_jsonl, stable_digest, write_json, write_jsonl
from armport.progress_reporting import ProgressReporter
from armport.sr_coverage_fn import coverage_artifact_identity
from armport.sr_static_stage_cache import StaticStageCache, emission_inputs, implementation_inputs
from armport.sr_decode import UnsupportedEncoding, VReg
from armport.sr_template_core import TemplateInstance
from armport.sr_templates_ctl import ControlUnsupported, decode_instance
from armport.sr_verify_fn import load_function_candidates, pilot_promotion_report, select_stratified_pilot
from armport.sr_function_worker_pool import validate_devices


def build_function_run_settings(config):
    """Build execution settings while honoring the configured remote cap."""
    devices = validate_devices(config['remote_devices']) if 'remote_devices' in config else []
    capacity = sum(row['workers'] for row in devices) if devices else 8
    remote_workers = config.get('remote_workers', capacity)
    if type(remote_workers) is not int or remote_workers <= 0:
        raise InputError('SR_FP_QUALIFICATION: workers must be a positive integer')
    if devices and remote_workers > capacity:
        raise InputError('SR_FP_QUALIFICATION: worker cap exceeds configured device slots')
    settings = dict(input_profile=config.get('input_profile', 'bounded-arguments-v1'),
        max_output_bytes=64*1024**2, max_events_per_vector=32768,
        coverage_budget_seconds=config.get('coverage_budget_seconds', 60),
        coverage_max_batches=config.get('coverage_max_batches', 4096),
        preparation_workers=1, function_workers=config.get('function_workers', capacity if devices else 4),
        workers=remote_workers, cache_read_policy='fresh',
        cache='armport-workspace/cache/sr-function-results', cache_max_mib=None,
        cache_reserve_mib=2048,
        stage_checkpoint_cache='armport-workspace/cache/sr-function-stage-checkpoints',
        endpoint=config.get('endpoint', os.environ.get('ARMPORT_ENDPOINT')),
        noreturn_boundaries=True, import_veneers=True,
        synthetic_call_links=True)
    if config.get('init_cache_read_policy'):
        settings['init_cache_read_policy'] = config['init_cache_read_policy']
    if config.get('coverage_stop_policy'):
        settings['coverage_stop_policy'] = config['coverage_stop_policy']
    if config.get('math_input_contracts'):
        settings['math_input_contracts'] = True
    return settings


def validate_reused_construction(config, constructed, construction_root=None):
    # The declared progress horizon describes later execution, not emitted
    # bytes. A fresh continuation may declare campaign scope after an earlier
    # canary run. The oracle endpoint likewise selects execution transport,
    # never emission inputs; devices can reconnect with a different address.
    # Every actual construction input remains bound.
    execution_keys = {'progress_through', 'endpoint', 'construction_root', 'prelinked_dir',
                      'preparation_root', 'target_runner', 'remote_workers', 'remote_devices',
                      'init_cache_read_policy', 'function_workers', 'f_tier'}
    # Compare both directions: a newly requested emission option absent from
    # the frozen config must not silently reuse older construction bytes.
    if any(config.get(key) != constructed.get(key)
           for key in (config.keys() | constructed.keys()) - execution_keys):
        raise InputError('SR_FP_QUALIFICATION: reused construction configuration differs')
    if construction_root is None:
        return
    # A PASS status and matching config do not prove that the stored emissions
    # satisfy contracts added after they were produced. Validate each artifact
    # before importing any linked or coverage preparation built from it.
    from armport.sr_vfp_alignment import VFP_ALIGNMENT_CONTRACT
    from armport.sr_engine_lowering import lowering_contract
    from armport.sr_function import require_current_frame_policy
    for emission in config['emissions']:
        for library in config['libraries']:
            summary_path = Path(construction_root) / emission / library['name'] / 'emit-summary.json'
            try:
                summary = read_json(summary_path)
            except (OSError, ValueError, TypeError) as error:
                raise InputError('SR_FP_QUALIFICATION: reused construction artifact is missing or invalid') from error
            if summary.get('decision') != 'PASS':
                raise InputError('SR_FP_QUALIFICATION: reused construction artifact is not PASS')
            require_current_frame_policy(summary)
            if config.get('vfp_alignment', 'strict') == 'host':
                alignment = summary.get('vfp_alignment')
                if (not isinstance(alignment, dict)
                        or alignment.get('policy') != 'host'
                        or alignment.get('qualification') != 'REQUIRED'
                        or alignment.get('contract') != VFP_ALIGNMENT_CONTRACT):
                    raise InputError('SR_FP_QUALIFICATION: reused construction alignment contract differs')
            expected_engine = config.get('engine_lowering')
            if expected_engine:
                engine = summary.get('engine_lowering')
                if (not isinstance(engine, dict)
                        or engine.get('version') != expected_engine
                        or engine.get('contract') != lowering_contract(expected_engine)):
                    raise InputError('SR_FP_QUALIFICATION: reused construction engine contract differs')
            if config.get('fp_status_liveness', 'eager') == 'auto':
                if not isinstance(summary.get('fp_status_liveness'), dict):
                    raise InputError('SR_FP_QUALIFICATION: reused construction FP liveness proof is missing')


def _freeze_canaries(root, config, emit_root):
    """Choose source shapes before execution, independently of outcome data."""
    if config.get('engine_lowering') in {'instruction-v2', 'region-v2'}:
        # A 300-function canary can cover at most ~14% of the cohort's exact PCs
        # (top-300 mass on the DMTest v3 cohort), so a 0.4 floor is unsatisfiable.
        # Full coverage is enforced by the affected-plan gate, not by this sample.
        command = [sys.executable, 'tools/sr_function_pilot_plan.py', '--canary',
                   '--min-exact-pc-ratio', '0.05', '-o', str(root/'canary-plan')]
        if config.get('include_source_additions'):
            command += ['--include-source-additions']
        for owner in config.get('canary_required_functions', []):
            command += ['--require-function', owner]
        for library in config['libraries']:
            name = library['name']
            command += ['--library', ':'.join(map(str, (name, library['packets'],
                emit_root/name, root/'b2'/name/'sr-s-tier-functions.jsonl'))),
                '--affected-baseline', name+':'+str(Path(config['baseline_emission'])/name)]
        subprocess.run(command, check=True)
        cohort = read_json(root/'affected-plan/pilot-summary.json')
        canary = read_json(root/'canary-plan/pilot-summary.json')
        if (canary['pilot']['affected_functions'] != cohort['pilot']['affected_functions']
                or canary['cohort'] != cohort['cohort']):
            raise InputError('SR_INSTRUCTION_ADMISSION: canary scope differs from campaign')
        exact = cohort['pilot']['exact_pc']
        write_json(root/'static-admission.json', dict(decision='READY',
            exact_pc=exact, minimum_marginal_pc_ratio=1.0,
            cohort=cohort['cohort'], canary_plan='canary-plan',
            canary_exact_pc=canary['pilot']['exact_pc'],
            source_shapes=sorted(canary['pilot']['strata']),
            source_replay='NOT_RUN',
            promotion=dict(numerator=0, denominator=exact['denominator'])))
        print('instruction_admission=READY exact_pc=%d/%d canary_pc=%d/%d promotion=0' % (
            exact['numerator'], exact['denominator'],
            canary['pilot']['exact_pc']['numerator'],
            canary['pilot']['exact_pc']['denominator']), flush=True)
        return
    plan = tuple(read_jsonl(root/'affected-plan/pilot-functions.jsonl'))
    keys = {(row['library'], row['function_id']) for row in plan}
    candidates, batches, features = [], set(), defaultdict(set)
    actual_cohort = set()
    for library in config['libraries']:
        name = library['name']
        emit = emit_root/name
        candidates.extend(item for item in load_function_candidates(
            library=name, packets=Path(library['packets']), emit_library_dir=emit)
            if (item.library, item.function_id) in keys)
        functions = defaultdict(list)
        for row in read_jsonl(emit/'sr-map.jsonl.gz'):
            functions[row['function']].append(row)
        for function, rows in functions.items():
            key = (name, function)
            if key not in keys:
                continue
            by_rva = {row['rva']: index for index, row in enumerate(rows)}
            for row in rows:
                try:
                    decoded = decode_instance(TemplateInstance(row['isa'], bytes.fromhex(row['encoding']),
                        row.get('it_cond'), {}), row['guest_pc'])
                except (UnsupportedEncoding, ControlUnsupported):
                    continue
                if decoded.mnemonic.startswith('v'):
                    if decoded.conditional:
                        features[key].add('conditional-FP-barrier')
                    if decoded.mnemonic in {'vldr', 'vstr', 'vpush', 'vpop', 'vldmia', 'vstmia'}:
                        features[key].add('memory-fault-barrier')
                    if decoded.mnemonic in {'vcmp', 'vcmpe'}:
                        features[key].add('compare-barrier')
                    if decoded.mnemonic in {'vmrs', 'vmsr'}:
                        features[key].add('status-observer-barrier')
                if row['transfer'] not in {'template', 'elided'}:
                    features[key].add('control-runtime-barrier')
                batch = row.get('fp_status_batch')
                if batch is None:
                    continue
                batches.add((name, row['rva']))
                actual_cohort.add((name, function, row['rva'], batch['commit_rva']))
                features[key].update(('isa:'+row['isa'], 'op:'+decoded.mnemonic,
                                      'precision:'+','.join(decoded.datatypes)))
                regs = [(operand.kind, operand.n) for operand in decoded.operands if isinstance(operand, VReg)]
                features[key].add('alias:'+('destination-source' if regs and regs[0] in regs[1:] else 'distinct'))
                if batch['first']:
                    length = by_rva[batch['commit_rva']] - by_rva[row['rva']] + 1
                    features[key].add('run:'+('2' if length == 2 else '3-7' if length < 8 else '8+'))
    batch_owners = {key for key in keys if any(feature.startswith('op:') for feature in features[key])}
    if batch_owners != keys or not batches:
        raise InputError('SR_FP_ADMISSION: changed-owner and batch-owner cohorts differ')
    if config.get('static_cohort'):
        declared = read_json(Path(config['static_cohort']))
        identity = declared.pop('artifact_identity')
        expected = {(row['library'], row['function'], row['rva'], row['commit_rva'])
                    for row in declared['cohort']}
        if (stable_digest(declared) != identity
                or declared['decision'] != 'PREDECLARED'
                or actual_cohort != expected
                or len(batches) != declared['exact_pc_denominator']):
            raise InputError('SR_FP_ADMISSION: complete static ownership cohort differs')
    cohort = read_json(root/'affected-plan/pilot-summary.json')
    f_tier = {(row['library'], row['rva']) for row in read_jsonl(Path(config['f_tier']))}
    admitted = batches & f_tier
    if admitted != batches:
        raise InputError('SR_FP_ADMISSION: marginal-PC gate below 100 percent')
    selected = {}
    ordered = sorted(candidates, key=lambda item: (item.exact_pcs, item.library, item.entry))
    all_features = sorted(set().union(*features.values()))
    for feature in all_features:
        item = next(item for item in ordered if feature in features[(item.library, item.function_id)])
        selected[(item.library, item.function_id)] = item
    if len(candidates) >= 300:
        if len(selected) > 300:
            raise InputError('SR_FP_ADMISSION: shape representatives exceed canonical pilot size')
        for item in select_stratified_pilot(candidates, count=300):
            if len(selected) == 300:
                break
            selected[(item.library, item.function_id)] = item
        # Overlap with shape representatives can leave room for other owners.
        for item in sorted(candidates, key=lambda item: (-item.exact_pcs, item.library, item.entry)):
            if len(selected) == 300:
                break
            selected[(item.library, item.function_id)] = item
        canaries = tuple(sorted(selected.values(), key=lambda item: (item.library, item.entry, item.function_id)))
        promotion = pilot_promotion_report(canaries, candidates)
        rows = [dict(schema_version=1, library=item.library, function_id=item.function_id,
            entry=item.entry, exact_pcs=len(item.exact_pc_values), mapped_pc_copies=item.exact_pcs,
            basic_blocks=item.basic_blocks, code_size=item.code_size, strata=list(item.strata)) for item in canaries]
        summary = dict(schema_version=1, decision='READY', scope='frozen_pilot', cohort=cohort['cohort'],
                       pilot=promotion, artifact_identity=stable_digest({'pilot': rows, 'cohort': promotion}))
        (root/'canary-plan').mkdir()
        write_jsonl(root/'canary-plan/pilot-functions.jsonl', rows)
        write_json(root/'canary-plan/pilot-summary.json', summary)
        canary_plan = 'canary-plan'
    else:
        canary_plan = 'affected-plan'
    write_json(root/'static-admission.json', dict(decision='READY',
        exact_pc=dict(numerator=len(admitted), denominator=len(batches)), minimum_marginal_pc_ratio=1.0,
        cohort=cohort['cohort'], canary_plan=canary_plan, source_shapes=all_features,
        source_replay='NOT_RUN', promotion=dict(numerator=0, denominator=len(batches))))
    print('fp_admission=READY exact_pc=%d/%d owners=%d source_shapes=%d canary=%s' % (
        len(admitted), len(batches), len(keys), len(all_features), canary_plan), flush=True)


def freeze_canaries(root, config, emit_root):
    """Reuse a complete static declaration only for identical semantic inputs."""
    inputs = {'affected/functions': root/'affected-plan/pilot-functions.jsonl',
              'affected/summary': root/'affected-plan/pilot-summary.json',
              'f-tier': Path(config['f_tier']),
              'planner-driver': Path('tools/sr_function_pilot_plan.py')}
    planner_inputs, _ = implementation_inputs(Path('tools/sr_function_pilot_plan.py'),
                                               Path('src/armport'))
    inputs.update({'planner/' + name: path for name, path in planner_inputs.items()})
    if config.get('static_cohort'):
        inputs['static-cohort'] = Path(config['static_cohort'])
    for library in config['libraries']:
        name = library['name']
        inputs[name+'/packets'] = Path(library['packets'])
        inputs[name+'/s-tier'] = root/'b2'/name/'sr-s-tier-functions.jsonl'
        inputs.update({name+'/emission/'+key: path
                       for key, path in emission_inputs(emit_root/name).items()})
        if config.get('baseline_emission'):
            inputs.update({name+'/baseline/'+key: path for key, path in
                emission_inputs(Path(config['baseline_emission'])/name).items()})
    files = ['static-admission.json']
    cohort = read_json(root/'affected-plan/pilot-summary.json')
    if config.get('engine_lowering') in {'instruction-v2', 'region-v2'} or cohort['cohort']['functions'] >= 300:
        files += ['canary-plan/pilot-functions.jsonl', 'canary-plan/pilot-summary.json']
    cache = StaticStageCache(stage='sr-static-admission', parameters=dict(
        engine_lowering=config.get('engine_lowering'),
        libraries=[item['name'] for item in config['libraries']]),
        inputs=inputs, script=Path(__file__), files=files,
        summary='static-admission.json', decision='READY')
    # Restore into an empty staging directory: the qualification root also
    # contains other completed stages and must never be replaced wholesale.
    import tempfile
    temporary = Path(tempfile.mkdtemp(prefix='.static-admission-', dir=root))
    try:
        temporary.rmdir()
        hit = cache.restore(temporary) is not None
        if hit:
            for name in ('static-admission.json', 'canary-plan'):
                source = temporary/name
                if source.exists():
                    if (root/name).exists():
                        raise InputError('SR_FP_ADMISSION: output already exists '+name)
                    os.replace(source, root/name)
        else:
            _freeze_canaries(root, config, emit_root)
        publication = None if hit else cache.publish(root)
        cache.report(None, hit=hit, publication=publication)
    finally:
        if temporary.exists():
            shutil.rmtree(temporary)


class _GateDone(Exception):
    """The single requested gate passed; later gates belong to other stages."""


def gate_labels(config):
    names = [library['name'] for library in config['libraries']]
    return ([f'b2-{name}' for name in names] + ['affected-plan', 'static-admission']
            + [f'{kind}-{name}' for name in names for kind in ('target', 'coverage')]
            + [f'{phase}-{step}' for phase in ('canary', 'campaign')
               for step in ('forward', 'forward-gate', 'replay', 'replay-gate')])


def independent_gate(requested, label):
    """Per-library gates of different libraries do not depend on each other."""
    def split(name):
        for kind in ('b2-', 'target-', 'coverage-'):
            if name.startswith(kind):
                return kind, name[len(kind):]
        return None, None
    requested_kind, requested_library = split(requested)
    kind, library = split(label)
    return (requested_kind is not None and kind is not None and library != requested_library
            and (requested_kind == 'b2-') == (kind == 'b2-'))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', type=Path, required=True)
    parser.add_argument('--through', choices=('static', 'canary', 'campaign'))
    parser.add_argument('--gate', help='run exactly this gate (earlier gates must be complete); '
                        'writes gates/<gate>.json on PASS')
    parser.add_argument('--detach', action='store_true',
                        help='launch qualification in a session independent of this terminal')
    args = parser.parse_args()
    root, config = args.config.parent, read_json(args.config)
    if args.gate is not None:
        if args.gate not in gate_labels(config):
            parser.error('unknown gate %s' % args.gate)
        if args.detach:
            parser.error('--gate runs in the foreground')
        args.through = 'canary' if args.gate.startswith('canary-') else 'campaign'
        if args.gate in gate_labels(config)[:len(config['libraries']) + 2]:
            args.through = 'static'
        (root/'gates'/(args.gate+'.json')).unlink(missing_ok=True)
    elif args.through is None:
        parser.error('--through or --gate is required')
    if args.detach:
        root.mkdir(parents=True, exist_ok=True)
        launch_path = root/'qualification-launch.json'
        if launch_path.exists():
            previous = read_json(launch_path)
            pid = previous.get('pid')
            if isinstance(pid, int):
                try:
                    command = Path('/proc')/str(pid)/'cmdline'
                    active = command.read_bytes().replace(b'\0', b' ').decode(errors='replace')
                except OSError:
                    active = ''
                if ('sr_fp_status_qualify.py' in active
                        and str(args.config) in active):
                    raise InputError('SR_FP_QUALIFICATION: detached launch already active')
        command = [sys.executable, str(Path(__file__).resolve()),
                   '--config', str(args.config), '--through', args.through]
        environment = dict(os.environ)
        environment.setdefault('PYTHONUNBUFFERED', '1')
        with (root/'qualification-driver.log').open('ab', buffering=0) as log:
            child = subprocess.Popen(command, cwd=Path.cwd(), env=environment,
                stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                start_new_session=True, close_fds=True)
        write_json(launch_path, dict(pid=child.pid, through=args.through,
            config=str(args.config), launched_at=time.time(), mode='detached-session-v1'))
        print('fp_qualification_launch=RUNNING pid=%d root=%s' % (child.pid, root))
        return 0
    reporter = ProgressReporter(script_name='sr-fp-status-qualification')
    # Gate stages may be scheduled concurrently; one driver owns the state file.
    import fcntl
    lock = (root/'.qualification.lock').open('a')
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        print('fp_qualification waiting for another gate of this run', flush=True)
        fcntl.flock(lock, fcntl.LOCK_EX)
    state_path = root/'qualification-status.json'
    state = read_json(state_path) if state_path.exists() else dict(decision='RUNNING', completed=[], failed_gate=None)
    if state['decision'] == 'STOP':
        # Completed gates carry PASS evidence; only the failed gate reruns.
        print('fp_qualification resume after failed gate=%s completed=%d' % (
            state.get('failed_gate'), len(state['completed'])), flush=True)
        state.update(decision='RUNNING', failed_gate=None)
        state.pop('failure', None)
    reserve_path = root/'.qualification-status-reserve'
    progress_through = config.get('progress_through', args.through)
    scope_order = {'static': 0, 'canary': 1, 'campaign': 2}
    if progress_through not in scope_order or scope_order[progress_through] < scope_order[args.through]:
        raise InputError('SR_FP_QUALIFICATION: progress scope is smaller than execution scope')
    stage_count = len(config['libraries']) + 2
    # Linked target/coverage gates count whether built here or reused. Static
    # runs only include these gates when importing existing preparation.
    if (progress_through != 'static' or
            Path(config.get('preparation_root', root)).resolve() != root.resolve()):
        stage_count += 2 * len(config['libraries'])
    if progress_through != 'static':
        stage_count += 4
    if progress_through == 'campaign':
        stage_count += 4

    def stage_progress(label):
        # All links, admission and replays contribute to the qualification bar.
        context_path = root/'qualification-progress-context.json'
        event_path = root/'qualification-child-progress.json'
        completed = len(state['completed'])
        reuse = cache_summary(root)
        write_json(root/'qualification-cache-summary.json', reuse)
        task = label + '; ' + cache_label(reuse)
        if label in ('canary-forward', 'canary-replay', 'campaign-forward', 'campaign-replay'):
            task += '; remaining execution=fresh; exact stage checkpoints=reuse'
        write_json(context_path, dict(campaign='sr-fp-status-qualification',
            task=task, completed_stages=completed, total_stages=stage_count,
            campaign_started_at=reporter.started_at,
            stage_started_at=time.monotonic(), event_path=str(event_path.resolve()),
            aggregate_progress=True,
            # Stages are equal-count, not equal-time (B2 setup vs cached
            # replays); only a stage's own measured ETA is meaningful.
            eta_scope='phase',
            parent_context=(read_json(Path(os.environ['ARMPORT_PROGRESS_CONTEXT']))
                            if os.environ.get('ARMPORT_PROGRESS_CONTEXT') else None)))
        snapshot = None

        def latest_event():
            # Progress is telemetry, not qualification evidence. A concurrent
            # replacement or damaged legacy snapshot must never stop a gate.
            try:
                latest = read_json(event_path)
                context = read_json(context_path)
            except (OSError, ValueError, TypeError):
                return None
            event = latest.get('event')
            if (latest.get('completed_stages') != completed
                    or latest.get('stage_started_at') != context.get('stage_started_at')
                    or not isinstance(event, dict)):
                return None
            return event

        def publish(event=None):
            nonlocal snapshot
            if event is None:
                latest = latest_event()
                if latest is None:
                    return
                snapshot = latest
            elif event is not None:
                snapshot = event
            previous = os.environ.get('ARMPORT_PROGRESS_CONTEXT')
            os.environ['ARMPORT_PROGRESS_CONTEXT'] = str(context_path.resolve())
            try:
                reporter.report(snapshot, _heartbeat=True)
            finally:
                if previous is None:
                    os.environ.pop('ARMPORT_PROGRESS_CONTEXT', None)
                else:
                    os.environ['ARMPORT_PROGRESS_CONTEXT'] = previous

        return publish, {**os.environ, 'ARMPORT_PROGRESS_CONTEXT': str(context_path.resolve())}

    def release_status_reserve():
        reserve_path.unlink(missing_ok=True)

    def save_state():
        try:
            write_json(state_path, state)
        except OSError as error:
            if error.errno != errno.ENOSPC:
                raise
            # Keep enough allocated bytes to record a truthful terminal state
            # even if another process exhausts the shared filesystem.
            release_status_reserve()
            write_json(state_path, state)

    def require_capacity():
        if shutil.disk_usage(root).free < config.get('disk_reserve_gib', 2) * 1024**3:
            raise InputError('SR_FP_QUALIFICATION: disk reserve exhausted before '+state['current_stage'])

    def run(label, command, output=None):
        if args.gate is not None and label != args.gate:
            if label not in state['completed'] and not independent_gate(args.gate, label):
                state['current_stage'] = args.gate
                raise InputError('SR_FP_QUALIFICATION: prerequisite gate not complete: '+label)
            return
        if label in state['completed']:
            if args.gate is not None:
                raise _GateDone()
            return
        state.update(current_stage=label, decision='RUNNING')
        if output is not None and Path(output).exists():
            # An unfinished gate's namespace holds only its own stale attempt.
            shutil.rmtree(output)
        save_state()
        require_capacity()
        publish, child_env = stage_progress(label)
        with (root/(label+'.log')).open('w') as log:
            child = subprocess.Popen([sys.executable, *map(str, command)], env=child_env,
                                     stdout=log, stderr=subprocess.STDOUT)
            while True:
                try:
                    code = child.wait(timeout=10)
                    break
                except subprocess.TimeoutExpired:
                    publish()
        if code:
            raise InputError('canonical child failed; retained log='+label+'.log')
        if label.startswith('b2-'):
            library = label[len('b2-'):]
            summary_path = root/'b2'/library/'sr-b2-summary.json'
            try:
                summary = read_json(summary_path)
            except (OSError, ValueError) as error:
                raise InputError('SR_FP_QUALIFICATION: B2 summary missing or unreadable for '
                                 +library) from error
            if summary.get('decision') != 'PASS':
                decision = summary.get('decision', 'MISSING')
                required = summary.get('f_tier', {}).get('missing_required_pc_copies')
                detail = (' missing_required_pc_copies='+str(required)
                          if required is not None else '')
                raise InputError('SR_FP_QUALIFICATION: B2 gate is not promotable for '
                                 +library+' decision='+str(decision)+detail)
        publish(dict(phase='complete', progress=100))
        state['completed'].append(label)
        save_state()
        print('fp_qualification gate=%s decision=PASS' % label, flush=True)
        if args.gate is not None:
            raise _GateDone()

    gate_passed = False
    try:
        if args.gate is not None and args.gate in state['completed']:
            raise _GateDone()
        state['current_stage'] = 'capacity-admission'
        require_capacity()
        with reserve_path.open('wb') as reserve:
            reserve.write(bytes(1024**2))
            reserve.flush()
            os.fsync(reserve.fileno())
        construction_root = Path(config.get('construction_root', root))
        constructed = (read_json(construction_root/'construction-config.json')
                       if construction_root.resolve() != root.resolve() else config)
        validate_reused_construction(config, constructed, construction_root)
        if read_json(construction_root/'construction-status.json')['decision'] != 'PASS':
            raise InputError('SR_FP_QUALIFICATION: complete deterministic construction required')
        emit = construction_root/'emission-1'
        prepared = Path(config.get('preparation_root', root))
        if prepared.resolve() != root.resolve():
            previous = read_json(prepared/'qualification-config.json')
            previous_construction = Path(previous.get('construction_root', prepared))
            if (previous_construction.resolve() != construction_root.resolve() or
                any(previous.get(key) != config.get(key) for key in
                    ('libraries', 'engine_lowering', 'fp_status_liveness', 'vfp_alignment', 'f_tier', 'baseline_emission'))):
                raise InputError('SR_FP_QUALIFICATION: reused preparation inputs differ')
            previous_state = read_json(prepared/'qualification-status.json')
            # Only completed construction is reusable, never execution prefixes.
            for library in config['libraries']:
                name = library['name']
                for kind, filename in (('target', 'link-summary.json'),
                                       ('coverage', 'coverage-summary.json')):
                    label = kind+'-'+name
                    artifact = prepared/kind/name
                    summary = read_json(artifact/filename)
                    if (label not in previous_state['completed'] or
                        summary.get('decision') != 'PASS' or summary.get('library') != name):
                        raise InputError('SR_FP_QUALIFICATION: reused preparation gate missing '+label)
                    if kind == 'coverage' and summary['artifact_identity'] != coverage_artifact_identity(
                        library=name, functions=summary['functions'], blocks=summary['blocks'],
                        image=artifact/'coverage-intercept.so'):
                        raise InputError('SR_FP_QUALIFICATION: reused coverage image differs '+name)
                    if kind == 'target' and (artifact/'product-intercept.so').stat().st_size != summary['output_bytes']:
                        raise InputError('SR_FP_QUALIFICATION: reused target extent differs '+name)
                    if label not in state['completed']:
                        state['completed'].append(label)
            write_json(root/'preparation-reuse.json', dict(decision='PASS',
                source=str(prepared), construction=str(construction_root),
                libraries=[item['name'] for item in config['libraries']],
                execution_evidence_reused=False))
            save_state()
        for library in config['libraries']:
            name = library['name']
            run('b2-'+name, ['tools/sr_structural_verify.py', '--library', name,
                '--source', library['source'], '--packets', library['packets'], '--census', library['census'],
                '--ownership', library['executable_ownership'], '--emit-library', emit/name,
                '--workers', str(config.get('structural_workers', config.get('workers', 4))),
                '--f-tier', config['f_tier'], '-o', root/'b2'/name,
                *(['--product-profile', config['product_profile']] if config.get('product_profile') else [])],
                output=root/'b2'/name)
        if args.gate is not None and args.gate != 'static-admission' and (
                gate_labels(config).index(args.gate) > gate_labels(config).index('static-admission')
                and 'static-admission' not in state['completed']):
            state['current_stage'] = args.gate
            raise InputError('SR_FP_QUALIFICATION: prerequisite gate not complete: static-admission')
        if args.gate == 'static-admission' and 'static-admission' in state['completed']:
            raise _GateDone()
        if 'static-admission' not in state['completed']:
            command = ['tools/sr_function_pilot_plan.py', '-o', root/'affected-plan', '--min-exact-pc-ratio', '1']
            if config.get('include_source_additions'):
                command += ['--include-source-additions']
            for library in config['libraries']:
                name = library['name']
                command += ['--library', ':'.join(map(str, (name, library['packets'], emit/name,
                    root/'b2'/name/'sr-s-tier-functions.jsonl'))),
                    '--affected-baseline', name+':'+str(Path(config['baseline_emission'])/name)]
            run('affected-plan', command, output=root/'affected-plan')
            state['current_stage'] = 'static-admission'
            publish, _ = stage_progress('static-admission')
            freeze_canaries(root, config, emit)
            publish(dict(phase='complete', progress=100))
            state['completed'].append('static-admission')
            save_state()
            if args.gate is not None:
                raise _GateDone()
        if args.through != 'static':
            for library in config['libraries']:
                name = library['name']
                run('target-'+name, ['tools/sr_function_target_link.py', emit/name, '-o', root/'target'/name],
                    output=root/'target'/name)
                run('coverage-'+name, ['tools/sr_function_coverage_build.py', emit/name,
                    '--workers', str(config.get('coverage_workers', config.get('workers', 4))),
                    '-o', root/'coverage'/name], output=root/'coverage'/name)
            settings = build_function_run_settings(config)
            if 'remote_devices' in config:
                devices_path = root/'remote-devices.json'
                write_json(devices_path, dict(devices=validate_devices(config['remote_devices'])))
                settings['remote_devices'] = str(devices_path)
            settings['native_helper_plan'] = str(root/'affected-plan')
            write_json(root/'function-run-config.json', settings)
            admission = read_json(root/'static-admission.json')
            for phase in ('canary', 'campaign'):
                if phase == 'campaign' and args.through != 'campaign':
                    break
                plan = root/(admission['canary_plan'] if phase == 'canary' else 'affected-plan')
                scope = read_json(plan/'pilot-summary.json')['scope']
                # The product's own prelinked images and first library's runner;
                # the legacy defaults are the Warband inputs this tool began with.
                common = ['tools/sr_function_pilot_run.py', '--pilot', plan, '--cohort-mode',
                    'affected' if scope == 'affected_functions' else 'pilot', '--prelinked-dir',
                    config.get('prelinked_dir', 'armport-workspace/runs/sr-c2-real-prelink-v4-20261001/prelinked'),
                    '--support-emit', emit/'libsr_guest_support.so', '--target-runner',
                    config.get('target_runner', prepared/'target'/config['libraries'][0]['name']
                               /'function-target-runner.so')]
                for key, value in settings.items():
                    if value is None:
                        continue  # Omitted optional limits retain unlimited defaults.
                    common += ['--'+key.replace('_', '-')] + ([] if value is True else [str(value)])
                gate = ['tools/sr_function_campaign_gate.py', '--plan', plan, '--scope', scope,
                        '--run', root/(phase+'-forward')]
                for library in config['libraries']:
                    name = library['name']
                    common += ['--library', ':'.join(map(str, (name, library['packets'], emit/name,
                        prepared/'target'/name, prepared/'coverage'/name)))]
                    gate += ['--library', ':'.join(map(str, (name, library['packets'], emit/name)))]
                run(phase+'-forward', [*common, '--execution-pass', phase+'-forward',
                    '-o', root/(phase+'-forward')], output=root/(phase+'-forward'))
                run(phase+'-forward-gate', [*gate, '--output', root/(phase+'-forward-gate.json')])
                run(phase+'-replay', [*common, '--execution-pass', phase+'-replay',
                    '-o', root/(phase+'-replay')], output=root/(phase+'-replay'))
                run(phase+'-replay-gate', [*gate, '--replay-run', root/(phase+'-replay'),
                    '--output', root/(phase+'-replay-gate.json')])
        if args.gate is not None:
            raise InputError('SR_FP_QUALIFICATION: gate was not reached: '+args.gate)
        state.update(decision='PASS', through=args.through)
    except _GateDone:
        gate_passed = True
        # One gate passed; the whole qualification decides PASS only in the
        # final full-mode stage, after every gate is complete.
        state.update(decision='RUNNING', current_stage=None)
        write_json(root/'gates'/(args.gate+'.json'), dict(gate=args.gate, decision='PASS'))
    except Exception as error:
        state.update(decision='STOP', failed_gate=state.get('current_stage', 'construction'), failure=str(error))
        summary_path = root/state['failed_gate']/'pilot-summary.json'
        if summary_path.is_file():
            failure = read_json(summary_path).get('failure') or {}
            detail = failure.get('message') if isinstance(failure, dict) else None
            if detail:
                state['failure'] += '; ' + str(detail)[:300]
    release_status_reserve()
    save_state()
    complete = state['decision'] == 'PASS' and args.through == progress_through
    overall_progress = (100.0 if complete else
                        100.0 * len(state['completed']) / stage_count)
    terminal = dict(stage='sr-fp-status-qualification [%d/%d stages complete]' % (
        len(state['completed']), stage_count), phase=state['decision'],
        progress=100.0 if state['decision'] == 'PASS' and state['completed'] else 0.0,
        total_progress_all_tasks=overall_progress,
        cpus_active=0, cpus_total=1, eta=0)
    if gate_passed:
        terminal.update(phase='gate %s PASS' % args.gate, progress=100.0)
    if state['decision'] == 'STOP':
        terminal['phase'] = 'STOP: %s; %s' % (state['failed_gate'], state['failure'])
        event_path = root/'qualification-child-progress.json'
        try:
            latest = read_json(event_path)
            event = latest.get('event')
            if (latest.get('completed_stages') == len(state['completed'])
                    and isinstance(event, dict)):
                current = min(100.0, max(0.0, float(event.get('progress', 0))))
                terminal['progress'] = current
                terminal['total_progress_all_tasks'] = 100.0 * (
                    len(state['completed']) + current / 100.0
                ) / stage_count
        except (OSError, ValueError, TypeError):
            pass
    reporter.report(terminal)
    print('fp_qualification=%s through=%s completed=%d' % (state['decision'], args.through, len(state['completed'])))
    if args.gate is not None:
        return 0 if gate_passed else 1
    return 0 if state['decision'] == 'PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())

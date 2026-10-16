#!/usr/bin/env python3
"""Offline L4 source/recorder preparation; stop before device work on failure."""
import argparse
from collections import Counter
from pathlib import Path
import subprocess
import sys

from armport.io import read_json, write_json
from armport.sr_replay import build_replay_plan, compare_traces
from armport.sr_replay_payloads import materialize_payloads
from armport.sr_trace import EVENT_NAMES, load_trace_plan, reference_gate
from armport.sr_trace_nondeterminism import build_output_mask
from armport.workflow_progress import WorkflowProgress


STAGES = ('Comparator component checkpoint', 'Reference admission',
          'Freeze source output mask', 'Source alignment diagnostic')


def prepare(args):
    run = args.output.resolve()
    run.mkdir(parents=True, exist_ok=False)
    source = args.reference_root.resolve()
    pair = source/args.pair
    product = args.product_run.resolve()
    plan_path = source/'kit-payload/trace-plan.json'
    traces = [pair/f'run-{i}/M1.trace' for i in (1, 2)]
    workflow = WorkflowProgress(run/'progress-context.json', campaign='L4 / trace parity preparation', stages=STAGES)
    stage = STAGES[0]
    checkpoint = dict(card='L4', product_build=read_json(product/'product-candidate-boundary.json')['build_id'], status='RUNNING',
                      exact_pc_promotion=0, exact_pc_denominator=None,
                      v1='COMPLETE', product_execution='NOT_RUN', apk_installation='NOT_RUN')
    write_json(run/'plan.json', dict(schema='armport_sr_l4_preparation_v1', stages=STAGES,
        reference_plan=str(plan_path), reference_traces=list(map(str, traces)), product_run=str(product),
        replay_scope='complete source-derived M1 nondeterminism import set; structural events remain strict',
        masking='observed output fields only; inputs, aliases, extents and call order strict',
        device_work='record-only first; admit replay only when target alignment requires it',
        cache_policy='existing shared caches untouched'))
    try:
        with workflow.stage(stage):
            with (run/'component-checkpoint.log').open('x') as log:
                subprocess.run([sys.executable, '-m', 'unittest', 'tests.test_sr_trace_nondeterminism',
                                'tests.test_sr_replay'], stdout=log, stderr=subprocess.STDOUT, check=True)
            print('L4 components=PASS', flush=True)
        stage = STAGES[1]
        with workflow.stage(stage):
            plan = load_trace_plan(plan_path)
            gate = reference_gate(plan_path, [p.parent for p in traces], required_scenarios=('M1',))
            if gate != read_json(pair/'paired-m1-gate.json') or gate['decision'] != 'PASS':
                raise ValueError('REFERENCE_GATE_CHANGED_OR_FAILED')
            sessions = set()
            payloads = []
            for i, trace in enumerate(traces, 1):
                observation = read_json(trace.parent/'observation.json')
                if (observation.get('decision') != 'PASS' or observation.get('state') != 'stopped'
                        or observation.get('game_process_ended') is not True
                        or observation.get('scenario') != 'M1'):
                    raise ValueError('SOURCE_FINALIZATION_REQUIRED')
                sessions.add(observation['session_id'])
                payload = materialize_payloads(trace.with_suffix('.payloads.raw'), plan, trace,
                                              run/f'source-{i}-payloads.json')
                payloads.append(dict(buffers=payload['buffers'], bytes=payload['bytes']))
            if len(sessions) != 2:
                raise ValueError('INDEPENDENT_SOURCE_SESSIONS_REQUIRED')
            diagnostic = read_json(product/'diagnostic-kit/record-only-integration.json')
            linked = read_json(product/'linked-text-gate-v2.json')
            if (diagnostic.get('decision') != 'GENERATED' or diagnostic.get('replay_imports') != 0
                    or diagnostic.get('reference_rows') != 0 or linked.get('decision') != 'PASS'):
                raise ValueError('RECORD_ONLY_PRODUCT_CONFIGURATION_REQUIRED')
            current_plan = load_trace_plan(product/'record-trace-plan.json')
            # A capture-only profile can change sampling, but cannot quietly
            # change the source ABI/buffer projection paired by the recorder.
            source_imports = [{k: v for k, v in m.items() if k != 'sample_limit'} for m in plan['imports']]
            current_imports = [{k: v for k, v in m.items() if k != 'sample_limit'} for m in current_plan['imports']]
            if plan['boundary_ledger_id'] != current_plan['boundary_ledger_id'] or source_imports != current_imports:
                raise ValueError('REFERENCE_DIAGNOSTIC_ABI_PROJECTION_DIFFERS')
            sampling = [a['symbol'] for a, b in zip(plan['imports'], current_plan['imports'], strict=True)
                        if a.get('sample_limit') != b.get('sample_limit')]
            if any(a['trace_policy'] == 'sample' and a['symbol'] in sampling for a in plan['imports']):
                raise ValueError('REFERENCE_DIAGNOSTIC_SAMPLING_DIFFERS')
            write_json(run/'reference-admission.json', dict(decision='PASS', scenario='M1',
                independent_sessions=2, payloads=payloads, imports=len(plan['imports']),
                diagnostic_instrumented_slots=diagnostic['instrumented_slots'],
                unused_always_policy_sample_limit_difference=sampling,
                m3_paired_traces=len(list(source.glob('**/M3.trace'))), v1='COMPLETE'))
            print('L4 reference=PASS independent_M1=2 imports='+str(len(plan['imports'])), flush=True)
        stage = STAGES[2]
        with workflow.stage(stage):
            mask = build_output_mask(plan_path, traces, scenario='M1')
            write_json(run/'source-output-mask.json', mask)
            nondeterminism = gate['nondeterminism_set']['M1']['imports']
            symbols = sorted(set(nondeterminism) - set(EVENT_NAMES.values()))
            write_json(run/'replay-scope.json', dict(scenario='M1', symbols=symbols,
                structural_events=sorted(set(nondeterminism).intersection(EVENT_NAMES.values())),
                policy='predeclared from complete paired reference; no candidate-derived selection'))
            print('L4 mask=FROZEN imports='+str(len(mask['fields']))+' replay_scope='+str(len(symbols)), flush=True)
        stage = STAGES[3]
        with workflow.stage(stage):
            # Source/source differences do not require replay before the first
            # record-only target capture. L4 explicitly leaves that backend free
            # of replay binding. Retain the replay diagnostic without turning
            # unsupported optional bindings into a recording-admission gate.
            comparison = compare_traces(plan_path, traces[0], traces[1], output_mask_path=run/'source-output-mask.json')
            write_json(run/'source-alignment-diagnostic.json', comparison)
            if comparison['decision'] != 'PASS':
                replay = build_replay_plan(plan_path, traces[0], symbols)
                write_json(run/'nondeterminism-replay-admission.json', replay)
                if replay['decision'] != 'READY':
                    counts = dict(sorted(Counter(replay['unsupported'].values()).items()))
                    checkpoint.update(replay_configuration='UNQUALIFIED_IF_NEEDED',
                        replay_imports=len(symbols), admitted_replay_imports=len(symbols)-len(replay['unsupported']),
                        reason_counts=counts, first_source_difference={k: comparison['first_divergence'][k]
                            for k in ('reference_thread', 'sequence', 'reason')},
                        next=['Build a fresh diagnostic kit with implemented lifecycle/control support',
                              'Capture M1 record-only and compare against the frozen reference',
                              'Qualify only source-set replay/resource bindings needed by target divergence',
                              'Admit and compare the M3 menu route'])
            checkpoint.update(status='COMPARATOR_PREPARED', m1_target_parity='NOT_RUN', m3_target_parity='NOT_RUN',
                              recording_requires_replay=False)
        write_json(run/'checkpoint.json', checkpoint)
        return 0
    except Exception as exc:
        checkpoint.update(status='STOPPED', stage=stage, reason=str(exc), background_jobs=0)
        write_json(run/'checkpoint.json', checkpoint)
        counts = checkpoint.get('reason_counts', {})
        print('L4 decision=STOP gate='+checkpoint.get('failed_gate', stage)+
              ' replay_admitted='+str(checkpoint.get('admitted_replay_imports', 0))+'/'+
              str(checkpoint.get('replay_imports', 0))+' exact_pc_promotion=0 denominator=NOT_MEASURED reasons='+
              (','.join(f'{k}:{v}' for k, v in counts.items()) or type(exc).__name__), flush=True)
        return 2


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--reference-root', type=Path, required=True)
    parser.add_argument('--pair', default='paired-m1-v4')
    parser.add_argument('--product-run', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    raise SystemExit(prepare(parser.parse_args()))

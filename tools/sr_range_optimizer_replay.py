#!/usr/bin/env python3
"""Replay O2 v2 against immutable, complete ARM32 source batches.

This is the SR instruction-template campaign, not a Mproj function-unit
campaign. It retains SR-A5 source batches, canonical form ledgers and all
original case contracts. Only its statically declared affected PCs are counted.
"""
from __future__ import annotations

import argparse
import os
import tempfile
import threading
import time
from collections import Counter
from pathlib import Path

from armport.errors import InputError
from armport.io import read_json, read_jsonl, sha256_file, stable_digest, write_json
from armport.progress_reporting import ProgressReporter
from armport.sr_qualification_replay import load_integer_extension
from armport.sr_qualify import (
    SrOracleHttpClient, SrQualificationRun, _template_hash, build_form_ledger,
    publish_qualification_run, qualify_oracle_result,
)
from armport.sr_qualify_int import INTEGER_BINDINGS, _assemble_cases, _integer_pages, shard_integer_cases
from armport.sr_range_optimizer import RangeOptimizerTemplateRegistry
from armport.sr_target_exec import NativeTargetExecutor, build_native_executor
from armport.sr_template_core import TemplateContext
from armport.sr_templates_int import integer_template_registry
from armport.sr_vectors import NativeVectorGenerator, build_native_vector_generator


def case_key(case):
    return case.template_instance.library, case.template_instance.isa, case.template_instance.encoding.hex()


def source_groups(admission):
    source_plan = Path(admission['source_extension']).parent
    results = Path(admission['source_extension_results']).parent
    preserved, fresh, extension = load_integer_extension(source_plan, results)
    config = read_json(Path(admission['source_config']))
    baseline = read_json(Path(config['campaigns']['a5'])/'qualification-plan.json')
    delta = read_json(Path(admission['source_config']).parent/'a5-campaign/qualification-plan.json')
    count = baseline['instances']
    if ([c.instance_id for c in preserved[:count]] != list(range(1, count+1))
            or [c.instance_id for c in preserved[count:]] != delta['fresh_instance_ids']):
        raise InputError('SR_O2_REPLAY: original source batch boundary changed')
    groups = (shard_integer_cases(preserved[:count]), shard_integer_cases(preserved[count:]), extension)
    if len(groups[0]) != baseline['shards']:
        raise InputError('SR_O2_REPLAY: original source shard count changed')
    return (*preserved, *fresh), groups, config, read_json(source_plan/'replay-plan.json')


def phase_batches(admission, extension_plan):
    campaign = {(g['source_group'], ordinal) for g in admission['campaign_groups']
                for ordinal in g['shard_ordinals']}
    canary = {(g['source_group'], ordinal) for g in admission['canary_groups']
              for ordinal in g['shard_ordinals']}
    # Cover the R2 source extension and VERIFY's new-source semantic canaries
    # as well as the common rewrite-shape representatives. All are static.
    canary.update((1, ordinal) for group, ordinal in campaign if group == 1)
    canary.update((2, ordinal+1) for ordinal in extension_plan['canary_shards']
                  if (2, ordinal+1) in campaign)
    if not canary or not canary <= campaign:
        raise InputError('SR_O2_REPLAY: canary batch is outside predeclared campaign')
    return sorted(canary), sorted(campaign)


def freeze(admission_path, output):
    if output.exists():
        raise InputError('SR_O2_REPLAY: fresh execution contract required')
    admission = read_json(admission_path)
    if admission.get('decision') != 'READY' or admission['admission_exact_pc']['numerator'] != admission['admission_exact_pc']['denominator']:
        raise InputError('SR_O2_REPLAY: exact source admission must pass')
    cases, groups, config, extension_plan = source_groups(admission)
    index = {case_key(c): c for c in cases}
    weights = Counter()
    for row in read_jsonl(Path(admission['profile']).parent/'affected-instances.jsonl'):
        for library, weight in row['exact_pc_weights'].items():
            case = index.get((library, row['isa'], row['encoding']))
            if case is None and library == 'libfmodex.so':
                case = index.get(('libsr_guest_support.so', row['isa'], row['encoding']))
            if case is None:
                raise InputError('SR_O2_REPLAY: missing declared source contract')
            weights[case.instance_id] += weight
    if (set(weights) != set(admission['affected_instance_ids'])
            or sum(weights.values()) != admission['admission_exact_pc']['denominator']):
        raise InputError('SR_O2_REPLAY: exact-PC affected cohort changed')
    canary, campaign = phase_batches(admission, extension_plan)
    body = {'schema': 'sr_o2_v2_execution_contract_v1', 'decision': 'READY',
            'admission': str(admission_path), 'admission_sha256': sha256_file(admission_path),
            'source_contract_identity': extension_plan['contract_identity'],
            'candidate_version': 'v2', 'cache': config['cache'], 'cache_read_policy': 'cache-only',
            'affected_weights': {str(i):w for i,w in weights.items()}, 'phases': {}}
    for phase, batches in [('canary', canary), ('campaign', campaign)]:
        values = [c for group, ordinal in batches for c in groups[group][ordinal-1]]
        identifiers = {c.instance_id for c in values}
        if len(identifiers) != len(values):
            raise InputError('SR_O2_REPLAY: duplicate source cases')
        body['phases'][phase] = {'batches': batches, 'instances': len(values),
            'vectors': sum(c.vector_count for c in values),
            'exact_pc_denominator': sum(w for i,w in weights.items() if i in identifiers)}
    body['contract_identity'] = stable_digest(body)
    write_json(output, body)
    print('v2-contract=READY canary_exact_pc='+str(body['phases']['canary']['exact_pc_denominator'])+
          ' campaign_exact_pc='+str(body['phases']['campaign']['exact_pc_denominator']))


def validate_ledger(path, cases, registry, oracle=None):
    ledger = read_json(path)
    if ledger.get('form_ledger_id') != stable_digest({k:v for k,v in ledger.items() if k!='form_ledger_id'}):
        raise InputError('SR_O2_REPLAY: canonical merged ledger identity changed')
    records = {}
    source = {} if oracle is None else {r.instance_id:r.observation_digest.hex() for r in oracle.instances}
    for form in ledger['forms']:
        for record in form['instances']:
            i = record['instance_id']
            if i in records:
                raise InputError('SR_O2_REPLAY: repeated ledger case')
            records[i] = (form,record)
    if set(records) != {c.instance_id for c in cases}:
        raise InputError('SR_O2_REPLAY: canonical merge is incomplete')
    for case in cases:
        form, record = records[case.instance_id]
        instance = case.template_instance
        candidate = registry.emit(instance,TemplateContext.create(case.instance_id,guest_pc=case.guest_pc))
        digest = record.get('device_result_digest')
        if (form['form_key'] != dict(case.form_key) or record.get('status') != 'qualified'
                or record.get('instance') != {'isa':instance.isa,'encoding':instance.encoding.hex(),'it_cond':instance.it_cond}
                or record.get('vector_count') != case.vector_count
                or record.get('accepted_pc_count') != case.accepted_pc_count
                or record.get('fallback_pc_count') != case.fallback_pc_count
                or record.get('template_hash') != _template_hash(candidate)
                or not isinstance(digest,str) or len(digest)!=64
                or any(c not in '0123456789abcdef' for c in digest)
                or digest != record.get('host_result_digest')
                or (oracle is not None and digest != source[case.instance_id])):
            raise InputError('SR_O2_REPLAY: candidate/source evidence contract differs')
    return [records[c.instance_id][1] for c in cases]


def execute(contract_path, endpoint, phase, output, canary_result=None):
    if output.exists():
        raise InputError('SR_O2_REPLAY: fresh result namespace required')
    contract = read_json(contract_path)
    if contract['contract_identity'] != stable_digest({k:v for k,v in contract.items() if k!='contract_identity'}):
        raise InputError('SR_O2_REPLAY: frozen execution contract changed')
    admission_path = Path(contract['admission'])
    if sha256_file(admission_path) != contract['admission_sha256']:
        raise InputError('SR_O2_REPLAY: source admission changed')
    cases, groups, _, source_plan = source_groups(read_json(admission_path))
    if source_plan['contract_identity'] != contract['source_contract_identity']:
        raise InputError('SR_O2_REPLAY: source batches changed')
    registry = RangeOptimizerTemplateRegistry(integer_template_registry(),'v2')
    canary_batches = set()
    if phase == 'campaign':
        if canary_result is None:
            raise InputError('SR_O2_REPLAY: campaign requires a complete canary')
        canary = read_json(canary_result/'summary.json')
        if (canary.get('decision')!='PASS' or canary.get('phase')!='canary'
                or canary.get('contract_identity')!=contract['contract_identity']
                or canary['exact_pc']['numerator'] != contract['phases']['canary']['exact_pc_denominator']):
            raise InputError('SR_O2_REPLAY: canary gate has not passed')
        canary_batches = {tuple(b) for b in contract['phases']['canary']['batches']}
    phase_plan = contract['phases'][phase]
    selected = tuple(c for group,ordinal in phase_plan['batches'] for c in groups[group][ordinal-1])
    weights = {int(i):w for i,w in contract['affected_weights'].items()}
    output.mkdir(parents=True)
    reporter = ProgressReporter(script_name='sr-live-o2-v2-replay')
    started = time.monotonic()
    event = {'stage':'sr-o2-v2-'+phase,'phase':'construction','items_completed':0,
             'items_total':phase_plan['instances'],'cache_hits':0,'cache_misses':0}
    stop = threading.Event()
    def heartbeat():
        while not stop.wait(15): reporter.report(event)
    thread = threading.Thread(target=heartbeat,daemon=True)
    thread.start();reporter.report(event)
    summary = {'schema':'sr_o2_v2_replay_result_v1','decision':'STOP','phase':phase,
        'contract_identity':contract['contract_identity'],'endpoint':endpoint,
        'exact_pc':{'numerator':0,'denominator':phase_plan['exact_pc_denominator']},
        'cache':{'hits':0,'misses':0},'host_seconds':0.0,'oracle_seconds':0.0,
        'carried_canary_instances':0,'executed_instances':0,'failed_gate':None}
    clients = {};records = []
    try:
        with tempfile.TemporaryDirectory(prefix='v2-replay-',dir=output) as temporary:
            root = Path(temporary)
            vectors = NativeVectorGenerator(build_native_vector_generator(root/'vectors.so'))
            executor = NativeTargetExecutor(build_native_executor(root/'executor.so'))
            for group,ordinal in phase_plan['batches']:
                shard = groups[group][ordinal-1]
                label = f'g{group}-s{ordinal:04d}'
                event['phase'] = label+'-source-cache'
                library = shard[0].template_instance.library
                if library not in clients:
                    clients[library] = SrOracleHttpClient(endpoint,os.environ['ARMPORT_TOKEN'],
                        Path(contract['cache']),census_binding=INTEGER_BINDINGS[library],cache_read_policy='cache-only')
                    write_json(output/('worker-'+library+'.json'),clients[library].capabilities)
                pages = _integer_pages(shard)
                oracle, hit, seconds = clients[library].execute(shard,pages,full_observations=False,
                                                              run_label=output.name+'-'+label)
                summary['cache']['hits'] += int(hit);summary['cache']['misses'] += int(not hit)
                summary['oracle_seconds'] += seconds
                if (group,ordinal) in canary_batches:
                    carried = validate_ledger(canary_result/label/'form-ledger.json',shard,registry,oracle)
                    records.extend(carried)
                    summary['carried_canary_instances'] += len(shard)
                else:
                    event['phase'] = label+'-construction'
                    assembled = _assemble_cases(shard,registry)
                    event['phase'] = label+'-compare';reporter.report(event)
                    run = qualify_oracle_result(shard,oracle,registry=registry,vector_generator=vectors,
                        target_executor=executor,pages=pages,assembled_templates=assembled)
                    report = publish_qualification_run(output/label,run,cache_hits=int(hit),
                        cache_misses=int(not hit),oracle_seconds=seconds,gate_name='sr-o2-v2-'+phase)
                    summary['host_seconds'] += run.host_seconds
                    summary['executed_instances'] += len(shard)
                    if report['decision']!='PASS' or set(run.status_counts)!={'qualified'}:
                        bad = [r for f in run.ledger['forms'] for r in f['instances'] if r['status']!='qualified']
                        summary.update(failed_gate='forward',failed_batch=label,
                            failure_counts=dict(run.status_counts),failed_instance_ids=[r['instance_id'] for r in bad])
                        raise InputError('SR_O2_REPLAY: candidate/source digest mismatch; complete failing ledger preserved')
                    records.extend(validate_ledger(output/label/'form-ledger.json',shard,registry,oracle))
                event.update(items_completed=len(records),cache_hits=summary['cache']['hits'],
                             cache_misses=summary['cache']['misses'])
                reporter.report(event)
            ledger = build_form_ledger(selected,records)
            merged = SrQualificationRun(ledger,(),Counter(r['status'] for r in records),summary['host_seconds'])
            publish_qualification_run(output/'merged',merged,cache_hits=summary['cache']['hits'],
                cache_misses=summary['cache']['misses'],oracle_seconds=summary['oracle_seconds'],gate_name='sr-o2-v2-'+phase)
            verified = validate_ledger(output/'merged/form-ledger.json',selected,registry)
            promoted = sum(weights.get(r['instance_id'],0) for r in verified)
            if promoted != summary['exact_pc']['denominator']:
                raise InputError('SR_O2_REPLAY: exact-PC coverage is incomplete')
            summary['exact_pc']['numerator'] = promoted
            summary['decision'] = 'PASS'
    except Exception as error:
        summary['failure'] = str(error)
        summary['failed_gate'] = summary['failed_gate'] or event['phase']
    finally:
        summary['wall_seconds'] = time.monotonic()-started
        write_json(output/'summary.json',summary)
        stop.set();thread.join();event['phase']=summary['decision'];reporter.report(event)
    print('v2-'+phase+'='+summary['decision']+' exact_pc='+str(summary['exact_pc']['numerator'])+
          '/'+str(summary['exact_pc']['denominator'])+' cache_hits='+str(summary['cache']['hits'])+
          ' misses='+str(summary['cache']['misses'])+' carried='+str(summary['carried_canary_instances']))
    if summary.get('failure'): print('gate='+summary['failed_gate']+' failure='+summary['failure'])
    return 0 if summary['decision']=='PASS' else 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command',required=True)
    p = commands.add_parser('plan');p.add_argument('--admission',type=Path,required=True)
    p.add_argument('--output',type=Path,required=True)
    p = commands.add_parser('run');p.add_argument('--contract',type=Path,required=True)
    p.add_argument('--endpoint',required=True);p.add_argument('--phase',choices=['canary','campaign'],required=True)
    p.add_argument('--output',type=Path,required=True);p.add_argument('--canary-result',type=Path)
    args = parser.parse_args()
    if args.command=='plan':
        freeze(args.admission,args.output);return 0
    return execute(args.contract,args.endpoint,args.phase,args.output,args.canary_result)


if __name__=='__main__':raise SystemExit(main())

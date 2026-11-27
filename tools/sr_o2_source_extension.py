#!/usr/bin/env python3
"""Freeze and execute missing O2 integer source contracts without rebatching history.

The shipped-profile worklist declares evidence weights, not ownership promotion.
Existing cases remain byte-for-byte unchanged; only new IDs are appended. LIVE
must consume the frozen cases and shards, rather than regenerate ordinals from
an enlarged census. Native base/v1 replay is separate from LIVE v2 acceptance.
"""
from __future__ import annotations
import argparse
from collections import Counter
from dataclasses import asdict, replace
import json
import os
from pathlib import Path
import tempfile
import threading
import time

from armport.errors import InputError
from armport.io import read_json, read_jsonl, stable_digest, write_json, write_jsonl
from armport.progress_reporting import ProgressReporter
from armport.sr_product import LEGACY_PROFILE, load_product_profile, product_image_ranges
from armport.sr_qualify import (SrOracleHttpClient, SrQualificationCase,
    SrQualificationRun, build_form_ledger, publish_qualification_run,
    qualify_with_oracle_client)
from armport.sr_qualify_int import (INTEGER_BINDINGS, IntegerQualificationPlan,
    _assemble_cases, _form_text, _integer_pages, build_integer_qualification_plan,
    select_integer_canary, shard_integer_cases)
from armport.sr_qualify_mem import _GuestImage
from armport.sr_range_optimizer import RangeOptimizerTemplateRegistry
from armport.sr_template_core import TemplateInstance, TemplateContext
from armport.sr_template_lint import lint_template_text
from armport.sr_templates_int import integer_template_registry
from armport.sr_target_exec import NativeTargetExecutor, build_native_executor
from armport.sr_vectors import NativeVectorGenerator, build_native_vector_generator


def record(case):
    result = asdict(case)
    result['template_instance']['encoding'] = case.template_instance.encoding.hex()
    return result


def restore(row):
    row = dict(row)
    instance = dict(row.pop('template_instance'))
    instance['encoding'] = bytes.fromhex(instance['encoding'])
    for key in ('oracle_landings', 'host_landings'):
        if row[key]:
            raise InputError('SR_O2_EXTENSION: unsupported landing contract')
        row[key] = ()
    return SrQualificationCase(template_instance=TemplateInstance(**instance), **row)


def source_link_pc(library, guest_pc, *, image_ranges=None):
    """Worklists use relocated guest PCs; original ELFs use link addresses."""
    if image_ranges is None:
        image_ranges = product_image_ranges(load_product_profile())
    bounds = image_ranges.get(library)
    if bounds is None or not bounds[0] <= guest_pc < bounds[1]:
        raise InputError('SR_O2_EXTENSION: guest PC outside declared source window')
    return guest_pc - bounds[0]


def freeze(config_path, worklist_path, census_path, output):
    if output.exists():
        raise InputError('SR_O2_EXTENSION: fresh plan namespace required')
    config = read_json(config_path)
    image_ranges = product_image_ranges(
        load_product_profile(Path(config.get('product_profile') or LEGACY_PROFILE)))
    before = build_integer_qualification_plan([Path(p) for p in config['censuses']],
        baseline_censuses=[Path(p) for p in config['baseline_censuses']])
    existing = {(c.template_instance.library, c.template_instance.isa,
                 c.template_instance.encoding.hex()) for c in before.cases}
    census = {}
    for row in read_jsonl(census_path):
        inst = TemplateInstance.from_census_record(row)
        key = (inst.library, inst.isa, inst.encoding.hex())
        if key in census:
            raise InputError('SR_O2_EXTENSION: ambiguous source census')
        census[key] = (inst,row)
    rows = list(read_jsonl(worklist_path))
    keys = [(r['library'], r['isa'], r['encoding']) for r in rows]
    if not rows or len(set(keys)) != len(keys) or set(keys) & existing:
        raise InputError('SR_O2_EXTENSION: duplicate or existing replay contract')
    registry = integer_template_registry()
    forms = {_form_text(c) for c in before.cases}
    fresh = []
    images = {}
    try:
        for ordinal, row in enumerate(rows, max(c.instance_id for c in before.cases)+1):
            source = census.get((row['library'], row['isa'], row['encoding']))
            inst = None if source is None else source[0]
            if (inst is None or row['pc_context'] != 0 or inst.isa != 'A32'
                    or inst.it_cond is not None or inst.form_key['base_mnemonic'] != row['family']
                    or type(row['exact_pcs']) is not int or row['exact_pcs'] <= 0):
                raise InputError('SR_O2_EXTENSION: missing/unsupported source facts')
            library = inst.library
            if library not in images:
                images[library] = _GuestImage(Path(config['sources'][library]))
            # Profile samples may come from another library sharing this
            # encoding. Qualify the declared library's independent exemplar.
            # pc_context=0 above excludes PC-dependent instance contracts.
            link_pc = source[1]['exemplar_pcs'][0]
            bounds = image_ranges.get(library)
            if bounds is None:
                raise InputError('SR_O2_EXTENSION: library absent from product image ranges')
            pc = bounds[0] + link_pc
            link_pc = source_link_pc(library, pc, image_ranges=image_ranges)
            if images[library].page(link_pc & ~4095)[link_pc & 4095:(link_pc & 4095)+4] != inst.encoding:
                raise InputError('SR_O2_EXTENSION: independent ELF bytes disagree')
            case = SrQualificationCase(ordinal, pc,
                (0xA500000000000000 + ordinal * 0x10001) & 0xffffffffffffffff,
                64, inst, dict(inst.form_key), row['exact_pcs'], 0)
            form = _form_text(case)
            if form not in forms:
                forms.add(form); case = replace(case, vector_count=4096)
            emission = registry.emit(inst, TemplateContext.create(ordinal, guest_pc=pc))
            if emission.trap_code or lint_template_text(emission):
                raise InputError('SR_O2_EXTENSION: template construction failed')
            fresh.append(case)
    finally:
        for image in images.values(): image.close()
    shards = shard_integer_cases(fresh)
    _, labels = select_integer_canary(IntegerQualificationPlan(tuple(fresh),0,0,0),
                                     require_all_strata=False)
    for case in fresh:
        labels.setdefault('family:'+case.form_key['base_mnemonic'], case.instance_id)
        labels.setdefault('condition:'+str(case.form_key.get('condition_class')), case.instance_id)
        labels.setdefault('flags:'+str(case.form_key.get('s_bit')), case.instance_id)
    representatives = set(labels.values())
    canary = [i for i,s in enumerate(shards) if any(c.instance_id in representatives for c in s)]
    order = canary + [i for i in range(len(shards)) if i not in canary]
    output.mkdir(parents=True)
    write_jsonl(output/'preserved-cases.jsonl', [record(c) for c in before.cases])
    write_jsonl(output/'extension-cases.jsonl', [record(c) for c in fresh])
    body = dict(schema='sr_o2_source_extension_v1', source_config=str(config_path),
        worklist=str(worklist_path), source_census=str(census_path), cache=config['cache'],
        preserved_instances=len(before.cases), fresh_instances=len(fresh),
        exact_pc_denominator=sum(c.accepted_pc_count for c in fresh),
        family_exact_pcs=dict(Counter({k:sum(c.accepted_pc_count for c in fresh
            if c.form_key['base_mnemonic']==k) for k in {c.form_key['base_mnemonic'] for c in fresh}})),
        vectors=sum(c.vector_count for c in fresh), strata=labels,
        shards=[[c.instance_id for c in s] for s in shards], canary_shards=canary,
        execution_order=order, required_exact_fraction=1.0, cache_read_policy='fresh',
        evidence_only=True, promotion_exact_pc=0,
        contract_identity=stable_digest({'preserved':[record(c) for c in before.cases],
            'fresh':[record(c) for c in fresh], 'shards':[[c.instance_id for c in s] for s in shards]}),
        decision='READY')
    write_json(output/'replay-plan.json',body)
    print(f"extension=READY encodings={len(fresh)} exact_pc={body['exact_pc_denominator']} vectors={body['vectors']} shards={len(shards)} canary_shards={len(canary)} preserved={len(before.cases)}")


class RecordingClient(SrOracleHttpClient):
    def _append_cache(self, key, raw, *, rejected=False):
        parent = self.cache_dir/'rejected' if rejected else self.cache_dir
        prior = set(parent.glob(key+'*.bin'))
        super()._append_cache(key,raw,rejected=rejected)
        self.artifacts.extend(str(p) for p in sorted(set(parent.glob(key+'*.bin'))-prior))


def execute(plan_dir, endpoint, output):
    if output.exists(): raise InputError('SR_O2_EXTENSION: fresh result namespace required')
    plan=read_json(plan_dir/'replay-plan.json')
    preserved=list(read_jsonl(plan_dir/'preserved-cases.jsonl'))
    rows=list(read_jsonl(plan_dir/'extension-cases.jsonl'))
    if stable_digest({'preserved':preserved,'fresh':rows,'shards':plan['shards']}) != plan['contract_identity']:
        raise InputError('SR_O2_EXTENSION: frozen contract differs')
    cases={c.instance_id:c for c in map(restore,rows)}
    output.mkdir(parents=True)
    reporter=ProgressReporter(script_name='sr-verify-o2-source-extension')
    state=dict(stage='sr-o2-source',phase='worker-admission',items_completed=0,items_total=len(rows))
    stop=threading.Event()
    def heartbeat():
        while not stop.wait(15): reporter.report(state)
    reporter.report(state)
    thread=threading.Thread(target=heartbeat,daemon=True);thread.start()
    artifacts=[]; qualified=[]; hits=misses=0; oracle_seconds=host_seconds=0.0
    summary=dict(schema='sr_o2_source_extension_result_v1',decision='STOP',endpoint=endpoint,
        replay_plan=str(plan_dir/'replay-plan.json'),exact_pc_numerator=0,
        exact_pc_denominator=plan['exact_pc_denominator'],promotion_exact_pc=0)
    try:
        client=RecordingClient(endpoint,os.environ['ARMPORT_TOKEN'],Path(plan['cache']),
            census_binding=INTEGER_BINDINGS['libfmodex.so'],cache_read_policy='fresh')
        client.artifacts=artifacts
        write_json(output/'worker-capabilities.json',dict(endpoint=endpoint,**client.capabilities))
        with tempfile.TemporaryDirectory(prefix='o2-source-',dir=output) as temporary:
            root=Path(temporary)
            vectors=NativeVectorGenerator(build_native_vector_generator(root/'vectors.so'))
            executor=NativeTargetExecutor(build_native_executor(root/'executor.so'))
            base=integer_template_registry()
            for ordinal in plan['execution_order']:
                shard=tuple(cases[i] for i in plan['shards'][ordinal])
                state['phase']=f"{'canary' if ordinal in plan['canary_shards'] else 'campaign'}-shard-{ordinal+1}"
                reporter.report(state)
                for phase, registry in [('source',base),('v1',RangeOptimizerTemplateRegistry(base,'v1'))]:
                    client.cache_read_policy='fresh' if phase=='source' else 'cache-only'
                    result=qualify_with_oracle_client(client,shard,registry=registry,
                        vector_generator=vectors,target_executor=executor,pages=_integer_pages(shard),
                        run_label=f'{output.name}-{ordinal+1:04d}-{phase}',
                        assembled_templates=_assemble_cases(shard,registry))
                    report=publish_qualification_run(output/f'shard-{ordinal+1:04d}-{phase}',result.run,
                        cache_hits=result.cache_hits,cache_misses=result.cache_misses,
                        oracle_seconds=result.oracle_seconds,gate_name='sr-o2-source-'+phase)
                    hits+=result.cache_hits;misses+=result.cache_misses
                    oracle_seconds+=result.oracle_seconds;host_seconds+=result.run.host_seconds
                    if report['decision']!='PASS' or set(result.run.status_counts)!={'qualified'}:
                        raise InputError('SR_O2_EXTENSION: independent replay gate failed')
                qualified.extend(r for f in result.run.ledger['forms'] for r in f['instances'])
                state['items_completed']=len(qualified)
                summary['exact_pc_numerator']=sum(r['accepted_pc_count'] for r in qualified)
                write_json(output/'result-artifacts.json',dict(cache_artifacts=artifacts))
            ledger=build_form_ledger(tuple(cases.values()),qualified)
            run=SrQualificationRun(ledger,(),Counter(r['status'] for r in qualified),host_seconds)
            publish_qualification_run(output/'merged',run,cache_hits=hits,cache_misses=misses,
                oracle_seconds=oracle_seconds,gate_name='sr-o2-source-extension')
            if summary['exact_pc_numerator']!=summary['exact_pc_denominator']:
                raise InputError('SR_O2_EXTENSION: exact coverage incomplete')
            summary['decision']='PASS'
    except Exception as error:
        summary['failure']=str(error)
    finally:
        summary.update(cache_hits=hits,cache_misses=misses,oracle_seconds=oracle_seconds,
                       host_seconds=host_seconds,qualified_instances=len(qualified))
        write_json(output/'result-artifacts.json',dict(cache_artifacts=artifacts))
        write_json(output/'summary.json',summary)
        stop.set();thread.join();state['phase']=summary['decision'];reporter.report(state)
    print(f"extension={summary['decision']} exact_pc={summary['exact_pc_numerator']}/{summary['exact_pc_denominator']} qualified={len(qualified)} hits={hits} misses={misses}")
    if summary.get('failure'): print('failure='+summary['failure'])
    return 0 if summary['decision']=='PASS' else 1


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest='command',required=True)
    p=sub.add_parser('plan')
    for name in ('config','worklist','census','output'): p.add_argument('--'+name,type=Path,required=True)
    p=sub.add_parser('run');p.add_argument('--plan',type=Path,required=True)
    p.add_argument('--endpoint',required=True);p.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    if args.command=='plan':
        reporter=ProgressReporter(script_name='sr-verify-o2-source-extension')
        event=dict(stage='sr-o2-source',phase='freeze-contracts-and-source-proof',progress=0)
        stopped=threading.Event()
        def pulse():
            while not stopped.wait(15): reporter.report(event)
        thread=threading.Thread(target=pulse,daemon=True);thread.start();reporter.report(event)
        try:
            freeze(args.config,args.worklist,args.census,args.output)
            event.update(phase='READY',progress=100)
        except Exception as error:
            args.output.mkdir(parents=True,exist_ok=True)
            write_json(args.output/'construction-failure.json',dict(decision='STOP',
                gate='source-replay-construction',failure=str(error),
                config=str(args.config),worklist=str(args.worklist),census=str(args.census),
                worker_execution='NOT_RUN',promotion_exact_pc=0))
            event['phase']='STOP'
            raise
        finally:
            stopped.set();thread.join();reporter.report(event)
        return 0
    return execute(args.plan,args.endpoint,args.output)

if __name__=='__main__':raise SystemExit(main())

#!/usr/bin/env python3
"""Freeze current-owned source additions and replay complete standard family batches."""
from __future__ import annotations
import argparse
from collections import Counter
from dataclasses import asdict, replace
import os
from pathlib import Path
import tempfile
import threading
from armport.errors import InputError
from armport.io import read_json, read_jsonl, write_json, write_jsonl, write_gzip_jsonl, stable_digest, sha256_file
from armport.progress_reporting import ProgressReporter
from armport.sr_qualify import qualification_census_records, qualify_with_oracle_client, publish_qualification_run, build_form_ledger, SrQualificationRun
from armport.sr_qualify_int import INTEGER_BINDINGS, _integer_pages, _assemble_cases, _form_text
from armport.sr_qualify_mem import _GuestImage, _memory_pages, _patched_host_pages
from armport.sr_qualify_ctl import control_pages, control_host_pages, assemble_control_cases
from armport.sr_target_exec import NativeTargetExecutor, build_native_executor, SrMappedPage, SrLandingPad
from armport.sr_vectors import NativeVectorGenerator, build_native_vector_generator, SrMemoryVectorProfile, SrControlVectorProfile
from armport.sr_device_oracle import SrOracleLanding
from armport.sr_template_core import TemplateInstance, TemplateContext
from armport.sr_range_optimizer import RangeOptimizerTemplateRegistry
if __package__:
    from .sr_qualification_extend import FAMILIES
    from .sr_o2_source_extension import RecordingClient, record
else:
    from sr_qualification_extend import FAMILIES
    from sr_o2_source_extension import RecordingClient, record


def key(inst):
    return inst.library, inst.isa, inst.encoding.hex(), inst.it_cond


def restore(row):
    row=dict(row); inst=dict(row.pop('template_instance'));inst['encoding']=bytes.fromhex(inst['encoding'])
    for field,cls in [('oracle_landings',SrOracleLanding),('host_landings',SrLandingPad)]:
        row[field]=tuple(cls(**x) for x in row[field])
    for field,cls in [('memory_vector_profile',SrMemoryVectorProfile),('control_vector_profile',SrControlVectorProfile)]:
        if row[field] is not None:row[field]=cls(**row[field])
    from armport.sr_qualify import SrQualificationCase
    return SrQualificationCase(template_instance=TemplateInstance(**inst),**row)


def validate_request(request):
    body=dict(request); identity=body.pop('request_identity')
    if stable_digest(body)!=identity:raise InputError('OWNED_SOURCE: request boundary differs')
    rows=request['instructions']; keys=[(x['library'],x['isa'],x['encoding'],x['it_cond']) for x in rows]
    pcs=[(x['library'],pc['rva']) for x in rows for pc in x['owned_pcs']]
    if (len(set(keys))!=len(keys) or len(set(pcs))!=len(pcs) or len(rows)!=request['encodings']
        or len(pcs)!=request['owned_exact_pcs'] or request['exact_pc_promotion']!=0):
        raise InputError('OWNED_SOURCE: incomplete request accounting')
    counts=Counter()
    for row in rows:
        if row['owned_exact_pc_weight']!=len(row['owned_pcs']):raise InputError('OWNED_SOURCE: weight differs')
        counts[row['qualification_family']]+=len(row['owned_pcs'])
    if dict(counts)!=request['family_exact_pc_weights']:raise InputError('OWNED_SOURCE: routing weights differ')
    return {k:r for k,r in zip(keys,rows)}


def freeze(request_path,config_path,output):
    if output.exists():raise InputError('OWNED_SOURCE: fresh namespace required')
    request=read_json(request_path);wanted=validate_request(request);config=read_json(config_path)
    # Freeze source additions after all original accepted cases. Never change historical admission.
    historical=list(qualification_census_records([Path(x) for x in config['censuses']],INTEGER_BINDINGS,
        reason_prefix='OWNED_SOURCE',baseline_censuses=[Path(x) for x in config['baseline_censuses']]))
    current={}
    sources={}
    for component in request['components']:
        library=component['name'];image=_GuestImage(Path(component['source']))
        try:
            for row in read_jsonl(Path(component['census'])):
                inst=TemplateInstance.from_census_record(row)
                if key(inst) in wanted:
                    if key(inst) in current:raise InputError('OWNED_SOURCE: duplicate current census')
                    required=wanted[key(inst)]
                    if dict(inst.form_key)!=required['form_key']:raise InputError('OWNED_SOURCE: form changed')
                    for pc in required['owned_pcs']:
                        if pc['guest_pc']!=component['image_base']+pc['rva']:raise InputError('OWNED_SOURCE: guest binding differs')
                        address=pc['rva'];raw=image.page(address & ~4095)[address & 4095:(address & 4095)+len(inst.encoding)]
                        if raw!=inst.encoding:raise InputError('OWNED_SOURCE: original ELF bytes differ')
                    current[key(inst)]=dict(row,pc_count=required['owned_exact_pc_weight'],
                        ownership_pc_counts={'owned_packet':required['owned_exact_pc_weight']},
                        exemplar_pcs=[required['source_exemplar_rva']])
            sources[library]=dict(path=component['source'],sha256=sha256_file(Path(component['source'])),checked_exact_pcs=sum(len(r['owned_pcs']) for r in wanted.values() if r['library']==library))
        finally:image.close()
    if set(current)!=set(wanted):raise InputError('OWNED_SOURCE: census incomplete')
    for _,row in historical:
        inst=TemplateInstance.from_census_record(row)
        if key(inst) in wanted and row['pc_count']-row['ownership_pc_counts'].get('fallback_lookup_qualified',0)>0:
            raise InputError('OWNED_SOURCE: requested encoding already has historical executable admission')
    output.mkdir(parents=True)
    original={};extended={}
    for library,row in historical:
        original.setdefault(library,[]).append(row)
        if key(TemplateInstance.from_census_record(row)) not in wanted:extended.setdefault(library,[]).append(row)
    for k in sorted(current):extended.setdefault(k[0],[]).append(current[k])
    for label,records in [('original',original),('extended',extended)]:
        for library,rows in records.items():write_gzip_jsonl(output/f'{label}-{library}.jsonl.gz',rows)
    original_paths=[output/f'original-{lib}.jsonl.gz' for lib in original]
    # Zero-admission rows have no replay contract; remove only the requested
    # zero-admission rows from the extension baseline so their new admission
    # is appended globally after every historical library's cases.
    baseline_paths=[]
    for library,rows in original.items():
        path=output/f'replay-baseline-{library}.jsonl.gz'
        write_gzip_jsonl(path,[r for r in rows if key(TemplateInstance.from_census_record(r)) not in wanted])
        baseline_paths.append(path)
    extended_paths=[output/f'extended-{lib}.jsonl.gz' for lib in extended]
    manifest=dict(schema='sr_owned_source_replay_v1',request=str(request_path),request_identity=request['request_identity'],
        cache=config['cache'],sources=sources,requested_encodings=len(wanted),requested_exact_pcs=request['owned_exact_pcs'],families={})
    for family in ('a5','a6','a8'):
        builder,base_builder,bindings,_=FAMILIES[family]
        before=builder(original_paths);plan=builder(extended_paths,baseline_censuses=baseline_paths)
        if tuple(plan.cases[:len(before.cases)])!=before.cases:raise InputError('OWNED_SOURCE: original replay contract changed')
        new=[c for c in plan.cases if key(c.template_instance) in wanted and wanted[key(c.template_instance)]['qualification_family']==family]
        expected={k for k,r in wanted.items() if r['qualification_family']==family}
        if {key(c.template_instance) for c in new}!=expected:raise InputError('OWNED_SOURCE: canonical routing incomplete')
        if family=='a5':
            prior=Path('armport-workspace/runs/sr-verify-o2-source-20261008-v3/plan/extension-cases.jsonl')
            last=max([c.instance_id for c in before.cases]+[x['instance_id'] for x in read_jsonl(prior)])
            new=[replace(c,instance_id=last+i,vector_seed=(0xA500000000000000+(last+i)*0x10001)&0xffffffffffffffff) for i,c in enumerate(new,1)]
        # Retain full established form representatives. New representatives keep 4096 vectors.
        reps={_form_text(c):c for c in before.cases if c.vector_count==4096}
        selected={c.instance_id:c for c in new}
        for case in new:
            rep=reps.get(_form_text(case))
            if rep is not None:selected[rep.instance_id]=rep
        cases=tuple(selected.values())
        from armport.sr_qualify_int import shard_integer_cases
        from armport.sr_qualify_mem import shard_memory_cases
        from armport.sr_qualify_ctl import shard_control_cases
        shards=(shard_integer_cases(cases) if family=='a5' else shard_memory_cases(cases) if family=='a6' else shard_control_cases(cases,plan))
        base=base_builder();v1=base if family=='a8' else RangeOptimizerTemplateRegistry(base,'v1');product=base if family=='a8' else RangeOptimizerTemplateRegistry(base,'v2')
        for case in cases:
            context=TemplateContext.create(case.instance_id,guest_pc=case.guest_pc)
            if v1.emit(case.template_instance,context).lines!=product.emit(case.template_instance,context).lines:
                raise InputError('OWNED_SOURCE: product variant differs from qualified variant')
        body=dict(cases=[record(c) for c in cases],shards=[[c.instance_id for c in s] for s in shards],
            shapes={} if family!='a8' else {str(k):v for k,v in plan.shapes.items()},extra_pages={} if family!='a8' else {str(k):sorted(v) for k,v in plan.extra_pages.items() if k in selected},
            requested_ids=[c.instance_id for c in new],preserved_instances=len(before.cases),requested_exact_pcs=sum(c.accepted_pc_count for c in new),
            vectors=sum(c.vector_count for c in cases),variant='control-harness' if family=='a8' else 'v1=v2')
        # Single replay boundary binds all cases, batch siblings and page/landing contracts.
        body['contract_identity']=stable_digest(body);write_json(output/f'{family}-replay.json',body)
        write_gzip_jsonl(output/f'{family}-preserved-cases.jsonl.gz',[record(c) for c in before.cases])
        manifest['families'][family]=dict(requested_instances=len(new),exact_pcs=body['requested_exact_pcs'],instances=len(cases),vectors=body['vectors'],batches=len(shards),replay=str(output/f'{family}-replay.json'))
    manifest['decision']='READY';write_json(output/'replay-plan.json',manifest);freeze_pages(output)
    print('freeze=READY encodings=%s exact_pc=%s families=%s'%(len(wanted),request['owned_exact_pcs'],{k:(v['instances'],v['vectors'],v['batches']) for k,v in manifest['families'].items()}))



def freeze_pages(plan_dir):
    """Complete the immutable replay boundary before any worker submission."""
    manifest=read_json(plan_dir/'replay-plan.json')
    config=read_json(Path('armport-workspace/runs/sr-r2-x0-v3-20261006/qualification-extension-config.json'))
    from types import SimpleNamespace
    for family,entry in manifest['families'].items():
        path=Path(entry['replay']);body=read_json(path);identity=body.pop('contract_identity')
        if stable_digest(body)!=identity:raise InputError('OWNED_SOURCE: preexecution contract differs')
        cases={c.instance_id:c for c in map(restore,body['cases'])}
        control_plan=SimpleNamespace(extra_pages={int(k):frozenset(v) for k,v in body['extra_pages'].items()})
        batches=[]
        for ordinal,ids in enumerate(body['shards'],1):
            shard=tuple(cases[i] for i in ids);library=shard[0].template_instance.library
            if family=='a5':pages=_integer_pages(shard)
            else:
                bindings=FAMILIES[family][2]
                image=_GuestImage(Path(config['sources'][library]),link_address_bias=bindings[library].link_address_bias)
                try:pages=_memory_pages(shard,image) if family=='a6' else control_pages(shard,control_plan,image)
                finally:image.close()
            # Contents, addresses and permissions are part of the single batch contract.
            page_path=plan_dir/f'{family}-batch-{ordinal:04d}-pages.json'
            write_json(page_path,dict(pages=[dict(guest_address=p.guest_address,permissions=p.permissions,contents=p.contents.hex()) for p in pages]))
            batches.append(dict(path=str(page_path),pages=len(pages),contents_identity=stable_digest(read_json(page_path))))
        body['page_batches']=batches;body['contract_identity']=stable_digest(body);write_json(path,body)
    manifest['pages_frozen']=True;write_json(plan_dir/'replay-plan.json',manifest)


def recover_serialized_freeze(rejected_dir,output):
    """Rebind only a proved numeric-key serialization rejection before execution."""
    if output.exists():raise InputError('OWNED_SOURCE: fresh recovery namespace required')
    failure=read_json(rejected_dir/'failure.json')
    if failure.get('failure')!='OWNED_SOURCE: preexecution contract differs':
        raise InputError('OWNED_SOURCE: recovery is outside declared serialization defect')
    manifest=read_json(rejected_dir/'replay-plan.json')
    request=read_json(Path(manifest['request']));validate_request(request)
    if manifest['request_identity']!=request['request_identity'] or manifest.get('pages_frozen'):
        raise InputError('OWNED_SOURCE: recovery request or execution boundary differs')
    repaired={};changed=[]
    for family,entry in manifest['families'].items():
        body=read_json(Path(entry['replay']));identity=body.pop('contract_identity')
        if stable_digest(body)!=identity:
            numeric=dict(body)
            numeric['shapes']={int(k):v for k,v in body['shapes'].items()}
            numeric['extra_pages']={int(k):v for k,v in body['extra_pages'].items()}
            if stable_digest(numeric)!=identity:
                raise InputError('OWNED_SOURCE: rejected contract has changes beyond key serialization')
            changed.append(family)
        body.pop('page_batches',None);repaired[family]=body
    if changed!=['a8']:raise InputError('OWNED_SOURCE: unexpected serialization rejection set')
    output.mkdir(parents=True)
    for path in rejected_dir.glob('*.jsonl.gz'):os.link(path,output/path.name)
    for family,body in repaired.items():
        path=output/f'{family}-replay.json';body['contract_identity']=stable_digest(body);write_json(path,body)
        manifest['families'][family]['replay']=str(path)
    manifest['serialization_recovery']=dict(rejected_plan=str(rejected_dir),scope='numeric map-key serialization only; case and batch records unchanged')
    write_json(output/'replay-plan.json',manifest);freeze_pages(output)
    print(f"freeze=READY encodings={manifest['requested_encodings']} exact_pc={manifest['requested_exact_pcs']} recovered=a8-key-serialization")


def execute(plan_dir,endpoint,output,state):
    if output.exists():raise InputError('OWNED_SOURCE: fresh result namespace required')
    manifest=read_json(plan_dir/'replay-plan.json');request=read_json(Path(manifest['request']));validate_request(request)
    if request['request_identity']!=manifest['request_identity']:raise InputError('OWNED_SOURCE: request changed')
    plans={}
    for family,entry in manifest['families'].items():
        body=read_json(Path(entry['replay']));identity=body.pop('contract_identity')
        if stable_digest(body)!=identity:raise InputError('OWNED_SOURCE: frozen replay differs')
        if not manifest.get('pages_frozen'):raise InputError('OWNED_SOURCE: pages not frozen')
        for batch in body['page_batches']:
            if stable_digest(read_json(Path(batch['path'])))!=batch['contents_identity']:raise InputError('OWNED_SOURCE: frozen page bytes differ')
        plans[family]=body
    for source in manifest['sources'].values():
        if sha256_file(Path(source['path']))!=source['sha256']:raise InputError('OWNED_SOURCE: original image changed')
    output.mkdir(parents=True);summary=dict(decision='STOP',requested_encodings=manifest['requested_encodings'],exact_pc_numerator=0,exact_pc_denominator=manifest['requested_exact_pcs'],families={},promotion_exact_pc=0)
    artifacts=[];hits=misses=0;oracle_seconds=host_seconds=0.0
    try:
        with tempfile.TemporaryDirectory(prefix='owned-source-',dir=output) as temporary:
            root=Path(temporary);vectors=NativeVectorGenerator(build_native_vector_generator(root/'vectors.so'));executor=NativeTargetExecutor(build_native_executor(root/'executor.so'))
            worker=None;clients=[]
            for family,body in plans.items():
                _,base_builder,bindings,_=FAMILIES[family];base=base_builder();registry=base if family=='a8' else RangeOptimizerTemplateRegistry(base,'v2')
                cases={c.instance_id:c for c in map(restore,body['cases'])};records=[]
                from types import SimpleNamespace
                control_plan=SimpleNamespace(extra_pages={int(k):frozenset(v) for k,v in body['extra_pages'].items()})
                for ordinal,ids in enumerate(body['shards'],1):
                    shard=tuple(cases[i] for i in ids);library=shard[0].template_instance.library
                    client=RecordingClient(endpoint,os.environ['ARMPORT_TOKEN'],Path(manifest['cache']),census_binding=bindings[library],cache_read_policy='reuse');client.artifacts=artifacts
                    if worker is None:worker=client.capabilities;write_json(output/'worker-capabilities.json',dict(endpoint=endpoint,**worker))
                    from armport.sr_qualify import require_same_oracle_worker_session
                    clients.append(client);require_same_oracle_worker_session(clients)
                    state.update(phase=f'{family}-batch-{ordinal}',items_completed=summary['exact_pc_numerator'])
                    from armport.sr_device_oracle import SrOraclePage
                    pages=tuple(SrOraclePage(p['guest_address'],bytes.fromhex(p['contents']),p['permissions']) for p in read_json(Path(body['page_batches'][ordinal-1]['path']))['pages'])
                    mapped=tuple(SrMappedPage(p.guest_address,p.contents,readable=bool(p.permissions&1),writable=bool(p.permissions&2)) for p in pages)
                    kwargs={}
                    if family=='a6':kwargs['host_pages_for_case']=lambda case:_patched_host_pages(case,mapped,{p.guest_address:p for p in mapped})
                    elif family=='a8':kwargs['host_pages_for_case']=lambda case:control_host_pages(case,pages,{p.guest_address:p for p in pages},mapped)
                    result=qualify_with_oracle_client(client,shard,registry=registry,vector_generator=vectors,target_executor=executor,pages=pages,
                        run_label=f'{output.name}-{family}-{ordinal:04d}',assembled_templates=assemble_control_cases(shard) if family=='a8' else _assemble_cases(shard,registry),**kwargs)
                    report=publish_qualification_run(output/f'{family}-batch-{ordinal:04d}',result.run,cache_hits=result.cache_hits,cache_misses=result.cache_misses,oracle_seconds=result.oracle_seconds,gate_name='sr-owned-source-'+family)
                    hits+=result.cache_hits;misses+=result.cache_misses;oracle_seconds+=result.oracle_seconds;host_seconds+=result.run.host_seconds
                    if report['decision']!='PASS' or set(result.run.status_counts)!={'qualified'}:raise InputError(f'OWNED_SOURCE: {family} independent replay failed')
                    records.extend(r for form in result.run.ledger['forms'] for r in form['instances'])
                ledger=build_form_ledger(tuple(cases.values()),records)
                publish_qualification_run(output/f'{family}-merged',SrQualificationRun(ledger,(),Counter(r['status'] for r in records),host_seconds),cache_hits=hits,cache_misses=misses,oracle_seconds=oracle_seconds,gate_name='sr-owned-source-'+family)
                if {r['instance_id'] for r in records}!=set(cases):raise InputError('OWNED_SOURCE: merge incomplete')
                requested=[r for r in records if r['instance_id'] in body['requested_ids']]
                exact=sum(r['accepted_pc_count'] for r in requested)
                summary['families'][family]=dict(decision='PASS',requested_instances=len(requested),exact_pc_numerator=exact,exact_pc_denominator=body['requested_exact_pcs'],all_instances=len(records),vectors=body['vectors'],ledger=str(output/f'{family}-merged/form-ledger.json'))
                if exact!=body['requested_exact_pcs']:raise InputError('OWNED_SOURCE: exact gate incomplete')
                summary['exact_pc_numerator']+=exact
            if summary['exact_pc_numerator']!=summary['exact_pc_denominator']:raise InputError('OWNED_SOURCE: full exact gate incomplete')
            summary['decision']='PASS'
    except Exception as error:summary['failure']=str(error)
    finally:
        summary.update(cache_hits=hits,cache_misses=misses,oracle_seconds=oracle_seconds,host_seconds=host_seconds)
        write_json(output/'result-artifacts.json',dict(cache_artifacts=artifacts));write_json(output/'summary.json',summary)
    print(f"qualification={summary['decision']} exact_pc={summary['exact_pc_numerator']}/{summary['exact_pc_denominator']} hits={hits} misses={misses}")
    if summary.get('failure'):print('failure='+summary['failure'])
    return 0 if summary['decision']=='PASS' else 1


def validate_results(plan_dir,results_dir):
    """Read-only validation of the complete frozen cohort and canonical evidence."""
    from armport.sr_qualify import _template_hash
    manifest=read_json(plan_dir/'replay-plan.json');request=read_json(Path(manifest['request']));wanted=validate_request(request)
    if request['request_identity']!=manifest['request_identity'] or not manifest.get('pages_frozen'):
        raise InputError('OWNED_SOURCE: request or page freeze differs')
    summary=read_json(results_dir/'summary.json')
    if (summary['decision']!='PASS' or summary['exact_pc_numerator']!=request['owned_exact_pcs']
        or summary['exact_pc_denominator']!=request['owned_exact_pcs']):
        raise InputError('OWNED_SOURCE: complete source gate missing')
    observed={};families={}
    for family,entry in manifest['families'].items():
        body=read_json(Path(entry['replay']));identity=body.pop('contract_identity')
        if stable_digest(body)!=identity:raise InputError('OWNED_SOURCE: frozen replay differs')
        cases={c.instance_id:c for c in map(restore,body['cases'])}
        flat=[i for shard in body['shards'] for i in shard]
        if len(flat)!=len(set(flat)) or set(flat)!=set(cases):raise InputError('OWNED_SOURCE: frozen batches incomplete')
        records=[]
        for ordinal,ids in enumerate(body['shards'],1):
            pages=body['page_batches'][ordinal-1]
            if stable_digest(read_json(Path(pages['path'])))!=pages['contents_identity']:raise InputError('OWNED_SOURCE: frozen pages differ')
            directory=results_dir/f'{family}-batch-{ordinal:04d}'
            ledger=read_json(directory/'form-ledger.json');report=read_json(directory/'qualification-summary.json')
            rows=[r for f in ledger['forms'] for r in f['instances']]
            if (report['decision']!='PASS' or {r['instance_id'] for r in rows}!=set(ids)
                or len(rows)!=len(ids) or build_form_ledger(tuple(cases[i] for i in ids),rows)!=ledger):
                raise InputError('OWNED_SOURCE: complete batch evidence differs')
            records.extend(rows)
        merged=read_json(results_dir/f'{family}-merged/form-ledger.json')
        if build_form_ledger(tuple(cases.values()),records)!=merged:raise InputError('OWNED_SOURCE: canonical merge differs')
        base=FAMILIES[family][1]();registry=base if family=='a8' else RangeOptimizerTemplateRegistry(base,'v2')
        for r in records:
            c=cases[r['instance_id']];context=TemplateContext.create(c.instance_id,guest_pc=c.guest_pc);inst=c.template_instance
            digest=r.get('device_result_digest')
            if (r['status']!='qualified' or r['vector_count']!=c.vector_count
                or r['accepted_pc_count']!=c.accepted_pc_count or r['fallback_pc_count']!=c.fallback_pc_count
                or r['instance']!=dict(isa=inst.isa,encoding=inst.encoding.hex(),it_cond=inst.it_cond)
                or r['template_hash']!=_template_hash(registry.emit(inst,context))
                or not isinstance(digest,str) or len(digest)!=64
                or any(x not in '0123456789abcdef' for x in digest) or digest!=r.get('host_result_digest')):
                raise InputError('OWNED_SOURCE: independent native evidence differs')
            if c.instance_id in body['requested_ids']:
                source_key=key(inst);required=wanted.get(source_key)
                if (required is None or required['qualification_family']!=family or source_key in observed
                    or dict(inst.form_key)!=required['form_key'] or c.accepted_pc_count!=required['owned_exact_pc_weight']
                    or c.guest_pc!=FAMILIES[family][2][inst.library].guest_pc(required['source_exemplar_rva'])):
                    raise InputError('OWNED_SOURCE: requested encoding evidence differs')
                observed[source_key]=c.accepted_pc_count
        families[family]=dict(encodings=len(body['requested_ids']),exact_pcs=body['requested_exact_pcs'],all_instances=len(cases),vectors=body['vectors'],batches=len(body['shards']),ledger=str(results_dir/f'{family}-merged/form-ledger.json'))
    if set(observed)!=set(wanted) or sum(observed.values())!=request['owned_exact_pcs']:
        raise InputError('OWNED_SOURCE: requested cohort incomplete')
    for component in request['components']:
        source=manifest['sources'][component['name']]
        if sha256_file(Path(component['source']))!=source['sha256']:raise InputError('OWNED_SOURCE: original source changed')
        image=_GuestImage(Path(component['source']))
        try:
            for k,row in wanted.items():
                if row['library']!=component['name']:continue
                raw=bytes.fromhex(row['encoding'])
                for pc in row['owned_pcs']:
                    address=pc['rva']
                    if image.page(address & ~4095)[address & 4095:(address & 4095)+len(raw)]!=raw:
                        raise InputError('OWNED_SOURCE: source instance bytes differ')
        finally:image.close()
    capabilities=read_json(results_dir/'worker-capabilities.json')
    if (not capabilities.get('provider_identity') or not capabilities.get('capability_identity')
        or capabilities.get('execution_semantics_version')!=11 or capabilities.get('vector_generator_version')!=7):
        raise InputError('OWNED_SOURCE: provider binding missing')
    output=dict(decision='PASS',encodings=len(observed),exact_pc_numerator=sum(observed.values()),exact_pc_denominator=request['owned_exact_pcs'],families=families,
        request=str(manifest['request']),replay_manifest=str(plan_dir/'replay-plan.json'),result_summary=str(results_dir/'summary.json'),worker_binding=str(results_dir/'worker-capabilities.json'),promotion_exact_pc=0)
    print(f"validated=PASS encodings={len(observed)} exact_pc={sum(observed.values())}/{request['owned_exact_pcs']}")
    return output


def main():
    parser=argparse.ArgumentParser(description=__doc__);sub=parser.add_subparsers(dest='command',required=True)
    p=sub.add_parser('plan');p.add_argument('--request',type=Path,required=True);p.add_argument('--config',type=Path,required=True);p.add_argument('--output',type=Path,required=True)
    p=sub.add_parser('run');p.add_argument('--plan',type=Path,required=True);p.add_argument('--endpoint',required=True);p.add_argument('--output',type=Path,required=True)
    args=parser.parse_args();reporter=ProgressReporter(script_name='sr-verify-o2-owned-source');state=dict(stage='sr-o2-owned-source',phase=args.command,items_completed=0,items_total=66);stop=threading.Event()
    def pulse():
        while not stop.wait(15):reporter.report(state)
    thread=threading.Thread(target=pulse,daemon=True);thread.start();reporter.report(state)
    try:
        if args.command=='plan':freeze(args.request,args.config,args.output);status=0
        else:status=execute(args.plan,args.endpoint,args.output,state)
    except Exception as error:
        args.output.mkdir(parents=True,exist_ok=True);write_json(args.output/'failure.json',dict(decision='STOP',gate=args.command,failure=str(error),promotion_exact_pc=0));print('STOP '+str(error));status=1
    finally:stop.set();thread.join();state['phase']='PASS' if locals().get('status')==0 else 'STOP';reporter.report(state)
    return status

if __name__=='__main__':raise SystemExit(main())

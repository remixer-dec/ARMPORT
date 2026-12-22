#!/usr/bin/env python3
"""Short, predeclared engine checks; never accepts campaign evidence or APKs.

Use the canonical structural function audit on the named source owners, two
deterministic emissions, component tests and explicit independent leaf replays.
Whole-library promotion, coverage and reverse campaign replay remain required
for release. Stop on the first failed stage; discard bulky failed emissions.
"""
import argparse
from copy import deepcopy
from pathlib import Path
import shutil
import subprocess
import sys
import time

from armport.errors import InputError
from armport.workflow_progress import WorkflowProgress
from armport.io import read_json,write_json
from armport.sr_contract import get_sr_contract
from armport.sr_assembly import _attach_host_ranges
from armport.sr_emitter import FunctionEmitter
from armport.sr_function import product_registry
from armport.sr_program import (
    EmitLibrary,
    load_library_functions,
    load_census_instances,
    _Resolver,
    entry_symbol,
    continuation_symbol,
    attach_landing_pads,
)
from armport.sr_fp_liveness import library_status_proof
from armport.sr_verify_struct import _verify_structural_function,_InstructionMapContract


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config',type=Path,required=True)
    parser.add_argument('--plan',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    config,plan=read_json(args.config),read_json(args.plan)
    if (any(config.get(k)!=v for k,v in dict(engine_lowering='region-v2',
            fp_status_liveness='auto',vfp_alignment='host').items())
            or not plan.get('tests') or not plan.get('owners') or not plan.get('replays')):
        raise InputError('SR_SUBSET: explicit region profile and complete static plan required')
    if args.output.exists():raise InputError('SR_SUBSET: fresh output required')
    args.output.mkdir(parents=True)
    write_json(args.output/'predeclared-plan.json',plan)
    stage=Path('/tmp/armport-top7-stage')
    started=time.monotonic()
    report=dict(decision='RUNNING',scope='bounded-engine-checks',campaign_promotion='NOT_RUN',
                accepted_exact_pcs=0,owners=[],proofs={},completed=[])
    steps=['component-tests']
    for raw in config['libraries']:
        name=raw['name']
        if name in plan['owners'] or name in plan.get('proof_libraries',[]):
            steps.append('source-proof-'+name)
            if name in plan['owners']:steps.append('construction-and-structural-'+name)
    # Include no-DAG owners too; their replay step explicitly completes as a
    # static no-op after construction, never a filtered accepted cohort.
    if plan.get('replay_all_emitted_dags'):
        steps += ['dag-replay-'+symbol for symbols in plan['owners'].values() for symbol in symbols]
    steps += ['replay-'+symbol for symbol in plan['replays']]
    workflow=WorkflowProgress(args.output/'subset-progress.json',campaign='SR bounded engine checks',
                              stages=steps,aggregate_progress=True)
    local_progress=0
    def phase(name,done=None,total=None):
        nonlocal local_progress
        if done is not None:local_progress=100*done/max(1,total)
        workflow.reporter.report(phase=name,progress=local_progress,
            items_completed=done,items_total=total)
        report['stage']=name;stage.write_text('bounded qualification: '+name)
        write_json(args.output/'subset-status.json',report)
    def child(name,cmd):
        def execute():
            phase(name)
            with (args.output/(name+'.log')).open('w') as log:
                result=subprocess.run(cmd,stdout=log,stderr=subprocess.STDOUT,check=False)
            if result.returncode:raise InputError('SR_SUBSET: '+name+' failed; compact log retained')
        if name in workflow.stages:
            with workflow.stage(name):
                phase(name,0,1)
                execute()
        else:execute()
        report['completed'].append(name)
    try:
        child('component-tests',[sys.executable,'-m','unittest',*plan['tests']])
        registry,contract=product_registry(),get_sr_contract()
        source_libraries={raw['name']:EmitLibrary(**{k:Path(v) if k in {
            'source','packets','census','executable_ownership'} else v for k,v in raw.items()})
            for raw in config['libraries']}
        intrinsic_contracts={}
        if config.get('engine_intrinsics'):
            from armport.sr_engine_intrinsics import load_intrinsic_contracts
            intrinsic_contracts=load_intrinsic_contracts(Path(config['engine_intrinsics']),source_libraries)
        products={}
        declared={name:set(symbols) for name,symbols in plan['owners'].items()}
        for raw in config['libraries']:
            if raw['name'] not in declared and raw['name'] not in plan.get('proof_libraries',[]):continue
            library=source_libraries[raw['name']]
            with workflow.stage('source-proof-'+library.name):
                phase('source-proof-'+library.name,0,1)
                functions,plt,shared=load_library_functions(library)
                proof=library_status_proof(functions,library.source,library.image_base,
                    progress_callback=lambda done,total: phase('reader-proof instruction copies',done,total))
                report['proofs'][library.name]=proof
                if proof['decision']!='PROVED':raise InputError('SR_SUBSET: reader proof remains eager: '+library.name)
                if library.name not in declared:continue
            with workflow.stage('construction-and-structural-'+library.name):
                phase('construction-and-structural-'+library.name,0,1)
                selected=[f for f in functions if f.symbol in declared[library.name]]
                if (len(selected)!=len(declared[library.name]) or len(selected)>16
                        or sum(len(f.pcs) for f in selected)>8192):
                    raise InputError('SR_SUBSET: declared bounded source cohort differs')
                attach_landing_pads(library,functions)
                resolver=_Resolver(library,functions,plt,shared);resolver.build()
                census=load_census_instances(library.census)
                for function in selected:FunctionEmitter(resolver,function,census,registry,contract).discover()
                directory=args.output/library.name/'functions';directory.mkdir(parents=True)
                records=[];emissions=[];entries={}
                product_entries={entry_symbol(resolver.guest(rva)) for rva in resolver.entries}
                for rvas in resolver.continuations.values():
                    product_entries.update(continuation_symbol(resolver.guest(rva)) for rva in rvas)
                tail_targets={rva:resolver.pc_isa[rva] for rva in resolver.entries}
                for owner_index,function in enumerate(selected):
                    phase('construction-'+function.symbol,owner_index,2*len(selected))
                    kwargs=dict(range_optimizer_version='v2',engine_lowering_version='region-v2',
                                fp_status_liveness=True,vfp_alignment='host',
                                engine_intrinsic_contracts=intrinsic_contracts.get(library.name))
                    first=FunctionEmitter(resolver,function,census,registry,contract,**kwargs).emit()
                    second=FunctionEmitter(resolver,function,census,registry,contract,**kwargs).emit()
                    if first.text!=second.text or first.records!=second.records:
                        raise InputError('SR_SUBSET: source emission determinism failed')
                    source=directory/(first.symbol+'.s');source.write_text(first.text)
                    child('assemble-'+first.symbol,['aarch64-linux-gnu-as','-o',str(source.with_suffix('.o')),str(source)])
                    item=[dict(deepcopy(row),symbol=first.symbol) for row in first.records]
                    records.extend(item);emissions.append((function,first,item))
                    entries[function.function_id]=[dict(guest=resolver.guest(rva),rva=rva,mode=mode,kind=kind,
                        symbol=entry_symbol(resolver.guest(rva)),function=function.function_id)
                        for rva,mode,kind in function.entries]
                    products[function.symbol]=(library,source)
                _attach_host_ranges(directory,records)
                structural=args.output/library.name/'structural';structural.mkdir()
                context=(library,directory.parent,structural,{f.function_id:f for f in functions},resolver,
                    _InstructionMapContract('embedded',len(records)),entries,product_entries,tail_targets,
                    {'version':'region-v2'},False,None,proof,{'policy':'host','qualification':'REQUIRED'})
                for owner_index,(function,emitted,item) in enumerate(emissions):
                    phase('structural-'+function.symbol,len(selected)+owner_index,2*len(selected))
                    checked=_verify_structural_function((emitted.symbol,item),context)
                    violations=checked[0]
                    row=dict(symbol=function.symbol,source_pcs=len(function.pcs),
                             structural_violations=violations.total,counts=emitted.engine_counts)
                    report['owners'].append(row)
                    if violations.total:
                        report['violation_categories']=dict(violations.counts)
                        raise InputError('SR_SUBSET: structural gate failed: '+function.symbol)
                    print('owner=%s pcs=%d structural=PASS simd_dags=%d simd_groups=%d scalar_score=%d vector_score=%d' % (
                        function.symbol,len(function.pcs),emitted.engine_counts.get('native_simd_dag_regions',0),
                        emitted.engine_counts.get('native_simd_groups',0),
                        emitted.engine_counts.get('promoted_common_path_saved',0),
                        emitted.engine_counts.get('simd_candidate_schedule_score',0)),flush=True)
                report['completed'].append('construction-and-structural-'+library.name)
        if (set(declared)|set(plan.get('proof_libraries',[])))-report['proofs'].keys():
            raise InputError('SR_SUBSET: source library absent')
        if plan.get('replay_all_emitted_dags'):
            # Static rule fixed in the input plan, before any execution:
            # replay every emitted DAG in every declared source owner.
            by_symbol={row['symbol']:row for row in report['owners']}
            for symbols in plan['owners'].values():
                for symbol in symbols:
                    row=by_symbol[symbol]
                    if not row['counts'].get('native_simd_dag_regions'):
                        with workflow.stage('dag-replay-'+symbol):
                            phase('no emitted DAG; no execution or promotion',1,1)
                        continue
                    library,source=products[symbol]
                    child('dag-replay-'+symbol,[sys.executable,
                        str(Path(__file__).with_name('sr_engine_dag_replay.py')),
                        '--source',str(library.source),'--assembly',str(source)])
        for symbol in plan['replays']:
            if symbol not in products:raise InputError('SR_SUBSET: replay owner was not predeclared')
            library,source=products[symbol]
            child('replay-'+symbol,[sys.executable,str(Path(__file__).with_name('sr_engine_leaf_replay.py')),
                '--source',str(library.source),'--symbol',symbol,'--assembly',str(source)])
        report['decision']='PASS'
        report['structurally_checked_pc_copies']=sum(r['source_pcs'] for r in report['owners'])
        report['independently_replayed_exact_pcs']=sum(r['source_pcs'] for r in report['owners'] if r['symbol'] in plan['replays'])
    except Exception as error:
        report.update(decision='STOP',failure=str(error))
        # Owner requested failure-artifact cleanup; never remove shared caches.
        for name in declared:
            path=args.output/name
            if path.exists():shutil.rmtree(path)
        raise
    finally:
        report['elapsed_seconds']=round(time.monotonic()-started,3)
        write_json(args.output/'subset-status.json',report)
        stage.write_text('bounded qualification: '+report['decision']+'; full campaign and APK NOT_RUN')
        print('subset='+report['decision']+' elapsed=%.1fs accepted_exact_pcs=0 campaign=NOT_RUN' % report['elapsed_seconds'],flush=True)
    return 0


if __name__=='__main__':raise SystemExit(main())

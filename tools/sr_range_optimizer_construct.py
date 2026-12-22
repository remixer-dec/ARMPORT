#!/usr/bin/env python3
"""Supervise two fresh SR-B4 emissions, stopping at the first failed gate."""
import argparse
import os
import shutil
import subprocess
import sys
import time
from collections import Counter
from functools import lru_cache
from pathlib import Path

from armport.sr_range_optimizer import read_range_optimizer_report
from armport.errors import InputError
from armport.io import read_json, read_jsonl, write_json
from armport.progress_reporting import ProgressReporter
from armport.sr_function import emit_library
from armport.sr_program import EmitLibrary
from armport.sr_decode import decode
from armport.sr_range_optimizer import _reads_pc


def verify_profile(root,config,emission):
    """Match every source component against the frozen native-image cohort."""
    profile=Path(config['profile']).parent
    expected=Counter();actual=Counter();seen={}
    for row in read_jsonl(profile/'affected-instances.jsonl'):
        for image,weight in row['exact_pc_weights'].items():
            expected[(image,row['isa'],row['encoding'],row['pc_context'])]+=weight
    images=config['native_image_for_component']
    if set(images)!={v['name'] for v in config['libraries']}:
        raise InputError('SR_O2_CONSTRUCT: component/native-image composition incomplete')
    new={'R6_dead_scratch','R7_shift_operands','R8_short_constants','R9_logical_moves','R10_conditional_moves'}
    @lru_cache(maxsize=16384)
    def reads_pc(isa,encoding):return _reads_pc(decode(isa,bytes.fromhex(encoding),0))
    for library in config['libraries']:
        name=library['name'];image=images[name]
        for row in read_jsonl(root/emission/name/'sr-map.jsonl.gz'):
            physical=(image,row['guest_pc'])
            source=(row['isa'],row['encoding'])
            if physical in seen:
                if seen[physical]!=source:
                    raise InputError('SR_O2_CONSTRUCT: shared native PC source differs')
                continue
            seen[physical]=source
            if new.intersection(row.get('peephole',{}).get('rules',())):
                actual[(image,*source,row['guest_pc'] if reads_pc(*source) else 0)]+=1
    missing=expected-actual;extra=actual-expected
    report={'decision':'PASS' if not missing and not extra else 'STOP','gate':'emission-profile-exact-PC',
        'exact_pc':{'numerator':sum(expected.values())-sum(missing.values()),'denominator':sum(expected.values())},
        'missing_exact_pcs':sum(missing.values()),'extra_exact_pcs':sum(extra.values()),
        'component_native_images':images}
    write_json(root/config['profile_gate_output'],report)
    if report['decision']!='PASS':
        raise InputError('SR_O2_CONSTRUCT: emitted cohort differs from frozen native-image profile')
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', type=Path, required=True)
    parser.add_argument('--library', help=argparse.SUPPRESS)
    parser.add_argument('--emission', help=argparse.SUPPRESS)
    args = parser.parse_args()
    config = read_json(args.config)
    result = read_json(Path(config['qualification_result']))
    if (result.get('decision') != 'PASS' or result.get('phase') != 'campaign'
            or result['exact_pc']['numerator'] != result['exact_pc']['denominator']):
        raise InputError('SR_O2_CONSTRUCT: complete candidate replay required')
    root = args.config.parent
    reporter = ProgressReporter(script_name='sr-o2-v2-construction')
    if args.library:
        value = next(v for v in config['libraries'] if v['name'] == args.library)
        library = EmitLibrary(**{k:Path(v) if k in {'source','packets','census','executable_ownership'} else v
                                 for k,v in value.items()})
        summary = emit_library(library,root/args.emission,workers=config['workers'],
            range_optimizer_version=config['range_optimizer_version'],progress_callback=reporter.report,
            range_optimizer_size_gate_required=library.name in config.get('size_gate_libraries',
                [v['name'] for v in config['libraries']]))
        print('v2-emission='+summary['decision']+' library='+library.name+
              ' exact_pcs='+str(read_range_optimizer_report(summary)['promotion']['exact_pc_denominator']),flush=True)
        return 0 if summary['decision']=='PASS' else 1
    status_path = root/config.get('status_output','construction-status-v1.json')
    if status_path.exists() or any((root/n).exists() for n in config['emissions']):
        raise InputError('SR_O2_CONSTRUCT: fresh emission namespaces required')
    status = {'schema':'sr_o2_construction_result_v1','decision':'RUNNING','completed':[],
              'qualification_result':config['qualification_result'],'failed_gate':None}
    started = time.monotonic()
    try:
        for emission in config['emissions']:
            for library in config['libraries']:
                label = emission+'-'+library['name']
                if shutil.disk_usage(root).free < config['disk_reserve_gib']*1024**3:
                    raise InputError('SR_O2_CONSTRUCT: disk reserve below predeclared limit')
                status['current_stage']=label
                write_json(status_path,status)
                reporter.report(stage='sr-o2-v2-construction',phase=label,progress=0)
                reuse=config.get('reuse',{}).get(emission,{}).get(library['name'])
                if reuse:
                    prior_config=read_json(Path(config['reuse_config']))
                    prior_library=next(v for v in prior_config['libraries'] if v['name']==library['name'])
                    prior=Path(reuse);summary=read_json(prior/'emit-summary.json')
                    if (prior_library!=library or prior_config['qualification_result']!=config['qualification_result']
                            or prior_config['range_optimizer_version']!=config['range_optimizer_version']
                            or summary.get('decision')!='PASS' or summary['assembly'].get('failures')
                            or summary['assembly'].get('assembled')!=summary['functions']
                            or read_range_optimizer_report(summary, {}).get('version')!=config['range_optimizer_version']):
                        raise InputError('SR_O2_CONSTRUCT: reused complete emission/input binding differs')
                    shutil.copytree(prior,root/emission/library['name'],copy_function=os.link)
                    status.setdefault('reused_stages',[]).append(label)
                    status['completed'].append(label)
                    print('stage=REUSED_PASS '+label,flush=True)
                    continue
                with (root/(label+'.log')).open('w') as log:
                    process = subprocess.Popen([sys.executable,__file__,'--config',str(args.config),
                        '--library',library['name'],'--emission',emission],stdout=log,stderr=subprocess.STDOUT)
                    while True:
                        try:
                            code = process.wait(timeout=15)
                            break
                        except subprocess.TimeoutExpired:
                            reporter.report(stage='sr-o2-v2-construction',phase=label,progress=0,
                                            uptime=time.monotonic()-started)
                            if shutil.disk_usage(root).free < config['disk_reserve_gib']*1024**3:
                                process.terminate();process.wait(timeout=15)
                                raise InputError('SR_O2_CONSTRUCT: disk reserve exhausted; stopped child')
                if code:
                    status['failed_gate']=label
                    raise InputError('SR_O2_CONSTRUCT: emission failed; construction log preserved')
                status['completed'].append(label)
                print('stage=PASS '+label,flush=True)
            if emission==config['emissions'][0] and config.get('profile'):
                status['current_stage']='emission-profile-exact-PC'
                verify_profile(root,config,emission)
                print('stage=PASS emission-profile-exact-PC',flush=True)
        command=[sys.executable,'tools/sr_range_optimizer_gate.py',
            '--first',str(root/config['emissions'][0]),'--second',str(root/config['emissions'][1]),
            '--output-dir',str(root/config.get('gate_output','emission-gate-v2'))]
        for library in config['libraries']:command.extend(['--library',library['name']])
        gate = subprocess.run(command,check=False)
        if gate.returncode:
            status['failed_gate']='determinism-or-size'
            raise InputError('SR_O2_CONSTRUCT: determinism/size gate failed')
        status['decision']='PASS'
    except Exception as error:
        status['decision']='STOP';status['failure']=str(error)
        status['failed_gate']=status['failed_gate'] or status.get('current_stage','construction')
    status['wall_seconds']=time.monotonic()-started
    write_json(status_path,status)
    reporter.report(stage='sr-o2-v2-construction',phase=status['decision'],progress=100)
    print('v2-construction='+status['decision']+' completed_stages='+str(len(status['completed'])),flush=True)
    return 0 if status['decision']=='PASS' else 1


if __name__=='__main__':raise SystemExit(main())

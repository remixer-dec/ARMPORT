#!/usr/bin/env python3
"""Append source-proved PIC callbacks (branch veneers, hidden functions) without changing old packets."""
import argparse
from pathlib import Path

from elftools.elf.elffile import ELFFile

from armport.errors import InputError
from armport.inventory import assess_module_eligibility
from armport.io import read_json, read_jsonl, sha256_file, write_json, write_jsonl
from armport.module_builder import plan_module_reconstruction
from armport.ownership import build_executable_ownership
from armport.progress_reporting import ProgressReporter
from armport.sr_callback_recovery import recover_callback_branches


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--scan',type=Path,required=True)
    parser.add_argument('--source',type=Path,help='relocated source with the same inventory identity')
    parser.add_argument('-o','--output',type=Path,required=True)
    args=parser.parse_args()
    if args.output.exists():
        raise InputError('SR_CALLBACK_RECOVERY: output namespace exists')
    reporter=ProgressReporter(script_name='sr-callback-source-recover')
    reporter.report(stage='source-recovery',phase='source-validation',progress=0)
    inventory=read_json(args.scan/'module_inventory.json')
    source=args.source or Path(inventory['input'])
    if sha256_file(source)!=inventory['input_sha256']:
        raise InputError('SR_CALLBACK_RECOVERY: source identity mismatch')
    packets=list(read_jsonl(args.scan/'functions.jsonl'))
    rejected=list(read_jsonl(args.scan/'rejected_decode.jsonl'))
    reporter.report(stage='source-recovery',phase='callback-cohort',progress=25)
    with source.open('rb') as handle:
        recovered=recover_callback_branches(ELFFile(handle),module_id=inventory['module_id'],packets=packets)
    if not recovered:
        raise InputError('SR_CALLBACK_RECOVERY: no missing source-proved callbacks')
    combined=packets+recovered
    reporter.report(stage='source-recovery',phase='ownership-validation',progress=60)
    ownership=build_executable_ownership(inventory,combined,rejected,image=source.read_bytes())
    if ownership['denominator']['byte_counts'].get('ambiguous_bytes',0):
        raise InputError('SR_CALLBACK_RECOVERY: conflicting accepted ownership')
    plan=plan_module_reconstruction(source,inventory,combined)
    inventory['input']=str(source)
    inventory['eligibility']=assess_module_eligibility(inventory,combined,rejected,plan,executable_ownership=ownership)
    args.output.mkdir(parents=True)
    for name,rows in [('functions.jsonl',combined),('recovered-functions.jsonl',recovered),
                      ('rejected_decode.jsonl',rejected)]:
        write_jsonl(args.output/name,rows)
    for name,value in [('module_inventory.json',inventory),('module_plan.json',plan),
                       ('executable-ownership.json',ownership)]:
        write_json(args.output/name,value)
    count=sum(len(packet['instructions']) for packet in recovered)
    write_json(args.output/'recovery-summary.json',dict(decision='PASS',
        unchanged_functions=len(packets),recovered_functions=len(recovered),
        recovered_source_pcs=count,accepted_exact_pcs=0,
        scope='source_construction_only',historical_scopes_unchanged=True))
    reporter.report(stage='source-recovery',phase='pass',progress=100)
    print(f'callback-source=PASS recovered={len(recovered)} source_pcs={count} '
          f'old_owners_unchanged={len(packets)} promotion=0')


if __name__=='__main__':main()

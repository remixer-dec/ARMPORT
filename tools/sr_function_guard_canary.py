#!/usr/bin/env python3
"""Check native ARM32 guard enforcement; these probes promote no campaign PCs."""
import argparse
import os
from pathlib import Path
import signal

from armport.io import write_json
from armport.progress_reporting import ProgressReporter
from armport.sr_function_abi import SrFunctionPage, SrFunctionIntercept
from armport.sr_verify_fn import (
    SrFunctionBatch, SrFunctionHttpClient, encode_function_batch, parse_function_output,
)
try:
    from .sr_neon_memory_canary import source_code
    from .sr_function_worker_canary import FUNCTION_PAGE, SENTINEL, STACK, HEAP, page
except ImportError:
    from sr_neon_memory_canary import source_code
    from sr_function_worker_canary import FUNCTION_PAGE, SENTINEL, STACK, HEAP, page


def cases():
    for instruction in ('ldrb r1, [r0]', 'ldrh r1, [r0]', 'ldr r1, [r0]',
                        'str r1, [r0]', 'vldr d0, [r0]', 'bx r0'):
        yield instruction.split()[0], instruction, 0xffff0000, 0xffff0000, 4096
    yield 'straddling', 'ldr r1, [r0]', 0xffff0000, 0xfffef000, 8192
    yield 'high-hole', 'ldr r1, [r0]', 0xffff1000, 0xffff1000, 4096
    yield 'last-page', 'ldr r1, [r0]', 0xfffffffc, 0xfffff000, 4096
    yield 'ordinary', 'ldr r1, [r0]', 0x29000000, 0x29000000, 4096


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--endpoint',required=True)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--cache',type=Path,default=Path('armport-workspace/cache/sr-function-results'))
    parser.add_argument('--diagnose-protection',action='store_true',
        help='diagnostic only: test mprotect in an isolated native child before a worker update')
    args=parser.parse_args()
    args.output.mkdir(parents=True,exist_ok=False)
    reporter=ProgressReporter(script_name='SR source guard canary')
    client=SrFunctionHttpClient(args.endpoint,os.environ['ARMPORT_TOKEN'],args.cache,cache_read_policy='fresh')
    selected=list(cases())
    if args.diagnose_protection:
        # ARM EABI __NR_mprotect=125. The kernel operation affects only this
        # disposable oracle child, never the worker parent or another job.
        body='movw r1, #4096\nmov r2, #0\nmov r7, #125\nsvc #0\nmov r3, r0\nmovw r0, #0\nmovt r0, #65535\nldr r1, [r0]'
        selected=[('kernel-protection',body,0xffff0000,None,0)]
    records=[]
    try:
        for ordinal,(name,instruction,address,guard,size) in enumerate(selected):
            reporter.report_work(phase='Native guard checks',completed=ordinal,total=len(selected))
            directory=args.output/name;directory.mkdir()
            code=source_code(instruction,address,directory)
            pages=[page(SENTINEL),page(FUNCTION_PAGE,code),
                SrFunctionPage(STACK,None,size=4096),SrFunctionPage(HEAP,None,size=4096)]
            if guard is not None:
                pages.append(SrFunctionPage(guard,None,size=size,permissions=0,guard=True))
            batch=SrFunctionBatch(function_id=0x470000+ordinal,function_entry=FUNCTION_PAGE,
                function_low=FUNCTION_PAGE,function_high=FUNCTION_PAGE+len(code),
                return_sentinel=SENTINEL,vector_seed=0x4755415244+ordinal,
                first_vector_index=0,vector_count=2,pages=tuple(sorted(pages,key=lambda p:p.guest_address)),
                intercepts=(SrFunctionIntercept(SENTINEL,1,4,SENTINEL),),call_returns=(),
                stack_low=STACK,stack_high=STACK+4096,heap_low=HEAP,heap_high=HEAP+4096)
            raw=encode_function_batch(batch);(directory/'input.bin').write_bytes(raw)
            output,hit,_=client.execute(raw,run_label='source-guard-canary',raw_result=True,force_fresh=True)
            (directory/'source-output.bin').write_bytes(output)
            result=parse_function_output(output)
            pc=(address if instruction=='bx r0' else FUNCTION_PAGE+(36 if args.diagnose_protection else 8))
            passed=(not hit and result.status==0 and result.vector_runs==batch.vector_count
                and len(result.results)==batch.vector_count and all(
                    r.final.outcome==3 and r.final.signal_number==signal.SIGSEGV
                    and r.final.guest_pc==pc and r.final.fault_guest_address==address
                    and (not args.diagnose_protection or r.final.core[3]==0) for r in result.results))
            records.append(dict(case=name,decision='PASS' if passed else 'FAIL',status=result.status,
                vectors=result.vector_runs,observations=[dict(pc=r.final.guest_pc,
                    fault=r.final.fault_guest_address,signal=r.final.signal_number,
                    protection_result=r.final.core[3] if args.diagnose_protection else None)
                    for r in result.results]))
            if not passed:break
    finally:
        client.close_idle_connections()
    passed=len(records)==len(selected) and all(r['decision']=='PASS' for r in records)
    write_json(args.output/'summary.json',dict(scope='diagnostic_only',decision='PASS' if passed else 'STOP',
        cases=records,cases_planned=len(selected),exact_pcs_promoted=0))
    reporter.report_work(phase='PASS' if passed else 'STOP',completed=len(records),total=len(selected))
    print('source-guard-canary=%s cases=%d/%d promotion=0' % ('PASS' if passed else 'STOP',len(records),len(selected)))
    return 0 if passed else 2


if __name__=='__main__':
    raise SystemExit(main())

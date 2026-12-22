#!/usr/bin/env python3
"""Qualify SVC interception against independent native conditional-branch controls."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import signal
import time

from armport.errors import InputError
from armport.io import write_json
from armport.progress_reporting import ProgressReporter
from armport.sr_function_abi import (
    SR_FUNCTION_INTERCEPT_SENTINEL, SR_FUNCTION_INTERCEPT_SVC, SrFunctionIntercept,
    SrFunctionPage,
)
from armport.sr_verify_fn import SrFunctionBatch, SrFunctionHttpClient, encode_function_batch
if __package__:
    from .sr_function_pilot_run import compare_batches
    from .sr_function_worker_canary import FUNCTION_PAGE, HEAP, SENTINEL, STACK, page
else:
    from sr_function_pilot_run import compare_batches
    from sr_function_worker_canary import FUNCTION_PAGE, HEAP, SENTINEL, STACK, page


def condition_passes(condition: int, nzcv: int) -> bool:
    n, z, c, v = (bool(nzcv & bit) for bit in (8, 4, 2, 1))
    return (z, not z, c, not c, n, not n, v, not v,
            c and not z, not c or z, n == v, n != v,
            not z and n == v, z or n != v, True)[condition]


def cases():
    names = ('eq','ne','cs','cc','mi','pl','vs','vc','hi','ls','ge','lt','gt','le')
    rows = []
    for condition, name in enumerate(names):
        for passes in (False, True):
            flags = next(nzcv for nzcv in range(16) if condition_passes(condition, nzcv) == passes)
            rows.append((name + ('-true' if passes else '-false'), condition, flags, passes))
    return tuple(rows + [('al-zero',14,0,True), ('al-all',14,15,True), ('thumb',None,0,True)])


def case_batch(index: int, condition: int | None, nzcv: int, *, control: bool) -> bytes:
    thumb = condition is None
    if thumb:
        # PUSH {lr}; MOVS r0,#0; UDF/SVC #0x23; POP {pc}. No IT block.
        code = b''.join(word.to_bytes(2,'little') for word in (0xb500,0x2000,0xde00 if control else 0xdf23,0xbd00))
        site, isa = FUNCTION_PAGE+4, 2
    else:
        # PUSH {lr}; MOV r0,#NZCV<<28; MSR APSR_nzcvq,r0; branch/SVC;
        # POP {pc}; UDF. Save LR across the declared abstract-callee clobbers.
        # The control's branch alone chooses whether
        # to reach UDF; no predication assumptions about UDF enter the oracle.
        opcode = 0x0a000000 if control else 0x0f000123
        code = b''.join(word.to_bytes(4,'little') for word in
                       (0xe92d4000,0xe3a00200 | nzcv,0xe128f000,condition << 28 | opcode,0xe8bd8000,0xe7f000f0))
        site, isa = FUNCTION_PAGE+12, 1
    intercepts = [SrFunctionIntercept(SENTINEL,1,SR_FUNCTION_INTERCEPT_SENTINEL,SENTINEL)]
    if not control:
        intercepts.append(SrFunctionIntercept(site,isa,SR_FUNCTION_INTERCEPT_SVC,site))
    pages = (page(SENTINEL), page(FUNCTION_PAGE,code),
             SrFunctionPage(STACK,None,size=4096),SrFunctionPage(HEAP,None,size=4096))
    return encode_function_batch(SrFunctionBatch(
        15800+index, FUNCTION_PAGE | int(thumb), FUNCTION_PAGE, FUNCTION_PAGE+len(code),
        SENTINEL, 0xb300000000001580+index, 0, 8, pages, tuple(intercepts), (),
        STACK, STACK+4096, HEAP, HEAP+4096,
        max_events_per_vector=2 if thumb or condition_passes(condition,nzcv) else 1))


def check_pair(control, actual, *, condition: int | None, flags: int, passes: bool):
    if control.status != 0 or actual.status != 0 or control.vector_runs != 8 or actual.vector_runs != 8:
        raise InputError('SVC canary native execution incomplete')
    thumb = condition is None
    site = FUNCTION_PAGE + (4 if thumb else 12)
    for original, intercepted in zip(control.results,actual.results,strict=True):
        if original.final.signal_number != (signal.SIGILL if passes else 0):
            raise InputError('independent native predicate control differs')
        if not thumb and original.final.nzcv != flags:
            raise InputError('native flags setup differs')
        expected_events = ('svc','return') if passes else ('return',)
        if tuple(event.kind for event in intercepted.events) != expected_events or intercepted.final.signal_number:
            raise InputError('SVC interception changes native predicate behavior')
        if passes:
            event = intercepted.events[0]
            if (original.final.guest_pc != (site if thumb else site+8) or event.target != site
                    or event.resume_address != ((site + (2 if thumb else 4)) | int(thumb))
                    or event.arguments != original.final.core[:4]
                    or event.sp != original.final.core[13] or event.nzcv != original.final.nzcv):
                raise InputError('SVC event pre-state/resume differs from independent native control')
    if not passes and compare_batches(control,actual):
        raise InputError('predicate-false interception changes native state')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--endpoint',default=os.environ.get("ARMPORT_ENDPOINT"))
    parser.add_argument('--auth-token-env',default='ARMPORT_TOKEN')
    parser.add_argument('--cache',type=Path,required=True)
    parser.add_argument('--cache-max-mib',type=int,default=1024)
    parser.add_argument('--workers',type=int,default=4)
    parser.add_argument('--progress-server',default=None)
    parser.add_argument('-o','--output-dir',type=Path,required=True)
    args = parser.parse_args()
    if args.output_dir.exists():
        raise SystemExit('new SVC canary namespace required; old bytes preserved')
    args.output_dir.mkdir(parents=True)
    started, records, client = time.monotonic(), [], None
    try:
        client = SrFunctionHttpClient(args.endpoint,os.environ[args.auth_token_env],args.cache,
            cache_read_policy='fresh',cache_max_bytes=args.cache_max_mib*1024**2)
        if not 1 <= args.workers <= client.max_concurrency:
            raise InputError('SVC canary workers exceed advertised capacity')
        reporter = ProgressReporter(script_name='sr-function-svc-canary',server=args.progress_server)
        shapes = cases()
        with ThreadPoolExecutor(max_workers=args.workers) as pool:
            # Bound each wave; never schedule another after a failed required gate.
            for first in range(0,len(shapes),max(1,args.workers//2)):
                wave = shapes[first:first+max(1,args.workers//2)]
                pending = []
                for index,(label,condition,flags,passes) in enumerate(wave,first):
                    jobs = tuple(pool.submit(client.execute,case_batch(index,condition,flags,control=control),
                        run_label='sr-b3-svc-'+label+('-control' if control else '-intercept'),force_fresh=True)
                        for control in (True,False))
                    pending.append((label,condition,flags,passes,jobs))
                try:
                    for label,condition,flags,passes,jobs in pending:
                        control,actual = (job.result() for job in jobs)
                        if control[1] or actual[1]:
                            raise InputError('SVC canary unexpectedly reused a source result')
                        check_pair(control[0],actual[0],condition=condition,flags=flags,passes=passes)
                        records.append(dict(case=label,vectors=16,decision='PASS',cache_hits=0))
                        reporter.report(stage='sr-b3-svc [%s/%s]'%(len(records),len(shapes)),
                            phase='native-predicate',items_completed=len(records),items_total=len(shapes),
                            cpus_total=args.workers)
                except BaseException:
                    for *_,jobs in pending:
                        for job in jobs: job.cancel()
                    raise
        summary = dict(decision='PASS',scope='diagnostic_source_oracle',cases=len(records),
            vectors=sum(r['vectors'] for r in records),records=records,cache_hits=0,
            exact_pc_promotion=dict(numerator=0,denominator=0),elapsed_seconds=time.monotonic()-started)
        write_json(args.output_dir/'svc-canary-summary.json',summary)
        print('sr-b3-svc=PASS cases=%s vectors=%s fresh=true promotion=NONE'%(summary['cases'],summary['vectors']))
        return 0
    except BaseException as failure:
        write_json(args.output_dir/'svc-canary-summary.json',dict(decision='FAIL',scope='diagnostic_source_oracle',
            records=records,error_type=type(failure).__name__,message=str(failure),exact_pc_promotion=dict(numerator=0,denominator=0)))
        raise
    finally:
        if client is not None: client.close_idle_connections()


if __name__ == '__main__':
    raise SystemExit(main())

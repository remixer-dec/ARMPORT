#!/usr/bin/env python3
"""Compare role-aware indirect boundaries against fresh native ARM behavior."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import struct
import time

from armport.errors import InputError
from armport.io import write_json
from armport.progress_reporting import ProgressReporter
from armport.sr_target_fn import NativeFunctionTargetRunner, SrTargetIntercept, build_native_function_target
from armport.sr_function_abi import SrFunctionIntercept, SrFunctionPage
from armport.sr_verify_fn import SrFunctionBatch, SrFunctionHttpClient, encode_function_batch
try:
    from .sr_function_worker_canary import FUNCTION_PAGE, TARGET, STACK, HEAP, SENTINEL, page
    from .sr_function_pilot_run import compare_batches, execute_remote_batches, first_comparison_difference
except ImportError:
    from sr_function_worker_canary import FUNCTION_PAGE, TARGET, STACK, HEAP, SENTINEL, page
    from sr_function_pilot_run import compare_batches, execute_remote_batches, first_comparison_difference


def cases():
    values = [(kind, caller_thumb, destination_thumb, call, False)
              for kind in (1,2) for caller_thumb in (False,True)
              for destination_thumb in (False,True) for call in (False,True)]
    # Alias labels must not be confused with the actual execution address.
    values.extend((kind,False,destination_thumb,True,True)
                  for kind in (1,2) for destination_thumb in (False,True))
    return tuple(values)


def terminal_cases():
    return tuple((4,caller,destination,call,False)
                 for caller in (False,True) for destination in (False,True)
                 for call in (False,True)) + tuple(
                     (4,False,destination,True,True) for destination in (False,True))


def noreturn_cases():
    return tuple((kind, *shape[1:]) for kind in (5, 6)
                 for shape in cases() if shape[0] == 1)


def boundary_fixture(caller_thumb: bool, call: bool):
    return ('sr_target_fixture_boundary_thumb_call' if caller_thumb else
            'sr_target_fixture_boundary_arm_call') if call else 'sr_target_fixture_boundary_tail'


def boundary_batch(index: int, kind: int, caller_thumb: bool, destination_thumb: bool,
                   call: bool, alias: bool = False):
    if kind not in (1,2,4,5,6):
        raise InputError('dynamic canary boundary is not callable or terminal')
    address = SENTINEL if kind == 4 else TARGET
    target = address | int(destination_thumb)
    canonical = (address+0x100) | int(destination_thumb) if alias else (
        SENTINEL if kind == 4 else target)
    if caller_thumb:
        if call:
            code = struct.pack('<4HI',0xb500,0x4a01,0x4790,0xbd00,target)
            returns = (FUNCTION_PAGE+7,)
        else:
            code = struct.pack('<2HI',0x4a00,0x4710,target)
            returns = ()
    elif call:
        code = struct.pack('<5I',0xe92d4000,0xe59f2004,0xe12fff32,0xe8bd8000,target)
        returns = (FUNCTION_PAGE+12,)
    else:
        code = struct.pack('<3I',0xe59f2000,0xe12fff12,target)
        returns = ()
    pages = (page(SENTINEL),page(FUNCTION_PAGE,code),
             SrFunctionPage(0x14002000,struct.pack('<I',target)+bytes(4092),permissions=1),
             SrFunctionPage(STACK,None,size=4096),SrFunctionPage(HEAP,None,size=4096))
    source = ((SrFunctionIntercept(SENTINEL,1,4,canonical),) if kind == 4 else
              (SrFunctionIntercept(SENTINEL,1,4,SENTINEL),
               SrFunctionIntercept(TARGET,2 if destination_thumb else 1,kind,canonical)))
    return SrFunctionBatch(17100+index,FUNCTION_PAGE | int(caller_thumb),FUNCTION_PAGE,
        FUNCTION_PAGE+len(code),SENTINEL,0xb300000000001710+index,0,8,pages,source,returns,
        STACK,STACK+4096,HEAP,HEAP+4096,max_events_per_vector=8)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--endpoint',default=os.environ.get("ARMPORT_ENDPOINT"))
    parser.add_argument('--cache',type=Path,required=True)
    parser.add_argument('--cache-max-mib',type=int,default=1024)
    parser.add_argument('--workers',type=int,default=8)
    parser.add_argument('--noreturn',action='store_true',
                        help='include explicit opaque non-returning call boundaries')
    parser.add_argument('--progress-server',default=None)
    parser.add_argument('-o','--output-dir',type=Path,required=True)
    args = parser.parse_args()
    if args.output_dir.exists():
        parser.error('new canary namespace required; original bytes preserved')
    args.output_dir.mkdir(parents=True)
    rows, client, failed_case = [], None, None
    started = time.monotonic()
    try:
        runner = NativeFunctionTargetRunner(build_native_function_target(
            args.output_dir/'function-target-boundary-canary.so',
            extra_sources=(Path(__file__).resolve().parents[1]/'tests/fixtures/sr_function_target_fixture.S',)))
        binding = SrTargetIntercept(runner.symbol_address('sr_target_fixture_function_stub'),0,1,0,dynamic_target=True)
        client = SrFunctionHttpClient(args.endpoint,os.environ['ARMPORT_TOKEN'],args.cache,
            cache_read_policy='fresh',cache_max_bytes=args.cache_max_mib*1024**2)
        if not 1 <= args.workers <= client.max_concurrency:
            raise InputError('dynamic boundary canary exceeds worker capacity')
        reporter = ProgressReporter(script_name='sr-function-boundary-canary',server=args.progress_server)
        shapes = cases() + terminal_cases() + (noreturn_cases() if args.noreturn else ())
        with ThreadPoolExecutor(max_workers=args.workers) as pool:
            for start in range(0,len(shapes),args.workers):
                wave = []
                for index,shape in enumerate(shapes[start:start+args.workers],start):
                    failed_case = dict(index=index,kind=shape[0],caller_thumb=shape[1],destination_thumb=shape[2],call=shape[3],alias=shape[4])
                    batch = boundary_batch(index,*shape)
                    raw = encode_function_batch(batch)
                    actual = runner.execute(raw,function_entry=runner.symbol_address(boundary_fixture(shape[1],shape[3])),intercepts=(binding,))
                    if actual.status or actual.vector_runs != batch.vector_count:
                        raise InputError('dynamic boundary target construction/execution failed')
                    wave.append((failed_case,raw,actual))
                jobs = tuple((raw,'sr-b3-boundary-%s'%case['index']) for case,raw,_ in wave)
                source = execute_remote_batches(pool,client,jobs,max_pending=args.workers)
                for (case,raw,actual),(expected,hit,seconds) in zip(wave,source,strict=True):
                    failed_case = case
                    differences = compare_batches(expected,actual)
                    if expected.status or expected.vector_runs != 8 or differences or hit:
                        (args.output_dir/'failure-input.bin').write_bytes(raw)
                        failed_case = dict(case,differences=differences,source_status=expected.status,
                            first_difference=first_comparison_difference(expected,actual) if differences else None)
                        raise InputError('dynamic boundary fresh native comparison failed')
                    rows.append(dict(case,vectors=8,differences=0,cache_hit=False,seconds=seconds))
                    reporter.report(stage='sr-b3-boundaries [%s/%s]'%(len(rows),len(shapes)),
                        phase='compare',items_completed=len(rows),items_total=len(shapes),cpus_total=args.workers)
        write_json(args.output_dir/'boundary-canary-summary.json',dict(decision='PASS',scope='diagnostic_only',
            cases=len(rows),vectors=sum(r['vectors'] for r in rows),records=rows,cache_hits=0,
            exact_pcs_promoted=0,elapsed_seconds=time.monotonic()-started))
        print('dynamic-boundaries=PASS cases=%s vectors=%s differences=0 promotion=NONE'%(len(rows),sum(r['vectors'] for r in rows)))
        return 0
    except BaseException as failure:
        write_json(args.output_dir/'boundary-canary-summary.json',dict(decision='FAIL',scope='diagnostic_only',
            records=rows,failure_case=failed_case,error_type=type(failure).__name__,message=str(failure),exact_pcs_promoted=0))
        raise
    finally:
        if client is not None: client.close_idle_connections()


if __name__ == '__main__':
    raise SystemExit(main())

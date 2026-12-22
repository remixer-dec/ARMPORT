#!/usr/bin/env python3
"""Independent native ARM32 checks of B3 dynamic instruction-fetch faults.

This is diagnostic evidence, never product-PC or campaign promotion.
"""
from __future__ import annotations

import argparse
import os
import struct
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from armport.io import write_json
from armport.sr_target_fn import NativeFunctionTargetRunner, SrTargetIntercept, build_native_function_target
from armport.sr_function_abi import SrFunctionIntercept, SrFunctionPage
from armport.sr_verify_fn import SrFunctionBatch, SrFunctionHttpClient, encode_function_batch
try:
    from .sr_function_worker_canary import FUNCTION_PAGE, STACK, HEAP, SENTINEL, page
    from .sr_function_pilot_run import compare_batches, execute_remote_batches, first_comparison_difference
except ImportError:
    from sr_function_worker_canary import FUNCTION_PAGE, STACK, HEAP, SENTINEL, page
    from sr_function_pilot_run import compare_batches, execute_remote_batches, first_comparison_difference


FETCH_OPERATIONS = ('a32-blx','a32-bx','a32-mov-pc','a32-ldr-pc',
                    't32-blx','t32-bx','t32-ldr-pc')


def fetch_fixture(operation: str) -> str:
    if operation not in FETCH_OPERATIONS:
        raise ValueError('unsupported instruction-fetch operation')
    if operation == 'a32-blx':
        return 'sr_target_fixture_dynamic_fetch'
    if operation == 't32-blx':
        return 'sr_target_fixture_dynamic_fetch_thumb_call'
    if operation.endswith('ldr-pc'):
        return 'sr_target_fixture_dynamic_fetch_load_pc'
    return 'sr_target_fixture_dynamic_fetch_jump'


def fetch_batch(index: int, target: int, operation: str = 'a32-blx') -> SrFunctionBatch:
    fetch_fixture(operation)  # Fail closed before selecting bytes/bindings.
    # Independent source instructions preserve flags. Register exchanges
    # update r2; load-to-PC leaves r2 intact. Only BLX changes architectural LR.
    if operation in ('a32-blx','a32-bx','a32-mov-pc'):
        branch = {'a32-blx':0xE12FFF32,'a32-bx':0xE12FFF12,'a32-mov-pc':0xE1A0F002}[operation]
        code = struct.pack('<III',0xE59F2000,branch,target)
    elif operation == 'a32-ldr-pc':
        code = struct.pack('<II',0xE51FF004,target)
    elif operation in ('t32-blx','t32-bx'):
        code = struct.pack('<HHI',0x4A00,0x4790 if operation=='t32-blx' else 0x4710,target)
    else:
        code = struct.pack('<HHI',0xF8DF,0xF000,target)
    pages = [page(SENTINEL), page(FUNCTION_PAGE, code),
        SrFunctionPage(0x14002000, struct.pack('<I',target)+bytes(4092), permissions=1),
        SrFunctionPage(STACK,None,size=4096), SrFunctionPage(HEAP,None,size=4096)]
    address = target & ~1
    if address >= 0x10000 and not any(
        p.guest_address <= address < p.guest_address + p.byte_count for p in pages
    ):
        pages.append(SrFunctionPage(target & ~0xFFF,None,size=4096,permissions=0,guard=True))
    thumb = operation.startswith('t32-')
    returns = (FUNCTION_PAGE+8,) if operation=='a32-blx' else (FUNCTION_PAGE+5,) if operation=='t32-blx' else ()
    return SrFunctionBatch(index+1,FUNCTION_PAGE | int(thumb),FUNCTION_PAGE,FUNCTION_PAGE+len(code),SENTINEL,
        0xB300000000000000+index,0,8,tuple(sorted(pages,key=lambda p:p.guest_address)),
        (SrFunctionIntercept(SENTINEL,1,4,SENTINEL),),returns,
        STACK,STACK+4096,HEAP,HEAP+4096)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--endpoint',default=os.environ.get("ARMPORT_ENDPOINT"))
    parser.add_argument('--cache',type=Path,required=True)
    parser.add_argument('--workers',type=int,default=4)
    parser.add_argument('-o','--output-dir',type=Path,required=True)
    args = parser.parse_args()
    if args.output_dir.exists(): parser.error('new namespace required')
    args.output_dir.mkdir(parents=True)
    targets = (0,1,2,3,0xE9DBC000,0xE9DBC001,0xE9DBC002,0xE9DBC003,
               STACK,STACK+2,HEAP,HEAP+2,0x14003000,0x14003002,FUNCTION_PAGE+2)
    cases = tuple((operation,target) for operation in FETCH_OPERATIONS for target in targets)
    runner = NativeFunctionTargetRunner(build_native_function_target(
        args.output_dir/'function-target-fetch-canary.so',
        extra_sources=(Path('tests/fixtures/sr_function_target_fixture.S'),)))
    binding = SrTargetIntercept(runner.symbol_address('sr_target_fixture_function_stub'),
        0,1,0,dynamic_target=True)
    client = SrFunctionHttpClient(args.endpoint,os.environ['ARMPORT_TOKEN'],args.cache,cache_read_policy='fresh')
    if not 1 <= args.workers <= client.max_concurrency: parser.error('workers exceed capacity')
    records = []
    with ThreadPoolExecutor(max_workers=args.workers) as executor:
        for start in range(0,len(cases),args.workers):
            jobs = []
            local = []
            for index,(operation,target) in enumerate(cases[start:start+args.workers],start):
                raw = encode_function_batch(fetch_batch(index,target,operation))
                actual = runner.execute(raw,function_entry=runner.symbol_address(fetch_fixture(operation)),
                                        intercepts=(binding,))
                if actual.status != 0 or actual.vector_runs != 8:
                    write_json(args.output_dir/'canary-summary.json',dict(decision='FAIL',scope='diagnostic_only',
                        stage='target_execution',operation=operation,target=target,status=actual.status,
                        records=records,exact_pcs_promoted=0))
                    raise SystemExit('dynamic-fetch local execution failed')
                local.append((operation,target,raw,actual))
                jobs.append((raw,f'sr-b3-fetch-{index}'))
            remote = execute_remote_batches(executor,client,tuple(jobs),max_pending=args.workers)
            for (operation,target,raw,actual),(expected,hit,seconds) in zip(local,remote,strict=True):
                diff = compare_batches(expected,actual)
                if expected.status != 0 or expected.vector_runs != 8 or diff:
                    write_json(args.output_dir/'canary-summary.json',dict(decision='FAIL',scope='diagnostic_only',
                        operation=operation,target=target,status=expected.status,records=records,exact_pcs_promoted=0,
                        differences=diff,first_difference=first_comparison_difference(expected,actual)))
                    raise SystemExit('dynamic-fetch native comparison failed')
                records.append(dict(operation=operation,target=target,vectors=8,differences=diff,cache_hit=hit,seconds=seconds))
    write_json(args.output_dir/'canary-summary.json',dict(decision='PASS',scope='diagnostic_only',
        shapes=len(records),vectors=sum(r['vectors'] for r in records),records=records,exact_pcs_promoted=0,
        qualified_profile='a32-exchange-pc-alignment-sigbus-v1',capability_identity=client.capabilities['capability_identity']))
    print(f'dynamic-fetch=PASS shapes={len(records)} vectors={sum(r["vectors"] for r in records)} '
          'differences=0 exact_pc_promotion=NONE')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())

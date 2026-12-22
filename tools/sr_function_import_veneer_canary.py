#!/usr/bin/env python3
"""Independent ARM/Thumb checks of source-proved PLT boundary effects."""
from __future__ import annotations

import argparse
import os
import struct
from dataclasses import replace
from pathlib import Path

from armport.errors import InputError
from armport.io import write_json
from armport.sr_import_veneers import prove_import_veneer
from armport.sr_target_fn import NativeFunctionTargetRunner, SrTargetIntercept, build_native_function_target
from armport.sr_function_abi import SrFunctionIntercept, SrFunctionPage
from armport.sr_verify_fn import SrFunctionHttpClient, encode_function_batch
try:
    from .sr_function_dynamic_boundary_canary import boundary_batch, boundary_fixture
    from .sr_function_pilot_run import compare_batches, first_comparison_difference
    from .sr_function_worker_canary import FUNCTION_PAGE, TARGET
except ImportError:
    from sr_function_dynamic_boundary_canary import boundary_batch, boundary_fixture
    from sr_function_pilot_run import compare_batches, first_comparison_difference
    from sr_function_worker_canary import FUNCTION_PAGE, TARGET


def veneer_batch(index, kind, caller_thumb, call, writeback):
    batch=boundary_batch(index,1,caller_thumb,False,call)
    content=bytearray(batch.pages[1].contents)
    canonical=TARGET+0x300
    struct.pack_into('<3I',content,TARGET-FUNCTION_PAGE,0xe28fcc01,0xe28cc080,
                     0xe5bcf078 if writeback else 0xe59cf078)
    struct.pack_into('<I',content,TARGET-FUNCTION_PAGE+0x200,canonical)
    contents={FUNCTION_PAGE:bytes(content)}
    effect=prove_import_veneer(contents,TARGET,canonical)
    pages=tuple(SrFunctionPage(p.guest_address,bytes(content),permissions=p.permissions)
                if p.guest_address==FUNCTION_PAGE else p for p in batch.pages)
    return replace(batch,pages=pages,intercepts=(batch.intercepts[0],
                   SrFunctionIntercept(canonical,1,kind,canonical))),effect


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--endpoint',required=True)
    parser.add_argument('--cache',type=Path,required=True)
    parser.add_argument('-o','--output-dir',type=Path,required=True)
    args=parser.parse_args()
    if args.output_dir.exists():parser.error('new qualification namespace required')
    args.output_dir.mkdir(parents=True)
    rows,failed,client=[],None,None
    try:
        runner=NativeFunctionTargetRunner(build_native_function_target(args.output_dir/'function-target-veneer-canary.so',
            extra_sources=(Path(__file__).resolve().parents[1]/'tests/fixtures/sr_function_target_fixture.S',)))
        client=SrFunctionHttpClient(args.endpoint,os.environ['ARMPORT_TOKEN'],args.cache,
                                    cache_read_policy='fresh',cache_max_bytes=1024**3)
        shapes=tuple((kind,caller,call,writeback) for kind in (1,2,5,6)
                     for caller in (False,True) for call in (False,True) for writeback in (False,True))
        for index,(kind,caller,call,writeback) in enumerate(shapes):
            failed=dict(kind=kind,caller_thumb=caller,call=call,writeback=writeback)
            batch,effect=veneer_batch(index,kind,caller,call,writeback)
            raw=encode_function_batch(batch); boundary=batch.intercepts[1]
            binding=SrTargetIntercept(runner.symbol_address('sr_target_fixture_function_stub'),
                boundary.guest_address,kind,boundary.target,veneer_r12=effect)
            actual=runner.execute(raw,function_entry=runner.symbol_address(boundary_fixture(caller,call)),intercepts=(binding,))
            if actual.status or actual.vector_runs!=8:raise InputError('veneer target qualification failed')
            expected,hit,seconds=client.execute(raw,run_label='sr-b3-import-veneer-%s'%index)
            differences=compare_batches(expected,actual)
            if hit or expected.status or expected.vector_runs!=8 or differences:
                (args.output_dir/'failure-input.bin').write_bytes(raw)
                failed.update(differences=differences,source_status=expected.status,
                              first_difference=first_comparison_difference(expected,actual))
                raise InputError('veneer independent native comparison failed')
            rows.append(dict(failed,vectors=8,differences=0,cache_hit=False,seconds=seconds))
        write_json(args.output_dir/'veneer-canary-summary.json',dict(decision='PASS',scope='diagnostic_only',
            cases=len(rows),vectors=8*len(rows),records=rows,exact_pcs_promoted=0))
        print('import-veneers=PASS cases=%s vectors=%s differences=0 promotion=NONE'%(len(rows),8*len(rows)))
        return 0
    except BaseException as error:
        write_json(args.output_dir/'veneer-canary-summary.json',dict(decision='FAIL',scope='diagnostic_only',
            records=rows,failure=failed,message=str(error),exact_pcs_promoted=0))
        raise
    finally:
        if client is not None:client.close_idle_connections()


if __name__=='__main__':raise SystemExit(main())

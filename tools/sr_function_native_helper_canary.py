#!/usr/bin/env python3
"""Independent native ARM32 qualification of declared native helper entries."""
from __future__ import annotations

import argparse
import os
import struct
from dataclasses import replace
from pathlib import Path

from armport.errors import InputError
from armport.io import write_json
from armport.sr_target_fn import (NativeFunctionTargetRunner, SrTargetIntercept,
                                SrTargetNativeEntry, SrTargetPcRange, build_native_function_target)
from armport.sr_function_abi import SrFunctionPage
from armport.sr_verify_fn import SrFunctionHttpClient, encode_function_batch
try:
    from .sr_function_dynamic_boundary_canary import boundary_batch, boundary_fixture
    from .sr_function_pilot_run import compare_batches, first_comparison_difference
    from .sr_function_worker_canary import FUNCTION_PAGE, TARGET
except ImportError:
    from sr_function_dynamic_boundary_canary import boundary_batch, boundary_fixture
    from sr_function_pilot_run import compare_batches, first_comparison_difference
    from sr_function_worker_canary import FUNCTION_PAGE, TARGET


def helper_batch(index, caller_thumb, destination_thumb, call, shape):
    batch = boundary_batch(index, 1, caller_thumb, destination_thumb, call)
    nested = shape == 'nested'
    if destination_thumb:
        # Adds one, writes mapped heap, returns (or faults at a mapped helper PC).
        code = struct.pack('<6H', 0x3001, 0x4b02, 0x6018, 0x4770, 0xbf00, 0xbf00) + struct.pack('<I', 0x28000000)
        if shape == 'fault':
            code = struct.pack('<4HI', 0x4b01, 0x6818, 0x4770, 0xbf00, 0xffffffff)
        if nested:
            code = struct.pack('<4H', 0xb500, 0x4b01, 0x4798, 0xbd00) + struct.pack('<I', (TARGET+0x40)|1)
    else:
        # mov r12,#0x28000000; str r0,[r12]
        code = struct.pack('<4I', 0xe2800001, 0xe3a0c428, 0xe58c0000, 0xe12fff1e)
        if shape == 'fault':
            code = struct.pack('<3I', 0xe3e0c000, 0xe59c0000, 0xe12fff1e)
        if nested:
            code = struct.pack('<3I', 0xe92d4000, 0xeb00000d, 0xe8bd8000)
    page_content = bytearray(batch.pages[1].contents)
    offset = TARGET - FUNCTION_PAGE
    page_content[offset:offset+len(code)] = code
    if nested:
        helper = (struct.pack('<6H', 0x3001, 0x4b02, 0x6018, 0x4770, 0xbf00, 0xbf00) + struct.pack('<I',0x28000000)
                  if destination_thumb else struct.pack('<4I',0xe2800001,0xe3a0c428,0xe58c0000,0xe12fff1e))
        page_content[offset+0x40:offset+0x40+len(helper)] = helper
    pages = tuple(SrFunctionPage(p.guest_address, bytes(page_content), permissions=p.permissions)
                  if p.guest_address == FUNCTION_PAGE else p for p in batch.pages)
    returns = batch.call_returns + (((TARGET+7) if destination_thumb else TARGET+8),) if nested else batch.call_returns
    return replace(batch, pages=pages, intercepts=(batch.intercepts[0],), call_returns=tuple(sorted(returns)))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--endpoint', required=True)
    parser.add_argument('--cache', type=Path, required=True)
    parser.add_argument('-o', '--output-dir', type=Path, required=True)
    args = parser.parse_args()
    if args.output_dir.exists():
        parser.error('new qualification namespace required')
    args.output_dir.mkdir(parents=True)
    rows, failed = [], None
    client = None
    try:
        runner = NativeFunctionTargetRunner(build_native_function_target(
            args.output_dir/'function-target-native-canary.so',
            extra_sources=(Path(__file__).resolve().parents[1]/'tests/fixtures/sr_function_target_fixture.S',)))
        client = SrFunctionHttpClient(args.endpoint, os.environ['ARMPORT_TOKEN'], args.cache,
                                     cache_read_policy='fresh', cache_max_bytes=1024**3)
        binding = SrTargetIntercept(runner.symbol_address('sr_target_fixture_function_stub'),0,1,0,dynamic_target=True)
        shapes = tuple((caller, destination, call, shape) for caller in (False,True)
                       for destination in (False,True) for call in (False,True)
                       for shape in ('write','nested','fault'))
        for index,(caller,destination,call,shape) in enumerate(shapes):
            failed = dict(caller_thumb=caller, helper_thumb=destination, call=call, shape=shape)
            batch = helper_batch(index,caller,destination,call,shape)
            raw = encode_function_batch(batch)
            symbol = 'sr_target_fixture_native_' + ('helper' if shape == 'write' else shape) + ('_thumb' if destination else '')
            entry = SrTargetNativeEntry(runner.symbol_address(symbol),TARGET,2 if destination else 1)
            pc_map = () if shape != 'fault' else (SrTargetPcRange(
                runner.symbol_address(symbol+'_access'),
                runner.symbol_address(symbol+'_access')+4,
                TARGET+(2 if destination else 4)),)
            actual = runner.execute(raw,function_entry=runner.symbol_address(boundary_fixture(caller,call)),
                                    intercepts=(binding,),native_entries=(entry,),pc_map=pc_map)
            if actual.status or actual.vector_runs != 8:
                raise InputError('native helper target qualification failed')
            expected, hit, seconds = client.execute(raw,run_label='sr-b3-native-helper-%s'%index)
            differences = compare_batches(expected,actual)
            if hit or expected.status or expected.vector_runs != 8 or differences:
                (args.output_dir/'failure-input.bin').write_bytes(raw)
                failed.update(differences=differences,source_status=expected.status,
                              first_difference=first_comparison_difference(expected,actual))
                raise InputError('native helper independent comparison failed')
            rows.append(dict(failed,vectors=8,differences=0,cache_hit=False,seconds=seconds))
        write_json(args.output_dir/'native-helper-summary.json',dict(decision='PASS',scope='diagnostic_only',
            cases=len(rows),vectors=8*len(rows),records=rows,exact_pcs_promoted=0))
        print('native-helpers=PASS cases=%s vectors=%s differences=0 promotion=NONE'%(len(rows),8*len(rows)))
        return 0
    except BaseException as error:
        write_json(args.output_dir/'native-helper-summary.json',dict(decision='FAIL',scope='diagnostic_only',
            records=rows,failure=failed,message=str(error),exact_pcs_promoted=0))
        raise
    finally:
        if client is not None:
            client.close_idle_connections()


if __name__ == '__main__':
    raise SystemExit(main())

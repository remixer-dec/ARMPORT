#!/usr/bin/env python3
"""Qualify additive B3 fixtures against fresh native ARM/Thumb execution.

Fixture successes and expected event-limit rejections never promote game PCs.
Legacy inputs are checked alongside bounded inputs; no failed case is skipped.
"""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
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
    from .sr_function_worker_canary import FUNCTION_PAGE, TARGET, SENTINEL, STACK, HEAP, page, canaries
    from .sr_function_dynamic_fetch_canary import fetch_batch, fetch_fixture
    from .sr_function_pilot_run import compare_batches, execute_remote_batches, first_comparison_difference
except ImportError:
    from sr_function_worker_canary import FUNCTION_PAGE, TARGET, SENTINEL, STACK, HEAP, page, canaries
    from sr_function_dynamic_fetch_canary import fetch_batch, fetch_fixture
    from sr_function_pilot_run import compare_batches, execute_remote_batches, first_comparison_difference


def cases():
    rows = []
    for profile in (0, 1):
        for label, raw, _ in canaries()[:3]:
            data = bytearray(raw)
            struct.pack_into('<I', data, 16, profile)
            rows.append((f'profile-{profile}-{label}', bytes(data), f'sr_target_fixture_{label}', 0, 8, label != 'return'))
    for shape in ('heap', 'stack'):
        for thumb in (False, True):
            if thumb:
                code = struct.pack('<HH', 0x6800 if shape == 'heap' else 0x9800, 0x4770)
            else:
                code = struct.pack('<II', 0xe5900000 if shape == 'heap' else 0xe59d0000, 0xe12fff1e)
            batch = SrFunctionBatch(300 + len(rows), FUNCTION_PAGE | int(thumb), FUNCTION_PAGE,
                FUNCTION_PAGE + len(code), SENTINEL, 17, 0, 12,
                (page(SENTINEL), page(FUNCTION_PAGE, code), SrFunctionPage(STACK, None, size=4096),
                 SrFunctionPage(HEAP, None, size=4096)),
                (SrFunctionIntercept(SENTINEL, 1, 4, SENTINEL),), (),
                STACK, STACK + 4096, HEAP, HEAP + 4096, input_profile='bounded-object-v1')
            rows.append((f'{shape}-{"thumb" if thumb else "arm"}', encode_function_batch(batch),
                         f'sr_target_fixture_bounded_{shape}_load', 0, 12, False))
    for operation in ('a32-bx', 't32-bx'):
        for target in (0, 0xe9dbc000):
            batch = replace(fetch_batch(len(rows), target, operation), vector_count=12,
                            input_profile='bounded-object-v1')
            rows.append((f'{operation}-{"null" if target == 0 else "unmapped"}',
                         encode_function_batch(batch), fetch_fixture(operation), 0, 12, 'dynamic'))
    call = next(raw for label, raw, _ in canaries() if label == 'call')
    for profile in (0, 1):
        raw = bytearray(call)
        struct.pack_into('<I', raw, 16, profile)
        struct.pack_into('<I', raw, 12 * 4, 1)
        struct.pack_into('<I', raw, 28 * 4, 1)
        rows.append((f'profile-{profile}-event-limit', bytes(raw), 'sr_target_fixture_call', 6, 0, True))
    loop = bytearray(call)
    # Synthetic source PUSH {LR}; BL TARGET; B to that BL (never exits).
    header = struct.unpack_from('<16I2Q12I', loop)
    for index in range(header[13]):
        address, _, _, offset = struct.unpack_from('<4I', loop, header[18] + index * 16)
        if address == FUNCTION_PAGE:
            struct.pack_into('<I', loop, offset + 8, 0xeafffffd)
    struct.pack_into('<I', loop, 16, 1)
    struct.pack_into('<I', loop, 12 * 4, 1)
    rows.append(('bounded-nonterminating-loop', bytes(loop), 'sr_target_fixture_no_exit_loop', 6, 0, True))
    return tuple(rows)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--endpoint', default=os.environ.get("ARMPORT_ENDPOINT"))
    parser.add_argument('--cache', type=Path, required=True)
    parser.add_argument('--workers', type=int, default=4)
    parser.add_argument('--progress-server', default=None)
    parser.add_argument('-o', '--output-dir', type=Path, required=True)
    args = parser.parse_args()
    if args.output_dir.exists(): parser.error('new immutable namespace required')
    args.output_dir.mkdir(parents=True)
    records, client, failed = [], None, None
    started = time.monotonic()
    try:
        runner = NativeFunctionTargetRunner(build_native_function_target(args.output_dir / 'input-profile-runner.so',
            extra_sources=(Path(__file__).resolve().parents[1] / 'tests/fixtures/sr_function_target_fixture.S',)))
        client = SrFunctionHttpClient(args.endpoint, os.environ['ARMPORT_TOKEN'], args.cache,
                                      cache_read_policy='fresh', cache_max_bytes=1024**3)
        if client.capabilities.get('function_input_profiles', {}).get('bounded_object_version') != 1:
            raise InputError('installed bounded fixture capability required')
        if not 1 <= args.workers <= client.max_concurrency: raise InputError('workers exceed installed capacity')
        reporter = ProgressReporter(script_name='sr-function-input-canary', server=args.progress_server)
        shapes = cases()
        with ThreadPoolExecutor(max_workers=args.workers) as pool:
            for start in range(0, len(shapes), args.workers):
                local = []
                for label, raw, fixture, status, runs, binding_kind in shapes[start:start + args.workers]:
                    failed = dict(shape=label, stage='target')
                    bindings = (() if not binding_kind else (SrTargetIntercept(
                        runner.symbol_address('sr_target_fixture_function_stub'),
                        0 if binding_kind == 'dynamic' else TARGET, 1,
                        0 if binding_kind == 'dynamic' else TARGET,
                        dynamic_target=binding_kind == 'dynamic'),))
                    actual = runner.execute(raw, function_entry=runner.symbol_address(fixture), intercepts=bindings)
                    if (actual.status, actual.vector_runs) != (status, runs):
                        raise InputError(f'target fixture contract differs: {label} status={actual.status} vectors={actual.vector_runs}')
                    local.append((label, raw, actual, status, runs))
                source = execute_remote_batches(pool, client,
                    tuple((raw, f'b3-input-{label}') for label, raw, *_ in local), max_pending=args.workers)
                for (label, raw, actual, status, runs), (expected, hit, seconds) in zip(local, source, strict=True):
                    differences = compare_batches(expected, actual)
                    failed = dict(shape=label, stage='native_compare', status=expected.status,
                                  vectors=expected.vector_runs, differences=differences)
                    if (expected.status, expected.vector_runs) != (status, runs) or differences or hit:
                        (args.output_dir / 'failure-input.bin').write_bytes(raw)
                        failed['first_difference'] = first_comparison_difference(expected, actual) if differences else None
                        raise InputError('fresh native fixture comparison failed')
                    records.append(dict(shape=label, vectors=runs, status=status, cache_hit=False, seconds=seconds))
                reporter.report(stage='sr-b3-inputs', stage_current=len(records), stage_total=len(shapes),
                    phase='native_compare', items_completed=len(records), items_total=len(shapes), cpus_total=args.workers)
        write_json(args.output_dir / 'qualification-summary.json', dict(decision='PASS', scope='fixture_only',
            shapes=len(records), vectors=sum(r['vectors'] for r in records), records=records,
            elapsed_seconds=time.monotonic() - started, exact_pc_promotion=dict(numerator=0, denominator=0)))
        print('bounded-inputs=PASS shapes=%s vectors=%s negatives=3 differences=0 hits=0 promotion=NONE' %
              (len(records), sum(r['vectors'] for r in records)), flush=True)
        return 0
    except BaseException as failure:
        write_json(args.output_dir / 'qualification-summary.json', dict(decision='FAIL', scope='fixture_only',
            records=records, failure=failed, error_type=type(failure).__name__, message=str(failure),
            exact_pc_promotion=dict(numerator=0, denominator=0)))
        raise
    finally:
        if client is not None: client.close_idle_connections()


if __name__ == '__main__':
    raise SystemExit(main())

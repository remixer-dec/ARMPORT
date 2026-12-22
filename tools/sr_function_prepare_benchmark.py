#!/usr/bin/env python3
"""Reproducible host preparation benchmark; produces no promotion evidence."""
import argparse
import hashlib
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
import statistics
import time

from armport.io import write_json
from armport.progress_reporting import ProgressReporter
from armport.sr_b3 import SrSourceInterceptIndex, RETURN_SENTINEL
from armport.sr_function_prepare import NativeArtifactPreparer, NativeInterceptIndex, build_function_preparer
from armport.sr_function_transport import encode_artifact_patch
from armport.sr_function_abi import SrFunctionIntercept, SrFunctionPage
from armport.sr_verify_fn import (
    SrFunctionBatch, encode_function_batch, _function_artifact_copy_prefix,
)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--intercepts', type=int, default=100000)
    parser.add_argument('--image-mib', type=int, default=26)
    parser.add_argument('--iterations', type=int, default=16)
    parser.add_argument('--workers', type=int, default=8)
    args = parser.parse_args()
    if not (1 <= args.intercepts <= 1000000 and 1 <= args.image_mib <= 64
            and 1 <= args.iterations <= 1000 and 1 <= args.workers <= 32):
        parser.error('invalid benchmark dimensions')
    args.output.mkdir(parents=True, exist_ok=False)
    reporter = ProgressReporter(script_name='sr-native-preparation-benchmark')
    reporter.report(phase='build shared native index', progress=0)
    rows = tuple(SrFunctionIntercept(0x10000000+4*i,1,1,0x10000000+4*i)
                 for i in range(args.intercepts))
    keys = frozenset((r.guest_address,1) for r in rows)
    ref = SrSourceInterceptIndex(rows,keys,{'active':frozenset(((rows[0].guest_address,1),))})
    start = time.perf_counter()
    library = build_function_preparer(args.output/'prepare.so')
    native = replace(ref, prepared_index=NativeInterceptIndex(library,rows))
    setup = time.perf_counter()-start
    # A contiguous image makes the payload size exact; contents are immutable.
    pages=(SrFunctionPage(0x10000000,bytes(args.image_mib*1024**2)),
           SrFunctionPage(0x18010000,None,size=4096),
           SrFunctionPage(0x28000000,None,size=4096))
    owners=(('active',0x10000000,{'source_isa':'arm','instructions':()}),)
    def prepare(index):
        table=index.for_functions(owners)
        batch=SrFunctionBatch(1,0x10000000,0x10000000,0x10000010,RETURN_SENTINEL,
            123,0,1,pages,table,(),0x18010000,0x18011000,0x28000000,0x28001000)
        return encode_function_batch(batch)
    expected=prepare(ref)
    if prepare(native)!=expected:
        raise RuntimeError('native preparation byte parity failed')
    timings={}
    for ordinal,(name,index) in enumerate((('python',ref),('native',native))):
        reporter.report(phase='measure '+name, progress=20+ordinal*30)
        samples=[]
        for _ in range(args.iterations):
            start=time.perf_counter();actual=prepare(index);samples.append(time.perf_counter()-start)
            if actual!=expected: raise RuntimeError('unstable prepared bytes')
            del actual
        timings[name]=statistics.median(samples)
    reporter.report(phase='check concurrent shared index', progress=80)
    def concurrent(_):
        return prepare(native)==expected
    start=time.perf_counter()
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        if not all(pool.map(concurrent,range(args.iterations))):
            raise RuntimeError('concurrent preparation byte parity failed')
    parallel=time.perf_counter()-start
    reporter.report(phase='measure exact transport routing', progress=90)
    preparer = NativeArtifactPreparer(native.prepared_index)
    base = (hashlib.sha256(expected).hexdigest(), expected,
            int.from_bytes(expected[92:96], 'little'))
    changed = native.for_functions((
        ('other', rows[-1].guest_address, dict(source_isa='arm', instructions=())),))
    altered = SrFunctionBatch(2, rows[-1].guest_address, rows[-1].guest_address,
        rows[-1].guest_address+4, RETURN_SENTINEL, 321, 9, 1, pages, changed, (),
        0x18010000, 0x18011000, 0x28000000, 0x28001000)
    wire = encode_function_batch(altered)
    identity = hashlib.sha256(wire).hexdigest()
    def transport(backend):
        prefix = (preparer.copy_prefix(wire, base) if backend == 'native' else
                  _function_artifact_copy_prefix(wire, base))
        return (preparer.patch(wire, identity, base, prefix) if backend == 'native' else
                encode_artifact_patch(wire, identity, base, prefix))
    delta = transport('python')
    transport_times = {}
    for backend in ('python', 'native'):
        samples = []
        for _ in range(args.iterations):
            start = time.perf_counter(); actual = transport(backend)
            samples.append(time.perf_counter()-start)
            if actual != delta: raise RuntimeError('transport delta byte parity failed')
        transport_times[backend] = statistics.median(samples)
    report=dict(diagnostic_only=True,promotion=0,intercepts=args.intercepts,
        image_mib=args.image_mib,iterations=args.iterations,workers=args.workers,
        setup_seconds=setup,median_seconds=timings,parallel_seconds=parallel,
        speedup=timings['python']/timings['native'],shared_native_table_bytes=len(rows)*16,
        bitmap_bytes_per_worker=((len(rows)+63)//64)*8,exact_bytes=True,
        transport_median_seconds=transport_times,
        transport_speedup=transport_times['python']/transport_times['native'])
    write_json(args.output/'benchmark.json',report)
    print('native_prepare parity=PASS rows=%d image_mib=%d python_ms=%.2f native_ms=%.2f speedup=%.2fx bitmap_bytes=%d shared_bytes=%d parallel_s=%.3f promotion=0' % (
        len(rows),args.image_mib,timings['python']*1000,timings['native']*1000,
        report['speedup'],report['bitmap_bytes_per_worker'],report['shared_native_table_bytes'],parallel))
    print('transport_prepare parity=PASS python_ms=%.2f native_ms=%.2f speedup=%.2fx promotion=0' % (
        transport_times['python']*1000, transport_times['native']*1000, report['transport_speedup']))
    reporter.report(phase='native preparation benchmark complete', progress=100)


if __name__=='__main__': main()

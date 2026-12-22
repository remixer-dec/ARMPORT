#!/usr/bin/env python3
"""Bounded transport diagnosis: distinguish TCP connection stalls from worker replies.

Uses predeclared return-only synthetic source/target batches, never game-PC
promotion. Large immutable read-only pages exercise copy/upload/retention under
native load; metadata probes measure responsiveness without admitting more jobs.
"""
from __future__ import annotations

import argparse
from collections import Counter
from concurrent.futures import FIRST_COMPLETED, ThreadPoolExecutor, wait
from dataclasses import replace
import http.client
import os
from pathlib import Path
import threading
import time
import urllib.request
from unittest.mock import patch

from armport.io import write_json
from armport.sr_target_fn import NativeFunctionTargetRunner, build_native_function_target
from armport.sr_function_abi import SrFunctionIntercept, SrFunctionPage
from armport.sr_verify_fn import SrFunctionBatch, SrFunctionHttpClient, encode_function_batch
try:
    from .sr_function_worker_canary import FUNCTION_PAGE, STACK, HEAP, SENTINEL, page
    from .sr_function_pilot_run import compare_batches
except ImportError:
    from sr_function_worker_canary import FUNCTION_PAGE, STACK, HEAP, SENTINEL, page
    from sr_function_pilot_run import compare_batches


class WireTrace:
    def __init__(self):
        self.local = threading.local()
        self.lock = threading.Lock()
        self.rows = {}
        trace = self
        class Connection(http.client.HTTPConnection):
            def connect(self):
                trace.local.phase = 'connect'
                began = time.monotonic()
                try:
                    return super().connect()
                finally:
                    trace.local.connect_seconds = time.monotonic()-began
            def send(self,data):
                # send() itself calls connect() on the first header write.
                result = super().send(data)
                trace.local.phase = 'send'
                return result
            def getresponse(self):
                trace.local.phase = 'response_headers'
                response = super().getresponse()
                trace.local.phase = 'response_body'
                return response
        class Handler(urllib.request.HTTPHandler):
            def http_open(self,request):
                return self.do_open(Connection,request)
        self.opener = urllib.request.build_opener(Handler())

    def attach(self,client):
        real = client._request_raw
        def request(method,path,value=None,**kwargs):
            self.local.phase,self.local.connect_seconds = 'opening',0.0
            began,error = time.monotonic(),None
            try:
                return real(method,path,value,**kwargs)
            except Exception as failure:
                error = type(failure.__cause__ or failure).__name__
                raise
            finally:
                with self.lock:
                    transport = getattr(client,'_http_transport',None)
                    metrics = getattr(transport.local,'metrics',{}) if transport is not None else {}
                    phase = metrics.get('phase',self.local.phase)
                    connect = metrics.get('connect_seconds',self.local.connect_seconds)
                    row = self.rows.setdefault(path.rsplit('/',1)[-1],dict(count=0,seconds=0.0,
                        max_seconds=0.0,max_connect_seconds=0.0,error_phases=Counter()))
                    elapsed = time.monotonic()-began
                    row['count'] += 1
                    row['seconds'] += elapsed
                    row['max_seconds'] = max(row['max_seconds'],elapsed)
                    row['max_connect_seconds'] = max(row['max_connect_seconds'],connect)
                    if error:
                        row['error_phases'][phase+':'+error] += 1
        client._request_raw = request


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--endpoint',default=os.environ.get("ARMPORT_ENDPOINT"))
    parser.add_argument('--cache',type=Path,required=True)
    parser.add_argument('--workers',type=int,default=8)
    parser.add_argument('--jobs',type=int,default=96)
    parser.add_argument('--payload-mib',type=int,default=4)
    parser.add_argument('-o','--output-dir',type=Path,required=True)
    args = parser.parse_args()
    if args.output_dir.exists() or not 1 <= args.workers <= 10 or not 1 <= args.jobs <= 128 or not 1 <= args.payload_mib <= 8:
        parser.error('new namespace and bounded diagnostic size required')
    client = SrFunctionHttpClient(args.endpoint,os.environ['ARMPORT_TOKEN'],args.cache,cache_read_policy='fresh')
    if args.workers > client.max_concurrency:
        parser.error('workers exceed installed capacity')
    runner = NativeFunctionTargetRunner(build_native_function_target(args.output_dir/'target-fixture.so',
        extra_sources=(Path('tests/fixtures/sr_function_target_fixture.S'),)))
    code = bytes.fromhex('010080e21eff2fe1')  # ADD r0,r0,#1; BX lr.
    template = SrFunctionBatch(1,FUNCTION_PAGE,FUNCTION_PAGE,FUNCTION_PAGE+8,SENTINEL,
        0xB300000000000001,0,1,tuple(sorted((page(SENTINEL),page(FUNCTION_PAGE,code),
            SrFunctionPage(0x14003000,bytes(args.payload_mib*1024**2),permissions=1),
            SrFunctionPage(STACK,None,size=4096),SrFunctionPage(HEAP,None,size=4096)),key=lambda p:p.guest_address)),
        (SrFunctionIntercept(SENTINEL,1,4,SENTINEL),),(),STACK,STACK+4096,HEAP,HEAP+4096)
    entry = runner.symbol_address('sr_target_fixture_return')
    trace = WireTrace()
    trace.attach(client)
    stopped = threading.Event()
    rows,failure,probe_errors = [],None,Counter()
    def probe():
        while not stopped.is_set():
            try:
                client._request_recoverable('GET','/v1/sr-worker/scheduling')
            except Exception as error:
                probe_errors[type(error).__name__] += 1
            stopped.wait(0.1)
    def execute(index,raw,expected):
        actual,hit,seconds = client.execute(raw,run_label='sr-b3-transport-diagnose-%s'%index)
        differences = compare_batches(expected,actual)
        if actual.status or actual.vector_runs!=1 or hit or differences:
            raise RuntimeError('synthetic source/target comparison failed')
        return dict(index=index,seconds=seconds,vectors=1,differences=differences,cache_hit=hit)
    started = time.monotonic()
    with patch.object(urllib.request,'urlopen',trace.opener.open),ThreadPoolExecutor(max_workers=args.workers) as pool:
        observer = threading.Thread(target=probe)
        observer.start()
        active,next_index = {},0
        try:
            while next_index < args.jobs or active:
                while next_index < args.jobs and len(active)<args.workers:
                    raw = encode_function_batch(replace(template,first_vector_index=next_index))
                    expected = runner.execute(raw,function_entry=entry,intercepts=())
                    if expected.status or expected.vector_runs!=1:
                        raise RuntimeError('synthetic target construction failed')
                    active[pool.submit(execute,next_index,raw,expected)] = next_index
                    next_index += 1
                done,_ = wait(active,return_when=FIRST_COMPLETED)
                for future in done:
                    active.pop(future)
                    rows.append(future.result())
        except Exception as error:
            failure = dict(error_type=type(error).__name__,message=str(error))
            for future in active:
                future.cancel()
        finally:
            stopped.set()
            observer.join()
    summary = dict(decision='FAIL' if failure or probe_errors else 'PASS',scope='diagnostic_transport',
        jobs_planned=args.jobs,jobs_completed=len(rows),rows=sorted(rows,key=lambda r:r['index']),
        failure=failure,probe_errors=dict(probe_errors),wire_operations=trace.rows,
        elapsed_seconds=time.monotonic()-started,exact_pc_promotion=0)
    write_json(args.output_dir/'transport-diagnostic-summary.json',summary)
    print('sr-b3-transport-diagnostic=%s completed=%s/%s seconds=%.3f promotion=0' % (
        summary['decision'],len(rows),args.jobs,summary['elapsed_seconds']))
    for name,row in sorted(trace.rows.items()):
        print('wire %s count=%s max=%.3fs connect_max=%.3fs errors=%s' % (
            name,row['count'],row['max_seconds'],row['max_connect_seconds'],dict(row['error_phases'])))
    return 0 if summary['decision']=='PASS' else 2


if __name__=='__main__':
    raise SystemExit(main())

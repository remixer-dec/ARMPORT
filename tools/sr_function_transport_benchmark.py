#!/usr/bin/env python3
"""Measure Android legacy-vs-optimized uploads of identical real-image shapes.

Transport only: no guest jobs, no result-cache publication, no exact-PC promotion.
Only this script's unused temporary artifacts are explicitly released afterward.
"""
from __future__ import annotations

import argparse
import hashlib
import os
import struct
import time
from pathlib import Path

from armport.errors import InputError
from armport.io import write_json
from armport.sr_function_abi import _INPUT_HEADER
from armport.sr_verify_fn import SrFunctionHttpClient


def benchmark(args):
    raw = args.input.read_bytes()
    header = _INPUT_HEADER.unpack_from(raw)
    if header[3] != len(raw) or not 128 <= header[21] < len(raw):
        raise InputError('invalid retained input framing')
    client = SrFunctionHttpClient(args.endpoint,os.environ['ARMPORT_TOKEN'],args.cache,cache_read_policy='fresh')
    transport = client.capabilities.get('function_transport',{})
    if any(transport.get(k) != 1 for k in ('binary_chunk_version','artifact_copy_version','artifact_release_version')):
        raise InputError('installed worker does not support optimized transport and bounded cleanup')
    identities = []
    timings = {}
    wire = {}
    real_request = client._request
    nonce_seed = int.from_bytes(os.urandom(8),'little')
    current_mode = 'legacy'
    def measured(method,path,value=None,**kwargs):
        import json
        size = len(value) if isinstance(value,bytes) else len(json.dumps(value,
            ensure_ascii=True,sort_keys=True,separators=(',',':')).encode('ascii')) if value is not None else 0
        wire[current_mode] = wire.get(current_mode,0)+size
        return real_request(method,path,value,**kwargs)
    client._request = measured
    try:
        for mode in ('legacy','optimized'):
            current_mode = mode
            client.capabilities['function_transport'] = {} if mode=='legacy' else transport
            client._artifact_base = None
            started = time.monotonic()
            for index in range(args.iterations):
                batch = bytearray(raw)
                # Different immutable headers force actual upload, not retained
                # artifact hits. Guest input content is unchanged; never executed.
                struct.pack_into('<Q',batch,64,(nonce_seed+(0x10000 if mode=='legacy' else 0x20000)+index)&0xffffffffffffffff)
                data = bytes(batch)
                identity = hashlib.sha256(data).hexdigest()
                identities.append(identity)
                client._upload_artifact(data,identity,None)
                committed = client._request('POST','/v1/sr-function/artifacts/begin',
                    dict(identity=identity,size_bytes=len(data)))
                if committed.get('state') != 'complete' or committed.get('next_offset') != len(data):
                    raise InputError('reconstructed artifact is not completely committed')
            timings[mode] = time.monotonic()-started
            # Do not leave tens of MiB of diagnostic artifacts in device retention.
            for identity in identities:
                released = client._request('POST','/v1/sr-function/artifacts/release',dict(identity=identity))
                if released.get('state') not in ('released','absent'):
                    raise InputError('diagnostic artifact release failed')
            identities.clear()
    finally:
        for identity in identities:
            client._request('POST','/v1/sr-function/artifacts/release',dict(identity=identity))
    speedup = timings['legacy']/timings['optimized']
    summary = dict(scope='transport_only',decision='PASS' if speedup >= args.minimum_speedup else 'BELOW_TARGET',
        iterations=args.iterations,batch_bytes=len(raw),seconds=timings,request_bytes=wire,
        speedup=speedup,minimum_speedup=args.minimum_speedup,guest_jobs=0,exact_pcs_promoted=0)
    args.output.mkdir(parents=True)
    write_json(args.output/'transport-benchmark-summary.json',summary)
    print(f'sr-b3-transport={summary["decision"]} legacy_s={timings["legacy"]:.3f} '
          f'optimized_s={timings["optimized"]:.3f} speedup={speedup:.3f}x '
          f'payload_ratio={wire["legacy"]/wire["optimized"]:.3f}x guest_jobs=0 exact_PC_promotion=0')
    return 0 if summary['decision']=='PASS' else 2


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input',type=Path,required=True)
    parser.add_argument('--endpoint',default=os.environ.get("ARMPORT_ENDPOINT"))
    parser.add_argument('--cache',type=Path,default=Path('armport-workspace/cache/sr-function-results'))
    parser.add_argument('--iterations',type=int,default=6)
    parser.add_argument('--minimum-speedup',type=float,default=5.0)
    parser.add_argument('-o','--output',type=Path,required=True)
    args = parser.parse_args()
    if args.output.exists() or not 2 <= args.iterations <= 12 or args.minimum_speedup <= 0:
        parser.error('new namespace, 2..12 iterations and positive speedup target required')
    return benchmark(args)


if __name__ == '__main__':
    raise SystemExit(main())

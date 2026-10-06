#!/usr/bin/env python3
"""Replay a frozen source-oracle input or interval, without reusable evidence."""
import argparse
import os
import struct
import time
from pathlib import Path

from armport.errors import InputError
from armport.io import write_json
from armport.sr_device_oracle import parse_oracle_output
from armport.sr_oracle_reduction import subset_oracle_batch
from armport.sr_qualify import SrOracleHttpClient
from armport.sr_qualify_int import INTEGER_BINDINGS


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--input', type=Path, required=True)
    p.add_argument('--endpoint', required=True)
    p.add_argument('--library', choices=tuple(INTEGER_BINDINGS), required=True)
    p.add_argument('--start', type=int, default=0)
    p.add_argument('--stop', type=int)
    p.add_argument('-o', '--output', type=Path, required=True)
    args = p.parse_args()
    if args.output.exists():
        raise InputError('SR_ORACLE_REPLAY: namespace exists')
    raw = args.input.read_bytes()
    count = struct.unpack_from('<I', raw, 20)[0]
    stop = count if args.stop is None else args.stop
    batch = subset_oracle_batch(raw, args.start, stop)
    client = SrOracleHttpClient(args.endpoint, os.environ['ARMPORT_TOKEN'],
        Path('armport-workspace/cache/sr-oracle-v2'),
        census_binding=INTEGER_BINDINGS[args.library], cache_read_policy='fresh')
    limit = struct.unpack_from('<I', batch, 48)[0]
    advertised = client.capabilities['limits']['max_output_bytes']
    if limit > advertised:
        raise InputError('SR_ORACLE_REPLAY: retained output bound exceeds live limit')
    args.output.mkdir(parents=True)
    (args.output/'source-input.bin').write_bytes(batch)
    started = time.monotonic()
    summary = dict(diagnostic_only=True, cache_written=False,
        start=args.start, stop=stop, instances=stop-args.start,
        original_vector_records_preserved=True)
    try:
        output = client._submit(batch, args.output.name, 'diagnostic-unused',
                                max_output_bytes=limit)
        (args.output/'source-output.bin').write_bytes(output)
        result = parse_oracle_output(output)
        summary.update(status=result.status, failure_instance_id=result.failure_instance_id,
                       completed_instances=len(result.instances))
    except InputError as failure:
        summary['reason'] = str(failure)
    summary['elapsed_seconds'] = round(time.monotonic()-started, 3)
    write_json(args.output/'summary.json', summary)
    print('source-replay', ' '.join(f'{key}={value}' for key, value in summary.items()))


if __name__ == '__main__':
    main()

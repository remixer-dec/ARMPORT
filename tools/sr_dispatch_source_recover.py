#!/usr/bin/env python3
"""Recover source-proved dispatch instructions without rewriting frozen evidence."""
import argparse
import itertools
import os
from pathlib import Path

from elftools.elf.elffile import ELFFile

from armport.errors import InputError
from armport.io import read_json, read_jsonl, sha256_file, write_json, write_jsonl
from armport.progress_reporting import ProgressReporter
from armport.sr_dispatch_recovery import DispatchRecoveryIndex


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--scan', type=Path, required=True)
    parser.add_argument('--publish-scan', action='store_true',
                        help='append recovered packets and rebuild exact ownership in the new namespace')
    parser.add_argument('-o', '--output', type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists():
        raise InputError('SR_DISPATCH_RECOVERY: new output namespace required')
    reporter = ProgressReporter(script_name='sr-dispatch-source-recover')
    reporter.report(stage='dispatch source recovery', phase='validate original source', progress=0)
    inventory = read_json(args.scan/'module_inventory.json')
    source = Path(inventory['input'])
    if sha256_file(source) != inventory['input_sha256']:
        raise InputError('SR_DISPATCH_RECOVERY: original source identity differs')
    count = 0
    with source.open('rb') as handle:
        index = DispatchRecoveryIndex(ELFFile(handle), inventory['module_id'])
        for packet in read_jsonl(args.scan/'functions.jsonl.gz'):
            index.add_packet(packet)
            count += 1
            if count % 1000 == 0:
                reporter.report(stage='dispatch source recovery', phase='index owned source calls',
                    progress=25, items_completed=count)
        reporter.report(stage='dispatch source recovery', phase='decode exact missing dispatches', progress=75)
        recovered = index.recover(read_jsonl(args.scan/'rejected_decode.jsonl.gz'))
    args.output.mkdir(parents=True)
    write_jsonl(args.output/'recovered-functions.jsonl', recovered)
    if args.publish_scan:
        from armport.ownership import build_executable_ownership
        from armport.io import write_gzip_jsonl
        reporter.report(stage='dispatch source recovery', phase='publish source supplement', progress=80)
        write_gzip_jsonl(args.output/'functions.jsonl.gz', itertools.chain(
            read_jsonl(args.scan/'functions.jsonl.gz'), recovered))
        os.link(args.scan/'rejected_decode.jsonl.gz', args.output/'rejected_decode.jsonl.gz')
        write_json(args.output/'module_inventory.json', inventory)
        reporter.report(stage='dispatch source recovery', phase='validate complete ownership', progress=85)
        ownership = build_executable_ownership(inventory,
            read_jsonl(args.output/'functions.jsonl.gz'),
            read_jsonl(args.output/'rejected_decode.jsonl.gz'), image=source.read_bytes())
        if ownership['denominator']['byte_counts'].get('ambiguous_bytes', 0):
            raise InputError('SR_DISPATCH_RECOVERY: ambiguous accepted ownership')
        write_json(args.output/'executable-ownership.json', ownership)
    write_json(args.output/'recovery-summary.json', dict(decision='PASS',
        scope='source_construction_only', original_scan=str(args.scan.resolve()),
        old_packets_unchanged=count, recovered_functions=len(recovered),
        recovered_source_pcs=sum(len(p['instructions']) for p in recovered),
        exact_pcs_promoted=0, enclosing_rejections_preserved=True))
    reporter.report(stage='dispatch source recovery', phase='complete', progress=100)
    print('dispatch_source=PASS recovered=%d old_packets_unchanged=%d promoted=0' % (len(recovered), count))


if __name__ == '__main__':
    main()

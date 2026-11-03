#!/usr/bin/env python3
"""Compare complete canonical source documents without generating new identities."""
import argparse
import gzip
from pathlib import Path
import time

from armport.io import read_json, write_json
from armport.progress_reporting import ProgressReporter


def compare(baseline, candidate, output):
    reporter = ProgressReporter(script_name='sr-survey-equivalence')
    old = read_json(baseline/'funnel-report.json')
    new = read_json(candidate/'funnel-report.json')
    report = dict(decision='STOP', source_identity='UNCHANGED',
                  result_cache_reads=0, result_cache_hits=0,
                  exact_pc_execution_promotion='UNMEASURED', documents={})
    reason = None
    if old['decision'] != 'SURVEY_COMPLETE' or new['decision'] != 'SURVEY_COMPLETE':
        reason = 'incomplete_source_survey'
    elif read_json(baseline/'module_inventory.json')['input_sha256'] != read_json(candidate/'module_inventory.json')['input_sha256']:
        reason = 'source_identity_differs'
        report['source_identity'] = 'DIFFERS'
    elif old['extraction'] != new['extraction']:
        reason = 'extraction_counts_or_reasons_differ'
    elif old['census'] != new['census'] or old['executable_bytes'] != new['executable_bytes']:
        reason = 'canonical_census_or_byte_partition_differs'
    else:
        for name, count in (('functions.jsonl.gz', new['extraction']['function_packets']),
                            ('rejected_decode.jsonl.gz', new['extraction']['rejected_candidates'])):
            started = time.monotonic()
            compared = 0
            reporter.report(phase='compare complete '+name.split('.')[0]+' documents',
                            progress=0, eta_scope='phase')
            with gzip.open(baseline/name,'rb') as left, gzip.open(candidate/name,'rb') as right:
                while True:
                    a, b = left.read(4*1024*1024), right.read(4*1024*1024)
                    if a != b:
                        reason = 'canonical_document_bytes_differ'
                        break
                    if not a:
                        break
                    compared += len(a)
            report['documents'][name] = dict(records=count, equal=reason is None,
                compared_bytes=compared, seconds=round(time.monotonic()-started,3))
            if reason:
                report['failed_artifact'] = name
                break
    report.update(decision='STOP' if reason else 'PASS', reason=reason,
                  distinct_source_pcs=new['census']['counts']['unique_packet_pcs'])
    write_json(output, report)
    reporter.report(phase='STOP: source documents differ' if reason else 'source documents identical',
                    progress=100 if not reason else 0, eta_scope='phase', eta=0)
    print(f"source_equivalence={report['decision']} functions={new['extraction']['function_packets']} "
          f"rejections={new['extraction']['rejected_candidates']} reason={reason or 'none'} "
          'exact_pc_execution_promotion=UNMEASURED', flush=True)
    return 2 if reason else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('baseline', type=Path)
    parser.add_argument('candidate', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists():
        parser.error('fresh comparison output required')
    return compare(args.baseline, args.candidate, args.output)


if __name__ == '__main__':
    raise SystemExit(main())

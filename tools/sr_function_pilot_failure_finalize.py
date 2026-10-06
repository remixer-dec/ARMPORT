#!/usr/bin/env python3
"""Finalize diagnostic FAIL after a stopped B3 pipeline's shutdown deadlock.

Never accepts/promotes shards. Originals remain untouched; only the contiguous
frozen prefix is retained in the failed driver's aggregate evidence.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

from armport.errors import InputError
from armport.io import read_jsonl, stable_digest, write_json, write_jsonl


def finalize_failure(run: Path, plan: Path, guard: Path):
    if (run/'pilot-summary.json').exists():
        raise InputError('terminal pilot summary already exists')
    storage = json.loads((guard/'storage-summary.json').read_text())
    if storage['reason'] != 'INTERRUPTED' or storage['exit_code'] != 130:
        raise InputError('completed interrupted guard is required; never finalize a live driver')
    records = list(read_jsonl(plan/'pilot-functions.jsonl'))
    plan_summary = json.loads((plan/'pilot-summary.json').read_text())
    contract = json.loads((run/'input-contract.json').read_text())
    shards = {}
    failed = []
    incomplete = 0
    for directory in sorted((run/'shards').glob('f[0-9]*')):
        ordinal = int(directory.name[1:])-1
        if not 0 <= ordinal < len(records):
            raise InputError('shard ordinal outside frozen cohort')
        summary_path = directory/'pilot-summary.json'
        if not summary_path.exists():
            # A native hang can be killed before its child emits a summary.
            # Preserve it as incomplete, never infer a successful shard.
            incomplete += 1
            continue
        summary = json.loads(summary_path.read_text())
        if summary['decision'] != 'PASS':
            failure = summary.get('failure') or {}
            if 'stopped during remote recovery' not in str(failure.get('message','')):
                failed.append((ordinal,failure))
            continue
        evidence = list(read_jsonl(directory/'pilot-evidence.jsonl'))
        if (len(evidence) != 1 or evidence[0]['function_id'] != records[ordinal]['function_id']
            or evidence[0]['library'] != records[ordinal]['library']
            or evidence[0].get('input_contract') != contract):
            raise InputError('diagnostic shard binding differs')
        shards[ordinal] = evidence[0]
    if not failed:
        raise InputError('specific failed shard required; cancellations are not the root cause')
    ordinal,failure = sorted(failed)[0]
    prefix = []
    while len(prefix) in shards:
        prefix.append(shards[len(prefix)])
    summary = dict(schema_version=1,decision='FAIL',scope=plan_summary['scope'],
        predeclared_pilot_completed=False,predeclared_cohort_completed=False,
        plan_identity=plan_summary['artifact_identity'],input_contract=contract,
        functions_completed=len(prefix),functions_planned=len(records),successful_shards=len(shards),
        incomplete_shards=incomplete,
        exact_pcs=sum(r['exact_pcs'] for r in prefix),vectors=sum(r['vectors'] for r in prefix),
        differential_differences=sum(r['event_differences'] for r in prefix),
        cache_hits=0,stop_reason='failed_gate_shutdown_recovered',
        stopped_at=records[ordinal]['function_id'],failure=failure,
        shutdown_recovered=True,elapsed_seconds=storage['elapsed_seconds'],
        artifact_identity=stable_digest({'evidence':prefix}))
    write_jsonl(run/'pilot-evidence.jsonl',prefix)
    write_json(run/'pilot-summary.json',summary)
    print(f'sr-b3-finalized=FAIL root_function={ordinal+1} prefix={len(prefix)}/{len(records)} '
          f'passing_shards={len(shards)} exact_PC_promotion=0')
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('run','plan','guard'):
        parser.add_argument('--'+name,type=Path,required=True)
    args = parser.parse_args()
    finalize_failure(args.run,args.plan,args.guard)


if __name__ == '__main__':
    main()

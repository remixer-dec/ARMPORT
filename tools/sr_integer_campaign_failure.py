#!/usr/bin/env python3
"""Retain the first uncompleted frozen integer shard without executing it.

An exception can stop A5 before its final ledger is published. Reconstruct the
exact next shard from the frozen input/plan and completed-instance counter; do
not infer a narrower accepted cohort or turn a processed prefix into evidence.
"""
import argparse
from collections import Counter
from pathlib import Path

from armport.errors import InputError
from armport.io import read_json, write_json
from armport.sr_device_oracle import encode_oracle_batch
from armport.sr_qualify_int import (
    build_integer_qualification_plan, shard_integer_cases, _integer_pages,
)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--run', type=Path, required=True)
    p.add_argument('--census', type=Path, action='append', required=True)
    p.add_argument('--completed-instances', type=int, required=True)
    p.add_argument('--max-output-bytes', type=int, default=64*1024*1024)
    p.add_argument('--reason', required=True)
    p.add_argument('-o', '--output', type=Path, required=True)
    args = p.parse_args()
    if args.output.exists():
        raise InputError('A5_FAILURE_RETAIN: output namespace exists')
    frozen = read_json(args.run/'qualification-plan.json')
    if frozen.get('phase') != 'campaign' or frozen.get('range_optimizer', frozen.get('peephole')) is not None:
        raise InputError('A5_FAILURE_RETAIN: expected a base campaign plan')
    plan = build_integer_qualification_plan(args.census)
    shards = shard_integer_cases(plan.cases)
    denominator = sum(case.accepted_pc_count for case in plan.cases)
    vectors = sum(case.vector_count for case in plan.cases)
    if (frozen['instances'] != len(plan.cases) or frozen['shards'] != len(shards)
        or frozen['vectors'] != vectors or frozen['exact_pc_denominator'] != denominator):
        raise InputError('A5_FAILURE_RETAIN: rebuilt plan differs from frozen run')
    prefix = 0
    selected = None
    for ordinal, shard in enumerate(shards, 1):
        if prefix == args.completed_instances:
            selected = ordinal, shard
            break
        prefix += len(shard)
    if selected is None:
        raise InputError('A5_FAILURE_RETAIN: counter does not identify a shard boundary')
    ordinal, shard = selected
    raw = encode_oracle_batch(
        tuple(case.oracle_instance() for case in shard), tuple(_integer_pages(shard)),
        full_observations=False, max_output_bytes=args.max_output_bytes,
    )
    args.output.mkdir(parents=True)
    (args.output/'failure-input.bin').write_bytes(raw)
    summary = dict(
        decision='FAIL', gate='sr-a5-integer-campaign', scope='diagnostic_only',
        reason_code=args.reason, failed_shard=ordinal, planned_shards=len(shards),
        completed_instances_unaccepted=args.completed_instances,
        failed_shard_library=shard[0].template_instance.library,
        failed_shard_instances=len(shard), failed_shard_vectors=sum(c.vector_count for c in shard),
        form_counts=dict(sorted(Counter(c.form_key['base_mnemonic'] for c in shard).items())),
        exact_pc=dict(numerator=0, denominator=denominator),
        input_bytes=len(raw), reconstructed_from_frozen_plan=True,
        native_replay_performed=False, later_families_not_run=True,
    )
    write_json(args.output/'failure-summary.json', summary)
    print(f'a5=FAIL gate=worker-execution shard={ordinal}/{len(shards)} '
          f'library={summary["failed_shard_library"]} '
          f'instances={len(shard)} vectors={summary["failed_shard_vectors"]} '
          f'exact_pc=0/{denominator} reason={args.reason} decision=STOP')
    print('failed-shard forms', ' '.join(f'{k}:{v}' for k,v in summary['form_counts'].items()))


if __name__ == '__main__':
    main()

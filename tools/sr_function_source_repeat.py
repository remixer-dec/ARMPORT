#!/usr/bin/env python3
"""Repeat one immutable ARM32 input, stopping at the first source difference.

Independent reference diagnosis only. No target verdict, promotion or cache
invalidation is performed. Every execution bypasses cache reads and retains
the source bytes/output; existing immutable cache rejection rules remain on.
"""
import argparse
from dataclasses import replace
import os
from pathlib import Path

from armport.errors import InputError
from armport.io import write_json
from armport.progress_reporting import ProgressReporter
from armport.sr_verify_fn import SrFunctionHttpClient, parse_function_output, compare_function_results


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--input',type=Path,required=True)
    parser.add_argument('--endpoint',required=True)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--repeats',type=int,default=8)
    parser.add_argument('--cache',type=Path,default=Path('armport-workspace/cache/sr-function-results'))
    args=parser.parse_args()
    if args.repeats<2:parser.error('at least two executions required')
    args.output.mkdir(parents=True,exist_ok=False)
    raw=args.input.read_bytes()
    (args.output/'input.bin').write_bytes(raw)
    reporter=ProgressReporter(script_name='SR source determinism diagnosis')
    client=SrFunctionHttpClient(args.endpoint,os.environ['ARMPORT_TOKEN'],args.cache,cache_read_policy='fresh')
    baseline=None
    try:
        for index in range(args.repeats):
            reporter.report_work(phase='identical ARM32 input',completed=index,total=args.repeats)
            try:
                output,hit,_=client.execute(raw,raw_result=True,force_fresh=True,run_label='source-repeat-diagnostic')
            except InputError as error:
                write_json(args.output/'summary.json',dict(decision='STOP',scope='diagnostic_only',
                    executions_completed=index,reason=str(error),exact_pcs_promoted=0))
                print(f'source-repeat=STOP executions={index} reason="{error}" promotion=0',flush=True)
                return 1
            (args.output/f'source-{index:02d}.bin').write_bytes(output)
            result=parse_function_output(output)
            if hit or result.status or not result.results:
                raise InputError('source repeat did not return complete fresh observations')
            if baseline is not None and replace(baseline,elapsed_nanoseconds=0)!=replace(result,elapsed_nanoseconds=0):
                fields=[d.field for a,b in zip(baseline.results,result.results) for d in compare_function_results(a,b)]
                write_json(args.output/'summary.json',dict(decision='STOP',scope='diagnostic_only',
                    executions_completed=index+1,reason='SOURCE_NONDETERMINISTIC',fields=fields,
                    memory_changes_before=[len(r.final.memory_delta) for r in baseline.results],
                    memory_changes_after=[len(r.final.memory_delta) for r in result.results],exact_pcs_promoted=0))
                print(f'source-repeat=STOP executions={index+1} reason=SOURCE_NONDETERMINISTIC '
                      f'fields={",".join(fields)} promotion=0',flush=True)
                return 1
            baseline=result
        reporter.report_work(phase='identical ARM32 input',completed=args.repeats,total=args.repeats)
        write_json(args.output/'summary.json',dict(decision='STABLE_DIAGNOSTIC_ONLY',scope='diagnostic_only',
            executions_completed=args.repeats,exact_pcs_promoted=0))
        print(f'source-repeat=STABLE executions={args.repeats} promotion=0',flush=True)
        return 0
    finally:
        client.close_idle_connections()


if __name__=='__main__':
    raise SystemExit(main())

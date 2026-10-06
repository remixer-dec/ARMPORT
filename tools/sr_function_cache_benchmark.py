#!/usr/bin/env python3
"""Measure fresh-vs-reused complete B3 work and storage on a frozen small sample."""
from __future__ import annotations

import copy
import json
import os
from pathlib import Path
import time

from armport.errors import InputError
from armport.io import read_jsonl, write_json
try:
    from . import sr_function_pilot_run as pilot
    from .sr_function_worker_benchmark import diagnostic_pc_mass, startup_failure
except ImportError:
    import sr_function_pilot_run as pilot
    from sr_function_worker_benchmark import diagnostic_pc_mass, startup_failure


def sample_ordinals(raw):
    try:
        values = tuple(int(value)-1 for value in raw.split(','))
    except ValueError as error:
        raise InputError('sample ordinals must be comma-separated positive integers') from error
    if not values or len(values)>16 or len(values)!=len(set(values)) or any(value<0 for value in values):
        raise InputError('sample must contain 1..16 distinct positive frozen ordinals')
    return values


def benchmark(args):
    ordinals = sample_ordinals(args.sample_ordinals)
    if args.output_dir.exists():
        raise InputError('new output namespace required')
    args.preparation_workers,args.function_workers = 1,1
    args.cache_read_policy = 'fresh'
    cold_started = time.monotonic()
    context = pilot.load_pilot_context(args,os.environ[args.auth_token_env])
    cold_setup_seconds = time.monotonic()-cold_started
    if max(ordinals)>=len(context['pilot_records']):
        raise InputError('sample exceeds frozen cohort')
    client = context['client']
    client.cache_size_samples = {}
    base = args.output_dir
    previous = pilot._inherited_pilot_context
    runs,evidence_sizes,timings = [],[],{}
    decision,error = 'PASS',None
    try:
        pilot._inherited_pilot_context = context
        for mode in ('fresh','reuse'):
            started = time.monotonic()
            client.cache_read_policy = mode
            for ordinal in ordinals:
                run_args = copy.copy(args)
                run_args.start,run_args.limit,run_args.cache_read_policy = ordinal,1,mode
                run_args.output_dir = base/f'{mode}-f{ordinal+1:05d}'
                state = dict(evidence=[],phase='setup')
                code = pilot.run_pilot(run_args,state)
                summary = json.loads((run_args.output_dir/'pilot-summary.json').read_text())
                item = dict(mode=mode,ordinal=ordinal+1,decision=summary['decision'],
                            elapsed_seconds=summary['elapsed_seconds'],cache_hits=summary['cache_hits'],
                            work_hits=summary['validated_work_hits'])
                runs.append(item)
                if code or (mode=='fresh' and summary['cache_hits']) or (mode=='reuse' and summary['validated_work_hits']!=1):
                    raise InputError('small-run comparison/coverage or complete-work reuse gate failed')
                fresh_evidence = list(read_jsonl(base/f'fresh-f{ordinal+1:05d}'/'pilot-evidence.jsonl'))
                if list(read_jsonl(run_args.output_dir/'pilot-evidence.jsonl')) != fresh_evidence:
                    raise InputError('reused canonical evidence differs from fresh sample')
                if mode=='fresh':
                    # Account actual compressed work artifacts, not encoded input images.
                    candidate = context['candidates'][(fresh_evidence[0]['library'],fresh_evidence[0]['function_id'])]
                    symbol = context['product_images'][candidate.library].primary_by_function[candidate.function_id].symbol
                    references = pilot.load_target_references(context['spec_by_library'][candidate.library][2],symbol)
                    binding = dict(environment=context['work_environment'],capability=context['capability_identity'],
                        plan=context['plan_summary']['artifact_identity'],input_contract=context['input_contract'],
                        ordinal=ordinal,library=candidate.library,function_id=candidate.function_id,references=sorted(references))
                    path = context['work_cache'].path(binding)
                    evidence_sizes.append((path.stat().st_size,path.stat().st_blocks*512))
            timings[mode] = time.monotonic()-started
    except (Exception,SystemExit) as failure:
        decision,error = 'FAIL',f'{type(failure).__name__}: {failure}'
    finally:
        pilot._inherited_pilot_context = previous
        client.cache_size_samples,source_sizes = None,tuple(client.cache_size_samples.values())
    work_bytes = sum(size for size,_ in evidence_sizes)
    work_allocated = sum(size for _,size in evidence_sizes)
    result_bytes = sum(source_sizes)
    result_allocated = sum(((size+4095)//4096)*4096 for size in source_sizes)
    per_function = (work_allocated+result_allocated)/len(ordinals)
    summary = dict(decision=decision,scope='diagnostic_cache_size_and_reuse',error=error,
        sample_functions=len(ordinals),completed_fresh_functions=len(evidence_sizes),runs=runs,seconds=timings,
        reuse_speedup=timings.get('fresh',0)/timings['reuse'] if timings.get('reuse') else None,
        sample_storage=dict(work_bytes=work_bytes,work_allocated_bytes=work_allocated,
                            distinct_source_results=len(source_sizes),source_result_bytes=result_bytes,
                            source_allocated_bytes=result_allocated),
        estimate_allocated_mib={str(count):round(per_function*count/1024**2,2) for count in (300,7509,7639)},
        estimate_caveat='Shape-dependent sample, not an upper bound; quota stops optional writes.',
        cache_storage=context['work_cache'].snapshot(),exact_pc_promotion=dict(numerator=0,
            denominator=diagnostic_pc_mass(context,ordinals)))
    summary['cold_setup_seconds'] = cold_setup_seconds
    summary['setup_timings'] = context.get('setup_timings',{})
    write_json(base/'cache-benchmark-summary.json',summary)
    print(f'sr-b3-cache={decision} sample={len(evidence_sizes)}/{len(ordinals)} '
          f'estimated_7509_mib={summary["estimate_allocated_mib"]["7509"]:.2f} '
          f'reuse_speedup={summary["reuse_speedup"] or 0:.3f}x exact_PC_promotion=0')
    return 0 if decision=='PASS' else 2


def main():
    parser = pilot.parser()
    parser.description = __doc__
    parser.add_argument('--sample-ordinals',default='82,83,113,130,274')
    args = parser.parse_args()
    if args.output_dir.exists():
        raise InputError('new benchmark output namespace required; existing bytes preserved')
    try:
        return benchmark(args)
    except (Exception,SystemExit) as failure:
        if any(args.output_dir.glob('fresh-*/pilot-summary.json')):
            raise
        return startup_failure(args.output_dir,'cache-benchmark-summary.json',failure)


if __name__=='__main__':
    raise SystemExit(main())

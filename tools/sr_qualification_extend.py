#!/usr/bin/env python3
"""Predeclare and qualify a census extension without rotating native caches."""
from __future__ import annotations

import argparse
from collections import Counter
from pathlib import Path
import tempfile

from armport.errors import InputError
from armport.io import read_json, write_json
from armport.progress_reporting import ProgressReporter
from armport.sr_device_oracle import SR_ORACLE_PAGE_READ, SR_ORACLE_PAGE_WRITE
from armport.sr_f_tier import _flatten_records, _validate_campaign
from armport.sr_range_optimizer import RangeOptimizerTemplateRegistry
from armport.sr_qualification_rebase import extend_qualified_records
from armport.sr_qualify import (SrOracleHttpClient, SrQualificationRun, build_form_ledger,
                              census_bindings_for, publish_qualification_run,
                              qualify_with_oracle_client)
from armport.sr_qualify_int import (INTEGER_BINDINGS, _assemble_cases, _integer_pages,
                                  build_integer_qualification_plan, shard_integer_cases)
from armport.sr_qualify_mem import (MEMORY_BINDINGS, _GuestImage, _memory_pages, _patched_host_pages,
                                  build_memory_qualification_plan, shard_memory_cases)
from armport.sr_qualify_fp import (FP_BINDINGS, _fp_pages, build_fp_qualification_plan, shard_fp_cases)
from armport.sr_qualify_ctl import (CONTROL_BINDINGS, assemble_control_cases,
                                  build_control_qualification_plan, control_host_pages,
                                  control_pages, shard_control_cases)
from armport.sr_templates_int import integer_template_registry
from armport.sr_templates_mem import memory_template_registry
from armport.sr_templates_fp import fp_template_registry
from armport.sr_templates_ctl import control_harness_registry
from armport.sr_target_exec import NativeTargetExecutor, SrMappedPage, build_native_executor
from armport.sr_vectors import NativeVectorGenerator, build_native_vector_generator


FAMILIES = {
    'a5': (build_integer_qualification_plan, integer_template_registry, INTEGER_BINDINGS, 'integer'),
    'a6': (build_memory_qualification_plan, memory_template_registry, MEMORY_BINDINGS, 'memory'),
    'a7': (build_fp_qualification_plan, fp_template_registry, FP_BINDINGS, 'fp'),
    'a8': (build_control_qualification_plan, control_harness_registry, CONTROL_BINDINGS, 'control'),
}


def retained_cases(before, current):
    """Keep a source case only when its assigned replay contract is unchanged."""
    def key(case):
        instance = case.template_instance
        return instance.library, instance.isa, instance.encoding, instance.it_cond

    by_id = {case.instance_id: case for case in current}
    if not {key(case) for case in before} <= {key(case) for case in current}:
        raise InputError('SR_QUALIFICATION_EXTENSION: baseline source cases were removed')
    return tuple(case for case in before if (after := by_id.get(case.instance_id)) is not None
                 and case.oracle_instance() == after.oracle_instance()
                 and case.host_landings == after.host_landings
                 and dict(case.form_key) == dict(after.form_key)
                 and key(case) == key(after))


def prepare(config, family):
    builder, registry_builder, bindings, label = FAMILIES[family]
    baseline = [Path(p) for p in config['baseline_censuses']]
    current = [Path(p) for p in config['censuses']]
    prior = config.get('previous_baseline_censuses', {}).get(family)
    prior = [Path(p) for p in prior] if prior is not None else None
    before = builder(baseline, baseline_censuses=prior)
    plan = builder(current, baseline_censuses=prior if prior is not None else baseline)
    base = registry_builder()
    version = None if family == 'a8' else config.get('range_optimizer_version', 'v1')
    registry = base if version is None else RangeOptimizerTemplateRegistry(base, version)
    campaign = _validate_campaign(family, Path(config['campaigns'][family]), before.cases,
                                  registry, range_optimizer_version=version)
    records = {key: record for key, (_, record) in _flatten_records(campaign.ledger).items()}
    retained = retained_cases(before.cases, plan.cases) if prior is not None else before.cases
    extension = extend_qualified_records(retained, plan.cases,
        {case.instance_id: records[case.instance_id] for case in retained})
    summary = {
        'schema': 'sr_qualification_extension_plan_v1', 'family': family,
        'phase': 'campaign', 'instances': len(plan.cases),
        'exact_pc_denominator': sum(case.accepted_pc_count for case in plan.cases),
        'carried_instances': len(extension.carried_records),
        'changed_weight_instances': extension.changed_weight_instances,
        'changed_replay_instances': len(before.cases) - len(retained),
        'fresh_instances': len(extension.fresh_cases),
        'fresh_instance_ids': [case.instance_id for case in extension.fresh_cases],
        'fresh_exact_pcs': sum(case.accepted_pc_count for case in extension.fresh_cases),
        'fresh_vectors': sum(case.vector_count for case in extension.fresh_cases),
        'fresh_shapes': dict(Counter(str(case.form_key.get('base_mnemonic', 'unknown'))
                                     for case in extension.fresh_cases)),
        'baseline_form_ledger_id': campaign.ledger['form_ledger_id'],
        'cache': str(Path(config['cache']).resolve()),
        'decision': 'READY',
    }
    if version:
        summary['range_optimizer'] = {'version': version, 'evidence_policy': 'cache-only'}
    return plan, base, registry, census_bindings_for(current, bindings), extension, summary


def execute_delta(config, family, plan, base, registry, bindings, extension, output, reporter):
    gate = read_json(Path(config['construction_gate']))
    if (gate.get('decision') != 'PASS' or gate.get('gate') != 'sr-b4-emission-determinism-size'
            or set(gate.get('declared_libraries', [])) != set(config['sources'])):
        raise InputError('SR_QUALIFICATION_EXTENSION: construction has not passed')
    if family == 'a5':
        shards = shard_integer_cases(extension.fresh_cases)
    elif family == 'a6':
        shards = shard_memory_cases(extension.fresh_cases)
    elif family == 'a7':
        shards = shard_fp_cases(extension.fresh_cases)
    else:
        shards = shard_control_cases(extension.fresh_cases, plan)
    fresh_records = []
    hits = misses = 0
    oracle_seconds = host_seconds = 0.0
    images = {}
    with tempfile.TemporaryDirectory(prefix='qualification-extension-', dir=output) as temporary:
        root = Path(temporary)
        vectors = NativeVectorGenerator(build_native_vector_generator(root/'vectors.so'))
        executor = NativeTargetExecutor(build_native_executor(root/'executor.so'))
        try:
            for ordinal, shard in enumerate(shards, 1):
                library = shard[0].template_instance.library
                reporter.report(stage=f'{family.upper()} qualification extension',
                                phase=f'Execute fresh {library} cases',
                                items_completed=ordinal-1, items_total=len(shards),
                                progress=10+80*(ordinal-1)/len(shards))
                if family != 'a5' and library not in images:
                    images[library] = _GuestImage(Path(config['sources'][library]),
                                                  link_address_bias=bindings[library].link_address_bias)
                if family == 'a5':
                    pages = _integer_pages(shard)
                elif family == 'a6':
                    pages = _memory_pages(shard, images[library])
                elif family == 'a7':
                    pages = _fp_pages(shard, images[library])
                else:
                    pages = control_pages(shard, plan, images[library])
                mapped = tuple(SrMappedPage(page.guest_address, page.contents,
                                           readable=bool(page.permissions & SR_ORACLE_PAGE_READ),
                                           writable=bool(page.permissions & SR_ORACLE_PAGE_WRITE))
                               for page in pages)
                page_index = {page.guest_address: page for page in pages}
                mapped_index = {page.guest_address: page for page in mapped}
                for phase, selected_registry, policy in (
                        ('source', base, 'fresh'), ('host', registry, 'cache-only')):
                    # A8 has one current harness; its fresh source/host run suffices.
                    if family == 'a8' and phase == 'host':
                        continue
                    client = SrOracleHttpClient(config['endpoint'], config['token'], Path(config['cache']),
                                                census_binding=bindings[library], cache_read_policy=policy)
                    kwargs = {}
                    if family in ('a6', 'a7'):
                        kwargs['host_pages_for_case'] = lambda case: _patched_host_pages(case, mapped, mapped_index)
                    elif family == 'a8':
                        kwargs['host_pages_for_case'] = lambda case: control_host_pages(case, pages, page_index, mapped)
                    assembled = (assemble_control_cases(shard) if family == 'a8'
                                 else _assemble_cases(shard, selected_registry))
                    execution = qualify_with_oracle_client(
                        client, shard, registry=selected_registry, vector_generator=vectors,
                        target_executor=executor, pages=pages,
                        run_label=f'{output.name}-{family}-{ordinal:04d}-{phase}',
                        assembled_templates=assembled, **kwargs)
                    evidence_dir = output/f'delta-{ordinal:04d}-{phase}'
                    report = publish_qualification_run(evidence_dir, execution.run,
                        cache_hits=execution.cache_hits, cache_misses=execution.cache_misses,
                        oracle_seconds=execution.oracle_seconds,
                        gate_name=f'sr-{family}-{phase}-extension')
                    hits += execution.cache_hits; misses += execution.cache_misses
                    oracle_seconds += execution.oracle_seconds; host_seconds += execution.run.host_seconds
                    if (report['decision'] != 'PASS' or set(execution.run.status_counts) != {'qualified'}):
                        raise InputError(f'SR_QUALIFICATION_EXTENSION: {family} {phase} gate failed; stopped')
                    if phase == 'host' or family == 'a8':
                        for form in execution.run.ledger['forms']:
                            fresh_records.extend(form['instances'])
        finally:
            for image in images.values():
                image.close()
    records = [*extension.carried_records, *fresh_records]
    if {record['instance_id'] for record in records} != {case.instance_id for case in plan.cases}:
        raise InputError('SR_QUALIFICATION_EXTENSION: canonical merge is incomplete')
    ledger = build_form_ledger(plan.cases, records)
    run = SrQualificationRun(ledger, (), Counter(record['status'] for record in records), host_seconds)
    label = FAMILIES[family][3]
    report = publish_qualification_run(output, run, cache_hits=hits, cache_misses=misses,
                                     oracle_seconds=oracle_seconds,
                                     gate_name=f'sr-{family}-{label}-campaign', precreated_output=True)
    report.update(planned_instances=len(plan.cases),
                  planned_exact_pc=sum(case.accepted_pc_count for case in plan.cases),
                  carried_instances=len(extension.carried_records),
                  fresh_instances=len(extension.fresh_cases),
                  carried_native_facts_are_cache_hits=False)
    version = None if family == 'a8' else config.get('range_optimizer_version', 'v1')
    if version is not None:
        report['range_optimizer'] = {'version': version, 'evidence_policy': 'cache-only'}
    write_json(output/'qualification-summary.json', report)
    _validate_campaign(family, output, plan.cases, registry, range_optimizer_version=version)
    return report


def main():
    import os
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('config', type=Path)
    parser.add_argument('--family', choices=FAMILIES, required=True)
    parser.add_argument('--plan', type=Path, required=True)
    parser.add_argument('--run', action='store_true')
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    config = read_json(args.config)
    reporter = ProgressReporter(script_name=f'SR {args.family.upper()} qualification extension')
    reporter.report(stage='Instruction qualification extension', phase='Validate baseline and delta', progress=0)
    prepared = prepare(config, args.family)
    summary = prepared[-1]
    if not args.run:
        if args.plan.exists():
            raise InputError('SR_QUALIFICATION_EXTENSION: plan already exists')
        write_json(args.plan, summary)
    else:
        if not args.output or args.output.exists() or read_json(args.plan) != summary:
            raise InputError('SR_QUALIFICATION_EXTENSION: predeclared plan or output differs')
        config['token'] = os.environ['ARMPORT_TOKEN']
        args.output.mkdir()
        write_json(args.output/'qualification-plan.json', summary)
        execute_delta(config, args.family, *prepared[:-1], args.output, reporter)
    reporter.report(stage='Instruction qualification extension', phase='Complete', progress=100)
    print(f"qualification-extension={summary['decision']} family={args.family} "
          f"carried={summary['carried_instances']} fresh={summary['fresh_instances']} "
          f"fresh_pc={summary['fresh_exact_pcs']} weights_changed={summary['changed_weight_instances']}")
    return 0


if __name__ == '__main__':
    raise SystemExit(main())

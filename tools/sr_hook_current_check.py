#!/usr/bin/env python3
"""Regenerate the real hook workload with current lowering and link the runtime.

This bounded diagnostic never accepts qualification evidence. Workload guest
entries select source inputs; they are not translator optimization rules.
"""
import argparse
import gzip
import json
from pathlib import Path
import subprocess

from armport.io import read_json, write_json
from armport.progress_reporting import ProgressReporter
from armport.sr_contract import get_sr_contract
from armport.sr_fp_liveness import library_status_proof
from armport.sr_assembly import _attach_host_ranges
from armport.sr_emitter import FunctionEmitter
from armport.sr_function import product_registry
from armport.sr_program import (
    EmitLibrary,
    _Resolver,
    attach_landing_pads,
    continuation_symbol,
    entry_symbol,
    load_census_instances,
    load_library_functions,
)
from armport.sr_hook import build_sr_m1_real_gate, run_sr_m1_real_gate
from armport.sr_module import ModuleImage
from armport.sr_symbolizer import build_function_table


WORKLOAD = frozenset((0x100b6044, 0x100b6464, 0x100b6604))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--config', required=True, type=Path)
    parser.add_argument('--image', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    args = parser.parse_args()
    config = read_json(args.config)
    if (config.get('engine_lowering') != 'region-v2' or
            config.get('fp_status_liveness') != 'auto' or
            config.get('vfp_alignment') not in {'strict', 'host'}):
        raise ValueError('explicit regional candidate configuration required')
    args.output.mkdir(parents=True, exist_ok=False)
    reporter = ProgressReporter(script_name='Current-source hook check')

    def report(phase, progress):
        reporter.report(dict(stage='Current-source hook check', phase=phase, progress=progress))

    report('Load source workload', 0)
    raw = next(r for r in config['libraries'] if r['name'] == 'libMBExpMobile.so')
    library = EmitLibrary(**{k: Path(v) if k in {
        'source', 'packets', 'census', 'executable_ownership'} else v for k, v in raw.items()})
    functions, plt, shared = load_library_functions(library)
    selected = [f for f in functions if library.image_base + f.entries[0][0] in WORKLOAD]
    if len(selected) != len(WORKLOAD) or sum(len(f.pcs) for f in selected) > 2048:
        raise ValueError('source workload differs from its predeclared bound')
    proof = library_status_proof(functions, library.source, library.image_base,
        progress_callback=lambda done, total: report('Prove source FP boundaries',
            5 + 35 * done / max(total, 1)))
    if proof['decision'] != 'PROVED':
        raise ValueError('source FP observer proof failed')
    attach_landing_pads(library, functions)
    if any(f.catch_owner for f in selected):
        raise ValueError('this isolated workload does not model exception landing pads')
    resolver = _Resolver(library, functions, plt, shared)
    resolver.build()
    census, registry, contract = load_census_instances(library.census), product_registry(), get_sr_contract()
    for function in selected:
        FunctionEmitter(resolver, function, census, registry, contract).discover()
    emit = args.output/'emission'
    function_dir = emit/'functions'
    function_dir.mkdir(parents=True)
    records, entries = [], []
    for index, function in enumerate(selected):
        report('Regenerate source functions', 45 + 20 * index / len(selected))
        item = FunctionEmitter(resolver, function, census, registry, contract,
            range_optimizer_version='v2', engine_lowering_version='region-v2',
            fp_status_liveness=True, vfp_alignment=config['vfp_alignment']).emit()
        assembly = function_dir/(item.symbol+'.s')
        assembly.write_text(item.text)
        subprocess.run(['aarch64-linux-gnu-as', '-o', str(assembly.with_suffix('.o')),
                        str(assembly)], check=True, capture_output=True)
        records.extend(dict(record, symbol=item.symbol) for record in item.records)
        for rva, mode, kind in function.entries:
            entries.append(dict(guest=resolver.guest(rva), rva=rva, mode=mode,
                kind=kind, symbol=entry_symbol(resolver.guest(rva)), function=function.function_id))
        for kind, extra, symbol in (
                ('call_target_entry', resolver.extra_entries, entry_symbol),
                ('continuation', resolver.continuations, continuation_symbol)):
            for rva in sorted(extra.get(function.ordinal, ())):
                if kind == 'call_target_entry' and rva in resolver.entries:
                    continue
                entries.append(dict(guest=resolver.guest(rva), rva=rva,
                    mode='arm' if resolver.pc_isa[rva] == 'A32' else 'thumb', kind=kind,
                    symbol=symbol(resolver.guest(rva)), function=function.function_id))
    _attach_host_ranges(function_dir, records)
    entries.sort(key=lambda row: (row['guest'], row['kind']))
    (emit/'entries.jsonl').write_text(''.join(json.dumps(row)+'\n' for row in entries))
    with gzip.open(emit/'sr-map.jsonl.gz', 'wt') as stream:
        for record in records:
            stream.write(json.dumps(record)+'\n')
    write_json(emit/'function-table.json', dict(schema='armport_sr_function_table_v1',
        schema_version=1, library=library.name, address_basis='function_object_relative',
        functions=build_function_table(records, entries, validate_nonoverlap=False)))
    write_json(emit/'emit-summary.json', dict(engine_lowering=dict(version='region-v2')))
    report('Link current runtime and compact maps', 70)
    gate = args.output/'gate'
    link = build_sr_m1_real_gate(emit, ModuleImage(library.name, args.image,
        library.source, library.image_base), gate)
    report('Execute real hooks and nesting', 85)
    result = run_sr_m1_real_gate(gate)
    regional = sum('engine_region' in row for row in records)
    write_json(args.output/'result.json', dict(qualification=False,
        construction_pcs=len(records), regional_pcs=regional, link=link, result=result))
    print('current_hook=%s owners=%d construction=%d/%d accepted=0/%d map_rows=%s' % (
        result['decision'], len(selected), regional, len(records), len(records),
        result['hook_map']['rows']), flush=True)
    if result['decision'] != 'PASS':
        raise ValueError('current-source hook check failed: '+', '.join(result['failures']))
    report('Current-source hook check passed', 100)


if __name__ == '__main__':
    main()

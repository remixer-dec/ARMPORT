#!/usr/bin/env python3
"""Re-emit a source-entry delta and its static callers; preserve other objects.

This is construction for live diagnosis, never an exact-PC promotion or replay
acceptance. Existing packet entries and outgoing entry stubs are retained.
"""
import argparse
import shutil
import os
from collections import Counter
import copy
from pathlib import Path

from armport.sr_range_optimizer import read_range_optimizer_report
from armport.errors import InputError
from armport.extract_instructions import (
    _a32_immediate_control_target, _thumb_immediate_control_target,
)
from armport.io import read_json, read_jsonl, write_json, write_jsonl
from armport.sr_contract import get_sr_contract
from armport.sr_assembly import (
    _assemble_all,
    _attach_host_ranges,
    _strip_map_objects,
    _write_jsonl_gz,
)
from armport.sr_emitter import FunctionEmitter
from armport.sr_function import (
    _coverage_gate,
    _range_optimizer_summary,
    build_function_table,
    pad_records,
    product_registry,
)
from armport.sr_private_frames import local_subroutine_targets
from armport.sr_program import (
    EmitLibrary,
    _Resolver,
    attach_landing_pads,
    entry_symbol,
    continuation_symbol,
    load_library_functions,
    load_census_instances,
)


def rebind_row_summary(summary, rows):
    """Recompute map-derived summary fields after owners are re-emitted.

    Re-emission can drop lowering (e.g. patchable owners lose image folding),
    so counts copied from the baseline would contradict the merged map.
    Emitter-internal savings statistics cannot be rebuilt from rows; they stay
    labelled as baseline statistics instead of being presented as current.
    """
    if 'engine_lowering' in summary:
        changed = [row for row in rows if 'engine_lowering' in row]
        summary['engine_lowering'].update(
            changed_pc_copies=len(changed),
            unique_changed_pcs=len({row['rva'] for row in changed}),
            functions=len({row['function'] for row in changed}),
            rules=dict(sorted(Counter(rule for row in changed
                                      for rule in row['engine_lowering']['rules']).items())),
            counts_scope='baseline-emission')
    if 'vfp_alignment' in summary:
        summary['vfp_alignment']['changed_pc_copies'] = sum('vfp_alignment' in row for row in rows)
    if 'fp_status_batching' in summary:
        deferred = [row for row in rows if 'fp_status_batch' in row]
        summary['fp_status_batching'].update(
            deferred_commits=len(deferred),
            guarded_runs=sum(row['fp_status_batch']['first'] for row in deferred),
            functions=len({row['function'] for row in deferred}))
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('source','packets','census','ownership','baseline','output'):
        parser.add_argument('--'+name, type=Path, required=True)
    parser.add_argument('--library', required=True)
    parser.add_argument('--guest-base', type=lambda s:int(s,0), required=True)
    parser.add_argument('--workers', type=int, default=4)
    parser.add_argument('--patchable-spans', type=Path,
        help='Predeclared source-relative [start, byte_count] ranges; rebuild complete owners without image folding')
    parser.add_argument('--census-delta', type=Path,
        help='add new encoding keys while preserving every baseline census record')
    parser.add_argument('--repair-indirect-returns', action='store_true',
        help='Statically select every old owner with an unclassified indirect jump')
    parser.add_argument('--repair-local-subroutines', action='store_true',
        help='Statically select closed owners with private local subroutine calls')
    args = parser.parse_args()
    if args.output.exists():
        raise InputError('SR_ENTRY_DELTA: fresh output required')
    baseline_summary = read_json(args.baseline/'emit-summary.json')
    if baseline_summary.get('decision') != 'PASS' or baseline_summary['assembly']['failures']:
        raise InputError('SR_ENTRY_DELTA: baseline emission failed')
    spans = read_json(args.patchable_spans)['patchable_spans'] if args.patchable_spans else ()
    from armport.progress_reporting import ProgressReporter
    reporter = ProgressReporter(script_name='sr-source-delta-emit')
    def phase(name, progress):
        reporter.report(stage='source delta emission '+args.output.parent.name, phase=name,
                        progress=progress, cpus_active=1, cpus_total=max(1, args.workers))
    phase('load source owners, resolver and census', 5)
    library = EmitLibrary(args.library,args.source,args.packets,args.census,args.guest_base,args.ownership,
                          tuple(tuple(row) for row in spans))
    functions, plt, shared = load_library_functions(library)
    attach_landing_pads(library,functions)
    resolver = _Resolver(library,functions,plt,shared);resolver.build()
    census=load_census_instances(args.census,args.census_delta)
    phase('bind baseline map', 30)
    old_entries=list(read_jsonl(args.baseline/'entries.jsonl'))
    old_map=list(read_jsonl(args.baseline/'sr-map.jsonl.gz'))
    by_id={f.function_id:f for f in functions}
    old_ids={r['function'] for r in old_map}
    if not old_ids <= set(by_id):
        raise InputError('SR_ENTRY_DELTA: existing source owners removed')
    # Source instruction bytes must match the old map before its objects can
    # be reused. Entries added into previously deferred bytes are separate owners.
    source_pcs={f.function_id:{p.rva:p for p in f.pcs} for f in functions}
    for row in old_map:
        pc=source_pcs[row['function']].get(row['rva'])
        if pc is None or (pc.isa,pc.size,pc.encoding.hex()) != (row['isa'],row['size'],row['encoding']):
            raise InputError('SR_ENTRY_DELTA: existing source instruction changed')
    added={f.ordinal for f in functions if f.function_id not in old_ids}
    selected=set(added)
    for start, size in library.patchable_spans:
        owners = {resolver.sole_owner(pc) for pc in range(start, start+size, 4)}
        if None in owners or len(owners) != 1:
            raise InputError('SR_PATCHABLE_SPANS: complete single-owner source range required')
        selected.update(owners)
    declared_old = {(r['function'], r['rva'], r['mode']) for r in old_entries
                    if r['kind'] != 'continuation'}
    selected.update(f.ordinal for f in functions
                    if any((f.function_id, rva, mode) not in declared_old
                           for rva, mode, _ in f.entries))
    # Refresh old indirect-jump objects when independent source proof now
    # establishes a call. Selection is static, before construction/execution.
    selected.update(by_id[r['function']].ordinal for r in old_map
                    if r.get('transfer') in ('dispatch_jump', 'dispatch_jump_or_return')
                    and r['rva'] in by_id[r['function']].indirect_call_idioms)
    selected.update(by_id[r['function']].ordinal for r in old_map
                    if r.get('transfer') in ('dispatch_jump', 'dispatch_jump_or_return')
                    and r['rva'] in by_id[r['function']].jump_tables)
    # Old B-to-next templates were elided even at owner boundaries. Rebind
    # every such owner before execution; discovery includes target owners.
    selected.update(by_id[r['function']].ordinal for r in old_map
                    if r.get('transfer') == 'elided'
                    and r['rva'] + r['size'] not in source_pcs[r['function']])
    if args.repair_indirect_returns:
        selected.update(by_id[r['function']].ordinal for r in old_map
                        if r.get('transfer') == 'dispatch_jump')
    if args.repair_local_subroutines:
        selected.update(f.ordinal for f in functions if local_subroutine_targets(resolver,f))
    new_targets={(rva,mode) for f in functions if f.ordinal in added for rva,mode,_ in f.entries}
    for f in functions:
        for pc in f.pcs:
            target=(_a32_immediate_control_target(pc.encoding,pc.rva) if pc.isa=='A32'
                    else _thumb_immediate_control_target(pc.encoding,pc.rva))
            if target is not None and (target[0],'thumb' if target[1] else 'arm') in new_targets:
                selected.add(f.ordinal)
    for row in old_entries:
        owner=by_id[row['function']].ordinal
        if row['kind']=='call_target_entry':resolver.extra_entries[owner].add(row['rva'])
        elif row['kind']=='continuation':resolver.continuations[owner].add(row['rva'])
    registry,contract=product_registry(),get_sr_contract()
    original_extra={k:set(v) for k,v in resolver.extra_entries.items()}
    original_cont={k:set(v) for k,v in resolver.continuations.items()}
    discovered=set()
    while selected-discovered:
        for ordinal in sorted(selected-discovered):
            FunctionEmitter(resolver,functions[ordinal],census,registry,contract).discover()
            discovered.add(ordinal)
        # A newly required entry into an old owner requires that owner's re-emission.
        for table,original in ((resolver.extra_entries,original_extra),(resolver.continuations,original_cont)):
            selected.update(k for k,v in table.items() if v-original.get(k,set()))
    phase(f'emit {len(selected)} owners', 45)
    args.output.mkdir(parents=True);directory=args.output/'functions';directory.mkdir()
    fresh=[];sources=[]
    snapshot=({k:set(v) for k,v in resolver.extra_entries.items()},{k:set(v) for k,v in resolver.continuations.items()})
    for ordinal in sorted(selected):
        item=FunctionEmitter(resolver,functions[ordinal],census,registry,contract,
            range_optimizer_version=read_range_optimizer_report(baseline_summary, {}).get('version', 'v1'),
            engine_lowering_version=baseline_summary.get('engine_lowering', {}).get('version'),
            fp_status_liveness=bool(baseline_summary.get('fp_status_liveness')),
            fp_status_unobserved=baseline_summary.get('fp_status_liveness', {}).get('contract') == 'fpscr-cumulative-status-unobserved-v1',
            vfp_alignment=baseline_summary.get('vfp_alignment', {}).get('policy', 'strict')).emit()
        source=directory/(item.symbol+'.s');source.write_text(item.text);sources.append(source)
        fresh.extend({**row,'symbol':item.symbol} for row in item.records)
    if snapshot!=({k:set(v) for k,v in resolver.extra_entries.items()},{k:set(v) for k,v in resolver.continuations.items()}):
        raise InputError('SR_ENTRY_DELTA: entry fixpoint changed during emission')
    phase(f'assemble {len(sources)} owners', 60)
    assembly=_assemble_all(sources,assembler='aarch64-linux-gnu-as',workers=args.workers,keep_map=False)
    if assembly['failures']:
        raise InputError('SR_ENTRY_DELTA: assembly failed')
    _attach_host_ranges(directory, fresh, object_maps=assembly.pop('object_maps'))
    _strip_map_objects(assembly['unstripped'], workers=args.workers)
    selected_ids={functions[i].function_id for i in selected}
    retained=[r for r in old_map if r['function'] not in selected_ids]
    rows=retained+fresh
    phase('construction coverage and retained objects', 75)
    coverage=_coverage_gate(resolver,functions,rows)
    if coverage['status']!='passed':
        print('source-entry-delta coverage',coverage)
        raise InputError('SR_ENTRY_DELTA: construction coverage failed')
    for source in (args.baseline/'functions').iterdir():
        if source.suffix in ('.s','.o') and not (directory/source.name).exists():
            os.link(source,directory/source.name)
    entries=[r for r in old_entries if r['function'] not in selected_ids]
    for ordinal in sorted(selected):
        f=functions[ordinal]
        for rva,mode,kind in f.entries:
            entries.append(dict(guest=resolver.guest(rva),rva=rva,mode=mode,kind=kind,symbol=entry_symbol(resolver.guest(rva)),function=f.function_id))
        for rva in sorted(resolver.extra_entries.get(ordinal,())):
            if rva not in resolver.entries:
                entries.append(dict(guest=resolver.guest(rva),rva=rva,mode='arm' if resolver.pc_isa[rva]=='A32' else 'thumb',kind='call_target_entry',symbol=entry_symbol(resolver.guest(rva)),function=f.function_id))
        for rva in sorted(resolver.continuations.get(ordinal,())):
            entries.append(dict(guest=resolver.guest(rva),rva=rva,mode='arm' if resolver.pc_isa[rva]=='A32' else 'thumb',kind='continuation',symbol=continuation_symbol(resolver.guest(rva)),function=f.function_id))
    entries.sort(key=lambda r:(r['guest'],r['kind']))
    rows.sort(key=lambda r:(by_id[r['function']].ordinal,r['rva']))
    write_jsonl(args.output/'entries.jsonl',entries);_write_jsonl_gz(args.output/'sr-map.jsonl.gz',rows)
    old_pads=list(read_jsonl(args.baseline/'landing-pads.jsonl'))
    pads=[r for r in old_pads if r['function'] not in selected_ids]
    pads+=pad_records(args.library,args.guest_base,(functions[i] for i in sorted(selected) if functions[i].catch_owner),
        {i:entry_symbol(resolver.guest(functions[i].entries[0][0])) for i in selected})
    write_jsonl(args.output/'landing-pads.jsonl',pads)
    write_json(args.output/'function-table.json',dict(schema='armport_sr_function_table_v1',schema_version=1,
        library=args.library,address_basis='function_object_relative',functions=build_function_table(rows,entries,validate_nonoverlap=False)))
    if len(list(directory.glob('*.o')))!=len(functions):
        raise InputError('SR_ENTRY_DELTA: object count differs')
    from armport.io import sha256_files, stable_digest
    summary=copy.deepcopy(baseline_summary)
    source_paths=sorted(directory.glob('*.s'))
    summary.update(decision='PASS',functions=len(functions),
        assembly=dict(assembled=len(functions),newly_assembled=assembly['assembled'],
                      retained_objects=len(functions)-len(selected),failures=0),coverage=coverage,
        source_digest=stable_digest(dict(zip((p.name for p in source_paths),sha256_files(source_paths)))),
        reemitted_functions=len(selected),retained_functions=len(functions)-len(selected),
        changed_owner_exact_pcs=len({r['guest_pc'] for r in fresh}),accepted_exact_pcs=0,
        transfers=dict(Counter(r.get('transfer','') for r in rows)))
    rebind_row_summary(summary,rows)
    version=read_range_optimizer_report(baseline_summary, {}).get('version','v1')
    summary['range_optimizer']=_range_optimizer_summary(rows,version)
    summary['patchability'] = dict(policy='complete-source-owner-without-image-folding-v1',
                                  spans=[list(row) for row in library.patchable_spans],
                                  owner_count=len(selected))
    if summary['range_optimizer']['top_five_gate']['decision']!='PASS':
        summary['decision']='FAIL'
        write_json(args.output/'emit-summary.json',summary)
        raise InputError('SR_ENTRY_DELTA: peephole gate failed')
    write_json(args.output/'emit-summary.json',summary)
    phase('complete', 100)
    print(f"source-entry-delta=PASS functions={len(functions)} reemitted={len(selected)} retained={len(functions)-len(selected)} changed_owner_pcs={summary['changed_owner_exact_pcs']} promotion=0")


if __name__=='__main__':main()

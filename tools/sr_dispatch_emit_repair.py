#!/usr/bin/env python3
"""Append proved dispatch bodies and replace only their old unowned transfers.

Unchanged assembly and objects are hard-linked. Rebuilt objects are completed
before links are created, so stripping or assembling never edits old run bytes.
The output is construction evidence; execution promotion still requires gates.
"""
import argparse
from collections import Counter
import copy
import os
from pathlib import Path

from armport.sr_range_optimizer import read_range_optimizer_report
from armport.errors import InputError
from armport.extract_instructions import _a32_immediate_control_target
from armport.io import (read_json, read_jsonl, sha256_files, stable_digest,
                        write_json, write_jsonl)
from armport.progress_reporting import ProgressReporter
from armport.sr_contract import get_sr_contract
from armport.sr_assembly import (
    _assemble_all,
    _attach_host_ranges,
    _strip_map_objects,
    _write_jsonl_gz,
)
from armport.sr_emitter import FunctionEmitter
from armport.sr_function import product_registry
from armport.sr_program import (
    EmitLibrary,
    _Resolver,
    _census_instance,
    load_library_functions,
    load_census_templates,
)
from armport.sr_template_core import TemplateContext
from armport.sr_templates_ctl import control_template


def packet_file(scan):
    return next(path for path in (scan/'functions.jsonl', scan/'functions.jsonl.gz') if path.is_file())


def refreshed_fp_reader_proof(summary, functions, library, progress=None):
    previous=summary.get('fp_status_liveness')
    if previous is None:return None
    from armport.sr_fp_liveness import library_status_proof
    proof=library_status_proof(functions,library.source,library.image_base,progress_callback=progress)
    if previous.get('decision')=='PROVED' and proof['decision']!='PROVED':
        raise InputError('SR_DISPATCH_EMIT: source addition invalidates retained FP reader proof')
    return {**proof,**({'contract':previous['contract']} if 'contract' in previous else {})}


def validate_source_supplement(original, scan, recovered):
    """Require an append-only supplement; existing packet contracts stay exact."""
    current = iter(read_jsonl(packet_file(scan)))
    for packet in read_jsonl(packet_file(original)):
        if next(current, None) != packet:
            raise InputError('SR_DISPATCH_EMIT: original source packet changed')
    if list(current) != recovered or len({p['function_id'] for p in recovered}) != len(recovered):
        raise InputError('SR_DISPATCH_EMIT: source supplement is not a complete unique append')


def canonical_call(emitter, pc, census):
    guest = emitter.resolver.guest(pc.rva)
    template = control_template(_census_instance(census, pc),
                               TemplateContext(guest, emitter.contract, guest_pc=guest))
    if template is None or not template.links:
        raise InputError('SR_DISPATCH_EMIT: missing canonical call template')
    lines, kind = emitter.transfers.static_transfer(pc, guest, template)
    if kind != 'call':
        raise InputError('SR_DISPATCH_EMIT: recovered entry is not a callable owner')
    return lines


def validate_private_dependencies(sources, entries):
    """All new private relocations must resolve to declared callable symbols."""
    from elftools.elf.elffile import ELFFile
    declared = {row['symbol'] for row in entries}
    for source in sources:
        with source.with_suffix('.o').open('rb') as handle:
            elf = ELFFile(handle)
            symbols = elf.get_section_by_name('.symtab')
            if symbols is None:
                raise InputError('SR_DISPATCH_EMIT: assembled symbols are missing')
            for symbol in symbols.iter_symbols():
                if (symbol['st_shndx'] == 'SHN_UNDEF'
                        and symbol.name.startswith(('sr_f_', 'sr_fc_'))
                        and symbol.name not in declared):
                    raise InputError('SR_DISPATCH_EMIT: undeclared private dependency '+symbol.name)


def replace_unowned_transfer(text, row, target):
    if row.get('transfer') != 'trap:SR_UNOWNED' or row['isa'] != 'A32' or row['size'] != 4:
        raise InputError('SR_DISPATCH_EMIT: original transfer is not a bare ARM unowned branch')
    rva, guest = row['rva'], row['guest_pc']
    decoded = _a32_immediate_control_target(bytes.fromhex(row['encoding']), rva)
    if decoded != (target, False) or bytes.fromhex(row['encoding'])[3] != 0xea:
        raise InputError('SR_DISPATCH_EMIT: source branch target differs')
    old = f'.Lg_{rva:08x}:\nb .Lsr_trap_sr_unowned_{guest:08x}\n.Lge_{rva:08x}:'
    new = f'.Lg_{rva:08x}:\nb sr_fc_{guest-rva+target:08x}\n.Lge_{rva:08x}:'
    if text.count(old) != 1:
        raise InputError('SR_DISPATCH_EMIT: original assembly transfer differs')
    return text.replace(old, new)


def replace_unowned_call(text, row, target, canonical):
    """Retain the canonical value/condition part and replace one proved BL.

    This is a relocation-only change of an existing unowned transfer. No frame,
    source instruction, host instruction extent or optimization fact changes.
    """
    raw = bytes.fromhex(row['encoding'])
    word = int.from_bytes(raw, 'little')
    if (row.get('transfer') != 'trap:SR_UNOWNED' or row['isa'] != 'A32' or row['size'] != 4
            or word >> 28 == 15 or word & 0x0f000000 != 0x0b000000
            or _a32_immediate_control_target(raw, row['rva']) != (target, False)
            or canonical != (f"bl sr_f_{row['guest_pc']-row['rva']+target:08x}",)):
        raise InputError('SR_DISPATCH_EMIT: source-proved canonical call contract differs')
    begin=f".Lg_{row['rva']:08x}:\n"; end=f".Lge_{row['rva']:08x}:"
    if text.count(begin)!=1 or text.count(end)!=1:
        raise InputError('SR_DISPATCH_EMIT: source call labels differ')
    prefix, remainder=text.split(begin,1); body, suffix=remainder.split(end,1)
    old=f"bl .Lsr_trap_sr_unowned_{row['guest_pc']:08x}"
    if body.splitlines().count(old)!=1:
        raise InputError('SR_DISPATCH_EMIT: source call trap differs')
    body=body.replace(old,canonical[0])
    return prefix+begin+body+end+suffix


def extend_instruction_counts(summary, added, added_pcs=None):
    added_pcs = added if added_pcs is None else added_pcs
    result = copy.deepcopy(summary)
    result['functions'] += added
    for field in ('packet_pcs','mapped_pcs','unique_guest_pcs'):
        result[field] += added_pcs
    result['assembly'] = dict(assembled=result['functions'], failures=0, first_failures=[])
    policy = result.get('instruction_map')
    if policy is not None:
        if policy.get('product') != 'stripped' or policy.get('objects_stripped') != summary['functions']:
            raise InputError('SR_DISPATCH_EMIT: original stripped-object contract differs')
        policy['objects_stripped'] = result['functions']
    for field in ('mapped_unique_pcs','packet_pcs'):
        result['coverage'][field] += added_pcs
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('scan', 'original-scan', 'baseline', 'census', 'output'):
        parser.add_argument('--'+name, type=Path, required=True)
    parser.add_argument('--library', required=True)
    parser.add_argument('--private-call-entries', action='store_true',
                        help='source-proved BL callees; retain all unchanged native bodies')
    parser.add_argument('--guest-base', type=lambda v: int(v, 0), required=True)
    args = parser.parse_args()
    if args.output.exists():
        raise InputError('SR_DISPATCH_EMIT: fresh output namespace required')
    reporter = ProgressReporter(script_name='sr-dispatch-emit-repair')
    reporter.report(stage='targeted dispatch construction', phase='validate source supplement', progress=0)
    summary = read_json(args.baseline/'emit-summary.json')
    if summary.get('decision') != 'PASS' or summary['assembly']['failures']:
        raise InputError('SR_DISPATCH_EMIT: original emission is not complete')
    recovered = list(read_jsonl(args.scan/'recovered-functions.jsonl'))
    if not recovered:
        raise InputError('SR_DISPATCH_EMIT: empty source supplement')
    validate_source_supplement(args.original_scan, args.scan, recovered)
    inventory = read_json(args.scan/'module_inventory.json')
    source = Path(inventory['input'])
    from armport.io import sha256_file
    if sha256_file(source) != inventory['input_sha256']:
        raise InputError('SR_DISPATCH_EMIT: original source bytes differ')
    targets = {}
    from elftools.elf.elffile import ELFFile
    with source.open('rb') as handle:
        elf = ELFFile(handle)
        for packet in recovered:
            proof = packet['extraction_evidence'].get('dispatch_recovery', {})
            if (proof.get('policy') != 'source-owned-a32-call-dispatch-instruction-v1'
                    and not (args.private_call_entries and packet['extraction_evidence'].get(
                        'direct_call_recovery', {}).get('method') == 'accepted_source_direct_call_entry_v1')):
                raise InputError('SR_DISPATCH_EMIT: source call proof required')
            boundary = packet['extraction_evidence']['boundary']
            targets[int(elf.get_section(boundary['section_index'])['sh_addr'])+
                    boundary['section_offset']] = packet
    # Select every static direct caller, without execution results or PC lists.
    affected, patches = {}, {}
    for row in read_jsonl(args.baseline/'sr-map.jsonl.gz'):
        if row['isa'] != 'A32' or row['size'] != 4:
            continue
        decoded = _a32_immediate_control_target(bytes.fromhex(row['encoding']), row['rva'])
        if decoded is not None and decoded[0] in targets:
            word=int.from_bytes(bytes.fromhex(row['encoding']), 'little')
            valid_call=word>>28!=15 and word & 0x0f000000==0x0b000000
            if decoded[1] or (not valid_call if args.private_call_entries else bytes.fromhex(row['encoding'])[3] != 0xea):
                raise InputError('SR_DISPATCH_EMIT: unsupported dispatch caller control shape')
            patches[(row['function'], row['rva'])] = decoded[0]
            affected[row['function']] = row['symbol']
    if not patches:
        raise InputError('SR_DISPATCH_EMIT: no statically selected callers')
    args.output.mkdir(parents=True)
    function_dir = args.output/'functions'
    function_dir.mkdir()
    # Complete resolver context is required: a recovered callee may itself call
    # any already translated owner. Only its new body is emitted below.
    library=EmitLibrary(args.library,source,packet_file(args.scan),args.census,args.guest_base,
                       executable_ownership=args.scan/'executable-ownership.json')
    functions, plt, shared = load_library_functions(library)
    fp_proof=refreshed_fp_reader_proof(summary,functions,library,
        lambda done,total:reporter.report(stage='targeted dispatch construction',
            phase='refresh source-wide FP reader proof',progress=5+15*done/max(1,total),
            items_completed=done,items_total=total))
    resolver = _Resolver(library, functions, plt, shared)
    resolver.build()
    census = load_census_templates(args.census)
    recovered_ids = {p['function_id'] for p in recovered}
    selected = [f for f in functions if f.function_id in recovered_ids | set(affected)]
    # Discovery owns scratch trailers; normal emission creates fresh emitters
    # for pass two. Reusing a discovery emitter duplicates return-fault labels.
    for function in selected:
        FunctionEmitter(resolver,function,census,product_registry(),get_sr_contract()).discover()
    emitters = [FunctionEmitter(resolver, f, census, product_registry(), get_sr_contract(),
                                range_optimizer_version=read_range_optimizer_report(summary, {}).get('version'),
                                vfp_alignment=summary.get('vfp_alignment', {}).get('policy', 'strict'))
                for f in selected]
    emitters_by_id = {e.function.function_id: e for e in emitters}
    if set(emitters_by_id) != recovered_ids | set(affected):
        raise InputError('SR_DISPATCH_EMIT: selected owner is absent from source packets')
    pcs_by_id = {owner: {pc.rva: pc for pc in emitter.function.pcs}
                 for owner, emitter in emitters_by_id.items()}
    fresh_rows, helper_entries, sources = [], [], []
    for emitter in emitters:
        if emitter.function.function_id not in recovered_ids:
            continue
        item = emitter.emit()
        path = function_dir/(item.symbol+'.s')
        path.write_text(item.text)
        sources.append(path)
        fresh_rows.extend({**row, 'symbol':item.symbol} for row in item.records)
        for rva, mode, kind in emitter.function.entries:
            helper_entries.append(dict(guest=args.guest_base+rva, rva=rva, mode=mode,
                kind=kind, symbol=f'sr_f_{args.guest_base+rva:08x}',
                function=emitter.function.function_id))
        for rva in sorted(resolver.extra_entries.get(emitter.function.ordinal, ())):
            if rva not in resolver.entries:
                helper_entries.append(dict(guest=args.guest_base+rva, rva=rva,
                    mode='arm' if resolver.pc_isa[rva]=='A32' else 'thumb',
                    kind='call_target_entry', symbol=f'sr_f_{args.guest_base+rva:08x}',
                    function=emitter.function.function_id))
        for rva in sorted(resolver.continuations.get(emitter.function.ordinal, ())):
            helper_entries.append(dict(guest=args.guest_base+rva, rva=rva, mode='arm',
                kind='continuation', symbol=f'sr_fc_{args.guest_base+rva:08x}',
                function=emitter.function.function_id))
    texts = {owner:(args.baseline/'functions'/(symbol+'.s')).read_text()
             for owner,symbol in affected.items()}
    parent_rows = []
    for row in read_jsonl(args.baseline/'sr-map.jsonl.gz'):
        if row['function'] not in affected:
            continue
        key = row['function'], row['rva']
        if key in patches:
            if args.private_call_entries:
                emitter=emitters_by_id[row['function']]
                pc=pcs_by_id[row['function']][row['rva']]
                if (pc.encoding.hex(), pc.isa, pc.size, pc.it_cond) != (
                        row['encoding'], row['isa'], row['size'], row.get('it_cond')):
                    raise InputError('SR_DISPATCH_EMIT: caller differs from source packet')
                if row.get('engine_region'):
                    raise InputError('SR_DISPATCH_EMIT: call relocation belongs to an optimized region')
                canonical=canonical_call(emitter,pc,census)
                texts[row['function']]=replace_unowned_call(texts[row['function']],row,patches[key],canonical)
                row={**row,'transfer':'call'}
            else:
                texts[row['function']] = replace_unowned_transfer(texts[row['function']], row, patches[key])
                row = {**row, 'transfer':'continuation'}
        parent_rows.append(row)
    for owner, text in texts.items():
        path = function_dir/(affected[owner]+'.s')
        path.write_text(text)
        sources.append(path)
    reporter.report(stage='targeted dispatch construction', phase='assemble changed owners only', progress=45)
    assembly = _assemble_all(sources, assembler='aarch64-linux-gnu-as', workers=4, keep_map=False)
    if assembly['failures']:
        write_json(args.output/'assembly-failures.json',
                   {key: assembly[key] for key in ('assembled', 'failures')})
        raise InputError('SR_DISPATCH_EMIT: changed owner assembly failed')
    entries = list(read_jsonl(args.baseline/'entries.jsonl'))+helper_entries
    if len({row['symbol'] for row in entries}) != len(entries):
        raise InputError('SR_DISPATCH_EMIT: duplicate callable symbol')
    validate_private_dependencies(sources, entries)
    # Existing region metadata already contains resolved cold offsets. Verify
    # fresh instruction ranges without consuming those resolved records again.
    range_rows = [{k:v for k,v in row.items() if k != 'engine_region'} for row in parent_rows]
    _attach_host_ranges(function_dir, range_rows+fresh_rows, object_maps=assembly.pop('object_maps'))
    if any((old['host_start'],old['host_end']) != (new['host_start'],new['host_end'])
           for old,new in zip(parent_rows,range_rows)):
        raise InputError('SR_DISPATCH_EMIT: existing native instruction ranges changed')
    _strip_map_objects(assembly['unstripped'], workers=4)
    # Do not strip or assemble after these immutable links are created.
    for index,path in enumerate((args.baseline/'functions').iterdir()):
        if path.suffix in ('.s', '.o') and not (function_dir/path.name).exists():
            os.link(path, function_dir/path.name)
        if index % 5000 == 0:
            reporter.report(stage='targeted dispatch construction',phase='retain immutable owners',
                            progress=50,items_completed=index)
    reporter.report(stage='targeted dispatch construction', phase='publish complete map and entries', progress=60)
    updated = {(r['function'],r['rva']):r for r in parent_rows}
    transfers, counts = Counter(), Counter()
    def rows():
        for row in read_jsonl(args.baseline/'sr-map.jsonl.gz'):
            result = updated.get((row['function'],row['rva']),row)
            transfers[result.get('transfer','')] += 1
            counts['rows'] += 1
            counts['vfp_alignment'] += result.get('vfp_alignment')=='host'
            yield result
        for row in fresh_rows:
            transfers[row.get('transfer','')] += 1
            counts['rows'] += 1
            counts['vfp_alignment'] += row.get('vfp_alignment')=='host'
            yield row
    _write_jsonl_gz(args.output/'sr-map.jsonl.gz', rows())
    entries.sort(key=lambda r:(r['guest'],r['kind']))
    write_jsonl(args.output/'entries.jsonl', entries)
    for name in ('landing-pads.jsonl', 'guest-flag-boundaries.json'):
        if (args.baseline/name).is_file():
            os.link(args.baseline/name, args.output/name)
    from armport.sr_function import build_function_table
    table = read_json(args.baseline/'function-table.json')
    old_table = build_function_table(parent_rows, [e for e in entries if e['function'] in affected],
                                     validate_nonoverlap=False)
    new_table = build_function_table(fresh_rows, helper_entries, validate_nonoverlap=False)
    table['functions'] = [r for r in table['functions'] if r['function'] not in affected]+old_table+new_table
    write_json(args.output/'function-table.json', table)
    reporter.report(stage='targeted dispatch construction', phase='bind immutable emitted sources', progress=90)
    source_paths = sorted(function_dir.glob('*.s'))
    source_digest = stable_digest(dict(zip((p.name for p in source_paths), sha256_files(source_paths))))
    added = len(recovered)
    result = extend_instruction_counts(summary, added, len(fresh_rows))
    result['source_digest'] = source_digest
    if fp_proof is not None:result['fp_status_liveness']=fp_proof
    if 'vfp_alignment' in result:result['vfp_alignment']['changed_pc_copies']=counts['vfp_alignment']
    if (optimizer := read_range_optimizer_report(summary)) is not None:
        result.pop('peephole', None)
        from armport.sr_function import _range_optimizer_summary
        class SummaryRows:
            def __len__(self):return counts['rows']
            def __iter__(self):
                for row in read_jsonl(args.output/'sr-map.jsonl.gz'):
                    yield {key:row[key] for key in ('rva','function','instruction','peephole')}
        result['range_optimizer']={**_range_optimizer_summary(SummaryRows(),optimizer['version']),
            'size_gate_required':optimizer.get('size_gate_required',True)}
    # Preserve non-PC layout counters, such as relaxed cold branches.
    result['transfers'] = {key: value for key, value in summary.get('transfers', {}).items()
                           if key not in transfers and not key.startswith('trap:')}
    result['transfers'].update(sorted(transfers.items()))
    result['entries'] = dict(Counter(e['kind'] for e in entries))
    result['dispatch_repair'] = dict(policy='source-proved-private-calls-v1' if args.private_call_entries else 'source-proved-private-dispatch-v1',
        source_supplement=str(args.scan.resolve()), original_construction=str(args.baseline.resolve().parent.parent),
        modified_existing_owners=len(affected), changed_branches=len(patches),
        added_owners=added, added_exact_pcs=len(fresh_rows), unchanged_existing_owners=summary['functions']-len(affected),
        exact_pcs_promoted=0)
    write_json(args.output/'emit-summary.json', result)
    reporter.report(stage='targeted dispatch construction', phase='complete', progress=100)
    print('dispatch_emit=PASS changed_owners=%d branches=%d added=%d retained=%d promotion=0' % (
        len(affected),len(patches),added,summary['functions']-len(affected)))


if __name__ == '__main__':
    main()

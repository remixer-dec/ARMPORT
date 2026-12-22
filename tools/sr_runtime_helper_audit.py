#!/usr/bin/env python3
"""Read-only audit of runtime helper ownership and shared return-frame shapes."""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from pathlib import Path
import re

from elftools.elf.elffile import ELFFile
from elftools.elf.sections import SymbolTableSection

from armport.io import read_json, read_jsonl, write_json
from armport.progress_reporting import ProgressReporter


def helper_continuation_paths(resolver, function, targets):
    """Inspect helper paths, rather than unrelated code in a merged owner.

    Calls retain their fallthrough; declared returns terminate that path.
    Unknown transfers remain explicit review findings. This is a shape audit,
    never a proof that an ordinary call restores its caller's frame.
    """
    from armport.sr_contract import get_sr_contract
    from armport.sr_template_core import TemplateContext, TemplateInstance
    from armport.sr_templates_ctl import control_template, ControlUnsupported, decode_instance
    from armport.sr_decode import UnsupportedEncoding
    pcs={pc.rva:pc for pc in function.pcs}
    visited,shared,unknown=set(),set(),set()
    pending=list(targets)
    while pending:
        rva=pending.pop()
        if rva in visited:continue
        visited.add(rva)
        pc=pcs.get(rva)
        if pc is None:
            unknown.add(rva);continue
        guest=resolver.guest(rva)
        instance=TemplateInstance(pc.isa,pc.encoding,pc.it_cond,{})
        try:
            decoded=decode_instance(instance,guest)
            template=(control_template(instance,TemplateContext(guest,get_sr_contract(),guest_pc=guest))
                      if decoded.control is not None else None)
        except (UnsupportedEncoding,ControlUnsupported):
            unknown.add(rva);continue
        fallthrough=pc.rva+pc.size
        if template is None or template.elided:
            pending.append(fallthrough);continue
        is_call=template.links or rva in function.call_branches or rva in function.indirect_call_idioms
        if is_call:
            pending.append(fallthrough);continue
        if template.condition is not None:pending.append(fallthrough)
        if template.static_target is not None:
            target=((template.static_target&~1)-resolver.library.image_base)&0xffffffff
            if target in pcs:pending.append(target)
            else:shared.add(rva)
        elif rva in function.returns:continue
        elif rva in function.jump_tables:pending.extend(function.jump_tables[rva])
        else:unknown.add(rva)
    return dict(shared_exits=sorted(shared),unknown_exits=sorted(unknown),visited_pcs=len(visited))


def audit(qualification_root, output, preview_compiler=False):
    config = read_json(qualification_root/'qualification-config.json')
    emission = Path(config.get('construction_root', qualification_root))/'emission-1'
    reporter = ProgressReporter(script_name='sr-runtime-helper-audit')
    counts = Counter()
    rows = []
    for number, library in enumerate(config['libraries']):
        name = library['name']
        reporter.report(phase='runtime helper audit: '+name,
                        progress=100*number/len(config['libraries']))
        entries = tuple(read_jsonl(emission/name/'entries.jsonl'))
        primary = {entry['function']: entry for entry in entries if entry['kind']=='primary_function_entry'}
        entry_owners = {entry['symbol']:entry['function'] for entry in entries}
        entries_by_symbol={entry['symbol']:entry for entry in entries}
        packets = {p['function_id']:dict(symbol=p['symbol'],
            local_calls=sum(op.get('type')=='target' and str(op.get('label','')).startswith('.Lsrc_')
                for ins in p['instructions'] if re.fullmatch(r'bl(?:eq|ne|cs|hs|cc|lo|mi|pl|vs|vc|hi|ls|ge|lt|gt|le|al)?',ins['mnemonic'])
                for op in ins.get('operands',())),
            shared_exits=sum(edge.get('status')=='cold_or_shared_fragment'
                for edge in p.get('extraction_evidence',{}).get('direct_tail_edges',())))
            for p in read_jsonl(Path(library['packets']))}
        runtime_addresses = set()
        with Path(library['source']).open('rb') as handle:
            elf = ELFFile(handle)
            for table in elf.iter_sections():
                if not isinstance(table, SymbolTableSection):continue
                for symbol in table.iter_symbols():
                    if (symbol.name.startswith('__') and symbol['st_info']['type']=='STT_FUNC'
                            and symbol['st_shndx']!='SHN_UNDEF'):
                        runtime_addresses.add(library['image_base']+(int(symbol['st_value'])&~1))
        declared = {owner for owner, entry in primary.items()
                    if entry['guest'] in runtime_addresses or packets[owner]['symbol'].startswith('__')}
        counts['declared_runtime_entries'] += len(runtime_addresses)
        counts['translated_runtime_owners'] += len(declared)
        original_texts={owner:(emission/name/'functions'/(entry['symbol']+'.s')).read_text()
                        for owner,entry in primary.items()}
        from armport.sr_contract import get_sr_contract
        from armport.sr_emitter import FunctionEmitter
        from armport.sr_function import product_registry
        from armport.sr_private_frames import local_subroutine_targets
        from armport.sr_program import (
            EmitLibrary,
            _Resolver,
            load_library_functions,
            attach_landing_pads,
            load_census_instances,
        )
        spec=EmitLibrary(name,Path(library['source']),Path(library['packets']),
            Path(library['census']),library['image_base'],Path(library['executable_ownership']))
        functions,plt,shared=load_library_functions(spec)
        attach_landing_pads(spec,functions)
        resolver=_Resolver(spec,functions,plt,shared);resolver.build()
        by_id={function.function_id:function for function in functions}
        previews = {}
        if preview_compiler:
            census=load_census_instances(spec.census)
            registry,contract=product_registry(),get_sr_contract()
            # Reconstruct all source-proved entry requirements before any
            # preview emission, including continuation-only leaf owners.
            for function in functions:
                FunctionEmitter(resolver,function,census,registry,contract).discover()
            resolver.private_frame_owners.clear()
            for function in functions:local_subroutine_targets(resolver,function)
            source_dir=output.with_suffix('.sources')/name
            source_dir.mkdir(parents=True,exist_ok=False)
            for function in functions:
                old_text=original_texts[function.function_id]
                own_calls=any(entry_owners.get(target)==function.function_id
                    for target in re.findall(r'^bl (sr_f_[0-9a-f]+)$',old_text,re.M))
                if (function.function_id not in declared and
                        function.ordinal not in resolver.private_frame_owners and not own_calls):continue
                emitted=FunctionEmitter(resolver,function,census,registry,contract).emit()
                previews[function.function_id]=emitted.text
                (source_dir/(emitted.symbol+'.s')).write_text(emitted.text)
            counts['previewed_owners']+=len(previews)
        bodies = {}
        references = {}
        for owner, entry in primary.items():
            text = previews.get(owner)
            if text is None:text = original_texts[owner]
            bodies[owner] = dict(
                private_records='.Lsr_local_call_return_' in text,
                private_returns='.Lsr_local_return_scan_' in text,
                root_sp='str w27, [x29, #20]' in text,
                local_wrapper_calls=tuple(target for target in re.findall(r'^bl (sr_f_[0-9a-f]+)$',text,re.M)
                    if entry_owners.get(target)==owner and entries_by_symbol[target]['kind']=='call_target_entry'),
                continuations=tuple(re.findall(r'^b (sr_fc_[0-9a-f]+)$',text,re.M)))
            references[owner] = set(re.findall(r'^(?:bl|b) (sr_f_[0-9a-f]+|sr_fc_[0-9a-f]+)$',text,re.M))
        # Examine every translated caller, so runtime helpers reached from an
        # ordinary named function remain inside the audit too.
        for owner, body in bodies.items():
            shared = {entry_owners.get(target)
                      for target in body['continuations']}
            shared.discard(None)
            shared.discard(owner)
            reasons = []
            paths=helper_continuation_paths(resolver,by_id[owner],
                [entries_by_symbol[target]['rva'] for target in body['local_wrapper_calls']])
            if paths['shared_exits']:
                reasons.append('local_wrapper_call_with_cross_owner_continuation')
            if paths['unknown_exits']:
                reasons.append('local_wrapper_unresolved_source_path')
            if body['private_records'] and not body['root_sp']:
                reasons.append('private_activation_missing_root_sp')
            if any(bodies[target]['private_returns'] for target in shared) and body['local_wrapper_calls']:
                reasons.append('shared_private_epilogue_with_ordinary_inner_frame')
            runtime = owner in declared
            reaches_runtime = any(entry_owners.get(target) in declared
                                  for target in references[owner])
            if runtime or reaches_runtime or reasons:
                counts['audited_owners'] += 1
                counts['runtime_owners_with_local_calls'] += runtime and packets[owner]['local_calls']>0
                counts['runtime_owners_with_shared_continuations'] += runtime and bool(shared)
                counts.update(reasons)
                rows.append(dict(library=name, function_id=owner, symbol=packets[owner]['symbol'],
                    runtime_owner=runtime, local_calls=packets[owner]['local_calls'],
                    shared_owners=sorted(shared), helper_paths=paths,reasons=reasons))
    issues = [row for row in rows if row['reasons']]
    runtime_issues=[row for row in issues if row['runtime_owner']]
    report = dict(schema='sr-runtime-helper-audit-v1', decision='BLOCKED' if issues else 'READY',
                  runtime_helper_decision='BLOCKED' if runtime_issues else 'READY',
                  runtime_helper_findings=len(runtime_issues),
                  scope='compiler_preview_not_execution_qualification' if preview_compiler else
                        'static_contract_audit_not_execution_qualification', counts=dict(counts),
                  issues=issues, owners=rows, exact_pcs_promoted=0)
    write_json(output,report)
    reporter.report(phase='runtime helper audit '+report['decision'], progress=100)
    print('runtime-helper-audit=%s runtime_owners=%d audited_owners=%d issues=%d promotion=0' % (
        report['decision'], counts['translated_runtime_owners'], counts['audited_owners'],len(issues)))
    for reason,count in sorted(counts.items()):
        if 'frame' in reason or 'activation' in reason or 'continuation' in reason:
            print('%s=%d' % (reason,count))
    for row in issues[:12]:
        print('%s %s: %s' % (row['library'],row['symbol'],','.join(row['reasons'])))


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--qualification-root',type=Path,required=True)
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--preview-compiler',action='store_true',
                        help='audit freshly generated source without altering any run artifacts')
    args=parser.parse_args()
    audit(args.qualification_root,args.output,args.preview_compiler)


if __name__=='__main__':main()

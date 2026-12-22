#!/usr/bin/env python3
"""Recheck one rejected owner using direct entries proved by owned source bytes.

Diagnostic only. Immutable packets and rejected records are never rewritten.
"""
import argparse
from collections import Counter
from pathlib import Path

from armport.errors import InputError
from armport.extract import _merge_discovered_targets
from armport.extract_decode import _decode_reachable
from armport.extract_elf import (
    _arm_architecture_contract, _collect_address_relocations, collect_plt_symbols,
    _collect_relocations, _collect_symbols, _executable_sections, _load_dependencies,
)
from armport.extract_instructions import _a32_immediate_control_target
from armport.extract_idioms import _a32_pc_to_lr_call_predecessor
from armport.extract_models import _Symbol, _Entry, _DiscoveredTarget
from armport.io import read_json, read_jsonl, sha256_file, write_json
from armport.progress_reporting import ProgressReporter


def audit(scan, entry, source=None):
    inventory = read_json(scan/'module_inventory.json')
    source = source or Path(inventory['input'])
    if sha256_file(source) != inventory['input_sha256']:
        raise InputError('DIRECT_ENTRY_AUDIT: source identity differs')
    cs, arm, (elf_type, symbols_type, relocation_type) = _load_dependencies()
    with source.open('rb') as handle:
        elf = elf_type(handle)
        matches = []
        for record in read_jsonl(scan/'rejected_decode.jsonl.gz'):
            boundary = (record.get('entry_evidence') or {}).get('boundary') or {}
            if 'section_index' in boundary:
                section = elf.get_section(boundary['section_index'])
                if int(section['sh_addr'])+boundary['section_offset'] == entry:
                    matches.append(record)
        if len(matches) != 1 or matches[0]['module_id'] != inventory['module_id']:
            raise InputError('DIRECT_ENTRY_AUDIT: unique frozen owner required')
        original = matches[0]
        evidence = original['entry_evidence']
        boundary = evidence['boundary']
        mode = evidence['entry_mode']
        if mode not in ('arm', 'thumb'):
            raise InputError('DIRECT_ENTRY_AUDIT: independent original entry ISA required')
        owner = _Symbol(original['symbol'],boundary['section_index'],entry,boundary['size'],
            mode=='thumb',False,seed_sources=tuple(evidence['identity']['seed_sources']),
            boundary_source=boundary['source'],unwind=evidence.get('unwind'))
        decoder = cs.Cs(cs.CS_ARCH_ARM,cs.CS_MODE_ARM)
        decoder.detail = True
        targets, incoming = set(), Counter()
        section_bytes = {}
        for packet in read_jsonl(scan/'functions.jsonl.gz'):
            if packet['module_id'] != inventory['module_id']:
                raise InputError('DIRECT_ENTRY_AUDIT: packet module differs')
            if packet['source_isa'] != 'arm':
                continue
            location = packet['extraction_evidence']['boundary']
            index = location['section_index']
            if index not in section_bytes:
                section = elf.get_section(index)
                section_bytes[index] = (int(section['sh_addr']),section.data())
            base, data = section_bytes[index]
            start = base+location['section_offset']
            owned = {i['offset'] for i in packet['instructions'] if i['size']==4}
            for instruction in packet['instructions']:
                if instruction['mnemonic'] != 'b' or instruction['size'] != 4:
                    continue
                offset = instruction['offset']
                address = start+offset
                raw = data[location['section_offset']+offset:location['section_offset']+offset+4]
                target = _a32_immediate_control_target(raw,address)
                if target is None or target[1] or not entry < target[0] < entry+owner.size:
                    continue
                decoded = next(decoder.disasm(raw,address),None)
                if decoded is None or decoded.mnemonic != 'b':
                    raise InputError('DIRECT_ENTRY_AUDIT: packet branch differs from source')
                kind, proof = 'existing_entry_state', 'direct_branch_state'
                if offset-4 in owned and offset+4 in owned:
                    previous = next(decoder.disasm(data[location['section_offset']+offset-4:
                        location['section_offset']+offset],address-4),None)
                    entries = [_Entry(address-4,4,'instruction','arm',previous),
                               _Entry(address,4,'instruction','arm',decoded)]
                    if _a32_pc_to_lr_call_predecessor(entries=entries,branch_address=address,arm_const=arm) is not None:
                        kind = 'legacy_call_candidate'
                        proof = 'a32_mov_lr_pc_direct_call' if previous.mnemonic=='mov' else 'a32_pc_to_lr_direct_call'
                targets.add(_DiscoveredTarget(owner.section_index,target[0],False,proof,kind))
                incoming[proof] += 1
        candidates = {(owner.section_index,owner.address):owner}
        changed, issues = _merge_discovered_targets(elf=elf,candidates=candidates,targets=targets)
        if issues:
            raise InputError('DIRECT_ENTRY_AUDIT: incoming entry evidence conflicts')
        _, _, mappings, names = _collect_symbols(elf,symbols_type)
        decoded = _decode_reachable(elf=elf,symbol=owner,
            mappings=mappings.get(owner.section_index,[]),
            relocations=_collect_relocations(elf,relocation_type,symbols_type).get(owner.section_index,{}),
            address_relocations=_collect_address_relocations(elf,relocation_type,symbols_type),
            address_names=names,capstone=cs,arm_const=arm,executable_sections=_executable_sections(elf),
            symbol_by_address={**names,**collect_plt_symbols(elf,relocation_type,symbols_type)},
            architecture=_arm_architecture_contract(elf))
        return dict(scope='read_only_direct_entry_audit',decision='PASS' if decoded.error is None else 'STOP',
            exact_pcs_promoted=0,entry=entry,original_reason=original['reason'],current_error=decoded.error,
            incoming=dict(incoming),entries=len(owner.alternate_entries),
            instructions=sum(item.kind=='instruction' for item in decoded.entries),
            regions=decoded.evidence.get('regions',[]))


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--scan',type=Path,required=True)
    parser.add_argument('--entry',type=lambda value:int(value,0),required=True)
    parser.add_argument('--source',type=Path)
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    if args.output.exists():
        raise InputError('DIRECT_ENTRY_AUDIT: output exists')
    reporter=ProgressReporter(script_name='sr-direct-entry-audit')
    reporter.report(stage='direct entry audit',phase='bind source and incoming entries',progress=0)
    result=audit(args.scan,args.entry,args.source)
    write_json(args.output,result)
    reporter.report(stage='direct entry audit',phase=result['decision'],progress=100)
    print('direct_entry_audit=%s entries=%d instructions=%d promoted=0 error=%s' %
        (result['decision'],result['entries'],result['instructions'],result['current_error']))


if __name__=='__main__':
    main()

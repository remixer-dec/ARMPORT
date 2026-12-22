#!/usr/bin/env python3
"""Reproduce one frozen extraction rejection with the current source decoder.

The original rejection must already prove the exact entry's ISA and boundary.
This diagnostic never appends packets, regenerates ownership or promotes PCs.
"""
import argparse
from pathlib import Path

from armport.errors import InputError
from armport.extract_decode import _decode_reachable
from armport.extract_elf import (
    _arm_architecture_contract, _collect_address_relocations, collect_plt_symbols,
    _collect_relocations, _collect_symbols, _executable_sections, _load_dependencies,
)
from armport.extract_models import _Symbol, _EntryPoint
from armport.io import read_json, read_jsonl, sha256_file, write_json
from armport.progress_reporting import ProgressReporter


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--scan', type=Path, required=True)
    parser.add_argument('--entry', type=lambda s: int(s, 0), required=True)
    parser.add_argument('--source', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    reporter = ProgressReporter(script_name='sr-rejected-entry-probe')
    reporter.report(phase='validate original source rejection', progress=0)
    inventory = read_json(args.scan / 'module_inventory.json')
    source = args.source or Path(inventory['input'])
    if args.output.exists() or sha256_file(source) != inventory['input_sha256']:
        raise InputError('REJECTED_ENTRY_PROBE: output exists or source identity differs')
    cs, arm, types = _load_dependencies()
    elf_type, symbols_type, relocation_type = types
    with source.open('rb') as handle:
        elf = elf_type(handle)
        matches = []
        for record in read_jsonl(args.scan / 'rejected_decode.jsonl.gz'):
            evidence = record.get('entry_evidence') or {}
            boundary = evidence.get('boundary') or {}
            if 'section_index' not in boundary:
                continue
            section = elf.get_section(boundary['section_index'])
            if int(section['sh_addr']) + int(boundary['section_offset']) == args.entry:
                matches.append(record)
        if len(matches) != 1 or matches[0]['module_id'] != inventory['module_id']:
            raise InputError('REJECTED_ENTRY_PROBE: no unique source-bound rejected entry')
        record = matches[0]
        evidence = record['entry_evidence']
        proof = evidence.get('entry_mode_proof') or {}
        identity = evidence.get('identity') or {}
        mode = proof.get('selected_mode')
        if (mode not in ('arm', 'thumb') or evidence['entry_mode'] != mode
                or proof.get('decoder_used_to_choose_mode') is not False
                or not proof.get('entries')
                or not identity.get('seed_sources') or not identity.get('kind')
                or not any(e.get('sources') or e.get('state_proofs') for e in proof.get('entries', []))):
            raise InputError('REJECTED_ENTRY_PROBE: independent original ISA evidence required')
        boundary = evidence['boundary']
        symbol = _Symbol(record['symbol'], boundary['section_index'], args.entry,
            boundary['size'], mode == 'thumb', False,
            identity_source=identity['kind'], boundary_source=boundary['source'],
            seed_sources=tuple(identity['seed_sources']), unwind=evidence.get('unwind'),
            section_offset=boundary['section_offset'])
        entries = []
        for entry in (evidence.get('ownership') or {}).get('entries', ()):
            if entry['kind'] == 'primary_function_entry':
                continue
            offset = entry['offset']
            if (type(offset) is not int or not 0 < offset < symbol.size
                    or entry.get('mode') not in ('arm', 'thumb')
                    or entry.get('isa_state_proofs')):
                raise InputError('REJECTED_ENTRY_PROBE: unsupported frozen alternate entry')
            entries.append(_EntryPoint(args.entry + offset, entry['mode'] == 'thumb',
                entry['name'], entry['exported'], tuple(entry['seed_sources']), entry['kind']))
        symbol.alternate_entries = tuple(entries)
        _, _, mappings, names = _collect_symbols(elf, symbols_type)
        known_names = {**names, **collect_plt_symbols(elf, relocation_type, symbols_type)}
        reporter.report(phase='decode original exact extent and ISA', progress=50)
        decoded = _decode_reachable(elf=elf, symbol=symbol,
            mappings=mappings.get(symbol.section_index, []),
            relocations=_collect_relocations(elf, relocation_type, symbols_type).get(symbol.section_index, {}),
            address_relocations=_collect_address_relocations(elf, relocation_type, symbols_type),
            address_names=names, capstone=cs, arm_const=arm,
            executable_sections=_executable_sections(elf), symbol_by_address=known_names,
            architecture=_arm_architecture_contract(elf))
    idioms = decoded.evidence.get('direct_call_idioms', [])
    count = sum(e.kind == 'instruction' for e in decoded.entries)
    passed = decoded.error is None
    write_json(args.output, dict(decision='PASS' if passed else 'REPRODUCED',
        entry=args.entry, original_reason=record['reason'], current_error=decoded.error,
        original_entry_mode_proof=proof, boundary=boundary, instructions=count,
        direct_call_idioms=idioms, regions=decoded.evidence.get('regions', []),
        control_exit_summary=decoded.evidence.get('control_exit_summary'),
        scope='read_only_source_rejection_diagnostic', exact_pc_promotion='UNMEASURED'))
    reporter.report(phase='diagnostic complete', progress=100)
    print(f'rejected_entry={"PASS" if passed else "REPRODUCED"} entry={args.entry:#x} '
          f'mode={mode} instructions={count} call_idioms={len(idioms)} error={decoded.error}')


if __name__ == '__main__':
    main()

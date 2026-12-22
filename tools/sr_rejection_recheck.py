#!/usr/bin/env python3
"""Recheck frozen rejected extents; diagnostics never promote source PCs."""
import argparse
from collections import Counter
from pathlib import Path
import time

from armport.extract import (
    _linked_compact_unwind_words, _recover_ehabi_a32_stack_frame_states,
    _apply_external_isa_state_evidence, _apply_runtime_layout_evidence,
)
from armport.extract_decode import _decode_reachable
from armport.extract_elf import (
    _arm_architecture_contract, _collect_address_relocations, collect_plt_symbols,
    _collect_relocations, _collect_symbols, _executable_sections, _load_dependencies,
)
from armport.extract_function import _attach_landing_pads
from armport.extract_models import _Symbol, _EntryPoint
from armport.extract_elf import sized_interior_entry_index, _collect_exidx_seeds
from armport.extract_runtime import validate_runtime_matches
from armport.extract_unwind_frames import linked_compact_unwind_programs
from armport.io import read_json, read_jsonl, sha256_file, write_json
from armport.progress_reporting import ProgressReporter


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--survey', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--runtime-reference', type=Path, nargs=2, metavar=('ARCHIVE', 'MATCHES'))
    args = parser.parse_args()
    inventory = read_json(args.survey / 'module_inventory.json')
    source = Path(inventory['input'])
    if args.output.exists() or sha256_file(source) != inventory['input_sha256']:
        parser.error('fresh output and unchanged source required')
    reporter = ProgressReporter(script_name='sr-rejection-recheck')
    reporter.report(phase='index frozen source rejections', progress=0)
    cs, arm, (elf_type, symbols_type, relocation_type) = _load_dependencies()
    with source.open('rb') as stream:
        elf = elf_type(stream)
        sized, zero, mappings, names = _collect_symbols(elf, symbols_type)
        known_names = {**names, **collect_plt_symbols(elf, relocation_type, symbols_type)}
        sections = _executable_sections(elf)
        words = _linked_compact_unwind_words(elf, sections)
        programs = linked_compact_unwind_programs(elf, sections)
        relocations = _collect_relocations(elf, relocation_type, symbols_type)
        addresses = _collect_address_relocations(elf, relocation_type, symbols_type)
        architecture = _arm_architecture_contract(elf)
        # Recheck callers with the final source-survey fixpoint, including
        # proved nonreturning cleanup/rethrow helpers. Without it an LSDA
        # path falsely falls through those calls into trailing literal data.
        known_noreturn = set()
        for packet in read_jsonl(args.survey / 'functions.jsonl.gz'):
            evidence = packet['extraction_evidence']
            exits = evidence.get('control_exit_summary', {})
            boundary = evidence['boundary']
            address = (int(elf.get_section(int(boundary['section_index']))['sh_addr'])
                       + int(boundary['section_offset']))
            if exits.get('proved_noreturn'):
                known_noreturn.add(address)
            known_noreturn.update(address + int(offset)
                for offset in exits.get('local_noreturn_entry_offsets', ()))
        records = list(read_jsonl(args.survey / 'rejected_decode.jsonl.gz'))
        candidates = {(s.section_index, s.address): s for s in [*zero, *sized]}
        symbols = []
        for record in records:
            evidence = record['entry_evidence']
            boundary, identity = evidence['boundary'], evidence['identity']
            si = int(boundary['section_index'])
            address = int(elf.get_section(si)['sh_addr']) + boundary['section_offset']
            symbol = _Symbol(record['symbol'], si, address, boundary['size'],
                {'arm': False, 'thumb': True}.get(evidence.get('entry_mode')), False,
                identity_source=identity['kind'], boundary_source=boundary['source'],
                seed_sources=tuple(identity['seed_sources']), unwind=evidence.get('unwind'),
                state_conflicts=tuple(evidence.get('state_conflicts', ())),
                section_offset=boundary['section_offset'])
            points = []
            for entry in (evidence.get('ownership') or {}).get('entries', ()):
                if entry['kind'] == 'primary_function_entry':
                    continue
                if entry.get('isa_state_proofs'):
                    parser.error('external entry proofs require a full source survey')
                offset = int(entry['offset'])
                if not 0 < offset < symbol.size:
                    parser.error('frozen alternate entry is outside its owner')
                points.append(_EntryPoint(address + offset,
                    {'arm': False, 'thumb': True}.get(entry.get('mode')),
                    entry['name'], bool(entry['exported']), tuple(entry['seed_sources']), entry['kind']))
            symbol.alternate_entries = tuple(points)
            symbols.append(symbol)
            candidates[(si, address)] = symbol
        if args.runtime_reference:
            reporter.report(phase='validate runtime bytes and relocations', progress=0)
            proofs, _ = validate_runtime_matches(elf, *args.runtime_reference)
            _apply_runtime_layout_evidence(candidates, proofs)
            _apply_external_isa_state_evidence(candidates, proofs)
            seeds, issues = _collect_exidx_seeds(elf, relocation_type, symbols_type, mappings)
            if issues:
                parser.error('source exception-table boundaries are invalid')
            for seed in seeds:
                candidate = candidates.get((seed.section_index, seed.address))
                if candidate is not None and candidate.unwind is None:
                    candidate.unwind = seed.unwind
            pad_errors = []
            _attach_landing_pads(source, candidates, seeds, pad_errors, inventory['module_id'])
            if pad_errors:
                parser.error('source landing-pad analysis failed')
        _recover_ehabi_a32_stack_frame_states(elf=elf, candidates=candidates, ranged=symbols,
            compact_unwind_words=words, compact_unwind_programs=programs,
            address_relocations=addresses, known_control_names=known_names)
        interior_index = sized_interior_entry_index(sized, symbols)
        for symbol in symbols:
            symbol.interior_entries = interior_index.get((symbol.section_index, symbol.address), ())
        rows, counts, last_report = [], Counter(), -float('inf')
        for ordinal, (record, symbol) in enumerate(zip(records, symbols)):
            if time.monotonic() - last_report >= 2:
                reporter.report(phase='recheck exact rejected extents', progress=100 * ordinal / len(records))
                last_report = time.monotonic()
            decoded = _decode_reachable(elf=elf, symbol=symbol,
                mappings=mappings.get(symbol.section_index, []),
                relocations=relocations.get(symbol.section_index, {}), address_relocations=addresses,
                address_names=names, capstone=cs, arm_const=arm, executable_sections=sections,
                symbol_by_address=known_names, architecture=architecture,
                known_noreturn_addresses=known_noreturn)
            error = decoded.error
            counts[error or 'DECODED'] += 1
            rows.append(dict(address=symbol.address, boundary=record['entry_evidence']['boundary'],
                original_reason=record['reason'], current_error=error, mode=symbol.thumb,
                evidence=decoded.evidence))
    write_json(args.output, dict(scope='read_only_source_rejection_diagnostic',
        source=str(source), source_sha256=inventory['input_sha256'], survey=str(args.survey.resolve()),
        exact_pc_promotion='UNMEASURED', reason_counts=dict(counts), records=rows))
    reporter.report(phase='diagnostic complete', progress=100)
    print(f'rechecked={len(rows)} decoded={counts["DECODED"]} unresolved={len(rows)-counts["DECODED"]}')
    for reason, count in counts.most_common(12):
        print(f'{count:4} {reason}')


if __name__ == '__main__':
    main()

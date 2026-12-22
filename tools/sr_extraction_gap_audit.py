#!/usr/bin/env python3
"""Classify a frozen survey's extraction gaps without changing its packets."""
import argparse
from bisect import bisect_right
from collections import Counter
from pathlib import Path
import time

from elftools.elf.sections import SymbolTableSection
from elftools.elf.relocation import RelocationSection

from armport.elf_index import IndexedELFFile
from armport.extract import _linked_compact_unwind_words
from armport.extract_elf import (
    _arm_architecture_contract, _collect_symbols, _executable_sections,
    _collect_address_relocations, collect_plt_symbols,
)
from armport.extract_frames import compact_core_frame, a32_stack_frame_matches
from armport.extract_unwind_frames import (linked_compact_unwind_programs,
    compact_unwind_layout, a32_unwind_layout_matches)
from armport.extract_control_facts import a32_control_facts
from armport.io import read_json, read_jsonl, sha256_file, write_json
from armport.workflow_progress import WorkflowProgress


def reason_class(reason):
    if reason.startswith('entry ISA state'):
        return 'ISA_STATE_UNPROVEN'
    if reason.startswith('reachable control flow enters embedded data'):
        return 'CONTROL_DATA_CONFLICT'
    if reason.startswith('decoder stopped'):
        return 'REACHABLE_DECODE_STOP'
    if reason.startswith('decoder consumed'):
        return 'UNEXPLAINED_EXTENT'
    if 'indirect control flow' in reason:
        return 'UNRESOLVED_INDIRECT_CONTROL'
    return 'OTHER'


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--survey', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists():
        parser.error('fresh output directory required')
    inventory = read_json(args.survey / 'module_inventory.json')
    source = Path(inventory['input'])
    if sha256_file(source) != inventory['input_sha256']:
        parser.error('source differs from the frozen survey')
    args.output.mkdir(parents=True)
    workflow = WorkflowProgress(args.output / 'progress.json', campaign='extraction gap audit',
        stages=('index', 'classify'), eta_scope='phase')
    with source.open('rb') as stream:
        elf = IndexedELFFile(stream)
        with workflow.stage('index'):
            workflow.reporter.report(phase='index source evidence and ownership', progress=0)
            _arm_architecture_contract(elf)
            sized, zero_sized, _, names = _collect_symbols(elf, SymbolTableSection)
            names.update(collect_plt_symbols(elf, RelocationSection, SymbolTableSection))
            relocations = _collect_address_relocations(elf, RelocationSection, SymbolTableSection)
            known_states = {s.address: s.thumb for s in [*sized, *zero_sized]
                if s.thumb is not None and not s.state_conflicts}
            words = _linked_compact_unwind_words(elf, _executable_sections(elf))
            programs = linked_compact_unwind_programs(elf, _executable_sections(elf))
            rejected_path = args.survey / 'rejected_decode.jsonl.gz'
            if not rejected_path.exists():
                rejected_path = args.survey / 'rejected_decode.jsonl'
            rejected = list(read_jsonl(rejected_path))
            ownership = read_json(args.survey / 'executable-ownership.json')
            regions = {}
            for section in ownership['sections']:
                rows = section['regions']
                regions[section['section_index']] = ([int(r['offset']) for r in rows], rows)
            for record in rejected:
                evidence = record.get('entry_evidence') or {}
                boundary = evidence.get('boundary') or {}
                if 'section_index' not in boundary or evidence.get('entry_mode') not in ('arm', 'thumb'):
                    continue
                section = elf.get_section(boundary['section_index'])
                address = int(section['sh_addr']) + boundary['section_offset']
                known_states[address] = evidence['entry_mode'] == 'thumb'
        with workflow.stage('classify'):
            rows, reasons, dispositions, state_gaps = [], Counter(), Counter(), Counter()
            last_report = -float('inf')
            for ordinal, record in enumerate(rejected):
                if time.monotonic() - last_report >= 2:
                    workflow.reporter.report(phase='classify rejected source extents',
                        progress=100 * ordinal / max(1, len(rejected)), cpus_active=1)
                    last_report = time.monotonic()
                evidence = record.get('entry_evidence') or {}
                boundary = evidence.get('boundary') or {}
                kind = reason_class(record['reason'])
                reasons[kind] += 1
                row = dict(reason_class=kind, reason=record['reason'], boundary=boundary,
                    label='EHABI entry' if (evidence.get('identity') or {}).get('kind') == 'hidden'
                    else record.get('symbol'), disposition='UNRESOLVED')
                if 'section_index' in boundary:
                    si, low, size = (int(boundary[k]) for k in ('section_index', 'section_offset', 'size'))
                    section = elf.get_section(si)
                    address = int(section['sh_addr']) + low
                    row['address'] = address
                    starts, intervals = regions.get(si, ([], []))
                    overlaps = Counter()
                    cursor = max(0, bisect_right(starts, low) - 1)
                    while cursor < len(intervals) and intervals[cursor]['offset'] < low + size:
                        region = intervals[cursor]
                        overlap = min(low + size, region['offset'] + region['size']) - max(low, region['offset'])
                        if overlap > 0:
                            overlaps[region['classification']] += overlap
                        cursor += 1
                    row['byte_categories'] = dict(overlaps)
                    if overlaps and not any(overlaps[k] for k in ('rejected_bytes', 'unowned_bytes',
                            'ambiguous_bytes', 'deferred_unreachable_bytes', 'sr_unowned_a32_bytes')):
                        row['disposition'] = 'ALREADY_ACCOUNTED'
                    if kind == 'ISA_STATE_UNPROVEN':
                        word = words.get((si, address))
                        frame = None if word is None else compact_core_frame(word)
                        operations = programs.get((si, address))
                        layout = None if operations is None else compact_unwind_layout(operations)
                        row['supported_compact_core_frame'] = frame is not None
                        row['supported_unwind_layout'] = layout is not None
                        state_gap = ('NO_SUPPORTED_COMPACT_UNWIND' if operations is None else
                            'UNSUPPORTED_COMPACT_UNWIND' if frame is None and layout is None else
                            'UNWIND_FRAME_CORRESPONDENCE_UNPROVED')
                        if frame is not None or layout is not None:
                            body = section.data()[low:low + size]
                            matcher, description = (a32_stack_frame_matches, frame) if frame is not None else (
                                a32_unwind_layout_matches, layout)
                            matched = matcher(body, address, description, known_states)
                            if not matched:
                                facts = a32_control_facts(body, address, relocations, names=names)
                                matched = facts is not None and matcher(body, address, description, known_states, facts)
                            if matched:
                                row['frame_correspondence_proved'] = True
                                if row['disposition'] != 'ALREADY_ACCOUNTED':
                                    row['disposition'] = 'A32_FRAME_PROVED_REQUIRES_EXTRACTION'
                                known_states[address] = False
                                state_gap = None
                        if state_gap and row['disposition'] != 'ALREADY_ACCOUNTED':
                            row['state_evidence_gap'] = state_gap
                            state_gaps[state_gap] += 1
                dispositions[row['disposition']] += 1
                rows.append(row)
            summary = dict(schema='armport_extraction_gap_audit_v1', decision='CLASSIFIED',
                source=str(source), source_sha256=inventory['input_sha256'],
                survey=str(args.survey.resolve()), rejection_records=len(rows),
                reason_counts=dict(reasons), disposition_counts=dict(dispositions),
                state_evidence_gap_counts=dict(state_gaps),
                executable_bytes=ownership['denominator'], records=rows,
                exact_pc_promotion='UNMEASURED')
            write_json(args.output / 'gap-audit.json', summary)
            print(f'gap_audit=CLASSIFIED rejected={len(rows)} ' +
                ' '.join(f'{k}={n}' for k, n in sorted(dispositions.items())))
            print('reasons: ' + ', '.join(f'{k}={n}' for k, n in reasons.most_common()))


if __name__ == '__main__':
    main()

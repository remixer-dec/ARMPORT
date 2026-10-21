#!/usr/bin/env python3
"""Attribute a retained baseline PC profile to newly deferred FP commits."""
import argparse
from bisect import bisect_left
import csv
import re
from collections import defaultdict
from itertools import chain, pairwise
from pathlib import Path

from elftools.elf.elffile import ELFFile

from armport.io import read_jsonl
from armport.progress_reporting import ProgressReporter


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--baseline', type=Path, required=True)
    parser.add_argument('--candidate', type=Path, required=True)
    parser.add_argument('--baseline-elf', type=Path, required=True)
    parser.add_argument('--profile', type=Path, required=True)
    parser.add_argument('--thread-label', default='game', help='human label for the captured thread')
    parser.add_argument('--source-symbols', type=Path,
                        help='show the remaining FPSR opportunity in the hottest source functions')
    parser.add_argument('--census', type=Path,
                        help='attribute remaining FPSR weight to source operations and following barriers')
    parser.add_argument('--limit', type=int, default=12)
    args = parser.parse_args()
    reporter = ProgressReporter(script_name='sr-fp-retained-profile')
    reporter.report(stage='FP retained-profile audit', phase='bind-baseline', progress=0)
    text = args.profile.read_text()
    total = int(re.search(r'^Event count: (\d+)', text, re.M)[1])
    weights = {int(address, 16): int(weight) for weight, address in re.findall(
        r'^\s*(\d+)\s+\S*/libMBExpMobile\.so\s+(0x[0-9a-f]+)\s*$', text, re.M)}
    with args.baseline_elf.open('rb') as stream:
        elf = ELFFile(stream)
        symbols = {symbol.name: (int(symbol['st_value']), int(symbol['st_size']))
                   for symbol in elf.get_section_by_name('.symtab').iter_symbols()
                   if symbol.name.startswith('sr_f_')}
        sections = [(int(section['sh_addr']), section.data())
                    for section in elf.iter_sections()
                    if int(section['sh_flags']) & 4 and section['sh_type'] == 'SHT_PROGBITS']
    wanted = {(row['function'], row['rva'])
              for row in read_jsonl(args.candidate/'sr-map.jsonl.gz')
              if 'fp_status_batch' in row}
    entries = {row['function']: row['symbol']
               for row in read_jsonl(args.baseline/'entries.jsonl')
               if row['kind'] == 'primary_function_entry'}
    deferred_weight = deferred_sites = 0
    deferred_by_function = defaultdict(int)
    deferred_count_by_function = defaultdict(int)
    matched = set()
    forms = {}
    if args.census:
        forms = {(row['instance_key']['isa'], row['instance_key']['encoding'],
                  row['instance_key'].get('it_cond')):
                 row['form_key']['base_mnemonic'] for row in read_jsonl(args.census)}
    remaining_weight = defaultdict(int)
    remaining_count = defaultdict(int)
    rows = chain(read_jsonl(args.baseline/'sr-map.jsonl.gz'), (None,))
    for ordinal, (row, following) in enumerate(pairwise(rows), 1):
        if ordinal % 32768 == 0:
            reporter.report(stage='FP retained-profile audit', phase='source-boundaries',
                            items_completed=ordinal)
        key = (row['function'], row['rva'])
        if key not in wanted and not args.census:
            continue
        base = symbols[entries[row['function']]][0]
        start, end = base + row['host_start'], base + row['host_end']
        section_start, data = next((address, data) for address, data in sections
                                  if address <= start < end <= address + len(data))
        code = data[start-section_start:end-section_start]
        offsets = [offset for offset in range(0, len(code), 4)
                   if code[offset:offset+4] == bytes.fromhex('2b443bd5')]
        if key not in wanted:
            if not offsets:
                continue
            mnemonic = forms.get((row['isa'], row['encoding'], row.get('it_cond')), 'unknown')
            if following is None or following['function'] != row['function']:
                barrier = 'function-end'
            elif following['transfer'] not in {'template', 'elided'}:
                barrier = 'control-or-runtime'
            else:
                next_op = forms.get((following['isa'], following['encoding'], following.get('it_cond')), 'unknown')
                if next_op in {'vldr', 'vstr', 'vpush', 'vpop', 'vldmia', 'vstmia'}:
                    barrier = 'FP-memory'
                elif next_op.startswith(('ldr', 'str', 'ldm', 'stm', 'push', 'pop')):
                    barrier = 'integer-memory'
                elif next_op in {'vcmp', 'vcmpe'}:
                    barrier = 'FP-compare'
                elif next_op in {'vmrs', 'vmsr'}:
                    barrier = 'FPSCR-observer'
                elif next_op.startswith('v'):
                    barrier = 'other-FP'
                else:
                    barrier = 'integer-or-entry'
            category = mnemonic, barrier
            remaining_weight[category] += sum(weights.get(start + offset, 0) for offset in offsets)
            remaining_count[category] += len(offsets)
            continue
        if len(offsets) != 1:
            raise SystemExit('profile_binding=STOP reason=baseline_status_range_differs')
        weight = weights.get(start + offsets[0], 0)
        deferred_weight += weight
        deferred_by_function[row['function']] += weight
        deferred_count_by_function[row['function']] += 1
        deferred_sites += 1
        matched.add(key)
    if matched != wanted:
        raise SystemExit('profile_binding=STOP reason=source_range_set_differs')
    print('baseline_opportunity thread=%s deferred_commits=%d thread_sample_weight=%.2f%% '
          'measured_speedup=NOT_RUN' % (args.thread_label, deferred_sites, 100 * deferred_weight / total))
    if args.census:
        print('Remaining FPSR sites grouped by source operation and following boundary (baseline weights).')
        for category in sorted(remaining_weight, key=lambda item: (-remaining_weight[item], item))[:args.limit]:
            print('remaining_fpsr op=%s next=%s sites=%d thread_weight=%.2f%%' % (
                *category, remaining_count[category], 100 * remaining_weight[category] / total))
    if args.source_symbols:
        with args.source_symbols.open() as stream:
            names = {int(row['rva#'], 16): row['demangled#']
                     for row in csv.DictReader(stream, delimiter='\t') if row['rva#'] != '0x0'}
        addresses = sorted(weights)
        rows = []
        for function, symbol in entries.items():
            start, size = symbols[symbol]
            stop = start + size
            function_weight = sum(weights[address] for address in addresses[
                bisect_left(addresses, start):bisect_left(addresses, stop)])
            if not function_weight:
                continue
            section_start, data = next((address, data) for address, data in sections
                                      if address <= start < stop <= address + len(data))
            code = data[start-section_start:stop-section_start]
            sites = [start + offset for offset in range(0, len(code), 4)
                     if code[offset:offset+4] == bytes.fromhex('2b443bd5')]
            status_weight = sum(weights.get(address, 0) for address in sites)
            deferred = deferred_by_function[function]
            rva = int(symbol.removeprefix('sr_f_'), 16) - 0x10000000
            rows.append((function_weight, names.get(rva, symbol), status_weight,
                         deferred, len(sites), deferred_count_by_function[function]))
        print('All percentages below use the complete captured %s-thread sample weight.' % args.thread_label)
        print('| Source function | Total % | Remaining FPSR % | Deferred FPSR % | FPSR sites remaining/total |')
        print('| --- | ---: | ---: | ---: | ---: |')
        for weight, name, status, deferred, sites, count in sorted(rows, reverse=True)[:args.limit]:
            print('| %s | %.2f | %.2f | %.2f | %d/%d |' % (
                name, weight*100/total, (status-deferred)*100/total,
                deferred*100/total, sites-count, sites))
    reporter.report(stage='FP retained-profile audit', phase='PASS', progress=100)


if __name__ == '__main__':
    main()

#!/usr/bin/env python3
"""Explain ELF growth using file sections and optional streamed emission records.

Read-only diagnostics; no cache identity, qualification or runtime policy changes.
Print byte counts rather than hashes. Symbol lookup reads the ELF table directly
to avoid building pyelftools' full symbol-name index for large translated images.
"""
import argparse
from collections import Counter
import gzip
import json
from pathlib import Path
import struct

from elftools.elf.elffile import ELFFile


def elf_status_patterns(path):
    """Count the current ABI's complete, aligned byte sequences in .text.

    These are static occurrences, including cold copies. They say nothing
    about execution frequency or whether a lazy observer's branch is taken.
    Keep the specification independent of emitter eligibility metadata.
    """
    commit = struct.pack('<8I', 0xd53b442b, 0xb94001ec, 0x528013ed,
                         0x72a1000d, 0x0a0d016b, 0x0a2d018c,
                         0x2a0b018c, 0xb90001ec)
    observer = (struct.pack('<2I', 0xb9400deb, 0x3600014b)
                + commit + struct.pack('<I', 0xb9000dff))
    with path.open('rb') as handle:
        elf = ELFFile(handle)
        section = elf.get_section_by_name('.text')
        if elf['e_machine'] != 'EM_AARCH64' or not elf.little_endian or section is None:
            raise ValueError('STATUS_PATTERN_AARCH64_TEXT_REQUIRED')
        data = section.data()
        def occurrences(pattern):
            at, count = 0, 0
            while (at := data.find(pattern, at)) >= 0:
                count += (section['sh_addr'] + at) % 4 == 0
                at += len(pattern)
            return count
        observers = occurrences(observer)
        return dict(status_commit_sequences=occurrences(commit),
                    guarded_status_observer_sequences=observers,
                    guarded_status_observer_bytes=observers*len(observer))


def elf_sizes(path):
    with path.open('rb') as handle:
        elf = ELFFile(handle)
        sizes = Counter()
        for section in elf.iter_sections():
            if section['sh_type'] != 'SHT_NOBITS':
                sizes[section.name] += section['sh_size']
        sizes['file'] = path.stat().st_size
        sizes['other_file_bytes'] = sizes['file'] - sum(
            value for name, value in sizes.items() if name != 'file')
        symbols = elf.get_section_by_name('.symtab')
        wanted = {b'sr_library_tables_host_map', b'sr_library_tables_ranges'}
        found = {}
        if symbols is not None and elf.elfclass == 64 and elf.little_endian:
            strings = elf.get_section(symbols['sh_link']).data()
            for offset, _info, _other, _section, value, _size in struct.iter_unpack(
                    '<IBBHQQ', symbols.data()):
                if strings[offset:offset+17] != b'sr_library_tables':
                    continue
                name = strings[offset:strings.find(b'\0', offset)]
                if name in wanted:
                    found[name] = value
        if len(found) == len(wanted):
            span = found[b'sr_library_tables_ranges'] - found[b'sr_library_tables_host_map']
            if span < 0 or span % 8:
                raise ValueError('HOST_MAP_SPAN_INVALID')
            sizes['host_map_within_relro'] = span
        return sizes


def emission_sizes(path):
    counts = Counter()
    with gzip.open(path, 'rt', encoding='utf-8') as handle:
        for line in handle:
            row = json.loads(line)
            counts['pc_copies'] += 1
            counts['mapped_code_bytes'] += row['host_end'] - row['host_start']
            region = row.get('engine_region')
            rules = row.get('engine_lowering', {}).get('rules', ())
            if region:
                span = row['host_end'] - row['host_start']
                from armport.sr_engine_observation import cold_extent
                cold_low, cold_high = cold_extent(row)
                counts['region_pc_copies'] += 1
                counts['region_fast_bytes'] += span if region.get('outlined') else region['cold_offset']
                counts['retained_cold_bytes'] += cold_high-cold_low
            if 'fp-status-observation' in rules:
                counts['status_observation_pc_copies'] += 1
                counts['observer_transfer_' + row.get('transfer', 'unknown')] += 1
                counts['observer_ownership_' + row.get('ownership', 'unknown')] += 1
            if 'lazy-scalar-status' in rules:
                counts['lazy_scalar_pc_copies'] += 1
            if 'source-ordered-low-lanes' in rules:
                counts['scalar_promoted_pc_copies'] += 1
            if {'atomic-simd-dag', 'native-simd-expression'}.intersection(rules):
                counts['simd_pc_copies'] += 1
            if row.get('vfp_alignment') == 'host':
                counts['alignment_relaxed_pc_copies'] += 1
    # The current observer is two guard instructions, eight merge instructions
    # and one context-word clear. Keep this estimate explicitly named.
    counts['status_observer_template_bytes'] = counts['status_observation_pc_copies'] * 44
    return counts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--baseline', type=Path, required=True)
    parser.add_argument('--candidate', type=Path, required=True)
    parser.add_argument('--emission-map', type=Path)
    args = parser.parse_args()
    old, new = elf_sizes(args.baseline), elf_sizes(args.candidate)
    print('size audit: byte counts; section deltas below 100000 bytes omitted')
    for name in ('file', *sorted((old.keys() | new.keys()) - {'file', 'host_map_within_relro'})):
        delta = new[name] - old[name]
        if name == 'file' or abs(delta) >= 100000:
            print(f'{name}: baseline={old[name]} candidate={new[name]} delta={delta:+d}')
    print('host map within RELRO:', new['host_map_within_relro'])
    for name, value in elf_status_patterns(args.candidate).items():
        print(f'{name}: {value}')
    if args.emission_map:
        for name, value in emission_sizes(args.emission_map).items():
            print(f'{name}: {value}')
        summary_path = args.emission_map.parent/'emit-summary.json'
        if summary_path.is_file():
            summary = json.loads(summary_path.read_text())
            proof = summary.get('fp_status_liveness', {})
            alignment = summary.get('vfp_alignment', {})
            print('status proof:', proof.get('decision', 'absent'),
                  'source_pcs=', proof.get('instructions', 0))
            print('alignment contract:', alignment.get('contract', 'absent'))


if __name__ == '__main__':
    main()

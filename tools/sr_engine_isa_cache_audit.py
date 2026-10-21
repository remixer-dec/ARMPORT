#!/usr/bin/env python3
"""Read retained assembly; count possible ISA rewrites and text overhead.

This inventories spellings, not liveness, semantics, dynamic weight or promotion.
No translation, execution, cache mutation or target connection is performed.
"""
from __future__ import annotations

import argparse
from collections import Counter
from pathlib import Path
import re

from elftools.elf.elffile import ELFFile


def bodies(path):
    current, name = [], None
    for raw in path.read_text().splitlines():
        line = raw.partition('//')[0].strip()
        start = re.fullmatch(r'\.Lg_([0-9a-f]+):', line)
        end = re.fullmatch(r'\.Lge_([0-9a-f]+):', line)
        if start:
            if name is not None:
                raise ValueError('nested source PC range')
            name, current = start[1], []
        elif end:
            if name != end[1]:
                raise ValueError('unmatched source PC range')
            yield current
            name, current = None, []
        elif name is not None and line:
            current.append(line)
    if name is not None:
        raise ValueError('unterminated source PC range')


LOAD = re.compile(r'ldr ([sd])(\d+), \[x12(?:, #0)?\]')
INSERT = re.compile(r'mov v(\d+)\.([sd])\[(\d+)\], v(\d+)\.\2\[0\]')
EXTRACT = re.compile(r'mov ([sd])(\d+), v(\d+)\.\1\[(\d+)\]')
STORE = re.compile(r'str ([sd])(\d+), \[x12(?:, #0)?\]')


def inventory(paths):
    counts = Counter({key: 0 for key in (
        'extend_add_pairs', 'long_multiply_add_pairs', 'single_bit_alignment_pairs',
        'fp_compare_mask_triples', 'fp_compare_mask_pairs', 'carry_insert_pairs',
    )})
    for path in paths:
        counts['owners'] += 1
        with path.with_suffix('.o').open('rb') as stream:
            section = ELFFile(stream).get_section_by_name('.text')
            if section is None:
                raise ValueError('missing object text')
            counts['object_text_bytes'] += int(section['sh_size'])
        for lines in bodies(path):
            counts['mapped_pc_copies'] += 1
            counts['inline_payload_words'] += sum(s.startswith('.word ') for s in lines)
            counts['host_instructions_in_pc_ranges'] += sum(
                not s.startswith('.') and not s.endswith(':') for s in lines)
            counts['fpsr_reads'] += sum(bool(re.fullmatch(r'mrs x\d+, fpsr', s)) for s in lines)
            counts['alignment_guards'] += sum(s.startswith('and x17, x12, #') for s in lines)
            counts['scalar_lane_moves'] += sum(bool(EXTRACT.fullmatch(s) or INSERT.fullmatch(s)) for s in lines)
            for a, b in zip(lines, lines[1:]):
                load, insert = LOAD.fullmatch(a), INSERT.fullmatch(b)
                if load and insert and load[1] == insert[2] and load[2] == insert[4]:
                    counts['lane_load_zero_offset_pairs'] += 1
                extract, store = EXTRACT.fullmatch(a), STORE.fullmatch(b)
                if extract and store and (extract[1], extract[2]) == (store[1], store[2]):
                    counts['lane_store_zero_offset_pairs'] += 1
                if re.fullmatch(r'add w8, w\d+, #0', a) and b == 'add x12, x28, w8, uxtw':
                    counts['zero_offset_address_pairs'] += 1
                if a == 'and x17, x12, #1' and b.startswith('cbz x17, '):
                    counts['single_bit_alignment_pairs'] += 1
                if re.fullmatch(r'[us]xt[bh] w4, w\d+', a) and re.fullmatch(r'add w4, w\d+, w4', b):
                    counts['extend_add_pairs'] += 1
                if re.fullmatch(r'[us]mull x6, w\d+, w\d+', a) and b == 'add x4, x4, x6':
                    counts['long_multiply_add_pairs'] += 1
                if a == 'ubfiz x12, x12, #29, #1' and b == 'orr x13, x13, x12':
                    counts['carry_insert_pairs'] += 1
                if (re.fullmatch(r'movz w13, #(?:61440|0xf000), lsl #16', a)
                        and b == 'bic w12, w12, w13'):
                    counts['fp_compare_mask_pairs'] += 1
            for a, b, c in zip(lines, lines[1:], lines[2:]):
                if (a == 'movz w13, #0' and b == 'movk w13, #0xf000, lsl #16'
                        and c == 'bic w12, w12, w13'):
                    counts['fp_compare_mask_triples'] += 1
    return counts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    original = sorted(args.directory.glob('sr_f_*.original.s'))
    if not original or len(original) > 16:
        parser.error('expected 1..16 retained original assembly owners')
    candidate = [p.with_name(p.name.replace('.original.s', '.s')) for p in original]
    if any(not p.is_file() for p in candidate):
        parser.error('candidate assembly missing')
    before, after = inventory(original), inventory(candidate)
    if before['mapped_pc_copies'] != after['mapped_pc_copies']:
        parser.error('mapped source PC copy count differs')
    lines = ['# Retained assembly ISA/cache inventory', '',
             'Syntactic sites only; not qualified rewrites, dynamic costs or exact-PC promotion.', '',
             '| Metric | Ordinary emission | Instruction candidate |',
             '| --- | ---: | ---: |']
    lines += [f'| {key} | {before[key]} | {after[key]} |'
              for key in sorted(before.keys() | after.keys())]
    result = '\n'.join(lines) + '\n'
    if args.output:
        with args.output.open('x') as stream:
            stream.write(result)
    print(result, end='')


if __name__ == '__main__':
    main()

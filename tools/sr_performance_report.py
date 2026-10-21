#!/usr/bin/env python3
"""Name translated simpleperf symbols and summarize retained frame timestamps.

Reads existing reports only. Percentages are simpleperf's rounded CPU sample
shares; frame buffers describe their retained interval, not the entire capture.
"""
from __future__ import annotations

import argparse
import csv
from pathlib import Path
import re


def source_names(path: Path) -> dict[int, str]:
    candidates: dict[int, set[str]] = {}
    with path.open() as stream:
        for row in csv.DictReader(stream, delimiter='\t'):
            address = int(row['rva#'], 0)
            if address:
                candidates.setdefault(address, set()).add(row['demangled#'])
    return {address: ' / '.join(sorted(names)) for address, names in candidates.items()}


def profile_rows(path: Path):
    text = path.read_text()
    if len(re.findall(r'^Event:', text, re.MULTILINE)) != 1:
        raise ValueError('one simpleperf event report is required')
    rows = []
    for line in text.splitlines():
        match = re.fullmatch(r'\s*(\d+(?:\.\d+)?)%\s+(\S+)\s+(.+?)\s*', line)
        if match:
            rows.append((float(match[1]), Path(match[2]).name, match[3]))
    if not rows:
        raise ValueError('no DSO/symbol sample rows found')
    return text, sorted(rows, key=lambda row: (-row[0], row[1], row[2]))


def presented_frames(path: Path) -> list[int]:
    lines = path.read_text().splitlines()
    if not lines or int(lines[0]) <= 0:
        raise ValueError('SurfaceFlinger refresh interval is missing')
    values = []
    for line in lines[1:]:
        if not line.strip():
            continue
        fields = line.split()
        if len(fields) != 3:
            raise ValueError('invalid SurfaceFlinger frame row')
        presented = int(fields[1])
        if 0 < presented < (1 << 63) - 1:
            values.append(presented)
    return sorted(set(values))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('report', type=Path)
    parser.add_argument('--source-symbols', type=Path, required=True)
    parser.add_argument('--image-base', type=lambda value: int(value, 0), default=0x10000000)
    parser.add_argument('--frames-before', type=Path)
    parser.add_argument('--frames-after', type=Path)
    parser.add_argument('--limit', type=int, default=12)
    args = parser.parse_args()
    if not 1 <= args.limit <= 100:
        parser.error('limit must be between 1 and 100')
    if bool(args.frames_before) != bool(args.frames_after):
        parser.error('supply both frame buffers')
    text, rows = profile_rows(args.report)
    names = source_names(args.source_symbols)
    for line in text.splitlines():
        if line.startswith(('Cmdline:', 'Arch:', 'Event:', 'Samples:')):
            print(line)
    print('\n| CPU samples | Library | Function |')
    print('| ---: | --- | --- |')
    for percent, library, symbol in rows[:args.limit]:
        match = re.fullmatch(r'sr_f_([0-9a-fA-F]{8})', symbol)
        name = symbol
        if library == 'libMBExpMobile.so' and match:
            rva = (int(match[1], 16) - args.image_base) & 0xffffffff
            name = names.get(rva, symbol)
        print(f'| {percent:.2f}% | {library} | {name.replace("|", "&#124;")} |')
    if args.frames_after:
        before = presented_frames(args.frames_before)
        after = presented_frames(args.frames_after)
        fresh = [value for value in after if not before or value > before[-1]]
        if len(fresh) < 2:
            print('\nFrame estimate unavailable: fewer than two fresh presentation timestamps.')
        else:
            seconds = (fresh[-1] - fresh[0]) / 1e9
            print(f'\nPresentation buffer: {len(fresh)} fresh frames over {seconds:.3f} s, '
                  f'{(len(fresh) - 1) / seconds:.2f} fps. '
                  'This covers the retained tail, not the full recording.')
    print('\nCPU sample shares are not wall-frame shares or measured optimization gains.')


if __name__ == '__main__':
    main()

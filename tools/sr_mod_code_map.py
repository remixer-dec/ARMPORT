#!/usr/bin/env python3
"""Write the compact instruction map the mod patch layer embeds ("SRCM" v1).

Input: the product's offline symbolizer map (sr-map-<build>.json.gz). Output:
header, A32 runs (guest, count, host offset, first length index, function),
per-instruction host lengths in words (u8, 0 = long table), long lengths and
Thumb extents (code that byte patches must not treat as data).
"""
import argparse
import gzip
import json
import struct
from pathlib import Path


def build(map_path, library):
    data = json.load(gzip.open(map_path))
    lib = next(row for row in data['libraries'] if row['library'] == library)
    functions, runs, lengths, longs, thumb = {}, [], bytearray(), [], []
    rows = sorted(lib['instructions'], key=lambda row: row['guest_pc'])
    previous = None
    for row in rows:
        if row['isa'] != 'A32':
            end = row['guest_pc'] + row['size']
            if thumb and thumb[-1][1] == row['guest_pc']:
                thumb[-1][1] = end
            else:
                thumb.append([row['guest_pc'], end])
            previous = None
            continue
        words, remainder = divmod(row['host_end'] - row['host_start'], 4)
        if remainder or words <= 0:
            raise ValueError('HOST_RANGE_NOT_WORDS %#x' % row['guest_pc'])
        function = functions.setdefault(row['function'], len(functions))
        if (previous and previous['guest_pc'] + 4 == row['guest_pc'] and
                previous['host_end'] == row['host_start'] and runs[-1][4] == function):
            runs[-1][1] += 1
        else:
            runs.append([row['guest_pc'], 1, row['host_start'], len(lengths), function])
        if words > 255:
            longs.append((len(lengths), words))
            lengths.append(0)
        else:
            lengths.append(words)
        previous = row
    lengths += b'\0' * (-len(lengths) % 4)
    blob = struct.pack('<6I', 0x4d435253, 1, len(runs), len(lengths), len(longs), len(functions))
    blob += b''.join(struct.pack('<5I', *run) for run in runs)
    blob += bytes(lengths)
    blob += b''.join(struct.pack('<2I', *item) for item in longs)
    blob += b''.join(struct.pack('<2I', *item) for item in thumb)
    return blob, dict(runs=len(runs), instructions=sum(run[1] for run in runs), thumb_ranges=len(thumb),
                      long_lengths=len(longs), bytes=len(blob))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('map', type=Path)
    parser.add_argument('--library', default='libMBExpMobile.so')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    blob, summary = build(args.map, args.library)
    args.output.write_bytes(blob)
    (args.output.parent / 'sr_mod_code_map.S').write_text(
        '    .section .rodata.sr_product_code_map,"a"\n    .p2align 3\n'
        '    .global sr_product_code_map\n    .hidden sr_product_code_map\n'
        '    .global sr_product_code_map_end\n    .hidden sr_product_code_map_end\n'
        'sr_product_code_map:\n    .incbin "' + args.output.name + '"\nsr_product_code_map_end:\n'
        '    .section .note.GNU-stack,"",%progbits\n')
    print(' '.join('%s=%s' % item for item in summary.items()))


if __name__ == '__main__':
    main()

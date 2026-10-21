#!/usr/bin/env python3
"""Bind sampled function/edge weights to a validated emission for relinking.

CSV headers: symbol,weight; optional caller,callee,weight. Weights must be
nonnegative integers obtained from the same capture. This constructs a layout
input; it does not collect a profile or establish a performance improvement.
"""
import argparse
import csv
from pathlib import Path

from armport.errors import InputError
from armport.io import read_json, write_json
from armport.sr_function_layout import order_function_objects
from armport.sr_module import _validate_emit_dir


def records(path, fields):
    with path.open(newline='') as stream:
        reader = csv.DictReader(stream)
        if reader.fieldnames != list(fields):
            raise InputError('SR_FUNCTION_LAYOUT: CSV columns differ')
        for row in reader:
            if None in row or any(row[name] is None for name in fields):
                raise InputError('SR_FUNCTION_LAYOUT: invalid CSV row')
            try:
                row['weight'] = int(row['weight'])
            except ValueError as error:
                raise InputError('SR_FUNCTION_LAYOUT: invalid sample weight') from error
            if row['weight'] < 0:
                raise InputError('SR_FUNCTION_LAYOUT: negative sample weight')
            yield row


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--emit-dir', type=Path, required=True)
    parser.add_argument('--hotness', type=Path, required=True)
    parser.add_argument('--edges', type=Path)
    parser.add_argument('--capture-label', required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists():
        raise InputError('SR_FUNCTION_LAYOUT: output already exists')
    objects = _validate_emit_dir(args.emit_dir)
    summary = read_json(args.emit_dir/'emit-summary.json')
    hotness = {}
    for row in records(args.hotness, ('symbol', 'weight')):
        hotness[row['symbol']] = hotness.get(row['symbol'], 0)+row['weight']
    edges = list(records(args.edges, ('caller', 'callee', 'weight'))) if args.edges else []
    profile = {'schema': 'armport_sr_function_layout_v1',
               'source_digest': summary.get('source_digest'),
               'capture_label': args.capture_label, 'hotness': hotness, 'edges': edges}
    ordered = order_function_objects(objects, profile, source_digest=summary.get('source_digest'))
    write_json(args.output, profile)
    print('layout_profile=READY functions=%d sampled=%d edges=%d moved=%d' % (
        len(objects), len(hotness), len(edges), sum(a != b for a, b in zip(objects, ordered))))


if __name__ == '__main__':
    main()

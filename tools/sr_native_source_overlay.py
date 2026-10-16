#!/usr/bin/env python3
"""Audit retained native kit sources and prepare a current-source overlay.

The baseline is a tar of a kit's runtime/ and include/ directories. Compare
bytes against the same source inventory used by native-product construction;
never change translated objects, generated boundaries or cache identities.
With no --output, stale sources fail the check. With --output, write only the
changed sources to a new tar; the caller retains the baseline and builds a
new kit before publishing. Audit a fresh snapshot after applying the overlay.
"""
import argparse
from pathlib import Path
import tarfile

from armport.sr_native_product import native_source_inventory as source_inventory


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--baseline', type=Path, required=True)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    paths = source_inventory(Path(__file__).resolve().parents[1])
    changed = []
    with tarfile.open(args.baseline) as baseline:
        members = {}
        for member in baseline.getmembers():
            if member.name in members:
                raise ValueError('DUPLICATE_BASELINE_PATH ' + member.name)
            members[member.name] = member
        for name, source in sorted(paths.items()):
            member = members.get(name)
            if member is None or not member.isfile():
                raise ValueError('NATIVE_SOURCE_BASELINE_MISSING ' + name)
            if baseline.extractfile(member).read() != source.read_bytes():
                changed.append(name)
    print('native_sources=%d current=%d stale=%d' %
          (len(paths), len(paths) - len(changed), len(changed)))
    for name in changed:
        print('stale=' + name)
    if args.output:
        with tarfile.open(args.output, 'x') as overlay:
            for name in changed:
                overlay.add(paths[name], arcname=name, recursive=False)
        print('overlay=READY changed=%d' % len(changed))
    elif changed:
        raise SystemExit('native_sources=STALE build=STOP')
    else:
        print('native_sources=CURRENT')


if __name__ == '__main__':
    main()

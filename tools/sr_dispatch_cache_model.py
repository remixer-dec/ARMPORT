#!/usr/bin/env python3
"""Compare software dispatch-cache collisions on an ordered target trace.

Input is one uint32 target per line (decimal or 0x-prefixed), including ISA bit.
This is a collision model, not a hardware-cache, PMU or runtime measurement.
The production table, hash, publication ABI and content caches are untouched.
"""
import argparse
from pathlib import Path

from armport.errors import InputError
from armport.progress_reporting import ProgressReporter


def model(targets, configurations):
    tables = {configuration: [None]*(1 << configuration[0]) for configuration in configurations}
    counts = {configuration: [0, 0, 0] for configuration in configurations}
    for target in targets:
        if type(target) is not int or not 0 <= target <= 0xffffffff:
            raise InputError('SR_DISPATCH_CACHE_MODEL: target must be uint32 including ISA bit')
        for configuration, table in tables.items():
            bits, xor_shift = configuration
            index = ((target >> 1) ^ (target >> xor_shift)) & ((1 << bits)-1)
            previous = table[index]
            counts[configuration][0 if previous == target else 1] += 1
            if previous is not None and previous != target:
                counts[configuration][2] += 1
            table[index] = target
    return counts


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('trace', type=Path)
    args = parser.parse_args()
    configurations = tuple((bits, shift) for bits in (10, 11, 12, 13) for shift in (11, 13, 17))
    reporter = ProgressReporter(script_name='Dispatch cache collision model')
    total = args.trace.stat().st_size
    reporter.report(stage='Trace model', phase='Reading ordered targets', progress=0)
    with args.trace.open() as stream:
        def targets():
            consumed = 0
            for ordinal, line in enumerate(stream):
                consumed += len(line.encode())
                if ordinal % 65536 == 0:
                    reporter.report(stage='Trace model', phase='Reading ordered targets',
                                    progress=100*consumed/max(1, total))
                if line.strip():
                    try:
                        yield int(line.strip(), 0)
                    except ValueError as error:
                        raise InputError('SR_DISPATCH_CACHE_MODEL: invalid trace target') from error
        counts = model(targets(), configurations)
    for (bits, shift), (hits, misses, collisions) in sorted(counts.items()):
        print('dispatch_model entries=%d pointer_kib=%d xor_shift=%d hits=%d misses=%d collisions=%d baseline=%s' % (
            1 << bits, (8 << bits)//1024, shift, hits, misses, collisions,
            'yes' if (bits, shift) == (12, 13) else 'no'))
    reporter.report(stage='Trace model', phase='Complete; hardware measurements pending', progress=100)


if __name__ == '__main__':
    main()

#!/usr/bin/env python3
"""Validate L2 SR arguments from an admitted complete live capture."""
import argparse
from pathlib import Path
from armport.sr_framebuffer import analyze_capture


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for key in ('capture', 'ledger', 'output'):
        p.add_argument('--'+key, required=True, type=Path)
    p.add_argument('--build-id', required=True)
    a = p.parse_args()
    r = analyze_capture(a.capture, a.ledger, a.output, a.build_id)
    print('L2_arguments=%s calls=%d scalars=%d pointers=%d statuses=%s reasons=%s classification=%s exact_pc=0/unmeasured' % (
        r['decision'], r['calls'], r['scalar_arguments_checked'], r['pointer_relocations_checked'],
        ','.join('%s:%d' % x for x in r['status_counts'].items()),
        ','.join(r['reason_counts']) or 'none', r['classification']))
    return 0 if r['decision'] == 'PASS' else 2


if __name__ == '__main__':
    raise SystemExit(main())

#!/usr/bin/env python3
"""Generate libflagbooster.so's patch table from final linked libraries.

docs/SR_EXTERNAL_IDEAS_PLAN_20261211.md §4 (F3). Each --library names a
translated library's final link and the emission it was linked from; the
emission's bytes must equal the linked text. Writes the table source for
native/sr_flagm/build-android.sh and one compact report line per library.

--feature identity writes the same sites with unchanged words: it exercises
the whole runtime apply path on a CPU without FlagM and changes nothing.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from armport.sr_feature_variants import FEATURE_FLAGM, FEATURE_IDENTITY, identity, library_edits, render_table

FEATURES = {'flagm': FEATURE_FLAGM, 'identity': FEATURE_IDENTITY}
TABLE = 'sr_flagbooster_table.c'
REPORT = 'feature-variants.txt'


def build(libraries: list[tuple[str, Path, Path]], feature: str, output: Path) -> list[str]:
    """Write TABLE and REPORT into a fresh ``output``; return the report lines."""
    if feature not in FEATURES:
        raise ValueError('SR_FEATURE_VARIANTS: unknown feature ' + feature)
    output.mkdir(parents=True)
    tables, lines = [], []
    for name, linked, emission in libraries:
        edits, report, text_size = library_edits(linked, emission)
        if feature == 'identity':
            edits = identity(edits)
        tables.append((name, text_size, edits))
        rejected = ' '.join('%s=%d' % row for row in report['rejected'].items()) or 'none'
        rules = ' '.join('%s=%d' % row for row in report['rules'].items()) or 'none'
        lines.append('feature_variants library=%s feature=%s edits=%d rules: %s dirty_16k_pages=%d '
                     'text_bytes=%d rejected: %s' % (name, feature, report['edits'], rules,
                                                     report['dirty_16k_pages'], text_size, rejected))
    (output/TABLE).write_text(render_table(tables, FEATURES[feature]))
    (output/REPORT).write_text('\n'.join(lines) + '\n')
    return lines


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--library', action='append', required=True, metavar='NAME:LINKED:EMISSION')
    parser.add_argument('--feature', choices=sorted(FEATURES), default='flagm')
    parser.add_argument('--output', type=Path, required=True, help='fresh output directory')
    args = parser.parse_args(argv)
    libraries = []
    for raw in args.library:
        name, linked, emission = raw.split(':', 2)
        libraries.append((name, Path(linked), Path(emission)))
    print('\n'.join(build(libraries, args.feature, args.output)))
    return 0


if __name__ == '__main__':
    sys.exit(main())

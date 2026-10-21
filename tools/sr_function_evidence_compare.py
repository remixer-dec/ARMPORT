#!/usr/bin/env python3
"""Compare retained function evidence without executing or accepting a campaign."""

import argparse
from collections import Counter
from pathlib import Path

from armport.errors import InputError
from armport.io import read_jsonl, write_json


def index(run):
    result = {}
    for row in read_jsonl(run / 'pilot-evidence.jsonl'):
        key = (row['library'], row['function_id'])
        if key in result:
            raise InputError('duplicate function evidence')
        result[key] = row
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('forward', type=Path)
    parser.add_argument('replay', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists():
        raise InputError('comparison output already exists')
    forward, replay = index(args.forward), index(args.replay)
    fields, owners, first = Counter(), 0, None
    for key in sorted(forward.keys() & replay.keys()):
        left, right = forward[key], replay[key]
        changed = sorted(name for name in left.keys() | right.keys()
                         if (name in left) != (name in right) or left.get(name) != right.get(name))
        if not changed:
            continue
        owners += 1
        fields.update(changed)
        if first is None:
            # Field names identify a mismatch without exposing identity values.
            values = {}
            for name in changed:
                if any(part in name.lower() for part in ('hash', 'digest', 'identity')):
                    continue
                a, b = left.get(name), right.get(name)
                if isinstance(a, (int, float, bool, type(None))) and isinstance(b, (int, float, bool, type(None))):
                    values[name] = dict(forward=a, replay=b)
            first = dict(library=key[0], function_id=key[1], differing_fields=changed,
                         scalar_values=values)
    report = dict(scope='retained-evidence-diagnostic-only',
                  forward_records=len(forward), replay_records=len(replay),
                  forward_only=len(forward.keys() - replay.keys()),
                  replay_only=len(replay.keys() - forward.keys()),
                  differing_owners=owners, differing_field_counts=dict(sorted(fields.items())),
                  first_difference=first, acceptance='NOT_PERFORMED')
    write_json(args.output, report)
    print('evidence_compare records=%d/%d unmatched=%d/%d differing_owners=%d fields=%s acceptance=NOT_PERFORMED' % (
        len(forward), len(replay), report['forward_only'], report['replay_only'], owners,
        ','.join('%s:%d' % item for item in sorted(fields.items())) or 'none'))


if __name__ == '__main__':
    main()

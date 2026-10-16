#!/usr/bin/env python3
"""Publish a complete R1 policy table and reconcile historical A6 waivers."""

from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path

from armport.errors import InputError
from armport.io import write_json


def reconcile(old, current):
    def key(form, row):
        return json.dumps([form['form_key'], row['instance']], sort_keys=True, separators=(',', ':'))
    current_index = {}
    for form in current['forms']:
        for row in form['instances']:
            current_index.setdefault(key(form, row), []).append(row)
    records = []
    for form in old['forms']:
        for row in form['instances']:
            if row.get('reason') != 'misaligned_multi_register' or not row['status'].startswith('waived:'):
                continue
            matches = current_index.get(key(form, row), ())
            if not matches or any(match['status'] != 'qualified' for match in matches):
                raise InputError('R1_WAIVER_RECONCILIATION: current complete qualification missing')
            records.append({'historical_instance_id': row['instance_id'],
                            'current_instance_ids': [match['instance_id'] for match in matches],
                            'reason': 'misaligned_multi_register', 'decision': 'CURRENT_QUALIFIED'})
    return records


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--probe', type=Path, required=True)
    parser.add_argument('--old-a6', type=Path, required=True)
    parser.add_argument('--current-a6', type=Path, required=True)
    args = parser.parse_args()
    plan = json.loads((args.probe / 'probe-plan.json').read_text())
    summary = json.loads((args.probe / 'probe-summary.json').read_text())
    if (summary['decision'] != 'PASS' or summary['cache_hits'] != 0 or
        summary['forms_completed'] != len(plan['forms']) or
        summary['fresh_children'] != len(plan['forms']) * 2 or
        [row['label'] for row in summary['forms']] != [row['label'] for row in plan['forms']]):
        raise InputError('R1_POLICY_INCOMPLETE')
    table = []
    for row in summary['forms']:
        observations = row['observations']
        if not row['children_agree'] or [r['offset'] for r in observations] != [0, 1, 2, 3]:
            raise InputError('R1_POLICY_REPLAY_INCOMPLETE')
        violating = [r for r in observations if r['offset'] % row['alignment']]
        if violating and any(r['result'] != 'SIGBUS' for r in violating):
            raise InputError('R1_POLICY_CHANGE_REQUIRES_FORM_REQUALIFICATION')
        if any(r['result'] != 'COMPLETE' for r in observations if not r['offset'] % row['alignment']):
            raise InputError('R1_POLICY_ALIGNED_CONTROL')
        table.append({'label': row['label'], 'alignment': row['alignment'],
                      'policy': 'KEEP_CHECK' if row['alignment'] > 1 else 'UNALIGNED_LEGAL',
                      'offset_results': [r['result'] for r in observations]})
    old = json.loads((args.old_a6 / 'form-ledger.json').read_text())
    current_summary = json.loads((args.current_a6 / 'qualification-summary.json').read_text())
    if current_summary['decision'] != 'PASS' or current_summary['mismatch_records']:
        raise InputError('R1_WAIVER_RECONCILIATION: current campaign failed')
    current = json.loads((args.current_a6 / 'form-ledger.json').read_text())
    reconciliation = reconcile(old, current)
    if len(reconciliation) != 24:
        raise InputError('R1_WAIVER_RECONCILIATION: expected historical 24-instance set')
    write_json(args.probe / 'alignment-policy.json', {
        'schema': 'sr-device-alignment-policy-v1', 'decision': 'PASS', 'forms': table,
        'probe': str(args.probe), 'policy_changes': 0,
        'scope': 'tested ARM32 device, required-alignment offsets 1,2,3 and aligned control',
        'proc_alignment': 'unreadable ENOENT; policy determined from native execution',
        'exclusive_monitor': 'unseeded; accesses retain required-alignment SIGBUS checks',
    })
    write_json(args.probe / 'requalification-instance-set.json', {
        'schema': 'sr-r1-requalification-set-v1', 'decision': 'READY',
        'alignment_policy_changed_instances': [], 'newly_unaligned_legal_instances': [],
        'reason': 'No required-alignment policy changes measured. R2 must separately qualify emission changes.',
        'historical_a6': str(args.old_a6), 'current_a6': str(args.current_a6),
        'waiver_reconciliation': reconciliation,
    })
    lines = ['| Form | Required bytes | +0 | +1 | +2 | +3 | Policy |',
             '| --- | --- | --- | --- | --- | --- | --- |']
    lines += ['| ' + ' | '.join([r['label'], str(r['alignment']), *r['offset_results'], r['policy']]) + ' |' for r in table]
    (args.probe / 'alignment-policy.md').write_text('\n'.join(lines) + '\n')
    counts = Counter(row['policy'] for row in table)
    print(f'R1=PASS forms={len(table)} policies={dict(counts)} policy_changes=0 waiver_reconciliation=24/24 newly_unaligned_legal=0')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())

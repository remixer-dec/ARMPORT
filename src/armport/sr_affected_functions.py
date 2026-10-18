"""Declare all changed generated functions before differential execution.

This scope qualifies an emitter change. It cannot publish D-tier or claim that
the complete S-tier product has been executed. Existing emission identities
bind the source artifacts; membership is recomputed, never selected by results.
"""
from pathlib import Path
from collections import defaultdict

from .errors import InputError
from .io import read_json, read_jsonl, sha256_file, stable_digest


POLICY = 'all_changed_function_sources_v1'


def affected_function_cohort(candidates, baselines):
    grouped = defaultdict(list)
    for candidate in candidates:
        if candidate.emission_dir is None:
            raise InputError('SR_AFFECTED_FUNCTIONS: current emission binding required')
        grouped[candidate.library].append(candidate)
    if set(grouped) != set(baselines):
        raise InputError('SR_AFFECTED_FUNCTIONS: complete baseline composition required')
    selected, artifacts = [], []
    for name, members in sorted(grouped.items()):
        directories = {Path(c.emission_dir).resolve() for c in members}
        if len(directories) != 1:
            raise InputError('SR_AFFECTED_FUNCTIONS: ambiguous current emission')
        current, baseline = directories.pop(), Path(baselines[name]).resolve()
        if current == baseline:
            raise InputError('SR_AFFECTED_FUNCTIONS: independent baseline required')
        symbols = []
        for root in (baseline, current):
            summary = read_json(root/'emit-summary.json')
            if (summary.get('decision') != 'PASS'
                    or summary['assembly']['assembled'] != summary['functions']
                    or summary['assembly']['failures']):
                raise InputError('SR_AFFECTED_FUNCTIONS: complete assembled emission required')
            entries = {r['function']: r['symbol'] for r in read_jsonl(root/'entries.jsonl')
                       if r['kind'] == 'primary_function_entry'}
            if set(entries) != {c.function_id for c in members}:
                raise InputError('SR_AFFECTED_FUNCTIONS: source function sets differ')
            # Validate the existing emission source identity at this replay
            # boundary. Do not introduce a different or nested identity scheme.
            sources = {p.name: sha256_file(p) for p in sorted((root/'functions').glob('*.s'))}
            if stable_digest(sources) != summary['source_digest']:
                raise InputError('SR_AFFECTED_FUNCTIONS: generated source artifact differs')
            symbols.append(entries)
        if symbols[0] != symbols[1]:
            raise InputError('SR_AFFECTED_FUNCTIONS: function entry symbols differ')
        # Entry and exact source-PC sets must be unchanged. A new extraction
        # requires its own campaign, rather than hiding it in an emitter replay.
        pc_sets = defaultdict(set)
        for row in read_jsonl(baseline/'sr-map.jsonl.gz'):
            pc_sets[row['function']].add(row['guest_pc'])
        for candidate in members:
            if pc_sets[candidate.function_id] != set(candidate.exact_pc_values):
                raise InputError('SR_AFFECTED_FUNCTIONS: exact source-PC set differs')
            symbol = symbols[1][candidate.function_id]
            if ((baseline/'functions'/(symbol+'.s')).read_bytes()
                    != (current/'functions'/(symbol+'.s')).read_bytes()):
                selected.append(candidate)
        artifacts.append(dict(library=name, baseline=str(baseline), current=str(current),
            baseline_source_digest=read_json(baseline/'emit-summary.json')['source_digest'],
            current_source_digest=read_json(current/'emit-summary.json')['source_digest']))
    if not selected:
        raise InputError('SR_AFFECTED_FUNCTIONS: changed cohort is empty')
    selected.sort(key=lambda c: (c.library, c.entry, c.function_id))
    return tuple(selected), dict(name=POLICY, emissions=artifacts)


def validate_affected_function_cohort(candidates, declaration):
    if not isinstance(declaration, dict) or declaration.get('name') != POLICY:
        raise InputError('SR_AFFECTED_FUNCTIONS: static declaration required')
    rows = declaration.get('emissions', [])
    baselines = {r['library']: Path(r['baseline']) for r in rows}
    if len(baselines) != len(rows):
        raise InputError('SR_AFFECTED_FUNCTIONS: duplicate library binding')
    selected, actual = affected_function_cohort(candidates, baselines)
    if actual != declaration:
        raise InputError('SR_AFFECTED_FUNCTIONS: frozen emission binding differs')
    return selected

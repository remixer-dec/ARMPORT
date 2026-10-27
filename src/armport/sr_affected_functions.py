"""Declare all changed generated functions before differential execution.

This scope qualifies an emitter change. It cannot publish D-tier or claim that
the complete S-tier product has been executed. Existing emission identities
bind the source artifacts; membership is recomputed, never selected by results.
"""
from pathlib import Path
from collections import defaultdict

from .errors import InputError
from .io import read_json, read_jsonl, sha256_files, stable_digest


POLICY = 'all_changed_function_sources_v1'
ADDITION_POLICY = 'all_changed_and_added_function_sources_v1'


def affected_function_cohort(candidates, baselines, progress=None, *, include_source_additions=False):
    """``progress(phase, completed, total, workers)`` reports the counted hash pass."""
    grouped = defaultdict(list)
    for candidate in candidates:
        if candidate.emission_dir is None:
            raise InputError('SR_AFFECTED_FUNCTIONS: current emission binding required')
        grouped[candidate.library].append(candidate)
    if set(grouped) != set(baselines):
        raise InputError('SR_AFFECTED_FUNCTIONS: complete baseline composition required')
    libraries = []
    for name, members in sorted(grouped.items()):
        directories = {Path(c.emission_dir).resolve() for c in members}
        if len(directories) != 1:
            raise InputError('SR_AFFECTED_FUNCTIONS: ambiguous current emission')
        current, baseline = directories.pop(), Path(baselines[name]).resolve()
        if current == baseline:
            raise InputError('SR_AFFECTED_FUNCTIONS: independent baseline required')
        roots = []
        for root in (baseline, current):
            summary = read_json(root/'emit-summary.json')
            if (summary.get('decision') != 'PASS'
                    or summary['assembly']['assembled'] != summary['functions']
                    or summary['assembly']['failures']):
                raise InputError('SR_AFFECTED_FUNCTIONS: complete assembled emission required')
            entries = {r['function']: r['symbol'] for r in read_jsonl(root/'entries.jsonl')
                       if r['kind'] == 'primary_function_entry'}
            expected = {c.function_id for c in members}
            if (not set(entries) <= expected or
                    (root == current or not include_source_additions) and set(entries) != expected):
                raise InputError('SR_AFFECTED_FUNCTIONS: source function sets differ')
            roots.append((summary, entries, sorted((root/'functions').glob('*.s'))))
        if any(roots[1][1].get(owner) != symbol for owner,symbol in roots[0][1].items()):
            raise InputError('SR_AFFECTED_FUNCTIONS: function entry symbols differ')
        libraries.append((name, members, baseline, current, roots))
    # Validate the existing emission source identities at this replay boundary
    # (no different or nested identity scheme), in one parallel counted pass.
    files = [path for *_, roots in libraries for _, _, paths in roots for path in paths]
    report = (None if progress is None else
              lambda done, total, workers: progress('hash emitted sources', done, total, workers))
    digests = iter(sha256_files(files, progress=report))
    selected, artifacts = [], []
    for name, members, baseline, current, roots in libraries:
        sources = []
        for summary, _, paths in roots:
            source = {path.name: digest for path, digest in zip(paths, digests)}
            if stable_digest(source) != summary['source_digest']:
                raise InputError('SR_AFFECTED_FUNCTIONS: generated source artifact differs')
            sources.append(source)
        # Existing exact source-PC sets stay fixed. New source owners require
        # explicit opt-in and belong to the new predeclared campaign.
        pc_sets = defaultdict(set)
        for row in read_jsonl(baseline/'sr-map.jsonl.gz'):
            pc_sets[row['function']].add(row['guest_pc'])
        symbols = roots[1][1]
        for candidate in members:
            added = candidate.function_id not in roots[0][1]
            if not added and pc_sets[candidate.function_id] != set(candidate.exact_pc_values):
                raise InputError('SR_AFFECTED_FUNCTIONS: exact source-PC set differs')
            # Both source trees were just bound by SHA-256 of their bytes;
            # compare those digests instead of reading every file again.
            source = symbols[candidate.function_id] + '.s'
            if source not in sources[1] or not added and source not in sources[0]:
                raise InputError('SR_AFFECTED_FUNCTIONS: entry source artifact missing')
            if added or sources[0][source] != sources[1][source]:
                selected.append(candidate)
        artifacts.append(dict(library=name, baseline=str(baseline), current=str(current),
            baseline_source_digest=roots[0][0]['source_digest'],
            current_source_digest=roots[1][0]['source_digest']))
    if not selected:
        raise InputError('SR_AFFECTED_FUNCTIONS: changed cohort is empty')
    selected.sort(key=lambda c: (c.library, c.entry, c.function_id))
    return tuple(selected), dict(name=ADDITION_POLICY if include_source_additions else POLICY,
                                 emissions=artifacts)


def validate_affected_function_cohort(candidates, declaration):
    if not isinstance(declaration, dict) or declaration.get('name') not in {POLICY, ADDITION_POLICY}:
        raise InputError('SR_AFFECTED_FUNCTIONS: static declaration required')
    rows = declaration.get('emissions', [])
    baselines = {r['library']: Path(r['baseline']) for r in rows}
    if len(baselines) != len(rows):
        raise InputError('SR_AFFECTED_FUNCTIONS: duplicate library binding')
    selected, actual = affected_function_cohort(candidates, baselines,
        include_source_additions=declaration['name'] == ADDITION_POLICY)
    if actual != declaration:
        raise InputError('SR_AFFECTED_FUNCTIONS: frozen emission binding differs')
    return selected

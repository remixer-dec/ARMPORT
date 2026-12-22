"""Retain baseline bytes for owners lacking an isolated execution contract.

An isolated B3 function has no native catch stack. Such an owner cannot be
qualified by binding sr_resume as an ordinary indirect branch. Preserve its
complete baseline translation instead, before declaring the changed cohort.
The same applies to unresolved code transfers: a deliberate unowned/ISA trap
cannot stand in for executing the missing callee in differential qualification.
"""
from collections import Counter, defaultdict
from dataclasses import replace
from pathlib import Path
import re

from .errors import InputError
from .io import read_json, read_jsonl, sha256_files, stable_digest


POLICY = 'preserve_unisolatable_runtime_owners_v2'
_UNISOLATABLE_TRANSFERS = frozenset({'resume', 'trap:SR_UNOWNED', 'trap:SR_ISA_MISMATCH'})
_SOURCE_FIELDS = ('function', 'guest_pc', 'rva', 'size', 'isa', 'encoding',
                  'instruction', 'it_cond', 'ownership', 'shared_tail')
_PUBLIC = re.compile(r'^\s*\.globl\s+(\S+)\s*$', re.MULTILINE)
_REFERENCES = re.compile(r'(?<![A-Za-z0-9_.$])sr_[A-Za-z0-9_.$]+')
_DEFINITIONS = re.compile(r'^\s*(sr_[A-Za-z0-9_.$]+):', re.MULTILINE)
_EH_DATA = re.compile(r'^\.section \.data\.rel\.ro\.sr_eh[^\n]*\n.*?^\.text\s*$',
                      re.MULTILINE | re.DOTALL)


def _external_references(text):
    # Optimizer-generated local labels may also use the sr_ prefix. Only
    # undefined names require another owner/runtime provider; public entries
    # are validated separately before restoring the complete baseline body.
    return set(_REFERENCES.findall(text)) - set(_DEFINITIONS.findall(text))


def require_isolated_runtime_contract(candidates):
    """Reject a whole frozen scope before scheduling isolated execution."""
    grouped = defaultdict(set)
    for item in candidates:
        if item.emission_dir is None:
            raise InputError('SR_FUNCTION_PLAN: runtime admission needs emitted maps')
        grouped[Path(item.emission_dir)].add(item.function_id)
    unsupported = set()
    for directory, names in grouped.items():
        for row in read_jsonl(directory / 'sr-map.jsonl.gz'):
            if row['function'] in names and row.get('transfer') in _UNISOLATABLE_TRANSFERS:
                unsupported.add((directory, row['function']))
    if unsupported:
        raise InputError('SR_FUNCTION_PLAN: isolated_runtime_contract_missing owners=%d; '
                         'preserve their baseline translation before freezing the changed scope'
                         % len(unsupported))


def preserve_runtime_owners(items, baseline_dir, function_dir=None, progress=None):
    """Return emitted owners with a statically selected baseline component.

    Sharing closure includes every overlapping owner, so restoring one owner
    cannot introduce inconsistent rewrites of the same source instruction.
    Source encodings, entry symbols and resume sites must agree exactly.
    Existing artifact identities are validated, never rewritten in place.
    Items a parallel worker already wrote (``imports`` set, text cleared) are
    read back from ``function_dir``; preserved owners return with their
    baseline text to be written over them.
    """
    baseline_dir = Path(baseline_dir)
    summary = read_json(baseline_dir / 'emit-summary.json')
    if (summary.get('decision') != 'PASS'
            or summary['assembly']['assembled'] != summary['functions']
            or summary['assembly']['failures']):
        raise InputError('SR_RUNTIME_BASELINE: complete assembled baseline required')
    files = sorted((baseline_dir / 'functions').glob('*.s'))
    sources = dict(zip((p.name for p in files), sha256_files(files, progress=progress)))
    if stable_digest(sources) != summary['source_digest']:
        raise InputError('SR_RUNTIME_BASELINE: baseline source artifact differs')
    old = defaultdict(list)
    owners = defaultdict(set)
    from .sr_map_records import _share_record_values
    shared = {}
    for row in read_jsonl(baseline_dir / 'sr-map.jsonl.gz'):
        _share_record_values((row,), shared)
        old[row['function']].append(row)
        owners[row['guest_pc']].add(row['function'])
    current = {item.records[0]['function']: item for item in items}
    if len(current) != len(items) or set(current) != set(old):
        raise InputError('SR_RUNTIME_BASELINE: complete matching owner sets required')
    selected = set()
    for name, item in current.items():
        if any(row.get('transfer') in _UNISOLATABLE_TRANSFERS
               for row in (*old[name], *item.records)):
            selected.add(name)
        for row in item.records:
            owners[row['guest_pc']].add(name)
    direct = len(selected)
    pending = list(sorted(selected))
    while pending:
        name = pending.pop()
        for row in (*old[name], *current[name].records):
            for neighbour in owners[row['guest_pc']] - selected:
                selected.add(neighbour)
                pending.append(neighbour)
    result = []
    exact = set()
    for item in items:
        name = item.records[0]['function']
        if name not in selected:
            result.append(item)
            continue
        rows = old[name]
        if (len(rows) != len(item.records)
                or any(any(a.get(key) != b.get(key) for key in _SOURCE_FIELDS)
                       for a, b in zip(rows, item.records))
                or [r['guest_pc'] for r in rows if r.get('transfer') == 'resume']
                != [r['guest_pc'] for r in item.records if r.get('transfer') == 'resume']
                or any(r.get('symbol') != item.symbol for r in rows)):
            raise InputError('SR_RUNTIME_BASELINE: source/owner/resume contract differs')
        text = (baseline_dir / 'functions' / (item.symbol + '.s')).read_text()
        current_text = item.text
        if item.imports is not None:
            if function_dir is None:
                raise InputError('SR_RUNTIME_BASELINE: written owner source needs its directory')
            current_text = (Path(function_dir) / (item.symbol + '.s')).read_text()
        if sorted(_PUBLIC.findall(text)) != sorted(_PUBLIC.findall(current_text)):
            raise InputError('SR_RUNTIME_BASELINE: exported entries differ')
        # Restoring baseline bytes removes optimizer-only runtime helpers.
        # Every retained baseline dependency must still be present, while a
        # dependency used solely by the discarded candidate body is irrelevant.
        if (not _external_references(text) <= _external_references(current_text)
                or _EH_DATA.findall(text) != _EH_DATA.findall(current_text)):
            raise InputError('SR_RUNTIME_BASELINE: runtime dependencies or catch-pad metadata differ')
        exact.update(r['guest_pc'] for r in rows)
        result.append(replace(item, text=text, records=[dict(r) for r in rows],
            counters=Counter(r['transfer'] for r in rows), engine_counts={}, imports=None))
    reasons = Counter(row.get('transfer') for name in current
        for row in current[name].records
        if row.get('transfer') in _UNISOLATABLE_TRANSFERS)
    return result, dict(policy=POLICY, baseline=str(baseline_dir.resolve()),
        baseline_source_digest=summary['source_digest'], runtime_owners=direct,
        preserved_owners=len(selected), preserved_exact_pcs=len(exact),
        runtime_transfer_counts=dict(sorted(reasons.items())),
        qualification='unchanged baseline; no new execution promotion')

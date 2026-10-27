"""Persistent static B3 indexes; never execution evidence or loaded pointers.

All entries share one byte-bound input manifest. The existing immutable cache
provides compressed records, checksums, atomic publication and disk quotas.
Numeric instruction maps use packed rows instead of millions of JSON integers.
"""
from __future__ import annotations

import base64
from dataclasses import fields
import importlib.metadata
from pathlib import Path
import struct
import time
import zlib

from .errors import InputError
from .io import read_json
from .sr_static_stage_cache import implementation_inputs
from .sr_work_cache import work_environment_identity


def initialization_inputs(args, specs, script):
    """Enumerate every static input read by the cached computations.

    Generated assembly and affected baselines are actual inputs, not claims in
    emission summaries. Logical labels permit relocation of identical inputs.
    Native libraries are reloaded and capability checks run in every process.
    """
    paths, _ = implementation_inputs(script, Path(script).resolve().parents[1]/'src/armport')
    paths['implementation/driver'] = Path(script)
    paths['runner'] = args.target_runner or specs[0][3]/'function-target-runner.so'
    paths['support/entries'] = args.support_emit/'entries.jsonl'
    paths.update({'prelinked/'+p.name: p for p in args.prelinked_dir.iterdir() if p.is_file()})

    def emission(label, root):
        for name in ('emit-summary.json', 'entries.jsonl', 'sr-map.jsonl.gz'):
            paths[label+'/'+name] = root/name
        for path in sorted((root/'functions').glob('*.s')):
            paths[label+'/functions/'+path.name] = path

    for name, packets, emit, target, coverage in specs:
        paths[name+'/packets'] = packets
        emission(name+'/emission', emit)
        paths[name+'/coverage-map'] = coverage/'coverage-map.jsonl.gz'
        paths[name+'/coverage-image'] = coverage/'coverage-intercept.so'
        paths[name+'/intercepts'] = target/'intercepts.S'
        if getattr(args, 'native_helper_plan', None) is not None:
            inventory = packets.parent/'module_inventory.json'
            paths[name+'/source-inventory'] = inventory
            paths[name+'/original-source'] = Path(read_json(inventory)['input'])
    plans = [('plan', args.pilot)]
    if getattr(args, 'native_helper_plan', None) is not None:
        plans.append(('helper-plan', args.native_helper_plan))
    for label, plan in plans:
        for name in ('pilot-summary.json', 'pilot-functions.jsonl'):
            paths[label+'/'+name] = plan/name
        summary = read_json(plan/'pilot-summary.json')
        for row in summary.get('pilot', {}).get('affected_functions', {}).get('emissions', []):
            emission(label+'/baseline/'+row['library'], Path(row['baseline']))
    return paths


def _stats(paths):
    return {name: (s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns)
            for name, path in paths.items() for s in (path.stat(),)}


class InitializationCache:
    def __init__(self, cache, paths, *, parameters=None, policy='reuse', progress=None):
        if policy not in ('reuse', 'fresh', 'off'):
            raise InputError('SR_INIT_CACHE: invalid static read policy')
        self.cache, self.paths, self.policy = cache, paths, policy
        self.records = []
        started = time.monotonic()
        self.stats = _stats(paths) if policy != 'off' else {}
        packages = {}
        for name in ('pyelftools', 'capstone'):
            try:
                packages[name] = importlib.metadata.version(name)
            except importlib.metadata.PackageNotFoundError:
                packages[name] = None
        self.binding = dict(schema='sr-b3-initialization-v1', parameters=parameters or {},
            packages=packages, inputs=work_environment_identity(paths, progress=progress)) if policy != 'off' else {}
        self.require_unchanged()
        self.binding_seconds = time.monotonic()-started

    def require_unchanged(self):
        if self.policy != 'off' and _stats(self.paths) != self.stats:
            raise InputError('SR_INIT_CACHE: inputs changed during initialization; bytes preserved')

    def get(self, section, build, *, encode=lambda value: value, decode=lambda value: value):
        started = time.monotonic()
        binding = dict(self.binding, section=section)
        raw = self.cache.load_prepared(binding) if self.policy == 'reuse' else None
        hit = raw is not None
        publication = 'none'
        try:
            if hit:
                result = decode(raw)
            else:
                result = build()  # A failed computation never publishes a record.
                if self.policy != 'off':
                    raw = encode(result)
                    self.require_unchanged()
                    publication = self.cache.store_prepared(binding, raw)
                    if publication == 'exists' and self.cache.load_prepared(binding) != raw:
                        raise InputError('SR_INIT_CACHE: recomputed %s differs; bytes preserved' % section)
            self.require_unchanged()
        except (ValueError, TypeError, KeyError, AttributeError, struct.error, zlib.error) as error:
            raise InputError('SR_INIT_CACHE: invalid %s index; bytes preserved' % section) from error
        elapsed = time.monotonic()-started
        self.records.append(dict(section=section, hit=hit, seconds=round(elapsed, 6),
                                 publication=publication))
        print('sr-init-cache section=%s result=%s seconds=%.3f publication=%s' % (
            section, 'HIT' if hit else 'MISS', elapsed, publication), flush=True)
        return result

    def snapshot(self):
        return dict(policy=self.policy, binding_seconds=round(self.binding_seconds, 6),
            hits=sum(row['hit'] for row in self.records),
            misses=sum(not row['hit'] for row in self.records), sections=list(self.records))


def candidates_record(candidates):
    # PC tuples already live in the map index: retain the candidate's scalar
    # facts only. Reattach the current emission path after cache relocation.
    return [{f.name: getattr(candidate, f.name) for f in fields(candidate)
             if f.name not in {'exact_pc_values', 'emission_dir'}} for candidate in candidates]


def restore_candidates(rows, library, emit, mapped):
    from .sr_verify_fn import SrFunctionCandidate
    result, seen = [], set()
    for row in rows:
        owner = row['function_id']
        if (row['library'] != library or owner in seen or owner not in mapped
                or row['exact_pcs'] != len(mapped[owner])):
            raise ValueError('candidate owner differs')
        seen.add(owner)
        pcs = mapped[owner]
        if any(b <= a for a, b in zip(pcs, pcs[1:])):
            pcs = tuple(sorted(set(pcs)))
        result.append(SrFunctionCandidate(**row, exact_pc_values=pcs,
                                          emission_dir=emit.resolve()))
    if not result:
        raise ValueError('candidate index is empty')
    return tuple(result)


def selected_record(selected):
    return [[item.library, item.function_id] for item in selected]


def validate_static_plan(records, summary, candidates, **options):
    from .sr_verify_fn import validate_function_plan
    from .sr_runtime_owner_baseline import require_isolated_runtime_contract
    selected = validate_function_plan(records, summary, candidates, **options)
    require_isolated_runtime_contract(selected)
    return selected


def restore_selected(rows, candidates):
    keys = [tuple(row) for row in rows]
    if not keys or len(keys) != len(set(keys)):
        raise ValueError('selected owner index differs')
    return tuple(candidates[key] for key in keys)


def helpers_record(index):
    return dict(dependencies=[[lib, owner, list(helpers)]
                             for (lib, owner), helpers in sorted(index.dependencies.items())],
                unadmitted=[list(key) for key in sorted(index.unadmitted_helpers)])


def restore_helpers(record, eligible, packets):
    from .sr_native_helpers import NativeHelperIndex
    if set(record) != {'dependencies', 'unadmitted'}:
        raise ValueError('helper fields differ')
    index = NativeHelperIndex.__new__(NativeHelperIndex)
    index.eligible, index.packets = frozenset(eligible), packets
    index.dependencies = {}
    for lib, owner, helpers in record['dependencies']:
        key = (lib, owner)
        if (key not in index.eligible or key in index.dependencies
                or helpers != sorted(set(helpers))
                or any((lib, helper) not in index.eligible for helper in helpers)):
            raise ValueError('helper dependency differs')
        index.dependencies[key] = tuple(helpers)
    if index.dependencies.keys() != index.eligible:
        raise ValueError('helper domain differs')
    index.unadmitted_helpers = frozenset(tuple(key) for key in record['unadmitted'])
    if not index.unadmitted_helpers <= index.eligible:
        raise ValueError('unadmitted helper differs')
    index._closures = {}  # Cheap bounded worklists; source packets stay shared.
    return index


_RANGE = struct.Struct('<III')
_PC = struct.Struct('<I')


def _pack(rows, layout):
    packed = bytearray(len(rows)*layout.size)
    for i, row in enumerate(rows):
        layout.pack_into(packed, i*layout.size, *row)
    # Compress each numeric column before JSON framing: large libraries then
    # fit the existing 64 MiB prepared-record bound without raising its limit.
    return [len(rows), base64.b64encode(zlib.compress(packed, level=1)).decode('ascii')]


def _unpack(value, layout):
    count, encoded = value
    if type(count) is not int or not 0 <= count <= 64*1024**2//layout.size:
        raise ValueError('numeric index extent differs')
    compressed = base64.b64decode(encoded, validate=True)
    decoder = zlib.decompressobj()
    raw = decoder.decompress(compressed, count*layout.size+1)
    if (len(raw) != count*layout.size or not decoder.eof
            or decoder.unused_data or decoder.unconsumed_tail):
        raise ValueError('numeric index extent differs')
    return tuple(layout.iter_unpack(raw))


def ranges_record(ranges):
    return {symbol: _pack(rows, _RANGE) for symbol, rows in ranges.items()}


def restore_ranges(record):
    ranges = {}
    for symbol, value in record.items():
        if not isinstance(symbol, str) or not symbol:
            raise ValueError('instruction owner differs')
        rows = _unpack(value, _RANGE)
        if any(start % 4 or end % 4 or end <= start for start, end, _ in rows):
            raise ValueError('instruction range differs')
        if rows != tuple(sorted(rows)):
            raise ValueError('instruction order differs')
        ranges[symbol] = rows
    return ranges


def map_record(index):
    return dict(ranges=ranges_record(index.pc_ranges),
        pcs={owner: _pack(tuple((pc,) for pc in values), _PC)
             for owner, values in index.mapped_pc_values.items()},
        transfers={owner: [[r.owner_symbol, r.guest_pc, r.source_size, r.host_return_offset, r.transfer]
                           for r in values] for owner, values in index.transfers.items()})


def restore_map(record):
    from .sr_b3 import SrTargetMapIndex, SrTargetTransfer
    if set(record) != {'ranges', 'pcs', 'transfers'}:
        raise ValueError('map fields differ')
    pcs = {owner: tuple(pc for (pc,) in _unpack(value, _PC))
           for owner, value in record['pcs'].items()}
    transfers = {}
    for owner, values in record['transfers'].items():
        if owner not in pcs:
            raise ValueError('transfer owner differs')
        transfers[owner] = tuple(SrTargetTransfer(owner, *row) for row in values)
    return SrTargetMapIndex(transfers, restore_ranges(record['ranges']), pcs)


def blocks_record(blocks):
    return {owner: [[b.function_symbol, b.counter_symbol, b.counter_index, b.guest_pc, b.rva]
                    for b in rows] for owner, rows in blocks.items()}


def restore_blocks(record):
    from .sr_coverage_fn import SrCoverageBlock
    return {owner: tuple(SrCoverageBlock(owner, *row) for row in rows)
            for owner, rows in record.items()}

#!/usr/bin/env python3
"""Freeze the exact-PC-weighted SR-B3 S-tier pilot before execution."""

from __future__ import annotations

import argparse
import gc
import heapq
import multiprocessing
import re
import sys
import time
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

from armport.io import read_jsonl, stable_digest, write_json, write_jsonl
from armport.progress_reporting import ProgressReporter
from armport.sr_static_stage_cache import StaticStageCache, emission_inputs
from armport.sr_curl_deferral import defer_curl_candidates, private_curl_helpers
from armport.sr_verify_fn import (
    admit_s_tier_candidates,
    load_function_candidates,
    pilot_promotion_report,
    select_stratified_pilot,
)


def parser() -> argparse.ArgumentParser:
    value = argparse.ArgumentParser(description=__doc__)
    value.add_argument(
        "--library", action="append", required=True,
        metavar="NAME:PACKETS:EMIT_LIBRARY:S_TIER",
    )
    value.add_argument("--count", type=int, default=300)
    value.add_argument('--defer-curl', action='store_true',
                       help='predeclare named curl owners as deferred, never verified stub successes')
    value.add_argument('--defer-curl-private', action='store_true',
                       help='also defer statically exclusive private curl components; bind packet ownership proof')
    value.add_argument('--min-exact-pc-ratio',type=float,default=0.4,
                       help='minimum statically predeclared exact-PC fraction after admission (default 0.4)')
    value.add_argument("--all-s-tier", action="store_true",
                       help="freeze every statically admitted S-tier function, not a successful execution subset")
    value.add_argument('--affected-baseline', action='append', default=[], metavar='NAME:EMIT_LIBRARY',
                       help='freeze every changed generated function; explicit emitter qualification scope, no D-tier')
    value.add_argument('--canary', action='store_true',
                       help='freeze a stratified canary from the complete affected-function cohort')
    value.add_argument('--include-source-additions', action='store_true',
                       help='predeclare every added source owner alongside changed owners')
    value.add_argument('--require-function', action='append', default=[], metavar='LIBRARY:FUNCTION',
                       help='include a statically required owner in the canary')
    value.add_argument('--change-cover', type=int, metavar='K',
                       help='with --canary: first select owners until every emitted change shape '
                            'against the affected baseline occurs K times, then fill --count by strata')
    value.add_argument('--exclude-plan', type=Path, metavar='PLAN_DIR',
                       help='with --change-cover: owners of this frozen plan count toward the cover '
                            'but are not selected again')
    value.add_argument('--workers', type=int, default=4,
                       help='processes reading emitted sources for --change-cover (default 4)')
    value.add_argument("-o", "--output-dir", type=Path, required=True)
    return value


# Emitted instructions are compared without register numbers, immediates or
# labels, so one optimizer rewrite has one shape wherever it applies.
_LABEL = re.compile(r'\.L\w+|\bsr_\w+')
_REGISTER = re.compile(r'\b([wxbhsdqv])(?:\d+|zr|sp)\b')
_IMMEDIATE = re.compile(r'#-?(?:0x[0-9a-fA-F]+|\d+)')


def instruction_shape(line: str) -> str | None:
    text = line.split('//', 1)[0].strip()
    if not text or text.startswith('.') or text.endswith(':'):
        return None
    mnemonic, _, operands = text.partition(' ')
    operands = _IMMEDIATE.sub('#', _REGISTER.sub(r'\1', _LABEL.sub('L', operands)))
    return (mnemonic + ' ' + operands.replace(' ', '')).rstrip()


def _shape_grams(path: Path) -> Counter:
    if not path.is_file():
        return Counter()  # An added source owner has no baseline body.
    shapes = [shape for shape in map(instruction_shape, path.read_text().splitlines()) if shape]
    return Counter(shapes) + Counter(a + ' ; ' + b for a, b in zip(shapes, shapes[1:]))


def change_features(paths: tuple[Path, Path]) -> frozenset[str]:
    """Removed and added instruction shapes and adjacent pairs, as multisets."""
    before, after = map(_shape_grams, paths)
    return frozenset(['-' + key for key in before - after] + ['+' + key for key in after - before])


def change_cover(features, k, covered=()):
    """Greedy owners until each feature occurs min(K, carriers) times.

    ``covered`` owners already count toward K but are never selected.
    """
    counts = Counter(feature for values in features.values() for feature in values)
    need = {feature: min(k, count) for feature, count in counts.items()}
    for key in covered:
        for feature in features.get(key, ()):
            need[feature] -= 1
    def gain(key):
        return sum(1 for feature in features[key] if need[feature] > 0)
    heap = [(-gain(key), key) for key in sorted(features) if key not in covered]
    heapq.heapify(heap)
    selected = []
    while heap:
        negative, key = heapq.heappop(heap)
        current = gain(key)
        if current == 0:
            continue
        if current != -negative:
            heapq.heappush(heap, (-current, key))
            continue
        for feature in features[key]:
            need[feature] -= 1
        selected.append(key)
    return selected, len(counts), sum(1 for value in need.values() if value > 0)


def sample_changed_functions(cohort, baselines, *, k, count, excluded, workers):
    """Select the change cover, then fill ``count`` with the stratified rule."""
    # The affected cohort already proved both emissions share entry symbols.
    symbols = {}
    for library, emission in {c.library: c.emission_dir for c in cohort}.items():
        symbols[library] = {row['function']: row['symbol']
                            for row in read_jsonl(Path(emission)/'entries.jsonl')
                            if row['kind'] == 'primary_function_entry'}
    ordered = sorted(cohort, key=lambda c: (c.library, c.entry, c.function_id))
    jobs = [(Path(baselines[c.library])/'functions'/(symbols[c.library][c.function_id]+'.s'),
             Path(c.emission_dir)/'functions'/(symbols[c.library][c.function_id]+'.s'))
            for c in ordered]
    # Children read only their job paths. Freeze the loaded cohort so their
    # collections do not copy every inherited page.
    gc.freeze()
    try:
        with ProcessPoolExecutor(workers, mp_context=multiprocessing.get_context('fork')) as pool:
            computed = list(pool.map(change_features, jobs, chunksize=64))
    finally:
        gc.unfreeze()
    keys = [(c.library, c.entry, c.function_id) for c in ordered]
    features = dict(zip(keys, computed))
    covered = {key for key in keys if (key[0], key[2]) in excluded}
    selected, total, short = change_cover(features, k, covered)
    by_key = dict(zip(keys, ordered))
    chosen = {(key[0], key[2]): by_key[key] for key in selected}
    remaining = [c for c in ordered if (c.library, c.function_id) not in chosen
                 and (c.library, c.function_id) not in excluded]
    if count > len(chosen) and remaining:
        for item in select_stratified_pilot(remaining, count=count - len(chosen)):
            chosen[(item.library, item.function_id)] = item
    report = dict(policy='change-cover-v1', change_cover=k, change_features=total,
                  features_below_cover=short, cover_functions=len(selected),
                  excluded_functions=len(covered), requested_functions=count)
    return tuple(sorted(chosen.values(), key=lambda c: (c.library, c.entry, c.function_id))), report


class PhaseProgress:
    """Forward-only stage bar; each counted pass reports a measured phase ETA."""

    SPANS = {'bind persistent cache inputs': (0, 40), 'load candidates': (40, 50),
             'hash emitted sources': (50, 92), 'runtime owner contract': (92, 95),
             'change signatures': (95, 98), 'freeze plan': (98, 100)}

    def __init__(self, reporter):
        self.reporter, self.phase, self.started, self.last = reporter, None, 0.0, 0.0

    def __call__(self, phase, completed=0, total=0, workers=1):
        now = time.monotonic()
        if phase != self.phase:
            self.phase, self.started = phase, now
        elif now - self.last < 1 and completed < total:
            return
        self.last = now
        low, high = self.SPANS[phase]
        fraction = completed / total if total else 0.0
        values = dict(stage='static plan', phase=phase, eta_scope='phase',
                      progress=low + (high - low) * fraction,
                      cpus_active=workers if completed < total or not total else 0,
                      cpus_total=workers)
        if total:
            values.update(items_completed=completed, items_total=total)
            if completed:
                values['eta'] = (now - self.started) * (total - completed) / completed
        self.reporter.report(**values)


def library_spec(value: str) -> tuple[str, Path, Path, Path]:
    fields = value.split(":", 3)
    if len(fields) != 4 or not fields[0]:
        raise argparse.ArgumentTypeError("library spec needs NAME:PACKETS:EMIT_LIBRARY:S_TIER")
    return fields[0], *(Path(field) for field in fields[1:])


def main() -> int:
    args = parser().parse_args()
    if args.include_source_additions and not args.affected_baseline:
        raise SystemExit('--include-source-additions requires the complete affected baseline composition')
    if args.canary and not args.affected_baseline:
        raise SystemExit('--canary requires the complete affected baseline composition')
    if args.change_cover is not None and (not args.canary or args.change_cover < 1):
        raise SystemExit('--change-cover requires --canary and a positive cover')
    if args.exclude_plan is not None and args.change_cover is None:
        raise SystemExit('--exclude-plan requires --change-cover')
    if args.workers < 1:
        raise SystemExit('--workers must be positive')
    if args.output_dir.exists() and any(args.output_dir.iterdir()):
        raise SystemExit(f"output namespace is not empty: {args.output_dir}")
    inputs, emission_locations, baseline_locations = {}, {}, {}
    for raw in args.library:
        name, packets, emit, s_tier = library_spec(raw)
        emission_locations[name] = str(emit.resolve())
        inputs[name + '/packets'], inputs[name + '/s-tier'] = packets, s_tier
        inputs.update({name + '/emission/' + key: path
                       for key, path in emission_inputs(emit).items()})
    for raw in args.affected_baseline:
        name, baseline = raw.split(':', 1)
        baseline_locations[name] = str(Path(baseline).resolve())
        inputs.update({name + '/baseline/' + key: path
                       for key, path in emission_inputs(Path(baseline)).items()})
    if args.exclude_plan is not None:
        inputs['exclude/functions'] = args.exclude_plan/'pilot-functions.jsonl'
    files = ['pilot-functions.jsonl', 'pilot-summary.json']
    if args.defer_curl or args.defer_curl_private:
        files.append('deferred-functions.jsonl')
    reporter = ProgressReporter(script_name='sr-function-pilot-plan')
    phases = PhaseProgress(reporter)
    phases('bind persistent cache inputs')
    cache = StaticStageCache(stage='sr-static-plan', parameters={
        **{key: value for key, value in vars(args).items()
           if key not in ('output_dir', 'library', 'affected_baseline', 'exclude_plan', 'workers')},
        # Declarations retain emission locations. Per-run S-tier/output paths
        # do not belong in the key: their exact bytes are bound above.
        'emission_locations': emission_locations,
        'baseline_locations': baseline_locations},
        inputs=inputs, script=Path(__file__), files=files,
        summary='pilot-summary.json', decision='READY',
        progress=lambda done, total, workers: phases(
            'bind persistent cache inputs', done, total, workers))
    if cache.restore(args.output_dir) is not None:
        cache.report(reporter, hit=True)
        return 0
    candidates = []
    s_tier_records = []
    packets_by_library = {}
    for index, raw in enumerate(args.library):
        phases('load candidates', index, len(args.library))
        name, packets, emit, s_tier = library_spec(raw)
        records = tuple(read_jsonl(packets))
        packets_by_library[name] = records
        candidates.extend(load_function_candidates(
            library=name, packets=packets, emit_library_dir=emit, packet_records=records,
        ))
        s_tier_records.extend(read_jsonl(s_tier))
    affected = None
    if args.affected_baseline:
        from armport.sr_affected_functions import affected_function_cohort
        if args.all_s_tier or args.defer_curl or args.defer_curl_private:
            raise SystemExit('affected-function scope cannot be combined with S-tier/curl selection')
        fields = [raw.split(':', 1) for raw in args.affected_baseline]
        if any(len(row) != 2 for row in fields) or len({r[0] for r in fields}) != len(fields):
            raise SystemExit('affected baseline needs unique NAME:EMIT_LIBRARY bindings')
        cohort, affected = affected_function_cohort(candidates, dict(fields), progress=phases,
            include_source_additions=args.include_source_additions)
    else:
        cohort = admit_s_tier_candidates(candidates, s_tier_records)
    deferral = None
    if args.defer_curl or args.defer_curl_private:
        helpers = private_curl_helpers(packets_by_library) if args.defer_curl_private else None
        cohort, deferred, deferral = defer_curl_candidates(cohort, private_helpers=helpers)
    from armport.sr_runtime_owner_baseline import require_isolated_runtime_contract
    phases('runtime owner contract')
    require_isolated_runtime_contract(cohort)
    sampling = None
    if args.change_cover is not None:
        phases('change signatures')
        excluded = set()
        if args.exclude_plan is not None:
            excluded = {(row['library'], row['function_id'])
                        for row in read_jsonl(args.exclude_plan/'pilot-functions.jsonl')}
        pilot, sampling = sample_changed_functions(
            cohort, dict(raw.split(':', 1) for raw in args.affected_baseline),
            k=args.change_cover, count=args.count, excluded=excluded, workers=args.workers)
    phases('freeze plan')
    if sampling is None:
        pilot = (cohort if args.all_s_tier or affected is not None and not args.canary
                 else select_stratified_pilot(cohort, count=args.count))
    if args.require_function:
        required = {tuple(value.split(':',1)) for value in args.require_function}
        members = {(item.library,item.function_id):item for item in cohort}
        if not args.canary or any(len(key) != 2 for key in required) or not required <= members.keys():
            raise SystemExit('required canary owner is outside the predeclared cohort')
        selected = {(item.library,item.function_id):item for item in pilot}
        selected.update((key,members[key]) for key in required)
        pilot = tuple(sorted(selected.values(), key=lambda c:(c.library,c.entry,c.function_id)))
    promotion = pilot_promotion_report(pilot, cohort)
    if sampling is not None:
        # Inside the promotion record, the standard plan identity binds it.
        sampling['selected_functions'] = len(pilot)
        promotion['sampling'] = sampling
    if affected is not None:
        promotion['affected_functions'] = affected
    if deferral is not None:
        promotion['cohort_policy'] = deferral
    if not 0 < args.min_exact_pc_ratio <= 1 or promotion['exact_pc']['ratio'] < args.min_exact_pc_ratio:
        raise SystemExit('SR_FUNCTION_PLAN: exact-PC admission threshold failed')
    records = [{
        "schema_version": 1,
        "library": item.library,
        "function_id": item.function_id,
        "entry": item.entry,
        "exact_pcs": len(item.exact_pc_values),
        "mapped_pc_copies": item.exact_pcs,
        "basic_blocks": item.basic_blocks,
        "code_size": item.code_size,
        "strata": list(item.strata),
    } for item in pilot]
    scope = 'frozen_pilot'
    if args.all_s_tier:
        scope = 'all_non_curl' if deferral is not None else 'all_s_tier'
    if affected is not None and not args.canary:
        scope = 'affected_functions'
    summary = {
        "schema_version": 1,
        "decision": "READY",
        "scope": scope,
        "cohort": {
            "functions": len(cohort),
            "exact_pcs": len({
                (item.library, pc) for item in cohort for pc in item.exact_pc_values
            }),
            "mapped_pc_copies": sum(item.exact_pcs for item in cohort),
        },
        "pilot": promotion,
        "artifact_identity": stable_digest({"pilot": records, "cohort": promotion}),
    }
    if sampling is not None:
        summary['sampling'] = sampling
    args.output_dir.mkdir(parents=True, exist_ok=True)
    write_jsonl(args.output_dir / "pilot-functions.jsonl", records)
    write_json(args.output_dir / "pilot-summary.json", summary)
    if deferral is not None:
        write_jsonl(args.output_dir/'deferred-functions.jsonl', [dict(
            library=c.library, function_id=c.function_id, entry=c.entry,
            exact_pcs=len(c.exact_pc_values), status='DEFERRED_CURL', promoted=False) for c in deferred])
        print('curl-deferral functions=%d exact_PC=%d original_scope_PC=%d promotion=NONE' % (
            deferral['deferred_functions'],deferral['deferred_exact_pcs'],deferral['original_exact_pcs']))
    exact = promotion["exact_pc"]
    print(
        f"sr-b3-pilot-plan=READY functions={len(pilot)}/{len(cohort)} "
        f"exact_pc={exact['numerator']}/{exact['denominator']} "
        f"ratio={exact['ratio']:.6f}"
    )
    cache.report(reporter, hit=False, publication=cache.publish(args.output_dir))
    return 0


if __name__ == "__main__":
    sys.exit(main())

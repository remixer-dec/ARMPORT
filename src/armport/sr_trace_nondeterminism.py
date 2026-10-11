"""Source-bound output masks for record-only L4 comparison.

Only fields observed varying in two source captures can be masked. Input
arguments, pointer correspondence, payload extents and call order stay strict.
The source captures are revalidated when the immutable mask is consumed.
"""
from collections import Counter
from pathlib import Path

from .io import read_json, sha256_file, stable_digest
from .sr_replay import _difference, _Pointers, build_replay_plan, read_trace
from .sr_trace import EVENT_NAMES, TraceError, _compare_runs, _pointer_class, load_trace_plan


def build_output_mask(plan_path, sources, *, scenario, source_payloads=None):
    if len(sources) != 2 or Path(sources[0]).resolve() == Path(sources[1]).resolve():
        raise TraceError('SR_E2_MASK_SOURCES: two distinct source artifacts required')
    if scenario not in {'M1', 'M3', 'M4', 'M5'}:
        raise TraceError('SR_E2_MASK_SCENARIO: unsupported scenario')
    plan = load_trace_plan(Path(plan_path))
    rows = [read_trace(Path(p), plan) for p in sources]
    formats = plan.get('replay_capture', {}).get('pre_format_payloads') is True
    if formats:
        from .sr_replay_payloads import load_payloads
        from .sr_variadic import resolve_format_arguments
        if source_payloads is None or len(source_payloads) != 2:
            raise TraceError('SR_E2_MASK_SOURCES: both authenticated source format payloads required')
        rows = [resolve_format_arguments(records, plan,
            load_payloads(Path(payload), plan, sha256_file(Path(trace)), records))
            for trace, payload, records in zip(sources, source_payloads, rows, strict=True)]
    elif source_payloads is not None:
        raise TraceError('SR_E2_MASK_SOURCES: legacy source contract has no format payload extension')
    indexes = [{(r['thread'], r['sequence']): r for r in run} for run in rows]
    masks, reasons, unaligned, pointers = {}, Counter(), set(), _Pointers()
    for thread, sequence in sorted(indexes[0].keys() | indexes[1].keys()):
        a, b = [index.get((thread, sequence)) for index in indexes]
        if a is None or b is None or (a['kind'], a['name']) != (b['kind'], b['name']):
            reasons['missing_record' if a is None or b is None else 'call_order'] += 1
            unaligned.add(thread)
        # Once a thread loses alignment, subsequent coincident names cannot
        # establish corresponding calls or additional output permissions.
        if thread in unaligned or a['kind'] != 'call':
            continue
        # Changed input is a possible cause of changed output, not evidence
        # of nondeterminism. Preserve the comparator's injective pointer map.
        if _difference(a, b, pointers, results=False) is not None:
            continue
        if _pointer_class(a['return_class']):
            pointers.equal(a['return_class'], a['result'][0], b['result'][0])
        name = a['name']
        mask = masks.setdefault(name, dict(result_words=set(), errno=False, post_buffers=set()))
        if not _pointer_class(a['return_class']):
            mask['result_words'].update(i for i, (x, y) in enumerate(zip(a['result'], b['result'], strict=True)) if x != y)
        mask['errno'] |= a['errno'] != b['errno']
        left = {(x['argument'], x['phase']): x for x in a['buffers']}
        right = {(x['argument'], x['phase']): x for x in b['buffers']}
        for key in left.keys() & right.keys():
            x, y = left[key], right[key]
            if (key[1] == 'post' and x['length'] == y['length'] and x['flags'] == y['flags'] == 0
                    and x['sha256'] != y['sha256']):
                mask['post_buffers'].add(key[0])
    fields = {name: dict(result_words=sorted(m['result_words']), errno=m['errno'],
                        post_buffers=sorted(m['post_buffers']))
              for name, m in sorted(masks.items()) if any(m.values())}
    result = dict(schema='armport_sr_e2_output_mask_v1', scenario=scenario,
                  trace_plan_id=plan['trace_plan_id'],
                  sources=[dict(path=str(Path(p).resolve()), sha256=sha256_file(Path(p))) for p in sources],
                  fields=fields, alignment_reason_counts=dict(sorted(reasons.items())),
                  policy='observed_outputs_only; strict_inputs_aliases_extents_order; no_resynchronization')
    if formats:
        for source, payload in zip(result['sources'], source_payloads, strict=True):
            source['payload_path'] = str(Path(payload).resolve())
    result['mask_id'] = stable_digest(result)
    return result


def load_output_mask(path, plan_path, reference):
    mask = read_json(Path(path))
    if mask.get('schema') != 'armport_sr_e2_output_mask_v1':
        raise TraceError('SR_E2_MASK_SCHEMA: unsupported mask')
    if mask.get('mask_id') != stable_digest({k: v for k, v in mask.items() if k != 'mask_id'}):
        raise TraceError('SR_E2_MASK_BINDING: mask artifact changed')
    try:
        expected = build_output_mask(plan_path, [Path(s['path']) for s in mask['sources']], scenario=mask['scenario'],
            source_payloads=([Path(s['payload_path']) for s in mask['sources']]
                             if any('payload_path' in s for s in mask['sources']) else None))
    except (KeyError, TypeError, OSError, ValueError) as exc:
        raise TraceError('SR_E2_MASK_SOURCES: source evidence unavailable or invalid') from exc
    if mask != expected or sha256_file(Path(reference)) not in {s['sha256'] for s in mask['sources']}:
        raise TraceError('SR_E2_MASK_BINDING: mask, plan or source evidence differs')
    return mask['fields']


def build_alignment_replay(plan_path, reference, symbols, *, output_mask_path,
                           alignment_required=False, adapters=None):
    """L4 replay admission only after alignment needs it, within source scope.

    The mask binds the two frozen source captures, including differences which
    could not establish output masks. Generic E2 replay callers keep their
    existing contract; L4 adds its scope to the same replay-plan identity.
    """
    if alignment_required is not True or not symbols:
        raise TraceError('SR_L4_REPLAY_NEED: record-only first; explicit alignment need required')
    load_output_mask(output_mask_path, plan_path, reference)
    mask = read_json(Path(output_mask_path))
    plan = load_trace_plan(Path(plan_path))
    sources = [Path(item['path']) for item in mask['sources']]
    eligible = sorted(set(_compare_runs(*sources, plan)['imports']) - set(EVENT_NAMES.values()))
    if not set(symbols).issubset(eligible):
        raise TraceError('SR_L4_REPLAY_SCOPE: imports must belong to frozen source nondeterminism set')
    replay = build_replay_plan(Path(plan_path), Path(reference), symbols, adapters=adapters)
    replay['l4_scope'] = dict(scenario=mask['scenario'], source_mask_id=mask['mask_id'],
                            eligible_imports=eligible, alignment_required=True)
    replay['replay_plan_id'] = stable_digest({k: v for k, v in replay.items() if k != 'replay_plan_id'})
    return replay

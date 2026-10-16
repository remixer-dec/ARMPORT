#!/usr/bin/env python3
"""Predeclare O2 affected cases and representative immutable ARM32 shards."""
from __future__ import annotations

import argparse
import threading
from collections import Counter
from pathlib import Path

from armport.errors import InputError
from armport.io import read_json, read_jsonl, write_json
from armport.progress_reporting import ProgressReporter
from armport.sr_decode import decode
from armport.sr_qualification_replay import load_integer_extension
from armport.sr_qualify_int import (
    _has_operand_kind, _has_register_alias, _has_shift, _has_shift_kind,
    build_integer_qualification_plan, select_complete_campaign_shards, shard_integer_cases,
)


def key(case):
    instance = case.template_instance
    return instance.library, instance.isa, instance.encoding.hex()


def plan(profile_dir, source_config, output, source_extension=None, source_results=None):
    if output.exists():
        raise InputError('SR_O2_PLAN: use a new output path')
    profile = read_json(profile_dir/'profile.json')
    if profile.get('decision') != 'PASS':
        raise InputError('SR_O2_PLAN: shipped baseline byte gate must pass first')
    config = read_json(source_config)
    baseline_paths = [Path(p) for p in config['baseline_censuses']]
    before = build_integer_qualification_plan(baseline_paths)
    current = build_integer_qualification_plan([Path(p) for p in config['censuses']],
                                               baseline_censuses=baseline_paths)
    extension_cases = ()
    extension_shards = ()
    if source_extension is not None:
        if source_results is None:
            raise InputError('SR_O2_PLAN: extension results required')
        preserved, extension_cases, extension_shards = load_integer_extension(source_extension, source_results)
        if preserved != current.cases:
            raise InputError('SR_O2_PLAN: extension changes original replay contracts')
    index = {key(c): c for c in (*current.cases, *extension_cases)}
    affected = {}
    rules = {}
    weights = Counter()
    missing = Counter()
    source_rows = []
    for row in read_jsonl(profile_dir/'affected-instances.jsonl'):
        for library, weight in row['exact_pc_weights'].items():
            case = index.get((library, row['isa'], row['encoding']))
            if case is None and library == 'libfmodex.so':
                case = index.get(('libsr_guest_support.so', row['isa'], row['encoding']))
            if case is None:
                missing[library] += weight
                source_rows.append({'library': library, 'isa': row['isa'],
                    'encoding': row['encoding'], 'exact_pcs': weight, 'family': row['family']})
                continue
            affected[case.instance_id] = case
            weights[case.instance_id] += weight
            rules.setdefault(case.instance_id, set()).update(row['new_rules'])
    denominator = profile['promotion']['denominator']
    admitted = sum(weights.values())
    result = {'schema': 'sr_o2_qualification_plan_v1', 'gate': 'immutable_arm32_replay_admission',
              'decision': 'READY' if admitted == denominator and denominator else 'STOP',
              'required_admission_fraction': 1.0,
              'admission_exact_pc': {'numerator': admitted, 'denominator': denominator},
              'promotion_exact_pc': {'numerator': 0, 'denominator': denominator},
              'missing_replay_contract_exact_pcs': dict(missing),
              'missing_instances': len(source_rows), 'affected_cases': len(affected),
              'profile': str(profile_dir/'profile.json'), 'source_config': str(source_config),
              'cache_policy': 'cache-only; preserve original source batches and vector seeds'}
    if source_extension is not None:
        result['source_extension'] = str(source_extension/'replay-plan.json')
        result['source_extension_results'] = str(source_results/'summary.json')
    if result['decision'] == 'READY':
        labels = {}
        for identifier, case in sorted(affected.items()):
            decoded = decode(case.template_instance.isa, case.template_instance.encoding, case.guest_pc)
            shapes = {f'rule:{rule}' for rule in rules[identifier]}
            shapes.add('flags_write' if decoded.setflags else 'flags_preserve')
            shapes.add('predicated' if decoded.conditional else 'unconditional')
            shapes.add('register_alias' if _has_register_alias(case) else 'distinct_registers')
            if _has_operand_kind(case, 'immediate'): shapes.add('immediate')
            if _has_shift(case, 'register'): shapes.add('register_shift')
            if _has_shift(case, 'immediate'):
                shapes.update('shift:'+kind for kind in ['lsl','lsr','asr','ror','rrx']
                              if _has_shift_kind(case, kind))
            if any(isinstance(r, dict) and r.get('role') == 'pc' for r in case.form_key.get('pc_sp_roles', ())):
                shapes.add('pc_operand')
            for shape in sorted(shapes): labels.setdefault(shape, identifier)
        baseline_ids = {c.instance_id for c in before.cases}
        # Source cache identities bind original complete campaign batches.
        # Preserve baseline shards and the separate R2 extension batches.
        groups = [shard_integer_cases([c for c in current.cases if c.instance_id in baseline_ids]),
                  shard_integer_cases([c for c in current.cases if c.instance_id not in baseline_ids])]
        if extension_shards:
            groups.append(extension_shards)
        campaign_groups = []
        canary_groups = []
        for group_index, shards in enumerate(groups):
            if not shards: continue
            group_ids = {c.instance_id for shard in shards for c in shard}
            required = sorted(set(affected) & group_ids)
            if not required: continue
            _, ordinals = select_complete_campaign_shards(shards, required)
            campaign_groups.append({'source_group': group_index, 'shard_ordinals': list(ordinals)})
            representative = [i for i in set(labels.values()) if i in required]
            if representative:
                _, canary_ordinals = select_complete_campaign_shards(shards, representative)
                canary_groups.append({'source_group': group_index, 'shard_ordinals': list(canary_ordinals)})
        canary_ids = set(labels.values())
        result.update(strata=labels, canary_groups=canary_groups, campaign_groups=campaign_groups,
                      canary_exact_pc={'numerator': 0, 'denominator': sum(weights[i] for i in canary_ids)},
                      affected_instance_ids=sorted(affected), canary_instance_ids=sorted(canary_ids))
    else:
        result['missing_replay_contract_samples'] = source_rows[:8]
    write_json(output, result)
    print('o2-admission='+result['decision']+' exact_pc='+str(admitted)+'/'+str(denominator)+
          ' affected_cases='+str(len(affected))+' missing='+str(dict(missing)))
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--profile', type=Path, required=True)
    parser.add_argument('--source-config', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--source-extension', type=Path)
    parser.add_argument('--source-results', type=Path)
    args = parser.parse_args()
    reporter = ProgressReporter(script_name='sr-live-o2-plan')
    reporter.report(stage='sr-o2', phase='static-admission', progress=0)
    stopped = threading.Event()
    def heartbeat():
        while not stopped.wait(15):
            reporter.report(stage='sr-o2', phase='static-admission', progress=0)
    thread = threading.Thread(target=heartbeat, daemon=True)
    thread.start()
    try:
        result = plan(args.profile, args.source_config, args.output, args.source_extension, args.source_results)
    finally:
        stopped.set()
        thread.join()
    reporter.report(stage='sr-o2', phase=result['decision'], progress=100)
    return 0 if result['decision'] == 'READY' else 1


if __name__ == '__main__':
    raise SystemExit(main())

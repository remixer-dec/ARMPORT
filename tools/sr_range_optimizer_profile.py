#!/usr/bin/env python3
"""Measure v2 savings against the exact instruction ranges in a shipped ELF.

Stream the offline map, deduplicate guest PCs, and compare every proposed
baseline range byte for byte. This is static evidence, never execution promotion.
"""
from __future__ import annotations

import argparse
import gzip
import time
from collections import Counter, OrderedDict
from functools import lru_cache
from pathlib import Path

import ijson
from elftools.elf.elffile import ELFFile

from armport.errors import InputError
from armport.io import read_jsonl, sha256_file, write_json, write_jsonl
from armport.progress_reporting import ProgressReporter
from armport.sr_decode import UnsupportedEncoding, decode
from armport.sr_function import product_registry
from armport.sr_range_optimizer import SR_RANGE_OPTIMIZER_V2_FAMILIES, _reads_pc, optimize_template
from armport.sr_target_exec import assemble_template_group
from armport.sr_template_core import TemplateContext, TemplateInstance


def instruction_rows(path):
    """Yield flat map rows with their library index without loading the map."""
    library = -1
    row = None
    with gzip.open(path, 'rb') as stream:
        for prefix, event, value in ijson.parse(stream):
            if prefix == 'libraries.item' and event == 'start_map':
                library += 1
            elif prefix == 'libraries.item.instructions.item':
                if event == 'start_map':
                    row = {}
                elif event == 'end_map':
                    yield library, row
                    row = None
            elif row is not None and prefix.startswith('libraries.item.instructions.item.'):
                if event not in {'string', 'number', 'boolean', 'null', 'map_key'}:
                    raise InputError('SR_O2_PROFILE: nested instruction record is unsupported')
                if event != 'map_key':
                    row[prefix.rsplit('.', 1)[1]] = value


@lru_cache(maxsize=65536)
def decoded_instruction(isa, encoding):
    try:
        return decode(isa, bytes.fromhex(encoding), 0)
    except UnsupportedEncoding:
        return None


def profile(map_path, image_dir, censuses, output, reporter):
    if output.exists():
        raise InputError('SR_O2_PROFILE: use a new output namespace')
    started = time.monotonic()
    reporter.report(stage='sr-o2-profile', phase='index', progress=0)
    with gzip.open(map_path, 'rb') as stream:
        names = list(ijson.items(stream, 'libraries.item.library'))
    with gzip.open(map_path, 'rb') as stream:
        bases = list(ijson.items(stream, 'libraries.item.address_basis'))
    if not names or len(set(names)) != len(names) or any(b != 'linked_elf_virtual_address' for b in bases):
        raise InputError('SR_O2_PROFILE: unique linked-ELF library maps required')
    segments = {}
    for name in names:
        with (image_dir/name).open('rb') as handle:
            elf = ELFFile(handle)
            segments[name] = [(int(s['p_vaddr']), s.data()) for s in elf.iter_segments()
                              if s['p_type'] == 'PT_LOAD' and int(s['p_flags']) & 1]
    census = {}
    for path in censuses:
        for record in read_jsonl(path):
            if record.get('form_key', {}).get('base_mnemonic') not in SR_RANGE_OPTIMIZER_V2_FAMILIES:
                continue
            instance = TemplateInstance.from_census_record(record)
            key = (instance.library, instance.isa, instance.encoding.hex(), instance.it_cond)
            previous = census.setdefault(key, instance)
            if previous.form_key != instance.form_key:
                raise InputError('SR_O2_PROFILE: ambiguous census form')
    registry = product_registry()
    seen = {name: set() for name in names}
    families = {name: Counter() for name in names}
    reasons = Counter()
    candidates = {}
    evaluated = OrderedDict()
    rows_count = 0
    for index, row in instruction_rows(map_path):
        rows_count += 1
        if rows_count % 10000 == 0:
            reporter.report(stage='sr-o2-profile', phase='measure', items_completed=rows_count,
                            items_total=1100000, uptime=time.monotonic()-started)
        name = names[index]
        pc = int(row['guest_pc'])
        if pc in seen[name]:
            reasons['shared_owner_copy'] += 1
            continue
        seen[name].add(pc)
        isa, encoding = row['isa'], row['encoding']
        decoded = decoded_instruction(isa, encoding)
        family = decoded.mnemonic if decoded is not None else 'unsupported_decode'
        families[name][family] += 1
        if family not in SR_RANGE_OPTIMIZER_V2_FAMILIES:
            continue
        # The offline map does not retain Thumb IT state. Until reconstructed
        # from source ownership, hold out Thumb rather than guessing it.
        if isa != 'A32':
            reasons['thumb_it_state_not_in_map'] += 1
            continue
        instance = census.get((name, isa, encoding, None))
        if instance is None and name == 'libfmodex.so':
            instance = census.get(('libsr_guest_support.so', isa, encoding, None))
        if instance is None:
            raise InputError(f'SR_O2_PROFILE: {name} {isa} {encoding} at guest PC 0x{pc:x} is absent from census')
        key = (isa, encoding, pc if _reads_pc(decoded) else 0)
        pair = evaluated.get(key)
        if pair is None:
            context = TemplateContext.create(pc, guest_pc=pc)
            original = registry.emit(instance, context)
            baseline = optimize_template(original, instance, context, version='v1')
            candidate = optimize_template(original, instance, context, version='v2')
            pair = (baseline, candidate)
            evaluated[key] = pair
            # PC-bearing literals have no reuse. Bound this diagnostic cache
            # just as the product encoder bounds its range encoding cache.
            if len(evaluated) > 2048:
                evaluated.popitem(last=False)
        else:
            evaluated.move_to_end(key)
        baseline, candidate = pair
        if baseline.result == candidate.result:
            continue
        start, end = int(row['host_start']), int(row['host_end'])
        actual = None
        for address, data in segments[name]:
            if address <= start < end <= address + len(data):
                actual = data[start-address:end-address]
                break
        if actual is None:
            raise InputError('SR_O2_PROFILE: range is outside executable ELF bytes')
        item = candidates.setdefault(key, {'baseline': baseline, 'candidate': candidate,
            'actual': Counter(), 'weights': Counter(), 'family': family, 'guest_pc': pc})
        item['actual'][actual] += 1
        item['weights'][name] += 1
    reporter.report(stage='sr-o2-profile', phase='baseline-bytes', progress=90)
    ordered = sorted(candidates)
    mismatched = 0
    cohort = []
    totals = {name: Counter() for name in names}
    for offset in range(0, len(ordered), 256):
        batch = ordered[offset:offset+256]
        assembled = assemble_template_group([candidates[k]['baseline'].result for k in batch])
        for key, code in zip(batch, assembled):
            item = candidates[key]
            baseline, candidate = item['baseline'], item['candidate']
            expected = code.code[:code.template_size]
            mismatched += sum(weight for actual, weight in item['actual'].items() if actual != expected)
            saved = baseline.instructions_after - candidate.instructions_after
            if saved <= 0:
                raise InputError('SR_O2_PROFILE: a changed range does not reduce instructions')
            for name, weight in item['weights'].items():
                totals[name]['affected_exact_pcs'] += weight
                totals[name]['baseline_instructions'] += weight * baseline.instructions_after
                totals[name]['candidate_instructions'] += weight * candidate.instructions_after
                totals[name]['instructions_saved'] += weight * saved
            cohort.append({'isa': key[0], 'encoding': key[1], 'pc_context': key[2],
                           'guest_pc': item['guest_pc'], 'family': item['family'],
                           'exact_pc_weights': dict(item['weights']),
                           'new_rules': [r for r in candidate.rules if r not in baseline.rules],
                           'instructions_before': baseline.instructions_after,
                           'instructions_after': candidate.instructions_after})
    output.mkdir(parents=True)
    write_jsonl(output/'affected-instances.jsonl', cohort)
    report = {'schema': 'sr_o2_shipped_profile_v1', 'decision': 'PASS' if not mismatched else 'FAIL',
              'gate': 'shipped_v1_baseline_bytes', 'baseline_mismatched_exact_pcs': mismatched,
              'libraries': {name: {'exact_pcs': len(seen[name]), 'families': dict(families[name]),
                                  **dict(totals[name])} for name in names},
              'affected_instances': len(cohort), 'holdouts': dict(reasons),
              'measurement': 'static exact guest-PC frequency; not dynamic execution frequency',
              'promotion': {'numerator': 0, 'denominator': sum(t['affected_exact_pcs'] for t in totals.values())},
              'inputs': {'map': {'path': str(map_path), 'sha256': sha256_file(map_path)},
                         'images': {name: {'path': str(image_dir/name), 'sha256': sha256_file(image_dir/name)}
                                    for name in names}},
              'elapsed_seconds': time.monotonic()-started}
    write_json(output/'profile.json', report)
    reporter.report(stage='sr-o2-profile', phase=report['decision'], progress=100,
                    uptime=report['elapsed_seconds'])
    print('shipped-baseline='+report['decision']+' affected_instances='+str(len(cohort))+
          ' baseline_mismatched_exact_pcs='+str(mismatched))
    for name in names:
        print(name+' exact_pcs='+str(len(seen[name]))+' top_five='+str(families[name].most_common(5))+
              ' affected_exact_pcs='+str(totals[name]['affected_exact_pcs'])+
              ' instructions_saved='+str(totals[name]['instructions_saved']))
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--map', type=Path, required=True)
    parser.add_argument('--images', type=Path, required=True)
    parser.add_argument('--census', type=Path, action='append', required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    report = profile(args.map, args.images, args.census, args.output,
                     ProgressReporter(script_name='sr-live-o2-profile'))
    return 0 if report['decision'] == 'PASS' else 1


if __name__ == '__main__':
    raise SystemExit(main())

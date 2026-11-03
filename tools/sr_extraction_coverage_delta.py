#!/usr/bin/env python3
"""Measure exact instruction coverage changes between two canonical surveys."""
import argparse
from collections import Counter
from pathlib import Path
import time

from armport.errors import InputError
from armport.io import read_json, read_jsonl, write_json
from armport.workflow_progress import WorkflowProgress


def instruction_index(survey, inventory, report, reporter):
    """Dense per-section ISA/width masks avoid millions of Python set entries."""
    ownership = read_json(survey / 'executable-ownership.json')
    indexes = {int(s['section_index']): bytearray((int(s['size']) + 1) // 2)
        for s in ownership['sections']}
    section_sizes = {int(s['section_index']): int(s['size']) for s in ownership['sections']}
    count, packets, last_report = 0, 0, -float('inf')
    path = survey / 'functions.jsonl.gz'
    if not path.exists():
        path = survey / 'functions.jsonl'

    def progress(done, total):
        nonlocal last_report
        if time.monotonic() - last_report >= 2:
            reporter.report(phase='index exact instruction PCs: ' + survey.parent.name,
                progress=100 * done / total if total else 0, cpus_active=1)
            last_report = time.monotonic()

    for packet in read_jsonl(path, progress_callback=progress):
        if packet['module_id'] != inventory['module_id']:
            raise InputError('COVERAGE_DELTA: packet source binding differs')
        boundary = packet['extraction_evidence']['boundary']
        si, low, size = (int(boundary[k]) for k in ('section_index', 'section_offset', 'size'))
        if si not in indexes or low < 0 or size <= 0 or low + size > section_sizes[si]:
            raise InputError('COVERAGE_DELTA: invalid executable packet boundary')
        mask_array = indexes[si]
        for instruction in packet['instructions']:
            offset, width = int(instruction['offset']), int(instruction['size'])
            if offset < 0 or width not in (2, 4) or offset + width > size or (low + offset) % 2:
                raise InputError('COVERAGE_DELTA: invalid instruction extent')
            if packet['source_isa'] == 'arm' and width == 4 and (low + offset) % 4 == 0:
                bit = 1
            elif packet['source_isa'] == 'thumb':
                bit = 2 if width == 2 else 4
            else:
                raise InputError('COVERAGE_DELTA: unsupported instruction ISA/width')
            index = (low + offset) // 2
            if mask_array[index] and mask_array[index] != bit:
                raise InputError('COVERAGE_DELTA: conflicting instruction ISA/width at one PC')
            if not mask_array[index]:
                count += 1
                mask_array[index] = bit
        packets += 1
    counts = report['census']['counts']
    if count != counts['unique_packet_pcs'] or packets != counts['packets']:
        raise InputError('COVERAGE_DELTA: packet index differs from canonical census')
    return indexes, count


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--baseline', type=Path, required=True)
    parser.add_argument('--candidate', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists():
        parser.error('fresh output directory required')
    old, new = (read_json(p / 'funnel-report.json') for p in (args.baseline, args.candidate))
    inventories = [read_json(p / 'module_inventory.json') for p in (args.baseline, args.candidate)]
    if any(r['decision'] != 'SURVEY_COMPLETE' or r['census']['decision'] != 'PASS' for r in (old, new)):
        parser.error('both canonical surveys must pass')
    if (inventories[0]['input_sha256'] != inventories[1]['input_sha256']
            or inventories[0]['module_id'] != inventories[1]['module_id']):
        parser.error('surveys have different source identities')
    args.output.mkdir(parents=True)
    workflow = WorkflowProgress(args.output / 'progress.json', campaign='exact source coverage delta',
        stages=('baseline', 'candidate', 'compare'), eta_scope='phase')
    try:
        with workflow.stage('baseline'):
            before, before_count = instruction_index(args.baseline, inventories[0], old, workflow.reporter)
        with workflow.stage('candidate'):
            after, after_count = instruction_index(args.candidate, inventories[1], new, workflow.reporter)
        with workflow.stage('compare'):
            workflow.reporter.report(phase='compare exact source instruction sets', progress=0)
            added, removed, changed = Counter(), Counter(), Counter()
            if before.keys() != after.keys() or any(len(before[k]) != len(after[k]) for k in before):
                raise InputError('COVERAGE_DELTA: executable section layouts differ')
            for si in sorted(before):
                for a, b in zip(before[si], after[si]):
                    if a and not b:
                        removed[si] += 1
                    elif b and not a:
                        added[si] += 1
                    elif a != b:
                        changed[si] += 1
            lost, gained, conflicts = sum(removed.values()), sum(added.values()), sum(changed.values())
            partition_before, partition_after = (r['executable_bytes']['byte_counts'] for r in (old, new))
            decision = 'STOP' if lost or conflicts else 'PASS'
            summary = dict(decision=decision, source_identity='UNCHANGED',
                baseline_distinct_pcs=before_count, candidate_distinct_pcs=after_count,
                retained_baseline_pcs=before_count-lost-conflicts, removed_pcs=lost,
                added_pcs=gained, changed_isa_or_width_pcs=conflicts,
                baseline_rejections=old['extraction']['rejected_candidates'],
                candidate_rejections=new['extraction']['rejected_candidates'],
                byte_categories_before=partition_before, byte_categories_after=partition_after,
                exact_pc_execution_promotion='UNMEASURED',
                result_cache_reads=0, result_cache_hits=0)
            write_json(args.output / 'coverage-delta.json', summary)
            print(f'source_coverage_delta={decision} retained={before_count-lost-conflicts}/{before_count} '
                f'added={gained} removed={lost} changed_isa_or_width={conflicts} '
                f'rejections={summary["baseline_rejections"]}->{summary["candidate_rejections"]}')
            if decision != 'PASS':
                raise InputError('COVERAGE_DELTA: baseline instruction coverage regressed')
    except Exception as error:
        if not (args.output / 'coverage-delta.json').exists():
            write_json(args.output / 'coverage-delta.json', dict(decision='STOP', reason=str(error),
                exact_pc_execution_promotion='UNMEASURED'))
        raise


if __name__ == '__main__':
    main()

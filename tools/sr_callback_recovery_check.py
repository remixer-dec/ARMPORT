#!/usr/bin/env python3
"""Recheck callback recovery against a frozen pre-callback packet stream."""
import argparse
from pathlib import Path
import time

from armport.extract_elf import _load_dependencies
from armport.io import read_json, read_jsonl, sha256_file, write_gzip_jsonl, write_json
from armport.sr_callback_recovery import CallbackRecoveryIndex
from armport.workflow_progress import WorkflowProgress


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--survey', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    inventory = read_json(args.survey/'module_inventory.json')
    source = Path(inventory['input'])
    if args.output.exists() or sha256_file(source) != inventory['input_sha256']:
        parser.error('fresh output and unchanged original source required')
    args.output.mkdir(parents=True)
    workflow = WorkflowProgress(args.output/'progress.json', campaign='callback boundary repair',
        stages=('index', 'recovery'), eta_scope='phase')
    _, _, types = _load_dependencies()
    with source.open('rb') as stream:
        index = CallbackRecoveryIndex(types[0](stream), inventory['module_id'])
        with workflow.stage('index'):
            last_report = -float('inf')
            def progress(done, total):
                nonlocal last_report
                now = time.monotonic()
                if done not in (0, total) and now-last_report < 2:
                    return
                last_report = now
                workflow.reporter.report(phase='index frozen ordinary packets',
                    progress=100*done/total if total else 0, cpus_active=1)
            for packet in read_jsonl(args.survey/'functions.incomplete.jsonl.gz', progress_callback=progress):
                index.add_packet(packet)
        with workflow.stage('recovery'):
            workflow.reporter.report(phase='validate callback source boundaries', progress=0, cpus_active=1)
            try:
                packets = index.recover()
            except Exception as error:
                write_json(args.output/'result.json', dict(decision='STOP', reason=str(error)))
                raise
            write_gzip_jsonl(args.output/'recovered.jsonl.gz', packets)
            refinements = [dict(address=p['extraction_evidence']['callback_branch_recovery']['address'], **r)
                for p in packets
                if (r := p['extraction_evidence']['callback_branch_recovery'].get('extent_refinement'))]
            write_json(args.output/'result.json', dict(decision='PASS', recovered=len(packets),
                refinements=refinements, exact_pc_promotion='UNMEASURED'))
            print(f'callback_recovery=PASS recovered={len(packets)} refined={len(refinements)}')


if __name__ == '__main__':
    main()

#!/usr/bin/env python3
"""Compact, read-only phase timings for a live or completed function campaign."""
from __future__ import annotations

import argparse
import json
from pathlib import Path


def report(root: Path, phase: str, label: str) -> None:
    directory = root / phase
    summary = directory / 'pilot-summary.json'
    live = directory / 'pipeline-progress.json'
    path = summary if summary.is_file() else live
    if not path.is_file():
        print(f'{label} {phase}: timings unavailable')
        return
    data = json.loads(path.read_text())
    scheduling = data.get('scheduling', {})
    jobs = scheduling.get('jobs', 0)
    elapsed = data.get('elapsed_seconds', 0)
    print(f'{label} {phase}: {data.get("decision", "RUNNING")} '
          f'functions={data.get("functions_completed", 0)}/{data.get("functions_planned", 0)} '
          f'elapsed={elapsed:.1f}s source_jobs={jobs}')
    for key in ('upload_seconds', 'recovery_seconds', 'native_seconds',
                'worker_child_seconds', 'worker_queue_seconds'):
        seconds = scheduling.get(key, 0)
        print(f'  {key}={seconds:.2f} per_job={seconds/max(1, jobs):.3f}s')
    operations = data.get('http_operations', {})
    for name in ('begin', 'copy', 'chunk-binary', 'jobs', 'wait', 'ack'):
        item = operations.get(name, {})
        print(f'  http {name}: count={item.get("count", 0)} '
              f'seconds={item.get("seconds", 0):.2f} '
              f'sent_MiB={item.get("binary_request_bytes", 0)/1024**2:.3f} '
              f'errors={item.get("errors", 0)}')
    timings = data.get('phase_timings', {})
    for key in ('construction_seconds', 'coverage_guidance_seconds',
                'target_preparation_seconds', 'source_forward_wait_compare_seconds',
                'source_reverse_wait_compare_seconds', 'local_cpu_seconds'):
        print(f'  completed_functions {key}={timings.get(key, 0):.2f}')


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run', type=Path, required=True)
    parser.add_argument('--baseline', type=Path)
    parser.add_argument('--phase', default='campaign-forward', choices=(
        'canary-forward', 'canary-replay', 'campaign-forward', 'campaign-replay'))
    args = parser.parse_args()
    if args.baseline is not None:
        report(args.baseline, args.phase, 'baseline')
    report(args.run, args.phase, 'current')


if __name__ == '__main__':
    main()

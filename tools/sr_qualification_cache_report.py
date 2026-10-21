#!/usr/bin/env python3
"""Report actual qualification reuse separately from fresh execution policy."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import struct


_STATIC = re.compile(
    r'^sr-static-cache stage=(\S+) hits=(\d+) misses=(\d+) '
    r'binding=([\d.]+)s elapsed=([\d.]+)s publication=(\S+)')


def cache_summary(root: Path) -> dict:
    hits = misses = blocked = 0
    binding_seconds = elapsed_seconds = 0.0
    stages = {}
    for log in sorted(root.glob('*.log')):
        with log.open(errors='replace') as handle:
            for line in handle:
                match = _STATIC.match(line)
                if match is None:
                    continue
                stage, hit, miss, binding, elapsed, publication = match.groups()
                counts = stages.setdefault(stage, dict(hits=0, misses=0, budget_skips=0))
                counts["hits"] += int(hit)
                counts["misses"] += int(miss)
                counts["budget_skips"] += publication == "budget"
                hits += int(hit)
                misses += int(miss)
                binding_seconds += float(binding)
                elapsed_seconds += float(elapsed)
                blocked += publication == 'budget'
    reused = root / 'preparation-reuse.json'
    libraries = json.loads(reused.read_text()).get('libraries', []) if reused.is_file() else []
    config_path = root / 'qualification-config.json'
    config = json.loads(config_path.read_text()) if config_path.is_file() else {}
    construction = Path(config.get('construction_root', root))
    status_path = construction / 'construction-status.json'
    construction_reused = (construction.resolve() != root.resolve() and status_path.is_file()
                           and json.loads(status_path.read_text()).get('decision') == 'PASS')
    return dict(static_hits=hits, static_misses=misses, static_stages=stages,
                static_binding_seconds=round(binding_seconds, 3),
                static_elapsed_seconds=round(elapsed_seconds, 3),
                static_budget_skips=blocked, linked_artifacts_reused=2 * len(libraries),
                construction_reused=construction_reused)


def cache_label(summary: dict) -> str:
    hits, misses = summary['static_hits'], summary['static_misses']
    static = f'{hits}/{hits + misses}' if hits + misses else 'pending'
    return (f'cache static={static}; linked reused={summary["linked_artifacts_reused"]}; '
            f'construction reused={"yes" if summary["construction_reused"] else "no"}')


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run', type=Path, required=True)
    args = parser.parse_args()
    summary = cache_summary(args.run)
    print(cache_label(summary))
    print('static phase=%.2fs binding=%.2fs publication budget skips=%d' % (
        summary['static_elapsed_seconds'], summary['static_binding_seconds'],
        summary['static_budget_skips']))
    for phase in ('canary-forward', 'canary-replay', 'campaign-forward', 'campaign-replay'):
        path = args.run / phase / 'pilot-summary.json'
        if not path.is_file():
            lookup = args.run / phase / 'stage-checkpoint-lookup.json'
            if lookup.is_file():
                saved = json.loads(lookup.read_text())
                print('%s: checkpoint=%s restored=%d/%d reason=%s' % (
                    phase, saved.get('decision'), saved.get('restored_functions', 0),
                    saved.get('functions_planned', 0), saved.get('reason')))
            continue
        data = json.loads(path.read_text())
        print('%s: decision=%s policy=%s source hits=%d work hits=%d preparation hits=%d checkpoint functions=%d/%d publication=%s' % (
            phase, data.get('decision', 'unknown'), data.get('cache_read_policy', 'unknown'),
            data.get('source_cache_hits', 0), data.get('validated_work_hits', 0),
            data.get('preparation_cache_hits', 0), data.get('stage_checkpoint_hits', 0),
            data.get('functions_planned', 0), data.get('stage_checkpoint_publication', 'none')))
    print('Fresh execution bypasses result/work/parse-cache reads; exact stage checkpoints remain reusable.')
    static_budget = Path('armport-workspace/cache/sr-static-stages/.budget-v1.bin')
    if static_budget.is_file():
        magic, used = struct.unpack('<8sQ', static_budget.read_bytes())
        if magic == b'SRBUDG1\0':
            print(f'static-only cache charged={used / 1024**2:.1f}/512 MiB; separate execution quota')
    for stage, counts in sorted(summary['static_stages'].items()):
        print('%s: hits=%d misses=%d budget skips=%d' % (
            stage, counts['hits'], counts['misses'], counts['budget_skips']))
    budget = Path('armport-workspace/cache/sr-function-results/.budget-v1.bin')
    if budget.is_file():
        magic, used = struct.unpack('<8sQ', budget.read_bytes())
        if magic == b'SRBUDG1\0':
            print(f'shared cache charged={used / 1024**2:.1f}/512 MiB; existing records preserved')


if __name__ == '__main__':
    main()

#!/usr/bin/env python3
"""Replay two retained source-bound leaves, then time their real emitted bytes.

Implementation diagnostics only: no qualification evidence or acceptance.
Stop on the first input-binding or exact-state replay failure. Both policies
must pass before timing the enabled path with the production return observer.
"""
import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace

from elftools.elf.elffile import ELFFile

from armport.io import env_setting
from armport.progress_reporting import ProgressReporter

if __package__:
    from .sr_engine_leaf_replay import validate_leaf_entry
    from .sr_optimization_delivery_report import bench_pair
else:
    from sr_engine_leaf_replay import validate_leaf_entry
    from sr_optimization_delivery_report import bench_pair

ROOT = Path(__file__).resolve().parents[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--symbol', required=True)
    parser.add_argument('--before', type=Path, required=True)
    parser.add_argument('--after', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--iterations', type=int, default=1000000)
    parser.add_argument('--samples', type=int, default=7)
    parser.add_argument('--bench-root', type=Path, default=env_setting('ARMPORT_MOD_FP_BENCH_DIR'),
        help='ARM64 floating-point bench harness (default: ARMPORT_MOD_FP_BENCH_DIR)')
    args = parser.parse_args()
    if args.bench_root is None:
        parser.error('set ARMPORT_MOD_FP_BENCH_DIR or pass --bench-root')
    if not 10000 <= args.iterations <= 5000000 or not 1 <= args.samples <= 15:
        parser.error('bounded timing limits: iterations 10000..5000000, samples 1..15')
    for name in ('source', 'before', 'after', 'output', 'bench_root'):
        setattr(args, name, getattr(args, name).resolve())
    with args.source.open('rb') as handle:
        symbols = ELFFile(handle).get_section_by_name('.dynsym').get_symbol_by_name(args.symbol)
        if not symbols or len(symbols) != 1 or not 0 < symbols[0]['st_size'] <= 4096:
            raise ValueError('bounded source leaf is not unique or exceeds the size bound')
        owner = SimpleNamespace(symbol=args.symbol, start=int(symbols[0]['st_value']))
    for path in (args.before, args.after):
        validate_leaf_entry(path, 0x10000000 + owner.start)
    args.output.mkdir(parents=True, exist_ok=False)
    reporter = ProgressReporter(script_name='SR allocation leaf checks')
    replayed = {}
    objects = []
    environment = {**os.environ, 'PYTHONPATH': str(ROOT / 'src')}
    for ordinal, (variant, assembly) in enumerate((('before', args.before), ('after', args.after))):
        reporter.report(stage='Leaf validation', phase=f'{variant.title()} exact replay',
            progress=ordinal * 35, total_progress_all_tasks=ordinal * 35)
        result = subprocess.run([sys.executable, str(ROOT / 'tools/sr_engine_leaf_replay.py'),
            '--source', str(args.source.resolve()), '--symbol', args.symbol,
            '--assembly', str(assembly.resolve()), '--policy', 'both'], cwd=ROOT,
            env=environment, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=180)
        (args.output / f'{variant}-replay.txt').write_text(result.stdout)
        if result.returncode:
            print(f'STOP variant={variant} gate=exact_replay\n{result.stdout[-4000:]}', flush=True)
            raise SystemExit(1)
        summary = next((line for line in result.stdout.splitlines()
                        if line.startswith('PASS diagnostic_only=1 cases=')), None)
        if summary is None:
            raise ValueError('replay returned without a complete diagnostic result')
        replayed[variant] = int(summary.split('cases=', 1)[1].split()[0])
        print(f'replay variant={variant} cases={replayed[variant]} fields=core,vectors,fpscr,nzcv,memory', flush=True)
        obj = args.output / f'{variant}.o'
        subprocess.run(['aarch64-linux-gnu-as', '-o', str(obj), str(assembly)],
                       check=True, capture_output=True)
        objects.append(obj)
    reporter.report(stage='Leaf validation', phase='Alternating host timing',
        progress=70, total_progress_all_tasks=70)
    values = bench_pair(args.bench_root, args.source, *objects, owner,
        f'leaf_{owner.start:08x}', args.output, args.iterations,
        observe_status=True, samples=args.samples)
    (args.output / 'report.json').write_text(json.dumps(dict(
        diagnostic_only=True, qualification=False, source_symbol=args.symbol,
        replay_cases=replayed, host_ns=values, samples=args.samples,
        iterations_per_batch=args.iterations, batches_per_sample=5,
        aggregation='median of alternating best-of-five samples',
        production_return_observer=True), indent=2) + '\n')
    reporter.report(stage='Leaf validation', phase='Complete', progress=100, total_progress_all_tasks=100)


if __name__ == '__main__':
    main()

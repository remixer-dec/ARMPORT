#!/usr/bin/env python3
"""Bounded native timing of generated GLES thunks; not device qualification."""
import argparse
import json
from pathlib import Path
import platform
import subprocess
import tempfile

from elftools.elf.elffile import ELFFile

from armport.progress_reporting import ProgressReporter
from armport.sr_boundary import load_boundary_ledger
from armport.sr_thunkgen import _assembly, _direct_c, _register_gl_arguments


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ledger', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--iterations', type=int, default=1000000)
    args = parser.parse_args()
    if platform.machine() != 'aarch64' or not 10000 <= args.iterations <= 5000000:
        parser.error('require native AArch64 and 10000..5000000 iterations')
    if args.output.exists():
        parser.error('output must be a fresh report path')
    entries = [e for e in load_boundary_ledger(args.ledger)['entries'] if e['kind'] == 'import']
    symbols = ('glBindBuffer', 'glUniform1f', 'glClearColor')
    selected = [next(e for e in entries if e['symbol'] == s) for s in symbols]
    if any(_register_gl_arguments(e) is None for e in selected):
        raise ValueError('benchmark cohort is not admitted by the register-only contract')
    reporter = ProgressReporter(script_name='SR optimization implementation')
    reporter.report(stage='GLES boundary measurements', phase='Build', progress=0, total=100)
    root = Path(__file__).resolve().parents[1]
    fixture = root/'native/sr_thunk/tests'
    with tempfile.TemporaryDirectory(prefix='sr-gl-thunk-bench-') as temporary:
        work = Path(temporary)
        (work/'thin.S').write_text(_assembly(selected, stub_mode=False))
        baseline = _assembly(selected, stub_mode=False, marshal_symbols=frozenset(symbols))
        baseline = baseline.replace('sr_thunk_', 'sr_full_').replace('sr_marshal_hostcall_', 'sr_hostcall_')
        (work/'full.S').write_text(baseline)
        (work/'calls.c').write_text(_direct_c('bounded-benchmark', selected))
        subprocess.run(['gcc', '-O2', '-std=c11', '-Wall', '-Wextra', '-Werror',
            '-ffunction-sections', '-fdata-sections', '-I'+str(root/'native/sr_runtime'),
            *(str(work/n) for n in ('thin.S', 'full.S', 'calls.c')),
            str(fixture/'register_gl_bench.S'), str(fixture/'register_gl_bench.c'),
            '-Wl,--gc-sections', '-o', str(work/'bench')], check=True, capture_output=True)
        reporter.report(stage='GLES boundary measurements', phase='Alternating bounded samples', progress=50, total=100)
        executed = subprocess.run([str(work/'bench'), str(args.iterations)],
                                  check=True, capture_output=True, text=True, timeout=60)
        with (work/'bench').open('rb') as stream:
            sizes = {s.name: int(s['st_size']) for s in ELFFile(stream).get_section_by_name('.symtab').iter_symbols()}
        rows = []
        for line in executed.stdout.splitlines():
            symbol, before, after = line.split()
            old = (sizes['sr_full_'+symbol]+sizes['sr_hostcall_'+symbol])//4
            new = sizes['sr_thunk_'+symbol]//4
            rows.append(dict(symbol=symbol, full_instructions=old, register_instructions=new,
                             full_ns=float(before), register_ns=float(after)))
            print(f'{symbol} instructions={old}->{new} median_ns={before}->{after}', flush=True)
    eligible = [e for e in entries if _register_gl_arguments(e) is not None]
    report = dict(qualification=False, platform='AArch64 build host', iterations=args.iterations,
                  samples=7, statistic='median', errno_contract='preserve in both variants',
                  eligible_symbols=len(eligible), eligible_importer_slots=sum(len(e['images']) for e in eligible),
                  measurements=rows)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2)+'\n')
    print(f'eligible_symbols={len(eligible)} eligible_importer_slots={report["eligible_importer_slots"]}')
    reporter.report(stage='GLES boundary measurements', phase='Complete', progress=100, total=100)


if __name__ == '__main__':
    main()

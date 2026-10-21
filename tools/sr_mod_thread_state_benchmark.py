#!/usr/bin/env python3
"""Benchmark real mod thread records against retained, audited Linux TLS probes."""
import argparse
from collections import defaultdict
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import statistics
import subprocess

from armport.progress_reporting import ProgressReporter

ROOT = Path(__file__).resolve().parents[1]
STARTER = Path('/workspace/android-mod-starter')


def benchmark(output, probes, rounds, passes):
    output.mkdir(parents=True, exist_ok=False)
    source = output/'sources'
    source.mkdir()
    cpp = STARTER/'src/app/src/main/cpp'
    (source/'modframework').mkdir()
    for name in ('thread_state.h', 'thread_state.cpp'):
        shutil.copyfile(cpp/'modframework'/name, source/'modframework'/name)
    shutil.copyfile(ROOT/'native/sr_tls/sr_mod_thread_state_bench.cpp', source/'bench.cpp')
    shutil.copytree(STARTER/'tests/thread-state/android', source/'android')
    for name in ('emulated.so', 'native.so', 'libthreadbooster.so'):
        shutil.copyfile(probes/name, output/name)
    # These probe DSOs are the same retained inputs used by the original TLS
    # benchmark. Their source, compiler-rt object and model audit remain there.
    (output/'probe-origin.txt').write_text(str(probes)+'\n')
    command = ['g++', '-std=c++17', '-O2', '-fno-exceptions', '-fno-rtti', '-D__ANDROID__',
               '-Wall', '-Wextra', '-Werror', '-I'+str(source), str(source/'bench.cpp'),
               str(source/'modframework/thread_state.cpp'), '-pthread', '-ldl',
               '-o', str(output/'record-bench')]
    built = subprocess.run(command, capture_output=True, text=True)
    (output/'compiler.txt').write_text(built.stdout+built.stderr)
    if built.returncode:
        raise RuntimeError(built.stderr[-2500:])
    (output/'build-command.txt').write_text(shlex.join(command)+'\n')
    reporter = ProgressReporter(script_name='Mod record callback benchmark')
    rows = []
    for api, backend in ((24, 'pthread'), (29, 'helper')):
        reporter.report(phase=backend+' callback timing', items_completed=len(rows), items_total=2)
        env = dict(os.environ, TEST_DEVICE_API=str(api), LD_LIBRARY_PATH=str(output),
                   GLIBC_TUNABLES='glibc.rtld.optional_static_tls=0')
        result = subprocess.run([str(output/'record-bench'), str(rounds), str(passes)],
                                cwd=output, env=env, capture_output=True, text=True)
        (output/(backend+'-measurements.txt')).write_text(result.stdout+result.stderr)
        if result.returncode or 'record_bench=PASS' not in result.stdout:
            raise RuntimeError('RECORD_BENCHMARK_FAILED '+backend+' '+result.stderr[-1500:])
        samples = defaultdict(list)
        for fields, method, ns in re.findall(r'sample fields=(\d+) pass=\d+ method=(\w+) ns=([0-9.]+)', result.stdout):
            samples[int(fields), method].append(float(ns))
        if len(samples) != 16 or any(len(values) != passes for values in samples.values()):
            raise RuntimeError('RECORD_BENCHMARK_SAMPLE_COUNT')
        summary = {str(fields): {method: round(statistics.median(samples[fields, method]), 3)
                                for method in ('control', 'emutls', 'native_tls', 'record')}
                   for fields in (1, 4, 8, 16)}
        rows.append(dict(backend=backend, samples=summary))
        for fields, values in summary.items():
            print('backend=%s accesses=%s ns/callback control=%.3f emutls=%.3f native=%.3f record=%.3f' %
                  (backend, fields, values['control'], values['emutls'], values['native_tls'], values['record']), flush=True)
    (output/'report.json').write_text(json.dumps(dict(platform='Linux AArch64/glibc; Android binding fixture',
        unit='ns/callback', rounds=rounds, passes=passes, results=rows), indent=2)+'\n')
    reporter.report(phase='Callback benchmark passed', items_completed=2, items_total=2)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--probes', type=Path, default=ROOT/'armport-workspace/runs/sr-tls-host-20261023-v4')
    parser.add_argument('--rounds', type=int, default=1000000)
    parser.add_argument('--passes', type=int, default=9)
    args = parser.parse_args()
    benchmark(args.output.resolve(), args.probes.resolve(), args.rounds, args.passes)

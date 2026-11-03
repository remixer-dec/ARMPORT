#!/usr/bin/env python3
"""Compile declared libc prototypes/layouts in real ARMv7 and AArch64 views.

The sysroot supplies official NDK dependency headers. --headers may retain the
unchanged public Bionic headers whose declarations/layouts are being proved.
This is a compile-only ABI check, not a device or APK qualification.
"""
import argparse
import shutil
import subprocess
from pathlib import Path

from armport.io import write_json
from armport.sr_boundary import generate_prototype_proof, load_boundary_ledger


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ledger', type=Path, required=True)
    parser.add_argument('--sysroot', type=Path, required=True)
    parser.add_argument('--headers', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--layout-proof', type=Path, action='append', default=[])
    parser.add_argument('--compiler', default='clang-19')
    parser.add_argument('--api', type=int, default=30)
    args = parser.parse_args()
    compiler = shutil.which(args.compiler)
    if compiler is None or not (args.sysroot/'usr/include').is_dir():
        parser.error('compiler and official NDK sysroot headers are required')
    args.output.mkdir(parents=True, exist_ok=True)
    ledger = load_boundary_ledger(args.ledger)
    source = args.output/'prototype-proof.c'
    source.write_text(generate_prototype_proof(ledger))
    inputs = [source, *args.layout_proof]
    if any(not p.is_file() for p in inputs):
        parser.error('proof source missing')
    targets = (('armv7a-linux-androideabi', 'arm-linux-androideabi'),
               ('aarch64-linux-android', 'aarch64-linux-android'))
    results = []
    for target, includes in targets:
        command = [compiler, '--target='+target+str(args.api),
            '--sysroot='+str(args.sysroot.resolve()),
            '-isystem', str((args.sysroot/'usr/include'/includes).resolve())]
        if args.headers:
            command += ['-I', str(args.headers.resolve())]
        command += ['-std=c11', '-Wall', '-Wextra', '-Werror', '-fno-lax-vector-conversions']
        for index, proof in enumerate(inputs):
            output = args.output/(target+'-'+str(index)+'.o')
            completed = subprocess.run([*command, '-c', str(proof.resolve()), '-o', str(output)],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            (args.output/(target+'-'+str(index)+'.log')).write_text(completed.stdout)
            if completed.returncode:
                print('header-proof=FAIL target='+target+' source='+proof.name, flush=True)
                print(completed.stdout[-2500:])
                raise SystemExit(completed.returncode)
            if not output.is_file() or not output.stat().st_size:
                raise RuntimeError('compiler produced no object')
        results.append(dict(target=target, sources=len(inputs)))
        print('header-proof=PASS target='+target+' sources='+str(len(inputs)), flush=True)
    write_json(args.output/'header-proof.json', dict(decision='PASS', targets=results,
        compiler=Path(compiler).name, api=args.api, device='NOT_RUN', apk='NOT_RUN'))


if __name__ == '__main__':
    main()

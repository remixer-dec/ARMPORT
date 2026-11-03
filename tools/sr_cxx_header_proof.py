#!/usr/bin/env python3
"""Compile Android system C++ allocation signatures and inspect their ABI names.

Use the retained Bionic system <new>, not a host replacement C++ allocator.
This is a compile-only proof against official NDK dependency headers.
"""
import argparse
import shutil
import subprocess
from pathlib import Path

from elftools.elf.elffile import ELFFile

from armport.io import write_json


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--sysroot', type=Path, required=True)
    parser.add_argument('--headers', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--proof', type=Path,
                        default=Path('native/sr_marshal/tests/cxx_allocation_abi_proof.cpp'))
    parser.add_argument('--compiler', default='clang++-19')
    parser.add_argument('--api', type=int, default=30)
    args = parser.parse_args()
    compiler = shutil.which(args.compiler)
    if (compiler is None or not (args.sysroot/'usr/include').is_dir()
            or not (args.headers/'new').is_file() or not args.proof.is_file()):
        parser.error('compiler, NDK sysroot, retained system <new>, and proof are required')
    args.output.mkdir(parents=True, exist_ok=True)
    targets = (
        ('armv7a-linux-androideabi', 'arm-linux-androideabi', 'EM_ARM',
         {'_Znwj', '_Znaj', '_ZdlPv', '_ZdaPv'}),
        ('aarch64-linux-android', 'aarch64-linux-android', 'EM_AARCH64',
         {'_Znwm', '_Znam', '_ZdlPv', '_ZdaPv'}),
    )
    rows = []
    for target, includes, machine, expected in targets:
        output = args.output/(target+'.o')
        command = [compiler, '--target='+target+str(args.api),
                   '--sysroot='+str(args.sysroot.resolve()), '-isystem',
                   str((args.sysroot/'usr/include'/includes).resolve()),
                   '-nostdinc++', '-I', str(args.headers.resolve()), '-std=c++11',
                   '-Wall', '-Wextra', '-Werror', '-c', str(args.proof.resolve()),
                   '-o', str(output)]
        result = subprocess.run(command, capture_output=True, text=True, timeout=60)
        (args.output/(target+'.log')).write_text(result.stdout+result.stderr)
        if result.returncode:
            print('cxx-header-proof=FAIL target='+target, flush=True)
            print(result.stderr[-2500:])
            raise SystemExit(result.returncode)
        with output.open('rb') as stream:
            elf = ELFFile(stream)
            symbols = {s.name for s in elf.get_section_by_name('.symtab').iter_symbols()
                       if s['st_shndx'] == 'SHN_UNDEF' and s.name}
            if elf['e_machine'] != machine or symbols != expected:
                raise RuntimeError('C++ allocation ABI names differ for '+target)
        rows.append(dict(target=target, operators=len(expected), decision='PASS'))
        print('cxx-header-proof=PASS target='+target+' operators=4', flush=True)
    write_json(args.output/'header-proof.json', dict(
        decision='PASS', api=args.api, targets=rows, compiler=Path(compiler).name,
        system_header='BIONIC_RETAINED', device='NOT_RUN', apk='NOT_RUN'))


if __name__ == '__main__':
    main()

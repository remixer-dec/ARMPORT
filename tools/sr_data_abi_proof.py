#!/usr/bin/env python3
"""Prove Bionic guest data definitions using actual ARM32/AArch64 ELF objects.

Compile retained table and DSO source unchanged. The page unit replays the
unique source declaration against official NDK sys/user.h. No native legacy
LP64 export is inferred from a definition's width proof.
"""
import argparse
import re
import shutil
import subprocess
from pathlib import Path

from elftools.elf.elffile import ELFFile

from armport.io import write_json
from armport.sr_data_abi import bionic_toupper_table


def object_symbols(path):
    with path.open('rb') as stream:
        elf = ELFFile(stream)
        symbols = {}
        for symbol in elf.get_section_by_name('.symtab').iter_symbols():
            if not symbol.name or not isinstance(symbol['st_shndx'], int):
                continue
            section = elf.get_section(symbol['st_shndx'])
            size = symbol['st_size']
            data = (bytes(size) if section['sh_type'] == 'SHT_NOBITS' else
                    section.data()[symbol['st_value']:symbol['st_value']+size])
            symbols[symbol.name] = (size, data)
        return elf.elfclass, elf['e_machine'], symbols


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--sysroot', required=True, type=Path)
    parser.add_argument('--source-dir', required=True, type=Path)
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--api', type=int, default=30)
    parser.add_argument('--compiler', default='clang-19')
    args = parser.parse_args()
    compiler = shutil.which(args.compiler)
    if not compiler or not (args.sysroot/'usr/include').is_dir():
        parser.error('compiler and official NDK sysroot are required')
    source = args.source_dir
    page_source = (source/'ndk_cruft.cpp').read_text()
    declarations = re.findall(r'^unsigned int __page_size = PAGE_SIZE;$', page_source, re.M)
    if len(declarations) != 1 or '#if !defined(__LP64__)' not in page_source:
        raise RuntimeError('retained Bionic page definition differs')
    args.output.mkdir(parents=True, exist_ok=True)
    page_unit = args.output/'page-definition.c'
    page_unit.write_text('#include <sys/user.h>\n'+declarations[0]+
                         '\n_Static_assert(sizeof(unsigned int)==4,"page word");\n')
    dso_unit = args.output/'dso-definition.c'
    dso_unit.write_text('#define CRT_LEGACY_WORKAROUND\n#include "'+
                        str((source/'__dso_handle.h').resolve())+'"\n')
    units = [('table', source/'ndk_cruft_data.cpp'), ('page', page_unit), ('dso', dso_unit)]
    results = []
    for target, includes, width, machine in (
            ('armv7a-linux-androideabi', 'arm-linux-androideabi', 4, 'EM_ARM'),
            ('aarch64-linux-android', 'aarch64-linux-android', 8, 'EM_AARCH64')):
        observed = {}
        for name, unit in units:
            output = args.output/(target+'-'+name+'.o')
            command = [compiler, '--target='+target+str(args.api),
                       '--sysroot='+str(args.sysroot.resolve()), '-isystem',
                       str((args.sysroot/'usr/include'/includes).resolve()),
                       '-std=c++11' if unit.suffix == '.cpp' else '-std=c11',
                       '-Wall', '-Wextra', '-Werror', '-fPIC', '-c', str(unit), '-o', str(output)]
            result = subprocess.run(command, capture_output=True, text=True, timeout=60)
            (args.output/(target+'-'+name+'.log')).write_text(result.stdout+result.stderr)
            if result.returncode:
                print('data-abi-proof=FAIL target='+target+' unit='+name, flush=True)
                print(result.stderr[-2500:])
                raise SystemExit(result.returncode)
            elfclass, actual_machine, symbols = object_symbols(output)
            if elfclass != width*8 or actual_machine != machine:
                raise RuntimeError('wrong data ABI compiler target')
            observed[name] = symbols
        if observed['page'].get('__page_size') != (4, (4096).to_bytes(4, 'little')):
            raise RuntimeError('Bionic guest page value/width differs')
        if observed['dso'].get('__dso_handle') != (width, bytes(width)):
            raise RuntimeError('legacy DSO object contents/width differ')
        table = observed['table']
        if width == 4:
            # C++ static tables may carry their internal linkage ABI spelling.
            tables = [value for name, value in table.items() if name.endswith('_C_toupper_')]
            if (table.get('_toupper_tab_', (0,))[0] != 4 or tables != [(514, bionic_toupper_table())]):
                raise RuntimeError('Bionic uppercase table value/width differs')
        elif '_toupper_tab_' in table:
            raise RuntimeError('legacy table unexpectedly exported on LP64')
        results.append(dict(target=target, decision='PASS', pointer_width=width,
                            table='257_SHORTS_MATCH' if width == 4 else 'ABSENT_LP64'))
        print('data-abi-proof=PASS target='+target+' units=3', flush=True)
    write_json(args.output/'data-abi-proof.json', dict(
        decision='PASS', api=args.api, targets=results,
        page_definition='EXTRACTED_DECLARATION_OFFICIAL_HEADER',
        native_legacy_lp64_provider='NOT_ASSUMED', device='NOT_RUN', apk='NOT_RUN'))


if __name__ == '__main__':
    main()

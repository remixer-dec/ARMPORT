#!/usr/bin/env python3
"""Compile ARM32/native variadic stdio types against official Android headers.

The private __svfscanf prototype is extracted from its retained actual definition;
this does not assume an Android dynamic export or prove scanner semantics.
"""
import argparse
import re
import subprocess
from pathlib import Path

from armport.io import write_json


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--sysroot', type=Path, required=True)
    parser.add_argument('--reference', type=Path, required=True,
                        help='unchanged Android vfscanf.c containing its actual definition')
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--api', type=int, action='append', required=True)
    parser.add_argument('--compiler', default='clang-19')
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    definition = re.search(r'(?m)^int\s*\n(__svfscanf\(FILE \*fp, const char \*fmt0, __va_list ap\))\s*\n\{',
                           args.reference.read_text())
    if definition is None:
        parser.error('retained actual __svfscanf definition signature is missing or changed')
    root = Path(__file__).resolve().parents[1]
    source = args.output/'varargs-abi.c'
    source.write_text('#include <stdio.h>\n#include <stdarg.h>\n#include <stddef.h>\n'
        '#include "'+str(root/'native/sr_marshal/sr_marshal_varargs.h')+'"\n'
        'typedef __builtin_va_list __va_list;\nint '+definition[1]+';\n'
        'typedef int (*stdio_va_type)(FILE *, const char *, va_list);\n'
        '_Static_assert(__builtin_types_compatible_p(__typeof__(&vfprintf), stdio_va_type), "vfprintf type");\n'
        '_Static_assert(__builtin_types_compatible_p(__typeof__(&vfscanf), stdio_va_type), "vfscanf type");\n'
        '_Static_assert(__builtin_types_compatible_p(__typeof__(&__svfscanf), stdio_va_type), "source scanner type");\n'
        '_Static_assert(sizeof(wchar_t)==4, "wchar32");\n'
        '#if defined(__arm__)\n'
        '_Static_assert(sizeof(va_list)==4, "guest va_list32");\n'
        '_Static_assert(offsetof(va_list,__ap)==0, "guest va_list pointer");\n'
        '_Static_assert(sizeof(long)==4 && sizeof(size_t)==4, "guest ILP32");\n'
        '_Static_assert(sizeof(long double)==8 && _Alignof(long double)==8, "guest binary64");\n'
        '#elif defined(__aarch64__)\n'
        '_Static_assert(sizeof(long)==8 && sizeof(size_t)==8, "native LP64");\n'
        '_Static_assert(sizeof(long double)==16 && _Alignof(long double)==16, "native binary128");\n'
        '#else\n#error Unsupported transport target\n#endif\n')
    targets = (('armv7a-linux-androideabi', 'arm-linux-androideabi'),
               ('aarch64-linux-android', 'aarch64-linux-android'))
    results = []
    for api in sorted(set(args.api)):
        for target, includes in targets:
            label = target+str(api)
            command = [args.compiler, '--target='+label, '--sysroot='+str(args.sysroot.resolve()),
                '-isystem', str((args.sysroot/'usr/include'/includes).resolve()),
                '-std=c11', '-Wall', '-Wextra', '-Werror', '-c', str(source),
                '-o', str(args.output/(label+'.o'))]
            compiled = subprocess.run(command, capture_output=True, text=True)
            (args.output/(label+'.log')).write_text(compiled.stdout+compiled.stderr)
            if compiled.returncode:
                print('varargs-abi=FAIL target='+label, flush=True)
                print(compiled.stderr[-2500:])
                raise SystemExit(compiled.returncode)
            results.append(dict(target=target, api=api, decision='PASS'))
            print('varargs-abi=PASS target='+label, flush=True)
    write_json(args.output/'varargs-abi-proof.json', dict(decision='PASS', targets=results,
        public_prototypes=2, private_definition_prototypes=1, native_va_layout='COMPILER_CHECKED',
        private_android_export='NOT_ASSUMED', semantics='NOT_PROVED', device='NOT_RUN', apk='NOT_RUN'))


if __name__ == '__main__':
    main()

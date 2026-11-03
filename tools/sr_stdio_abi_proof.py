#!/usr/bin/env python3
"""Compile retained NetBSD stdio definitions with public Android transport types.

This proves namespace alias signatures and ARM32/AArch64 scalar widths. It does
not assert NetBSD FILE layout or Android exports of the legacy underscore names.
"""
import argparse
import subprocess
from pathlib import Path
from armport.io import write_json

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--sysroot',type=Path,required=True)
    p.add_argument('--reference',type=Path,default=Path('native/sr_marshal/tests/reference/netbsd-stdio'))
    p.add_argument('--output',type=Path,required=True)
    p.add_argument('--api',type=int,default=30)
    p.add_argument('--compiler',default='clang-19')
    a=p.parse_args();a.output.mkdir(parents=True,exist_ok=True)
    specs={'fgetwln.c':('sr_ref_fgetwln','wchar_t *','FILE *, size_t *'),
           'fileno.c':('sr_ref_fileno','int','FILE *'),
           'fparseln.c':('sr_ref_fparseln','char *','FILE *, size_t *, size_t *, const char *, int')}
    targets=[]
    for target,include in (('armv7a-linux-androideabi','arm-linux-androideabi'),('aarch64-linux-android','aarch64-linux-android')):
        for name,(symbol,result,args) in specs.items():
            source=a.output/(name+'-proof.c')
            source.write_text('#include <stdint.h>\n#include <wchar.h>\n#include <stdio.h>\n'
                '#pragma clang diagnostic push\n#pragma clang diagnostic ignored "-Wdeprecated-non-prototype"\n'
                '#include "'+str((a.reference/name).resolve())+'"\n#pragma clang diagnostic pop\n'
                '_Static_assert(sizeof(wchar_t)==4,"wchar32");\n_Static_assert(sizeof(int)==4,"signed flags/descriptor");\n'
                '_Static_assert(sizeof(size_t)==sizeof(void *),"native size transport");\n'
                '#if defined(__arm__)\n_Static_assert(sizeof(size_t)==4,"guest size32");\n'
                '#elif defined(__aarch64__)\n_Static_assert(sizeof(size_t)==8,"native size64");\n#endif\n'
                'typedef '+result+' (*expected_type)('+args+');\n'
                '_Static_assert(__builtin_types_compatible_p(__typeof__(&'+symbol+'),expected_type),"source alias prototype");\n')
            label=target+'-'+name
            command=[a.compiler,'--target='+target+str(a.api),'--sysroot='+str(a.sysroot.resolve()),
                '-isystem',str((a.sysroot/'usr/include'/include).resolve()),'-I',str((a.reference/'include').resolve()),
                '-std=c11','-D_GNU_SOURCE','-D_REENTRANT','-Wall','-Wextra','-Werror','-c',str(source),'-o',str(a.output/(label+'.o'))]
            done=subprocess.run(command,capture_output=True,text=True)
            (a.output/(label+'.log')).write_text(done.stdout+done.stderr)
            if done.returncode:
                print('stdio-abi=FAIL target='+target+' source='+name);print(done.stderr[-2500:]);raise SystemExit(done.returncode)
        targets.append(dict(target=target,source_definitions=3,decision='PASS'))
        print('stdio-abi=PASS target='+target+' source_definitions=3',flush=True)
    write_json(a.output/'stdio-abi-proof.json',dict(decision='PASS',api=a.api,targets=targets,
        proof='UNCHANGED_NETBSD_DEFINITIONS_ANDROID_PUBLIC_TYPES',native_alias_exports='NOT_ASSUMED',
        diagnostic_exception='DEPRECATED_NON_PROTOTYPE_ONLY_FOR_UNCHANGED_KR_DEFINITION',device='NOT_RUN'))
if __name__=='__main__':main()

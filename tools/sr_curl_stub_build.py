#!/usr/bin/env python3
"""Build an opt-in offline curl interception overlay; not original-code evidence."""
from __future__ import annotations

import argparse
from collections import defaultdict
from pathlib import Path
import shutil
import subprocess

from armport.io import read_jsonl, write_json
from armport.sr_curl_deferral import STUB_RETURNS, stub_lines
from armport.sr_target_fn import NativeFunctionTargetRunner, SrProductFunctionImage
try:
    from .sr_function_target_link import undefined_symbols, stub_source
except ImportError:
    from sr_function_target_link import undefined_symbols, stub_source


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('emit_library',type=Path)
    p.add_argument('--target-runner',type=Path,required=True)
    p.add_argument('-o','--output-dir',type=Path,required=True)
    a=p.parse_args()
    if a.output_dir.exists(): p.error('new namespace required')
    a.output_dir.mkdir(parents=True)
    grouped=defaultdict(list)
    for r in read_jsonl(a.emit_library/'entries.jsonl'):
        grouped[r['function']].append(r)
    removed=set(); lines=['.arch armv8-a','.text','.p2align 2']; rows=[]
    for owner,entries in sorted(grouped.items()):
        api=owner.rsplit(':',1)[-1]
        if api not in STUB_RETURNS: continue
        primary=next(r for r in entries if r['kind']=='primary_function_entry')
        obj=a.emit_library/'functions'/(primary['symbol']+'.o')
        if not obj.is_file(): raise SystemExit('missing curl owner object')
        removed.add(obj)
        lines.extend(stub_lines(primary['symbol'],api))
        # An alternate/continuation has no established public API signature.
        for r in entries:
            if r['symbol']==primary['symbol']: continue
            s=r['symbol']
            if not s.startswith(('sr_f_','sr_fc_')) or not all(c.isalnum() or c=='_' for c in s):
                raise SystemExit('unsupported curl alternate entry')
            lines.extend(('.global '+s,'.type '+s+', %function',s+':',
                          'nop','brk #8','.word %#x'%r['guest'],'.size '+s+', .-'+s))
        rows.append(dict(api=api,entry=primary['guest'],status='STUBBED_OFFLINE',
                         result=STUB_RETURNS[api],original_equivalence=False))
    if not rows: raise SystemExit('no predeclared curl APIs found')
    source=a.output_dir/'curl-stubs.S'
    source.write_text('\n'.join(lines)+ '\n.section .note.GNU-stack,"",%progbits\n')
    compiler=shutil.which('gcc'); nm=shutil.which('aarch64-linux-gnu-nm')
    if not compiler or not nm: raise SystemExit('native AArch64 toolchain required')
    obj=a.output_dir/'curl-stubs.o'
    subprocess.run([compiler,'-c','-fPIC',str(source),'-o',str(obj)],check=True,capture_output=True)
    objects=tuple(sorted(o for o in (a.emit_library/'functions').glob('*.o') if o not in removed))+(obj,)
    defined={r['symbol'] for rs in grouped.values() for r in rs}
    undefined=undefined_symbols(objects,nm)
    missing={s for s in undefined if s.startswith(('sr_f_','sr_fc_')) and s not in defined}
    if missing: raise SystemExit('unresolved product entry count=%d'%len(missing))
    runtime=tuple(sorted(s for s in undefined if not s.startswith(('sr_f_','sr_fc_'))))
    if any(not s.startswith(('sr_thunk_','sr_dispatch_')) and s not in {'sr_resume','sr_svc','sr_setjmp'} for s in runtime):
        raise SystemExit('unsupported runtime dependency')
    intercepts=a.output_dir/'intercepts.S'; intercepts.write_text(stub_source(runtime))
    rsp=a.output_dir/'objects.rsp'; rsp.write_text('\n'.join(str(o.resolve()) for o in objects)+'\n')
    output=a.output_dir/'product-intercept.so'
    subprocess.run([compiler,'-shared','-fPIC','-nostdlib','-Wl,-Bsymbolic,--no-undefined,--build-id=none',
                    str(intercepts),'@'+str(rsp),'-o',str(output)],check=True,capture_output=True)
    runner=NativeFunctionTargetRunner(a.target_runner)
    image=SrProductFunctionImage(output,a.emit_library/'entries.jsonl',runner); image.restore()
    write_json(a.output_dir/'curl-stub-summary.json',dict(decision='PASS',scope='offline_interception_overlay',
        stubbed_apis=len(rows),records=rows,original_equivalence=False,exact_pcs_promoted=0,
        original_objects_preserved=True,apk_installed=False))
    print('curl-offline-stubs=PASS APIs=%d original_equivalence=false promotion=NONE'%len(rows))
    return 0


if __name__=='__main__': raise SystemExit(main())

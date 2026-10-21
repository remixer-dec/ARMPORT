#!/usr/bin/env python3
"""Bounded host diagnostics of real stack services and checked pointer views."""
import argparse
from pathlib import Path
import shutil
import subprocess

from armport.progress_reporting import ProgressReporter
from armport.sr_hook import build_sr_hook_tests

ROOT=Path(__file__).resolve().parents[1]


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--before',type=Path,required=True,help='frozen native header directory')
    parser.add_argument('--output',type=Path,required=True)
    args=parser.parse_args()
    out=args.output.resolve();out.mkdir(parents=True,exist_ok=False)
    reporter=ProgressReporter(script_name='SR hook overhead measurements')
    reporter.report(stage='Hook overhead measurements',phase='Real stack services',items_completed=0,items_total=3)
    binary=build_sr_hook_tests(out/'hook-tests')
    result=subprocess.run([str(binary),'stack_bench'],capture_output=True,text=True,timeout=60)
    (out/'stack.txt').write_text(result.stdout+result.stderr)
    if result.returncode: raise RuntimeError('stack diagnostic failed; see stack.txt')
    print(result.stdout.strip(),flush=True)
    for index,(label,headers) in enumerate((('before',args.before),('after',ROOT/'native/sr_hook')),1):
        reporter.report(stage='Hook overhead measurements',phase=label+' pointer views',items_completed=index,items_total=3)
        snapshot=out/label;snapshot.mkdir()
        for name in ('sr_mod_data.hpp','sr_mod_guest_pointer.hpp'):
            shutil.copyfile(headers/name,snapshot/name)
        shutil.copyfile(ROOT/'native/sr_hook/tests/mod_access_bench.cpp',snapshot/'bench.cpp')
        command=['g++','-std=c++17','-O2','-Wall','-Wextra','-Werror','-I'+str(snapshot),
                 str(snapshot/'bench.cpp'),'-o',str(snapshot/'bench')]
        built=subprocess.run(command,capture_output=True,text=True,timeout=60)
        (snapshot/'build.txt').write_text(built.stdout+built.stderr)
        if built.returncode: raise RuntimeError('pointer diagnostic build failed: '+label)
        result=subprocess.run([str(snapshot/'bench')],capture_output=True,text=True,timeout=60)
        (snapshot/'timing.txt').write_text(result.stdout+result.stderr)
        if result.returncode: raise RuntimeError('pointer diagnostic failed: '+label)
        print(label+'\n'+result.stdout.strip(),flush=True)
    reporter.report(stage='Hook overhead measurements',phase='Complete',items_completed=3,items_total=3)


if __name__=='__main__': main()

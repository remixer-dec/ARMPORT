#!/usr/bin/env python3
"""Build unchanged ARM64 package sources remotely; gate object loading locally.

This proves compilation/object admission only. It never activates a mod, builds
an APK, or promotes game compatibility. Existing remote scratch is reused.
"""
import os
import argparse
import io
import json
from pathlib import Path
import shlex
import subprocess
import tarfile
import tempfile

from armport.progress_reporting import ProgressReporter
from armport.workflow_progress import WorkflowProgress

REPO = Path(__file__).resolve().parents[1]
STARTER = Path('/workspace/android-mod-starter')
REMOTE = '/workspace/armport-android-remote-worker/m1p-variant'
SSH = ['ssh', '-i', '/root/.ssh/id_dropbear', '-p', '2222', '-o', 'BatchMode=yes', os.environ['ARMPORT_WORKER_HOST']]
PACKAGES = ('mods/debug-overlay', 'mods/dynamic-clouds', 'mods/postfx-restore',
            'mods/screen-hdr', 'mods/taa', 'mods/wind', 'diagnostics/memory-diagnostics')
STAGES = ('ARM64 SDK canary build', 'ARM64 loader canary admission',
          'ARM64 package object builds', 'ARM64 package loader admission')


def remote(command, **kwargs):
    return subprocess.run([*SSH, command], check=True, capture_output=True, **kwargs)


def build_one(package, run):
    tc = '/workspace/android-ndk-r23/toolchains/llvm/prebuilt/linux-aarch64/bin'
    q = shlex.quote
    command = ('cd '+q(REMOTE)+' && ANDROID_ABI=arm64-v8a CXX='+q(tc+'/aarch64-linux-android24-clang++')+
               ' OBJCOPY='+q(tc+'/llvm-objcopy')+' READELF='+q(tc+'/llvm-readelf')+
               ' CXXFLAGS="-I. -Werror" bash modsdk/build-mod.sh '+q(package)+' '+q('mod-objects/'+Path(package).name))
    result = subprocess.run([*SSH, command], capture_output=True, text=True)
    (run/(Path(package).name+'-build.log')).write_text(result.stdout+result.stderr)
    if result.returncode:
        detail = next((line for line in result.stderr.splitlines() if 'error:' in line or line.startswith('build-mod:')),
                      'see frozen build log')
        raise RuntimeError('ARM64_BUILD_FAILED '+package+' '+detail[:240])
    # Direct binary stream; no textual encoding and no local APK handoff.
    data = remote('cat '+q(REMOTE+'/mod-objects/'+Path(package).name+'/mod.arm64.o')).stdout
    path = run/'objects'/Path(package).name/'mod.arm64.o'
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open('xb') as stream: stream.write(data)
    print('ARM64 object built: '+Path(package).name+' bytes='+str(len(data)), flush=True)
    return path


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run', type=Path, required=True)
    parser.add_argument('--inventory', type=Path, required=True)
    parser.add_argument('--exclude-mod', action='append', default=[])
    args = parser.parse_args()
    inventory = json.loads(args.inventory.read_text())
    if inventory['total_mods'] != len(inventory['mods']): raise ValueError('complete readiness inventory required')
    excluded = set(args.exclude_mod)
    if not excluded <= {row['id'] for row in inventory['package_sources']}:
        raise ValueError('exclusions must name existing package mods')
    total_mods = inventory['total_mods'] - len(excluded)
    package_paths = tuple(str(Path(row['manifest']).parent) for row in inventory['package_sources'])
    if set(package_paths) != set(PACKAGES): raise ValueError('package build plan does not cover inventory')
    packages = tuple(str(Path(row['manifest']).parent) for row in inventory['package_sources'] if row['id'] not in excluded)
    if not packages or packages[0] != PACKAGES[0]: raise ValueError('declared canary must remain in the cohort')
    run = args.run.resolve()
    run.mkdir(exist_ok=False)
    plan = dict(family='M1P / SR-M1', canary=packages[0], packages=packages, excluded_mods=sorted(excluded),
                mod_source_changes=False, abi='arm64-v8a', object_name='mod.arm64.o',
                game_execution='NOT_RUN', game_compatibility_verified=0, all_mod_sources=total_mods,
                inventory=str(args.inventory.resolve()))
    (run/'object-build-plan.json').write_text(json.dumps(plan, indent=2)+'\n')
    # Freeze one source artifact at the build boundary, including the loader.
    cpp = STARTER/'src/app/src/main/cpp'
    files = [(STARTER/'public/build-mod.sh', 'modsdk/build-mod.sh'),
             (STARTER/'public/mod_api.h', 'modsdk/mod_api.h'),
             (cpp/'modframework/elf_loader.cpp', 'modframework/elf_loader.cpp'),
             (cpp/'modframework/elf_loader.h', 'modframework/elf_loader.h')]
    for package in packages:
        folder = STARTER/package
        files.append((folder/'manifest.json', package+'/manifest.json'))
        files += [(p, str(p.relative_to(STARTER))) for p in sorted((folder/'native').rglob('*')) if p.is_file()]
    files += [(p, str(p.relative_to(cpp))) for p in sorted((cpp/'mods/builtin').glob('*.h'))]
    files.append((REPO/'native/sr_hook/tests/mod_elf_admit.cpp', 'mod_elf_admit.cpp'))
    source = run/'arm64-object-sources.tar'
    with tarfile.open(source, 'w') as archive:
        for path, name in files: archive.add(path, arcname=name, recursive=False)
        # Use this build's frozen public API, not a header left in remote scratch.
        forward = b'#pragma once\n#include "../modsdk/mod_api.h"\n'
        item = tarfile.TarInfo('modframework/mod_api.h'); item.size = len(forward)
        archive.addfile(item, io.BytesIO(forward))
    with source.open('rb') as stream:
        result = subprocess.run([*SSH, 'cd '+shlex.quote(REMOTE)+' && tar -xf -'], stdin=stream, capture_output=True)
    if result.returncode: raise RuntimeError('ARM64_SOURCE_TRANSFER_FAILED')
    reporter = ProgressReporter(script_name='M1P / SR-M1 ARM64 mod objects')
    workflow = WorkflowProgress(run/'progress-context.json', campaign='M1P / SR-M1 ARM64 mod objects', stages=STAGES,
                                reporter=reporter)
    built, admitted = [], []
    report = dict(plan, decision='STOP', built_packages=built, admitted_packages=admitted, promotion=0)
    try:
        with tempfile.TemporaryDirectory(prefix='sr-mod-admit-', dir=REPO/'armport-workspace/tmp/live-m1p') as temporary:
            temp = Path(temporary)
            with tarfile.open(source) as archive:
                for name in ('modframework/elf_loader.cpp', 'modframework/elf_loader.h', 'mod_elf_admit.cpp'):
                    stream = archive.extractfile(name)
                    path = temp/name; path.parent.mkdir(parents=True, exist_ok=True); path.write_bytes(stream.read())
            binary = temp/'admit'
            with workflow.stage(STAGES[0]):
                first = build_one(packages[0], run); built.append(packages[0])
            with workflow.stage(STAGES[1]):
                subprocess.run(['g++', '-std=c++17', '-O2', '-Wall', '-Wextra', '-Werror', '-I'+str(temp),
                                str(temp/'modframework/elf_loader.cpp'), str(temp/'mod_elf_admit.cpp'),
                                '-ldl', '-o', str(binary)], check=True, capture_output=True)
                result = subprocess.run([str(binary), str(first)], capture_output=True, text=True)
                (run/'debug-overlay-loader.log').write_text(result.stdout+result.stderr)
                if result.returncode: raise RuntimeError('ARM64_CANARY_ADMISSION_FAILED '+result.stdout.strip()[:240])
                admitted.append(packages[0])
                print('ARM64 object canary admission=PASS; mod activation=NOT_RUN', flush=True)
            with workflow.stage(STAGES[2]):
                for package in packages[1:]:
                    build_one(package, run); built.append(package)
                    reporter.report(phase='object compilation; game mods verified 0/%d' % total_mods, done=len(built), total=len(packages),
                                    progress=100*len(built)/len(packages))
            with workflow.stage(STAGES[3]):
                for package in packages[1:]:
                    path = run/'objects'/Path(package).name/'mod.arm64.o'
                    result = subprocess.run([str(binary), str(path)], capture_output=True, text=True)
                    (run/(Path(package).name+'-loader.log')).write_text(result.stdout+result.stderr)
                    if result.returncode: raise RuntimeError('ARM64_OBJECT_ADMISSION_FAILED '+package+' '+result.stdout.strip()[:240])
                    admitted.append(package)
                    reporter.report(phase='loader admission; game mods verified 0/%d' % total_mods, done=len(admitted), total=len(packages),
                                    progress=100*len(admitted)/len(packages))
            report['decision'] = 'PASS'
    except Exception as error:
        report['reason'] = str(error)[:400]
        print('ARM64 mod-object gate=STOP '+report['reason'], flush=True)
        raise
    finally:
        (run/'object-build-report.json').write_text(json.dumps(report, indent=2)+'\n')
    print('ARM64 object build/admission=PASS %d/%d; all game mods verified=0/%d; APK ready=no' %
          (len(admitted), len(packages), total_mods), flush=True)


if __name__ == '__main__': main()

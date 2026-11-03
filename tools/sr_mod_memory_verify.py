#!/usr/bin/env python3
"""Freeze and compile the shared mod memory proof in the fixed Android builder."""
import os
import argparse
import hashlib
import io
import json
from pathlib import Path
import shlex
import subprocess
import tarfile

from armport.progress_reporting import ProgressReporter
if __package__:
    from .sr_adb_mcp_pull import AdbMcp
    from .sr_adb_mcp_push_remote_apk import stream as stream_adb_binary
    from .sr_mod_object_build import SAFE_STACK_FLAGS
else:
    from sr_adb_mcp_pull import AdbMcp
    from sr_adb_mcp_push_remote_apk import stream as stream_adb_binary
    from sr_mod_object_build import SAFE_STACK_FLAGS

REPO=Path(__file__).resolve().parents[1]
STARTER=Path('/workspace/android-mod-starter')
REMOTE='/workspace/armport-android-remote-worker/m1p-variant/memory-contract'
SSH=['ssh','-i','/root/.ssh/id_dropbear','-p','2222','-o','BatchMode=yes',os.environ['ARMPORT_WORKER_HOST']]
COMPILER='/workspace/android-ndk-r23/toolchains/llvm/prebuilt/linux-aarch64/bin/aarch64-linux-android24-clang++'


def remote(command, **kwargs):
    result=subprocess.run([*SSH,command],capture_output=True,**kwargs)
    if result.returncode:
        raise RuntimeError('REMOTE_MEMORY_BUILD_FAILED '+result.stderr.decode(errors='replace')[-1800:])
    return result


def build(run):
    archive=run/'memory-sources.tar'
    with tarfile.open(archive,'x') as frozen:
        for name in ('sr_mod_memory.h','sr_mod_memory.cpp',
                     'sr_mod_call.hpp','sr_mod_abi.hpp','sr_mod_data.hpp','sr_hook.h',
                     'sr_mod_new.cpp','tests/mod_memory_tests.cpp'):
            frozen.add(REPO/'native/sr_hook'/name,arcname=name,recursive=False)
        frozen.add(REPO/'native/sr_runtime/sr_runtime.h',arcname='sr_runtime.h',recursive=False)
        frozen.add(STARTER/'src/app/src/main/cpp/modding/callbacks.h',arcname='modding/callbacks.h',recursive=False)
        frozen.add(STARTER/'src/app/src/main/cpp/modding/callbacks.cpp',arcname='modding/callbacks.cpp',recursive=False)
    report=dict(schema='armport_native_mod_memory_build_v1',decision='STOP',
                target='aarch64-linux-android24',sources=str(archive),
                source_artifact_sha256=hashlib.sha256(archive.read_bytes()).hexdigest(),
                game_verified=False,promotion=0)
    reporter=ProgressReporter(script_name='M1P / SR-M1 Android memory admission')
    try:
        with archive.open('rb') as stream:
            remote('mkdir -p '+shlex.quote(REMOTE)+' && tar -xf - -C '+shlex.quote(REMOTE),stdin=stream)
        reporter.report(phase='Android API 24 native compilation',progress=25)
        flags=['-std=c++17','-O2','-fno-exceptions','-fno-rtti','-fPIC','-fuse-ld=lld',
               *SAFE_STACK_FLAGS,
               '-mno-outline-atomics','-Wall','-Wextra','-Werror','-I.',
               '-static-libstdc++','-Wl,--exclude-libs,ALL','-Wl,--build-id=none']
        command=[COMPILER,*flags,'sr_mod_memory.cpp','sr_mod_new.cpp',
                 'modding/callbacks.cpp','tests/mod_memory_tests.cpp','-pthread','-o','memory-tests']
        result=remote('cd '+shlex.quote(REMOTE)+' && '+shlex.join(command))
        (run/'android-compiler.txt').write_bytes(result.stdout+result.stderr)
        binary=remote('cat '+shlex.quote(REMOTE+'/memory-tests')).stdout
        if not binary.startswith(b'\x7fELF\x02\x01') or len(binary)>4*1024*1024:
            raise RuntimeError('ANDROID_NATIVE_MEMORY_BINARY_CONTRACT')
        report.update(decision='PASS',remote_binary=REMOTE+'/memory-tests',
                      binary_bytes=len(binary),binary_sha256=hashlib.sha256(binary).hexdigest())
        reporter.report(phase='Android native memory proof compiled',progress=100)
        print('android_memory_build=PASS target=arm64-v8a api=24 game_verified=no')
    finally:
        (run/'android-memory-build-report.json').write_text(json.dumps(report,indent=2)+'\n')


def device(run):
    report=json.loads((run/'android-memory-build-report.json').read_text())
    if report['decision']!='PASS': raise RuntimeError('ANDROID_MEMORY_BUILD_REQUIRED')
    binary=remote('cat '+shlex.quote(report['remote_binary'])).stdout
    if (len(binary)!=report['binary_bytes'] or
            hashlib.sha256(binary).hexdigest()!=report['binary_sha256']):
        raise RuntimeError('REMOTE_NATIVE_MEMORY_BINARY_CHANGED')
    client=AdbMcp(Path('/root/.codex_2/config.toml'))
    target='/data/local/tmp/'+run.name+'/memory-tests'
    result=dict(schema='armport_native_mod_memory_device_v1',decision='STOP',
                game_verified=False,promotion=0,deliberate_faults=False)
    try:
        stream_adb_binary(client,io.BytesIO(binary),target,len(binary))
        output=client.shell('chmod 700 '+shlex.quote(target)+' && timeout 30 '+shlex.quote(target)+' --no-faults')
        (run/'device-native-memory.txt').write_text(output)
        if 'native_memory=PASS stack_reuse=10000 guards=0 thread_cleanup=2 pointer_bytes=8' not in output:
            raise RuntimeError('EMULATOR_NATIVE_MEMORY_PROOF_FAILED '+output[-1000:])
        result.update(decision='PASS',stack_reuse_calls=10000,thread_cleanup=2)
        print('emulator_native_memory=PASS reused_callbacks=10000 threads_cleaned=2 game_verified=no')
    finally:
        (run/'device-native-memory-report.json').write_text(json.dumps(result,indent=2)+'\n')
        client.shell('rm -f '+shlex.quote(target)+' && rmdir '+shlex.quote(str(Path(target).parent)))


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run',type=Path,required=True)
    parser.add_argument('--device',action='store_true')
    args=parser.parse_args()
    device(args.run) if args.device else build(args.run)

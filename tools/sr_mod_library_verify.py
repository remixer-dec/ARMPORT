#!/usr/bin/env python3
"""Frozen platform-linker proof for a native mod library in the guest window."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import shlex
import tarfile

from armport.machine_paths import mod_cpp_dir, worker_variant_dir

if __package__:
    from .sr_mod_memory_verify import remote, android_compiler, REPO, SAFE_STACK_FLAGS
    from .sr_adb_mcp_pull import AdbMcp
    from .sr_adb_mcp_push_remote_apk import stream as stream_adb_binary
else:
    from sr_mod_memory_verify import remote, android_compiler, REPO, SAFE_STACK_FLAGS
    from sr_adb_mcp_pull import AdbMcp
    from sr_adb_mcp_push_remote_apk import stream as stream_adb_binary

FILES = ('host-tests', 'libnative-host-fixture.so')


def build(run):
    remote_dir, compiler = worker_variant_dir() + '/native-host-contract', android_compiler()
    archive = run / 'host-sources.tar'
    with tarfile.open(archive, 'x') as frozen:
        for name in ('sr_mod_memory.h', 'sr_mod_memory.cpp',
                     'sr_mod_new.cpp', 'sr_mod_library.h', 'sr_mod_library.cpp',
                     'tests/mod_library_fixture.cpp', 'tests/mod_library_android_tests.cpp'):
            frozen.add(REPO / 'native/sr_hook' / name, arcname=name, recursive=False)
        frozen.add(mod_cpp_dir() / 'modding/callbacks.h', arcname='modding/callbacks.h', recursive=False)
        frozen.add(mod_cpp_dir() / 'modding/callbacks.cpp', arcname='modding/callbacks.cpp', recursive=False)
        data = b'{ global: sr_mod_fixture_bind; sr_mod_fixture_run; local: *; };\n'
        info = tarfile.TarInfo('exports.map'); info.size = len(data)
        frozen.addfile(info, io.BytesIO(data))
    report = dict(schema='armport_native_mod_library_build_v1', decision='STOP',
                  source_artifact_sha256=hashlib.sha256(archive.read_bytes()).hexdigest(),
                  target='aarch64-linux-android24', game_verified=False, promotion=0)
    try:
        with archive.open('rb') as source:
            remote('mkdir -p ' + shlex.quote(remote_dir) + ' && cd ' + shlex.quote(remote_dir) + ' && tar -xf -', stdin=source)
        flags = ['-std=c++17', '-O2', '-fPIC', '-fno-exceptions', '-fno-rtti',
                 *SAFE_STACK_FLAGS,
                 '-mno-outline-atomics', '-fvisibility=hidden', '-Wall', '-Wextra', '-Werror',
                 '-I.', '-fuse-ld=lld', '-static-libstdc++', '-Wl,--exclude-libs,ALL',
                 '-Wl,--build-id=none', '-Wl,--no-undefined', '-Wl,--fatal-warnings']
        host = [compiler, *flags, '-shared', '-Wl,--version-script=exports.map',
                '-Wl,-z,separate-loadable-segments,-z,max-page-size=65536,-z,common-page-size=65536',
                'sr_mod_memory.cpp', 'sr_mod_new.cpp',
                'modding/callbacks.cpp', 'tests/mod_library_fixture.cpp', '-o', FILES[1]]
        proof = [compiler, *flags, 'sr_mod_library.cpp', 'tests/mod_library_android_tests.cpp',
                 '-ldl', '-o', FILES[0]]
        for command in (host, proof):
            remote('cd ' + shlex.quote(remote_dir) + ' && ' + shlex.join(command))
        artifact = remote('cd ' + shlex.quote(remote_dir) + ' && tar -cf - ' + shlex.join(FILES)).stdout
        if len(artifact) > 8 * 1024 * 1024: raise RuntimeError('NATIVE_HOST_PROOF_ARTIFACT_SIZE')
        with tarfile.open(fileobj=io.BytesIO(artifact)) as sealed:
            if sorted(sealed.getnames()) != sorted(FILES): raise RuntimeError('NATIVE_HOST_PROOF_MEMBERS')
            for name in FILES:
                data = sealed.extractfile(name).read()
                if data[:6] != b'\x7fELF\x02\x01': raise RuntimeError('NATIVE_HOST_PROOF_ARCHITECTURE')
        (run / 'android-host-artifact.tar').write_bytes(artifact)
        report.update(decision='PASS', artifact_sha256=hashlib.sha256(artifact).hexdigest(),
                      artifact_bytes=len(artifact), remote_directory=remote_dir)
        print('android_native_host_build=PASS members=2 game_verified=no')
    finally:
        (run / 'android-host-build-report.json').write_text(json.dumps(report, indent=2) + '\n')


def device(run):
    report = json.loads((run / 'android-host-build-report.json').read_text())
    artifact = (run / 'android-host-artifact.tar').read_bytes()
    if report['decision'] != 'PASS' or hashlib.sha256(artifact).hexdigest() != report['artifact_sha256']:
        raise RuntimeError('ADMITTED_NATIVE_HOST_ARTIFACT_REQUIRED')
    client = AdbMcp()
    folder = '/data/local/tmp/' + run.name
    result = dict(schema='armport_native_mod_library_device_v1', decision='STOP', game_verified=False, promotion=0)
    try:
        with tarfile.open(fileobj=io.BytesIO(artifact)) as sealed:
            for name in FILES:
                member = sealed.getmember(name)
                stream_adb_binary(client, sealed.extractfile(name), folder + '/' + name, member.size)
        output = client.shell('chmod 700 ' + shlex.quote(folder + '/' + FILES[0]) +
                              ' && timeout 30 ' + shlex.quote(folder + '/' + FILES[0]) + ' ' +
                              shlex.quote(folder + '/' + FILES[1]))
        (run / 'device-native-host.txt').write_text(output)
        expected = 'native_host=PASS callbacks=10000 stack_allocations=1 storage=global,literal,stack,heap fallback=rejected'
        if expected not in output: raise RuntimeError('PLATFORM_NATIVE_HOST_PROOF_FAILED ' + output[-1500:])
        result.update(decision='PASS', callbacks=10000, stack_allocations=1,
                      verified_storage=['global', 'literal', 'stack', 'heap'], native_fallback_rejected=True)
        print(expected + ' game_verified=no')
    finally:
        (run / 'device-native-host-report.json').write_text(json.dumps(result, indent=2) + '\n')
        client.shell('rm -f ' + shlex.join([folder + '/' + name for name in FILES]) +
                     ' && rmdir ' + shlex.quote(folder))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run', type=Path, required=True)
    parser.add_argument('--device', action='store_true')
    args = parser.parse_args()
    device(args.run) if args.device else build(args.run)

#!/usr/bin/env python3
"""Bind canonical remote APK and installed bytes without a local APK copy."""
import os
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import shlex
import subprocess

if __package__:
    from .sr_adb_mcp_pull import AdbMcp
else:
    from sr_adb_mcp_pull import AdbMcp

CANONICAL = PurePosixPath('/workspace/armport-android-remote-worker/src/app/build/outputs/apk/debug')
NAMES = ('libMBExpMobile.so', 'libfmodex.so')
PACKAGE = 'com.taleworlds.mbwarband'


def candidate(remote_apk, libraries, build_id, remote):
    path = PurePosixPath(remote_apk)
    if path.parent != CANONICAL or path.suffix != '.apk' or '..' in path.parts:
        raise ValueError('CANONICAL_REMOTE_APK_REQUIRED')
    if set(p.name for p in libraries.glob('*.so')) != set(NAMES):
        raise ValueError('EXACT_LIBRARY_SET_REQUIRED')
    with_hashes = {}
    for name in NAMES:
        with (libraries/name).open('rb') as stream:
            with_hashes[name] = hashlib.file_digest(stream, 'sha256').hexdigest()
    q = shlex.quote
    # Remote native libraries are checked separately by the caller's build/
    # packaging gates. The Java package audit bound the APK entries to them.
    script = f'set -eu; test -f {q(str(path))}; test ! -L {q(str(path))}; stat -c %s {q(str(path))}; sha256sum {q(str(path))}'
    result = subprocess.run([*remote, script], check=True, capture_output=True).stdout.decode().splitlines()
    if (len(result) != 2 or not result[0].isdigit() or int(result[0]) <= 0
            or not re.fullmatch('[0-9a-f]{64}', result[1].split()[0])):
        raise ValueError('REMOTE_ARTIFACT_BOUNDARY_MALFORMED')
    return dict(build_id=build_id, decision='REMOTE_BYTES_RECORDED', apk_path=str(path),
                apk_bytes=int(result[0]), apk_sha256=result[1].split()[0], library_sha256=with_hashes)


def verify_installed(client, admission):
    if (not re.fullmatch('[0-9a-f]{64}', admission.get('apk_sha256', ''))
            or set(admission.get('library_sha256', {})) != set(NAMES)
            or any(not re.fullmatch('[0-9a-f]{64}', v) for v in admission['library_sha256'].values())):
        raise ValueError('ARTIFACT_BOUNDARY_MALFORMED')
    q = shlex.quote
    guards = '\n'.join(f'test "$(sha256sum "$libdir/{name}" | cut -d " " -f 1)" = {q(admission["library_sha256"][name])}' for name in NAMES)
    result = client.shell(f'''set -eu
test -z "$(pidof {PACKAGE} || true)"
apk=$(pm path {PACKAGE} | head -1 | cut -d : -f 2)
test "$(stat -c %s "$apk")" -eq {admission['apk_bytes']}
test "$(sha256sum "$apk" | cut -d ' ' -f 1)" = {q(admission['apk_sha256'])}
libdir=${{apk%/*}}/lib/arm64
{guards}
dumpsys package {PACKAGE} | sed -n '/primaryCpuAbi=/p' | grep -q arm64-v8a
echo installed_apk=PASS installed_libraries=PASS primaryCpuAbi=arm64-v8a
''').strip()
    if result != 'installed_apk=PASS installed_libraries=PASS primaryCpuAbi=arm64-v8a':
        raise ValueError('INSTALLED_ARTIFACT_BOUNDARY_FAILED')
    return dict(admission, decision='INSTALLED_BYTES_VERIFIED')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest='phase', required=True)
    c = sub.add_parser('candidate')
    c.add_argument('--remote-apk', required=True)
    c.add_argument('--libraries', required=True, type=Path)
    c.add_argument('--build-id', required=True)
    c.add_argument('--host', default=os.environ.get("ARMPORT_WORKER_HOST"))
    c.add_argument('--port', default=2222, type=int)
    c.add_argument('--ssh-key', type=Path, default=Path('/root/.ssh/id_dropbear'))
    i = sub.add_parser('installed')
    i.add_argument('--admission', required=True, type=Path)
    i.add_argument('--config', type=Path, default=Path('/root/.codex_2/config.toml'))
    for parser in (c, i):
        parser.add_argument('--output', required=True, type=Path)
    a = p.parse_args()
    if a.output.exists():
        p.error('fresh artifact boundary output required')
    if a.phase == 'candidate':
        result = candidate(a.remote_apk, a.libraries, a.build_id,
                           ['ssh', '-i', str(a.ssh_key), '-p', str(a.port), '-o', 'BatchMode=yes', a.host])
    else:
        result = verify_installed(AdbMcp(a.config), json.loads(a.admission.read_text()))
    a.output.write_text(json.dumps(result, indent=2)+'\n')
    print('artifact_boundary=%s build_id=%s bytes=%d libraries=%d' % (
        result['decision'], result['build_id'], result['apk_bytes'], len(result['library_sha256'])))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())

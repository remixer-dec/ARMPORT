#!/usr/bin/env python3
"""Package an admitted O1 pair remotely, retaining canonical manual handoffs.

The installed frontend is retrieved only via ADB MCP. Transport encoding stays
in memory; local scratch contains binary bytes and is removed on completion.
"""
from __future__ import annotations

import argparse
import atexit
import json
import re
import shlex
import shutil
from pathlib import Path

from armport.io import required_setting
from armport.remote_builder import RemoteBuilder, android_tool_env, builder_work_dir

from armport.progress_reporting import ProgressReporter
from sr_adb_mcp_pull import AdbMcp
from sr_live_artifact_admit import candidate


def package(args):
    repo = Path(__file__).resolve().parents[1]
    run = args.run.resolve()
    gate = json.loads((run/'linked-text-gate-v2.json').read_text())
    if gate.get('decision') != 'PASS' or gate.get('gate') != 'LINKED_TRANSLATED_TEXT':
        raise ValueError('O1_LINKED_TEXT_ADMISSION_REQUIRED')
    if not re.fullmatch(r'[A-Za-z0-9_-]+', args.build_id):
        raise ValueError('SAFE_BUILD_ID_REQUIRED')
    if shutil.disk_usage(repo).free < 2*1024**3:
        raise ValueError('WORKSPACE_RESERVE_REQUIRED')
    builder = RemoteBuilder.from_env(host=args.host, port=args.port, key=args.ssh_key)
    remote_root = builder_work_dir('armport-sr-c5/o1-'+args.build_id.lower()+'-pair-package')
    handoff = required_setting('ARMPORT_WORKER_APK_DIR').rstrip('/')
    toolchain = android_tool_env()
    source = repo/'armport-workspace/tmp/live-o1'/('frontend-'+args.build_id+'.apk')
    source.parent.mkdir(parents=True,exist_ok=True)
    if source.exists() or (run/'pair-package-status.json').exists():
        raise ValueError('FRESH_PACKAGE_NAMESPACE_REQUIRED')
    reporter = ProgressReporter(script_name='LIVE-O1-pair-package',server=None)
    remote_created = False

    def remote(command, *, data=None):
        result = builder.execute(command, input=data, capture_output=True)
        if result.returncode:
            lines = result.stderr.decode('utf-8','replace').splitlines()
            detail = next((s for s in reversed(lines) if 'digest' not in s.lower()),'remote packaging failed')
            raise RuntimeError(detail[:250])
        return result.stdout.decode('utf-8','replace').strip()

    def cleanup():
        source.unlink(missing_ok=True)
        if remote_created:
            builder.execute('rm -rf -- '+shlex.quote(remote_root), capture_output=True, timeout=20)

    atexit.register(cleanup)
    client = AdbMcp(args.adb_mcp_url)
    path = client.shell('pm path com.taleworlds.mbwarband').strip()
    if not path.startswith('package:/data/app/') or '\n' in path:
        raise ValueError('INSTALLED_FRONTEND_BOUNDARY_REQUIRED')
    path = path.removeprefix('package:')
    size = client.shell('stat -c %s '+shlex.quote(path)).strip()
    if not size.isdigit() or not 0 < int(size) < 256*1024**2:
        raise ValueError('FRONTEND_SIZE_BOUND_REQUIRED')
    with source.open('xb') as stream:
        for offset in range(0,int(size),1024**2):
            chunk = client.pull_chunk(path,offset,min(1024**2,int(size)-offset))
            stream.write(chunk)
            reporter.report(stage='O1',phase='frontend-binary-transfer',progress=100*(offset+len(chunk))/int(size))
    if source.stat().st_size != int(size):
        raise ValueError('FRONTEND_TRANSFER_LENGTH_DIFFERS')
    remote('test ! -e '+shlex.quote(remote_root)+' && mkdir -p '+shlex.quote(remote_root+'/tools'))
    remote_created = True

    def send(local,destination):
        with local.open('rb') as stream:
            result = builder.execute('cat > '+shlex.quote(destination), stdin=stream, capture_output=True)
        if result.returncode:
            raise RuntimeError('binary packaging input transfer failed')

    send(source,remote_root+'/original.apk')
    for name in ('package-android.sh','SrApkPackage.java'):
        send(repo/'native/sr_module'/name,remote_root+'/tools/'+name)
    signer = remote(toolchain+'sh -c '+shlex.quote('set -eu; source_cert=$("${ANDROID_SDK_ROOT:-/opt/android-sdk}"/build-tools/35.0.0/apksigner '
        'verify --print-certs '+shlex.quote(remote_root+'/original.apk')+
        " 2>/dev/null | sed -n 's/^Signer #1 certificate SHA-256 digest: //p'); "
        'key_cert=$(keytool -exportcert -keystore "${ANDROID_DEBUG_KEYSTORE:-$HOME/.android/debug.keystore}" '
        '-storepass android -alias androiddebugkey 2>/dev/null | sha256sum | cut -d " " -f 1); '
        'test -n "$source_cert" && test "$source_cert" = "$key_cert" && echo signer=PASS'))
    if signer != 'signer=PASS':
        raise ValueError('UPDATE_SIGNER_MATCH_REQUIRED')
    rows = []
    for mode in ('product','diagnostic'):
        remote_libs = remote_root+'/'+mode+'/libraries'
        remote('mkdir -p '+shlex.quote(remote_libs))
        libs = run/(mode+'-android')/'libraries'
        for name in ('libMBExpMobile.so','libfmodex.so'):
            send(libs/name,remote_libs+'/'+name)
        apk = handoff+'/mbwarband-'+args.build_id.lower()+'-'+mode+'.apk'
        reporter.report(stage='O1',phase=mode+'-apk-package',progress=0)
        log = remote(toolchain+'bash '+' '.join(shlex.quote(s) for s in [remote_root+'/tools/package-android.sh',
                     remote_root+'/original.apk',remote_libs,remote_root+'/'+mode+'/work',apk,
                     'libMBExpMobile.so libfmodex.so']))
        if 'sr-e3-package=PASS' not in log or 'sr-apk-payload=PASS' not in log:
            raise ValueError('SIGNED_APK_PAYLOAD_ADMISSION_FAILED')
        (run/(mode+'-package-build.txt')).write_text(log+'\n')
        boundary = candidate(apk,libs,args.build_id,builder)
        boundary['configuration'] = mode
        (run/(mode+'-candidate-boundary.json')).write_text(json.dumps(boundary,indent=2)+'\n')
        rows.append(dict(configuration=mode,apk_remote_path=apk,apk_bytes=boundary['apk_bytes'],
                         signature_payload_alignment='PASS',installation='NOT_RUN'))
        remote('rm -rf -- '+shlex.quote(remote_root+'/'+mode))
        reporter.report(stage='O1',phase=mode+'-apk-ready-for-manual-install',progress=100)
        print(mode+'_apk=READY bytes='+str(boundary['apk_bytes'])+' path='+apk,flush=True)
    report = dict(decision='READY_FOR_MANUAL_INSTALL',build_id=args.build_id,configurations=rows,
                  app_launch='NOT_RUN',offline_trap_execution='NOT_RUN',product_m4='NOT_RUN',promotion='NONE')
    (run/'pair-package-status.json').write_text(json.dumps(report,indent=2)+'\n')
    cleanup()
    atexit.unregister(cleanup)
    return report


if __name__ == '__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run',required=True,type=Path)
    parser.add_argument('--build-id',required=True)
    parser.add_argument('--adb-mcp-url',help='default: ARMPORT_ADB_MCP_URL')
    parser.add_argument('--ssh-key',type=Path,help='default: ARMPORT_WORKER_SSH_KEY')
    parser.add_argument('--host',help='default: ARMPORT_WORKER_HOST')
    parser.add_argument('--port',type=int,help='default: ARMPORT_WORKER_PORT or 2222')
    package(parser.parse_args())

#!/usr/bin/env python3
"""Audit the current-frontend mod APK on the remote builder; it is never copied.

The APK's arm64-v8a payload must equal the published ARM64 inputs and the
frontend's OpenXR loader byte for byte. ARM64 packaging omits libchihuai.
The APK must pass 16 KiB zipalign and apksigner
verification. Writes one receipt naming the builder path for installation.
"""
import argparse
from pathlib import Path
import shlex
import zipfile

from armport.io import write_json
from armport.machine_paths import worker_mod_inputs_dir, worker_sdk_root, worker_toolchain_bin
from armport.progress_reporting import ProgressReporter
from sr_apk_current_frontend import OPENXR_LOADER, frontend_apk
from sr_mod_object_build import remote


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--frontend', type=Path, required=True,
                        help='sr_apk_current_frontend.py output (PASS receipt required)')
    parser.add_argument('--output', type=Path, required=True, help='audit receipt JSON')
    args = parser.parse_args()
    if args.output.exists():
        parser.error('--output must name a fresh receipt')
    from sr_apk_current_frontend import verify
    verify(args.frontend)  # source-bound build receipt and unchanged APK
    reporter = ProgressReporter(script_name='SR mod APK audit')
    reporter.report(stage='mod APK audit', phase='payload', progress=0)
    q = shlex.quote
    apk, inputs = frontend_apk(), worker_mod_inputs_dir() + '/jniLibs'
    build_tools = worker_sdk_root() + '/build-tools'
    listed = remote('unzip -Z1 ' + q(apk)).stdout.decode().split()
    packed = sorted(name.rsplit('/', 1)[1] for name in listed
                    if name.startswith('lib/arm64-v8a/') and name.endswith('.so'))
    published = sorted(remote('cd ' + q(inputs) + ' && ls *.so').stdout.decode().split())
    excluded_ai = [name for name in published if name.startswith('libchihuai')]
    native_inputs = [name for name in published if name not in excluded_ai]
    with zipfile.ZipFile(args.frontend/'current-frontend-sources.zip') as archive:
        frontend_libraries = ({Path(OPENXR_LOADER).name: archive.read(OPENXR_LOADER)}
                              if OPENXR_LOADER in archive.namelist() else {})
    expected = sorted([*native_inputs, *frontend_libraries])
    if not packed or len(set(expected)) != len(expected) or packed != expected:
        raise SystemExit('APK arm64 library set differs from the published inputs: packed=%d published=%d'
                         % (len(packed), len(expected)))
    for name in native_inputs:
        remote('unzip -p %s %s | cmp -s - %s' % (q(apk), q('lib/arm64-v8a/' + name), q(inputs + '/' + name)))
    for name, data in frontend_libraries.items():
        if remote(shlex.join(['unzip', '-p', apk, 'lib/arm64-v8a/' + name])).stdout != data:
            raise SystemExit('APK frontend library bytes differ: ' + name)
    # Diagnostic builds (dispatch counters) are never shipped.
    defined = remote('cd ' + q(inputs) + ' && ' + worker_toolchain_bin() + 'llvm-nm -D --defined-only '
                     + ' '.join(q(name) for name in native_inputs)).stdout.decode()
    if 'sr_rt_dispatch_profile_dump' in defined:
        raise SystemExit('APK contains a diagnostic dispatch-profile build')
    if any(name.startswith('lib/armeabi-v7a/') for name in listed):
        raise SystemExit('ARM64 mod APK still contains armeabi-v7a libraries')
    reporter.report(stage='mod APK audit', phase='alignment and signature', progress=60)
    remote(build_tools + '/35.0.2/zipalign -c -P 16 4 ' + q(apk))
    remote(build_tools + '/35.0.0/apksigner verify ' + q(apk))
    write_json(args.output, dict(schema='armport_sr_mod_apk_audit_v1', decision='PASS',
        builder_apk=apk, native_libraries=packed, payload_bytes_equal=True,
        frontend_native_libraries=sorted(frontend_libraries),
        excluded_ai_libraries=excluded_ai,
        alignment='PASS', signature='PASS', installation='NOT_RUN'))
    reporter.report(stage='mod APK audit', phase='complete', progress=100)
    print('mod_apk_audit=PASS libraries=%d builder_apk=%s installation=NOT_RUN' % (len(packed), apk))


if __name__ == '__main__':
    main()

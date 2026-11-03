#!/usr/bin/env python3
"""Audit the current-frontend mod APK on the remote builder; it is never copied.

The APK's arm64-v8a payload must equal the published ARM64 inputs byte for
byte, excluding the unused libchihuai AI engines omitted by ARM64 packaging.
The APK must pass 16 KiB zipalign and apksigner
verification. Writes one receipt naming the builder path for installation.
"""
import argparse
from pathlib import Path
import shlex

from armport.io import write_json
from armport.progress_reporting import ProgressReporter
from sr_apk_current_frontend import APK
from sr_mod_object_build import remote

INPUTS = '/workspace/android-mod-starter-inputs/jniLibs'
BUILD_TOOLS = '/opt/android-sdk/build-tools'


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
    listed = remote('unzip -Z1 ' + q(APK)).stdout.decode().split()
    packed = sorted(name.rsplit('/', 1)[1] for name in listed
                    if name.startswith('lib/arm64-v8a/') and name.endswith('.so'))
    published = sorted(remote('cd ' + q(INPUTS) + ' && ls *.so').stdout.decode().split())
    excluded_ai = [name for name in published if name.startswith('libchihuai')]
    expected = [name for name in published if name not in excluded_ai]
    if not packed or packed != expected:
        raise SystemExit('APK arm64 library set differs from the published inputs: packed=%d published=%d'
                         % (len(packed), len(expected)))
    for name in packed:
        remote('unzip -p %s %s | cmp -s - %s' % (q(APK), q('lib/arm64-v8a/' + name), q(INPUTS + '/' + name)))
    if any(name.startswith('lib/armeabi-v7a/') for name in listed):
        raise SystemExit('ARM64 mod APK still contains armeabi-v7a libraries')
    reporter.report(stage='mod APK audit', phase='alignment and signature', progress=60)
    remote(BUILD_TOOLS + '/35.0.2/zipalign -c -P 16 4 ' + q(APK))
    remote(BUILD_TOOLS + '/35.0.0/apksigner verify ' + q(APK))
    write_json(args.output, dict(schema='armport_sr_mod_apk_audit_v1', decision='PASS',
        builder_apk=APK, native_libraries=packed, payload_bytes_equal=True,
        excluded_ai_libraries=excluded_ai,
        alignment='PASS', signature='PASS', installation='NOT_RUN'))
    reporter.report(stage='mod APK audit', phase='complete', progress=100)
    print('mod_apk_audit=PASS libraries=%d builder_apk=%s installation=NOT_RUN' % (len(packed), APK))


if __name__ == '__main__':
    main()

#!/usr/bin/env python3
"""Check preserved first-process live evidence after visual battle review."""
from __future__ import annotations

import argparse
import json
from pathlib import Path

PACKAGE = 'com.taleworlds.mbwarband'
FATAL = ('SR-REPORT fatal', 'JNI DETECTED', 'Fatal signal', 'FATAL EXCEPTION')


def check(device, minimum_seconds=60):
    def read(name):
        return (device/name).read_text().strip()

    pid = read('first-pid.txt')
    elapsed = int(read('battle-end-epoch.txt'))-int(read('battle-confirmed-epoch.txt'))
    failures = []
    if not pid.isdigit() or int(pid) <= 0:
        failures.append('FIRST_PID_INVALID')
    if read('observed-pid.txt') != pid:
        failures.append('FIRST_PROCESS_EXITED')
    if read('checkpoint-pid.txt'):
        failures.append('DELIBERATE_STOP_FAILED')
    if elapsed < minimum_seconds:
        failures.append('BATTLE_INTERVAL_TOO_SHORT')
    if read('live-observation.txt') != 'observation=COMPLETE\nstop=DELIBERATE':
        failures.append('OBSERVATION_INCOMPLETE')
    if read('visual-confirmation.txt') != 'battle=VISUALLY_CONFIRMED\nsetup=castle_siege_25_per_side':
        failures.append('VISUAL_REVIEW_MISSING')
    if read('admission.txt') != 'primaryCpuAbi=arm64-v8a\ninstalled_apk=PASS\ninstalled_libraries=PASS':
        failures.append('INSTALLED_BYTES_UNPROVED')
    if read('logger-output.txt') or read('timer-output.txt'):
        failures.append('CAPTURE_ERROR')
    for name in ('battle-start.png', 'battle-60s.png', 'quick-battle-2.png'):
        if not (device/name).read_bytes().startswith(b'\x89PNG\r\n\x1a\n'):
            failures.append('SCREENSHOT_MISSING')
    # The collector starts in a fresh directory and keeps eight 4-MiB rolls.
    # Fail conservatively before a full rotation could lose the startup tail.
    if (device/'all-logcat.txt.8').exists():
        failures.append('CAPTURE_RETENTION_LIMIT')
    logs = sorted(device.glob('all-logcat.txt*'), reverse=True)
    on_create = swaps = fatal = anr = framebuffer = 0
    for log in logs:
        for line in log.read_text().splitlines():
            fields = line.split()
            if len(fields) >= 4 and fields[2] == pid:
                on_create += 'NativeActivity guest onCreate returned' in line
                swaps += 'eglSwapBuffers succeeded' in line
                fatal += any(marker in line for marker in FATAL)
                framebuffer += '0x8cd6' in line.lower()
            # System-server ANRs are outside the application PID. Any package
            # announcement fails conservatively rather than hiding that fault.
            anr += ('ANR in '+PACKAGE) in line
    if not on_create or not swaps:
        failures.append('M1_RENDER_OBSERVATION_MISSING')
    if fatal:
        failures.append('FIRST_PID_FATAL')
    if anr:
        failures.append('PACKAGE_ANR')
    return {'schema':'sr_live_regression_v1', 'decision':'FAIL' if failures else 'PASS',
            'first_pid':int(pid) if pid.isdigit() else None, 'battle_elapsed_seconds':elapsed,
            'minimum_seconds':minimum_seconds, 'same_first_process':read('observed-pid.txt')==pid,
            'fatal_count':fatal, 'anr_count':anr, 'on_create_returns':on_create,
            'render_swap_observations':swaps, 'framebuffer_incomplete_messages':framebuffer,
            'log_files':len(logs), 'reason_codes':sorted(set(failures)),
            'trace_parity':'UNVERIFIED', 'promotion':'NONE'}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--device', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    report = check(args.device)
    with args.output.open('x') as stream:
        json.dump(report, stream, indent=2)
        stream.write('\n')
    print(f"sr-live-regression={report['decision']} seconds={report['battle_elapsed_seconds']} "
          f"fatal={report['fatal_count']} ANR={report['anr_count']} promotion=NONE "
          f"reasons={','.join(report['reason_codes']) or 'none'}")
    return 0 if report['decision']=='PASS' else 2


if __name__ == '__main__':
    raise SystemExit(main())

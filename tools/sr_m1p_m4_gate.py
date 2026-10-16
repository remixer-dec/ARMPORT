#!/usr/bin/env python3
"""Capture a bounded hooked M4 run and require reviewed battle/counter evidence."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
import math
import re
import subprocess
import sys
from pathlib import Path

if __package__:
    from .sr_adb_mcp_pull import AdbMcp
    from .sr_m1p_install import VARIANT
else:
    from sr_adb_mcp_pull import AdbMcp
    from sr_m1p_install import VARIANT


def evaluate(run, output):
    """Review completed immutable capture bytes; never relaunch to evaluate."""
    if output.exists():
        raise ValueError('NEW_GATE_OUTPUT_REQUIRED')
    directory = run/'hooked-m4-capture'
    capture = json.loads((directory/'capture-report.json').read_text())
    raw = directory/'all-logcat.tsv'
    with raw.open('rb') as stream:
        valid_bytes = hashlib.file_digest(stream, 'sha256').hexdigest() == (directory/'log-sha256.txt').read_text().strip()
    log = (directory/'first-pid-logcat.txt').read_text()
    rows = re.findall(r'counters replace=(\d+) chain=(\d+) second=(\d+) swap=(\d+)', log)
    counters = dict(zip(('replace', 'chain', 'second', 'swap'), map(int, rows[-1]))) if rows else {}
    reasons = []
    if (not valid_bytes or capture['decision'] != 'PASS' or capture.get('metric_duration_seconds', 0) < 150 or
            str(capture.get('first_pid')) != (directory/'first-pid.txt').read_text().strip()):
        reasons.append('M4_CAPTURE_FAILED')
    if len(counters) != 4 or any(value <= 0 for value in counters.values()):
        reasons.append('HOOK_NOT_EXECUTED')
    review_path = run/'m4-visual-review.json'
    review = json.loads(review_path.read_text()) if review_path.exists() else {}
    duration = None
    try:
        start, end = float(review['battle_start_epoch']), float(review['battle_end_epoch'])
        duration = end - start
        year = datetime.fromtimestamp(start, timezone.utc).year
        times = [datetime.strptime(str(year)+' '+m[1]+' '+m[2], '%Y %m-%d %H:%M:%S.%f')
                 .replace(tzinfo=timezone.utc).timestamp()
                 for m in re.finditer(r'^(\d\d-\d\d) (\d\d:\d\d:\d\d\.\d+) .*SR-LIVE sample ', log, re.M)]
        images = [run/review[name] for name in ('battle_start_image', 'battle_end_image')]
        images_valid = all(p.parent == run and p.read_bytes().startswith(b'\x89PNG\r\n\x1a\n') for p in images)
        scene_valid = (all(math.isfinite(v) for v in (start, end, duration)) and duration >= 60 and
                       abs(duration - float(review['battle_seconds'])) < 0.01 and times and
                       min(times) <= start < end <= max(times) and images_valid and
                       review.get('battle_start_confirmed') is True and review.get('battle_end_confirmed') is True and
                       review.get('default_siege_25_per_side') is True)
    except (KeyError, ValueError, TypeError, OSError, OverflowError):
        scene_valid = False
    if not scene_valid:
        reasons.append('M4_SCENE_UNPROVED')
    report = dict(decision='STOP' if reasons else 'PASS', reasons=reasons, counters=counters,
                  capture_seconds=capture.get('metric_duration_seconds'), battle_seconds=duration,
                  same_first_process=capture['decision']=='PASS', promotion=0, trace_parity='NOT_RUN')
    output.write_text(json.dumps(report, indent=2)+'\n')
    print('M1P M4=%s counters=%s battle_seconds=%s reasons=%s' % (
          report['decision'], ','.join('%s:%d' % item for item in counters.items()),
          report['battle_seconds'], ','.join(reasons) or 'none'))
    return 2 if reasons else 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--run', type=Path, required=True)
    parser.add_argument('--evaluate-only', action='store_true', help='Review preserved capture without device execution')
    parser.add_argument('--gate-output', type=Path, help='New result path; existing failed results remain intact')
    args = parser.parse_args()
    run = args.run
    output = args.gate_output or run/'hooked-m4-gate.json'
    if args.evaluate_only:
        return evaluate(run, output)
    AdbMcp(Path('/root/.codex_2/config.toml')).shell('am force-stop ' + VARIANT)
    command = [sys.executable, 'tools/sr_live_capture.py', '--package', VARIANT,
               '--build-id', 'X18-O2-M1P', '--admission', str(run/'variant-installed-boundary.json'),
               '--device-dir', '/data/local/tmp/'+run.name+'-m4', '--output', str(run/'hooked-m4-capture'),
               '--seconds', '160', '--minimum-seconds', '150', '--max-bytes', str(16*1024**2),
               '--collect-after-stop', '--configuration', 'M1P all hooks installed; default siege 25 per side']
    captured = subprocess.run(command)
    if captured.returncode:
        return captured.returncode
    return evaluate(run, output)


if __name__ == '__main__':
    raise SystemExit(main())

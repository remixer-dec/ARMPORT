#!/usr/bin/env python3
"""Run a prepared Android thunk diagnostic through ADB MCP, retaining evidence."""
import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import shlex

from armport.progress_reporting import ProgressReporter
from armport.sr_symbolizer import load_symbolizer_artifact
if __package__:
    from .sr_adb_mcp_pull import AdbMcp
    from .sr_adb_mcp_push_remote_apk import stream
    from .sr_live_capture import LogStream, PACKAGE, logger_start_script, logger_stop_script
else:
    from sr_adb_mcp_pull import AdbMcp
    from sr_adb_mcp_push_remote_apk import stream
    from sr_live_capture import LogStream, PACKAGE, logger_start_script, logger_stop_script


def evaluate(plan, stderr, symbols, exit_status):
    """Require runtime attribution and exact offline attribution independently."""
    failures = []
    if exit_status != 134:
        failures.append('EXPECTED_TRAP_EXIT_MISSING')
    if len(re.findall(r'SR-REPORT fatal .*name=SR_HANDLE_INVALID .*detail=0x0+\b', stderr)) != 1:
        failures.append('NATIVE_TRAP_DETAIL_INVALID')
    if len(re.findall(r'SR-REPORT pc guest=unknown isa=unknown source=unknown library=libMBExpMobile.so\b', stderr)) != 1:
        failures.append('NATIVE_TRAP_GUEST_PC_INVALID')
    if (len(symbols) != 1 or symbols[0].get('native_symbol') != plan['native_symbol']
            or symbols[0].get('guest_pc') != plan['guest_call_site']
            or symbols[0].get('guest_lr') != plan['guest_lr']
            or symbols[0].get('guest_call_site_status') != 'MAPPED_RETURN_SITE'):
        failures.append('EXACT_THUNK_OR_CALLSITE_MISSING')
    return failures


def run(a):
    remote = PurePosixPath(a.device_dir)
    if remote.parts[:4] != ('/', 'data', 'local', 'tmp') or len(remote.parts) < 5 or '..' in remote.parts:
        raise ValueError('INVALID_DEVICE_NAMESPACE')
    if a.output.exists():
        raise ValueError('NEW_GATE_NAMESPACE_REQUIRED')
    a.output.mkdir(parents=True)
    plan = json.loads(a.plan.read_text())
    admission = json.loads(a.admission.read_text())
    artifact = load_symbolizer_artifact(a.map)
    if plan['build_id'] != admission['build_id'] or artifact['build_id'] != plan['build_id']:
        raise ValueError('PROBE_BUILD_MISMATCH')
    reporter = ProgressReporter(script_name='sr-L1-Android-thunk')
    reporter.report(stage='sr-L1', phase='thunk-injection', progress=0, cpus_active=1, cpus_total=1)
    client = AdbMcp(a.config)
    q = shlex.quote
    destination = str(remote/'sr-thunk-probe')
    with a.driver.open('rb') as binary:
        stream(client, binary, destination, a.driver.stat().st_size,
               client_factory=lambda: AdbMcp(a.config))
    device = q(str(remote))
    byte_gate = '\n'.join(f'test "$(sha256sum "$libdir/{name}" | cut -d " " -f 1)" = {q(value)}'
                          for name, value in admission['library_sha256'].items())
    ready = client.shell(f'''set -eu
out={device}
test -z "$(pidof {PACKAGE} || true)"
apk=$(pm path {PACKAGE} | head -1 | cut -d : -f 2)
test "$(sha256sum "$apk" | cut -d ' ' -f 1)" = {q(admission['apk_sha256'])}
libdir=${{apk%/*}}/lib/arm64
{byte_gate}
chmod 700 "$out/sr-thunk-probe"
date '+%m-%d %H:%M:%S.000' > "$out/stamp.txt"
stamp=$(cat "$out/stamp.txt")
{logger_start_script()}
echo probe_logger=READY
''')
    if ready.strip() != 'probe_logger=READY':
        raise ValueError('PROBE_LOGGER_START_FAILED')
    failure = None
    try:
        command = 'echo $$ > "$1/driver-pid.txt"; ulimit -c 0; exec "$1/sr-thunk-probe" "$2"'
        result = client.shell(f'''out={device}
apk=$(pm path {PACKAGE} | head -1 | cut -d : -f 2)
libdir=${{apk%/*}}/lib/arm64
sh -c {q(command)} sh "$out" "$libdir" > "$out/driver.stdout" 2> "$out/driver.stderr"
status=$?
echo "$status" > "$out/exit-status.txt"
printf 'probe_pid=%s exit_status=%s\n' "$(cat "$out/driver-pid.txt")" "$status"
''')
        (a.output/'device-result.txt').write_text(result)
    except Exception as error:
        failure = type(error).__name__
    finally:
        stopped = client.shell(f'set -eu\nout={device}\n{logger_stop_script()}\necho probe_logger=STOPPED')
        if stopped.strip() != 'probe_logger=STOPPED':
            failure = failure or 'PROBE_LOGGER_STOP_FAILED'
    for name in ('driver.stderr', 'driver.stdout', 'logger.stderr', 'driver-pid.txt', 'exit-status.txt'):
        (a.output/name).write_bytes(client.pull(str(remote/name)))
    status = client.shell(f'stat -c "%i %s" {device}/all-logcat.tsv').split()
    inode, size = map(int, status)
    if not 0 < size <= 16*1024**2:
        raise ValueError('PROBE_LOG_SIZE_INVALID')
    pid = int((a.output/'driver-pid.txt').read_text())
    capture = LogStream(a.output/'logs', pid, artifact)
    while capture.offset < size:
        capture.feed(client.pull_chunk(str(remote/'all-logcat.tsv'), capture.offset,
                                      min(1024**2, size-capture.offset)))
    symbols = capture.symbolize_reports()
    for handle in (capture.raw, capture.app, capture.metrics, capture.frames):
        handle.close()
    with (a.output/'logs/all-logcat.tsv').open('rb') as file:
        identity = hashlib.file_digest(file, 'sha256').hexdigest()
    boundary = client.shell(f'test "$(stat -c \'%i %s\' {device}/all-logcat.tsv)" = {q(f"{inode} {size}")} '
                            f'&& test "$(sha256sum {device}/all-logcat.tsv | cut -d " " -f 1)" = {q(identity)} '
                            '&& echo boundary=PASS')
    failures = evaluate(plan, (a.output/'driver.stderr').read_text(), symbols,
                        int((a.output/'exit-status.txt').read_text()))
    if failure:
        failures.append(failure)
    if capture.pending or (a.output/'logger.stderr').stat().st_size or boundary.strip() != 'boundary=PASS':
        failures.append('INJECTION_COLLECTOR_INCOMPLETE')
    if capture.reason and capture.reason != 'FIRST_PID_FATAL':
        failures.append(capture.reason)
    report = dict(build_id=plan['build_id'], decision='FAIL' if failures else 'PASS',
                  reason_codes=failures, collector_records=capture.sequence, log_bytes=size,
                  log_sha256=identity, native_symbol=plan['native_symbol'],
                  guest_call_site=plan['guest_call_site'], guest_lr=plan['guest_lr'],
                  supplied_lr_diagnostic=True, product_bytes='UNCHANGED', promotion='NONE')
    (a.output/'injection-report.json').write_text(json.dumps(report, indent=2)+'\n')
    reporter.report(stage='sr-L1', phase=report['decision'], progress=100, cpus_active=0, cpus_total=1)
    print(f"Android_thunk={report['decision']} records={capture.sequence} reasons={','.join(failures) or 'none'} promotion=NONE", flush=True)
    return 2 if failures else 0


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--config', type=Path, default=Path('/root/.codex_2/config.toml'))
    for name in ('driver', 'plan', 'admission', 'map', 'output'):
        p.add_argument('--'+name, type=Path, required=True)
    p.add_argument('--device-dir', required=True)
    return run(p.parse_args())


if __name__ == '__main__':
    raise SystemExit(main())

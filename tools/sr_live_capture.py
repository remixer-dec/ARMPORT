#!/usr/bin/env python3
"""Continuous bounded game logs through MCP; binary chunks are memory-only.

The device assigns sequence numbers before persistence. The host enforces
contiguous records, byte offsets, telemetry heartbeats and first-PID stop rules.
Neither log rotation nor a logcat ring snapshot is used as retained history.
"""
from __future__ import annotations
import argparse
import gzip
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import shlex
import shutil
import time

from armport.progress_reporting import ProgressReporter
from armport.sr_symbolizer import load_symbolizer_artifact, symbolize_pc
if __package__:
    from .sr_adb_mcp_pull import AdbMcp
else:
    from sr_adb_mcp_pull import AdbMcp

PACKAGE = 'com.taleworlds.mbwarband'
FATAL = ('SR-REPORT fatal', 'JNI DETECTED', 'Fatal signal', 'FATAL EXCEPTION')
LOSS = ('logcat: Unexpected EOF', 'logcat: read: unexpected EOF', 'beginning of lost')


def logger_start_script(max_bytes=256*1024**2, *, buffered=False, logcat_filters=()):
    """Caller supplies a fresh $out and $stamp; all child descriptors detached."""
    if type(max_bytes) is not int or max_bytes < 1:
        raise ValueError('INVALID_LOG_BUDGET')
    if any(not isinstance(f, str) or not re.fullmatch(r'(?:[A-Za-z0-9_.-]+|\*):[VDIWEFS]', f)
           for f in logcat_filters):
        raise ValueError('INVALID_LOGCAT_FILTER')
    filters = (' ' + ' '.join(shlex.quote(f) for f in logcat_filters)) if logcat_filters else ''
    program = ('{line=sprintf("%d\\t%s\\n", n+1, $0); '
               'if (bytes+length(line)>limit) {print "CAPTURE_STORAGE_LIMIT" > notice; close(notice); exit} '
               '++n; bytes+=length(line); printf "%s", line; '+('' if buffered else 'fflush()')+'}')
    inner = ('logcat -b main,system,crash -v threadtime' + filters + ' -T "$1" > "$2/logcat.pipe" & '
             'reader=$!; echo "$reader" > "$2/logcat-reader-pid.txt"; '
             f'LC_ALL=C awk -v limit={max_bytes} -v notice="$2/logger-limit.txt" {shlex.quote(program)} < "$2/logcat.pipe"; '
             'kill -TERM "$reader" 2>/dev/null || true; wait "$reader" 2>/dev/null || true')
    return f'''mkfifo "$out/logcat.pipe"
setsid sh -c {shlex.quote(inner)} sh "$stamp" "$out" </dev/null > "$out/all-logcat.tsv" 2> "$out/logger.stderr" &
echo $! > "$out/logger-pid.txt"
sleep 1
logger=$(cat "$out/logger-pid.txt")
test -d "/proc/$logger"
test "$(awk '{{print $5}}' /proc/$logger/stat)" = "$logger"
'''


def logger_stop_script():
    return '''logger=$(cat "$out/logger-pid.txt")
reader=$(cat "$out/logcat-reader-pid.txt")
if test -d /proc/$logger; then
test "$(awk '{print $5}' /proc/$logger/stat)" = "$logger"
if test -d /proc/$reader; then
test "$(awk '{print $5}' /proc/$reader/stat)" = "$logger"
kill -TERM "$reader"
fi
sleep 1
test ! -d /proc/$logger
fi
'''


class LogStream:
    def __init__(self, output, first_pid, artifact=None, *, package=PACKAGE):
        self.output, self.pid, self.artifact = Path(output), str(first_pid), artifact
        self.package = package
        self.output.mkdir(parents=True, exist_ok=True)
        self.raw = (self.output/'all-logcat.tsv').open('xb')
        self.app = (self.output/'first-pid-logcat.txt').open('x')
        self.metrics = (self.output/'metrics.tsv').open('x')
        self.metrics.write('seq\tmonotonic_ns\tcommitted_bytes\tcommitted_high_water_bytes\tusable_bytes\tlive_allocations\n')
        self.frames = (self.output/'frames.tsv').open('x')
        self.frames.write('seq\tmonotonic_ns\tdisplay\tsurface\tcalls\tframes\tfailed\tfps\n')
        self.pending = b''
        self.sequence = self.sample_sequence = self.offset = 0
        self.first_ns = self.last_ns = None
        self.high_water = 0
        self.surface_previous = {}
        self.samples = self.frame_samples = self.on_create = self.swaps = 0
        self.anr_reporters = {}
        self.reason = None
        self.report_lines = []
        self.expected_frames = self.seen_frames = 0

    def feed(self, chunk):
        self.raw.write(chunk); self.raw.flush(); self.offset += len(chunk)
        self.pending += chunk
        records = self.pending.split(b'\n')
        self.pending = records.pop()
        for raw in records:
            number, separator, data = raw.partition(b'\t')
            if not separator or not number.isdigit() or int(number) != self.sequence + 1:
                raise ValueError('COLLECTOR_SEQUENCE_GAP')
            self.sequence += 1
            self.line(data.decode('utf-8', errors='replace'))

    def line(self, line):
        fields = line.split()
        if any(marker in line for marker in LOSS):
            self.reason = self.reason or 'LOGD_OR_READER_LOSS'
        if len(fields) < 8:
            return
        pid, tid, tag = fields[2], fields[3], fields[5]
        if tag == 'chatty:' and ('dropped' in line or 'expire' in line):
            self.reason = self.reason or 'LOGD_OR_READER_LOSS'
        if tag == 'ActivityManager:':
            key = (pid, tid)
            if fields[6:8] == ['ANR', 'in']:
                self.anr_reporters.pop(key, None)
                if len(fields) > 8 and fields[8] == self.package:
                    self.anr_reporters[key] = True
            elif fields[6] == 'PID:':
                if self.anr_reporters.pop(key, False) and fields[7] == self.pid:
                    self.reason = self.reason or 'FIRST_PID_ANR'
        if pid != self.pid:
            return
        self.app.write(line+'\n')
        self.on_create += 'NativeActivity guest onCreate returned' in line
        self.swaps += 'eglSwapBuffers succeeded' in line
        if any(marker in line for marker in FATAL):
            self.reason = self.reason or 'FIRST_PID_FATAL'
        if 'SR-REPORT' in line:
            self.report_lines.append(line)
        if 'SR-LIVE error' in line:
            self.reason = self.reason or 'TELEMETRY_ERROR'
        if 'SR-LIVE sample ' in line:
            if self.seen_frames != self.expected_frames:
                raise ValueError('FRAME_SERIES_GAP')
            row = {k:int(v) for k,v in re.findall(r'(\w+)=(\d+)', line)}
            required = ('seq','monotonic_ns','committed_bytes','committed_high_water_bytes','usable_bytes','live_allocations','surfaces','overflow')
            if any(k not in row for k in required): raise ValueError('TELEMETRY_MALFORMED')
            ns = row['monotonic_ns']
            if (row['seq'] != self.sample_sequence + 1 or ns == 0
                    or (self.last_ns is not None and (ns <= self.last_ns or ns-self.last_ns > 3_000_000_000))):
                raise ValueError('TELEMETRY_SEQUENCE_OR_TIME_GAP')
            if row['overflow'] or row['committed_high_water_bytes'] < max(self.high_water, row['committed_bytes']):
                raise ValueError('TELEMETRY_HEAP_OR_CAPACITY_INVALID')
            self.sample_sequence = row['seq']; self.last_ns = ns
            self.expected_frames = row['surfaces']; self.seen_frames = 0
            if self.first_ns is None: self.first_ns = ns
            self.high_water = row['committed_high_water_bytes']; self.samples += 1
            self.metrics.write('\t'.join(str(row[k]) for k in required[:6])+'\n'); self.metrics.flush()
        elif 'SR-LIVE frames ' in line:
            row = {k:int(v) for k,v in re.findall(r'(\w+)=(\d+)', line)}
            keys = ('seq','monotonic_ns','display','surface','calls','frames','failed')
            if any(k not in row for k in keys) or row['seq'] != self.sample_sequence or row['monotonic_ns'] != self.last_ns:
                raise ValueError('FRAME_SAMPLE_UNBOUND')
            if row['calls'] != row['frames']+row['failed']: raise ValueError('FRAME_COUNTS_INVALID')
            key = row['display'], row['surface']; previous = self.surface_previous.get(key); fps = ''
            if previous and previous['seq'] == row['seq']: raise ValueError('FRAME_SAMPLE_DUPLICATE')
            if previous:
                if row['monotonic_ns'] <= previous['monotonic_ns'] or any(row[k]<previous[k] for k in ('calls','frames','failed')):
                    raise ValueError('FRAME_COUNTER_REVERSED')
                fps = f"{(row['frames']-previous['frames'])*1e9/(row['monotonic_ns']-previous['monotonic_ns']):.6f}"
            self.surface_previous[key] = row; self.frame_samples += 1
            self.seen_frames += 1
            self.frames.write('\t'.join(str(row[k]) for k in keys)+'\t'+fps+'\n'); self.frames.flush()

    def symbolize_reports(self):
        results = []
        # Bind register values to the reporting PID/thread, never another thread.
        grouped = {}
        for line in self.report_lines:
            fields = line.split(); key = fields[2], fields[3]
            grouped.setdefault(key, []).append(line)
        for lines in grouped.values():
            block = []
            blocks = []
            for line in lines:
                if 'SR-REPORT fatal' in line and block: blocks.append(block); block=[]
                block.append(line)
            if block: blocks.append(block)
            for block in blocks:
                lr = re.findall(r'\br14=0x([0-9a-fA-F]+)', '\n'.join(block))
                for line in block:
                    if 'SR-REPORT pc ' not in line: continue
                    lib = re.search(r'\blibrary=([^ ]+)', line)
                    pc = re.search(r'\bhost-offset=(-?[0-9a-fA-F]+)(?:\s|$)', line)
                    if not self.artifact or not lib or not pc:
                        results.append({'decision':'UNRESOLVED','reason':'REPORT_MAP_OR_OFFSET_MISSING'}); continue
                    try:
                        results.append(symbolize_pc(self.artifact, library=lib[1], pc=int(pc[1],16),
                                         runtime_anchor_relative=True, guest_lr=int(lr[0],16) if len(lr)==1 else None))
                    except Exception as error:
                        results.append({'decision':'UNRESOLVED','reason':str(error)})
        (self.output/'symbolized-fatals.json').write_text(json.dumps(results, indent=2)+'\n')
        return results

    def finish(self, minimum_seconds):
        failures = [self.reason] if self.reason else []
        duration = (self.last_ns-self.first_ns)/1e9 if self.first_ns is not None else 0
        if self.pending: failures.append('COLLECTOR_PARTIAL_RECORD')
        if self.seen_frames != self.expected_frames: failures.append('FRAME_SERIES_GAP')
        if duration < minimum_seconds: failures.append('METRIC_DURATION_SHORT')
        if not self.on_create or not self.swaps: failures.append('M1_OR_FIRST_SWAP_MISSING')
        if not self.frame_samples or not self.high_water: failures.append('FRAME_OR_HEAP_SERIES_MISSING')
        self.symbolize_reports()
        for stream in (self.raw, self.app, self.metrics, self.frames): stream.close()
        return dict(decision='FAIL' if failures else 'PASS', reason_codes=failures,
                    collector_records=self.sequence, metric_samples=self.samples,
                    frame_samples=self.frame_samples, metric_duration_seconds=duration,
                    heap_committed_high_water_bytes=self.high_water, promotion='NONE')


def run(args):
    package = getattr(args, 'package', PACKAGE)
    if not re.fullmatch(r'[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+', package):
        raise ValueError('INVALID_CAPTURE_PACKAGE')
    remote = PurePosixPath(args.device_dir)
    if remote.parts[:4] != ('/','data','local','tmp') or len(remote.parts)<5 or '..' in remote.parts:
        raise ValueError('INVALID_DEVICE_NAMESPACE')
    if args.output.exists(): raise ValueError('NEW_CAPTURE_NAMESPACE_REQUIRED')
    args.output.mkdir(parents=True)
    admission=json.loads(args.admission.read_text())
    if admission.get('build_id')!=args.build_id: raise ValueError('BUILD_ADMISSION_MISMATCH')
    identities=[admission.get('apk_sha256',''), *admission.get('library_sha256',{}).values()]
    libraries = set(admission.get('library_sha256',{}))
    if package != PACKAGE and (admission.get('package') != package or
                               admission.get('decision') != 'INSTALLED_BYTES_VERIFIED'):
        raise ValueError('VARIANT_PACKAGE_ADMISSION_REQUIRED')
    if ((package == PACKAGE and libraries != {'libMBExpMobile.so','libfmodex.so'}) or
            not {'libMBExpMobile.so','libfmodex.so'}.issubset(libraries) or
            any(not re.fullmatch(r'lib[A-Za-z0-9_]+\.so', name) for name in libraries) or
            len(identities) != len(libraries) + 1
            or any(not re.fullmatch('[0-9a-f]{64}',v) for v in identities)):
        raise ValueError('ARTIFACT_ADMISSION_INVALID')
    artifact=load_symbolizer_artifact(args.map) if args.map else None
    if artifact and artifact['build_id']!=args.build_id: raise ValueError('MAP_BUILD_MISMATCH')
    client = AdbMcp(args.config); q=shlex.quote; device=q(str(remote))
    gl_session = getattr(args, 'gl_file_session', None)
    gl_prepare = ''
    if gl_session:
        if __package__:
            from . import sr_gl_file_capture as gl_files
        else:
            import sr_gl_file_capture as gl_files
        gl_prepare = gl_files.prepare_script(gl_session)
    byte_gate='\n'.join(f'test "$(sha256sum "$libdir/{name}" | cut -d " " -f 1)" = {q(identity)}'
                        for name,identity in admission['library_sha256'].items())
    script = f'''set -eu
out={device}
test ! -e "$out"
test -z "$(pidof {package} || true)"
apk=$(pm path {package} | head -1 | cut -d : -f 2)
test "$(sha256sum "$apk" | cut -d ' ' -f 1)" = {q(admission['apk_sha256'])}
libdir=${{apk%/*}}/lib/arm64
{byte_gate}
dumpsys package {package} | sed -n '/primaryCpuAbi=/p' | grep -q arm64-v8a
mkdir "$out"
{gl_prepare}
printf 'installed_apk=PASS\ninstalled_libraries=PASS\nprimaryCpuAbi=arm64-v8a\n' > "$out/admission.txt"
date '+%m-%d %H:%M:%S.000' > "$out/stamp.txt"
stamp=$(cat "$out/stamp.txt")
{logger_start_script(args.max_bytes, buffered=getattr(args, 'collect_after_stop', False))}
date +%s > "$out/start-epoch.txt"
am start -W -n {package}/.MBNativeActivity > "$out/am-start.txt"
pidof {package} > "$out/first-pid.txt"
printf 'capture=STARTED first_pid='
cat "$out/first-pid.txt"
'''
    reporter=ProgressReporter(script_name='sr-live-L1')
    try:
        initial=client.shell(script)
        match=re.search(r'capture=STARTED first_pid=(\d+)\s*$', initial)
        if not match: raise ValueError('CAPTURE_START_FAILED')
    except Exception as error:
        # Only the admission-created namespace proves this session owns a logger.
        cleanup='UNKNOWN'
        try:
            cleanup=client.shell(f'''set -eu
out={device}
test -f "$out/admission.txt"
am force-stop {package}
if test -f "$out/logger-pid.txt" && test -f "$out/logcat-reader-pid.txt"; then
{logger_stop_script()}
fi
test -z "$(pidof {package} || true)"
echo startup_cleanup=PASS
''').strip()
        except Exception:
            pass
        result=dict(decision='FAIL',reason_codes=['CAPTURE_START_FAILED'],
                    error_type=type(error).__name__,cleanup=cleanup,build_id=args.build_id,promotion='NONE')
        (args.output/'capture-report.json').write_text(json.dumps(result,indent=2)+'\n')
        reporter.report(stage='sr-L1',phase='FAIL',progress=100,cpus_active=0,cpus_total=1)
        print(f'L1_capture=FAIL reasons=CAPTURE_START_FAILED cleanup={cleanup} promotion=NONE',flush=True)
        return 2
    pid=match[1]; (args.output/'first-pid.txt').write_text(pid+'\n')
    capture=LogStream(args.output, pid, artifact, package=package)
    started=time.monotonic(); last_sample_seen=started; last_sample_number=0; reason=None
    try:
        if getattr(args, 'collect_after_stop', False):
            # Timer and tracker updates only: no device status polling while it runs.
            while time.monotonic()-started < args.seconds:
                elapsed=time.monotonic()-started
                reporter.report(stage='sr-L2',phase='live-capture',progress=min(99,elapsed/args.seconds*100),
                                uptime=elapsed,eta=max(0,args.seconds-elapsed),cpus_active=1,cpus_total=1)
                time.sleep(min(20, max(0, args.seconds-elapsed)))
        while time.monotonic()-started < args.seconds:
            status=client.shell(f'cat {device}/first-pid.txt\nprintf "current_pid=%s\\n" "$(pidof {package} || true)"\nstat -c "%i %s" {device}/all-logcat.tsv\ncat {device}/logger.stderr\nkill -0 "$(cat {device}/logger-pid.txt)" && echo logger=ALIVE')
            parts=status.splitlines()
            if len(parts)!=4 or parts[0]!=pid or parts[3]!='logger=ALIVE': raise ValueError('CAPTURE_OR_LOGGER_STATUS_INVALID')
            if parts[1]!='current_pid='+pid: reason='FIRST_PROCESS_EXITED'
            inode,size=map(int,parts[2].split())
            if not hasattr(capture,'inode'): capture.inode=inode
            if inode!=capture.inode or size<capture.offset: raise ValueError('COLLECTOR_REPLACED_OR_TRUNCATED')
            if size>args.max_bytes or shutil.disk_usage(args.output).free<1024**3: raise ValueError('CAPTURE_STORAGE_LIMIT')
            while capture.offset<size:
                capture.feed(client.pull_chunk(str(remote/'all-logcat.tsv'),capture.offset,min(1024*1024,size-capture.offset)))
            reason=reason or capture.reason
            elapsed=time.monotonic()-started
            if capture.sample_sequence!=last_sample_number:
                last_sample_number=capture.sample_sequence; last_sample_seen=time.monotonic()
            if time.monotonic()-last_sample_seen>5: reason=reason or 'TELEMETRY_HEARTBEAT_MISSING'
            reporter.report(stage='sr-L1',phase='live-capture',progress=min(99,elapsed/args.seconds*100),uptime=elapsed,
                            eta=max(0,args.seconds-elapsed),cpus_active=1,cpus_total=1)
            if reason: break
            time.sleep(1)
    except Exception as error:
        reason=str(error)
    finally:
        try:
            if getattr(args, 'collect_after_stop', False):
                state=client.shell(f'printf "pid=%s\\n" "$(pidof {package} || true)"\n'
                                   f'cat {device}/logger-limit.txt 2>/dev/null || true')
                if state.splitlines()[0]!='pid='+pid: reason=reason or 'FIRST_PROCESS_EXITED'
                if 'CAPTURE_STORAGE_LIMIT' in state: reason=reason or 'CAPTURE_STORAGE_LIMIT'
            if gl_session:
                try:
                    gl_status_text = gl_files.freeze(client, gl_session)
                except Exception:
                    reason = reason or 'GL_FILE_FREEZE_FAILED'
            stop=client.shell(f'''set -eu
am force-stop {package}
sleep 1
test -z "$(pidof {package} || true)"
out={device}
{logger_stop_script()}
printf 'capture=STOPPED\n'
''')
            if stop.strip()!='capture=STOPPED': reason=reason or 'STOP_FAILED'
        except Exception as error:
            reason=reason or 'STOP_TRANSPORT_FAILED'
        try:
            size=int(client.shell(f'stat -c %s {device}/all-logcat.tsv').strip())
            if size>args.max_bytes: raise ValueError('CAPTURE_STORAGE_LIMIT')
            if getattr(args, 'collect_after_stop', False):
                compressed=str(remote/'all-logcat.tsv.gz')
                compressed_size=int(client.shell(f'gzip -1 -c {device}/all-logcat.tsv > {q(compressed)} && stat -c %s {q(compressed)}').strip())
                archive=args.output/'all-logcat.tsv.gz'
                with archive.open('xb') as output:
                    for offset in range(0, compressed_size, 1024*1024):
                        output.write(client.pull_chunk(compressed,offset,min(1024*1024,compressed_size-offset)))
                with gzip.open(archive,'rb') as source:
                    while chunk:=source.read(1024*1024): capture.feed(chunk)
                if capture.offset!=size: raise ValueError('LOG_ARTIFACT_SIZE_MISMATCH')
            else:
                while capture.offset<size:
                    capture.feed(client.pull_chunk(str(remote/'all-logcat.tsv'),capture.offset,min(1024*1024,size-capture.offset)))
        except Exception as error:
            ingestion_error=str(error)
            reason=reason or ingestion_error
    capture.reason=reason or capture.reason
    result=capture.finish(args.minimum_seconds)
    if gl_session:
        try:
            gl_boundary = gl_files.collect(client, gl_session, args.output, int(pid), args.build_id,
                                           locals().get('gl_status_text', ''))
            if gl_boundary['decision'] != 'PASS':
                result['decision'] = 'FAIL'; result['reason_codes'].extend(gl_boundary['reason_codes'])
        except Exception as error:
            result['decision'] = 'FAIL'; result['reason_codes'].append(str(error))
    if 'ingestion_error' in locals() and ingestion_error not in result['reason_codes']:
        result['decision']='FAIL'; result['reason_codes'].append(ingestion_error)
    # One complete immutable log identity protects the MCP artifact boundary.
    with (args.output/'all-logcat.tsv').open('rb') as file:
        identity=hashlib.file_digest(file,'sha256').hexdigest()
    try:
        boundary=client.shell(f'test "$(sha256sum {device}/all-logcat.tsv | cut -d " " -f 1)" = {q(identity)} && echo log_boundary=PASS')
    except Exception:
        boundary='TRANSPORT_FAILED'
    (args.output/'log-sha256.txt').write_text(identity+'\n')
    if boundary.strip()!='log_boundary=PASS':
        result['decision']='FAIL';result['reason_codes'].append('LOG_ARTIFACT_BOUNDARY_MISMATCH')
    result.update(build_id=args.build_id,package=package,first_pid=int(pid),configuration=getattr(args, 'configuration', 'L1 native observations'),stop='GATE_FAILURE' if reason else 'DELIBERATE',device_namespace=str(remote))
    (args.output/'capture-report.json').write_text(json.dumps(result,indent=2)+'\n')
    reporter.report(stage='sr-L1',phase=result['decision'],progress=100,cpus_active=0,cpus_total=1)
    print(f"L1_capture={result['decision']} seconds={result['metric_duration_seconds']:.3f} samples={result['metric_samples']} records={result['collector_records']} reasons={','.join(result['reason_codes']) or 'none'} promotion=NONE",flush=True)
    return 0 if result['decision']=='PASS' else 2


def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--config',type=Path,default=Path('/root/.codex_2/config.toml'))
    p.add_argument('--device-dir',required=True)
    p.add_argument('--output',type=Path,required=True)
    p.add_argument('--build-id',required=True)
    p.add_argument('--package',default=PACKAGE,help='installed package bound by variant admission')
    p.add_argument('--configuration',default='L1 native observations')
    p.add_argument('--admission',type=Path,required=True)
    p.add_argument('--map',type=Path)
    p.add_argument('--seconds',type=int,default=610)
    p.add_argument('--minimum-seconds',type=int,default=600)
    p.add_argument('--max-bytes',type=int,default=256*1024**2)
    p.add_argument('--collect-after-stop',action='store_true',help='wait without device polling, then collect lossless gzip bytes')
    p.add_argument('--gl-file-session', help='fresh app-private bounded native GL file session')
    args=p.parse_args()
    if not 1<=args.minimum_seconds<=args.seconds<=1800: p.error('invalid bounded duration')
    return run(args)

if __name__=='__main__': raise SystemExit(main())

#!/usr/bin/env python3
"""Stream a canonical remote APK to the emulator through ADB MCP shell.

The APK never becomes a local installation handoff. Base64 and the one APK
boundary identity stay in protocol memory; output contains aggregate counts.
Installation is a separate ADB MCP action after complete byte validation.
"""
from __future__ import annotations

import os
import argparse
import base64
import hashlib
from pathlib import Path, PurePosixPath
import shlex
import subprocess
import time
from urllib.error import URLError
from contextlib import contextmanager

if __package__:
    from .sr_adb_mcp_pull import AdbMcp
else:
    from sr_adb_mcp_pull import AdbMcp


CANONICAL = PurePosixPath('/workspace/armport-android-remote-worker/src/app/build/outputs/apk/debug')
# ADB shell transports reject commands near 64 KiB. Leave room for the
# destination and validation command around the base64 payload.
CHUNK_BYTES = 16 * 1024


class RecoveringShell:
    """Bounded retry for reads and guarded, idempotent writes only."""
    def __init__(self, client, factory=None, *, budget=8, refresh_calls=128, event=None):
        self.client, self.factory = client, factory
        self.budget, self.refresh_calls, self.event = budget, refresh_calls, event
        self.calls = self.recoveries = self.refreshes = 0

    def output(self, command):
        while True:
            try:
                if self.factory and self.calls >= self.refresh_calls:
                    self.client = self.factory()
                    self.calls = 0
                    self.refreshes += 1
                self.calls += 1
                return shell_output(self.client, command)
            except (URLError, TimeoutError, ConnectionError) as error:
                if not self.factory or self.recoveries >= self.budget:
                    raise ValueError('ADB_MCP_APK_RECOVERY_EXHAUSTED') from error
                self.recoveries += 1
                self.calls = self.refresh_calls
                if self.event:
                    self.event(self.recoveries)

    def checked(self, command):
        if self.output(command) != 'SR_APK_TRANSFER_OK':
            raise ValueError('ADB_MCP_APK_TRANSFER_STAGE_FAILED')


def append_command(partial, offset, chunk):
    """A late request and its retry cannot append the same chunk twice.

    A directory lock serializes competing writers. A complete existing chunk
    is compared byte-for-byte; partial or mismatched bytes are preserved and
    rejected. The lock is never forcibly removed after a timeout.
    """
    q = shlex.quote
    encoded = base64.b64encode(chunk).decode('ascii')
    end = offset + len(chunk)
    lock = partial + '.write-lock'
    return (f'set -eu; mkdir {q(lock)} 2>/dev/null || exit 1; '
            f'trap {q("rmdir " + q(lock))} EXIT; data={q(encoded)}; '
            f'size=$(stat -c %s {q(partial)}); '
            f'if test "$size" -eq {offset}; then '
            f'printf "%s" "$data" | base64 -d >> {q(partial)}; '
            f'test "$(stat -c %s {q(partial)})" -eq {end}; '
            f'elif test "$size" -eq {end}; then '
            f'actual=$(dd if={q(partial)} bs=65536 skip={offset} count={len(chunk)} '
            'iflag=skip_bytes,count_bytes 2>/dev/null | base64 | tr -d "\\r\\n"); '
            'test "$actual" = "$data"; else exit 1; fi; echo SR_APK_TRANSFER_OK')


def validate_paths(remote_apk, device_apk):
    source, destination = PurePosixPath(remote_apk), PurePosixPath(device_apk)
    if source.parent != CANONICAL or source.suffix != '.apk' or '..' in source.parts:
        raise ValueError('ADB_MCP_APK_SOURCE_MUST_BE_CANONICAL_REMOTE_HANDOFF')
    if (destination.parts[:4] != ('/', 'data', 'local', 'tmp') or len(destination.parts) < 6
            or destination.suffix != '.apk' or '..' in destination.parts):
        raise ValueError('ADB_MCP_APK_DESTINATION_MUST_BE_PRIVATE_DEVICE_STAGE')
    return str(source), str(destination)


def shell_output(client, command):
    result = client.request('tools/call', {'name':'execute_adb_shell_command',
                                          'arguments':{'command':command}})
    return ''.join(c['text'] for c in result.get('content', []) if c.get('type')=='text').strip()


def shell(client, command):
    output = shell_output(client, command)
    # This endpoint returns shell output without a separate exit-code field.
    if output.strip() != 'SR_APK_TRANSFER_OK':
        raise ValueError('ADB_MCP_APK_TRANSFER_STAGE_FAILED')


def stream(client, reader, destination, expected_size, *, resume=False, progress=None,
           client_factory=None, recovery_budget=8, recovery_event=None, stats=None):
    q = shlex.quote
    partial = destination+'.partial'
    identity = hashlib.sha256()
    transferred = requests = 0
    last_progress = 0.0
    transport = RecoveringShell(client, client_factory, budget=recovery_budget, event=recovery_event)
    if resume:
        size = transport.output(f'test ! -e {q(destination)} && test -f {q(partial)} '
                            f'&& stat -c %s {q(partial)}')
        if not size.isdigit() or not 0 <= int(size) <= expected_size:
            raise ValueError('ADB_MCP_APK_RESUME_SIZE_INVALID')
        prefix_size = int(size)
        # Compare the preserved prefix with the immutable source, byte for byte.
        # An ambiguous failed append is never blindly repeated.
        block = 1024 * 1024
        for offset in range(0, prefix_size, block):
            encoded = transport.output(f'dd if={q(partial)} bs={block} skip={offset//block} '
                                   'count=1 2>/dev/null | base64')
            actual = base64.b64decode(''.join(encoded.split()), validate=True)
            wanted = min(block, prefix_size-offset)
            source_bytes = reader.read(wanted)
            if len(actual) != wanted or actual != source_bytes:
                raise ValueError('ADB_MCP_APK_RESUME_PREFIX_DIFFERS')
            identity.update(source_bytes)
            transferred += wanted
            if progress:
                progress(transferred, expected_size)
    else:
        shell(client, f'test ! -e {q(destination)} && test ! -e {q(partial)} '
              f'&& mkdir -p {q(str(PurePosixPath(destination).parent))} '
              f'&& : > {q(partial)} && echo SR_APK_TRANSFER_OK')
    while chunk := reader.read(CHUNK_BYTES):
        end = transferred + len(chunk)
        if end > expected_size:
            raise ValueError('ADB_MCP_APK_SOURCE_GREW')
        identity.update(chunk)
        transport.checked(append_command(partial, transferred, chunk))
        transferred = end
        requests += 1
        if progress and time.monotonic()-last_progress >= 1:
            progress(transferred, expected_size)
            last_progress = time.monotonic()
    if transferred != expected_size:
        raise ValueError('ADB_MCP_APK_SOURCE_INCOMPLETE')
    transport.checked(f'set -eu; if test -f {q(partial)}; then '
          f'test ! -e {q(destination)}; '
          f'test "$(sha256sum {q(partial)} | cut -d\' \' -f1)" = {identity.hexdigest()}; '
          f'mv {q(partial)} {q(destination)}; else '
          f'test "$(sha256sum {q(destination)} | cut -d\' \' -f1)" = {identity.hexdigest()}; '
          'fi; echo SR_APK_TRANSFER_OK')
    if stats is not None:
        stats.update(recoveries=transport.recoveries, session_refreshes=transport.refreshes)
    return transferred, requests


@contextmanager
def source_stream(command):
    process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    try:
        yield process.stdout
        if process.wait(timeout=10):
            raise ValueError('ADB_MCP_APK_SOURCE_READ_FAILED')
    finally:
        # Closing stdout alone can leave SSH waiting forever after a transport
        # exception while its remote cat is blocked. Terminate the owned reader.
        if process.poll() is None:
            process.terminate()
        process.stdout.close()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--remote-apk', required=True)
    parser.add_argument('--device-apk', required=True)
    parser.add_argument('--host', default=os.environ.get("ARMPORT_WORKER_HOST"))
    parser.add_argument('--port', type=int, default=2222)
    parser.add_argument('--ssh-key', type=Path, default=Path('/root/.ssh/id_dropbear'))
    parser.add_argument('--config', type=Path, default=Path('/root/.codex_2/config.toml'))
    parser.add_argument('--resume', action='store_true',
                        help='validate every preserved prefix byte before continuing a partial transfer')
    parser.add_argument('--recovery-budget', type=int, default=8)
    args = parser.parse_args()
    if not 0 <= args.recovery_budget <= 8:
        parser.error('recovery budget must be between zero and eight')
    source, destination = validate_paths(args.remote_apk, args.device_apk)
    remote = ['ssh','-i',str(args.ssh_key),'-p',str(args.port),'-o','BatchMode=yes',args.host]
    check = f'test -f {shlex.quote(source)} && test ! -L {shlex.quote(source)} && stat -c "%s %y %i" {shlex.quote(source)}'
    before = subprocess.run([*remote, check], check=True, capture_output=True, timeout=30).stdout
    size = int(before.split()[0])
    if not 0 < size <= 256*1024**2:
        raise ValueError('ADB_MCP_APK_SOURCE_EXCEEDS_BUDGET')
    client = AdbMcp(args.config)
    from armport.progress_reporting import ProgressReporter
    reporter = ProgressReporter(script_name='sr-live-apk-transfer')
    def progress(completed, total):
        reporter.report(stage='sr-L1-APK-transfer',phase='transfer',progress=completed*100/total,
                        cpus_active=1,cpus_total=1)
    def recovery(count):
        reporter.report(stage='sr-L1-APK-transfer',phase='reconcile-timeout',cpus_active=1,cpus_total=1)
        print(f'adb_mcp_recovery={count} action=reconnect_and_reconcile', flush=True)
    stats = {}
    with source_stream([*remote, 'cat '+shlex.quote(source)]) as reader:
        transferred, requests = stream(client, reader, destination, size, resume=args.resume, progress=progress,
            client_factory=lambda: AdbMcp(args.config), recovery_budget=args.recovery_budget,
            recovery_event=recovery, stats=stats)
    after = subprocess.run([*remote, check], check=True, capture_output=True, timeout=30).stdout
    if after != before:
        raise ValueError('ADB_MCP_APK_REMOTE_SOURCE_CHANGED')
    reporter.report(stage='sr-L1-APK-transfer',phase='complete',progress=100,cpus_active=0,cpus_total=1)
    print(f'adb_mcp_apk=TRANSFERRED bytes={transferred} requests={requests} '
          f'recoveries={stats["recoveries"]} session_refreshes={stats["session_refreshes"]} '
          'identity=VERIFIED source=canonical_remote installation=NOT_RUN')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())

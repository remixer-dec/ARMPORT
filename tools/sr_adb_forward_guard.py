#!/usr/bin/env python3
"""Keep an explicitly selected ADB forward alive for one qualification command.

Only the ADB transport is repaired. The child command runs once, and its failed
gates and exit status are preserved. No qualification status polling is used.
"""
import argparse
import http.client
import ipaddress
import json
import os
import re
import select
import signal
import socket
import subprocess
import threading
import time
import urllib.error
import urllib.request


def receive(stream, count):
    result = bytearray()
    while len(result) < count:
        block = stream.recv(count - len(result))
        if not block:
            raise OSError('ADB response ended early')
        result.extend(block)
    return bytes(result)


def request(host, port, service, *, payload=False):
    with socket.create_connection((host, port), timeout=3) as stream:
        encoded = service.encode()
        stream.sendall(f'{len(encoded):04x}'.encode() + encoded)
        status = receive(stream, 4)
        if status == b'FAIL':
            length = int(receive(stream, 4), 16)
            raise OSError(receive(stream, min(length, 4096)).decode(errors='replace'))
        if status != b'OKAY':
            raise OSError('Unexpected ADB response')
        if payload:
            length = int(receive(stream, 4), 16)
            if length > 1024 * 1024:
                raise OSError('ADB response exceeds bound')
            return receive(stream, length).decode()
        return ''


def shell_output(args, serial, command, *, max_bytes=4096):
    """Read bounded output from one explicitly selected paired ADB transport."""
    with socket.create_connection((args.host, args.port), timeout=3) as stream:
        for service in ('host:transport:' + serial, 'shell:' + command):
            encoded = service.encode()
            stream.sendall(f'{len(encoded):04x}'.encode() + encoded)
            status = receive(stream, 4)
            if status == b'FAIL':
                length = int(receive(stream, 4), 16)
                raise OSError(receive(stream, min(length, 4096)).decode(errors='replace'))
            if status != b'OKAY':
                raise OSError('Unexpected ADB shell response')
        output = bytearray()
        while True:
            block = stream.recv(min(4096, max_bytes + 1 - len(output)))
            if not block:
                return output.decode(errors='replace')
            output.extend(block)
            if len(output) > max_bytes:
                raise ValueError('ADB shell output exceeds bound')


def selected_transport(args, devices):
    available = [parts[0] for parts in (line.split() for line in devices.splitlines())
                 if len(parts) == 2 and parts[1] == 'device']
    if args.serial in available:
        return args.serial
    if not args.device_hardware_serial:
        return None
    if len(available) > 16:
        raise ValueError('Too many ADB transports for bounded device identification')
    matches = []
    for serial in sorted(available):
        try:
            hardware = shell_output(args, serial, 'getprop ro.serialno', max_bytes=256).strip()
        except OSError:
            continue
        if hardware == args.device_hardware_serial:
            matches.append(serial)
    if len(matches) > 1:
        raise ValueError('Selected hardware serial has ambiguous ADB transports')
    return matches[0] if matches else None


def ensure_forward(args):
    devices = request(args.host, args.port, 'host:devices', payload=True)
    serial = selected_transport(args, devices)
    if serial is None:
        # Reconnect only the explicitly selected, already-paired mDNS service.
        # Never pick another device or guess a changed TCP port.
        suffix = '._adb-tls-connect._tcp.'
        if args.serial.endswith(suffix):
            services = request(args.host, args.port, 'host:mdns:services', payload=True)
            name = args.serial[:-len(suffix)]
            if any(parts[:2] == [name, '_adb-tls-connect._tcp.']
                   for parts in (line.split() for line in services.splitlines())):
                request(args.host, args.port, 'host:connect:' + args.serial, payload=True)
                devices = request(args.host, args.port, 'host:devices', payload=True)
        serial = selected_transport(args, devices)
        if serial is None:
            raise OSError('Selected ADB device is disconnected')
    local, remote = f'tcp:{args.local_port}', f'tcp:{args.device_port}'
    forwards = request(args.host, args.port, 'host:list-forward', payload=True)
    for line in forwards.splitlines():
        fields = line.split()
        if len(fields) == 3 and fields[1] == local:
            if fields != [serial, local, remote]:
                raise ValueError('ADB port is owned by another forwarding contract')
            return serial
    request(args.host, args.port,
            f'host-serial:{serial}:forward:norebind:{local};{remote}')
    print('adb_forward=RESTORED local=%d device=%d' % (
        args.local_port, args.device_port), flush=True)
    return serial


def ensure_worker(args):
    if not args.worker_endpoint:
        return
    token = os.environ.get('ARMPORT_TOKEN')
    if not token:
        raise ValueError('Worker readiness requires ARMPORT_TOKEN')
    probe = urllib.request.Request(args.worker_endpoint.rstrip('/') +
        '/v1/sr-function/capabilities', headers={'Authorization': 'Bearer ' + token})
    try:
        with urllib.request.urlopen(probe, timeout=3) as response:
            raw = response.read(1024 * 1024 + 1)
    except urllib.error.HTTPError as error:
        if error.code in (401, 403):
            raise ValueError('Worker readiness authentication rejected') from None
        raise
    except http.client.BadStatusLine:
        # A surviving device relay can report refusal as plain text while the
        # worker listener is restarting. This is transport unavailability.
        raise OSError('Worker relay has no HTTP listener') from None
    if len(raw) > 1024 * 1024:
        raise ValueError('Worker readiness response exceeds bound')
    if json.loads(raw).get('provider_profile') != 'a32_function_batch_v1':
        raise ValueError('Worker readiness provider is incompatible')


class DeviceRelay:
    """Own a loopback relay over a live ADB shell, including its lifetime.

    Some installed workers bind only to Wi-Fi. ADB TCP forwards connect to
    device loopback, so forwarding straight to that worker port cannot work.
    Keep the shell open: background shell children do not survive ADB teardown.
    Resolve the selected interface again after reconnects or address changes.
    """

    def __init__(self, args):
        self.args = args
        self.stream = None
        self.binding = None

    def close(self):
        if self.stream is not None:
            self.stream.close()
        self.stream = self.binding = None

    def ensure(self, serial):
        args = self.args
        if not args.worker_interface:
            return
        output = shell_output(args, serial,
            'ip -o -4 addr show ' + args.worker_interface, max_bytes=4096)
        fields = output.split()
        addresses = [str(ipaddress.IPv4Interface(fields[i + 1]).ip)
                     for i, field in enumerate(fields[:-1]) if field == 'inet']
        if len(addresses) != 1:
            raise OSError('Selected worker interface needs exactly one IPv4 address')
        binding = (serial, addresses[0])
        if (self.stream is not None and self.binding == binding
                and not select.select([self.stream], [], [], 0)[0]):
            return
        self.close()
        stream = socket.create_connection((args.host, args.port), timeout=3)
        try:
            command = ('exec toybox nc -s 127.0.0.1 -p %d -L '
                       'toybox nc -w 3 %s %d' %
                       (args.device_port, addresses[0], args.worker_port))
            for service in ('host:transport:' + serial, 'shell:' + command):
                encoded = service.encode()
                stream.sendall(f'{len(encoded):04x}'.encode() + encoded)
                status = receive(stream, 4)
                if status == b'FAIL':
                    length = int(receive(stream, 4), 16)
                    raise OSError(receive(stream, min(length, 4096)).decode(errors='replace'))
                if status != b'OKAY':
                    raise OSError('Unexpected ADB relay response')
        except BaseException:
            stream.close()
            raise
        self.stream, self.binding = stream, binding
        print('worker_relay=STARTED device_port=%d worker_port=%d' % (
            args.device_port, args.worker_port), flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--host', default='host.docker.internal')
    parser.add_argument('--port', type=int, default=5037)
    parser.add_argument('--serial', required=True)
    parser.add_argument('--device-hardware-serial',
                        help='Allow a changed transport only after ro.serialno matches exactly')
    parser.add_argument('--local-port', type=int, required=True)
    parser.add_argument('--device-port', type=int, required=True)
    parser.add_argument('--worker-endpoint', help='Require authenticated worker readiness before launch')
    parser.add_argument('--worker-interface',
                        help='Relay device loopback to the installed worker on this IPv4 interface')
    parser.add_argument('--worker-port', type=int, default=49321)
    parser.add_argument('--wait-for-device-seconds', type=float, default=600,
                        help='Wait before launching the child while paired ADB reconnects')
    parser.add_argument('command', nargs=argparse.REMAINDER)
    args = parser.parse_args()
    command = args.command
    if command and command[0] == '--':
        command = command[1:]
    if not command:
        parser.error('A qualification command is required')
    if any(not 1 <= value <= 65535 for value in (
            args.port, args.local_port, args.device_port, args.worker_port)):
        parser.error('Invalid TCP port')
    if args.worker_interface and (
            not re.fullmatch(r'[A-Za-z0-9_.-]{1,32}', args.worker_interface)
            or args.device_port == args.worker_port or not args.worker_endpoint):
        parser.error('Relay requires a valid interface, distinct device port and readiness endpoint')
    if not 0 <= args.wait_for_device_seconds <= 86400:
        parser.error('Invalid device readiness deadline')
    from armport.progress_reporting import ProgressReporter
    reporter = ProgressReporter(script_name='sr-adb-worker-transport')
    deadline = time.monotonic() + args.wait_for_device_seconds
    previous_error = None
    relay = DeviceRelay(args)
    while True:
        try:
            serial = ensure_forward(args)
            relay.ensure(serial)
            ensure_worker(args)
            break
        except OSError as error:
            if time.monotonic() >= deadline:
                raise
            reason = str(error)[:200]
            if reason != previous_error:
                print('adb_startup=WAITING reason=' + reason, flush=True)
                previous_error = reason
            reporter.report(stage='Waiting for selected ARM32 worker',
                            phase=reason, progress=0, cpus_active=0, cpus_total=1)
            time.sleep(min(3, max(0, deadline-time.monotonic())))
    print('adb_startup=READY child=STARTING', flush=True)
    reporter.report(stage='ARM32 worker ready', phase='Qualification starting',
                    progress=100, cpus_active=0, cpus_total=1)
    child = subprocess.Popen(command)
    stopped = threading.Event()

    def stop(signum, _frame):
        child.send_signal(signum)

    for signum in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(signum, stop)

    def guard():
        previous_error = None
        last_error_at = 0.0
        while not stopped.wait(3):
            try:
                serial = ensure_forward(args)
                relay.ensure(serial)
                try:
                    ensure_worker(args)
                except OSError:
                    # ADB may reconnect before Android has restarted the
                    # worker's foreground service. Launching its existing
                    # activity is idempotent and starts that service without
                    # clearing the app's durable job ledger.
                    now = time.monotonic()
                    if now - getattr(guard, 'last_worker_start', 0.0) >= 30.0:
                        shell_output(args, serial,
                            'am start -n com.armport.remote.worker/.MainActivity',
                            max_bytes=2048)
                        guard.last_worker_start = now
                        print('worker_service=START_REQUESTED', flush=True)
                    raise
                if previous_error:
                    print('adb_transport=AVAILABLE', flush=True)
                previous_error = None
            except (OSError, ValueError) as error:
                reason = str(error)[:200]
                now = time.monotonic()
                if reason != previous_error or now - last_error_at >= 60:
                    print('adb_transport=UNAVAILABLE reason=' + reason, flush=True)
                    previous_error, last_error_at = reason, now

    worker = threading.Thread(target=guard, daemon=True)
    worker.start()
    try:
        return child.wait()
    finally:
        stopped.set()
        worker.join(timeout=10)
        relay.close()


if __name__ == '__main__':
    raise SystemExit(main())

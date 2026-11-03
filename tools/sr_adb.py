#!/usr/bin/env python3
"""Bounded shell and file push through an existing ADB server, without adb CLI.

Select one connected device explicitly, or require exactly one online device.
This does not connect devices, install APKs, or change the MCP device setting.
"""
from __future__ import annotations

import argparse
from pathlib import Path
import socket
import struct
import sys


def read_exact(connection, size):
    result = bytearray()
    while len(result) < size:
        part = connection.recv(size - len(result))
        if not part:
            raise RuntimeError('ADB connection closed before response completed')
        result.extend(part)
    return bytes(result)


def request(connection, command):
    raw = command.encode()
    connection.sendall(f'{len(raw):04x}'.encode() + raw)
    status = read_exact(connection, 4)
    if status != b'OKAY':
        size = int(read_exact(connection, 4), 16)
        raise RuntimeError(read_exact(connection, size).decode('utf-8', 'replace'))


def devices(host, port):
    with socket.create_connection((host, port), timeout=10) as connection:
        request(connection, 'host:devices')
        size = int(read_exact(connection, 4), 16)
        return [line.split('\t') for line in read_exact(connection, size).decode().splitlines()]


def shell(connection, command):
    request(connection, 'shell,v2,raw:' + command)
    received = 0
    while True:
        stream, size = struct.unpack('<BI', read_exact(connection, 5))
        received += size
        if received > 8 * 1024**2:
            raise RuntimeError('ADB shell output exceeds 8 MiB')
        data = read_exact(connection, size)
        if stream == 3:
            return int.from_bytes(data, 'little')
        if stream not in (1, 2):
            raise RuntimeError('unexpected ADB shell stream')
        output = sys.stdout.buffer if stream == 1 else sys.stderr.buffer
        output.write(data)
        output.flush()


def push(connection, local, remote):
    request(connection, 'sync:')
    destination = (remote + ',33261').encode()  # regular file, mode 0755
    connection.sendall(struct.pack('<4sI', b'SEND', len(destination)) + destination)
    with local.open('rb') as source:
        while data := source.read(64 * 1024):
            connection.sendall(struct.pack('<4sI', b'DATA', len(data)) + data)
    connection.sendall(struct.pack('<4sI', b'DONE', int(local.stat().st_mtime)))
    status, size = struct.unpack('<4sI', read_exact(connection, 8))
    if status != b'OKAY':
        raise RuntimeError(read_exact(connection, size).decode('utf-8', 'replace'))
    print('adb-push=PASS bytes=' + str(local.stat().st_size))
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--host', default='host.docker.internal')
    parser.add_argument('--port', type=int, default=5037)
    parser.add_argument('--serial')
    commands = parser.add_subparsers(dest='operation', required=True)
    commands.add_parser('devices')
    commands.add_parser('shell').add_argument('command')
    upload = commands.add_parser('push')
    upload.add_argument('local', type=Path)
    upload.add_argument('remote')
    args = parser.parse_args()
    connected = devices(args.host, args.port)
    if args.operation == 'devices':
        for serial, state in connected:
            print(serial, state)
        return 0
    online = [serial for serial, state in connected if state == 'device']
    serial = args.serial
    if serial is None:
        if len(online) != 1:
            raise RuntimeError('select --serial: expected exactly one online device')
        serial = online[0]
    if serial not in online:
        raise RuntimeError('selected device is not online')
    with socket.create_connection((args.host, args.port), timeout=60) as connection:
        request(connection, 'host:transport:' + serial)
        if args.operation == 'shell':
            return shell(connection, args.command)
        return push(connection, args.local, args.remote)


if __name__ == '__main__':
    try:
        raise SystemExit(main())
    except (OSError, ValueError, RuntimeError) as failure:
        print('adb-error:', failure, file=sys.stderr)
        raise SystemExit(2)

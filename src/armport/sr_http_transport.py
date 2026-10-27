"""Thread-owned worker channels with separate dial and response deadlines.

Connection reuse is operational only; it does not alter request bytes, native
identities or replay contracts. Never replay a request in this layer: only the
caller's proven idempotent recovery contract may decide to retry.
"""
from __future__ import annotations

import http.client
import os
import socket
import threading
import time
import urllib.request
from urllib.parse import urlsplit
import weakref

from .errors import InputError


def worker_endpoint(endpoint: str) -> str:
    """Apply an explicit transport substitution once, when a client starts.

    A running pipeline reads its env_file for each new stage. This lets later
    stages move to an ADB forward while existing clients finish on their
    original connection. Artifact identities and request bodies are untouched.
    """
    endpoint = endpoint.rstrip('/')
    source = os.environ.get('ARMPORT_WORKER_ROUTE_FROM', '').rstrip('/')
    target = os.environ.get('ARMPORT_WORKER_ROUTE_TO', '').rstrip('/')
    if not source and not target:
        return endpoint
    for value in (source, target):
        try:
            url = urlsplit(value)
            valid = (url.scheme in ('http', 'https') and bool(url.hostname)
                     and url.port is not None and 1 <= url.port <= 65535
                     and url.username is None and url.password is None
                     and not url.query and not url.fragment)
        except ValueError:
            valid = False
        if not valid:
            raise InputError('SR_WORKER_TRANSPORT: invalid explicit endpoint route')
    if endpoint != source:
        return endpoint
    print('worker_transport=ROUTED endpoint=' + target, flush=True)
    return target


class _Channel:
    def __init__(self):
        self.connection = None
        self.active_socket = None
        self.last_used = 0.0
        self.lock = threading.Lock()

    def close(self):
        if self.connection is not None:
            self.connection.close()
            self.connection = None

    def __del__(self):
        self.close()


class WorkerHttpTransport:
    MAX_RESPONSE_BYTES = 8 * 1024**2

    def __init__(self,endpoint):
        self.url = urlsplit(endpoint)
        self.local = threading.local()
        self.channels = weakref.WeakSet()
        self.lock = threading.Lock()
        self.keepalive = False
        self.idle_seconds = 8.0  # Below the negotiated worker's ten-second idle limit.
        proxies = urllib.request.getproxies()
        self.direct = (self.url.scheme in ('http','https') and bool(self.url.hostname)
                and self.url.username is None and self.url.password is None
                and (self.url.scheme not in proxies or urllib.request.proxy_bypass(self.url.hostname)))

    def close_current(self):
        channel = getattr(self.local,'channel',None)
        if channel is not None:
            with channel.lock:
                channel.close()

    def close_idle(self):
        with self.lock:
            channels = tuple(self.channels)
        for channel in channels:
            if channel.lock.acquire(blocking=False):
                try:
                    channel.close()
                finally:
                    channel.lock.release()

    def abort_active(self):
        """Interrupt only this client's channels after explicit campaign stop.

        shutdown wakes a blocked response read even when its file object still
        owns the socket. Normal requests/lease recovery never call this path.
        """
        with self.lock:
            channels = tuple(self.channels)
        for channel in channels:
            # HTTPConnection detaches its socket for Connection: close while
            # HTTPResponse still owns a file object blocked on its body.
            sock = channel.active_socket
            if sock is not None:
                try:
                    sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass

    def request(self,method,path,body,headers,*,connect_timeout,response_timeout,
                max_response_bytes=None):
        limit = self.MAX_RESPONSE_BYTES if max_response_bytes is None else max_response_bytes
        if type(limit) is not int or not 1 <= limit <= 64 * 1024**2:
            raise InputError('SR_FUNCTION_CLIENT: invalid response bound')
        metrics = dict(phase='connect',connect_seconds=0.0,reused=False)
        self.local.metrics = metrics
        channel = getattr(self.local,'channel',None)
        if channel is None:
            channel = self.local.channel = _Channel()
            with self.lock:
                self.channels.add(channel)
        with channel.lock:
            if not self.keepalive or time.monotonic()-channel.last_used >= self.idle_seconds:
                channel.close()
            try:
                if channel.connection is None:
                    kind = http.client.HTTPSConnection if self.url.scheme=='https' else http.client.HTTPConnection
                    channel.connection = kind(self.url.hostname,self.url.port,timeout=connect_timeout)
                    began = time.monotonic()
                    try:
                        channel.connection.connect()
                    finally:
                        metrics['connect_seconds'] = time.monotonic()-began
                else:
                    metrics['reused'] = True
                connection = channel.connection
                channel.active_socket = connection.sock
                connection.sock.settimeout(response_timeout)
                connection.timeout = response_timeout
                metrics['phase'] = 'send'
                wire_headers = dict(headers,Connection='keep-alive' if self.keepalive else 'close')
                connection.request(method,self.url.path.rstrip('/')+path,body=body,headers=wire_headers)
                metrics['phase'] = 'response_headers'
                response = connection.getresponse()
                metrics['phase'] = 'response_body'
                if response.length is None or not 0 <= response.length <= limit:
                    raise InputError('SR_FUNCTION_CLIENT: invalid or oversized response framing')
                # With validated bounded Content-Length, read() must consume
                # the complete frame or raise IncompleteRead; read(limit) can
                # silently return an early EOF despite a larger declared size.
                raw = response.read()
                status,response_headers = response.status,response.headers
                if response.will_close or not self.keepalive:
                    channel.close()
                channel.last_used = time.monotonic()
                metrics['phase'] = 'complete'
                return status,response_headers,raw
            except BaseException:
                channel.close()  # Never reuse a partially sent/read or rejected frame.
                raise
            finally:
                channel.active_socket = None

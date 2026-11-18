"""Thread-owned worker channels with separate dial and response deadlines.

Connection reuse is operational only; it does not alter request bytes, native
identities or replay contracts. Never replay a request in this layer: only the
caller's proven idempotent recovery contract may decide to retry.
"""
from __future__ import annotations

import http.client
import io
import json
import os
import socket
import threading
import time
import urllib.error
import urllib.request
from itertools import count
from urllib.parse import urlsplit
import weakref

from .errors import InputError

WORKER_LOSS_SECONDS = 300
WORKER_TEMPFAIL = getattr(os, "EX_TEMPFAIL", 75)


def is_worker_loss(error):
    return isinstance(error, SystemExit) and error.code == WORKER_TEMPFAIL


class WorkerRecovery:
    """Track consecutive worker loss across replays of one immutable request."""

    def __init__(self, client=None, *, stopped=None):
        try:
            self.loss_seconds = int(os.environ.get("ARMPORT_WORKER_LOSS_SECONDS", WORKER_LOSS_SECONDS))
        except ValueError as failure:
            raise InputError("SR_WORKER_TRANSPORT: loss timeout must be an integer") from failure
        if self.loss_seconds <= 0:
            raise InputError("SR_WORKER_TRANSPORT: loss timeout must be positive")
        self.client = client
        self.stopped = stopped
        self.deadline = None
        self.delay = 1

    def after_failure(self, failure):
        # Use a separate channel. A lost wait response can leave the job's
        # connection unusable even though the worker is still serving requests.
        started = time.monotonic()
        if self.deadline is None:
            self.deadline = started + self.loss_seconds
        if self.client is not None:
            try:
                timeout = min(2.0, max(0.001, self.deadline - started))
                self.client.health(timeout=timeout)
            except urllib.error.HTTPError as response:
                response.close()
                self.deadline = time.monotonic() + self.loss_seconds
            except (OSError, http.client.HTTPException):
                pass
            else:
                self.deadline = time.monotonic() + self.loss_seconds
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            if self.client is not None and not (self.stopped and self.stopped.is_set()):
                print("SR_WORKER_LOST: worker did not respond within the recovery window", flush=True)
                raise SystemExit(WORKER_TEMPFAIL) from failure
            raise failure
        delay = min(self.delay, remaining)
        self.delay = min(self.delay * 2, 5)
        if self.stopped is None:
            time.sleep(delay)
        elif self.stopped.wait(delay):
            raise failure

    def replay(self, request, transport_error):
        while True:
            try:
                return request()
            except transport_error as failure:
                self.after_failure(failure)


def worker_endpoint(endpoint: str, *, environment=None) -> str:
    """Apply an explicit transport substitution once, when a client starts.

    A running pipeline reads its env_file for each new stage. This lets later
    stages move to an ADB forward while existing clients finish on their
    original connection. Artifact identities and request bodies are untouched.
    """
    endpoint = endpoint.rstrip('/')
    environment = os.environ if environment is None else environment
    source = environment.get('ARMPORT_WORKER_ROUTE_FROM', '').rstrip('/')
    target = environment.get('ARMPORT_WORKER_ROUTE_TO', '').rstrip('/')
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


def worker_ready(endpoint, environment):
    """Check an authenticated worker using the same route as a new stage."""
    token = environment.get("ARMPORT_TOKEN")
    if not token:
        return False
    endpoint = worker_endpoint(endpoint, environment=environment)
    client = WorkerJobClient(endpoint, token, transport=WorkerHttpTransport(endpoint))
    try:
        client.health()
    except urllib.error.HTTPError as failure:
        failure.close()
        return False
    except (OSError, http.client.HTTPException):
        return False
    return True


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
    RESPONSE_LIMIT_BYTES = 64 * 1024**2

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
        if type(limit) is not int or not 1 <= limit <= self.RESPONSE_LIMIT_BYTES:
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


class WorkerJobClient:
    """Encode authenticated worker requests and bound their wire responses."""

    def __init__(self, endpoint, token, *, transport=None):
        self.endpoint = endpoint
        self.token = token
        self.transport = transport
        self.job_api_version = 1
        self._health_client = None

    def recovery(self, *, stopped=None):
        if self._health_client is None:
            self._health_client = WorkerJobClient(self.endpoint, self.token,
                                                  transport=WorkerHttpTransport(self.endpoint))
        return WorkerRecovery(self._health_client, stopped=stopped)

    def health(self, *, timeout=2.0):
        options = dict(timeout=timeout, connect_timeout=timeout, limit=64 * 1024)
        try:
            return self.request("GET", "/v1/health", **options)
        except urllib.error.HTTPError as response:
            if response.code != 404:
                raise
            response.close()
            return self.request("GET", "/v1/readiness", **options)

    def request(self, method, path, value=None, *, timeout=20.0, connect_timeout=3.0,
                limit=WorkerHttpTransport.MAX_RESPONSE_BYTES, binary_result=False,
                strict_framing=False):
        if self.job_api_version == 2 and path.startswith("/v1/sr-"):
            family, _, operation = path.removeprefix("/v1/sr-").partition("/")
            if family in ("oracle", "function", "support", "loader") and operation == "jobs" and method == "POST":
                path, value = "/v2/jobs", {**value, "kind": family}
            elif family in ("oracle", "function", "support", "loader") and operation.startswith("jobs/"):
                path = "/v2/" + operation
            elif family == "function" and operation == "submissions":
                path = "/v2/jobs/function/submissions"
        binary = isinstance(value, bytes)
        body = value if binary else b"" if value is None else json.dumps(
            value, ensure_ascii=True, sort_keys=True, separators=(",", ":"),
        ).encode("ascii")
        headers = {
            "Authorization": f"Bearer {self.token}",
            "Content-Type": "application/octet-stream" if binary else "application/json",
            "Content-Length": str(len(body)),
            "Accept": "application/octet-stream" if binary_result else "application/json",
        }
        url = self.endpoint + path
        request = urllib.request.Request(url, data=None if method == "GET" else body,
                                         method=method, headers=headers)
        transport = self.transport
        if transport is not None and transport.direct:
            status, headers, raw = transport.request(
                method, path, body, dict(request.header_items()),
                connect_timeout=min(timeout, connect_timeout), response_timeout=timeout,
                max_response_bytes=limit,
            )
            if not 200 <= status < 300:
                raise urllib.error.HTTPError(url, status, "worker request failed", headers, io.BytesIO(raw))
            self._update_job_api(path, headers)
            return headers, raw
        with urllib.request.urlopen(request, timeout=timeout) as response:
            length = response.headers.get("Content-Length")
            if strict_framing and (length is None or not length.isdecimal() or int(length) > limit):
                raise InputError("SR_FUNCTION_CLIENT: invalid response framing")
            raw = response.read(limit + 1)
            if len(raw) > limit:
                raise InputError("SR_WORKER_TRANSPORT: response exceeds the transport limit")
            if strict_framing and len(raw) != int(length):
                raise http.client.IncompleteRead(raw, int(length) - len(raw))
            self._update_job_api(path, response.headers)
            return response.headers, raw

    def _update_job_api(self, path, headers):
        if path.startswith("/v1/sr-") and path.endswith("/capabilities"):
            self.job_api_version = 2 if headers.get("X-Armport-Job-Api") == "2" else 1

    def request_json(self, method, path, value=None, *, label, **options):
        try:
            _, raw = self.request(method, path, value, **options)
        except urllib.error.HTTPError as failure:
            with failure:
                detail = failure.read(240).decode("utf-8", "replace")
            raise InputError(
                f"{label}: {method} {path} failed with HTTP {failure.code}: {detail}"
            ) from failure
        try:
            result = json.loads(raw)
        except (UnicodeDecodeError, json.JSONDecodeError) as failure:
            raise InputError(f"{label}: {method} {path} response is not JSON") from failure
        if not isinstance(result, dict):
            raise InputError(f"{label}: response is not an object")
        return result


def run_inline_job(request, family, body, *, label):
    """Submit and consume an identity-bound job with an inline hex result."""
    path = f"/v1/sr-{family}/jobs"
    submission = request("POST", path, body)
    job_id = submitted_job_id(submission, body["request_identity"], label=label)
    terminal = wait_for_job(request, path, job_id, body, label=label)
    if terminal.get("status") != "completed" or not isinstance(terminal.get("output_hex"), str):
        reason = terminal.get("reason_code", f"{family.upper()}_JOB_FAILED")
        short_label = terminal.get("short_label")
        detail = f" ({short_label[:120]})" if isinstance(short_label, str) else ""
        raise InputError(f"{label}: job did not complete: {reason}{detail}")
    return job_result_bytes(terminal, label=label, maximum=body["limits"]["max_output_bytes"])


def submitted_job_id(submission, identity, *, label):
    job_id = submission.get("job_id")
    if submission.get("request_identity") != identity or not isinstance(job_id, str) or not job_id:
        raise InputError(f"{label}: job submission binding is invalid")
    return job_id


def wait_for_job(request, path, job_id, body, *, label):
    wall = body["limits"]["max_wall_time_ms"]
    while True:
        result = request("POST", f"{path}/{job_id}/wait", {"timeout_ms": wall + 5000},
                         timeout=(wall + 15_000) / 1000)
        if result.get("request_identity") != body["request_identity"] or result.get("job_id") != job_id:
            raise InputError(f"{label}: job did not complete: invalid result binding")
        if result.get("state") not in ("queued", "running"):
            return result


def job_result_bytes(result, *, label, maximum=None):
    try:
        raw = result.get("output_binary")
        if raw is None:
            raw = bytes.fromhex(result["output_hex"])
    except (KeyError, TypeError, ValueError) as failure:
        raise InputError(f"{label}: result encoding is invalid") from failure
    if (not isinstance(raw, bytes) or result.get("output_bytes") != len(raw)
            or (maximum is not None and len(raw) > maximum)):
        raise InputError(f"{label}: result size binding is invalid")
    return raw


def acknowledge_job(request, path, job_id, binding, *, label):
    response = request("POST", f"{path}/{job_id}/ack", binding)
    if response.get("state") not in ("acknowledged", "absent"):
        raise InputError(f"{label}: result recovery acknowledgment differs")


def append_recovery_record(data, path_for_ordinal, *, first=0):
    """Append validated evidence without replacing a concurrent writer's file."""
    from .io import atomic_bytes_once

    for ordinal in count(first):
        path = path_for_ordinal(ordinal)
        if not path.exists() and atomic_bytes_once(path, data):
            return path

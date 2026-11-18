"""Bounded B3 dispatch across devices with separate sessions and artifacts.

The local process workers still share one input arena. Each recovered remote
result frees its device slot immediately; slow devices do not form barriers.
There is no cross-device retry or filtering of failed results.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
import os
import re
import threading
import time
from urllib.parse import urlsplit, urlunsplit

from .errors import InputError
from .io import read_json, stable_digest
from .sr_http_transport import WORKER_TEMPFAIL, is_worker_loss


def validate_devices(records):
    if not isinstance(records, list) or not 1 <= len(records) <= 16:
        raise InputError('SR_WORKER_POOL: configure 1..16 devices')
    names, endpoints, result = set(), set(), []
    for row in records:
        if not isinstance(row, dict) or set(row)-{'name', 'endpoint', 'workers', 'auth_token_env'}:
            raise InputError('SR_WORKER_POOL: invalid device configuration fields')
        name, endpoint = row.get('name'), row.get('endpoint')
        if not isinstance(name, str) or re.fullmatch(r'[A-Za-z0-9_.-]{1,64}', name) is None:
            raise InputError('SR_WORKER_POOL: device name must be a short unique label')
        try:
            url = urlsplit(endpoint)
            valid = (url.scheme in {'http', 'https'} and url.hostname and url.port is not None
                     and not url.username and not url.password and not url.query and not url.fragment)
        except (ValueError, TypeError, AttributeError):
            valid = False
        if not valid:
            raise InputError('SR_WORKER_POOL: device endpoint requires an HTTP URL and port')
        endpoint = urlunsplit((url.scheme, url.netloc.lower(), url.path.rstrip('/'), '', ''))
        if name in names or endpoint in endpoints:
            raise InputError('SR_WORKER_POOL: duplicate device name or endpoint')
        workers = row.get('workers', 4)
        if type(workers) is not int or not 1 <= workers <= 64:
            raise InputError('SR_WORKER_POOL: device workers must be 1..64')
        token_env = row.get('auth_token_env')
        if token_env is not None and (not isinstance(token_env, str)
                or re.fullmatch(r'[A-Za-z_][A-Za-z0-9_]*', token_env) is None):
            raise InputError('SR_WORKER_POOL: invalid token environment variable name')
        names.add(name)
        endpoints.add(endpoint)
        result.append(dict(name=name, endpoint=endpoint, workers=workers, auth_token_env=token_env))
    if sum(row['workers'] for row in result) > 64:
        raise InputError('SR_WORKER_POOL: total configured device workers exceeds 64')
    return result


def _contract(capabilities):
    # Keep unknown fields fail-closed. Only live sessions, the identity derived
    # from the original capability, and scheduling capacity may differ.
    value = deepcopy(capabilities)
    value.pop('worker_session_generation', None)
    value.pop('capability_identity', None)
    value['limits'].pop('max_concurrency', None)
    return value


def _sum_metrics(records):
    result = {}
    for row in records:
        for key, value in row.items():
            if isinstance(value, dict):
                result[key] = _sum_metrics([result.get(key, {}), value])
            elif isinstance(value, (int, float)):
                result[key] = result.get(key, 0)+value
            elif key not in result:
                result[key] = value
            elif result[key] != value:
                result[key] = 'mixed'
    return result


class SrFunctionWorkerPool:
    def __init__(self, devices):
        # (human label, validated HTTP client, configured slot count).
        if not devices:
            raise InputError('SR_WORKER_POOL: no devices')
        self.devices = tuple(devices)
        primary = devices[0][1]
        expected = _contract(primary.capabilities)
        for name, client, capacity in devices:
            if _contract(client.capabilities) != expected:
                raise InputError('SR_WORKER_POOL: incompatible execution contract on '+name)
            if type(capacity) is not int or not 1 <= capacity <= client.max_concurrency:
                raise InputError('SR_WORKER_POOL: configured slots exceed capability on '+name)
            if client.capabilities.get('function_transport', {}).get('result_recovery_lease_version') != 1:
                raise InputError('SR_WORKER_POOL: each device requires result recovery leases')
        self.max_concurrency = sum(row[2] for row in devices)
        if self.max_concurrency > 64:
            raise InputError('SR_WORKER_POOL: total slots exceed 64')
        self.capabilities = deepcopy(primary.capabilities)
        self.capabilities['limits']['max_concurrency'] = self.max_concurrency
        identities = sorted({client.capabilities['capability_identity'] for _, client, _ in devices})
        if len(identities) > 1:
            # One fleet replay boundary. Individual HTTP clients retain their
            # original capability and accepted-result-cache identities.
            self.capabilities['capability_identity'] = stable_digest(
                dict(schema='sr-function-worker-pool-v1', capabilities=identities))
        self.cache_store = primary.cache_store
        self.condition = threading.Condition()
        self.stopped = False
        self.worker_lost = False
        self.cursor = 0
        self.active = [0]*len(devices)
        self.jobs = [0]*len(devices)
        self.failures = [0]*len(devices)
        self.seconds = [0.0]*len(devices)

    @property
    def fault_source_isas(self):
        return self.devices[0][1].fault_source_isas

    @fault_source_isas.setter
    def fault_source_isas(self, value):
        for _, client, _ in self.devices:
            client.fault_source_isas = value

    @property
    def artifact_preparer(self):
        return getattr(self.devices[0][1], 'artifact_preparer', None)

    @artifact_preparer.setter
    def artifact_preparer(self, value):
        for _, client, _ in self.devices:
            client.artifact_preparer = value  # C++ scratch is thread-local.

    def execute(self, batch, **options):
        with self.condition:
            while True:
                if self.stopped:
                    if self.worker_lost:
                        raise SystemExit(WORKER_TEMPFAIL)
                    raise InputError('SR_WORKER_POOL: stopped after a device failure')
                available = [i for i, (_, _, cap) in enumerate(self.devices) if self.active[i] < cap]
                if available:
                    index = min(available, key=lambda i: (
                        self.active[i]/self.devices[i][2], (i-self.cursor) % len(self.devices)))
                    self.cursor = (index+1) % len(self.devices)
                    self.active[index] += 1
                    break
                self.condition.wait()
        started = time.monotonic()
        try:
            result = self.devices[index][1].execute(batch, **options)
        except BaseException as error:
            with self.condition:
                self.failures[index] += 1
                if not self.stopped:
                    self.worker_lost = is_worker_loss(error)
                self.stopped = True
            raise
        else:
            with self.condition:
                self.jobs[index] += 1
            return result
        finally:
            with self.condition:
                self.active[index] -= 1
                self.seconds[index] += time.monotonic()-started
                self.condition.notify_all()

    def _each(self, method, *args):
        first_error = None
        for _, client, _ in self.devices:
            try:
                getattr(client, method)(*args)
            except (Exception, SystemExit) as error:
                first_error = first_error or error
        if first_error is not None:
            raise first_error

    def start_result_acknowledgements(self, capacity):
        first_error = None
        for _, client, slots in self.devices:
            try:
                client.start_result_acknowledgements(min(slots, capacity))
            except Exception as error:
                first_error = error
                break
        if first_error is not None:
            try:
                self.finish_result_acknowledgements()
            finally:
                raise first_error

    def check_result_acknowledgements(self):
        self._each('check_result_acknowledgements')

    def finish_result_acknowledgements(self):
        self._each('finish_result_acknowledgements')

    def close_idle_connections(self):
        self._each('close_idle_connections')

    def cancel_pending_function_jobs(self):
        with self.condition:
            self.stopped = True
            self.condition.notify_all()
        with ThreadPoolExecutor(max_workers=len(self.devices)) as executor:
            futures = [executor.submit(client.cancel_pending_function_jobs) for _, client, _ in self.devices]
            records = []
            for future in futures:
                try:
                    records.append(future.result())
                except Exception:
                    records.append(dict(cancel_unconfirmed=1))
        return _sum_metrics(records)

    def device_snapshot(self):
        with self.condition:
            return [dict(name=name, active=self.active[i], capacity=cap,
                         jobs=self.jobs[i], failures=self.failures[i], seconds=round(self.seconds[i], 3))
                    for i, (name, _, cap) in enumerate(self.devices)]

    def result_acknowledgement_snapshot(self):
        return _sum_metrics([c.result_acknowledgement_snapshot() for _, c, _ in self.devices])

    def artifact_snapshot(self):
        return _sum_metrics([c.artifact_snapshot() for _, c, _ in self.devices])

    def http_snapshot(self):
        return _sum_metrics([c.http_snapshot() for _, c, _ in self.devices])


def create_function_client(args, token):
    from .sr_verify_fn import SrFunctionHttpClient
    options = dict(cache_read_policy=args.cache_read_policy,
        cache_max_bytes=(args.cache_max_mib*1024**2 if args.cache_max_mib is not None else None),
        cache_reserve_bytes=args.cache_reserve_mib*1024**2,
        control_timeout_seconds=args.control_timeout_seconds)
    if getattr(args, 'remote_devices', None) is None:
        return SrFunctionHttpClient(args.endpoint, token, args.cache, **options)
    config = read_json(args.remote_devices)
    if not isinstance(config, dict) or set(config) != {'devices'}:
        raise InputError('SR_WORKER_POOL: expected a devices configuration object')
    records = validate_devices(config['devices'])
    devices = []
    try:
        # Setup is bounded to a handful of devices. Create no live HTTP threads
        # before the local process pool forks; every connection is then closed.
        for row in records:
            credential = os.environ.get(row['auth_token_env']) if row['auth_token_env'] else token
            client = SrFunctionHttpClient(row['endpoint'], credential, args.cache, **options)
            devices.append((row['name'], client, row['workers']))
        return SrFunctionWorkerPool(devices)
    except BaseException:
        for _, client, _ in devices:
            client.close_idle_connections()
        raise

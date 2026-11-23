from email.message import Message
import http.client
import json
import os
from pathlib import Path
import tempfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import threading
import unittest
from unittest.mock import patch

from armport.errors import InputError
from armport.sr_http_transport import WORKER_TEMPFAIL, WorkerHttpTransport, WorkerJobClient, worker_endpoint


class WorkerJobProtocolTests(unittest.TestCase):
    def test_v2_routing_preserves_the_bound_body_and_the_v1_fallback(self):
        client = WorkerJobClient("http://worker", "token")
        transport = client.transport = WorkerHttpTransport(client.endpoint)
        transport.direct = True
        body = {"request_identity": "test", "run_label": "retained"}
        with patch.object(transport, "request", return_value=(200, {}, b"{}")) as send:
            client.request("POST", "/v1/sr-oracle/jobs", body)
            self.assertEqual(send.call_args.args[1], "/v1/sr-oracle/jobs")
            send.return_value = 200, {"X-Armport-Job-Api": "2"}, b"{}"
            client.request("GET", "/v1/sr-oracle/capabilities")
            for kind in ("oracle", "function", "support", "loader"):
                client.request("POST", f"/v1/sr-{kind}/jobs", body)
                _, path, wire, _ = send.call_args.args
                self.assertEqual(path, "/v2/jobs")
                self.assertEqual(json.loads(wire), dict(body, kind=kind))
                client.request("POST", f"/v1/sr-{kind}/jobs/{kind}-1-00000001/wait", {})
                self.assertEqual(send.call_args.args[1], f"/v2/jobs/{kind}-1-00000001/wait")
            self.assertNotIn("kind", body)
            envelope = b"function envelope"
            client.request("POST", "/v1/sr-function/submissions", envelope)
            self.assertEqual(send.call_args.args[1:3], ("/v2/jobs/function/submissions", envelope))

    def test_four_worker_clients_use_the_same_outage_window(self):
        from armport.sr_loader import SrLoaderHttpClient
        from armport.sr_qualify import SrOracleHttpClient, _SrOracleTransportError
        from armport.sr_support import SrSupportHttpClient, _SupportTransportError
        from armport.sr_verify_fn import SrFunctionHttpClient, SrFunctionTransportError

        cases = (
            (SrOracleHttpClient, "_request_idempotent", "_request", _SrOracleTransportError),
            (SrFunctionHttpClient, "_request_recoverable", "_request", SrFunctionTransportError),
            (SrSupportHttpClient, "_request_idempotent", "_request", _SupportTransportError),
            (SrLoaderHttpClient, "_request", "request_json", OSError),
        )
        for cls, entry, call, error in cases:
            for outage in (240, 301):
                with self.subTest(client=cls.__name__, outage=outage):
                    client = object.__new__(cls)
                    client._job_client = WorkerJobClient("http://worker", "token")
                    now = 0

                    def sleep(seconds):
                        nonlocal now
                        now += seconds

                    def wire(*args, **kwargs):
                        if now < outage:
                            raise error("offline")
                        return {"state": "completed"}

                    def health(**options):
                        if now < outage:
                            raise OSError("offline")

                    owner = client._job_client if call == "request_json" else client
                    with patch.object(owner, call, side_effect=wire), \
                            patch.object(WorkerJobClient, "health", side_effect=health), \
                            patch("armport.sr_http_transport.time.sleep", side_effect=sleep), \
                            patch("armport.sr_http_transport.time.monotonic", side_effect=lambda: now), \
                            patch.dict(os.environ, ARMPORT_WORKER_LOSS_SECONDS="300"):
                        args = ("GET", "/v1/sr-function/capabilities")
                        if outage == 240:
                            self.assertEqual(getattr(client, entry)(*args), {"state": "completed"})
                            self.assertTrue(240 <= now <= 245)
                        else:
                            with self.assertRaises(SystemExit) as failed:
                                getattr(client, entry)(*args)
                            self.assertEqual(failed.exception.code, WORKER_TEMPFAIL)
                            self.assertEqual(now, 300)


class WorkerEndpointRouteTests(unittest.TestCase):
    def test_route_is_exact_one_hop_and_existing_clients_stay_bound(self):
        source, target = 'http://worker:49321', 'http://usb-host:49322'
        with patch.dict(os.environ, ARMPORT_WORKER_ROUTE_FROM='', ARMPORT_WORKER_ROUTE_TO=''):
            original = worker_endpoint(source)
            with patch.dict(os.environ, ARMPORT_WORKER_ROUTE_FROM=source,
                            ARMPORT_WORKER_ROUTE_TO=target):
                self.assertEqual(worker_endpoint(source + '/'), target)
                self.assertEqual(worker_endpoint(target), target)
                self.assertEqual(worker_endpoint(source + '/other'), source + '/other')
                self.assertEqual(worker_endpoint('http://other:49321'), 'http://other:49321')
                self.assertEqual(original, source)

    def test_invalid_or_partial_routes_fail_without_echoing_credentials(self):
        for source, target in (('', 'http://host:49322'), ('http://host:49321', ''),
                              ('http://host:49321', 'http://user:secret@host:49322'),
                              ('http://host:49321', 'http://host:70000'),
                              ('http://host:49321', 'file:///tmp/worker'),
                              ('http://host:49321', 'http://host:49322?token=secret')):
            with self.subTest(source=source), patch.dict(os.environ,
                    ARMPORT_WORKER_ROUTE_FROM=source, ARMPORT_WORKER_ROUTE_TO=target):
                with self.assertRaises(InputError) as caught:
                    worker_endpoint('http://host:49321')
                self.assertNotIn('secret', str(caught.exception))

    def test_all_worker_clients_route_before_capability_request(self):
        from armport.sr_qualify import SrOracleHttpClient
        from armport.sr_verify_fn import SrFunctionHttpClient
        from armport.sr_support import SrSupportHttpClient
        from armport.sr_loader import SrLoaderHttpClient

        class CapabilityReached(Exception):
            pass

        source, target = 'http://worker:49321', 'http://usb-host:49322'
        def capability(client, *_args, **_kwargs):
            self.assertEqual(client.endpoint, target)
            raise CapabilityReached

        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ,
                ARMPORT_WORKER_ROUTE_FROM=source, ARMPORT_WORKER_ROUTE_TO=target):
            for cls in (SrOracleHttpClient, SrFunctionHttpClient, SrSupportHttpClient, SrLoaderHttpClient):
                args = (source, 'token') if cls is SrLoaderHttpClient else (source, 'token', Path(tmp))
                with self.subTest(client=cls.__name__), patch.object(cls, '_request', capability):
                    with self.assertRaises(CapabilityReached):
                        cls(*args)


class FakeSocket:
    def __init__(self): self.deadlines = []
    def settimeout(self,value): self.deadlines.append(value)


class FakeConnection:
    instances = []
    failure = None
    will_close = False
    raw = b'{"state":"acknowledged"}'
    def __init__(self,host,port,timeout):
        self.timeout,self.dial_timeout = timeout,timeout
        self.sock = FakeSocket()
        self.requests = []
        self.closed = False
        self.instances.append(self)
    def connect(self):
        if self.failure: raise self.failure
    def request(self,method,path,body,headers): self.requests.append((method,path,body,headers))
    def getresponse(self):
        return self
    status = 200
    headers = Message()
    @property
    def length(self): return len(self.raw)
    def read(self,size=None): return self.raw[:size]
    def close(self): self.closed = True


class WorkerHttpTransportTests(unittest.TestCase):
    def setUp(self):
        FakeConnection.instances = []
        FakeConnection.failure = None
        FakeConnection.will_close = False
        FakeConnection.raw = b'{"state":"acknowledged"}'
        self.transport = WorkerHttpTransport('http://worker:49321')
    def request(self,timeout=315):
        return self.transport.request('POST','/wait',b'{"job":"same"}',{},connect_timeout=3,response_timeout=timeout)
    def test_dial_deadline_is_short_and_native_response_deadline_is_preserved(self):
        with patch.object(http.client,'HTTPConnection',FakeConnection):
            self.request()
        connection = FakeConnection.instances[0]
        self.assertEqual(connection.dial_timeout,3)
        self.assertEqual(connection.sock.deadlines,[315])
        self.assertTrue(connection.closed)  # Legacy/no-negotiation always closes.
    def test_negotiated_reuse_preserves_request_bytes_and_adjusts_each_read_deadline(self):
        self.transport.keepalive = True
        with patch.object(http.client,'HTTPConnection',FakeConnection):
            self.request()
            self.request(3)
        self.assertEqual(len(FakeConnection.instances),1)
        connection = FakeConnection.instances[0]
        self.assertEqual(connection.requests[0],connection.requests[1])
        self.assertEqual(connection.sock.deadlines,[315,3])
        self.assertTrue(self.transport.local.metrics['reused'])
        self.transport.close_idle()
        self.assertTrue(connection.closed)
    def test_server_close_idle_expiry_and_worker_restart_force_a_new_connection(self):
        self.transport.keepalive = True
        with patch.object(http.client,'HTTPConnection',FakeConnection):
            FakeConnection.will_close = True
            self.request()
            FakeConnection.will_close = False
            self.request()
            self.transport.local.channel.last_used = 0
            self.request()
            FakeConnection.failure = TimeoutError('lost SYN')
            self.transport.close_idle()
            with self.assertRaises(TimeoutError): self.request()
        self.assertEqual(len(FakeConnection.instances),4)
        self.assertEqual(self.transport.local.metrics['phase'],'connect')
        self.assertTrue(FakeConnection.instances[-1].closed)
    def test_partial_or_oversized_response_is_never_reused_or_replayed(self):
        self.transport.keepalive = True
        with patch.object(http.client,'HTTPConnection',FakeConnection):
            with patch.object(FakeConnection,'read',side_effect=http.client.IncompleteRead(b'partial')):
                with self.assertRaises(http.client.IncompleteRead): self.request()
            FakeConnection.raw = bytes(WorkerHttpTransport.MAX_RESPONSE_BYTES+1)
            with self.assertRaises(InputError): self.request()
        self.assertEqual(len(FakeConnection.instances),2)
        self.assertTrue(all(c.closed and len(c.requests)==1 for c in FakeConnection.instances))
    def test_thread_owned_channels_cannot_share_or_cross_response_streams(self):
        self.transport.keepalive = True
        barrier = threading.Barrier(2)
        def work():
            barrier.wait()
            self.request()
            self.request()
        with patch.object(http.client,'HTTPConnection',FakeConnection):
            threads = [threading.Thread(target=work) for _ in range(2)]
            for thread in threads: thread.start()
            for thread in threads: thread.join()
        self.assertEqual(len(FakeConnection.instances),2)
        self.assertTrue(all(len(c.requests)==2 and c.closed for c in FakeConnection.instances))

    def test_large_binary_frame_requires_an_explicit_bounded_response_contract(self):
        FakeConnection.raw = bytes(self.transport.MAX_RESPONSE_BYTES+1)
        with patch.object(http.client,'HTTPConnection',FakeConnection):
            with self.assertRaises(InputError): self.request()
            status,_,raw = self.transport.request('POST','/wait',b'{}',{},
                connect_timeout=3,response_timeout=315,max_response_bytes=64*1024**2)
            self.assertEqual((status,len(raw)),(200,len(FakeConnection.raw)))
            for limit in (0,True,64*1024**2+1):
                with self.assertRaises(InputError):
                    self.transport.request('POST','/wait',b'{}',{},connect_timeout=3,
                                           response_timeout=315,max_response_bytes=limit)

    def test_real_http_reuses_one_connection_and_recovers_after_server_rotation(self):
        ports = []
        class Handler(BaseHTTPRequestHandler):
            protocol_version = 'HTTP/1.1'
            def do_POST(self):
                raw = self.rfile.read(int(self.headers['Content-Length']))
                ports.append(self.client_address[1])
                self.send_response(200)
                self.send_header('Content-Length',str(len(raw)))
                self.send_header('Connection','close' if len(ports)==2 else 'keep-alive')
                self.end_headers()
                self.wfile.write(raw)
                self.wfile.flush()
            def log_message(self,*args): pass
        server = ThreadingHTTPServer(('127.0.0.1',0),Handler)
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        transport = WorkerHttpTransport('http://127.0.0.1:%s'%server.server_port)
        transport.keepalive = True
        try:
            for i in range(3):
                status,headers,raw = transport.request('POST','/wait',b'{"same":true}',{},
                    connect_timeout=0.5,response_timeout=2)
                self.assertEqual((status,raw),(200,b'{"same":true}'))
            self.assertEqual(ports[0],ports[1])
            self.assertNotEqual(ports[1],ports[2])
        finally:
            transport.close_idle()
            server.shutdown()
            server.server_close()
            thread.join()

    def test_real_http_truncated_valid_json_cannot_be_accepted_as_a_complete_frame(self):
        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                self.rfile.read(int(self.headers['Content-Length']))
                self.send_response(200)
                self.send_header('Content-Length','3')
                self.send_header('Connection','close')
                self.end_headers()
                self.wfile.write(b'{}')
            def log_message(self,*args): pass
        server = ThreadingHTTPServer(('127.0.0.1',0),Handler)
        thread = threading.Thread(target=server.serve_forever)
        thread.start()
        transport = WorkerHttpTransport('http://127.0.0.1:%s'%server.server_port)
        transport.keepalive = True
        try:
            with self.assertRaises(http.client.IncompleteRead):
                transport.request('POST','/wait',b'{}',{},connect_timeout=0.5,response_timeout=2)
            self.assertIsNone(transport.local.channel.connection)
        finally:
            transport.close_idle()
            server.shutdown()
            server.server_close()
            thread.join()

    def test_abort_wakes_blocked_response_even_when_connection_detached_socket(self):
        ready, release = threading.Event(), threading.Event()
        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                self.rfile.read(int(self.headers['Content-Length']))
                self.send_response(200)
                self.send_header('Content-Length','3')
                self.send_header('Connection','close')
                self.end_headers();self.wfile.flush()
                ready.set();release.wait(3)
            def log_message(self,*args): pass
        server = ThreadingHTTPServer(('127.0.0.1',0),Handler)
        server_thread = threading.Thread(target=server.serve_forever)
        server_thread.start()
        transport = WorkerHttpTransport('http://127.0.0.1:%s'%server.server_port)
        errors = []
        def wait():
            try:
                transport.request('POST','/wait',b'{}',{},connect_timeout=0.5,response_timeout=315)
            except Exception as exc:
                errors.append(exc)
        waiting = threading.Thread(target=wait)
        waiting.start()
        try:
            self.assertTrue(ready.wait(2))
            transport.abort_active()
            waiting.join(1)
            self.assertFalse(waiting.is_alive())
            self.assertEqual(len(errors),1)
            self.assertIsInstance(errors[0],(OSError,http.client.IncompleteRead))
        finally:
            release.set();waiting.join(3)
            transport.close_idle()
            server.shutdown();server.server_close();server_thread.join()

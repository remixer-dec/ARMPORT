from email.message import Message
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import struct
import threading
import unittest
from unittest.mock import patch

from armport.errors import InputError
from armport.sr_verify_fn import decode_function_http_result, SrFunctionHttpClient
from armport.sr_http_transport import WorkerHttpTransport


class BinaryFunctionResultTests(unittest.TestCase):
    def headers(self):
        h = Message()
        for k,v in {'Content-Type':'application/octet-stream',
                    'X-Armport-Request-Identity':'bound-request',
                    'X-Armport-Job-Id':'function-7-00000001',
                    'X-Armport-Wall-Time-Ms':'100','X-Armport-Queue-Wait-Ms':'2'}.items():
            h[k] = v
        return h

    def test_one_large_binary_frame_preserves_bytes_and_existing_job_binding(self):
        raw = bytes(9*1024**2)
        result = decode_function_http_result(raw,self.headers(),binary_allowed=True)
        self.assertIs(result['output_binary'],raw)
        self.assertEqual(result['output_bytes'],len(raw))
        self.assertEqual(result['request_identity'],'bound-request')
        self.assertEqual(result['job_id'],'function-7-00000001')
        self.assertEqual(result['wall_time_ms'],100)
        self.assertNotIn('output_hex',result)

    def test_unnegotiated_truncated_and_oversized_binary_frames_fail_closed(self):
        with self.assertRaises(InputError): decode_function_http_result(bytes(96),self.headers())
        for size in (95,64*1024**2+1):
            with self.assertRaises(InputError):
                decode_function_http_result(bytes(size),self.headers(),binary_allowed=True)

    def test_missing_duplicate_or_invalid_binding_headers_fail_closed(self):
        for key in ('X-Armport-Request-Identity','X-Armport-Job-Id',
                    'X-Armport-Wall-Time-Ms','X-Armport-Queue-Wait-Ms'):
            with self.subTest(key=key):
                h=self.headers();del h[key]
                with self.assertRaises(InputError):decode_function_http_result(bytes(96),h,binary_allowed=True)
                h=self.headers();h[key]='second'
                with self.assertRaises(InputError):decode_function_http_result(bytes(96),h,binary_allowed=True)
        for timing in ('-1','invalid','\u0661'):
            h=self.headers();h.replace_header('X-Armport-Wall-Time-Ms',timing)
            with self.assertRaises(InputError):decode_function_http_result(bytes(96),h,binary_allowed=True)

    def test_legacy_json_remains_identical_but_binary_completion_cannot_downgrade(self):
        self.assertEqual(decode_function_http_result(b'{"status":"completed","output_hex":"00"}',{}),
                         dict(status='completed',output_hex='00'))
        self.assertEqual(decode_function_http_result(b'{"state":"running"}',{},binary_allowed=True),
                         dict(state='running'))
        with self.assertRaises(InputError):
            decode_function_http_result(b'{"status":"completed","output_hex":"00"}',{},binary_allowed=True)

    def test_real_large_response_uses_one_blocking_wait_not_an_extra_download_or_poll(self):
        raw = bytes(9*1024**2)
        calls = []
        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body=self.rfile.read(int(self.headers['Content-Length']))
                calls.append((self.path,self.headers.get('Accept'),body))
                self.send_response(200)
                self.send_header('Content-Length',str(len(raw)))
                for k,v in BinaryFunctionResultTests().headers().items(): self.send_header(k,v)
                self.end_headers();self.wfile.write(raw)
            def log_message(self,*args):pass
        server=ThreadingHTTPServer(('127.0.0.1',0),Handler)
        thread=threading.Thread(target=server.serve_forever);thread.start()
        client=SrFunctionHttpClient.__new__(SrFunctionHttpClient)
        client.endpoint=f'http://127.0.0.1:{server.server_port}'
        client.token='token';client.control_timeout_seconds=1
        client.capabilities={'function_transport':{'binary_result_version':1}}
        client._http_transport=WorkerHttpTransport(client.endpoint)
        try:
            result=client._request_recoverable('POST','/v1/sr-function/jobs/function-7-00000001/wait',
                                              {'timeout_ms':1000},timeout=2)
            self.assertEqual(result['output_binary'],raw)
            self.assertEqual(len(calls),1)
            self.assertEqual(calls[0][1],'application/octet-stream')
        finally:
            client.close_idle_connections();server.shutdown();server.server_close();thread.join()

    def test_old_worker_large_budget_is_rejected_before_upload_or_native_execution(self):
        from tools.sr_function_worker_canary import canaries
        encoded=bytearray(canaries()[0][1])
        # The existing ABI's max_output_bytes resource field, not fixture bytes.
        struct.pack_into('<I',encoded,116,64*1024**2)
        client=SrFunctionHttpClient.__new__(SrFunctionHttpClient)
        client.cache_read_policy='fresh'
        client.capabilities={'limits':{'max_output_bytes':64*1024**2}}
        with patch.object(client,'_upload_artifact',side_effect=AssertionError('must not submit')):
            with self.assertRaisesRegex(InputError,'negotiated binary results'):
                client.execute(encoded,run_label='large-budget-preflight')


if __name__ == '__main__': unittest.main()

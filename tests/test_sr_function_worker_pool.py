from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace
import tempfile
import threading
import unittest
from unittest.mock import patch

from armport.errors import InputError
from armport.sr_function_worker_pool import SrFunctionWorkerPool, validate_devices, create_function_client


class Client:
    def __init__(self, *, capacity=1, session=1):
        self.max_concurrency = capacity
        self.capabilities = dict(capability_identity='same-contract', worker_session_generation=session,
            function_abi_version=1, limits=dict(max_concurrency=capacity, max_output_bytes=4096),
            function_transport=dict(result_recovery_lease_version=1))
        self.cache_store = SimpleNamespace()
        self.fault_source_isas = {}
        self.ack_started = self.ack_finished = self.cancelled = self.closed = 0

    def execute(self, batch, **options):
        return batch, False, 0.001

    def start_result_acknowledgements(self, capacity): self.ack_started += 1
    def check_result_acknowledgements(self): pass
    def finish_result_acknowledgements(self): self.ack_finished += 1
    def close_idle_connections(self): self.closed += 1
    def cancel_pending_function_jobs(self): self.cancelled += 1; return dict(cancel_requested=1)
    def result_acknowledgement_snapshot(self): return dict(pending=0, completed=2)
    def artifact_snapshot(self): return dict(backend='cpp', routes=dict(copy=2))
    def http_snapshot(self): return {'POST /wait': dict(calls=2, seconds=0.1)}


class WorkerPoolTests(unittest.TestCase):
    def test_fast_device_refills_while_other_device_is_still_running(self):
        slow_started, release_slow = threading.Event(), threading.Event()
        class Slow(Client):
            def execute(self, batch, **options):
                slow_started.set()
                if not release_slow.wait(3): raise AssertionError('slow fixture not released')
                return super().execute(batch, **options)
        pool = SrFunctionWorkerPool([('slow', Slow(), 1), ('fast', Client(session=9), 1)])
        try:
            with ThreadPoolExecutor(3) as executor:
                slow = executor.submit(pool.execute, b'slow')
                self.assertTrue(slow_started.wait(2))
                fast = executor.submit(pool.execute, b'first')
                self.assertEqual(fast.result(timeout=2)[0], b'first')
                again = executor.submit(pool.execute, b'second')
                self.assertEqual(again.result(timeout=2)[0], b'second')
                self.assertFalse(slow.done())
                self.assertEqual(pool.device_snapshot()[0]['active'], 1)
                self.assertEqual(pool.device_snapshot()[1]['jobs'], 2)
                release_slow.set()
                self.assertEqual(slow.result(timeout=2)[0], b'slow')
        finally:
            release_slow.set()

    def test_failure_stops_admission_and_cleanup_reaches_every_device(self):
        class Failed(Client):
            def execute(self, batch, **options): raise InputError('fixture rejection')
        first, second = Failed(), Client()
        pool = SrFunctionWorkerPool([('a', first, 1), ('b', second, 1)])
        with self.assertRaisesRegex(InputError, 'fixture rejection'):
            pool.execute(b'input')
        with self.assertRaisesRegex(InputError, 'stopped'):
            pool.execute(b'another input')
        self.assertEqual(pool.cancel_pending_function_jobs(), dict(cancel_requested=2))
        self.assertEqual((first.cancelled, second.cancelled), (1, 1))
        self.assertEqual(pool.device_snapshot()[0]['failures'], 1)

    def test_contracts_sessions_caps_and_acks_stay_bound_per_device(self):
        first, second = Client(capacity=2), Client(capacity=3, session=7)
        original = deepcopy(first.capabilities)
        pool = SrFunctionWorkerPool([('a', first, 2), ('b', second, 3)])
        self.assertEqual(first.capabilities, original)
        self.assertEqual(pool.capabilities['capability_identity'], original['capability_identity'])
        self.assertEqual(pool.max_concurrency, 5)
        pool.fault_source_isas = {4: 'arm'}
        self.assertIs(first.fault_source_isas, second.fault_source_isas)
        scratch = object()
        pool.artifact_preparer = scratch
        self.assertIs(first.artifact_preparer, second.artifact_preparer)
        pool.start_result_acknowledgements(5)
        pool.finish_result_acknowledgements()
        self.assertEqual((first.ack_started, second.ack_started, first.ack_finished, second.ack_finished), (1, 1, 1, 1))
        self.assertEqual(pool.result_acknowledgement_snapshot()['completed'], 4)
        second.capabilities['new_semantic_contract'] = 1
        with self.assertRaisesRegex(InputError, 'incompatible'):
            SrFunctionWorkerPool([('a', first, 2), ('b', second, 3)])
        with self.assertRaisesRegex(InputError, 'slots exceed'):
            SrFunctionWorkerPool([('a', first, 3)])

    def test_device_config_rejects_duplicate_or_unsafe_admission(self):
        row = dict(name='phone', endpoint='http://PHONE:49321/', workers=4)
        self.assertEqual(validate_devices([row])[0]['endpoint'], 'http://phone:49321')
        for records in ([row, dict(row, name='other')], [dict(row, workers=True)],
                        [dict(row, endpoint='http://token:secret@phone:49321')],
                        [dict(row, auth_token_env='TOKEN VALUE')]):
            with self.subTest(records=records), self.assertRaises(InputError):
                validate_devices(records)

    def test_factory_keeps_credentials_in_environment_and_single_device_path_unchanged(self):
        args = SimpleNamespace(cache_read_policy='fresh', cache_max_mib=512, cache_reserve_mib=1024,
            control_timeout_seconds=3, endpoint='http://legacy:49321', cache=Path('shared-cache'), remote_devices=None)
        with patch('armport.sr_verify_fn.SrFunctionHttpClient', return_value=Client()) as factory:
            create_function_client(args, 'legacy-token')
            self.assertEqual(factory.call_args.args[:2], ('http://legacy:49321', 'legacy-token'))
        with tempfile.TemporaryDirectory() as temporary:
            import json
            args.remote_devices = Path(temporary)/'devices.json'
            args.remote_devices.write_text(json.dumps(dict(devices=[
                dict(name='a', endpoint='http://one:49321', workers=1, auth_token_env='TEST_POOL_TOKEN_A'),
                dict(name='b', endpoint='http://two:49321', workers=1, auth_token_env='TEST_POOL_TOKEN_B')])))
            with patch.dict('os.environ', TEST_POOL_TOKEN_A='a-secret', TEST_POOL_TOKEN_B='b-secret'), \
                 patch('armport.sr_verify_fn.SrFunctionHttpClient', side_effect=lambda *a, **kw: Client()) as factory:
                pool = create_function_client(args, None)
            self.assertEqual([call.args[1] for call in factory.call_args_list], ['a-secret', 'b-secret'])
            self.assertEqual(pool.max_concurrency, 2)

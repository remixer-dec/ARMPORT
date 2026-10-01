from __future__ import annotations

import json
import queue
import struct
import tempfile
import threading
import time
import unittest
from argparse import Namespace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from armport.errors import InputError
from armport.io import write_json
from armport.sr_b3_pipeline import (RemoteBroker, CoverageInvocationWatchdog,
                                    function_capacity, run_function_pipeline)


class Client:
    def execute(self, encoded, *, run_label, progress_callback=None, raw_result=False):
        if len(encoded)>1024 and encoded != encoded[:1]*len(encoded):
            raise AssertionError('shared payload was corrupted or overwritten')
        time.sleep(0.01 if encoded == b'0' else 0.003)
        if raw_result:
            from armport.sr_verify_fn import _OUTPUT_HEADER, SR_FUNCTION_OUTPUT_MAGIC
            result = _OUTPUT_HEADER.pack(SR_FUNCTION_OUTPUT_MAGIC,1,96,96,0,0,0,0,0,
                96,96,96,0,0,0,0,1000,0,0,0,0,0,0)
        else:
            result = SimpleNamespace(elapsed_nanoseconds=1000)
        return result, False, 0.003


def fake_driver(args, state):
    context = _inherited_pilot_context
    state['phase'] = 'coverage'
    if args.start == getattr(args, 'hang_at', None):
        # Model a native call which never returns and ignores normal SIGTERM.
        import signal
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        header = [0]*30
        header[12],header[16],header[17] = 1,123,7
        context['coverage_checkpoint'](args.start,struct.pack('<16I2Q12I',*header))
        while True:
            time.sleep(1)
    if args.start == args.fail_at:
        state['target_failure'] = dict(status=7, failure_context=dict(reason='test_rejection'))
        raise InputError('test failure')
    for phase in ('forward','reverse'):
        context['client'].execute(str(args.start).encode() * getattr(args,'payload_bytes',1), run_label=phase)
    state['evidence'].append(dict(ordinal=args.start, exact_pcs=2, vectors=1,
                                  event_differences=0, coverage=dict(ratio=1.0)))
    args.output_dir.mkdir(parents=True)
    write_json(args.output_dir/'pilot-summary.json',dict(decision='PASS',failure=None,stop_reason='completed'))
    return 0


class SrB3PipelineTests(unittest.TestCase):
    def test_capacity_uses_cpu_and_memory_headroom(self):
        self.assertEqual(function_capacity(10,9*1024**3,cpus=10),10)
        self.assertEqual(function_capacity(10,3*1024**3,cpus=10),4)
        self.assertEqual(function_capacity(10,9*1024**3,cpus=2),2)
        self.assertEqual(function_capacity(10,0,cpus=10),1)
        with self.assertRaises(InputError):
            function_capacity(0,0)

    def test_large_output_budgets_scale_private_memory_without_changing_legacy_capacity(self):
        self.assertEqual(function_capacity(10,9*1024**3,cpus=10,output_bytes=4*1024**2),10)
        self.assertEqual(function_capacity(10,9*1024**3,cpus=10,output_bytes=16*1024**2),10)
        self.assertEqual(function_capacity(10,9*1024**3,cpus=10,output_bytes=64*1024**2),7)
        for size in (True,95,64*1024**2+1):
            with self.assertRaises(InputError):function_capacity(10,9*1024**3,output_bytes=size)

    def test_broker_recovers_entire_window_before_next_admission(self):
        requests, responses = queue.Queue(), [queue.Queue() for _ in range(3)]
        stopped, blocked, release, later = (threading.Event() for _ in range(4))

        class BlockingClient(Client):
            def execute(self, encoded, *, run_label, progress_callback=None):
                if encoded == b'slow':
                    blocked.set()
                    if not release.wait(3):
                        raise RuntimeError('test recovery timeout')
                if encoded == b'later':
                    later.set()
                return super().execute(encoded,run_label=run_label)

        for slot,data in enumerate((b'slow',b'fast',b'later')):
            requests.put((slot,data,'test'))
        broker = RemoteBroker(BlockingClient(),requests,responses,stopped,2)
        broker.thread.start()
        try:
            self.assertTrue(blocked.wait(2))
            self.assertFalse(later.wait(0.05))
            self.assertTrue(responses[1].empty())
            release.set()
            for response in responses:
                self.assertTrue(response.get(timeout=3)[0])
            self.assertEqual(broker.snapshot()['jobs'],3)
            self.assertEqual(broker.snapshot()['active'],0)
        finally:
            release.set()
            stopped.set()
            broker.thread.join(3)
        self.assertFalse(broker.thread.is_alive())

    def test_broker_propagates_unexpected_failure_instead_of_stranding_children(self):
        broker = RemoteBroker(Client(),queue.Queue(),[],threading.Event(),1)
        with patch.object(broker,'run_windows',side_effect=RuntimeError('broken transport')):
            broker.run()
        self.assertTrue(broker.stopped.is_set())
        self.assertIn('broken transport',broker.failure)

    def test_recovery_leases_allow_fast_completion_and_refill_before_slow_peer(self):
        requests,responses = queue.Queue(),[queue.Queue() for _ in range(3)]
        stopped,blocked,release,later = (threading.Event() for _ in range(4))
        class LeasedClient(Client):
            capabilities = dict(function_transport=dict(result_recovery_lease_version=1))
            def execute(self,encoded,**kwargs):
                if encoded == b'slow':
                    blocked.set()
                    if not release.wait(3):
                        raise RuntimeError('test timeout')
                if encoded == b'later':
                    later.set()
                return super().execute(encoded,**kwargs)
        for slot,data in enumerate((b'slow',b'fast',b'later')):
            requests.put((slot,data,'test'))
        broker = RemoteBroker(LeasedClient(),requests,responses,stopped,2)
        broker.thread.start()
        try:
            self.assertTrue(blocked.wait(2))
            self.assertTrue(responses[1].get(timeout=2)[0])
            self.assertTrue(later.wait(2))
            self.assertTrue(responses[0].empty())
            self.assertTrue(responses[2].get(timeout=2)[0])
            release.set()
            self.assertTrue(responses[0].get(timeout=2)[0])
            self.assertEqual(broker.snapshot()['jobs'],3)
        finally:
            release.set();stopped.set();broker.thread.join(3)
        self.assertFalse(broker.thread.is_alive())

    def run_fake_pipeline(self,root,fail_at,payload_bytes=1,hang_at=None,call_timeout=300):
        args = Namespace(function_workers=3,output_dir=root,start=0,limit=6,cohort_mode='pilot',fail_at=fail_at,payload_bytes=payload_bytes,hang_at=hang_at,coverage_call_timeout_seconds=call_timeout)
        state = dict(evidence=[],cohort_size=6,setup_seconds=0)
        context = dict(client=Client(),coverage_images={},product_images={},input_contract={'test':True},
                       plan_summary={'artifact_identity':'unit-test'},
                       pilot_records=[dict(function_id=f'f{i}') for i in range(6)])
        root.mkdir()
        reports = []
        with patch('armport.sr_b3_pipeline.available_memory_bytes',return_value=9*1024**3):
            code = run_function_pipeline(args,state,context,tuple(enumerate(context['pilot_records'])),2,
                run_pilot=fake_driver, report=lambda *a,**kw: reports.append((a,kw)))
        return code,state,json.loads((root/'pilot-summary.json').read_text()),reports

    def test_process_pipeline_merges_canonical_order_and_runs_reverse(self):
        with tempfile.TemporaryDirectory() as raw:
            code,state,summary,reports = self.run_fake_pipeline(Path(raw)/'run',-1)
        self.assertEqual(code,0)
        self.assertEqual([r['ordinal'] for r in state['evidence']],list(range(6)))
        self.assertTrue(summary['predeclared_pilot_completed'])
        self.assertEqual(summary['scheduling']['jobs'],12)
        self.assertEqual(reports[-1][0][0],'complete')

    def test_first_failed_shard_cannot_promote_or_launch_entire_cohort(self):
        with tempfile.TemporaryDirectory() as raw:
            code,state,summary,reports = self.run_fake_pipeline(Path(raw)/'run',1)
        self.assertEqual(code,2)
        self.assertEqual(summary['decision'],'FAIL')
        self.assertFalse(summary['predeclared_cohort_completed'])
        self.assertEqual(summary['failure']['failure_context']['reason'],'test_rejection')
        self.assertEqual(summary['stopped_at'],'f1')
        self.assertLess(summary['scheduling']['jobs'],12)
        self.assertEqual(reports[-1][0][0],'failed:pipeline')

    def test_unexpected_broker_failure_still_emits_terminal_failed_summary(self):
        with tempfile.TemporaryDirectory() as raw,patch.object(RemoteBroker,'run_windows',side_effect=RuntimeError('broken broker')):
            code,state,summary,reports = self.run_fake_pipeline(Path(raw)/'run',-1)
        self.assertEqual(code,2)
        self.assertEqual(summary['decision'],'FAIL')
        self.assertFalse(summary['predeclared_cohort_completed'])
        self.assertEqual(reports[-1][0][0],'failed:pipeline')

    def test_cleanup_failure_cannot_mask_original_failed_gate(self):
        with tempfile.TemporaryDirectory() as raw,patch.object(Client,'cancel_pending_function_jobs',
                create=True,side_effect=RuntimeError('cleanup failed')):
            code,state,summary,reports = self.run_fake_pipeline(Path(raw)/'run',1)
        self.assertEqual(code,2)
        self.assertEqual(summary['failure']['failure_context']['reason'],'test_rejection')
        self.assertEqual(summary['shutdown_cancellation'],{'cancel_error_type':'RuntimeError'})

    def test_large_payload_failure_shutdown_does_not_wait_for_undrained_feeders(self):
        # Isolate the test itself with a deadline, so a cleanup regression cannot
        # hang the entire component checkpoint.
        import multiprocessing
        with tempfile.TemporaryDirectory() as raw:
            def child():
                self.run_fake_pipeline(Path(raw)/'run',1,5*1024**2)
            process = multiprocessing.get_context('fork').Process(target=child)
            process.start();process.join(5)
            if process.is_alive():
                process.terminate();process.join(2)
                self.fail('large IPC failure shutdown exceeded five seconds')
            self.assertEqual(process.exitcode,0)

    def test_shared_large_batches_remain_exact_across_slot_reuse(self):
        with tempfile.TemporaryDirectory() as raw:
            code,state,summary,_ = self.run_fake_pipeline(Path(raw)/'run',-1,1024**2)
        self.assertEqual(code,0)
        self.assertEqual(summary['scheduling']['jobs'],12)

    def test_failed_gate_terminates_stuck_owned_native_worker_and_reports_root(self):
        import multiprocessing
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)/'run'
            def child():
                self.run_fake_pipeline(root, 1, hang_at=0)
            process = multiprocessing.get_context('fork').Process(target=child)
            process.start();process.join(5)
            if process.is_alive():
                process.kill();process.join(2)
                self.fail('failed gate remained blocked by stuck native worker')
            self.assertEqual(process.exitcode,0)
            summary = json.loads((root/'pilot-summary.json').read_text())
            self.assertEqual(summary['decision'],'FAIL')
            self.assertEqual(summary['stopped_at'],'f1')
            self.assertEqual(summary['failure']['failure_context']['reason'],'test_rejection')
            self.assertFalse(summary['predeclared_cohort_completed'])
            self.assertEqual(summary['functions_completed'],0)

    def test_native_deadline_retains_exact_input_without_another_failed_shard(self):
        import multiprocessing
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)/'run'
            def child():
                self.run_fake_pipeline(root,-1,hang_at=0,call_timeout=0.1)
            process = multiprocessing.get_context('fork').Process(target=child)
            process.start();process.join(5)
            if process.is_alive():
                process.kill();process.join(2)
                self.fail('native watchdog failed to stop a lone stuck worker')
            self.assertEqual(process.exitcode,0)
            summary = json.loads((root/'pilot-summary.json').read_text())
            self.assertEqual(summary['decision'],'FAIL')
            self.assertEqual(summary['stopped_at'],'f0')
            self.assertEqual(summary['failure']['reason'],'NATIVE_CALL_DEADLINE')
            self.assertFalse(summary['predeclared_cohort_completed'])
            raw_input = (root/'shards/f00001/failure-coverage-input.bin').read_bytes()
            header = struct.unpack('<16I2Q12I',raw_input)
            self.assertEqual((header[16],header[17]),(123,7))

    def test_coverage_checkpoint_updates_coordinates_without_copying_immutable_pages(self):
        import multiprocessing
        checkpoint = CoverageInvocationWatchdog(multiprocessing.get_context('fork'),1)
        encoded = bytearray(128)+b'pages'
        try:
            checkpoint.begin(0,3,encoded)
            struct.pack_into('<Q',encoded,72,17)
            checkpoint.begin(0,3,encoded)
            ordinal,retained,seconds = checkpoint.expired(0)
            self.assertEqual(ordinal,3)
            self.assertEqual(retained,encoded)
            self.assertGreaterEqual(seconds,0)
            checkpoint.end(0)
            self.assertIsNone(checkpoint.expired(0))
        finally:
            checkpoint.close()

from __future__ import annotations

import json
import gc
import os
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
                                    function_capacity, run_function_pipeline, shared_fork_heap,
                                    worker_pool_failure_snapshot)


class Client:
    def __init__(self, fault_source_isas=None):
        self.fault_source_isas = dict(fault_source_isas or {})

    def execute(self, encoded, *, run_label, progress_callback=None, raw_result=False):
        if len(encoded)>1024 and encoded != encoded[:1]*len(encoded):
            raise AssertionError('shared payload was corrupted or overwritten')
        time.sleep(0.01 if encoded == b'0' else 0.003)
        if raw_result:
            from armport.sr_function_abi import _OUTPUT_HEADER, SR_FUNCTION_OUTPUT_MAGIC
            result = _OUTPUT_HEADER.pack(SR_FUNCTION_OUTPUT_MAGIC,1,96,96,0,0,0,0,0,
                96,96,96,0,0,0,0,1000,0,0,0,0,0,0)
        else:
            result = SimpleNamespace(elapsed_nanoseconds=1000)
        return result, False, 0.003


def fake_driver(args, state):
    context = _inherited_pilot_context
    state['phase'] = 'coverage'
    if args.start == getattr(args, 'crash_at', None):
        os._exit(97)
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
    contract_usage = {}
    for phase in ('forward','reverse'):
        context['client'].execute(str(args.start).encode() * getattr(args,'payload_bytes',1), run_label=phase)
        if context.get('fault_fixture') is not None:
            from tools.sr_function_pilot_run import compare_batches
            encoded, source, target = context['fault_fixture']
            left, right = (source,target) if phase == 'forward' else (target,source)
            if compare_batches(left,right,batch=encoded,
                    source_isas=context['client'].fault_source_isas,contract_usage=contract_usage):
                raise InputError('test defined-state mismatch')
    state['evidence'].append(dict(ordinal=args.start, exact_pcs=2, vectors=1,
                                  compared_vectors=1, decision='PASS', library='fixture',
                                  function_id=f'f{args.start}', entry=4096+args.start*4,
                                  input_contract=context['input_contract'],
                                  event_differences=0, masked_only_differences=0,
                                  coverage=dict(ratio=1.0,
                                      covered_blocks=1, total_blocks=1, uncovered_blocks=[]),
                                  unknown_store_memory_comparisons=contract_usage.get('store_abort_memory_vectors',0)))
    args.output_dir.mkdir(parents=True)
    write_json(args.output_dir/'pilot-summary.json',dict(decision='PASS',failure=None,stop_reason='completed'))
    return 0


class SrB3PipelineTests(unittest.TestCase):
    def test_slot_recycling_cannot_interleave_shared_input_read_or_result_write(self):
        import multiprocessing
        from concurrent.futures import Future
        from unittest.mock import Mock
        from armport.sr_function_abi import _OUTPUT_HEADER, SR_FUNCTION_OUTPUT_MAGIC
        raw = _OUTPUT_HEADER.pack(SR_FUNCTION_OUTPUT_MAGIC,1,96,96,0,0,0,0,0,
            96,96,96,0,0,0,0,1000,0,0,0,0,0,0)
        for operation in ('read', 'write'):
            with self.subTest(operation=operation):
                sequences = multiprocessing.get_context('fork').Array('Q', [1])
                entered, attempting, recycled = (threading.Event() for _ in range(3))

                def race():
                    entered.set()
                    if not attempting.wait(2):
                        raise AssertionError('recycler did not start')
                    # With no atomic sequence guard, recycling happens here
                    # and either replaces the input or loses the new input.
                    recycled.wait(0.05)

                class Arena(bytearray):
                    def __getitem__(self, key):
                        if operation == 'read':
                            race()
                        return super().__getitem__(key)

                    def __setitem__(self, key, value):
                        if operation == 'write':
                            race()
                        return super().__setitem__(key, value)

                arena = Arena(b'old!' + bytes(124))

                def recycle():
                    if not entered.wait(2):
                        return
                    attempting.set()
                    with sequences.get_lock():
                        sequences[0] += 1
                        bytearray.__setitem__(arena, slice(0,4), b'next')
                    recycled.set()

                recycler = threading.Thread(target=recycle)
                client = Mock()
                client.execute.return_value = (raw,False,0.01)
                broker = RemoteBroker(client,queue.Queue(),[queue.Queue(maxsize=1)],
                    threading.Event(),1,arena,sequences)
                request = (0,4,'run',False,False,1)
                recycler.start()
                try:
                    if operation == 'read':
                        broker.execute(request)
                        self.assertEqual(client.execute.call_args.args[0],b'old!')
                    else:
                        future = Future()
                        future.set_result((raw,False,0.01))
                        broker.active = 1
                        # This test isolates the memory write; reply sequence
                        # rejection is covered separately below.
                        broker.reply = lambda *args: None
                        self.assertTrue(broker.deliver(request,future))
                finally:
                    recycler.join(3)
                self.assertFalse(recycler.is_alive())
                self.assertTrue(recycled.is_set())
                self.assertEqual(bytearray.__getitem__(arena,slice(0,4)),b'next')

    def test_stale_invocation_is_rejected_before_shared_memory_or_remote_execution(self):
        import mmap
        import multiprocessing
        from unittest.mock import Mock
        from armport.sr_b3_pipeline import RemoteProxy
        from armport.sr_verify_fn import SR_FUNCTION_MAX_BATCH_BYTES
        sequences = multiprocessing.get_context('fork').Array('Q', 1)
        sequences[0] = 2
        requests, responses, stopped = queue.Queue(), queue.Queue(), threading.Event()
        client = Mock()
        broker = RemoteBroker(client, requests, [responses], stopped, 1, sequences=sequences)
        with self.assertRaisesRegex(InputError, 'stale invocation'):
            broker.execute((0, b'old', 'run', True, False, 1))
        client.execute.assert_not_called()
        with mmap.mmap(-1, SR_FUNCTION_MAX_BATCH_BYTES) as arena:
            proxy = RemoteProxy(0, requests, responses, stopped, 1, arena,
                                fault_source_isas={}, sequences=sequences)
            responses.put((1, True, (10, False, 0.001)))
            with self.assertRaisesRegex(InputError, 'stale invocation response'):
                proxy.execute(b'current', run_label='run')
            self.assertEqual(sequences[0], 3)
            self.assertEqual(arena[:7], b'current')

    def test_execution_eta_excludes_setup_and_restored_checkpoint_work(self):
        from tools.sr_function_pilot_run import function_execution_eta
        self.assertIsNone(function_execution_eta(100, {}, 0, 100))
        state = dict(execution_started_at=100, restored_functions=60)
        self.assertIsNone(function_execution_eta(110, state, 60, 100))
        # Ten newly checked functions in ten seconds, thirty still to run.
        self.assertEqual(function_execution_eta(110, state, 70, 100), 30)
        self.assertEqual(function_execution_eta(130, state, 100, 100), 0)

    def test_broken_pool_snapshot_names_dead_worker_and_inflight_function(self):
        import multiprocessing
        active = multiprocessing.get_context('fork').Array('i', 2)
        active[:] = [-1, 7]
        workers = [101, 202]
        processes = [SimpleNamespace(pid=101, exitcode=0),
                     SimpleNamespace(pid=202, exitcode=-11)]
        pool = SimpleNamespace(_processes={p.pid:p for p in processes})
        records = [dict(function_id=f'f{i}', library='fixture') for i in range(8)]
        snapshot = worker_pool_failure_snapshot(pool, workers, active, records)
        self.assertEqual(snapshot['observed'], 2)
        self.assertEqual(snapshot['workers'][1], dict(pid=202, exit_code=-11,
            active_ordinal=7, function_id='f7', library='fixture', exit_signal='SIGSEGV'))

    def test_parent_gc_policy_is_restored_and_caller_permanent_generation_is_preserved(self):
        original_enabled = gc.isenabled()
        try:
            for enabled in (True, False):
                (gc.enable if enabled else gc.disable)()
                before = gc.get_freeze_count()
                with shared_fork_heap():
                    self.assertFalse(gc.isenabled())
                    self.assertGreater(gc.get_freeze_count(), 0)
                self.assertEqual(gc.isenabled(), enabled)
                self.assertEqual(gc.get_freeze_count(), before)
            gc.freeze()
            before = gc.get_freeze_count()
            with shared_fork_heap():
                pass
            self.assertEqual(gc.get_freeze_count(), before)
        finally:
            gc.unfreeze()
            (gc.enable if original_enabled else gc.disable)()

    def test_unreachable_setup_cycles_are_released_before_workers_inherit_them(self):
        import weakref
        class SetupCycle:
            pass
        gc.collect()
        enabled=gc.isenabled()
        gc.disable()
        try:
            value=SetupCycle()
            value.owner=value
            reference=weakref.ref(value)
            del value
            self.assertIsNotNone(reference())
            with shared_fork_heap():
                self.assertIsNone(reference())
        finally:
            if enabled:
                gc.enable()

    def test_parent_collections_do_not_copy_live_pool_graph_and_transients_are_collected(self):
        import weakref
        graph = [[i, []] for i in range(100000)]
        enabled = gc.isenabled()
        gc.enable()
        ready_read, ready_write = os.pipe()
        release_read, release_write = os.pipe()
        child = None
        try:
            with shared_fork_heap(collect_transients=True):
                child = os.fork()
                if child == 0:
                    os.close(ready_read); os.close(release_write)
                    os.write(ready_write,b'R')
                    os.read(release_read,1)
                    os._exit(0)
                os.close(ready_write); ready_write = -1
                os.close(release_read); release_read = -1
                self.assertEqual(os.read(ready_read,1),b'R')
                self.assertTrue(gc.isenabled())
                def private_kib():
                    return sum(int(line.split()[1]) for line in
                        Path('/proc/self/smaps_rollup').read_text().splitlines()
                        if line.startswith(('Private_Clean:', 'Private_Dirty:')))
                class Transient:
                    pass
                before = private_kib()
                value = Transient(); value.cycle = value
                reference = weakref.ref(value)
                del value
                for _ in range(3):
                    gc.collect()
                self.assertIsNone(reference())
                self.assertLess(private_kib()-before,2048)
                self.assertEqual(graph[7][0],7)
                os.write(release_write,b'X')
                _, status = os.waitpid(child,0); child = None
                self.assertEqual(status,0)
        finally:
            for fd in (ready_read,ready_write,release_read,release_write):
                if fd >= 0: os.close(fd)
            if child is not None: os.waitpid(child,0)
            (gc.enable if enabled else gc.disable)()

    def test_forked_workers_share_inherited_graph_and_collect_new_cycles(self):
        # Measure the actual regression: a full child collection must not copy
        # the immutable planning graph, while newly allocated cycles still die.
        graph = [{'ops': [[i, j] for j in range(4)]} for i in range(16000)]
        gc.collect()
        read_fd, write_fd = os.pipe()
        with shared_fork_heap():
            pid = os.fork()
            if pid == 0:
                try:
                    import weakref
                    os.close(read_fd)
                    gc.enable()
                    def private_kib():
                        return sum(int(line.split()[1]) for line in
                                   Path('/proc/self/smaps_rollup').read_text().splitlines()
                                   if line.startswith(('Private_Clean:', 'Private_Dirty:')))
                    before = private_kib()
                    gc.collect()
                    growth = private_kib()-before
                    class Cycle:
                        pass
                    item = Cycle()
                    item.cycle = item
                    reference = weakref.ref(item)
                    del item
                    gc.collect()
                    os.write(write_fd, f'{growth} {int(reference() is None)} {graph[7]["ops"][0][0]}'.encode())
                    os._exit(0)
                except BaseException:
                    os._exit(2)
        os.close(write_fd)
        try:
            raw = os.read(read_fd, 100).decode()
        finally:
            os.close(read_fd)
            _, status = os.waitpid(pid, 0)
        self.assertEqual(status, 0)
        growth, collected, value = map(int, raw.split())
        self.assertLess(growth, 2048)
        self.assertEqual((collected, value), (1, 7))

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
        self.assertEqual(function_capacity(10,9*1024**3,cpus=10,output_bytes=64*1024**2),10)
        self.assertEqual(function_capacity(4,5*1024**3,cpus=10,output_bytes=64*1024**2),4)
        self.assertEqual(function_capacity(8,4*1024**3,cpus=10,output_bytes=64*1024**2),4)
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

    def run_fake_pipeline(self,root,fail_at,payload_bytes=1,hang_at=None,call_timeout=300,
                          fault_fixture=None,source_isas=None,checkpoint_cache=None,cohort_size=6,
                          function_workers=3,remote_workers=2,client=None,memory_bytes=9*1024**3,
                          crash_at=None,headroom_low=lambda: False,input_contract=None,
                          work_environment='fixture',carry_keys=''):
        args = Namespace(function_workers=function_workers,output_dir=root,start=0,limit=cohort_size,cohort_mode='pilot',fail_at=fail_at,payload_bytes=payload_bytes,hang_at=hang_at,crash_at=crash_at,coverage_call_timeout_seconds=call_timeout,
                         stage_checkpoint_cache=checkpoint_cache, execution_pass='campaign-forward',
                         max_output_bytes=64*1024**2, checkpoint_carry_over_keys=carry_keys)
        state = dict(evidence=[],cohort_size=cohort_size,setup_seconds=0)
        context = dict(client=client if client is not None else Client(source_isas),coverage_images={},product_images={},
                       input_contract={'test':True} if input_contract is None else input_contract,
                       fault_fixture=fault_fixture,
                       plan_summary={'artifact_identity':'unit-test'},
                       pilot_records=[dict(function_id=f'f{i}', library='fixture') for i in range(cohort_size)],
                       work_environment=work_environment,capability_identity='fixture',
                       candidates={('fixture',f'f{i}'): SimpleNamespace(entry=4096+4*i,exact_pcs=2)
                                   for i in range(cohort_size)},
                       coverage_blocks={('fixture',f'f{i}'): (None,) for i in range(cohort_size)})
        root.mkdir()
        reports = []
        from armport.sr_stage_checkpoint import StageCheckpointCache
        with patch('armport.sr_b3_pipeline.available_memory_bytes',return_value=memory_bytes), \
             patch('armport.sr_b3_pipeline.memory_headroom_low',side_effect=headroom_low), \
             patch('armport.sr_stage_checkpoint.StageCheckpointCache',
                   side_effect=lambda path: StageCheckpointCache(path, reserve_bytes=0)):
            code = run_function_pipeline(args,state,context,tuple(enumerate(context['pilot_records'])),remote_workers,
                run_pilot=fake_driver, report=lambda *a,**kw: reports.append((a,kw)))
        return code,state,json.loads((root/'pilot-summary.json').read_text()),reports

    def test_eight_function_pipeline_overlaps_device_calls_and_refills_before_slow_peer(self):
        class ParallelClient(Client):
            capabilities = dict(function_transport=dict(result_recovery_lease_version=1))

            def __init__(self):
                super().__init__()
                self.initial = threading.Barrier(8, timeout=5)
                self.refilled = threading.Event()
                self.lock = threading.Lock()
                self.active = self.peak = 0

            def execute(self, encoded, *, run_label, **kwargs):
                ordinal = int(encoded)
                with self.lock:
                    self.active += 1
                    self.peak = max(self.peak, self.active)
                try:
                    if run_label == 'forward' and ordinal < 8:
                        # All eight real forked workers must reach the broker.
                        self.initial.wait()
                        if ordinal == 0 and not self.refilled.wait(5):
                            raise AssertionError('slow peer blocked slot refill')
                    if ordinal >= 8:
                        self.refilled.set()
                    return super().execute(encoded, run_label=run_label, **kwargs)
                finally:
                    with self.lock:
                        self.active -= 1

        client = ParallelClient()
        with tempfile.TemporaryDirectory() as raw, \
                patch('armport.sr_b3_pipeline.os.cpu_count', return_value=8):
            code, state, summary, _ = self.run_fake_pipeline(Path(raw)/'run', None,
                cohort_size=16, function_workers=8, remote_workers=8,
                client=client, memory_bytes=12*1024**3)
        self.assertEqual(code, 0, summary.get('failure'))
        self.assertEqual(client.peak, 8)
        self.assertTrue(client.refilled.is_set())
        self.assertEqual(summary['scheduling']['mode'], 'rolling')
        self.assertEqual(summary['function_workers'], 8)
        self.assertEqual(summary['scheduling']['jobs'], 32)
        self.assertEqual([item['ordinal'] for item in state['evidence']], list(range(16)))

    def test_eight_requested_workers_still_respect_memory_admission(self):
        with tempfile.TemporaryDirectory() as raw, \
                patch('armport.sr_b3_pipeline.os.cpu_count', return_value=8):
            code, _, summary, reports = self.run_fake_pipeline(Path(raw)/'run', None,
                function_workers=8, remote_workers=8, memory_bytes=4*1024**3)
        self.assertEqual(code, 0)
        self.assertEqual(summary['function_workers'], 4)
        self.assertEqual(summary['remote_workers'], 8)
        self.assertEqual(summary['scheduling']['jobs'], 12)
        self.assertTrue(all(record.get('active_workers', 0) <= 4 for _, record in reports))
        self.assertEqual(summary['resource_admission']['requested_workers'], 8)
        self.assertEqual(summary['resource_admission']['admitted_workers'], 4)

    def test_pipeline_saves_ten_percent_chunks_and_restores_identical_inputs(self):
        with tempfile.TemporaryDirectory() as raw:
            base = Path(raw)
            code, state, summary, _ = self.run_fake_pipeline(base/'first', None,
                checkpoint_cache=base/'cache', cohort_size=20)
            self.assertEqual(code, 0)
            files = sorted((base/'cache').glob('*/*/chunks/*.json.gz'))
            self.assertEqual(len(files), 10)
            import gzip
            records = [json.loads(gzip.decompress(path.read_bytes())) for path in files]
            self.assertEqual([item['start'] for item in records], list(range(0, 20, 2)))
            self.assertTrue(all(len(item['evidence']) == 2 for item in records))
            self.assertEqual(summary['checkpoint_progress']['saved_functions'], 20)
            # Model sudden process loss: only durable 10% chunks survive, with
            # no terminal summary/prefix. A restart restores those exact inputs.
            for path in (base/'cache').glob('*/*/*.json.gz'):
                path.unlink()
            with patch('armport.sr_b3_pipeline.execute_shard',side_effect=AssertionError('reran saved work')):
                code2, state2, summary2, _ = self.run_fake_pipeline(base/'second', None,
                    checkpoint_cache=base/'cache', cohort_size=20)
            self.assertEqual(code2, 0)
            self.assertEqual(state2['evidence'], state['evidence'])
            self.assertEqual(summary2['stage_checkpoint_hits'], 20)
            # Restore an interrupted 30% snapshot and execute only the rest.
            for path in (base/'cache').glob('*/*/*.json.gz'):
                path.unlink()
            for path in (base/'cache').glob('*/*/chunks/*.json.gz'):
                if json.loads(gzip.decompress(path.read_bytes()))['start'] >= 6:
                    path.unlink()
            code3, state3, summary3, _ = self.run_fake_pipeline(base/'third', None,
                checkpoint_cache=base/'cache', cohort_size=20)
            self.assertEqual(code3, 0)
            self.assertEqual(state3['evidence'], state['evidence'])
            self.assertEqual(summary3['stage_checkpoint_hits'], 6)
            self.assertEqual(summary3['scheduling']['jobs'], 28)  # 14 fresh forward/reverse pairs.

    def test_failed_function_keeps_completed_checkpoints_without_promoting_campaign(self):
        with tempfile.TemporaryDirectory() as raw:
            base = Path(raw)
            code, state, summary, _ = self.run_fake_pipeline(base/'failed', 18,
                checkpoint_cache=base/'cache', cohort_size=20)
            self.assertEqual(code, 2)
            self.assertEqual(summary['decision'], 'FAIL')
            self.assertFalse(summary['predeclared_cohort_completed'])
            import gzip
            records = []
            for path in sorted((base/'cache').glob('*/*/chunks/*.json.gz')):
                record = json.loads(gzip.decompress(path.read_bytes()))
                records.append(record)
                self.assertTrue(all(item['ordinal'] < 18 for item in record['evidence']))
            self.assertTrue(records)
            saved = sum(len(record['evidence']) for record in records)
            self.assertEqual(summary['checkpoint_progress']['saved_functions'], saved)
            self.assertEqual(saved, len(state['evidence']))  # Terminal suffix is saved once.
            self.assertLessEqual(saved, len(state['evidence']))
            self.assertLessEqual(len(state['evidence']), 18)
            # Concurrent completion order may stop the canonical prefix before
            # ordinal 18. The terminal checkpoint retains that exact prefix.
            from armport.sr_stage_checkpoint import StageCheckpointCache
            restored = StageCheckpointCache(base/'cache', reserve_bytes=0).load(records[0]['binding'])
            self.assertEqual(restored['evidence'], state['evidence'])
            self.assertFalse(restored['complete'])

    def test_carry_over_admits_prefixes_lacking_any_subset_of_carry_keys(self):
        old = {'test': True, 'event': 'v1'}
        new = {**old, 'svc': 'v1'}
        with tempfile.TemporaryDirectory() as raw:
            base = Path(raw)
            code, state, _, _ = self.run_fake_pipeline(base/'failed', 18,
                checkpoint_cache=base/'cache', cohort_size=20, input_contract=old)
            self.assertEqual(code, 2)
            saved = len(state['evidence'])
            self.assertGreater(saved, 0)
            # A recorded carry key must keep its value; this prefix never carries.
            _, _, summary, _ = self.run_fake_pipeline(base/'differs', None,
                checkpoint_cache=base/'cache', cohort_size=20, work_environment='fixed',
                input_contract={**new, 'event': 'v2'}, carry_keys='event,svc')
            self.assertEqual(summary['stage_checkpoint_hits'], 0)
            # The current contract adds only `svc`; `event` is recorded equal.
            code, carried, summary, _ = self.run_fake_pipeline(base/'carried', None,
                checkpoint_cache=base/'cache', cohort_size=20, work_environment='fixed',
                input_contract=new, carry_keys='event,svc')
            self.assertEqual(code, 0)
            self.assertEqual(summary['stage_checkpoint_hits'], saved)
            self.assertEqual(summary['stage_checkpoint_lookup']['reason'], 'carried_over_prefix')
            self.assertTrue(all(item['input_contract'] == new for item in carried['evidence']))

    def test_process_pipeline_preserves_source_bound_fault_contract_and_rejects_near_misses(self):
        from dataclasses import replace
        import signal
        from armport.sr_target_exec import SrObservation
        from armport.sr_verify_fn import SrFunctionVectorResult, SrFunctionBatchResult
        from tools.sr_neon_memory_canary import source_code, input_batch, FUNCTION_PAGE, HEAP
        from tools.sr_function_pilot_run import compare_batches
        pc = FUNCTION_PAGE+8
        with tempfile.TemporaryDirectory() as raw:
            code = source_code('vst1.32 {d16, d17}, [r0]!',HEAP+4096-12,Path(raw))
        encoded = input_batch(0,code,'guard')
        final = SrObservation(core=(HEAP+4096-12,*((0,)*14),pc),nzcv=0,fpscr=0,q_flag=0,ge_bits=0,
            vectors=bytes(256),outcome=3,signal_number=signal.SIGSEGV,
            trap_code=0,instance_id=0,fault_guest_address=HEAP+4096,guest_pc=pc,
            memory_delta=())
        source = SrFunctionVectorResult(0,0,(),final)
        target = replace(source,final=replace(final,memory_delta=((HEAP+4095,73),)))
        source = SrFunctionBatchResult(status=0,elapsed_nanoseconds=0,vector_runs=1,
                                       failure_vector_index=0,results=(source,))
        target = replace(source,results=(target,))
        self.assertGreater(compare_batches(source,target),0)
        for label,source_isas,target_result,passes in (
                ('bound-a32',{pc:'A32'},target,True),
                ('missing-proof',{},target,False),
                ('wrong-isa',{pc:'T32'},target,False),
                ('defined-memory',{pc:'A32'},replace(target,results=(replace(target.results[0],
                    final=replace(final,memory_delta=((HEAP+4096-13,73),))),)),False)):
            with self.subTest(case=label),tempfile.TemporaryDirectory() as raw:
                result,state,summary,_ = self.run_fake_pipeline(Path(raw)/'run',-1,
                    fault_fixture=(encoded,source,target_result),source_isas=source_isas)
                self.assertEqual(result,0 if passes else 2)
                self.assertEqual(summary['predeclared_cohort_completed'],passes)
                if passes:
                    self.assertEqual(summary['unknown_store_memory_comparisons'],12)
                else:
                    self.assertEqual(summary['exact_pcs'],0)
                    self.assertEqual(state['evidence'],[])
                    self.assertIn('defined-state mismatch',summary['failure']['message'])

    def test_process_pipeline_merges_canonical_order_and_runs_reverse(self):
        with tempfile.TemporaryDirectory() as raw:
            code,state,summary,reports = self.run_fake_pipeline(Path(raw)/'run',-1)
        self.assertEqual(code,0)
        self.assertEqual([r['ordinal'] for r in state['evidence']],list(range(6)))
        self.assertTrue(summary['predeclared_pilot_completed'])
        self.assertEqual(summary['scheduling']['jobs'],12)
        self.assertEqual(reports[-1][0][0],'complete')

    def test_low_memory_headroom_drains_and_reforks_pool_without_losing_order(self):
        pressure = iter([True])
        with tempfile.TemporaryDirectory() as raw, \
                patch('armport.sr_b3_pipeline.POOL_RECYCLE_MIN_GROWTH_BYTES', -1):
            code,state,summary,_ = self.run_fake_pipeline(Path(raw)/'run',-1,
                headroom_low=lambda: next(pressure, False))
        self.assertEqual(code,0)
        self.assertEqual([r['ordinal'] for r in state['evidence']],list(range(6)))
        self.assertTrue(summary['predeclared_pilot_completed'])
        self.assertEqual(summary['scheduling']['pool_recycles'],1)
        self.assertEqual(summary['scheduling']['jobs'],12)

    def test_low_headroom_without_worker_growth_does_not_thrash_the_pool(self):
        with tempfile.TemporaryDirectory() as raw, \
                patch('armport.sr_b3_pipeline.POOL_RECYCLE_MIN_GROWTH_BYTES', 1 << 62):
            code,state,summary,_ = self.run_fake_pipeline(Path(raw)/'run',-1,
                headroom_low=lambda: True)
        self.assertEqual(code,0)
        self.assertEqual(summary['scheduling']['pool_recycles'],0)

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

    def test_abrupt_worker_exit_records_signal_and_active_function(self):
        import multiprocessing
        with tempfile.TemporaryDirectory() as raw:
            root = Path(raw)/'run'
            def child():
                self.run_fake_pipeline(root,-1,crash_at=1)
            process = multiprocessing.get_context('fork').Process(target=child)
            process.start();process.join(8)
            if process.is_alive():
                process.kill();process.join(2)
                self.fail('broken-pool diagnostic failed to terminate')
            self.assertEqual(process.exitcode,0)
            summary = json.loads((root/'pilot-summary.json').read_text())
            self.assertEqual(summary['decision'],'FAIL')
            self.assertEqual(summary['failure']['error_type'],'BrokenProcessPool')
            workers = summary['failure']['worker_pool']['workers']
            crashed = [row for row in workers if row.get('exit_code') == 97]
            self.assertEqual(len(crashed),1)
            self.assertEqual(crashed[0]['active_ordinal'],1)
            self.assertEqual(crashed[0]['function_id'],'f1')

    def test_unexpected_broker_failure_still_emits_terminal_failed_summary(self):
        with tempfile.TemporaryDirectory() as raw,patch.object(RemoteBroker,'run_windows',side_effect=RuntimeError('broken broker')):
            code,state,summary,reports = self.run_fake_pipeline(Path(raw)/'run',-1)
        self.assertEqual(code,2)
        self.assertEqual(summary['decision'],'FAIL')
        self.assertFalse(summary['predeclared_cohort_completed'])

    def test_worker_loss_survives_the_broker_and_preserves_the_failed_summary(self):
        from armport.sr_http_transport import WORKER_TEMPFAIL

        class OfflineClient(Client):
            def execute(self, *args, **kwargs):
                raise SystemExit(WORKER_TEMPFAIL)

        with tempfile.TemporaryDirectory() as raw:
            code, _, summary, _ = self.run_fake_pipeline(
                Path(raw) / "run", None, client=OfflineClient())
        self.assertEqual(code, WORKER_TEMPFAIL)
        self.assertEqual(summary["decision"], "FAIL")
        self.assertEqual(summary["stop_reason"], "worker_lost")
        self.assertFalse(summary["predeclared_cohort_completed"])

    def test_final_acknowledgment_failure_prevents_pass_after_all_functions_complete(self):
        class AckFailureClient(Client):
            capabilities = dict(function_transport=dict(result_recovery_lease_version=1))
            def finish_result_acknowledgements(self):
                raise InputError('final result lease rejected')
        with tempfile.TemporaryDirectory() as raw:
            code, state, summary, reports = self.run_fake_pipeline(
                Path(raw)/'run', None, client=AckFailureClient())
        self.assertEqual(code, 2)
        self.assertEqual(summary['decision'], 'FAIL')
        self.assertEqual(summary['functions_completed'], summary['functions_planned'])
        self.assertFalse(summary['predeclared_cohort_completed'])
        self.assertEqual(summary['failure']['stage'], 'result_recovery')
        self.assertIn('final result lease rejected', summary['failure']['message'])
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

"""Bounded SR-B3 function pipeline with isolated native state and one ARM broker.

Only the already validated frozen cohort may enter this scheduler. Success
records are merged in frozen order; any failed shard stops new work, never
creates an accepted subset, and prevents later campaign promotion.
"""
from __future__ import annotations

import copy
import json
import multiprocessing
import mmap
import os
import queue
import signal
import struct
import threading
import time
from concurrent.futures import FIRST_COMPLETED, ProcessPoolExecutor, ThreadPoolExecutor, wait
from pathlib import Path

from .errors import InputError
from .io import stable_digest, write_json, write_jsonl
from .sr_verify_fn import (SR_FUNCTION_MAX_BATCH_BYTES, SR_FUNCTION_MAX_OUTPUT_BYTES,
                           SR_FUNCTION_HTTP_OUTPUT_BYTES, parse_function_output, _OUTPUT_HEADER)


def available_memory_bytes() -> int:
    for line in Path('/proc/meminfo').read_text().splitlines():
        if line.startswith('MemAvailable:'):
            return int(line.split()[1]) * 1024
    return 0  # Unknown capacity never grants additional concurrency.


def function_capacity(requested: int, memory_bytes: int, *, cpus: int | None = None,
                      output_bytes: int = SR_FUNCTION_HTTP_OUTPUT_BYTES) -> int:
    if (requested < 1 or memory_bytes < 0 or type(output_bytes) is not int
        or not 96 <= output_bytes <= SR_FUNCTION_MAX_OUTPUT_BYTES):
        raise InputError('SR_FUNCTION_PIPELINE: invalid resource budget')
    # Inherited immutable indexes are shared, not charged once per RSS value.
    # Deltas now share validated immutable wire views, not millions of Python
    # tuples. Budget retained forward/reverse observations and native/transport
    # buffers conservatively while preserving the legacy minimum/headroom.
    private_bytes = max(256 * 1024**2, 16 * output_bytes)
    by_memory = max(1, (memory_bytes - 2 * 1024**3) // private_bytes)
    return min(requested, cpus or os.cpu_count() or 1, by_memory)


class RemoteProxy:
    def __init__(self, slot, requests, responses, stopped, capacity, arena):
        self.slot, self.requests, self.responses = slot, requests, responses
        self.stopped, self.max_concurrency = stopped, capacity
        self.arena = arena

    def execute(self, encoded, *, run_label, progress_callback=None, force_fresh=False):
        if not 0 < len(encoded) <= SR_FUNCTION_MAX_BATCH_BYTES:
            raise InputError('SR_FUNCTION_PIPELINE: shared batch exceeds its bound')
        offset = self.slot*SR_FUNCTION_MAX_BATCH_BYTES
        self.arena[offset:offset+len(encoded)] = encoded
        # Only a small atomic queue frame, never a multi-MiB feeder message.
        request = (self.slot, len(encoded), run_label, True) if force_fresh else (self.slot, len(encoded), run_label)
        while not self.stopped.is_set():
            try:
                self.requests.put(request, timeout=0.1)
                break
            except queue.Full:
                continue
        else:
            raise InputError('SR_FUNCTION_PIPELINE: stopped before remote submission')
        while not self.stopped.is_set():
            try:
                success, result = self.responses.get(timeout=0.1)
                if not success:
                    raise InputError(result)
                size,hit,seconds = result
                if type(size) is not int or not 0 < size <= SR_FUNCTION_MAX_BATCH_BYTES:
                    raise InputError('SR_FUNCTION_PIPELINE: invalid shared result extent')
                offset = self.slot*SR_FUNCTION_MAX_BATCH_BYTES
                result = (parse_function_output(self.arena[offset:offset+size]),hit,seconds)
                return result
            except queue.Empty:
                continue
        raise InputError('SR_FUNCTION_PIPELINE: stopped during remote recovery')


class CoverageInvocationWatchdog:
    """Parent-owned deadlines with exact in-flight input, no per-batch disk IO.

    Immutable pages are copied once per function. Later generator coordinates
    update only the ABI header. Native execution cannot mask this watchdog.
    """
    def __init__(self, mp, capacity):
        self.capacity = capacity
        self.arena = mmap.mmap(-1, capacity * SR_FUNCTION_MAX_BATCH_BYTES)
        self.metadata = mp.Array('d',capacity*3)
        self._keys = {}

    def begin(self, slot, ordinal, encoded):
        if not 128 <= len(encoded) <= SR_FUNCTION_MAX_BATCH_BYTES:
            raise InputError('SR_FUNCTION_PIPELINE: invalid coverage checkpoint extent')
        offset = slot * SR_FUNCTION_MAX_BATCH_BYTES
        with self.metadata.get_lock():
            key = (ordinal,id(encoded),len(encoded))
            if self._keys.get(slot) != key:
                self.arena[offset:offset+len(encoded)] = encoded
                self._keys[slot] = key
            else:
                self.arena[offset:offset+128] = encoded[:128]
            self.metadata[slot*3:slot*3+3] = (time.monotonic(),ordinal,len(encoded))

    def end(self, slot):
        with self.metadata.get_lock():
            self.metadata[slot*3] = 0

    def expired(self, timeout):
        now = time.monotonic()
        with self.metadata.get_lock():
            timed_out = [(self.metadata[slot*3],slot) for slot in range(self.capacity)
                         if self.metadata[slot*3] and now-self.metadata[slot*3] >= timeout]
            if not timed_out:
                return None
            began,slot = min(timed_out)
            ordinal,size = map(int,self.metadata[slot*3+1:slot*3+3])
            offset = slot*SR_FUNCTION_MAX_BATCH_BYTES
            return ordinal,self.arena[offset:offset+size],round(now-began,3)

    def close(self):
        self.arena.close()


class RemoteBroker:
    """Recover a whole device window before admitting another: retention-safe."""
    def __init__(self, client, requests, responses, stopped, capacity, arena=None):
        self.client, self.requests, self.responses = client, requests, responses
        self.stopped, self.capacity = stopped, capacity
        self.arena = arena
        self.rolling = (getattr(client,'allow_rolling',True) and
                        getattr(client,'capabilities',{}).get('function_transport',{}).get('result_recovery_lease_version') == 1)
        self.lock = threading.Lock()
        self.active = 0
        self.jobs = 0
        self.seconds = 0.0
        self.native_seconds = 0.0
        self.upload_seconds = 0.0
        self.recovery_seconds = 0.0
        self.worker_queue_seconds = 0.0
        self.worker_child_seconds = 0.0
        self.failure = None
        self.thread = threading.Thread(target=self.run, name='sr-b3-arm-broker')

    def snapshot(self):
        with self.lock:
            return dict(active=self.active, jobs=self.jobs, remote_job_seconds=self.seconds,
                        native_seconds=self.native_seconds,upload_seconds=self.upload_seconds,
                        recovery_seconds=self.recovery_seconds,worker_queue_seconds=self.worker_queue_seconds,
                        worker_child_seconds=self.worker_child_seconds)

    def execute(self, request):
        slot, encoded, label = request[:3]
        options = {'force_fresh': True} if len(request) == 4 and request[3] else {}
        if self.arena is not None:
            if type(encoded) is not int or not 0 < encoded <= SR_FUNCTION_MAX_BATCH_BYTES:
                raise InputError('SR_FUNCTION_PIPELINE: invalid shared batch extent')
            offset = slot*SR_FUNCTION_MAX_BATCH_BYTES
            encoded = self.arena[offset:offset+encoded]
        def timing(event):
            if event.get('phase') != 'complete':
                return
            with self.lock:
                self.upload_seconds += event.get('upload_seconds',0)
                self.recovery_seconds += event.get('recovery_seconds',0)
                self.worker_queue_seconds += (event.get('worker_queue_ms') or 0)/1000
                self.worker_child_seconds += (event.get('worker_child_ms') or 0)/1000
        if self.arena is None:
            return self.client.execute(encoded,run_label=label,progress_callback=timing,**options)
        return self.client.execute(encoded,run_label=label,progress_callback=timing,raw_result=True,**options)

    def run(self):
        try:
            if self.rolling:
                self.run_rolling()
            else:
                self.run_windows()
        except BaseException as exc:
            self.failure = f'{type(exc).__name__}: {exc}'
            self.stopped.set()
        finally:
            getattr(self.client,'close_idle_connections',lambda:None)()

    def deliver(self, request, future):
        slot = request[0]
        try:
            result = future.result()
            with self.lock:
                self.jobs += 1
                self.seconds += result[2]
                self.native_seconds += (_OUTPUT_HEADER.unpack_from(result[0])[16]
                    if self.arena is not None else result[0].elapsed_nanoseconds)/1e9
            if self.arena is not None:
                raw,hit,seconds = result
                if not isinstance(raw,bytes) or not 0 < len(raw) <= SR_FUNCTION_MAX_BATCH_BYTES:
                    raise InputError('SR_FUNCTION_PIPELINE: result exceeds shared bound')
                offset = slot*SR_FUNCTION_MAX_BATCH_BYTES
                self.arena[offset:offset+len(raw)] = raw
                result = (len(raw),hit,seconds)
            success = True
        except Exception as exc:
            success,result = False,f'{type(exc).__name__}: {exc}'
        with self.lock:
            self.active -= 1
        if not self.stopped.is_set():
            self.responses[slot].put((success,result))
        return success

    def run_rolling(self):
        """Refill each recovered slot; worker leases protect every slow result."""
        with ThreadPoolExecutor(max_workers=self.capacity) as executor:
            active = {}
            while not self.stopped.is_set():
                while len(active) < self.capacity:
                    try:
                        request = self.requests.get(timeout=0.1 if not active else 0.001)
                    except queue.Empty:
                        break
                    if request is None:
                        return
                    active[executor.submit(self.execute,request)] = request
                    with self.lock:
                        self.active += 1
                if not active:
                    continue
                done,_ = wait(active,timeout=0.01,return_when=FIRST_COMPLETED)
                for future in done:
                    request = active.pop(future)
                    if not self.deliver(request,future):
                        return  # Do not admit new jobs after the first rejection.

    def run_windows(self):
        with ThreadPoolExecutor(max_workers=self.capacity) as executor:
            while not self.stopped.is_set():
                try:
                    first = self.requests.get(timeout=0.1)
                except queue.Empty:
                    continue
                if first is None:
                    return
                window = [first]
                # Brief bounded collection fills slots without a function barrier.
                until = time.monotonic() + 0.02
                while len(window) < self.capacity:
                    try:
                        item = self.requests.get(timeout=max(0.0001, until-time.monotonic()))
                    except queue.Empty:
                        break
                    if item is None:
                        break
                    window.append(item)
                    if time.monotonic() >= until:
                        break
                if self.stopped.is_set():
                    break
                with self.lock:
                    self.active = len(window)
                futures = [executor.submit(self.execute, request) for request in window]
                # Reply only after *all* window jobs are recovered. A fast peer
                # cannot evict a slow peer's terminal result via subsequent jobs.
                replies = []
                for request, future in zip(window, futures, strict=True):
                    try:
                        result = future.result()
                        replies.append((request[0], True, result))
                        with self.lock:
                            self.jobs += 1
                            self.seconds += result[2]
                            self.native_seconds += (_OUTPUT_HEADER.unpack_from(result[0])[16]
                                if self.arena is not None else result[0].elapsed_nanoseconds) / 1e9
                    except Exception as exc:
                        replies.append((request[0], False, f'{type(exc).__name__}: {exc}'))
                    with self.lock:
                        self.active -= 1
                for slot, success, result in replies:
                    if success and self.arena is not None:
                        raw,hit,seconds = result
                        if not isinstance(raw,bytes) or not 0 < len(raw) <= SR_FUNCTION_MAX_BATCH_BYTES:
                            raise InputError('SR_FUNCTION_PIPELINE: result exceeds shared bound')
                        offset = slot*SR_FUNCTION_MAX_BATCH_BYTES
                        self.arena[offset:offset+len(raw)] = raw
                        result = (len(raw),hit,seconds)
                    self.responses[slot].put((success, result))


_run_pilot = None
_shard_args = None


def initialize_shard(run_pilot, args, context, requests, responses, stopped, next_slot, capacity, arena, worker_pids=None, watchdog=None):
    global _run_pilot, _shard_args
    _run_pilot, _shard_args = run_pilot, args
    # Cancelled producers must not wait for an undrained multi-megabyte pipe
    # after the broker stops. Normal successful work already waits for recovery.
    requests.cancel_join_thread()
    with next_slot.get_lock():
        slot = next_slot.value
        next_slot.value += 1
    if worker_pids is not None:
        worker_pids[slot] = os.getpid()
    inherited = dict(context)
    inherited['client'] = RemoteProxy(slot, requests, responses[slot], stopped, capacity,arena)
    if watchdog is not None:
        inherited['coverage_checkpoint'] = lambda ordinal,encoded:watchdog.begin(slot,ordinal,encoded)
        inherited['coverage_checkpoint_end'] = lambda:watchdog.end(slot)
    # The callable belongs to the actual driver module (__main__ for CLI).
    run_pilot.__globals__['_inherited_pilot_context'] = inherited


def execute_shard(ordinal):
    args = copy.copy(_shard_args)
    args.start, args.limit = ordinal, 1
    args.workers, args.function_workers, args.preparation_workers = 1, 1, 1
    args.no_remote_progress = True
    args.output_dir = _shard_args.output_dir / 'shards' / f'f{ordinal+1:05d}'
    state = dict(evidence=[], phase='setup')
    try:
        decision = 'PASS' if _run_pilot(args, state) == 0 else 'FAIL'
        summary = json.loads((args.output_dir/'pilot-summary.json').read_text())
        failure = summary.get('failure')
    except (Exception, SystemExit) as exc:
        decision = 'FAIL'
        failure = dict(stage=state.get('phase'), error_type=type(exc).__name__, message=str(exc))
        failure.update(state.get('target_failure') or {})
        summary = dict(decision='FAIL', scope='diagnostic_slice', failure=failure,
                       predeclared_cohort_completed=False, predeclared_pilot_completed=False)
        args.output_dir.mkdir(parents=True, exist_ok=True)
        write_json(args.output_dir/'pilot-summary.json', summary)
        write_jsonl(args.output_dir/'pilot-evidence.jsonl', state['evidence'])
    finally:
        for name in ('preparation_pool', 'remote_executor'):
            executor = state.get(name)
            if executor is not None:
                executor.shutdown(wait=True, cancel_futures=True)
    return dict(ordinal=ordinal, decision=decision, evidence=state['evidence'], failure=failure,
                stop_reason=summary.get('stop_reason','shard_exception'),
                cache_hits=summary.get('cache_hits',0),
                source_cache_hits=summary.get('source_cache_hits',0),
                validated_work_hits=summary.get('validated_work_hits',0),
                phase_timings=summary.get('phase_timings',{}),
                cache_storage=summary.get('cache_storage',{}))


def terminate_owned_workers(worker_pids):
    """Stop exact registered children, without executor-private APIs or PID races."""
    for pid in tuple(worker_pids):
        if pid <= 0 or pid == os.getpid():
            continue
        descriptor = None
        try:
            if hasattr(os, 'pidfd_open') and hasattr(signal, 'pidfd_send_signal'):
                descriptor = os.pidfd_open(pid)
            # A registered PID alone never authorizes terminating another
            # process. Check ownership after opening its stable kernel handle.
            fields = Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()
            if int(fields[1]) != os.getpid():
                continue
            if descriptor is not None:
                signal.pidfd_send_signal(descriptor, signal.SIGKILL)
            else:
                os.kill(pid, signal.SIGKILL)
        except (ProcessLookupError, FileNotFoundError):
            pass
        finally:
            if descriptor is not None:
                os.close(descriptor)


def run_function_pipeline(args, state, context, selected, remote_workers, *, run_pilot, report):
    from collections import deque
    # No idle parent control socket may leak into isolated function forks.
    getattr(context['client'],'close_idle_connections',lambda:None)()
    mp = multiprocessing.get_context('fork')
    if not selected:
        raise InputError('SR_FUNCTION_PIPELINE: empty cohort')
    output_bytes = getattr(args,'max_output_bytes',SR_FUNCTION_HTTP_OUTPUT_BYTES)
    capacity = min(len(selected), function_capacity(args.function_workers, available_memory_bytes(),
                                                   output_bytes=output_bytes))
    requests = mp.Queue(maxsize=remote_workers*2)
    responses = [mp.Queue(maxsize=1) for _ in range(capacity)]
    stopped = mp.Event()
    # Demand-zero anonymous shared pages: capacity is virtual, only each live
    # encoded batch consumes RAM. No disk artifacts or /dev/shm quota needed.
    arena = mmap.mmap(-1,capacity*SR_FUNCTION_MAX_BATCH_BYTES)
    broker = RemoteBroker(context['client'], requests, responses, stopped, remote_workers,arena)
    worker_pids = mp.Array('i', capacity)
    watchdog = CoverageInvocationWatchdog(mp,capacity)
    pool = ProcessPoolExecutor(max_workers=capacity, mp_context=mp,
        initializer=initialize_shard,
        initargs=(run_pilot,args,context,requests,responses,stopped,mp.Value('i',0),remote_workers,arena,worker_pids,watchdog))
    pending = deque(ordinal for ordinal,_ in selected)
    active = {}
    completed = {}
    evidence = state['evidence']
    first = selected[0][0]
    merge_next = first
    started = time.monotonic()
    last_report = 0.0
    failure = None
    stop_reason = 'completed'
    failed_ordinal = None
    try:
        # Fork every process before starting the broker's HTTP threads.
        while pending and len(active) < capacity:
            ordinal = pending.popleft()
            active[pool.submit(execute_shard,ordinal)] = ordinal
        broker.thread.start()
        while active:
            if broker.failure is not None:
                raise InputError(f'SR_FUNCTION_PIPELINE: broker failed: {broker.failure}')
            done,_ = wait(active,timeout=0.2,return_when=FIRST_COMPLETED)
            for future in sorted(done, key=active.__getitem__):
                ordinal = active.pop(future)
                try:
                    result = future.result()
                except Exception as exc:
                    result = dict(ordinal=ordinal, decision='FAIL', failure=dict(
                        stage='function_worker',error_type=type(exc).__name__,message=str(exc)))
                if result['decision'] != 'PASS':
                    failure = result.get('failure') or dict(stage='function_gate',reason=result.get('stop_reason'))
                    failed_ordinal = ordinal
                    stop_reason = result.get('stop_reason','function_worker_failed')
                    stopped.set()
                    break
                completed[ordinal] = result
                while merge_next in completed:
                    evidence.extend(completed[merge_next]['evidence'])
                    merge_next += 1
            if failure is not None:
                break
            expired = watchdog.expired(getattr(args,'coverage_call_timeout_seconds',300.0))
            if expired is not None:
                failed_ordinal,encoded,seconds = expired
                header = struct.unpack_from('<16I2Q12I',encoded)
                failure = dict(stage='coverage_target_watchdog',reason='NATIVE_CALL_DEADLINE',
                               elapsed_seconds=seconds,vector_seed=header[16],first_vector_index=header[17],
                               vector_count=header[12])
                root = args.output_dir/'shards'/f'f{failed_ordinal+1:05d}'
                root.mkdir(parents=True,exist_ok=True)
                (root/'failure-coverage-input.bin').write_bytes(encoded)
                write_json(root/'failure-coverage.json',failure)
                write_json(root/'pilot-summary.json',dict(decision='FAIL',scope='diagnostic_slice',failure=failure,
                    predeclared_cohort_completed=False,predeclared_pilot_completed=False))
                stop_reason = 'coverage_native_call_deadline'
                stopped.set()
                break
            allowance = function_capacity(capacity,available_memory_bytes(),output_bytes=output_bytes)
            while pending and len(active) < allowance:
                ordinal = pending.popleft()
                active[pool.submit(execute_shard,ordinal)] = ordinal
            now = time.monotonic()
            if now-last_report >= 1.0 or not active:
                state['function_ordinal'] = min(merge_next+1,state['cohort_size'])
                snapshot = broker.snapshot()
                report(f'pipeline local={len(active)}/{capacity} remote={snapshot["active"]}/{remote_workers}',
                       len(completed),len(selected),active_workers=snapshot['active'],
                       overall_completed=len(completed),overall_total=len(selected))
                last_report = now
    except Exception as exc:
        failure = failure or dict(stage='pipeline',error_type=type(exc).__name__,message=str(exc))
        stop_reason = 'pipeline_exception'
    finally:
        stopped.set()
        for future in active:
            future.cancel()
        if active or failure is not None or broker.failure is not None:
            # These isolated workers belong to this executor only. SIGKILL is
            # required: native signal handlers may mask ordinary termination.
            terminate_owned_workers(worker_pids)
            cancel = getattr(context['client'], 'cancel_pending_function_jobs', None)
            if cancel is not None:
                try:
                    state['shutdown_cancellation'] = cancel()
                except Exception as exc:
                    state['shutdown_cancellation'] = dict(cancel_error_type=type(exc).__name__)
        pool.shutdown(wait=True,cancel_futures=True)
        if broker.thread.ident is not None:
            broker.thread.join()
        for q in (requests,*responses):
            q.cancel_join_thread()
            q.close()
        arena.close()
        watchdog.close()
    for image in (*context['coverage_images'].values(),*context['product_images'].values()):
        image.restore()
    planned = len(selected)
    full = first == 0 and planned == state['cohort_size']
    passed = failure is None and len(evidence) == planned and not pending
    scope = 'frozen_pilot' if full and args.cohort_mode == 'pilot' else 'all_s_tier' if full else 'diagnostic_slice'
    if scope == 'all_s_tier':
        scope = context['plan_summary'].get('scope', scope)
    from .sr_ledger import verify_function_build_binding
    verify_function_build_binding(context)
    summary = dict(schema_version=1, decision='PASS' if passed else 'FAIL',scope=scope,
        predeclared_pilot_completed=passed and full and args.cohort_mode=='pilot',
        predeclared_cohort_completed=passed and full,
        plan_identity=context['plan_summary']['artifact_identity'],input_contract=context['input_contract'],
        functions_completed=len(evidence),functions_planned=planned,
        exact_pcs=sum(item['exact_pcs'] for item in evidence),
        vectors=sum(item['vectors'] for item in evidence),
        differential_differences=(sum(item['event_differences'] for item in evidence)
                                  + int((failure or {}).get('differences',0))),
        coverage_below_90_with_explicit_list=sum(item['coverage']['ratio']<0.9 for item in evidence),
        stop_reason=stop_reason,failure=failure,
        shutdown_cancellation=state.get('shutdown_cancellation',{}),
        stopped_at=None if failed_ordinal is None else context['pilot_records'][failed_ordinal]['function_id'],
        remote_workers=remote_workers,preparation_workers=1,function_workers=capacity,
        setup_seconds=state['setup_seconds'],elapsed_seconds=round(time.monotonic()-started,3),
        setup_timings=context.get('setup_timings',{}),
        preparation_cache_hits=context.get('preparation_cache_hits',0),
        cache_hits=sum(r.get('cache_hits',0) for r in completed.values()),
        source_cache_hits=sum(r.get('source_cache_hits',0) for r in completed.values()),
        validated_work_hits=sum(r.get('validated_work_hits',0) for r in completed.values()),
        cache_read_policy=getattr(args,'cache_read_policy','fresh'),
        cache_storage=context['work_cache'].snapshot() if 'work_cache' in context else None,
        http_operations=getattr(context['client'],'http_snapshot',lambda:{})(),
        artifact_identity=stable_digest({'evidence':evidence}),
        scheduling=dict(policy='bounded-function-pipeline-v1',local_workers=capacity,**broker.snapshot()))
    summary['scheduling']['mode'] = 'rolling' if broker.rolling else 'window'
    if context.get('ledger_build_binding') is not None:
        summary['ledger_build_binding'] = context['ledger_build_binding']
    if summary['cache_storage'] is not None:
        for metric in ('writes','skipped_writes','work_hits'):
            summary['cache_storage'][metric] += sum(r.get('cache_storage',{}).get(metric,0) for r in completed.values())
    from collections import Counter
    phase_timings = Counter()
    for row in completed.values():
        phase_timings.update(row.get('phase_timings',{}))
    summary['phase_timings'] = dict(phase_timings)
    write_jsonl(args.output_dir/'pilot-evidence.jsonl',evidence)
    write_json(args.output_dir/'pilot-summary.json',summary)
    state['function_ordinal'] = state['cohort_size'] if passed else (failed_ordinal+1 if failed_ordinal is not None else merge_next+1)
    report('complete' if passed else 'failed:pipeline',len(evidence),planned,
           overall_completed=len(evidence),overall_total=planned)
    print(f'sr-b3-pipeline={summary["decision"]} functions={len(evidence)}/{planned} '
          f'local_workers={capacity} remote_workers={remote_workers} reason={stop_reason}',flush=True)
    return 0 if passed else 2

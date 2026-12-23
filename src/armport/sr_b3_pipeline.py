"""Bounded SR-B3 function pipeline with isolated native state and one ARM broker.

Only the already validated frozen cohort may enter this scheduler. Success
records are merged in frozen order; any failed shard stops new work, never
creates an accepted subset, and prevents later campaign promotion.
"""
from __future__ import annotations

import copy
import faulthandler
import gc
import json
import multiprocessing
import mmap
import os
import queue
import signal
import shutil
import struct
import threading
import time
from concurrent.futures import FIRST_COMPLETED, ProcessPoolExecutor, ThreadPoolExecutor, wait
from contextlib import contextmanager
from pathlib import Path

from .errors import InputError
from .io import stable_digest, write_json, write_jsonl
from .sr_http_transport import WORKER_TEMPFAIL, is_worker_loss
from .sr_function_abi import _OUTPUT_HEADER
from .sr_verify_fn import (
    SR_FUNCTION_MAX_BATCH_BYTES, SR_FUNCTION_MAX_OUTPUT_BYTES, SR_FUNCTION_HTTP_OUTPUT_BYTES,
    RemoteAdmissionLimit, parse_function_output,
)
from .worker_process import exit_with_parent


def available_memory_bytes() -> int:
    available = 0  # Unknown capacity never grants additional concurrency.
    for line in Path('/proc/meminfo').read_text().splitlines():
        if line.startswith('MemAvailable:'):
            available = int(line.split()[1]) * 1024
    # /proc/meminfo shows the VM; the container's cgroup limit is what OOM-kills.
    cgroup = cgroup_memory()
    if cgroup is not None:
        available = min(available, max(0, cgroup[1] - cgroup[0]))
    return available


def private_dirty_bytes(pid: int | str = 'self') -> int:
    try:
        for line in Path(f'/proc/{pid}/smaps_rollup').read_text().splitlines():
            if line.startswith('Private_Dirty:'):
                return int(line.split()[1]) * 1024
    except OSError:
        pass
    return 0


def cgroup_memory() -> tuple[int, int] | None:
    """(current, limit) of this container's cgroup v2 memory, if bounded."""
    try:
        limit = Path('/sys/fs/cgroup/memory.max').read_text().strip()
        current = int(Path('/sys/fs/cgroup/memory.current').read_text())
        # Reclaimable page cache is not pressure (same accounting as docker stats).
        for line in Path('/sys/fs/cgroup/memory.stat').read_text().splitlines():
            if line.startswith('inactive_file '):
                current -= int(line.split()[1])
    except (OSError, ValueError):
        return None
    return None if limit == 'max' else (current, int(limit))


# Forked workers privately copy pages of the shared planning graph as they run
# (refcount writes), so their footprint grows until the pool is replaced.
# Recycle only when that growth is what is consuming the headroom.
POOL_RECYCLE_HEADROOM_BYTES = 1536 * 1024**2
POOL_RECYCLE_MIN_GROWTH_BYTES = 512 * 1024**2


def memory_headroom_low(headroom: int = POOL_RECYCLE_HEADROOM_BYTES) -> bool:
    cgroup = cgroup_memory()
    if cgroup is not None:
        return cgroup[1] - cgroup[0] < headroom
    return available_memory_bytes() < headroom


def function_capacity(requested: int, memory_bytes: int, *, cpus: int | None = None,
                      output_bytes: int = SR_FUNCTION_HTTP_OUTPUT_BYTES) -> int:
    if (requested < 1 or memory_bytes < 0 or type(output_bytes) is not int
        or not 96 <= output_bytes <= SR_FUNCTION_MAX_OUTPUT_BYTES):
        raise InputError('SR_FUNCTION_PIPELINE: invalid resource budget')
    # Inherited immutable indexes are shared, not charged once per RSS value.
    # Deltas now share validated immutable wire views, not millions of Python
    # tuples. Allow eight complete wire buffers for native output, retained
    # forward/reverse observations and transport copies. The old sixteen-copy
    # allowance predates shared immutable delta views and needlessly removed a
    # worker at the 64-MiB output limit. Keep the 2-GiB reserve and pool recycling.
    private_bytes = max(256 * 1024**2, 8 * output_bytes)
    by_memory = max(1, (memory_bytes - 2 * 1024**3) // private_bytes)
    return min(requested, cpus or os.cpu_count() or 1, by_memory)


@contextmanager
def shared_fork_heap(*, collect_transients=False):
    """Keep the immutable planning graph shared across function workers.

    A child collection otherwise dirties the inherited GC headers and copies
    that graph into every worker. Freeze before forking, not after the copy.
    The parent gets its original GC policy back; children collect new cycles.
    With collect_transients the permanent graph stays frozen for the pool's
    lifetime while newly allocated parent objects can still be collected.
    An existing caller-owned permanent generation is never unfrozen here.
    """
    enabled = gc.isenabled()
    owned_freeze = gc.get_freeze_count() == 0
    gc.disable()
    if owned_freeze:
        # Discard parser/ctypes cycles before freezing: unreachable setup
        # objects would otherwise become permanent in every child as well.
        gc.collect()
        gc.freeze()
    if collect_transients and enabled:
        gc.enable()
    try:
        yield
    finally:
        if owned_freeze:
            gc.unfreeze()
        if enabled:
            gc.enable()


class RemoteProxy:
    def __init__(self, slot, requests, responses, stopped, capacity, arena, *, fault_source_isas,
                 sequences=None):
        self.slot, self.requests, self.responses = slot, requests, responses
        self.stopped, self.max_concurrency = stopped, capacity
        self.arena = arena
        self.sequences, self.sequence = sequences, 0
        # Comparison is local to each shard. Preserve the validated immutable
        # source ownership index when replacing its HTTP client with this proxy.
        self.fault_source_isas = fault_source_isas

    def execute(self, encoded, *, run_label, progress_callback=None, force_fresh=False,
                recover_missing_job=False):
        if not 0 < len(encoded) <= SR_FUNCTION_MAX_BATCH_BYTES:
            raise InputError('SR_FUNCTION_PIPELINE: shared batch exceeds its bound')
        offset = self.slot*SR_FUNCTION_MAX_BATCH_BYTES
        if self.sequences is not None:
            with self.sequences.get_lock():
                sequence = self.sequences[self.slot]+1
                if sequence >= 2**64:
                    raise InputError('SR_FUNCTION_PIPELINE: invocation sequence exhausted')
                self.sequences[self.slot] = sequence
        else:
            sequence = self.sequence+1
        self.sequence = sequence
        self.arena[offset:offset+len(encoded)] = encoded
        # Only a small atomic queue frame, never a multi-MiB feeder message.
        request = (self.slot, len(encoded), run_label, bool(force_fresh),
                   bool(recover_missing_job), sequence)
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
                reply_sequence, success, result = self.responses.get(timeout=0.1)
                if reply_sequence != sequence:
                    raise InputError('SR_FUNCTION_PIPELINE: stale invocation response; STOP')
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

    def snapshot(self):
        """Report live native invocations without copying their input pages."""
        now = time.monotonic()
        with self.metadata.get_lock():
            started = [self.metadata[slot*3] for slot in range(self.capacity)
                       if self.metadata[slot*3]]
        return dict(active=len(started),
                    oldest_seconds=round(max(0.0, now-min(started)) if started else 0.0, 1))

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
    def __init__(self, client, requests, responses, stopped, capacity, arena=None, sequences=None):
        self.client, self.requests, self.responses = client, requests, responses
        self.stopped, self.capacity = stopped, capacity
        self.arena = arena
        self.sequences = sequences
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
        self.worker_lost = False
        # Worker memory pressure lowers this bound below capacity; it regrows
        # after successes. Scheduling only: results and identities are unchanged.
        enable = getattr(client, 'enable_remote_admission', None)
        admission = enable(capacity) if callable(enable) else None
        self.admission = admission if isinstance(admission, RemoteAdmissionLimit) else None
        self.thread = threading.Thread(target=self.run, name='sr-b3-arm-broker')

    def admission_limit(self):
        return self.capacity if self.admission is None else min(self.capacity, self.admission.current())

    def stop_for_fork(self):
        """Quiesce HTTP threads (idle pool only) so a new pool can be forked."""
        self.requests.put(None)
        self.thread.join()
        self.check_failure()
        self.thread = threading.Thread(target=self.run, name='sr-b3-arm-broker')

    def check_failure(self):
        if self.worker_lost:
            raise SystemExit(WORKER_TEMPFAIL)
        if self.failure is not None:
            raise InputError(f'SR_FUNCTION_PIPELINE: broker failed: {self.failure}')

    def record_failure(self, error):
        if self.failure is None:
            self.worker_lost = is_worker_loss(error)
            self.failure = f'{type(error).__name__}: {error}'
        self.stopped.set()

    def snapshot(self):
        with self.lock:
            return dict(active=self.active, jobs=self.jobs, remote_job_seconds=self.seconds,
                        native_seconds=self.native_seconds,upload_seconds=self.upload_seconds,
                        recovery_seconds=self.recovery_seconds,worker_queue_seconds=self.worker_queue_seconds,
                        worker_child_seconds=self.worker_child_seconds,
                        result_acknowledgements=getattr(self.client,
                            'result_acknowledgement_snapshot', lambda: {})(),
                        devices=getattr(self.client, 'device_snapshot', lambda: [])(),
                        remote_admission=(self.admission.snapshot() if self.admission is not None else {}))

    def execute(self, request):
        slot, encoded, label = request[:3]
        # Bind the sequence check and shared-memory snapshot atomically with
        # slot recycling. Release the lock before any network execution.
        with self.invocation_guard(request):
            if self.arena is not None:
                if type(encoded) is not int or not 0 < encoded <= SR_FUNCTION_MAX_BATCH_BYTES:
                    raise InputError('SR_FUNCTION_PIPELINE: invalid shared batch extent')
                offset = slot*SR_FUNCTION_MAX_BATCH_BYTES
                encoded = self.arena[offset:offset+encoded]
        options = {}
        if len(request) >= 4 and request[3]:
            options['force_fresh'] = True
        if len(request) >= 5 and request[4]:
            options['recover_missing_job'] = True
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

    @contextmanager
    def invocation_guard(self, request):
        if self.sequences is None:
            self.require_current_invocation(request)
            yield
        else:
            # multiprocessing.Array uses a recursive lock. Validation and the
            # associated read/write must precede the next sequence increment.
            with self.sequences.get_lock():
                self.require_current_invocation(request)
                yield

    def require_current_invocation(self, request):
        slot = request[0]
        if type(slot) is not int or not 0 <= slot < len(self.responses):
            raise InputError('SR_FUNCTION_PIPELINE: invalid invocation slot')
        if self.sequences is not None:
            if len(request) != 6 or type(request[5]) is not int or request[5] <= 0:
                raise InputError('SR_FUNCTION_PIPELINE: missing invocation sequence')
            with self.sequences.get_lock():
                if request[5] != self.sequences[slot]:
                    raise InputError('SR_FUNCTION_PIPELINE: stale invocation request/result; STOP')

    def reply(self, request, success, result):
        with self.invocation_guard(request):
            reply = (request[5], success, result) if len(request) == 6 else (success, result)
            # Exactly one reply belongs to an invocation. A leftover reply is
            # a protocol failure, never a reason to block the broker forever.
            self.responses[request[0]].put(reply, block=False)

    def run(self):
        try:
            if self.rolling:
                getattr(self.client, 'start_result_acknowledgements', lambda capacity: None)(self.capacity)
                self.run_rolling()
            else:
                self.run_windows()
        except BaseException as exc:
            self.record_failure(exc)
        finally:
            try:
                # No acknowledgment thread or unrecovered lease may survive
                # a successful campaign or the next worker-pool fork.
                getattr(self.client, 'finish_result_acknowledgements', lambda: None)()
            except BaseException as exc:
                self.record_failure(exc)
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
                with self.invocation_guard(request):
                    self.arena[offset:offset+len(raw)] = raw
                result = (len(raw),hit,seconds)
            success = True
        except Exception as exc:
            success,result = False,f'{type(exc).__name__}: {exc}'
        except SystemExit as exc:
            self.record_failure(exc)
            return False
        finally:
            with self.lock:
                self.active -= 1
        if not self.stopped.is_set():
            self.reply(request,success,result)
        return success

    def run_rolling(self):
        """Refill each recovered slot; worker leases protect every slow result."""
        with ThreadPoolExecutor(max_workers=self.capacity) as executor:
            active = {}
            while not self.stopped.is_set():
                getattr(self.client, 'check_result_acknowledgements', lambda: None)()
                while len(active) < self.admission_limit():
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
                while len(window) < self.admission_limit():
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
                        replies.append((request, True, result))
                        with self.lock:
                            self.jobs += 1
                            self.seconds += result[2]
                            self.native_seconds += (_OUTPUT_HEADER.unpack_from(result[0])[16]
                                if self.arena is not None else result[0].elapsed_nanoseconds) / 1e9
                    except Exception as exc:
                        replies.append((request, False, f'{type(exc).__name__}: {exc}'))
                    except SystemExit as exc:
                        self.record_failure(exc)
                        return
                    finally:
                        with self.lock:
                            self.active -= 1
                for request, success, result in replies:
                    slot = request[0]
                    if success and self.arena is not None:
                        self.require_current_invocation(request)
                        raw,hit,seconds = result
                        if not isinstance(raw,bytes) or not 0 < len(raw) <= SR_FUNCTION_MAX_BATCH_BYTES:
                            raise InputError('SR_FUNCTION_PIPELINE: result exceeds shared bound')
                        offset = slot*SR_FUNCTION_MAX_BATCH_BYTES
                        self.arena[offset:offset+len(raw)] = raw
                        result = (len(raw),hit,seconds)
                    self.reply(request, success, result)


_run_pilot = None
_shard_args = None
_shard_slot = None
_active_ordinals = None
_worker_phases = None
PHASES = ('idle', 'setup', 'construction', 'coverage', 'target-preparation',
          'source-forward', 'source-reverse', 'complete', 'other')
_PHASE_CODES = {name: i for i, name in enumerate(PHASES)}


class WorkerPhaseState(dict):
    """Publish phase transitions only; no per-vector queues or disk writes."""
    def __setitem__(self, key, value):
        if key == 'phase' and value != self.get(key) and _worker_phases is not None:
            _worker_phases[_shard_slot] = _PHASE_CODES.get(value, _PHASE_CODES['other'])
        super().__setitem__(key, value)


def initialize_shard(run_pilot, args, context, requests, responses, stopped, next_slot, capacity, arena, worker_pids=None, watchdog=None, active_ordinals=None, worker_phases=None, sequences=None):
    global _run_pilot, _shard_args, _shard_slot, _active_ordinals, _worker_phases
    # Native target crashes otherwise surface only as BrokenProcessPool. Emit
    # Python stacks for fatal signals to the existing worker log, and retain
    # the current frozen ordinal in shared memory for parent-side diagnosis.
    faulthandler.enable(all_threads=True)
    exit_with_parent()
    # The planning graph was frozen in the parent before fork. Freeze the few
    # initializer objects too, then retain GC for per-function temporary cycles.
    gc.freeze()
    gc.enable()
    _run_pilot, _shard_args = run_pilot, args
    # Cancelled producers must not wait for an undrained multi-megabyte pipe
    # after the broker stops. Normal successful work already waits for recovery.
    requests.cancel_join_thread()
    with next_slot.get_lock():
        slot = next_slot.value
        next_slot.value += 1
    _shard_slot, _active_ordinals = slot, active_ordinals
    _worker_phases = worker_phases
    if worker_pids is not None:
        worker_pids[slot] = os.getpid()
    inherited = dict(context)
    inherited['client'] = RemoteProxy(slot, requests, responses[slot], stopped, capacity,arena,
                                    fault_source_isas=context['client'].fault_source_isas,
                                    sequences=sequences)
    if watchdog is not None:
        inherited['coverage_checkpoint'] = lambda ordinal,encoded:watchdog.begin(slot,ordinal,encoded)
        inherited['coverage_checkpoint_end'] = lambda:watchdog.end(slot)
    # The callable belongs to the actual driver module (__main__ for CLI).
    run_pilot.__globals__['_inherited_pilot_context'] = inherited


def _execute_shard_body(ordinal):
    args = copy.copy(_shard_args)
    args.start, args.limit = ordinal, 1
    args.workers, args.function_workers, args.preparation_workers = 1, 1, 1
    args.no_remote_progress = True
    args.output_dir = _shard_args.output_dir / 'shards' / f'f{ordinal+1:05d}'
    state = WorkerPhaseState(evidence=[])
    state['phase'] = 'setup'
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
        if _worker_phases is not None:
            _worker_phases[_shard_slot] = 0
        for name in ('preparation_pool', 'remote_executor'):
            executor = state.get(name)
            if executor is not None:
                executor.shutdown(wait=True, cancel_futures=True)
    result = dict(ordinal=ordinal, decision=decision, evidence=state['evidence'], failure=failure,
                stop_reason=summary.get('stop_reason','shard_exception'),
                cache_hits=summary.get('cache_hits',0),
                source_cache_hits=summary.get('source_cache_hits',0),
                validated_work_hits=summary.get('validated_work_hits',0),
                phase_timings=summary.get('phase_timings',{}),
                cache_storage=summary.get('cache_storage',{}),
                worker_private_bytes=private_dirty_bytes(), worker_pid=os.getpid())
    if decision == 'PASS' and getattr(args, 'stage_checkpoint_cache', None) is not None:
        shutil.rmtree(args.output_dir, ignore_errors=True)
    return result


def execute_shard(ordinal):
    """Track the ordinal around the isolated function body, including signals."""
    slot, active = _shard_slot, _active_ordinals
    if active is not None and slot is not None:
        with active.get_lock():
            active[slot] = ordinal
    try:
        return _execute_shard_body(ordinal)
    finally:
        if active is not None and slot is not None:
            with active.get_lock():
                active[slot] = -1


def worker_pool_failure_snapshot(pool, worker_pids, active_ordinals, pilot_records):
    """Capture worker exit state before pool teardown erases the evidence."""
    active_by_pid = {}
    if active_ordinals is not None:
        with active_ordinals.get_lock():
            slots = list(active_ordinals[:])
        for pid, ordinal in zip(worker_pids, slots):
            if pid > 0 and ordinal >= 0:
                active_by_pid[pid] = ordinal
    # ProcessPoolExecutor has no public exit-code snapshot. Read this private
    # mapping only after a worker failure and before shutdown; scheduling and
    # worker ownership do not depend on it.
    processes = getattr(pool, '_processes', None) or {}
    rows = []
    for process in processes.values():
        pid, code = process.pid, process.exitcode
        row = dict(pid=pid, exit_code=code, active_ordinal=active_by_pid.get(pid))
        ordinal = row['active_ordinal']
        if ordinal is not None and 0 <= ordinal < len(pilot_records):
            row['function_id'] = pilot_records[ordinal].get('function_id')
            row['library'] = pilot_records[ordinal].get('library')
        if code is not None and code < 0:
            try:
                row['exit_signal'] = signal.Signals(-code).name
            except ValueError:
                row['exit_signal'] = str(-code)
        rows.append(row)
    return dict(workers=rows, observed=len(rows))


def stage_checkpoint_binding(args, context, selected):
    if getattr(args, 'stage_checkpoint_cache', None) is None:
        return None
    ordinals = [ordinal for ordinal, _ in selected]
    if ordinals != list(range(ordinals[0], ordinals[0] + len(ordinals))):
        raise InputError('SR_STAGE_CHECKPOINT: selected cohort is not contiguous')
    return dict(schema='sr-stage-checkpoint-binding-v1',
        environment=context['work_environment'],
        capability=context['capability_identity'],
        plan=context['plan_summary']['artifact_identity'],
        input_contract=context['input_contract'],
        cohort_mode=args.cohort_mode,
        execution_pass=args.execution_pass,
        first_ordinal=ordinals[0],
        functions=len(ordinals))


def carry_over_checkpoint(cache, binding, selected, context, carry_keys):
    """Restore the longest prefix checkpointed under an earlier verifier revision.

    carry_keys (configured per run) names input-contract keys added since the
    prefix was stored. A candidate must match the plan, cohort, pass and
    extent exactly; its code environment and worker capability may differ,
    and its input contract may differ only by carry_keys. Every restored
    function is checked against the current plan, rebound to the current
    contract and republished under the current binding so later restarts
    hit it directly.
    """
    import gzip
    current = binding['input_contract']
    shared = {key: value for key, value in current.items() if key not in carry_keys}
    if shared == current:
        return None

    def carried(contract):
        # A prefix may predate any subset of the carry keys, but a carry key
        # it does record must equal the current value, and it must lack one.
        return (isinstance(contract, dict) and contract != current
                and {key: value for key, value in contract.items() if key not in carry_keys} == shared
                and all(current.get(key) == value for key, value in contract.items() if key in carry_keys))
    fixed = ('schema', 'plan', 'cohort_mode', 'execution_pass', 'first_ordinal', 'functions')
    best = []
    for directory in sorted(cache.root.glob('*/*')):
        sample = next(iter(sorted(directory.glob('chunks/*.json.gz'))), None) or next(
            iter(sorted(directory.glob('*.json.gz'))), None)
        if sample is None:
            continue
        try:
            with gzip.open(sample, 'rb') as handle:
                legacy = json.loads(handle.read()).get('binding')
        except (OSError, EOFError, ValueError):
            continue
        if (not isinstance(legacy, dict) or not carried(legacy.get('input_contract'))
                or any(legacy.get(key) != binding[key] for key in fixed)):
            continue
        record = cache.load(legacy)
        evidence = validate_checkpoint_prefix(record, selected,
                                              {**context, 'input_contract': legacy['input_contract']})
        if len(evidence) > len(best):
            best = evidence
    if not best:
        return None
    rebound = [{**item, 'input_contract': binding['input_contract']} for item in best]
    cache.store_chunk(binding, 0, rebound)
    return dict(schema='sr-stage-checkpoint-v1', binding=binding, evidence=rebound,
                complete=len(rebound) == binding['functions'])


def validate_checkpoint_prefix(record, selected, context):
    if record is None:
        return []
    evidence = record['evidence']
    if len(evidence) > len(selected) or record.get('complete') and len(evidence) != len(selected):
        raise InputError('SR_STAGE_CHECKPOINT: prefix extent differs')
    from .sr_work_cache import validate_reusable_evidence
    for item, (_, planned) in zip(evidence, selected, strict=False):
        validate_reusable_evidence(item)
        library = str(planned.get('library', ''))
        function_id = str(planned.get('function_id', ''))
        candidate = context['candidates'].get((library, function_id))
        blocks = context['coverage_blocks'].get((library, function_id), ())
        if (candidate is None or not blocks
                or item.get('library') != library
                or item.get('function_id') != function_id
                or item.get('entry') != candidate.entry
                or item.get('exact_pcs') != candidate.exact_pcs
                or item.get('input_contract') != context['input_contract']
                or item.get('coverage', {}).get('total_blocks') != len(blocks)):
            raise InputError('SR_STAGE_CHECKPOINT: canonical prefix binding differs')
    return list(evidence)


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
    # Keep the parent's permanent generation frozen until every child exits.
    # Unfreezing after the first submit lets subsequent parent collections
    # dirty the entire shared graph, defeating copy-on-write even when the
    # children themselves retain the permanent generation correctly.
    with shared_fork_heap(collect_transients=True):
        return _run_function_pipeline(args,state,context,selected,remote_workers,
                                      run_pilot=run_pilot,report=report)


def _run_function_pipeline(args, state, context, selected, remote_workers, *, run_pilot, report):
    from collections import deque
    # No idle parent control socket may leak into isolated function forks.
    getattr(context['client'],'close_idle_connections',lambda:None)()
    mp = multiprocessing.get_context('fork')
    if not selected:
        raise InputError('SR_FUNCTION_PIPELINE: empty cohort')
    output_bytes = getattr(args,'max_output_bytes',SR_FUNCTION_HTTP_OUTPUT_BYTES)
    memory_available = available_memory_bytes()
    capacity = min(len(selected), function_capacity(args.function_workers, memory_available,
                                                   output_bytes=output_bytes))
    admission = dict(requested_workers=args.function_workers, admitted_workers=capacity,
        available_mib=memory_available//1024**2, output_mib=output_bytes//1024**2,
        private_mib=max(256, 8*output_bytes//1024**2), reserve_mib=2048)
    print('sr-function-admission requested=%d admitted=%d available_mib=%d '
          'private_mib=%d reserve_mib=2048' % (args.function_workers, capacity,
          admission['available_mib'], admission['private_mib']), flush=True)
    requests = mp.Queue(maxsize=remote_workers*2)
    responses = [mp.Queue(maxsize=1) for _ in range(capacity)]
    stopped = mp.Event()
    # Demand-zero anonymous shared pages: capacity is virtual, only each live
    # encoded batch consumes RAM. No disk artifacts or /dev/shm quota needed.
    arena = mmap.mmap(-1,capacity*SR_FUNCTION_MAX_BATCH_BYTES)
    sequences = mp.Array('Q', capacity)  # Retained across pool recycling; no ABA slot reuse.
    broker = RemoteBroker(context['client'], requests, responses, stopped, remote_workers,arena,sequences)
    worker_pids = mp.Array('i', capacity)
    active_ordinals = mp.Array('i', capacity)
    for slot in range(capacity):
        active_ordinals[slot] = -1
    watchdog = CoverageInvocationWatchdog(mp,capacity)
    worker_phases = mp.Array('i', capacity)
    checkpoint_cache = None
    checkpoint_binding = stage_checkpoint_binding(args, context, selected)
    checkpoint_record = None
    if checkpoint_binding is not None:
        report('checkpoint restore', 0, len(selected), overall_total=len(selected))
        from .sr_stage_checkpoint import StageCheckpointCache
        checkpoint_cache = StageCheckpointCache(args.stage_checkpoint_cache)
        checkpoint_record = checkpoint_cache.load(checkpoint_binding)
    carried = False
    carry_keys = frozenset(filter(None, (getattr(args, 'checkpoint_carry_over_keys', '') or '').split(',')))
    if checkpoint_cache is not None and checkpoint_record is None and carry_keys:
        checkpoint_record = carry_over_checkpoint(checkpoint_cache, checkpoint_binding, selected,
                                                  context, carry_keys)
        carried = checkpoint_record is not None
    resumed_evidence = validate_checkpoint_prefix(checkpoint_record, selected, context)
    resumed = len(resumed_evidence)
    checkpoint_lookup = dict(enabled=checkpoint_cache is not None,
        decision='HIT' if checkpoint_record is not None else 'MISS' if checkpoint_cache is not None else 'DISABLED',
        reason=('carried_over_prefix' if carried else 'exact_binding' if checkpoint_record is not None
                else 'no_matching_binding'),
        restored_functions=resumed, functions_planned=len(selected),
        next_function_ordinal=selected[0][0]+resumed+1 if resumed < len(selected) else None,
        execution_pass=getattr(args, 'execution_pass', None))
    write_json(args.output_dir/'stage-checkpoint-lookup.json', checkpoint_lookup)
    print('sr-stage-checkpoint decision=%s restored=%d/%d reason=%s' % (
        checkpoint_lookup['decision'], resumed, len(selected), checkpoint_lookup['reason']), flush=True)
    def new_pool():
        for slot in range(capacity):
            worker_pids[slot] = 0
            active_ordinals[slot] = -1
            worker_phases[slot] = 0
        return ProcessPoolExecutor(max_workers=capacity, mp_context=mp,
            initializer=initialize_shard,
            initargs=(run_pilot,args,context,requests,responses,stopped,mp.Value('i',0),remote_workers,arena,worker_pids,watchdog,active_ordinals,worker_phases,sequences))
    pool = new_pool()
    recycling = False
    pool_recycles = 0
    worker_private = {}  # pid -> (first reported, latest reported) private dirty bytes
    pending = deque(ordinal for ordinal,_ in selected[resumed:])
    active = {}
    completed = {}
    phase_totals = {}
    result_totals = dict(cache_hits=0, source_cache_hits=0, validated_work_hits=0,
                         writes=0, skipped_writes=0, work_hits=0)
    evidence = state['evidence']
    evidence.extend(resumed_evidence)
    first = selected[0][0]
    merge_next = first + resumed
    started = time.monotonic()
    state['execution_started_at'] = started
    state['restored_functions'] = resumed
    last_report = 0.0
    failure = None
    worker_lost = False
    stop_reason = 'completed'
    failed_ordinal = None
    previous_handlers = {}
    terminal_checkpoint_publication = None
    checkpoint_saved = resumed
    checkpoint_boundary = resumed * 10 // len(selected) + 1
    checkpoint_progress = dict(interval_percent=10, saved_functions=resumed,
                               publications=0, budget_skips=0)
    def save_checkpoint_tail():
        nonlocal checkpoint_saved
        # Retain the canonical completed prefix using only its new suffix.
        # Prior chunks and legacy terminal checkpoints already own the rest.
        if checkpoint_saved == len(evidence):
            return 'exists'
        publication = checkpoint_cache.store_chunk(
            checkpoint_binding, checkpoint_saved, evidence[checkpoint_saved:])
        if publication != 'budget':
            checkpoint_saved = len(evidence)
            checkpoint_progress['saved_functions'] = checkpoint_saved
            checkpoint_progress['publications'] += publication == 'stored'
        else:
            checkpoint_progress['budget_skips'] += 1
        return publication
    if checkpoint_cache is not None and threading.current_thread() is threading.main_thread():
        def checkpoint_signal(signum, _frame):
            raise InputError('SR_FUNCTION_PIPELINE: interrupted by signal %d' % signum)
        for signum in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
            previous_handlers[signum] = signal.signal(signum, checkpoint_signal)
    try:
        # Fork every process before starting the broker's HTTP threads.
        with shared_fork_heap():
            while pending and len(active) < capacity:
                ordinal = pending.popleft()
                active[pool.submit(execute_shard,ordinal)] = ordinal
        broker.thread.start()
        while active:
            broker.check_failure()
            done,_ = wait(active,timeout=0.2,return_when=FIRST_COMPLETED)
            broker.check_failure()
            for future in sorted(done, key=active.__getitem__):
                ordinal = active.pop(future)
                try:
                    result = future.result()
                except Exception as exc:
                    worker_failure = dict(stage='function_worker',error_type=type(exc).__name__,
                                           message=str(exc))
                    if type(exc).__name__ == 'BrokenProcessPool':
                        worker_failure['worker_pool'] = worker_pool_failure_snapshot(
                            pool, worker_pids, active_ordinals, context['pilot_records'])
                    result = dict(ordinal=ordinal, decision='FAIL', failure=worker_failure)
                if result['decision'] != 'PASS':
                    failure = result.get('failure') or dict(stage='function_gate',reason=result.get('stop_reason'))
                    failed_ordinal = ordinal
                    stop_reason = result.get('stop_reason','function_worker_failed')
                    stopped.set()
                    break
                completed[ordinal] = result
                if result.get('worker_pid'):
                    first_private = worker_private.get(result['worker_pid'], (result['worker_private_bytes'],))[0]
                    worker_private[result['worker_pid']] = (first_private, result['worker_private_bytes'])
                for name, seconds in result.get('phase_timings', {}).items():
                    phase_totals[name] = phase_totals.get(name, 0.0) + seconds
                for name in ('cache_hits', 'source_cache_hits', 'validated_work_hits'):
                    result_totals[name] += result.get(name, 0)
                for name in ('writes', 'skipped_writes', 'work_hits'):
                    result_totals[name] += result.get('cache_storage', {}).get(name, 0)
                while merge_next in completed:
                    evidence.extend(completed.pop(merge_next)['evidence'])
                    merge_next += 1
            if failure is not None:
                break
            expired = watchdog.expired(getattr(args,'coverage_call_timeout_seconds',300.0))
            if expired is not None:
                failed_ordinal,encoded,seconds = expired
                header = struct.unpack_from('<16I2Q12I',encoded)
                failure = dict(stage='coverage_target_watchdog',reason='NATIVE_CALL_DEADLINE',
                               elapsed_seconds=seconds,vector_seed=header[16],first_vector_index=header[17],
                               vector_count=header[12],input_profile_id=header[4],
                               deadline_seconds=getattr(args,'coverage_call_timeout_seconds',300.0))
                root = args.output_dir/'shards'/f'f{failed_ordinal+1:05d}'
                root.mkdir(parents=True,exist_ok=True)
                (root/'failure-coverage-input.bin').write_bytes(encoded)
                write_json(root/'failure-coverage.json',failure)
                write_json(root/'pilot-summary.json',dict(decision='FAIL',scope='diagnostic_slice',failure=failure,
                    predeclared_cohort_completed=False,predeclared_pilot_completed=False))
                stop_reason = 'coverage_native_call_deadline'
                stopped.set()
                break
            # Persist only whole, canonically ordered, forward/reverse checked
            # functions. Each 10% chunk is compressed once; previous bytes and
            # legacy terminal prefixes are immutable and remain readable.
            while (checkpoint_cache is not None and checkpoint_boundary <= 10
                   and len(evidence) * 10 >= len(selected) * checkpoint_boundary):
                boundary_end = (len(selected) * checkpoint_boundary + 9) // 10
                if boundary_end > checkpoint_saved:
                    from .sr_ledger import verify_function_build_binding
                    verify_function_build_binding(context)
                    publication = checkpoint_cache.store_chunk(
                        checkpoint_binding, checkpoint_saved,
                        evidence[checkpoint_saved:boundary_end])
                    if publication == 'budget':
                        checkpoint_progress['budget_skips'] += 1
                        checkpoint_boundary = 11  # Do not retry a full quota every scheduler tick.
                        break
                    checkpoint_saved = boundary_end
                    checkpoint_progress['saved_functions'] = checkpoint_saved
                    checkpoint_progress['publications'] += publication == 'stored'
                checkpoint_boundary += 1
            if (pending and not recycling and memory_headroom_low() and
                    sum(latest-first for first,latest in worker_private.values())
                    >= POOL_RECYCLE_MIN_GROWTH_BYTES):
                recycling = True  # Drain, then replace workers with fresh forks.
            if recycling and not active:
                broker.stop_for_fork()
                pool.shutdown(wait=True)
                getattr(context['client'],'close_idle_connections',lambda:None)()
                pool = new_pool()
                worker_private.clear()
                with shared_fork_heap():
                    while pending and len(active) < capacity:
                        ordinal = pending.popleft()
                        active[pool.submit(execute_shard,ordinal)] = ordinal
                broker.thread.start()
                recycling = False
                pool_recycles += 1
                print('sr-b3-pool-recycle count=%d next_function=%d' % (
                    pool_recycles, min(active.values(), default=-1)+1), flush=True)
            # Live workers are already charged in the cgroup; re-deriving the
            # count from current free memory would charge them twice.
            allowance = 0 if recycling else capacity
            while pending and len(active) < allowance:
                ordinal = pending.popleft()
                active[pool.submit(execute_shard,ordinal)] = ordinal
            now = time.monotonic()
            if now-last_report >= 1.0 or not active:
                state['function_ordinal'] = min(merge_next+1,state['cohort_size'])
                snapshot = broker.snapshot()
                native = watchdog.snapshot()
                deadline = getattr(args,'coverage_call_timeout_seconds',300.0)
                jobs = max(1, snapshot['jobs'])
                with worker_phases.get_lock():
                    phase_values = worker_phases[:]
                phases = {name: phase_values.count(code) for code, name in enumerate(PHASES)
                          if code and code in phase_values}
                # Small live counters expose transfer vs. execution stalls
                # before the final summary. No result bytes or identities.
                write_json(args.output_dir/'pipeline-progress.json', dict(
                    elapsed_seconds=round(now-started, 3),
                    functions_completed=merge_next-first, functions_planned=len(selected),
                    functions_merged=merge_next-first, local_native=native,
                    phase='execution', execution_pass=getattr(args, 'execution_pass', None),
                    worker_phases=phases,
                    resource_admission=admission,
                    stage_checkpoint=checkpoint_lookup,
                    checkpoint_progress=checkpoint_progress,
                    scheduling=snapshot, phase_timings=phase_totals,
                    artifact_routing=getattr(context['client'], 'artifact_snapshot', lambda: {})(),
                    http_operations=getattr(context['client'], 'http_snapshot', lambda: {})()))
                phase_label = ', '.join('%s=%d' % (name, count) for name, count in phases.items()) or 'merge'
                report(f'execution · {phase_label}; local={len(active)}/{capacity} native={native["active"]} '
                       f'oldest-native={native["oldest_seconds"]:.1f}/{deadline:g}s '
                       f'remote={snapshot["active"]}/{remote_workers} '
                       f'upload/job={snapshot["upload_seconds"]/jobs:.2f}s '
                       f'exec/job={snapshot["worker_child_seconds"]/jobs:.2f}s '
                       f'checkpoint-reused={resumed}/{len(selected)}',
                       merge_next-first,len(selected),active_workers=len(active),
                       reported_capacity=capacity,
                       overall_completed=merge_next-first,overall_total=len(selected))
                last_report = now
    except (Exception, SystemExit) as exc:
        worker_lost = is_worker_loss(exc)
        if isinstance(exc, SystemExit) and not worker_lost:
            raise
        failure = failure or dict(stage='pipeline',error_type=type(exc).__name__,message=str(exc))
        stop_reason = 'worker_lost' if worker_lost else 'pipeline_exception'
    finally:
        for signum, handler in previous_handlers.items():
            signal.signal(signum, handler)
        stopped.set()
        for future in active:
            future.cancel()
        if checkpoint_cache is not None and evidence and (failure is not None or broker.failure is not None):
            # Persist the complete validated prefix at the failure boundary,
            # before teardown/network cancellation can block or fail. This is
            # a terminal write, never a periodic or partial-function success.
            try:
                from .sr_ledger import verify_function_build_binding
                verify_function_build_binding(context)
                terminal_checkpoint_publication = save_checkpoint_tail()
            except Exception as error:
                state['stage_checkpoint_error'] = type(error).__name__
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
    if broker.failure is not None and failure is None:
        failure = dict(stage='result_recovery', message=broker.failure)
        worker_lost = broker.worker_lost
        stop_reason = 'worker_lost' if worker_lost else 'broker_failed'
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
        unknown_store_memory_comparisons=sum(item.get('unknown_store_memory_comparisons',0) for item in evidence),
        differential_differences=(sum(item['event_differences'] for item in evidence)
                                  + int((failure or {}).get('differences',0))),
        functions_with_uncovered_blocks=sum(bool(item['coverage']['uncovered_blocks']) for item in evidence),
        masked_only_differences=sum(item['masked_only_differences'] for item in evidence),
        stop_reason=stop_reason,failure=failure,
        shutdown_cancellation=state.get('shutdown_cancellation',{}),
        stopped_at=None if failed_ordinal is None else context['pilot_records'][failed_ordinal]['function_id'],
        remote_workers=remote_workers,preparation_workers=1,function_workers=capacity,
        resource_admission=admission,
        setup_seconds=state['setup_seconds'],elapsed_seconds=round(time.monotonic()-started,3),
        setup_timings=context.get('setup_timings',{}),
        initialization_cache=context.get('initialization_cache',{}),
        preparation_cache_hits=context.get('preparation_cache_hits',0),
        cache_hits=result_totals['cache_hits'],
        source_cache_hits=result_totals['source_cache_hits'],
        validated_work_hits=result_totals['validated_work_hits'],
        cache_read_policy=getattr(args,'cache_read_policy','fresh'),
        cache_storage=context['work_cache'].snapshot() if 'work_cache' in context else None,
        stage_checkpoint_hits=resumed,
        stage_checkpoint_lookup=checkpoint_lookup,
        checkpoint_progress=checkpoint_progress,
        stage_checkpoint_policy=('identity-bound-terminal-prefix-v1'
                                 if checkpoint_cache is not None else 'disabled'),
        http_operations=getattr(context['client'],'http_snapshot',lambda:{})(),
        artifact_identity=stable_digest({'evidence':evidence}),
        scheduling=dict(policy='bounded-function-pipeline-v1',local_workers=capacity,
                        pool_recycles=pool_recycles,**broker.snapshot()))
    summary['scheduling']['mode'] = 'rolling' if broker.rolling else 'window'
    if context.get('ledger_build_binding') is not None:
        summary['ledger_build_binding'] = context['ledger_build_binding']
    if summary['cache_storage'] is not None:
        for metric in ('writes','skipped_writes','work_hits'):
            summary['cache_storage'][metric] += result_totals[metric]
    summary['phase_timings'] = phase_totals
    summary['artifact_routing'] = getattr(context['client'], 'artifact_snapshot', lambda: {})()
    if checkpoint_cache is not None and evidence:
        summary['stage_checkpoint_publication'] = (terminal_checkpoint_publication
            if terminal_checkpoint_publication is not None else save_checkpoint_tail())
        summary['stage_checkpoint_storage'] = checkpoint_cache.snapshot()
    write_jsonl(args.output_dir/'pilot-evidence.jsonl',evidence)
    write_json(args.output_dir/'pilot-summary.json',summary)
    state['function_ordinal'] = state['cohort_size'] if passed else (failed_ordinal+1 if failed_ordinal is not None else merge_next+1)
    report('complete' if passed else 'failed:pipeline',len(evidence),planned,
           overall_completed=len(evidence),overall_total=planned)
    print(f'sr-b3-pipeline={summary["decision"]} functions={len(evidence)}/{planned} '
          f'local_workers={capacity} remote_workers={remote_workers} reason={stop_reason}',flush=True)
    return WORKER_TEMPFAIL if worker_lost else 0 if passed else 2

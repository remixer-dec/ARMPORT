"""Internal engine ownership, page tracking and noncanonical measurements."""
from __future__ import annotations

from collections import Counter
from contextlib import contextmanager
from contextvars import ContextVar
from functools import wraps
import gc
import os
import platform
from pathlib import Path
import time

PAGE_SIZE = 4096
_active_measurements = ContextVar("unicorn_measurements", default=None)


def _measured(name, *, byte_result=False):
    def decorate(method):
        @wraps(method)
        def run(*args, **kwargs):
            measurements = _active_measurements.get()
            if measurements is None:
                return method(*args, **kwargs)
            with measurements.phase(name):
                result = method(*args, **kwargs)
            if byte_result:
                measurements.counts[name + "_bytes"] += len(result)
            return result
        return run
    return decorate


class UnicornMeasurements:
    """Aggregate diagnostics; no artifact identities or case labels are retained."""

    def __init__(self):
        self.counts = Counter()
        self.seconds = Counter()
        self.rss_samples = 0
        self.rss_min = None
        self.rss_max = None

    def sample_rss(self):
        try:
            resident = int(Path("/proc/self/statm").read_text().split()[1]) * os.sysconf("SC_PAGE_SIZE") // 1024
        except (OSError, ValueError, IndexError):
            return
        self.rss_samples += 1
        self.rss_min = resident if self.rss_min is None else min(self.rss_min, resident)
        self.rss_max = resident if self.rss_max is None else max(self.rss_max, resident)

    @contextmanager
    def phase(self, name):
        start = time.perf_counter()
        self.counts[name + "_calls"] += 1
        try:
            yield
        finally:
            self.seconds[name] += time.perf_counter() - start

    def collect(self):
        with self.phase("gc"):
            gc.collect()

    def as_record(self):
        import unicorn
        try:
            import resource
        except ImportError:
            resource = None
        self.sample_rss()
        host_limits = {}
        for name in ("memory.max", "cpu.max"):
            try:
                host_limits[name] = (Path("/sys/fs/cgroup") / name).read_text().strip()
            except OSError:
                pass
        return {
            "python_version": platform.python_version(),
            "unicorn_version": unicorn.__version__,
            "worker_count": 1,
            "address_space_limit_bytes": (list(resource.getrlimit(resource.RLIMIT_AS)) if resource else None),
            "cgroup_limits": host_limits,
            "timing_semantics": "inclusive nested wall seconds; callbacks included in emulation",
            "counts": dict(sorted(self.counts.items())),
            "seconds": dict(sorted(self.seconds.items())),
            "execution_outside_emulation_seconds": max(
                0.0, self.seconds["run_arm"] + self.seconds["run_cache"] - self.seconds["emulation"],
            ),
            "peak_rss_kib": (resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
                             // (1024 if platform.system() == "Darwin" else 1) if resource else None),
            "resident_rss_samples": self.rss_samples,
            "resident_rss_min_kib": self.rss_min,
            "resident_rss_max_kib": self.rss_max,
        }


def _pages(start, size):
    return range(start // PAGE_SIZE, (start + size + PAGE_SIZE - 1) // PAGE_SIZE)


class _OwnedEngine:
    """Keep hooks scoped and retain full logical bytes behind dirty-page reads.

    All callbacks receive this owner so host writes made inside callbacks are
    tracked too. Unknown baselines always fall back to complete reads/writes.
    """

    def __init__(self, engine, measurements):
        self.raw = engine
        self.measurements = measurements
        self.hooks = set()
        self.dirty_pages = set()
        self.baselines = {}
        self.logical_baselines = {}
        self.page_permissions = {}
        measurements.counts["engines_created"] += 1

    def __getattr__(self, name):
        return getattr(self.raw, name)

    def mark_write(self, address, size):
        self.dirty_pages.update(_pages(address, size))

    def mem_write(self, address, data):
        # Mark before dispatch: an exception may follow a partial native write.
        self.mark_write(address, len(data))
        self.measurements.counts["host_write_bytes"] += len(data)
        return self.raw.mem_write(address, data)

    def _forget_permissions(self, address, size):
        for page in _pages(address, size):
            self.page_permissions.pop(page, None)

    def mem_map(self, address, size, perms=7):
        self.measurements.counts["mapped_bytes"] += size
        self._forget_permissions(address, size)
        result = self.raw.mem_map(address, size, perms)
        self.page_permissions.update((page, perms) for page in _pages(address, size))
        return result

    def mem_protect(self, address, size, perms):
        # Forget first: a native failure may have changed only part of a range.
        self._forget_permissions(address, size)
        result = self.raw.mem_protect(address, size, perms)
        self.page_permissions.update((page, perms) for page in _pages(address, size))
        self.measurements.counts["protection_calls"] += 1
        return result

    def mem_unmap(self, address, size):
        self._forget_permissions(address, size)
        return self.raw.mem_unmap(address, size)

    def restore_permissions(self, address, size, perms):
        # Only elide a valid, fully known no-op. Unknown mappings and invalid
        # requests still reach Unicorn and retain its validation/failure rules.
        if (address >= 0 and size > 0 and address % PAGE_SIZE == 0
                and size % PAGE_SIZE == 0
                and all(self.page_permissions.get(page) == perms
                        for page in _pages(address, size))):
            return
        self.mem_protect(address, size, perms)

    def mem_read(self, address, size):
        self.measurements.counts["readback_bytes"] += size
        return self.raw.mem_read(address, size)

    def hook_add(self, kind, callback, *args, **kwargs):
        def dispatch(_raw, *callback_args):
            return callback(self, *callback_args)
        handle = self.raw.hook_add(kind, dispatch, *args, **kwargs)
        self.hooks.add(handle)
        return handle

    def hook_del(self, handle):
        result = self.raw.hook_del(handle)
        self.hooks.discard(handle)
        return result

    def clear_hooks(self):
        first_error = None
        for handle in tuple(self.hooks):
            try:
                self.hook_del(handle)
            except BaseException as error:
                first_error = first_error or error
        if first_error is not None:
            raise first_error


    def emu_start(self, *args, **kwargs):
        with self.measurements.phase("emulation"):
            return self.raw.emu_start(*args, **kwargs)

    def logical_read(self, start, base):
        pages = [page for page in _pages(start, len(base)) if page in self.dirty_pages]
        self.measurements.counts["logical_read_bytes"] += len(base)
        if not pages:
            return base
        result = bytearray(base)
        self.measurements.counts["logical_copy_bytes"] += 2 * len(base)
        for page in pages:
            left, right = max(start, page * PAGE_SIZE), min(start + len(base), (page + 1) * PAGE_SIZE)
            result[left - start:right - start] = self.mem_read(left, right - left)
        return bytes(result)

    def restore(self, start, data):
        previous = self.baselines.get(start)
        for page in _pages(start, len(data)):
            left, right = max(start, page * PAGE_SIZE), min(start + len(data), (page + 1) * PAGE_SIZE)
            lo, hi = left - start, right - start
            if (previous is None or len(previous) != len(data)
                    or page in self.dirty_pages or previous[lo:hi] != data[lo:hi]):
                self.mem_write(left, data[lo:hi])
        self.baselines[start] = data


def _engine_attempt(method):
    """Release every hook, including partial setup, and discard failed engines."""
    @wraps(method)
    def run(self, *args, **kwargs):
        active = []
        self._attempt_engines = active
        try:
            with self.measurements.phase(method.__name__):
                result = method(self, *args, **kwargs)
            for engine in active:
                engine.clear_hooks()
            self.measurements.counts[method.__name__ + "_instructions"] += getattr(result, "instruction_count", 0)
            return result
        except BaseException:
            for engine in active:
                try:
                    engine.clear_hooks()
                except BaseException:
                    pass
            self.reset_unit_execution_state()
            raise
        finally:
            self._attempt_engines = None
    return run


def _campaign_resources(method):
    @wraps(method)
    def run(*args, **kwargs):
        runner = kwargs["runner"]
        token = _active_measurements.set(runner.measurements)
        try:
            with runner.measurements.phase("campaign"):
                return method(*args, **kwargs)
        finally:
            try:
                runner.reset_unit_execution_state()
                runner.measurements.collect()
            finally:
                _active_measurements.reset(token)
    return run

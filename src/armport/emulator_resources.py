"""Internal engine ownership, page tracking and noncanonical measurements."""
from __future__ import annotations

from collections import Counter
from bisect import bisect_right
from contextlib import contextmanager
from contextvars import ContextVar
from functools import wraps
import gc
import os
import platform
from dataclasses import dataclass
from pathlib import Path
import time

PAGE_SIZE = 4096
_active_measurements = ContextVar("unicorn_measurements", default=None)


@dataclass(frozen=True, slots=True)
class ExecutionPageGeometry:
    """Separate host, backend, guest, and software tracking granules."""

    host_page_size: int
    mapping_granule: int = PAGE_SIZE
    guest_page_size: int = PAGE_SIZE
    tracking_granule: int = PAGE_SIZE

    def __post_init__(self):
        for name in (
            "host_page_size",
            "mapping_granule",
            "guest_page_size",
            "tracking_granule",
        ):
            value = getattr(self, name)
            if (
                type(value) is not int
                or value <= 0
                or value & (value - 1)
                or value > 1024 * 1024
            ):
                raise ValueError(f"{name} must be a positive power-of-two size")

    @classmethod
    def from_runtime(cls, *, mapping_granule: int = PAGE_SIZE):
        try:
            host_page_size = int(os.sysconf("SC_PAGE_SIZE"))
        except (OSError, ValueError, TypeError, AttributeError) as error:
            raise ValueError("host page size is unavailable") from error
        return cls(host_page_size=host_page_size, mapping_granule=mapping_granule)

    def as_record(self) -> dict[str, int]:
        return {
            "host_page_size": self.host_page_size,
            "mapping_granule": self.mapping_granule,
            "guest_page_size": self.guest_page_size,
            "tracking_granule": self.tracking_granule,
        }


@dataclass(frozen=True, slots=True)
class CheckedMemoryInterval:
    logical_start: int
    logical_end: int
    mapping_start: int
    mapping_end: int

    @property
    def logical_length(self) -> int:
        return self.logical_end - self.logical_start


@dataclass(frozen=True, slots=True)
class LogicalGuestMemoryIndex:
    """Immutable guest-page permissions, independent of host page rounding.

    Contiguous pages with identical permissions form one interval.  Gaps stay
    absent, even when they share an OS page with a mapped guest interval.
    """

    page_size: int
    intervals: tuple[tuple[int, int, int], ...]
    starts: tuple[int, ...]

    @classmethod
    def from_pages(
        cls, page_permissions: dict[int, int], *, page_size: int
    ) -> "LogicalGuestMemoryIndex":
        if (
            type(page_size) is not int
            or page_size <= 0
            or page_size & (page_size - 1)
        ):
            raise ValueError("guest page size must be a positive power of two")
        intervals: list[tuple[int, int, int]] = []
        for start, permissions in sorted(page_permissions.items()):
            if (
                type(start) is not int
                or start < 0
                or start % page_size
                or start > 0x1_0000_0000 - page_size
                or type(permissions) is not int
                or permissions < 0
                or permissions > 7
            ):
                raise ValueError("invalid guest page or permissions")
            end = start + page_size
            if intervals and start < intervals[-1][1]:
                raise ValueError("guest pages overlap")
            if intervals and start == intervals[-1][1] and permissions == intervals[-1][2]:
                first, _, _ = intervals[-1]
                intervals[-1] = (first, end, permissions)
            else:
                intervals.append((start, end, permissions))
        return cls(page_size, tuple(intervals), tuple(item[0] for item in intervals))

    def permissions_at(self, address: int) -> int | None:
        if type(address) is not int or not 0 <= address < 0x1_0000_0000:
            return None
        position = bisect_right(self.starts, address) - 1
        if position >= 0 and address < self.intervals[position][1]:
            return self.intervals[position][2]
        return None

    def first_denied(
        self, address: int, size: int, required_permission: int
    ) -> tuple[int, str] | None:
        """Return the first exact denied byte and its guest fault class."""

        if type(required_permission) is not int or required_permission not in (1, 2, 4):
            raise ValueError("one guest access permission is required")
        interval = checked_memory_interval(
            address, size, alignment=self.page_size, upper_bound=0x1_0000_0000
        )
        cursor = interval.logical_start
        while cursor < interval.logical_end:
            position = bisect_right(self.starts, cursor) - 1
            if position < 0 or cursor >= self.intervals[position][1]:
                return cursor, "unmapped"
            _, end, permissions = self.intervals[position]
            if not permissions & required_permission:
                return cursor, "permission"
            cursor = min(end, interval.logical_end)
        return None


def checked_memory_interval(
    address: int,
    length: int,
    *,
    alignment: int,
    upper_bound: int,
) -> CheckedMemoryInterval:
    """Validate a logical interval and return its enclosing mapping interval."""

    if (
        type(alignment) is not int
        or alignment <= 0
        or alignment & (alignment - 1)
    ):
        raise ValueError("alignment must be a positive power of two")
    if type(upper_bound) is not int or upper_bound <= 0:
        raise ValueError("upper_bound must be positive")
    if type(address) is not int or address < 0:
        raise ValueError("address must be nonnegative")
    if type(length) is not int:
        raise ValueError("length must be an integer")
    if length == 0:
        raise ValueError("empty memory interval is not mappable")
    if length < 0:
        raise ValueError("length must be positive")
    if address > upper_bound or length > upper_bound - address:
        raise OverflowError("memory interval exceeds its address domain")
    end = address + length
    mapping_start = address & -alignment
    if end > upper_bound:
        raise OverflowError("memory interval exceeds its address domain")
    remainder = end & (alignment - 1)
    increment = 0 if remainder == 0 else alignment - remainder
    if increment > upper_bound - end:
        raise OverflowError("rounded memory interval exceeds its address domain")
    mapping_end = end + increment
    return CheckedMemoryInterval(address, end, mapping_start, mapping_end)


def checked_file_mapping_congruence(
    address: int, file_offset: int, *, alignment: int
) -> None:
    """Require the congruence needed before a file-backed native mapping."""

    if (
        type(alignment) is not int
        or alignment <= 0
        or alignment & (alignment - 1)
    ):
        raise ValueError("alignment must be a positive power of two")
    if type(address) is not int or address < 0:
        raise ValueError("address must be nonnegative")
    if type(file_offset) is not int or file_offset < 0:
        raise ValueError("file offset must be nonnegative")
    if address % alignment != file_offset % alignment:
        raise ValueError("file offset and mapping address are incongruent")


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

    def __init__(self, *, page_geometry=None):
        self.counts = Counter()
        self.seconds = Counter()
        self.page_geometry = page_geometry or ExecutionPageGeometry.from_runtime()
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
            "execution_page_geometry": self.page_geometry.as_record(),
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


def _pages(start, size, granule=PAGE_SIZE):
    return range(start // granule, (start + size + granule - 1) // granule)


class _OwnedEngine:
    """Keep hooks scoped and retain full logical bytes behind dirty-page reads.

    All callbacks receive this owner so host writes made inside callbacks are
    tracked too. Unknown baselines always fall back to complete reads/writes.
    """

    def __init__(self, engine, measurements, geometry=None):
        self.raw = engine
        self.measurements = measurements
        self.page_geometry = geometry or getattr(
            measurements, "page_geometry", ExecutionPageGeometry.from_runtime()
        )
        self.tracking_granule = self.page_geometry.tracking_granule
        self.hooks = set()
        self.dirty_pages = set()
        self.permission_dirty_pages = set()
        self.baselines = {}
        self.logical_baselines = {}
        self.logical_baseline_overlay_key = None
        self.page_permissions = {}
        measurements.counts["engines_created"] += 1

    def __getattr__(self, name):
        return getattr(self.raw, name)

    def mark_write(self, address, size):
        self.dirty_pages.update(_pages(address, size, self.tracking_granule))

    def mem_write(self, address, data):
        # Mark before dispatch: an exception may follow a partial native write.
        self.mark_write(address, len(data))
        self.measurements.counts["host_write_bytes"] += len(data)
        return self.raw.mem_write(address, data)

    def _forget_permissions(self, address, size):
        for page in _pages(address, size, self.tracking_granule):
            self.page_permissions.pop(page, None)

    def mem_map(self, address, size, perms=7):
        self.measurements.counts["mapped_bytes"] += size
        self._forget_permissions(address, size)
        result = self.raw.mem_map(address, size, perms)
        self.permission_dirty_pages.difference_update(
            _pages(address, size, self.tracking_granule)
        )
        self.page_permissions.update(
            (page, perms) for page in _pages(address, size, self.tracking_granule)
        )
        return result

    def mem_protect(self, address, size, perms):
        # Forget first: a native failure may have changed only part of a range.
        self.permission_dirty_pages.update(
            _pages(address, size, self.tracking_granule)
        )
        self._forget_permissions(address, size)
        result = self.raw.mem_protect(address, size, perms)
        self.page_permissions.update(
            (page, perms) for page in _pages(address, size, self.tracking_granule)
        )
        self.measurements.counts["protection_calls"] += 1
        return result

    def mem_unmap(self, address, size):
        self._forget_permissions(address, size)
        return self.raw.mem_unmap(address, size)

    def restore_permissions(self, address, size, perms):
        # Only elide a valid, fully known no-op. Unknown mappings and invalid
        # requests still reach Unicorn and retain its validation/failure rules.
        if (address >= 0 and size > 0 and address % self.tracking_granule == 0
                and size % self.tracking_granule == 0
                and all(self.page_permissions.get(page) == perms
                        for page in _pages(address, size, self.tracking_granule))):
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
        pages = [
            page
            for page in _pages(start, len(base), self.tracking_granule)
            if page in self.dirty_pages
        ]
        self.measurements.counts["logical_read_bytes"] += len(base)
        if not pages:
            return base
        result = bytearray(base)
        self.measurements.counts["logical_copy_bytes"] += 2 * len(base)
        for page in pages:
            left, right = max(start, page * self.tracking_granule), min(
                start + len(base), (page + 1) * self.tracking_granule
            )
            result[left - start:right - start] = self.mem_read(left, right - left)
        return bytes(result)

    def restore(self, start, data):
        previous = self.baselines.get(start)
        for page in _pages(start, len(data), self.tracking_granule):
            left, right = max(start, page * self.tracking_granule), min(
                start + len(data), (page + 1) * self.tracking_granule
            )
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

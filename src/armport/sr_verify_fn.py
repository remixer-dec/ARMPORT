"""SR-B3 function-level differential protocol and evidence gates.

This module owns the pointer-free ARM32 worker wire format, semantic event
comparison, deterministic pilot selection, and D-tier admission.  Native
source/target runners are deliberately consumers of this contract; they do
not get to reinterpret comparison or coverage policy.
"""

from __future__ import annotations

import hashlib
import http.client
import json
import math
import os
import re
import struct
import tempfile
import threading
import time
import urllib.error
import urllib.request
import uuid
from bisect import bisect_left
from collections import Counter, OrderedDict, defaultdict
from concurrent.futures import ThreadPoolExecutor
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Final

from .sr_compact_index import read_published_jsonl as read_jsonl
from .errors import InputError
from .sr_function_prepare import NativeIntercepts
from .io import atomic_bytes_once, read_json, stable_digest, write_json, write_jsonl
from .sr_qualify import compare_observations
from .sr_target_exec import SR_OBSERVATION_BYTES, SrObservation
from .sr_vectors import SR_FUNCTION_VECTOR_GENERATOR_VERSION
from .sr_memory_delta import PackedMemoryDelta, validate_memory_delta


SR_FUNCTION_ABI_VERSION: Final = 1
SR_FUNCTION_EXECUTION_SEMANTICS_VERSION: Final = 6
SR_FUNCTION_INPUT_MAGIC: Final = 0x3146_5253  # SRF1
SR_FUNCTION_OUTPUT_MAGIC: Final = 0x3152_4653  # SFR1
SR_FUNCTION_INPUT_HEADER_BYTES: Final = 128
SR_FUNCTION_OUTPUT_HEADER_BYTES: Final = 96
SR_FUNCTION_PAGE_BYTES: Final = 16
SR_FUNCTION_INTERCEPT_BYTES: Final = 16
SR_FUNCTION_RESULT_BYTES: Final = 400
SR_FUNCTION_EVENT_BYTES: Final = 120
SR_FUNCTION_MEMORY_CHANGE_BYTES: Final = 8
SR_FUNCTION_GENERATED_CONTENT: Final = 0xFFFF_FFFF
SR_FUNCTION_GUARD_CONTENT: Final = 0xFFFF_FFFE
SR_FUNCTION_MAX_BATCH_BYTES: Final = 128 * 1024 * 1024
SR_FUNCTION_MAX_OUTPUT_BYTES: Final = 64 * 1024 * 1024
SR_FUNCTION_HTTP_OUTPUT_BYTES: Final = (8 * 1024 * 1024 - 16 * 1024) // 2
SR_FUNCTION_MAX_VECTORS: Final = 4096
SR_FUNCTION_MAX_EVENTS_PER_VECTOR: Final = 32_768
FP_CUMULATIVE_STATUS_BITS: Final = 0x0800009F
SR_FUNCTION_INPUT_PROFILES: Final = {"seeded": 0, "bounded-object-v1": 1, "bounded-arguments-v1": 2}
# The v4 cache boundary separates sparse declared/guard-page reservations from
# v3's ASLR-sensitive whole-range reservation. Older bytes remain intact and
# are never overwritten; the shared cache directory itself stays stable.
SR_FUNCTION_RESULT_CACHE_SCHEMA: Final = "sr_function_result_cache_v4"
SR_FUNCTION_KERNEL_GUARD_POLICY: Final = "native-kernel-range-guards-v1"
_BINARY_CHUNK = struct.Struct('<8s32sII')
_ARTIFACT_COPY = struct.Struct('<8s32s32sIII')


class SrFunctionArtifactBaseUnavailable(InputError):
    """A transport optimization lost its retained base; exact full upload is safe."""


class SrFunctionArtifactMissing(InputError):
    """Submission created no job because its exact artifact was reclaimed."""


class SrFunctionArtifactCapacityUnavailable(InputError):
    """Artifact admission rejected before allocation or native job creation."""


def _heap_admission_path(path: str) -> bool:
    """Requests whose heap-ledger rejection precedes any worker effect.

    Job wait/ack are idempotent on retained job state; the ledger rejects the
    request body before the handler runs, so the same request is retryable.
    """
    return (path in ('/v1/sr-function/submissions', '/v1/sr-function/artifacts/begin',
                     '/v1/sr-function/jobs')
            or path.startswith('/v1/sr-function/jobs/') and path.endswith(('/wait', '/ack')))


# Worker admission labels that reject before any allocation or job creation.
WORKER_MEMORY_PRESSURE_LABELS: Final = frozenset({
    'worker heap admission budget is full',    # Java request/heap ledger
    'worker memory admission budget is full',  # native payload ledger
})


class RemoteAdmissionLimit:
    """Adaptive bound on concurrent remote jobs; scheduling only.

    A worker memory rejection means the jobs already on the worker hold the
    memory this one needs. Lower the bound (at most once per completed job: a
    burst of simultaneous rejections describes one memory state) and keep the
    rejected request waiting while running jobs can still release memory. A
    request rejected with nothing else on the worker cannot be helped by fewer
    workers and fails. After a full window of successes the bound regrows.
    """

    def __init__(self, maximum: int):
        if type(maximum) is not int or maximum < 1:
            raise InputError('SR_FUNCTION_CLIENT: invalid remote admission maximum')
        self.maximum = self.limit = self.minimum_observed = maximum
        self.on_worker = self.completions = self.reductions = self.regrowths = 0
        self.successful_completions = 0
        self._successes = 0
        self._reduced_at = -1
        self._lock = threading.Lock()

    def current(self) -> int:
        with self._lock:
            return self.limit

    def started(self) -> None:
        with self._lock:
            self.on_worker += 1

    def finished(self, success: bool) -> None:
        with self._lock:
            self.on_worker -= 1
            self.completions += 1
            if not success:
                self._successes = 0
                return
            self.successful_completions += 1
            self._successes += 1
            if self.limit < self.maximum and self._successes >= self.limit:
                self.limit += 1
                self.regrowths += 1
                self._successes = 0

    def pressure(self) -> bool:
        """Record a memory rejection. Returns True while waiting can help."""
        with self._lock:
            self._successes = 0
            if self._reduced_at != self.completions:
                self._reduced_at = self.completions
                reduced = max(1, min(self.limit - 1, self.on_worker))
                if reduced < self.limit:
                    self.limit = reduced
                    self.reductions += 1
                    self.minimum_observed = min(self.minimum_observed, reduced)
            return self.on_worker > 0

    def progress_marker(self) -> int:
        with self._lock:
            # Failed fresh jobs release slots but prove no recovery. Counting
            # them resets every peer's deadline forever during a failure storm.
            return self.successful_completions

    def snapshot(self) -> dict[str, int]:
        with self._lock:
            return dict(limit=self.limit, maximum=self.maximum, on_worker=self.on_worker,
                        reductions=self.reductions, regrowths=self.regrowths,
                        successful_completions=self.successful_completions,
                        minimum_observed=self.minimum_observed)

SR_FUNCTION_PAGE_READ: Final = 1
SR_FUNCTION_PAGE_WRITE: Final = 2
SR_FUNCTION_PAGE_EXECUTE: Final = 4

# Entry argument adapter: original A32 code `mov r0, r1; ldr pc, [pc, #-4];
# .word entry`. Bounded fixtures put an object pointer in r0; a function sized
# by an entry r0 count instead receives the bounded scalar r1. The source
# executes this page; the local target applies the identical copy natively
# (function_target.c). Lies above the heap and below the control landings.
SR_FUNCTION_ENTRY_ADAPTER_ADDRESS: Final = 0x2BFF_E000
SR_FUNCTION_ENTRY_ADAPTER_WORDS: Final = (0xE1A0_0001, 0xE51F_F004)


def entry_adapter_page(function_entry: int) -> "SrFunctionPage":
    code = struct.pack("<3I", *SR_FUNCTION_ENTRY_ADAPTER_WORDS, function_entry)
    return SrFunctionPage(SR_FUNCTION_ENTRY_ADAPTER_ADDRESS, code + bytes(4096 - len(code)),
                          permissions=SR_FUNCTION_PAGE_READ | SR_FUNCTION_PAGE_EXECUTE)

SR_FUNCTION_INTERCEPT_FUNCTION: Final = 1
SR_FUNCTION_INTERCEPT_IMPORT: Final = 2
SR_FUNCTION_INTERCEPT_SVC: Final = 3
SR_FUNCTION_INTERCEPT_SENTINEL: Final = 4
SR_FUNCTION_INTERCEPT_FUNCTION_NORETURN: Final = 5
SR_FUNCTION_INTERCEPT_IMPORT_NORETURN: Final = 6

SR_FUNCTION_EVENT_KINDS: Final = {
    1: "call",
    2: "tail_call",
    3: "import",
    4: "svc",
    5: "return",
}

SR_FUNCTION_OK: Final = 0
SR_FUNCTION_INPUT_INVALID: Final = 1
SR_FUNCTION_ADDRESS_BUSY: Final = 2
SR_FUNCTION_MAPPING_FAILED: Final = 3
SR_FUNCTION_SIGNAL_SETUP_FAILED: Final = 4
SR_FUNCTION_OUTPUT_LIMIT: Final = 5
SR_FUNCTION_EVENT_LIMIT: Final = 6
SR_FUNCTION_INTERNAL_ERROR: Final = 7
SR_FUNCTION_COVERAGE_CPU_BUDGET: Final = 8
SR_FUNCTION_COVERAGE_STACK_BUDGET: Final = 9
SR_FUNCTION_COVERAGE_BLOCK_BUDGET: Final = 10

_INPUT_HEADER = struct.Struct("<16I2Q12I")
_OUTPUT_HEADER = struct.Struct("<16IQ6I")
_PAGE = struct.Struct("<4I")
_INTERCEPT = struct.Struct("<4I")
_RESULT_PREFIX = struct.Struct("<Q4I")
_EVENT = struct.Struct("<Q10I64s2I")
_CHANGE = struct.Struct("<IB3x")
_OBSERVATION = struct.Struct("<16I4I256s10I")

if (
    _INPUT_HEADER.size != SR_FUNCTION_INPUT_HEADER_BYTES
    or _OUTPUT_HEADER.size != SR_FUNCTION_OUTPUT_HEADER_BYTES
    or _PAGE.size != SR_FUNCTION_PAGE_BYTES
    or _INTERCEPT.size != SR_FUNCTION_INTERCEPT_BYTES
    or _RESULT_PREFIX.size + SR_OBSERVATION_BYTES != SR_FUNCTION_RESULT_BYTES
    or _EVENT.size != SR_FUNCTION_EVENT_BYTES
    or _CHANGE.size != SR_FUNCTION_MEMORY_CHANGE_BYTES
    or _OBSERVATION.size != SR_OBSERVATION_BYTES
):
    raise RuntimeError("SR-B3 function ABI size mismatch")


@dataclass(frozen=True, slots=True)
class SrFunctionPage:
    guest_address: int
    contents: bytes | None
    size: int | None = None
    permissions: int = SR_FUNCTION_PAGE_READ | SR_FUNCTION_PAGE_WRITE
    guard: bool = False

    def __post_init__(self) -> None:
        size = len(self.contents) if self.contents is not None else self.size
        if (
            size is None
            or size <= 0
            or self.guest_address % 4096
            or size % 4096
            or self.guest_address > 0x1_0000_0000 - size
        ):
            raise InputError("SR_FUNCTION_PAGE: mapping is invalid")
        if self.guard:
            if self.contents is not None or self.permissions != 0:
                raise InputError("SR_FUNCTION_PAGE: guard must be inaccessible and content-free")
            if self.guest_address < 0x0001_0000:
                raise InputError("SR_FUNCTION_PAGE: guard is below the reservable guest range")
            return
        if self.permissions not in range(1, 8):
            raise InputError("SR_FUNCTION_PAGE: mapping permissions are invalid")
        end = self.guest_address + size
        in_low = 0x0001_0000 <= self.guest_address and end <= 0x0100_0000
        in_high = 0x1000_0000 <= self.guest_address and end <= 0x2C00_0000
        if not (in_low or in_high):
            raise InputError("SR_FUNCTION_PAGE: mapping is outside reproducible ranges")
        if self.contents is not None and self.size not in {None, len(self.contents)}:
            raise InputError("SR_FUNCTION_PAGE: content size differs")

    @property
    def byte_count(self) -> int:
        return len(self.contents) if self.contents is not None else int(self.size)


@dataclass(frozen=True, slots=True)
class SrFunctionIntercept:
    guest_address: int
    isa: int
    intercept_kind: int
    target: int

    def __post_init__(self) -> None:
        if self.isa not in {1, 2}:
            raise InputError("SR_FUNCTION_INTERCEPT: ISA is invalid")
        if self.intercept_kind not in {
            SR_FUNCTION_INTERCEPT_FUNCTION,
            SR_FUNCTION_INTERCEPT_IMPORT,
            SR_FUNCTION_INTERCEPT_SVC,
            SR_FUNCTION_INTERCEPT_SENTINEL,
            SR_FUNCTION_INTERCEPT_FUNCTION_NORETURN,
            SR_FUNCTION_INTERCEPT_IMPORT_NORETURN,
        }:
            raise InputError("SR_FUNCTION_INTERCEPT: kind is invalid")
        alignment = 4 if self.isa == 1 else 2
        if (
            not 0 <= self.guest_address <= 0xFFFF_FFFF
            or (self.guest_address & ~1) % alignment
            or not 0 <= self.target <= 0xFFFF_FFFF
        ):
            raise InputError("SR_FUNCTION_INTERCEPT: address or target is invalid")


@dataclass(frozen=True, slots=True)
class SrFunctionBatch:
    function_id: int
    function_entry: int
    function_low: int
    function_high: int
    return_sentinel: int
    vector_seed: int
    first_vector_index: int
    vector_count: int
    pages: tuple[SrFunctionPage, ...]
    intercepts: tuple[SrFunctionIntercept, ...]
    call_returns: tuple[int, ...]
    stack_low: int
    stack_high: int
    heap_low: int
    heap_high: int
    max_events_per_vector: int = 512
    max_output_bytes: int = SR_FUNCTION_HTTP_OUTPUT_BYTES
    input_profile: str = "seeded"
    entry_nzcv_xor: int = 0
    entry_fpscr_xor: int = 0
    # Enter through SR_FUNCTION_ENTRY_ADAPTER_ADDRESS (see entry_adapter_page).
    entry_argument_adapter: bool = False

    def __post_init__(self) -> None:
        if self.input_profile not in SR_FUNCTION_INPUT_PROFILES:
            raise InputError("SR_FUNCTION_BATCH: unsupported input profile")
        if self.entry_argument_adapter and any(
                page.guest_address <= SR_FUNCTION_ENTRY_ADAPTER_ADDRESS
                < page.guest_address + page.byte_count for page in self.pages):
            raise InputError("SR_FUNCTION_BATCH: entry adapter page is not free")
        if (not 0 <= self.entry_nzcv_xor <= 0xF or self.entry_fpscr_xor < 0
                or self.entry_fpscr_xor & ~FP_CUMULATIVE_STATUS_BITS):
            raise InputError("SR_FUNCTION_BATCH: invalid entry observation perturbation")
        scalar32 = (
            self.function_id, self.function_entry, self.function_low,
            self.function_high, self.return_sentinel, self.stack_low,
            self.stack_high, self.heap_low, self.heap_high,
        )
        if any(not 0 <= value <= 0xFFFF_FFFF for value in scalar32):
            raise InputError("SR_FUNCTION_BATCH: scalar address does not fit uint32")
        if not self.function_id or not self.function_low <= (self.function_entry & ~1) < self.function_high:
            raise InputError("SR_FUNCTION_BATCH: function range is invalid")
        if not 0 <= self.vector_seed <= 0xFFFF_FFFF_FFFF_FFFF or not (
            0 <= self.first_vector_index <= 0xFFFF_FFFF_FFFF_FFFF
        ):
            raise InputError("SR_FUNCTION_BATCH: vector counter is invalid")
        if not 1 <= self.vector_count <= SR_FUNCTION_MAX_VECTORS or (
            self.first_vector_index > 0xFFFF_FFFF_FFFF_FFFF - (self.vector_count - 1)
        ):
            raise InputError("SR_FUNCTION_BATCH: vector range is invalid")
        if not 1 <= self.max_events_per_vector <= SR_FUNCTION_MAX_EVENTS_PER_VECTOR:
            raise InputError("SR_FUNCTION_BATCH: event limit is invalid")
        if not SR_FUNCTION_OUTPUT_HEADER_BYTES <= self.max_output_bytes <= SR_FUNCTION_MAX_OUTPUT_BYTES:
            raise InputError("SR_FUNCTION_BATCH: output limit is invalid")
        if (
            self.stack_low >= self.stack_high
            or self.heap_low >= self.heap_high
            or self.stack_low % 16
            or self.stack_high % 16
        ):
            raise InputError("SR_FUNCTION_BATCH: generated memory ranges are invalid")
        _validate_sorted_pages(self.pages)
        if tuple(sorted(set(self.call_returns))) != self.call_returns or any(
            not 0 <= value <= 0xFFFF_FFFF for value in self.call_returns
        ):
            raise InputError("SR_FUNCTION_BATCH: call return set is invalid")
        if isinstance(self.intercepts, NativeIntercepts):
            self.intercepts.validate_sentinel(self.return_sentinel)
        else:
            if tuple(sorted(self.intercepts, key=lambda item: (item.guest_address & ~1, item.isa))) != self.intercepts:
                raise InputError("SR_FUNCTION_BATCH: intercepts are not in address order")
            keys = [(item.guest_address & ~1, item.isa) for item in self.intercepts]
            if len(keys) != len(set(keys)):
                raise InputError("SR_FUNCTION_BATCH: intercept address is duplicated")
            sentinel = [
                item for item in self.intercepts
                if item.intercept_kind == SR_FUNCTION_INTERCEPT_SENTINEL
            ]
            if len(sentinel) != 1 or (sentinel[0].guest_address & ~1) != (self.return_sentinel & ~1):
                raise InputError("SR_FUNCTION_BATCH: return sentinel intercept is missing")


@dataclass(frozen=True, slots=True)
class SrFunctionEvent:
    vector_index: int
    event_index: int
    kind: str
    target: int | str
    resume_address: int
    arguments: tuple[int, int, int, int]
    sp: int
    nzcv: int
    stack: bytes
    memory_delta: Sequence[tuple[int, int]] = ()

    def __post_init__(self) -> None:
        if self.kind not in set(SR_FUNCTION_EVENT_KINDS.values()):
            raise InputError("SR_FUNCTION_EVENT: kind is invalid")
        if len(self.arguments) != 4 or any(not 0 <= value <= 0xFFFF_FFFF for value in self.arguments):
            raise InputError("SR_FUNCTION_EVENT: arguments are invalid")
        if len(self.stack) != 64 or not 0 <= self.nzcv < 16:
            raise InputError("SR_FUNCTION_EVENT: stack or flags are invalid")
        _validate_memory_delta(self.memory_delta, "SR_FUNCTION_EVENT")


@dataclass(frozen=True, slots=True)
class SrFunctionVectorResult:
    vector_index: int
    status: int
    events: tuple[SrFunctionEvent, ...]
    final: SrObservation


@dataclass(frozen=True, slots=True)
class SrFunctionBatchResult:
    status: int
    elapsed_nanoseconds: int
    vector_runs: int
    failure_vector_index: int
    results: tuple[SrFunctionVectorResult, ...]
    # Event-limit cutoff only: the cut-off vector's recorded event prefix.
    partial_events: tuple[SrFunctionEvent, ...] = ()


@dataclass(frozen=True, slots=True)
class SrFunctionDifference:
    vector_index: int
    event_index: int | None
    field: str
    reference: object
    target: object


@dataclass(frozen=True, slots=True)
class SrFunctionCandidate:
    library: str
    function_id: str
    entry: int
    exact_pcs: int
    code_size: int
    basic_blocks: int
    has_switch: bool = False
    has_fp: bool = False
    has_indirect: bool = False
    has_exclusive: bool = False
    owns_eh: bool = False
    exact_pc_values: tuple[int, ...] = ()
    emission_dir: Path | None = None
    has_memory: bool = False
    has_coprocessor: bool = False
    has_shared_entry: bool = False
    has_synthetic_call_loop: bool = False

    @property
    def strata(self) -> tuple[str, ...]:
        size = (
            "size_tiny" if self.code_size <= 32 else
            "size_small" if self.code_size <= 128 else
            "size_medium" if self.code_size <= 512 else
            "size_large" if self.code_size < 16 * 1024 else "size_giant"
        )
        shapes = [size]
        shapes.extend(label for enabled, label in (
            (self.has_switch, "switch"),
            (self.has_fp, "fp"),
            (self.has_indirect, "indirect"),
            (self.has_exclusive, "exclusive"),
            (self.owns_eh, "eh"),
            (self.has_memory, "memory"),
            (self.has_coprocessor, "coprocessor"),
            (self.has_shared_entry, "shared_entry"),
            (self.has_synthetic_call_loop, "synthetic_call_loop"),
        ) if enabled)
        return tuple(shapes)


def encode_function_batch(batch: SrFunctionBatch) -> bytes:
    intercept_bytes = batch.intercepts.encoded if isinstance(batch.intercepts, NativeIntercepts) else b"".join(
        _INTERCEPT.pack(item.guest_address, item.isa, item.intercept_kind, item.target)
        for item in batch.intercepts
    )
    return_bytes = b"".join(struct.pack("<I", value) for value in batch.call_returns)
    pages = batch.pages
    entry, low, high = batch.function_entry, batch.function_low, batch.function_high
    if batch.entry_argument_adapter:
        # Both executors generate state from the header entry; only the
        # source runs the adapter code, which then branches to the function.
        pages = tuple(sorted((*pages, entry_adapter_page(entry)), key=lambda page: page.guest_address))
        entry = SR_FUNCTION_ENTRY_ADAPTER_ADDRESS
        low, high = min(low, entry), max(high, entry + 12)
    pages_offset = SR_FUNCTION_INPUT_HEADER_BYTES
    intercepts_offset = pages_offset + len(pages) * SR_FUNCTION_PAGE_BYTES
    returns_offset = intercepts_offset + len(intercept_bytes)
    data_offset = returns_offset + len(return_bytes)
    data = bytearray()
    rewritten_pages = bytearray()
    content_offsets: dict[bytes, int] = {}
    for page in pages:
        content_offset = (
            SR_FUNCTION_GUARD_CONTENT if page.guard
            else SR_FUNCTION_GENERATED_CONTENT
        )
        if page.contents is not None:
            known = content_offsets.get(page.contents)
            if known is None:
                known = data_offset + len(data)
                content_offsets[page.contents] = known
                data.extend(page.contents)
            content_offset = known
        rewritten_pages.extend(_PAGE.pack(
            page.guest_address, page.byte_count, page.permissions, content_offset
        ))
    total_size = data_offset + len(data)
    if total_size > SR_FUNCTION_MAX_BATCH_BYTES:
        raise InputError("SR_FUNCTION_BATCH: encoded batch exceeds limit")
    header = _INPUT_HEADER.pack(
        SR_FUNCTION_INPUT_MAGIC,
        SR_FUNCTION_ABI_VERSION,
        SR_FUNCTION_INPUT_HEADER_BYTES,
        total_size,
        SR_FUNCTION_INPUT_PROFILES[batch.input_profile],
        SR_FUNCTION_VECTOR_GENERATOR_VERSION,
        SR_FUNCTION_EXECUTION_SEMANTICS_VERSION,
        batch.function_id,
        entry,
        low,
        high,
        batch.return_sentinel,
        batch.vector_count,
        len(pages),
        len(batch.intercepts),
        len(batch.call_returns),
        batch.vector_seed,
        batch.first_vector_index,
        pages_offset,
        intercepts_offset,
        returns_offset,
        data_offset,
        batch.stack_low,
        batch.stack_high,
        batch.heap_low,
        batch.heap_high,
        batch.max_events_per_vector,
        batch.max_output_bytes,
        batch.entry_nzcv_xor,
        batch.entry_fpscr_xor,
    )
    # One final allocation; bytes/bytearray inputs are copied directly.
    return b"".join((header, rewritten_pages, intercept_bytes, return_bytes, data))


def update_function_batch_coordinates(
    encoded: bytearray,
    *,
    vector_seed: int,
    first_vector_index: int,
    vector_count: int,
    input_profile: str | None = None,
) -> None:
    """Update generator coordinates and an optional declared fixture profile.

    Page, intercept, and content tables are immutable across coverage attempts;
    mutating these fixed header fields avoids repeatedly rebuilding the large
    image payload.
    """

    if len(encoded) < SR_FUNCTION_INPUT_HEADER_BYTES:
        raise InputError("SR_FUNCTION_BATCH: encoded template is truncated")
    header = _INPUT_HEADER.unpack_from(encoded)
    if header[0] != SR_FUNCTION_INPUT_MAGIC or header[3] != len(encoded):
        raise InputError("SR_FUNCTION_BATCH: encoded template binding is invalid")
    if (
        not 0 <= vector_seed <= 0xFFFF_FFFF_FFFF_FFFF
        or not 0 <= first_vector_index <= 0xFFFF_FFFF_FFFF_FFFF
        or not 1 <= vector_count <= SR_FUNCTION_MAX_VECTORS
        or first_vector_index > 0xFFFF_FFFF_FFFF_FFFF - (vector_count - 1)
    ):
        raise InputError("SR_FUNCTION_BATCH: generator coordinates are invalid")
    if input_profile is not None:
        if input_profile not in SR_FUNCTION_INPUT_PROFILES:
            raise InputError("SR_FUNCTION_BATCH: unsupported input profile")
        struct.pack_into("<I", encoded, 4 * 4, SR_FUNCTION_INPUT_PROFILES[input_profile])
    struct.pack_into("<I", encoded, 12 * 4, vector_count)
    struct.pack_into("<Q", encoded, 16 * 4, vector_seed)
    struct.pack_into("<Q", encoded, 16 * 4 + 8, first_vector_index)


def add_target_fault_guards(
    batch: SrFunctionBatch,
    discovery: SrFunctionBatchResult,
    *,
    page_addresses: frozenset[int] | None = None,
) -> SrFunctionBatch:
    """Materialize target-discovered undeclared pages as source guards.

    The AArch64 runner owns a complete 4 GiB PROT_NONE guest window, whereas
    the native ARM32 child necessarily has its own loader, stack, and runtime
    mappings in that numerical address space.  A translated access which
    faults on an undeclared page therefore identifies a page that must be
    reserved explicitly in a fresh ARM32 child.  This is a deterministic
    input-boundary transformation; it does not inspect comparison results or
    admit functions based on whether they happened to pass.
    """

    if discovery.status != SR_FUNCTION_OK or discovery.vector_runs != batch.vector_count:
        raise InputError("SR_FUNCTION_GUARD: target discovery did not complete")
    if len(discovery.results) != batch.vector_count:
        raise InputError("SR_FUNCTION_GUARD: target discovery result count differs")

    pages = list(batch.pages)
    declared = page_addresses
    if declared is None:
        declared = frozenset(
            address
            for page in pages
            for address in range(
                page.guest_address,
                page.guest_address + page.byte_count,
                4096,
            )
        )
    additions: set[int] = set()
    for result in discovery.results:
        final = result.final
        address = final.fault_guest_address
        if final.outcome != 3 or address == 0xFFFF_FFFF:
            continue
        page_address = address & ~0xFFF
        # Semantics v4 reserves only declared and target-discovered spans in
        # the ARM32 child.  Therefore every undeclared target fault page,
        # including one inside a normal guest-image range, needs an explicit
        # guard.  The kernel-owned low null region remains naturally guarded.
        if page_address < 0x0001_0000 or page_address in declared:
            continue
        additions.add(page_address)
    if not additions:
        return batch
    pages.extend(
        SrFunctionPage(address, None, size=4096, permissions=0, guard=True)
        for address in sorted(additions)
    )
    return replace(batch, pages=tuple(sorted(pages, key=lambda page: page.guest_address)))


def parse_function_output(
    data: bytes,
    *,
    import_names: Mapping[int, str] | None = None,
) -> SrFunctionBatchResult:
    if type(data) is not bytes:
        data = bytes(data)  # Snapshot mutable caller buffers before validation.
    if len(data) < SR_FUNCTION_OUTPUT_HEADER_BYTES:
        raise InputError("SR_FUNCTION_OUTPUT: header is truncated")
    values = _OUTPUT_HEADER.unpack_from(data)
    (
        magic, abi, header_size, total_size, status, result_count,
        event_count, change_count, vector_runs, results_offset, events_offset,
        changes_offset, failure_low, failure_high, _reserved0, _reserved1,
        elapsed_nanoseconds, *_reserved,
    ) = values
    failure_vector = failure_low | failure_high << 32
    if (
        magic != SR_FUNCTION_OUTPUT_MAGIC
        or abi != SR_FUNCTION_ABI_VERSION
        or header_size != SR_FUNCTION_OUTPUT_HEADER_BYTES
        or total_size != len(data)
        or results_offset != SR_FUNCTION_OUTPUT_HEADER_BYTES
        or events_offset != results_offset + result_count * SR_FUNCTION_RESULT_BYTES
        or changes_offset != events_offset + event_count * SR_FUNCTION_EVENT_BYTES
        or total_size != changes_offset + change_count * SR_FUNCTION_MEMORY_CHANGE_BYTES
    ):
        raise InputError("SR_FUNCTION_OUTPUT: layout is invalid")
    # Each event/final subrange validates ordering exactly once. Keep the
    # existing immutable wire bytes rather than expanding every byte delta.
    changes = memoryview(data)[changes_offset:]
    event_values: list[SrFunctionEvent] = []
    for index in range(event_count):
        raw = _EVENT.unpack_from(data, events_offset + index * SR_FUNCTION_EVENT_BYTES)
        vector_index = raw[0]
        event_index, kind_code, target_value, resume = raw[1:5]
        args = tuple(raw[5:9])
        sp, nzcv, stack, change_offset, event_change_count = raw[9:14]
        if kind_code not in SR_FUNCTION_EVENT_KINDS:
            raise InputError("SR_FUNCTION_OUTPUT: event kind is invalid")
        event_changes = _slice_changes(changes, change_offset, event_change_count)
        target: int | str = target_value
        if kind_code == 3 and import_names is not None:
            if target_value not in import_names:
                raise InputError("SR_FUNCTION_OUTPUT: import target is unknown")
            target = import_names[target_value]
        event_values.append(SrFunctionEvent(
            vector_index=vector_index,
            event_index=event_index,
            kind=SR_FUNCTION_EVENT_KINDS[kind_code],
            target=target,
            resume_address=resume,
            arguments=args,  # type: ignore[arg-type]
            sp=sp,
            nzcv=nzcv,
            stack=stack,
            memory_delta=event_changes,
        ))
    results: list[SrFunctionVectorResult] = []
    for index in range(result_count):
        offset = results_offset + index * SR_FUNCTION_RESULT_BYTES
        vector_index, result_status, event_offset, result_events, final_change_offset = (
            _RESULT_PREFIX.unpack_from(data, offset)
        )
        observation = _parse_observation(
            data,
            offset + _RESULT_PREFIX.size,
            changes,
            final_change_offset,
        )
        selected = tuple(event_values[event_offset:event_offset + result_events])
        if len(selected) != result_events or any(
            item.vector_index != vector_index or item.event_index != ordinal
            for ordinal, item in enumerate(selected)
        ):
            raise InputError("SR_FUNCTION_OUTPUT: result event range is invalid")
        results.append(SrFunctionVectorResult(vector_index, result_status, selected, observation))
    if len({item.vector_index for item in results}) != len(results):
        raise InputError("SR_FUNCTION_OUTPUT: duplicate vector result")
    partial = tuple(event_values[sum(len(item.events) for item in results):])
    if partial and (status != SR_FUNCTION_EVENT_LIMIT or any(
            item.vector_index != failure_vector or item.event_index != ordinal
            for ordinal, item in enumerate(partial))):
        raise InputError("SR_FUNCTION_OUTPUT: cutoff event prefix is invalid")
    return SrFunctionBatchResult(
        status=status,
        elapsed_nanoseconds=elapsed_nanoseconds,
        vector_runs=vector_runs,
        failure_vector_index=failure_vector,
        results=tuple(results),
        partial_events=partial,
    )




@dataclass(frozen=True, slots=True)
class SrObservationContract:
    """Source-proved unobservable state (OPTIMIZATION_REPORT T2/T3).

    ``fpscr_mask`` clears the cumulative exception bits when the library has
    no FPSCR reader (sr_fp_liveness PROVED). NZCV follows the declared flag
    boundary of sr_guest_flags: a call event compares the callee's entry
    needs, a return the function's return needs, a fault the flags live at
    its PC. Imports and targets outside the library are public interfaces:
    ``public_nzcv`` is what they read (none under AAPCS, all when
    conservative). Everything absent from the maps stays fully compared.
    ``dispatch_call_nzcv`` binds register-call observations to their source
    call site's live-in proof, and also covers direct imports, keyed by the
    architectural return address. Resolved destinations retain this boundary.
    ``tail_nzcv`` unions every possible source tail exit's live-in proof; tail
    events lack a source return address. Missing owner proofs stay exact.
    """
    fpscr_mask: int = 0xFFFF_FFFF
    entry_nzcv: Mapping[int, int] | None = None
    pc_nzcv: Mapping[int, int] | None = None
    return_nzcv: int = 0xF
    public_nzcv: int = 0
    dispatch_call_nzcv: Mapping[int, int] | None = None
    tail_nzcv: int | None = None
    # FPSCR.NZCV (aapcs-fpscr-flag-liveness-v1) follows the same rules in the
    # final state only: no event carries FPSCR. Absent maps stay exact. The
    # source oracle's entry perturbation does not cover these bits yet.
    pc_fpscr_nzcv: Mapping[int, int] | None = None
    return_fpscr_nzcv: int = 0xF
    # Caller-saved r0-r3 and r12 (aapcs-core-register-liveness-v1), as masks
    # r0=1 ... r3=8, r12=16. A direct call compares its callee's entry needs
    # among the arguments; imports, register and tail calls stay exact. The
    # source oracle's entry perturbation does not cover registers yet.
    pc_core: Mapping[int, int] | None = None
    entry_core: Mapping[int, int] | None = None
    return_core: int = 0x1F
    # The emission's VFP layout (sr_vfp_layout). Under scalar lanes guest
    # d16-d31 have no storage; the final state compares q0-q7 only.
    vfp_layout: str = 'packed'

    def event_nzcv(self, event: "SrFunctionEvent") -> int:
        if self.pc_nzcv is None:
            return 0xF
        if event.kind == 'import':
            return self.public_nzcv
        if (event.kind == 'call' and self.dispatch_call_nzcv is not None
                and (event.resume_address & ~1) in self.dispatch_call_nzcv):
            # Public calls obey the source call site's boundary even when a
            # PLT or register target resolves to a known internal entry.
            # Keep any additional live-in bits (including call conditions).
            return self.public_nzcv | self.dispatch_call_nzcv[event.resume_address & ~1]
        if event.kind == 'tail_call' and self.tail_nzcv is not None:
            # A tail event carries the caller's return address, not its source
            # PC. Union every possible source exit's live-in mask rather than
            # misclassifying a resolved PLT destination as an internal edge.
            return self.public_nzcv | self.return_nzcv | self.tail_nzcv
        if event.kind in {'call', 'tail_call'} and isinstance(event.target, int):
            needs = (self.entry_nzcv or {}).get(event.target & ~1, self.public_nzcv)
            return needs | (self.return_nzcv if event.kind == 'tail_call' else 0)
        if event.kind == 'return':
            return self.return_nzcv
        return self.pc_nzcv.get(event.resume_address & ~1, 0xF)

    def final_nzcv(self, result: "SrFunctionVectorResult") -> int:
        if self.pc_nzcv is None:
            return 0xF
        if result.events and result.events[-1].kind == 'return':
            return self.return_nzcv
        return self.pc_nzcv.get(result.final.guest_pc & ~1, 0xF)

    def event_core(self, event: "SrFunctionEvent") -> int:
        if self.pc_core is None or event.kind != 'call' or not isinstance(event.target, int):
            return 0xF
        if (self.dispatch_call_nzcv is not None
                and (event.resume_address & ~1) in self.dispatch_call_nzcv):
            return 0xF
        return (self.entry_core or {}).get(event.target & ~1, 0xF) & 0xF

    def final_core(self, result: "SrFunctionVectorResult") -> int:
        if self.pc_core is None:
            return 0x1F
        if result.events and result.events[-1].kind == 'return':
            return self.return_core
        return self.pc_core.get(result.final.guest_pc & ~1, 0x1F)

    def final_fpscr(self, result: "SrFunctionVectorResult") -> int:
        """FPSCR bits compared in the final state: dead NZCV bits are cleared."""
        if self.pc_fpscr_nzcv is None:
            return self.fpscr_mask
        if result.events and result.events[-1].kind == 'return':
            live = self.return_fpscr_nzcv
        else:
            live = self.pc_fpscr_nzcv.get(result.final.guest_pc & ~1, 0xF)
        return self.fpscr_mask & ~((0xF & ~live) << 28)


def observation_perturbations(
    contract: SrObservationContract, entry: int,
) -> tuple[tuple[int, int], ...]:
    """Flip each claimed-dead entry bit, and all of them together."""
    nzcv = 0xF & ~(contract.entry_nzcv or {}).get(entry & ~1, 0xF)
    fpscr = FP_CUMULATIVE_STATUS_BITS & ~contract.fpscr_mask
    masks = [(1 << bit, 0) for bit in range(4) if nzcv & (1 << bit)]
    masks.extend((0, 1 << bit) for bit in range(32) if fpscr & (1 << bit))
    if len(masks) > 1:
        masks.append((nzcv, fpscr))
    return tuple(masks)


def compose_observation_contracts(root, helpers):
    """Carry predeclared owner proofs into a statically composed execution.

    Return observations keep the root's contract. Fault PCs and dispatch call
    sites also need each active helper's existing proof. Overlapping owners
    contribute the union of observable bits; missing proofs stay exact. This
    neither derives new dead flags nor changes raw source/target evidence.
    """
    helpers = tuple(helpers)
    if root is None or not helpers:
        return root
    if any(helper is None for helper in helpers):
        return SrObservationContract(vfp_layout=root.vfp_layout)
    contracts = (root, *helpers)
    if any(helper.public_nzcv != root.public_nzcv for helper in helpers):
        raise InputError('SR_OBSERVATION_CONTRACT: mixed public flag contracts')
    fpscr = 0
    for contract in contracts:
        fpscr |= contract.fpscr_mask

    def merge(field):
        original = getattr(root, field)
        # Entry facts are library-wide and shared by every owner's contract.
        # Do not copy that large index for every composed function.
        if all(getattr(helper, field) is original for helper in helpers):
            return original
        result = dict(original or {})
        for helper in helpers:
            for pc, mask in (getattr(helper, field) or {}).items():
                result[pc] = result.get(pc, 0) | mask
        return result

    fpscr_maps = dict(pc_fpscr_nzcv=None if any(
        contract.pc_fpscr_nzcv is None for contract in contracts) else merge('pc_fpscr_nzcv'))
    if any(contract.pc_core is None for contract in contracts):
        fpscr_maps.update(pc_core=None, entry_core=None)
    else:
        fpscr_maps.update(pc_core=merge('pc_core'), entry_core=merge('entry_core'))
    if any(contract.pc_nzcv is None for contract in contracts):
        return replace(root, fpscr_mask=fpscr, pc_nzcv=None, **fpscr_maps)
    return replace(root, fpscr_mask=fpscr, **fpscr_maps, entry_nzcv=merge('entry_nzcv'),
                   pc_nzcv=merge('pc_nzcv'),
                   dispatch_call_nzcv=merge('dispatch_call_nzcv'),
                   tail_nzcv=(None if any(c.tail_nzcv is None for c in contracts)
                              else _union_masks(c.tail_nzcv for c in contracts)))


def _union_masks(masks):
    value = 0
    for mask in masks:
        value |= mask
    return value


def load_observation_contracts(emit_library_dir: Path):
    """Return function_id -> contract for one emitted library, or None.

    The facts are the emission's own source analyses: the FP reader proof
    and the per-PC ``nzcv_live`` records. A library emitted without them
    keeps the exact comparison.
    """
    summary = read_json(Path(emit_library_dir) / 'emit-summary.json')
    fp_mask = 0xFFFF_FFFF
    if (summary.get('fp_status_liveness', {}).get('decision') == 'PROVED'
            and summary['fp_status_liveness'].get('contract') == 'cumulative-status-unobserved-v1'):
        fp_mask &= ~FP_CUMULATIVE_STATUS_BITS
    flags = summary.get('guest_optimizations', {}).get('flags')
    fpscr_flags = summary.get('guest_optimizations', {}).get('fpscr_flags')
    registers = summary.get('guest_optimizations', {}).get('registers')
    from .sr_vfp_layout import PACKED, require_layout
    layout = require_layout((summary.get('vfp_layout') or {}).get('layout', PACKED))
    if (fp_mask == 0xFFFF_FFFF and flags is None and fpscr_flags is None and registers is None
            and layout == PACKED):
        return lambda function_id: None
    if fpscr_flags is not None and (flags is None
                                    or fpscr_flags['contract'] != 'aapcs-fpscr-flag-liveness-v1'):
        raise InputError('SR_OBSERVATION_CONTRACT: FPSCR flag liveness needs AAPCS flag facts')
    if registers is not None and (flags is None
                                  or registers['contract'] != 'aapcs-core-register-liveness-v1'):
        raise InputError('SR_OBSERVATION_CONTRACT: register liveness needs AAPCS flag facts')
    entry_nzcv = pcs = returns = dispatch_calls = tails = None
    public = 0
    if flags is not None:
        if flags['contract'] not in {'aapcs-guest-flag-liveness-v1',
                                     'conservative-guest-flag-liveness-v1'}:
            raise InputError(f"SR_OBSERVATION_CONTRACT: unknown flag boundary {flags['contract']}")
        public = 0xF if flags['contract'] == 'conservative-guest-flag-liveness-v1' else 0
        entry_nzcv = {int(key, 16): mask for key, mask in flags['live_entries'].items()}
        returns = flags['live_returns']
        pcs = defaultdict(dict)
        dispatch_calls = defaultdict(dict)
        tails = defaultdict(int)
        fpscr_pcs = defaultdict(dict)
        core_pcs = defaultdict(dict)
        for record in read_jsonl(Path(emit_library_dir) / 'sr-map.jsonl.gz'):
            owner = record['function']
            pc = record['guest_pc']
            # Preserve unknown ownership explicitly: an overlapping helper's
            # dead-bit proof cannot substitute for this owner's missing proof.
            mask = record['nzcv_live'] >> 4 if 'nzcv_live' in record else 0xF
            pcs[owner][pc] = pcs[owner].get(pc, 0) | mask
            if fpscr_flags is not None:
                live = record['fpscr_nzcv_live'] >> 4 if 'fpscr_nzcv_live' in record else 0xF
                fpscr_pcs[owner][pc] = fpscr_pcs[owner].get(pc, 0) | live
            if registers is not None:
                live = record['core_live'] >> 8 if 'core_live' in record else 0x1F
                core_pcs[owner][pc] = core_pcs[owner].get(pc, 0) | live
            transfer = record.get('transfer')
            if transfer in {'dispatch_call', 'call_import'}:
                resume = (pc + record['size']) & ~1
                dispatch_calls[owner][resume] = dispatch_calls[owner].get(resume, 0) | mask
            # Only these forms cannot generate a tail event. Unknown transfer
            # forms remain in the union, and absent liveness stays fully live.
            if transfer not in {'template', 'local', 'elided', 'return',
                                'call', 'call_import', 'dispatch_call', 'image_call'}:
                tails[owner] |= (mask if transfer in {
                    'tail', 'tail_import', 'dispatch_jump_or_return', 'resume',
                    'continuation', 'jump_table', 'local_subroutine_return'} else 0xF)

    fpscr_returns = fpscr_flags['live_returns'] if fpscr_flags is not None else None
    core_entries = core_returns = None
    if registers is not None:
        core_entries = {int(key, 16): mask for key, mask in registers['live_entries'].items()}
        core_returns = registers['live_returns']

    def contract(function_id):
        if flags is None:
            return SrObservationContract(fpscr_mask=fp_mask, vfp_layout=layout)
        fpscr = {}
        if fpscr_flags is not None and function_id in fpscr_pcs:
            fpscr = dict(pc_fpscr_nzcv=fpscr_pcs[function_id],
                         return_fpscr_nzcv=fpscr_returns.get(function_id, 0))
        if registers is not None and function_id in core_pcs:
            # Returns read r0-r3 (results); r12 only when a caller needs it.
            fpscr |= dict(pc_core=core_pcs[function_id], entry_core=core_entries,
                          return_core=0xF | core_returns.get(function_id, 0))
        return SrObservationContract(fpscr_mask=fp_mask, **fpscr, entry_nzcv=entry_nzcv,
                                     vfp_layout=layout,
                                     pc_nzcv=pcs.get(function_id, {}),
                                     return_nzcv=returns.get(function_id, public),
                                     public_nzcv=public,
                                     dispatch_call_nzcv=dispatch_calls.get(function_id, {}),
                                     tail_nzcv=tails.get(function_id, 0)
                                         if function_id in pcs else None)
    return contract


def observation_contract_label(emit_library_dir: Path) -> str | None:
    """Short declaration of the contracts an emission uses, for gate inputs."""
    summary = read_json(Path(emit_library_dir) / 'emit-summary.json')
    parts = []
    if summary.get('fp_status_liveness', {}).get('contract') == 'cumulative-status-unobserved-v1':
        parts.append('cumulative-status-unobserved-v1')
    flags = summary.get('guest_optimizations', {}).get('flags')
    if flags is not None:
        parts.append(flags['contract'])
        parts.append('callsite-flag-observation-v2')
    for key in ('fpscr_flags', 'registers'):
        facts = summary.get('guest_optimizations', {}).get(key)
        if facts is not None:
            parts.append(facts['contract'])
    layout = (summary.get('vfp_layout') or {}).get('layout', 'packed')
    if layout != 'packed':
        parts.append(f'{layout}-unrepresented-d16-d31')
    return '+'.join(parts) or None


_CORE_BITS = ((0, 1), (1, 2), (2, 4), (3, 8), (12, 16))


def _mask_events(events, contract):
    """Clear unobservable event bits; applied identically to both sides."""
    def arguments(values, live):
        return tuple(value if live & (1 << n) else 0 for n, value in enumerate(values))
    return tuple(replace(event, nzcv=event.nzcv & contract.event_nzcv(event),
                         arguments=arguments(event.arguments, contract.event_core(event)))
                 for event in events)


def _event_differences(vector_index, reference_events, target_events):
    differences = []
    for event_index, (expected, actual) in enumerate(zip(reference_events, target_events)):
        fields = (
            ("kind", expected.kind, actual.kind),
            ("target", expected.target, actual.target),
            ("resume_address", expected.resume_address, actual.resume_address),
            ("r0-r3", expected.arguments, actual.arguments),
            ("sp", expected.sp, actual.sp),
            ("nzcv", expected.nzcv, actual.nzcv),
            ("stack_64", expected.stack, actual.stack),
            ("memory_delta", expected.memory_delta, actual.memory_delta),
        )
        differences.extend(
            SrFunctionDifference(vector_index, event_index, field, left, right)
            for field, left, right in fields if left != right
        )
    return differences


def compare_cutoff_prefixes(reference, target, *, observation=None):
    """Compare two event-limit cutoffs up to the shorter recorded prefix.

    A cutoff has no final state; only the events both sides recorded are
    comparable. Both sides must be cutoffs of the same vector.
    """
    if (reference.status != SR_FUNCTION_EVENT_LIMIT or target.status != SR_FUNCTION_EVENT_LIMIT
            or reference.failure_vector_index != target.failure_vector_index):
        return ()
    length = min(len(reference.partial_events), len(target.partial_events))
    left, right = reference.partial_events[:length], target.partial_events[:length]
    if observation is not None:
        left, right = _mask_events(left, observation), _mask_events(right, observation)
    return tuple(_event_differences(reference.failure_vector_index, left, right))


def cutoff_prefix_length(reference, target):
    """Events compared by compare_cutoff_prefixes; zero means nothing was checked."""
    return min(len(reference.partial_events), len(target.partial_events))


def _apply_observation_contract(reference, target, contract):
    """Clear unobservable bits identically on both sides before comparing."""
    def events(result):
        return _mask_events(result.events, contract)
    def final(result, mask, fpscr, core):
        registers = list(result.final.core)
        for number, bit in _CORE_BITS:
            if not core & bit:
                registers[number] = 0
        from .sr_vfp_layout import comparable_view
        return replace(result.final, nzcv=result.final.nzcv & mask,
                       fpscr=result.final.fpscr & fpscr, core=tuple(registers),
                       vectors=comparable_view(result.final.vectors, contract.vfp_layout))
    mask, fpscr = contract.final_nzcv(reference), contract.final_fpscr(reference)
    core = contract.final_core(reference)
    return (replace(reference, events=events(reference),
                    final=final(reference, mask, fpscr, core)),
            replace(target, events=events(target), final=final(target, mask, fpscr, core)))


def compare_function_results(
    reference: SrFunctionVectorResult,
    target: SrFunctionVectorResult,
    *,
    batch: bytes | Callable[[], bytes] | None = None,
    source_isas: Mapping[int, str] | None = None,
    contract_usage: dict[str, int] | None = None,
    observation: SrObservationContract | None = None,
) -> tuple[SrFunctionDifference, ...]:
    raw_reference, raw_target = reference, target
    if observation is not None:
        reference, target = _apply_observation_contract(reference, target, observation)
    if reference.vector_index != target.vector_index:
        return (SrFunctionDifference(
            reference.vector_index, None, "vector_index",
            reference.vector_index, target.vector_index,
        ),)
    differences: list[SrFunctionDifference] = []
    if reference.status != target.status:
        differences.append(SrFunctionDifference(
            reference.vector_index, None, "status", reference.status, target.status
        ))
    if len(reference.events) != len(target.events):
        differences.append(SrFunctionDifference(
            reference.vector_index, None, "event_count",
            len(reference.events), len(target.events),
        ))
    differences.extend(_event_differences(reference.vector_index, reference.events, target.events))
    differences.extend(
        SrFunctionDifference(
            reference.vector_index, None, f"final.{item.field}", item.reference, item.target
        )
        for item in compare_observations(reference.final, target.final)
    )
    if batch is not None and any(item.field == 'final.memory_delta' for item in differences):
        from .sr_function_fault_contract import equivalent_store_abort_memory
        immutable_batch = batch() if callable(batch) else batch
        if equivalent_store_abort_memory(immutable_batch, reference, target, source_isas=source_isas):
            if contract_usage is not None:
                contract_usage['store_abort_memory_vectors'] = contract_usage.get('store_abort_memory_vectors',0)+1
            differences = [item for item in differences if item.field != 'final.memory_delta']
    if (not differences and observation is not None and contract_usage is not None
            and (raw_reference.final.nzcv != raw_target.final.nzcv
                 or raw_reference.final.fpscr != raw_target.final.fpscr
                 or any(left.nzcv != right.nzcv
                        for left, right in zip(raw_reference.events, raw_target.events)))):
        contract_usage["masked_only_differences"] = contract_usage.get("masked_only_differences", 0) + 1
    return tuple(differences)


def compare_function_batches(reference, target, *, batch=None, source_isas=None, contract_usage=None,
                             observation=None):
    """Count exact differences under an optional source-bound abort contract."""
    count = int((reference.status, reference.vector_runs, reference.failure_vector_index,
                 len(reference.results)) != (target.status, target.vector_runs,
                 target.failure_vector_index, len(target.results)))
    return count + sum(len(compare_function_results(a,b,batch=batch,source_isas=source_isas,
                                                    contract_usage=contract_usage,
                                                    observation=observation))
                       for a,b in zip(reference.results,target.results)) + len(
        compare_cutoff_prefixes(reference, target, observation=observation))


def function_cache_results_equivalent(reference, target, *, batch, source_isas=None):
    """Preserve exact cache checks outside a source-proved UNKNOWN store span."""
    if replace(reference, elapsed_nanoseconds=0) == replace(target, elapsed_nanoseconds=0):
        return True
    if replace(reference, elapsed_nanoseconds=0, results=()) != replace(
            target, elapsed_nanoseconds=0, results=()) or len(reference.results)!=len(target.results):
        return False
    from .sr_function_fault_contract import equivalent_store_abort_memory
    return all(a == b or equivalent_store_abort_memory(batch,a,b,source_isas=source_isas)
               for a,b in zip(reference.results,target.results))


def select_stratified_pilot(
    candidates: Sequence[SrFunctionCandidate],
    *,
    count: int = 300,
) -> tuple[SrFunctionCandidate, ...]:
    """Select up to count deterministic multi-shape owners by exact-PC mass.

    A small predeclared repair cohort is its own complete canary. Keep the
    same selection rule for planning and subsequent frozen-plan validation.
    """

    if type(count) is not int or count < 1 or not candidates:
        raise InputError("SR_FUNCTION_PILOT: requested count is invalid")
    count = min(count, len(candidates))
    keys = [(item.library, item.function_id) for item in candidates]
    if len(keys) != len(set(keys)):
        raise InputError("SR_FUNCTION_PILOT: duplicate candidate")
    ordered = sorted(candidates, key=lambda item: (
        -item.exact_pcs, -item.basic_blocks, item.library, item.entry, item.function_id,
    ))
    by_stratum: dict[str, list[SrFunctionCandidate]] = defaultdict(list)
    for item in ordered:
        by_stratum[f"library:{item.library}"].append(item)
        for stratum in item.strata:
            by_stratum[stratum].append(item)
    selected: list[SrFunctionCandidate] = []
    seen: set[tuple[str, str]] = set()
    strata = sorted(by_stratum)
    cursors = {name: 0 for name in strata}
    while len(selected) < count and strata:
        next_strata: list[str] = []
        for name in strata:
            values = by_stratum[name]
            cursor = cursors[name]
            while cursor < len(values) and (values[cursor].library, values[cursor].function_id) in seen:
                cursor += 1
            if cursor < len(values):
                item = values[cursor]
                cursors[name] = cursor + 1
                key = (item.library, item.function_id)
                if key not in seen:
                    seen.add(key)
                    selected.append(item)
                    if len(selected) == count:
                        break
                if cursors[name] < len(values):
                    next_strata.append(name)
        strata = next_strata
    if len(selected) < count:
        for item in ordered:
            key = (item.library, item.function_id)
            if key in seen:
                continue
            seen.add(key)
            selected.append(item)
            if len(selected) == count:
                break
    return tuple(sorted(selected, key=lambda item: (item.library, item.entry, item.function_id)))


def synthetic_call_in_loop(packet):
    """Select a source-proved call inside a backward branch's static span.

    This is a canary shape, not a proof that the branch or call executes.
    Selection depends on source facts and local labels, never owner names.
    """
    calls = sorted({row['branch_instruction_offset']
        for row in (packet.get('extraction_evidence') or {}).get('direct_call_idioms', ())
        if row.get('kind') in {'a32_mov_lr_pc_branch_call', 'a32_pc_to_lr_branch_call',
                               'a32_mov_lr_pc_indirect_load_call'}
        and type(row.get('branch_instruction_offset')) is int})
    if not calls:
        return False
    branches = {'b', 'beq', 'bne', 'bcs', 'bhs', 'bcc', 'blo', 'bmi', 'bpl',
                'bvs', 'bvc', 'bhi', 'bls', 'bge', 'blt', 'bgt', 'ble', 'bal', 'cbz', 'cbnz'}
    for instruction in packet.get('instructions', ()):
        operands, offset = instruction.get('operands', ()), instruction.get('offset')
        if (str(instruction.get('mnemonic', '')).split('.')[0] not in branches
                or type(offset) is not int or not operands):
            continue
        target = operands[-1]
        label = str(target.get('label', ''))
        if target.get('type') != 'target' or not label.startswith('.Lsrc_'):
            continue
        try:
            lower = int(label[len('.Lsrc_'):], 16)
        except ValueError:
            continue
        first = bisect_left(calls, lower)
        if lower < offset and first < len(calls) and calls[first] <= offset:
            return True
    return False


def load_function_candidates(
    *,
    library: str,
    packets: Path,
    emit_library_dir: Path,
    packet_records: Sequence[Mapping[str, Any]] | None = None,
    mapped_pc_values: Mapping[str, Sequence[int]] | None = None,
) -> tuple[SrFunctionCandidate, ...]:
    """Join packet shapes to B1 primary entries and exact mapped-PC counts."""

    entries: dict[str, int] = {}
    entry_keys: set[tuple[int, int]] = set()
    owner_entry_keys: dict[str, set[tuple[int, int]]] = defaultdict(set)
    for record in read_jsonl(emit_library_dir / "entries.jsonl"):
        owner = str(record.get('function', ''))
        key = (int(record['guest']) & ~1, 2 if record.get('mode') == 'thumb' else 1)
        entry_keys.add(key)
        owner_entry_keys[owner].add(key)
        if record.get("kind") != "primary_function_entry":
            continue
        function_id = str(record.get("function", ""))
        if not function_id or function_id in entries:
            raise InputError("SR_FUNCTION_CANDIDATES: primary entry is duplicated")
        entries[function_id] = int(record["guest"])
    pc_counts: Counter[str] = Counter()
    exact_pc_values: dict[str, tuple[int,...]] = {}
    if mapped_pc_values is None:
        grouped: dict[str,set[int]] = defaultdict(set)
        for record in read_jsonl(emit_library_dir / "sr-map.jsonl.gz"):
            function_id = str(record.get("function", ""))
            guest_pc = record.get("guest_pc")
            if type(guest_pc) is not int or not 0 <= guest_pc <= 0xFFFF_FFFF:
                raise InputError("SR_FUNCTION_CANDIDATES: mapped guest PC is invalid")
            pc_counts[function_id] += 1
            grouped[function_id].add(guest_pc)
        exact_pc_values = {key:tuple(sorted(values)) for key,values in grouped.items()}
    else:
        # Reuse canonical tuples directly. Do not rebuild a dictionary and set
        # entry for each of a million PCs just to consume an existing index.
        for function_id,values in mapped_pc_values.items():
            if type(function_id) is not str or not function_id:
                raise InputError('SR_FUNCTION_CANDIDATES: indexed function identifier is invalid')
            values = tuple(values)
            previous,canonical = -1,True
            for pc in values:
                if type(pc) is not int or not 0 <= pc <= 0xffffffff:
                    raise InputError('SR_FUNCTION_CANDIDATES: mapped guest PC is invalid')
                canonical &= pc > previous
                previous = pc
            pc_counts[function_id] = len(values)
            exact_pc_values[function_id] = values if canonical else tuple(sorted(set(values)))
    candidates: list[SrFunctionCandidate] = []
    packet_ids: set[str] = set()
    for packet in read_jsonl(packets) if packet_records is None else packet_records:
        function_id = str(packet.get("function_id", ""))
        if not function_id or function_id in packet_ids:
            raise InputError("SR_FUNCTION_CANDIDATES: packet function is duplicated")
        packet_ids.add(function_id)
        instructions = tuple(packet.get("instructions", ()))
        mnemonics = {
            str(instruction.get("mnemonic", "")).lower()
            for instruction in instructions
        }
        evidence = packet.get("extraction_evidence") or {}
        try:
            entry = entries[function_id]
            exact_pcs = pc_counts[function_id]
        except KeyError as failure:
            raise InputError(
                f"SR_FUNCTION_CANDIDATES: B1 evidence missing for {function_id}"
            ) from failure
        if exact_pcs != len(instructions):
            raise InputError(
                f"SR_FUNCTION_CANDIDATES: mapped-PC count differs for {function_id}"
            )
        candidates.append(SrFunctionCandidate(
            library=library,
            function_id=function_id,
            entry=entry,
            exact_pcs=exact_pcs,
            code_size=int(packet.get("code_size", 0)),
            basic_blocks=int(packet.get("basic_blocks", 0)),
            has_switch=bool(packet.get("has_switch")),
            has_fp=bool(packet.get("has_simd")) or any(
                mnemonic.startswith(("v", "f")) for mnemonic in mnemonics
            ),
            has_indirect=bool(packet.get("has_indirect_control_flow")),
            has_exclusive=any("ldrex" in mnemonic or "strex" in mnemonic for mnemonic in mnemonics),
            owns_eh=bool(evidence.get("unwind")),
            exact_pc_values=exact_pc_values[function_id],
            emission_dir=emit_library_dir.resolve(),
            has_memory=any(
                operand.get('type') == 'memory'
                for instruction in instructions
                for operand in instruction.get('operands', ())
            ),
            has_coprocessor=any(
                operand.get('type') in {'coprocessor', 'coprocessor_register'}
                for instruction in instructions
                for operand in instruction.get('operands', ())
            ),
            has_shared_entry=any(
                (pc, 2 if packet['source_isa'] == 'thumb' else 1) in entry_keys
                and (pc, 2 if packet['source_isa'] == 'thumb' else 1) not in owner_entry_keys[function_id]
                for pc in exact_pc_values[function_id] if pc != entry
            ),
            has_synthetic_call_loop=synthetic_call_in_loop(packet),
        ))
    if packet_ids != set(entries) or packet_ids != set(pc_counts):
        raise InputError("SR_FUNCTION_CANDIDATES: B1 function sets do not match packets")
    return tuple(candidates)


def admit_s_tier_candidates(
    candidates: Sequence[SrFunctionCandidate],
    records: Sequence[Mapping[str, Any]],
) -> tuple[SrFunctionCandidate, ...]:
    """Bind the executable B3 cohort to the complete published S-tier set."""

    by_key = {(item.library, item.function_id): item for item in candidates}
    if len(by_key) != len(candidates):
        raise InputError("SR_FUNCTION_COHORT: duplicate candidate")
    admitted: list[SrFunctionCandidate] = []
    seen: set[tuple[str, str]] = set()
    for record in records:
        key = (str(record.get("library", "")), str(record.get("function_id", "")))
        if key in seen:
            raise InputError("SR_FUNCTION_COHORT: duplicate S-tier function")
        seen.add(key)
        candidate = by_key.get(key)
        if candidate is None:
            raise InputError("SR_FUNCTION_COHORT: S-tier function is outside candidates")
        if (
            record.get("structural_status") != "PASS"
            or record.get("byte_identity_status") != "PASS"
            or record.get("entry") != candidate.entry
            or record.get("exact_pcs") != candidate.exact_pcs
        ):
            raise InputError("SR_FUNCTION_COHORT: S-tier binding differs from candidate")
        admitted.append(candidate)
    if not admitted:
        raise InputError("SR_FUNCTION_COHORT: S-tier cohort is empty")
    return tuple(sorted(admitted, key=lambda item: (
        item.library, item.entry, item.function_id,
    )))


def pilot_promotion_report(
    pilot: Sequence[SrFunctionCandidate],
    all_candidates: Sequence[SrFunctionCandidate],
) -> dict[str, Any]:
    all_keys = {(item.library, item.function_id) for item in all_candidates}
    pilot_keys = {(item.library, item.function_id) for item in pilot}
    if len(pilot_keys) != len(pilot) or not pilot_keys <= all_keys:
        raise InputError("SR_FUNCTION_PILOT: cohort is not a subset of candidates")
    has_exact_sets = [bool(item.exact_pc_values) for item in all_candidates]
    if any(has_exact_sets) and not all(has_exact_sets):
        raise InputError("SR_FUNCTION_PILOT: exact-PC sets are incomplete")
    if all(has_exact_sets):
        denominator_values = {
            (item.library, pc)
            for item in all_candidates for pc in item.exact_pc_values
        }
        numerator_values = {
            (item.library, pc)
            for item in pilot for pc in item.exact_pc_values
        }
        if not numerator_values <= denominator_values:
            raise InputError("SR_FUNCTION_PILOT: exact-PC cohort is outside candidates")
        denominator = len(denominator_values)
        numerator = len(numerator_values)
    else:
        # Synthetic callers without canonical map records retain the legacy
        # non-overlapping-count behavior. Real campaigns always load sets.
        denominator = sum(item.exact_pcs for item in all_candidates)
        numerator = sum(item.exact_pcs for item in pilot)
    strata = Counter(value for item in pilot for value in item.strata)
    return {
        "functions": {"selected": len(pilot), "total": len(all_candidates)},
        "exact_pc": {
            "numerator": numerator,
            "denominator": denominator,
            "ratio": round(numerator / denominator, 9) if denominator else 0.0,
        },
        "mapped_pc_copies": {
            "numerator": sum(item.exact_pcs for item in pilot),
            "denominator": sum(item.exact_pcs for item in all_candidates),
        },
        "strata": dict(sorted(strata.items())),
        "libraries": dict(sorted(Counter(item.library for item in pilot).items())),
    }


def function_evidence_record(
    candidate: SrFunctionCandidate,
    *,
    vectors: int,
    compared_vectors: int,
    covered_blocks: int,
    total_blocks: int,
    differences: Sequence[SrFunctionDifference],
    uncovered_blocks: Sequence[int] = (),
    executed_pc_values: Sequence[int] | None = None,
) -> dict[str, Any]:
    if vectors <= 0 or not 0 <= compared_vectors <= vectors:
        raise InputError("SR_FUNCTION_EVIDENCE: vector counts are invalid")
    if total_blocks <= 0 or not 0 <= covered_blocks <= total_blocks:
        raise InputError("SR_FUNCTION_EVIDENCE: block counts are invalid")
    uncovered = tuple(sorted(set(uncovered_blocks)))
    if any(not 0 <= value <= 0xFFFF_FFFF for value in uncovered):
        raise InputError("SR_FUNCTION_EVIDENCE: uncovered block is invalid")
    coverage = covered_blocks / total_blocks
    comparison_passed = compared_vectors == vectors and not differences
    coverage_admitted = len(uncovered) == total_blocks - covered_blocks
    result = {
        "schema_version": 1,
        "library": candidate.library,
        "function_id": candidate.function_id,
        "entry": candidate.entry,
        "exact_pcs": candidate.exact_pcs,
        "vectors": vectors,
        "compared_vectors": compared_vectors,
        "event_differences": len(differences),
        "coverage": {
            "covered_blocks": covered_blocks,
            "total_blocks": total_blocks,
            "ratio": round(coverage, 9),
            "uncovered_blocks": list(uncovered),
            "explicit_uncovered_list": bool(uncovered),
        },
        "decision": "PASS" if comparison_passed and coverage_admitted else "FAIL",
        "reason": (
            "passed" if comparison_passed and coverage_admitted and not uncovered else
            "passed_with_explicit_uncovered_blocks" if comparison_passed and coverage_admitted else
            "differential_mismatch" if differences else
            "comparison_incomplete" if compared_vectors != vectors else
            "incomplete_uncovered_block_list"
        ),
    }
    if executed_pc_values is not None:
        result["coverage"]["executed_pc_values"] = list(executed_pc_values)
    return result


def validate_function_plan(
    records: Sequence[Mapping[str, Any]], summary: Mapping[str, Any],
    candidates: Mapping[tuple[str, str], SrFunctionCandidate], *, scope: str = "frozen_pilot",
    packet_records: Mapping[str, Sequence[Mapping[str, Any]]] | None = None,
) -> tuple[SrFunctionCandidate, ...]:
    """Bind one immutable predeclared plan to the current mapped-PC sets."""
    promotion = summary.get("pilot", {})
    policy = promotion.get('cohort_policy')
    if policy is not None:
        from .sr_curl_deferral import POLICY, PRIVATE_POLICY, is_curl_owner, is_curl_namespace, private_curl_helpers
        counts=('original_functions','eligible_functions','deferred_functions',
                'original_exact_pcs','eligible_exact_pcs','deferred_exact_pcs','shared_exact_pcs')
        if not isinstance(policy, dict) or any(type(policy.get(k)) is not int or policy[k] < 0 for k in counts):
            raise InputError('SR_FUNCTION_PLAN: curl deferral counts invalid')
        helpers = frozenset()
        if policy.get('name') == PRIVATE_POLICY:
            if packet_records is None:
                raise InputError('SR_FUNCTION_PLAN: private curl packet proof required')
            helpers = private_curl_helpers(packet_records)
            expected_helpers = [dict(library=library, function_id=function_id) for library, function_id in sorted(helpers)]
            if policy.get('private_helpers') != expected_helpers:
                raise InputError('SR_FUNCTION_PLAN: private curl ownership proof differs')
            if any(is_curl_namespace(str(r.get('function_id', '')).rsplit(':', 1)[-1])
                   or (r.get('library'), r.get('function_id')) in helpers for r in records):
                raise InputError('SR_FUNCTION_PLAN: private curl deferral differs')
        if (not isinstance(policy, dict) or policy.get('name') not in {POLICY, PRIVATE_POLICY}
            or policy.get('original_equivalence') is not False
            or any(is_curl_owner(str(r.get('function_id', ''))) for r in records)
            or policy.get('eligible_functions') != summary.get('cohort', {}).get('functions')
            or policy.get('eligible_exact_pcs') != promotion.get('exact_pc', {}).get('denominator')
            or policy['original_functions'] != policy['eligible_functions'] + policy['deferred_functions']
            or policy['original_exact_pcs'] != policy['eligible_exact_pcs'] + policy['deferred_exact_pcs'] - policy['shared_exact_pcs']
            or policy['shared_exact_pcs'] > min(policy['eligible_exact_pcs'],policy['deferred_exact_pcs'])):
            raise InputError('SR_FUNCTION_PLAN: curl deferral policy differs')
    if (summary.get("decision") != "READY" or not records
        or summary.get("artifact_identity") != stable_digest({"pilot": list(records), "cohort": promotion})):
        raise InputError("SR_FUNCTION_PLAN: frozen artifact binding differs")
    selected = []
    seen = set()
    for record in records:
        key = (str(record.get("library", "")), str(record.get("function_id", "")))
        candidate = candidates.get(key)
        if key in seen or candidate is None or not candidate.exact_pc_values:
            raise InputError("SR_FUNCTION_PLAN: duplicate, absent, or unbound function")
        seen.add(key)
        if (record.get("entry") != candidate.entry
            or record.get("exact_pcs") != len(candidate.exact_pc_values)
            or record.get("mapped_pc_copies") != candidate.exact_pcs):
            raise InputError("SR_FUNCTION_PLAN: current candidate binding differs")
        selected.append(candidate)
    numerator = len({(item.library, pc) for item in selected for pc in item.exact_pc_values})
    exact = promotion.get("exact_pc", {})
    if (promotion.get("functions", {}).get("selected") != len(records)
        or exact.get("numerator") != numerator
        or type(exact.get("denominator")) is not int or exact["denominator"] < numerator):
        raise InputError("SR_FUNCTION_PLAN: exact-PC declaration differs")
    if scope == "frozen_pilot":
        if summary.get("scope", "frozen_pilot") != scope:
            raise InputError("SR_FUNCTION_PLAN: stratified pilot is incomplete")
        if promotion.get('affected_functions') is not None:
            from .sr_affected_functions import validate_affected_function_cohort
            affected = validate_affected_function_cohort(
                tuple(candidates.values()), promotion['affected_functions'])
            sampling = promotion.get('sampling')
            if sampling is not None:
                # A sampled campaign plan is frozen from emitted sources before
                # execution (sr_function_pilot_plan --change-cover). Bind its
                # members and report to the reconstructed affected cohort.
                if (not isinstance(sampling, dict) or sampling.get('policy') != 'change-cover-v1'
                        or not seen <= {(c.library, c.function_id) for c in affected}
                        or promotion != {
                            **pilot_promotion_report(selected, affected),
                            'affected_functions': promotion['affected_functions'],
                            'sampling': sampling,
                        }
                        or summary.get('cohort', {}).get('functions') != len(affected)):
                    raise InputError('SR_FUNCTION_PLAN: sampled affected campaign membership differs')
                return tuple(selected)
            expected = select_stratified_pilot(affected, count=300)
            if (seen != {(c.library, c.function_id) for c in expected}
                    or promotion != {
                        **pilot_promotion_report(expected, affected),
                        'affected_functions': promotion['affected_functions'],
                    }
                    or summary.get('cohort', {}).get('functions') != len(affected)):
                raise InputError('SR_FUNCTION_PLAN: affected canary membership differs')
        elif len(records) != 300:
            # Only an independently reconstructed affected cohort can justify
            # a smaller pilot. Ordinary product pilots keep the existing gate.
            raise InputError("SR_FUNCTION_PLAN: stratified pilot is incomplete")
    elif scope == 'affected_functions':
        from .sr_affected_functions import validate_affected_function_cohort
        affected = validate_affected_function_cohort(
            tuple(candidates.values()), promotion.get('affected_functions'))
        if (policy is not None or summary.get('scope') != scope
                or seen != {(c.library, c.function_id) for c in affected}
                or len(records) != summary.get('cohort', {}).get('functions')
                or promotion.get('functions', {}).get('total') != len(records)
                or numerator != exact['denominator']):
            raise InputError('SR_FUNCTION_PLAN: complete affected-function cohort required')
    elif scope in {"all_s_tier", "all_non_curl"}:
        if (scope == 'all_non_curl') != (policy is not None):
            raise InputError('SR_FUNCTION_PLAN: deferred scope cannot claim complete S-tier')
        if (summary.get("scope") != scope
            or len(records) != summary.get("cohort", {}).get("functions")
            or promotion.get("functions", {}).get("total") != len(records)
            or numerator != exact["denominator"]):
            raise InputError("SR_FUNCTION_PLAN: complete S-tier cohort is required")
    else:
        raise InputError("SR_FUNCTION_PLAN: unknown scope")
    return tuple(selected)


def publish_d_tier(
    records: Sequence[Mapping[str, Any]],
    output_dir: Path,
    *, exact_pc_gate: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Publish D-tier only from a complete all-pass function cohort."""

    output_dir = output_dir.resolve()
    if output_dir.exists() and any(output_dir.iterdir()):
        raise InputError(f"SR_FUNCTION_OUTPUT: output namespace is not empty: {output_dir}")
    if not records or any(record.get("decision") != "PASS" for record in records):
        raise InputError("SR_FUNCTION_D_TIER: every predeclared function must pass")
    keys = [(str(record["library"]), str(record["function_id"])) for record in records]
    if len(keys) != len(set(keys)):
        raise InputError("SR_FUNCTION_D_TIER: duplicate function evidence")
    ordered = sorted((dict(record) for record in records), key=lambda item: (
        item["library"], item["entry"], item["function_id"],
    ))
    mapped_pcs = sum(int(record["exact_pcs"]) for record in ordered)
    if exact_pc_gate is not None:
        exact = exact_pc_gate.get("exact_pc", {})
        if (exact_pc_gate.get("decision") != "PASS" or exact_pc_gate.get("scope") != "all_s_tier"
            or exact_pc_gate.get("functions") != len(ordered)
            or exact_pc_gate.get("canonical_evidence_identity") != canonical_evidence_identity(ordered)
            or type(exact.get("numerator")) is not int
            or not 0 < exact["numerator"] <= mapped_pcs
            or exact.get("denominator") != exact["numerator"]):
            raise InputError("SR_FUNCTION_D_TIER: complete canonical exact-PC gate is required")
    output_dir.mkdir(parents=True, exist_ok=True)
    write_jsonl(output_dir / "sr-d-tier-functions.jsonl", ordered)
    exact_pcs = exact_pc_gate["exact_pc"]["numerator"] if exact_pc_gate else mapped_pcs
    summary = {
        "schema_version": 1,
        "decision": "PASS",
        "functions": len(ordered),
        "exact_pcs": exact_pcs,
        "mapped_pc_copies": mapped_pcs,
        "vectors": sum(int(record["vectors"]) for record in ordered),
        "masked_only_differences": sum(record.get("masked_only_differences", 0) for record in ordered),
        "functions_with_uncovered_blocks": sum(
            bool(record["coverage"]["uncovered_blocks"]) for record in ordered
        ),
        "artifact_identity": stable_digest({"records": ordered}),
    }
    if exact_pc_gate is not None:
        summary["exact_pc"] = dict(exact_pc_gate["exact_pc"])
        if "coverage_policy" in exact_pc_gate:
            summary["coverage_policy"] = exact_pc_gate["coverage_policy"]
    write_json(output_dir / "sr-b3-summary.json", summary)
    return summary


# Wall-clock-bounded coverage search: the attempt count varies between runs
# with identical selected inputs, coverage and results. Kept, not identity.
CANONICAL_TIMING_FIELDS = frozenset({"coverage_rejected_inputs"})


def canonical_evidence_identity(ordered) -> str:
    return stable_digest({"records": [
        {key: value for key, value in record.items() if key not in CANONICAL_TIMING_FIELDS}
        for record in ordered]})


def measure_function_campaign_exact_pc_gate(
    plan: Sequence[Mapping[str, Any]], plan_summary: Mapping[str, Any],
    evidence: Sequence[Mapping[str, Any]], run_summary: Mapping[str, Any],
    candidates: Mapping[tuple[str, str], SrFunctionCandidate], *, scope: str,
    packet_records: Mapping[str, Sequence[Mapping[str, Any]]] | None = None,
) -> dict[str, Any]:
    """Measure promotion only after validating the whole frozen campaign.

    No successful-prefix filtering is permitted. Exact PCs are the union of
    immutable candidate map sets, not the sum of overlapping owner counts.
    Canonical merging is independent of remote completion/record order.
    """
    selected = validate_function_plan(plan, plan_summary, candidates, scope=scope, packet_records=packet_records)
    completed_flag = "predeclared_pilot_completed" if scope == "frozen_pilot" else "predeclared_cohort_completed"
    checkpoint_policy = run_summary.get('stage_checkpoint_policy', 'disabled')
    checkpoint_hits = run_summary.get('stage_checkpoint_hits', 0)
    if (run_summary.get("decision") != "PASS" or run_summary.get("scope") != scope
        or run_summary.get(completed_flag) is not True
        or run_summary.get("stop_reason") != "completed"
        or run_summary.get("functions_planned") != len(plan)
        or run_summary.get("functions_completed") != len(plan)
        or run_summary.get("differential_differences") != 0
        or run_summary.get("cache_hits") != 0
        or run_summary.get("cache_read_policy", "fresh") != "fresh"
        or checkpoint_policy not in {'disabled', 'identity-bound-terminal-prefix-v1'}
        or type(checkpoint_hits) is not int or not 0 <= checkpoint_hits <= len(plan)
        or checkpoint_policy == 'disabled' and checkpoint_hits != 0
        or run_summary.get("plan_identity", plan_summary["artifact_identity"]) != plan_summary["artifact_identity"]
        or run_summary.get("artifact_identity") != stable_digest({"evidence": list(evidence)})):
        raise InputError("SR_FUNCTION_ACCEPT: complete fresh identity-bound campaign is required")
    by_key = {}
    for record in evidence:
        key = (str(record.get("library", "")), str(record.get("function_id", "")))
        if key in by_key:
            raise InputError("SR_FUNCTION_ACCEPT: duplicate function evidence")
        by_key[key] = record
    if set(by_key) != {(item.library, item.function_id) for item in selected}:
        raise InputError("SR_FUNCTION_ACCEPT: evidence differs from the predeclared cohort")
    executed_pcs: set[tuple[str, int]] = set()
    coverage_available = True
    requires_coverage = (run_summary.get("input_contract") or {}).get("coverage_evidence") == "mapped-block-pcs-v1"
    for candidate in selected:
        record = by_key[(candidate.library, candidate.function_id)]
        if (run_summary.get("input_contract") is not None
                and record.get("input_contract") != run_summary["input_contract"]):
            raise InputError("SR_FUNCTION_ACCEPT: predeclared input contract differs")
        vectors = record.get("vectors")
        coverage = record.get("coverage", {})
        covered, total = coverage.get("covered_blocks"), coverage.get("total_blocks")
        uncovered = coverage.get("uncovered_blocks", [])
        if (record.get("decision") != "PASS" or record.get("entry") != candidate.entry
            or record.get("exact_pcs") != candidate.exact_pcs
            or type(vectors) is not int or vectors <= 0
            or record.get("compared_vectors") != vectors or record.get("event_differences") != 0
            or type(covered) is not int or type(total) is not int
            or not 0 <= covered <= total or total <= 0):
            raise InputError("SR_FUNCTION_ACCEPT: function comparison/coverage binding differs")
        ratio = covered / total
        if (not isinstance(uncovered, list) or any(type(pc) is not int or not 0 <= pc <= 0xFFFFFFFF for pc in uncovered)
            or len(uncovered) != len(set(uncovered))
            or len(uncovered) != total - covered
            or not isinstance(coverage.get("ratio"), (int, float))
            or not math.isfinite(coverage["ratio"])
            or abs(coverage["ratio"] - ratio) > 1e-9):
            raise InputError("SR_FUNCTION_ACCEPT: complete coverage or explicit uncovered list is required")
        executed = coverage.get("executed_pc_values")
        masked = record.get("masked_only_differences")
        if ((masked is not None or requires_coverage)
                and (type(masked) is not int or not 0 <= masked <= vectors)):
            raise InputError("SR_FUNCTION_ACCEPT: masked-only difference count is invalid")
        if executed is None:
            coverage_available = False
            if requires_coverage:
                raise InputError("SR_FUNCTION_ACCEPT: executed-PC coverage evidence is missing")
            continue
        mapped = set(candidate.exact_pc_values)
        if (not isinstance(executed, list)
                or any(type(pc) is not int or pc not in mapped for pc in executed)
                or executed != sorted(set(executed))
                or not set(uncovered).isdisjoint(executed)
                or (covered == 0 and executed)
                or (covered == total and len(executed) != len(mapped))):
            raise InputError("SR_FUNCTION_ACCEPT: executed-PC coverage binding differs")
        executed_pcs.update((candidate.library, pc) for pc in executed)
    ordered = sorted((dict(record) for record in evidence), key=lambda item: (
        item["library"], item["entry"], item["function_id"],
    ))
    vectors = sum(int(item["vectors"]) for item in ordered)
    if run_summary.get("vectors") != vectors:
        raise InputError("SR_FUNCTION_ACCEPT: vector aggregate differs")
    pcs = {(item.library, pc) for item in selected for pc in item.exact_pc_values}
    planned = int(plan_summary["pilot"]["exact_pc"]["numerator"])
    if len(pcs) != planned:
        raise InputError("SR_FUNCTION_ACCEPT: exact-PC promotion differs")
    gate = {
        "decision": "PASS", "scope": scope, "functions": len(ordered), "vectors": vectors,
        "exact_pc": {"numerator": len(pcs), "denominator": planned, "ratio": 1.0},
        "static_exact_pc": dict(plan_summary["pilot"]["exact_pc"]),
        "mapped_pc_copies": sum(int(item["exact_pcs"]) for item in ordered),
        "canonical_evidence_identity": canonical_evidence_identity(ordered),
    }
    if coverage_available:
        gate["coverage_policy"] = "label-pcs-in-uncovered-blocks-static-only"
        gate["exact_pc"].update(
            executed=len(executed_pcs),
            static_only=planned - len(executed_pcs),
            executed_ratio=round(len(executed_pcs) / planned, 9) if planned else 0.0,
        )
    masked_counts = [item.get("masked_only_differences") for item in ordered]
    if all(type(count) is int for count in masked_counts):
        gate["masked_only_differences"] = sum(masked_counts)
    if run_summary.get("input_contract") is not None:
        gate["input_contract"] = dict(run_summary["input_contract"])
    return gate


def prerequisite_report(
    *,
    s_tier: Path,
    f_tier: Path,
    images: Sequence[Path],
    boundary_objects: Path,
    target_runner: Path,
) -> dict[str, Any]:
    inputs = {
        "s_tier": s_tier,
        "f_tier": f_tier,
        "boundary_objects": boundary_objects,
        "target_runner": target_runner,
        **{f"image_{index}": path for index, path in enumerate(images)},
    }
    missing = [label for label, path in inputs.items() if not path.is_file()]
    empty = [label for label, path in inputs.items() if path.is_file() and path.stat().st_size == 0]
    return {
        "decision": "READY" if not missing and not empty else "BLOCKED",
        "required_inputs": len(inputs),
        "present_inputs": len(inputs) - len(missing) - len(empty),
        "missing_categories": missing,
        "empty_categories": empty,
    }


class SrFunctionTransportError(InputError):
    """No valid response was received; remote commit state may be unknown."""


class SrFunctionJobResourceUnavailable(InputError):
    """The worker could not admit native resources for an accepted job before
    it produced a result (allocator, pipes or fork). Nothing was kept; a fresh
    job of the same immutable batch is a scheduling retry, not reexecution of
    an observed result."""


class SrFunctionJobMissing(InputError):
    """A submitted isolated function job vanished before result recovery."""


class SrFunctionSessionChanged(InputError):
    """Submission was rejected because its worker session is no longer live."""


def _function_artifact_copy_prefix(batch: bytes, base: tuple[str, bytes, int]):
    """Reuse the exact common suffix, including unchanged batch metadata.

    Page content is the large, stable suffix. Once it matches, trim equal
    metadata too: changing generator coordinates often needs only the ABI
    header. The existing whole-artifact verification still binds every byte.
    """
    content_offset = _INPUT_HEADER.unpack_from(batch)[21]
    previous, previous_offset = base[1], base[2]
    if (not 128 <= content_offset <= len(batch)
        or not 128 <= previous_offset <= len(previous)
        or len(batch) - content_offset < 4096
        or len(batch) - content_offset != len(previous) - previous_offset
        or batch[content_offset:] != previous[previous_offset:]):
        return None
    maximum = min(content_offset, previous_offset) - 128
    if batch[content_offset-maximum:content_offset] == previous[previous_offset-maximum:previous_offset]:
        shared = maximum
    else:
        # Suffix equality is monotone. Search only metadata, never repeatedly
        # compare the already matched multi-megabyte page image.
        shared, high = 0, maximum - 1
        while shared < high:
            middle = (shared + high + 1) // 2
            if batch[content_offset-middle:content_offset] == previous[previous_offset-middle:previous_offset]:
                shared = middle
            else:
                high = middle - 1
    return content_offset - shared, previous_offset - shared


def _function_batch_pages(batch: bytes, header=None):
    """Read the bounded page table of an immutable function batch."""
    if len(batch) < SR_FUNCTION_INPUT_HEADER_BYTES:
        raise InputError('SR_FUNCTION_CLIENT: batch is truncated')
    header = _INPUT_HEADER.unpack_from(batch) if header is None else header
    offset, count = header[18], header[13]
    end = offset + count * SR_FUNCTION_PAGE_BYTES
    if offset < SR_FUNCTION_INPUT_HEADER_BYTES or count > 32768 or end > len(batch):
        raise InputError('SR_FUNCTION_CLIENT: page table binding is invalid')
    return _PAGE.iter_unpack(memoryview(batch)[offset:end])


def function_batch_has_kernel_guards(batch: bytes, header=None) -> bool:
    return any(content == SR_FUNCTION_GUARD_CONTENT and address + size > 0xffff0000
               for address, size, _, content in _function_batch_pages(batch, header))


# Match all A32 STREX/STLEX widths and both Thumb first halfwords. A Thumb
# instruction can straddle mappings. False positives only require fresh evidence.
_ARM_EXCLUSIVE_STORE = re.compile(
    rb"(?=[\x90-\x9f][\x0e\x0f][\x80-\x8f\xa0-\xaf\xc0-\xcf\xe0-\xef]"
    rb"[\x01\x11\x21\x31\x41\x51\x61\x71\x81\x91\xa1\xb1\xc1\xd1\xe1\xf1])"
)
_THUMB_EXCLUSIVE_STORE = re.compile(rb"[\x40-\x4f\xc0-\xcf]\xe8")


def function_batch_may_store_exclusively(batch: bytes, header=None) -> bool:
    pages = _function_batch_pages(batch, header)
    data_offset = (_INPUT_HEADER.unpack_from(batch) if header is None else header)[21]
    for _, size, permissions, content in pages:
        if not permissions & SR_FUNCTION_PAGE_EXECUTE:
            continue
        if permissions & SR_FUNCTION_PAGE_WRITE or content == SR_FUNCTION_GENERATED_CONTENT:
            return True
        end = content + size
        if content < data_offset or end > len(batch):
            raise InputError("SR_FUNCTION_CLIENT: executable page content is unbound")
        if (any((match.start() - content) % 4 == 0
                for match in _ARM_EXCLUSIVE_STORE.finditer(batch, content, end))
            or any((match.start() - content) % 2 == 0
                   for match in _THUMB_EXCLUSIVE_STORE.finditer(batch, content, end))):
            return True
    return False


def function_result_cache_key(batch_identity, capability_identity, *, kernel_guards=False, exclusive_stores=False):
    # Keep the original key for batches outside the repaired source contracts.
    binding = dict(schema=SR_FUNCTION_RESULT_CACHE_SCHEMA,
        function_abi_version=SR_FUNCTION_ABI_VERSION,
        vector_generator_version=SR_FUNCTION_VECTOR_GENERATOR_VERSION,
        execution_semantics_version=SR_FUNCTION_EXECUTION_SEMANTICS_VERSION,
        capability_identity=capability_identity, batch_identity=batch_identity)
    if kernel_guards:
        binding['kernel_guard_contract'] = SR_FUNCTION_KERNEL_GUARD_POLICY
    if exclusive_stores:
        binding['exclusive_store_contract'] = 'nonfaulting-writes-v1'
    return stable_digest(binding)


class ResultAcknowledgements:
    """Bound leased result releases after their bytes have been validated and saved.

    Only small request bindings enter this queue. Errors remain fatal, and a
    drain is required before campaign success or another process fork.
    """
    def __init__(self, acknowledge, capacity):
        if type(capacity) is not int or not 1 <= capacity <= 64:
            raise InputError('SR_FUNCTION_CLIENT: invalid acknowledgment capacity')
        self.acknowledge, self.capacity = acknowledge, capacity
        self.condition = threading.Condition()
        self.pending = 0
        self.submitted = self.completed = self.peak_pending = 0
        self.failure = None
        self.closed = False
        # Four channels fit the worker's native-worker-plus-four
        # persistent HTTP allowance. Two release threads can themselves become
        # the bottleneck when short jobs finish together.
        self.executor = ThreadPoolExecutor(max_workers=min(4, capacity),
                                           thread_name_prefix='sr-result-ack')

    def check(self):
        with self.condition:
            if self.failure is not None:
                raise self.failure

    def submit(self, job, binding):
        with self.condition:
            while self.pending >= self.capacity and self.failure is None and not self.closed:
                self.condition.wait()
            if self.failure is not None:
                raise self.failure
            if self.closed:
                raise InputError('SR_FUNCTION_CLIENT: acknowledgments already drained')
            future = self.executor.submit(self.acknowledge, job, binding)
            self.pending += 1
            self.submitted += 1
            self.peak_pending = max(self.peak_pending, self.pending)
        # A fast future can invoke its callback immediately; register outside
        # the condition lock so completion never deadlocks the submitting thread.
        future.add_done_callback(self._completed)

    def _completed(self, future):
        failure = future.exception()
        with self.condition:
            self.pending -= 1
            self.completed += 1
            if self.failure is None and failure is not None:
                self.failure = failure
            self.condition.notify_all()

    def drain(self):
        with self.condition:
            self.closed = True
            self.condition.notify_all()
        self.executor.shutdown(wait=True)
        self.check()

    def snapshot(self):
        with self.condition:
            return dict(pending=self.pending, submitted=self.submitted,
                        completed=self.completed, peak_pending=self.peak_pending,
                        failed=int(self.failure is not None))


class SrFunctionHttpClient:
    """Authenticated B3 source runner using one blocking wait, never polling."""

    # With nothing of ours on the worker it has reclaimed all idle memory;
    # what remains are admission leases of abandoned requests (60 s).
    CAPACITY_ALONE_WAIT_SECONDS = 120.0
    UPLOAD_CHUNK_BYTES = 256 * 1024

    def __init__(
        self,
        endpoint: str,
        token: str,
        cache_dir: Path,
        *,
        cache_read_policy: str = "reuse",
        cache_max_bytes: int | None = None,
        cache_reserve_bytes: int = 1024 * 1024**2,
        control_timeout_seconds: float = 3.0,
        fault_source_isas: Mapping[int, str] | None = None,
    ):
        if not endpoint or not token:
            raise InputError("SR_FUNCTION_CLIENT: endpoint and token are required")
        if cache_read_policy not in {"reuse", "fresh"}:
            raise InputError("SR_FUNCTION_CLIENT: cache-read policy is invalid")
        if not isinstance(control_timeout_seconds,(int,float)) or not math.isfinite(control_timeout_seconds) or not 1 <= control_timeout_seconds <= 60:
            raise InputError('SR_FUNCTION_CLIENT: control timeout must be 1..60 seconds')
        self.fault_source_isas = dict(fault_source_isas or {})
        self.control_timeout_seconds = float(control_timeout_seconds)
        from .sr_http_transport import worker_endpoint
        self.endpoint = worker_endpoint(endpoint)
        self.token = token
        self.cache_dir = cache_dir.resolve()
        self.cache_read_policy = cache_read_policy
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        from .sr_work_cache import BoundedWorkCache
        self.cache_store = BoundedWorkCache(self.cache_dir, max_bytes=cache_max_bytes,
                                          reserve_bytes=cache_reserve_bytes)
        self._artifact_base_lock = threading.Lock()
        # Uploads allocate/copy request bodies in the Android parent process.
        # Bound that pressure independently of native execution concurrency.
        self._artifact_upload_slots = threading.BoundedSemaphore(2)
        self._artifact_base = None
        self._resident_artifacts = OrderedDict()
        self._artifact_routes = Counter()
        self._artifact_preparation_seconds = 0.0
        self._artifact_admission_wait_seconds = 0.0
        self._http_metrics_lock = threading.Lock()
        self._http_metrics = {}
        self._active_function_jobs = set()
        self._active_jobs_lock = threading.Lock()
        self._session_recovery_lock = threading.Lock()
        self._campaign_stopped = threading.Event()
        from .sr_http_transport import WorkerHttpTransport, WorkerJobClient
        self._http_transport = WorkerHttpTransport(self.endpoint)
        self._job_client = WorkerJobClient(self.endpoint, self.token, transport=self._http_transport)
        self.capabilities = self._request_recoverable("GET", "/v1/sr-function/capabilities")
        self._http_transport.keepalive = self.capabilities.get('function_transport',{}).get('http_keepalive_version') == 1
        if (
            self.capabilities.get("provider_profile") != "a32_function_batch_v1"
            or self.capabilities.get("function_abi_version") != SR_FUNCTION_ABI_VERSION
            or self.capabilities.get("vector_generator_version") !=
                SR_FUNCTION_VECTOR_GENERATOR_VERSION
            or self.capabilities.get("execution_semantics_version") !=
                SR_FUNCTION_EXECUTION_SEMANTICS_VERSION
            or not self.capabilities.get("job_submission_available")
        ):
            raise InputError("SR_FUNCTION_CLIENT: worker capability is stale or unavailable")
        limits = self.capabilities.get("limits")
        upload = self.capabilities.get("artifact_upload")
        if (
            not isinstance(limits, dict)
            or not isinstance(upload, dict)
            or not upload.get("sequential_chunks")
            or not upload.get("artifact_boundary_sha256")
            or limits.get("max_address_reservation_attempts") != 3
        ):
            raise InputError("SR_FUNCTION_CLIENT: worker execution contract is incomplete")

    @property
    def max_concurrency(self) -> int:
        value = self.capabilities["limits"].get("max_concurrency")
        if type(value) is not int or not 1 <= value <= 64:
            raise InputError("SR_FUNCTION_CLIENT: advertised concurrency is invalid")
        return value

    def execute(
        self,
        batch: bytes,
        *,
        run_label: str,
        progress_callback: Callable[[Mapping[str, Any]], object] | None = None,
        raw_result: bool = False,
        force_fresh: bool = False,
        max_wall_time_ms: int | None = None,
        recover_missing_job: bool = False,
    ) -> tuple[SrFunctionBatchResult | bytes, bool, float]:
        """Run one batch, with bounded recovery of a lost worker session.

        A restarted worker may lose its in-memory jobs. Repeat only the exact
        isolated input, freshly, after validating the unchanged semantic
        capabilities. No returned native failure is retried. Coverage guidance
        may also recover a missing job in the same session; it promotes no PCs.
        ADDRESS_BUSY is an empty, pre-execution reservation failure. Preserve
        its rejected bytes and retry the identical batch in a fresh job only.
        """
        self.check_result_acknowledgements()
        if recover_missing_job and not force_fresh:
            raise InputError('SR_FUNCTION_CLIENT: missing-job recovery requires fresh execution')
        missing_recoveries = 0
        address_recoveries = 0
        resource_recoveries = 0
        resource_deadline = resource_progress = None
        started = time.monotonic()
        while True:
            session_generation = self.capabilities.get('worker_session_generation')
            try:
                value, hit, seconds = self._execute_once(batch, run_label=run_label,
                    progress_callback=progress_callback, raw_result=raw_result,
                    force_fresh=(force_fresh or address_recoveries > 0 or missing_recoveries > 0
                                 or resource_recoveries > 0),
                    max_wall_time_ms=max_wall_time_ms)
            except SrFunctionJobResourceUnavailable:
                # Same contract as an admission rejection: lower concurrency and
                # retry freshly while other jobs can release memory; any worker
                # completion restarts the window. Alone, the worker has already
                # reclaimed all idle memory, so only short leases can still free.
                admission = getattr(self, '_remote_admission', None)
                busy = admission.pressure() if admission is not None else False
                marker = admission.progress_marker() if admission is not None else None
                now = time.monotonic()
                if resource_deadline is None or marker != resource_progress:
                    resource_progress = marker
                    resource_deadline = now + (getattr(self, 'capacity_busy_wait_seconds', 330.0)
                                               if busy else self.CAPACITY_ALONE_WAIT_SECONDS)
                if now >= resource_deadline:
                    raise
                resource_recoveries += 1
                delay = min(2 ** min(resource_recoveries - 1, 3), 8)
                print('sr-function-resource recovery=%d fresh_execution=true backoff_seconds=%d' % (
                    resource_recoveries, delay), flush=True)
                if self._campaign_stopped.wait(delay):
                    raise SrFunctionTransportError('SR_FUNCTION_CLIENT: campaign stopped')
                continue
            except (SrFunctionJobMissing, SrFunctionSessionChanged) as failure:
                if missing_recoveries == 2:
                    raise
                previous_generation = getattr(failure, 'worker_session_generation', session_generation)
                restarted = self._recover_worker_session(previous_generation)
                if not restarted and not (
                        recover_missing_job and isinstance(failure, SrFunctionJobMissing)):
                    raise
                missing_recoveries += 1
                delay = 2**(missing_recoveries-1)
                print('sr-function-session missing_job_recovery=%d/%d '
                      'worker_restarted=%s fresh_execution=true backoff_seconds=%d' % (
                          missing_recoveries, 2, str(restarted).lower(), delay), flush=True)
                if self._campaign_stopped.wait(delay):
                    raise SrFunctionTransportError('SR_FUNCTION_CLIENT: campaign stopped')
                continue
            status = _OUTPUT_HEADER.unpack_from(value)[4] if raw_result else value.status
            if status != SR_FUNCTION_ADDRESS_BUSY or address_recoveries == 2:
                elapsed = time.monotonic()-started if (missing_recoveries or address_recoveries) else seconds
                return value, hit, elapsed
            address_recoveries += 1
            delay = 2**(address_recoveries-1)
            print('sr-function-reservation recovery=%d/2 vectors_executed=0 '
                  'backoff_seconds=%d' % (address_recoveries, delay), flush=True)
            if self._campaign_stopped.wait(delay):
                raise SrFunctionTransportError('SR_FUNCTION_CLIENT: campaign stopped')

    def _recover_worker_session(self, previous_generation):
        """Rebind only the live session; preserve all semantic/cache identities."""
        with self._session_recovery_lock:
            current = self._request_recoverable('GET', '/v1/sr-function/capabilities')
            old_contract = {k: v for k, v in self.capabilities.items()
                            if k != 'worker_session_generation'}
            new_contract = {k: v for k, v in current.items()
                            if k != 'worker_session_generation'}
            generation = current.get('worker_session_generation')
            if (type(generation) is not int or generation < 1
                    or old_contract != new_contract):
                raise InputError('SR_FUNCTION_CLIENT: worker execution contract changed during recovery')
            self.capabilities = current
            if generation != previous_generation:
                with self._artifact_base_lock:
                    self._artifact_base = None
                    getattr(self, '_resident_artifacts', {}).clear()
            return generation != previous_generation

    def _execute_once(
        self,
        batch: bytes,
        *,
        run_label: str,
        progress_callback: Callable[[Mapping[str, Any]], object] | None = None,
        raw_result: bool = False,
        force_fresh: bool = False,
        max_wall_time_ms: int | None = None,
    ) -> tuple[SrFunctionBatchResult | bytes, bool, float]:
        if not run_label or any(character not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-" for character in run_label):
            raise InputError("SR_FUNCTION_CLIENT: run label is invalid")
        policy = 'fresh' if force_fresh else self.cache_read_policy
        if len(batch) < SR_FUNCTION_INPUT_HEADER_BYTES:
            raise InputError("SR_FUNCTION_CLIENT: batch is truncated")
        header = _INPUT_HEADER.unpack_from(batch)
        if header[0] != SR_FUNCTION_INPUT_MAGIC or header[3] != len(batch):
            raise InputError("SR_FUNCTION_CLIENT: batch binding is invalid")
        kernel_guards = function_batch_has_kernel_guards(batch, header)
        guard_version = self.capabilities.get('function_memory_guards', {}).get('kernel_range_version')
        if kernel_guards and (type(guard_version) is not int or guard_version != 1):
            raise InputError('SR_FUNCTION_CLIENT: kernel-range guards require an updated worker')
        exclusive_stores = function_batch_may_store_exclusively(batch, header)
        write_version = self.capabilities.get("function_nonfaulting_writes_version")
        if exclusive_stores and (type(write_version) is not int or write_version != 1):
            raise InputError("SR_FUNCTION_CLIENT: exclusive stores require an updated worker")
        if header[4] not in SR_FUNCTION_INPUT_PROFILES.values():
            raise InputError("SR_FUNCTION_CLIENT: unsupported input profile")
        if header[4] and self.capabilities.get("function_input_profiles", {}).get("bounded_object_version") != 1:
            raise InputError("SR_FUNCTION_CLIENT: bounded-object fixture requires an updated worker")
        if header[4] == 2 and self.capabilities.get('function_input_profiles',{}).get('bounded_stack_arguments_version') != 1:
            raise InputError('SR_FUNCTION_CLIENT: bounded stack arguments require an updated worker')
        if (header[28] or header[29]) and self.capabilities.get("function_entry_perturbation_version") != 1:
            raise InputError("SR_FUNCTION_CLIENT: observation canary requires an updated worker")
        if self.capabilities.get('function_boundary_profiles', {}).get('noreturn_version') != 1:
            if any(_INTERCEPT.unpack_from(batch, header[19] + i * SR_FUNCTION_INTERCEPT_BYTES)[2] in {5, 6}
                   for i in range(header[14])):
                raise InputError('SR_FUNCTION_CLIENT: noreturn boundaries require an updated worker')
        native_output_limit = header[27]
        limits = self.capabilities["limits"]
        if (native_output_limit > SR_FUNCTION_HTTP_OUTPUT_BYTES and
            self.capabilities.get('function_transport',{}).get('binary_result_version') != 1):
            raise InputError('SR_FUNCTION_CLIENT: large output budget requires negotiated binary results')
        if (
            len(batch) > limits.get("max_batch_bytes", 0)
            or native_output_limit > limits.get("max_output_bytes", 0)
        ):
            raise InputError("SR_FUNCTION_CLIENT: batch exceeds worker capability")
        wall_time_ms = min(300_000,limits['max_wall_time_ms']) if max_wall_time_ms is None else max_wall_time_ms
        if type(wall_time_ms) is not int or not 1 <= wall_time_ms <= min(300_000,limits['max_wall_time_ms']):
            raise InputError('SR_FUNCTION_CLIENT: wall-time budget exceeds worker capability')
        artifact_identity = hashlib.sha256(batch).hexdigest()
        cache_key = function_result_cache_key(artifact_identity,
            self.capabilities.get('capability_identity'), kernel_guards=kernel_guards,
            exclusive_stores=exclusive_stores)
        cache_path = self.cache_dir / "accepted" / cache_key[:2] / cache_key
        from .sr_work_cache import read_cache_bytes
        if policy == "reuse" and cache_path.is_file():
            raw = read_cache_bytes(cache_path)
            result = parse_function_output(raw)
            if result.status != SR_FUNCTION_OK:
                raise InputError("SR_FUNCTION_CLIENT: accepted cache contains a rejected result")
            self._validate_completed_batch(result, header)
            self._observe_cache_sample(cache_key,len(raw))
            return raw if raw_result else result, True, 0.0
        # Reuse is explicit at the validated cache boundary. A miss must spawn
        # a new child, not silently recover an older run's retained submission.
        submission_label = self._submission_label(run_label,force_fresh=True)
        started = time.monotonic()
        _fn_progress(progress_callback, phase="upload", progress=0.0, completed=0, total=len(batch))
        leased = self.capabilities.get('function_transport',{}).get('artifact_admission_lease_version') == 1
        admission_nonce = submission_label if leased else None
        combined = leased and self.capabilities.get('function_transport',{}).get('combined_submission_version') == 1
        if not combined:
            self._upload_artifact(batch, artifact_identity, progress_callback,admission_nonce=admission_nonce)
        uploaded = time.monotonic()
        upload_seconds = uploaded-started
        body: dict[str, Any] = {
            "schema_version": SR_FUNCTION_ABI_VERSION,
            "provider_profile": "a32_function_batch_v1",
            "provider_identity": self.capabilities["provider_identity"],
            "capability_identity": self.capabilities["capability_identity"],
            "worker_session_generation": self.capabilities["worker_session_generation"],
            "batch_artifact": {
                "kind": "function_batch",
                "identity": artifact_identity,
                "size_bytes": len(batch),
            },
            "limits": {
                "max_batch_bytes": len(batch),
                "max_output_bytes": native_output_limit,
                "max_wall_time_ms": wall_time_ms,
            },
            # Fresh validation must spawn a new child, not just bypass the
            # host cache and receive a retained idempotent job from an earlier
            # campaign. The nonce belongs only to this submission/recovery
            # contract; immutable batch and cache identities stay unchanged.
            "run_label": submission_label,
        }
        if leased:
            body['artifact_admission_nonce'] = admission_nonce
        recovery_lease = self.capabilities.get('function_transport',{}).get('result_recovery_lease_version') == 1
        if recovery_lease:
            body['result_recovery_nonce'] = submission_label
        body["request_identity"] = stable_digest(body)
        for attempt in range(3):
            try:
                if combined:
                    admission_started = time.monotonic()
                    submission = self._submit_function_artifact(batch, artifact_identity, body)
                    upload_seconds += time.monotonic() - admission_started
                else:
                    submission = self._request_recoverable("POST", "/v1/sr-function/jobs", body)
                break
            except (SrFunctionArtifactMissing, SrFunctionArtifactBaseUnavailable):
                if attempt == 2:
                    raise
                # This rejection proves no job was created. Reconstruct only
                # the same immutable bytes and resubmit the SAME request body.
                recovery_upload_started = time.monotonic()
                self._upload_artifact(batch,artifact_identity,progress_callback,admission_nonce=admission_nonce)
                upload_seconds += time.monotonic()-recovery_upload_started
            except SrFunctionSessionChanged as failure:
                # A peer can refresh capabilities while this request is in
                # flight. Recovery must compare the session bound to these
                # submitted bytes, including binary combined submissions.
                failure.worker_session_generation = body['worker_session_generation']
                raise
        from .sr_http_transport import job_result_bytes, submitted_job_id, wait_for_job
        job_id = submitted_job_id(submission, body["request_identity"], label="SR_FUNCTION_CLIENT")
        admission = getattr(self, '_remote_admission', None)
        if admission is not None:
            admission.started()
        recovered = False
        try:
            _fn_progress(progress_callback, phase="device", progress=50.0, completed=0, total=1)
            try:
                terminal = wait_for_job(self._wait_for_function_job, "/v1/sr-function/jobs",
                                        job_id, body, label="SR_FUNCTION_CLIENT")
            except SrFunctionJobMissing as failure:
                failure.worker_session_generation = body['worker_session_generation']
                raise
            if (
                terminal.get("status") != "completed"
                or not (isinstance(terminal.get("output_hex"), str)
                        or isinstance(terminal.get("output_binary"), bytes))
            ):
                reason = terminal.get("reason_code", "FUNCTION_JOB_FAILED")
                if reason == 'RESOURCE_LIMIT':
                    if recovery_lease:
                        # Free the failed job's retention slot before a retry.
                        self._acknowledge_result(job_id, dict(
                            request_identity=body['request_identity'],
                            result_recovery_nonce=submission_label))
                    raise SrFunctionJobResourceUnavailable(
                        'SR_FUNCTION_CLIENT: worker native resources unavailable for job: '
                        f'{terminal.get("short_label")}')
                raise InputError(f"SR_FUNCTION_CLIENT: job did not complete: {reason}")
            raw = job_result_bytes(terminal, label="SR_FUNCTION_CLIENT", maximum=native_output_limit)
            try:
                result = parse_function_output(raw)
                if result.status == SR_FUNCTION_ADDRESS_BUSY and (
                        len(raw) != SR_FUNCTION_OUTPUT_HEADER_BYTES or result.vector_runs != 0
                        or result.results or result.failure_vector_index != 0):
                    raise InputError('SR_FUNCTION_CLIENT: address-busy result contains execution state')
                if result.status == SR_FUNCTION_OK:
                    self._validate_completed_batch(result, header)
            except InputError:
                _preserve_rejected_result(self.cache_dir, cache_key, raw)
                raise
            if result.status == SR_FUNCTION_OK:
                self._observe_cache_sample(cache_key,len(raw))
                store = getattr(self, 'cache_store', None)
                publication = store.publish(cache_path, raw) if store is not None else (
                    'stored' if atomic_bytes_once(cache_path, raw) else 'exists')
                if publication == 'exists':
                    try:
                        cached = parse_function_output(read_cache_bytes(cache_path))
                    except (OSError, InputError) as failure:
                        _preserve_rejected_result(self.cache_dir, cache_key, raw)
                        raise InputError(
                            "SR_FUNCTION_CLIENT: accepted cache entry is unreadable"
                        ) from failure
                    if not function_cache_results_equivalent(cached, result, batch=batch,
                            source_isas=getattr(self, "fault_source_isas", None)):
                        _preserve_rejected_result(self.cache_dir, cache_key, raw)
                        raise InputError(
                            "SR_FUNCTION_CLIENT: fresh replay differs from accepted cache"
                        )
            else:
                _preserve_rejected_result(self.cache_dir, cache_key, raw)
            if recovery_lease:
                binding = dict(request_identity=body['request_identity'],
                               result_recovery_nonce=submission_label)
                acknowledger = getattr(self, '_result_acknowledger', None)
                if acknowledger is None:
                    self._acknowledge_result(job_id, binding)
                else:
                    acknowledger.submit(job_id, binding)
            recovered = True
        finally:
            if admission is not None:
                admission.finished(recovered)
        finished = time.monotonic()
        _fn_progress(progress_callback, phase="complete", progress=100.0, completed=1, total=1,
                     upload_seconds=upload_seconds,
                     recovery_seconds=finished-started-upload_seconds,
                     worker_queue_ms=terminal.get('queue_wait_ms'),
                     worker_child_ms=terminal.get('wall_time_ms'))
        return raw if raw_result else result, False, time.monotonic() - started

    def _acknowledge_result(self, job, binding):
        from .sr_http_transport import acknowledge_job
        acknowledge_job(self._request_recoverable, "/v1/sr-function/jobs", job, binding,
                        label="SR_FUNCTION_CLIENT")

    def enable_remote_admission(self, maximum: int) -> RemoteAdmissionLimit:
        """Bound concurrent remote jobs adaptively for one broker; idempotent."""
        admission = getattr(self, '_remote_admission', None)
        if admission is None or admission.maximum != maximum:
            admission = self._remote_admission = RemoteAdmissionLimit(maximum)
        return admission

    def remote_admission_snapshot(self) -> dict[str, int]:
        admission = getattr(self, '_remote_admission', None)
        return {} if admission is None else admission.snapshot()

    def start_result_acknowledgements(self, capacity):
        if self.capabilities.get('function_transport', {}).get('result_recovery_lease_version') != 1:
            return  # Older workers keep their synchronous retention contract.
        if getattr(self, '_result_acknowledger', None) is not None:
            raise InputError('SR_FUNCTION_CLIENT: acknowledgments already running')
        self._result_acknowledger = ResultAcknowledgements(self._acknowledge_result, capacity)

    def check_result_acknowledgements(self):
        acknowledger = getattr(self, '_result_acknowledger', None)
        if acknowledger is not None:
            acknowledger.check()

    def finish_result_acknowledgements(self):
        acknowledger = getattr(self, '_result_acknowledger', None)
        if acknowledger is not None:
            try:
                acknowledger.drain()
            finally:
                totals = getattr(self, '_result_ack_totals', Counter())
                snapshot = acknowledger.snapshot()
                for name in ('submitted', 'completed', 'failed'):
                    totals[name] += snapshot[name]
                totals['peak_pending'] = max(totals['peak_pending'], snapshot['peak_pending'])
                self._result_ack_totals = totals
                self._result_acknowledger = None

    def result_acknowledgement_snapshot(self):
        totals = dict(pending=0, submitted=0, completed=0, failed=0, peak_pending=0)
        totals.update(getattr(self, '_result_ack_totals', {}))
        acknowledger = getattr(self, '_result_acknowledger', None)
        if acknowledger is not None:
            snapshot = acknowledger.snapshot()
            for name in ('pending', 'submitted', 'completed', 'failed'):
                totals[name] += snapshot[name]
            totals['peak_pending'] = max(totals['peak_pending'], snapshot['peak_pending'])
        return totals

    def _wait_for_function_job(self, method, path, value, *, timeout):
        jobs = getattr(self, '_active_function_jobs', None)
        if jobs is None:  # Compatibility with injected diagnostic providers.
            return self._request_recoverable(method, path, value, timeout=timeout)
        job = path.split('/')[-2]
        with self._active_jobs_lock:
            stopped = self._campaign_stopped.is_set()
            if not stopped:
                jobs.add(job)
        if stopped:
            # Submission can finish concurrently with the stop snapshot. Its
            # bound job still belongs to us and must not be left executing.
            self._cancel_function_job(job)
            raise SrFunctionTransportError('SR_FUNCTION_CLIENT: campaign stopped before job wait')
        try:
            return self._request_recoverable(method, path, value, timeout=timeout)
        finally:
            with self._active_jobs_lock:
                jobs.discard(job)

    def cancel_pending_function_jobs(self):
        """Cancel only request-bound jobs submitted by this failed campaign."""
        with self._active_jobs_lock:
            self._campaign_stopped.set()
            jobs = tuple(sorted(self._active_function_jobs))
        self._http_transport.abort_active()
        with ThreadPoolExecutor(max_workers=max(1, min(8, len(jobs)))) as executor:
            return dict(Counter(executor.map(self._cancel_function_job, jobs)))

    def _cancel_function_job(self, job):
        try:
            self._request('POST', f'/v1/sr-function/jobs/{job}/cancel', {},
                          timeout=3.0, connect_timeout=3.0)
            return 'cancel_requested'
        except Exception:
            return 'cancel_unconfirmed'

    def _submission_label(self, run_label: str, *, force_fresh: bool = False) -> str:
        if force_fresh or self.cache_read_policy == "fresh":
            return f"{run_label[:31]}-{uuid.uuid4().hex}"
        if len(run_label) > 64:
            raise InputError("SR_FUNCTION_CLIENT: run label exceeds worker limit")
        return run_label

    def _observe_cache_sample(self, key: str, size: int) -> None:
        samples = getattr(self,'cache_size_samples',None)
        if samples is not None:
            with self._artifact_base_lock:
                samples[key] = size  # Existing key, no new identities or nested hashes.

    @staticmethod
    def _validate_completed_batch(result: SrFunctionBatchResult, header: tuple[int, ...]) -> None:
        count, first = header[12], header[17]
        if (
            result.vector_runs != count or len(result.results) != count
            or any(item.status != SR_FUNCTION_OK or item.vector_index != first + index
                   for index, item in enumerate(result.results))
        ):
            raise InputError("SR_FUNCTION_CLIENT: successful result is not the complete requested batch")

    def _artifact_transfer(self, batch, identity, limit):
        started = time.monotonic()
        with self._artifact_base_lock:
            base = self._artifact_base
        preparer = getattr(self, 'artifact_preparer', None)
        prefix = None if base is None else (
            preparer.copy_prefix(batch, base) if preparer is not None else
            _function_artifact_copy_prefix(batch, base))
        transfer = None
        if prefix is None or prefix[0] > limit:
            route = 'full_upload'
        elif self.capabilities.get('function_transport',{}).get('artifact_patch_version') == 1:
            from .sr_function_transport import encode_artifact_patch
            patch = (preparer.patch(batch, identity, base, prefix) if preparer is not None else
                     encode_artifact_patch(batch,identity,base,prefix))
            if patch is not None and len(patch) <= limit:
                transfer = '/v1/sr-function/artifacts/patch', patch
            route = 'metadata_patch' if transfer is not None else 'prefix_copy'
        else:
            route = 'prefix_copy'
        if route == 'prefix_copy':
            prefix_size, base_offset = prefix
            transfer = '/v1/sr-function/artifacts/copy', _ARTIFACT_COPY.pack(b'SRCOPY1\0',
                bytes.fromhex(identity),bytes.fromhex(base[0]),base_offset,prefix_size,len(batch)) + batch[:prefix_size]
        with self._artifact_base_lock:
            if hasattr(self, '_artifact_routes'):
                self._artifact_routes[route] += 1
                self._artifact_preparation_seconds += time.monotonic() - started
        return transfer

    def artifact_snapshot(self):
        with self._artifact_base_lock:
            return dict(backend='cpp' if getattr(self, 'artifact_preparer', None) is not None else 'python',
                        routes=dict(self._artifact_routes),
                        preparation_seconds=self._artifact_preparation_seconds,
                        admission_wait_seconds=getattr(self, '_artifact_admission_wait_seconds', 0.0))

    def _retain_artifact_base(self, batch, identity):
        resident = getattr(self, '_resident_artifacts', None)
        if resident is not None:
            with self._artifact_base_lock:
                resident[identity] = None
                resident.move_to_end(identity)
                while len(resident) > 64:
                    resident.popitem(last=False)
        if self.capabilities.get('function_transport',{}).get('artifact_copy_version') == 1:
            content_offset = _INPUT_HEADER.unpack_from(batch)[21]
            if 128 <= content_offset <= len(batch):
                with self._artifact_base_lock:
                    self._artifact_base = (identity,batch,content_offset)

    def _submit_function_artifact(self, batch, identity, body):
        from .sr_function_transport import encode_submission
        with self._artifact_base_lock:
            resident = identity in getattr(self, '_resident_artifacts', ())
            if resident:
                self._artifact_routes['resident_reference'] += 1
        # Identity-only submissions allocate no image in the Android parent.
        # They must not queue behind the two expensive reconstruction permits.
        # The envelope endpoint begins an upload BEFORE noticing absent bytes:
        # use jobs directly so a stale hint cannot allocate an empty image.
        if resident:
            if self._campaign_stopped.is_set():
                raise SrFunctionTransportError('SR_FUNCTION_CLIENT: campaign stopped')
            try:
                submission = self._request_recoverable('POST', '/v1/sr-function/jobs', body)
            except SrFunctionArtifactMissing:
                # This rejection created no job. Drop the stale hint and
                # reconstruct the same artifact with the same request binding.
                with self._artifact_base_lock:
                    getattr(self, '_resident_artifacts', {}).pop(identity, None)
                    if self._artifact_base is not None and self._artifact_base[0] == identity:
                        self._artifact_base = None
            else:
                self._retain_artifact_base(batch, identity)
                return submission
        while not self._artifact_upload_slots.acquire(timeout=0.5):
            if self._campaign_stopped.is_set():
                raise SrFunctionTransportError('SR_FUNCTION_CLIENT: campaign stopped')
        try:
            if self._campaign_stopped.is_set():
                raise SrFunctionTransportError('SR_FUNCTION_CLIENT: campaign stopped')
            limit = self.capabilities['artifact_upload'].get('max_chunk_bytes')
            if type(limit) is not int or not 1 <= limit <= 3 * 1024 * 1024:
                raise InputError('SR_FUNCTION_CLIENT: upload chunk capability is invalid')
            transfer = self._artifact_transfer(batch,identity,limit)
            request = json.dumps(body,ensure_ascii=True,sort_keys=True,separators=(',',':')).encode('ascii')
            if transfer is None:
                # The combined endpoint cannot carry a full image. Starting
                # an empty envelope would allocate an upload, reject it, and
                # require an extra round trip before the same full upload.
                self._upload_artifact_admitted(batch, identity, None,
                    admission_nonce=body.get('artifact_admission_nonce'))
                submission = self._request_recoverable('POST', '/v1/sr-function/jobs', body)
            else:
                submission = self._request_recoverable('POST','/v1/sr-function/submissions',
                    encode_submission(request, transfer[1]),
                    timeout=max(self.control_timeout_seconds,20.0))
            self._retain_artifact_base(batch,identity)
            return submission
        finally:
            self._artifact_upload_slots.release()

    def _upload_artifact(
        self,
        batch: bytes,
        identity: str,
        progress_callback: Callable[[Mapping[str, Any]], object] | None,
        *, admission_nonce: str | None = None,
    ) -> None:
        while not self._artifact_upload_slots.acquire(timeout=0.5):
            if self._campaign_stopped.is_set():
                raise SrFunctionTransportError('SR_FUNCTION_CLIENT: campaign stopped')
        try:
            if self._campaign_stopped.is_set():
                raise SrFunctionTransportError('SR_FUNCTION_CLIENT: campaign stopped')
            self._upload_artifact_admitted(batch, identity, progress_callback,
                                           admission_nonce=admission_nonce)
        finally:
            self._artifact_upload_slots.release()

    def _upload_artifact_admitted(
        self,
        batch: bytes,
        identity: str,
        progress_callback: Callable[[Mapping[str, Any]], object] | None,
        *, admission_nonce: str | None = None,
    ) -> None:
        begin = {
            "identity": identity,
            "size_bytes": len(batch),
        }
        if self.capabilities.get('function_transport',{}).get('artifact_admission_lease_version') == 1:
            begin['admission_nonce'] = admission_nonce or uuid.uuid4().hex
        state = self._request_recoverable("POST", "/v1/sr-function/artifacts/begin", begin)
        next_offset = state.get("next_offset")
        if type(next_offset) is not int or not 0 <= next_offset <= len(batch):
            raise InputError("SR_FUNCTION_CLIENT: upload offset is invalid")
        copy_prefix_limit = self.capabilities["artifact_upload"].get("max_chunk_bytes")
        if type(copy_prefix_limit) is not int or not 1 <= copy_prefix_limit <= 3 * 1024 * 1024:
            raise InputError("SR_FUNCTION_CLIENT: upload chunk capability is invalid")
        # Copy sends only metadata plus a reference to already verified page
        # bytes. Its prefix bound must not shrink with fallback chunk sizing:
        # normal function metadata can exceed one small transport chunk.
        chunk_bytes = min(copy_prefix_limit, self.UPLOAD_CHUNK_BYTES)
        while next_offset < len(batch):
            transport = self.capabilities.get('function_transport', {})
            if next_offset == 0 and transport.get('artifact_copy_version') == 1:
                transfer = self._artifact_transfer(batch,identity,copy_prefix_limit)
                if transfer is not None:
                    path, payload = transfer
                    recovery = self._worker_recovery()
                    while True:
                        try:
                            state = self._request('POST',path,payload)
                        except SrFunctionArtifactBaseUnavailable:
                            break  # Same exact artifact, use the existing full-upload contract.
                        except SrFunctionTransportError as failure:
                            self._transport_recovery(recovery, failure)
                            state = self._request_recoverable('POST','/v1/sr-function/artifacts/begin',begin)
                        advanced = state.get('next_offset')
                        if (state.get('size_bytes') != len(batch) or type(advanced) is not int
                            or advanced not in (0,len(batch))
                            or state.get('state') != ('complete' if advanced == len(batch) else 'uploading')):
                            raise InputError('SR_FUNCTION_CLIENT: copied artifact binding differs')
                        if advanced == len(batch):
                            next_offset = advanced
                            break
                    if next_offset == len(batch):
                        break
            chunk = batch[next_offset:next_offset + chunk_bytes]
            # A lost final-chunk response cannot be recovered by resending the
            # chunk: the worker has already removed the completed upload. The
            # identity-bound begin operation reports its committed offset for
            # both incomplete and complete artifacts, without changing bytes.
            recovery = self._worker_recovery()
            while True:
                try:
                    if transport.get('binary_chunk_version') == 1:
                        state = self._request('POST','/v1/sr-function/artifacts/chunk-binary',
                            _BINARY_CHUNK.pack(b'SRCHNK1\0',bytes.fromhex(identity),next_offset,len(chunk)) + chunk)
                    else:
                        state = self._request("POST", "/v1/sr-function/artifacts/chunk", {
                            "identity": identity, "offset": next_offset, "content_hex": chunk.hex(),
                        })
                    break
                except SrFunctionTransportError as failure:
                    self._transport_recovery(recovery, failure)
                    state = self._request_recoverable(
                        "POST", "/v1/sr-function/artifacts/begin", begin,
                    )
                    committed = state.get("next_offset")
                    if (
                        state.get("size_bytes") != len(batch)
                        or type(committed) is not int
                        or committed not in {next_offset, next_offset + len(chunk)}
                        or state.get("state") != (
                            "complete" if committed == len(batch) else "uploading"
                        )
                    ):
                        raise InputError("SR_FUNCTION_CLIENT: recovered upload binding differs")
                    if committed == next_offset + len(chunk):
                        break
            advanced = state.get("next_offset")
            if type(advanced) is not int or advanced != next_offset + len(chunk):
                raise InputError("SR_FUNCTION_CLIENT: upload did not advance exactly once")
            next_offset = advanced
            _fn_progress(
                progress_callback,
                phase="upload",
                progress=50.0 * next_offset / len(batch),
                completed=next_offset,
                total=len(batch),
            )
        self._retain_artifact_base(batch,identity)
        if state.get("state") != "complete":
            raise InputError("SR_FUNCTION_CLIENT: artifact upload is incomplete")

    def _worker_recovery(self):
        from .sr_http_transport import WorkerRecovery
        stopped = getattr(self, "_campaign_stopped", None)
        job_client = getattr(self, "_job_client", None)
        return job_client.recovery(stopped=stopped) if job_client else WorkerRecovery(stopped=stopped)

    def _transport_recovery(self, recovery, failure):
        recovery.after_failure(failure)

    def _request_recoverable(
        self, method: str, path: str, value: object | None = None,
        *, timeout: float | None = None,
    ) -> dict[str, Any]:
        """Retry only protocol-proved idempotent operations, never reexecution.

        The same submission bytes name the same retained job. Wait reads that
        job's immutable result. Only exact, pre-allocation artifact capacity
        rejections receive a separate 30-second backpressure budget. Other
        HTTP/protocol/native failures are not retried.
        A restarted worker rejects the original session binding. Only execute()
        may validate unchanged capabilities and start a fresh isolated job.
        """
        if not (
            method == "GET" and path in {"/v1/sr-function/capabilities", "/v1/sr-worker/scheduling"}
            or method == "POST" and path in {
                "/v1/sr-function/artifacts/begin", "/v1/sr-function/jobs",
                "/v1/sr-function/submissions",
                "/v1/sr-worker/scheduling",
            }
            or method == "POST" and path.startswith("/v1/sr-function/jobs/")
            and path.endswith(("/wait", "/ack"))
        ):
            raise InputError("SR_FUNCTION_CLIENT: operation has no recovery contract")
        if timeout is None:
            timeout = getattr(self,'control_timeout_seconds',3.0)
        attempt = 0
        capacity_deadline = None
        capacity_attempt = 0
        capacity_progress = None
        capacity_alone = None
        recovery = self._worker_recovery()
        while True:
            stopped = getattr(self, '_campaign_stopped', None)
            if stopped is not None and stopped.is_set():
                raise SrFunctionTransportError('SR_FUNCTION_CLIENT: campaign stopped')
            try:
                # Dial recovery is bounded and independent of the long native
                # wait/read deadline. A lost SYN must not occupy a slot for 315s.
                dial = min(getattr(self,'control_timeout_seconds',3.0)*2**min(attempt, 4),30.0)
                return self._request(method, path, value, timeout=timeout,connect_timeout=dial)
            except SrFunctionArtifactCapacityUnavailable:
                if method != 'POST' or not _heap_admission_path(path):
                    raise
                now = time.monotonic()
                admission = getattr(self, '_remote_admission', None)
                if admission is not None and admission.pressure():
                    # Lower concurrency and wait while jobs on the worker can
                    # release memory; any completion restarts the wait.
                    marker = admission.progress_marker()
                    if marker != capacity_progress or capacity_deadline is None:
                        capacity_progress = marker
                        capacity_deadline = now + getattr(self, 'capacity_busy_wait_seconds', 330.0)
                    capacity_alone = None
                else:
                    # Nothing else on the worker can free memory: bounded wait
                    # for retained results/leases to expire, then fail.
                    if capacity_alone is None:
                        capacity_alone = now
                    alone_deadline = capacity_alone + self.CAPACITY_ALONE_WAIT_SECONDS
                    capacity_deadline = (alone_deadline if capacity_deadline is None
                                         else min(capacity_deadline, alone_deadline))
                remaining = capacity_deadline - now
                if remaining <= 0:
                    raise SrFunctionArtifactCapacityUnavailable(
                        'SR_FUNCTION_CLIENT: worker memory admission did not recover '
                        f'(limit={admission.current() if admission else "fixed"}, '
                        f'on_worker={admission.on_worker if admission else "unknown"}); '
                        'the worker rejected this job after reclaiming its idle memory')
                delay = min(0.05 * 2**min(capacity_attempt, 4), 0.5, remaining)
                capacity_attempt += 1
                if stopped is not None:
                    if stopped.wait(delay):
                        raise SrFunctionTransportError('SR_FUNCTION_CLIENT: campaign stopped during admission')
                else:
                    time.sleep(delay)
                lock = getattr(self, '_artifact_base_lock', None)
                if lock is not None and hasattr(self, '_artifact_routes'):
                    with lock:
                        self._artifact_routes['admission_waits'] += 1
                        self._artifact_admission_wait_seconds = getattr(
                            self, '_artifact_admission_wait_seconds', 0.0) + time.monotonic() - now
            except SrFunctionTransportError as failure:
                self._transport_recovery(recovery, failure)
                attempt += 1

    def _request(
        self,
        method: str,
        path: str,
        value: object | None = None,
        *,
        timeout: float = 20.0,
        connect_timeout: float | None = None,
    ) -> dict[str, Any]:
        started = time.monotonic()
        error = None
        try:
            return self._request_raw(method,path,value,timeout=timeout,connect_timeout=connect_timeout)
        except BaseException as failure:
            error = type(failure.__cause__ or failure).__name__
            raise
        finally:
            lock = getattr(self,'_http_metrics_lock',None)
            if lock is not None:
                elapsed = time.monotonic()-started
                operation = path.rsplit('/',1)[-1]
                with lock:
                    row = self._http_metrics.setdefault(operation,dict(count=0,seconds=0.0,max_seconds=0.0,
                        errors=0,error_types={},binary_request_bytes=0))
                    row['count'] += 1
                    row['seconds'] += elapsed
                    row['max_seconds'] = max(row['max_seconds'],elapsed)
                    row['errors'] += int(error is not None)
                    if error is not None:
                        row['error_types'][error] = row['error_types'].get(error,0)+1
                    row['binary_request_bytes'] += len(value) if isinstance(value,bytes) else 0
                    transport = getattr(self,'_http_transport',None)
                    metrics = getattr(transport.local,'metrics',{}) if transport is not None else {}
                    row['connect_seconds'] = row.get('connect_seconds',0.0)+metrics.get('connect_seconds',0.0)
                    row['connection_reuse_hits'] = row.get('connection_reuse_hits',0)+int(metrics.get('reused',False))
                    if error and metrics:
                        phases = row.setdefault('transport_error_phases',{})
                        phase = metrics.get('phase','unknown')
                        phases[phase] = phases.get(phase,0)+1

    def http_snapshot(self, *, reset: bool = False):
        with self._http_metrics_lock:
            rows = {key:dict(row,error_types=dict(row['error_types']),
                **({'transport_error_phases':dict(row['transport_error_phases'])} if 'transport_error_phases' in row else {}))
                for key,row in self._http_metrics.items()}
            if reset:
                self._http_metrics.clear()
            return rows

    def _request_raw(self, method: str, path: str, value: object | None = None,
                     *, timeout: float = 20.0, connect_timeout: float | None = None) -> dict[str, Any]:
        from .sr_http_transport import WorkerJobClient
        binary_result = (method == 'POST' and path.startswith('/v1/sr-function/jobs/')
                         and path.endswith('/wait') and getattr(self, 'capabilities', {}).get(
                             'function_transport', {}).get('binary_result_version') == 1)
        transport = getattr(self, '_http_transport', None)
        try:
            job_client = getattr(self, '_job_client', None)
            if job_client is None:
                job_client = WorkerJobClient(self.endpoint, self.token, transport=transport)
            headers, raw = job_client.request(
                method, path, value, timeout=timeout, strict_framing=True, binary_result=binary_result,
                connect_timeout=connect_timeout if connect_timeout is not None
                    else getattr(self, 'control_timeout_seconds', 3.0),
                limit=SR_FUNCTION_MAX_OUTPUT_BYTES if binary_result else 8 * 1024**2,
            )
            parsed = decode_function_http_result(raw, headers, binary_allowed=binary_result)
        except urllib.error.HTTPError as failure:
            transport = getattr(self,'_http_transport',None)
            if transport is not None:
                transport.close_current()
            # Parse the bounded complete protocol error before shortening its
            # display label; truncating JSON can hide a recoverable reason code.
            with failure:
                error_body = failure.read(8193)
            label = error_body.decode("utf-8", "replace")[:160]
            try:
                error_record = json.loads(error_body) if len(error_body) <= 8192 else {}
                reason = error_record.get('reason_code')
            except (ValueError,AttributeError):
                error_record = {}
                reason = None
            artifact_pressure = path in ('/v1/sr-function/submissions', '/v1/sr-function/artifacts/begin') and error_record.get('short_label') in (
                'function artifact retention capacity is full', 'function artifact exceeds parent heap headroom')
            heap_pressure = (_heap_admission_path(path)
                and error_record.get('short_label') in WORKER_MEMORY_PRESSURE_LABELS)
            if method == 'POST' and reason == 'RESOURCE_LIMIT' and (artifact_pressure or heap_pressure):
                raise SrFunctionArtifactCapacityUnavailable(
                    'SR_FUNCTION_CLIENT: artifact admission capacity unavailable') from failure
            if (path.startswith('/v1/sr-function/jobs/') and path.endswith('/wait')
                    and reason == 'JOB_NOT_FOUND'):
                raise SrFunctionJobMissing(
                    'SR_FUNCTION_CLIENT: submitted function job was not retained') from failure
            if path in ('/v1/sr-function/jobs','/v1/sr-function/submissions') and reason == 'CAPABILITY_CHANGED':
                changed = SrFunctionSessionChanged(
                    'SR_FUNCTION_CLIENT: submission worker session is no longer live')
                if isinstance(value, dict):
                    changed.worker_session_generation = value.get('worker_session_generation')
                raise changed from failure
            if path in ('/v1/sr-function/artifacts/copy','/v1/sr-function/artifacts/patch',
                        '/v1/sr-function/jobs','/v1/sr-function/submissions'):
                if reason == 'ARTIFACT_BASE_REQUIRED':
                    raise SrFunctionArtifactBaseUnavailable('retained artifact base unavailable') from failure
                if path.endswith(('/jobs','/submissions')) and reason == 'ARTIFACT_BYTES_REQUIRED':
                    raise SrFunctionArtifactMissing('retained batch artifact unavailable') from failure
            raise InputError(
                f"SR_FUNCTION_CLIENT: {method} {path} failed with HTTP {failure.code}: {label}"
            ) from failure
        except (OSError,http.client.HTTPException) as failure:
            reason = getattr(failure, "reason", failure)
            raise SrFunctionTransportError(
                f"SR_FUNCTION_CLIENT: {method} {path} transport {type(reason).__name__}"
            ) from failure
        except json.JSONDecodeError as failure:
            transport = getattr(self,'_http_transport',None)
            if transport is not None:
                transport.close_current()
            raise InputError(f"SR_FUNCTION_CLIENT: {method} {path} failed") from failure
        except InputError:
            transport = getattr(self,'_http_transport',None)
            if transport is not None:
                transport.close_current()
            raise
        if not isinstance(parsed, dict):
            transport = getattr(self,'_http_transport',None)
            if transport is not None:
                transport.close_current()
            raise InputError("SR_FUNCTION_CLIENT: response is not an object")
        return parsed

    def close_idle_connections(self):
        transport = getattr(self,'_http_transport',None)
        if transport is not None:
            transport.close_idle()


def decode_function_http_result(raw, headers, *, binary_allowed=False):
    """One job-bound binary wait frame; no new identity or semantic encoding."""
    content_type = headers.get('Content-Type','').split(';',1)[0].strip().lower()
    if content_type != 'application/octet-stream':
        if len(raw) > 8 * 1024**2:
            raise InputError('SR_FUNCTION_CLIENT: JSON response exceeds transport bound')
        parsed = json.loads(raw)
        if binary_allowed and isinstance(parsed,dict) and parsed.get('status') == 'completed':
            raise InputError('SR_FUNCTION_CLIENT: completed binary wait returned JSON')
        return parsed
    if not binary_allowed or not SR_FUNCTION_OUTPUT_HEADER_BYTES <= len(raw) <= SR_FUNCTION_MAX_OUTPUT_BYTES:
        raise InputError('SR_FUNCTION_CLIENT: unnegotiated or oversized binary result')
    names = ('X-Armport-Request-Identity','X-Armport-Job-Id',
             'X-Armport-Wall-Time-Ms','X-Armport-Queue-Wait-Ms')
    values = []
    for name in names:
        if hasattr(headers,'get_all') and len(headers.get_all(name,[])) != 1:
            raise InputError('SR_FUNCTION_CLIENT: binary result binding header is absent or duplicated')
        value = headers.get(name)
        if not isinstance(value,str) or not value:
            raise InputError('SR_FUNCTION_CLIENT: binary result binding header is absent')
        values.append(value)
    if any(not value.isascii() or not value.isdecimal() for value in values[2:]):
        raise InputError('SR_FUNCTION_CLIENT: binary result timing header is invalid')
    return dict(request_identity=values[0],job_id=values[1],status='completed',
                output_bytes=len(raw),output_binary=raw,
                wall_time_ms=int(values[2]),queue_wait_ms=int(values[3]))


def _fn_progress(
    callback: Callable[[Mapping[str, Any]], object] | None,
    **event: Any,
) -> None:
    if callback is not None:
        callback({"stage": "sr-b3-function", **event})



def _preserve_rejected_result(cache_dir: Path, cache_key: str, data: bytes) -> Path:
    from .sr_http_transport import append_recovery_record
    rejected_dir = cache_dir / "rejected" / cache_key[:2] / cache_key
    return append_recovery_record(data, lambda index: rejected_dir / f"attempt-{index:06d}.bin", first=1)


def _validate_sorted_pages(pages: Sequence[SrFunctionPage]) -> None:
    if not pages:
        raise InputError("SR_FUNCTION_BATCH: no pages supplied")
    previous_end = 0
    generated_ranges = 0
    for page in pages:
        if page.guest_address < previous_end:
            raise InputError("SR_FUNCTION_BATCH: pages overlap or are unsorted")
        previous_end = page.guest_address + page.byte_count
        if page.contents is None:
            generated_ranges += 1
    if generated_ranges < 2:
        raise InputError("SR_FUNCTION_BATCH: generated stack and heap pages are required")


def _validate_memory_delta(delta: Sequence[tuple[int, int]], label: str) -> None:
    validate_memory_delta(delta, label)


def _slice_changes(
    changes: Sequence[tuple[int, int]], offset: int, count: int
) -> Sequence[tuple[int, int]]:
    if isinstance(changes, memoryview):
        if offset < 0 or count < 0 or offset + count > len(changes) // 8:
            raise InputError('SR_FUNCTION_OUTPUT: memory change range is invalid')
        return PackedMemoryDelta(changes[offset*8:(offset+count)*8])
    selected = tuple(changes[offset:offset + count])
    if len(selected) != count:
        raise InputError("SR_FUNCTION_OUTPUT: memory change range is invalid")
    _validate_memory_delta(selected, "SR_FUNCTION_OUTPUT")
    return selected


def _parse_observation(
    data: bytes,
    offset: int,
    changes: Sequence[tuple[int, int]],
    expected_change_offset: int,
) -> SrObservation:
    values = _OBSERVATION.unpack_from(data, offset)
    core = tuple(values[:16])
    nzcv, fpscr, q_flag, ge_bits = values[16:20]
    vectors = values[20]
    tail = values[21:]
    (
        outcome, signal_number, trap_code, instance_id, fault_address,
        guest_pc, change_offset, change_count, control_target, control_aux,
    ) = tail
    if change_offset != expected_change_offset:
        raise InputError("SR_FUNCTION_OUTPUT: final memory offset differs")
    return SrObservation(
        core=core,
        nzcv=nzcv,
        fpscr=fpscr,
        q_flag=q_flag,
        ge_bits=ge_bits,
        vectors=vectors,
        outcome=outcome,
        signal_number=signal_number,
        trap_code=trap_code,
        instance_id=instance_id,
        fault_guest_address=fault_address,
        guest_pc=guest_pc,
        memory_delta=_slice_changes(changes, change_offset, change_count),
        control_target=control_target,
        control_aux=control_aux,
    )

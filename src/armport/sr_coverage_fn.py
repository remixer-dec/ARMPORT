"""Separate coverage build and deterministic input guidance for SR-B3.

Coverage instrumentation is applied to copies of SR-B1 assembly.  Product
objects are never rewritten, and the selected generator coordinates are the
only values carried from this module into differential comparison.
"""

from __future__ import annotations

import ctypes
import gzip
import json
import math
import os
import re
import hashlib
import shutil
import subprocess
import time
from collections import deque
from collections.abc import Callable, Iterable, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from .sr_compact_index import indexed_raw_records, published_index_binding
from .sr_engine_labels import CONDITIONAL_BRANCH_REACH, TEST_BRANCH_REACH
from .sr_engine_outline import line_size
from .errors import InputError, ToolchainError
from .io import stable_digest
from .sr_templates_ctl import _INVERSE
from .sr_engine_labels import cold_branch, relax_cold_conditional_branches


SR_COVERAGE_SCHEMA_VERSION: Final = 1
SR_COVERAGE_COUNTER_BYTES: Final = 4
SR_COVERAGE_BLOCK_BUDGET: Final = 1_000_000
SR_COVERAGE_BLOCK_BUDGET_SYMBOL: Final = 'sr_cov_block_budget_v1'
SR_COVERAGE_BLOCK_BUDGET_BRK: Final = 0x8B31
SR_COVERAGE_DEFAULT_BUDGET_SECONDS: Final = 60.0
SR_COVERAGE_DEFAULT_BATCH_VECTORS: Final = 8
SR_COVERAGE_DEFAULT_MAX_BATCHES: Final = 4096

_GUEST_LABEL = re.compile(r"^\.Lg_([0-9a-f]{8}):$")
_GUEST_TARGET = re.compile(
    r"^\s*(?:b(?:\.[a-z]+)?|cbn?z|tbn?z)\s+"
    r"(?:[wx](?:[0-9]+|zr),\s*(?:#[^,]+,\s*)?)?\.Lg_([0-9a-f]{8})\s*$"
)
_CONDITIONAL_TRANSFER = re.compile(
    r"(b\.[a-z]+|cbz|cbnz|tbz|tbnz)\s+(.+)"
)
_INVERT_TRANSFER = {"cbz": "cbnz", "cbnz": "cbz", "tbz": "tbnz", "tbnz": "tbz",
                    "b.hs": "b.lo", "b.lo": "b.hs",
                    **{f"b.{condition}": f"b.{inverse}" for condition, inverse in _INVERSE.items()}}
_LOOP_TARGET = re.compile(r"\s*b(?:\.[a-z]+)?\s+\.Lsr_address_fast_([0-9a-f]{8})\s*")
_CONTINUATION_DIRECTIVE = re.compile(r"^(?:\.globl\s+sr_fc_[0-9a-f]{8}|sr_fc_[0-9a-f]{8}:)$")
_SYMBOL = re.compile(r"^sr_[A-Za-z0-9_.$]+$")


@dataclass(frozen=True, slots=True)
class SrCoverageBlock:
    function_id: str
    function_symbol: str
    counter_symbol: str
    counter_index: int
    guest_pc: int
    rva: int

    def to_record(self) -> dict[str, Any]:
        return {
            "schema_version": SR_COVERAGE_SCHEMA_VERSION,
            "function": self.function_id,
            "function_symbol": self.function_symbol,
            "counter_symbol": self.counter_symbol,
            "counter_index": self.counter_index,
            "guest_pc": self.guest_pc,
            "rva": self.rva,
        }


def pcs_in_covered_blocks(
    mapped_pcs: Sequence[int], blocks: Sequence[SrCoverageBlock], covered: Sequence[int],
) -> tuple[int, ...]:
    """Attribute exact mapped PCs to the conservative instrumented blocks."""
    leaders = sorted((block.guest_pc, block.counter_index) for block in blocks)
    addresses = {address for address, _ in leaders}
    if (not mapped_pcs or not leaders or mapped_pcs[0] != leaders[0][0]
            or len(addresses) != len(leaders) or not addresses.issubset(mapped_pcs)):
        raise InputError("SR_COVERAGE_MAP: block leaders differ from mapped PCs")
    visited = set(covered)
    result = []
    block = 0
    for pc in mapped_pcs:
        while block + 1 < len(leaders) and leaders[block + 1][0] <= pc:
            block += 1
        if leaders[block][1] in visited:
            result.append(pc)
    return tuple(result)


@dataclass(frozen=True, slots=True)
class SrCoverageInputBatch:
    vector_seed: int
    first_vector_index: int
    vector_count: int = SR_COVERAGE_DEFAULT_BATCH_VECTORS
    writable_page_variant: int = 0

    def __post_init__(self) -> None:
        if (
            not 0 <= self.vector_seed <= 0xFFFF_FFFF_FFFF_FFFF
            or not 0 <= self.first_vector_index <= 0xFFFF_FFFF_FFFF_FFFF
            or not 1 <= self.vector_count <= 4096
            or not 0 <= self.writable_page_variant <= 0xFFFF_FFFF
            or self.first_vector_index > 0xFFFF_FFFF_FFFF_FFFF - self.vector_count + 1
        ):
            raise InputError("SR_COVERAGE_INPUT: generator coordinate is invalid")


@dataclass(frozen=True, slots=True)
class SrCoverageGuidance:
    selected: tuple[SrCoverageInputBatch, ...]
    covered_blocks: tuple[int, ...]
    uncovered_blocks: tuple[int, ...]
    attempted_batches: int
    elapsed_seconds: float
    rejected_batches: int = 0


@dataclass(frozen=True, slots=True)
class SrCoverageUnavailable:
    """An inadmissible input, never a coverage observation.

    Resource failures require the same typed failure on fresh original ARM.
    A predeclared abstract-math return domain can instead reject coordinates
    before either execution. A fixed block-visit budget bounds guide selection
    independently of host speed. A CPU timeout is a failed gate, never input
    admission. A local stack reserve similarly bounds
    guide selection before recursive inputs exhaust the generated fixture.
    No incomplete counters are carried forward.
    """
    status: int | None
    reason: str = 'resource'

    def __post_init__(self):
        if self.reason == 'local-coverage-block-budget' and self.status == 10:
            return
        if self.reason == 'local-coverage-stack-budget' and self.status == 9:
            return
        if self.reason == 'abstract-math-return-contract' and self.status is None:
            return
        if self.reason != 'resource':
            raise InputError('SR_COVERAGE_GUIDANCE: invalid admission reason')
        if type(self.status) is not int or self.status not in (5, 6):
            raise InputError('SR_COVERAGE_GUIDANCE: invalid resource rejection')


def retain_rejected_coverage_input(output: Path, attempt: int, encoded, templates: dict) -> dict:
    """Losslessly retain repeated inputs without duplicating immutable pages."""
    if len(encoded) < 128:
        raise InputError('SR_COVERAGE_REJECTION: retained input header is truncated')
    output.mkdir(parents=True,exist_ok=True)
    label = f'b{attempt:05d}'
    previous = templates.get('base')
    # Compare machine words instead of millions of Python byte comparisons.
    # The final partial word is still compared exactly; no identity changes.
    end = len(encoded) - (len(encoded) - 128) % 8
    if (previous is not None and len(encoded) == len(previous[1])
            and memoryview(encoded)[128:end].cast('Q') == memoryview(previous[1])[128:end].cast('Q')
            and memoryview(encoded)[end:] == memoryview(previous[1])[end:]):
        header = label+'.header.bin'
        (output/header).write_bytes(encoded[:128])
        return dict(input_format='header-overlay-gzip-v1',input_base=previous[0],input_header=header)
    name = label+'.input.bin.gz'
    raw = bytes(encoded)
    temporary = output / (name + '.partial')
    with gzip.open(temporary, 'wb', compresslevel=1) as compressed:
        compressed.write(raw)
    os.replace(temporary, output / name)
    templates['base'] = (name,raw)
    return dict(input_format='complete-gzip-v1',input_file=name)


def load_retained_coverage_input(path: Path) -> bytes:
    """Read a complete retained input or a lossless rejection-record overlay."""
    if path.suffix != '.json':
        if path.suffix == '.gz':
            with gzip.open(path, 'rb') as stream:
                return stream.read()
        return path.read_bytes()
    record = json.loads(path.read_text())
    def member(key):
        value = record.get(key)
        if not isinstance(value,str) or value in ('','.','..') or Path(value).name != value:
            raise InputError('SR_COVERAGE_REJECTION: invalid retained member path')
        return path.parent/value
    if record.get('input_format') == 'complete':
        return member('input_file').read_bytes()
    if record.get('input_format') == 'complete-gzip-v1':
        with gzip.open(member('input_file'), 'rb') as stream:
            return stream.read()
    if record.get('input_format') not in ('header-overlay-v1', 'header-overlay-gzip-v1'):
        raise InputError('SR_COVERAGE_REJECTION: unsupported retained input format')
    if record['input_format'] == 'header-overlay-gzip-v1':
        with gzip.open(member('input_base'), 'rb') as stream:
            base = stream.read()
    else:
        base = member('input_base').read_bytes()
    header = member('input_header').read_bytes()
    if len(base) < 128 or len(header) != 128 or int.from_bytes(header[12:16],'little') != len(base):
        raise InputError('SR_COVERAGE_REJECTION: retained overlay extent differs')
    return header+base[128:]


def _relax_coverage_branches(lines: list[str]) -> list[str]:
    """Bound displacement after counters and any other branch expansions."""
    labels, transfers = {}, {}
    offsets = []
    offset = 0
    measurable = True
    for index, line in enumerate(lines):
        code = line.partition("//")[0].strip()
        offsets.append(offset)
        if code.endswith(":"):
            labels[code[:-1]] = offset
        elif (match := _CONDITIONAL_TRANSFER.fullmatch(code)) and match[1] in _INVERT_TRANSFER:
            prefix, separator, target = match[2].rpartition(",")
            operands = f"{prefix.strip()}, " if separator else ""
            transfers[index] = (match[1], operands, target.strip())
            offset += 4  # Upper bound: reserve room for the added unconditional B.
        width = line_size(line)
        if width is None:
            measurable = False
        else:
            offset += width

    output = []
    for index, line in enumerate(lines):
        if index in transfers and cold_branch(line) is None:
            opcode, operands, target = transfers[index]
            reach = TEST_BRANCH_REACH if opcode.startswith("tb") else CONDITIONAL_BRANCH_REACH
            if target in labels and (not measurable or abs(labels[target]-offsets[index]) > reach):
                skip = f".Lsr_cov_far_skip_{index}"
                output.extend((f"{_INVERT_TRANSFER[opcode]} {operands}{skip}",
                               f"b {target}", skip + ":"))
                continue
        output.append(line)
    return output


def instrument_coverage_source(
    source: str,
    records: Sequence[Mapping[str, Any]],
    *,
    entry_rvas: Sequence[int] = (),
) -> tuple[str, tuple[SrCoverageBlock, ...]]:
    """Instrument conservative guest basic-block leaders in one B1 source."""

    if not records:
        raise InputError("SR_COVERAGE_BUILD: function map is empty")
    function_ids = {str(record.get("function", "")) for record in records}
    symbols = {str(record.get("symbol", "")) for record in records}
    if len(function_ids) != 1 or "" in function_ids or len(symbols) != 1:
        raise InputError("SR_COVERAGE_BUILD: function map binding is invalid")
    function_id = next(iter(function_ids))
    function_symbol = next(iter(symbols))
    if not re.fullmatch(r"sr_f_[0-9a-f]{8}", function_symbol):
        raise InputError("SR_COVERAGE_BUILD: function symbol is invalid")
    counter_symbol = "sr_cov_" + function_symbol.removeprefix("sr_f_")

    ordered = tuple(records)
    rvas = tuple(int(record["rva"]) for record in ordered)
    if len(rvas) != len(set(rvas)) or any(
        type(record.get("guest_pc")) is not int
        or type(record.get("size")) is not int
        or record["size"] not in {2, 4}
        for record in ordered
    ):
        raise InputError("SR_COVERAGE_BUILD: function map records are invalid")
    known = set(rvas)
    leaders = {rvas[0]}
    leaders.update(int(value) for value in entry_rvas if int(value) in known)
    for index, record in enumerate(ordered[:-1]):
        current = int(record["rva"])
        following = int(ordered[index + 1]["rva"])
        if following != current + int(record["size"]):
            leaders.add(following)
        if str(record.get("transfer", "")) not in {"template", "elided"}:
            leaders.add(following)
    by_rva = {int(record["rva"]): record for record in ordered}
    loop_pcs = {rva for rva, record in by_rva.items()
                if 'cached-loop-addresses' in record.get('engine_lowering', {}).get('rules', ())}
    current = None
    for line in source.split('.section .sr_map,', 1)[0].splitlines():
        label = _GUEST_LABEL.fullmatch(line)
        if label is not None:
            current = int(label[1], 16)
        elif line.startswith('.Lge_'):
            current = None
        match = _GUEST_TARGET.fullmatch(line)
        if match is not None:
            target = int(match.group(1), 16)
            if target in known:
                leaders.add(target)
        elif current in loop_pcs and by_rva[current].get('transfer') == 'local':
            match = _LOOP_TARGET.fullmatch(line)
            if match is not None:
                target = int(match[1], 16)
                if target in loop_pcs and target != current + by_rva[current]['size']:
                    leaders.add(target)

    sorted_leaders = tuple(rva for rva in rvas if rva in leaders)
    blocks = tuple(
        SrCoverageBlock(
            function_id=function_id,
            function_symbol=function_symbol,
            counter_symbol=counter_symbol,
            counter_index=index,
            guest_pc=int(by_rva[rva]["guest_pc"]),
            rva=rva,
        )
        for index, rva in enumerate(sorted_leaders)
    )
    index_by_rva = {block.rva: block.counter_index for block in blocks}
    # Retargeted backedges pass the guard and enter the hot label directly.
    # Patched execution uses the cold labels. Count both at the same guest PC.
    loop_labels = {f'.Lsr_address_{path}_{rva:08x}:': (rva, path == 'cold')
                   for rva in leaders & loop_pcs for path in ('fast', 'cold')}
    seen_loop_labels = set()

    lines = source.splitlines()
    rewritten: list[str] = []
    pending: list[str] | None = None
    seen: set[int] = set()
    inserted_storage = False
    for line in lines:
        label = _GUEST_LABEL.fullmatch(line)
        if label is not None:
            if pending is not None:
                rewritten.extend(pending)
                pending = None
            rva = int(label.group(1), 16)
            rewritten.append(line)
            if rva in index_by_rva:
                seen.add(rva)
                if rva not in loop_pcs:
                    pending = _counter_increment(counter_symbol, index_by_rva[rva])
            continue
        if pending is not None and _CONTINUATION_DIRECTIVE.fullmatch(line):
            rewritten.append(line)
            continue
        if pending is not None:
            rewritten.extend(pending)
            pending = None
        if line in loop_labels:
            if line in seen_loop_labels:
                raise InputError("SR_COVERAGE_BUILD: duplicate loop label")
            seen_loop_labels.add(line)
            rva, cold = loop_labels[line]
            rewritten.extend((line, *_counter_increment(counter_symbol, index_by_rva[rva], cold=cold)))
            continue
        if not inserted_storage and line.startswith('.section .sr_map,'):
            rewritten = _relax_coverage_branches(rewritten)
            rewritten.extend((
                '.section .bss.sr_coverage,"aw",%nobits',
                ".p2align 2",
                f".globl {counter_symbol}",
                f".type {counter_symbol}, %object",
                f"{counter_symbol}:",
                f".zero {len(blocks) * SR_COVERAGE_COUNTER_BYTES}",
                f".size {counter_symbol}, .-{counter_symbol}",
                # One common fuel word per image, shared by all native owners.
                f".comm {SR_COVERAGE_BLOCK_BUDGET_SYMBOL},4,4",
                line,
            ))
            inserted_storage = True
        else:
            rewritten.append(line)
    if pending is not None:
        rewritten.extend(pending)
    if seen != set(sorted_leaders) or seen_loop_labels != loop_labels.keys() or not inserted_storage:
        raise InputError("SR_COVERAGE_BUILD: source labels or map section differ")
    rewritten, _ = relax_cold_conditional_branches(
        rewritten, int(function_symbol.removeprefix('sr_f_'), 16))
    return "\n".join(rewritten) + "\n", blocks


def _counter_increment(symbol: str, index: int, *, cold=False) -> list[str]:
    offset = index * SR_COVERAGE_COUNTER_BYTES
    budget = f".L{symbol}_budget_{index}{'_cold' if cold else ''}"
    lines = [
        # Re-entry recipes and region state can keep scratch live at a block
        # boundary. Restore every scratch register used by the counters.
        "stp x11, x13, [sp, #-32]!",
        "stp x16, x17, [sp, #16]",
        "mrs x16, nzcv",
        f"adrp x17, {SR_COVERAGE_BLOCK_BUDGET_SYMBOL}",
        f"add x17, x17, :lo12:{SR_COVERAGE_BLOCK_BUDGET_SYMBOL}",
        "ldr w13, [x17]",
        f"cbnz w13, {budget}",
        f"brk #{SR_COVERAGE_BLOCK_BUDGET_BRK}",
        f"{budget}:",
        "sub w13, w13, #1",
        "str w13, [x17]",
        f"adrp x17, {symbol}",
        f"add x17, x17, :lo12:{symbol}",
        f"movz w11, #{offset & 0xFFFF}",
    ]
    if offset >> 16:
        lines.append(f"movk w11, #{offset >> 16}, lsl #16")
    lines.extend((
        "add x17, x17, w11, uxtw",
        "ldr w13, [x17]",
        "add w13, w13, #1",
        "str w13, [x17]",
        "msr nzcv, x16",
        "ldp x16, x17, [sp, #16]",
        "ldp x11, x13, [sp], #32",
    ))
    return lines


def coverage_guided_inputs(
    total_blocks: int,
    execute: Callable[[SrCoverageInputBatch], Iterable[int] | SrCoverageUnavailable],
    *,
    vector_seed: int,
    budget_seconds: float = SR_COVERAGE_DEFAULT_BUDGET_SECONDS,
    batch_vectors: int = SR_COVERAGE_DEFAULT_BATCH_VECTORS,
    max_batches: int = SR_COVERAGE_DEFAULT_MAX_BATCHES,
    clock: Callable[[], float] = time.monotonic,
    execute_many: Callable[[Sequence[SrCoverageInputBatch]], Sequence[Iterable[int] | SrCoverageUnavailable]] | None = None,
    execution_window: int = 1,
    stop_policy: str = 'wall-time-v1',
    max_rejected_batches: int | None = None,
    max_post_selection_rejected_batches: int | None = None,
    initial_vector_indices: Sequence[int] = (),
    min_selected_batches: int = 1,
) -> SrCoverageGuidance:
    """Choose deterministic generator coordinates that increase block coverage."""

    if total_blocks <= 0 or total_blocks > 10_000_000:
        raise InputError("SR_COVERAGE_GUIDANCE: total block count is invalid")
    if not 0 <= vector_seed <= 0xFFFF_FFFF_FFFF_FFFF:
        raise InputError("SR_COVERAGE_GUIDANCE: seed is invalid")
    if not math.isfinite(budget_seconds) or budget_seconds <= 0 or batch_vectors <= 0 or max_batches <= 0:
        raise InputError("SR_COVERAGE_GUIDANCE: budget is invalid")
    if stop_policy not in ('wall-time-v1', 'deterministic-batches-v1', 'deterministic-resource-batches-v2'):
        raise InputError('SR_COVERAGE_GUIDANCE: unknown stopping policy')
    deterministic = stop_policy != 'wall-time-v1'
    bound_confirmations = stop_policy == 'deterministic-resource-batches-v2'
    if bound_confirmations and max_post_selection_rejected_batches is None:
        raise InputError('SR_COVERAGE_GUIDANCE: resource stopping policy requires a rejection bound')
    if type(min_selected_batches) is not int or not 1 <= min_selected_batches <= max_batches:
        raise InputError('SR_COVERAGE_GUIDANCE: invalid comparison batch floor')
    if max_rejected_batches is not None and (
        type(max_rejected_batches) is not int or max_rejected_batches < 1
    ):
        raise InputError('SR_COVERAGE_GUIDANCE: invalid rejected-input bound')
    if max_post_selection_rejected_batches is not None and (
        type(max_post_selection_rejected_batches) is not int
        or max_post_selection_rejected_batches < 1
    ):
        raise InputError('SR_COVERAGE_GUIDANCE: invalid post-selection rejection bound')
    if type(execution_window) is not int or not 1 <= execution_window <= 64:
        raise InputError("SR_COVERAGE_GUIDANCE: execution window is invalid")
    if execution_window != 1 and execute_many is None:
        raise InputError("SR_COVERAGE_GUIDANCE: parallel executor is absent")
    if (len(initial_vector_indices) > 64
            or any(type(index) is not int for index in initial_vector_indices)
            or len(set(initial_vector_indices)) != len(initial_vector_indices)):
        raise InputError('SR_COVERAGE_GUIDANCE: invalid initial vector coordinates')
    started = clock()
    initial = SrCoverageInputBatch(vector_seed, 0, batch_vectors)
    edges = tuple(SrCoverageInputBatch(vector_seed, index, batch_vectors)
                  for index in initial_vector_indices if index != 0)
    queue: deque[SrCoverageInputBatch] = deque((initial, *edges))
    queued = {(item.vector_seed, item.first_vector_index, item.writable_page_variant)
              for item in queue}
    pending_edges = set(edges)
    selected: list[SrCoverageInputBatch] = []
    covered: set[int] = set()
    attempted = 0
    rejected = 0
    scalar_rejected = 0
    writable_rejected = 0
    writable_axis_started = False
    consecutive_rejected = 0
    source_confirmed_rejections = 0
    while queue and attempted < max_batches:
        if clock() - started >= budget_seconds:
            if deterministic:
                # Elapsed time may abort a deterministic search, but must never
                # turn a machine-dependent prefix into accepted evidence.
                raise InputError('SR_COVERAGE_GUIDANCE: deterministic search deadline exceeded')
            break
        if max_rejected_batches is not None:
            while queue and (
                (queue[0].writable_page_variant == 0
                 and scalar_rejected >= max_rejected_batches)
                or (queue[0].writable_page_variant != 0
                    and writable_rejected >= max_rejected_batches)
            ):
                pending_edges.discard(queue.popleft())
            if not queue:
                break
        wave = tuple(queue.popleft() for _ in range(min(len(queue), execution_window, max_batches - attempted)))
        pending_edges.difference_update(wave)
        observations = (tuple(execute(candidate) for candidate in wave) if execute_many is None
                        else tuple(execute_many(wave)))
        if len(observations) != len(wave):
            raise InputError("SR_COVERAGE_GUIDANCE: parallel result count differs")
        observed_sets = tuple(values if isinstance(values, SrCoverageUnavailable) else set(values)
                              for values in observations)
        # Validate every launched result, including a wave's surplus after full
        # coverage. No parallel execution failure/invalid observation is waived.
        if any(type(index) is not int or not 0 <= index < total_blocks
               for values in observed_sets if not isinstance(values, SrCoverageUnavailable) for index in values):
            raise InputError("SR_COVERAGE_GUIDANCE: executor returned an invalid block")
        first_attempt = attempted
        attempted += len(wave)
        rejected += sum(isinstance(values, SrCoverageUnavailable) for values in observed_sets)
        if bound_confirmations:
            source_confirmed_rejections += sum(
                isinstance(values, SrCoverageUnavailable) and values.status in (5, 6)
                for values in observed_sets
            )
        writable_axis_started = writable_axis_started or any(
            isinstance(values, SrCoverageUnavailable) and values.status in (5, 6)
            for values in observed_sets
        )
        scalar_rejected += sum(
            isinstance(values, SrCoverageUnavailable) and candidate.writable_page_variant == 0
            for candidate, values in zip(wave, observed_sets, strict=True)
        )
        writable_rejected += sum(
            isinstance(values, SrCoverageUnavailable) and candidate.writable_page_variant != 0
            for candidate, values in zip(wave, observed_sets, strict=True)
        )
        if all(isinstance(values, SrCoverageUnavailable) for values in observed_sets):
            consecutive_rejected += len(wave)
        else:
            consecutive_rejected = 0
        for position, (candidate, observed) in enumerate(zip(wave, observed_sets, strict=True), 1):
            if isinstance(observed, SrCoverageUnavailable):
                # Advance scalar edge coordinates before retrying seed-only
                # mutations of the same unusable shape. Unit membership never
                # changes; admission of selected inputs still requires full
                # product/source comparison and replay.
                page_budget_available = (
                    max_rejected_batches is None
                    or writable_rejected < max_rejected_batches
                )
                if (observed.status in (5, 6) and page_budget_available
                        and (candidate == initial or
                             candidate.writable_page_variant > 0)):
                    # Some complete functions are driven by writable process
                    # state rather than arguments or opaque-call returns (for
                    # example worker-loop exit flags). Try one nearby writable
                    # data page at a time. The changed input is still required
                    # to complete and pass forward/reverse source comparison.
                    page_mutation = SrCoverageInputBatch(
                        candidate.vector_seed,
                        candidate.first_vector_index,
                        candidate.vector_count,
                        candidate.writable_page_variant + 1,
                    )
                    page_key = (
                        page_mutation.vector_seed,
                        page_mutation.first_vector_index,
                        page_mutation.writable_page_variant,
                    )
                    if page_key not in queued:
                        queued.add(page_key)
                        # Enter the writable-state axis promptly, then yield
                        # to already queued scalar/seed mutations. Repeatedly
                        # front-loading page variants can starve the argument
                        # shapes that terminate ordinary bounded loops.
                        if pending_edges:
                            # Complete the declared scalar edge sweep before
                            # retrying the same arguments against page variants.
                            queue.append(page_mutation)
                        elif candidate.writable_page_variant == 0:
                            queue.appendleft(page_mutation)
                        elif candidate.writable_page_variant % 4:
                            queue.appendleft(page_mutation)
                        else:
                            queue.append(page_mutation)
                mutations = (
                    sorted(
                        _mutations(candidate, first_attempt + position),
                        key=lambda item: item.first_vector_index == candidate.first_vector_index,
                    )
                    if (candidate.writable_page_variant == 0
                        and (max_rejected_batches is None
                             or scalar_rejected < max_rejected_batches)) else ()
                )
                for mutation in mutations:
                    key = (mutation.vector_seed, mutation.first_vector_index,
                           mutation.writable_page_variant)
                    if key not in queued:
                        queued.add(key)
                        queue.append(mutation)
                continue
            novel = observed - covered
            if not novel and (not observed or len(selected) >= min_selected_batches):
                continue
            covered.update(observed)
            selected.append(candidate)
            if len(covered) == total_blocks and len(selected) >= min_selected_batches:
                break
            if not novel:
                continue
            if candidate.writable_page_variant > 0:
                page_mutation = SrCoverageInputBatch(
                    candidate.vector_seed,
                    candidate.first_vector_index,
                    candidate.vector_count,
                    candidate.writable_page_variant + 1,
                )
                page_key = (
                    page_mutation.vector_seed,
                    page_mutation.first_vector_index,
                    page_mutation.writable_page_variant,
                )
                if page_key not in queued:
                    queued.add(page_key)
                    # A useful writable page may expose the next page quickly,
                    # but bounded bursts keep scalar inputs from starvation.
                    if pending_edges:
                        queue.append(page_mutation)
                    elif candidate.writable_page_variant % 8:
                        queue.appendleft(page_mutation)
                    else:
                        queue.append(page_mutation)
            for mutation in (() if candidate.writable_page_variant else
                             _mutations(candidate, first_attempt + position)):
                key = (mutation.vector_seed, mutation.first_vector_index,
                       mutation.writable_page_variant)
                if key not in queued:
                    queued.add(key)
                    queue.append(mutation)
        if len(covered) == total_blocks and len(selected) >= min_selected_batches:
            break
        # Stop at a predeclared count, independent of wall time. Rejecting an
        # input never contributes counters; all remaining blocks stay explicit.
        if max_rejected_batches is not None:
            scalar_exhausted = scalar_rejected >= max_rejected_batches
            writable_exhausted = (
                not writable_axis_started
                or writable_rejected >= max_rejected_batches
            )
            if scalar_exhausted and writable_exhausted:
                break
        enough_selected = len(selected) >= min_selected_batches if bound_confirmations else bool(selected)
        # A duplicate success can reset the streak without advancing coverage.
        # Charge completed ARMv7 resource confirmations across the search.
        if (enough_selected and max_post_selection_rejected_batches is not None
                and max(consecutive_rejected, source_confirmed_rejections)
                >= max_post_selection_rejected_batches):
            break
    elapsed = max(0.0, clock() - started)
    if deterministic and elapsed >= budget_seconds:
        raise InputError('SR_COVERAGE_GUIDANCE: deterministic search deadline exceeded')
    if bound_confirmations and len(selected) < min_selected_batches:
        raise InputError(f'SR_COVERAGE_GUIDANCE: found {len(selected)}/{min_selected_batches} required comparison batches')
    return SrCoverageGuidance(
        selected=tuple(selected),
        covered_blocks=tuple(sorted(covered)),
        uncovered_blocks=tuple(index for index in range(total_blocks) if index not in covered),
        attempted_batches=attempted,
        elapsed_seconds=elapsed,
        rejected_batches=rejected,
    )


def _mutations(
    parent: SrCoverageInputBatch,
    ordinal: int,
) -> tuple[SrCoverageInputBatch, ...]:
    mask = 0xFFFF_FFFF_FFFF_FFFF
    bits = (0, 1, 7, 15, 31, 47, 63)
    seeds = [parent.vector_seed ^ (1 << bit) for bit in bits]
    seeds.extend((
        (parent.vector_seed + 0x9E37_79B9_7F4A_7C15 + ordinal) & mask,
        (parent.vector_seed - 0xD1B5_4A32_D192_ED03 - ordinal) & mask,
    ))
    starts = (
        parent.first_vector_index + parent.vector_count,
        parent.first_vector_index ^ (1 << (ordinal % 32)),
    )
    values = [
        SrCoverageInputBatch(seed, parent.first_vector_index, parent.vector_count,
                             parent.writable_page_variant)
        for seed in seeds
    ]
    values.extend(
        SrCoverageInputBatch(parent.vector_seed, start & mask, parent.vector_count,
                             parent.writable_page_variant)
        for start in starts
        if (start & mask) <= mask - parent.vector_count + 1
    )
    return tuple(values)


class SrCoverageCounters:
    """Read/reset one function's counters from a loaded coverage image."""

    def __init__(self, library: ctypes.CDLL, blocks: Sequence[SrCoverageBlock]):
        if not blocks:
            raise InputError("SR_COVERAGE_COUNTERS: block map is empty")
        symbols = {block.counter_symbol for block in blocks}
        indices = tuple(block.counter_index for block in blocks)
        if len(symbols) != 1 or indices != tuple(range(len(blocks))):
            raise InputError("SR_COVERAGE_COUNTERS: block map is not canonical")
        symbol = next(iter(symbols))
        try:
            address = ctypes.addressof((ctypes.c_uint32 * len(blocks)).in_dll(library, symbol))
        except ValueError as failure:
            raise InputError("SR_COVERAGE_COUNTERS: counter symbol is absent") from failure
        self._address = address
        self._count = len(blocks)
        try:
            self._budget = ctypes.c_uint32.in_dll(library, SR_COVERAGE_BLOCK_BUDGET_SYMBOL)
        except ValueError as failure:
            raise InputError('SR_COVERAGE_COUNTERS: deterministic block budget is absent; rebuild coverage image') from failure

    def reset(self) -> None:
        ctypes.memset(self._address, 0, self._count * SR_COVERAGE_COUNTER_BYTES)
        # The contract is per batch (not per vector). Every attempt resets fuel,
        # including attempts after faults or exhaustion in a native callee.
        self._budget.value = SR_COVERAGE_BLOCK_BUDGET

    def covered(self) -> tuple[int, ...]:
        values = (ctypes.c_uint32 * self._count).from_address(self._address)
        return tuple(index for index, value in enumerate(values) if value != 0)


def iter_map_groups(path: Path) -> Iterable[tuple[str, tuple[dict[str, Any], ...]]]:
    """Stream canonical consecutive function groups without loading the map."""

    current: str | None = None
    records: list[dict[str, Any]] = []
    seen: set[str] = set()
    for line in indexed_raw_records(path, published_index_binding(path)):
        record = json.loads(line.decode("utf-8"))
        symbol = record.get("symbol")
        if not isinstance(symbol, str):
            raise InputError("SR_COVERAGE_BUILD: map symbol is invalid")
        if current is None:
            current = symbol
        if symbol != current:
            if symbol in seen:
                raise InputError("SR_COVERAGE_BUILD: map groups are not consecutive")
            seen.add(current)
            yield current, tuple(records)
            current = symbol
            records = []
        records.append(record)
    if current is not None:
        yield current, tuple(records)


def assemble_sources(
    sources: Sequence[Path],
    *,
    workers: int | None = None,
    progress_callback: Callable[[int, int], object] | None = None,
) -> tuple[Path, ...]:
    assembler = shutil.which("aarch64-linux-gnu-as")
    if assembler is None:
        raise ToolchainError("SR_COVERAGE_ASSEMBLER_MISSING")
    outputs = tuple(path.with_suffix(".o") for path in sources)

    def assemble(pair: tuple[Path, Path]) -> tuple[Path, str | None]:
        source, output = pair
        completed = subprocess.run(
            [assembler, "-march=armv8-a", "-o", str(output), str(source)],
            check=False, capture_output=True, text=True,
        )
        detail = None if completed.returncode == 0 else next(
            (line.strip() for line in completed.stderr.splitlines()
             if line.strip() and not line.rstrip().endswith("Assembler messages:")),
            "coverage assembly failed",
        )
        return output, detail

    failures: list[str] = []
    worker_count = max(1, workers or min(32, len(sources) or 1))
    with ThreadPoolExecutor(max_workers=worker_count) as executor:
        futures = {executor.submit(assemble, pair): pair for pair in zip(sources, outputs, strict=True)}
        for completed_count, future in enumerate(as_completed(futures), 1):
            output, detail = future.result()
            if detail is not None:
                failures.append(f"{output.name}: {detail}")
            if progress_callback is not None:
                progress_callback(completed_count, len(sources))
    if failures:
        raise ToolchainError(f"SR_COVERAGE_ASSEMBLY_FAILED: {min(failures)}")
    return outputs


def _coverage_symbols(nm, objects, option, *, workers, progress_callback=None):
    """Read bounded batches; retain only symbols used by the boundary check."""
    def scan(batch):
        completed = subprocess.run(
            [nm, option, *(str(path) for path in batch)],
            check=False, capture_output=True, text=True,
        )
        if completed.returncode:
            raise ToolchainError("SR_COVERAGE_SYMBOL_SCAN_FAILED")
        symbols = set()
        for line in completed.stdout.splitlines():
            fields = line.split()
            if fields and _SYMBOL.fullmatch(fields[-1]):
                symbol = fields[-1]
                if option != '--defined-only' or symbol.startswith(('sr_f_', 'sr_fc_')):
                    symbols.add(symbol)
        return symbols, len(batch)

    batches = (objects[offset:offset + 200] for offset in range(0, len(objects), 200))
    symbols, completed_count = set(), 0
    with ThreadPoolExecutor(max_workers=workers) as pool:
        pending = deque()
        for _ in range(workers * 2):
            batch = next(batches, None)
            if batch is None:
                break
            pending.append(pool.submit(scan, batch))
        while pending:
            found, count = pending.popleft().result()
            symbols.update(found)
            completed_count += count
            if progress_callback is not None:
                progress_callback(completed_count, len(objects))
            batch = next(batches, None)
            if batch is not None:
                pending.append(pool.submit(scan, batch))
    return symbols


def link_coverage_image(objects: Sequence[Path], output: Path, *, workers=1,
                        progress_callback=None) -> tuple[str, ...]:
    """Link instrumented objects with trap stubs for non-product boundaries."""

    nm = shutil.which("aarch64-linux-gnu-nm")
    assembler = shutil.which("aarch64-linux-gnu-as")
    compiler = shutil.which("gcc")
    if nm is None or assembler is None or compiler is None:
        raise ToolchainError("SR_COVERAGE_LINK_TOOLS_MISSING")
    if workers < 1:
        raise ValueError('workers must be positive')
    undefined = _coverage_symbols(nm, objects, '-u', workers=workers,
        progress_callback=(lambda done, total: progress_callback(done, 2 * total))
            if progress_callback is not None else None)
    defined = _coverage_symbols(nm, objects, '--defined-only', workers=workers,
        progress_callback=(lambda done, total: progress_callback(total + done, 2 * total))
            if progress_callback is not None else None)
    unresolved_product = sorted(
        symbol for symbol in undefined
        if symbol.startswith(("sr_f_", "sr_fc_")) and symbol not in defined
    )
    if unresolved_product:
        raise InputError("SR_COVERAGE_LINK: unresolved product symbol")
    region_policy = 'sr_rt_region_cache_enabled' in undefined
    stubs = tuple(sorted(
        symbol for symbol in undefined
        if not symbol.startswith(("sr_f_", "sr_fc_")) and symbol != 'sr_rt_region_cache_enabled'
    ))
    if any(
        not symbol.startswith(("sr_thunk_", "sr_dispatch_"))
        and symbol not in {"sr_resume", "sr_svc", "sr_setjmp"}
        for symbol in stubs
    ):
        raise InputError("SR_COVERAGE_LINK: unsupported runtime symbol class")
    output.parent.mkdir(parents=True, exist_ok=True)
    stub = output.parent / "coverage-intercepts.S"
    stub_object = output.parent / "coverage-intercepts.o"
    response = output.parent / "coverage-objects.rsp"
    stub.write_text(_stub_source(stubs, region_policy=region_policy), encoding="utf-8")
    response.write_text(
        "\n".join(str(path.resolve()) for path in objects) + "\n", encoding="utf-8",
    )
    completed = subprocess.run(
        [assembler, "-march=armv8-a", "-o", str(stub_object), str(stub)],
        check=False, capture_output=True, text=True,
    )
    if completed.returncode:
        raise ToolchainError("SR_COVERAGE_STUB_ASSEMBLY_FAILED")
    completed = subprocess.run(
        [
            compiler, "-shared", "-fPIC", "-nostdlib", "-march=armv8-a",
            "-Wl,-Bsymbolic,--no-undefined,--build-id=none", str(stub_object),
            f"@{response}", "-o", str(output),
        ],
        check=False, capture_output=True, text=True,
    )
    if completed.returncode:
        detail = next(
            (line.strip() for line in completed.stderr.splitlines() if line.strip()),
            "coverage link failed",
        )
        raise ToolchainError(f"SR_COVERAGE_LINK_FAILED: {detail}")
    return stubs


def _stub_source(symbols: Sequence[str], *, region_policy=False) -> str:
    lines = [".arch armv8-a", ".text", ".p2align 2"]
    for symbol in symbols:
        lines.extend((
            f".globl {symbol}", f".type {symbol}, %function", f"{symbol}:",
            "brk #0x8b30", f".size {symbol}, .-{symbol}",
        ))
    if region_policy:
        lines.extend(('.data', '.p2align 2', '.global sr_rt_region_cache_enabled',
                      '.type sr_rt_region_cache_enabled, %object',
                      'sr_rt_region_cache_enabled:', '.word 1',
                      '.size sr_rt_region_cache_enabled, 4'))
    lines.extend(('.section .note.GNU-stack,"",%progbits', ""))
    return "\n".join(lines)


def coverage_artifact_identity(
    *, library: str, functions: int, blocks: int, image: Path
) -> str:
    """One identity at the completed coverage-image trust boundary."""

    return stable_digest({
        "schema": "sr_b3_coverage_image_v1",
        "library": library,
        "functions": functions,
        "blocks": blocks,
        "image_sha256": hashlib.sha256(image.read_bytes()).hexdigest(),
    })

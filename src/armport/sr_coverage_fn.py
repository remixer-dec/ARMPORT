"""Separate coverage build and deterministic input guidance for SR-B3.

Coverage instrumentation is applied to copies of SR-B1 assembly.  Product
objects are never rewritten, and the selected generator coordinates are the
only values carried from this module into differential comparison.
"""

from __future__ import annotations

import ctypes
import gzip
import json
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

from .errors import InputError, ToolchainError
from .io import stable_digest


SR_COVERAGE_SCHEMA_VERSION: Final = 1
SR_COVERAGE_COUNTER_BYTES: Final = 4
SR_COVERAGE_DEFAULT_BUDGET_SECONDS: Final = 60.0
SR_COVERAGE_DEFAULT_BATCH_VECTORS: Final = 8
SR_COVERAGE_DEFAULT_MAX_BATCHES: Final = 4096

_GUEST_LABEL = re.compile(r"^\.Lg_([0-9a-f]{8}):$")
_GUEST_TARGET = re.compile(
    r"^\s*(?:b(?:\.[a-z]+)?|cbz|cbnz)\s+(?:[wx][0-9]+,\s*)?\.Lg_([0-9a-f]{8})\s*$"
)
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


@dataclass(frozen=True, slots=True)
class SrCoverageInputBatch:
    vector_seed: int
    first_vector_index: int
    vector_count: int = SR_COVERAGE_DEFAULT_BATCH_VECTORS

    def __post_init__(self) -> None:
        if (
            not 0 <= self.vector_seed <= 0xFFFF_FFFF_FFFF_FFFF
            or not 0 <= self.first_vector_index <= 0xFFFF_FFFF_FFFF_FFFF
            or not 1 <= self.vector_count <= 4096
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
    """Input rejected by fresh original ARM, not a coverage observation.

    The executor must establish the same typed resource failure on both sides
    before returning this marker. No incomplete counters are carried forward.
    """
    status: int

    def __post_init__(self):
        if type(self.status) is not int or self.status not in (5, 6):
            raise InputError('SR_COVERAGE_GUIDANCE: invalid resource rejection')


def retain_rejected_coverage_input(output: Path, attempt: int, encoded, templates: dict) -> dict:
    """Losslessly retain repeated inputs without duplicating immutable pages."""
    if len(encoded) < 128:
        raise InputError('SR_COVERAGE_REJECTION: retained input header is truncated')
    output.mkdir(parents=True,exist_ok=True)
    label = f'b{attempt:05d}'
    previous = templates.get('base')
    if previous is not None and memoryview(encoded)[128:] == memoryview(previous[1])[128:]:
        header = label+'.header.bin'
        (output/header).write_bytes(encoded[:128])
        return dict(input_format='header-overlay-v1',input_base=previous[0],input_header=header)
    name = label+'.input.bin'
    raw = bytes(encoded)
    (output/name).write_bytes(raw)
    templates['base'] = (name,raw)
    return dict(input_format='complete',input_file=name)


def load_retained_coverage_input(path: Path) -> bytes:
    """Read a complete retained input or a lossless rejection-record overlay."""
    if path.suffix != '.json':
        return path.read_bytes()
    record = json.loads(path.read_text())
    def member(key):
        value = record.get(key)
        if not isinstance(value,str) or value in ('','.','..') or Path(value).name != value:
            raise InputError('SR_COVERAGE_REJECTION: invalid retained member path')
        return path.parent/value
    if record.get('input_format') == 'complete':
        return member('input_file').read_bytes()
    if record.get('input_format') != 'header-overlay-v1':
        raise InputError('SR_COVERAGE_REJECTION: unsupported retained input format')
    base = member('input_base').read_bytes()
    header = member('input_header').read_bytes()
    if len(base) < 128 or len(header) != 128 or int.from_bytes(header[12:16],'little') != len(base):
        raise InputError('SR_COVERAGE_REJECTION: retained overlay extent differs')
    return header+base[128:]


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
    for line in source.split('.section .sr_map,', 1)[0].splitlines():
        match = _GUEST_TARGET.fullmatch(line)
        if match is not None:
            target = int(match.group(1), 16)
            if target in known:
                leaders.add(target)

    by_rva = {int(record["rva"]): record for record in ordered}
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
                pending = _counter_increment(counter_symbol, index_by_rva[rva])
            continue
        if pending is not None and _CONTINUATION_DIRECTIVE.fullmatch(line):
            rewritten.append(line)
            continue
        if pending is not None:
            rewritten.extend(pending)
            pending = None
        if not inserted_storage and line.startswith('.section .sr_map,'):
            rewritten.extend((
                '.section .bss.sr_coverage,"aw",%nobits',
                ".p2align 2",
                f".globl {counter_symbol}",
                f".type {counter_symbol}, %object",
                f"{counter_symbol}:",
                f".zero {len(blocks) * SR_COVERAGE_COUNTER_BYTES}",
                f".size {counter_symbol}, .-{counter_symbol}",
                line,
            ))
            inserted_storage = True
        else:
            rewritten.append(line)
    if pending is not None:
        rewritten.extend(pending)
    if seen != set(sorted_leaders) or not inserted_storage:
        raise InputError("SR_COVERAGE_BUILD: source labels or map section differ")
    return "\n".join(rewritten) + "\n", blocks


def _counter_increment(symbol: str, index: int) -> list[str]:
    offset = index * SR_COVERAGE_COUNTER_BYTES
    lines = [
        "mrs x16, nzcv",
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
) -> SrCoverageGuidance:
    """Choose deterministic generator coordinates that increase block coverage."""

    if total_blocks <= 0 or total_blocks > 10_000_000:
        raise InputError("SR_COVERAGE_GUIDANCE: total block count is invalid")
    if not 0 <= vector_seed <= 0xFFFF_FFFF_FFFF_FFFF:
        raise InputError("SR_COVERAGE_GUIDANCE: seed is invalid")
    if budget_seconds <= 0 or batch_vectors <= 0 or max_batches <= 0:
        raise InputError("SR_COVERAGE_GUIDANCE: budget is invalid")
    if type(execution_window) is not int or not 1 <= execution_window <= 64:
        raise InputError("SR_COVERAGE_GUIDANCE: execution window is invalid")
    if execution_window != 1 and execute_many is None:
        raise InputError("SR_COVERAGE_GUIDANCE: parallel executor is absent")
    started = clock()
    initial = SrCoverageInputBatch(vector_seed, 0, batch_vectors)
    queue: deque[SrCoverageInputBatch] = deque((initial,))
    queued = {(initial.vector_seed, initial.first_vector_index)}
    selected: list[SrCoverageInputBatch] = []
    covered: set[int] = set()
    attempted = 0
    rejected = 0
    while queue and attempted < max_batches and clock() - started < budget_seconds:
        wave = tuple(queue.popleft() for _ in range(min(len(queue), execution_window, max_batches - attempted)))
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
        for position, (candidate, observed) in enumerate(zip(wave, observed_sets, strict=True), 1):
            if isinstance(observed, SrCoverageUnavailable):
                # Advance scalar edge coordinates before retrying seed-only
                # mutations of the same unusable shape. Unit membership never
                # changes; admission of selected inputs still requires full
                # product/source comparison and replay.
                mutations = _mutations(candidate, first_attempt + position)
                mutations = sorted(mutations, key=lambda item:item.first_vector_index == candidate.first_vector_index)
                for mutation in mutations:
                    key = (mutation.vector_seed, mutation.first_vector_index)
                    if key not in queued:
                        queued.add(key)
                        queue.append(mutation)
                continue
            if not observed - covered:
                continue
            covered.update(observed)
            selected.append(candidate)
            if len(covered) == total_blocks:
                break
            for mutation in _mutations(candidate, first_attempt + position):
                key = (mutation.vector_seed, mutation.first_vector_index)
                if key not in queued:
                    queued.add(key)
                    queue.append(mutation)
        if len(covered) == total_blocks:
            break
    return SrCoverageGuidance(
        selected=tuple(selected),
        covered_blocks=tuple(sorted(covered)),
        uncovered_blocks=tuple(index for index in range(total_blocks) if index not in covered),
        attempted_batches=attempted,
        elapsed_seconds=max(0.0, clock() - started),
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
        SrCoverageInputBatch(seed, parent.first_vector_index, parent.vector_count)
        for seed in seeds
    ]
    values.extend(
        SrCoverageInputBatch(parent.vector_seed, start & mask, parent.vector_count)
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

    def reset(self) -> None:
        ctypes.memset(self._address, 0, self._count * SR_COVERAGE_COUNTER_BYTES)

    def covered(self) -> tuple[int, ...]:
        values = (ctypes.c_uint32 * self._count).from_address(self._address)
        return tuple(index for index, value in enumerate(values) if value != 0)


def iter_map_groups(path: Path) -> Iterable[tuple[str, tuple[dict[str, Any], ...]]]:
    """Stream canonical consecutive function groups without loading the map."""

    opener = gzip.open if path.suffix == ".gz" else open
    current: str | None = None
    records: list[dict[str, Any]] = []
    seen: set[str] = set()
    with opener(path, "rt", encoding="utf-8") as handle:
        for line in handle:
            record = json.loads(line)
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
            (line.strip() for line in completed.stderr.splitlines() if line.strip()),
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
        raise ToolchainError(f"SR_COVERAGE_ASSEMBLY_FAILED: {failures[0]}")
    return outputs


def link_coverage_image(objects: Sequence[Path], output: Path) -> tuple[str, ...]:
    """Link instrumented objects with trap stubs for non-product boundaries."""

    nm = shutil.which("aarch64-linux-gnu-nm")
    assembler = shutil.which("aarch64-linux-gnu-as")
    compiler = shutil.which("gcc")
    if nm is None or assembler is None or compiler is None:
        raise ToolchainError("SR_COVERAGE_LINK_TOOLS_MISSING")
    undefined: set[str] = set()
    for offset in range(0, len(objects), 200):
        completed = subprocess.run(
            [nm, "-u", *(str(path) for path in objects[offset:offset + 200])],
            check=False, capture_output=True, text=True,
        )
        if completed.returncode:
            raise ToolchainError("SR_COVERAGE_SYMBOL_SCAN_FAILED")
        for line in completed.stdout.splitlines():
            fields = line.split()
            if fields and _SYMBOL.fullmatch(fields[-1]):
                undefined.add(fields[-1])
    defined: set[str] = set()
    for path in objects:
        completed = subprocess.run(
            [nm, "--defined-only", str(path)], check=False, capture_output=True, text=True,
        )
        if completed.returncode:
            raise ToolchainError("SR_COVERAGE_SYMBOL_SCAN_FAILED")
        for line in completed.stdout.splitlines():
            fields = line.split()
            if fields and _SYMBOL.fullmatch(fields[-1]):
                defined.add(fields[-1])
    unresolved_product = sorted(
        symbol for symbol in undefined
        if symbol.startswith(("sr_f_", "sr_fc_")) and symbol not in defined
    )
    if unresolved_product:
        raise InputError("SR_COVERAGE_LINK: unresolved product symbol")
    stubs = tuple(sorted(
        symbol for symbol in undefined
        if not symbol.startswith(("sr_f_", "sr_fc_"))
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
    stub.write_text(_stub_source(stubs), encoding="utf-8")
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


def _stub_source(symbols: Sequence[str]) -> str:
    lines = [".arch armv8-a", ".text", ".p2align 2"]
    for symbol in symbols:
        lines.extend((
            f".globl {symbol}", f".type {symbol}, %function", f"{symbol}:",
            "brk #0x8b30", f".size {symbol}, .-{symbol}",
        ))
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

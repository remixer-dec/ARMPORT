"""SR-B1 function emitter.

One AArch64 assembly file per guest function.  Every guest instruction PC of a
function packet becomes a ``.Lg_<rva>`` label followed by its instance
template; control instances are the SR-A8 value part followed by a transfer
bound here from packet facts:

* direct branch inside the function      -> ``b .Lg_<target>``
* proved AAPCS tail to a function entry  -> restore frame, ``b sr_f_<target>``
* any other cross-function direct branch -> continuation ``b sr_fc_<target>``
  (the target runs under the current host frame, so a shared epilogue
  fragment's return is checked against this activation's expected return)
* direct call                            -> ``bl sr_f_<target>`` / ``bl sr_thunk_<import>``
* proved owner-local subroutine call     -> private return record and local branch;
  a restored guest stack can return through an active local call or the owner
* register call or ``mov lr, pc`` idiom  -> ``bl sr_dispatch_call``
* recognized return                      -> expected-return check, restore frame, ``ret``
* recovered jump table                   -> flag-free exact membership dispatch
  (balanced for large tables), miss ``SR_JT_RANGE``
* libgcc core-register restore           -> ``b sr_resume``
* other register jump                    -> return if it matches this activation's
  saved guest return, otherwise restore frame and ``b sr_dispatch_jump``
* call to a ``returns_twice`` import      -> ``bl sr_setjmp``; the return PC
  becomes a landing pad of the caller

SR-C4: a function that owns landing pads (from its LSDA, or the return PC of
a ``sigsetjmp`` call) is a *catch owner*.  Its entry stubs register a host
catch record (``struct sr_shadow_record``, 48 bytes directly below the frame
record) on the thread's shadow stack, every frame exit unlinks it first, and
a per-function pad table maps each interworking pad target to its ``.Lg_``
label.  ``sr_resume`` restores ``sp``/``x29`` from the record and branches to
the pad.  Functions without pads are emitted exactly as before.

Nothing is special-cased per function or per PC; every rule reads packet
facts.  The emitter never consults Capstone detail fields for control; values
come from ``sr_decode`` (AD-1).
"""

from __future__ import annotations

import gc
import heapq
import gzip
import hashlib
import json
import multiprocessing
import os
import re
import shutil
import subprocess
import struct
import tempfile
import time
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable, Mapping, Sequence
from concurrent.futures import (FIRST_COMPLETED, ProcessPoolExecutor, ThreadPoolExecutor,
                                as_completed, wait)
from dataclasses import dataclass, field, replace
from itertools import islice
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Final

from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
from elftools.elf.sections import SymbolTableSection

from .errors import InputError, ToolchainError
from .sr_emission_options import EmissionOptions
from .sr_engine_labels import CONDITIONAL_BRANCH_REACH, relax_cold_conditional_branches
from .sr_engine_outline import cold_falls_through, size_bound
from .sr_emission_batch import BatchObject, batch_source
from .sr_emission_object import emission_object_map
from .sr_compact_index import (
    indexed_raw_records,
    publish_compact_index,
    published_index_binding,
    read_published_jsonl,
)
from .extract_elf import collect_plt_symbols
from .io import read_json, read_jsonl, sha256_files, stable_digest, write_json
from .sr_contract import GUEST_INDEX_TO_HOST_W, get_sr_contract, validate_sr_contract
from .sr_decode import Decoded, UnsupportedEncoding, decode
from .sr_decode_records import share_decoded
from .sr_fp_liveness import FP_STATUS_LIVENESS_RULES
from .sr_guest_flags import flag_effects
from .sr_guest_optimizations import (COMPARE_FORWARD_RULE, CONSTANT_RULE, DEAD_WRITE_RULE,
                                     FLAG_RULE,
                                     FP_UNOBSERVED_RULE, FPSCR_FLAG_RULE, HOST_STATE_DEFINER,
                                     HOST_STATE_RELIED_IN, STACK_RULE, drop_dead_flag_save,
                                     drop_stack_alignment, flag_rewrite_candidate,
                                     forward_compare, forwarded_observer,
                                     stack_word_aligned, strip_fp_status)
from .sr_size_rewrites import (IMAGE_CALL_RULE, IMAGE_WORDS_CONTRACT, SIZE_RULES,
                               TRUSTED_RETURN_RULE, apply_body_rules,
                               ends_without_fallthrough, referenced_labels)

from .sr_eh import analyze_exception_tables, bind_landing_pads, pad_records
from .sr_forms import _CONDITION_NAMES, _next_it_state
from .sr_map_records import MapRecords, OwnerRecords
from .sr_range_optimizer import legacy_optimizer_keywords
from .sr_range_optimizer import (
    count_instructions,
    optimize_template,
    require_range_optimizer_version,
)
from .sr_template_core import (
    TemplateContext,
    TemplateInstance,
    TemplateRegistry,
    TemplateResult,
    emit_unsupported_trap,
    trap_immediate,
)
from .sr_template_lint import TemplateLinter
from .sr_symbolizer import build_function_table, write_symbolizer_artifact
from .sr_templates_ctl import (
    ControlTemplate,
    ControlUnsupported,
    bind_control,
    control_template,
    harness_binding,
    register_residual_generators,
)


SR_EMIT_SCHEMA_VERSION: Final = 1
PRIVATE_CALL_FRAME_POLICY: Final = "decoded-continuation-closure-v2"


def require_current_frame_policy(summary: Mapping[str, Any]) -> None:
    """Artifact integrity alone cannot establish compiler ABI compatibility."""
    if summary.get('private_call_frame_policy') != PRIVATE_CALL_FRAME_POLICY:
        raise InputError('SR_EMIT_FRAME_POLICY: source-bound reconstruction required')

# AArch64 conditional and compare-and-branch instructions reach only +/-1 MiB.
# Use their inverted-skip long forms once a function owns this much guest code.
# The rule is fixed before emission and therefore cannot vary with assembler
# diagnostics, worker count, or output layout.
LONG_BRANCH_GUEST_BYTES: Final = 16 * 1024
FRAME_LINES: Final = (
    "nop",
    "stp x29, x30, [sp, #-32]!",
    "mov x29, sp",
    "str w10, [x29, #16]",
)


RETURN_CHECK: Final = (
    "ldr w17, [x29, #16]",
    "eor w17, w17, w16",
)
# Catch-point registration (SR-C4).  The record lives at [x29, #-48]; its
# layout is the runtime ABI ``struct sr_shadow_record`` and x15 + 48 is the
# context's shadow-stack head.  Only x17 is used, so NZCV and every guest
# register stay intact; the record links the previous head and becomes the
# new head last, so a signal never observes a half-built record as head.
SHADOW_RECORD_BYTES: Final = 48
SHADOW_KIND_CATCH: Final = 1
CATCH_POP_LINES: Final = (
    "ldur x17, [x29, #-48]",
    "str x17, [x15, #48]",
    "mov sp, x29",
)
# Guest symbols lowered inline by the caller (contract returns_twice); the
# value is the signal-mask flag bionic passes for the alias, None = keep r1.
_SETJMP_MASK: Final = {"sigsetjmp": None, "setjmp": 1, "_setjmp": 0}
_ISA_CODES: Final = {"A32": 1, "T16": 2, "T32": 3}
_DECODE_CACHE_BATCH_SIZE: Final = 32768
_SKIP_LABEL: Final = re.compile(r"\.Lsr_cond_skip_[0-9a-f]{8}")
_SYMBOL_SAFE: Final = re.compile(r"^[A-Za-z_.$][A-Za-z0-9_.$]*$")


def catch_push_lines(descriptor: str) -> tuple[str, ...]:
    return (
        f"sub sp, sp, #{SHADOW_RECORD_BYTES}",
        "ldr x17, [x15, #48]",
        "str x17, [sp]",
        f"mov w17, #{SHADOW_KIND_CATCH}",
        "stp w17, w27, [sp, #8]",
        f"adrp x17, {descriptor}",
        f"add x17, x17, :lo12:{descriptor}",
        "str x17, [sp, #16]",
        "mov x17, sp",
        "stp x17, x29, [sp, #24]",
        "str xzr, [sp, #40]",
        "str x17, [x15, #48]",
    )


def _progress(
    callback: Callable[[Mapping[str, Any]], object] | None,
    *,
    started: float,
    stage: str,
    phase: str,
    progress: float,
    completed: int = 0,
    total: int = 0,
    cpus_active: int = 1,
    cpus_total: int = 1,
) -> None:
    if callback is None:
        return
    elapsed = time.monotonic() - started
    eta = elapsed * (100.0 - progress) / progress if progress > 0 else 0.0
    callback({
        "stage": stage,
        "phase": phase,
        "progress": progress,
        "uptime": elapsed,
        "eta": max(0.0, eta),
        "items_completed": completed,
        "items_total": total,
        "cpus_active": cpus_active,
        "cpus_total": max(1, cpus_total),
    })


def _progress_due(completed: int, total: int) -> bool:
    """Limit remote updates to about twenty per phase plus both boundaries."""

    if completed in {0, total}:
        return True
    return completed % max(1, (total + 19) // 20) == 0


@dataclass(frozen=True, slots=True)
class EmitLibrary:
    name: str
    source: Path
    packets: Path
    census: Path
    image_base: int
    executable_ownership: Path | None = None
    # Source-relative ranges reserved for runtime byte patches. Image folding
    # is disabled for their complete owners so downstream cached register
    # values cannot outlive a patch. Other owners keep their optimization.
    patchable_spans: tuple[tuple[int, int], ...] = ()

    def __post_init__(self):
        for item in self.patchable_spans:
            if (len(item) != 2 or any(type(v) is not int for v in item)
                    or item[0] < 0 or item[1] <= 0 or item[0] % 4 or item[1] % 4
                    or item[0] + item[1] > 2**32):
                raise InputError('SR_PATCHABLE_SPANS: aligned source instruction range required')


@dataclass(slots=True)
class _Pc:
    rva: int
    isa: str
    size: int
    encoding: bytes
    it_cond: str | None
    ownership: str
    decoded: Decoded | str | None = None


def _prepare_decodes(functions: Sequence[_Function], image_base: int, *, cache=None,
                     report=None) -> dict[str, int]:
    """Decode each distinct source instruction once before forking emitters."""
    def key(pc):
        return (pc.rva, pc.isa, pc.encoding, pc.it_cond)

    def prepare(record):
        rva, isa, encoding, condition = record
        try:
            return decode(isa, encoding, (image_base + rva) & 0xffffffff, condition)
        except UnsupportedEncoding as failure:
            return str(failure)

    by_pc = dict.fromkeys(key(pc) for function in functions for pc in function.pcs)
    keys = iter(by_pc)
    hits = misses = skipped = 0
    batch = 0
    while group := tuple(islice(keys, _DECODE_CACHE_BATCH_SIZE)):
        binding = cache.decode_binding(group) if cache is not None else None
        records = cache.restore_decodes(binding, batch, group) if cache is not None else None
        if records is not None:
            hits += len(group)
        else:
            records = [prepare(record) for record in group]
            misses += len(group)
            if cache is not None and cache.publish_decodes(binding, records) == 'budget':
                skipped += 1
        by_pc.update(zip(group, records, strict=True))
        batch += 1
        if report is not None:
            report(hits, misses, skipped, len(by_pc))
    if cache is not None:
        cache.require_unchanged("prepared decode cache lookup")
    # Decodes stay inherited by every forked emitter: equal operands and
    # strings become one object (about 40% of the decode heap on UE3).
    shared: dict = {}
    for record, value in by_pc.items():
        if not isinstance(value, str):
            by_pc[record] = share_decoded(value, shared)
    shared.clear()
    for function in functions:
        for pc in function.pcs:
            pc.decoded = by_pc[key(pc)]
    # Keep the historical field and deterministic summary. Actual calls,
    # including warm runs, are counted separately in the progress reporter.
    return {"decoder_calls": len(by_pc), "pc_copies": sum(len(fn.pcs) for fn in functions),
            "unsupported": sum(isinstance(value, str) for value in by_pc.values())}


@dataclass(slots=True)
class _Function:
    ordinal: int
    function_id: str
    symbol: str
    start: int
    mode: str
    pcs: list[_Pc]
    entries: list[tuple[int, str, str]]  # (rva, mode, kind)
    returns: set[int] = field(default_factory=set)
    call_branches: set[int] = field(default_factory=set)
    indirect_call_idioms: set[int] = field(default_factory=set)
    jump_tables: dict[int, tuple[int, ...]] = field(default_factory=dict)
    tail_edges: dict[int, str] = field(default_factory=dict)
    terminal_indirect: dict[int, str] = field(default_factory=dict)
    # SR-C4 landing pads: rva -> "lsda" | "setjmp".
    catch_pads: dict[int, str] = field(default_factory=dict)
    terminal_boundary: bool = False

    @property
    def catch_owner(self) -> bool:
        return bool(self.catch_pads)


# --------------------------------------------------------------------------
# Loading
# --------------------------------------------------------------------------


_LOAD_PACKET_SECTIONS = None


def _init_load_packet_worker(sections, packet_path):
    """Install immutable packet-decoding state in one worker process.

    The parent never publishes packet state through a module global.  Each
    process pool owns its own worker context, so independent library loads can
    run concurrently without contending on a process-global lock.
    """
    global _LOAD_PACKET_SECTIONS
    _LOAD_PACKET_SECTIONS = (sections, packet_path)


def _decode_packet_rows(rows, context):
    """Decode independent packet rows against one immutable ELF snapshot."""
    from .extract_decode import proved_noreturn_function

    if context is None:
        raise InputError('SR_LOAD_WORKERS: packet worker context is unavailable')
    sections, packet_path = context
    result = []
    for ordinal, encoded in rows:
        if isinstance(encoded, tuple):
            line_number, line = encoded
            try:
                packet = json.loads(line.decode("utf-8") if isinstance(line, bytes) else line)
            except ValueError as exc:
                raise InputError(f'SR_LOAD_WORKERS: invalid JSON at {packet_path}:{line_number}') from exc
            if not isinstance(packet, dict):
                raise InputError(f'SR_LOAD_WORKERS: non-object JSON at {packet_path}:{line_number}')
        else:
            packet = encoded
        evidence = packet["extraction_evidence"]
        boundary = evidence["boundary"]
        section_address, section_data = sections[int(boundary["section_index"])]
        base_offset = int(boundary["section_offset"])
        start = section_address + base_offset
        noncode_ranges = tuple(
            (start + int(region['offset']),
             start + int(region['offset']) + int(region['size']))
            for region in evidence.get('regions', ())
            if region['kind'] in ('data', 'padding')
        )
        mode = "thumb" if str(packet.get("source_isa", "")).startswith("thumb") else "arm"
        fallback = evidence.get("aligned_a32_residual_lookup") or {}
        fallback_ranges = tuple(
            (int(item["offset"]), int(item["offset"]) + int(item["size"]))
            for item in fallback.get("ranges", ())
        )
        pcs: list[_Pc] = []
        previous_end: int | None = None
        it_state = 0
        for instruction in sorted(packet["instructions"], key=lambda item: int(item["offset"])):
            offset = int(instruction["offset"])
            size = int(instruction["size"])
            if previous_end is not None and offset != previous_end:
                it_state = 0
            raw = section_data[base_offset + offset:base_offset + offset + size]
            it_cond = _CONDITION_NAMES[it_state >> 4] if it_state else None
            isa = "A32" if mode == "arm" else ("T16" if size == 2 else "T32")
            ownership = (
                "fallback_lookup_qualified"
                if any(low <= offset and offset + size <= high for low, high in fallback_ranges)
                else "owned_packet"
            )
            pcs.append(_Pc(start + offset, isa, size, bytes(raw), it_cond, ownership))
            previous_end = offset + size
            it_state = _next_it_state(it_state, raw, size, mode)
        entries = [
            (start + int(entry["offset"]), str(entry["mode"]), str(entry["kind"]))
            for entry in evidence["ownership"]["entries"]
        ]
        entries.sort(key=lambda item: (item[2] != "primary_function_entry", item[0]))
        function = _Function(
            ordinal=ordinal,
            function_id=str(packet["function_id"]),
            symbol=str(packet.get("symbol") or ""),
            start=start,
            mode=mode,
            pcs=pcs,
            entries=entries,
        )
        exits = evidence["control_exit_summary"]
        function.terminal_boundary = proved_noreturn_function(exits)
        function.returns = {start + int(value) for value in exits["return_instruction_offsets"]}
        function.returns |= {
            start + int(item["instruction_offset"]) for item in evidence.get("stack_returns", ())
        }
        for idiom in evidence.get("direct_call_idioms", ()):
            branch = start + int(idiom["branch_instruction_offset"])
            if idiom["kind"] in {"a32_mov_lr_pc_branch_call", "a32_pc_to_lr_branch_call"}:
                function.call_branches.add(branch)
            elif idiom["kind"] == "a32_mov_lr_pc_indirect_load_call":
                function.indirect_call_idioms.add(branch)
            else:
                raise InputError(f"SR_EMIT_IDIOM: unknown call idiom {idiom['kind']!r}")
        for table in evidence.get("jump_tables", ()):
            function.jump_tables[start + int(table["instruction_offset"])] = tuple(
                int(value) for value in table["targets"]
            )
        for edge in evidence.get("direct_tail_edges", ()):
            function.tail_edges[start + int(edge["instruction_offset"])] = str(edge["status"])
        for branch in evidence.get("terminal_indirect_branches", ()):
            function.terminal_indirect[start + int(branch["instruction_offset"])] = str(branch["proof"])
        result.append((ordinal, function, noncode_ranges))
    return result


def _load_packet_chunk(rows):
    """Worker entry point for packet decoding."""
    return _decode_packet_rows(rows, _LOAD_PACKET_SECTIONS)


def _packet_batches(records, max_items, *, target_bytes=None):
    """Build bounded batches without letting one large JSON row stall a wave.

    Parallel packet input is a stream of ``(line_number, text)`` tuples.  The
    approximate text size is therefore a useful scheduling weight and avoids
    the severe imbalance of a fixed packet-count-only batch.  Parsed objects
    (the serial path and tests) simply use the item bound.
    """
    batch = []
    batch_bytes = 0
    for ordinal, packet in enumerate(records):
        encoded = packet[1] if (isinstance(packet, tuple) and len(packet) == 2
                                and isinstance(packet[1], (str, bytes))) else None
        weight = len(encoded) if encoded is not None else 0
        if (batch and target_bytes is not None
                and batch_bytes + weight > target_bytes):
            yield batch
            batch = []
            batch_bytes = 0
        batch.append((ordinal, packet))
        batch_bytes += weight
        if len(batch) == max_items:
            yield batch
            batch = []
            batch_bytes = 0
    if batch:
        yield batch


def _raw_jsonl_records(path):
    """Stream physical JSONL lines so worker processes own JSON decoding."""
    for line_number, line in enumerate(indexed_raw_records(path, published_index_binding(path)), 1):
        if line.strip():
            yield line_number, line


def load_library_functions(
    library: EmitLibrary, *, progress: Callable[[int], object] | None = None,
    workers: int = 1, parallel_progress: Callable[[int, int, int], object] | None = None,
) -> tuple[list[_Function], dict[int, str], dict[int, tuple[int, int]]]:
    """Read packets exactly as the SR-0.4 census enumerated their PCs.

    ``progress`` receives the number of packets read, every 256 packets.
    """
    from .extract_decode import known_noreturn_call

    with library.source.open("rb") as handle:
        elf = ELFFile(handle)
        sections = {
            index: (int(section["sh_addr"]), section.data())
            for index, section in enumerate(elf.iter_sections())
        }
        executable_sections = {index for index, section in enumerate(elf.iter_sections())
                               if int(section['sh_flags']) & 4}
        plt = collect_plt_symbols(elf, RelocationSection, SymbolTableSection)
        terminal_abi_entries = set()
        for name in ('.dynsym', '.symtab'):
            table = elf.get_section_by_name(name)
            if table is None:
                continue
            for symbol in table.iter_symbols():
                if (symbol['st_shndx'] in executable_sections
                        and symbol['st_info']['type'] == 'STT_FUNC'
                        and known_noreturn_call(symbol.name)):
                    value = symbol['st_value']
                    terminal_abi_entries.add((value & ~1, 'thumb' if value & 1 else 'arm'))
    if type(workers) is not int or not 1 <= workers <= 64:
        raise InputError('SR_LOAD_WORKERS: worker count must be 1..64')
    functions: list[_Function | None] = []
    noncode_by_ordinal: list[tuple[tuple[int, int], ...] | None] = []
    records = read_published_jsonl(library.packets) if workers == 1 else _raw_jsonl_records(library.packets)
    if workers == 1:
        context = (sections, str(library.packets))
        completed = 0
        for rows in _packet_batches(records, 1):
            ordinal, function, ranges = _decode_packet_rows(rows, context)[0]
            functions.append(function)
            noncode_by_ordinal.append(ranges)
            completed = ordinal + 1
            if progress is not None and completed % 256 == 0:
                progress(completed)
            if parallel_progress is not None and completed % 256 == 0:
                parallel_progress(completed, 1, 1)
        if completed and completed % 256:
            if progress is not None:
                progress(completed)
            if parallel_progress is not None:
                parallel_progress(completed, 1, 1)
    else:
        executor = None
        pending = {}
        completed = 0
        reported_parallelism = False
        try:
            context = multiprocessing.get_context()
            executor = ProcessPoolExecutor(
                max_workers=workers, mp_context=context,
                initializer=_init_load_packet_worker,
                initargs=(sections, str(library.packets)))
            # Bound IPC by both packet count and raw JSON bytes.  This keeps
            # small rows amortized while preventing a few very large packets
            # from creating long-tail worker stalls.
            batches = iter(_packet_batches(records, 96, target_bytes=256 * 1024))
            exhausted = False
            limit = max(2, workers * 2)
            while pending or not exhausted:
                while not exhausted and len(pending) < limit:
                    try:
                        batch = next(batches)
                    except StopIteration:
                        exhausted = True
                        break
                    base = len(functions)
                    functions.extend([None] * len(batch))
                    noncode_by_ordinal.extend([None] * len(batch))
                    future = executor.submit(_load_packet_chunk, batch)
                    pending[future] = (base, len(batch))
                if not pending:
                    continue
                if parallel_progress is not None and not reported_parallelism:
                    parallel_progress(0, min(workers, len(pending)), workers)
                    reported_parallelism = True
                done, _ = wait(pending, return_when=FIRST_COMPLETED)
                for future in done:
                    base, batch_size = pending.pop(future)
                    rows = future.result()
                    for ordinal, function, ranges in rows:
                        slot = ordinal - base
                        if not 0 <= slot < batch_size or functions[ordinal] is not None:
                            raise InputError('SR_LOAD_WORKERS: duplicate or out-of-range packet result')
                        functions[ordinal] = function
                        noncode_by_ordinal[ordinal] = ranges
                        completed += 1
                    if progress is not None and completed // 256 > (completed - len(rows)) // 256:
                        progress(completed)
                    if parallel_progress is not None:
                        parallel_progress(completed, min(workers, len(pending) + 1), workers)
            if any(function is None for function in functions) or any(
                    ranges is None for ranges in noncode_by_ordinal):
                raise InputError('SR_LOAD_WORKERS: incomplete packet result set')
            executor.shutdown(wait=True)
            executor = None
        except BaseException:
            for future in pending:
                future.cancel()
            if executor is not None:
                executor.shutdown(wait=True, cancel_futures=True)
            raise
    functions = list(functions)
    if any(function is None for function in functions):
        raise InputError('SR_LOAD_WORKERS: incomplete packet result set')
    # A prelink relocation can bind a terminal ABI symbol directly to code.
    # Match the ELF address and ISA, since the packet may use another alias.
    for function in functions:
        if function.entries[0][:2] in terminal_abi_entries:
            function.terminal_boundary = True
    noncode_ranges = [value for rows in noncode_by_ordinal for value in rows]
    shared = _shared_tail_ranges(library, sections)
    from .sr_call_idioms import bind_source_indirect_calls, reject_source_call_entry_joins
    packet_calls = {f.ordinal: set(f.indirect_call_idioms) for f in functions}
    bind_source_indirect_calls(functions)
    from .sr_callback_entries import bind_callback_entries
    bind_callback_entries(functions, plt, sections, executable_sections=executable_sections,
                          noncode_ranges=noncode_ranges)
    reject_source_call_entry_joins(functions, packet_calls)
    from .sr_jump_tables import bind_source_jump_tables
    bind_source_jump_tables(functions)
    return functions, plt, shared


def _shared_tail_ranges(
    library: EmitLibrary, sections: Mapping[int, tuple[int, bytes]]
) -> dict[int, tuple[int, int]]:
    if library.executable_ownership is None:
        return {}
    value = read_json(library.executable_ownership)
    ranges: dict[int, tuple[int, int]] = {}
    for section in value.get("sections", ()):
        address = sections[int(section["section_index"])][0]
        for region in section.get("regions", ()):
            if region.get("classification") == "proved_shared_tail":
                start = address + int(region["offset"])
                ranges[start] = (start, start + int(region["size"]))
    return ranges


def load_census_instances(path: Path, delta_path: Path | None = None) -> dict[tuple[str, str, str | None], dict[str, Any]]:
    instances = {
        (record["instance_key"]["isa"], record["instance_key"]["encoding"],
         record["instance_key"]["it_cond"]): record
        for record in read_published_jsonl(path)
    }
    if delta_path is not None:
        # Historical census identities bind existing caches and emitted maps.
        # Fresh extraction can add encodings, but never redefine known keys.
        for record in read_jsonl(delta_path):
            key = record['instance_key']
            instances.setdefault((key['isa'], key['encoding'], key['it_cond']), record)
    return instances


def load_census_templates(
    path: Path, delta_path: Path | None = None,
) -> dict[tuple[str, str, str | None], TemplateInstance]:
    """Census keys to prebuilt template instances; identical form keys share one dict.

    Emission reads only the instance identity from each census record, so the
    full records (ownership, exemplars, counts) stay on disk.
    """
    forms: dict[str, dict[str, Any]] = {}
    libraries: dict[str, str] = {}
    instances: dict[tuple[str, str, str | None], TemplateInstance] = {}

    def convert(record):
        instance = TemplateInstance.from_census_record(record)
        text = json.dumps(instance.form_key, sort_keys=True, separators=(",", ":"))
        form = forms.setdefault(text, instance.form_key)
        library = libraries.setdefault(instance.library, instance.library)
        if form is instance.form_key and library is instance.library:
            return instance
        return replace(instance, form_key=form, library=library)

    # Streamed, with load_census_instances' precedence (last record of the
    # census wins; the delta only adds keys): holding every full record first
    # left ~1 GB of fragmented heap that forked emitters then dirtied.
    for record in read_published_jsonl(path):
        key = record["instance_key"]
        instances[(key["isa"], key["encoding"], key["it_cond"])] = convert(record)
    if delta_path is not None:
        for record in read_jsonl(delta_path):
            key = record["instance_key"]
            key = (key["isa"], key["encoding"], key["it_cond"])
            if key not in instances:
                instances[key] = convert(record)
    return instances


def _census_instance(
    census: Mapping[tuple[str, str, str | None], Any], pc: _Pc,
) -> TemplateInstance:
    value = census.get((pc.isa, pc.encoding.hex(), pc.it_cond))
    if value is None:
        raise InputError(f"SR_EMIT_CENSUS: PC 0x{pc.rva:x} instance is absent from the census")
    return value if isinstance(value, TemplateInstance) else TemplateInstance.from_census_record(value)


# --------------------------------------------------------------------------
# Resolution
# --------------------------------------------------------------------------


@dataclass(slots=True)
class _Resolver:
    library: EmitLibrary
    functions: list[_Function]
    plt: Mapping[int, str]
    shared: Mapping[int, tuple[int, int]]
    owners: dict[int, list[int]] = field(default_factory=dict)
    pc_isa: dict[int, str] = field(default_factory=dict)
    entries: dict[int, tuple[int, str]] = field(default_factory=dict)
    extra_entries: dict[int, set[int]] = field(default_factory=lambda: defaultdict(set))
    continuations: dict[int, set[int]] = field(default_factory=lambda: defaultdict(set))
    functions_by_ordinal: dict[int, _Function] = field(default_factory=dict)
    private_frame_owners: set[int] = field(default_factory=set)
    noreturn_entries: frozenset[int] = frozenset()

    def build(self) -> None:
        self.functions_by_ordinal = {function.ordinal: function for function in self.functions}
        self.noreturn_entries = frozenset(
            function.entries[0][0] for function in self.functions if function.terminal_boundary)
        for function in self.functions:
            for pc in function.pcs:
                self.owners.setdefault(pc.rva, []).append(function.ordinal)
                self.pc_isa[pc.rva] = pc.isa
        # A secondary entry that is another packet's primary entry (a proved
        # shared tail entered by fall-through) is owned by that primary: one
        # dispatchable symbol per guest entry.
        primaries = {function.entries[0][0]: function.ordinal for function in self.functions}
        if len(primaries) != len(self.functions):
            raise InputError("SR_EMIT_ENTRY: two packets share a primary entry")
        for function in self.functions:
            kept = [function.entries[0]]
            for rva, mode, kind in function.entries[1:]:
                owner = primaries.get(rva)
                if owner is not None and owner != function.ordinal:
                    continue
                kept.append((rva, mode, kind))
            function.entries = kept
            for rva, mode, _ in function.entries:
                if rva in self.entries and self.entries[rva][0] != function.ordinal:
                    raise InputError(f"SR_EMIT_ENTRY: duplicate entry 0x{rva:x}")
                self.entries[rva] = (function.ordinal, mode)
        for rva, ordinals in self.owners.items():
            if len(ordinals) > 1 and not self.in_shared_tail(rva):
                raise InputError(f"SR_EMIT_DUPLICATE_PC: 0x{rva:x} outside proved shared tails")

    def in_shared_tail(self, rva: int) -> bool:
        return any(low <= rva < high for low, high in self.shared.values())

    def guest(self, rva: int) -> int:
        return (self.library.image_base + rva) & 0xFFFF_FFFF

    def sole_owner(self, rva: int) -> int | None:
        """The function that defines entry/continuation symbols for a PC.

        A proved shared-tail PC has several owners whose copies are the same
        instance templates; the lowest packet ordinal is the deterministic
        definer.  Any other multiply owned PC was rejected by ``build``.
        """

        owners = self.owners.get(rva, ())
        if len(owners) == 1:
            return owners[0]
        if owners and self.in_shared_tail(rva):
            return min(owners)
        return None


def entry_symbol(guest: int) -> str:
    return f"sr_f_{guest:08x}"


def continuation_symbol(guest: int) -> str:
    return f"sr_fc_{guest:08x}"


def thunk_symbol(name: str) -> str:
    if not _SYMBOL_SAFE.match(name):
        raise InputError(f"SR_EMIT_IMPORT: import name is not an assembler symbol: {name!r}")
    return f"sr_thunk_{name}"


def local_subroutine_targets(resolver: _Resolver, function: _Function, *,
                            diagnostics: dict[str, Any] | None = None) -> set[int]:
    """Prove a closed owner for private, non-AAPCS static subroutine calls.

    Only calls into uniquely owned code outside declared function entries
    qualify. Non-call exits must remain inside a closed decoded continuation
    graph, declared returns or local jump tables. Every owner reached under
    private records uses the same frame/return ABI, including leaf fragments.
    Catch/resume owners retain their separate frame contract. This
    proof depends on source control flow, never symbols or instruction positions.
    """
    def reject(reason, owner, rva=None):
        if diagnostics is not None:
            diagnostics.update(reason=reason, symbol=owner.symbol, rva=rva)
        return set()

    if function.catch_owner or function.terminal_indirect:
        return reject('catch_or_restore_frame',function)
    targets = set()
    contract = get_sr_contract()
    pending, visited = [function], set()
    while pending:
        current = pending.pop()
        if current.ordinal in visited:
            continue
        visited.add(current.ordinal)
        if current.catch_owner or current.terminal_indirect:
            return reject('continuation_catch_or_restore_frame',current)
        labels = {pc.rva for pc in current.pcs}
        for pc in current.pcs:
            instance = TemplateInstance(pc.isa, pc.encoding, pc.it_cond, {})
            guest = resolver.guest(pc.rva)
            try:
                context = TemplateContext(guest, contract, guest_pc=guest, decoded=pc.decoded)
                decoded = context.decode(instance)
                if decoded.control is None:
                    continue
                template = control_template(instance, context)
            except (UnsupportedEncoding, ControlUnsupported):
                return reject('unsupported_control',current,pc.rva)
            if template.elided and pc.rva + pc.size in labels:
                continue
            is_call = template.links or pc.rva in current.call_branches or pc.rva in current.indirect_call_idioms
            if template.static_target is not None:
                target = ((template.static_target & ~1) - resolver.library.image_base) & 0xffffffff
                isa = resolver.pc_isa.get(target)
                same_mode = isa is not None and ((isa != 'A32') == bool(template.static_target & 1))
                if is_call:
                    if resolver.plt.get(target) in _SETJMP_MASK:
                        return reject('returns_twice_call',current,pc.rva)
                    if (current is function and same_mode and target in labels
                            and target not in resolver.entries
                            and resolver.sole_owner(target) == function.ordinal):
                        targets.add(target)
                elif not same_mode:
                    return reject('unowned_or_wrong_isa_exit',current,pc.rva)
                elif target not in labels:
                    owner = resolver.sole_owner(target)
                    destination = resolver.functions_by_ordinal.get(owner)
                    # A public entry has its own activation. Only an exact
                    # decoded interior continuation may share private records.
                    if (destination is None or current.tail_edges.get(pc.rva) == 'function_entry'
                            or any(rva == target and kind != 'direct_control_entry'
                                   for rva, _mode, kind in destination.entries)):
                        return reject('public_or_unowned_continuation',current,pc.rva)
                    pending.append(destination)
            elif not is_call:
                if pc.rva in current.returns:
                    continue
                if pc.rva not in current.jump_tables or not set(current.jump_tables[pc.rva]) <= labels:
                    return reject('unresolved_indirect_exit',current,pc.rva)
    if targets:
        resolver.private_frame_owners.update(visited)
    return targets


def uses_private_call_frame(resolver: _Resolver, function: _Function) -> bool:
    return not function.catch_owner and function.ordinal in resolver.private_frame_owners


def require_compatible_private_continuations(resolver: _Resolver, function: _Function) -> None:
    """Do not compile an unproved inner wrapper into a private return scanner.

    A rejected closure proof must remain a construction error when its ordinary
    local wrapper can enter the other frame ABI. It cannot silently fall back
    to an activation whose saved guest link belongs to a different call.
    """
    if uses_private_call_frame(resolver,function):
        return
    labels={pc.rva for pc in function.pcs}
    ordinary_inner_call=False
    private_continuation=False
    for pc in function.pcs:
        guest=resolver.guest(pc.rva)
        instance=TemplateInstance(pc.isa,pc.encoding,pc.it_cond,{})
        try:
            context = TemplateContext(guest, get_sr_contract(), guest_pc=guest, decoded=pc.decoded)
            decoded = context.decode(instance)
            if decoded.control is None:
                continue
            template = control_template(instance, context)
        except (UnsupportedEncoding,ControlUnsupported):
            continue
        if template.static_target is None or template.elided:continue
        target=((template.static_target&~1)-resolver.library.image_base)&0xffffffff
        is_call=template.links or pc.rva in function.call_branches or pc.rva in function.indirect_call_idioms
        if is_call:
            ordinary_inner_call |= target in labels and target not in resolver.entries
        elif target not in labels and function.tail_edges.get(pc.rva)!='function_entry':
            private_continuation |= resolver.sole_owner(target) in resolver.private_frame_owners
    if ordinary_inner_call and private_continuation:
        raise InputError('SR_EMIT_FRAME_CONFLICT: unproved local wrapper/private continuation ABI')



# --------------------------------------------------------------------------
# Emission
# --------------------------------------------------------------------------


@dataclass(slots=True)
class _Emitted:
    text: str
    records: list[dict[str, Any]] | OwnerRecords
    symbol: str
    counters: Counter[str]
    engine_counts: dict[str, int] = field(default_factory=dict)
    # Set when a parallel worker already wrote ``text`` to <symbol>.s and
    # cleared it; the import thunks it references, in text order.
    imports: tuple[str, ...] | None = None


def _referenced_imports(text: str) -> list[str]:
    return [line.split()[-1] for line in text.splitlines()
            if "sr_thunk_" in line and line.lstrip().startswith(("bl ", "b "))]


class _FunctionEmitter:
    @legacy_optimizer_keywords
    def __init__(
        self,
        resolver: _Resolver,
        function: _Function,
        census: Mapping[tuple[str, str, str | None], Mapping[str, Any]],
        registry: TemplateRegistry,
        contract: Mapping[str, Any],
        range_optimizer_version: str | None = None,
        template_linter: TemplateLinter | None = None,
        engine_lowering_version: str | None = None,
        engine_intrinsic_contracts: Mapping | None = None,
        fp_status_liveness: bool = False,
        vfp_alignment: str = 'strict',
        fp_status_unobserved: bool = False,
        guest_facts: Mapping | None = None,
        discover_only: bool = False,
    ):
        self.resolver = resolver
        self.function = function
        self.census = census
        self.registry = registry
        self.contract = contract
        self.template_linter = template_linter or TemplateLinter(contract)
        self.range_optimizer_version = range_optimizer_version
        if engine_intrinsic_contracts and engine_lowering_version is None:
            raise InputError('SR_ENGINE_LOWERING: intrinsic contracts require engine lowering')
        self.engine_lowering_version = engine_lowering_version
        self.engine_intrinsic_contracts = engine_intrinsic_contracts
        self.fp_status_liveness = fp_status_liveness
        if vfp_alignment not in {'strict', 'host'}:
            raise InputError('SR_VFP_ALIGNMENT: unsupported policy')
        self.vfp_alignment = vfp_alignment
        if (fp_status_unobserved or guest_facts) and engine_lowering_version != 'region-v2':
            raise InputError('SR_GUEST_OPT: source-fact rewrites require region-v2 lowering')
        # T2: no cumulative FP status anywhere (library reader proof PROVED).
        self.fp_status_unobserved = bool(fp_status_unobserved and fp_status_liveness)
        # Per-function source facts from the library pre-pass (sr_guest_flags).
        facts = (guest_facts or {}).get('functions', {}).get(function.ordinal)
        self.flag_live = facts['flags'] if facts is not None else None
        self.fpscr_live = facts.get('fpscr_flags') if facts is not None else None
        self.register_live = facts.get('registers') if facts is not None else None
        self.compare_pairs, self.forwarded, self.fpscr_relied = {}, set(), frozenset()
        self.image_words = (guest_facts or {}).get('image_words')
        # image-words: AAPCS facts across calls and proved indirect call targets.
        self.aapcs_calls = bool((guest_facts or {}).get('aapcs_calls'))
        self.image_calls = {}
        self.patch_safe_image_constants = bool((guest_facts or {}).get('patch_safe_image_constants'))
        self.dead_writes = bool((guest_facts or {}).get('dead_writes'))
        self.reentrant_regions = bool((guest_facts or {}).get('reentrant_regions'))
        self.pair_block_transfers = bool((guest_facts or {}).get('pair_block_transfers'))
        from .sr_size_rewrites import enabled_body_rules
        size_options = frozenset((guest_facts or {}).get('size_options', ()))
        self.body_rules = enabled_body_rules(size_options)
        self.trusted_returns = 'trusted-returns' in size_options
        self.unreachable_fall_off = 'unreachable-fall-off-traps' in size_options
        self.shared_return_tails = 'shared-return-tails' in size_options
        self.cross_pc_pairs = 'cross-pc-pairs' in size_options
        from .sr_vfp_layout import PACKED, require_layout
        self.vfp_layout = require_layout((guest_facts or {}).get('vfp_layout', PACKED))
        spans = resolver.library.patchable_spans
        self.patchable_pcs = frozenset(i for i, pc in enumerate(function.pcs)
            if any(start < pc.rva+pc.size and pc.rva < start+size for start, size in spans)) if spans else frozenset()
        if self.patchable_pcs:
            self.image_words = None
            self.dead_writes = False
            self.reentrant_regions = False
            self.trusted_returns = False
        # T7: AAPCS word-aligned SP (opt-in, qualified at function level).
        self.stack_alignment = bool((guest_facts or {}).get('stack_alignment'))
        self.folds, self.relied = {}, None
        self.engine_results = {}
        self.engine_decoded = {}
        # Status transparency is PC-local. Keeping the bound fallback template
        # here does not admit it into any cross-PC allocation/qualification run.
        self.fp_status_bindings = {}
        self.fp_status_entries: set[int] = set()
        self.labels = {pc.rva for pc in function.pcs}
        self.trailer: list[str] = []
        self.counters: Counter[str] = Counter()
        self.long_branches = sum(pc.size for pc in function.pcs) >= LONG_BRANCH_GUEST_BYTES
        self.local_subroutines = set() if discover_only else local_subroutine_targets(resolver, function)

    def discover(
        self,
        progress_callback: Callable[[int, int], object] | None = None,
    ) -> None:
        """Resolve control transfers only, recording entries other functions need."""

        total = len(self.function.pcs)
        for completed, pc in enumerate(self.function.pcs, 1):
            guest = self.resolver.guest(pc.rva)
            instance = _census_instance(self.census, pc)
            try:
                template = control_template(instance, TemplateContext(guest, self.contract, guest_pc=guest, decoded=pc.decoded))
            except (UnsupportedEncoding, ControlUnsupported):
                if progress_callback is not None and _progress_due(completed, total):
                    progress_callback(completed, total)
                continue
            self.transfer(pc, guest, template)
            if (
                template.elided and template.links and template.condition is None
                and pc.rva + pc.size not in self.labels
            ):
                self.static_transfer(pc, guest, template)
            if progress_callback is not None and _progress_due(completed, total):
                progress_callback(completed, total)

    def trap_lines(self, code: str, guest: int) -> tuple[str, ...]:
        return (f"brk #{trap_immediate(code, self.contract)}", f".word 0x{guest:08x}")

    def emit(
        self,
        progress_callback: Callable[[int, int], object] | None = None,
    ) -> _Emitted:
        if not self.long_branches:
            return self._emit_once(progress_callback)
        # Large owners first use direct local branches. They are kept only
        # when the function's code bound fits the conditional-branch range;
        # otherwise the whole owner is re-emitted in the long form.
        self.long_branches = False
        emitted = self._emit_once(progress_callback)
        if emitted.records and all(record.get('branch_form') == 'short' for record in emitted.records):
            return emitted
        self.long_branches = True
        self.trailer, self.counters = [], Counter()
        return self._emit_once(progress_callback)

    def _emit_once(
        self,
        progress_callback: Callable[[int, int], object] | None = None,
    ) -> _Emitted:
        resolver = self.resolver
        function = self.function
        require_compatible_private_continuations(resolver,function)
        primary_rva = function.entries[0][0]
        symbol = entry_symbol(resolver.guest(primary_rva))
        lines = [".arch armv8-a", ".text", ".p2align 2"]
        stub_entries = [(rva, mode) for rva, mode, _ in function.entries]
        stub_entries += [
            (rva, "thumb" if resolver.pc_isa[rva] != "A32" else "arm")
            for rva in sorted(resolver.extra_entries.get(function.ordinal, ()))
            if rva not in resolver.entries
        ]
        descriptor = f".Lsr_eh_{primary_rva:08x}"
        catch_lines = catch_push_lines(descriptor) if function.catch_owner else ()
        for index, (rva, mode) in enumerate(stub_entries):
            if rva not in self.labels:
                raise InputError(f"SR_EMIT_ENTRY: entry 0x{rva:x} is not an instruction PC")
            name = entry_symbol(resolver.guest(rva))
            # The final stub falls through when its target is the first body
            # PC. The hook-owned entry NOP and frame words stay unchanged.
            falls_through = index == len(stub_entries) - 1 and rva == function.pcs[0].rva
            lines += [f".globl {name}", f".type {name}, %function", f"{name}:", *FRAME_LINES,
                      *(("str w27, [x29, #20]",) if uses_private_call_frame(resolver, function) else ()),
                      *catch_lines, *(() if falls_through else (f"b .Lg_{rva:08x}",))]
            if index:
                lines.append(f".size {name}, .-{name}")
        stub_lines = len(lines)
        records: list[dict[str, Any]] = []
        continuation = resolver.continuations.get(function.ordinal, set())
        pcs = function.pcs
        pc_bodies = []
        if self.image_words is not None:
            # T6: external entries start without facts; edges carry them.
            from .sr_image_constants import fold_function
            roots = {rva for rva, _mode, _kind in function.entries}
            roots.update(resolver.extra_entries.get(function.ordinal, ()))
            roots.update(continuation)
            roots.update(function.catch_pads)
            roots.update(self.local_subroutines)
            if self.aapcs_calls:
                # Every product entry inside this owner starts without facts;
                # B2 derives the same roots from the published entries.
                roots.update(rva for rva in self.labels if rva in resolver.entries)
                self.folds, relied_in, relied_out, calls = fold_function(
                    function, resolver, self.image_words, entries=roots, aapcs_calls=True)
                self.image_calls = {pcs[i].rva: target for i, target in calls.items()}
            else:
                self.folds, relied_in, relied_out = fold_function(
                    function, resolver, self.image_words, entries=roots)
            self.relied = (relied_in, relied_out)
        self.compare_pairs, self.forwarded = self._compare_pairs(continuation), set()
        # A dropped FPSCR.NZCV store leaves the context image stale where
        # liveness proves it unread. New patch edges must not reach a reader.
        self.fpscr_relied = (frozenset(i for i, mask in enumerate(self.fpscr_live[0]) if mask)
                             if any(self.compare_pairs.values()) else frozenset())
        for completed, pc in enumerate(pcs, 1):
            pc_bodies.append(self.emit_pc(pc, resolver.guest(pc.rva), index=completed - 1))
            if progress_callback is not None and _progress_due(completed, len(pcs)):
                progress_callback(completed, len(pcs))
        batch_entries = {rva for rva, _mode, _kind in function.entries}
        batch_entries.update(resolver.extra_entries.get(function.ordinal, ()))
        batch_entries.update(continuation)
        batch_entries.update(function.catch_pads)
        for targets in function.jump_tables.values():
            batch_entries.update(targets)
        allocation_entries = frozenset(batch_entries & self.labels)
        # Region lowering and the baseline layout split at direct targets.
        # CFG allocation may retain proved local edges, but independently
        # callable entries above remain guards. Opaque entries are enumerated
        # by discovery or reject in dispatch.
        batch_entries.update(self.fp_status_entries)
        batch_entries.intersection_update(self.labels)
        lowering = None
        if self.engine_lowering_version is not None:
            from .sr_engine_lowering import lower_regions
            from .sr_vfp_layout import EMISSION_LAYOUT
            # Re-entry recipes must survive the layout rewrite (sr_vfp_layout).
            layout_token = EMISSION_LAYOUT.set(self.vfp_layout)
            try:
                lowering = self._lower_regions(lower_regions, pcs, pc_bodies, batch_entries,
                                               allocation_entries)
            finally:
                EMISSION_LAYOUT.reset(layout_token)
            if 'dead_guest_writes' in lowering.counts:
                self.counters['dead_guest_writes'] += lowering.counts['dead_guest_writes']
        size_rules, fall_off, final = {}, {}, []
        for index, (pc, (body, record)) in enumerate(zip(pcs, pc_bodies, strict=True)):
            guest = resolver.guest(pc.rva)
            if lowering is not None and lowering.rules[index]:
                body = lowering.bodies[index]
                record['engine_lowering'] = {
                    'version': self.engine_lowering_version,
                    'rules': [*record.get('engine_lowering', {}).get('rules', ()),
                              *lowering.rules[index]],
                }
            if lowering is not None and index in lowering.regions:
                record['engine_region'] = lowering.regions[index]
            if lowering is not None and index in lowering.reentry:
                record['engine_reentry'] = lowering.reentry[index]
            if lowering is not None:
                for rule in lowering.rules[index]:
                    if rule in FP_STATUS_LIVENESS_RULES:
                        record['fp_status_liveness'] = rule
            if self.fp_status_unobserved:
                # T2: after lowering, so every pass saw ordinary eager bodies.
                body, changed = strip_fp_status(body)
                if changed:
                    record['fp_status_liveness'] = FP_UNOBSERVED_RULE
            body_rules = self._body_rules(pc, index, record, lowering)
            if body_rules:
                # Region members may carry scratch values into the next PC.
                body, applied = apply_body_rules(body, guest, body_rules,
                                                 independent=record.get('engine_region') is None)
                size_rules[index] = body_rules
                self._record_size_rules(record, applied)
            self._lint_lowered(pc, body, record, pc_bodies[index][0], "hot")
            final.append(body)
        outside = (*lines, *self.trailer,
                   *(line for body in (lowering.cold_bodies.values() if lowering else ())
                     for line in body))
        final = self._vfp_layout_hot(
            final, [record for _body, record in pc_bodies], pcs, entries=batch_entries,
            outside=outside)
        final = self._cross_pc_pairs(final, [record for _body, record in pc_bodies], pcs,
                                     entries=batch_entries, outside=outside)
        self._map_reentry_recipes(final, [record for _body, record in pc_bodies])
        shared_tails = self._share_return_tails(
            final, [record for _body, record in pc_bodies], lowering)
        for index, (pc, body) in enumerate(zip(pcs, final, strict=True)):
            record = pc_bodies[index][1]
            guest = resolver.guest(pc.rva)
            lines.append(f".Lg_{pc.rva:08x}:")
            if pc.rva in continuation:
                name = continuation_symbol(guest)
                lines += [f".globl {name}", f"{name}:"]
            lines += body
            lines.append(f".Lge_{pc.rva:08x}:")
            records.append(record)
            following = pcs[index + 1].rva if index + 1 < len(pcs) else None
            if following != pc.rva + pc.size:
                # The guest would fall into bytes this function does not own.
                # Without a fall-through, only a branch to the end label can.
                trap = self.trap_lines("SR_UNOWNED", resolver.guest(pc.rva + pc.size))
                if self.unreachable_fall_off and ends_without_fallthrough(body):
                    fall_off[len(lines)] = (f".Lge_{pc.rva:08x}", trap)
                else:
                    lines += trap
        if self.vfp_layout != 'packed':
            # Bodies are rewritten above; stubs and trap stubs never name a home.
            from .sr_vfp_layout import require_layout_text
            require_layout_text((*lines[:stub_lines], *self.trailer))
        lines += self.trailer
        lines += shared_tails
        if lowering is not None:
            cold_indices = sorted(lowering.cold_bodies)
            for index, following in zip(cold_indices, (*cold_indices[1:], None)):
                cold = lowering.cold_bodies[index]
                # Cold fallthrough enters the next PC's cold entry. That body
                # must be emitted immediately after this one.
                if following != index + 1 and cold_falls_through(cold):
                    raise InputError('SR_ENGINE_OUTLINE: cold fallthrough has no adjacent cold entry')
                if self.fp_status_unobserved:
                    cold = strip_fp_status(cold)[0]
                original, record = pc_bodies[index]
                if index in size_rules:
                    cold, applied = apply_body_rules(cold, resolver.guest(pcs[index].rva),
                                                     size_rules[index], cold=True,
                                                     independent=record.get('engine_region') is None)
                    self._record_size_rules(record, applied)
                self._lint_lowered(pcs[index], cold, record, original, "cold")
                lines += self._vfp_layout_body(cold, record, cold=True)
        if fall_off:
            referenced = referenced_labels(lines)
            for at in sorted(fall_off, reverse=True):
                label, trap = fall_off[at]
                if label in referenced:
                    lines[at:at] = trap
                else:
                    self.counters['fall_off_traps_dropped'] += 1
        text_bytes = size_bound(lines)
        lines, relaxed = relax_cold_conditional_branches(lines, resolver.guest(primary_rva))
        self.counters['cold_conditional_branches_relaxed'] += relaxed
        if (not self.long_branches and text_bytes is not None
                and sum(pc.size for pc in function.pcs) >= LONG_BRANCH_GUEST_BYTES
                and text_bytes + 8 * relaxed <= CONDITIONAL_BRANCH_REACH):
            # B2 regenerates control lines from this recorded, bounded form.
            for record in records:
                record['branch_form'] = 'short'
        lines.append(f".size {symbol}, .-{symbol}")
        if function.catch_owner:
            lines += self.pad_table(descriptor)
        lines += [".section .sr_map,\"\",%progbits", ".p2align 2"]
        for record in records:
            rva = record["rva"]
            lines += [
                f".word 0x{record['guest_pc']:08x}",
                f".byte {_ISA_CODES[record['isa']]}, {record['size']}, 0, 0",
                f".word .Lg_{rva:08x} - {symbol}",
                f".word .Lge_{rva:08x} - {symbol}",
                f".word 0x{record['template_hash'][:8]}",
            ]
        lines.append('.section .note.GNU-stack,"",%progbits')
        return _Emitted("\n".join(lines) + "\n", records, symbol, self.counters,
                        lowering.counts if lowering is not None else {})

    def _lower_regions(self, lower_regions, pcs, pc_bodies, batch_entries, allocation_entries):
        return lower_regions(pcs, [body for body, _record in pc_bodies],
            self.engine_results, entries=frozenset(batch_entries),
            allocation_entries=allocation_entries,
            patchable_pcs=self.patchable_pcs,
            version=self.engine_lowering_version, decoded=self.engine_decoded,
            intrinsic_contracts=self.engine_intrinsic_contracts,
            call_dead=self._call_dead(),
            fp_status_liveness=self.fp_status_liveness and not self.fp_status_unobserved,
            fp_status_unobserved=self.fp_status_unobserved,
            fp_status_call_boundaries=self.fp_status_liveness
                and not self.fp_status_unobserved
                and self.engine_lowering_version == 'region-v2',
            status_bindings=self.fp_status_bindings,
            outline_cold=self.engine_lowering_version == 'region-v2',
            reentrant=self.reentrant_regions, dead_writes=self.dead_writes)

    def _vfp_layout_body(self, body, record, *, cold=False):
        """The body in the library's VFP layout (sr_vfp_layout), recording the rule.

        Hot region and re-entry members are mapped line by line: their
        scratch values and recipes cross PCs. Independent bodies, and the
        outlined cold copies of value templates (independent PCs), also read
        and write the standalone homes directly. Control bodies keep the
        mapped form B2 regenerates.
        """
        from .sr_vfp_layout import PACKED, RULE, scalar_lanes
        if self.vfp_layout == PACKED:
            return body
        if cold:
            optimize = record['transfer'] == 'template'
        else:
            optimize = 'engine_region' not in record and 'engine_reentry' not in record
        mapped, changed = scalar_lanes(body, optimize=optimize)
        if changed:
            self._record_size_rules(record, (RULE,))
        return list(mapped)

    def _vfp_layout_hot(self, bodies, records, pcs, *, entries, outside):
        """Hot bodies in the library layout; eligible region members fold together."""
        from .sr_vfp_layout import PACKED, RULE, fold_region_members
        final = [self._vfp_layout_body(body, record) for body, record in zip(bodies, records)]
        if self.vfp_layout == PACKED:
            return final
        final, changed = fold_region_members(
            final, records, [(pc.rva, pc.size) for pc in pcs], entries=entries, outside=outside)
        for index in changed:
            self._record_size_rules(records[index], (RULE,))
        self.counters['vfp_layout_region_folds'] += len(changed)
        return final

    def _cross_pc_pairs(self, final, records, pcs, *, entries, outside):
        """cross-pc-pairs: merge transfers that straddle two hot region members."""
        if not self.cross_pc_pairs:
            return final
        from .sr_size_rewrites import CROSS_PC_PAIR_RULE, pair_cross_pc_transfers
        final, pairs = pair_cross_pc_transfers(
            final, records, [(pc.rva, pc.size) for pc in pcs], entries=entries, outside=outside)
        for index in pairs:
            self._record_size_rules(records[index], (CROSS_PC_PAIR_RULE,))
            self._record_size_rules(records[index + 1], (CROSS_PC_PAIR_RULE,))
        self.counters['cross_pc_pairs'] += len(pairs)
        return final

    def _map_reentry_recipes(self, final, records):
        """Move re-entry recipes with the homes; B2 re-derives them from ``final``."""
        from .sr_vfp_layout import PACKED, VfpLayoutRefused, map_recipe_rows
        if self.vfp_layout == PACKED:
            return
        from .sr_engine_remat import reentry_recipes
        groups = {}
        for index, record in enumerate(records):
            if 'engine_reentry' in record:
                groups.setdefault(record['engine_reentry']['entry_rva'], []).append(index)
        for members in groups.values():
            rows = map_recipe_rows([records[index]['engine_reentry']['recipes']
                                    for index in members])
            last = records[members[-1]]['rva']
            derived = reentry_recipes([final[index] for index in members], f'.Lge_{last:08x}')
            if rows is None or derived is None or tuple(map(tuple, derived)) != rows:
                raise VfpLayoutRefused('re-entry recipes', f'0x{records[members[0]]["rva"]:x}')
            for index, row in zip(members, rows, strict=True):
                records[index]['engine_reentry'] = {**records[index]['engine_reentry'],
                                                    'recipes': [list(item) for item in row]}

    def _body_rules(self, pc, index, record, lowering):
        """Size rewrites allowed on this PC's final hot and cold bodies."""
        if not self.body_rules or pc.ownership != 'owned_packet':
            return frozenset()
        from .sr_size_rewrites import MAPPED_TRAP_RULE
        if lowering is not None and index in lowering.reentry:
            # Patch re-entry recipes are derived from these exact hot bodies,
            # and the re-entry verifier executes them without a host map.
            return frozenset()
        rules = set(self.body_rules)
        if 'observation_offset' in (record.get('engine_region') or {}):
            # Two guest PCs share this body: a trap word names which one.
            rules.discard(MAPPED_TRAP_RULE)
        return frozenset(rules)

    def _share_return_tails(self, final, records, lowering):
        """shared-return-tails: replace grouped return bodies in ``final``; tail lines."""
        if not self.shared_return_tails or self.long_branches:
            return ()
        from .sr_size_rewrites import SHARED_RETURN_RULE, share_return_tails
        pcs, resolver = self.function.pcs, self.resolver
        candidates = {}
        for index, pc in enumerate(pcs):
            record = records[index]
            # A cold copy keeps its own epilogue and mismatch trap.
            if (record.get('transfer') != 'return' or pc.ownership != 'owned_packet'
                    or (lowering is not None and (index in lowering.reentry
                                                  or index in lowering.cold_bodies))):
                continue
            candidates[index] = (final[index], pc.rva, resolver.guest(pc.rva))
        replaced, tails, unused = share_return_tails(candidates)
        for index, body in replaced.items():
            final[index] = body
            self._record_size_rules(records[index], (SHARED_RETURN_RULE,))
        for rva in unused:
            label = f".Lsr_ret_mismatch_{rva:08x}:"
            at = self.trailer.index(label)
            del self.trailer[at:at + 3]
        self.counters['shared_return_pcs'] += len(replaced)
        return tails

    def _record_size_rules(self, record, applied):
        if not applied:
            return
        lowering = record.setdefault('engine_lowering', {'version': self.engine_lowering_version,
                                                         'rules': []})
        lowering['rules'] = [*lowering['rules'],
                             *(rule for rule in applied if rule not in lowering['rules'])]

    def _lint_lowered(self, pc, body, record, original, layout):
        control = not (record["transfer"] == "template" or
                       record["transfer"].startswith("trap:"))
        issues = self.template_linter.lint_lowered(
            body, bound_control=original if control else (),
        )
        if issues:
            first = issues[0]
            raise InputError(
                f"SR_EMIT_LINT: 0x{pc.rva:x}: {layout} body: "
                f"{first.reason_code}: {first.label}"
            )

    def pad_table(self, descriptor: str) -> list[str]:
        """``struct sr_eh_function`` and its ``struct sr_eh_pad`` array."""

        function = self.function
        resolver = self.resolver
        thumb = int(function.mode == "thumb")
        low = min(pc.rva for pc in function.pcs)
        high = max(pc.rva + pc.size for pc in function.pcs)
        pads = sorted(function.catch_pads)
        for pad in pads:
            if pad not in self.labels:
                raise InputError(f"SR_EMIT_PAD: 0x{pad:x} is not an instruction PC")
        return [
            '.section .data.rel.ro.sr_eh,"aw",%progbits',
            ".p2align 3",
            f"{descriptor}:",
            f".word 0x{resolver.guest(low):08x}, 0x{resolver.guest(high):08x}, {len(pads)}, 0",
            f".xword {descriptor}_pads",
            f"{descriptor}_pads:",
            *(line for pad in pads for line in (
                f".word 0x{resolver.guest(pad) | thumb:08x}, 0",
                f".xword .Lg_{pad:08x}",
            )),
            ".text",
        ]

    def _call_dead(self):
        """Clobbers dead after each PC under the AAPCS register and flag facts."""
        if self.register_live is None or self.flag_live is None:
            return None
        from .sr_guest_registers import NAMES
        dead = {}
        for index, pc in enumerate(self.function.pcs):
            live = self.register_live[1][index]
            names = {name for name, bit in NAMES.items() if not live & bit}
            if not self.flag_live[1][index]:
                names.add('nzcv')
            dead[pc.rva] = frozenset(names)
        return dead

    def _compare_pairs(self, continuation):
        """VCMP index -> whether its FPSCR.NZCV store is dead, for forwarding.

        An unconditional VFP compare forwards its flags in host NZCV to the
        directly following unconditional VMRS APSR_nzcv when APSR is dead
        across the compare and nothing else reaches the VMRS: it is no entry,
        continuation, pad, local subroutine or transfer target.
        """
        if self.flag_live is None or self.fpscr_live is None:
            return {}
        from .sr_engine_compare import apsr_observer
        from .sr_guest_flags import _decode
        resolver, function = self.resolver, self.function
        image_base = resolver.library.image_base
        reached = set(resolver.entries) | set(continuation) | set(function.catch_pads)
        reached |= set(resolver.extra_entries.get(function.ordinal, ())) | self.local_subroutines
        reached.update(target for targets in function.jump_tables.values() for target in targets)
        # The same decode as the flag analysis: prepared, or decoded here.
        decoded = [_decode(pc, image_base) for pc in function.pcs]
        for instruction in decoded:
            if instruction is not None and instruction.control is not None:
                if instruction.control.target is not None:
                    reached.add((instruction.control.target.address - image_base) & 0xFFFF_FFFF)
        spans = resolver.library.patchable_spans
        pairs = {}
        for i, (pc, following) in enumerate(zip(function.pcs, function.pcs[1:])):
            compare, observer = decoded[i], decoded[i + 1]
            if (compare is None or compare.mnemonic not in {'vcmp', 'vcmpe'}
                    or compare.conditional or not apsr_observer(observer)
                    or following.rva != pc.rva + pc.size or following.rva in reached
                    or pc.ownership != 'owned_packet' or following.ownership != 'owned_packet'
                    or self.flag_live[0][i] or self.flag_live[1][i]
                    or any(start <= rva < start + size for start, size in spans
                           for rva in (pc.rva, following.rva))):
                continue
            pairs[i] = not self.fpscr_live[1][i + 1]
        return pairs

    def emit_pc(self, pc: _Pc, guest: int, index: int | None = None) -> tuple[list[str], dict[str, Any]]:
        instance = _census_instance(self.census, pc)
        live_in = live_out = 15
        if self.flag_live is not None and index is not None:
            live_in, live_out = self.flag_live[0][index], self.flag_live[1][index]
        context = TemplateContext(guest, self.contract, guest_pc=guest, decoded=pc.decoded)
        record: dict[str, Any] = {
            "function": self.function.function_id,
            "rva": pc.rva,
            "guest_pc": guest,
            "isa": pc.isa,
            "size": pc.size,
            "encoding": pc.encoding.hex(),
            "ownership": pc.ownership,
            "shared_tail": len(self.resolver.owners.get(pc.rva, ())) > 1,
        }
        template: ControlTemplate | None = None
        guest_rules: list[str] = []
        try:
            decoded = context.decode(instance)
        except UnsupportedEncoding:
            decoded = None
        if decoded is not None and decoded.control is not None:
            try:
                template = control_template(instance, context)
            except ControlUnsupported:
                pass
        if (self.engine_lowering_version is not None
                and decoded is not None and decoded.control is not None
                and decoded.control.target is not None):
            self.fp_status_entries.add(
                (decoded.control.target.address - self.resolver.library.image_base) & 0xffff_ffff)
        if decoded is not None and decoded.control is not None and template is not None:
            harness = harness_binding(template, guest)[0]
            transfer, kind = self.transfer(pc, guest, template)
            if kind == "return" and self.trusted_returns:
                guest_rules.append(TRUSTED_RETURN_RULE)
            if kind == "image_call":
                guest_rules.append(IMAGE_CALL_RULE)
                if self.image_calls[pc.rva].words:
                    record['folded_words'] = list(self.image_calls[pc.rva].words)
            boundary_branch = (
                template.elided and not template.links
                and pc.rva + pc.size not in self.labels
            )
            result = bind_control(
                # Both outcomes of B{cond} to next reach the same source PC.
                # Across owners that PC needs an explicit host transfer.
                replace(template, condition=None, register_branch=None) if boundary_branch else template,
                transfer,
                skip_label=f".Lsr_cond_skip_{guest:08x}",
                elide_fallthrough=not boundary_branch,
                # A non-local conditional target has no assembly-time distance
                # guarantee even in a small function. Large functions use the
                # long form for local targets as well.
                long_form=self.long_branches or kind != "local",
            )
            if (
                template.elided and template.links and template.condition is None
                and pc.rva + pc.size not in self.labels
            ):
                # bl to the next instruction where this packet ends: the
                # fall-through is another function's entry, so bind it as the
                # call it is instead of falling into the packet-end trap.
                call, kind = self.static_transfer(pc, guest, template)
                if kind != "call":
                    raise InputError(
                        f"SR_EMIT_FALLTHROUGH_CALL: 0x{pc.rva:x} next instruction is not an entry"
                    )
                kind = "call_fallthrough_entry"
                result = replace(result, lines=(*template.value, *call), control_kind="call")
            if kind == "image_call" and decoded.mnemonic == "ldr":
                # The proved PC load reads an immutable word: nothing but the
                # call is left of it (no address, alignment check or dispatch).
                result = replace(result, lines=transfer)
            if self.relied is not None and index is not None:
                relied = (self.relied[0][index] << 16) | self.relied[1][index]
                if relied:
                    record['fact_regs'] = relied
            identity = harness
            record["instruction"] = decoded.mnemonic
        else:
            if decoded is not None and decoded.control is not None:
                result = emit_unsupported_trap(instance, context)
            else:
                result = self.registry.emit(instance, context)
                if result.trap_code is None and live_out != 15 and flag_rewrite_candidate(decoded):
                    # T3: C and V need no merge when dead after this PC.
                    live = self.registry.emit(instance, replace(context, guest_nzcv_live=live_out))
                    if live.lines != result.lines:
                        result = live
                        guest_rules.append(FLAG_RULE)
            identity = result
            kind = "trap:" + result.trap_code if result.trap_code else "template"
            record["instruction"] = (
                decoded.mnemonic if decoded is not None
                else str(instance.form_key.get("base_mnemonic", "unknown"))
            )
        if self.vfp_alignment == 'host':
            from .sr_vfp_alignment import relax_vfp_alignment
            result, relaxed = relax_vfp_alignment(result, decoded, context)
            if relaxed:
                record['vfp_alignment'] = 'host'
        if self.stack_alignment and stack_word_aligned(decoded):
            from .sr_memory_alignment import memory_alignment_guard
            lines, dropped = drop_stack_alignment(result.lines, memory_alignment_guard(4, context))
            if dropped:
                result = replace(result, lines=tuple(lines))
                guest_rules.append(STACK_RULE)
        if self.pair_block_transfers and pc.ownership == 'owned_packet':
            from .sr_templates_mem import PAIRED_TRANSFER_RULE, pair_block_transfers
            paired = pair_block_transfers(result, decoded, context)
            if paired != result.lines:
                result = replace(result, lines=paired)
                guest_rules.append(PAIRED_TRANSFER_RULE)
        if self.range_optimizer_version is not None and (
            decoded is None or decoded.control is None
        ):
            outcome = optimize_template(
                result, instance, context, version=self.range_optimizer_version,
            )
            result = outcome.result
            identity = outcome.result
            record["peephole"] = {
                "version": self.range_optimizer_version,
                "rewritten": outcome.changed,
                "rules": list(outcome.rules),
                "shape": outcome.shape,
                "instructions_before": outcome.instructions_before,
                "instructions_after": outcome.instructions_after,
                "pc_derived_immediates": list(outcome.pc_derived_immediates),
            }
        elif self.range_optimizer_version is not None:
            instruction_count = count_instructions(result.lines)
            record["peephole"] = {
                "version": self.range_optimizer_version,
                "rewritten": False,
                "rules": [],
                "shape": "control",
                "instructions_before": instruction_count,
                "instructions_after": instruction_count,
                "pc_derived_immediates": [],
            }
        if decoded is None or decoded.control is None:
            identity = result
            result, identity = self._guest_rewrites(result, identity, decoded,
                                                   live_in, live_out, guest_rules, record,
                                                   index=index, context=context,
                                                   owned=pc.ownership == 'owned_packet')
        if self.engine_lowering_version == 'region-v2' and pc.ownership == 'owned_packet':
            from .sr_templates_mem import PAIRED_STACK_RULE, pair_stack_transfers
            lines = pair_stack_transfers(result, decoded, context)
            if lines != result.lines:
                result = replace(result, lines=lines)
                guest_rules.append(PAIRED_STACK_RULE)
        if self.flag_live is not None:
            record['nzcv_live'] = (live_in << 4) | live_out
        if self.register_live is not None and index is not None:
            record['core_live'] = (self.register_live[0][index] << 8) | self.register_live[1][index]
        if self.fpscr_live is not None and index is not None:
            record['fpscr_nzcv_live'] = (self.fpscr_live[0][index] << 4) | self.fpscr_live[1][index]
            # A forwarded observer takes its input from host NZCV: no patch
            # may enter it or rewrite either PC of the pair.
            forwarded = index in self.forwarded
            relied = ((HOST_STATE_RELIED_IN if forwarded or index in self.fpscr_relied else 0)
                      | (HOST_STATE_DEFINER if forwarded or index in self.compare_pairs else 0))
            if relied:
                record['fact_regs'] = record.get('fact_regs', 0) | relied
        if identity.internal_error is not None:
            record["template_internal_error"] = {
                "form": instance.form_key,
                "exception": identity.internal_error,
            }
        issues = self.template_linter.lint(identity)
        if identity.internal_error is not None:
            issues = tuple(issue for issue in issues if issue.reason_code != 'SR_TEMPLATE_INTERNAL_ERROR')
        if issues:
            raise InputError(
                f"SR_EMIT_LINT: 0x{pc.rva:x}: {issues[0].reason_code}: {issues[0].label}"
            )
        self.counters[kind] += 1
        if (self.fp_status_liveness and not self.fp_status_unobserved
                and self.engine_lowering_version != 'region-v2'):
            from .sr_fp_liveness import lower_lazy_status
            lines, rule = lower_lazy_status(pc, result.lines, result, decoded, transfer=kind)
            if rule:
                result = replace(result, lines=lines, fp_status_commit=())
                record['fp_status_liveness'] = rule
        if self.fp_status_liveness:
            self.fp_status_bindings[pc.rva] = (result, decoded, kind)
        # A9 deliberately holds fallback PCs outside executable qualification.
        # They must also terminate any cross-instruction optimization run.
        if ((self.engine_lowering_version is not None or self.fp_status_liveness)
                and pc.ownership == 'owned_packet'
                and decoded is not None
                and (not decoded.conditional or self.engine_lowering_version == 'region-v2'
                     or self.fp_status_liveness)):
            self.engine_results[pc.rva] = result
            self.engine_decoded[pc.rva] = decoded
        record["transfer"] = kind
        if kind == 'jump_table' and self.engine_lowering_version == 'region-v2':
            record['engine_lowering'] = {'version': self.engine_lowering_version,
                                         'rules': ['compact-dispatch-planner']}
        if guest_rules:
            rules = [*record.get('engine_lowering', {}).get('rules', ()), *guest_rules]
            record['engine_lowering'] = {'version': self.engine_lowering_version, 'rules': rules}
        record["template_hash"] = template_identity_hash(identity, guest)
        return list(result.lines), record

    def _guest_rewrites(self, result, identity, decoded, live_in, live_out, rules, record,
                        index=None, context=None, owned=True):
        """T3/T6 body rewrites that need only this PC and library facts."""
        if self.relied is not None and index is not None:
            relied = (self.relied[0][index] << 16) | self.relied[1][index]
            if relied:
                record['fact_regs'] = relied
        forwarded = self._forward_compare(result, decoded, index, rules)
        if forwarded is not None:
            return forwarded, forwarded
        fold = self.folds.get(index) if owned else None
        if fold is not None and result.trap_code is None:
            from .sr_image_constants import fold_lines
            destination = (GUEST_INDEX_TO_HOST_W[fold.register] if fold.kind == 'core'
                           else f'{fold.kind}{fold.register}')
            folded = TemplateResult(lines=fold_lines(fold), writes=frozenset({destination}))
            rules.append(CONSTANT_RULE)
            if fold.words:
                record['folded_words'] = list(fold.words)
            # Keep the canonical template identity used by existing maps.
            return replace(folded, lines=fold_lines(fold, shorten=True)), folded
        if self.patch_safe_image_constants and owned and index is not None and result.trap_code is None:
            from .sr_image_constants import lower_patch_safe_constant
            lowered = lower_patch_safe_constant(result, self.function.pcs[index], decoded, context)
            if lowered is not None and lowered.lines != result.lines:
                rules.append(CONSTANT_RULE)
                return lowered, lowered
        lines = result.lines
        if (self.flag_live is not None and decoded is not None and not decoded.conditional
                and live_in == 0 and live_out == 0 and flag_effects(decoded) == (0, 0)):
            lines, changed = drop_dead_flag_save(lines)
            if changed and FLAG_RULE not in rules:
                rules.append(FLAG_RULE)
        if lines == result.lines:
            return result, identity
        rewritten = replace(result, lines=tuple(lines))
        return rewritten, (rewritten if identity is result else identity)

    def _forward_compare(self, result, decoded, index, rules):
        """Fused VCMP/VMRS APSR_nzcv bodies, or None for other PCs."""
        if index in self.forwarded:
            lines = forwarded_observer(result.lines)
            if lines is None:
                # The compare already left its flags only in host NZCV.
                raise InputError(f'SR_COMPARE_FORWARD: 0x{self.function.pcs[index].rva:x}: '
                                 'observer body differs')
            rules.append(COMPARE_FORWARD_RULE)
            return replace(result, lines=lines)
        if index not in self.compare_pairs or result.trap_code is not None:
            return None
        forwarded = forward_compare(decoded, result.lines, self.compare_pairs[index])
        if forwarded is None:
            return None
        lines, saved, dropped = forwarded
        if saved and FLAG_RULE not in rules:
            rules.append(FLAG_RULE)
        rules.append(COMPARE_FORWARD_RULE)
        if dropped:
            rules.append(FPSCR_FLAG_RULE)
        self.forwarded.add(index + 1)
        return replace(result, lines=lines)

    # -- transfers ---------------------------------------------------------

    def transfer(self, pc: _Pc, guest: int, template: ControlTemplate) -> tuple[tuple[str, ...], str]:
        if template.elided and (template.links or pc.rva + pc.size in self.labels):
            return (), "elided"
        if template.static_target is not None:
            return self.static_transfer(pc, guest, template)
        return self.dynamic_transfer(pc, guest, template)

    def static_transfer(self, pc: _Pc, guest: int, template: ControlTemplate) -> tuple[tuple[str, ...], str]:
        resolver = self.resolver
        assert template.static_target is not None
        target_guest = template.static_target & ~1
        target_rva = (target_guest - resolver.library.image_base) & 0xFFFF_FFFF
        target_thumb = bool(template.static_target & 1)
        target_isa_ok = resolver.pc_isa.get(target_rva) is not None and (
            (resolver.pc_isa[target_rva] != "A32") == target_thumb
        )
        is_call = template.links or pc.rva in self.function.call_branches
        instruction = "bl" if is_call else "b"
        if target_rva in resolver.plt and not target_thumb:
            imported = resolver.plt[target_rva]
            if imported in _SETJMP_MASK:
                return self.setjmp_transfer(pc, guest, imported, is_call)
            name = thunk_symbol(imported)
            if is_call:
                return (f"bl {name}",), "call_import"
            return (*self.frame_exit(), "ldp x29, x30, [sp], #32", f"b {name}"), "tail_import"
        if not target_isa_ok:
            code = "SR_UNOWNED" if target_rva not in resolver.pc_isa else "SR_ISA_MISMATCH"
            label = self.trap_stub(code, guest)
            return (f"{instruction} {label}",), f"trap:{code}"
        if is_call:
            if target_rva not in resolver.entries:
                owner = resolver.sole_owner(target_rva)
                if owner is None:
                    label = self.trap_stub("SR_UNOWNED", guest)
                    return (f"bl {label}",), "trap:SR_UNOWNED"
                resolver.extra_entries[owner].add(target_rva)
            if target_rva in self.local_subroutines:
                resume = f".Lsr_local_call_return_{pc.rva:08x}"
                return (
                    "sub sp, sp, #16",
                    "stp w10, w27, [sp]",
                    f"adrp x17, {resume}",
                    f"add x17, x17, :lo12:{resume}",
                    "str x17, [sp, #8]",
                    f"b .Lg_{target_rva:08x}",
                    f"{resume}:",
                ), "local_call"
            return (f"bl {entry_symbol(resolver.guest(target_rva))}",), "call"
        if target_rva in self.labels:
            return (f"b .Lg_{target_rva:08x}",), "local"
        status = self.function.tail_edges.get(pc.rva)
        if status == "function_entry" and target_rva in resolver.entries:
            return (
                *self.frame_exit(),
                "ldp x29, x30, [sp], #32",
                f"b {entry_symbol(resolver.guest(target_rva))}",
            ), "tail"
        owner = resolver.sole_owner(target_rva)
        if owner is None:
            label = self.trap_stub("SR_UNOWNED", guest)
            return (f"b {label}",), "trap:SR_UNOWNED"
        resolver.continuations[owner].add(target_rva)
        # A continuation runs under this host frame and leaves through the
        # target's ordinary epilogue, which knows no catch record.
        return (
            *self.frame_exit(),
            f"b {continuation_symbol(resolver.guest(target_rva))}",
        ), "continuation"

    def setjmp_transfer(
        self, pc: _Pc, guest: int, imported: str, is_call: bool,
    ) -> tuple[tuple[str, ...], str]:
        if not is_call:
            # A returns_twice tail call would register its catch point in a
            # frame that no longer exists.
            return (f"b {self.trap_stub('SR_IMPORT_UNIMPLEMENTED', guest)}",), \
                "trap:SR_IMPORT_UNIMPLEMENTED"
        pad = pc.rva + pc.size
        if pad not in self.labels:
            raise InputError(
                f"SR_EMIT_SETJMP: return PC 0x{pad:x} of 0x{pc.rva:x} is not an instruction "
                f"of {self.function.function_id}"
            )
        if self.resolver.in_shared_tail(pc.rva) or self.resolver.in_shared_tail(pad):
            raise InputError(f"SR_EMIT_SETJMP: 0x{pc.rva:x} is in a shared tail")
        previous = self.function.catch_pads.setdefault(pad, "setjmp")
        if previous != "setjmp":
            raise InputError(f"SR_EMIT_SETJMP: 0x{pad:x} is already an LSDA landing pad")
        mask = _SETJMP_MASK[imported]
        return (
            *(() if mask is None else (f"mov w1, #{mask}",)),
            "bl sr_setjmp",
        ), "setjmp"

    def frame_exit(self) -> tuple[str, ...]:
        return CATCH_POP_LINES if self.function.catch_owner else ()

    def dynamic_transfer(self, pc: _Pc, guest: int, template: ControlTemplate) -> tuple[tuple[str, ...], str]:
        function = self.function
        if template.links or pc.rva in function.indirect_call_idioms:
            image_call = self.image_call(pc)
            if image_call is not None:
                return image_call, "image_call"
            return ("bl sr_dispatch_call",), "dispatch_call"
        if pc.rva in function.returns:
            if uses_private_call_frame(self.resolver, function):
                return self.local_subroutine_return(pc, guest), "local_subroutine_return"
            if self.trusted_returns:
                # trusted-returns: no SR_RET_MISMATCH check (mod-breaking).
                return (*self.frame_exit(), "ldp x29, x30, [sp], #32", "ret"), "return"
            label = f".Lsr_ret_mismatch_{pc.rva:08x}"
            if self.long_branches:
                ok = f".Lsr_ret_ok_{pc.rva:08x}"
                return (
                    *RETURN_CHECK,
                    f"cbz w17, {ok}",
                    *self.trap_lines("SR_RET_MISMATCH", guest),
                    f"{ok}:",
                    *self.frame_exit(),
                    "ldp x29, x30, [sp], #32",
                    "ret",
                ), "return"
            self.trailer += [f"{label}:", *self.trap_lines("SR_RET_MISMATCH", guest)]
            return (
                *RETURN_CHECK,
                f"cbnz w17, {label}",
                *self.frame_exit(),
                "ldp x29, x30, [sp], #32",
                "ret",
            ), "return"
        if pc.rva in function.jump_tables:
            return self.jump_table(pc, guest, function.jump_tables[pc.rva]), "jump_table"
        proof = function.terminal_indirect.get(pc.rva)
        if proof == "exact_libgcc_a32_restore_core_regs_v1":
            return ("b sr_resume",), "resume"
        # A coalesced packet or a cross-owner continuation can contain an
        # epilogue absent from the primary entry's static return facts. The
        # exact saved guest return binds it to this host activation; every
        # other target still passes through the normal dispatch admission.
        # Compare without changing guest NZCV, including the ISA low bit.
        other = f".Lsr_jump_dispatch_{pc.rva:08x}"
        return (
            *RETURN_CHECK,
            f"cbnz w17, {other}",
            *self.frame_exit(),
            "ldp x29, x30, [sp], #32",
            "ret",
            f"{other}:",
            *self.frame_exit(),
            "ldp x29, x30, [sp], #32",
            "b sr_dispatch_jump",
        ), "dispatch_jump_or_return"

    def image_call(self, pc: _Pc) -> tuple[str, ...] | None:
        """A direct call for a proved image-word target that is a product entry."""
        proof = self.image_calls.get(pc.rva)
        if proof is None or pc.ownership != 'owned_packet':
            return None
        resolver = self.resolver
        target_rva = ((proof.target & ~1) - resolver.library.image_base) & 0xFFFF_FFFF
        if (target_rva not in resolver.entries or target_rva in resolver.plt
                or (resolver.pc_isa.get(target_rva) != "A32") != bool(proof.target & 1)):
            return None
        return (f"bl {entry_symbol(resolver.guest(target_rva))}",)

    def local_subroutine_return(self, pc: _Pc, guest: int) -> tuple[str, ...]:
        """Return only through a dynamically active, stack-matched local call.

        Private records occupy aligned 16-byte slots below the owner's ordinary
        32-byte frame. Root return drops them only after restoring guest SP;
        an inner/ancestor local return must match both its saved guest link and
        guest SP. Every host destination was captured by the emitted call site.
        All checks preserve guest NZCV and registers.
        """
        root = f".Lsr_local_root_return_{pc.rva:08x}"
        scan = f".Lsr_local_return_scan_{pc.rva:08x}"
        next_record = f".Lsr_local_return_next_{pc.rva:08x}"
        fail = f".Lsr_local_return_mismatch_{pc.rva:08x}"
        return (
            *RETURN_CHECK,
            "mov x12, sp",
            f"cbnz w17, {scan}",
            "eor x17, x12, x29",
            f"cbz x17, {root}",
            "ldr w17, [x29, #20]",
            "eor w17, w17, w27",
            f"cbnz w17, {fail}",
            f"{root}:",
            "mov sp, x29",
            "ldp x29, x30, [sp], #32",
            "ret",
            f"{scan}:",
            "sub x17, x29, x12",
            f"cbz x17, {fail}",
            f"tbnz x17, #63, {fail}",
            "ldr w17, [x12]",
            "eor w17, w17, w16",
            f"cbnz w17, {next_record}",
            "ldr w17, [x12, #4]",
            "eor w17, w17, w27",
            f"cbnz w17, {next_record}",
            "ldr x17, [x12, #8]",
            "add sp, x12, #16",
            "br x17",
            f"{next_record}:",
            "add x12, x12, #16",
            f"b {scan}",
            f"{fail}:",
            *self.trap_lines("SR_RET_MISMATCH", guest),
        )

    def jump_table(self, pc: _Pc, guest: int, targets: Sequence[int]) -> tuple[str, ...]:
        from .sr_jump_tables import LINEAR_JUMP_TABLE_MAX_TARGETS, balanced_jump_dispatch

        resolver = self.resolver
        thumb = self.function.mode == "thumb"
        unique = sorted(set(targets))
        for target in unique:
            if target not in self.labels:
                raise InputError(
                    f"SR_EMIT_JUMP_TABLE: target 0x{target:x} is outside function "
                    f"{self.function.function_id}"
                )
        if len(unique) > LINEAR_JUMP_TABLE_MAX_TARGETS:
            return balanced_jump_dispatch(
                [(resolver.guest(target) | int(thumb), target) for target in unique],
                prefix=f'.Lsr_jt_{pc.rva:08x}',
                failure=self.trap_stub('SR_JT_RANGE', guest),
                compact=self.engine_lowering_version == 'region-v2',
            )
        lines: list[str] = []
        for index, target in enumerate(unique):
            value = resolver.guest(target) | int(thumb)
            lines += [
                f"movz w17, #0x{value & 0xFFFF:x}",
                f"movk w17, #0x{value >> 16:x}, lsl #16",
                "sub w13, w16, w17",
            ]
            if self.long_branches:
                next_label = f".Lsr_jt_next_{pc.rva:08x}_{index:04x}"
                lines += [
                    f"cbnz w13, {next_label}",
                    f"b .Lg_{target:08x}",
                    f"{next_label}:",
                ]
            else:
                lines.append(f"cbz w13, .Lg_{target:08x}")
        if self.long_branches:
            lines += self.trap_lines("SR_JT_RANGE", guest)
        else:
            lines.append(f"b {self.trap_stub('SR_JT_RANGE', guest)}")
        return tuple(lines)

    def trap_stub(self, code: str, guest: int) -> str:
        label = f".Lsr_trap_{code.lower()}_{guest:08x}"
        if f"{label}:" not in self.trailer:
            self.trailer += [f"{label}:", *self.trap_lines(code, guest)]
        return label


def template_identity_hash(result: TemplateResult, instance_id: int) -> str:
    """Hash template text independent of the instance/PC identity it embeds."""

    marker = f"{instance_id:08x}"
    lines = []
    previous = ""
    for line in result.lines:
        text = _SKIP_LABEL.sub(".Lsr_cond_skip_ID", line)
        if previous.startswith("brk #") and line == f".word 0x{marker}":
            text = ".word ID"
        lines.append(text)
        previous = line
    return hashlib.sha256(("\n".join(lines) + "\n").encode("utf-8")).hexdigest()


def product_registry() -> TemplateRegistry:
    from .sr_templates_fp import register_fp_generators
    from .sr_templates_int import register_integer_generators
    from .sr_templates_mem import register_memory_generators

    registry = TemplateRegistry()
    register_integer_generators(registry)
    register_memory_generators(registry)
    register_fp_generators(registry)
    register_residual_generators(registry)
    return registry


_B4_TOP_SHAPES: Final = frozenset({
    "ldr_rn_imm", "mov_reg", "add_imm", "str_rn_imm",
    "ldr_literal_pc_imm",
})


def _range_optimizer_summary(
    records: Sequence[Mapping[str, Any]], version: str,
) -> dict[str, Any]:
    """Aggregate SR-B4 by exact guest PC, never by duplicated owner copy."""

    # Exact PC -> (first owner's instruction, every owner's peephole); rows
    # themselves are not retained.
    exact: dict[int, tuple[str, list[Mapping[str, Any]]]] = {}
    pc_copies_rewritten = 0
    rewritten_functions: set[str] = set()
    for record in records:
        item = record.get("peephole")
        if not isinstance(item, Mapping):
            raise InputError("SR_B4_REPORT: an emitted range has no peephole disposition")
        if item.get("rewritten") is True:
            pc_copies_rewritten += 1
            rewritten_functions.add(str(record["function"]))
        rva = int(record["rva"])
        if rva in exact:
            exact[rva][1].append(item)
        else:
            exact[rva] = str(record.get("instruction", "unknown")), [item]

    rewrite_identity_fields = (
        "version", "rewritten", "rules", "shape", "pc_derived_immediates",
    )
    for _family, owners in exact.values():
        first = owners[0]
        if any(
            any(owner.get(field) != first.get(field)
                for field in rewrite_identity_fields)
            for owner in owners[1:]
        ):
            raise InputError("SR_B4_REPORT: shared owners have different rewrites")

    rules: Counter[str] = Counter()
    families: Counter[str] = Counter()
    shapes: dict[str, Counter[str]] = defaultdict(Counter)
    rewritten_exact = 0
    pc_derived = 0
    before = after = 0
    top_before = top_after = top_pcs = 0
    for family, owners in exact.values():
        item = owners[0]
        # A shared control PC can bind different function-local exits while
        # retaining the same instruction-template identity.  B4 never rewrites
        # control ranges.  Count the longest owner conservatively for an exact
        # PC instead of pretending those function tails have equal size.
        old = max(int(owner["instructions_before"]) for owner in owners)
        new = max(int(owner["instructions_after"]) for owner in owners)
        shape = str(item["shape"])
        changed = item.get("rewritten") is True
        before += old
        after += new
        families[family] += 1
        shape_counts = shapes.setdefault(shape, Counter())
        shape_counts["exact_pcs"] += 1
        shape_counts["instructions_before"] += old
        shape_counts["instructions_after"] += new
        if changed:
            rewritten_exact += 1
            shape_counts["rewritten_exact_pcs"] += 1
        if item.get("pc_derived_immediates"):
            pc_derived += 1
        for rule in item.get("rules", ()):
            rules[str(rule)] += 1
        if shape in _B4_TOP_SHAPES:
            top_pcs += 1
            top_before += old
            top_after += new

    shape_report = {}
    for name, values in sorted(shapes.items()):
        count = values["exact_pcs"]
        shape_report[name] = {
            **dict(values),
            "average_before": values["instructions_before"] / count,
            "average_after": values["instructions_after"] / count,
        }
    top_average = top_after / top_pcs if top_pcs else 0.0
    return {
        "schema_version": 1,
        "version": version,
        "range_scope": "one_guest_instruction",
        "promotion": {
            "exact_pcs": rewritten_exact,
            "exact_pc_denominator": len(exact),
            "pc_copies": pc_copies_rewritten,
            "pc_copy_denominator": len(records),
            "functions": len(rewritten_functions),
        },
        "instructions": {
            "before": before,
            "after": after,
            "saved": before - after,
            "average_before": before / len(exact) if exact else 0.0,
            "average_after": after / len(exact) if exact else 0.0,
        },
        "rules_exact_pcs": dict(sorted(rules.items())),
        "families_exact_pcs": dict(sorted(families.items())),
        "shapes": shape_report,
        "pc_derived_immediate_exact_pcs": pc_derived,
        "top_five_gate": {
            "decision": "PASS" if top_pcs and top_average <= 2.0 else "FAIL",
            "exact_pcs": top_pcs,
            "instructions_before": top_before,
            "instructions_after": top_after,
            "average_before": top_before / top_pcs if top_pcs else 0.0,
            "average_after": top_average,
            "maximum_average": 2.0,
        },
    }


# --------------------------------------------------------------------------
# Library driver
# --------------------------------------------------------------------------


_EMISSION_WORKER_CONTEXT = None
_DISCOVERY_WORKER_CONTEXT = None
# A forked emitter copies every inherited page its chunks touch (refcounts,
# allocator reuse), so a long-lived worker grows toward the parent's heap.
# Recycling after a few chunks returns those copies; output is merged by
# ordinal, so it does not depend on which process emitted a chunk.
_EMISSION_WORKER_TASKS = 8


def _function_chunks(functions, workers):
    count = min(len(functions), workers * 64)
    chunks = [[] for _ in range(count)]
    loads = [(0, index) for index in range(count)]
    for function in sorted(functions, key=lambda item: (-len(item.pcs), item.ordinal)):
        weight, index = loads[0]
        chunks[index].append(function.ordinal)
        heapq.heapreplace(loads, (weight + len(function.pcs), index))
    return chunks


def _discover_function_chunk(ordinals):
    resolver, census, registry, contract, linter = _DISCOVERY_WORKER_CONTEXT
    resolver.extra_entries.clear()
    resolver.continuations.clear()
    catch_pads = {}
    for ordinal in ordinals:
        function = resolver.functions[ordinal]
        _FunctionEmitter(resolver, function, census, registry, contract,
                         template_linter=linter, discover_only=True).discover()
        catch_pads[ordinal] = function.catch_pads
    return dict(resolver.extra_entries), dict(resolver.continuations), catch_pads


def _discover_functions(resolver, census, registry, contract, linter, workers, progress):
    """Merge independent entry, continuation and catch facts before freezing frames."""
    global _DISCOVERY_WORKER_CONTEXT
    functions = resolver.functions
    if workers == 1 or len(functions) < 2:
        for completed, function in enumerate(functions, 1):
            _FunctionEmitter(resolver, function, census, registry, contract,
                             template_linter=linter, discover_only=True).discover()
            progress(completed, 1)
        return
    if _DISCOVERY_WORKER_CONTEXT is not None:
        raise InputError("SR_EMIT_WORKERS: concurrent discovery in one process is unsupported")
    workers = min(workers, len(functions))
    chunks = _function_chunks(functions, workers)
    _DISCOVERY_WORKER_CONTEXT = resolver, census, registry, contract, linter
    gc.freeze()
    try:
        completed = 0
        with multiprocessing.get_context("fork").Pool(workers) as pool:
            for entries, continuations, catch_pads in pool.imap(_discover_function_chunk, chunks):
                for owner, rvas in entries.items():
                    resolver.extra_entries[owner].update(rvas)
                for owner, rvas in continuations.items():
                    resolver.continuations[owner].update(rvas)
                for ordinal, pads in catch_pads.items():
                    resolver.functions[ordinal].catch_pads.update(pads)
                completed += len(catch_pads)
                progress(completed, workers)
    finally:
        _DISCOVERY_WORKER_CONTEXT = None
        gc.unfreeze()


def _emission_discovery_state(resolver):
    return ({key: set(value) for key, value in resolver.extra_entries.items()},
            {key: set(value) for key, value in resolver.continuations.items()},
            {function.ordinal: dict(function.catch_pads) for function in resolver.functions})


def _emit_function_chunk(ordinals):
    resolver, census, registry, contract, options, linter, snapshot, function_dir = _EMISSION_WORKER_CONTEXT
    result = []
    for ordinal in ordinals:
        item = _FunctionEmitter(resolver, resolver.functions[ordinal], census,
                                registry, contract, template_linter=linter, **options).emit()
        if function_dir is not None:
            # The worker publishes its own source; the parent never holds or
            # unpickles the library's assembly text (the largest result).
            (function_dir / f"{item.symbol}.s").write_text(item.text, encoding="utf-8")
            item.imports = tuple(_referenced_imports(item.text))
            item.text = ""
        result.append((ordinal, item))
    if _emission_discovery_state(resolver) != snapshot:
        raise InputError('SR_EMIT_FIXPOINT: worker changed the frozen discovery state')
    return result


def _value_key(value):
    """Type-exact identity of a JSON-like value (True, 1 and 1.0 stay distinct)."""
    kind = type(value)
    if kind is dict:
        return kind, tuple((key, _value_key(item)) for key, item in value.items())
    if kind is list or kind is tuple:
        return kind, tuple(_value_key(item) for item in value)
    return kind, value


def _share_record_values(records, shared):
    """Make equal record values one object across all chunks, in place.

    Unpickled chunks carry their own copy of every string and nested value
    (template hashes, peephole/lowering summaries); millions of map records
    repeat a few thousand of them. Records stay plain dicts with the same
    content, so every consumer and the serialized map are unchanged. Nested
    values are only read after emission, never mutated.
    """
    for record in records:
        for key, value in record.items():
            kind = type(value)
            if kind is str:
                record[key] = shared.setdefault(value, value)
            elif kind is dict or kind is list:
                record[key] = shared.setdefault(_value_key(value), value)


def _compact_records(item, shared, schemas):
    """Keep a finished owner's records with shared values in compact form."""
    if not isinstance(item.records, OwnerRecords):
        _share_record_values(item.records, shared)
        item.records = OwnerRecords(item.records, schemas)
    return item


def _emit_parallel(resolver, census, registry, contract, *, options, linter, workers, progress,
                   function_dir=None, functions=None, on_emitted=None):
    """Fork only after discovery; balance by PC count and merge by source order.

    With ``function_dir`` workers write each function's source themselves and
    return it cleared (see ``_Emitted.imports``). ``on_emitted(function, item)``
    sees each result in the parent as it arrives, before compaction.
    """
    global _EMISSION_WORKER_CONTEXT
    if _EMISSION_WORKER_CONTEXT is not None:
        raise InputError('SR_EMIT_WORKERS: concurrent library emission in one process is unsupported')
    if functions is None:
        functions = resolver.functions
    workers = min(workers, len(functions))
    # Many small chunks bound tail imbalance and the output each worker holds
    # and pickles at once; the resolver and census are inherited, never sent.
    chunks = _function_chunks(functions, workers)
    snapshot = _emission_discovery_state(resolver)
    _EMISSION_WORKER_CONTEXT = (resolver, census, registry, contract, options, linter, snapshot,
                                function_dir)
    pool = None
    # Frozen objects are skipped by the workers' collector, so it never
    # writes to (and copy-on-write duplicates) the inherited heap.
    gc.freeze()
    try:
        # Replacement workers fork after the parent has allocated results;
        # freezing in the child keeps its collector off those inherited objects.
        pool = multiprocessing.get_context('fork').Pool(
            workers, initializer=gc.freeze, maxtasksperchild=_EMISSION_WORKER_TASKS)
        progress(0, len(functions), workers)
        results = {}
        shared, schemas = {}, {}
        for chunk in pool.imap_unordered(_emit_function_chunk, chunks, chunksize=1):
            for ordinal, item in chunk:
                if ordinal in results:
                    raise InputError('SR_EMIT_WORKERS: duplicate result')
                if on_emitted is not None:
                    on_emitted(resolver.functions[ordinal], item)
                results[ordinal] = _compact_records(item, shared, schemas)
            progress(len(results), len(functions), workers)
        pool.close()
        pool.join()
        if set(results) != {function.ordinal for function in functions}:
            raise InputError('SR_EMIT_WORKERS: incomplete result set')
        return [results[function.ordinal] for function in functions]
    except BaseException:
        if pool is not None:
            pool.terminate()
            pool.join()
        raise
    finally:
        _EMISSION_WORKER_CONTEXT = None
        gc.unfreeze()


def _prepare_emission_flags(resolver, guest_flag_boundary, load_workers, progress_callback,
                            started, stage, *, liveness='apsr'):
    """APSR.NZCV liveness under the declared boundary; FPSCR.NZCV or the
    caller-saved core registers under AAPCS."""
    library, functions = resolver.library, resolver.functions
    total_functions = len(functions)
    from .sr_guest_flags import (APSR_DOMAIN, BOUNDARIES, FPSCR_CONTRACT, FPSCR_DOMAIN,
                                 boundary_review, flag_helper_entries, library_flag_liveness,
                                 prepare_library_flag_analysis)
    from .sr_guest_registers import CONTRACT as REGISTER_CONTRACT, REGISTER_DOMAIN
    domain, contract, name = {
        'apsr': (APSR_DOMAIN, BOUNDARIES.get(guest_flag_boundary), 'guest NZCV'),
        'fpscr': (FPSCR_DOMAIN, FPSCR_CONTRACT, 'FPSCR NZCV'),
        'registers': (REGISTER_DOMAIN, REGISTER_CONTRACT, 'core register'),
    }[liveness]
    apsr = liveness == 'apsr'
    _progress(progress_callback, started=started, stage=stage,
              phase=f'{name} decode', progress=19.0, total=total_functions,
              cpus_active=load_workers, cpus_total=load_workers)
    local_of = lambda function: local_subroutine_targets(resolver, function)
    flag_decoded = {
        function.ordinal: [pc.decoded if isinstance(pc.decoded, Decoded) else None
                           for pc in function.pcs]
        for function in functions
    }
    flag_analysis = prepare_library_flag_analysis(
        functions, resolver, flag_decoded, local_subroutines_of=local_of,
        domain=domain)
    _progress(progress_callback, started=started, stage=stage,
              phase=f'{name} liveness', progress=19.1, total=total_functions,
              cpus_active=load_workers, cpus_total=load_workers)
    flag_summaries, flag_results, flag_rounds = library_flag_liveness(
        functions, resolver, local_subroutines_of=local_of,
        # RTABI compare helpers return APSR flags; none returns FPSCR flags.
        flag_helpers=(flag_helper_entries(library.source, library.image_base)
                      if apsr else frozenset()),
        boundary=guest_flag_boundary if apsr else 'aapcs', decoded=flag_decoded,
        workers=load_workers, prepared_analysis=flag_analysis,
        progress=lambda completed, total: _progress(
            progress_callback, started=started, stage=stage,
            phase=f'{name} liveness', progress=19.1, completed=completed,
            total=total, cpus_active=load_workers, cpus_total=load_workers))
    findings = []
    if apsr:
        _progress(progress_callback, started=started, stage=stage,
                  phase='guest NZCV boundary review', progress=19.2,
                  total=total_functions, cpus_active=load_workers,
                  cpus_total=load_workers)
        findings = boundary_review(
            functions, resolver, flag_summaries, decoded=flag_decoded,
            local_subroutines_of=local_of, boundary=guest_flag_boundary,
            workers=load_workers, prepared_analysis=flag_analysis,
            progress=lambda completed, total, active, capacity: _progress(
                progress_callback, started=started, stage=stage,
                phase='guest NZCV boundary review', progress=19.2,
                completed=completed, total=total, cpus_active=active,
                cpus_total=capacity))
    del flag_decoded, flag_analysis
    flags = {ordinal: (result.live_in, result.live_out)
             for ordinal, result in flag_results.items()}
    by_ordinal = {function.ordinal: function for function in functions}
    entry_rvas = {rva for function in functions for rva, _mode, _kind in function.entries}
    entry_rvas.update(rva for rows in resolver.extra_entries.values() for rva in rows)
    # Every entry's needs, zero included: the oracle compares unknown
    # targets as public interfaces.
    guest_flag_summary = {
        'contract': contract, 'rounds': flag_rounds,
        'live_entries': {f'0x{resolver.guest(rva):08x}': flag_summaries.entry_live.get(rva, 0)
                         for rva in sorted(entry_rvas)},
        'live_returns': {by_ordinal[ordinal].function_id: mask
                         for ordinal, mask in sorted(flag_summaries.return_live.items()) if mask},
    }
    if not apsr:
        return flags, guest_flag_summary, findings
    guest_flag_summary |= {
        'boundary_review': {
            'report': 'guest-flag-boundaries.json',
            'functions': len({row['function'] for row in findings}),
            'findings': dict(sorted(Counter(row['kind'] for row in findings).items())),
        },
    }
    return flags, guest_flag_summary, findings


def _carry_over_sampled(function, percent):
    """A fixed ``percent`` share of owners, by function id."""
    digest = hashlib.sha256(str(function.function_id).encode()).digest()
    return int.from_bytes(digest[:4], 'little') % 100 < percent


def _cross_pc_store_pairs(text, counters, records):
    from .sr_size_rewrites import cross_pc_store_pairs_may_change
    return cross_pc_store_pairs_may_change(text, counters)


_THUMB_COVERAGE_TEXT = re.compile(
    r'^\s*(?:brk #1|stlxr w16, x5, \[x12\])\s*$', re.MULTILINE)


def _thumb_coverage(text, counters, records):
    """Whether the Thumb IT, integer and exclusive forms can change an emission.

    New decodes change the analyses of any Thumb function. An A32 function
    changes only where SDIV or UDIV trapped (``brk #1``) or where STREXD
    stored the wrong high word.
    """
    return (any(record['isa'] != 'A32' for record in records)
            or _THUMB_COVERAGE_TEXT.search(text) is not None)


# Translator changes a carry-over may name: each predicate tells, from a
# function's earlier emission, whether the change can alter it.
CARRY_OVER_CHANGES = {'cross-pc-store-pairs-first': _cross_pc_store_pairs,
                      'thumb-it-integer-exclusives': _thumb_coverage}


@legacy_optimizer_keywords
def emit_library(
    library: EmitLibrary,
    output_dir: Path,
    *,
    options: EmissionOptions | None = None,
    assemble: bool = True,
    workers: int | None = None,
    assembler: str = "aarch64-linux-gnu-as",
    diagnostic_map: bool = False,
    range_optimizer_version: str | None = None,
    range_optimizer_size_gate_required: bool = True,
    fp_status_batching: bool = False,
    engine_lowering_version: str | None = None,
    engine_intrinsic_contracts: Mapping | None = None,
    emission_workers: int = 1,
    runtime_baseline_dir: Path | None = None,
    fp_status_liveness: str = 'eager',
    vfp_alignment: str = 'strict',
    guest_optimizations: Iterable[str] = (),
    guest_flag_boundary: str | None = None,
    compact_map_index: bool = False,
    static_cache_root: Path | None = None,
    carry_over: Mapping[str, Any] | None = None,
    progress_callback: Callable[[Mapping[str, Any]], object] | None = None,
) -> dict[str, Any]:
    """Emit ``library`` into ``output_dir``.

    ``carry_over`` reuses functions an earlier translator emitted into the
    same cache: ``binding`` is that translator's function cache binding,
    ``affected`` names the change (``CARRY_OVER_CHANGES``) whose predicate
    selects the functions to emit again, and ``sample_percent`` re-emits a
    fixed share of the others. With ``current: false`` (the determinism
    emission) functions are neither restored from nor published to the
    current binding, so affected and sampled functions are emitted afresh.
    """
    started = time.monotonic()
    legacy = EmissionOptions(
        assemble=assemble, diagnostic_map=diagnostic_map,
        range_optimizer_version=range_optimizer_version,
        range_optimizer_size_gate_required=range_optimizer_size_gate_required,
        fp_status_batching=fp_status_batching, engine_lowering_version=engine_lowering_version,
        fp_status_liveness=fp_status_liveness, vfp_alignment=vfp_alignment,
        guest_optimizations=tuple(guest_optimizations), guest_flag_boundary=guest_flag_boundary,
    )
    if options is not None and legacy != EmissionOptions():
        raise InputError("SR_EMIT_OPTIONS: pass options or individual policies")
    policy = options or legacy
    policy.validate()
    assemble = policy.assemble
    diagnostic_map = policy.diagnostic_map
    range_optimizer_version = policy.range_optimizer_version
    range_optimizer_size_gate_required = policy.range_optimizer_size_gate_required
    fp_status_batching = policy.fp_status_batching
    engine_lowering_version = policy.engine_lowering_version
    fp_status_liveness = policy.fp_status_liveness
    vfp_alignment = policy.vfp_alignment
    guest_optimizations = frozenset(policy.guest_optimizations)
    guest_flag_boundary = policy.guest_flag_boundary
    stage = f"sr-b1-{library.name}"
    if engine_intrinsic_contracts and engine_lowering_version is None:
        raise InputError('SR_ENGINE_LOWERING: intrinsic contracts require engine lowering')
    worker_count = workers or os.cpu_count() or 1
    load_workers = min(worker_count, 64)
    if type(emission_workers) is not int or not 1 <= emission_workers <= 64:
        raise InputError('SR_EMIT_WORKERS: emission worker count must be 1..64')
    status_cache = None
    if static_cache_root is not None and fp_status_liveness == 'auto':
        from .sr_fp_liveness import bind_library_status_cache
        _progress(progress_callback, started=started, stage=stage,
                  phase="bind FP-status proof cache inputs", progress=0.0)
        status_cache = bind_library_status_cache(library, static_cache_root)
    emission_cache = None
    if static_cache_root is not None:
        from .sr_emission_cache import FunctionEmissionCache
        _progress(progress_callback, started=started, stage=stage,
                  phase="bind emission cache inputs", progress=0.0)
        emission_cache = FunctionEmissionCache(
            library, policy, static_cache_root, status_cache=status_cache)
    function_cache = emission_cache if not engine_intrinsic_contracts else None
    previous_cache = may_change = None
    carry_over_counts = Counter()
    if carry_over is not None:
        if function_cache is None:
            raise InputError('SR_EMIT_CARRY_OVER: carry-over needs the function emission cache')
        may_change = CARRY_OVER_CHANGES[carry_over['affected']]
        previous_cache = function_cache.carried_over(carry_over['binding'])
        sample_percent = int(carry_over.get('sample_percent', 0))
        if carry_over.get('current', True) is False:
            function_cache = None
    _progress(progress_callback, started=started, stage=stage, phase="load packets",
              progress=0.0)
    functions, plt, shared = load_library_functions(
        library, workers=load_workers,
        parallel_progress=lambda _completed, active, total: _progress(
            progress_callback, started=started, stage=stage, phase='load packets',
            progress=0.0, cpus_active=active, cpus_total=total))
    _progress(progress_callback, started=started, stage=stage, phase="load landing pads and census",
              progress=0.3, total=len(functions))
    eh_analysis = attach_landing_pads(library, functions)
    census = load_census_templates(library.census)
    _progress(progress_callback, started=started, stage=stage, phase="build resolver",
              progress=0.6, total=len(functions))
    resolver = _Resolver(library, functions, plt, shared)
    resolver.build()
    _progress(progress_callback, started=started, stage=stage, phase="prepare source decodes",
              progress=0.8, total=len(functions))
    decode_started = time.monotonic()

    def decode_progress(hits, misses, skipped, total):
        _progress(progress_callback, started=started, stage=stage,
                  phase=f"source decode preparation: {hits} reused, {misses} decoder calls, "
                        f"{skipped} batches skipped for budget ({time.monotonic() - decode_started:.2f}s)",
                  progress=0.8, completed=hits + misses, total=total)

    decode_counts = _prepare_decodes(functions, library.image_base, cache=emission_cache,
                                     report=decode_progress)
    fp_liveness = None
    if fp_status_liveness == 'auto':
        from .sr_fp_liveness import cached_library_status_proof, library_status_proof

        def status_progress(completed, total):
            _progress(progress_callback, started=started, stage=stage,
                      phase="FP-status reader proof (instruction copies)",
                      progress=1 + 4 * completed / max(1, total), completed=completed, total=total)

        if status_cache is None:
            fp_liveness = library_status_proof(
                functions, library.source, library.image_base, progress_callback=status_progress,
            )
        else:
            fp_liveness = cached_library_status_proof(
                functions, library, status_cache, progress_callback=status_progress,
            )
    contract = get_sr_contract()
    validate_sr_contract(contract)
    linter = TemplateLinter(contract)
    registry = product_registry()
    library_dir = output_dir / library.name
    function_dir = library_dir / "functions"
    function_dir.mkdir(parents=True, exist_ok=False)

    # Pass 1 discovers call-target and continuation entries that other
    # functions need; pass 2 emits every function with the complete sets.
    total_functions = len(functions)
    _progress(progress_callback, started=started, stage=stage, phase="discover",
              progress=5.0, total=total_functions)
    def discovery_progress(completed, active):
        if _progress_due(completed, total_functions):
            _progress(progress_callback, started=started, stage=stage, phase="discover",
                      progress=5.0 + 14.0 * completed / max(1, total_functions),
                      completed=completed, total=total_functions,
                      cpus_active=active, cpus_total=emission_workers)

    _discover_functions(resolver, census, registry, contract, linter, emission_workers,
                        discovery_progress)
    # Discovery can introduce catch facts. Freeze the complete continuation
    # frame plan after those facts settle and before any parallel emission.
    resolver.private_frame_owners.clear()
    for function in functions:
        local_subroutine_targets(resolver, function)
    extra_snapshot = {key: set(value) for key, value in resolver.extra_entries.items()}
    continuation_snapshot = {key: set(value) for key, value in resolver.continuations.items()}
    catch_snapshot = {function.ordinal: dict(function.catch_pads) for function in functions}

    guest_facts = None
    if 'flag-liveness' in guest_optimizations:
        flag_started = time.monotonic()
        flags = emission_cache.restore_flags(functions) if emission_cache is not None else None
        if flags is None and previous_cache is not None:
            # Carry-over changes never touch the flag analyses.
            flags = previous_cache.restore_flags(functions)
        flag_cache_result = "hit"
        if flags is None:
            flags = _prepare_emission_flags(
                resolver, guest_flag_boundary, load_workers, progress_callback, started, stage)
            flag_cache_result = "disabled"
            if emission_cache is not None:
                publication = emission_cache.publish_flags(functions, *flags)
                flag_cache_result = f"miss, {publication}"
        if emission_cache is not None:
            _progress(progress_callback, started=started, stage=stage,
                      phase=f"guest NZCV analysis cache: {flag_cache_result} "
                            f"({time.monotonic() - flag_started:.2f}s)", progress=19.2,
                      completed=total_functions, total=total_functions)
        masks, guest_flag_summary, findings = flags
        guest_facts = {'functions': {ordinal: {'flags': pair} for ordinal, pair in masks.items()}}
        write_json(library_dir / 'guest-flag-boundaries.json', {
            'schema': 'armport_sr_guest_flag_boundaries_v1', 'library': library.name,
            'contract': guest_flag_summary['contract'], 'findings': findings})
    # AAPCS liveness of FPSCR.NZCV and of the caller-saved core registers.
    aapcs_summaries = {}
    for option, liveness, key, analysis, limit in (
            ('fpscr-flag-liveness', 'fpscr', 'fpscr_flags', 'guest-fpscr-nzcv-v1', 15),
            ('register-liveness', 'registers', 'registers', 'guest-core-registers-v1', 0x1F)):
        if option not in guest_optimizations:
            continue
        flag_started = time.monotonic()
        flags = (emission_cache.restore_flags(functions, analysis, limit=limit)
                 if emission_cache is not None else None)
        if flags is None and previous_cache is not None:
            flags = previous_cache.restore_flags(functions, analysis, limit=limit)
        flag_cache_result = "hit"
        if flags is None:
            flags = _prepare_emission_flags(resolver, None, load_workers, progress_callback,
                                            started, stage, liveness=liveness)
            flag_cache_result = "disabled"
            if emission_cache is not None:
                publication = emission_cache.publish_flags(functions, *flags, analysis)
                flag_cache_result = f"miss, {publication}"
        if emission_cache is not None:
            _progress(progress_callback, started=started, stage=stage,
                      phase=f"{liveness} liveness cache: {flag_cache_result} "
                            f"({time.monotonic() - flag_started:.2f}s)", progress=19.3,
                      completed=total_functions, total=total_functions)
        masks, aapcs_summaries[key], _findings = flags
        for ordinal, pair in masks.items():
            guest_facts['functions'][ordinal][key] = pair

    if 'image-constants' in guest_optimizations:
        guest_facts = {**(guest_facts or {}), 'patch_safe_image_constants': True}
    if 'stack-alignment' in guest_optimizations:
        guest_facts = {**(guest_facts or {}), 'stack_alignment': True}
    if 'dead-guest-writes' in guest_optimizations:
        guest_facts = {**(guest_facts or {}), 'dead_writes': True}
    if 'reentrant-regions' in guest_optimizations:
        guest_facts = {**(guest_facts or {}), 'reentrant_regions': True}
    if 'pair-block-transfers' in guest_optimizations:
        guest_facts = {**(guest_facts or {}), 'pair_block_transfers': True}
    size_options = guest_optimizations & {
        'unreachable-fall-off-traps', 'paired-word-transfers', 'mapped-alignment-traps',
        'trusted-returns', 'ldar-alignment-checks', 'scratch-temporaries', 'shared-return-tails',
        'cross-pc-pairs'}
    if size_options:
        guest_facts = {**(guest_facts or {}), 'size_options': tuple(sorted(size_options))}
    image_words_summary = None
    if 'image-words' in guest_optimizations:
        from .sr_image_constants import ImageWords
        writable_got = 'writable-got-words' in guest_optimizations
        image_words = ImageWords(library.source, library.image_base, writable_got=writable_got)
        if image_words.protection_imports:
            raise InputError('SR_GUEST_OPT: image-words: the library imports '
                             + ', '.join(image_words.protection_imports))
        guest_facts = {**(guest_facts or {}), 'image_words': image_words, 'aapcs_calls': True}
        image_words_summary = {'contract': IMAGE_WORDS_CONTRACT, 'writable_got': writable_got}
    from .sr_vfp_layout import (OPTION as VFP_LAYOUT_OPTION, PACKED as VFP_PACKED,
                                SCALAR_LANES, VERSION as VFP_LAYOUT_VERSION, VfpLayoutRefused,
                                library_gate)
    vfp_layout_summary = None
    publication_counts = Counter()

    def publish_emitted(function, item):
        # Publish each owner as it finishes, so an interrupted emission resumes
        # from every function it already emitted. Records are taken before
        # range binding adds host offsets; the source is the emitter's own text
        # (on disk when a worker wrote it), not a later runtime-baseline copy.
        if function_cache is None:
            return
        if any('template_internal_error' in record for record in item.records):
            publication_counts['template_error'] += 1
            return
        records = [{key: value for key, value in record.items()
                    if key not in {'symbol', 'host_start', 'host_end'}}
                   for record in item.records]
        text = item.text or (function_dir / f"{item.symbol}.s").read_text(encoding="utf-8")
        publication_counts[function_cache.publish(function, item, records, text)] += 1
    if VFP_LAYOUT_OPTION in guest_optimizations:
        refusal = library_gate(library.source)
        if refusal is None and function_cache is not None:
            # An owner refused the layout in an earlier, interrupted emission:
            # resume the packed emission it fell back to.
            refusal = function_cache.restore_vfp_refusal(functions)
        if refusal is None and previous_cache is not None:
            refusal = previous_cache.restore_vfp_refusal(functions)
        if refusal is not None:
            if function_cache is not None:
                function_cache = function_cache.with_vfp_layout(VFP_PACKED)
            if previous_cache is not None:
                previous_cache = previous_cache.with_vfp_layout(VFP_PACKED)
        if refusal is None:
            guest_facts = {**(guest_facts or {}), 'vfp_layout': SCALAR_LANES}
            vfp_layout_summary = {'layout': SCALAR_LANES, 'version': VFP_LAYOUT_VERSION}
        else:
            vfp_layout_summary = {'layout': VFP_PACKED, 'refused': refusal}

    for vfp_attempt in range(2):
        try:
            restored = {}
            pending = []
            carry_over_counts.clear()
            shared, schemas = {}, {}
            cache_lookup_started = time.monotonic()
            for function in functions:
                symbol = entry_symbol(resolver.guest(function.entries[0][0]))
                item = (function_cache.restore(function, symbol)
                        if function_cache is not None else None)
                if item is None and previous_cache is not None:
                    item = previous_cache.restore(function, symbol)
                    if item is None:
                        carry_over_counts['missing'] += 1
                    elif may_change(item['text'], item['counters'], item['records']):
                        carry_over_counts['affected'] += 1
                        item = None
                    elif _carry_over_sampled(function, sample_percent):
                        carry_over_counts['sampled'] += 1
                        item = None
                    else:
                        carry_over_counts['carried'] += 1
                        if function_cache is not None:
                            function_cache.publish(function, SimpleNamespace(
                                symbol=item['symbol'], counters=item['counters'],
                                engine_counts=item['engine_counts']),
                                item['records'], item['text'])
                if item is None:
                    pending.append(function)
                else:
                    cached = _Emitted(**item)
                    (function_dir / f"{cached.symbol}.s").write_text(cached.text, encoding="utf-8")
                    cached.imports = tuple(_referenced_imports(cached.text))
                    cached.text = ""
                    restored[function.ordinal] = _compact_records(cached, shared, schemas)
            if carry_over_counts:
                _progress(progress_callback, started=started, stage=stage,
                          phase="function emission carry-over: " + ", ".join(
                              f"{count} {name}" for name, count in sorted(carry_over_counts.items())),
                          progress=20.0, completed=len(restored), total=len(functions))
            if function_cache is not None:
                function_cache.require_unchanged("function emission cache lookup")
                _progress(progress_callback, started=started, stage=stage,
                          phase=f"function emission cache: {len(restored)} hits, {len(pending)} misses "
                                f"({time.monotonic() - cache_lookup_started:.2f}s)",
                          progress=20.0, completed=len(restored), total=len(functions))

            emitted: list[_Emitted] = []
            _progress(progress_callback, started=started, stage=stage, phase="emit",
                      progress=20.0, total=total_functions)
            def emission_progress(completed, total, active):
                completed += len(restored)
                total += len(restored)
                if _progress_due(completed, total) or active > 1:
                    _progress(progress_callback, started=started, stage=stage, phase="emit",
                              progress=20.0 + 20.0 * completed / max(1, total),
                              completed=completed, total=total, cpus_active=active, cpus_total=emission_workers)

            options = dict(range_optimizer_version=range_optimizer_version,
                           vfp_alignment=vfp_alignment,
                           fp_status_liveness=fp_liveness is not None and fp_liveness['decision'] == 'PROVED',
                           engine_lowering_version=engine_lowering_version,
                           engine_intrinsic_contracts=engine_intrinsic_contracts)
            if 'fp-status-unobserved' in guest_optimizations:
                options['fp_status_unobserved'] = True
            if guest_facts is not None:
                options['guest_facts'] = guest_facts
            if emission_workers > 1 and pending:
                emitted = _emit_parallel(resolver, census, registry, contract, options=options,
                    linter=linter, workers=emission_workers, progress=emission_progress,
                    function_dir=function_dir, functions=pending, on_emitted=publish_emitted)
            else:
                for completed, function in enumerate(pending, 1):
                    item = _FunctionEmitter(
                        resolver, function, census, registry, contract, template_linter=linter,
                        **options).emit()
                    publish_emitted(function, item)
                    emitted.append(_compact_records(item, shared, schemas))
                    emission_progress(completed, len(pending), 1)
        except VfpLayoutRefused as refused:
            if vfp_attempt or guest_facts is None or guest_facts.get('vfp_layout') != SCALAR_LANES:
                raise
            # Some owner cannot take the layout: emit the whole library packed.
            # The refusal is published so a resumed emission skips straight to
            # the packed entries, which are bound apart from scalar-lanes ones.
            guest_facts = {**guest_facts, 'vfp_layout': VFP_PACKED}
            vfp_layout_summary = {'layout': VFP_PACKED, 'refused': str(refused)}
            if function_cache is not None:
                function_cache.publish_vfp_refusal(functions, str(refused))
                function_cache = function_cache.with_vfp_layout(VFP_PACKED)
            if previous_cache is not None:
                previous_cache = previous_cache.with_vfp_layout(VFP_PACKED)
            _progress(progress_callback, started=started, stage=stage,
                      phase=f"VFP scalar lanes refused, emitting packed: {refused}",
                      progress=20.0)
            continue
        break
    if (
        {key: set(value) for key, value in resolver.extra_entries.items()} != extra_snapshot
        or {key: set(value) for key, value in resolver.continuations.items()} != continuation_snapshot
        or {function.ordinal: dict(function.catch_pads) for function in functions} != catch_snapshot
    ):
        raise InputError("SR_EMIT_FIXPOINT: entry discovery did not converge in two passes")

    if function_cache is not None and pending:
        _progress(progress_callback, started=started, stage=stage,
                  phase=f"function emission cache publication: {publication_counts['stored']} stored, "
                        f"{publication_counts['budget']} skipped for budget",
                  progress=40.0, completed=len(pending), total=len(pending))
    restored.update((function.ordinal, item)
                    for function, item in zip(pending, emitted, strict=True))
    emitted = [restored[function.ordinal] for function in functions]

    template_errors = Counter(
        (json.dumps(error['form'], sort_keys=True, separators=(',', ':')), error['exception'])
        for item in emitted for record in item.records
        if (error := record.get('template_internal_error')) is not None
    )
    runtime_preservation = None
    if runtime_baseline_dir is not None:
        from .sr_runtime_owner_baseline import preserve_runtime_owners
        _progress(progress_callback, started=started, stage=stage,
                  phase="preserve owners without isolated runtime contracts", progress=40.0)
        candidates = emitted
        emitted, runtime_preservation = preserve_runtime_owners(
            emitted, runtime_baseline_dir, function_dir=function_dir,
            progress=lambda completed, total, workers: _progress(
                progress_callback, started=started, stage=stage,
                phase="preserve runtime owners: baseline sources", progress=40.0,
                completed=completed, total=total, cpus_active=workers, cpus_total=workers))
        for function, original, final in zip(functions, candidates, emitted, strict=True):
            if original is not final:
                if (vfp_layout_summary is not None
                        and vfp_layout_summary['layout'] == SCALAR_LANES):
                    from .sr_vfp_layout import names_layout_homes
                    if names_layout_homes(final.text.splitlines()):
                        # Unchanged baseline bytes stay packed. S8-S15 are
                        # caller-saved, so no value crosses its boundaries.
                        vfp_layout_summary.setdefault('packed_owners', []).append(
                            function.function_id)

    sources: list[Path] = []
    imports_referenced: set[str] = set()
    counters: Counter[str] = Counter()
    engine_counts: Counter[str] = Counter()
    owners: list[OwnerRecords] = []
    _progress(progress_callback, started=started, stage=stage, phase="write",
              progress=40.0, total=total_functions)
    for completed, item in enumerate(emitted, 1):
        path = function_dir / f"{item.symbol}.s"
        if item.imports is None:
            path.write_text(item.text, encoding="utf-8")
            imports_referenced.update(_referenced_imports(item.text))
        else:
            imports_referenced.update(item.imports)
        sources.append(path)
        item.text = ""  # on disk now; the largest per-function object
        counters.update(item.counters)
        engine_counts.update(item.engine_counts)
        # Preserved baseline owners arrive as plain rows.
        _compact_records(item, shared, schemas).records.symbol = item.symbol
        owners.append(item.records)
        if _progress_due(completed, total_functions):
            _progress(progress_callback, started=started, stage=stage, phase="write",
                      progress=40.0 + 10.0 * completed / total_functions,
                      completed=completed, total=total_functions)
    map_records = MapRecords(owners)

    assembly = {"assembled": 0, "failures": []}
    stripped_maps = 0
    if assemble:
        assembly = _assemble_all(
            sources,
            assembler=assembler,
            workers=workers,
            keep_map=diagnostic_map,
            progress_callback=lambda completed, total: _progress(
                progress_callback,
                started=started,
                stage=stage,
                phase="assemble",
                progress=50.0 + 35.0 * completed / max(1, total),
                completed=completed,
                total=total,
                cpus_active=worker_count,
                cpus_total=worker_count,
            ) if _progress_due(completed, total) else None,
        )
        if not assembly["failures"]:
            _attach_owner_host_ranges(
                function_dir,
                owners,
                object_maps=assembly.pop("object_maps"),
                progress_callback=lambda completed, total: _progress(
                    progress_callback,
                    started=started,
                    stage=stage,
                    phase="map",
                    progress=85.0 + 5.0 * completed / max(1, total),
                    completed=completed,
                    total=total,
                ) if _progress_due(completed, total) else None,
            )
            if not diagnostic_map:
                unstripped = assembly["unstripped"]
                stripped_maps = len(sources) - len(unstripped) + _strip_map_objects(
                    unstripped, workers=worker_count,
                    progress_callback=lambda completed, total: _progress(
                        progress_callback, started=started, stage=stage,
                        phase="strip fallback instruction maps",
                        progress=90.0 + 5.0 * completed / max(1, total),
                        completed=completed, total=total,
                    ) if _progress_due(completed, total) else None,
                )
        else:
            # Stop at the assembler gate. Unbound host ranges are a result of
            # this failure, not a separate map defect. Preserve every error
            # before any function-table generation can obscure the cause.
            write_json(library_dir / 'assembly-failures.json', {
                'decision': 'FAIL', 'library': library.name,
                'assembled': assembly['assembled'],
                'failures': assembly['failures'],
            })
            first = assembly['failures'][0]
            raise ToolchainError(
                f"SR_EMIT_ASSEMBLY: {len(assembly['failures'])} failed; "
                f"{first['source']}: {first['error']}"
            )
    _progress(progress_callback, started=started, stage=stage,
              phase="write map, entries and landing pads", progress=95.0)
    entries = []
    for function in functions:
        for rva, mode, kind in function.entries:
            entries.append({"guest": resolver.guest(rva), "rva": rva, "mode": mode,
                            "kind": kind, "symbol": entry_symbol(resolver.guest(rva)),
                            "function": function.function_id})
        for rva in sorted(resolver.extra_entries.get(function.ordinal, ())):
            if rva in resolver.entries:
                continue
            entries.append({"guest": resolver.guest(rva), "rva": rva,
                            "mode": "arm" if resolver.pc_isa[rva] == "A32" else "thumb",
                            "kind": "call_target_entry",
                            "symbol": entry_symbol(resolver.guest(rva)),
                            "function": function.function_id})
        for rva in sorted(resolver.continuations.get(function.ordinal, ())):
            entries.append({"guest": resolver.guest(rva), "rva": rva,
                            "mode": "arm" if resolver.pc_isa[rva] == "A32" else "thumb",
                            "kind": "continuation",
                            "symbol": continuation_symbol(resolver.guest(rva)),
                            "function": function.function_id})
    entries.sort(key=lambda item: (item["guest"], item["kind"]))
    landing_pads = pad_records(
        library.name, library.image_base,
        (function for function in functions if function.catch_owner),
        {function.ordinal: item.symbol
         for function, item in zip(functions, emitted, strict=True)},
    )
    with (library_dir / "landing-pads.jsonl").open("w", encoding="utf-8") as handle:
        for row in landing_pads:
            handle.write(json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n")
    _write_jsonl_gz(library_dir / "sr-map.jsonl.gz", map_records)
    with (library_dir / "entries.jsonl").open("w", encoding="utf-8") as handle:
        for entry in entries:
            handle.write(json.dumps(entry, sort_keys=True, separators=(",", ":")) + "\n")
    _progress(progress_callback, started=started, stage=stage,
              phase="function table", progress=96.0)
    function_table = build_function_table(
        map_records, entries, validate_nonoverlap=False,
    )
    write_json(library_dir / "function-table.json", {
        "schema": "armport_sr_function_table_v1",
        "schema_version": 1,
        "library": library.name,
        "address_basis": "function_object_relative",
        "functions": function_table,
    })
    _progress(progress_callback, started=started, stage=stage,
              phase="coverage gate", progress=97.0)
    coverage = _coverage_gate(resolver, functions, map_records)
    source_digest = stable_digest(dict(zip((path.name for path in sources), sha256_files(
        sources, progress=lambda completed, total, workers: _progress(
            progress_callback, started=started, stage=stage, phase="source identity",
            progress=97.0 + 2.5 * completed / max(1, total), completed=completed, total=total,
            cpus_active=workers, cpus_total=workers)))))
    summary = {
        "schema_version": SR_EMIT_SCHEMA_VERSION,
        "library": library.name,
        "image_base": library.image_base,
        "functions": len(functions),
        "packet_pcs": sum(len(function.pcs) for function in functions),
        "mapped_pcs": len(map_records),
        "unique_guest_pcs": len({record["rva"] for record in map_records}),
        "shared_tail_copies": sum(1 for record in map_records if record["shared_tail"]),
        "fallback_lookup_pcs": sum(1 for record in map_records if record["ownership"] != "owned_packet"),
        "entries": Counter(entry["kind"] for entry in entries),
        "transfers": dict(sorted(counters.items())),
        "prepared_decode": decode_counts,
        "identity_scope": "pc-local-rewrites-before-cross-pc-lowering-v1",
        "template_internal_errors": {
            "total": sum(template_errors.values()),
            "by_form": [
                {"form": json.loads(form), "exception": exception, "count": count}
                for (form, exception), count in sorted(template_errors.items())
            ],
        },
        "imports_referenced": len(imports_referenced),
        "assembly": {"assembled": assembly["assembled"], "failures": len(assembly["failures"]),
                     "first_failures": assembly["failures"][:5]},
        "instruction_map": {
            "product": "embedded" if diagnostic_map else "stripped",
            "objects_stripped": stripped_maps,
        },
        "coverage": coverage,
        "non_local_control": {
            **eh_analysis.summary(),
            "catch_owners": sum(function.catch_owner for function in functions),
            "pads": dict(sorted(Counter(row["source"] for row in landing_pads).items())),
        },
        "source_digest": source_digest,
        "private_call_frame_policy": PRIVATE_CALL_FRAME_POLICY,
        "emission_options_digest": policy.contract_digest(),
    }
    if runtime_preservation is not None:
        summary['runtime_baseline_preservation'] = runtime_preservation
    if range_optimizer_version is not None:
        summary["range_optimizer"] = _range_optimizer_summary(map_records, range_optimizer_version)
        summary["range_optimizer"]["size_gate_required"] = range_optimizer_size_gate_required
    if fp_liveness is not None:
        summary['fp_status_liveness'] = fp_liveness
        if 'fp-status-unobserved' in guest_optimizations and fp_liveness['decision'] == 'PROVED':
            from .sr_guest_optimizations import FP_STATUS_CONTRACT
            summary['fp_status_liveness'] = {**fp_liveness, 'contract': FP_STATUS_CONTRACT}
    if guest_optimizations:
        from .sr_guest_optimizations import VERSION as _GUEST_VERSION
        rule_counts = Counter(rule for record in map_records
                              for rule in record.get('engine_lowering', {}).get('rules', ())
                              if rule in {'guest-flag-liveness', 'image-constant', 'cached-guest-base',
                                          STACK_RULE, COMPARE_FORWARD_RULE, FPSCR_FLAG_RULE,
                                          DEAD_WRITE_RULE, *SIZE_RULES})
        from .sr_guest_optimizations import option_disclaimers
        summary['guest_optimizations'] = {
            'version': _GUEST_VERSION, 'enabled': sorted(guest_optimizations),
            'disclaimers': option_disclaimers(guest_optimizations),
            'changed_pcs': dict(sorted(rule_counts.items())),
            'unobserved_status_pcs': sum(record.get('fp_status_liveness') == 'unobserved-status'
                                         for record in map_records),
            **({'flags': guest_flag_summary} if 'flag-liveness' in guest_optimizations else {}),
            **aapcs_summaries,
        }
        if image_words_summary is not None:
            summary['guest_optimizations']['image_words'] = image_words_summary
        if 'stack-alignment' in guest_optimizations:
            from .sr_guest_optimizations import STACK_ALIGNMENT_CONTRACT
            summary['guest_optimizations']['stack_alignment_contract'] = STACK_ALIGNMENT_CONTRACT
    if vfp_layout_summary is not None:
        from .sr_vfp_layout import RULE as VFP_LAYOUT_RULE
        summary['vfp_layout'] = {**vfp_layout_summary, 'changed_pcs': sum(
            VFP_LAYOUT_RULE in record.get('engine_lowering', {}).get('rules', ())
            for record in map_records)}
    if vfp_alignment != 'strict':
        from .sr_vfp_alignment import VFP_ALIGNMENT_CONTRACT
        summary['vfp_alignment'] = dict(policy=vfp_alignment, qualification='REQUIRED',
            contract=VFP_ALIGNMENT_CONTRACT,
            changed_pc_copies=sum('vfp_alignment' in record for record in map_records))
    if fp_status_batching:
        # This field was part of the original region-v2 options and
        # summary contract. Keep its recorded no-op representation.
        summary['fp_status_batching'] = {
            'version': 'v1', 'deferred_commits': 0, 'guarded_runs': 0, 'functions': 0,
        }
    if engine_lowering_version is not None:
        from .sr_engine_intrinsics import INTRINSIC_COUNT_KEYS
        from .sr_engine_lowering import lowering_contract
        for key in INTRINSIC_COUNT_KEYS:
            engine_counts.setdefault(key, 0)
        changed, changed_pcs, changed_functions, changed_rules = 0, set(), set(), Counter()
        for record in map_records:
            if 'engine_lowering' in record:
                changed += 1
                changed_pcs.add(record['rva'])
                changed_functions.add(record['function'])
                for rule in record['engine_lowering']['rules']:
                    changed_rules[rule] += 1
        summary['engine_lowering'] = {
            'version': engine_lowering_version,
            'qualification': 'REQUIRED',
            'contract': lowering_contract(engine_lowering_version),
            'changed_pc_copies': changed,
            'unique_changed_pcs': len(changed_pcs),
            'functions': len(changed_functions),
            'rules': dict(sorted(changed_rules.items())),
            'counts': dict(sorted(engine_counts.items())),
        }
    summary["entries"] = dict(sorted(summary["entries"].items()))
    summary["decision"] = (
        "PASS" if coverage["status"] == "passed" and not assembly["failures"]
        and (assembly["assembled"] == len(sources) or not assemble) else "FAIL"
    )
    if (
        range_optimizer_version is not None
        and range_optimizer_size_gate_required
        and summary["range_optimizer"]["top_five_gate"]["decision"] != "PASS"
    ):
        summary["decision"] = "FAIL"
    if compact_map_index and summary["decision"] == "PASS":
        map_path = library_dir / "sr-map.jsonl.gz"
        _progress(progress_callback, started=started, stage=stage, phase="index instruction map",
                  progress=99.5)
        summary["jsonl_indexes"] = {map_path.name: publish_compact_index(map_path)}
    write_json(library_dir / "emit-summary.json", summary)
    _progress(progress_callback, started=started, stage=stage, phase="complete",
              progress=100.0, completed=total_functions, total=total_functions)
    return summary


def attach_landing_pads(library: EmitLibrary, functions: Sequence[_Function]):
    """Bind the LSDA landing pads of one library to its packets (SR-C4)."""

    analysis = analyze_exception_tables(library.source)
    for ordinal, pads in bind_landing_pads(analysis, functions).items():
        function = functions[ordinal]
        if function.ordinal != ordinal:
            raise InputError("SR_EMIT_PAD: packet ordinals are not positional")
        function.catch_pads.update({pad: "lsda" for pad in pads})
    return analysis


def _coverage_gate(
    resolver: _Resolver, functions: Sequence[_Function], records: Sequence[Mapping[str, Any]]
) -> dict[str, Any]:
    per_pc: dict[int, list[str]] = defaultdict(list)
    for record in records:
        per_pc[record["rva"]].append(record["function"])
    expected = {pc.rva for function in functions for pc in function.pcs}
    duplicates_outside_shared = [
        rva for rva, owners in per_pc.items()
        if len(owners) > 1 and not resolver.in_shared_tail(rva)
    ]
    repeated_in_one_function = [
        rva for rva, owners in per_pc.items() if len(owners) != len(set(owners))
    ]
    missing = expected - set(per_pc)
    status = "passed" if not (duplicates_outside_shared or repeated_in_one_function or missing) else "failed"
    return {
        "status": status,
        "packet_pcs": len(expected),
        "mapped_unique_pcs": len(per_pc),
        "missing": len(missing),
        "duplicates_outside_shared_tail": len(duplicates_outside_shared),
        "repeated_within_function": len(repeated_in_one_function),
    }


def _assemble_one(arguments: tuple[str, str, str]) -> tuple[str, str | None]:
    assembler, source, output = arguments
    completed = subprocess.run(
        [assembler, "-march=armv8-a", "-o", output, source],
        check=False, capture_output=True, text=True,
    )
    if completed.returncode:
        detail = next((line for line in completed.stderr.splitlines() if "Error" in line),
                      completed.stderr.strip()[:200])
        return source, detail or f"assembler exited with status {completed.returncode}"
    return source, None


_ASSEMBLY_BATCH_SIZE = 128
_ASSEMBLY_BATCH_MAX_SOURCE_BYTES = 512 * 1024


def _assemble_batch(sources: Sequence[Path], assembler: str, keep_map: bool):
    """Use isolated sections when possible and retain standalone diagnostics."""
    maps, failures, unstripped = {}, [], []
    batch = []
    for source in sources:
        # Give large owners directly to GAS. Avoid retaining and rewriting
        # their source text in Python while the other owners are batched.
        if len(sources) == 1 or source.stat().st_size > _ASSEMBLY_BATCH_MAX_SOURCE_BYTES:
            unstripped.append(source)
            continue
        text = batch_source(source.read_text(encoding="utf-8"), len(batch))
        if text is None:
            unstripped.append(source)
        else:
            batch.append((source, text))
    if len(batch) > 1:
        with tempfile.TemporaryDirectory(prefix=".sr-assembly-", dir=sources[0].parent) as temporary:
            folder = Path(temporary)
            source_path = folder / "batch-input.s"
            object_path = folder / "batch-input.o"
            outputs = folder / "owners"
            outputs.mkdir()
            with source_path.open("w", encoding="utf-8") as stream:
                stream.writelines(text for _, text in batch)
            _, error = _assemble_one((assembler, str(source_path), str(object_path)))
            if error is None:
                try:
                    obj = BatchObject(object_path.read_bytes())
                    for index, (source, _) in enumerate(batch):
                        maps[source.stem] = obj.owner_map(index)
                        (outputs / source.with_suffix(".o").name).write_bytes(
                            obj.owner_object(index, keep_map=keep_map))
                except (IndexError, KeyError, ValueError, struct.error):
                    maps.clear()
                else:
                    for source, _ in batch:
                        path = source.with_suffix(".o")
                        (outputs / path.name).replace(path)
                    batch.clear()
    unstripped.extend(source for source, _ in batch)
    for source in unstripped:
        _, detail = _assemble_one((assembler, str(source), str(source.with_suffix(".o"))))
        if detail is not None:
            failures.append({"source": source.name, "error": detail})
    return failures, maps, [source.with_suffix(".o") for source in unstripped]


def _assemble_all(
    sources: Sequence[Path],
    *,
    assembler: str,
    workers: int | None,
    keep_map: bool = True,
    progress_callback: Callable[[int, int], object] | None = None,
) -> dict[str, Any]:
    executable = shutil.which(assembler)
    if executable is None:
        raise ToolchainError(f"SR_EMIT_ASSEMBLER_MISSING: {assembler}")
    batches = [sources[index:index + _ASSEMBLY_BATCH_SIZE]
               for index in range(0, len(sources), _ASSEMBLY_BATCH_SIZE)]
    failures: list[dict[str, str]] = []
    maps = {}
    unstripped = []
    completed = 0
    if progress_callback is not None:
        progress_callback(0, len(sources))
    with ThreadPoolExecutor(max_workers=workers or os.cpu_count() or 1) as pool:
        futures = {pool.submit(_assemble_batch, batch, executable, keep_map): len(batch)
                   for batch in batches}
        for future in as_completed(futures):
            batch_failures, batch_maps, batch_unstripped = future.result()
            failures.extend(batch_failures)
            maps.update(batch_maps)
            unstripped.extend(batch_unstripped)
            completed += futures[future]
            if progress_callback is not None:
                progress_callback(completed, len(sources))
    failures.sort(key=lambda item: item["source"])
    return {"assembled": len(sources) - len(failures), "failures": failures,
            "object_maps": maps, "unstripped": sorted(unstripped)}


def _strip_map_batch(objects: Sequence[Path], ar: str, objcopy: str) -> None:
    # GNU objcopy strips each member of a regular archive. Preserve the
    # per-function object boundary consumed by B2, the linker and replay.
    with tempfile.TemporaryDirectory(prefix=".sr-strip-", dir=objects[0].parent) as temporary:
        scratch = Path(temporary)
        original, stripped = scratch / "input.a", scratch / "output.a"
        commands = (
            [ar, "rcD", str(original), *(str(path.resolve()) for path in objects)],
            [objcopy, "--remove-section=.sr_map", str(original), str(stripped)],
            [ar, "x", str(stripped)],
        )
        for command in commands:
            completed = subprocess.run(
                command, cwd=scratch, check=False, capture_output=True, text=True,
            )
            if completed.returncode:
                detail = completed.stderr.strip().splitlines()[-1:] or ["tool failed"]
                raise ToolchainError(f"SR_C7_STRIP: {objects[0].name}: {detail[0]}")
        if any(not (scratch / path.name).is_file() for path in objects):
            raise ToolchainError("SR_C7_STRIP: archive extraction lost function objects")
        for path in objects:
            (scratch / path.name).replace(path)


def _strip_instruction_map_sections(function_dir: Path, progress_callback=None, *, workers=1) -> int:
    """Remove maps from per-function objects in bounded archive batches."""

    return _strip_map_objects(sorted(function_dir.glob("*.o")), progress_callback, workers=workers)


def _strip_map_objects(objects, progress_callback=None, *, workers=1) -> int:
    if not objects:
        return 0
    objcopy = shutil.which("aarch64-linux-gnu-objcopy") or shutil.which("llvm-objcopy") or shutil.which("objcopy")
    ar = shutil.which("aarch64-linux-gnu-ar") or shutil.which("llvm-ar") or shutil.which("ar")
    if objcopy is None or ar is None:
        raise ToolchainError("SR_C7_STRIP: objcopy and ar are required")
    batches = [objects[index:index + 128] for index in range(0, len(objects), 128)]
    if progress_callback is not None:
        progress_callback(0, len(objects))
    completed = 0
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(_strip_map_batch, batch, ar, objcopy): len(batch) for batch in batches}
        for future in as_completed(futures):
            future.result()
            completed += futures[future]
            if progress_callback is not None:
                progress_callback(completed, len(objects))
    return completed


def _attach_host_ranges(
    function_dir: Path,
    records: list[dict[str, Any]],
    *,
    object_maps=None,
    progress_callback: Callable[[int, int], object] | None = None,
) -> None:
    """Read each object's .sr_map section and bind host offsets to the records."""

    by_symbol: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for record in records:
        by_symbol[record["symbol"]].append(record)
    if progress_callback is not None:
        progress_callback(0, len(by_symbol))
    for completed, (symbol, items) in enumerate(by_symbol.items(), 1):
        _bind_object_map(function_dir, symbol, items, object_maps)
        if progress_callback is not None:
            progress_callback(completed, len(by_symbol))


def _attach_owner_host_ranges(
    function_dir: Path,
    owners: Sequence[OwnerRecords],
    *,
    object_maps=None,
    progress_callback: Callable[[int, int], object] | None = None,
) -> None:
    """``_attach_host_ranges`` for compact owners, one materialized owner at a time."""
    owners = [owner for owner in owners if len(owner)]
    if progress_callback is not None:
        progress_callback(0, len(owners))
    for completed, owner in enumerate(owners, 1):
        rows = list(owner)
        _bind_object_map(function_dir, owner.symbol, rows, object_maps)
        owner.bind_host(rows)
        if progress_callback is not None:
            progress_callback(completed, len(owners))


def _bind_object_map(function_dir: Path, symbol: str, items: Sequence[dict[str, Any]],
                     object_maps) -> None:
    bound = object_maps.get(symbol) if object_maps is not None else None
    data, text_size, region_symbols = bound if bound is not None else emission_object_map(
        function_dir / f"{symbol}.o")
    if len(data) != 20 * len(items):
        raise ToolchainError(f"SR_EMIT_MAP: {symbol}.o map size differs")
    for (guest, _isa, _size, _reserved, start, end, _template), record in zip(
        struct.iter_unpack("<IBBHIII", data), items, strict=True,
    ):
        if guest != record["guest_pc"]:
            raise ToolchainError(f"SR_EMIT_MAP: {symbol}.o map order differs")
        record["host_start"] = start
        record["host_end"] = end
        if 'engine_region' in record:
            region = record['engine_region']
            if 'guard_symbol' in region:
                guard = region_symbols.get(region.pop('guard_symbol'))
                if guard != start or end - start < 4:
                    raise ToolchainError(f'SR_EMIT_MAP: {symbol}.o has invalid region guard')
                region['guard_offset'] = guard - start
            cold = region_symbols.get(region.pop('cold_symbol'))
            outlined = region.get('outlined') is True
            cold_end = (region_symbols.get(region.pop('cold_end_symbol')) if outlined else None)
            if (cold is None or (not outlined and not record['host_start'] <= cold < record['host_end'])
                    or (outlined and (cold_end is None or not record['host_end'] <= cold < cold_end <= text_size))):
                raise ToolchainError(f'SR_EMIT_MAP: {symbol}.o has invalid cold entry')
            region['cold_offset'] = cold - record['host_start']
            if outlined:
                region['cold_end_offset'] = cold_end-record['host_start']
            if 'observation_symbol' in region:
                observed = region_symbols.get(region.pop('observation_symbol'))
                if (observed is None or not record['host_start'] < observed <
                        (record['host_end'] if outlined else cold)):
                    raise ToolchainError(f'SR_EMIT_MAP: invalid SIMD observation point in {symbol}')
                region['observation_offset'] = observed - record['host_start']


def _write_jsonl_gz(path: Path, records: Iterable[Mapping[str, Any]]) -> None:
    with gzip.GzipFile(path, "wb", mtime=0) as raw:
        for record in records:
            raw.write((json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8"))


def validate_range_optimizer_size_scope(
    library_names: Sequence[str], scope: Sequence[str] | None,
    *, product_profile: Mapping[str, Any] | None = None,
) -> frozenset[str]:
    """Predeclare size gates while retaining the supplied product images."""
    names = frozenset(library_names)
    if len(names) != len(library_names):
        raise InputError("SR_B4_SCOPE: duplicate emission library")
    if scope is None:
        return names
    from .sr_product import load_product_profile

    profile = product_profile if product_profile is not None else load_product_profile()
    selected = frozenset(scope)
    required_games = names & {
        image["name"] for image in profile["images"] if image["name"] != "sr_guest_support"
    }
    if not selected or len(selected) != len(scope) or not selected <= names:
        raise InputError("SR_B4_SCOPE: size cohort must name distinct emitted libraries")
    if not required_games <= selected:
        raise InputError("SR_B4_SCOPE: supplied game libraries cannot leave the size cohort")
    return selected


@legacy_optimizer_keywords
def run_sr_emit(
    libraries: Sequence[EmitLibrary],
    output_dir: Path,
    *,
    workers: int | None = None,
    link_kit_build_id: str | None = None,
    linked_images: Mapping[str, Path] | None = None,
    diagnostic_map: bool = False,
    range_optimizer_version: str | None = None,
    range_optimizer_size_gate_libraries: Sequence[str] | None = None,
    fp_status_batching: bool = False,
    engine_lowering_version: str | None = None,
    engine_intrinsic_contracts: Mapping[str, Mapping] | None = None,
    emission_workers: int = 1,
    fp_status_liveness: str = 'eager',
    vfp_alignment: str = 'strict',
    product_profile: Mapping[str, Any] | None = None,
    progress_callback: Callable[[Mapping[str, Any]], object] | None = None,
) -> dict[str, Any]:
    if type(emission_workers) is not int or not 1 <= emission_workers <= 64:
        raise InputError('SR_EMIT_WORKERS: emission worker count must be 1..64')
    if range_optimizer_version is not None:
        require_range_optimizer_version(range_optimizer_version)
    elif range_optimizer_size_gate_libraries is not None:
        raise InputError("SR_B4_SCOPE: size cohort requires a range optimizer version")
    library_values = tuple(libraries)
    if product_profile is not None:
        from .sr_product import product_image_bases

        bases = product_image_bases(product_profile)
        if (len({library.name for library in library_values}) != len(library_values)
                or any(library.name not in bases or library.image_base != bases[library.name]
                       for library in library_values)):
            raise InputError("SR_EMIT_PRODUCT: library set or image base differs from explicit product")
    if range_optimizer_size_gate_libraries is None and product_profile is not None:
        # An explicit product declares its size cohort: the game images, not
        # the small runtime support image (opt-construct uses the same scope).
        range_optimizer_size_gate_libraries = sorted(
            {image["name"] for image in product_profile["images"] if image["name"] != "sr_guest_support"}
            & {library.name for library in library_values}) or None
    size_scope = validate_range_optimizer_size_scope(
        tuple(library.name for library in library_values), range_optimizer_size_gate_libraries,
        product_profile=product_profile,
    )
    output_dir = output_dir.resolve()
    if output_dir.exists() and any(output_dir.iterdir()):
        raise InputError(f"SR_EMIT_OUTPUT: output namespace is not empty: {output_dir}")
    output_dir.mkdir(parents=True, exist_ok=True)
    started = time.monotonic()
    _progress(progress_callback, started=started, stage="sr-b1-emit", phase="planning",
              progress=0.0, total=len(library_values))
    summaries = []
    for index, library in enumerate(library_values):
        def report_library(event: Mapping[str, Any], *, offset: int = index) -> object | None:
            if progress_callback is None:
                return None
            value = dict(event)
            local = float(value.get("progress", 0.0))
            overall = (
                (offset + local / 100.0) * 100.0 / len(library_values)
            )
            value.update(stage="sr-b1-emit", phase=f"{library.name}: {value.get('phase', '')}",
                         progress=local, task_progress=overall,
                         total_progress_all_tasks=overall,
                         items_completed=offset, items_total=len(library_values))
            return progress_callback(value)

        summaries.append(emit_library(
            library,
            output_dir,
            workers=workers,
            options=EmissionOptions(
                diagnostic_map=diagnostic_map,
                range_optimizer_version=range_optimizer_version,
                range_optimizer_size_gate_required=library.name in size_scope,
                fp_status_batching=fp_status_batching,
                fp_status_liveness=fp_status_liveness,
                vfp_alignment=vfp_alignment,
                engine_lowering_version=engine_lowering_version,
            ),
            engine_intrinsic_contracts=(engine_intrinsic_contracts or {}).get(library.name),
            emission_workers=emission_workers,
            progress_callback=report_library,
        ))
    report = {
        "schema_version": SR_EMIT_SCHEMA_VERSION,
        "libraries": summaries,
        "decision": "PASS" if all(item["decision"] == "PASS" for item in summaries) else "FAIL",
    }
    if product_profile is not None:
        report["product"] = dict(product_profile)
    if report["decision"] == "PASS" and link_kit_build_id is not None:
        report["symbolizer"] = write_symbolizer_artifact(
            {item["library"]: output_dir / item["library"] for item in summaries},
            output_dir / "link-kit",
            build_id=link_kit_build_id,
            linked_images=linked_images,
        )
    write_json(output_dir / "sr-emit-summary.json", report)
    _progress(progress_callback, started=started, stage="sr-b1-emit", phase="complete",
              progress=100.0, completed=len(library_values), total=len(library_values))
    return report

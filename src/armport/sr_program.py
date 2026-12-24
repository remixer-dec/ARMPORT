"""Source program model shared by SR analyses and emission.

Loads the packet index into functions and instructions, attaches decodes and
landing pads, and resolves which function owns each source address.
"""

from __future__ import annotations

import json
import multiprocessing
import re
from collections import defaultdict
from collections.abc import Callable, Mapping, Sequence
from concurrent.futures import FIRST_COMPLETED, ProcessPoolExecutor, wait
from dataclasses import dataclass, fields as dataclass_fields, field, replace
from elftools.elf.elffile import ELFFile
from elftools.elf.relocation import RelocationSection
from elftools.elf.sections import SymbolTableSection
from operator import attrgetter
from pathlib import Path
from typing import Any, Final

from .errors import InputError
from .extract_elf import collect_plt_symbols
from .extract_mono_aot import exception_handlers
from .io import read_json, read_jsonl
from .sr_compact_index import indexed_raw_records, published_index_binding, read_published_jsonl
from .sr_decode import Decoded, UnsupportedEncoding, decode
from .sr_decode_records import share_decoded
from .sr_eh import EhAnalysis, EhFunction, analyze_exception_tables, bind_landing_pads
from .sr_forms import _CONDITION_NAMES, _next_it_state
from .sr_template_core import TemplateInstance
from .worker_process import exit_with_parent


_DECODE_REPORT_INTERVAL: Final = 262144
_SYMBOL_SAFE: Final = re.compile(r"^[A-Za-z_.$][A-Za-z0-9_.$]*$")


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


def _prepare_decodes(functions: Sequence[_Function], image_base: int, *,
                     report=None) -> dict[str, int]:
    """Attach one decode per source instruction before forking emitters.

    Most encodings recur at many addresses and decode the same everywhere
    except for the address itself. Each such encoding is decoded once and
    shares its operands between PCs, so forked emitters inherit one copy.
    """
    def attempt(isa, encoding, address, condition):
        try:
            return decode(isa, encoding, address, condition)
        except UnsupportedEncoding as failure:
            return str(failure)

    relocatable = {}  # (isa, encoding, it_cond) -> its fields, or None when PC-relative
    by_pc = {}
    shared: dict = {}
    copies = 0
    for function in functions:
        for pc in function.pcs:
            copies += 1
            key = (pc.rva, pc.isa, pc.encoding, pc.it_cond)
            value = by_pc.get(key)
            if value is None:
                address = (image_base + pc.rva) & 0xffffffff
                form = key[1:]
                known = relocatable.get(form)
                if known is not None:
                    value = known if isinstance(known, str) else Decoded(pc.isa, address, *known)
                else:
                    value = attempt(pc.isa, pc.encoding, address, pc.it_cond)
                    if not isinstance(value, str):
                        value = share_decoded(value, shared)
                    if form not in relocatable:
                        # Every PC-relative field moves with a word-aligned step.
                        moved = attempt(pc.isa, pc.encoding, (address + 4) & 0xffffffff, pc.it_cond)
                        if isinstance(value, str):
                            relocatable[form] = value if moved == value else None
                        else:
                            rest = _relocatable_fields(value)
                            relocatable[form] = (
                                rest if not isinstance(moved, str)
                                and _relocatable_fields(moved) == rest else None)
                by_pc[key] = value
                if report is not None and len(by_pc) % _DECODE_REPORT_INTERVAL == 0:
                    report(len(by_pc))
            pc.decoded = value
    if report is not None:
        report(len(by_pc))
    return {"decoder_calls": len(by_pc), "pc_copies": copies,
            "unsupported": sum(isinstance(value, str) for value in by_pc.values())}


# Decoded starts with its ISA and address; the rest is position independent
# unless an operand or control target was computed from the address.
_relocatable_fields = attrgetter(*(item.name for item in dataclass_fields(Decoded)[2:]))


# Calls that set LR themselves and then load PC. The second one leaves LR behind
# a zero word, which the translated caller runs as the instruction it encodes.
INDIRECT_CALL_KINDS = frozenset({"a32_mov_lr_pc_indirect_load_call", "a32_inline_word_indirect_load_call",
                                 "a32_mov_lr_pc_register_call"})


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
    # SR-C4 landing pads: rva -> "lsda" | "mono" | "setjmp".
    catch_pads: dict[int, str] = field(default_factory=dict)
    terminal_boundary: bool = False

    @property
    def catch_owner(self) -> bool:
        return bool(self.catch_pads)


_LOAD_PACKET_SECTIONS = None


def _init_load_packet_worker(sections, packet_path):
    """Install immutable packet-decoding state in one worker process.

    The parent never publishes packet state through a module global.  Each
    process pool owns its own worker context, so independent library loads can
    run concurrently without contending on a process-global lock.
    """
    global _LOAD_PACKET_SECTIONS
    exit_with_parent()
    _LOAD_PACKET_SECTIONS = (sections, packet_path)


def a32_branch(source, target):
    """Encode an unconditional A32 B between two offsets."""
    return (0xEA000000 | (target - source - 8 >> 2) & 0xFFFFFF).to_bytes(4, "little")


def _decode_packet_rows(rows, context):
    """Decode independent packet rows against one immutable ELF snapshot."""
    from .extract_idioms import proved_noreturn_function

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
        # A branch the extractor proved equal to entering a local call pair is
        # read as that local branch by everything that follows.
        equal_links = {
            int(item["instruction_offset"]): int(item["target_offset"])
            for item in evidence.get("equal_link_branches", ())
        }
        pcs: list[_Pc] = []
        previous_end: int | None = None
        it_state = 0
        for instruction in sorted(packet["instructions"], key=lambda item: int(item["offset"])):
            offset = int(instruction["offset"])
            size = int(instruction["size"])
            if previous_end is not None and offset != previous_end:
                it_state = 0
            raw = section_data[base_offset + offset:base_offset + offset + size]
            if offset in equal_links:
                raw = a32_branch(offset, equal_links[offset])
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
            elif idiom["kind"] in INDIRECT_CALL_KINDS:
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
    from .extract_instructions import known_noreturn_call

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
                          noncode_ranges=noncode_ranges, workers=workers)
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
    # noreturn-local-calls: owner ordinal -> proved non-returning local call targets.
    noreturn_local_calls: bool = False
    noreturn_calls: dict[int, frozenset[int]] = field(default_factory=dict)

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


def attach_landing_pads(library: EmitLibrary, functions: Sequence[_Function]):
    """Bind the landing pads and C# catch handlers of one library to its packets (SR-C4)."""

    analysis = analyze_exception_tables(library.source)
    for ordinal, pads in bind_landing_pads(analysis, functions).items():
        function = functions[ordinal]
        if function.ordinal != ordinal:
            raise InputError("SR_EMIT_PAD: packet ordinals are not positional")
        function.catch_pads.update({pad: "lsda" for pad in pads})
    with library.source.open("rb") as stream:
        handlers = exception_handlers(ELFFile(stream))
    managed = EhAnalysis(functions={start: EhFunction(start, 0, found.catches)
                                    for start, found in handlers.items() if found.catches})
    for ordinal, pads in bind_landing_pads(managed, functions).items():
        functions[ordinal].catch_pads.update({pad: "mono" for pad in pads})
    return analysis
